//go:build windows

package infra

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	windowsProcessAliveFn  = isWindowsProcessAlive
	webViewLockDirFn       = LockWindowsCurrentUserBrowserDir
	webViewCleanupBackoffs = []time.Duration{
		40 * time.Millisecond,
		80 * time.Millisecond,
		120 * time.Millisecond,
		200 * time.Millisecond,
		300 * time.Millisecond,
		400 * time.Millisecond,
	}
)

var (
	modKernel32WTS                   = windows.NewLazySystemDLL("kernel32.dll")
	modWtsapi32                      = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSGetActiveConsoleSessionId = modKernel32WTS.NewProc("WTSGetActiveConsoleSessionId")
	procWTSQueryUserToken            = modWtsapi32.NewProc("WTSQueryUserToken")
	procWTSEnumerateSessionsW        = modWtsapi32.NewProc("WTSEnumerateSessionsW")
	procWTSFreeMemory                = modWtsapi32.NewProc("WTSFreeMemory")
	procWTSQuerySessionInformationW  = modWtsapi32.NewProc("WTSQuerySessionInformationW")
)

// ResolveWindowsLocalAppDataDirs returns all distinct LocalAppData roots relevant for user-level
// cleanup on Windows: the current process's %LOCALAPPDATA% plus (when elevated under a different
// administrator account or LocalSystem) the active interactive console user's AppData\Local dir.
func ResolveWindowsLocalAppDataDirs() []string {
	var out []string
	seen := map[string]struct{}{}
	add := func(dir string) {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			return
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return
		}
		key := strings.ToLower(filepath.Clean(abs))
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, abs)
	}

	if localApp := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localApp != "" {
		add(localApp)
	} else if profile := strings.TrimSpace(os.Getenv("USERPROFILE")); profile != "" {
		add(filepath.Join(profile, "AppData", "Local"))
	}

	if activeLocal := resolveActiveConsoleLocalAppDataWindows(); activeLocal != "" {
		add(activeLocal)
	}
	return out
}

func resolveActiveConsoleLocalAppDataWindows() string {
	if procWTSGetActiveConsoleSessionId.Find() != nil {
		return ""
	}
	sessID, _, _ := procWTSGetActiveConsoleSessionId.Call()
	if uint32(sessID) == 0xFFFFFFFF {
		return ""
	}

	// Primary path (works when running as LocalSystem or with SeTcbPrivilege): WTSQueryUserToken.
	if procWTSQueryUserToken.Find() == nil {
		var tok windows.Token
		r1, _, _ := procWTSQueryUserToken.Call(sessID, uintptr(unsafe.Pointer(&tok)))
		if r1 != 0 && tok != 0 {
			defer tok.Close()
			if tu, err := tok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
				if profileDir := lookupWindowsProfileDirBySID(tu.User.Sid.String()); profileDir != "" {
					return filepath.Join(profileDir, "AppData", "Local")
				}
			}
		}
	}

	// Fallback path (works for elevated UAC admin running under a different account without SeTcbPrivilege):
	// query WTSUserName + WTSDomainName of the active console session, translate to SID, then read ProfileList.
	if procWTSQuerySessionInformationW.Find() == nil && procWTSFreeMemory.Find() == nil {
		const (
			wtsCurrentServerHandle = 0
			wtsUserName            = 5
			wtsDomainName          = 7
		)
		userName := queryWTSSessionString(wtsCurrentServerHandle, uint32(sessID), wtsUserName)
		domainName := queryWTSSessionString(wtsCurrentServerHandle, uint32(sessID), wtsDomainName)
		if userName != "" {
			account := userName
			if domainName != "" {
				account = domainName + `\` + userName
			}
			if sid, _, _, err := windows.LookupSID("", account); err == nil && sid != nil {
				if profileDir := lookupWindowsProfileDirBySID(sid.String()); profileDir != "" {
					return filepath.Join(profileDir, "AppData", "Local")
				}
			}
		}
	}
	return ""
}

func queryWTSSessionString(server uintptr, sessionID uint32, infoClass uint32) string {
	var buf *uint16
	var bytesReturned uint32
	r1, _, _ := procWTSQuerySessionInformationW.Call(
		server,
		uintptr(sessionID),
		uintptr(infoClass),
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if r1 == 0 || buf == nil {
		return ""
	}
	defer procWTSFreeMemory.Call(uintptr(unsafe.Pointer(buf)))
	if bytesReturned < 2 {
		return ""
	}
	return strings.TrimSpace(windows.UTF16PtrToString(buf))
}

func lookupWindowsProfileDirBySID(sidStr string) string {
	trimmed := strings.TrimSpace(sidStr)
	if trimmed == "" {
		return ""
	}
	subkey := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\` + trimmed
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, subkey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	val, _, err := k.GetStringValue("ProfileImagePath")
	if err != nil {
		return ""
	}
	expanded, err := registry.ExpandString(val)
	if err == nil && strings.TrimSpace(expanded) != "" {
		val = expanded
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return ""
	}
	if err := CheckNotReparsePoint(val); err != nil {
		return ""
	}
	if info, err := os.Stat(val); err != nil || !info.IsDir() {
		return ""
	}
	return val
}

// IsWindowsProcessAlive reports whether pid currently refers to a running Windows process.
func IsWindowsProcessAlive(pid int) bool {
	return windowsProcessAliveFn(pid)
}

func parseWebViewRunDirPID(name string) (int, bool) {
	if !strings.HasPrefix(name, "run-") {
		return 0, false
	}
	rest := strings.TrimPrefix(name, "run-")
	parts := strings.SplitN(rest, "-", 2)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return 0, false
	}
	pid, err := strconv.Atoi(parts[0])
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

type winFileBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
	_              uint32
}

func sameWindowsFileID(a, b windows.ByHandleFileInformation) bool {
	return a.VolumeSerialNumber == b.VolumeSerialNumber &&
		a.FileIndexHigh == b.FileIndexHigh &&
		a.FileIndexLow == b.FileIndexLow
}

func openWebViewPinnedHandle(path string, access uint32) (windows.Handle, windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, info, err
	}
	// Deliberately omit FILE_SHARE_DELETE so neither this directory/file nor any active
	// ancestor directory can be renamed or swapped for a junction/symlink while held open.
	h, err := windows.CreateFile(
		ptr,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, info, err
	}
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, info, &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", path),
			Cause:   ErrReparsePoint,
		}
	}
	return h, info, nil
}

func deleteWebViewVerifiedByHandle(path string, expected windows.ByHandleFileInformation) error {
	canWriteAttr := true
	h, info, err := openWebViewPinnedHandle(path, windows.DELETE|windows.FILE_READ_ATTRIBUTES|windows.FILE_WRITE_ATTRIBUTES)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		if errors.Is(err, ErrReparsePoint) {
			return err
		}
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			canWriteAttr = false
			h, info, err = openWebViewPinnedHandle(path, windows.DELETE|windows.FILE_READ_ATTRIBUTES)
			if err != nil {
				if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
					return nil
				}
				return err
			}
		} else {
			return err
		}
	}
	defer windows.CloseHandle(h)

	if !sameWindowsFileID(info, expected) {
		return &EnvironmentError{
			Message: fmt.Sprintf("路径 %s 在清理期间发生对象替换，已中止删除。", path),
			Cause:   ErrReparsePoint,
		}
	}
	// Clear FILE_ATTRIBUTE_READONLY directly on the verified handle (never os.Chmod by path),
	// and never mutate attributes on multi-link regular files.
	if info.FileAttributes&windows.FILE_ATTRIBUTE_READONLY != 0 && canWriteAttr &&
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || info.NumberOfLinks <= 1) {
		newAttrs := info.FileAttributes &^ windows.FILE_ATTRIBUTE_READONLY
		if newAttrs == 0 {
			newAttrs = windows.FILE_ATTRIBUTE_NORMAL
		}
		basic := winFileBasicInfo{FileAttributes: newAttrs}
		_ = windows.SetFileInformationByHandle(
			h,
			windows.FileBasicInfo,
			(*byte)(unsafe.Pointer(&basic)),
			uint32(unsafe.Sizeof(basic)),
		)
	}
	var disp byte = 1
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &disp, 1)
}

func removeWebViewSubtreeSafe(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	if err := CheckNotReparsePoint(abs); err != nil {
		return err
	}
	return removeWebViewEntrySafe(abs, true)
}

func removeWebViewEntrySafe(path string, verifyAncestors bool) error {
	// Pin the directory/file handle without FILE_SHARE_DELETE for the duration of traversal so
	// concurrent rename/junction swap of this node or any ancestor in the chain is impossible.
	h, info, err := openWebViewPinnedHandle(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return err
	}
	if verifyAncestors {
		if ancErr := CheckNotReparsePoint(path); ancErr != nil {
			_ = windows.CloseHandle(h)
			return ancErr
		}
	}

	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return deleteWebViewVerifiedByHandle(path, info)
	}

	entries, readErr := os.ReadDir(path)
	if readErr != nil {
		_ = windows.CloseHandle(h)
		if errors.Is(readErr, fs.ErrNotExist) {
			return nil
		}
		return readErr
	}

	var firstErr error
	for _, entry := range entries {
		child := filepath.Join(path, entry.Name())
		if childErr := removeWebViewEntrySafe(child, false); childErr != nil {
			if errors.Is(childErr, ErrReparsePoint) {
				_ = windows.CloseHandle(h)
				return childErr
			}
			if firstErr == nil {
				firstErr = childErr
			}
		}
	}
	_ = windows.CloseHandle(h)
	if firstErr != nil {
		return firstErr
	}
	return deleteWebViewVerifiedByHandle(path, info)
}

func removeWebViewSubtreeWithRetry(abs string) bool {
	if strings.TrimSpace(abs) == "" {
		return false
	}
	if err := CheckNotReparsePoint(abs); err != nil {
		return false
	}
	if _, err := os.Lstat(abs); errors.Is(err, fs.ErrNotExist) {
		return false
	}

	for attempt := 0; attempt <= len(webViewCleanupBackoffs); attempt++ {
		err := removeWebViewSubtreeSafe(abs)
		if err == nil {
			return true
		}
		if errors.Is(err, ErrReparsePoint) {
			return false
		}
		if _, statErr := os.Lstat(abs); errors.Is(statErr, fs.ErrNotExist) {
			return true
		}
		if attempt < len(webViewCleanupBackoffs) {
			time.Sleep(webViewCleanupBackoffs[attempt])
		}
	}
	_, err := os.Lstat(abs)
	return errors.Is(err, fs.ErrNotExist)
}

// SafeRemoveWindowsSubtree removes a Windows file or directory tree using top-down
// handle-pinned traversal (FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT
// without FILE_SHARE_DELETE), rejecting any reparse point without crossing it and
// never invoking path-based os.Chmod during retries.
func SafeRemoveWindowsSubtree(path string) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	if err := CheckNotReparsePoint(abs); err != nil {
		return err
	}
	if _, err := os.Lstat(abs); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var lastErr error
	for attempt := 0; attempt <= len(webViewCleanupBackoffs); attempt++ {
		lastErr = removeWebViewSubtreeSafe(abs)
		if lastErr == nil {
			return nil
		}
		if errors.Is(lastErr, ErrReparsePoint) {
			return lastErr
		}
		if _, statErr := os.Lstat(abs); errors.Is(statErr, fs.ErrNotExist) {
			return nil
		}
		if attempt < len(webViewCleanupBackoffs) {
			time.Sleep(webViewCleanupBackoffs[attempt])
		}
	}
	if _, statErr := os.Lstat(abs); errors.Is(statErr, fs.ErrNotExist) {
		return nil
	}
	return lastErr
}

func pruneEmptyWebViewParents(abs string) []string {
	var steps []string
	parent := filepath.Dir(abs)
	if IsManagedBrandParentDir(parent) {
		if removed, _ := RemoveDirIfEmpty(parent); removed {
			steps = append(steps, "已清理空用户缓存目录："+parent)
		}
		return steps
	}
	grandParent := filepath.Dir(parent)
	if IsManagedBrandParentDir(grandParent) {
		_, _ = RemoveDirIfEmpty(parent)
		if removed, _ := RemoveDirIfEmpty(grandParent); removed {
			steps = append(steps, "已清理空用户缓存目录："+grandParent)
		}
	}
	return steps
}

func sweepStaleWebViewLeafDir(leafBase string) (bool, error) {
	removed, _, err := sweepStaleWebViewLeafDirWithOptions(leafBase, "", false)
	return removed, err
}

func sweepStaleWebViewLeafDirWithOptions(leafBase string, excludeRunDir string, withRetry bool) (removedAny bool, hasLiveSibling bool, err error) {
	if strings.TrimSpace(leafBase) == "" {
		return false, false, nil
	}
	if err := CheckNotReparsePoint(leafBase); err != nil {
		return false, false, err
	}
	h, info, err := openWebViewPinnedHandle(leafBase, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return false, false, nil
		}
		return false, false, err
	}
	defer windows.CloseHandle(h)

	if err := CheckNotReparsePoint(leafBase); err != nil {
		return false, false, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return false, false, &EnvironmentError{Message: fmt.Sprintf("WebView2 缓存路径不是目录：%s", leafBase)}
	}

	excludeKey := ""
	if trimmedEx := strings.TrimSpace(excludeRunDir); trimmedEx != "" {
		if absEx, aerr := filepath.Abs(trimmedEx); aerr == nil {
			excludeKey = strings.ToLower(filepath.Clean(absEx))
		}
	}

	entries, err := os.ReadDir(leafBase)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, false, nil
		}
		return false, false, err
	}
	for _, entry := range entries {
		name := entry.Name()
		child := filepath.Join(leafBase, name)
		rp, rpErr := IsReparsePoint(child)
		if rpErr != nil {
			return removedAny, hasLiveSibling, rpErr
		}
		if rp {
			return removedAny, hasLiveSibling, &EnvironmentError{
				Message: fmt.Sprintf("路径 %s 包含符号链接或重解析点，已拒绝访问。", child),
				Cause:   ErrReparsePoint,
			}
		}
		pid, ok := parseWebViewRunDirPID(name)
		if !ok {
			continue
		}
		if excludeKey != "" && strings.EqualFold(filepath.Clean(child), excludeKey) {
			// Caller's own still-closing run directory: never treat as a live sibling.
			continue
		}
		if windowsProcessAliveFn(pid) {
			hasLiveSibling = true
			continue
		}
		if withRetry {
			if removeWebViewSubtreeWithRetry(child) {
				removedAny = true
			}
		} else {
			if rmErr := removeWebViewSubtreeSafe(child); errors.Is(rmErr, ErrReparsePoint) {
				return removedAny, hasLiveSibling, rmErr
			}
			if _, statErr := os.Lstat(child); errors.Is(statErr, fs.ErrNotExist) {
				removedAny = true
			}
		}
	}
	return removedAny, hasLiveSibling, nil
}

// PrepareWindowsWebViewRunDir prepares an isolated per-launch WebView2 user-data directory under
// %LOCALAPPDATA%\EnterpriseVPN\<leafName>\run-<pid>-<rand> when override is empty, sweeping stale
// dead-PID run directories while preserving live siblings.
// On both elevated and non-elevated runs, applies a protected (no-inheritance) WebView2-compatible
// DACL granting Administrators, SYSTEM, and the current token user SID so de-elevated msedgewebview2.exe
// can read/write EBWebView while blocking other users/groups. Returns ("", false) on reparse or lock failure.
func PrepareWindowsWebViewRunDir(leafName, override string) (runDir string, managed bool) {
	if custom := strings.TrimSpace(override); custom != "" {
		absCustom, err := filepath.Abs(custom)
		if err != nil {
			return "", false
		}
		if err := CheckNotReparsePoint(absCustom); err != nil {
			return "", false
		}
		resolvedCustom, err := EnsureSafeDir(absCustom)
		if err != nil {
			return "", false
		}
		if err := CheckNotReparsePoint(resolvedCustom); err != nil {
			return "", false
		}
		if err := webViewLockDirFn(resolvedCustom); err != nil {
			return "", false
		}
		return resolvedCustom, false
	}
	leaf := strings.TrimSpace(leafName)
	if leaf == "" {
		leaf = "webview2"
	}
	if filepath.Base(leaf) != leaf || leaf == "." || leaf == ".." {
		return "", false
	}
	base := strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	if base == "" {
		base = os.TempDir()
	}
	brandDir := filepath.Join(base, "EnterpriseVPN")
	leafBase := filepath.Join(brandDir, leaf)
	if err := CheckNotReparsePoint(brandDir); err != nil {
		return "", false
	}
	if err := CheckNotReparsePoint(leafBase); err != nil {
		return "", false
	}
	if _, err := sweepStaleWebViewLeafDir(leafBase); err != nil {
		return "", false
	}

	var rb [4]byte
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	if _, err := rand.Read(rb[:]); err == nil {
		suffix = hex.EncodeToString(rb[:])
	}
	runDir = filepath.Join(leafBase, fmt.Sprintf("run-%d-%s", os.Getpid(), suffix))
	if err := CheckNotReparsePoint(runDir); err != nil {
		return "", false
	}
	resolvedRunDir, err := EnsureSafeDir(runDir)
	if err != nil {
		return "", false
	}
	if err := CheckNotReparsePoint(resolvedRunDir); err != nil {
		return "", false
	}
	if err := webViewLockDirFn(resolvedRunDir); err != nil {
		_ = removeWebViewSubtreeSafe(resolvedRunDir)
		return "", false
	}
	return resolvedRunDir, true
}

// CleanupWindowsWebViewRunDir cleans up a per-launch WebView2 run directory with short retry
// backoff (skipping still-locked files cleanly without scheduling reboot deletion), then prunes
// empty webview2-* and EnterpriseVPN parent directories while preserving sibling directories.
func CleanupWindowsWebViewRunDir(runDir string) {
	trimmed := strings.TrimSpace(runDir)
	if trimmed == "" {
		return
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return
	}
	if err := CheckNotReparsePoint(abs); err != nil {
		return
	}
	_ = removeWebViewSubtreeWithRetry(abs)
	_ = pruneEmptyWebViewParents(abs)
}

// SweepAndPruneWindowsWebViewLeafDir removes currentRunDir (if provided and distinct from leafDir),
// sweeps stale dead-PID run-<pid>-* directories inside leafDir while preserving any live sibling,
// and prunes leafDir and its managed EnterpriseVPN parent only when empty.
func SweepAndPruneWindowsWebViewLeafDir(leafDir, currentRunDir string) []string {
	return sweepAndPruneWindowsWebViewLeafDirWithOptions(leafDir, currentRunDir, false)
}

func sweepAndPruneWindowsWebViewLeafDirWithOptions(leafDir, currentRunDir string, withRetry bool) []string {
	var steps []string

	var absLeaf string
	if trimmedLeaf := strings.TrimSpace(leafDir); trimmedLeaf != "" {
		if abs, err := filepath.Abs(trimmedLeaf); err == nil {
			absLeaf = filepath.Clean(abs)
		}
	}
	leafKey := strings.ToLower(absLeaf)

	var absRun string
	if trimmedRun := strings.TrimSpace(currentRunDir); trimmedRun != "" {
		if abs, err := filepath.Abs(trimmedRun); err == nil {
			absRun = filepath.Clean(abs)
			if strings.ToLower(absRun) != leafKey {
				if err := CheckNotReparsePoint(absRun); err == nil {
					if _, err := os.Lstat(absRun); err == nil {
						if removeWebViewSubtreeWithRetry(absRun) {
							steps = append(steps, "已清理 WebView2 缓存目录："+absRun)
						}
					}
					if absLeaf == "" || !strings.EqualFold(filepath.Clean(filepath.Dir(absRun)), absLeaf) {
						steps = append(steps, pruneEmptyWebViewParents(absRun)...)
					}
				}
			}
		}
	}

	if absLeaf == "" {
		return steps
	}
	if err := CheckNotReparsePoint(absLeaf); err != nil {
		return steps
	}

	if info, err := os.Lstat(absLeaf); err == nil && info.IsDir() {
		removedStale, _, sweepErr := sweepStaleWebViewLeafDirWithOptions(absLeaf, absRun, withRetry)
		if sweepErr != nil {
			return steps
		}
		if removedLeaf, _ := RemoveDirIfEmpty(absLeaf); removedLeaf {
			steps = append(steps, "已清理 WebView2 缓存目录："+absLeaf)
		} else if removedStale {
			steps = append(steps, "已清理过期 WebView2 缓存目录："+absLeaf)
		}
	}

	// Always attempt to prune empty managed parent even if the leaf was already absent.
	parent := filepath.Dir(absLeaf)
	if IsManagedBrandParentDir(parent) {
		if removed, _ := RemoveDirIfEmpty(parent); removed {
			steps = append(steps, "已清理空用户缓存目录："+parent)
		}
	}
	return steps
}

func parseTempBrowserDirPID(name string) (int, bool, bool) {
	var prefix string
	switch {
	case strings.HasPrefix(name, "enterprisevpn-auth-"):
		prefix = "enterprisevpn-auth-"
	case strings.HasPrefix(name, "enterprisevpn-console-browser-"):
		prefix = "enterprisevpn-console-browser-"
	default:
		return 0, false, false
	}
	rest := strings.TrimPrefix(name, prefix)
	dash := strings.IndexByte(rest, '-')
	if dash <= 0 {
		return 0, false, true
	}
	pid, err := strconv.Atoi(rest[:dash])
	if err != nil || pid <= 0 {
		return 0, false, true
	}
	return pid, true, true
}

// SweepWindowsEnterpriseTempBrowserDirs safely cleans dead-PID %TEMP%\enterprisevpn-auth-*
// and %TEMP%\enterprisevpn-console-browser-* directories across current and active console temp roots
// using bounded handle-anchored retries (never scheduling MOVEFILE_DELAY_UNTIL_REBOOT on user-writable dirs).
// When allowSelfPID is true (e.g. during uninstall), fallback browser directories created by the current
// process are also cleaned while live sibling PIDs remain preserved.
func SweepWindowsEnterpriseTempBrowserDirs(allowSelfPID bool, extraTempDirs ...string) []string {
	var bases []string
	seen := map[string]struct{}{}
	addBase := func(dir string) {
		trimmed := strings.TrimSpace(dir)
		if trimmed == "" {
			return
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			return
		}
		key := strings.ToLower(filepath.Clean(abs))
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		bases = append(bases, abs)
	}
	if len(extraTempDirs) > 0 {
		for _, d := range extraTempDirs {
			addBase(d)
		}
	} else {
		addBase(os.TempDir())
		for _, localRoot := range ResolveWindowsLocalAppDataDirs() {
			addBase(filepath.Join(localRoot, "Temp"))
		}
	}

	selfPID := os.Getpid()
	var steps []string
	for _, base := range bases {
		if err := CheckNotReparsePoint(base); err != nil {
			continue
		}
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			pid, hasPID, matched := parseTempBrowserDirPID(entry.Name())
			if !matched || !hasPID {
				continue
			}
			if !(allowSelfPID && pid == selfPID) && windowsProcessAliveFn(pid) {
				continue
			}
			full := filepath.Join(base, entry.Name())
			if err := CheckNotReparsePoint(full); err != nil {
				continue
			}
			if removeWebViewSubtreeWithRetry(full) {
				steps = append(steps, "已清理临时浏览器目录："+full)
			}
		}
	}
	return steps
}

// CleanupWindowsEnterpriseWebViewDirs safely cleans the caller's extraDir (if any) and sweeps
// dead-PID run-<pid>-* entries under the named EnterpriseVPN WebView2 container (e.g. "webview2-console"
// or "webview2-client") across both the current process's and active console user's %LOCALAPPDATA%,
// preserving live sibling run-<pid>-* directories, pruning empty parents, and sweeping dead-PID
// (plus current uninstalling process) temp browser dirs via bounded handle-anchored retries.
func CleanupWindowsEnterpriseWebViewDirs(leafName string, extraDir string) []string {
	var steps []string
	leaf := strings.TrimSpace(leafName)

	var leafDirs []string
	leafKeySet := map[string]struct{}{}
	if leaf != "" {
		for _, localRoot := range ResolveWindowsLocalAppDataDirs() {
			cand, err := filepath.Abs(filepath.Join(localRoot, "EnterpriseVPN", leaf))
			if err != nil {
				continue
			}
			cand = filepath.Clean(cand)
			key := strings.ToLower(cand)
			if _, ok := leafKeySet[key]; ok {
				continue
			}
			leafKeySet[key] = struct{}{}
			leafDirs = append(leafDirs, cand)
		}
	}

	sweptLeaves := map[string]struct{}{}
	if trimmedExtra := strings.TrimSpace(extraDir); trimmedExtra != "" {
		if absExtra, err := filepath.Abs(trimmedExtra); err == nil {
			absExtra = filepath.Clean(absExtra)
			extraKey := strings.ToLower(absExtra)
			_, isResolvedLeaf := leafKeySet[extraKey]
			isManagedLeaf := isResolvedLeaf || (leaf != "" &&
				strings.EqualFold(filepath.Base(absExtra), leaf) &&
				IsManagedBrandParentDir(filepath.Dir(absExtra)))
			parentDir := filepath.Clean(filepath.Dir(absExtra))
			parentKey := strings.ToLower(parentDir)
			_, parentInLeafSet := leafKeySet[parentKey]
			parentIsManagedLeaf := parentInLeafSet || (leaf != "" &&
				strings.EqualFold(filepath.Base(parentDir), leaf) &&
				IsManagedBrandParentDir(filepath.Dir(parentDir)))

			if isManagedLeaf {
				sweptLeaves[extraKey] = struct{}{}
				steps = append(steps, sweepAndPruneWindowsWebViewLeafDirWithOptions(absExtra, "", true)...)
			} else if parentIsManagedLeaf {
				sweptLeaves[parentKey] = struct{}{}
				steps = append(steps, sweepAndPruneWindowsWebViewLeafDirWithOptions(parentDir, absExtra, true)...)
			} else if err := CheckNotReparsePoint(absExtra); err == nil {
				if _, err := os.Lstat(absExtra); err == nil {
					if removeWebViewSubtreeWithRetry(absExtra) {
						steps = append(steps, "已清理 WebView2 缓存目录："+absExtra)
					}
				}
				steps = append(steps, pruneEmptyWebViewParents(absExtra)...)
			}
		}
	}

	for _, leafDir := range leafDirs {
		key := strings.ToLower(leafDir)
		if _, ok := sweptLeaves[key]; ok {
			continue
		}
		sweptLeaves[key] = struct{}{}
		steps = append(steps, sweepAndPruneWindowsWebViewLeafDirWithOptions(leafDir, "", true)...)
	}
	steps = append(steps, SweepWindowsEnterpriseTempBrowserDirs(true)...)
	return steps
}

// CleanupWindowsServerWebViewDirs safely cleans extraDir and sweeps stale entries under
// %LOCALAPPDATA%\EnterpriseVPN\webview2-console across both the current account and the
// active console interactive user while preserving live sibling console instances.
func CleanupWindowsServerWebViewDirs(extraDir string) []string {
	return CleanupWindowsEnterpriseWebViewDirs("webview2-console", extraDir)
}

// RemoveOrRetireBinary removes a managed binary or retires it to a same-directory .old-* sibling on Windows if locked by the running process.
func RemoveOrRetireBinary(path string) error {
	return RemoveOrRetireWindowsBinary(path)
}

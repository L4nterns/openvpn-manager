//go:build linux || darwin

package unixdesktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// ConsoleOwnerUID returns the non-root UID currently owning /dev/console (macOS GUI login user).
func ConsoleOwnerUID() (uint32, bool) {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil || st.Uid == 0 {
		return 0, false
	}
	return st.Uid, true
}

// ResolveDesktopUserWith resolves the originating non-root desktop user when running elevated.
// Requires explicit PKEXEC_UID / SUDO_UID / SUDO_USER attribution; never falls back to
// /dev/console ownership so a root session cannot hand an authenticated admin URL to another
// local console user.
func ResolveDesktopUserWith(
	_ string,
	envLookup func(string) string,
	_ func() (uint32, bool),
	lookupID func(string) (*user.User, error),
	lookupName func(string) (*user.User, error),
) *user.User {
	if envLookup == nil {
		envLookup = os.Getenv
	}
	if lookupID == nil {
		lookupID = user.LookupId
	}
	if lookupName == nil {
		lookupName = user.Lookup
	}
	if pkUID := strings.TrimSpace(envLookup("PKEXEC_UID")); pkUID != "" && pkUID != "0" {
		if u, err := lookupID(pkUID); err == nil && u != nil && u.Uid != "0" && u.Username != "root" {
			return u
		}
	}
	if sudoUID := strings.TrimSpace(envLookup("SUDO_UID")); sudoUID != "" && sudoUID != "0" {
		if u, err := lookupID(sudoUID); err == nil && u != nil && u.Uid != "0" && u.Username != "root" {
			return u
		}
	}
	if su := strings.TrimSpace(envLookup("SUDO_USER")); su != "" && su != "root" {
		if u, err := lookupName(su); err == nil && u != nil && u.Uid != "0" && u.Username != "root" {
			return u
		}
	}
	return nil
}

// ResolveDesktopUser resolves the non-root desktop user for the current Unix OS.
func ResolveDesktopUser(envLookup func(string) string) *user.User {
	return ResolveDesktopUserWith(runtime.GOOS, envLookup, ConsoleOwnerUID, user.LookupId, user.Lookup)
}

// ApplyDroppedCredential configures cmd to drop privileges via syscall.Credential to target.
func ApplyDroppedCredential(cmd *exec.Cmd, target *user.User) bool {
	if cmd == nil || target == nil {
		return false
	}
	uid, err1 := strconv.ParseUint(target.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(target.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return false
	}
	var groups []uint32
	if gids, err := target.GroupIds(); err == nil {
		for _, gs := range gids {
			if gv, gerr := strconv.ParseUint(gs, 10, 32); gerr == nil {
				groups = append(groups, uint32(gv))
			}
		}
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uint32(uid),
			Gid:    uint32(gid),
			Groups: groups,
		},
	}
	env := make([]string, 0, len(os.Environ())+4)
	for _, kv := range os.Environ() {
		// Drop root session/runtime environment variables so the de-elevated browser
		// does not fail trying to access root-owned XDG/DBus/TMPDIR paths.
		if strings.HasPrefix(kv, "HOME=") ||
			strings.HasPrefix(kv, "USER=") ||
			strings.HasPrefix(kv, "LOGNAME=") ||
			strings.HasPrefix(kv, "XDG_RUNTIME_DIR=") ||
			strings.HasPrefix(kv, "DBUS_SESSION_BUS_ADDRESS=") ||
			strings.HasPrefix(kv, "TMPDIR=") ||
			strings.HasPrefix(kv, "XAUTHORITY=") {
			continue
		}
		env = append(env, kv)
	}
	if target.HomeDir != "" {
		env = append(env, "HOME="+target.HomeDir)
		cmd.Dir = target.HomeDir
	}
	if target.Username != "" {
		env = append(env, "USER="+target.Username, "LOGNAME="+target.Username)
	}
	if runtime.GOOS == "linux" {
		runDir := fmt.Sprintf("/run/user/%d", uid)
		if info, serr := os.Lstat(runDir); serr == nil && info.IsDir() {
			if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil && st.Uid == uint32(uid) {
				env = append(env, "XDG_RUNTIME_DIR="+runDir)
			}
		}
	}
	cmd.Env = env
	return true
}

// BuildDesktopCmd prepares a desktop browser command. When runningAsRoot is true it fails closed
// unless privileges can be dropped to a validated non-root targetUser.
func BuildDesktopCmd(ctx context.Context, runningAsRoot bool, targetUser *user.User, bin string, args ...string) (*exec.Cmd, bool) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if runningAsRoot {
		if !ApplyDroppedCredential(cmd, targetUser) {
			return nil, false
		}
	}
	return cmd, true
}

// ParseTargetUserIDs validates and parses the non-root UID/GID of targetUser.
func ParseTargetUserIDs(targetUser *user.User) (int, int, error) {
	if targetUser == nil {
		return 0, 0, errors.New("未解析到受信任的非 root 桌面用户")
	}
	uid, err1 := strconv.ParseUint(targetUser.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(targetUser.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return 0, 0, errors.New("目标桌面用户 UID/GID 无效")
	}
	return int(uid), int(gid), nil
}

// HasDesktopDisplay reports whether a local graphical desktop session is available.
func HasDesktopDisplay() bool {
	if runtime.GOOS == "darwin" {
		if strings.TrimSpace(os.Getenv("SSH_CONNECTION")) != "" ||
			strings.TrimSpace(os.Getenv("SSH_TTY")) != "" ||
			strings.TrimSpace(os.Getenv("SSH_CLIENT")) != "" {
			return false
		}
		if uid, ok := ConsoleOwnerUID(); ok && uid > 0 {
			return true
		}
		return false
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// FindChromiumBrowser locates an installed Chromium-family browser executable on Linux/macOS.
func FindChromiumBrowser() string {
	if runtime.GOOS == "darwin" {
		candidates := []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
		for _, bin := range candidates {
			if info, err := os.Stat(bin); err == nil && info.Mode().IsRegular() {
				return bin
			}
		}
		return ""
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}

// IsValidSnapPackageName validates a strict Snap package name (lowercase alphanumeric and internal hyphens).
func IsValidSnapPackageName(name string) bool {
	if len(name) == 0 || len(name) > 40 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			continue
		}
		if c == '-' && i > 0 && i < len(name)-1 {
			continue
		}
		return false
	}
	return true
}

// ExtractSnapNameFromPath extracts the Snap package name from /snap/... or /var/lib/snapd/snap/... paths.
func ExtractSnapNameFromPath(raw string) string {
	cleaned := path.Clean(strings.TrimSpace(raw))
	for _, prefix := range []string{"/snap/", "/var/lib/snapd/snap/"} {
		if !strings.HasPrefix(cleaned, prefix) {
			continue
		}
		rest := strings.TrimPrefix(cleaned, prefix)
		parts := strings.Split(rest, "/")
		if len(parts) == 0 {
			return ""
		}
		if parts[0] == "bin" {
			if len(parts) < 2 || parts[1] == "" {
				return ""
			}
			cmd := parts[1]
			if dot := strings.IndexByte(cmd, '.'); dot > 0 {
				cmd = cmd[:dot]
			}
			if IsValidSnapPackageName(cmd) {
				return cmd
			}
			return ""
		}
		if IsValidSnapPackageName(parts[0]) {
			return parts[0]
		}
		return ""
	}
	return ""
}

// SnapWrapperCandidateName maps well-known Ubuntu Snap wrapper binary names to their Snap package name.
func SnapWrapperCandidateName(binPath string) string {
	switch strings.ToLower(filepath.Base(strings.TrimSpace(binPath))) {
	case "chromium", "chromium-browser":
		return "chromium"
	case "firefox":
		return "firefox"
	case "brave", "brave-browser":
		return "brave"
	case "opera":
		return "opera"
	default:
		return ""
	}
}

func readSmallRegularFileHead(p string, maxBytes int64) []byte {
	info, err := os.Stat(p)
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil
	}
	return buf
}

func readRegularFileNoFollowBounded(p string, maxBytes int64) []byte {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil
	}
	return buf
}

// DetectLinuxSnapBrowserWith determines whether browserBin refers to a Snap-confined Linux browser.
func DetectLinuxSnapBrowserWith(
	goos, browserBin, homeDir string,
	evalSymlinks func(string) (string, error),
	statFn func(string) (os.FileInfo, error),
	readHead func(string) []byte,
) string {
	if goos != "linux" {
		return ""
	}
	bin := strings.TrimSpace(browserBin)
	if bin == "" {
		return ""
	}
	if name := ExtractSnapNameFromPath(bin); name != "" {
		return name
	}
	realBin := bin
	if evalSymlinks != nil {
		if resolved, err := evalSymlinks(bin); err == nil && strings.TrimSpace(resolved) != "" {
			realBin = resolved
		}
	}
	if name := ExtractSnapNameFromPath(realBin); name != "" {
		return name
	}
	cand := SnapWrapperCandidateName(bin)
	if cand == "" {
		cand = SnapWrapperCandidateName(realBin)
	}
	if cand == "" {
		return ""
	}
	if path.Clean(realBin) == "/usr/bin/snap" {
		return cand
	}
	if strings.TrimSpace(homeDir) != "" && statFn != nil {
		if info, err := statFn(filepath.Join(homeDir, "snap", cand, "common")); err == nil && info.IsDir() {
			return cand
		}
	}
	if readHead != nil {
		head := readHead(realBin)
		if bytes.HasPrefix(head, []byte("#!")) &&
			(bytes.Contains(head, []byte("/snap/")) ||
				bytes.Contains(head, []byte("snap run")) ||
				bytes.Contains(head, []byte("snapd"))) {
			return cand
		}
	}
	return ""
}

// DetectLinuxSnapBrowser detects whether browserBin is a Snap-confined browser on Linux.
func DetectLinuxSnapBrowser(browserBin, homeDir string) string {
	return DetectLinuxSnapBrowserWith(
		runtime.GOOS,
		browserBin,
		homeDir,
		filepath.EvalSymlinks,
		os.Stat,
		func(p string) []byte { return readSmallRegularFileHead(p, 4096) },
	)
}

// ParseMimeAppsDefaultBrowser parses mimeapps.list content and returns the default browser desktop ID.
func ParseMimeAppsDefaultBrowser(content string) string {
	var (
		section  string
		defaults = make(map[string]string)
		added    = make(map[string]string)
	)
	for _, rawLine := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section != "Default Applications" && section != "Added Associations" {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if val == "" {
			continue
		}
		first := ""
		for _, item := range strings.Split(val, ";") {
			item = strings.TrimSpace(item)
			if item != "" {
				first = item
				break
			}
		}
		if first == "" {
			continue
		}
		if section == "Default Applications" {
			if _, exists := defaults[key]; !exists {
				defaults[key] = first
			}
		} else if _, exists := added[key]; !exists {
			added[key] = first
		}
	}
	for _, m := range []map[string]string{defaults, added} {
		for _, mimeKey := range []string{"x-scheme-handler/https", "x-scheme-handler/http", "text/html"} {
			if v := m[mimeKey]; v != "" {
				return v
			}
		}
	}
	return ""
}

// ResolveLinuxDefaultBrowserHintWith inspects mimeapps.list and PATH to resolve a Linux default browser binary hint.
func ResolveLinuxDefaultBrowserHintWith(
	homeDir string,
	readFile func(string) []byte,
	statFn func(string) (os.FileInfo, error),
	lookPath func(string) (string, error),
) string {
	mimeCandidates := []string{"/etc/xdg/mimeapps.list", "/usr/share/applications/mimeapps.list"}
	if strings.TrimSpace(homeDir) != "" {
		mimeCandidates = append([]string{filepath.Join(homeDir, ".config", "mimeapps.list")}, mimeCandidates...)
	}
	desktopID := ""
	if readFile != nil {
		for _, cand := range mimeCandidates {
			if raw := readFile(cand); len(raw) > 0 {
				if id := ParseMimeAppsDefaultBrowser(string(raw)); id != "" {
					desktopID = id
					break
				}
			}
		}
	}
	if desktopID != "" {
		lower := strings.ToLower(strings.TrimSpace(desktopID))
		base := strings.TrimSuffix(lower, ".desktop")
		if idx := strings.IndexByte(base, '_'); idx > 0 {
			candSnap := base[:idx]
			if IsValidSnapPackageName(candSnap) && statFn != nil {
				for _, p := range []string{
					filepath.Join("/var/lib/snapd/desktop/applications", desktopID),
					filepath.Join("/snap", candSnap),
					filepath.Join("/var/lib/snapd/snap", candSnap),
					filepath.Join(homeDir, "snap", candSnap, "common"),
				} {
					if _, err := statFn(p); err == nil {
						return "/snap/bin/" + candSnap
					}
				}
			}
		}
		if lookPath != nil {
			var cmdCandidates []string
			switch base {
			case "firefox", "firefox-esr":
				cmdCandidates = []string{"firefox"}
			case "chromium", "chromium-browser":
				cmdCandidates = []string{"chromium", "chromium-browser"}
			case "brave-browser", "brave":
				cmdCandidates = []string{"brave-browser", "brave"}
			case "opera":
				cmdCandidates = []string{"opera"}
			default:
				return ""
			}
			for _, c := range cmdCandidates {
				if p, err := lookPath(c); err == nil && p != "" {
					return p
				}
			}
		}
		return ""
	}
	if lookPath != nil {
		for _, c := range []string{"firefox", "chromium", "chromium-browser", "brave-browser"} {
			if p, err := lookPath(c); err == nil && p != "" {
				return p
			}
		}
	}
	return ""
}

// ResolveTargetHomeDir resolves the home directory of the desktop user.
func ResolveTargetHomeDir(runningAsRoot bool, targetUser *user.User) string {
	if runningAsRoot {
		if targetUser == nil {
			return ""
		}
		return strings.TrimSpace(targetUser.HomeDir)
	}
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return strings.TrimSpace(os.Getenv("HOME"))
}

// ResolveLinuxDefaultBrowserHint resolves the default browser hint on Linux for Snap detection.
func ResolveLinuxDefaultBrowserHint(runningAsRoot bool, targetUser *user.User) string {
	if runtime.GOOS != "linux" {
		return ""
	}
	homeDir := ResolveTargetHomeDir(runningAsRoot, targetUser)
	return ResolveLinuxDefaultBrowserHintWith(
		homeDir,
		func(p string) []byte { return readRegularFileNoFollowBounded(p, 64*1024) },
		os.Stat,
		exec.LookPath,
	)
}

// OpenSafeSnapCommonDirFD walks <homeDir>/snap/<snapName>/common exclusively via
// O_NOFOLLOW|O_DIRECTORY descriptors, creating missing segments with unix.Mkdirat and
// returning the verified open FD to common/ so callers can create ephemeral children via
// unix.Mkdirat without any path-based TOCTOU window under euid == 0.
func OpenSafeSnapCommonDirFD(homeDir, snapName string, runningAsRoot bool, targetUID, targetGID int) (string, int, unix.Stat_t, bool) {
	home := strings.TrimSpace(homeDir)
	if home == "" || !filepath.IsAbs(home) || !IsValidSnapPackageName(snapName) {
		return "", -1, unix.Stat_t{}, false
	}
	parentFD, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", -1, unix.Stat_t{}, false
	}
	closeParent := true
	defer func() {
		if closeParent && parentFD >= 0 {
			_ = unix.Close(parentFD)
		}
	}()
	var homeSt unix.Stat_t
	if err := unix.Fstat(parentFD, &homeSt); err != nil || homeSt.Mode&unix.S_IFMT != unix.S_IFDIR {
		return "", -1, unix.Stat_t{}, false
	}
	if runningAsRoot && int(homeSt.Uid) != targetUID {
		return "", -1, unix.Stat_t{}, false
	}

	type segSpec struct {
		name string
		perm uint32
	}
	segs := []segSpec{
		{name: "snap", perm: 0o755},
		{name: snapName, perm: 0o755},
		{name: "common", perm: 0o700},
	}
	var lastSt unix.Stat_t
	for _, seg := range segs {
		childFD, err := unix.Openat(parentFD, seg.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		created := false
		if err != nil {
			if !errors.Is(err, unix.ENOENT) {
				return "", -1, unix.Stat_t{}, false
			}
			if mkErr := unix.Mkdirat(parentFD, seg.name, seg.perm); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				return "", -1, unix.Stat_t{}, false
			}
			created = true
			childFD, err = unix.Openat(parentFD, seg.name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				return "", -1, unix.Stat_t{}, false
			}
		}
		var st unix.Stat_t
		if err := unix.Fstat(childFD, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(childFD)
			return "", -1, unix.Stat_t{}, false
		}
		if runningAsRoot {
			if created && st.Uid == 0 {
				if err := unix.Fchown(childFD, targetUID, targetGID); err != nil {
					_ = unix.Close(childFD)
					return "", -1, unix.Stat_t{}, false
				}
				_ = unix.Fchmod(childFD, seg.perm)
				if err := unix.Fstat(childFD, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != targetUID {
					_ = unix.Close(childFD)
					return "", -1, unix.Stat_t{}, false
				}
			} else if int(st.Uid) != targetUID {
				_ = unix.Close(childFD)
				return "", -1, unix.Stat_t{}, false
			}
		}
		_ = unix.Close(parentFD)
		parentFD = childFD
		lastSt = st
	}
	closeParent = false
	return filepath.Join(home, "snap", snapName, "common"), parentFD, lastSt, true
}

// OpenExistingSnapCommonDirFD opens an already-existing <homeDir>/snap/<snapName>/common directory via O_NOFOLLOW.
func OpenExistingSnapCommonDirFD(homeDir, snapName string, runningAsRoot bool, targetUID int) (int, unix.Stat_t, error) {
	home := strings.TrimSpace(homeDir)
	if home == "" || !filepath.IsAbs(home) || !IsValidSnapPackageName(snapName) {
		return -1, unix.Stat_t{}, errors.New("invalid snap common dir parameters")
	}
	parentFD, err := unix.Open(home, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(parentFD, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || (runningAsRoot && int(st.Uid) != targetUID) {
		_ = unix.Close(parentFD)
		return -1, unix.Stat_t{}, errors.New("snap home dir verification failed")
	}
	for _, seg := range []string{"snap", snapName, "common"} {
		childFD, err := unix.Openat(parentFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		_ = unix.Close(parentFD)
		if err != nil {
			return -1, unix.Stat_t{}, err
		}
		if err := unix.Fstat(childFD, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || (runningAsRoot && int(st.Uid) != targetUID) {
			_ = unix.Close(childFD)
			return -1, unix.Stat_t{}, fmt.Errorf("snap segment %q verification failed", seg)
		}
		parentFD = childFD
	}
	return parentFD, st, nil
}

// OpenAnchoredParentFD re-opens a verified parent directory (Snap common dir or temp dir) via O_NOFOLLOW.
func OpenAnchoredParentFD(parentDir, snapHomeDir, snapName string, runningAsRoot bool, targetUID int) (int, unix.Stat_t, error) {
	if snapHomeDir != "" && snapName != "" {
		return OpenExistingSnapCommonDirFD(snapHomeDir, snapName, runningAsRoot, targetUID)
	}
	fd, err := unix.Open(parentDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, unix.Stat_t{}, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return -1, unix.Stat_t{}, errors.New("parent dir verification failed")
	}
	return fd, st, nil
}

// RemoveDirContentsByFD recursively removes all entries inside dirFD using only FD-anchored
// Openat(O_NOFOLLOW) and Unlinkat calls so symlink swaps can never escape the verified directory.
// Takes ownership of dirFD and closes it before returning.
func RemoveDirContentsByFD(dirFD int, depth int) {
	f := os.NewFile(uintptr(dirFD), "")
	defer f.Close()
	if depth > 64 {
		return
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return
	}
	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		uerr := unix.Unlinkat(dirFD, name, 0)
		if uerr == nil || errors.Is(uerr, unix.ENOENT) {
			continue
		}
		if errors.Is(uerr, unix.EISDIR) || errors.Is(uerr, unix.EPERM) {
			subFD, oerr := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if oerr == nil {
				RemoveDirContentsByFD(subFD, depth+1)
				_ = unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR)
			}
		}
	}
}

// OpenAnchoredTargetBaseFD opens the verified base directory FD (Snap common dir or resolved temp dir)
// and optionally invokes sweepAtFD before returning.
func OpenAnchoredTargetBaseFD(
	runningAsRoot bool,
	targetUser *user.User,
	targetUID, targetGID int,
	browserBin string,
	sweepAtFD func(baseFD int, runningAsRoot bool, targetUID int),
) (baseDir, snapHomeDir, snapName string, baseFD int, baseSt unix.Stat_t, err error) {
	if runtime.GOOS == "linux" {
		homeDir := ResolveTargetHomeDir(runningAsRoot, targetUser)
		if sn := DetectLinuxSnapBrowser(browserBin, homeDir); sn != "" && homeDir != "" {
			if commonDir, fd, st, ok := OpenSafeSnapCommonDirFD(homeDir, sn, runningAsRoot, targetUID, targetGID); ok {
				if sweepAtFD != nil {
					sweepAtFD(fd, runningAsRoot, targetUID)
				}
				return commonDir, homeDir, sn, fd, st, nil
			}
		}
	}
	if runningAsRoot {
		if runtime.GOOS == "darwin" {
			baseDir = "/private/tmp"
		} else {
			baseDir = "/tmp"
		}
	} else {
		baseDir = os.TempDir()
		if resolved, rerr := filepath.EvalSymlinks(baseDir); rerr == nil && resolved != "" {
			baseDir = resolved
		}
	}
	fd, oerr := unix.Open(baseDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if oerr != nil {
		return "", "", "", -1, unix.Stat_t{}, oerr
	}
	var st unix.Stat_t
	if serr := unix.Fstat(fd, &st); serr != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Close(fd)
		return "", "", "", -1, unix.Stat_t{}, errors.New("临时父目录校验失败")
	}
	if sweepAtFD != nil {
		sweepAtFD(fd, runningAsRoot, targetUID)
	}
	return baseDir, "", "", fd, st, nil
}

// MkdiratRandomTemp creates a randomly suffixed 0700 directory anchored at baseFD.
func MkdiratRandomTemp(baseFD int, prefix string) (string, error) {
	for attempt := 0; attempt < 16; attempt++ {
		var rb [8]byte
		if _, err := rand.Read(rb[:]); err != nil {
			return "", err
		}
		cand := prefix + hex.EncodeToString(rb[:])
		if err := unix.Mkdirat(baseFD, cand, 0o700); err != nil {
			if errors.Is(err, unix.EEXIST) {
				continue
			}
			return "", err
		}
		return cand, nil
	}
	return "", errors.New("创建临时目录失败（随机名称冲突超限）")
}

// UnlinkCreatedDirAt removes leafName under baseFD only if it is still a real directory matching wantDev/wantIno (or euid).
func UnlinkCreatedDirAt(baseFD int, leafName string, wantDev, wantIno uint64, hasIno bool) {
	var st unix.Stat_t
	if err := unix.Fstatat(baseFD, leafName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return
	}
	if hasIno {
		if uint64(st.Dev) != wantDev || uint64(st.Ino) != wantIno {
			return
		}
	} else if int(st.Uid) != os.Geteuid() {
		return
	}
	_ = unix.Unlinkat(baseFD, leafName, unix.AT_REMOVEDIR)
}

// FilePathToURL converts an absolute local file path into an RFC 8089 file:// URL.
func FilePathToURL(absPath string) string {
	slash := filepath.ToSlash(absPath)
	if !strings.HasPrefix(slash, "/") {
		slash = "/" + slash
	}
	return (&url.URL{
		Scheme: "file",
		Path:   slash,
	}).String()
}

// CreateBrowserProfileDir creates an isolated 0700 browser profile directory with FD-anchored inode-pinned cleanup.
func CreateBrowserProfileDir(
	prefix string,
	runningAsRoot bool,
	targetUser *user.User,
	browserBin string,
	sweepAtFD func(baseFD int, runningAsRoot bool, targetUID int),
) (string, func(), error) {
	var targetUID, targetGID int
	if runningAsRoot {
		var err error
		targetUID, targetGID, err = ParseTargetUserIDs(targetUser)
		if err != nil {
			return "", nil, err
		}
	}

	parentDir, snapHomeDir, snapName, baseFD, parentSt, err := OpenAnchoredTargetBaseFD(runningAsRoot, targetUser, targetUID, targetGID, browserBin, sweepAtFD)
	if err != nil {
		return "", nil, err
	}
	defer unix.Close(baseFD)

	parentDev := uint64(parentSt.Dev)
	parentIno := uint64(parentSt.Ino)

	leafName, err := MkdiratRandomTemp(baseFD, fmt.Sprintf("%s%d-", prefix, os.Getpid()))
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Join(parentDir, leafName)

	dirFD, err := unix.Openat(baseFD, leafName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		UnlinkCreatedDirAt(baseFD, leafName, 0, 0, false)
		return "", nil, err
	}

	var dirSt unix.Stat_t
	if err := unix.Fstat(dirFD, &dirSt); err != nil || dirSt.Mode&unix.S_IFMT != unix.S_IFDIR || int(dirSt.Uid) != os.Geteuid() {
		_ = unix.Close(dirFD)
		UnlinkCreatedDirAt(baseFD, leafName, 0, 0, false)
		return "", nil, errors.New("临时浏览器配置目录校验失败")
	}
	dirDev := uint64(dirSt.Dev)
	dirIno := uint64(dirSt.Ino)

	if err := unix.Fchmod(dirFD, 0o700); err != nil {
		_ = unix.Close(dirFD)
		UnlinkCreatedDirAt(baseFD, leafName, dirDev, dirIno, true)
		return "", nil, err
	}
	if runningAsRoot {
		if err := unix.Fchown(dirFD, targetUID, targetGID); err != nil {
			_ = unix.Close(dirFD)
			UnlinkCreatedDirAt(baseFD, leafName, dirDev, dirIno, true)
			return "", nil, err
		}
	}
	// Keep dirFD open (O_CLOEXEC) until cleanup runs so the kernel cannot recycle
	// dirIno on filesystems such as Linux ext4 if the directory is unlinked and
	// recreated at the same path before cleanup executes.
	pinnedDirFD := dirFD
	releasePinnedDirFD := func() {
		if pinnedDirFD >= 0 {
			_ = unix.Close(pinnedDirFD)
			pinnedDirFD = -1
		}
	}

	cleanupAnchored := func() {
		defer releasePinnedDirFD()

		pFD, pSt, pErr := OpenAnchoredParentFD(parentDir, snapHomeDir, snapName, runningAsRoot, targetUID)
		if pErr != nil {
			return
		}
		defer unix.Close(pFD)
		if uint64(pSt.Dev) != parentDev || uint64(pSt.Ino) != parentIno {
			return
		}
		dFD, dErr := unix.Openat(pFD, leafName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if dErr != nil {
			return
		}
		var dSt unix.Stat_t
		if err := unix.Fstat(dFD, &dSt); err != nil || dSt.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(dSt.Dev) != dirDev || uint64(dSt.Ino) != dirIno {
			_ = unix.Close(dFD)
			return
		}
		RemoveDirContentsByFD(dFD, 0)
		var finalSt unix.Stat_t
		if err := unix.Fstatat(pFD, leafName, &finalSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
			finalSt.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(finalSt.Dev) != dirDev || uint64(finalSt.Ino) != dirIno {
			return
		}
		_ = unix.Unlinkat(pFD, leafName, unix.AT_REMOVEDIR)
	}

	var once sync.Once
	cleanup := func() {
		once.Do(cleanupAnchored)
	}
	return dir, cleanup, nil
}

// CreateAuthRedirectFile creates a 0700 directory containing a 0600 launch.html redirector with
// FD-anchored, inode-pinned cleanup and returns its file:// URL.
func CreateAuthRedirectFile(
	prefix string,
	htmlBytes []byte,
	runningAsRoot bool,
	targetUser *user.User,
	browserBin string,
	sweepAtFD func(baseFD int, runningAsRoot bool, targetUID int),
) (string, func(), error) {
	var targetUID, targetGID int
	if runningAsRoot {
		var err error
		targetUID, targetGID, err = ParseTargetUserIDs(targetUser)
		if err != nil {
			return "", nil, err
		}
	}

	parentDir, snapHomeDir, snapName, baseFD, parentSt, err := OpenAnchoredTargetBaseFD(runningAsRoot, targetUser, targetUID, targetGID, browserBin, sweepAtFD)
	if err != nil {
		return "", nil, err
	}
	defer unix.Close(baseFD)

	parentDev := uint64(parentSt.Dev)
	parentIno := uint64(parentSt.Ino)

	leafName, err := MkdiratRandomTemp(baseFD, fmt.Sprintf("%s%d-", prefix, os.Getpid()))
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Join(parentDir, leafName)

	dirFD, err := unix.Openat(baseFD, leafName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		UnlinkCreatedDirAt(baseFD, leafName, 0, 0, false)
		return "", nil, err
	}

	var dirSt unix.Stat_t
	if err := unix.Fstat(dirFD, &dirSt); err != nil || dirSt.Mode&unix.S_IFMT != unix.S_IFDIR || int(dirSt.Uid) != os.Geteuid() {
		_ = unix.Close(dirFD)
		UnlinkCreatedDirAt(baseFD, leafName, 0, 0, false)
		return "", nil, errors.New("临时认证跳转目录校验失败")
	}
	dirDev := uint64(dirSt.Dev)
	dirIno := uint64(dirSt.Ino)

	var fileDev, fileIno uint64
	success := false
	defer func() {
		if success {
			return
		}
		if fileIno != 0 {
			var fSt unix.Stat_t
			if ferr := unix.Fstatat(dirFD, "launch.html", &fSt, unix.AT_SYMLINK_NOFOLLOW); ferr == nil &&
				fSt.Mode&unix.S_IFMT == unix.S_IFREG &&
				uint64(fSt.Dev) == fileDev && uint64(fSt.Ino) == fileIno {
				_ = unix.Unlinkat(dirFD, "launch.html", 0)
			}
		}
		_ = unix.Close(dirFD)
		UnlinkCreatedDirAt(baseFD, leafName, dirDev, dirIno, true)
	}()

	if err := unix.Fchmod(dirFD, 0o700); err != nil {
		return "", nil, err
	}

	filePath := filepath.Join(dir, "launch.html")
	fileFD, err := unix.Openat(dirFD, "launch.html", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return "", nil, err
	}
	var fileSt unix.Stat_t
	if err := unix.Fstat(fileFD, &fileSt); err != nil || fileSt.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fileFD)
		var fSt unix.Stat_t
		if ferr := unix.Fstatat(dirFD, "launch.html", &fSt, unix.AT_SYMLINK_NOFOLLOW); ferr == nil &&
			fSt.Mode&unix.S_IFMT == unix.S_IFREG && int(fSt.Uid) == os.Geteuid() {
			_ = unix.Unlinkat(dirFD, "launch.html", 0)
		}
		return "", nil, errors.New("临时认证跳转文件校验失败")
	}
	fileDev = uint64(fileSt.Dev)
	fileIno = uint64(fileSt.Ino)

	f := os.NewFile(uintptr(fileFD), filePath)
	if _, err := f.Write(htmlBytes); err != nil {
		_ = f.Close()
		return "", nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return "", nil, err
	}
	if runningAsRoot {
		if err := f.Chown(targetUID, targetGID); err != nil {
			_ = f.Close()
			return "", nil, err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		return "", nil, err
	}
	if runningAsRoot {
		if err := unix.Fchown(dirFD, targetUID, targetGID); err != nil {
			return "", nil, err
		}
	}

	pinnedDirFD := dirFD
	releasePinnedDirFD := func() {
		if pinnedDirFD >= 0 {
			_ = unix.Close(pinnedDirFD)
			pinnedDirFD = -1
		}
	}

	cleanupAnchored := func() {
		defer releasePinnedDirFD()

		pFD, pSt, pErr := OpenAnchoredParentFD(parentDir, snapHomeDir, snapName, runningAsRoot, targetUID)
		if pErr != nil {
			return
		}
		defer unix.Close(pFD)
		if uint64(pSt.Dev) != parentDev || uint64(pSt.Ino) != parentIno {
			return
		}
		dFD, dErr := unix.Openat(pFD, leafName, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if dErr != nil {
			return
		}
		var dSt unix.Stat_t
		if err := unix.Fstat(dFD, &dSt); err != nil || dSt.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(dSt.Dev) != dirDev || uint64(dSt.Ino) != dirIno {
			_ = unix.Close(dFD)
			return
		}
		if fileIno != 0 {
			var fSt unix.Stat_t
			if ferr := unix.Fstatat(dFD, "launch.html", &fSt, unix.AT_SYMLINK_NOFOLLOW); ferr == nil &&
				fSt.Mode&unix.S_IFMT == unix.S_IFREG &&
				uint64(fSt.Dev) == fileDev && uint64(fSt.Ino) == fileIno {
				_ = unix.Unlinkat(dFD, "launch.html", 0)
			}
		}
		_ = unix.Close(dFD)
		var finalSt unix.Stat_t
		if err := unix.Fstatat(pFD, leafName, &finalSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
			finalSt.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(finalSt.Dev) != dirDev || uint64(finalSt.Ino) != dirIno {
			return
		}
		_ = unix.Unlinkat(pFD, leafName, unix.AT_REMOVEDIR)
	}

	var once sync.Once
	cleanup := func() {
		once.Do(cleanupAnchored)
	}
	success = true
	return FilePathToURL(filePath), cleanup, nil
}

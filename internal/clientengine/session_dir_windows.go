//go:build windows

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
)

const (
	sessionPIDFileName      = "session.pid"
	windowsStillActiveCode  = 259
	staleSessionGracePeriod = time.Minute
)

func defaultSessionTempBaseDir() string {
	if isCurrentProcessElevated() {
		return filepath.Join(infra.ResolveWindowsProgramDataDir(), "EnterpriseVPN", "sessions")
	}
	return filepath.Join(DefaultVaultDir(), "sessions")
}

func currentUserSIDString() string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || u == nil || u.User.Sid == nil {
		return ""
	}
	return u.User.Sid.String()
}

func buildPrivateSessionDirACLArgs(dir string, elevated bool, curSID string) []string {
	grants := []string{
		"*S-1-5-32-544:(OI)(CI)F",
		"*S-1-5-18:(OI)(CI)F",
	}
	// When elevated under UAC split-token, granting the personal user SID would allow
	// Medium-IL processes of the same user to read mgmt.pw or tamper with runtime.ovpn.
	// Restrict elevated session dirs strictly to Administrators + SYSTEM.
	if !elevated {
		trimmedSID := strings.TrimSpace(curSID)
		if trimmedSID != "" &&
			!strings.EqualFold(trimmedSID, "S-1-5-32-544") &&
			!strings.EqualFold(trimmedSID, "S-1-5-18") {
			grants = append(grants, "*"+trimmedSID+":(OI)(CI)F")
		}
	}
	args := []string{dir, "/L", "/inheritance:r", "/grant:r"}
	args = append(args, grants...)
	return args
}

func lockPrivateSessionDirACLWithElevation(ctx context.Context, dir string, elevated bool, curSID string, runCmd func(context.Context, string, ...string) ([]byte, int, error)) error {
	if runCmd == nil || isDefaultWindowsCmdRunner(runCmd) {
		var err error
		if elevated {
			err = infra.LockPrivateDirDirect(dir)
		} else {
			err = infra.LockPrivateUserDirDirect(dir)
		}
		if err != nil {
			return fmt.Errorf("锁定会话临时目录受保护 DACL 失败: %w", err)
		}
		return nil
	}
	icaclsExe := resolveSystem32Exe("icacls.exe")
	args := buildPrivateSessionDirACLArgs(dir, elevated, curSID)
	out, code, err := runCmd(ctx, icaclsExe, args...)
	if err != nil || code != 0 {
		return fmt.Errorf("锁定会话临时目录 ACL 失败 (exit=%d): %s", code, strings.TrimSpace(string(out)))
	}
	return nil
}

func lockPrivateSessionDirACL(ctx context.Context, dir string, runCmd func(context.Context, string, ...string) ([]byte, int, error)) error {
	elevated := isCurrentProcessElevated()
	curSID := ""
	if !elevated {
		curSID = currentUserSIDString()
	}
	return lockPrivateSessionDirACLWithElevation(ctx, dir, elevated, curSID, runCmd)
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)
	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil {
		return true
	}
	return exitCode == windowsStillActiveCode
}

func cleanupEmptyWindowsSessionAncestors(rootDir string) {
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return
	}
	cleanRoot := filepath.Clean(trimmed)
	if !strings.EqualFold(filepath.Base(cleanRoot), "sessions") {
		return
	}
	if !removeDirIfEmptyWindows(cleanRoot) {
		return
	}
	parent := filepath.Dir(cleanRoot)
	parentBase := filepath.Base(parent)
	if strings.EqualFold(parentBase, "EnterpriseVPN") {
		removeDirIfEmptyWindows(parent)
		return
	}
	if strings.EqualFold(parentBase, "client") && removeDirIfEmptyWindows(parent) {
		grand := filepath.Dir(parent)
		if strings.EqualFold(filepath.Base(grand), "EnterpriseVPN") {
			removeDirIfEmptyWindows(grand)
		}
	}
}

func safeRemoveFlatSessionDirOnly(dir string) {
	if isRP, err := hasReparsePoint(dir); err != nil || isRP {
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		child := filepath.Join(dir, entry.Name())
		if isRP, err := hasReparsePoint(child); err != nil || isRP {
			return
		}
		if entry.IsDir() {
			continue
		}
		_ = os.Remove(child)
	}
	_ = os.Remove(dir)
}

// safeRemoveFlatSessionDir removes only direct non-reparse files inside dir and then dir itself,
// also pruning an empty sessions\ container and empty EnterpriseVPN brand parent directory.
func safeRemoveFlatSessionDir(dir string) {
	safeRemoveFlatSessionDirOnly(dir)
	cleanupEmptyWindowsSessionAncestors(filepath.Dir(dir))
}

// CleanupStaleSessionDirs safely removes leftover ovpn-sess-* directories from dead processes,
// stale .tunnel-holder-*.tmp files, and orphaned tunnel-holder.json when no mutex holder is alive,
// and prunes an empty managed sessions\ container and EnterpriseVPN parent when applicable.
func CleanupStaleSessionDirs(baseDir string) {
	cleanupStaleSessionDirs(baseDir, true)
}

func cleanupStaleSessionDirs(baseDir string, pruneEmptyRoot bool) {
	trimmedBase := strings.TrimSpace(baseDir)
	rootDir := trimmedBase
	if rootDir == "" {
		rootDir = defaultSessionTempBaseDir()
	}
	if err := ensureNoReparseInChain(rootDir); err != nil {
		return
	}
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		return
	}
	hasOrphanHolder := false
	for _, entry := range entries {
		name := entry.Name()
		full := filepath.Join(rootDir, name)
		if !entry.IsDir() {
			lower := strings.ToLower(name)
			if strings.HasSuffix(lower, ".tmp") && (strings.HasPrefix(lower, ".tunnel-holder-") || strings.HasPrefix(lower, ".ovpn-")) {
				if isRP, rerr := hasReparsePoint(full); rerr == nil && !isRP {
					_ = os.Remove(full)
				}
				continue
			}
			if strings.EqualFold(name, "tunnel-holder.json") {
				hasOrphanHolder = true
			}
			continue
		}
		if !strings.HasPrefix(name, "ovpn-sess-") {
			continue
		}
		if isRP, err := hasReparsePoint(full); err != nil || isRP {
			continue
		}
		pidPath := filepath.Join(full, sessionPIDFileName)
		if isRP, err := hasReparsePoint(pidPath); err == nil && !isRP {
			if raw, rerr := os.ReadFile(pidPath); rerr == nil {
				pid, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
				if convErr == nil && pid > 0 {
					if isProcessAlive(pid) {
						continue
					}
					safeRemoveFlatSessionDirOnly(full)
					continue
				}
			}
		}
		if info, ierr := entry.Info(); ierr == nil && time.Since(info.ModTime()) >= staleSessionGracePeriod {
			safeRemoveFlatSessionDirOnly(full)
		}
	}
	if hasOrphanHolder {
		holderPath := filepath.Join(rootDir, "tunnel-holder.json")
		probeArg := trimmedBase
		if strings.EqualFold(filepath.Clean(rootDir), filepath.Clean(defaultSessionTempBaseDir())) {
			probeArg = ""
		}
		if busy, _ := ProbeTunnelLock(probeArg); !busy {
			cur := readWindowsTunnelHolder(holderPath)
			if cur.PID == 0 || !isProcessAlive(cur.PID) {
				if isRP, rerr := hasReparsePoint(holderPath); rerr == nil && !isRP {
					_ = os.Remove(holderPath)
				}
			}
		}
	}
	if pruneEmptyRoot {
		cleanupEmptyWindowsSessionAncestors(rootDir)
	}
}

type windowsSessionDirHooks struct {
	isElevatedFn       func() bool
	defaultBaseDirFn   func() string
	isUserProfileFn    func(path string) bool
	ensureTrustedDirFn func(dir string, allowReplaceNonEmpty bool) error
	ensureAdminOwnerFn func(target string) error
	runCmdFn           func(ctx context.Context, name string, args ...string) ([]byte, int, error)
}

func defaultWindowsSessionDirHooks() windowsSessionDirHooks {
	return windowsSessionDirHooks{
		isElevatedFn:       isCurrentProcessElevated,
		defaultBaseDirFn:   defaultSessionTempBaseDir,
		isUserProfileFn:    infra.IsUnderUserProfile,
		ensureTrustedDirFn: infra.EnsureTrustedWindowsSystemDir,
		ensureAdminOwnerFn: EnsureAdminOwnershipWindows,
		runCmdFn:           runWindowsCommand,
	}
}

func isUnderEnterpriseVPNRoot(path string) bool {
	abs, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return false
	}
	cur := filepath.Clean(abs)
	for {
		if strings.EqualFold(filepath.Base(cur), "EnterpriseVPN") {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func prepareSessionDir(ctx context.Context, baseDir string) (string, error) {
	return prepareSessionDirWithHooks(ctx, baseDir, defaultWindowsSessionDirHooks())
}

func prepareSessionDirWithHooks(ctx context.Context, baseDir string, hooks windowsSessionDirHooks) (string, error) {
	if hooks.isElevatedFn == nil {
		hooks.isElevatedFn = isCurrentProcessElevated
	}
	if hooks.defaultBaseDirFn == nil {
		hooks.defaultBaseDirFn = defaultSessionTempBaseDir
	}
	if hooks.isUserProfileFn == nil {
		hooks.isUserProfileFn = infra.IsUnderUserProfile
	}
	if hooks.ensureTrustedDirFn == nil {
		hooks.ensureTrustedDirFn = infra.EnsureTrustedWindowsSystemDir
	}
	if hooks.ensureAdminOwnerFn == nil {
		hooks.ensureAdminOwnerFn = EnsureAdminOwnershipWindows
	}
	if hooks.runCmdFn == nil {
		hooks.runCmdFn = runWindowsCommand
	}

	rootDir := strings.TrimSpace(baseDir)
	usingDefault := rootDir == ""
	if usingDefault {
		rootDir = hooks.defaultBaseDirFn()
	}
	if err := ensureNoReparseInChain(rootDir); err != nil {
		return "", fmt.Errorf("会话临时父目录不安全: %w", err)
	}
	elevated := hooks.isElevatedFn()
	if elevated && isUnderEnterpriseVPNRoot(rootDir) && !hooks.isUserProfileFn(rootDir) {
		if err := hooks.ensureTrustedDirFn(rootDir, false); err != nil {
			return "", fmt.Errorf("校验或创建会话临时父目录失败: %w", err)
		}
	} else {
		if err := os.MkdirAll(rootDir, 0o700); err != nil {
			return "", fmt.Errorf("创建会话临时父目录失败: %w", err)
		}
	}
	if err := ensureNoReparseInChain(rootDir); err != nil {
		return "", fmt.Errorf("会话临时父目录不安全: %w", err)
	}

	curSID := ""
	if !elevated {
		curSID = currentUserSIDString()
	}

	if usingDefault {
		// Lock EnterpriseVPN parent if under ProgramData and elevated, plus lock sessions container.
		if elevated {
			if err := lockWindowsEnterpriseParentACL(ctx, rootDir, hooks.ensureAdminOwnerFn, hooks.runCmdFn); err != nil {
				return "", err
			}
			if err := hooks.ensureAdminOwnerFn(rootDir); err != nil {
				return "", err
			}
		}
		if err := lockPrivateSessionDirACLWithElevation(ctx, rootDir, elevated, curSID, hooks.runCmdFn); err != nil {
			return "", err
		}
	}

	cleanupStaleSessionDirs(rootDir, false)

	sessDir, err := os.MkdirTemp(rootDir, "ovpn-sess-*")
	if err != nil {
		return "", fmt.Errorf("创建临时运行目录失败: %w", err)
	}
	if isRP, err := hasReparsePoint(sessDir); err != nil || isRP {
		safeRemoveFlatSessionDir(sessDir)
		return "", fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, sessDir)
	}
	if elevated {
		if err := hooks.ensureAdminOwnerFn(sessDir); err != nil {
			safeRemoveFlatSessionDir(sessDir)
			return "", err
		}
	}
	if err := lockPrivateSessionDirACLWithElevation(ctx, sessDir, elevated, curSID, hooks.runCmdFn); err != nil {
		safeRemoveFlatSessionDir(sessDir)
		return "", err
	}
	if isRP, err := hasReparsePoint(sessDir); err != nil || isRP {
		safeRemoveFlatSessionDir(sessDir)
		return "", fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, sessDir)
	}
	_, _ = writeSessionSecretFile(sessDir, sessionPIDFileName, []byte(strconv.Itoa(os.Getpid())+"\n"))
	return sessDir, nil
}

func writeSessionSecretFile(sessDir, fileName string, data []byte) (string, error) {
	if isRP, err := hasReparsePoint(sessDir); err != nil {
		return "", err
	} else if isRP {
		return "", fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, sessDir)
	}
	dst := filepath.Join(sessDir, fileName)
	if isRP, err := hasReparsePoint(dst); err != nil {
		return "", err
	} else if isRP {
		return "", fmt.Errorf("%w: %s", ErrUnsafeRuntimePath, dst)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(dst)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(dst)
		return "", err
	}
	return dst, nil
}

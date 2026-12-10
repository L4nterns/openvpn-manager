//go:build linux

package clientengine

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// RunAsDesktopUserFS executes fn with Linux thread-level filesystem credentials
// temporarily dropped to owner.UID/owner.GID via setfsgid/setfsuid whenever
// the current process has euid == 0 and owner targets a non-root user.
func RunAsDesktopUserFS(owner *DesktopVaultOwner, fn func() error) error {
	if fn == nil {
		return nil
	}
	if os.Geteuid() != 0 || owner == nil || owner.UID <= 0 {
		return fn()
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	_, _, _ = unix.Syscall(unix.SYS_SETFSGID, uintptr(owner.GID), 0, 0)
	curGID, _, _ := unix.Syscall(unix.SYS_SETFSGID, ^uintptr(0), 0, 0)
	if int(curGID) != owner.GID {
		_, _, _ = unix.Syscall(unix.SYS_SETFSGID, 0, 0, 0)
		return fmt.Errorf("%w: 无法切换文件系统 GID 至 %d（实际 %d）", ErrVaultUnsafePath, owner.GID, curGID)
	}

	_, _, _ = unix.Syscall(unix.SYS_SETFSUID, uintptr(owner.UID), 0, 0)
	curUID, _, _ := unix.Syscall(unix.SYS_SETFSUID, ^uintptr(0), 0, 0)
	if int(curUID) != owner.UID {
		_, _, _ = unix.Syscall(unix.SYS_SETFSUID, 0, 0, 0)
		_, _, _ = unix.Syscall(unix.SYS_SETFSGID, 0, 0, 0)
		return fmt.Errorf("%w: 无法切换文件系统 UID 至 %d（实际 %d）", ErrVaultUnsafePath, owner.UID, curUID)
	}

	defer func() {
		_, _, _ = unix.Syscall(unix.SYS_SETFSUID, 0, 0, 0)
		_, _, _ = unix.Syscall(unix.SYS_SETFSGID, 0, 0, 0)
	}()

	return fn()
}

// ResolveDesktopVaultOwner resolves the originating desktop user when running elevated
// via pkexec or sudo. PKEXEC_UID (set directly by polkit) takes precedence over SUDO_USER.
func ResolveDesktopVaultOwner(euid int, envLookup func(string) string) *DesktopVaultOwner {
	if euid != 0 {
		return nil
	}
	if envLookup == nil {
		envLookup = os.Getenv
	}
	var candidate *user.User
	if pkUID := strings.TrimSpace(envLookup("PKEXEC_UID")); pkUID != "" && pkUID != "0" {
		if u, err := user.LookupId(pkUID); err == nil && u != nil && u.Uid != "0" {
			candidate = u
		}
	}
	if candidate == nil {
		if su := strings.TrimSpace(envLookup("SUDO_USER")); su != "" && su != "root" {
			if u, err := user.Lookup(su); err == nil && u != nil && u.Uid != "0" {
				candidate = u
			}
		}
	}
	if candidate == nil {
		return nil
	}
	uid, err1 := strconv.Atoi(candidate.Uid)
	gid, err2 := strconv.Atoi(candidate.Gid)
	if err1 != nil || err2 != nil || uid <= 0 {
		return nil
	}
	if !isSafeUserHomeDir(candidate.HomeDir, uid, gid) {
		return nil
	}
	return &DesktopVaultOwner{
		Username: candidate.Username,
		UID:      uid,
		GID:      gid,
		HomeDir:  filepath.Clean(candidate.HomeDir),
	}
}

func resolveDefaultVaultDir(euid int, envLookup func(string) string) string {
	if envLookup == nil {
		envLookup = os.Getenv
	}
	if owner := ResolveDesktopVaultOwner(euid, envLookup); owner != nil {
		return filepath.Join(owner.HomeDir, ".config", "enterprise-vpn", "client")
	}
	if xdg := strings.TrimSpace(envLookup("XDG_CONFIG_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(filepath.Clean(xdg), "enterprise-vpn", "client")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "enterprise-vpn", "client")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".config", "enterprise-vpn", "client")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("enterprise-vpn-uid-%d", euid), "client")
}

func normalizeUnixAnchoredPath(absPath string) string {
	return filepath.Clean(absPath)
}

//go:build darwin

package clientengine

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

var darwinConsoleUIDFn = readDarwinConsoleUID

func readDarwinConsoleUID() (int, bool) {
	info, err := os.Stat("/dev/console")
	if err != nil {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil || st.Uid == 0 {
		return 0, false
	}
	return int(st.Uid), true
}

// RunAsDesktopUserFS executes fn directly on macOS (which has no Linux SYS_SETFSUID).
// Root-level safety is enforced via dirfd-anchored OpenAnchoredUnixDir(O_NOFOLLOW),
// O_CREAT|O_EXCL|O_NOFOLLOW temp files, Fchown(fd, uid, gid), and Fchmod(fd, 0600).
func RunAsDesktopUserFS(_ *DesktopVaultOwner, fn func() error) error {
	if fn == nil {
		return nil
	}
	return fn()
}

// ResolveDesktopVaultOwner resolves the originating desktop user on macOS when running
// elevated via sudo or osascript (which explicitly injects SUDO_UID).
// Priority: SUDO_UID > SUDO_USER.
// When running as root without SUDO_UID/SUDO_USER (e.g., root SSH, su -, or MDM/LaunchDaemon),
// returns nil so root strictly stays in its own directory and never reads or writes a console user's Vault.
func ResolveDesktopVaultOwner(euid int, envLookup func(string) string) *DesktopVaultOwner {
	if euid != 0 {
		return nil
	}
	if envLookup == nil {
		envLookup = os.Getenv
	}
	var candidate *user.User
	if sudoUID := strings.TrimSpace(envLookup("SUDO_UID")); sudoUID != "" && sudoUID != "0" {
		if u, err := user.LookupId(sudoUID); err == nil && u != nil && u.Uid != "0" {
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
		return filepath.Join(owner.HomeDir, "Library", "Application Support", "EnterpriseVPN", "client")
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		return filepath.Join(cfgDir, "EnterpriseVPN", "client")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Library", "Application Support", "EnterpriseVPN", "client")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("enterprise-vpn-uid-%d", euid), "client")
}

// normalizeUnixAnchoredPath canonicalizes Apple's immutable root-owned system symlinks
// (/var -> private/var, /tmp -> private/tmp, /etc -> private/etc) so dirfd-anchored
// O_NOFOLLOW traversal works cleanly for paths under /var/folders (e.g. t.TempDir())
// while still rejecting any non-system symlink anywhere in the filesystem.
func normalizeUnixAnchoredPath(absPath string) string {
	clean := filepath.Clean(absPath)
	type rootMap struct {
		prefix string
		target string
	}
	for _, m := range []rootMap{
		{prefix: "/var", target: "private/var"},
		{prefix: "/tmp", target: "private/tmp"},
		{prefix: "/etc", target: "private/etc"},
	} {
		if clean != m.prefix && !strings.HasPrefix(clean, m.prefix+"/") {
			continue
		}
		linfo, err := os.Lstat(m.prefix)
		if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
			return clean
		}
		st, ok := linfo.Sys().(*syscall.Stat_t)
		if !ok || st == nil || st.Uid != 0 {
			return clean
		}
		linkTarget, err := os.Readlink(m.prefix)
		if err != nil || (linkTarget != m.target && linkTarget != "/"+m.target) {
			return clean
		}
		return "/" + m.target + strings.TrimPrefix(clean, m.prefix)
	}
	return clean
}

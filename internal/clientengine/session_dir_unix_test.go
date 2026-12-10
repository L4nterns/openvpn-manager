//go:build linux || darwin

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUnixPrepareSessionDirSucceedsOnFreshEmptyRoots(t *testing.T) {
	ctx := context.Background()

	// 1. Fresh empty .../enterprise-vpn/run root without any tunnel.lock file.
	tmp := t.TempDir()
	brandDir := filepath.Join(tmp, "enterprise-vpn")
	runRoot := filepath.Join(brandDir, "run")

	sessDir, err := prepareSessionDir(ctx, runRoot)
	if err != nil {
		t.Fatalf("prepareSessionDir failed on fresh empty run root: %v", err)
	}
	if _, err := os.Stat(sessDir); err != nil {
		t.Fatalf("expected session dir %s to exist: %v", sessDir, err)
	}
	pidRaw, err := os.ReadFile(filepath.Join(sessDir, sessionPIDFileName))
	if err != nil || strings.TrimSpace(string(pidRaw)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("unexpected session.pid: raw=%q err=%v", string(pidRaw), err)
	}
	safeRemoveFlatSessionDir(sessDir)
	if _, err := os.Lstat(runRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty run root pruned after safeRemoveFlatSessionDir, err=%v", err)
	}

	// 2. Fresh empty .../enterprise-vpn-sess-12345 root without any lock file.
	userSessRoot := filepath.Join(tmp, "enterprise-vpn-sess-12345")
	sessDir2, err := prepareSessionDir(ctx, userSessRoot)
	if err != nil {
		t.Fatalf("prepareSessionDir failed on fresh enterprise-vpn-sess-* root: %v", err)
	}
	if _, err := os.Stat(sessDir2); err != nil {
		t.Fatalf("expected session dir %s to exist: %v", sessDir2, err)
	}
	safeRemoveFlatSessionDir(sessDir2)
	if _, err := os.Lstat(userSessRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty user session root pruned, err=%v", err)
	}

	// 3. Root containing ONLY a stale dead-PID session dir (no lock file):
	//    prepareSessionDir sweeps dead dir without unlinking the open rootFD before Mkdirat.
	staleDir := filepath.Join(runRoot, "ovpn-sess-deadbeef")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, sessionPIDFileName), []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sessDir3, err := prepareSessionDir(ctx, runRoot)
	if err != nil {
		t.Fatalf("prepareSessionDir failed when sweeping sole stale session dir: %v", err)
	}
	defer safeRemoveFlatSessionDir(sessDir3)
	if _, err := os.Lstat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected dead stale dir removed, err=%v", err)
	}
	if _, err := os.Stat(sessDir3); err != nil {
		t.Fatalf("expected new session dir %s to exist: %v", sessDir3, err)
	}
}

func TestUnixCleanupStaleSessionDirsRemovesUnlockedTunnelLockAndPrunesRoot(t *testing.T) {
	tmp := t.TempDir()
	brandDir := filepath.Join(tmp, "enterprise-vpn")
	runRoot := filepath.Join(brandDir, "run")
	if err := os.MkdirAll(runRoot, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Stale unlocked tunnel.lock is removed and empty run/ + enterprise-vpn/ parents are pruned.
	lockPath := filepath.Join(runRoot, "tunnel.lock")
	if err := os.WriteFile(lockPath, []byte(`{"pid":999999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupStaleSessionDirs(runRoot)
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected unlocked stale tunnel.lock removed, err=%v", err)
	}
	if _, err := os.Lstat(runRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty run dir pruned after stale lock removal, err=%v", err)
	}
	if _, err := os.Lstat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty enterprise-vpn parent pruned, err=%v", err)
	}

	// 2. Actively flocked tunnel.lock MUST be preserved (along with runRoot).
	if err := os.MkdirAll(runRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		t.Fatal(err)
	}
	CleanupStaleSessionDirs(runRoot)
	if _, err := os.Lstat(lockPath); err != nil {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
		t.Fatalf("active flocked tunnel.lock MUST NOT be removed: %v", err)
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	_ = f.Close()

	CleanupStaleSessionDirs(runRoot)
	if _, err := os.Lstat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected runRoot and brandDir pruned once flock released, err=%v", err)
	}
}

func TestUnixTunnelLockUnifiedPathSymlinkAndPIDVerification(t *testing.T) {
	// 1. Non-root default tunnel lock path is unified inside /tmp/enterprise-vpn-sess-<uid>/tunnel.lock.
	if os.Geteuid() != 0 {
		got := resolveUnixTunnelLockPath("")
		want := filepath.Join("/tmp", fmt.Sprintf("enterprise-vpn-sess-%d", os.Geteuid()), "tunnel.lock")
		if got != want {
			t.Fatalf("resolveUnixTunnelLockPath(\"\") = %q, want %q", got, want)
		}
	}

	// 2. Symlink at tunnel.lock MUST be rejected by AcquireTunnelLock.
	tmp := t.TempDir()
	victim := filepath.Join(tmp, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	lockDir := filepath.Join(tmp, "sess")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(lockDir, "tunnel.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquireTunnelLock(lockDir, TunnelLockHolder{Mode: TunnelModeCLI, PID: os.Getpid()}); !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath on symlink tunnel.lock, got %v", err)
	}
	if raw, err := os.ReadFile(victim); err != nil || string(raw) != "keep" {
		t.Fatalf("victim file was touched: raw=%q err=%v", string(raw), err)
	}

	// 3. signalGracefulProcessStop MUST refuse non-client PIDs and only signal enterprise-vpn-client.
	origReadID := unixReadProcessIdentityFn
	origKill := unixKillFn
	t.Cleanup(func() {
		unixReadProcessIdentityFn = origReadID
		unixKillFn = origKill
	})

	var signaled []int
	unixKillFn = func(pid int, sig syscall.Signal) error {
		if sig != syscall.SIGTERM {
			t.Fatalf("unexpected signal %v", sig)
		}
		signaled = append(signaled, pid)
		return nil
	}

	unixReadProcessIdentityFn = func(int) (string, bool) { return "/usr/bin/vim", true }
	if err := signalGracefulProcessStop(99999); err == nil {
		t.Fatal("expected signalGracefulProcessStop to reject /usr/bin/vim")
	}
	unixReadProcessIdentityFn = func(int) (string, bool) { return "", false }
	if err := signalGracefulProcessStop(99999); err == nil {
		t.Fatal("expected signalGracefulProcessStop to fail safe when process lookup fails")
	}
	if len(signaled) != 0 {
		t.Fatalf("must not signal non-client PIDs, signaled=%v", signaled)
	}

	// parseLinuxProcCmdlineArgv0 ignores enterprise-vpn-client in argv[1].
	if argv0 := parseLinuxProcCmdlineArgv0([]byte("/usr/bin/vim\x00/var/log/enterprise-vpn-client.log\x00")); isEnterpriseVPNClientProcess(argv0) {
		t.Fatalf("argv[1] must not trick process identity check: argv0=%q", argv0)
	}

	unixReadProcessIdentityFn = func(int) (string, bool) {
		return "/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-client-corp", true
	}
	if err := signalGracefulProcessStop(99999); err != nil {
		t.Fatalf("expected signalGracefulProcessStop to allow enterprise-vpn-client, got %v", err)
	}
	if len(signaled) != 1 || signaled[0] != 99999 {
		t.Fatalf("expected SIGTERM sent to 99999, got %v", signaled)
	}

	// 4. CleanupDesktopUserSessionDir cleans unlocked session dir and skips when busy.
	if os.Geteuid() != 0 {
		owner := &DesktopVaultOwner{
			Username: "tester",
			UID:      os.Geteuid(),
			GID:      os.Getegid(),
			HomeDir:  tmp,
		}
		deskSessDir := filepath.Join(tmp, fmt.Sprintf("enterprise-vpn-sess-%d", owner.UID))
		deadSub := filepath.Join(deskSessDir, "ovpn-sess-dead0001")
		if err := os.MkdirAll(deadSub, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(deadSub, sessionPIDFileName), []byte("999999\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(deskSessDir, "tunnel.lock"), []byte(`{"pid":999999}`), 0o600); err != nil {
			t.Fatal(err)
		}
		CleanupDesktopUserSessionDir(owner, deskSessDir)
		if _, err := os.Lstat(deskSessDir); !os.IsNotExist(err) {
			t.Fatalf("expected unlocked desktop session dir removed, err=%v", err)
		}

		// When busy (flocked), CleanupDesktopUserSessionDir MUST preserve it.
		if err := os.MkdirAll(deskSessDir, 0o700); err != nil {
			t.Fatal(err)
		}
		activeLock, err := AcquireTunnelLock(deskSessDir, TunnelLockHolder{Mode: TunnelModeDesktop, PID: os.Getpid()})
		if err != nil {
			t.Fatalf("AcquireTunnelLock: %v", err)
		}
		CleanupDesktopUserSessionDir(owner, deskSessDir)
		if _, err := os.Lstat(filepath.Join(deskSessDir, "tunnel.lock")); err != nil {
			activeLock.Release()
			t.Fatalf("expected active desktop tunnel.lock preserved: %v", err)
		}
		activeLock.Release()
		CleanupDesktopUserSessionDir(owner, deskSessDir)
		if _, err := os.Lstat(deskSessDir); !os.IsNotExist(err) {
			t.Fatalf("expected desktop session dir pruned once lock released, err=%v", err)
		}
	}
}

func TestUnixCleanupStaleSessionDirsForUninstallRemovesFreshPIDLessSession(t *testing.T) {
	tmp := t.TempDir()
	brandDir := filepath.Join(tmp, "enterprise-vpn")
	runRoot := filepath.Join(brandDir, "run")
	freshPIDLess := filepath.Join(runRoot, "ovpn-sess-freshcrash")
	if err := os.MkdirAll(freshPIDLess, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Standard CleanupStaleSessionDirs respects the 60s grace period for PID-less dirs.
	CleanupStaleSessionDirs(runRoot)
	if _, err := os.Stat(freshPIDLess); err != nil {
		t.Fatalf("standard CleanupStaleSessionDirs must preserve fresh (<60s) PID-less session dir: %v", err)
	}

	// 2. When a live tunnel lock IS held, CleanupStaleSessionDirsForUninstall stays conservative.
	activeLock, err := AcquireTunnelLock(runRoot, TunnelLockHolder{Mode: TunnelModeDesktop, PID: os.Getpid()})
	if err != nil {
		t.Fatalf("AcquireTunnelLock: %v", err)
	}
	CleanupStaleSessionDirsForUninstall(runRoot)
	if _, err := os.Stat(freshPIDLess); err != nil {
		activeLock.Release()
		t.Fatalf("CleanupStaleSessionDirsForUninstall must preserve fresh PID-less dir while tunnel lock held: %v", err)
	}
	activeLock.Release()

	// 3. With zero live tunnel holders, CleanupStaleSessionDirsForUninstall immediately cleans fresh PID-less
	//    session dirs and prunes empty run/ + enterprise-vpn/, while still preserving live-PID sessions.
	livePIDDir := filepath.Join(runRoot, "ovpn-sess-livepid")
	if err := os.MkdirAll(livePIDDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(livePIDDir, sessionPIDFileName), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupStaleSessionDirsForUninstall(runRoot)
	if _, err := os.Lstat(freshPIDLess); !os.IsNotExist(err) {
		t.Fatalf("expected fresh PID-less session dir removed by CleanupStaleSessionDirsForUninstall, err=%v", err)
	}
	if _, err := os.Stat(livePIDDir); err != nil {
		t.Fatalf("expected live-PID session dir preserved: %v", err)
	}
	_ = os.RemoveAll(livePIDDir)

	// Re-create fresh PID-less dir alone and confirm run/ + enterprise-vpn/ prune cleanly.
	if err := os.MkdirAll(freshPIDLess, 0o700); err != nil {
		t.Fatal(err)
	}
	CleanupStaleSessionDirsForUninstall(runRoot)
	if _, err := os.Lstat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty run/ and enterprise-vpn/ pruned after immediate uninstall cleanup, err=%v", err)
	}
}

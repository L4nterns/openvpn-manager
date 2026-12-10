//go:build linux || darwin

package clientui

import (
	"errors"
	"net"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/unixdesktop"
)

func TestShouldAutoExitIdleUnixUI(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// Active tunnel must NEVER auto-exit even if browser closed long ago.
	if shouldAutoExitIdleUnixUI(true, true, base, base.Add(time.Second), base.Add(time.Second), time.Time{}, base.Add(time.Hour)) {
		t.Fatalf("active tunnel must never auto-exit")
	}

	// Closing signal followed by grace period triggers exit when idle.
	if shouldAutoExitIdleUnixUI(false, true, base, base.Add(2*time.Second), time.Time{}, time.Time{}, base.Add(4*time.Second)) {
		t.Fatalf("must wait full closing grace period before exiting")
	}
	if !shouldAutoExitIdleUnixUI(false, true, base, base.Add(2*time.Second), time.Time{}, time.Time{}, base.Add(6*time.Second)) {
		t.Fatalf("expected auto-exit after closing grace period")
	}

	// Page reload (new activity after closing signal) cancels auto-exit.
	if shouldAutoExitIdleUnixUI(false, true, base.Add(3*time.Second), base.Add(2*time.Second), time.Time{}, time.Time{}, base.Add(6*time.Second)) {
		t.Fatalf("recent reload activity after closing must cancel auto-exit")
	}

	// Minimized browser throttled to 60s heartbeat must NOT prematurely exit.
	if shouldAutoExitIdleUnixUI(false, true, base, time.Time{}, time.Time{}, time.Time{}, base.Add(65*time.Second)) {
		t.Fatalf("must not auto-exit while browser heartbeat is within 90s throttle window")
	}

	// Stale heartbeat (browser crashed without firing pagehide) triggers exit after stale threshold.
	if !shouldAutoExitIdleUnixUI(false, true, base, time.Time{}, time.Time{}, time.Time{}, base.Add(91*time.Second)) {
		t.Fatalf("expected auto-exit after stale heartbeat duration")
	}
}

func TestUnixUIIdleWatchdogSleepResumeResilience(t *testing.T) {
	base := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	wd := unixUIIdleWatchdog{prevTick: base}

	// Normal 1s tick before laptop sleep: stays alive.
	if wd.Check(false, true, base, time.Time{}, time.Time{}, base.Add(time.Second)) {
		t.Fatal("must not exit on normal tick")
	}

	// Laptop lid closes for 2 minutes (120s > 90s stale threshold & > 10s sleep jump threshold).
	// On resume tick AND subsequent normal ticks while browser wakes up, backend MUST NOT false-exit!
	wakeAt := base.Add(121 * time.Second)
	if wd.Check(false, true, base, time.Time{}, time.Time{}, wakeAt) {
		t.Fatal("laptop sleep/resume jump must reset grace window and NOT false-exit on wake tick")
	}
	if wd.Check(false, true, base, time.Time{}, time.Time{}, wakeAt.Add(1*time.Second)) {
		t.Fatal("must preserve post-resume grace window on subsequent ticks before browser polls")
	}
	if wd.Check(false, true, base, time.Time{}, time.Time{}, wakeAt.Add(30*time.Second)) {
		t.Fatal("must preserve post-resume grace window while background tab waits for 25s poll")
	}

	// If browser actually resumed and polled after wake, backend stays alive indefinitely.
	polledAt := wakeAt.Add(35 * time.Second)
	if wd.Check(false, true, polledAt, time.Time{}, time.Time{}, wakeAt.Add(100*time.Second)) {
		t.Fatal("must stay alive once browser resumes polling after sleep")
	}

	// If browser genuinely died during sleep and NEVER sends another poll for >= 90s AFTER resume,
	// watchdog still exits cleanly after the full post-resume grace window.
	wdDead := unixUIIdleWatchdog{prevTick: base}
	if wdDead.Check(false, true, base, time.Time{}, time.Time{}, wakeAt) {
		t.Fatal("must not exit immediately on wake")
	}
	// Step smoothly in 5s increments (no sleep jump) up to 90s post-resume.
	for dt := 5 * time.Second; dt < 90*time.Second; dt += 5 * time.Second {
		if wdDead.Check(false, true, base, time.Time{}, time.Time{}, wakeAt.Add(dt)) {
			t.Fatalf("premature exit at +%v post-resume", dt)
		}
	}
	if !wdDead.Check(false, true, base, time.Time{}, time.Time{}, wakeAt.Add(90*time.Second)) {
		t.Fatal("expected clean exit after full 90s post-resume stale window with zero browser polls")
	}

	// NTP backward wall-clock step (>10s rollback) must be detected cleanly and NOT false-exit.
	wdRollback := unixUIIdleWatchdog{prevTick: base}
	if wdRollback.Check(false, true, base.Add(-80*time.Second), time.Time{}, time.Time{}, base.Add(-120*time.Second)) {
		t.Fatal("NTP backward wall-clock rollback must reset grace window and NOT false-exit")
	}
}

func TestUnixShortWakeSocketFallbackLinuxAndDarwin(t *testing.T) {
	hash := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	longLockDir := "/home/" + strings.Repeat("verylongusername", 4) + "/.config/enterprise-vpn/client"
	got := instanceWakeSocketPath(longLockDir, hash)
	wantDir := filepath.Join(unixShortWakeSocketBaseDir(), "evpn-u"+strconv.Itoa(os.Geteuid()))
	wantPath := filepath.Join(wantDir, "w-"+hash[:16]+".sock")
	if got != wantPath {
		t.Fatalf("instanceWakeSocketPath(long) = %q, want %q", got, wantPath)
	}
	if len(got) >= 100 {
		t.Fatalf("short wake socket path must be < 100 bytes, got len=%d (%q)", len(got), got)
	}

	// Short lockDir (<100 bytes total) stays directly inside lockDir.
	shortLockDir := "/tmp/evpn-s"
	gotShort := instanceWakeSocketPath(shortLockDir, "abc123")
	wantShort := filepath.Join(shortLockDir, "instance-abc123.sock")
	if gotShort != wantShort {
		t.Fatalf("instanceWakeSocketPath(short) = %q, want %q", gotShort, wantShort)
	}
}

func TestUnixWakeSocketReissuesBootstrapURL(t *testing.T) {
	srv, err := NewServer(ServerOptions{
		Profile: clientengine.LoadedProfile{Bound: false},
		Vault:   clientengine.NewVaultStore(filepath.Join(t.TempDir(), "vault")),
		Engine:  clientengine.NewSessionEngine(clientengine.EngineOptions{TempBaseDir: t.TempDir()}),
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.Start()
	defer srv.Close()

	sockDir := filepath.Join(t.TempDir(), "lockdir")
	if runtime.GOOS == "darwin" && len(filepath.Join(sockDir, "instance-test.sock")) >= 100 {
		shortDir, mkErr := os.MkdirTemp("/private/tmp", "evpn-t*")
		if mkErr != nil {
			t.Fatal(mkErr)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		sockDir = shortDir
	}
	sockPath := filepath.Join(sockDir, "instance-test.sock")
	uid, _, _ := resolveUnixLockIdentity(sockPath)
	ln, err := startUnixWakeListener(sockPath, uid, srv.ReissueBootstrapURL)
	if err != nil {
		t.Fatalf("startUnixWakeListener: %v", err)
	}
	defer func() {
		_ = ln.Close()
		removeUnixWakeSocket(sockPath)
	}()

	wakeURL, err := requestUnixInstanceWakeURL(sockPath)
	if err != nil {
		t.Fatalf("requestUnixInstanceWakeURL: %v", err)
	}
	if !strings.HasPrefix(wakeURL, "http://"+srv.Addr()+"/auth/handshake?token=") {
		t.Fatalf("unexpected wake URL: %q", wakeURL)
	}
}

func TestUnixInstanceLockAndWakeRejectSymlinkAttacks(t *testing.T) {
	tmp := t.TempDir()
	victimDir := filepath.Join(tmp, "victim-dir")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(victimDir, "protected.txt")
	if err := os.WriteFile(victimFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Ancestor symlink -> victim directory must be rejected by acquireUnixInstanceLock.
	evilLinkDir := filepath.Join(tmp, "evil-lock-dir")
	if err := os.Symlink(victimDir, evilLinkDir); err != nil {
		t.Fatal(err)
	}
	if _, _, err := acquireUnixInstanceLock(evilLinkDir, "demo"); !errors.Is(err, clientengine.ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath for symlinked lock dir, got %v", err)
	}

	// Symlinked lock leaf file must be rejected.
	realLockDir := filepath.Join(tmp, "real-lock-dir")
	if err := os.MkdirAll(realLockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimFile, filepath.Join(realLockDir, "instance-demo.lock")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := acquireUnixInstanceLock(realLockDir, "demo"); !errors.Is(err, clientengine.ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath for symlinked lock file, got %v", err)
	}

	// Symlinked wake socket path must be rejected without touching victim file.
	evilSock := filepath.Join(realLockDir, "instance-demo.sock")
	if err := os.Symlink(victimFile, evilSock); err != nil {
		t.Fatal(err)
	}
	if _, err := startUnixWakeListener(evilSock, os.Geteuid(), func() (string, error) { return "http://127.0.0.1:1/a", nil }); !errors.Is(err, clientengine.ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath for symlinked wake socket, got %v", err)
	}
	if raw, err := os.ReadFile(victimFile); err != nil || string(raw) != "secret" {
		t.Fatalf("victim file was modified or deleted: err=%v content=%q", err, string(raw))
	}
}

func TestReleaseUnixInstanceLockRemovesEmptyDirs(t *testing.T) {
	root := t.TempDir()
	brandDir := filepath.Join(root, "enterprise-vpn")
	vaultDir := filepath.Join(brandDir, "client")

	lockFile, alreadyRunning, err := acquireUnixInstanceLock(vaultDir, "abc123")
	if err != nil || alreadyRunning || lockFile == nil {
		t.Fatalf("acquireUnixInstanceLock failed: already=%v err=%v", alreadyRunning, err)
	}
	releaseUnixInstanceLock(vaultDir, "abc123", lockFile)
	if _, err := os.Lstat(filepath.Join(vaultDir, "instance-abc123.lock")); !os.IsNotExist(err) {
		t.Fatalf("expected lock file removed on exit, err=%v", err)
	}
	if _, err := os.Lstat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty enterprise-vpn dir removed on exit, err=%v", err)
	}
}

func TestAcquireUnixInstanceLockVerifiesInodeOnConcurrentRelease(t *testing.T) {
	root := t.TempDir()
	vaultDir := filepath.Join(root, "enterprise-vpn", "client")

	for i := 0; i < 8; i++ {
		f1, already1, err := acquireUnixInstanceLock(vaultDir, "racekey")
		if err != nil || already1 || f1 == nil {
			t.Fatalf("iter %d acquire 1 failed: already=%v err=%v", i, already1, err)
		}
		releaseUnixInstanceLock(vaultDir, "racekey", f1)

		f2, already2, err := acquireUnixInstanceLock(vaultDir, "racekey")
		if err != nil || already2 || f2 == nil {
			t.Fatalf("iter %d acquire 2 failed: already=%v err=%v", i, already2, err)
		}
		// While f2 is held, a third acquirer MUST see alreadyRunning=true.
		f3, already3, err := acquireUnixInstanceLock(vaultDir, "racekey")
		if err != nil || !already3 || f3 != nil {
			releaseUnixInstanceLock(vaultDir, "racekey", f2)
			t.Fatalf("iter %d acquire 3 must see alreadyRunning: already=%v file=%v err=%v", i, already3, f3, err)
		}
		// Verify lock path on disk matches f2's open file inode (never an unlinked orphan).
		lockPath := filepath.Join(vaultDir, "instance-racekey.lock")
		fiPath, err := os.Lstat(lockPath)
		if err != nil {
			releaseUnixInstanceLock(vaultDir, "racekey", f2)
			t.Fatalf("iter %d lockPath missing while held: %v", i, err)
		}
		fiOpen, err := f2.Stat()
		if err != nil || !os.SameFile(fiPath, fiOpen) {
			releaseUnixInstanceLock(vaultDir, "racekey", f2)
			t.Fatalf("iter %d held lock fd does not match on-disk lock inode", i)
		}
		releaseUnixInstanceLock(vaultDir, "racekey", f2)
	}
}

func shortUnixSockTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "sockdir")
	if runtime.GOOS == "darwin" && len(filepath.Join(dir, "instance-swap.sock")) >= 100 {
		shortDir, err := os.MkdirTemp("/private/tmp", "evpn-s*")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(shortDir) })
		return shortDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSecureBoundUnixWakeSocketAnchoredNoFollow(t *testing.T) {
	sockDir := shortUnixSockTestDir(t)
	victimDir := t.TempDir()
	victimFile := filepath.Join(victimDir, "victim.txt")
	if err := os.WriteFile(victimFile, []byte("keep-intact"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victimFile, 0o644); err != nil {
		t.Fatal(err)
	}
	origVictimInfo, err := os.Lstat(victimFile)
	if err != nil {
		t.Fatal(err)
	}
	origVictimSt, ok := origVictimInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("unexpected Stat_t type for victimFile")
	}

	targetUID := os.Geteuid()
	targetGID := os.Getegid()
	if os.Geteuid() == 0 {
		if su := strings.TrimSpace(os.Getenv("SUDO_UID")); su != "" && su != "0" {
			if parsed, perr := strconv.Atoi(su); perr == nil && parsed > 0 {
				targetUID = parsed
			}
		}
		if sg := strings.TrimSpace(os.Getenv("SUDO_GID")); sg != "" && sg != "0" {
			if parsed, perr := strconv.Atoi(sg); perr == nil && parsed > 0 {
				targetGID = parsed
			}
		}
	}

	dirFD, err := clientengine.OpenAnchoredUnixDir(sockDir, os.Geteuid(), os.Getegid(), false, 0o700, 0o077)
	if err != nil {
		t.Fatalf("OpenAnchoredUnixDir: %v", err)
	}
	defer unix.Close(dirFD)

	// Happy path: dirFD-anchored chmod/chown hardens the bound socket and matching unlink removes it.
	goodBase := "instance-good.sock"
	goodPath := filepath.Join(sockDir, goodBase)
	goodLn, err := net.Listen("unix", goodPath)
	if err != nil {
		t.Fatalf("net.Listen(good): %v", err)
	}
	if ul, ok := goodLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	var goodSt unix.Stat_t
	if err := unix.Fstatat(dirFD, goodBase, &goodSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		_ = goodLn.Close()
		t.Fatalf("Fstatat(good): %v", err)
	}
	if err := secureBoundUnixWakeSocket(dirFD, goodBase, goodPath, goodSt, targetUID, targetGID); err != nil {
		_ = goodLn.Close()
		t.Fatalf("secureBoundUnixWakeSocket(good): %v", err)
	}
	var goodAfter unix.Stat_t
	if err := unix.Fstatat(dirFD, goodBase, &goodAfter, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		_ = goodLn.Close()
		t.Fatalf("Fstatat(goodAfter): %v", err)
	}
	if goodAfter.Mode&0o777 != 0o600 {
		_ = goodLn.Close()
		t.Fatalf("expected wake socket mode 0600, got %04o", goodAfter.Mode&0o777)
	}
	if os.Geteuid() == 0 && targetUID > 0 {
		if int(goodAfter.Uid) != targetUID || int(goodAfter.Gid) != targetGID {
			_ = goodLn.Close()
			t.Fatalf("expected wake socket owner %d:%d, got %d:%d", targetUID, targetGID, goodAfter.Uid, goodAfter.Gid)
		}
	}
	_ = goodLn.Close()
	unlinkBoundUnixWakeSocketIfMatch(dirFD, goodBase, goodSt)
	if _, err := os.Lstat(goodPath); !os.IsNotExist(err) {
		t.Fatalf("expected matching wake socket unlinked, err=%v", err)
	}

	// Symlink swap TOCTOU: replacing socket with symlink to victim must fail without chmod/chown/unlinking victim.
	swapBase := "instance-swap.sock"
	swapPath := filepath.Join(sockDir, swapBase)
	swapLn, err := net.Listen("unix", swapPath)
	if err != nil {
		t.Fatalf("net.Listen(swap): %v", err)
	}
	if ul, ok := swapLn.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	var swapSt unix.Stat_t
	if err := unix.Fstatat(dirFD, swapBase, &swapSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		_ = swapLn.Close()
		t.Fatalf("Fstatat(swap): %v", err)
	}
	if err := os.Remove(swapPath); err != nil {
		_ = swapLn.Close()
		t.Fatal(err)
	}
	if err := os.Symlink(victimFile, swapPath); err != nil {
		_ = swapLn.Close()
		t.Fatal(err)
	}
	err = secureBoundUnixWakeSocket(dirFD, swapBase, swapPath, swapSt, targetUID, targetGID)
	_ = swapLn.Close()
	if !errors.Is(err, clientengine.ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath on symlink swap, got %v", err)
	}
	unlinkBoundUnixWakeSocketIfMatch(dirFD, swapBase, swapSt)
	if _, lerr := os.Lstat(swapPath); lerr != nil {
		t.Fatalf("unlinkBoundUnixWakeSocketIfMatch must not unlink swapped symlink: %v", lerr)
	}
	afterVictimInfo, err := os.Lstat(victimFile)
	if err != nil {
		t.Fatalf("victim file disappeared: %v", err)
	}
	if afterVictimInfo.Mode().Perm() != 0o644 {
		t.Fatalf("victim file mode changed via symlink: got %04o", afterVictimInfo.Mode().Perm())
	}
	if afterVictimSt, ok := afterVictimInfo.Sys().(*syscall.Stat_t); ok {
		if afterVictimSt.Uid != origVictimSt.Uid || afterVictimSt.Gid != origVictimSt.Gid {
			t.Fatalf("victim file owner changed via symlink: orig=%d:%d after=%d:%d",
				origVictimSt.Uid, origVictimSt.Gid, afterVictimSt.Uid, afterVictimSt.Gid)
		}
	}
	_ = os.Remove(swapPath)

	// Inode swap: replacing bound socket with a different socket while ln1 is still open
	// must be rejected and not unlinked by stale boundSt.
	inoBase := "instance-ino.sock"
	inoPath := filepath.Join(sockDir, inoBase)
	ln1, err := net.Listen("unix", inoPath)
	if err != nil {
		t.Fatalf("net.Listen(ino1): %v", err)
	}
	if ul, ok := ln1.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	defer ln1.Close()
	var st1 unix.Stat_t
	if err := unix.Fstatat(dirFD, inoBase, &st1, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(inoPath); err != nil {
		t.Fatal(err)
	}
	ln2, err := net.Listen("unix", inoPath)
	if err != nil {
		t.Fatalf("net.Listen(ino2): %v", err)
	}
	if ul, ok := ln2.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	defer func() {
		_ = ln2.Close()
		_ = os.Remove(inoPath)
	}()
	if err := secureBoundUnixWakeSocket(dirFD, inoBase, inoPath, st1, targetUID, targetGID); !errors.Is(err, clientengine.ErrVaultUnsafePath) {
		t.Fatalf("expected ErrVaultUnsafePath on socket inode swap, got %v", err)
	}
	unlinkBoundUnixWakeSocketIfMatch(dirFD, inoBase, st1)
	if _, lerr := os.Lstat(inoPath); lerr != nil {
		t.Fatalf("unlinkBoundUnixWakeSocketIfMatch must not unlink different socket inode: %v", lerr)
	}
}

func TestUnixInstanceLockAndWakeRejectHardlinksAndBoundIPC(t *testing.T) {
	tmp := t.TempDir()
	lockDir := filepath.Join(tmp, "lockdir")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(tmp, "victim-root-like.txt")
	if err := os.WriteFile(victim, []byte("precious-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Hardlink planted at instance-<key>.lock must be rejected without modifying or truncating victim.
	hardLock := filepath.Join(lockDir, "instance-hl.lock")
	if err := os.Link(victim, hardLock); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if f, already, err := acquireUnixInstanceLock(lockDir, "hl"); !errors.Is(err, clientengine.ErrVaultUnsafePath) || f != nil || already {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected ErrVaultUnsafePath for hardlinked lock file, got f=%v already=%v err=%v", f, already, err)
	}
	gotVictim, err := os.ReadFile(victim)
	if err != nil || string(gotVictim) != "precious-content" {
		t.Fatalf("hardlink victim content modified: err=%v got=%q", err, string(gotVictim))
	}
	if info, err := os.Lstat(victim); err != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("hardlink victim mode modified: err=%v mode=%v", err, info)
	}
	_ = os.Remove(hardLock)

	// 2. Hardlinked wake socket (Nlink > 1) must be rejected by startUnixWakeListener and secureBoundUnixWakeSocket.
	sockDir := shortUnixSockTestDir(t)
	s1 := filepath.Join(sockDir, "orig.sock")
	ln1, err := net.Listen("unix", s1)
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	if ul, ok := ln1.(*net.UnixListener); ok {
		ul.SetUnlinkOnClose(false)
	}
	defer func() {
		_ = ln1.Close()
		_ = os.Remove(s1)
	}()
	s2 := filepath.Join(sockDir, "hardlinked.sock")
	if err := os.Link(s1, s2); err == nil {
		defer os.Remove(s2)
		if lnBad, err := startUnixWakeListener(s2, os.Geteuid(), func() (string, error) { return "http://127.0.0.1:1/x", nil }); !errors.Is(err, clientengine.ErrVaultUnsafePath) {
			if lnBad != nil {
				_ = lnBad.Close()
			}
			t.Fatalf("expected ErrVaultUnsafePath for hardlinked wake socket, got %v", err)
		}
		dirFD, derr := clientengine.OpenAnchoredUnixDir(sockDir, os.Geteuid(), os.Getegid(), false, 0o700, 0o077)
		if derr == nil {
			defer unix.Close(dirFD)
			var st unix.Stat_t
			if fErr := unix.Fstatat(dirFD, "hardlinked.sock", &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil {
				if sErr := secureBoundUnixWakeSocket(dirFD, "hardlinked.sock", s2, st, os.Geteuid(), os.Getegid()); !errors.Is(sErr, clientengine.ErrVaultUnsafePath) {
					t.Fatalf("expected secureBoundUnixWakeSocket reject Nlink>1, got %v", sErr)
				}
			}
		}
	}

	// 3. Oversized wake IPC request (>4096 bytes without newline) must be bounded cleanly and never invoke issueURL.
	wakeSock := filepath.Join(sockDir, "bounded.sock")
	called := false
	wLn, err := startUnixWakeListener(wakeSock, os.Geteuid(), func() (string, error) {
		called = true
		return "http://127.0.0.1:9999/auth/handshake?token=abc", nil
	})
	if err != nil {
		t.Fatalf("startUnixWakeListener(bounded): %v", err)
	}
	defer func() {
		_ = wLn.Close()
		removeUnixWakeSocket(wakeSock)
	}()
	c, err := net.DialTimeout("unix", wakeSock, time.Second)
	if err != nil {
		t.Fatalf("dial bounded.sock: %v", err)
	}
	_, _ = c.Write([]byte(strings.Repeat("A", 8192) + "\n"))
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	n, _ := c.Read(buf)
	_ = c.Close()
	if n != 0 || called {
		t.Fatalf("expected oversized wake request rejected without calling issueURL: n=%d called=%v", n, called)
	}
}

func TestDetectClientLinuxSnapBrowserAndRedirectBaseDir(t *testing.T) {
	home := t.TempDir()
	firefoxCommon := filepath.Join(home, "snap", "firefox", "common")
	if err := os.MkdirAll(firefoxCommon, 0o700); err != nil {
		t.Fatal(err)
	}

	evalFn := func(p string) (string, error) {
		switch p {
		case "/snap/bin/chromium", "/snap/bin/firefox":
			return "/usr/bin/snap", nil
		case "/usr/local/bin/custom-chromium":
			return "/snap/chromium/2890/usr/lib/chromium-browser/chrome", nil
		default:
			return p, nil
		}
	}
	readHeadFn := func(p string) []byte {
		if p == "/usr/bin/chromium-browser" {
			return []byte("#!/bin/sh\nexec snap run chromium \"$@\"\n")
		}
		if p == "/usr/bin/firefox" {
			return []byte("\x7fELFnative")
		}
		return nil
	}

	cases := []struct {
		name    string
		goos    string
		bin     string
		homeDir string
		want    string
	}{
		{"snap_bin_chromium", "linux", "/snap/bin/chromium", home, "chromium"},
		{"snap_direct_firefox", "linux", "/snap/firefox/current/usr/lib/firefox/firefox", home, "firefox"},
		{"var_lib_snapd_chromium", "linux", "/var/lib/snapd/snap/chromium/current/chrome", home, "chromium"},
		{"symlink_to_snap", "linux", "/usr/local/bin/custom-chromium", home, "chromium"},
		{"ubuntu_wrapper_script", "linux", "/usr/bin/chromium-browser", t.TempDir(), "chromium"},
		{"firefox_with_snap_common", "linux", "/usr/bin/firefox", home, "firefox"},
		{"native_firefox", "linux", "/usr/bin/firefox", t.TempDir(), ""},
		{"native_chrome", "linux", "/usr/bin/google-chrome", home, ""},
		{"darwin_non_snap", "darwin", "/snap/bin/chromium", home, ""},
	}
	for _, tc := range cases {
		if got := unixdesktop.DetectLinuxSnapBrowserWith(tc.goos, tc.bin, tc.homeDir, evalFn, os.Stat, readHeadFn); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}

	hint := unixdesktop.ResolveLinuxDefaultBrowserHintWith(
		home,
		func(p string) []byte {
			if p == filepath.Join(home, ".config", "mimeapps.list") {
				return []byte("[Default Applications]\nx-scheme-handler/https=firefox_firefox.desktop\n")
			}
			return nil
		},
		os.Stat,
		func(string) (string, error) { return "", errors.New("missing") },
	)
	if hint != "/snap/bin/firefox" {
		t.Fatalf("ResolveLinuxDefaultBrowserHintWith = %q, want /snap/bin/firefox", hint)
	}

	commonDir := filepath.Join(home, "snap", "chromium", "common")
	if runtime.GOOS == "linux" {
		if err := os.MkdirAll(commonDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		fileURL, cleanup, err := createUnixAuthRedirectFile("http://127.0.0.1:9444/auth/handshake?token=xyz", false, nil, "/snap/bin/chromium")
		if err != nil {
			t.Fatalf("createUnixAuthRedirectFile(snap) failed: %v", err)
		}
		u, err := url.Parse(fileURL)
		if err != nil {
			cleanup()
			t.Fatalf("invalid file URL %q: %v", fileURL, err)
		}
		if !strings.HasPrefix(u.Path, commonDir+string(filepath.Separator)) {
			cleanup()
			t.Fatalf("expected Snap redirect file inside %s, got %s", commonDir, u.Path)
		}
		dir := filepath.Dir(u.Path)
		cleanup()
		if _, statErr := os.Lstat(dir); !os.IsNotExist(statErr) {
			t.Fatalf("expected redirect dir removed on cleanup, err=%v", statErr)
		}

		// 1. Symlink swap of ephemeral redirect dir before cleanup MUST leave victim dir intact.
		victimDir := filepath.Join(t.TempDir(), "victim")
		if err := os.MkdirAll(victimDir, 0o700); err != nil {
			t.Fatal(err)
		}
		victimFile := filepath.Join(victimDir, "launch.html")
		if err := os.WriteFile(victimFile, []byte("precious"), 0o600); err != nil {
			t.Fatal(err)
		}
		fileURL2, cleanup2, err := createUnixAuthRedirectFile("http://127.0.0.1:9444/auth/handshake?token=swap1", false, nil, "/snap/bin/chromium")
		if err != nil {
			t.Fatalf("createUnixAuthRedirectFile(swap1): %v", err)
		}
		u2, _ := url.Parse(fileURL2)
		dir2 := filepath.Dir(u2.Path)
		if err := os.RemoveAll(dir2); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victimDir, dir2); err != nil {
			t.Fatal(err)
		}
		cleanup2()
		if raw, err := os.ReadFile(victimFile); err != nil || string(raw) != "precious" {
			t.Fatalf("SECURITY VIOLATION: anchored Snap cleanup followed swapped dir symlink: err=%v raw=%q", err, string(raw))
		}
		_ = os.Remove(dir2)

		// 2. Different-inode directory swap at same name MUST NOT be deleted by stale cleanup.
		fileURL3, cleanup3, err := createUnixAuthRedirectFile("http://127.0.0.1:9444/auth/handshake?token=swap2", false, nil, "/snap/bin/chromium")
		if err != nil {
			t.Fatalf("createUnixAuthRedirectFile(swap2): %v", err)
		}
		u3, _ := url.Parse(fileURL3)
		dir3 := filepath.Dir(u3.Path)
		if err := os.RemoveAll(dir3); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(dir3, 0o700); err != nil {
			t.Fatal(err)
		}
		swappedFile := filepath.Join(dir3, "launch.html")
		if err := os.WriteFile(swappedFile, []byte("swapped-inode"), 0o600); err != nil {
			t.Fatal(err)
		}
		cleanup3()
		if raw, err := os.ReadFile(swappedFile); err != nil || string(raw) != "swapped-inode" {
			t.Fatalf("SECURITY VIOLATION: anchored Snap cleanup deleted mismatched inode: err=%v raw=%q", err, string(raw))
		}
		_ = os.RemoveAll(dir3)

		// 3. Replacing ~/snap/chromium/common with a symlink before cleanup MUST leave victim intact.
		fileURL4, cleanup4, err := createUnixAuthRedirectFile("http://127.0.0.1:9444/auth/handshake?token=swap3", false, nil, "/snap/bin/chromium")
		if err != nil {
			t.Fatalf("createUnixAuthRedirectFile(swap3): %v", err)
		}
		u4, _ := url.Parse(fileURL4)
		dir4Base := filepath.Base(filepath.Dir(u4.Path))
		victimCommon := filepath.Join(t.TempDir(), "victim-common")
		victimSub := filepath.Join(victimCommon, dir4Base)
		if err := os.MkdirAll(victimSub, 0o700); err != nil {
			t.Fatal(err)
		}
		victimSubFile := filepath.Join(victimSub, "launch.html")
		if err := os.WriteFile(victimSubFile, []byte("do-not-delete"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.RemoveAll(commonDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victimCommon, commonDir); err != nil {
			t.Fatal(err)
		}
		cleanup4()
		if raw, err := os.ReadFile(victimSubFile); err != nil || string(raw) != "do-not-delete" {
			t.Fatalf("SECURITY VIOLATION: anchored Snap cleanup followed symlinked common dir: err=%v raw=%q", err, string(raw))
		}
	}
}

func TestResolveDroppedDesktopUserBlocksDarwinConsoleFallbackOverSSH(t *testing.T) {
	consoleUser := &user.User{Uid: "501", Gid: "20", Username: "alice", HomeDir: "/Users/alice"}
	lookupID := func(uid string) (*user.User, error) {
		if uid == "501" {
			return consoleUser, nil
		}
		return nil, user.UnknownUserIdError(0)
	}
	lookupName := func(name string) (*user.User, error) {
		if name == "alice" {
			return consoleUser, nil
		}
		return nil, user.UnknownUserError(name)
	}
	envMap := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	// 1. Root SSH session without SUDO_UID/SUDO_USER MUST NOT fall back to /dev/console owner.
	for _, sshEnv := range []map[string]string{
		{"SSH_CONNECTION": "192.0.2.10 54321 192.0.2.20 22"},
		{"SSH_TTY": "/dev/ttys002"},
		{"SSH_CLIENT": "192.0.2.10 54321 22"},
	} {
		consoleCalled := false
		got := unixdesktop.ResolveDesktopUserWith("darwin", envMap(sshEnv), func() (uint32, bool) {
			consoleCalled = true
			return 501, true
		}, lookupID, lookupName)
		if got != nil || consoleCalled {
			t.Fatalf("SSH session (%v) must NOT fall back to /dev/console: got=%+v consoleCalled=%v", sshEnv, got, consoleCalled)
		}
	}

	// 2. Local macOS root session without SUDO_UID/SUDO_USER/PKEXEC_UID MUST fail closed
	//    and never fall back to /dev/console owner.
	gotLocal := unixdesktop.ResolveDesktopUserWith("darwin", envMap(map[string]string{}), func() (uint32, bool) {
		return 501, true
	}, lookupID, lookupName)
	if gotLocal != nil {
		t.Fatalf("expected local macOS root without sudo/pkexec attribution to return nil, got %+v", gotLocal)
	}

	// 3. Explicit SUDO_UID still resolves the invoking user.
	gotSudo := unixdesktop.ResolveDesktopUserWith("darwin", envMap(map[string]string{"SUDO_UID": "501"}), func() (uint32, bool) {
		return 0, false
	}, lookupID, lookupName)
	if gotSudo == nil || gotSudo.Uid != "501" {
		t.Fatalf("expected SUDO_UID=501 to resolve uid 501, got %+v", gotSudo)
	}

	// 4. Linux never falls back to /dev/console.
	gotLinux := unixdesktop.ResolveDesktopUserWith("linux", envMap(map[string]string{}), func() (uint32, bool) {
		return 501, true
	}, lookupID, lookupName)
	if gotLinux != nil {
		t.Fatalf("expected nil on linux without PKEXEC_UID/SUDO_UID/SUDO_USER, got %+v", gotLinux)
	}
}

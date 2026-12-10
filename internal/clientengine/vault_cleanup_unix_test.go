//go:build linux || darwin

package clientengine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCleanupEmptyVaultDirsUnix(t *testing.T) {
	hash := "78cb87a7624ce131944e81cee3641a2a"
	profile := LoadedProfile{Bound: true, ProfileHash: hash}

	// 1. Unlocked stale instance-<hash>.lock + empty vault dir + empty brand parent dir are all removed,
	// even when grandparent (~/.config) has mode 0775 (Ubuntu UPG default).
	root := t.TempDir()
	cfgDir := filepath.Join(root, ".config")
	brandDir := filepath.Join(cfgDir, "enterprise-vpn")
	clientDir := filepath.Join(brandDir, "client")
	if err := os.MkdirAll(cfgDir, 0o775); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(cfgDir, 0o775)
	if err := os.MkdirAll(clientDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(clientDir, "instance-"+hash+".lock")
	if err := os.WriteFile(lockPath, []byte("99999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	CleanupEmptyVaultDirsUnix(clientDir, profile)
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected unlocked lock file removed, err=%v", err)
	}
	if _, err := os.Lstat(clientDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty client dir removed, err=%v", err)
	}
	if _, err := os.Lstat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty enterprise-vpn parent dir removed, err=%v", err)
	}

	// 2. Active flock-held instance-<hash>.lock MUST be preserved (do not delete live GUI's lock).
	if err := os.MkdirAll(clientDir, 0o700); err != nil {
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
	CleanupEmptyVaultDirsUnix(clientDir, profile)
	if _, err := os.Lstat(lockPath); err != nil {
		f.Close()
		t.Fatalf("active flocked lock file MUST NOT be removed: %v", err)
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	_ = f.Close()

	// Once lock is released, CleanupEmptyVaultDirsUnix cleans lock + dirs completely.
	CleanupEmptyVaultDirsUnix(clientDir, profile)
	if _, err := os.Lstat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected brand dir removed after lock release, err=%v", err)
	}

	// 3. Symlinked lock file MUST NOT follow or remove target.
	victim := filepath.Join(root, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(clientDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, lockPath); err != nil {
		t.Fatal(err)
	}
	CleanupEmptyVaultDirsUnix(clientDir, profile)
	if raw, err := os.ReadFile(victim); err != nil || string(raw) != "keep" {
		t.Fatalf("victim file touched through symlinked lock: err=%v raw=%q", err, string(raw))
	}
	_ = os.Remove(lockPath)
}

func TestCleanupUnixShortWakeSocketAt(t *testing.T) {
	hash := "ec5b0a1635383e05aabbccdd11223344"
	shortKey := hash[:16]
	uid, gid := os.Geteuid(), os.Getegid()

	// 1. Stale Unix domain socket w-<shortKey>.sock and empty parent directory are removed.
	base := t.TempDir()
	tmpDir := filepath.Join(base, fmt.Sprintf("evpn-u%d", uid))
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sockPath := filepath.Join(tmpDir, "w-"+shortKey+".sock")
	if len(sockPath) < 100 {
		ln, err := net.Listen("unix", sockPath)
		if err != nil {
			t.Fatalf("net.Listen(unix): %v", err)
		}
		// Simulate SIGKILL leaving socket file behind by keeping file via raw syscall or creating via unix.Bind.
		_ = ln.Close()
	}
	// Create a genuine S_IFSOCK file without Go's Close() unlinking it.
	if _, err := os.Lstat(sockPath); os.IsNotExist(err) {
		sfd, serr := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
		if serr != nil {
			t.Fatal(serr)
		}
		// Use short temp path if t.TempDir() exceeds sun_path on Unix.
		if len(sockPath) >= 100 {
			shortBase, mkErr := os.MkdirTemp("/tmp", "evpn-ut-*")
			if mkErr != nil {
				_ = unix.Close(sfd)
				t.Fatal(mkErr)
			}
			t.Cleanup(func() { _ = os.RemoveAll(shortBase) })
			tmpDir = filepath.Join(shortBase, fmt.Sprintf("evpn-u%d", uid))
			if err := os.MkdirAll(tmpDir, 0o700); err != nil {
				_ = unix.Close(sfd)
				t.Fatal(err)
			}
			_ = os.Chmod(tmpDir, 0o700)
			sockPath = filepath.Join(tmpDir, "w-"+shortKey+".sock")
		}
		if berr := unix.Bind(sfd, &unix.SockaddrUnix{Name: sockPath}); berr != nil {
			_ = unix.Close(sfd)
			t.Fatalf("unix.Bind(%s): %v", sockPath, berr)
		}
		_ = unix.Close(sfd)
	}

	cleanupUnixShortWakeSocketAt(tmpDir, hash, uid, gid)
	if _, err := os.Lstat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("expected stale short wake socket removed, err=%v", err)
	}
	if _, err := os.Lstat(tmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty evpn-u dir removed, err=%v", err)
	}

	// 2. Non-socket regular file with matching name MUST NOT be removed.
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	if err := os.WriteFile(sockPath, []byte("not-a-socket"), 0o600); err != nil {
		t.Fatal(err)
	}
	cleanupUnixShortWakeSocketAt(tmpDir, hash, uid, gid)
	if _, err := os.Lstat(sockPath); err != nil {
		t.Fatalf("regular file with socket name MUST NOT be removed: %v", err)
	}
	_ = os.Remove(sockPath)
	_ = os.Remove(tmpDir)

	// 3. End-to-end CleanupEmptyVaultDirsUnix cleans both Linux /tmp/evpn-u<uid>/w-<shortKey>.sock
	//    and macOS /private/tmp/evpn-u<uid>/w-<shortKey>.sock.
	shortBase := defaultUnixShortWakeSocketBaseDir()
	if runtime.GOOS == "darwin" && shortBase != "/private/tmp" {
		t.Fatalf("expected darwin short base /private/tmp, got %q", shortBase)
	}
	if runtime.GOOS == "linux" && shortBase != "/tmp" {
		t.Fatalf("expected linux short base /tmp, got %q", shortBase)
	}
	realTmpDir := filepath.Join(shortBase, fmt.Sprintf("evpn-u%d", uid))
	if err := os.MkdirAll(realTmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(realTmpDir, 0o700)
	realSock := filepath.Join(realTmpDir, "w-"+shortKey+".sock")
	_ = os.Remove(realSock)
	sfd, serr := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if serr != nil {
		t.Fatal(serr)
	}
	if berr := unix.Bind(sfd, &unix.SockaddrUnix{Name: realSock}); berr != nil {
		_ = unix.Close(sfd)
		t.Fatalf("unix.Bind(%s): %v", realSock, berr)
	}
	_ = unix.Close(sfd)

	vaultRoot := filepath.Join(t.TempDir(), "EnterpriseVPN", "client")
	if err := os.MkdirAll(vaultRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(vaultRoot, "instance-"+hash+".lock")
	if err := os.WriteFile(lockPath, []byte("99999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupEmptyVaultDirsUnix(vaultRoot, LoadedProfile{Bound: true, ProfileHash: hash})
	if _, err := os.Lstat(realSock); !os.IsNotExist(err) {
		t.Fatalf("expected %s stale short wake socket removed, err=%v", realSock, err)
	}
}

func TestOpenAnchoredUnixDirRejectsThirdPartyPrecreatedDirWithoutChown(t *testing.T) {
	base := t.TempDir()
	pre := filepath.Join(base, "third-party-dir")
	if err := os.Mkdir(pre, 0o700); err != nil {
		t.Fatal(err)
	}

	// Non-root or root: mismatched expectedUID must be rejected with ErrVaultUnsafePath
	// and never silently chowned or accepted.
	fakeExpectedUID := os.Geteuid() + 12345
	if fakeExpectedUID <= 0 {
		fakeExpectedUID = 12345
	}
	if os.Geteuid() == 0 {
		// Under root, set pre-created directory owner to nobody (65534) so it mimics a third-party UID B.
		const nobodyUID = 65534
		const nobodyGID = 65534
		if err := os.Chown(pre, nobodyUID, nobodyGID); err != nil {
			t.Fatalf("chown nobody: %v", err)
		}
		fd, err := OpenAnchoredUnixDir(pre, fakeExpectedUID, fakeExpectedUID, true, 0o700, 0o077)
		if !errors.Is(err, ErrVaultUnsafePath) {
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			t.Fatalf("expected ErrVaultUnsafePath for third-party owned dir under root, got fd=%d err=%v", fd, err)
		}
		info, serr := os.Lstat(pre)
		if serr != nil {
			t.Fatal(serr)
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != nobodyUID {
			t.Fatalf("OpenAnchoredUnixDir must NOT chown third-party dir: got uid=%d want=%d", st.Uid, nobodyUID)
		}
		return
	}

	// Non-root path: directory owned by current non-root UID, requested expectedUID differs.
	fd, err := OpenAnchoredUnixDir(pre, fakeExpectedUID, fakeExpectedUID, true, 0o700, 0o077)
	if !errors.Is(err, ErrVaultUnsafePath) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		t.Fatalf("expected ErrVaultUnsafePath for owner mismatch, got fd=%d err=%v", fd, err)
	}
}

func TestUnixProbeTunnelLockIsStrictlyReadOnlyAndReleaseUnlinks(t *testing.T) {
	missingDir := filepath.Join(t.TempDir(), "does-not-exist", "run")
	busy, holder := ProbeTunnelLock(missingDir)
	if busy || holder.PID != 0 {
		t.Fatalf("expected non-existent tunnel lock dir to probe not busy, got busy=%v holder=%+v", busy, holder)
	}
	if _, err := os.Lstat(filepath.Dir(missingDir)); !os.IsNotExist(err) {
		t.Fatalf("ProbeTunnelLock must NEVER create directories or lock files on disk, err=%v", err)
	}

	lock, err := AcquireTunnelLock(missingDir, TunnelLockHolder{
		Mode:        TunnelModeDesktop,
		ProfileName: "corp",
		ProfileHash: "0123456789abcdef0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("AcquireTunnelLock: %v", err)
	}
	busy, holder = ProbeTunnelLock(missingDir)
	if !busy || holder.ProfileName != "corp" {
		lock.Release()
		t.Fatalf("expected ProbeTunnelLock to detect held lock, got busy=%v holder=%+v", busy, holder)
	}
	lockPath := filepath.Join(missingDir, "tunnel.lock")
	lock.Release()
	if _, err := os.Lstat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("expected TunnelLock.Release to unlink %s, err=%v", lockPath, err)
	}
	if busyAfter, _ := ProbeTunnelLock(missingDir); busyAfter {
		t.Fatal("expected ProbeTunnelLock false after Release")
	}
}

func bindPersistentUnixSockForTest(t *testing.T, sockPath string) {
	t.Helper()
	sfd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatalf("unix.Socket: %v", err)
	}
	if err := unix.Bind(sfd, &unix.SockaddrUnix{Name: sockPath}); err != nil {
		_ = unix.Close(sfd)
		t.Fatalf("unix.Bind(%s): %v", sockPath, err)
	}
	_ = unix.Close(sfd)
}

func TestCleanupUnlockedInstanceLockUnixRemovesOrphanSocketsWhenLockAbsentAndPrunesFallbackUIDDir(t *testing.T) {
	hash := "ec5b0a1635383e05aabbccdd11223344"
	shortKey := hash[:16]
	uid, gid := os.Geteuid(), os.Getegid()

	shortBase, err := os.MkdirTemp("/tmp", "evpn-os-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(shortBase) })

	// 1. Lock file is ABSENT, yet BOTH vaultDir/instance-<key>.sock AND evpn-u<uid>/w-<short>.sock exist:
	//    cleanupUnlockedInstanceLockUnixWithShortTmp MUST remove both orphan sockets & prune empty evpn-u<uid>!
	vaultDir := filepath.Join(shortBase, "v")
	shortTmpDir := filepath.Join(shortBase, fmt.Sprintf("evpn-u%d", uid))
	for _, d := range []string{vaultDir, shortTmpDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(d, 0o700)
	}
	vaultSock := filepath.Join(vaultDir, "instance-"+hash+".sock")
	shortSock := filepath.Join(shortTmpDir, "w-"+shortKey+".sock")
	bindPersistentUnixSockForTest(t, vaultSock)
	bindPersistentUnixSockForTest(t, shortSock)

	cleanupUnlockedInstanceLockUnixWithShortTmp(vaultDir, shortTmpDir, hash, uid, gid)
	if _, err := os.Lstat(vaultSock); !os.IsNotExist(err) {
		t.Fatalf("expected orphan vault socket removed when lock absent, err=%v", err)
	}
	if _, err := os.Lstat(shortSock); !os.IsNotExist(err) {
		t.Fatalf("expected orphan short wake socket removed when lock absent, err=%v", err)
	}
	if _, err := os.Lstat(shortTmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty evpn-u<uid> dir pruned, err=%v", err)
	}

	// 2. When vaultDir itself is already absent, orphan evpn-u<uid>/w-<short>.sock is STILL removed!
	if err := os.MkdirAll(shortTmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(shortTmpDir, 0o700)
	bindPersistentUnixSockForTest(t, shortSock)
	missingVault := filepath.Join(shortBase, "gone-vault")
	cleanupUnlockedInstanceLockUnixWithShortTmp(missingVault, shortTmpDir, hash, uid, gid)
	if _, err := os.Lstat(shortSock); !os.IsNotExist(err) {
		t.Fatalf("expected orphan short socket removed even when vaultDir missing, err=%v", err)
	}
	if _, err := os.Lstat(shortTmpDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty evpn-u<uid> dir pruned when vaultDir missing, err=%v", err)
	}

	// 3. When instance-<key>.lock IS actively flocked, NEITHER socket may be removed!
	if err := os.MkdirAll(shortTmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(shortTmpDir, 0o700)
	bindPersistentUnixSockForTest(t, vaultSock)
	bindPersistentUnixSockForTest(t, shortSock)
	lockPath := filepath.Join(vaultDir, "instance-"+hash+".lock")
	lf, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lf.Close()
		t.Fatal(err)
	}
	cleanupUnlockedInstanceLockUnixWithShortTmp(vaultDir, shortTmpDir, hash, uid, gid)
	if _, err := os.Lstat(vaultSock); err != nil {
		_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
		_ = lf.Close()
		t.Fatalf("active flocked lock must protect vault socket: %v", err)
	}
	if _, err := os.Lstat(shortSock); err != nil {
		_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
		_ = lf.Close()
		t.Fatalf("active flocked lock must protect short wake socket: %v", err)
	}
	_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
	_ = lf.Close()

	// 4. Fallback /tmp/enterprise-vpn-uid-<uid>/client parent + dead-PID .vault-*.tmp are pruned by CleanupEmptyVaultDirsUnix.
	fbParent := filepath.Join(shortBase, fmt.Sprintf("enterprise-vpn-uid-%d", uid))
	fbClient := filepath.Join(fbParent, "client")
	if err := os.MkdirAll(fbClient, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fbClient, ".vault-999999-dead.tmp"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupEmptyVaultDirsUnix(fbClient, LoadedProfile{Bound: true, ProfileHash: hash})
	if _, err := os.Lstat(fbParent); !os.IsNotExist(err) {
		t.Fatalf("expected fallback enterprise-vpn-uid-%d parent pruned after .vault-*.tmp sweep, err=%v", uid, err)
	}
}

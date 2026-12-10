//go:build linux

package infra

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestLinuxProcNetAddrUnmapAndDualStackMatching(t *testing.T) {
	t.Parallel()

	// ::ffff:127.0.0.1 in /proc/net/tcp6 (four 32-bit little-endian words).
	mappedLoopbackHex := "0000000000000000FFFF00000100007F"
	addr, ok := parseProcNetAddr(mappedLoopbackHex, true)
	if !ok || !addr.Is4() || addr != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected ::ffff:127.0.0.1 unmapped to IPv4 127.0.0.1, got (%v, %v)", addr, ok)
	}

	// Dual-stack :: listener in /proc/net/tcp6 must match IPv4 bind wantAddr.
	tcp6DualStack := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000000000000:1D51 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55501 1 0000000000000000 100 0 0 10 0\n"
	if !procNetTableHasListeningPort(tcp6DualStack, 7505, netip.MustParseAddr("127.0.0.1"), true, true, true) {
		t.Fatal("expected dual-stack :: listener in /proc/net/tcp6 to match IPv4 127.0.0.1 bind")
	}

	// ::ffff:127.0.0.1 listener in /proc/net/tcp6 must match IPv4 127.0.0.1 and NOT 192.168.1.10.
	tcp6Mapped := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0000000000000000FFFF00000100007F:1D51 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55502 1 0000000000000000 100 0 0 10 0\n"
	if !procNetTableHasListeningPort(tcp6Mapped, 7505, netip.MustParseAddr("127.0.0.1"), true, true, true) {
		t.Fatal("expected ::ffff:127.0.0.1 listener in /proc/net/tcp6 to match IPv4 127.0.0.1")
	}
	if procNetTableHasListeningPort(tcp6Mapped, 7505, netip.MustParseAddr("192.168.1.10"), true, true, true) {
		t.Fatal("did not expect ::ffff:127.0.0.1 listener to match 192.168.1.10")
	}
}

func TestLinuxCollectProcNetLocalIPv4TCPInodesExcludes127002AndIPv6Loopback(t *testing.T) {
	t.Parallel()

	// Port 7505 = 0x1D51
	// 127.0.0.1 = 0100007F, 127.0.0.2 = 0200007F, 0.0.0.0 = 00000000
	tcp4 := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0200007F:1D51 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 90002 1 0 100 0 0 10 0\n" +
		"   1: 0100007F:1D51 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 90001 1 0 100 0 0 10 0\n" +
		"   2: 00000000:1D51 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 90003 1 0 100 0 0 10 0\n"
	// ::1 = 00000000000000000000000001000000, :: = 00000000000000000000000000000000
	tcp6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000001000000:1D51 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 90004 1 0 100 0 0 10 0\n" +
		"   1: 00000000000000000000000000000000:1D51 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 90005 1 0 100 0 0 10 0\n"

	exact := make(map[string]struct{})
	any := make(map[string]struct{})
	collectProcNetLocalIPv4TCPInodes(tcp4, 7505, false, exact, any)
	collectProcNetLocalIPv4TCPInodes(tcp6, 7505, true, exact, any)

	if len(exact) != 1 {
		t.Fatalf("expected ONLY 127.0.0.1 inode 90001 in exact set, got %v", exact)
	}
	if _, ok := exact["90001"]; !ok {
		t.Fatalf("missing expected 127.0.0.1 inode 90001: %v", exact)
	}
	if _, bad := exact["90002"]; bad {
		t.Fatal("127.0.0.2 must NOT enter exact set")
	}
	if _, bad := exact["90004"]; bad {
		t.Fatal("::1 must NOT enter exact set")
	}
	if len(any) != 2 {
		t.Fatalf("expected 0.0.0.0 (90003) and :: (90005) in any set, got %v", any)
	}
}

func TestLinuxUsrMergeSystemRootSymlinkTargets(t *testing.T) {
	t.Parallel()

	allowed := map[string]string{
		"/bin":   "usr/bin",
		"/sbin":  "usr/sbin",
		"/lib":   "usr/lib",
		"/lib64": "usr/lib64",
		"/lib32": "usr/lib32",
	}
	for path, wantTarget := range allowed {
		got, ok := expectedTrustedSystemRootSymlinkTarget("linux", path)
		if !ok || got != wantTarget {
			t.Fatalf("expectedTrustedSystemRootSymlinkTarget(linux, %q) = (%q, %v), want (%q, true)", path, got, ok, wantTarget)
		}
	}
	for _, disallowed := range []string{"/var", "/tmp", "/etc", "/opt/sbin", "/usr/sbin"} {
		if got, ok := expectedTrustedSystemRootSymlinkTarget("linux", disallowed); ok {
			t.Fatalf("unexpected linux root symlink allowlist match for %q -> %q", disallowed, got)
		}
	}
}

func TestUnixACLAndPKILockRejectHardlinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig.dat")
	if err := os.WriteFile(orig, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.dat")
	if err := os.Link(orig, link); err != nil {
		t.Fatal(err)
	}

	acl := NewSystemACLManager()
	if err := acl.LockPrivateFile(link); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("LockPrivateFile must reject hardlink (Nlink > 1) with ErrReparsePoint, got %v", err)
	}
	if _, err := ReadRegularFile(link, 0); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("ReadRegularFile must reject hardlink with ErrReparsePoint, got %v", err)
	}
	if f, err := openFileWriteNoFollow(link); !errors.Is(err, ErrReparsePoint) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("openFileWriteNoFollow must reject hardlink with ErrReparsePoint, got %v", err)
	}

	lockDir := filepath.Join(t.TempDir(), "lockdata")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, filepath.Join(lockDir, PKILockFileName)); err != nil {
		t.Fatal(err)
	}
	if _, err := AcquirePKILockWithACL(lockDir, &NoopACLManager{}); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("AcquirePKILockWithACL must reject hardlinked .pki.lock with ErrReparsePoint, got %v", err)
	}
}

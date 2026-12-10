//go:build linux || darwin

package bundled_test

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"ovpn-manager/internal/bundled"
)

func makeSyntheticUnixBundle(t *testing.T) *bundled.Bundle {
	t.Helper()
	files := []bundled.SourceFile{
		{RelPath: bundled.RelLinuxOpenVPNBin, Role: "engine", Data: append([]byte{0x7f, 'E', 'L', 'F'}, []byte("-fake-static-openvpn")...)},
		{RelPath: bundled.RelLinuxLicenseTxt, Role: "license", Data: []byte("GPLv2 + OpenSSL + LZ4 + LZO\n")},
	}
	z, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "", files)
	if err != nil {
		t.Fatalf("BuildDeterministicZip: %v", err)
	}
	b, err := bundled.OpenSingleArchive(z)
	if err != nil {
		t.Fatalf("OpenSingleArchive: %v", err)
	}
	return b
}

func makeRootSafeTestDir(t *testing.T) string {
	t.Helper()
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	parent := "/var/lib"
	if runtime.GOOS == "darwin" {
		parent = "/Library/Application Support"
	}
	dir := filepath.Join(parent, "ovpn-unit-test-"+hex.EncodeToString(buf[:]))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("mkdir root-safe test dir %s: %v", dir, err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func TestEnsureUnixRuntimeSecurityAndIdempotentReuse(t *testing.T) {
	b := makeSyntheticUnixBundle(t)
	euid := os.Geteuid()

	if euid == 0 {
		// 1. Root MUST reject extracting into /tmp (world-writable ancestor).
		tmpTarget := filepath.Join("/tmp", "ovpn-rt-root-reject-test", "rt")
		if _, _, err := bundled.EnsureUnixRuntime(b, tmpTarget, 0); !errors.Is(err, bundled.ErrUnsafeBundlePath) {
			t.Fatalf("expected ErrUnsafeBundlePath when root targets /tmp (%s), got %v", tmpTarget, err)
		}

		rootBase := makeRootSafeTestDir(t)

		// 2. Root MUST reject group/world writable directory.
		writableDir := filepath.Join(rootBase, "group-writable")
		if err := os.Mkdir(writableDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(writableDir, 0o775); err != nil {
			t.Fatal(err)
		}
		if _, _, err := bundled.EnsureUnixRuntime(b, filepath.Join(writableDir, "rt"), 0); !errors.Is(err, bundled.ErrUnsafeBundlePath) {
			t.Fatalf("expected ErrUnsafeBundlePath for 0775 parent under root, got %v", err)
		}

		// 3. Root MUST reject symlinked ancestor directory.
		realDir := filepath.Join(rootBase, "real")
		symDir := filepath.Join(rootBase, "sym")
		if err := os.Mkdir(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, symDir); err != nil {
			t.Fatal(err)
		}
		if _, _, err := bundled.EnsureUnixRuntime(b, filepath.Join(symDir, "rt"), 0); !errors.Is(err, bundled.ErrUnsafeBundlePath) {
			t.Fatalf("expected ErrUnsafeBundlePath for symlinked parent, got %v", err)
		}

		// 4. Clean root extraction succeeds, locks permissions, and reuses inode on second call (no ETXTBSY).
		dest := filepath.Join(rootBase, "runtime", b.Fingerprint()[:16])
		exePath, extracted, err := bundled.EnsureUnixRuntime(b, dest, 0)
		if err != nil {
			t.Fatalf("EnsureUnixRuntime root failed: %v", err)
		}
		if !extracted {
			t.Fatal("expected initial extraction to report extracted=true")
		}
		st1, err := os.Lstat(exePath)
		if err != nil {
			t.Fatal(err)
		}
		if st1.Mode().Perm() != 0o755 {
			t.Fatalf("expected 0755 on extracted openvpn, got %#o", st1.Mode().Perm())
		}
		ino1 := st1.Sys().(*syscall.Stat_t).Ino

		exePath2, extracted2, err := bundled.EnsureUnixRuntime(b, dest, 0)
		if err != nil || exePath2 != exePath || extracted2 {
			t.Fatalf("expected second call to reuse without extracting: path=%q extracted=%v err=%v", exePath2, extracted2, err)
		}
		st2, err := os.Lstat(exePath2)
		if err != nil {
			t.Fatal(err)
		}
		if ino2 := st2.Sys().(*syscall.Stat_t).Ino; ino2 != ino1 {
			t.Fatalf("expected same inode reused (no rewrite/ETXTBSY): ino1=%d ino2=%d", ino1, ino2)
		}

		// 5. Tampered binary is detected and atomically healed via rename.
		if err := os.WriteFile(exePath, []byte("corrupted"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, ok := bundled.VerifyUnixRuntimeDir(dest, b, 0); ok {
			t.Fatal("VerifyUnixRuntimeDir must reject tampered binary")
		}
		_, healed, err := bundled.EnsureUnixRuntime(b, dest, 0)
		if err != nil || !healed {
			t.Fatalf("expected EnsureUnixRuntime to heal tampered binary: healed=%v err=%v", healed, err)
		}

		// 6. Symlink planted at target binary path MUST fail closed.
		_ = os.Remove(exePath)
		if err := os.Symlink("/bin/sh", exePath); err != nil {
			t.Fatal(err)
		}
		if _, _, err := bundled.EnsureUnixRuntime(b, dest, 0); !errors.Is(err, bundled.ErrUnsafeBundlePath) {
			t.Fatalf("expected ErrUnsafeBundlePath on symlinked target openvpn, got %v", err)
		}
		return
	}

	// Non-root path: extracts to 0700 owned by euid, rejects symlinks, and reuses inode cleanly.
	base := t.TempDir()
	dest := filepath.Join(base, b.Fingerprint()[:16])
	exePath, extracted, err := bundled.EnsureUnixRuntime(b, dest, euid)
	if err != nil {
		t.Fatalf("EnsureUnixRuntime non-root failed: %v", err)
	}
	if !extracted {
		t.Fatal("expected initial extraction to report extracted=true")
	}
	dirInfo, err := os.Lstat(dest)
	if err != nil || dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected non-root runtime dir 0700, got %#o err=%v", dirInfo.Mode().Perm(), err)
	}
	st1, err := os.Lstat(exePath)
	if err != nil || st1.Mode().Perm() != 0o755 {
		t.Fatalf("expected openvpn 0755, got %v err=%v", st1, err)
	}
	ino1 := st1.Sys().(*syscall.Stat_t).Ino

	_, extracted2, err := bundled.EnsureUnixRuntime(b, dest, euid)
	if err != nil || extracted2 {
		t.Fatalf("expected reuse on second non-root call: extracted=%v err=%v", extracted2, err)
	}
	st2, _ := os.Lstat(exePath)
	if st2.Sys().(*syscall.Stat_t).Ino != ino1 {
		t.Fatal("expected same inode reused on non-root second call")
	}

	// Symlink in non-root path must also fail closed.
	symParent := filepath.Join(base, "sym-parent")
	if err := os.Symlink(dest, symParent); err != nil {
		t.Fatal(err)
	}
	if _, _, err := bundled.EnsureUnixRuntime(b, filepath.Join(symParent, "sub"), euid); !errors.Is(err, bundled.ErrUnsafeBundlePath) {
		t.Fatalf("expected ErrUnsafeBundlePath for non-root symlinked parent, got %v", err)
	}
}

func TestEnsureUnixRuntimeWithMarkerAndOldFingerprintPrune(t *testing.T) {
	b := makeSyntheticUnixBundle(t)
	euid := os.Geteuid()

	var base string
	if euid == 0 {
		base = makeRootSafeTestDir(t)
	} else {
		base = t.TempDir()
	}
	rtRoot := filepath.Join(base, "runtime")
	oldFP := "0123456789abcdef"
	curFP := b.Fingerprint()[:16]
	if oldFP == curFP {
		oldFP = "fedcba9876543210"
	}
	oldDir := filepath.Join(rtRoot, oldFP)
	otherRoleFP := "1111222233334444"
	if otherRoleFP == curFP || otherRoleFP == oldFP {
		otherRoleFP = "5555666677778888"
	}
	otherRoleDir := filepath.Join(rtRoot, otherRoleFP)
	keepOther := filepath.Join(rtRoot, "custom-keep")
	for _, d := range []string{oldDir, otherRoleDir, keepOther} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(oldDir, "stale.bin"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(otherRoleDir, ".enterprise-vpn-client-managed"), []byte("client"), 0o644); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(rtRoot, curFP)
	markerContent := "managed_by=EnterpriseVPN\nfingerprint=" + b.Fingerprint() + "\n"
	exePath, extracted, err := bundled.EnsureUnixRuntimeWithMarkers(b, dest, euid, map[string]string{
		".enterprise-vpn-managed":        markerContent,
		".enterprise-vpn-server-managed": markerContent,
	}, ".enterprise-vpn-client-managed")
	if err != nil || !extracted || exePath == "" {
		t.Fatalf("EnsureUnixRuntimeWithMarkers failed: exe=%q extracted=%v err=%v", exePath, extracted, err)
	}
	gotMarker, err := os.ReadFile(filepath.Join(dest, ".enterprise-vpn-managed"))
	if err != nil || string(gotMarker) != markerContent {
		t.Fatalf("expected atomic marker inside runtime dir, got %q err=%v", string(gotMarker), err)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale sibling old-fp16 dir %s pruned, err=%v", oldDir, err)
	}
	if _, err := os.Stat(otherRoleDir); err != nil {
		t.Fatalf("expected co-located other-role fp16 dir %s preserved, err=%v", otherRoleDir, err)
	}
	if _, err := os.Stat(keepOther); err != nil {
		t.Fatalf("expected non-fp16 sibling dir preserved, err=%v", err)
	}
	if _, ok := bundled.VerifyUnixRuntimeDir(dest, b, euid); !ok {
		t.Fatal("expected active runtime dir verified intact after pruning old fp16")
	}
}

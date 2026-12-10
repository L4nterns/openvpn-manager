package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestFindLatestDCODriverDir(t *testing.T) {
	t.Parallel()

	store := t.TempDir()

	// Incomplete directory (missing .sys) must be ignored.
	incomplete := filepath.Join(store, "ovpn-dco.inf_amd64_incomplete")
	if err := os.MkdirAll(incomplete, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(incomplete, "ovpn-dco.inf"), []byte("DriverVer = 12/01/2026,9.9.9.9\n"), 0o644)
	_ = os.WriteFile(filepath.Join(incomplete, "ovpn-dco.cat"), []byte("cat"), 0o644)

	// Older complete directory.
	oldDir := filepath.Join(store, "ovpn-dco.inf_amd64_aaa")
	_ = os.MkdirAll(oldDir, 0o755)
	_ = os.WriteFile(filepath.Join(oldDir, "ovpn-dco.inf"), []byte("DriverVer = 08/06/2025,2.7.1.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(oldDir, "ovpn-dco.cat"), []byte("cat"), 0o644)
	_ = os.WriteFile(filepath.Join(oldDir, "ovpn-dco.sys"), []byte("sys"), 0o644)

	// Newer complete directory.
	newDir := filepath.Join(store, "ovpn-dco.inf_amd64_bbb")
	_ = os.MkdirAll(newDir, 0o755)
	_ = os.WriteFile(filepath.Join(newDir, "ovpn-dco.inf"), []byte("DriverVer = 11/12/2026,2.8.15.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(newDir, "ovpn-dco.cat"), []byte("cat"), 0o644)
	_ = os.WriteFile(filepath.Join(newDir, "ovpn-dco.sys"), []byte("sys"), 0o644)

	gotDir, gotVer, err := findLatestDCODriverDir(store)
	if err != nil {
		t.Fatalf("findLatestDCODriverDir failed: %v", err)
	}
	if gotDir != newDir || gotVer != "2.8.15.0" {
		t.Fatalf("got (%s, %s), want (%s, 2.8.15.0)", gotDir, gotVer, newDir)
	}
}

func TestBuildAndVerifyLinuxRuntimeArchive(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	elfBytes := make([]byte, 64)
	copy(elfBytes[:4], []byte{0x7f, 'E', 'L', 'F'})
	elfBytes[4] = 2 // ELFCLASS64
	elfBytes[5] = 1 // ELFDATA2LSB
	elfBytes[18] = 0x3e
	elfBytes[19] = 0x00 // EM_X86_64
	copy(elfBytes[24:], []byte("synthetic-static-openvpn-2.7.10"))
	licBytes := []byte("OpenVPN / OpenSSL / LZ4 / LZO / libnl licenses\n")

	ovpnPath := filepath.Join(tmp, "openvpn")
	licPath := filepath.Join(tmp, "LICENSE-THIRD-PARTY.txt")
	if err := os.WriteFile(ovpnPath, elfBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(licPath, licBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	ovpnSum := sha256.Sum256(elfBytes)
	licSum := sha256.Sum256(licBytes)
	ovpnHex := hex.EncodeToString(ovpnSum[:])
	licHex := hex.EncodeToString(licSum[:])

	z1, mf, b, err := buildLinuxRuntimeArchive(ovpnPath, licPath, ovpnHex, licHex, len(elfBytes), len(licBytes))
	if err != nil {
		t.Fatalf("buildLinuxRuntimeArchive failed: %v", err)
	}
	if len(mf.Files) != 2 || len(b.Fingerprint()) != 64 {
		t.Fatalf("unexpected linux archive manifest/fp: files=%d fp=%q", len(mf.Files), b.Fingerprint())
	}

	// Wrong SHA-256 must fail closed.
	if _, _, _, err := buildLinuxRuntimeArchive(ovpnPath, licPath, "0000000000000000000000000000000000000000000000000000000000000000", licHex, len(elfBytes), len(licBytes)); err == nil {
		t.Fatal("expected SHA-256 mismatch failure")
	}

	// Non-ELF binary must fail closed.
	badPath := filepath.Join(tmp, "not-elf")
	_ = os.WriteFile(badPath, []byte("MZ-not-elf"), 0o755)
	if _, _, _, err := buildLinuxRuntimeArchive(badPath, licPath, "", "", 0, 0); err == nil {
		t.Fatal("expected non-ELF binary rejection")
	}

	// Wrong architecture ELF (e.g. aarch64=0xb7) must fail closed.
	armElf := append([]byte(nil), elfBytes...)
	armElf[18] = 0xb7
	armPath := filepath.Join(tmp, "arm64-elf")
	_ = os.WriteFile(armPath, armElf, 0o755)
	if _, _, _, err := buildLinuxRuntimeArchive(armPath, licPath, "", "", 0, 0); err == nil {
		t.Fatal("expected non-x86_64 ELF binary rejection")
	}

	// Cached archive re-verification succeeds.
	if _, err := verifyLinuxRuntimeZipBytes(z1, ovpnHex, licHex, len(elfBytes), len(licBytes)); err != nil {
		t.Fatalf("verifyLinuxRuntimeZipBytes failed: %v", err)
	}
}

func TestBuildAndVerifyDarwinRuntimeArchive(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	machoBytes := make([]byte, 64)
	copy(machoBytes[:4], []byte{0xcf, 0xfa, 0xed, 0xfe})
	// CPU_TYPE_ARM64 = 0x0100000c (little-endian)
	machoBytes[4] = 0x0c
	machoBytes[5] = 0x00
	machoBytes[6] = 0x00
	machoBytes[7] = 0x01
	copy(machoBytes[16:], []byte("synthetic-static-darwin-openvpn-2.7.10"))
	licBytes := []byte("OpenVPN / OpenSSL / LZ4 / LZO macOS licenses\n")

	ovpnPath := filepath.Join(tmp, "openvpn")
	licPath := filepath.Join(tmp, "LICENSE-THIRD-PARTY.txt")
	if err := os.WriteFile(ovpnPath, machoBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(licPath, licBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	ovpnSum := sha256.Sum256(machoBytes)
	licSum := sha256.Sum256(licBytes)
	ovpnHex := hex.EncodeToString(ovpnSum[:])
	licHex := hex.EncodeToString(licSum[:])

	z1, mf, b, err := buildDarwinRuntimeArchive(ovpnPath, licPath, ovpnHex, licHex, len(machoBytes), len(licBytes))
	if err != nil {
		t.Fatalf("buildDarwinRuntimeArchive failed: %v", err)
	}
	if len(mf.Files) != 2 || len(b.Fingerprint()) != 64 {
		t.Fatalf("unexpected darwin archive manifest/fp: files=%d fp=%q", len(mf.Files), b.Fingerprint())
	}

	if _, _, _, err := buildDarwinRuntimeArchive(ovpnPath, licPath, "0000000000000000000000000000000000000000000000000000000000000000", licHex, len(machoBytes), len(licBytes)); err == nil {
		t.Fatal("expected darwin SHA-256 mismatch failure")
	}

	badPath := filepath.Join(tmp, "not-macho")
	_ = os.WriteFile(badPath, []byte{0x7f, 'E', 'L', 'F'}, 0o755)
	if _, _, _, err := buildDarwinRuntimeArchive(badPath, licPath, "", "", 0, 0); err == nil {
		t.Fatal("expected non-Mach-O binary rejection")
	}

	// Wrong architecture Mach-O (x86_64 = 0x01000007) must fail closed.
	x64Macho := append([]byte(nil), machoBytes...)
	x64Macho[4] = 0x07
	x64Path := filepath.Join(tmp, "x64-macho")
	_ = os.WriteFile(x64Path, x64Macho, 0o755)
	if _, _, _, err := buildDarwinRuntimeArchive(x64Path, licPath, "", "", 0, 0); err == nil {
		t.Fatal("expected non-arm64 Mach-O binary rejection")
	}

	if _, err := verifyDarwinRuntimeZipBytes(z1, ovpnHex, licHex, len(machoBytes), len(licBytes)); err != nil {
		t.Fatalf("verifyDarwinRuntimeZipBytes failed: %v", err)
	}
}

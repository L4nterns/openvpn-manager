//go:build darwin && arm64

package bundled_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/bundled/serverrt"
	"ovpn-manager/internal/domain"
)

const (
	expectedDarwinOpenVPNSize   = 6010144
	expectedDarwinOpenVPNSHA256 = "be95042a7fb7904573d2a231e80922c16e65c21c5a854a64c3b38f5cb8f70b10"
	expectedDarwinLicenseSize   = 54109
	expectedDarwinLicenseSHA256 = "2f4fcccda0cd0417f260b2a49554df2fe67064705e029179013e2625135766b3"
)

func TestEmbeddedDarwinClientAndServerRuntimes(t *testing.T) {
	if !clientrt.Available() || !serverrt.Available() {
		t.Fatal("expected embedded darwin runtimes available on darwin/arm64")
	}

	cb, err := clientrt.Runtime()
	if err != nil {
		t.Fatalf("clientrt.Runtime failed: %v", err)
	}
	if err := cb.Verify(); err != nil {
		t.Fatalf("clientrt Verify failed: %v", err)
	}
	if len(cb.Manifest().Files) != 2 {
		t.Fatalf("unexpected darwin clientrt manifest files=%d", len(cb.Manifest().Files))
	}

	ovpnBytes, err := cb.ReadFile(bundled.RelLinuxOpenVPNBin)
	if err != nil {
		t.Fatalf("read %s failed: %v", bundled.RelLinuxOpenVPNBin, err)
	}
	if len(ovpnBytes) != expectedDarwinOpenVPNSize {
		t.Fatalf("darwin openvpn size = %d, want %d", len(ovpnBytes), expectedDarwinOpenVPNSize)
	}
	if !domain.IsMachO64(ovpnBytes) {
		t.Fatal("embedded darwin openvpn missing 64-bit Mach-O header")
	}
	ovpnSum := sha256.Sum256(ovpnBytes)
	if got := hex.EncodeToString(ovpnSum[:]); got != expectedDarwinOpenVPNSHA256 {
		t.Fatalf("darwin openvpn sha256 = %s, want %s", got, expectedDarwinOpenVPNSHA256)
	}

	licBytes, err := cb.ReadFile(bundled.RelLinuxLicenseTxt)
	if err != nil {
		t.Fatalf("read %s failed: %v", bundled.RelLinuxLicenseTxt, err)
	}
	if len(licBytes) != expectedDarwinLicenseSize {
		t.Fatalf("darwin license size = %d, want %d", len(licBytes), expectedDarwinLicenseSize)
	}
	licSum := sha256.Sum256(licBytes)
	if got := hex.EncodeToString(licSum[:]); got != expectedDarwinLicenseSHA256 {
		t.Fatalf("darwin license sha256 = %s, want %s", got, expectedDarwinLicenseSHA256)
	}

	// Darwin bundles must never embed Windows executables or drivers.
	if _, err := cb.ReadFile(bundled.RelOpenVPNExe); !errors.Is(err, bundled.ErrFileNotInBundle) {
		t.Fatalf("darwin runtime must not contain Windows openvpn.exe, got %v", err)
	}
	if _, err := cb.ReadFile(bundled.RelDriverSys); !errors.Is(err, bundled.ErrFileNotInBundle) {
		t.Fatalf("darwin runtime must not contain Windows driver, got %v", err)
	}

	sb, err := serverrt.Runtime()
	if err != nil {
		t.Fatalf("serverrt.Runtime failed: %v", err)
	}
	if err := sb.Verify(); err != nil {
		t.Fatalf("serverrt Verify failed: %v", err)
	}
	if sb.Fingerprint() != cb.Fingerprint() {
		t.Fatalf("expected symmetrical darwin server/client runtime fingerprint: server=%s client=%s", sb.Fingerprint(), cb.Fingerprint())
	}
}

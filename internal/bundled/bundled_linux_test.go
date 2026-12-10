//go:build linux && amd64

package bundled_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/bundled/serverrt"
)

const (
	expectedLinuxOpenVPNSize   = 5526344
	expectedLinuxOpenVPNSHA256 = "d6114239f21e72f57969912586a3d3160a8118c82701e02e10adbfb01b61c811"
	expectedLinuxLicenseSize   = 54109
	expectedLinuxLicenseSHA256 = "40d8980946c423fc120286fbc849513a554e5c858e5c45697ed99b26762535ca"
)

func TestEmbeddedLinuxClientAndServerRuntimes(t *testing.T) {
	if !clientrt.Available() || !serverrt.Available() {
		t.Fatal("expected embedded linux runtimes available on linux/amd64")
	}

	cb, err := clientrt.Runtime()
	if err != nil {
		t.Fatalf("clientrt.Runtime failed: %v", err)
	}
	if err := cb.Verify(); err != nil {
		t.Fatalf("clientrt Verify failed: %v", err)
	}
	if len(cb.Manifest().Files) != 2 {
		t.Fatalf("unexpected linux clientrt manifest files=%d", len(cb.Manifest().Files))
	}

	ovpnBytes, err := cb.ReadFile(bundled.RelLinuxOpenVPNBin)
	if err != nil {
		t.Fatalf("read %s failed: %v", bundled.RelLinuxOpenVPNBin, err)
	}
	if len(ovpnBytes) != expectedLinuxOpenVPNSize {
		t.Fatalf("linux openvpn size = %d, want %d", len(ovpnBytes), expectedLinuxOpenVPNSize)
	}
	if !bytes.HasPrefix(ovpnBytes, []byte{0x7f, 'E', 'L', 'F'}) {
		t.Fatal("embedded linux openvpn missing ELF header")
	}
	ovpnSum := sha256.Sum256(ovpnBytes)
	if got := hex.EncodeToString(ovpnSum[:]); got != expectedLinuxOpenVPNSHA256 {
		t.Fatalf("linux openvpn sha256 = %s, want %s", got, expectedLinuxOpenVPNSHA256)
	}

	licBytes, err := cb.ReadFile(bundled.RelLinuxLicenseTxt)
	if err != nil {
		t.Fatalf("read %s failed: %v", bundled.RelLinuxLicenseTxt, err)
	}
	if len(licBytes) != expectedLinuxLicenseSize {
		t.Fatalf("linux license size = %d, want %d", len(licBytes), expectedLinuxLicenseSize)
	}
	licSum := sha256.Sum256(licBytes)
	if got := hex.EncodeToString(licSum[:]); got != expectedLinuxLicenseSHA256 {
		t.Fatalf("linux license sha256 = %s, want %s", got, expectedLinuxLicenseSHA256)
	}

	// Linux bundles must never embed Windows executables or drivers.
	if _, err := cb.ReadFile(bundled.RelOpenVPNExe); !errors.Is(err, bundled.ErrFileNotInBundle) {
		t.Fatalf("linux runtime must not contain Windows openvpn.exe, got %v", err)
	}
	if _, err := cb.ReadFile(bundled.RelDriverSys); !errors.Is(err, bundled.ErrFileNotInBundle) {
		t.Fatalf("linux runtime must not contain Windows driver, got %v", err)
	}

	sb, err := serverrt.Runtime()
	if err != nil {
		t.Fatalf("serverrt.Runtime failed: %v", err)
	}
	if err := sb.Verify(); err != nil {
		t.Fatalf("serverrt Verify failed: %v", err)
	}
	if sb.Fingerprint() != cb.Fingerprint() {
		t.Fatalf("expected symmetrical linux server/client runtime fingerprint: server=%s client=%s", sb.Fingerprint(), cb.Fingerprint())
	}
}

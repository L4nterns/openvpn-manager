package domain

import (
	"strings"
	"testing"
)

func makeValidFQDNOfLength(n int) string {
	const suffix = ".com"
	need := n - len(suffix)
	var parts []string
	for need > 0 {
		chunk := 60
		if need < chunk {
			chunk = need
		}
		if len(parts) > 0 {
			// Reserve 1 byte for the dot separator.
			need--
			if need <= 0 {
				break
			}
			if need < chunk {
				chunk = need
			}
		}
		parts = append(parts, strings.Repeat("a", chunk))
		need -= chunk
	}
	return strings.Join(parts, ".") + suffix
}

func TestBuildClientOVPNEnforces252ByteLineLimit(t *testing.T) {
	t.Parallel()

	caPEM := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
	taPEM := "-----BEGIN OpenVPN Static key V1-----\n00112233\n-----END OpenVPN Static key V1-----"

	// 253-byte RFC 1123 hostname passes ValidatePublicHost but would yield a 265-266 byte `remote` line.
	host253 := makeValidFQDNOfLength(253)
	if len(host253) != 253 {
		t.Fatalf("helper produced len=%d, want 253", len(host253))
	}
	if _, err := ValidatePublicHost(host253); err != nil {
		t.Fatalf("expected 253-byte hostname valid per RFC 1123, got %v", err)
	}
	if _, err := BuildClientOVPN(host253, 1194, ProtoUDP, caPEM, taPEM); err == nil {
		t.Fatal("expected BuildClientOVPN to reject 253-byte hostname exceeding 252-byte line limit")
	}
	if _, err := ValidateClientOverlayProfile(ClientOverlayProfile{
		ProfileName: "corp",
		ServerHost:  host253,
		Port:        1194,
		Proto:       ProtoUDP,
		CACertPEM:   caPEM,
		TLSKeyPEM:   taPEM,
	}); err == nil {
		t.Fatal("expected ValidateClientOverlayProfile to reject 253-byte hostname exceeding 252-byte remote line limit")
	}

	// Exact boundary for port 1194: "remote " (7) + host (240) + " 1194" (5) == 252 bytes -> accepted.
	host240 := makeValidFQDNOfLength(240)
	if len(host240) != 240 {
		t.Fatalf("helper produced len=%d, want 240", len(host240))
	}
	ovpn, err := BuildClientOVPN(host240, 1194, ProtoUDP, caPEM, taPEM)
	if err != nil {
		t.Fatalf("expected 252-byte remote line accepted, got %v", err)
	}
	for _, line := range strings.Split(ovpn, "\n") {
		if strings.HasPrefix(line, "remote ") && len(line) != maxOVPNLineBytes {
			t.Fatalf("expected exact %d-byte remote line, got %d", maxOVPNLineBytes, len(line))
		}
	}

	// Same 240-byte host with 5-digit port 65535 -> 253 bytes -> rejected.
	if _, err := BuildClientOVPN(host240, 65535, ProtoUDP, caPEM, taPEM); err == nil {
		t.Fatal("expected 253-byte remote line with 5-digit port rejected")
	}

	// 241-byte host with 4-digit port 1194 -> 253 bytes -> rejected.
	host241 := makeValidFQDNOfLength(241)
	if len(host241) != 241 {
		t.Fatalf("helper produced len=%d, want 241", len(host241))
	}
	if _, err := BuildClientOVPN(host241, 1194, ProtoUDP, caPEM, taPEM); err == nil {
		t.Fatal("expected 253-byte remote line rejected")
	}
}

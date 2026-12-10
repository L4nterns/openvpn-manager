package clientengine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
)

func makeTestProfile(t *testing.T) domain.ClientOverlayProfile {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test-CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	taPEM := "-----BEGIN OpenVPN Static key V1-----\n" +
		strings.Repeat("0123456789abcdef0123456789abcdef\n", 16) +
		"-----END OpenVPN Static key V1-----"

	return domain.ClientOverlayProfile{
		ProfileName: "corp-hq",
		ServerHost:  "vpn.corp.example.com",
		Port:        1194,
		Proto:       domain.ProtoUDP,
		CACertPEM:   caPEM,
		TLSKeyPEM:   taPEM,
	}
}

func TestProfileLoadPriorityAndFailClosed(t *testing.T) {
	profOverlay := makeTestProfile(t)
	profOverlay.ProfileName = "overlay-net"

	profSidecar := makeTestProfile(t)
	profSidecar.ProfileName = "sidecar-net"

	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "client")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}

	sidecarBytes, err := domain.EncodeClientProfileFile(profSidecar)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Unbound stub returns Bound=false with nil error.
	stubPath := filepath.Join(binDir, "enterprise-vpn-client")
	if err := os.WriteFile(stubPath, []byte("MZ-stub-binary-data"), 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadProfileFromPath(stubPath)
	if err != nil {
		t.Fatalf("expected nil error for unbound stub, got %v", err)
	}
	if loaded.Bound {
		t.Fatalf("expected unbound stub")
	}
	if _, err := VerifyProfileFromPath(stubPath); err == nil {
		t.Fatalf("VerifyProfileFromPath must fail for unbound stub")
	}

	// 2. Sidecar client.profile loads when no overlay exists.
	sidecarPath := filepath.Join(binDir, domain.ClientProfileFilename)
	if err := os.WriteFile(sidecarPath, sidecarBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadProfileFromPath(stubPath)
	if err != nil || !loaded.Bound || loaded.Source != domain.ProfileSourceSidecar || loaded.Profile.ProfileName != "sidecar-net" {
		t.Fatalf("unexpected sidecar load: loaded=%+v err=%v", loaded, err)
	}

	// 3. Trailing EOF overlay takes highest priority over sidecar.
	overlayExe, err := domain.AppendOverlayToExecutable([]byte("PE-STUB"), profOverlay)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stubPath, overlayExe, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadProfileFromPath(stubPath)
	if err != nil || !loaded.Bound || loaded.Source != domain.ProfileSourceOverlay || loaded.Profile.ProfileName != "overlay-net" {
		t.Fatalf("unexpected overlay load: loaded=%+v err=%v", loaded, err)
	}
	if _, err := VerifyProfileFromPath(stubPath); err != nil {
		t.Fatalf("VerifyProfileFromPath failed on valid overlay: %v", err)
	}

	// 4. Corrupt overlay must fail closed and NOT fall through to sidecar.
	corruptExe := append([]byte(nil), overlayExe...)
	corruptExe[len("PE-STUB")+2] ^= 0xff
	if err := os.WriteFile(stubPath, corruptExe, 0o755); err != nil {
		t.Fatal(err)
	}
	loaded, err = LoadProfileFromPath(stubPath)
	if err == nil || loaded.Bound {
		t.Fatalf("corrupt overlay must fail closed, got loaded=%+v err=%v", loaded, err)
	}
}

func TestEffectiveProfileAndProfileSlug(t *testing.T) {
	base := makeTestProfile(t)
	eff, err := EffectiveProfile(base, "198.51.100.77", 443)
	if err != nil {
		t.Fatalf("EffectiveProfile valid override failed: %v", err)
	}
	if eff.ServerHost != "198.51.100.77" || eff.Port != 443 {
		t.Fatalf("unexpected override result: %s:%d", eff.ServerHost, eff.Port)
	}
	if _, err := EffectiveProfile(base, "127.0.0.1", 1194); err == nil {
		t.Fatalf("expected loopback host override rejection")
	}
	if _, err := EffectiveProfile(base, "", 70000); err == nil {
		t.Fatalf("expected out-of-range port rejection")
	}

	if slug := ProfileSlug("Corp_HQ.01", "0123456789abcdef"); slug != "corp-hq-01-01234567" {
		t.Fatalf("unexpected ASCII slug: %q", slug)
	}
	if slug := ProfileSlug("总部研发内网", "abcdef0123456789"); slug != "vpn-abcdef01" {
		t.Fatalf("unexpected CJK slug: %q", slug)
	}
}

func TestVaultStoreRoundTripAndSanitization(t *testing.T) {
	store := NewVaultStore(filepath.Join(t.TempDir(), "vault"))
	hash := "0123456789abcdef0123456789abcdef"

	// Missing vault returns empty data cleanly.
	empty, err := store.Load(hash)
	if err != nil {
		t.Fatalf("load missing vault: %v", err)
	}
	if empty.Username != "" || empty.Password != "" {
		t.Fatalf("expected empty vault, got %+v", empty)
	}

	want := VaultData{
		OverrideHost:     "203.0.113.20",
		OverridePort:     8443,
		RememberPassword: true,
		AutoLogin:        true,
		Username:         "zhangwei",
		Password:         `S3cr3t"Pass\99!`,
	}
	if err := store.Save(hash, want); err != nil {
		t.Fatalf("save vault: %v", err)
	}
	got, err := store.Load(hash)
	if err != nil {
		t.Fatalf("load vault: %v", err)
	}
	if got != want {
		t.Fatalf("vault round-trip mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}

	// Unchecking RememberPassword keeps username by default while clearing password and AutoLogin.
	cleared := want
	cleared.RememberPassword = false
	if err := store.Save(hash, cleared); err != nil {
		t.Fatalf("save cleared vault: %v", err)
	}
	got2, err := store.Load(hash)
	if err != nil {
		t.Fatalf("load cleared vault: %v", err)
	}
	if got2.Username != "zhangwei" || got2.Password != "" || got2.RememberPassword || got2.AutoLogin {
		t.Fatalf("expected username preserved and password+auto_login cleared, got %+v", got2)
	}

	// Reject path-traversal hashes.
	if err := store.Save("../escape", want); err == nil {
		t.Fatalf("expected invalid profile hash error")
	}
}

func TestClearSavedVaultCredentialsOnlyVsFull(t *testing.T) {
	prof := LoadedProfile{
		Bound:       true,
		Profile:     makeTestProfile(t),
		ProfileHash: "0123456789abcdef0123456789abcdef",
	}
	dir := filepath.Join(t.TempDir(), "vault")
	store := NewVaultStore(dir)

	// 1. Credentials-only clear keeps gateway override.
	if err := store.Save(prof.ProfileHash, VaultData{
		OverrideHost:     "198.51.100.88",
		OverridePort:     443,
		RememberPassword: true,
		AutoLogin:        true,
		Username:         "alice",
		Password:         "Secret!1",
	}); err != nil {
		t.Fatal(err)
	}
	if err := ClearSavedVault(store, prof, true); err != nil {
		t.Fatalf("ClearSavedVault credentialsOnly: %v", err)
	}
	got, err := store.Load(prof.ProfileHash)
	if err != nil {
		t.Fatal(err)
	}
	if got.HasSavedCredentials() || got.AutoLogin || got.OverrideHost != "198.51.100.88" || got.OverridePort != 443 {
		t.Fatalf("expected credentials cleared and gateway kept, got %+v", got)
	}

	// 2. Full clear removes file completely.
	if err := ClearSavedVault(store, prof, false); err != nil {
		t.Fatalf("ClearSavedVault full: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, prof.ProfileHash+".json")); !os.IsNotExist(err) {
		t.Fatalf("expected vault file deleted on full clear, err=%v", err)
	}

	// 3. Credentials-only clear when no gateway override exists also removes file cleanly.
	if err := store.Save(prof.ProfileHash, VaultData{
		Username: "bob",
	}); err != nil {
		t.Fatal(err)
	}
	if err := ClearSavedVault(store, prof, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, prof.ProfileHash+".json")); !os.IsNotExist(err) {
		t.Fatalf("expected empty vault file deleted on credentialsOnly clear, err=%v", err)
	}
}

func TestEffectiveProfileRejectsInvalidOverridePort(t *testing.T) {
	base := makeTestProfile(t)
	if _, err := EffectiveProfile(base, "", -1); err == nil {
		t.Fatal("expected negative overridePort rejected")
	}
	if _, err := EffectiveProfile(base, "", 70000); err == nil {
		t.Fatal("expected out-of-range overridePort (>65535) rejected")
	}
	eff, err := EffectiveProfile(base, "", 0)
	if err != nil || eff.Port != base.Port {
		t.Fatalf("expected overridePort=0 to preserve embedded port %d, got %d err=%v", base.Port, eff.Port, err)
	}
}

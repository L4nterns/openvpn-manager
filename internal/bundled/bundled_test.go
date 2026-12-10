package bundled_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"ovpn-manager/internal/bundled"
)

func TestSyntheticBundleRoundTripAndIntegrity(t *testing.T) {
	t.Parallel()

	baseFiles := []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("fake-openvpn-exe")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("fake-tapctl-exe")},
		{RelPath: bundled.RelDriverSys, Role: "driver", Data: []byte("fake-driver-sys")},
		{RelPath: bundled.RelLicenseTxt, Role: "license", Data: []byte("GPLv2 license text")},
	}

	z1, mf1, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", baseFiles)
	if err != nil {
		t.Fatalf("BuildDeterministicZip failed: %v", err)
	}
	z2, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", baseFiles)
	if err != nil {
		t.Fatalf("second BuildDeterministicZip failed: %v", err)
	}
	if !bytes.Equal(z1, z2) {
		t.Fatal("BuildDeterministicZip must be byte-for-byte deterministic")
	}
	if len(mf1.Files) != 4 || mf1.DriverVersion != "2.8.15.0" {
		t.Fatalf("unexpected manifest: %+v", mf1)
	}

	b, err := bundled.OpenSingleArchive(z1)
	if err != nil {
		t.Fatalf("OpenSingleArchive failed: %v", err)
	}
	if err := b.Verify(); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	if len(b.Fingerprint()) != 64 {
		t.Fatalf("unexpected fingerprint: %q", b.Fingerprint())
	}

	dest := t.TempDir()
	if err := b.ExtractToDir(dest); err != nil {
		t.Fatalf("ExtractToDir failed: %v", err)
	}
	if err := b.ExtractToDir(dest); err != nil {
		t.Fatalf("second ExtractToDir failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "bin", "tapctl.exe"))
	if err != nil || string(got) != "fake-tapctl-exe" {
		t.Fatalf("extracted file mismatch: %q %v", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(dest, bundled.ManifestFilename)); err != nil {
		t.Fatalf("manifest.json missing after extract: %v", err)
	}

	var badBuf bytes.Buffer
	zw := zip.NewWriter(&badBuf)
	w1, _ := zw.Create(bundled.RelOpenVPNExe)
	_, _ = w1.Write([]byte("tampered-bytes!!"))
	badMF := bundled.RuntimeManifest{
		SchemaVersion: bundled.SchemaVersion,
		Kind:          bundled.KindClient,
		Files: []bundled.RuntimeFileEntry{
			{Path: bundled.RelOpenVPNExe, Role: "engine", Size: 16, SHA256: "0000000000000000000000000000000000000000000000000000000000000000"},
		},
	}
	mfRaw, _ := json.Marshal(badMF)
	w2, _ := zw.Create(bundled.ManifestFilename)
	_, _ = w2.Write(mfRaw)
	_ = zw.Close()

	badBundle, err := bundled.OpenSingleArchive(badBuf.Bytes())
	if err != nil {
		t.Fatalf("expected archive open before Verify: %v", err)
	}
	if err := badBundle.Verify(); !errors.Is(err, bundled.ErrIntegrityFailed) {
		t.Fatalf("expected ErrIntegrityFailed, got %v", err)
	}

	if _, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "", []bundled.SourceFile{
		{RelPath: "../escape.exe", Role: "engine", Data: []byte("x")},
	}); !errors.Is(err, bundled.ErrUnsafeBundlePath) {
		t.Fatalf("expected ErrUnsafeBundlePath, got %v", err)
	}
}

//go:build windows && amd64

package bundled_test

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"sort"
	"strings"
	"testing"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/bundled/serverrt"
)

func TestEmbeddedClientAndServerRuntimes(t *testing.T) {
	if !clientrt.Available() || !serverrt.Available() {
		t.Fatal("expected embedded runtimes available on windows")
	}
	raw := clientrt.RawZip()
	if len(raw) != clientrt.PinnedWindowsRuntimeZipSize {
		t.Fatalf("clientrt raw zip size mismatch: got=%d want=%d", len(raw), clientrt.PinnedWindowsRuntimeZipSize)
	}
	sum := sha256.Sum256(raw)
	gotSHA := hex.EncodeToString(sum[:])
	if !strings.EqualFold(gotSHA, clientrt.PinnedWindowsRuntimeZipSHA256) {
		t.Fatalf("clientrt raw zip sha256 mismatch: got=%s want=%s", gotSHA, clientrt.PinnedWindowsRuntimeZipSHA256)
	}

	wantFiles := []string{
		"bin/libcrypto-3-x64.dll",
		"bin/libpkcs11-helper-1.dll",
		"bin/libssl-3-x64.dll",
		"bin/openvpn.exe",
		"bin/tapctl.exe",
		"bin/vcruntime140.dll",
		"driver-tap/OemVista.inf",
		"driver-tap/tap0901.cat",
		"driver-tap/tap0901.sys",
		"driver/ovpn-dco.cat",
		"driver/ovpn-dco.inf",
		"driver/ovpn-dco.sys",
		"license.txt",
	}

	manifestPaths := func(b *bundled.Bundle) []string {
		mf := b.Manifest()
		out := make([]string, 0, len(mf.Files))
		for _, f := range mf.Files {
			out = append(out, f.Path)
		}
		sort.Strings(out)
		return out
	}

	cb, err := clientrt.Runtime()
	if err != nil {
		t.Fatalf("clientrt.Runtime failed: %v", err)
	}
	if err := cb.Verify(); err != nil {
		t.Fatalf("clientrt Verify failed: %v", err)
	}
	if cb.Manifest().Kind != bundled.KindClient || !reflect.DeepEqual(manifestPaths(cb), wantFiles) {
		t.Fatalf("unexpected clientrt manifest: kind=%s files=%v", cb.Manifest().Kind, manifestPaths(cb))
	}

	sb, err := serverrt.Runtime()
	if err != nil {
		t.Fatalf("serverrt.Runtime failed: %v", err)
	}
	if err := sb.Verify(); err != nil {
		t.Fatalf("serverrt Verify failed: %v", err)
	}
	if sb != cb {
		t.Fatalf("serverrt.Runtime() must return clientrt's pinned runtime bundle instance")
	}
	if sb.Fingerprint() != cb.Fingerprint() || !reflect.DeepEqual(manifestPaths(sb), wantFiles) {
		t.Fatalf("expected symmetrical windows server/client runtime: server_fp=%s client_fp=%s files=%v", sb.Fingerprint(), cb.Fingerprint(), manifestPaths(sb))
	}
	if data, err := sb.ReadFile(bundled.RelTapctlExe); err != nil || len(data) == 0 {
		t.Fatalf("server runtime missing tapctl.exe: len=%d err=%v", len(data), err)
	}
	if data, err := sb.ReadFile(bundled.RelDriverSys); err != nil || len(data) == 0 {
		t.Fatalf("server runtime missing ovpn-dco.sys: len=%d err=%v", len(data), err)
	}
}

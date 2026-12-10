//go:build !(windows && amd64) && !(linux && amd64) && !(darwin && arm64)

package bundled_test

import (
	"errors"
	"testing"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/bundled/serverrt"
)

func TestUnsupportedPlatformRuntimeStubs(t *testing.T) {
	if clientrt.Available() || serverrt.Available() {
		t.Fatal("expected embedded runtimes unavailable on unsupported targets")
	}
	if _, err := clientrt.Runtime(); !errors.Is(err, bundled.ErrRuntimeNotBundled) {
		t.Fatalf("expected ErrRuntimeNotBundled from clientrt, got %v", err)
	}
	if _, err := serverrt.Runtime(); !errors.Is(err, bundled.ErrRuntimeNotBundled) {
		t.Fatalf("expected ErrRuntimeNotBundled from serverrt, got %v", err)
	}
	if len(clientrt.RawZip()) != 0 {
		t.Fatal("stub targets must not embed any zip bytes")
	}
}

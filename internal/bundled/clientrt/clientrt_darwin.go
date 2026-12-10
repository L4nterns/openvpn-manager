//go:build darwin && arm64

package clientrt

import (
	_ "embed"
	"sync"

	"ovpn-manager/internal/bundled"
)

//go:embed assets/runtime_darwin_arm64.zip
var darwinRuntimeZip []byte

var (
	once   sync.Once
	bundle *bundled.Bundle
	loadEr error
)

// Available reports whether an embedded OpenVPN runtime archive is compiled into this binary.
func Available() bool {
	return true
}

// Runtime returns the verified embedded static macOS (darwin/arm64) OpenVPN 2.7.10 engine and third-party license bundle.
func Runtime() (*bundled.Bundle, error) {
	once.Do(func() {
		bundle, loadEr = bundled.OpenSingleArchive(darwinRuntimeZip)
	})
	return bundle, loadEr
}

// RawZip returns the embedded deterministic macOS (darwin/arm64) runtime zip archive bytes.
func RawZip() []byte {
	return darwinRuntimeZip
}

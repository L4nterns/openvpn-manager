//go:build linux && amd64

package clientrt

import (
	_ "embed"
	"sync"

	"ovpn-manager/internal/bundled"
)

//go:embed assets/runtime_linux_amd64.zip
var linuxRuntimeZip []byte

var (
	once   sync.Once
	bundle *bundled.Bundle
	loadEr error
)

// Available reports whether an embedded OpenVPN runtime archive is compiled into this binary.
func Available() bool {
	return true
}

// Runtime returns the verified embedded static Linux OpenVPN 2.7.10 engine and third-party license bundle.
func Runtime() (*bundled.Bundle, error) {
	once.Do(func() {
		bundle, loadEr = bundled.OpenSingleArchive(linuxRuntimeZip)
	})
	return bundle, loadEr
}

// RawZip returns the embedded deterministic Linux runtime zip archive bytes.
func RawZip() []byte {
	return linuxRuntimeZip
}

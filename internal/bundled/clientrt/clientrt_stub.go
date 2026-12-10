//go:build !(windows && amd64) && !(linux && amd64) && !(darwin && arm64)

package clientrt

import "ovpn-manager/internal/bundled"

// Available reports whether an embedded OpenVPN runtime archive is compiled into this binary.
func Available() bool {
	return false
}

// Runtime returns ErrRuntimeNotBundled on platforms without an embedded OpenVPN runtime archive.
func Runtime() (*bundled.Bundle, error) {
	return nil, bundled.ErrRuntimeNotBundled
}

// RawZip returns nil on platforms without an embedded OpenVPN runtime archive.
func RawZip() []byte {
	return nil
}

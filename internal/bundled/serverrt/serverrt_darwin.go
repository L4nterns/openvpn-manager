//go:build darwin && arm64

package serverrt

import (
	"sync"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
)

var (
	once   sync.Once
	bundle *bundled.Bundle
	loadEr error
)

// Available reports whether an embedded OpenVPN server runtime archive is compiled into this binary.
func Available() bool {
	return true
}

// Runtime returns the verified embedded static macOS (darwin/arm64) OpenVPN 2.7.10 runtime shared by server and client.
func Runtime() (*bundled.Bundle, error) {
	once.Do(func() {
		bundle, loadEr = clientrt.Runtime()
	})
	return bundle, loadEr
}

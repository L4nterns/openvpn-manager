//go:build windows && amd64

package clientrt

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"

	"ovpn-manager/internal/bundled"
)

const (
	// PinnedWindowsRuntimeZipSize and PinnedWindowsRuntimeZipSHA256 pin the exact embedded
	// Windows OpenVPN 2.7.10 + ovpn-dco 2.8.15.0 + tap-windows6 9.27 runtime archive so
	// tampered zip archives with rewritten manifests are rejected at load time.
	PinnedWindowsRuntimeZipSize   = 3320254
	PinnedWindowsRuntimeZipSHA256 = "1c918f02443a4a1992f9431c2fe13b926f8f433db756ea7384629c1530552401"
)

//go:embed assets/client_runtime_win64.zip
var clientRuntimeZip []byte

var (
	once   sync.Once
	bundle *bundled.Bundle
	loadEr error
)

// Available reports whether an embedded OpenVPN runtime archive is compiled into this binary.
func Available() bool {
	return true
}

// Runtime returns the verified embedded client OpenVPN engine, tapctl, ovpn-dco driver, and license bundle.
func Runtime() (*bundled.Bundle, error) {
	once.Do(func() {
		if len(clientRuntimeZip) != PinnedWindowsRuntimeZipSize {
			loadEr = fmt.Errorf("%w: Windows 运行时压缩包大小异常（期望 %d，实际 %d）", bundled.ErrIntegrityFailed, PinnedWindowsRuntimeZipSize, len(clientRuntimeZip))
			return
		}
		sum := sha256.Sum256(clientRuntimeZip)
		gotSHA := hex.EncodeToString(sum[:])
		if !strings.EqualFold(gotSHA, PinnedWindowsRuntimeZipSHA256) {
			loadEr = fmt.Errorf("%w: Windows 运行时压缩包 SHA-256 校验不匹配", bundled.ErrIntegrityFailed)
			return
		}
		bundle, loadEr = bundled.OpenSingleArchive(clientRuntimeZip)
	})
	return bundle, loadEr
}

// RawZip returns the embedded deterministic client runtime zip archive bytes.
func RawZip() []byte {
	return clientRuntimeZip
}

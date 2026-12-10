//go:build windows

package clientengine

import "ovpn-manager/internal/infra"

func decodeWindowsTaskQueryBytes(raw []byte) string {
	return string(infra.DecodeWindowsCommandOutput(raw))
}

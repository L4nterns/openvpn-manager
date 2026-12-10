//go:build !windows

package clientengine

func decodeWindowsTaskQueryBytes(raw []byte) string {
	return decodePossibleUTF16LE(raw)
}

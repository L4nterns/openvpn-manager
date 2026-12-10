//go:build !windows

package infra

// IsWindowsTAPMode always returns false on non-Windows platforms.
func IsWindowsTAPMode() bool {
	return false
}

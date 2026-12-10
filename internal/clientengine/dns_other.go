//go:build !darwin && !linux

package clientengine

func applyPlatformTunnelDNS(_ string, _ PushedConfig) (string, error) {
	return "", nil
}

func clearPlatformTunnelDNS(_ string) {}

// CleanupStaleTunnelDNS is a no-op on platforms without host DNS sidecar state.
func CleanupStaleTunnelDNS() {}

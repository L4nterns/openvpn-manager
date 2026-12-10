package clientui

import (
	"fmt"
	"strings"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/version"
)

const (
	WindowLogicalWidth  = 430
	WindowLogicalHeight = 590
)

type DesktopOptions struct {
	Profile       clientengine.LoadedProfile
	Vault         *clientengine.VaultStore
	Engine        *clientengine.SessionEngine
	WaitExitPID   int
	OpenEnvDrawer bool
	AutostartMode bool
}

// prepareAutostartConnect determines whether a --autostart desktop launch should immediately
// initiate a single-shot VPN connection in Go before the UI finishes rendering.
func prepareAutostartConnect(
	opts DesktopOptions,
	vault *clientengine.VaultStore,
	engine *clientengine.SessionEngine,
) (clientengine.ConnectRequest, bool) {
	if !opts.AutostartMode || opts.OpenEnvDrawer || !opts.Profile.Bound || opts.Profile.ProfileHash == "" {
		return clientengine.ConnectRequest{}, false
	}
	if engine == nil || vault == nil || !engine.InspectRuntime().IsElevated {
		return clientengine.ConnectRequest{}, false
	}
	v, err := vault.Load(opts.Profile.ProfileHash)
	if err != nil || !v.AutoLogin || !v.HasSavedPassword() || strings.TrimSpace(v.Username) == "" {
		return clientengine.ConnectRequest{}, false
	}
	effProfile, err := clientengine.EffectiveProfile(opts.Profile.Profile, v.OverrideHost, v.OverridePort)
	if err != nil || strings.TrimSpace(effProfile.ServerHost) == "" {
		return clientengine.ConnectRequest{}, false
	}
	return clientengine.ConnectRequest{
		Profile:     effProfile,
		Username:    v.Username,
		Password:    v.Password,
		Mode:        clientengine.TunnelModeDesktop,
		ProfileHash: opts.Profile.ProfileHash,
	}, true
}

func FormatTrayTooltip(snap clientengine.SessionSnapshot) string {
	switch {
	case snap.Stage == clientengine.StageConnected && snap.VirtualIP != "":
		return fmt.Sprintf("%s - 已连接 (%s)", version.ClientProductName, snap.VirtualIP)
	case snap.Stage == clientengine.StageConnected:
		return version.ClientProductName + " - 已连接"
	case snap.Active:
		return fmt.Sprintf("%s - %s", version.ClientProductName, snap.StageText)
	default:
		return version.ClientProductName + " - 未连接"
	}
}

func WindowTitle(profile clientengine.LoadedProfile) string {
	if profile.Bound && profile.Profile.ProfileName != "" {
		return profile.Profile.ProfileName + " - " + version.ClientProductName
	}
	return version.ClientProductName
}

func singleInstanceKey(profile clientengine.LoadedProfile) string {
	if profile.Bound && profile.ProfileHash != "" {
		return profile.ProfileHash
	}
	return "unbound"
}

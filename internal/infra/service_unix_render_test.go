package infra

import (
	"strings"
	"testing"
)

func TestRenderManagedSystemdUnitTypeNotifyAndHardening(t *testing.T) {
	t.Parallel()

	paths := RuntimePaths{
		DataDir:    DefaultLinuxServerDataDir,
		ConfigDir:  DefaultLinuxServerDataDir + "/config",
		LogDir:     DefaultLinuxServerDataDir + "/log",
		OpenVPNExe: "/var/lib/enterprise-vpn/runtime/0123456789abcdef/bin/openvpn",
		ServiceExe: DefaultLinuxServerServiceExe,
	}
	unit, err := RenderManagedSystemdUnit(paths)
	if err != nil {
		t.Fatalf("RenderManagedSystemdUnit failed: %v", err)
	}

	for _, want := range []string{
		"\nType=notify\n",
		"\nNotifyAccess=main\n",
		"\nTimeoutStartSec=30\n",
		"\nRestart=on-failure\n",
		"\nRestartSec=5s\n",
		"\nKillMode=mixed\n",
		"\nTimeoutStopSec=15s\n",
		"\nLimitNOFILE=65536\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("rendered systemd unit missing %q:\n%s", strings.TrimSpace(want), unit)
		}
	}
	if strings.Contains(unit, "Type=simple") {
		t.Fatalf("rendered systemd unit must NOT use Type=simple:\n%s", unit)
	}
}

func TestEscapeSystemdExecArgEscapesDollarAndRender(t *testing.T) {
	t.Parallel()

	if got := EscapeSystemdExecArg(`/opt/$HOME/${FOO}/100%data/"a\b"`); got != `"/opt/$$HOME/$${FOO}/100%%data/\"a\\b\""` {
		t.Fatalf("EscapeSystemdExecArg mismatch: got=%q", got)
	}
	paths := RuntimePaths{
		DataDir:            "/opt/corp/$ENV/server",
		ConfigDir:          "/opt/corp/$ENV/server/config",
		LogDir:             "/opt/corp/$ENV/server/log",
		OpenVPNDir:         "/opt/ovpn/${VER}",
		OpenVPNExe:         "/opt/ovpn/${VER}/bin/openvpn",
		ServiceExe:         DefaultLinuxServerServiceExe,
		ExplicitOpenVPNDir: true,
	}
	unit, err := RenderManagedSystemdUnit(paths)
	if err != nil {
		t.Fatalf("RenderManagedSystemdUnit failed: %v", err)
	}
	if !strings.Contains(unit, `--data-dir "/opt/corp/$$ENV/server"`) {
		t.Fatalf("expected $ escaped to $$ in --data-dir:\n%s", unit)
	}
	if !strings.Contains(unit, `--openvpn-dir "/opt/ovpn/$${VER}"`) {
		t.Fatalf("expected $ escaped to $$ in --openvpn-dir:\n%s", unit)
	}
}

func TestIsUnixSystemBinaryDir(t *testing.T) {
	t.Parallel()

	for _, sysDir := range []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/opt/homebrew/sbin"} {
		if !isUnixSystemBinaryDir(sysDir) {
			t.Errorf("expected isUnixSystemBinaryDir(%q) = true", sysDir)
		}
	}
	for _, customDir := range []string{"/opt/custom-ovpn", "/var/lib/enterprise-vpn/runtime/0123456789abcdef"} {
		if isUnixSystemBinaryDir(customDir) {
			t.Errorf("expected isUnixSystemBinaryDir(%q) = false", customDir)
		}
	}
}

func TestParseSystemdUnitArgsRoundTrip(t *testing.T) {
	t.Parallel()

	// 1. Custom data-dir and explicit openvpn-dir containing spaces, $, %, quotes, and backslashes.
	paths := RuntimePaths{
		DataDir:            `/srv/corp vpn/$ENV/100%data`,
		ConfigDir:          `/srv/corp vpn/$ENV/100%data/config`,
		LogDir:             `/srv/corp vpn/$ENV/100%data/log`,
		OpenVPNDir:         `/opt/ovpn "${VER}"/bin\root`,
		OpenVPNExe:         `/opt/ovpn "${VER}"/bin\root/openvpn`,
		ServiceExe:         DefaultLinuxServerServiceExe,
		ExplicitOpenVPNDir: true,
	}
	unit, err := RenderManagedSystemdUnit(paths)
	if err != nil {
		t.Fatalf("RenderManagedSystemdUnit failed: %v", err)
	}
	gotExe, gotData, gotOvpn, ok := ParseSystemdUnitArgs(unit)
	if !ok {
		t.Fatalf("ParseSystemdUnitArgs failed on rendered unit:\n%s", unit)
	}
	if gotExe != DefaultLinuxServerServiceExe || gotData != paths.DataDir || gotOvpn != "/opt/ovpn \"${VER}\"/bin/root" {
		t.Fatalf("ParseSystemdUnitArgs mismatch: exe=%q data=%q ovpn=%q", gotExe, gotData, gotOvpn)
	}

	// 2. Unit without --openvpn-dir.
	pathsNoOvpn := RuntimePaths{
		DataDir:    "/srv/custom-vpn",
		ConfigDir:  "/srv/custom-vpn/config",
		LogDir:     "/srv/custom-vpn/log",
		OpenVPNExe: "/var/lib/enterprise-vpn/runtime/0123456789abcdef/bin/openvpn",
		ServiceExe: DefaultLinuxServerServiceExe,
	}
	unit2, err := RenderManagedSystemdUnit(pathsNoOvpn)
	if err != nil {
		t.Fatalf("RenderManagedSystemdUnit failed: %v", err)
	}
	gotExe2, gotData2, gotOvpn2, ok2 := ParseSystemdUnitArgs(unit2)
	if !ok2 || gotExe2 != DefaultLinuxServerServiceExe || gotData2 != "/srv/custom-vpn" || gotOvpn2 != "" {
		t.Fatalf("ParseSystemdUnitArgs(no ovpn) mismatch: ok=%v exe=%q data=%q ovpn=%q", ok2, gotExe2, gotData2, gotOvpn2)
	}
}

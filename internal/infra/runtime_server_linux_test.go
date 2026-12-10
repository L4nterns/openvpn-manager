//go:build linux

package infra

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/domain"
)

func TestLinuxResolveRuntimePathsAndExplicitOverride(t *testing.T) {
	root := t.TempDir()
	appDir := filepath.Join(root, "app")
	dataDir := filepath.Join(root, "data")
	customOvpn := filepath.Join(root, "custom-ovpn")
	if err := os.MkdirAll(filepath.Join(customOvpn, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(customOvpn, "bin", "openvpn")
	if err := os.WriteFile(fakeBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Explicit override resolves openvpn inside the provided directory only.
	pExplicit := ResolveRuntimePaths(appDir, dataDir, customOvpn)
	if !pExplicit.ExplicitOpenVPNDir || !pExplicit.OpenVPNInstalled || pExplicit.OpenVPNExe != fakeBin {
		t.Fatalf("unexpected explicit runtime paths: %+v", pExplicit)
	}
	if pExplicit.ConfigDir != filepath.Join(customOvpn, "config") || pExplicit.LogDir != filepath.Join(customOvpn, "log") {
		t.Fatalf("unexpected explicit config/log dirs: cfg=%s log=%s", pExplicit.ConfigDir, pExplicit.LogDir)
	}

	// Missing binary in explicit directory fails closed.
	emptyDir := filepath.Join(root, "empty-ovpn")
	_ = os.MkdirAll(emptyDir, 0o755)
	if _, _, _, err := EnsureLinuxServerOpenVPN(emptyDir); err == nil || !strings.Contains(err.Error(), "未找到可执行的 openvpn") {
		t.Fatalf("expected missing binary error for empty explicit dir, got %v", err)
	}

	// Default resolution reports BundledRuntimeAvailable on linux/amd64 and keeps ConfigDir/LogDir under dataDir.
	pDefault := ResolveRuntimePaths(appDir, dataDir, "")
	if pDefault.ExplicitOpenVPNDir {
		t.Fatal("expected ExplicitOpenVPNDir=false")
	}
	if pDefault.ConfigDir != filepath.Join(dataDir, "config") || pDefault.LogDir != filepath.Join(dataDir, "log") {
		t.Fatalf("unexpected default config/log dirs: cfg=%s log=%s", pDefault.ConfigDir, pDefault.LogDir)
	}
	if !pDefault.BundledRuntimeAvailable {
		t.Fatal("expected BundledRuntimeAvailable=true on linux/amd64")
	}
	if gotVer := BundledOpenVPNVersion(); gotVer != "OpenVPN 2.7.10" {
		t.Fatalf("BundledOpenVPNVersion() = %q, want OpenVPN 2.7.10", gotVer)
	}

	// Empty dataDir resolves to machine-level /var/lib/enterprise-vpn/server and allows running from /home/*/Downloads.
	pMachine := ResolveRuntimePaths("/home/alice/Downloads", "", "")
	if pMachine.DataDir != DefaultLinuxServerDataDir {
		t.Fatalf("default Linux DataDir = %q, want %q", pMachine.DataDir, DefaultLinuxServerDataDir)
	}
	if pMachine.UnderUserProfile {
		t.Fatalf("expected UnderUserProfile=false for machine default DataDir %q", pMachine.DataDir)
	}
	for _, unsafe := range []string{"/home/alice/data", "/tmp/vpn", "/var/tmp/vpn", "/run/user/1000/vpn"} {
		if !IsUnderUserProfile(unsafe) {
			t.Errorf("expected IsUnderUserProfile(%q) = true", unsafe)
		}
	}
}

func TestLinuxServiceControllerQueryStateAutoStartAndDaemonHandover(t *testing.T) {
	dir := t.TempDir()
	unitPath := filepath.Join(dir, "enterprise-vpn-server.service")
	dataDir := filepath.Join(dir, "server-data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	paths := RuntimePaths{
		DataDir:          dataDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       filepath.Join(dir, "openvpn"),
		OpenVPNInstalled: true,
	}

	// When systemd is active on host and the managed unit file is not installed yet,
	// QueryState must report ServiceNotInstalled even if the shared OpenVPN binary exists.
	ctlSystemd := &LinuxServiceController{
		Paths:              paths,
		SystemdUnit:        ManagedSystemdUnitName,
		SystemdUnitPath:    unitPath,
		systemdAvailableFn: func() bool { return true },
	}
	if st, err := ctlSystemd.QueryState(); err != nil || st != domain.ServiceNotInstalled {
		t.Fatalf("systemd host without managed unit: got state=%s err=%v, want NOT_INSTALLED", st, err)
	}

	// On non-systemd hosts where OpenVPN is already present and no PID is running, state is STOPPED.
	ctlNoSystemd := &LinuxServiceController{
		Paths:              paths,
		SystemdUnit:        ManagedSystemdUnitName,
		SystemdUnitPath:    unitPath,
		systemdAvailableFn: func() bool { return false },
	}
	if st, err := ctlNoSystemd.QueryState(); err != nil || st != domain.ServiceStopped {
		t.Fatalf("non-systemd host with binary ready: got state=%s err=%v, want STOPPED", st, err)
	}

	// Install() creates DataDir, stops stray standalone daemon PID, enables unit, and starts systemd takeover.
	_ = os.MkdirAll(cfgDir, 0o700)
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)
	var cmds []string
	daemonStopped := false
	unitActive := false
	ctlInstall := &LinuxServiceController{
		Paths:              paths,
		SystemdUnit:        ManagedSystemdUnitName,
		SystemdUnitPath:    unitPath,
		ServiceExe:         filepath.Join(dir, "bin", "enterprise-vpn-server"),
		systemdAvailableFn: func() bool { return true },
		isAdminFn:          func() bool { return true },
		stageServiceExeFn: func(dst string) error {
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, []byte("fake-enterprise-vpn-server"), 0o755)
		},
		stopManagedPIDFn: func(time.Duration) (int, bool, error) {
			daemonStopped = true
			return 4321, true, nil
		},
		runCmd: func(name string, args ...string) ([]byte, error) {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			if len(args) >= 1 {
				switch args[0] {
				case "is-enabled":
					return []byte("enabled\n"), nil
				case "start":
					unitActive = true
					return []byte("ok"), nil
				case "stop":
					unitActive = false
					return []byte("ok"), nil
				case "is-active":
					if unitActive {
						return []byte("active\n"), nil
					}
					return []byte("inactive\n"), nil
				}
			}
			return []byte("ok"), nil
		},
	}
	logs, err := ctlInstall.Install()
	if err != nil {
		t.Fatalf("Install() failed: %v", err)
	}
	if !daemonStopped {
		t.Fatal("expected Install() to stop stray standalone daemon before systemd takeover")
	}
	if _, err := os.Stat(dataDir); err != nil {
		t.Fatalf("expected DataDir created by Install(): %v", err)
	}
	wantCmds := []string{
		"systemctl daemon-reload",
		"systemctl enable enterprise-vpn-server.service",
		"systemctl is-active enterprise-vpn-server.service",
		"systemctl daemon-reload",
		"systemctl start enterprise-vpn-server.service",
		"systemctl is-active enterprise-vpn-server.service",
	}
	if !reflect.DeepEqual(cmds, wantCmds) {
		t.Fatalf("Install() systemctl sequence = %v, want %v (logs=%v)", cmds, wantCmds, logs)
	}
	if enabled, err := ctlInstall.QueryAutoStart(); err != nil || !enabled {
		t.Fatalf("QueryAutoStart = %v, %v; want true", enabled, err)
	}
	cmds = nil
	if err := ctlInstall.SetAutoStart(false); err != nil {
		t.Fatalf("SetAutoStart(false) failed: %v", err)
	}
	if !reflect.DeepEqual(cmds, []string{"systemctl disable enterprise-vpn-server.service"}) {
		t.Fatalf("SetAutoStart(false) cmds = %v", cmds)
	}
	unitRaw, err := os.ReadFile(unitPath)
	if err != nil || !strings.Contains(string(unitRaw), "service run --data-dir") {
		t.Fatalf("expected systemd unit to invoke self-hosted service run, got:\n%s (err=%v)", string(unitRaw), err)
	}
}

func TestAppendLinuxServiceDiagnosticLogRotatesOversizedFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "server.log")
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(DefaultMaxLogFileBytes + 1024); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	origInfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	appendLinuxServiceDiagnosticLog(logPath, "启动前校验失败测试")

	st, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("expected fresh server.log after rotation: %v", err)
	}
	if !os.SameFile(origInfo, st) {
		t.Fatalf("expected copy-truncate rotation to preserve live server.log inode")
	}
	if st.Size() >= 4096 {
		t.Fatalf("expected rotated fresh server.log < 4 KiB, got %d bytes", st.Size())
	}
	if bak, err := os.Stat(logPath + ".1"); err != nil || bak.Size() != DefaultMaxLogFileBytes {
		t.Fatalf("expected backup .1 with trailing max size %d, got %v err=%v", DefaultMaxLogFileBytes, bak, err)
	}
}

func TestLinuxRuntimeCleanupPreservesSharedClientRuntime(t *testing.T) {
	root := t.TempDir()
	rtRoot := filepath.Join(root, "enterprise-vpn", "runtime")
	rtSub := filepath.Join(rtRoot, "0123456789abcdef")
	systemdDir := filepath.Join(root, "systemd")
	_ = os.MkdirAll(rtSub, 0o755)
	_ = os.MkdirAll(systemdDir, 0o755)
	if err := WriteManagedRuntimeMarker(rtSub, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}

	// When enterprise-vpn-client-*.service exists, shared runtime must be preserved.
	clientUnit := filepath.Join(systemdDir, "enterprise-vpn-client-corp.service")
	_ = os.WriteFile(clientUnit, []byte("[Unit]\n"), 0o644)
	if _, err := cleanupBundledServerRuntimeLinux(linuxRuntimeCleanupOpts{
		runtimeRootDir: rtRoot,
		systemdDir:     systemdDir,
		openVPNDir:     rtSub,
	}); err != nil {
		t.Fatalf("cleanup with client unit failed: %v", err)
	}
	if _, err := os.Stat(rtSub); err != nil {
		t.Fatalf("shared runtime must be preserved while client unit exists: %v", err)
	}

	// Once client unit is absent, a co-located client binary in bin/ STILL preserves shared runtime.
	_ = os.Remove(clientUnit)
	binDir := filepath.Join(root, "enterprise-vpn", "bin")
	_ = os.MkdirAll(binDir, 0o755)
	clientBin := filepath.Join(binDir, "enterprise-vpn-client-corp")
	_ = os.WriteFile(clientBin, []byte("client"), 0o755)
	if _, err := cleanupBundledServerRuntimeLinux(linuxRuntimeCleanupOpts{
		runtimeRootDir: rtRoot,
		systemdDir:     systemdDir,
		serviceExePath: filepath.Join(binDir, "enterprise-vpn-server"),
		openVPNDir:     rtSub,
	}); err != nil {
		t.Fatalf("cleanup with co-located client bin failed: %v", err)
	}
	if _, err := os.Stat(rtSub); err != nil {
		t.Fatalf("shared runtime must be preserved while co-located client binary exists: %v", err)
	}

	// Once both client unit and client binary are absent, an actively flocked <enterpriseRoot>/run/tunnel.lock
	// STILL preserves shared runtime (protects active interactive client tunnels).
	_ = os.Remove(clientBin)
	runDir := filepath.Join(root, "enterprise-vpn", "run")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	lockPath := filepath.Join(runDir, "tunnel.lock")
	lockFD, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatalf("open tunnel.lock: %v", err)
	}
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(lockFD)
		t.Fatalf("flock tunnel.lock: %v", err)
	}
	if _, err := cleanupBundledServerRuntimeLinux(linuxRuntimeCleanupOpts{
		runtimeRootDir: rtRoot,
		systemdDir:     systemdDir,
		serviceExePath: filepath.Join(binDir, "enterprise-vpn-server"),
		openVPNDir:     rtSub,
	}); err != nil {
		_ = unix.Flock(lockFD, unix.LOCK_UN)
		_ = unix.Close(lockFD)
		t.Fatalf("cleanup with active tunnel.lock failed: %v", err)
	}
	if _, err := os.Stat(rtSub); err != nil {
		_ = unix.Flock(lockFD, unix.LOCK_UN)
		_ = unix.Close(lockFD)
		t.Fatalf("shared runtime must be preserved while interactive tunnel.lock is actively held: %v", err)
	}
	_ = unix.Flock(lockFD, unix.LOCK_UN)
	_ = unix.Close(lockFD)

	// Once tunnel.lock is released, managed runtime dir is removed cleanly.
	if _, err := cleanupBundledServerRuntimeLinux(linuxRuntimeCleanupOpts{
		runtimeRootDir: rtRoot,
		systemdDir:     systemdDir,
		serviceExePath: filepath.Join(binDir, "enterprise-vpn-server"),
		openVPNDir:     rtSub,
	}); err != nil {
		t.Fatalf("cleanup without client unit, binary, or active tunnel failed: %v", err)
	}
	if _, err := os.Stat(rtSub); !os.IsNotExist(err) {
		t.Fatalf("expected managed runtime removed when no client units, binaries, or active tunnels exist")
	}
}

func TestLinuxQueryStateUpgradeAndExplicitSymlinkOpenVPN(t *testing.T) {
	// 1. Live upgrade: QueryState must still detect running systemd unit even if new bundle fingerprint is not extracted yet (OpenVPNInstalled=false).
	dir := t.TempDir()
	unitPath := filepath.Join(dir, ManagedSystemdUnitName)
	if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctl := &LinuxServiceController{
		Paths: RuntimePaths{
			DataDir:          filepath.Join(dir, "server"),
			OpenVPNInstalled: false,
		},
		SystemdUnit:        ManagedSystemdUnitName,
		SystemdUnitPath:    unitPath,
		systemdAvailableFn: func() bool { return true },
		runCmd: func(_ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return []byte(""), nil
		},
	}
	if st, err := ctl.QueryState(); err != nil || st != domain.ServiceRunning {
		t.Fatalf("QueryState during live upgrade (OpenVPNInstalled=false) = (%s, %v), want RUNNING", st, err)
	}

	// 2. Explicit --openvpn-dir pointing to a symlinked binary resolves to the real regular executable.
	realDir := filepath.Join(dir, "real")
	linkDir := filepath.Join(dir, "sbin")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(realDir, "openvpn")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(linkDir, "openvpn")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}
	resolved := detectExplicitLinuxOpenVPNBinary(linkDir)
	if resolved == "" {
		t.Fatal("expected detectExplicitLinuxOpenVPNBinary to resolve symlinked openvpn")
	}
	wantReal, _ := filepath.EvalSymlinks(realBin)
	if resolved != wantReal {
		t.Fatalf("resolved binary = %q, want %q", resolved, wantReal)
	}
}

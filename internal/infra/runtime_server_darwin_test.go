//go:build darwin

package infra

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

func TestDarwinResolveRuntimePathsAndReparseWhitelist(t *testing.T) {
	root := t.TempDir()
	// t.TempDir() on macOS lives under /var/folders/... where /var -> private/var.
	// CheckNotReparsePoint must allow Apple's root /var symlink while rejecting any user symlink.
	if err := CheckNotReparsePoint(root); err != nil {
		t.Fatalf("CheckNotReparsePoint(%q) unexpectedly failed on macOS TempDir: %v", root, err)
	}
	targetFile := filepath.Join(root, "real.txt")
	if err := os.WriteFile(targetFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	evilLink := filepath.Join(root, "evil-link")
	if err := os.Symlink(targetFile, evilLink); err != nil {
		t.Fatal(err)
	}
	if err := CheckNotReparsePoint(evilLink); err == nil {
		t.Fatal("expected user symlink rejected by CheckNotReparsePoint")
	}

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

	pExplicit := ResolveRuntimePaths(appDir, dataDir, customOvpn)
	if !pExplicit.ExplicitOpenVPNDir || !pExplicit.OpenVPNInstalled || pExplicit.OpenVPNExe != fakeBin {
		t.Fatalf("unexpected explicit runtime paths: %+v", pExplicit)
	}
	if pExplicit.ConfigDir != filepath.Join(customOvpn, "config") || pExplicit.LogDir != filepath.Join(customOvpn, "log") {
		t.Fatalf("unexpected explicit directory config/log dirs: cfg=%s log=%s", pExplicit.ConfigDir, pExplicit.LogDir)
	}

	// Explicit regular executable file or system binary dir MUST keep ConfigDir/LogDir under DataDir.
	pExplicitFile := ResolveRuntimePaths(appDir, dataDir, fakeBin)
	if !pExplicitFile.ExplicitOpenVPNDir || !pExplicitFile.OpenVPNInstalled || pExplicitFile.OpenVPNExe != fakeBin {
		t.Fatalf("unexpected explicit file runtime paths: %+v", pExplicitFile)
	}
	if pExplicitFile.ConfigDir != filepath.Join(dataDir, "config") || pExplicitFile.LogDir != filepath.Join(dataDir, "log") {
		t.Fatalf("explicit binary file must keep config/log under dataDir: cfg=%s log=%s", pExplicitFile.ConfigDir, pExplicitFile.LogDir)
	}
	pSysDir := ResolveRuntimePaths(appDir, dataDir, "/opt/homebrew/sbin")
	if pSysDir.ConfigDir != filepath.Join(dataDir, "config") || pSysDir.LogDir != filepath.Join(dataDir, "log") {
		t.Fatalf("system binary dir must keep config/log under dataDir: cfg=%s log=%s", pSysDir.ConfigDir, pSysDir.LogDir)
	}

	pDefault := ResolveRuntimePaths(appDir, dataDir, "")
	if pDefault.ExplicitOpenVPNDir {
		t.Fatal("expected ExplicitOpenVPNDir=false")
	}
	if !pDefault.BundledRuntimeAvailable {
		t.Fatal("expected BundledRuntimeAvailable=true on darwin/arm64")
	}
	if gotVer := BundledOpenVPNVersion(); gotVer != "OpenVPN 2.7.10" {
		t.Fatalf("BundledOpenVPNVersion() = %q, want OpenVPN 2.7.10", gotVer)
	}

	pMachine := ResolveRuntimePaths("/Users/alice/Downloads", "", "")
	if pMachine.DataDir != DefaultDarwinServerDataDir {
		t.Fatalf("default Darwin DataDir = %q, want %q", pMachine.DataDir, DefaultDarwinServerDataDir)
	}
	if pMachine.ServiceExe != DefaultDarwinServerServiceExe {
		t.Fatalf("default Darwin ServiceExe = %q, want %q", pMachine.ServiceExe, DefaultDarwinServerServiceExe)
	}
	if pMachine.UnderUserProfile {
		t.Fatalf("expected UnderUserProfile=false for machine default DataDir %q", pMachine.DataDir)
	}
	for _, unsafe := range []string{"/Users/alice/data", "/tmp/vpn", "/private/tmp/vpn", "/var/folders/xx/yy/T/vpn"} {
		if !IsUnderUserProfile(unsafe) {
			t.Errorf("expected IsUnderUserProfile(%q) = true", unsafe)
		}
	}
}

func TestDarwinServiceControllerStatesAndAutoStart(t *testing.T) {
	dir := t.TempDir()
	plistPath := filepath.Join(dir, "com.enterprisevpn.server.plist")
	dataDir := filepath.Join(dir, "server-data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	_ = os.MkdirAll(cfgDir, 0o700)
	_ = os.MkdirAll(logDir, 0o700)
	_ = os.MkdirAll(filepath.Join(dir, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "bin", "enterprise-vpn-server"), []byte("stub"), 0o755)
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)

	paths := RuntimePaths{
		DataDir:          dataDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       filepath.Join(dir, "openvpn"),
		ServiceExe:       filepath.Join(dir, "bin", "enterprise-vpn-server"),
		OpenVPNInstalled: true,
	}

	loaded := false
	running := false
	var cmds []string
	ctl := &DarwinServiceController{
		Paths:        paths,
		LaunchdLabel: ManagedDarwinLaunchdLabel,
		PlistPath:    plistPath,
		ServiceExe:   paths.ServiceExe,
		MgmtPort:     version.MgmtPort,
		NetInspector: &darwinTestNetInspector{
			listening: map[fakePortKey]bool{
				{proto: domain.ProtoTCP, port: version.MgmtPort, bindIP: version.MgmtHost}: true,
				{proto: domain.ProtoUDP, port: 1194, bindIP: ""}:                           true,
			},
		},
		isAdminFn: func() bool { return true },
		readManagedPIDFn: func() (int, bool) {
			if running {
				return 9001, true
			}
			return 0, false
		},
		stopManagedPIDFn: func(time.Duration) (int, bool, error) {
			running = false
			return 0, false, nil
		},
		runCmd: func(name string, args ...string) ([]byte, int, error) {
			cmdLine := name + " " + strings.Join(args, " ")
			cmds = append(cmds, cmdLine)
			if name == "/bin/launchctl" && len(args) >= 1 {
				switch args[0] {
				case "print":
					if !loaded {
						return []byte("Could not find service"), 113, os.ErrNotExist
					}
					if running {
						return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
					}
					return []byte("system/com.enterprisevpn.server = {\n\tstate = waiting\n}\n"), 0, nil
				case "bootstrap":
					loaded = true
					return []byte(""), 0, nil
				case "kickstart":
					running = true
					return []byte(""), 0, nil
				case "bootout":
					loaded = false
					running = false
					return []byte(""), 0, nil
				}
			}
			if name == "/usr/bin/plutil" {
				return []byte(plistPath + ": OK\n"), 0, nil
			}
			return []byte("ok"), 0, nil
		},
	}

	if st, err := ctl.QueryState(); err != nil || st != domain.ServiceNotInstalled {
		t.Fatalf("before plist: state=%s err=%v, want NOT_INSTALLED", st, err)
	}
	if err := ctl.writeAndLintPlist(true); err != nil {
		t.Fatalf("writeAndLintPlist failed: %v", err)
	}
	if st, err := ctl.QueryState(); err != nil || st != domain.ServiceStopped {
		t.Fatalf("after plist before start: state=%s err=%v, want STOPPED", st, err)
	}
	if on, err := ctl.QueryAutoStart(); err != nil || !on {
		t.Fatalf("QueryAutoStart = %v, %v; want true", on, err)
	}
	if err := ctl.SetAutoStart(false); err != nil {
		t.Fatalf("SetAutoStart(false) failed: %v", err)
	}
	if on, err := ctl.QueryAutoStart(); err != nil || on {
		t.Fatalf("QueryAutoStart after false = %v, %v; want false", on, err)
	}
	if err := ctl.Start(5 * time.Second); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if st, err := ctl.QueryState(); err != nil || st != domain.ServiceRunning {
		t.Fatalf("after Start: state=%s err=%v, want RUNNING", st, err)
	}
	if err := ctl.Stop(5 * time.Second); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if st, err := ctl.QueryState(); err != nil || st != domain.ServiceStopped {
		t.Fatalf("after Stop: state=%s err=%v, want STOPPED", st, err)
	}
	if err := ctl.Uninstall(5 * time.Second); err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if st, err := ctl.QueryState(); err != nil || st != domain.ServiceNotInstalled {
		t.Fatalf("after Uninstall: state=%s err=%v, want NOT_INSTALLED", st, err)
	}
}

func TestDarwinRuntimeCleanupPreservesSharedClientRuntime(t *testing.T) {
	root := t.TempDir()
	rtRoot := filepath.Join(root, "EnterpriseVPN", "runtime")
	rtSub := filepath.Join(rtRoot, "0123456789abcdef")
	daemonsDir := filepath.Join(root, "LaunchDaemons")
	_ = os.MkdirAll(rtSub, 0o755)
	_ = os.MkdirAll(daemonsDir, 0o755)
	if err := WriteManagedRuntimeMarker(rtSub, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}

	clientPlist := filepath.Join(daemonsDir, "com.enterprisevpn.client-service.corp.plist")
	_ = os.WriteFile(clientPlist, []byte("<plist/>"), 0o644)
	if _, err := cleanupBundledServerRuntimeDarwin(darwinRuntimeCleanupOpts{
		runtimeRootDir:   rtRoot,
		launchDaemonsDir: daemonsDir,
		openVPNDir:       rtSub,
	}); err != nil {
		t.Fatalf("cleanup with client plist failed: %v", err)
	}
	if _, err := os.Stat(rtSub); err != nil {
		t.Fatalf("shared runtime must be preserved while client plist exists: %v", err)
	}

	_ = os.Remove(clientPlist)
	binDir := filepath.Join(root, "EnterpriseVPN", "bin")
	_ = os.MkdirAll(binDir, 0o755)
	clientBin := filepath.Join(binDir, "enterprise-vpn-client-corp")
	_ = os.WriteFile(clientBin, []byte("client"), 0o755)
	if _, err := cleanupBundledServerRuntimeDarwin(darwinRuntimeCleanupOpts{
		runtimeRootDir:   rtRoot,
		launchDaemonsDir: daemonsDir,
		serviceExePath:   filepath.Join(binDir, "enterprise-vpn-server"),
		openVPNDir:       rtSub,
	}); err != nil {
		t.Fatalf("cleanup with co-located client bin failed: %v", err)
	}
	if _, err := os.Stat(rtSub); err != nil {
		t.Fatalf("shared runtime must be preserved while co-located client binary exists: %v", err)
	}

	_ = os.Remove(clientBin)
	runDir := filepath.Join(root, "EnterpriseVPN", "run")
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
	if _, err := cleanupBundledServerRuntimeDarwin(darwinRuntimeCleanupOpts{
		runtimeRootDir:   rtRoot,
		launchDaemonsDir: daemonsDir,
		serviceExePath:   filepath.Join(binDir, "enterprise-vpn-server"),
		openVPNDir:       rtSub,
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

	if _, err := cleanupBundledServerRuntimeDarwin(darwinRuntimeCleanupOpts{
		runtimeRootDir:   rtRoot,
		launchDaemonsDir: daemonsDir,
		serviceExePath:   filepath.Join(binDir, "enterprise-vpn-server"),
		openVPNDir:       rtSub,
	}); err != nil {
		t.Fatalf("cleanup without client plist, binary, or active tunnel failed: %v", err)
	}
	if _, err := os.Stat(rtSub); !os.IsNotExist(err) {
		t.Fatalf("expected managed runtime removed when no client plists, binaries, or active tunnels exist")
	}
}

func TestAppendDarwinServiceDiagnosticLogRotatesOversizedFile(t *testing.T) {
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

	appendDarwinServiceDiagnosticLog(logPath, "启动前校验失败测试")

	st, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("expected rotated fresh server.log: %v", err)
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

func TestDarwinQueryStateUpgradeAndExplicitSymlinkOpenVPN(t *testing.T) {
	// 1. Live upgrade: QueryState must still detect running launchd plist even when new bundle fingerprint is not extracted yet (OpenVPNInstalled=false).
	dir := t.TempDir()
	plistPath := filepath.Join(dir, "com.enterprisevpn.server.plist")
	if err := os.WriteFile(plistPath, []byte("<plist></plist>"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctl := &DarwinServiceController{
		Paths: RuntimePaths{
			DataDir:          filepath.Join(dir, "server"),
			OpenVPNInstalled: false,
		},
		LaunchdLabel: ManagedDarwinLaunchdLabel,
		PlistPath:    plistPath,
		runCmd: func(name string, args ...string) ([]byte, int, error) {
			if name == "/bin/launchctl" && len(args) > 0 && args[0] == "print" {
				return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 4242\n}\n"), 0, nil
			}
			return nil, 1, os.ErrNotExist
		},
	}
	if st, err := ctl.QueryState(); err != nil || st != domain.ServiceRunning {
		t.Fatalf("QueryState during live upgrade (OpenVPNInstalled=false) = (%s, %v), want RUNNING", st, err)
	}

	// 2. Explicit --openvpn-dir pointing to Homebrew-style symlink resolves to the real regular executable.
	cellarDir := filepath.Join(dir, "Cellar", "openvpn", "sbin")
	brewSbin := filepath.Join(dir, "homebrew", "sbin")
	if err := os.MkdirAll(cellarDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(brewSbin, 0o755); err != nil {
		t.Fatal(err)
	}
	realBin := filepath.Join(cellarDir, "openvpn")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	linkBin := filepath.Join(brewSbin, "openvpn")
	if err := os.Symlink(realBin, linkBin); err != nil {
		t.Fatal(err)
	}
	resolved := detectExplicitDarwinOpenVPNBinary(brewSbin)
	if resolved == "" {
		t.Fatal("expected detectExplicitDarwinOpenVPNBinary to resolve Homebrew-style symlink")
	}
	wantReal, _ := filepath.EvalSymlinks(realBin)
	if resolved != wantReal {
		t.Fatalf("resolved binary = %q, want %q", resolved, wantReal)
	}
}

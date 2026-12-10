//go:build darwin

package infra

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

type darwinTestNetInspector struct {
	mu         sync.Mutex
	listening  map[fakePortKey]bool
	pidsByPort map[int][]int
	pidErr     error
}

func (f *darwinTestNetInspector) IsPortListening(proto domain.Proto, port int, bindIP string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listening[fakePortKey{proto: proto, port: port, bindIP: bindIP}], nil
}
func (f *darwinTestNetInspector) LocalTCPListenerPIDs(port int) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pidErr != nil {
		return nil, f.pidErr
	}
	return append([]int(nil), f.pidsByPort[port]...), nil
}
func (f *darwinTestNetInspector) VerifyLocalTCPPortOwner(int, string) error { return nil }
func (f *darwinTestNetInspector) IsIPv4ForwardingEnabled() (bool, error)    { return true, nil }

func TestDarwinServiceControllerStartPollsPortReadinessAndFailsFastOnExit(t *testing.T) {
	t.Parallel()

	makeBase := func(t *testing.T) (RuntimePaths, string) {
		t.Helper()
		dir := t.TempDir()
		plistPath := filepath.Join(dir, "com.enterprisevpn.server.plist")
		dataDir := filepath.Join(dir, "server-data")
		cfgDir := filepath.Join(dataDir, "config")
		logDir := filepath.Join(dataDir, "log")
		for _, d := range []string{cfgDir, logDir, filepath.Join(dir, "bin")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		svcExe := filepath.Join(dir, "bin", "enterprise-vpn-server")
		if err := os.WriteFile(svcExe, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
		paths := RuntimePaths{
			DataDir:          dataDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       filepath.Join(dir, "openvpn"),
			ServiceExe:       svcExe,
			AuthExeOverride:  svcExe,
			OpenVPNInstalled: true,
		}
		cfg := domain.DefaultServerNetworkConfig()
		rendered, err := domain.BuildServerConfig(paths.ToDomainServerPaths(), cfg, version.MgmtPort, nil)
		if err != nil {
			t.Fatalf("BuildServerConfig: %v", err)
		}
		if err := os.WriteFile(paths.ServerOVPN(), []byte(rendered), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plistPath, []byte("<plist><key>RunAtLoad</key><true/></plist>"), 0o644); err != nil {
			t.Fatal(err)
		}
		return paths, plistPath
	}

	mgmtKey := fakePortKey{proto: domain.ProtoTCP, port: version.MgmtPort, bindIP: version.MgmtHost}
	vpnKey := fakePortKey{proto: domain.ProtoUDP, port: 1194, bindIP: ""}

	// 1. launchd transitions spawning -> running; Start waits until BOTH mgmt and business ports are ready.
	{
		paths, plistPath := makeBase(t)
		netInsp := &darwinTestNetInspector{listening: map[fakePortKey]bool{}}
		printCalls := 0
		loaded := false
		ctl := &DarwinServiceController{
			Paths:           paths,
			LaunchdLabel:    ManagedDarwinLaunchdLabel,
			PlistPath:       plistPath,
			ServiceExe:      paths.ServiceExe,
			MgmtPort:        version.MgmtPort,
			NetInspector:    netInsp,
			pollIntervalDur: 5 * time.Millisecond,
			isAdminFn:       func() bool { return true },
			readManagedPIDFn: func() (int, bool) {
				// Even if PID is alive immediately, Start must wait for real port readiness.
				return 9001, true
			},
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "bootstrap":
						loaded = true
						return nil, 0, nil
					case "kickstart":
						return nil, 0, nil
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						printCalls++
						switch printCalls {
						case 1:
							return []byte("system/com.enterprisevpn.server = {\n\tstate = spawning\n}\n"), 0, nil
						case 2:
							netInsp.mu.Lock()
							netInsp.listening[mgmtKey] = true
							netInsp.mu.Unlock()
							return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
						default:
							netInsp.mu.Lock()
							netInsp.listening[mgmtKey] = true
							netInsp.listening[vpnKey] = true
							netInsp.mu.Unlock()
							return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
						}
					}
				}
				return nil, 0, nil
			},
		}
		if err := ctl.Start(2 * time.Second); err != nil {
			t.Fatalf("Start() failed: %v", err)
		}
		if printCalls < 3 {
			t.Fatalf("expected Start() to wait until BOTH ports bound (>=3 polls), got %d", printCalls)
		}
	}

	// 2. launchd enters running then crashes to waiting before ports bind -> fails IMMEDIATELY
	//    AND rolls back bootstrap via bootout so launchd KeepAlive does not crash-loop.
	{
		paths, plistPath := makeBase(t)
		netInsp := &darwinTestNetInspector{listening: map[fakePortKey]bool{}}
		printCalls := 0
		loaded := false
		bootoutCalled := false
		ctl := &DarwinServiceController{
			Paths:            paths,
			LaunchdLabel:     ManagedDarwinLaunchdLabel,
			PlistPath:        plistPath,
			ServiceExe:       paths.ServiceExe,
			MgmtPort:         version.MgmtPort,
			NetInspector:     netInsp,
			pollIntervalDur:  5 * time.Millisecond,
			isAdminFn:        func() bool { return true },
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "bootstrap":
						loaded = true
						return nil, 0, nil
					case "kickstart":
						return nil, 0, nil
					case "bootout":
						bootoutCalled = true
						loaded = false
						return nil, 0, nil
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						printCalls++
						if printCalls == 1 {
							return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
						}
						return []byte("system/com.enterprisevpn.server = {\n\tstate = waiting\n}\n"), 0, nil
					}
				}
				return nil, 0, nil
			},
		}
		startAt := time.Now()
		err := ctl.Start(5 * time.Second)
		elapsed := time.Since(startAt)
		if err == nil || !strings.Contains(err.Error(), "异常退出") {
			t.Fatalf("expected immediate crash error, got %v", err)
		}
		if elapsed >= time.Second {
			t.Fatalf("expected fail-fast on launchd exit, took %s", elapsed)
		}
		if !bootoutCalled {
			t.Fatal("expected launchctl bootout rollback after abnormal startup exit to prevent KeepAlive crash loop")
		}
	}

	// 3. launchd stays running but ports never bind -> times out cleanly AND boots out service.
	{
		paths, plistPath := makeBase(t)
		netInsp := &darwinTestNetInspector{listening: map[fakePortKey]bool{}}
		loaded := false
		bootoutCalled := false
		ctl := &DarwinServiceController{
			Paths:            paths,
			LaunchdLabel:     ManagedDarwinLaunchdLabel,
			PlistPath:        plistPath,
			ServiceExe:       paths.ServiceExe,
			MgmtPort:         version.MgmtPort,
			NetInspector:     netInsp,
			pollIntervalDur:  5 * time.Millisecond,
			isAdminFn:        func() bool { return true },
			readManagedPIDFn: func() (int, bool) { return 9001, true },
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "bootstrap":
						loaded = true
						return nil, 0, nil
					case "kickstart":
						return nil, 0, nil
					case "bootout":
						bootoutCalled = true
						loaded = false
						return nil, 0, nil
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
					}
				}
				return nil, 0, nil
			},
		}
		err := ctl.Start(60 * time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "超时") {
			t.Fatalf("expected port readiness timeout error, got %v", err)
		}
		if !bootoutCalled {
			t.Fatal("expected launchctl bootout rollback after port readiness timeout")
		}
	}

	// 4. launchd transitions through terminating -> spawn scheduled -> spawning -> running + ports ready -> succeeds!
	{
		paths, plistPath := makeBase(t)
		netInsp := &darwinTestNetInspector{listening: map[fakePortKey]bool{}}
		printCalls := 0
		loaded := false
		ctl := &DarwinServiceController{
			Paths:            paths,
			LaunchdLabel:     ManagedDarwinLaunchdLabel,
			PlistPath:        plistPath,
			ServiceExe:       paths.ServiceExe,
			MgmtPort:         version.MgmtPort,
			NetInspector:     netInsp,
			pollIntervalDur:  5 * time.Millisecond,
			launchGraceDur:   100 * time.Millisecond,
			isAdminFn:        func() bool { return true },
			readManagedPIDFn: func() (int, bool) { return 9002, true },
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "bootstrap":
						loaded = true
						return nil, 0, nil
					case "kickstart":
						return nil, 0, nil
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						printCalls++
						switch printCalls {
						case 1:
							return []byte("system/com.enterprisevpn.server = {\n\tstate = terminating\n\tpid = 8999\n}\n"), 0, nil
						case 2:
							return []byte("system/com.enterprisevpn.server = {\n\tstate = spawn scheduled\n}\n"), 0, nil
						case 3:
							return []byte("system/com.enterprisevpn.server = {\n\tstate = spawning\n}\n"), 0, nil
						default:
							netInsp.mu.Lock()
							netInsp.listening[mgmtKey] = true
							netInsp.listening[vpnKey] = true
							netInsp.mu.Unlock()
							return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9002\n}\n"), 0, nil
						}
					}
				}
				return nil, 0, nil
			},
		}
		if err := ctl.Start(2 * time.Second); err != nil {
			t.Fatalf("Start() across terminating->spawn scheduled->spawning->running failed: %v", err)
		}
		if printCalls < 4 {
			t.Fatalf("expected >=4 launchctl print polls, got %d", printCalls)
		}
	}

	// 5. Initial transient waiting / not running within launch grace window transitions to running -> succeeds,
	//    while staying in not running past launchGraceDur fails fast without waiting full timeout.
	{
		paths, plistPath := makeBase(t)
		netInsp := &darwinTestNetInspector{listening: map[fakePortKey]bool{}}
		printCalls := 0
		loaded := false
		ctl := &DarwinServiceController{
			Paths:            paths,
			LaunchdLabel:     ManagedDarwinLaunchdLabel,
			PlistPath:        plistPath,
			ServiceExe:       paths.ServiceExe,
			MgmtPort:         version.MgmtPort,
			NetInspector:     netInsp,
			pollIntervalDur:  5 * time.Millisecond,
			launchGraceDur:   200 * time.Millisecond,
			isAdminFn:        func() bool { return true },
			readManagedPIDFn: func() (int, bool) { return 9003, true },
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "bootstrap":
						loaded = true
						return nil, 0, nil
					case "kickstart":
						return nil, 0, nil
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						printCalls++
						switch printCalls {
						case 1:
							return []byte("system/com.enterprisevpn.server = {\n\tstate = waiting\n}\n"), 0, nil
						case 2:
							return []byte("system/com.enterprisevpn.server = {\n\tstate = not running\n}\n"), 0, nil
						default:
							netInsp.mu.Lock()
							netInsp.listening[mgmtKey] = true
							netInsp.listening[vpnKey] = true
							netInsp.mu.Unlock()
							return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9003\n}\n"), 0, nil
						}
					}
				}
				return nil, 0, nil
			},
		}
		if err := ctl.Start(2 * time.Second); err != nil {
			t.Fatalf("Start() with brief initial waiting/not running within grace window failed: %v", err)
		}

		// Stuck in not running past launchGraceDur -> fails fast without waiting 5s timeout.
		loaded = false
		bootoutCalled := false
		ctlStuck := &DarwinServiceController{
			Paths:            paths,
			LaunchdLabel:     ManagedDarwinLaunchdLabel,
			PlistPath:        plistPath,
			ServiceExe:       paths.ServiceExe,
			MgmtPort:         version.MgmtPort,
			NetInspector:     &darwinTestNetInspector{listening: map[fakePortKey]bool{}},
			pollIntervalDur:  5 * time.Millisecond,
			launchGraceDur:   30 * time.Millisecond,
			isAdminFn:        func() bool { return true },
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "bootstrap":
						loaded = true
						return nil, 0, nil
					case "kickstart":
						return nil, 0, nil
					case "bootout":
						bootoutCalled = true
						loaded = false
						return nil, 0, nil
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						return []byte("system/com.enterprisevpn.server = {\n\tstate = not running\n}\n"), 0, nil
					}
				}
				return nil, 0, nil
			},
		}
		startAt := time.Now()
		err := ctlStuck.Start(5 * time.Second)
		elapsed := time.Since(startAt)
		if err == nil || !strings.Contains(err.Error(), "异常退出") {
			t.Fatalf("expected fail-fast error after launch grace expires, got %v", err)
		}
		if elapsed >= time.Second {
			t.Fatalf("expected fail-fast after launchGraceDur, took %s", elapsed)
		}
		if !bootoutCalled {
			t.Fatal("expected launchctl bootout rollback after launchGraceDur expires")
		}
	}

	// 6. After seenRunning==true, transition to spawn scheduled / terminating fails IMMEDIATELY.
	for _, postState := range []string{"spawn scheduled", "terminating", "not running"} {
		t.Run("post_running_"+strings.ReplaceAll(postState, " ", "_"), func(t *testing.T) {
			paths, plistPath := makeBase(t)
			printCalls := 0
			loaded := false
			bootoutCalled := false
			ctl := &DarwinServiceController{
				Paths:            paths,
				LaunchdLabel:     ManagedDarwinLaunchdLabel,
				PlistPath:        plistPath,
				ServiceExe:       paths.ServiceExe,
				MgmtPort:         version.MgmtPort,
				NetInspector:     &darwinTestNetInspector{listening: map[fakePortKey]bool{}},
				pollIntervalDur:  5 * time.Millisecond,
				launchGraceDur:   2 * time.Second,
				isAdminFn:        func() bool { return true },
				stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
				runCmd: func(name string, args ...string) ([]byte, int, error) {
					if name == "/usr/bin/plutil" {
						return []byte("OK"), 0, nil
					}
					if name == "/bin/launchctl" && len(args) > 0 {
						switch args[0] {
						case "bootstrap":
							loaded = true
							return nil, 0, nil
						case "kickstart":
							return nil, 0, nil
						case "bootout":
							bootoutCalled = true
							loaded = false
							return nil, 0, nil
						case "print":
							if !loaded {
								return []byte("Could not find service"), 113, os.ErrNotExist
							}
							printCalls++
							if printCalls == 1 {
								return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
							}
							return []byte("system/com.enterprisevpn.server = {\n\tstate = " + postState + "\n}\n"), 0, nil
						}
					}
					return nil, 0, nil
				},
			}
			startAt := time.Now()
			err := ctl.Start(5 * time.Second)
			elapsed := time.Since(startAt)
			if err == nil {
				t.Fatalf("expected immediate error on running -> %q transition", postState)
			}
			if elapsed >= time.Second {
				t.Fatalf("expected fail-fast on running -> %q, took %s", postState, elapsed)
			}
			if !bootoutCalled {
				t.Fatalf("expected launchctl bootout rollback on running -> %q transition", postState)
			}
		})
	}
}

func TestDarwinServiceControllerInstallUpgradeRollback(t *testing.T) {
	t.Parallel()

	setupFixture := func(t *testing.T) (dir, plistPath, svcExe string, paths RuntimePaths) {
		t.Helper()
		dir = t.TempDir()
		binDir := filepath.Join(dir, "EnterpriseVPN", "bin")
		srvDir := filepath.Join(dir, "EnterpriseVPN", "server")
		cfgDir := filepath.Join(srvDir, "config")
		logDir := filepath.Join(srvDir, "log")
		for _, d := range []string{binDir, cfgDir, logDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		plistPath = filepath.Join(dir, "com.enterprisevpn.server.plist")
		svcExe = filepath.Join(binDir, "enterprise-vpn-server")
		paths = RuntimePaths{
			DataDir:          srvDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       filepath.Join(dir, "openvpn"),
			ServiceExe:       svcExe,
			OpenVPNInstalled: true,
		}
		return dir, plistPath, svcExe, paths
	}

	// 1. Upgrade fails during plutil -lint (and simulates partial plist modification) ->
	//    rolls back BOTH dstExe and plistPath to exact prior bytes and cleans up .bak-*.
	{
		_, plistPath, svcExe, paths := setupFixture(t)
		const oldExe = "old-darwin-server-v1"
		const oldPlist = "<?xml version=\"1.0\"?><plist><key>RunAtLoad</key><true/><!--v1--></plist>"
		if err := os.WriteFile(svcExe, []byte(oldExe), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plistPath, []byte(oldPlist), 0o644); err != nil {
			t.Fatal(err)
		}

		ctl := &DarwinServiceController{
			Paths:        paths,
			LaunchdLabel: ManagedDarwinLaunchdLabel,
			PlistPath:    plistPath,
			ServiceExe:   svcExe,
			isAdminFn:    func() bool { return true },
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("new-darwin-server-v2"), 0o755)
			},
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					// Simulate plist mutation before failure to confirm rollback restores origPlistBytes.
					_ = os.WriteFile(plistPath, []byte("<plist>CORRUPTED</plist>"), 0o644)
					return []byte("invalid plist syntax"), 1, errors.New("exit 1")
				}
				return nil, 0, nil
			},
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected upgrade Install() to fail when plutil -lint fails")
		}
		if got, err := os.ReadFile(svcExe); err != nil || string(got) != oldExe {
			t.Fatalf("expected dstExe rolled back to %q, got=%q err=%v", oldExe, string(got), err)
		}
		if got, err := os.ReadFile(plistPath); err != nil || string(got) != oldPlist {
			t.Fatalf("expected plistPath rolled back to %q, got=%q err=%v", oldPlist, string(got), err)
		}
		entries, _ := os.ReadDir(filepath.Dir(svcExe))
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bak-") {
				t.Fatalf("unexpected leftover .bak-* file after rollback: %s", e.Name())
			}
		}
	}

	// 2. Successful upgrade commits new binary & plist and cleans up .bak-*.
	{
		_, plistPath, svcExe, paths := setupFixture(t)
		if err := os.WriteFile(svcExe, []byte("old-v1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plistPath, []byte("<plist><key>RunAtLoad</key><false/></plist>"), 0o644); err != nil {
			t.Fatal(err)
		}
		ctl := &DarwinServiceController{
			Paths:        paths,
			LaunchdLabel: ManagedDarwinLaunchdLabel,
			PlistPath:    plistPath,
			ServiceExe:   svcExe,
			isAdminFn:    func() bool { return true },
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("new-v2-committed"), 0o755)
			},
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				return nil, 0, nil
			},
		}
		if _, err := ctl.Install(); err != nil {
			t.Fatalf("successful upgrade Install() failed: %v", err)
		}
		if got, err := os.ReadFile(svcExe); err != nil || string(got) != "new-v2-committed" {
			t.Fatalf("expected committed new binary, got=%q err=%v", string(got), err)
		}
		entries, _ := os.ReadDir(filepath.Dir(svcExe))
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bak-") {
				t.Fatalf("unexpected leftover .bak-* file after successful upgrade: %s", e.Name())
			}
		}
	}

	// 3. Running service upgrade restarts launchd; if post-update restart fails, rolls back
	//    dstExe + plistPath and recovers old service via bootstrap + kickstart.
	{
		_, plistPath, svcExe, paths := setupFixture(t)
		const oldExe = "old-running-darwin-v1"
		const oldPlist = "<?xml version=\"1.0\"?><plist><key>RunAtLoad</key><false/><!--v1--></plist>"
		_ = os.WriteFile(svcExe, []byte(oldExe), 0o755)
		_ = os.WriteFile(plistPath, []byte(oldPlist), 0o644)
		_ = os.WriteFile(paths.ServerOVPN(), []byte("port 1194\n"), 0o600)

		loaded := true
		bootstrapCalls := 0
		kickstartCalls := 0
		ctl := &DarwinServiceController{
			Paths:            paths,
			LaunchdLabel:     ManagedDarwinLaunchdLabel,
			PlistPath:        plistPath,
			ServiceExe:       svcExe,
			pollIntervalDur:  5 * time.Millisecond,
			isAdminFn:        func() bool { return true },
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("bad-darwin-v2"), 0o755)
			},
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
					case "bootout":
						loaded = false
						return nil, 0, nil
					case "bootstrap":
						bootstrapCalls++
						loaded = true
						return nil, 0, nil
					case "kickstart":
						kickstartCalls++
						if kickstartCalls == 1 {
							return []byte("new binary failed"), 1, errors.New("exit 1")
						}
						return nil, 0, nil
					}
				}
				return nil, 0, nil
			},
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected running upgrade Install() to fail when kickstart fails")
		}
		if got, err := os.ReadFile(svcExe); err != nil || string(got) != oldExe {
			t.Fatalf("expected dstExe rolled back to %q, got=%q err=%v", oldExe, string(got), err)
		}
		if got, err := os.ReadFile(plistPath); err != nil || string(got) != oldPlist {
			t.Fatalf("expected plistPath rolled back to %q, got=%q err=%v", oldPlist, string(got), err)
		}
		if bootstrapCalls < 2 || kickstartCalls < 2 {
			t.Fatalf("expected rollback recovery bootstrap+kickstart of old service, got bootstrap=%d kickstart=%d", bootstrapCalls, kickstartCalls)
		}
	}

	// 4. First-time takeover of standalone daemon restores standalone daemon on Start failure.
	{
		_, plistPath, svcExe, paths := setupFixture(t)
		_ = os.WriteFile(paths.ServerOVPN(), []byte("port 1194\n"), 0o600)
		restoredStandalone := false
		loaded := false
		ctl := &DarwinServiceController{
			Paths:            paths,
			LaunchdLabel:     ManagedDarwinLaunchdLabel,
			PlistPath:        plistPath,
			ServiceExe:       svcExe,
			pollIntervalDur:  5 * time.Millisecond,
			isAdminFn:        func() bool { return true },
			stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 4321, true, nil },
			startStandaloneDaemonFn: func(time.Duration) error {
				restoredStandalone = true
				return nil
			},
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("fresh-v1"), 0o755)
			},
			runCmd: func(name string, args ...string) ([]byte, int, error) {
				if name == "/usr/bin/plutil" {
					return []byte("OK"), 0, nil
				}
				if name == "/bin/launchctl" && len(args) > 0 {
					switch args[0] {
					case "bootstrap":
						loaded = true
						return []byte("bootstrap denied"), 1, errors.New("exit 1")
					case "bootout":
						loaded = false
						return nil, 0, nil
					case "print":
						if !loaded {
							return []byte("Could not find service"), 113, os.ErrNotExist
						}
						return []byte("system/com.enterprisevpn.server = {\n\tstate = waiting\n}\n"), 0, nil
					}
				}
				return nil, 0, nil
			},
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected fresh takeover Install() to fail when bootstrap fails")
		}
		if !restoredStandalone {
			t.Fatal("expected rollback to restore stopped standalone daemon on launchd takeover failure")
		}
	}
}

func TestDarwinServiceControllerSelfHealStageExeRelaunchAndPIDArgs(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	srvDir := filepath.Join(dir, "EnterpriseVPN", "server")
	cfgDir := filepath.Join(srvDir, "config")
	logDir := filepath.Join(srvDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)
	svcExe := filepath.Join(dir, "EnterpriseVPN", "bin", "enterprise-vpn-server")
	plistPath := filepath.Join(dir, "com.enterprisevpn.server.plist")
	paths := RuntimePaths{
		DataDir:          srvDir,
		ConfigDir:        cfgDir,
		LogDir:           logDir,
		OpenVPNExe:       filepath.Join(dir, "openvpn"),
		ServiceExe:       svcExe,
		OpenVPNInstalled: true,
	}

	// 1. Standalone Start() self-heals missing ServiceExe.
	stageCalls := 0
	standaloneStarted := false
	ctl := &DarwinServiceController{
		Paths:            paths,
		LaunchdLabel:     ManagedDarwinLaunchdLabel,
		PlistPath:        plistPath,
		ServiceExe:       svcExe,
		pollIntervalDur:  5 * time.Millisecond,
		isAdminFn:        func() bool { return true },
		readManagedPIDFn: func() (int, bool) { return 0, false },
		stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
		stageServiceExeFn: func(dst string) error {
			stageCalls++
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, []byte("staged"), 0o755)
		},
		startStandaloneDaemonFn: func(time.Duration) error {
			standaloneStarted = true
			return nil
		},
	}
	if err := ctl.Start(time.Second); err != nil {
		t.Fatalf("standalone Start() failed: %v", err)
	}
	if stageCalls != 1 || !standaloneStarted {
		t.Fatalf("expected standalone Start() to self-heal missing ServiceExe: stageCalls=%d started=%v", stageCalls, standaloneStarted)
	}

	// 2. Managed launchd Start() ALSO self-heals missing ServiceExe.
	_ = os.Remove(svcExe)
	_ = os.WriteFile(plistPath, []byte("<plist><key>RunAtLoad</key><true/></plist>"), 0o644)
	loaded := false
	ctl.probeReadyFn = func(RuntimePaths, int, NetworkInspector) bool { return true }
	ctl.runCmd = func(name string, args ...string) ([]byte, int, error) {
		if name == "/usr/bin/plutil" {
			return []byte("OK"), 0, nil
		}
		if name == "/bin/launchctl" && len(args) > 0 {
			switch args[0] {
			case "bootstrap":
				loaded = true
				return nil, 0, nil
			case "kickstart":
				return nil, 0, nil
			case "print":
				if !loaded {
					return []byte("Could not find service"), 113, os.ErrNotExist
				}
				return []byte("system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 9001\n}\n"), 0, nil
			}
		}
		return nil, 0, nil
	}
	if err := ctl.Start(time.Second); err != nil {
		t.Fatalf("managed launchd Start() failed: %v", err)
	}
	if stageCalls != 2 {
		t.Fatalf("expected managed launchd Start() to self-heal missing ServiceExe, stageCalls=%d", stageCalls)
	}

	// 3. RequestAdminRelaunch injects --wait-exit-pid <os.Getpid()> into osascript.
	var capturedScript string
	relaunchCtl := &DarwinServiceController{
		isDesktopFn: func() bool { return true },
		runCmd: func(name string, args ...string) ([]byte, int, error) {
			if name == "/usr/bin/osascript" && len(args) == 2 && args[0] == "-e" {
				capturedScript = args[1]
			}
			return nil, 0, nil
		},
	}
	if err := relaunchCtl.RequestAdminRelaunch([]string{"web", "--listen", "127.0.0.1:9443"}); err != nil {
		t.Fatalf("RequestAdminRelaunch failed: %v", err)
	}
	wantFlag := "'--wait-exit-pid' '" + strconv.Itoa(os.Getpid()) + "'"
	if !strings.Contains(capturedScript, wantFlag) {
		t.Fatalf("expected osascript relaunch to include %s, got: %s", wantFlag, capturedScript)
	}

	// 4. isPIDOpenVPN verifies command line contains ServerOVPN() or PIDFile() (rejecting client tunnels).
	serverOVPN := "/Library/Application Support/EnterpriseVPN/server/config/server.ovpn"
	pidFile := "/Library/Application Support/EnterpriseVPN/server/openvpn.pid"
	if !darwinPSArgsMatchesManagedServer("/Library/Application Support/EnterpriseVPN/runtime/abcd/bin/openvpn --config "+serverOVPN+" --writepid "+pidFile, serverOVPN, pidFile) {
		t.Fatal("expected managed server args with spaces matched")
	}
	if darwinPSArgsMatchesManagedServer("/Library/Application Support/EnterpriseVPN/runtime/abcd/bin/openvpn --config /Library/Application Support/EnterpriseVPN/client/corp/client.ovpn", serverOVPN, pidFile) {
		t.Fatal("co-located client tunnel args MUST NOT match managed server")
	}
	if darwinPSArgsMatchesManagedServer("/usr/sbin/openvpn --config "+serverOVPN+".other", serverOVPN, pidFile) {
		t.Fatal("suffix-spoofed path MUST NOT match managed server")
	}
}

func TestDarwinAdminRelaunchInjectsSudoUIDAndDetectsCancel(t *testing.T) {
	t.Parallel()

	// 1. BuildDarwinOsascriptElevate injects /usr/bin/env SUDO_UID/SUDO_GID safely, guards '=' in exePath,
	//    and rejects malformed env entries or control characters.
	script, err := BuildDarwinOsascriptElevate(
		"/Applications/EnterpriseVPN/enterprise-vpn-server",
		[]string{"--wait-exit-pid", "4321", "ui"},
		"SUDO_UID=501",
		"SUDO_GID=20",
	)
	if err != nil {
		t.Fatalf("BuildDarwinOsascriptElevate failed: %v", err)
	}
	for _, want := range []string{"/usr/bin/env", "'SUDO_UID=501'", "'SUDO_GID=20'", "enterprise-vpn-server", "'--wait-exit-pid'", "'4321'"} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in osascript %s", want, script)
		}
	}
	eqScript, err := BuildDarwinOsascriptElevate(
		"/Applications/a=b/enterprise-vpn-server",
		[]string{"ui"},
		"SUDO_UID=501",
	)
	if err != nil {
		t.Fatalf("BuildDarwinOsascriptElevate(exe with '=') failed: %v", err)
	}
	if !strings.Contains(eqScript, "/bin/sh -c") {
		t.Fatalf("expected /bin/sh -c guard for exePath containing '=', got: %s", eqScript)
	}
	for _, badEnv := range []string{"SUDO_UID=501\nrm -rf /", "BAD-KEY=1", "NOEQUALS"} {
		if _, err := BuildDarwinOsascriptElevate("/opt/server", nil, badEnv); err == nil {
			t.Fatalf("expected BuildDarwinOsascriptElevate to reject invalid env %q", badEnv)
		}
	}

	// 2. RequestAdminRelaunch passes SUDO_UID/SUDO_GID via /usr/bin/env and returns ErrElevationCanceled
	//    (NOT ErrPermissionDenied) on AppleScript "user canceled" / "-128" outputs.
	for _, tc := range []struct {
		name       string
		output     string
		wantCancel bool
	}{
		{"apple_script_user_canceled_and_128", "execution error: User canceled. (-128)", true},
		{"uppercase_user_canceled", "USER CANCELED", true},
		{"code_minus_128_only", "script error (-128)", true},
		{"generic_osascript_failure", "osascript: permission denied", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var captured string
			ctl := &DarwinServiceController{
				isDesktopFn: func() bool { return true },
				getEUIDFn:   func() int { return 501 },
				getEGIDFn:   func() int { return 20 },
				runCmd: func(name string, args ...string) ([]byte, int, error) {
					if name == "/usr/bin/osascript" && len(args) == 2 && args[0] == "-e" {
						captured = args[1]
					}
					return []byte(tc.output), 1, errors.New("exit status 1")
				},
			}
			err := ctl.RequestAdminRelaunch([]string{"ui"})
			if err == nil {
				t.Fatal("expected error from RequestAdminRelaunch")
			}
			if !strings.Contains(captured, "/usr/bin/env") ||
				!strings.Contains(captured, "'SUDO_UID=501'") ||
				!strings.Contains(captured, "'SUDO_GID=20'") {
				t.Fatalf("expected /usr/bin/env SUDO_UID=501 SUDO_GID=20 in osascript, got: %s", captured)
			}
			if tc.wantCancel {
				if !errors.Is(err, ErrElevationCanceled) {
					t.Fatalf("expected errors.Is(err, ErrElevationCanceled), got %v", err)
				}
				if errors.Is(err, ErrPermissionDenied) {
					t.Fatalf("canceled elevation must NOT wrap ErrPermissionDenied: %v", err)
				}
			} else {
				if errors.Is(err, ErrElevationCanceled) {
					t.Fatalf("generic error must NOT wrap ErrElevationCanceled: %v", err)
				}
				if !errors.Is(err, ErrPermissionDenied) {
					t.Fatalf("expected errors.Is(err, ErrPermissionDenied), got %v", err)
				}
			}
		})
	}
}

func TestDarwinUninstallSweepsPlistLintsAndBinTempsAndSupervisorOrphanCleanup(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	daemonsDir := filepath.Join(root, "LaunchDaemons")
	binDir := filepath.Join(root, "EnterpriseVPN", "bin")
	if err := os.MkdirAll(daemonsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(daemonsDir, ManagedDarwinLaunchdLabel+".plist")
	lintTmp := filepath.Join(daemonsDir, ".evpn-plist-lint-12345.plist")
	svcExe := filepath.Join(binDir, "enterprise-vpn-server")
	deadBak := filepath.Join(binDir, "enterprise-vpn-server.bak-999991-dead")
	oldOvpnTmp := filepath.Join(binDir, ".ovpn-123456.tmp")
	freshOvpnTmp := filepath.Join(binDir, ".ovpn-fresh999.tmp")
	for _, f := range []string{plistPath, lintTmp, svcExe, deadBak, oldOvpnTmp, freshOvpnTmp} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	staleTime := time.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(oldOvpnTmp, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	ctl := &DarwinServiceController{
		Paths:            RuntimePaths{DataDir: root, ServiceExe: svcExe},
		LaunchdLabel:     ManagedDarwinLaunchdLabel,
		PlistPath:        plistPath,
		ServiceExe:       svcExe,
		isAdminFn:        func() bool { return true },
		stopManagedPIDFn: func(time.Duration) (int, bool, error) { return 0, false, nil },
		runCmd: func(name string, args ...string) ([]byte, int, error) {
			if len(args) > 0 && args[0] == "print" {
				return nil, 113, errors.New("Could not find service")
			}
			return nil, 0, nil
		},
	}
	if err := ctl.Uninstall(time.Second); err != nil {
		t.Fatalf("Darwin Uninstall failed: %v", err)
	}
	for _, gone := range []string{plistPath, lintTmp, svcExe, deadBak, oldOvpnTmp} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s cleaned up on macOS Uninstall, stat err=%v", gone, err)
		}
	}
	if _, err := os.Lstat(freshOvpnTmp); err != nil {
		t.Fatalf("expected fresh .ovpn-*.tmp preserved within 2m grace period, stat err=%v", err)
	}

	// Verify darwinServerSupervisor cleans stale orphan PID and sweeps tmp dir BEFORE starting OpenVPN.
	srvDir := filepath.Join(root, "server")
	cfgDir := filepath.Join(srvDir, "config")
	logDir := filepath.Join(srvDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(root, "openvpn")
	_ = os.WriteFile(ovpnExe, []byte("bin"), 0o755)
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)
	paths := RuntimePaths{DataDir: srvDir, ConfigDir: cfgDir, LogDir: logDir, OpenVPNExe: ovpnExe}

	var order []string
	sup := &darwinServerSupervisor{
		startupProbeTimeout: 50 * time.Millisecond,
		startupPollInterval: 5 * time.Millisecond,
		isAdminFn:           func() bool { return true },
		resolvePathsFn:      func() RuntimePaths { return paths },
		cleanupStalePIDFn: func(RuntimePaths) (int, bool, error) {
			order = append(order, "cleanup-stale-pid")
			return 7777, true, nil
		},
		sweepTmpFn: func(_ string, maxAge time.Duration) {
			order = append(order, fmt.Sprintf("sweep-tmp-%v", maxAge))
		},
		startChildFn: func(RuntimePaths) (darwinSupervisedChild, error) {
			order = append(order, "start-child")
			return nil, errors.New("intentional stop after startup hooks")
		},
		logDiagFn: func(RuntimePaths, string) {},
	}
	_ = sup.Run()
	if len(order) < 3 || order[0] != "cleanup-stale-pid" || order[1] != "sweep-tmp-0s" || order[2] != "start-child" {
		t.Fatalf("expected startup order [cleanup-stale-pid sweep-tmp-0s start-child], got %v", order)
	}

	// Verify probeReadyForPID enforces PID ownership on standalone macOS daemon readiness.
	mgmtKey := fakePortKey{proto: domain.ProtoTCP, port: version.MgmtPort, bindIP: version.MgmtHost}
	pidInsp := &darwinTestNetInspector{
		listening:  map[fakePortKey]bool{mgmtKey: true},
		pidsByPort: map[int][]int{version.MgmtPort: {9999}},
	}
	pidCtl := &DarwinServiceController{
		Paths:        paths,
		MgmtPort:     version.MgmtPort,
		NetInspector: pidInsp,
	}
	if pidCtl.probeReadyForPID(4242) {
		t.Fatal("expected probeReadyForPID to reject orphan PID 9999 when expecting 4242")
	}
	pidInsp.pidsByPort[version.MgmtPort] = []int{4242}
	if !pidCtl.probeReadyForPID(4242) {
		t.Fatal("expected probeReadyForPID to accept matching managed PID 4242")
	}
}

func TestDarwinServiceInstallPreservesCustomDataDirAndOpenVPNDir(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	customData := filepath.Join(root, "srv", "mac-vpn")
	customOvpnDir := filepath.Join(root, "opt", "mac-ovpn")
	customOvpnBin := filepath.Join(customOvpnDir, "bin", "openvpn")
	for _, d := range []string{filepath.Join(customData, "config"), filepath.Join(customData, "log"), filepath.Dir(customOvpnBin)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(customOvpnBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plistPath := filepath.Join(root, "com.enterprise.openvpn.server.plist")
	svcExe := filepath.Join(root, "bin", "enterprise-vpn-server")
	if err := os.MkdirAll(filepath.Dir(svcExe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svcExe, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	initialPlist, err := RenderManagedLaunchdPlist(svcExe, customData, customOvpnDir, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plistPath, []byte(initialPlist), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate running `service install` later with default CLI paths (no --data-dir / --openvpn-dir).
	ctl := &DarwinServiceController{
		Paths: RuntimePaths{
			DataDir:          DefaultServerDataDir(),
			ConfigDir:        filepath.Join(DefaultServerDataDir(), "config"),
			LogDir:           filepath.Join(DefaultServerDataDir(), "log"),
			OpenVPNExe:       "/Library/Application Support/EnterpriseVPN/runtime/stub/bin/openvpn",
			ServiceExe:       svcExe,
			OpenVPNInstalled: true,
		},
		LaunchdLabel: ManagedDarwinLaunchdLabel,
		PlistPath:    plistPath,
		ServiceExe:   svcExe,
		isAdminFn:    func() bool { return true },
		stageServiceExeFn: func(dst string) error {
			return os.WriteFile(dst, []byte("v2"), 0o755)
		},
		runCmd: func(name string, args ...string) ([]byte, int, error) {
			if name == "/usr/bin/plutil" {
				return []byte("OK"), 0, nil
			}
			return nil, 0, nil
		},
	}

	if _, err := ctl.Install(); err != nil {
		t.Fatalf("Darwin Install() with default CLI paths failed: %v", err)
	}
	raw, err := os.ReadFile(plistPath)
	if err != nil {
		t.Fatal(err)
	}
	_, gotData, gotOvpn, ok := ParseLaunchdProgramArgs(string(raw))
	if !ok || filepath.Clean(gotData) != filepath.Clean(customData) || filepath.Clean(gotOvpn) != filepath.Clean(customOvpnDir) {
		t.Fatalf("Darwin Install() overwrote custom paths in plist! ok=%v data=%q (want %q) ovpn=%q (want %q)\n%s",
			ok, gotData, customData, gotOvpn, customOvpnDir, string(raw))
	}
}

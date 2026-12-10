//go:build linux

package infra

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

func TestNotifySystemdReadyAndStoppingUnixgramSocket(t *testing.T) {
	// 1. Empty NOTIFY_SOCKET is a silent no-op.
	t.Setenv("NOTIFY_SOCKET", "")
	if err := notifySystemdReady(); err != nil {
		t.Fatalf("notifySystemdReady with empty NOTIFY_SOCKET failed: %v", err)
	}

	// 2. Filesystem unixgram socket receives READY=1\n and STOPPING=1\n.
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	ln, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatalf("ListenUnixgram(%q): %v", sockPath, err)
	}
	defer ln.Close()

	t.Setenv("NOTIFY_SOCKET", sockPath)
	if err := notifySystemdReady(); err != nil {
		t.Fatalf("notifySystemdReady failed: %v", err)
	}
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := ln.Read(buf)
	if err != nil {
		t.Fatalf("Read READY=1 datagram failed: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1\n" {
		t.Fatalf("received %q, want %q", got, "READY=1\n")
	}

	if err := notifySystemdStopping(); err != nil {
		t.Fatalf("notifySystemdStopping failed: %v", err)
	}
	_ = ln.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = ln.Read(buf)
	if err != nil {
		t.Fatalf("Read STOPPING=1 datagram failed: %v", err)
	}
	if got := string(buf[:n]); got != "STOPPING=1\n" {
		t.Fatalf("received %q, want %q", got, "STOPPING=1\n")
	}

	// 3. Abstract Linux socket (@name -> \x00name) works cleanly.
	absName := fmt.Sprintf("ovpn-sdnotify-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	absLn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: "\x00" + absName, Net: "unixgram"})
	if err != nil {
		t.Fatalf("ListenUnixgram(abstract): %v", err)
	}
	defer absLn.Close()

	t.Setenv("NOTIFY_SOCKET", "@"+absName)
	if err := notifySystemdReady(); err != nil {
		t.Fatalf("notifySystemdReady(abstract) failed: %v", err)
	}
	_ = absLn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = absLn.Read(buf)
	if err != nil {
		t.Fatalf("Read abstract READY=1 failed: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1\n" {
		t.Fatalf("abstract received %q, want %q", got, "READY=1\n")
	}
}

func TestLinuxServiceControllerStartAndRestartRespectTimeoutAndVerifyActive(t *testing.T) {
	t.Parallel()

	newController := func(t *testing.T, fn func(ctx context.Context, name string, args ...string) ([]byte, error)) *LinuxServiceController {
		t.Helper()
		dir := t.TempDir()
		unitPath := filepath.Join(dir, ManagedSystemdUnitName)
		svcExe := filepath.Join(dir, "enterprise-vpn-server")
		cfgDir := filepath.Join(dir, "server", "config")
		logDir := filepath.Join(dir, "server", "log")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(logDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte("[Unit]\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(svcExe, []byte("exe"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return &LinuxServiceController{
			Paths: RuntimePaths{
				DataDir:          filepath.Join(dir, "server"),
				ConfigDir:        cfgDir,
				LogDir:           logDir,
				OpenVPNExe:       filepath.Join(dir, "openvpn"),
				ServiceExe:       svcExe,
				OpenVPNInstalled: true,
			},
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stopManagedPIDFn:   func(time.Duration) (int, bool, error) { return 0, false, nil },
			runCmdContext:      fn,
		}
	}

	// 1. Start passes deadline ctx to `systemctl start` and verifies `is-active == active`.
	{
		started := false
		sawDeadline := false
		ctl := newController(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 {
				switch args[0] {
				case "start":
					_, sawDeadline = ctx.Deadline()
					started = true
					return []byte(""), nil
				case "is-active":
					if started {
						return []byte("active\n"), nil
					}
					return []byte("inactive\n"), errors.New("exit 3")
				}
			}
			return []byte("ok"), nil
		})
		if err := ctl.Start(5 * time.Second); err != nil {
			t.Fatalf("Start() failed: %v", err)
		}
		if !sawDeadline {
			t.Fatal("expected context deadline set on systemctl start")
		}
	}

	// 2. Start fails explicitly if unit is not active after systemctl start returns 0.
	{
		ctl := newController(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
				return []byte("failed\n"), errors.New("exit 3")
			}
			return []byte(""), nil
		})
		err := ctl.Start(5 * time.Second)
		if err == nil || !strings.Contains(err.Error(), "未处于运行状态") {
			t.Fatalf("expected explicit non-active error from Start(), got %v", err)
		}
	}

	// 3. Start respects timeout when systemctl start hangs past deadline.
	{
		ctl := newController(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "start" {
				<-ctx.Done()
				return []byte(""), ctx.Err()
			}
			if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
				return []byte("inactive\n"), errors.New("exit 3")
			}
			return []byte(""), nil
		})
		err := ctl.Start(50 * time.Millisecond)
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected DeadlineExceeded error from Start(), got %v", err)
		}
	}

	// 4. Restart passes deadline ctx, verifies active, and fails explicitly if inactive.
	{
		sawDeadline := false
		activeAfter := true
		ctl := newController(t, func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 {
				switch args[0] {
				case "restart":
					_, sawDeadline = ctx.Deadline()
					return []byte(""), nil
				case "is-active":
					if activeAfter {
						return []byte("active\n"), nil
					}
					return []byte("failed\n"), errors.New("exit 3")
				}
			}
			return []byte(""), nil
		})
		if err := ctl.Restart(5 * time.Second); err != nil {
			t.Fatalf("Restart() active failed: %v", err)
		}
		if !sawDeadline {
			t.Fatal("expected context deadline set on systemctl restart")
		}
		activeAfter = false
		if err := ctl.Restart(5 * time.Second); err == nil || !strings.Contains(err.Error(), "未处于运行状态") {
			t.Fatalf("expected Restart() to fail when unit is not active, got %v", err)
		}
	}
}

func TestLinuxServiceControllerInstallUpgradeRollbackAndStartTakeover(t *testing.T) {
	t.Parallel()

	setupUpgradeFixture := func(t *testing.T) (dir, unitPath, svcExe string, paths RuntimePaths) {
		t.Helper()
		dir = t.TempDir()
		binDir := filepath.Join(dir, "enterprise-vpn", "bin")
		srvDir := filepath.Join(dir, "enterprise-vpn", "server")
		cfgDir := filepath.Join(srvDir, "config")
		logDir := filepath.Join(srvDir, "log")
		for _, d := range []string{binDir, cfgDir, logDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		unitPath = filepath.Join(dir, ManagedSystemdUnitName)
		svcExe = filepath.Join(binDir, "enterprise-vpn-server")
		if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = RuntimePaths{
			DataDir:          srvDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       filepath.Join(dir, "openvpn"),
			ServiceExe:       svcExe,
			OpenVPNInstalled: true,
		}
		return dir, unitPath, svcExe, paths
	}

	// 1. Upgrade failure on `systemctl enable` restores prior dstExe, prior systemd unit,
	//    runs `systemctl daemon-reload`, and removes `.bak-*`.
	{
		_, unitPath, svcExe, paths := setupUpgradeFixture(t)
		const oldExe = "old-linux-server-v1"
		const oldUnit = "[Unit]\nDescription=OLD-V1\n"
		if err := os.WriteFile(svcExe, []byte(oldExe), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte(oldUnit), 0o644); err != nil {
			t.Fatal(err)
		}

		daemonReloadCalls := 0
		ctl := &LinuxServiceController{
			Paths:              paths,
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("new-linux-server-v2"), 0o755)
			},
			runCmdContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) > 0 {
					switch args[0] {
					case "is-enabled":
						return []byte("enabled\n"), nil
					case "is-active":
						return []byte("inactive\n"), errors.New("exit 3")
					case "daemon-reload":
						daemonReloadCalls++
						return []byte("ok"), nil
					case "enable":
						return []byte("enable denied"), errors.New("exit 1")
					}
				}
				return []byte("ok"), nil
			},
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected upgrade Install() to fail when systemctl enable fails")
		}
		if got, err := os.ReadFile(svcExe); err != nil || string(got) != oldExe {
			t.Fatalf("expected dstExe rolled back to %q, got=%q err=%v", oldExe, string(got), err)
		}
		if got, err := os.ReadFile(unitPath); err != nil || string(got) != oldUnit {
			t.Fatalf("expected systemd unit rolled back to %q, got=%q err=%v", oldUnit, string(got), err)
		}
		if daemonReloadCalls < 2 {
			t.Fatalf("expected systemctl daemon-reload called on rollback too, got %d calls", daemonReloadCalls)
		}
		entries, _ := os.ReadDir(filepath.Dir(svcExe))
		for _, e := range entries {
			if strings.Contains(e.Name(), ".bak-") {
				t.Fatalf("unexpected leftover .bak-* file after rollback: %s", e.Name())
			}
		}
	}

	// 2. Upgrade failure on `systemctl daemon-reload` still restores prior unit & dstExe.
	{
		_, unitPath, svcExe, paths := setupUpgradeFixture(t)
		const oldExe = "old-v1-reload"
		const oldUnit = "[Unit]\nDescription=OLD-BEFORE-RELOAD-FAIL\n"
		if err := os.WriteFile(svcExe, []byte(oldExe), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte(oldUnit), 0o644); err != nil {
			t.Fatal(err)
		}

		reloadCalls := 0
		ctl := &LinuxServiceController{
			Paths:              paths,
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("new-v2-reload"), 0o755)
			},
			runCmdContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) > 0 && args[0] == "daemon-reload" {
					reloadCalls++
					if reloadCalls == 1 {
						return []byte("reload failed"), errors.New("exit 1")
					}
				}
				return []byte("ok"), nil
			},
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected upgrade Install() to fail on daemon-reload error")
		}
		if got, err := os.ReadFile(svcExe); err != nil || string(got) != oldExe {
			t.Fatalf("expected dstExe rolled back to %q, got=%q err=%v", oldExe, string(got), err)
		}
		if got, err := os.ReadFile(unitPath); err != nil || string(got) != oldUnit {
			t.Fatalf("expected systemd unit rolled back to %q, got=%q err=%v", oldUnit, string(got), err)
		}
		if reloadCalls != 2 {
			t.Fatalf("expected 2 daemon-reload calls (failed + rollback), got %d", reloadCalls)
		}
	}

	// 3. Successful upgrade commits new binary & unit and cleans up .bak-*.
	{
		_, unitPath, svcExe, paths := setupUpgradeFixture(t)
		if err := os.WriteFile(svcExe, []byte("old-v1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=OLD\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ctl := &LinuxServiceController{
			Paths:              paths,
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("new-v2-committed"), 0o755)
			},
			runCmdContext: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
				return []byte("ok"), nil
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

	// 4. Fresh takeover with standalone daemon uses c.Start(20s): sets deadline ctx on `systemctl start`
	//    and verifies `is-active == active` (rolling back if service fails after start).
	{
		_, unitPath, svcExe, paths := setupUpgradeFixture(t)
		sawStartDeadline := false
		sawIsActiveAfterStart := false
		started := false
		ctl := &LinuxServiceController{
			Paths:              paths,
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stageServiceExeFn: func(dst string) error {
				return os.WriteFile(dst, []byte("fresh-v1"), 0o755)
			},
			stopManagedPIDFn: func(time.Duration) (int, bool, error) {
				if !started {
					return 4321, true, nil
				}
				return 0, false, nil
			},
			runCmdContext: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) > 0 {
					switch args[0] {
					case "start":
						_, sawStartDeadline = ctx.Deadline()
						started = true
						return []byte(""), nil
					case "is-active":
						if started {
							sawIsActiveAfterStart = true
							return []byte("failed\n"), errors.New("exit 3")
						}
						return []byte("inactive\n"), errors.New("exit 3")
					}
				}
				return []byte("ok"), nil
			},
		}
		err := func() error { _, e := ctl.Install(); return e }()
		if err == nil || !strings.Contains(err.Error(), "未处于运行状态") {
			t.Fatalf("expected c.Start(20s) to verify active state and fail on failed unit, got %v", err)
		}
		if !sawStartDeadline || !sawIsActiveAfterStart {
			t.Fatalf("expected Install takeover to invoke c.Start(20s) with deadline and is-active check (deadline=%v isActive=%v)", sawStartDeadline, sawIsActiveAfterStart)
		}
		if _, statErr := os.Stat(unitPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected fresh unit removed on Start rollback, err=%v", statErr)
		}
		if _, statErr := os.Stat(svcExe); !os.IsNotExist(statErr) {
			t.Fatalf("expected fresh svcExe removed on Start rollback, err=%v", statErr)
		}
	}

	// 5. Upgrade preserves disabled AutoStart (does NOT call systemctl enable when is-enabled == disabled).
	{
		_, unitPath, svcExe, paths := setupUpgradeFixture(t)
		if err := os.WriteFile(svcExe, []byte("old-v1"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte("[Unit]\nDescription=OLD\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		enableCalled := false
		ctl := &LinuxServiceController{
			Paths:              paths,
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stageServiceExeFn:  func(dst string) error { return os.WriteFile(dst, []byte("new-v2"), 0o755) },
			runCmdContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) > 0 {
					switch args[0] {
					case "is-enabled":
						return []byte("disabled\n"), errors.New("exit 1")
					case "is-active":
						return []byte("inactive\n"), errors.New("exit 3")
					case "enable":
						enableCalled = true
						return []byte("ok"), nil
					}
				}
				return []byte("ok"), nil
			},
		}
		if _, err := ctl.Install(); err != nil {
			t.Fatalf("upgrade with disabled AutoStart failed: %v", err)
		}
		if enableCalled {
			t.Fatal("upgrade MUST preserve disabled AutoStart and not invoke systemctl enable")
		}
	}

	// 6. Upgrade when service was already active restarts it; if restart fails, rolls back
	//    binary + unit + daemon-reload and calls systemctl start to recover old service.
	{
		_, unitPath, svcExe, paths := setupUpgradeFixture(t)
		const oldExe = "old-running-v1"
		const oldUnit = "[Unit]\nDescription=OLD-RUNNING\n"
		if err := os.WriteFile(svcExe, []byte(oldExe), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(unitPath, []byte(oldUnit), 0o644); err != nil {
			t.Fatal(err)
		}
		var cmds []string
		ctl := &LinuxServiceController{
			Paths:              paths,
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stageServiceExeFn:  func(dst string) error { return os.WriteFile(dst, []byte("bad-v2"), 0o755) },
			runCmdContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) > 0 {
					cmds = append(cmds, args[0])
					switch args[0] {
					case "is-enabled":
						return []byte("enabled\n"), nil
					case "is-active":
						return []byte("active\n"), nil
					case "restart":
						return []byte("new binary crashed"), errors.New("exit 1")
					}
				}
				return []byte("ok"), nil
			},
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected running upgrade Install() to fail when systemctl restart fails")
		}
		if got, err := os.ReadFile(svcExe); err != nil || string(got) != oldExe {
			t.Fatalf("expected old binary restored after restart rollback, got=%q err=%v", string(got), err)
		}
		if got, err := os.ReadFile(unitPath); err != nil || string(got) != oldUnit {
			t.Fatalf("expected old unit restored after restart rollback, got=%q err=%v", string(got), err)
		}
		joined := strings.Join(cmds, ",")
		if !strings.Contains(joined, "restart") || !strings.Contains(joined, "stop") || !strings.Contains(joined, "start") {
			t.Fatalf("expected restart -> rollback stop -> recovery start sequence, got: %s", joined)
		}
	}

	// 7. Fresh takeover rollback restores stopped standalone daemon via startStandaloneDaemonFn.
	{
		_, unitPath, svcExe, paths := setupUpgradeFixture(t)
		restoredStandalone := false
		ctl := &LinuxServiceController{
			Paths:              paths,
			SystemdUnit:        ManagedSystemdUnitName,
			SystemdUnitPath:    unitPath,
			ServiceExe:         svcExe,
			systemdAvailableFn: func() bool { return true },
			isAdminFn:          func() bool { return true },
			stageServiceExeFn:  func(dst string) error { return os.WriteFile(dst, []byte("fresh-v1"), 0o755) },
			stopManagedPIDFn:   func(time.Duration) (int, bool, error) { return 4321, true, nil },
			startStandaloneDaemonFn: func(time.Duration) error {
				restoredStandalone = true
				return nil
			},
			runCmdContext: func(_ context.Context, name string, args ...string) ([]byte, error) {
				if name == "systemctl" && len(args) > 0 && args[0] == "start" {
					return []byte("start failed"), errors.New("exit 1")
				}
				return []byte("ok"), nil
			},
		}
		if _, err := ctl.Install(); err == nil {
			t.Fatal("expected fresh takeover Install() to fail when systemd start fails")
		}
		if !restoredStandalone {
			t.Fatal("expected rollback to restore stopped standalone daemon when systemd takeover fails")
		}
	}
}

func TestLinuxServiceControllerSelfHealStageServiceExeNonSystemdAndStandalone(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	srvDir := filepath.Join(dir, "server")
	cfgDir := filepath.Join(srvDir, "config")
	logDir := filepath.Join(srvDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)
	svcExe := filepath.Join(dir, "bin", "enterprise-vpn-server")

	stageCalls := 0
	startedStandalone := false
	ctl := &LinuxServiceController{
		Paths: RuntimePaths{
			DataDir:          srvDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       filepath.Join(dir, "openvpn"),
			ServiceExe:       svcExe,
			OpenVPNInstalled: true,
		},
		ServiceExe:         svcExe,
		systemdAvailableFn: func() bool { return false },
		isAdminFn:          func() bool { return true },
		readManagedPIDFn:   func() (int, bool) { return 0, false },
		stageServiceExeFn: func(dst string) error {
			stageCalls++
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, []byte("staged"), 0o755)
		},
		startStandaloneDaemonFn: func(time.Duration) error {
			startedStandalone = true
			return nil
		},
	}

	if _, err := ctl.Install(); err != nil {
		t.Fatalf("non-systemd Install() failed: %v", err)
	}
	if stageCalls != 1 {
		t.Fatalf("expected non-systemd Install() to call stageServiceExe once, got %d", stageCalls)
	}

	// Remove ServiceExe and verify standalone Start() self-heals it.
	if err := os.Remove(svcExe); err != nil {
		t.Fatal(err)
	}
	if err := ctl.Start(time.Second); err != nil {
		t.Fatalf("standalone Start() failed: %v", err)
	}
	if stageCalls != 2 || !startedStandalone {
		t.Fatalf("expected standalone Start() to self-heal missing ServiceExe: stageCalls=%d started=%v", stageCalls, startedStandalone)
	}
}

type fakeLinuxSupervisedChild struct {
	mu         sync.Mutex
	waitCh     chan error
	terminated bool
	killed     bool
	once       sync.Once
}

func newFakeLinuxSupervisedChild() *fakeLinuxSupervisedChild {
	return &fakeLinuxSupervisedChild{waitCh: make(chan error, 1)}
}

func (f *fakeLinuxSupervisedChild) finish(err error) {
	f.once.Do(func() { f.waitCh <- err })
}
func (f *fakeLinuxSupervisedChild) Wait() error { return <-f.waitCh }
func (f *fakeLinuxSupervisedChild) Terminate() {
	f.mu.Lock()
	f.terminated = true
	f.mu.Unlock()
	f.finish(nil)
}
func (f *fakeLinuxSupervisedChild) Kill() {
	f.mu.Lock()
	f.killed = true
	f.mu.Unlock()
	f.finish(errors.New("killed"))
}
func (f *fakeLinuxSupervisedChild) EarlyOutput() string { return "still initializing" }

func TestLinuxServerSupervisorStartupTimeoutFailsClosed(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	dataDir := filepath.Join(dir, "server")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(dir, "openvpn")
	_ = os.WriteFile(ovpnExe, []byte("stub"), 0o755)
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)

	paths := RuntimePaths{DataDir: dataDir, ConfigDir: cfgDir, LogDir: logDir, OpenVPNExe: ovpnExe, OpenVPNInstalled: true}
	child := newFakeLinuxSupervisedChild()
	readyNotified := false
	var diags []string

	sup := &linuxServerSupervisor{
		startupProbeTimeout: 40 * time.Millisecond,
		startupPollInterval: 10 * time.Millisecond,
		stopGraceTimeout:    100 * time.Millisecond,
		isAdminFn:           func() bool { return true },
		resolvePathsFn:      func() RuntimePaths { return paths },
		startChildFn:        func(RuntimePaths) (linuxSupervisedChild, error) { return child, nil },
		probeReadyFn:        func(RuntimePaths) bool { return false },
		notifyReadyFn: func() error {
			readyNotified = true
			return nil
		},
		logDiagFn: func(_ RuntimePaths, msg string) { diags = append(diags, msg) },
	}
	err := sup.Run()
	if err == nil {
		t.Fatal("expected linuxServerSupervisor.Run() to fail closed when startup probe times out")
	}
	if readyNotified {
		t.Fatal("linuxServerSupervisor MUST NOT send READY=1 when startup probe times out")
	}
	child.mu.Lock()
	stopped := child.terminated || child.killed
	child.mu.Unlock()
	if !stopped {
		t.Fatal("expected hung openvpn child terminated/killed on startup probe timeout")
	}
	if len(diags) == 0 || !strings.Contains(strings.Join(diags, "\n"), "启动超时") {
		t.Fatalf("expected startup timeout diagnostic message, got %v", diags)
	}
}

func TestLinuxPIDVerificationSIGKILLEscalationAndLogrotateSafety(t *testing.T) {
	t.Parallel()

	// 1. Command-line matching distinguishes managed server from co-located client tunnels.
	serverOVPN := "/var/lib/enterprise-vpn/server/config/server.ovpn"
	pidFile := "/var/lib/enterprise-vpn/server/openvpn.pid"
	if !linuxCmdlineMatchesManagedServer([]byte("/opt/openvpn\x00--config\x00"+serverOVPN+"\x00--daemon\x00"), serverOVPN, pidFile) {
		t.Fatal("expected managed server cmdline with ServerOVPN matched")
	}
	if !linuxCmdlineMatchesManagedServer([]byte("/opt/openvpn\x00--writepid="+pidFile+"\x00"), serverOVPN, pidFile) {
		t.Fatal("expected managed server cmdline with --writepid=PIDFile matched")
	}
	if linuxCmdlineMatchesManagedServer([]byte("/opt/openvpn\x00--config\x00/var/lib/enterprise-vpn/client/corp/client.ovpn\x00"), serverOVPN, pidFile) {
		t.Fatal("co-located client tunnel cmdline MUST NOT match managed server")
	}

	// 2. stopManagedPID escalates to SIGKILL after SIGTERM timeout.
	dir := t.TempDir()
	pidPath := filepath.Join(dir, "openvpn.pid")
	if err := os.WriteFile(pidPath, []byte("54321\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alive := true
	var sentSigs []syscall.Signal
	ctl := &LinuxServiceController{
		Paths:           RuntimePaths{DataDir: dir},
		pollIntervalDur: 5 * time.Millisecond,
		isPIDOpenVPNFn:  func(pid int) bool { return pid == 54321 && alive },
		killPIDFn: func(pid int, sig syscall.Signal) error {
			if sig == 0 {
				if !alive {
					return syscall.ESRCH
				}
				return nil
			}
			sentSigs = append(sentSigs, sig)
			if sig == syscall.SIGKILL {
				alive = false
			}
			return nil
		},
	}
	stoppedPID, stopped, err := ctl.stopManagedPID(20 * time.Millisecond)
	if err != nil || !stopped || stoppedPID != 54321 {
		t.Fatalf("stopManagedPID escalation failed: pid=%d stopped=%v err=%v", stoppedPID, stopped, err)
	}
	if len(sentSigs) != 2 || sentSigs[0] != syscall.SIGTERM || sentSigs[1] != syscall.SIGKILL {
		t.Fatalf("expected [SIGTERM SIGKILL], got %v", sentSigs)
	}

	// 3. Single-rotator policy: Install() without systemd stages service exe cleanly.
	noSystemdCtl := &LinuxServiceController{
		Paths:              RuntimePaths{DataDir: dir, ConfigDir: filepath.Join(dir, "config"), LogDir: filepath.Join(dir, "log"), OpenVPNInstalled: true},
		SystemdUnit:        ManagedSystemdUnitName,
		SystemdUnitPath:    filepath.Join(dir, "enterprise-vpn-server.service"),
		ServiceExe:         filepath.Join(dir, "bin", "enterprise-vpn-server"),
		systemdAvailableFn: func() bool { return false },
		isAdminFn:          func() bool { return true },
		stageServiceExeFn: func(dst string) error {
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, []byte("bin"), 0o755)
		},
	}
	if _, err := noSystemdCtl.Install(); err != nil {
		t.Fatalf("Install() without systemd failed: %v", err)
	}
}

func TestLinuxUninstallWithoutSystemdRemovesUnitBinTempsAndTempBrowserDirs(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	unitPath := filepath.Join(root, "enterprise-vpn-server.service")
	binDir := filepath.Join(root, "enterprise-vpn", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	svcExe := filepath.Join(binDir, "enterprise-vpn-server")
	deadBak := filepath.Join(binDir, "enterprise-vpn-server.bak-999991-dead")
	liveBak := filepath.Join(binDir, fmt.Sprintf("enterprise-vpn-server.bak-%d-live", os.Getpid()))
	oldOvpnTmp := filepath.Join(binDir, ".ovpn-123456.tmp")
	freshOvpnTmp := filepath.Join(binDir, ".ovpn-fresh999.tmp")
	for _, f := range []string{unitPath, svcExe, deadBak, liveBak, oldOvpnTmp, freshOvpnTmp} {
		if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	staleTime := time.Now().Add(-5 * time.Minute)
	if err := os.Chtimes(oldOvpnTmp, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	ctl := &LinuxServiceController{
		Paths:              RuntimePaths{DataDir: root, ServiceExe: svcExe},
		SystemdUnit:        ManagedSystemdUnitName,
		SystemdUnitPath:    unitPath,
		ServiceExe:         svcExe,
		systemdAvailableFn: func() bool { return false },
		stopManagedPIDFn:   func(time.Duration) (int, bool, error) { return 0, false, nil },
	}
	if err := ctl.Uninstall(time.Second); err != nil {
		t.Fatalf("Uninstall() without systemd failed: %v", err)
	}
	for _, gone := range []string{unitPath, svcExe, deadBak, oldOvpnTmp} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s removed on Uninstall without systemd, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{liveBak, freshOvpnTmp} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("active/fresh temp %s must be preserved: %v", kept, err)
		}
	}

	// Verify anchored Unix temp browser dir sweep removes dead-PID auth/console-browser dirs,
	// preserves live-PID dirs, and refuses to unlink hardlinked (Nlink > 1) child files.
	tmpRoot := t.TempDir()
	deadAuth := filepath.Join(tmpRoot, "enterprisevpn-auth-999991-abcd")
	deadBrowser := filepath.Join(tmpRoot, "enterprisevpn-console-browser-999992-efgh")
	hardlinkDir := filepath.Join(tmpRoot, "enterprisevpn-auth-999993-hlnk")
	liveBrowser := filepath.Join(tmpRoot, fmt.Sprintf("enterprisevpn-console-browser-%d-live", os.Getpid()))
	for _, d := range []string{deadAuth, filepath.Join(deadBrowser, "Profile"), hardlinkDir, liveBrowser} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(deadAuth, "launch.html"), []byte("<html/>"), 0o600)
	_ = os.WriteFile(filepath.Join(deadBrowser, "Profile", "Prefs"), []byte("{}"), 0o600)
	victimOutside := filepath.Join(t.TempDir(), "victim-target")
	if err := os.WriteFile(victimOutside, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	hardlinkChild := filepath.Join(hardlinkDir, "linked.html")
	if err := os.Link(victimOutside, hardlinkChild); err != nil {
		t.Fatal(err)
	}

	steps := SweepUnixEnterpriseTempBrowserDirs(tmpRoot)
	if len(steps) < 2 {
		t.Fatalf("expected both dead-PID temp browser dirs swept, got %v", steps)
	}
	for _, gone := range []string{deadAuth, deadBrowser} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s swept, stat err=%v", gone, err)
		}
	}
	if _, err := os.Lstat(liveBrowser); err != nil {
		t.Fatalf("expected live browser dir %s preserved: %v", liveBrowser, err)
	}
	if _, err := os.Lstat(hardlinkChild); err != nil {
		t.Fatalf("expected hardlinked child %s skipped (Nlink > 1), stat err=%v", hardlinkChild, err)
	}
}

func TestAllowedUnixTempBrowserUIDs(t *testing.T) {
	origEUIDFn := unixGetEUIDFn
	t.Cleanup(func() { unixGetEUIDFn = origEUIDFn })

	// Non-root only allows its own EUID (ignores SUDO_UID / PKEXEC_UID).
	t.Setenv("SUDO_UID", "1001")
	t.Setenv("PKEXEC_UID", "1002")
	unixGetEUIDFn = func() int { return 2000 }
	nonRoot := allowedUnixTempBrowserUIDs()
	if _, ok := nonRoot[2000]; !ok || len(nonRoot) != 1 {
		t.Fatalf("non-root allowed UIDs = %v, want {2000}", nonRoot)
	}

	// Root allows 0 + positive SUDO_UID and PKEXEC_UID only (rejects 0 / invalid).
	unixGetEUIDFn = func() int { return 0 }
	asRoot := allowedUnixTempBrowserUIDs()
	if _, ok0 := asRoot[0]; !ok0 {
		t.Fatalf("root allowed UIDs missing 0: %v", asRoot)
	}
	if _, ok1 := asRoot[1001]; !ok1 {
		t.Fatalf("root allowed UIDs missing SUDO_UID 1001: %v", asRoot)
	}
	if _, ok2 := asRoot[1002]; !ok2 {
		t.Fatalf("root allowed UIDs missing PKEXEC_UID 1002: %v", asRoot)
	}
	if len(asRoot) != 3 {
		t.Fatalf("unexpected extra UIDs in root allowlist: %v", asRoot)
	}
}

type linuxTestNetInspector struct {
	mu         sync.Mutex
	listening  map[fakePortKey]bool
	pidsByPort map[int][]int
	pidErr     error
}

func (f *linuxTestNetInspector) IsPortListening(proto domain.Proto, port int, bindIP string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listening[fakePortKey{proto: proto, port: port, bindIP: bindIP}], nil
}
func (f *linuxTestNetInspector) LocalTCPListenerPIDs(port int) ([]int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pidErr != nil {
		return nil, f.pidErr
	}
	return append([]int(nil), f.pidsByPort[port]...), nil
}
func (f *linuxTestNetInspector) VerifyLocalTCPPortOwner(int, string) error { return nil }
func (f *linuxTestNetInspector) IsIPv4ForwardingEnabled() (bool, error)    { return true, nil }

func TestLinuxStartStandaloneDaemonGatesPortReadinessAndStopsOnFailure(t *testing.T) {
	t.Parallel()

	makePaths := func(t *testing.T) RuntimePaths {
		t.Helper()
		dir := t.TempDir()
		dataDir := filepath.Join(dir, "server")
		cfgDir := filepath.Join(dataDir, "config")
		logDir := filepath.Join(dataDir, "log")
		for _, d := range []string{cfgDir, logDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		ovpnExe := filepath.Join(dir, "openvpn")
		if err := os.WriteFile(ovpnExe, []byte("stub"), 0o755); err != nil {
			t.Fatal(err)
		}
		paths := RuntimePaths{
			DataDir:          dataDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			OpenVPNExe:       ovpnExe,
			AuthExeOverride:  ovpnExe,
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
		return paths
	}

	mgmtKey := fakePortKey{proto: domain.ProtoTCP, port: version.MgmtPort, bindIP: version.MgmtHost}
	vpnKey := fakePortKey{proto: domain.ProtoUDP, port: 1194, bindIP: ""}

	// 1. Waits until managed PID is alive, BOTH management + business ports are listening, AND managed PID owns mgmt port.
	{
		paths := makePaths(t)
		netInsp := &linuxTestNetInspector{
			listening:  map[fakePortKey]bool{},
			pidsByPort: map[int][]int{},
		}
		polls := 0
		spawned := false
		ctl := &LinuxServiceController{
			Paths:           paths,
			MgmtPort:        version.MgmtPort,
			NetInspector:    netInsp,
			pollIntervalDur: 5 * time.Millisecond,
			startDaemonCmdFn: func(string, ...string) ([]byte, error) {
				spawned = true
				return nil, nil
			},
			readManagedPIDFn: func() (int, bool) {
				if !spawned {
					return 0, false
				}
				polls++
				switch polls {
				case 1:
					netInsp.mu.Lock()
					netInsp.listening[mgmtKey] = true
					netInsp.pidsByPort[version.MgmtPort] = []int{9999} // unrelated orphan PID must NOT satisfy
					netInsp.mu.Unlock()
				case 2:
					netInsp.mu.Lock()
					netInsp.listening[mgmtKey] = true
					netInsp.listening[vpnKey] = true
					netInsp.pidsByPort[version.MgmtPort] = []int{9999} // still wrong PID -> must NOT satisfy
					netInsp.mu.Unlock()
				case 3:
					netInsp.mu.Lock()
					netInsp.listening[mgmtKey] = true
					netInsp.listening[vpnKey] = true
					netInsp.pidsByPort[version.MgmtPort] = []int{4242}
					netInsp.mu.Unlock()
				}
				return 4242, true
			},
			stopManagedPIDFn: func(time.Duration) (int, bool, error) {
				t.Fatal("unexpected stopManagedPID call on healthy startup")
				return 0, false, nil
			},
		}
		if err := ctl.startStandaloneDaemon(2 * time.Second); err != nil {
			t.Fatalf("startStandaloneDaemon failed: %v", err)
		}
		if polls < 3 {
			t.Fatalf("expected startStandaloneDaemon to wait until managed PID owns mgmt port (>=3 polls), got %d", polls)
		}
	}

	// 2. Child alive then exits before ports bind -> fails fast AND invokes stopManagedPID.
	{
		paths := makePaths(t)
		netInsp := &linuxTestNetInspector{listening: map[fakePortKey]bool{}}
		polls := 0
		spawned := false
		stopCalls := 0
		ctl := &LinuxServiceController{
			Paths:           paths,
			MgmtPort:        version.MgmtPort,
			NetInspector:    netInsp,
			pollIntervalDur: 5 * time.Millisecond,
			startDaemonCmdFn: func(string, ...string) ([]byte, error) {
				spawned = true
				return nil, nil
			},
			readManagedPIDFn: func() (int, bool) {
				if !spawned {
					return 0, false
				}
				polls++
				if polls == 1 {
					return 4242, true
				}
				return 0, false
			},
			stopManagedPIDFn: func(time.Duration) (int, bool, error) {
				stopCalls++
				return 4242, true, nil
			},
		}
		startAt := time.Now()
		err := ctl.startStandaloneDaemon(5 * time.Second)
		if err == nil || !strings.Contains(err.Error(), "意外退出") {
			t.Fatalf("expected early exit error, got %v", err)
		}
		if time.Since(startAt) >= time.Second {
			t.Fatalf("expected fail-fast on child exit, took %s", time.Since(startAt))
		}
		if stopCalls != 1 {
			t.Fatalf("expected stopManagedPID cleanup called once on child exit, got %d", stopCalls)
		}
	}

	// 3. Child stays alive but ports never bind -> times out AND invokes stopManagedPID to kill child.
	{
		paths := makePaths(t)
		netInsp := &linuxTestNetInspector{listening: map[fakePortKey]bool{}}
		spawned := false
		stopCalls := 0
		ctl := &LinuxServiceController{
			Paths:           paths,
			MgmtPort:        version.MgmtPort,
			NetInspector:    netInsp,
			pollIntervalDur: 5 * time.Millisecond,
			startDaemonCmdFn: func(string, ...string) ([]byte, error) {
				spawned = true
				return nil, nil
			},
			readManagedPIDFn: func() (int, bool) {
				if !spawned {
					return 0, false
				}
				return 4242, true
			},
			stopManagedPIDFn: func(time.Duration) (int, bool, error) {
				stopCalls++
				return 4242, true, nil
			},
		}
		err := ctl.startStandaloneDaemon(40 * time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "超时") {
			t.Fatalf("expected port readiness timeout error, got %v", err)
		}
		if stopCalls != 1 {
			t.Fatalf("expected stopManagedPID called once on port readiness timeout, got %d", stopCalls)
		}
	}
}

func TestLinuxVarRunAndVarLockSystemRootSymlinkWhitelist(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]string{
		"/var/run":  "run",
		"/var/lock": "run/lock",
	} {
		got, ok := expectedTrustedSystemRootSymlinkTarget("linux", path)
		if !ok || got != want {
			t.Fatalf("expectedTrustedSystemRootSymlinkTarget(linux, %q) = (%q, %v), want (%q, true)", path, got, ok, want)
		}
		for _, validTarget := range []string{want, "/" + want, "/" + want + "/", "../" + want} {
			if !trustedSystemRootSymlinkTargetMatches(path, want, validTarget) {
				t.Fatalf("expected %q -> %q accepted", path, validTarget)
			}
		}
		for _, invalidTarget := range []string{"/tmp", "/tmp/run", "../../" + want, "/etc"} {
			if trustedSystemRootSymlinkTargetMatches(path, want, invalidTarget) {
				t.Fatalf("SECURITY VIOLATION: %q -> %q must be rejected", path, invalidTarget)
			}
		}
	}
	if _, ok := expectedTrustedSystemRootSymlinkTarget("darwin", "/var/run"); ok {
		t.Fatal("darwin should not use Linux /var/run allowlist entry")
	}
}

func TestSweepUnixSnapBrowserDirsInHomeAndResolveTargets(t *testing.T) {
	home := t.TempDir()
	uid := uint32(os.Geteuid())
	allowed := map[uint32]struct{}{uid: {}}

	chromCommon := filepath.Join(home, "snap", "chromium", "common")
	deadAuth := filepath.Join(chromCommon, "enterprisevpn-auth-999981-abcd")
	deadProf := filepath.Join(chromCommon, "enterprisevpn-console-browser-999982-efgh")
	liveProf := filepath.Join(chromCommon, fmt.Sprintf("enterprisevpn-console-browser-%d-live", os.Getpid()))
	keepOther := filepath.Join(chromCommon, "chromium-user-data")
	for _, d := range []string{deadAuth, filepath.Join(deadProf, "Default"), liveProf, keepOther} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(deadAuth, "launch.html"), []byte("<html/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadProf, "Default", "Prefs"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Chromium SingletonLock leaf symlink inside deadProf must be unlinked without touching its target.
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(deadProf, "SingletonLock")); err != nil {
		t.Fatal(err)
	}

	// Symlinked snap/<pkg>/common must be refused without touching target.
	victimCommon := t.TempDir()
	victimDir := filepath.Join(victimCommon, "enterprisevpn-auth-999983-evil")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	evilPkg := filepath.Join(home, "snap", "evilpkg")
	if err := os.MkdirAll(evilPkg, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimCommon, filepath.Join(evilPkg, "common")); err != nil {
		t.Fatal(err)
	}

	aliveFn := func(pid int) bool { return pid == os.Getpid() }
	steps := sweepUnixSnapBrowserDirsInHome(home, uid, allowed, aliveFn)
	if len(steps) != 2 {
		t.Fatalf("expected 2 dead-PID Snap browser dirs swept, got %d (%v)", len(steps), steps)
	}
	for _, gone := range []string{deadAuth, deadProf} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s swept, err=%v", gone, err)
		}
	}
	for _, kept := range []string{liveProf, keepOther, victim, victimDir} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected %s preserved, err=%v", kept, err)
		}
	}

	// Wrong expectedUID must refuse to sweep.
	wrongUIDDir := filepath.Join(chromCommon, "enterprisevpn-auth-999984-wronguid")
	if err := os.MkdirAll(wrongUIDDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := sweepUnixSnapBrowserDirsInHome(home, uid+1, map[uint32]struct{}{uid + 1: {}}, aliveFn); len(got) != 0 {
		t.Fatalf("expected wrong expectedUID refused, got %v", got)
	}
	if _, err := os.Lstat(wrongUIDDir); err != nil {
		t.Fatalf("expected %s untouched on wrong UID, err=%v", wrongUIDDir, err)
	}

	// Verify resolveUnixSnapTargetHomes skips root UID 0 and resolves SUDO_UID + non-root fallback cleanly.
	origLookup := unixLookupUserByIDFn
	origHome := unixUserHomeDirFn
	origEUID := unixGetEUIDFn
	t.Cleanup(func() {
		unixLookupUserByIDFn = origLookup
		unixUserHomeDirFn = origHome
		unixGetEUIDFn = origEUID
	})
	unixGetEUIDFn = func() int { return 0 }
	unixLookupUserByIDFn = func(id string) (*user.User, error) {
		if id == "1000" {
			return &user.User{Uid: "1000", HomeDir: "/home/alice"}, nil
		}
		return nil, errors.New("not found")
	}
	targets := resolveUnixSnapTargetHomes(map[uint32]struct{}{0: {}, 1000: {}})
	if len(targets) != 1 || targets[0].uid != 1000 || targets[0].homeDir != "/home/alice" {
		t.Fatalf("unexpected resolved snap targets: %+v", targets)
	}
	// Non-root fallback to os.UserHomeDir when LookupId fails.
	unixGetEUIDFn = func() int { return 2000 }
	unixUserHomeDirFn = func() (string, error) { return "/home/bob", nil }
	targetsFallback := resolveUnixSnapTargetHomes(map[uint32]struct{}{2000: {}})
	if len(targetsFallback) != 1 || targetsFallback[0].uid != 2000 || targetsFallback[0].homeDir != "/home/bob" {
		t.Fatalf("unexpected fallback snap targets: %+v", targetsFallback)
	}
}

func TestLinuxServiceInstallPreservesCustomDataDirAndOpenVPNDir(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	customData := filepath.Join(root, "srv", "vpn")
	customOvpnDir := filepath.Join(root, "opt", "ovpn")
	customOvpnBin := filepath.Join(customOvpnDir, "bin", "openvpn")
	for _, d := range []string{filepath.Join(customData, "config"), filepath.Join(customData, "log"), filepath.Dir(customOvpnBin)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(customOvpnBin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	unitPath := filepath.Join(root, "enterprise-vpn-server.service")
	svcExe := filepath.Join(root, "bin", "enterprise-vpn-server")
	if err := os.MkdirAll(filepath.Dir(svcExe), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svcExe, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	initialUnit, err := RenderManagedSystemdUnit(RuntimePaths{
		DataDir:            customData,
		ConfigDir:          filepath.Join(customData, "config"),
		LogDir:             filepath.Join(customData, "log"),
		OpenVPNDir:         customOvpnDir,
		OpenVPNExe:         customOvpnBin,
		ServiceExe:         svcExe,
		ExplicitOpenVPNDir: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unitPath, []byte(initialUnit), 0o644); err != nil {
		t.Fatal(err)
	}

	// Simulate running `service install` later with default CLI paths (no --data-dir / --openvpn-dir).
	ctl := &LinuxServiceController{
		Paths: RuntimePaths{
			DataDir:          DefaultServerDataDir(),
			ConfigDir:        filepath.Join(DefaultServerDataDir(), "config"),
			LogDir:           filepath.Join(DefaultServerDataDir(), "log"),
			OpenVPNExe:       "/var/lib/enterprise-vpn/runtime/stub/bin/openvpn",
			ServiceExe:       svcExe,
			OpenVPNInstalled: true,
		},
		SystemdUnit:        ManagedSystemdUnitName,
		SystemdUnitPath:    unitPath,
		ServiceExe:         svcExe,
		systemdAvailableFn: func() bool { return true },
		isAdminFn:          func() bool { return true },
		stageServiceExeFn: func(dst string) error {
			return os.WriteFile(dst, []byte("v2"), 0o755)
		},
		runCmd: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "is-enabled" {
				return []byte("enabled\n"), nil
			}
			if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
				return []byte("inactive\n"), errors.New("inactive")
			}
			return nil, nil
		},
	}

	if _, err := ctl.Install(); err != nil {
		t.Fatalf("Install() with default CLI paths failed: %v", err)
	}
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatal(err)
	}
	_, gotData, gotOvpn, ok := ParseSystemdUnitArgs(string(raw))
	if !ok || filepath.Clean(gotData) != filepath.Clean(customData) || filepath.Clean(gotOvpn) != filepath.Clean(customOvpnDir) {
		t.Fatalf("Install() overwrote custom paths in unit! ok=%v data=%q (want %q) ovpn=%q (want %q)\n%s",
			ok, gotData, customData, gotOvpn, customOvpnDir, string(raw))
	}
}

func TestUnixRootPathSafetyAndMarkerOwnership(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	f := filepath.Join(dir, "server.ovpn")
	if err := os.WriteFile(f, []byte("port 1194\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	// Simulating euid=0 MUST reject group/world-writable or non-root paths.
	if err := verifyUnixRootPathSafetyForEUID(dir, true, 0); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for euid=0 on writable/non-root dir, got %v", err)
	}
	if err := os.Chmod(f, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := verifyUnixRootPathSafetyForEUID(f, false, 0); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for euid=0 on writable/non-root file, got %v", err)
	}
	// Managed marker ownership check for euid=0 MUST reject world-writable/non-root marker.
	markerDir := filepath.Join(t.TempDir(), "rt")
	if err := os.MkdirAll(markerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := WriteManagedRuntimeMarker(markerDir, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	markerPath := filepath.Join(markerDir, ManagedRuntimeMarkerFile)
	_ = os.Chmod(markerPath, 0o666)
	info, err := os.Lstat(markerPath)
	if err != nil {
		t.Fatal(err)
	}
	if verifyManagedMarkerOwnershipForEUID(markerPath, info, 0) {
		t.Fatal("expected verifyManagedMarkerOwnershipForEUID(..., 0) to reject writable/non-root marker")
	}

	// Generic EnsureSafeDir + AtomicWriteBytes MUST NEVER chmod a sticky 1777
	// directory (e.g. /tmp), whereas verifyManagedServerDirOwnershipForEUID(..., 0) rejects it cleanly.
	stickyDir := filepath.Join(t.TempDir(), "sticky-tmp")
	if err := os.MkdirAll(stickyDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(stickyDir, os.ModeSticky|0o777); err != nil {
		t.Fatal(err)
	}
	beforeInfo, err := os.Lstat(stickyDir)
	if err != nil {
		t.Fatal(err)
	}
	exportTarget := filepath.Join(stickyDir, "backup.zip")
	if err := AtomicWriteBytes(exportTarget, []byte("zipdata"), 0o600, nil); err != nil {
		t.Fatalf("AtomicWriteBytes into sticky dir failed: %v", err)
	}
	afterInfo, err := os.Lstat(stickyDir)
	if err != nil {
		t.Fatal(err)
	}
	if afterInfo.Mode() != beforeInfo.Mode() {
		t.Fatalf("AtomicWriteBytes/EnsureSafeDir altered sticky dir mode from %v to %v", beforeInfo.Mode(), afterInfo.Mode())
	}
	if err := verifyManagedServerDirOwnershipForEUID(stickyDir, 0); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected verifyManagedServerDirOwnershipForEUID(..., 0) to reject sticky dir without chmod, got %v", err)
	}
	afterCheckInfo, err := os.Lstat(stickyDir)
	if err != nil {
		t.Fatal(err)
	}
	if afterCheckInfo.Mode() != beforeInfo.Mode() {
		t.Fatalf("verifyManagedServerDirOwnershipForEUID mutated sticky dir mode from %v to %v", beforeInfo.Mode(), afterCheckInfo.Mode())
	}

	// Ancestor chain safety: a non-sticky group/world-writable parent directory must be rejected
	// read-only without mutating the parent's mode.
	unsafeParent := filepath.Join(t.TempDir(), "unsafe-parent")
	childDir := filepath.Join(unsafeParent, "server")
	if err := os.MkdirAll(childDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(unsafeParent, 0o777); err != nil {
		t.Fatal(err)
	}
	parentBefore, err := os.Lstat(unsafeParent)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyUnixRootAncestorChainForEUID(childDir, 0); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for unsafe ancestor dir, got %v", err)
	}
	parentAfter, err := os.Lstat(unsafeParent)
	if err != nil {
		t.Fatal(err)
	}
	if parentAfter.Mode() != parentBefore.Mode() {
		t.Fatalf("verifyUnixRootAncestorChainForEUID mutated parent mode from %v to %v", parentBefore.Mode(), parentAfter.Mode())
	}
}

//go:build linux

package clientengine

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func saveAndResetLinuxDNSHooks(t *testing.T) {
	t.Helper()
	origEUID := linuxDNSGetEUIDFn
	origLookPath := linuxDNSLookPathFn
	origRunCmd := linuxDNSRunCmdFn
	origListIfs := linuxDNSListIfsFn
	origProbeLock := linuxDNSProbeLockFn
	origResolvPath := linuxResolvConfPath
	origRunDir := linuxDNSRunDir

	linuxDNSMu.Lock()
	linuxActiveDNSIfs = map[string]string{}
	linuxActiveResolv = map[string]bool{}
	linuxDNSMu.Unlock()

	t.Cleanup(func() {
		linuxDNSGetEUIDFn = origEUID
		linuxDNSLookPathFn = origLookPath
		linuxDNSRunCmdFn = origRunCmd
		linuxDNSListIfsFn = origListIfs
		linuxDNSProbeLockFn = origProbeLock
		linuxResolvConfPath = origResolvPath
		linuxDNSRunDir = origRunDir
		linuxDNSMu.Lock()
		linuxActiveDNSIfs = map[string]string{}
		linuxActiveResolv = map[string]bool{}
		linuxDNSMu.Unlock()
	})
}

func TestLinuxTunnelDNSResolvectlSplitAndFullTunnelAndRevert(t *testing.T) {
	saveAndResetLinuxDNSHooks(t)

	var cmds [][]string
	linuxDNSGetEUIDFn = func() int { return 0 }
	linuxDNSLookPathFn = func(file string) (string, error) {
		if file == "resolvectl" {
			return "/usr/bin/resolvectl", nil
		}
		return "", errors.New("not found")
	}
	linuxDNSRunCmdFn = func(_ context.Context, name string, args ...string) (string, error) {
		cmds = append(cmds, append([]string{name}, args...))
		return "ok", nil
	}
	linuxDNSListIfsFn = func() ([]linuxNetInterface, error) {
		return []linuxNetInterface{
			{Name: "eth0", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.50")}},
			{Name: "tun0", Addrs: []netip.Addr{netip.MustParseAddr("10.8.0.42")}},
		}, nil
	}

	// 1. Split-DNS (explicit domain, RedirectGateway=false): sets dns + search/routing domain, NO default-route.
	summary, err := applyPlatformTunnelDNS("corp-a1b2c3d4", PushedConfig{
		DNS:             []string{"10.99.0.53", "10.99.0.54"},
		DNSDomain:       "corp.internal",
		RedirectGateway: false,
		VirtualIP:       "10.8.0.42",
	})
	if err != nil {
		t.Fatalf("applyPlatformTunnelDNS split-DNS failed: %v", err)
	}
	if !strings.Contains(summary, "tun0") || !strings.Contains(summary, "10.99.0.53") {
		t.Fatalf("unexpected split-DNS summary: %q", summary)
	}
	wantSplit := [][]string{
		{"/usr/bin/resolvectl", "status"},
		{"/usr/bin/resolvectl", "dns", "tun0", "10.99.0.53", "10.99.0.54"},
		{"/usr/bin/resolvectl", "domain", "tun0", "corp.internal"},
	}
	if !reflect.DeepEqual(cmds, wantSplit) {
		t.Fatalf("split-DNS resolvectl commands:\ngot:  %#v\nwant: %#v", cmds, wantSplit)
	}

	// Clear must call `resolvectl revert tun0`.
	cmds = nil
	clearPlatformTunnelDNS("corp-a1b2c3d4")
	wantClear := [][]string{
		{"/usr/bin/resolvectl", "revert", "tun0"},
	}
	if !reflect.DeepEqual(cmds, wantClear) {
		t.Fatalf("clearPlatformTunnelDNS commands:\ngot:  %#v\nwant: %#v", cmds, wantClear)
	}

	// 2. Full-tunnel (RedirectGateway=true): sets dns + ~. (+ optional domain) + default-route true.
	cmds = nil
	if _, err := applyPlatformTunnelDNS("corp-full", PushedConfig{
		DNS:             []string{"10.99.0.53"},
		DNSDomain:       "corp.internal",
		RedirectGateway: true,
		VirtualIP:       "10.8.0.42",
	}); err != nil {
		t.Fatalf("applyPlatformTunnelDNS full-tunnel failed: %v", err)
	}
	wantFull := [][]string{
		{"/usr/bin/resolvectl", "status"},
		{"/usr/bin/resolvectl", "dns", "tun0", "10.99.0.53"},
		{"/usr/bin/resolvectl", "domain", "tun0", "~.", "corp.internal"},
		{"/usr/bin/resolvectl", "default-route", "tun0", "true"},
	}
	if !reflect.DeepEqual(cmds, wantFull) {
		t.Fatalf("full-tunnel resolvectl commands:\ngot:  %#v\nwant: %#v", cmds, wantFull)
	}

	// 3. Empty domain without RedirectGateway also routes globally (~. + default-route true).
	cmds = nil
	if _, err := applyPlatformTunnelDNS("corp-nodom", PushedConfig{
		DNS:             []string{"10.99.0.53"},
		RedirectGateway: false,
		VirtualIP:       "10.8.0.42",
	}); err != nil {
		t.Fatalf("applyPlatformTunnelDNS empty-domain failed: %v", err)
	}
	wantNoDom := [][]string{
		{"/usr/bin/resolvectl", "status"},
		{"/usr/bin/resolvectl", "dns", "tun0", "10.99.0.53"},
		{"/usr/bin/resolvectl", "domain", "tun0", "~."},
		{"/usr/bin/resolvectl", "default-route", "tun0", "true"},
	}
	if !reflect.DeepEqual(cmds, wantNoDom) {
		t.Fatalf("empty-domain resolvectl commands:\ngot:  %#v\nwant: %#v", cmds, wantNoDom)
	}
}

func TestLinuxTunnelDNSResolvConfFallbackBackupRestoreAndSymlinkSafety(t *testing.T) {
	saveAndResetLinuxDNSHooks(t)

	tmp := t.TempDir()
	resolvPath := filepath.Join(tmp, "resolv.conf")
	runDir := filepath.Join(tmp, "run")
	origContent := "nameserver 1.1.1.1\nnameserver 8.8.8.8\n"
	if err := os.WriteFile(resolvPath, []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}

	linuxDNSGetEUIDFn = func() int { return 0 }
	linuxDNSLookPathFn = func(string) (string, error) { return "", errors.New("resolvectl absent") }
	linuxResolvConfPath = resolvPath
	linuxDNSRunDir = runDir

	// 1. Apply split-DNS fallback on regular /etc/resolv.conf: backs up once (0600) and writes managed DNS.
	summary, err := applyPlatformTunnelDNS("slug1", PushedConfig{
		DNS:             []string{"10.99.0.53"},
		DNSDomain:       "corp.internal",
		RedirectGateway: false,
	})
	if err != nil {
		t.Fatalf("fallback applyPlatformTunnelDNS failed: %v", err)
	}
	if !strings.Contains(summary, "10.99.0.53") {
		t.Fatalf("unexpected fallback summary: %q", summary)
	}
	backupPath := filepath.Join(runDir, linuxResolvBackupFilename)
	bakInfo, err := os.Lstat(backupPath)
	if err != nil {
		t.Fatalf("expected backup file at %s: %v", backupPath, err)
	}
	if bakInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected backup mode 0600, got %#o", bakInfo.Mode().Perm())
	}
	bakRaw, err := os.ReadFile(backupPath)
	if err != nil || string(bakRaw) != origContent {
		t.Fatalf("backup mismatch: err=%v got=%q want=%q", err, string(bakRaw), origContent)
	}
	managedRaw, err := os.ReadFile(resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	managedStr := string(managedRaw)
	if !strings.Contains(managedStr, linuxManagedResolvHeader) ||
		!strings.Contains(managedStr, "search corp.internal\n") ||
		!strings.Contains(managedStr, "nameserver 10.99.0.53\n") ||
		!strings.Contains(managedStr, "nameserver 1.1.1.1\n") {
		t.Fatalf("unexpected managed split-DNS resolv.conf:\n%s", managedStr)
	}

	// 2. Second apply (e.g. full-tunnel reconnect) MUST NOT overwrite original backup and omits external nameservers.
	if _, err := applyPlatformTunnelDNS("slug1", PushedConfig{
		DNS:             []string{"10.99.0.54"},
		RedirectGateway: true,
	}); err != nil {
		t.Fatalf("second fallback apply failed: %v", err)
	}
	bakRaw2, err := os.ReadFile(backupPath)
	if err != nil || string(bakRaw2) != origContent {
		t.Fatalf("second apply clobbered original backup: err=%v got=%q", err, string(bakRaw2))
	}
	fullRaw, err := os.ReadFile(resolvPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fullRaw), "nameserver 10.99.0.54\n") || strings.Contains(string(fullRaw), "1.1.1.1") {
		t.Fatalf("full-tunnel resolv.conf should contain only VPN DNS, got:\n%s", string(fullRaw))
	}

	// 3. clearPlatformTunnelDNS restores exact original /etc/resolv.conf and removes backup file.
	clearPlatformTunnelDNS("slug1")
	restoredRaw, err := os.ReadFile(resolvPath)
	if err != nil || string(restoredRaw) != origContent {
		t.Fatalf("clearPlatformTunnelDNS did not restore original resolv.conf: err=%v got=%q", err, string(restoredRaw))
	}
	if _, err := os.Lstat(backupPath); !os.IsNotExist(err) {
		t.Fatalf("expected backup file removed after clear, err=%v", err)
	}

	// 4. CleanupStaleTunnelDNS respects active TunnelLock and restores when lock is free.
	if _, err := applyPlatformTunnelDNS("crash-slug", PushedConfig{
		DNS:             []string{"10.99.0.53"},
		RedirectGateway: true,
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate active tunnel lock -> CleanupStaleTunnelDNS MUST NOT restore.
	linuxDNSProbeLockFn = func() (bool, TunnelLockHolder) {
		return true, TunnelLockHolder{PID: 9999}
	}
	CleanupStaleTunnelDNS()
	stillManaged, _ := os.ReadFile(resolvPath)
	if !strings.Contains(string(stillManaged), "10.99.0.53") {
		t.Fatalf("CleanupStaleTunnelDNS must skip restore while tunnel lock is active, got:\n%s", string(stillManaged))
	}
	// Simulate free tunnel lock -> CleanupStaleTunnelDNS restores original.
	linuxDNSProbeLockFn = func() (bool, TunnelLockHolder) {
		return false, TunnelLockHolder{}
	}
	CleanupStaleTunnelDNS()
	afterCrashRestore, _ := os.ReadFile(resolvPath)
	if string(afterCrashRestore) != origContent {
		t.Fatalf("CleanupStaleTunnelDNS failed to restore backup when lock is free: got=%q want=%q", string(afterCrashRestore), origContent)
	}

	// 5. Symlink /etc/resolv.conf (systemd-resolved/NetworkManager managed) MUST NEVER be clobbered.
	symDir := t.TempDir()
	realTarget := filepath.Join(symDir, "stub-resolv.conf")
	symResolv := filepath.Join(symDir, "resolv.conf")
	if err := os.WriteFile(realTarget, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realTarget, symResolv); err != nil {
		t.Fatal(err)
	}
	linuxResolvConfPath = symResolv
	linuxDNSRunDir = filepath.Join(symDir, "run")

	if msg, err := applyPlatformTunnelDNS("sym-slug", PushedConfig{
		DNS:             []string{"10.99.0.53"},
		RedirectGateway: true,
	}); err == nil || msg != "" {
		t.Fatalf("expected symlink resolv.conf to preserve symlink AND return explicit warning error, got msg=%q err=%v", msg, err)
	}
	if info, err := os.Lstat(symResolv); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink /etc/resolv.conf was clobbered! info=%v err=%v", info, err)
	}
	targetAfter, _ := os.ReadFile(realTarget)
	if string(targetAfter) != "nameserver 127.0.0.53\n" {
		t.Fatalf("symlink target was modified: %q", string(targetAfter))
	}
}

func TestLinuxDiscoverTunnelInterfaceExcludesTunl0(t *testing.T) {
	cases := []struct {
		name      string
		virtualIP string
		ifaces    []linuxNetInterface
		want      string
	}{
		{
			name:      "only_tunl0_excluded",
			virtualIP: "",
			ifaces: []linuxNetInterface{
				{Name: "eth0", Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.10")}},
				{Name: "tunl0"},
			},
			want: "",
		},
		{
			name:      "tunl0_ignored_and_tun0_selected",
			virtualIP: "",
			ifaces: []linuxNetInterface{
				{Name: "eth0"},
				{Name: "tunl0"},
				{Name: "tun0"},
			},
			want: "tun0",
		},
		{
			name:      "bare_tun_and_tunnel0_excluded",
			virtualIP: "",
			ifaces: []linuxNetInterface{
				{Name: "tun"},
				{Name: "tunnel0"},
			},
			want: "",
		},
		{
			name:      "multiple_numbered_tun_ambiguous",
			virtualIP: "",
			ifaces: []linuxNetInterface{
				{Name: "tun0"},
				{Name: "tun1"},
			},
			want: "",
		},
		{
			name:      "single_tun12_selected",
			virtualIP: "",
			ifaces: []linuxNetInterface{
				{Name: "tunl0"},
				{Name: "tun12"},
			},
			want: "tun12",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := discoverLinuxTunnelInterface(tc.virtualIP, tc.ifaces); got != tc.want {
				t.Fatalf("discoverLinuxTunnelInterface(%q, %+v) = %q, want %q", tc.virtualIP, tc.ifaces, got, tc.want)
			}
		})
	}
}

func TestLinuxRestoreResolvConfBackupSafety(t *testing.T) {
	// 1. Externally replaced regular /etc/resolv.conf (no managed header) MUST NOT be overwritten,
	//    and our stale resolv.conf.orig MUST be deleted.
	t.Run("preserve_externally_replaced_regular_file", func(t *testing.T) {
		saveAndResetLinuxDNSHooks(t)
		tmp := t.TempDir()
		resolvPath := filepath.Join(tmp, "resolv.conf")
		runDir := filepath.Join(tmp, "run")
		backupPath := filepath.Join(runDir, linuxResolvBackupFilename)
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(backupPath, []byte("nameserver 1.1.1.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		externalContent := "# Generated by dhclient\nnameserver 9.9.9.9\n"
		if err := os.WriteFile(resolvPath, []byte(externalContent), 0o644); err != nil {
			t.Fatal(err)
		}

		linuxResolvConfPath = resolvPath
		linuxDNSRunDir = runDir
		restoreLinuxResolvConfBackup()

		got, err := os.ReadFile(resolvPath)
		if err != nil || string(got) != externalContent {
			t.Fatalf("externally replaced resolv.conf was overwritten: err=%v got=%q want=%q", err, string(got), externalContent)
		}
		if _, err := os.Lstat(backupPath); !os.IsNotExist(err) {
			t.Fatalf("expected stale resolv.conf.orig deleted, err=%v", err)
		}
	})

	// 2. Symlink /etc/resolv.conf MUST NOT be overwritten, and stale resolv.conf.orig MUST be deleted.
	t.Run("preserve_symlink_and_delete_stale_backup", func(t *testing.T) {
		saveAndResetLinuxDNSHooks(t)
		tmp := t.TempDir()
		target := filepath.Join(tmp, "stub-resolv.conf")
		resolvPath := filepath.Join(tmp, "resolv.conf")
		runDir := filepath.Join(tmp, "run")
		backupPath := filepath.Join(runDir, linuxResolvBackupFilename)
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(backupPath, []byte("nameserver 1.1.1.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("nameserver 127.0.0.53\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, resolvPath); err != nil {
			t.Fatal(err)
		}

		linuxResolvConfPath = resolvPath
		linuxDNSRunDir = runDir
		restoreLinuxResolvConfBackup()

		if info, err := os.Lstat(resolvPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink /etc/resolv.conf was clobbered: info=%v err=%v", info, err)
		}
		targetRaw, err := os.ReadFile(target)
		if err != nil || string(targetRaw) != "nameserver 127.0.0.53\n" {
			t.Fatalf("symlink target was modified: err=%v got=%q", err, string(targetRaw))
		}
		if _, err := os.Lstat(backupPath); !os.IsNotExist(err) {
			t.Fatalf("expected stale resolv.conf.orig deleted on symlink resolv.conf, err=%v", err)
		}
	})

	// 3. Managed /etc/resolv.conf (containing linuxManagedResolvHeader) IS restored from backup.
	t.Run("restore_managed_regular_file", func(t *testing.T) {
		saveAndResetLinuxDNSHooks(t)
		tmp := t.TempDir()
		resolvPath := filepath.Join(tmp, "resolv.conf")
		runDir := filepath.Join(tmp, "run")
		backupPath := filepath.Join(runDir, linuxResolvBackupFilename)
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		orig := "nameserver 8.8.4.4\n"
		if err := os.WriteFile(backupPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(resolvPath, []byte(linuxManagedResolvHeader+"\nnameserver 10.99.0.53\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		linuxResolvConfPath = resolvPath
		linuxDNSRunDir = runDir
		restoreLinuxResolvConfBackup()

		got, err := os.ReadFile(resolvPath)
		if err != nil || string(got) != orig {
			t.Fatalf("managed resolv.conf was not restored: err=%v got=%q want=%q", err, string(got), orig)
		}
		if _, err := os.Lstat(backupPath); !os.IsNotExist(err) {
			t.Fatalf("expected backup removed after restore, err=%v", err)
		}
	})

	// 4. Missing /etc/resolv.conf (ENOENT) IS restored from resolv.conf.orig and backup is deleted.
	t.Run("restore_when_resolv_conf_missing", func(t *testing.T) {
		saveAndResetLinuxDNSHooks(t)
		tmp := t.TempDir()
		resolvPath := filepath.Join(tmp, "resolv.conf")
		runDir := filepath.Join(tmp, "run")
		backupPath := filepath.Join(runDir, linuxResolvBackupFilename)
		if err := os.MkdirAll(runDir, 0o700); err != nil {
			t.Fatal(err)
		}
		orig := "nameserver 1.1.1.1\n"
		if err := os.WriteFile(backupPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}

		linuxResolvConfPath = resolvPath
		linuxDNSRunDir = runDir
		restoreLinuxResolvConfBackup()

		got, err := os.ReadFile(resolvPath)
		if err != nil || string(got) != orig {
			t.Fatalf("missing resolv.conf was not restored from backup: err=%v got=%q want=%q", err, string(got), orig)
		}
		if _, err := os.Lstat(backupPath); !os.IsNotExist(err) {
			t.Fatalf("expected backup removed after ENOENT restore, err=%v", err)
		}
	})
}

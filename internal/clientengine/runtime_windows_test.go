//go:build windows

package clientengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/infra"
)

func TestWindowsDPAPIUserAndMachineRoundTrip(t *testing.T) {
	plain := []byte(`{"username":"zhangwei","password":"TopSecret!@#\\\""}`)
	entropy := vaultEntropy("0123456789abcdef0123456789abcdef")

	cipher, err := ProtectBytes(plain, entropy)
	if err != nil {
		t.Fatalf("ProtectBytes: %v", err)
	}
	if bytes.Contains(cipher, []byte("TopSecret")) {
		t.Fatalf("DPAPI ciphertext leaked plaintext secret")
	}
	decoded, err := UnprotectBytes(cipher, entropy)
	if err != nil {
		t.Fatalf("UnprotectBytes: %v", err)
	}
	if !bytes.Equal(decoded, plain) {
		t.Fatalf("DPAPI round-trip mismatch: got %q", string(decoded))
	}

	// Wrong entropy must fail decryption.
	if _, err := UnprotectBytes(cipher, vaultEntropy("ffffffffffffffffffffffffffffffff")); err == nil {
		t.Fatalf("expected DPAPI decryption failure with mismatched entropy")
	}

	// Tampered ciphertext must fail decryption.
	tampered := append([]byte(nil), cipher...)
	tampered[len(tampered)/2] ^= 0xff
	if _, err := UnprotectBytes(tampered, entropy); err == nil {
		t.Fatalf("expected DPAPI decryption failure for tampered blob")
	}

	// Machine-scoped DPAPI for Windows service credentials.
	svcEntropy := serviceEntropy("0123456789abcdef0123456789abcdef")
	mCipher, err := ProtectMachineBytes(plain, svcEntropy)
	if err != nil {
		t.Fatalf("ProtectMachineBytes: %v", err)
	}
	mPlain, err := UnprotectMachineBytes(mCipher, svcEntropy)
	if err != nil {
		t.Fatalf("UnprotectMachineBytes: %v", err)
	}
	if !bytes.Equal(mPlain, plain) {
		t.Fatalf("machine DPAPI round-trip mismatch")
	}
}

func TestWindowsVaultDiskContainsNoPlaintext(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "vault")
	store := NewVaultStore(dir)
	hash := "abcdef0123456789abcdef0123456789"

	if err := store.Save(hash, VaultData{
		RememberPassword: true,
		Username:         "corp_alice",
		Password:         "SuperSecretPassword9876",
	}); err != nil {
		t.Fatalf("save vault: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, hash+".json"))
	if err != nil {
		t.Fatalf("read raw vault file: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "SuperSecretPassword9876") || strings.Contains(text, "corp_alice") {
		t.Fatalf("vault file on Windows must not contain plaintext credentials:\n%s", text)
	}
	if !strings.Contains(text, vaultProtectionWindowsDPAPI) {
		t.Fatalf("expected windows-dpapi protection header in vault file")
	}
}

func TestWindowsServiceManagerCredsAndACLCommand(t *testing.T) {
	tmp := t.TempDir()
	var calls [][]string
	var fileExistedOnDirLock bool
	var tempCredSizeOnLock int64 = -1
	credDir := filepath.Join(tmp, "EnterpriseVPN", "service")
	profileHash := "11223344556677889900aabbccddeeff"
	expectedCredFile := filepath.Join(credDir, profileHash+".json")

	mgr := &WindowsServiceManager{
		ServiceCredDir: credDir,
		IsElevatedFn:   func() bool { return true },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			calls = append(calls, append([]string{name}, args...))
			if len(args) > 0 && args[0] == credDir {
				if _, err := os.Stat(expectedCredFile); err == nil {
					fileExistedOnDirLock = true
				}
			}
			if len(args) > 0 && strings.EqualFold(filepath.Dir(args[0]), credDir) && strings.HasSuffix(strings.ToLower(args[0]), ".tmp") {
				if st, serr := os.Stat(args[0]); serr == nil {
					tempCredSizeOnLock = st.Size()
				}
			}
			return []byte("ok"), 0, nil
		},
	}

	creds := ServiceCredentials{
		ProfileName:  "corp-hq",
		ProfileHash:  profileHash,
		Username:     "node-01",
		Password:     "NodePass#2026",
		OverrideHost: "198.51.100.5",
		OverridePort: 1194,
	}
	credPath, err := mgr.SaveServiceCreds(context.Background(), creds, true)
	if err != nil {
		t.Fatalf("SaveServiceCreds: %v", err)
	}
	if fileExistedOnDirLock {
		t.Fatalf("service credential file was written BEFORE locking service directory ACL")
	}
	if tempCredSizeOnLock != 0 {
		t.Fatalf("SECURITY VIOLATION: temp credential file must be 0 bytes when locked by ACL, got size=%d", tempCredSizeOnLock)
	}

	raw, err := os.ReadFile(credPath)
	if err != nil {
		t.Fatalf("read cred file: %v", err)
	}
	if strings.Contains(string(raw), "NodePass#2026") {
		t.Fatalf("service credential file leaked plaintext password")
	}

	loaded, err := mgr.LoadServiceCreds(creds.ProfileHash)
	if err != nil {
		t.Fatalf("LoadServiceCreds: %v", err)
	}
	if loaded != creds {
		t.Fatalf("service creds round-trip mismatch: got %+v want %+v", loaded, creds)
	}

	// Verify icacls locked EnterpriseVPN parent dir, service dir (BEFORE write), and cred file (AFTER write).
	if len(calls) != 3 {
		t.Fatalf("expected 3 icacls calls (parent + service dir + cred file), got %d: %v", len(calls), calls)
	}
	// Call 0: EnterpriseVPN parent dir (Admins + SYSTEM + Users RX).
	parentJoined := strings.Join(calls[0], " ")
	if !strings.Contains(parentJoined, filepath.Join(tmp, "EnterpriseVPN")) || !strings.Contains(parentJoined, "*S-1-5-32-544") || !strings.Contains(parentJoined, "*S-1-5-18") {
		t.Fatalf("unexpected parent ACL call: %s", parentJoined)
	}
	// Calls 1 & 2: service dir and cred file must allow Administrators + SYSTEM only (NO Users read).
	for _, call := range calls[1:] {
		joined := strings.Join(call, " ")
		if !strings.Contains(strings.ToLower(call[0]), "icacls") ||
			!strings.Contains(joined, "/L") ||
			!strings.Contains(joined, "/inheritance:r") ||
			!strings.Contains(joined, "*S-1-5-32-544") ||
			!strings.Contains(joined, "*S-1-5-18") ||
			strings.Contains(joined, "*S-1-5-32-545") ||
			strings.Contains(joined, "/T") {
			t.Fatalf("unexpected service ACL call: %s", joined)
		}
	}
}

func TestWindowsRuntimePrepareInTempDirMocked(t *testing.T) {
	tmp := t.TempDir()
	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("fake-openvpn-exe")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("fake-tapctl-exe")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("DriverVer = 12/01/2026,2.8.15.0\n")},
		{RelPath: bundled.RelDriverSys, Role: "driver", Data: []byte("fake-dco-sys")},
		{RelPath: bundled.RelDriverCat, Role: "driver", Data: []byte("fake-dco-cat")},
	})
	if err != nil {
		t.Fatalf("build fake bundle zip: %v", err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatalf("open fake bundle: %v", err)
	}

	// 1. Non-elevated Prepare must fail with ErrElevationRequired.
	rtNonAdmin := &WindowsRuntime{
		ProgramDataDir: tmp,
		DriverStoreDir: filepath.Join(tmp, "empty-driverstore"),
		IsElevatedFn:   func() bool { return false },
		BundleFn:       func() (*bundled.Bundle, error) { return fakeBundle, nil },
	}
	if _, err := rtNonAdmin.Prepare(context.Background(), nil); err != ErrElevationRequired {
		t.Fatalf("expected ErrElevationRequired, got %v", err)
	}

	// 2. Elevated Prepare locks EnterpriseVPN + runtime dirs BEFORE extracting, installs driver via pnputil, creates EnterpriseVPN via tapctl.
	var cmdLog []string
	var lockedParentBeforeExtract bool
	expectedOvpn := filepath.Join(tmp, "EnterpriseVPN", "runtime", fakeBundle.Fingerprint(), filepath.FromSlash(bundled.RelOpenVPNExe))
	enterpriseRoot := filepath.Join(tmp, "EnterpriseVPN")
	rt := &WindowsRuntime{
		ProgramDataDir:       tmp,
		DriverStoreDir:       filepath.Join(tmp, "empty-driverstore"),
		IsElevatedFn:         func() bool { return true },
		VerifyAncestorDACLFn: func(string) error { return nil },
		BundleFn:             func() (*bundled.Bundle, error) { return fakeBundle, nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			line := filepath.Base(strings.ToLower(name)) + " " + strings.Join(args, " ")
			cmdLog = append(cmdLog, line)
			base := strings.ToLower(filepath.Base(name))
			if base == "icacls.exe" && len(args) > 0 && args[0] == enterpriseRoot {
				if _, err := os.Stat(expectedOvpn); os.IsNotExist(err) {
					lockedParentBeforeExtract = true
				}
			}
			switch {
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
				return []byte("Published Name: oem1.inf"), 0, nil
			case base == "pnputil.exe" && len(args) > 0 && args[0] == "/add-driver":
				return []byte("Driver package added successfully."), 259, nil
			case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
				return []byte(""), 0, nil
			case base == "openvpn.exe" && len(args) > 0 && args[0] == "--show-adapters":
				return []byte("Available adapters [name, GUID, driver]:\n"), 0, nil
			case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
				return []byte("{11111111-2222-3333-4444-555555555555}"), 0, nil
			default:
				return []byte("ok"), 0, nil
			}
		},
	}

	prepared, err := rt.Prepare(context.Background(), nil)
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	if prepared.AdapterName != enterpriseAdapterName {
		t.Fatalf("expected AdapterName=%q, got %q", enterpriseAdapterName, prepared.AdapterName)
	}
	if _, err := os.Stat(prepared.OpenVPNPath); err != nil {
		t.Fatalf("expected extracted openvpn.exe at %s: %v", prepared.OpenVPNPath, err)
	}
	if !lockedParentBeforeExtract {
		t.Fatalf("expected EnterpriseVPN parent directory ACL to be locked BEFORE extracting binaries")
	}

	allCmds := strings.Join(cmdLog, "\n")
	for _, wantSubstr := range []string{
		"icacls.exe",
		"*S-1-5-32-544:(OI)(CI)F",
		"*S-1-5-18:(OI)(CI)F",
		"*S-1-5-32-545:(OI)(CI)RX",
		"pnputil.exe /add-driver",
		"tapctl.exe list",
		"tapctl.exe create --hwid ovpn-dco --name EnterpriseVPN-Client",
	} {
		if !strings.Contains(allCmds, wantSubstr) {
			t.Fatalf("missing expected command fragment %q in:\n%s", wantSubstr, allCmds)
		}
	}
	if strings.Contains(allCmds, " /T ") {
		t.Fatalf("icacls must not use /T recursive traversal:\n%s", allCmds)
	}
}

func TestParseAdaptersAndJobObject(t *testing.T) {
	showOut := `Available adapters [name, GUID, driver]:
'OpenVPN TAP-Windows6' {29B8973C-3BB8-4515-B25E-D5C4BD7DD4DA} tap-windows6
'OpenVPN Data Channel Offload' {C95CB1DA-0B7F-48CE-A52A-1E4E5016FB5F} ovpn-dco
`
	adapters := ParseShowAdapters(showOut)
	if len(adapters) != 2 || HasClientAdapterForDriver(adapters, false) {
		t.Fatalf("generic external DCO adapter must NOT satisfy client dedicated EnterpriseVPN-Client check: %+v", adapters)
	}

	tapOut := "{C95CB1DA-0B7F-48CE-A52A-1E4E5016FB5F}\tEnterpriseVPN-Client\tovpn-dco\n"
	tapAdapters := ParseTapctlList(tapOut)
	if len(tapAdapters) != 1 || !HasClientAdapterForDriver(tapAdapters, false) {
		t.Fatalf("unexpected ParseTapctlList result: %+v", tapAdapters)
	}

	// Verify Windows Job Object can be created and assigned to a short-lived benign child process.
	job, err := NewKillOnCloseJob()
	if err != nil {
		t.Fatalf("NewKillOnCloseJob: %v", err)
	}
	cmd := exec.Command("cmd.exe", "/c", "ping -n 6 127.0.0.1 >nul")
	if err := cmd.Start(); err != nil {
		_ = job.Close()
		t.Fatalf("start child: %v", err)
	}
	if err := job.AssignPID(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = job.Close()
		t.Fatalf("AssignPID: %v", err)
	}
	// Closing the job must immediately terminate the assigned child process.
	if err := job.Close(); err != nil {
		t.Fatalf("job.Close: %v", err)
	}
	_ = cmd.Wait()
}

func TestBuildClientElevateArgsDeduplicatesWaitExitPID(t *testing.T) {
	cases := []struct {
		in   []string
		pid  int
		want []string
	}{
		{
			in:   nil,
			pid:  1001,
			want: []string{"--wait-exit-pid", "1001"},
		},
		{
			in:   []string{"--wait-exit-pid", "900", "--wait-exit-pid=901", "-wait-exit-pid", "902", "-wait-exit-pid=903"},
			pid:  2002,
			want: []string{"--wait-exit-pid", "2002"},
		},
	}
	for _, tc := range cases {
		got := buildClientElevateArgs(tc.in, tc.pid)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("buildClientElevateArgs(%v, %d) = %v, want %v", tc.in, tc.pid, got, tc.want)
		}
	}
}

func TestCoLocatedServerClientAdapterIsolationAndRotatedClientLog(t *testing.T) {
	// 1. When ONLY EnterpriseVPN-Server or third-party official OpenVPN DCO adapters exist,
	// HasDCOAdapter/SelectClientDCOAdapter MUST return false so client never borrows foreign adapters.
	onlyForeign := []AdapterInfo{
		{Name: "EnterpriseVPN-Server", GUID: "{AAAA}", Driver: "ovpn-dco"},
		{Name: "OpenVPN Data Channel Offload #2", GUID: "{CCCC}", Driver: "ovpn-dco"},
	}
	if HasClientAdapterForDriver(onlyForeign, false) {
		t.Fatal("client HasClientAdapterForDriver must ignore EnterpriseVPN-Server and foreign official DCO adapters")
	}
	if name, ok := SelectClientAdapterForDriver(onlyForeign, false); ok || name != "" {
		t.Fatalf("SelectClientAdapterForDriver(onlyForeign, false) = (%q, %v), want (\"\", false)", name, ok)
	}

	// 2. When both EnterpriseVPN-Client and EnterpriseVPN-Server exist, client selects EnterpriseVPN-Client explicitly.
	both := []AdapterInfo{
		{Name: "EnterpriseVPN-Server", GUID: "{AAAA}", Driver: "ovpn-dco"},
		{Name: "EnterpriseVPN-Client", GUID: "{BBBB}", Driver: "ovpn-dco"},
	}
	name, ok := SelectClientAdapterForDriver(both, false)
	if !ok || name != "EnterpriseVPN-Client" {
		t.Fatalf("SelectClientAdapterForDriver(both, false) = (%q, %v), want (EnterpriseVPN-Client, true)", name, ok)
	}

	// 3. Client Windows service log rotation bounds file size cleanly.
	logPath := filepath.Join(t.TempDir(), "service", "logs", "enterprise-vpn-client-corp.log")
	for i := 0; i < 40; i++ {
		appendRotatedWindowsClientServiceLog(logPath, strings.Repeat("X", 60), 512)
	}
	if info, err := os.Stat(logPath); err != nil || info.Size() > 1024 {
		t.Fatalf("expected rotated active client service log <= 1024 bytes, info=%v err=%v", info, err)
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected rotated backup .1 log file to exist: %v", err)
	}
}

func TestClientShellExecuteInfoWStructSize(t *testing.T) {
	t.Parallel()
	if got := unsafe.Sizeof(shellExecuteInfoW{}); got != 112 {
		t.Fatalf("client shellExecuteInfoW size on amd64 = %d, want 112", got)
	}
}

func TestCleanupWindowsCrossAccountUserDirsCleansClientVaultSubdir(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	adminLocal := filepath.Join(tmp, "AdminUser", "AppData", "Local")
	desktopLocal := filepath.Join(tmp, "DesktopUser", "AppData", "Local")

	adminVaultDir := filepath.Join(adminLocal, "EnterpriseVPN", "client")
	desktopEVPNRoot := filepath.Join(desktopLocal, "EnterpriseVPN")
	desktopClientDir := filepath.Join(desktopEVPNRoot, "client")
	desktopSessionsDir := filepath.Join(desktopClientDir, "sessions")
	desktopWebViewDir := filepath.Join(desktopEVPNRoot, "webview2-client")

	for _, d := range []string{adminVaultDir, desktopSessionsDir, desktopWebViewDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	profile := LoadedProfile{
		Bound:       true,
		ProfileHash: "0123456789abcdef0123456789abcdef",
	}
	// Populate saved vault record under DesktopUser\AppData\Local\EnterpriseVPN\client (matching DefaultVaultDir),
	// plus transient sessions/ and webview2-client/ files.
	desktopStore := NewVaultStore(desktopClientDir)
	if err := desktopStore.Save(profile.ProfileHash, VaultData{
		Username:     "desktop_alice",
		OverrideHost: "vpn.example.com",
		OverridePort: 1194,
	}); err != nil {
		t.Fatalf("Save desktop vault: %v", err)
	}
	if err := os.WriteFile(filepath.Join(desktopSessionsDir, "sess.tmp"), []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	desktopWebViewRunDir := filepath.Join(desktopWebViewDir, "run-999999-dead")
	if err := os.MkdirAll(desktopWebViewRunDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(desktopWebViewRunDir, "cache.dat"), []byte("wv"), 0o600); err != nil {
		t.Fatal(err)
	}

	cleanupWindowsCrossAccountUserDirs(adminVaultDir, profile, false, []string{adminLocal, desktopLocal})

	for _, mustBeGone := range []string{desktopClientDir, desktopWebViewDir, desktopEVPNRoot} {
		if _, err := os.Stat(mustBeGone); !os.IsNotExist(err) {
			t.Fatalf("expected cross-account Windows user dir %s to be completely removed, stat err=%v", mustBeGone, err)
		}
	}
}

func TestWindowsClientStartupZeroWriteAndUnconditionalCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tmp := t.TempDir()
	progData := filepath.Join(tmp, "ProgramData")
	enterpriseRoot := filepath.Join(progData, "EnterpriseVPN")
	vaultDir := filepath.Join(tmp, "LocalAppData", "EnterpriseVPN", "client")

	rt := &WindowsRuntime{
		ProgramDataDir:     progData,
		DriverStoreDir:     filepath.Join(tmp, "EmptyDriverStore"),
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		BundleFn: func() (*bundled.Bundle, error) {
			zb, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
				{RelPath: bundled.RelOpenVPNExe, Role: "openvpn", Data: []byte("stub-ovpn")},
				{RelPath: bundled.RelTapctlExe, Role: "tapctl", Data: []byte("stub-tapctl")},
			})
			if err != nil {
				return nil, err
			}
			return bundled.OpenSingleArchive(zb)
		},
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			switch base {
			case "netsh.exe":
				return []byte("Admin State State Type Interface Name\n-------------------------------------\nEnabled Connected Dedicated Ethernet\n"), 0, nil
			case "pnputil.exe":
				return []byte("Microsoft PnP Utility\n"), 0, nil
			}
			return nil, 0, nil
		},
	}

	var schtasksDeleteCalled int
	var tapctlOrPnputilCalledDuringClean int
	autoMgr := &WindowsAutostartManager{
		BinDir:             filepath.Join(enterpriseRoot, "bin"),
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		DeleteTaskFolderFn: func(string) error { return nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			if strings.EqualFold(filepath.Base(name), "schtasks.exe") && len(args) > 0 {
				if args[0] == "/Query" {
					// Simulate task not detected by Query.
					return []byte("not found"), 1, os.ErrNotExist
				}
				if args[0] == "/Delete" {
					schtasksDeleteCalled++
					return []byte("SUCCESS"), 0, nil
				}
			}
			return []byte("ok"), 0, nil
		},
	}
	svcMgr := &WindowsServiceManager{
		ServiceBinDir:  filepath.Join(enterpriseRoot, "bin"),
		ServiceCredDir: filepath.Join(enterpriseRoot, "service"),
		IsElevatedFn:   func() bool { return true },
		RunCmdFn:       rt.RunCmdFn,
		OpenSCMFn:      func() (windowsSCM, error) { return nil, os.ErrNotExist },
	}
	envMgr := &WindowsEnvironmentManager{
		Runtime:            rt,
		ServiceManager:     svcMgr,
		AutostartManager:   autoMgr,
		HasServerServiceFn: func() bool { return false },
	}

	vault := NewVaultStore(vaultDir)
	profile := LoadedProfile{
		Bound:       true,
		ProfileHash: "abcdef0123456789abcdef0123456789",
	}
	eng := NewSessionEngine(EngineOptions{
		Runtime:     rt,
		TempBaseDir: filepath.Join(enterpriseRoot, "sessions"),
	})

	// 1. Pure startup + InspectRuntime + InspectEnvironment must NOT create ProgramData\EnterpriseVPN!
	_ = eng.InspectRuntime()
	fpEmpty := envMgr.Inspect(ctx, profile, vault)
	if _, err := os.Lstat(enterpriseRoot); !os.IsNotExist(err) {
		t.Fatalf("startup inspection must NEVER create %s, err=%v", enterpriseRoot, err)
	}
	if fpEmpty.HasSystemFootprint || fpEmpty.RuntimeFilesPresent {
		t.Fatalf("expected clean footprint before any writes, got %+v", fpEmpty)
	}

	// 2. Empty ProgramData\EnterpriseVPN or stale sessions/service/retired bin files MUST be detected.
	if err := os.MkdirAll(filepath.Join(enterpriseRoot, "sessions", "ovpn-sess-stale"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(enterpriseRoot, "sessions", "ovpn-sess-stale", "x.tmp"), []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	fpStale := envMgr.Inspect(ctx, profile, vault)
	if !fpStale.RuntimeFilesPresent || !fpStale.HasSystemFootprint {
		t.Fatalf("expected stale EnterpriseVPN files detected, got %+v", fpStale)
	}

	// 3. safeRemoveFlatSessionDir + removeWindowsTunnelHolderIfMine prune empty sessions\ and EnterpriseVPN\.
	holderPath := filepath.Join(enterpriseRoot, "sessions", "tunnel-holder.json")
	if err := os.WriteFile(holderPath, []byte(`{"pid":999999}`), 0o600); err != nil {
		t.Fatal(err)
	}
	safeRemoveFlatSessionDir(filepath.Join(enterpriseRoot, "sessions", "ovpn-sess-stale"))
	removeWindowsTunnelHolderIfMine(holderPath, 999999)
	if _, err := os.Lstat(enterpriseRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty sessions and EnterpriseVPN root pruned after disconnect, err=%v", err)
	}

	// 4. Elevated Cleanup runs unconditionally even when before.HasSystemFootprint == false:
	//    calls autoMgr.Disable idempotently, skips tapctl/pnputil when no adapter/driver exists,
	//    and sweeps any leftover ProgramData\EnterpriseVPN root.
	rt.RunCmdFn = func(_ context.Context, name string, args ...string) ([]byte, int, error) {
		base := strings.ToLower(filepath.Base(name))
		if base == "tapctl.exe" || (base == "pnputil.exe" && len(args) > 0 && args[0] == "/delete-driver") {
			tapctlOrPnputilCalledDuringClean++
		}
		if base == "netsh.exe" {
			return []byte("Admin State State Type Interface Name\n-------------------------------------\nEnabled Connected Dedicated Ethernet\n"), 0, nil
		}
		return []byte(""), 0, nil
	}
	if _, err := envMgr.Cleanup(ctx, CleanupOptions{
		Profile:       profile,
		Vault:         vault,
		Engine:        eng,
		PurgeUserData: true,
	}); err != nil {
		t.Fatalf("unconditional Cleanup failed: %v", err)
	}
	if schtasksDeleteCalled == 0 {
		t.Fatal("expected elevated Cleanup to unconditionally invoke autoMgr.Disable()")
	}
	if tapctlOrPnputilCalledDuringClean != 0 {
		t.Fatalf("expected tapctl/pnputil delete skipped when no adapter/driver installed, got %d calls", tapctlOrPnputilCalledDuringClean)
	}

	// 5. WindowsRuntime.Prepare failure rolls back empty runtime\ and EnterpriseVPN\ dirs.
	rtFail := &WindowsRuntime{
		ProgramDataDir:     filepath.Join(tmp, "ProgramDataRollback"),
		DriverStoreDir:     filepath.Join(tmp, "EmptyDriverStore"),
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		BundleFn:           rt.BundleFn,
		RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
			return []byte("simulated icacls failure"), 5, os.ErrPermission
		},
	}
	if _, err := rtFail.Prepare(ctx, nil); err == nil {
		t.Fatal("expected Prepare to fail on simulated ACL error")
	}
	if _, err := os.Lstat(filepath.Join(tmp, "ProgramDataRollback", "EnterpriseVPN")); !os.IsNotExist(err) {
		t.Fatalf("expected failed Prepare to clean empty EnterpriseVPN root, err=%v", err)
	}
}

func makeSyntheticClientBundle(t *testing.T) *bundled.Bundle {
	t.Helper()
	zb, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "openvpn", Data: []byte("stub-ovpn")},
		{RelPath: bundled.RelTapctlExe, Role: "tapctl", Data: []byte("stub-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("[Version]\nDriverVer=01/01/2026,2.8.15.0\n")},
	})
	if err != nil {
		t.Fatalf("BuildDeterministicZip: %v", err)
	}
	b, err := bundled.OpenSingleArchive(zb)
	if err != nil {
		t.Fatalf("OpenSingleArchive: %v", err)
	}
	return b
}

func TestWindowsRuntimePrepareDriverAdapterRollbackAndOldFingerprintPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Driver/adapter failure after creating a brand-new runtime/<fp16> rolls back runtime/<fp16>,
	//    runtime/, and EnterpriseVPN/ completely!
	tmp1 := t.TempDir()
	progData1 := filepath.Join(tmp1, "ProgramData")
	rt1 := &WindowsRuntime{
		ProgramDataDir:     progData1,
		DriverStoreDir:     filepath.Join(tmp1, "EmptyDriverStore"),
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		BundleFn: func() (*bundled.Bundle, error) {
			return makeSyntheticClientBundle(t), nil
		},
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			if base == "tapctl.exe" && len(args) > 0 && args[0] == "create" {
				return []byte("simulated tapctl create failure"), 1, os.ErrPermission
			}
			return []byte("ok"), 0, nil
		},
	}
	if _, err := rt1.Prepare(ctx, nil); err == nil {
		t.Fatal("expected Prepare to fail when tapctl create fails")
	}
	if _, err := os.Lstat(filepath.Join(progData1, "EnterpriseVPN")); !os.IsNotExist(err) {
		t.Fatalf("expected brand-new runtimeDir + EnterpriseVPN rolled back on adapter failure, err=%v", err)
	}

	// 2. Successful Prepare prunes unused old sibling 16-hex fingerprint dir while preserving active dir & non-hex dir.
	tmp2 := t.TempDir()
	progData2 := filepath.Join(tmp2, "ProgramData")
	b := makeSyntheticClientBundle(t)
	curFP := b.Fingerprint()[:16]
	oldFP := "0123456789abcdef"
	if oldFP == curFP {
		oldFP = "fedcba9876543210"
	}
	rtRoot2 := filepath.Join(progData2, "EnterpriseVPN", "runtime")
	oldDir := filepath.Join(rtRoot2, oldFP)
	keepDir := filepath.Join(rtRoot2, "custom-keep")
	for _, d := range []string{oldDir, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(oldDir, "old.exe"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt2 := &WindowsRuntime{
		ProgramDataDir:       progData2,
		DriverStoreDir:       filepath.Join(tmp2, "EmptyDriverStore"),
		IsElevatedFn:         func() bool { return true },
		EnsureAdminOwnerFn:   func(string) error { return nil },
		VerifyAncestorDACLFn: func(string) error { return nil },
		BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			if base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers" {
				return []byte("Published Name: oem1.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
			}
			if base == "tapctl.exe" && len(args) > 0 && args[0] == "list" {
				return []byte("{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Client\tovpn-dco\n"), 0, nil
			}
			return []byte("ok"), 0, nil
		},
	}
	prep, err := rt2.Prepare(ctx, nil)
	if err != nil {
		t.Fatalf("Prepare failed: %v", err)
	}
	if _, err := os.Stat(prep.RuntimeDir); err != nil {
		t.Fatalf("expected active runtime dir %s present: %v", prep.RuntimeDir, err)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("expected unused old fp16 dir %s pruned, err=%v", oldDir, err)
	}
	if _, err := os.Stat(keepDir); err != nil {
		t.Fatalf("expected non-fp16 sibling dir preserved, err=%v", err)
	}
}

func TestWindowsCleanupStaleSessionDirsSweepsHolderAndTempFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	entDir := filepath.Join(root, "EnterpriseVPN")
	sessDir := filepath.Join(entDir, "sessions")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, ".tunnel-holder-stale.tmp"), []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessDir, "tunnel-holder.json"), []byte(`{"pid":999999}`), 0o600); err != nil {
		t.Fatal(err)
	}

	CleanupStaleSessionDirs(sessDir)

	if _, err := os.Stat(sessDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale temp/holder swept and empty sessions dir pruned, err=%v", err)
	}
	if _, err := os.Stat(entDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN parent pruned, err=%v", err)
	}
}

func TestWindowsRuntimeP01RejectsPrecreatedUntrustedRuntimeAndUnverifiedInspectTapctl(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := makeSyntheticClientBundle(t)
	fp16 := b.Fingerprint()[:16]

	// 1. Inspect() with failing netsh and non-admin-owned rtDir MUST NOT run tapctl.exe.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fp16)
		if err := b.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		if err := infra.WriteManagedRuntimeMarker(rtDir, b.Fingerprint()); err != nil {
			t.Fatal(err)
		}
		var tapctlCalls int
		rt := &WindowsRuntime{
			ProgramDataDir: progData,
			DriverStoreDir: filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:   func() bool { return true },
			BundleFn:       func() (*bundled.Bundle, error) { return b, nil },
			VerifyAdminOwnerFn: func(target string) error {
				if strings.Contains(strings.ToLower(target), strings.ToLower(fp16)) {
					return errors.New("non-admin owner")
				}
				return nil
			},
			RunCmdFn: func(_ context.Context, name string, _ ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				if base == "netsh.exe" {
					return []byte("netsh failed"), 1, errors.New("netsh error")
				}
				if base == "tapctl.exe" {
					tapctlCalls++
				}
				return []byte(""), 0, nil
			},
		}
		st := rt.Inspect()
		if st.EngineReady || st.AdapterReady || tapctlCalls != 0 {
			t.Fatalf("SECURITY VIOLATION: Inspect must reject non-admin-owned rtDir and never run tapctl.exe: st=%+v tapctlCalls=%d", st, tapctlCalls)
		}
	}

	// 2. Inspect() with failing netsh and missing .enterprise-vpn-managed marker MUST NOT run tapctl.exe.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fp16)
		if err := b.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		var tapctlCalls int
		rt := &WindowsRuntime{
			ProgramDataDir:     progData,
			DriverStoreDir:     filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:       func() bool { return true },
			BundleFn:           func() (*bundled.Bundle, error) { return b, nil },
			VerifyAdminOwnerFn: func(string) error { return nil },
			RunCmdFn: func(_ context.Context, name string, _ ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				if base == "netsh.exe" {
					return []byte("netsh failed"), 1, errors.New("netsh error")
				}
				if base == "tapctl.exe" {
					tapctlCalls++
				}
				return []byte(""), 0, nil
			},
		}
		st := rt.Inspect()
		if st.EngineReady || tapctlCalls != 0 {
			t.Fatalf("Inspect must reject rtDir without managed marker and never run tapctl.exe: st=%+v tapctlCalls=%d", st, tapctlCalls)
		}
	}

	// 3. Prepare() on pre-created untrusted rtDir with an open external write handle MUST abort
	//    on removal error and NEVER take ownership or run icacls on rtDir in place.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fp16)
		if err := b.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		if err := infra.WriteManagedRuntimeMarker(rtDir, b.Fingerprint()); err != nil {
			t.Fatal(err)
		}
		ovpnPath := filepath.Join(rtDir, filepath.FromSlash(bundled.RelOpenVPNExe))
		ovpnPtr, err := windows.UTF16PtrFromString(ovpnPath)
		if err != nil {
			t.Fatal(err)
		}
		// Hold open an attacker write handle with zero FILE_SHARE_DELETE so removal MUST fail.
		attackerHandle, err := windows.CreateFile(
			ovpnPtr,
			windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			t.Fatalf("open simulated attacker write handle: %v", err)
		}
		defer windows.CloseHandle(attackerHandle)

		var touchedRtDirInPlace bool
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			EnsureAdminOwnerFn: func(target string) error {
				if strings.Contains(strings.ToLower(target), strings.ToLower(fp16)) {
					touchedRtDirInPlace = true
				}
				return nil
			},
			VerifyAdminOwnerFn: func(target string) error {
				if strings.Contains(strings.ToLower(target), strings.ToLower(fp16)) {
					return infra.ErrPermissionDenied
				}
				return nil
			},
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				if strings.EqualFold(filepath.Base(name), "icacls.exe") && len(args) > 0 &&
					strings.Contains(strings.ToLower(args[0]), strings.ToLower(fp16)) {
					touchedRtDirInPlace = true
				}
				return []byte("ok"), 0, nil
			},
		}
		if _, err := rt.Prepare(ctx, nil); err == nil {
			t.Fatal("SECURITY VIOLATION: Prepare MUST abort when pre-created untrusted rtDir cannot be deleted")
		}
		if touchedRtDirInPlace {
			t.Fatal("SECURITY VIOLATION: Prepare MUST NEVER take ownership or run icacls on untrusted pre-created rtDir in place")
		}
	}

	// 4. Prepare() on pre-created untrusted rtDir (no open handle) removes untrusted subtree
	//    (eliminating any attacker canary) and deploys a brand-new inode via .staging-* rename.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fp16)
		if err := b.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		if err := infra.WriteManagedRuntimeMarker(rtDir, b.Fingerprint()); err != nil {
			t.Fatal(err)
		}
		canaryPath := filepath.Join(rtDir, "attacker-canary.txt")
		if err := os.WriteFile(canaryPath, []byte("precreated"), 0o600); err != nil {
			t.Fatal(err)
		}
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			VerifyAdminOwnerFn: func(target string) error {
				// Pre-created directory has attacker-canary.txt; once removed and redeployed via .staging-*,
				// the canary is gone so the fresh admin-created inode passes ownership verification.
				if strings.Contains(strings.ToLower(target), strings.ToLower(fp16)) {
					if _, err := os.Stat(canaryPath); err == nil {
						return infra.ErrPermissionDenied
					}
				}
				return nil
			},
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				if base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers" {
					return []byte("Published Name: oem1.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
				}
				if base == "tapctl.exe" && len(args) > 0 && args[0] == "list" {
					return []byte("{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Client\tovpn-dco\n"), 0, nil
				}
				return []byte("ok"), 0, nil
			},
		}
		prep, err := rt.Prepare(ctx, nil)
		if err != nil {
			t.Fatalf("Prepare redeploy after removing untrusted rtDir failed: %v", err)
		}
		if _, err := os.Stat(canaryPath); !os.IsNotExist(err) {
			t.Fatalf("expected untrusted pre-created rtDir (and attacker canary) completely replaced by fresh inode, err=%v", err)
		}
		if _, err := os.Stat(prep.OpenVPNPath); err != nil {
			t.Fatalf("expected freshly staged openvpn.exe present: %v", err)
		}
	}
}

func TestWindowsTunnelHolderAndServiceLogLockingAndHardlinkRejection(t *testing.T) {
	t.Parallel()

	// 1. writeWindowsTunnelHolderWithHooks when elevated locks EnterpriseVPN + sessions BEFORE creating tunnel-holder.json.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		sessDir := filepath.Join(entRoot, "sessions")
		holderPath := filepath.Join(sessDir, "tunnel-holder.json")

		var events []string
		var holderExistedDuringDirLock bool
		var tempHolderSizeOnLock int64 = -1
		hooks := windowsTunnelHolderHooks{
			isElevatedFn: func() bool { return true },
			ensureAdminOwnerFn: func(target string) error {
				events = append(events, "owner:"+filepath.Base(target))
				if _, err := os.Stat(holderPath); err == nil {
					holderExistedDuringDirLock = true
				}
				return nil
			},
			restrictRootDirFn: func(dir string) error {
				events = append(events, "restrictRoot:"+filepath.Base(dir))
				if _, err := os.Stat(holderPath); err == nil {
					holderExistedDuringDirLock = true
				}
				return nil
			},
			lockPrivateDirFn: func(dir string) error {
				events = append(events, "lockDir:"+filepath.Base(dir))
				if _, err := os.Stat(holderPath); err == nil {
					holderExistedDuringDirLock = true
				}
				return nil
			},
			lockPrivateFileFn: func(file string) error {
				events = append(events, "lockFile:"+filepath.Base(filepath.Dir(file)))
				if st, serr := os.Stat(file); serr == nil {
					tempHolderSizeOnLock = st.Size()
				}
				return nil
			},
		}
		writeWindowsTunnelHolderWithHooks(holderPath, TunnelLockHolder{PID: 4321, Mode: TunnelModeService}, hooks)
		if holderExistedDuringDirLock {
			t.Fatal("tunnel-holder.json was created BEFORE EnterpriseVPN/sessions ACL lock")
		}
		if tempHolderSizeOnLock != 0 {
			t.Fatalf("SECURITY VIOLATION: temp tunnel holder file must be 0 bytes when locked by ACL, got size=%d", tempHolderSizeOnLock)
		}
		want := []string{"owner:EnterpriseVPN", "restrictRoot:EnterpriseVPN", "owner:sessions", "lockDir:sessions", "lockFile:sessions"}
		if !reflect.DeepEqual(events, want) {
			t.Fatalf("writeWindowsTunnelHolder lock sequence = %v, want %v", events, want)
		}
		got := readWindowsTunnelHolder(holderPath)
		if got.PID != 4321 || got.Mode != TunnelModeService {
			t.Fatalf("unexpected tunnel holder content: %+v", got)
		}
	}

	// 2. appendRotatedWindowsClientServiceLogWith locks service\logs + applies LockPrivateFile on fresh & rotated logs.
	{
		root := t.TempDir()
		logPath := filepath.Join(root, "EnterpriseVPN", "service", "logs", "enterprise-vpn-client-corp.log")
		var lockedDirs []string
		var lockedFiles []string
		hooks := windowsServiceLogHooks{
			isElevatedFn:       func() bool { return true },
			ensureAdminOwnerFn: func(string) error { return nil },
			restrictRootDirFn:  func(dir string) error { lockedDirs = append(lockedDirs, "root:"+filepath.Base(dir)); return nil },
			lockPrivateDirFn:   func(dir string) error { lockedDirs = append(lockedDirs, "priv:"+filepath.Base(dir)); return nil },
			lockPrivateFileFn:  func(file string) error { lockedFiles = append(lockedFiles, filepath.Base(file)); return nil },
		}
		appendRotatedWindowsClientServiceLogWith(logPath, strings.Repeat("A", 80), 64, hooks)
		appendRotatedWindowsClientServiceLogWith(logPath, "second-line-triggers-rotation", 64, hooks)

		if len(lockedDirs) < 3 || lockedDirs[0] != "root:EnterpriseVPN" || lockedDirs[1] != "priv:service" || lockedDirs[2] != "priv:logs" {
			t.Fatalf("expected EnterpriseVPN + service + logs dir ACL locking, got %v", lockedDirs)
		}
		if len(lockedFiles) < 2 {
			t.Fatalf("expected LockPrivateFile called on fresh and rotated log files, got %v", lockedFiles)
		}
		raw, err := os.ReadFile(logPath)
		if err != nil || !strings.Contains(string(raw), "second-line-triggers-rotation") {
			t.Fatalf("unexpected active log content after rotation: err=%v raw=%q", err, string(raw))
		}
	}

	// 3. Hardlinked log file (NumberOfLinks > 1) MUST be rejected without modifying victim target.
	{
		root := t.TempDir()
		victim := filepath.Join(root, "victim.txt")
		if err := os.WriteFile(victim, []byte("precious-original"), 0o600); err != nil {
			t.Fatal(err)
		}
		logDir := filepath.Join(root, "service", "logs")
		if err := os.MkdirAll(logDir, 0o700); err != nil {
			t.Fatal(err)
		}
		hardLog := filepath.Join(logDir, "enterprise-vpn-client-hl.log")
		if err := os.Link(victim, hardLog); err != nil {
			t.Fatalf("os.Link: %v", err)
		}
		appendRotatedWindowsClientServiceLog(hardLog, "ATTACK-OVERWRITE", 10)
		gotVictim, err := os.ReadFile(victim)
		if err != nil || string(gotVictim) != "precious-original" {
			t.Fatalf("SECURITY VIOLATION: hardlinked log modified victim file: err=%v content=%q", err, string(gotVictim))
		}
	}
}

func TestWindowsOwnershipDelegationRejectsHardlink(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim.dat")
	if err := os.WriteFile(victim, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(dir, "hardlink.dat")
	if err := os.Link(victim, hard); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	err := EnsureAdminOwnershipWindows(hard)
	if !errors.Is(err, infra.ErrReparsePoint) {
		t.Fatalf("EnsureAdminOwnershipWindows must delegate to infra and reject hardlinked file with infra.ErrReparsePoint, got %v", err)
	}
}

func TestWindowsRuntimeRejectsNonAdminPrecreatedParents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	b := makeSyntheticClientBundle(t)

	okRunCmd := func(_ context.Context, name string, args ...string) ([]byte, int, error) {
		base := strings.ToLower(filepath.Base(name))
		if base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers" {
			return []byte("Published Name: oem1.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
		}
		if base == "tapctl.exe" && len(args) > 0 && args[0] == "list" {
			return []byte("{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Client\tovpn-dco\n"), 0, nil
		}
		return []byte("ok"), 0, nil
	}

	// 1. Pre-existing non-admin NON-EMPTY EnterpriseVPN MUST abort immediately without adopting or deleting contents.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		entRoot := filepath.Join(progData, "EnterpriseVPN")
		planted := filepath.Join(entRoot, "untrusted-data.txt")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(planted, []byte("keep-unmodified"), 0o600); err != nil {
			t.Fatal(err)
		}
		var adoptedInPlace bool
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			VerifyAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(entRoot)) {
					return infra.ErrPermissionDenied
				}
				return nil
			},
			EnsureAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(entRoot)) {
					adoptedInPlace = true
				}
				return nil
			},
			RunCmdFn: func(c context.Context, name string, args ...string) ([]byte, int, error) {
				if strings.EqualFold(filepath.Base(name), "icacls.exe") && len(args) > 0 &&
					strings.EqualFold(filepath.Clean(args[0]), filepath.Clean(entRoot)) {
					adoptedInPlace = true
				}
				return okRunCmd(c, name, args...)
			},
		}
		if _, err := rt.Prepare(ctx, nil); !errors.Is(err, ErrUnsafeRuntimePath) {
			t.Fatalf("expected ErrUnsafeRuntimePath for non-admin non-empty EnterpriseVPN, got %v", err)
		}
		if adoptedInPlace {
			t.Fatal("SECURITY VIOLATION: Prepare must NEVER take ownership or run icacls on non-admin pre-created EnterpriseVPN")
		}
		if raw, err := os.ReadFile(planted); err != nil || string(raw) != "keep-unmodified" {
			t.Fatalf("non-empty EnterpriseVPN contents should remain untouched on abort, err=%v raw=%q", err, string(raw))
		}
	}

	// 2. Pre-existing non-admin EMPTY EnterpriseVPN with an open handle (no FILE_SHARE_DELETE) MUST abort.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		entRoot := filepath.Join(progData, "EnterpriseVPN")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		ptr, err := windows.UTF16PtrFromString(entRoot)
		if err != nil {
			t.Fatal(err)
		}
		held, err := windows.CreateFile(
			ptr,
			windows.FILE_READ_ATTRIBUTES,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS,
			0,
		)
		if err != nil {
			t.Fatalf("pin empty EnterpriseVPN handle: %v", err)
		}
		defer windows.CloseHandle(held)

		var adoptedInPlace bool
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			VerifyAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(entRoot)) {
					return infra.ErrPermissionDenied
				}
				return nil
			},
			EnsureAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(entRoot)) {
					adoptedInPlace = true
				}
				return nil
			},
			RunCmdFn: okRunCmd,
		}
		if _, err := rt.Prepare(ctx, nil); err == nil {
			t.Fatal("SECURITY VIOLATION: Prepare must abort when locked non-admin empty EnterpriseVPN cannot be deleted")
		}
		if adoptedInPlace {
			t.Fatal("SECURITY VIOLATION: Prepare must NEVER adopt locked non-admin EnterpriseVPN in place")
		}
	}

	// 3. Pre-existing non-admin EMPTY EnterpriseVPN (unlocked) is removed and recreated fresh before locking.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		entRoot := filepath.Join(progData, "EnterpriseVPN")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		var entChecks int
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			VerifyAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(entRoot)) {
					entChecks++
					if entChecks == 1 {
						return infra.ErrPermissionDenied
					}
				}
				return nil
			},
			RunCmdFn: okRunCmd,
		}
		prep, err := rt.Prepare(ctx, nil)
		if err != nil {
			t.Fatalf("Prepare should remove and recreate unlocked non-admin empty EnterpriseVPN, got %v", err)
		}
		if _, err := os.Stat(prep.OpenVPNPath); err != nil {
			t.Fatalf("expected openvpn.exe staged under recreated EnterpriseVPN: %v", err)
		}
	}

	// 4. Pre-existing non-admin EnterpriseVPN\runtime with an open write handle MUST abort without in-place adoption.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		entRoot := filepath.Join(progData, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		canary := filepath.Join(rtRoot, "attacker-locked.bin")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(canary, []byte("locked"), 0o600); err != nil {
			t.Fatal(err)
		}
		ptr, err := windows.UTF16PtrFromString(canary)
		if err != nil {
			t.Fatal(err)
		}
		held, err := windows.CreateFile(
			ptr,
			windows.GENERIC_WRITE,
			windows.FILE_SHARE_READ,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			t.Fatalf("open attacker handle on runtime canary: %v", err)
		}
		defer windows.CloseHandle(held)

		var adoptedRuntimeInPlace bool
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			VerifyAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(rtRoot)) || strings.EqualFold(filepath.Clean(target), filepath.Clean(canary)) {
					return infra.ErrPermissionDenied
				}
				return nil
			},
			EnsureAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(rtRoot)) {
					adoptedRuntimeInPlace = true
				}
				return nil
			},
			RunCmdFn: func(c context.Context, name string, args ...string) ([]byte, int, error) {
				if strings.EqualFold(filepath.Base(name), "icacls.exe") && len(args) > 0 &&
					strings.EqualFold(filepath.Clean(args[0]), filepath.Clean(rtRoot)) {
					adoptedRuntimeInPlace = true
				}
				return okRunCmd(c, name, args...)
			},
		}
		if _, err := rt.Prepare(ctx, nil); err == nil {
			t.Fatal("SECURITY VIOLATION: Prepare must abort when locked non-admin runtime root cannot be deleted")
		}
		if adoptedRuntimeInPlace {
			t.Fatal("SECURITY VIOLATION: Prepare must NEVER take ownership or run icacls on non-admin pre-created runtime root")
		}
	}

	// 5. Pre-existing non-admin EnterpriseVPN\runtime (unlocked, with attacker canary) is deleted via SafeRemoveWindowsSubtree and recreated fresh.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		entRoot := filepath.Join(progData, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		canary := filepath.Join(rtRoot, "attacker-canary.txt")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(canary, []byte("precreated"), 0o600); err != nil {
			t.Fatal(err)
		}
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(t.TempDir(), "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			VerifyAdminOwnerFn: func(target string) error {
				if strings.EqualFold(filepath.Clean(target), filepath.Clean(rtRoot)) || strings.EqualFold(filepath.Clean(target), filepath.Clean(canary)) {
					if _, err := os.Stat(canary); err == nil {
						return infra.ErrPermissionDenied
					}
				}
				return nil
			},
			RunCmdFn: okRunCmd,
		}
		prep, err := rt.Prepare(ctx, nil)
		if err != nil {
			t.Fatalf("Prepare should replace unlocked non-admin runtime root, got %v", err)
		}
		if _, err := os.Stat(canary); !os.IsNotExist(err) {
			t.Fatalf("expected attacker canary under pre-created runtime root removed, err=%v", err)
		}
		if _, err := os.Stat(prep.OpenVPNPath); err != nil {
			t.Fatalf("expected openvpn.exe staged under fresh runtime root: %v", err)
		}
	}
}

func TestWindowsRuntimeDriverInstallAndDisabledAdapterAutoHeal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Fresh install invokes pnputil /add-driver once; second Prepare skips /add-driver once registered.
	{
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		b := makeSyntheticClientBundle(t)
		driverInstalled := false
		addDriverCalls := 0

		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch {
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
					if driverInstalled {
						return []byte("Published Name: oem12.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
					}
					return []byte("Published Name: oem1.inf\nOriginal Name: other.inf\n"), 0, nil
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/add-driver":
					addDriverCalls++
					driverInstalled = true
					return []byte("ok"), 0, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					return []byte("{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Client\tovpn-dco\n"), 0, nil
				case base == "netsh.exe":
					return []byte("Admin State    State          Type             Interface Name\r\n-------------------------------------------------------------------------\r\nEnabled        Disconnected   Dedicated        EnterpriseVPN-Client\r\n"), 0, nil
				default:
					return []byte("ok"), 0, nil
				}
			},
		}

		if _, err := rt.Prepare(ctx, nil); err != nil {
			t.Fatalf("first Prepare failed: %v", err)
		}
		if addDriverCalls != 1 {
			t.Fatalf("expected 1 pnputil /add-driver call on first Prepare, got %d", addDriverCalls)
		}
		if _, err := rt.Prepare(ctx, nil); err != nil {
			t.Fatalf("second Prepare failed: %v", err)
		}
		// Prepare always runs idempotent pnputil /add-driver /install so older pre-existing
		// ovpn-dco drivers are upgraded to the bundled version rather than silently skipped.
		if addDriverCalls != 2 {
			t.Fatalf("expected second Prepare to run idempotent /add-driver, got %d", addDriverCalls)
		}
	}

	// 2. Disabled EnterpriseVPN-Client adapter (detected via locale-independent NetCfg/PnP check,
	//    both when listed by tapctl and when omitted) is automatically re-enabled via
	//    `netsh.exe interface set interface name=EnterpriseVPN-Client admin=enabled` with a bounded
	//    context deadline and without calling `netsh interface show interface` or `tapctl create`.
	for _, tc := range []struct {
		name      string
		tapctlOut string
	}{
		{
			name:      "visible_in_tapctl_list",
			tapctlOut: "{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Client\tovpn-dco\n",
		},
		{
			name:      "omitted_from_tapctl_list",
			tapctlOut: "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			progData := filepath.Join(tmp, "ProgramData")
			b := makeSyntheticClientBundle(t)
			var sawNetshShow, enableCalled, enableHadDeadline, sawTapctlCreate bool

			rt := &WindowsRuntime{
				ProgramDataDir:       progData,
				DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
				IsElevatedFn:         func() bool { return true },
				EnsureAdminOwnerFn:   func(string) error { return nil },
				VerifyAdminOwnerFn:   func(string) error { return nil },
				VerifyAncestorDACLFn: func(string) error { return nil },
				BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
				CheckAdapterDisabledFn: func(alias string) (bool, bool) {
					return strings.EqualFold(alias, enterpriseAdapterName), true
				},
				RunCmdFn: func(cmdCtx context.Context, name string, args ...string) ([]byte, int, error) {
					base := strings.ToLower(filepath.Base(name))
					switch {
					case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
						return []byte("Published Name: oem7.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
					case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
						return []byte(tc.tapctlOut), 0, nil
					case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
						sawTapctlCreate = true
						return []byte("should not create duplicate"), 0, nil
					case base == "netsh.exe" && len(args) >= 2 && args[0] == "interface" && args[1] == "show":
						sawNetshShow = true
						return []byte("should not scrape netsh show"), 0, nil
					case base == "netsh.exe" && len(args) >= 5 && args[0] == "interface" && args[1] == "set":
						if args[2] == "interface" && args[3] == "name=EnterpriseVPN-Client" && args[4] == "admin=enabled" {
							enableCalled = true
							_, enableHadDeadline = cmdCtx.Deadline()
						}
						return []byte("ok"), 0, nil
					default:
						return []byte("ok"), 0, nil
					}
				},
			}

			prep, err := rt.Prepare(ctx, nil)
			if err != nil {
				t.Fatalf("Prepare failed: %v", err)
			}
			if prep.AdapterName != enterpriseAdapterName {
				t.Fatalf("AdapterName = %q, want %q", prep.AdapterName, enterpriseAdapterName)
			}
			if sawNetshShow {
				t.Fatalf("must NOT call netsh interface show interface")
			}
			if sawTapctlCreate {
				t.Fatalf("must NOT call tapctl create for an existing disabled adapter")
			}
			if !enableCalled {
				t.Fatalf("expected netsh interface set interface name=EnterpriseVPN-Client admin=enabled to be called")
			}
			if !enableHadDeadline {
				t.Fatalf("expected bounded context timeout on netsh interface set interface")
			}
		})
	}
}

func TestWindowsRuntimeRollbackWin32AdminStatusAndTransientCache(t *testing.T) {
	ctx := context.Background()

	// 1. If pnputil /add-driver fails after extracting a brand-new runtimeDir, Prepare rolls back runtimeDir & empty parents.
	t.Run("pnputil_failure_rolls_back_new_runtime_dir", func(t *testing.T) {
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		b := makeSyntheticClientBundle(t)

		rt := &WindowsRuntime{
			ProgramDataDir:     progData,
			DriverStoreDir:     filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:       func() bool { return true },
			EnsureAdminOwnerFn: func(string) error { return nil },
			VerifyAdminOwnerFn: func(string) error { return nil },
			BundleFn:           func() (*bundled.Bundle, error) { return b, nil },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch {
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
					return []byte("Published Name: oem1.inf\nOriginal Name: other.inf\n"), 0, nil
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/add-driver":
					return []byte("driver signature error"), 2, errors.New("exit status 2")
				default:
					return []byte("ok"), 0, nil
				}
			},
		}

		if _, err := rt.Prepare(ctx, nil); err == nil {
			t.Fatal("expected Prepare to fail when pnputil /add-driver fails")
		}
		if _, err := os.Lstat(filepath.Join(progData, "EnterpriseVPN")); !os.IsNotExist(err) {
			t.Fatalf("expected empty EnterpriseVPN dir rolled back on pnputil failure, err=%v", err)
		}
	})

	// 2. Pre-existing runtimeDir remains intact when tapctl create fails later.
	t.Run("preserve_existing_runtimeDir_on_adapter_failure", func(t *testing.T) {
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		b := makeSyntheticClientBundle(t)
		rtRoot := filepath.Join(progData, "EnterpriseVPN", "runtime")
		rtDir := filepath.Join(rtRoot, b.Fingerprint()[:16])
		if err := b.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		if err := infra.WriteManagedRuntimeMarker(rtDir, b.Fingerprint()); err != nil {
			t.Fatal(err)
		}

		rt := &WindowsRuntime{
			ProgramDataDir:     progData,
			DriverStoreDir:     filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:       func() bool { return true },
			EnsureAdminOwnerFn: func(string) error { return nil },
			VerifyAdminOwnerFn: func(string) error { return nil },
			BundleFn:           func() (*bundled.Bundle, error) { return b, nil },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				if base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers" {
					return []byte("Published Name: oem7.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
				}
				if base == "tapctl.exe" && len(args) > 0 && args[0] == "create" {
					return []byte("simulated failure"), 1, errors.New("exit status 1")
				}
				return []byte(""), 0, nil
			},
		}

		if _, err := rt.Prepare(ctx, nil); err == nil {
			t.Fatal("expected Prepare to fail")
		}
		if _, err := os.Stat(rtDir); err != nil {
			t.Fatalf("pre-existing runtimeDir should remain intact on adapter failure: %v", err)
		}
	})

	// 4. Live Win32 NetCfg + PnP check via shared infra.CheckWindowsAdapterDisabled.
	t.Run("live_win32_netcfg_pnp_adapter_check", func(t *testing.T) {
		if NewWindowsRuntime().CheckAdapterDisabledFn == nil {
			t.Fatal("NewWindowsRuntime().CheckAdapterDisabledFn must default to infra.CheckWindowsAdapterDisabled")
		}
		if emptyDisabled, emptyKnown := infra.CheckWindowsAdapterDisabled(""); emptyKnown || emptyDisabled {
			t.Fatalf("empty adapter should return (false, false), got (%v, %v)", emptyDisabled, emptyKnown)
		}
		missDisabled, missKnown := infra.CheckWindowsAdapterDisabled("EnterpriseVPN-Definitely-Missing-Adapter-9f8e7d6c")
		if !missKnown || missDisabled {
			t.Fatalf("missing adapter should return (false, true) from NetCfg/PnP, got (%v, %v)", missDisabled, missKnown)
		}
	})

	// 4b. Deleted/ghost adapter absent from NetCfg/PnP skips netsh completely and creates a fresh adapter.
	t.Run("absent_or_ghost_adapter_skips_netsh_and_creates", func(t *testing.T) {
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		b := makeSyntheticClientBundle(t)
		var sawNetsh, sawTapctlCreate bool

		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			CheckAdapterDisabledFn: func(string) (bool, bool) {
				return false, true
			},
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch {
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
					return []byte("Published Name: oem7.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					return []byte(""), 0, nil
				case base == "openvpn.exe" && len(args) > 0 && args[0] == "--show-adapters":
					return []byte("Available adapters [name, GUID, driver]:\n"), 0, nil
				case base == "netsh.exe":
					sawNetsh = true
					return []byte("没有可用的数据了。"), 1, errors.New("exit status 1")
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
					sawTapctlCreate = true
					return []byte("{33333333-4444-5555-6666-777777777777}"), 0, nil
				default:
					return []byte("ok"), 0, nil
				}
			},
		}

		prepared, err := rt.Prepare(ctx, nil)
		if err != nil {
			t.Fatalf("Prepare failed for absent/ghost adapter: %v", err)
		}
		if prepared.AdapterName != enterpriseAdapterName {
			t.Fatalf("AdapterName = %q, want %q", prepared.AdapterName, enterpriseAdapterName)
		}
		if sawNetsh {
			t.Fatal("must NOT invoke netsh when NetCfg/PnP confirms adapter is absent")
		}
		if !sawTapctlCreate {
			t.Fatal("expected tapctl create to be invoked")
		}
	})

	// 5. Locale-independent CheckAdapterDisabledFn detects disabled adapter without netsh show,
	//    and ensureDCOAdapter returns an error (does not swallow) if re-enabling fails.
	t.Run("locale_independent_check_and_reenable_error_propagation", func(t *testing.T) {
		for _, discoveredInTapctl := range []bool{true, false} {
			sub := "found_in_tapctl"
			if !discoveredInTapctl {
				sub = "fallback_enterprise_adapter"
			}
			t.Run(sub, func(t *testing.T) {
				tmp := t.TempDir()
				progData := filepath.Join(tmp, "ProgramData")
				b := makeSyntheticClientBundle(t)
				var sawNetshShow, sawNetshSet, sawTapctlCreate bool

				rt := &WindowsRuntime{
					ProgramDataDir:       progData,
					DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
					IsElevatedFn:         func() bool { return true },
					EnsureAdminOwnerFn:   func(string) error { return nil },
					VerifyAdminOwnerFn:   func(string) error { return nil },
					VerifyAncestorDACLFn: func(string) error { return nil },
					BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
					CheckAdapterDisabledFn: func(alias string) (bool, bool) {
						return strings.EqualFold(alias, enterpriseAdapterName), true
					},
					RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
						base := strings.ToLower(filepath.Base(name))
						switch {
						case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
							return []byte("Published Name: oem7.inf\nOriginal Name: ovpn-dco.inf\n"), 0, nil
						case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
							if discoveredInTapctl {
								return []byte("{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Client\tovpn-dco\n"), 0, nil
							}
							return []byte(""), 0, nil
						case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
							sawTapctlCreate = true
							return []byte("should not create duplicate"), 0, nil
						case base == "netsh.exe" && len(args) >= 2 && args[0] == "interface" && args[1] == "show":
							sawNetshShow = true
							return []byte("Admin-Status   Status   Typ   Schnittstellenname\r\n---\r\nDeaktiviert Getrennt Dediziert EnterpriseVPN-Client\r\n"), 0, nil
						case base == "netsh.exe" && len(args) >= 2 && args[0] == "interface" && args[1] == "set":
							sawNetshSet = true
							return []byte("Access is denied."), 1, errors.New("exit status 1")
						default:
							return []byte("ok"), 0, nil
						}
					},
				}

				_, err := rt.Prepare(ctx, nil)
				if err == nil {
					t.Fatal("expected Prepare/ensureDCOAdapter to return error when re-enabling confirmed disabled adapter fails")
				}
				if sawNetshShow {
					t.Fatal("netsh interface show interface should not be called when CheckAdapterDisabledFn returns known=true")
				}
				if !sawNetshSet {
					t.Fatal("expected netsh interface set interface admin=enabled to be attempted")
				}
				if sawTapctlCreate {
					t.Fatal("must not fall through to tapctl create when re-enabling confirmed disabled adapter fails")
				}
			})
		}
	})

	// 6. When windowsRuntimeFSGuard.TryRLock() fails during Inspect(), RuntimeStatus.Transient is true
	//    (omitted from JSON) and SessionEngine.InspectRuntime() MUST NOT cache it for 5s.
	t.Run("tryrlock_contention_marks_transient_and_skips_5s_cache", func(t *testing.T) {
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		b := makeSyntheticClientBundle(t)
		rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", b.Fingerprint()[:16])
		if err := b.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		if err := infra.WriteManagedRuntimeMarker(rtDir, b.Fingerprint()); err != nil {
			t.Fatal(err)
		}

		rt := &WindowsRuntime{
			ProgramDataDir:     progData,
			DriverStoreDir:     filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:       func() bool { return true },
			EnsureAdminOwnerFn: func(string) error { return nil },
			VerifyAdminOwnerFn: func(string) error { return nil },
			BundleFn:           func() (*bundled.Bundle, error) { return b, nil },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				if strings.EqualFold(filepath.Base(name), "netsh.exe") {
					return []byte("Admin State State Type Interface Name\r\n-----\r\nEnabled Disconnected Dedicated EnterpriseVPN-Client\r\n"), 0, nil
				}
				return []byte(""), 0, nil
			},
		}

		eng := NewSessionEngine(EngineOptions{
			Runtime:         rt,
			TempBaseDir:     t.TempDir(),
			RuntimeCacheTTL: 5 * time.Second,
		})

		windowsRuntimeFSGuard.Lock()
		stContended := eng.InspectRuntime()
		windowsRuntimeFSGuard.Unlock()

		if !stContended.Transient {
			t.Fatalf("expected Transient=true when windowsRuntimeFSGuard write lock is held, got %+v", stContended)
		}
		if stContended.EngineReady {
			t.Fatalf("expected EngineReady=false while TryRLock failed, got %+v", stContended)
		}
		rawJSON, err := json.Marshal(stContended)
		if err != nil {
			t.Fatal(err)
		}
		var jsonMap map[string]any
		if err := json.Unmarshal(rawJSON, &jsonMap); err != nil {
			t.Fatal(err)
		}
		for k := range jsonMap {
			if strings.EqualFold(k, "transient") {
				t.Fatalf("RuntimeStatus.Transient must have json:\"-\" tag, found key %q in JSON: %s", k, string(rawJSON))
			}
		}

		// Immediately re-query within the 5s TTL: must NOT have cached the transient failure!
		stFresh := eng.InspectRuntime()
		if stFresh.Transient || !stFresh.EngineReady || !stFresh.AdapterReady {
			t.Fatalf("expected fresh non-transient EngineReady+AdapterReady immediately after lock release, got %+v", stFresh)
		}
	})
}

func TestWindowsRuntimeServer2016TAPModePrepareInspectAndErrors(t *testing.T) {
	ctx := context.Background()

	zb, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "openvpn", Data: []byte("stub-ovpn")},
		{RelPath: bundled.RelTapctlExe, Role: "tapctl", Data: []byte("stub-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("[Version]\nDriverVer=01/01/2026,2.8.15.0\n")},
		{RelPath: bundled.RelTapDriverInf, Role: "driver_tap", Data: []byte("[Version]\nDriverVer=02/27/2024,9.27.0.0\n")},
	})
	if err != nil {
		t.Fatalf("BuildDeterministicZip: %v", err)
	}
	b, err := bundled.OpenSingleArchive(zb)
	if err != nil {
		t.Fatalf("OpenSingleArchive: %v", err)
	}

	// 1. TAP mode Prepare installs driver-tap/OemVista.inf, creates root\tap0901 adapter,
	//    writes .tap-driver-ownership, and returns ExtraArgs=["--disable-dco"].
	{
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		drvStore := filepath.Join(tmp, "DriverStore")
		var addDriverInf string
		var createArgs []string

		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       drvStore,
			IsElevatedFn:         func() bool { return true },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			DriverModeFn:         func() infra.WindowsDriverMode { return infra.WindowsDriverTAP },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch {
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
					// Only Viscosity is present; must NOT count as OpenVPN tap0901.
					return []byte("Published Name: oem12.inf\nOriginal Name: oemvista.inf\nProvider Name: SparkLabs Viscosity\n"), 0, nil
				case base == "pnputil.exe" && len(args) >= 2 && args[0] == "/add-driver":
					addDriverInf = args[1]
					return []byte("Driver package added."), 0, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					return []byte(""), 0, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
					createArgs = append([]string(nil), args...)
					return []byte("{aaaa-bbbb}\tEnterpriseVPN-Client\troot\\tap0901\n"), 0, nil
				case base == "netsh.exe":
					return []byte("Admin State State Type Interface Name\r\n-----\r\nEnabled Disconnected Dedicated EnterpriseVPN-Client\r\n"), 0, nil
				default:
					return []byte("ok"), 0, nil
				}
			},
		}

		prep, err := rt.Prepare(ctx, nil)
		if err != nil {
			t.Fatalf("Prepare(TAP) failed: %v", err)
		}
		if !strings.HasSuffix(strings.ToLower(filepath.ToSlash(addDriverInf)), "/driver-tap/oemvista.inf") {
			t.Fatalf("expected driver-tap/OemVista.inf installed, got %q", addDriverInf)
		}
		wantCreate := []string{"create", "--hwid", `root\tap0901`, "--name", enterpriseAdapterName}
		if !reflect.DeepEqual(createArgs, wantCreate) {
			t.Fatalf("tapctl create args = %v, want %v", createArgs, wantCreate)
		}
		if !reflect.DeepEqual(prep.ExtraArgs, []string{"--disable-dco"}) {
			t.Fatalf("PreparedEngine.ExtraArgs = %v, want [--disable-dco]", prep.ExtraArgs)
		}

		// Simulate official TAP-Windows Provider V9 OemVista.inf + tap0901.sys in DriverStore and verify Inspect() reports TAP 9.27.0.0 ready.
		tapStoreDir := filepath.Join(drvStore, "oemvista.inf_amd64_12345678")
		if err := os.MkdirAll(tapStoreDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tapStoreDir, "tap0901.sys"), []byte("sys"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tapStoreDir, "OemVista.inf"), []byte("[Strings]\nProvider = \"TAP-Windows Provider V9\"\n[tap0901.NTamd64]\nroot\\tap0901\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		st := rt.Inspect()
		if !st.EngineReady || !st.DriverReady || !st.AdapterReady || st.DriverName != "tap-windows6" || st.DriverVersion != bundled.BundledTapDriverVersion {
			t.Fatalf("Inspect(TAP ready) unexpected: %+v", st)
		}
		if !strings.Contains(st.Summary, "TAP "+bundled.BundledTapDriverVersion) {
			t.Fatalf("Inspect(TAP) summary = %q, want TAP version", st.Summary)
		}

		// Authoritative pnputil /enum-drivers zero-match MUST NOT be overridden by an orphaned FileRepository dir.
		var addDriverCalledOnZeroMatch bool
		tmpAuth := t.TempDir()
		rtAuth := &WindowsRuntime{
			ProgramDataDir:       filepath.Join(tmpAuth, "ProgramData"),
			DriverStoreDir:       drvStore, // has oemvista.inf_amd64_12345678 on disk, but pnputil /enum-drivers succeeds with 0 matches!
			IsElevatedFn:         func() bool { return true },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			DriverModeFn:         func() infra.WindowsDriverMode { return infra.WindowsDriverTAP },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch {
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
					return []byte("Microsoft PnP Utility\n"), 0, nil
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/add-driver":
					addDriverCalledOnZeroMatch = true
					return []byte("Driver package added."), 0, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					return []byte("{aaaa-bbbb}\tEnterpriseVPN-Client\troot\\tap0901\n"), 0, nil
				default:
					return []byte("ok"), 0, nil
				}
			},
		}
		if _, err := rtAuth.Prepare(ctx, nil); err != nil {
			t.Fatalf("Prepare(authoritative pnputil zero-match) failed: %v", err)
		}
		if !addDriverCalledOnZeroMatch {
			t.Fatal("authoritative pnputil /enum-drivers zero-match MUST install driver instead of trusting orphaned FileRepository")
		}
	}

	// 2. Empty-output tapctl create failure (even with non-zero exit code & nil Go error) fails loudly and rolls back cleanly.
	{
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return b, nil },
			DriverModeFn:         func() infra.WindowsDriverMode { return infra.WindowsDriverTAP },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch {
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
					return nil, 1, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					return []byte(""), 0, nil
				default:
					return []byte("ok"), 0, nil
				}
			},
		}
		_, err := rt.Prepare(ctx, nil)
		if err == nil {
			t.Fatal("expected Prepare to fail when tapctl create returns exit=1")
		}
		if !strings.Contains(err.Error(), "0x1") || !strings.Contains(err.Error(), "tap-windows6") {
			t.Fatalf("expected non-empty exit diagnostic mentioning tap-windows6 & 0x1, got: %v", err)
		}
		if _, statErr := os.Lstat(filepath.Join(progData, "EnterpriseVPN")); !os.IsNotExist(statErr) {
			t.Fatalf("expected rollback to remove empty EnterpriseVPN dir, statErr=%v", statErr)
		}
	}
}

func TestWindowsClientRuntimeReuseRejectsRogueDLL(t *testing.T) {
	t.Parallel()

	b, err := NewWindowsRuntime().BundleFn()
	if err != nil {
		t.Fatalf("clientrt.Runtime: %v", err)
	}
	tmp := t.TempDir()
	entRoot := filepath.Join(tmp, "EnterpriseVPN")
	rtRoot := filepath.Join(entRoot, "runtime")
	rtDir := filepath.Join(rtRoot, b.Fingerprint()[:16])
	if err := b.ExtractToDir(rtDir); err != nil {
		t.Fatal(err)
	}
	if err := infra.WriteManagedRuntimeMarker(rtDir, b.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	if !verifyExtractedFilesWithOwner(entRoot, rtRoot, rtDir, b.Manifest(), true, func(string) bool { return true }) {
		t.Fatal("expected clean client runtime dir to pass verification")
	}
	rogueDLL := filepath.Join(rtDir, "bin", "version.dll")
	if err := os.WriteFile(rogueDLL, []byte("hijack"), 0o600); err != nil {
		t.Fatal(err)
	}
	if verifyExtractedFilesWithOwner(entRoot, rtRoot, rtDir, b.Manifest(), true, func(string) bool { return true }) {
		t.Fatal("client runtime verification MUST reject unmanifested bin/version.dll")
	}
}

func TestNewWindowsRuntimeIgnoresPoisonedEnvAndChecksParent(t *testing.T) {
	// NewWindowsRuntime must ignore poisoned ProgramData/SystemRoot env vars,
	// and ensureTrustedRuntimeParents must reject non-admin ancestors above EnterpriseVPN.
	fakePD := filepath.Join(t.TempDir(), "poison-pd")
	fakeSR := filepath.Join(t.TempDir(), "poison-sr")
	t.Setenv("ProgramData", fakePD)
	t.Setenv("SystemRoot", fakeSR)
	winRT := NewWindowsRuntime()
	if strings.EqualFold(filepath.Clean(winRT.ProgramDataDir), filepath.Clean(fakePD)) {
		t.Fatalf("NewWindowsRuntime trusted poisoned ProgramData env: %q", winRT.ProgramDataDir)
	}
	if strings.HasPrefix(strings.ToLower(filepath.Clean(winRT.DriverStoreDir)), strings.ToLower(filepath.Clean(fakeSR))) {
		t.Fatalf("NewWindowsRuntime trusted poisoned SystemRoot env: %q", winRT.DriverStoreDir)
	}
	parentCheckBase := t.TempDir()
	rtWithBadParent := &WindowsRuntime{ProgramDataDir: parentCheckBase}
	err := rtWithBadParent.ensureTrustedRuntimeParents(context.Background(), func(p string) error {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(parentCheckBase)) {
			return infra.ErrPermissionDenied
		}
		return nil
	})
	if !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath for non-admin parent %q, got %v", parentCheckBase, err)
	}

	// Ancestor DACL failure must reject deployment before touching EnterpriseVPN/runtime.
	rtWithBadAncDACL := &WindowsRuntime{
		ProgramDataDir: parentCheckBase,
		IsElevatedFn:   func() bool { return true },
		VerifyAncestorDACLFn: func(p string) error {
			if strings.EqualFold(filepath.Clean(p), filepath.Clean(parentCheckBase)) {
				return infra.ErrPermissionDenied
			}
			return nil
		},
	}
	if err := rtWithBadAncDACL.ensureTrustedRuntimeParents(context.Background(), func(string) error { return nil }); !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath for ancestor with non-admin delete ACE, got %v", err)
	}

	// Transient error on runtimeRoot MUST abort and preserve shared runtime sentinel!
	rtBase := t.TempDir()
	entDir := filepath.Join(rtBase, "EnterpriseVPN")
	rtDir := filepath.Join(entDir, "runtime")
	sentinel := filepath.Join(rtDir, "shared-server-runtime.marker")
	if err := os.MkdirAll(rtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	transientErr := errors.New("sharing violation")
	rtTransient := &WindowsRuntime{
		ProgramDataDir:       rtBase,
		IsElevatedFn:         func() bool { return true },
		VerifyAncestorDACLFn: func(string) error { return nil },
		EnsureAdminOwnerFn:   func(string) error { return nil },
		RunCmdFn:             func(context.Context, string, ...string) ([]byte, int, error) { return []byte("ok"), 0, nil },
	}
	err = rtTransient.ensureTrustedRuntimeParents(context.Background(), func(p string) error {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(rtDir)) {
			return transientErr
		}
		return nil
	})
	if !errors.Is(err, transientErr) {
		t.Fatalf("expected transient error propagated without wiping runtimeRoot, got %v", err)
	}
	if _, statErr := os.Stat(sentinel); statErr != nil {
		t.Fatalf("shared runtime protection violation: shared runtimeRoot sentinel deleted on transient error! err=%v", statErr)
	}

	// Non-admin runtimeRoot with admin-owned child MUST refuse removal and preserve sentinel!
	err = rtTransient.ensureTrustedRuntimeParents(context.Background(), func(p string) error {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(rtDir)) {
			return infra.ErrPermissionDenied
		}
		return nil
	})
	if !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath preserving admin-owned child under runtimeRoot, got %v", err)
	}
	if _, statErr := os.Stat(sentinel); statErr != nil {
		t.Fatalf("shared runtime protection violation: admin-owned child under runtimeRoot deleted! err=%v", statErr)
	}
}

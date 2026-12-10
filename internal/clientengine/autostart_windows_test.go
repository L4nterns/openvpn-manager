//go:build windows

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWindowsAutostartEnableStatusDisableAndSelfRunningRetire(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	userDownloads := filepath.Join(tmp, "Users", "alice", "Downloads")
	if err := os.MkdirAll(userDownloads, 0o755); err != nil {
		t.Fatal(err)
	}
	srcExe, loaded := makeBoundOverlayExeWindowsTest(t, userDownloads)

	enterpriseRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
	binDir := filepath.Join(enterpriseRoot, "bin")

	var taskXMLSaved []byte
	var taskCreated bool
	var icaclsCalls [][]string
	var schtasksCalls [][]string
	var xmlPathSeen string
	var deletedTaskFolders []string

	mgr := &WindowsAutostartManager{
		BinDir:             binDir,
		IsElevatedFn:       func() bool { return true },
		EnsureAdminOwnerFn: func(string) error { return nil },
		CurrentUserSIDFn:   func() (string, error) { return "S-1-5-21-111-222-333-1001", nil },
		SelfExePathFn:      func() (string, error) { return srcExe, nil },
		DeleteTaskFolderFn: func(folder string) error {
			deletedTaskFolders = append(deletedTaskFolders, folder)
			return nil
		},
		retrySleepFn: func(time.Duration) {},
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			base := strings.ToLower(filepath.Base(name))
			switch base {
			case "icacls.exe":
				icaclsCalls = append(icaclsCalls, append([]string{name}, args...))
				return []byte("ok"), 0, nil
			case "schtasks.exe":
				schtasksCalls = append(schtasksCalls, append([]string{name}, args...))
				if len(args) > 0 {
					switch args[0] {
					case "/Create":
						for i := 0; i < len(args)-1; i++ {
							if args[i] == "/XML" {
								xmlPathSeen = args[i+1]
								raw, rerr := os.ReadFile(xmlPathSeen)
								if rerr != nil {
									return []byte("missing xml"), 1, rerr
								}
								taskXMLSaved = raw
							}
						}
						taskCreated = true
						return []byte("SUCCESS"), 0, nil
					case "/Query":
						if !taskCreated {
							return []byte("ERROR: not found"), 1, errors.New("not found")
						}
						return taskXMLSaved, 0, nil
					case "/Delete":
						taskCreated = false
						taskXMLSaved = nil
						return []byte("SUCCESS"), 0, nil
					}
				}
			}
			return []byte("ok"), 0, nil
		},
	}

	// 1. Non-elevated Enable fails closed with ErrElevationRequired.
	mgr.IsElevatedFn = func() bool { return false }
	if err := mgr.Enable(ctx, AutostartEnableOptions{Profile: loaded, ExecutablePath: srcExe}); !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired when non-elevated, got %v", err)
	}
	mgr.IsElevatedFn = func() bool { return true }

	// 2. Enable stages unified enterprise-vpn-client-<slug>.exe in ProgramData\EnterpriseVPN\bin, locks ACLs (Admins:F, SYSTEM:F, Users:RX),
	// writes temp XML inside the ACL-locked binDir with O_CREATE|O_EXCL, registers task, and removes temp XML immediately.
	if err := mgr.Enable(ctx, AutostartEnableOptions{Profile: loaded, ExecutablePath: srcExe}); err != nil {
		t.Fatalf("WindowsAutostartManager.Enable failed: %v", err)
	}
	managedExe := mgr.ManagedBinaryPath(loaded)
	wantBinName := "enterprise-vpn-client-" + ProfileSlug(loaded.Profile.ProfileName, loaded.ProfileHash) + ".exe"
	if !strings.EqualFold(filepath.Base(managedExe), wantBinName) {
		t.Fatalf("expected unified %q managed path, got %q", wantBinName, managedExe)
	}
	if _, err := os.Stat(managedExe); err != nil {
		t.Fatalf("expected managed autostart binary at %s: %v", managedExe, err)
	}
	if xmlPathSeen == "" || !strings.EqualFold(filepath.Clean(filepath.Dir(xmlPathSeen)), filepath.Clean(binDir)) {
		t.Fatalf("temp task XML must be created inside ACL-locked binDir %q, got %q", binDir, xmlPathSeen)
	}
	if _, err := os.Stat(xmlPathSeen); !os.IsNotExist(err) {
		t.Fatalf("expected temp task XML deleted immediately after schtasks /Create, err=%v", err)
	}
	foundBinACL := false
	foundFileACL := false
	for _, call := range icaclsCalls {
		joined := strings.Join(call, " ")
		if strings.Contains(joined, " /T") {
			t.Fatalf("icacls must never use /T: %s", joined)
		}
		if len(call) > 1 && call[1] == binDir &&
			strings.Contains(joined, "*S-1-5-32-544:(OI)(CI)F") &&
			strings.Contains(joined, "*S-1-5-18:(OI)(CI)F") &&
			strings.Contains(joined, "*S-1-5-32-545:(OI)(CI)RX") {
			foundBinACL = true
		}
		if len(call) > 1 && strings.EqualFold(filepath.Dir(call[1]), binDir) &&
			strings.HasPrefix(filepath.Base(call[1]), ".ovpn-autostart-") && strings.HasSuffix(call[1], ".tmp") &&
			strings.Contains(joined, "*S-1-5-32-544:F") &&
			strings.Contains(joined, "*S-1-5-18:F") &&
			strings.Contains(joined, "*S-1-5-32-545:RX") {
			foundFileACL = true
		}
	}
	if !foundBinACL || !foundFileACL {
		t.Fatalf("missing expected ACL locks on binDir (%v) or managedExe (%v): %v", foundBinACL, foundFileACL, icaclsCalls)
	}

	// 3. Status parses UTF-16LE XML and legacy CP936 GBK XML cleanly.
	st, err := mgr.Status(ctx, loaded)
	if err != nil || !st.Enabled || st.Name != mgr.EntryName(loaded) {
		t.Fatalf("expected autostart Enabled=true, got %+v err=%v", st, err)
	}
	origSaved := taskXMLSaved
	taskXMLSaved = append(
		append([]byte("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\"><RegistrationInfo><Description>"),
			0xB0, 0xB2, 0xC8, 0xAB, 0xBD, 0xD3, 0xC8, 0xEB),
		[]byte("</Description></RegistrationInfo><Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers><Settings><Enabled>true</Enabled></Settings></Task>\r\n")...,
	)
	if stGBK, errGBK := mgr.Status(ctx, loaded); errGBK != nil || !stGBK.Enabled {
		t.Fatalf("expected CP936 GBK schtasks output parsed as Enabled=true, got %+v err=%v", stGBK, errGBK)
	}
	taskXMLSaved = origSaved

	// 4. Simulate Disable invoked WHILE current process IS running from managedExe itself!
	// os.Remove on managedExe would fail with ERROR_ACCESS_DENIED on Windows; Disable must retire it
	// inside binDir and schedule MOVEFILE_DELAY_UNTIL_REBOOT on the retired file, binDir, and EnterpriseVPN parent.
	origDelayDel := windowsDelayDeleteOnRebootFn
	var rebootDeletes []string
	windowsDelayDeleteOnRebootFn = func(p string) error {
		rebootDeletes = append(rebootDeletes, p)
		return nil
	}
	t.Cleanup(func() { windowsDelayDeleteOnRebootFn = origDelayDel })

	var retiredDst string
	mgr.SelfExePathFn = func() (string, error) { return managedExe, nil }
	mgr.renamePathFn = func(src, dst string) error {
		retiredDst = dst
		return os.Rename(src, dst)
	}
	mgr.removePathFn = func(p string) error {
		if strings.EqualFold(p, managedExe) {
			return &os.PathError{Op: "remove", Path: p, Err: windows.ERROR_ACCESS_DENIED}
		}
		return os.Remove(p)
	}
	if err := mgr.Disable(ctx, loaded); err != nil {
		t.Fatalf("self-running Disable must retire and succeed without Access Denied, got: %v", err)
	}
	if retiredDst != "" {
		defer os.Remove(retiredDst)
	}
	if _, err := os.Stat(managedExe); !os.IsNotExist(err) {
		t.Fatalf("expected managedExe moved aside on self-running Disable, stat err=%v", err)
	}
	if len(rebootDeletes) != 3 ||
		!strings.EqualFold(filepath.Clean(rebootDeletes[0]), filepath.Clean(retiredDst)) ||
		!strings.EqualFold(filepath.Clean(rebootDeletes[1]), filepath.Clean(binDir)) ||
		!strings.EqualFold(filepath.Clean(rebootDeletes[2]), filepath.Clean(enterpriseRoot)) {
		t.Fatalf("expected MOVEFILE_DELAY_UNTIL_REBOOT scheduled for [retired, binDir, EnterpriseVPN], got %v", rebootDeletes)
	}
	if _, err := os.Stat(binDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty binDir removed after Disable sweep, stat err=%v", err)
	}
	if len(deletedTaskFolders) != 1 || deletedTaskFolders[0] != windowsAutostartTaskFolderName {
		t.Fatalf("expected Disable to attempt deleting empty %q task folder, got %v", windowsAutostartTaskFolderName, deletedTaskFolders)
	}
	stAfter, _ := mgr.Status(ctx, loaded)
	if stAfter.Enabled {
		t.Fatalf("expected autostart disabled after Disable, got %+v", stAfter)
	}
	_ = schtasksCalls
}

func TestWindowsAutostartDisableDoesNotSwallowErrorForDisabledExistingTask(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "EnterpriseVPN", "bin")
	loaded := LoadedProfile{
		Bound:       true,
		ProfileHash: "0123456789abcdef0123456789abcdef",
	}

	disabledTaskXML := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2">
  <Triggers><LogonTrigger><Enabled>false</Enabled></LogonTrigger></Triggers>
  <Settings><Enabled>false</Enabled></Settings>
</Task>`

	taskStillExists := true
	mgr := &WindowsAutostartManager{
		BinDir:       binDir,
		IsElevatedFn: func() bool { return true },
		RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
			if strings.EqualFold(filepath.Base(name), "schtasks.exe") && len(args) > 0 {
				switch args[0] {
				case "/Delete":
					return []byte("ERROR: Access is denied."), 1, errors.New("access denied")
				case "/Query":
					if taskStillExists {
						return []byte(disabledTaskXML), 0, nil
					}
					return []byte("ERROR: The system cannot find the file specified."), 1, os.ErrNotExist
				}
			}
			return []byte("ok"), 0, nil
		},
	}

	// 1. Status reports Enabled=false for a disabled task, yet Disable MUST return the /Delete error
	//    because the task still exists in Task Scheduler.
	st, err := mgr.Status(ctx, loaded)
	if err != nil || st.Enabled {
		t.Fatalf("expected disabled task Status Enabled=false, got %+v err=%v", st, err)
	}
	if err := mgr.Disable(ctx, loaded); err == nil {
		t.Fatal("Disable MUST NOT swallow schtasks /Delete failure when a disabled task still exists")
	}

	// 2. When /Query confirms the task is truly absent (!exists), Disable treats it as idempotent success.
	taskStillExists = false
	if err := mgr.Disable(ctx, loaded); err != nil {
		t.Fatalf("expected Disable idempotent success when task does not exist, got %v", err)
	}

	// 3. Managed temp artifact classifier includes .ovpn-logrot-*.tmp.
	if !isManagedWindowsTempArtifact(".ovpn-logrot-1234-abcd.tmp") {
		t.Fatal("expected .ovpn-logrot-*.tmp recognized as managed Windows temp artifact")
	}
}

func TestSweepRetiredWindowsBinariesSweepsDeadPIDServerExeOld(t *testing.T) {
	t.Parallel()

	binDir := filepath.Join(t.TempDir(), "EnterpriseVPN", "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}

	deadServerOld := filepath.Join(binDir, "enterprise-vpn-server.exe.old-999999-aabbcc")
	deadClientOld := filepath.Join(binDir, "enterprise-vpn-client-corp.exe.old-999999-112233")
	liveServerOld := filepath.Join(binDir, fmt.Sprintf("enterprise-vpn-server.exe.old-%d-deadbeef", os.Getpid()))
	activeServer := filepath.Join(binDir, "enterprise-vpn-server.exe")
	for _, f := range []string{deadServerOld, deadClientOld, liveServerOld, activeServer} {
		if err := os.WriteFile(f, []byte("bin"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sweepRetiredWindowsBinaries(binDir)

	for _, gone := range []string{deadServerOld, deadClientOld} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected dead-PID retired binary %s swept, err=%v", gone, err)
		}
	}
	for _, kept := range []string{liveServerOld, activeServer} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("expected live/active binary %s preserved, err=%v", kept, err)
		}
	}
}

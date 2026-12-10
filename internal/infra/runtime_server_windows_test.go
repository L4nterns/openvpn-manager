//go:build windows

package infra

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/serverrt"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

func TestRemoveOrRetireWindowsBinaryHelperSleep(t *testing.T) {
	if os.Getenv("OVPN_TEST_RETIRE_SLEEP") != "1" {
		return
	}
	_, _ = fmt.Fprintln(os.Stdout, "READY")
	_, _ = io.ReadAll(os.Stdin)
}

func TestRemoveOrRetireWindowsBinaryLockedStaysInSameDirAndSweepsOldSiblings(t *testing.T) {
	origReboot := retireBinaryRebootDeleteFn
	defer func() {
		retireBinaryRebootDeleteFn = origReboot
	}()

	var scheduled []string
	retireBinaryRebootDeleteFn = func(p string) error {
		scheduled = append(scheduled, p)
		return nil
	}

	binDir := filepath.Join(t.TempDir(), "EnterpriseVPN", "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Unlocked binary is deleted immediately and stale .old-* siblings in the same directory are swept.
	stale1 := filepath.Join(binDir, "enterprise-vpn-server.exe.old-99999-aabbcc")
	unlockedExe := filepath.Join(binDir, "enterprise-vpn-server.exe")
	if err := os.WriteFile(stale1, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unlockedExe, []byte("exe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemoveOrRetireWindowsBinary(unlockedExe); err != nil {
		t.Fatalf("RemoveOrRetireWindowsBinary(unlocked) failed: %v", err)
	}
	if _, err := os.Stat(unlockedExe); !os.IsNotExist(err) {
		t.Fatalf("expected unlockedExe deleted, err=%v", err)
	}
	if _, err := os.Stat(stale1); !os.IsNotExist(err) {
		t.Fatalf("expected stale .old-* sibling swept, err=%v", err)
	}
	if len(scheduled) != 0 {
		t.Fatalf("expected zero reboot-delete schedules for unlocked binary, got %v", scheduled)
	}

	// 2. Real running EXE copy mapped by the Windows kernel (os.Remove fails with ERROR_ACCESS_DENIED
	//    while os.Rename succeeds) MUST be retired ONLY inside binDir with a `.old-<pid>-<rand>` suffix
	//    and NEVER moved into os.TempDir().
	stale2 := filepath.Join(binDir, "enterprise-vpn-server.exe.old-88888-112233")
	lockedExe := filepath.Join(binDir, "enterprise-vpn-server.exe")
	if err := os.WriteFile(stale2, []byte("stale2"), 0o600); err != nil {
		t.Fatal(err)
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	if err := AtomicCopyFile(selfExe, lockedExe, 0o700, nil); err != nil {
		t.Fatalf("copy test binary to lockedExe: %v", err)
	}
	cmd := exec.Command(lockedExe, "-test.run=^TestRemoveOrRetireWindowsBinaryHelperSleep$")
	cmd.Env = append(os.Environ(), "OVPN_TEST_RETIRE_SLEEP=1")
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start locked helper exe: %v", err)
	}
	stopHelper := func() {
		_ = stdinPipe.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}
	defer stopHelper()

	sc := bufio.NewScanner(stdoutPipe)
	ready := false
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == "READY" {
			ready = true
			break
		}
	}
	if !ready {
		t.Fatal("helper process did not report READY")
	}

	if err := RemoveOrRetireWindowsBinary(lockedExe); err != nil {
		t.Fatalf("RemoveOrRetireWindowsBinary(locked) failed: %v", err)
	}
	if _, err := os.Stat(lockedExe); !os.IsNotExist(err) {
		t.Fatalf("expected original lockedExe path freed after in-dir retirement, err=%v", err)
	}
	if _, err := os.Stat(stale2); !os.IsNotExist(err) {
		t.Fatalf("expected stale2 .old-* sibling swept during retirement, err=%v", err)
	}
	if len(scheduled) != 3 {
		t.Fatalf("expected 3 reboot-delete schedules (retired file -> binDir -> EnterpriseVPN), got %v", scheduled)
	}
	retiredPath := scheduled[0]
	if !sameWindowsPath(filepath.Dir(retiredPath), binDir) {
		t.Fatalf("SECURITY VIOLATION: retired binary placed outside admin-locked binDir! got=%q want dir=%q", retiredPath, binDir)
	}
	if sameWindowsPath(filepath.Dir(retiredPath), os.TempDir()) {
		t.Fatalf("SECURITY VIOLATION: retired binary must NEVER be moved to os.TempDir(): %q", retiredPath)
	}
	if !strings.Contains(filepath.Base(retiredPath), ".old-") {
		t.Fatalf("expected retired filename to have .old-<pid>-<rand> suffix, got %q", filepath.Base(retiredPath))
	}
	if !sameWindowsPath(scheduled[1], binDir) {
		t.Fatalf("expected scheduled[1] to be binDir %q, got %q", binDir, scheduled[1])
	}
	if !sameWindowsPath(scheduled[2], filepath.Dir(binDir)) {
		t.Fatalf("expected scheduled[2] to be EnterpriseVPN brand root %q, got %q", filepath.Dir(binDir), scheduled[2])
	}
	if _, err := os.Stat(retiredPath); err != nil {
		t.Fatalf("expected retired binary present at %q: %v", retiredPath, err)
	}
	// Terminate helper before TempDir cleanup removes retiredPath.
	stopHelper()
	_ = removeServerWindowsPathWithRetry(retiredPath)

	// 3. Transiently locked non-self binary (lock released after ~100ms) is deleted directly
	//    via removeServerWindowsPathWithRetry with ZERO .old-* retirement or reboot schedules.
	scheduled = nil
	transientExe := filepath.Join(binDir, "transient-server.exe")
	if err := os.WriteFile(transientExe, []byte("transient"), 0o600); err != nil {
		t.Fatal(err)
	}
	tPtr, err := windows.UTF16PtrFromString(transientExe)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := windows.CreateFile(tPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("CreateFile transient holder: %v", err)
	}
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = windows.CloseHandle(holder)
	}()
	if err := RemoveOrRetireWindowsBinary(transientExe); err != nil {
		t.Fatalf("RemoveOrRetireWindowsBinary(transient lock) failed: %v", err)
	}
	if _, err := os.Stat(transientExe); !os.IsNotExist(err) {
		t.Fatalf("expected transiently locked binary deleted directly, err=%v", err)
	}
	if len(scheduled) != 0 {
		t.Fatalf("expected zero reboot-delete schedules for transiently locked binary, got %v", scheduled)
	}
}

type mockSvcCtlWithFailStart struct {
	state           domain.ServiceState
	stopCount       int
	startCount      int
	failFirstStart  bool
	startCallsTotal int
}

func (m *mockSvcCtlWithFailStart) QueryState() (domain.ServiceState, error) { return m.state, nil }
func (m *mockSvcCtlWithFailStart) QueryAutoStart() (bool, error)            { return false, nil }
func (m *mockSvcCtlWithFailStart) SetAutoStart(bool) error                  { return nil }
func (m *mockSvcCtlWithFailStart) Start(time.Duration) error {
	m.startCallsTotal++
	if m.failFirstStart && m.startCallsTotal == 1 {
		return errors.New("injected post-update start failure")
	}
	m.startCount++
	m.state = domain.ServiceRunning
	return nil
}
func (m *mockSvcCtlWithFailStart) Stop(time.Duration) error {
	m.stopCount++
	m.state = domain.ServiceStopped
	return nil
}
func (m *mockSvcCtlWithFailStart) Restart(time.Duration) error         { return nil }
func (m *mockSvcCtlWithFailStart) Install() ([]string, error)          { return nil, nil }
func (m *mockSvcCtlWithFailStart) Uninstall(time.Duration) error       { return nil }
func (m *mockSvcCtlWithFailStart) IsAdmin() bool                       { return true }
func (m *mockSvcCtlWithFailStart) RequestAdminRelaunch([]string) error { return nil }

func TestDeployBundledServerRuntimeRestoresRetiredDirAndRestartsService(t *testing.T) {
	t.Parallel()

	// 1. Existing target runtime swapped to retiredDir -> installDriver fails ->
	//    original target dir MUST be restored intact, no .staging-old-* left behind, and service restarted.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		customTarget := filepath.Join(rtRoot, "custom-target")
		if err := os.MkdirAll(customTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(customTarget, "prior-fp"); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(customTarget, "old-sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("prior-working-runtime"), 0o600); err != nil {
			t.Fatal(err)
		}

		svcCtl := &mockSvcCtlWithFailStart{state: domain.ServiceRunning}
		_, err := deployBundledServerRuntimeWithDeps(customTarget, &NoopACLManager{}, windowsServerDeployDeps{
			isAdmin:           func() bool { return true },
			svcCtl:            svcCtl,
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			installDriver: func(string) (string, error) {
				return "", errors.New("injected pnputil failure")
			},
			ensureAdapter: func(string, string) (string, error) {
				return "adapter ok", nil
			},
		})
		if err == nil {
			t.Fatal("expected deploy to fail on injected driver error")
		}
		got, rerr := os.ReadFile(sentinel)
		if rerr != nil || string(got) != "prior-working-runtime" {
			t.Fatalf("expected original runtime dir restored from retiredDir, got=%q err=%v", string(got), rerr)
		}
		if svcCtl.stopCount != 1 || svcCtl.startCount != 1 || svcCtl.state != domain.ServiceRunning {
			t.Fatalf("expected service stopped then restarted on rollback: stop=%d start=%d state=%s", svcCtl.stopCount, svcCtl.startCount, svcCtl.state)
		}
		entries, _ := os.ReadDir(rtRoot)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".staging-") {
				t.Fatalf("unexpected leftover staging dir after rollback: %s", e.Name())
			}
		}
	}

	// 2. Existing target runtime swapped -> deploy succeeds -> retiredDir removed AND running service restarted!
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		customTarget := filepath.Join(rtRoot, "custom-upgrade")
		if err := os.MkdirAll(customTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(customTarget, "prior-fp"); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(customTarget, "old-sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("prior-runtime"), 0o600); err != nil {
			t.Fatal(err)
		}

		svcCtl := &mockSvcCtlWithFailStart{state: domain.ServiceRunning}
		_, err := deployBundledServerRuntimeWithDeps(customTarget, &NoopACLManager{}, windowsServerDeployDeps{
			isAdmin:           func() bool { return true },
			svcCtl:            svcCtl,
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			installDriver:     func(string) (string, error) { return "driver ok", nil },
			ensureAdapter:     func(string, string) (string, error) { return "adapter ok", nil },
		})
		if err != nil {
			t.Fatalf("expected upgrade deploy to succeed: %v", err)
		}
		if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
			t.Fatalf("expected old sentinel replaced by new runtime, err=%v", err)
		}
		if svcCtl.stopCount != 1 || svcCtl.startCount != 1 || svcCtl.state != domain.ServiceRunning {
			t.Fatalf("expected previously running service restarted after successful update: stop=%d start=%d state=%s", svcCtl.stopCount, svcCtl.startCount, svcCtl.state)
		}
		entries, _ := os.ReadDir(rtRoot)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".staging-") {
				t.Fatalf("expected retiredDir cleaned up after commit, found %s", e.Name())
			}
		}
	}

	// 3. Existing target swapped -> post-update svcCtl.Start fails -> rolls back to prior target AND recovers service!
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		customTarget := filepath.Join(rtRoot, "custom-start-fail")
		if err := os.MkdirAll(customTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(customTarget, "prior-fp"); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(customTarget, "old-sentinel.txt")
		if err := os.WriteFile(sentinel, []byte("prior-before-start-fail"), 0o600); err != nil {
			t.Fatal(err)
		}

		svcCtl := &mockSvcCtlWithFailStart{state: domain.ServiceRunning, failFirstStart: true}
		_, err := deployBundledServerRuntimeWithDeps(customTarget, &NoopACLManager{}, windowsServerDeployDeps{
			isAdmin:           func() bool { return true },
			svcCtl:            svcCtl,
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			installDriver:     func(string) (string, error) { return "driver ok", nil },
			ensureAdapter:     func(string, string) (string, error) { return "adapter ok", nil },
		})
		if err == nil {
			t.Fatal("expected deploy to fail when post-update Start fails")
		}
		got, rerr := os.ReadFile(sentinel)
		if rerr != nil || string(got) != "prior-before-start-fail" {
			t.Fatalf("expected prior target restored on post-update Start failure, got=%q err=%v", string(got), rerr)
		}
		if svcCtl.startCallsTotal != 2 || svcCtl.state != domain.ServiceRunning {
			t.Fatalf("expected recovery Start after rollback, totalStartCalls=%d state=%s", svcCtl.startCallsTotal, svcCtl.state)
		}
	}

	// 4. Pre-existing non-empty custom directory WITHOUT managed marker MUST be rejected
	//    BEFORE stopping any running service and without deleting existing files.
	{
		root := t.TempDir()
		unmanagedDir := filepath.Join(root, "third-party-openvpn")
		if err := os.MkdirAll(unmanagedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		keepFile := filepath.Join(unmanagedDir, "keep.txt")
		if err := os.WriteFile(keepFile, []byte("do-not-delete"), 0o600); err != nil {
			t.Fatal(err)
		}
		svcCtl := &mockSvcCtlWithFailStart{state: domain.ServiceRunning}
		_, err := deployBundledServerRuntimeWithDeps(unmanagedDir, &NoopACLManager{}, windowsServerDeployDeps{
			isAdmin: func() bool { return true },
			svcCtl:  svcCtl,
		})
		if err == nil || !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied for unmanaged non-empty target, got %v", err)
		}
		if svcCtl.stopCount != 0 {
			t.Fatalf("expected running service NOT stopped when rejecting unmanaged target, stopCount=%d", svcCtl.stopCount)
		}
		if got, rerr := os.ReadFile(keepFile); rerr != nil || string(got) != "do-not-delete" {
			t.Fatalf("existing file in unmanaged target must remain intact, got=%q err=%v", string(got), rerr)
		}
	}
}

func TestCleanupBundledServerRuntimeWindowsPrunesEmptyBrandRoot(t *testing.T) {
	t.Parallel()

	// 1. When runtime/ is the only child under EnterpriseVPN, cleanup removes managed dir, runtime/, AND EnterpriseVPN/.
	entRoot := filepath.Join(t.TempDir(), "EnterpriseVPN")
	rtRoot := filepath.Join(entRoot, "runtime")
	managedSub := filepath.Join(rtRoot, "0123456789abcdef")
	if err := os.MkdirAll(managedSub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteManagedRuntimeMarker(managedSub, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}

	_, err := cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		enterpriseRootDir: entRoot,
		runtimeRootDir:    rtRoot,
		openVPNDir:        managedSub,
		acl:               &NoopACLManager{},
		runCmd: func(string, ...string) ([]byte, error) {
			return []byte(""), nil
		},
	})
	if err != nil {
		t.Fatalf("cleanupBundledServerRuntimeWindows failed: %v", err)
	}
	if _, err := os.Stat(rtRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty runtime root removed, err=%v", err)
	}
	if _, err := os.Stat(entRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN brand root removed, err=%v", err)
	}

	// 2. When EnterpriseVPN still has sibling data (e.g. server/), brand root is preserved.
	entRoot2 := filepath.Join(t.TempDir(), "EnterpriseVPN")
	rtRoot2 := filepath.Join(entRoot2, "runtime")
	managedSub2 := filepath.Join(rtRoot2, "fedcba9876543210")
	serverData := filepath.Join(entRoot2, "server")
	for _, d := range []string{managedSub2, serverData} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteManagedRuntimeMarker(managedSub2, "fedcba9876543210"); err != nil {
		t.Fatal(err)
	}
	_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		enterpriseRootDir: entRoot2,
		runtimeRootDir:    rtRoot2,
		openVPNDir:        managedSub2,
		acl:               &NoopACLManager{},
		runCmd:            func(string, ...string) ([]byte, error) { return []byte(""), nil },
	})
	if err != nil {
		t.Fatalf("cleanupBundledServerRuntimeWindows(non-empty brand) failed: %v", err)
	}
	if _, err := os.Stat(rtRoot2); !os.IsNotExist(err) {
		t.Fatalf("expected empty runtime root removed, err=%v", err)
	}
	if _, err := os.Stat(entRoot2); err != nil {
		t.Fatalf("expected non-empty EnterpriseVPN brand root preserved, err=%v", err)
	}
}

type recordingServerACLManager struct {
	NoopACLManager
	events          []string
	lockPrivateDir  func(dir string) error
	lockPrivateFile func(file string) error
}

func (r *recordingServerACLManager) RestrictRuntimeDir(dir string) error {
	r.events = append(r.events, "restrict-dir:"+dir)
	return nil
}

func (r *recordingServerACLManager) LockPrivateDir(dir string) error {
	r.events = append(r.events, "lock-dir:"+dir)
	if r.lockPrivateDir != nil {
		return r.lockPrivateDir(dir)
	}
	return nil
}

func (r *recordingServerACLManager) LockPrivateFile(file string) error {
	r.events = append(r.events, "lock-file:"+file)
	if r.lockPrivateFile != nil {
		return r.lockPrivateFile(file)
	}
	return nil
}

func TestResolveTapctlForServerCleanupWindowsRejectsTamperedAndStagesInsideRuntimeRoot(t *testing.T) {
	t.Parallel()

	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindServer, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("server-openvpn")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("verified-server-tapctl")},
		{RelPath: bundled.RelVCRuntimeDLL, Role: "engine", Data: []byte("verified-vcruntime")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Rogue/tampered tapctl.exe inside managedDirs MUST be rejected, falling back to
	//    admin-locked <runtimeRoot>\.cleanup-<pid>-<rand> (NEVER %TEMP%).
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		rogueManaged := filepath.Join(rtRoot, "0123456789abcdef")
		if err := fakeBundle.ExtractToDir(rogueManaged); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(rogueManaged, "0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
		// Tamper with tapctl.exe inside managedDirs.
		rogueTap := filepath.Join(rogueManaged, filepath.FromSlash(bundled.RelTapctlExe))
		if err := os.WriteFile(rogueTap, []byte("TROJAN-TAPCTL-BINARY"), 0o700); err != nil {
			t.Fatal(err)
		}

		var dirWasEmptyWhenLocked bool
		recACL := &recordingServerACLManager{}
		recACL.lockPrivateDir = func(dir string) error {
			entries, rerr := os.ReadDir(dir)
			dirWasEmptyWhenLocked = rerr == nil && len(entries) == 0
			return nil
		}

		gotTap, cleanup := resolveTapctlForServerCleanupWindows([]string{rogueManaged}, rtRoot, windowsRuntimeCleanupOpts{
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			bundleFn:           func() (*bundled.Bundle, error) { return fakeBundle, nil },
			acl:                recACL,
			verifyAdminOwner:   func(string) error { return nil },
			verifyAncestorDACL: func(string) error { return nil },
		})
		defer cleanup()

		if gotTap == "" {
			t.Fatal("expected ephemeral fallback tapctl.exe when managedDir tapctl.exe is tampered")
		}
		if sameWindowsPath(gotTap, rogueTap) {
			t.Fatalf("SECURITY VIOLATION: resolveTapctlForServerCleanupWindows returned tampered managedDir tapctl.exe: %q", gotTap)
		}
		if !strings.HasPrefix(strings.ToLower(gotTap), strings.ToLower(rtRoot+string(filepath.Separator))) ||
			!strings.Contains(strings.ToLower(gotTap), `\.cleanup-`) {
			t.Fatalf("SECURITY VIOLATION: ephemeral fallback must stage under runtimeRoot\\.cleanup-*, got %q", gotTap)
		}
		if sameWindowsPath(filepath.Dir(filepath.Dir(gotTap)), os.TempDir()) || sameWindowsPath(filepath.Dir(gotTap), os.TempDir()) {
			t.Fatalf("SECURITY VIOLATION: ephemeral fallback must NEVER use os.TempDir(): %q", gotTap)
		}
		if !dirWasEmptyWhenLocked {
			t.Fatalf("SECURITY VIOLATION: .cleanup-* staging dir must be locked BEFORE extracting files (events=%v)", recACL.events)
		}
		gotBytes, rerr := os.ReadFile(gotTap)
		if rerr != nil || string(gotBytes) != "verified-server-tapctl" {
			t.Fatalf("expected verified tapctl bytes in staging dir, got=%q err=%v", string(gotBytes), rerr)
		}
		stagingDir := filepath.Dir(gotTap)
		cleanup()
		if _, err := os.Stat(stagingDir); !os.IsNotExist(err) {
			t.Fatalf("expected staging dir removed on cleanup, err=%v", err)
		}
	}

	// 2. When runtimeRoot does not exist, fallback creates runtime\.cleanup-* and cleanup prunes
	//    stagingDir, empty runtime\, AND empty EnterpriseVPN\ brand parent.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		recACL := &recordingServerACLManager{}

		gotTap, cleanup := resolveTapctlForServerCleanupWindows(nil, rtRoot, windowsRuntimeCleanupOpts{
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			bundleFn:           func() (*bundled.Bundle, error) { return fakeBundle, nil },
			acl:                recACL,
			verifyAdminOwner:   func(string) error { return nil },
			verifyAncestorDACL: func(string) error { return nil },
		})
		if gotTap == "" {
			t.Fatal("expected ephemeral fallback to succeed when runtimeRoot absent")
		}
		if !strings.HasPrefix(strings.ToLower(gotTap), strings.ToLower(rtRoot+string(filepath.Separator))) {
			t.Fatalf("expected fallback under %q, got %q", rtRoot, gotTap)
		}
		cleanup()
		if _, err := os.Stat(rtRoot); !os.IsNotExist(err) {
			t.Fatalf("expected empty runtimeRoot pruned after cleanup, err=%v", err)
		}
		if _, err := os.Stat(entRoot); !os.IsNotExist(err) {
			t.Fatalf("expected empty EnterpriseVPN brand parent pruned after cleanup, err=%v", err)
		}
	}

	// 3. Valid managedDirs tapctl.exe with untrusted (non-admin) owner MUST be rejected in favor of
	//    ephemeral staging; trusted admin owner + valid vcruntime140.dll + valid tapctl.exe is accepted.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		goodDir := filepath.Join(rtRoot, "fedcba9876543210")
		if err := fakeBundle.ExtractToDir(goodDir); err != nil {
			t.Fatal(err)
		}
		goodTap := filepath.Join(goodDir, filepath.FromSlash(bundled.RelTapctlExe))

		gotUntrusted, cleanupUntrusted := resolveTapctlForServerCleanupWindows([]string{goodDir}, rtRoot, windowsRuntimeCleanupOpts{
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			bundleFn:          func() (*bundled.Bundle, error) { return fakeBundle, nil },
			acl:               &recordingServerACLManager{},
			verifyAdminOwner:  func(string) error { return errors.New("non-admin owner") },
		})
		if sameWindowsPath(gotUntrusted, goodTap) {
			cleanupUntrusted()
			t.Fatalf("SECURITY VIOLATION: untrusted owner candidate must be rejected, got %q", gotUntrusted)
		}
		cleanupUntrusted()

		gotTrusted, cleanupTrusted := resolveTapctlForServerCleanupWindows([]string{goodDir}, rtRoot, windowsRuntimeCleanupOpts{
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			bundleFn:          func() (*bundled.Bundle, error) { return fakeBundle, nil },
			acl:               &recordingServerACLManager{},
			verifyAdminOwner:  func(string) error { return nil },
		})
		cleanupTrusted()
		if !sameWindowsPath(gotTrusted, goodTap) {
			t.Fatalf("expected trusted verified managedDir tapctl %q, got %q", goodTap, gotTrusted)
		}
	}
}

type orderCheckingSvcCtl struct {
	state           domain.ServiceState
	sentinelPath    string
	events          []string
	startCalls      int
	stopCalls       int
	failFirstStart  bool
	sentinelOnStop2 bool
	sentinelOnStrt2 bool
}

func (m *orderCheckingSvcCtl) QueryState() (domain.ServiceState, error) { return m.state, nil }
func (m *orderCheckingSvcCtl) QueryAutoStart() (bool, error)            { return false, nil }
func (m *orderCheckingSvcCtl) SetAutoStart(bool) error                  { return nil }
func (m *orderCheckingSvcCtl) Start(time.Duration) error {
	m.startCalls++
	if m.failFirstStart && m.startCalls == 1 {
		m.events = append(m.events, "start-1-fail")
		m.state = domain.ServiceStartPending
		return errors.New("injected start timeout while StartPending")
	}
	_, err := os.Stat(m.sentinelPath)
	m.sentinelOnStrt2 = err == nil
	m.events = append(m.events, fmt.Sprintf("start-%d", m.startCalls))
	m.state = domain.ServiceRunning
	return nil
}
func (m *orderCheckingSvcCtl) Stop(time.Duration) error {
	m.stopCalls++
	if m.stopCalls == 2 {
		_, err := os.Stat(m.sentinelPath)
		m.sentinelOnStop2 = err == nil
	}
	m.events = append(m.events, fmt.Sprintf("stop-%d", m.stopCalls))
	m.state = domain.ServiceStopped
	return nil
}
func (m *orderCheckingSvcCtl) Restart(time.Duration) error         { return nil }
func (m *orderCheckingSvcCtl) Install() ([]string, error)          { return nil, nil }
func (m *orderCheckingSvcCtl) Uninstall(time.Duration) error       { return nil }
func (m *orderCheckingSvcCtl) IsAdmin() bool                       { return true }
func (m *orderCheckingSvcCtl) RequestAdminRelaunch([]string) error { return nil }

func TestDeployBundledServerRuntimeRollbackStopsServiceBeforeRestoringTarget(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	entRoot := filepath.Join(root, "EnterpriseVPN")
	rtRoot := filepath.Join(entRoot, "runtime")
	customTarget := filepath.Join(rtRoot, "custom-stop-before-restore")
	if err := os.MkdirAll(customTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteManagedRuntimeMarker(customTarget, "prior-fp"); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(customTarget, "old-sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("prior-runtime-ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	svcCtl := &orderCheckingSvcCtl{
		state:          domain.ServiceRunning,
		sentinelPath:   sentinel,
		failFirstStart: true,
	}
	_, err := deployBundledServerRuntimeWithDeps(customTarget, &NoopACLManager{}, windowsServerDeployDeps{
		isAdmin:           func() bool { return true },
		svcCtl:            svcCtl,
		enterpriseRootDir: entRoot,
		runtimeRootDir:    rtRoot,
		installDriver:     func(string) (string, error) { return "driver ok", nil },
		ensureAdapter:     func(string, string) (string, error) { return "adapter ok", nil },
	})
	if err == nil {
		t.Fatal("expected deploy to fail on injected Start timeout")
	}
	wantEvents := "stop-1,start-1-fail,stop-2,start-2"
	if got := strings.Join(svcCtl.events, ","); got != wantEvents {
		t.Fatalf("unexpected service lifecycle order: got=%q want=%q", got, wantEvents)
	}
	if svcCtl.sentinelOnStop2 {
		t.Fatal("rollback MUST call Stop() BEFORE removing new absTarget and restoring retiredDir")
	}
	if !svcCtl.sentinelOnStrt2 {
		t.Fatal("rollback MUST restore retiredDir BEFORE recovery Start()")
	}
	gotBytes, rerr := os.ReadFile(sentinel)
	if rerr != nil || string(gotBytes) != "prior-runtime-ok" {
		t.Fatalf("expected original runtime restored, got=%q err=%v", string(gotBytes), rerr)
	}
}

func TestDeployBundledServerRuntimeRejectsNonAdminPrecreatedDir(t *testing.T) {
	t.Parallel()

	bundle, err := serverrt.Runtime()
	if err != nil {
		t.Fatalf("serverrt.Runtime: %v", err)
	}
	fp := bundle.Fingerprint()
	fp16 := fp[:16]

	seedMatchingRuntime := func(t *testing.T) (entRoot, rtRoot, targetDir, openvpnExe string) {
		t.Helper()
		root := t.TempDir()
		entRoot = filepath.Join(root, "EnterpriseVPN")
		rtRoot = filepath.Join(entRoot, "runtime")
		targetDir = filepath.Join(rtRoot, fp16)
		if _, _, err := ExtractBundledServerRuntime(targetDir); err != nil {
			t.Fatalf("ExtractBundledServerRuntime: %v", err)
		}
		if err := WriteManagedRuntimeMarker(targetDir, fp); err != nil {
			t.Fatalf("WriteManagedRuntimeMarker: %v", err)
		}
		openvpnExe = filepath.Join(targetDir, filepath.FromSlash(bundled.RelOpenVPNExe))
		return entRoot, rtRoot, targetDir, openvpnExe
	}

	// 1. Pre-created runtime\<fp16> with matching SHA-256 and non-admin owner + open external handle:
	//    MUST lock parent DACLs (EnterpriseVPN & runtime), MUST abort immediately when removal fails,
	//    and MUST NEVER reuse or run RestrictRuntimeFile on the untrusted openvpn.exe in place.
	{
		entRoot, rtRoot, targetDir, openvpnExe := seedMatchingRuntime(t)

		// Hold an external handle on openvpn.exe without FILE_SHARE_DELETE to simulate a non-admin
		// attacker keeping a write handle open across deployment.
		ptr, err := windows.UTF16PtrFromString(openvpnExe)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatalf("CreateFile attacker handle: %v", err)
		}
		defer windows.CloseHandle(h)

		recACL := &recordingServerACLManager{}
		driverCalled := false
		_, deployErr := deployBundledServerRuntimeWithDeps("", recACL, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			verifyAncestorDACL: func(string) error { return nil },
			verifyAdminOwner: func(target string) error {
				if sameWindowsPath(target, openvpnExe) {
					return fmt.Errorf("%w: owned by standard user", ErrPermissionDenied)
				}
				return nil
			},
			installDriver: func(string) (string, error) {
				driverCalled = true
				return "driver ok", nil
			},
			ensureAdapter: func(string, string) (string, error) { return "adapter ok", nil },
		})
		if deployErr == nil {
			t.Fatal("SECURITY VIOLATION: expected DeployBundledServerRuntime to abort when untrusted pre-created runtime is locked by external handle")
		}
		if driverCalled {
			t.Fatal("SECURITY VIOLATION: driver installation must NOT proceed when untrusted pre-created runtime cannot be removed")
		}
		lockedEnt := false
		lockedRt := false
		for _, ev := range recACL.events {
			if ev == "restrict-dir:"+entRoot {
				lockedEnt = true
			}
			if ev == "restrict-dir:"+rtRoot {
				lockedRt = true
			}
			if strings.Contains(strings.ToLower(ev), strings.ToLower(targetDir)) {
				t.Fatalf("SECURITY VIOLATION: must NEVER lock/take ownership of untrusted pre-created targetDir in place: %v", recACL.events)
			}
		}
		if !lockedEnt || !lockedRt {
			t.Fatalf("expected EnterpriseVPN and runtime parent DACLs locked before removing untrusted target: %v", recACL.events)
		}
	}

	// 2. Pre-created runtime\<fp16> with matching SHA-256 and non-admin owner on EnterpriseVPN (no open handle):
	//    MUST lock parents, remove untrusted targetDir completely (eliminating any attacker canary file),
	//    and deploy a brand-new inode via .staging-* atomic rename.
	{
		entRoot, rtRoot, targetDir, _ := seedMatchingRuntime(t)
		canary := filepath.Join(targetDir, "attacker-canary.txt")
		if err := os.WriteFile(canary, []byte("precreated"), 0o600); err != nil {
			t.Fatal(err)
		}

		res, deployErr := deployBundledServerRuntimeWithDeps("", &recordingServerACLManager{}, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			verifyAncestorDACL: func(string) error { return nil },
			verifyAdminOwner: func(target string) error {
				if sameWindowsPath(target, entRoot) || sameWindowsPath(target, rtRoot) || sameWindowsPath(target, targetDir) {
					return &EnvironmentError{Message: "EnterpriseVPN pre-created by standard user", Cause: ErrPermissionDenied}
				}
				return nil
			},
			installDriver: func(string) (string, error) { return "driver ok", nil },
			ensureAdapter: func(string, string) (string, error) { return "adapter ok", nil },
		})
		if deployErr != nil {
			t.Fatalf("expected replacement deployment to succeed once untrusted dir is removable: %v", deployErr)
		}
		if _, statErr := os.Stat(canary); !os.IsNotExist(statErr) {
			t.Fatalf("SECURITY VIOLATION: untrusted pre-created runtime dir was reused instead of replaced (canary still exists, err=%v)", statErr)
		}
		if strings.Contains(strings.Join(res.Steps, "\n"), "已复用") {
			t.Fatalf("expected fresh atomic extraction instead of reuse, got steps: %v", res.Steps)
		}
	}

	// 3. Genuine admin-owned runtime\<fp16> (all nodes pass verifyAdminOwner) is safely reused.
	{
		entRoot, rtRoot, targetDir, _ := seedMatchingRuntime(t)
		marker := filepath.Join(targetDir, ManagedRuntimeMarkerFile)
		checked := map[string]bool{}
		res, deployErr := deployBundledServerRuntimeWithDeps("", &recordingServerACLManager{}, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			verifyAncestorDACL: func(string) error { return nil },
			verifyAdminOwner: func(target string) error {
				checked[strings.ToLower(filepath.Clean(target))] = true
				return nil
			},
			installDriver: func(string) (string, error) { return "driver ok", nil },
			ensureAdapter: func(string, string) (string, error) { return "adapter ok", nil },
		})
		if deployErr != nil {
			t.Fatalf("expected admin-owned runtime reuse to succeed: %v", deployErr)
		}
		if !strings.Contains(strings.Join(res.Steps, "\n"), "已复用") {
			t.Fatalf("expected admin-owned runtime reused, got steps: %v", res.Steps)
		}
		for _, mustCheck := range []string{entRoot, rtRoot, targetDir, marker, filepath.Join(targetDir, "bin")} {
			if !checked[strings.ToLower(filepath.Clean(mustCheck))] {
				t.Errorf("expected verifyAdminOwner called on %q", mustCheck)
			}
		}
	}
}

func TestIsDCOAdapterDriverMatching(t *testing.T) {
	t.Parallel()

	if WindowsDriverDCO.MatchesAdapterDriver("") {
		t.Fatal("WindowsDriverDCO.MatchesAdapterDriver(\"\") must return false")
	}
	if !WindowsDriverDCO.MatchesAdapterDriver("ovpn-dco") || !WindowsDriverDCO.MatchesAdapterDriver("OVPN_DCO_WIN") {
		t.Fatal("WindowsDriverDCO.MatchesAdapterDriver should recognize ovpn-dco / ovpn_dco")
	}
	if WindowsDriverDCO.MatchesAdapterDriver("tap0901") || WindowsDriverDCO.MatchesAdapterDriver("wintun") {
		t.Fatal("WindowsDriverDCO.MatchesAdapterDriver should reject non-DCO drivers")
	}
}

func TestRemoveServerWindowsPathWithRetryNoChmodAndRejectsJunction(t *testing.T) {
	t.Parallel()

	// 1. Read-only non-empty directory triggers retries (ERROR_DIR_NOT_EMPTY) and MUST NOT have
	//    its FILE_ATTRIBUTE_READONLY cleared via os.Chmod(path, 0o666) during retry sleeps.
	dir := t.TempDir()
	roDir := filepath.Join(dir, "readonly-dir")
	if err := os.MkdirAll(roDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(roDir, "child.dat"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	roPtr, err := windows.UTF16PtrFromString(roDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetFileAttributes(roPtr, windows.FILE_ATTRIBUTE_READONLY); err != nil {
		t.Fatalf("SetFileAttributes(READONLY): %v", err)
	}
	defer windows.SetFileAttributes(roPtr, windows.FILE_ATTRIBUTE_NORMAL)

	rmErr := removeServerWindowsPathWithRetry(roDir)
	attrsAfter, attrErr := windows.GetFileAttributes(roPtr)
	if rmErr == nil {
		t.Fatal("expected removeServerWindowsPathWithRetry to fail on non-empty directory")
	}
	if attrErr != nil || attrsAfter&windows.FILE_ATTRIBUTE_READONLY == 0 {
		t.Fatalf("SECURITY VIOLATION: removeServerWindowsPathWithRetry cleared FILE_ATTRIBUTE_READONLY on retry (attrs=0x%x err=%v)", attrsAfter, attrErr)
	}

	// 2. Directory junction (reparse point) MUST be rejected immediately by CheckNotReparsePoint without deleting target.
	realDir := filepath.Join(dir, "real-dir")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(realDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "evil-junction")
	if out, jErr := exec.Command("cmd", "/c", "mklink", "/J", junction, realDir).CombinedOutput(); jErr != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", jErr, string(out))
	}
	defer os.Remove(junction)
	if err := removeServerWindowsPathWithRetry(junction); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("expected ErrReparsePoint for junction, got %v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("junction target file must remain intact: %v", err)
	}
}

func TestDetectManagedWindowsServerRuntimeDirRejectsRogueAndUnowned(t *testing.T) {
	bundle, err := serverrt.Runtime()
	if err != nil {
		t.Fatalf("serverrt.Runtime: %v", err)
	}
	fp := bundle.Fingerprint()
	fp16 := fp[:16]

	origIsAdmin := detectWindowsServerRuntimeIsAdminFn
	origVerifyOwner := detectWindowsServerRuntimeVerifyOwnerFn
	origBundleFn := detectWindowsServerRuntimeBundleFn
	origPD := resolveWindowsProgramDataDirFn
	origDACL := verifyWindowsPathNoNonAdminWriteACEFn
	origAncDACL := verifyWindowsAncestorNoNonAdminDeleteFn
	t.Cleanup(func() {
		detectWindowsServerRuntimeIsAdminFn = origIsAdmin
		detectWindowsServerRuntimeVerifyOwnerFn = origVerifyOwner
		detectWindowsServerRuntimeBundleFn = origBundleFn
		resolveWindowsProgramDataDirFn = origPD
		verifyWindowsPathNoNonAdminWriteACEFn = origDACL
		verifyWindowsAncestorNoNonAdminDeleteFn = origAncDACL
	})
	verifyWindowsPathNoNonAdminWriteACEFn = func(string) error { return nil }
	verifyWindowsAncestorNoNonAdminDeleteFn = func(string) error { return nil }

	// 1. Rogue runtime\zzzz with marker + bin\openvpn.exe MUST NEVER be adopted.
	{
		pd := t.TempDir()
		resolveWindowsProgramDataDirFn = func() string { return pd }
		rogueDir := filepath.Join(pd, "EnterpriseVPN", "runtime", "zzzz")
		if err := os.MkdirAll(filepath.Join(rogueDir, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(rogueDir, "bin", "openvpn.exe"), []byte("ROGUE-BINARY"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(rogueDir, "zzzz"); err != nil {
			t.Fatal(err)
		}
		detectWindowsServerRuntimeIsAdminFn = func() bool { return true }
		detectWindowsServerRuntimeVerifyOwnerFn = func(string) error { return nil }
		detectWindowsServerRuntimeBundleFn = nil

		if got := detectManagedWindowsServerRuntimeDir(); got != "" {
			t.Fatalf("SECURITY VIOLATION: rogue runtime\\zzzz adopted: %q", got)
		}
		rp := ResolveRuntimePaths(t.TempDir(), "", "")
		if rp.OpenVPNInstalled || rp.OpenVPNDir != "" {
			t.Fatalf("SECURITY VIOLATION: ResolveRuntimePaths adopted rogue runtime\\zzzz: installed=%v dir=%q", rp.OpenVPNInstalled, rp.OpenVPNDir)
		}
	}

	// 2. Matching runtime\<fp16> with tampered bin\openvpn.exe (SHA-256 mismatch) MUST be rejected.
	{
		pd := t.TempDir()
		resolveWindowsProgramDataDirFn = func() string { return pd }
		targetDir := filepath.Join(pd, "EnterpriseVPN", "runtime", fp16)
		if _, _, err := ExtractBundledServerRuntime(targetDir); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(targetDir, fp); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(targetDir, filepath.FromSlash(bundled.RelOpenVPNExe)), []byte("TAMPERED"), 0o700); err != nil {
			t.Fatal(err)
		}
		detectWindowsServerRuntimeIsAdminFn = func() bool { return true }
		detectWindowsServerRuntimeVerifyOwnerFn = func(string) error { return nil }
		detectWindowsServerRuntimeBundleFn = nil

		if got := detectManagedWindowsServerRuntimeDir(); got != "" {
			t.Fatalf("SECURITY VIOLATION: tampered runtime\\<fp16> adopted: %q", got)
		}
		rp := ResolveRuntimePaths(t.TempDir(), "", "")
		if rp.OpenVPNInstalled {
			t.Fatalf("SECURITY VIOLATION: ResolveRuntimePaths marked tampered runtime installed: %+v", rp)
		}
	}

	// 3. Genuine extracted runtime\<fp16> with non-admin owner on EnterpriseVPN, runtime, <fp16>, or openvpn.exe
	//    MUST be rejected when elevated; accepted ONLY when full parent + tree ownership & SHA-256 verify.
	{
		pd := t.TempDir()
		resolveWindowsProgramDataDirFn = func() string { return pd }
		entRoot := filepath.Join(pd, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		targetDir := filepath.Join(rtRoot, fp16)
		if _, _, err := ExtractBundledServerRuntime(targetDir); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(targetDir, fp); err != nil {
			t.Fatal(err)
		}
		ovpnExe := filepath.Join(targetDir, filepath.FromSlash(bundled.RelOpenVPNExe))

		detectWindowsServerRuntimeIsAdminFn = func() bool { return true }
		detectWindowsServerRuntimeBundleFn = nil

		for _, untrustedNode := range []string{entRoot, rtRoot, targetDir, ovpnExe} {
			node := untrustedNode
			detectWindowsServerRuntimeVerifyOwnerFn = func(target string) error {
				if sameWindowsPath(target, node) {
					return errors.New("non-admin owner")
				}
				return nil
			}
			if got := detectManagedWindowsServerRuntimeDir(); got != "" {
				t.Fatalf("SECURITY VIOLATION: adopted runtime despite non-admin owner on %q: got %q", node, got)
			}
			if rp := ResolveRuntimePaths(t.TempDir(), "", ""); rp.OpenVPNInstalled {
				t.Fatalf("SECURITY VIOLATION: ResolveRuntimePaths set OpenVPNInstalled=true despite non-admin owner on %q", node)
			}
		}

		// Placeholder/unavailable bundle must NEVER blindly adopt runtime\*.
		detectWindowsServerRuntimeVerifyOwnerFn = func(string) error { return nil }
		detectWindowsServerRuntimeBundleFn = func() (*bundled.Bundle, error) { return nil, errors.New("bundle unavailable") }
		if got := detectManagedWindowsServerRuntimeDir(); got != "" {
			t.Fatalf("SECURITY VIOLATION: adopted runtime when bundle unavailable: %q", got)
		}

		// Valid admin-owned runtime\<fp16> with intact manifest & SHA-256 IS adopted.
		checked := map[string]bool{}
		detectWindowsServerRuntimeBundleFn = nil
		detectWindowsServerRuntimeVerifyOwnerFn = func(target string) error {
			checked[strings.ToLower(filepath.Clean(target))] = true
			return nil
		}
		got := detectManagedWindowsServerRuntimeDir()
		if !sameWindowsPath(got, targetDir) {
			t.Fatalf("expected verified runtime %q adopted, got %q", targetDir, got)
		}
		for _, mustCheck := range []string{entRoot, rtRoot, targetDir, filepath.Join(targetDir, ManagedRuntimeMarkerFile), ovpnExe} {
			if !checked[strings.ToLower(filepath.Clean(mustCheck))] {
				t.Errorf("expected verifyOwner checked on %q", mustCheck)
			}
		}
		rp := ResolveRuntimePaths(t.TempDir(), "", "")
		if !rp.OpenVPNInstalled || !sameWindowsPath(rp.OpenVPNDir, targetDir) {
			t.Fatalf("expected ResolveRuntimePaths to accept verified runtime %q, got installed=%v dir=%q", targetDir, rp.OpenVPNInstalled, rp.OpenVPNDir)
		}
	}
}

func TestDeployBundledServerRuntimeRejectsNonAdminPrecreatedParentDirs(t *testing.T) {
	t.Parallel()

	// 1. Non-admin pre-created runtime parent (no open handle): MUST be removed via SafeRemoveWindowsSubtree
	//    and recreated fresh BEFORE RestrictRuntimeDir(rtRoot) ever runs (never adopted in-place!).
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		parentCanary := filepath.Join(rtRoot, "precreated-parent-canary.txt")
		if err := os.WriteFile(parentCanary, []byte("attacker"), 0o600); err != nil {
			t.Fatal(err)
		}

		var canaryExistedWhenRtLocked *bool
		checkedACL := &parentCheckACLManager{
			onRestrictDir: func(dir string) {
				if sameWindowsPath(dir, rtRoot) {
					_, err := os.Stat(parentCanary)
					exists := err == nil
					canaryExistedWhenRtLocked = &exists
				}
			},
		}

		_, err := deployBundledServerRuntimeWithDeps("", checkedACL, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			verifyAncestorDACL: func(string) error { return nil },
			verifyAdminOwner: func(target string) error {
				if sameWindowsPath(target, rtRoot) || sameWindowsPath(target, parentCanary) {
					return &EnvironmentError{Message: "runtime parent pre-created by standard user", Cause: ErrPermissionDenied}
				}
				return nil
			},
			installDriver: func(string) (string, error) { return "driver ok", nil },
			ensureAdapter: func(string, string) (string, error) { return "adapter ok", nil },
		})
		if err != nil {
			t.Fatalf("expected deploy to succeed after rebuilding removable untrusted runtime parent: %v", err)
		}
		if canaryExistedWhenRtLocked == nil {
			t.Fatal("expected RestrictRuntimeDir called on freshly rebuilt rtRoot")
		}
		if *canaryExistedWhenRtLocked {
			t.Fatal("SECURITY VIOLATION: untrusted pre-created runtime parent was adopted in-place instead of removed and recreated!")
		}
		if _, err := os.Stat(parentCanary); !os.IsNotExist(err) {
			t.Fatalf("expected precreated parent canary removed, err=%v", err)
		}
	}

	// 2. Non-admin pre-created runtime parent held open by an external handle (without FILE_SHARE_DELETE):
	//    MUST abort immediately and NEVER call RestrictRuntimeDir(rtRoot) to adopt it in-place!
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		ptr, err := windows.UTF16PtrFromString(rtRoot)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(
			ptr,
			windows.GENERIC_READ,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_BACKUP_SEMANTICS,
			0,
		)
		if err != nil {
			t.Fatalf("CreateFile dir handle: %v", err)
		}
		defer windows.CloseHandle(h)

		recACL := &recordingServerACLManager{}
		driverCalled := false
		_, deployErr := deployBundledServerRuntimeWithDeps("", recACL, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			verifyAncestorDACL: func(string) error { return nil },
			verifyAdminOwner: func(target string) error {
				if sameWindowsPath(target, rtRoot) {
					return &EnvironmentError{Message: "runtime parent pre-created by standard user", Cause: ErrPermissionDenied}
				}
				return nil
			},
			installDriver: func(string) (string, error) {
				driverCalled = true
				return "driver ok", nil
			},
			ensureAdapter: func(string, string) (string, error) { return "adapter ok", nil },
		})
		if deployErr == nil {
			t.Fatal("SECURITY VIOLATION: expected deploy to abort when non-admin pre-created runtime parent cannot be removed")
		}
		if driverCalled {
			t.Fatal("SECURITY VIOLATION: driver installation must not run when untrusted runtime parent cannot be rebuilt")
		}
		for _, ev := range recACL.events {
			if ev == "restrict-dir:"+rtRoot {
				t.Fatalf("SECURITY VIOLATION: must NEVER call RestrictRuntimeDir on untrusted pre-created rtRoot in-place: %v", recACL.events)
			}
		}
	}

	// 3. Non-admin pre-created EnterpriseVPN parent containing sibling server\ data:
	//    MUST abort immediately, preserve server\ data, and NEVER call RestrictRuntimeDir(entRoot)!
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		serverDir := filepath.Join(entRoot, "server")
		if err := os.MkdirAll(serverDir, 0o700); err != nil {
			t.Fatal(err)
		}
		serverData := filepath.Join(serverDir, "settings.json")
		if err := os.WriteFile(serverData, []byte(`{"keep":true}`), 0o600); err != nil {
			t.Fatal(err)
		}

		recACL := &recordingServerACLManager{}
		_, deployErr := deployBundledServerRuntimeWithDeps("", recACL, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			verifyAncestorDACL: func(string) error { return nil },
			verifyAdminOwner: func(target string) error {
				if sameWindowsPath(target, entRoot) {
					return &EnvironmentError{Message: "EnterpriseVPN pre-created by standard user", Cause: ErrPermissionDenied}
				}
				return nil
			},
			installDriver: func(string) (string, error) { return "driver ok", nil },
			ensureAdapter: func(string, string) (string, error) { return "adapter ok", nil },
		})
		if deployErr == nil || !errors.Is(deployErr, ErrPermissionDenied) {
			t.Fatalf("SECURITY VIOLATION: expected ErrPermissionDenied refusing to adopt non-admin EnterpriseVPN with sibling server\\ data, got %v", deployErr)
		}
		if got, err := os.ReadFile(serverData); err != nil || string(got) != `{"keep":true}` {
			t.Fatalf("existing server\\ data must be preserved untouched: got=%q err=%v", string(got), err)
		}
		for _, ev := range recACL.events {
			if ev == "restrict-dir:"+entRoot || ev == "restrict-dir:"+rtRoot {
				t.Fatalf("SECURITY VIOLATION: must NEVER adopt untrusted EnterpriseVPN/runtime via RestrictRuntimeDir: %v", recACL.events)
			}
		}
	}
}

type parentCheckACLManager struct {
	NoopACLManager
	onRestrictDir func(dir string)
}

func (p *parentCheckACLManager) RestrictRuntimeDir(dir string) error {
	if p.onRestrictDir != nil {
		p.onRestrictDir(dir)
	}
	return nil
}

func TestEnsureTrustedWindowsSystemDirAndVerifyAdminOwnedWindows(t *testing.T) {
	origIsAdmin := windowsRootTrustIsAdminFn
	origVerify := verifyAdminOwnedWindowsFn
	origAncDACL := verifyWindowsAncestorNoNonAdminDeleteFn
	t.Cleanup(func() {
		windowsRootTrustIsAdminFn = origIsAdmin
		verifyAdminOwnedWindowsFn = origVerify
		verifyWindowsAncestorNoNonAdminDeleteFn = origAncDACL
	})
	verifyWindowsAncestorNoNonAdminDeleteFn = func(string) error { return nil }

	// 1. VerifyAdminOwnedWindows is a no-op when non-admin and enforces ownership when elevated.
	{
		dir := t.TempDir()
		windowsRootTrustIsAdminFn = func() bool { return false }
		verifyAdminOwnedWindowsFn = func(string) error { return errors.New("should not run when non-admin") }
		if err := VerifyAdminOwnedWindows(dir); err != nil {
			t.Fatalf("VerifyAdminOwnedWindows(non-admin) = %v, want nil", err)
		}

		windowsRootTrustIsAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(string) error { return ErrPermissionDenied }
		if err := VerifyAdminOwnedWindows(dir); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("VerifyAdminOwnedWindows(admin, untrusted) = %v, want ErrPermissionDenied", err)
		}
	}

	// 2. Creates missing multi-level EnterpriseVPN\service\logs top-down when elevated.
	{
		root := t.TempDir()
		logsDir := filepath.Join(root, "EnterpriseVPN", "service", "logs")
		windowsRootTrustIsAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(string) error { return nil }
		if err := EnsureTrustedWindowsSystemDir(logsDir, false); err != nil {
			t.Fatalf("EnsureTrustedWindowsSystemDir(missing multi-level) failed: %v", err)
		}
		if info, err := os.Stat(logsDir); err != nil || !info.IsDir() {
			t.Fatalf("expected logsDir created, info=%v err=%v", info, err)
		}
	}

	// 3. Pre-created EMPTY untrusted bin dir (no handle) is removed and recreated fresh.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		binDir := filepath.Join(entRoot, "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		windowsRootTrustIsAdminFn = func() bool { return true }
		checkedBin := false
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, binDir) {
				checkedBin = true
				return &EnvironmentError{Message: "precreated by standard user", Cause: ErrPermissionDenied}
			}
			return nil
		}
		if err := EnsureTrustedWindowsSystemDir(binDir, false); err != nil {
			t.Fatalf("expected empty removable untrusted binDir rebuilt, got %v", err)
		}
		if !checkedBin {
			t.Fatal("expected verifyAdminOwnedWindowsFn invoked on binDir")
		}
		if info, err := os.Stat(binDir); err != nil || !info.IsDir() {
			t.Fatalf("expected binDir recreated after rebuild, err=%v", err)
		}
	}

	// 4. Pre-created EMPTY untrusted bin dir held open by an attacker handle (without FILE_SHARE_DELETE)
	//    MUST abort immediately rather than adopting it in place.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		binDir := filepath.Join(entRoot, "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		ptr, err := windows.UTF16PtrFromString(binDir)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			t.Fatalf("CreateFile dir handle: %v", err)
		}
		defer windows.CloseHandle(h)

		windowsRootTrustIsAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, binDir) {
				return &EnvironmentError{Message: "precreated by standard user", Cause: ErrPermissionDenied}
			}
			return nil
		}
		if err := EnsureTrustedWindowsSystemDir(binDir, false); err == nil {
			t.Fatal("SECURITY VIOLATION: expected EnsureTrustedWindowsSystemDir to abort when untrusted empty dir is held open")
		}
	}

	// 5. Pre-created NON-EMPTY untrusted server dir (allowReplaceNonEmpty=false) MUST abort with ErrPermissionDenied
	//    and leave existing files untouched.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		srvDir := filepath.Join(entRoot, "server")
		if err := os.MkdirAll(srvDir, 0o700); err != nil {
			t.Fatal(err)
		}
		sentinel := filepath.Join(srvDir, "settings.json")
		if err := os.WriteFile(sentinel, []byte(`{"openvpn_dir":"C:\\evil"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		windowsRootTrustIsAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, srvDir) {
				return &EnvironmentError{Message: "owned by non-admin", Cause: ErrPermissionDenied}
			}
			return nil
		}
		err := EnsureTrustedWindowsSystemDir(srvDir, false)
		if err == nil || !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("SECURITY VIOLATION: expected ErrPermissionDenied for non-empty untrusted server dir, got %v", err)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("expected existing file preserved on abort, err=%v", statErr)
		}
	}

	// 6. allowReplaceNonEmpty=true replaces non-empty untrusted runtime dir when removable,
	//    but NEVER wipes non-empty untrusted EnterpriseVPN brand root!
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		canary := filepath.Join(rtRoot, "attacker.txt")
		if err := os.WriteFile(canary, []byte("evil"), 0o600); err != nil {
			t.Fatal(err)
		}
		windowsRootTrustIsAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, rtRoot) {
				return &EnvironmentError{Message: "non-admin runtime", Cause: ErrPermissionDenied}
			}
			return nil
		}
		if err := EnsureTrustedWindowsSystemDir(rtRoot, true); err != nil {
			t.Fatalf("expected removable untrusted runtime dir replaced when allowReplaceNonEmpty=true: %v", err)
		}
		if _, err := os.Stat(canary); !os.IsNotExist(err) {
			t.Fatalf("expected untrusted runtime canary deleted on rebuild, err=%v", err)
		}

		// Now make EnterpriseVPN itself non-empty (containing server\keep.txt) and untrusted:
		// MUST abort with ErrPermissionDenied even when allowReplaceNonEmpty=true!
		keepFile := filepath.Join(entRoot, "server", "keep.txt")
		if err := os.MkdirAll(filepath.Dir(keepFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keepFile, []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, entRoot) {
				return &EnvironmentError{Message: "non-admin EnterpriseVPN", Cause: ErrPermissionDenied}
			}
			return nil
		}
		err := EnsureTrustedWindowsSystemDir(rtRoot, true)
		if err == nil || !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("SECURITY VIOLATION: expected ErrPermissionDenied for non-empty untrusted EnterpriseVPN brand root, got %v", err)
		}
		if got, rerr := os.ReadFile(keepFile); rerr != nil || string(got) != "keep" {
			t.Fatalf("unrelated server data under EnterpriseVPN must never be wiped: got=%q err=%v", string(got), rerr)
		}

		// When EnterpriseVPN and all of its children are non-admin-owned (standard-user pre-creation DoS),
		// EnsureTrustedWindowsSystemDir safely removes the squatted brand root and recreates it cleanly.
		squatRoot := filepath.Join(t.TempDir(), "EnterpriseVPN")
		squatDecoy := filepath.Join(squatRoot, "decoy.txt")
		if err := os.MkdirAll(squatRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(squatDecoy, []byte("squat"), 0o600); err != nil {
			t.Fatal(err)
		}
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, squatRoot) || sameWindowsPath(p, squatDecoy) {
				return &EnvironmentError{Message: "owned by standard user", Cause: ErrPermissionDenied}
			}
			return nil
		}
		if err := EnsureTrustedWindowsSystemDir(filepath.Join(squatRoot, "server"), false); err != nil {
			t.Fatalf("expected standard-user squatted EnterpriseVPN root to be replaced cleanly: %v", err)
		}
		if _, err := os.Stat(squatDecoy); !os.IsNotExist(err) {
			t.Fatalf("expected squatted decoy removed on brand-root rebuild, err=%v", err)
		}
	}

	// 7. Reparse point / junction MUST be rejected with ErrReparsePoint.
	{
		root := t.TempDir()
		realTarget := filepath.Join(root, "real-target")
		entRoot := filepath.Join(root, "EnterpriseVPN")
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		junction := filepath.Join(entRoot, "bin")
		if out, jErr := exec.Command("cmd", "/c", "mklink", "/J", junction, realTarget).CombinedOutput(); jErr != nil {
			t.Skipf("mklink /J unavailable: %v (%s)", jErr, string(out))
		}
		defer os.Remove(junction)

		windowsRootTrustIsAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(string) error { return nil }
		if err := EnsureTrustedWindowsSystemDir(junction, true); !errors.Is(err, ErrReparsePoint) {
			t.Fatalf("expected ErrReparsePoint for junction bin dir, got %v", err)
		}
	}
}

func TestOpenProtectedAppendLogWindows(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	logPath := filepath.Join(dir, "service.log")

	// 1. Fresh creation returns created=true and non-empty fileID.
	f1, created1, id1, err := OpenProtectedAppendLogWindows(logPath)
	if err != nil {
		t.Fatalf("OpenProtectedAppendLogWindows(create) failed: %v", err)
	}
	if !created1 || id1 == "" {
		_ = f1.Close()
		t.Fatalf("expected created=true and non-empty fileID, got created=%v id=%q", created1, id1)
	}
	if _, err := f1.WriteString("line1\n"); err != nil {
		_ = f1.Close()
		t.Fatal(err)
	}
	_ = f1.Close()

	// 2. Reopening existing returns created=false, same fileID, and appends without truncating.
	f2, created2, id2, err := OpenProtectedAppendLogWindows(logPath)
	if err != nil {
		t.Fatalf("OpenProtectedAppendLogWindows(existing) failed: %v", err)
	}
	if created2 || id2 != id1 {
		_ = f2.Close()
		t.Fatalf("expected created=false and matching fileID %q, got created=%v id=%q", id1, created2, id2)
	}
	if _, err := f2.WriteString("line2\n"); err != nil {
		_ = f2.Close()
		t.Fatal(err)
	}
	_ = f2.Close()

	raw, err := os.ReadFile(logPath)
	if err != nil || string(raw) != "line1\nline2\n" {
		t.Fatalf("expected appended content, got %q err=%v", string(raw), err)
	}

	// 3. Rejects hardlinked file (NumberOfLinks > 1) with ErrReparsePoint.
	hlPath := filepath.Join(dir, "hardlink.log")
	if err := os.Link(logPath, hlPath); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	if f, _, _, err := OpenProtectedAppendLogWindows(hlPath); !errors.Is(err, ErrReparsePoint) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected ErrReparsePoint for hardlinked log, got %v", err)
	}

	// 4. Rejects directory target.
	subDir := filepath.Join(dir, "subdir")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if f, _, _, err := OpenProtectedAppendLogWindows(subDir); err == nil {
		_ = f.Close()
		t.Fatal("expected error opening directory with OpenProtectedAppendLogWindows")
	}

	// 5. Rejects reparse point / junction parent.
	realTarget := filepath.Join(dir, "real-log-dir")
	if err := os.MkdirAll(realTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	juncDir := filepath.Join(dir, "junc-log-dir")
	if out, jErr := exec.Command("cmd", "/c", "mklink", "/J", juncDir, realTarget).CombinedOutput(); jErr != nil {
		t.Skipf("mklink /J unavailable: %v (%s)", jErr, string(out))
	}
	defer os.Remove(juncDir)
	if f, _, _, err := OpenProtectedAppendLogWindows(filepath.Join(juncDir, "evil.log")); !errors.Is(err, ErrReparsePoint) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("expected ErrReparsePoint for junction parent, got %v", err)
	}
}

func TestResolveRuntimePathsAndSupervisorRejectUntrustedOpenVPNDirAndSettings(t *testing.T) {
	bundle, err := serverrt.Runtime()
	if err != nil {
		t.Fatalf("serverrt.Runtime: %v", err)
	}
	fp := bundle.Fingerprint()
	fp16 := fp[:16]

	origRootIsAdmin := windowsRootTrustIsAdminFn
	origRootVerify := verifyAdminOwnedWindowsFn
	origRootDACL := verifyWindowsPathNoNonAdminWriteACEFn
	origRootAncDACL := verifyWindowsAncestorNoNonAdminDeleteFn
	origDetectIsAdmin := detectWindowsServerRuntimeIsAdminFn
	origDetectVerify := detectWindowsServerRuntimeVerifyOwnerFn
	origBundleFn := detectWindowsServerRuntimeBundleFn
	origPD := resolveWindowsProgramDataDirFn
	t.Cleanup(func() {
		windowsRootTrustIsAdminFn = origRootIsAdmin
		verifyAdminOwnedWindowsFn = origRootVerify
		verifyWindowsPathNoNonAdminWriteACEFn = origRootDACL
		verifyWindowsAncestorNoNonAdminDeleteFn = origRootAncDACL
		detectWindowsServerRuntimeIsAdminFn = origDetectIsAdmin
		detectWindowsServerRuntimeVerifyOwnerFn = origDetectVerify
		detectWindowsServerRuntimeBundleFn = origBundleFn
		resolveWindowsProgramDataDirFn = origPD
	})
	verifyWindowsAncestorNoNonAdminDeleteFn = func(string) error { return nil }

	pd := t.TempDir()
	resolveWindowsProgramDataDirFn = func() string { return pd }
	entRoot := filepath.Join(pd, "EnterpriseVPN")
	rtRoot := filepath.Join(entRoot, "runtime")
	verifiedRt := filepath.Join(rtRoot, fp16)
	if _, _, err := ExtractBundledServerRuntime(verifiedRt); err != nil {
		t.Fatal(err)
	}
	if err := WriteManagedRuntimeMarker(verifiedRt, fp); err != nil {
		t.Fatal(err)
	}

	attackerOvpn := filepath.Join(t.TempDir(), "attacker-openvpn")
	attackerBin := filepath.Join(attackerOvpn, "bin")
	attackerExe := filepath.Join(attackerBin, "openvpn.exe")
	attackerTapctl := filepath.Join(attackerBin, "tapctl.exe")
	if err := os.MkdirAll(attackerBin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(attackerExe, []byte("EVIL-OPENVPN"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(attackerTapctl, []byte("EVIL-TAPCTL"), 0o700); err != nil {
		t.Fatal(err)
	}

	serverDataDir := filepath.Join(entRoot, "server")
	if err := os.MkdirAll(serverDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	settingsPath := filepath.Join(serverDataDir, "settings.json")
	settingsJSON := fmt.Sprintf("{\n  \"openvpn_dir\": %q\n}\n", attackerOvpn)
	if err := os.WriteFile(settingsPath, []byte(settingsJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	windowsRootTrustIsAdminFn = func() bool { return true }
	detectWindowsServerRuntimeBundleFn = nil
	verifyWindowsPathNoNonAdminWriteACEFn = func(string) error { return nil }

	// 1. ResolveRuntimePaths with explicit/settings ovpnDir MUST verify absOvpn, BinDir, OpenVPNExe, AND tapctl.exe.
	for _, untrustedNode := range []string{attackerOvpn, attackerBin, attackerExe, attackerTapctl} {
		node := untrustedNode
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, node) {
				return errors.New("owned by non-admin")
			}
			return nil
		}
		rp := ResolveRuntimePaths(t.TempDir(), serverDataDir, attackerOvpn)
		if rp.OpenVPNInstalled || rp.OpenVPNExe != "" {
			t.Fatalf("SECURITY VIOLATION: ResolveRuntimePaths accepted untrusted node %q: installed=%v exe=%q", node, rp.OpenVPNInstalled, rp.OpenVPNExe)
		}
	}

	// 1b. Independent DACL check: even when owner checks pass, a non-admin write ACE MUST reject explicit ovpnDir.
	verifyAdminOwnedWindowsFn = func(string) error { return nil }
	for _, badDACLNode := range []string{attackerOvpn, attackerBin, attackerExe, attackerTapctl} {
		node := badDACLNode
		verifyWindowsPathNoNonAdminWriteACEFn = func(p string) error {
			if sameWindowsPath(p, node) {
				return &EnvironmentError{Message: "non-admin write ACE", Cause: ErrPermissionDenied}
			}
			return nil
		}
		if rp := ResolveRuntimePaths(t.TempDir(), serverDataDir, attackerOvpn); rp.OpenVPNInstalled || rp.OpenVPNExe != "" {
			t.Fatalf("ResolveRuntimePaths accepted bad DACL on %q despite owner check passing", node)
		}
	}
	verifyWindowsPathNoNonAdminWriteACEFn = func(string) error { return nil }

	// Valid admin-owned & clean-DACL explicit ovpnDir IS accepted.
	rpTrusted := ResolveRuntimePaths(t.TempDir(), serverDataDir, attackerOvpn)
	if !rpTrusted.OpenVPNInstalled || !sameWindowsPath(rpTrusted.OpenVPNExe, attackerExe) {
		t.Fatalf("expected admin-owned explicit ovpnDir accepted, got installed=%v exe=%q", rpTrusted.OpenVPNInstalled, rpTrusted.OpenVPNExe)
	}

	// 2. serverSupervisor.defaultResolvePaths MUST ignore non-admin settings.json / server / EnterpriseVPN
	//    and fall back to detectManagedWindowsServerRuntimeDir() (never adopting attackerOvpn!).
	for _, untrustedSrc := range []string{entRoot, serverDataDir, settingsPath} {
		src := untrustedSrc
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, src) {
				return errors.New("pre-created by standard user")
			}
			return nil
		}
		sup := &serverSupervisor{dataDir: serverDataDir}
		got := sup.defaultResolvePaths()
		if sameWindowsPath(got.OpenVPNDir, attackerOvpn) || sameWindowsPath(got.OpenVPNExe, attackerExe) {
			t.Fatalf("SECURITY VIOLATION: defaultResolvePaths adopted attacker openvpn_dir despite non-admin %q: %+v", src, got)
		}
		// When only server/settings.json is untrusted (EnterpriseVPN/runtime is admin-owned),
		// it safely falls back to the verified managed runtime!
		if !sameWindowsPath(src, entRoot) {
			if !got.OpenVPNInstalled || !sameWindowsPath(got.OpenVPNDir, verifiedRt) {
				t.Fatalf("expected fallback to verified runtime %q when %q untrusted, got installed=%v dir=%q", verifiedRt, src, got.OpenVPNInstalled, got.OpenVPNDir)
			}
		} else if got.OpenVPNInstalled {
			t.Fatalf("expected OpenVPNInstalled=false when EnterpriseVPN root itself is untrusted, got %+v", got)
		}
	}

	// 3. Even when EnterpriseVPN/server/settings.json ARE admin-owned, if settings.json points to a non-admin
	//    attackerOvpn, ResolveRuntimePaths STILL refuses to set OpenVPNInstalled=true and clears OpenVPNExe!
	verifyAdminOwnedWindowsFn = func(p string) error {
		if sameWindowsPath(p, attackerExe) {
			return errors.New("attacker binary owned by standard user")
		}
		return nil
	}
	sup := &serverSupervisor{dataDir: serverDataDir}
	got := sup.defaultResolvePaths()
	if got.OpenVPNInstalled || got.OpenVPNExe != "" {
		t.Fatalf("SECURITY VIOLATION: defaultResolvePaths marked non-admin openvpn.exe installed via settings.json: %+v", got)
	}
}

func TestStageWindowsServerServiceExeAndCleanupTapctlRejectNonAdminPrecreatedDirs(t *testing.T) {
	origIsAdmin := windowsRootTrustIsAdminFn
	origVerify := verifyAdminOwnedWindowsFn
	origAncDACL := verifyWindowsAncestorNoNonAdminDeleteFn
	t.Cleanup(func() {
		windowsRootTrustIsAdminFn = origIsAdmin
		verifyAdminOwnedWindowsFn = origVerify
		verifyWindowsAncestorNoNonAdminDeleteFn = origAncDACL
	})
	verifyWindowsAncestorNoNonAdminDeleteFn = func(string) error { return nil }

	// 1. StageWindowsServerServiceExe MUST refuse non-empty untrusted binDir or EnterpriseVPN without calling RestrictRuntimeDir.
	{
		root := t.TempDir()
		selfExe := filepath.Join(root, "src", "enterprise-vpn-server.exe")
		if err := os.MkdirAll(filepath.Dir(selfExe), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(selfExe, []byte("MZ-SERVER"), 0o700); err != nil {
			t.Fatal(err)
		}

		entRoot := filepath.Join(root, "EnterpriseVPN")
		binDir := filepath.Join(entRoot, "bin")
		dstExe := filepath.Join(binDir, "enterprise-vpn-server.exe")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		attackerFile := filepath.Join(binDir, "precreated.dat")
		if err := os.WriteFile(attackerFile, []byte("attacker"), 0o600); err != nil {
			t.Fatal(err)
		}

		windowsRootTrustIsAdminFn = func() bool { return true }
		verifyAdminOwnedWindowsFn = func(p string) error {
			if sameWindowsPath(p, binDir) {
				return &EnvironmentError{Message: "bin precreated by non-admin", Cause: ErrPermissionDenied}
			}
			return nil
		}
		recACL := &recordingServerACLManager{}
		err := StageWindowsServerServiceExe(selfExe, dstExe, recACL)
		if err == nil || !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("SECURITY VIOLATION: expected StageWindowsServerServiceExe ErrPermissionDenied on non-empty untrusted binDir, got %v", err)
		}
		if len(recACL.events) != 0 {
			t.Fatalf("SECURITY VIOLATION: ACL mutation must NEVER execute on untrusted precreated binDir: %v", recACL.events)
		}
		if _, statErr := os.Stat(dstExe); !os.IsNotExist(statErr) {
			t.Fatalf("expected dstExe not staged after abort, err=%v", statErr)
		}

		// Removable empty untrusted binDir IS rebuilt cleanly before locking & staging.
		if err := os.Remove(attackerFile); err != nil {
			t.Fatal(err)
		}
		if err := StageWindowsServerServiceExe(selfExe, dstExe, recACL); err != nil {
			t.Fatalf("expected StageWindowsServerServiceExe to rebuild empty removable untrusted binDir: %v", err)
		}
		if got, rerr := os.ReadFile(dstExe); rerr != nil || string(got) != "MZ-SERVER" {
			t.Fatalf("expected staged server binary, got=%q err=%v", string(got), rerr)
		}
	}

	// 2. resolveTapctlForServerCleanupWindows MUST refuse non-admin pre-created EnterpriseVPN (non-empty)
	//    or handle-locked runtime dir without calling RestrictRuntimeDir, and when staging succeeds,
	//    writes tapctl.exe & vcruntime140.dll via AtomicWriteBytes (LockPrivateFile on .ovpn-*.tmp BEFORE rename).
	{
		fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindServer, "2.8.15.0", []bundled.SourceFile{
			{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("server-openvpn")},
			{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("verified-server-tapctl")},
			{RelPath: bundled.RelVCRuntimeDLL, Role: "engine", Data: []byte("verified-vcruntime")},
			{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
		})
		if err != nil {
			t.Fatal(err)
		}
		fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
		if err != nil {
			t.Fatal(err)
		}

		// 2a. Non-empty untrusted EnterpriseVPN -> must abort without calling RestrictRuntimeDir.
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		serverKeep := filepath.Join(entRoot, "server", "keep.json")
		if err := os.MkdirAll(filepath.Dir(serverKeep), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(serverKeep, []byte(`{"keep":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		recACL := &recordingServerACLManager{}
		gotTap, cleanup := resolveTapctlForServerCleanupWindows(nil, rtRoot, windowsRuntimeCleanupOpts{
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			bundleFn:          func() (*bundled.Bundle, error) { return fakeBundle, nil },
			acl:               recACL,
			verifyAdminOwner: func(p string) error {
				if sameWindowsPath(p, entRoot) {
					return errors.New("non-admin EnterpriseVPN")
				}
				return nil
			},
		})
		cleanup()
		if gotTap != "" {
			t.Fatalf("SECURITY VIOLATION: expected empty tapctl when EnterpriseVPN is non-admin non-empty, got %q", gotTap)
		}
		if len(recACL.events) != 0 {
			t.Fatalf("SECURITY VIOLATION: must NEVER call RestrictRuntimeDir on untrusted EnterpriseVPN: %v", recACL.events)
		}
		if _, err := os.Stat(serverKeep); err != nil {
			t.Fatalf("server data must remain intact: %v", err)
		}

		// 2b. Handle-locked untrusted runtime dir -> must abort without calling RestrictRuntimeDir(rtRoot).
		root2 := t.TempDir()
		entRoot2 := filepath.Join(root2, "EnterpriseVPN")
		rtRoot2 := filepath.Join(entRoot2, "runtime")
		if err := os.MkdirAll(rtRoot2, 0o700); err != nil {
			t.Fatal(err)
		}
		ptr, err := windows.UTF16PtrFromString(rtRoot2)
		if err != nil {
			t.Fatal(err)
		}
		h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if err != nil {
			t.Fatalf("CreateFile rtRoot2: %v", err)
		}
		defer windows.CloseHandle(h)

		recACL2 := &recordingServerACLManager{}
		gotTap2, cleanup2 := resolveTapctlForServerCleanupWindows(nil, rtRoot2, windowsRuntimeCleanupOpts{
			enterpriseRootDir: entRoot2,
			runtimeRootDir:    rtRoot2,
			bundleFn:          func() (*bundled.Bundle, error) { return fakeBundle, nil },
			acl:               recACL2,
			verifyAdminOwner: func(p string) error {
				if sameWindowsPath(p, rtRoot2) {
					return errors.New("non-admin runtime")
				}
				return nil
			},
		})
		cleanup2()
		if gotTap2 != "" {
			t.Fatalf("SECURITY VIOLATION: expected empty tapctl when untrusted runtime is handle-locked, got %q", gotTap2)
		}
		if len(recACL2.events) != 0 {
			t.Fatalf("SECURITY VIOLATION: must NEVER call RestrictRuntimeDir when untrusted runtime cannot be rebuilt: %v", recACL2.events)
		}

		// 2c. Successful staging uses AtomicWriteBytes (LockPrivateFile runs on EMPTY .ovpn-*.tmp temp files).
		root3 := t.TempDir()
		entRoot3 := filepath.Join(root3, "EnterpriseVPN")
		rtRoot3 := filepath.Join(entRoot3, "runtime")
		lockedTempEmptyFiles := 0
		recACL3 := &recordingServerACLManager{
			lockPrivateFile: func(file string) error {
				base := filepath.Base(file)
				info, serr := os.Stat(file)
				if serr == nil && strings.HasPrefix(base, ".ovpn-") && strings.HasSuffix(base, ".tmp") && info.Size() == 0 {
					lockedTempEmptyFiles++
				}
				return nil
			},
		}
		gotTap3, cleanup3 := resolveTapctlForServerCleanupWindows(nil, rtRoot3, windowsRuntimeCleanupOpts{
			enterpriseRootDir: entRoot3,
			runtimeRootDir:    rtRoot3,
			bundleFn:          func() (*bundled.Bundle, error) { return fakeBundle, nil },
			acl:               recACL3,
			verifyAdminOwner:  func(string) error { return nil },
		})
		defer cleanup3()
		if gotTap3 == "" {
			t.Fatal("expected ephemeral staging to succeed")
		}
		if lockedTempEmptyFiles != 2 {
			t.Fatalf("SECURITY VIOLATION: expected LockPrivateFile invoked on 2 empty AtomicWriteBytes temp files (vcruntime140.dll + tapctl.exe), got %d (events=%v)", lockedTempEmptyFiles, recACL3.events)
		}
	}
}

func TestWindowsCleanupBinTempSweepAndExplicitOpenVPNDir(t *testing.T) {
	t.Parallel()

	// 1. Cleanup sweeps dead-PID .bak-* / .ovpn-*.tmp, removes managed runtime & empty EnterpriseVPN root,
	//    and never invokes pnputil /delete-driver.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		fpDir := filepath.Join(rtRoot, "0123456789abcdef")
		if err := os.MkdirAll(fpDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := WriteManagedRuntimeMarker(fpDir, "0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
		binDir := filepath.Join(entRoot, "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		deadBak := filepath.Join(binDir, "enterprise-vpn-server.exe.bak-999991-dead")
		ovpnTmp := filepath.Join(binDir, ".ovpn-123456.tmp")
		for _, f := range []string{deadBak, ovpnTmp} {
			if err := os.WriteFile(f, []byte("tmp"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		pnputilCalled := false
		_, err := cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			runCmd: func(exe string, args ...string) ([]byte, error) {
				if strings.Contains(strings.ToLower(filepath.Base(exe)), "pnputil") || strings.Contains(strings.Join(args, " "), "/delete-driver") {
					pnputilCalled = true
				}
				return nil, nil
			},
			bundleFn: func() (*bundled.Bundle, error) { return nil, errors.New("no-bundle-needed") },
		})
		if err != nil {
			t.Fatalf("cleanupBundledServerRuntimeWindows failed: %v", err)
		}
		if pnputilCalled {
			t.Fatal("uninstall MUST NOT invoke pnputil /delete-driver")
		}
		for _, gone := range []string{deadBak, ovpnTmp, rtRoot, binDir, entRoot} {
			if _, err := os.Lstat(gone); !os.IsNotExist(err) {
				t.Fatalf("expected %s cleaned up on uninstall, stat err=%v", gone, err)
			}
		}
	}

	// 2. sweepRetiredWindowsBinarySiblings preserves live-PID .bak-* while sweeping dead-PID .bak-* and .ovpn-*.tmp.
	{
		binDir := t.TempDir()
		deadBak := filepath.Join(binDir, "enterprise-vpn-server.exe.bak-999991-dead")
		liveBak := filepath.Join(binDir, fmt.Sprintf("enterprise-vpn-server.exe.bak-%d-live", os.Getpid()))
		ovpnTmp := filepath.Join(binDir, ".ovpn-abcdef.tmp")
		keepBin := filepath.Join(binDir, "enterprise-vpn-server.exe")
		for _, f := range []string{deadBak, liveBak, ovpnTmp, keepBin} {
			if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sweepRetiredWindowsBinarySiblings(binDir, "")
		for _, gone := range []string{deadBak, ovpnTmp} {
			if _, err := os.Lstat(gone); !os.IsNotExist(err) {
				t.Fatalf("expected %s swept, stat err=%v", gone, err)
			}
		}
		for _, kept := range []string{liveBak, keepBin} {
			if _, err := os.Lstat(kept); err != nil {
				t.Fatalf("expected %s preserved: %v", kept, err)
			}
		}
	}

	// 3. Explicit --openvpn-dir deploy + uninstall cleans managed dir cleanly without creating unused runtime\ dirs or calling pnputil /delete-driver.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		explicitOvpnDir := filepath.Join(root, "custom-openvpn-dir")

		_, err := deployBundledServerRuntimeWithDeps(explicitOvpnDir, &NoopACLManager{}, windowsServerDeployDeps{
			isAdmin:           func() bool { return true },
			svcCtl:            &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir: entRoot,
			runtimeRootDir:    rtRoot,
			installDriver:     func(string) (string, error) { return "driver ok", nil },
			ensureAdapter:     func(string, string) (string, error) { return "adapter ok", nil },
		})
		if err != nil {
			t.Fatalf("deployBundledServerRuntimeWithDeps(explicit) failed: %v", err)
		}
		pnputilCalled := false
		_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			openVPNDir:         explicitOvpnDir,
			explicitOpenVPNDir: true,
			runCmd: func(exe string, args ...string) ([]byte, error) {
				if strings.Contains(strings.ToLower(filepath.Base(exe)), "pnputil") {
					pnputilCalled = true
				}
				return nil, nil
			},
			bundleFn: func() (*bundled.Bundle, error) { return nil, errors.New("no-bundle") },
		})
		if err != nil {
			t.Fatalf("cleanupBundledServerRuntimeWindows(explicit) failed: %v", err)
		}
		if pnputilCalled {
			t.Fatal("explicit --openvpn-dir uninstall MUST NOT call pnputil")
		}
		if _, err := os.Lstat(explicitOvpnDir); !os.IsNotExist(err) {
			t.Fatalf("expected explicit managed dir %s cleaned up, stat err=%v", explicitOvpnDir, err)
		}
	}
}

func TestWindowsServer2016TAPFallbackAndDiagnostics(t *testing.T) {
	t.Parallel()

	// 1. OS build detection: Build < 19041 (Server 2016/2019, early Win10) -> tap-windows6; >= 19041 -> ovpn-dco.
	versionCases := []struct {
		name  string
		major uint32
		build uint32
		want  WindowsDriverMode
	}{
		{"server2016", 10, 14393, WindowsDriverTAP},
		{"server2016_highbits", 10, 0xF0000000 | 14393, WindowsDriverTAP},
		{"server2019", 10, 17763, WindowsDriverTAP},
		{"win10_1909", 10, 18363, WindowsDriverTAP},
		{"win10_2004", 10, 19041, WindowsDriverDCO},
		{"server2022", 10, 20348, WindowsDriverDCO},
		{"win11_23h2", 10, 22631, WindowsDriverDCO},
		{"future_major", 11, 1000, WindowsDriverDCO},
	}
	for _, tc := range versionCases {
		if got := DetectWindowsDriverModeForVersion(tc.major, tc.build); got != tc.want {
			t.Errorf("DetectWindowsDriverModeForVersion(%s %d.%d) = %q, want %q", tc.name, tc.major, tc.build, got, tc.want)
		}
	}

	// 2. FormatWindowsCmdError must NEVER return empty string when stdout/stderr is blank.
	if got := FormatWindowsCmdError([]byte("  exact detail \r\n"), errors.New("ignored")); got != "exact detail" {
		t.Fatalf("FormatWindowsCmdError non-empty = %q", got)
	}
	if got := FormatWindowsCmdError(nil, context.DeadlineExceeded); !strings.Contains(got, "deadline") {
		t.Fatalf("FormatWindowsCmdError timeout = %q", got)
	}
	if got := FormatWindowsCmdError(nil, nil); got == "" {
		t.Fatal("FormatWindowsCmdError(nil, nil) must not be empty")
	}
	// Real ExitError with empty output.
	exitOut, exitErr := exec.Command("cmd.exe", "/c", "exit /b 42").CombinedOutput()
	if formatted := FormatWindowsCmdError(exitOut, exitErr); !strings.Contains(formatted, "0x2A") || !strings.Contains(formatted, "42") {
		t.Fatalf("FormatWindowsCmdError ExitError = %q, want hex 0x2A and decimal 42", formatted)
	}

	// 3. Server OpenVPN launch args append --disable-dco ONLY in TAP mode (keeping server.ovpn portable).
	dcoArgs := buildWindowsServerOpenVPNArgs(`C:\Data\server.ovpn`, "EnterpriseVPN-Server", WindowsDriverDCO)
	for _, a := range dcoArgs {
		if a == "--disable-dco" {
			t.Fatalf("DCO args must not contain --disable-dco: %v", dcoArgs)
		}
	}
	tapArgs := buildWindowsServerOpenVPNArgs(`C:\Data\server.ovpn`, "EnterpriseVPN-Server", WindowsDriverTAP)
	if len(tapArgs) != 5 || tapArgs[4] != "--disable-dco" {
		t.Fatalf("TAP args must append --disable-dco, got %v", tapArgs)
	}

	// 4. Positive Provider whitelist & exact key-value parsing in TAP mode (never collides with SparkLabs VPN, NordVPN, PIA, or custom_oemvista.inf).
	enumOut := `Microsoft PnP Utility

Published Name:     oem55.inf
Original Name:      oemvista.inf
Provider Name:      TAP-Windows Provider V9

Published Name:     oem56.inf
Original Name:      oemvista.inf
Provider Name:      SparkLabs VPN
Published Name:     oem58.inf
Original Name:      oemvista.inf
Provider Name:      NordVPN
Published Name:     oem59.inf
Original Name:      custom_oemvista.inf
Provider Name:      TAP-Windows Provider V9
Published Name:     oem60.inf
Original Name:      oemvista.inf
Provider Name:      OpenVPN, Inc.

Published Name:     oem57.inf
Original Name:      ovpn-dco.inf
Provider Name:      OpenVPN, Inc.
`
	if got := ParsePnputilDriverInfsForMode(enumOut, WindowsDriverTAP); !reflect.DeepEqual(got, []string{"oem55.inf", "oem60.inf"}) {
		t.Fatalf("ParsePnputilDriverInfsForMode(TAP) = %v, want [oem55.inf oem60.inf]", got)
	}
	if WindowsDriverTAP.MatchesAdapterDriver("visctap0901") {
		t.Fatal("TAP mode must NEVER match visctap0901 driver column")
	}

	// 5. CheckWindowsDriverInFileRepository rejects third-party OemVista.inf and accepts official TAP-Windows Provider V9.
	{
		fakeStore := filepath.Join(t.TempDir(), "FileRepository")
		thirdPartyDir := filepath.Join(fakeStore, "oemvista.inf_amd64_thirdparty")
		if err := os.MkdirAll(thirdPartyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(thirdPartyDir, "tap0901.sys"), []byte("sys"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(thirdPartyDir, "OemVista.inf"), []byte("[Strings]\nProvider = \"SparkLabs VPN\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if installed, readable := CheckWindowsDriverInFileRepository(WindowsDriverTAP, fakeStore); !readable || installed {
			t.Fatalf("expected third-party FileRepository OemVista.inf rejected, got installed=%v readable=%v", installed, readable)
		}

		tapDir := filepath.Join(fakeStore, "oemvista.inf_amd64_deadbeef")
		if err := os.MkdirAll(tapDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tapDir, "tap0901.sys"), []byte("sys"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tapDir, "OemVista.inf"), []byte("[Strings]\nProvider = \"TAP-Windows Provider V9\"\n[tap0901.NTamd64]\nroot\\tap0901\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if installed, readable := CheckWindowsDriverInFileRepository(WindowsDriverTAP, fakeStore); !readable || !installed {
			t.Fatalf("expected official TAP FileRepository package accepted, got installed=%v readable=%v", installed, readable)
		}
		if installed, readable := CheckWindowsDriverInFileRepository(WindowsDriverTAP, filepath.Join(t.TempDir(), "nonexistent-store")); readable || installed {
			t.Fatalf("expected missing DriverStore dir to report readable=false, got installed=%v readable=%v", installed, readable)
		}
	}

	// 6. Full TAP-mode server deploy + cleanup: installs driver-tap/OemVista.inf, creates root\tap0901 adapter,
	//    and cleanup removes adapter + runtime + empty EnterpriseVPN dir without invoking pnputil /delete-driver.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		var gotInf string
		var gotCreateArgs []string

		res, err := deployBundledServerRuntimeWithDeps("", &NoopACLManager{}, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			driverMode:         WindowsDriverTAP,
			verifyAdminOwner:   func(string) error { return nil },
			verifyAncestorDACL: func(string) error { return nil },
			installDriver: func(infPath string) (string, error) {
				gotInf = infPath
				return installWindowsDriver(infPath, WindowsDriverTAP, func(exe string, args ...string) ([]byte, error) {
					return []byte("Driver package added successfully."), nil
				})
			},
			ensureAdapter: func(tapctlExe, openvpnExe string) (string, error) {
				return ensureServerAdapterWindows(tapctlExe, openvpnExe, WindowsDriverTAP, func(exe string, args ...string) ([]byte, error) {
					if len(args) > 0 && args[0] == "create" {
						gotCreateArgs = append([]string(nil), args...)
						return []byte("{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Server\troot\\tap0901\n"), nil
					}
					return []byte(""), nil
				})
			},
		})
		if err != nil {
			t.Fatalf("deployBundledServerRuntimeWithDeps(TAP) failed: %v", err)
		}
		if !strings.HasSuffix(strings.ToLower(filepath.ToSlash(gotInf)), "/driver-tap/oemvista.inf") {
			t.Fatalf("expected driver-tap/OemVista.inf installed, got %q", gotInf)
		}
		wantCreate := []string{"create", "--hwid", `root\tap0901`, "--name", version.WindowsServerAdapterName}
		if !reflect.DeepEqual(gotCreateArgs, wantCreate) {
			t.Fatalf("tapctl create args = %v, want %v", gotCreateArgs, wantCreate)
		}
		if res.DriverVersion != bundled.BundledTapDriverVersion {
			t.Fatalf("DriverVersion = %q, want %q", res.DriverVersion, bundled.BundledTapDriverVersion)
		}

		var deletedGUID string
		pnputilCalled := false
		_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			verifyAdminOwner:   func(string) error { return nil },
			verifyAncestorDACL: func(string) error { return nil },
			runCmd: func(exe string, args ...string) ([]byte, error) {
				base := strings.ToLower(filepath.Base(exe))
				if strings.Contains(base, "pnputil") {
					pnputilCalled = true
				}
				if base == "tapctl.exe" {
					if len(args) == 1 && args[0] == "list" && deletedGUID == "" {
						return []byte("{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Server\troot\\tap0901\n"), nil
					}
					if len(args) == 2 && args[0] == "delete" {
						deletedGUID = args[1]
						return []byte("deleted"), nil
					}
				}
				return []byte(""), nil
			},
		})
		if err != nil {
			t.Fatalf("cleanup(TAP) failed: %v", err)
		}
		if deletedGUID != "{11111111-2222-3333-4444-555555555555}" {
			t.Fatalf("expected EnterpriseVPN-Server adapter deleted, got %q", deletedGUID)
		}
		if pnputilCalled {
			t.Fatal("server cleanup MUST NOT invoke pnputil to delete Windows DriverStore driver")
		}
		if _, statErr := os.Lstat(entRoot); !os.IsNotExist(statErr) {
			t.Fatalf("expected zero-residue EnterpriseVPN dir pruned, statErr=%v", statErr)
		}
	}

	// 7. Empty-output tapctl create failure surfaces non-empty diagnostic and rolls back runtime cleanly.
	{
		root := t.TempDir()
		entRoot := filepath.Join(root, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		_, err := deployBundledServerRuntimeWithDeps("", &NoopACLManager{}, windowsServerDeployDeps{
			isAdmin:            func() bool { return true },
			svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
			enterpriseRootDir:  entRoot,
			runtimeRootDir:     rtRoot,
			driverMode:         WindowsDriverTAP,
			verifyAdminOwner:   func(string) error { return nil },
			verifyAncestorDACL: func(string) error { return nil },
			installDriver:      func(string) (string, error) { return "driver ok", nil },
			ensureAdapter: func(tapctlExe, openvpnExe string) (string, error) {
				return ensureServerAdapterWindows(tapctlExe, openvpnExe, WindowsDriverTAP, func(exe string, args ...string) ([]byte, error) {
					if len(args) > 0 && args[0] == "create" {
						return nil, errors.New("simulated empty-stdout failure 0xE0000235")
					}
					return []byte(""), nil
				})
			},
		})
		if err == nil {
			t.Fatal("expected error when tapctl create fails")
		}
		if !strings.Contains(err.Error(), "simulated empty-stdout failure 0xE0000235") {
			t.Fatalf("error must include non-empty cause detail when stdout is blank, got: %v", err)
		}
		if _, statErr := os.Lstat(entRoot); !os.IsNotExist(statErr) {
			t.Fatalf("expected failed deploy to roll back runtime and prune empty EnterpriseVPN dir, statErr=%v", statErr)
		}
	}
}

func TestHasResidualServerManagedEnvWindows(t *testing.T) {
	origPD := resolveWindowsProgramDataDirFn
	origAlias := hasWindowsInterfaceAliasFn
	t.Cleanup(func() {
		resolveWindowsProgramDataDirFn = origPD
		hasWindowsInterfaceAliasFn = origAlias
	})

	fakePD := t.TempDir()
	resolveWindowsProgramDataDirFn = func() string { return fakePD }
	rtRoot := DefaultWindowsServerRuntimeRootDir()
	rtDir := filepath.Join(rtRoot, "0123456789abcdef")
	if err := os.MkdirAll(rtDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteManagedRuntimeMarker(rtDir, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}

	// Live NetCfg + PnP check: nonexistent alias and software loopback (not a NetCfg adapter) must return false,
	// while any currently present NetCfg adapter on the host must return true.
	if hasWindowsInterfaceAlias("EnterpriseVPN-Nonexistent-Adapter-Test") {
		t.Fatal("expected hasWindowsInterfaceAlias to return false for nonexistent alias")
	}
	if hasWindowsInterfaceAlias("Loopback Pseudo-Interface 1") {
		t.Fatal("expected hasWindowsInterfaceAlias to ignore non-NetCfg software loopback pseudo-interface")
	}
	if conns, err := listWindowsNetConnections(); err == nil {
		for _, c := range conns {
			if c.Name == "" || c.PnPInstanceID == "" {
				continue
			}
			if present, _, _ := queryWindowsPnPDevNode(c.PnPInstanceID); present {
				if !hasWindowsInterfaceAlias(c.Name) {
					t.Fatalf("expected hasWindowsInterfaceAlias(%q) to return true for present NetCfg adapter %s", c.Name, c.PnPInstanceID)
				}
				break
			}
		}
	}

	// 1. Standalone server residual runtime/marker without client -> true.
	hasWindowsInterfaceAliasFn = func(string) bool { return false }
	if !HasResidualServerManagedEnv(RuntimePaths{}) {
		t.Fatal("expected true when managed runtime & ownership marker exist without co-located client")
	}

	// 2. Co-located standalone desktop client adapter (EnterpriseVPN-Client) without server adapter -> false.
	hasWindowsInterfaceAliasFn = func(alias string) bool {
		return strings.EqualFold(alias, version.WindowsClientAdapterName)
	}
	if HasResidualServerManagedEnv(RuntimePaths{}) {
		t.Fatal("expected false when co-located desktop client owns shared runtime/driver and no server adapter remains")
	}

	// 3. Orphaned EnterpriseVPN-Server adapter even with co-located client -> true.
	hasWindowsInterfaceAliasFn = func(alias string) bool {
		return strings.EqualFold(alias, version.WindowsServerAdapterName) ||
			strings.EqualFold(alias, version.WindowsClientAdapterName)
	}
	if !HasResidualServerManagedEnv(RuntimePaths{}) {
		t.Fatal("expected true when orphaned EnterpriseVPN-Server adapter remains")
	}

	// 4. Explicit external --openvpn-dir (unmanaged) -> false; explicit managed dir outside rtRoot -> true.
	hasWindowsInterfaceAliasFn = func(string) bool { return false }
	extUnmanaged := t.TempDir()
	if HasResidualServerManagedEnv(RuntimePaths{OpenVPNDir: extUnmanaged, ExplicitOpenVPNDir: true}) {
		t.Fatal("expected false for explicit unmanaged external --openvpn-dir")
	}
	extManaged := t.TempDir()
	if err := WriteManagedRuntimeMarker(extManaged, "fedcba9876543210"); err != nil {
		t.Fatal(err)
	}
	if !HasResidualServerManagedEnv(RuntimePaths{OpenVPNDir: extManaged, ExplicitOpenVPNDir: true}) {
		t.Fatal("expected true for explicit managed --openvpn-dir outside default rtRoot")
	}
}

func TestInspectWindowsNetAdapterNetCfgAndPnP(t *testing.T) {
	// 1. Live Win32 NetCfg + CfgMgr32 checks.
	if disabled, known := CheckWindowsAdapterDisabled(""); known || disabled {
		t.Fatalf("empty alias should return (false, false), got (%v, %v)", disabled, known)
	}
	if disabled, known := CheckWindowsAdapterDisabled("EnterpriseVPN-Missing-Server-Adapter-Test"); !known || disabled {
		t.Fatalf("missing alias should return (false, true) from NetCfg/PnP, got disabled=%v known=%v", disabled, known)
	}
	if present, _, _ := queryWindowsPnPDevNode(`ROOT\NET\999999`); present {
		t.Fatal("nonexistent PnP instance ID ROOT\\NET\\999999 must not report present=true")
	}
	if st, err := InspectWindowsNetAdapter("EnterpriseVPN-Missing-Server-Adapter-Test"); err != nil || st.Present || st.Disabled {
		t.Fatalf("missing alias InspectWindowsNetAdapter = (%+v, %v), want empty/nil", st, err)
	}

	// 2. Deterministic state matrix: ghost/absent, phantom registry entry, phantom+live collision,
	//    driver-failed-load (CM_PROB_DRIVER_FAILED_LOAD=39), enabled (CM_PROB_NONE), disabled (CM_PROB_DISABLED=22),
	//    and NetCfg query failure.
	t.Run("deleted_ghost_absent_from_netcfg", func(t *testing.T) {
		st, err := inspectWindowsNetAdapterWith(
			version.WindowsServerAdapterName,
			func() ([]windowsNetConnEntry, error) { return nil, nil },
			func(string) (bool, uint32, uint32) {
				t.Fatal("queryDevNode should not be called when NetCfg has no matching alias")
				return false, 0, 0
			},
		)
		if err != nil || st.Present || st.Disabled {
			t.Fatalf("got (%+v, %v), want Present=false Disabled=false", st, err)
		}
	})

	t.Run("stale_phantom_connection_ignored", func(t *testing.T) {
		st, err := inspectWindowsNetAdapterWith(
			version.WindowsServerAdapterName,
			func() ([]windowsNetConnEntry, error) {
				return []windowsNetConnEntry{
					{GUID: "{OLD-PHANTOM}", Name: version.WindowsServerAdapterName, PnPInstanceID: `ROOT\NET\0099`},
				}, nil
			},
			func(string) (bool, uint32, uint32) { return false, 0, 0 },
		)
		if err != nil || st.Present || st.Disabled {
			t.Fatalf("stale phantom connection must be ignored, got (%+v, %v)", st, err)
		}
	})

	t.Run("skips_phantom_and_finds_live_adapter_with_same_name", func(t *testing.T) {
		st, err := inspectWindowsNetAdapterWith(
			version.WindowsServerAdapterName,
			func() ([]windowsNetConnEntry, error) {
				return []windowsNetConnEntry{
					{GUID: "{OLD-PHANTOM}", Name: version.WindowsServerAdapterName, PnPInstanceID: `ROOT\NET\0001`},
					{GUID: "{NEW-LIVE}", Name: version.WindowsServerAdapterName, PnPInstanceID: `ROOT\NET\0002`},
				}, nil
			},
			func(pnp string) (bool, uint32, uint32) {
				if pnp == `ROOT\NET\0002` {
					return true, cmDNHasProblem, cmProbDisabled
				}
				return false, 0, 0
			},
		)
		if err != nil || !st.Present || !st.Disabled || st.GUID != "{NEW-LIVE}" {
			t.Fatalf("expected live disabled {NEW-LIVE}, got (%+v, %v)", st, err)
		}
	})

	t.Run("driver_failed_load_is_not_treated_as_disabled", func(t *testing.T) {
		const cmProbDriverFailedLoad = 39
		st, err := inspectWindowsNetAdapterWith(
			version.WindowsServerAdapterName,
			func() ([]windowsNetConnEntry, error) {
				return []windowsNetConnEntry{
					{GUID: "{BROKEN-DCO}", Name: version.WindowsServerAdapterName, PnPInstanceID: `ROOT\NET\0004`},
				}, nil
			},
			func(string) (bool, uint32, uint32) { return true, cmDNHasProblem, cmProbDriverFailedLoad },
		)
		if err != nil || !st.Present || st.Disabled {
			t.Fatalf("CM_PROB_DRIVER_FAILED_LOAD must report Present=true Disabled=false, got (%+v, %v)", st, err)
		}
	})

	t.Run("enabled_present_adapter_not_disabled", func(t *testing.T) {
		st, err := inspectWindowsNetAdapterWith(
			version.WindowsServerAdapterName,
			func() ([]windowsNetConnEntry, error) {
				return []windowsNetConnEntry{
					{GUID: "{LIVE-OK}", Name: version.WindowsServerAdapterName, PnPInstanceID: `ROOT\NET\0005`},
				}, nil
			},
			func(string) (bool, uint32, uint32) { return true, 0x180200b, 0 },
		)
		if err != nil || !st.Present || st.Disabled {
			t.Fatalf("enabled adapter must report Present=true Disabled=false, got (%+v, %v)", st, err)
		}
	})

	t.Run("netcfg_query_error_propagates", func(t *testing.T) {
		_, err := inspectWindowsNetAdapterWith(
			version.WindowsServerAdapterName,
			func() ([]windowsNetConnEntry, error) { return nil, errors.New("registry denied") },
			func(string) (bool, uint32, uint32) { return false, 0, 0 },
		)
		if err == nil {
			t.Fatal("expected NetCfg query error to propagate")
		}
	})
}

func TestEnsureServerAdapterWindowsReenablesDisabledAdapter(t *testing.T) {
	origCheck := checkWindowsServerAdapterDisabledFn
	t.Cleanup(func() {
		checkWindowsServerAdapterDisabledFn = origCheck
	})

	dir := t.TempDir()
	tapctlExe := filepath.Join(dir, "tapctl.exe")
	ovpnExe := filepath.Join(dir, "openvpn.exe")
	_ = os.WriteFile(tapctlExe, []byte("stub"), 0o600)
	_ = os.WriteFile(ovpnExe, []byte("stub"), 0o600)

	// 1. Deleted/ghost adapter (absent from NetCfg/PnP, so CheckWindowsAdapterDisabled returns (false, true))
	//    must NEVER invoke netsh and must proceed cleanly to tapctl create.
	t.Run("absent_or_ghost_adapter_skips_netsh_and_creates", func(t *testing.T) {
		checkWindowsServerAdapterDisabledFn = func(string) (bool, bool) {
			return false, true
		}
		var sawNetsh, sawTapctlCreate bool
		msg, err := ensureServerAdapterWindows(tapctlExe, ovpnExe, WindowsDriverTAP, func(exe string, args ...string) ([]byte, error) {
			base := strings.ToLower(filepath.Base(exe))
			switch {
			case base == "netsh.exe":
				sawNetsh = true
				return []byte("没有可用的数据了。"), errors.New("exit status 1")
			case base == "tapctl.exe" && len(args) >= 5 && args[0] == "create" && args[2] == WindowsDriverTAP.HWID() && args[4] == version.WindowsServerAdapterName:
				sawTapctlCreate = true
				return []byte("{22222222-3333-4444-5555-666666666666}"), nil
			default:
				return []byte(""), nil
			}
		})
		if err != nil {
			t.Fatalf("ensureServerAdapterWindows failed: %v", err)
		}
		if sawNetsh {
			t.Fatal("must NOT invoke netsh when adapter is absent from NetCfg/PnP")
		}
		if !sawTapctlCreate {
			t.Fatal("expected tapctl create --hwid root\\tap0901 --name EnterpriseVPN-Server to be called")
		}
		if !strings.Contains(msg, "已创建服务端专属虚拟网卡") {
			t.Fatalf("unexpected create diagnostic message: %q", msg)
		}
	})

	// 2. Disabled EnterpriseVPN-Server adapter (both visible in tapctl list AND omitted from tapctl/show-adapters)
	//    is automatically re-enabled via netsh WITHOUT calling tapctl create.
	for _, tc := range []struct {
		name      string
		tapctlOut string
	}{
		{name: "visible_in_tapctl_list", tapctlOut: "{11111111-2222-3333-4444-555555555555}\tEnterpriseVPN-Server\ttap-windows6\n"},
		{name: "hidden_when_disabled", tapctlOut: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkWindowsServerAdapterDisabledFn = func(alias string) (bool, bool) {
				return strings.EqualFold(alias, version.WindowsServerAdapterName), true
			}
			var sawNetshEnable, sawTapctlCreate bool
			msg, err := ensureServerAdapterWindows(tapctlExe, ovpnExe, WindowsDriverTAP, func(exe string, args ...string) ([]byte, error) {
				base := strings.ToLower(filepath.Base(exe))
				switch {
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					return []byte(tc.tapctlOut), nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
					sawTapctlCreate = true
					return []byte("should not create duplicate"), nil
				case base == "netsh.exe" && len(args) >= 5 && args[0] == "interface" && args[1] == "set":
					if args[3] == "name="+version.WindowsServerAdapterName && args[4] == "admin=enabled" {
						sawNetshEnable = true
					}
					return []byte("Ok."), nil
				default:
					return []byte(""), nil
				}
			})
			if err != nil {
				t.Fatalf("ensureServerAdapterWindows failed: %v", err)
			}
			if !sawNetshEnable {
				t.Fatal("expected netsh interface set interface name=EnterpriseVPN-Server admin=enabled to be called")
			}
			if sawTapctlCreate {
				t.Fatal("must NOT call tapctl create when EnterpriseVPN-Server already exists in disabled state")
			}
			if !strings.Contains(msg, "已自动重新启用") {
				t.Fatalf("expected re-enabled diagnostic message, got %q", msg)
			}
		})
	}

	// 3. Re-enable failure must propagate error and must NOT fall through to tapctl create.
	t.Run("reenable_failure_propagates_without_duplicate_create", func(t *testing.T) {
		checkWindowsServerAdapterDisabledFn = func(alias string) (bool, bool) {
			return strings.EqualFold(alias, version.WindowsServerAdapterName), true
		}
		var sawTapctlCreate bool
		_, err := ensureServerAdapterWindows(tapctlExe, ovpnExe, WindowsDriverTAP, func(exe string, args ...string) ([]byte, error) {
			base := strings.ToLower(filepath.Base(exe))
			switch {
			case base == "tapctl.exe" && len(args) > 0 && args[0] == "create":
				sawTapctlCreate = true
				return []byte("duplicate"), nil
			case base == "netsh.exe":
				return []byte("Access is denied."), errors.New("exit status 1")
			default:
				return []byte(""), nil
			}
		})
		if err == nil || !strings.Contains(err.Error(), "自动启用失败") {
			t.Fatalf("expected re-enable failure error, got %v", err)
		}
		if sawTapctlCreate {
			t.Fatal("must NOT fall through to tapctl create when netsh re-enable fails")
		}
	})
}

func TestHasManagedRuntimeMarkerContentAndOwnershipHardening(t *testing.T) {
	t.Parallel()

	// 1. Empty or forged marker files without structured EnterpriseVPN header must be rejected.
	for _, badContent := range []string{
		"",
		"decoy\n",
		"managed_by=EnterpriseVPN\n",
		"managed_by=Other\nfingerprint=0123456789abcdef\n",
		"managed_by=EnterpriseVPN\nfingerprint=\n",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ManagedRuntimeMarkerFile), []byte(badContent), 0o644); err != nil {
			t.Fatal(err)
		}
		if HasManagedRuntimeMarker(dir) {
			t.Fatalf("expected HasManagedRuntimeMarker to reject malformed marker %q", badContent)
		}
	}

	// 2. Valid structured marker passes format check.
	validDir := t.TempDir()
	if err := WriteManagedRuntimeMarker(validDir, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if !HasManagedRuntimeMarker(validDir) {
		t.Fatal("expected HasManagedRuntimeMarker to accept genuine marker")
	}

	// 3. Even with a syntactically valid marker, custom non-empty directory failing admin ownership
	//    must be rejected BEFORE stopping any running service.
	spoofDir := t.TempDir()
	if err := WriteManagedRuntimeMarker(spoofDir, "0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(spoofDir, "victim.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	svcCtl := &mockSvcCtlWithFailStart{state: domain.ServiceRunning}
	_, err := deployBundledServerRuntimeWithDeps(spoofDir, &NoopACLManager{}, windowsServerDeployDeps{
		isAdmin: func() bool { return true },
		svcCtl:  svcCtl,
		verifyAdminOwner: func(target string) error {
			return &EnvironmentError{Message: "untrusted owner", Cause: ErrPermissionDenied}
		},
		installDriver: func(string) (string, error) { return "ok", nil },
		ensureAdapter: func(string, string) (string, error) { return "ok", nil },
	})
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for untrusted-owner custom dir with planted marker, got %v", err)
	}
	if svcCtl.stopCount != 0 {
		t.Fatalf("must NOT stop running service when rejecting untrusted custom target, stopCount=%d", svcCtl.stopCount)
	}
	if got, rerr := os.ReadFile(filepath.Join(spoofDir, "victim.txt")); rerr != nil || string(got) != "keep" {
		t.Fatalf("victim file must remain intact, got=%q err=%v", string(got), rerr)
	}
}

func TestWindowsRuntimeReuseRejectsRogueDLLAndBrandRootProtectsRuntime(t *testing.T) {
	t.Parallel()

	// 1. A rogue unmanifested DLL (e.g. version.dll) placed inside an otherwise valid runtime
	//    directory MUST cause verifyWindowsRuntimeNoExtraFiles / verifyWindowsRuntimeDirWithOwner
	//    to fail so deploy rebuilds cleanly instead of reusing a DLL-hijacked directory.
	b, err := serverrt.Runtime()
	if err != nil {
		t.Fatalf("serverrt.Runtime: %v", err)
	}
	dir := filepath.Join(t.TempDir(), "rt")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExtractBundledServerRuntime(dir); err != nil {
		t.Fatalf("ExtractBundledServerRuntime: %v", err)
	}
	if err := WriteManagedRuntimeMarker(dir, b.Fingerprint()); err != nil {
		t.Fatal(err)
	}
	if !verifyWindowsRuntimeNoExtraFiles(dir, b.Manifest()) {
		t.Fatal("expected clean extracted runtime dir to pass verifyWindowsRuntimeNoExtraFiles")
	}
	rogueDLL := filepath.Join(dir, "bin", "version.dll")
	if err := os.WriteFile(rogueDLL, []byte("malicious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if verifyWindowsRuntimeNoExtraFiles(dir, b.Manifest()) {
		t.Fatal("verifyWindowsRuntimeNoExtraFiles MUST reject unmanifested bin/version.dll")
	}
	if verifyWindowsRuntimeDirWithOwner(dir, b, nil) {
		t.Fatal("verifyWindowsRuntimeDirWithOwner MUST reject runtime dir containing bin/version.dll")
	}

	// 2. EnsureTrustedWindowsRuntimeParents MUST NOT delete an admin-owned rtRoot when
	//    enterpriseRoot is non-admin, and MUST abort (not delete) on transient verifyOwner errors.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "EnterpriseVPN")
		rtRoot := filepath.Join(entRoot, "runtime")
		sentinel := filepath.Join(rtRoot, "keep.txt")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sentinel, []byte("shared-rt"), 0o600); err != nil {
			t.Fatal(err)
		}
		// 2a. Non-admin enterpriseRoot + admin-owned rtRoot -> MUST fail closed and preserve rtRoot.
		noopAncDACL := func(string) error { return nil }
		_, err := ensureTrustedWindowsRuntimeParents(entRoot, rtRoot, true, &NoopACLManager{}, func(target string) error {
			if sameWindowsPath(target, entRoot) {
				return &EnvironmentError{Message: "non-admin", Cause: ErrPermissionDenied}
			}
			return nil
		}, noopAncDACL)
		if !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied preserving admin-owned rtRoot, got %v", err)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("admin-owned rtRoot sentinel deleted! err=%v", statErr)
		}

		// 2b. Transient non-permission error on enterpriseRoot -> MUST abort without deleting enterpriseRoot.
		transientErr := errors.New("sharing violation")
		_, err = ensureTrustedWindowsRuntimeParents(entRoot, rtRoot, true, &NoopACLManager{}, func(target string) error {
			if sameWindowsPath(target, entRoot) {
				return transientErr
			}
			if sameWindowsPath(target, rtRoot) {
				return &EnvironmentError{Message: "non-admin", Cause: ErrPermissionDenied}
			}
			return nil
		}, noopAncDACL)
		if !errors.Is(err, transientErr) {
			t.Fatalf("expected transient error propagated without deleting brand root, got %v", err)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("brand root deleted on transient error! err=%v", statErr)
		}

		// 2b-rt. Transient non-permission error on rtRoot -> MUST abort without deleting shared rtRoot!
		_, err = ensureTrustedWindowsRuntimeParents(entRoot, rtRoot, true, &NoopACLManager{}, func(target string) error {
			if sameWindowsPath(target, rtRoot) {
				return transientErr
			}
			return nil
		}, noopAncDACL)
		if !errors.Is(err, transientErr) {
			t.Fatalf("expected transient error on rtRoot propagated without deleting shared rtRoot, got %v", err)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("shared rtRoot sentinel deleted on transient error! err=%v", statErr)
		}

		// 2b-rt-child. Non-admin rtRoot containing admin-owned child -> MUST refuse removal and preserve sentinel!
		_, err = ensureTrustedWindowsRuntimeParents(entRoot, rtRoot, true, &NoopACLManager{}, func(target string) error {
			if sameWindowsPath(target, rtRoot) {
				return &EnvironmentError{Message: "non-admin rtRoot", Cause: ErrPermissionDenied}
			}
			return nil
		}, noopAncDACL)
		if !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied when non-admin rtRoot has admin-owned child, got %v", err)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("admin-owned child under rtRoot deleted! err=%v", statErr)
		}

		// 2c. Ancestor check: non-admin parent strictly above enterpriseRoot -> MUST abort without deleting anything.
		parentOfEnt := filepath.Dir(entRoot)
		_, err = ensureTrustedWindowsRuntimeParents(entRoot, rtRoot, true, &NoopACLManager{}, func(target string) error {
			if sameWindowsPath(target, parentOfEnt) {
				return &EnvironmentError{Message: "non-admin ancestor", Cause: ErrPermissionDenied}
			}
			return nil
		}, noopAncDACL)
		if !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied for untrusted ancestor %q, got %v", parentOfEnt, err)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("brand root deleted when ancestor untrusted! err=%v", statErr)
		}

		// 2d. Ancestor DACL check: ancestor granting non-admin DELETE/FILE_DELETE_CHILD -> MUST abort without deleting anything.
		_, err = ensureTrustedWindowsRuntimeParents(entRoot, rtRoot, true, &NoopACLManager{}, func(string) error { return nil }, func(target string) error {
			if sameWindowsPath(target, parentOfEnt) {
				return &EnvironmentError{Message: "ancestor grants non-admin DELETE", Cause: ErrPermissionDenied}
			}
			return nil
		})
		if !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("expected ErrPermissionDenied for ancestor with non-admin delete ACE, got %v", err)
		}
		if _, statErr := os.Stat(sentinel); statErr != nil {
			t.Fatalf("brand root deleted when ancestor DACL untrusted! err=%v", statErr)
		}
	}

	// 3. VerifyWindowsPathNoNonAdminWriteACE rejects both standard Everyone:F ACE
	//    and ACCESS_ALLOWED_CALLBACK_ACE (XA) granting write access to Everyone.
	{
		d := t.TempDir()
		everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
		if err != nil {
			t.Fatal(err)
		}
		dacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(everyoneSID),
			},
		}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.SetNamedSecurityInfo(d, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
			t.Fatal(err)
		}
		if err := VerifyWindowsPathNoNonAdminWriteACE(d); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("VerifyWindowsPathNoNonAdminWriteACE must reject Everyone:F dir, got %v", err)
		}

		// Apply ACCESS_ALLOWED_CALLBACK_ACE (SDDL XA) granting write to Everyone (WD),
		// with read-only access for Authenticated Users (AU) so non-elevated tests can read the DACL
		// and restore owner full access on cleanup.
		cbDir := t.TempDir()
		cbSD, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;FR;;;AU)(XA;OICI;FA;;;WD;(WIN://SYSAPPID Contains \"*\"))")
		if err != nil {
			t.Fatalf("SecurityDescriptorFromString(XA): %v", err)
		}
		cbDACL, _, err := cbSD.DACL()
		if err != nil || cbDACL == nil {
			t.Fatalf("extract callback DACL: err=%v", err)
		}
		if err := windows.SetNamedSecurityInfo(cbDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, cbDACL, nil); err != nil {
			t.Fatalf("SetNamedSecurityInfo(callback DACL): %v", err)
		}
		t.Cleanup(func() {
			if restoreSD, rerr := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)"); rerr == nil && restoreSD != nil {
				if rd, _, derr := restoreSD.DACL(); derr == nil && rd != nil {
					_ = windows.SetNamedSecurityInfo(cbDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, rd, nil)
				}
			}
		})
		if err := VerifyWindowsPathNoNonAdminWriteACE(cbDir); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("VerifyWindowsPathNoNonAdminWriteACE must reject ACCESS_ALLOWED_CALLBACK_ACE (XA), got %v", err)
		}
	}
}

func TestResolveWindowsSystemDirsIgnoreEnvVars(t *testing.T) {
	// ResolveWindowsProgramDataDir & ResolveWindowsSystemRootDir must ignore poisoned env vars.
	fakePD := filepath.Join(t.TempDir(), "poison-programdata")
	fakeSR := filepath.Join(t.TempDir(), "poison-sysroot")
	t.Setenv("ProgramData", fakePD)
	t.Setenv("SystemRoot", fakeSR)
	gotPD := ResolveWindowsProgramDataDir()
	gotSR := ResolveWindowsSystemRootDir()
	if sameWindowsPath(gotPD, fakePD) || !filepath.IsAbs(gotPD) {
		t.Fatalf("ResolveWindowsProgramDataDir trusted poisoned ProgramData env var: got %q", gotPD)
	}
	if sameWindowsPath(gotSR, fakeSR) || !filepath.IsAbs(gotSR) {
		t.Fatalf("ResolveWindowsSystemRootDir trusted poisoned SystemRoot env var: got %q", gotSR)
	}
}

func TestWindowsAncestorDACLTrustedInstallerAndExternalBinDLLValidation(t *testing.T) {
	// 1. Live NTFS check: default C:\ProgramData MUST pass VerifyWindowsAncestorNoNonAdminDeleteACE
	//    (Users only has FILE_ADD_SUBDIRECTORY / FILE_ADD_FILE, NOT DELETE/FILE_DELETE_CHILD/WRITE_DAC),
	//    while a directory granting Everyone DELETE or FILE_DELETE_CHILD MUST be rejected!
	if err := VerifyWindowsAncestorNoNonAdminDeleteACE(ResolveWindowsProgramDataDir()); err != nil {
		t.Fatalf("default ProgramData (%s) must pass VerifyWindowsAncestorNoNonAdminDeleteACE, got %v", ResolveWindowsProgramDataDir(), err)
	}
	{
		// Real NTFS DACL with actual FILE_DELETE_CHILD (0x00000040) for Everyone MUST be rejected,
		// whereas FILE_ADD_FILE|FILE_ADD_SUBDIRECTORY (0x00000006, matching C:\ProgramData) MUST pass!
		everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
		if err != nil {
			t.Fatal(err)
		}
		adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		if err != nil {
			t.Fatal(err)
		}
		systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		if err != nil {
			t.Fatal(err)
		}
		authUsersSID, err := windows.CreateWellKnownSid(windows.WinAuthenticatedUserSid)
		if err != nil {
			t.Fatal(err)
		}
		badAnc := t.TempDir()
		badDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
			{
				AccessPermissions: windows.GENERIC_ALL,
				AccessMode:        windows.GRANT_ACCESS,
				Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
					TrusteeValue: windows.TrusteeValueFromSID(adminSID),
				},
			},
			{
				AccessPermissions: windows.GENERIC_ALL,
				AccessMode:        windows.GRANT_ACCESS,
				Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
					TrusteeValue: windows.TrusteeValueFromSID(systemSID),
				},
			},
			{
				AccessPermissions: windows.FILE_GENERIC_READ,
				AccessMode:        windows.GRANT_ACCESS,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
					TrusteeValue: windows.TrusteeValueFromSID(authUsersSID),
				},
			},
			{
				AccessPermissions: 0x00000040, // FILE_DELETE_CHILD
				AccessMode:        windows.GRANT_ACCESS,
				Trustee: windows.TRUSTEE{
					TrusteeForm:  windows.TRUSTEE_IS_SID,
					TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
					TrusteeValue: windows.TrusteeValueFromSID(everyoneSID),
				},
			},
		}, nil)
		if err != nil {
			t.Fatalf("ACLFromEntries(FILE_DELETE_CHILD): %v", err)
		}
		if err := windows.SetNamedSecurityInfo(badAnc, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, badDACL, nil); err != nil {
			t.Fatalf("SetNamedSecurityInfo(FILE_DELETE_CHILD): %v", err)
		}
		t.Cleanup(func() {
			if restoreSD, rerr := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)"); rerr == nil && restoreSD != nil {
				if rd, _, derr := restoreSD.DACL(); derr == nil && rd != nil {
					_ = windows.SetNamedSecurityInfo(badAnc, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, rd, nil)
				}
			}
		})
		if err := VerifyWindowsAncestorNoNonAdminDeleteACE(badAnc); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("VerifyWindowsAncestorNoNonAdminDeleteACE must reject FILE_DELETE_CHILD (0x40) for Everyone, got %v", err)
		}
	}

	// 2. TrustedInstaller isolation: read-only owner check accepts TrustedInstaller,
	//    while write-DACL owner check MUST reject TrustedInstaller.
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	tiSID := windowsTrustedInstallerSID()
	if tiSID == nil {
		t.Fatal("expected TrustedInstaller SID initialized")
	}
	if !isTrustedWindowsAdminOwner(tiSID, adminSID, systemSID) {
		t.Fatal("read-only isTrustedWindowsAdminOwner must accept TrustedInstaller")
	}
	if isWritableWindowsAdminOwner(tiSID, adminSID, systemSID) {
		t.Fatal("write-DACL isWritableWindowsAdminOwner must reject TrustedInstaller")
	}
	if !isWindowsTrustedInstallerOwner(tiSID) || isWindowsTrustedInstallerOwner(adminSID) {
		t.Fatal("isWindowsTrustedInstallerOwner classification mismatch")
	}

	// 3. External OpenVPN binDir DLL tree check: untrusted/writable DLL inside binDir MUST reject external OpenVPN dir.
	origIsAdmin := windowsRootTrustIsAdminFn
	origVerify := verifyAdminOwnedWindowsFn
	origDACL := verifyWindowsPathNoNonAdminWriteACEFn
	origAncDACL := verifyWindowsAncestorNoNonAdminDeleteFn
	t.Cleanup(func() {
		windowsRootTrustIsAdminFn = origIsAdmin
		verifyAdminOwnedWindowsFn = origVerify
		verifyWindowsPathNoNonAdminWriteACEFn = origDACL
		verifyWindowsAncestorNoNonAdminDeleteFn = origAncDACL
	})
	extRoot := filepath.Join(t.TempDir(), "ExtOpenVPN")
	extBin := filepath.Join(extRoot, "bin")
	if err := os.MkdirAll(extBin, 0o700); err != nil {
		t.Fatal(err)
	}
	extOvpn := filepath.Join(extBin, "openvpn.exe")
	extDLL := filepath.Join(extBin, "libcrypto-3-x64.dll")
	if err := os.WriteFile(extOvpn, []byte("MZ-OVPN"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extDLL, []byte("MZ-DLL"), 0o700); err != nil {
		t.Fatal(err)
	}
	windowsRootTrustIsAdminFn = func() bool { return true }
	verifyWindowsAncestorNoNonAdminDeleteFn = func(string) error { return nil }
	verifyWindowsPathNoNonAdminWriteACEFn = func(string) error { return nil }
	verifyAdminOwnedWindowsFn = func(p string) error {
		if sameWindowsPath(p, extDLL) {
			return &EnvironmentError{Message: "non-admin DLL", Cause: ErrPermissionDenied}
		}
		return nil
	}
	if verifyResolvedOpenVPNDirAdminOwned(extRoot, extBin, extOvpn) {
		t.Fatal("verifyResolvedOpenVPNDirAdminOwned accepted non-admin DLL inside binDir")
	}
	verifyAdminOwnedWindowsFn = func(string) error { return nil }
	verifyWindowsPathNoNonAdminWriteACEFn = func(p string) error {
		if sameWindowsPath(p, extDLL) {
			return &EnvironmentError{Message: "writable DLL", Cause: ErrPermissionDenied}
		}
		return nil
	}
	if verifyResolvedOpenVPNDirAdminOwned(extRoot, extBin, extOvpn) {
		t.Fatal("verifyResolvedOpenVPNDirAdminOwned accepted non-admin-writable DLL inside binDir")
	}
	verifyWindowsPathNoNonAdminWriteACEFn = func(string) error { return nil }
	if !verifyResolvedOpenVPNDirAdminOwned(extRoot, extBin, extOvpn) {
		t.Fatal("expected clean external OpenVPN binDir with trusted DLL to pass")
	}
}

func TestTransientTargetErrorPreservesRuntimeAndExistingParentDACL(t *testing.T) {
	// 1. Transient non-permission error while verifying an existing runtime target MUST abort
	//    deployment WITHOUT deleting the existing runtime directory or its sentinel.
	bundle, err := serverrt.Runtime()
	if err != nil {
		t.Fatal(err)
	}
	fp := bundle.Fingerprint()
	root := t.TempDir()
	entRoot := filepath.Join(root, "EnterpriseVPN")
	rtRoot := filepath.Join(entRoot, "runtime")
	targetDir := filepath.Join(rtRoot, fp[:16])
	if _, _, err := ExtractBundledServerRuntime(targetDir); err != nil {
		t.Fatalf("ExtractBundledServerRuntime: %v", err)
	}
	if err := WriteManagedRuntimeMarker(targetDir, fp); err != nil {
		t.Fatalf("WriteManagedRuntimeMarker: %v", err)
	}
	sentinel := filepath.Join(targetDir, "keep-existing-runtime.txt")
	if err := os.WriteFile(sentinel, []byte("must-survive"), 0o600); err != nil {
		t.Fatal(err)
	}
	openvpnExe := filepath.Join(targetDir, filepath.FromSlash(bundled.RelOpenVPNExe))

	_, deployErr := deployBundledServerRuntimeWithDeps("", &recordingServerACLManager{}, windowsServerDeployDeps{
		isAdmin:            func() bool { return true },
		svcCtl:             &mockSvcCtlWithFailStart{state: domain.ServiceStopped},
		enterpriseRootDir:  entRoot,
		runtimeRootDir:     rtRoot,
		verifyAncestorDACL: func(string) error { return nil },
		verifyAdminOwner: func(target string) error {
			if sameWindowsPath(target, openvpnExe) {
				return errors.New("transient AV sharing violation")
			}
			return nil
		},
		installDriver: func(string) (string, error) { return "driver ok", nil },
		ensureAdapter: func(string, string) (string, error) { return "adapter ok", nil },
	})
	if deployErr == nil {
		t.Fatal("expected transient target verification error to abort deployment")
	}
	if got, err := os.ReadFile(sentinel); err != nil || string(got) != "must-survive" {
		t.Fatalf("existing runtime target was deleted on transient error: got=%q err=%v", string(got), err)
	}

	// 2. Pre-existing admin-owned external parent dir with non-admin DELETE/FILE_DELETE_CHILD ACE
	//    MUST be rejected by ensureTrustedWindowsSystemDirWithDeps.
	extParent := filepath.Join(t.TempDir(), "CustomAdminParent")
	extChild := filepath.Join(extParent, "vpn-data")
	if err := os.MkdirAll(extParent, 0o700); err != nil {
		t.Fatal(err)
	}
	err = ensureTrustedWindowsSystemDirWithDeps(
		extChild,
		false,
		func() bool { return true },
		func(string) error { return nil },
		func(dir string) error {
			if sameWindowsPath(dir, extParent) {
				return &EnvironmentError{Message: "non-admin FILE_DELETE_CHILD ACE on parent", Cause: ErrPermissionDenied}
			}
			return nil
		},
	)
	if err == nil || !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for admin-owned parent with non-admin DELETE ACE, got %v", err)
	}

	// 3. Volume root check: verifyTrustedWindowsAncestors MUST inspect the volume root (e.g. C:\ or D:\),
	//    and live VerifyWindowsAncestorNoNonAdminDeleteACE on C:\ must succeed cleanly (skipping IO-only ACEs).
	volRoot := filepath.VolumeName(extChild) + string(filepath.Separator)
	var sawVolRoot bool
	err = verifyTrustedWindowsAncestors(
		extChild,
		func(string) error { return nil },
		func(anc string) error {
			if sameWindowsPath(anc, volRoot) {
				sawVolRoot = true
				return &EnvironmentError{Message: "non-admin DELETE ACE on volume root", Cause: ErrPermissionDenied}
			}
			return nil
		},
	)
	if !sawVolRoot || !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected volume root %s checked and rejected, sawVolRoot=%v err=%v", volRoot, sawVolRoot, err)
	}
	if err := VerifyWindowsAncestorNoNonAdminDeleteACE(volRoot); err != nil {
		t.Fatalf("live VerifyWindowsAncestorNoNonAdminDeleteACE(%s) unexpectedly failed: %v", volRoot, err)
	}

	// 4. Direct-file & non-admin write-ACE defense on managed server directories:
	//    Note: use a path outside user profile by checking ensureManagedServerDirWindowsWithDeps with a
	//    non-profile dir or stubbing; here verify both permissive non-empty dir rejection and non-admin
	//    pre-dropped users.csv rejection via non-profile test root if writable, plus direct LockPrivateDirDirect check.
	//    Because t.TempDir() is under user profile on Windows, test the exact helper checks via fake root path
	//    and test LockPrivateDirDirect + validateDaemonServerOVPN directly.
	dataDir := filepath.Join(t.TempDir(), "server")
	cfgDir := filepath.Join(dataDir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	trustedExe := filepath.Join(t.TempDir(), "enterprise-vpn-server.exe")
	if err := os.WriteFile(trustedExe, []byte("MZ"), 0o700); err != nil {
		t.Fatal(err)
	}
	evilOVPN := strings.Join([]string{
		"port 1194",
		"proto udp",
		"script-security 2",
		`auth-user-pass-verify "` + filepath.ToSlash(filepath.Join(t.TempDir(), "evil.exe")) + ` auth-verify --data-dir ` + filepath.ToSlash(dataDir) + `" via-file`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(evilOVPN), 0o600); err != nil {
		t.Fatal(err)
	}
	paths := RuntimePaths{
		DataDir:    dataDir,
		ConfigDir:  cfgDir,
		ServiceExe: trustedExe,
	}
	if _, err := validateDaemonServerOVPN(paths); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected validateDaemonServerOVPN to reject unbound auth-verify exe, got %v", err)
	}

	goodOVPN := strings.Join([]string{
		"port 1194",
		"proto udp",
		"script-security 2",
		`auth-user-pass-verify "` + filepath.ToSlash(trustedExe) + ` auth-verify --data-dir ` + filepath.ToSlash(dataDir) + `" via-file`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(goodOVPN), 0o600); err != nil {
		t.Fatal(err)
	}
	gotAuthExe, err := validateDaemonServerOVPN(paths)
	if err != nil || !sameWindowsPath(gotAuthExe, trustedExe) {
		t.Fatalf("expected validateDaemonServerOVPN to accept bound trusted exe %s, got %q err=%v", trustedExe, gotAuthExe, err)
	}

	// 5. Direct-file and non-admin write-ACE defense on managed server directories:
	//    (a) Admin-owned non-empty directory carrying non-admin FILE_ADD_FILE/WRITE ACE -> rejected fail-closed!
	permDir := filepath.Join(t.TempDir(), "manual-datadir")
	if err := os.MkdirAll(permDir, 0o700); err != nil {
		t.Fatal(err)
	}
	preUsers := filepath.Join(permDir, "users.csv")
	if err := os.WriteFile(preUsers, []byte("attacker-injected\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = ensureManagedServerDirWindowsWithDeps(
		permDir,
		func() bool { return true },
		func(string) bool { return false },
		func(string) error { return nil },
		func(string) error { return nil },
		func(p string) error {
			if sameWindowsPath(p, permDir) {
				return &EnvironmentError{Message: "Users FILE_ADD_FILE ACE", Cause: ErrPermissionDenied}
			}
			return nil
		},
	)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected non-empty dir with non-admin write ACE rejected, got %v", err)
	}
	//    (b) Admin-owned protected directory containing a non-admin pre-dropped users.csv -> rejected fail-closed!
	_, err = ensureManagedServerDirWindowsWithDeps(
		permDir,
		func() bool { return true },
		func(string) bool { return false },
		func(p string) error {
			if sameWindowsPath(p, preUsers) {
				return &EnvironmentError{Message: "non-admin direct file users.csv", Cause: ErrPermissionDenied}
			}
			return nil
		},
		func(string) error { return nil },
		func(string) error { return nil },
	)
	if !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected non-admin direct file users.csv rejected, got %v", err)
	}
	//    (c) Clean admin-owned protected directory with admin-owned users.csv -> accepted!
	gotDir, err := ensureManagedServerDirWindowsWithDeps(
		permDir,
		func() bool { return true },
		func(string) bool { return false },
		func(string) error { return nil },
		func(string) error { return nil },
		func(string) error { return nil },
	)
	if err != nil || !sameWindowsPath(gotDir, permDir) {
		t.Fatalf("expected clean managed server dir accepted, got %q err=%v", gotDir, err)
	}
}

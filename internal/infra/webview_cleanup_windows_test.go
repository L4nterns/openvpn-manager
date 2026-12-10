//go:build windows

package infra

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestWebViewCleanupPreservesLiveSiblingAndSweepsDeadAndExtra(t *testing.T) {
	localApp := t.TempDir()
	t.Setenv("LOCALAPPDATA", localApp)

	origAlive := windowsProcessAliveFn
	origBackoffs := webViewCleanupBackoffs
	defer func() {
		windowsProcessAliveFn = origAlive
		webViewCleanupBackoffs = origBackoffs
	}()
	webViewCleanupBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	const (
		liveSiblingPID = 881001
		deadSiblingPID = 881002
	)
	selfPID := os.Getpid()
	windowsProcessAliveFn = func(pid int) bool {
		return pid == liveSiblingPID || pid == selfPID
	}

	brandDir := filepath.Join(localApp, "EnterpriseVPN")
	leafDir := filepath.Join(brandDir, "webview2-client")
	vaultDir := filepath.Join(brandDir, "client")
	vaultFile := filepath.Join(vaultDir, "vault.dat")

	liveRun := filepath.Join(leafDir, fmt.Sprintf("run-%d-live1111", liveSiblingPID))
	deadRun := filepath.Join(leafDir, fmt.Sprintf("run-%d-dead2222", deadSiblingPID))
	selfRun := filepath.Join(leafDir, fmt.Sprintf("run-%d-self3333", selfPID))

	for _, d := range []string{vaultDir, liveRun, deadRun, selfRun} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	liveMarker := filepath.Join(liveRun, "profile.db")
	if err := os.WriteFile(liveMarker, []byte("active-session"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadRun, "stale.db"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(selfRun, "mine.db"), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultFile, []byte("vault-data"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Uninstall/exit cleanup removes caller's extraDir + dead sibling, while PRESERVING live sibling,
	// non-empty webview2-client, EnterpriseVPN, and client vault.
	steps := CleanupWindowsEnterpriseWebViewDirs("webview2-client", selfRun)
	for _, s := range steps {
		if strings.Contains(s, "重启后清理") {
			t.Fatalf("cleanup must never schedule reboot deletion: %v", steps)
		}
	}
	if _, err := os.Stat(selfRun); !os.IsNotExist(err) {
		t.Fatalf("expected caller extraDir %s removed, err=%v", selfRun, err)
	}
	if _, err := os.Stat(deadRun); !os.IsNotExist(err) {
		t.Fatalf("expected dead sibling %s removed, err=%v", deadRun, err)
	}
	if got, err := os.ReadFile(liveMarker); err != nil || string(got) != "active-session" {
		t.Fatalf("expected live sibling %s preserved intact, got=%q err=%v", liveMarker, string(got), err)
	}
	if _, err := os.Stat(leafDir); err != nil {
		t.Fatalf("expected non-empty webview2-client preserved, err=%v", err)
	}
	if _, err := os.Stat(brandDir); err != nil {
		t.Fatalf("expected non-empty EnterpriseVPN preserved, err=%v", err)
	}
	if got, err := os.ReadFile(vaultFile); err != nil || string(got) != "vault-data" {
		t.Fatalf("expected sibling client vault preserved, got=%q err=%v", string(got), err)
	}

	// 2. Passing the leaf container itself as extraDir MUST ALSO preserve the live sibling!
	_ = CleanupWindowsEnterpriseWebViewDirs("webview2-client", leafDir)
	if got, err := os.ReadFile(liveMarker); err != nil || string(got) != "active-session" {
		t.Fatalf("passing leafDir as extraDir must still preserve live sibling, got=%q err=%v", string(got), err)
	}

	// 3. Once live sibling exits, sweeping removes it and prunes empty webview2-client,
	// while still preserving EnterpriseVPN because client/ vault exists.
	windowsProcessAliveFn = func(pid int) bool { return false }
	_ = CleanupWindowsEnterpriseWebViewDirs("webview2-client", "")
	if _, err := os.Stat(liveRun); !os.IsNotExist(err) {
		t.Fatalf("expected now-dead sibling removed, err=%v", err)
	}
	if _, err := os.Stat(leafDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty webview2-client pruned, err=%v", err)
	}
	if _, err := os.Stat(brandDir); err != nil {
		t.Fatalf("expected EnterpriseVPN preserved while client/ vault remains, err=%v", err)
	}

	// 4. After client/ vault is removed, EnterpriseVPN is empty and gets pruned cleanly.
	if err := os.RemoveAll(vaultDir); err != nil {
		t.Fatal(err)
	}
	_ = CleanupWindowsEnterpriseWebViewDirs("webview2-client", "")
	if _, err := os.Stat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN pruned once all children are gone, err=%v", err)
	}
}

func TestWebViewSweepAndPruneHelperAndLockedFileSkip(t *testing.T) {
	localApp := t.TempDir()
	t.Setenv("LOCALAPPDATA", localApp)

	origAlive := windowsProcessAliveFn
	origBackoffs := webViewCleanupBackoffs
	defer func() {
		windowsProcessAliveFn = origAlive
		webViewCleanupBackoffs = origBackoffs
	}()
	webViewCleanupBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	const (
		livePID = 882001
		deadPID = 882002
	)
	windowsProcessAliveFn = func(pid int) bool { return pid == livePID }

	brandDir := filepath.Join(localApp, "EnterpriseVPN")
	leafDir := filepath.Join(brandDir, "webview2-console")
	liveRun := filepath.Join(leafDir, fmt.Sprintf("run-%d-liveaaaa", livePID))
	deadRun := filepath.Join(leafDir, fmt.Sprintf("run-%d-deadbbbb", deadPID))
	curRun := filepath.Join(leafDir, fmt.Sprintf("run-%d-currcccc", os.Getpid()))

	for _, d := range []string{liveRun, deadRun, curRun} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	lockedFile := filepath.Join(curRun, "busy.lock")
	unlockedFile := filepath.Join(curRun, "temp.dat")
	if err := os.WriteFile(lockedFile, []byte("lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unlockedFile, []byte("temp"), 0o600); err != nil {
		t.Fatal(err)
	}

	fPtr, err := windows.UTF16PtrFromString(lockedFile)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(fPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("lock handle failed: %v", err)
	}

	// Locked currentRunDir skips busy.lock cleanly without MoveFileEx reboot registration,
	// removes unlocked temp.dat, sweeps dead sibling, and preserves live sibling.
	steps := SweepAndPruneWindowsWebViewLeafDir(leafDir, curRun)
	for _, s := range steps {
		if strings.Contains(s, "重启后清理") {
			_ = windows.CloseHandle(h)
			t.Fatalf("unexpected reboot-delete message: %v", steps)
		}
	}
	if _, err := os.Stat(unlockedFile); !os.IsNotExist(err) {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected unlocked temp.dat removed, err=%v", err)
	}
	if _, err := os.Stat(lockedFile); err != nil {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected locked file skipped cleanly while locked, err=%v", err)
	}
	if _, err := os.Stat(deadRun); !os.IsNotExist(err) {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected deadRun removed, err=%v", err)
	}
	if _, err := os.Stat(liveRun); err != nil {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected liveRun preserved, err=%v", err)
	}

	// Release lock and mark live sibling exited: second sweep cleans curRun, liveRun, leafDir, and EnterpriseVPN.
	_ = windows.CloseHandle(h)
	windowsProcessAliveFn = func(pid int) bool { return false }
	_ = SweepAndPruneWindowsWebViewLeafDir(leafDir, curRun)
	if _, err := os.Stat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN pruned after lock released and sibling exited, err=%v", err)
	}
}

func createWindowsTestJunction(t *testing.T, linkPath, targetDir string) {
	t.Helper()
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", linkPath, targetDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("mklink /J %s -> %s failed: %v (%s)", linkPath, targetDir, err, string(out))
	}
}

func TestPrepareWindowsWebViewRunDirReparseGuardsAndACLLock(t *testing.T) {
	origAlive := windowsProcessAliveFn
	origLockDir := webViewLockDirFn
	defer func() {
		windowsProcessAliveFn = origAlive
		webViewLockDirFn = origLockDir
	}()
	windowsProcessAliveFn = func(int) bool { return false }

	// 1. PrepareWindowsWebViewRunDir MUST lock both managed runDir and custom override unconditionally
	//    (tightening inherited groups on both elevated and non-elevated runs).
	{
		localApp := t.TempDir()
		t.Setenv("LOCALAPPDATA", localApp)
		var lockedDirs []string
		webViewLockDirFn = func(dir string) error {
			lockedDirs = append(lockedDirs, dir)
			return nil
		}

		runDir, managed := PrepareWindowsWebViewRunDir("webview2-console", "")
		if !managed || runDir == "" {
			t.Fatalf("expected managed runDir when lock succeeds, got runDir=%q managed=%v", runDir, managed)
		}
		if len(lockedDirs) != 1 || !strings.EqualFold(filepath.Clean(lockedDirs[0]), filepath.Clean(runDir)) {
			t.Fatalf("expected webViewLockDirFn called on %q, got %v", runDir, lockedDirs)
		}

		// Override path must also be ACL-locked.
		lockedDirs = nil
		customDir := filepath.Join(t.TempDir(), "custom-wv")
		gotCustom, gotManaged := PrepareWindowsWebViewRunDir("webview2-console", customDir)
		if gotManaged || !strings.EqualFold(filepath.Clean(gotCustom), filepath.Clean(customDir)) {
			t.Fatalf("unexpected override result: dir=%q managed=%v", gotCustom, gotManaged)
		}
		if len(lockedDirs) != 1 || !strings.EqualFold(filepath.Clean(lockedDirs[0]), filepath.Clean(customDir)) {
			t.Fatalf("expected webViewLockDirFn called on override %q, got %v", customDir, lockedDirs)
		}
	}

	// 2. If browser ACL lock fails, PrepareWindowsWebViewRunDir must clean up runDir and abort ("", false).
	{
		localApp := t.TempDir()
		t.Setenv("LOCALAPPDATA", localApp)
		webViewLockDirFn = func(string) error {
			return errors.New("simulated browser dir lock failure")
		}

		runDir, managed := PrepareWindowsWebViewRunDir("webview2-console", "")
		if runDir != "" || managed {
			t.Fatalf("expected empty result when browser dir lock fails, got runDir=%q managed=%v", runDir, managed)
		}
		entries, _ := os.ReadDir(filepath.Join(localApp, "EnterpriseVPN", "webview2-console"))
		if len(entries) != 0 {
			t.Fatalf("expected failed runDir cleaned up, found %d leftover entries", len(entries))
		}
		customDir := filepath.Join(t.TempDir(), "custom-fail")
		if rd, m := PrepareWindowsWebViewRunDir("webview2-console", customDir); rd != "" || m {
			t.Fatalf("expected empty result when override dir lock fails, got rd=%q m=%v", rd, m)
		}
	}

	// 3. Reparse points (NTFS junctions) anywhere in ancestor chain or leafBase must cause abort without touching target.
	webViewLockDirFn = func(string) error { return nil }

	victimDir := filepath.Join(t.TempDir(), "victim-target")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(victimFile, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3a. Junction at %LOCALAPPDATA%\EnterpriseVPN.
	{
		localApp := t.TempDir()
		t.Setenv("LOCALAPPDATA", localApp)
		createWindowsTestJunction(t, filepath.Join(localApp, "EnterpriseVPN"), victimDir)
		if rd, m := PrepareWindowsWebViewRunDir("webview2-console", ""); rd != "" || m {
			t.Fatalf("expected junction EnterpriseVPN refused, got rd=%q m=%v", rd, m)
		}
	}

	// 3b. Junction at leafBase (%LOCALAPPDATA%\EnterpriseVPN\webview2-console).
	{
		localApp := t.TempDir()
		t.Setenv("LOCALAPPDATA", localApp)
		if err := os.MkdirAll(filepath.Join(localApp, "EnterpriseVPN"), 0o700); err != nil {
			t.Fatal(err)
		}
		createWindowsTestJunction(t, filepath.Join(localApp, "EnterpriseVPN", "webview2-console"), victimDir)
		if rd, m := PrepareWindowsWebViewRunDir("webview2-console", ""); rd != "" || m {
			t.Fatalf("expected junction leafBase refused, got rd=%q m=%v", rd, m)
		}
	}

	// 3c. Junction inside stale runDir subtree -> sweep must abort with ErrReparsePoint, refuse runDir, and preserve victim.
	{
		localApp := t.TempDir()
		t.Setenv("LOCALAPPDATA", localApp)
		staleRun := filepath.Join(localApp, "EnterpriseVPN", "webview2-console", "run-999991-deadbeef")
		if err := os.MkdirAll(staleRun, 0o700); err != nil {
			t.Fatal(err)
		}
		createWindowsTestJunction(t, filepath.Join(staleRun, "escape"), victimDir)
		if rd, m := PrepareWindowsWebViewRunDir("webview2-console", ""); rd != "" || m {
			t.Fatalf("expected poisoned stale subtree refused, got rd=%q m=%v", rd, m)
		}
	}

	// 3d. Junction at override path -> refused.
	{
		juncOverride := filepath.Join(t.TempDir(), "override-junc")
		createWindowsTestJunction(t, juncOverride, victimDir)
		if rd, m := PrepareWindowsWebViewRunDir("webview2-console", juncOverride); rd != "" || m {
			t.Fatalf("expected junction override refused, got rd=%q m=%v", rd, m)
		}
	}

	// Victim target file must remain 100% untouched across all junction attempts.
	if got, err := os.ReadFile(victimFile); err != nil || string(got) != "precious" {
		t.Fatalf("victim target file was modified or deleted! got=%q err=%v", string(got), err)
	}
}

func TestLockWindowsCurrentUserBrowserDirAndFileAllowsDeElevatedUser(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	runDir := filepath.Join(root, "run-1234-abcd")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := LockWindowsCurrentUserBrowserDir(runDir); err != nil {
		t.Fatalf("LockWindowsCurrentUserBrowserDir failed: %v", err)
	}

	// Inspect the actual NTFS DACL on disk: must be SE_DACL_PROTECTED (D:P),
	// grant SYSTEM, Administrators, and current user SID, and exclude Users/Everyone.
	sd, err := windows.GetNamedSecurityInfo(runDir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo(runDir) failed: %v", err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control() failed: %v", err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected SE_DACL_PROTECTED on locked WebView2 dir, SDDL=%s", sd.String())
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser failed: %v", err)
	}
	sddl := sd.String()
	for _, want := range []string{"D:P", ";BA)", ";SY)", ";" + tu.User.Sid.String() + ")"} {
		if !strings.Contains(sddl, want) {
			// When running literally as SYSTEM or Builtin Administrators, userSID equals SY or BA.
			if want == ";"+tu.User.Sid.String()+")" && (strings.Contains(sddl, ";SY)") || strings.Contains(sddl, ";BA)")) {
				continue
			}
			t.Fatalf("expected SDDL %q to contain %q", sddl, want)
		}
	}
	for _, forbid := range []string{";BU)", ";WD)", ";AU)"} {
		if strings.Contains(sddl, forbid) {
			t.Fatalf("locked WebView2 dir SDDL %q must not grant broad group %q", sddl, forbid)
		}
	}

	// De-elevated WebView2 child processes (running as current user without Administrators enabled)
	// must be able to create EBWebView and write files inside runDir.
	ebDir := filepath.Join(runDir, "EBWebView")
	if err := os.MkdirAll(ebDir, 0o700); err != nil {
		t.Fatalf("failed to create EBWebView inside locked runDir: %v", err)
	}
	stateFile := filepath.Join(ebDir, "Local State")
	if err := os.WriteFile(stateFile, []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatalf("failed to write EBWebView\\Local State inside locked runDir: %v", err)
	}
	if err := LockWindowsCurrentUserBrowserFile(stateFile); err != nil {
		t.Fatalf("LockWindowsCurrentUserBrowserFile failed: %v", err)
	}
	if raw, err := os.ReadFile(stateFile); err != nil || string(raw) != `{"ok":true}` {
		t.Fatalf("failed to read locked browser file: err=%v raw=%q", err, string(raw))
	}

	// Type mismatch & junction targets must be rejected.
	if err := LockWindowsCurrentUserBrowserDir(stateFile); err == nil {
		t.Fatal("expected LockWindowsCurrentUserBrowserDir to reject regular file")
	}
	if err := LockWindowsCurrentUserBrowserFile(runDir); err == nil {
		t.Fatal("expected LockWindowsCurrentUserBrowserFile to reject directory")
	}
	juncDir := filepath.Join(root, "junc-run")
	createWindowsTestJunction(t, juncDir, runDir)
	if err := LockWindowsCurrentUserBrowserDir(juncDir); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("expected ErrReparsePoint for junction dir, got %v", err)
	}
}

func TestLockWindowsCurrentUserBrowserObjectRejectsForeignOwnerWhenElevated(t *testing.T) {
	origAdminFn := aclWindowsIsAdminFn
	origReadOwnerFn := browserObjectReadOwnerFn
	t.Cleanup(func() {
		aclWindowsIsAdminFn = origAdminFn
		browserObjectReadOwnerFn = origReadOwnerFn
	})

	dir := filepath.Join(t.TempDir(), "custom-wv")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	guestSID, err := windows.CreateWellKnownSid(windows.WinBuiltinGuestsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Guests): %v", err)
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(Admins): %v", err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(System): %v", err)
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		t.Fatalf("GetTokenUser: %v", err)
	}

	aclWindowsIsAdminFn = func() bool { return true }

	// Foreign low-privilege owner (Guests) MUST be rejected with ErrPermissionDenied when elevated.
	browserObjectReadOwnerFn = func(windows.Handle) (*windows.SID, error) { return guestSID, nil }
	if err := LockWindowsCurrentUserBrowserDir(dir); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for foreign-owned browser dir when elevated, got %v", err)
	}

	// Administrators, SYSTEM, and current token user SID are all accepted when elevated.
	for _, tc := range []struct {
		name string
		sid  *windows.SID
	}{
		{"admins", adminSID},
		{"system", systemSID},
		{"current_user", tu.User.Sid},
	} {
		browserObjectReadOwnerFn = func(windows.Handle) (*windows.SID, error) { return tc.sid, nil }
		if err := LockWindowsCurrentUserBrowserDir(dir); err != nil {
			t.Fatalf("expected LockWindowsCurrentUserBrowserDir to accept owner %s, got %v", tc.name, err)
		}
	}
}

func TestRemoveWebViewSubtreeSafeReadOnlyAndNestedJunction(t *testing.T) {
	t.Parallel()

	// 1. Read-only regular file inside subtree is removed via handle FileBasicInfo + FileDispositionInfo.
	roRoot := filepath.Join(t.TempDir(), "run-999995-readonly")
	subDir := filepath.Join(roRoot, "nested")
	if err := os.MkdirAll(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	roFile := filepath.Join(subDir, "readonly.dat")
	if err := os.WriteFile(roFile, []byte("ro-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	roPtr, err := windows.UTF16PtrFromString(roFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetFileAttributes(roPtr, windows.FILE_ATTRIBUTE_READONLY); err != nil {
		t.Fatalf("SetFileAttributes READONLY: %v", err)
	}
	if err := removeWebViewSubtreeSafe(roRoot); err != nil {
		t.Fatalf("removeWebViewSubtreeSafe failed on read-only file: %v", err)
	}
	if _, err := os.Lstat(roRoot); !os.IsNotExist(err) {
		t.Fatalf("expected roRoot deleted, stat err=%v", err)
	}

	// 2. Nested junction inside subtree aborts with ErrReparsePoint without deleting junction target contents.
	victimDir := filepath.Join(t.TempDir(), "victim")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victimFile := filepath.Join(victimDir, "untouched.txt")
	if err := os.WriteFile(victimFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	evilRoot := filepath.Join(t.TempDir(), "run-999996-junc")
	if err := os.MkdirAll(evilRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	createWindowsTestJunction(t, filepath.Join(evilRoot, "link"), victimDir)

	err = removeWebViewSubtreeSafe(evilRoot)
	if !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("expected ErrReparsePoint on nested junction, got %v", err)
	}
	if got, rerr := os.ReadFile(victimFile); rerr != nil || string(got) != "keep-me" {
		t.Fatalf("junction target file was modified or deleted! got=%q err=%v", string(got), rerr)
	}
}

func TestWindowsWebViewFinalPurgeNoRebootDeleteExcludesSelfRunAndTempBrowserSweep(t *testing.T) {
	origBackoffs := webViewCleanupBackoffs
	origAliveFn := windowsProcessAliveFn
	t.Cleanup(func() {
		webViewCleanupBackoffs = origBackoffs
		windowsProcessAliveFn = origAliveFn
	})
	webViewCleanupBackoffs = []time.Duration{time.Millisecond}
	selfPID := os.Getpid()
	const otherLivePID = 883001
	windowsProcessAliveFn = func(pid int) bool { return pid == selfPID || pid == otherLivePID }

	// 1. Caller's own still-closing run-<selfPID>-* with a locked file MUST NOT schedule reboot deletion,
	//    MUST NOT count as a live sibling, and MUST STILL allow dead siblings to be cleaned.
	localRoot := t.TempDir()
	t.Setenv("LOCALAPPDATA", localRoot)
	brandDir := filepath.Join(localRoot, "EnterpriseVPN")
	leafDir := filepath.Join(brandDir, "webview2-console")
	selfRun := filepath.Join(leafDir, fmt.Sprintf("run-%d-selfclosing", selfPID))
	deadRun := filepath.Join(leafDir, "run-999991-dead")
	for _, d := range []string{selfRun, deadRun} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	lockedFile := filepath.Join(selfRun, "EBWebView.lock")
	unlockedFile := filepath.Join(selfRun, "cache.dat")
	if err := os.WriteFile(lockedFile, []byte("locked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unlockedFile, []byte("unlocked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadRun, "stale.dat"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	lockPtr, err := windows.UTF16PtrFromString(lockedFile)
	if err != nil {
		t.Fatal(err)
	}
	hLock, err := windows.CreateFile(lockPtr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("CreateFile lock: %v", err)
	}
	defer windows.CloseHandle(hLock)

	steps := CleanupWindowsEnterpriseWebViewDirs("webview2-console", selfRun)
	joined := strings.Join(steps, "\n")
	if strings.Contains(joined, "重启后清理") {
		t.Fatalf("MUST NEVER schedule MOVEFILE_DELAY_UNTIL_REBOOT on user-writable WebView2 dirs:\n%s", joined)
	}
	if _, err := os.Lstat(unlockedFile); !os.IsNotExist(err) {
		t.Fatalf("expected unlocked file inside selfRun cleaned, stat err=%v", err)
	}
	if _, err := os.Lstat(lockedFile); err != nil {
		t.Fatalf("expected locked file cleanly skipped without error, err=%v", err)
	}
	if _, err := os.Lstat(deadRun); !os.IsNotExist(err) {
		t.Fatalf("expected dead sibling removed, stat err=%v", err)
	}

	// 2. SweepWindowsEnterpriseTempBrowserDirs(allowSelfPID):
	//    - allowSelfPID=false sweeps dead-PID dirs while preserving BOTH selfPID and otherLivePID.
	//    - allowSelfPID=true (uninstall) sweeps selfPID fallback dirs too while preserving otherLivePID.
	tmpRoot := t.TempDir()
	deadAuth := filepath.Join(tmpRoot, "enterprisevpn-auth-999991-abcd")
	deadBrowser := filepath.Join(tmpRoot, "enterprisevpn-console-browser-999992-efgh")
	selfBrowser := filepath.Join(tmpRoot, fmt.Sprintf("enterprisevpn-console-browser-%d-self", selfPID))
	otherLiveBrowser := filepath.Join(tmpRoot, fmt.Sprintf("enterprisevpn-console-browser-%d-other", otherLivePID))
	for _, d := range []string{deadAuth, deadBrowser, selfBrowser, otherLiveBrowser} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(deadAuth, "launch.html"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(deadBrowser, "Prefs"), []byte("y"), 0o600)
	_ = os.WriteFile(filepath.Join(selfBrowser, "Prefs"), []byte("self"), 0o600)

	tmpSteps := SweepWindowsEnterpriseTempBrowserDirs(false, tmpRoot)
	if len(tmpSteps) < 2 {
		t.Fatalf("expected dead-PID temp browser dirs swept, got %v", tmpSteps)
	}
	for _, gone := range []string{deadAuth, deadBrowser} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected %s swept, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{selfBrowser, otherLiveBrowser} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected %s preserved when allowSelfPID=false: %v", kept, err)
		}
	}

	uninstallSteps := SweepWindowsEnterpriseTempBrowserDirs(true, tmpRoot)
	if len(uninstallSteps) != 1 {
		t.Fatalf("expected selfBrowser swept when allowSelfPID=true, got %v", uninstallSteps)
	}
	if _, err := os.Lstat(selfBrowser); !os.IsNotExist(err) {
		t.Fatalf("expected selfBrowser %s swept when allowSelfPID=true, stat err=%v", selfBrowser, err)
	}
	if _, err := os.Lstat(otherLiveBrowser); err != nil {
		t.Fatalf("expected other live browser temp dir %s preserved even when allowSelfPID=true: %v", otherLiveBrowser, err)
	}
}

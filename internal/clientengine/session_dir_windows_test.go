//go:build windows

package clientengine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
)

func TestWindowsPrepareSessionDirSucceedsOnFreshEmptySessionsRoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. Completely fresh non-existent EnterpriseVPN\sessions root with zero lock/holder files.
	tmp := t.TempDir()
	entDir := filepath.Join(tmp, "EnterpriseVPN")
	sessRoot := filepath.Join(entDir, "sessions")

	sessDir, err := prepareSessionDir(ctx, sessRoot)
	if err != nil {
		t.Fatalf("prepareSessionDir failed on fresh empty sessions root: %v", err)
	}
	if _, err := os.Stat(sessRoot); err != nil {
		t.Fatalf("expected sessions root to exist after prepareSessionDir: %v", err)
	}
	if _, err := os.Stat(sessDir); err != nil {
		t.Fatalf("expected session dir %s to exist: %v", sessDir, err)
	}
	pidRaw, err := os.ReadFile(filepath.Join(sessDir, sessionPIDFileName))
	if err != nil {
		t.Fatalf("expected session.pid written inside %s: %v", sessDir, err)
	}
	if strings.TrimSpace(string(pidRaw)) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("unexpected session.pid content: %q", string(pidRaw))
	}

	// Removing the active session dir prunes empty sessions\ and EnterpriseVPN\.
	safeRemoveFlatSessionDir(sessDir)
	if _, err := os.Stat(sessRoot); !os.IsNotExist(err) {
		t.Fatalf("expected empty sessions root pruned after safeRemoveFlatSessionDir, err=%v", err)
	}
	if _, err := os.Stat(entDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN parent pruned after safeRemoveFlatSessionDir, err=%v", err)
	}

	// 2. Existing sessions root containing ONLY a dead stale ovpn-sess-* dir (no lock file):
	//    prepareSessionDir must sweep the dead dir WITHOUT deleting sessions\ before MkdirTemp.
	staleDir := filepath.Join(sessRoot, "ovpn-sess-deadbeef")
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, sessionPIDFileName), []byte("999999\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	sessDir2, err := prepareSessionDir(ctx, sessRoot)
	if err != nil {
		t.Fatalf("prepareSessionDir failed when sweeping sole stale session dir: %v", err)
	}
	defer safeRemoveFlatSessionDir(sessDir2)
	if _, err := os.Stat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale dead-PID dir %s swept during prepareSessionDir, err=%v", staleDir, err)
	}
	if _, err := os.Stat(sessDir2); err != nil {
		t.Fatalf("expected new session dir %s to exist: %v", sessDir2, err)
	}
}

func TestWindowsLockPrivateSessionDirACLExcludesUserSIDWhenElevated(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const fakeUserSID = "S-1-5-21-1234567890-1111111111-2222222222-1001"
	dir := `C:\ProgramData\EnterpriseVPN\sessions\ovpn-sess-test`

	// 1. Elevated process: MUST grant strictly Administrators + SYSTEM and NEVER include *curSID.
	var elevArgs []string
	err := lockPrivateSessionDirACLWithElevation(ctx, dir, true, fakeUserSID, func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
		elevArgs = append([]string(nil), args...)
		return []byte("ok"), 0, nil
	})
	if err != nil {
		t.Fatalf("elevated lockPrivateSessionDirACLWithElevation failed: %v", err)
	}
	elevJoined := strings.Join(elevArgs, " ")
	if !strings.Contains(elevJoined, "*S-1-5-32-544:(OI)(CI)F") || !strings.Contains(elevJoined, "*S-1-5-18:(OI)(CI)F") {
		t.Fatalf("elevated ACL args must grant Administrators and SYSTEM, got: %v", elevArgs)
	}
	if strings.Contains(elevJoined, fakeUserSID) {
		t.Fatalf("SECURITY VIOLATION: elevated ACL args must NOT include split-token user SID %s, got: %v", fakeUserSID, elevArgs)
	}

	// 2. Non-elevated process: MUST include *curSID alongside Administrators + SYSTEM.
	var nonElevArgs []string
	err = lockPrivateSessionDirACLWithElevation(ctx, dir, false, fakeUserSID, func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
		nonElevArgs = append([]string(nil), args...)
		return []byte("ok"), 0, nil
	})
	if err != nil {
		t.Fatalf("non-elevated lockPrivateSessionDirACLWithElevation failed: %v", err)
	}
	nonElevJoined := strings.Join(nonElevArgs, " ")
	if !strings.Contains(nonElevJoined, "*S-1-5-32-544:(OI)(CI)F") || !strings.Contains(nonElevJoined, "*S-1-5-18:(OI)(CI)F") {
		t.Fatalf("non-elevated ACL args must grant Administrators and SYSTEM, got: %v", nonElevArgs)
	}
	if !strings.Contains(nonElevJoined, "*"+fakeUserSID+":(OI)(CI)F") {
		t.Fatalf("non-elevated ACL args must include current user SID *%s:(OI)(CI)F, got: %v", fakeUserSID, nonElevArgs)
	}

	// 3. Default wrapper matches current process elevation state.
	var realArgs []string
	if err := lockPrivateSessionDirACL(ctx, dir, func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
		realArgs = append([]string(nil), args...)
		return []byte("ok"), 0, nil
	}); err != nil {
		t.Fatalf("lockPrivateSessionDirACL failed: %v", err)
	}
	realJoined := strings.Join(realArgs, " ")
	curSID := currentUserSIDString()
	if curSID != "" && !strings.EqualFold(curSID, "S-1-5-32-544") && !strings.EqualFold(curSID, "S-1-5-18") {
		hasCurSID := strings.Contains(realJoined, "*"+curSID+":(OI)(CI)F")
		if isCurrentProcessElevated() && hasCurSID {
			t.Fatalf("elevated lockPrivateSessionDirACL must not grant current user SID %s, got: %v", curSID, realArgs)
		}
		if !isCurrentProcessElevated() && !hasCurSID {
			t.Fatalf("non-elevated lockPrivateSessionDirACL must grant current user SID %s, got: %v", curSID, realArgs)
		}
	}
}

func TestWindowsPrepareSessionDirEnforcesTrustedEnterpriseRoot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	if defaultWindowsSessionDirHooks().ensureTrustedDirFn == nil {
		t.Fatal("defaultWindowsSessionDirHooks().ensureTrustedDirFn must be wired by default")
	}

	// 1. Elevated default EnterpriseVPN\sessions (not under user profile): untrusted pre-created
	//    EnterpriseVPN root MUST fail closed before EnsureAdminOwnershipWindows / icacls / MkdirTemp.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
		sessRoot := filepath.Join(entRoot, "sessions")
		if err := os.MkdirAll(entRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(entRoot, "attacker.txt"), []byte("untrusted"), 0o600); err != nil {
			t.Fatal(err)
		}

		trustCalled := false
		ownerCalls := 0
		cmdCalls := 0
		hooks := windowsSessionDirHooks{
			isElevatedFn:     func() bool { return true },
			defaultBaseDirFn: func() string { return sessRoot },
			isUserProfileFn:  func(string) bool { return false },
			ensureTrustedDirFn: func(dir string, allowReplaceNonEmpty bool) error {
				trustCalled = true
				if allowReplaceNonEmpty || !strings.EqualFold(filepath.Clean(dir), filepath.Clean(sessRoot)) {
					t.Fatalf("unexpected ensureTrustedDirFn args: dir=%q allowReplace=%v", dir, allowReplaceNonEmpty)
				}
				return infra.ErrPermissionDenied
			},
			ensureAdminOwnerFn: func(string) error { ownerCalls++; return nil },
			runCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
				cmdCalls++
				return []byte("ok"), 0, nil
			},
		}
		if _, err := prepareSessionDirWithHooks(ctx, "", hooks); !errors.Is(err, infra.ErrPermissionDenied) {
			t.Fatalf("prepareSessionDirWithHooks must fail closed on untrusted EnterpriseVPN root, got %v", err)
		}
		if !trustCalled {
			t.Fatal("expected ensureTrustedDirFn invoked for elevated EnterpriseVPN\\sessions")
		}
		if ownerCalls != 0 || cmdCalls != 0 {
			t.Fatalf("SECURITY VIOLATION: prepareSessionDirWithHooks invoked owner (%d) or icacls (%d) after root trust failure", ownerCalls, cmdCalls)
		}
		if _, err := os.Stat(sessRoot); !os.IsNotExist(err) {
			t.Fatalf("sessions dir must not be created after root trust failure, err=%v", err)
		}

		// Explicit baseDir under elevated non-user-profile EnterpriseVPN must also enforce root trust.
		trustCalled = false
		if _, err := prepareSessionDirWithHooks(ctx, sessRoot, hooks); !errors.Is(err, infra.ErrPermissionDenied) {
			t.Fatalf("prepareSessionDirWithHooks(explicit baseDir) must fail closed on untrusted EnterpriseVPN root, got %v", err)
		}
		if !trustCalled {
			t.Fatal("expected ensureTrustedDirFn invoked for explicit elevated EnterpriseVPN\\sessions")
		}
	}

	// 2. Elevated happy path: ensureTrustedDirFn runs strictly BEFORE owner takeover and icacls.
	{
		tmp := t.TempDir()
		entRoot := filepath.Join(tmp, "ProgramData", "EnterpriseVPN")
		sessRoot := filepath.Join(entRoot, "sessions")
		var events []string
		hooks := windowsSessionDirHooks{
			isElevatedFn:     func() bool { return true },
			defaultBaseDirFn: func() string { return sessRoot },
			isUserProfileFn:  func(string) bool { return false },
			ensureTrustedDirFn: func(dir string, allowReplaceNonEmpty bool) error {
				if allowReplaceNonEmpty {
					t.Fatalf("expected allowReplaceNonEmpty=false")
				}
				events = append(events, "trust:"+filepath.Base(dir))
				return os.MkdirAll(dir, 0o700)
			},
			ensureAdminOwnerFn: func(target string) error {
				events = append(events, "owner:"+filepath.Base(target))
				return nil
			},
			runCmdFn: func(_ context.Context, _ string, args ...string) ([]byte, int, error) {
				if len(args) > 0 {
					events = append(events, "icacls:"+filepath.Base(args[0]))
				}
				return []byte("ok"), 0, nil
			},
		}
		sessDir, err := prepareSessionDirWithHooks(ctx, "", hooks)
		if err != nil {
			t.Fatalf("prepareSessionDirWithHooks happy path failed: %v", err)
		}
		defer safeRemoveFlatSessionDir(sessDir)
		if len(events) < 5 ||
			events[0] != "trust:sessions" ||
			events[1] != "owner:EnterpriseVPN" ||
			events[2] != "icacls:EnterpriseVPN" ||
			events[3] != "owner:sessions" ||
			events[4] != "icacls:sessions" {
			t.Fatalf("unexpected prepareSessionDir lock sequence: %v", events)
		}
	}

	// 3. User-profile path (isUserProfileFn=true): must NOT invoke ensureTrustedDirFn.
	{
		tmp := t.TempDir()
		userSessRoot := filepath.Join(tmp, "EnterpriseVPN", "client", "sessions")
		trustCalled := false
		hooks := windowsSessionDirHooks{
			isElevatedFn:     func() bool { return true },
			defaultBaseDirFn: func() string { return userSessRoot },
			isUserProfileFn:  func(string) bool { return true },
			ensureTrustedDirFn: func(string, bool) error {
				trustCalled = true
				return errors.New("should not be called for user profile path")
			},
			ensureAdminOwnerFn: func(string) error { return nil },
			runCmdFn:           func(_ context.Context, _ string, _ ...string) ([]byte, int, error) { return []byte("ok"), 0, nil },
		}
		sessDir, err := prepareSessionDirWithHooks(ctx, userSessRoot, hooks)
		if err != nil {
			t.Fatalf("prepareSessionDirWithHooks(user profile) failed: %v", err)
		}
		defer safeRemoveFlatSessionDir(sessDir)
		if trustCalled {
			t.Fatal("ensureTrustedDirFn must NOT be called for user profile paths")
		}
	}
}

func TestWindowsCleanupStaleSessionDirsSweepsOvpnAndTunnelHolderTemps(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	entDir := filepath.Join(tmp, "EnterpriseVPN")
	sessRoot := filepath.Join(entDir, "sessions")
	if err := os.MkdirAll(sessRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{".ovpn-12345.tmp", ".tunnel-holder-99999.tmp"} {
		if err := os.WriteFile(filepath.Join(sessRoot, f), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	CleanupStaleSessionDirs(sessRoot)
	if _, err := os.Lstat(sessRoot); !os.IsNotExist(err) {
		t.Fatalf("expected sessions dir pruned after sweeping .ovpn-*.tmp and .tunnel-holder-*.tmp, err=%v", err)
	}
	if _, err := os.Lstat(entDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN parent pruned, err=%v", err)
	}
}

func TestWindowsSessionDirNativeProtectedDACLStripsEveryoneExplicitACE(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	dir := t.TempDir()
	everyoneSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	userSID, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	// Plant an explicit Everyone:F ACE that icacls /inheritance:r /grant:r would fail to remove.
	broadDACL, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(everyoneSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID.User.Sid),
			},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, broadDACL, nil); err != nil {
		t.Fatal(err)
	}

	// Production path (runCmd == nil) uses native SetSecurityInfo + PROTECTED_DACL, stripping Everyone:F.
	if err := lockPrivateSessionDirACL(ctx, dir, nil); err != nil {
		t.Fatalf("lockPrivateSessionDirACL(native) failed: %v", err)
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("GetNamedSecurityInfo: %v", err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control: %v", err)
	}
	sddl := sd.String()
	if ctrl&windows.SE_DACL_PROTECTED == 0 || !strings.HasPrefix(sddl, "D:P") {
		t.Fatalf("expected protected DACL (SE_DACL_PROTECTED / D:P), got ctrl=%#x SDDL=%s", ctrl, sddl)
	}
	if strings.Contains(sddl, ";WD)") || strings.Contains(sddl, ";BU)") {
		t.Fatalf("native session dir DACL retained Everyone/Users ACE: %s", sddl)
	}
}

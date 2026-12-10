//go:build windows

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
)

func TestFindExtractedToolRejectsRogueDotDirsBadVCRuntimeAndUntrustedOwner(t *testing.T) {
	t.Parallel()

	fakeZip, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "engine", Data: []byte("legit-openvpn-bytes")},
		{RelPath: bundled.RelTapctlExe, Role: "engine", Data: []byte("legit-tapctl-bytes")},
		{RelPath: bundled.RelVCRuntimeDLL, Role: "engine", Data: []byte("legit-vcruntime-bytes")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("inf")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(fakeZip)
	if err != nil {
		t.Fatal(err)
	}

	newEnv := func(progData string, ownerFn func(string) error) *WindowsEnvironmentManager {
		return &WindowsEnvironmentManager{
			Runtime: &WindowsRuntime{
				ProgramDataDir: progData,
				IsElevatedFn:   func() bool { return true },
				BundleFn:       func() (*bundled.Bundle, error) { return fakeBundle, nil },
			},
			verifyAdminOwnerFn: ownerFn,
		}
	}

	// 1. Rogue/tampered runtime\evil\bin\tapctl.exe MUST be rejected.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		evilBin := filepath.Join(progData, "EnterpriseVPN", "runtime", "evil", "bin")
		if err := os.MkdirAll(evilBin, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(evilBin, "tapctl.exe"), []byte("ROGUE-EVIL-PAYLOAD"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(evilBin, "vcruntime140.dll"), []byte("legit-vcruntime-bytes"), 0o700); err != nil {
			t.Fatal(err)
		}
		env := newEnv(progData, func(string) error { return nil })
		if got := env.findExtractedTool(bundled.RelTapctlExe); got != "" {
			t.Fatalf("SECURITY VIOLATION: findExtractedTool returned rogue tapctl.exe: %q", got)
		}
	}

	// 2. Dot-prefixed staging/cleanup dirs (.cleanup-*, .staging-*) MUST be skipped even if bytes match manifest.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		cleanupDir := filepath.Join(progData, "EnterpriseVPN", "runtime", ".cleanup-9999-abcdef")
		stagingDir := filepath.Join(progData, "EnterpriseVPN", "runtime", ".staging-9999-123456")
		for _, d := range []string{cleanupDir, stagingDir} {
			if err := fakeBundle.ExtractToDir(d); err != nil {
				t.Fatal(err)
			}
		}
		env := newEnv(progData, func(string) error { return nil })
		if got := env.findExtractedTool(bundled.RelTapctlExe); got != "" {
			t.Fatalf("SECURITY VIOLATION: findExtractedTool must skip dot-prefixed dirs, got %q", got)
		}
	}

	// 3. Valid tapctl.exe paired with tampered or missing vcruntime140.dll MUST be rejected.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fakeBundle.Fingerprint()[:16])
		if err := fakeBundle.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		vcPath := filepath.Join(rtDir, filepath.FromSlash(bundled.RelVCRuntimeDLL))
		if err := os.WriteFile(vcPath, []byte("TROJAN-VCRUNTIME-DLL!"), 0o700); err != nil {
			t.Fatal(err)
		}
		env := newEnv(progData, func(string) error { return nil })
		if got := env.findExtractedTool(bundled.RelTapctlExe); got != "" {
			t.Fatalf("SECURITY VIOLATION: findExtractedTool accepted tampered vcruntime140.dll: %q", got)
		}
	}

	// 4. Valid bytes owned by non-admin user MUST be rejected when ownership check fails.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		rtDir := filepath.Join(progData, "EnterpriseVPN", "runtime", fakeBundle.Fingerprint()[:16])
		if err := fakeBundle.ExtractToDir(rtDir); err != nil {
			t.Fatal(err)
		}
		env := newEnv(progData, func(target string) error {
			if strings.Contains(strings.ToLower(target), strings.ToLower(fakeBundle.Fingerprint()[:16])) {
				return errors.New("non-admin owner")
			}
			return nil
		})
		if got := env.findExtractedTool(bundled.RelTapctlExe); got != "" {
			t.Fatalf("SECURITY VIOLATION: findExtractedTool accepted non-admin-owned candidate: %q", got)
		}

		// 5. Same directory with valid admin ownership and intact hashes MUST be accepted.
		envTrusted := newEnv(progData, func(string) error { return nil })
		want := filepath.Join(rtDir, filepath.FromSlash(bundled.RelTapctlExe))
		if got := envTrusted.findExtractedTool(bundled.RelTapctlExe); !strings.EqualFold(filepath.Clean(got), filepath.Clean(want)) {
			t.Fatalf("findExtractedTool = %q, want %q", got, want)
		}
	}
}

func TestWindowsEnvironmentInspectMultiProfileCoexistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	progData := filepath.Join(t.TempDir(), "ProgramData")
	entRoot := filepath.Join(progData, "EnterpriseVPN")
	binDir := filepath.Join(entRoot, "bin")
	svcDir := filepath.Join(entRoot, "service")
	rtDir := filepath.Join(entRoot, "runtime", "0123456789abcdef")
	sessDir := filepath.Join(entRoot, "sessions")
	for _, d := range []string{binDir, svcDir, rtDir, sessDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	profA := LoadedProfile{
		Bound:       true,
		ProfileHash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Profile:     domain.ClientOverlayProfile{ProfileName: "profile-a"},
	}
	profB := LoadedProfile{
		Bound:       true,
		ProfileHash: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		Profile:     domain.ClientOverlayProfile{ProfileName: "profile-b"},
	}

	// Stage ONLY Profile B's artifacts + shared runtime/sessions/service/bin dirs.
	otherBin := filepath.Join(binDir, "enterprise-vpn-client-profile-b.exe")
	if err := os.WriteFile(otherBin, []byte("profile-b-exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(svcDir, profB.ProfileHash+".json"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, "marker"), []byte("rt"), 0o600); err != nil {
		t.Fatal(err)
	}

	rt := &WindowsRuntime{
		ProgramDataDir: progData,
		DriverStoreDir: filepath.Join(t.TempDir(), "EmptyDriverStore"),
		IsElevatedFn:   func() bool { return true },
		RunCmdFn: func(_ context.Context, name string, _ ...string) ([]byte, int, error) {
			if strings.EqualFold(filepath.Base(name), "netsh.exe") {
				return []byte("Admin State State Type Interface Name\n-------------------------------------\nEnabled Connected Dedicated Ethernet\n"), 0, nil
			}
			return []byte(""), 0, nil
		},
	}
	svcMgr := &WindowsServiceManager{
		ServiceBinDir:  binDir,
		ServiceCredDir: svcDir,
		IsElevatedFn:   func() bool { return true },
		OpenSCMFn:      func() (windowsSCM, error) { return newFakeWinSCM(), nil },
		RunCmdFn:       rt.RunCmdFn,
	}
	autoMgr := &WindowsAutostartManager{
		BinDir:       binDir,
		IsElevatedFn: func() bool { return true },
		RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
			return []byte("not found"), 1, os.ErrNotExist
		},
	}
	envMgr := &WindowsEnvironmentManager{
		Runtime:            rt,
		ServiceManager:     svcMgr,
		AutostartManager:   autoMgr,
		HasServerServiceFn: func() bool { return false },
	}
	vault := NewVaultStore(filepath.Join(t.TempDir(), "vault"))

	// 1. With ONLY Profile B installed, Profile A MUST report RuntimeFilesPresent == false!
	fpA := envMgr.Inspect(ctx, profA, vault)
	if fpA.RuntimeFilesPresent {
		t.Fatalf("Profile A Inspect must NOT claim Profile B's shared runtime/bin/service/sessions dirs: got %+v", fpA)
	}

	// 2. When Profile A's own managed binary exists alongside Profile B, Profile A MUST report RuntimeFilesPresent == true!
	ownBinA := svcMgr.ManagedBinaryPath(profA)
	if err := os.WriteFile(ownBinA, []byte("profile-a-exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	fpAWithOwnBin := envMgr.Inspect(ctx, profA, vault)
	if !fpAWithOwnBin.RuntimeFilesPresent {
		t.Fatalf("Profile A Inspect must detect its own managed binary %s: got %+v", ownBinA, fpAWithOwnBin)
	}
	_ = os.Remove(ownBinA)

	// 3. When Profile A's own service cred exists alongside Profile B, Profile A MUST report RuntimeFilesPresent == true!
	credA, err := svcMgr.CredFilePath(profA.ProfileHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credA, []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fpAWithOwnCred := envMgr.Inspect(ctx, profA, vault)
	if !fpAWithOwnCred.RuntimeFilesPresent {
		t.Fatalf("Profile A Inspect must detect its own service credential file %s: got %+v", credA, fpAWithOwnCred)
	}
}

func TestWindowsCrossAccountCleanupAndRemovePathNeverFollowJunctionOrChmod(t *testing.T) {
	t.Parallel()

	// 1. removeWindowsPathWithRetry removes a read-only file via handle-pinned SafeRemoveWindowsSubtree
	//    without ever calling chmodFn.
	{
		dir := t.TempDir()
		roFile := filepath.Join(dir, "readonly.dat")
		if err := os.WriteFile(roFile, []byte("ro"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(roFile, 0o444); err != nil {
			t.Fatal(err)
		}
		chmodCalled := false
		err := removeWindowsPathWithRetry(
			roFile,
			nil,
			func(string, os.FileMode) error {
				chmodCalled = true
				return nil
			},
			func(time.Duration) {},
		)
		if err != nil {
			t.Fatalf("removeWindowsPathWithRetry(nil) failed on read-only file: %v", err)
		}
		if chmodCalled {
			t.Fatal("SECURITY VIOLATION: removeWindowsPathWithRetry must NEVER invoke path-based chmodFn")
		}
		if _, err := os.Stat(roFile); !os.IsNotExist(err) {
			t.Fatalf("expected read-only file removed, err=%v", err)
		}
	}

	// 2. Elevated cleanup of %LOCALAPPDATA%\EnterpriseVPN\webview2-client and client\sessions
	//    via SafeRemoveWindowsSubtree MUST NOT cross NTFS junctions into external victim directories.
	{
		tmp := t.TempDir()
		victimDir := filepath.Join(tmp, "VictimOutside")
		victimFile := filepath.Join(victimDir, "precious.txt")
		if err := os.MkdirAll(victimDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(victimFile, []byte("DO-NOT-DELETE"), 0o600); err != nil {
			t.Fatal(err)
		}

		localApp := filepath.Join(tmp, "UserLocalAppData")
		evpnRoot := filepath.Join(localApp, "EnterpriseVPN")
		wvDir := filepath.Join(evpnRoot, "webview2-client")
		sessDir := filepath.Join(evpnRoot, "client", "sessions")
		if err := os.MkdirAll(wvDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(sessDir, 0o700); err != nil {
			t.Fatal(err)
		}

		// Plant NTFS junctions inside webview2-client\run-999999-dead and client\sessions\escape.
		wvJunction := filepath.Join(wvDir, "run-999999-dead")
		sessJunction := filepath.Join(sessDir, "escape")
		for _, j := range []string{wvJunction, sessJunction} {
			if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", j, victimDir).CombinedOutput(); err != nil {
				t.Fatalf("mklink /J %s failed: %v (%s)", j, err, string(out))
			}
		}

		prof := LoadedProfile{Bound: true, ProfileHash: "0123456789abcdef0123456789abcdef"}
		cleanupWindowsCrossAccountUserDirs("", prof, false, []string{localApp})

		got, err := os.ReadFile(victimFile)
		if err != nil || string(got) != "DO-NOT-DELETE" {
			t.Fatalf("SECURITY VIOLATION: cross-account cleanup traversed junction into victim dir: err=%v content=%q", err, string(got))
		}
	}
}

func TestWindowsRenamePathWithRetryNeverCallsChmodAndRejectsReparseAndHardlink(t *testing.T) {
	t.Parallel()

	// 1. Read-only single-link destination file: retry clears FILE_ATTRIBUTE_READONLY via
	//    verified non-reparse handle and replaces dst cleanly without EVER calling chmodFn.
	{
		dir := t.TempDir()
		src := filepath.Join(dir, "new.tmp")
		dst := filepath.Join(dir, "managed.exe")
		if err := os.WriteFile(src, []byte("new-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, []byte("old-ro-bytes"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dst, 0o444); err != nil {
			t.Fatal(err)
		}

		renameAttempts := 0
		chmodCalled := false
		err := renameWindowsPathWithRetry(
			src,
			dst,
			func(s, d string) error {
				renameAttempts++
				if renameAttempts < 2 {
					return &os.PathError{Op: "rename", Path: d, Err: windows.ERROR_SHARING_VIOLATION}
				}
				return os.Rename(s, d)
			},
			func(string, os.FileMode) error {
				chmodCalled = true
				return nil
			},
			func(time.Duration) {},
		)
		if err != nil {
			t.Fatalf("renameWindowsPathWithRetry failed on read-only dst: %v", err)
		}
		if chmodCalled {
			t.Fatal("SECURITY VIOLATION: renameWindowsPathWithRetry must NEVER invoke path-based chmodFn")
		}
		if renameAttempts != 2 {
			t.Fatalf("expected 2 rename attempts, got %d", renameAttempts)
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != "new-bytes" {
			t.Fatalf("unexpected replaced dst content: err=%v got=%q", err, string(got))
		}
	}

	// 2. Hardlinked read-only destination (NumberOfLinks > 1): retry must NOT clear
	//    FILE_ATTRIBUTE_READONLY on the multi-link victim and must NEVER call chmodFn.
	{
		dir := t.TempDir()
		src := filepath.Join(dir, "new.tmp")
		victim := filepath.Join(dir, "victim-ro.dat")
		hardDst := filepath.Join(dir, "hardlink-dst.dat")
		if err := os.WriteFile(src, []byte("new-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(victim, []byte("victim-ro"), 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(victim, 0o444); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(victim, hardDst); err != nil {
			t.Fatalf("os.Link: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(victim, 0o666) })

		chmodCalled := false
		attempts := 0
		err := renameWindowsPathWithRetry(
			src,
			hardDst,
			func(_, d string) error {
				attempts++
				if attempts < 3 {
					return &os.PathError{Op: "rename", Path: d, Err: windows.ERROR_ACCESS_DENIED}
				}
				return errors.New("permanent stop")
			},
			func(string, os.FileMode) error {
				chmodCalled = true
				return nil
			},
			func(time.Duration) {},
		)
		if err == nil {
			t.Fatal("expected permanent error")
		}
		if chmodCalled {
			t.Fatal("SECURITY VIOLATION: renameWindowsPathWithRetry invoked path-based chmodFn on hardlinked dst")
		}
		ptr, ptrErr := windows.UTF16PtrFromString(victim)
		if ptrErr != nil {
			t.Fatal(ptrErr)
		}
		attrs, attrErr := windows.GetFileAttributes(ptr)
		if attrErr != nil {
			t.Fatal(attrErr)
		}
		if attrs&windows.FILE_ATTRIBUTE_READONLY == 0 {
			t.Fatal("SECURITY VIOLATION: renameWindowsPathWithRetry cleared FILE_ATTRIBUTE_READONLY on hardlinked victim file")
		}
	}

	// 3. NTFS junction in src or dst chain must be rejected immediately before renameFn or chmodFn.
	{
		dir := t.TempDir()
		realTarget := filepath.Join(dir, "real-target")
		if err := os.MkdirAll(realTarget, 0o700); err != nil {
			t.Fatal(err)
		}
		junction := filepath.Join(dir, "junc")
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, realTarget).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J failed: %v (%s)", err, string(out))
		}
		normalSrc := filepath.Join(dir, "src.tmp")
		if err := os.WriteFile(normalSrc, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		renameCalled := false
		chmodCalled := false
		err := renameWindowsPathWithRetry(
			normalSrc,
			filepath.Join(junction, "dst.exe"),
			func(string, string) error { renameCalled = true; return nil },
			func(string, os.FileMode) error { chmodCalled = true; return nil },
			func(time.Duration) {},
		)
		if !errors.Is(err, ErrVaultUnsafePath) {
			t.Fatalf("expected ErrVaultUnsafePath for junction in dst chain, got %v", err)
		}
		if renameCalled || chmodCalled {
			t.Fatalf("junction in dst chain must fail before rename/chmod: renameCalled=%v chmodCalled=%v", renameCalled, chmodCalled)
		}

		err = renameWindowsPathWithRetry(
			filepath.Join(junction, "src.tmp"),
			filepath.Join(dir, "dst.exe"),
			func(string, string) error { renameCalled = true; return nil },
			func(string, os.FileMode) error { chmodCalled = true; return nil },
			func(time.Duration) {},
		)
		if !errors.Is(err, ErrVaultUnsafePath) {
			t.Fatalf("expected ErrVaultUnsafePath for junction in src chain, got %v", err)
		}
		if renameCalled || chmodCalled {
			t.Fatalf("junction in src chain must fail before rename/chmod: renameCalled=%v chmodCalled=%v", renameCalled, chmodCalled)
		}
	}
}

func TestParseNetshAdaptersNonEnglishLocalesWithSpaces(t *testing.T) {
	t.Parallel()

	samples := []struct {
		name      string
		output    string
		wantNames []string
	}{
		{
			name: "french_spaces_in_admin_state",
			output: "État admin     État           Type             Nom de l'interface\r\n" +
				"-------------------------------------------------------------------------\r\n" +
				"Non activé     Déconnecté     Dédié            EnterpriseVPN-Client\r\n" +
				"Activé         Connecté       Dédié            Ethernet\r\n",
			wantNames: []string{"EnterpriseVPN-Client"},
		},
		{
			name: "german_state_overflow_single_space_before_type",
			output: "Verw.-Status   Status         Typ              Schnittstellenname\r\n" +
				"-------------------------------------------------------------------------\r\n" +
				"Aktiviert      Nicht verbunden Dediziert        EnterpriseVPN-Client\r\n" +
				"Aktiviert      Nicht verbunden Dediziert        OpenVPN Data Channel Offload\r\n",
			wantNames: []string{"EnterpriseVPN-Client", "OpenVPN Data Channel Offload"},
		},
		{
			name: "turkish_state_overflow",
			output: "Yönetici Durumu Durum         Tür              Arabirim Adı\r\n" +
				"-------------------------------------------------------------------------\r\n" +
				"Etkin          Bağlantı Kesildi Adanmış         EnterpriseVPN-Server\r\n",
			wantNames: []string{"EnterpriseVPN-Server"},
		},
		{
			name: "chinese_standard",
			output: "管理员状态     状态           类型             接口名称\r\n" +
				"-------------------------------------------------------------------------\r\n" +
				"已启用         已断开连接     专用             EnterpriseVPN-Client\r\n",
			wantNames: []string{"EnterpriseVPN-Client"},
		},
		{
			name: "synthetic_single_space_fallback",
			output: "Admin State State Type Interface Name\n" +
				"-------------------------------------\n" +
				"Enabled Connected Dedicated EnterpriseVPN-Client\n",
			wantNames: []string{"EnterpriseVPN-Client"},
		},
	}

	for _, tc := range samples {
		t.Run(tc.name, func(t *testing.T) {
			adapters, ok := parseNetshAdaptersForMode(tc.output, infra.WindowsDriverDCO)
			if !ok {
				t.Fatalf("expected validTable=true")
			}
			if len(adapters) != len(tc.wantNames) {
				t.Fatalf("got %d adapters (%+v), want %v", len(adapters), adapters, tc.wantNames)
			}
			for i, want := range tc.wantNames {
				if adapters[i].Name != want {
					t.Fatalf("adapter[%d].Name = %q, want %q", i, adapters[i].Name, want)
				}
			}
		})
	}
}

func TestWindowsEnvironmentAutostartMgrOrDefaultWiresTaskFolderAndServiceCheck(t *testing.T) {
	t.Parallel()
	progData := filepath.Join(t.TempDir(), "ProgramData")
	env := &WindowsEnvironmentManager{
		Runtime: &WindowsRuntime{
			ProgramDataDir: progData,
			IsElevatedFn:   func() bool { return true },
		},
	}
	auto := env.autostartMgrOrDefault()
	if auto.DeleteTaskFolderFn == nil {
		t.Fatal("autostartMgrOrDefault must wire DeleteTaskFolderFn")
	}
	if auto.HasServiceInstalledFn == nil {
		t.Fatal("autostartMgrOrDefault must wire HasServiceInstalledFn")
	}
}

func TestWindowsEnvironmentCoLocatedServerAndZeroResidue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	prof := LoadedProfile{
		Bound:       true,
		ProfileHash: "11223344556677889900aabbccddeeff",
		Profile:     domain.ClientOverlayProfile{ProfileName: "corp-hq"},
	}
	pnpEnumDriversOut := "Microsoft PnP Utility\r\n\r\nPublished Name:     oem19.inf\r\nOriginal Name:      ovpn-dco.inf\r\n"
	netshNoAdapters := "Admin State    State          Type             Interface Name\r\n-------------------------------------------------------------------------\r\nEnabled        Connected      Dedicated        Ethernet\r\n"

	makeTestEnv := func(t *testing.T, hasServer bool) (envMgr *WindowsEnvironmentManager, enterpriseRoot string, runtimeRoot string, vault *VaultStore, deleteDriverCalls *[]string) {
		t.Helper()
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		enterpriseRoot = filepath.Join(progData, "EnterpriseVPN")
		runtimeRoot = filepath.Join(enterpriseRoot, "runtime")
		binDir := filepath.Join(enterpriseRoot, "bin")
		svcDir := filepath.Join(enterpriseRoot, "service")
		svcLogsDir := filepath.Join(svcDir, "logs")
		vaultDir := filepath.Join(tmp, "LocalAppData", "EnterpriseVPN", "client")
		for _, d := range []string{runtimeRoot, binDir, svcLogsDir, vaultDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		var delCalls []string
		deleteDriverCalls = &delCalls

		rt := &WindowsRuntime{
			ProgramDataDir: progData,
			DriverStoreDir: filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:   func() bool { return true },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch base {
				case "netsh.exe":
					return []byte(netshNoAdapters), 0, nil
				case "pnputil.exe":
					if len(args) > 0 && args[0] == "/enum-drivers" {
						return []byte(pnpEnumDriversOut), 0, nil
					}
					if len(args) > 1 && args[0] == "/delete-driver" {
						delCalls = append(delCalls, args[1])
						return []byte("Driver package deleted successfully."), 0, nil
					}
				}
				return []byte("ok"), 0, nil
			},
		}
		svcMgr := &WindowsServiceManager{
			ServiceBinDir:  binDir,
			ServiceCredDir: svcDir,
			IsElevatedFn:   func() bool { return true },
			OpenSCMFn:      func() (windowsSCM, error) { return newFakeWinSCM(), nil },
			RunCmdFn:       rt.RunCmdFn,
		}
		autoMgr := &WindowsAutostartManager{
			BinDir:             binDir,
			IsElevatedFn:       func() bool { return true },
			DeleteTaskFolderFn: func(string) error { return nil },
			RunCmdFn: func(_ context.Context, _ string, _ ...string) ([]byte, int, error) {
				return []byte("not found"), 1, os.ErrNotExist
			},
		}
		envMgr = &WindowsEnvironmentManager{
			Runtime:            rt,
			ServiceManager:     svcMgr,
			AutostartManager:   autoMgr,
			HasServerServiceFn: func() bool { return hasServer },
		}
		vault = NewVaultStore(vaultDir)
		return
	}

	// 1. Co-located server binary present:
	//    Inspect reports OS-managed driver; Cleanup preserves shared runtime\ and never calls pnputil /delete-driver.
	{
		envMgr, _, runtimeRoot, vault, delCalls := makeTestEnv(t, true)
		fp := envMgr.Inspect(ctx, prof, vault)
		if !fp.DriverInstalled || fp.DriverSummary != "ovpn-dco（系统驱动库托管）" {
			t.Fatalf("expected Inspect to report OS-managed driver, got %+v", fp)
		}
		res, err := envMgr.Cleanup(ctx, CleanupOptions{Profile: prof, Vault: vault, PurgeUserData: true})
		if err != nil || !res.OK {
			t.Fatalf("Cleanup with co-located server failed: res=%+v err=%v", res, err)
		}
		if len(*delCalls) != 0 {
			t.Fatalf("Cleanup MUST NOT call pnputil /delete-driver: calls=%v", *delCalls)
		}
		if _, err := os.Stat(runtimeRoot); err != nil {
			t.Fatalf("expected shared runtime dir preserved for co-located server: %v", err)
		}
	}

	// 2. Standalone client with crash temp artifacts:
	//    Cleanup sweeps runtime\, service\logs\.ovpn-logrot-*.tmp, vault .vault-*.tmp, and EnterpriseVPN\ to 100% zero residue,
	//    never invokes pnputil /delete-driver, and reports HasSystemFootprint=false / HasRemovableSystemComponents=false.
	{
		envMgr, enterpriseRoot, runtimeRoot, vault, delCalls := makeTestEnv(t, false)
		logRotTmp := filepath.Join(enterpriseRoot, "service", "logs", ".ovpn-logrot-9999-dead.tmp")
		if err := os.WriteFile(logRotTmp, []byte("tmp"), 0o600); err != nil {
			t.Fatal(err)
		}
		vaultTmp := filepath.Join(vault.BaseDir, ".vault-9999-dead.tmp")
		if err := os.WriteFile(vaultTmp, []byte("tmp"), 0o600); err != nil {
			t.Fatal(err)
		}

		res, err := envMgr.Cleanup(ctx, CleanupOptions{Profile: prof, Vault: vault, PurgeUserData: true})
		if err != nil || !res.OK {
			t.Fatalf("Cleanup failed: res=%+v err=%v", res, err)
		}
		if len(*delCalls) != 0 {
			t.Fatalf("Cleanup MUST NOT call pnputil /delete-driver: calls=%v", *delCalls)
		}
		if res.Environment.HasSystemFootprint || res.Environment.HasRemovableSystemComponents || res.Environment.NeedsElevationForSystemCleanup {
			t.Fatalf("expected clean footprint after uninstall (DriverStore package is OS-managed), got %+v", res.Environment)
		}
		for _, gone := range []string{
			runtimeRoot,
			logRotTmp,
			enterpriseRoot,
			vaultTmp,
			vault.BaseDir,
			filepath.Dir(vault.BaseDir),
		} {
			if _, err := os.Lstat(gone); !os.IsNotExist(err) {
				t.Fatalf("expected %s completely pruned to zero residue, err=%v", gone, err)
			}
		}
	}
}

func TestWindowsCleanupTempWebViewFallbackAndCrossAccountVaultTemps(t *testing.T) {
	t.Parallel()

	// 1. %TEMP%\EnterpriseVPN\webview2-client dead-PID run-* dirs are cleaned and EnterpriseVPN pruned,
	//    while live run-<currentPID>-* sibling is preserved.
	{
		fakeTemp := t.TempDir()
		evpnTemp := filepath.Join(fakeTemp, "EnterpriseVPN")
		wvDir := filepath.Join(evpnTemp, "webview2-client")
		deadRun := filepath.Join(wvDir, "run-999999-dead")
		if err := os.MkdirAll(deadRun, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(deadRun, "cache.dat"), []byte("dead"), 0o600); err != nil {
			t.Fatal(err)
		}
		cleanupWindowsTempWebViewFallback(fakeTemp)
		if _, err := os.Lstat(evpnTemp); !os.IsNotExist(err) {
			t.Fatalf("expected empty %%TEMP%%\\EnterpriseVPN removed, err=%v", err)
		}
	}
	{
		fakeTemp := t.TempDir()
		wvDir := filepath.Join(fakeTemp, "EnterpriseVPN", "webview2-client")
		liveRun := filepath.Join(wvDir, fmt.Sprintf("run-%d-live", os.Getpid()))
		deadRun := filepath.Join(wvDir, "run-999999-dead")
		for _, d := range []string{liveRun, deadRun} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		cleanupWindowsTempWebViewFallback(fakeTemp)
		if _, err := os.Lstat(deadRun); !os.IsNotExist(err) {
			t.Fatalf("expected dead WebView2 run dir removed, err=%v", err)
		}
		if _, err := os.Stat(liveRun); err != nil {
			t.Fatalf("expected live WebView2 run dir preserved, err=%v", err)
		}
	}

	// 2. Cross-account cleanup sweeps orphaned .vault-*.tmp in altVaultDir so client\ + EnterpriseVPN\ prune cleanly.
	{
		fakeLocalApp := filepath.Join(t.TempDir(), "LocalAppData")
		evpnRoot := filepath.Join(fakeLocalApp, "EnterpriseVPN")
		altClient := filepath.Join(evpnRoot, "client")
		if err := os.MkdirAll(altClient, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(altClient, ".vault-12345.tmp"), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		cleanupWindowsCrossAccountUserDirs("", LoadedProfile{}, false, []string{fakeLocalApp})
		if _, err := os.Lstat(evpnRoot); !os.IsNotExist(err) {
			t.Fatalf("expected cross-account EnterpriseVPN pruned after .vault-*.tmp sweep, err=%v", err)
		}
	}
}

func TestWindowsRemoveDirIfEmptyAndCrossAccountBlockAncestorJunctions(t *testing.T) {
	t.Parallel()

	// 1. removeDirIfEmptyWindows MUST reject an empty directory when an ancestor is an NTFS junction.
	{
		tmp := t.TempDir()
		victimRoot := filepath.Join(tmp, "VictimRoot")
		victimEmpty := filepath.Join(victimRoot, "empty-sub")
		if err := os.MkdirAll(victimEmpty, 0o700); err != nil {
			t.Fatal(err)
		}
		ancestorJunction := filepath.Join(tmp, "AncestorJunction")
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", ancestorJunction, victimRoot).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s failed: %v (%s)", ancestorJunction, err, string(out))
		}
		if removeDirIfEmptyWindows(filepath.Join(ancestorJunction, "empty-sub")) {
			t.Fatal("SECURITY VIOLATION: removeDirIfEmptyWindows followed ancestor NTFS junction")
		}
		if _, err := os.Stat(victimEmpty); err != nil {
			t.Fatalf("SECURITY VIOLATION: victim empty subdir was deleted through ancestor junction: %v", err)
		}
	}

	// 2. cleanupWindowsCrossAccountUserDirs MUST NOT touch victim dirs/files when %LOCALAPPDATA%\EnterpriseVPN
	//    or %LOCALAPPDATA%\EnterpriseVPN\client is an NTFS junction.
	{
		tmp := t.TempDir()
		victimDir := filepath.Join(tmp, "VictimTarget")
		victimClient := filepath.Join(victimDir, "client")
		victimEmptySub := filepath.Join(victimDir, "empty-client")
		victimSess := filepath.Join(victimClient, "sessions")
		for _, d := range []string{victimSess, victimEmptySub} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		hash := "0123456789abcdef0123456789abcdef"
		victimVault := filepath.Join(victimClient, hash+".json")
		victimTmp := filepath.Join(victimClient, ".vault-99999.tmp")
		victimSessFile := filepath.Join(victimSess, "keep.dat")
		for _, f := range []string{victimVault, victimTmp, victimSessFile} {
			if err := os.WriteFile(f, []byte("KEEP"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		fakeLocalApp1 := filepath.Join(tmp, "LocalAppAncestorJunc")
		if err := os.MkdirAll(fakeLocalApp1, 0o700); err != nil {
			t.Fatal(err)
		}
		evpnJunc := filepath.Join(fakeLocalApp1, "EnterpriseVPN")
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", evpnJunc, victimDir).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s failed: %v (%s)", evpnJunc, err, string(out))
		}

		fakeLocalApp2 := filepath.Join(tmp, "LocalAppClientJunc")
		evpnReal := filepath.Join(fakeLocalApp2, "EnterpriseVPN")
		if err := os.MkdirAll(evpnReal, 0o700); err != nil {
			t.Fatal(err)
		}
		clientJunc := filepath.Join(evpnReal, "client")
		if out, err := exec.Command("cmd.exe", "/c", "mklink", "/J", clientJunc, victimClient).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s failed: %v (%s)", clientJunc, err, string(out))
		}

		prof := LoadedProfile{Bound: true, ProfileHash: hash}
		cleanupWindowsCrossAccountUserDirs("", prof, false, []string{fakeLocalApp1, fakeLocalApp2})

		for _, p := range []string{victimVault, victimTmp, victimSessFile, victimEmptySub} {
			if _, err := os.Stat(p); err != nil {
				t.Fatalf("SECURITY VIOLATION: cross-account cleanup touched %s through junction: %v", p, err)
			}
		}
	}

	// 3. Normal cross-account cleanup removes alt vault file, .vault-*.tmp, sessions\, and prunes empty dirs.
	{
		tmp := t.TempDir()
		hash := "0123456789abcdef0123456789abcdef"
		fakeLocalApp := filepath.Join(tmp, "OtherUserLocalApp")
		evpnRoot := filepath.Join(fakeLocalApp, "EnterpriseVPN")
		altClient := filepath.Join(evpnRoot, "client")
		altSess := filepath.Join(altClient, "sessions")
		if err := os.MkdirAll(altSess, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(altClient, hash+".json"), []byte(`{"v":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(altClient, ".vault-dead.tmp"), []byte("tmp"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(altSess, "sess.tmp"), []byte("s"), 0o600); err != nil {
			t.Fatal(err)
		}

		prof := LoadedProfile{Bound: true, ProfileHash: hash}
		cleanupWindowsCrossAccountUserDirs(filepath.Join(tmp, "PrimaryVault"), prof, false, []string{fakeLocalApp})
		if _, err := os.Lstat(evpnRoot); !os.IsNotExist(err) {
			t.Fatalf("expected normal cross-account EnterpriseVPN pruned cleanly, err=%v", err)
		}
	}
}

func TestWindowsHasClientRuntimeFilesIgnoresOwnProcessRetiredTemp(t *testing.T) {
	t.Parallel()

	prof := LoadedProfile{
		Bound:       true,
		ProfileHash: "11223344556677889900aabbccddeeff",
		Profile:     domain.ClientOverlayProfile{ProfileName: "corp-hq"},
	}

	makeMgr := func(progData string) *WindowsEnvironmentManager {
		binDir := filepath.Join(progData, "EnterpriseVPN", "bin")
		svcDir := filepath.Join(progData, "EnterpriseVPN", "service")
		return &WindowsEnvironmentManager{
			Runtime: &WindowsRuntime{
				ProgramDataDir: progData,
				IsElevatedFn:   func() bool { return true },
			},
			ServiceManager: &WindowsServiceManager{
				ServiceBinDir:  binDir,
				ServiceCredDir: svcDir,
			},
			AutostartManager: &WindowsAutostartManager{
				BinDir: binDir,
			},
		}
	}

	// 1. bin\ containing ONLY our own process's retired .old-<os.Getpid()>-*.tmp MUST report RuntimeFilesPresent=false.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		binDir := filepath.Join(progData, "EnterpriseVPN", "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		ownRetired := filepath.Join(binDir, fmt.Sprintf(".old-%d-abcdef1234567890.tmp", os.Getpid()))
		if err := os.WriteFile(ownRetired, []byte("self-retired"), 0o600); err != nil {
			t.Fatal(err)
		}
		mgr := makeMgr(progData)
		if mgr.hasClientRuntimeFiles(prof, false, false) {
			t.Fatal("hasClientRuntimeFiles must ignore own process's retired .old-<pid>-*.tmp in bin\\")
		}
		// Co-located server alongside our own retired temp must also report false.
		if err := os.WriteFile(filepath.Join(binDir, "enterprise-vpn-server.exe"), []byte("srv"), 0o700); err != nil {
			t.Fatal(err)
		}
		if mgr.hasClientRuntimeFiles(prof, true, false) {
			t.Fatal("hasClientRuntimeFiles must ignore own process's retired .old-<pid>-*.tmp when co-located with server")
		}
	}

	// 2. Another PID's stale .old-999999-*.tmp MUST still report RuntimeFilesPresent=true.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		binDir := filepath.Join(progData, "EnterpriseVPN", "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		staleOther := filepath.Join(binDir, ".old-999999-deadbeef.tmp")
		if err := os.WriteFile(staleOther, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		mgr := makeMgr(progData)
		if !mgr.hasClientRuntimeFiles(prof, false, false) {
			t.Fatal("hasClientRuntimeFiles must still detect stale .old-<otherpid>-*.tmp")
		}
		if !mgr.hasClientRuntimeFiles(prof, true, false) {
			t.Fatal("hasClientRuntimeFiles must still detect stale .old-<otherpid>-*.tmp alongside server")
		}
	}

	// 3. Truly empty bin\ (no own retired temp) MUST still report RuntimeFilesPresent=true.
	{
		progData := filepath.Join(t.TempDir(), "ProgramData")
		binDir := filepath.Join(progData, "EnterpriseVPN", "bin")
		if err := os.MkdirAll(binDir, 0o700); err != nil {
			t.Fatal(err)
		}
		mgr := makeMgr(progData)
		if !mgr.hasClientRuntimeFiles(prof, false, false) {
			t.Fatal("hasClientRuntimeFiles must detect leftover empty bin\\ dir")
		}
	}
}

func TestWindowsEnvironmentServer2016TAPInspectAndCleanupSetupAPIFallback(t *testing.T) {
	ctx := context.Background()

	prof := LoadedProfile{
		Bound:       true,
		ProfileHash: "fedcba9876543210fedcba9876543210",
		Profile:     domain.ClientOverlayProfile{ProfileName: "srv2016-tap"},
	}
	zb, _, err := bundled.BuildDeterministicZip(bundled.KindClient, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelOpenVPNExe, Role: "openvpn", Data: []byte("stub-ovpn")},
		{RelPath: bundled.RelTapctlExe, Role: "tapctl", Data: []byte("stub-tapctl")},
		{RelPath: bundled.RelDriverInf, Role: "driver", Data: []byte("dco-inf")},
		{RelPath: bundled.RelTapDriverInf, Role: "driver_tap", Data: []byte("tap-inf")},
	})
	if err != nil {
		t.Fatal(err)
	}
	fakeBundle, err := bundled.OpenSingleArchive(zb)
	if err != nil {
		t.Fatal(err)
	}

	enumDriversOut := `Microsoft PnP Utility

Published Name:     oem55.inf
Original Name:      oemvista.inf
Provider Name:      TAP-Windows Provider V9

Published Name:     oem56.inf
Original Name:      oemvista.inf
Provider Name:      SparkLabs Viscosity
`

	// Case 1: Server 2016 TAP-mode Inspect & Cleanup removes EnterpriseVPN-Client adapter and EnterpriseVPN dir
	//         to zero residue while leaving Windows DriverStore packages intact.
	{
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		rtRoot := filepath.Join(progData, "EnterpriseVPN", "runtime")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}

		var deletedInfs []string
		var adapterDeleted bool
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return fakeBundle, nil },
			DriverModeFn:         func() infra.WindowsDriverMode { return infra.WindowsDriverTAP },
			RunCmdFn: func(_ context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				switch {
				case base == "netsh.exe":
					if adapterDeleted {
						return []byte("Admin State State Type Interface Name\r\n-----\r\nEnabled Connected Dedicated Ethernet\r\n"), 0, nil
					}
					return []byte("Admin State State Type Interface Name\r\n-----\r\nEnabled Disconnected Dedicated EnterpriseVPN-Client\r\n"), 0, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					if adapterDeleted {
						return []byte(""), 0, nil
					}
					return []byte("{9999-8888}\tEnterpriseVPN-Client\troot\\tap0901\n"), 0, nil
				case base == "tapctl.exe" && len(args) > 1 && args[0] == "delete":
					adapterDeleted = true
					return []byte("deleted"), 0, nil
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
					return []byte(enumDriversOut), 0, nil
				case base == "pnputil.exe" && len(args) > 1 && args[0] == "/delete-driver":
					deletedInfs = append(deletedInfs, args[1])
					return []byte("Driver package deleted."), 0, nil
				default:
					return []byte("ok"), 0, nil
				}
			},
		}
		mgr := &WindowsEnvironmentManager{
			Runtime: rt,
			ServiceManager: &WindowsServiceManager{
				ServiceCredDir: filepath.Join(progData, "EnterpriseVPN", "service"),
				ServiceBinDir:  filepath.Join(progData, "EnterpriseVPN", "bin"),
				IsElevatedFn:   func() bool { return true },
				OpenSCMFn:      func() (windowsSCM, error) { return newFakeWinSCM(), nil },
				RunCmdFn:       rt.RunCmdFn,
			},
			HasServerServiceFn: func() bool { return false },
			verifyAdminOwnerFn: func(string) error { return nil },
		}

		vault := NewVaultStore(filepath.Join(tmp, "vault"))
		fp := mgr.Inspect(ctx, prof, vault)
		if !fp.DriverInstalled || fp.DriverName != "tap-windows6" || fp.DriverSummary != "tap-windows6（系统驱动库托管）" {
			t.Fatalf("Inspect(Server 2016 TAP) unexpected: %+v", fp)
		}

		res, err := mgr.Cleanup(ctx, CleanupOptions{Profile: prof, Vault: vault, PurgeUserData: true})
		if err != nil {
			t.Fatalf("Cleanup(Server 2016 TAP) failed: %v", err)
		}
		if !adapterDeleted {
			t.Fatal("expected EnterpriseVPN-Client adapter deleted")
		}
		if len(deletedInfs) != 0 {
			t.Fatalf("Cleanup MUST NOT delete Windows DriverStore driver packages, got %v", deletedInfs)
		}
		if res.Environment.HasSystemFootprint || res.Environment.HasRemovableSystemComponents {
			t.Fatalf("expected clean footprint after uninstall, got %+v", res.Environment)
		}
		if _, statErr := os.Lstat(filepath.Join(progData, "EnterpriseVPN")); !os.IsNotExist(statErr) {
			t.Fatalf("expected zero-residue cleanup of EnterpriseVPN dir, statErr=%v", statErr)
		}
	}

	// Case 2: Client Cleanup MUST NOT silently succeed when EnterpriseVPN-Client is installed
	//         but tapctl list fails; and every probe call must carry a bounded context deadline.
	{
		tmp := t.TempDir()
		progData := filepath.Join(tmp, "ProgramData")
		rtRoot := filepath.Join(progData, "EnterpriseVPN", "runtime")
		if err := os.MkdirAll(rtRoot, 0o700); err != nil {
			t.Fatal(err)
		}

		sawDeadlineOnProbe := true
		rt := &WindowsRuntime{
			ProgramDataDir:       progData,
			DriverStoreDir:       filepath.Join(tmp, "EmptyDriverStore"),
			IsElevatedFn:         func() bool { return true },
			EnsureAdminOwnerFn:   func(string) error { return nil },
			VerifyAdminOwnerFn:   func(string) error { return nil },
			VerifyAncestorDACLFn: func(string) error { return nil },
			BundleFn:             func() (*bundled.Bundle, error) { return fakeBundle, nil },
			DriverModeFn:         func() infra.WindowsDriverMode { return infra.WindowsDriverTAP },
			RunCmdFn: func(cmdCtx context.Context, name string, args ...string) ([]byte, int, error) {
				base := strings.ToLower(filepath.Base(name))
				if base == "pnputil.exe" || base == "tapctl.exe" || base == "netsh.exe" {
					if _, ok := cmdCtx.Deadline(); !ok {
						sawDeadlineOnProbe = false
					}
				}
				switch {
				case base == "netsh.exe":
					return []byte("Admin State State Type Interface Name\r\n-----\r\nEnabled Disconnected Dedicated EnterpriseVPN-Client\r\n"), 0, nil
				case base == "tapctl.exe" && len(args) > 0 && args[0] == "list":
					return nil, 1, errors.New("tapctl list failed")
				case base == "pnputil.exe" && len(args) > 0 && args[0] == "/enum-drivers":
					return []byte(enumDriversOut), 0, nil
				default:
					return []byte("ok"), 0, nil
				}
			},
		}
		mgr := &WindowsEnvironmentManager{
			Runtime: rt,
			ServiceManager: &WindowsServiceManager{
				ServiceCredDir: filepath.Join(progData, "EnterpriseVPN", "service"),
				ServiceBinDir:  filepath.Join(progData, "EnterpriseVPN", "bin"),
				IsElevatedFn:   func() bool { return true },
				OpenSCMFn:      func() (windowsSCM, error) { return newFakeWinSCM(), nil },
				RunCmdFn:       rt.RunCmdFn,
			},
			HasServerServiceFn: func() bool { return false },
			verifyAdminOwnerFn: func(string) error { return nil },
		}

		vault := NewVaultStore(filepath.Join(tmp, "vault"))
		res, err := mgr.Cleanup(ctx, CleanupOptions{Profile: prof, Vault: vault, PurgeUserData: true})
		if err == nil || res.OK {
			t.Fatalf("expected Cleanup to fail loudly when tapctl list fails while adapter is installed, got res=%+v err=%v", res, err)
		}
		if !sawDeadlineOnProbe {
			t.Fatal("expected every pnputil/tapctl/netsh probe context to carry a bounded deadline")
		}
	}
}

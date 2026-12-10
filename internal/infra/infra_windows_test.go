//go:build windows

package infra

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

func TestWindowsACLManagerArgumentsZeroRecursiveT(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sampleFile := filepath.Join(dir, "sample.txt")
	if err := os.WriteFile(sampleFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls [][]string
	acl := &WindowsACLManager{
		IcaclsPath: `C:\Windows\System32\icacls.exe`,
		RunCmd: func(exe string, args ...string) ([]byte, error) {
			calls = append(calls, append([]string{exe}, args...))
			return []byte("processed 1 files"), nil
		},
	}

	ops := []error{
		acl.LockPrivateDir(dir),
		acl.LockPrivateFile(sampleFile),
		acl.LockDataRootDir(dir),
		acl.GrantServiceDirTraverse(dir),
		acl.GrantServiceRead(sampleFile),
		acl.GrantServiceExec(sampleFile),
		acl.GrantServiceRWDir(dir),
		acl.EnsureLogDirAccess(dir),
		acl.RestrictServiceRWFile(sampleFile),
		acl.RestrictRuntimeDir(dir),
	}
	for i, err := range ops {
		if err != nil {
			t.Fatalf("acl op[%d] failed: %v", i, err)
		}
	}
	if len(calls) != 10 {
		t.Fatalf("expected 10 icacls invocations, got %d", len(calls))
	}

	for _, call := range calls {
		joined := strings.Join(call, " ")
		if !strings.Contains(joined, " /L ") {
			t.Errorf("icacls call missing /L: %s", joined)
		}
		for _, arg := range call {
			if strings.EqualFold(arg, "/T") {
				t.Fatalf("FORBIDDEN /T recursive flag detected in icacls call: %s", joined)
			}
		}
		if !strings.Contains(joined, "*S-1-5-32-544") || !strings.Contains(joined, "*S-1-5-18") {
			t.Errorf("icacls call missing Well-Known SIDs: %s", joined)
		}
		if strings.Contains(joined, "NT SERVICE\\") {
			t.Fatalf("native EnterpriseVPN-Server runs as SYSTEM and must not reference NT SERVICE\\ principals: %s", joined)
		}
	}
}

func TestWindowsNetworkInspectorLiveEphemeralListenersAndProcessOwner(t *testing.T) {
	t.Parallel()

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	tcpPort := tcpLn.Addr().(*net.TCPAddr).Port

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	udpPort := udpConn.LocalAddr().(*net.UDPAddr).Port

	insp := NewSystemNetworkInspector()
	if up, err := insp.IsPortListening(domain.ProtoTCP, tcpPort, "127.0.0.1"); err != nil || !up {
		t.Fatalf("expected ephemeral TCP port %d listening: up=%v err=%v", tcpPort, up, err)
	}
	if up, err := insp.IsPortListening(domain.ProtoUDP, udpPort, "127.0.0.1"); err != nil || !up {
		t.Fatalf("expected ephemeral UDP port %d listening: up=%v err=%v", udpPort, up, err)
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := insp.VerifyLocalTCPPortOwner(tcpPort, selfExe); err != nil {
		t.Fatalf("VerifyLocalTCPPortOwner failed for own process %s: %v", selfExe, err)
	}
	if err := insp.VerifyLocalTCPPortOwner(tcpPort, `C:\Fake\NotThisProcess.exe`); !errors.Is(err, ErrMgmtOwnerMismatch) {
		t.Fatalf("expected ErrMgmtOwnerMismatch for wrong exe path, got %v", err)
	}

	// Read-only registry check must not error.
	if _, err := insp.IsIPv4ForwardingEnabled(); err != nil {
		t.Fatalf("IsIPv4ForwardingEnabled failed: %v", err)
	}
}

func TestBuildAdminRelaunchArgsDeduplicatesWaitExitPID(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   []string
		pid  int
		want []string
	}{
		{
			name: "empty args",
			in:   nil,
			pid:  4321,
			want: []string{"--wait-exit-pid", "4321"},
		},
		{
			name: "preserve gui flags",
			in:   []string{"gui", "--data-dir", `C:\My Data`, "--debug"},
			pid:  4321,
			want: []string{"--wait-exit-pid", "4321", "gui", "--data-dir", `C:\My Data`, "--debug"},
		},
		{
			name: "strip duplicate wait-exit-pid variants",
			in: []string{
				"--wait-exit-pid", "1111",
				"--wait-exit-pid=2222",
				"-wait-exit-pid", "3333",
				"-wait-exit-pid=4444",
				"--data-dir", `C:\ovpn\data`,
				"--wait-exit-pid",
			},
			pid:  9876,
			want: []string{"--wait-exit-pid", "9876", "--data-dir", `C:\ovpn\data`},
		},
		{
			name: "preserve args after double dash",
			in:   []string{"--wait-exit-pid", "1111", "--", "--wait-exit-pid", "keep"},
			pid:  5555,
			want: []string{"--wait-exit-pid", "5555", "--", "--wait-exit-pid", "keep"},
		},
	}

	for _, tc := range cases {
		got := buildAdminRelaunchArgs(tc.in, tc.pid)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: buildAdminRelaunchArgs(%v, %d) = %v, want %v", tc.name, tc.in, tc.pid, got, tc.want)
		}
	}
}

func TestExtractBundledServerRuntimeIsolatedTempDir(t *testing.T) {
	t.Parallel()
	target := filepath.Join(t.TempDir(), "openvpn-runtime")
	mf, fp, err := ExtractBundledServerRuntime(target)
	if err != nil {
		t.Fatalf("ExtractBundledServerRuntime failed: %v", err)
	}
	if len(mf.Files) != 13 || len(fp) != 64 {
		t.Fatalf("unexpected extracted runtime manifest: files=%d fp=%q", len(mf.Files), fp)
	}
	wantExtracted := map[string]bool{
		`bin/libcrypto-3-x64.dll`:    true,
		`bin/libpkcs11-helper-1.dll`: true,
		`bin/libssl-3-x64.dll`:       true,
		`bin/openvpn.exe`:            true,
		`bin/tapctl.exe`:             true,
		`bin/vcruntime140.dll`:       true,
		`driver-tap/OemVista.inf`:    true,
		`driver-tap/tap0901.cat`:     true,
		`driver-tap/tap0901.sys`:     true,
		`driver/ovpn-dco.cat`:        true,
		`driver/ovpn-dco.inf`:        true,
		`driver/ovpn-dco.sys`:        true,
		`license.txt`:                true,
		`manifest.json`:              true,
	}
	gotExtracted := make(map[string]bool)
	if err := filepath.WalkDir(target, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(target, p)
		if err != nil {
			return err
		}
		gotExtracted[filepath.ToSlash(rel)] = true
		return nil
	}); err != nil {
		t.Fatalf("WalkDir extracted runtime: %v", err)
	}
	if !reflect.DeepEqual(gotExtracted, wantExtracted) {
		t.Fatalf("extracted runtime file set mismatch:\ngot:  %v\nwant: %v", gotExtracted, wantExtracted)
	}
}

func TestWindowsDefaultDataDirAndUserProfileHardening(t *testing.T) {
	t.Parallel()

	defaultDir := DefaultServerDataDir()
	if !strings.HasSuffix(strings.ToLower(defaultDir), `\enterprisevpn\server`) {
		t.Fatalf("unexpected DefaultServerDataDir: %q", defaultDir)
	}
	if IsUnderUserProfile(defaultDir) {
		t.Fatalf("default machine data dir %q must NOT be flagged as UnderUserProfile", defaultDir)
	}
	if !IsUnderUserProfile(`C:\Users\another-account\Downloads\data`) {
		t.Fatal("expected cross-account C:\\Users\\... path flagged as UnderUserProfile")
	}

	// Launching enterprise-vpn-server.exe directly from Downloads without --data-dir must resolve
	// machine-level DataDir and NOT flag UnderUserProfile.
	p := ResolveRuntimePaths(`C:\Users\alice\Downloads`, "", "")
	if !strings.EqualFold(p.DataDir, defaultDir) {
		t.Fatalf("ResolveRuntimePaths default DataDir = %q, want %q", p.DataDir, defaultDir)
	}
	if p.UnderUserProfile {
		t.Fatalf("expected UnderUserProfile=false when app is in Downloads but DataDir is %q", p.DataDir)
	}

	// Explicit --data-dir under C:\Users\... must still be flagged.
	pExplicitUser := ResolveRuntimePaths(`C:\Program Files\EnterpriseVPN`, `C:\Users\alice\Desktop\data`, "")
	if !pExplicitUser.UnderUserProfile {
		t.Fatal("expected UnderUserProfile=true when explicit --data-dir is under C:\\Users")
	}
}

func TestWindowsRuntimeCleanupManagedMarkerAndDriverGuard(t *testing.T) {
	t.Parallel()

	// 1. Parse both English and Simplified Chinese pnputil /enum-drivers outputs.
	enOut := `Microsoft PnP Utility

Published Name:     oem12.inf
Original Name:      other.inf
Provider Name:      Other

Published Name:     oem42.inf
Original Name:      ovpn-dco.inf
Provider Name:      OpenVPN, Inc.
`
	zhOut := `Microsoft PnP 工具

发布名称:     oem77.inf
原始名称:     ovpn-dco.inf
提供程序名称: OpenVPN, Inc.
`
	if got := ParsePnputilDriverInfsForMode(enOut, WindowsDriverDCO); !reflect.DeepEqual(got, []string{"oem42.inf"}) {
		t.Fatalf("English pnputil parse = %v, want [oem42.inf]", got)
	}
	if got := ParsePnputilDriverInfsForMode(zhOut, WindowsDriverDCO); !reflect.DeepEqual(got, []string{"oem77.inf"}) {
		t.Fatalf("Chinese pnputil parse = %v, want [oem77.inf]", got)
	}

	// 2. External OpenVPN directory WITHOUT managed marker must NEVER be deleted or touch pnputil,
	//    but MUST still delete this platform's dedicated EnterpriseVPN-Server adapter via staged tapctl.
	extDir := filepath.Join(t.TempDir(), "external-openvpn")
	if err := os.MkdirAll(filepath.Join(extDir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(extDir, "bin", "openvpn.exe"), []byte("official"), 0o755)
	fakeTapZip0, _, err := bundled.BuildDeterministicZip(bundled.KindServer, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelTapctlExe, Role: "tapctl", Data: []byte("fake-tapctl")},
	})
	if err != nil {
		t.Fatalf("BuildDeterministicZip: %v", err)
	}
	fakeTapBundle0, err := bundled.OpenSingleArchive(fakeTapZip0)
	if err != nil {
		t.Fatalf("OpenSingleArchive: %v", err)
	}
	extEntRoot := filepath.Join(t.TempDir(), "EnterpriseVPN")
	extRtRoot := filepath.Join(extEntRoot, "runtime")
	pnputilCalled := false
	deletedServerGUID := ""
	resExt, err := cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		enterpriseRootDir:  extEntRoot,
		runtimeRootDir:     extRtRoot,
		openVPNDir:         extDir,
		explicitOpenVPNDir: true,
		acl:                &NoopACLManager{},
		bundleFn:           func() (*bundled.Bundle, error) { return fakeTapBundle0, nil },
		runCmd: func(exe string, args ...string) ([]byte, error) {
			base := strings.ToLower(filepath.Base(exe))
			if strings.Contains(base, "pnputil") {
				pnputilCalled = true
				return nil, nil
			}
			if strings.Contains(base, "tapctl") && len(args) > 0 && args[0] == "list" {
				return []byte("{11111111-1111-1111-1111-111111111111}\tEnterpriseVPN-Server\tovpn-dco\n{22222222-2222-2222-2222-222222222222}\tOtherVPN\tovpn-dco\n"), nil
			}
			if strings.Contains(base, "tapctl") && len(args) >= 2 && args[0] == "delete" {
				deletedServerGUID = args[1]
				return []byte("deleted"), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("cleanup external dir failed: %v", err)
	}
	if pnputilCalled {
		t.Fatalf("external dir must NEVER invoke pnputil")
	}
	if deletedServerGUID != "{11111111-1111-1111-1111-111111111111}" {
		t.Fatalf("expected EnterpriseVPN-Server adapter deleted even for external OpenVPN dir, got deleted=%q", deletedServerGUID)
	}
	if _, err := os.Stat(extDir); err != nil {
		t.Fatalf("external dir must be preserved: %v", err)
	}
	if len(resExt.Steps) == 0 {
		t.Fatal("expected informative step preserving external dir")
	}

	// Build a deterministic stub bundle matching the fake-tapctl bytes used in subcases 3-6.
	fakeTapZip, _, err := bundled.BuildDeterministicZip(bundled.KindServer, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelTapctlExe, Role: "tapctl", Data: []byte("fake-tapctl")},
	})
	if err != nil {
		t.Fatalf("BuildDeterministicZip: %v", err)
	}
	fakeTapBundle, err := bundled.OpenSingleArchive(fakeTapZip)
	if err != nil {
		t.Fatalf("OpenSingleArchive: %v", err)
	}
	fakeBundleFn := func() (*bundled.Bundle, error) { return fakeTapBundle, nil }

	// 3. Managed directory WITH active client EnterpriseVPN-Client adapter deletes only EnterpriseVPN-Server,
	// preserves shared runtime directory, and never calls pnputil /delete-driver.
	managedActiveDir := filepath.Join(t.TempDir(), "managed-active")
	_ = os.MkdirAll(filepath.Join(managedActiveDir, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(managedActiveDir, "bin", "tapctl.exe"), []byte("fake-tapctl"), 0o755)
	if err := WriteManagedRuntimeMarker(managedActiveDir, "fp123"); err != nil {
		t.Fatal(err)
	}
	var pnputilCalls []string
	var deletedAdapterGUIDs []string
	_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		openVPNDir: managedActiveDir,
		bundleFn:   fakeBundleFn,
		acl:        &NoopACLManager{},
		runCmd: func(exe string, args ...string) ([]byte, error) {
			base := strings.ToLower(filepath.Base(exe))
			joined := strings.Join(args, " ")
			switch {
			case base == "tapctl.exe" && joined == "list":
				if len(deletedAdapterGUIDs) == 0 {
					return []byte("{11111111-1111-1111-1111-111111111111}\tEnterpriseVPN-Server\tovpn-dco\n{22222222-2222-2222-2222-222222222222}\tEnterpriseVPN-Client\tovpn-dco\n"), nil
				}
				return []byte("{22222222-2222-2222-2222-222222222222}\tEnterpriseVPN-Client\tovpn-dco\n"), nil
			case base == "tapctl.exe" && len(args) == 2 && args[0] == "delete":
				deletedAdapterGUIDs = append(deletedAdapterGUIDs, args[1])
				return []byte("deleted"), nil
			case strings.Contains(base, "pnputil"):
				pnputilCalls = append(pnputilCalls, joined)
				return []byte(""), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("cleanup managed active dir failed: %v", err)
	}
	if !reflect.DeepEqual(deletedAdapterGUIDs, []string{"{11111111-1111-1111-1111-111111111111}"}) {
		t.Fatalf("expected only EnterpriseVPN-Server deleted, got GUIDs: %v", deletedAdapterGUIDs)
	}
	if len(pnputilCalls) != 0 {
		t.Fatalf("uninstall must never invoke pnputil to mutate DriverStore, got calls: %v", pnputilCalls)
	}
	if _, err := os.Stat(managedActiveDir); err != nil {
		t.Fatalf("expected shared runtime directory preserved while client EnterpriseVPN-Client adapter exists: %v", err)
	}

	// 4. Managed directory with NO co-located client removes managed runtime dir without touching DriverStore.
	managedIdleDir := filepath.Join(t.TempDir(), "managed-idle")
	_ = os.MkdirAll(managedIdleDir, 0o755)
	if err := WriteManagedRuntimeMarker(managedIdleDir, "fp456"); err != nil {
		t.Fatal(err)
	}
	pnputilCalls = nil
	_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		openVPNDir: managedIdleDir,
		bundleFn:   fakeBundleFn,
		acl:        &NoopACLManager{},
		runCmd: func(exe string, args ...string) ([]byte, error) {
			if strings.Contains(strings.ToLower(filepath.Base(exe)), "pnputil") {
				pnputilCalls = append(pnputilCalls, strings.Join(args, " "))
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("cleanup managed idle dir failed: %v", err)
	}
	if len(pnputilCalls) != 0 {
		t.Fatalf("uninstall must never invoke pnputil, got %v", pnputilCalls)
	}
	if _, err := os.Stat(managedIdleDir); !os.IsNotExist(err) {
		t.Fatal("expected managed runtime directory removed")
	}

	// 5. External DCO adapter present (with no co-located client):
	// deletes ONLY EnterpriseVPN-Server, removes managed runtime dir, leaves external adapter & DriverStore intact.
	managedCoexistDir := filepath.Join(t.TempDir(), "managed-coexist")
	_ = os.MkdirAll(filepath.Join(managedCoexistDir, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(managedCoexistDir, "bin", "tapctl.exe"), []byte("fake-tapctl"), 0o755)
	if err := WriteManagedRuntimeMarker(managedCoexistDir, "fp789"); err != nil {
		t.Fatal(err)
	}
	pnputilCalls = nil
	deletedAdapterGUIDs = nil
	_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		openVPNDir: managedCoexistDir,
		bundleFn:   fakeBundleFn,
		acl:        &NoopACLManager{},
		runCmd: func(exe string, args ...string) ([]byte, error) {
			base := strings.ToLower(filepath.Base(exe))
			joined := strings.Join(args, " ")
			switch {
			case base == "tapctl.exe" && joined == "list":
				if len(deletedAdapterGUIDs) == 0 {
					return []byte("{33333333-3333-3333-3333-333333333333}\tEnterpriseVPN-Server\tovpn-dco\n{44444444-4444-4444-4444-444444444444}\tOfficialOpenVPN\tovpn-dco\n"), nil
				}
				return []byte("{44444444-4444-4444-4444-444444444444}\tOfficialOpenVPN\tovpn-dco\n"), nil
			case base == "tapctl.exe" && len(args) == 2 && args[0] == "delete":
				deletedAdapterGUIDs = append(deletedAdapterGUIDs, args[1])
				return []byte("deleted"), nil
			case strings.Contains(base, "pnputil"):
				pnputilCalls = append(pnputilCalls, joined)
				return []byte(""), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("cleanup coexist dir failed: %v", err)
	}
	if !reflect.DeepEqual(deletedAdapterGUIDs, []string{"{33333333-3333-3333-3333-333333333333}"}) {
		t.Fatalf("expected EnterpriseVPN-Server deleted during coexist cleanup, got %v", deletedAdapterGUIDs)
	}
	if len(pnputilCalls) != 0 {
		t.Fatalf("uninstall must never invoke pnputil, got calls: %v", pnputilCalls)
	}
	if _, err := os.Stat(managedCoexistDir); !os.IsNotExist(err) {
		t.Fatalf("expected server managed runtime dir removed when no co-located client exists")
	}

	// 6. Co-located client binary present in bin\ -> preserves shared runtime\ directory!
	coRoot := filepath.Join(t.TempDir(), "EnterpriseVPN")
	coRtDir := filepath.Join(coRoot, "runtime", "fp999")
	_ = os.MkdirAll(filepath.Join(coRtDir, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(coRtDir, "bin", "tapctl.exe"), []byte("fake-tapctl"), 0o755)
	_ = WriteManagedRuntimeMarker(coRtDir, "fp999")
	_ = os.MkdirAll(filepath.Join(coRoot, "bin"), 0o755)
	_ = os.WriteFile(filepath.Join(coRoot, "bin", "enterprise-vpn-client-corp.exe"), []byte("client"), 0o755)
	pnputilCalls = nil
	_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		enterpriseRootDir: coRoot,
		runtimeRootDir:    filepath.Join(coRoot, "runtime"),
		openVPNDir:        coRtDir,
		bundleFn:          fakeBundleFn,
		acl:               &NoopACLManager{},
		runCmd: func(exe string, args ...string) ([]byte, error) {
			if strings.Contains(strings.ToLower(filepath.Base(exe)), "pnputil") {
				pnputilCalls = append(pnputilCalls, strings.Join(args, " "))
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("cleanup with co-located client binary failed: %v", err)
	}
	if len(pnputilCalls) != 0 {
		t.Fatalf("uninstall must never invoke pnputil, got %v", pnputilCalls)
	}
	if _, err := os.Stat(coRtDir); err != nil {
		t.Fatalf("expected shared runtime\\ preserved for co-located client binary: %v", err)
	}
}

type recordingACLManager struct {
	NoopACLManager
	lockedDirs  []string
	lockedFiles []string
}

func (r *recordingACLManager) LockPrivateDir(dir string) error {
	r.lockedDirs = append(r.lockedDirs, dir)
	return nil
}

func (r *recordingACLManager) LockPrivateFile(file string) error {
	r.lockedFiles = append(r.lockedFiles, file)
	return nil
}

func TestWindowsRuntimeCleanupWithoutManagedDirsStagesEphemeralTapctl(t *testing.T) {
	t.Parallel()

	tapBytes := []byte("stub-signed-tapctl-binary")
	vcBytes := []byte("stub-vcruntime140-dll")
	zipBytes, _, err := bundled.BuildDeterministicZip(bundled.KindServer, "2.8.15.0", []bundled.SourceFile{
		{RelPath: bundled.RelTapctlExe, Role: "tapctl", Data: tapBytes},
		{RelPath: bundled.RelVCRuntimeDLL, Role: "runtime_dll", Data: vcBytes},
	})
	if err != nil {
		t.Fatalf("BuildDeterministicZip: %v", err)
	}
	testBundle, err := bundled.OpenSingleArchive(zipBytes)
	if err != nil {
		t.Fatalf("OpenSingleArchive: %v", err)
	}

	// Subcase A: runtime\ root exists and is completely empty (len(managedDirs) == 0).
	// Uninstall MUST NOT early-return: it must ephemerally extract verified tapctl.exe under
	// admin-locked <runtimeRoot>\.cleanup-<pid>-<rand> (NEVER os.TempDir()), lock ACLs on the
	// staging dir & files, delete EnterpriseVPN-Server, clean up the staging dir immediately,
	// never touch Windows DriverStore via pnputil, and remove empty rtRoot.
	enterpriseRoot := filepath.Join(t.TempDir(), "EnterpriseVPN")
	rtRoot := filepath.Join(enterpriseRoot, "runtime")
	if err := os.MkdirAll(rtRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	recACL := &recordingACLManager{}
	var deletedGUIDs []string
	var pnputilCalls []string
	var observedTapctlPath string
	res, err := cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		enterpriseRootDir:  enterpriseRoot,
		runtimeRootDir:     rtRoot,
		openVPNDir:         filepath.Join(rtRoot, "gone-dir-without-marker"),
		explicitOpenVPNDir: false,
		bundleFn:           func() (*bundled.Bundle, error) { return testBundle, nil },
		acl:                recACL,
		runCmd: func(exe string, args ...string) ([]byte, error) {
			base := strings.ToLower(filepath.Base(exe))
			joined := strings.Join(args, " ")
			switch {
			case base == "tapctl.exe" && joined == "list":
				observedTapctlPath = exe
				if len(deletedGUIDs) == 0 {
					return []byte("{11111111-1111-1111-1111-111111111111}\tEnterpriseVPN-Server\tovpn-dco\n"), nil
				}
				return []byte(""), nil
			case base == "tapctl.exe" && len(args) == 2 && args[0] == "delete":
				deletedGUIDs = append(deletedGUIDs, args[1])
				return []byte("deleted"), nil
			case strings.Contains(base, "pnputil"):
				pnputilCalls = append(pnputilCalls, joined)
				return []byte(""), nil
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("cleanupBundledServerRuntimeWindows (empty runtime) failed: %v", err)
	}
	if observedTapctlPath == "" {
		t.Fatalf("expected ephemeral tapctl.exe to be invoked, steps=%v", res.Steps)
	}
	stagedDir := filepath.Dir(observedTapctlPath)
	if !sameWindowsPath(filepath.Dir(stagedDir), rtRoot) || !strings.HasPrefix(filepath.Base(stagedDir), ".cleanup-") {
		t.Fatalf("expected ephemeral tapctl dir inside %q with prefix .cleanup-*, got %q", rtRoot, stagedDir)
	}
	if len(recACL.lockedDirs) == 0 || recACL.lockedDirs[0] != stagedDir {
		t.Fatalf("expected LockPrivateDir called on ephemeral temp dir %q, got %v", stagedDir, recACL.lockedDirs)
	}
	if len(recACL.lockedFiles) < 2 {
		t.Fatalf("expected LockPrivateFile called on ephemeral tapctl.exe and vcruntime140.dll, got %v", recACL.lockedFiles)
	}
	if _, statErr := os.Stat(stagedDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected ephemeral tapctl temp dir %q to be deleted immediately after use, statErr=%v", stagedDir, statErr)
	}
	if !reflect.DeepEqual(deletedGUIDs, []string{"{11111111-1111-1111-1111-111111111111}"}) {
		t.Fatalf("expected EnterpriseVPN-Server deleted, got GUIDs=%v", deletedGUIDs)
	}
	if len(pnputilCalls) != 0 {
		t.Fatalf("uninstall must never invoke pnputil, got calls=%v", pnputilCalls)
	}
	if _, statErr := os.Stat(rtRoot); !os.IsNotExist(statErr) {
		t.Fatalf("expected empty rtRoot %q removed, statErr=%v", rtRoot, statErr)
	}

	// Subcase B: rtRoot contains an unmarked subdir with manifest-verified bin/tapctl.exe and bin/vcruntime140.dll.
	// Cleanup should reuse the verified tapctl.exe without staging an ephemeral temp copy.
	enterpriseRootB := filepath.Join(t.TempDir(), "EnterpriseVPN")
	unmarkedSubdir := filepath.Join(enterpriseRootB, "runtime", "unmarked-fp")
	if err := os.MkdirAll(filepath.Join(unmarkedSubdir, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	verifiedTap := filepath.Join(unmarkedSubdir, "bin", "tapctl.exe")
	if err := os.WriteFile(verifiedTap, tapBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(unmarkedSubdir, "bin", "vcruntime140.dll"), vcBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	recACLB := &recordingACLManager{}
	observedTapctlPath = ""
	deletedGUIDs = nil
	_, err = cleanupBundledServerRuntimeWindows(windowsRuntimeCleanupOpts{
		enterpriseRootDir: enterpriseRootB,
		runtimeRootDir:    filepath.Join(enterpriseRootB, "runtime"),
		bundleFn:          func() (*bundled.Bundle, error) { return testBundle, nil },
		acl:               recACLB,
		runCmd: func(exe string, args ...string) ([]byte, error) {
			if strings.EqualFold(filepath.Base(exe), "tapctl.exe") {
				observedTapctlPath = exe
				if len(args) == 1 && args[0] == "list" && len(deletedGUIDs) == 0 {
					return []byte("{22222222-2222-2222-2222-222222222222}\tEnterpriseVPN-Server\tovpn-dco\n"), nil
				}
				if len(args) == 2 && args[0] == "delete" {
					deletedGUIDs = append(deletedGUIDs, args[1])
				}
			}
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("cleanupBundledServerRuntimeWindows (unmarked verified tapctl) failed: %v", err)
	}
	if !strings.EqualFold(filepath.Clean(observedTapctlPath), filepath.Clean(verifiedTap)) {
		t.Fatalf("expected verified unmarked tapctl %q reused, got %q", verifiedTap, observedTapctlPath)
	}
	if len(recACLB.lockedDirs) != 0 {
		t.Fatalf("expected no ephemeral temp dir staged when verified tapctl exists, lockedDirs=%v", recACLB.lockedDirs)
	}
	if !reflect.DeepEqual(deletedGUIDs, []string{"{22222222-2222-2222-2222-222222222222}"}) {
		t.Fatalf("expected EnterpriseVPN-Server deleted in subcase B, got GUIDs=%v", deletedGUIDs)
	}
}

func TestDecodeWindowsCommandOutputUTF16AndCP936(t *testing.T) {
	t.Parallel()

	// 1. UTF-16LE with BOM.
	utf16LE := []byte{0xFF, 0xFE, '<', 0x00, 'T', 0x00, '>', 0x00}
	if got := string(DecodeWindowsCommandOutput(utf16LE)); got != "<T>" {
		t.Fatalf("UTF-16LE BOM decode = %q, want <T>", got)
	}

	// 2. UTF-16BE with BOM.
	utf16BE := []byte{0xFE, 0xFF, 0x00, '<', 0x00, 'T', 0x00, '>'}
	if got := string(DecodeWindowsCommandOutput(utf16BE)); got != "<T>" {
		t.Fatalf("UTF-16BE BOM decode = %q, want <T>", got)
	}

	// 3. Un-BOM'd UTF-16LE.
	unbomLE := []byte{'O', 0x00, 'K', 0x00}
	if got := string(DecodeWindowsCommandOutput(unbomLE)); got != "OK" {
		t.Fatalf("un-BOM'd UTF-16LE decode = %q, want OK", got)
	}

	// 4. UTF-8 with BOM.
	utf8BOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte("安全接入")...)
	if got := string(DecodeWindowsCommandOutput(utf8BOM)); got != "安全接入" {
		t.Fatalf("UTF-8 BOM decode = %q, want 安全接入", got)
	}

	// 5. Raw CP936 (GBK) Chinese bytes ("安全接入") -> must always produce valid UTF-8,
	//    and on CP936 Windows hosts decode to exact UTF-8 "安全接入".
	gbkBytes := []byte{0xB0, 0xB2, 0xC8, 0xAB, 0xBD, 0xD3, 0xC8, 0xEB}
	decoded := DecodeWindowsCommandOutput(gbkBytes)
	if !bytes.Equal(decoded, []byte(strings.ToValidUTF8(string(decoded), "\uFFFD"))) || len(decoded) == 0 {
		t.Fatalf("expected valid UTF-8 output for CP936 input, got %x (%q)", decoded, string(decoded))
	}
	if cp936Out, ok := decodeCodePageToUTF8(gbkBytes, 936); ok && string(cp936Out) != "安全接入" {
		t.Fatalf("CP936 explicit decode = %q, want 安全接入", string(cp936Out))
	}
}

func TestWindowsACLManagerTakesOwnerBeforeIcacls(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var order []string
	acl := &WindowsACLManager{
		IcaclsPath: `C:\Windows\System32\icacls.exe`,
		EnsureAdminOwner: func(target string) error {
			order = append(order, "owner:"+target)
			return nil
		},
		RunCmd: func(exe string, args ...string) ([]byte, error) {
			order = append(order, "icacls:"+args[0])
			return []byte("ok"), nil
		},
	}
	if err := acl.LockPrivateDir(dir); err != nil {
		t.Fatalf("LockPrivateDir: %v", err)
	}
	wantOrder := []string{"owner:" + dir, "icacls:" + dir}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Fatalf("expected owner takeover strictly before icacls, got %v want %v", order, wantOrder)
	}

	// Owner takeover error must abort icacls execution.
	icaclsCalled := false
	failACL := &WindowsACLManager{
		EnsureAdminOwner: func(string) error { return errors.New("owner takeover denied") },
		RunCmd: func(string, ...string) ([]byte, error) {
			icaclsCalled = true
			return nil, nil
		},
	}
	if err := failACL.LockDataRootDir(dir); err == nil {
		t.Fatal("expected error when EnsureAdminOwner fails")
	}
	if icaclsCalled {
		t.Fatal("icacls must not run when EnsureAdminOwner fails")
	}
}

type fakeSupervisedChild struct {
	waitCh   chan error
	earlyOut string
	killed   atomic.Bool
	closed   atomic.Bool
	stopOnce sync.Once
}

func newFakeSupervisedChild(earlyOut string) *fakeSupervisedChild {
	return &fakeSupervisedChild{
		waitCh:   make(chan error, 1),
		earlyOut: earlyOut,
	}
}

func (f *fakeSupervisedChild) finish(err error) {
	f.stopOnce.Do(func() {
		f.waitCh <- err
	})
}
func (f *fakeSupervisedChild) Wait() error { return <-f.waitCh }
func (f *fakeSupervisedChild) Kill() error {
	f.killed.Store(true)
	f.finish(errors.New("killed"))
	return nil
}
func (f *fakeSupervisedChild) Close() error        { f.closed.Store(true); return nil }
func (f *fakeSupervisedChild) EarlyOutput() string { return f.earlyOut }

func TestWindowsServerSupervisorLifecycleAndSelfHealing(t *testing.T) {
	t.Parallel()

	makePaths := func(withConfig bool) RuntimePaths {
		root := t.TempDir()
		dataDir := filepath.Join(root, "server")
		cfgDir := filepath.Join(dataDir, "config")
		logDir := filepath.Join(dataDir, "log")
		binDir := filepath.Join(root, "rt", "bin")
		_ = os.MkdirAll(cfgDir, 0o700)
		_ = os.MkdirAll(logDir, 0o700)
		_ = os.MkdirAll(binDir, 0o700)
		ovpnExe := filepath.Join(binDir, "openvpn.exe")
		_ = os.WriteFile(ovpnExe, []byte("fake"), 0o700)
		if withConfig {
			_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)
		}
		return RuntimePaths{
			DataDir:          dataDir,
			ConfigDir:        cfgDir,
			LogDir:           logDir,
			BinDir:           binDir,
			OpenVPNExe:       ovpnExe,
			OpenVPNInstalled: true,
		}
	}

	// 1. Missing server.ovpn fails closed immediately without ever reporting svc.Running.
	{
		paths := makePaths(false)
		sup := &serverSupervisor{
			resolvePaths: func() RuntimePaths { return paths },
		}
		reqCh := make(chan svc.ChangeRequest, 4)
		statusCh := make(chan svc.Status, 16)
		_, code := sup.Execute(nil, reqCh, statusCh)
		if code != uint32(windows.ERROR_FILE_NOT_FOUND) {
			t.Fatalf("missing config exit code = %d, want ERROR_FILE_NOT_FOUND", code)
		}
		close(statusCh)
		for st := range statusCh {
			if st.State == svc.Running {
				t.Fatal("supervisor must NEVER report svc.Running when server.ovpn is missing")
			}
		}
	}

	// 2. Immediate startup crash of openvpn.exe fails closed without reporting svc.Running.
	{
		paths := makePaths(true)
		var diagLogs []string
		sup := &serverSupervisor{
			startupProbeTimeout: 2 * time.Second,
			startupPollInterval: 20 * time.Millisecond,
			resolvePaths:        func() RuntimePaths { return paths },
			ensureAdapter:       func(RuntimePaths) error { return nil },
			startChild: func(RuntimePaths) (supervisedChild, error) {
				c := newFakeSupervisedChild("Options error: fatal config")
				go func() {
					time.Sleep(30 * time.Millisecond)
					c.finish(errors.New("exit status 1"))
				}()
				return c, nil
			},
			probeReady: func(RuntimePaths) bool { return false },
			logDiag:    func(_ RuntimePaths, msg string) { diagLogs = append(diagLogs, msg) },
		}
		reqCh := make(chan svc.ChangeRequest, 4)
		statusCh := make(chan svc.Status, 16)
		_, code := sup.Execute(nil, reqCh, statusCh)
		if code == 0 {
			t.Fatal("expected non-zero exit code on startup crash")
		}
		close(statusCh)
		for st := range statusCh {
			if st.State == svc.Running {
				t.Fatal("supervisor must NEVER report svc.Running when openvpn.exe crashes during startup")
			}
		}
		if len(diagLogs) == 0 || !strings.Contains(strings.Join(diagLogs, "\n"), "Options error") {
			t.Fatalf("expected early child output captured in diag logs, got %v", diagLogs)
		}
	}

	// 3. Healthy startup -> runtime crash self-heals with adapter re-check + respawn + periodic log rotation -> graceful SCM Stop.
	{
		baseGoroutines := runtime.NumGoroutine()
		paths := makePaths(true)
		var adapterChecks atomic.Int32
		var startCalls atomic.Int32
		var periodicRotations atomic.Int32
		var gracefulStops atomic.Int32
		var childrenMu sync.Mutex
		var children []*fakeSupervisedChild
		respawnedCh := make(chan struct{}, 2)

		// Write an oversized server.log (>128 B) and run inside local 03:30 maintenance window so periodic
		// O(1) rename rotation (copyTruncate=false) runs cleanly once and then stops once rotated.
		if err := os.WriteFile(paths.ServerLog(), bytes.Repeat([]byte("L"), 256), 0o600); err != nil {
			t.Fatal(err)
		}
		maintNow := time.Date(2026, 6, 1, 3, 30, 0, 0, time.Local)
		sup := &serverSupervisor{
			startupProbeTimeout: time.Second,
			startupPollInterval: 15 * time.Millisecond,
			stopGraceTimeout:    time.Second,
			restartBackoffs:     []time.Duration{25 * time.Millisecond, 50 * time.Millisecond},
			stableResetWindow:   time.Second,
			logRotateInterval:   35 * time.Millisecond,
			maxLogBytes:         128,
			now:                 func() time.Time { return maintNow },
			resolvePaths:        func() RuntimePaths { return paths },
			ensureAdapter: func(RuntimePaths) error {
				adapterChecks.Add(1)
				return nil
			},
			startChild: func(RuntimePaths) (supervisedChild, error) {
				n := startCalls.Add(1)
				c := newFakeSupervisedChild("")
				childrenMu.Lock()
				children = append(children, c)
				childrenMu.Unlock()
				if n == 3 {
					select {
					case respawnedCh <- struct{}{}:
					default:
					}
				}
				return c, nil
			},
			probeReady: func(RuntimePaths) bool { return true },
			gracefulStop: func(_ RuntimePaths, c supervisedChild) {
				gracefulStops.Add(1)
				if fc, ok := c.(*fakeSupervisedChild); ok {
					fc.finish(nil)
				}
			},
			rotateLog: func(p RuntimePaths, copyTruncate bool) {
				if copyTruncate {
					t.Errorf("Windows supervisor must never use copyTruncate=true on server.log")
				}
				if startCalls.Load() >= 1 {
					// Simulate O(1) rename emptying server.log so maintenance rotation fires once.
					if info, err := os.Stat(p.ServerLog()); err == nil && info.Size() > 128 {
						_ = os.Remove(p.ServerLog())
						periodicRotations.Add(1)
					}
				}
			},
		}

		reqCh := make(chan svc.ChangeRequest, 8)
		statusCh := make(chan svc.Status, 32)
		doneCh := make(chan uint32, 1)
		go func() {
			_, code := sup.Execute(nil, reqCh, statusCh)
			doneCh <- code
		}()

		// Wait for svc.Running.
		deadline := time.After(3 * time.Second)
		gotRunning := false
		for !gotRunning {
			select {
			case st := <-statusCh:
				if st.State == svc.Running {
					gotRunning = true
				}
			case <-deadline:
				t.Fatal("timed out waiting for svc.Running")
			}
		}

		// Wait briefly for the periodic maintenance-window O(1) log rotation (stop + rotate + restart child #2).
		rotDeadline := time.Now().Add(2 * time.Second)
		for (periodicRotations.Load() == 0 || startCalls.Load() < 2) && time.Now().Before(rotDeadline) {
			time.Sleep(15 * time.Millisecond)
		}
		if periodicRotations.Load() != 1 {
			t.Fatalf("expected exactly 1 maintenance-window log rotation during steady-state supervision, got %d", periodicRotations.Load())
		}

		// Simulate unexpected crash months later -> supervisor must re-check adapter and respawn child #3.
		childrenMu.Lock()
		activeChild := children[len(children)-1]
		childrenMu.Unlock()
		activeChild.finish(errors.New("simulated network reset crash"))

		select {
		case <-respawnedCh:
		case <-time.After(3 * time.Second):
			t.Fatal("supervisor did not self-heal and respawn openvpn.exe after runtime crash")
		}
		if adapterChecks.Load() < 3 || startCalls.Load() < 3 {
			t.Fatalf("expected adapter re-check and child respawn, adapterChecks=%d startCalls=%d", adapterChecks.Load(), startCalls.Load())
		}

		// Request SCM Stop -> must stop child gracefully and exit 0.
		reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
		select {
		case code := <-doneCh:
			if code != 0 {
				t.Fatalf("expected exit code 0 on graceful SCM stop, got %d", code)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("supervisor did not exit after svc.Stop")
		}
		if gracefulStops.Load() != 2 {
			t.Fatalf("expected 2 graceful stop calls (1 rotation + 1 SCM stop), got %d", gracefulStops.Load())
		}
		time.Sleep(50 * time.Millisecond)
		if after := runtime.NumGoroutine(); after > baseGoroutines+4 {
			t.Fatalf("goroutine leak detected: before=%d after=%d", baseGoroutines, after)
		}
	}

	// Case 4: Repeated validatePaths failures during self-healing MUST still invoke rotateLog before logging so server.log stays bounded.
	{
		paths := makePaths(true)
		var rotCalls atomic.Int32
		var diagCalls atomic.Int32
		firstChild := newFakeSupervisedChild("")
		sv := &serverSupervisor{
			startupProbeTimeout: 2 * time.Second,
			startupPollInterval: 10 * time.Millisecond,
			stopGraceTimeout:    100 * time.Millisecond,
			restartBackoffs:     []time.Duration{20 * time.Millisecond},
			logRotateInterval:   time.Hour,
			resolvePaths:        func() RuntimePaths { return paths },
			ensureAdapter:       func(RuntimePaths) error { return nil },
			probeReady:          func(RuntimePaths) bool { return true },
			gracefulStop:        func(RuntimePaths, supervisedChild) { firstChild.finish(nil) },
			rotateLog: func(_ RuntimePaths, copyTruncate bool) {
				if !copyTruncate {
					rotCalls.Add(1)
				}
			},
			logDiag:    func(RuntimePaths, string) { diagCalls.Add(1) },
			startChild: func(RuntimePaths) (supervisedChild, error) { return firstChild, nil },
		}

		reqCh := make(chan svc.ChangeRequest, 4)
		statusCh := make(chan svc.Status, 16)
		doneCh := make(chan uint32, 1)
		go func() {
			_, code := sv.Execute(nil, reqCh, statusCh)
			doneCh <- code
		}()

		gotRunning := false
		dl := time.After(2 * time.Second)
		for !gotRunning {
			select {
			case st := <-statusCh:
				if st.State == svc.Running {
					gotRunning = true
				}
			case <-dl:
				t.Fatal("Case 4 timed out waiting for svc.Running")
			}
		}

		// Delete server.ovpn so validatePaths fails on every respawn attempt, then crash child.
		_ = os.Remove(paths.ServerOVPN())
		beforeRot := rotCalls.Load()
		firstChild.finish(errors.New("crash while config removed"))

		waitDL := time.Now().Add(2 * time.Second)
		for rotCalls.Load() < beforeRot+3 && time.Now().Before(waitDL) {
			time.Sleep(15 * time.Millisecond)
		}
		reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
		select {
		case code := <-doneCh:
			if code != 0 {
				t.Fatalf("Case 4 expected exit 0 on stop during backoff, got %d", code)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Case 4 supervisor did not stop cleanly")
		}
		if rotCalls.Load() < beforeRot+3 || diagCalls.Load() < 2 {
			t.Fatalf("expected log rotation to keep firing when validatePaths repeatedly fails: before=%d after=%d diags=%d", beforeRot, rotCalls.Load(), diagCalls.Load())
		}
	}
}

func TestWindowsServerSupervisorCertAutoRenewHotReload(t *testing.T) {
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := baseTime
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	root := t.TempDir()
	dataDir := filepath.Join(root, "data")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	binDir := filepath.Join(root, "bin")
	for _, d := range []string{cfgDir, logDir, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ovpnExe := filepath.Join(binDir, "openvpn.exe")
	_ = os.WriteFile(ovpnExe, []byte("stub"), 0o600)
	_ = os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte("port 1194\n"), 0o600)

	paths := RuntimePaths{
		DataDir:    dataDir,
		ConfigDir:  cfgDir,
		LogDir:     logDir,
		OpenVPNExe: ovpnExe,
	}
	pkiStore := &PKIStore{ACL: &NoopACLManager{}, Now: nowFn}
	if _, err := pkiStore.InitPKI(paths.PKIDir(), paths.BackupDir(), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := pkiStore.SyncPKIToConfigDir(paths.PKIDir(), paths.ConfigDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}

	var mu sync.Mutex
	var children []*fakeSupervisedChild
	var diags []string
	sv := &serverSupervisor{
		startupProbeTimeout: 2 * time.Second,
		startupPollInterval: 10 * time.Millisecond,
		stopGraceTimeout:    100 * time.Millisecond,
		logRotateInterval:   time.Hour,
		certCheckInterval:   25 * time.Millisecond,
		resolvePaths:        func() RuntimePaths { return paths },
		ensureAdapter:       func(RuntimePaths) error { return nil },
		probeReady:          func(RuntimePaths) bool { return true },
		rotateLog:           func(RuntimePaths, bool) {},
		autoRenewCert: func(p RuntimePaths) (bool, string, error) {
			return AutoRenewServerCertIfNeeded(pkiStore, p, DefaultCertAutoRenewThreshold)
		},
		logDiag: func(_ RuntimePaths, msg string) {
			mu.Lock()
			diags = append(diags, msg)
			mu.Unlock()
		},
		gracefulStop: func(_ RuntimePaths, c supervisedChild) {
			if fc, ok := c.(*fakeSupervisedChild); ok {
				fc.finish(nil)
			}
		},
		startChild: func(RuntimePaths) (supervisedChild, error) {
			fc := newFakeSupervisedChild("")
			mu.Lock()
			children = append(children, fc)
			mu.Unlock()
			return fc, nil
		},
	}

	reqCh := make(chan svc.ChangeRequest, 4)
	statusCh := make(chan svc.Status, 16)
	doneCh := make(chan uint32, 1)
	go func() {
		_, code := sv.Execute(nil, reqCh, statusCh)
		doneCh <- code
	}()

	dl := time.After(2 * time.Second)
	for {
		select {
		case st := <-statusCh:
			if st.State == svc.Running {
				goto running
			}
		case <-dl:
			t.Fatal("timed out waiting for svc.Running")
		}
	}

running:
	// Advance clock to 15 days left so periodic certCheckInterval triggers auto-renew + hot reload.
	clockMu.Lock()
	curTime = baseTime.AddDate(0, 0, 810)
	clockMu.Unlock()

	waitDL := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDL) {
		mu.Lock()
		n := len(children)
		reloaded := strings.Contains(strings.Join(diags, "\n"), "热重载")
		mu.Unlock()
		if n >= 2 && reloaded {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	reqCh <- svc.ChangeRequest{Cmd: svc.Stop}
	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("expected clean exit 0, got %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out stopping supervisor")
	}

	mu.Lock()
	childCount := len(children)
	joinedDiags := strings.Join(diags, "\n")
	mu.Unlock()
	if childCount != 2 {
		t.Fatalf("expected exactly 2 child launches (initial + 1 cert hot-reload), got %d\ndiags:\n%s", childCount, joinedDiags)
	}
	if !strings.Contains(joinedDiags, "热重载") {
		t.Fatalf("expected hot-reload diagnostic message, got:\n%s", joinedDiags)
	}
	if summary := pkiStore.InspectPKI(paths.PKIDir()); !summary.Valid || summary.ServerDaysLeft < 824 {
		t.Fatalf("expected renewed cert ~825d, got %+v", summary)
	}
}

func TestRealEmbeddedOpenVPN27ClientToClientConfigValidation(t *testing.T) {
	root := t.TempDir()
	rtDir := filepath.Join(root, "rt")
	if _, _, err := ExtractBundledServerRuntime(rtDir); err != nil {
		t.Fatalf("ExtractBundledServerRuntime: %v", err)
	}
	ovpnExe := filepath.Join(rtDir, "bin", "openvpn.exe")
	dataDir := filepath.Join(root, "server")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	tmpDir := filepath.Join(dataDir, "tmp")
	ccdDir := filepath.Join(cfgDir, "ccd")
	for _, d := range []string{cfgDir, logDir, tmpDir, ccdDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pki := &PKIStore{ACL: &NoopACLManager{}}
	if _, err := pki.InitPKI(filepath.Join(dataDir, "pki"), filepath.Join(dataDir, "backup"), false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if err := pki.SyncPKIToConfigDir(filepath.Join(dataDir, "pki"), cfgDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir: %v", err)
	}
	mgmtPWPath := filepath.Join(dataDir, "management.pw")
	if err := os.WriteFile(mgmtPWPath, []byte("VerifyMgmtPass2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Allocate ephemeral UDP and TCP management ports so we never touch 1194 or 7505 on the host.
	udpProbe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	vpnPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	_ = udpProbe.Close()
	tcpProbe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mgmtPort := tcpProbe.Addr().(*net.TCPAddr).Port
	_ = tcpProbe.Close()

	paths := RuntimePaths{
		DataDir:         dataDir,
		ConfigDir:       cfgDir,
		LogDir:          logDir,
		AuthExeOverride: filepath.Join(t.TempDir(), "enterprise-vpn-server-stub.exe"),
	}
	if err := os.WriteFile(paths.AuthExe(), []byte("stub-auth-exe"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := domain.DefaultServerNetworkConfig()
	cfg.BindIP = "127.0.0.1"
	cfg.Port = vpnPort
	cfg.ClientToClient = true
	rendered, err := domain.BuildServerConfig(
		paths.ToDomainServerPaths(),
		cfg,
		mgmtPort,
		nil,
	)
	if err != nil {
		t.Fatalf("BuildServerConfig: %v", err)
	}
	if strings.Contains(rendered, "auth-gen-token-secret") {
		t.Fatalf("unexpected auth-gen-token-secret in rendered config:\n%s", rendered)
	}
	if !strings.Contains(rendered, "auth-gen-token ") {
		t.Fatalf("expected auth-gen-token in rendered config:\n%s", rendered)
	}
	if strings.Contains(rendered, "disable-dco") || !strings.Contains(rendered, "client-to-client") {
		t.Fatalf("expected client-to-client without disable-dco:\n%s", rendered)
	}
	// Use --dev null on non-admin CI/dev host so OpenVPN 2.7.10 parses and boots the full TLS 1.3 + client-to-client + management stack.
	serverOVPN := paths.ServerOVPN()
	if err := os.WriteFile(serverOVPN, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}

	var procOut bytes.Buffer
	cmd := exec.Command(ovpnExe, "--config", serverOVPN, "--dev", "null")
	cmd.Dir = dataDir
	cmd.Stdout = &procOut
	cmd.Stderr = &procOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start real openvpn.exe 2.7.10 failed: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	client := &MgmtClient{
		Host:            version.MgmtHost,
		Port:            mgmtPort,
		PasswordFile:    mgmtPWPath,
		ExpectedExePath: ovpnExe,
		NetInspector:    NewSystemNetworkInspector(),
		DialTimeout:     time.Second,
		IOTimeout:       2 * time.Second,
	}

	var statusErr error
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		var sessions []domain.OnlineSession
		sessions, statusErr = client.FetchStatusV3()
		if statusErr == nil && len(sessions) == 0 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if statusErr != nil {
		logBytes, _ := os.ReadFile(paths.ServerLog())
		t.Fatalf("real openvpn.exe 2.7.10 with client-to-client failed management FetchStatusV3: %v\nstdout/stderr:\n%s\nlog:\n%s", statusErr, procOut.String(), string(logBytes))
	}
	if err := client.SignalSIGTERM(); err != nil {
		t.Fatalf("SignalSIGTERM to real openvpn.exe failed: %v", err)
	}
	exitDone := make(chan error, 1)
	go func() { exitDone <- cmd.Wait() }()
	select {
	case <-exitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("real openvpn.exe did not exit cleanly after SignalSIGTERM")
	}
}

func TestWindowsServiceControllerQueryReadOnlyBuiltinService(t *testing.T) {
	t.Parallel()

	ctl := &WindowsServiceController{ServiceName: "EventLog"}
	state, err := ctl.QueryState()
	if err != nil {
		t.Fatalf("QueryState(EventLog) failed: %v", err)
	}
	if state == domain.ServiceNotInstalled || state == domain.ServiceUnknown {
		t.Fatalf("expected built-in EventLog service installed, got state=%s", state)
	}
	if _, err := ctl.QueryAutoStart(); err != nil {
		t.Fatalf("QueryAutoStart(EventLog) failed: %v", err)
	}

	missing := &WindowsServiceController{ServiceName: "EnterpriseVPN_NonExistent_Service_Probe"}
	mState, err := missing.QueryState()
	if err != nil {
		t.Fatalf("QueryState(missing) returned error: %v", err)
	}
	if mState != domain.ServiceNotInstalled {
		t.Fatalf("QueryState(missing) = %s, want %s", mState, domain.ServiceNotInstalled)
	}
	auto, err := missing.QueryAutoStart()
	if err != nil || auto {
		t.Fatalf("QueryAutoStart(missing) = (%v, %v), want (false, nil)", auto, err)
	}
}

func TestAppendServiceDiagnosticLogRotatesOversizedFile(t *testing.T) {
	t.Parallel()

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
	_ = f.Close()

	appendServiceDiagnosticLogWithACL(logPath, "启动前校验失败测试", nil)

	st, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("expected rotated fresh server.log: %v", err)
	}
	if st.Size() >= 4096 {
		t.Fatalf("expected fresh server.log < 4 KiB after rotation, got %d bytes", st.Size())
	}
	bak, err := os.Stat(logPath + ".1")
	if err != nil || bak.Size() != DefaultMaxLogFileBytes+1024 {
		t.Fatalf("expected O(1) renamed backup .1 with full oversized size %d, got info=%v err=%v", DefaultMaxLogFileBytes+1024, bak, err)
	}
}

func TestAtomicReplaceFileRetriesTransientSharingViolation(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	dstPath := filepath.Join(dir, "server.crt")
	if err := os.WriteFile(dstPath, []byte("old-cert"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Open dstPath without FILE_SHARE_DELETE to force MoveFileEx to fail with
	// ERROR_SHARING_VIOLATION until the holder closes it ~120ms later.
	dstPtr, err := windows.UTF16PtrFromString(dstPath)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := windows.CreateFile(
		dstPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile holder failed: %v", err)
	}
	go func() {
		time.Sleep(120 * time.Millisecond)
		_ = windows.CloseHandle(holder)
	}()

	if err := AtomicWriteBytes(dstPath, []byte("new-cert"), 0o600, nil); err != nil {
		t.Fatalf("AtomicWriteBytes should succeed after transient sharing violation clears: %v", err)
	}
	got, err := os.ReadFile(dstPath)
	if err != nil || string(got) != "new-cert" {
		t.Fatalf("dstPath content = %q err=%v, want new-cert", string(got), err)
	}
}

func TestShellExecuteInfoWStructSize(t *testing.T) {
	t.Parallel()
	if got := unsafe.Sizeof(shellExecuteInfoW{}); got != 112 {
		t.Fatalf("shellExecuteInfoW size on amd64 = %d, want 112", got)
	}
}

func TestWindowsWebViewRunDirLifecycleAndVaultPreservation(t *testing.T) {
	localApp := t.TempDir()
	t.Setenv("LOCALAPPDATA", localApp)

	origAlive := windowsProcessAliveFn
	origBackoffs := webViewCleanupBackoffs
	defer func() {
		windowsProcessAliveFn = origAlive
		webViewCleanupBackoffs = origBackoffs
	}()

	webViewCleanupBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}

	brandDir := filepath.Join(localApp, "EnterpriseVPN")
	leafDir := filepath.Join(brandDir, "webview2-client")
	vaultDir := filepath.Join(brandDir, "client")
	vaultFile := filepath.Join(vaultDir, "vault.dat")
	deadRun := filepath.Join(leafDir, "run-999991-deadbeef")
	liveRun := filepath.Join(leafDir, "run-999992-cafebabe")

	for _, d := range []string{vaultDir, deadRun, liveRun} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(vaultFile, []byte("secret-vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadRun, "stale.db"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. When a live sibling exists, dead-PID run-* is swept and live run-* is preserved.
	windowsProcessAliveFn = func(pid int) bool { return pid == 999992 || pid == os.Getpid() }
	runDir1, managed1 := PrepareWindowsWebViewRunDir("webview2-client", "")
	if !managed1 || !strings.HasPrefix(filepath.Base(runDir1), "run-") {
		t.Fatalf("unexpected runDir1=%q managed=%v", runDir1, managed1)
	}
	if _, err := os.Stat(deadRun); !os.IsNotExist(err) {
		t.Fatalf("expected dead run-* swept on startup, err=%v", err)
	}
	if _, err := os.Stat(liveRun); err != nil {
		t.Fatalf("expected live sibling run-* preserved, err=%v", err)
	}

	// 2. Once live sibling exits, it is swept on the next startup.
	CleanupWindowsWebViewRunDir(runDir1)
	windowsProcessAliveFn = func(pid int) bool { return pid == os.Getpid() }
	runDir2, managed2 := PrepareWindowsWebViewRunDir("webview2-client", "")
	if !managed2 {
		t.Fatal("expected managed runDir2")
	}
	if _, err := os.Stat(liveRun); !os.IsNotExist(err) {
		t.Fatalf("expected now-dead sibling run-* swept, err=%v", err)
	}

	// 3. Unconditional normal-exit cleanup removes runDir2 and empty webview2-client/, while PRESERVING client/ vault!
	if err := os.WriteFile(filepath.Join(runDir2, "cache.dat"), []byte("cache"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupWindowsWebViewRunDir(runDir2)
	if _, err := os.Stat(runDir2); !os.IsNotExist(err) {
		t.Fatalf("expected runDir2 removed on exit, err=%v", err)
	}
	if _, err := os.Stat(leafDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty webview2-client dir pruned on exit, err=%v", err)
	}
	if got, err := os.ReadFile(vaultFile); err != nil || string(got) != "secret-vault" {
		t.Fatalf("sibling client/ vault MUST be preserved! got=%q err=%v", string(got), err)
	}

	// 4. Removing client/ vault and calling CleanupWindowsEnterpriseWebViewDirs when leaf is already absent
	// MUST STILL prune empty EnterpriseVPN parent!
	if err := os.RemoveAll(vaultDir); err != nil {
		t.Fatal(err)
	}
	steps := CleanupWindowsEnterpriseWebViewDirs("webview2-client", "")
	if _, err := os.Stat(brandDir); !os.IsNotExist(err) {
		t.Fatalf("expected empty EnterpriseVPN parent pruned even when leaf already absent (steps=%v), err=%v", steps, err)
	}

	// 5. Locked file is skipped cleanly without MoveFileEx/MOVEFILE_DELAY_UNTIL_REBOOT scheduling,
	// while unlocked sibling files are still cleaned; once unlocked, a subsequent cleanup prunes everything.
	lockedRun, _ := PrepareWindowsWebViewRunDir("webview2-console", "")
	lockedFile := filepath.Join(lockedRun, "locked.dat")
	unlockedFile := filepath.Join(lockedRun, "unlocked.dat")
	if err := os.WriteFile(lockedFile, []byte("busy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unlockedFile, []byte("free"), 0o600); err != nil {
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
	CleanupWindowsWebViewRunDir(lockedRun)
	if _, err := os.Stat(unlockedFile); !os.IsNotExist(err) {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected unlocked sibling file removed during best-effort cleanup, err=%v", err)
	}
	if _, err := os.Stat(lockedFile); err != nil {
		_ = windows.CloseHandle(h)
		t.Fatalf("expected locked file still present until handle released, err=%v", err)
	}
	_ = windows.CloseHandle(h)
	// Clean up temp lockedRun after releasing handle.
	CleanupWindowsWebViewRunDir(lockedRun)
	if _, err := os.Stat(lockedRun); !os.IsNotExist(err) {
		t.Fatalf("expected lockedRun removed once handle released, err=%v", err)
	}
}

type mockServerSvcCtlForDeploy struct {
	state      domain.ServiceState
	stopCount  int
	startCount int
}

func (m *mockServerSvcCtlForDeploy) QueryState() (domain.ServiceState, error) { return m.state, nil }
func (m *mockServerSvcCtlForDeploy) QueryAutoStart() (bool, error)            { return false, nil }
func (m *mockServerSvcCtlForDeploy) SetAutoStart(bool) error                  { return nil }
func (m *mockServerSvcCtlForDeploy) Start(time.Duration) error {
	m.startCount++
	m.state = domain.ServiceRunning
	return nil
}
func (m *mockServerSvcCtlForDeploy) Stop(time.Duration) error {
	m.stopCount++
	m.state = domain.ServiceStopped
	return nil
}
func (m *mockServerSvcCtlForDeploy) Restart(time.Duration) error         { return nil }
func (m *mockServerSvcCtlForDeploy) Install() ([]string, error)          { return nil, nil }
func (m *mockServerSvcCtlForDeploy) Uninstall(time.Duration) error       { return nil }
func (m *mockServerSvcCtlForDeploy) IsAdmin() bool                       { return true }
func (m *mockServerSvcCtlForDeploy) RequestAdminRelaunch([]string) error { return nil }

func TestDeployBundledServerRuntimeRollbackAndOldFingerprintPrune(t *testing.T) {
	t.Parallel()

	// 1. Driver/adapter failure rolls back newly extracted runtime/<fp16>, prunes empty runtime/ & EnterpriseVPN/,
	// and restarts previously running service!
	root1 := t.TempDir()
	entRoot1 := filepath.Join(root1, "EnterpriseVPN")
	rtRoot1 := filepath.Join(entRoot1, "runtime")
	svc1 := &mockServerSvcCtlForDeploy{state: domain.ServiceRunning}
	_, err := deployBundledServerRuntimeWithDeps("", &NoopACLManager{}, windowsServerDeployDeps{
		isAdmin:           func() bool { return true },
		svcCtl:            svc1,
		enterpriseRootDir: entRoot1,
		runtimeRootDir:    rtRoot1,
		installDriver: func(string) (string, error) {
			return "driver ok", nil
		},
		ensureAdapter: func(string, string) (string, error) {
			return "", errors.New("injected tapctl failure")
		},
	})
	if err == nil {
		t.Fatal("expected deploy to fail on injected adapter error")
	}
	if svc1.stopCount != 1 || svc1.startCount != 1 {
		t.Fatalf("expected stopped service restarted on rollback, got stop=%d start=%d", svc1.stopCount, svc1.startCount)
	}
	if _, err := os.Stat(entRoot1); !os.IsNotExist(err) {
		t.Fatalf("expected freshly created EnterpriseVPN/runtime rolled back and pruned, err=%v", err)
	}

	// 2. Successful deploy prunes unused sibling old 16-hex fingerprint dir while preserving active dir and non-fp dirs.
	root2 := t.TempDir()
	entRoot2 := filepath.Join(root2, "EnterpriseVPN")
	rtRoot2 := filepath.Join(entRoot2, "runtime")
	oldFPDir := filepath.Join(rtRoot2, "0123456789abcdef")
	keepDir := filepath.Join(rtRoot2, "custom-notes")
	for _, d := range []string{oldFPDir, keepDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(oldFPDir, "old.exe"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc2 := &mockServerSvcCtlForDeploy{state: domain.ServiceStopped}
	res, err := deployBundledServerRuntimeWithDeps("", &NoopACLManager{}, windowsServerDeployDeps{
		isAdmin:           func() bool { return true },
		svcCtl:            svc2,
		enterpriseRootDir: entRoot2,
		runtimeRootDir:    rtRoot2,
		installDriver:     func(string) (string, error) { return "driver ok", nil },
		ensureAdapter:     func(string, string) (string, error) { return "adapter ok", nil },
	})
	if err != nil {
		t.Fatalf("deploy failed: %v", err)
	}
	activeDir := filepath.Join(rtRoot2, res.Fingerprint[:16])
	if _, err := os.Stat(activeDir); err != nil {
		t.Fatalf("expected active runtime dir %s present: %v", activeDir, err)
	}
	if _, err := os.Stat(oldFPDir); !os.IsNotExist(err) {
		t.Fatalf("expected old sibling fp16 dir pruned, err=%v", err)
	}
	if _, err := os.Stat(keepDir); err != nil {
		t.Fatalf("expected non-fp16 sibling dir preserved, err=%v", err)
	}
}

type fakeSCM struct {
	svc windowsSCMService
}

func (f *fakeSCM) OpenService(string) (windowsSCMService, error) { return f.svc, nil }
func (f *fakeSCM) CreateService(string, string, mgr.Config, ...string) (windowsSCMService, error) {
	return f.svc, nil
}
func (f *fakeSCM) Disconnect() error { return nil }

type fakeSCMService struct {
	mu         sync.Mutex
	states     []svc.Status
	queryCalls int
	startCalls int
}

func (f *fakeSCMService) Config() (mgr.Config, error)                           { return mgr.Config{}, nil }
func (f *fakeSCMService) UpdateConfig(mgr.Config) error                         { return nil }
func (f *fakeSCMService) SetRecoveryActions([]mgr.RecoveryAction, uint32) error { return nil }
func (f *fakeSCMService) SetRecoveryActionsOnNonCrashFailures(bool) error       { return nil }
func (f *fakeSCMService) Control(svc.Cmd) (svc.Status, error)                   { return svc.Status{}, nil }
func (f *fakeSCMService) Delete() error                                         { return nil }
func (f *fakeSCMService) Close() error                                          { return nil }
func (f *fakeSCMService) Start(...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.startCalls++
	return errors.New("unexpected redundant Start() call while service is StartPending")
}
func (f *fakeSCMService) Query() (svc.Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.queryCalls
	f.queryCalls++
	if len(f.states) == 0 {
		return svc.Status{State: svc.Stopped}, nil
	}
	if idx >= len(f.states) {
		return f.states[len(f.states)-1], nil
	}
	return f.states[idx], nil
}

func TestWindowsServiceControllerStartHandlesStartPendingWithoutRedundantStart(t *testing.T) {
	t.Parallel()

	// 1. Service already in StartPending converges cleanly to Running without invoking s.Start().
	fakeSvc := &fakeSCMService{
		states: []svc.Status{
			{State: svc.StartPending}, // initial Query() in Start()
			{State: svc.StartPending}, // 1st Query() in waitForState()
			{State: svc.Running},      // 2nd Query() in waitForState()
		},
	}
	ctl := &WindowsServiceController{
		ServiceName: version.ServiceName,
		openSCMFn:   func() (windowsSCM, error) { return &fakeSCM{svc: fakeSvc}, nil },
	}
	if err := ctl.Start(3 * time.Second); err != nil {
		t.Fatalf("Start() on StartPending->Running service failed: %v", err)
	}
	if fakeSvc.startCalls != 0 {
		t.Fatalf("expected 0 redundant s.Start() calls during StartPending, got %d", fakeSvc.startCalls)
	}
	if fakeSvc.queryCalls < 3 {
		t.Fatalf("expected waitForState to poll until Running (>=3 queries), got %d", fakeSvc.queryCalls)
	}

	// 2. Service in StartPending that crashes to Stopped fails cleanly without invoking s.Start().
	crashSvc := &fakeSCMService{
		states: []svc.Status{
			{State: svc.StartPending},
			{State: svc.StartPending},
			{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_GEN_FAILURE)},
		},
	}
	crashCtl := &WindowsServiceController{
		ServiceName: version.ServiceName,
		openSCMFn:   func() (windowsSCM, error) { return &fakeSCM{svc: crashSvc}, nil },
	}
	if err := crashCtl.Start(3 * time.Second); err == nil {
		t.Fatal("expected Start() to fail when StartPending service crashes to Stopped")
	}
	if crashSvc.startCalls != 0 {
		t.Fatalf("expected 0 s.Start() calls on crashing StartPending service, got %d", crashSvc.startCalls)
	}
}

func TestWindowsListenerMatchesBindNormalization(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		l    string
		want string
		ok   bool
	}{
		{"exact ipv4", "192.168.1.10", "192.168.1.10", true},
		{"ipv4-mapped ipv6 listener matches ipv4 bind", "::ffff:192.168.1.10", "192.168.1.10", true},
		{"ipv4 listener matches ipv4-mapped ipv6 bind", "192.168.1.10", "::ffff:192.168.1.10", true},
		{"ipv4 unspecified matches ipv4 bind", "0.0.0.0", "192.168.1.10", true},
		{"ipv4-mapped unspecified matches ipv4 bind", "::ffff:0.0.0.0", "192.168.1.10", true},
		{"dual-stack ipv6 unspecified matches ipv4 bind", "::", "192.168.1.10", true},
		{"dual-stack ipv6 unspecified matches ipv6 bind", "::", "2001:db8::1", true},
		{"ipv4 unspecified does not match ipv6 bind", "0.0.0.0", "2001:db8::1", false},
		{"different ipv4 does not match", "127.0.0.1", "192.168.1.10", false},
	}
	for _, tc := range cases {
		got := listenerMatchesBind(netip.MustParseAddr(tc.l), netip.MustParseAddr(tc.want))
		if got != tc.ok {
			t.Errorf("%s: listenerMatchesBind(%s, %s) = %v, want %v", tc.name, tc.l, tc.want, got, tc.ok)
		}
	}
}

func TestAtomicWriteBytesRunsHookBeforePlaintextWrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dst := filepath.Join(dir, "secret.key")
	payload := []byte("-----BEGIN PRIVATE KEY-----\nsensitive\n-----END PRIVATE KEY-----\n")

	var hookSize int64 = -1
	err := AtomicWriteBytes(dst, payload, 0o600, func(tmpPath string) error {
		info, statErr := os.Lstat(tmpPath)
		if statErr != nil {
			return statErr
		}
		hookSize = info.Size()
		return nil
	})
	if err != nil {
		t.Fatalf("AtomicWriteBytes failed: %v", err)
	}
	if hookSize != 0 {
		t.Fatalf("expected preReplaceHook to run on EMPTY (0-byte) temp file before plaintext write, got size=%d", hookSize)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("dst content mismatch after AtomicWriteBytes: got=%q err=%v", string(got), err)
	}

	// Hook error must abort before writing plaintext and clean up temp file.
	dstFail := filepath.Join(dir, "aborted.key")
	if err := AtomicWriteBytes(dstFail, payload, 0o600, func(string) error {
		return errors.New("acl hook failed")
	}); err == nil {
		t.Fatal("expected AtomicWriteBytes to fail when preReplaceHook fails")
	}
	if _, err := os.Stat(dstFail); !os.IsNotExist(err) {
		t.Fatalf("dstFail must not exist after failed hook, err=%v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".ovpn-") {
			t.Fatalf("leaked temp file after failed AtomicWriteBytes: %s", e.Name())
		}
	}
}

func TestWindowsHardlinkRejectionAndAdminDACLBuilder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	orig := filepath.Join(dir, "orig.dat")
	if err := os.WriteFile(orig, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	hardlink := filepath.Join(dir, "hardlink.dat")
	if err := os.Link(orig, hardlink); err != nil {
		t.Fatalf("os.Link failed: %v", err)
	}

	if _, err := openVerifiedNonReparseHandle(hardlink, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("openVerifiedNonReparseHandle must reject hardlink (NumberOfLinks > 1) with ErrReparsePoint, got %v", err)
	}
	if err := EnsureAdminOwnershipWindows(hardlink); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("EnsureAdminOwnershipWindows must reject hardlink with ErrReparsePoint, got %v", err)
	}
	if _, err := ReadRegularFile(hardlink, 0); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("ReadRegularFile must reject hardlink with ErrReparsePoint, got %v", err)
	}
	if f, err := openFileWriteNoFollow(hardlink); !errors.Is(err, ErrReparsePoint) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("openFileWriteNoFollow must reject hardlink with ErrReparsePoint, got %v", err)
	}

	lockDir := filepath.Join(t.TempDir(), "lockdata")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(orig, filepath.Join(lockDir, PKILockFileName)); err != nil {
		t.Fatalf("os.Link(.pki.lock) failed: %v", err)
	}
	if _, err := AcquirePKILockWithACL(lockDir, &NoopACLManager{}); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("AcquirePKILockWithACL must reject hardlinked .pki.lock with ErrReparsePoint, got %v", err)
	}

	// Verify buildAdminSystemDACL constructs valid protected DACLs for both directories and files.
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	for _, isDir := range []bool{false, true} {
		dacl, err := buildAdminSystemDACL(adminSID, systemSID, isDir)
		if err != nil || dacl == nil {
			t.Fatalf("buildAdminSystemDACL(isDir=%v) failed: dacl=%v err=%v", isDir, dacl, err)
		}
	}
}

func TestSettingsRepositoryLoadOrQuarantinePreservesFileOnWindowsSharingViolation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	backupDir := filepath.Join(dir, "backup")
	repo := &SettingsRepository{Path: settingsPath, ACL: &NoopACLManager{}}

	want := ServerSettings{PublicHost: "vpn.corp.example", ProfileName: "corp-vpn"}
	if err := repo.Save(want); err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	origBytes, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}

	// Hold settings.json with shareMode=0 so ReadRegularFile fails with ERROR_SHARING_VIOLATION while Lstat succeeds.
	ptr, err := windows.UTF16PtrFromString(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("exclusive CreateFile failed: %v", err)
	}
	_, quarantined, loadErr := repo.LoadOrQuarantine(backupDir, false)
	_ = windows.CloseHandle(h)

	if loadErr == nil {
		t.Fatal("expected transient sharing error from LoadOrQuarantine")
	}
	if quarantined != "" {
		t.Fatalf("must NOT quarantine valid settings.json on transient sharing violation, got %q", quarantined)
	}
	gotBytes, err := os.ReadFile(settingsPath)
	if err != nil || !bytes.Equal(gotBytes, origBytes) {
		t.Fatalf("settings.json must remain untouched after transient sharing error: got=%q want=%q err=%v", string(gotBytes), string(origBytes), err)
	}
}

func TestSettingsRepositoryLoadOrQuarantineNeverSwallowsBackupDirJunction(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	settingsPath := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte("{corrupt json"), 0o600); err != nil {
		t.Fatal(err)
	}
	targetDir := filepath.Join(dir, "real-target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	juncBackup := filepath.Join(dir, "backup-junc")
	createWindowsTestJunction(t, juncBackup, targetDir)

	repo := &SettingsRepository{Path: settingsPath, ACL: &NoopACLManager{}}
	_, quarantined, err := repo.LoadOrQuarantine(juncBackup, false)
	if !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("expected ErrReparsePoint propagated for junction backupDir, got err=%v quarantined=%q", err, quarantined)
	}
	if got, _ := os.ReadFile(settingsPath); string(got) != "{corrupt json" {
		t.Fatalf("settings.json must NOT be wiped when backupDir is a junction, got=%q", string(got))
	}
}

func TestCreateTempProtectedFileRotateLogAndDiagLogHardening(t *testing.T) {
	t.Parallel()

	// 1. buildAdminSystemSecurityDescriptor produces valid protected DACLs (SE_DACL_PROTECTED, BA+SY only).
	for _, tc := range []struct {
		name  string
		isDir bool
		want  string
	}{
		{"file", false, "(A;;GA;;;BA)"},
		{"dir", true, "(A;OICI;GA;;;BA)"},
	} {
		sd, err := buildAdminSystemSecurityDescriptor(tc.isDir)
		if err != nil || sd == nil || !sd.IsValid() {
			t.Fatalf("buildAdminSystemSecurityDescriptor(%s) invalid: sd=%v err=%v", tc.name, sd, err)
		}
		sddl := sd.String()
		if !strings.HasPrefix(sddl, "D:P(") {
			t.Fatalf("expected SE_DACL_PROTECTED (D:P) in %s SDDL, got %q", tc.name, sddl)
		}
		if !strings.Contains(sddl, tc.want) || !strings.Contains(sddl, ";;;SY)") {
			t.Fatalf("expected BA and SY full-control ACEs in %s SDDL, got %q", tc.name, sddl)
		}
		if strings.Contains(sddl, ";;;BU)") || strings.Contains(sddl, ";;;WD)") || strings.Contains(sddl, ";;;AU)") {
			t.Fatalf("SECURITY VIOLATION: unexpected non-admin ACE in %s SDDL: %q", tc.name, sddl)
		}
	}

	// 2. CreateTempProtectedFile creates a unique regular file and rejects a junction parent dir.
	dir := t.TempDir()
	tf, err := CreateTempProtectedFile(dir, ".ovpn-sec-", true)
	if err != nil {
		t.Fatalf("CreateTempProtectedFile failed: %v", err)
	}
	tfName := tf.Name()
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(filepath.Base(tfName), ".ovpn-sec-") || !strings.HasSuffix(tfName, ".tmp") {
		t.Fatalf("unexpected protected temp filename: %q", tfName)
	}
	_ = os.Remove(tfName)

	juncTarget := filepath.Join(dir, "real-dir")
	if err := os.MkdirAll(juncTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	juncDir := filepath.Join(dir, "junc-dir")
	createWindowsTestJunction(t, juncDir, juncTarget)
	if badF, err := CreateTempProtectedFile(juncDir, ".ovpn-sec-", true); !errors.Is(err, ErrReparsePoint) {
		if badF != nil {
			_ = badF.Close()
		}
		t.Fatalf("CreateTempProtectedFile must reject junction dir with ErrReparsePoint, got %v", err)
	}

	// 3. RotateLogFileIfNeeded runs aclHook on EMPTY (0-byte) rotated temp file BEFORE copying log bytes.
	rotDir := t.TempDir()
	rotLog := filepath.Join(rotDir, "server.log")
	if err := os.WriteFile(rotLog, bytes.Repeat([]byte("A"), 2048), 0o600); err != nil {
		t.Fatal(err)
	}
	var hookSize int64 = -1
	rotated, err := RotateLogFileIfNeeded(rotLog, 1024, true, func(tmpPath string) error {
		info, statErr := os.Lstat(tmpPath)
		if statErr != nil {
			return statErr
		}
		hookSize = info.Size()
		return nil
	})
	if err != nil || !rotated {
		t.Fatalf("RotateLogFileIfNeeded failed: rotated=%v err=%v", rotated, err)
	}
	if hookSize != 0 {
		t.Fatalf("SECURITY VIOLATION: RotateLogFileIfNeeded aclHook must run on EMPTY (0-byte) temp file before writing bytes, got size=%d", hookSize)
	}
	if bakInfo, err := os.Stat(rotLog + ".1"); err != nil || bakInfo.Size() != 1024 {
		t.Fatalf("expected rotated backup size 1024, got info=%v err=%v", bakInfo, err)
	}

	// 4. openAppendRegularLogNoFollowWindows rejects hardlinked server.log with ErrReparsePoint.
	hlDir := t.TempDir()
	targetFile := filepath.Join(hlDir, "victim.txt")
	if err := os.WriteFile(targetFile, []byte("original-content"), 0o600); err != nil {
		t.Fatal(err)
	}
	hlLog := filepath.Join(hlDir, "server.log")
	if err := os.Link(targetFile, hlLog); err != nil {
		t.Fatalf("os.Link failed: %v", err)
	}
	if f, _, err := openAppendRegularLogNoFollowWindows(hlLog); !errors.Is(err, ErrReparsePoint) {
		if f != nil {
			_ = f.Close()
		}
		t.Fatalf("openAppendRegularLogNoFollowWindows must reject hardlink (NumberOfLinks > 1) with ErrReparsePoint, got %v", err)
	}
	appendServiceDiagnosticLogWithACL(hlLog, "must-not-append-hardlink", func(string) error { return nil })
	if got, _ := os.ReadFile(targetFile); string(got) != "original-content" {
		t.Fatalf("SECURITY VIOLATION: diagnostic log appended through hardlink! target=%q", string(got))
	}

	// 5. appendServiceDiagnosticLogWithHooks locks BOTH LogDir AND a pre-created existing small server.log
	//    on first touch BEFORE writing any diagnostic line!
	preDir := filepath.Join(t.TempDir(), "log")
	if err := os.MkdirAll(preDir, 0o700); err != nil {
		t.Fatal(err)
	}
	preLog := filepath.Join(preDir, "server.log")
	if err := os.WriteFile(preLog, []byte("precreated-line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var events []string
	var sawDiagLineDuringFileLock bool
	appendServiceDiagnosticLogWithHooks(
		preLog,
		"first-service-message",
		func(d string) error {
			events = append(events, "dir:"+d)
			return nil
		},
		func(p string) error {
			events = append(events, "file:"+p)
			raw, _ := os.ReadFile(p)
			sawDiagLineDuringFileLock = strings.Contains(string(raw), "first-service-message")
			return nil
		},
	)
	if len(events) != 2 || events[0] != "dir:"+preDir || events[1] != "file:"+preLog {
		t.Fatalf("expected LogDir locked then pre-created server.log locked on first touch, got events=%v", events)
	}
	if sawDiagLineDuringFileLock {
		t.Fatal("SECURITY VIOLATION: diagnostic line was written BEFORE fileACLHook locked pre-created server.log")
	}
	finalRaw, err := os.ReadFile(preLog)
	if err != nil || !strings.Contains(string(finalRaw), "first-service-message") {
		t.Fatalf("expected diagnostic line appended after locking pre-created log, got=%q err=%v", string(finalRaw), err)
	}
}

func TestLockPrivateFileDirectAndReconcileCCDFastPath(t *testing.T) {
	t.Parallel()

	// 1. LockPrivateFileDirect rejects directories and reparse points, and locks regular files natively.
	root := t.TempDir()
	if err := LockPrivateFileDirect(root); err == nil {
		t.Fatal("expected LockPrivateFileDirect to reject directory")
	}
	targetDir := filepath.Join(root, "real")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	juncDir := filepath.Join(root, "junc")
	createWindowsTestJunction(t, juncDir, targetDir)
	juncFile := filepath.Join(juncDir, "secret.dat")
	if err := os.WriteFile(filepath.Join(targetDir, "secret.dat"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LockPrivateFileDirect(juncFile); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("expected ErrReparsePoint for file under junction, got %v", err)
	}

	if err := lockPrivateHandleAdminSystemDirect(windows.InvalidHandle, false); err == nil {
		t.Fatal("expected lockPrivateHandleAdminSystemDirect to reject InvalidHandle")
	}
	regFile := filepath.Join(targetDir, "native.lock")
	if err := os.WriteFile(regFile, []byte("lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	if IsCurrentProcessAdmin() {
		if err := LockPrivateFileDirect(regFile); err != nil {
			t.Fatalf("LockPrivateFileDirect on regular file (elevated) failed: %v", err)
		}
		sd, err := windows.GetNamedSecurityInfo(regFile, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatalf("GetNamedSecurityInfo failed: %v", err)
		}
		ctrl, _, err := sd.Control()
		if err != nil || ctrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected SE_DACL_PROTECTED on LockPrivateFileDirect target, SDDL=%s err=%v", sd.String(), err)
		}
		// Verify handle-direct PKI lock applies SE_DACL_PROTECTED on the locked handle without reopening by path.
		pkiLockDir := filepath.Join(root, "pkilock")
		rel, lerr := AcquirePKILock(pkiLockDir)
		if lerr != nil {
			t.Fatalf("AcquirePKILock (elevated) failed: %v", lerr)
		}
		lockSD, sdErr := windows.GetNamedSecurityInfo(filepath.Join(pkiLockDir, PKILockFileName), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		rel()
		if sdErr != nil {
			t.Fatalf("GetNamedSecurityInfo(.pki.lock) failed: %v", sdErr)
		}
		lCtrl, _, cErr := lockSD.Control()
		if cErr != nil || lCtrl&windows.SE_DACL_PROTECTED == 0 {
			t.Fatalf("expected SE_DACL_PROTECTED on handle-direct .pki.lock, SDDL=%s err=%v", lockSD.String(), cErr)
		}
	}

	// 2. ReconcileCCD skips rewriting/re-locking unchanged CCD files and fast-locks new/updated CCD files.
	ccdDir := filepath.Join(root, "ccd")
	var lockCalls int
	countingACL := &WindowsACLManager{
		RunCmd: func(string, ...string) ([]byte, error) {
			lockCalls++
			return nil, nil
		},
	}
	repo := &AccountRepository{ACL: countingACL}
	accounts := []domain.Account{
		{Username: "alice", Enabled: true, FixedIP: "10.8.0.2"},
		{Username: "bob", Enabled: true, FixedIP: "10.8.0.3"},
	}
	if err := repo.ReconcileCCD(accounts, "10.8.0.0/24", ccdDir); err != nil {
		t.Fatalf("ReconcileCCD(first) failed: %v", err)
	}
	if lockCalls == 0 {
		t.Fatal("expected initial ReconcileCCD to lock created CCD files")
	}
	alicePath := filepath.Join(ccdDir, "alice")
	pastTime := time.Now().Add(-5 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(alicePath, pastTime, pastTime); err != nil {
		t.Fatal(err)
	}

	// Second reconcile with identical bytes MUST skip rewriting and re-locking alice & bob.
	lockCalls = 0
	if err := repo.ReconcileCCD(accounts, "10.8.0.0/24", ccdDir); err != nil {
		t.Fatalf("ReconcileCCD(unchanged) failed: %v", err)
	}
	if lockCalls != 0 {
		t.Fatalf("expected 0 lock calls for unchanged CCD files, got %d", lockCalls)
	}
	infoAfter, err := os.Stat(alicePath)
	if err != nil || !infoAfter.ModTime().Equal(pastTime) {
		t.Fatalf("unchanged CCD file should not have been rewritten: got modTime=%v want=%v err=%v", infoAfter.ModTime(), pastTime, err)
	}

	// Updating bob only rewrites & locks bob (leaving alice untouched).
	accounts[1].FixedIP = "10.8.0.4"
	lockCalls = 0
	if err := repo.ReconcileCCD(accounts, "10.8.0.0/24", ccdDir); err != nil {
		t.Fatalf("ReconcileCCD(update bob) failed: %v", err)
	}
	if lockCalls != 1 {
		t.Fatalf("expected 1 lock call for updated bob only, got %d", lockCalls)
	}
	if raw, _ := os.ReadFile(filepath.Join(ccdDir, "bob")); !strings.Contains(string(raw), "ifconfig-push 10.8.0.4 255.255.255.0") {
		t.Fatalf("updated bob CCD mismatch: %q", string(raw))
	}
}

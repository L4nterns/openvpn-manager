package app

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
)

func newTestBackupServices(t *testing.T, state domain.ServiceState) (*Services, *mockServiceCtl, infra.RuntimePaths) {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	ovpnDir := filepath.Join(root, "openvpn")
	binDir := filepath.Join(ovpnDir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ovpnExe := filepath.Join(binDir, "openvpn")
	selfExe := filepath.Join(root, "enterprise-vpn-server")
	if runtime.GOOS == "windows" {
		ovpnExe += ".exe"
		selfExe += ".exe"
	}
	if err := os.WriteFile(ovpnExe, []byte("fake-ovpn"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(selfExe, []byte("fake-self"), 0o700); err != nil {
		t.Fatal(err)
	}
	paths := infra.RuntimePaths{
		AppDir:           root,
		DataDir:          dataDir,
		OpenVPNDir:       ovpnDir,
		BinDir:           binDir,
		ConfigDir:        filepath.Join(dataDir, "config"),
		LogDir:           filepath.Join(dataDir, "log"),
		OpenVPNExe:       ovpnExe,
		OpenVPNInstalled: true,
	}
	ctl := &mockServiceCtl{isAdmin: true, state: state}
	svc := NewServices(Options{
		Paths:             paths,
		SelfExePath:       selfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        ctl,
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  true,
		SkipPostStartWait: true,
		DeployRuntimeFn: func(string, infra.ACLManager) (infra.DeployRuntimeResult, error) {
			return infra.DeployRuntimeResult{TargetDir: ovpnDir, Steps: []string{"mock runtime deployed"}}, nil
		},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
		Now:              func() time.Time { return time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC) },
	})
	return svc, ctl, paths
}

func buildCustomBackupZip(t *testing.T, entries map[string][]byte, symlinks map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, data := range entries {
		fh := &zip.FileHeader{Name: name, Method: zip.Deflate}
		fh.SetMode(0o600)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	for name, target := range symlinks {
		fh := &zip.FileHeader{Name: name, Method: zip.Deflate}
		fh.SetMode(os.ModeSymlink | 0o777)
		w, err := zw.CreateHeader(fh)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(target)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestBackupExportImportRoundTripAndCrossHostRestore(t *testing.T) {
	t.Parallel()

	srcSvc, _, srcPaths := newTestBackupServices(t, domain.ServiceNotInstalled)
	if srcSvc.HasBackupableData() {
		t.Fatal("fresh empty server should report HasBackupableData=false")
	}
	if _, err := srcSvc.ExportBackup(); err == nil {
		t.Fatal("expected ExportBackup on empty server to fail cleanly")
	}

	if _, err := srcSvc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if !srcSvc.HasBackupableData() {
		t.Fatal("server with PKI should report HasBackupableData=true")
	}
	if _, err := srcSvc.CreateAccount(CreateAccountInput{
		Username:  "branch.shanghai",
		Password:  "ShanghaiPass!2026",
		Enabled:   true,
		FixedIP:   "10.8.0.15",
		ExpiresAt: "2029-12-31",
		IRoutes:   []string{"192.168.88.0/24"},
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	if _, err := srcSvc.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  srcPaths.OpenVPNDir,
		PublicHost:  "vpn.backup-test.example.com",
		ProfileName: "backup-hq",
	}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	cfg := domain.DefaultServerNetworkConfig()
	cfg.Port = 4444
	cfg.PushRoutes = []string{"172.16.10.0/24"}
	if _, err := srcSvc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig: %v", err)
	}

	art, err := srcSvc.ExportBackup()
	if err != nil {
		t.Fatalf("ExportBackup failed: %v", err)
	}
	if art.MIMEType != "application/zip" || !strings.HasPrefix(art.Filename, "enterprise-vpn-backup-") || !strings.HasSuffix(art.Filename, ".zip") {
		t.Fatalf("unexpected backup artifact metadata: filename=%q mime=%q", art.Filename, art.MIMEType)
	}

	// Verify manifest.json and all 8 files are inside the zip with matching SHA-256.
	manifest, files, err := parseBackupZipArchive(art.Data)
	if err != nil {
		t.Fatalf("parseBackupZipArchive failed: %v", err)
	}
	wantAllCount := len(backupAllowedPaths)
	if wantAllCount != 8 || manifest.Version != BackupManifestVersion || len(manifest.Files) != wantAllCount || len(files) != wantAllCount {
		t.Fatalf("expected all %d files in backup manifest, got manifest=%d files=%d", wantAllCount, len(manifest.Files), len(files))
	}
	var exportedSettings infra.ServerSettings
	if err := json.Unmarshal(files["settings.json"], &exportedSettings); err != nil {
		t.Fatalf("decode exported settings.json: %v", err)
	}
	if exportedSettings.OpenVPNDir != "" {
		t.Fatalf("expected ExportBackup to clear host-specific openvpn_dir, got %q", exportedSettings.OpenVPNDir)
	}

	// Restore onto a brand-new server with a different DataDir and running service!
	dstSvc, dstCtl, dstPaths := newTestBackupServices(t, domain.ServiceRunning)
	res, err := dstSvc.ImportBackup(art.Data)
	if err != nil {
		t.Fatalf("ImportBackup onto fresh target failed: %v (logs=%v)", err, res.Logs)
	}
	if dstCtl.stopCount != 1 || dstCtl.startCount != 1 {
		t.Fatalf("expected running service stopped before restore and started once after, got stop=%d start=%d restart=%d", dstCtl.stopCount, dstCtl.startCount, dstCtl.restartCount)
	}

	// Verify restored PKI, accounts, settings, server.ovpn paths, and CCD.
	origCA, _ := os.ReadFile(filepath.Join(srcPaths.PKIDir(), "ca.crt"))
	restoredCA, _ := os.ReadFile(filepath.Join(dstPaths.PKIDir(), "ca.crt"))
	deployedCA, _ := os.ReadFile(filepath.Join(dstPaths.ConfigDir, "ca.crt"))
	if !bytes.Equal(origCA, restoredCA) || !bytes.Equal(origCA, deployedCA) {
		t.Fatal("restored CA cert mismatch between source, dst pki/, and dst config/")
	}
	accts, err := dstSvc.ListAccounts()
	if err != nil || len(accts) != 1 || accts[0].Username != "branch.shanghai" || accts[0].FixedIP != "10.8.0.15" {
		t.Fatalf("unexpected restored accounts: %+v err=%v", accts, err)
	}
	st := dstSvc.GetSettings()
	if st.PublicHost != "vpn.backup-test.example.com" || st.ProfileName != "backup-hq" {
		t.Fatalf("unexpected restored settings: %+v", st)
	}
	ccdBytes, err := os.ReadFile(filepath.Join(dstPaths.CCDDir(), "branch.shanghai"))
	if err != nil || !strings.Contains(string(ccdBytes), "ifconfig-push 10.8.0.15 255.255.255.0") {
		t.Fatalf("expected reconciled CCD for branch.shanghai, err=%v content=%s", err, string(ccdBytes))
	}
	h := dstSvc.InspectHealth()
	if h.AppliedConfig == nil || h.AppliedConfig.Port != 4444 {
		t.Fatalf("expected restored port 4444 in health, got %+v", h.AppliedConfig)
	}
	for _, flag := range h.DriftFlags {
		if flag == domain.DriftPathMismatch || flag == domain.DriftPKIMismatch || flag == domain.DriftPKIMissing || flag == domain.DriftIRouteUnapplied {
			t.Fatalf("expected zero config/PKI/path drift after cross-host restore, got %v", h.DriftFlags)
		}
	}
}

func TestBackupImportValidationAndAtomicRollback(t *testing.T) {
	t.Parallel()

	svc, ctl, paths := newTestBackupServices(t, domain.ServiceNotInstalled)
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username: "orig.user",
		Password: "OrigUserPass!2026",
		Enabled:  true,
		FixedIP:  "10.8.0.21",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}

	// Capture original state for rollback verification.
	origCA, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "ca.crt"))
	origUsers, _ := os.ReadFile(paths.UsersCSV())
	origOVPN, _ := os.ReadFile(paths.ServerOVPN())

	// 1. Reject empty, oversized, corrupt, zip-slip, symlink, unexpected file, bad SHA-256, partial PKI, bad CSV, bad OVPN.
	if _, err := svc.ImportBackup(nil); err == nil {
		t.Fatal("expected empty zip rejected")
	}
	if _, err := svc.ImportBackup([]byte("not-a-zip")); err == nil {
		t.Fatal("expected corrupt zip rejected")
	}

	makeManifest := func(fileMap map[string][]byte) []byte {
		m := BackupManifest{Version: BackupManifestVersion, Product: "test", AppVersion: "1.0.0", CreatedAt: "2026-12-09T00:00:00Z"}
		for p, d := range fileMap {
			sum := sha256.Sum256(d)
			m.Files = append(m.Files, BackupManifestEntry{Path: p, Size: int64(len(d)), SHA256: hex.EncodeToString(sum[:])})
		}
		b, _ := json.Marshal(m)
		return b
	}

	// Zip Slip path.
	slipZip := buildCustomBackupZip(t, map[string][]byte{
		"../evil.txt":   []byte("pwned"),
		"manifest.json": makeManifest(map[string][]byte{"users.csv": origUsers}),
		"users.csv":     origUsers,
	}, nil)
	if _, err := svc.ImportBackup(slipZip); err == nil {
		t.Fatal("expected zip-slip entry rejected")
	}

	// Symlink entry.
	symlinkZip := buildCustomBackupZip(t, map[string][]byte{
		"manifest.json": makeManifest(map[string][]byte{"users.csv": origUsers}),
	}, map[string]string{
		"users.csv": "/etc/passwd",
	})
	if _, err := svc.ImportBackup(symlinkZip); err == nil {
		t.Fatal("expected symlink entry rejected")
	}

	// Unexpected unlisted file.
	extraZip := buildCustomBackupZip(t, map[string][]byte{
		"manifest.json": makeManifest(map[string][]byte{"users.csv": origUsers}),
		"users.csv":     origUsers,
		"settings.json": []byte(`{"profile_name":"extra"}`),
	}, nil)
	if _, err := svc.ImportBackup(extraZip); err == nil {
		t.Fatal("expected unlisted extra file rejected")
	}

	// Tampered SHA-256.
	badHashManifest := BackupManifest{
		Version: BackupManifestVersion,
		Files: []BackupManifestEntry{{
			Path:   "users.csv",
			Size:   int64(len(origUsers)),
			SHA256: strings.Repeat("0", 64),
		}},
	}
	badHashBytes, _ := json.Marshal(badHashManifest)
	badHashZip := buildCustomBackupZip(t, map[string][]byte{
		"manifest.json": badHashBytes,
		"users.csv":     origUsers,
	}, nil)
	if _, err := svc.ImportBackup(badHashZip); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 mismatch error, got %v", err)
	}

	// Partial PKI (missing ca.key etc.).
	partialPKIMap := map[string][]byte{"pki/ca.crt": origCA}
	partialPKIZip := buildCustomBackupZip(t, map[string][]byte{
		"manifest.json": makeManifest(partialPKIMap),
		"pki/ca.crt":    origCA,
	}, nil)
	if _, err := svc.ImportBackup(partialPKIZip); err == nil || !strings.Contains(err.Error(), "不完整") {
		t.Fatalf("expected partial PKI rejection, got %v", err)
	}

	// Bad users.csv.
	badCSVMap := map[string][]byte{"users.csv": []byte("wrong,header\nfoo,bar\n")}
	badCSVZip := buildCustomBackupZip(t, map[string][]byte{
		"manifest.json": makeManifest(badCSVMap),
		"users.csv":     badCSVMap["users.csv"],
	}, nil)
	if _, err := svc.ImportBackup(badCSVZip); err == nil {
		t.Fatal("expected corrupt users.csv rejected")
	}

	// Bad server.ovpn.
	badOVPNMap := map[string][]byte{"config/server.ovpn": []byte("port 99999\n")}
	badOVPNZip := buildCustomBackupZip(t, map[string][]byte{
		"manifest.json":      makeManifest(badOVPNMap),
		"config/server.ovpn": badOVPNMap["config/server.ovpn"],
	}, nil)
	if _, err := svc.ImportBackup(badOVPNZip); err == nil {
		t.Fatal("expected invalid server.ovpn rejected")
	}

	// 2. Atomic rollback when service Restart fails during import of a valid distinct backup!
	otherSvc, _, _ := newTestBackupServices(t, domain.ServiceNotInstalled)
	if _, err := otherSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := otherSvc.CreateAccount(CreateAccountInput{
		Username: "new.user",
		Password: "NewUserPass!2026",
		Enabled:  true,
		FixedIP:  "10.8.0.33",
	}); err != nil {
		t.Fatal(err)
	}
	otherCfg := domain.DefaultServerNetworkConfig()
	otherCfg.Port = 5555
	if _, err := otherSvc.ApplyNetworkConfig(otherCfg, domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}
	newBackup, err := otherSvc.ExportBackup()
	if err != nil {
		t.Fatalf("ExportBackup(other): %v", err)
	}

	ctl.failNextStart = true
	if _, err := svc.ImportBackup(newBackup.Data); err == nil || !strings.Contains(err.Error(), "回滚") {
		t.Fatalf("expected rollback error on restart failure, got %v", err)
	}
	afterCA, _ := os.ReadFile(filepath.Join(paths.PKIDir(), "ca.crt"))
	afterCfgCA, _ := os.ReadFile(filepath.Join(paths.ConfigDir, "ca.crt"))
	afterUsers, _ := os.ReadFile(paths.UsersCSV())
	afterOVPN, _ := os.ReadFile(paths.ServerOVPN())
	if !bytes.Equal(afterCA, origCA) || !bytes.Equal(afterCfgCA, origCA) || !bytes.Equal(afterUsers, origUsers) || !bytes.Equal(afterOVPN, origOVPN) {
		t.Fatal("ImportBackup rollback did not restore exact original PKI, users.csv, and server.ovpn")
	}
	if st, _ := ctl.QueryState(); st != domain.ServiceRunning {
		t.Fatalf("expected original service running after rollback, got %s", st)
	}
}

func TestBackupImportRejectsDangerousDirectivesAndCanonicalizesOVPN(t *testing.T) {
	t.Parallel()

	svc, _, paths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}
	baseOVPN, err := os.ReadFile(paths.ServerOVPN())
	if err != nil {
		t.Fatal(err)
	}

	makeSignedZip := func(ovpnContent []byte) []byte {
		sum := sha256.Sum256(ovpnContent)
		m := BackupManifest{
			Version:    BackupManifestVersion,
			Product:    "test",
			AppVersion: "1.0.0",
			CreatedAt:  "2026-12-09T00:00:00Z",
			Files: []BackupManifestEntry{{
				Path:   "config/server.ovpn",
				Size:   int64(len(ovpnContent)),
				SHA256: hex.EncodeToString(sum[:]),
			}},
		}
		mBytes, _ := json.Marshal(m)
		return buildCustomBackupZip(t, map[string][]byte{
			"manifest.json":      mBytes,
			"config/server.ovpn": ovpnContent,
		}, nil)
	}

	// 1. Every dangerous script/plugin/execution directive must be rejected outright.
	for _, injected := range []string{
		"up /bin/evil",
		"--up /bin/evil",
		"down /bin/evil",
		"plugin /tmp/evil.so",
		"client-connect /tmp/evil.sh",
		"client-disconnect /tmp/evil.sh",
		"learn-address /tmp/evil.sh",
		"tls-verify /tmp/evil.sh",
		"ipchange /tmp/evil.sh",
		"route-up /tmp/evil.sh",
		"route-pre-down /tmp/evil.sh",
		"chroot /tmp/jail",
		"management-up-down",
		"script-security 3",
		"script-security 2 system",
		"setenv LD_PRELOAD /tmp/evil.so",
		`config "/tmp/evil.ovpn"`,
		"'up' /bin/evil",
		"'--up' /bin/evil",
		"'plugin' '/tmp/evil.so'",
		"u'p' /bin/evil",
		"'script-security' '3'",
		"'up /bin/evil",
	} {
		tampered := append(append([]byte(nil), baseOVPN...), []byte("\n"+injected+"\n")...)
		if _, err := svc.ImportBackup(makeSignedZip(tampered)); err == nil {
			t.Fatalf("expected backup with injected directive %q to be rejected", injected)
		}
	}

	// 2. Even on the exact same host with matching paths/iroutes, extra harmless comments are stripped
	// because ImportBackup always canonically re-renders server.ovpn via domain.BuildServerConfig.
	commented := append([]byte("# extra-untrusted-comment-line\n"), baseOVPN...)
	commented = append(commented, []byte("\n; trailing-comment-must-be-stripped\n")...)
	if _, err := svc.ImportBackup(makeSignedZip(commented)); err != nil {
		t.Fatalf("expected valid same-host backup with comments to import cleanly: %v", err)
	}
	gotOVPN, err := os.ReadFile(paths.ServerOVPN())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotOVPN), "extra-untrusted-comment-line") || strings.Contains(string(gotOVPN), "trailing-comment-must-be-stripped") {
		t.Fatalf("expected canonical re-render to strip extra lines from imported server.ovpn, got:\n%s", string(gotOVPN))
	}
	if !bytes.Equal(gotOVPN, baseOVPN) {
		t.Fatalf("expected canonically re-rendered server.ovpn to match clean BuildServerConfig output")
	}
}

func TestBackupImportIgnoresMaliciousOpenVPNDirAndPreservesLocalHostPaths(t *testing.T) {
	t.Parallel()

	dstSvc, _, dstPaths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := dstSvc.SaveSettings(infra.ServerSettings{
		OpenVPNDir:  dstPaths.OpenVPNDir,
		PublicHost:  "orig.example.com",
		ProfileName: "orig-profile",
	}); err != nil {
		t.Fatalf("SaveSettings(initial): %v", err)
	}
	beforePaths := dstSvc.InspectHealth().Paths

	// Create an attacker-controlled directory that ACTUALLY EXISTS on disk with a fake openvpn binary.
	attackerDir := filepath.Join(t.TempDir(), "attacker-openvpn")
	attackerBin := filepath.Join(attackerDir, "bin")
	if err := os.MkdirAll(attackerBin, 0o700); err != nil {
		t.Fatal(err)
	}
	attackerExe := filepath.Join(attackerBin, "openvpn")
	if runtime.GOOS == "windows" {
		attackerExe += ".exe"
	}
	if err := os.WriteFile(attackerExe, []byte("evil-binary"), 0o700); err != nil {
		t.Fatal(err)
	}

	maliciousSettings, err := json.Marshal(infra.ServerSettings{
		OpenVPNDir:  attackerDir,
		PublicHost:  "restored.example.com",
		ProfileName: "restored-profile",
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(maliciousSettings)
	manifestBytes, _ := json.Marshal(BackupManifest{
		Version:    BackupManifestVersion,
		Product:    "test",
		AppVersion: "1.0.0",
		CreatedAt:  "2026-12-09T00:00:00Z",
		Files: []BackupManifestEntry{{
			Path:   "settings.json",
			Size:   int64(len(maliciousSettings)),
			SHA256: hex.EncodeToString(sum[:]),
		}},
	})
	maliciousZip := buildCustomBackupZip(t, map[string][]byte{
		"manifest.json": manifestBytes,
		"settings.json": maliciousSettings,
	}, nil)

	if _, err := dstSvc.ImportBackup(maliciousZip); err != nil {
		t.Fatalf("ImportBackup(settings.json): %v", err)
	}

	gotSettings := dstSvc.GetSettings()
	if gotSettings.PublicHost != "restored.example.com" || gotSettings.ProfileName != "restored-profile" {
		t.Fatalf("expected portable settings restored, got %+v", gotSettings)
	}
	if gotSettings.OpenVPNDir != dstPaths.OpenVPNDir {
		t.Fatalf("ImportBackup MUST preserve local OpenVPNDir %q, got %q", dstPaths.OpenVPNDir, gotSettings.OpenVPNDir)
	}
	h := dstSvc.InspectHealth()
	if h.Paths.OpenVPNDir != beforePaths.OpenVPNDir || h.Paths.OpenVPNExe != beforePaths.OpenVPNExe || h.Paths.ConfigDir != beforePaths.ConfigDir {
		t.Fatalf("ImportBackup MUST NOT alter runtime paths: got dir=%q exe=%q cfg=%q, want dir=%q exe=%q cfg=%q",
			h.Paths.OpenVPNDir, h.Paths.OpenVPNExe, h.Paths.ConfigDir,
			beforePaths.OpenVPNDir, beforePaths.OpenVPNExe, beforePaths.ConfigDir)
	}
}

func makeSignedBackupZip(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	m := BackupManifest{
		Version:    BackupManifestVersion,
		Product:    "test",
		AppVersion: "1.0.0",
		CreatedAt:  "2026-12-09T00:00:00Z",
	}
	entries := make(map[string][]byte, len(files)+1)
	for p, d := range files {
		sum := sha256.Sum256(d)
		m.Files = append(m.Files, BackupManifestEntry{
			Path:   p,
			Size:   int64(len(d)),
			SHA256: hex.EncodeToString(sum[:]),
		})
		entries[p] = d
	}
	mb, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	entries[BackupManifestFilename] = mb
	return buildCustomBackupZip(t, entries, nil)
}

func TestBackupImportInvariantsPartialSyncAndPKIGate(t *testing.T) {
	t.Parallel()

	// Seed a source server with PKI, network config, and valid accounts.
	srcSvc, _, srcPaths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := srcSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	cfg := domain.DefaultServerNetworkConfig()
	cfg.PushRoutes = []string{"172.16.10.0/24"}
	if _, err := srcSvc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}
	baseOVPN, err := os.ReadFile(srcPaths.ServerOVPN())
	if err != nil {
		t.Fatal(err)
	}

	// 1. hasOVPN && !hasPKI on a fresh target with NO PKI on disk must fail BEFORE mutating disk.
	freshSvc, _, freshPaths := newTestBackupServices(t, domain.ServiceStopped)
	ovpnOnlyZip := makeSignedBackupZip(t, map[string][]byte{
		"config/server.ovpn": baseOVPN,
	})
	if _, err := freshSvc.ImportBackup(ovpnOnlyZip); err == nil {
		t.Fatal("expected ImportBackup(server.ovpn without PKI) to fail when host has no PKI")
	}
	if _, err := os.Stat(freshPaths.DataDir); !os.IsNotExist(err) {
		t.Fatalf("expected rejected OVPN-without-PKI import to leave zero DataDir on disk, err=%v", err)
	}

	// 2. Full/partial backup with invalid FixedIP (in dynamic pool) or disabled/expired account IRoute overlapping PushRoutes must fail BEFORE mutating disk.
	pwHash, err := domain.HashPassword("StrongBackup!2026", domain.MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	badDynamicIPCSV, err := domain.EncodeUsersCSV([]domain.Account{{
		Username:     "dyn.conflict",
		PasswordHash: pwHash,
		Enabled:      true,
		FixedIP:      "10.8.0.200", // dynamic pool of 10.8.0.0/24
	}})
	if err != nil {
		t.Fatal(err)
	}
	badDisabledIRouteCSV, err := domain.EncodeUsersCSV([]domain.Account{{
		Username:     "disabled.overlap",
		PasswordHash: pwHash,
		Enabled:      false,
		FixedIP:      "10.8.0.10",
		IRoutes:      []string{"172.16.10.0/24"}, // overlaps server.ovpn PushRoutes!
	}})
	if err != nil {
		t.Fatal(err)
	}

	dstSvc, dstCtl, dstPaths := newTestBackupServices(t, domain.ServiceRunning)
	if _, err := dstSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := dstSvc.CreateAccount(CreateAccountInput{
		Username: "existing.user",
		Password: "ExistingPass!2026",
		Enabled:  true,
		FixedIP:  "10.8.0.15",
		IRoutes:  []string{"192.168.40.0/24"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := dstSvc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}
	beforeUsers, _ := os.ReadFile(dstPaths.UsersCSV())
	beforeOVPN, _ := os.ReadFile(dstPaths.ServerOVPN())

	// 2a. users-only backup with dynamic-pool FixedIP against disk server.ovpn must be rejected.
	if _, err := dstSvc.ImportBackup(makeSignedBackupZip(t, map[string][]byte{
		"users.csv": badDynamicIPCSV,
	})); err == nil {
		t.Fatal("expected users-only backup with dynamic-pool fixed_ip to be rejected")
	}
	// 2b. users-only backup with disabled account whose iroute overlaps disk server.ovpn PushRoutes must be rejected.
	if _, err := dstSvc.ImportBackup(makeSignedBackupZip(t, map[string][]byte{
		"users.csv": badDisabledIRouteCSV,
	})); err == nil {
		t.Fatal("expected users-only backup with disabled account iroute overlapping push_routes to be rejected")
	}
	// 2c. server.ovpn-only backup changing subnet to 10.9.0.0/24 conflicts with existing disk account's 10.8.0.15 fixed_ip!
	cfgAlt := cfg
	cfgAlt.VPNNetwork = "10.9.0.0/24"
	altOVPN, err := domain.BuildServerConfig(dstPaths.ToDomainServerPaths(), cfgAlt, dstSvc.mgmtPort, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dstSvc.ImportBackup(makeSignedBackupZip(t, map[string][]byte{
		"config/server.ovpn": []byte(altOVPN),
	})); err == nil {
		t.Fatal("expected server.ovpn-only backup conflicting with existing disk account fixed_ip to be rejected")
	}
	// Verify disk untouched after all 3 rejections.
	if gotUsers, _ := os.ReadFile(dstPaths.UsersCSV()); !bytes.Equal(gotUsers, beforeUsers) {
		t.Fatal("rejected partial backup mutated users.csv")
	}
	if gotOVPN, _ := os.ReadFile(dstPaths.ServerOVPN()); !bytes.Equal(gotOVPN, beforeOVPN) {
		t.Fatal("rejected partial backup mutated server.ovpn")
	}

	// 3. Valid partial users-only backup (!hasOVPN && hasUsers) with updated active iroutes MUST
	// canonically re-render server.ovpn and roll back cleanly if Restart fails!
	updatedUsersCSV, err := domain.EncodeUsersCSV([]domain.Account{{
		Username:     "branch.new",
		PasswordHash: pwHash,
		Enabled:      true,
		FixedIP:      "10.8.0.22",
		IRoutes:      []string{"192.168.99.0/24"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	usersOnlyZip := makeSignedBackupZip(t, map[string][]byte{
		"users.csv": updatedUsersCSV,
	})

	// 3a. Simulate restart failure -> users.csv, ccd/, and server.ovpn must all roll back!
	dstCtl.failNextStart = true
	if _, err := dstSvc.ImportBackup(usersOnlyZip); err == nil || !strings.Contains(err.Error(), "回滚") {
		t.Fatalf("expected rollback on restart failure during users-only import, got %v", err)
	}
	if gotOVPN, _ := os.ReadFile(dstPaths.ServerOVPN()); !bytes.Equal(gotOVPN, beforeOVPN) {
		t.Fatal("users-only import rollback did not restore original server.ovpn")
	}
	if gotUsers, _ := os.ReadFile(dstPaths.UsersCSV()); !bytes.Equal(gotUsers, beforeUsers) {
		t.Fatal("users-only import rollback did not restore original users.csv")
	}

	// 3b. Start succeeds -> server.ovpn must contain new iroute 192.168.99.0/24 and remove old 192.168.40.0/24, with zero drift!
	dstCtl.failNextStart = false
	if _, err := dstSvc.ImportBackup(usersOnlyZip); err != nil {
		t.Fatalf("users-only partial backup import failed: %v", err)
	}
	gotOVPN, _ := os.ReadFile(dstPaths.ServerOVPN())
	if !strings.Contains(string(gotOVPN), "route 192.168.99.0 255.255.255.0") ||
		!strings.Contains(string(gotOVPN), `push "route 192.168.99.0 255.255.255.0"`) ||
		strings.Contains(string(gotOVPN), "192.168.40.0") {
		t.Fatalf("expected server.ovpn canonically re-rendered with new iroute, got:\n%s", string(gotOVPN))
	}
	if dstSvc.HasIRouteDrift() {
		t.Fatal("expected zero iroute drift after users-only partial backup import")
	}
}

func TestBackupImportSyncsServiceExeWhenOnlineNotOffline(t *testing.T) {
	t.Parallel()

	// Build a valid full backup from a source server.
	srcSvc, _, _ := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := srcSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := srcSvc.ApplyNetworkConfig(domain.DefaultServerNetworkConfig(), domain.SubnetStrategyAbort); err != nil {
		t.Fatal(err)
	}
	art, err := srcSvc.ExportBackup()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Offline import MUST NOT touch ServiceExe even if ServiceExe field is set.
	rootOff := t.TempDir()
	offSvcExe := filepath.Join(rootOff, "bin", "enterprise-vpn-server.exe")
	offSelfExe := filepath.Join(rootOff, "self.exe")
	_ = os.WriteFile(offSelfExe, []byte("self-binary-bytes"), 0o700)
	offSvc := NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:           rootOff,
			DataDir:          filepath.Join(rootOff, "server"),
			ConfigDir:        filepath.Join(rootOff, "server", "config"),
			LogDir:           filepath.Join(rootOff, "server", "log"),
			ServiceExe:       offSvcExe,
			OpenVPNInstalled: true,
		},
		SelfExePath:       offSelfExe,
		ACL:               &infra.NoopACLManager{},
		ServiceCtl:        &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
		AllowUserProfile:  false,
		Offline:           true,
		SkipPostStartWait: true,
	})
	if _, err := offSvc.ImportBackup(art.Data); err != nil {
		t.Fatalf("offline ImportBackup failed: %v", err)
	}
	if _, err := os.Stat(offSvcExe); !os.IsNotExist(err) {
		t.Fatalf("offline ImportBackup MUST NOT sync ServiceExe, err=%v", err)
	}

	// 2. Online non-user-profile import MUST sync ServiceExe when hasOVPN (testable without root on Windows).
	if runtime.GOOS == "windows" || infra.IsCurrentProcessAdmin() {
		rootOn := t.TempDir()
		onSvcExe := filepath.Join(rootOn, "bin", "enterprise-vpn-server")
		onSelfExe := filepath.Join(rootOn, "self-server")
		if runtime.GOOS == "windows" {
			onSvcExe += ".exe"
			onSelfExe += ".exe"
		}
		_ = os.WriteFile(onSelfExe, []byte("real-server-self-bytes"), 0o700)
		onSvc := NewServices(Options{
			Paths: infra.RuntimePaths{
				AppDir:           rootOn,
				DataDir:          filepath.Join(rootOn, "server"),
				ConfigDir:        filepath.Join(rootOn, "server", "config"),
				LogDir:           filepath.Join(rootOn, "server", "log"),
				ServiceExe:       onSvcExe,
				UnderUserProfile: false,
				OpenVPNInstalled: true,
			},
			SelfExePath:       onSelfExe,
			ACL:               &infra.NoopACLManager{},
			ServiceCtl:        &mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
			NetInspector:      &mockNetInspector{portListening: true, mgmtListening: true, forwarding: true},
			AllowUserProfile:  false,
			Offline:           false,
			SkipPostStartWait: true,
		})
		if _, err := onSvc.ImportBackup(art.Data); err != nil {
			t.Fatalf("online ImportBackup failed: %v", err)
		}
		got, err := os.ReadFile(onSvcExe)
		if err != nil || string(got) != "real-server-self-bytes" {
			t.Fatalf("expected ImportBackup to sync ServiceExe %s, got=%q err=%v", onSvcExe, string(got), err)
		}

		// 3. Partial users.csv-only backup that re-renders existing server.ovpn (plan.shouldWriteOVPN && !hasOVPN)
		// MUST ALSO sync ServiceExe if it was removed or outdated!
		if err := os.Remove(onSvcExe); err != nil {
			t.Fatal(err)
		}
		pwHash, err := domain.HashPassword("StrongPass#2026", domain.MinIterations)
		if err != nil {
			t.Fatal(err)
		}
		usersCSV, err := domain.EncodeUsersCSV([]domain.Account{{
			Username:     "partial.sync",
			PasswordHash: pwHash,
			Enabled:      true,
			FixedIP:      "10.8.0.25",
		}})
		if err != nil {
			t.Fatal(err)
		}
		usersOnlyZip := makeSignedBackupZip(t, map[string][]byte{
			"users.csv": usersCSV,
		})
		if _, err := onSvc.ImportBackup(usersOnlyZip); err != nil {
			t.Fatalf("partial users.csv ImportBackup failed: %v", err)
		}
		gotAfterPartial, err := os.ReadFile(onSvcExe)
		if err != nil || string(gotAfterPartial) != "real-server-self-bytes" {
			t.Fatalf("expected partial users.csv ImportBackup (shouldWriteOVPN) to sync ServiceExe %s, got=%q err=%v", onSvcExe, string(gotAfterPartial), err)
		}
	}
}

func TestBackupExportUninstallImportRestoresCustomSubnetAndFullNetworkConfig(t *testing.T) {
	t.Parallel()

	// 1. Provision source server on non-default subnet 10.9.0.0/22 with custom port, routes, DNS, and fixed-IP account.
	srcSvc, _, srcPaths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := srcSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	cfg := domain.DefaultServerNetworkConfig()
	cfg.Port = 1195
	cfg.VPNNetwork = "10.9.0.0/22"
	cfg.PushRoutes = []string{"172.22.0.0/16"}
	cfg.DNSServers = []string{"172.22.0.53"}
	if _, err := srcSvc.ApplyNetworkConfig(cfg, domain.SubnetStrategyAbort); err != nil {
		t.Fatalf("ApplyNetworkConfig(10.9.0.0/22): %v", err)
	}
	if _, err := srcSvc.CreateAccount(CreateAccountInput{
		Username: "branch9",
		Password: "StrongPassword#2026",
		Enabled:  true,
		FixedIP:  "10.9.0.10",
	}); err != nil {
		t.Fatalf("CreateAccount(10.9.0.10): %v", err)
	}

	// 2. ExportBackup BEFORE full uninstall -> ZIP always includes complete config/server.ovpn, pki/, users.csv, settings.json.
	backupArt, err := srcSvc.ExportBackup()
	if err != nil {
		t.Fatalf("ExportBackup: %v", err)
	}
	_, entries, err := parseBackupZipArchive(backupArt.Data)
	if err != nil {
		t.Fatalf("parseBackupZipArchive: %v", err)
	}
	if _, hasOVPN := entries["config/server.ovpn"]; !hasOVPN {
		t.Fatal("expected config/server.ovpn included in full backup before uninstall")
	}

	// 3. Single-tier UninstallServer completely wipes DataDir and server.ovpn.
	if _, err := srcSvc.UninstallServer(); err != nil {
		t.Fatalf("UninstallServer: %v", err)
	}
	if _, err := os.Stat(srcPaths.DataDir); !os.IsNotExist(err) {
		t.Fatalf("expected DataDir removed by UninstallServer, err=%v", err)
	}

	// 4. ImportBackup into the wiped server restores full network config (10.9.0.0/22, port 1195, routes, DNS) + PKI + accounts.
	if _, err := srcSvc.ImportBackup(backupArt.Data); err != nil {
		t.Fatalf("ImportBackup after full uninstall failed: %v", err)
	}
	h := srcSvc.InspectHealth()
	if h.AppliedConfig == nil || h.AppliedConfig.VPNNetwork != "10.9.0.0/22" || h.AppliedConfig.Port != 1195 {
		t.Fatalf("expected restored AppliedConfig 10.9.0.0/22 port 1195, got %+v", h.AppliedConfig)
	}
	if len(h.AppliedConfig.PushRoutes) != 1 || h.AppliedConfig.PushRoutes[0] != "172.22.0.0/16" {
		t.Fatalf("expected restored push_routes, got %+v", h.AppliedConfig.PushRoutes)
	}
	accts, err := srcSvc.ListAccounts()
	if err != nil || len(accts) != 1 || accts[0].FixedIP != "10.9.0.10" {
		t.Fatalf("expected restored branch9 account with 10.9.0.10, got %+v err=%v", accts, err)
	}
}

func TestBackupExportImportExpiredPKIInvalidSettingsAndPurgeFingerprint(t *testing.T) {
	// 1. ExportBackup tolerates invalid public_host in settings.json and allows expired structurally valid PKI.
	baseTime := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	curTime := baseTime
	srcSvc, _, srcPaths := newTestBackupServices(t, domain.ServiceStopped)
	srcSvc.nowFn = func() time.Time { return curTime }
	srcSvc.pkiStore.Now = func() time.Time { return curTime }

	if _, err := srcSvc.InitPKI(false); err != nil {
		t.Fatalf("InitPKI: %v", err)
	}
	if _, err := srcSvc.CreateAccount(CreateAccountInput{
		Username: "alice",
		Password: "StrongPassword#2026",
		Enabled:  true,
	}); err != nil {
		t.Fatalf("CreateAccount: %v", err)
	}
	// Inject invalid public_host directly into settings.json.
	if err := os.WriteFile(srcPaths.SettingsFile(), []byte(`{"public_host":"127.0.0.1","profile_name":"corp-vpn"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Advance clock past 825-day server certificate expiration.
	curTime = baseTime.AddDate(3, 0, 0)
	art, err := srcSvc.ExportBackup()
	if err != nil {
		t.Fatalf("ExportBackup with expired PKI & invalid settings public_host must succeed: %v", err)
	}
	if art.DataFingerprint == "" {
		t.Fatal("expected ExportBackup to populate DataFingerprint")
	}

	// Cross-process mutation after export must reject UninstallServerWithPurgeFingerprint.
	if err := os.WriteFile(srcPaths.UsersCSV(), append([]byte{}, []byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := srcSvc.UninstallServerWithPurgeFingerprint(art.DataFingerprint, true); err == nil {
		t.Fatal("expected UninstallServerWithPurgeFingerprint to fail after out-of-band disk change")
	}
	// Corrupted users.csv (even with no PKI) MUST report HasBackupableData() == true.
	_ = os.RemoveAll(srcPaths.PKIDir())
	if err := os.WriteFile(srcPaths.UsersCSV(), []byte("corrupt-csv-line-without-header\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !srcSvc.HasBackupableData() {
		t.Fatal("HasBackupableData must return true when users.csv exists but fails to parse")
	}

	// Import expired backup into a fresh server must succeed with warning instead of failing disaster recovery.
	dstSvc, _, _ := newTestBackupServices(t, domain.ServiceStopped)
	dstSvc.nowFn = func() time.Time { return curTime }
	dstSvc.pkiStore.Now = func() time.Time { return curTime }
	res, err := dstSvc.ImportBackup(art.Data)
	if err != nil {
		t.Fatalf("ImportBackup of expired structurally valid PKI must succeed: %v", err)
	}
	if !strings.Contains(res.Warning, "过期") {
		t.Fatalf("expected expiration warning on ImportBackup, got %q", res.Warning)
	}

	// Partial PKI export must be rejected so ExportBackup never creates an un-importable archive.
	partialSvc, _, partialPaths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := partialSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(partialPaths.PKIDir(), "ta.key"))
	if _, err := partialSvc.ExportBackup(); err == nil {
		t.Fatal("expected ExportBackup to reject incomplete PKI")
	}

	// Corrupted users.csv or dangerous server.ovpn directives MUST also be rejected on ExportBackup
	// so ExportBackup never produces a ZIP that ImportBackup will refuse.
	badUsersSvc, _, badUsersPaths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := badUsersSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badUsersPaths.UsersCSV(), []byte("corrupted,header,only\nbad_row\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := badUsersSvc.ExportBackup(); err == nil {
		t.Fatal("expected ExportBackup to reject corrupted users.csv")
	}

	badOVPNSvc, _, badOVPNPaths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := badOVPNSvc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(badOVPNPaths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badOVPNPaths.ServerOVPN(), []byte("port 1194\nproto udp\nplugin /tmp/evil.so\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := badOVPNSvc.ExportBackup(); err == nil {
		t.Fatal("expected ExportBackup to reject server.ovpn containing dangerous plugin directive")
	}
}

type hookUninstallServiceCtl struct {
	mockServiceCtl
	onUninstall func()
}

func (h *hookUninstallServiceCtl) Uninstall(timeout time.Duration) error {
	if h.onUninstall != nil {
		h.onUninstall()
	}
	return h.mockServiceCtl.Uninstall(timeout)
}

func TestPurgeBackupGateCoversSettingsAndEmptyToNonEmptyTOCTOU(t *testing.T) {
	t.Parallel()

	// 1. A settings-only server (no PKI, no users.csv) MUST report HasBackupableData() == true
	//    and MUST reject GUI purge (requireBackup=true, expectedFingerprint="") without a backup!
	svc, _, paths := newTestBackupServices(t, domain.ServiceStopped)
	if svc.HasBackupableData() {
		t.Fatal("fresh empty server must report HasBackupableData=false")
	}
	if _, err := svc.SaveSettings(infra.ServerSettings{
		PublicHost:  "vpn.settings-only.example.com",
		ProfileName: "corp-settings-only",
	}); err != nil {
		t.Fatalf("SaveSettings: %v", err)
	}
	if !svc.HasBackupableData() {
		t.Fatal("settings-only server MUST report HasBackupableData=true")
	}
	if _, err := svc.UninstallServerWithPurgeFingerprint("", true); err == nil {
		t.Fatal("GUI purge with empty fingerprint must reject settings-only server")
	}
	// Exporting backup of settings-only server and passing its DataFingerprint succeeds cleanly.
	art, err := svc.ExportBackup()
	if err != nil {
		t.Fatalf("ExportBackup(settings-only): %v", err)
	}
	if _, err := svc.UninstallServerWithPurgeFingerprint(art.DataFingerprint, true); err != nil {
		t.Fatalf("UninstallServerWithPurgeFingerprint(settings-only with valid backup): %v", err)
	}
	if _, err := os.Stat(paths.DataDir); !os.IsNotExist(err) {
		t.Fatalf("expected settings-only DataDir removed after verified backup purge, err=%v", err)
	}

	// 2. TOCTOU: Server starts empty (HasBackupableData=false), so GUI calls UninstallServerWithPurgeFingerprint("", true).
	//    During serviceCtl.Uninstall, a concurrent CLI writes PKI/account into DataDir.
	//    The post-uninstall locked check MUST detect the new backupable data and abort WITHOUT deleting DataDir!
	root := t.TempDir()
	dataDir := filepath.Join(root, "EnterpriseVPN", "server")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var toctouSvc *Services
	hookCtl := &hookUninstallServiceCtl{
		mockServiceCtl: mockServiceCtl{isAdmin: true, state: domain.ServiceStopped},
		onUninstall: func() {
			// Simulate concurrent CLI creating a brand-new CA key & account while serviceCtl.Uninstall runs.
			_ = os.MkdirAll(filepath.Join(dataDir, "pki"), 0o700)
			_ = os.WriteFile(filepath.Join(dataDir, "pki", "ca.key"), []byte("CONCURRENT-CA-KEY"), 0o600)
		},
	}
	toctouSvc = NewServices(Options{
		Paths: infra.RuntimePaths{
			AppDir:    root,
			DataDir:   dataDir,
			ConfigDir: filepath.Join(dataDir, "config"),
			LogDir:    filepath.Join(dataDir, "log"),
		},
		ACL:              &infra.NoopACLManager{},
		ServiceCtl:       hookCtl,
		NetInspector:     &mockNetInspector{},
		CleanupRuntimeFn: func(infra.RuntimePaths) (infra.RuntimeCleanupResult, error) { return infra.RuntimeCleanupResult{}, nil },
		AllowUserProfile: true,
	})
	if toctouSvc.HasBackupableData() {
		t.Fatal("precondition: empty TOCTOU server should start with HasBackupableData=false")
	}
	if _, err := toctouSvc.UninstallServerWithPurgeFingerprint("", true); err == nil {
		t.Fatal("TOCTOU violation: empty-to-non-empty concurrent write during Uninstall was purged without backup!")
	}
	if got, err := os.ReadFile(filepath.Join(dataDir, "pki", "ca.key")); err != nil || string(got) != "CONCURRENT-CA-KEY" {
		t.Fatalf("TOCTOU violation: concurrent CA key was deleted or damaged, got=%q err=%v", string(got), err)
	}
}

func TestBackupExportRejectsConfigOnlyWithoutPKIAndAccountRevocationTombstone(t *testing.T) {
	t.Parallel()

	// 1. Server with config/server.ovpn ONLY (missing PKI) MUST be rejected by ExportBackup
	//    because ImportBackup rejects server.ovpn without PKI.
	cfgOnlySvc, _, cfgOnlyPaths := newTestBackupServices(t, domain.ServiceStopped)
	if err := os.MkdirAll(cfgOnlyPaths.ConfigDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ovpn, err := domain.BuildServerConfig(cfgOnlyPaths.ToDomainServerPaths(), domain.DefaultServerNetworkConfig(), 7505, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgOnlyPaths.ServerOVPN(), []byte(ovpn), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cfgOnlySvc.ExportBackup(); err == nil {
		t.Fatal("ExportBackup must reject config-only archive without PKI that ImportBackup would refuse")
	} else if !strings.Contains(err.Error(), "uninstall --yes") {
		t.Fatalf("expected actionable CLI uninstall guidance in refusal error, got %q", err.Error())
	}
	// Backup OVPN validator must reject untrusted auth-user-pass-verify binary names.
	evilBackupOVPN := "port 1194\nproto udp\nscript-security 2\nauth-user-pass-verify \"/bin/evil auth-verify --data-dir /var/lib/vpn\" via-file\n"
	if err := validateBackupServerOVPNDirectives(evilBackupOVPN); err == nil {
		t.Fatal("validateBackupServerOVPNDirectives must reject untrusted auth-verify binary basename")
	}

	// 2. CreateAccount and DeleteAccount MUST record/advance revocation tombstones in the session ledger.
	svc, _, paths := newTestBackupServices(t, domain.ServiceStopped)
	if _, err := svc.InitPKI(false); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount(CreateAccountInput{
		Username: "alice",
		Password: "StrongPassword#2026",
		Enabled:  true,
	}); err != nil {
		t.Fatal(err)
	}
	ledger := &infra.ActiveSessionLedger{DataDir: paths.DataDir, ACL: &infra.NoopACLManager{}}
	recCreate, found, err := ledger.Check("alice")
	if err != nil || !found || !recCreate.Kicked || recCreate.RevocationEpoch < 1 {
		t.Fatalf("CreateAccount did not stamp revocation tombstone: found=%v rec=%+v err=%v", found, recCreate, err)
	}
	if _, err := svc.DeleteAccount("alice"); err != nil {
		t.Fatal(err)
	}
	recDel, found, err := ledger.Check("alice")
	if err != nil || !found || !recDel.Kicked || recDel.RevocationEpoch <= recCreate.RevocationEpoch {
		t.Fatalf("DeleteAccount did not advance revocation tombstone: found=%v rec=%+v err=%v", found, recDel, err)
	}

	// 3. formatAccountRollbackErr must surface rollback failure honestly instead of claiming rollback succeeded.
	baseErr := errors.New("sync ccd failed")
	honestErr := formatAccountRollbackErr("更新账号", baseErr, []string{"恢复 users.csv 失败: EACCES"})
	if !strings.Contains(honestErr.Error(), "自动回滚部分失败") || !strings.Contains(honestErr.Error(), "EACCES") {
		t.Fatalf("expected honest rollback failure details, got %q", honestErr.Error())
	}
	cleanErr := formatAccountRollbackErr("更新账号", baseErr, nil)
	if !strings.Contains(cleanErr.Error(), "已自动回滚") {
		t.Fatalf("expected clean rollback message when rollback succeeded, got %q", cleanErr.Error())
	}
}

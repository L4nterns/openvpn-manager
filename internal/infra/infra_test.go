package infra

import (
	"bufio"
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/version"
)

func TestFSAtomicBackupAndLogTailer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	target := filepath.Join(dir, "sub", "data.txt")
	hookCalled := false
	if err := AtomicWriteText(target, "line1\r\nline2\r\nline3\r\n", 0o600, func(tmp string) error {
		hookCalled = true
		if _, err := os.Stat(tmp); err != nil {
			return err
		}
		return nil
	}); err != nil {
		t.Fatalf("AtomicWriteText failed: %v", err)
	}
	if !hookCalled {
		t.Fatal("expected preReplaceHook to run before atomic replace")
	}

	h1, err := SHA256File(target)
	if err != nil || len(h1) != 64 {
		t.Fatalf("SHA256File unexpected: %q %v", h1, err)
	}

	dstCopy := filepath.Join(dir, "copy.txt")
	if err := AtomicCopyFile(target, dstCopy, 0o600, nil); err != nil {
		t.Fatalf("AtomicCopyFile failed: %v", err)
	}
	h2, err := SHA256File(dstCopy)
	if err != nil || h1 != h2 {
		t.Fatalf("copied file hash mismatch: %q vs %q (%v)", h1, h2, err)
	}

	backupDir := filepath.Join(dir, "backup")
	bakFile, err := BackupPath(target, backupDir, "data.txt", nil)
	if err != nil {
		t.Fatalf("BackupPath file failed: %v", err)
	}
	if _, err := os.Stat(bakFile); err != nil {
		t.Fatalf("backup file missing: %v", err)
	}
	bakDir, err := BackupPath(filepath.Dir(target), backupDir, "sub", nil)
	if err != nil {
		t.Fatalf("BackupPath dir failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(bakDir, "data.txt")); err != nil {
		t.Fatalf("backup dir entry missing: %v", err)
	}

	lines, err := TailTextLines(target, 2, 1024)
	if err != nil || len(lines) != 2 || lines[0] != "line2" || lines[1] != "line3" {
		t.Fatalf("TailTextLines unexpected: %v %v", lines, err)
	}

	tailer := NewLogTailer(target)
	if chunk, err := tailer.ReadNew(1024); err != nil || chunk != "" {
		t.Fatalf("expected empty initial chunk, got %q %v", chunk, err)
	}
	f, err := os.OpenFile(target, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString("line4\n")
	_ = f.Close()

	if chunk, err := tailer.ReadNew(1024); err != nil || chunk != "line4\n" {
		t.Fatalf("expected incremental chunk 'line4\\n', got %q %v", chunk, err)
	}
	// Truncate file to simulate log rotation.
	if err := os.WriteFile(target, []byte("rotated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if chunk, err := tailer.ReadNew(1024); err != nil || chunk != "rotated\n" {
		t.Fatalf("expected post-rotation chunk 'rotated\\n', got %q %v", chunk, err)
	}
}

func TestPKIInitRenewInspectAndSync(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	pkiDir := filepath.Join(dir, "pki")
	backupDir := filepath.Join(dir, "backup")
	configDir := filepath.Join(dir, "config")

	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	acl := &NoopACLManager{}
	store := &PKIStore{
		ACL: acl,
		Now: func() time.Time { return baseTime },
	}

	if summary := store.InspectPKI(pkiDir); summary.Present || summary.Valid {
		t.Fatalf("expected empty PKI absent: %+v", summary)
	}

	if _, err := store.InitPKI(pkiDir, backupDir, false); err != nil {
		t.Fatalf("InitPKI failed: %v", err)
	}
	summary := store.InspectPKI(pkiDir)
	if !summary.Present || !summary.Valid || summary.CADaysLeft < 3640 || summary.ServerDaysLeft < 820 {
		t.Fatalf("unexpected CertSummary after init: %+v", summary)
	}

	// Verify X.509 constraints directly.
	caRaw, _ := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	caBlk, _ := pem.Decode(caRaw)
	caCert, _ := x509.ParseCertificate(caBlk.Bytes)
	if !caCert.IsCA || !caCert.MaxPathLenZero || caCert.MaxPathLen != 0 || caCert.Subject.CommonName != "OpenVPN-CA" {
		t.Fatalf("CA cert constraints unexpected: IsCA=%v MaxPathLen=%d CN=%s", caCert.IsCA, caCert.MaxPathLen, caCert.Subject.CommonName)
	}
	srvRaw, _ := os.ReadFile(filepath.Join(pkiDir, "server.crt"))
	srvBlk, _ := pem.Decode(srvRaw)
	srvCert, _ := x509.ParseCertificate(srvBlk.Bytes)
	if srvCert.IsCA || srvCert.Subject.CommonName != "server" || len(srvCert.DNSNames) != 1 || srvCert.DNSNames[0] != "server" {
		t.Fatalf("server cert constraints unexpected: %+v", srvCert.DNSNames)
	}

	// Reject overwrite unless explicitly allowed.
	if _, err := store.InitPKI(pkiDir, backupDir, false); err == nil {
		t.Fatal("expected InitPKI without allowOverwrite to fail when PKI exists")
	}

	// Capture original CA, ta.key, and server.key before renewal.
	origCAKey, _ := os.ReadFile(filepath.Join(pkiDir, "ca.key"))
	origCACrt, _ := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	origTAKey, _ := os.ReadFile(filepath.Join(pkiDir, "ta.key"))
	origSrvKey, _ := os.ReadFile(filepath.Join(pkiDir, "server.key"))

	bak, err := store.RenewServerCert(pkiDir, backupDir)
	if err != nil {
		t.Fatalf("RenewServerCert failed: %v", err)
	}
	if bak == "" {
		t.Fatal("expected renewal backup path")
	}

	newCAKey, _ := os.ReadFile(filepath.Join(pkiDir, "ca.key"))
	newCACrt, _ := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	newTAKey, _ := os.ReadFile(filepath.Join(pkiDir, "ta.key"))
	newSrvKey, _ := os.ReadFile(filepath.Join(pkiDir, "server.key"))

	if !bytes.Equal(origCAKey, newCAKey) || !bytes.Equal(origCACrt, newCACrt) || !bytes.Equal(origTAKey, newTAKey) {
		t.Fatal("RenewServerCert must preserve CA and ta.key verbatim")
	}
	if bytes.Equal(origSrvKey, newSrvKey) {
		t.Fatal("RenewServerCert must rotate server.key")
	}
	if s2 := store.InspectPKI(pkiDir); !s2.Valid {
		t.Fatalf("Renewed PKI failed inspection: %+v", s2)
	}

	// SyncPKIToConfigDir must copy 4 deploy files and NEVER ca.key.
	if err := store.SyncPKIToConfigDir(pkiDir, configDir); err != nil {
		t.Fatalf("SyncPKIToConfigDir failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(configDir, "ca.key")); !os.IsNotExist(err) {
		t.Fatal("ca.key must NEVER be synced to configDir")
	}
	matched, err := store.CheckDeployedPKIMatches(pkiDir, configDir)
	if err != nil || !matched {
		t.Fatalf("expected deployed PKI match, got matched=%v err=%v", matched, err)
	}

	// Overwrite init backs up old PKI and creates mismatch with old configDir.
	bakInit, err := store.InitPKI(pkiDir, backupDir, true)
	if err != nil || bakInit == "" {
		t.Fatalf("InitPKI(allowOverwrite=true) failed: bak=%q err=%v", bakInit, err)
	}
	matched, err = store.CheckDeployedPKIMatches(pkiDir, configDir)
	if err != nil || matched {
		t.Fatalf("expected mismatch after re-init, got matched=%v err=%v", matched, err)
	}

	// Valid cert with < 24h remaining must still report Valid=true, ServerDaysLeft=0, and today-expiry detail.
	almostExpiredStore := &PKIStore{ACL: acl, Now: func() time.Time { return baseTime.AddDate(0, 0, serverValidDays).Add(-6 * time.Hour) }}
	sToday := almostExpiredStore.InspectPKI(pkiDir)
	if !sToday.Valid || sToday.ServerDaysLeft != 0 || !strings.Contains(sToday.Detail, "今日到期") {
		t.Fatalf("expected valid today-expiring cert summary, got %+v", sToday)
	}

	// RenewServerCert must clamp server.crt NotAfter to caCert.NotAfter when CA has < 825 days left.
	nearCAEndStore := &PKIStore{ACL: acl, Now: func() time.Time { return baseTime.AddDate(0, 0, caValidDays-100) }}
	if _, err := nearCAEndStore.RenewServerCert(pkiDir, backupDir); err != nil {
		t.Fatalf("RenewServerCert near CA expiry failed: %v", err)
	}
	clampedCARaw, _ := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	clampedCABlk, _ := pem.Decode(clampedCARaw)
	clampedCA, _ := x509.ParseCertificate(clampedCABlk.Bytes)
	clampedSrvRaw, _ := os.ReadFile(filepath.Join(pkiDir, "server.crt"))
	clampedSrvBlk, _ := pem.Decode(clampedSrvRaw)
	clampedSrv, _ := x509.ParseCertificate(clampedSrvBlk.Bytes)
	if clampedSrv.NotAfter.After(clampedCA.NotAfter) {
		t.Fatalf("renewed server cert NotAfter (%v) exceeded CA NotAfter (%v)", clampedSrv.NotAfter, clampedCA.NotAfter)
	}

	// Rollback server.key if writing server.crt fails mid-renewal.
	beforeKey, _ := os.ReadFile(filepath.Join(pkiDir, "server.key"))
	beforeCrt, _ := os.ReadFile(filepath.Join(pkiDir, "server.crt"))
	failCrtStore := &PKIStore{
		ACL: acl,
		Now: func() time.Time { return baseTime.AddDate(0, 1, 0) },
		writeFileFn: func(dst string, data []byte, mode os.FileMode, hook func(string) error) error {
			if filepath.Base(dst) == "server.crt" {
				return errors.New("simulated disk full on server.crt")
			}
			return AtomicWriteBytes(dst, data, mode, hook)
		},
	}
	if _, err := failCrtStore.RenewServerCert(pkiDir, backupDir); err == nil {
		t.Fatal("expected RenewServerCert to fail when server.crt write fails")
	}
	afterKey, _ := os.ReadFile(filepath.Join(pkiDir, "server.key"))
	afterCrt, _ := os.ReadFile(filepath.Join(pkiDir, "server.crt"))
	if !bytes.Equal(beforeKey, afterKey) || !bytes.Equal(beforeCrt, afterCrt) {
		t.Fatal("expected server.key rolled back when server.crt write failed")
	}

	// Expired cert detected cleanly via Now injection.
	expiredStore := &PKIStore{ACL: acl, Now: func() time.Time { return baseTime.AddDate(11, 0, 0) }}
	if sExp := expiredStore.InspectPKI(pkiDir); sExp.Valid {
		t.Fatal("expected expired server cert to report Valid=false")
	}
}

func TestAccountAndSettingsRepositories(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	acl := &NoopACLManager{}

	repo := &AccountRepository{CSVPath: filepath.Join(dir, "users.csv"), ACL: acl}
	if empty, err := repo.ListAll(); err != nil || len(empty) != 0 {
		t.Fatalf("expected empty list on missing csv: %v %v", empty, err)
	}

	h, err := domain.HashPassword("StrongPass!2026", domain.MinIterations)
	if err != nil {
		t.Fatal(err)
	}
	accts := []domain.Account{
		{Username: "node1", PasswordHash: h, Enabled: true, FixedIP: "10.8.0.10", ExpiresAt: "2028-12-31", IRoutes: []string{"192.168.20.0/24"}},
		{Username: "emp1", PasswordHash: h, Enabled: true},
	}
	if err := repo.SaveAll(accts); err != nil {
		t.Fatalf("SaveAll failed: %v", err)
	}
	loaded, err := repo.ListAll()
	if err != nil || len(loaded) != 2 || loaded[0].Username != "node1" {
		t.Fatalf("ListAll unexpected: %+v %v", loaded, err)
	}

	ccdDir := filepath.Join(dir, "ccd")
	if err := os.MkdirAll(ccdDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Seed an orphan file to verify ReconcileCCD cleans it up.
	orphan := filepath.Join(ccdDir, "ghost_user")
	if err := os.WriteFile(orphan, []byte("ifconfig-push 10.8.0.99 255.255.255.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := repo.ReconcileCCD(accts, "10.8.0.0/24", ccdDir); err != nil {
		t.Fatalf("ReconcileCCD failed: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatal("expected orphan CCD file deleted")
	}
	ccdBytes, err := os.ReadFile(filepath.Join(ccdDir, "node1"))
	if err != nil || !strings.Contains(string(ccdBytes), "ifconfig-push 10.8.0.10 255.255.255.0") || !strings.Contains(string(ccdBytes), "iroute 192.168.20.0 255.255.255.0") {
		t.Fatalf("unexpected CCD content: %q %v", string(ccdBytes), err)
	}
	// Idempotent second call.
	if err := repo.ReconcileCCD(accts, "10.8.0.0/24", ccdDir); err != nil {
		t.Fatalf("second ReconcileCCD failed: %v", err)
	}

	// SettingsRepository save, load, and quarantine on corrupt JSON.
	sRepo := &SettingsRepository{Path: filepath.Join(dir, "settings.json"), ACL: acl}
	if err := sRepo.Save(ServerSettings{PublicHost: "vpn.example.com", ProfileName: "总部办公"}); err != nil {
		t.Fatalf("Settings Save failed: %v", err)
	}
	gotS, err := sRepo.Load()
	if err != nil || gotS.PublicHost != "vpn.example.com" || gotS.ProfileName != "总部办公" {
		t.Fatalf("Settings Load unexpected: %+v %v", gotS, err)
	}
	if err := os.WriteFile(sRepo.Path, []byte("{broken json"), 0o600); err != nil {
		t.Fatal(err)
	}
	reset, quarantined, err := sRepo.LoadOrQuarantine(filepath.Join(dir, "backup"), false)
	if err != nil || quarantined == "" || reset.ProfileName != "corp-vpn" {
		t.Fatalf("LoadOrQuarantine unexpected: reset=%+v bak=%q err=%v", reset, quarantined, err)
	}
}

func TestMgmtClientHandshakeFragmentationAndCommands(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const expectedPW = "s3cr3tMgmtPass"
	var killed []string

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Send fragmented ENTER PASSWORD: prompt without trailing newline.
				_, _ = io.WriteString(c, "ENTER ")
				time.Sleep(10 * time.Millisecond)
				_, _ = io.WriteString(c, "PASSWORD:")

				r := bufio.NewReader(c)
				pwLine, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimSpace(pwLine) != expectedPW {
					_, _ = io.WriteString(c, "ERROR: bad password\r\n")
					return
				}
				_, _ = io.WriteString(c, ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n")
				_, _ = io.WriteString(c, "SUCCESS: password is accepted\r\n")

				for {
					cmdLine, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimSpace(cmdLine)
					switch {
					case cmd == "version":
						_, _ = io.WriteString(c, ">NOTIFY:async-noise\r\n")
						_, _ = io.WriteString(c, "OpenVPN Version: OpenVPN 2.7.10\r\nEND\r\n")
					case cmd == "status 3":
						_, _ = io.WriteString(c, ">INFO:status-requested\r\n")
						_, _ = io.WriteString(c, "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\r\n")
						_, _ = io.WriteString(c, "CLIENT_LIST\talice\t203.0.113.5:51234\t10.8.0.2\t\t4096\t8192\t2026-12-08 10:00:00\r\n")
						_, _ = io.WriteString(c, "END\r\n")
					case strings.HasPrefix(cmd, "kill "):
						target := strings.TrimPrefix(cmd, "kill ")
						killed = append(killed, target)
						_, _ = io.WriteString(c, fmt.Sprintf("SUCCESS: client '%s' halted\r\n", target))
					case cmd == "quit":
						return
					default:
						_, _ = io.WriteString(c, "ERROR: unknown command\r\n")
					}
				}
			}(conn)
		}
	}()

	dir := t.TempDir()
	pwFile := filepath.Join(dir, "management.pw")
	if err := os.WriteFile(pwFile, []byte(expectedPW+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	client := &MgmtClient{Host: "127.0.0.1", Port: port, PasswordFile: pwFile}
	if err := client.Ping(); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}
	sessions, err := client.FetchStatusV3()
	if err != nil || len(sessions) != 1 || sessions[0].CN != "alice" || sessions[0].BytesRx != 4096 {
		t.Fatalf("FetchStatusV3 unexpected: %+v %v", sessions, err)
	}
	if err := client.KillCommonName("alice"); err != nil {
		t.Fatalf("KillCommonName failed: %v", err)
	}
	if err := client.KillAddress("203.0.113.5:51234"); err != nil {
		t.Fatalf("KillAddress failed: %v", err)
	}
	if err := client.KillCommonName("alice\nquit"); err == nil {
		t.Fatal("expected command injection rejected")
	}

	// Wrong password fails with ErrMgmtAuthFailed.
	badPWFile := filepath.Join(dir, "bad.pw")
	_ = os.WriteFile(badPWFile, []byte("wrong\n"), 0o600)
	badClient := &MgmtClient{Host: "127.0.0.1", Port: port, PasswordFile: badPWFile}
	if err := badClient.Ping(); !errors.Is(err, ErrMgmtAuthFailed) {
		t.Fatalf("expected ErrMgmtAuthFailed, got %v", err)
	}
}

func TestManagedLinuxSystemdUnitRenderer(t *testing.T) {
	t.Parallel()
	if ManagedSystemdUnitName != "enterprise-vpn-server.service" {
		t.Fatalf("ManagedSystemdUnitName = %q, want enterprise-vpn-server.service", ManagedSystemdUnitName)
	}
	paths := RuntimePaths{
		DataDir:    "/opt/corp vpn/100%data",
		ConfigDir:  "/opt/corp vpn/100%data/config",
		LogDir:     "/opt/corp vpn/100%data/log",
		OpenVPNExe: "/var/lib/enterprise-vpn/runtime/0123456789abcdef/bin/openvpn",
		ServiceExe: DefaultLinuxServerServiceExe,
	}
	unit, err := RenderManagedSystemdUnit(paths)
	if err != nil {
		t.Fatalf("RenderManagedSystemdUnit failed: %v", err)
	}
	if !strings.Contains(unit, "\nWorkingDirectory=/opt/corp vpn/100%%data\n") {
		t.Fatalf("WorkingDirectory must be unquoted absolute path with escaped %%:\n%s", unit)
	}
	if !strings.Contains(unit, `ExecStart="/var/lib/enterprise-vpn/bin/enterprise-vpn-server" service run --data-dir "/opt/corp vpn/100%%data"`) {
		t.Fatalf("expected self-hosted service run ExecStart:\n%s", unit)
	}
	if !strings.Contains(unit, "\nKillMode=mixed\n") {
		t.Fatalf("expected KillMode=mixed in systemd unit:\n%s", unit)
	}

	pathsExplicit := paths
	pathsExplicit.ExplicitOpenVPNDir = true
	pathsExplicit.OpenVPNDir = "/opt/custom ovpn"
	unitExplicit, err := RenderManagedSystemdUnit(pathsExplicit)
	if err != nil {
		t.Fatalf("RenderManagedSystemdUnit(explicit) failed: %v", err)
	}
	if !strings.Contains(unitExplicit, `--openvpn-dir "/opt/custom ovpn"`) {
		t.Fatalf("expected explicit --openvpn-dir in ExecStart:\n%s", unitExplicit)
	}
	if escaped := EscapeSystemdExecArg("/a\nb\rc\x00%d"); escaped != `"/abc%%d"` {
		t.Fatalf("EscapeSystemdExecArg did not strip control chars: %q", escaped)
	}
}

func TestMgmtClientKillAddressOpenVPN27(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var gotCmds []string
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = fmt.Fprint(c, "ENTER PASSWORD:")
				sc := bufio.NewScanner(c)
				if !sc.Scan() {
					return
				}
				_, _ = fmt.Fprint(c, "SUCCESS: password is ok\r\n")
				for sc.Scan() {
					line := strings.TrimSpace(sc.Text())
					switch {
					case line == "status 3":
						_, _ = fmt.Fprint(c, strings.Join([]string{
							"TITLE\tOpenVPN 2.7.10",
							"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher",
							"CLIENT_LIST\tmacuser\tudp6:198.51.100.30:52923\t10.8.0.10\t\t100\t200\t2026-12-08 12:00:00\t1796731200\tmacuser\t7\t0\tAES-256-GCM",
							"CLIENT_LIST\twinuser\ttcp4-server:127.0.0.1:52517\t10.8.0.11\t\t300\t400\t2026-12-08 12:01:00\t1796731260\twinuser\t12\t1\tAES-256-GCM",
							"END",
						}, "\r\n")+"\r\n")
					case strings.HasPrefix(line, "client-kill "), strings.HasPrefix(line, "kill "):
						mu.Lock()
						gotCmds = append(gotCmds, line)
						mu.Unlock()
						_, _ = fmt.Fprint(c, "SUCCESS: killed\r\n")
					case line == "quit":
						return
					}
				}
			}(conn)
		}
	}()

	pwPath := filepath.Join(t.TempDir(), "management.pw")
	if err := os.WriteFile(pwPath, []byte("SecretMgmt!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli := &MgmtClient{
		Host:         "127.0.0.1",
		Port:         ln.Addr().(*net.TCPAddr).Port,
		PasswordFile: pwPath,
		DialTimeout:  time.Second,
		IOTimeout:    time.Second,
	}

	for _, addr := range []string{
		"udp6:198.51.100.30:52923",
		"198.51.100.30:52923",
		"tcp4-server:127.0.0.1:52517",
		"127.0.0.1:52517",
		"udp6:198.51.100.7:1194",       // not in status 3 -> normalized kill fallback
		"tcp4-server:198.51.100.8:443", // not in status 3 -> normalized kill fallback
	} {
		if err := cli.KillAddress(addr); err != nil {
			t.Fatalf("KillAddress(%q) failed: %v", addr, err)
		}
	}
	want := []string{
		"client-kill 7 " + MgmtHaltAdminKick,
		"client-kill 7 " + MgmtHaltAdminKick,
		"client-kill 12 " + MgmtHaltAdminKick,
		"client-kill 12 " + MgmtHaltAdminKick,
		"kill udp:198.51.100.7:1194",
		"kill tcp:198.51.100.8:443",
	}
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(gotCmds, want) {
		t.Fatalf("KillAddress commands = %v, want %v", gotCmds, want)
	}
}

func TestRotateLogFileIfNeededOfflineAndCopyTruncate(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "server.log")

	// Under limit -> no rotation.
	if err := os.WriteFile(logPath, []byte("short log\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rotated, err := RotateLogFileIfNeeded(logPath, 1024, false, nil); err != nil || rotated {
		t.Fatalf("expected no rotation under limit, got rotated=%v err=%v", rotated, err)
	}

	// Offline rename rotation when exceeding maxBytes.
	payload := strings.Repeat("0123456789abcdef\n", 120) // ~2040 bytes
	if err := os.WriteFile(logPath, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	hookCalled := false
	rotated, err := RotateLogFileIfNeeded(logPath, 1024, false, func(p string) error {
		hookCalled = true
		return nil
	})
	if err != nil || !rotated || !hookCalled {
		t.Fatalf("offline rotation failed: rotated=%v hook=%v err=%v", rotated, hookCalled, err)
	}
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("expected original log moved to .1 after offline rename")
	}
	if b, err := os.ReadFile(logPath + ".1"); err != nil || len(b) != len(payload) {
		t.Fatalf("backup .1 content mismatch: len=%d err=%v", len(b), err)
	}

	// Online copy-truncate rotation while an O_APPEND writer holds the log file open.
	writer, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := writer.WriteString(strings.Repeat("A", 1500) + "TAIL_MARKER\n"); err != nil {
		t.Fatal(err)
	}
	rotated, err = RotateLogFileIfNeeded(logPath, 512, true, nil)
	if err != nil || !rotated {
		t.Fatalf("online copyTruncate rotation failed: rotated=%v err=%v", rotated, err)
	}
	bak, err := os.ReadFile(logPath + ".1")
	if err != nil || len(bak) != 512 || !strings.HasSuffix(string(bak), "TAIL_MARKER\n") {
		t.Fatalf("copyTruncate .1 should keep trailing 512 bytes ending with TAIL_MARKER, len=%d err=%v", len(bak), err)
	}
	if info, err := os.Stat(logPath); err != nil || info.Size() != 0 {
		t.Fatalf("expected active log truncated to 0, size=%d err=%v", info.Size(), err)
	}
	if _, err := writer.WriteString("AFTER_ROTATE\n"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(logPath)
	if err != nil || string(after) != "AFTER_ROTATE\n" {
		t.Fatalf("expected continued O_APPEND writes cleanly at offset 0, got %q err=%v", string(after), err)
	}
}

func TestPKIInitAndSyncMultiFileRollback(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	pkiDir := filepath.Join(root, "pki")
	cfgDir := filepath.Join(root, "config")
	backupDir := filepath.Join(root, "backup")

	// 1. Fresh InitPKI failure on 3rd file (server.key) leaves zero partial files behind.
	failInit := &PKIStore{
		ACL: &NoopACLManager{},
		writeFileFn: func(dst string, data []byte, mode os.FileMode, hook func(string) error) error {
			if filepath.Base(dst) == "server.key" {
				return errors.New("injected disk full on server.key")
			}
			return AtomicWriteBytes(dst, data, mode, hook)
		},
	}
	if _, err := failInit.InitPKI(pkiDir, backupDir, false); err == nil {
		t.Fatal("expected InitPKI to fail on injected error")
	}
	for _, name := range pkiAllFiles {
		if _, err := os.Stat(filepath.Join(pkiDir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected rolled-back fresh PKI file %s absent, err=%v", name, err)
		}
	}

	// 2. Initialize valid PKI, then overwrite InitPKI fails mid-way -> original PKI files restored identically.
	okStore := &PKIStore{ACL: &NoopACLManager{}}
	if _, err := okStore.InitPKI(pkiDir, backupDir, false); err != nil {
		t.Fatalf("InitPKI baseline failed: %v", err)
	}
	origCA, err := os.ReadFile(filepath.Join(pkiDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	origKey, err := os.ReadFile(filepath.Join(pkiDir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := failInit.InitPKI(pkiDir, backupDir, true); err == nil {
		t.Fatal("expected overwrite InitPKI to fail on injected error")
	}
	if got, _ := os.ReadFile(filepath.Join(pkiDir, "ca.crt")); string(got) != string(origCA) {
		t.Fatal("expected overwrite InitPKI rollback to restore original ca.crt")
	}
	if got, _ := os.ReadFile(filepath.Join(pkiDir, "ca.key")); string(got) != string(origKey) {
		t.Fatal("expected overwrite InitPKI rollback to restore original ca.key")
	}
	if !okStore.InspectPKI(pkiDir).Valid {
		t.Fatal("expected PKI valid after overwrite rollback")
	}

	// 3. SyncPKIToConfigDir fails on ta.key -> fresh configDir has zero partial files.
	failSync := &PKIStore{
		ACL: &NoopACLManager{},
		writeFileFn: func(dst string, data []byte, mode os.FileMode, hook func(string) error) error {
			if filepath.Base(dst) == "ta.key" {
				return errors.New("injected sync error on ta.key")
			}
			return AtomicWriteBytes(dst, data, mode, hook)
		},
	}
	if err := failSync.SyncPKIToConfigDir(pkiDir, cfgDir); err == nil {
		t.Fatal("expected SyncPKIToConfigDir to fail on injected ta.key error")
	}
	for _, name := range pkiDeployFiles {
		if _, err := os.Stat(filepath.Join(cfgDir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected rolled-back configDir file %s absent, err=%v", name, err)
		}
	}

	// 4. Sync baseline, then modify PKI and fail sync on ta.key -> old deployed configDir files preserved.
	if err := okStore.SyncPKIToConfigDir(pkiDir, cfgDir); err != nil {
		t.Fatalf("baseline SyncPKIToConfigDir failed: %v", err)
	}
	origDeployedCA, _ := os.ReadFile(filepath.Join(cfgDir, "ca.crt"))
	if _, err := okStore.InitPKI(pkiDir, backupDir, true); err != nil {
		t.Fatalf("re-init PKI failed: %v", err)
	}
	if err := failSync.SyncPKIToConfigDir(pkiDir, cfgDir); err == nil {
		t.Fatal("expected second SyncPKIToConfigDir to fail")
	}
	if got, _ := os.ReadFile(filepath.Join(cfgDir, "ca.crt")); string(got) != string(origDeployedCA) {
		t.Fatal("expected failed SyncPKIToConfigDir rollback to restore prior deployed ca.crt")
	}
}

func TestBackupPathCleansUpPartialDirOnMidCopyError(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	backupDir := filepath.Join(root, "backup")
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make "b.txt" an unreadable or symlinked child if permitted; on Windows non-admin symlinks
	// may fail, so test a symlink if creatable and otherwise test a directory named with hook failure.
	linkPath := filepath.Join(srcDir, "z-link")
	if err := os.Symlink(filepath.Join(srcDir, "a.txt"), linkPath); err != nil {
		// Fallback: test mid-copy error by creating a subdirectory? BackupPath skips subdirs,
		// so if symlink creation is disallowed on non-admin Windows, use a dir with lock hook fail on second file?
		// Wait: BackupPath doesn't call hook per file. Instead hold a file open exclusively without share-read on Windows, or skip if symlink unavailable.
		t.Skipf("symlink unavailable without privilege: %v", err)
	}
	if _, err := BackupPath(srcDir, backupDir, "pki", nil); err == nil {
		t.Fatal("expected BackupPath to fail on symlink child")
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		t.Fatalf("ReadDir(backupDir): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected partial backup directory cleaned up on error, found %d entries", len(entries))
	}
}

type fakePortKey struct {
	proto  domain.Proto
	port   int
	bindIP string
}

type fakeDaemonNetInspector struct {
	listening map[fakePortKey]bool
}

func (f *fakeDaemonNetInspector) IsPortListening(proto domain.Proto, port int, bindIP string) (bool, error) {
	return f.listening[fakePortKey{proto: proto, port: port, bindIP: bindIP}], nil
}
func (f *fakeDaemonNetInspector) VerifyLocalTCPPortOwner(int, string) error { return nil }
func (f *fakeDaemonNetInspector) IsIPv4ForwardingEnabled() (bool, error)    { return true, nil }

func TestProbeServerDaemonPortsReady(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	paths := RuntimePaths{
		DataDir:         dataDir,
		ConfigDir:       cfgDir,
		LogDir:          logDir,
		AuthExeOverride: filepath.Join(root, "enterprise-vpn-server"),
	}

	// Render a canonical server.ovpn configured for UDP 1194 (bindIP = "").
	cfg := domain.DefaultServerNetworkConfig()
	rendered, err := domain.BuildServerConfig(paths.ToDomainServerPaths(), cfg, version.MgmtPort, nil)
	if err != nil {
		t.Fatalf("BuildServerConfig: %v", err)
	}
	if err := os.WriteFile(paths.ServerOVPN(), []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}

	mgmtKey := fakePortKey{proto: domain.ProtoTCP, port: version.MgmtPort, bindIP: version.MgmtHost}
	vpnKey := fakePortKey{proto: domain.ProtoUDP, port: 1194, bindIP: ""}

	// 1. Neither port listening -> false.
	insp := &fakeDaemonNetInspector{listening: map[fakePortKey]bool{}}
	if probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 0, insp) {
		t.Fatal("expected probe false when neither mgmt nor business port is listening")
	}

	// 2. ONLY mgmt TCP 7505 listening (business UDP 1194 not yet bound) -> MUST return false.
	insp.listening[mgmtKey] = true
	if probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 0, insp) {
		t.Fatal("expected probe false when ONLY mgmt 7505 is up and business UDP 1194 is not listening")
	}

	// 3. ONLY business UDP 1194 listening (mgmt 7505 down) -> false.
	insp.listening[mgmtKey] = false
	insp.listening[vpnKey] = true
	if probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 0, insp) {
		t.Fatal("expected probe false when mgmt 7505 is not listening")
	}

	// 4. BOTH mgmt 7505 and business UDP 1194 listening -> true.
	insp.listening[mgmtKey] = true
	if !probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 0, insp) {
		t.Fatal("expected probe true once BOTH mgmt 7505 and business UDP 1194 are listening")
	}

	// 5. Explicit bindIP + TCP port in server.ovpn must be probed with matching proto/port/bindIP.
	tcpCfg := domain.DefaultServerNetworkConfig()
	tcpCfg.Proto = domain.ProtoTCP
	tcpCfg.Port = 4433
	tcpCfg.BindIP = "192.168.10.20"
	renderedTCP, err := domain.BuildServerConfig(paths.ToDomainServerPaths(), tcpCfg, version.MgmtPort, nil)
	if err != nil {
		t.Fatalf("BuildServerConfig(TCP): %v", err)
	}
	if err := os.WriteFile(paths.ServerOVPN(), []byte(renderedTCP), 0o600); err != nil {
		t.Fatal(err)
	}
	inspTCP := &fakeDaemonNetInspector{listening: map[fakePortKey]bool{
		mgmtKey: true,
		{proto: domain.ProtoUDP, port: 1194, bindIP: ""}: true, // stale port must NOT satisfy
	}}
	if probeServerDaemonPortsReadyForPID(paths, 0, 0, inspTCP) {
		t.Fatal("expected probe false when configured TCP 4433@192.168.10.20 is not listening")
	}
	inspTCP.listening[fakePortKey{proto: domain.ProtoTCP, port: 4433, bindIP: "192.168.10.20"}] = true
	if !probeServerDaemonPortsReadyForPID(paths, 0, 0, inspTCP) {
		t.Fatal("expected probe true when mgmt 7505 (defaulted from <=0) and TCP 4433@192.168.10.20 are listening")
	}

	// 6. Minimal/unparseable server.ovpn fixture falls back cleanly to mgmt readiness.
	if err := os.WriteFile(paths.ServerOVPN(), []byte("port 1194\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inspMinimal := &fakeDaemonNetInspector{listening: map[fakePortKey]bool{mgmtKey: true}}
	if !probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 0, inspMinimal) {
		t.Fatal("expected fallback true when server.ovpn is minimal/unparseable and mgmt 7505 is listening")
	}
}

type fakePIDDaemonNetInspector struct {
	fakeDaemonNetInspector
	pidsByPort map[int][]int
	pidErr     error
}

func (f *fakePIDDaemonNetInspector) LocalTCPListenerPIDs(port int) ([]int, error) {
	if f.pidErr != nil {
		return nil, f.pidErr
	}
	return f.pidsByPort[port], nil
}

func TestProbeServerDaemonPortsReadyForPIDAndSweepServerAuthTmpDir(t *testing.T) {
	t.Parallel()

	// 1. PID-verified probe rejects unrelated orphan listening on mgmt port, fails closed when
	//    finder is unimplemented or returns an error, and accepts when expected PID owns mgmt port.
	root := t.TempDir()
	dataDir := filepath.Join(root, "server")
	cfgDir := filepath.Join(dataDir, "config")
	logDir := filepath.Join(dataDir, "log")
	for _, d := range []string{cfgDir, logDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	paths := RuntimePaths{DataDir: dataDir, ConfigDir: cfgDir, LogDir: logDir}
	_ = os.WriteFile(paths.ServerOVPN(), []byte("port 1194\n"), 0o600)

	mgmtKey := fakePortKey{proto: domain.ProtoTCP, port: version.MgmtPort, bindIP: version.MgmtHost}
	// Inspector without tcpListenerPIDFinder MUST fail closed when expectedPID > 0.
	noFinderInsp := &fakeDaemonNetInspector{listening: map[fakePortKey]bool{mgmtKey: true}}
	if probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 1234, noFinderInsp) {
		t.Fatal("expected PID-verified probe to fail closed when inspector lacks LocalTCPListenerPIDs")
	}

	insp := &fakePIDDaemonNetInspector{
		fakeDaemonNetInspector: fakeDaemonNetInspector{listening: map[fakePortKey]bool{mgmtKey: true}},
		pidsByPort:             map[int][]int{version.MgmtPort: {9999}},
	}
	if probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 1234, insp) {
		t.Fatal("expected PID-verified probe to reject orphan PID 9999 when expected PID is 1234")
	}
	// LocalTCPListenerPIDs error MUST fail closed when expectedPID > 0.
	insp.pidErr = errors.New("proc scan denied")
	if probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 1234, insp) {
		t.Fatal("expected PID-verified probe to fail closed when LocalTCPListenerPIDs returns an error")
	}
	insp.pidErr = nil
	insp.pidsByPort[version.MgmtPort] = []int{9999, 1234}
	if !probeServerDaemonPortsReadyForPID(paths, version.MgmtPort, 1234, insp) {
		t.Fatal("expected PID-verified probe to accept when expected PID 1234 owns mgmt port")
	}

	// 2. SweepServerAuthTmpDir: maxAge=2m deletes only old auth temp files (including openvpn_apf_*);
	//    maxAge=0 deletes all auth temp files; unrelated files untouched.
	tmpDir := paths.TmpDir()
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldACF := filepath.Join(tmpDir, "openvpn_acf_old1")
	oldUP := filepath.Join(tmpDir, "openvpn_up_old2")
	oldAFR := filepath.Join(tmpDir, "openvpn_afr_old3")
	oldAPF := filepath.Join(tmpDir, "openvpn_apf_old4")
	freshACF := filepath.Join(tmpDir, "openvpn_acf_fresh")
	keepOther := filepath.Join(tmpDir, "unrelated.txt")
	keepDir := filepath.Join(tmpDir, "openvpn_acf_dir")
	for _, f := range []string{oldACF, oldUP, oldAFR, oldAPF, freshACF, keepOther} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(keepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * time.Minute)
	for _, f := range []string{oldACF, oldUP, oldAFR, oldAPF} {
		if err := os.Chtimes(f, oldTime, oldTime); err != nil {
			t.Fatal(err)
		}
	}

	SweepServerAuthTmpDir(tmpDir, 2*time.Minute)
	for _, gone := range []string{oldACF, oldUP, oldAFR, oldAPF} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Fatalf("expected stale auth tmp file %s swept, stat err=%v", gone, err)
		}
	}
	for _, kept := range []string{freshACF, keepOther, keepDir} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected %s preserved during maxAge=2m sweep: %v", kept, err)
		}
	}

	SweepServerAuthTmpDir(tmpDir, 0)
	if _, err := os.Lstat(freshACF); !os.IsNotExist(err) {
		t.Fatalf("expected fresh auth tmp file swept on cold startup maxAge=0, stat err=%v", err)
	}
	for _, kept := range []string{keepOther, keepDir} {
		if _, err := os.Lstat(kept); err != nil {
			t.Fatalf("expected unrelated %s preserved on maxAge=0 sweep: %v", kept, err)
		}
	}
}

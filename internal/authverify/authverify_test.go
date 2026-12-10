package authverify

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
)

const (
	csvHeader6    = "username,password_hash,enabled,fixed_ip,expires_at,iroutes"
	sampleSaltHex = "00112233445566778899aabbccddeeff"
)

func makeTestHash(password string, iterations int, saltHex string) string {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		panic(err)
	}
	dk := domain.PBKDF2SHA256([]byte(password), salt, iterations, domain.DigestBytes)
	return fmt.Sprintf("%s$%d$%s$%s", domain.PBKDF2Algorithm, iterations, saltHex, hex.EncodeToString(dk))
}

func TestAuthenticateFilesConstantTimeAndEdgePaths(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "users.csv")
	credPath := filepath.Join(dir, "cred.txt")

	aliceHash := makeTestHash("AlicePass!2026", 100_000, sampleSaltHex)
	bobHash := makeTestHash("BobPass!2026", 120_000, "fedcba9876543210fedcba9876543210")
	carolHash := makeTestHash("CarolPass!2026", 135_791, "11223344556677889900aabbccddeeff")

	validCSV := strings.Join([]string{
		csvHeader6,
		"alice," + aliceHash + ",1,10.8.0.2,,192.168.20.0/24;10.20.0.0/16",
		"bob," + bobHash + ",0,10.8.0.3,2099-12-31,",
		"carol," + carolHash + ",1,10.8.0.4,2026-12-31,172.16.10.0/24",
	}, "\n") + "\n"
	if err := os.WriteFile(csvPath, []byte(validCSV), 0o600); err != nil {
		t.Fatal(err)
	}

	writeCred := func(content string) {
		t.Helper()
		if err := os.WriteFile(credPath, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	refDay := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)
	authAt := func(cp, up string, now time.Time) bool {
		return runWithOptions([]string{cp}, func() (string, error) { return up, nil }, runOptions{
			now: func() time.Time { return now },
			acl: &infra.NoopACLManager{},
			env: &authEnv{SessionState: "Initial"},
		}) == ExitCodeAllow
	}

	t.Run("valid_enabled_user_succeeds", func(t *testing.T) {
		writeCred("alice\r\nAlicePass!2026\r\n")
		if !authAt(credPath, csvPath, refDay) {
			t.Fatal("expected valid user to authenticate")
		}
	})

	t.Run("wrong_password_rejected", func(t *testing.T) {
		writeCred("alice\nWrongPass!2026\n")
		if authAt(credPath, csvPath, refDay) {
			t.Fatal("expected wrong password to fail")
		}
	})

	t.Run("expires_at_same_day_allowed_next_day_rejected_with_pbkdf2", func(t *testing.T) {
		writeCred("carol\nCarolPass!2026\n")
		sameDay := time.Date(2026, 12, 31, 23, 59, 59, 0, time.Local)
		if !authAt(credPath, csvPath, sameDay) {
			t.Fatal("expected carol allowed on expiration day")
		}

		nextDay := time.Date(2027, 1, 1, 0, 0, 0, 0, time.Local)
		before := domain.PBKDF2CallCount()
		domain.ResetLastPBKDF2Iterations()
		if authAt(credPath, csvPath, nextDay) {
			t.Fatal("expected carol rejected after expiration day")
		}
		if domain.PBKDF2CallCount()-before != 1 || domain.LastPBKDF2Iterations() != 135_791 {
			t.Fatalf("expected expired path to run target PBKDF2: delta=%d iter=%d",
				domain.PBKDF2CallCount()-before, domain.LastPBKDF2Iterations())
		}
	})

	t.Run("disabled_and_missing_users_execute_pbkdf2", func(t *testing.T) {
		writeCred("bob\nBobPass!2026\n")
		before := domain.PBKDF2CallCount()
		domain.ResetLastPBKDF2Iterations()
		if authAt(credPath, csvPath, refDay) {
			t.Fatal("expected disabled user rejected")
		}
		if domain.PBKDF2CallCount()-before != 1 || domain.LastPBKDF2Iterations() != 120_000 {
			t.Fatalf("expected disabled path to run target PBKDF2: delta=%d iter=%d",
				domain.PBKDF2CallCount()-before, domain.LastPBKDF2Iterations())
		}

		writeCred("charlie\nAlicePass!2026\n")
		before = domain.PBKDF2CallCount()
		domain.ResetLastPBKDF2Iterations()
		if authAt(credPath, csvPath, refDay) {
			t.Fatal("expected nonexistent user rejected")
		}
		if domain.PBKDF2CallCount()-before != 1 || domain.LastPBKDF2Iterations() != domain.DefaultIterations {
			t.Fatalf("expected missing user to burn dummy PBKDF2: delta=%d iter=%d",
				domain.PBKDF2CallCount()-before, domain.LastPBKDF2Iterations())
		}
	})

	t.Run("corrupt_or_missing_csv_burns_dummy_and_rejects", func(t *testing.T) {
		writeCred("alice\nAlicePass!2026\n")
		badCSVPath := filepath.Join(dir, "bad.csv")
		if err := os.WriteFile(badCSVPath, []byte("\xef\xbb\xbf"+validCSV), 0o600); err != nil {
			t.Fatal(err)
		}

		before := domain.PBKDF2CallCount()
		if authAt(credPath, badCSVPath, refDay) {
			t.Fatal("expected BOM CSV rejected")
		}
		if domain.PBKDF2CallCount()-before != 1 {
			t.Fatal("expected corrupt CSV to burn dummy PBKDF2")
		}

		before = domain.PBKDF2CallCount()
		if authAt(credPath, filepath.Join(dir, "missing.csv"), refDay) {
			t.Fatal("expected missing CSV rejected")
		}
		if domain.PBKDF2CallCount()-before != 1 {
			t.Fatal("expected missing CSV to burn dummy PBKDF2")
		}
	})

	t.Run("irregular_and_invalid_cred_files_rejected", func(t *testing.T) {
		if authAt(dir, csvPath, refDay) {
			t.Fatal("expected directory credPath rejected")
		}
		if authAt(filepath.Join(dir, "no-such-cred"), csvPath, refDay) {
			t.Fatal("expected missing credPath rejected")
		}

		writeCred("InvalidUpper\nAlicePass!2026\n")
		before := domain.PBKDF2CallCount()
		if authAt(credPath, csvPath, refDay) {
			t.Fatal("expected invalid credential syntax rejected")
		}
		if domain.PBKDF2CallCount() != before {
			t.Fatal("invalid credential syntax should fail before PBKDF2")
		}

		writeCred("alice\nAlicePass!2026\n")
		before = domain.PBKDF2CallCount()
		if authAt(credPath, dir, refDay) {
			t.Fatal("expected directory usersCSVPath rejected")
		}
		if domain.PBKDF2CallCount()-before != 1 {
			t.Fatal("expected irregular usersCSVPath to burn dummy PBKDF2")
		}
	})
}

func TestRunTOCTOUAndSubcommandBinaryIsolation(t *testing.T) {
	dir := t.TempDir()
	csvPath := filepath.Join(dir, "users.csv")
	credPath := filepath.Join(dir, "cred.txt")

	aliceHash := makeTestHash("AliceSecret!2026", 100_000, sampleSaltHex)
	csvContent := csvHeader6 + "\nalice," + aliceHash + ",1,10.8.0.2,2099-12-31,192.168.20.0/24\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credPath, []byte("alice\r\nAliceSecret!2026\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	resolver := func() (string, error) { return csvPath, nil }

	if rc := Run(nil, resolver); rc != 1 {
		t.Fatalf("expected rc=1 for missing arg, got %d", rc)
	}
	if rc := Run([]string{credPath, "extra"}, resolver); rc != 1 {
		t.Fatalf("expected rc=1 for extra arg, got %d", rc)
	}
	if rc := Run([]string{credPath}, func() (string, error) { return "", errors.New("boom") }); rc != 1 {
		t.Fatalf("expected rc=1 on resolver error, got %d", rc)
	}
	if rc := Run([]string{credPath}, resolver); rc != 0 {
		t.Fatalf("expected rc=0 for valid auth, got %d", rc)
	}
	if rc := Run([]string{credPath}, nil); rc != 1 {
		// Default resolver looks beside test binary where no users.csv exists.
		t.Fatalf("expected rc=1 when co-located users.csv missing, got %d", rc)
	}

	if err := os.WriteFile(credPath, []byte("alice\nWrongSecret!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rc := Run([]string{credPath}, resolver); rc != 1 {
		t.Fatalf("expected rc=1 for wrong password, got %d", rc)
	}
	if err := os.WriteFile(credPath, []byte("alice\r\nAliceSecret!2026\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if p, err := ResolveUsersCSVPath(); err != nil || filepath.Base(p) != "users.csv" {
		t.Fatalf("ResolveUsersCSVPath unexpected: path=%q err=%v", p, err)
	}
	if _, err := resolveUsersCSVPathWith(func() (string, error) { return "", errors.New("exe failed") }); err == nil {
		t.Fatal("expected resolveUsersCSVPathWith error")
	}
	if _, err := resolveUsersCSVPathWith(func() (string, error) { return filepath.Join(dir, "nonexistent.exe"), nil }); err == nil {
		t.Fatal("expected resolveUsersCSVPathWith error on nonexistent path")
	}

	regInfo, err := os.Lstat(credPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openRegularFileWith(credPath, func(string) (os.FileInfo, error) { return regInfo, nil }, func(string) (*os.File, error) {
		return nil, errors.New("open denied")
	}); err == nil {
		t.Fatal("expected openRegularFileWith to return open error")
	}
	if _, err := openRegularFileWith(dir, func(string) (os.FileInfo, error) { return regInfo, nil }, os.Open); !errors.Is(err, errIrregularFile) {
		t.Fatalf("expected TOCTOU post-open directory rejected with errIrregularFile, got %v", err)
	}
	if _, err := openRegularFileWith(csvPath, func(string) (os.FileInfo, error) { return regInfo, nil }, os.Open); !errors.Is(err, errIrregularFile) {
		t.Fatalf("expected TOCTOU file-swap rejected with errIrregularFile, got %v", err)
	}

	// Build a minimal enterprise-vpn-server subcommand probe in a directory WITH SPACES and verify:
	// 1. `enterprise-vpn-server auth-verify <cred>` ignores OPENVPN_USERS_CSV and reads co-located users.csv.
	// 2. Real openvpn.exe (if installed) accepts the BuildServerConfig auth-user-pass-verify directive.
	spacedDir := filepath.Join(dir, "Dir With Spaces")
	if err := os.MkdirAll(spacedDir, 0o700); err != nil {
		t.Fatal(err)
	}

	binPath := filepath.Join(spacedDir, "enterprise-vpn-server")
	if os.PathSeparator == '\\' {
		binPath += ".exe"
	}
	goExe := filepath.Join(os.Getenv("USERPROFILE"), "sdk", "go1.23.4", "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		var lookErr error
		goExe, lookErr = exec.LookPath("go")
		if lookErr != nil {
			t.Skip("go toolchain not installed on target host; skipping subprocess probe compilation")
		}
	}
	buildCmd := exec.Command(goExe, "build", "-o", binPath, "./testdata/probe")
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build auth-verify probe failed: %v\n%s", err, string(out))
	}

	if err := os.WriteFile(filepath.Join(spacedDir, "users.csv"), []byte(csvHeader6+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdEnv := exec.Command(binPath, Subcommand, credPath)
	cmdEnv.Env = append(os.Environ(), "OPENVPN_USERS_CSV="+csvPath)
	if err := cmdEnv.Run(); err == nil {
		t.Fatal("expected binary to ignore OPENVPN_USERS_CSV")
	}

	if err := os.WriteFile(filepath.Join(spacedDir, "users.csv"), []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdOK := exec.Command(binPath, Subcommand, credPath)
	if out, err := cmdOK.CombinedOutput(); err != nil {
		t.Fatalf("expected exit 0 for `enterprise-vpn-server.exe auth-verify <cred>`, got err=%v out=%s", err, string(out))
	}

	// Real openvpn.exe integration test for spaced auth-user-pass-verify path syntax.
	openvpnExe := `C:\Program Files\OpenVPN\bin\openvpn.exe`
	if _, statErr := os.Stat(openvpnExe); statErr == nil {
		cfgText, err := domain.BuildServerConfig(domain.ServerPaths{
			CACert:           filepath.Join(spacedDir, "ca.crt"),
			ServerCert:       filepath.Join(spacedDir, "server.crt"),
			ServerKey:        filepath.Join(spacedDir, "server.key"),
			TAKey:            filepath.Join(spacedDir, "ta.key"),
			TmpDir:           spacedDir,
			AuthExe:          binPath,
			AuthDataDir:      spacedDir,
			CCDDir:           spacedDir,
			StatusLog:        filepath.Join(spacedDir, "status.log"),
			ServerLog:        filepath.Join(spacedDir, "server.log"),
			MgmtPasswordFile: filepath.Join(spacedDir, "mgmt.pw"),
		}, domain.DefaultServerNetworkConfig(), 7505, nil)
		if err != nil {
			t.Fatalf("BuildServerConfig failed: %v", err)
		}
		var authLine string
		for _, l := range strings.Split(cfgText, "\n") {
			if strings.HasPrefix(l, "auth-user-pass-verify ") {
				authLine = l
				break
			}
		}
		if authLine == "" {
			t.Fatal("auth-user-pass-verify line missing from BuildServerConfig output")
		}
		miniCfg := filepath.Join(dir, "verify_syntax.ovpn")
		if err := os.WriteFile(miniCfg, []byte("dev null\nscript-security 2\n"+authLine+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		ovpnCmd := exec.Command(openvpnExe, "--config", miniCfg, "--show-ciphers")
		if out, err := ovpnCmd.CombinedOutput(); err != nil {
			t.Fatalf("real openvpn.exe rejected auth-user-pass-verify directive (%s): %v\n%s", authLine, err, string(out))
		}
	}
}

func TestAuthVerifyTokenFastPathAndSessionLedger(t *testing.T) {
	dataDir := t.TempDir()
	cfgDir := filepath.Join(dataDir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	csvPath := filepath.Join(dataDir, "users.csv")
	credPath := filepath.Join(dataDir, "cred.txt")
	reasonPath := filepath.Join(dataDir, "reason.txt")
	controlPath := filepath.Join(dataDir, "acf.txt")

	aliceHash := makeTestHash("AlicePass!2026", 100_000, sampleSaltHex)
	bobHash := makeTestHash("BobPass!2026", 100_000, "fedcba9876543210fedcba9876543210")
	carolHash := makeTestHash("CarolPass!2026", 100_000, "11223344556677889900aabbccddeeff")
	csvContent := strings.Join([]string{
		csvHeader6,
		"alice," + aliceHash + ",1,10.8.0.2,2099-12-31,",
		"bob," + bobHash + ",0,10.8.0.3,2099-12-31,",
		"carol," + carolHash + ",1,10.8.0.4,2026-01-01,",
	}, "\n") + "\n"
	if err := os.WriteFile(csvPath, []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write minimal server.ovpn (duplicate-cn OFF, mgmt port 7505).
	srvCfg, err := domain.BuildServerConfig(domain.ServerPaths{
		CACert:           filepath.Join(cfgDir, "ca.crt"),
		ServerCert:       filepath.Join(cfgDir, "server.crt"),
		ServerKey:        filepath.Join(cfgDir, "server.key"),
		TAKey:            filepath.Join(cfgDir, "ta.key"),
		TmpDir:           filepath.Join(dataDir, "tmp"),
		AuthExe:          filepath.Join(dataDir, "enterprise-vpn-server"),
		AuthDataDir:      dataDir,
		CCDDir:           filepath.Join(cfgDir, "ccd"),
		StatusLog:        filepath.Join(dataDir, "status.log"),
		ServerLog:        filepath.Join(dataDir, "server.log"),
		MgmtPasswordFile: filepath.Join(dataDir, "management.pw"),
	}, domain.DefaultServerNetworkConfig(), 7505, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(srvCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	refNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.Local)
	token91 := "SESS_ID_AT_" + strings.Repeat("AbCdEf0123", 8) // 11 + 80 = 91 chars
	if len(token91) != 91 {
		t.Fatalf("token length = %d, want 91", len(token91))
	}

	// 1. Fresh login with UV_SESSION=sess-a spawns deferred auth-evict and returns exit code 2.
	if err := os.WriteFile(credPath, []byte("alice\nAlicePass!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var spawnedUser, spawnedExcl string
	rc := runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return refNow },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:    "Initial",
			UVSession:       "sess-a",
			UVReconnect:     "0",
			AuthControlFile: controlPath,
			UntrustedIP:     "198.51.100.10",
			UntrustedPort:   "54321",
		},
		spawnEvict: func(selfExe, dd, ovpnDir, user, acf, excl string) error {
			spawnedUser = user
			spawnedExcl = excl
			return nil
		},
	})
	if rc != ExitCodeDeferred {
		t.Fatalf("expected deferred exit code 2 for fresh login with auth_control_file, got %d", rc)
	}
	if spawnedUser != "alice" || spawnedExcl != "198.51.100.10:54321" {
		t.Fatalf("unexpected spawnEvict args: user=%q excl=%q", spawnedUser, spawnedExcl)
	}

	// 2. Hourly renegotiation: session_state=Authenticated + 91-char SESS_ID_AT_ passes WITHOUT PBKDF2.
	if err := os.WriteFile(credPath, []byte("alice\n"+token91+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	beforePBKDF2 := domain.PBKDF2CallCount()
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return refNow },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Authenticated",
			UVSession:    "sess-a",
		},
	})
	if rc != ExitCodeAllow {
		t.Fatalf("expected Authenticated SESS_ID_AT_ token fast-path to return 0, got %d", rc)
	}
	if delta := domain.PBKDF2CallCount() - beforePBKDF2; delta != 0 {
		t.Fatalf("token fast-path must not run PBKDF2, ran %d times", delta)
	}

	// 3. Disabled (bob) and expired (carol) users are rejected even on Authenticated token fast-path.
	for _, u := range []string{"bob", "carol"} {
		if err := os.WriteFile(credPath, []byte(u+"\n"+token91+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
			now: func() time.Time { return refNow },
			acl: &infra.NoopACLManager{},
			env: &authEnv{SessionState: "Authenticated"},
		})
		if rc != ExitCodeDeny {
			t.Fatalf("expected %s rejected on token reneg, got %d", u, rc)
		}
	}

	// 4. Non-Authenticated session_state (Expired/Initial/"") MUST NOT accept SESS_ID_AT_ token.
	if err := os.WriteFile(credPath, []byte("alice\n"+token91+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, st := range []string{"", "Initial", "Expired", "Invalid"} {
		before := domain.PBKDF2CallCount()
		rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
			now: func() time.Time { return refNow },
			acl: &infra.NoopACLManager{},
			env: &authEnv{SessionState: st},
		})
		if rc != ExitCodeDeny || domain.PBKDF2CallCount()-before != 1 {
			t.Fatalf("session_state=%q with token must run PBKDF2 and deny: rc=%d delta=%d", st, rc, domain.PBKDF2CallCount()-before)
		}
	}

	// 5. Newer device login supersedes sess-a -> old device UV_RECONNECT=1 gets SESSION_REPLACED reason.
	ledger := &infra.ActiveSessionLedger{DataDir: dataDir, ACL: &infra.NoopACLManager{}}
	if err := ledger.RecordFreshLogin("alice", "sess-b", "", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(credPath, []byte("alice\nAlicePass!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reasonPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return refNow },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:         "Initial",
			UVSession:            "sess-a",
			UVReconnect:          "1",
			AuthFailedReasonFile: reasonPath,
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("expected superseded UV_RECONNECT=1 denied, got %d", rc)
	}
	reasonBytes, _ := os.ReadFile(reasonPath)
	if strings.TrimSpace(string(reasonBytes)) != infra.KickReasonSessionReplaced {
		t.Fatalf("auth_failed_reason_file = %q, want %q", strings.TrimSpace(string(reasonBytes)), infra.KickReasonSessionReplaced)
	}

	// 6. Admin kick marks ledger kicked=true -> UV_RECONNECT=1 gets ADMIN_KICK reason.
	if err := ledger.MarkKicked("alice", nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reasonPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return refNow },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:         "Initial",
			UVSession:            "sess-b",
			UVReconnect:          "1",
			AuthFailedReasonFile: reasonPath,
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("expected admin-kicked UV_RECONNECT=1 denied, got %d", rc)
	}
	reasonBytes, _ = os.ReadFile(reasonPath)
	if strings.TrimSpace(string(reasonBytes)) != infra.KickReasonAdminKick {
		t.Fatalf("auth_failed_reason_file = %q, want %q", strings.TrimSpace(string(reasonBytes)), infra.KickReasonAdminKick)
	}
}

func TestRunEvictKillsMatchingOldSessionAndAlwaysWritesAllow(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mgmtPort := ln.Addr().(*net.TCPAddr).Port

	var (
		mu          sync.Mutex
		killCmds    []string
		acceptCount int
	)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			acceptCount++
			mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "ENTER PASSWORD:")
				r := bufio.NewReader(c)
				pw, err := r.ReadString('\n')
				if err != nil || strings.TrimSpace(pw) != "EvictMgmtSecret" {
					_, _ = io.WriteString(c, "ERROR: bad pw\r\n")
					return
				}
				_, _ = io.WriteString(c, "SUCCESS: password is accepted\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case cmd == "status 3":
						_, _ = io.WriteString(c, "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\r\n")
						_, _ = io.WriteString(c, "CLIENT_LIST\talice\tudp6:198.51.100.1:41000\t10.8.0.2\t\t100\t200\t2026-06-01 10:00:00\t1780000000\talice\t11\t0\tAES-256-GCM\r\n")
						_, _ = io.WriteString(c, "CLIENT_LIST\talice\tudp6:198.51.100.2:5555\t10.8.0.3\t\t10\t20\t2026-06-01 10:01:00\t1780000060\talice\t12\t1\tAES-256-GCM\r\n")
						_, _ = io.WriteString(c, "CLIENT_LIST\tbob\tudp6:198.51.100.3:6666\t10.8.0.4\t\t10\t20\t2026-06-01 10:01:00\t1780000060\tbob\t13\t2\tAES-256-GCM\r\n")
						_, _ = io.WriteString(c, "END\r\n")
					case strings.HasPrefix(cmd, "client-kill "):
						mu.Lock()
						killCmds = append(killCmds, cmd)
						mu.Unlock()
						_, _ = io.WriteString(c, "SUCCESS: client-kill command succeeded\r\n")
					case cmd == "quit":
						return
					}
				}
			}(conn)
		}
	}()

	dataDir := t.TempDir()
	cfgDir := filepath.Join(dataDir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pwPath := filepath.Join(dataDir, "management.pw")
	if err := os.WriteFile(pwPath, []byte("EvictMgmtSecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srvCfg, err := domain.BuildServerConfig(domain.ServerPaths{
		CACert:           filepath.Join(cfgDir, "ca.crt"),
		ServerCert:       filepath.Join(cfgDir, "server.crt"),
		ServerKey:        filepath.Join(cfgDir, "server.key"),
		TAKey:            filepath.Join(cfgDir, "ta.key"),
		TmpDir:           filepath.Join(dataDir, "tmp"),
		AuthExe:          filepath.Join(dataDir, "enterprise-vpn-server"),
		AuthDataDir:      dataDir,
		CCDDir:           filepath.Join(cfgDir, "ccd"),
		StatusLog:        filepath.Join(dataDir, "status.log"),
		ServerLog:        filepath.Join(dataDir, "server.log"),
		MgmtPasswordFile: pwPath,
	}, domain.DefaultServerNetworkConfig(), mgmtPort, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(srvCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Rogue listener whose executable path does NOT match expected OpenVPN binary MUST NOT receive
	// any connection or management password, yet auth_control_file MUST still receive "1".
	acfMismatch := filepath.Join(dataDir, "acf_mismatch.txt")
	if err := os.WriteFile(acfMismatch, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if rcBad := runEvictWithOptions([]string{
		"--data-dir", dataDir,
		"--user", "alice",
		"--control-file", acfMismatch,
	}, evictOptions{
		expectedExePath: filepath.Join(dataDir, "not-this-process.exe"),
	}); rcBad != 0 {
		t.Fatalf("runEvictWithOptions on owner mismatch returned %d, want 0", rcBad)
	}
	if got, _ := os.ReadFile(acfMismatch); strings.TrimSpace(string(got)) != "1" {
		t.Fatalf("auth_control_file on owner mismatch = %q, want \"1\"", string(got))
	}
	mu.Lock()
	acceptedOnMismatch := acceptCount
	mu.Unlock()
	if acceptedOnMismatch != 0 {
		t.Fatalf("expected 0 TCP dials to mismatched mgmt owner, got %d", acceptedOnMismatch)
	}

	// 2. Default RunEvict (no test override) against rogue test-binary listener also fails closed
	// (either OpenVPN exe resolves to real openvpn binary != test binary, or fails closed when absent).
	acfDefault := filepath.Join(dataDir, "acf_default.txt")
	if err := os.WriteFile(acfDefault, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if rcDef := RunEvict([]string{
		"--data-dir", dataDir,
		"--user", "alice",
		"--control-file", acfDefault,
	}); rcDef != 0 {
		t.Fatalf("RunEvict on unverified test listener returned %d, want 0", rcDef)
	}
	if got, _ := os.ReadFile(acfDefault); strings.TrimSpace(string(got)) != "1" {
		t.Fatalf("auth_control_file on unverified listener = %q, want \"1\"", string(got))
	}
	mu.Lock()
	acceptedOnDefault := acceptCount
	mu.Unlock()
	if acceptedOnDefault != 0 {
		t.Fatalf("expected RunEvict to refuse dialing rogue test listener, got %d accepts", acceptedOnDefault)
	}

	// 3. Verified listener matching expectedExePath succeeds via real system NetworkInspector.
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	acf := filepath.Join(dataDir, "acf.txt")
	if err := os.WriteFile(acf, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := runEvictWithOptions([]string{
		"--data-dir", dataDir,
		"--user", "alice",
		"--control-file", acf,
		"--exclude-real-addr", "198.51.100.2:5555",
	}, evictOptions{
		expectedExePath: selfExe,
	})
	if rc != 0 {
		t.Fatalf("runEvictWithOptions returned %d, want 0", rc)
	}
	acfBytes, _ := os.ReadFile(acf)
	if strings.TrimSpace(string(acfBytes)) != "1" {
		t.Fatalf("auth_control_file = %q, want \"1\"", string(acfBytes))
	}
	mu.Lock()
	gotKills := append([]string(nil), killCmds...)
	mu.Unlock()
	if len(gotKills) != 1 || gotKills[0] != "client-kill 11 "+infra.MgmtHaltSessionReplaced {
		t.Fatalf("unexpected client-kill commands: %v", gotKills)
	}

	// 4. Even when management server is down, RunEvict MUST still write "1" within deadline (never stalls login).
	_ = ln.Close()
	acf2 := filepath.Join(dataDir, "acf2.txt")
	_ = os.WriteFile(acf2, nil, 0o600)
	if rc2 := runEvictWithOptions([]string{"--data-dir", dataDir, "--user", "alice", "--control-file", acf2}, evictOptions{expectedExePath: selfExe}); rc2 != 0 {
		t.Fatalf("runEvictWithOptions on closed mgmt returned %d, want 0", rc2)
	}
	acf2Bytes, _ := os.ReadFile(acf2)
	if strings.TrimSpace(string(acf2Bytes)) != "1" {
		t.Fatalf("auth_control_file on mgmt failure = %q, want \"1\"", string(acf2Bytes))
	}
}

func TestOpenFileNoFollowAndWriteNoFollow(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "control.txt")

	// Non-existent target MUST fail with ErrNotExist and MUST NOT create an orphan file (no O_CREAT / OPEN_ALWAYS).
	if fMissing, err := openFileWriteNoFollow(target, 0o600); err == nil {
		_ = fMissing.Close()
		t.Fatal("expected openFileWriteNoFollow to fail on non-existent target without creating orphan file")
	} else if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("expected fs.ErrNotExist for missing target, got %v", err)
	}
	if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("openFileWriteNoFollow MUST NOT create orphan file on missing path, stat err=%v", err)
	}

	// Pre-create target (matching OpenVPN's openvpn_acf_* / openvpn_afr_*), then truncate and overwrite.
	if err := os.WriteFile(target, []byte("initial-long-content"), 0o600); err != nil {
		t.Fatal(err)
	}

	f2, err := openFileWriteNoFollow(target, 0o600)
	if err != nil {
		t.Fatalf("openFileWriteNoFollow truncate failed: %v", err)
	}
	if _, err := f2.WriteString("1"); err != nil {
		_ = f2.Close()
		t.Fatal(err)
	}
	if err := f2.Close(); err != nil {
		t.Fatal(err)
	}

	rf, err := openFileNoFollow(target)
	if err != nil {
		t.Fatalf("openFileNoFollow failed: %v", err)
	}
	got, err := io.ReadAll(rf)
	_ = rf.Close()
	if err != nil || string(got) != "1" {
		t.Fatalf("read back = %q err=%v, want \"1\"", string(got), err)
	}

	// Opening a directory must be rejected on both read and write paths.
	if fDir, err := openFileNoFollow(dir); err == nil {
		_ = fDir.Close()
		t.Fatal("expected openFileNoFollow to reject directory")
	}
	if fDir, err := openFileWriteNoFollow(dir, 0o600); err == nil {
		_ = fDir.Close()
		t.Fatal("expected openFileWriteNoFollow to reject directory")
	}

	// Multi-hardlinked files (Nlink > 1) MUST be rejected on both read and write paths without truncation.
	hlTarget := filepath.Join(dir, "hl_orig.txt")
	hlAlias := filepath.Join(dir, "hl_alias.txt")
	if err := os.WriteFile(hlTarget, []byte("keep-hardlink-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(hlTarget, hlAlias); err != nil {
		t.Fatalf("os.Link failed: %v", err)
	}
	for _, p := range []string{hlTarget, hlAlias} {
		if fHL, err := openFileNoFollow(p); !errors.Is(err, errIrregularFile) {
			if fHL != nil {
				_ = fHL.Close()
			}
			t.Fatalf("openFileNoFollow(%s) on hardlink = %v, want errIrregularFile", p, err)
		}
		if fHL, err := openFileWriteNoFollow(p, 0o600); !errors.Is(err, errIrregularFile) {
			if fHL != nil {
				_ = fHL.Close()
			}
			t.Fatalf("openFileWriteNoFollow(%s) on hardlink = %v, want errIrregularFile", p, err)
		}
	}
	if afterHL, err := os.ReadFile(hlTarget); err != nil || string(afterHL) != "keep-hardlink-data" {
		t.Fatalf("hardlinked target must remain untouched (no truncation), got %q err=%v", string(afterHL), err)
	}

	// Ancestor directory reparse point / symlink MUST be rejected on both read and write paths.
	realSub := filepath.Join(dir, "real_sub")
	linkSub := filepath.Join(dir, "link_sub")
	if err := os.MkdirAll(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	realFile := filepath.Join(realSub, "secret.txt")
	if err := os.WriteFile(realFile, []byte("keep-ancestor-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/c", "mklink", "/J", linkSub, realSub)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /J failed: %v\n%s", err, string(out))
		}
	} else {
		if err := os.Symlink(realSub, linkSub); err != nil {
			t.Fatalf("os.Symlink failed: %v", err)
		}
	}
	t.Cleanup(func() { _ = os.Remove(linkSub) })

	viaLink := filepath.Join(linkSub, "secret.txt")
	if fAnc, err := openFileNoFollow(viaLink); !errors.Is(err, infra.ErrReparsePoint) {
		if fAnc != nil {
			_ = fAnc.Close()
		}
		t.Fatalf("openFileNoFollow via ancestor reparse/symlink = %v, want infra.ErrReparsePoint", err)
	}
	if fAnc, err := openFileWriteNoFollow(viaLink, 0o600); !errors.Is(err, infra.ErrReparsePoint) {
		if fAnc != nil {
			_ = fAnc.Close()
		}
		t.Fatalf("openFileWriteNoFollow via ancestor reparse/symlink = %v, want infra.ErrReparsePoint", err)
	}
	if afterAnc, err := os.ReadFile(realFile); err != nil || string(afterAnc) != "keep-ancestor-data" {
		t.Fatalf("file behind ancestor reparse/symlink must remain untouched, got %q err=%v", string(afterAnc), err)
	}
}

type recordingEvictNetInspector struct {
	mu           sync.Mutex
	verifiedPort int
	verifiedExe  string
	verifyErr    error
}

func (r *recordingEvictNetInspector) IsPortListening(domain.Proto, int, string) (bool, error) {
	return true, nil
}

func (r *recordingEvictNetInspector) VerifyLocalTCPPortOwner(port int, expectedExePath string) error {
	r.mu.Lock()
	r.verifiedPort = port
	r.verifiedExe = expectedExePath
	err := r.verifyErr
	r.mu.Unlock()
	return err
}

func (r *recordingEvictNetInspector) IsIPv4ForwardingEnabled() (bool, error) {
	return true, nil
}

func TestAuthVerifyAndEvictExplicitOpenVPNDirPropagation(t *testing.T) {
	// 1. Validate parseAuthVerifyArgs edge cases.
	if d, o, c, ok := parseAuthVerifyArgs([]string{"--data-dir", "/d", "--openvpn-dir", "/o", "/tmp/cred"}); !ok || d != "/d" || o != "/o" || c != "/tmp/cred" {
		t.Fatalf("parseAuthVerifyArgs failed: d=%q o=%q c=%q ok=%v", d, o, c, ok)
	}
	if d, o, c, ok := parseAuthVerifyArgs([]string{"--openvpn-dir", "/o", "/tmp/cred"}); !ok || d != "" || o != "/o" || c != "/tmp/cred" {
		t.Fatalf("parseAuthVerifyArgs(--openvpn-dir only) failed: d=%q o=%q c=%q ok=%v", d, o, c, ok)
	}
	for _, bad := range [][]string{
		nil,
		{""},
		{"--data-dir", "/d"},
		{"--openvpn-dir", "/o"},
		{"--data-dir", "/d", "--openvpn-dir"},
		{"--data-dir", "/d", "--data-dir", "/d2", "/tmp/cred"},
		{"--openvpn-dir", "/o", "--openvpn-dir", "/o2", "/tmp/cred"},
		{"--bogus", "1", "/tmp/cred"},
	} {
		if _, _, _, ok := parseAuthVerifyArgs(bad); ok {
			t.Errorf("expected parseAuthVerifyArgs(%v) to fail", bad)
		}
	}

	// 2. Verify RuntimePaths.ToDomainServerPaths populates AuthOpenVPNDir only when ExplicitOpenVPNDir=true.
	nonExplicit := infra.RuntimePaths{DataDir: "/srv/data", OpenVPNDir: "/srv/bundled", ExplicitOpenVPNDir: false}
	if got := nonExplicit.ToDomainServerPaths().AuthOpenVPNDir; got != "" {
		t.Fatalf("expected empty AuthOpenVPNDir when ExplicitOpenVPNDir=false, got %q", got)
	}
	explicit := infra.RuntimePaths{DataDir: "/srv/data", OpenVPNDir: "/opt/custom-ovpn", ExplicitOpenVPNDir: true}
	if got := explicit.ToDomainServerPaths().AuthOpenVPNDir; got != "/opt/custom-ovpn" {
		t.Fatalf("expected AuthOpenVPNDir=/opt/custom-ovpn when ExplicitOpenVPNDir=true, got %q", got)
	}

	// 3. End-to-end auth-verify & auth-evict with custom --openvpn-dir while settings.json has EMPTY openvpn_dir
	// and server.ovpn exists ONLY inside <customOpenVPNDir>/config/server.ovpn.
	// Use a compact temp root so BuildServerConfig stays within OpenVPN's 256-byte OPTION_LINE_SIZE on Windows.
	root, err := os.MkdirTemp("", "evpn-ovpn-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	dataDir := filepath.Join(root, "d")
	customOvpnDir := filepath.Join(root, "o")
	customCfgDir := filepath.Join(customOvpnDir, "config")
	customBinDir := filepath.Join(customOvpnDir, "bin")
	for _, d := range []string{dataDir, customCfgDir, customBinDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	exeName := "openvpn"
	if runtime.GOOS == "windows" {
		exeName = "openvpn.exe"
	}
	customOvpnExe := filepath.Join(customBinDir, exeName)
	if err := os.WriteFile(customOvpnExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(customOvpnExe, 0o755)

	// Empty openvpn_dir in settings.json reproduces CLI --openvpn-dir without persisted settings.
	if err := os.WriteFile(filepath.Join(dataDir, "settings.json"), []byte("{\"openvpn_dir\":\"\",\"profile_name\":\"corp\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	aliceHash := makeTestHash("AlicePass!2026", 100_000, sampleSaltHex)
	csvContent := csvHeader6 + "\nalice," + aliceHash + ",1,10.8.0.2,2099-12-31,\n"
	if err := os.WriteFile(filepath.Join(dataDir, "users.csv"), []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(root, "cred.txt")
	if err := os.WriteFile(credPath, []byte("alice\nAlicePass!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pwPath := filepath.Join(dataDir, "management.pw")
	if err := os.WriteFile(pwPath, []byte("CustomDirSecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Start mock management listener.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	mgmtPort := ln.Addr().(*net.TCPAddr).Port

	var (
		mu       sync.Mutex
		killCmds []string
	)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "ENTER PASSWORD:")
				r := bufio.NewReader(c)
				pw, err := r.ReadString('\n')
				if err != nil || strings.TrimSpace(pw) != "CustomDirSecret" {
					_, _ = io.WriteString(c, "ERROR: bad pw\r\n")
					return
				}
				_, _ = io.WriteString(c, "SUCCESS: password is accepted\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case cmd == "status 3":
						_, _ = io.WriteString(c, "HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher\r\n")
						_, _ = io.WriteString(c, "CLIENT_LIST\talice\tudp6:198.51.100.9:41000\t10.8.0.2\t\t100\t200\t2026-06-01 10:00:00\t1780000000\talice\t42\t0\tAES-256-GCM\r\n")
						_, _ = io.WriteString(c, "END\r\n")
					case strings.HasPrefix(cmd, "client-kill "):
						mu.Lock()
						killCmds = append(killCmds, cmd)
						mu.Unlock()
						_, _ = io.WriteString(c, "SUCCESS: client-kill command succeeded\r\n")
					case cmd == "quit":
						return
					}
				}
			}(conn)
		}
	}()

	srvCfg, err := domain.BuildServerConfig(domain.ServerPaths{
		CACert:           filepath.Join(customCfgDir, "ca.crt"),
		ServerCert:       filepath.Join(customCfgDir, "server.crt"),
		ServerKey:        filepath.Join(customCfgDir, "server.key"),
		TAKey:            filepath.Join(customCfgDir, "ta.key"),
		TmpDir:           filepath.Join(dataDir, "tmp"),
		AuthExe:          filepath.Join(root, "enterprise-vpn-server"),
		AuthDataDir:      dataDir,
		AuthOpenVPNDir:   customOvpnDir,
		CCDDir:           filepath.Join(customCfgDir, "ccd"),
		StatusLog:        filepath.Join(customOvpnDir, "log", "status.log"),
		ServerLog:        filepath.Join(customOvpnDir, "log", "server.log"),
		MgmtPasswordFile: pwPath,
	}, domain.DefaultServerNetworkConfig(), mgmtPort, nil)
	if err != nil {
		t.Fatalf("BuildServerConfig failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(customCfgDir, "server.ovpn"), []byte(srvCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// Without --openvpn-dir, readServerConfigForAuth cannot find customOvpnDir/config/server.ovpn.
	if _, found := readServerConfigForAuth(dataDir, ""); found {
		t.Fatal("expected readServerConfigForAuth without --openvpn-dir not to find customOvpnDir/config/server.ovpn")
	}
	// With --openvpn-dir, readServerConfigForAuth finds customOvpnDir/config/server.ovpn and its mgmt port.
	parsedCfg, found := readServerConfigForAuth(dataDir, customOvpnDir)
	if !found || parsedCfg == nil || parsedCfg.MgmtPort != mgmtPort {
		t.Fatalf("expected readServerConfigForAuth with --openvpn-dir to find server.ovpn (port=%d), got found=%v cfg=%+v", mgmtPort, found, parsedCfg)
	}
	// resolveExpectedOpenVPNExeForEvict resolves customOvpnDir/bin/openvpn[.exe] even with empty settings.json.
	gotExpectedExe := resolveExpectedOpenVPNExeForEvict(dataDir, customOvpnDir)
	if filepath.Clean(gotExpectedExe) != filepath.Clean(customOvpnExe) {
		t.Fatalf("resolveExpectedOpenVPNExeForEvict = %q, want %q", gotExpectedExe, customOvpnExe)
	}

	// auth-verify with --data-dir + --openvpn-dir finds server.ovpn, returns ExitCodeDeferred, and propagates openvpnDir to spawnEvict.
	refNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.Local)
	acfPath := filepath.Join(root, "acf.txt")
	if err := os.WriteFile(acfPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	var spawnedOvpnDir string
	rc := runWithOptions([]string{"--data-dir", dataDir, "--openvpn-dir", customOvpnDir, credPath}, nil, runOptions{
		now: func() time.Time { return refNow },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:    "Initial",
			UVSession:       "sess-custom",
			AuthControlFile: acfPath,
			UntrustedIP:     "198.51.100.77",
			UntrustedPort:   "55555",
		},
		spawnEvict: func(selfExe, dd, ovpnDir, user, acf, excl string) error {
			spawnedOvpnDir = ovpnDir
			return nil
		},
	})
	if rc != ExitCodeDeferred {
		t.Fatalf("auth-verify with --openvpn-dir returned %d, want ExitCodeDeferred (%d)", rc, ExitCodeDeferred)
	}
	if filepath.Clean(spawnedOvpnDir) != filepath.Clean(customOvpnDir) {
		t.Fatalf("spawnEvict openvpnDir = %q, want %q", spawnedOvpnDir, customOvpnDir)
	}

	// Also verify setenv OVPN_AUTH_DATA_DIR + --openvpn-dir fallback invocation works seamlessly.
	t.Setenv(domain.AuthDataDirEnvKey, dataDir)
	spawnedOvpnDir = ""
	var spawnedDataDir string
	rcEnv := runWithOptions([]string{"--openvpn-dir", customOvpnDir, credPath}, nil, runOptions{
		now: func() time.Time { return refNow },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:    "Initial",
			UVSession:       "sess-env",
			AuthControlFile: acfPath,
			UntrustedIP:     "198.51.100.77",
			UntrustedPort:   "55555",
		},
		spawnEvict: func(selfExe, dd, ovpnDir, user, acf, excl string) error {
			spawnedDataDir = dd
			spawnedOvpnDir = ovpnDir
			return nil
		},
	})
	if rcEnv != ExitCodeDeferred {
		t.Fatalf("auth-verify with env data-dir + --openvpn-dir returned %d, want ExitCodeDeferred", rcEnv)
	}
	if filepath.Clean(spawnedDataDir) != filepath.Clean(dataDir) || filepath.Clean(spawnedOvpnDir) != filepath.Clean(customOvpnDir) {
		t.Fatalf("setenv fallback spawnEvict got dataDir=%q ovpnDir=%q, want %q and %q", spawnedDataDir, spawnedOvpnDir, dataDir, customOvpnDir)
	}

	// auth-evict with --data-dir + --openvpn-dir resolves customOvpnExe automatically (no expectedExePath override),
	// verifies mgmt owner against customOvpnExe, evicts alice CID 42, and writes "1" to control-file.
	inspector := &recordingEvictNetInspector{}
	rcEvict := runEvictWithOptions([]string{
		"--data-dir", dataDir,
		"--openvpn-dir", customOvpnDir,
		"--user", "alice",
		"--control-file", acfPath,
		"--exclude-real-addr", "198.51.100.77:55555",
	}, evictOptions{
		netInspector: inspector,
	})
	if rcEvict != 0 {
		t.Fatalf("runEvictWithOptions with --openvpn-dir returned %d, want 0", rcEvict)
	}
	if got, _ := os.ReadFile(acfPath); strings.TrimSpace(string(got)) != "1" {
		t.Fatalf("auth_control_file = %q, want \"1\"", string(got))
	}
	inspector.mu.Lock()
	gotPort, gotExe := inspector.verifiedPort, inspector.verifiedExe
	inspector.mu.Unlock()
	if gotPort != mgmtPort || filepath.Clean(gotExe) != filepath.Clean(customOvpnExe) {
		t.Fatalf("VerifyLocalTCPPortOwner got port=%d exe=%q, want port=%d exe=%q", gotPort, gotExe, mgmtPort, customOvpnExe)
	}
	mu.Lock()
	gotKills := append([]string(nil), killCmds...)
	mu.Unlock()
	if len(gotKills) != 1 || gotKills[0] != "client-kill 42 "+infra.MgmtHaltSessionReplaced {
		t.Fatalf("expected client-kill 42 %s, got %v", infra.MgmtHaltSessionReplaced, gotKills)
	}
}

func TestRunEvictNoOrphanAndSyncPasswordRejectNoFork(t *testing.T) {
	dataDir := t.TempDir()
	cfgDir := filepath.Join(dataDir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliceHash := makeTestHash("AlicePass!2026", 100_000, sampleSaltHex)
	csvContent := csvHeader6 + "\nalice," + aliceHash + ",1,10.8.0.2,2099-12-31,\n"
	if err := os.WriteFile(filepath.Join(dataDir, "users.csv"), []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}
	srvCfg, err := domain.BuildServerConfig(domain.ServerPaths{
		CACert:           filepath.Join(cfgDir, "ca.crt"),
		ServerCert:       filepath.Join(cfgDir, "server.crt"),
		ServerKey:        filepath.Join(cfgDir, "server.key"),
		TAKey:            filepath.Join(cfgDir, "ta.key"),
		TmpDir:           filepath.Join(dataDir, "tmp"),
		AuthExe:          filepath.Join(dataDir, "enterprise-vpn-server"),
		AuthDataDir:      dataDir,
		CCDDir:           filepath.Join(cfgDir, "ccd"),
		StatusLog:        filepath.Join(dataDir, "status.log"),
		ServerLog:        filepath.Join(dataDir, "server.log"),
		MgmtPasswordFile: filepath.Join(dataDir, "management.pw"),
	}, domain.DefaultServerNetworkConfig(), 7505, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(srvCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. If OpenVPN already deleted openvpn_acf_* before auth-evict finishes, ZERO orphan file is recreated.
	missingACF := filepath.Join(dataDir, "openvpn_acf_already_deleted")
	if rc := runEvictWithOptions([]string{"--data-dir", dataDir, "--user", "alice", "--control-file", missingACF}, evictOptions{}); rc != 0 {
		t.Fatalf("runEvictWithOptions on deleted control file returned %d, want 0", rc)
	}
	if _, statErr := os.Lstat(missingACF); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("auth-evict MUST NOT recreate deleted auth_control_file orphan, stat err=%v", statErr)
	}

	// 2. Wrong password with auth_control_file present runs synchronous PBKDF2, returns ExitCodeDeny, and NEVER spawns auth-evict.
	credPath := filepath.Join(dataDir, "cred.txt")
	acfPath := filepath.Join(dataDir, "openvpn_acf_live")
	if err := os.WriteFile(credPath, []byte("alice\nWrongPass!9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(acfPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	spawnCalled := false
	beforePBKDF2 := domain.PBKDF2CallCount()
	rc := runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return time.Date(2026, 6, 1, 12, 0, 0, 0, time.Local) },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:    "Initial",
			UVSession:       "sess-bad",
			AuthControlFile: acfPath,
		},
		spawnEvict: func(string, string, string, string, string, string) error {
			spawnCalled = true
			return nil
		},
	})
	if rc != ExitCodeDeny || spawnCalled || domain.PBKDF2CallCount()-beforePBKDF2 != 1 {
		t.Fatalf("wrong password must fail synchronously without spawning evict: rc=%d spawnCalled=%v pbkdf2Delta=%d",
			rc, spawnCalled, domain.PBKDF2CallCount()-beforePBKDF2)
	}

	// 3. Removed --async-auth flag is cleanly rejected by auth-evict.
	if rcAsync := runEvictWithOptions([]string{"--async-auth", "--data-dir", dataDir, "--control-file", acfPath}, evictOptions{}); rcAsync == 0 {
		t.Fatal("expected removed --async-auth flag to fail flag parsing")
	}
}

func makeSyntheticAuthToken(t *testing.T, initialTS, curTS uint64) string {
	t.Helper()
	var payload [60]byte
	for i := 0; i < 12; i++ {
		payload[i] = byte(i + 1)
	}
	binary.BigEndian.PutUint64(payload[12:20], initialTS)
	binary.BigEndian.PutUint64(payload[20:28], curTS)
	for i := 28; i < 60; i++ {
		payload[i] = byte(0xA0 + (i - 28))
	}
	tok := openVPNTokenPrefix + base64.StdEncoding.EncodeToString(payload[:])
	if len(tok) != openVPNTokenLen {
		t.Fatalf("synthetic token len = %d, want %d", len(tok), openVPNTokenLen)
	}
	return tok
}

func TestAuthTokenRevokedAfterPasswordRotationOrKickAndFailClosedOnLedgerError(t *testing.T) {
	dataDir := t.TempDir()
	cfgDir := filepath.Join(dataDir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	aliceHash := makeTestHash("NewPass!2026", 100_000, sampleSaltHex)
	if err := os.WriteFile(filepath.Join(dataDir, "users.csv"), []byte(csvHeader6+"\nalice,"+aliceHash+",1,10.8.0.2,2099-12-31,\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	writeOVPN := func(dupCN bool) {
		netCfg := domain.DefaultServerNetworkConfig()
		netCfg.DuplicateCN = dupCN
		srvCfg, err := domain.BuildServerConfig(domain.ServerPaths{
			CACert:           filepath.Join(cfgDir, "ca.crt"),
			ServerCert:       filepath.Join(cfgDir, "server.crt"),
			ServerKey:        filepath.Join(cfgDir, "server.key"),
			TAKey:            filepath.Join(cfgDir, "ta.key"),
			TmpDir:           filepath.Join(dataDir, "tmp"),
			AuthExe:          filepath.Join(dataDir, "enterprise-vpn-server"),
			AuthDataDir:      dataDir,
			CCDDir:           filepath.Join(cfgDir, "ccd"),
			StatusLog:        filepath.Join(dataDir, "status.log"),
			ServerLog:        filepath.Join(dataDir, "server.log"),
			MgmtPasswordFile: filepath.Join(dataDir, "management.pw"),
		}, netCfg, 7505, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(srvCfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	writeOVPN(false)
	tLogin := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tRotate := tLogin.Add(10 * time.Minute)
	tAfterRotate := tRotate.Add(5 * time.Second)

	oldToken := makeSyntheticAuthToken(t, uint64(tLogin.Unix()), uint64(tAfterRotate.Unix()))
	newToken := makeSyntheticAuthToken(t, uint64(tAfterRotate.Unix()), uint64(tAfterRotate.Unix()))

	// 1. Admin rotates password / kicks alice at tRotate -> sets MinTokenIssuedAt = tRotate.Unix() + 1.
	ledger := &infra.ActiveSessionLedger{
		DataDir: dataDir,
		ACL:     &infra.NoopACLManager{},
		Now:     func() time.Time { return tRotate },
	}
	if err := ledger.RecordFreshLogin("alice", "sess-old", "", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := ledger.MarkKicked("alice", nil); err != nil {
		t.Fatal(err)
	}

	// 2. Another legitimate device logs in with the new password at tAfterRotate, clearing Kicked=false
	//    while preserving MinTokenIssuedAt!
	ledger.Now = func() time.Time { return tAfterRotate }
	if err := ledger.RecordFreshLogin("alice", "sess-new", "", false, nil); err != nil {
		t.Fatal(err)
	}

	credPath := filepath.Join(dataDir, "cred.txt")
	reasonPath := filepath.Join(dataDir, "reason.txt")

	// 3. Stolen/pre-rotation third-party token (empty UV_SESSION) MUST be denied even though Kicked is now false!
	if err := os.WriteFile(credPath, []byte("alice\n"+oldToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reasonPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tAfterRotate },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:         "Authenticated",
			UVSession:            "",
			AuthFailedReasonFile: reasonPath,
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("pre-rotation token with empty UV_SESSION must be denied, got rc=%d", rc)
	}
	if got, _ := os.ReadFile(reasonPath); strings.TrimSpace(string(got)) != infra.KickReasonAdminKick {
		t.Fatalf("expected ADMIN_KICK reason for pre-rotation token, got %q", strings.TrimSpace(string(got)))
	}

	// 4. Even with duplicate-cn=true, pre-rotation token MUST still be denied!
	writeOVPN(true)
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tAfterRotate },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Authenticated",
			UVSession:    "sess-new",
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("pre-rotation token under duplicate-cn=true must be denied, got rc=%d", rc)
	}

	// 5. Post-rotation token (initialTS >= MinTokenIssuedAt) MUST be allowed!
	if err := os.WriteFile(credPath, []byte("alice\n"+newToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tAfterRotate },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Authenticated",
			UVSession:    "sess-new",
		},
	})
	if rc != ExitCodeAllow {
		t.Fatalf("post-rotation token must be allowed, got rc=%d", rc)
	}

	// 6. Corrupt active_sessions.json ledger MUST fail closed on Authenticated token renegotiation!
	if err := os.WriteFile(filepath.Join(dataDir, "active_sessions.json"), []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tAfterRotate },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Authenticated",
			UVSession:    "sess-new",
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("corrupt ledger must fail closed with ExitCodeDeny on token renegotiation, got rc=%d", rc)
	}
}

func TestSameSecondPostKickLoginAllowedByServerSessionIDAndPreKickDenied(t *testing.T) {
	dataDir := t.TempDir()
	cfgDir := filepath.Join(dataDir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ovpn := strings.Join([]string{
		"port 1194",
		"proto udp",
		"server 10.8.0.0 255.255.255.0 nopool",
		"management 127.0.0.1 7505 \"" + filepath.ToSlash(filepath.Join(dataDir, "management.pw")) + "\"",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(ovpn), 0o600); err != nil {
		t.Fatal(err)
	}
	aliceHash := makeTestHash("NewPass!2026!", 100_000, sampleSaltHex)
	if err := os.WriteFile(filepath.Join(dataDir, "users.csv"), []byte(csvHeader6+"\nalice,"+aliceHash+",1,,,\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tSameSec := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	makeTokenWithSess := func(sessByte byte, initTS uint64) (string, string) {
		raw := make([]byte, 60)
		for i := 0; i < 12; i++ {
			raw[i] = sessByte
		}
		binary.BigEndian.PutUint64(raw[12:20], initTS)
		binary.BigEndian.PutUint64(raw[20:28], initTS+3600)
		tok := openVPNTokenPrefix + base64.StdEncoding.EncodeToString(raw)
		sessID, _, ok := parseOpenVPNAuthToken(tok)
		if !ok {
			t.Fatal("failed to parse synthetic token")
		}
		return tok, sessID
	}

	preKickTok, preKickSess := makeTokenWithSess(0xAA, uint64(tSameSec.Unix()))
	postKickTok, postKickSess := makeTokenWithSess(0xBB, uint64(tSameSec.Unix()))

	ledger := &infra.ActiveSessionLedger{
		DataDir: dataDir,
		ACL:     &infra.NoopACLManager{},
		Now:     func() time.Time { return tSameSec },
	}
	// 1. Pre-kick login at second S, then admin kicks at the EXACT same second S.
	if err := ledger.RecordFreshLogin("alice", "uv-a", preKickSess, false, nil); err != nil {
		t.Fatal(err)
	}
	if err := ledger.MarkKicked("alice", nil); err != nil {
		t.Fatal(err)
	}

	// 2. Fresh password login at the EXACT same second S with server-generated session_id = postKickSess.
	credPath := filepath.Join(dataDir, "cred.txt")
	if err := os.WriteFile(credPath, []byte("alice\nNewPass!2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tSameSec },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Initial",
			SessionID:    postKickSess,
			UVSession:    "uv-b",
		},
	})
	if rc != ExitCodeAllow {
		t.Fatalf("same-second post-kick fresh password login expected ExitCodeAllow, got %d", rc)
	}

	// 3. 1 hour later, post-kick token (same-second initial_ts == S) MUST succeed without any sleep!
	if err := os.WriteFile(credPath, []byte("alice\n"+postKickTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tSameSec.Add(time.Hour) },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Authenticated",
			SessionID:    postKickSess,
		},
	})
	if rc != ExitCodeAllow {
		t.Fatalf("same-second post-kick token renegotiation MUST succeed, got rc=%d", rc)
	}

	// 4. Pre-kick token from the exact same second S MUST still be rejected!
	if err := os.WriteFile(credPath, []byte("alice\n"+preKickTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tSameSec.Add(time.Hour) },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Authenticated",
			SessionID:    preKickSess,
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("pre-kick token from same second MUST be rejected, got rc=%d", rc)
	}

	// 5. Spoofed UV_RECONNECT=1 with empty UV_SESSION MUST still trigger auth-evict when duplicate-cn is off.
	if err := os.WriteFile(credPath, []byte("alice\nNewPass!2026!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	acf := filepath.Join(dataDir, "acf")
	evictSpawned := false
	rc = runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return tSameSec.Add(2 * time.Minute) },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:    "Initial",
			SessionID:       postKickSess,
			UVReconnect:     "1",
			UVSession:       "",
			AuthControlFile: acf,
			UntrustedIP:     "198.51.100.20",
			UntrustedPort:   "51111",
		},
		spawnEvict: func(selfExe, dd, ovpnDir, user, controlFile, excl string) error {
			evictSpawned = true
			return nil
		},
	})
	if rc != ExitCodeDeferred || !evictSpawned {
		t.Fatalf("spoofed UV_RECONNECT=1 must still spawn auth-evict: rc=%d spawned=%v", rc, evictSpawned)
	}
}

func TestEvictRejectsNonLoopbackHostAndOutOfDataDirPasswordFile(t *testing.T) {
	dataDir := t.TempDir()
	outsideSecret := filepath.Join(t.TempDir(), "outside.pw")
	if err := os.WriteFile(outsideSecret, []byte("top-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	accepted := make(chan struct{}, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- struct{}{}
			_ = conn.Close()
		}
	}()

	// Out-of-dataDir password file must fail closed before dialing.
	evictOtherSessions(&domain.ParsedServerConfig{
		MgmtHost: "127.0.0.1",
		MgmtPort: port,
		Paths:    domain.ServerPaths{MgmtPasswordFile: outsideSecret},
	}, dataDir, "", "alice", "", evictOptions{
		expectedExePath: "/usr/sbin/openvpn",
		netInspector:    &recordingEvictNetInspector{},
	}, time.Now().Add(time.Second))

	// Non-loopback host must fail closed before dialing.
	evictOtherSessions(&domain.ParsedServerConfig{
		MgmtHost: "203.0.113.9",
		MgmtPort: port,
		Paths:    domain.ServerPaths{MgmtPasswordFile: filepath.Join(dataDir, "management.pw")},
	}, dataDir, "", "alice", "", evictOptions{
		expectedExePath: "/usr/sbin/openvpn",
		netInspector:    &recordingEvictNetInspector{},
	}, time.Now().Add(time.Second))

	select {
	case <-accepted:
		t.Fatal("evictOtherSessions must not dial when mgmt host is non-loopback or password file is outside dataDir")
	case <-time.After(80 * time.Millisecond):
	}
}

func TestAuthVerifyFailsClosedWhenLedgerWriteFails(t *testing.T) {
	dataDir := t.TempDir()
	aliceHash := makeTestHash("AlicePass!2026", 100_000, sampleSaltHex)
	csvBytes, err := domain.EncodeUsersCSV([]domain.Account{{Username: "alice", PasswordHash: aliceHash, Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "users.csv"), csvBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(dataDir, "cred.txt")
	if err := os.WriteFile(credPath, []byte("alice\nAlicePass!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make active_sessions.json a directory so AtomicWriteBytes / ledger persistence fails cleanly.
	if err := os.MkdirAll(filepath.Join(dataDir, infra.ActiveSessionsFileName), 0o700); err != nil {
		t.Fatal(err)
	}

	rc := runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionID: "sess-ledger-fail-01",
			UVSession: "uv-sess-01",
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("expected ExitCodeDeny when RecordFreshLogin persistence fails, got %d", rc)
	}
}

func TestRevocationEpochRaceAndDeletedAccountTombstoneSurvival(t *testing.T) {
	dataDir := t.TempDir()
	cfgDir := filepath.Join(dataDir, "config")
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ovpn := strings.Join([]string{
		"port 1194",
		"proto udp",
		"server 10.8.0.0 255.255.255.0 nopool",
		"management 127.0.0.1 7505 \"" + filepath.ToSlash(filepath.Join(dataDir, "management.pw")) + "\"",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "server.ovpn"), []byte(ovpn), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	ledger := &infra.ActiveSessionLedger{
		DataDir: dataDir,
		ACL:     &infra.NoopACLManager{},
		Now:     func() time.Time { return now },
	}

	// 1. Concurrent MarkKicked bumps RevocationEpoch -> stale RecordFreshLoginWithEpoch MUST fail
	//    with ErrRevocationEpochMismatch and MUST preserve Kicked=true & MinTokenIssuedAt.
	if err := ledger.RecordFreshLogin("alice", "uv-initial", "sess-initial", false, nil); err != nil {
		t.Fatal(err)
	}
	preRec, found, err := ledger.Check("alice")
	if err != nil || !found {
		t.Fatalf("Check(alice) failed: found=%v err=%v", found, err)
	}
	if err := ledger.MarkKicked("alice", nil); err != nil {
		t.Fatal(err)
	}
	err = ledger.RecordFreshLoginWithEpoch("alice", "uv-stale", "sess-stale", false, nil, preRec.RevocationEpoch, true)
	if !errors.Is(err, infra.ErrRevocationEpochMismatch) {
		t.Fatalf("expected ErrRevocationEpochMismatch on concurrent password rotation/kick, got %v", err)
	}
	afterRec, found, err := ledger.Check("alice")
	if err != nil || !found || !afterRec.Kicked || afterRec.RevocationEpoch != preRec.RevocationEpoch+1 {
		t.Fatalf("kicked state or epoch clobbered after rejected stale login: %+v err=%v", afterRec, err)
	}

	// 2. Deleted account revocation tombstone MUST survive subsequent logins by other users
	//    and MUST reject pre-deletion SESS_ID_AT_* tokens after same-name account recreation.
	oldToken := makeSyntheticAuthToken(t, uint64(now.Unix()), uint64(now.Add(10*time.Minute).Unix()))
	now = now.Add(2 * time.Minute)
	// Simulate alice deleted, then bob logs in with validUsers={"bob": {}} (alice no longer in users.csv).
	if err := ledger.RecordFreshLogin("bob", "uv-bob", "sess-bob", false, map[string]struct{}{"bob": {}}); err != nil {
		t.Fatalf("RecordFreshLogin(bob): %v", err)
	}
	tombstone, found, err := ledger.Check("alice")
	if err != nil || !found || !tombstone.Kicked || tombstone.MinTokenIssuedAt == 0 {
		t.Fatalf("deleted account tombstone was pruned by bob's login: found=%v rec=%+v err=%v", found, tombstone, err)
	}

	// Recreate alice in users.csv and try to authenticate with pre-deletion token.
	aliceHash := makeTestHash("BrandNewAlice!2026", 100_000, sampleSaltHex)
	if err := os.WriteFile(filepath.Join(dataDir, "users.csv"), []byte(csvHeader6+"\nalice,"+aliceHash+",1,,,\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(dataDir, "cred.txt")
	reasonPath := filepath.Join(dataDir, "reason.txt")
	if err := os.WriteFile(credPath, []byte("alice\n"+oldToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reasonPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rc := runWithOptions([]string{"--data-dir", dataDir, credPath}, nil, runOptions{
		now: func() time.Time { return now.Add(10 * time.Minute) },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState:         "Authenticated",
			AuthFailedReasonFile: reasonPath,
		},
	})
	if rc != ExitCodeDeny {
		t.Fatalf("pre-deletion auth-token succeeded after same-name account recreation: rc=%d", rc)
	}
	if got, _ := os.ReadFile(reasonPath); strings.TrimSpace(string(got)) != infra.KickReasonAdminKick {
		t.Fatalf("expected ADMIN_KICK reason on pre-deletion token, got %q", strings.TrimSpace(string(got)))
	}

	// 3. Ledger stays strictly bounded <= 4 MiB on write (bounding oversized UV_SESSION via SHA-256
	//    and evicting oldest non-revocation records while preserving active revocation tombstones),
	//    and fails closed with an actionable file-path error on corrupt or >4 MiB files without wiping.
	boundedDir := t.TempDir()
	boundedLedger := &infra.ActiveSessionLedger{
		DataDir: boundedDir,
		ACL:     &infra.NoopACLManager{},
		Now:     func() time.Time { return now },
	}
	bobHash := makeTestHash("BobValidPass!2026", 100_000, sampleSaltHex)
	if err := os.WriteFile(filepath.Join(boundedDir, "users.csv"), []byte(csvHeader6+"\nbob,"+bobHash+",1,,,\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bobCredPath := filepath.Join(boundedDir, "bob_cred.txt")
	if err := os.WriteFile(bobCredPath, []byte("bob\nBobValidPass!2026\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Seed a near-4 MiB (3.9 MiB) valid ledger with 1 active kicked tombstone ("alice") plus thousands
	// of stale non-revocation records, then verify bob's login with an oversized 512 KiB UV_SESSION
	// stays under 4 MiB, preserves alice's tombstone, and matches on subsequent UV_RECONNECT.
	var sb strings.Builder
	sb.WriteString("{\n")
	sb.WriteString(`  "alice": {"session":"s-old","kicked":true,"updated_at":` + fmt.Sprintf("%d", now.Unix()) + `,"min_token_issued_at":` + fmt.Sprintf("%d", now.Unix()+1) + `,"revocation_epoch":3}`)
	pad := strings.Repeat("a", 360)
	for i := 0; i < 8500; i++ {
		sb.WriteString(fmt.Sprintf(",\n  \"stale_user_%05d\": {\"session\":\"%s\",\"kicked\":false,\"updated_at\":%d}", i, pad, now.Unix()-int64(20000-i)))
	}
	sb.WriteString("\n}\n")
	if sb.Len() >= 4*1024*1024 || sb.Len() < 3*1024*1024 {
		t.Fatalf("near-cap fixture expected 3..4 MiB, got %d bytes", sb.Len())
	}
	ledgerFile := filepath.Join(boundedDir, infra.ActiveSessionsFileName)
	if err := os.WriteFile(ledgerFile, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	bigSession := strings.Repeat("x", 512*1024)
	rcBob := runWithOptions([]string{"--data-dir", boundedDir, bobCredPath}, nil, runOptions{
		now: func() time.Time { return now },
		acl: &infra.NoopACLManager{},
		env: &authEnv{
			SessionState: "Initial",
			SessionID:    "sid-bob",
			UVSession:    bigSession,
		},
	})
	if rcBob != ExitCodeAllow {
		t.Fatalf("fresh password login failed on near-4 MiB ledger: rc=%d", rcBob)
	}
	info, err := os.Stat(ledgerFile)
	if err != nil || info.Size() > 4*1024*1024 {
		t.Fatalf("written ledger exceeds 4 MiB: size=%d err=%v", info.Size(), err)
	}
	aliceRec, found, err := boundedLedger.Check("alice")
	if err != nil || !found || !aliceRec.Kicked || aliceRec.RevocationEpoch != 3 {
		t.Fatalf("compaction dropped active revocation tombstone for alice: found=%v rec=%+v err=%v", found, aliceRec, err)
	}
	bobRec, found, err := boundedLedger.Check("bob")
	if err != nil || !found || len(bobRec.Session) > 128 || !strings.HasPrefix(bobRec.Session, "sha256:") {
		t.Fatalf("expected oversized UV_SESSION bounded to sha256 digest, got %+v err=%v", bobRec, err)
	}
	// Continuation check with the same >128B UV_SESSION must succeed cleanly (normalized both sides).
	if !checkLedgerContinuation(boundedLedger, "bob", bigSession, "sid-bob", "", false, "") {
		t.Fatal("expected checkLedgerContinuation to match normalized >128B UV_SESSION")
	}

	// 4. Fail-closed on corrupt JSON & >4 MiB file: reject with actionable path without wiping.
	corruptDir := t.TempDir()
	corruptLedger := &infra.ActiveSessionLedger{
		DataDir: corruptDir,
		ACL:     &infra.NoopACLManager{},
		Now:     func() time.Time { return now },
	}
	corruptFile := filepath.Join(corruptDir, infra.ActiveSessionsFileName)
	corruptBytes := []byte("{corrupt-active-sessions-must-not-wipe")
	if err := os.WriteFile(corruptFile, corruptBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := corruptLedger.Check("bob"); err == nil || !strings.Contains(err.Error(), infra.ActiveSessionsFileName) {
		t.Fatalf("Check on corrupt JSON must fail closed with path hint, got %v", err)
	}
	if err := corruptLedger.RecordFreshLogin("bob", "s", "sid", false, nil); err == nil {
		t.Fatal("RecordFreshLogin on corrupt JSON must fail closed")
	}
	if err := corruptLedger.MarkKicked("bob", nil); err == nil {
		t.Fatal("MarkKicked on corrupt JSON must fail closed")
	}
	if after, rerr := os.ReadFile(corruptFile); rerr != nil || string(after) != string(corruptBytes) {
		t.Fatalf("corrupt ledger file was wiped/mutated: got=%q err=%v", string(after), rerr)
	}

	oversizeDir := t.TempDir()
	oversizeLedger := &infra.ActiveSessionLedger{
		DataDir: oversizeDir,
		ACL:     &infra.NoopACLManager{},
		Now:     func() time.Time { return now },
	}
	oversizeFile := filepath.Join(oversizeDir, infra.ActiveSessionsFileName)
	if err := os.WriteFile(oversizeFile, []byte(strings.Repeat(" ", 4*1024*1024+16)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := oversizeLedger.Check("bob"); !errors.Is(err, infra.ErrFileTooLarge) || !strings.Contains(err.Error(), infra.ActiveSessionsFileName) {
		t.Fatalf(">4 MiB ledger must fail closed with ErrFileTooLarge and path hint, got %v", err)
	}
	if err := oversizeLedger.RecordFreshLogin("bob", "s", "sid", false, nil); !errors.Is(err, infra.ErrFileTooLarge) {
		t.Fatalf("RecordFreshLogin on >4 MiB ledger must fail closed without wiping, got %v", err)
	}
}

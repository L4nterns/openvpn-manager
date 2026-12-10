package domain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"ovpn-manager/internal/version"
)

const (
	testSaltHex = "00112233445566778899aabbccddeeff"
	testCAPEM   = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtest\n-----END CERTIFICATE-----"
	testTAPEM   = "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef0123456789abcdef\n-----END OpenVPN Static key V1-----"
)

func makeTestHash(password string, iterations int, saltHex string) string {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		panic(err)
	}
	dk := PBKDF2SHA256([]byte(password), salt, iterations, DigestBytes)
	return fmt.Sprintf("%s$%d$%s$%s", PBKDF2Algorithm, iterations, saltHex, hex.EncodeToString(dk))
}

func samplePaths() ServerPaths {
	return ServerPaths{
		CACert:           `C:\Program Files\OpenVPN Manager\data\pki\ca.crt`,
		ServerCert:       `C:\Program Files\OpenVPN Manager\data\pki\server.crt`,
		ServerKey:        `C:\Program Files\OpenVPN Manager\data\pki\server.key`,
		TAKey:            `C:\Program Files\OpenVPN Manager\data\pki\ta.key`,
		TmpDir:           `C:\Program Files\OpenVPN Manager\data\tmp`,
		AuthExe:          `C:\Program Files\OpenVPN Manager\bin\enterprise-vpn-server.exe`,
		AuthDataDir:      `C:\Program Files\OpenVPN Manager\data`,
		CCDDir:           `C:\Program Files\OpenVPN Manager\data\config\ccd`,
		StatusLog:        `C:\Program Files\OpenVPN Manager\data\logs\openvpn-status.log`,
		ServerLog:        `C:\Program Files\OpenVPN Manager\data\logs\server.log`,
		MgmtPasswordFile: `C:\Program Files\OpenVPN Manager\data\management.pw`,
	}
}

func TestPBKDF2SHA256_RFC6070(t *testing.T) {
	t.Parallel()

	vectors := []struct {
		name       string
		password   []byte
		salt       []byte
		iterations int
		dkLen      int
		wantHex    string
	}{
		{
			name:       "iter_1",
			password:   []byte("password"),
			salt:       []byte("salt"),
			iterations: 1,
			dkLen:      32,
			wantHex:    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
		},
		{
			name:       "iter_4096",
			password:   []byte("password"),
			salt:       []byte("salt"),
			iterations: 4096,
			dkLen:      32,
			wantHex:    "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
		},
		{
			name:       "multiblock_40",
			password:   []byte("passwordPASSWORDpassword"),
			salt:       []byte("saltSALTsaltSALTsaltSALTsaltSALTsalt"),
			iterations: 4096,
			dkLen:      40,
			wantHex:    "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
		},
	}

	for _, tc := range vectors {
		got := hex.EncodeToString(PBKDF2SHA256(tc.password, tc.salt, tc.iterations, tc.dkLen))
		if got != tc.wantHex {
			t.Errorf("%s: got %s want %s", tc.name, got, tc.wantHex)
		}
	}
	if PBKDF2SHA256([]byte("p"), []byte("s"), 0, 32) != nil {
		t.Fatal("expected nil for zero iterations")
	}
	if PBKDF2SHA256([]byte("p"), []byte("s"), 1, 0) != nil {
		t.Fatal("expected nil for zero dkLen")
	}
}

func TestPasswordHelpersAndVerifyConstantTime(t *testing.T) {
	if !CSPRNGReady() {
		t.Fatal("expected CSPRNGReady true")
	}

	pw, err := GenerateStrongPassword(0)
	if err != nil || len(pw) != DefaultPasswordLen {
		t.Fatalf("GenerateStrongPassword(0) = %q, %v", pw, err)
	}
	if _, err := GenerateStrongPassword(11); err == nil {
		t.Fatal("expected error for short length")
	}
	if _, err := GenerateStrongPassword(129); err == nil {
		t.Fatal("expected error for excessive length")
	}

	if err := ValidatePasswordStrength("short"); err == nil {
		t.Fatal("expected short password error")
	}
	if err := ValidatePasswordStrength("一二三四"); err == nil {
		t.Fatal("expected 4 Chinese runes (12 UTF-8 bytes) to fail MinPasswordChars check")
	}
	if err := ValidatePasswordStrength("ValidPass\n12345"); err == nil {
		t.Fatal("expected control char error")
	}
	if err := ValidatePasswordStrength(strings.Repeat("a", MaxPasswordBytes)); err != nil {
		t.Fatalf("expected %d-byte password to pass: %v", MaxPasswordBytes, err)
	}
	if err := ValidatePasswordStrength(strings.Repeat("a", MaxPasswordBytes+1)); err == nil {
		t.Fatal("expected long password (>127 bytes OpenVPN cap) error")
	}
	if err := ValidatePasswordStrength(string([]byte{0xff, 0xfe}) + "123456789012"); err == nil {
		t.Fatal("expected invalid UTF-8 error")
	}

	hashed, err := HashPassword(pw, MinIterations)
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	if err := ValidatePasswordHashFormat(hashed); err != nil {
		t.Fatalf("ValidatePasswordHashFormat failed: %v", err)
	}
	verifySingle := func(pass, h string) bool {
		return VerifyUsersConstantTime("u", pass, []Account{{Username: "u", PasswordHash: h, Enabled: true}}, time.Now())
	}
	if !verifySingle(pw, hashed) {
		t.Fatal("VerifyUsersConstantTime should succeed")
	}
	if verifySingle("WrongPass!123456", hashed) {
		t.Fatal("VerifyUsersConstantTime should reject wrong password")
	}
	if verifySingle("", hashed) {
		t.Fatal("VerifyUsersConstantTime should reject empty password")
	}
	if verifySingle(pw, "bad_hash") {
		t.Fatal("VerifyUsersConstantTime should reject invalid hash")
	}
	if _, err := HashPassword(pw, 50_000); err == nil {
		t.Fatal("expected error for iterations below min")
	}
	if err := ValidatePasswordHashFormat(" pbkdf2_sha256$100000$" + testSaltHex + "$" + strings.Repeat("aa", 32)); err == nil {
		t.Fatal("expected error for padded hash")
	}

	aliceHash := makeTestHash("AliceSecret!2026", 100_000, testSaltHex)
	bobHash := makeTestHash("BobSecret!2026", 110_000, "fedcba9876543210fedcba9876543210")
	users := []Account{
		{Username: "alice", PasswordHash: aliceHash, Enabled: true, ExpiresAt: "2026-12-31"},
		{Username: "bob", PasswordHash: bobHash, Enabled: false},
		{Username: "corrupt", PasswordHash: "invalid", Enabled: true},
	}

	sameDay := time.Date(2026, 12, 31, 23, 59, 59, 0, time.Local)
	if !VerifyUsersConstantTime("alice", "AliceSecret!2026", users, sameDay) {
		t.Fatal("expected valid user allowed on expiration date")
	}
	if users[0].IsExpired(sameDay) {
		t.Fatal("expected IsExpired false on expiration day")
	}

	nextDay := time.Date(2027, 1, 1, 0, 0, 0, 0, time.Local)
	if !users[0].IsExpired(nextDay) {
		t.Fatal("expected IsExpired true next day")
	}
	before := PBKDF2CallCount()
	ResetLastPBKDF2Iterations()
	if VerifyUsersConstantTime("alice", "AliceSecret!2026", users, nextDay) {
		t.Fatal("expected expired user rejected")
	}
	if PBKDF2CallCount()-before != 1 || LastPBKDF2Iterations() != 100_000 {
		t.Fatalf("expired path must execute target PBKDF2: delta=%d iter=%d", PBKDF2CallCount()-before, LastPBKDF2Iterations())
	}

	before = PBKDF2CallCount()
	ResetLastPBKDF2Iterations()
	if VerifyUsersConstantTime("bob", "BobSecret!2026", users, sameDay) {
		t.Fatal("expected disabled user rejected")
	}
	if PBKDF2CallCount()-before != 1 || LastPBKDF2Iterations() != 110_000 {
		t.Fatalf("disabled path must execute target PBKDF2: delta=%d iter=%d", PBKDF2CallCount()-before, LastPBKDF2Iterations())
	}

	before = PBKDF2CallCount()
	ResetLastPBKDF2Iterations()
	if VerifyUsersConstantTime("nobody", "AliceSecret!2026", users, sameDay) {
		t.Fatal("expected missing user rejected")
	}
	if PBKDF2CallCount()-before != 1 || LastPBKDF2Iterations() != DefaultIterations {
		t.Fatalf("missing user must execute dummy PBKDF2: delta=%d iter=%d", PBKDF2CallCount()-before, LastPBKDF2Iterations())
	}

	if VerifyUsersConstantTime("corrupt", "AliceSecret!2026", users, sameDay) {
		t.Fatal("expected corrupt hash user rejected")
	}
	if (Account{Username: "never"}).IsExpired(nextDay) {
		t.Fatal("account without ExpiresAt should never expire")
	}
}

func TestUsersCSVAndAuthenticateAt(t *testing.T) {
	aliceHash := makeTestHash("AliceSecret!2026", 100_000, testSaltHex)
	accounts := []Account{
		{
			Username:     "alice",
			PasswordHash: aliceHash,
			Enabled:      true,
			FixedIP:      "10.8.0.2",
			ExpiresAt:    "2026-12-31",
			IRoutes:      []string{"192.168.20.0/24", "10.50.0.0/16"},
		},
		{
			Username:     "bob",
			PasswordHash: aliceHash,
			Enabled:      false,
		},
	}

	raw, err := EncodeUsersCSV(accounts)
	if err != nil {
		t.Fatalf("EncodeUsersCSV failed: %v", err)
	}
	if bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		t.Fatal("encoded CSV must not contain BOM")
	}
	parsed, err := ParseUsersCSV(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseUsersCSV failed: %v", err)
	}
	if !reflect.DeepEqual(parsed, accounts) {
		t.Fatalf("CSV round-trip mismatch:\n got: %+v\nwant: %+v", parsed, accounts)
	}

	refDay := time.Date(2026, 6, 1, 12, 0, 0, 0, time.Local)
	u, p, err := ParseCredentials(strings.NewReader("alice\r\nAliceSecret!2026\r\n"))
	if err != nil || !VerifyUsersConstantTime(u, p, parsed, refDay) {
		t.Fatalf("ParseCredentials + VerifyUsersConstantTime should succeed: err=%v", err)
	}
	if _, _, err := ParseCredentials(strings.NewReader("BadUpper\nAliceSecret!2026\n")); err == nil {
		t.Fatal("ParseCredentials should reject invalid username syntax")
	}
	if _, err := ParseUsersCSV(bytes.NewReader(append([]byte{0xef, 0xbb, 0xbf}, raw...))); err == nil {
		t.Fatal("ParseUsersCSV should reject BOM CSV")
	}

	// Empty file is valid empty table
	emptyAccts, err := ParseUsersCSV(bytes.NewReader(nil))
	if err != nil || len(emptyAccts) != 0 {
		t.Fatalf("expected empty slice, got %v, %v", emptyAccts, err)
	}

	// Invalid CSV inputs
	badCSVs := [][]byte{
		[]byte("\n"),
		[]byte("\xef\xbb\xbfusername,password_hash,enabled,fixed_ip,expires_at,iroutes\n"),
		[]byte("username,password_hash,enabled,fixed_ip\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\r"),
		[]byte{0xff, 0xfe},
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",1, 10.8.0.2,,\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",1,::1,,\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",2,,,\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",1,,2026-02-29,\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",1,,,192.168.1.1/24\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",1,,,192.168.1.0/31\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",1,,,192.168.1.0/24;\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice," + aliceHash + ",1,,,\nalice," + aliceHash + ",0,,,\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\ndefault," + aliceHash + ",1,,,\n"),
		[]byte("username,password_hash,enabled,fixed_ip,expires_at,iroutes\nalice,badhash,1,,,\n"),
	}
	for i, bad := range badCSVs {
		if _, err := ParseUsersCSV(bytes.NewReader(bad)); err == nil {
			t.Errorf("badCSV[%d] expected error", i)
		}
	}

	// ValidateAccountsForStore management-level rejections
	storeBadCases := [][]Account{
		{
			{Username: "a", PasswordHash: aliceHash, Enabled: true, FixedIP: "10.8.0.2"},
			{Username: "b", PasswordHash: aliceHash, Enabled: true, FixedIP: "10.8.0.2"},
		},
		{
			{Username: "a", PasswordHash: aliceHash, Enabled: true, IRoutes: []string{"8.8.8.0/24"}},
		},
		{
			{Username: "a", PasswordHash: aliceHash, Enabled: true, IRoutes: []string{"192.168.10.0/24"}},
			{Username: "b", PasswordHash: aliceHash, Enabled: true, IRoutes: []string{"192.168.10.128/25"}},
		},
		{
			{Username: "a", PasswordHash: aliceHash, Enabled: true, ExpiresAt: "2026-02-30"},
		},
		{
			{Username: "a", PasswordHash: aliceHash, Enabled: true, FixedIP: " 10.8.0.2"},
		},
		{
			{Username: "a", PasswordHash: aliceHash, Enabled: true, IRoutes: []string{
				"10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24", "10.4.0.0/24",
				"10.5.0.0/24", "10.6.0.0/24", "10.7.0.0/24", "10.8.0.0/24",
				"10.9.0.0/24", "10.10.0.0/24", "10.11.0.0/24", "10.12.0.0/24",
				"10.13.0.0/24", "10.14.0.0/24", "10.15.0.0/24", "10.16.0.0/24",
				"10.17.0.0/24",
			}},
		},
	}
	for i, bad := range storeBadCases {
		if _, err := EncodeUsersCSV(bad); err == nil {
			t.Errorf("storeBadCases[%d] expected error", i)
		}
	}
}

func TestPoolLayoutAndSubnetMigration(t *testing.T) {
	t.Parallel()

	cases := []struct {
		cidr          string
		wantGW        string
		wantStaticMin string
		wantStaticMax string
		wantDynMin    string
		wantDynMax    string
		wantCap       int
	}{
		{"10.8.0.0/24", "10.8.0.1", "10.8.0.2", "10.8.0.99", "10.8.0.100", "10.8.0.254", 253},
		{"10.8.0.0/23", "10.8.0.1", "10.8.0.2", "10.8.0.127", "10.8.0.128", "10.8.1.254", 509},
		{"10.8.0.0/22", "10.8.0.1", "10.8.0.2", "10.8.0.255", "10.8.1.0", "10.8.3.254", 1021},
		{"10.8.0.0/16", "10.8.0.1", "10.8.0.2", "10.8.15.255", "10.8.16.0", "10.8.255.254", 65533},
		{"172.16.0.0", "172.16.0.1", "172.16.0.2", "172.16.0.99", "172.16.0.100", "172.16.0.254", 253},
	}
	for _, tc := range cases {
		layout, err := ComputePoolLayout(tc.cidr)
		if err != nil {
			t.Fatalf("ComputePoolLayout(%q) error: %v", tc.cidr, err)
		}
		if layout.Gateway.String() != tc.wantGW ||
			layout.StaticMin.String() != tc.wantStaticMin ||
			layout.StaticMax.String() != tc.wantStaticMax ||
			layout.DynamicMin.String() != tc.wantDynMin ||
			layout.DynamicMax.String() != tc.wantDynMax ||
			layout.TotalCapacity != tc.wantCap {
			t.Errorf("%s mismatch: %+v", tc.cidr, layout)
		}
	}

	for _, bad := range []string{"", "8.8.8.0/24", "10.8.0.1/24", "10.0.0.0/15", "10.8.0.0/25", "2001:db8::/64"} {
		if _, err := ParseRFC1918Subnet(bad); err == nil {
			t.Errorf("ParseRFC1918Subnet(%q) expected error", bad)
		}
	}

	accts := []Account{
		{Username: "u1", FixedIP: "10.8.0.2"},
		{Username: "u2", FixedIP: "10.8.0.50"},
		{Username: "u3", FixedIP: ""},
	}
	if _, err := ApplySubnetMigration(accts, "192.168.50.0/24", SubnetStrategyAbort, "10.8.0.0/24"); err == nil {
		t.Fatal("expected abort strategy to return error")
	}

	remapped, err := ApplySubnetMigration(accts, "192.168.50.0/24", SubnetStrategyRemapOffset, "")
	if err != nil {
		t.Fatalf("remap failed: %v", err)
	}
	if remapped[0].FixedIP != "192.168.50.2" || remapped[1].FixedIP != "192.168.50.50" || remapped[2].FixedIP != "" {
		t.Fatalf("unexpected remapped accounts: %+v", remapped)
	}

	cleared, err := ApplySubnetMigration(accts, "192.168.50.0/24", SubnetStrategyClear, "10.8.0.0/24")
	if err != nil {
		t.Fatalf("clear failed: %v", err)
	}
	if cleared[0].FixedIP != "" || cleared[1].FixedIP != "" {
		t.Fatalf("expected cleared fixed IPs, got %+v", cleared)
	}

	// Narrowing /22 -> /24 with high offset cannot remap
	wideAccts := []Account{{Username: "wide", FixedIP: "10.8.0.200"}}
	if _, err := ApplySubnetMigration(wideAccts, "192.168.50.0/24", SubnetStrategyRemapOffset, "10.8.0.0/22"); err == nil {
		t.Fatal("expected out-of-range offset remap failure")
	}
	if _, err := ApplySubnetMigration(accts, "192.168.50.0/24", SubnetChangeStrategy("unknown"), "10.8.0.0/24"); err == nil {
		t.Fatal("expected unknown strategy error")
	}
}

func TestValidationFunctions(t *testing.T) {
	t.Parallel()

	// Profile name
	if got, err := ValidateProfileName("  总部内网_01  "); err != nil || got != "总部内网_01" {
		t.Fatalf("ValidateProfileName unexpected: %q %v", got, err)
	}
	for _, bad := range []string{"", "server", "SERVER", "con.vpn", "-bad", "bad.", "bad space", strings.Repeat("a", 49)} {
		if _, err := ValidateProfileName(bad); err == nil {
			t.Errorf("ValidateProfileName(%q) expected error", bad)
		}
	}

	// Public host
	for _, ok := range []string{"203.0.113.10", "vpn.Corp-Example.com", "[2001:db8::1]", "2001:db8::2"} {
		if _, err := ValidatePublicHost(ok); err != nil {
			t.Errorf("ValidatePublicHost(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0.0.0.0", "127.0.0.1", "169.254.1.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fe80::1%eth0", "localhost", "a.localhost", "bad..host", "host.123", "bad host", "[not-v6]"} {
		if _, err := ValidatePublicHost(bad); err == nil {
			t.Errorf("ValidatePublicHost(%q) expected error", bad)
		}
	}

	// Bind IP
	if got, err := ValidateBindIP(" [2001:db8::1] "); err != nil || got != "2001:db8::1" {
		t.Fatalf("ValidateBindIP unexpected: %q %v", got, err)
	}
	if got, err := ValidateBindIP(""); err != nil || got != "" {
		t.Fatalf("ValidateBindIP empty unexpected: %q %v", got, err)
	}
	for _, bad := range []string{"0.0.0.0", "::", "224.0.0.1", "255.255.255.255", "fe80::1%1", "not-an-ip", "10.0.0.1\""} {
		if _, err := ValidateBindIP(bad); err == nil {
			t.Errorf("ValidateBindIP(%q) expected error", bad)
		}
	}

	// Push routes
	routes, err := ValidatePushRoutes([]string{"172.16.0.0/16, 192.168.10.5/32; 172.16.0.0/16"}, "10.8.0.0/24")
	if err != nil || !reflect.DeepEqual(routes, []string{"172.16.0.0/16", "192.168.10.5/32"}) {
		t.Fatalf("ValidatePushRoutes unexpected: %v %v", routes, err)
	}
	for _, bad := range [][]string{
		{"0.0.0.0/0"},
		{"127.0.0.0/8"},
		{"10.8.0.0/24"},
		{"10.0.0.0/7"},
		{"192.168.1.1/24"},
		{"192.168.1.0"},
	} {
		if _, err := ValidatePushRoutes(bad, "10.8.0.0/24"); err == nil {
			t.Errorf("ValidatePushRoutes(%v) expected error", bad)
		}
	}

	// DNS servers & domain
	dns, err := ValidateDNSServers([]string{"10.1.1.1, 223.5.5.5 10.1.1.1"})
	if err != nil || !reflect.DeepEqual(dns, []string{"10.1.1.1", "223.5.5.5"}) {
		t.Fatalf("ValidateDNSServers unexpected: %v %v", dns, err)
	}
	if _, err := ValidateDNSServers([]string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "10.0.0.1", "10.0.0.2"}); err == nil {
		t.Fatal("expected max 4 DNS error")
	}
	if _, err := ValidateDNSServers([]string{"127.0.0.1"}); err == nil {
		t.Fatal("expected loopback DNS error")
	}
	if dom, err := ValidateDNSDomain("Corp.Internal"); err != nil || dom != "corp.internal" {
		t.Fatalf("ValidateDNSDomain unexpected: %q %v", dom, err)
	}
	for _, bad := range []string{"localhost", "a.localhost", "bad_domain", "1.2.3.4", "2001:db8::1", strings.Repeat("a", 129)} {
		if _, err := ValidateDNSDomain(bad); err == nil {
			t.Errorf("ValidateDNSDomain(%q) expected error", bad)
		}
	}

	// Fixed IP & IRoutes
	existing := []Account{{Username: "other", FixedIP: "10.8.0.2", IRoutes: []string{"192.168.30.0/24"}}}
	if got, err := ValidateFixedIP("10.8.0.3", "alice", "10.8.0.0/24", existing); err != nil || got != "10.8.0.3" {
		t.Fatalf("ValidateFixedIP unexpected: %q %v", got, err)
	}
	for _, bad := range []string{"10.8.0.0", "10.8.0.1", "10.8.0.2", "10.8.0.100", "10.8.0.255", "192.168.1.2", "invalid"} {
		if _, err := ValidateFixedIP(bad, "alice", "10.8.0.0/24", existing); err == nil {
			t.Errorf("ValidateFixedIP(%q) expected error", bad)
		}
	}

	irs, err := ValidateIRoutes([]string{"192.168.20.0/24"}, "alice", "10.8.0.0/24", []string{"172.16.0.0/16"}, existing)
	if err != nil || !reflect.DeepEqual(irs, []string{"192.168.20.0/24"}) {
		t.Fatalf("ValidateIRoutes unexpected: %v %v", irs, err)
	}
	for _, bad := range [][]string{
		{"192.168.30.0/25"},                      // overlaps other
		{"172.16.1.0/24"},                        // overlaps push_routes
		{"10.8.0.0/24"},                          // overlaps vpn
		{"192.168.20.0/24", "192.168.20.128/25"}, // self-overlap
		{"8.8.8.0/24"},                           // public
	} {
		if _, err := ValidateIRoutes(bad, "alice", "10.8.0.0/24", []string{"172.16.0.0/16"}, existing); err == nil {
			t.Errorf("ValidateIRoutes(%v) expected error", bad)
		}
	}

	// ExpiresAt & FormatBytes & BuildFirewallCommands
	if got, err := ValidateExpiresAt(" 2028-02-29 "); err != nil || got != "2028-02-29" {
		t.Fatalf("ValidateExpiresAt leap year failed: %q %v", got, err)
	}
	if _, err := ValidateExpiresAt("2026-02-29"); err == nil {
		t.Fatal("expected non-leap date error")
	}
	if FormatBytes(0) != "0 B" || FormatBytes(512) != "512 B" || FormatBytes(2048) != "2.0 KB" || FormatBytes(5*1024*1024) != "5.0 MB" {
		t.Fatalf("unexpected FormatBytes outputs")
	}
	simpleFW := BuildFirewallCommands(DefaultServerNetworkConfig(), false)
	if strings.Contains(simpleFW, "IPEnableRouter") {
		t.Fatal("simple config should not include routing commands")
	}
	fullFW := BuildFirewallCommands(DefaultServerNetworkConfig(), true)
	if !strings.Contains(fullFW, "IPEnableRouter") || !strings.Contains(fullFW, "New-NetNat") {
		t.Fatal("iroute config should include forwarding and NAT commands")
	}
}

func TestServerConfigBijectiveCodec(t *testing.T) {
	t.Parallel()

	paths := samplePaths()
	cases := []struct {
		name           string
		cfg            ServerNetworkConfig
		iroutes        []string
		wantSubstrings []string
		forbidSubstrs  []string
	}{
		{
			name: "default_dco_udp",
			cfg:  DefaultServerNetworkConfig(),
			wantSubstrings: []string{
				"port 1194",
				"proto udp",
				"server 10.8.0.0 255.255.255.0 nopool",
				"ifconfig-pool 10.8.0.100 10.8.0.254 255.255.255.0",
				"dh none",
				"tls-groups X25519:secp256r1",
				"tls-version-min 1.3",
				"data-ciphers AES-256-GCM:AES-128-GCM",
				"auth-gen-token 86400 external-auth",
				"keepalive 10 30",
				"mssfix 1400",
				"max-clients 150",
				"verb 3",
			},
			forbidSubstrs: []string{"disable-dco", "client-to-client", "block-outside-dns"},
		},
		{
			name: "full_featured_udp_with_c2c_iroutes_dns",
			cfg: ServerNetworkConfig{
				Port:            4433,
				Proto:           ProtoUDP,
				BindIP:          "192.168.1.10",
				VPNNetwork:      "10.9.0.0/22",
				PushRoutes:      []string{"172.16.0.0/16", "192.168.88.10/32"},
				RedirectGateway: true,
				DNSServers:      []string{"10.1.1.53", "223.5.5.5"},
				DNSDomain:       "corp.internal",
				ClientToClient:  true,
				DuplicateCN:     true,
				MSSFix:          1360,
				MaxClients:      500,
				AuthTokenHours:  72,
				Verb:            4,
			},
			iroutes: []string{"192.168.20.0/24", "10.50.0.0/16"},
			wantSubstrings: []string{
				"local 192.168.1.10",
				"client-to-client",
				"duplicate-cn",
				"route 10.50.0.0 255.255.0.0",
				`push "route 10.50.0.0 255.255.0.0"`,
				"route 192.168.20.0 255.255.255.0",
				`push "route 172.16.0.0 255.255.0.0"`,
				`push "redirect-gateway def1"`,
				`push "block-outside-dns"`,
				`push "dhcp-option DNS 10.1.1.53"`,
				`push "dhcp-option DOMAIN corp.internal"`,
				"auth-gen-token 259200 external-auth",
				"mssfix 1360",
			},
			forbidSubstrs: []string{"disable-dco"},
		},
		{
			name: "ipv6_tcp_forces_zero_mssfix",
			cfg: ServerNetworkConfig{
				Port:           443,
				Proto:          ProtoTCP,
				BindIP:         "2001:db8::1",
				VPNNetwork:     "10.8.0.0/24",
				MSSFix:         1400, // forced to 0 for TCP
				MaxClients:     100,
				AuthTokenHours: 12,
				Verb:           2,
			},
			wantSubstrings: []string{
				"local 2001:db8::1",
				"proto tcp6-server",
				"auth-gen-token 43200 external-auth",
			},
			forbidSubstrs: []string{"mssfix", "explicit-exit-notify", "disable-dco"},
		},
		{
			name: "ipv6_udp_zero_mssfix",
			cfg: ServerNetworkConfig{
				Port:           1194,
				Proto:          ProtoUDP,
				BindIP:         "2001:db8::2",
				VPNNetwork:     "10.8.0.0/24",
				MSSFix:         0,
				MaxClients:     50,
				AuthTokenHours: 1,
				Verb:           1,
			},
			wantSubstrings: []string{"proto udp6"},
			forbidSubstrs:  []string{"mssfix"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rendered, err := BuildServerConfig(paths, tc.cfg, version.MgmtPort, tc.iroutes)
			if err != nil {
				t.Fatalf("BuildServerConfig failed: %v", err)
			}
			for _, sub := range tc.wantSubstrings {
				if !strings.Contains(rendered, sub) {
					t.Errorf("missing expected directive %q in:\n%s", sub, rendered)
				}
			}
			for _, forbid := range tc.forbidSubstrs {
				if strings.Contains(rendered, forbid) {
					t.Errorf("unexpected directive %q in:\n%s", forbid, rendered)
				}
			}

			parsed, err := ParseServerConfig(rendered)
			if err != nil {
				t.Fatalf("ParseServerConfig failed: %v", err)
			}

			wantCfg, _ := ValidateServerNetworkConfig(tc.cfg)
			if !reflect.DeepEqual(parsed.Network, wantCfg) {
				t.Fatalf("Network round-trip mismatch:\n got: %+v\nwant: %+v", parsed.Network, wantCfg)
			}
			if parsed.Paths != paths || parsed.MgmtHost != version.MgmtHost || parsed.MgmtPort != version.MgmtPort {
				t.Fatalf("Paths/Mgmt mismatch: %+v", parsed)
			}

			rerendered, err := BuildServerConfig(parsed.Paths, parsed.Network, parsed.MgmtPort, parsed.ClientIRoutes)
			if err != nil {
				t.Fatalf("re-render failed: %v", err)
			}
			if rerendered != rendered {
				t.Fatalf("non-bijective re-render:\ngot:\n%s\nwant:\n%s", rerendered, rendered)
			}
		})
	}

	// Drift and validation errors
	if _, err := ParseServerConfig(""); err == nil {
		t.Fatal("expected error for empty server.ovpn")
	}
	if _, err := ParseServerConfig(`port 1194` + "\n" + `ca "unclosed`); err == nil {
		t.Fatal("expected error for unclosed quote")
	}
	if _, err := ParseServerConfig("port 1194\nproto udp\n"); err == nil {
		t.Fatal("expected error for missing server directive")
	}
	if _, err := ParseServerConfig("port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nauth-gen-token 3601 external-auth\n"); err == nil {
		t.Fatal("expected error for non-hour auth-gen-token")
	}
	if _, err := ParseServerConfig("port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nkeepalive 10 60\n"); err != nil {
		t.Fatalf("ParseServerConfig should accept compatible keepalive 10 60 without false drift: %v", err)
	}
	if _, err := ParseServerConfig("port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nkeepalive 10 5\n"); err == nil {
		t.Fatal("expected error for invalid keepalive timeout <= interval")
	}
	if _, err := ParseServerConfig("port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nkeepalive 10\n"); err == nil {
		t.Fatal("expected error for truncated keepalive")
	}
	if _, err := ParseServerConfig("port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nclient-to-client\ndisable-dco\n"); err == nil {
		t.Fatal("expected ParseServerConfig to reject unsupported disable-dco directive")
	}
	c2cCfg := DefaultServerNetworkConfig()
	c2cCfg.ClientToClient = true
	winC2C := BuildFirewallCommands(c2cCfg, false)
	if !strings.Contains(winC2C, "IPEnableRouter") || !strings.Contains(winC2C, "EnterpriseVPN-ClientToClient") {
		t.Fatalf("Windows firewall commands missing client-to-client forwarding guidance:\n%s", winC2C)
	}
	linC2C := BuildLinuxFirewallCommands(c2cCfg, false)
	if !strings.Contains(linC2C, "net.ipv4.ip_forward=1") || !strings.Contains(linC2C, "iptables -I FORWARD -s 10.8.0.0/24 -d 10.8.0.0/24 -j ACCEPT") {
		t.Fatalf("Linux firewall commands missing client-to-client forwarding guidance:\n%s", linC2C)
	}
	badPaths := paths
	badPaths.CACert = `C:\bad"path\ca.crt`
	if _, err := BuildServerConfig(badPaths, DefaultServerNetworkConfig(), version.MgmtPort, nil); err == nil {
		t.Fatal("expected error for quote in path")
	}
	if _, err := BuildServerConfig(paths, DefaultServerNetworkConfig(), 1194, nil); err == nil {
		t.Fatal("expected error when mgmtPort equals service port")
	}
}

func TestCCDBijectiveAndStatusV3(t *testing.T) {
	t.Parallel()

	accts := []Account{
		{Username: "node_bj", Enabled: true, FixedIP: "10.8.0.10", ExpiresAt: "2099-12-31", IRoutes: []string{"192.168.20.0/24", "10.50.0.0/16"}},
		{Username: "node_disabled", Enabled: false, FixedIP: "10.8.0.11", IRoutes: []string{"192.168.30.0/24"}},
		{Username: "node_expired", Enabled: true, FixedIP: "10.8.0.12", ExpiresAt: "2020-01-01", IRoutes: []string{"192.168.40.0/24"}},
		{Username: "emp_dyn", Enabled: true},
	}
	ccdMap, err := BuildCCDMap(accts, "10.8.0.0/24")
	if err != nil {
		t.Fatalf("BuildCCDMap failed: %v", err)
	}
	if len(ccdMap) != 3 {
		t.Fatalf("expected 3 CCD files, got %d", len(ccdMap))
	}
	wantCCD := "ifconfig-push 10.8.0.10 255.255.255.0\niroute 192.168.20.0 255.255.255.0\niroute 10.50.0.0 255.255.0.0\n"
	if ccdMap["node_bj"] != wantCCD {
		t.Fatalf("CCD mismatch:\n got: %q\nwant: %q", ccdMap["node_bj"], wantCCD)
	}
	// CCD must reject gateway, network, broadcast, and dynamic-pool fixed IPs.
	for _, badIP := range []string{"10.8.0.0", "10.8.0.1", "10.8.0.100", "10.8.0.254", "10.8.0.255"} {
		if _, _, err := RenderCCDFile(Account{Username: "node_bad", FixedIP: badIP}, "10.8.0.0/24"); err == nil {
			t.Fatalf("RenderCCDFile must reject non-static-pool IP %s", badIP)
		}
	}
	refNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.Local)
	collectedActive := CollectActiveClientIRoutes(accts, refNow)
	if !reflect.DeepEqual(collectedActive, []string{"10.50.0.0/16", "192.168.20.0/24"}) {
		t.Fatalf("CollectActiveClientIRoutes mismatch (must exclude disabled & expired): %v", collectedActive)
	}
	collected := CollectClientIRoutes(accts)
	if !reflect.DeepEqual(collected, []string{"10.50.0.0/16", "192.168.20.0/24"}) {
		t.Fatalf("CollectClientIRoutes mismatch: %v", collected)
	}

	statusText := strings.Join([]string{
		"TITLE\tOpenVPN 2.7.10",
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher",
		"CLIENT_LIST\talice\tudp6:203.0.113.5:51234\t10.8.0.2\t\t1024\t2048\t2026-12-08 10:00:00\t1796724000\talice\t7\t0\tAES-256-GCM",
		"CLIENT_LIST\tUNDEF\tudp6:198.51.100.99:44123\t\t\t120\t240\t2026-12-08 10:03:00\t1796724180\tUNDEF\t8\t1\t[undef]",
		"CLIENT_LIST\t\ttcp4-server:198.51.100.100:44124\t\t\t0\t0\t2026-12-08 10:04:00\t1796724240\t\t9\t2\t[undef]",
		"CLIENT_LIST\tbob\t203.0.113.6:51235\t\t\t-5\tbad\t2026-12-08 10:05:00\t1796724300\tbob\t10\t3\tAES-256-GCM",
		"END",
	}, "\n")
	sessions := ParseStatusV3(statusText)
	if len(sessions) != 2 {
		t.Fatalf("expected 2 authenticated sessions (UNDEF/empty filtered), got %d: %+v", len(sessions), sessions)
	}
	if sessions[0].CN != "alice" || sessions[0].VirtualIP != "10.8.0.2" || sessions[0].BytesRx != 1024 || sessions[0].BytesTx != 2048 || sessions[0].ClientID != "7" {
		t.Fatalf("unexpected session[0]: %+v", sessions[0])
	}
	if sessions[1].CN != "bob" || sessions[1].VirtualIP != "-" || sessions[1].BytesRx != 0 || sessions[1].BytesTx != 0 || sessions[1].ClientID != "10" {
		t.Fatalf("unexpected session[1]: %+v", sessions[1])
	}

	// ApplySubnetMigration must validate strategy enum even when there are zero static IP conflicts.
	if _, err := ApplySubnetMigration([]Account{{Username: "dyn", Enabled: true}}, "10.9.0.0/24", SubnetChangeStrategy("bogus_strategy"), "10.8.0.0/24"); err == nil {
		t.Fatal("expected ApplySubnetMigration to reject invalid strategy even with zero conflicts")
	}
}

func TestClientOVPNAndOverlayCodec(t *testing.T) {
	t.Parallel()

	empOVPN, err := BuildClientOVPN("vpn.example.com", 1194, ProtoUDP, testCAPEM, testTAPEM)
	if err != nil {
		t.Fatalf("BuildClientOVPN UDP failed: %v", err)
	}
	if !strings.Contains(empOVPN, "auth-nocache") || !strings.Contains(empOVPN, "remote vpn.example.com 1194") || !strings.Contains(empOVPN, "connect-retry 2 10") {
		t.Fatalf("unexpected employee ovpn:\n%s", empOVPN)
	}

	v6TCP, err := BuildClientOVPN("2001:db8::1", 443, ProtoTCP, testCAPEM, testTAPEM)
	if err != nil {
		t.Fatalf("BuildClientOVPN IPv6 TCP failed: %v", err)
	}
	if !strings.Contains(v6TCP, "proto tcp6-client") || !strings.Contains(v6TCP, "auth-nocache") {
		t.Fatalf("unexpected IPv6 TCP ovpn:\n%s", v6TCP)
	}

	if _, err := BuildClientOVPN("vpn.example.com", 1194, ProtoUDP, testCAPEM+"\n</ca>", testTAPEM); err == nil {
		t.Fatal("expected inline PEM close-tag injection rejection")
	}

	// Self-contained executable PE overlay codec
	stub := []byte("MZ\x90\x00FAKE_PE_STUB_BINARY_CONTENT")
	profile := ClientOverlayProfile{
		ProfileName: "总部办公接入",
		ServerHost:  "vpn.Corp.Example.com",
		Port:        1194,
		Proto:       ProtoUDP,
		CACertPEM:   testCAPEM,
		TLSKeyPEM:   testTAPEM,
	}

	bundled, err := AppendOverlayToExecutable(stub, profile)
	if err != nil {
		t.Fatalf("AppendOverlayToExecutable failed: %v", err)
	}
	if !bytes.HasPrefix(bundled, stub) {
		t.Fatal("bundled binary must preserve stub prefix verbatim")
	}
	if _, err := ReadOverlayFromExecutable(stub); !errors.Is(err, ErrOverlayNotFound) {
		t.Fatalf("ReadOverlayFromExecutable(stub) must return ErrOverlayNotFound, got %v", err)
	}

	got, err := ReadOverlayFromExecutable(bundled)
	if err != nil {
		t.Fatalf("ReadOverlayFromExecutable failed: %v", err)
	}
	want := profile
	want.ServerHost = "vpn.corp.example.com"
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("overlay round-trip mismatch:\n got: %+v\nwant: %+v", *got, want)
	}

	ovpnFromOverlay, err := BuildClientOVPNFromOverlay(*got)
	if err != nil || !strings.Contains(ovpnFromOverlay, "remote vpn.corp.example.com 1194") {
		t.Fatalf("BuildClientOVPNFromOverlay failed: %v", err)
	}

	// Plain stub -> ErrOverlayNotFound
	if _, err := ReadOverlayFromExecutable(stub); !errors.Is(err, ErrOverlayNotFound) {
		t.Fatalf("expected ErrOverlayNotFound, got %v", err)
	}

	// Tampered payload byte -> ErrOverlayCorrupt
	tampered := append([]byte(nil), bundled...)
	tampered[len(stub)+5] ^= 0xff
	if _, err := ReadOverlayFromExecutable(tampered); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt on tampered payload, got %v", err)
	}

	// Tampered length exceeding MaxClientOverlayBytes -> ErrOverlayCorrupt
	badLen := append([]byte(nil), bundled...)
	lenPos := len(badLen) - overlayFooterBytes
	binary.LittleEndian.PutUint32(badLen[lenPos:lenPos+4], MaxClientOverlayBytes+1)
	if _, err := ReadOverlayFromExecutable(badLen); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt on oversized len, got %v", err)
	}

	// Re-signed JSON with unknown field -> ErrOverlayCorrupt
	forgedPayload := []byte(`{"profile_name":"corp","server_host":"vpn.example.com","port":1194,"proto":"udp","ca_cert_pem":"` + strings.ReplaceAll(testCAPEM, "\n", `\n`) + `","tls_key_pem":"` + strings.ReplaceAll(testTAPEM, "\n", `\n`) + `","extra":1}`)
	forgedSum := sha256.Sum256(forgedPayload)
	var forged bytes.Buffer
	forged.Write(stub)
	forged.Write(forgedPayload)
	var lb [4]byte
	binary.LittleEndian.PutUint32(lb[:], uint32(len(forgedPayload)))
	forged.Write(lb[:])
	forged.Write(forgedSum[:])
	forged.WriteString(ClientOverlayMagic)
	if _, err := ReadOverlayFromExecutable(forged.Bytes()); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt on unknown JSON field, got %v", err)
	}

	// Empty stub rejected
	if _, err := AppendOverlayToExecutable(nil, profile); err == nil {
		t.Fatal("expected error for empty stub")
	}
}

func TestDomainErrorTypesAndBoundaryBranches(t *testing.T) {
	t.Parallel()

	// Exercise Error() methods on all custom domain error types.
	errs := []error{
		newValidationError("f", "val"),
		newConfigDriftError("drift"),
		newAccountStoreError("store"),
		newPKIError("pki"),
		&OverlayError{Message: "ov", Cause: ErrOverlayCorrupt},
	}
	for _, e := range errs {
		if e.Error() == "" {
			t.Fatalf("empty Error() for %T", e)
		}
	}

	// PoolLayout convenience method and MaxClientsCap consistency (/24 => 253 clients and 253 cap).
	cfg := DefaultServerNetworkConfig()
	if layout, err := cfg.PoolLayout(); err != nil || layout.Gateway.String() != "10.8.0.1" || layout.TotalCapacity != 253 || layout.MaxClientsCap != 253 {
		t.Fatalf("ServerNetworkConfig.PoolLayout unexpected: %+v %v", layout, err)
	}

	// ValidateServerNetworkConfig all boundary rejections.
	badCfgs := []func(*ServerNetworkConfig){
		func(c *ServerNetworkConfig) { c.Port = 0 },
		func(c *ServerNetworkConfig) { c.Port = 65536 },
		func(c *ServerNetworkConfig) { c.Port = version.MgmtPort },
		func(c *ServerNetworkConfig) { c.Proto = "icmp" },
		func(c *ServerNetworkConfig) { c.VPNNetwork = "8.8.8.0/24" },
		func(c *ServerNetworkConfig) { c.BindIP = "0.0.0.0" },
		func(c *ServerNetworkConfig) { c.PushRoutes = []string{"0.0.0.0/0"} },
		func(c *ServerNetworkConfig) { c.DNSServers = []string{"127.0.0.1"} },
		func(c *ServerNetworkConfig) { c.DNSDomain = "localhost" },
		func(c *ServerNetworkConfig) { c.MSSFix = 1199 },
		func(c *ServerNetworkConfig) { c.MSSFix = 1473 },
		func(c *ServerNetworkConfig) { c.MaxClients = 0 },
		func(c *ServerNetworkConfig) { c.MaxClients = 500 },
		func(c *ServerNetworkConfig) { c.AuthTokenHours = 0 },
		func(c *ServerNetworkConfig) { c.AuthTokenHours = 169 },
		func(c *ServerNetworkConfig) { c.Verb = 0 },
		func(c *ServerNetworkConfig) { c.Verb = 5 },
	}
	for i, mutate := range badCfgs {
		c := DefaultServerNetworkConfig()
		mutate(&c)
		if _, err := ValidateServerNetworkConfig(c); err == nil {
			t.Errorf("badCfgs[%d] expected validation error", i)
		}
	}

	// ValidateUsername additional invalid forms.
	for _, u := range []string{"", strings.Repeat("a", 65), "Alice", "-a", "a.", "a$b", "server", "con", "com1.log", "lpt9"} {
		if err := ValidateUsername(u); err == nil {
			t.Errorf("ValidateUsername(%q) expected error", u)
		}
	}

	// ParseCredentials edge rejections.
	badCreds := [][]byte{
		[]byte(""),
		[]byte("onlyuser"),
		[]byte("alice\n"),
		[]byte("alice\npass\nextra"),
		[]byte("alice\rpass\n"),
		[]byte{0xff, 0xfe, '\n', 'a'},
		[]byte("alice\npass\x00word\n"),
		[]byte("alice\n" + strings.Repeat("a", MaxPasswordBytes+1) + "\n"),
		bytes.Repeat([]byte("a"), MaxCredFileBytes+1),
	}
	for i, raw := range badCreds {
		if _, _, err := ParseCredentials(bytes.NewReader(raw)); err == nil {
			t.Errorf("badCreds[%d] expected error", i)
		}
	}

	// ParsePasswordHash edge rejections.
	validDigest := strings.Repeat("cd", 32)
	badHashes := []string{
		"",
		"pbkdf2_sha512$600000$" + testSaltHex + "$" + validDigest,
		"pbkdf2_sha256$0600000$" + testSaltHex + "$" + validDigest,
		"pbkdf2_sha256$600a00$" + testSaltHex + "$" + validDigest,
		"pbkdf2_sha256$99999$" + testSaltHex + "$" + validDigest,
		"pbkdf2_sha256$5000001$" + testSaltHex + "$" + validDigest,
		"pbkdf2_sha256$600000$abcd$" + validDigest,
		"pbkdf2_sha256$600000$" + testSaltHex + "$abcd",
	}
	for _, h := range badHashes {
		if _, err := ParsePasswordHash(h); err == nil {
			t.Errorf("ParsePasswordHash(%q) expected error", h)
		}
	}

	// HashPassword with 0 iterations uses default; invalid password rejected.
	if _, err := HashPassword("short", 0); err == nil {
		t.Fatal("expected HashPassword to reject short password")
	}

	// Client bundle & overlay validation error paths.
	if _, err := BuildClientOVPN("127.0.0.1", 1194, ProtoUDP, testCAPEM, testTAPEM); err == nil {
		t.Fatal("expected loopback host error")
	}
	if _, err := BuildClientOVPN("vpn.example.com", 0, ProtoUDP, testCAPEM, testTAPEM); err == nil {
		t.Fatal("expected port 0 error")
	}
	if _, err := BuildClientOVPN("vpn.example.com", 1194, "bad", testCAPEM, testTAPEM); err == nil {
		t.Fatal("expected invalid proto error")
	}
	if _, err := BuildClientOVPN("vpn.example.com", 1194, ProtoUDP, "not-pem", testTAPEM); err == nil {
		t.Fatal("expected invalid CA PEM error")
	}
	if _, err := BuildClientOVPN("vpn.example.com", 1194, ProtoUDP, testCAPEM, "not-pem"); err == nil {
		t.Fatal("expected invalid TA PEM error")
	}
	if v6UDP, err := BuildClientOVPN("2001:db8::1", 1194, ProtoUDP, testCAPEM, testTAPEM); err != nil || !strings.Contains(v6UDP, "proto udp6") {
		t.Fatalf("expected IPv6 UDP ovpn to succeed: %v", err)
	}

	badProfiles := []ClientOverlayProfile{
		{ProfileName: "server", ServerHost: "vpn.example.com", Port: 1194, Proto: ProtoUDP, CACertPEM: testCAPEM, TLSKeyPEM: testTAPEM},
		{ProfileName: "corp", ServerHost: "localhost", Port: 1194, Proto: ProtoUDP, CACertPEM: testCAPEM, TLSKeyPEM: testTAPEM},
		{ProfileName: "corp", ServerHost: "vpn.example.com", Port: 70000, Proto: ProtoUDP, CACertPEM: testCAPEM, TLSKeyPEM: testTAPEM},
		{ProfileName: "corp", ServerHost: "vpn.example.com", Port: 1194, Proto: "bad", CACertPEM: testCAPEM, TLSKeyPEM: testTAPEM},
		{ProfileName: "corp", ServerHost: "vpn.example.com", Port: 1194, Proto: ProtoUDP, CACertPEM: "bad", TLSKeyPEM: testTAPEM},
		{ProfileName: "corp", ServerHost: "vpn.example.com", Port: 1194, Proto: ProtoUDP, CACertPEM: testCAPEM, TLSKeyPEM: "bad"},
	}
	for i, bp := range badProfiles {
		if _, err := BuildClientOVPNFromOverlay(bp); err == nil {
			t.Errorf("badProfiles[%d] expected validation error", i)
		}
	}

	// CCD & server config error branches.
	if _, _, err := RenderCCDFile(Account{Username: "Bad", FixedIP: "10.8.0.2"}, "10.8.0.0/24"); err == nil {
		t.Fatal("expected CCD invalid username error")
	}
	if _, _, err := RenderCCDFile(Account{Username: "alice", FixedIP: "192.168.1.2"}, "10.8.0.0/24"); err == nil {
		t.Fatal("expected CCD out-of-subnet IP error")
	}
	if _, _, err := RenderCCDFile(Account{Username: "alice", IRoutes: []string{"10.8.0.0/24"}}, "10.8.0.0/24"); err == nil {
		t.Fatal("expected CCD overlapping iroute error")
	}
	if _, _, err := RenderCCDFile(Account{Username: "alice", IRoutes: []string{"8.8.8.0/24"}}, "10.8.0.0/24"); err == nil {
		t.Fatal("expected CCD public iroute error")
	}

	// ParseServerConfig invalid & dangerous directives.
	for _, badOvpn := range []string{
		"port abc\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\n",
		"port 1194\nproto sctp\nserver 10.8.0.0 255.255.255.0 nopool\n",
		"port 1194\nproto udp\nserver 10.8.0.1 255.255.255.0 nopool\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nmssfix bad\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nmax-clients bad\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nauth-gen-token bad\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nverb bad\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nmanagement 127.0.0.1 bad\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nroute 8.8.8.0 255.255.255.0\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\npush \"route 192.168.1.1 255.255.255.0\"\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nplugin /evil.so\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nup /evil.sh\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\nscript-security 3\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\ndata-ciphers BF-CBC\n",
		"port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\ntls-version-min 1.2\n",
	} {
		if _, err := ParseServerConfig(badOvpn); err == nil {
			t.Errorf("ParseServerConfig(%q) expected error", badOvpn)
		}
	}

	// BuildServerConfig invalid client iroutes.
	paths := samplePaths()
	for _, badIR := range [][]string{{"192.168.1.0"}, {"192.168.1.1/24"}, {"192.168.1.0/31"}, {"8.8.8.0/24"}, {"10.8.0.0/24"}} {
		if _, err := BuildServerConfig(paths, DefaultServerNetworkConfig(), version.MgmtPort, badIR); err == nil {
			t.Errorf("BuildServerConfig badIR=%v expected error", badIR)
		}
	}
	cfgWithPush := DefaultServerNetworkConfig()
	cfgWithPush.PushRoutes = []string{"172.16.0.0/16"}
	if _, err := BuildServerConfig(paths, cfgWithPush, version.MgmtPort, []string{"172.16.10.0/24"}); err == nil {
		t.Fatal("expected error when client iroute overlaps push_routes")
	}
}

func TestClientProfileLoaderPriorityAndFailClosed(t *testing.T) {
	t.Parallel()

	fakeBin := []byte("\x7fELFFAKE_CLIENT_BINARY_0123456789")
	profile := ClientOverlayProfile{
		ProfileName: "总部办公接入",
		ServerHost:  "vpn.Corp.Example.com",
		Port:        1194,
		Proto:       ProtoUDP,
		CACertPEM:   testCAPEM,
		TLSKeyPEM:   testTAPEM,
	}
	profileBytes, err := EncodeClientProfileFile(profile)
	if err != nil {
		t.Fatalf("EncodeClientProfileFile failed: %v", err)
	}

	withOverlay, err := AppendOverlayToExecutable([]byte("MZstub"), profile)
	if err != nil {
		t.Fatal(err)
	}
	gotOverlay, src, err := LoadClientProfile(withOverlay, "/opt/enterprise-vpn", func(string) ([]byte, error) {
		return nil, errors.New("should not read external files when overlay exists")
	})
	if err != nil || src != ProfileSourceOverlay || gotOverlay.ProfileName != "总部办公接入" {
		t.Fatalf("expected ProfileSourceOverlay, got src=%q err=%v", src, err)
	}

	badOverlay := append([]byte(nil), withOverlay...)
	badOverlay[len("MZstub")+2] ^= 0xff
	if _, _, err := LoadClientProfile(badOverlay, "/opt/enterprise-vpn", func(string) ([]byte, error) {
		return profileBytes, nil
	}); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("corrupt overlay must fail closed with ErrOverlayCorrupt, got %v", err)
	}

	exeDir := filepath.Join("opt", "enterprise-vpn")
	sidecarPath := filepath.Join(exeDir, ClientProfileFilename)
	fsMap := map[string][]byte{
		sidecarPath: profileBytes,
	}
	readMock := func(p string) ([]byte, error) {
		if data, ok := fsMap[p]; ok {
			return data, nil
		}
		return nil, fs.ErrNotExist
	}
	gotSidecar, src, err := LoadClientProfile(fakeBin, exeDir, readMock)
	if err != nil || src != ProfileSourceSidecar || gotSidecar.Port != 1194 {
		t.Fatalf("expected ProfileSourceSidecar, got src=%q prof=%+v err=%v", src, gotSidecar, err)
	}

	delete(fsMap, sidecarPath)
	if _, _, err := LoadClientProfile(fakeBin, exeDir, readMock); !errors.Is(err, ErrOverlayNotFound) {
		t.Fatalf("expected ErrOverlayNotFound, got %v", err)
	}

	fsMap[sidecarPath] = []byte(`{"profile_name":"bad"}`)
	if _, _, err := LoadClientProfile(fakeBin, exeDir, readMock); !errors.Is(err, ErrOverlayCorrupt) {
		t.Fatalf("expected ErrOverlayCorrupt on invalid client.profile, got %v", err)
	}

	if cands := ResolveClientProfileCandidates(""); !reflect.DeepEqual(cands, []string{ClientProfileFilename}) {
		t.Fatalf("ResolveClientProfileCandidates('') = %v", cands)
	}
}

func TestClientOverlayProfileOptionalServerHost(t *testing.T) {
	t.Parallel()

	prof := ClientOverlayProfile{
		ProfileName: "corp-no-host",
		ServerHost:  "",
		Port:        1194,
		Proto:       ProtoUDP,
		CACertPEM:   testCAPEM,
		TLSKeyPEM:   testTAPEM,
	}
	validated, err := ValidateClientOverlayProfile(prof)
	if err != nil {
		t.Fatalf("ValidateClientOverlayProfile(empty host) failed: %v", err)
	}
	if validated.ServerHost != "" {
		t.Fatalf("expected empty ServerHost, got %q", validated.ServerHost)
	}

	wrapped, err := AppendOverlayToExecutable([]byte("\x7fELFstub"), prof)
	if err != nil {
		t.Fatalf("AppendOverlayToExecutable(empty host) failed: %v", err)
	}
	decoded, err := ReadOverlayFromExecutable(wrapped)
	if err != nil {
		t.Fatalf("ReadOverlayFromExecutable(empty host) failed: %v", err)
	}
	if decoded.ServerHost != "" || decoded.ProfileName != "corp-no-host" || decoded.Port != 1194 {
		t.Fatalf("decoded overlay mismatch: %+v", decoded)
	}

	if _, err := BuildClientOVPNFromOverlay(prof); err == nil {
		t.Fatal("BuildClientOVPNFromOverlay(empty host) expected validation error")
	}
}

func TestParseStatusV3EmptyReturnsNonNilSlice(t *testing.T) {
	t.Parallel()

	emptyStatus := strings.Join([]string{
		"TITLE\tOpenVPN 2.7.10",
		"HEADER\tCLIENT_LIST\tCommon Name\tReal Address\tVirtual Address\tVirtual IPv6 Address\tBytes Received\tBytes Sent\tConnected Since\tConnected Since (time_t)\tUsername\tClient ID\tPeer ID\tData Channel Cipher",
		"CLIENT_LIST\tUNDEF\tudp6:198.51.100.30:51111\t\t\t0\t0\t2026-12-08 12:00:00\t1796731200\tUNDEF\t1\t0\tAES-256-GCM",
		"END",
	}, "\n")
	sessions := ParseStatusV3(emptyStatus)
	if sessions == nil || len(sessions) != 0 {
		t.Fatalf("ParseStatusV3(empty) must return non-nil empty slice, got %#v", sessions)
	}
}

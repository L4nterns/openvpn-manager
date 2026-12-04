package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func makeTestHash(password string, iterations int, saltHex string) string {
	salt, err := hex.DecodeString(saltHex)
	if err != nil {
		panic(err)
	}
	dk := pbkdf2SHA256([]byte(password), salt, iterations, keyLength)
	return fmt.Sprintf("%s$%d$%s$%s", hashAlgorithm, iterations, saltHex, hex.EncodeToString(dk))
}

const sampleSaltHex = "00112233445566778899aabbccddeeff"

func TestPBKDF2SHA256_RFC6070AndEdgeVectors(t *testing.T) {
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
			name:       "rfc6070_iter_1",
			password:   []byte("password"),
			salt:       []byte("salt"),
			iterations: 1,
			dkLen:      32,
			wantHex:    "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b",
		},
		{
			name:       "rfc6070_iter_2",
			password:   []byte("password"),
			salt:       []byte("salt"),
			iterations: 2,
			dkLen:      32,
			wantHex:    "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43",
		},
		{
			name:       "rfc6070_iter_4096",
			password:   []byte("password"),
			salt:       []byte("salt"),
			iterations: 4096,
			dkLen:      32,
			wantHex:    "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a",
		},
		{
			name:       "rfc6070_multiblock_dklen_40",
			password:   []byte("passwordPASSWORDpassword"),
			salt:       []byte("saltSALTsaltSALTsaltSALTsaltSALTsalt"),
			iterations: 4096,
			dkLen:      40,
			wantHex:    "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9",
		},
		{
			name:       "rfc6070_embedded_nul",
			password:   []byte("pass\x00word"),
			salt:       []byte("sa\x00lt"),
			iterations: 4096,
			dkLen:      16,
			wantHex:    "89b69d0516f829893c696226650a8687",
		},
		{
			name:       "password_longer_than_sha256_block_80B",
			password:   bytes.Repeat([]byte("a"), 80),
			salt:       bytes.Repeat([]byte("b"), 32),
			iterations: 1024,
			dkLen:      64,
			wantHex:    "a6b8f2a7940b174c7a82f73b8eb02d9f1dace63333e7361e5c0d0c3107ed909674e70fd9b18c4033d702bda95b460375d68ee7652b0d5ad84a0f408961079ec0",
		},
	}

	for _, tc := range vectors {
		t.Run(tc.name, func(t *testing.T) {
			got := hex.EncodeToString(pbkdf2SHA256(tc.password, tc.salt, tc.iterations, tc.dkLen))
			if got != tc.wantHex {
				t.Fatalf("pbkdf2SHA256 mismatch:\n got: %s\nwant: %s", got, tc.wantHex)
			}
		})
	}

	if got := pbkdf2SHA256([]byte("password"), []byte("salt"), 0, 32); got != nil {
		t.Fatalf("expected nil for iterations=0, got %x", got)
	}
	if got := pbkdf2SHA256([]byte("password"), []byte("salt"), 1, 0); got != nil {
		t.Fatalf("expected nil for dkLen=0, got %x", got)
	}
}

func TestValidateUsername(t *testing.T) {
	t.Parallel()

	valid := []string{
		"a",
		"0",
		"zhangsan",
		"node_01.hk-prod",
		"user-1_",
		"config",
		"console",
		"default1",
		"server01",
		"client.node1",
		"com10",
		"lpt0",
		"a" + strings.Repeat("b", 63),
	}
	for _, u := range valid {
		if err := validateUsername(u); err != nil {
			t.Errorf("validateUsername(%q) unexpected error: %v", u, err)
		}
	}

	invalid := []string{
		"",
		"a" + strings.Repeat("b", 64), // 65 chars
		"Alice",
		"ZHANGSAN",
		" zhangsan",
		"zhangsan ",
		"\tzhangsan",
		"\ufeffzhangsan",
		".alice",
		"_alice",
		"-alice",
		"alice.",
		"alice@corp.local",
		"../server.ovpn",
		"..\\server.ovpn",
		"a/b",
		"a\\b",
		"张三",
		// OpenVPN reserved names
		"default",
		"undef",
		"server",
		"ca",
		"client",
		"all",
		// Windows device names and dotted stems
		"con",
		"con.txt",
		"con.a.b",
		"prn",
		"prn.ovpn",
		"aux",
		"aux.json",
		"nul",
		"nul.cfg",
		"com1",
		"com5.log",
		"com9",
		"lpt1",
		"lpt4.bak",
		"lpt9",
	}
	for _, u := range invalid {
		if err := validateUsername(u); err == nil {
			t.Errorf("validateUsername(%q) expected error, got nil", u)
		}
	}
}

func TestParseCredentials(t *testing.T) {
	t.Parallel()

	t.Run("valid_lf_no_trailing_newline", func(t *testing.T) {
		u, p, err := parseCredentials(strings.NewReader("zhangsan\nCorrectHorse!2026"))
		if err != nil || u != "zhangsan" || p != "CorrectHorse!2026" {
			t.Fatalf("unexpected result: u=%q p=%q err=%v", u, p, err)
		}
	})

	t.Run("valid_crlf_with_trailing_newline", func(t *testing.T) {
		u, p, err := parseCredentials(strings.NewReader("node_01\r\nPassphrase电池€123\r\n"))
		if err != nil || u != "node_01" || p != "Passphrase电池€123" {
			t.Fatalf("unexpected result: u=%q p=%q err=%v", u, p, err)
		}
	})

	t.Run("valid_max_password_1024_bytes", func(t *testing.T) {
		pw := strings.Repeat("x", 1024)
		_, gotPW, err := parseCredentials(strings.NewReader("zhangsan\n" + pw + "\n"))
		if err != nil || gotPW != pw {
			t.Fatalf("expected 1024B password accepted, err=%v", err)
		}
	})

	rejectedCases := []struct {
		name string
		raw  []byte
	}{
		{"empty_file", []byte("")},
		{"single_line_no_newline", []byte("zhangsan")},
		{"single_line_empty_password", []byte("zhangsan\n")},
		{"single_line_crlf_empty_password", []byte("zhangsan\r\n")},
		{"three_non_empty_lines", []byte("zhangsan\nPass12345678\nextra")},
		{"three_lines_with_trailing_space", []byte("zhangsan\nPass12345678\n ")},
		{"four_lines_double_trailing_newline", []byte("zhangsan\nPass12345678\n\n")},
		{"exceeds_4096_bytes", append([]byte("zhangsan\n"), bytes.Repeat([]byte("a"), 4090)...)},
		{"exact_4097_bytes", bytes.Repeat([]byte("a"), 4097)},
		{"invalid_utf8", []byte("zhangsan\n\xff\xfePass1234\n")},
		{"bare_cr_separator", []byte("zhangsan\rPass12345678\n")},
		{"bare_cr_before_crlf_username", []byte("zhangsan\r\r\nPass12345678\r\n")},
		{"bare_cr_inside_password", []byte("zhangsan\r\nPass1234\r5678\r\n")},
		{"leading_space_username", []byte(" zhangsan\nPass12345678\n")},
		{"trailing_space_username", []byte("zhangsan \nPass12345678\n")},
		{"leading_tab_username", []byte("\tzhangsan\nPass12345678\n")},
		{"utf8_bom_username", []byte("\ufeffzhangsan\nPass12345678\n")},
		{"uppercase_username", []byte("Zhangsan\nPass12345678\n")},
		{"reserved_default_username", []byte("default\nPass12345678\n")},
		{"reserved_undef_username", []byte("undef\nPass12345678\n")},
		{"reserved_con_dot_txt_username", []byte("con.txt\nPass12345678\n")},
		{"password_exceeds_1024_bytes", []byte("zhangsan\n" + strings.Repeat("x", 1025) + "\n")},
		{"password_ascii_nul", []byte("zhangsan\nPass\x0012345678\n")},
		{"password_ascii_tab", []byte("zhangsan\nPass\t12345678\n")},
		{"password_ascii_del_0x7f", []byte("zhangsan\nPass\x7f12345678\n")},
		{"password_unicode_c1_0x80", []byte("zhangsan\nPass\u008012345678\n")},
		{"password_unicode_nel_0x85", []byte("zhangsan\nPass\u008512345678\n")},
		{"password_unicode_c1_0x9f", []byte("zhangsan\nPass\u009f12345678\n")},
		{"password_unicode_line_sep_u2028", []byte("zhangsan\nPass\u202812345678\n")},
		{"password_unicode_para_sep_u2029", []byte("zhangsan\nPass\u202912345678\n")},
	}

	for _, tc := range rejectedCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseCredentials(bytes.NewReader(tc.raw)); err == nil {
				t.Fatalf("expected parseCredentials to reject %s", tc.name)
			}
		})
	}
}

func TestParsePasswordHash(t *testing.T) {
	t.Parallel()

	validHash := makeTestHash("StrongPass!123", 100_000, sampleSaltHex)
	if _, err := parsePasswordHash(validHash); err != nil {
		t.Fatalf("expected valid hash accepted, got %v", err)
	}
	salt64 := strings.Repeat("ab", 64)
	validMaxSalt := makeTestHash("StrongPass!123", 5_000_000, salt64)
	if _, err := parsePasswordHash(validMaxSalt); err != nil {
		t.Fatalf("expected 64B salt & 5M iterations accepted, got %v", err)
	}

	validDigestHex := strings.Repeat("cd", 32)
	invalidHashes := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"legacy_sha256_hex", validDigestHex},
		{"wrong_algo", "pbkdf2_sha512$600000$" + sampleSaltHex + "$" + validDigestHex},
		{"too_few_parts", "pbkdf2_sha256$600000$" + sampleSaltHex},
		{"too_many_parts", "pbkdf2_sha256$600000$" + sampleSaltHex + "$" + validDigestHex + "$extra"},
		{"iter_below_min", "pbkdf2_sha256$99999$" + sampleSaltHex + "$" + validDigestHex},
		{"iter_above_max", "pbkdf2_sha256$5000001$" + sampleSaltHex + "$" + validDigestHex},
		{"iter_plus_sign", "pbkdf2_sha256$+600000$" + sampleSaltHex + "$" + validDigestHex},
		{"iter_minus_sign", "pbkdf2_sha256$-600000$" + sampleSaltHex + "$" + validDigestHex},
		{"iter_leading_zero", "pbkdf2_sha256$0600000$" + sampleSaltHex + "$" + validDigestHex},
		{"iter_with_space", "pbkdf2_sha256$ 600000$" + sampleSaltHex + "$" + validDigestHex},
		{"salt_empty", "pbkdf2_sha256$600000$$" + validDigestHex},
		{"salt_15_bytes_short", "pbkdf2_sha256$600000$" + strings.Repeat("aa", 15) + "$" + validDigestHex},
		{"salt_65_bytes_long", "pbkdf2_sha256$600000$" + strings.Repeat("aa", 65) + "$" + validDigestHex},
		{"salt_non_hex", "pbkdf2_sha256$600000$" + strings.Repeat("zz", 16) + "$" + validDigestHex},
		{"salt_with_space", "pbkdf2_sha256$600000$" + "0011223344556677 8899aabbccddeeff" + "$" + validDigestHex},
		{"digest_31_bytes", "pbkdf2_sha256$600000$" + sampleSaltHex + "$" + strings.Repeat("cd", 31)},
		{"digest_33_bytes", "pbkdf2_sha256$600000$" + sampleSaltHex + "$" + strings.Repeat("cd", 33)},
		{"digest_non_hex", "pbkdf2_sha256$600000$" + sampleSaltHex + "$" + strings.Repeat("gg", 32)},
	}

	for _, tc := range invalidHashes {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parsePasswordHash(tc.raw); err == nil {
				t.Fatalf("expected parsePasswordHash(%q) to fail", tc.raw)
			}
		})
	}
}

const csvHeader6 = "username,password_hash,enabled,fixed_ip,expires_at,iroutes"

func TestLoadUsers_SchemaValidation(t *testing.T) {
	t.Parallel()

	validHash := makeTestHash("CorrectPass!123", 100_000, sampleSaltHex)

	t.Run("empty_file_returns_empty_slice", func(t *testing.T) {
		users, err := loadUsers(bytes.NewReader(nil))
		if err != nil || len(users) != 0 {
			t.Fatalf("expected empty slice and nil error, got len=%d err=%v", len(users), err)
		}
	})

	t.Run("header_only_returns_empty_slice", func(t *testing.T) {
		users, err := loadUsers(strings.NewReader(csvHeader6 + "\n"))
		if err != nil || len(users) != 0 {
			t.Fatalf("expected empty slice and nil error, got len=%d err=%v", len(users), err)
		}
	})

	t.Run("valid_rows_with_fixed_ip_expires_at_and_iroutes", func(t *testing.T) {
		csvText := strings.Join([]string{
			csvHeader6,
			"zhangsan," + validHash + ",1,10.8.0.2,2026-12-31,192.168.20.0/24",
			"lisi," + validHash + ",0,,,",
			"node_hq," + validHash + ",1,10.8.0.10,2028-02-29,192.168.10.0/24;10.20.0.0/16;172.16.1.0/30;10.0.0.0/8",
		}, "\r\n") + "\r\n"
		users, err := loadUsers(strings.NewReader(csvText))
		if err != nil || len(users) != 3 {
			t.Fatalf("unexpected error=%v len=%d", err, len(users))
		}
		if !users[0].enabled || users[0].fixedIP != "10.8.0.2" || users[0].expiresAt != "2026-12-31" ||
			!reflect.DeepEqual(users[0].iroutes, []string{"192.168.20.0/24"}) {
			t.Fatalf("unexpected row 0: %+v", users[0])
		}
		if users[1].enabled || users[1].fixedIP != "" || users[1].expiresAt != "" || len(users[1].iroutes) != 0 {
			t.Fatalf("unexpected row 1: %+v", users[1])
		}
		wantIRoutes := []string{"192.168.10.0/24", "10.20.0.0/16", "172.16.1.0/30", "10.0.0.0/8"}
		if !users[2].enabled || users[2].expiresAt != "2028-02-29" || !reflect.DeepEqual(users[2].iroutes, wantIRoutes) {
			t.Fatalf("unexpected row 2: %+v", users[2])
		}
	})

	invalidCSVs := []struct {
		name string
		raw  []byte
	}{
		{"utf8_bom_rejected", []byte("\xef\xbb\xbf" + csvHeader6 + "\n")},
		{"newline_only_non_empty", []byte("\n")},
		{"legacy_four_column_header_only", []byte("username,password_hash,enabled,fixed_ip\n")},
		{"legacy_four_column_with_rows", []byte("username,password_hash,enabled,fixed_ip\nzhangsan," + validHash + ",1,10.8.0.2\n")},
		{"legacy_password_sha256_header", []byte("username,password_sha256,enabled,fixed_ip,expires_at,iroutes\nzhangsan," + validHash + ",1,,,\n")},
		{"legacy_three_columns", []byte("username,password_hash,enabled\nzhangsan," + validHash + ",1\n")},
		{"five_columns", []byte("username,password_hash,enabled,fixed_ip,expires_at\nzhangsan," + validHash + ",1,,\n")},
		{"seven_columns", []byte(csvHeader6 + ",extra\nzhangsan," + validHash + ",1,,,,x\n")},
		{"header_with_leading_space", []byte(" " + csvHeader6 + "\n")},
		{"header_wrong_fifth_col", []byte("username,password_hash,enabled,fixed_ip,expire_date,iroutes\n")},
		{"header_wrong_sixth_col", []byte("username,password_hash,enabled,fixed_ip,expires_at,routes\n")},
		{"reordered_header", []byte("username,password_hash,enabled,fixed_ip,iroutes,expires_at\nzhangsan," + validHash + ",1,,,\n")},
		{"row_column_mismatch", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,10.8.0.2\n")},
		{"duplicate_username", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,\nzhangsan," + validHash + ",0,,,\n")},
		{"invalid_username_uppercase", []byte(csvHeader6 + "\nZhangsan," + validHash + ",1,,,\n")},
		{"invalid_username_space", []byte(csvHeader6 + "\n zhangsan," + validHash + ",1,,,\n")},
		{"invalid_username_reserved_default", []byte(csvHeader6 + "\ndefault," + validHash + ",1,,,\n")},
		{"invalid_username_traversal", []byte(csvHeader6 + "\n../server.ovpn," + validHash + ",1,,,\n")},
		{"enabled_empty", []byte(csvHeader6 + "\nzhangsan," + validHash + ",,,,\n")},
		{"enabled_true_word", []byte(csvHeader6 + "\nzhangsan," + validHash + ",true,,,\n")},
		{"enabled_two", []byte(csvHeader6 + "\nzhangsan," + validHash + ",2,,,\n")},
		{"enabled_spaced", []byte(csvHeader6 + "\nzhangsan," + validHash + ", 1,,,\n")},
		{"corrupted_hash_in_second_row", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,\nlisi,corrupted_hash,1,,,\n")},
		{"fixed_ip_ipv6", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,::1,,\n")},
		{"fixed_ip_v4_mapped_v6", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,::ffff:10.8.0.2,,\n")},
		{"fixed_ip_cidr", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,10.8.0.2/24,,\n")},
		{"fixed_ip_malformed", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,999.8.0.2,,\n")},
		// Invalid expires_at cases (fail-closed)
		{"expires_at_nonexistent_feb_30", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-02-30,\n")},
		{"expires_at_non_leap_feb_29", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-02-29,\n")},
		{"expires_at_april_31", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-04-31,\n")},
		{"expires_at_month_13", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-13-01,\n")},
		{"expires_at_year_zero", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,0000-01-01,\n")},
		{"expires_at_slash_separator", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026/12/31,\n")},
		{"expires_at_unpadded_month_day", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-1-1,\n")},
		{"expires_at_leading_space", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,, 2026-12-31,\n")},
		{"expires_at_trailing_space", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-12-31 ,\n")},
		{"expires_at_10char_with_space", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-12-3 ,\n")},
		{"expires_at_negative_year_10char", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,-026-12-31,\n")},
		{"expires_at_corrupt_in_second_row", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,2026-12-31,\nlisi," + validHash + ",1,,2026-02-30,\n")},
		// Invalid iroutes cases (fail-closed)
		{"iroutes_host_bits_not_zeroed", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.20.1/24\n")},
		{"iroutes_ipv6_prefix", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,2001:db8::/32\n")},
		{"iroutes_v4_mapped_v6_prefix", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,::ffff:192.168.1.0/120\n")},
		{"iroutes_slash_32", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.20.0/32\n")},
		{"iroutes_slash_31", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.20.0/31\n")},
		{"iroutes_slash_7_too_wide", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,10.0.0.0/7\n")},
		{"iroutes_slash_0_default_route", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,0.0.0.0/0\n")},
		{"iroutes_trailing_semicolon", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.1.0/24;\n")},
		{"iroutes_leading_semicolon", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,;192.168.1.0/24\n")},
		{"iroutes_double_semicolon", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.1.0/24;;10.10.0.0/16\n")},
		{"iroutes_only_semicolon", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,;\n")},
		{"iroutes_leading_space", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,, 192.168.1.0/24\n")},
		{"iroutes_trailing_space", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.1.0/24 \n")},
		{"iroutes_space_after_semicolon", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.1.0/24; 10.10.0.0/16\n")},
		{"iroutes_tab_inside", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.1.0/24;\t10.10.0.0/16\n")},
		{"iroutes_comma_separator", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,\"192.168.1.0/24,10.10.0.0/16\"\n")},
		{"iroutes_missing_prefix_len", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.1.0\n")},
		{"iroutes_corrupt_in_second_row", []byte(csvHeader6 + "\nzhangsan," + validHash + ",1,,,192.168.20.0/24\nlisi," + validHash + ",1,,,192.168.20.1/24\n")},
		{"bare_cr_in_csv", []byte(csvHeader6 + "\rzhangsan," + validHash + ",1,,,\r")},
		{"invalid_utf8_in_csv", []byte(csvHeader6 + "\n\xff\xfe," + validHash + ",1,,,\n")},
		{"exceeds_4mb_limit", bytes.Repeat([]byte("a"), maxUsersCSVBytes+1)},
	}

	for _, tc := range invalidCSVs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadUsers(bytes.NewReader(tc.raw)); err == nil {
				t.Fatalf("expected loadUsers to reject %s", tc.name)
			}
		})
	}
}

func TestAuthenticate_EndToEnd(t *testing.T) {
	aliceHash := makeTestHash("AlicePass!2026", 100_000, sampleSaltHex)
	bobDisabledHash := makeTestHash("BobPass!2026", 120_000, "fedcba9876543210fedcba9876543210")
	carolExpiringHash := makeTestHash("CarolPass!2026", 135_791, "11223344556677889900aabbccddeeff")

	validCSV := strings.Join([]string{
		csvHeader6,
		"alice," + aliceHash + ",1,10.8.0.2,,192.168.20.0/24;10.20.0.0/16",
		"bob," + bobDisabledHash + ",0,10.8.0.3,2099-12-31,",
		"carol," + carolExpiringHash + ",1,10.8.0.4,2026-12-31,172.16.10.0/24",
	}, "\n") + "\n"

	refDay := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)

	t.Run("valid_enabled_long_term_user_with_iroutes_succeeds", func(t *testing.T) {
		ok := authenticateAt(
			strings.NewReader("alice\nAlicePass!2026\n"),
			strings.NewReader(validCSV),
			refDay,
		)
		if !ok {
			t.Fatal("expected valid enabled account to authenticate")
		}
		// Production wrapper authenticate() also succeeds for non-expired alice.
		if !authenticate(strings.NewReader("alice\nAlicePass!2026\n"), strings.NewReader(validCSV)) {
			t.Fatal("expected authenticate() wrapper to succeed for long-term account")
		}
	})

	t.Run("wrong_password_rejected", func(t *testing.T) {
		ok := authenticateAt(
			strings.NewReader("alice\nWrongPass!2026\n"),
			strings.NewReader(validCSV),
			refDay,
		)
		if ok {
			t.Fatal("expected wrong password to fail")
		}
	})

	t.Run("expires_at_on_same_local_day_allowed_all_day", func(t *testing.T) {
		morning := time.Date(2026, 12, 31, 0, 0, 0, 0, time.Local)
		lastNs := time.Date(2026, 12, 31, 23, 59, 59, 999_999_999, time.Local)
		for _, ts := range []time.Time{morning, lastNs, lastNs.UTC()} {
			if !authenticateAt(strings.NewReader("carol\nCarolPass!2026\n"), strings.NewReader(validCSV), ts) {
				t.Fatalf("expected carol to be allowed on expiration day at %v", ts)
			}
		}
	})

	t.Run("expires_at_next_local_day_rejected_and_still_executes_pbkdf2", func(t *testing.T) {
		nextDayMidnight := time.Date(2027, 1, 1, 0, 0, 0, 0, time.Local)
		for _, ts := range []time.Time{nextDayMidnight, nextDayMidnight.Add(time.Second).UTC()} {
			before := pbkdf2Calls.Load()
			lastPBKDF2Iter.Store(0)
			ok := authenticateAt(
				strings.NewReader("carol\nCarolPass!2026\n"),
				strings.NewReader(validCSV),
				ts,
			)
			after := pbkdf2Calls.Load()
			if ok {
				t.Fatalf("expected expired account to be rejected at %v", ts)
			}
			if after-before != 1 {
				t.Fatalf("expected expired path to execute PBKDF2 exactly once, got delta=%d", after-before)
			}
			if gotIter := lastPBKDF2Iter.Load(); gotIter != 135_791 {
				t.Fatalf("expected expired path to run target user's 135791 PBKDF2 iterations, got %d", gotIter)
			}
		}
	})

	t.Run("disabled_account_with_right_password_rejected_and_runs_pbkdf2", func(t *testing.T) {
		before := pbkdf2Calls.Load()
		lastPBKDF2Iter.Store(0)
		ok := authenticateAt(
			strings.NewReader("bob\nBobPass!2026\n"),
			strings.NewReader(validCSV),
			refDay,
		)
		after := pbkdf2Calls.Load()
		if ok {
			t.Fatal("expected disabled account to fail")
		}
		if after-before != 1 || lastPBKDF2Iter.Load() != 120_000 {
			t.Fatalf("expected disabled path to run target PBKDF2 (120000), delta=%d iter=%d", after-before, lastPBKDF2Iter.Load())
		}
	})

	t.Run("nonexistent_user_rejected_and_runs_default_dummy_pbkdf2", func(t *testing.T) {
		before := pbkdf2Calls.Load()
		lastPBKDF2Iter.Store(0)
		ok := authenticateAt(
			strings.NewReader("charlie\nAlicePass!2026\n"),
			strings.NewReader(validCSV),
			refDay,
		)
		after := pbkdf2Calls.Load()
		if ok {
			t.Fatal("expected nonexistent account to fail")
		}
		if after-before != 1 || lastPBKDF2Iter.Load() != defaultIterations {
			t.Fatalf("expected nonexistent user to burn %d dummy PBKDF2 iterations, delta=%d iter=%d",
				defaultIterations, after-before, lastPBKDF2Iter.Load())
		}
	})

	t.Run("empty_users_csv_runs_dummy_and_rejects", func(t *testing.T) {
		before := pbkdf2Calls.Load()
		ok := authenticateAt(
			strings.NewReader("alice\nAlicePass!2026\n"),
			strings.NewReader(""),
			refDay,
		)
		after := pbkdf2Calls.Load()
		if ok || after-before != 1 {
			t.Fatalf("expected empty users.csv to run dummy PBKDF2 and reject, ok=%v delta=%d", ok, after-before)
		}
	})

	t.Run("fail_closed_entire_table_on_legacy_or_corrupted_rows", func(t *testing.T) {
		badTables := []struct {
			name string
			csv  string
		}{
			{
				name: "legacy_4col_header",
				csv:  "username,password_hash,enabled,fixed_ip\nalice," + aliceHash + ",1,10.8.0.2\n",
			},
			{
				name: "corrupted_hash_other_row",
				csv: strings.Join([]string{
					csvHeader6,
					"alice," + aliceHash + ",1,10.8.0.2,,",
					"corrupt_user,pbkdf2_sha256$600000$short$bad,1,,,",
				}, "\n") + "\n",
			},
			{
				name: "invalid_date_other_row",
				csv: strings.Join([]string{
					csvHeader6,
					"alice," + aliceHash + ",1,10.8.0.2,,",
					"bad_date," + aliceHash + ",1,,2026-02-30,",
				}, "\n") + "\n",
			},
			{
				name: "invalid_iroute_unmasked_other_row",
				csv: strings.Join([]string{
					csvHeader6,
					"alice," + aliceHash + ",1,10.8.0.2,,",
					"bad_iroute," + aliceHash + ",1,,,192.168.20.1/24",
				}, "\n") + "\n",
			},
			{
				name: "invalid_iroute_empty_segment_other_row",
				csv: strings.Join([]string{
					csvHeader6,
					"alice," + aliceHash + ",1,10.8.0.2,,",
					"bad_iroute2," + aliceHash + ",1,,,192.168.1.0/24;",
				}, "\n") + "\n",
			},
		}

		for _, tc := range badTables {
			before := pbkdf2Calls.Load()
			ok := authenticateAt(
				strings.NewReader("alice\nAlicePass!2026\n"),
				strings.NewReader(tc.csv),
				refDay,
			)
			after := pbkdf2Calls.Load()
			if ok {
				t.Fatalf("%s: expected fail-closed rejection for valid user alice", tc.name)
			}
			if after-before != 1 || lastPBKDF2Iter.Load() != defaultIterations {
				t.Fatalf("%s: expected fail-closed path to burn dummy PBKDF2, delta=%d iter=%d",
					tc.name, after-before, lastPBKDF2Iter.Load())
			}
		}
	})

	t.Run("invalid_credentials_rejected_before_csv_load", func(t *testing.T) {
		before := pbkdf2Calls.Load()
		ok := authenticateAt(
			strings.NewReader("InvalidUpper\nAlicePass!2026\n"),
			strings.NewReader(validCSV),
			refDay,
		)
		after := pbkdf2Calls.Load()
		if ok || after != before {
			t.Fatalf("expected invalid credential syntax to fail immediately, ok=%v delta=%d", ok, after-before)
		}
	})
}

func TestRunAndBinaryIgnoresEnvBackdoor(t *testing.T) {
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

	if rc := run([]string{"auth.exe"}, resolver); rc != 1 {
		t.Fatalf("expected rc=1 for missing arg, got %d", rc)
	}
	if rc := run([]string{"auth.exe", credPath, "extra"}, resolver); rc != 1 {
		t.Fatalf("expected rc=1 for extra arg, got %d", rc)
	}
	if rc := run([]string{"auth.exe", credPath}, func() (string, error) { return "", errors.New("boom") }); rc != 1 {
		t.Fatalf("expected rc=1 on resolver error, got %d", rc)
	}
	if rc := run([]string{"auth.exe", credPath}, resolver); rc != 0 {
		t.Fatalf("expected rc=0 for valid auth, got %d", rc)
	}

	// Verify authenticateFilesAt file error & irregular file handling and expiration via file path.
	if authenticateFilesAt(dir, csvPath, time.Now()) {
		t.Fatal("expected directory credPath to be rejected")
	}
	before := pbkdf2Calls.Load()
	if authenticateFilesAt(credPath, dir, time.Now()) {
		t.Fatal("expected directory usersCSVPath to be rejected")
	}
	if pbkdf2Calls.Load()-before != 1 {
		t.Fatal("expected irregular usersCSVPath to burn dummy PBKDF2")
	}
	if authenticateFilesAt(credPath, csvPath, time.Date(2100, 1, 1, 0, 0, 0, 0, time.Local)) {
		t.Fatal("expected authenticateFilesAt after 2099-12-31 to reject expired account")
	}
	if p, err := resolveUsersCSVPath(); err != nil || filepath.Base(p) != "users.csv" {
		t.Fatalf("resolveUsersCSVPath unexpected result: path=%q err=%v", p, err)
	}

	// Build isolated test binary and verify OPENVPN_USERS_CSV environment variable is ignored.
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	binPath := filepath.Join(binDir, "auth.exe")
	goExe := filepath.Join(os.Getenv("USERPROFILE"), "sdk", "go1.23.4", "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		goExe = "go"
	}
	buildCmd := exec.Command(goExe, "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	// Place an attacker CSV pointed to by OPENVPN_USERS_CSV, while binDir/users.csv is header-only.
	if err := os.WriteFile(filepath.Join(binDir, "users.csv"), []byte(csvHeader6+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binPath, credPath)
	cmd.Env = append(os.Environ(), "OPENVPN_USERS_CSV="+csvPath)
	if err := cmd.Run(); err == nil {
		t.Fatal("expected binary to ignore OPENVPN_USERS_CSV and reject credential")
	}

	// Now copy legitimate users.csv next to binPath and verify exit code 0.
	if err := os.WriteFile(filepath.Join(binDir, "users.csv"), []byte(csvContent), 0o600); err != nil {
		t.Fatal(err)
	}
	cmdOK := exec.Command(binPath, credPath)
	if out, err := cmdOK.CombinedOutput(); err != nil {
		t.Fatalf("expected exit 0 with co-located users.csv, got err=%v out=%s", err, string(out))
	}
}

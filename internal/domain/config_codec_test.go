package domain

import (
	"strings"
	"testing"

	"ovpn-manager/internal/version"
)

func TestServerConfigAuthOpenVPNDirCodec(t *testing.T) {
	t.Parallel()

	t.Run("inline_single_line_roundtrip_with_spaces", func(t *testing.T) {
		paths := ServerPaths{
			CACert:           "/opt/custom ovpn/config/ca.crt",
			ServerCert:       "/opt/custom ovpn/config/server.crt",
			ServerKey:        "/opt/custom ovpn/config/server.key",
			TAKey:            "/opt/custom ovpn/config/ta.key",
			TmpDir:           "/var/lib/evpn/tmp",
			AuthExe:          "/var/lib/evpn/bin/enterprise-vpn-server",
			AuthDataDir:      "/var/lib/evpn/server",
			AuthOpenVPNDir:   "/opt/custom ovpn",
			CCDDir:           "/opt/custom ovpn/config/ccd",
			StatusLog:        "/opt/custom ovpn/log/status.log",
			ServerLog:        "/opt/custom ovpn/log/server.log",
			MgmtPasswordFile: "/var/lib/evpn/server/management.pw",
		}
		rendered, err := BuildServerConfig(paths, DefaultServerNetworkConfig(), version.MgmtPort, nil)
		if err != nil {
			t.Fatalf("BuildServerConfig failed: %v", err)
		}
		if strings.Contains(rendered, "setenv "+AuthDataDirEnvKey) {
			t.Fatalf("expected short path to stay on single auth-user-pass-verify line:\n%s", rendered)
		}
		if !strings.Contains(rendered, "--openvpn-dir") {
			t.Fatalf("expected --openvpn-dir in auth-user-pass-verify:\n%s", rendered)
		}
		parsed, err := ParseServerConfig(rendered)
		if err != nil {
			t.Fatalf("ParseServerConfig failed: %v", err)
		}
		if parsed.Paths != paths {
			t.Fatalf("paths roundtrip mismatch:\n got: %+v\nwant: %+v", parsed.Paths, paths)
		}
		rerendered, err := BuildServerConfig(parsed.Paths, parsed.Network, parsed.MgmtPort, parsed.ClientIRoutes)
		if err != nil {
			t.Fatalf("re-render failed: %v", err)
		}
		if rerendered != rendered {
			t.Fatalf("non-bijective re-render:\ngot:\n%s\nwant:\n%s", rerendered, rendered)
		}
	})

	t.Run("long_paths_fallback_to_setenv_data_dir_with_openvpn_dir", func(t *testing.T) {
		paths := samplePaths()
		paths.AuthDataDir = `C:\ProgramData\EnterpriseVPN\Custom Long Data Directory Segment\server`
		paths.AuthOpenVPNDir = `C:\Program Files\Custom OpenVPN Runtime`

		rendered, err := BuildServerConfig(paths, DefaultServerNetworkConfig(), version.MgmtPort, nil)
		if err != nil {
			t.Fatalf("BuildServerConfig failed: %v", err)
		}
		if !strings.Contains(rendered, "setenv "+AuthDataDirEnvKey) {
			t.Fatalf("expected setenv fallback for long paths:\n%s", rendered)
		}
		if !strings.Contains(rendered, "setenv "+AuthOpenVPNDirEnvKey) {
			t.Fatalf("expected setenv %s fallback for long paths:\n%s", AuthOpenVPNDirEnvKey, rendered)
		}
		for _, line := range strings.Split(rendered, "\n") {
			if strings.HasPrefix(line, "auth-user-pass-verify ") || strings.HasPrefix(line, "setenv ") {
				if len(line) > maxOVPNOptionLineLen {
					t.Fatalf("line exceeds %d bytes (%d): %s", maxOVPNOptionLineLen, len(line), line)
				}
			}
		}

		parsed, err := ParseServerConfig(rendered)
		if err != nil {
			t.Fatalf("ParseServerConfig failed: %v", err)
		}
		if parsed.Paths != paths {
			t.Fatalf("paths roundtrip mismatch:\n got: %+v\nwant: %+v", parsed.Paths, paths)
		}
		rerendered, err := BuildServerConfig(parsed.Paths, parsed.Network, parsed.MgmtPort, parsed.ClientIRoutes)
		if err != nil {
			t.Fatalf("re-render failed: %v", err)
		}
		if rerendered != rendered {
			t.Fatalf("non-bijective re-render:\ngot:\n%s\nwant:\n%s", rerendered, rendered)
		}
	})

	t.Run("empty_auth_openvpn_dir_omits_flag", func(t *testing.T) {
		rendered, err := BuildServerConfig(samplePaths(), DefaultServerNetworkConfig(), version.MgmtPort, nil)
		if err != nil {
			t.Fatalf("BuildServerConfig failed: %v", err)
		}
		if strings.Contains(rendered, "--openvpn-dir") {
			t.Fatalf("expected no --openvpn-dir when AuthOpenVPNDir is empty:\n%s", rendered)
		}
	})

	t.Run("parse_rejects_malformed_auth_verify_flags", func(t *testing.T) {
		base := "port 1194\nproto udp\nserver 10.8.0.0 255.255.255.0 nopool\n"
		badLines := []string{
			`auth-user-pass-verify "\"/bin/srv\" auth-verify --unknown \"/x\"" via-file`,
			`auth-user-pass-verify "\"/bin/srv\" auth-verify --openvpn-dir" via-file`,
			`auth-user-pass-verify "\"/bin/srv\" auth-verify --openvpn-dir \"\"" via-file`,
			`auth-user-pass-verify "\"/bin/srv\" auth-verify --openvpn-dir \"/a\" --openvpn-dir \"/b\"" via-file`,
			`auth-user-pass-verify "\"/bin/srv\" auth-verify --data-dir \"/a\" --data-dir \"/b\"" via-file`,
		}
		for _, line := range badLines {
			if _, err := ParseServerConfig(base + line + "\n"); err == nil {
				t.Errorf("expected ParseServerConfig to reject malformed line: %s", line)
			}
		}
	})

	t.Run("build_enforces_252_byte_option_line_size_on_all_lines", func(t *testing.T) {
		// 1. Long CACert pushing `ca "..."` over 252 bytes (including 253 and 255 bytes) must fail validation.
		p253 := samplePaths()
		// `ca "` (4) + path + `"` (1) == 253 => len(path) == 248.
		p253.CACert = "/" + strings.Repeat("a", 247)
		if _, err := BuildServerConfig(p253, DefaultServerNetworkConfig(), version.MgmtPort, nil); err == nil {
			t.Fatal("expected BuildServerConfig to reject 253-byte ca directive (exceeds 252-byte safe limit)")
		}
		p255 := samplePaths()
		// `ca "` (4) + path + `"` (1) == 255 => len(path) == 250.
		p255.CACert = "/" + strings.Repeat("a", 249)
		if _, err := BuildServerConfig(p255, DefaultServerNetworkConfig(), version.MgmtPort, nil); err == nil {
			t.Fatal("expected BuildServerConfig to reject 255-byte ca directive (exceeds 252-byte safe limit)")
		}

		// 2. Long ServerLog pushing `log-append "..."` over 252 bytes must fail validation.
		pLongLog := samplePaths()
		pLongLog.ServerLog = "/" + strings.Repeat("b", 240) + "/server.log"
		if _, err := BuildServerConfig(pLongLog, DefaultServerNetworkConfig(), version.MgmtPort, nil); err == nil {
			t.Fatal("expected BuildServerConfig to reject log-append directive exceeding 252 bytes")
		}

		// 3. Long DNSDomain (valid 240-char FQDN) pushing `push "dhcp-option DOMAIN ..."` over 252 bytes must fail.
		cfgLongDomain := DefaultServerNetworkConfig()
		label := strings.Repeat("d", 60)
		cfgLongDomain.DNSDomain = label + "." + label + "." + label + "." + strings.Repeat("e", 55) + ".com"
		if _, err := BuildServerConfig(samplePaths(), cfgLongDomain, version.MgmtPort, nil); err == nil {
			t.Fatal("expected BuildServerConfig to reject push dhcp-option DOMAIN exceeding 252 bytes")
		}

		// 4. Exact 252-byte `ca "..."` line must still be accepted.
		pExact := samplePaths()
		// `ca "` (4) + path + `"` (1) == 252 => len(path) == 247.
		pExact.CACert = "/" + strings.Repeat("c", 246)
		if _, err := BuildServerConfig(pExact, DefaultServerNetworkConfig(), version.MgmtPort, nil); err != nil {
			t.Fatalf("expected exact 252-byte ca directive accepted, got %v", err)
		}
	})

	t.Run("tokenize_and_parse_single_quotes", func(t *testing.T) {
		toks, err := tokenizeOVPNLine(`ca 'C:\Program Files\OpenVPN\ca.crt' # trailing comment`)
		if err != nil {
			t.Fatalf("tokenizeOVPNLine(single-quoted path) failed: %v", err)
		}
		if len(toks) != 2 || toks[0] != "ca" || toks[1] != `C:\Program Files\OpenVPN\ca.crt` {
			t.Fatalf("unexpected tokens: %#v", toks)
		}

		toksDoubleApos, err := tokenizeOVPNLine(`ca "C:\\Users\\O'Brien\\ca.crt"`)
		if err != nil {
			t.Fatalf("tokenizeOVPNLine(apostrophe inside double quotes) failed: %v", err)
		}
		if len(toksDoubleApos) != 2 || toksDoubleApos[1] != `C:\Users\O'Brien\ca.crt` {
			t.Fatalf("unexpected double-quoted apostrophe tokens: %#v", toksDoubleApos)
		}

		toksHashInSingle, err := tokenizeOVPNLine(`push 'route 10.20.0.0 255.255.255.0' ; inline comment`)
		if err != nil {
			t.Fatalf("tokenizeOVPNLine(single-quoted push) failed: %v", err)
		}
		if len(toksHashInSingle) != 2 || toksHashInSingle[1] != "route 10.20.0.0 255.255.255.0" {
			t.Fatalf("unexpected push tokens: %#v", toksHashInSingle)
		}

		if _, err := tokenizeOVPNLine(`ca '/etc/openvpn/ca.crt`); err == nil {
			t.Fatal("expected unclosed single quote rejected")
		}
		if _, err := tokenizeOVPNLine(`ca "/etc/openvpn/ca.crt`); err == nil {
			t.Fatal("expected unclosed double quote rejected")
		}

		cfgText := strings.Join([]string{
			"port 1194",
			"proto udp",
			"server 10.8.0.0 255.255.255.0 nopool",
			`ca 'C:\Program Files\OpenVPN\ca.crt'`,
			`push 'route 10.20.0.0 255.255.255.0'`,
			`push 'dhcp-option DOMAIN corp.internal'`,
		}, "\n")
		parsed, err := ParseServerConfig(cfgText)
		if err != nil {
			t.Fatalf("ParseServerConfig with single-quoted directives failed: %v", err)
		}
		if parsed.Paths.CACert != `C:\Program Files\OpenVPN\ca.crt` {
			t.Fatalf("parsed CACert = %q, want literal backslash path", parsed.Paths.CACert)
		}
		if len(parsed.Network.PushRoutes) != 1 || parsed.Network.PushRoutes[0] != "10.20.0.0/24" {
			t.Fatalf("parsed PushRoutes = %v, want [10.20.0.0/24]", parsed.Network.PushRoutes)
		}
		if parsed.Network.DNSDomain != "corp.internal" {
			t.Fatalf("parsed DNSDomain = %q, want corp.internal", parsed.Network.DNSDomain)
		}
		if _, err := ParseServerConfig(cfgText + "\nkey '/etc/openvpn/server.key\n"); err == nil {
			t.Fatal("expected ParseServerConfig to reject unclosed single quote")
		}
	})
}

func TestBuildServerConfigInMemoryAuthGenTokenOnly(t *testing.T) {
	t.Parallel()

	paths := samplePaths()
	rendered, err := BuildServerConfig(paths, DefaultServerNetworkConfig(), version.MgmtPort, nil)
	if err != nil {
		t.Fatalf("BuildServerConfig failed: %v", err)
	}
	if !strings.Contains(rendered, "auth-gen-token 86400 external-auth") {
		t.Fatalf("expected plain auth-gen-token directive:\n%s", rendered)
	}
	if strings.Contains(rendered, "auth-gen-token-secret") {
		t.Fatalf("BuildServerConfig must not emit auth-gen-token-secret (tokens stay strictly in OpenVPN RAM):\n%s", rendered)
	}
	parsed, err := ParseServerConfig(rendered)
	if err != nil {
		t.Fatalf("ParseServerConfig failed: %v", err)
	}
	if parsed.Paths != paths {
		t.Fatalf("paths mismatch:\n got: %+v\nwant: %+v", parsed.Paths, paths)
	}
	// Unknown directives in server.ovpn are ignored on parse and omitted on re-render.
	extraDirectiveText := rendered + "\nauth-gen-token-secret \"/var/lib/enterprise-vpn/server/config/auth-token.key\"\n"
	parsedExtra, err := ParseServerConfig(extraDirectiveText)
	if err != nil {
		t.Fatalf("ParseServerConfig should ignore unknown directive: %v", err)
	}
	rerendered, err := BuildServerConfig(parsedExtra.Paths, parsedExtra.Network, parsedExtra.MgmtPort, parsedExtra.ClientIRoutes)
	if err != nil {
		t.Fatalf("re-render failed: %v", err)
	}
	if strings.Contains(rerendered, "auth-gen-token-secret") {
		t.Fatalf("re-rendered config must not contain auth-gen-token-secret:\n%s", rerendered)
	}
}

func TestValidateServerOVPNDirectivesDenylistAndMgmtPortCollision(t *testing.T) {
	t.Parallel()

	rendered, err := BuildServerConfig(samplePaths(), DefaultServerNetworkConfig(), version.MgmtPort, nil)
	if err != nil {
		t.Fatalf("BuildServerConfig: %v", err)
	}
	if err := ValidateServerOVPNDirectives(rendered); err != nil {
		t.Fatalf("ValidateServerOVPNDirectives rejected clean config: %v", err)
	}

	// Reject dangerous crypto/module directives, bogus auth-user-pass-verify, and weak tls-groups.
	for _, tc := range []struct {
		name string
		line string
	}{
		{"providers", "providers /tmp/evil.so"},
		{"engine", "engine dynamic"},
		{"pkcs11-providers", "pkcs11-providers /tmp/evil.so"},
		{"cryptoapicert", "cryptoapicert SUBJ:evil"},
		{"ncp-ciphers", "ncp-ciphers BF-CBC"},
		{"tls-cipher", "tls-cipher DEFAULT:@SECLEVEL=0"},
		{"tls-ciphersuites", "tls-ciphersuites TLS_AES_128_GCM_SHA256"},
		{"tls-cert-profile", "tls-cert-profile insecure"},
		{"bogus-auth-verify", `auth-user-pass-verify "/bin/sh -c id" via-file`},
		{"relative-auth-verify", `auth-user-pass-verify "evil.exe auth-verify --data-dir /d" via-file`},
		{"missing-data-dir-auth-verify", `auth-user-pass-verify "/usr/bin/enterprise-vpn-server auth-verify" via-file`},
		{"weak-tls-groups", "tls-groups secp256r1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidateServerOVPNDirectives(rendered + "\n" + tc.line + "\n"); err == nil {
				t.Fatalf("expected ValidateServerOVPNDirectives to reject %q", tc.line)
			}
		})
	}
	if err := ValidateServerOVPNDirectives("port 1194\nproto udp\nverify-client-cert none\n"); err == nil {
		t.Fatal("verify-client-cert none without auth-user-pass-verify must be rejected")
	}
	if err := ValidateServerOVPNDirectives("port 1194\nproto udp\nauth-user-pass-verify \"/usr/bin/enterprise-vpn-server auth-verify\" via-file\n"); err == nil {
		t.Fatal("auth-user-pass-verify with neither --data-dir nor setenv OVPN_AUTH_DATA_DIR must be rejected")
	}

	// Reject management port colliding with OpenVPN data port.
	collide := strings.Replace(rendered, "management 127.0.0.1 7505", "management 127.0.0.1 1194", 1)
	if _, err := ParseServerConfig(collide); err == nil {
		t.Fatal("expected ParseServerConfig to reject management port equal to listening port")
	}
}

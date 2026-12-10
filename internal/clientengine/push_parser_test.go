package clientengine

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestParsePushReplyLog(t *testing.T) {
	t.Parallel()

	line := `PUSH: Received control message: 'PUSH_REPLY,route 10.20.0.0 255.255.255.0,route 172.16.0.0 255.255.0.0,dhcp-option DNS 10.99.0.53,dhcp-option DNS 10.99.0.54,dhcp-option DOMAIN corp.internal,redirect-gateway def1 bypass-dhcp,route-gateway 10.8.0.1,topology subnet,ping 10,ping-restart 60,ifconfig 10.8.0.10 255.255.255.0,peer-id 0,cipher AES-256-GCM'`
	cfg, ok := ParsePushReplyLog(line)
	if !ok {
		t.Fatal("expected ParsePushReplyLog to match")
	}
	if !reflect.DeepEqual(cfg.Routes, []string{"10.20.0.0/24", "172.16.0.0/16"}) {
		t.Fatalf("Routes = %v", cfg.Routes)
	}
	if !reflect.DeepEqual(cfg.DNS, []string{"10.99.0.53", "10.99.0.54"}) {
		t.Fatalf("DNS = %v", cfg.DNS)
	}
	if cfg.DNSDomain != "corp.internal" {
		t.Fatalf("DNSDomain = %q, want corp.internal", cfg.DNSDomain)
	}
	if !cfg.RedirectGateway {
		t.Fatal("expected RedirectGateway = true")
	}

	if _, ok := ParsePushReplyLog("Initialization Sequence Completed"); ok {
		t.Fatal("did not expect non-push line to match")
	}
}

func TestBuildDarwinScutilDNSCommandsAndStaleParsing(t *testing.T) {
	t.Parallel()

	// Split DNS with domain (no redirect-gateway)
	cmdSplit, ok := BuildDarwinScutilSetDNSCommands("Corp-Gateway", PushedConfig{
		DNS:       []string{"10.99.0.53"},
		DNSDomain: "corp.internal",
	})
	if !ok {
		t.Fatal("expected split DNS scutil commands")
	}
	if strings.Contains(cmdSplit, "SupplementalMatchOrders") {
		t.Fatalf("must NEVER emit SupplementalMatchOrders:\n%s", cmdSplit)
	}
	if !strings.Contains(cmdSplit, "d.add ServerAddresses * 10.99.0.53\n") {
		t.Fatalf("missing ServerAddresses:\n%s", cmdSplit)
	}
	if !strings.Contains(cmdSplit, "d.add DomainName corp.internal\n") {
		t.Fatalf("missing DomainName:\n%s", cmdSplit)
	}
	if !strings.Contains(cmdSplit, "d.add SupplementalMatchDomains * corp.internal\n") {
		t.Fatalf("unexpected SupplementalMatchDomains for split DNS:\n%s", cmdSplit)
	}
	if !strings.Contains(cmdSplit, "set State:/Network/Service/EnterpriseVPN-corp-gateway/DNS\n") {
		t.Fatalf("missing target key:\n%s", cmdSplit)
	}

	// Global redirect-gateway + domain must include wildcard ""
	cmdGlobal, ok := BuildDarwinScutilSetDNSCommands("corp", PushedConfig{
		DNS:             []string{"10.99.0.53", "1.1.1.1"},
		DNSDomain:       "corp.internal",
		RedirectGateway: true,
	})
	if !ok {
		t.Fatal("expected global DNS scutil commands")
	}
	if !strings.Contains(cmdGlobal, `d.add SupplementalMatchDomains * "" corp.internal`) {
		t.Fatalf("expected wildcard + domain in global DNS:\n%s", cmdGlobal)
	}

	// Empty DNS returns ok=false
	if _, ok := BuildDarwinScutilSetDNSCommands("corp", PushedConfig{}); ok {
		t.Fatal("expected ok=false when no DNS servers pushed")
	}

	listOut := "  subKey [0] = State:/Network/Service/EnterpriseVPN-corp/DNS\n  subKey [1] = State:/Network/Service/EnterpriseVPN-test2/DNS\n  subKey [2] = State:/Network/Service/Other/DNS\n"
	stale := ParseDarwinScutilStaleDNSKeys(listOut)
	if !reflect.DeepEqual(stale, []string{
		"State:/Network/Service/EnterpriseVPN-corp/DNS",
		"State:/Network/Service/EnterpriseVPN-test2/DNS",
	}) {
		t.Fatalf("stale keys = %v", stale)
	}
}

func TestRenderDarwinClientLaunchdPlistAndMgmtOwnerParsers(t *testing.T) {
	t.Parallel()

	plist, err := RenderDarwinClientLaunchdPlistWithAutoStart(
		"com.enterprisevpn.client-service.corp",
		"/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-client-corp",
		true,
	)
	if err != nil {
		t.Fatalf("RenderDarwinClientLaunchdPlistWithAutoStart failed: %v", err)
	}
	if !strings.Contains(plist, "<string>com.enterprisevpn.client-service.corp</string>") ||
		!strings.Contains(plist, "<string>/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-client-corp</string>") {
		t.Fatalf("unexpected client plist:\n%s", plist)
	}

	lsofSample := "p4421\nf5\nn127.0.0.1:41234\nTST=LISTEN\nf6\nn127.0.0.1:41234->127.0.0.1:52001\nTST=ESTABLISHED\n"
	recs := ParseDarwinLsofTCPSockets(lsofSample)
	if err := evaluateDarwinMgmtListener(recs, 41234, 4421); err != nil {
		t.Fatalf("expected valid listener match: %v", err)
	}
	if err := evaluateDarwinMgmtListener(recs, 41234, 9999); !errors.Is(err, errMgmtPortHijacked) {
		t.Fatalf("expected hijacked listener error, got %v", err)
	}
	if err := evaluateDarwinMgmtPeer(recs, 41234, 52001, 4421); err != nil {
		t.Fatalf("expected valid peer match: %v", err)
	}
	if err := evaluateDarwinMgmtPeer(recs, 41234, 52001, 9999); !errors.Is(err, errMgmtPortHijacked) {
		t.Fatalf("expected hijacked peer error, got %v", err)
	}
	if err := evaluateDarwinMgmtPeer(nil, 41234, 52001, 4421); !errors.Is(err, errMgmtPeerNotFound) || errors.Is(err, errMgmtPortHijacked) {
		t.Fatalf("expected errMgmtPeerNotFound (NOT errMgmtPortHijacked) when socket absent, got %v", err)
	}
	if err := evaluateDarwinMgmtClientPeer(nil, 41234, 52001, 4421); !errors.Is(err, errMgmtPeerNotFound) || errors.Is(err, errMgmtPortHijacked) {
		t.Fatalf("expected errMgmtPeerNotFound (NOT errMgmtPortHijacked) for absent mgmt-client peer, got %v", err)
	}

	netstatSample := "tcp4 0 0 127.0.0.1.41234 *.* LISTEN 131072 131072 openvpn:4421 0 0x0002\ntcp4 0 0 127.0.0.1.41234 127.0.0.1.52001 ESTABLISHED 131072 131072 openvpn:4421 0 0x0002\n"
	nrecs := ParseDarwinNetstatTCPSockets(netstatSample)
	if err := evaluateDarwinMgmtPeer(nrecs, 41234, 52001, 4421); err != nil {
		t.Fatalf("expected valid netstat peer match: %v", err)
	}
}

func TestRenderDarwinClientLaunchdPlistAutoStartAndParse(t *testing.T) {
	t.Parallel()

	pTrue, err := RenderDarwinClientLaunchdPlistWithAutoStart("com.enterprisevpn.client-service.corp", "/opt/client", true)
	if err != nil {
		t.Fatalf("RenderDarwinClientLaunchdPlistWithAutoStart(true): %v", err)
	}
	if val, ok := ParseDarwinLaunchdRunAtLoad(pTrue); !ok || !val {
		t.Fatalf("expected RunAtLoad=true, got val=%v ok=%v\n%s", val, ok, pTrue)
	}

	pFalse, err := RenderDarwinClientLaunchdPlistWithAutoStart("com.enterprisevpn.client-service.corp", "/opt/client", false)
	if err != nil {
		t.Fatalf("RenderDarwinClientLaunchdPlistWithAutoStart(false): %v", err)
	}
	if strings.Contains(pFalse, "<key>KeepAlive</key>") || strings.Contains(pFalse, "<key>SuccessfulExit</key>") {
		t.Fatalf("expected KeepAlive omitted when runAtLoad=false (launchd.plist(5) SuccessfulExit implies RunAtLoad=true):\n%s", pFalse)
	}
	if val, ok := ParseDarwinLaunchdRunAtLoad(pFalse); !ok || val {
		t.Fatalf("expected RunAtLoad=false, got val=%v ok=%v\n%s", val, ok, pFalse)
	}

	// Missing RunAtLoad key in a valid launchd <dict> means false; malformed/empty plist returns ok=false.
	if val, ok := ParseDarwinLaunchdRunAtLoad(`<plist version="1.0"><dict><key>Label</key><string>x</string></dict></plist>`); !ok || val {
		t.Fatalf("expected missing RunAtLoad in valid dict to parse as (false, true), got (%v, %v)", val, ok)
	}
	if _, ok := ParseDarwinLaunchdRunAtLoad(`<plist/>`); ok {
		t.Fatalf("expected stub <plist/> without <dict> to return ok=false")
	}
}

func TestProfileDNSSlugAlwaysHashedAndCollisionFree(t *testing.T) {
	t.Parallel()

	hashA := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hashB := "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

	// Both ProfileSlug and ProfileDNSSlug always append 8-char hash when profileHash is set
	// so distinct profiles sharing the same ASCII name (e.g. default "corp-vpn") never collide.
	if slug := ProfileSlug("corp-vpn", hashA); slug != "corp-vpn-01234567" {
		t.Fatalf("expected hashed ProfileSlug corp-vpn-01234567, got %q", slug)
	}
	if slugB := ProfileSlug("corp-vpn", hashB); slugB != "corp-vpn-fedcba98" {
		t.Fatalf("expected distinct hashed ProfileSlug corp-vpn-fedcba98, got %q", slugB)
	}
	dnsA := ProfileDNSSlug("corp-vpn", hashA)
	dnsB := ProfileDNSSlug("corp-vpn", hashB)
	if dnsA != "corp-vpn-01234567" || dnsB != "corp-vpn-fedcba98" || dnsA == dnsB {
		t.Fatalf("expected distinct hashed DNS slugs for identical ASCII names, got dnsA=%q dnsB=%q", dnsA, dnsB)
	}

	// Non-ASCII profile already ends with -<hash8> from ProfileSlug and must not double-append hash.
	cnDNS := ProfileDNSSlug("北京总部", hashA)
	if cnDNS != "vpn-01234567" {
		t.Fatalf("expected non-ASCII DNS slug vpn-01234567 without double suffix, got %q", cnDNS)
	}

	// Uppercase / dirty hash characters are normalized safely.
	dirtyDNS := ProfileDNSSlug("Corp_HQ.01", "ABCDEF01/../../evil")
	if dirtyDNS != "corp-hq-01-abcdef01" {
		t.Fatalf("unexpected sanitized ProfileDNSSlug: %q", dirtyDNS)
	}
}

func TestIsDarwinLoopbackHostAndWildcard(t *testing.T) {
	t.Parallel()

	loopbackCases := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"::ffff:127.0.0.1", true},
		{"[::ffff:127.0.0.1]", true},
		{"::1", false},
		{"[::1]", false},
		{"localhost", false},
		{"127.0.0.2", false},
		{"*", false},
		{"0.0.0.0", false},
		{"::", false},
		{"", false},
	}
	for _, tc := range loopbackCases {
		if got := isDarwinLoopbackHost(tc.host); got != tc.want {
			t.Errorf("isDarwinLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	wildcardCases := []struct {
		host string
		want bool
	}{
		{"*", true},
		{"0.0.0.0", true},
		{"::", true},
		{"[::]", true},
		{"127.0.0.1", false},
		{"::ffff:127.0.0.1", false},
		{"::1", false},
		{"localhost", false},
		{"127.0.0.2", false},
	}
	for _, tc := range wildcardCases {
		if got := isDarwinWildcardHost(tc.host); got != tc.want {
			t.Errorf("isDarwinWildcardHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	// Unrelated foreign process listening on [::1]:41234 or 127.0.0.2:41234 MUST NOT trigger errMgmtPortHijacked.
	foreignIPv6Only := []darwinTCPSocketRecord{
		{PID: 9999, LocalHost: "::1", LocalPort: 41234, State: "LISTEN"},
		{PID: 8888, LocalHost: "localhost", LocalPort: 41234, State: "LISTEN"},
		{PID: 7777, LocalHost: "127.0.0.2", LocalPort: 41234, State: "LISTEN"},
	}
	if err := evaluateDarwinMgmtListener(foreignIPv6Only, 41234, 4421); !errors.Is(err, errMgmtPortNotListening) {
		t.Fatalf("expected errMgmtPortNotListening (NOT errMgmtPortHijacked) for ::1/localhost/127.0.0.2 listeners, got %v", err)
	}

	// Exact 127.0.0.1 or ::ffff:127.0.0.1 listener owned by expectedPID succeeds even with coexisting ::1 and * listeners.
	withExpected := append(append([]darwinTCPSocketRecord(nil), foreignIPv6Only...),
		darwinTCPSocketRecord{PID: 6666, LocalHost: "*", LocalPort: 41234, State: "LISTEN"},
		darwinTCPSocketRecord{PID: 4421, LocalHost: "::ffff:127.0.0.1", LocalPort: 41234, State: "LISTEN"},
	)
	if err := evaluateDarwinMgmtListener(withExpected, 41234, 4421); err != nil {
		t.Fatalf("expected ::ffff:127.0.0.1 expectedPID listener to succeed alongside ::1 and *, got %v", err)
	}

	// Foreign wildcard * listener WITHOUT expectedPID on 127.0.0.1 still triggers errMgmtPortHijacked.
	foreignWildcard := []darwinTCPSocketRecord{
		{PID: 6666, LocalHost: "*", LocalPort: 41234, State: "LISTEN"},
	}
	if err := evaluateDarwinMgmtListener(foreignWildcard, 41234, 4421); !errors.Is(err, errMgmtPortHijacked) {
		t.Fatalf("expected errMgmtPortHijacked for sole foreign wildcard listener, got %v", err)
	}
}

func TestIsValidDNSDomainStrictRFC1035And1123(t *testing.T) {
	t.Parallel()

	label63 := strings.Repeat("a", 63)
	label64 := strings.Repeat("a", 64)
	domain253 := strings.Join([]string{label63, label63, label63, strings.Repeat("b", 61)}, ".")
	domain254 := strings.Join([]string{label63, label63, label63, strings.Repeat("b", 62)}, ".")
	if len(domain253) != 253 || len(domain254) != 254 {
		t.Fatalf("test fixture lengths wrong: %d / %d", len(domain253), len(domain254))
	}

	valid := []string{
		"a",
		"corp",
		"corp.internal",
		"corp.internal.",
		"sub-1.corp-2.example.com",
		"123.456.example",
		"A-Z.0-9.local",
		label63 + ".local",
		domain253,
		domain253 + ".",
	}
	for _, d := range valid {
		if !isValidDNSDomain(d) {
			t.Errorf("isValidDNSDomain(%q) = false, want true", d)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		".corp.internal",
		"corp..internal",
		"corp.internal..",
		"-corp.internal",
		"corp-.internal",
		"corp.-internal",
		"corp.internal-",
		label64 + ".local",
		domain254,
		domain254 + ".",
		"corp_internal",
		"corp.internal;id",
		"corp.internal|id",
		"corp.internal$(id)",
		"corp.internal`id`",
		"corp.internal&echo",
		"corp.internal\nnameserver 6.6.6.6",
		"corp.internal ",
		" corp.internal",
		"*.corp.internal",
		"corp.internal#comment",
		"corp.internal~",
		"corp.internal/path",
		"中文.internal",
	}
	for _, d := range invalid {
		if isValidDNSDomain(d) {
			t.Errorf("isValidDNSDomain(%q) = true, want false", d)
		}
	}

	// Verify ParsePushReplyLog drops invalid domains while accepting valid FQDN trailing dot.
	cfgBad, ok := ParsePushReplyLog(`PUSH_REPLY,dhcp-option DOMAIN corp.internal$(id),dns search-domains -evil.internal`)
	if !ok || cfgBad.DNSDomain != "" {
		t.Fatalf("expected malicious pushed domains rejected, got ok=%v domain=%q", ok, cfgBad.DNSDomain)
	}
	cfgGood, ok := ParsePushReplyLog(`PUSH_REPLY,dhcp-option DOMAIN sub-1.corp.internal.`)
	if !ok || cfgGood.DNSDomain != "sub-1.corp.internal" {
		t.Fatalf("expected valid pushed domain accepted, got ok=%v domain=%q", ok, cfgGood.DNSDomain)
	}
}

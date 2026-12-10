package infra

import (
	"strings"
	"testing"

	"ovpn-manager/internal/domain"
)

func TestParseDarwinNetstatOutputAndBindMatch(t *testing.T) {
	t.Parallel()

	sample := strings.Join([]string{
		"Active Internet connections (including servers)",
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat    pid   epid  state    options",
		"tcp4       0      0  127.0.0.1.7505         *.*                    LISTEN      131072 131072 openvpn:11475      0 0x0002",
		"tcp4       0      0  *.1194                 *.*                    LISTEN      131072 131072 openvpn:11475      0 0x0002",
		"tcp6       0      0  ::1.8443               *.*                    LISTEN      131072 131072 enterprise-vpn-server:9981   0 0x0002",
		"tcp4       0      0  127.0.0.1.7505         127.0.0.1.51234        ESTABLISHED 131072 131072 openvpn:11475      0 0x0002",
		"udp4       0      0  *.1194                 *.*                                786896   9216 openvpn:11475      0 0x0000",
		"udp4       0      0  198.51.100.10.51820    *.*                                786896   9216 wireguard:4201     0 0x0000",
	}, "\n")

	tcpEntries := parseDarwinNetstatOutput(sample, domain.ProtoTCP)
	if len(tcpEntries) != 3 {
		t.Fatalf("expected 3 LISTEN tcp entries, got %d: %+v", len(tcpEntries), tcpEntries)
	}
	if tcpEntries[0].Port != 7505 || tcpEntries[0].PID != 11475 || !tcpEntries[0].Addr.IsLoopback() {
		t.Fatalf("unexpected tcp entry[0]: %+v", tcpEntries[0])
	}
	if !darwinNetstatMatchesBind(tcpEntries, 7505, "127.0.0.1") {
		t.Fatal("expected 127.0.0.1:7505 TCP match")
	}
	if darwinNetstatMatchesBind(tcpEntries, 7505, "198.51.100.10") {
		t.Fatal("did not expect 198.51.100.10:7505 TCP match")
	}
	if !darwinNetstatMatchesBind(tcpEntries, 1194, "198.51.100.10") {
		t.Fatal("expected wildcard *.1194 to match IPv4 bind")
	}
	if !darwinNetstatMatchesBind(tcpEntries, 8443, "::1") {
		t.Fatal("expected ::1:8443 IPv6 TCP match")
	}

	udpEntries := parseDarwinNetstatOutput(sample, domain.ProtoUDP)
	if len(udpEntries) != 2 {
		t.Fatalf("expected 2 udp entries, got %d: %+v", len(udpEntries), udpEntries)
	}
	if !darwinNetstatMatchesBind(udpEntries, 1194, "") {
		t.Fatal("expected UDP 1194 match")
	}
	if !darwinNetstatMatchesBind(udpEntries, 51820, "198.51.100.10") {
		t.Fatal("expected UDP 51820 specific bind match")
	}
}

func TestParseDarwinLsofAndPSIdentity(t *testing.T) {
	t.Parallel()

	lsofOut := "p11475\ncopenvpn\nu0\np11475\np22001\n"
	pids := parseDarwinLsofPIDs(lsofOut)
	if len(pids) != 2 || pids[0] != 11475 || pids[1] != 22001 {
		t.Fatalf("unexpected lsof pids: %v", pids)
	}

	psOut := "    0 /Library/Application Support/EnterpriseVPN/runtime/abcdef0123456789/bin/openvpn\n"
	uid, exe, ok := parseDarwinPSIdentity(psOut)
	if !ok || uid != 0 || exe != "/Library/Application Support/EnterpriseVPN/runtime/abcdef0123456789/bin/openvpn" {
		t.Fatalf("unexpected ps parse: ok=%v uid=%d exe=%q", ok, uid, exe)
	}
}

func TestRenderManagedLaunchdPlistAndParse(t *testing.T) {
	t.Parallel()

	plist, err := RenderManagedLaunchdPlist(
		"/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-server",
		"/Library/Application Support/EnterpriseVPN/server",
		"",
		true,
	)
	if err != nil {
		t.Fatalf("RenderManagedLaunchdPlist failed: %v", err)
	}
	if !strings.Contains(plist, "<string>com.enterprisevpn.server</string>") {
		t.Fatalf("missing Label in plist:\n%s", plist)
	}
	if !strings.Contains(plist, "<key>SuccessfulExit</key>\n\t\t<false/>") {
		t.Fatalf("expected SuccessfulExit=false KeepAlive policy:\n%s", plist)
	}
	if !ParseLaunchdRunAtLoad(plist) {
		t.Fatal("expected ParseLaunchdRunAtLoad == true")
	}

	plistOff, err := RenderManagedLaunchdPlist(
		"/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-server",
		"/Library/Application Support/EnterpriseVPN/server",
		"/opt/openvpn & custom",
		false,
	)
	if err != nil {
		t.Fatalf("RenderManagedLaunchdPlist(off) failed: %v", err)
	}
	if ParseLaunchdRunAtLoad(plistOff) {
		t.Fatal("expected ParseLaunchdRunAtLoad == false")
	}
	if strings.Contains(plistOff, "<key>KeepAlive</key>") || strings.Contains(plistOff, "<key>SuccessfulExit</key>") {
		t.Fatalf("autoStart=false plist must omit KeepAlive/SuccessfulExit (launchd.plist(5) implies RunAtLoad=true):\n%s", plistOff)
	}
	if pExe, pData, pOvpn, ok := ParseLaunchdProgramArgs(plistOff); !ok ||
		pExe != "/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-server" ||
		pData != "/Library/Application Support/EnterpriseVPN/server" ||
		pOvpn != "/opt/openvpn & custom" {
		t.Fatalf("ParseLaunchdProgramArgs mismatch: ok=%v exe=%q data=%q ovpn=%q", ok, pExe, pData, pOvpn)
	}
	if disabled, found := ParseLaunchctlDisabled("disabled services = {\n\t\"com.enterprisevpn.server\" => true\n}\n", ManagedDarwinLaunchdLabel); !found || !disabled {
		t.Fatalf("ParseLaunchctlDisabled failed: disabled=%v found=%v", disabled, found)
	}
	if !strings.Contains(plistOff, "/opt/openvpn &amp; custom") {
		t.Fatalf("expected XML-escaped openvpn dir:\n%s", plistOff)
	}
	if _, err := RenderManagedLaunchdPlist("/bin/bad\nexe", "/tmp/data", "", true); err == nil {
		t.Fatal("expected newline control character rejection")
	}
}

func TestParseLaunchctlPrintAndOsascriptQuoting(t *testing.T) {
	t.Parallel()

	sample := "system/com.enterprisevpn.server = {\n\tstate = running\n\tpid = 4812\n}\n"
	loaded, st, pid := ParseLaunchctlPrintState(sample, 0)
	if !loaded || st != "running" || pid != 4812 {
		t.Fatalf("unexpected parse: loaded=%v state=%q pid=%d", loaded, st, pid)
	}
	if l2, _, _ := ParseLaunchctlPrintState("Could not find service", 113); l2 {
		t.Fatal("expected exit code 113 to report unloaded")
	}

	script, err := BuildDarwinOsascriptElevate(
		`/Applications/My App/enterprise-vpn-server`,
		[]string{"--data-dir", `/tmp/O'Brien "quoted" dir`, "ui"},
	)
	if err != nil {
		t.Fatalf("BuildDarwinOsascriptElevate failed: %v", err)
	}
	if !strings.HasPrefix(script, `do shell script "`) || !strings.HasSuffix(script, `" with administrator privileges`) {
		t.Fatalf("unexpected osascript structure: %s", script)
	}
	// Inside AppleScript double quotes, POSIX '\'' becomes '\\'' so AppleScript passes literal '\'' to /bin/sh.
	if !strings.Contains(script, `O'\\''Brien`) {
		t.Fatalf("expected AppleScript-escaped POSIX single-quote in osascript: %s", script)
	}
	if !strings.Contains(script, `\"quoted\"`) {
		t.Fatalf("expected AppleScript double-quote escaping in osascript: %s", script)
	}
}

func TestParseDarwinLsofLocalTCPPIDs(t *testing.T) {
	t.Parallel()

	// LAN-only listener on 198.51.100.25:7505 must be rejected; loopback must be preferred over wildcard.
	lsofOut := strings.Join([]string{
		"p9001",
		"n198.51.100.25:7505",
		"TST=LISTEN",
		"p9002",
		"n*:7505",
		"TST=LISTEN",
		"p9003",
		"n127.0.0.1:7505",
		"TST=LISTEN",
	}, "\n")
	if got := parseDarwinLsofLocalTCPPIDs(lsofOut, 7505); len(got) != 1 || got[0] != 9003 {
		t.Fatalf("expected loopback PID [9003], got %v", got)
	}

	lanOnly := "p9001\nn198.51.100.25:7505\nTST=LISTEN\n"
	if got := parseDarwinLsofLocalTCPPIDs(lanOnly, 7505); len(got) != 0 {
		t.Fatalf("expected LAN-only listener rejected, got %v", got)
	}

	wildOnly := "p9002\nn0.0.0.0:7505\nTST=LISTEN\n"
	if got := parseDarwinLsofLocalTCPPIDs(wildOnly, 7505); len(got) != 1 || got[0] != 9002 {
		t.Fatalf("expected wildcard PID [9002], got %v", got)
	}
}

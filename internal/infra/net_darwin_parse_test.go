package infra

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	"ovpn-manager/internal/domain"
)

func TestSelectDarwinLocalIPv4TCPPIDsExcludes127002AndIPv6Loopback(t *testing.T) {
	t.Parallel()

	// 1. 127.0.0.2, ::1, and IPv6-only tcp6 wildcard must NEVER poison 127.0.0.1 verification.
	sample := strings.Join([]string{
		"Active Internet connections (including servers)",
		"Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)     rhiwat shiwat    pid   epid  state    options",
		"tcp4       0      0  127.0.0.2.7505         *.*                    LISTEN      131072 131072 attacker:2002      0 0x0002",
		"tcp6       0      0  ::1.7505               *.*                    LISTEN      131072 131072 attacker6:2003     0 0x0002",
		"tcp6       0      0  *.7505                 *.*                    LISTEN      131072 131072 v6only:2004        0 0x0002",
		"tcp4       0      0  127.0.0.1.7505         *.*                    LISTEN      131072 131072 openvpn:11475      0 0x0002",
		"tcp46      0      0  *.7505                 *.*                    LISTEN      131072 131072 wild:3001          0 0x0002",
	}, "\n")
	entries := parseDarwinNetstatOutput(sample, domain.ProtoTCP)
	exactPIDs, anyPIDs, exactListen, anyListen := selectDarwinLocalIPv4TCPPIDs(entries, 7505)
	if !exactListen || !reflect.DeepEqual(exactPIDs, []int{11475}) {
		t.Fatalf("expected exact 127.0.0.1 PID [11475], got exactListen=%v exactPIDs=%v", exactListen, exactPIDs)
	}
	if !anyListen || !reflect.DeepEqual(anyPIDs, []int{3001}) {
		t.Fatalf("expected IPv4-capable wildcard PID [3001] (excluding tcp6-only 2004), got anyListen=%v anyPIDs=%v", anyListen, anyPIDs)
	}

	// 2. Poison-only (127.0.0.2, ::1, tcp6-only *) must report NOT listening on IPv4 127.0.0.1.
	poisonOnly := strings.Join([]string{
		"tcp4       0      0  127.0.0.2.7505         *.*                    LISTEN      131072 131072 attacker:2002      0 0x0002",
		"tcp6       0      0  ::1.7505               *.*                    LISTEN      131072 131072 attacker6:2003     0 0x0002",
		"tcp6       0      0  *.7505                 *.*                    LISTEN      131072 131072 v6only:2004        0 0x0002",
	}, "\n")
	e2 := parseDarwinNetstatOutput(poisonOnly, domain.ProtoTCP)
	ex2, any2, exL2, anyL2 := selectDarwinLocalIPv4TCPPIDs(e2, 7505)
	if exL2 || anyL2 || len(ex2) != 0 || len(any2) != 0 {
		t.Fatalf("expected poison-only entries completely excluded, got ex=%v(%v) any=%v(%v)", ex2, exL2, any2, anyL2)
	}

	// 3. ::ffff:127.0.0.1 matches as exact 127.0.0.1.
	mappedSample := "tcp46      0      0  ::ffff:127.0.0.1.7505  *.*                    LISTEN      131072 131072 openvpn:11476      0 0x0002\n"
	e3 := parseDarwinNetstatOutput(mappedSample, domain.ProtoTCP)
	ex3, _, exL3, _ := selectDarwinLocalIPv4TCPPIDs(e3, 7505)
	if !exL3 || !reflect.DeepEqual(ex3, []int{11476}) {
		t.Fatalf("expected ::ffff:127.0.0.1 PID [11476], got exL=%v ex=%v", exL3, ex3)
	}
}

func TestParseDarwinLsofLocalTCPPIDsExcludes127002AndIPv6Loopback(t *testing.T) {
	t.Parallel()

	poisonOnly := strings.Join([]string{
		"p2001",
		"n127.0.0.2:7505",
		"TST=LISTEN",
		"p2002",
		"n[::1]:7505",
		"TST=LISTEN",
	}, "\n")
	if got := parseDarwinLsofLocalTCPPIDs(poisonOnly, 7505); len(got) != 0 {
		t.Fatalf("expected 127.0.0.2 and [::1] excluded from lsof local IPv4 TCP PIDs, got %v", got)
	}

	// 127.0.0.2 and [::1] must not shadow wildcard 0.0.0.0 or [::].
	withWildcard := poisonOnly + "\np3001\nn[::]:7505\nTST=LISTEN\n"
	if got := parseDarwinLsofLocalTCPPIDs(withWildcard, 7505); !reflect.DeepEqual(got, []int{3001}) {
		t.Fatalf("expected wildcard PID [3001] unaffected by 127.0.0.2/[::1], got %v", got)
	}

	// [::ffff:127.0.0.1] matches as exact 127.0.0.1 and takes precedence over wildcard.
	withMapped := withWildcard + "p4001\nn[::ffff:127.0.0.1]:7505\nTST=LISTEN\n"
	if got := parseDarwinLsofLocalTCPPIDs(withMapped, 7505); !reflect.DeepEqual(got, []int{4001}) {
		t.Fatalf("expected [::ffff:127.0.0.1] PID [4001], got %v", got)
	}
}

func TestParseDarwinProcArgs2ExecPathAndLsofTxt(t *testing.T) {
	t.Parallel()

	// Build realistic KERN_PROCARGS2 payload: 4-byte argc + real exec_path + NUL padding + spoofed argv[0].
	var buf []byte
	var argc [4]byte
	binary.LittleEndian.PutUint32(argc[:], 2)
	buf = append(buf, argc[:]...)
	wantExe := "/Library/Application Support/EnterpriseVPN/runtime/abcdef0123456789/bin/openvpn"
	buf = append(buf, []byte(wantExe)...)
	buf = append(buf, 0, 0, 0)
	buf = append(buf, []byte("/usr/bin/spoofed-argv0\x00--config\x00")...)

	gotExe, ok := parseDarwinProcArgs2ExecPath(buf)
	if !ok || gotExe != wantExe {
		t.Fatalf("parseDarwinProcArgs2ExecPath = (%q, %v), want (%q, true)", gotExe, ok, wantExe)
	}

	// Reject truncated / missing-NUL / empty payloads.
	for _, bad := range [][]byte{
		nil,
		{1, 0, 0, 0},
		{1, 0, 0, 0, 0},
		append([]byte{1, 0, 0, 0}, []byte("/no-nul-terminator")...),
	} {
		if exe, ok := parseDarwinProcArgs2ExecPath(bad); ok {
			t.Fatalf("expected bad procargs2 rejected, got %q", exe)
		}
	}

	// lsof -nP -a -p <pid> -d txt -Fn output preserves spaces and selects main binary before dyld.
	lsofTxt := strings.Join([]string{
		"p11475",
		"n/Library/Application Support/EnterpriseVPN/runtime/abcdef0123456789/bin/openvpn",
		"n/usr/lib/dyld",
		"n/usr/lib/libSystem.B.dylib",
	}, "\n")
	gotTxt, ok := parseDarwinLsofTxtExecPath(lsofTxt)
	if !ok || gotTxt != wantExe {
		t.Fatalf("parseDarwinLsofTxtExecPath = (%q, %v), want (%q, true)", gotTxt, ok, wantExe)
	}
	if exe, ok := parseDarwinLsofTxtExecPath("p11475\n"); ok {
		t.Fatalf("expected empty lsof txt rejected, got %q", exe)
	}
}

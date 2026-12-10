//go:build windows

package infra

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/windows"
)

func TestVerifyWindowsProcessIdentityMatchMatrix(t *testing.T) {
	t.Parallel()

	localSystem := windowsProcessIdentity{userSID: "S-1-5-18", privileged: true}
	elevatedAdmin := windowsProcessIdentity{userSID: "S-1-5-21-1000-2000-3000-500", privileged: true}
	standardSameUser := windowsProcessIdentity{userSID: "S-1-5-21-1000-2000-3000-500", privileged: false}
	standardOtherUser := windowsProcessIdentity{userSID: "S-1-5-21-1000-2000-3000-1001", privileged: false}
	emptyID := windowsProcessIdentity{}

	cases := []struct {
		name     string
		self     windowsProcessIdentity
		listener windowsProcessIdentity
		want     bool
	}{
		{"system_accepts_system", localSystem, localSystem, true},
		{"system_accepts_elevated_admin", localSystem, elevatedAdmin, true},
		{"elevated_admin_accepts_system", elevatedAdmin, localSystem, true},
		{"elevated_admin_accepts_elevated_admin", elevatedAdmin, elevatedAdmin, true},
		{"elevated_admin_rejects_unelevated_split_token", elevatedAdmin, standardSameUser, false},
		{"elevated_admin_rejects_standard_other_user", elevatedAdmin, standardOtherUser, false},
		{"system_rejects_standard_user", localSystem, standardOtherUser, false},
		{"standard_accepts_same_user", standardSameUser, standardSameUser, true},
		{"standard_accepts_same_user_case_insensitive", standardSameUser, windowsProcessIdentity{userSID: "s-1-5-21-1000-2000-3000-500"}, true},
		{"standard_rejects_other_user", standardSameUser, standardOtherUser, false},
		{"standard_rejects_system_sid", standardSameUser, localSystem, false},
		{"empty_self_rejects_empty_listener", emptyID, emptyID, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := verifyWindowsProcessIdentityMatch(tc.self, tc.listener); got != tc.want {
				t.Fatalf("verifyWindowsProcessIdentityMatch(%+v, %+v) = %v, want %v", tc.self, tc.listener, got, tc.want)
			}
		})
	}
}

func TestVerifyLocalTCPPortOwnerTokenEnforcement(t *testing.T) {
	t.Parallel()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	// 1. Live OS token inspection for current process matches itself cleanly.
	selfID, err := queryCurrentWindowsProcessIdentity()
	if err != nil || selfID.userSID == "" {
		t.Fatalf("queryCurrentWindowsProcessIdentity failed: id=%+v err=%v", selfID, err)
	}
	pidID, err := queryWindowsProcessIdentity(uint32(os.Getpid()))
	if err != nil || pidID != selfID {
		t.Fatalf("queryWindowsProcessIdentity(self) = %+v err=%v, want %+v", pidID, err, selfID)
	}
	if err := NewSystemNetworkInspector().VerifyLocalTCPPortOwner(port, selfExe); err != nil {
		t.Fatalf("VerifyLocalTCPPortOwner failed for own process: %v", err)
	}

	// 2. Privileged caller rejects non-privileged listener even when exe path matches (prevents UAC split-token hijack).
	inspSplitHijack := &WindowsNetworkInspector{
		querySelfIdentityFn: func() (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-21-1-2-3-500", privileged: true}, nil
		},
		queryProcessIdentityFn: func(uint32) (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-21-1-2-3-500", privileged: false}, nil
		},
	}
	if err := inspSplitHijack.VerifyLocalTCPPortOwner(port, selfExe); !errors.Is(err, ErrMgmtOwnerMismatch) {
		t.Fatalf("expected ErrMgmtOwnerMismatch for privileged caller vs non-privileged listener, got %v", err)
	}

	// 3. Privileged caller accepts LocalSystem listener with matching exe path.
	inspSystemOK := &WindowsNetworkInspector{
		querySelfIdentityFn: func() (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-21-1-2-3-500", privileged: true}, nil
		},
		queryProcessIdentityFn: func(uint32) (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-18", privileged: true}, nil
		},
	}
	if err := inspSystemOK.VerifyLocalTCPPortOwner(port, selfExe); err != nil {
		t.Fatalf("expected privileged caller to accept LocalSystem listener, got %v", err)
	}

	// 4. Privileged caller fails closed on ANY token query error (including access denied).
	inspPrivAccessDenied := &WindowsNetworkInspector{
		querySelfIdentityFn: func() (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-18", privileged: true}, nil
		},
		queryProcessIdentityFn: func(uint32) (windowsProcessIdentity, error) {
			return windowsProcessIdentity{}, windows.ERROR_ACCESS_DENIED
		},
	}
	if err := inspPrivAccessDenied.VerifyLocalTCPPortOwner(port, selfExe); !errors.Is(err, ErrMgmtOwnerMismatch) {
		t.Fatalf("expected privileged caller to fail closed with ErrMgmtOwnerMismatch on token error, got %v", err)
	}

	// 5. Non-privileged caller rejects different user SID and reports ErrPermissionDenied on access denied.
	inspDiffUser := &WindowsNetworkInspector{
		querySelfIdentityFn: func() (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-21-1-2-3-1001", privileged: false}, nil
		},
		queryProcessIdentityFn: func(uint32) (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-21-1-2-3-1002", privileged: false}, nil
		},
	}
	if err := inspDiffUser.VerifyLocalTCPPortOwner(port, selfExe); !errors.Is(err, ErrMgmtOwnerMismatch) {
		t.Fatalf("expected ErrMgmtOwnerMismatch for different standard user, got %v", err)
	}

	inspUnprivAccessDenied := &WindowsNetworkInspector{
		querySelfIdentityFn: func() (windowsProcessIdentity, error) {
			return windowsProcessIdentity{userSID: "S-1-5-21-1-2-3-1001", privileged: false}, nil
		},
		queryProcessIdentityFn: func(uint32) (windowsProcessIdentity, error) {
			return windowsProcessIdentity{}, windows.ERROR_ACCESS_DENIED
		},
	}
	if err := inspUnprivAccessDenied.VerifyLocalTCPPortOwner(port, selfExe); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("expected ErrPermissionDenied for unprivileged caller hitting access denied, got %v", err)
	}

	// 6. Failure to inspect own process token fails closed.
	inspSelfErr := &WindowsNetworkInspector{
		querySelfIdentityFn: func() (windowsProcessIdentity, error) {
			return windowsProcessIdentity{}, errors.New("token query boom")
		},
	}
	if err := inspSelfErr.VerifyLocalTCPPortOwner(port, selfExe); !errors.Is(err, ErrMgmtOwnerMismatch) {
		t.Fatalf("expected ErrMgmtOwnerMismatch when current process token inspection fails, got %v", err)
	}
}

func TestSelectLocalIPv4TCPListenerPIDsExact127001Only(t *testing.T) {
	t.Parallel()

	// 1. 127.0.0.2 and ::1 must NEVER poison 127.0.0.1 verification.
	listeners := []socketListener{
		{addr: netip.MustParseAddr("127.0.0.2"), port: 7505, pid: 2002},
		{addr: netip.MustParseAddr("::1"), port: 7505, pid: 2003},
		{addr: netip.MustParseAddr("127.0.0.1"), port: 7505, pid: 1001},
		{addr: netip.MustParseAddr("0.0.0.0"), port: 7505, pid: 3001},
	}
	if got := selectLocalIPv4TCPListenerPIDs(listeners, 7505); !reflect.DeepEqual(got, []uint32{1001}) {
		t.Fatalf("expected ONLY exact 127.0.0.1 PID [1001], got %v", got)
	}

	// 2. Only 127.0.0.2 and ::1 -> must return empty (NOT listening on 127.0.0.1).
	poisonOnly := []socketListener{
		{addr: netip.MustParseAddr("127.0.0.2"), port: 7505, pid: 2002},
		{addr: netip.MustParseAddr("127.255.255.254"), port: 7505, pid: 2004},
		{addr: netip.MustParseAddr("::1"), port: 7505, pid: 2003},
	}
	if got := selectLocalIPv4TCPListenerPIDs(poisonOnly, 7505); len(got) != 0 {
		t.Fatalf("expected 127.0.0.2+ and ::1 excluded, got %v", got)
	}

	// 3. ::ffff:127.0.0.1 matches as exact 127.0.0.1 and shadows wildcard :: / 0.0.0.0.
	mappedExact := []socketListener{
		{addr: netip.MustParseAddr("::"), port: 7505, pid: 3002},
		{addr: netip.MustParseAddr("::ffff:127.0.0.1"), port: 7505, pid: 1002},
	}
	if got := selectLocalIPv4TCPListenerPIDs(mappedExact, 7505); !reflect.DeepEqual(got, []uint32{1002}) {
		t.Fatalf("expected ::ffff:127.0.0.1 PID [1002], got %v", got)
	}

	// 4. Wildcard 0.0.0.0 / :: is returned when no exact 127.0.0.1 exists (127.0.0.2 / ::1 cannot shadow wildcard).
	wildWithPoison := []socketListener{
		{addr: netip.MustParseAddr("127.0.0.2"), port: 7505, pid: 2002},
		{addr: netip.MustParseAddr("::1"), port: 7505, pid: 2003},
		{addr: netip.MustParseAddr("::"), port: 7505, pid: 3002},
	}
	if got := selectLocalIPv4TCPListenerPIDs(wildWithPoison, 7505); !reflect.DeepEqual(got, []uint32{3002}) {
		t.Fatalf("expected wildcard PID [3002] unaffected by 127.0.0.2/::1, got %v", got)
	}
}

func TestVerifyLocalTCPPortOwnerIgnores127002AndIPv6Loopback(t *testing.T) {
	t.Parallel()

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	insp := NewSystemNetworkInspector()

	// Listener bound ONLY on 127.0.0.2 must NOT be treated as listening on 127.0.0.1.
	if ln2, err := net.Listen("tcp4", "127.0.0.2:0"); err == nil {
		defer ln2.Close()
		port2 := ln2.Addr().(*net.TCPAddr).Port
		if err := insp.VerifyLocalTCPPortOwner(port2, selfExe); err == nil {
			t.Fatalf("expected 127.0.0.2:%d NOT to match 127.0.0.1 listener verification", port2)
		}
	}

	// Listener bound ONLY on [::1] must NOT be treated as listening on 127.0.0.1.
	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer ln6.Close()
		port6 := ln6.Addr().(*net.TCPAddr).Port
		if err := insp.VerifyLocalTCPPortOwner(port6, selfExe); err == nil {
			t.Fatalf("expected [::1]:%d NOT to match 127.0.0.1 listener verification", port6)
		}
	}
}

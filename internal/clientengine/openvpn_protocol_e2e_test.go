package clientengine

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
	"ovpn-manager/internal/infra"
)

type realProtocolServer struct {
	ovpnExe      string
	dataDir      string
	serverLog    string
	usersCSV     string
	mgmtPWPath   string
	vpnPort      int
	mgmtPort     int
	pki          e2ePKI
	mgmtClient   *infra.MgmtClient
	ledger       *infra.ActiveSessionLedger
	username     string
	password     string
	passwordHash string
	stop         func()
}

func startRealProtocolServer(t *testing.T, duplicateCN bool, extraCLIArgs ...string) *realProtocolServer {
	t.Helper()

	ovpnExe := extractBundledOpenVPNForE2E(t)
	pki := generateE2EPKI(t)

	dataDir := t.TempDir()
	for _, sub := range []string{"config", "pki", "ccd", "tmp", "logs"} {
		if err := os.MkdirAll(filepath.Join(dataDir, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	caPath := filepath.Join(dataDir, "pki", "ca.crt")
	certPath := filepath.Join(dataDir, "pki", "server.crt")
	keyPath := filepath.Join(dataDir, "pki", "server.key")
	taPath := filepath.Join(dataDir, "pki", "ta.key")
	for p, content := range map[string]string{
		caPath:   pki.caCertPEM,
		certPath: pki.serverCertPEM,
		keyPath:  pki.serverKeyPEM,
		taPath:   pki.tlsCryptPEM,
	} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mgmtPW, err := randomHexToken(16)
	if err != nil {
		t.Fatal(err)
	}
	mgmtPWPath := filepath.Join(dataDir, "management.pw")
	if err := os.WriteFile(mgmtPWPath, []byte(mgmtPW+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	username := "e2e_alice"
	password := "Proto!Pass#2026"
	hash, err := domain.HashPassword(password, 0)
	if err != nil {
		t.Fatal(err)
	}
	usersCSV := filepath.Join(dataDir, "users.csv")
	acct := domain.Account{
		Username:     username,
		PasswordHash: hash,
		Enabled:      true,
	}
	csvBytes, err := domain.EncodeUsersCSV([]domain.Account{acct})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(usersCSV, csvBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	vpnPort := allocateFreeUDPPort(t)
	mgmtPort, err := allocateLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	for mgmtPort == vpnPort {
		mgmtPort, err = allocateLoopbackPort()
		if err != nil {
			t.Fatal(err)
		}
	}

	serverLog := filepath.Join(dataDir, "logs", "server.log")
	statusLog := filepath.Join(dataDir, "logs", "status.log")
	serverPaths := domain.ServerPaths{
		CACert:           caPath,
		ServerCert:       certPath,
		ServerKey:        keyPath,
		TAKey:            taPath,
		TmpDir:           filepath.Join(dataDir, "tmp"),
		AuthExe:          testExe,
		AuthDataDir:      dataDir,
		AuthOpenVPNDir:   filepath.Dir(filepath.Dir(ovpnExe)),
		CCDDir:           filepath.Join(dataDir, "ccd"),
		StatusLog:        statusLog,
		ServerLog:        serverLog,
		MgmtPasswordFile: mgmtPWPath,
	}
	netCfg := domain.ServerNetworkConfig{
		BindIP:         "127.0.0.1",
		Port:           vpnPort,
		Proto:          domain.ProtoUDP,
		VPNNetwork:     "10.97.0.0/24",
		DuplicateCN:    duplicateCN,
		AuthTokenHours: 24,
		MaxClients:     16,
		Verb:           3,
	}
	cfgText, err := domain.BuildServerConfig(serverPaths, netCfg, mgmtPort, nil)
	if err != nil {
		t.Fatalf("BuildServerConfig: %v", err)
	}

	serverConfPath := filepath.Join(dataDir, "config", "server.ovpn")
	if err := os.WriteFile(serverConfPath, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}

	srvArgs := append([]string{"--config", serverConfPath}, e2eServerExtraArgs()...)
	srvArgs = append(srvArgs, extraCLIArgs...)

	srvCtx, srvCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(srvCtx, ovpnExe, srvArgs...)
	cmd.Dir = dataDir
	var srvOut bytes.Buffer
	cmd.Stdout = &srvOut
	cmd.Stderr = &srvOut
	configureE2EServerCmd(cmd)
	if err := cmd.Start(); err != nil {
		srvCancel()
		t.Fatalf("start real openvpn server: %v", err)
	}

	stop := func() {
		srvCancel()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}
	t.Cleanup(stop)

	mgmt := &infra.MgmtClient{
		Host:         "127.0.0.1",
		Port:         mgmtPort,
		PasswordFile: mgmtPWPath,
		DialTimeout:  500 * time.Millisecond,
		IOTimeout:    2 * time.Second,
	}
	readyDeadline := time.Now().Add(15 * time.Second)
	serverReady := false
	for time.Now().Before(readyDeadline) {
		if err := mgmt.Ping(); err == nil {
			rawLog, _ := os.ReadFile(serverLog)
			if strings.Contains(string(rawLog), "Initialization Sequence Completed") {
				serverReady = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !serverReady {
		pingErr := mgmt.Ping()
		rawLog, _ := os.ReadFile(serverLog)
		t.Fatalf("real openvpn server did not reach Initialization Sequence Completed (ping=%v)\nstdout/stderr:\n%s\nserver.log:\n%s", pingErr, srvOut.String(), string(rawLog))
	}

	return &realProtocolServer{
		ovpnExe:      ovpnExe,
		dataDir:      dataDir,
		serverLog:    serverLog,
		usersCSV:     usersCSV,
		mgmtPWPath:   mgmtPWPath,
		vpnPort:      vpnPort,
		mgmtPort:     mgmtPort,
		pki:          pki,
		mgmtClient:   mgmt,
		ledger:       &infra.ActiveSessionLedger{DataDir: dataDir, ACL: &infra.NoopACLManager{}},
		username:     username,
		password:     password,
		passwordHash: hash,
		stop:         stop,
	}
}

func (s *realProtocolServer) buildClientOVPN(extraDirectives ...string) string {
	lines := []string{
		"client",
		"dev tun",
		"proto udp",
		fmt.Sprintf("remote 127.0.0.1 %d", s.vpnPort),
		"resolv-retry infinite",
		"nobind",
		"persist-key",
		"persist-tun",
		"remote-cert-tls server",
		"data-ciphers AES-256-GCM",
		"tls-version-min 1.3",
		"auth-user-pass",
		"auth-nocache",
		"verb 3",
	}
	lines = append(lines, extraDirectives...)
	lines = append(lines,
		"<ca>",
		strings.TrimSpace(s.pki.caCertPEM),
		"</ca>",
		"<tls-crypt>",
		strings.TrimSpace(s.pki.tlsCryptPEM),
		"</tls-crypt>",
	)
	return strings.Join(lines, "\n") + "\n"
}

func (s *realProtocolServer) readServerLog() string {
	raw, _ := os.ReadFile(s.serverLog)
	return string(raw)
}

func waitEngineConnected(t *testing.T, eng *SessionEngine, srv *realProtocolServer, timeout time.Duration) SessionSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		snap := eng.Snapshot()
		if snap.Stage == StageConnected && strings.HasPrefix(snap.VirtualIP, "10.97.0.") {
			return snap
		}
		if snap.Stage == StageFailed {
			t.Fatalf("engine failed while waiting for StageConnected: %+v\nserver.log:\n%s", snap, srv.readServerLog())
		}
		time.Sleep(60 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for StageConnected, last=%+v\nserver.log:\n%s", eng.Snapshot(), srv.readServerLog())
	return SessionSnapshot{}
}

// TestRealOpenVPN2710RenegSecAuthGenTokenAndDisableKick validates real OpenVPN 2.7.10
// `reneg-sec` + `auth-gen-token 86400 external-auth` + real `authverify.Run` fast-path:
//  1. Active client survives >= 2 live TLS key renegotiations via 91-char SESS_ID_AT_ token
//     without dropping StageConnected.
//  2. Disabling the user in users.csv causes the very next renegotiation to deny the token
//     and terminate the client with ErrCodeAuthFailed (zero infinite loop).
func TestRealOpenVPN2710RenegSecAuthGenTokenAndDisableKick(t *testing.T) {
	// OpenVPN's key transition holds the previous key active for up to `hand-window` seconds after
	// each TLS handshake, while OpenVPN 2.7 requires the auth-gen-token renewal window
	// (2 * server reneg-sec) >= 4 * hand-window. Keeping `hand-window=4` well below client
	// `reneg-sec=12` (with `keepalive 1 20`) guarantees every key transition completes ~8s before
	// the next soft reset, so renewed `PUSH_REPLY,auth-token` control messages are never overlapped
	// by an in-flight key transition. Server `reneg-sec=16` yields a 32s renewal window; surviving
	// 4 live renegotiations (~48s > 32s) proves the client applies renewed tokens end-to-end.
	srv := startRealProtocolServer(t, false, "--keepalive", "1", "20", "--hand-window", "4", "--reneg-sec", "16")
	clientOVPN := srv.buildClientOVPN("route-delay 0", "hand-window 4", "reneg-sec 12")

	prof := domain.ClientOverlayProfile{
		ProfileName: "e2e-reneg",
		ServerHost:  "127.0.0.1",
		Port:        srv.vpnPort,
		Proto:       domain.ProtoUDP,
	}

	var renewedCount atomic.Int32
	eng := NewSessionEngine(EngineOptions{
		Runtime:             &realOpenVPNDevNullRuntime{openvpnExe: srv.ovpnExe},
		TempBaseDir:         t.TempDir(),
		DialTimeout:         8 * time.Second,
		HandshakeTimeout:    20 * time.Second,
		GracefulStopTimeout: 3 * time.Second,
		ReconnectBackoffs:   []time.Duration{400 * time.Millisecond, 800 * time.Millisecond},
		OnChange: func(snap SessionSnapshot) {
			cnt := int32(0)
			for _, entry := range snap.Logs {
				if strings.Contains(entry.Message, "PUSH: Received control message: 'PUSH_REPLY,auth-token") {
					cnt++
				}
			}
			for {
				cur := renewedCount.Load()
				if cnt <= cur || renewedCount.CompareAndSwap(cur, cnt) {
					break
				}
			}
		},
	})
	defer eng.Disconnect()

	holder := TunnelLockHolder{Mode: TunnelModeDesktop, ProfileName: prof.ProfileName, ProfileHash: ProfileHash(prof)}
	if err := eng.startConfiguredSession(prof, clientOVPN, srv.username, srv.password, holder); err != nil {
		t.Fatalf("startConfiguredSession: %v", err)
	}
	_ = waitEngineConnected(t, eng, srv, 20*time.Second)

	// Wait for at least 4 live client-initiated TLS renegotiations (~48s, strictly past the initial 32s
	// auth-gen-token renewal window) while staying continuously StageConnected. On each renegotiation,
	// the server validates the SESS_ID_AT_ token via auth-verify and emits a renewal PUSH_REPLY,auth-token.
	renegDeadline := time.Now().Add(90 * time.Second)
	renewTokenMarker := "SENT CONTROL [" + srv.username + "]: 'PUSH_REPLY,auth-token"
	for time.Now().Before(renegDeadline) {
		snap := eng.Snapshot()
		if snap.Stage != StageConnected {
			t.Fatalf("client dropped during live auth-gen-token renegotiation: %+v\nserver.log:\n%s", snap, srv.readServerLog())
		}
		if strings.Count(srv.readServerLog(), renewTokenMarker) >= 4 && renewedCount.Load() >= 3 {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if cnt := strings.Count(srv.readServerLog(), renewTokenMarker); cnt < 4 {
		t.Fatalf("expected >= 4 live auth-token renegotiation renewals in server.log, got %d\nserver.log:\n%s", cnt, srv.readServerLog())
	}
	snapAfterReneg := eng.Snapshot()
	if snapAfterReneg.Stage != StageConnected {
		t.Fatalf("expected client still StageConnected after 4 renegotiations, got %+v", snapAfterReneg)
	}
	if got := renewedCount.Load(); got < 3 {
		t.Fatalf("expected client to receive >= 3 renewed PUSH_REPLY,auth-token messages, got %d, logs=%+v\nserver.log:\n%s", got, snapAfterReneg.Logs, srv.readServerLog())
	}

	// Disable account in users.csv -> next renegotiation (~12-22s) must deny the auth-token and halt client.
	disabled := domain.Account{
		Username:     srv.username,
		PasswordHash: srv.passwordHash,
		Enabled:      false,
	}
	disabledCSV, err := domain.EncodeUsersCSV([]domain.Account{disabled})
	if err != nil {
		t.Fatalf("EncodeUsersCSV: %v", err)
	}
	if err := infra.AtomicWriteBytes(srv.usersCSV, disabledCSV, 0o600, nil); err != nil {
		t.Fatalf("write disabled users.csv: %v", err)
	}

	select {
	case <-eng.WaitDone():
	case <-time.After(45 * time.Second):
		t.Fatalf("client did not terminate after account disable during renegotiation, snap=%+v\nserver.log:\n%s", eng.Snapshot(), srv.readServerLog())
	}
	finalSnap := eng.Snapshot()
	if finalSnap.Stage != StageFailed || finalSnap.ErrorCode != ErrCodeAuthFailed {
		t.Fatalf("expected StageFailed/ErrCodeAuthFailed after disable-on-reneg, got %+v\nserver.log:\n%s", finalSnap, srv.readServerLog())
	}
}

// TestRealOpenVPN2710CrossDeviceKickAndAdminKickCircuitBreaker validates the complete real
// OpenVPN 2.7.10 single-login mutual exclusion and admin kick circuit breaker:
//  1. Device A connects -> StageConnected.
//  2. Device B connects with the same username -> real `auth-verify` (exit 2) spawns detached
//     `auth-evict` -> `client-kill <CID_A> HALT,SESSION_REPLACED` -> Device A halts immediately
//     with ErrCodeSessionReplaced (ZERO reconnect / counter-kick) while Device B stays connected.
//  3. Admin marks user kicked in ledger and sends `client-kill <CID_B> HALT,ADMIN_KICK` ->
//     Device B halts immediately with ErrCodeAdminKick (ZERO reconnect).
func TestRealOpenVPN2710CrossDeviceKickAndAdminKickCircuitBreaker(t *testing.T) {
	srv := startRealProtocolServer(t, false)
	clientOVPN := srv.buildClientOVPN()

	prof := domain.ClientOverlayProfile{
		ProfileName: "e2e-kick",
		ServerHost:  "127.0.0.1",
		Port:        srv.vpnPort,
		Proto:       domain.ProtoUDP,
	}

	var reconnA, reconnB atomic.Int32
	engA := NewSessionEngine(EngineOptions{
		Runtime:             &realOpenVPNDevNullRuntime{openvpnExe: srv.ovpnExe},
		TempBaseDir:         t.TempDir(),
		DialTimeout:         8 * time.Second,
		HandshakeTimeout:    15 * time.Second,
		GracefulStopTimeout: 3 * time.Second,
		ReconnectBackoffs:   []time.Duration{300 * time.Millisecond, 600 * time.Millisecond},
		OnChange: func(snap SessionSnapshot) {
			if snap.Stage == StageReconnecting {
				reconnA.Add(1)
			}
		},
	})
	defer engA.Disconnect()

	engB := NewSessionEngine(EngineOptions{
		Runtime:             &realOpenVPNDevNullRuntime{openvpnExe: srv.ovpnExe},
		TempBaseDir:         t.TempDir(),
		DialTimeout:         8 * time.Second,
		HandshakeTimeout:    15 * time.Second,
		GracefulStopTimeout: 3 * time.Second,
		ReconnectBackoffs:   []time.Duration{300 * time.Millisecond, 600 * time.Millisecond},
		OnChange: func(snap SessionSnapshot) {
			if snap.Stage == StageReconnecting {
				reconnB.Add(1)
			}
		},
	})
	defer engB.Disconnect()

	holderA := TunnelLockHolder{Mode: TunnelModeDesktop, ProfileName: "device-a", ProfileHash: ProfileHash(prof)}
	if err := engA.startConfiguredSession(prof, clientOVPN, srv.username, srv.password, holderA); err != nil {
		t.Fatalf("Device A startConfiguredSession: %v", err)
	}
	_ = waitEngineConnected(t, engA, srv, 15*time.Second)

	// Confirm OpenVPN status 3 registers Device A before Device B logs in.
	statusDeadline := time.Now().Add(5 * time.Second)
	seenA := false
	for time.Now().Before(statusDeadline) {
		sessions, err := srv.mgmtClient.FetchStatusV3()
		if err == nil && len(sessions) == 1 && sessions[0].CN == srv.username {
			seenA = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !seenA {
		t.Fatalf("Device A not visible in OpenVPN status 3\nserver.log:\n%s", srv.readServerLog())
	}

	// Device B logs in with the same account -> detached auth-evict kicks Device A with HALT,SESSION_REPLACED.
	holderB := TunnelLockHolder{Mode: TunnelModeDesktop, ProfileName: "device-b", ProfileHash: ProfileHash(prof)}
	if err := engB.startConfiguredSession(prof, clientOVPN, srv.username, srv.password, holderB); err != nil {
		t.Fatalf("Device B startConfiguredSession: %v", err)
	}

	select {
	case <-engA.WaitDone():
	case <-time.After(15 * time.Second):
		t.Fatalf("Device A was not evicted by Device B login, snapA=%+v, snapB=%+v\nserver.log:\n%s",
			engA.Snapshot(), engB.Snapshot(), srv.readServerLog())
	}
	snapA := engA.Snapshot()
	if snapA.Stage != StageFailed || snapA.ErrorCode != ErrCodeSessionReplaced {
		t.Fatalf("expected Device A StageFailed/ErrCodeSessionReplaced, got %+v\nserver.log:\n%s", snapA, srv.readServerLog())
	}
	if got := reconnA.Load(); got != 0 {
		t.Fatalf("expected Device A zero reconnects after SESSION_REPLACED, got %d", got)
	}

	_ = waitEngineConnected(t, engB, srv, 15*time.Second)
	// Confirm Device A stays dead and does not counter-kick Device B.
	time.Sleep(800 * time.Millisecond)
	if snap := engB.Snapshot(); snap.Stage != StageConnected {
		t.Fatalf("expected Device B to remain StageConnected after evicting Device A, got %+v", snap)
	}

	// Admin kicks Device B -> ledger.MarkKicked + KillCommonNameWithReason(..., HALT,ADMIN_KICK).
	if err := srv.ledger.MarkKicked(srv.username, nil); err != nil {
		t.Fatalf("ledger.MarkKicked: %v", err)
	}
	if err := srv.mgmtClient.KillCommonNameWithReason(srv.username, infra.MgmtHaltAdminKick); err != nil {
		t.Fatalf("KillCommonNameWithReason: %v", err)
	}

	select {
	case <-engB.WaitDone():
	case <-time.After(15 * time.Second):
		t.Fatalf("Device B did not halt after ADMIN_KICK, snapB=%+v\nserver.log:\n%s", engB.Snapshot(), srv.readServerLog())
	}
	snapB := engB.Snapshot()
	if snapB.Stage != StageFailed || snapB.ErrorCode != ErrCodeAdminKick {
		t.Fatalf("expected Device B StageFailed/ErrCodeAdminKick, got %+v\nserver.log:\n%s", snapB, srv.readServerLog())
	}
	if got := reconnB.Load(); got != 0 {
		t.Fatalf("expected Device B zero reconnects after ADMIN_KICK, got %d", got)
	}
}

package clientengine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockProcess struct {
	pid    int
	done   chan error
	once   sync.Once
	killed bool
	mu     sync.Mutex
}

func newMockProcess() *mockProcess {
	return &mockProcess{pid: os.Getpid(), done: make(chan error, 1)}
}

func (p *mockProcess) PID() int { return p.pid }
func (p *mockProcess) Wait() error {
	return <-p.done
}
func (p *mockProcess) finish(err error) {
	p.once.Do(func() {
		p.done <- err
	})
}
func (p *mockProcess) Kill() error {
	p.mu.Lock()
	p.killed = true
	p.mu.Unlock()
	p.finish(errors.New("killed"))
	return nil
}
func (p *mockProcess) Close() error { return nil }

type mockMgmtBehavior func(conn net.Conn, expectedPass string, proc *mockProcess, ovpnText string)

type mockRuntime struct {
	elevated         bool
	prepareErr       error
	prepareFn        func(attempt int32) error
	transientInspect atomic.Bool
	overridePID      int
	earlyExitErr     error
	behavior         mockMgmtBehavior
	t                *testing.T

	mu           sync.Mutex
	capturedArgs []string
	capturedOVPN string
	pwFilePath   string
	sessDir      string
	startCount   int
	inspectCount atomic.Int32
	prepareCount atomic.Int32
}

func (m *mockRuntime) Inspect() RuntimeStatus {
	m.inspectCount.Add(1)
	transient := m.transientInspect.Load()
	return RuntimeStatus{
		OS:           "test",
		Arch:         "amd64",
		IsElevated:   m.elevated,
		CanElevate:   !m.elevated,
		EngineReady:  !transient,
		DriverReady:  true,
		AdapterReady: !transient,
		Summary:      "mock runtime",
		Transient:    transient,
	}
}

func (m *mockRuntime) Prepare(_ context.Context, logf func(string)) (PreparedEngine, error) {
	n := m.prepareCount.Add(1)
	if m.prepareFn != nil {
		if err := m.prepareFn(n); err != nil {
			return PreparedEngine{}, err
		}
	}
	if m.prepareErr != nil {
		return PreparedEngine{}, m.prepareErr
	}
	if logf != nil {
		logf("mock runtime ready")
	}
	return PreparedEngine{OpenVPNPath: "mock-openvpn"}, nil
}

func (m *mockRuntime) ElevateSelf(_ []string) error { return nil }

func (m *mockRuntime) StartProcess(_ context.Context, _ string, args []string, workDir string) (ManagedProcess, error) {
	var configPath, pwPath string
	var mgmtPort int
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 < len(args) {
				configPath = args[i+1]
			}
		case "--management":
			if i+3 < len(args) {
				mgmtPort, _ = strconv.Atoi(args[i+2])
				pwPath = args[i+3]
			}
		}
	}
	ovpnBytes, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}
	pwBytes, err := os.ReadFile(pwPath)
	if err != nil {
		return nil, err
	}
	expectedPass := strings.TrimSpace(string(pwBytes))

	m.mu.Lock()
	m.capturedArgs = append([]string(nil), args...)
	m.capturedOVPN = string(ovpnBytes)
	m.pwFilePath = pwPath
	m.sessDir = workDir
	m.startCount++
	m.mu.Unlock()

	proc := newMockProcess()
	if m.overridePID > 0 {
		proc.pid = m.overridePID
	}

	if m.earlyExitErr != nil {
		go func() {
			time.Sleep(40 * time.Millisecond)
			proc.finish(m.earlyExitErr)
		}()
		return proc, nil
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mgmtPort))
	if err != nil {
		return nil, err
	}

	go func() {
		defer ln.Close()
		conn, err := ln.Accept()
		if err != nil {
			proc.finish(err)
			return
		}
		defer conn.Close()
		m.behavior(conn, expectedPass, proc, string(ovpnBytes))
	}()
	return proc, nil
}

// handleStandardInitCmd replies strictly per OpenVPN 2.7.10 management wire semantics.
func handleStandardInitCmd(conn net.Conn, cmd string) bool {
	switch cmd {
	case "state on":
		_, _ = io.WriteString(conn, "SUCCESS: real-time state notification set to ON\r\n")
		return true
	case "bytecount 1":
		_, _ = io.WriteString(conn, "SUCCESS: bytecount interval changed\r\n")
		return true
	case "log on all":
		_, _ = io.WriteString(conn, "1700000000,I,OpenVPN 2.7.10 mock ready\r\n")
		_, _ = io.WriteString(conn, "END\r\n")
		return true
	case "hold off":
		_, _ = io.WriteString(conn, "SUCCESS: hold=OFF\r\n")
		return true
	default:
		return false
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", timeout)
}

func TestSessionEngineFullHandshakeTrafficAndGracefulDisconnect(t *testing.T) {
	prof := makeTestProfile(t)
	secretPass := `Pass"With\Quotes&123`

	var (
		gotUserLine  string
		gotPassLine  string
		gotSIGTERM   bool
		handshakeMu  sync.Mutex
		cmdOrder     []string
		pipelinedErr string
	)

	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			// Real OpenVPN sends "ENTER PASSWORD:" without a trailing newline.
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			pwLine, err := reader.ReadString('\n')
			if err != nil || strings.TrimSpace(pwLine) != expectedPass {
				_, _ = io.WriteString(conn, "ERROR: bad password\r\n")
				proc.finish(errors.New("bad mgmt password"))
				return
			}
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			_, _ = io.WriteString(conn, ">INFO:OpenVPN Management Interface Version 5\r\n")
			_, _ = io.WriteString(conn, ">HOLD:Waiting for hold release\r\n")

			// Helper asserting the client did NOT pipeline another command before receiving our reply.
			assertNoPipeline := func(afterCmd string) {
				time.Sleep(20 * time.Millisecond)
				if reader.Buffered() > 0 {
					handshakeMu.Lock()
					pipelinedErr = fmt.Sprintf("client pipelined next command before response to %q", afterCmd)
					handshakeMu.Unlock()
				}
			}

			released := false
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				handshakeMu.Lock()
				cmdOrder = append(cmdOrder, cmd)
				handshakeMu.Unlock()

				switch {
				case cmd == "state on" || cmd == "bytecount 1" || cmd == "log on all" || cmd == "hold off":
					assertNoPipeline(cmd)
					handleStandardInitCmd(conn, cmd)
				case cmd == "hold release":
					assertNoPipeline(cmd)
					if !released {
						released = true
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTING,,\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					}
				case strings.HasPrefix(cmd, `username "Auth"`):
					assertNoPipeline("username")
					handshakeMu.Lock()
					gotUserLine = cmd
					handshakeMu.Unlock()
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered, but not yet verified\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					handshakeMu.Lock()
					gotPassLine = cmd
					handshakeMu.Unlock()
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered, but not yet verified\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000002,ASSIGN_IP,,10.8.0.42,\r\n")
					_, _ = io.WriteString(conn, ">LOG:1700000002,,Initialization Sequence Completed\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.42,203.0.113.10\r\n")
					_, _ = io.WriteString(conn, ">BYTECOUNT:1000,500\r\n")
					go func() {
						time.Sleep(300 * time.Millisecond)
						_, _ = io.WriteString(conn, ">BYTECOUNT:26000,10500\r\n")
					}()
				case cmd == "signal SIGTERM":
					handshakeMu.Lock()
					gotSIGTERM = true
					handshakeMu.Unlock()
					_, _ = io.WriteString(conn, "SUCCESS: signal SIGTERM thrown\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000009,EXITING,SIGTERM,,\r\n")
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         3 * time.Second,
		HandshakeTimeout:    5 * time.Second,
		GracefulStopTimeout: 2 * time.Second,
	})

	if err := eng.Connect(ConnectRequest{
		Profile:  prof,
		Username: "zhangwei",
		Password: secretPass,
	}); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	waitForCondition(t, 4*time.Second, func() bool {
		snap := eng.Snapshot()
		return snap.Stage == StageConnected && snap.BytesRx == 26000
	})

	handshakeMu.Lock()
	pErr := pipelinedErr
	order := append([]string(nil), cmdOrder...)
	uLine := gotUserLine
	pLine := gotPassLine
	handshakeMu.Unlock()

	if pErr != "" {
		t.Fatalf("strict request-response violation: %s (order=%v)", pErr, order)
	}
	wantPrefix := []string{"state on", "bytecount 1", "log on all", "hold off", "hold release"}
	if len(order) < len(wantPrefix)+2 {
		t.Fatalf("unexpected command order: %v", order)
	}
	for i, w := range wantPrefix {
		if order[i] != w {
			t.Fatalf("init command[%d] = %q, want %q (all=%v)", i, order[i], w, order)
		}
	}

	snap := eng.Snapshot()
	if snap.VirtualIP != "10.8.0.42" || snap.RemoteIP != "203.0.113.10" {
		t.Fatalf("unexpected tunnel IPs: %+v", snap)
	}
	if snap.BytesRx != 26000 || snap.BytesTx != 10500 || snap.RateRxBps <= 0 || snap.RateTxBps <= 0 {
		t.Fatalf("unexpected bytecount telemetry: %+v", snap)
	}

	// Verify zero plaintext password written to runtime.ovpn or logs, and mgmt.pw already unlinked.
	rt.mu.Lock()
	ovpnText := rt.capturedOVPN
	pwFile := rt.pwFilePath
	sessDir := rt.sessDir
	rt.mu.Unlock()

	if strings.Contains(ovpnText, secretPass) || strings.Contains(ovpnText, "zhangwei") {
		t.Fatalf("runtime.ovpn must never contain user credentials")
	}
	if !strings.Contains(ovpnText, "auth-user-pass") || !strings.Contains(ovpnText, "auth-nocache") {
		t.Fatalf("runtime.ovpn missing auth-user-pass / auth-nocache")
	}
	if _, err := os.Stat(pwFile); !os.IsNotExist(err) {
		t.Fatalf("expected ephemeral mgmt.pw to be deleted after auth")
	}
	for _, entry := range snap.Logs {
		if strings.Contains(entry.Message, secretPass) {
			t.Fatalf("diagnostic log leaked password: %+v", entry)
		}
	}

	if uLine != `username "Auth" "zhangwei"` {
		t.Fatalf("unexpected username mgmt command: %q", uLine)
	}
	if pLine != `password "Auth" "Pass\"With\\Quotes&123"` {
		t.Fatalf("unexpected escaped password mgmt command: %q", pLine)
	}

	eng.Disconnect()
	finalSnap := eng.Snapshot()
	if finalSnap.Stage != StageDisconnected {
		t.Fatalf("expected StageDisconnected after Disconnect, got %s", finalSnap.Stage)
	}

	handshakeMu.Lock()
	sigtermReceived := gotSIGTERM
	handshakeMu.Unlock()
	if !sigtermReceived {
		t.Fatalf("expected graceful signal SIGTERM on disconnect")
	}
	if _, err := os.Stat(sessDir); !os.IsNotExist(err) {
		t.Fatalf("expected ephemeral session directory cleaned up: %s", sessDir)
	}
}

func TestSessionEngineMgmtPortHijackAndAuthHardening(t *testing.T) {
	prof := makeTestProfile(t)

	// 1. Real OS listener PID mismatch must abort BEFORE connecting or sending credentials.
	var attackerSawConn atomic.Bool
	rtHijack := &mockRuntime{
		t:           t,
		elevated:    true,
		overridePID: os.Getpid() + 500000, // guaranteed mismatch with test process listener PID
		behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
			attackerSawConn.Store(true)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			proc.finish(nil)
		},
	}
	engHijack := NewSessionEngine(EngineOptions{
		Runtime:             rtHijack,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 500 * time.Millisecond,
	})
	if err := engHijack.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	<-engHijack.WaitDone()
	snap := engHijack.Snapshot()
	if snap.Stage != StageFailed || !strings.Contains(snap.LastError, "归属校验失败") {
		t.Fatalf("expected hijack rejection error, got %+v", snap)
	}
	if attackerSawConn.Load() {
		t.Fatalf("client dialed hijacked management port despite PID mismatch")
	}

	// 2. Authenticate with password must NEVER skip password challenge when rogue server sends >INFO:.
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		_, _ = io.WriteString(c2, ">INFO:OpenVPN Management Interface Version 5\r\n")
	}()
	mc := &mgmtConn{conn: c1, reader: bufio.NewReader(c1)}
	if _, err := mc.Authenticate("expected-mgmt-secret"); err == nil {
		t.Fatalf("Authenticate must fail when server sends >INFO: instead of ENTER PASSWORD:")
	}
	_ = mc.Close()

	// 3. Authenticate must tolerate up to 64 interleaved '>' notifications between password and SUCCESS:.
	c3, c4 := net.Pipe()
	go func() {
		defer c4.Close()
		r := bufio.NewReader(c4)
		_, _ = io.WriteString(c4, "ENTER PASSWORD:")
		line, _ := r.ReadString('\n')
		if strings.TrimSpace(line) != "expected-mgmt-secret" {
			_, _ = io.WriteString(c4, "ERROR: wrong\r\n")
			return
		}
		for i := 0; i < 25; i++ {
			_, _ = io.WriteString(c4, fmt.Sprintf(">LOG:17000000%02d,I,interleaved-%d\r\n", i, i))
		}
		_, _ = io.WriteString(c4, "SUCCESS: password is correct\r\n")
	}()
	mc2 := &mgmtConn{conn: c3, reader: bufio.NewReader(c3)}
	early, err := mc2.Authenticate("expected-mgmt-secret")
	_ = mc2.Close()
	if err != nil {
		t.Fatalf("Authenticate failed with 25 interleaved > lines: %v", err)
	}
	if len(early) != 25 {
		t.Fatalf("expected 25 preserved early notifications, got %d", len(early))
	}
}

func TestSessionEngineAuthFailedHandling(t *testing.T) {
	prof := makeTestProfile(t)
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					_, _ = io.WriteString(conn, ">LOG:1700000002,E,AUTH: Received control message: AUTH_FAILED\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         3 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 2 * time.Second,
	})
	if err := eng.Connect(ConnectRequest{
		Profile:  prof,
		Username: "baduser",
		Password: "wrongpassword",
	}); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	<-eng.WaitDone()
	snap := eng.Snapshot()
	if snap.Stage != StageFailed || snap.ErrorCode != ErrCodeAuthFailed || !strings.Contains(snap.LastError, "认证失败") {
		t.Fatalf("expected AUTH_FAILED Chinese error, got %+v", snap)
	}
}

func TestSessionEnginePostConnectReauthAndDaemonCredentialRotation(t *testing.T) {
	prof := makeTestProfile(t)

	// 1. Direct SessionEngine: server restart / token expiry prompts secondary Need 'Auth'
	// and engine automatically re-authenticates in-session without failing back to login.
	var reauthPassCount atomic.Int32
	rtReauth := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					n := reauthPassCount.Add(1)
					if n == 1 {
						_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.10,203.0.113.10\r\n")
						go func() {
							time.Sleep(100 * time.Millisecond)
							// Simulate server restart invalidating stale auth-token, then requesting fresh auth.
							_, _ = io.WriteString(conn, ">LOG:1700000010,E,AUTH: Received control message: AUTH_FAILED,SESSION:Auth token expired\r\n")
							_, _ = io.WriteString(conn, ">PASSWORD:Verification Failed: 'Auth'\r\n")
							_, _ = io.WriteString(conn, ">STATE:1700000010,RECONNECTING,auth-failure,,\r\n")
							_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
						}()
					} else {
						_, _ = io.WriteString(conn, ">STATE:1700000020,CONNECTED,SUCCESS,10.8.0.11,203.0.113.10\r\n")
					}
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rtReauth,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
	})
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "svc-node", Password: "initial-pass"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		snap := eng.Snapshot()
		return reauthPassCount.Load() == 2 && snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.11"
	})
	eng.Disconnect()
	if eng.Snapshot().Stage != StageDisconnected {
		t.Fatalf("expected StageDisconnected after Disconnect, got %+v", eng.Snapshot())
	}

	// 2. Service daemon: business circuit breaker (ErrCodeAuthFailed / ErrCodeSessionReplaced / ErrCodeAdminKick)
	// must cause runServiceDaemonWithLoader to return nil (exit 0) cleanly with ZERO respawn / counter-kick loop.
	for _, tc := range []struct {
		name     string
		kickLine string
		wantCode string
	}{
		{name: "auth_failed", kickLine: ">PASSWORD:Verification Failed: 'Auth'\r\n", wantCode: ErrCodeAuthFailed},
		{name: "session_replaced", kickLine: ">LOG:1700000015,N,Received control message: RESTART,[H],SESSION_REPLACED\r\n", wantCode: ErrCodeSessionReplaced},
		{name: "admin_kick", kickLine: ">LOG:1700000015,N,Received control message: RESTART,[H],ADMIN_KICK\r\n", wantCode: ErrCodeAdminKick},
	} {
		t.Run("daemon_circuit_break_"+tc.name, func(t *testing.T) {
			var procAttempt atomic.Int32
			rtDaemon := &mockRuntime{
				t:        t,
				elevated: true,
				behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
					n := procAttempt.Add(1)
					reader := bufio.NewReader(conn)
					_, _ = io.WriteString(conn, "ENTER PASSWORD:")
					_, _ = reader.ReadString('\n')
					_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
					for {
						line, err := reader.ReadString('\n')
						if err != nil {
							proc.finish(nil)
							return
						}
						cmd := strings.TrimSpace(line)
						switch {
						case handleStandardInitCmd(conn, cmd):
						case cmd == "hold release":
							_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
							_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
						case strings.HasPrefix(cmd, `username "Auth"`):
							_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
						case strings.HasPrefix(cmd, `password "Auth"`):
							_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
							if tc.wantCode == ErrCodeAuthFailed && n == 1 {
								_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.10,203.0.113.10\r\n")
								go func() {
									time.Sleep(60 * time.Millisecond)
									_, _ = io.WriteString(conn, ">STATE:1700000010,RECONNECTING,soft-reset,,\r\n")
									_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
								}()
							} else if tc.wantCode == ErrCodeAuthFailed {
								_, _ = io.WriteString(conn, tc.kickLine)
							} else {
								_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.10,203.0.113.10\r\n")
								go func() {
									time.Sleep(60 * time.Millisecond)
									_, _ = io.WriteString(conn, tc.kickLine)
								}()
							}
						case cmd == "signal SIGTERM":
							proc.finish(nil)
							return
						}
					}
				},
			}
			engDaemon := NewSessionEngine(EngineOptions{
				Runtime:             rtDaemon,
				TempBaseDir:         t.TempDir(),
				DialTimeout:         2 * time.Second,
				HandshakeTimeout:    4 * time.Second,
				GracefulStopTimeout: 1 * time.Second,
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			daemonDone := make(chan error, 1)
			go func() {
				daemonDone <- runServiceDaemonWithLoader(ctx, engDaemon, prof, func() (ServiceCredentials, error) {
					return ServiceCredentials{
						ProfileName: prof.ProfileName,
						ProfileHash: ProfileHash(prof),
						Username:    "svc-node",
						Password:    "initial-pass",
					}, nil
				}, daemonTiming{
					initialBackoff:     40 * time.Millisecond,
					maxBackoff:         160 * time.Millisecond,
					authFailBackoff:    80 * time.Millisecond,
					sessionExpBackoff:  30 * time.Millisecond,
					stableConnDuration: 30 * time.Second,
				}, nil)
			}()

			select {
			case err := <-daemonDone:
				if err != nil {
					t.Fatalf("expected clean nil exit (exit 0) on business circuit break %s, got err=%v", tc.wantCode, err)
				}
			case <-time.After(4 * time.Second):
				cancel()
				t.Fatalf("daemon did not exit cleanly on business circuit break %s", tc.wantCode)
			}
			if got := engDaemon.Snapshot().ErrorCode; got != tc.wantCode {
				t.Fatalf("expected ErrorCode=%s, got %+v", tc.wantCode, engDaemon.Snapshot())
			}
		})
	}
}

func TestSessionEngineUnlimitedHoldReleaseOnRepeatedPingRestart(t *testing.T) {
	prof := makeTestProfile(t)
	var holdReleases atomic.Int32
	var sawHoldOff atomic.Bool
	var sawReconnecting atomic.Bool

	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			_, _ = io.WriteString(conn, ">HOLD:Waiting for hold release\r\n")

			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case cmd == "hold off":
					sawHoldOff.Store(true)
					handleStandardInitCmd(conn, cmd)
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					count := holdReleases.Add(1)
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					if count == 1 {
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					} else if count < 7 {
						// Simulate repeated ping-restart hold loops (>3 times) while network is offline.
						_, _ = io.WriteString(conn, ">STATE:1700000100,RECONNECTING,ping-restart,,\r\n")
						_, _ = io.WriteString(conn, ">HOLD:Waiting for hold release\r\n")
					} else {
						// Network recovered after 6+ cycles: tunnel reconnects cleanly.
						_, _ = io.WriteString(conn, ">STATE:1700000200,CONNECTED,SUCCESS,10.8.0.77,203.0.113.10\r\n")
					}
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000010,CONNECTED,SUCCESS,10.8.0.10,203.0.113.10\r\n")
					go func() {
						time.Sleep(80 * time.Millisecond)
						_, _ = io.WriteString(conn, ">STATE:1700000090,RECONNECTING,ping-restart,,\r\n")
						_, _ = io.WriteString(conn, ">HOLD:Waiting for hold release\r\n")
					}()
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
		OnChange: func(snap SessionSnapshot) {
			if snap.Stage == StageReconnecting {
				sawReconnecting.Store(true)
			}
		},
	})
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "mobile-user", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	waitForCondition(t, 5*time.Second, func() bool {
		snap := eng.Snapshot()
		return holdReleases.Load() >= 7 && snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.77"
	})
	if !sawHoldOff.Load() {
		t.Fatalf("expected hold off command during management init")
	}
	if !sawReconnecting.Load() {
		t.Fatalf("expected StageReconnecting during ping-restart recovery")
	}
	eng.Disconnect()
}

func TestSessionEngineReauthRejectedStopsImmediatelyWithoutLoop(t *testing.T) {
	prof := makeTestProfile(t)

	for _, tc := range []struct {
		name      string
		rejectMsg string
	}{
		{
			name:      "verification_failed",
			rejectMsg: ">PASSWORD:Verification Failed: 'Auth'\r\n",
		},
		{
			name:      "log_auth_failed",
			rejectMsg: ">LOG:1700000030,E,AUTH: Received control message: AUTH_FAILED\r\n",
		},
		{
			name:      "state_exiting_auth_failure",
			rejectMsg: ">STATE:1700000030,EXITING,auth-failure,,\r\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var passSubmits atomic.Int32
			rt := &mockRuntime{
				t:        t,
				elevated: true,
				behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
					reader := bufio.NewReader(conn)
					_, _ = io.WriteString(conn, "ENTER PASSWORD:")
					_, _ = reader.ReadString('\n')
					_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
					for {
						line, err := reader.ReadString('\n')
						if err != nil {
							proc.finish(nil)
							return
						}
						cmd := strings.TrimSpace(line)
						switch {
						case handleStandardInitCmd(conn, cmd):
						case cmd == "hold release":
							_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
							_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
						case strings.HasPrefix(cmd, `username "Auth"`):
							_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
						case strings.HasPrefix(cmd, `password "Auth"`):
							_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
							n := passSubmits.Add(1)
							if n == 1 {
								_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.21,203.0.113.10\r\n")
								go func() {
									time.Sleep(80 * time.Millisecond)
									_, _ = io.WriteString(conn, ">STATE:1700000020,RECONNECTING,soft-reset,,\r\n")
									_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
								}()
							} else {
								_, _ = io.WriteString(conn, tc.rejectMsg)
							}
						case cmd == "signal SIGTERM":
							proc.finish(nil)
							return
						}
					}
				},
			}

			eng := NewSessionEngine(EngineOptions{
				Runtime:             rt,
				TempBaseDir:         t.TempDir(),
				DialTimeout:         2 * time.Second,
				HandshakeTimeout:    4 * time.Second,
				GracefulStopTimeout: 1 * time.Second,
				ReconnectBackoffs:   []time.Duration{20 * time.Millisecond, 40 * time.Millisecond},
			})
			if err := eng.Connect(ConnectRequest{Profile: prof, Username: "disabled-user", Password: "old-password"}); err != nil {
				t.Fatalf("Connect: %v", err)
			}

			select {
			case <-eng.WaitDone():
			case <-time.After(4 * time.Second):
				eng.Disconnect()
				t.Fatalf("engine did not stop after re-auth rejection (%s)", tc.name)
			}

			snap := eng.Snapshot()
			if snap.Stage != StageFailed || snap.ErrorCode != ErrCodeAuthFailed {
				t.Fatalf("expected StageFailed/ErrCodeAuthFailed, got %+v", snap)
			}
			if passSubmits.Load() != 2 {
				t.Fatalf("expected exactly 2 password submits (1 initial + 1 rejected reauth), got %d", passSubmits.Load())
			}
			rt.mu.Lock()
			starts := rt.startCount
			lastOVPN := rt.capturedOVPN
			rt.mu.Unlock()
			// Attempt 1 ran with UV_RECONNECT=0; post-connect re-auth recycled to attempt 2 with UV_RECONNECT=1,
			// which then stopped immediately on ErrCodeAuthFailed with zero 3rd restart.
			if starts != 2 {
				t.Fatalf("expected exactly 2 starts (UV_RECONNECT=0 -> recycled UV_RECONNECT=1 -> fatal stop), got startCount=%d", starts)
			}
			if !strings.Contains(lastOVPN, "setenv UV_RECONNECT 1") || !strings.Contains(lastOVPN, "push-peer-info") {
				t.Fatalf("expected recycled re-auth attempt to carry push-peer-info & UV_RECONNECT=1, got:\n%s", lastOVPN)
			}
		})
	}
}

func TestSessionEngineProcessCrashBackoffAndImmediateDisconnectCancel(t *testing.T) {
	prof := makeTestProfile(t)

	// 1. Subprocess unexpected exit after CONNECTED triggers exponential backoff reconnect and recovers.
	var startIdx atomic.Int32
	var startTimesMu sync.Mutex
	var startTimes []time.Time
	rtRecover := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			n := startIdx.Add(1)
			startTimesMu.Lock()
			startTimes = append(startTimes, time.Now())
			startTimesMu.Unlock()

			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					switch n {
					case 1:
						_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.31,203.0.113.10\r\n")
						go func() {
							time.Sleep(80 * time.Millisecond)
							proc.finish(errors.New("unexpected network drop"))
						}()
					case 2:
						// Simulate gateway still rebooting on first retry (exits before CONNECTED).
						proc.finish(errors.New("connection refused"))
						return
					default:
						_, _ = io.WriteString(conn, ">STATE:1700000050,CONNECTED,SUCCESS,10.8.0.32,203.0.113.10\r\n")
					}
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	engRecover := NewSessionEngine(EngineOptions{
		Runtime:             rtRecover,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
		ReconnectBackoffs:   []time.Duration{40 * time.Millisecond, 120 * time.Millisecond, 240 * time.Millisecond},
		StableConnDuration:  10 * time.Second,
	})
	if err := engRecover.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 5*time.Second, func() bool {
		snap := engRecover.Snapshot()
		return startIdx.Load() >= 3 && snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.32"
	})
	startTimesMu.Lock()
	if len(startTimes) >= 3 && startTimes[2].Sub(startTimes[1]) < 90*time.Millisecond {
		t.Fatalf("expected second backoff delay >= 90ms, got %v", startTimes[2].Sub(startTimes[1]))
	}
	startTimesMu.Unlock()
	engRecover.Disconnect()

	// 2. Disconnect() during a long reconnect backoff timer cancels in milliseconds.
	rtCancel := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.44,203.0.113.10\r\n")
					go func() {
						time.Sleep(60 * time.Millisecond)
						proc.finish(errors.New("network lost"))
					}()
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	engCancel := NewSessionEngine(EngineOptions{
		Runtime:             rtCancel,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
		ReconnectBackoffs:   []time.Duration{30 * time.Second},
	})
	if err := engCancel.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		snap := engCancel.Snapshot()
		return snap.Stage == StageReconnecting && snap.ReconnectAttempt == 1 && snap.Active
	})

	cancelStart := time.Now()
	engCancel.Disconnect()
	cancelElapsed := time.Since(cancelStart)
	if cancelElapsed > 500*time.Millisecond {
		t.Fatalf("Disconnect during 30s backoff took %v, want < 500ms", cancelElapsed)
	}
	finalSnap := engCancel.Snapshot()
	if finalSnap.Stage != StageDisconnected || finalSnap.Active || finalSnap.LastError != "" {
		t.Fatalf("expected clean StageDisconnected after cancel, got %+v", finalSnap)
	}
	rtCancel.mu.Lock()
	cancelStarts := rtCancel.startCount
	rtCancel.mu.Unlock()
	if cancelStarts != 1 {
		t.Fatalf("expected no second process launch after Disconnect cancel, got startCount=%d", cancelStarts)
	}

	// 3. Stable connection >= StableConnDuration resets backoff counter back to the initial delay.
	var stableIdx atomic.Int32
	var stableTimesMu sync.Mutex
	var stableTimes []time.Time
	rtStable := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			n := stableIdx.Add(1)
			stableTimesMu.Lock()
			stableTimes = append(stableTimes, time.Now())
			stableTimesMu.Unlock()

			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					switch n {
					case 1:
						// Short unstable connection (< StableConnDuration=200ms) -> advances backoff index.
						_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.51,203.0.113.10\r\n")
						go func() {
							time.Sleep(30 * time.Millisecond)
							proc.finish(errors.New("drop-1"))
						}()
					case 2:
						// Fails before CONNECTED -> advances backoff to max (500ms).
						proc.finish(errors.New("drop-2"))
						return
					case 3:
						// Stable connection (>= StableConnDuration=200ms) -> resets backoff to 30ms!
						_, _ = io.WriteString(conn, ">STATE:1700000010,CONNECTED,SUCCESS,10.8.0.52,203.0.113.10\r\n")
						go func() {
							time.Sleep(260 * time.Millisecond)
							proc.finish(errors.New("drop-3-after-stable"))
						}()
					default:
						_, _ = io.WriteString(conn, ">STATE:1700000020,CONNECTED,SUCCESS,10.8.0.53,203.0.113.10\r\n")
					}
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	engStable := NewSessionEngine(EngineOptions{
		Runtime:             rtStable,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
		ReconnectBackoffs:   []time.Duration{30 * time.Millisecond, 150 * time.Millisecond, 1500 * time.Millisecond},
		StableConnDuration:  200 * time.Millisecond,
	})
	if err := engStable.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 8*time.Second, func() bool {
		snap := engStable.Snapshot()
		return stableIdx.Load() >= 4 && snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.53"
	})
	stableTimesMu.Lock()
	if len(stableTimes) >= 4 {
		// Between attempt 3 start and attempt 4 start: 260ms connected + 30ms reset backoff,
		// clearly less than the 260ms + 1500ms (=1760ms) unreset max backoff even under heavy checkptr CPU load.
		gapAfterStable := stableTimes[3].Sub(stableTimes[2])
		if gapAfterStable > 1200*time.Millisecond {
			t.Fatalf("expected backoff reset after stable connection, gap=%v (want < 1200ms)", gapAfterStable)
		}
	}
	stableTimesMu.Unlock()
	engStable.Disconnect()
}

func TestRunServiceDaemonNeverDropsTerminalStateUnderLogFlood(t *testing.T) {
	prof := makeTestProfile(t)
	var attempt atomic.Int32
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			n := attempt.Add(1)
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					if n == 1 {
						// Flood 200 log events back-to-back and immediately terminate.
						for i := 0; i < 200; i++ {
							_, _ = io.WriteString(conn, fmt.Sprintf(">LOG:1700000100,I,flood-line-%d\r\n", i))
						}
						proc.finish(errors.New("crashed during log storm"))
						return
					}
					_, _ = io.WriteString(conn, ">STATE:1700000200,CONNECTED,SUCCESS,10.8.0.99,203.0.113.10\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 500 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- runServiceDaemonWithLoader(ctx, eng, prof, func() (ServiceCredentials, error) {
			return ServiceCredentials{
				ProfileName: prof.ProfileName,
				ProfileHash: ProfileHash(prof),
				Username:    "flood-user",
				Password:    "flood-pass",
			}, nil
		}, daemonTiming{
			initialBackoff:     20 * time.Millisecond,
			maxBackoff:         100 * time.Millisecond,
			authFailBackoff:    time.Second,
			sessionExpBackoff:  20 * time.Millisecond,
			stableConnDuration: time.Second,
		}, nil)
	}()

	waitForCondition(t, 4*time.Second, func() bool {
		return attempt.Load() >= 2 && eng.Snapshot().Stage == StageConnected
	})
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("daemon did not exit after cancel")
	}
}

func TestSessionEngineEarlyExitNo6sHangAndStaleDirCleanup(t *testing.T) {
	prof := makeTestProfile(t)
	rt := &mockRuntime{
		t:            t,
		elevated:     true,
		earlyExitErr: errors.New("exit status 1"),
	}
	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         5 * time.Second,
		HandshakeTimeout:    5 * time.Second,
		GracefulStopTimeout: 4 * time.Second,
	})
	start := time.Now()
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "u", Password: "p"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	<-eng.WaitDone()
	elapsed := time.Since(start)
	if elapsed > 2*time.Second {
		t.Fatalf("early process exit took %v (expected < 2s without 6s procDone hang)", elapsed)
	}
	if eng.Snapshot().Stage != StageFailed {
		t.Fatalf("expected StageFailed on early exit, got %+v", eng.Snapshot())
	}

	// Verify CleanupStaleSessionDirs removes dead-PID leftovers while preserving live-PID dirs.
	base := t.TempDir()
	deadDir := filepath.Join(base, "ovpn-sess-dead001")
	liveDir := filepath.Join(base, "ovpn-sess-live001")
	if err := os.MkdirAll(deadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(liveDir, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(deadDir, sessionPIDFileName), []byte("9999999\n"), 0o600)
	_ = os.WriteFile(filepath.Join(deadDir, "mgmt.pw"), []byte("stale\n"), 0o600)
	_ = os.WriteFile(filepath.Join(liveDir, sessionPIDFileName), []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600)

	CleanupStaleSessionDirs(base)
	if _, err := os.Stat(deadDir); !os.IsNotExist(err) {
		t.Fatalf("expected dead session dir to be cleaned up: %s", deadDir)
	}
	if _, err := os.Stat(liveDir); err != nil {
		t.Fatalf("expected live session dir to be preserved: %v", err)
	}
}

func TestSessionEngineHandshakeTimeoutAndElevationRequired(t *testing.T) {
	prof := makeTestProfile(t)

	// Elevation required fast-fail.
	engElev := NewSessionEngine(EngineOptions{
		Runtime:     &mockRuntime{t: t, elevated: false, prepareErr: ErrElevationRequired},
		TempBaseDir: t.TempDir(),
	})
	if err := engElev.Connect(ConnectRequest{Profile: prof, Username: "u", Password: "p"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	<-engElev.WaitDone()
	if engElev.Snapshot().ErrorCode != ErrCodeElevationRequired {
		t.Fatalf("expected ELEVATION_REQUIRED, got %+v", engElev.Snapshot())
	}

	// Handshake timeout.
	rtHang := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				if strings.TrimSpace(line) == "signal SIGTERM" {
					proc.finish(nil)
					return
				}
			}
		},
	}
	engTimeout := NewSessionEngine(EngineOptions{
		Runtime:             rtHang,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    300 * time.Millisecond,
		GracefulStopTimeout: 1 * time.Second,
	})
	if err := engTimeout.Connect(ConnectRequest{Profile: prof, Username: "u", Password: "p"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	<-engTimeout.WaitDone()
	if engTimeout.Snapshot().ErrorCode != ErrCodeTimeout {
		t.Fatalf("expected TIMEOUT, got %+v", engTimeout.Snapshot())
	}
}

func TestEscapeMgmtArgAndRunServiceDaemonCancel(t *testing.T) {
	if got := EscapeMgmtArg(`a"b\c`); got != `"a\"b\\c"` {
		t.Fatalf("unexpected EscapeMgmtArg: %q", got)
	}

	prof := makeTestProfile(t)
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.88,203.0.113.10\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		creds := ServiceCredentials{
			ProfileName: prof.ProfileName,
			ProfileHash: ProfileHash(prof),
			Username:    "svc-node",
			Password:    "svc-pass",
		}
		done <- runServiceDaemonWithLoader(ctx, eng, prof, func() (ServiceCredentials, error) {
			return creds, nil
		}, defaultDaemonTiming(), nil)
	}()

	waitForCondition(t, 3*time.Second, func() bool {
		return eng.Snapshot().Stage == StageConnected
	})
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runServiceDaemonWithLoader returned error: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("runServiceDaemonWithLoader did not stop on context cancel")
	}
}

func TestSessionEngineInitialConnectTransientReconnectDoesNotFalseAuthFail(t *testing.T) {
	prof := makeTestProfile(t)
	var authPrompts atomic.Int32

	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			pwLine, err := reader.ReadString('\n')
			if err != nil || strings.TrimSpace(pwLine) != expectedPass {
				proc.finish(errors.New("bad mgmt password"))
				return
			}
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			_, _ = io.WriteString(conn, ">INFO:OpenVPN Management Interface Version 5\r\n")
			_, _ = io.WriteString(conn, ">HOLD:Waiting for hold release\r\n")

			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTING,,\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered, but not yet verified\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					attempt := authPrompts.Add(1)
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered, but not yet verified\r\n")
					if attempt == 1 {
						// Initial connect experiences a non-auth transport blip BEFORE auth result arrives.
						_, _ = io.WriteString(conn, ">STATE:1700000002,RECONNECTING,tls-error,,\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTING,,\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					} else {
						_, _ = io.WriteString(conn, ">STATE:1700000004,ASSIGN_IP,,10.8.0.77,\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000005,CONNECTED,SUCCESS,10.8.0.77,203.0.113.10\r\n")
					}
				case cmd == "signal SIGTERM":
					_, _ = io.WriteString(conn, "SUCCESS: signal SIGTERM thrown\r\n")
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         3 * time.Second,
		HandshakeTimeout:    5 * time.Second,
		GracefulStopTimeout: 2 * time.Second,
	})

	if err := eng.Connect(ConnectRequest{
		Profile:  prof,
		Username: "alice",
		Password: "CorrectPassword!2026",
	}); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	waitForCondition(t, 4*time.Second, func() bool {
		return eng.Snapshot().Stage == StageConnected
	})

	snap := eng.Snapshot()
	if snap.ErrorCode == ErrCodeAuthFailed {
		t.Fatalf("transient initial reconnect must not report AUTH_FAILED: %+v", snap)
	}
	if snap.VirtualIP != "10.8.0.77" || authPrompts.Load() != 2 {
		t.Fatalf("expected 2 auth submissions and connected IP 10.8.0.77, got prompts=%d snap=%+v", authPrompts.Load(), snap)
	}

	eng.Disconnect()

	// Negative check: consecutive Need 'Auth' WITHOUT non-auth RECONNECTING must still fail closed with AUTH_FAILED.
	rtBadAuth := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}
	engBad := NewSessionEngine(EngineOptions{
		Runtime:             rtBadAuth,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         3 * time.Second,
		HandshakeTimeout:    5 * time.Second,
		GracefulStopTimeout: 2 * time.Second,
	})
	if err := engBad.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "WrongPassword"}); err != nil {
		t.Fatalf("Connect bad auth: %v", err)
	}
	<-engBad.WaitDone()
	if badSnap := engBad.Snapshot(); badSnap.Stage != StageFailed || badSnap.ErrorCode != ErrCodeAuthFailed {
		t.Fatalf("expected AUTH_FAILED on repeated Need 'Auth' without transport reconnect, got %+v", badSnap)
	}
}

func TestSessionEngineRepeatedReconnectZeroGoroutineLeak(t *testing.T) {
	prof := makeTestProfile(t)
	runtime.GC()
	baseGoroutines := runtime.NumGoroutine()

	var attempts atomic.Int32
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			n := attempts.Add(1)
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					_, _ = io.WriteString(conn, fmt.Sprintf(">STATE:1700000100,CONNECTED,SUCCESS,10.8.0.%d,203.0.113.10\r\n", 10+int(n%100)))
					for i := 0; i < 80; i++ {
						_, _ = io.WriteString(conn, fmt.Sprintf(">LOG:1700000101,I,stress-attempt-%d-line-%d\r\n", n, i))
					}
					if n < 10 {
						go func() {
							time.Sleep(15 * time.Millisecond)
							proc.finish(errors.New("simulated network flap"))
						}()
					}
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
		ReconnectBackoffs:   []time.Duration{10 * time.Millisecond},
		StableConnDuration:  1 * time.Second,
	})
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 15*time.Second, func() bool {
		snap := eng.Snapshot()
		return attempts.Load() >= 10 && snap.Stage == StageConnected
	})
	snap := eng.Snapshot()
	if len(snap.Logs) > maxLogEntries {
		t.Fatalf("expected logs capped at %d after 10 reconnect floods, got %d", maxLogEntries, len(snap.Logs))
	}
	eng.Disconnect()
	<-eng.WaitDone()

	time.Sleep(120 * time.Millisecond)
	runtime.GC()
	if after := runtime.NumGoroutine(); after > baseGoroutines+6 {
		t.Fatalf("goroutine leak after 10 reconnect cycles: before=%d after=%d", baseGoroutines, after)
	}
}

func TestSessionEngineTunnelLockCrossModeExclusivity(t *testing.T) {
	prof := makeTestProfile(t)
	sharedLockBase := t.TempDir()

	makeConnectRT := func() *mockRuntime {
		return &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.55,203.0.113.10\r\n")
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}
	}

	engService := NewSessionEngine(EngineOptions{
		Runtime:             makeConnectRT(),
		TempBaseDir:         sharedLockBase,
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
	})
	if err := engService.Connect(ConnectRequest{
		Profile:     prof,
		Username:    "alice",
		Password:    "secret",
		Mode:        TunnelModeService,
		ServiceName: "EnterpriseVPN-Client-corp",
	}); err != nil {
		t.Fatalf("first Connect failed: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		return engService.Snapshot().Stage == StageConnected
	})

	// Second engine in Desktop mode MUST fail synchronously with *TunnelBusyError citing service name.
	engDesktop := NewSessionEngine(EngineOptions{
		Runtime:             makeConnectRT(),
		TempBaseDir:         sharedLockBase,
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    3 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
	})
	err := engDesktop.Connect(ConnectRequest{
		Profile:  prof,
		Username: "alice",
		Password: "secret",
		Mode:     TunnelModeDesktop,
	})
	var busyErr *TunnelBusyError
	if !errors.As(err, &busyErr) {
		engService.Disconnect()
		t.Fatalf("expected *TunnelBusyError on concurrent Connect, got %v", err)
	}
	if !strings.Contains(busyErr.Error(), "EnterpriseVPN-Client-corp") {
		engService.Disconnect()
		t.Fatalf("expected TunnelBusyError to cite active service name, got %q", busyErr.Error())
	}

	// After first engine disconnects, tunnel lock is released before WaitDone closes and second engine connects cleanly.
	engService.Disconnect()
	<-engService.WaitDone()
	if err := engDesktop.Connect(ConnectRequest{
		Profile:  prof,
		Username: "alice",
		Password: "secret",
		Mode:     TunnelModeDesktop,
	}); err != nil {
		t.Fatalf("second Connect after Disconnect failed: %v", err)
	}
	waitForCondition(t, 3*time.Second, func() bool {
		return engDesktop.Snapshot().Stage == StageConnected
	})
	engDesktop.Disconnect()
	<-engDesktop.WaitDone()
}

type mockReverseMgmtRuntime struct {
	t *testing.T
}

func (m *mockReverseMgmtRuntime) Inspect() RuntimeStatus {
	return RuntimeStatus{OS: runtime.GOOS, Arch: runtime.GOARCH, IsElevated: true, EngineReady: true}
}

func (m *mockReverseMgmtRuntime) Prepare(_ context.Context, _ func(string)) (PreparedEngine, error) {
	return PreparedEngine{
		OpenVPNPath:   "mock-openvpn-darwin",
		RuntimeDir:    m.t.TempDir(),
		UseMgmtClient: true,
	}, nil
}

func (m *mockReverseMgmtRuntime) ElevateSelf([]string) error { return nil }

func (m *mockReverseMgmtRuntime) StartProcess(_ context.Context, _ string, args []string, _ string) (ManagedProcess, error) {
	var port int
	var pwPath string
	hasMgmtClient := false
	for i := 0; i < len(args); i++ {
		if args[i] == "--management-client" {
			hasMgmtClient = true
		}
		if args[i] == "--management" && i+3 < len(args) {
			port, _ = strconv.Atoi(args[i+2])
			pwPath = args[i+3]
		}
	}
	if !hasMgmtClient || port <= 0 {
		return nil, fmt.Errorf("missing --management-client or port in args: %v", args)
	}
	pwRaw, err := os.ReadFile(pwPath)
	if err != nil {
		return nil, err
	}
	expectedPass := strings.TrimSpace(string(pwRaw))
	proc := &mockProcess{done: make(chan error, 1), pid: os.Getpid()}

	go func() {
		conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if derr != nil {
			proc.finish(derr)
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = io.WriteString(conn, "ENTER PASSWORD:")
		gotPass, rerr := reader.ReadString('\n')
		if rerr != nil || strings.TrimSpace(gotPass) != expectedPass {
			_, _ = io.WriteString(conn, "ERROR: bad password\r\n")
			proc.finish(errors.New("bad mgmt password"))
			return
		}
		_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
		_, _ = io.WriteString(conn, ">INFO:OpenVPN Management Interface Version 5\r\n")
		_, _ = io.WriteString(conn, ">HOLD:Waiting for hold release\r\n")
		for {
			line, lerr := reader.ReadString('\n')
			if lerr != nil {
				proc.finish(nil)
				return
			}
			cmd := strings.TrimSpace(line)
			switch {
			case handleStandardInitCmd(conn, cmd):
			case cmd == "hold release":
				_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
				_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
			case strings.HasPrefix(cmd, `username "Auth"`):
				_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
			case strings.HasPrefix(cmd, `password "Auth"`):
				_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
				_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.88,203.0.113.10\r\n")
			case cmd == "signal SIGTERM":
				_, _ = io.WriteString(conn, "SUCCESS: signal SIGTERM thrown\r\n")
				proc.finish(nil)
				return
			}
		}
	}()
	return proc, nil
}

func TestSessionEngineMgmtClientReverseHandshakeAndDarwinEval(t *testing.T) {
	prof := makeTestProfile(t)
	var verifiedCalls atomic.Int32

	eng := NewSessionEngine(EngineOptions{
		Runtime:             &mockReverseMgmtRuntime{t: t},
		TempBaseDir:         t.TempDir(),
		DialTimeout:         3 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
		VerifyClientPeerPIDFn: func(listenPort, peerPort, expectedPID int) error {
			verifiedCalls.Add(1)
			if listenPort <= 0 || peerPort <= 0 || expectedPID != os.Getpid() {
				return fmt.Errorf("unexpected peer verify args listen=%d peer=%d pid=%d", listenPort, peerPort, expectedPID)
			}
			return nil
		},
	})
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "mac-user", Password: "secret"}); err != nil {
		t.Fatalf("Connect reverse mgmt-client failed: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		snap := eng.Snapshot()
		return snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.88"
	})
	if verifiedCalls.Load() < 3 {
		t.Fatalf("expected peer PID verified on accept + username + password, got %d calls", verifiedCalls.Load())
	}
	eng.Disconnect()
	<-eng.WaitDone()

	// Verify evaluateDarwinMgmtClientPeer accepts exact PID and rejects foreign PID.
	recs := []darwinTCPSocketRecord{
		{PID: 4321, LocalHost: "127.0.0.1", LocalPort: 54321, RemoteHost: "127.0.0.1", RemotePort: 19999, State: "ESTABLISHED"},
	}
	if err := evaluateDarwinMgmtClientPeer(recs, 19999, 54321, 4321); err != nil {
		t.Fatalf("expected exact PID match accepted, got %v", err)
	}
	if err := evaluateDarwinMgmtClientPeer(recs, 19999, 54321, 9999); !errors.Is(err, errMgmtPortHijacked) {
		t.Fatalf("expected errMgmtPortHijacked for foreign PID, got %v", err)
	}
}

func TestSessionEngineDNSSafetyBaseHashSlugLockOrderingAndProbeRetry(t *testing.T) {
	// 1. NewSessionEngine MUST NOT call CleanupStaleTunnelDNS while another TunnelLock is held,
	//    and MUST call it when no lock is held.
	{
		origCleanup := cleanupStaleTunnelDNSFn
		var cleanupCalls atomic.Int32
		cleanupStaleTunnelDNSFn = func() {
			cleanupCalls.Add(1)
		}
		t.Cleanup(func() { cleanupStaleTunnelDNSFn = origCleanup })

		lockBase := t.TempDir()
		held, err := AcquireTunnelLock(lockBase, TunnelLockHolder{
			PID:         os.Getpid(),
			Mode:        TunnelModeDesktop,
			ProfileName: "corp",
		})
		if err != nil {
			t.Fatalf("AcquireTunnelLock: %v", err)
		}
		_ = NewSessionEngine(EngineOptions{
			Runtime:     &mockRuntime{t: t, elevated: true},
			TempBaseDir: lockBase,
		})
		if got := cleanupCalls.Load(); got != 0 {
			held.Release()
			t.Fatalf("NewSessionEngine must NOT wipe tunnel DNS while another tunnel lock is active, got %d calls", got)
		}
		held.Release()

		_ = NewSessionEngine(EngineOptions{
			Runtime:     &mockRuntime{t: t, elevated: true},
			TempBaseDir: lockBase,
		})
		if got := cleanupCalls.Load(); got != 1 {
			t.Fatalf("NewSessionEngine should run CleanupStaleTunnelDNS when lock is free, got %d calls", got)
		}
	}

	// 2. Non-ASCII profile with gateway override uses base req.ProfileHash for dnsSlug (NOT ProfileHash(effProfile)).
	{
		origApply := applyPlatformTunnelDNSFn
		origClear := clearPlatformTunnelDNSFn
		var appliedSlugsMu sync.Mutex
		var appliedSlugs []string
		var appliedVirtualIPs []string
		var clearedSlugs []string
		applyPlatformTunnelDNSFn = func(slug string, cfg PushedConfig) (string, error) {
			appliedSlugsMu.Lock()
			appliedSlugs = append(appliedSlugs, slug)
			appliedVirtualIPs = append(appliedVirtualIPs, cfg.VirtualIP)
			appliedSlugsMu.Unlock()
			return "", nil
		}
		clearPlatformTunnelDNSFn = func(slug string) {
			appliedSlugsMu.Lock()
			clearedSlugs = append(clearedSlugs, slug)
			appliedSlugsMu.Unlock()
		}
		t.Cleanup(func() {
			applyPlatformTunnelDNSFn = origApply
			clearPlatformTunnelDNSFn = origClear
		})

		baseProf := makeTestProfile(t)
		baseProf.ProfileName = "北京总部"
		baseHash := ProfileHash(baseProf)
		effProf, err := EffectiveProfile(baseProf, "198.51.100.99", 443)
		if err != nil {
			t.Fatal(err)
		}
		if ProfileHash(effProf) == baseHash {
			t.Fatal("expected gateway override to change ProfileHash(effProf)")
		}
		wantSlug := ProfileSlug(baseProf.ProfileName, baseHash)

		rt := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, rerr := reader.ReadString('\n')
					if rerr != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						_, _ = io.WriteString(conn, ">LOG:1700000002,I,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.99.0.53'\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.70,198.51.100.99\r\n")
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}

		eng := NewSessionEngine(EngineOptions{
			Runtime:             rt,
			TempBaseDir:         t.TempDir(),
			DialTimeout:         2 * time.Second,
			HandshakeTimeout:    4 * time.Second,
			GracefulStopTimeout: 1 * time.Second,
		})
		if err := eng.Connect(ConnectRequest{
			Profile:     effProf,
			ProfileHash: baseHash,
			Username:    "alice",
			Password:    "secret",
		}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForCondition(t, 4*time.Second, func() bool {
			return eng.Snapshot().Stage == StageConnected
		})
		eng.Disconnect()
		<-eng.WaitDone()

		appliedSlugsMu.Lock()
		gotApplied := append([]string(nil), appliedSlugs...)
		gotVIPs := append([]string(nil), appliedVirtualIPs...)
		gotCleared := append([]string(nil), clearedSlugs...)
		appliedSlugsMu.Unlock()
		if len(gotApplied) == 0 || gotApplied[0] != wantSlug {
			t.Fatalf("applied dnsSlug = %v, want [%q] (base ProfileHash)", gotApplied, wantSlug)
		}
		if len(gotVIPs) == 0 || gotVIPs[0] != "10.8.0.70" {
			t.Fatalf("applied VirtualIP = %v, want [\"10.8.0.70\"]", gotVIPs)
		}
		if len(gotCleared) == 0 || gotCleared[0] != wantSlug {
			t.Fatalf("cleared dnsSlug = %v, want [%q] (base ProfileHash)", gotCleared, wantSlug)
		}
	}

	// 3. tunnelLock is released BEFORE failSession/finishDisconnected invokes onChange so immediate
	//    reconnect inside onChange never collides with our own TunnelLock.
	{
		prof := makeTestProfile(t)
		sharedTemp := t.TempDir()
		var reconnectErrCh = make(chan error, 1)
		var triggered atomic.Bool

		rt := &mockRuntime{
			t:          t,
			elevated:   true,
			prepareErr: ErrElevationRequired,
		}
		var eng *SessionEngine
		eng = NewSessionEngine(EngineOptions{
			Runtime:             rt,
			TempBaseDir:         sharedTemp,
			DialTimeout:         2 * time.Second,
			HandshakeTimeout:    2 * time.Second,
			GracefulStopTimeout: 500 * time.Millisecond,
			OnChange: func(snap SessionSnapshot) {
				if snap.Stage == StageFailed && triggered.CompareAndSwap(false, true) {
					// Immediately acquire the same tunnel lock from inside onChange!
					lk, lerr := AcquireTunnelLock(sharedTemp, TunnelLockHolder{PID: os.Getpid(), Mode: TunnelModeDesktop})
					if lerr == nil && lk != nil {
						lk.Release()
					}
					reconnectErrCh <- lerr
				}
			},
		})
		if err := eng.Connect(ConnectRequest{Profile: prof, Username: "u", Password: "p"}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		<-eng.WaitDone()
		select {
		case lerr := <-reconnectErrCh:
			if lerr != nil {
				t.Fatalf("tunnelLock must be released BEFORE onChange fires on terminal failure, got lock err: %v", lerr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("onChange did not observe StageFailed")
		}
	}

	// 4. acquireTunnelLockWithRetry retries transient PID==0 probe conflicts and fails fast on PID!=0.
	{
		attempts := 0
		var sleeps []time.Duration
		dummyLock := &TunnelLock{}
		got, err := acquireTunnelLockWithRetry("", TunnelLockHolder{PID: 100}, func(_ string, _ TunnelLockHolder) (*TunnelLock, error) {
			attempts++
			if attempts < 3 {
				return nil, &TunnelBusyError{Holder: TunnelLockHolder{PID: 0}}
			}
			return dummyLock, nil
		}, func(d time.Duration) {
			sleeps = append(sleeps, d)
		})
		if err != nil || got != dummyLock || attempts != 3 || len(sleeps) != 2 {
			t.Fatalf("transient probe retry failed: got=%v err=%v attempts=%d sleeps=%v", got, err, attempts, sleeps)
		}

		// Real active holder (PID != 0) must fail immediately with 0 retries.
		realAttempts := 0
		_, err = acquireTunnelLockWithRetry("", TunnelLockHolder{PID: 100}, func(_ string, _ TunnelLockHolder) (*TunnelLock, error) {
			realAttempts++
			return nil, &TunnelBusyError{Holder: TunnelLockHolder{PID: 9999}}
		}, func(time.Duration) {
			t.Fatal("must not sleep/retry when TunnelBusyError has non-zero Holder.PID")
		})
		if err == nil || realAttempts != 1 {
			t.Fatalf("expected immediate busy error on PID!=0, got attempts=%d err=%v", realAttempts, err)
		}
	}
}

func TestSessionEngineMultiFramePushReplyMerge(t *testing.T) {
	prof := makeTestProfile(t)
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case cmd == "log on all":
					// Historical log frame 1 (e.g. first push-continuation frame).
					_, _ = io.WriteString(conn, "1700000001,I,PUSH: Received control message: 'PUSH_REPLY,route 10.10.0.0 255.255.255.0,dhcp-option DNS 10.99.0.53,dhcp-option DOMAIN corp.internal,redirect-gateway def1 bypass-dhcp,push-continuation 2'\r\n")
					// Historical log frame 2 (second push-continuation frame with overlapping route/DNS + new ones).
					_, _ = io.WriteString(conn, "1700000001,I,PUSH: Received control message: 'PUSH_REPLY,route 10.10.0.0 255.255.255.0,route 10.20.0.0 255.255.0.0,dhcp-option DNS 10.99.0.53,dhcp-option DNS 10.99.0.54,push-continuation 1'\r\n")
					_, _ = io.WriteString(conn, "END\r\n")
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					// Live >LOG: frame 3 adds one more route & DNS without repeating DOMAIN or redirect-gateway.
					_, _ = io.WriteString(conn, ">LOG:1700000002,I,PUSH: Received control message: 'PUSH_REPLY,route 10.30.0.0 255.255.255.0,dhcp-option DNS 10.99.0.55'\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.66,203.0.113.10\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
	})
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		return eng.Snapshot().Stage == StageConnected
	})

	snap := eng.Snapshot()
	wantRoutes := "10.10.0.0/24,10.20.0.0/16,10.30.0.0/24"
	if got := strings.Join(snap.PushedRoutes, ","); got != wantRoutes {
		t.Fatalf("merged PushedRoutes = %q, want %q", got, wantRoutes)
	}
	wantDNS := "10.99.0.53,10.99.0.54,10.99.0.55"
	if got := strings.Join(snap.PushedDNS, ","); got != wantDNS {
		t.Fatalf("merged PushedDNS = %q, want %q", got, wantDNS)
	}
	if snap.PushedDNSDomain != "corp.internal" {
		t.Fatalf("merged PushedDNSDomain = %q, want corp.internal", snap.PushedDNSDomain)
	}
	if !snap.RedirectGateway {
		t.Fatal("expected merged RedirectGateway == true (OR-ed across PUSH_REPLY frames)")
	}
	eng.Disconnect()
	<-eng.WaitDone()
}

func TestSessionEngineInspectRuntimeCacheInvalidationAndZeroLogInspect(t *testing.T) {
	prof := makeTestProfile(t)
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					// Emit 100 >LOG: lines and bytecount updates; must trigger ZERO Inspect() calls!
					for i := 0; i < 100; i++ {
						_, _ = io.WriteString(conn, fmt.Sprintf(">LOG:1700000010,I,steady-log-%d\r\n", i))
					}
					_, _ = io.WriteString(conn, ">STATE:1700000011,CONNECTED,SUCCESS,10.8.0.88,203.0.113.10\r\n")
					_, _ = io.WriteString(conn, ">BYTECOUNT:1024,2048\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	fakeNow := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         2 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 1 * time.Second,
		RuntimeCacheTTL:     5 * time.Second,
	})
	eng.nowFn = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}

	// 1. Repeated InspectRuntime() within 5s TTL hits cache (1 underlying Inspect call).
	for i := 0; i < 10; i++ {
		st := eng.InspectRuntime()
		if !st.IsElevated {
			t.Fatalf("expected IsElevated=true, got %+v", st)
		}
	}
	if got := rt.inspectCount.Load(); got != 1 {
		t.Fatalf("expected 1 cached Inspect() call within TTL, got %d", got)
	}

	// 2. Advancing clock past 5s TTL expires cache and triggers a fresh Inspect().
	nowMu.Lock()
	fakeNow = fakeNow.Add(6 * time.Second)
	nowMu.Unlock()
	_ = eng.InspectRuntime()
	if got := rt.inspectCount.Load(); got != 2 {
		t.Fatalf("expected 2nd Inspect() call after TTL expiry, got %d", got)
	}

	// 3. Explicit InvalidateRuntimeCache() forces immediate re-probe.
	eng.InvalidateRuntimeCache()
	_ = eng.InspectRuntime()
	if got := rt.inspectCount.Load(); got != 3 {
		t.Fatalf("expected 3rd Inspect() call after InvalidateRuntimeCache(), got %d", got)
	}

	// 4. Connect + 100 >LOG: lines MUST invoke Inspect() AT MOST ONCE for elevation capture (never per log line!).
	beforeConnect := rt.inspectCount.Load()
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		return eng.StageSnapshot().Stage == StageConnected
	})
	// Check StageSnapshot matches virtualIP cleanly.
	if stageSnap := eng.StageSnapshot(); stageSnap.Stage != StageConnected || stageSnap.VirtualIP != "10.8.0.88" {
		t.Fatalf("unexpected StageSnapshot: %+v", stageSnap)
	}
	afterLogs := rt.inspectCount.Load()
	if afterLogs-beforeConnect > 1 {
		t.Fatalf("100 >LOG: lines triggered %d Inspect() calls (expected <= 1 captured once per session)", afterLogs-beforeConnect)
	}

	// 5. Polling InspectRuntime() while connected hits cache populated after Prepare().
	for i := 0; i < 5; i++ {
		_ = eng.InspectRuntime()
	}
	if got := rt.inspectCount.Load(); got != afterLogs {
		t.Fatalf("expected connected InspectRuntime polls to hit cache, calls grew from %d to %d", afterLogs, got)
	}

	// 6. Disconnect() invalidates runtime cache automatically so next InspectRuntime re-probes.
	eng.Disconnect()
	<-eng.WaitDone()
	_ = eng.InspectRuntime()
	if got := rt.inspectCount.Load(); got <= afterLogs {
		t.Fatalf("expected Disconnect() to invalidate runtime cache and trigger fresh Inspect(), before=%d after=%d", afterLogs, got)
	}
}

func TestSessionEngineReconnectWatchdogRecyclesStuckProcess(t *testing.T) {
	prof := makeTestProfile(t)
	var attempt atomic.Int32
	var firstProcKilled atomic.Bool

	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
			n := attempt.Add(1)
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					if n == 1 {
						// Attempt 1 connects, then gets permanently stuck cycling RECONNECTING/RESOLVE/WAIT
						// (simulating Wi-Fi -> 4G switch with stale redirect-gateway + block-outside-dns WFP filter).
						_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.10,203.0.113.10\r\n")
						go func() {
							time.Sleep(40 * time.Millisecond)
							_, _ = io.WriteString(conn, ">STATE:1700000002,RECONNECTING,ping-restart,,\r\n")
							for i := 0; i < 6; i++ {
								time.Sleep(45 * time.Millisecond)
								_, _ = io.WriteString(conn, ">STATE:1700000003,RESOLVE,,,\r\n")
								_, _ = io.WriteString(conn, ">STATE:1700000004,WAIT,,,\r\n")
							}
						}()
					} else {
						// Recycled process cleanly connects on the new network!
						_, _ = io.WriteString(conn, ">STATE:1700000010,CONNECTED,SUCCESS,10.8.0.11,203.0.113.10\r\n")
					}
				case cmd == "signal SIGTERM":
					if n == 1 {
						firstProcKilled.Store(true)
					}
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:                  rt,
		TempBaseDir:              t.TempDir(),
		DialTimeout:              2 * time.Second,
		HandshakeTimeout:         10 * time.Second, // much longer than watchdog to prove watchdog triggered recycle
		ReconnectWatchdogTimeout: 200 * time.Millisecond,
		GracefulStopTimeout:      500 * time.Millisecond,
		ReconnectBackoffs:        []time.Duration{20 * time.Millisecond},
	})

	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	waitForCondition(t, 4*time.Second, func() bool {
		snap := eng.StageSnapshot()
		return attempt.Load() >= 2 && snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.11"
	})

	if !firstProcKilled.Load() {
		t.Fatalf("expected stuck first OpenVPN process to receive SIGTERM and recycle")
	}
	if gotPrep := rt.prepareCount.Load(); gotPrep < 2 {
		t.Fatalf("expected reconnectWatchdog timeout to set needReprepare=true and re-run Prepare(), prepareCount=%d", gotPrep)
	}

	// Verify watchdog stopped cleanly once CONNECTED returned (stays connected well past 200ms).
	time.Sleep(350 * time.Millisecond)
	if got := attempt.Load(); got != 2 {
		t.Fatalf("watchdog fired spuriously after CONNECTED recovered! attempt=%d", got)
	}
	if snap := eng.StageSnapshot(); snap.Stage != StageConnected {
		t.Fatalf("expected tunnel to stay StageConnected, got %+v", snap)
	}

	eng.Disconnect()
	<-eng.WaitDone()
}

func TestSessionEngineTransientPeerLookupDriverHealAndAutostartRetries(t *testing.T) {
	prof := makeTestProfile(t)

	// 1. Transient verifyActivePeer error (errMgmtPeerNotFound) after CONNECTED retries & recovers;
	//    confirmed errMgmtPortHijacked remains immediately FATAL!
	{
		var attempt atomic.Int32
		var peerCheckCount atomic.Int32
		rt := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				n := attempt.Add(1)
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						if n == 1 {
							_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.21,203.0.113.10\r\n")
							go func() {
								time.Sleep(40 * time.Millisecond)
								proc.finish(errors.New("transient drop"))
							}()
						} else {
							_, _ = io.WriteString(conn, ">STATE:1700000005,CONNECTED,SUCCESS,10.8.0.22,203.0.113.10\r\n")
						}
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}

		eng := NewSessionEngine(EngineOptions{
			Runtime:             rt,
			TempBaseDir:         t.TempDir(),
			DialTimeout:         2 * time.Second,
			HandshakeTimeout:    4 * time.Second,
			GracefulStopTimeout: 500 * time.Millisecond,
			ReconnectBackoffs:   []time.Duration{20 * time.Millisecond},
			VerifyListenerPIDFn: func(int, int) error { return nil },
			VerifyPeerPIDFn: func(int, int, int) error {
				// Succeed on initial connect (calls 1..3), fail transiently once on attempt 2 (call 4), then succeed.
				if peerCheckCount.Add(1) == 4 {
					return fmt.Errorf("%w (process exited during race)", errMgmtPeerNotFound)
				}
				return nil
			},
		})
		if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForCondition(t, 4*time.Second, func() bool {
			return attempt.Load() >= 2 && peerCheckCount.Load() >= 5 && eng.StageSnapshot().Stage == StageConnected && eng.StageSnapshot().VirtualIP == "10.8.0.22"
		})
		eng.Disconnect()
		<-eng.WaitDone()

		// Confirmed hijack MUST still fail immediately even after everConnected!
		var hijackAttempt atomic.Int32
		rtHijack := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				n := hijackAttempt.Add(1)
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						if n == 1 {
							_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.21,203.0.113.10\r\n")
							go func() {
								time.Sleep(40 * time.Millisecond)
								proc.finish(errors.New("drop before hijack"))
							}()
						}
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}
		var hijackPeerChecks atomic.Int32
		engHijack := NewSessionEngine(EngineOptions{
			Runtime:             rtHijack,
			TempBaseDir:         t.TempDir(),
			DialTimeout:         2 * time.Second,
			HandshakeTimeout:    4 * time.Second,
			GracefulStopTimeout: 500 * time.Millisecond,
			ReconnectBackoffs:   []time.Duration{20 * time.Millisecond},
			VerifyListenerPIDFn: func(int, int) error { return nil },
			VerifyPeerPIDFn: func(int, int, int) error {
				if hijackPeerChecks.Add(1) >= 4 {
					return fmt.Errorf("%w (foreign pid)", errMgmtPortHijacked)
				}
				return nil
			},
		})
		if err := engHijack.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
			t.Fatalf("Connect hijack: %v", err)
		}
		<-engHijack.WaitDone()
		if snap := engHijack.StageSnapshot(); snap.Stage != StageFailed || !strings.Contains(snap.LastError, "归属校验失败") {
			t.Fatalf("confirmed errMgmtPortHijacked must be fatal even after CONNECTED, got %+v", snap)
		}
	}

	// 2. Post-connect transient ErrCodeDriverError triggers retry + needReprepare (Prepare() re-runs to heal adapter).
	{
		var attempt atomic.Int32
		rt := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				n := attempt.Add(1)
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						if n == 1 {
							_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.31,203.0.113.10\r\n")
							go func() {
								time.Sleep(40 * time.Millisecond)
								// Simulate post-wake disabled DCO adapter fatal error.
								_, _ = io.WriteString(conn, ">FATAL:There are no TAP-Windows adapters on this system\r\n")
							}()
						} else {
							_, _ = io.WriteString(conn, ">STATE:1700000009,CONNECTED,SUCCESS,10.8.0.32,203.0.113.10\r\n")
						}
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}

		eng := NewSessionEngine(EngineOptions{
			Runtime:             rt,
			TempBaseDir:         t.TempDir(),
			DialTimeout:         2 * time.Second,
			HandshakeTimeout:    4 * time.Second,
			GracefulStopTimeout: 500 * time.Millisecond,
			ReconnectBackoffs:   []time.Duration{20 * time.Millisecond},
		})
		if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
			t.Fatalf("Connect driver heal: %v", err)
		}
		waitForCondition(t, 4*time.Second, func() bool {
			return attempt.Load() >= 2 && eng.StageSnapshot().Stage == StageConnected && eng.StageSnapshot().VirtualIP == "10.8.0.32"
		})
		if gotPrep := rt.prepareCount.Load(); gotPrep < 2 {
			t.Fatalf("expected runtime.Prepare() re-invoked to heal adapter after ErrCodeDriverError, prepareCount=%d", gotPrep)
		}
		eng.Disconnect()
		<-eng.WaitDone()
	}

	// 3. Desktop --autostart retries transient initial DNS/network failures up to 4 times (detecting --autostart via processArgsFn)
	//    while still failing immediately on AUTH_FAILED.
	{
		origArgs := processArgsFn
		processArgsFn = func() []string { return []string{"enterprise-vpn-client", "--autostart"} }
		t.Cleanup(func() { processArgsFn = origArgs })

		var attempt atomic.Int32
		rt := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				n := attempt.Add(1)
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						if n < 3 {
							_, _ = io.WriteString(conn, ">LOG:1700000001,E,RESOLVE: Cannot resolve host address: vpn.example.com\r\n")
							proc.finish(errors.New("network not ready at logon"))
							return
						}
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000010,CONNECTED,SUCCESS,10.8.0.44,203.0.113.10\r\n")
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}

		eng := NewSessionEngine(EngineOptions{
			Runtime:             rt,
			TempBaseDir:         t.TempDir(),
			DialTimeout:         2 * time.Second,
			HandshakeTimeout:    4 * time.Second,
			GracefulStopTimeout: 500 * time.Millisecond,
			ReconnectBackoffs:   []time.Duration{20 * time.Millisecond},
		})
		if err := eng.Connect(ConnectRequest{Profile: prof, Mode: TunnelModeDesktop, Username: "alice", Password: "secret"}); err != nil {
			t.Fatalf("autostart Connect: %v", err)
		}
		waitForCondition(t, 4*time.Second, func() bool {
			return attempt.Load() == 3 && eng.StageSnapshot().Stage == StageConnected && eng.StageSnapshot().VirtualIP == "10.8.0.44"
		})
		eng.Disconnect()
		<-eng.WaitDone()

		// AUTH_FAILED in autostart mode must still fail immediately on attempt 1 (zero retries).
		var authAttempts atomic.Int32
		rtAuth := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				authAttempts.Add(1)
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Verification Failed: 'Auth'\r\n")
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}
		engAuth := NewSessionEngine(EngineOptions{
			Runtime:             rtAuth,
			TempBaseDir:         t.TempDir(),
			DialTimeout:         2 * time.Second,
			HandshakeTimeout:    4 * time.Second,
			GracefulStopTimeout: 500 * time.Millisecond,
			ReconnectBackoffs:   []time.Duration{20 * time.Millisecond},
		})
		if err := engAuth.Connect(ConnectRequest{Profile: prof, Mode: TunnelModeDesktop, AutoStart: true, Username: "alice", Password: "wrong"}); err != nil {
			t.Fatalf("autostart auth fail Connect: %v", err)
		}
		<-engAuth.WaitDone()
		if got := authAttempts.Load(); got != 1 {
			t.Fatalf("AUTH_FAILED must fail fast with 1 attempt in autostart mode, got %d", got)
		}
		if snap := engAuth.StageSnapshot(); snap.Stage != StageFailed || snap.ErrorCode != ErrCodeAuthFailed {
			t.Fatalf("expected StageFailed/AUTH_FAILED, got %+v", snap)
		}
	}
}

func TestSessionEngineClassificationWatchdogResetTimerDrainServiceColdStartAndTransientCache(t *testing.T) {
	prof := makeTestProfile(t)

	// 1. classifyLogFailureWithElevation classifies "adapter"+"not found" and "failed to open tun/tap" as ErrCodeDriverError.
	t.Run("classify_adapter_not_found_and_failed_to_open_tuntap", func(t *testing.T) {
		cases := []string{
			"Windows adapter 'EnterpriseVPN-Client' not found",
			"TUN/TAP adapter 'EnterpriseVPN-Client' not found on this system",
			"Failed to open TUN/TAP interface",
			"ERROR: failed to open tun/tap device",
		}
		for _, msg := range cases {
			for _, elev := range []bool{false, true} {
				code, human := classifyLogFailureWithElevation(msg, elev)
				if code != ErrCodeDriverError || human == "" {
					t.Errorf("classifyLogFailureWithElevation(%q, %v) = (%q, %q), want ErrCodeDriverError", msg, elev, code, human)
				}
			}
		}
	})

	// 2. Service mode (isServiceMode=true, AutoStart=false) retries transient Prepare() failures on cold-start.
	t.Run("service_mode_cold_start_prepare_retry", func(t *testing.T) {
		rt := &mockRuntime{
			t:        t,
			elevated: true,
			prepareFn: func(attempt int32) error {
				if attempt <= 2 {
					return errors.New("transient boot PnP/netsh subsystem not ready")
				}
				return nil
			},
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.60,203.0.113.10\r\n")
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}

		eng := NewSessionEngine(EngineOptions{
			Runtime:                 rt,
			TempBaseDir:             t.TempDir(),
			DialTimeout:             2 * time.Second,
			HandshakeTimeout:        4 * time.Second,
			GracefulStopTimeout:     500 * time.Millisecond,
			ReconnectBackoffs:       []time.Duration{20 * time.Millisecond},
			AutostartInitialRetries: 4,
		})
		if err := eng.Connect(ConnectRequest{
			Profile:   prof,
			Mode:      TunnelModeService,
			AutoStart: false,
			Username:  "svc-user",
			Password:  "svc-pass",
		}); err != nil {
			t.Fatalf("service Connect: %v", err)
		}
		waitForCondition(t, 4*time.Second, func() bool {
			return eng.StageSnapshot().Stage == StageConnected && eng.StageSnapshot().VirtualIP == "10.8.0.60"
		})
		if got := rt.prepareCount.Load(); got != 3 {
			t.Fatalf("expected 3 Prepare() attempts on service cold-start, got %d", got)
		}
		eng.Disconnect()
		<-eng.WaitDone()

		// Non-retryable ErrEngineNotFound still fails fast in service mode.
		rtMissing := &mockRuntime{t: t, elevated: true, prepareErr: ErrEngineNotFound}
		engMissing := NewSessionEngine(EngineOptions{
			Runtime:           rtMissing,
			TempBaseDir:       t.TempDir(),
			ReconnectBackoffs: []time.Duration{20 * time.Millisecond},
		})
		if err := engMissing.Connect(ConnectRequest{
			Profile:  prof,
			Mode:     TunnelModeService,
			Username: "svc-user",
			Password: "svc-pass",
		}); err != nil {
			t.Fatalf("service Connect missing engine: %v", err)
		}
		<-engMissing.WaitDone()
		if rtMissing.prepareCount.Load() != 1 || engMissing.StageSnapshot().ErrorCode != ErrCodeDriverError {
			t.Fatalf("ErrEngineNotFound must fail fast in service mode, count=%d snap=%+v", rtMissing.prepareCount.Load(), engMissing.StageSnapshot())
		}
	})

	// 3. Advancing through active handshake phases (AUTH, GET_CONFIG, ASSIGN_IP, ADD_ROUTES)
	//    resets reconnectWatchdog so a slow negotiation completing past the single timeout is NOT killed.
	t.Run("reconnect_watchdog_resets_on_active_handshake_phases", func(t *testing.T) {
		var procStarts atomic.Int32
		rt := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				n := procStarts.Add(1)
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						if n == 1 {
							_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.71,203.0.113.10\r\n")
							go func() {
								time.Sleep(40 * time.Millisecond)
								_, _ = io.WriteString(conn, ">STATE:1700000002,RECONNECTING,ping-restart,,\r\n")
								// Total reconnect span ~680ms >> 260ms watchdog, with active phase advances every 140ms.
								for _, st := range []string{
									">STATE:1700000003,AUTH,,,\r\n",
									">STATE:1700000004,GET_CONFIG,,,\r\n",
									">STATE:1700000005,ASSIGN_IP,,10.8.0.72,\r\n",
									">STATE:1700000006,ADD_ROUTES,,,\r\n",
								} {
									time.Sleep(140 * time.Millisecond)
									_, _ = io.WriteString(conn, st)
								}
								time.Sleep(120 * time.Millisecond)
								_, _ = io.WriteString(conn, ">STATE:1700000007,CONNECTED,SUCCESS,10.8.0.72,203.0.113.10\r\n")
							}()
						}
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}

		eng := NewSessionEngine(EngineOptions{
			Runtime:                  rt,
			TempBaseDir:              t.TempDir(),
			DialTimeout:              2 * time.Second,
			HandshakeTimeout:         5 * time.Second,
			ReconnectWatchdogTimeout: 260 * time.Millisecond,
			GracefulStopTimeout:      500 * time.Millisecond,
			ReconnectBackoffs:        []time.Duration{20 * time.Millisecond},
		})
		if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForCondition(t, 5*time.Second, func() bool {
			snap := eng.StageSnapshot()
			return snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.72"
		})
		if got := procStarts.Load(); got != 1 {
			t.Fatalf("reconnectWatchdog killed recovering process mid-handshake despite AUTH/GET_CONFIG/ASSIGN_IP/ADD_ROUTES progress (starts=%d)", got)
		}
		eng.Disconnect()
		<-eng.WaitDone()
	})

	// 4. handshakeTimer drain + channel nil on CONNECTED, plus direct handleStateEvent hook verification.
	t.Run("handshake_timer_drain_and_state_event_hooks", func(t *testing.T) {
		engDirect := NewSessionEngine(EngineOptions{
			Runtime:     &mockRuntime{t: t, elevated: true},
			TempBaseDir: t.TempDir(),
		})
		engDirect.mu.Lock()
		engDirect.runSeq = 1
		engDirect.mu.Unlock()

		// Create an already-fired timer so t.C definitely holds an unread tick.
		expiredTimer := time.NewTimer(1 * time.Millisecond)
		time.Sleep(15 * time.Millisecond)
		var timerCh <-chan time.Time = expiredTimer.C
		stopHandshake := func() {
			if expiredTimer != nil {
				if !expiredTimer.Stop() {
					select {
					case <-expiredTimer.C:
					default:
					}
				}
				expiredTimer = nil
			}
			timerCh = nil
		}

		var resetCount int
		resetWatchdog := func() { resetCount++ }

		// Passive dial/retry states MUST NOT reset reconnectWatchdog.
		for _, passive := range []string{"RESOLVE", "TCP_CONNECT", "WAIT", "CONNECTING"} {
			engDirect.handleStateEvent(1, "1700000001,"+passive+",,,", stopHandshake, resetWatchdog, true, false)
		}
		if resetCount != 0 {
			t.Fatalf("passive dial states must not reset reconnectWatchdog, got resetCount=%d", resetCount)
		}

		// Active handshake phases MUST reset reconnectWatchdog.
		for _, active := range []string{"AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES"} {
			engDirect.handleStateEvent(1, "1700000002,"+active+",,,", stopHandshake, resetWatchdog, true, false)
		}
		if resetCount != 4 {
			t.Fatalf("expected 4 watchdog resets across AUTH/GET_CONFIG/ASSIGN_IP/ADD_ROUTES, got %d", resetCount)
		}

		// CONNECTED MUST drain expired handshakeTimer.C and nil out timerCh.
		engDirect.handleStateEvent(1, "1700000003,CONNECTED,SUCCESS,10.8.0.80,203.0.113.10", stopHandshake, resetWatchdog, false, false)
		if timerCh != nil {
			t.Fatal("expected handshakeTimeoutCh to be nilled on CONNECTED")
		}

		// End-to-end check: short HandshakeTimeout (80ms) succeeds, later enters RECONNECTING well after 80ms,
		// and recovers cleanly on attempt 1 without any stale handshakeTimer firing.
		var starts atomic.Int32
		rt := &mockRuntime{
			t:        t,
			elevated: true,
			behavior: func(conn net.Conn, _ string, proc *mockProcess, _ string) {
				starts.Add(1)
				reader := bufio.NewReader(conn)
				_, _ = io.WriteString(conn, "ENTER PASSWORD:")
				_, _ = reader.ReadString('\n')
				_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						proc.finish(nil)
						return
					}
					cmd := strings.TrimSpace(line)
					switch {
					case handleStandardInitCmd(conn, cmd):
					case cmd == "hold release":
						_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
						_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
					case strings.HasPrefix(cmd, `username "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
					case strings.HasPrefix(cmd, `password "Auth"`):
						_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
						_, _ = io.WriteString(conn, ">STATE:1700000001,CONNECTED,SUCCESS,10.8.0.81,203.0.113.10\r\n")
						go func() {
							time.Sleep(120 * time.Millisecond)
							_, _ = io.WriteString(conn, ">STATE:1700000002,RECONNECTING,ping-restart,,\r\n")
							time.Sleep(120 * time.Millisecond)
							_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.82,203.0.113.10\r\n")
						}()
					case cmd == "signal SIGTERM":
						proc.finish(nil)
						return
					}
				}
			},
		}
		eng := NewSessionEngine(EngineOptions{
			Runtime:                  rt,
			TempBaseDir:              t.TempDir(),
			DialTimeout:              2 * time.Second,
			HandshakeTimeout:         80 * time.Millisecond,
			ReconnectWatchdogTimeout: 2 * time.Second,
			GracefulStopTimeout:      500 * time.Millisecond,
		})
		if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "secret"}); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		waitForCondition(t, 4*time.Second, func() bool {
			snap := eng.StageSnapshot()
			return snap.Stage == StageConnected && snap.VirtualIP == "10.8.0.82"
		})
		if got := starts.Load(); got != 1 {
			t.Fatalf("expected single attempt without stale handshakeTimer kill, got starts=%d", got)
		}
		eng.Disconnect()
		<-eng.WaitDone()
	})

	// 5. InspectRuntime() MUST NOT cache Transient:true RuntimeStatus results in the 5s cache.
	t.Run("inspect_runtime_does_not_cache_transient_status", func(t *testing.T) {
		rt := &mockRuntime{t: t, elevated: true}
		rt.transientInspect.Store(true)
		eng := NewSessionEngine(EngineOptions{
			Runtime:         rt,
			TempBaseDir:     t.TempDir(),
			RuntimeCacheTTL: 5 * time.Second,
		})
		st1 := eng.InspectRuntime()
		if !st1.Transient || st1.EngineReady {
			t.Fatalf("expected Transient=true EngineReady=false on first probe, got %+v", st1)
		}
		rt.transientInspect.Store(false)
		st2 := eng.InspectRuntime()
		if st2.Transient || !st2.EngineReady {
			t.Fatalf("expected immediate fresh non-transient probe (not cached!), got %+v", st2)
		}
		if got := rt.inspectCount.Load(); got != 2 {
			t.Fatalf("expected 2 Inspect() calls when 1st was Transient=true, got %d", got)
		}
		// 3rd call within 5s TTL MUST hit cache for the non-transient result.
		st3 := eng.InspectRuntime()
		if st3.Transient || !st3.EngineReady || rt.inspectCount.Load() != 2 {
			t.Fatalf("expected 3rd InspectRuntime() to hit cache, count=%d st=%+v", rt.inspectCount.Load(), st3)
		}
	})
}

func TestLogAuthTokenRedactionAndErrorClassificationPrecedence(t *testing.T) {
	t.Parallel()

	// 1. Auth tokens and auth-token-user values in PUSH_REPLY must be redacted while keeping the
	//    PUSH_REPLY,auth-token marker intact.
	spaced := "PUSH: Received control message: 'PUSH_REPLY,route 10.8.0.1,auth-token SESS_ID_AT_secretvalue123,auth-token-user YWxpY2U='"
	gotSpaced := redactAuthTokensInLog(spaced)
	if strings.Contains(gotSpaced, "SESS_ID_AT_secretvalue123") || strings.Contains(gotSpaced, "YWxpY2U=") {
		t.Fatalf("auth-token secret leaked in log: %s", gotSpaced)
	}
	if !strings.Contains(gotSpaced, "PUSH_REPLY,route 10.8.0.1,auth-token [REDACTED],auth-token-user [REDACTED]") {
		t.Fatalf("unexpected spaced auth-token redaction: %s", gotSpaced)
	}

	concat := "PUSH: Received control message: 'PUSH_REPLY,auth-tokenSESS_ID_AT_abc999'"
	gotConcat := redactAuthTokensInLog(concat)
	if strings.Contains(gotConcat, "SESS_ID_AT_abc999") || !strings.Contains(gotConcat, "PUSH_REPLY,auth-token[REDACTED]") {
		t.Fatalf("unexpected concatenated auth-token redaction: %s", gotConcat)
	}

	// 2. Stronger classification (CERT_VERIFY) MUST NOT be downgraded by generic TLS Error (TIMEOUT).
	if errorCodeSeverity(ErrCodeTimeout) >= errorCodeSeverity(ErrCodeCertVerify) {
		t.Fatalf("ErrCodeTimeout (%d) must have lower severity than ErrCodeCertVerify (%d)",
			errorCodeSeverity(ErrCodeTimeout), errorCodeSeverity(ErrCodeCertVerify))
	}
	if errorCodeSeverity(ErrCodeCertVerify) >= errorCodeSeverity(ErrCodeAuthFailed) {
		t.Fatalf("ErrCodeCertVerify (%d) must have lower severity than ErrCodeAuthFailed (%d)",
			errorCodeSeverity(ErrCodeCertVerify), errorCodeSeverity(ErrCodeAuthFailed))
	}
}

func TestPushReplyParsedBeforePasswordRedaction(t *testing.T) {
	prof := makeTestProfile(t)
	// Password intentionally equals a pushed DNS IP; PUSH_REPLY must be parsed BEFORE redaction
	// while diagnostic logs must STILL redact the password!
	dnsLikePassword := "10.8.0.53"
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					_, _ = io.WriteString(conn, ">LOG:1700000002,N,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.53,dhcp-option DOMAIN corp.internal,route 192.168.50.0 255.255.255.0'\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.42,203.0.113.10\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         3 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 2 * time.Second,
	})
	if err := eng.Connect(ConnectRequest{
		Profile:  prof,
		Username: "alice",
		Password: dnsLikePassword,
	}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		return eng.Snapshot().Stage == StageConnected
	})
	snap := eng.Snapshot()
	eng.Disconnect()

	if len(snap.PushedDNS) != 1 || snap.PushedDNS[0] != "10.8.0.53" {
		t.Fatalf("PUSH_REPLY DNS corrupted by password redaction, got PushedDNS=%v", snap.PushedDNS)
	}
	if snap.PushedDNSDomain != "corp.internal" {
		t.Fatalf("unexpected PushedDNSDomain=%q", snap.PushedDNSDomain)
	}
	if len(snap.PushedRoutes) != 1 || snap.PushedRoutes[0] != "192.168.50.0/24" {
		t.Fatalf("unexpected PushedRoutes=%v", snap.PushedRoutes)
	}
	for _, entry := range snap.Logs {
		if strings.Contains(entry.Message, dnsLikePassword) {
			t.Fatalf("diagnostic log leaked password: %+v", entry)
		}
	}
}

func TestSessionEngineDNSWarningExposedAndClearedOnDisconnect(t *testing.T) {
	origApply := applyPlatformTunnelDNSFn
	origClear := clearPlatformTunnelDNSFn
	t.Cleanup(func() {
		applyPlatformTunnelDNSFn = origApply
		clearPlatformTunnelDNSFn = origClear
	})
	applyPlatformTunnelDNSFn = func(slug string, cfg PushedConfig) (string, error) {
		return "", errors.New("未检测到 resolvectl 且 /etc/resolv.conf 为符号链接，跳过改写")
	}
	clearPlatformTunnelDNSFn = func(string) {}

	prof := makeTestProfile(t)
	rt := &mockRuntime{
		t:        t,
		elevated: true,
		behavior: func(conn net.Conn, expectedPass string, proc *mockProcess, _ string) {
			reader := bufio.NewReader(conn)
			_, _ = io.WriteString(conn, "ENTER PASSWORD:")
			_, _ = reader.ReadString('\n')
			_, _ = io.WriteString(conn, "SUCCESS: password is correct\r\n")
			for {
				line, err := reader.ReadString('\n')
				if err != nil {
					proc.finish(nil)
					return
				}
				cmd := strings.TrimSpace(line)
				switch {
				case handleStandardInitCmd(conn, cmd):
				case cmd == "hold release":
					_, _ = io.WriteString(conn, "SUCCESS: hold release succeeded\r\n")
					_, _ = io.WriteString(conn, ">PASSWORD:Need 'Auth' username/password\r\n")
				case strings.HasPrefix(cmd, `username "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' username entered\r\n")
				case strings.HasPrefix(cmd, `password "Auth"`):
					_, _ = io.WriteString(conn, "SUCCESS: 'Auth' password entered\r\n")
					_, _ = io.WriteString(conn, ">LOG:1700000002,N,PUSH: Received control message: 'PUSH_REPLY,dhcp-option DNS 10.8.0.53'\r\n")
					_, _ = io.WriteString(conn, ">STATE:1700000003,CONNECTED,SUCCESS,10.8.0.42,203.0.113.10\r\n")
				case cmd == "signal SIGTERM":
					proc.finish(nil)
					return
				}
			}
		},
	}

	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         t.TempDir(),
		DialTimeout:         3 * time.Second,
		HandshakeTimeout:    4 * time.Second,
		GracefulStopTimeout: 2 * time.Second,
	})
	if err := eng.Connect(ConnectRequest{Profile: prof, Username: "alice", Password: "Password!2026"}); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	waitForCondition(t, 4*time.Second, func() bool {
		snap := eng.Snapshot()
		return snap.Stage == StageConnected && strings.Contains(snap.DNSWarning, "resolv.conf")
	})
	snap := eng.Snapshot()
	if !snap.Connected || !strings.Contains(snap.DNSWarning, "resolv.conf") {
		t.Fatalf("expected Connected with explicit DNSWarning, got %+v", snap)
	}
	eng.Disconnect()
	after := eng.Snapshot()
	if after.DNSWarning != "" {
		t.Fatalf("expected DNSWarning cleared after Disconnect, got %q", after.DNSWarning)
	}
}

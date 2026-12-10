//go:build windows

package clientengine

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/domain"
)

func formatOpenVPNWindowsPath(p string) string {
	return strings.ReplaceAll(p, `\`, `\\`)
}

// TestRealOpenVPN2710LoopbackHandshakeE2E exercises the real bundled openvpn.exe 2.7.10
// in --dev null loopback mode through SessionEngine's strict request-response management
// protocol, OS TCP PID ownership verifier, ACL-locked session temp dir, and special-char password escaping.
func TestRealOpenVPN2710LoopbackHandshakeE2E(t *testing.T) {
	bundle, err := clientrt.Runtime()
	if err != nil {
		t.Fatalf("load bundled client runtime: %v", err)
	}

	rtDir := filepath.Join(t.TempDir(), "rt")
	if err := bundle.ExtractToDir(rtDir); err != nil {
		t.Fatalf("extract bundled runtime: %v", err)
	}
	ovpnExe := filepath.Join(rtDir, filepath.FromSlash(bundled.RelOpenVPNExe))
	if _, err := os.Stat(ovpnExe); err != nil {
		t.Fatalf("missing extracted openvpn.exe: %v", err)
	}

	pki := generateE2EPKI(t)
	srvDir := filepath.Join(t.TempDir(), "srv")
	if err := os.MkdirAll(srvDir, 0o700); err != nil {
		t.Fatal(err)
	}

	caPath := filepath.Join(srvDir, "ca.crt")
	certPath := filepath.Join(srvDir, "server.crt")
	keyPath := filepath.Join(srvDir, "server.key")
	taPath := filepath.Join(srvDir, "ta.key")
	srvLogPath := filepath.Join(srvDir, "server.log")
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

	wantUser := "e2e_alice"
	wantPass := `P@ss "w\o r"d\123!`

	expectedCredPath := filepath.Join(srvDir, "expected.cred")
	if err := os.WriteFile(expectedCredPath, []byte(wantUser+"\n"+wantPass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	authCmd := fmt.Sprintf(`"%s" --e2e-auth-check expected.cred`, strings.ReplaceAll(testExe, `\`, `\\`))

	for _, proto := range []domain.Proto{domain.ProtoUDP, domain.ProtoTCP} {
		t.Run(string(proto), func(t *testing.T) {
			var port int
			var srvProto, cliProto string
			if proto == domain.ProtoUDP {
				port = allocateFreeUDPPort(t)
				srvProto = "udp"
				cliProto = "udp"
			} else {
				var err error
				port, err = allocateLoopbackPort()
				if err != nil {
					t.Fatal(err)
				}
				srvProto = "tcp-server"
				cliProto = "tcp-client"
			}

			srvConf := strings.Join([]string{
				"local 127.0.0.1",
				fmt.Sprintf("port %d", port),
				"proto " + srvProto,
				"dev null",
				"disable-dco",
				"topology subnet",
				"server 10.99.0.0 255.255.255.0",
				"ca \"" + formatOpenVPNWindowsPath(caPath) + "\"",
				"cert \"" + formatOpenVPNWindowsPath(certPath) + "\"",
				"key \"" + formatOpenVPNWindowsPath(keyPath) + "\"",
				"dh none",
				"tls-crypt \"" + formatOpenVPNWindowsPath(taPath) + "\"",
				"data-ciphers AES-256-GCM",
				"verify-client-cert none",
				"username-as-common-name",
				"script-security 2",
				"keepalive 10 30",
				"verb 3",
				"log \"" + formatOpenVPNWindowsPath(srvLogPath) + "\"",
			}, "\n") + "\n"

			srvConfPath := filepath.Join(srvDir, "server-"+string(proto)+".ovpn")
			if err := os.WriteFile(srvConfPath, []byte(srvConf), 0o600); err != nil {
				t.Fatal(err)
			}

			srvCtx, srvCancel := context.WithCancel(context.Background())
			defer srvCancel()
			srvCmd := exec.CommandContext(srvCtx, ovpnExe, "--config", srvConfPath, "--auth-user-pass-verify", authCmd, "via-file")
			srvCmd.Dir = srvDir
			var srvOut bytes.Buffer
			srvCmd.Stdout = &srvOut
			srvCmd.Stderr = &srvOut
			srvCmd.SysProcAttr = &syscall.SysProcAttr{
				HideWindow:    true,
				CreationFlags: windows.CREATE_NO_WINDOW,
			}
			if err := srvCmd.Start(); err != nil {
				t.Fatalf("start real openvpn.exe server: %v", err)
			}
			defer func() {
				srvCancel()
				if srvCmd.Process != nil {
					_ = srvCmd.Process.Kill()
				}
				_ = srvCmd.Wait()
			}()

			// Wait briefly for the real OpenVPN server to bind its loopback listener.
			time.Sleep(500 * time.Millisecond)

			clientOVPN := strings.Join([]string{
				"client",
				"dev tun",
				"proto " + cliProto,
				fmt.Sprintf("remote 127.0.0.1 %d", port),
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
				"<ca>",
				strings.TrimSpace(pki.caCertPEM),
				"</ca>",
				"<tls-crypt>",
				strings.TrimSpace(pki.tlsCryptPEM),
				"</tls-crypt>",
			}, "\n") + "\n"

			prof := domain.ClientOverlayProfile{
				ProfileName: "e2e-loopback",
				ServerHost:  "127.0.0.1",
				Port:        port,
				Proto:       proto,
			}

			// 1. Valid credentials (with quotes, backslashes, spaces) must reach StageConnected cleanly.
			eng := NewSessionEngine(EngineOptions{
				Runtime:             &realOpenVPNDevNullRuntime{openvpnExe: ovpnExe},
				TempBaseDir:         t.TempDir(),
				DialTimeout:         8 * time.Second,
				HandshakeTimeout:    15 * time.Second,
				GracefulStopTimeout: 3 * time.Second,
			})
			if err := eng.startConfiguredSession(prof, clientOVPN, wantUser, wantPass, TunnelLockHolder{Mode: TunnelModeDesktop, ProfileName: prof.ProfileName, ProfileHash: ProfileHash(prof)}); err != nil {
				t.Fatalf("startConfiguredSession: %v", err)
			}

			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				snap := eng.Snapshot()
				if snap.Stage == StageConnected {
					break
				}
				if snap.Stage == StageFailed {
					srvLog, _ := os.ReadFile(srvLogPath)
					t.Fatalf("real openvpn.exe handshake failed: %+v\nserver out:\n%s\nserver log:\n%s", snap, srvOut.String(), string(srvLog))
				}
				time.Sleep(50 * time.Millisecond)
			}
			snap := eng.Snapshot()
			if snap.Stage != StageConnected || !strings.HasPrefix(snap.VirtualIP, "10.99.0.") {
				srvLog, _ := os.ReadFile(srvLogPath)
				t.Fatalf("expected StageConnected with 10.99.0.x VIP, got stage=%s vip=%q err=%q logs=%+v\nserver out:\n%s\nserver log:\n%s",
					snap.Stage, snap.VirtualIP, snap.LastError, snap.Logs, srvOut.String(), string(srvLog))
			}

			eng.Disconnect()
			if got := eng.Snapshot().Stage; got != StageDisconnected {
				t.Fatalf("expected StageDisconnected after Disconnect, got %s", got)
			}

			// 2. Wrong password must fail fast with ErrCodeAuthFailed.
			if err := eng.startConfiguredSession(prof, clientOVPN, wantUser, "wrong-password", TunnelLockHolder{Mode: TunnelModeDesktop, ProfileName: prof.ProfileName, ProfileHash: ProfileHash(prof)}); err != nil {
				t.Fatalf("startConfiguredSession wrong pass: %v", err)
			}
			select {
			case <-eng.WaitDone():
			case <-time.After(15 * time.Second):
				eng.Disconnect()
				t.Fatalf("wrong password handshake did not fail within 15s")
			}
			failSnap := eng.Snapshot()
			if failSnap.Stage != StageFailed || failSnap.ErrorCode != ErrCodeAuthFailed {
				t.Fatalf("expected StageFailed/AUTH_FAILED for wrong password, got %+v", failSnap)
			}
		})
	}
}

// TestRealOpenVPN2710ServerRestartAutoReconnectE2E runs real openvpn.exe 2.7.10 server and client
// with auth-gen-token enabled to verify:
//  1. killing and restarting the server (invalidating in-memory auth-token HMAC key) automatically
//     re-authenticates and restores StageConnected without dropping the client session;
//  2. disabling/changing credentials on the server and restarting immediately halts auto-reconnect
//     with StageFailed/ErrCodeAuthFailed without looping.
func TestRealOpenVPN2710ServerRestartAutoReconnectE2E(t *testing.T) {
	bundle, err := clientrt.Runtime()
	if err != nil {
		t.Fatalf("load bundled client runtime: %v", err)
	}

	rtDir := filepath.Join(t.TempDir(), "rt")
	if err := bundle.ExtractToDir(rtDir); err != nil {
		t.Fatalf("extract bundled runtime: %v", err)
	}
	ovpnExe := filepath.Join(rtDir, filepath.FromSlash(bundled.RelOpenVPNExe))

	pki := generateE2EPKI(t)
	srvDir := filepath.Join(t.TempDir(), "srv")
	if err := os.MkdirAll(srvDir, 0o700); err != nil {
		t.Fatal(err)
	}

	caPath := filepath.Join(srvDir, "ca.crt")
	certPath := filepath.Join(srvDir, "server.crt")
	keyPath := filepath.Join(srvDir, "server.key")
	taPath := filepath.Join(srvDir, "ta.key")
	srvLogPath := filepath.Join(srvDir, "server.log")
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

	wantUser := "e2e_reconn"
	wantPass := `Reconn!Pass\2026`
	expectedCredPath := filepath.Join(srvDir, "expected.cred")
	if err := os.WriteFile(expectedCredPath, []byte(wantUser+"\n"+wantPass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	authCmd := fmt.Sprintf(`"%s" --e2e-auth-check expected.cred`, strings.ReplaceAll(testExe, `\`, `\\`))

	port, err := allocateLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	srvConf := strings.Join([]string{
		"local 127.0.0.1",
		fmt.Sprintf("port %d", port),
		"proto tcp-server",
		"dev null",
		"disable-dco",
		"topology subnet",
		"server 10.98.0.0 255.255.255.0",
		"ca \"" + formatOpenVPNWindowsPath(caPath) + "\"",
		"cert \"" + formatOpenVPNWindowsPath(certPath) + "\"",
		"key \"" + formatOpenVPNWindowsPath(keyPath) + "\"",
		"dh none",
		"tls-crypt \"" + formatOpenVPNWindowsPath(taPath) + "\"",
		"data-ciphers AES-256-GCM",
		"verify-client-cert none",
		"username-as-common-name",
		"script-security 2",
		"auth-gen-token 3600 external-auth",
		"keepalive 2 6",
		"verb 3",
		"log-append \"" + formatOpenVPNWindowsPath(srvLogPath) + "\"",
	}, "\n") + "\n"
	srvConfPath := filepath.Join(srvDir, "server-tcp.ovpn")
	if err := os.WriteFile(srvConfPath, []byte(srvConf), 0o600); err != nil {
		t.Fatal(err)
	}

	startServer := func() func() {
		srvCtx, srvCancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(srvCtx, ovpnExe, "--config", srvConfPath, "--auth-user-pass-verify", authCmd, "via-file")
		cmd.Dir = srvDir
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: windows.CREATE_NO_WINDOW,
		}
		if err := cmd.Start(); err != nil {
			t.Fatalf("start real openvpn.exe server: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
		return func() {
			srvCancel()
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			_ = cmd.Wait()
		}
	}

	stopSrv := startServer()
	defer func() {
		if stopSrv != nil {
			stopSrv()
		}
	}()

	clientOVPN := strings.Join([]string{
		"client",
		"dev tun",
		"proto tcp-client",
		fmt.Sprintf("remote 127.0.0.1 %d", port),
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
		"<ca>",
		strings.TrimSpace(pki.caCertPEM),
		"</ca>",
		"<tls-crypt>",
		strings.TrimSpace(pki.tlsCryptPEM),
		"</tls-crypt>",
	}, "\n") + "\n"

	prof := domain.ClientOverlayProfile{
		ProfileName: "e2e-restart",
		ServerHost:  "127.0.0.1",
		Port:        port,
		Proto:       domain.ProtoTCP,
	}

	reconnSeen := make(chan struct{}, 1)
	var connectedCount int
	eng := NewSessionEngine(EngineOptions{
		Runtime:             &realOpenVPNDevNullRuntime{openvpnExe: ovpnExe},
		TempBaseDir:         t.TempDir(),
		DialTimeout:         8 * time.Second,
		HandshakeTimeout:    15 * time.Second,
		GracefulStopTimeout: 3 * time.Second,
		ReconnectBackoffs:   []time.Duration{500 * time.Millisecond, 1 * time.Second},
		OnChange: func(snap SessionSnapshot) {
			if snap.Stage == StageReconnecting {
				select {
				case reconnSeen <- struct{}{}:
				default:
				}
			}
		},
	})
	defer eng.Disconnect()

	if err := eng.startConfiguredSession(prof, clientOVPN, wantUser, wantPass, TunnelLockHolder{Mode: TunnelModeDesktop, ProfileName: prof.ProfileName, ProfileHash: ProfileHash(prof)}); err != nil {
		t.Fatalf("startConfiguredSession: %v", err)
	}

	waitConnected := func(timeout time.Duration) SessionSnapshot {
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			snap := eng.Snapshot()
			if snap.Stage == StageConnected && strings.HasPrefix(snap.VirtualIP, "10.98.0.") {
				connectedCount++
				return snap
			}
			if snap.Stage == StageFailed {
				srvLog, _ := os.ReadFile(srvLogPath)
				t.Fatalf("unexpected StageFailed while waiting for connect: %+v\nserver log:\n%s", snap, string(srvLog))
			}
			time.Sleep(80 * time.Millisecond)
		}
		srvLog, _ := os.ReadFile(srvLogPath)
		t.Fatalf("timed out waiting for StageConnected, last=%+v\nserver log:\n%s", eng.Snapshot(), string(srvLog))
		return SessionSnapshot{}
	}

	// 1. Reach initial StageConnected.
	_ = waitConnected(15 * time.Second)

	// 2. Restart real OpenVPN server (new auth-gen-token HMAC key) -> client must auto-reauth and reconnect.
	stopSrv()
	stopSrv = nil
	select {
	case <-reconnSeen:
	case <-time.After(10 * time.Second):
		t.Fatalf("client did not enter StageReconnecting after server stop, snap=%+v", eng.Snapshot())
	}
	stopSrv = startServer()

	// Wait for client to leave StageReconnecting and reach StageConnected again.
	reconnSnap := waitConnected(20 * time.Second)
	if connectedCount < 2 {
		t.Fatalf("expected reconnect cycle count >= 2, got %d", connectedCount)
	}
	hasRestoredLog := false
	for _, entry := range reconnSnap.Logs {
		if strings.Contains(entry.Message, "安全隧道已恢复连接") {
			hasRestoredLog = true
			break
		}
	}
	if !hasRestoredLog {
		t.Fatalf("expected reconnect recovery log in client logs, got %+v", reconnSnap.Logs)
	}

	// 3. Simulate account disabled/password changed on server, then restart server -> must stop with ErrCodeAuthFailed.
	if err := os.WriteFile(expectedCredPath, []byte(wantUser+"\nDifferentNewPassword!999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopSrv()
	stopSrv = nil
	time.Sleep(300 * time.Millisecond)
	stopSrv = startServer()

	select {
	case <-eng.WaitDone():
	case <-time.After(20 * time.Second):
		srvLog, _ := os.ReadFile(srvLogPath)
		t.Fatalf("client did not halt after re-auth rejection on real server restart, snap=%+v\nserver log:\n%s", eng.Snapshot(), string(srvLog))
	}
	finalSnap := eng.Snapshot()
	if finalSnap.Stage != StageFailed || finalSnap.ErrorCode != ErrCodeAuthFailed {
		srvLog, _ := os.ReadFile(srvLogPath)
		t.Fatalf("expected StageFailed/ErrCodeAuthFailed after account disable, got %+v\nserver log:\n%s", finalSnap, string(srvLog))
	}
}

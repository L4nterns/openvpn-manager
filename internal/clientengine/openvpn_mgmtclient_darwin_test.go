//go:build darwin

package clientengine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"ovpn-manager/internal/domain"
)

func runDarwinMgmtHolderHelper(args []string) int {
	// args: <ovpnExe> <clientOVPNPath> <vpnPort> <user> <pass> <tempDir> <pidFile> <readyFile>
	if len(args) < 8 {
		return 2
	}
	ovpnExe := args[0]
	clientOVPNPath := args[1]
	vpnPort, err := strconv.Atoi(args[2])
	if err != nil {
		return 3
	}
	user := args[3]
	pass := args[4]
	tempDir := args[5]
	pidFile := args[6]
	readyFile := args[7]

	rawOVPN, err := os.ReadFile(clientOVPNPath)
	if err != nil {
		return 4
	}
	prof := domain.ClientOverlayProfile{
		ProfileName: "darwin-mgmt-holder",
		ServerHost:  "127.0.0.1",
		Port:        vpnPort,
		Proto:       domain.ProtoUDP,
	}
	rt := &realOpenVPNDevNullRuntime{
		openvpnExe:    ovpnExe,
		useMgmtClient: true,
		onStartPID: func(pid int) {
			_ = os.WriteFile(pidFile, []byte(strconv.Itoa(pid)+"\n"), 0o600)
		},
	}
	eng := NewSessionEngine(EngineOptions{
		Runtime:             rt,
		TempBaseDir:         tempDir,
		DialTimeout:         8 * time.Second,
		HandshakeTimeout:    15 * time.Second,
		GracefulStopTimeout: 3 * time.Second,
	})
	holder := TunnelLockHolder{Mode: TunnelModeDesktop, ProfileName: prof.ProfileName, ProfileHash: ProfileHash(prof)}
	if err := eng.startConfiguredSession(prof, string(rawOVPN), user, pass, holder); err != nil {
		return 5
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		snap := eng.Snapshot()
		if snap.Stage == StageConnected {
			_ = os.WriteFile(readyFile, []byte("ok\n"), 0o600)
			// Hold open until parent sends SIGKILL.
			select {}
		}
		if snap.Stage == StageFailed {
			_, _ = fmt.Fprintf(os.Stderr, "helper connect failed: %+v\n", snap)
			return 6
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 7
}

// TestDarwinMgmtClientSIGKILLZeroOrphanE2E verifies that on macOS, launching the real bundled
// OpenVPN 2.7.10 with reverse `--management-client` ensures zero orphan `openvpn` processes when
// the parent client process is abruptly terminated with SIGKILL (`kill -9`).
func TestDarwinMgmtClientSIGKILLZeroOrphanE2E(t *testing.T) {
	srv := startRealProtocolServer(t, false)
	clientOVPNPath := filepath.Join(t.TempDir(), "client.ovpn")
	if err := os.WriteFile(clientOVPNPath, []byte(srv.buildClientOVPN()), 0o600); err != nil {
		t.Fatal(err)
	}

	holderDir := t.TempDir()
	pidFile := filepath.Join(holderDir, "ovpn.pid")
	readyFile := filepath.Join(holderDir, "ready")

	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(testExe,
		"--e2e-darwin-mgmt-holder",
		srv.ovpnExe,
		clientOVPNPath,
		strconv.Itoa(srv.vpnPort),
		srv.username,
		srv.password,
		filepath.Join(holderDir, "sess"),
		pidFile,
		readyFile,
	)
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start darwin mgmt holder helper: %v", err)
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	readyDeadline := time.Now().Add(15 * time.Second)
	ready := false
	for time.Now().Before(readyDeadline) {
		if _, err := os.Stat(readyFile); err == nil {
			ready = true
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("darwin mgmt holder helper did not reach StageConnected:\nhelper out:\n%s\nserver.log:\n%s",
			out.String(), srv.readServerLog())
	}

	rawPID, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read grandchild openvpn pid: %v", err)
	}
	ovpnPID, err := strconv.Atoi(strings.TrimSpace(string(rawPID)))
	if err != nil || ovpnPID <= 1 {
		t.Fatalf("invalid grandchild openvpn pid %q", string(rawPID))
	}
	if err := syscall.Kill(ovpnPID, 0); err != nil {
		t.Fatalf("expected grandchild openvpn pid %d alive before SIGKILL: %v", ovpnPID, err)
	}

	// Abruptly kill the helper with SIGKILL (simulating crash / Activity Monitor Force Quit).
	if err := syscall.Kill(cmd.Process.Pid, syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL helper: %v", err)
	}
	_ = cmd.Wait()

	// Grandchild openvpn must exit automatically on reverse management-client EOF within 3s.
	exitDeadline := time.Now().Add(3 * time.Second)
	exited := false
	for time.Now().Before(exitDeadline) {
		if err := syscall.Kill(ovpnPID, 0); err != nil {
			exited = true
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	if !exited {
		_ = syscall.Kill(ovpnPID, syscall.SIGKILL)
		t.Fatalf("orphan openvpn pid %d survived SIGKILL of parent client > 3s despite --management-client", ovpnPID)
	}
}

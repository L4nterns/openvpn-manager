//go:build linux || darwin

package clientengine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
)

type realOpenVPNDevNullRuntime struct {
	openvpnExe    string
	useMgmtClient bool
	onStartPID    func(int)
}

func (r *realOpenVPNDevNullRuntime) Inspect() RuntimeStatus {
	return RuntimeStatus{
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		IsElevated:   true,
		EngineReady:  true,
		EnginePath:   r.openvpnExe,
		DriverReady:  true,
		AdapterReady: true,
		Summary:      "real unix openvpn (--dev null) e2e runtime",
	}
}

func (r *realOpenVPNDevNullRuntime) Prepare(_ context.Context, _ func(string)) (PreparedEngine, error) {
	useClient := r.useMgmtClient || runtime.GOOS == "darwin"
	return PreparedEngine{
		OpenVPNPath:   r.openvpnExe,
		RuntimeDir:    filepath.Dir(r.openvpnExe),
		UseMgmtClient: useClient,
		ExtraArgs:     []string{"--dev", "null", "--verb", "3"},
	}, nil
}

type unixE2EManagedProcess struct {
	cmd *exec.Cmd
}

func (p *unixE2EManagedProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *unixE2EManagedProcess) Wait() error {
	if p.cmd == nil {
		return nil
	}
	return p.cmd.Wait()
}

func (p *unixE2EManagedProcess) Kill() error {
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	return p.cmd.Process.Kill()
}

func (p *unixE2EManagedProcess) Close() error { return nil }

func (r *realOpenVPNDevNullRuntime) StartProcess(ctx context.Context, exePath string, args []string, workDir string) (ManagedProcess, error) {
	cmd := exec.CommandContext(ctx, exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	if r.onStartPID != nil {
		r.onStartPID(cmd.Process.Pid)
	}
	return &unixE2EManagedProcess{cmd: cmd}, nil
}

func (r *realOpenVPNDevNullRuntime) ElevateSelf(_ []string) error { return nil }

func extractBundledOpenVPNForE2E(t *testing.T) string {
	t.Helper()
	bundle, err := clientrt.Runtime()
	if err != nil {
		t.Fatalf("load bundled client runtime: %v", err)
	}
	rtDir := filepath.Join(t.TempDir(), "rt")
	if err := bundle.ExtractToDir(rtDir); err != nil {
		t.Fatalf("extract bundled runtime: %v", err)
	}
	ovpnPath := filepath.Join(rtDir, filepath.FromSlash(bundled.RelLinuxOpenVPNBin))
	if err := os.Chmod(ovpnPath, 0o700); err != nil {
		t.Fatalf("chmod bundled openvpn: %v", err)
	}
	return ovpnPath
}

func configureE2EServerCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}

func e2eServerExtraArgs() []string {
	return []string{"--dev", "null"}
}

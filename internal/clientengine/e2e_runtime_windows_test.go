//go:build windows

package clientengine

import (
	"context"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"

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
		Summary:      "real openvpn.exe (--dev null) e2e runtime",
	}
}

func (r *realOpenVPNDevNullRuntime) Prepare(_ context.Context, _ func(string)) (PreparedEngine, error) {
	return PreparedEngine{
		OpenVPNPath:   r.openvpnExe,
		RuntimeDir:    filepath.Dir(r.openvpnExe),
		UseMgmtClient: r.useMgmtClient,
		ExtraArgs:     []string{"--dev", "null", "--disable-dco", "--verb", "3"},
	}, nil
}

func (r *realOpenVPNDevNullRuntime) StartProcess(ctx context.Context, exePath string, args []string, workDir string) (ManagedProcess, error) {
	job, err := NewKillOnCloseJob()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
	if err := cmd.Start(); err != nil {
		_ = job.Close()
		return nil, err
	}
	if err := job.AssignPID(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = job.Close()
		return nil, err
	}
	if r.onStartPID != nil {
		r.onStartPID(cmd.Process.Pid)
	}
	return &windowsManagedProcess{cmd: cmd, job: job}, nil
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
	return filepath.Join(rtDir, filepath.FromSlash(bundled.RelOpenVPNExe))
}

func configureE2EServerCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
	}
}

func e2eServerExtraArgs() []string {
	return []string{"--dev", "null", "--disable-dco"}
}

func runDarwinMgmtHolderHelper(_ []string) int {
	return 1
}

//go:build darwin

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/infra"
)

type DarwinRuntime struct {
	RuntimeBaseDir  string
	ExternalBinPath string
	GetEUIDFn       func() int
	GetEGIDFn       func() int
	RunElevateCmdFn func(name string, args ...string) ([]byte, int, error)
	BundleFn        func() (*bundled.Bundle, error)
	EnvLookupFn     func(string) string
}

// IsCurrentProcessElevated reports whether the current macOS process runs with effective UID 0.
func IsCurrentProcessElevated() bool {
	return os.Geteuid() == 0
}

func NewDefaultRuntime() RuntimeBackend {
	return NewDarwinRuntime()
}

func runDarwinElevateCommand(name string, args ...string) ([]byte, int, error) {
	cmd := exec.Command(name, args...)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return out, 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out, exitErr.ExitCode(), err
	}
	return out, -1, err
}

func NewDarwinRuntime() *DarwinRuntime {
	return &DarwinRuntime{
		GetEUIDFn:       os.Geteuid,
		GetEGIDFn:       os.Getegid,
		RunElevateCmdFn: runDarwinElevateCommand,
		BundleFn:        clientrt.Runtime,
		EnvLookupFn:     os.Getenv,
	}
}

func isDarwinExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func (r *DarwinRuntime) hasInteractiveDesktop() bool {
	envLookup := r.EnvLookupFn
	if envLookup == nil {
		envLookup = os.Getenv
	}
	if strings.TrimSpace(envLookup("SSH_CONNECTION")) != "" || strings.TrimSpace(envLookup("SSH_TTY")) != "" {
		return false
	}
	if _, err := os.Stat("/usr/bin/osascript"); err != nil {
		return false
	}
	if darwinConsoleUIDFn != nil {
		uid, ok := darwinConsoleUIDFn()
		return ok && uid > 0
	}
	return false
}

func (r *DarwinRuntime) resolveTargetDir(b *bundled.Bundle, euid int) (string, error) {
	if base := strings.TrimSpace(r.RuntimeBaseDir); base != "" {
		fp := b.Fingerprint()
		if len(fp) >= 16 {
			return filepath.Join(base, fp[:16]), nil
		}
		return base, nil
	}
	return bundled.DefaultUnixRuntimeDir(euid, b.Fingerprint())
}

func (r *DarwinRuntime) Inspect() RuntimeStatus {
	euid := -1
	if r.GetEUIDFn != nil {
		euid = r.GetEUIDFn()
	}
	elevated := euid == 0
	canElevate := !elevated && r.hasInteractiveDesktop()

	st := RuntimeStatus{
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		IsElevated: elevated,
		CanElevate: canElevate,
	}

	if ext := strings.TrimSpace(r.ExternalBinPath); ext != "" && isDarwinExecutable(ext) {
		st.EngineReady = true
		st.EnginePath = ext
		st.RuntimeDir = filepath.Dir(ext)
		st.DriverReady = true
		st.AdapterReady = true
	} else if r.BundleFn != nil {
		if b, err := r.BundleFn(); err == nil && b != nil {
			st.DriverReady = true
			st.AdapterReady = true
			if dir, derr := r.resolveTargetDir(b, euid); derr == nil {
				st.RuntimeDir = dir
				if exe, ok := bundled.VerifyUnixRuntimeDir(dir, b, euid); ok {
					st.EngineReady = true
					st.EnginePath = exe
				}
			}
			if !st.EngineReady && !elevated && strings.TrimSpace(r.RuntimeBaseDir) == "" {
				if rootDir, derr := bundled.DefaultUnixRuntimeDir(0, b.Fingerprint()); derr == nil {
					if exe, ok := bundled.VerifyUnixRuntimeDir(rootDir, b, 0); ok {
						st.EngineReady = true
						st.EnginePath = exe
						st.RuntimeDir = rootDir
					}
				}
			}
		}
	}

	switch {
	case !elevated:
		st.Summary = "连接前需管理员权限"
		st.PrivilegeHint = "创建 utun 隧道与配置内网路由需要管理员权限"
	case st.EngineReady:
		st.Summary = "引擎已就绪"
	case st.DriverReady:
		st.Summary = "首次连接将自动准备引擎"
	default:
		st.Summary = "当前构建未包含内置 macOS OpenVPN 运行时引擎"
	}
	return st
}

func (r *DarwinRuntime) Prepare(_ context.Context, logf func(string)) (PreparedEngine, error) {
	if logf == nil {
		logf = func(string) {}
	}
	euid := -1
	if r.GetEUIDFn != nil {
		euid = r.GetEUIDFn()
	}
	if euid != 0 {
		return PreparedEngine{}, ErrElevationRequired
	}

	if ext := strings.TrimSpace(r.ExternalBinPath); ext != "" {
		if !isDarwinExecutable(ext) {
			return PreparedEngine{}, fmt.Errorf("%w: 指定路径不可执行 %s", ErrEngineNotFound, ext)
		}
		logf("已定位指定 OpenVPN 引擎：" + ext)
		return PreparedEngine{
			OpenVPNPath:   ext,
			RuntimeDir:    filepath.Dir(ext),
			UseMgmtClient: true,
		}, nil
	}

	if r.BundleFn == nil {
		return PreparedEngine{}, ErrEngineNotFound
	}
	b, err := r.BundleFn()
	if err != nil || b == nil {
		return PreparedEngine{}, fmt.Errorf("%w: 加载内置 macOS 静态 OpenVPN 运行时失败: %v", ErrEngineNotFound, err)
	}
	targetDir, err := r.resolveTargetDir(b, euid)
	if err != nil {
		return PreparedEngine{}, err
	}
	markerContent := fmt.Sprintf("managed_by=EnterpriseVPN\nfingerprint=%s\n", strings.TrimSpace(b.Fingerprint()))
	ovpnPath, extracted, err := bundled.EnsureUnixRuntimeWithMarkers(b, targetDir, euid, map[string]string{
		infra.ManagedRuntimeMarkerFile:     markerContent,
		infra.ManagedClientRuntimeRoleFile: markerContent,
	}, infra.ManagedServerRuntimeRoleFile)
	if err != nil {
		if errors.Is(err, bundled.ErrUnsafeBundlePath) {
			return PreparedEngine{}, fmt.Errorf("%w: %v", ErrUnsafeRuntimePath, err)
		}
		return PreparedEngine{}, fmt.Errorf("释放并校验内置 macOS OpenVPN 引擎失败: %w", err)
	}
	if extracted {
		logf("已释放并校验内置静态 OpenVPN 引擎：" + ovpnPath)
	} else {
		logf("已复用并通过 SHA-256 校验内置静态 OpenVPN 引擎：" + ovpnPath)
	}
	return PreparedEngine{
		OpenVPNPath:   ovpnPath,
		RuntimeDir:    targetDir,
		UseMgmtClient: true,
	}, nil
}

type darwinManagedProcess struct {
	cmd *exec.Cmd
}

func (p *darwinManagedProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *darwinManagedProcess) Wait() error {
	if p.cmd == nil {
		return nil
	}
	return p.cmd.Wait()
}

func (p *darwinManagedProcess) Kill() error {
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	return p.cmd.Process.Kill()
}

func (p *darwinManagedProcess) Close() error {
	return nil
}

func (r *DarwinRuntime) StartProcess(ctx context.Context, exePath string, args []string, workDir string) (ManagedProcess, error) {
	cmd := exec.CommandContext(ctx, exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 OpenVPN 进程失败: %w", err)
	}
	return &darwinManagedProcess{cmd: cmd}, nil
}

func (r *DarwinRuntime) ElevateSelf(extraArgs []string) error {
	if !r.hasInteractiveDesktop() {
		return errors.New("当前环境不支持图形化自动提权，请在终端执行 sudo 启动客户端")
	}
	exePath, err := ResolveSelfExecutable()
	if err != nil {
		return err
	}
	args := append([]string{"--wait-exit-pid", strconv.Itoa(os.Getpid())}, extraArgs...)
	origUID := os.Geteuid()
	if r.GetEUIDFn != nil {
		origUID = r.GetEUIDFn()
	}
	origGID := os.Getegid()
	if r.GetEGIDFn != nil {
		origGID = r.GetEGIDFn()
	}
	var envPairs []string
	if origUID > 0 {
		envPairs = append(envPairs, "SUDO_UID="+strconv.Itoa(origUID))
		if origGID > 0 {
			envPairs = append(envPairs, "SUDO_GID="+strconv.Itoa(origGID))
		}
	}
	script, err := BuildDarwinClientElevateScript(exePath, args, envPairs...)
	if err != nil {
		return err
	}
	runCmd := r.RunElevateCmdFn
	if runCmd == nil {
		runCmd = runDarwinElevateCommand
	}
	out, code, runErr := runCmd("/usr/bin/osascript", "-e", script)
	if runErr != nil {
		detail := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(detail), "user canceled") || strings.Contains(detail, "-128") {
			return fmt.Errorf("%w: 无法启动提权客户端", ErrElevationCanceled)
		}
		if detail != "" {
			return fmt.Errorf("macOS 管理员提权失败 (exit=%d): %s", code, detail)
		}
		return fmt.Errorf("macOS 管理员提权失败 (exit=%d): %w", code, runErr)
	}
	return nil
}

//go:build linux

package clientengine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
	"ovpn-manager/internal/infra"
)

type LinuxRuntime struct {
	RuntimeBaseDir  string
	ExternalBinPath string
	GetEUIDFn       func() int
	LookPathFn      func(file string) (string, error)
	RunElevateCmdFn func(name string, args ...string) ([]byte, int, error)
	BundleFn        func() (*bundled.Bundle, error)
	EnvLookupFn     func(string) string
}

// IsCurrentProcessElevated reports whether the current Linux process runs with effective UID 0.
func IsCurrentProcessElevated() bool {
	return os.Geteuid() == 0
}

func NewDefaultRuntime() RuntimeBackend {
	return NewLinuxRuntime()
}

func runLinuxElevateCommand(name string, args ...string) ([]byte, int, error) {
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

func NewLinuxRuntime() *LinuxRuntime {
	return &LinuxRuntime{
		GetEUIDFn:       os.Geteuid,
		LookPathFn:      exec.LookPath,
		RunElevateCmdFn: runLinuxElevateCommand,
		BundleFn:        clientrt.Runtime,
		EnvLookupFn:     os.Getenv,
	}
}

func isLinuxExecutable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func (r *LinuxRuntime) resolveTargetDir(b *bundled.Bundle, euid int) (string, error) {
	if base := strings.TrimSpace(r.RuntimeBaseDir); base != "" {
		fp := b.Fingerprint()
		if len(fp) >= 16 {
			return filepath.Join(base, fp[:16]), nil
		}
		return base, nil
	}
	return bundled.DefaultUnixRuntimeDir(euid, b.Fingerprint())
}

func (r *LinuxRuntime) Inspect() RuntimeStatus {
	euid := -1
	if r.GetEUIDFn != nil {
		euid = r.GetEUIDFn()
	}
	elevated := euid == 0
	canElevate := false
	if !elevated && r.LookPathFn != nil {
		_, err := r.LookPathFn("pkexec")
		canElevate = err == nil
	}

	st := RuntimeStatus{
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		IsElevated: elevated,
		CanElevate: canElevate,
	}

	if ext := strings.TrimSpace(r.ExternalBinPath); ext != "" && isLinuxExecutable(ext) {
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
		st.Summary = "连接前需 root 权限"
		st.PrivilegeHint = "创建虚拟网卡与配置内网路由需要 root 权限"
	case st.EngineReady:
		st.Summary = "引擎已就绪"
	case st.DriverReady:
		st.Summary = "首次连接将自动准备引擎"
	default:
		st.Summary = "当前构建未包含内置 OpenVPN 运行时引擎"
	}
	return st
}

func (r *LinuxRuntime) Prepare(_ context.Context, logf func(string)) (PreparedEngine, error) {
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
		if !isLinuxExecutable(ext) {
			return PreparedEngine{}, fmt.Errorf("%w: 指定路径不可执行 %s", ErrEngineNotFound, ext)
		}
		logf("已定位指定 OpenVPN 引擎：" + ext)
		return PreparedEngine{
			OpenVPNPath: ext,
			RuntimeDir:  filepath.Dir(ext),
		}, nil
	}

	if r.BundleFn == nil {
		return PreparedEngine{}, ErrEngineNotFound
	}
	b, err := r.BundleFn()
	if err != nil || b == nil {
		return PreparedEngine{}, fmt.Errorf("%w: 加载内置 Linux 静态 OpenVPN 运行时失败: %v", ErrEngineNotFound, err)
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
		return PreparedEngine{}, fmt.Errorf("释放并校验内置 Linux OpenVPN 引擎失败: %w", err)
	}
	if extracted {
		logf("已释放并校验内置静态 OpenVPN 引擎：" + ovpnPath)
	} else {
		logf("已复用并通过 SHA-256 校验内置静态 OpenVPN 引擎：" + ovpnPath)
	}
	return PreparedEngine{
		OpenVPNPath: ovpnPath,
		RuntimeDir:  targetDir,
	}, nil
}

type linuxManagedProcess struct {
	cmd *exec.Cmd
}

func (p *linuxManagedProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *linuxManagedProcess) Wait() error {
	if p.cmd == nil {
		return nil
	}
	return p.cmd.Wait()
}

func (p *linuxManagedProcess) Kill() error {
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	return p.cmd.Process.Kill()
}

func (p *linuxManagedProcess) Close() error {
	return nil
}

func (r *LinuxRuntime) StartProcess(ctx context.Context, exePath string, args []string, workDir string) (ManagedProcess, error) {
	cmd := exec.CommandContext(ctx, exePath, args...)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGTERM,
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 OpenVPN 进程失败: %w", err)
	}
	return &linuxManagedProcess{cmd: cmd}, nil
}

var pkexecForwardEnvKeys = []string{
	"DISPLAY",
	"WAYLAND_DISPLAY",
	"XAUTHORITY",
	"XDG_RUNTIME_DIR",
	"DBUS_SESSION_BUS_ADDRESS",
	"XDG_SESSION_TYPE",
	"LANG",
	"LC_ALL",
}

func buildPkexecEnvArgs(exePath string, childArgs []string, envLookup func(string) string) []string {
	envPairs := make([]string, 0, len(pkexecForwardEnvKeys)+2)
	for _, k := range pkexecForwardEnvKeys {
		v := strings.TrimSpace(envLookup(k))
		if v == "" || strings.ContainsAny(v, "\r\n\x00") {
			continue
		}
		envPairs = append(envPairs, k+"="+v)
	}
	sudoUser := strings.TrimSpace(envLookup("SUDO_USER"))
	if sudoUser == "" {
		if u, err := user.Current(); err == nil && u != nil && u.Username != "" && u.Username != "root" {
			sudoUser = u.Username
		}
	}
	if sudoUser != "" && !strings.ContainsAny(sudoUser, "\r\n\x00") {
		envPairs = append(envPairs, "SUDO_USER="+sudoUser)
	}

	// Launch via sh with closed stdio so pkexec waits for polkit authorization result
	// and exits 0 immediately after spawning the elevated detached client, or returns 126/127 if canceled.
	out := make([]string, 0, len(envPairs)+len(childArgs)+6)
	out = append(out, "/usr/bin/env")
	out = append(out, envPairs...)
	out = append(out, "/bin/sh", "-c", `exec >/dev/null 2>&1 </dev/null; "$0" "$@" &`, exePath)
	out = append(out, childArgs...)
	return out
}

func (r *LinuxRuntime) ElevateSelf(extraArgs []string) error {
	exePath, err := ResolveSelfExecutable()
	if err != nil {
		return err
	}
	args := append([]string{"--wait-exit-pid", strconv.Itoa(os.Getpid())}, extraArgs...)
	runCmd := r.RunElevateCmdFn
	if runCmd == nil {
		runCmd = runLinuxElevateCommand
	}
	envLookup := r.EnvLookupFn
	if envLookup == nil {
		envLookup = os.Getenv
	}

	if r.LookPathFn != nil {
		if pkexecPath, err := r.LookPathFn("pkexec"); err == nil && pkexecPath != "" {
			// Never override hardcoded /usr/bin/env via PATH LookPath when elevating via pkexec.
			cmdArgs := buildPkexecEnvArgs(exePath, args, envLookup)
			out, code, runErr := runCmd(pkexecPath, cmdArgs...)
			if runErr != nil {
				if code == 126 {
					return fmt.Errorf("%w: 无法启动提权客户端", ErrElevationCanceled)
				}
				detail := strings.TrimSpace(string(out))
				if detail != "" {
					return fmt.Errorf("pkexec 提权失败 (exit=%d): %s", code, detail)
				}
				return fmt.Errorf("pkexec 提权失败 (exit=%d): %w", code, runErr)
			}
			return nil
		}
	}
	return errors.New("当前环境不支持图形化自动提权，请在终端执行 sudo 启动客户端")
}

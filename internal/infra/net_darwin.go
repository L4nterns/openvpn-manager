//go:build darwin

package infra

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/domain"
)

const darwinNetCmdTimeout = 20 * time.Second

type DarwinNetworkInspector struct {
	runCmd       func(name string, args ...string) ([]byte, error)
	sysctlRawFn  func(name string, args ...int) ([]byte, error)
	sysctlProcFn func(name string, args ...int) (*unix.KinfoProc, error)
}

func NewSystemNetworkInspector() NetworkInspector {
	return &DarwinNetworkInspector{}
}

func (n *DarwinNetworkInspector) execCmd(name string, args ...string) ([]byte, error) {
	if n != nil && n.runCmd != nil {
		return n.runCmd(name, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), darwinNetCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return out, fmt.Errorf("命令 %s 执行超时（%s）：%w", filepath.Base(name), darwinNetCmdTimeout, ctx.Err())
	}
	return out, err
}

func (n *DarwinNetworkInspector) sysctlRaw(name string, args ...int) ([]byte, error) {
	if n != nil && n.sysctlRawFn != nil {
		return n.sysctlRawFn(name, args...)
	}
	return unix.SysctlRaw(name, args...)
}

func (n *DarwinNetworkInspector) sysctlKinfoProc(name string, args ...int) (*unix.KinfoProc, error) {
	if n != nil && n.sysctlProcFn != nil {
		return n.sysctlProcFn(name, args...)
	}
	return unix.SysctlKinfoProc(name, args...)
}

func (n *DarwinNetworkInspector) IsPortListening(proto domain.Proto, port int, bindIP string) (bool, error) {
	if port < 1 || port > 65535 {
		return false, nil
	}
	protoFlag := "udp"
	if proto == domain.ProtoTCP {
		protoFlag = "tcp"
	}
	out, err := n.execCmd("/usr/sbin/netstat", "-anv", "-p", protoFlag)
	if err != nil && len(out) == 0 {
		return false, fmt.Errorf("调用 netstat 查询端口状态失败：%w", err)
	}
	entries := parseDarwinNetstatOutput(string(out), proto)
	return darwinNetstatMatchesBind(entries, port, bindIP), nil
}

func normalizeDarwinPathForCompare(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	if realP, err := filepath.EvalSymlinks(p); err == nil {
		p = realP
	}
	return filepath.Clean(p)
}

func (n *DarwinNetworkInspector) findLocalTCPListenerPIDs(port int) ([]int, bool, error) {
	seen := make(map[int]struct{})
	var pids []int
	addPID := func(pid int) {
		if pid <= 0 {
			return
		}
		if _, dup := seen[pid]; !dup {
			seen[pid] = struct{}{}
			pids = append(pids, pid)
		}
	}

	// Primary: netstat -anv works for both root and non-root on macOS and includes root-owned sockets.
	listening := false
	if out, err := n.execCmd("/usr/sbin/netstat", "-anv", "-p", "tcp"); err == nil || len(out) > 0 {
		entries := parseDarwinNetstatOutput(string(out), domain.ProtoTCP)
		exactPIDs, anyPIDs, exactListening, anyListening := selectDarwinLocalIPv4TCPPIDs(entries, port)
		if exactListening || anyListening {
			listening = true
		}
		if exactListening {
			for _, pid := range exactPIDs {
				addPID(pid)
			}
		} else {
			for _, pid := range anyPIDs {
				addPID(pid)
			}
		}
	}

	// Cross-check with lsof when running with sufficient privileges or if netstat omitted PID.
	if len(pids) == 0 {
		if out, err := n.execCmd("/usr/sbin/lsof", "-nP", "-a", "-F", "p", fmt.Sprintf("-i4TCP@127.0.0.1:%d", port), "-sTCP:LISTEN"); err == nil || len(out) > 0 {
			for _, pid := range parseDarwinLsofPIDs(string(out)) {
				listening = true
				addPID(pid)
			}
		}
	}
	if len(pids) == 0 {
		if out, err := n.execCmd("/usr/sbin/lsof", "-nP", "-a", "-F", "pTn", fmt.Sprintf("-iTCP:%d", port), "-sTCP:LISTEN"); err == nil || len(out) > 0 {
			for _, pid := range parseDarwinLsofLocalTCPPIDs(string(out), port) {
				listening = true
				addPID(pid)
			}
		}
	}

	return pids, listening, nil
}

func (n *DarwinNetworkInspector) processIdentity(pid int) (string, uint32, error) {
	// Resolve kernel effective UID via kern.proc.pid (with /bin/ps -o uid= fallback; never comm=).
	var uid uint32
	gotUID := false
	if kp, err := n.sysctlKinfoProc("kern.proc.pid", pid); err == nil && kp != nil {
		uid = kp.Eproc.Ucred.Uid
		gotUID = true
	}
	if !gotUID {
		out, err := n.execCmd("/bin/ps", "-p", strconv.Itoa(pid), "-o", "uid=")
		if err != nil {
			return "", 0, fmt.Errorf("查询进程 %d 属主 UID 失败：%w", pid, err)
		}
		uidVal, perr := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 32)
		if perr != nil {
			return "", 0, fmt.Errorf("无法解析进程 %d 的 UID：%w", pid, perr)
		}
		uid = uint32(uidVal)
	}

	// Primary: kernel-immutable real executable path via KERN_PROCARGS2 (cannot be spoofed via argv[0]).
	raw, rawErr := n.sysctlRaw("kern.procargs2", pid)
	if rawErr == nil {
		if exe, ok := parseDarwinProcArgs2ExecPath(raw); ok {
			return exe, uid, nil
		}
	}

	// Fallback: lsof kernel text-segment vnode path (`lsof -nP -a -p <pid> -d txt -Fn`).
	out, lsofErr := n.execCmd("/usr/sbin/lsof", "-nP", "-a", "-p", strconv.Itoa(pid), "-d", "txt", "-Fn")
	if lsofErr == nil || len(out) > 0 {
		if exe, ok := parseDarwinLsofTxtExecPath(string(out)); ok {
			return exe, uid, nil
		}
	}
	if rawErr != nil {
		return "", 0, fmt.Errorf("解析进程 %d 真实可执行路径失败（kern.procargs2: %w）", pid, rawErr)
	}
	if lsofErr != nil {
		return "", 0, fmt.Errorf("解析进程 %d 真实可执行路径失败（lsof: %w）", pid, lsofErr)
	}
	return "", 0, fmt.Errorf("无法解析进程 %d 的真实可执行路径", pid)
}

func (n *DarwinNetworkInspector) LocalTCPListenerPIDs(port int) ([]int, error) {
	if port < 1 || port > 65535 {
		return nil, nil
	}
	pids, _, err := n.findLocalTCPListenerPIDs(port)
	return pids, err
}

func (n *DarwinNetworkInspector) VerifyLocalTCPPortOwner(port int, expectedExePath string) error {
	pids, listening, err := n.findLocalTCPListenerPIDs(port)
	if err != nil {
		return &ManagementError{Message: fmt.Sprintf("查询本地管理端口 127.0.0.1:%d 监听进程失败：%v", port, err), Cause: err}
	}
	if len(pids) == 0 {
		if listening {
			return &ManagementError{
				Message: fmt.Sprintf("本地管理端口 127.0.0.1:%d 正在监听，但当前权限无法读取监听进程身份，请使用 sudo 以管理员权限重试。", port),
				Cause:   ErrPermissionDenied,
			}
		}
		return &ManagementError{Message: fmt.Sprintf("本地管理端口 127.0.0.1:%d 未处于监听状态。", port)}
	}
	if strings.TrimSpace(expectedExePath) == "" {
		return nil
	}

	want := normalizeDarwinPathForCompare(expectedExePath)
	selfUID := uint32(os.Geteuid())
	for _, pid := range pids {
		img, uid, ierr := n.processIdentity(pid)
		if ierr != nil {
			if selfUID != 0 && (errors.Is(ierr, unix.EPERM) || errors.Is(ierr, unix.EACCES) || errors.Is(ierr, fs.ErrPermission)) {
				return &ManagementError{
					Message: fmt.Sprintf("当前非管理员权限无法核验管理端口 127.0.0.1:%d 监听进程(PID %d)身份，请使用 sudo 以管理员权限运行。", port, pid),
					Cause:   ErrPermissionDenied,
				}
			}
			return &ManagementError{
				Message: fmt.Sprintf("无法读取管理端口 127.0.0.1:%d 监听进程(PID %d)身份：%v", port, pid, ierr),
				Cause:   ErrMgmtOwnerMismatch,
			}
		}
		if uid != 0 && uid != selfUID {
			return &ManagementError{
				Message: fmt.Sprintf("管理端口 127.0.0.1:%d 监听进程(PID %d, UID %d)权限归属异常，已拒绝认证。", port, pid, uid),
				Cause:   ErrMgmtOwnerMismatch,
			}
		}
		actual := normalizeDarwinPathForCompare(img)
		if actual == want {
			continue
		}
		return &ManagementError{
			Message: fmt.Sprintf("管理端口 127.0.0.1:%d 监听进程（%s）与预期程序（%s）不符，已拒绝认证。", port, img, expectedExePath),
			Cause:   ErrMgmtOwnerMismatch,
		}
	}
	return nil
}

func (n *DarwinNetworkInspector) IsIPv4ForwardingEnabled() (bool, error) {
	out, err := n.execCmd("/usr/sbin/sysctl", "-n", "net.inet.ip.forwarding")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "1", nil
}

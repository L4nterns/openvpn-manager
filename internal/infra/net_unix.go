//go:build linux

package infra

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"ovpn-manager/internal/domain"
)

type LinuxNetworkInspector struct{}

func NewSystemNetworkInspector() NetworkInspector {
	return &LinuxNetworkInspector{}
}

func parseProcNetAddr(hexAddr string, isIPv6 bool) (netip.Addr, bool) {
	raw, err := hex.DecodeString(hexAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	if !isIPv6 {
		if len(raw) != 4 {
			return netip.Addr{}, false
		}
		// /proc/net/tcp stores IPv4 in host little-endian byte order on amd64.
		var b [4]byte
		b[0], b[1], b[2], b[3] = raw[3], raw[2], raw[1], raw[0]
		return netip.AddrFrom4(b), true
	}
	if len(raw) != 16 {
		return netip.Addr{}, false
	}
	// /proc/net/tcp6 stores four 32-bit little-endian words.
	var b [16]byte
	for w := 0; w < 4; w++ {
		base := w * 4
		b[base+0] = raw[base+3]
		b[base+1] = raw[base+2]
		b[base+2] = raw[base+1]
		b[base+3] = raw[base+0]
	}
	return netip.AddrFrom16(b).Unmap(), true
}

func procNetTableHasListeningPort(data string, port int, wantAddr netip.Addr, hasBind bool, isIPv6 bool, checkListenState bool) bool {
	wantHex := fmt.Sprintf("%04X", port)
	want := wantAddr.Unmap()
	for i, line := range strings.Split(data, "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		if checkListenState && fields[3] != "0A" {
			continue
		}
		parts := strings.SplitN(fields[1], ":", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[1], wantHex) {
			continue
		}
		if !hasBind {
			return true
		}
		addr, ok := parseProcNetAddr(parts[0], isIPv6)
		if !ok {
			continue
		}
		if addr == want || (want.Is4() && addr.IsUnspecified()) ||
			(want.Is6() && addr.Is6() && addr.IsUnspecified()) {
			return true
		}
	}
	return false
}

func parseProcNetListeningPort(procPath string, port int, wantAddr netip.Addr, hasBind bool, isIPv6 bool, checkListenState bool) bool {
	data, err := os.ReadFile(procPath)
	if err != nil {
		return false
	}
	return procNetTableHasListeningPort(string(data), port, wantAddr, hasBind, isIPv6, checkListenState)
}

func (n *LinuxNetworkInspector) IsPortListening(proto domain.Proto, port int, bindIP string) (bool, error) {
	if port < 1 || port > 65535 {
		return false, nil
	}
	var wantAddr netip.Addr
	hasBind := false
	if trimmed := strings.TrimSpace(bindIP); trimmed != "" {
		if parsed, err := netip.ParseAddr(trimmed); err == nil {
			wantAddr = parsed.Unmap()
			hasBind = true
		}
	}

	if proto == domain.ProtoTCP {
		if (!hasBind || wantAddr.Is4()) && parseProcNetListeningPort("/proc/net/tcp", port, wantAddr, hasBind, false, true) {
			return true, nil
		}
		// Always check /proc/net/tcp6 as well so dual-stack (:: or ::ffff:x.x.x.x) IPv4 listeners match.
		if parseProcNetListeningPort("/proc/net/tcp6", port, wantAddr, hasBind, true, true) {
			return true, nil
		}
		return false, nil
	}
	if (!hasBind || wantAddr.Is4()) && parseProcNetListeningPort("/proc/net/udp", port, wantAddr, hasBind, false, false) {
		return true, nil
	}
	if parseProcNetListeningPort("/proc/net/udp6", port, wantAddr, hasBind, true, false) {
		return true, nil
	}
	return false, nil
}

func normalizeLinuxPathForCompare(p string) string {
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

func collectProcNetLocalIPv4TCPInodes(data string, port int, isIPv6 bool, exactInodes, anyInodes map[string]struct{}) {
	wantHex := fmt.Sprintf("%04X", port)
	for i, line := range strings.Split(data, "\n") {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 || fields[3] != "0A" {
			continue
		}
		parts := strings.SplitN(fields[1], ":", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[1], wantHex) {
			continue
		}
		addr, ok := parseProcNetAddr(parts[0], isIPv6)
		if !ok {
			continue
		}
		inode := fields[9]
		if inode == "" || inode == "0" {
			continue
		}
		// Match ONLY exact 127.0.0.1 (including ::ffff:127.0.0.1 after Unmap) or wildcard 0.0.0.0 / ::.
		// Explicitly exclude 127.0.0.2+ and ::1 so they can never poison 127.0.0.1 owner verification.
		if addr == ipv4Loopback127001 {
			exactInodes[inode] = struct{}{}
		} else if addr.IsUnspecified() {
			anyInodes[inode] = struct{}{}
		}
	}
}

func linuxFindTCPListenerPIDs(port int) ([]int, bool, error) {
	data4, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return nil, false, err
	}
	exactInodes := make(map[string]struct{})
	anyInodes := make(map[string]struct{})
	collectProcNetLocalIPv4TCPInodes(string(data4), port, false, exactInodes, anyInodes)
	if data6, err6 := os.ReadFile("/proc/net/tcp6"); err6 == nil {
		collectProcNetLocalIPv4TCPInodes(string(data6), port, true, exactInodes, anyInodes)
	}

	targetInodes := exactInodes
	if len(targetInodes) == 0 {
		targetInodes = anyInodes
	}
	if len(targetInodes) == 0 {
		return nil, false, nil
	}

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, false, err
	}
	var pids []int
	permDenied := false
	for _, entry := range procEntries {
		if !entry.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(entry.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join("/proc", entry.Name(), "fd")
		fds, derr := os.ReadDir(fdDir)
		if derr != nil {
			if errors.Is(derr, fs.ErrPermission) {
				permDenied = true
			}
			continue
		}
		for _, fd := range fds {
			link, lerr := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if lerr != nil || !strings.HasPrefix(link, "socket:[") || !strings.HasSuffix(link, "]") {
				continue
			}
			inode := link[len("socket:[") : len(link)-1]
			if _, ok := targetInodes[inode]; ok {
				pids = append(pids, pid)
				break
			}
		}
	}
	return pids, permDenied, nil
}

func linuxProcessIdentity(pid int) (string, uint32, error) {
	stInfo, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return "", 0, err
	}
	statT, ok := stInfo.Sys().(*syscall.Stat_t)
	if !ok || statT == nil {
		return "", 0, fmt.Errorf("无法读取进程 %d 属主 UID", pid)
	}
	exePath, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", 0, err
	}
	return strings.TrimSuffix(exePath, " (deleted)"), statT.Uid, nil
}

func (n *LinuxNetworkInspector) LocalTCPListenerPIDs(port int) ([]int, error) {
	if port < 1 || port > 65535 {
		return nil, nil
	}
	pids, _, err := linuxFindTCPListenerPIDs(port)
	return pids, err
}

func (n *LinuxNetworkInspector) VerifyLocalTCPPortOwner(port int, expectedExePath string) error {
	pids, permDenied, err := linuxFindTCPListenerPIDs(port)
	if err != nil {
		return &ManagementError{Message: fmt.Sprintf("查询本地管理端口 127.0.0.1:%d 监听进程失败：%v", port, err), Cause: err}
	}
	if len(pids) == 0 {
		if permDenied {
			return &ManagementError{
				Message: fmt.Sprintf("本地管理端口 127.0.0.1:%d 正在监听，但当前非 root 权限无法读取监听进程信息，请使用 sudo 以 root 权限查看在线会话。", port),
				Cause:   ErrPermissionDenied,
			}
		}
		return &ManagementError{Message: fmt.Sprintf("本地管理端口 127.0.0.1:%d 未处于监听状态。", port)}
	}
	if strings.TrimSpace(expectedExePath) == "" {
		return nil
	}

	want := normalizeLinuxPathForCompare(expectedExePath)
	selfUID := uint32(os.Geteuid())
	for _, pid := range pids {
		img, uid, ierr := linuxProcessIdentity(pid)
		if ierr != nil {
			if errors.Is(ierr, fs.ErrPermission) {
				return &ManagementError{
					Message: fmt.Sprintf("当前非 root 权限无法核验管理端口 127.0.0.1:%d 监听进程(PID %d)身份，请使用 sudo 以 root 权限运行。", port, pid),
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
		actual := normalizeLinuxPathForCompare(img)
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

func (n *LinuxNetworkInspector) IsIPv4ForwardingEnabled() (bool, error) {
	data, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(data)) == "1", nil
}

//go:build windows

package infra

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"ovpn-manager/internal/domain"
)

const (
	afINET                   = 2
	afINET6                  = 23
	tcpTableOwnerPIDListener = 3
	udpTableOwnerPID         = 1
	mibTCPStateListen        = 2
	systemProcessIDInfoClass = 88
	statusInfoLengthMismatch = 0xC0000004
	errorInsufficientBuffer  = 122
)

var (
	modIPHlpAPI                  = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable      = modIPHlpAPI.NewProc("GetExtendedTcpTable")
	procGetExtendedUDPTable      = modIPHlpAPI.NewProc("GetExtendedUdpTable")
	modNTDLL                     = windows.NewLazySystemDLL("ntdll.dll")
	procNtQuerySystemInformation = modNTDLL.NewProc("NtQuerySystemInformation")
)

type socketListener struct {
	addr netip.Addr
	port uint16
	pid  uint32
}

func decodeWinPort(raw uint32) uint16 {
	return uint16((raw&0xff)<<8) | uint16((raw>>8)&0xff)
}

func queryTCPListeners(family uint32) ([]socketListener, error) {
	var size uint32
	r1, _, _ := procGetExtendedTCPTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		tcpTableOwnerPIDListener,
		0,
	)
	if r1 != 0 && r1 != errorInsufficientBuffer {
		return nil, syscall.Errno(r1)
	}
	if size < 4 {
		return nil, nil
	}

	raw := make([]uint64, (int(size)+1024+7)/8)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&raw[0])), len(raw)*8)
	size = uint32(len(buf))
	r1, _, _ = procGetExtendedTCPTable.Call(
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		tcpTableOwnerPIDListener,
		0,
	)
	if r1 != 0 {
		return nil, syscall.Errno(r1)
	}

	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	out := make([]socketListener, 0, count)
	if family == afINET {
		const rowSize = 24
		for i := 0; i < count; i++ {
			off := 4 + i*rowSize
			if off+rowSize > len(buf) {
				break
			}
			state := binary.LittleEndian.Uint32(buf[off : off+4])
			if state != mibTCPStateListen {
				continue
			}
			var ip4 [4]byte
			copy(ip4[:], buf[off+4:off+8])
			port := decodeWinPort(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
			pid := binary.LittleEndian.Uint32(buf[off+20 : off+24])
			out = append(out, socketListener{addr: netip.AddrFrom4(ip4), port: port, pid: pid})
		}
		return out, nil
	}

	const rowSize6 = 56
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize6
		if off+rowSize6 > len(buf) {
			break
		}
		state := binary.LittleEndian.Uint32(buf[off+48 : off+52])
		if state != mibTCPStateListen {
			continue
		}
		var ip6 [16]byte
		copy(ip6[:], buf[off:off+16])
		port := decodeWinPort(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		pid := binary.LittleEndian.Uint32(buf[off+52 : off+56])
		out = append(out, socketListener{addr: netip.AddrFrom16(ip6), port: port, pid: pid})
	}
	return out, nil
}

func queryUDPListeners(family uint32) ([]socketListener, error) {
	var size uint32
	r1, _, _ := procGetExtendedUDPTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		udpTableOwnerPID,
		0,
	)
	if r1 != 0 && r1 != errorInsufficientBuffer {
		return nil, syscall.Errno(r1)
	}
	if size < 4 {
		return nil, nil
	}

	raw := make([]uint64, (int(size)+1024+7)/8)
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&raw[0])), len(raw)*8)
	size = uint32(len(buf))
	r1, _, _ = procGetExtendedUDPTable.Call(
		uintptr(unsafe.Pointer(&raw[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		udpTableOwnerPID,
		0,
	)
	if r1 != 0 {
		return nil, syscall.Errno(r1)
	}

	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	out := make([]socketListener, 0, count)
	if family == afINET {
		const rowSize = 12
		for i := 0; i < count; i++ {
			off := 4 + i*rowSize
			if off+rowSize > len(buf) {
				break
			}
			var ip4 [4]byte
			copy(ip4[:], buf[off:off+4])
			port := decodeWinPort(binary.LittleEndian.Uint32(buf[off+4 : off+8]))
			pid := binary.LittleEndian.Uint32(buf[off+8 : off+12])
			out = append(out, socketListener{addr: netip.AddrFrom4(ip4), port: port, pid: pid})
		}
		return out, nil
	}

	const rowSize6 = 28
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize6
		if off+rowSize6 > len(buf) {
			break
		}
		var ip6 [16]byte
		copy(ip6[:], buf[off:off+16])
		port := decodeWinPort(binary.LittleEndian.Uint32(buf[off+20 : off+24]))
		pid := binary.LittleEndian.Uint32(buf[off+24 : off+28])
		out = append(out, socketListener{addr: netip.AddrFrom16(ip6), port: port, pid: pid})
	}
	return out, nil
}

type systemProcessIDInformation struct {
	ProcessID uintptr
	ImageName windows.NTUnicodeString
}

const maxNTUnicodeBufChars = 32767 // 32767 * 2 = 65534 <= math.MaxUint16, preventing uint16 wraparound.

// queryProcessImagePathNT retrieves the executable image path for pid without opening a process handle.
func queryProcessImagePathNT(pid uint32) (string, error) {
	buf := make([]uint16, 1024)
	for attempt := 0; attempt < 2; attempt++ {
		if len(buf) > maxNTUnicodeBufChars {
			buf = buf[:maxNTUnicodeBufChars]
		}
		info := systemProcessIDInformation{
			ProcessID: uintptr(pid),
			ImageName: windows.NTUnicodeString{
				Length:        0,
				MaximumLength: uint16(len(buf) * 2),
				Buffer:        &buf[0],
			},
		}
		var retLen uint32
		status, _, _ := procNtQuerySystemInformation.Call(
			systemProcessIDInfoClass,
			uintptr(unsafe.Pointer(&info)),
			unsafe.Sizeof(info),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if uint32(status) == statusInfoLengthMismatch && info.ImageName.MaximumLength > 0 {
			nextChars := int(info.ImageName.MaximumLength)/2 + 16
			if nextChars > maxNTUnicodeBufChars {
				nextChars = maxNTUnicodeBufChars
			}
			if nextChars <= len(buf) {
				return "", fmt.Errorf("NtQuerySystemInformation(88) required buffer exceeds uint16 limit for pid %d", pid)
			}
			buf = make([]uint16, nextChars)
			continue
		}
		if status != 0 {
			return "", fmt.Errorf("NtQuerySystemInformation(88) failed: 0x%x", uint32(status))
		}
		nChars := int(info.ImageName.Length / 2)
		if nChars > len(buf) {
			nChars = len(buf)
		}
		ntPath := windows.UTF16ToString(buf[:nChars])
		return ntDevicePathToWin32(ntPath), nil
	}
	return "", fmt.Errorf("NtQuerySystemInformation(88) buffer exhausted for pid %d", pid)
}

func ntDevicePathToWin32(ntPath string) string {
	lowerNT := strings.ToLower(ntPath)
	bestPrefix := ""
	bestDrive := ""

	var devBuf [512]uint16
	for drive := 'A'; drive <= 'Z'; drive++ {
		dosName := string(drive) + ":"
		dosPtr, err := windows.UTF16PtrFromString(dosName)
		if err != nil {
			continue
		}
		n, err := windows.QueryDosDevice(dosPtr, &devBuf[0], uint32(len(devBuf)))
		if err != nil || n == 0 {
			continue
		}
		target := windows.UTF16ToString(devBuf[:n])
		lowerTarget := strings.ToLower(target)
		if lowerNT == lowerTarget || strings.HasPrefix(lowerNT, lowerTarget+`\`) {
			if len(target) > len(bestPrefix) {
				bestPrefix = target
				bestDrive = dosName
			}
		}
	}
	if bestPrefix != "" {
		return bestDrive + ntPath[len(bestPrefix):]
	}
	return ntPath
}

type windowsProcessIdentity struct {
	userSID    string
	privileged bool // LocalSystem (S-1-5-18) or non-restricted elevated BUILTIN\Administrators
}

func tokenHasEnabledGroup(tok windows.Token, groupSID *windows.SID) (bool, error) {
	groups, err := tok.GetTokenGroups()
	if err != nil {
		return false, err
	}
	for _, g := range groups.AllGroups() {
		if g.Sid == nil {
			continue
		}
		if g.Attributes&windows.SE_GROUP_ENABLED != 0 &&
			g.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY == 0 &&
			g.Sid.Equals(groupSID) {
			return true, nil
		}
	}
	return false, nil
}

func isWindowsTokenElevatedStrict(tok windows.Token) (bool, error) {
	var isElevated uint32
	var outLen uint32
	err := windows.GetTokenInformation(
		tok,
		windows.TokenElevation,
		(*byte)(unsafe.Pointer(&isElevated)),
		uint32(unsafe.Sizeof(isElevated)),
		&outLen,
	)
	if err != nil {
		return false, err
	}
	if outLen != uint32(unsafe.Sizeof(isElevated)) {
		return false, fmt.Errorf("unexpected TokenElevation size %d", outLen)
	}
	return isElevated != 0, nil
}

func inspectWindowsTokenIdentity(tok windows.Token) (windowsProcessIdentity, error) {
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return windowsProcessIdentity{}, err
	}
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return windowsProcessIdentity{}, err
	}
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		if err == nil {
			err = fmt.Errorf("empty token user SID")
		}
		return windowsProcessIdentity{}, err
	}
	restricted, err := tok.IsRestricted()
	if err != nil {
		return windowsProcessIdentity{}, err
	}
	userSID := tu.User.Sid
	privileged := false
	if !restricted {
		if userSID.Equals(systemSID) {
			privileged = true
		} else {
			elevated, err := isWindowsTokenElevatedStrict(tok)
			if err != nil {
				return windowsProcessIdentity{}, err
			}
			if elevated {
				isAdmin, err := tokenHasEnabledGroup(tok, adminSID)
				if err != nil {
					return windowsProcessIdentity{}, err
				}
				privileged = isAdmin
			}
		}
	}
	return windowsProcessIdentity{
		userSID:    userSID.String(),
		privileged: privileged,
	}, nil
}

func queryCurrentWindowsProcessIdentity() (windowsProcessIdentity, error) {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return windowsProcessIdentity{}, err
	}
	defer tok.Close()
	return inspectWindowsTokenIdentity(tok)
}

func queryWindowsProcessIdentity(pid uint32) (windowsProcessIdentity, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return windowsProcessIdentity{}, err
	}
	defer windows.CloseHandle(h)
	var tok windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &tok); err != nil {
		return windowsProcessIdentity{}, err
	}
	defer tok.Close()
	return inspectWindowsTokenIdentity(tok)
}

func verifyWindowsProcessIdentityMatch(selfID, listenerID windowsProcessIdentity) bool {
	if selfID.privileged {
		return listenerID.privileged
	}
	return selfID.userSID != "" && strings.EqualFold(selfID.userSID, listenerID.userSID)
}

type WindowsNetworkInspector struct {
	querySelfIdentityFn    func() (windowsProcessIdentity, error)
	queryProcessIdentityFn func(pid uint32) (windowsProcessIdentity, error)
}

func NewSystemNetworkInspector() NetworkInspector {
	return &WindowsNetworkInspector{}
}

func listenerMatchesBind(lAddr, wantAddr netip.Addr) bool {
	lNorm := lAddr.Unmap()
	want := wantAddr.Unmap()
	if lNorm == want {
		return true
	}
	if want.Is4() && lNorm.IsUnspecified() {
		return true
	}
	if want.Is6() && lNorm.Is6() && lNorm.IsUnspecified() {
		return true
	}
	return false
}

func (n *WindowsNetworkInspector) IsPortListening(proto domain.Proto, port int, bindIP string) (bool, error) {
	if port < 1 || port > 65535 {
		return false, nil
	}
	var wantAddr netip.Addr
	hasBind := strings.TrimSpace(bindIP) != ""
	if hasBind {
		parsed, err := netip.ParseAddr(strings.TrimSpace(bindIP))
		if err != nil {
			return false, nil
		}
		wantAddr = parsed.Unmap()
	}

	var listeners []socketListener
	if proto == domain.ProtoTCP {
		v4, err4 := queryTCPListeners(afINET)
		v6, err6 := queryTCPListeners(afINET6)
		if err4 != nil && err6 != nil {
			return false, err4
		}
		listeners = append(listeners, v4...)
		listeners = append(listeners, v6...)
	} else {
		v4, err4 := queryUDPListeners(afINET)
		v6, err6 := queryUDPListeners(afINET6)
		if err4 != nil && err6 != nil {
			return false, err4
		}
		listeners = append(listeners, v4...)
		listeners = append(listeners, v6...)
	}

	for _, l := range listeners {
		if int(l.port) != port {
			continue
		}
		if !hasBind {
			return true, nil
		}
		if listenerMatchesBind(l.addr, wantAddr) {
			return true, nil
		}
	}
	return false, nil
}

func normalizeWindowsPathForCompare(p string) string {
	abs, err := filepath.Abs(p)
	if err == nil {
		p = abs
	}
	if realP, err := filepath.EvalSymlinks(p); err == nil {
		p = realP
	}
	return strings.ToLower(filepath.Clean(p))
}

func selectLocalIPv4TCPListenerPIDs(listeners []socketListener, port int) []uint32 {
	var exactPIDs, anyPIDs []uint32
	seenExact := make(map[uint32]struct{})
	seenAny := make(map[uint32]struct{})
	for _, l := range listeners {
		if int(l.port) != port {
			continue
		}
		norm := l.addr.Unmap()
		if norm == ipv4Loopback127001 {
			if _, dup := seenExact[l.pid]; !dup {
				seenExact[l.pid] = struct{}{}
				exactPIDs = append(exactPIDs, l.pid)
			}
		} else if norm.IsUnspecified() {
			if _, dup := seenAny[l.pid]; !dup {
				seenAny[l.pid] = struct{}{}
				anyPIDs = append(anyPIDs, l.pid)
			}
		}
	}
	// Specific 127.0.0.1 (or ::ffff:127.0.0.1) binding shadows 0.0.0.0 / ::;
	// 127.0.0.2+ and ::1 cannot intercept 127.0.0.1 and are explicitly excluded.
	if len(exactPIDs) > 0 {
		return exactPIDs
	}
	return anyPIDs
}

func (n *WindowsNetworkInspector) LocalTCPListenerPIDs(port int) ([]int, error) {
	if port < 1 || port > 65535 {
		return nil, nil
	}
	v4, err4 := queryTCPListeners(afINET)
	if err4 != nil {
		return nil, err4
	}
	listeners := v4
	if v6, err6 := queryTCPListeners(afINET6); err6 == nil {
		listeners = append(listeners, v6...)
	}
	rawPIDs := selectLocalIPv4TCPListenerPIDs(listeners, port)
	out := make([]int, 0, len(rawPIDs))
	for _, pid := range rawPIDs {
		if pid > 0 {
			out = append(out, int(pid))
		}
	}
	return out, nil
}

func (n *WindowsNetworkInspector) VerifyLocalTCPPortOwner(port int, expectedExePath string) error {
	v4, err4 := queryTCPListeners(afINET)
	if err4 != nil {
		return &ManagementError{Message: fmt.Sprintf("查询本地 IPv4 TCP 监听表失败：%v", err4), Cause: err4}
	}
	listeners := v4
	if v6, err6 := queryTCPListeners(afINET6); err6 == nil {
		listeners = append(listeners, v6...)
	}

	targetPIDs := selectLocalIPv4TCPListenerPIDs(listeners, port)
	if len(targetPIDs) == 0 {
		return &ManagementError{Message: fmt.Sprintf("本地管理端口 127.0.0.1:%d 未处于监听状态。", port)}
	}
	if strings.TrimSpace(expectedExePath) == "" {
		return nil
	}

	selfIdentityFn := n.querySelfIdentityFn
	if selfIdentityFn == nil {
		selfIdentityFn = queryCurrentWindowsProcessIdentity
	}
	procIdentityFn := n.queryProcessIdentityFn
	if procIdentityFn == nil {
		procIdentityFn = queryWindowsProcessIdentity
	}
	selfID, err := selfIdentityFn()
	if err != nil {
		return &ManagementError{
			Message: fmt.Sprintf("无法核验当前进程权限令牌：%v", err),
			Cause:   ErrMgmtOwnerMismatch,
		}
	}

	want := normalizeWindowsPathForCompare(expectedExePath)
	var lastActual string
	matched := 0
	for _, pid := range targetPIDs {
		imgPath, err := queryProcessImagePathNT(pid)
		if err != nil {
			return &ManagementError{
				Message: fmt.Sprintf("无法核验管理端口 127.0.0.1:%d 监听进程(PID %d)身份：%v", port, pid, err),
				Cause:   ErrMgmtOwnerMismatch,
			}
		}
		actual := normalizeWindowsPathForCompare(imgPath)
		lastActual = imgPath
		if actual != want {
			return &ManagementError{
				Message: fmt.Sprintf("管理端口 127.0.0.1:%d 监听进程（%s）与预期程序（%s）不符，已拒绝认证。", port, lastActual, expectedExePath),
				Cause:   ErrMgmtOwnerMismatch,
			}
		}
		listenerID, idErr := procIdentityFn(pid)
		if idErr != nil {
			if !selfID.privileged && errors.Is(idErr, windows.ERROR_ACCESS_DENIED) {
				return &ManagementError{
					Message: fmt.Sprintf("当前非管理员权限无法核验管理端口 127.0.0.1:%d 监听进程(PID %d)权限令牌，请以管理员身份运行。", port, pid),
					Cause:   ErrPermissionDenied,
				}
			}
			return &ManagementError{
				Message: fmt.Sprintf("无法核验管理端口 127.0.0.1:%d 监听进程(PID %d)权限令牌：%v", port, pid, idErr),
				Cause:   ErrMgmtOwnerMismatch,
			}
		}
		if !verifyWindowsProcessIdentityMatch(selfID, listenerID) {
			return &ManagementError{
				Message: fmt.Sprintf("管理端口 127.0.0.1:%d 监听进程(PID %d)权限归属异常，已拒绝认证。", port, pid),
				Cause:   ErrMgmtOwnerMismatch,
			}
		}
		matched++
	}
	if matched > 0 {
		return nil
	}
	return &ManagementError{
		Message: fmt.Sprintf("管理端口 127.0.0.1:%d 监听进程（%s）与预期程序（%s）不符，已拒绝认证。", port, lastActual, expectedExePath),
		Cause:   ErrMgmtOwnerMismatch,
	}
}

func (n *WindowsNetworkInspector) IsIPv4ForwardingEnabled() (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, registry.QUERY_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	val, _, err := k.GetIntegerValue("IPEnableRouter")
	if err != nil {
		return false, nil
	}
	return val == 1, nil
}

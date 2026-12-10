//go:build windows

package clientengine

import (
	"encoding/binary"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afINET                   = 2
	tcpTableOwnerPIDListener = 3
	tcpTableOwnerPIDAll      = 5
	mibTCPStateListen        = 2
	mibTCPStateEstab         = 5
	winErrInsufficientBuffer = 122
)

var (
	modIPHlpAPI             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTCPTable = modIPHlpAPI.NewProc("GetExtendedTcpTable")
)

type winTCPRow struct {
	state      uint32
	localIP    [4]byte
	localPort  uint16
	remoteIP   [4]byte
	remotePort uint16
	pid        uint32
}

func decodeWinNetPort(raw uint32) uint16 {
	return uint16((raw&0xff)<<8) | uint16((raw>>8)&0xff)
}

func queryWinTCPv4Table(tableClass uint32) ([]winTCPRow, error) {
	var size uint32
	for attempt := 0; attempt < 3; attempt++ {
		if size == 0 {
			r1, _, _ := procGetExtendedTCPTable.Call(
				0,
				uintptr(unsafe.Pointer(&size)),
				0,
				afINET,
				uintptr(tableClass),
				0,
			)
			if r1 != 0 && r1 != winErrInsufficientBuffer {
				return nil, syscall.Errno(r1)
			}
			if size < 4 {
				return nil, nil
			}
		}

		raw := make([]uint64, (int(size)+1024+7)/8)
		buf := unsafe.Slice((*byte)(unsafe.Pointer(&raw[0])), len(raw)*8)
		reqSize := uint32(len(buf))
		r1, _, _ := procGetExtendedTCPTable.Call(
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(unsafe.Pointer(&reqSize)),
			0,
			afINET,
			uintptr(tableClass),
			0,
		)
		if r1 == winErrInsufficientBuffer {
			size = reqSize
			continue
		}
		if r1 != 0 {
			return nil, syscall.Errno(r1)
		}

		count := int(binary.LittleEndian.Uint32(buf[0:4]))
		const rowSize = 24
		rows := make([]winTCPRow, 0, count)
		for i := 0; i < count; i++ {
			off := 4 + i*rowSize
			if off+rowSize > len(buf) {
				break
			}
			var row winTCPRow
			row.state = binary.LittleEndian.Uint32(buf[off : off+4])
			copy(row.localIP[:], buf[off+4:off+8])
			row.localPort = decodeWinNetPort(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
			copy(row.remoteIP[:], buf[off+12:off+16])
			row.remotePort = decodeWinNetPort(binary.LittleEndian.Uint32(buf[off+16 : off+20]))
			row.pid = binary.LittleEndian.Uint32(buf[off+20 : off+24])
			rows = append(rows, row)
		}
		return rows, nil
	}
	return nil, fmt.Errorf("查询 Windows TCP 表缓冲区持续不足")
}

func isIPv4Loopback(ip [4]byte) bool {
	return ip == [4]byte{127, 0, 0, 1}
}

func isIPv4Zero(ip [4]byte) bool {
	return ip == [4]byte{0, 0, 0, 0}
}

func verifyMgmtPortListenerPID(port int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	rows, err := queryWinTCPv4Table(tcpTableOwnerPIDListener)
	if err != nil {
		return fmt.Errorf("查询本地 TCP 监听表失败: %w", err)
	}
	wantPID := uint32(expectedPID)
	wantPort := uint16(port)

	var foundExpectedLoopback bool
	var foreignWildcardPID uint32
	for _, r := range rows {
		if r.state != mibTCPStateListen || r.localPort != wantPort {
			continue
		}
		if isIPv4Loopback(r.localIP) {
			if r.pid != wantPID {
				return fmt.Errorf("%w (127.0.0.1:%d expected_pid=%d actual_pid=%d)", errMgmtPortHijacked, port, wantPID, r.pid)
			}
			foundExpectedLoopback = true
		} else if isIPv4Zero(r.localIP) && r.pid != wantPID {
			foreignWildcardPID = r.pid
		}
	}
	if foundExpectedLoopback {
		return nil
	}
	if foreignWildcardPID != 0 {
		return fmt.Errorf("%w (0.0.0.0:%d expected_pid=%d actual_pid=%d)", errMgmtPortHijacked, port, wantPID, foreignWildcardPID)
	}
	return errMgmtPortNotListening
}

func verifyMgmtConnectionPeerPID(mgmtPort int, clientLocalPort int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	rows, err := queryWinTCPv4Table(tcpTableOwnerPIDAll)
	if err != nil {
		return fmt.Errorf("查询本地 TCP 连接表失败: %w", err)
	}
	wantPID := uint32(expectedPID)
	wantMgmtPort := uint16(mgmtPort)
	wantClientPort := uint16(clientLocalPort)

	var foundPeer bool
	var foundExpectedListener bool
	var foreignWildcardPID uint32
	for _, r := range rows {
		if r.state == mibTCPStateEstab &&
			isIPv4Loopback(r.localIP) && r.localPort == wantMgmtPort &&
			isIPv4Loopback(r.remoteIP) && r.remotePort == wantClientPort {
			if r.pid != wantPID {
				return fmt.Errorf("%w (peer 127.0.0.1:%d expected_pid=%d actual_pid=%d)", errMgmtPortHijacked, mgmtPort, wantPID, r.pid)
			}
			foundPeer = true
		}
		if r.state == mibTCPStateListen && r.localPort == wantMgmtPort {
			if isIPv4Loopback(r.localIP) {
				if r.pid != wantPID {
					return fmt.Errorf("%w (listener 127.0.0.1:%d expected_pid=%d actual_pid=%d)", errMgmtPortHijacked, mgmtPort, wantPID, r.pid)
				}
				foundExpectedListener = true
			} else if isIPv4Zero(r.localIP) && r.pid != wantPID {
				foreignWildcardPID = r.pid
			}
		}
	}
	if foundPeer {
		return nil
	}
	if foreignWildcardPID != 0 {
		return fmt.Errorf("%w (0.0.0.0:%d expected_pid=%d actual_pid=%d)", errMgmtPortHijacked, mgmtPort, wantPID, foreignWildcardPID)
	}
	if foundExpectedListener {
		return fmt.Errorf("%w (已检测到 PID=%d 监听 127.0.0.1:%d，但 ESTABLISHED 套接字尚未归属确认)", errMgmtPeerNotFound, wantPID, mgmtPort)
	}
	return fmt.Errorf("%w (未找到目标进程 PID=%d 在 127.0.0.1:%d 的管理通道连接)", errMgmtPeerNotFound, wantPID, mgmtPort)
}

func verifyMgmtClientPeerPID(listenPort int, peerPort int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	rows, err := queryWinTCPv4Table(tcpTableOwnerPIDAll)
	if err != nil {
		return fmt.Errorf("查询本地 TCP 连接表失败: %w", err)
	}
	wantPID := uint32(expectedPID)
	wantListen := uint16(listenPort)
	wantPeer := uint16(peerPort)
	for _, r := range rows {
		if r.state == mibTCPStateEstab &&
			isIPv4Loopback(r.localIP) && r.localPort == wantPeer &&
			isIPv4Loopback(r.remoteIP) && r.remotePort == wantListen {
			if r.pid != wantPID {
				return fmt.Errorf("%w (mgmt-client peer 127.0.0.1:%d->:%d expected_pid=%d actual_pid=%d)", errMgmtPortHijacked, peerPort, listenPort, wantPID, r.pid)
			}
			return nil
		}
	}
	return fmt.Errorf("%w (未找到目标进程 PID=%d 连接到 127.0.0.1:%d 的反向管理通道)", errMgmtPeerNotFound, wantPID, listenPort)
}

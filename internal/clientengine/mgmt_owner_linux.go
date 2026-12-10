//go:build linux

package clientengine

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type linuxTCPEntry struct {
	localIP    uint32
	localPort  uint16
	remoteIP   uint32
	remotePort uint16
	state      string
	inode      string
}

func linuxLoopbackHostOrder() uint32 {
	return binary.NativeEndian.Uint32([]byte{127, 0, 0, 1})
}

func parseProcNetTCPAddr(field string) (uint32, uint16, bool) {
	idx := strings.IndexByte(field, ':')
	if idx <= 0 || idx+1 >= len(field) {
		return 0, 0, false
	}
	ipVal, err1 := strconv.ParseUint(field[:idx], 16, 32)
	portVal, err2 := strconv.ParseUint(field[idx+1:], 16, 16)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uint32(ipVal), uint16(portVal), true
}

func readProcNetTCP() ([]linuxTCPEntry, error) {
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []linuxTCPEntry
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			first = false
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		lip, lport, ok1 := parseProcNetTCPAddr(fields[1])
		rip, rport, ok2 := parseProcNetTCPAddr(fields[2])
		if !ok1 || !ok2 {
			continue
		}
		entries = append(entries, linuxTCPEntry{
			localIP:    lip,
			localPort:  lport,
			remoteIP:   rip,
			remotePort: rport,
			state:      strings.ToUpper(fields[3]),
			inode:      fields[9],
		})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

func readProcessSocketInodes(pid int) (map[string]struct{}, error) {
	fdDir := fmt.Sprintf("/proc/%d/fd", pid)
	dirEntries, err := os.ReadDir(fdDir)
	if err != nil {
		return nil, err
	}
	inodes := make(map[string]struct{}, len(dirEntries))
	for _, entry := range dirEntries {
		target, err := os.Readlink(filepath.Join(fdDir, entry.Name()))
		if err != nil {
			continue
		}
		if strings.HasPrefix(target, "socket:[") && strings.HasSuffix(target, "]") {
			inode := target[len("socket:[") : len(target)-1]
			inodes[inode] = struct{}{}
		}
	}
	return inodes, nil
}

func verifyMgmtPortListenerPID(port int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	entries, err := readProcNetTCP()
	if err != nil {
		return fmt.Errorf("读取 /proc/net/tcp 失败: %w", err)
	}
	pidInodes, procErr := readProcessSocketInodes(expectedPID)
	if procErr != nil && !errors.Is(procErr, os.ErrNotExist) {
		return fmt.Errorf("读取进程 %d 套接字句柄失败: %w", expectedPID, procErr)
	}

	loopbackIP := linuxLoopbackHostOrder()
	wantPort := uint16(port)
	var foundExpected bool
	var hasForeignWildcard bool

	for _, e := range entries {
		if e.state != "0A" || e.localPort != wantPort {
			continue
		}
		_, owned := pidInodes[e.inode]
		if e.localIP == loopbackIP {
			if !owned {
				return fmt.Errorf("%w (127.0.0.1:%d inode=%s 不属于 PID=%d)", errMgmtPortHijacked, port, e.inode, expectedPID)
			}
			foundExpected = true
		} else if e.localIP == 0 && !owned {
			hasForeignWildcard = true
		}
	}
	if foundExpected {
		return nil
	}
	if hasForeignWildcard {
		return fmt.Errorf("%w (0.0.0.0:%d 被其他进程监听，expected_pid=%d)", errMgmtPortHijacked, port, expectedPID)
	}
	if procErr != nil {
		return fmt.Errorf("读取进程 %d 套接字句柄失败: %w", expectedPID, procErr)
	}
	return errMgmtPortNotListening
}

func verifyMgmtConnectionPeerPID(mgmtPort int, clientLocalPort int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	entries, err := readProcNetTCP()
	if err != nil {
		return fmt.Errorf("读取 /proc/net/tcp 失败: %w", err)
	}
	pidInodes, procErr := readProcessSocketInodes(expectedPID)
	if procErr != nil && !errors.Is(procErr, os.ErrNotExist) {
		return fmt.Errorf("读取进程 %d 套接字句柄失败: %w", expectedPID, procErr)
	}

	loopbackIP := linuxLoopbackHostOrder()
	wantMgmtPort := uint16(mgmtPort)
	wantClientPort := uint16(clientLocalPort)

	var foundPeer bool
	var foundListener bool
	var hasForeignWildcard bool
	for _, e := range entries {
		_, owned := pidInodes[e.inode]
		if e.state == "01" &&
			e.localIP == loopbackIP && e.localPort == wantMgmtPort &&
			e.remoteIP == loopbackIP && e.remotePort == wantClientPort {
			if !owned {
				return fmt.Errorf("%w (peer 127.0.0.1:%d inode=%s 不属于 PID=%d)", errMgmtPortHijacked, mgmtPort, e.inode, expectedPID)
			}
			foundPeer = true
		}
		if e.state == "0A" && e.localPort == wantMgmtPort {
			if e.localIP == loopbackIP {
				if !owned {
					return fmt.Errorf("%w (listener 127.0.0.1:%d inode=%s 不属于 PID=%d)", errMgmtPortHijacked, mgmtPort, e.inode, expectedPID)
				}
				foundListener = true
			} else if e.localIP == 0 && !owned {
				hasForeignWildcard = true
			}
		}
	}
	if foundPeer {
		return nil
	}
	if hasForeignWildcard {
		return fmt.Errorf("%w (0.0.0.0:%d 被其他进程监听，expected_pid=%d)", errMgmtPortHijacked, mgmtPort, expectedPID)
	}
	if foundListener {
		return fmt.Errorf("%w (已检测到 PID=%d 监听 127.0.0.1:%d，但 ESTABLISHED 套接字尚未归属确认)", errMgmtPeerNotFound, expectedPID, mgmtPort)
	}
	return fmt.Errorf("%w (未找到目标进程 PID=%d 在 127.0.0.1:%d 的管理通道连接)", errMgmtPeerNotFound, expectedPID, mgmtPort)
}

func verifyMgmtClientPeerPID(listenPort int, peerPort int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	entries, err := readProcNetTCP()
	if err != nil {
		return fmt.Errorf("读取 /proc/net/tcp 失败: %w", err)
	}
	pidInodes, procErr := readProcessSocketInodes(expectedPID)
	if procErr != nil && !errors.Is(procErr, os.ErrNotExist) {
		return fmt.Errorf("读取进程 %d 套接字句柄失败: %w", expectedPID, procErr)
	}
	loopbackIP := linuxLoopbackHostOrder()
	wantListen := uint16(listenPort)
	wantPeer := uint16(peerPort)
	for _, e := range entries {
		if e.state == "01" &&
			e.localIP == loopbackIP && e.localPort == wantPeer &&
			e.remoteIP == loopbackIP && e.remotePort == wantListen {
			if _, owned := pidInodes[e.inode]; !owned {
				return fmt.Errorf("%w (mgmt-client peer 127.0.0.1:%d->:%d inode=%s 不属于 PID=%d)", errMgmtPortHijacked, peerPort, listenPort, e.inode, expectedPID)
			}
			return nil
		}
	}
	return fmt.Errorf("%w (未找到目标进程 PID=%d 连接到 127.0.0.1:%d 的反向管理通道)", errMgmtPeerNotFound, expectedPID, listenPort)
}

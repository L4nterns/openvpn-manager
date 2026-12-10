//go:build darwin

package clientengine

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

const darwinMgmtQueryTimeout = 5 * time.Second

func queryDarwinTCPSockets(port int) ([]darwinTCPSocketRecord, error) {
	var all []darwinTCPSocketRecord
	// Cross-check both netstat (system-wide, visible to both root and non-root)
	// and lsof (exact per-process TCP socket descriptors), both bounded by a 5s timeout.
	lsofCtx, lsofCancel := context.WithTimeout(context.Background(), darwinMgmtQueryTimeout)
	lsofOut, lsofErr := exec.CommandContext(lsofCtx, "/usr/sbin/lsof", "-nP", "-a", "-F", "pTn", fmt.Sprintf("-iTCP:%d", port)).CombinedOutput()
	lsofCancel()
	if lsofErr == nil || len(lsofOut) > 0 {
		all = append(all, ParseDarwinLsofTCPSockets(string(lsofOut))...)
	}
	if len(all) == 0 {
		netstatCtx, netstatCancel := context.WithTimeout(context.Background(), darwinMgmtQueryTimeout)
		out, err := exec.CommandContext(netstatCtx, "/usr/sbin/netstat", "-anv", "-p", "tcp").CombinedOutput()
		netstatCancel()
		if err != nil && len(out) == 0 {
			return nil, fmt.Errorf("查询 macOS TCP 端口归属失败: %w", err)
		}
		all = append(all, ParseDarwinNetstatTCPSockets(string(out))...)
	}
	return all, nil
}

func verifyMgmtPortListenerPID(port int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	recs, err := queryDarwinTCPSockets(port)
	if err != nil {
		return err
	}
	return evaluateDarwinMgmtListener(recs, port, expectedPID)
}

func verifyMgmtConnectionPeerPID(mgmtPort int, clientLocalPort int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	recs, err := queryDarwinTCPSockets(mgmtPort)
	if err != nil {
		return err
	}
	return evaluateDarwinMgmtPeer(recs, mgmtPort, clientLocalPort, expectedPID)
}

func verifyMgmtClientPeerPID(listenPort int, peerPort int, expectedPID int) error {
	if expectedPID <= 0 {
		return fmt.Errorf("%w (无效的目标 PID=%d)", errMgmtPortHijacked, expectedPID)
	}
	recs, err := queryDarwinTCPSockets(listenPort)
	if err != nil {
		return err
	}
	return evaluateDarwinMgmtClientPeer(recs, listenPort, peerPort, expectedPID)
}

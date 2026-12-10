package clientengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	TunnelModeDesktop = "desktop"
	TunnelModeCLI     = "cli"
	TunnelModeService = "service"
)

// TunnelLockHolder identifies the process currently owning the single-machine VPN tunnel lock.
type TunnelLockHolder struct {
	Mode        string `json:"mode"`
	ProfileName string `json:"profile_name,omitempty"`
	ProfileHash string `json:"profile_hash,omitempty"`
	ServiceName string `json:"service_name,omitempty"`
	PID         int    `json:"pid"`
}

// TunnelBusyError indicates another active EnterpriseVPN session currently holds the kernel tunnel lock.
type TunnelBusyError struct {
	Holder TunnelLockHolder
}

func (e *TunnelBusyError) Error() string {
	return FormatTunnelBusyError(e.Holder)
}

func FormatTunnelBusyError(holder TunnelLockHolder) string {
	var parts []string
	switch strings.ToLower(strings.TrimSpace(holder.Mode)) {
	case TunnelModeService:
		if svc := strings.TrimSpace(holder.ServiceName); svc != "" {
			parts = append(parts, "命令行系统服务 "+svc)
		} else {
			parts = append(parts, "命令行系统服务")
		}
	case TunnelModeCLI:
		if name := strings.TrimSpace(holder.ProfileName); name != "" {
			parts = append(parts, "命令行客户端 "+name)
		} else {
			parts = append(parts, "命令行客户端")
		}
	case TunnelModeDesktop:
		if name := strings.TrimSpace(holder.ProfileName); name != "" {
			parts = append(parts, "桌面客户端 "+name)
		} else {
			parts = append(parts, "桌面客户端")
		}
	default:
		if svc := strings.TrimSpace(holder.ServiceName); svc != "" {
			parts = append(parts, svc)
		} else if name := strings.TrimSpace(holder.ProfileName); name != "" {
			parts = append(parts, name)
		}
	}
	if holder.PID > 0 {
		parts = append(parts, fmt.Sprintf("PID %d", holder.PID))
	}
	if len(parts) == 0 {
		return "当前已有另一安全接入会话正在运行，请先停止该会话后再连接"
	}
	return fmt.Sprintf("当前已有另一安全接入会话正在运行（%s），请先停止该会话后再连接", strings.Join(parts, "，"))
}

func parseTunnelLockHolder(raw []byte) TunnelLockHolder {
	var h TunnelLockHolder
	if len(raw) == 0 {
		return h
	}
	_ = json.Unmarshal(raw, &h)
	return h
}

func marshalTunnelLockHolder(h TunnelLockHolder) []byte {
	if h.PID <= 0 {
		h.PID = os.Getpid()
	}
	if strings.TrimSpace(h.Mode) == "" {
		h.Mode = TunnelModeDesktop
	}
	b, err := json.Marshal(h)
	if err != nil {
		return nil
	}
	return append(b, '\n')
}

// StopSameProfileTunnelHolder inspects the cross-process kernel tunnel lock during uninstall.
// If another process of the SAME profile holds the lock, it requests graceful termination and waits
// up to waitTimeout for release. If a DIFFERENT profile holds the lock, otherProfileBusy is true so
// shared adapter/driver/runtime assets are preserved.
func StopSameProfileTunnelHolder(
	ctx context.Context,
	tempBaseDir string,
	profile LoadedProfile,
	waitTimeout time.Duration,
) (stoppedOther bool, otherProfileBusy bool) {
	busy, holder := ProbeTunnelLock(tempBaseDir)
	if !busy {
		return false, false
	}
	if holder.PID == os.Getpid() {
		return false, false
	}
	// Fail closed: if current profile is unbound, or holder metadata is unreadable/missing PID or hash,
	// never terminate an unverified process and preserve shared runtime/adapter assets.
	if !profile.Bound || holder.PID <= 1 || strings.TrimSpace(holder.ProfileHash) == "" {
		return false, true
	}
	if holder.ProfileHash != profile.ProfileHash {
		return false, true
	}

	if err := signalGracefulProcessStop(holder.PID); err != nil {
		// If we cannot signal it (or it's already exiting), still poll briefly before declaring busy.
		_ = err
	}
	if waitTimeout <= 0 {
		waitTimeout = 5 * time.Second
	}
	deadline := time.Now().Add(waitTimeout)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false, true
		default:
		}
		stillBusy, cur := ProbeTunnelLock(tempBaseDir)
		if !stillBusy {
			return true, false
		}
		if cur.PID == os.Getpid() {
			return false, false
		}
		if strings.TrimSpace(cur.ProfileHash) == "" || cur.ProfileHash != profile.ProfileHash {
			return false, true
		}
		time.Sleep(150 * time.Millisecond)
	}
	stillBusy, _ := ProbeTunnelLock(tempBaseDir)
	if !stillBusy {
		return true, false
	}
	return false, true
}

func isTunnelBusyErr(err error) (*TunnelBusyError, bool) {
	var busyErr *TunnelBusyError
	if errors.As(err, &busyErr) {
		return busyErr, true
	}
	return nil, false
}

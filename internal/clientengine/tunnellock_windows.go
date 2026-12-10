//go:build windows

package clientengine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

const windowsGlobalTunnelMutexName = `Global\EnterpriseVPN_Tunnel`

// TunnelLock holds a thread-pinned Windows kernel mutex representing active VPN tunnel ownership.
type TunnelLock struct {
	once      sync.Once
	releaseCh chan struct{}
	doneCh    chan struct{}
}

func resolveWindowsTunnelLockPaths(tempBaseDir string) (mutexName string, holderPath string, useAdminDACL bool) {
	if trimmed := strings.TrimSpace(tempBaseDir); trimmed != "" {
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			abs = trimmed
		}
		sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(abs))))
		name := `Local\EnterpriseVPN_Tunnel_Test_` + hex.EncodeToString(sum[:8])
		return name, filepath.Join(abs, "tunnel-holder.json"), false
	}
	return windowsGlobalTunnelMutexName, filepath.Join(infra.ResolveWindowsProgramDataDir(), "EnterpriseVPN", "sessions", "tunnel-holder.json"), true
}

func buildWindowsTunnelMutexSA(useAdminDACL bool) *windows.SecurityAttributes {
	if !useAdminDACL {
		return nil
	}
	// Grant Generic All to LocalSystem (SY) and Builtin Administrators (BA) so elevated desktop,
	// elevated CLI, and LocalSystem service processes share the same Global mutex without ACCESS_DENIED.
	sd, err := windows.SecurityDescriptorFromString("D:(A;;GA;;;SY)(A;;GA;;;BA)")
	if err != nil || sd == nil {
		return nil
	}
	return &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
}

func readWindowsTunnelHolder(holderPath string) TunnelLockHolder {
	if strings.TrimSpace(holderPath) == "" {
		return TunnelLockHolder{}
	}
	if isRP, err := hasReparsePoint(holderPath); err != nil || isRP {
		return TunnelLockHolder{}
	}
	raw, err := os.ReadFile(holderPath)
	if err != nil {
		return TunnelLockHolder{}
	}
	return parseTunnelLockHolder(raw)
}

type windowsTunnelHolderHooks struct {
	isElevatedFn       func() bool
	ensureTrustedDirFn func(dir string, allowReplaceNonEmpty bool) error
	ensureAdminOwnerFn func(target string) error
	restrictRootDirFn  func(dir string) error
	lockPrivateDirFn   func(dir string) error
	lockPrivateFileFn  func(file string) error
}

func defaultWindowsTunnelHolderHooks() windowsTunnelHolderHooks {
	acl := infra.NewSystemACLManager()
	return windowsTunnelHolderHooks{
		isElevatedFn:       isCurrentProcessElevated,
		ensureTrustedDirFn: infra.EnsureTrustedWindowsSystemDir,
		ensureAdminOwnerFn: infra.EnsureAdminOwnershipWindows,
		restrictRootDirFn:  acl.RestrictRuntimeDir,
		lockPrivateDirFn:   acl.LockPrivateDir,
		lockPrivateFileFn:  acl.LockPrivateFile,
	}
}

func writeWindowsTunnelHolder(holderPath string, holder TunnelLockHolder) {
	writeWindowsTunnelHolderWithHooks(holderPath, holder, defaultWindowsTunnelHolderHooks())
}

func writeWindowsTunnelHolderWithHooks(holderPath string, holder TunnelLockHolder, hooks windowsTunnelHolderHooks) {
	if strings.TrimSpace(holderPath) == "" {
		return
	}
	dir := filepath.Dir(holderPath)
	if err := ensureNoReparseInChain(dir); err != nil {
		return
	}
	elevated := hooks.isElevatedFn != nil && hooks.isElevatedFn()
	if elevated {
		ensureTrustedFn := hooks.ensureTrustedDirFn
		if ensureTrustedFn == nil {
			ensureTrustedFn = infra.EnsureTrustedWindowsSystemDir
		}
		if err := ensureTrustedFn(dir, false); err != nil {
			return
		}
	} else {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return
		}
	}
	if err := ensureNoReparseInChain(dir); err != nil {
		return
	}
	if elevated {
		parent := filepath.Dir(dir)
		if strings.EqualFold(filepath.Base(parent), "EnterpriseVPN") {
			if hooks.ensureAdminOwnerFn != nil {
				if err := hooks.ensureAdminOwnerFn(parent); err != nil {
					return
				}
			}
			if hooks.restrictRootDirFn != nil {
				if err := hooks.restrictRootDirFn(parent); err != nil {
					return
				}
			}
		}
		if hooks.ensureAdminOwnerFn != nil {
			if err := hooks.ensureAdminOwnerFn(dir); err != nil {
				return
			}
		}
		if hooks.lockPrivateDirFn != nil {
			if err := hooks.lockPrivateDirFn(dir); err != nil {
				return
			}
		}
		if err := ensureNoReparseInChain(dir); err != nil {
			return
		}
	}
	if isRP, err := hasReparsePoint(holderPath); err != nil || isRP {
		return
	}
	data := marshalTunnelLockHolder(holder)
	if len(data) == 0 {
		return
	}
	var lockFn func(string) error
	if elevated && hooks.lockPrivateFileFn != nil {
		lockFn = hooks.lockPrivateFileFn
	}
	// infra.AtomicWriteBytes locks the empty temp file's ACL BEFORE opening it with
	// FILE_FLAG_OPEN_REPARSE_POINT (rejecting reparse points / hardlinks) to write JSON bytes.
	_ = infra.AtomicWriteBytes(holderPath, data, 0o600, lockFn)
}

func removeWindowsTunnelHolderIfMine(holderPath string, myPID int) {
	if strings.TrimSpace(holderPath) == "" {
		return
	}
	cur := readWindowsTunnelHolder(holderPath)
	if cur.PID != 0 && cur.PID != myPID {
		return
	}
	if isRP, err := hasReparsePoint(holderPath); err == nil && !isRP {
		_ = os.Remove(holderPath)
	}
	cleanupEmptyWindowsSessionAncestors(filepath.Dir(holderPath))
}

// AcquireTunnelLock acquires the cross-process Windows kernel tunnel mutex non-blockingly on a
// dedicated locked OS thread (satisfying Win32 mutex thread affinity and avoiding intra-process reentrancy).
func AcquireTunnelLock(tempBaseDir string, holder TunnelLockHolder) (*TunnelLock, error) {
	return acquireWindowsTunnelLock(tempBaseDir, holder, true)
}

func acquireWindowsTunnelLock(tempBaseDir string, holder TunnelLockHolder, writeHolder bool) (*TunnelLock, error) {
	mutexName, holderPath, useAdminDACL := resolveWindowsTunnelLockPaths(tempBaseDir)
	if holder.PID <= 0 {
		holder.PID = os.Getpid()
	}

	type acquireRes struct {
		lock *TunnelLock
		err  error
	}
	resCh := make(chan acquireRes, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		namePtr, err := windows.UTF16PtrFromString(mutexName)
		if err != nil {
			resCh <- acquireRes{err: err}
			return
		}
		sa := buildWindowsTunnelMutexSA(useAdminDACL)
		h, createErr := windows.CreateMutex(sa, false, namePtr)
		if h == 0 {
			if errors.Is(createErr, windows.ERROR_ACCESS_DENIED) {
				if useAdminDACL && !isCurrentProcessElevated() {
					// Unprivileged process cannot open an admin-DACL Global\ mutex.
					// If a valid holder is already active, report busy; otherwise report ErrElevationRequired
					// so CLI/UI prompts for elevation instead of misleading "another session is running".
					holderInfo := readWindowsTunnelHolder(holderPath)
					if holderInfo.PID > 1 && isProcessAlive(holderInfo.PID) {
						resCh <- acquireRes{err: &TunnelBusyError{Holder: holderInfo}}
					} else {
						resCh <- acquireRes{err: ErrElevationRequired}
					}
					return
				}
				resCh <- acquireRes{err: &TunnelBusyError{Holder: readWindowsTunnelHolder(holderPath)}}
				return
			}
			resCh <- acquireRes{err: fmt.Errorf("创建隧道互斥锁失败: %w", createErr)}
			return
		}

		waitRes, waitErr := windows.WaitForSingleObject(h, 0)
		switch waitRes {
		case windows.WAIT_OBJECT_0, uint32(windows.WAIT_ABANDONED):
			if writeHolder {
				writeWindowsTunnelHolder(holderPath, holder)
			}
			releaseCh := make(chan struct{})
			doneCh := make(chan struct{})
			resCh <- acquireRes{lock: &TunnelLock{releaseCh: releaseCh, doneCh: doneCh}}

			<-releaseCh
			if writeHolder {
				removeWindowsTunnelHolderIfMine(holderPath, holder.PID)
			}
			_ = windows.ReleaseMutex(h)
			_ = windows.CloseHandle(h)
			close(doneCh)
		case uint32(windows.WAIT_TIMEOUT):
			_ = windows.CloseHandle(h)
			resCh <- acquireRes{err: &TunnelBusyError{Holder: readWindowsTunnelHolder(holderPath)}}
		default:
			_ = windows.CloseHandle(h)
			resCh <- acquireRes{err: fmt.Errorf("等待隧道互斥锁失败 (code=%d): %w", waitRes, waitErr)}
		}
	}()

	res := <-resCh
	return res.lock, res.err
}

// Release releases the Windows kernel tunnel mutex on the owning OS thread.
func (l *TunnelLock) Release() {
	if l == nil {
		return
	}
	l.once.Do(func() {
		close(l.releaseCh)
		<-l.doneCh
	})
}

// ProbeTunnelLock checks non-blockingly whether another process holds the kernel tunnel lock.
// Fails closed (busy=true, empty holder) on unexpected probe errors (e.g. ERROR_ACCESS_DENIED
// when a SYSTEM/other-user tunnel owns the mutex) so uninstall never destroys active shared assets.
func ProbeTunnelLock(tempBaseDir string) (bool, TunnelLockHolder) {
	lock, err := acquireWindowsTunnelLock(tempBaseDir, TunnelLockHolder{}, false)
	if err == nil {
		lock.Release()
		return false, TunnelLockHolder{}
	}
	if busyErr, ok := isTunnelBusyErr(err); ok {
		return true, busyErr.Holder
	}
	return true, TunnelLockHolder{}
}

func signalGracefulProcessStop(pid int) error {
	if pid <= 0 || pid == os.Getpid() {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	// Only terminate verified enterprise-vpn-client processes (never unrelated processes if PID recycled).
	var buf [windows.MAX_PATH]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return err
	}
	exeBase := strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:size])))
	if !strings.Contains(exeBase, version.ClientBinaryName) {
		return errors.New("目标 PID 并非客户端进程")
	}
	return windows.TerminateProcess(h, 0)
}

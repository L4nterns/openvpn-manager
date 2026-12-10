//go:build linux || darwin

package clientui

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/unixdesktop"
)

const (
	unixClosingGraceDuration   = 3 * time.Second
	unixHeartbeatStaleDuration = 90 * time.Second
	unixBrowserNoConnectGrace  = 15 * time.Second
	unixSleepJumpThreshold     = 10 * time.Second
)

func waitForProcessExitUnix(pid int, timeout time.Duration) {
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func unixShortWakeSocketBaseDir() string {
	if runtime.GOOS == "darwin" {
		return "/private/tmp"
	}
	return "/tmp"
}

func resolveUnixLockIdentity(targetPath string) (uid int, gid int, owner *clientengine.DesktopVaultOwner) {
	if ow := clientengine.DesktopOwnerForPath(targetPath); ow != nil {
		return ow.UID, ow.GID, ow
	}
	if os.Geteuid() == 0 {
		if ow := clientengine.ResolveDesktopVaultOwner(0, os.Getenv); ow != nil {
			tmpDir := filepath.Join(unixShortWakeSocketBaseDir(), fmt.Sprintf("evpn-u%d", ow.UID))
			cleaned := filepath.Clean(targetPath)
			if cleaned == tmpDir || strings.HasPrefix(cleaned, tmpDir+string(filepath.Separator)) {
				return ow.UID, ow.GID, ow
			}
		}
	}
	return os.Geteuid(), os.Getegid(), nil
}

func acquireUnixInstanceLock(lockDir, key string) (*os.File, bool, error) {
	if strings.TrimSpace(lockDir) == "" {
		lockDir = clientengine.DefaultVaultDir()
	}
	uid, gid, owner := resolveUnixLockIdentity(lockDir)
	lockName := "instance-" + key + ".lock"
	lockPath := filepath.Join(lockDir, lockName)

	var lockFile *os.File
	var alreadyRunning bool
	err := clientengine.RunAsDesktopUserFS(owner, func() error {
		const maxLockAttempts = 4
		for attempt := 0; attempt < maxLockAttempts; attempt++ {
			dirFD, err := clientengine.OpenAnchoredUnixDir(lockDir, uid, gid, true, 0o700, 0o077)
			if err != nil {
				return err
			}

			var lstat unix.Stat_t
			if err := unix.Fstatat(dirFD, lockName, &lstat, unix.AT_SYMLINK_NOFOLLOW); err == nil {
				if lstat.Mode&unix.S_IFMT != unix.S_IFREG || lstat.Nlink > 1 || (int(lstat.Uid) != uid && int(lstat.Uid) != 0) {
					_ = unix.Close(dirFD)
					return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, lockPath)
				}
			} else if !errors.Is(err, unix.ENOENT) {
				_ = unix.Close(dirFD)
				return err
			}

			created := true
			fd, err := unix.Openat(dirFD, lockName, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
			if err != nil {
				if errors.Is(err, unix.EEXIST) {
					created = false
					fd, err = unix.Openat(dirFD, lockName, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				}
				if err != nil {
					_ = unix.Close(dirFD)
					if errors.Is(err, unix.ENOENT) {
						continue
					}
					if errors.Is(err, unix.ELOOP) {
						return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, lockPath)
					}
					return err
				}
			}
			var st unix.Stat_t
			if err := unix.Fstat(fd, &st); err != nil {
				_ = unix.Close(fd)
				_ = unix.Close(dirFD)
				return err
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink > 1 || (int(st.Uid) != uid && int(st.Uid) != 0) {
				_ = unix.Close(fd)
				_ = unix.Close(dirFD)
				return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, lockPath)
			}
			if st.Nlink == 0 {
				_ = unix.Close(fd)
				_ = unix.Close(dirFD)
				continue
			}
			if created {
				if err := unix.Fchmod(fd, 0o600); err != nil {
					_ = unix.Close(fd)
					_ = unix.Close(dirFD)
					return err
				}
				if os.Geteuid() == 0 && uid > 0 {
					if err := unix.Fchown(fd, uid, gid); err != nil {
						_ = unix.Close(fd)
						_ = unix.Close(dirFD)
						return err
					}
				}
			}
			if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
				_ = unix.Close(fd)
				_ = unix.Close(dirFD)
				if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
					alreadyRunning = true
					return nil
				}
				return err
			}

			var curSt unix.Stat_t
			fErr := unix.Fstatat(dirFD, lockName, &curSt, unix.AT_SYMLINK_NOFOLLOW)
			_ = unix.Close(dirFD)
			if fErr == nil &&
				curSt.Mode&unix.S_IFMT == unix.S_IFREG &&
				curSt.Nlink == 1 &&
				(int(curSt.Uid) == uid || int(curSt.Uid) == 0) &&
				curSt.Dev == st.Dev && curSt.Ino == st.Ino {
				f := os.NewFile(uintptr(fd), lockPath)
				_ = f.Truncate(0)
				_, _ = f.Seek(0, 0)
				_, _ = fmt.Fprintf(f, "%d\n", os.Getpid())
				lockFile = f
				return nil
			}

			_ = unix.Flock(fd, unix.LOCK_UN)
			_ = unix.Close(fd)
			if fErr == nil && (curSt.Mode&unix.S_IFMT != unix.S_IFREG || curSt.Nlink > 1 || (int(curSt.Uid) != uid && int(curSt.Uid) != 0)) {
				return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, lockPath)
			}
			if fErr != nil && !errors.Is(fErr, unix.ENOENT) {
				return fErr
			}
		}
		return fmt.Errorf("单实例锁文件竞争重试超限：%s", lockPath)
	})
	if err != nil {
		return nil, false, err
	}
	return lockFile, alreadyRunning, nil
}

func releaseUnixInstanceLock(lockDir, key string, lockFile *os.File) {
	if lockFile == nil {
		return
	}
	if strings.TrimSpace(lockDir) == "" {
		lockDir = clientengine.DefaultVaultDir()
	}
	lockName := "instance-" + key + ".lock"
	uid, gid, owner := resolveUnixLockIdentity(lockDir)

	var lockSt unix.Stat_t
	haveLockStat := unix.Fstat(int(lockFile.Fd()), &lockSt) == nil

	if haveLockStat {
		_ = clientengine.RunAsDesktopUserFS(owner, func() error {
			dirFD, err := clientengine.OpenAnchoredUnixDir(lockDir, uid, gid, false, 0o700, 0o077)
			if err != nil {
				return err
			}
			defer unix.Close(dirFD)
			var curSt unix.Stat_t
			if err := unix.Fstatat(dirFD, lockName, &curSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			if curSt.Mode&unix.S_IFMT == unix.S_IFREG && curSt.Dev == lockSt.Dev && curSt.Ino == lockSt.Ino {
				_ = unix.Unlinkat(dirFD, lockName, 0)
			}
			return nil
		})
	}

	_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
	_ = lockFile.Close()
	clientengine.CleanupEmptyVaultDirsOnlyUnix(lockDir)
}

func instanceWakeSocketPath(lockDir, key string) string {
	if strings.TrimSpace(lockDir) == "" {
		lockDir = clientengine.DefaultVaultDir()
	}
	candidate := filepath.Join(lockDir, "instance-"+key+".sock")
	// Unix sockaddr_un.sun_path is limited to 104 bytes on macOS and 108 bytes on Linux.
	// When the user's vault path reaches/exceeds 100 bytes, use a per-UID 0700 anchored
	// directory under /private/tmp (macOS) or /tmp (Linux).
	if len(candidate) >= 100 {
		uid, _, _ := resolveUnixLockIdentity(lockDir)
		shortKey := key
		if len(shortKey) > 16 {
			shortKey = shortKey[:16]
		}
		return filepath.Join(unixShortWakeSocketBaseDir(), fmt.Sprintf("evpn-u%d", uid), "w-"+shortKey+".sock")
	}
	return candidate
}

func removeUnixWakeSocket(sockPath string) {
	dir := filepath.Dir(sockPath)
	base := filepath.Base(sockPath)
	uid, gid, owner := resolveUnixLockIdentity(sockPath)
	_ = clientengine.RunAsDesktopUserFS(owner, func() error {
		dirFD, err := clientengine.OpenAnchoredUnixDir(dir, uid, gid, false, 0o700, 0o077)
		if err != nil {
			return err
		}
		var st unix.Stat_t
		if fErr := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); fErr == nil {
			if st.Mode&unix.S_IFMT == unix.S_IFSOCK {
				_ = unix.Unlinkat(dirFD, base, 0)
			}
		}
		_ = unix.Close(dirFD)
		shortBase := unixShortWakeSocketBaseDir()
		if filepath.Dir(dir) == shortBase && strings.HasPrefix(filepath.Base(dir), "evpn-u") {
			clientengine.RemoveDirIfEmptyUnixAnchored(dir, uid, gid)
		}
		return nil
	})
}

func secureBoundUnixWakeSocket(dirFD int, base, sockPath string, boundSt unix.Stat_t, uid, gid int) error {
	if boundSt.Mode&unix.S_IFMT != unix.S_IFSOCK || boundSt.Nlink != 1 {
		return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, sockPath)
	}
	if err := unix.Fchmodat(dirFD, base, 0o600, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			var preSt unix.Stat_t
			if sErr := unix.Fstatat(dirFD, base, &preSt, unix.AT_SYMLINK_NOFOLLOW); sErr != nil ||
				preSt.Mode&unix.S_IFMT != unix.S_IFSOCK ||
				preSt.Nlink != 1 ||
				preSt.Dev != boundSt.Dev || preSt.Ino != boundSt.Ino {
				return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, sockPath)
			}
			if fbErr := unix.Fchmodat(dirFD, base, 0o600, 0); fbErr != nil {
				return fbErr
			}
		} else {
			return err
		}
	}
	if os.Geteuid() == 0 && uid > 0 {
		if err := unix.Fchownat(dirFD, base, uid, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
	}
	var afterSt unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &afterSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
		afterSt.Mode&unix.S_IFMT != unix.S_IFSOCK ||
		afterSt.Nlink != 1 ||
		afterSt.Dev != boundSt.Dev || afterSt.Ino != boundSt.Ino {
		return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, sockPath)
	}
	return nil
}

func unlinkBoundUnixWakeSocketIfMatch(dirFD int, base string, boundSt unix.Stat_t) {
	var curSt unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &curSt, unix.AT_SYMLINK_NOFOLLOW); err == nil &&
		curSt.Mode&unix.S_IFMT == unix.S_IFSOCK &&
		curSt.Nlink == 1 &&
		curSt.Dev == boundSt.Dev && curSt.Ino == boundSt.Ino {
		_ = unix.Unlinkat(dirFD, base, 0)
	}
}

func startUnixWakeListener(sockPath string, allowedUID int, issueURL func() (string, error)) (net.Listener, error) {
	dir := filepath.Dir(sockPath)
	base := filepath.Base(sockPath)
	uid, gid, owner := resolveUnixLockIdentity(sockPath)

	var ln net.Listener
	err := clientengine.RunAsDesktopUserFS(owner, func() error {
		dirFD, err := clientengine.OpenAnchoredUnixDir(dir, uid, gid, true, 0o700, 0o077)
		if err != nil {
			return err
		}
		defer unix.Close(dirFD)

		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Nlink > 1 {
				return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, sockPath)
			}
			if err := unix.Unlinkat(dirFD, base, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return err
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}

		listener, err := net.Listen("unix", sockPath)
		if err != nil {
			return err
		}
		if ul, ok := listener.(*net.UnixListener); ok {
			ul.SetUnlinkOnClose(false)
		}
		var boundSt unix.Stat_t
		if err := unix.Fstatat(dirFD, base, &boundSt, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
			boundSt.Mode&unix.S_IFMT != unix.S_IFSOCK ||
			boundSt.Nlink != 1 {
			_ = listener.Close()
			return fmt.Errorf("%w: %s", clientengine.ErrVaultUnsafePath, sockPath)
		}
		if err := secureBoundUnixWakeSocket(dirFD, base, sockPath, boundSt, uid, gid); err != nil {
			_ = listener.Close()
			unlinkBoundUnixWakeSocketIfMatch(dirFD, base, boundSt)
			return err
		}
		ln = listener
		return nil
	})
	if err != nil {
		return nil, err
	}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleUnixWakeConn(conn, allowedUID, issueURL)
		}
	}()
	return ln, nil
}

func handleUnixWakeConn(conn net.Conn, allowedUID int, issueURL func() (string, error)) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	rawConn, err := uc.SyscallConn()
	if err != nil {
		return
	}
	var peerUID int = -1
	var credErr error
	_ = rawConn.Control(func(fd uintptr) {
		uid, err := unixSocketPeerUID(int(fd))
		if err != nil {
			credErr = err
			return
		}
		peerUID = uid
	})
	if credErr != nil || (peerUID != 0 && peerUID != allowedUID) {
		return
	}

	line, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
	if err != nil {
		return
	}
	if strings.TrimSpace(line) != "WAKE" {
		return
	}
	freshURL, err := issueURL()
	if err != nil || !strings.HasPrefix(freshURL, "http://127.0.0.1:") {
		return
	}
	_, _ = fmt.Fprintf(conn, "URL %s\n", freshURL)
}

func requestUnixInstanceWakeURL(sockPath string) (string, error) {
	dir := filepath.Dir(sockPath)
	base := filepath.Base(sockPath)
	uid, gid, owner := resolveUnixLockIdentity(sockPath)

	var wakeURL string
	err := clientengine.RunAsDesktopUserFS(owner, func() error {
		dirFD, err := clientengine.OpenAnchoredUnixDir(dir, uid, gid, false, 0o700, 0o077)
		if err != nil {
			return errors.New("未找到可唤醒的本地控制台通道")
		}
		defer unix.Close(dirFD)

		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
			return errors.New("未找到可唤醒的本地控制台通道")
		}

		conn, err := net.DialTimeout("unix", sockPath, 1500*time.Millisecond)
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := fmt.Fprintln(conn, "WAKE"); err != nil {
			return err
		}
		reply, err := bufio.NewReader(io.LimitReader(conn, 4096)).ReadString('\n')
		if err != nil {
			return err
		}
		reply = strings.TrimSpace(reply)
		if !strings.HasPrefix(reply, "URL http://127.0.0.1:") {
			return errors.New("唤醒响应格式无效")
		}
		wakeURL = strings.TrimPrefix(reply, "URL ")
		return nil
	})
	return wakeURL, err
}

type unixUIIdleWatchdog struct {
	prevTick    time.Time
	resumeGrace time.Time
}

func detectUnixSleepJump(prevTick, now time.Time) bool {
	if prevTick.IsZero() {
		return false
	}
	// Compare both wall clock (Round(0) strips monotonic clock which pauses during
	// Linux/macOS suspend) and monotonic delta so laptop sleep/resume and large
	// NTP wall-clock steps (forward or backward) are always detected.
	wallJump := now.Round(0).Sub(prevTick.Round(0))
	monoJump := now.Sub(prevTick)
	return wallJump > unixSleepJumpThreshold || wallJump < -unixSleepJumpThreshold || monoJump > unixSleepJumpThreshold
}

func (w *unixUIIdleWatchdog) Check(
	tunnelActive bool,
	hasClient bool,
	lastActivity time.Time,
	closingAt time.Time,
	browserExitedAt time.Time,
	now time.Time,
) bool {
	if detectUnixSleepJump(w.prevTick, now) {
		w.resumeGrace = now
	}
	w.prevTick = now
	return shouldAutoExitIdleUnixUI(tunnelActive, hasClient, lastActivity, closingAt, browserExitedAt, w.resumeGrace, now)
}

// shouldAutoExitIdleUnixUI decides whether the Linux/macOS background server should gracefully
// exit and release its single-instance lock after the user closes the desktop browser window.
// When resumeGrace is non-zero (set after an OS sleep/resume jump), idle heartbeat and
// no-connect grace windows are measured from max(timestamp, resumeGrace) so closing a laptop
// lid while disconnected does not kill the backend behind an open browser tab.
func shouldAutoExitIdleUnixUI(
	tunnelActive bool,
	hasClient bool,
	lastActivity time.Time,
	closingAt time.Time,
	browserExitedAt time.Time,
	resumeGrace time.Time,
	now time.Time,
) bool {
	if tunnelActive {
		return false
	}
	if !closingAt.IsZero() && now.Sub(closingAt) >= unixClosingGraceDuration {
		if lastActivity.IsZero() || !lastActivity.After(closingAt.Add(500*time.Millisecond)) {
			return true
		}
	}
	effectiveActivity := lastActivity
	if !resumeGrace.IsZero() && (effectiveActivity.IsZero() || resumeGrace.After(effectiveActivity)) {
		effectiveActivity = resumeGrace
	}
	if hasClient && !effectiveActivity.IsZero() && now.Sub(effectiveActivity) >= unixHeartbeatStaleDuration {
		return true
	}
	if !hasClient && !browserExitedAt.IsZero() {
		effectiveBrowserExit := browserExitedAt
		if !resumeGrace.IsZero() && resumeGrace.After(effectiveBrowserExit) {
			effectiveBrowserExit = resumeGrace
		}
		if now.Sub(effectiveBrowserExit) >= unixBrowserNoConnectGrace {
			return true
		}
	}
	return false
}

func createUnixAuthRedirectFile(targetURL string, isRoot bool, targetUser *user.User, browserBin string) (string, func(), error) {
	htmlBytes, err := unixdesktop.BuildAuthRedirectHTML(targetURL, "正在连接本地客户端...", "正在打开本地安全接入客户端...")
	if err != nil {
		return "", nil, err
	}
	return unixdesktop.CreateAuthRedirectFile("enterprisevpn-auth-", htmlBytes, isRoot, targetUser, browserBin, nil)
}

func openCompactAppWindow(targetURL string) (<-chan struct{}, func(), func(), bool) {
	isRoot := os.Geteuid() == 0
	var targetUser *user.User
	if isRoot {
		targetUser = unixdesktop.ResolveDesktopUser(os.Getenv)
		if targetUser == nil {
			// Running as root without originating desktop user: never launch a root browser.
			return nil, nil, nil, false
		}
	}

	if !unixdesktop.HasDesktopDisplay() {
		return nil, nil, nil, false
	}

	// Use shared Chromium discovery strictly with an isolated ephemeral --user-data-dir
	// and --disable-extensions so browser extensions cannot read session tokens or call APIs.
	if browserBin := unixdesktop.FindChromiumBrowser(); browserBin != "" {
		if profileDir, cleanupProfile, profErr := unixdesktop.CreateBrowserProfileDir("enterprisevpn-client-browser-", isRoot, targetUser, browserBin, nil); profErr == nil && profileDir != "" {
			if redirectURL, cleanupRedirect, rerr := createUnixAuthRedirectFile(targetURL, isRoot, targetUser, browserBin); rerr == nil {
				args := []string{
					"--app=" + redirectURL,
					fmt.Sprintf("--window-size=%d,%d", WindowLogicalWidth, WindowLogicalHeight),
					"--no-first-run",
					"--no-default-browser-check",
					"--disable-extensions",
					"--user-data-dir=" + profileDir,
				}
				if cmd, ok := unixdesktop.BuildDesktopCmd(context.Background(), isRoot, targetUser, browserBin, args...); ok {
					if err := cmd.Start(); err == nil {
						done := make(chan struct{})
						go func() {
							defer close(done)
							_ = cmd.Wait()
						}()
						return done, cleanupRedirect, cleanupProfile, true
					}
				}
				cleanupRedirect()
			}
			cleanupProfile()
		}
	}

	// Never auto-launch the desktop user's daily default browser (which may carry
	// extensions capable of intercepting the one-time handshake fragment); return false so
	// RunDesktop prints the one-time URL cleanly in the terminal.
	return nil, nil, nil, false
}

func RunDesktop(opts DesktopOptions) error {
	if opts.WaitExitPID > 0 {
		waitForProcessExitUnix(opts.WaitExitPID, 6*time.Second)
	}

	vault := opts.Vault
	if vault == nil {
		vault = clientengine.NewVaultStore("")
	}
	key := singleInstanceKey(opts.Profile)
	sockPath := instanceWakeSocketPath(vault.BaseDir, key)

	lockFile, alreadyRunning, lockErr := acquireUnixInstanceLock(vault.BaseDir, key)
	if lockErr != nil {
		return fmt.Errorf("初始化客户端单实例锁失败: %w", lockErr)
	}
	if alreadyRunning {
		if wakeURL, werr := requestUnixInstanceWakeURL(sockPath); werr == nil {
			if browserDone, cleanupRedirect, cleanupProfile, ok := openCompactAppWindow(wakeURL); ok {
				if cleanupRedirect != nil {
					t := time.AfterFunc(15*time.Second, cleanupRedirect)
					defer func() {
						t.Stop()
						cleanupRedirect()
					}()
				}
				if cleanupProfile != nil {
					defer cleanupProfile()
					<-browserDone
				} else if cleanupRedirect != nil {
					select {
					case <-browserDone:
						time.Sleep(1500 * time.Millisecond)
					case <-time.After(5 * time.Second):
					}
				}
				return nil
			}
			fmt.Printf("安全接入客户端实例已在运行中，可访问本地控制台：\n  %s\n", wakeURL)
			return nil
		}
		fmt.Println("安全接入客户端实例已在运行中。")
		return nil
	}
	defer releaseUnixInstanceLock(vault.BaseDir, key, lockFile)

	engine := opts.Engine
	if engine == nil {
		engine = clientengine.NewSessionEngine(clientengine.EngineOptions{})
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	exitCh := make(chan struct{}, 1)
	triggerExit := func() {
		select {
		case exitCh <- struct{}{}:
		default:
		}
	}

	autostartReq, shouldAutostartConnect := prepareAutostartConnect(opts, vault, engine)

	srv, err := NewServer(ServerOptions{
		Profile:            opts.Profile,
		Vault:              vault,
		Engine:             engine,
		OpenEnvDrawer:      opts.OpenEnvDrawer,
		AutostartAttempted: shouldAutostartConnect,
		OnRequestExit:      triggerExit,
	})
	if err != nil {
		return err
	}
	srv.Start()
	defer srv.Close()

	if shouldAutostartConnect {
		_ = engine.Connect(autostartReq)
	}

	uid, _, _ := resolveUnixLockIdentity(sockPath)
	wakeLn, wakeErr := startUnixWakeListener(sockPath, uid, srv.ReissueBootstrapURL)
	if wakeErr == nil {
		defer func() {
			_ = wakeLn.Close()
			removeUnixWakeSocket(sockPath)
		}()
	}

	launchURL := srv.LaunchURL()
	browserDone, cleanupRedirect, cleanupProfile, browserLaunched := openCompactAppWindow(launchURL)
	if cleanupProfile != nil {
		defer cleanupProfile()
	}
	if cleanupRedirect != nil {
		cleanupTimer := time.AfterFunc(15*time.Second, cleanupRedirect)
		defer func() {
			cleanupTimer.Stop()
			cleanupRedirect()
		}()
	}
	if !browserLaunched {
		fmt.Printf("未检测到桌面图形环境或以纯 root 会话启动，已开启本地安全接入控制台：\n  %s\n按 Ctrl+C 退出客户端。\n", launchURL)
	} else {
		fmt.Printf("客户端本地控制台已启动：%s\n按 Ctrl+C 退出客户端。\n", launchURL)
		stopWatch := make(chan struct{})
		defer close(stopWatch)
		go func() {
			var browserExitedAt time.Time
			watchdog := unixUIIdleWatchdog{prevTick: time.Now()}
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-stopWatch:
					return
				case <-browserDone:
					browserDone = nil
					browserExitedAt = time.Now()
				case now := <-ticker.C:
					hasClient, lastActivity, closingAt := srv.UIActivityState()
					busy := engine.IsTunnelActive() || srv.HasActiveOperations()
					if watchdog.Check(busy, hasClient, lastActivity, closingAt, browserExitedAt, now) {
						triggerExit()
						return
					}
				}
			}
		}()
	}

	select {
	case <-sigCh:
	case <-exitCh:
	}

	engine.Shutdown()
	return nil
}

func WaitForProcessExit(pid int, timeoutMs uint32) {
	waitForProcessExitUnix(pid, time.Duration(timeoutMs)*time.Millisecond)
}

func ActivateExistingInstance(profile clientengine.LoadedProfile) bool {
	key := singleInstanceKey(profile)
	sockPath := instanceWakeSocketPath(clientengine.DefaultVaultDir(), key)
	wakeURL, err := requestUnixInstanceWakeURL(sockPath)
	if err != nil {
		return false
	}
	if browserDone, cleanupRedirect, cleanupProfile, ok := openCompactAppWindow(wakeURL); ok {
		if cleanupRedirect != nil {
			t := time.AfterFunc(15*time.Second, cleanupRedirect)
			defer func() {
				t.Stop()
				cleanupRedirect()
			}()
		}
		if cleanupProfile != nil {
			defer cleanupProfile()
			<-browserDone
		} else if cleanupRedirect != nil {
			select {
			case <-browserDone:
				time.Sleep(1500 * time.Millisecond)
			case <-time.After(5 * time.Second):
			}
		}
	} else {
		fmt.Printf("安全接入客户端实例已在运行中，可访问本地控制台：\n  %s\n", wakeURL)
	}
	return true
}

func ShowStartupError(_, _ string) {}

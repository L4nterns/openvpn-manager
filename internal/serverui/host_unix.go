//go:build linux || darwin

package serverui

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/unixdesktop"
	"ovpn-manager/internal/version"
)

const (
	linuxDefaultWidth            = 1260
	linuxDefaultHeight           = 820
	fallbackBrowserProfilePrefix = "enterprisevpn-console-browser-"
	fallbackAuthRedirectPrefix   = "enterprisevpn-auth-"
)

var (
	unixProcessAliveFn             = isUnixProcessAlive
	cleanupUnixServerBrowserDirsFn = func() []string { return infra.CleanupWindowsServerWebViewDirs("") }
	unixHeadlessBannerFn           = printHeadlessBanner
)

func isUnixProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	if pid == os.Getpid() {
		return true
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// sweepStaleUnixBrowserDirsAtFD removes dead-PID enterprisevpn-console-browser-* and
// enterprisevpn-auth-* directories inside an already-verified parentFD using strictly
// FD-anchored Openat(O_NOFOLLOW)/Fstatat/Unlinkat operations so symlinks can never escape.
func sweepStaleUnixBrowserDirsAtFD(parentFD int, runningAsRoot bool, targetUID int) {
	iterFD, err := unix.Openat(parentFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	iterFile := os.NewFile(uintptr(iterFD), "")
	names, rerr := iterFile.Readdirnames(-1)
	_ = iterFile.Close()
	if rerr != nil {
		return
	}

	euid := os.Geteuid()
	for _, name := range names {
		var rest string
		switch {
		case strings.HasPrefix(name, fallbackBrowserProfilePrefix):
			rest = strings.TrimPrefix(name, fallbackBrowserProfilePrefix)
		case strings.HasPrefix(name, fallbackAuthRedirectPrefix):
			rest = strings.TrimPrefix(name, fallbackAuthRedirectPrefix)
		default:
			continue
		}

		parts := strings.SplitN(rest, "-", 2)
		if len(parts) != 2 {
			continue
		}
		pid, perr := strconv.Atoi(parts[0])
		if perr != nil || pid <= 0 || unixProcessAliveFn(pid) {
			continue
		}

		childFD, oerr := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if oerr != nil {
			continue
		}
		var childSt unix.Stat_t
		if serr := unix.Fstat(childFD, &childSt); serr != nil || childSt.Mode&unix.S_IFMT != unix.S_IFDIR {
			_ = unix.Close(childFD)
			continue
		}
		if runningAsRoot {
			if int(childSt.Uid) != targetUID && childSt.Uid != 0 {
				_ = unix.Close(childFD)
				continue
			}
		} else if int(childSt.Uid) != euid {
			_ = unix.Close(childFD)
			continue
		}

		childDev := uint64(childSt.Dev)
		childIno := uint64(childSt.Ino)
		unixdesktop.RemoveDirContentsByFD(childFD, 0)

		var finalSt unix.Stat_t
		if ferr := unix.Fstatat(parentFD, name, &finalSt, unix.AT_SYMLINK_NOFOLLOW); ferr != nil ||
			finalSt.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(finalSt.Dev) != childDev || uint64(finalSt.Ino) != childIno {
			continue
		}
		_ = unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
	}
}

// ActivateExistingInstance is a Windows-specific single-instance wakeup helper; Unix returns false.
func ActivateExistingInstance() bool {
	return false
}

// ShowStartupError is a Windows-specific native dialog helper; Unix callers print to stderr.
func ShowStartupError(_, _ string) {}

// Run starts the authenticated local API server. On desktop Linux/macOS it launches a
// standalone --app browser window (dropping root privileges directly via syscall.Credential to the
// validated non-root desktop user); when running as root without a verifiable non-root desktop
// user, or in --headless/SSH environments, it fails closed and only prints the one-time URL.
func Run(ctx context.Context, backend Backend, opts RunOptions) error {
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	var pendingBrowserPurge atomic.Bool
	defer func() {
		if pendingBrowserPurge.Load() {
			_ = cleanupUnixServerBrowserDirsFn()
		}
	}()

	srv, err := NewServer(backend, ServerOptions{
		ListenAddr:    opts.ListenAddr,
		OnRequestExit: runCancel,
		OnUninstallPurge: func() {
			pendingBrowserPurge.Store(true)
			_ = cleanupUnixServerBrowserDirsFn()
		},
	})
	if err != nil {
		return err
	}

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- srv.Serve()
	}()
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	targetURL := srv.HandshakeURL()
	headless := opts.Headless || !unixdesktop.HasDesktopDisplay()
	if headless {
		unixHeadlessBannerFn(srv.Addr(), targetURL)
		select {
		case <-runCtx.Done():
			return nil
		case err := <-serveErrCh:
			return err
		}
	}

	runningAsRoot := os.Geteuid() == 0
	var targetUser *user.User
	if runningAsRoot {
		targetUser = unixdesktop.ResolveDesktopUser(os.Getenv)
	}

	if !runningAsRoot || targetUser != nil {
		if browserBin := unixdesktop.FindChromiumBrowser(); browserBin != "" {
			// Require an isolated ephemeral 0700 --user-data-dir with --disable-extensions;
			// never launch Chromium into the desktop user's persistent extension-bearing profile.
			if profileDir, cleanupProfile, profErr := createUnixBrowserProfileDir(runningAsRoot, targetUser, browserBin); profErr == nil && profileDir != "" {
				if redirectURL, cleanup, rerr := createUnixAuthRedirectFile(targetURL, runningAsRoot, targetUser, browserBin); rerr == nil {
					defer cleanupProfile()
					args := []string{
						"--app=" + redirectURL,
						fmt.Sprintf("--window-size=%d,%d", linuxDefaultWidth, linuxDefaultHeight),
						"--no-first-run",
						"--no-default-browser-check",
						"--disable-extensions",
						"--user-data-dir=" + profileDir,
					}

					cmd, ok := unixdesktop.BuildDesktopCmd(runCtx, runningAsRoot, targetUser, browserBin, args...)
					if !ok {
						cleanup()
						cleanupProfile()
					} else {
						launchedAt := time.Now()
						if err := cmd.Start(); err != nil {
							cleanup()
							cleanupProfile()
						} else {
							cleanupTimer := time.AfterFunc(15*time.Second, cleanup)
							defer func() {
								cleanupTimer.Stop()
								cleanup()
							}()
							waitCh := make(chan error, 1)
							go func() { waitCh <- cmd.Wait() }()
							killAndWait := func() {
								if cmd.Process != nil {
									_ = cmd.Process.Kill()
								}
								select {
								case <-waitCh:
								case <-time.After(3 * time.Second):
								}
							}
							select {
							case <-runCtx.Done():
								killAndWait()
								return nil
							case waitErr := <-waitCh:
								switch classifyUnixBrowserExit(time.Since(launchedAt), waitErr) {
								case unixBrowserSessionCompleted:
									return nil
								case unixBrowserHandedOff:
									// Chromium handed the window off to an existing running browser instance cleanly;
									// keep the local API server running without spawning a second window.
								default:
									// Immediate launch failure: remove this attempt's redirector before falling back.
									cleanupTimer.Stop()
									cleanup()
									cleanupProfile()
								}
							case err := <-serveErrCh:
								killAndWait()
								return err
							}
						}
					}
				} else {
					cleanupProfile()
				}
			}
		}

		// Never auto-launch the desktop user's daily default browser (which may carry
		// extensions that can read the handshake URL fragment); when isolated Chromium is unavailable
		// or failed, fall through to print the one-time URL cleanly in the terminal.
	}
	unixHeadlessBannerFn(srv.Addr(), targetURL)
	select {
	case <-runCtx.Done():
		return nil
	case err := <-serveErrCh:
		return err
	}
}

type unixBrowserWaitAction int

const (
	unixBrowserSessionCompleted unixBrowserWaitAction = iota
	unixBrowserHandedOff
	unixBrowserFallbackDefault
)

// classifyUnixBrowserExit treats any app-window session lasting >= 3s as completed regardless of
// waitErr so closing or killing Chromium never falls through to xdg-open with a stale redirector.
func classifyUnixBrowserExit(elapsed time.Duration, waitErr error) unixBrowserWaitAction {
	if elapsed >= 3*time.Second {
		return unixBrowserSessionCompleted
	}
	if waitErr == nil {
		return unixBrowserHandedOff
	}
	return unixBrowserFallbackDefault
}

func printHeadlessBanner(boundAddr, handshakeURL string) {
	_, port, _ := net.SplitHostPort(boundAddr)
	fmt.Printf("%s Web 管理控制台已启动\n", version.ServerProductName)
	fmt.Printf("本地认证访问地址：%s\n", handshakeURL)
	if port != "" {
		fmt.Printf("SSH 端口转发示例：ssh -L %s:127.0.0.1:%s <用户>@<服务器地址>\n", port, port)
	}
	fmt.Println("提示：链接含一次性认证令牌，按 Ctrl+C 停止控制台。")
}

func createUnixBrowserProfileDir(runningAsRoot bool, targetUser *user.User, browserBin string) (string, func(), error) {
	return unixdesktop.CreateBrowserProfileDir(fallbackBrowserProfilePrefix, runningAsRoot, targetUser, browserBin, sweepStaleUnixBrowserDirsAtFD)
}

func createUnixAuthRedirectFile(targetURL string, runningAsRoot bool, targetUser *user.User, browserBin string) (string, func(), error) {
	htmlBytes, err := unixdesktop.BuildAuthRedirectHTML(targetURL, "正在连接本地控制台...", "正在打开本地安全管理控制台...")
	if err != nil {
		return "", nil, err
	}
	return unixdesktop.CreateAuthRedirectFile(fallbackAuthRedirectPrefix, htmlBytes, runningAsRoot, targetUser, browserBin, sweepStaleUnixBrowserDirsAtFD)
}

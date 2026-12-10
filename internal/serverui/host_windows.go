//go:build windows

package serverui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"

	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/unixdesktop"
	"ovpn-manager/internal/version"
)

const (
	defaultWindowWidth  = 1260
	defaultWindowHeight = 820
	minWindowWidth      = 1024
	minWindowHeight     = 680

	spiGetWorkArea     = 0x0030
	ofnOverwritePrompt = 0x00000002
	ofnNoChangeDir     = 0x00000008
	ofnPathMustExist   = 0x00000800
	ofnExplorer        = 0x00080000
	mbOK               = 0x00000000
	mbYesNo            = 0x00000004
	mbIconError        = 0x00000010
	mbIconInformation  = 0x00000040
	idYes              = 6
	cfUnicodeText      = 13
	gmemMoveable       = 0x0002
	gwlpWndProc        = -4
	wmClose            = 0x0010
	wmNcDestroy        = 0x0082
	hwndBroadcast      = 0xffff
	msgfltAllow        = 1
	swShow             = 5
	swRestore          = 9

	serverInstanceMutexName  = `Local\EnterpriseVPN_Server_Console`
	serverInstanceRestoreMsg = "EnterpriseVPN_Server_Console_Restore"
)

var (
	user32DLL                     = windows.NewLazySystemDLL("user32.dll")
	kernel32DLL                   = windows.NewLazySystemDLL("kernel32.dll")
	comdlg32DLL                   = windows.NewLazySystemDLL("comdlg32.dll")
	procSetProcessDpiAwarenessCtx = user32DLL.NewProc("SetProcessDpiAwarenessContext")
	procGetDpiForSystem           = user32DLL.NewProc("GetDpiForSystem")
	procSystemParametersInfoW     = user32DLL.NewProc("SystemParametersInfoW")
	procMessageBoxW               = user32DLL.NewProc("MessageBoxW")
	procOpenClipboard             = user32DLL.NewProc("OpenClipboard")
	procEmptyClipboard            = user32DLL.NewProc("EmptyClipboard")
	procSetClipboardData          = user32DLL.NewProc("SetClipboardData")
	procCloseClipboard            = user32DLL.NewProc("CloseClipboard")
	procGlobalAlloc               = kernel32DLL.NewProc("GlobalAlloc")
	procGlobalLock                = kernel32DLL.NewProc("GlobalLock")
	procGlobalUnlock              = kernel32DLL.NewProc("GlobalUnlock")
	procGlobalFree                = kernel32DLL.NewProc("GlobalFree")
	procRtlMoveMemory             = kernel32DLL.NewProc("RtlMoveMemory")
	procPostMessageW              = user32DLL.NewProc("PostMessageW")
	procRegisterWindowMsgW        = user32DLL.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilter = user32DLL.NewProc("ChangeWindowMessageFilterEx")
	procSetWindowLongPtrW         = user32DLL.NewProc("SetWindowLongPtrW")
	procCallWindowProcW           = user32DLL.NewProc("CallWindowProcW")
	procDefWindowProcW            = user32DLL.NewProc("DefWindowProcW")
	procSetForegroundWindow       = user32DLL.NewProc("SetForegroundWindow")
	procShowWindow                = user32DLL.NewProc("ShowWindow")
	procIsIconic                  = user32DLL.NewProc("IsIconic")
	procGetSaveFileNameW          = comdlg32DLL.NewProc("GetSaveFileNameW")

	newWebView2Fn                     = webview2.NewWithOptions
	runWindowsBrowserFallbackFn       = runWindowsBrowserFallback
	cleanupWindowsServerWebViewDirsFn = infra.CleanupWindowsServerWebViewDirs
	isServerHostAdminFn               = infra.IsCurrentProcessAdmin
)

type winRect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        unsafe.Pointer
	dwReserved        uint32
	flagsEx           uint32
}

func enablePerMonitorDPIAwareness() {
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
		_, _, _ = procSetProcessDpiAwarenessCtx.Call(^uintptr(3))
	}
}

func scaledWindowSize(logicalW, logicalH uint) (uint, uint) {
	dpi := uint(96)
	if procGetDpiForSystem.Find() == nil {
		if r, _, _ := procGetDpiForSystem.Call(); r >= 96 && r <= 480 {
			dpi = uint(r)
		}
	}
	w := (logicalW * dpi) / 96
	h := (logicalH * dpi) / 96

	var work winRect
	if r, _, _ := procSystemParametersInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&work)), 0); r != 0 {
		maxW := uint(work.Right - work.Left)
		maxH := uint(work.Bottom - work.Top)
		if maxW > 40 && w > maxW-32 {
			w = maxW - 32
		}
		if maxH > 40 && h > maxH-32 {
			h = maxH - 32
		}
	}
	return w, h
}

// prepareServerWindowsWebViewRunDir prepares an isolated, reparse-verified, High-IL-locked
// WebView2 user-data directory and fails closed if preparation fails so WebView2 never
// falls back to an unverified default DataPath under %APPDATA%.
func prepareServerWindowsWebViewRunDir(override string) (string, bool, error) {
	trimmedOverride := strings.TrimSpace(override)
	wvDataDir, managedWebViewDir := infra.PrepareWindowsWebViewRunDir("webview2-console", trimmedOverride)
	if strings.TrimSpace(wvDataDir) == "" || (trimmedOverride == "" && !managedWebViewDir) {
		if managedWebViewDir && strings.TrimSpace(wvDataDir) != "" {
			infra.CleanupWindowsWebViewRunDir(wvDataDir)
		}
		return "", false, errors.New("初始化 WebView2 安全运行目录失败，已拒绝回退至未受保护的默认缓存目录")
	}
	return wvDataDir, managedWebViewDir, nil
}

type serverWndHook struct {
	hwnd        uintptr
	origWndProc uintptr
	restoreMsg  uintptr
	restored    atomic.Bool
}

func (h *serverWndHook) restoreOrigWndProc() {
	if h == nil || h.hwnd == 0 || h.origWndProc == 0 {
		return
	}
	if !h.restored.CompareAndSwap(false, true) {
		return
	}
	wndProcIdx := int32(gwlpWndProc)
	_, _, _ = procSetWindowLongPtrW.Call(h.hwnd, uintptr(wndProcIdx), h.origWndProc)
}

var (
	serverHookMu sync.RWMutex
	serverHooks  = map[uintptr]*serverWndHook{}
	serverHookCB = syscall.NewCallback(serverWindowSubclassProc)
)

func restoreServerWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	iconic, _, _ := procIsIconic.Call(hwnd)
	if iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	} else {
		_, _, _ = procShowWindow.Call(hwnd, swShow)
	}
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

func serverWindowSubclassProc(hwnd, msg, wp, lp uintptr) uintptr {
	serverHookMu.RLock()
	h := serverHooks[hwnd]
	serverHookMu.RUnlock()

	if h != nil {
		if h.restoreMsg != 0 && msg == h.restoreMsg {
			restoreServerWindow(hwnd)
			return 0
		}
		if msg == wmNcDestroy {
			orig := h.origWndProc
			h.restoreOrigWndProc()
			serverHookMu.Lock()
			delete(serverHooks, hwnd)
			serverHookMu.Unlock()
			if orig != 0 {
				ret, _, _ := procCallWindowProcW.Call(orig, hwnd, msg, wp, lp)
				return ret
			}
		}
		ret, _, _ := procCallWindowProcW.Call(h.origWndProc, hwnd, msg, wp, lp)
		return ret
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wp, lp)
	return ret
}

type winConsoleController struct {
	mu          sync.Mutex
	w           webview2.WebView
	hwnd        uintptr
	done        <-chan struct{}
	closed      bool
	exitPending bool
	cancel      context.CancelFunc
}

func (c *winConsoleController) attach(w webview2.WebView, hwnd uintptr, done <-chan struct{}) {
	c.mu.Lock()
	c.w = w
	c.hwnd = hwnd
	c.done = done
	pending := c.exitPending
	c.mu.Unlock()
	if pending {
		c.closeWebView(w, hwnd, done)
	}
}

func (c *winConsoleController) markClosed() {
	c.mu.Lock()
	c.closed = true
	c.w = nil
	c.hwnd = 0
	c.mu.Unlock()
}

func (c *winConsoleController) requestExit() {
	c.mu.Lock()
	if c.closed || c.exitPending {
		c.mu.Unlock()
		return
	}
	c.exitPending = true
	w := c.w
	hwnd := c.hwnd
	done := c.done
	cancel := c.cancel
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if w != nil {
		c.closeWebView(w, hwnd, done)
	}
}

func (c *winConsoleController) closeWebView(w webview2.WebView, hwnd uintptr, done <-chan struct{}) {
	w.Dispatch(func() {
		c.mu.Lock()
		closed := c.closed
		curW := c.w
		c.mu.Unlock()
		if !closed && curW != nil {
			curW.Destroy()
		}
	})
	if hwnd == 0 || done == nil {
		return
	}
	go func() {
		// Fallback to window-targeted WM_CLOSE if a modal Win32 loop drops PostThreadMessageW.
		first := time.NewTimer(250 * time.Millisecond)
		defer first.Stop()
		select {
		case <-done:
			return
		case <-first.C:
			c.mu.Lock()
			stillOpen := !c.closed && c.hwnd == hwnd
			c.mu.Unlock()
			if stillOpen {
				_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
			}
		}

		second := time.NewTimer(1500 * time.Millisecond)
		defer second.Stop()
		select {
		case <-done:
			return
		case <-second.C:
			c.mu.Lock()
			stillOpen := !c.closed && c.w != nil
			curW := c.w
			c.mu.Unlock()
			if stillOpen {
				curW.Dispatch(func() {
					curW.Terminate()
				})
				_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
			}
		}
	}()
}

// ActivateExistingInstance checks whether another server console GUI instance already holds
// the single-instance mutex and, if so, broadcasts the restore window message to wake it without
// triggering a redundant UAC prompt.
func ActivateExistingInstance() bool {
	restoreMsgStr, _ := windows.UTF16PtrFromString(serverInstanceRestoreMsg)
	restoreMsg, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(restoreMsgStr)))

	mutexName, _ := windows.UTF16PtrFromString(serverInstanceMutexName)
	h, err := windows.CreateMutex(nil, false, mutexName)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if h != 0 {
			_ = windows.CloseHandle(h)
		}
		if restoreMsg != 0 {
			_, _, _ = procPostMessageW.Call(hwndBroadcast, restoreMsg, 0, 0)
		}
		return true
	}
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
	return false
}

// ShowStartupError displays a concise native Win32 error dialog for fatal startup failures.
func ShowStartupError(title, message string) {
	t := strings.TrimSpace(title)
	if t == "" {
		t = version.ServerProductName
	}
	tPtr, _ := windows.UTF16PtrFromString(t)
	mPtr, _ := windows.UTF16PtrFromString(message)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbOK|mbIconError)
}

// Run starts the loopback management API server and opens the Windows WebView2 console
// (or prints the authenticated local URL when opts.Headless is enabled).
func Run(ctx context.Context, backend Backend, opts RunOptions) error {
	var (
		mutexHandle windows.Handle
		restoreMsg  uintptr
	)
	if !opts.Headless {
		restoreMsgStr, _ := windows.UTF16PtrFromString(serverInstanceRestoreMsg)
		restoreMsg, _, _ = procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(restoreMsgStr)))

		mutexName, _ := windows.UTF16PtrFromString(serverInstanceMutexName)
		h, err := windows.CreateMutex(nil, false, mutexName)
		if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			if h != 0 {
				_ = windows.CloseHandle(h)
			}
			if restoreMsg != 0 {
				_, _, _ = procPostMessageW.Call(hwndBroadcast, restoreMsg, 0, 0)
			}
			return nil
		}
		if h != 0 {
			mutexHandle = h
			defer func() {
				if mutexHandle != 0 {
					_ = windows.CloseHandle(mutexHandle)
				}
			}()
		}
	}

	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	var pendingWebViewPurge atomic.Bool
	ctrl := &winConsoleController{cancel: runCancel}
	srvOpts := ServerOptions{
		ListenAddr:    opts.ListenAddr,
		OnRequestExit: ctrl.requestExit,
		OnUninstallPurge: func() {
			pendingWebViewPurge.Store(true)
			if opts.Headless {
				_ = cleanupWindowsServerWebViewDirsFn(opts.WebViewDataDir)
			}
		},
	}
	srv, err := NewServer(backend, srvOpts)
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

	if opts.Headless {
		fmt.Printf("%s Web 管理控制台已启动\n", version.ServerProductName)
		fmt.Printf("本地认证访问地址：%s\n", srv.HandshakeURL())
		fmt.Println("提示：链接含一次性认证令牌，按 Ctrl+C 停止控制台。")
		select {
		case <-runCtx.Done():
			return nil
		case err := <-serveErrCh:
			return err
		}
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	enablePerMonitorDPIAwareness()

	title := strings.TrimSpace(opts.Title)
	if title == "" {
		title = version.ServerProductName
	}
	wPx, hPx := scaledWindowSize(defaultWindowWidth, defaultWindowHeight)
	minWPx, minHPx := scaledWindowSize(minWindowWidth, minWindowHeight)

	wvDataDir, managedWebViewDir, wvErr := prepareServerWindowsWebViewRunDir(opts.WebViewDataDir)
	if wvErr != nil {
		return wvErr
	}
	defer func() {
		if managedWebViewDir {
			infra.CleanupWindowsWebViewRunDir(wvDataDir)
			managedWebViewDir = false
		}
		if pendingWebViewPurge.Load() {
			_ = cleanupWindowsServerWebViewDirsFn(wvDataDir)
		}
	}()
	w := newWebView2Fn(webview2.WebViewOptions{
		Debug:     opts.Debug,
		AutoFocus: true,
		DataPath:  wvDataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  title,
			Width:  wPx,
			Height: hPx,
			IconId: 1,
			Center: true,
		},
	})
	if w == nil {
		if managedWebViewDir {
			infra.CleanupWindowsWebViewRunDir(wvDataDir)
			managedWebViewDir = false
		}
		return runWindowsBrowserFallbackFn(runCtx, srv, serveErrCh, title)
	}

	hwnd := uintptr(w.Window())
	srv.SetSaveFileFunc(makeNativeSaveFileDialog(hwnd))
	var hook *serverWndHook
	if hwnd != 0 && restoreMsg != 0 {
		if procChangeWindowMessageFilter.Find() == nil {
			_, _, _ = procChangeWindowMessageFilter.Call(hwnd, restoreMsg, msgfltAllow, 0)
		}
		wndProcIdx := int32(gwlpWndProc)
		if origProc, _, _ := procSetWindowLongPtrW.Call(hwnd, uintptr(wndProcIdx), serverHookCB); origProc != 0 {
			hook = &serverWndHook{
				hwnd:        hwnd,
				origWndProc: origProc,
				restoreMsg:  restoreMsg,
			}
			serverHookMu.Lock()
			serverHooks[hwnd] = hook
			serverHookMu.Unlock()
		}
	}

	w.SetSize(int(minWPx), int(minHPx), webview2.HintMin)
	w.Init(srv.WebViewTokenInitScript())
	w.Navigate(srv.BaseURL() + "/")

	doneWatch := make(chan struct{})
	ctrl.attach(w, hwnd, doneWatch)
	go func() {
		select {
		case <-runCtx.Done():
			ctrl.requestExit()
		case <-doneWatch:
		}
	}()

	w.Run()
	ctrl.markClosed()
	close(doneWatch)
	if hook != nil {
		hook.restoreOrigWndProc()
		serverHookMu.Lock()
		delete(serverHooks, hwnd)
		serverHookMu.Unlock()
	}
	if mutexHandle != 0 {
		_ = windows.CloseHandle(mutexHandle)
		mutexHandle = 0
	}
	return nil
}

const (
	fallbackBrowserProfilePrefix = "enterprisevpn-console-browser-"
	fallbackAuthRedirectPrefix   = "enterprisevpn-auth-"
)

func sweepStaleWindowsBrowserProfiles(tempRoot string) {
	if strings.TrimSpace(tempRoot) == "" {
		return
	}
	entries, err := os.ReadDir(tempRoot)
	if err != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() {
			continue
		}
		var (
			rest           string
			isAuthRedirect bool
		)
		switch {
		case strings.HasPrefix(name, fallbackBrowserProfilePrefix):
			rest = strings.TrimPrefix(name, fallbackBrowserProfilePrefix)
		case strings.HasPrefix(name, fallbackAuthRedirectPrefix):
			rest = strings.TrimPrefix(name, fallbackAuthRedirectPrefix)
			isAuthRedirect = true
		default:
			continue
		}
		hasPID := false
		if parts := strings.SplitN(rest, "-", 2); len(parts) == 2 {
			if pid, err := strconv.Atoi(parts[0]); err == nil && pid > 0 {
				hasPID = true
				if infra.IsWindowsProcessAlive(pid) {
					continue
				}
			}
		}
		full := filepath.Join(tempRoot, name)
		if isAuthRedirect && !hasPID {
			info, ierr := os.Lstat(full)
			if ierr != nil || time.Since(info.ModTime()) < 30*time.Second {
				continue
			}
		}
		_ = infra.SafeRemoveWindowsSubtree(full)
	}
}

func createWindowsAuthRedirectFile(targetURL string) (string, func(), error) {
	htmlBytes, err := unixdesktop.BuildAuthRedirectHTML(targetURL, "正在连接本地控制台...", "正在打开本地安全管理控制台...")
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", fmt.Sprintf("%s%d-*", fallbackAuthRedirectPrefix, os.Getpid()))
	if err != nil {
		return "", nil, err
	}
	success := false
	defer func() {
		if !success {
			_ = infra.SafeRemoveWindowsSubtree(dir)
		}
	}()
	if err := infra.CheckNotReparsePoint(dir); err != nil {
		return "", nil, err
	}
	elevated := infra.IsCurrentProcessAdmin()
	if elevated {
		if err := infra.LockWindowsCurrentUserBrowserDir(dir); err != nil {
			return "", nil, err
		}
	}
	filePath := filepath.Join(dir, "launch.html")
	f, err := os.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", nil, err
	}
	if _, err := f.Write(htmlBytes); err != nil {
		_ = f.Close()
		return "", nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		return "", nil, err
	}
	if elevated {
		if err := infra.LockWindowsCurrentUserBrowserFile(filePath); err != nil {
			return "", nil, err
		}
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = infra.SafeRemoveWindowsSubtree(dir)
		})
	}
	success = true
	return localFilePathToURL(filePath), cleanup, nil
}

// prepareSafeWindowsTempProfileDir creates an isolated temporary browser/WebView2 profile directory,
// verifies its entire ancestor chain has no reparse points, locks its ACL with a protected
// WebView2/browser-compatible user-private DACL (Administrators + SYSTEM + current token user)
// when running elevated, and returns a handle-anchored SafeRemoveWindowsSubtree cleanup callback.
func prepareSafeWindowsTempProfileDir(prefix string) (string, func(), error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", nil, err
	}
	if err := infra.CheckNotReparsePoint(dir); err != nil {
		return "", nil, err
	}
	if infra.IsCurrentProcessAdmin() {
		if err := infra.LockWindowsCurrentUserBrowserDir(dir); err != nil {
			_ = infra.SafeRemoveWindowsSubtree(dir)
			return "", nil, err
		}
		if err := infra.CheckNotReparsePoint(dir); err != nil {
			return "", nil, err
		}
	}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			_ = infra.SafeRemoveWindowsSubtree(dir)
		})
	}
	return dir, cleanup, nil
}

func runWindowsBrowserFallback(ctx context.Context, srv *Server, serveErrCh <-chan error, title string) error {
	targetURL := srv.HandshakeURL()
	// Never spawn a full Edge/Chrome browser process with an elevated Administrator token
	// when WebView2 Runtime is missing; surface the one-time URL so the operator can open it
	// from their normal non-elevated browser instead.
	if !isServerHostAdminFn() {
		browserPath := findWindowsChromiumBrowser()
		if browserPath != "" {
			redirectURL, cleanupRedirect, redirectErr := createWindowsAuthRedirectFile(targetURL)
			if redirectErr == nil {
				cleanupTimer := time.AfterFunc(15*time.Second, cleanupRedirect)
				defer func() {
					cleanupTimer.Stop()
					cleanupRedirect()
				}()

				sweepStaleWindowsBrowserProfiles(os.TempDir())
				profileDir, cleanupProfile, profileErr := prepareSafeWindowsTempProfileDir(fmt.Sprintf("%s%d-*", fallbackBrowserProfilePrefix, os.Getpid()))
				if profileErr == nil {
					defer cleanupProfile()
					args := []string{
						"--app=" + redirectURL,
						fmt.Sprintf("--window-size=%d,%d", defaultWindowWidth, defaultWindowHeight),
						"--no-first-run",
						"--no-default-browser-check",
						"--disable-extensions",
						"--user-data-dir=" + profileDir,
					}
					cmd := exec.CommandContext(ctx, browserPath, args...)
					cmd.SysProcAttr = &syscall.SysProcAttr{
						CreationFlags: windows.CREATE_NO_WINDOW,
					}
					if err := cmd.Start(); err == nil {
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
						case <-ctx.Done():
							killAndWait()
							return nil
						case <-waitCh:
							return nil
						case err := <-serveErrCh:
							killAndWait()
							return err
						}
					}
				}
			}
		}
	}

	reason := "当前系统未安装 Microsoft Edge WebView2 Runtime，且未检测到可用的 Edge/Chrome 浏览器。"
	if isServerHostAdminFn() {
		reason = "当前系统未安装 Microsoft Edge WebView2 Runtime；出于安全限制，管理员权限下不会直接拉起高权限浏览器。"
	}
	// Copy the one-time URL to the clipboard automatically so the operator can paste it directly
	// into a normal-privilege browser, and offer Yes/No loop (Yes = reissue & copy fresh URL while
	// keeping the console server alive; No = stop local console cleanly without affecting VPN service).
	curURL := targetURL
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-serveErrCh:
			return err
		default:
		}
		copied := copyTextToWindowsClipboard(curURL)
		clipHint := "（已自动复制到系统剪贴板，可直接在浏览器地址栏粘贴访问）"
		if !copied {
			clipHint = "（可按 Ctrl+C 复制本对话框文本后在浏览器中访问）"
		}
		msg := fmt.Sprintf(
			"%s\n\n"+
				"本地管理控制台正在后台运行，请使用普通权限浏览器访问以下一次性认证地址%s：\n%s\n\n"+
				"• 请保持本提示框打开直至管理操作完成。\n"+
				"• 点击「是」：重新签发新的认证链接并复制到剪贴板（继续运行）。\n"+
				"• 点击「否」：安全关闭本地管理控制台（不影响后台 VPN 系统服务）。\n\n"+
				"建议安装 Microsoft Edge WebView2 Runtime 以获得完整桌面体验。",
			reason,
			clipHint,
			curURL,
		)
		if !showWin32YesNoMessageBox(title, msg) {
			return nil
		}
		if nextURL, err := srv.ReissueHandshakeURL(); err == nil && nextURL != "" {
			curURL = nextURL
		}
	}
}

func isOwnedByWindowsAdminOrSystemReadOnly(candidate string) bool {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return false
	}
	pathPtr, err := windows.UTF16PtrFromString(candidate)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return false
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return false
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	return owner.Equals(adminSID) || owner.Equals(systemSID)
}

func findWindowsChromiumBrowser() string {
	pf86 := strings.TrimSpace(os.Getenv("ProgramFiles(x86)"))
	pf := strings.TrimSpace(os.Getenv("ProgramFiles"))

	var candidates []string
	addIfSafeBase := func(base string, elems ...string) {
		if base == "" || !filepath.IsAbs(base) || infra.IsUnderUserProfile(base) {
			return
		}
		parts := append([]string{base}, elems...)
		candidates = append(candidates, filepath.Join(parts...))
	}

	addIfSafeBase(pf86, "Microsoft", "Edge", "Application", "msedge.exe")
	addIfSafeBase(pf, "Microsoft", "Edge", "Application", "msedge.exe")
	addIfSafeBase(pf, "Google", "Chrome", "Application", "chrome.exe")
	addIfSafeBase(pf86, "Google", "Chrome", "Application", "chrome.exe")

	for _, candidate := range candidates {
		if err := infra.CheckNotReparsePoint(candidate); err != nil {
			continue
		}
		st, err := os.Lstat(candidate)
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if !isOwnedByWindowsAdminOrSystemReadOnly(candidate) {
			continue
		}
		if err := infra.EnsureAdminOwnershipWindows(candidate); err != nil {
			continue
		}
		return candidate
	}
	return ""
}

func showWin32MessageBox(title, message string) {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(message)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbOK|mbIconInformation)
}

func showWin32YesNoMessageBox(title, message string) bool {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(message)
	res, _, _ := procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbYesNo|mbIconInformation)
	return res == idYes
}

func copyTextToWindowsClipboard(text string) bool {
	u16, err := syscall.UTF16FromString(text)
	if err != nil || len(u16) == 0 {
		return false
	}
	byteLen := uintptr(len(u16) * 2)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r1, _, _ := procOpenClipboard.Call(0)
	if r1 == 0 {
		return false
	}
	defer procCloseClipboard.Call()
	_, _, _ = procEmptyClipboard.Call()

	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return false
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return false
	}
	_, _, _ = procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&u16[0])), byteLen)
	runtime.KeepAlive(u16)
	_, _, _ = procGlobalUnlock.Call(hMem)

	setRes, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem)
	if setRes == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return false
	}
	return true
}

func buildWin32FileFilter(filename string) []uint16 {
	ext := strings.ToLower(filepath.Ext(filename))
	var pairs []string
	switch ext {
	case ".exe":
		pairs = []string{"Windows 可执行程序 (*.exe)", "*.exe", "所有文件 (*.*)", "*.*"}
	case ".ovpn":
		pairs = []string{"OpenVPN 配置文件 (*.ovpn)", "*.ovpn", "所有文件 (*.*)", "*.*"}
	case ".zip":
		pairs = []string{"ZIP 备份归档 (*.zip)", "*.zip", "所有文件 (*.*)", "*.*"}
	default:
		pairs = []string{"所有文件 (*.*)", "*.*"}
	}
	var out []uint16
	for _, s := range pairs {
		u16, _ := syscall.UTF16FromString(s)
		out = append(out, u16...)
	}
	out = append(out, 0)
	return out
}

var nativeSaveDialogMu sync.Mutex

func makeNativeSaveFileDialog(ownerHWND uintptr) SaveFileFunc {
	return func(suggestedName string, data []byte, sensitive bool) (string, bool, error) {
		return saveArtifactNativeDialogWithOwner(ownerHWND, suggestedName, data, sensitive)
	}
}

func saveArtifactNativeDialogWithOwner(ownerHWND uintptr, suggestedName string, data []byte, sensitive bool) (string, bool, error) {
	nativeSaveDialogMu.Lock()
	defer nativeSaveDialogMu.Unlock()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	const bufLen = 4096
	fileBuf := make([]uint16, bufLen)
	nameU16, err := syscall.UTF16FromString(suggestedName)
	if err != nil {
		return "", false, err
	}
	if len(nameU16) < bufLen {
		copy(fileBuf, nameU16)
	}

	filterU16 := buildWin32FileFilter(suggestedName)
	titleU16, _ := syscall.UTF16PtrFromString("保存导出的安全接入产物")

	var defExtPtr *uint16
	if ext := strings.TrimPrefix(filepath.Ext(suggestedName), "."); ext != "" {
		defExtPtr, _ = syscall.UTF16PtrFromString(ext)
	}

	ofn := openFileNameW{
		lStructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:    ownerHWND,
		lpstrFilter:  &filterU16[0],
		nFilterIndex: 1,
		lpstrFile:    &fileBuf[0],
		nMaxFile:     bufLen,
		lpstrTitle:   titleU16,
		flags:        ofnExplorer | ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir,
		lpstrDefExt:  defExtPtr,
	}

	ret, _, _ := procGetSaveFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		return "", true, nil
	}

	destPath := syscall.UTF16ToString(fileBuf)
	if destPath == "" {
		return "", true, nil
	}

	if err := writeFileAtomically(destPath, data, sensitive); err != nil {
		return "", false, err
	}
	return destPath, false, nil
}

func checkPathNotReparsePoint(p string) error {
	abs, err := filepath.Abs(p)
	if err != nil {
		return err
	}
	cur := abs
	for {
		u16, uerr := windows.UTF16PtrFromString(cur)
		if uerr == nil {
			attrs, aerr := windows.GetFileAttributes(u16)
			if aerr == nil && attrs != windows.INVALID_FILE_ATTRIBUTES && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return fmt.Errorf("拒绝写入符号链接或目录联接点路径：%s", cur)
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func writeFileAtomically(destPath string, data []byte, sensitive bool) error {
	if err := checkPathNotReparsePoint(destPath); err != nil {
		return err
	}
	dir := filepath.Dir(destPath)
	tmp, err := os.CreateTemp(dir, ".ovpn-export-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	// Lock sensitive exports (e.g., server backup ZIP containing CA private key) with a
	// protected user/admin-only DACL BEFORE writing secret bytes to disk, and re-assert after
	// atomic replace so wide directory or pre-existing file ACLs never leak private keys.
	if sensitive {
		if err := infra.LockWindowsCurrentUserBrowserFile(tmpPath); err != nil {
			_ = tmp.Close()
			return err
		}
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	srcPtr, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return err
	}
	dstPtr, err := windows.UTF16PtrFromString(destPath)
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(srcPtr, dstPtr, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return err
	}
	if sensitive {
		if err := infra.LockWindowsCurrentUserBrowserFile(destPath); err != nil {
			return err
		}
	}
	success = true
	return nil
}

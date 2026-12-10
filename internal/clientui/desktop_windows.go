//go:build windows

package clientui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"golang.org/x/sys/windows"

	"ovpn-manager/internal/clientengine"
	"ovpn-manager/internal/infra"
	"ovpn-manager/internal/version"
)

const (
	gwlStyle          = -16
	gwlExStyle        = -20
	gwlpWndProc       = -4
	wsThickFrame      = 0x00040000
	wsMaximizeBox     = 0x00010000
	swHide            = 0
	swShow            = 5
	swRestore         = 9
	swpNoZOrder       = 0x0004
	swpFrameChanged   = 0x0020
	spiGetWorkArea    = 0x0030
	hwndBroadcast     = 0xffff
	msgfltAllow       = 1
	mbOKError         = 0x00000000
	mbIconError       = 0x00000010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmNcDestroy       = 0x0082
)

type mainWndHook struct {
	hwnd          uintptr
	origWndProc   uintptr
	restoreMsg    uintptr
	canHideToTray bool
	forceExit     atomic.Bool
	balloonSent   atomic.Bool
	restored      atomic.Bool
	isActive      func() bool
	onHidden      func()
	onRestored    func()
	onClose       func()
	onEndSession  func()
}

func (h *mainWndHook) restoreOrigWndProc() {
	if h == nil || h.hwnd == 0 || h.origWndProc == 0 {
		return
	}
	if !h.restored.CompareAndSwap(false, true) {
		return
	}
	wndProcIdx := int32(gwlpWndProc)
	_, _, _ = procSetWindowLongPtrW.Call(h.hwnd, uintptr(wndProcIdx), h.origWndProc)
}

func (h *mainWndHook) shouldHideOnClose() bool {
	if h == nil || h.forceExit.Load() || !h.canHideToTray || h.isActive == nil {
		return false
	}
	return h.isActive()
}

var (
	mainHookMu sync.RWMutex
	mainHooks  = map[uintptr]*mainWndHook{}
	mainHookCB = syscall.NewCallback(mainWindowSubclassProc)
)

func mainWindowSubclassProc(hwnd, msg, wp, lp uintptr) uintptr {
	mainHookMu.RLock()
	h := mainHooks[hwnd]
	mainHookMu.RUnlock()

	if h != nil {
		if h.restoreMsg != 0 && msg == h.restoreMsg {
			restoreMainWindow(hwnd)
			if h.onRestored != nil {
				h.onRestored()
			}
			return 0
		}
		switch msg {
		case wmQueryEndSession:
			return 1
		case wmEndSession:
			if wp != 0 {
				h.forceExit.Store(true)
				if h.onEndSession != nil {
					h.onEndSession()
				}
			}
			return 0
		case wmClose:
			if h.shouldHideOnClose() {
				_, _, _ = procShowWindow.Call(hwnd, swHide)
				if h.onHidden != nil {
					h.onHidden()
				}
				return 0
			}
			if h.onClose != nil {
				h.onClose()
			}
		case wmNcDestroy:
			orig := h.origWndProc
			h.restoreOrigWndProc()
			mainHookMu.Lock()
			delete(mainHooks, hwnd)
			mainHookMu.Unlock()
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

func restoreMainWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procShowWindow.Call(hwnd, swRestore)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

func applyFixedClientWindowSize(hwnd uintptr, logicalW, logicalH int) {
	if hwnd == 0 {
		return
	}
	styleIdx := int32(gwlStyle)
	exStyleIdx := int32(gwlExStyle)
	style, _, _ := procGetWindowLongPtrW.Call(hwnd, uintptr(styleIdx))
	exStyle, _, _ := procGetWindowLongPtrW.Call(hwnd, uintptr(exStyleIdx))
	style &^= (wsThickFrame | wsMaximizeBox)
	_, _, _ = procSetWindowLongPtrW.Call(hwnd, uintptr(styleIdx), style)

	dpi := uintptr(96)
	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 96 {
			dpi = d
		}
	}
	physW := int32(int(logicalW) * int(dpi) / 96)
	physH := int32(int(logicalH) * int(dpi) / 96)

	rc := rectW32{right: physW, bottom: physH}
	if procAdjustWindowRectDpi.Find() == nil {
		_, _, _ = procAdjustWindowRectDpi.Call(uintptr(unsafe.Pointer(&rc)), style, 0, exStyle, dpi)
	} else {
		_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), style, 0, exStyle)
	}
	outerW := rc.right - rc.left
	outerH := rc.bottom - rc.top

	var work rectW32
	r, _, _ := procSystemParametersInfo.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&work)), 0)
	var posX, posY int32
	if r != 0 && work.right > work.left && work.bottom > work.top {
		posX = work.left + (work.right-work.left-outerW)/2
		posY = work.top + (work.bottom-work.top-outerH)/2
		if posX < work.left {
			posX = work.left
		}
		if posY < work.top {
			posY = work.top
		}
	}

	_, _, _ = procSetWindowPos.Call(
		hwnd,
		0,
		uintptr(posX),
		uintptr(posY),
		uintptr(outerW),
		uintptr(outerH),
		swpNoZOrder|swpFrameChanged,
	)
}

func waitForProcessExit(pid int, timeoutMs uint32) {
	if pid <= 0 || pid == os.Getpid() {
		return
	}
	h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	_, _ = windows.WaitForSingleObject(h, timeoutMs)
}

// hardenWindowsWebViewProfileDir verifies that dir and its full ancestor chain contain zero
// symlinks or NTFS reparse points, and locks dir with a protected WebView2-compatible DACL
// (Administrators + SYSTEM + current token user SID) when running elevated.
func hardenWindowsWebViewProfileDir(dir string, isAdminFn func() bool, lockDirFn func(string) error) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("WebView2 数据目录不能为空")
	}
	if err := infra.CheckNotReparsePoint(dir); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("检查 WebView2 数据目录失败: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("WebView2 数据路径不是目录: %s", dir)
	}
	if isAdminFn == nil {
		isAdminFn = infra.IsCurrentProcessAdmin
	}
	if isAdminFn() {
		if lockDirFn == nil {
			lockDirFn = infra.LockWindowsCurrentUserBrowserDir
		}
		if err := lockDirFn(dir); err != nil {
			return err
		}
		if err := infra.CheckNotReparsePoint(dir); err != nil {
			return err
		}
	}
	return nil
}

func safeCleanupWindowsWebViewRunDir(dir string) {
	if strings.TrimSpace(dir) == "" {
		return
	}
	if err := infra.CheckNotReparsePoint(dir); err != nil {
		return
	}
	infra.CleanupWindowsWebViewRunDir(dir)
}

type winDesktopController struct {
	mu          sync.Mutex
	wv          webview2.WebView
	hwnd        uintptr
	done        <-chan struct{}
	tray        *SystemTray
	hook        *mainWndHook
	hostHidden  bool
	closed      bool
	exitPending bool
}

func hostVisibilityEvalScript(visible bool) string {
	if visible {
		return "window.__evpnInitialHidden=false;if(typeof window.__evpnSetHostVisible==='function'){window.__evpnSetHostVisible(true);}"
	}
	return "window.__evpnInitialHidden=true;if(typeof window.__evpnSetHostVisible==='function'){window.__evpnSetHostVisible(false);}"
}

func (c *winDesktopController) isHostHidden() bool {
	c.mu.Lock()
	hidden := c.hostHidden
	c.mu.Unlock()
	return hidden
}

func (c *winDesktopController) setInitialHidden() {
	c.mu.Lock()
	c.hostHidden = true
	wv := c.wv
	closed := c.closed
	c.mu.Unlock()
	if closed || wv == nil {
		return
	}
	wv.Init("window.__evpnInitialHidden = true;")
}

func (c *winDesktopController) setHostVisible(visible bool) {
	c.mu.Lock()
	c.hostHidden = !visible
	wv := c.wv
	closed := c.closed
	c.mu.Unlock()
	if closed || wv == nil {
		return
	}
	js := hostVisibilityEvalScript(visible)
	wv.Dispatch(func() {
		c.mu.Lock()
		stillOpen := !c.closed && c.wv == wv
		c.mu.Unlock()
		if stillOpen {
			wv.Eval(js)
		}
	})
}

func (c *winDesktopController) requestExit() {
	c.mu.Lock()
	if c.closed || c.exitPending {
		c.mu.Unlock()
		return
	}
	c.exitPending = true
	h := c.hook
	wv := c.wv
	hwnd := c.hwnd
	done := c.done
	c.mu.Unlock()

	if h != nil {
		h.forceExit.Store(true)
	}
	if wv != nil {
		wv.Dispatch(func() {
			c.mu.Lock()
			if c.closed {
				c.mu.Unlock()
				return
			}
			t := c.tray
			w := c.wv
			c.mu.Unlock()
			if t != nil {
				t.Close()
			}
			if w != nil {
				w.Destroy()
			}
		})
		if hwnd != 0 && done != nil {
			go func() {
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
					stillOpen := !c.closed && c.wv != nil
					w := c.wv
					c.mu.Unlock()
					if stillOpen {
						w.Dispatch(func() {
							w.Terminate()
						})
						_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
					}
				}
			}()
		}
	}
}

func (c *winDesktopController) updateTrayTooltip(tip string) {
	c.mu.Lock()
	t := c.tray
	closed := c.closed
	c.mu.Unlock()
	if !closed && t != nil {
		t.UpdateTooltip(tip)
	}
}

func (c *winDesktopController) closeTray() {
	c.mu.Lock()
	t := c.tray
	c.mu.Unlock()
	if t != nil {
		t.Close()
	}
}

func (c *winDesktopController) restoreWindow() {
	c.mu.Lock()
	c.hostHidden = false
	wv := c.wv
	hwnd := c.hwnd
	closed := c.closed
	c.mu.Unlock()
	if closed || wv == nil || hwnd == 0 {
		return
	}
	js := hostVisibilityEvalScript(true)
	wv.Dispatch(func() {
		c.mu.Lock()
		stillOpen := !c.closed && c.hwnd == hwnd && c.wv == wv
		c.mu.Unlock()
		if stillOpen {
			restoreMainWindow(hwnd)
			wv.Eval(js)
		}
	})
}

// WaitForProcessExit blocks up to timeoutMs waiting for pid to terminate.
func WaitForProcessExit(pid int, timeoutMs uint32) {
	waitForProcessExit(pid, timeoutMs)
}

// ActivateExistingInstance checks whether another client instance for the same profile
// is already running (including hidden in the system tray) and broadcasts the restore message
// to bring it forward without prompting UAC again.
func ActivateExistingInstance(profile clientengine.LoadedProfile) bool {
	key := singleInstanceKey(profile)
	restoreMsgStr, _ := windows.UTF16PtrFromString("EnterpriseVPN_Client_Restore_" + key)
	restoreMsg, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(restoreMsgStr)))

	mutexName, _ := windows.UTF16PtrFromString(`Local\EnterpriseVPN_Client_` + key)
	mutexHandle, err := windows.CreateMutex(nil, false, mutexName)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if mutexHandle != 0 {
			_ = windows.CloseHandle(mutexHandle)
		}
		if restoreMsg != 0 {
			_, _, _ = procPostMessageW.Call(hwndBroadcast, restoreMsg, 0, 0)
		}
		return true
	}
	if mutexHandle != 0 {
		_ = windows.CloseHandle(mutexHandle)
	}
	return false
}

// ShowStartupError displays a concise Win32 error message box when startup elevation fails.
func ShowStartupError(title, message string) {
	t := strings.TrimSpace(title)
	if t == "" {
		t = version.ClientProductName
	}
	tPtr, _ := windows.UTF16PtrFromString(t)
	mPtr, _ := windows.UTF16PtrFromString(message)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), mbOKError|mbIconError)
}

func RunDesktop(opts DesktopOptions) error {
	if opts.WaitExitPID > 0 {
		waitForProcessExit(opts.WaitExitPID, 6000)
	}

	key := singleInstanceKey(opts.Profile)
	restoreMsgStr, _ := windows.UTF16PtrFromString("EnterpriseVPN_Client_Restore_" + key)
	restoreMsg, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(restoreMsgStr)))

	mutexName, _ := windows.UTF16PtrFromString(`Local\EnterpriseVPN_Client_` + key)
	mutexHandle, err := windows.CreateMutex(nil, false, mutexName)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		if mutexHandle != 0 {
			_ = windows.CloseHandle(mutexHandle)
		}
		if restoreMsg != 0 {
			_, _, _ = procPostMessageW.Call(hwndBroadcast, restoreMsg, 0, 0)
		}
		return nil
	}
	if mutexHandle != 0 {
		defer func() {
			if mutexHandle != 0 {
				_ = windows.CloseHandle(mutexHandle)
			}
		}()
	}

	engine := opts.Engine
	if engine == nil {
		engine = clientengine.NewSessionEngine(clientengine.EngineOptions{})
	}
	vault := opts.Vault
	if vault == nil {
		vault = clientengine.NewVaultStore("")
	}

	autostartReq, shouldAutostartConnect := prepareAutostartConnect(opts, vault, engine)
	ctrl := &winDesktopController{}
	var pendingWebViewCleanup atomic.Bool

	srv, err := NewServer(ServerOptions{
		Profile:            opts.Profile,
		Vault:              vault,
		Engine:             engine,
		OpenEnvDrawer:      opts.OpenEnvDrawer,
		AutostartAttempted: shouldAutostartConnect,
		IsWindowHidden:     ctrl.isHostHidden,
		OnRequestExit:      ctrl.requestExit,
		OnCleanupComplete: func() {
			pendingWebViewCleanup.Store(true)
		},
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	dataPath, managedDataPath := infra.PrepareWindowsWebViewRunDir("webview2-client", "")
	if err := hardenWindowsWebViewProfileDir(dataPath, nil, nil); err != nil {
		if managedDataPath {
			safeCleanupWindowsWebViewRunDir(dataPath)
		}
		return fmt.Errorf("初始化 WebView2 运行目录安全保护失败: %w", err)
	}

	wv := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  WindowTitle(opts.Profile),
			Width:  WindowLogicalWidth,
			Height: WindowLogicalHeight,
			IconId: clientIconResID,
			Center: true,
		},
	})
	if wv == nil {
		if managedDataPath {
			safeCleanupWindowsWebViewRunDir(dataPath)
		}
		return errors.New("无法初始化 WebView2 桌面运行环境，请确认系统已安装 Microsoft Edge WebView2 Runtime")
	}

	hwnd := uintptr(wv.Window())
	if hwnd != 0 && restoreMsg != 0 && procChangeWindowMessageFilterEx.Find() == nil {
		_, _, _ = procChangeWindowMessageFilterEx.Call(hwnd, restoreMsg, msgfltAllow, 0)
	}
	applyFixedClientWindowSize(hwnd, WindowLogicalWidth, WindowLogicalHeight)

	var exitConfirming atomic.Bool
	tray, trayErr := NewSystemTray(TrayCallbacks{
		OnOpen: func() {
			restoreMainWindow(hwnd)
			ctrl.setHostVisible(true)
		},
		OnDisconnect: func() {
			go engine.Disconnect()
		},
		OnExit: func() {
			go func() {
				if engine.Snapshot().Stage == clientengine.StageConnected {
					if !exitConfirming.CompareAndSwap(false, true) {
						return
					}
					confirmed := confirmExitWhileConnectedWindows()
					exitConfirming.Store(false)
					if !confirmed {
						return
					}
				}
				engine.Shutdown()
				ctrl.requestExit()
			}()
		},
		IsConnected: func() bool {
			return engine.IsTunnelActive()
		},
	})
	if trayErr != nil {
		fmt.Fprintf(os.Stderr, "warning: tray init failed: %v\n", trayErr)
	}

	wndProcIdx := int32(gwlpWndProc)
	origProc, _, _ := procSetWindowLongPtrW.Call(hwnd, uintptr(wndProcIdx), mainHookCB)
	var hook *mainWndHook
	hook = &mainWndHook{
		hwnd:          hwnd,
		origWndProc:   origProc,
		restoreMsg:    restoreMsg,
		canHideToTray: tray != nil,
		isActive:      engine.IsTunnelActive,
		onHidden: func() {
			ctrl.setHostVisible(false)
			if hook.balloonSent.CompareAndSwap(false, true) {
				ctrl.mu.Lock()
				t := ctrl.tray
				ctrl.mu.Unlock()
				if t != nil {
					t.ShowBalloon(version.ClientProductName, "连接仍在后台保持，单击托盘图标可恢复窗口。")
				}
			}
		},
		onRestored: func() {
			ctrl.setHostVisible(true)
		},
		onClose: func() {
			ctrl.closeTray()
		},
		onEndSession: func() {
			engine.Shutdown()
			ctrl.closeTray()
		},
	}

	doneWatch := make(chan struct{})
	ctrl.mu.Lock()
	ctrl.wv = wv
	ctrl.hwnd = hwnd
	ctrl.done = doneWatch
	ctrl.tray = tray
	ctrl.hook = hook
	ctrl.mu.Unlock()

	mainHookMu.Lock()
	mainHooks[hwnd] = hook
	mainHookMu.Unlock()

	var closeOnce sync.Once
	markClosed := func() {
		closeOnce.Do(func() {
			ctrl.mu.Lock()
			ctrl.closed = true
			ctrl.wv = nil
			ctrl.hwnd = 0
			ctrl.hook = nil
			ctrl.mu.Unlock()
			close(doneWatch)
		})
	}

	defer func() {
		engine.SetOnChange(nil)
		markClosed()
		ctrl.mu.Lock()
		t := ctrl.tray
		ctrl.tray = nil
		ctrl.mu.Unlock()

		hook.restoreOrigWndProc()
		mainHookMu.Lock()
		delete(mainHooks, hwnd)
		mainHookMu.Unlock()

		if t != nil {
			t.Close()
		}
		if mutexHandle != 0 {
			_ = windows.CloseHandle(mutexHandle)
			mutexHandle = 0
		}
	}()

	var autostartPendingReveal atomic.Bool
	if shouldAutostartConnect && tray != nil && hwnd != 0 {
		autostartPendingReveal.Store(true)
		ctrl.setInitialHidden()
		_, _, _ = procShowWindow.Call(hwnd, swHide)
	}

	engine.SetOnChange(func(snap clientengine.SessionSnapshot) {
		ctrl.updateTrayTooltip(FormatTrayTooltip(snap))
		if autostartPendingReveal.Load() {
			switch snap.Stage {
			case clientengine.StageConnected, clientengine.StageDisconnected:
				autostartPendingReveal.Store(false)
			case clientengine.StageFailed:
				if autostartPendingReveal.CompareAndSwap(true, false) {
					ctrl.restoreWindow()
				}
			}
		}
	})

	// Start HTTP server only after wv, tray, and hook are fully initialized under ctrl.mu.
	srv.Start()
	wv.Init(srv.WebViewTokenInitScript())
	wv.Navigate(srv.BaseURL() + "/")
	if shouldAutostartConnect {
		if connErr := engine.Connect(autostartReq); connErr != nil {
			if autostartPendingReveal.CompareAndSwap(true, false) {
				ctrl.restoreWindow()
			}
		}
	}
	wv.Run()
	markClosed()

	engine.Shutdown()
	if managedDataPath {
		safeCleanupWindowsWebViewRunDir(dataPath)
	}
	if pendingWebViewCleanup.Load() {
		cleanupCurrent := ""
		if infra.CheckNotReparsePoint(dataPath) == nil {
			cleanupCurrent = dataPath
		}
		_ = infra.CleanupWindowsEnterpriseWebViewDirs("webview2-client", cleanupCurrent)
		_ = infra.SweepAndPruneWindowsWebViewLeafDir(filepath.Join(os.TempDir(), "EnterpriseVPN", "webview2-client"), "")
	}
	return nil
}

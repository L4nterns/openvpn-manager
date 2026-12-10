//go:build windows

package clientui

import (
	"fmt"
	"sync"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"ovpn-manager/internal/version"
)

const (
	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010

	niifInfo    = 0x00000001
	niifNoSound = 0x00000010

	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmCommand       = 0x0111
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B
	wmAppTray       = 0x8000 + 101

	mbYesNo         = 0x00000004
	mbIconQuestion  = 0x00000020
	mbDefButton2    = 0x00000100
	mbTopMost       = 0x00040000
	mbSetForeground = 0x00010000
	idYes           = 6

	mfString    = 0x0000
	mfGrayed    = 0x0001
	mfSeparator = 0x0800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	imageIcon       = 1
	lrDefaultColor  = 0x0000
	lrShared        = 0x8000
	smCxSmIcon      = 49
	smCySmIcon      = 50
	idiApplication  = 32512
	clientIconResID = 1

	idmTrayOpen       = 1001
	idmTrayDisconnect = 1002
	idmTrayExit       = 1003
)

var (
	modShell32Tray                  = windows.NewLazySystemDLL("shell32.dll")
	procShellNotifyIconW            = modShell32Tray.NewProc("Shell_NotifyIconW")
	modUser32                       = windows.NewLazySystemDLL("user32.dll")
	procRegisterClassExW            = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW             = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow               = modUser32.NewProc("DestroyWindow")
	procDefWindowProcW              = modUser32.NewProc("DefWindowProcW")
	procLoadImageW                  = modUser32.NewProc("LoadImageW")
	procGetSystemMetrics            = modUser32.NewProc("GetSystemMetrics")
	procRegisterWindowMsgW          = modUser32.NewProc("RegisterWindowMessageW")
	procChangeWindowMessageFilterEx = modUser32.NewProc("ChangeWindowMessageFilterEx")
	procCreatePopupMenu             = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW                 = modUser32.NewProc("AppendMenuW")
	procSetMenuDefaultItem          = modUser32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenu              = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu                 = modUser32.NewProc("DestroyMenu")
	procGetCursorPos                = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow         = modUser32.NewProc("SetForegroundWindow")
	procPostMessageW                = modUser32.NewProc("PostMessageW")
	procShowWindow                  = modUser32.NewProc("ShowWindow")
	procSetWindowLongPtrW           = modUser32.NewProc("SetWindowLongPtrW")
	procGetWindowLongPtrW           = modUser32.NewProc("GetWindowLongPtrW")
	procCallWindowProcW             = modUser32.NewProc("CallWindowProcW")
	procSetWindowPos                = modUser32.NewProc("SetWindowPos")
	procAdjustWindowRectEx          = modUser32.NewProc("AdjustWindowRectEx")
	procAdjustWindowRectDpi         = modUser32.NewProc("AdjustWindowRectExForDpi")
	procGetDpiForWindow             = modUser32.NewProc("GetDpiForWindow")
	procSystemParametersInfo        = modUser32.NewProc("SystemParametersInfoW")
	procGetWindowRect               = modUser32.NewProc("GetWindowRect")
	procMessageBoxW                 = modUser32.NewProc("MessageBoxW")
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     windows.Handle
	hIcon         windows.Handle
	hCursor       windows.Handle
	hbrBackground windows.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       windows.Handle
}

type pointW32 struct {
	x int32
	y int32
}

type rectW32 struct {
	left   int32
	top    int32
	right  int32
	bottom int32
}

// notifyIconDataW matches Win32 NOTIFYICONDATAW (976 bytes on amd64).
type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

type TrayCallbacks struct {
	OnOpen       func()
	OnDisconnect func()
	OnExit       func()
	IsConnected  func() bool
}

type SystemTray struct {
	mu           sync.Mutex
	hwnd         uintptr
	icon         uintptr
	taskbarMsg   uintptr
	callbacks    TrayCallbacks
	tooltip      string
	lastTooltip  string
	added        bool
	closed       bool
	notifyIconFn func(msg uintptr, nid *notifyIconDataW) (uintptr, error)
}

func (t *SystemTray) callNotifyIcon(msg uintptr, nid *notifyIconDataW) (uintptr, error) {
	if t.notifyIconFn != nil {
		return t.notifyIconFn(msg, nid)
	}
	r1, _, callErr := procShellNotifyIconW.Call(msg, uintptr(unsafe.Pointer(nid)))
	return r1, callErr
}

var (
	trayRegistryMu sync.RWMutex
	trayRegistry   = map[uintptr]*SystemTray{}
	trayWndProcCB  = syscall.NewCallback(trayWndProc)
	trayClassOnce  sync.Once
	trayClassName  = "EnterpriseVPNClientTrayWnd"
)

func copyUTF16Fixed(dst []uint16, s string) {
	for i := range dst {
		dst[i] = 0
	}
	if len(dst) <= 1 || s == "" {
		return
	}
	encoded := utf16.Encode([]rune(s))
	limit := len(dst) - 1
	if len(encoded) > limit {
		encoded = encoded[:limit]
	}
	copy(dst, encoded)
}

func loadTrayIcon(hInst windows.Handle) uintptr {
	cx, _, _ := procGetSystemMetrics.Call(smCxSmIcon)
	cy, _, _ := procGetSystemMetrics.Call(smCySmIcon)
	if cx == 0 {
		cx = 16
	}
	if cy == 0 {
		cy = 16
	}
	icon, _, _ := procLoadImageW.Call(
		uintptr(hInst),
		uintptr(clientIconResID),
		imageIcon,
		cx,
		cy,
		lrDefaultColor|lrShared,
	)
	if icon != 0 {
		return icon
	}
	fallback, _, _ := procLoadImageW.Call(0, idiApplication, imageIcon, cx, cy, lrShared)
	return fallback
}

func NewSystemTray(callbacks TrayCallbacks) (*SystemTray, error) {
	var hInst windows.Handle
	_ = windows.GetModuleHandleEx(0, nil, &hInst)

	classPtr, err := windows.UTF16PtrFromString(trayClassName)
	if err != nil {
		return nil, err
	}
	trayClassOnce.Do(func() {
		wc := wndClassExW{
			cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			lpfnWndProc:   trayWndProcCB,
			hInstance:     hInst,
			lpszClassName: classPtr,
		}
		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})

	titlePtr, _ := windows.UTF16PtrFromString(version.ClientProductName)
	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(classPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		0,
		0, 0, 0, 0,
		0, 0,
		uintptr(hInst),
		0,
	)
	if hwnd == 0 {
		return nil, fmt.Errorf("创建托盘消息窗口失败: %w", callErr)
	}

	tbStr, _ := windows.UTF16PtrFromString("TaskbarCreated")
	tbMsg, _, _ := procRegisterWindowMsgW.Call(uintptr(unsafe.Pointer(tbStr)))
	// Allow TaskbarCreated across UIPI so elevated clients re-register their tray icon if Explorer restarts.
	if tbMsg != 0 && procChangeWindowMessageFilterEx.Find() == nil {
		_, _, _ = procChangeWindowMessageFilterEx.Call(hwnd, tbMsg, msgfltAllow, 0)
	}

	t := &SystemTray{
		hwnd:       hwnd,
		icon:       loadTrayIcon(hInst),
		taskbarMsg: tbMsg,
		callbacks:  callbacks,
		tooltip:    version.ClientProductName + " - 未连接",
	}

	trayRegistryMu.Lock()
	trayRegistry[hwnd] = t
	trayRegistryMu.Unlock()

	if err := t.addIcon(); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func (t *SystemTray) addIcon() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.hwnd == 0 {
		return nil
	}
	nid := notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             t.hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmAppTray,
		hIcon:            t.icon,
	}
	copyUTF16Fixed(nid.szTip[:], t.tooltip)
	r1, callErr := t.callNotifyIcon(nimAdd, &nid)
	if r1 == 0 {
		return fmt.Errorf("注册系统托盘图标失败: %w", callErr)
	}
	t.added = true
	t.lastTooltip = t.tooltip
	return nil
}

func (t *SystemTray) UpdateTooltip(tip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.added || t.hwnd == 0 {
		return
	}
	if tip == t.lastTooltip {
		return
	}
	t.tooltip = tip
	nid := notifyIconDataW{
		cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:   t.hwnd,
		uID:    1,
		uFlags: nifTip,
	}
	copyUTF16Fixed(nid.szTip[:], tip)
	if r1, _ := t.callNotifyIcon(nimModify, &nid); r1 != 0 {
		t.lastTooltip = tip
	}
}

func (t *SystemTray) ShowBalloon(title, message string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || !t.added || t.hwnd == 0 {
		return
	}
	nid := notifyIconDataW{
		cbSize:      uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:        t.hwnd,
		uID:         1,
		uFlags:      nifInfo,
		dwInfoFlags: niifInfo | niifNoSound,
	}
	copyUTF16Fixed(nid.szInfoTitle[:], title)
	copyUTF16Fixed(nid.szInfo[:], message)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (t *SystemTray) showContextMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendItem := func(flags uintptr, id uintptr, label string) {
		var u16 *uint16
		if label != "" {
			u16, _ = windows.UTF16PtrFromString(label)
		}
		_, _, _ = procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(u16)))
	}

	appendItem(mfString, idmTrayOpen, "打开主界面")
	disconnectFlags := uintptr(mfString)
	if t.callbacks.IsConnected == nil || !t.callbacks.IsConnected() {
		disconnectFlags |= mfGrayed
	}
	appendItem(disconnectFlags, idmTrayDisconnect, "断开连接")
	appendItem(mfSeparator, 0, "")
	appendItem(mfString, idmTrayExit, "退出客户端")
	_, _, _ = procSetMenuDefaultItem.Call(hMenu, idmTrayOpen, 0)

	var pt pointW32
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(t.hwnd)
	_, _, _ = procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmBottomAlign,
		uintptr(pt.x),
		uintptr(pt.y),
		0,
		t.hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(t.hwnd, wmNull, 0, 0)
}

func (t *SystemTray) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	hwnd := t.hwnd
	added := t.added
	t.added = false
	t.hwnd = 0
	t.mu.Unlock()

	if added && hwnd != 0 {
		nid := notifyIconDataW{
			cbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
			hWnd:   hwnd,
			uID:    1,
		}
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	}
	if hwnd != 0 {
		trayRegistryMu.Lock()
		delete(trayRegistry, hwnd)
		trayRegistryMu.Unlock()
		_, _, _ = procDestroyWindow.Call(hwnd)
	}
}

func trayWndProc(hwnd, msg, wp, lp uintptr) uintptr {
	trayRegistryMu.RLock()
	t := trayRegistry[hwnd]
	trayRegistryMu.RUnlock()

	if t != nil {
		if t.taskbarMsg != 0 && msg == t.taskbarMsg {
			_ = t.addIcon()
			return 0
		}
		switch msg {
		case wmAppTray:
			if shouldTrayOpenOnMouseEvent(lp) {
				if t.callbacks.OnOpen != nil {
					t.callbacks.OnOpen()
				}
				return 0
			}
			switch lp {
			case wmRButtonUp, wmContextMenu:
				t.showContextMenu()
				return 0
			}
		case wmCommand:
			cmdID := wp & 0xffff
			switch cmdID {
			case idmTrayOpen:
				if t.callbacks.OnOpen != nil {
					t.callbacks.OnOpen()
				}
				return 0
			case idmTrayDisconnect:
				if t.callbacks.OnDisconnect != nil {
					t.callbacks.OnDisconnect()
				}
				return 0
			case idmTrayExit:
				if t.callbacks.OnExit != nil {
					t.callbacks.OnExit()
				}
				return 0
			}
		case wmDestroy:
			return 0
		}
	}
	ret, _, _ := procDefWindowProcW.Call(hwnd, msg, wp, lp)
	return ret
}

func shouldTrayOpenOnMouseEvent(lp uintptr) bool {
	return lp == wmLButtonUp || lp == wmLButtonDblClk
}

func confirmExitWhileConnectedWindows() bool {
	title, _ := windows.UTF16PtrFromString("确认退出客户端")
	text, _ := windows.UTF16PtrFromString("当前处于已连接状态，退出将立即断开连接。确定退出？")
	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(text)),
		uintptr(unsafe.Pointer(title)),
		mbYesNo|mbIconQuestion|mbDefButton2|mbTopMost|mbSetForeground,
	)
	return ret == idYes
}

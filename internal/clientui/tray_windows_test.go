//go:build windows

package clientui

import (
	"strings"
	"testing"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"

	"ovpn-manager/internal/clientengine"
)

func TestNotifyIconDataWStructSizeAndTrayFormatting(t *testing.T) {
	// Win32 NOTIFYICONDATAW on amd64 must be exactly 976 bytes for Shell_NotifyIconW.
	if got := unsafe.Sizeof(notifyIconDataW{}); got != 976 {
		t.Fatalf("notifyIconDataW size = %d, want 976", got)
	}

	tipConn := FormatTrayTooltip(clientengine.SessionSnapshot{
		Stage:     clientengine.StageConnected,
		VirtualIP: "10.8.0.100",
	})
	if !strings.Contains(tipConn, "10.8.0.100") || !strings.Contains(tipConn, "已连接") {
		t.Fatalf("unexpected connected tooltip: %q", tipConn)
	}

	tipIdle := FormatTrayTooltip(clientengine.SessionSnapshot{
		Stage: clientengine.StageDisconnected,
	})
	if !strings.Contains(tipIdle, "未连接") {
		t.Fatalf("unexpected idle tooltip: %q", tipIdle)
	}

	tipReconn := FormatTrayTooltip(clientengine.SessionSnapshot{
		Stage:     clientengine.StageReconnecting,
		StageText: clientengine.StageLabel(clientengine.StageReconnecting),
		Active:    true,
	})
	if !strings.Contains(tipReconn, "自动重连") {
		t.Fatalf("unexpected reconnecting tooltip: %q", tipReconn)
	}

	var buf [8]uint16
	copyUTF16Fixed(buf[:], "0123456789abcdef")
	if buf[len(buf)-1] != 0 {
		t.Fatalf("expected NUL terminator in fixed UTF-16 buffer")
	}

	// Closing window must NOT hide to tray when tray initialization failed (canHideToTray=false).
	hNoTray := &mainWndHook{canHideToTray: false, isActive: func() bool { return true }}
	if hNoTray.shouldHideOnClose() {
		t.Fatalf("shouldHideOnClose must be false when tray is nil")
	}
	hWithTray := &mainWndHook{canHideToTray: true, isActive: func() bool { return true }}
	if !hWithTray.shouldHideOnClose() {
		t.Fatalf("shouldHideOnClose must be true when tray exists and tunnel is active")
	}
	hWithTray.forceExit.Store(true)
	if hWithTray.shouldHideOnClose() {
		t.Fatalf("shouldHideOnClose must be false when forceExit is set")
	}
}

func TestTrayMouseLeftSingleClickAndDoubleClickOpenWindow(t *testing.T) {
	if !shouldTrayOpenOnMouseEvent(wmLButtonUp) {
		t.Fatalf("expected left single-click (WM_LBUTTONUP) to open/restore main window")
	}
	if !shouldTrayOpenOnMouseEvent(wmLButtonDblClk) {
		t.Fatalf("expected left double-click (WM_LBUTTONDBLCLK) to open/restore main window")
	}
	if shouldTrayOpenOnMouseEvent(wmRButtonUp) || shouldTrayOpenOnMouseEvent(wmContextMenu) {
		t.Fatalf("right click must open context menu, not directly call OnOpen")
	}
}

func TestSystemTrayUpdateTooltipDeduplicatesIdenticalUpdates(t *testing.T) {
	var calls []uintptr
	failNextModify := false

	tray := &SystemTray{
		hwnd:    12345,
		tooltip: "安全接入客户端 - 未连接",
		notifyIconFn: func(msg uintptr, _ *notifyIconDataW) (uintptr, error) {
			calls = append(calls, msg)
			if msg == nimModify && failNextModify {
				failNextModify = false
				return 0, nil
			}
			return 1, nil
		},
	}

	if err := tray.addIcon(); err != nil {
		t.Fatalf("addIcon failed: %v", err)
	}
	if len(calls) != 1 || calls[0] != nimAdd {
		t.Fatalf("expected single NIM_ADD call, got %v", calls)
	}

	// Identical initial tooltip must NOT issue redundant NIM_MODIFY.
	tray.UpdateTooltip("安全接入客户端 - 未连接")
	tray.UpdateTooltip("安全接入客户端 - 未连接")
	if len(calls) != 1 {
		t.Fatalf("identical tooltip must skip Shell_NotifyIconW(NIM_MODIFY), got calls=%v", calls)
	}

	// New tooltip issues exactly one NIM_MODIFY, repeated identical calls are skipped.
	tray.UpdateTooltip("安全接入客户端 - 已连接 (10.8.0.100)")
	tray.UpdateTooltip("安全接入客户端 - 已连接 (10.8.0.100)")
	tray.UpdateTooltip("安全接入客户端 - 已连接 (10.8.0.100)")
	if len(calls) != 2 || calls[1] != nimModify {
		t.Fatalf("expected exactly one NIM_MODIFY for new tooltip, got calls=%v", calls)
	}

	// Transient NIM_MODIFY failure (r1 == 0) must NOT poison lastTooltip so next call retries.
	failNextModify = true
	tray.UpdateTooltip("安全接入客户端 - 正在重连")
	if len(calls) != 3 {
		t.Fatalf("expected failed NIM_MODIFY attempt recorded, got calls=%v", calls)
	}
	tray.UpdateTooltip("安全接入客户端 - 正在重连")
	if len(calls) != 4 {
		t.Fatalf("expected retry after transient NIM_MODIFY failure, got calls=%v", calls)
	}
	// Once succeeded, repeating again is deduplicated.
	tray.UpdateTooltip("安全接入客户端 - 正在重连")
	if len(calls) != 4 {
		t.Fatalf("expected deduplication after retry succeeded, got calls=%v", calls)
	}
}

type fakeHostWebView struct {
	webview2.WebView
	inits []string
	evals []string
}

func (f *fakeHostWebView) Init(js string) {
	f.inits = append(f.inits, js)
}

func (f *fakeHostWebView) Dispatch(fn func()) {
	if fn != nil {
		fn()
	}
}

func (f *fakeHostWebView) Eval(js string) {
	f.evals = append(f.evals, js)
}

func TestWinDesktopControllerHostVisibilitySignaling(t *testing.T) {
	fwv := &fakeHostWebView{}
	ctrl := &winDesktopController{
		wv: fwv,
	}

	if ctrl.isHostHidden() {
		t.Fatal("expected controller initially visible")
	}

	// Silent --autostart initial hide registers Init script and marks hidden.
	ctrl.setInitialHidden()
	if !ctrl.isHostHidden() {
		t.Fatal("expected isHostHidden=true after setInitialHidden")
	}
	if len(fwv.inits) != 1 || !strings.Contains(fwv.inits[0], "__evpnInitialHidden") {
		t.Fatalf("expected __evpnInitialHidden init script, got %v", fwv.inits)
	}

	// Restore signals host visible to WebView2 JS.
	ctrl.setHostVisible(true)
	if ctrl.isHostHidden() {
		t.Fatal("expected isHostHidden=false after setHostVisible(true)")
	}
	if len(fwv.evals) != 1 || !strings.Contains(fwv.evals[0], "__evpnSetHostVisible(true)") {
		t.Fatalf("expected __evpnSetHostVisible(true) eval, got %v", fwv.evals)
	}

	// Hide to tray signals host hidden to WebView2 JS (and repeats reliably on multiple hides).
	ctrl.setHostVisible(false)
	ctrl.setHostVisible(true)
	ctrl.setHostVisible(false)
	if !ctrl.isHostHidden() {
		t.Fatal("expected isHostHidden=true after hide")
	}
	if len(fwv.evals) != 4 || !strings.Contains(fwv.evals[1], "__evpnSetHostVisible(false)") || !strings.Contains(fwv.evals[3], "__evpnSetHostVisible(false)") {
		t.Fatalf("unexpected visibility eval sequence: %v", fwv.evals)
	}

	// Closed controller must NOT dispatch/eval into a destroyed WebView2 instance.
	ctrl.mu.Lock()
	ctrl.closed = true
	ctrl.mu.Unlock()
	ctrl.setHostVisible(true)
	if len(fwv.evals) != 4 {
		t.Fatalf("closed controller must skip Dispatch/Eval, got %v", fwv.evals)
	}
}

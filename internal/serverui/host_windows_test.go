//go:build windows

package serverui

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"unsafe"

	"github.com/jchv/go-webview2"
)

func TestOpenFileNameWStructSize(t *testing.T) {
	got := unsafe.Sizeof(openFileNameW{})
	if runtime.GOARCH == "amd64" && got != 152 {
		t.Fatalf("openFileNameW size on amd64 = %d, want 152", got)
	}
}

func TestWriteFileAtomically(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "export-test.bin")
	if err := writeFileAtomically(dest, []byte("initial-payload"), false); err != nil {
		t.Fatalf("first writeFileAtomically failed: %v", err)
	}
	if err := writeFileAtomically(dest, []byte("replaced-payload"), true); err != nil {
		t.Fatalf("overwrite writeFileAtomically(sensitive=true) failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read written file: %v", err)
	}
	if string(got) != "replaced-payload" {
		t.Fatalf("unexpected file contents: %q", string(got))
	}
}

func TestWinConsoleControllerRequestExitIdempotent(t *testing.T) {
	var cancelCount atomic.Int32
	ctrl := &winConsoleController{
		cancel: func() {
			cancelCount.Add(1)
		},
	}
	ctrl.requestExit()
	ctrl.requestExit()
	ctrl.markClosed()
	ctrl.requestExit()
	if got := cancelCount.Load(); got != 1 {
		t.Fatalf("expected cancel called once, got %d", got)
	}
}

func TestRunWindowsFallbackBrowserExecutesPendingWebViewPurge(t *testing.T) {
	origNewWV := newWebView2Fn
	origFallback := runWindowsBrowserFallbackFn
	origCleanup := cleanupWindowsServerWebViewDirsFn
	t.Cleanup(func() {
		newWebView2Fn = origNewWV
		runWindowsBrowserFallbackFn = origFallback
		cleanupWindowsServerWebViewDirsFn = origCleanup
	})

	customWVDir := filepath.Join(t.TempDir(), "custom-wv2-fallback")
	if err := os.MkdirAll(customWVDir, 0o700); err != nil {
		t.Fatal(err)
	}

	var fallbackCalls atomic.Int32
	var cleanupCalls atomic.Int32
	var cleanedDir atomic.Value

	newWebView2Fn = func(webview2.WebViewOptions) webview2.WebView {
		return nil
	}
	runWindowsBrowserFallbackFn = func(_ context.Context, srv *Server, _ <-chan error, _ string) error {
		fallbackCalls.Add(1)
		if srv != nil && srv.onUninstallPurge != nil {
			srv.onUninstallPurge()
		}
		return nil
	}
	cleanupWindowsServerWebViewDirsFn = func(extraDir string) []string {
		cleanupCalls.Add(1)
		cleanedDir.Store(extraDir)
		return []string{"mock-cleaned:" + extraDir}
	}

	err := Run(context.Background(), NewMockBackend(), RunOptions{
		ListenAddr:     "127.0.0.1:0",
		Headless:       false,
		WebViewDataDir: customWVDir,
	})
	if err != nil {
		t.Fatalf("Run with browser fallback returned error: %v", err)
	}
	if fallbackCalls.Load() != 1 {
		t.Fatalf("expected runWindowsBrowserFallbackFn called once, got %d", fallbackCalls.Load())
	}
	if cleanupCalls.Load() != 1 {
		t.Fatalf("expected pendingWebViewPurge cleanup to run on fallback exit, got %d calls", cleanupCalls.Load())
	}
	if got, _ := cleanedDir.Load().(string); !strings.EqualFold(filepath.Clean(got), filepath.Clean(customWVDir)) {
		t.Fatalf("cleanup received dir %q, want %q", got, customWVDir)
	}
}

func TestWindowsAuthRedirectPIDNamingAndSafeSubtreeSweep(t *testing.T) {
	// 1. createWindowsAuthRedirectFile embeds current PID in directory name and cleans up safely.
	fileURL, cleanup, err := createWindowsAuthRedirectFile("http://127.0.0.1:9443/auth/handshake?token=test123")
	if err != nil {
		t.Fatalf("createWindowsAuthRedirectFile failed: %v", err)
	}
	u, err := url.Parse(fileURL)
	if err != nil {
		cleanup()
		t.Fatalf("parse fileURL %q: %v", fileURL, err)
	}
	// Strip leading slash from file:///C:/...
	localFile := filepath.FromSlash(strings.TrimPrefix(u.Path, "/"))
	redirectDir := filepath.Dir(localFile)
	wantPrefix := fmt.Sprintf("enterprisevpn-auth-%d-", os.Getpid())
	if !strings.HasPrefix(filepath.Base(redirectDir), wantPrefix) {
		cleanup()
		t.Fatalf("auth redirect dir base = %q, want prefix %q", filepath.Base(redirectDir), wantPrefix)
	}
	cleanup()
	if _, statErr := os.Lstat(redirectDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected auth redirect dir removed by cleanup, err=%v", statErr)
	}

	// 2. sweepStaleWindowsBrowserProfiles removes dead-PID browser/auth dirs via SafeRemoveWindowsSubtree,
	// preserves live-PID dirs and unrelated dirs, and refuses to traverse junctions into external targets.
	tmpRoot := t.TempDir()
	deadProfile := filepath.Join(tmpRoot, "enterprisevpn-console-browser-99999991-dead")
	deadAuth := filepath.Join(tmpRoot, "enterprisevpn-auth-99999991-dead")
	liveProfile := filepath.Join(tmpRoot, fmt.Sprintf("enterprisevpn-console-browser-%d-live", os.Getpid()))
	liveAuth := filepath.Join(tmpRoot, fmt.Sprintf("enterprisevpn-auth-%d-live", os.Getpid()))
	unrelated := filepath.Join(tmpRoot, "other-app-dir")
	for _, d := range []string{deadProfile, deadAuth, liveProfile, liveAuth, unrelated} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(deadAuth, "launch.html"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Place a junction inside another dead-PID dir pointing to an external victim directory.
	victimDir := t.TempDir()
	victimFile := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(victimFile, []byte("must-survive"), 0o600); err != nil {
		t.Fatal(err)
	}
	juncParent := filepath.Join(tmpRoot, "enterprisevpn-console-browser-99999992-junc")
	if err := os.MkdirAll(juncParent, 0o700); err != nil {
		t.Fatal(err)
	}
	juncChild := filepath.Join(juncParent, "escape")
	if out, jerr := exec.Command("cmd", "/c", "mklink", "/J", juncChild, victimDir).CombinedOutput(); jerr != nil {
		t.Fatalf("mklink /J failed: %v\n%s", jerr, string(out))
	}
	t.Cleanup(func() { _ = os.Remove(juncChild) })

	sweepStaleWindowsBrowserProfiles(tmpRoot)

	if _, err := os.Stat(deadProfile); !os.IsNotExist(err) {
		t.Fatalf("expected dead-PID profile dir swept, err=%v", err)
	}
	if _, err := os.Stat(deadAuth); !os.IsNotExist(err) {
		t.Fatalf("expected dead-PID auth redirect dir swept, err=%v", err)
	}
	for _, keep := range []string{liveProfile, liveAuth, unrelated} {
		if _, err := os.Stat(keep); err != nil {
			t.Fatalf("expected %s preserved, err=%v", keep, err)
		}
	}
	if got, err := os.ReadFile(victimFile); err != nil || string(got) != "must-survive" {
		t.Fatalf("SafeRemoveWindowsSubtree must NEVER traverse junction into victimDir: got=%q err=%v", string(got), err)
	}
}

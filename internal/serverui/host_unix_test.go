//go:build linux || darwin

package serverui

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ovpn-manager/internal/unixdesktop"
)

func TestBuildUnixDesktopCmdFailClosedAndDropsPrivileges(t *testing.T) {
	t.Parallel()

	// Running as root with nil or UID 0 user MUST fail closed and never spawn a browser as UID 0.
	if cmd, ok := unixdesktop.BuildDesktopCmd(context.Background(), true, nil, "/usr/bin/chromium", "--app=http://127.0.0.1:9443"); ok || cmd != nil {
		t.Fatalf("expected fail-closed when runningAsRoot with nil user, got cmd=%v ok=%v", cmd, ok)
	}
	if cmd, ok := unixdesktop.BuildDesktopCmd(context.Background(), true, &user.User{Uid: "0", Gid: "0", Username: "root", HomeDir: "/root"}, "/usr/bin/chromium"); ok || cmd != nil {
		t.Fatalf("expected fail-closed when targetUser has Uid=0, got cmd=%v ok=%v", cmd, ok)
	}

	// Valid non-root desktop user receives syscall.Credential and sanitized HOME/USER/LOGNAME (never sudo -E).
	target := &user.User{Uid: "1000", Gid: "1000", Username: "alice", HomeDir: "/home/alice"}
	cmd, ok := unixdesktop.BuildDesktopCmd(context.Background(), true, target, "/usr/bin/chromium", "--app=http://127.0.0.1:9443")
	if !ok || cmd == nil {
		t.Fatal("expected buildUnixDesktopCmd to succeed for valid non-root user")
	}
	if cmd.Path != "/usr/bin/chromium" {
		t.Fatalf("must execute browser directly via syscall.Credential instead of sudo, got %q", cmd.Path)
	}
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.Credential == nil || cmd.SysProcAttr.Credential.Uid != 1000 || cmd.SysProcAttr.Credential.Gid != 1000 {
		t.Fatalf("expected syscall.Credential{Uid:1000, Gid:1000}, got %+v", cmd.SysProcAttr)
	}
	var gotHome, gotUser, gotLogname string
	for _, kv := range cmd.Env {
		switch {
		case strings.HasPrefix(kv, "HOME="):
			gotHome = kv
		case strings.HasPrefix(kv, "USER="):
			gotUser = kv
		case strings.HasPrefix(kv, "LOGNAME="):
			gotLogname = kv
		}
	}
	if gotHome != "HOME=/home/alice" || gotUser != "USER=alice" || gotLogname != "LOGNAME=alice" {
		t.Fatalf("expected reset target user env, got HOME=%q USER=%q LOGNAME=%q", gotHome, gotUser, gotLogname)
	}
}

func TestSweepStaleUnixBrowserProfiles(t *testing.T) {
	tmp := t.TempDir()
	deadDir := filepath.Join(tmp, "enterprisevpn-console-browser-999991-abcd")
	deadAuthDir := filepath.Join(tmp, "enterprisevpn-auth-999991-abcd")
	liveDir := filepath.Join(tmp, "enterprisevpn-console-browser-999992-efgh")
	liveAuthDir := filepath.Join(tmp, "enterprisevpn-auth-999992-efgh")
	nonPIDDir := filepath.Join(tmp, "enterprisevpn-console-browser-notapid")
	unrelatedDir := filepath.Join(tmp, "other-app-dir")
	for _, d := range []string{deadDir, deadAuthDir, liveDir, liveAuthDir, nonPIDDir, unrelatedDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	origAlive := unixProcessAliveFn
	unixProcessAliveFn = func(pid int) bool { return pid == 999992 }
	defer func() { unixProcessAliveFn = origAlive }()

	fd, err := unix.Open(tmp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open tmp dir: %v", err)
	}
	defer unix.Close(fd)
	sweepStaleUnixBrowserDirsAtFD(fd, false, 0)

	if _, err := os.Stat(deadDir); !os.IsNotExist(err) {
		t.Fatalf("expected dead-PID browser profile dir removed, err=%v", err)
	}
	if _, err := os.Stat(deadAuthDir); !os.IsNotExist(err) {
		t.Fatalf("expected dead-PID auth redirect dir removed, err=%v", err)
	}
	if _, err := os.Stat(nonPIDDir); err != nil {
		t.Fatalf("expected unrecognized non-PID directory left untouched, err=%v", err)
	}
	if _, err := os.Stat(liveDir); err != nil {
		t.Fatalf("expected live-PID browser profile dir preserved, err=%v", err)
	}
	if _, err := os.Stat(liveAuthDir); err != nil {
		t.Fatalf("expected live-PID auth redirect dir preserved, err=%v", err)
	}
	if _, err := os.Stat(unrelatedDir); err != nil {
		t.Fatalf("expected unrelated temp dir preserved, err=%v", err)
	}
}

func TestClassifyUnixBrowserExit(t *testing.T) {
	t.Parallel()

	if got := classifyUnixBrowserExit(3*time.Second, nil); got != unixBrowserSessionCompleted {
		t.Fatalf("3s nil exit = %v, want unixBrowserSessionCompleted", got)
	}
	if got := classifyUnixBrowserExit(5*time.Second, errors.New("signal: killed")); got != unixBrowserSessionCompleted {
		t.Fatalf("5s non-zero exit must be treated as completed session, got %v", got)
	}
	if got := classifyUnixBrowserExit(500*time.Millisecond, nil); got != unixBrowserHandedOff {
		t.Fatalf("fast clean exit = %v, want unixBrowserHandedOff", got)
	}
	if got := classifyUnixBrowserExit(500*time.Millisecond, errors.New("exit status 1")); got != unixBrowserFallbackDefault {
		t.Fatalf("fast error exit = %v, want unixBrowserFallbackDefault", got)
	}
}

func TestDetectLinuxSnapBrowserAndMimeApps(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	firefoxCommon := filepath.Join(home, "snap", "firefox", "common")
	if err := os.MkdirAll(firefoxCommon, 0o700); err != nil {
		t.Fatal(err)
	}

	snapLinkEval := func(p string) (string, error) {
		switch p {
		case "/snap/bin/chromium", "/snap/bin/firefox":
			return "/usr/bin/snap", nil
		case "/usr/local/bin/my-chromium":
			return "/snap/chromium/2890/usr/lib/chromium-browser/chrome", nil
		default:
			return p, nil
		}
	}
	wrapperRead := func(p string) []byte {
		if p == "/usr/bin/chromium-browser" {
			return []byte("#!/bin/sh\nexec /snap/bin/chromium \"$@\"\n")
		}
		if p == "/usr/bin/firefox" {
			return []byte("\x7fELFnative-binary")
		}
		return nil
	}

	cases := []struct {
		name    string
		goos    string
		bin     string
		homeDir string
		want    string
	}{
		{"snap_bin_symlink_to_usr_bin_snap", "linux", "/snap/bin/chromium", home, "chromium"},
		{"snap_bin_firefox", "linux", "/snap/bin/firefox", home, "firefox"},
		{"snap_bin_subcommand", "linux", "/snap/bin/chromium.chromedriver", home, "chromium"},
		{"snap_direct_binary", "linux", "/snap/chromium/current/usr/lib/chromium-browser/chrome", home, "chromium"},
		{"var_lib_snapd_snap", "linux", "/var/lib/snapd/snap/firefox/current/usr/lib/firefox/firefox", home, "firefox"},
		{"symlink_into_snap_tree", "linux", "/usr/local/bin/my-chromium", home, "chromium"},
		{"ubuntu_wrapper_script", "linux", "/usr/bin/chromium-browser", t.TempDir(), "chromium"},
		{"wrapper_with_existing_snap_common", "linux", "/usr/bin/firefox", home, "firefox"},
		{"native_firefox_without_snap_common", "linux", "/usr/bin/firefox", t.TempDir(), ""},
		{"native_google_chrome", "linux", "/usr/bin/google-chrome", home, ""},
		{"darwin_ignores_snap", "darwin", "/snap/bin/chromium", home, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := unixdesktop.DetectLinuxSnapBrowserWith(tc.goos, tc.bin, tc.homeDir, snapLinkEval, os.Stat, wrapperRead)
			if got != tc.want {
				t.Fatalf("DetectLinuxSnapBrowserWith(%q, %q) = %q, want %q", tc.goos, tc.bin, got, tc.want)
			}
		})
	}

	mimeSnap := "[Default Applications]\nx-scheme-handler/https=firefox_firefox.desktop;google-chrome.desktop;\n"
	if id := unixdesktop.ParseMimeAppsDefaultBrowser(mimeSnap); id != "firefox_firefox.desktop" {
		t.Fatalf("ParseMimeAppsDefaultBrowser = %q, want firefox_firefox.desktop", id)
	}
	hintSnap := unixdesktop.ResolveLinuxDefaultBrowserHintWith(
		home,
		func(p string) []byte {
			if p == filepath.Join(home, ".config", "mimeapps.list") {
				return []byte(mimeSnap)
			}
			return nil
		},
		os.Stat,
		func(string) (string, error) { return "", errors.New("not found") },
	)
	if hintSnap != "/snap/bin/firefox" {
		t.Fatalf("ResolveLinuxDefaultBrowserHintWith(snap firefox) = %q, want /snap/bin/firefox", hintSnap)
	}

	hintChrome := unixdesktop.ResolveLinuxDefaultBrowserHintWith(
		home,
		func(p string) []byte {
			if p == filepath.Join(home, ".config", "mimeapps.list") {
				return []byte("[Default Applications]\nx-scheme-handler/https=google-chrome.desktop\n")
			}
			return nil
		},
		os.Stat,
		func(name string) (string, error) { return "/snap/bin/" + name, nil },
	)
	if hintChrome != "" {
		t.Fatalf("expected non-Snap google-chrome.desktop to return empty hint, got %q", hintChrome)
	}
}

func TestEnsureSafeUnixSnapCommonDirAndRedirectFile(t *testing.T) {
	home := t.TempDir()
	commonDir := filepath.Join(home, "snap", "chromium", "common")

	if runtime.GOOS == "linux" {
		if err := os.MkdirAll(commonDir, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		// Pre-populate stale dead-PID and live-PID dirs inside Snap common dir to verify anchored FD sweep.
		snapDeadAuth := filepath.Join(commonDir, "enterprisevpn-auth-999991-stale")
		snapDeadProf := filepath.Join(commonDir, "enterprisevpn-console-browser-999991-stale")
		snapLiveAuth := filepath.Join(commonDir, fmt.Sprintf("enterprisevpn-auth-%d-live", os.Getpid()))
		snapUnrelated := filepath.Join(commonDir, "keep-snap-data")
		for _, d := range []string{snapDeadAuth, snapDeadProf, snapLiveAuth, snapUnrelated} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		origAlive := unixProcessAliveFn
		unixProcessAliveFn = func(pid int) bool { return pid == os.Getpid() }
		defer func() { unixProcessAliveFn = origAlive }()

		fileURL, cleanup, err := createUnixAuthRedirectFile("http://127.0.0.1:9443/auth/handshake?token=abc", false, nil, "/snap/bin/chromium")
		if err != nil {
			t.Fatalf("createUnixAuthRedirectFile(snap) failed: %v", err)
		}
		for _, swept := range []string{snapDeadAuth, snapDeadProf} {
			if _, statErr := os.Lstat(swept); !os.IsNotExist(statErr) {
				cleanup()
				t.Fatalf("expected stale dead-PID Snap dir %s swept via anchored FD, err=%v", swept, statErr)
			}
		}
		for _, kept := range []string{snapLiveAuth, snapUnrelated} {
			if _, statErr := os.Lstat(kept); statErr != nil {
				cleanup()
				t.Fatalf("expected Snap dir %s preserved, err=%v", kept, statErr)
			}
		}
		u, err := url.Parse(fileURL)
		if err != nil {
			cleanup()
			t.Fatalf("invalid file URL %q: %v", fileURL, err)
		}
		if !strings.HasPrefix(u.Path, commonDir+string(filepath.Separator)) {
			cleanup()
			t.Fatalf("expected Snap redirect file inside %s, got %s", commonDir, u.Path)
		}
		dir := filepath.Dir(u.Path)
		wantAuthPrefix := fmt.Sprintf("enterprisevpn-auth-%d-", os.Getpid())
		if !strings.HasPrefix(filepath.Base(dir), wantAuthPrefix) {
			cleanup()
			t.Fatalf("expected auth redirect dir base prefix %q, got %q", wantAuthPrefix, filepath.Base(dir))
		}
		if di, derr := os.Lstat(dir); derr != nil || di.Mode().Perm() != 0o700 {
			cleanup()
			t.Fatalf("expected 0700 redirect dir, got %v err=%v", di, derr)
		}
		if fi, ferr := os.Lstat(u.Path); ferr != nil || fi.Mode().Perm() != 0o600 {
			cleanup()
			t.Fatalf("expected 0600 launch.html, got %v err=%v", fi, ferr)
		}
		cleanup()
		if _, statErr := os.Lstat(dir); !os.IsNotExist(statErr) {
			t.Fatalf("expected redirect dir cleaned up, err=%v", statErr)
		}
		if _, statErr := os.Lstat(commonDir); statErr != nil {
			t.Fatalf("cleanup must preserve ~/snap/chromium/common, err=%v", statErr)
		}

		// Non-Snap browser must NOT place redirector inside ~/snap/.
		nonSnapURL, cleanup2, err := createUnixAuthRedirectFile("http://127.0.0.1:9443/auth/handshake?token=def", false, nil, "/usr/bin/google-chrome")
		if err != nil {
			t.Fatalf("createUnixAuthRedirectFile(non-snap) failed: %v", err)
		}
		defer cleanup2()
		u2, _ := url.Parse(nonSnapURL)
		if strings.HasPrefix(u2.Path, filepath.Join(home, "snap")+string(filepath.Separator)) {
			t.Fatalf("expected non-Snap redirect file outside ~/snap, got %s", u2.Path)
		}
	}
}

func TestUnixBrowserProfileDirAndAnchoredCleanupSafety(t *testing.T) {
	// 1. createUnixBrowserProfileDir creates 0700 isolated dir and cleans nested files + symlinks
	// without following symlinks into external victim directories.
	victimDir := t.TempDir()
	victimFile := filepath.Join(victimDir, "keep.txt")
	if err := os.WriteFile(victimFile, []byte("must-survive"), 0o600); err != nil {
		t.Fatal(err)
	}

	profileDir, cleanup, err := createUnixBrowserProfileDir(false, nil, "/usr/bin/google-chrome")
	if err != nil {
		t.Fatalf("createUnixBrowserProfileDir failed: %v", err)
	}
	if info, serr := os.Lstat(profileDir); serr != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		cleanup()
		t.Fatalf("expected 0700 profile dir, got info=%v err=%v", info, serr)
	}
	nested := filepath.Join(profileDir, "Default", "Cache")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		cleanup()
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "data"), []byte("cache"), 0o600); err != nil {
		cleanup()
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(profileDir, "SingletonEscape")); err != nil {
		cleanup()
		t.Fatal(err)
	}
	cleanup()
	if _, statErr := os.Lstat(profileDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected profile dir removed by cleanup, err=%v", statErr)
	}
	if got, rerr := os.ReadFile(victimFile); rerr != nil || string(got) != "must-survive" {
		t.Fatalf("anchored cleanup must never follow symlinks into victimDir: got=%q err=%v", string(got), rerr)
	}

	// 3. FD-anchored redirector cleanup refuses to delete a directory replaced with a different inode/symlink.
	fileURL, redirectCleanup, err := createUnixAuthRedirectFile("http://127.0.0.1:9443/auth/handshake?token=deadbeef", false, nil, "/usr/bin/google-chrome")
	if err != nil {
		t.Fatalf("createUnixAuthRedirectFile failed: %v", err)
	}
	u, err := url.Parse(fileURL)
	if err != nil {
		redirectCleanup()
		t.Fatalf("parse file URL: %v", err)
	}
	origDir := filepath.Dir(u.Path)
	// Simulate an attacker swapping origDir with a symlink to victimDir before cleanup fires.
	if err := os.RemoveAll(origDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, origDir); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(origDir)

	redirectCleanup()
	if got, rerr := os.ReadFile(victimFile); rerr != nil || string(got) != "must-survive" {
		t.Fatalf("redirect cleanup must not touch swapped symlink target: got=%q err=%v", string(got), rerr)
	}
	if info, lerr := os.Lstat(origDir); lerr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("redirect cleanup must not unlink swapped symlink: info=%v err=%v", info, lerr)
	}

	// 4. Deleting and immediately recreating redirect/profile dirs at the same path (which would
	// recycle inodes on Linux ext4 if the original FD were closed) MUST NOT be deleted by stale cleanup.
	fileURL2, redirectCleanup2, err := createUnixAuthRedirectFile("http://127.0.0.1:9443/auth/handshake?token=ext4reuse", false, nil, "/usr/bin/google-chrome")
	if err != nil {
		t.Fatalf("createUnixAuthRedirectFile(ext4reuse) failed: %v", err)
	}
	u2, err := url.Parse(fileURL2)
	if err != nil {
		redirectCleanup2()
		t.Fatalf("parse fileURL2: %v", err)
	}
	recreatedDir := filepath.Dir(u2.Path)
	if err := os.RemoveAll(recreatedDir); err != nil {
		redirectCleanup2()
		t.Fatal(err)
	}
	if err := os.Mkdir(recreatedDir, 0o700); err != nil {
		redirectCleanup2()
		t.Fatal(err)
	}
	defer os.RemoveAll(recreatedDir)
	recreatedFile := filepath.Join(recreatedDir, "launch.html")
	if err := os.WriteFile(recreatedFile, []byte("swapped-ext4-dir"), 0o600); err != nil {
		redirectCleanup2()
		t.Fatal(err)
	}
	redirectCleanup2()
	if got, rerr := os.ReadFile(recreatedFile); rerr != nil || string(got) != "swapped-ext4-dir" {
		t.Fatalf("SECURITY VIOLATION: redirect cleanup deleted recreated dir (inode reuse?): got=%q err=%v", string(got), rerr)
	}

	profDir2, profCleanup2, err := createUnixBrowserProfileDir(false, nil, "/usr/bin/google-chrome")
	if err != nil {
		t.Fatalf("createUnixBrowserProfileDir(ext4reuse) failed: %v", err)
	}
	if err := os.RemoveAll(profDir2); err != nil {
		profCleanup2()
		t.Fatal(err)
	}
	if err := os.Mkdir(profDir2, 0o700); err != nil {
		profCleanup2()
		t.Fatal(err)
	}
	defer os.RemoveAll(profDir2)
	profSentinel := filepath.Join(profDir2, "keep.txt")
	if err := os.WriteFile(profSentinel, []byte("swapped-ext4-prof"), 0o600); err != nil {
		profCleanup2()
		t.Fatal(err)
	}
	profCleanup2()
	if got, rerr := os.ReadFile(profSentinel); rerr != nil || string(got) != "swapped-ext4-prof" {
		t.Fatalf("SECURITY VIOLATION: profile cleanup deleted recreated dir (inode reuse?): got=%q err=%v", string(got), rerr)
	}
}

func TestOpenSafeUnixSnapCommonDirFDAndErrorCleanup(t *testing.T) {
	t.Parallel()

	home := t.TempDir()
	commonDir, fd, st, ok := unixdesktop.OpenSafeSnapCommonDirFD(home, "chromium", false, 0, 0)
	if !ok || fd < 0 {
		t.Fatalf("OpenSafeSnapCommonDirFD failed: dir=%q fd=%d ok=%v", commonDir, fd, ok)
	}
	defer unix.Close(fd)
	if commonDir != filepath.Join(home, "snap", "chromium", "common") {
		t.Fatalf("unexpected commonDir: %q", commonDir)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		t.Fatalf("expected directory stat, got mode=%#o", st.Mode)
	}

	// Create child dir directly via FD-anchored MkdiratRandomTemp and verify UnlinkCreatedDirAt removes it cleanly.
	leaf, err := unixdesktop.MkdiratRandomTemp(fd, "enterprisevpn-test-")
	if err != nil {
		t.Fatalf("MkdiratRandomTemp failed: %v", err)
	}
	childPath := filepath.Join(commonDir, leaf)
	if info, lerr := os.Lstat(childPath); lerr != nil || !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 child dir at %s, got info=%v err=%v", childPath, info, lerr)
	}
	unixdesktop.UnlinkCreatedDirAt(fd, leaf, 0, 0, false)
	if _, lerr := os.Lstat(childPath); !os.IsNotExist(lerr) {
		t.Fatalf("expected UnlinkCreatedDirAt to remove orphan dir %s, err=%v", childPath, lerr)
	}

	// UnlinkCreatedDirAt must refuse to unlink a symlink at leafName.
	victim := t.TempDir()
	symLeaf := "enterprisevpn-symlink"
	symPath := filepath.Join(commonDir, symLeaf)
	if err := os.Symlink(victim, symPath); err != nil {
		t.Fatal(err)
	}
	unixdesktop.UnlinkCreatedDirAt(fd, symLeaf, 0, 0, false)
	if info, lerr := os.Lstat(symPath); lerr != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("UnlinkCreatedDirAt must never remove symlink: info=%v err=%v", info, lerr)
	}

	// Reject symlinked common/ leaf inside snap/<pkg>/.
	evilHome := t.TempDir()
	pkgDir := filepath.Join(evilHome, "snap", "firefox")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(pkgDir, "common")); err != nil {
		t.Fatal(err)
	}
	if _, badFD, _, badOK := unixdesktop.OpenSafeSnapCommonDirFD(evilHome, "firefox", false, 0, 0); badOK || badFD >= 0 {
		if badFD >= 0 {
			_ = unix.Close(badFD)
		}
		t.Fatal("expected OpenSafeSnapCommonDirFD to reject symlinked common/ leaf")
	}
}

func TestResolveUnixDesktopUserSSHNoConsoleFallback(t *testing.T) {
	t.Parallel()

	consoleUser := &user.User{Uid: "501", Gid: "20", Username: "consolealice", HomeDir: "/Users/consolealice"}
	sudoUser := &user.User{Uid: "502", Gid: "20", Username: "sudobob", HomeDir: "/Users/sudobob"}

	lookupID := func(uid string) (*user.User, error) {
		switch uid {
		case "501":
			return consoleUser, nil
		case "502":
			return sudoUser, nil
		default:
			return nil, errors.New("not found")
		}
	}
	lookupName := func(name string) (*user.User, error) {
		if name == "sudobob" {
			return sudoUser, nil
		}
		return nil, errors.New("not found")
	}
	consoleCalled := 0
	consoleUID := func() (uint32, bool) {
		consoleCalled++
		return 501, true
	}
	mapEnv := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	// 1. Root SSH session (SSH_CONNECTION set, no SUDO_UID/SUDO_USER) on darwin MUST NOT fall back to /dev/console.
	if got := unixdesktop.ResolveDesktopUserWith("darwin", mapEnv(map[string]string{"SSH_CONNECTION": "10.0.0.1 51234 10.0.0.2 22"}), consoleUID, lookupID, lookupName); got != nil {
		t.Fatalf("root SSH_CONNECTION must not fall back to /dev/console owner, got %+v", got)
	}
	// 2. Root SSH session (SSH_TTY set, no SUDO_UID/SUDO_USER) on darwin MUST NOT fall back to /dev/console.
	if got := unixdesktop.ResolveDesktopUserWith("darwin", mapEnv(map[string]string{"SSH_TTY": "/dev/ttys001"}), consoleUID, lookupID, lookupName); got != nil {
		t.Fatalf("root SSH_TTY must not fall back to /dev/console owner, got %+v", got)
	}
	// 3. Root SSH session with invalid/root SUDO_UID=0 MUST still refuse /dev/console fallback.
	if got := unixdesktop.ResolveDesktopUserWith("darwin", mapEnv(map[string]string{"SSH_CONNECTION": "10.0.0.1 1 10.0.0.2 22", "SUDO_UID": "0"}), consoleUID, lookupID, lookupName); got != nil {
		t.Fatalf("root SSH with SUDO_UID=0 must not fall back to /dev/console, got %+v", got)
	}
	if consoleCalled != 0 {
		t.Fatalf("expected /dev/console not even queried during SSH sessions, calls=%d", consoleCalled)
	}

	// 4. Sudo session over SSH resolves the invoking SUDO_UID/SUDO_USER (not /dev/console).
	if got := unixdesktop.ResolveDesktopUserWith("darwin", mapEnv(map[string]string{"SSH_CONNECTION": "10.0.0.1 1 10.0.0.2 22", "SUDO_UID": "502"}), consoleUID, lookupID, lookupName); got == nil || got.Username != "sudobob" {
		t.Fatalf("expected SUDO_UID=502 resolved, got %+v", got)
	}
	if got := unixdesktop.ResolveDesktopUserWith("darwin", mapEnv(map[string]string{"SSH_TTY": "/dev/ttys001", "SUDO_USER": "sudobob"}), consoleUID, lookupID, lookupName); got == nil || got.Username != "sudobob" {
		t.Fatalf("expected SUDO_USER=sudobob resolved, got %+v", got)
	}

	// 5. Local darwin root without SUDO_UID/SUDO_USER/PKEXEC_UID MUST NOT fall back to /dev/console owner.
	if got := unixdesktop.ResolveDesktopUserWith("darwin", mapEnv(nil), consoleUID, lookupID, lookupName); got != nil {
		t.Fatalf("expected local darwin root without explicit sudo/pkexec attribution to fail closed, got %+v", got)
	}

	// 6. Linux never falls back to /dev/console even without SSH env vars.
	if got := unixdesktop.ResolveDesktopUserWith("linux", mapEnv(nil), consoleUID, lookupID, lookupName); got != nil {
		t.Fatalf("expected linux not to use /dev/console fallback, got %+v", got)
	}
}

func TestOpenAnchoredUnixTargetBaseFDSweepsWhenRunningAsRoot(t *testing.T) {
	base := "/tmp"
	if runtime.GOOS == "darwin" {
		base = "/private/tmp"
	}
	deadPID := 999987
	livePID := 999988
	tag := fmt.Sprintf("roottest-%d", os.Getpid())
	deadAuth := filepath.Join(base, fmt.Sprintf("enterprisevpn-auth-%d-%s", deadPID, tag))
	deadProf := filepath.Join(base, fmt.Sprintf("enterprisevpn-console-browser-%d-%s", deadPID, tag))
	liveAuth := filepath.Join(base, fmt.Sprintf("enterprisevpn-auth-%d-%s", livePID, tag))
	for _, d := range []string{deadAuth, deadProf, liveAuth} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
		defer os.RemoveAll(d)
	}
	if err := os.WriteFile(filepath.Join(deadAuth, "launch.html"), []byte("<html/>"), 0o600); err != nil {
		t.Fatal(err)
	}

	origAlive := unixProcessAliveFn
	// Treat every PID as alive except our synthetic test deadPID so unrelated dirs in /tmp are untouched.
	unixProcessAliveFn = func(pid int) bool { return pid != deadPID }
	defer func() { unixProcessAliveFn = origAlive }()

	euid := os.Geteuid()
	egid := os.Getegid()
	fakeUser := &user.User{
		Uid:      fmt.Sprintf("%d", euid),
		Gid:      fmt.Sprintf("%d", egid),
		Username: "desktopuser",
		HomeDir:  t.TempDir(),
	}
	gotBase, _, _, fd, _, err := unixdesktop.OpenAnchoredTargetBaseFD(true, fakeUser, euid, egid, "/usr/bin/google-chrome", sweepStaleUnixBrowserDirsAtFD)
	if err != nil {
		t.Fatalf("openAnchoredUnixTargetBaseFD(runningAsRoot=true) failed: %v", err)
	}
	_ = unix.Close(fd)
	if gotBase != base {
		t.Fatalf("got base %q, want %q", gotBase, base)
	}
	for _, gone := range []string{deadAuth, deadProf} {
		if _, serr := os.Lstat(gone); !os.IsNotExist(serr) {
			t.Fatalf("expected runningAsRoot startup sweep to remove %s, err=%v", gone, serr)
		}
	}
	if _, serr := os.Lstat(liveAuth); serr != nil {
		t.Fatalf("expected live-PID dir %s preserved, err=%v", liveAuth, serr)
	}
}

type unixPurgeNoBackupBackend struct {
	*MockBackend
}

func (b *unixPurgeNoBackupBackend) GetDashboard(ctx context.Context) (*DashboardSnapshot, error) {
	snap, err := b.MockBackend.GetDashboard(ctx)
	if snap != nil {
		snap.HasBackupableData = false
	}
	return snap, err
}

func TestUnixRunWiresOnUninstallPurge(t *testing.T) {
	origCleanup := cleanupUnixServerBrowserDirsFn
	origBanner := unixHeadlessBannerFn
	t.Cleanup(func() {
		cleanupUnixServerBrowserDirsFn = origCleanup
		unixHeadlessBannerFn = origBanner
	})

	var cleanupCalls atomic.Int32
	cleanupUnixServerBrowserDirsFn = func() []string {
		cleanupCalls.Add(1)
		return []string{"mock-unix-browser-cleaned"}
	}
	urlCh := make(chan string, 1)
	unixHeadlessBannerFn = func(_, handshakeURL string) {
		select {
		case urlCh <- handshakeURL:
		default:
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, &unixPurgeNoBackupBackend{MockBackend: NewMockBackend()}, RunOptions{
			ListenAddr: "127.0.0.1:0",
			Headless:   true,
		})
	}()

	var handshakeURL string
	select {
	case handshakeURL = <-urlCh:
	case err := <-errCh:
		t.Fatalf("Run exited prematurely: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Unix Run headless banner")
	}

	httpClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := httpClient.Get(handshakeURL)
	if err != nil {
		t.Fatalf("handshake GET failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("handshake status = %d, want 303", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if !strings.HasPrefix(loc, "/#session=") {
		t.Fatalf("expected /#session= Location redirect, got %q", loc)
	}
	sessionTok := strings.TrimPrefix(loc, "/#session=")

	u, err := url.Parse(handshakeURL)
	if err != nil {
		t.Fatal(err)
	}
	uninstallURL := fmt.Sprintf("http://%s/api/service/uninstall", u.Host)
	req, err := http.NewRequest(http.MethodPost, uninstallURL, strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(sessionTokenHdr, sessionTok)
	postResp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/service/uninstall failed: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/service/uninstall status = %d, want 200", postResp.StatusCode)
	}
	if cleanupCalls.Load() < 1 {
		t.Fatalf("expected OnUninstallPurge to invoke Unix browser cleanup immediately, calls=%d", cleanupCalls.Load())
	}

	cancel()
	select {
	case rerr := <-errCh:
		if rerr != nil {
			t.Fatalf("Run returned error on cancel: %v", rerr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Run shutdown")
	}
	if cleanupCalls.Load() < 2 {
		t.Fatalf("expected deferred exit purge sweep to also run after Run shutdown, calls=%d", cleanupCalls.Load())
	}
}

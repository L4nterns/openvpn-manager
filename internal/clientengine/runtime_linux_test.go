//go:build linux

package clientengine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/bundled/clientrt"
)

func TestLinuxRuntimePkexecEnvForwardAndCancelDetection(t *testing.T) {
	envMap := map[string]string{
		"DISPLAY":         ":0",
		"WAYLAND_DISPLAY": "wayland-0",
		"XAUTHORITY":      "/home/alice/.Xauthority",
		"SUDO_USER":       "alice",
	}
	args := buildPkexecEnvArgs("/opt/enterprise-vpn-client", []string{"--wait-exit-pid", "1234"}, func(k string) string {
		return envMap[k]
	})
	joined := strings.Join(args, " ")
	for _, want := range []string{"DISPLAY=:0", "WAYLAND_DISPLAY=wayland-0", "XAUTHORITY=/home/alice/.Xauthority", "SUDO_USER=alice", "/opt/enterprise-vpn-client", "--wait-exit-pid", "1234"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in pkexec args: %v", want, args)
		}
	}

	rt := &LinuxRuntime{
		GetEUIDFn: func() int { return 1000 },
		LookPathFn: func(name string) (string, error) {
			if name == "pkexec" {
				return "/usr/bin/pkexec", nil
			}
			if name == "env" {
				return "/usr/bin/env", nil
			}
			return "", errors.New("not found")
		},
		RunElevateCmdFn: func(name string, args ...string) ([]byte, int, error) {
			return []byte("dismissed"), 126, errors.New("exit status 126")
		},
	}
	err := rt.ElevateSelf(nil)
	if err == nil || !strings.Contains(err.Error(), "已取消管理员权限授权") {
		t.Fatalf("expected polkit cancel error, got %v", err)
	}
}

func TestLinuxRuntimePrepareBoundaryAndBundledExtraction(t *testing.T) {
	// Non-root Prepare must refuse with ErrElevationRequired.
	nonRoot := NewLinuxRuntime()
	nonRoot.GetEUIDFn = func() int { return 1000 }
	if _, err := nonRoot.Prepare(context.Background(), nil); !errors.Is(err, ErrElevationRequired) {
		t.Fatalf("expected ErrElevationRequired for non-root Prepare, got %v", err)
	}

	// Root Prepare MUST reject /tmp (world-writable ancestor).
	tmpRT := NewLinuxRuntime()
	tmpRT.GetEUIDFn = func() int { return 0 }
	tmpRT.RuntimeBaseDir = t.TempDir()
	if _, err := tmpRT.Prepare(context.Background(), nil); !errors.Is(err, ErrUnsafeRuntimePath) {
		t.Fatalf("expected ErrUnsafeRuntimePath when root targets /tmp, got %v", err)
	}

	// When actually running as root (e.g. WSL2 root test), verify real embedded extraction and idempotent reuse.
	if os.Geteuid() == 0 && clientrt.Available() {
		var buf [8]byte
		_, _ = rand.Read(buf[:])
		rootBase := filepath.Join("/var/lib", "enterprise-vpn-client-rt-test-"+hex.EncodeToString(buf[:]))
		if err := os.Mkdir(rootBase, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rootBase, err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(rootBase) })

		rt := NewLinuxRuntime()
		rt.RuntimeBaseDir = rootBase

		var logs []string
		prep1, err := rt.Prepare(context.Background(), func(s string) { logs = append(logs, s) })
		if err != nil {
			t.Fatalf("root Prepare failed: %v", err)
		}
		if _, err := os.Stat(prep1.OpenVPNPath); err != nil {
			t.Fatalf("extracted openvpn missing: %v", err)
		}
		if _, err := os.Stat(filepath.Join(prep1.RuntimeDir, bundled.RelLinuxLicenseTxt)); err != nil {
			t.Fatalf("extracted license missing: %v", err)
		}
		st := rt.Inspect()
		if !st.EngineReady || st.EnginePath != prep1.OpenVPNPath {
			t.Fatalf("expected Inspect EngineReady=true after Prepare, got %+v", st)
		}

		logs = nil
		prep2, err := rt.Prepare(context.Background(), func(s string) { logs = append(logs, s) })
		if err != nil || prep2.OpenVPNPath != prep1.OpenVPNPath {
			t.Fatalf("second root Prepare failed: prep=%+v err=%v", prep2, err)
		}
		if len(logs) == 0 || !strings.Contains(logs[0], "复用") {
			t.Fatalf("expected second Prepare to reuse verified engine, logs=%v", logs)
		}
	}
}

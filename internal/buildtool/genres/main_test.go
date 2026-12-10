package main

import (
	"bytes"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/tc-hib/winres"
	"github.com/tc-hib/winres/version"
	appver "ovpn-manager/internal/version"
)

func TestGenerateSYSOAndIconsForServerAndClient(t *testing.T) {
	t.Parallel()

	for _, variant := range []IconVariant{VariantServer, VariantClient} {
		spec, err := SpecForVariant(variant)
		if err != nil {
			t.Fatalf("SpecForVariant(%s) failed: %v", variant, err)
		}

		imgs := RenderShieldIconSet(variant)
		if len(imgs) != 4 {
			t.Fatalf("expected 4 icon sizes, got %d", len(imgs))
		}
		for i, sz := range iconSizes {
			if imgs[i].Bounds().Dx() != sz || imgs[i].Bounds().Dy() != sz {
				t.Fatalf("icon[%d] size mismatch: %v", i, imgs[i].Bounds())
			}
			var buf bytes.Buffer
			if err := png.Encode(&buf, imgs[i]); err != nil {
				t.Fatalf("png.Encode(%s %d) failed: %v", variant, sz, err)
			}
		}

		b1, err := GenerateSYSOBytes(spec)
		if err != nil {
			t.Fatalf("GenerateSYSOBytes(%s) failed: %v", variant, err)
		}
		b2, err := GenerateSYSOBytes(spec)
		if err != nil {
			t.Fatalf("second GenerateSYSOBytes(%s) failed: %v", variant, err)
		}
		if len(b1) == 0 || !bytes.Equal(b1, b2) {
			t.Fatalf("syso output for %s must be non-empty and deterministic", variant)
		}
	}

	if _, err := SpecForVariant("invalid"); err == nil {
		t.Fatal("expected error for invalid variant")
	}
}

func TestLinkedSYSOEmbedsVersionInfoAndIcon(t *testing.T) {
	dir := t.TempDir()
	spec, err := SpecForVariant(VariantServer)
	if err != nil {
		t.Fatal(err)
	}
	sysoBytes, err := GenerateSYSOBytes(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "rsrc_windows_amd64.syso"), sysoBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module sysoverify\n\ngo 1.23.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\nfunc main(){}\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	goExe := filepath.Join(os.Getenv("USERPROFILE"), "sdk", "go1.23.4", "bin", "go.exe")
	if _, err := os.Stat(goExe); err != nil {
		var lookErr error
		goExe, lookErr = exec.LookPath("go")
		if lookErr != nil {
			t.Skip("go toolchain not installed on target host; skipping Windows PE link check")
		}
	}
	exePath := filepath.Join(dir, "probe.exe")
	build := exec.Command(goExe, "build", "-o", exePath, ".")
	build.Dir = dir
	build.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOTOOLCHAIN=local")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build with syso failed: %v\n%s", err, string(out))
	}

	f, err := os.Open(exePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	rs, err := winres.LoadFromEXE(f)
	if err != nil {
		t.Fatalf("LoadFromEXE failed: %v", err)
	}
	if _, err := rs.GetIcon(AppIconResourceID); err != nil {
		t.Fatalf("embedded icon ID 1 missing: %v", err)
	}
	var viData []byte
	rs.WalkType(winres.RT_VERSION, func(_ winres.Identifier, _ uint16, data []byte) bool {
		viData = data
		return false
	})
	if len(viData) == 0 {
		t.Fatal("embedded VERSIONINFO missing")
	}
	vi, err := version.FromBytes(viData)
	if err != nil {
		t.Fatalf("version.FromBytes failed: %v", err)
	}
	if vi.FileVersion != [4]uint16{1, 0, 0, 0} || vi.ProductVersion != [4]uint16{1, 0, 0, 0} {
		t.Fatalf("unexpected numeric version: file=%v prod=%v", vi.FileVersion, vi.ProductVersion)
	}

	var manifestData []byte
	rs.WalkType(winres.RT_MANIFEST, func(_ winres.Identifier, _ uint16, data []byte) bool {
		manifestData = data
		return false
	})
	if !strings.Contains(strings.ToLower(string(manifestData)), "permonitorv2") {
		t.Fatalf("embedded manifest missing PerMonitorV2: %s", string(manifestData))
	}

	if runtime.GOOS == "windows" {
		// Verify Windows Shell/PowerShell reads Chinese ProductName and 1.0.0 ProductVersion cleanly.
		psCmd := exec.Command("powershell", "-NoProfile", "-Command",
			`[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; $v=(Get-Item -LiteralPath $env:PROBE_EXE).VersionInfo; Write-Output ($v.ProductVersion + "|" + $v.FileVersion + "|" + $v.ProductName)`)
		psCmd.Env = append(os.Environ(), "PROBE_EXE="+exePath)
		out, err := psCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("PowerShell VersionInfo check failed: %v\n%s", err, string(out))
		}
		got := strings.TrimSpace(string(out))
		want := appver.Version + "|" + appver.Version + ".0|" + appver.ServerProductName
		if got != want {
			t.Fatalf("Windows VersionInfo mismatch:\n got: %q\nwant: %q", got, want)
		}
	}
}

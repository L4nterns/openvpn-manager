package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"ovpn-manager/internal/bundled"
	"ovpn-manager/internal/domain"
)

const (
	DefaultLinuxOpenVPNSHA256  = "d6114239f21e72f57969912586a3d3160a8118c82701e02e10adbfb01b61c811"
	DefaultLinuxOpenVPNSize    = 5526344
	DefaultLinuxLicenseSHA256  = "40d8980946c423fc120286fbc849513a554e5c858e5c45697ed99b26762535ca"
	DefaultLinuxLicenseSize    = 54109
	DefaultDarwinOpenVPNSHA256 = "be95042a7fb7904573d2a231e80922c16e65c21c5a854a64c3b38f5cb8f70b10"
	DefaultDarwinOpenVPNSize   = 6010144
	DefaultDarwinLicenseSHA256 = "2f4fcccda0cd0417f260b2a49554df2fe67064705e029179013e2625135766b3"
	DefaultDarwinLicenseSize   = 54109
)

type runtimeSpec struct {
	relPath    string
	role       string
	sourceName string
	sourceKind string // "bin", "root", "driver"
}

var clientRuntimeSpecs = []runtimeSpec{
	{relPath: bundled.RelOpenVPNExe, role: "engine", sourceName: "openvpn.exe", sourceKind: "bin"},
	{relPath: bundled.RelLibCryptoDLL, role: "engine", sourceName: "libcrypto-3-x64.dll", sourceKind: "bin"},
	{relPath: bundled.RelLibSSLDLL, role: "engine", sourceName: "libssl-3-x64.dll", sourceKind: "bin"},
	{relPath: bundled.RelLibPKCS11DLL, role: "engine", sourceName: "libpkcs11-helper-1.dll", sourceKind: "bin"},
	{relPath: bundled.RelVCRuntimeDLL, role: "engine", sourceName: "vcruntime140.dll", sourceKind: "bin"},
	{relPath: bundled.RelTapctlExe, role: "engine", sourceName: "tapctl.exe", sourceKind: "bin"},
	{relPath: bundled.RelDriverInf, role: "driver", sourceName: "ovpn-dco.inf", sourceKind: "driver"},
	{relPath: bundled.RelDriverCat, role: "driver", sourceName: "ovpn-dco.cat", sourceKind: "driver"},
	{relPath: bundled.RelDriverSys, role: "driver", sourceName: "ovpn-dco.sys", sourceKind: "driver"},
	{relPath: bundled.RelTapDriverInf, role: "driver-tap", sourceName: "OemVista.inf", sourceKind: "driver-tap"},
	{relPath: bundled.RelTapDriverCat, role: "driver-tap", sourceName: "tap0901.cat", sourceKind: "driver-tap"},
	{relPath: bundled.RelTapDriverSys, role: "driver-tap", sourceName: "tap0901.sys", sourceKind: "driver-tap"},
	{relPath: bundled.RelLicenseTxt, role: "license", sourceName: "license.txt", sourceKind: "root"},
}

// Package packruntime builds and verifies deterministic embedded OpenVPN runtime archives.

type dcoCandidate struct {
	dir      string
	version  [4]int
	verText  string
	sysMtime time.Time
	dirBase  string
}

func parseDriverVersionFromINF(infPath string) ([4]int, string, error) {
	f, err := os.Open(infPath)
	if err != nil {
		return [4]int{}, "", err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.IndexByte(line, ';'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if len(line) < len("DriverVer") || !strings.EqualFold(line[:len("DriverVer")], "DriverVer") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			continue
		}
		rhs := strings.TrimSpace(line[eq+1:])
		parts := strings.Split(rhs, ",")
		if len(parts) < 2 {
			continue
		}
		verText := strings.TrimSpace(parts[1])
		nums := strings.Split(verText, ".")
		var parsed [4]int
		for i := 0; i < len(nums) && i < 4; i++ {
			v, convErr := strconv.Atoi(strings.TrimSpace(nums[i]))
			if convErr != nil {
				return [4]int{}, "", fmt.Errorf("invalid DriverVer %q in %s", verText, infPath)
			}
			parsed[i] = v
		}
		return parsed, verText, nil
	}
	if err := scanner.Err(); err != nil {
		return [4]int{}, "", err
	}
	return [4]int{}, "", fmt.Errorf("DriverVer not found in %s", infPath)
}

func compareVersion4(a, b [4]int) int {
	for i := 0; i < 4; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// findLatestDCODriverDir scans DriverStore read-only and selects the newest complete ovpn-dco directory.
func findLatestDCODriverDir(driverStore string) (string, string, error) {
	entries, err := os.ReadDir(driverStore)
	if err != nil {
		return "", "", fmt.Errorf("读取驱动仓库失败 %s: %w", driverStore, err)
	}

	var candidates []dcoCandidate
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		lower := strings.ToLower(entry.Name())
		if !strings.HasPrefix(lower, "ovpn-dco.inf_amd64_") {
			continue
		}
		dir := filepath.Join(driverStore, entry.Name())
		infPath := filepath.Join(dir, "ovpn-dco.inf")
		catPath := filepath.Join(dir, "ovpn-dco.cat")
		sysPath := filepath.Join(dir, "ovpn-dco.sys")

		infInfo, errInf := os.Stat(infPath)
		catInfo, errCat := os.Stat(catPath)
		sysInfo, errSys := os.Stat(sysPath)
		if errInf != nil || errCat != nil || errSys != nil ||
			!infInfo.Mode().IsRegular() || !catInfo.Mode().IsRegular() || !sysInfo.Mode().IsRegular() ||
			infInfo.Size() == 0 || catInfo.Size() == 0 || sysInfo.Size() == 0 {
			continue
		}

		verArr, verText, verErr := parseDriverVersionFromINF(infPath)
		if verErr != nil {
			verText = ""
		}
		candidates = append(candidates, dcoCandidate{
			dir:      dir,
			version:  verArr,
			verText:  verText,
			sysMtime: sysInfo.ModTime(),
			dirBase:  entry.Name(),
		})
	}

	if len(candidates) == 0 {
		return "", "", errors.New("未在 DriverStore 中找到同时包含 ovpn-dco.inf、ovpn-dco.cat 与 ovpn-dco.sys 的驱动目录")
	}

	sort.Slice(candidates, func(i, j int) bool {
		if cmp := compareVersion4(candidates[i].version, candidates[j].version); cmp != 0 {
			return cmp > 0
		}
		if !candidates[i].sysMtime.Equal(candidates[j].sysMtime) {
			return candidates[i].sysMtime.After(candidates[j].sysMtime)
		}
		return candidates[i].dirBase > candidates[j].dirBase
	})
	return candidates[0].dir, candidates[0].verText, nil
}

func collectSpecs(specs []runtimeSpec, openvpnDir, driverDir, tapDriverDir string) ([]bundled.SourceFile, error) {
	out := make([]bundled.SourceFile, 0, len(specs))
	for _, spec := range specs {
		var srcPath string
		switch spec.sourceKind {
		case "bin":
			srcPath = filepath.Join(openvpnDir, "bin", spec.sourceName)
		case "root":
			srcPath = filepath.Join(openvpnDir, spec.sourceName)
		case "driver":
			srcPath = filepath.Join(driverDir, spec.sourceName)
		case "driver-tap":
			srcPath = filepath.Join(tapDriverDir, spec.sourceName)
		default:
			return nil, fmt.Errorf("unknown sourceKind %q", spec.sourceKind)
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			return nil, fmt.Errorf("只读采集 %s 失败: %w", srcPath, err)
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("采集文件为空: %s", srcPath)
		}
		out = append(out, bundled.SourceFile{
			RelPath: spec.relPath,
			Role:    spec.role,
			Data:    data,
		})
	}
	return out, nil
}

func verifyDigestAndSize(label string, data []byte, wantSHA256 string, wantSize int) error {
	if len(data) == 0 {
		return fmt.Errorf("%s 为空", label)
	}
	if wantSize > 0 && len(data) != wantSize {
		return fmt.Errorf("%s 大小不匹配（期望 %d，实际 %d）", label, wantSize, len(data))
	}
	if strings.TrimSpace(wantSHA256) != "" {
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		if !strings.EqualFold(got, strings.TrimSpace(wantSHA256)) {
			return fmt.Errorf("%s SHA-256 不匹配（期望 %s，实际 %s）", label, strings.TrimSpace(wantSHA256), got)
		}
	}
	return nil
}

func isELF64X8664Header(data []byte) bool {
	// ELF64 little-endian x86_64: magic \x7fELF, EI_CLASS=2 (64-bit), EI_DATA=1 (LSB), e_machine=0x003e (EM_X86_64).
	if len(data) < 20 || !bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'}) {
		return false
	}
	return data[4] == 2 && data[5] == 1 && binary.LittleEndian.Uint16(data[18:20]) == 0x003e
}

func isPE64AMD64Header(data []byte) bool {
	if len(data) < 0x40 || data[0] != 'M' || data[1] != 'Z' {
		return false
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3c:0x40]))
	if peOff < 0x40 || peOff+6 > len(data) {
		return false
	}
	if !bytes.Equal(data[peOff:peOff+4], []byte{'P', 'E', 0, 0}) {
		return false
	}
	return binary.LittleEndian.Uint16(data[peOff+4:peOff+6]) == 0x8664
}

func buildLinuxRuntimeArchive(ovpnPath, licensePath, wantOvpnSHA, wantLicSHA string, wantOvpnSize, wantLicSize int) ([]byte, bundled.RuntimeManifest, *bundled.Bundle, error) {
	ovpnData, err := os.ReadFile(ovpnPath)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("读取 Linux 静态 openvpn 失败 %s: %w", ovpnPath, err)
	}
	if !isELF64X8664Header(ovpnData) {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("Linux openvpn 文件不是有效的 ELF64 x86_64 可执行文件: %s", ovpnPath)
	}
	if err := verifyDigestAndSize("linux/amd64 openvpn", ovpnData, wantOvpnSHA, wantOvpnSize); err != nil {
		return nil, bundled.RuntimeManifest{}, nil, err
	}

	licData, err := os.ReadFile(licensePath)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("读取第三方许可证文件失败 %s: %w", licensePath, err)
	}
	if err := verifyDigestAndSize("LICENSE-THIRD-PARTY.txt", licData, wantLicSHA, wantLicSize); err != nil {
		return nil, bundled.RuntimeManifest{}, nil, err
	}

	files := []bundled.SourceFile{
		{RelPath: bundled.RelLinuxOpenVPNBin, Role: "engine", Data: ovpnData},
		{RelPath: bundled.RelLinuxLicenseTxt, Role: "license", Data: licData},
	}
	zipBytes, mf, err := bundled.BuildDeterministicZip(bundled.KindClient, "", files)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("构建 Linux 运行时压缩包失败: %w", err)
	}
	b, err := verifyLinuxRuntimeZipBytes(zipBytes, wantOvpnSHA, wantLicSHA, wantOvpnSize, wantLicSize)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, err
	}
	return zipBytes, mf, b, nil
}

func verifyLinuxRuntimeZipBytes(zipBytes []byte, wantOvpnSHA, wantLicSHA string, wantOvpnSize, wantLicSize int) (*bundled.Bundle, error) {
	b, err := bundled.OpenSingleArchive(zipBytes)
	if err != nil {
		return nil, fmt.Errorf("打开 Linux 运行时压缩包失败: %w", err)
	}
	if err := b.Verify(); err != nil {
		return nil, fmt.Errorf("Linux 运行时压缩包完整性校验失败: %w", err)
	}
	ovpnData, err := b.ReadFile(bundled.RelLinuxOpenVPNBin)
	if err != nil {
		return nil, fmt.Errorf("Linux 运行时缺少 %s: %w", bundled.RelLinuxOpenVPNBin, err)
	}
	if !isELF64X8664Header(ovpnData) {
		return nil, errors.New("Linux 运行时压缩包中的 openvpn 不是有效的 ELF64 x86_64 二进制")
	}
	if err := verifyDigestAndSize("linux/amd64 openvpn", ovpnData, wantOvpnSHA, wantOvpnSize); err != nil {
		return nil, err
	}
	licData, err := b.ReadFile(bundled.RelLinuxLicenseTxt)
	if err != nil {
		return nil, fmt.Errorf("Linux 运行时缺少 %s: %w", bundled.RelLinuxLicenseTxt, err)
	}
	if err := verifyDigestAndSize("LICENSE-THIRD-PARTY.txt", licData, wantLicSHA, wantLicSize); err != nil {
		return nil, err
	}
	return b, nil
}

func isMachO64Arm64Header(data []byte) bool {
	// Mach-O 64-bit little-endian (MH_MAGIC_64 = 0xfeedfacf) + CPU_TYPE_ARM64 (0x0100000c).
	if len(data) < 8 || !bytes.HasPrefix(data, []byte{0xcf, 0xfa, 0xed, 0xfe}) {
		return false
	}
	return binary.LittleEndian.Uint32(data[4:8]) == 0x0100000c
}

func buildDarwinRuntimeArchive(ovpnPath, licensePath, wantOvpnSHA, wantLicSHA string, wantOvpnSize, wantLicSize int) ([]byte, bundled.RuntimeManifest, *bundled.Bundle, error) {
	ovpnData, err := os.ReadFile(ovpnPath)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("读取 macOS 静态 openvpn 失败 %s: %w", ovpnPath, err)
	}
	if !isMachO64Arm64Header(ovpnData) {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("macOS openvpn 文件不是有效的 64 位 arm64 Mach-O 文件: %s", ovpnPath)
	}
	if err := verifyDigestAndSize("darwin/arm64 openvpn", ovpnData, wantOvpnSHA, wantOvpnSize); err != nil {
		return nil, bundled.RuntimeManifest{}, nil, err
	}

	licData, err := os.ReadFile(licensePath)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("读取第三方许可证文件失败 %s: %w", licensePath, err)
	}
	if err := verifyDigestAndSize("LICENSE-THIRD-PARTY.txt", licData, wantLicSHA, wantLicSize); err != nil {
		return nil, bundled.RuntimeManifest{}, nil, err
	}

	files := []bundled.SourceFile{
		{RelPath: bundled.RelLinuxOpenVPNBin, Role: "engine", Data: ovpnData},
		{RelPath: bundled.RelLinuxLicenseTxt, Role: "license", Data: licData},
	}
	zipBytes, mf, err := bundled.BuildDeterministicZip(bundled.KindClient, "", files)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, fmt.Errorf("构建 macOS 运行时压缩包失败: %w", err)
	}
	b, err := verifyDarwinRuntimeZipBytes(zipBytes, wantOvpnSHA, wantLicSHA, wantOvpnSize, wantLicSize)
	if err != nil {
		return nil, bundled.RuntimeManifest{}, nil, err
	}
	return zipBytes, mf, b, nil
}

func verifyDarwinRuntimeZipBytes(zipBytes []byte, wantOvpnSHA, wantLicSHA string, wantOvpnSize, wantLicSize int) (*bundled.Bundle, error) {
	b, err := bundled.OpenSingleArchive(zipBytes)
	if err != nil {
		return nil, fmt.Errorf("打开 macOS 运行时压缩包失败: %w", err)
	}
	if err := b.Verify(); err != nil {
		return nil, fmt.Errorf("macOS 运行时压缩包完整性校验失败: %w", err)
	}
	ovpnData, err := b.ReadFile(bundled.RelLinuxOpenVPNBin)
	if err != nil {
		return nil, fmt.Errorf("macOS 运行时缺少 %s: %w", bundled.RelLinuxOpenVPNBin, err)
	}
	if !isMachO64Arm64Header(ovpnData) {
		return nil, errors.New("macOS 运行时压缩包中的 openvpn 不是有效的 64 位 arm64 Mach-O 二进制")
	}
	if err := verifyDigestAndSize("darwin/arm64 openvpn", ovpnData, wantOvpnSHA, wantOvpnSize); err != nil {
		return nil, err
	}
	licData, err := b.ReadFile(bundled.RelLinuxLicenseTxt)
	if err != nil {
		return nil, fmt.Errorf("macOS 运行时缺少 %s: %w", bundled.RelLinuxLicenseTxt, err)
	}
	if err := verifyDigestAndSize("LICENSE-THIRD-PARTY.txt", licData, wantLicSHA, wantLicSize); err != nil {
		return nil, err
	}
	return b, nil
}

func writeFileEnsureDir(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func main() {
	openvpnDir := flag.String("openvpn-dir", `C:\Program Files\OpenVPN`, "read-only official OpenVPN installation directory")
	driverStore := flag.String("driver-store", `C:\Windows\System32\DriverStore\FileRepository`, "read-only Windows DriverStore FileRepository path")
	tapDriverDir := flag.String("tap-driver-dir", "", "optional directory containing official WHQL OemVista.inf, tap0901.cat, tap0901.sys")
	addTapDriverDir := flag.String("add-tap-driver-dir", "", "optional directory to merge official WHQL OemVista.inf, tap0901.cat, tap0901.sys into cached client_runtime_win64.zip")
	repoRoot := flag.String("repo-root", ".", "repository root containing internal/bundled")
	distZipsDir := flag.String("dist-zips-dir", "", "optional directory to also emit standalone client/server zip archives")
	linuxOpenVPN := flag.String("linux-openvpn", "", "optional path to static linux/amd64 openvpn binary to repack runtime_linux_amd64.zip")
	linuxLicense := flag.String("linux-license", "", "optional path to LICENSE-THIRD-PARTY.txt paired with -linux-openvpn")
	linuxOpenVPNSHA := flag.String("linux-openvpn-sha256", DefaultLinuxOpenVPNSHA256, "expected SHA-256 of static linux/amd64 openvpn binary")
	linuxLicenseSHA := flag.String("linux-license-sha256", DefaultLinuxLicenseSHA256, "expected SHA-256 of LICENSE-THIRD-PARTY.txt")
	darwinOpenVPN := flag.String("darwin-openvpn", "", "optional path to static darwin/arm64 openvpn binary to repack runtime_darwin_arm64.zip")
	darwinLicense := flag.String("darwin-license", "", "optional path to LICENSE-THIRD-PARTY.txt paired with -darwin-openvpn")
	darwinOpenVPNSHA := flag.String("darwin-openvpn-sha256", DefaultDarwinOpenVPNSHA256, "expected SHA-256 of static darwin/arm64 openvpn binary")
	darwinLicenseSHA := flag.String("darwin-license-sha256", DefaultDarwinLicenseSHA256, "expected SHA-256 of macOS LICENSE-THIRD-PARTY.txt")
	skipWindows := flag.Bool("skip-windows", false, "skip packing Windows runtime archives")
	skipLinux := flag.Bool("skip-linux", false, "skip packing or verifying Linux runtime archive")
	skipDarwin := flag.Bool("skip-darwin", false, "skip packing or verifying macOS runtime archive")
	verifyMachO := flag.String("verify-macho", "", "verify a 64-bit Mach-O binary's LC_CODE_SIGNATURE and exit")
	flag.Parse()

	if target := strings.TrimSpace(*verifyMachO); target != "" {
		raw, err := os.ReadFile(target)
		if err != nil {
			fmt.Fprintf(os.Stderr, "packruntime: read %s: %v\n", target, err)
			os.Exit(1)
		}
		sigInfo, err := domain.VerifyMachOAdHocSignature(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "packruntime: Mach-O signature invalid (%s): %v\n", target, err)
			os.Exit(1)
		}
		fmt.Printf("MACHO OK: %s (ident=%s pages=%d code_limit=%d)\n", target, sigInfo.Identifier, sigInfo.NumCodeSlots, sigInfo.CodeLimit)
		return
	}

	if !*skipWindows {
		clientOut := filepath.Join(*repoRoot, "internal", "bundled", "clientrt", "assets", "client_runtime_win64.zip")
		srcOpenVPNExe := filepath.Join(*openvpnDir, "bin", "openvpn.exe")
		if info, statErr := os.Stat(srcOpenVPNExe); statErr == nil && info.Mode().IsRegular() && strings.TrimSpace(*tapDriverDir) != "" {
			driverDir, driverVer, err := findLatestDCODriverDir(*driverStore)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: %v\n", err)
				os.Exit(1)
			}

			clientFiles, err := collectSpecs(clientRuntimeSpecs, *openvpnDir, driverDir, *tapDriverDir)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: %v\n", err)
				os.Exit(1)
			}

			clientZip, clientMF, err := bundled.BuildDeterministicZip(bundled.KindClient, driverVer, clientFiles)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: build windows runtime zip: %v\n", err)
				os.Exit(1)
			}
			if err := writeFileEnsureDir(clientOut, clientZip); err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: write %s: %v\n", clientOut, err)
				os.Exit(1)
			}
			if *distZipsDir != "" {
				if err := writeFileEnsureDir(filepath.Join(*distZipsDir, "client_runtime_win64.zip"), clientZip); err != nil {
					fmt.Fprintf(os.Stderr, "packruntime: write dist windows runtime zip: %v\n", err)
					os.Exit(1)
				}
			}

			winBundle, err := bundled.OpenSingleArchive(clientZip)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: windows runtime bundle open failed: %v\n", err)
				os.Exit(1)
			}
			if verr := winBundle.Verify(); verr != nil {
				fmt.Fprintf(os.Stderr, "packruntime: windows runtime bundle verification failed: %v\n", verr)
				os.Exit(1)
			}
			for _, reqPE := range []string{bundled.RelOpenVPNExe, bundled.RelTapctlExe} {
				raw, rerr := winBundle.ReadFile(reqPE)
				if rerr != nil || !isPE64AMD64Header(raw) {
					fmt.Fprintf(os.Stderr, "packruntime: Windows 运行时中的 %s 不是有效的 PE64 amd64 二进制: %v\n", reqPE, rerr)
					os.Exit(1)
				}
			}
			fmt.Printf("driver_dir=%s driver_ver=%s\n", driverDir, driverVer)
			fmt.Printf("client_runtime_win64.zip: %d bytes (%d files) fp=%s\n", len(clientZip), len(clientMF.Files), winBundle.Fingerprint())
		} else if strings.TrimSpace(*addTapDriverDir) != "" {
			cachedWinZip, err := os.ReadFile(clientOut)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 读取缓存的 %s 失败: %v\n", clientOut, err)
				os.Exit(1)
			}
			origBundle, err := bundled.OpenSingleArchive(cachedWinZip)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 打开缓存的 %s 失败: %v\n", clientOut, err)
				os.Exit(1)
			}
			if verr := origBundle.Verify(); verr != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 校验缓存的 %s 失败: %v\n", clientOut, verr)
				os.Exit(1)
			}
			origMF := origBundle.Manifest()
			var merged []bundled.SourceFile
			for _, entry := range origMF.Files {
				if entry.Path == bundled.RelTapDriverInf || entry.Path == bundled.RelTapDriverCat || entry.Path == bundled.RelTapDriverSys {
					continue
				}
				raw, rerr := origBundle.ReadFile(entry.Path)
				if rerr != nil {
					fmt.Fprintf(os.Stderr, "packruntime: 读取 %s 失败: %v\n", entry.Path, rerr)
					os.Exit(1)
				}
				merged = append(merged, bundled.SourceFile{RelPath: entry.Path, Role: entry.Role, Data: raw})
			}
			for _, te := range []struct{ rel, name string }{
				{bundled.RelTapDriverInf, "OemVista.inf"},
				{bundled.RelTapDriverCat, "tap0901.cat"},
				{bundled.RelTapDriverSys, "tap0901.sys"},
			} {
				raw, rerr := os.ReadFile(filepath.Join(*addTapDriverDir, te.name))
				if rerr != nil || len(raw) == 0 {
					fmt.Fprintf(os.Stderr, "packruntime: 读取 %s 失败: %v\n", te.name, rerr)
					os.Exit(1)
				}
				merged = append(merged, bundled.SourceFile{RelPath: te.rel, Role: "driver-tap", Data: raw})
			}
			clientZip, clientMF, err := bundled.BuildDeterministicZip(origMF.Kind, origMF.DriverVersion, merged)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 重新打包 %s 失败: %v\n", clientOut, err)
				os.Exit(1)
			}
			if err := writeFileEnsureDir(clientOut, clientZip); err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 写入 %s 失败: %v\n", clientOut, err)
				os.Exit(1)
			}
			winBundle, err := bundled.OpenSingleArchive(clientZip)
			if err != nil || winBundle.Verify() != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 校验重打包的 %s 失败: %v\n", clientOut, err)
				os.Exit(1)
			}
			fmt.Printf("client_runtime_win64.zip: %d bytes (%d files) fp=%s (tap-windows6 merged)\n", len(clientZip), len(clientMF.Files), winBundle.Fingerprint())
		} else {
			cachedWinZip, err := os.ReadFile(clientOut)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 未找到 %s 且缺少缓存的 %s: %v\n", srcOpenVPNExe, clientOut, err)
				os.Exit(1)
			}
			winBundle, err := bundled.OpenSingleArchive(cachedWinZip)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 打开缓存的 %s 失败: %v\n", clientOut, err)
				os.Exit(1)
			}
			if verr := winBundle.Verify(); verr != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 校验缓存的 %s 失败: %v\n", clientOut, verr)
				os.Exit(1)
			}
			for _, reqPE := range []string{bundled.RelOpenVPNExe, bundled.RelTapctlExe} {
				raw, rerr := winBundle.ReadFile(reqPE)
				if rerr != nil || !isPE64AMD64Header(raw) {
					fmt.Fprintf(os.Stderr, "packruntime: 缓存的 %s 中 %s 不是有效的 PE64 amd64 二进制: %v\n", clientOut, reqPE, rerr)
					os.Exit(1)
				}
			}
			for _, req := range []string{bundled.RelDriverInf, bundled.RelDriverCat, bundled.RelDriverSys, bundled.RelTapDriverInf, bundled.RelTapDriverCat, bundled.RelTapDriverSys} {
				if raw, rerr := winBundle.ReadFile(req); rerr != nil || len(raw) == 0 {
					fmt.Fprintf(os.Stderr, "packruntime: 缓存的 %s 缺少必需驱动文件 %s: %v\n", clientOut, req, rerr)
					os.Exit(1)
				}
			}
			fmt.Printf("client_runtime_win64.zip: %d bytes (%d files) fp=%s (cached verified)\n", len(cachedWinZip), len(winBundle.Manifest().Files), winBundle.Fingerprint())
		}
	}

	if !*skipLinux {
		linuxOut := filepath.Join(*repoRoot, "internal", "bundled", "clientrt", "assets", "runtime_linux_amd64.zip")
		wantOvpnSize := 0
		wantLicSize := 0
		if strings.EqualFold(strings.TrimSpace(*linuxOpenVPNSHA), DefaultLinuxOpenVPNSHA256) {
			wantOvpnSize = DefaultLinuxOpenVPNSize
		}
		if strings.EqualFold(strings.TrimSpace(*linuxLicenseSHA), DefaultLinuxLicenseSHA256) {
			wantLicSize = DefaultLinuxLicenseSize
		}

		if strings.TrimSpace(*linuxOpenVPN) != "" || strings.TrimSpace(*linuxLicense) != "" {
			if strings.TrimSpace(*linuxOpenVPN) == "" || strings.TrimSpace(*linuxLicense) == "" {
				fmt.Fprintln(os.Stderr, "packruntime: -linux-openvpn 与 -linux-license 必须同时提供")
				os.Exit(2)
			}
			linuxZip, linuxMF, linuxBundle, err := buildLinuxRuntimeArchive(
				*linuxOpenVPN, *linuxLicense, *linuxOpenVPNSHA, *linuxLicenseSHA, wantOvpnSize, wantLicSize,
			)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: %v\n", err)
				os.Exit(1)
			}
			if err := writeFileEnsureDir(linuxOut, linuxZip); err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: write %s: %v\n", linuxOut, err)
				os.Exit(1)
			}
			if *distZipsDir != "" {
				if err := writeFileEnsureDir(filepath.Join(*distZipsDir, "runtime_linux_amd64.zip"), linuxZip); err != nil {
					fmt.Fprintf(os.Stderr, "packruntime: write dist linux zip: %v\n", err)
					os.Exit(1)
				}
			}
			fmt.Printf("runtime_linux_amd64.zip:  %d bytes (%d files) fp=%s (packed)\n", len(linuxZip), len(linuxMF.Files), linuxBundle.Fingerprint())
		} else {
			cachedZip, err := os.ReadFile(linuxOut)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 未找到已缓存的 %s，请通过 -linux-openvpn 与 -linux-license 生成: %v\n", linuxOut, err)
				os.Exit(1)
			}
			linuxBundle, err := verifyLinuxRuntimeZipBytes(cachedZip, *linuxOpenVPNSHA, *linuxLicenseSHA, wantOvpnSize, wantLicSize)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 校验缓存的 %s 失败: %v\n", linuxOut, err)
				os.Exit(1)
			}
			fmt.Printf("runtime_linux_amd64.zip:  %d bytes (%d files) fp=%s (cached verified)\n", len(cachedZip), len(linuxBundle.Manifest().Files), linuxBundle.Fingerprint())
		}
	}

	if !*skipDarwin {
		darwinOut := filepath.Join(*repoRoot, "internal", "bundled", "clientrt", "assets", "runtime_darwin_arm64.zip")
		wantOvpnSize := 0
		wantLicSize := 0
		if strings.EqualFold(strings.TrimSpace(*darwinOpenVPNSHA), DefaultDarwinOpenVPNSHA256) {
			wantOvpnSize = DefaultDarwinOpenVPNSize
		}
		if strings.EqualFold(strings.TrimSpace(*darwinLicenseSHA), DefaultDarwinLicenseSHA256) {
			wantLicSize = DefaultDarwinLicenseSize
		}

		if strings.TrimSpace(*darwinOpenVPN) != "" || strings.TrimSpace(*darwinLicense) != "" {
			if strings.TrimSpace(*darwinOpenVPN) == "" || strings.TrimSpace(*darwinLicense) == "" {
				fmt.Fprintln(os.Stderr, "packruntime: -darwin-openvpn 与 -darwin-license 必须同时提供")
				os.Exit(2)
			}
			darwinZip, darwinMF, darwinBundle, err := buildDarwinRuntimeArchive(
				*darwinOpenVPN, *darwinLicense, *darwinOpenVPNSHA, *darwinLicenseSHA, wantOvpnSize, wantLicSize,
			)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: %v\n", err)
				os.Exit(1)
			}
			if err := writeFileEnsureDir(darwinOut, darwinZip); err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: write %s: %v\n", darwinOut, err)
				os.Exit(1)
			}
			if *distZipsDir != "" {
				if err := writeFileEnsureDir(filepath.Join(*distZipsDir, "runtime_darwin_arm64.zip"), darwinZip); err != nil {
					fmt.Fprintf(os.Stderr, "packruntime: write dist darwin zip: %v\n", err)
					os.Exit(1)
				}
			}
			fmt.Printf("runtime_darwin_arm64.zip: %d bytes (%d files) fp=%s (packed)\n", len(darwinZip), len(darwinMF.Files), darwinBundle.Fingerprint())
		} else {
			cachedZip, err := os.ReadFile(darwinOut)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 未找到已缓存的 %s，请通过 -darwin-openvpn 与 -darwin-license 生成: %v\n", darwinOut, err)
				os.Exit(1)
			}
			darwinBundle, err := verifyDarwinRuntimeZipBytes(cachedZip, *darwinOpenVPNSHA, *darwinLicenseSHA, wantOvpnSize, wantLicSize)
			if err != nil {
				fmt.Fprintf(os.Stderr, "packruntime: 校验缓存的 %s 失败: %v\n", darwinOut, err)
				os.Exit(1)
			}
			fmt.Printf("runtime_darwin_arm64.zip: %d bytes (%d files) fp=%s (cached verified)\n", len(cachedZip), len(darwinBundle.Manifest().Files), darwinBundle.Fingerprint())
		}
	}
}

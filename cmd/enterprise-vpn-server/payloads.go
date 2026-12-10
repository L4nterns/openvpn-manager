package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"runtime"

	"ovpn-manager/internal/app"
	"ovpn-manager/internal/bundled/serverrt"
	"ovpn-manager/internal/domain"
)

//go:embed embedded_stubs/enterprise-vpn-client-windows-amd64.exe
var embeddedClientWindows []byte

//go:embed embedded_stubs/enterprise-vpn-client-linux-amd64
var embeddedClientLinux []byte

//go:embed embedded_stubs/enterprise-vpn-client-darwin-arm64
var embeddedClientDarwin []byte

func isRealPE(data []byte) bool {
	return len(data) >= 64 && data[0] == 'M' && data[1] == 'Z'
}

func isRealELF(data []byte) bool {
	return len(data) >= 64 && bytes.HasPrefix(data, []byte{0x7f, 'E', 'L', 'F'})
}

func isRealMachO64(data []byte) bool {
	return domain.IsMachO64(data)
}

func loadEmbeddedPayloads() app.EmbeddedPayloads {
	var p app.EmbeddedPayloads
	if isRealPE(embeddedClientWindows) {
		p.ClientStubWindows = embeddedClientWindows
	}
	if isRealELF(embeddedClientLinux) {
		p.ClientStubLinux = embeddedClientLinux
	}
	if isRealMachO64(embeddedClientDarwin) {
		p.ClientStubDarwin = embeddedClientDarwin
	}
	return p
}

func verifyBundle(payloads app.EmbeddedPayloads, checkServerRT func() error) error {
	if checkServerRT != nil {
		if err := checkServerRT(); err != nil {
			return err
		}
	}
	if !isRealPE(payloads.ClientStubWindows) {
		return fmt.Errorf("未内嵌有效的 Windows (windows/amd64) 客户端模板程序")
	}
	if !isRealELF(payloads.ClientStubLinux) {
		return fmt.Errorf("未内嵌有效的 Linux (linux/amd64) 客户端模板程序")
	}
	if !isRealMachO64(payloads.ClientStubDarwin) {
		return fmt.Errorf("未内嵌有效的 macOS (darwin/arm64) 客户端模板程序")
	}
	return nil
}

func verifySystemServerRuntime() error {
	if !serverrt.Available() {
		return fmt.Errorf("%s/%s 服务端二进制缺少内置 OpenVPN 运行时压缩包", runtime.GOOS, runtime.GOARCH)
	}
	bundle, err := serverrt.Runtime()
	if err != nil {
		return fmt.Errorf("加载内置服务端运行时失败：%w", err)
	}
	if err := bundle.Verify(); err != nil {
		return fmt.Errorf("内置服务端运行时 SHA-256 校验失败：%w", err)
	}
	return nil
}

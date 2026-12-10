package clientengine

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestAutostartRenderersAndParsers(t *testing.T) {
	// 1. Windows Task Scheduler XML (UTF-16LE BOM, InteractiveToken, HighestAvailable, IgnoreNew, PT0S, --autostart).
	xmlBytes, err := RenderWindowsAutostartTaskXML("总部 & 研发", "S-1-5-21-100-200-300-1001", `C:\ProgramData\EnterpriseVPN\bin\enterprise-vpn-client-hq.exe`)
	if err != nil {
		t.Fatalf("RenderWindowsAutostartTaskXML failed: %v", err)
	}
	if len(xmlBytes) < 4 || xmlBytes[0] != 0xFF || xmlBytes[1] != 0xFE {
		t.Fatalf("expected UTF-16LE BOM in Windows task XML")
	}
	decoded := decodePossibleUTF16LE(xmlBytes)
	for _, want := range []string{
		`<UserId>S-1-5-21-100-200-300-1001</UserId>`,
		`<LogonType>InteractiveToken</LogonType>`,
		`<RunLevel>HighestAvailable</RunLevel>`,
		`<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>`,
		`<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>`,
		`<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>`,
		`<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>`,
		`<Command>"C:\ProgramData\EnterpriseVPN\bin\enterprise-vpn-client-hq.exe"</Command>`,
		`<Arguments>--autostart</Arguments>`,
		`总部 &amp; 研发`,
	} {
		if !strings.Contains(decoded, want) {
			t.Fatalf("Windows task XML missing %q:\n%s", want, decoded)
		}
	}
	exists, enabled := ParseWindowsAutostartTaskQueryXML(xmlBytes)
	if !exists || !enabled {
		t.Fatalf("expected rendered Windows task XML parsed as exists=true enabled=true, got %v %v", exists, enabled)
	}
	disabledXML := strings.Replace(decoded, "<Enabled>true</Enabled>", "<Enabled>false</Enabled>", -1)
	if ex2, en2 := ParseWindowsAutostartTaskQueryXML([]byte(disabledXML)); !ex2 || en2 {
		t.Fatalf("expected disabled Windows task XML parsed as exists=true enabled=false, got %v %v", ex2, en2)
	}
	// Real CP936 (GBK) encoded `schtasks /Query /XML` output produced under -H=windowsgui:
	// contains GBK bytes for "安全接入客户端开机自启 (corp-vpn)" inside <Description>.
	gbkDesc := []byte{
		0xB0, 0xB2, 0xC8, 0xAB, 0xBD, 0xD3, 0xC8, 0xEB, // 安全接入
		0xBF, 0xCD, 0xBB, 0xA7, 0xB6, 0xCB, // 客户端
		0xBF, 0xAA, 0xBB, 0xFA, 0xD7, 0xD4, 0xC6, 0xF4, // 开机自启
	}
	var cp936XML bytes.Buffer
	cp936XML.WriteString("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n")
	cp936XML.WriteString("<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n")
	cp936XML.WriteString("  <RegistrationInfo><Description>")
	cp936XML.Write(gbkDesc)
	cp936XML.WriteString(" (corp-vpn)</Description></RegistrationInfo>\r\n")
	cp936XML.WriteString("  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>\r\n")
	cp936XML.WriteString("  <Settings><Enabled>true</Enabled></Settings>\r\n")
	cp936XML.WriteString("</Task>\r\n")
	if exGBK, enGBK := ParseWindowsAutostartTaskQueryXML(cp936XML.Bytes()); !exGBK || !enGBK {
		t.Fatalf("expected CP936 GBK schtasks XML parsed as exists=true enabled=true across all OSes, got %v %v", exGBK, enGBK)
	}

	// 2. macOS LaunchAgent plist (Aqua, RunAtLoad=true, --autostart, NO KeepAlive).
	plist, err := RenderDarwinClientLaunchAgentPlist(
		"com.enterprisevpn.client.corp",
		"/Users/alice/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-client-corp",
	)
	if err != nil {
		t.Fatalf("RenderDarwinClientLaunchAgentPlist failed: %v", err)
	}
	for _, want := range []string{
		"<string>com.enterprisevpn.client.corp</string>",
		"<string>/Users/alice/Library/Application Support/EnterpriseVPN/bin/enterprise-vpn-client-corp</string>",
		"<string>--autostart</string>",
		"<key>RunAtLoad</key>",
		"<key>LimitLoadToSessionType</key>",
		"<string>Aqua</string>",
	} {
		if !strings.Contains(plist, want) {
			t.Fatalf("macOS LaunchAgent plist missing %q:\n%s", want, plist)
		}
	}
	if strings.Contains(plist, "KeepAlive") {
		t.Fatalf("LaunchAgent plist must NOT include KeepAlive:\n%s", plist)
	}
	if !ParseDarwinLaunchAgentEnabled(plist) {
		t.Fatal("expected ParseDarwinLaunchAgentEnabled == true")
	}

	// 3. Linux XDG Autostart .desktop (Exec quoting and escaping).
	desktop, err := RenderLinuxDesktopAutostart("Corp %HQ\nLine2", `/home/alice/.config/enterprise-vpn/bin/ovpn "client" $100%`)
	if err != nil {
		t.Fatalf("RenderLinuxDesktopAutostart failed: %v", err)
	}
	if !strings.Contains(desktop, `Exec="/home/alice/.config/enterprise-vpn/bin/ovpn \"client\" \$100%%" --autostart`) {
		t.Fatalf("unexpected Linux desktop Exec escaping:\n%s", desktop)
	}
	if !ParseLinuxDesktopAutostartEnabled(desktop) {
		t.Fatal("expected ParseLinuxDesktopAutostartEnabled == true")
	}
	if ParseLinuxDesktopAutostartEnabled(desktop + "Hidden=true\n") {
		t.Fatal("expected Hidden=true desktop entry to report disabled")
	}
}

func TestVaultDataAutoLoginSanitization(t *testing.T) {
	rawJSON := `{"override_host":"vpn.example.com","override_port":443,"remember_password":true,"username":"alice","password":"Secret!2026"}`
	var v VaultData
	if err := json.Unmarshal([]byte(rawJSON), &v); err != nil {
		t.Fatalf("unmarshal vault JSON failed: %v", err)
	}
	s := v.Sanitized()
	if s.Username != "alice" || !s.RememberPassword || s.Password != "Secret!2026" || s.AutoLogin {
		t.Fatalf("unexpected sanitized vault: %+v", s)
	}

	// AutoLogin without RememberPassword or empty Password must be cleared by Sanitized().
	v2 := VaultData{
		Username:         "alice",
		RememberPassword: false,
		AutoLogin:        true,
		Password:         "Secret!2026",
	}.Sanitized()
	if v2.Username != "alice" || v2.RememberPassword || v2.Password != "" || v2.AutoLogin {
		t.Fatalf("expected username kept and password+auto_login cleared, got %+v", v2)
	}

	// Empty username clears everything credential-related.
	v3 := VaultData{
		Username:         "",
		RememberPassword: true,
		AutoLogin:        true,
		Password:         "Secret!2026",
	}.Sanitized()
	if v3.RememberPassword || v3.AutoLogin || v3.Password != "" {
		t.Fatalf("expected empty username to clear password and auto_login, got %+v", v3)
	}
	_ = bytes.Equal
}

func TestClassifyLogFailureWithElevation(t *testing.T) {
	codeElev, msgElev := classifyLogFailureWithElevation("OpenVPN DCO adapter open failed", true)
	if codeElev != ErrCodeDriverError || !strings.Contains(msgElev, "占用") || strings.Contains(msgElev, "请以管理员身份运行") {
		t.Fatalf("elevated driver failure misclassified: code=%s msg=%q", codeElev, msgElev)
	}
	codeNonElev, msgNonElev := classifyLogFailureWithElevation("OpenVPN DCO adapter open failed", false)
	if codeNonElev != ErrCodeDriverError || !strings.Contains(msgNonElev, "管理员") {
		t.Fatalf("non-elevated driver failure misclassified: code=%s msg=%q", codeNonElev, msgNonElev)
	}
}

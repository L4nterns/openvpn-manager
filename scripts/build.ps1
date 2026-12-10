#Requires -Version 5.1
param(
    [switch]$SyncFromWSL,
    [switch]$SkipTests,
    [string]$WindowsOpenVPNDir = "",
    [string]$TapDriverDir = "",
    [string]$LinuxOpenVPN = "",
    [string]$LinuxLicense = "",
    [string]$LinuxOpenVPNSHA256 = "",
    [string]$LinuxLicenseSHA256 = "",
    [string]$DarwinOpenVPN = "",
    [string]$DarwinLicense = "",
    [string]$DarwinOpenVPNSHA256 = "",
    [string]$DarwinLicenseSHA256 = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-GoExecutable {
    $sdkGo = Join-Path $env:USERPROFILE "sdk\go1.23.4\bin\go.exe"
    if (Test-Path -LiteralPath $sdkGo) {
        return $sdkGo
    }
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-Path -LiteralPath $cmd.Source)) {
        return $cmd.Source
    }
    throw "未找到 Go 编译器（go.exe），请安装 Go 1.23.4。"
}

function Invoke-GoStep {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$GoExe,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $false)][string]$GoOS = "",
        [Parameter(Mandatory = $false)][string]$GoArch = ""
    )
    Write-Host "==> $Label" -ForegroundColor Cyan
    $prevOS = $env:GOOS
    $prevArch = $env:GOARCH
    try {
        if ($GoOS) { $env:GOOS = $GoOS } else { Remove-Item Env:\GOOS -ErrorAction SilentlyContinue }
        if ($GoArch) { $env:GOARCH = $GoArch } else { Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue }
        & $GoExe @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "$Label 失败（退出码：$LASTEXITCODE）"
        }
    }
    finally {
        if ($null -eq $prevOS) { Remove-Item Env:\GOOS -ErrorAction SilentlyContinue } else { $env:GOOS = $prevOS }
        if ($null -eq $prevArch) { Remove-Item Env:\GOARCH -ErrorAction SilentlyContinue } else { $env:GOARCH = $prevArch }
    }
}

function Invoke-CapturedExe {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $false)][string]$WorkingDirectory = ""
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $quoted = foreach ($a in $Arguments) {
        if ($a -match '[\s"]') { '"' + ($a -replace '"', '\"') + '"' } else { $a }
    }
    $psi.Arguments = ($quoted -join " ")
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    if ($WorkingDirectory) {
        $psi.WorkingDirectory = $WorkingDirectory
    }

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdoutTask.Result.Trim()
        StdErr   = $stderrTask.Result.Trim()
    }
}

function Restore-EmbeddedPlaceholders {
    param([Parameter(Mandatory = $true)][string]$RepoRoot)
    $stubDir = Join-Path $RepoRoot "cmd\enterprise-vpn-server\embedded_stubs"
    New-Item -ItemType Directory -Path $stubDir -Force | Out-Null
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $placeholders = @{
        "enterprise-vpn-client-windows-amd64.exe" = "OVPN_DEV_PLACEHOLDER_WINDOWS_AMD64`n"
        "enterprise-vpn-client-linux-amd64"       = "OVPN_DEV_PLACEHOLDER_LINUX_AMD64`n"
        "enterprise-vpn-client-darwin-arm64"      = "OVPN_DEV_PLACEHOLDER_DARWIN_ARM64`n"
    }
    foreach ($kv in $placeholders.GetEnumerator()) {
        $dst = Join-Path $stubDir $kv.Key
        $written = $false
        for ($attempt = 1; $attempt -le 10; $attempt++) {
            try {
                [System.IO.File]::WriteAllText($dst, $kv.Value, $utf8NoBom)
                $written = $true
                break
            } catch [System.IO.IOException] {
                if ($attempt -eq 10) { throw }
                Start-Sleep -Milliseconds 300
            }
        }
    }
}

function Assert-PEVersionInfo {
    param(
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$ExpectedVersion,
        [Parameter(Mandatory = $true)][string]$ExpectedOriginalName,
        [Parameter(Mandatory = $true)][string]$ExpectedInternalName
    )
    $vi = (Get-Item -LiteralPath $ExePath).VersionInfo
    $prodVer = if ($null -ne $vi.ProductVersion) { $vi.ProductVersion.Trim() } else { "" }
    $fileVer = if ($null -ne $vi.FileVersion) { $vi.FileVersion.Trim() } else { "" }
    $origName = if ($null -ne $vi.OriginalFilename) { $vi.OriginalFilename.Trim() } else { "" }
    $intName = if ($null -ne $vi.InternalName) { $vi.InternalName.Trim() } else { "" }

    if ($prodVer -ne $ExpectedVersion -or ($fileVer -ne $ExpectedVersion -and $fileVer -ne "$ExpectedVersion.0") -or
        $origName -ne $ExpectedOriginalName -or $intName -ne $ExpectedInternalName) {
        throw "PE VersionInfo 校验失败 ($ExePath): ProductVersion='$prodVer' FileVersion='$fileVer' OriginalFilename='$origName' InternalName='$intName'"
    }
}

function Assert-PEWindowsGUISubsystem {
    param([Parameter(Mandatory = $true)][string]$ExePath)
    $fs = [System.IO.File]::OpenRead($ExePath)
    try {
        $br = New-Object System.IO.BinaryReader($fs)
        if ($br.ReadUInt16() -ne 0x5A4D) {
            throw "无效的 PE MZ 文件头: $ExePath"
        }
        $fs.Seek(0x3C, [System.IO.SeekOrigin]::Begin) | Out-Null
        $peOff = $br.ReadInt32()
        $fs.Seek($peOff, [System.IO.SeekOrigin]::Begin) | Out-Null
        if ($br.ReadUInt32() -ne 0x00004550) {
            throw "无效的 PE 签名: $ExePath"
        }
        # COFF Header (20 bytes) + Optional Header magic (PE32+ = 0x20B) + Subsystem at +68
        $fs.Seek($peOff + 24, [System.IO.SeekOrigin]::Begin) | Out-Null
        $optMagic = $br.ReadUInt16()
        if ($optMagic -ne 0x020B) {
            throw "非 PE32+ (amd64) 镜像 ($ExePath): magic=0x$($optMagic.ToString('X'))"
        }
        $fs.Seek($peOff + 24 + 68, [System.IO.SeekOrigin]::Begin) | Out-Null
        $subsystem = $br.ReadUInt16()
        if ($subsystem -ne 2) {
            throw "PE Subsystem 必须为 WINDOWS_GUI(2)，实际为 $subsystem ($ExePath)"
        }
    }
    finally {
        $fs.Dispose()
    }
}

function Assert-ELFX8664Binary {
    param([Parameter(Mandatory = $true)][string]$BinPath)
    $fs = [System.IO.File]::OpenRead($BinPath)
    try {
        $hdr = New-Object byte[] 20
        $n = $fs.Read($hdr, 0, $hdr.Length)
        if ($n -lt 20 -or $hdr[0] -ne 0x7F -or $hdr[1] -ne [byte][char]'E' -or $hdr[2] -ne [byte][char]'L' -or $hdr[3] -ne [byte][char]'F') {
            throw "无效的 ELF 文件头: $BinPath"
        }
        if ($hdr[4] -ne 2) {
            throw "非 64 位 ELF 可执行文件: $BinPath"
        }
        $eMachine = [BitConverter]::ToUInt16($hdr, 18)
        if ($eMachine -ne 62) {
            throw "非 x86_64 (EM_X86_64=62) ELF 可执行文件: machine=$eMachine ($BinPath)"
        }
    }
    finally {
        $fs.Dispose()
    }
}

function Assert-MachO64Arm64Binary {
    param([Parameter(Mandatory = $true)][string]$BinPath)
    $fs = [System.IO.File]::OpenRead($BinPath)
    try {
        $hdr = New-Object byte[] 16
        $n = $fs.Read($hdr, 0, $hdr.Length)
        if ($n -lt 16) {
            throw "文件过短，非有效的 Mach-O 二进制: $BinPath"
        }
        if ($hdr[0] -ne 0xCF -or $hdr[1] -ne 0xFA -or $hdr[2] -ne 0xED -or $hdr[3] -ne 0xFE) {
            throw "非 64 位小端 Mach-O 文件头: $BinPath"
        }
        if ($hdr[4] -ne 0x0C -or $hdr[5] -ne 0x00 -or $hdr[6] -ne 0x00 -or $hdr[7] -ne 0x01) {
            throw "非 Apple Silicon (CPU_TYPE_ARM64) Mach-O 二进制: $BinPath"
        }
    }
    finally {
        $fs.Dispose()
    }
}

function Move-LockedOutputAside {
    param([Parameter(Mandatory = $true)][string]$TargetPath)
    if (-not (Test-Path -LiteralPath $TargetPath)) {
        return
    }
    try {
        Remove-Item -LiteralPath $TargetPath -Force -ErrorAction Stop
        return
    }
    catch {
        $backup = $TargetPath + "~"
        try {
            if (Test-Path -LiteralPath $backup) {
                Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
            }
            Move-Item -LiteralPath $TargetPath -Destination $backup -Force -ErrorAction Stop
            Write-Host "    检测到目标程序正在运行，已平滑移至 $backup（无需关闭运行中的窗口）" -ForegroundColor Yellow
            return
        }
        catch {
            $stamp = Get-Date -Format "yyyyMMddHHmmss"
            $altBackup = ($TargetPath -replace '\.exe$', ".$stamp.exe~")
            Move-Item -LiteralPath $TargetPath -Destination $altBackup -Force -ErrorAction Stop
            Write-Host "    检测到目标程序正在运行，已平滑移至 $altBackup（无需关闭运行中的窗口）" -ForegroundColor Yellow
        }
    }
}

$ExpectedVersion = "1.0.0"
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
$ClientSyso = Join-Path $RepoRoot "cmd\enterprise-vpn-client\rsrc_windows_amd64.syso"
$ServerSyso = Join-Path $RepoRoot "cmd\enterprise-vpn-server\rsrc_windows_amd64.syso"
$BuildDir = Join-Path $RepoRoot "build"
$LinuxStageDir = ""

Push-Location -LiteralPath $RepoRoot
try {
    $GoExe = Resolve-GoExecutable
    $env:CGO_ENABLED = "0"
    $env:GOTOOLCHAIN = "local"
    if (-not $env:GOPROXY) {
        $env:GOPROXY = "https://goproxy.cn,direct"
    }

    # Ensure clean placeholder state before running unit tests.
    Restore-EmbeddedPlaceholders -RepoRoot $RepoRoot

    $CachedLinuxZip = Join-Path $RepoRoot "internal\bundled\clientrt\assets\runtime_linux_amd64.zip"
    $packArgs = @("run", "./internal/buildtool/packruntime", "-repo-root", ".")
    if ($WindowsOpenVPNDir) {
        $packArgs += @("-openvpn-dir", $WindowsOpenVPNDir)
    }
    if ($TapDriverDir) {
        $packArgs += @("-tap-driver-dir", $TapDriverDir)
    }
    if ($LinuxOpenVPN -or $LinuxLicense) {
        if (-not ($LinuxOpenVPN -and $LinuxLicense)) {
            throw "-LinuxOpenVPN 与 -LinuxLicense 必须同时提供。"
        }
        $packArgs += @("-linux-openvpn", $LinuxOpenVPN, "-linux-license", $LinuxLicense)
        if ($LinuxOpenVPNSHA256) { $packArgs += @("-linux-openvpn-sha256", $LinuxOpenVPNSHA256) }
        if ($LinuxLicenseSHA256) { $packArgs += @("-linux-license-sha256", $LinuxLicenseSHA256) }
    }
    elseif ($SyncFromWSL -or -not (Test-Path -LiteralPath $CachedLinuxZip)) {
        Write-Host "==> 从 WSL2 拉取并校验静态 Linux OpenVPN 2.7.10 与许可证合集" -ForegroundColor Cyan
        $LinuxStageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ovpn-linux-rt-stage-" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Path $LinuxStageDir -Force | Out-Null
        $wslStage = (& wsl.exe -- wslpath -u ($LinuxStageDir -replace '\\', '/')).Trim()
        if ($LASTEXITCODE -ne 0 -or -not $wslStage) {
            throw "无法转换 WSL 路径，请确认 WSL2 可用或显式传入 -LinuxOpenVPN 与 -LinuxLicense。"
        }
        & wsl.exe -- bash -lc "cp /var/tmp/ovpn-crossbuild/dist/linux-amd64/openvpn '$wslStage/openvpn' && cp /var/tmp/ovpn-crossbuild/dist/LICENSE-THIRD-PARTY.txt '$wslStage/LICENSE-THIRD-PARTY.txt'"
        if ($LASTEXITCODE -ne 0) {
            throw "从 WSL2 复制静态 Linux OpenVPN 运行时失败。"
        }
        $packArgs += @("-linux-openvpn", (Join-Path $LinuxStageDir "openvpn"), "-linux-license", (Join-Path $LinuxStageDir "LICENSE-THIRD-PARTY.txt"))
    }

    if ($DarwinOpenVPN -or $DarwinLicense) {
        if (-not ($DarwinOpenVPN -and $DarwinLicense)) {
            throw "-DarwinOpenVPN 与 -DarwinLicense 必须同时提供。"
        }
        $packArgs += @("-darwin-openvpn", $DarwinOpenVPN, "-darwin-license", $DarwinLicense)
        if ($DarwinOpenVPNSHA256) { $packArgs += @("-darwin-openvpn-sha256", $DarwinOpenVPNSHA256) }
        if ($DarwinLicenseSHA256) { $packArgs += @("-darwin-license-sha256", $DarwinLicenseSHA256) }
    }

    Invoke-GoStep -Label "同步与校验 Windows / Linux / macOS 三端离线 OpenVPN 运行时" -GoExe $GoExe -Arguments $packArgs

    if (-not $SkipTests) {
        Invoke-GoStep -Label "运行全仓 Go 单元测试（含 checkptr 对齐检查）" -GoExe $GoExe `
            -Arguments @("test", "-count=1", "-gcflags=all=-d=checkptr=1", "./...")
    }
    else {
        Write-Host "==> 已指定 -SkipTests，跳过全仓 Go 单元测试（保留 3-OS vet、全量编译与黑盒验收）" -ForegroundColor Yellow
    }

    foreach ($target in @(
        @{ OS = "windows"; Arch = "amd64" },
        @{ OS = "linux";   Arch = "amd64" },
        @{ OS = "darwin";  Arch = "arm64" }
    )) {
        Invoke-GoStep -Label "运行 Go 静态检查 ($($target.OS)/$($target.Arch))" -GoExe $GoExe `
            -Arguments @("vet", "./...") -GoOS $target.OS -GoArch $target.Arch
    }

    Invoke-GoStep -Label "生成客户端 PE 资源 (rsrc_windows_amd64.syso)" -GoExe $GoExe `
        -Arguments @("run", "./internal/buildtool/genres", "-variant", "client", "-out", $ClientSyso)
    Invoke-GoStep -Label "生成服务端 PE 资源 (rsrc_windows_amd64.syso)" -GoExe $GoExe `
        -Arguments @("run", "./internal/buildtool/genres", "-variant", "server", "-out", $ServerSyso)

    $DistWin = Join-Path $RepoRoot "dist\windows-amd64"
    $DistLin = Join-Path $RepoRoot "dist\linux-amd64"
    $DistMac = Join-Path $RepoRoot "dist\darwin-arm64"
    New-Item -ItemType Directory -Path $DistWin, $DistLin, $DistMac, $BuildDir -Force | Out-Null

    # Clean any stale unbound client binaries from dist/; dist/ only ships the 3 server binaries.
    foreach ($stale in @(
        (Join-Path $DistWin "enterprise-vpn-client.exe"),
        (Join-Path $DistLin "enterprise-vpn-client"),
        (Join-Path $DistMac "enterprise-vpn-client")
    )) {
        if (Test-Path -LiteralPath $stale) {
            Remove-Item -LiteralPath $stale -Force
        }
    }

    $ClientWin = Join-Path $BuildDir "enterprise-vpn-client-windows-amd64.exe"
    $ClientLin = Join-Path $BuildDir "enterprise-vpn-client-linux-amd64"
    $ClientMac = Join-Path $BuildDir "enterprise-vpn-client-darwin-arm64"

    Invoke-GoStep -Label "编译客户端内部模板 windows/amd64" -GoExe $GoExe `
        -Arguments @("build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -H=windowsgui", "-o", $ClientWin, "./cmd/enterprise-vpn-client") `
        -GoOS "windows" -GoArch "amd64"
    Invoke-GoStep -Label "编译客户端内部模板 linux/amd64（内嵌纯静态 OpenVPN 2.7.10）" -GoExe $GoExe `
        -Arguments @("build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", $ClientLin, "./cmd/enterprise-vpn-client") `
        -GoOS "linux" -GoArch "amd64"
    Invoke-GoStep -Label "编译客户端内部模板 darwin/arm64（内嵌纯静态 OpenVPN 2.7.10）" -GoExe $GoExe `
        -Arguments @("build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", $ClientMac, "./cmd/enterprise-vpn-client") `
        -GoOS "darwin" -GoArch "arm64"

    Assert-MachO64Arm64Binary -BinPath $ClientMac
    Invoke-GoStep -Label "校验 darwin/arm64 客户端模板 Mach-O 代码签名" -GoExe $GoExe `
        -Arguments @("run", "./internal/buildtool/packruntime", "-verify-macho", $ClientMac)

    $StubDir = Join-Path $RepoRoot "cmd\enterprise-vpn-server\embedded_stubs"
    Copy-Item -LiteralPath $ClientWin -Destination (Join-Path $StubDir "enterprise-vpn-client-windows-amd64.exe") -Force
    Copy-Item -LiteralPath $ClientLin -Destination (Join-Path $StubDir "enterprise-vpn-client-linux-amd64") -Force
    Copy-Item -LiteralPath $ClientMac -Destination (Join-Path $StubDir "enterprise-vpn-client-darwin-arm64") -Force

    $StageServerWin = Join-Path $BuildDir "enterprise-vpn-server-windows-amd64.exe"
    $StageServerLin = Join-Path $BuildDir "enterprise-vpn-server-linux-amd64"
    $StageServerMac = Join-Path $BuildDir "enterprise-vpn-server-darwin-arm64"
    $ServerWin = Join-Path $DistWin "enterprise-vpn-server.exe"
    $ServerLin = Join-Path $DistLin "enterprise-vpn-server"
    $ServerMac = Join-Path $DistMac "enterprise-vpn-server"

    Invoke-GoStep -Label "编译服务端 windows/amd64（内嵌 Windows 引擎与三端客户端模板）" -GoExe $GoExe `
        -Arguments @("build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -H=windowsgui", "-o", $StageServerWin, "./cmd/enterprise-vpn-server") `
        -GoOS "windows" -GoArch "amd64"
    Invoke-GoStep -Label "编译服务端 linux/amd64（内嵌 Linux 静态引擎与三端客户端模板）" -GoExe $GoExe `
        -Arguments @("build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", $StageServerLin, "./cmd/enterprise-vpn-server") `
        -GoOS "linux" -GoArch "amd64"
    Invoke-GoStep -Label "编译服务端 darwin/arm64（内嵌 macOS 静态引擎与三端客户端模板）" -GoExe $GoExe `
        -Arguments @("build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", $StageServerMac, "./cmd/enterprise-vpn-server") `
        -GoOS "darwin" -GoArch "arm64"

    Assert-PEWindowsGUISubsystem -ExePath $StageServerWin
    Assert-ELFX8664Binary -BinPath $StageServerLin
    Assert-MachO64Arm64Binary -BinPath $StageServerMac
    Invoke-GoStep -Label "校验 darwin/arm64 服务端 Mach-O 代码签名" -GoExe $GoExe `
        -Arguments @("run", "./internal/buildtool/packruntime", "-verify-macho", $StageServerMac)

    # Isolated %TEMP% black-box end-to-end verification (never touches host EnterpriseVPN-Server or 7505 port).
    $VerifyRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("ovpn-e2e-verify-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $VerifyRoot -Force | Out-Null
    try {
        $IsoServer = Join-Path $VerifyRoot "enterprise-vpn-server.exe"
        $IsoData   = Join-Path $VerifyRoot "data"
        $IsoOvpn   = Join-Path $VerifyRoot "openvpn"
        $IsoExport = Join-Path $VerifyRoot "exported"
        New-Item -ItemType Directory -Path $IsoExport -Force | Out-Null

        Copy-Item -LiteralPath $StageServerWin -Destination $IsoServer -Force

        Write-Host "==> 黑盒验收：服务端 PE VersionInfo / Subsystem=2、--version、--help、子命令防护与 --verify-bundle" -ForegroundColor Cyan
        Assert-PEVersionInfo -ExePath $IsoServer -ExpectedVersion $ExpectedVersion -ExpectedOriginalName "enterprise-vpn-server.exe" -ExpectedInternalName "enterprise-vpn-server"
        Assert-PEWindowsGUISubsystem -ExePath $IsoServer

        $rSrvVer = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("--version") -WorkingDirectory $VerifyRoot
        if ($rSrvVer.ExitCode -ne 0 -or $rSrvVer.StdOut -ne $ExpectedVersion) {
            throw "enterprise-vpn-server --version 失败: rc=$($rSrvVer.ExitCode) out='$($rSrvVer.StdOut)' err='$($rSrvVer.StdErr)'"
        }
        $rSrvHelp = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("--help") -WorkingDirectory $VerifyRoot
        if ($rSrvHelp.ExitCode -ne 0 -or -not ($rSrvHelp.StdOut.Contains("autostart") -and $rSrvHelp.StdOut.Contains("uninstall --yes") -and $rSrvHelp.StdOut.Contains("settings") -and $rSrvHelp.StdOut.Contains("sessions") -and $rSrvHelp.StdOut.Contains("firewall") -and $rSrvHelp.StdOut.Contains("logs"))) {
            throw "enterprise-vpn-server --help 缺少关键子命令说明: rc=$($rSrvHelp.ExitCode) out='$($rSrvHelp.StdOut)'"
        }
        $rPurgeGuard = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("uninstall") -WorkingDirectory $VerifyRoot
        if ($rPurgeGuard.ExitCode -ne 2 -or -not $rPurgeGuard.StdErr.Contains("--yes")) {
            throw "enterprise-vpn-server uninstall 缺少 --yes 强制确认拦截: rc=$($rPurgeGuard.ExitCode) err='$($rPurgeGuard.StdErr)'"
        }
        $rAutoBad = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("service", "autostart", "invalid") -WorkingDirectory $VerifyRoot
        if ($rAutoBad.ExitCode -ne 2) {
            throw "enterprise-vpn-server service autostart 非法参数未返回退出码 2: rc=$($rAutoBad.ExitCode)"
        }
        $rBundle = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("--verify-bundle") -WorkingDirectory $VerifyRoot
        if ($rBundle.ExitCode -ne 0 -or $rBundle.StdOut -ne "BUNDLE OK") {
            throw "enterprise-vpn-server --verify-bundle 失败: rc=$($rBundle.ExitCode) out='$($rBundle.StdOut)' err='$($rBundle.StdErr)'"
        }
        $rHostStatus = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("status", "--json", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn) -WorkingDirectory $VerifyRoot
        if ($rHostStatus.ExitCode -ne 0 -or -not $rHostStatus.StdOut.Contains('"service_state"')) {
            throw "enterprise-vpn-server status --json 本机只读探测失败: rc=$($rHostStatus.ExitCode) out='$($rHostStatus.StdOut)' err='$($rHostStatus.StdErr)'"
        }

        Write-Host "==> 黑盒验收：隔离目录 PKI 初始化、账号增改、分发设置、配置渲染、防火墙命令与三端及标准 .ovpn 导出" -ForegroundColor Cyan
        foreach ($stepArgs in @(
            @("pki", "init", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn),
            @("account", "add", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--user", "alice", "--pass", "AliceVerify!2026", "--fixed-ip", "10.8.0.10"),
            @("account", "edit", "alice", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--fixed-ip", "10.8.0.12", "--iroutes", "192.168.99.0/24"),
            @("settings", "set", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--public-host", "vpn.example.com", "--profile-name", "corp-vpn"),
            @("apply", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--port", "1194", "--proto", "udp", "--client-to-client")
        )) {
            $res = Invoke-CapturedExe -FilePath $IsoServer -Arguments $stepArgs -WorkingDirectory $VerifyRoot
            if ($res.ExitCode -ne 0) {
                throw "黑盒步骤 ($($stepArgs -join ' ')) 失败: rc=$($res.ExitCode) out='$($res.StdOut)' err='$($res.StdErr)'"
            }
        }

        $SrvOvpnPath = Join-Path $IsoData "config\server.ovpn"
        $srvOvpnText = Get-Content -LiteralPath $SrvOvpnPath -Raw
        if (-not $srvOvpnText.Contains("keepalive 10 30") -or -not $srvOvpnText.Contains("client-to-client") -or $srvOvpnText.Contains("disable-dco")) {
            throw "隔离生成的 server.ovpn 不符合预期（需含 keepalive 10 30 与 client-to-client 且禁止 disable-dco）"
        }
        $rFwWin = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("firewall", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--os", "windows") -WorkingDirectory $VerifyRoot
        if ($rFwWin.ExitCode -ne 0 -or -not ($rFwWin.StdOut.Contains("IPEnableRouter") -and $rFwWin.StdOut.Contains("EnterpriseVPN-ClientToClient"))) {
            throw "enterprise-vpn-server firewall --os windows 输出不符合预期: rc=$($rFwWin.ExitCode) out='$($rFwWin.StdOut)'"
        }
        $rFwMac = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("firewall", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--os", "darwin") -WorkingDirectory $VerifyRoot
        if ($rFwMac.ExitCode -ne 0 -or -not ($rFwMac.StdOut.Contains("net.inet.ip.forwarding=1") -and $rFwMac.StdOut.Contains("pfctl"))) {
            throw "enterprise-vpn-server firewall --os darwin 输出不符合预期: rc=$($rFwMac.ExitCode) out='$($rFwMac.StdOut)'"
        }

        $rSetShow = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("settings", "show", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--json") -WorkingDirectory $VerifyRoot
        if ($rSetShow.ExitCode -ne 0 -or -not ($rSetShow.StdOut.Contains("vpn.example.com") -and $rSetShow.StdOut.Contains("corp-vpn"))) {
            throw "enterprise-vpn-server settings show --json 输出不符合预期: rc=$($rSetShow.ExitCode) out='$($rSetShow.StdOut)'"
        }
        $rSetClear = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("settings", "set", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--clear-public-host") -WorkingDirectory $VerifyRoot
        if ($rSetClear.ExitCode -ne 0) {
            throw "enterprise-vpn-server settings set --clear-public-host 失败: rc=$($rSetClear.ExitCode) err='$($rSetClear.StdErr)'"
        }

        $ExpWin  = Join-Path $IsoExport "enterprise-vpn-client-corp-vpn-windows-amd64.exe"
        $ExpLin  = Join-Path $IsoExport "enterprise-vpn-client-corp-vpn-linux-amd64"
        $ExpLinBlank = Join-Path $IsoExport "enterprise-vpn-client-corp-vpn-blank-linux-amd64"
        $ExpMac  = Join-Path $IsoExport "enterprise-vpn-client-corp-vpn-darwin-arm64"
        $ExpMacBlank = Join-Path $IsoExport "enterprise-vpn-client-corp-vpn-blank-darwin-arm64"
        $ExpOvpn = Join-Path $IsoExport "corp-vpn.ovpn"

        foreach ($exp in @(
            @{ Args = @("--host", "vpn.example.com", "--os", "windows", "--arch", "amd64"); Out = $ExpWin },
            @{ Args = @("--host", "vpn.example.com", "--os", "linux",   "--arch", "amd64"); Out = $ExpLin },
            @{ Args = @("--os", "linux", "--arch", "amd64");                                Out = $ExpLinBlank },
            @{ Args = @("--host", "vpn.example.com", "--os", "darwin",  "--arch", "arm64"); Out = $ExpMac },
            @{ Args = @("--os", "darwin", "--arch", "arm64");                               Out = $ExpMacBlank },
            @{ Args = @("--host", "vpn.example.com", "--platform", "ovpn");                 Out = $ExpOvpn }
        )) {
            $cmdArgs = @("export", "--offline", "--data-dir", $IsoData, "--openvpn-dir", $IsoOvpn, "--profile", "corp-vpn") + $exp.Args + @("-o", $exp.Out)
            $res = Invoke-CapturedExe -FilePath $IsoServer -Arguments $cmdArgs -WorkingDirectory $VerifyRoot
            if ($res.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $exp.Out)) {
                throw "导出 ($($exp.Args -join ' ')) 失败: rc=$($res.ExitCode) err='$($res.StdErr)'"
            }
        }

        Write-Host "==> 黑盒验收：校验三端导出单文件 PE/ELF/Mach-O/签名/Overlay、CLI 帮助与 auth-verify 正反凭据" -ForegroundColor Cyan
        Assert-PEVersionInfo -ExePath $ExpWin -ExpectedVersion $ExpectedVersion -ExpectedOriginalName "enterprise-vpn-client.exe" -ExpectedInternalName "enterprise-vpn-client"
        Assert-PEWindowsGUISubsystem -ExePath $ExpWin
        Assert-ELFX8664Binary -BinPath $ExpLin
        Assert-ELFX8664Binary -BinPath $ExpLinBlank
        Assert-MachO64Arm64Binary -BinPath $ExpMac
        Assert-MachO64Arm64Binary -BinPath $ExpMacBlank

        $rCliVer = Invoke-CapturedExe -FilePath $ExpWin -Arguments @("--version") -WorkingDirectory $IsoExport
        if ($rCliVer.ExitCode -ne 0 -or $rCliVer.StdOut -ne $ExpectedVersion) {
            throw "导出 Windows 客户端 --version 失败: rc=$($rCliVer.ExitCode) out='$($rCliVer.StdOut)' err='$($rCliVer.StdErr)'"
        }
        $rCliHelp = Invoke-CapturedExe -FilePath $ExpWin -Arguments @("--help") -WorkingDirectory $IsoExport
        if ($rCliHelp.ExitCode -ne 0 -or -not ($rCliHelp.StdOut.Contains("uninstall") -and $rCliHelp.StdOut.Contains("autostart") -and $rCliHelp.StdOut.Contains("env [--json]") -and $rCliHelp.StdOut.Contains("gateway") -and $rCliHelp.StdOut.Contains("show [--json]") -and $rCliHelp.StdOut.Contains("[--pass P] [--pass-stdin]") -and $rCliHelp.StdOut.Contains("vault"))) {
            throw "导出 Windows 客户端 --help 缺少关键子命令说明: rc=$($rCliHelp.ExitCode) out='$($rCliHelp.StdOut)'"
        }
        $rWinProf = Invoke-CapturedExe -FilePath $ExpWin -Arguments @("--verify-profile") -WorkingDirectory $IsoExport
        if ($rWinProf.ExitCode -ne 0 -or $rWinProf.StdOut -ne "PROFILE OK") {
            throw "导出 Windows 客户端 --verify-profile 失败: rc=$($rWinProf.ExitCode) out='$($rWinProf.StdOut)' err='$($rWinProf.StdErr)'"
        }
        $rLinProf = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("verify-client", $ExpLin) -WorkingDirectory $VerifyRoot
        if ($rLinProf.ExitCode -ne 0 -or -not $rLinProf.StdOut.StartsWith("CLIENT OK")) {
            throw "导出 Linux 客户端 Overlay 校验失败: rc=$($rLinProf.ExitCode) out='$($rLinProf.StdOut)' err='$($rLinProf.StdErr)'"
        }
        $rLinBlankProf = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("verify-client", $ExpLinBlank) -WorkingDirectory $VerifyRoot
        if ($rLinBlankProf.ExitCode -ne 0 -or -not $rLinBlankProf.StdOut.Contains("<未预置>:1194")) {
            throw "导出空默认地址 Linux 客户端 Overlay 校验失败: rc=$($rLinBlankProf.ExitCode) out='$($rLinBlankProf.StdOut)' err='$($rLinBlankProf.StdErr)'"
        }
        $rMacProf = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("verify-client", $ExpMac) -WorkingDirectory $VerifyRoot
        if ($rMacProf.ExitCode -ne 0 -or -not ($rMacProf.StdOut.StartsWith("CLIENT OK") -and $rMacProf.StdOut.Contains("codesign=ok"))) {
            throw "导出 macOS 客户端 Mach-O 签名与 Overlay 校验失败: rc=$($rMacProf.ExitCode) out='$($rMacProf.StdOut)' err='$($rMacProf.StdErr)'"
        }
        $rMacBlankProf = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("verify-client", $ExpMacBlank) -WorkingDirectory $VerifyRoot
        if ($rMacBlankProf.ExitCode -ne 0 -or -not ($rMacBlankProf.StdOut.Contains("<未预置>:1194") -and $rMacBlankProf.StdOut.Contains("codesign=ok"))) {
            throw "导出空默认地址 macOS 客户端 Mach-O 签名与 Overlay 校验失败: rc=$($rMacBlankProf.ExitCode) out='$($rMacBlankProf.StdOut)' err='$($rMacBlankProf.StdErr)'"
        }

        $ovpnText = Get-Content -LiteralPath $ExpOvpn -Raw
        if (-not ($ovpnText.Contains("remote vpn.example.com 1194") -and $ovpnText.Contains("connect-retry 2 10") -and $ovpnText.Contains("<ca>") -and $ovpnText.Contains("<tls-crypt>"))) {
            throw "导出的 corp-vpn.ovpn 缺少必要指令（含 connect-retry 2 10）或内嵌证书块"
        }

        $LegacySelfCopy = Join-Path $IsoData "enterprise-vpn-server.exe"
        if (Test-Path -LiteralPath $LegacySelfCopy) {
            throw "架构要求零重复二进制：隔离 data 目录不应生成冗余自副本 $LegacySelfCopy"
        }
        $GoodCred = Join-Path $VerifyRoot "good.cred"
        $BadCred  = Join-Path $VerifyRoot "bad.cred"
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($GoodCred, "alice`nAliceVerify!2026`n", $utf8NoBom)
        [System.IO.File]::WriteAllText($BadCred, "alice`nWrongPassword!2026`n", $utf8NoBom)

        $rGood = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("auth-verify", "--data-dir", $IsoData, $GoodCred) -WorkingDirectory $VerifyRoot
        if ($rGood.ExitCode -ne 0) {
            throw "auth-verify 正确凭据校验失败（预期 0，实际 $($rGood.ExitCode)）err='$($rGood.StdErr)'"
        }
        $rBad = Invoke-CapturedExe -FilePath $IsoServer -Arguments @("auth-verify", "--data-dir", $IsoData, $BadCred) -WorkingDirectory $VerifyRoot
        if ($rBad.ExitCode -eq 0) {
            throw "auth-verify 错误凭据意外通过（预期非 0）"
        }

        Write-Host "    黑盒验收全部通过（PE/ELF/Mach-O 签名校验 / BUNDLE OK / PROFILE OK / auth-verify）" -ForegroundColor Green
    }
    finally {
        if (Test-Path -LiteralPath $VerifyRoot) {
            Remove-Item -LiteralPath $VerifyRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # All builds and black-box verification succeeded: publish staged binaries into dist/.
    Move-LockedOutputAside -TargetPath $ServerWin
    Copy-Item -LiteralPath $StageServerWin -Destination $ServerWin -Force
    Copy-Item -LiteralPath $StageServerLin -Destination $ServerLin -Force
    Copy-Item -LiteralPath $StageServerMac -Destination $ServerMac -Force

    Write-Host ""
    Write-Host "三端全内嵌构建完成（v$ExpectedVersion，dist/ 交付 Windows / Linux / macOS 服务端单文件）：" -ForegroundColor Green
    foreach ($artifact in @($ServerWin, $ServerLin, $ServerMac)) {
        $item = Get-Item -LiteralPath $artifact
        $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
        $rel  = $artifact.Substring($RepoRoot.Length + 1)
        Write-Host ("  {0,-40} {1,10:N0} B  SHA-256={2}" -f $rel, $item.Length, $hash)
    }
}
finally {
    Remove-Item -LiteralPath $ClientSyso, $ServerSyso -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $BuildDir) {
        Remove-Item -LiteralPath $BuildDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($LinuxStageDir -and (Test-Path -LiteralPath $LinuxStageDir)) {
        Remove-Item -LiteralPath $LinuxStageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Restore-EmbeddedPlaceholders -RepoRoot $RepoRoot
    Pop-Location
}

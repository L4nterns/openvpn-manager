#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Resolve-GoExecutable {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-Path -LiteralPath $cmd.Source)) {
        return $cmd.Source
    }
    $programFilesGo = "C:\Program Files\Go\bin\go.exe"
    if (Test-Path -LiteralPath $programFilesGo) {
        return $programFilesGo
    }
    if ($env:USERPROFILE) {
        $sdkRoot = Join-Path $env:USERPROFILE "sdk"
        if (Test-Path -LiteralPath $sdkRoot) {
            $sdkDirs = Get-ChildItem -LiteralPath $sdkRoot -Filter "go*" -Directory -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending
            foreach ($dir in $sdkDirs) {
                $candidate = Join-Path $dir.FullName "bin\go.exe"
                if (Test-Path -LiteralPath $candidate) {
                    return $candidate
                }
            }
        }
    }
    throw "未找到 Go 编译器（go.exe），请安装 Go 1.23+ 或将其加入 PATH。"
}

function Invoke-StepCommand {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $false)][string[]]$Arguments = @(),
        [Parameter(Mandatory = $false)][string]$WorkingDirectory = ""
    )
    Write-Host "==> $Label" -ForegroundColor Cyan
    if ($WorkingDirectory) {
        Push-Location -LiteralPath $WorkingDirectory
    }
    try {
        & $Exe @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "$Label 失败（退出码：$LASTEXITCODE）"
        }
    }
    finally {
        if ($WorkingDirectory) {
            Pop-Location
        }
    }
}

function Clear-WorkspaceBuildGarbage {
    param(
        [Parameter(Mandatory = $true)][string]$RootPath
    )
    $buildDir = Join-Path $RootPath "build"
    if (Test-Path -LiteralPath $buildDir) {
        Remove-Item -LiteralPath $buildDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    $pytestCache = Join-Path $RootPath ".pytest_cache"
    if (Test-Path -LiteralPath $pytestCache) {
        Remove-Item -LiteralPath $pytestCache -Recurse -Force -ErrorAction SilentlyContinue
    }

    foreach ($scanBase in @($RootPath, (Join-Path $RootPath "src"))) {
        if (Test-Path -LiteralPath $scanBase) {
            Get-ChildItem -LiteralPath $scanBase -Directory -Filter "*.egg-info" -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -like "*.egg-info" } |
                Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    foreach ($codeTree in @((Join-Path $RootPath "src"), (Join-Path $RootPath "tests"))) {
        if (Test-Path -LiteralPath $codeTree) {
            Get-ChildItem -LiteralPath $codeTree -Recurse -Directory -Filter "__pycache__" -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -eq "__pycache__" } |
                Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
            Get-ChildItem -LiteralPath $codeTree -Recurse -File -Force -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -in @(".pyc", ".pyo") } |
                Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }
}

$ExpectedVersion = "1.0.0"
$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
Push-Location -LiteralPath $RepoRoot
try {
    $GoExe = Resolve-GoExecutable
    $PytestExe = Join-Path $RepoRoot ".venv\Scripts\pytest.exe"
    $PyInstallerExe = Join-Path $RepoRoot ".venv\Scripts\pyinstaller.exe"

    if (-not (Test-Path -LiteralPath $PytestExe)) {
        throw "未找到 $PytestExe，请先初始化 .venv 开发环境。"
    }
    if (-not (Test-Path -LiteralPath $PyInstallerExe)) {
        throw "未找到 $PyInstallerExe，请先安装 pyinstaller 开发依赖。"
    }

    $AuthSrcDir = Join-Path $RepoRoot "cmd\auth"
    $BuildDir = Join-Path $RepoRoot "build"
    $DistDir = Join-Path $RepoRoot "dist"
    $BuildAuthExe = Join-Path $BuildDir "auth.exe"
    $DistAuthExe = Join-Path $DistDir "auth.exe"
    $DistGuiExe = Join-Path $DistDir "vpn-gui.exe"
    $BuildMetaPy = Join-Path $RepoRoot "src\ovpn_manager\_build_meta.py"
    $SpecFile = Join-Path $RepoRoot "vpn-gui.spec"

    New-Item -ItemType Directory -Path $BuildDir -Force | Out-Null
    New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

    # 1. Go test, vet & static reproducible build of build/auth.exe
    Invoke-StepCommand -Label "运行 Go 单元测试 (cmd/auth)" -Exe $GoExe -Arguments @("test", "./...") -WorkingDirectory $AuthSrcDir
    Invoke-StepCommand -Label "运行 Go 静态检查 (go vet)" -Exe $GoExe -Arguments @("vet", "./...") -WorkingDirectory $AuthSrcDir

    $PrevCgo = $env:CGO_ENABLED
    try {
        $env:CGO_ENABLED = "0"
        Invoke-StepCommand -Label "编译静态原生认证器 build/auth.exe" -Exe $GoExe `
            -Arguments @("build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w", "-o", $BuildAuthExe, ".") `
            -WorkingDirectory $AuthSrcDir
    }
    finally {
        if ($null -eq $PrevCgo) {
            Remove-Item Env:\CGO_ENABLED -ErrorAction SilentlyContinue
        }
        else {
            $env:CGO_ENABLED = $PrevCgo
        }
    }

    if (-not (Test-Path -LiteralPath $BuildAuthExe)) {
        throw "编译后未找到产物：$BuildAuthExe"
    }

    # 2. Compute SHA-256 of build/auth.exe & update src/ovpn_manager/_build_meta.py
    $AuthSha256 = (Get-FileHash -LiteralPath $BuildAuthExe -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "==> 更新 _build_meta.py (AUTH_EXE_SHA256 = $AuthSha256)" -ForegroundColor Cyan
    $MetaContent = "AUTH_EXE_SHA256 = `"$AuthSha256`"`n"
    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($BuildMetaPy, $MetaContent, $Utf8NoBom)

    # 3. Run full Python test suite (suppress bytecode cache pollution)
    $PrevDontWriteBytecode = $env:PYTHONDONTWRITEBYTECODE
    try {
        $env:PYTHONDONTWRITEBYTECODE = "1"
        Invoke-StepCommand -Label "运行 pytest 自动化测试套件" -Exe $PytestExe -Arguments @("-q")

        # 4. Package single-file GUI executable & sync dist/auth.exe
        Invoke-StepCommand -Label "执行 PyInstaller 单文件打包 (vpn-gui.spec)" -Exe $PyInstallerExe `
            -Arguments @("--noconfirm", "--clean", $SpecFile)
    }
    finally {
        if ($null -eq $PrevDontWriteBytecode) {
            Remove-Item Env:\PYTHONDONTWRITEBYTECODE -ErrorAction SilentlyContinue
        }
        else {
            $env:PYTHONDONTWRITEBYTECODE = $PrevDontWriteBytecode
        }
        Get-ChildItem -LiteralPath (Join-Path $RepoRoot "src"), (Join-Path $RepoRoot "tests") `
            -Recurse -Directory -Filter "__pycache__" -Force -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        $PytestCache = Join-Path $RepoRoot ".pytest_cache"
        if (Test-Path -LiteralPath $PytestCache) {
            Remove-Item -LiteralPath $PytestCache -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    if (-not (Test-Path -LiteralPath $DistGuiExe)) {
        throw "打包后未找到产物：$DistGuiExe"
    }

    Copy-Item -LiteralPath $BuildAuthExe -Destination $DistAuthExe -Force
    $DistAuthSha256 = (Get-FileHash -LiteralPath $DistAuthExe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($DistAuthSha256 -ne $AuthSha256) {
        throw "dist\auth.exe SHA-256 复核不一致：期望 $AuthSha256，实际 $DistAuthSha256"
    }

    # 5. Isolated black-box verification in an empty %TEMP% directory (without external auth.exe)
    $VerifyDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ovpn-verify-bundle-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $VerifyDir -Force | Out-Null
    try {
        $IsolatedGuiExe = Join-Path $VerifyDir "vpn-gui.exe"
        Copy-Item -LiteralPath $DistGuiExe -Destination $IsolatedGuiExe -Force

        Write-Host "==> 隔离目录校验 CLI 版本号 (--version)" -ForegroundColor Cyan
        $VerStdoutFile = Join-Path $VerifyDir "ver_stdout.txt"
        $VerStderrFile = Join-Path $VerifyDir "ver_stderr.txt"
        $VerProc = Start-Process -FilePath $IsolatedGuiExe `
            -ArgumentList @("--version") `
            -WorkingDirectory $VerifyDir `
            -NoNewWindow `
            -Wait `
            -PassThru `
            -RedirectStandardOutput $VerStdoutFile `
            -RedirectStandardError $VerStderrFile

        $VerOutText = if (Test-Path -LiteralPath $VerStdoutFile) { (Get-Content -LiteralPath $VerStdoutFile -Raw) } else { "" }
        $VerErrText = if (Test-Path -LiteralPath $VerStderrFile) { (Get-Content -LiteralPath $VerStderrFile -Raw) } else { "" }
        $TrimmedVerOut = if ($null -ne $VerOutText) { $VerOutText.Trim() } else { "" }
        $TrimmedVerErr = if ($null -ne $VerErrText) { $VerErrText.Trim() } else { "" }

        if ($VerProc.ExitCode -ne 0 -or $TrimmedVerOut -ne $ExpectedVersion) {
            throw "隔离目录 --version 自检失败（ExitCode=$($VerProc.ExitCode), stdout='$TrimmedVerOut', stderr='$TrimmedVerErr', 期望='$ExpectedVersion'）"
        }
        Write-Host "    CLI 版本校验通过：$TrimmedVerOut" -ForegroundColor Green

        Write-Host "==> 隔离目录校验 Windows PE VersionInfo 资源" -ForegroundColor Cyan
        $PeVersionInfo = (Get-Item -LiteralPath $IsolatedGuiExe).VersionInfo
        $ProductVer = if ($null -ne $PeVersionInfo.ProductVersion) { $PeVersionInfo.ProductVersion.Trim() } else { "" }
        $FileVer = if ($null -ne $PeVersionInfo.FileVersion) { $PeVersionInfo.FileVersion.Trim() } else { "" }
        if ($ProductVer -ne $ExpectedVersion -or ($FileVer -ne $ExpectedVersion -and $FileVer -ne "$ExpectedVersion.0")) {
            throw "隔离目录 PE VersionInfo 校验失败（ProductVersion='$ProductVer', FileVersion='$FileVer', 期望='$ExpectedVersion'）"
        }
        Write-Host "    PE VersionInfo 校验通过：ProductVersion=$ProductVer, FileVersion=$FileVer" -ForegroundColor Green

        Write-Host "==> 隔离目录校验自包含安装包 (--verify-bundle)" -ForegroundColor Cyan
        $StdoutFile = Join-Path $VerifyDir "stdout.txt"
        $StderrFile = Join-Path $VerifyDir "stderr.txt"
        $Proc = Start-Process -FilePath $IsolatedGuiExe `
            -ArgumentList @("--verify-bundle") `
            -WorkingDirectory $VerifyDir `
            -NoNewWindow `
            -Wait `
            -PassThru `
            -RedirectStandardOutput $StdoutFile `
            -RedirectStandardError $StderrFile

        $OutText = if (Test-Path -LiteralPath $StdoutFile) { (Get-Content -LiteralPath $StdoutFile -Raw) } else { "" }
        $ErrText = if (Test-Path -LiteralPath $StderrFile) { (Get-Content -LiteralPath $StderrFile -Raw) } else { "" }
        $TrimmedOut = if ($null -ne $OutText) { $OutText.Trim() } else { "" }
        $TrimmedErr = if ($null -ne $ErrText) { $ErrText.Trim() } else { "" }

        if ($Proc.ExitCode -ne 0 -or $TrimmedOut -ne "BUNDLE OK") {
            throw "隔离打包自检失败（ExitCode=$($Proc.ExitCode), stdout='$TrimmedOut', stderr='$TrimmedErr'）"
        }
        Write-Host "    校验通过：$TrimmedOut" -ForegroundColor Green
    }
    finally {
        if (Test-Path -LiteralPath $VerifyDir) {
            Remove-Item -LiteralPath $VerifyDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    Clear-WorkspaceBuildGarbage -RootPath $RepoRoot

    $GuiSha256 = (Get-FileHash -LiteralPath $DistGuiExe -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host ""
    Write-Host "构建全部完成！（v$ExpectedVersion）" -ForegroundColor Green
    Write-Host "  dist\vpn-gui.exe  SHA-256: $GuiSha256"
    Write-Host "  dist\auth.exe     SHA-256: $DistAuthSha256"
}
finally {
    Clear-WorkspaceBuildGarbage -RootPath $RepoRoot
    Pop-Location
}

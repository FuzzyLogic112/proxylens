<#
.SYNOPSIS
    可选：使用 PyInstaller 将 ProxyLens 打包为单文件 Windows 可执行程序 proxylens.exe。

.DESCRIPTION
    PyInstaller 仅用于可选的本地分发打包，不是 ProxyLens 的运行时依赖。
    ProxyLens 本身仅依赖 Python 3.10-3.13 标准库。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build_exe.ps1
#>
[CmdletBinding()]
param(
    [string]$Python = "python",
    [string]$OutputDir = "dist"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$EntryScript = Join-Path $RepoRoot "proxylens\__main__.py"
$ResolvedOutputDir = if ([System.IO.Path]::IsPathRooted($OutputDir)) {
    $OutputDir
} else {
    Join-Path $RepoRoot $OutputDir
}
$BuildWorkDir = Join-Path $RepoRoot "build\pyinstaller"
$SpecDir = Join-Path $RepoRoot "build"

if (-not (Test-Path -LiteralPath $EntryScript)) {
    Write-Error "未找到入口文件: $EntryScript"
    exit 1
}

& $Python -c "import importlib.util, sys; sys.exit(0 if importlib.util.find_spec('PyInstaller') else 1)"
if ($LASTEXITCODE -ne 0) {
    Write-Host "未检测到 PyInstaller（可选打包依赖，非运行时依赖）。" -ForegroundColor Yellow
    Write-Host "请先执行以下命令安装：" -ForegroundColor Yellow
    Write-Host "    $Python -m pip install pyinstaller" -ForegroundColor Cyan
    exit 1
}

New-Item -ItemType Directory -Force -Path $ResolvedOutputDir | Out-Null
New-Item -ItemType Directory -Force -Path $BuildWorkDir | Out-Null

$PyInstallerArgs = @(
    "-m", "PyInstaller",
    "--onefile",
    "--name", "proxylens",
    "--clean",
    "--paths", $RepoRoot,
    "--distpath", $ResolvedOutputDir,
    "--workpath", $BuildWorkDir,
    "--specpath", $SpecDir,
    "--hidden-import", "proxylens.cli",
    "--hidden-import", "proxylens.mcp_server",
    $EntryScript
)

Write-Host "正在打包 ProxyLens 单文件可执行程序..." -ForegroundColor Green
& $Python @PyInstallerArgs
if ($LASTEXITCODE -ne 0) {
    Write-Error "PyInstaller 打包失败（退出码: $LASTEXITCODE）。"
    exit $LASTEXITCODE
}

$ExePath = Join-Path $ResolvedOutputDir "proxylens.exe"
Write-Host "打包完成：$ExePath" -ForegroundColor Green

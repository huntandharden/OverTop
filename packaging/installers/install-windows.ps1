# OverTop — Optional Windows System Installer (Requires Administrator)
# Note: OverTop runs 100% portably without running this script. Use this ONLY if you want
# Program Files installation, PATH registration, and the 24/7 background Windows Service.
param(
    [switch]$EnableTaskMgrHook
)
$ErrorActionPreference = "Stop"

$SourceDir = $PSScriptRoot
if (-not (Test-Path (Join-Path $SourceDir "otop.exe"))) {
    $SourceDir = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) "dist\overtop-portable-windows-amd64"
}

$InstallDir = Join-Path $env:ProgramFiles "OverTop"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Force (Join-Path $SourceDir "otop.exe") (Join-Path $InstallDir "otop.exe")
Copy-Item -Force (Join-Path $SourceDir "overtop.exe") (Join-Path $InstallDir "overtop.exe")

& (Join-Path $InstallDir "otop.exe") service install
if ($EnableTaskMgrHook) {
    & (Join-Path $InstallDir "otop.exe") integration taskmgr enable
}
Write-Host "OverTop installed to $InstallDir" -ForegroundColor Green

# OverTop — Optional Windows Uninstaller (Requires Administrator)
$ErrorActionPreference = "Continue"

$InstallDir = Join-Path $env:ProgramFiles "OverTop"
$OtopExe = Join-Path $InstallDir "otop.exe"

if (Test-Path $OtopExe) {
    & $OtopExe integration taskmgr disable
    & $OtopExe service uninstall
}
if (Test-Path $InstallDir) {
    Remove-Item -Recurse -Force $InstallDir
}
Write-Host "OverTop uninstalled cleanly." -ForegroundColor Green

# Build from the same version embedded in CLI, GUI, and MCP.
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Version = (Get-Content -LiteralPath (Join-Path $Root 'internal\version\VERSION') -Raw).Trim()
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid release version' }
$Dist = Join-Path $Root 'dist'
$OutDir = Join-Path $Dist 'overtop-portable-windows-amd64'
$Stage = Join-Path ([IO.Path]::GetTempPath()) ("overtop-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $Stage | Out-Null
$env:CGO_ENABLED = '0'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$Cli = Join-Path $Stage 'otop.exe'
$Gui = Join-Path $Stage 'overtop.exe'
# Generate VERSIONINFO and icon resources outside the working tree.
$Kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$Rc = Get-ChildItem -Path "$Kits\*\x64\rc.exe" -File | Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
$Cvtres = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\cvtres.exe'
if (!$Rc -or !(Test-Path -LiteralPath $Cvtres)) { throw 'Windows SDK and .NET Framework resource tools are required for packaging.' }
$Icon = (Join-Path $Root 'packaging\icons\overtop.ico').Replace('\','/')
$Numeric = $Version.Replace('.',',') + ',0'
$SourceRoot = Join-Path $Stage 'src'
New-Item -ItemType Directory -Path $SourceRoot | Out-Null
foreach ($InputName in @('go.mod','go.sum','internal','cmd')) {
    Copy-Item -LiteralPath (Join-Path $Root $InputName) -Destination $SourceRoot -Recurse
}
foreach ($App in @('otop','overtop')) {
    $Kind = if ($App -eq 'otop') { 'OverTop CLI' } else { 'OverTop Desktop' }
    $Source = Join-Path $Stage "$App.rc"
    $Res = Join-Path $Stage "$App.res"
    $Object = Join-Path $SourceRoot "cmd\$App\release_windows_amd64.syso"
    @"
1 ICON "$Icon"
1 VERSIONINFO
FILEVERSION $Numeric
PRODUCTVERSION $Numeric
FILEOS 0x40004L
FILETYPE 1
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "FileDescription", "$Kind\0"
      VALUE "FileVersion", "$Version\0"
      VALUE "InternalName", "$App\0"
      VALUE "OriginalFilename", "$App.exe\0"
      VALUE "ProductName", "OverTop\0"
      VALUE "ProductVersion", "$Version\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x0409, 1200
  END
END
"@ | Set-Content -LiteralPath $Source -Encoding Unicode
    & $Rc.FullName /nologo /fo $Res $Source
    if ($LASTEXITCODE -ne 0) { throw "Resource compilation failed for $App" }
    & $Cvtres /NOLOGO /MACHINE:X64 "/OUT:$Object" $Res
    if ($LASTEXITCODE -ne 0) { throw "Resource conversion failed for $App" }
    # CVTRES emits a compiler ID as an absolute COFF symbol, which Go's
    # internal linker rejects. Classify only this metadata as IMAGE_SYM_DEBUG.
    $Bytes = [IO.File]::ReadAllBytes($Object)
    $Symbols = [BitConverter]::ToUInt32($Bytes, 8)
    if ($Symbols -gt 0 -and $Symbols + 18 -le $Bytes.Length -and
        [Text.Encoding]::ASCII.GetString($Bytes, $Symbols, 8) -ceq '@comp.id' -and
        [BitConverter]::ToInt16($Bytes, $Symbols + 12) -eq -1) {
        $Bytes[$Symbols + 12] = 0xfe
        [IO.File]::WriteAllBytes($Object, $Bytes)
    }
}
go build -C $SourceRoot -trimpath -ldflags="-s -w" -o $Cli ./cmd/otop
if ($LASTEXITCODE -ne 0) { throw 'CLI build failed' }
go build -C $SourceRoot -trimpath -ldflags="-s -w -H=windowsgui" -o $Gui ./cmd/overtop
if ($LASTEXITCODE -ne 0) { throw 'GUI build failed' }
foreach ($File in @($Cli, $Gui)) {
    $Info = (Get-Item -LiteralPath $File).VersionInfo
    if ($Info.FileVersion -ne $Version -or $Info.ProductVersion -ne $Version) { throw "Missing or incorrect file version for $File" }
}
$Marker = Join-Path $Stage 'portable.toml'
Set-Content -LiteralPath $Marker -Encoding Ascii -Value "# OverTop Portable Mode Marker v$Version"
$Reported = & $Cli version
if ($LASTEXITCODE -ne 0 -or $Reported -ne "otop (OverTop CLI) $Version") { throw 'CLI version mismatch' }
& $Cli status | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'CLI status check failed' }
& $Cli list --limit 3 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'CLI list check failed' }
$Check = & $Gui --self-check | Out-String
if ($LASTEXITCODE -ne 0 -or !$Check.Contains("OverTop Portable v$Version OK")) { throw 'GUI version or self-check failed' }

# Explicit allowlist. Runtime databases, settings, and backups never enter the ZIP.
$Files = @($Cli, $Gui, $Marker)
$Name = "overtop-$Version-portable-windows-amd64.zip"
$Zip = Join-Path $Stage $Name
Compress-Archive -LiteralPath $Files -DestinationPath $Zip
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
Copy-Item -LiteralPath $Files -Destination $OutDir -Force
Copy-Item -LiteralPath $Zip -Destination $Dist -Force
$Hash = (Get-FileHash -LiteralPath $Zip -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath (Join-Path $Dist "$Name.sha256") -Encoding Ascii -Value "$Hash  $Name"
Write-Host "Verified OverTop $Version Windows package at $Dist\$Name"

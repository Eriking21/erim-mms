# Compila o instalador universal .msi do erim-mms (win64 + win32 num unico pacote)
# Uso: powershell -ExecutionPolicy Bypass -File .\scripts\build_msi.ps1 [-SkipBuild]

param(
    [switch]$SkipBuild,
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot

if (-not $Version) {
    $cmakeLists = Get-Content (Join-Path $repoRoot "CMakeLists.txt") -Raw
    if ($cmakeLists -match 'project\s*\(\s*erim_mms\s+VERSION\s+([0-9]+\.[0-9]+\.[0-9]+)') {
        $Version = $Matches[1]
    } else {
        throw "Nao foi possivel detectar a versao em CMakeLists.txt"
    }
}

if (-not $SkipBuild) {
    $cmakeCmd = Get-Command cmake -ErrorAction SilentlyContinue
    $cmake = if ($cmakeCmd) { $cmakeCmd.Source } else {
        "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
    }
    Push-Location $repoRoot
    try {
        & $cmake --preset win64
        & $cmake --build --preset win64
        & $cmake --preset win32
        & $cmake --build --preset win32
    } finally {
        Pop-Location
    }
}

$win64Dir = Join-Path $repoRoot "dist\win64"
$win32Dir = Join-Path $repoRoot "dist\win32"
foreach ($dir in @($win64Dir, $win32Dir)) {
    foreach ($exe in @("erim-mms-cli.exe", "erim-mms-gui.exe")) {
        $p = Join-Path $dir $exe
        if (-not (Test-Path $p)) {
            throw "Binario ausente: $p (rode sem -SkipBuild ou compile os presets win64 e win32)"
        }
    }
}

$wixCmd = Get-Command wix -ErrorAction SilentlyContinue
$wix = $null
if ($wixCmd) {
    $wix = $wixCmd.Source
} else {
    $candidates = @(
        (Join-Path $env:USERPROFILE ".dotnet\tools\wix.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\wix\PFiles64\WiX Toolset v5.0\bin\wix.exe"),
        (Join-Path $env:ProgramFiles "WiX Toolset v5.0\bin\wix.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { $wix = $c; break }
    }
    if (-not $wix) {
        $localWixRoot = Join-Path $env:LOCALAPPDATA "Programs\wix"
        if (Test-Path $localWixRoot) {
            $found = Get-ChildItem -Path $localWixRoot -Filter "wix.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($found) { $wix = $found.FullName }
        }
    }
}
if (-not $wix -or -not (Test-Path $wix)) {
    throw "WiX Toolset nao encontrado. Instale com: dotnet tool install --global wix --version 5.0.2 && wix extension add -g WixToolset.UI.wixext/5.0.2"
}

$outMsi = Join-Path $repoRoot "dist\erim-mms-v$Version-windows-setup.msi"
$wxs    = Join-Path $repoRoot "installer\erim-mms.wxs"
$wxl    = Join-Path $repoRoot "installer\strings.wxl"
$lic    = Join-Path $repoRoot "installer\license.rtf"
$ico    = Join-Path $repoRoot "resources\app.ico"

Write-Host "Compilando MSI universal v$Version -> $outMsi ..." -ForegroundColor Cyan
& $wix build $wxs `
    -loc $wxl `
    -culture pt-br `
    -ext WixToolset.UI.wixext/5.0.2 `
    -arch x86 `
    -d "Version=$Version" `
    -d "Win64Dir=$win64Dir" `
    -d "Win32Dir=$win32Dir" `
    -d "LicenseRtf=$lic" `
    -d "IconPath=$ico" `
    -o $outMsi

if ($LASTEXITCODE -ne 0) {
    throw "wix build falhou com codigo $LASTEXITCODE"
}

$size = (Get-Item $outMsi).Length
Write-Host "[OK] Instalador gerado: $outMsi ($size bytes)" -ForegroundColor Green

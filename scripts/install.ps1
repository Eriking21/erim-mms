# Instalador opcional por usuario do erim-mms (Windows)
# Copia erim-mms-cli.exe e erim-mms-gui.exe para %LOCALAPPDATA%\ErimCompany\erim-mms\bin e adiciona ao PATH do usuario.

$ErrorActionPreference = "Stop"

$srcDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$destDir = Join-Path $env:LOCALAPPDATA "ErimCompany\erim-mms\bin"

New-Item -ItemType Directory -Force -Path $destDir | Out-Null
foreach ($exe in @("erim-mms-cli.exe", "erim-mms-gui.exe")) {
    $src = Join-Path $srcDir $exe
    if (-not (Test-Path $src)) {
        throw "Arquivo nao encontrado: $src (execute install.ps1 dentro da pasta extraida do zip)"
    }
    Copy-Item $src (Join-Path $destDir $exe) -Force
}

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$parts = @()
if ($userPath) {
    $parts = $userPath -split ";" | Where-Object { $_ -ne "" }
}
if ($parts -notcontains $destDir) {
    $newPath = ($parts + $destDir) -join ";"
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "[OK] Adicionado ao PATH do usuario: $destDir" -ForegroundColor Green
} else {
    Write-Host "[OK] Ja estava no PATH do usuario: $destDir" -ForegroundColor Cyan
}

Write-Host "Instalacao concluida! Abra um terminal novo para usar 'erim-mms-cli' ou 'erim-mms-gui'." -ForegroundColor Cyan

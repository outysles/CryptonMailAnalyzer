# CryptonMailAnalyzer: test + Windows x64 self-contained tek EXE yayımlama.
# Kullanım (PowerShell):  powershell -ExecutionPolicy Bypass -File .\build.ps1 [-SkipTests]
param([switch]$SkipTests)
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$userDotnet = Join-Path $env:LOCALAPPDATA 'Microsoft\dotnet'
if ((Test-Path $userDotnet)) { $env:PATH = "$userDotnet;$env:PATH" }
Set-Location $PSScriptRoot

if (-not $SkipTests) {
    dotnet test tests/Crypton.Mail.Tests -c Release
    if ($LASTEXITCODE -ne 0) { throw "Testler başarısız." }
}

$out = Join-Path $PSScriptRoot 'dist'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
dotnet publish src/CryptonMailAnalyzer/CryptonMailAnalyzer.csproj -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o $out
if ($LASTEXITCODE -ne 0) { throw "Yayımlama başarısız." }

Copy-Item docs\KULLANIM.md $out -ErrorAction SilentlyContinue
$exe = Join-Path $out 'CryptonMailAnalyzer.exe'
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash
"SHA256  $hash  CryptonMailAnalyzer.exe" | Set-Content (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
Write-Host "Hazır: $exe"
Write-Host "SHA-256: $hash"

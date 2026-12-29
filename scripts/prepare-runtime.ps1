[CmdletBinding()]
param(
    # 目标目录，默认是本仓库的 runtime\electron
    [string]$Destination = '',
    # 可选：已下载的官方 zip 缓存路径；仍需通过 SHA-256 校验
    [string]$ArchivePath = ''
)

$ErrorActionPreference = 'Stop'

if (-not $Destination) {
    $Destination = Join-Path (Split-Path -Parent $PSScriptRoot) 'runtime\electron'
}

# 与 runtime/electron/version 和官方 SHASUMS256.txt 保持一致的固定版本。
$version = '35.7.5'
$archiveSha256 = 'b87b2d6167845ece1d373eb37f5ce49868a07ec90203de44b6bd415d6c673c6d'
$exeSha256 = '588bd82e36ad1acdae4615b6336284e420704389864f54ef2d10ea66c1a3cde0'

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

$exe = Join-Path $Destination 'electron.exe'
if ((Test-Path -LiteralPath $exe -PathType Leaf) -and ((Get-Sha256 $exe) -eq $exeSha256)) {
    Write-Host "Electron $version runtime already present at $Destination"
    return
}

$archive = $ArchivePath
if ($archive) {
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
        throw "Electron archive not found: $archive"
    }
}
else {
    $archive = Join-Path ([System.IO.Path]::GetTempPath()) "electron-v$version-win32-x64.zip"
    $cached = (Test-Path -LiteralPath $archive -PathType Leaf) -and ((Get-Sha256 $archive) -eq $archiveSha256)
    if (-not $cached) {
        $uri = "https://github.com/electron/electron/releases/download/v$version/electron-v$version-win32-x64.zip"
        Write-Host "Downloading Electron $version (win32-x64) from $uri"
        & curl.exe -fsSL --retry 3 --retry-delay 2 -o $archive $uri
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to download Electron $version (curl exit code $LASTEXITCODE)."
        }
    }
}

$actualArchiveSha256 = Get-Sha256 $archive
if ($actualArchiveSha256 -ne $archiveSha256) {
    throw "Electron archive SHA-256 mismatch. Expected $archiveSha256, got $actualArchiveSha256."
}

if (Test-Path -LiteralPath $Destination) {
    Remove-Item -LiteralPath $Destination -Recurse -Force
}
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
Write-Host "Extracting Electron $version to $Destination"
Expand-Archive -LiteralPath $archive -DestinationPath $Destination -Force

if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "Extracted Electron runtime is missing electron.exe."
}
$actualExeSha256 = Get-Sha256 $exe
if ($actualExeSha256 -ne $exeSha256) {
    throw "Extracted electron.exe SHA-256 mismatch. Expected $exeSha256, got $actualExeSha256."
}
$actualVersion = (Get-Content -Raw -LiteralPath (Join-Path $Destination 'version')).Trim()
if ($actualVersion -ne $version) {
    throw "Unexpected Electron runtime version '$actualVersion' (expected '$version')."
}
Write-Host "Electron $version runtime ready at $Destination"

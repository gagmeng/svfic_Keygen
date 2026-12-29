[CmdletBinding()]
param(
    # NSIS 解压的父目录，默认是本机已缓存的 svfic-nsis-3.13
    [string]$Destination = '',
    # 可选：已下载的官方 zip 缓存路径；仍须通过 SHA-256 校验
    [string]$ArchivePath = ''
)

$ErrorActionPreference = 'Stop'
$version = '3.13'
$archiveSha256 = 'ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8'

if (-not $Destination) {
    $Destination = Join-Path ([System.IO.Path]::GetTempPath()) "svfic-nsis-$version"
}

function Get-Sha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

$makensis = Join-Path $Destination "nsis-$version\Bin\makensis.exe"
if (Test-Path -LiteralPath $makensis -PathType Leaf) {
    $existingVersion = (& $makensis /VERSION | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $existingVersion -ne "v$version") {
        throw "Unexpected cached NSIS compiler version '$existingVersion' at $makensis."
    }
    Write-Host "NSIS $version already present at $Destination"
    return
}

$archive = $ArchivePath
if ($archive) {
    if (-not (Test-Path -LiteralPath $archive -PathType Leaf)) {
        throw "NSIS archive not found: $archive"
    }
}
else {
    $archive = Join-Path ([System.IO.Path]::GetTempPath()) "nsis-$version.zip"
    $cached = (Test-Path -LiteralPath $archive -PathType Leaf) -and ((Get-Sha256 $archive) -eq $archiveSha256)
    if (-not $cached) {
        $uri = "https://downloads.sourceforge.net/project/nsis/NSIS%203/$version/nsis-$version.zip"
        Write-Host "Downloading NSIS $version from $uri"
        & curl.exe -fsSL --retry 3 --retry-delay 2 -o $archive $uri
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to download NSIS $version (curl exit code $LASTEXITCODE)."
        }
    }
}

$actualArchiveSha256 = Get-Sha256 $archive
if ($actualArchiveSha256 -ne $archiveSha256) {
    throw "NSIS archive SHA-256 mismatch. Expected $archiveSha256, got $actualArchiveSha256."
}

if (Test-Path -LiteralPath $Destination) {
    Remove-Item -LiteralPath $Destination -Recurse -Force
}
New-Item -ItemType Directory -Path $Destination -Force | Out-Null
Write-Host "Extracting NSIS $version to $Destination"
Expand-Archive -LiteralPath $archive -DestinationPath $Destination -Force

if (-not (Test-Path -LiteralPath $makensis -PathType Leaf)) {
    throw "Extracted NSIS archive is missing Bin/makensis.exe."
}
$actualVersion = (& $makensis /VERSION | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $actualVersion -ne "v$version") {
    throw "Unexpected NSIS compiler version '$actualVersion' (expected 'v$version')."
}
Write-Host "NSIS $version ready at $makensis"

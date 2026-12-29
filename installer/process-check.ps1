param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$InstallDir
)

$ErrorActionPreference = 'Stop'

# Exit 0 when the installed EXE is not running, 17 when it is, 1 on inability
# to inspect processes. Running portable copies do not block an installation.
try {
    $expected = [System.IO.Path]::GetFullPath((Join-Path $InstallDir 'svfic.exe'))
    $running = @(Get-CimInstance Win32_Process -Filter "Name = 'svfic.exe'" | Where-Object {
        if (-not $_.ExecutablePath) { return $false }
        try {
            $actual = [System.IO.Path]::GetFullPath($_.ExecutablePath)
            return [string]::Equals($actual, $expected, [System.StringComparison]::OrdinalIgnoreCase)
        } catch {
            return $false
        }
    } | Select-Object -First 1)
    if ($running.Count -gt 0) { exit 17 }
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}

# Checks whether a newer lockDown is out. lockDown itself never goes online; this script is the only part that does,
# and only when you run it. It sends one HTTPS request to GitHub for the list of releases, reads their version numbers and
# compares the newest with the lockDown installed here. It downloads nothing and changes nothing.
#
#   powershell -ExecutionPolicy Bypass -File check-update.ps1
#   powershell -ExecutionPolicy Bypass -File check-update.ps1 -Version 0.4.0   # compare a version you give it

param([string]$Version)

$ErrorActionPreference = 'Stop'
$Repo = 'sam400722/lockDown'
$Releases = "https://github.com/$Repo/releases"

function Read-Version([string]$text) {
    if ($text -match '^\s*v?(\d+)\.(\d+)\.(\d+)\s*$') { return [version]"$($Matches[1]).$($Matches[2]).$($Matches[3])" }
    return $null
}

function Find-Installed {
    # The installer records the version under Uninstall, for this user or for everyone.
    $keys = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    foreach ($k in $keys) {
        $hit = Get-ItemProperty $k -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'lockDown' } | Select-Object -First 1
        if ($hit -and $hit.DisplayVersion) { return $hit.DisplayVersion }
    }
    # Not installed: a lockDown.exe beside this script (a copied or self-built one).
    $exe = Join-Path $PSScriptRoot 'lockDown.exe'
    if (Test-Path $exe) { return (Get-Item $exe).VersionInfo.ProductVersion }
    return $null
}

$mineText = if ($Version) { $Version } else { Find-Installed }
$mine = Read-Version "$mineText"
if (-not $mine) {
    Write-Host "Can't find an installed lockDown. Run this again with -Version and the version you have (Settings > Apps > Installed apps shows it)."
    exit 2
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try {
    # The release list rather than /releases/latest, which skips pre-releases (every lockDown release so far is one).
    $list = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases?per_page=20" -UseBasicParsing -TimeoutSec 15 `
        -Headers @{ 'User-Agent' = 'lockDown-update-check'; 'Accept' = 'application/vnd.github+json' }
} catch {
    Write-Host "Couldn't reach GitHub: $($_.Exception.Message)"
    Write-Host "You can check by hand: $Releases"
    exit 3
}

# Only a plain version number is accepted from the reply; anything else is treated as no answer.
$newest = $list | Where-Object { -not $_.draft } | ForEach-Object { Read-Version "$($_.tag_name)" } |
    Where-Object { $_ } | Sort-Object -Descending | Select-Object -First 1
if (-not $newest) {
    Write-Host "GitHub's answer had no release with a version number. Check by hand: $Releases"
    exit 3
}

if ($newest -gt $mine) {
    Write-Host "A newer lockDown is out: $newest (you have $mine)."
    Write-Host "Get it from $Releases/tag/v$newest, then check it with verify-download before installing it."
    exit 1
}
Write-Host "lockDown $mine is the newest version."
exit 0

<#
.SYNOPSIS
Writes the release notes for a version: its CHANGELOG.md section plus how to check the download.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [string]$OutFile = "target\dist\RELEASE_NOTES.md"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargoToml = [System.IO.File]::ReadAllText((Join-Path $RepoRoot "Cargo.toml"))
    if ($cargoToml -notmatch '(?m)^version\s*=\s*"([^"]+)"') {
        throw "Could not determine workspace version from Cargo.toml; pass -Version explicitly."
    }
    $Version = $Matches[1]
}
$Version = $Version.TrimStart('v', 'V')

# Read as UTF-8 explicitly: Windows PowerShell would otherwise use the system code page.
$changelog = [System.IO.File]::ReadAllText((Join-Path $RepoRoot "CHANGELOG.md")) -replace "`r`n", "`n"
$section = [regex]::Match(
    $changelog,
    '(?ms)^## \[' + [regex]::Escape($Version) + '\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]: |\z)'
)
if (-not $section.Success -or [string]::IsNullOrWhiteSpace($section.Groups[1].Value)) {
    throw "CHANGELOG.md has no notes for version $Version."
}

# GitHub shows line breaks inside a paragraph as they are: join the wrapped lines.
$notes = $section.Groups[1].Value.Trim() -replace '(?<!\n)\n[ ]*(?![-#\s])', ' '

$zip = "disksaver-v$Version-windows-x86_64.zip"
$body = @"
$notes

## Install

Download ``$zip``, extract it, and start ``disksaver-gui.exe``. The programs are not code-signed, so Windows SmartScreen can show a warning the first time.

To check the download, compare its hash with ``SHA256SUMS.txt``, or let the GitHub CLI confirm that it was built from this repository:

``````powershell
Get-FileHash .\$zip -Algorithm SHA256
gh attestation verify .\$zip --repo mammadow/disksaver
``````
"@ -replace "`r`n", "`n"

$target = if ([System.IO.Path]::IsPathRooted($OutFile)) { $OutFile } else { Join-Path $RepoRoot $OutFile }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
[System.IO.File]::WriteAllText($target, "$body`n", $utf8NoBom)
Write-Host "Release notes for $Version written to $target"

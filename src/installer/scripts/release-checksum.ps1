# Generates SHA256SUMS.txt for NOVA Clean release artifacts.
# Usage:  .\release-checksum.ps1 [-ArtifactDir <path>] [-OutputFile <path>]
# Defaults: artifacts in ..\..\..\build\release, output SHA256SUMS.txt beside them.
# The checksum file itself is excluded from its own listing.
[CmdletBinding()]
param(
    [string]$ArtifactDir = (Join-Path $PSScriptRoot '..\..\..\build\release'),
    [string]$OutputFile = ''
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $ArtifactDir -PathType Container)) {
    throw "Artifact directory not found: $ArtifactDir"
}
if ([string]::IsNullOrWhiteSpace($OutputFile)) {
    $OutputFile = Join-Path $ArtifactDir 'SHA256SUMS.txt'
}

$files = Get-ChildItem -LiteralPath $ArtifactDir -File |
    Where-Object { $_.FullName -ne $OutputFile } |
    Sort-Object Name

if ($files.Count -eq 0) {
    throw "No artifacts found in $ArtifactDir — nothing to checksum."
}

$lines = foreach ($file in $files) {
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($file.Name)"
}

# SHA256SUMS format: "<hash><two spaces><filename>" per line, UTF-8, LF endings.
[System.IO.File]::WriteAllText($OutputFile, ($lines -join "`n") + "`n", [System.Text.UTF8Encoding]::new($false))
Write-Host "Wrote $($lines.Count) checksum(s) to $OutputFile"
$lines | ForEach-Object { Write-Host $_ }

# generate-sbom.ps1 — Phase 6 §6: SPDX 2.3 software bill of materials.
#
# Emits an SPDX JSON document describing the INSTALLED product:
#   - one SPDX package per component of docs/dependencies.json (the
#     hand-maintained dependency inventory — name, version, source,
#     license), and
#   - one SPDX file entry, with its SHA-256, for every file staged in the
#     installer payload (plus the staged cloudflared component when
#     present), so the SBOM describes the exact bytes that ship.
#
# The output is installed into {app}\docs\SBOM.spdx.json by the release
# pipeline (offline copy) and also published as a release asset.
param(
    [Parameter(Mandatory = $true)][string]$PayloadDir,
    [Parameter(Mandatory = $true)][string]$DependenciesJson,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [string]$ExtraDir = "",
    [string]$BuildId = "local"
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $PayloadDir)) { throw "SBOM: payload dir not found: $PayloadDir" }
if (-not (Test-Path $DependenciesJson)) { throw "SBOM: dependencies inventory not found: $DependenciesJson" }

$inventory = Get-Content $DependenciesJson -Raw | ConvertFrom-Json

$packages = @()
foreach ($c in $inventory.components) {
    $packages += [ordered]@{
        SPDXID           = "SPDXRef-Package-" + ($c.id -replace '[^A-Za-z0-9.-]', '-')
        name             = $c.name
        versionInfo      = "$($c.version)"
        supplier         = "Organization: $($c.supplier)"
        downloadLocation = "$($c.source)"
        filesAnalyzed    = $false
        licenseConcluded = "$($c.license)"
        copyrightText    = "NOASSERTION"
        description      = "Bundled: $($c.bundled); offline required: $($c.offlineRequired); optional: $($c.optional); installs to: $($c.installLocation)"
    }
}

$files = @()
$roots = @($PayloadDir)
if ($ExtraDir -and (Test-Path $ExtraDir)) { $roots += $ExtraDir }
$n = 0
foreach ($root in $roots) {
    $rootPath = (Resolve-Path $root).Path
    Get-ChildItem $rootPath -Recurse -File | Sort-Object FullName | ForEach-Object {
        $n++
        $rel = $_.FullName.Substring($rootPath.Length).TrimStart('\', '/') -replace '\\', '/'
        if ($root -ne $PayloadDir) { $rel = "cloudflared/" + $rel }
        $hash = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $files += [ordered]@{
            SPDXID        = "SPDXRef-File-$n"
            fileName      = "./" + $rel
            checksums     = @([ordered]@{ algorithm = "SHA256"; checksumValue = $hash })
            fileTypes     = @("BINARY")
        }
    }
}

$doc = [ordered]@{
    spdxVersion       = "SPDX-2.3"
    dataLicense       = "CC0-1.0"
    SPDXID            = "SPDXRef-DOCUMENT"
    name              = "NOVA Clean $Version - installed product SBOM"
    documentNamespace = "https://github.com/kilomene/nova-clean/releases/sbom/$Version/$BuildId"
    creationInfo      = [ordered]@{
        created  = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        creators = @("Tool: NOVA Clean generate-sbom.ps1", "Organization: Nova Inc")
    }
    packages          = $packages
    files             = $files
    hasExtractedLicensingInfos = @()
    relationships     = @(
        [ordered]@{
            spdxElementId      = "SPDXRef-DOCUMENT"
            relationshipType   = "DESCRIBES"
            relatedSpdxElement = "SPDXRef-Package-novaclean-desktop"
        }
    )
}

$outDir = Split-Path $OutputPath -Parent
if ($outDir) { New-Item -ItemType Directory -Force $outDir | Out-Null }
$doc | ConvertTo-Json -Depth 8 | Set-Content $OutputPath -Encoding utf8
"SBOM written: $OutputPath ($($packages.Count) packages, $($files.Count) payload files, version $Version, build $BuildId)"

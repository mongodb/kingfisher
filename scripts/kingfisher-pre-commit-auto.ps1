<#
.SYNOPSIS
    Kingfisher pre-commit hook with automatic, cryptographically verified binary download for Windows.

.DESCRIPTION
    Downloads, verifies (fail-closed via SLSA attestation using GitHub CLI by
    default, or against an explicit -Sha256 / KINGFISHER_SHA256 digest), and
    caches the Kingfisher binary, then scans staged changes. No manual
    installation required.

.NOTES
    Set KINGFISHER_VERSION in the environment to select a release (e.g.,
    "2.23.0" or "v2.23.0"). Defaults to "latest".
    Set KINGFISHER_SHA256 (or pass -Sha256) to verify against a caller-pinned
    64-character hex SHA-256 archive digest instead of requiring GitHub CLI.

.PARAMETER Arch
    Optional architecture override. Defaults to auto-detection.
    Allowed values: auto, x64, arm64.

.PARAMETER Sha256
    Optional expected 64-character hex SHA-256 digest of the downloaded archive.

.EXAMPLE
    ./kingfisher-pre-commit-auto.ps1

.EXAMPLE
    $env:KINGFISHER_VERSION = "2.23.0"; ./kingfisher-pre-commit-auto.ps1

.EXAMPLE
    ./kingfisher-pre-commit-auto.ps1 -Arch arm64
#>
[CmdletBinding()]
param(
    [ValidateSet('auto', 'x64', 'arm64')]
    [string]$Arch = 'auto',

    [string]$Sha256 = $env:KINGFISHER_SHA256
)

$ErrorActionPreference = 'Stop'

$repo = 'mongodb/kingfisher'
$signerWorkflow = "$repo/.github/workflows/release.yml"
$cacheDir = if ($env:KINGFISHER_CACHE_DIR) { 
    $env:KINGFISHER_CACHE_DIR 
} else { 
    Join-Path $env:LOCALAPPDATA 'kingfisher' 
}
$expectedVersion = if ($env:KINGFISHER_VERSION) { $env:KINGFISHER_VERSION } else { 'latest' }

if ($expectedVersion -ne 'latest' -and ($expectedVersion -notmatch '^v?[0-9A-Za-z._+-]+$')) {
    throw "Invalid KINGFISHER_VERSION '$expectedVersion'."
}

$expectedSha256 = $null
if ($Sha256) {
    $expectedSha256 = $Sha256.Trim().ToLowerInvariant()
    if ($expectedSha256 -notmatch '^[0-9a-f]{64}$') {
        throw '-Sha256 / KINGFISHER_SHA256 must be a 64-character hex SHA-256 digest.'
    }
}

$resolvedArch = $null
$kingfisherBin = $null
$versionFile = $null
$sha256File = $null

function Resolve-ArchSuffix {
    param(
        [ValidateSet('auto', 'x64', 'arm64')]
        [string]$RequestedArch
    )

    if ($RequestedArch -ne 'auto') {
        return $RequestedArch
    }

    $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    switch ($osArch) {
        'X64' { return 'x64' }
        'Arm64' { return 'arm64' }
        default { throw "Unsupported Windows architecture '$osArch'. Supported values are x64 and arm64." }
    }
}

function Get-AssetName {
    param(
        [string]$ArchSuffix
    )

    return "kingfisher-windows-$ArchSuffix.zip"
}

function Resolve-LatestTag {
    $apiUrl = "https://api.github.com/repos/$repo/releases/latest"
    try {
        $response = Invoke-WebRequest -Uri $apiUrl -UseBasicParsing
        $release = $response.Content | ConvertFrom-Json
    } catch {
        throw "Failed to retrieve latest release metadata from GitHub: $_"
    }

    $tag = [string]$release.tag_name
    if ($tag -notmatch '^v[0-9A-Za-z._+-]+$') {
        throw "Could not determine a valid release tag from GitHub metadata ('$tag')."
    }
    return $tag
}

function Download-Kingfisher {
    param(
        [string]$Version
    )

    if (-not $expectedSha256 -and -not (Get-Command gh -ErrorAction SilentlyContinue)) {
        throw 'Fail-closed verification requires GitHub CLI (gh) for SLSA attestation verification, or an explicit -Sha256 <64-hex> / KINGFISHER_SHA256 archive digest.'
    }

    $resolvedTag = if ($Version -eq 'latest') {
        Resolve-LatestTag
    } elseif ($Version.StartsWith('v')) {
        $Version
    } else {
        "v$Version"
    }

    $assetName = Get-AssetName -ArchSuffix $resolvedArch
    $dlBase = "https://github.com/$repo/releases/download/$resolvedTag"
    $downloadUrl = "$dlBase/$assetName"

    if (-not (Test-Path $cacheDir)) {
        New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
    }

    $tempDir = New-Item -ItemType Directory -Path ([System.IO.Path]::GetTempPath()) -Name ([System.Guid]::NewGuid().ToString())

    try {
        Write-Host "Downloading kingfisher ($resolvedTag) for Windows $resolvedArch..." -ForegroundColor Cyan

        $archivePath = Join-Path $tempDir.FullName $assetName

        try {
            Invoke-WebRequest -Uri $downloadUrl -OutFile $archivePath -UseBasicParsing
        } catch {
            Write-Error "Failed to download $downloadUrl : $_"
            exit 1
        }

        if ($expectedSha256) {
            Write-Host "Verifying SHA-256 digest of $assetName..." -ForegroundColor Cyan
            $actualSha256 = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualSha256 -ne $expectedSha256) {
                throw "SHA-256 digest mismatch for $assetName! Expected $expectedSha256, got $actualSha256."
            }
        } else {
            $bundlePath = Join-Path $tempDir.FullName 'multiple.intoto.jsonl'
            $bundleUrl = "$dlBase/multiple.intoto.jsonl"
            Write-Host "Downloading SLSA provenance bundle for $resolvedTag..." -ForegroundColor Cyan
            try {
                Invoke-WebRequest -Uri $bundleUrl -OutFile $bundlePath -UseBasicParsing
            } catch {
                throw "Failed to download SLSA provenance bundle $bundleUrl. Set KINGFISHER_SHA256=<64-hex> if using an older release without multiple.intoto.jsonl. Error: $_"
            }

            Write-Host "Verifying SLSA provenance attestation for $assetName..." -ForegroundColor Cyan
            & gh attestation verify $archivePath `
                --repo $repo `
                --signer-workflow $signerWorkflow `
                --source-ref "refs/tags/$resolvedTag" `
                --bundle $bundlePath
            if ($LASTEXITCODE -ne 0) {
                throw "SLSA provenance verification failed for $assetName (exit code $LASTEXITCODE). Aborting."
            }
        }

        Write-Host "Extracting archive..." -ForegroundColor Cyan
        Expand-Archive -Path $archivePath -DestinationPath $tempDir.FullName -Force

        $extractedBinary = Join-Path $tempDir.FullName 'kingfisher.exe'
        if (-not (Test-Path $extractedBinary)) {
            Write-Error "Binary not found in downloaded archive"
            exit 1
        }

        Copy-Item -Path $extractedBinary -Destination $kingfisherBin -Force

        # Record verified release tag (and pinned digest if set) without executing the binary
        Set-Content -Path $versionFile -Value $resolvedTag -NoNewline
        if ($expectedSha256) {
            Set-Content -Path $sha256File -Value $expectedSha256 -NoNewline
        } elseif (Test-Path $sha256File) {
            Remove-Item -Path $sha256File -Force
        }

        Write-Host "Kingfisher $resolvedTag installed to $kingfisherBin" -ForegroundColor Green
    }
    finally {
        if ($tempDir -and (Test-Path $tempDir.FullName)) {
            Remove-Item -Path $tempDir.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Test-NeedsDownload {
    # Binary doesn't exist
    if (-not (Test-Path $kingfisherBin)) {
        return $true
    }

    # If caller pinned an archive SHA-256, require the cache marker to match it
    if ($expectedSha256) {
        if (-not (Test-Path $sha256File)) {
            return $true
        }
        $cachedSha256 = ([string](Get-Content -Path $sha256File -Raw)).Trim().ToLowerInvariant()
        if ($cachedSha256 -ne $expectedSha256) {
            return $true
        }
    }

    # No version tracking - use existing binary for 'latest' (after any SHA-256 check above)
    if ($expectedVersion -eq 'latest') {
        return $false
    }

    # Check if version matches exactly
    if (Test-Path $versionFile) {
        $installedVersion = ([string](Get-Content -Path $versionFile -Raw)).Trim()
        
        # Normalize version format for comparison
        $expectedNormalized = $expectedVersion
        if (-not $expectedNormalized.StartsWith('v')) {
            $expectedNormalized = "v$expectedNormalized"
        }
        
        if ($installedVersion -eq $expectedNormalized -or $installedVersion -eq "kingfisher $($expectedNormalized.TrimStart('v'))") {
            return $false
        }
    }

    return $true
}

# Main execution
$resolvedArch = Resolve-ArchSuffix -RequestedArch $Arch
$kingfisherBin = Join-Path $cacheDir 'kingfisher.exe'
$versionFile = Join-Path $cacheDir ".version-$resolvedArch"
$sha256File = Join-Path $cacheDir ".sha256-$resolvedArch"

if (Test-NeedsDownload) {
    Download-Kingfisher -Version $expectedVersion
}

# Run kingfisher scan on staged changes
# Pass through any additional arguments
& $kingfisherBin scan . --staged --quiet --no-update-check @args
exit $LASTEXITCODE

<#
.SYNOPSIS
    Download, verify, and install a Kingfisher release for Windows.

.DESCRIPTION
    Fetches a GitHub release for mongodb/kingfisher, detects your Windows
    architecture (x64 or arm64), downloads the matching archive, verifies its
    integrity (fail-closed via SLSA attestation using GitHub CLI by default, or
    against an explicit -Sha256 / KINGFISHER_SHA256 digest), and extracts
    kingfisher.exe to the destination folder. By default the script installs
    into "$env:USERPROFILE\bin".

.PARAMETER InstallDir
    Optional destination directory for the kingfisher.exe binary.

.PARAMETER Tag
    Optional GitHub release tag (e.g., v2.23.0). Defaults to the latest release.

.PARAMETER Arch
    Optional architecture override. Defaults to auto-detection.
    Allowed values: auto, x64, arm64.

.PARAMETER Sha256
    Optional expected 64-character hex SHA-256 digest of the downloaded archive.
    When omitted, SLSA build provenance is verified using GitHub CLI (gh).

.EXAMPLE
    ./install-kingfisher.ps1

.EXAMPLE
    ./install-kingfisher.ps1 -InstallDir "C:\\Tools"

.EXAMPLE
    ./install-kingfisher.ps1 -Tag v2.23.0

.EXAMPLE
    ./install-kingfisher.ps1 -Tag v2.23.0 -Sha256 "<64-hex-sha256>"

.EXAMPLE
    ./install-kingfisher.ps1 -Arch arm64
#>
param(
    [Parameter(Position = 0)]
    [string]$InstallDir = (Join-Path $env:USERPROFILE 'bin'),

    [string]$Tag,

    [ValidateSet('auto', 'x64', 'arm64')]
    [string]$Arch = 'auto',

    [string]$Sha256 = $env:KINGFISHER_SHA256
)

$ErrorActionPreference = 'Stop'

$repo = 'mongodb/kingfisher'
$signerWorkflow = "$repo/.github/workflows/release.yml"

if ($Tag -and ($Tag -notmatch '^[0-9A-Za-z._+-]+$')) {
    throw "Invalid release tag '$Tag'."
}

$expectedSha256 = $null
if ($Sha256) {
    $expectedSha256 = $Sha256.Trim().ToLowerInvariant()
    if ($expectedSha256 -notmatch '^[0-9a-f]{64}$') {
        throw '-Sha256 / KINGFISHER_SHA256 must be a 64-character hex SHA-256 digest.'
    }
}

function Get-WindowsArchSuffix {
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

$archSuffix = Get-WindowsArchSuffix -RequestedArch $Arch
$assetName = "kingfisher-windows-$archSuffix.zip"

if (-not (Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue)) {
    throw 'Invoke-WebRequest is required to download releases.'
}

if (-not (Get-Command Expand-Archive -ErrorAction SilentlyContinue)) {
    throw 'Expand-Archive is required to extract the release archive. Install the PowerShell archive module.'
}

if (-not $expectedSha256 -and -not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw 'Fail-closed verification requires GitHub CLI (gh) for SLSA attestation verification, or an explicit -Sha256 <64-hex> / KINGFISHER_SHA256 archive digest.'
}

if ($Tag) {
    $releaseTag = $Tag
} else {
    $apiUrl = "https://api.github.com/repos/$repo/releases/latest"
    Write-Host "Fetching latest release metadata for $repo…"
    try {
        $response = Invoke-WebRequest -Uri $apiUrl -UseBasicParsing
        $release = $response.Content | ConvertFrom-Json
    } catch {
        throw "Failed to retrieve release information from GitHub: $_"
    }

    $releaseTag = [string]$release.tag_name
    if ($releaseTag -notmatch '^v[0-9A-Za-z._+-]+$') {
        throw "Could not determine a valid release tag from GitHub metadata ('$releaseTag')."
    }
}

$dlBase = "https://github.com/$repo/releases/download/$releaseTag"
$downloadUrl = "$dlBase/$assetName"

$tempDir = New-Item -ItemType Directory -Path ([System.IO.Path]::GetTempPath()) -Name ([System.Guid]::NewGuid().ToString())
$archivePath = Join-Path $tempDir.FullName $assetName

try {
    Write-Host "Release tag: $releaseTag"
    Write-Host "Resolved Windows architecture: $archSuffix"

    Write-Host "Downloading $assetName…"
    Invoke-WebRequest -Uri $downloadUrl -OutFile $archivePath -UseBasicParsing

    if ($expectedSha256) {
        Write-Host "Verifying SHA-256 digest of $assetName…"
        $actualSha256 = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualSha256 -ne $expectedSha256) {
            throw "SHA-256 digest mismatch for $assetName! Expected $expectedSha256, got $actualSha256."
        }
    } else {
        $bundlePath = Join-Path $tempDir.FullName 'multiple.intoto.jsonl'
        $bundleUrl = "$dlBase/multiple.intoto.jsonl"
        Write-Host "Downloading SLSA provenance bundle for $releaseTag…"
        try {
            Invoke-WebRequest -Uri $bundleUrl -OutFile $bundlePath -UseBasicParsing
        } catch {
            throw "Failed to download SLSA provenance bundle $bundleUrl. Pass -Sha256 <64-hex> if installing an older release without multiple.intoto.jsonl. Error: $_"
        }

        Write-Host "Verifying SLSA provenance attestation for $assetName…"
        & gh attestation verify $archivePath `
            --repo $repo `
            --signer-workflow $signerWorkflow `
            --source-ref "refs/tags/$releaseTag" `
            --bundle $bundlePath
        if ($LASTEXITCODE -ne 0) {
            throw "SLSA provenance verification failed for $assetName (exit code $LASTEXITCODE). Aborting installation."
        }
    }

    Write-Host 'Extracting archive…'
    Expand-Archive -Path $archivePath -DestinationPath $tempDir.FullName -Force

    $binaryPath = Join-Path $tempDir.FullName 'kingfisher.exe'
    if (-not (Test-Path $binaryPath)) {
        throw 'Extracted archive did not contain kingfisher.exe.'
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $destination = Join-Path $InstallDir 'kingfisher.exe'
    Copy-Item -Path $binaryPath -Destination $destination -Force

    Write-Host "Kingfisher $releaseTag installed to: $destination"
    Write-Host "Ensure '$InstallDir' is in your PATH environment variable."
    if (-not $env:KF_GIT_BINARY -and -not (Get-Command git.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        Write-Host 'Remote repository and --staged scans require Git for Windows: https://gitforwindows.org/'
        Write-Host 'Install Git on PATH or set KF_GIT_BINARY to the full path to git.exe.'
    }
}
finally {
    if ($tempDir -and (Test-Path $tempDir.FullName)) {
        Remove-Item -Path $tempDir.FullName -Recurse -Force
    }
}

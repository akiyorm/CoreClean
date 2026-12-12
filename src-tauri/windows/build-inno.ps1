<#
.SYNOPSIS
Packages CoreClean with verified, timestamped signatures by default.
.EXAMPLE
npm run build:setup -- -Release
Set CORECLEAN_CERT_THUMBPRINT to an installed signing certificate and put signtool.exe on PATH first.
.EXAMPLE
npm run build:setup -- -AllowUnsignedLocal
For local testing only, leave CORECLEAN_CERT_THUMBPRINT unset. The installer is saved under bundle\inno\unsigned-local.
#>
param(
    [string]$CompilerPath = "",
    [switch]$VersionDefinitionsOnly,
    [switch]$Release,
    [switch]$AllowUnsignedLocal
)

$ErrorActionPreference = "Stop"
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
$tauriDir = Join-Path $projectRoot "src-tauri"
$manifest = Join-Path $tauriDir "Cargo.toml"
$issPath = Join-Path $PSScriptRoot "CoreClean.iss"
$targetDir = Join-Path $tauriDir "target"
$outputDir = Join-Path $targetDir "release\bundle\inno"
if ($AllowUnsignedLocal) { $outputDir = Join-Path $outputDir "unsigned-local" }

$certificateThumbprint = $env:CORECLEAN_CERT_THUMBPRINT
if (-not $VersionDefinitionsOnly) {
    if ($AllowUnsignedLocal -and ($Release -or -not [string]::IsNullOrWhiteSpace($certificateThumbprint))) {
        throw "-AllowUnsignedLocal cannot be combined with -Release or CORECLEAN_CERT_THUMBPRINT."
    }
    if (-not $AllowUnsignedLocal) {
        if ([string]::IsNullOrWhiteSpace($certificateThumbprint)) {
            throw "Set CORECLEAN_CERT_THUMBPRINT for release signing, or pass -AllowUnsignedLocal for local testing."
        }
        $certificateThumbprint = $certificateThumbprint.Trim()
        if ($certificateThumbprint -notmatch '\A[0-9a-fA-F]{40}\z') {
            throw "CORECLEAN_CERT_THUMBPRINT must be a 40-character SHA-1 certificate thumbprint."
        }
        $signTool = Get-Command "signtool.exe" -CommandType Application -ErrorAction SilentlyContinue
        if (-not $signTool) {
            throw "Release signing requires signtool.exe on PATH."
        }
        $timestampUrl = if ([string]::IsNullOrWhiteSpace($env:CORECLEAN_TIMESTAMP_URL)) { "http://timestamp.digicert.com" } else { $env:CORECLEAN_TIMESTAMP_URL }
    }
}

function Protect-ReleaseArtifact([string]$ArtifactPath) {
    & $signTool.Source sign /fd SHA256 /sha1 $certificateThumbprint /tr $timestampUrl /td SHA256 $ArtifactPath
    if ($LASTEXITCODE -ne 0) {
        throw "Authenticode signing or timestamping failed for $ArtifactPath (exit code $LASTEXITCODE)."
    }
    & $signTool.Source verify /pa /tw $ArtifactPath
    if ($LASTEXITCODE -ne 0) {
        throw "Authenticode verification failed for $ArtifactPath (exit code $LASTEXITCODE)."
    }
}

$metadataJson = & cargo metadata --locked --no-deps --format-version 1 --manifest-path $manifest
if ($LASTEXITCODE -ne 0) {
    throw "Failed to read the Cargo package version (exit code $LASTEXITCODE)."
}
$metadata = ConvertFrom-Json -InputObject ($metadataJson -join "`n")
$package = $metadata.packages | Where-Object { [System.IO.Path]::GetFullPath($_.manifest_path) -eq $manifest }
$appVersion = $package.version
$versionMatch = [regex]::Match($appVersion, '^(?<core>[0-9]+\.[0-9]+\.[0-9]+)(?:[-+]|$)')
if (-not $versionMatch.Success) {
    throw "The CoreClean Cargo package version is missing or invalid."
}
$versionCore = $versionMatch.Groups['core'].Value
foreach ($part in $versionCore.Split('.')) {
    if ([uint64]$part -gt [uint16]::MaxValue) {
        throw "Windows version components must be between 0 and 65535."
    }
}
$versionDefinitions = @("/DAppVersion=$appVersion", "/DAppWindowsVersion=${versionCore}.0")
if ($VersionDefinitionsOnly) {
    $versionDefinitions
    return
}

$setupBaseName = "CoreClean_v${appVersion}-setup"
$setupFileName = "$setupBaseName.exe"

if ([string]::IsNullOrWhiteSpace($CompilerPath)) {
    $commands = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 7\ISCC.exe"),
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 7\ISCC.exe",
        "C:\Program Files\Inno Setup 7\ISCC.exe"
    )

    foreach ($candidate in $commands) {
        if (Test-Path -LiteralPath $candidate) {
            $CompilerPath = $candidate
            break
        }
    }

    if ([string]::IsNullOrWhiteSpace($CompilerPath)) {
        $command = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
        if ($command) {
            $CompilerPath = $command.Source
        }
    }
}

if (-not (Test-Path -LiteralPath $CompilerPath)) {
    throw "Inno Setup 6.6+ compiler ISCC.exe was not found. Install Inno Setup or pass -CompilerPath."
}

Push-Location $projectRoot
try {
    $cargoHome = if ([string]::IsNullOrWhiteSpace($env:CARGO_HOME)) { Join-Path $env:USERPROFILE ".cargo" } else { $env:CARGO_HOME }
    $flagSeparator = [char]0x1f
    $inheritedFlags = if (Test-Path Env:CARGO_ENCODED_RUSTFLAGS) {
        $env:CARGO_ENCODED_RUSTFLAGS.Split($flagSeparator)
    } else {
        $env:RUSTFLAGS -split '\s+'
    }
    $remapFlags = @(
        "--remap-path-scope=all",
        "--remap-path-prefix=$projectRoot=/coreclean",
        "--remap-path-prefix=$cargoHome=/cargo",
        "--remap-path-prefix=$env:USERPROFILE=/user"
    )
    $env:CARGO_ENCODED_RUSTFLAGS = (@($inheritedFlags | Where-Object { $_ }) + $remapFlags + @('-C', 'target-feature=+crt-static')) -join $flagSeparator

    & npm run build
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend build failed with exit code $LASTEXITCODE."
    }

    & cargo build --release --locked --manifest-path $manifest --target-dir $targetDir
    if ($LASTEXITCODE -ne 0) {
        throw "Rust release build failed with exit code $LASTEXITCODE."
    }

    $exePath = Join-Path $targetDir "release\coreclean.exe"
    if (-not $AllowUnsignedLocal) {
        Protect-ReleaseArtifact $exePath
    }

    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "tools\make-inno-assets.ps1")
    if ($LASTEXITCODE -ne 0) {
        throw "Inno artwork generation failed with exit code $LASTEXITCODE."
    }

    New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
    $stagingDir = Join-Path $targetDir "release\coreclean-inno-$([System.Guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $stagingDir | Out-Null
    $setupExe = Join-Path $stagingDir $setupFileName
    try {
        & $CompilerPath @versionDefinitions "/O$stagingDir" "/F$setupBaseName" $issPath
        if ($LASTEXITCODE -ne 0) {
            throw "Inno Setup compilation failed with exit code $LASTEXITCODE."
        }
        if (-not (Test-Path -LiteralPath $setupExe -PathType Leaf)) {
            throw "Inno Setup did not create the expected installer at $setupExe."
        }
        if (-not $AllowUnsignedLocal) {
            Protect-ReleaseArtifact $setupExe
        }
        Move-Item -LiteralPath $setupExe -Destination (Join-Path $outputDir $setupFileName) -Force
    }
    finally {
        if (Test-Path -LiteralPath $setupExe -PathType Leaf) {
            Remove-Item -LiteralPath $setupExe -Force
        }
        if (-not (Get-ChildItem -LiteralPath $stagingDir -Force | Select-Object -First 1)) {
            Remove-Item -LiteralPath $stagingDir
        }
    }
}
finally {
    Pop-Location
}

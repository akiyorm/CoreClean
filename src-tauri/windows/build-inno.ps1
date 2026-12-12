param(
    [string]$CompilerPath = ""
)

$ErrorActionPreference = "Stop"
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\.."))
$tauriDir = Join-Path $projectRoot "src-tauri"
$manifest = Join-Path $tauriDir "Cargo.toml"
$issPath = Join-Path $PSScriptRoot "CoreClean.iss"
$outputDir = Join-Path $tauriDir "target\release\bundle\inno"

if ([string]::IsNullOrWhiteSpace($CompilerPath)) {
    $commands = @(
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
    & npm run build
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend build failed with exit code $LASTEXITCODE."
    }

    & cargo build --release --manifest-path $manifest
    if ($LASTEXITCODE -ne 0) {
        throw "Rust release build failed with exit code $LASTEXITCODE."
    }

    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot "tools\make-inno-assets.ps1")
    if ($LASTEXITCODE -ne 0) {
        throw "Inno artwork generation failed with exit code $LASTEXITCODE."
    }

    New-Item -ItemType Directory -Force -Path $outputDir | Out-Null
    & $CompilerPath "/O$outputDir" $issPath
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compilation failed with exit code $LASTEXITCODE."
    }
}
finally {
    Pop-Location
}

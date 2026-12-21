$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "[zhub 1.1] Building React/TypeScript UI..." -ForegroundColor Cyan
Push-Location "$Root\ui"
try {
    if (-not (Test-Path "node_modules")) {
        & npm.cmd install --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "[zhub 1.1] Running Rust workspace tests..." -ForegroundColor Cyan
Push-Location $Root
try {
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[zhub 1.1] Building native release binaries (zhub.exe + zhub-daemon.exe)..." -ForegroundColor Cyan
    cargo build --release -p zhub-tauri --features custom-protocol
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo build --release -p zhub-daemon
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null
    Copy-Item "$Root\target\release\zhub.exe" "$Root\dist\zhub.exe" -Force
    Copy-Item "$Root\target\release\zhub-daemon.exe" "$Root\dist\zhub-daemon.exe" -Force

    Get-Item "$Root\dist\zhub.exe", "$Root\dist\zhub-daemon.exe" |
        Select-Object Name, @{N='SizeMB';E={[math]::Round($_.Length/1MB, 2)}}, FullName |
        Format-Table -AutoSize
} finally {
    Pop-Location
}

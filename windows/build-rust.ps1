$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "[zhub] Building React/TypeScript UI..." -ForegroundColor Cyan
Push-Location -LiteralPath (Join-Path $Root 'ui')
try {
    if (-not (Test-Path -LiteralPath 'node_modules' -PathType Container)) {
        & npm.cmd ci --no-audit --no-fund
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    & npm.cmd run build
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "[zhub] Running Rust workspace tests..." -ForegroundColor Cyan
Push-Location -LiteralPath $Root
try {
    & cargo test --workspace --locked
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[zhub] Building native release binaries..." -ForegroundColor Cyan
    $expected = 'zhub','tg-ws-proxy'
    $artifacts = @{}
    # Cargo knows the actual directory, including CARGO_TARGET_DIR and .cargo/config.
    # Never silently ship stale binaries left over under the default target path.
    & cargo build --release --locked -p zhub-tauri -p zhub-daemon --bin zhub --bin tg-ws-proxy --features zhub-tauri/custom-protocol --message-format=json-render-diagnostics | ForEach-Object {
        $message = $_ | ConvertFrom-Json
        if ($message.reason -eq 'compiler-artifact' -and
            $message.target.kind -contains 'bin' -and
            $expected -contains $message.target.name -and $message.executable) {
            $artifacts[$message.target.name] = [string]$message.executable
        }
    }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    foreach ($name in $expected) {
        if (-not $artifacts.ContainsKey($name) -or
            -not (Test-Path -LiteralPath $artifacts[$name] -PathType Leaf)) {
            throw "Cargo did not report the required $name.exe. The distribution was not updated."
        }
    }

    $dist = Join-Path $Root 'dist'
    [void][IO.Directory]::CreateDirectory($dist)
    # Stage only our two outputs. Do not disturb any other files in dist.
    $stage = Join-Path $dist ('.zhub-dev-' + [guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($stage)
    $published = [Collections.Generic.List[string]]::new()
    $newHashes = @{}
    $keepRecovery = $false
    try {
        foreach ($name in $expected) {
            $tmp = Join-Path $stage "$name.new"
            [IO.File]::Copy($artifacts[$name], $tmp)
            $newHashes[$name] = (Get-FileHash -LiteralPath $tmp -Algorithm SHA256).Hash
        }
        foreach ($name in $expected) {
            $dest = Join-Path $dist "$name.exe"
            $tmp = Join-Path $stage "$name.new"
            if ([IO.File]::Exists($dest)) {
                [IO.File]::Replace($tmp, $dest, (Join-Path $stage "$name.previous"), $true)
            } else {
                [IO.File]::Move($tmp, $dest)
            }
            $published.Add($name)
        }
    } catch {
        $problem = $_
        for ($i = $published.Count - 1; $i -ge 0; $i--) {
            $name = $published[$i]
            $dest = Join-Path $dist "$name.exe"
            $old = Join-Path $stage "$name.previous"
            try {
                # Don't undo a change made by somebody else since this publication.
                if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $newHashes[$name]) {
                    throw "Changed concurrently: $name.exe"
                }
                if ([IO.File]::Exists($old)) {
                    [IO.File]::Replace($old, $dest, (Join-Path $stage "$name.discard"), $true)
                } else {
                    [IO.File]::Delete($dest)
                }
            } catch {
                $keepRecovery = $true
                Write-Warning "Could not restore $name.exe. Recovery files have been kept in $stage"
            }
        }
        throw $problem
    } finally {
        if (-not $keepRecovery) {
            foreach ($name in $expected) {
                foreach ($suffix in 'new','previous','discard') {
                    [IO.File]::Delete((Join-Path $stage "$name.$suffix"))
                }
            }
            if ([IO.Directory]::GetFileSystemEntries($stage).Length -eq 0) {
                [IO.Directory]::Delete($stage)
            }
        }
    }
    foreach ($name in $expected) { Get-Item -LiteralPath (Join-Path $dist "$name.exe") | Select-Object Name, Length, FullName }
} finally {
    Pop-Location
}

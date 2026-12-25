[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$OutFile,
    [switch]$SkipUiCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = Split-Path -Parent $PSScriptRoot
}
$RepoRoot = [System.IO.Path]::GetFullPath($RepoRoot)

if ([string]::IsNullOrWhiteSpace($OutFile)) {
    $OutFile = Join-Path $RepoRoot 'dist\zhub-arch-installer.sh'
}
$OutFile = [System.IO.Path]::GetFullPath($OutFile)

if (-not (Test-Path -LiteralPath (Join-Path $RepoRoot 'Cargo.toml'))) {
    throw "Cargo.toml not found in RepoRoot: $RepoRoot"
}

if (-not $SkipUiCheck -and -not (Test-Path -LiteralPath (Join-Path $RepoRoot 'ui\dist\index.html'))) {
    throw "Prebuilt UI not found at ui\dist\index.html. Build UI first (npm --prefix ui run build) or pass -SkipUiCheck."
}

$tarExe = Join-Path $env:SystemRoot 'System32\tar.exe'
if (-not (Test-Path -LiteralPath $tarExe)) {
    $tarCmd = Get-Command tar.exe -ErrorAction SilentlyContinue
    if ($null -eq $tarCmd) {
        throw 'Windows tar.exe (bsdtar) was not found.'
    }
    $tarExe = $tarCmd.Source
}

$excludedDirNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($d in @('target', 'node_modules', '.git', '.venv', '__pycache__')) {
    [void]$excludedDirNames.Add($d)
}

$lfExtensions = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ext in @('.sh', '.service', '.socket', '.conf', '.policy', '.desktop', '.install')) {
    [void]$lfExtensions.Add($ext)
}

$lfExactNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($n in @('PKGBUILD', '.SRCINFO')) {
    [void]$lfExactNames.Add($n)
}

function Copy-FilteredTree {
    param(
        [Parameter(Mandatory = $true)][string]$SourceDir,
        [Parameter(Mandatory = $true)][string]$DestDir
    )

    if (-not (Test-Path -LiteralPath $SourceDir -PathType Container)) {
        return
    }
    if (-not (Test-Path -LiteralPath $DestDir -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $DestDir -Force)
    }

    $entries = Get-ChildItem -LiteralPath $SourceDir -Force
    foreach ($entry in $entries) {
        if ($entry.PSIsContainer) {
            if ($excludedDirNames.Contains($entry.Name)) {
                continue
            }
            Copy-FilteredTree -SourceDir $entry.FullName -DestDir (Join-Path $DestDir $entry.Name)
        } else {
            if ($entry.Name.EndsWith('.pyc', [System.StringComparison]::OrdinalIgnoreCase) -or
                $entry.Name.Equals('tsconfig.tsbuildinfo', [System.StringComparison]::OrdinalIgnoreCase)) {
                continue
            }
            Copy-Item -LiteralPath $entry.FullName -Destination (Join-Path $DestDir $entry.Name) -Force
        }
    }
}

function Convert-FileToUnixLf {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $start = 0
    $changed = $false

    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $start = 3
        $changed = $true
    }

    $ms = New-Object System.IO.MemoryStream($bytes.Length)
    try {
        for ($i = $start; $i -lt $bytes.Length; $i++) {
            $b = $bytes[$i]
            if ($b -eq 0x0D) {
                $changed = $true
                if (($i + 1) -lt $bytes.Length -and $bytes[$i + 1] -eq 0x0A) {
                    $i++
                }
                $ms.WriteByte(0x0A)
            } else {
                $ms.WriteByte($b)
            }
        }
        if ($changed) {
            [System.IO.File]::WriteAllBytes($Path, $ms.ToArray())
        }
    } finally {
        $ms.Dispose()
    }
}

function Get-LowerSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$Path
    )
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $hashBytes = $sha.ComputeHash($fs)
        } finally {
            $fs.Dispose()
        }
        return ([System.BitConverter]::ToString($hashBytes).Replace('-', '').ToLowerInvariant())
    } finally {
        $sha.Dispose()
    }
}

function Find-ByteSequence {
    param(
        [Parameter(Mandatory = $true)][byte[]]$Haystack,
        [Parameter(Mandatory = $true)][byte[]]$Needle
    )
    $limit = $Haystack.Length - $Needle.Length
    for ($i = 0; $i -le $limit; $i++) {
        $matched = $true
        for ($j = 0; $j -lt $Needle.Length; $j++) {
            if ($Haystack[$i + $j] -ne $Needle[$j]) {
                $matched = $false
                break
            }
        }
        if ($matched) {
            return $i
        }
    }
    return -1
}

$guid = [System.Guid]::NewGuid().ToString('N')
$workTemp = Join-Path ([System.IO.Path]::GetTempPath()) ("zhub-pkg-" + $guid)
$stageParent = Join-Path $workTemp 'stage'
$stageDir = Join-Path $stageParent 'zhub'
$tarPath = Join-Path $workTemp 'zhub-linux.tar.gz'
$verifyTarPath = Join-Path $workTemp 'verify-extracted.tar.gz'
# Keep the last published wrapper intact until verification of its successor succeeds.
$outParent = [System.IO.Path]::GetDirectoryName($OutFile)
$candidate = Join-Path $outParent ('.zhub-arch-wrapper-' + $guid + '.tmp')
$ownsCandidate = $false

try {
    [void](New-Item -ItemType Directory -Path $stageDir -Force)

    Write-Host "[build-arch-installer] Staging source tree from $RepoRoot ..."

    $includeFiles = @('Cargo.toml', 'Cargo.lock', 'README.md', 'LICENSE', 'CHANGELOG.md', 'THIRD_PARTY_NOTICES.md')
    foreach ($file in $includeFiles) {
        $srcFile = Join-Path $RepoRoot $file
        if (Test-Path -LiteralPath $srcFile -PathType Leaf) {
            Copy-Item -LiteralPath $srcFile -Destination (Join-Path $stageDir $file) -Force
        }
    }

    $includeDirs = @('crates', 'src-tauri', 'ui', 'assets', 'packaging', 'scripts')
    foreach ($dir in $includeDirs) {
        $srcDir = Join-Path $RepoRoot $dir
        if (-not (Test-Path -LiteralPath $srcDir -PathType Container)) {
            throw "Required directory missing: $srcDir"
        }
        Copy-FilteredTree -SourceDir $srcDir -DestDir (Join-Path $stageDir $dir)
    }

    foreach ($notice in 'THIRD_PARTY_NOTICES.md','assets/zapret2/licenses/Flowseal-LICENSE.txt','assets/zapret2/licenses/Zapret2-LICENSE.txt') {
        $path = Join-Path $stageDir $notice
        if (!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length -le 0) {
            throw "Missing or empty release notice: $notice"
        }
    }

    # Normalize all Linux scripts and unit/packaging metadata files to Unix LF (no BOM).
    $normalizedCount = 0
    $stagedFiles = Get-ChildItem -LiteralPath $stageDir -Recurse -File -Force
    foreach ($sf in $stagedFiles) {
        if ($lfExtensions.Contains($sf.Extension) -or $lfExactNames.Contains($sf.Name)) {
            Convert-FileToUnixLf -Path $sf.FullName
            $normalizedCount++
        }
    }
    Write-Host "[build-arch-installer] Normalized $normalizedCount Linux script/unit/metadata files to LF."

    # Verify zero CR bytes remain in normalized packaging & script files.
    foreach ($sf in $stagedFiles) {
        if ($lfExtensions.Contains($sf.Extension) -or $lfExactNames.Contains($sf.Name)) {
            $checkBytes = [System.IO.File]::ReadAllBytes($sf.FullName)
            if ([Array]::IndexOf($checkBytes, [byte]0x0D) -ge 0) {
                throw "CR byte remained after LF normalization: $($sf.FullName)"
            }
        }
    }

    Write-Host "[build-arch-installer] Creating tarball via $tarExe ..."
    & $tarExe -czf $tarPath -C $stageParent 'zhub'
    if ($LASTEXITCODE -ne 0) {
        throw "tar.exe failed with exit code $LASTEXITCODE"
    }

    $tarHash = Get-LowerSha256 -Path $tarPath
    Write-Host "[build-arch-installer] Tarball SHA-256: $tarHash"

    $wrapperTemplate = @'
#!/usr/bin/env bash
set -euo pipefail

# Self-extracting Linux installer for zhub (Arch / CachyOS / Omarchy / Fedora / Debian / Ubuntu / openSUSE)
# Usage: bash zhub-arch-installer.sh [--skip-deps] [--no-start]

EXPECTED_SHA256="__EXPECTED_SHA256__"

for cmd in awk tail sha256sum tar; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[zhub] ОШИБКА: не найдена утилита '$cmd'." >&2
    exit 1
  fi
done

SELF_PATH="${BASH_SOURCE[0]:-}"
if [[ -z "$SELF_PATH" || ! -f "$SELF_PATH" ]]; then
  echo "[zhub] ОШИБКА: запустите скрипт как файл, а не через stdin." >&2
  exit 1
fi
MARKER_LINE="$(awk '/^__ZHUB_ARCHIVE_BELOW__$/ {print NR + 1; exit}' "$SELF_PATH")"
if [[ -z "$MARKER_LINE" ]]; then
  echo "[zhub] ОШИБКА: повреждён установщик (не найден маркер архива)." >&2
  exit 1
fi

WORKDIR="$(mktemp -d -t zhub-install-XXXXXX)"
cleanup() {
  rm -rf -- "$WORKDIR"
}
trap cleanup EXIT

ARCHIVE="$WORKDIR/zhub-linux.tar.gz"
tail -n "+${MARKER_LINE}" "$SELF_PATH" > "$ARCHIVE"

ACTUAL_SHA256="$(sha256sum "$ARCHIVE" | awk '{print $1}')"
if [[ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]]; then
  echo "[zhub] ОШИБКА: не совпадает SHA-256 архива!" >&2
  echo "  Ожидалось: $EXPECTED_SHA256" >&2
  echo "  Получено:  $ACTUAL_SHA256" >&2
  exit 1
fi

echo "[zhub] Контрольная сумма архива проверена. Распаковка..."
tar -xzf "$ARCHIVE" -C "$WORKDIR"
rm -f "$ARCHIVE"

# Keep extracted scripts/packaging owned by root:root (read-only for SUDO_USER)
# so an unprivileged process cannot modify them while install-linux.sh runs as root.
if [[ "$EUID" -eq 0 && -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
  chmod 0755 "$WORKDIR"
  chmod -R a+rX "$WORKDIR/zhub"
fi

INSTALLER="$WORKDIR/zhub/scripts/install-linux.sh"
if [[ ! -f "$INSTALLER" ]]; then
  echo "[zhub] ОШИБКА: в архиве не найден scripts/install-linux.sh." >&2
  exit 1
fi

chmod +x "$INSTALLER" "$WORKDIR/zhub/scripts/uninstall-linux.sh" "$WORKDIR/zhub/scripts/install-arch-rust.sh" 2>/dev/null || true
# Keep this shell alive for the EXIT trap so the unpacked source and target directory are removed.
bash "$INSTALLER" "$@"
exit 0

__ZHUB_ARCHIVE_BELOW__
'@

    $wrapperLf = $wrapperTemplate.Replace('__EXPECTED_SHA256__', $tarHash).Replace("`r`n", "`n").Replace("`r", "`n")
    if (-not $wrapperLf.EndsWith("`n")) {
        $wrapperLf += "`n"
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $headerBytes = $utf8NoBom.GetBytes($wrapperLf)

    if (-not (Test-Path -LiteralPath $outParent -PathType Container)) {
        [void](New-Item -ItemType Directory -Path $outParent -Force)
    }

    $outFs = [System.IO.File]::Open($candidate, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    $ownsCandidate = $true
    try {
        $outFs.Write($headerBytes, 0, $headerBytes.Length)
        $inTar = [System.IO.File]::OpenRead($tarPath)
        try {
            $inTar.CopyTo($outFs)
        } finally {
            $inTar.Dispose()
        }
    } finally {
        $outFs.Dispose()
    }

    # --- Self-verification ---
    Write-Host "[build-arch-installer] Verifying candidate for $OutFile ..."

    $outInfo = Get-Item -LiteralPath $candidate
    $probeLen = [Math]::Min([long]65536, $outInfo.Length)
    $probeBytes = New-Object byte[] $probeLen
    $verifyFs = [System.IO.File]::OpenRead($candidate)
    try {
        [void]$verifyFs.Read($probeBytes, 0, $probeBytes.Length)

        if ($probeBytes.Length -ge 3 -and $probeBytes[0] -eq 0xEF -and $probeBytes[1] -eq 0xBB -and $probeBytes[2] -eq 0xBF) {
            throw 'Self-verify FAILED: UTF-8 BOM detected in installer header.'
        }

        $markerBytes = [System.Text.Encoding]::ASCII.GetBytes("__ZHUB_ARCHIVE_BELOW__`n")
        $markerIdx = Find-ByteSequence -Haystack $probeBytes -Needle $markerBytes
        if ($markerIdx -lt 0) {
            throw 'Self-verify FAILED: LF marker line __ZHUB_ARCHIVE_BELOW__ not found in header.'
        }

        $payloadOffset = $markerIdx + $markerBytes.Length
        for ($i = 0; $i -lt $payloadOffset; $i++) {
            if ($probeBytes[$i] -eq 0x0D) {
                throw "Self-verify FAILED: CR byte (0x0D) detected in header at offset $i."
            }
        }

        $actualHeaderText = [System.Text.Encoding]::UTF8.GetString($probeBytes, 0, $payloadOffset)
        if ($actualHeaderText -notmatch ('(?m)^EXPECTED_SHA256="' + [regex]::Escape($tarHash) + '"$')) {
            throw 'Self-verify FAILED: embedded EXPECTED_SHA256 does not match tarball SHA-256.'
        }

        if (($payloadOffset + 2) -gt $outInfo.Length) {
            throw 'Self-verify FAILED: missing payload bytes after marker.'
        }

        $verifyFs.Position = $payloadOffset
        $magic0 = $verifyFs.ReadByte()
        $magic1 = $verifyFs.ReadByte()
        if ($magic0 -ne 0x1F -or $magic1 -ne 0x8B) {
            throw ('Self-verify FAILED: payload does not start with gzip magic 1F 8B (got {0:X2} {1:X2}).' -f $magic0, $magic1)
        }

        $verifyFs.Position = $payloadOffset
        $extractOut = [System.IO.File]::Open($verifyTarPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $verifyFs.CopyTo($extractOut)
        } finally {
            $extractOut.Dispose()
        }
    } finally {
        $verifyFs.Dispose()
    }

    $roundTripHash = Get-LowerSha256 -Path $verifyTarPath
    if ($roundTripHash -ne $tarHash) {
        throw "Self-verify FAILED: round-trip SHA-256 mismatch (expected $tarHash, got $roundTripHash)."
    }

    $tarEntries = & $tarExe -tzf $verifyTarPath
    if ($LASTEXITCODE -ne 0) {
        throw "Self-verify FAILED: tar.exe -tzf returned exit code $LASTEXITCODE."
    }
    $entrySet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($line in $tarEntries) {
        $norm = $line.Replace('\', '/').TrimEnd('/')
        if ($norm.Length -gt 0) {
            [void]$entrySet.Add($norm)
        }
    }

    $requiredEntries = @(
        'zhub/Cargo.toml',
        'zhub/Cargo.lock',
        'zhub/THIRD_PARTY_NOTICES.md',
        'zhub/assets/zapret2/licenses/Flowseal-LICENSE.txt',
        'zhub/assets/zapret2/licenses/Zapret2-LICENSE.txt',
        'zhub/crates/zhub-core/src/combined.rs',
        'zhub/ui/src/utils/routing.ts',
        'zhub/scripts/install-linux.sh',
        'zhub/scripts/uninstall-linux.sh',
        'zhub/scripts/install-arch-rust.sh',
        'zhub/packaging/linux/zhub-daemon.service',
        'zhub/packaging/linux/zhub-daemon.socket',
        'zhub/packaging/linux/zhub-sysusers.conf',
        'zhub/packaging/linux/zhub-tmpfiles.conf',
        'zhub/packaging/linux/io.github.othoryel.zhub.policy',
        'zhub/packaging/linux/zhub.desktop',
        'zhub/packaging/arch/PKGBUILD',
        'zhub/packaging/arch/zhub.install',
        'zhub/packaging/arch/.SRCINFO',
        'zhub/assets/zhub.svg'
    )
    if (-not $SkipUiCheck) {
        $requiredEntries += 'zhub/ui/dist/index.html'
    }
    foreach ($req in $requiredEntries) {
        if (-not $entrySet.Contains($req)) {
            throw "Self-verify FAILED: missing expected archive entry '$req'."
        }
    }

    $forbiddenRegex = '(^|/)(target|node_modules|\.git|\.venv|__pycache__)(/|$)|^zhub/(dist|windows|zapret_hub|tests)(/|$)'
    foreach ($entry in $entrySet) {
        if ($entry -match $forbiddenRegex) {
            throw "Self-verify FAILED: forbidden entry leaked into archive: '$entry'."
        }
    }

    $wrapperHash = Get-LowerSha256 -Path $candidate
    $fileSize = $outInfo.Length
    $sizeMb = [Math]::Round($fileSize / 1MB, 2)
    if ([System.IO.File]::Exists($OutFile)) {
        # Replace an existing output only on success, without a non-atomic delete/copy gap.
        [System.IO.File]::Replace($candidate, $OutFile, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [System.IO.File]::Move($candidate, $OutFile)
    }
    $ownsCandidate = $false
    Write-Host "[build-arch-installer] OK! Built and verified:"
    Write-Host "  File:    $OutFile"
    Write-Host "  Size:    $sizeMb MB ($fileSize bytes)"
    Write-Host "  Entries: $($entrySet.Count)"
    Write-Host "  Installer SHA-256: $wrapperHash"
    Write-Host "  Embedded tar.gz SHA-256: $roundTripHash"
} finally {
    if ($ownsCandidate) { [System.IO.File]::Delete($candidate) }
    $base = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd('\', '/')
    $owned = [System.IO.Path]::GetFullPath($workTemp)
    if ([System.IO.Path]::GetDirectoryName($owned).TrimEnd('\', '/') -ine $base -or
        [System.IO.Path]::GetFileName($owned) -cne ('zhub-pkg-' + $guid)) {
        throw 'Refused unexpected wrapper staging cleanup path.'
    }
    if (Test-Path -LiteralPath $owned) {
        Remove-Item -LiteralPath $owned -Recurse -Force -ErrorAction SilentlyContinue
    }
}

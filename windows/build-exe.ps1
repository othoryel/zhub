<#
.SYNOPSIS
    Build zhub.exe (GUI) and zhub-service.exe (service) for Windows using PyInstaller.
#>
[CmdletBinding()]
param(
    [switch]$Clean
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent $ScriptDir
$VenvPython = Join-Path $RepoRoot '.venv\Scripts\python.exe'
$SvgPath = Join-Path $RepoRoot 'assets\zhub.svg'
$IcoPath = Join-Path $ScriptDir 'zhub.ico'
$SpecPath = Join-Path $ScriptDir 'zhub.spec'

if (-not (Test-Path -LiteralPath $VenvPython)) {
    throw "Virtual environment Python not found at '$VenvPython'. Run install-windows.ps1 first."
}

if (-not (Test-Path -LiteralPath $SvgPath)) {
    throw "Source SVG icon not found at '$SvgPath'."
}

Write-Host "[zhub] Generating multi-size ICO from assets\zhub.svg..."
$IconGenScript = @'
import struct
import sys
from pathlib import Path
from PySide6.QtCore import QBuffer, QIODevice, QSize, Qt
from PySide6.QtGui import QImage, QPainter
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication

svg_path = Path(sys.argv[1])
ico_path = Path(sys.argv[2])

app = QApplication.instance() or QApplication([])
renderer = QSvgRenderer(str(svg_path))
if not renderer.isValid():
    raise SystemExit(f"Invalid SVG: {svg_path}")

sizes = [16, 24, 32, 48, 64, 128, 256]
images = []
for size in sizes:
    img = QImage(QSize(size, size), QImage.Format.Format_ARGB32)
    img.fill(Qt.GlobalColor.transparent)
    painter = QPainter(img)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
    renderer.render(painter)
    painter.end()

    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "PNG")
    images.append((size, bytes(buf.data())))

# Standard ICO header + directory entries wrapping PNG payloads
header = struct.pack("<HHH", 0, 1, len(images))
offset = 6 + 16 * len(images)
entries = []
payloads = []
for size, data in images:
    dim = 0 if size >= 256 else size
    entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(data), offset))
    payloads.append(data)
    offset += len(data)

ico_path.parent.mkdir(parents=True, exist_ok=True)
ico_path.write_bytes(header + b"".join(entries) + b"".join(payloads))
print(f"Wrote {ico_path} ({len(images)} sizes)")
'@

$TempEnv = $env:QT_QPA_PLATFORM
$env:QT_QPA_PLATFORM = 'offscreen'
try {
    $IconGenScript | & $VenvPython - $SvgPath $IcoPath
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to generate ICO file (exit code $LASTEXITCODE)."
    }
} finally {
    $env:QT_QPA_PLATFORM = $TempEnv
}

Write-Host "[zhub] Checking PyInstaller in .venv..."
& $VenvPython -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "[zhub] Installing PyInstaller..."
    & $VenvPython -m pip install --upgrade pyinstaller
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install PyInstaller (exit code $LASTEXITCODE)."
    }
}

$PyInstallerArgs = @('-m', 'PyInstaller', $SpecPath, '--noconfirm')
if ($Clean) {
    $PyInstallerArgs += '--clean'
}

Write-Host "[zhub] Building executables with PyInstaller..."
Push-Location $RepoRoot
try {
    & $VenvPython @PyInstallerArgs
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed (exit code $LASTEXITCODE)."
    }
} finally {
    Pop-Location
}

$GuiExe = Join-Path $RepoRoot 'dist\zhub\zhub.exe'
$SvcExe = Join-Path $RepoRoot 'dist\zhub\zhub-service.exe'
Write-Host ""
Write-Host "[zhub] Build completed."
if (Test-Path -LiteralPath $GuiExe) { Write-Host "  GUI:     $GuiExe" }
if (Test-Path -LiteralPath $SvcExe) { Write-Host "  Service: $SvcExe" }

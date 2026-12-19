# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for zhub (Windows GUI + background service)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_submodules

ROOT = Path(SPECPATH).resolve().parent
ICON_PATH = ROOT / "windows" / "zhub.ico"
ICON = str(ICON_PATH) if ICON_PATH.is_file() else None

datas = [
    (str(ROOT / "assets"), "assets"),
]

hiddenimports = [
    *collect_submodules("zapret_hub"),
    "PySide6.QtSvg",
    "PySide6.QtSvgWidgets",
    "cryptography.hazmat.primitives.ciphers.aead",
]

excludes = [
    "tkinter",
    "unittest",
    "pytest",
    "PySide6.QtWebEngine",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtPdf",
    "PySide6.Qt3DCore",
    "PySide6.Qt3DRender",
    "PySide6.QtMultimedia",
]

gui_a = Analysis(
    [str(ROOT / "zapret_hub" / "app.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
    noarchive=False,
)

svc_a = Analysis(
    [str(ROOT / "zapret_hub" / "service.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[*excludes, "PySide6"],
    noarchive=False,
)

gui_pyz = PYZ(gui_a.pure)
svc_pyz = PYZ(svc_a.pure)

gui_exe = EXE(
    gui_pyz,
    gui_a.scripts,
    [],
    exclude_binaries=True,
    name="zhub",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=ICON,
)

svc_exe = EXE(
    svc_pyz,
    svc_a.scripts,
    [],
    exclude_binaries=True,
    name="zhub-service",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=ICON,
)

coll = COLLECT(
    gui_exe,
    gui_a.binaries,
    gui_a.datas,
    svc_exe,
    svc_a.binaries,
    svc_a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name="zhub",
)

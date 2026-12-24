"""Exercise the actual NSIS preflights without installing/uninstalling ZHub."""
import ctypes
from ctypes import wintypes
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
MAKENSIS = os.environ.get("MAKENSIS") or shutil.which("makensis") or str(
    Path(os.environ.get("LOCALAPPDATA", ".")) / "tauri" / "NSIS" / "makensis.exe"
)


@contextmanager
def lock_file(path):
    win = ctypes.WinDLL("kernel32", use_last_error=True)
    win.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    win.CreateFileW.restype = wintypes.HANDLE
    win.CloseHandle.argtypes = [wintypes.HANDLE]
    win.CloseHandle.restype = wintypes.BOOL
    handle = win.CreateFileW(str(path), 0x80000000, 0, None, 3, 0x80, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield
    finally:
        if not win.CloseHandle(handle):
            raise ctypes.WinError(ctypes.get_last_error())


@unittest.skipUnless(os.name == "nt" and Path(MAKENSIS).is_file(), "needs Windows and NSIS")
class PayloadLocks(unittest.TestCase):
    def test_locked_payload_aborts_before_modification(self):
        source = (HERE / "zhub-setup.nsi").read_text(encoding="utf-8-sig")
        macros = source.split("!macro RequireClosed ", 1)[1].split("Function .onInit", 1)[0]
        macros = "!macro RequireClosed " + macros
        gates = [('ZHub', 'Call PreservePreviousFolder'), ('Uninstall', 'ClearErrors')]
        for section, boundary in gates:
            with self.subTest(section=section), tempfile.TemporaryDirectory() as work:
                work = Path(work)
                layout = work / "test folder"
                layout.mkdir()
                marker = layout / "payload untouched.txt"
                marker.write_text("unchanged", encoding="utf-8")
                block = source.split(f'Section "{section}"', 1)[1].split('SectionEnd', 1)[0]
                self.assertIn(boundary, block)
                calls = [line for line in block.split(boundary, 1)[0].splitlines()
                         if line.strip().startswith("!insertmacro Require")]
                self.assertTrue(calls)
                script = work / "file-locks.nsi"
                script.write_text(
                    'Unicode true\n!include "LogicLib.nsh"\nName "Payload preflight fixture"\n'
                    'Outfile "file-locks.exe"\nRequestExecutionLevel user\nSilentInstall silent\n'
                    'LangString CloseApp 1033 "The test file is open"\n' + macros +
                    '\nSection\n  StrCpy $INSTDIR "$EXEDIR\\test folder"\n' + '\n'.join(calls) +
                    '\n  SetErrorLevel 27\nSectionEnd\n', encoding="utf-8-sig",
                )
                subprocess.run([MAKENSIS, "/V1", str(script)], check=True, timeout=30)
                probe = work / "file-locks.exe"
                def classify():
                    return subprocess.run([str(probe), "/S"], timeout=15).returncode
                files = ("zhub.exe", "zhub-daemon.exe", "tg-ws-proxy.exe", "zhub-startup.exe")
                for name in files:
                    (layout / name).write_bytes(b"fixture")
                self.assertEqual(classify(), 27, "unlocked payload must pass")
                for name in files:
                    with self.subTest(section=section, locked=name), lock_file(layout / name):
                        self.assertEqual(classify(), 1, f"{section} would modify a locked {name}")
                self.assertEqual(marker.read_text(encoding="utf-8"), "unchanged")


if __name__ == "__main__":
    unittest.main()

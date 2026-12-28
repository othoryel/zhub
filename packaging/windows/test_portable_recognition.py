"""Run Windows Setup's portable-directory classification without installing ZHub.

Requires Windows/NSIS (override MAKENSIS if needed). To include a released ZIP,
set ZHUB_TEST_PORTABLE_ZIP. The silent test harness reads only the fixture.
It never runs a candidate binary, starts a tunnel, or changes the registry.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

HERE = Path(__file__).resolve().parent
MAKENSIS = os.environ.get("MAKENSIS") or shutil.which("makensis") or str(
    Path(os.environ.get("LOCALAPPDATA", ".")) / "tauri" / "NSIS" / "makensis.exe"
)
FRESH, RECOGNIZED, FOREIGN = 0, 2, 3


@unittest.skipUnless(os.name == "nt" and Path(MAKENSIS).is_file(), "needs Windows and NSIS")
class PortableRecognition(unittest.TestCase):
    def make_probe(self, work, pe_version="1.3.1.0", product="zhub"):
        layout = Path(work) / "portable copy"
        layout.mkdir()
        source = (HERE / "zhub-setup.nsi").read_text(encoding="utf-8-sig")
        check = source.split('  ReadRegStr $0 HKCU "${ARP}" "InstallLocation"\n', 1)[1]
        check = check.split("\nconfirm:\n", 1)[0]
        self.assertNotIn("ExecShell", check)
        self.assertNotIn("WriteReg", check)
        nsi = Path(work) / "recognize.nsi"
        nsi.write_text(
            'Unicode true\n!include "LogicLib.nsh"\nName "Portable recognition fixture"\n'
            'OutFile "recognize.exe"\nRequestExecutionLevel user\nSilentInstall silent\n'
            f'VIProductVersion "{pe_version}"\n'
            f'VIAddVersionKey "ProductName" "{product}"\nFunction TestCopy\n'
            '  StrCpy $INSTDIR "$EXEDIR\\portable copy"\n  StrCpy $0 ""\n'
            + check +
            '\nconfirm:\n  SetErrorLevel 2\n  Return\nforeign:\n  SetErrorLevel 3\nFunctionEnd\n'
            'Section\n  SetErrorLevel 0\n  Call TestCopy\nSectionEnd\n',
            encoding="utf-8-sig",
        )
        subprocess.run([MAKENSIS, "/V1", str(nsi)], check=True, timeout=30)
        return Path(work) / "recognize.exe", layout

    def assert_classification(self, probe, expected):
        self.assertEqual(subprocess.run([str(probe), "/S"], timeout=15).returncode, expected)

    def test_setup_recognizes_known_portable_layouts(self):
        cases = [
            ("1.0.0.0", "1.0", "zhub", "zhub-daemon.exe", RECOGNIZED),
            ("1.1.3.1", "1.1.3", "zhub", "zhub-daemon.exe", RECOGNIZED),
            ("1.3.1.0", "1.3.1", "zhub", "zhub-daemon.exe", RECOGNIZED),
            ("1.4.0.0", "1.4.0", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("1.5.1.0", "1.5.1", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("1.4.6.0", "1.4.6", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("1.4.5.0", "1.4.5", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("1.4.4.0", "1.4.4", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("1.4.3.0", "1.4.3", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("1.4.2.0", "1.4.2", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("1.4.1.0", "1.4.1", "zhub", "tg-ws-proxy.exe", RECOGNIZED),
            ("2.0.0.0", "1.3.1", "zhub", "zhub-daemon.exe", FOREIGN),
            ("1.3.1.0", "other", "zhub", "zhub-daemon.exe", FOREIGN),
            ("1.3.1.0", "1.3.1", "Other Product", "zhub-daemon.exe", FOREIGN),
        ]
        for pe, readme, product, helper, expected in cases:
            with self.subTest(pe=pe, readme=readme, product=product, helper=helper), tempfile.TemporaryDirectory() as work:
                probe, layout = self.make_probe(work, pe, product)
                (layout / "README.txt").write_bytes(f"ZHub {readme} for Windows 10/11 x64\r\n".encode())
                (layout / "THIRD_PARTY_NOTICES.md").write_text("fixture")
                (layout / helper).write_bytes(b"fixture")
                shutil.copyfile(probe, layout / "zhub.exe")
                self.assert_classification(probe, expected)

    def test_nonempty_foreign_directory_is_not_treated_as_fresh(self):
        with tempfile.TemporaryDirectory() as work:
            probe, layout = self.make_probe(work)
            self.assert_classification(probe, FRESH)
            note = layout / "README.txt"
            note.write_text("Existing unrelated user file")
            self.assert_classification(probe, FOREIGN)
            self.assertEqual(note.read_text(), "Existing unrelated user file")

    @unittest.skipUnless(os.environ.get("ZHUB_TEST_PORTABLE_ZIP"), "no released ZIP supplied")
    def test_recognizes_released_portable(self):
        with tempfile.TemporaryDirectory() as work:
            probe, layout = self.make_probe(work)
            with zipfile.ZipFile(os.environ["ZHUB_TEST_PORTABLE_ZIP"]) as archive:
                names = set(archive.namelist())
                helper = "tg-ws-proxy.exe" if "tg-ws-proxy.exe" in names else "zhub-daemon.exe"
                for name in ("zhub.exe", "README.txt", "THIRD_PARTY_NOTICES.md", helper):
                    with archive.open(name) as src, (layout / name).open("wb") as dst:
                        shutil.copyfileobj(src, dst)
            self.assert_classification(probe, RECOGNIZED)


if __name__ == "__main__":
    unittest.main()
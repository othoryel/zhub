"""Exercise windows/build-rust.ps1 with inert command stubs, never the real app or services."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "requires Windows PowerShell")
class DevBuildInputs(unittest.TestCase):
    def run_fixture(self, directory_name, omit_helper=False, locked_exe=None):
        original = Path(__file__).resolve().with_name("build-rust.ps1")
        with tempfile.TemporaryDirectory(prefix="zhub dev build ") as tmp:
            root = Path(tmp) / directory_name
            (root / "windows").mkdir(parents=True)
            (root / "ui" / "node_modules").mkdir(parents=True)
            shutil.copyfile(original, root / "windows" / original.name)
            actual = Path(tmp) / "alternate cargo output"
            actual.mkdir()
            stale = root / "target" / "release"
            stale.mkdir(parents=True)
            dest = root / "dist"
            dest.mkdir()
            names = ("zhub", "tg-ws-proxy")
            for name in names:
                (actual / f"{name}.exe").write_text("current:" + name, encoding="ascii")
                (stale / f"{name}.exe").write_text("stale:" + name, encoding="ascii")
                (dest / f"{name}.exe").write_text("keep:" + name, encoding="ascii")
            driver = Path(tmp) / "driver.ps1"
            driver.write_text(
                r"""
$ErrorActionPreference = 'Stop'
function global:npm.cmd { $global:LASTEXITCODE=0 }
function global:cargo {
    $global:LASTEXITCODE=0
    if ($args[0] -ne 'build') { return }
    foreach ($n in 'zhub','tg-ws-proxy') {
        if ($env:QA_OMIT_HELPER -eq 'yes' -and $n -eq 'tg-ws-proxy') { continue }
        @{ reason='compiler-artifact'; target=@{name=$n;kind=@('bin')}; executable=(Join-Path $env:QA_CARGO_OUTPUT "$n.exe") } | ConvertTo-Json -Compress -Depth 4
    }
}
$hold = if ($env:QA_LOCK_EXE) {
    [IO.File]::Open((Join-Path $env:QA_ROOT ("dist/" + $env:QA_LOCK_EXE + ".exe")), 'Open', 'Read', 'Read')
}
try { & (Join-Path $env:QA_ROOT 'windows/build-rust.ps1') } finally { if ($hold) { $hold.Dispose() } }
""", encoding="utf-8",
            )
            result = subprocess.run(
                [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(driver)], cwd=root,
                env=dict(os.environ, QA_ROOT=str(root), QA_CARGO_OUTPUT=str(actual),
                         QA_OMIT_HELPER="yes" if omit_helper else "no", QA_LOCK_EXE=locked_exe or ""),
                capture_output=True, timeout=30,
            )
            if omit_helper or locked_exe:
                self.assertNotEqual(result.returncode, 0)
                expected = "keep:"
            else:
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = "current:"
            self.assertEqual({name: (dest / f"{name}.exe").read_text("ascii") for name in names},
                             {name: expected + name for name in names})

    def test_uses_actual_cargo_artifacts_including_the_proxy_helper(self):
        self.run_fixture("source checkout")

    def test_accepts_literal_checkout_path(self):
        self.run_fixture("source [checkout]")

    def test_sharing_failure_does_not_leave_a_mixed_distribution(self):
        for name in ("zhub", "tg-ws-proxy"):
            with self.subTest(locked=name):
                self.run_fixture("source checkout", locked_exe=name)

    def test_incomplete_cargo_output_does_not_replace_an_existing_set(self):
        self.run_fixture("source checkout", omit_helper=True)


if __name__ == "__main__":
    unittest.main()

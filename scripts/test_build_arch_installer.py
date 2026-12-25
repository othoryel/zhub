"""Exercise the Windows builder on a generated source tree; never execute the Linux installer."""
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest

BUILD = Path(__file__).with_name("build-arch-installer.ps1")
POWERSHELL = shutil.which("pwsh") or shutil.which("powershell")
NOTICES = (
    "THIRD_PARTY_NOTICES.md",
    "assets/zapret2/licenses/Flowseal-LICENSE.txt",
    "assets/zapret2/licenses/Zapret2-LICENSE.txt",
)
REQUIRED = (
    "Cargo.toml", "Cargo.lock", "crates/zhub-core/src/combined.rs",
    "src-tauri/src/main.rs", "ui/dist/index.html", "ui/src/utils/routing.ts",
    "scripts/install-linux.sh", "scripts/uninstall-linux.sh", "scripts/install-arch-rust.sh",
    "packaging/linux/zhub-daemon.service", "packaging/linux/zhub-daemon.socket",
    "packaging/linux/zhub-sysusers.conf", "packaging/linux/zhub-tmpfiles.conf",
    "packaging/linux/io.github.othoryel.zhub.policy", "packaging/linux/zhub.desktop",
    "packaging/arch/PKGBUILD", "packaging/arch/zhub.install",
    "packaging/arch/.SRCINFO", "assets/zhub.svg", *NOTICES,
)


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "requires Windows tar.exe and PowerShell")
class TestArchSourcePackager(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="zhub-arch-wrapper-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "source [QA]"
        self.out = self.root.parent / "release [local].sh"
        for name in REQUIRED:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixture: " + name + "\r\n").encode())

    def build(self):
        return subprocess.run(
            [POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(BUILD),
             "-RepoRoot", str(self.root), "-OutFile", str(self.out)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding="utf-8", errors="replace", timeout=60, check=False,
        )

    def assert_good(self, run):
        self.assertEqual(run.returncode, 0, run.stdout)
        output = self.out.read_bytes()
        header, archive = output.split(b"\n__ZHUB_ARCHIVE_BELOW__\n", 1)
        file_digest = hashlib.sha256(output).hexdigest()
        archive_digest = hashlib.sha256(archive).hexdigest()
        self.assertNotEqual(file_digest, archive_digest)
        self.assertIn(f"Installer SHA-256: {file_digest}", run.stdout)
        self.assertIn(f"Embedded tar.gz SHA-256: {archive_digest}", run.stdout)
        self.assertIn(f'EXPECTED_SHA256="{archive_digest}"'.encode(), header)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for name in NOTICES:
                self.assertEqual(tar.extractfile("zhub/" + name).read(), (self.root / name).read_bytes())
            self.assertNotIn(b"\r", tar.extractfile("zhub/scripts/install-linux.sh").read())
        return output

    def test_hashes_licenses_and_successful_replacement(self):
        self.assert_good(self.build())
        (self.root / "THIRD_PARTY_NOTICES.md").write_bytes(b"changed notices\n")
        self.assert_good(self.build())

    def test_failed_build_preserves_old_output_and_leaves_no_new_one(self):
        old = b"previously verified artifact"
        self.out.write_bytes(old)
        for missing in ("Cargo.lock", *NOTICES):
            with self.subTest(missing=missing):
                path = self.root / missing
                original = path.read_bytes()
                path.unlink()
                try:
                    run = self.build()
                    self.assertNotEqual(run.returncode, 0, run.stdout)
                    self.assertNotIn("UnauthorizedAccess", run.stdout)
                    self.assertNotIn("Execution_Policies", run.stdout)
                    self.assertEqual(self.out.read_bytes(), old)
                    self.assertEqual(set(self.root.parent.iterdir()), {self.root, self.out})
                finally:
                    path.write_bytes(original)
        for empty in NOTICES:
            with self.subTest(empty=empty):
                path = self.root / empty
                original = path.read_bytes()
                path.write_bytes(b"")
                try:
                    self.assertNotEqual(self.build().returncode, 0)
                    self.assertEqual(self.out.read_bytes(), old)
                finally:
                    path.write_bytes(original)
        self.out.unlink()
        (self.root / "Cargo.lock").unlink()
        self.assertNotEqual(self.build().returncode, 0)
        self.assertEqual(set(self.root.parent.iterdir()), {self.root})


if __name__ == "__main__":
    unittest.main()

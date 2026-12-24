"""Exercise package() only, never pacman, the installer, systemd, or the real binaries."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
BASH = (next((str(p) for key in ("ProgramW6432", "ProgramFiles") if os.environ.get(key)
              for p in (Path(os.environ[key]) / "Git/bin/bash.exe",) if p.is_file()), None)
        if os.name == "nt" else shutil.which("bash"))
NOTICES = ("THIRD_PARTY_NOTICES.md", "assets/zapret2/licenses/Flowseal-LICENSE.txt",
           "assets/zapret2/licenses/Zapret2-LICENSE.txt")


@unittest.skipUnless(BASH, "requires Bash plus GNU install (Git Bash on Windows)")
class TestArchNotices(unittest.TestCase):
    def test_package_installs_real_source_notices(self):
        with tempfile.TemporaryDirectory(prefix="zhub package fixture ") as name:
            base = Path(name)
            source = base / "src/zhub-1.2.4"
            for rel in ("packaging/arch/PKGBUILD", "packaging/linux/zhub-daemon.socket",
                        "packaging/linux/zhub-daemon.service", "packaging/linux/zhub-sysusers.conf",
                        "packaging/linux/zhub-tmpfiles.conf", "packaging/linux/io.github.othoryel.zhub.policy",
                        "packaging/linux/zhub.desktop", "assets/zhub.svg", *NOTICES):
                dest = source / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / rel, dest)
            out = source / "target/release"
            out.mkdir(parents=True)
            for binary in ("zhub", "zhub-daemon", "tg-ws-proxy"):
                (out / binary).write_text("not executable", encoding="ascii")
            command = ('set -eu; srcdir="$(pwd)/src"; pkgdir="$(pwd)/pkg"; '
                       '. "$srcdir/zhub-1.2.4/packaging/arch/PKGBUILD"; package')
            def pack():
                return subprocess.run([BASH, "--noprofile", "--norc", "-c", command], cwd=base,
                                      capture_output=True, timeout=30, check=False)

            result = pack()
            self.assertEqual(result.returncode, 0, result.stderr)
            for rel in NOTICES:
                installed = base / "pkg/usr/share/licenses/zhub" / rel
                self.assertTrue(installed.is_file(), rel)
                self.assertEqual(installed.read_bytes(), (ROOT / rel).read_bytes())
            (source / NOTICES[-1]).unlink()
            # A missing declared release notice must not be silently skipped.
            self.assertNotEqual(pack().returncode, 0)


if __name__ == "__main__":
    unittest.main()

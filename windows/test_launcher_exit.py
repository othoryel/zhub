"""Check the Windows dev launcher without starting the real ZHub or touching services."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import time
import unittest


@unittest.skipUnless(os.name == "nt" and shutil.which("rustc"), "requires Windows and rustc")
class LauncherExit(unittest.TestCase):
    def test_service_returns_its_child_exit_code_from_either_location(self):
        launcher = Path(__file__).resolve().parents[1] / "run-windows.bat"
        with tempfile.TemporaryDirectory(prefix="zhub launcher test ") as temp:
            root = Path(temp) / "QA !ZHUB_TEST_LITERAL! & (profile)"
            root.mkdir()
            env = dict(os.environ, ZHUB_TEST_LITERAL="must-not-be-expanded")
            shutil.copyfile(launcher, root / launcher.name)
            src = root / "test_daemon.rs"
            src.write_text("fn main() { std::process::exit(37); }\n", encoding="ascii")
            stub = root / "stub.exe"
            subprocess.run(["rustc", src, "-o", stub], check=True)
            for relative in ("target/release", "dist"):
                with self.subTest(relative=relative):
                    dest = root / relative / "zhub-daemon.exe"
                    dest.parent.mkdir(parents=True)
                    shutil.copyfile(stub, dest)
                    try:
                        result = subprocess.run(
                            ["cmd.exe", "/d", "/v:on", "/c", "run-windows.bat", "--service"],
                            cwd=root, env=env, capture_output=True, timeout=10,
                        )
                        self.assertEqual(result.returncode, 37, result.stderr)
                    finally:
                        dest.unlink()

    def test_prefers_one_complete_build_and_preserves_partial_fallbacks(self):
        launcher = Path(__file__).resolve().parents[1] / "run-windows.bat"
        with tempfile.TemporaryDirectory(prefix="zhub launcher selection ") as tmp:
            root = Path(tmp) / "QA \u0416 [dir] !literal! & (set)"
            root.mkdir()
            shutil.copyfile(launcher, root / launcher.name)
            source = root / "marker.rs"
            source.write_text(
                '#![windows_subsystem="windows"]\nfn main() {'
                'std::fs::write(std::env::var_os("QA_LAUNCH_MARKER").unwrap(), env!("QA_ORIGIN")).unwrap();'
                'std::process::exit(if env!("QA_ORIGIN") == "dist" { 41 } else { 42 }); }\n',
                encoding="ascii",
            )
            stubs = {}
            dirs = {"dist": root / "dist", "target": root / "target/release"}
            for origin, directory in dirs.items():
                directory.mkdir(parents=True)
                stub = root / (origin + "-fixture.exe")
                subprocess.run(["rustc", str(source), "--crate-name", "fixture", "-o", str(stub)],
                               cwd=root, env=dict(os.environ, QA_ORIGIN=origin), check=True)
                stubs[origin] = stub
            names = ("zhub.exe", "tg-ws-proxy.exe")
            both = set(names)
            import time

            def retry_fs(fn, *args, **kwargs):
                for attempt in range(8):
                    try:
                        return fn(*args, **kwargs)
                    except PermissionError:
                        if attempt == 7:
                            raise
                        time.sleep(0.05)

            for dist_files, target_files, gui in [
                (both, both, "dist"),
                ({names[0]}, both, "target"),
                (both, {names[0]}, "dist"),
                ({names[0]}, {names[1]}, "dist"),
                ({names[1]}, {names[0]}, "target"),
                (set(), set(), None),
            ]:
                for location, files in [("dist", dist_files), ("target", target_files)]:
                    for name in names:
                        dst = dirs[location] / name
                        if name in files:
                            retry_fs(shutil.copyfile, stubs[location], dst)
                        else:
                            retry_fs(dst.unlink, missing_ok=True)
                for args, selected in [([], gui)]:
                    with self.subTest(dist=sorted(dist_files), target=sorted(target_files), args=args):
                        marker = root / "selected.txt"
                        marker.unlink(missing_ok=True)
                        run = subprocess.run(["cmd.exe", "/d", "/v:on", "/c", "run-windows.bat", *args],
                                             cwd=root, env=dict(os.environ, QA_LAUNCH_MARKER=str(marker)),
                                             capture_output=True, timeout=10)
                        if selected is None:
                            self.assertEqual(run.returncode, 1)
                            self.assertFalse(marker.exists())
                        else:
                            if args:
                                self.assertEqual(run.returncode, 41 if selected == "dist" else 42)
                            else:
                                self.assertEqual(run.returncode, 0)
                            for _ in range(100):
                                if marker.exists():
                                    break
                                time.sleep(0.02)
                            self.assertEqual(marker.read_text(encoding="ascii"), selected)


if __name__ == "__main__":
    unittest.main()
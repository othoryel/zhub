import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


PROJECT = Path(__file__).resolve().parents[1]
INSTALLER = PROJECT / "scripts" / "ensure-zapret-service.sh"


@unittest.skipIf(sys.platform == 'win32', 'Linux bash/systemd installer test')
class ZapretInstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bundle = self.root / "bundle"
        self.target = self.root / "opt" / "zapret"
        self.systemd = self.root / "etc" / "systemd" / "system"
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.log = self.root / "systemctl.log"
        self.unit_text = "[Service]\nExecStart=/opt/zapret/init.d/sysv/zapret start\n"
        self._make_fake_systemctl()

    def tearDown(self):
        self.temp.cleanup()

    def _make_fake_systemctl(self):
        fake = self.bin / "systemctl"
        fake.write_text(
            "#!/usr/bin/env bash\n"
            "printf '%s\\n' \"$*\" >> \"$SYSTEMCTL_LOG\"\n"
            "if [[ \"$1\" == cat ]]; then\n"
            "  [[ \"${SYSTEMCTL_HAS_UNIT:-}\" == 1 ]] || exit 1\n"
            "  printf '%s\\n' \"${SYSTEMCTL_UNIT_TEXT:-}\"\n"
            "fi\n"
            "exit 0\n"
        )
        fake.chmod(0o755)

    def _make_bundle(self):
        for relative in (
            "init.d/sysv/zapret",
            "init.d/systemd/zapret.service",
        ):
            path = self.bundle / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(self.unit_text if relative.endswith(".service") else "#!/bin/sh\nexit 0\n")
            path.chmod(0o755)
        (self.bundle / "config").write_text("bundled config\n")
        installer = self.bundle / "install_bin.sh"
        installer.write_text("#!/usr/bin/env bash\ntouch \"$ZAPRET_DIR/bin-selected\"\n")
        installer.chmod(0o755)

    def _run(self, *args, **extra_env):
        env = os.environ.copy()
        env.update(
            {
                "ZAPRET_BUNDLE": str(self.bundle),
                "ZAPRET_DIR": str(self.target),
                "SYSTEMD_DIR": str(self.systemd),
                "SYSTEMCTL_BIN": str(self.bin / "systemctl"),
                "SYSTEMCTL_LOG": str(self.log),
            }
        )
        env.update(extra_env)
        return subprocess.run([str(INSTALLER), *args], env=env, text=True, capture_output=True)

    def _calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []

    def test_fresh_install_copies_binaries_registers_and_starts_service(self):
        self._make_bundle()
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.target / "config").read_text(), "bundled config\n")
        self.assertTrue((self.target / "bin-selected").exists())
        self.assertEqual((self.systemd / "zapret.service").read_text(), self.unit_text)
        calls = self._calls()
        self.assertIn("daemon-reload", calls)
        self.assertIn("enable zapret.service", calls)
        self.assertIn("start zapret.service", calls)
        self.assertIn("is-active --quiet zapret.service", calls)

    def test_existing_install_keeps_config_and_does_not_restart(self):
        self.target.mkdir(parents=True)
        (self.target / "config").write_text("user config\n")
        zapret = self.target / "init.d" / "sysv" / "zapret"
        zapret.parent.mkdir(parents=True)
        zapret.write_text("#!/bin/sh\nexit 0\n")
        zapret.chmod(0o755)
        unit_path = self.systemd / "zapret.service"
        unit_path.parent.mkdir(parents=True)
        unit_path.write_text("user unit\n")

        result = self._run(SYSTEMCTL_HAS_UNIT="1", SYSTEMCTL_UNIT_TEXT=self.unit_text)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.target / "config").read_text(), "user config\n")
        self.assertEqual(unit_path.read_text(), "user unit\n")
        calls = self._calls()
        self.assertIn("enable zapret.service", calls)
        self.assertFalse(any(call.startswith("start ") for call in calls))

    def test_update_mode_does_not_start_fresh_service(self):
        self._make_bundle()
        result = self._run("--no-start")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self._calls()
        self.assertIn("enable zapret.service", calls)
        self.assertFalse(any(call.startswith("start ") for call in calls))
        self.assertTrue((self.target / ".zhub-install-incomplete").exists())

    def test_retries_interrupted_fresh_install(self):
        self._make_bundle()
        installer = self.bundle / "install_bin.sh"
        installer.write_text(
            "#!/usr/bin/env bash\n"
            "attempts=0\n"
            "[[ -f \"$ZAPRET_DIR/attempts\" ]] && read -r attempts < \"$ZAPRET_DIR/attempts\"\n"
            "attempts=$((attempts + 1))\n"
            "echo \"$attempts\" > \"$ZAPRET_DIR/attempts\"\n"
            "[[ $attempts -gt 1 ]] || exit 1\n"
        )
        installer.chmod(0o755)
        first = self._run()
        self.assertNotEqual(first.returncode, 0)
        self.assertTrue((self.target / ".zhub-install-incomplete").exists())

        second = self._run()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual((self.target / "attempts").read_text().strip(), "2")
        self.assertFalse((self.target / ".zhub-install-incomplete").exists())
        self.assertIn("start zapret.service", self._calls())

    def test_rejects_unrelated_existing_service(self):
        self.target.mkdir(parents=True)
        (self.target / "config").write_text("user config\n")
        zapret = self.target / "init.d" / "sysv" / "zapret"
        zapret.parent.mkdir(parents=True)
        zapret.write_text("#!/bin/sh\nexit 0\n")
        zapret.chmod(0o755)
        result = self._run(SYSTEMCTL_HAS_UNIT="1", SYSTEMCTL_UNIT_TEXT="ExecStart=/usr/bin/other\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("не использует /opt/zapret", result.stderr)
        self.assertFalse(any(call.startswith("enable ") for call in self._calls()))


if __name__ == "__main__":
    unittest.main()

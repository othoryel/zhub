import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / 'install-one-command.sh'


@unittest.skipIf(sys.platform == 'win32', 'Linux bash bootstrap installer test')
class BootstrapInstallerTests(unittest.TestCase):
    def test_bootstrap_fetches_archive_and_runs_installer(self):
        with tempfile.TemporaryDirectory(prefix='zhub-bootstrap-test-') as temporary:
            temp = Path(temporary)
            archive = temp / 'source.tar.gz'
            payload = temp / 'zhub-main' / 'install.sh'
            payload.parent.mkdir()
            payload.write_text('#!/usr/bin/env bash\nprintf "%s" "$*" > "$BOOTSTRAP_MARKER"\n')
            payload.chmod(0o755)
            with tarfile.open(archive, 'w:gz') as bundle:
                bundle.add(payload, arcname='zhub-main/install.sh')

            fake_bin = temp / 'bin'
            fake_bin.mkdir()
            (fake_bin / 'pacman').write_text('#!/usr/bin/env bash\nexit 0\n')
            (fake_bin / 'curl').write_text(
                '#!/usr/bin/env bash\n'
                'while (($#)); do\n'
                '  if [[ $1 == --output ]]; then cp "$BOOTSTRAP_ARCHIVE" "$2"; exit 0; fi\n'
                '  shift\n'
                'done\nexit 2\n'
            )
            (fake_bin / 'pacman').chmod(0o755)
            (fake_bin / 'curl').chmod(0o755)
            marker = temp / 'installer-args'
            environment = os.environ | {
                'PATH': f'{fake_bin}:{os.environ["PATH"]}',
                'BOOTSTRAP_ARCHIVE': str(archive),
                'BOOTSTRAP_MARKER': str(marker),
            }
            result = subprocess.run(
                ['bash', str(BOOTSTRAP), '--no-start'],
                env=environment,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(marker.read_text(), '--no-start')


if __name__ == '__main__':
    unittest.main()

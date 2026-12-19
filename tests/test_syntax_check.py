import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / 'scripts' / 'check-python-syntax.py'


class PythonSyntaxCheckTests(unittest.TestCase):
    def test_checker_compiles_sources_without_creating_bytecode(self):
        with tempfile.TemporaryDirectory(prefix='zhub-syntax-check-') as temporary:
            source = Path(temporary) / 'package'
            nested = source / 'nested'
            nested.mkdir(parents=True)
            (source / 'app.py').write_text('value = 42\n')
            (nested / 'module.py').write_text('def greet(name):\n    return name\n')

            result = subprocess.run(
                [sys.executable, str(CHECKER), str(source)],
                capture_output=True, text=True, timeout=10,
            )

            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(source.rglob('__pycache__')), [])

    def test_checker_rejects_invalid_python(self):
        with tempfile.TemporaryDirectory(prefix='zhub-syntax-invalid-') as temporary:
            source = Path(temporary)
            (source / 'broken.py').write_text('def broken(:\n    pass\n')

            result = subprocess.run(
                [sys.executable, str(CHECKER), str(source)],
                capture_output=True, text=True, timeout=10,
            )

            self.assertNotEqual(result.returncode, 0)

    def test_updater_uses_the_nonwriting_syntax_checker(self):
        updater = (ROOT / 'update.sh').read_text(encoding='utf-8')

        self.assertIn('python3 scripts/check-python-syntax.py zapret_hub', updater)
        self.assertNotIn('python3 -m compileall', updater)
        self.assertIn("get('api_version', 0)>=8", updater)
        self.assertIn('iputils', updater)
        installer = (ROOT / 'install.sh').read_text(encoding='utf-8')
        self.assertIn('iputils', installer)


if __name__ == '__main__':
    unittest.main()

"""Run with: python scripts/test_release_checksums.py"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("release_checksums.py")
TAG = "v1.2.2"
FIXTURES = {
    "ZHub-1.2.2-Linux-x86_64.tar.gz": (b"a", "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"),
    "ZHub-1.2.2-Portable-x64.zip": (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    "ZHub-1.2.2-Setup-x64.exe": (b"hello", "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"),
}
LINES = [f"{digest}  {name}\n".encode() for name, (_, digest) in FIXTURES.items()]


class ReleaseChecksums(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.assets = self.root / "assets"
        self.assets.mkdir()
        self.manifest = self.assets / "SHA256SUMS.txt"
        self.metadata = self.root / "release.json"
        for name, (payload, _) in FIXTURES.items():
            (self.assets / name).write_bytes(payload)

    def cli(self, tag=TAG, *args):
        return subprocess.run([sys.executable, str(SCRIPT), tag, str(self.assets), *args],
                              capture_output=True, text=True)

    def assert_rejected(self, result, word):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(word.lower(), result.stderr.lower(), result.stderr)

    def metadata_rows(self):
        return [{"name": name, "digest": "sha256:" + digest,
                 "size": len(payload), "state": "uploaded"}
                for name, (payload, digest) in FIXTURES.items()]

    def with_metadata(self, rows):
        self.metadata.write_text(json.dumps({"tag_name": TAG, "assets": rows}))
        return self.cli(TAG, "--github-release", str(self.metadata))

    def test_hashes_actual_bytes_in_stable_order_with_github_metadata(self):
        result = self.with_metadata(self.metadata_rows())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.manifest.read_bytes(), b"".join(LINES))

    def test_archived_v1_0_installer_name(self):
        for name in FIXTURES:
            (self.assets / name).rename(self.assets / name.replace("1.2.2", "1.0").replace(".tar.gz", ".sh"))
        result = self.cli("v1.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"ZHub-1.0-Linux-x86_64.sh\n", self.manifest.read_bytes())

    def test_existing_crlf_and_different_order_untouched(self):
        original = b"".join(reversed(LINES)).replace(b"\n", b"\r\n")
        self.manifest.write_bytes(original)
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.manifest.read_bytes(), original)

    def test_existing_wrong_or_duplicate_entry_never_replaced(self):
        for original in (b"".join(LINES[1:]), b"".join(LINES + [LINES[0]]),
                         b"".join(LINES).replace(b"ca978112", b"deadbeef")):
            with self.subTest(original=original):
                self.manifest.write_bytes(original)
                self.assert_rejected(self.cli(), "manifest")
                self.assertEqual(self.manifest.read_bytes(), original)

    def test_incomplete_or_unexpected_package_set_rejected(self):
        extra = self.assets / "unexpected.tar.gz"
        extra.write_bytes(b"unexpected")
        self.assert_rejected(self.cli(), "asset")
        extra.unlink()
        (self.assets / next(iter(FIXTURES))).unlink()
        self.assert_rejected(self.cli(), "asset")
        self.assertFalse(self.manifest.exists())

    def test_untrusted_or_unfinished_remote_assets_do_not_generate_manifest(self):
        for field, value in (("digest", "sha256:" + "0" * 64), ("size", 0), ("state", "starter")):
            with self.subTest(field=field):
                rows = self.metadata_rows()
                rows[0][field] = value
                self.assert_rejected(self.with_metadata(rows), "asset")
                self.assertFalse(self.manifest.exists())

    def test_remote_manifest_cannot_be_silently_regenerated(self):
        rows = self.metadata_rows() + [{"name": "SHA256SUMS.txt", "state": "uploaded",
                                       "size": 0, "digest": "sha256:" + "0" * 64}]
        self.assert_rejected(self.with_metadata(rows), "asset")
        self.assertFalse(self.manifest.exists())

    def test_remote_missing_or_extra_name_rejected(self):
        rows = self.metadata_rows()
        for bad in (rows[:-1], rows + [{**rows[0], "name": "unexpected.zip"}], rows + [rows[0]]):
            self.assert_rejected(self.with_metadata(bad), "asset")
            self.assertFalse(self.manifest.exists())

    def test_verify_only_never_creates_a_missing_manifest(self):
        result = self.cli(TAG, "--verify-only")
        self.assert_rejected(result, "manifest")
        self.assertFalse(self.manifest.exists())

    def test_verify_only_checks_manifest_was_actually_uploaded(self):
        self.manifest.write_bytes(b"".join(LINES))
        self.metadata.write_text(json.dumps({"tag_name": TAG, "assets": self.metadata_rows()}))
        result = self.cli(TAG, "--verify-only", "--github-release", str(self.metadata))
        self.assert_rejected(result, "manifest")

    def test_verify_only_accepts_a_valid_manifest(self):
        self.manifest.write_bytes(b"".join(LINES))
        result = self.cli(TAG, "--verify-only")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_rejects_non_release_tags(self):
        self.assert_rejected(self.cli("../main"), "tag")
        self.assertFalse(self.manifest.exists())


if __name__ == "__main__":
    unittest.main()

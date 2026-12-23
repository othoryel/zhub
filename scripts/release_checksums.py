#!/usr/bin/env python3
"""Create or verify SHA256SUMS.txt for a final ZHub release staging directory."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path


MANIFEST = "SHA256SUMS.txt"


def package_names(tag):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+(?:\.[0-9]+)?", tag):
        raise ValueError(f"Invalid stable release tag: {tag!r}")
    prefix = f"ZHub-{tag[1:]}-"
    linux = "Linux-x86_64.sh" if tag == "v1.0" else "Linux-x86_64.tar.gz"
    return {prefix + suffix for suffix in (linux, "Portable-x64.zip", "Setup-x64.exe")}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_github(tag, directory, hashes, metadata, verify_only):
    release = json.loads(metadata.read_text(encoding="utf-8-sig"))
    if release["tag_name"] != tag:
        raise ValueError("GitHub release tag does not match the requested tag")
    assets = release["assets"]
    names = {asset["name"] for asset in assets}
    if verify_only and MANIFEST not in names:
        raise ValueError("Manifest is missing on GitHub")
    if names - {MANIFEST} != hashes.keys() or len(names) != len(assets):
        raise ValueError("GitHub asset list is incomplete, unexpected or duplicated")
    for item in assets:
        name = item["name"]
        path = directory / name
        if not path.is_file() or path.is_symlink() or item["state"] != "uploaded":
            raise ValueError(f"Missing or incomplete asset: {name}")
        digest = hashes[name] if name != MANIFEST else sha256(path)
        if item.get("digest") != "sha256:" + digest or item["size"] != path.stat().st_size:
            raise ValueError(f"GitHub asset digest or size mismatch: {name}")


def generate(tag, directory, metadata=None, verify_only=False):
    names = package_names(tag)
    entries = {p.name: p for p in directory.iterdir()}
    if verify_only and MANIFEST not in entries:
        raise ValueError("Manifest is missing from the release directory")
    if entries.keys() - {MANIFEST} != names:
        raise ValueError(f"Expected exactly these release assets: {', '.join(sorted(names))}")
    for path in entries.values():
        if path.is_symlink() or not path.is_file() or not path.stat().st_size:
            raise ValueError(f"Not a nonempty regular release asset: {path.name}")
    hashes = {name: sha256(entries[name]) for name in sorted(names)}
    if metadata is not None:
        verify_github(tag, directory, hashes, metadata, verify_only)
    manifest = directory / MANIFEST
    lines = [f"{digest}  {name}" for name, digest in hashes.items()]
    if MANIFEST in entries:
        # Historically order and Windows line endings varied. Preserve correct originals.
        if manifest.stat().st_size > 16384 or sorted(manifest.read_text(encoding="ascii").splitlines()) != sorted(lines):
            raise ValueError("Existing manifest does not describe the final assets; refusing to replace it")
        return "Verified"
    with manifest.open("x", encoding="ascii", newline="\n") as out:
        out.write("\n".join(lines) + "\n")
    return "Created"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="stable release tag, e.g. v1.2.2")
    parser.add_argument("directory", type=Path, help="directory containing only the finished release assets")
    parser.add_argument("--github-release", type=Path, help="optional release JSON from the GitHub REST API")
    parser.add_argument("--verify-only", action="store_true", help="require an existing manifest locally and on GitHub (if supplied)")
    args = parser.parse_args()
    try:
        result = generate(args.tag, args.directory, args.github_release, args.verify_only)
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"Checksum verification failed: {error}", file=sys.stderr)
        return 1
    print(f"{result} {args.directory / MANIFEST} for {args.tag}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

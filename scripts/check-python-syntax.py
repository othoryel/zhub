#!/usr/bin/env python3
"""Compile Python sources in memory without writing __pycache__ files."""
import sys
from pathlib import Path


def main():
    if len(sys.argv) != 2:
        raise SystemExit('Usage: check-python-syntax.py DIRECTORY')
    source_root = Path(sys.argv[1])
    sources = sorted(source_root.rglob('*.py'))
    if not sources:
        raise SystemExit(f'No Python files found under {source_root}')
    for source in sources:
        compile(source.read_bytes(), str(source), 'exec')


if __name__ == '__main__':
    main()

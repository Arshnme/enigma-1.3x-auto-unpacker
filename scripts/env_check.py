#!/usr/bin/env python3
"""Check Python version, required packages, target file, and stub recognition."""
from __future__ import annotations

import argparse
import importlib.metadata
import platform
import sys

from common import resolve_target, sha256_file
from enigma_stub import StubError, discover_layout

REQUIRED = {"pefile": "pefile", "capstone": "capstone", "unicorn": "unicorn"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="protected executable")
    args = ap.parse_args()

    print("=" * 66)
    print("ENVIRONMENT CHECK - Enigma 1.31 unpack toolkit")
    print("=" * 66)
    print(f"Python : {sys.version.split()[0]} ({platform.platform()})")
    if sys.version_info < (3, 10):
        print("[!] Python 3.10+ is required.")
        return 1

    missing = []
    for mod, dist in REQUIRED.items():
        try:
            __import__(mod)
            try:
                ver = importlib.metadata.version(dist)
            except importlib.metadata.PackageNotFoundError:
                ver = "(unknown)"
            print(f"[ok] {mod:<8} {ver}")
        except Exception as exc:
            print(f"[!!] {mod:<8} MISSING ({exc})")
            missing.append(dist)

    try:
        target = resolve_target(args.target)
        data = target.read_bytes()
        print(f"[ok] target : {target}")
        print(f"     size   : {len(data):,} bytes")
        print(f"     sha256 : {sha256_file(target)}")
        try:
            layout = discover_layout(data)
            print(f"[ok] stub   : classic Enigma 1.31 template recognized "
                  f"(EP RVA {layout['outer_entry_rva']:#x}, "
                  f"BLOB RVA {layout['blob_rva']:#x})")
        except StubError as exc:
            print(f"[i] stub   : not auto-recognized ({exc})")
    except FileNotFoundError as exc:
        print(f"[!!] target : {exc}")
        missing.append("target exe")

    print()
    if missing:
        print("NOT READY.")
        print("  Install packages: python -m pip install -r requirements.txt")
        return 1
    print("READY.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

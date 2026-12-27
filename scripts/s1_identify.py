#!/usr/bin/env python3
"""STEP 1 - identify and fingerprint a PE file with pefile.

Usage: python s1_identify.py ["path\\to\\protected.exe"]
"""
from __future__ import annotations

import argparse
import hashlib

import pefile

from common import pe_info, pe_sections, resolve_target
from enigma_stub import StubError, describe_layout, discover_layout


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="protected executable")
    args = ap.parse_args()
    try:
        path = resolve_target(args.target)
    except FileNotFoundError as exc:
        print(exc)
        return 1

    data = path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    info = pe_info(data)
    pe = pefile.PE(data=data, fast_load=True)
    pe.parse_data_directories()

    print("file    :", path)
    print("size    :", f"{len(data):,}")
    print("sha256  :", sha)
    print("machine :", hex(info["machine"]), "(0x14c = 32-bit x86)")
    print("base    :", hex(info["image_base"]))
    print("EP      :", hex(info["entry_rva"]))
    print("sizeimg :", hex(info["size_of_image"]))
    print("hdr size:", hex(info["size_of_headers"]))
    print("dllchars:", hex(info["dll_chars"]))

    print("\nsections (RVA space):")
    for s in pe_sections(data):
        print(f"  [{s['index']}] {s['name']:10} VA={s['va']:#010x} VSZ={s['vsz']:#010x} "
              f"RAW={s['raw']:#010x} RSZ={s['rsz']:#010x} chars={s['chars']:#010x}")

    print("\nimports:")
    try:
        total = 0
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            n = len(entry.imports)
            total += n
            print(f"  {entry.dll.decode('latin1', 'replace'):24} {n:3d} functions")
        print(f"  total: {len(pe.DIRECTORY_ENTRY_IMPORT)} DLLs / {total} functions")
    except AttributeError:
        print("  (no import directory)")

    print("\nauto-discovery:")
    try:
        layout = discover_layout(data)
        for line in describe_layout(layout):
            print("  " + line)
    except StubError as exc:
        print(f"  not recognized: {exc}")

    print("\nReading guide:")
    print("  * EP inside the last section + RWX sections + tiny imports -> packed.")
    print("  * A section with large VirtualSize and smaller RawSize is a likely")
    print("    unpack destination.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

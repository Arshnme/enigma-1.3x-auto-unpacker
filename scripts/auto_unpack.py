#!/usr/bin/env python3
"""Automatic static extractor for the classic Enigma Protector 1.31 stub.

Usage:
    python auto_unpack.py ["path\\to\\protected.exe"] [--out-dir DIR] [--emulate]

What it does:
  * reads the PE and locates the stub's bootstrap loops by signature;
  * discovers the per-file stage addresses, lengths, XOR keys, BLOB location,
    and payload destination automatically (no hard-coded build fingerprints);
  * extracts and verifies the 32-bit payload image stage by stage.

What it does not do:
  * it does not resolve the payload IAT (runtime stage 4);
  * it does not make the payload standalone-runnable;
  * it does not match arbitrary Enigma versions or virtualized loaders.
"""
from __future__ import annotations

import argparse
import struct
from pathlib import Path

from common import DEFAULT_OUT_DIR, resolve_target
from emulate_verify import verify_bytes
from enigma_stub import (StubError, describe_layout, discover_layout,
                         extract_payload, write_outputs)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="protected executable")
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    ap.add_argument("--emulate", action="store_true",
                    help="also verify the extraction with Unicorn emulation")
    args = ap.parse_args()

    try:
        target = resolve_target(args.target)
    except FileNotFoundError as exc:
        print(exc)
        return 1

    buf = target.read_bytes()
    print("=" * 68)
    print("ENIGMA 1.31 AUTO UNPACKER - static payload extraction")
    print("=" * 68)
    print(f"target : {target}")
    print(f"size   : {len(buf):,} bytes")

    try:
        layout = discover_layout(buf)
    except StubError as exc:
        print(f"\n[UNSUPPORTED] {exc}")
        print("Use the manual workflow in how-to-unpack-enigma.md for other "
              "Enigma versions/templates.")
        return 2
    except (ValueError, struct.error, IndexError) as exc:
        print(f"\n[UNSUPPORTED] invalid or unreadable PE file: {exc}")
        return 2

    print("\nDiscovered stub layout:")
    for line in describe_layout(layout):
        print("  " + line)

    try:
        result = extract_payload(buf, layout)
    except (StubError, ValueError, IndexError, struct.error) as exc:
        print(f"\n[FAIL] static extraction failed: {exc}")
        return 1

    print("\nStatic stages:")
    print(f"  stage 1 code    : sha256 {result['stage1_code_sha256']}")
    print(f"  stage 2a blob   : sha256 {result['blob_decrypted_sha256']}")
    print(f"  stage 2b depack : {result['payload_size']:,} bytes  "
          f"sha256 {result['payload_unrelocated_sha256']}")
    print(f"  stage 2c fixups : {result['fix_stats']}  "
          f"sha256 {result['payload_fixed_sha256']}")
    print(f"  stage 3 relocs  : {result['reloc_stats']}, delta {result['delta']:#x}  "
          f"sha256 {result['payload_relocated_sha256']}")

    report = write_outputs(result, Path(args.out_dir))
    pinfo = report["payload"]
    print("\nPayload:")
    print(f"  image base      : {pinfo['image_base']:#x}")
    print(f"  entry RVA       : {pinfo['entry_rva']:#x}")
    print(f"  load base       : {pinfo['load_base']:#x}")
    print(f"  entry VA        : {pinfo['entry_va_when_loaded']:#x}")
    print(f"  sections        : {pinfo['sections']}")
    print("  IAT             : NOT resolved (stage 4 is runtime-only)")
    print("  standalone exe  : NO (mapped memory image)")
    print(f"\noutputs written to: {Path(args.out_dir)}")

    if args.emulate:
        print()
        if not verify_bytes(buf, layout, result):
            print("\n[FAIL] Unicorn verification failed")
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

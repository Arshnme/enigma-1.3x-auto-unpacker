#!/usr/bin/env python3
"""STEP 2b - inspect XOR keys hidden as mov/push immediates.

Three snapshots of the mapped image are scanned:
  A. plaintext region before stage 1
  B. stage-1 block decrypted (stage-2 code + stage-3 bootstrap)
  C. stage-3 block decrypted (relocation code + stage-4 bootstrap)

Usage: python s2_find_xor.py ["path\\to\\protected.exe"]
"""
from __future__ import annotations

import argparse

from common import load_image, pe_info, resolve_target, u32
from enigma_stub import (StubError, decrypt_stage1_code, discover_layout,
                         xor_bytes_inplace)

MOV_REG = {0xB8: "eax", 0xB9: "ecx", 0xBA: "edx", 0xBB: "ebx",
           0xBC: "esp", 0xBD: "ebp", 0xBE: "esi", 0xBF: "edi", 0x68: "push"}


def hunt(block: bytes, base_rva: int, labels: dict, limit: int = 25) -> None:
    shown = 0
    i = 0
    while i < len(block) - 5 and shown < limit:
        op = block[i]
        if op in MOV_REG:
            imm = u32(block, i + 1)
            if imm > 0x10000 or imm in labels:
                tag = f"   <== {labels[imm]}" if imm in labels else ""
                print(f"  {base_rva + i:#010x}: {MOV_REG[op]:<5} {imm:#010x}  "
                      f"bytes {block[i:i + 5].hex(' ')}{tag}")
                shown += 1
        i += 1


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="protected executable")
    args = ap.parse_args()
    try:
        path = resolve_target(args.target)
    except FileNotFoundError as exc:
        print(exc)
        return 1

    buf = path.read_bytes()
    img = load_image(buf, include_headers=True)
    info = pe_info(buf)
    ep = info["entry_rva"]
    try:
        layout = discover_layout(buf)
    except StubError as exc:
        print(f"[UNSUPPORTED] {exc}")
        return 2

    labels = {
        layout["stage1"]["key_imm"]: "stage-1 XOR immediate (low byte is the key)",
        layout["stage3"]["key_imm"]: "stage-3 XOR immediate (low byte is the key)",
        layout["stage4"]["key_imm"]: "stage-4 XOR immediate (low byte is the key)",
        layout["blob_key"]: "BLOB dword XOR key",
        layout["blob_rva"]: "BLOB RVA",
        layout["blob_length"]: "BLOB length in bytes",
        ep: "outer Entry Point RVA",
        layout["dest_rva"]: "payload destination RVA",
    }
    s1, s3, s4 = layout["stage1"], layout["stage3"], layout["stage4"]

    print(f"=== A) plaintext before stage 1 [{ep:#x}, {s1['region_rva']:#x}) ===")
    hunt(bytes(img[ep:s1["region_rva"]]), ep, labels)

    view = bytearray(img)
    code1 = decrypt_stage1_code(img, layout)
    view[s1["region_rva"]:s1["region_rva"] + s1["length"]] = code1
    print(f"\n=== B) stage-1 decrypted code + stage-3 bootstrap "
          f"[{s1['code_start_rva']:#x}, {s3['region_rva']:#x}) ===")
    hunt(bytes(view[s1["code_start_rva"]:s3["region_rva"]]),
         s1["code_start_rva"], labels)

    view3 = bytearray(view)
    x3 = bytearray(view3[s3["region_rva"]:s3["region_rva"] + s3["length"]])
    xor_bytes_inplace(x3, s3["key"])
    view3[s3["region_rva"]:s3["region_rva"] + s3["length"]] = x3
    print(f"\n=== C) stage-3 decrypted code + stage-4 bootstrap "
          f"[{s3['code_start_rva']:#x}, {s4['region_rva']:#x}) ===")
    hunt(bytes(view3[s3["code_start_rva"]:s4["region_rva"]]),
         s3["code_start_rva"], labels)

    print("\nDiscovered keys:")
    print(f"  stage 1: RVA {s1['region_rva']:#x} len {s1['length']} key {s1['key']:#x}")
    print(f"  BLOB   : RVA {layout['blob_rva']:#x} len {layout['blob_length']} "
          f"dword key {layout['blob_key']:#010x}")
    print(f"  stage 3: RVA {s3['region_rva']:#x} len {s3['length']:#x} key {s3['key']:#x}")
    print(f"  stage 4: RVA {s4['region_rva']:#x} len {s4['length']:#x} key {s4['key']:#x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

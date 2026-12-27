#!/usr/bin/env python3
"""STEP 2 - map the PE to RVA space and disassemble the Entry Point.

The EP usually starts with a short jmp over embedded junk. This script
follows those jumps, then (when auto-discovery succeeds) decrypts stage 1
and disassembles the readable stage-2 code block.

Usage: python s2_disasm.py ["path\\to\\protected.exe"]
Requires: pip install capstone
"""
from __future__ import annotations

import argparse

from capstone import CS_ARCH_X86, CS_MODE_32, Cs

from common import load_image, pe_info, resolve_target
from enigma_stub import (StubError, decrypt_stage1_code, discover_layout)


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
    ep = pe_info(buf)["entry_rva"]
    md = Cs(CS_ARCH_X86, CS_MODE_32)

    print(f"--- linear disassembly at EP RVA {ep:#x} (first bytes) ---")
    for n, ins in enumerate(md.disasm(bytes(img[ep:ep + 0x40]), ep)):
        print(f"{ins.address:#010x}: {ins.bytes.hex():<18} {ins.mnemonic:<8} {ins.op_str}")
        if n >= 7:
            break

    print(f"\n--- true path from EP RVA {ep:#x} (following direct jumps) ---")
    cur, visited, shown = ep, set(), 0
    while cur not in visited and shown < 45 and cur < len(img):
        visited.add(cur)
        jumped = None
        for ins in md.disasm(bytes(img[cur:min(len(img), cur + 0x100)]), cur):
            print(f"{ins.address:#010x}: {ins.bytes.hex():<18} {ins.mnemonic:<8} {ins.op_str}")
            shown += 1
            if ins.mnemonic == "jmp" and ins.op_str.startswith("0x"):
                target = int(ins.op_str, 16)
                if target > cur and target < len(img):
                    jumped = target
                break
            if ins.mnemonic in ("ret", "retf"):
                break
        if jumped is None:
            break
        cur = jumped

    print("\n--- stage-1 decrypted code (auto-discovered) ---")
    try:
        layout = discover_layout(buf)
        s1 = layout["stage1"]
        code = decrypt_stage1_code(img, layout)
        print(f"stage1 region RVA {s1['region_rva']:#x} len {s1['length']:#x} "
              f"key {s1['key']:#x}; code starts at {s1['code_start_rva']:#x}")
        offset = s1["code_start_rva"] - s1["region_rva"]
        n = 0
        for ins in md.disasm(bytes(code[offset:offset + 0x140]),
                             s1["code_start_rva"]):
            print(f"{ins.address:#010x}: {ins.bytes.hex():<18} {ins.mnemonic:<8} {ins.op_str}")
            n += 1
            if n >= 55:
                break
    except StubError as exc:
        print(f"auto-discovery did not match: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

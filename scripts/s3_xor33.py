#!/usr/bin/env python3
"""STEP 3 - decrypt the stage-1 code block discovered by signature.

Usage: python s3_xor33.py ["path\\to\\protected.exe"] [--out-dir DIR]
"""
from __future__ import annotations

import argparse
from pathlib import Path

from common import DEFAULT_OUT_DIR, load_image, resolve_target
from enigma_stub import (StubError, decrypt_stage1_code, discover_layout,
                         describe_layout)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="protected executable")
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    args = ap.parse_args()
    try:
        path = resolve_target(args.target)
    except FileNotFoundError as exc:
        print(exc)
        return 1

    buf = path.read_bytes()
    try:
        layout = discover_layout(buf)
    except StubError as exc:
        print(f"[UNSUPPORTED] {exc}")
        return 2

    print("\n".join(describe_layout(layout)))
    outdir = Path(args.out_dir)
    outdir.mkdir(parents=True, exist_ok=True)

    img = load_image(buf, include_headers=True)
    code = decrypt_stage1_code(img, layout)
    s1 = layout["stage1"]
    out = outdir / "stage1_code.bin"
    out.write_bytes(code)
    print(f"\nstage-1 block decrypted -> {out} ({len(code)} bytes)")

    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, Cs
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        offset = s1["code_start_rva"] - s1["region_rva"]
        lines = []
        for n, ins in enumerate(md.disasm(bytes(code[offset:]), s1["code_start_rva"])):
            lines.append(f"{ins.address:#010x}: {ins.bytes.hex():<18} "
                         f"{ins.mnemonic:<8} {ins.op_str}")
            if n >= 120:
                break
        asm = outdir / "stage1_code.asm.txt"
        asm.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"disassembly (from code start {s1['code_start_rva']:#x}) -> {asm}")
    except ImportError:
        print("[i] capstone not installed; skipping disassembly dump")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

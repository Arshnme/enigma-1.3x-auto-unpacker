#!/usr/bin/env python3
"""Ground-truth verification by executing the ORIGINAL stub in Unicorn.

No Windows process is created. The PE is mapped into emulated RVA space and
execution starts at the real Entry Point. It runs until two checkpoints:

  stage3.code_start_rva : after stage 1, stage 2a/2b/2c, and stage-3 code
                          decryption. Payload should equal payload_fixed.
  stage4.code_start_rva : after stage 3 relocations and stage-4 decryption.
                          Payload should equal payload_relocated.

Execution stops before the first import-resolver instruction, because stage 4
calls GetModuleHandleA / LoadLibraryA / GetProcAddress from the live process.

Usage: python emulate_verify.py ["path\\to\\protected.exe"] [--out-dir DIR]
Requires: pip install unicorn
"""
from __future__ import annotations

import argparse
import hashlib
import struct
import time

from unicorn import UC_ARCH_X86, UC_MODE_32, UC_PROT_ALL, Uc
from unicorn.x86_const import UC_X86_REG_EIP, UC_X86_REG_ESP

from common import load_image, pe_info, resolve_target
from enigma_stub import StubError, discover_layout, extract_payload


def verify_bytes(buf: bytes, layout: dict, result: dict | None = None,
                 verbose: bool = True) -> bool:
    if result is None:
        result = extract_payload(buf, layout)
    info = pe_info(buf)
    base = info["image_base"]
    ep = info["entry_rva"]
    size = (info["size_of_image"] + 0xFFF) & ~0xFFF

    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    uc.mem_map(base, size, UC_PROT_ALL)
    uc.mem_write(base, bytes(load_image(buf, include_headers=True)))

    stack_base, stack_size = 0x00100000, 0x00200000
    uc.mem_map(stack_base, stack_size, UC_PROT_ALL)
    uc.reg_write(UC_X86_REG_ESP, stack_base + stack_size - 0x1000)

    dest_rva = layout["dest_rva"]
    length = result["payload_size"]
    checkpoints = [
        (layout["stage3"]["code_start_rva"],
         "after stage 1/2 (unrelocated payload)", result["payload_fixed_sha256"]),
        (layout["stage4"]["code_start_rva"],
         "after stage 3 (relocated payload)", result["payload_relocated_sha256"]),
    ]

    if verbose:
        print(f"emulating stub at VA {base + ep:#x} (RVA {ep:#x}) ...")
    cur = base + ep
    started = time.time()
    all_ok = True
    for rva, label, expected in checkpoints:
        until = base + rva
        t0 = time.time()
        uc.emu_start(cur, until, count=400_000_000)
        eip = uc.reg_read(UC_X86_REG_EIP)
        if eip != until:
            if verbose:
                print(f"[FAIL] emulation stopped at RVA {eip - base:#x}, "
                      f"expected checkpoint {rva:#x}")
            return False
        data = bytes(uc.mem_read(base + dest_rva, length))
        got = hashlib.sha256(data).hexdigest()
        ok = got == expected
        all_ok &= ok
        if verbose:
            print(f"[{'PASS' if ok else 'FAIL'}] {label:<38} "
                  f"{time.time() - t0:5.2f}s  sha256 {got}")
            if not ok:
                print(f"       expected: {expected}")
        cur = until
    if verbose:
        print(f"emulation total: {time.time() - started:.2f}s")
        if all_ok:
            print("VERDICT: Unicorn ground truth == Python static extractor")
    return all_ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="protected executable")
    args = ap.parse_args()
    try:
        target = resolve_target(args.target)
    except FileNotFoundError as exc:
        print(exc)
        return 1
    buf = target.read_bytes()
    try:
        layout = discover_layout(buf)
        result = extract_payload(buf, layout)
    except StubError as exc:
        print(f"[UNSUPPORTED] {exc}")
        return 2
    except (ValueError, struct.error, IndexError) as exc:
        print(f"[UNSUPPORTED] invalid or unreadable PE file: {exc}")
        return 2
    return 0 if verify_bytes(buf, layout, result) else 1


if __name__ == "__main__":
    raise SystemExit(main())

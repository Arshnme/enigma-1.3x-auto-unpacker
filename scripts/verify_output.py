#!/usr/bin/env python3
"""Check the files written by auto_unpack.py.

Verifies report/file consistency, payload PE metadata, imported DLL/function
counts, relocation entries, unresolved IAT slots, and the fact that the output
is a mapped memory image rather than a standalone executable.

Usage: python verify_output.py ["path\\to\\protected.exe"] [--out-dir DIR]
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

import pefile

from common import (DEFAULT_OUT_DIR, pe_sections, resolve_target, sha256_file,
                    u16, u32)


def check(label: str, ok: bool, detail: str, results: list[tuple[str, bool, str]]) -> None:
    results.append((label, ok, detail))
    print(f"  [{'PASS' if ok else 'FAIL'}] {label:<30} {detail}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="protected executable")
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR))
    args = ap.parse_args()
    try:
        target = resolve_target(args.target)
    except FileNotFoundError as exc:
        print(exc)
        return 1

    outdir = Path(args.out_dir)
    report_path = outdir / "unpack_report.json"
    unreloc_path = outdir / "payload_unrelocated.bin"
    reloc_path = outdir / "payload_relocated.bin"
    missing = [p.name for p in (report_path, unreloc_path, reloc_path) if not p.is_file()]
    if missing:
        print("[!] missing outputs:", ", ".join(missing))
        print("    Run auto_unpack.py first.")
        return 1

    report = json.loads(report_path.read_text(encoding="utf-8"))
    unreloc = unreloc_path.read_bytes()
    reloc = reloc_path.read_bytes()
    results: list[tuple[str, bool, str]] = []

    print("=" * 72)
    print("VERIFY AUTO-UNPACK OUTPUTS")
    print("=" * 72)

    target_sha = sha256_file(target)
    check("target sha256 matches report", target_sha == report["target_sha256"],
          target_sha[:24] + "...", results)
    check("target size matches report", target.stat().st_size == report["target_size"],
          f"{target.stat().st_size:,} bytes", results)

    u_sha = hashlib.sha256(unreloc).hexdigest()
    r_sha = hashlib.sha256(reloc).hexdigest()
    p_size = report["payload_size"]
    check("unrelocated size", len(unreloc) == p_size, f"{len(unreloc):,} bytes", results)
    check("relocated size", len(reloc) == p_size, f"{len(reloc):,} bytes", results)
    check("unrelocated sha256", u_sha == report["payload_unrelocated_sha256"],
          u_sha[:24] + "...", results)
    check("relocated sha256", r_sha == report["payload_relocated_sha256"],
          r_sha[:24] + "...", results)

    # The fix-up pass transforms PE directories into their final form, so parse
    # the fully processed image.
    pe = pefile.PE(data=reloc, fast_load=True)
    pe.parse_data_directories()
    oh = pe.OPTIONAL_HEADER
    lf = u32(reloc, 0x3C)
    check("payload MZ/PE", reloc[:2] == b"MZ" and reloc[lf:lf + 4] == b"PE\x00\x00",
          "valid PE32 header", results)
    check("payload entry RVA", oh.AddressOfEntryPoint == report["payload"]["entry_rva"],
          f"{oh.AddressOfEntryPoint:#x}", results)
    check("payload ImageBase", oh.ImageBase == report["payload"]["image_base"],
          f"{oh.ImageBase:#x}", results)
    check("payload SizeOfImage", oh.SizeOfImage == report["payload"]["size_of_image"],
          f"{oh.SizeOfImage:#x}", results)
    check("payload sections", pe.FILE_HEADER.NumberOfSections == report["payload"]["sections"],
          f"{pe.FILE_HEADER.NumberOfSections}", results)

    exports = []
    try:
        exports = [s.name.decode("latin1", "replace") for s in
                   pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name]
    except AttributeError:
        pass
    dlls = []
    try:
        dlls = list(pe.DIRECTORY_ENTRY_IMPORT)
    except AttributeError:
        pass
    fn_count = sum(len(d.imports) for d in dlls)
    print(f"  [info] payload exports: {len(exports)}  |  imports: "
          f"{len(dlls)} DLLs / {fn_count} functions")

    # Relocation entries (type 3) in the processed image.
    pos = u32(reloc, lf + 0xA0)
    blocks = 0
    higlow = 0
    if pos:
        while pos + 8 <= len(reloc):
            page, size = u32(reloc, pos), u32(reloc, pos + 4)
            if page == 0 or size < 8:
                break
            blocks += 1
            for q in range(pos + 8, min(pos + size, len(reloc)), 2):
                if (u16(reloc, q) >> 12) == 3:
                    higlow += 1
            pos += size
    check("relocation entries match report",
          blocks == report["reloc_stats"]["blocks"] and
          higlow == report["reloc_stats"]["higlow_entries"],
          f"{blocks} blocks / {higlow} HIGHLOW entries", results)

    if dlls and dlls[0].imports:
        first = dlls[0].imports[0]
        iat_rva = first.address - oh.ImageBase
        slot = u32(reloc, iat_rva) if 0 <= iat_rva + 4 <= len(reloc) else 0
        check("IAT is unresolved", 0 < slot < oh.SizeOfImage,
              f"first slot at RVA {iat_rva:#x} = {slot:#x} (RVA, not API address)",
              results)
    else:
        print("  [info] import directory empty or unreadable in final image")

    secs = pe_sections(reloc)
    raw_eq_va = all(s["raw"] == s["va"] for s in secs)
    zero_flag = [s for s in secs if s["chars"] == 0]
    ep_in_zero = any(s["va"] <= oh.AddressOfEntryPoint < s["va"] + max(s["vsz"], s["rsz"])
                     for s in zero_flag)
    check("mapped image layout", raw_eq_va,
          "PointerToRawData == VirtualAddress for all sections", results)
    check("not directly runnable", raw_eq_va and bool(zero_flag) and ep_in_zero,
          f"{len(zero_flag)} sections with Characteristics=0; EP inside one", results)

    passed = sum(1 for _, ok, _ in results if ok)
    print("-" * 72)
    print(f"RESULT: {passed}/{len(results)} checks passed")
    if passed == len(results):
        print("VERDICT: STATIC EXTRACTION VERIFIED")
        print("         The output is a mapped payload memory image, not a")
        print("         standalone executable; its IAT is still unresolved.")
        return 0
    print("VERDICT: FAILED - inspect the failing checks above")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

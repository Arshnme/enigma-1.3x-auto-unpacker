#!/usr/bin/env python3
"""Detect Enigma indicators and report whether auto-unpacking matches.

This is a read-only detector. It never executes the target.
A positive result means the classic Enigma 1.31 stub template was matched by
signature; other Enigma versions/templates are reported as unsupported.

Usage: python enigma_scan.py ["path\\to\\some.exe"]
"""
from __future__ import annotations

import argparse
import math
from collections import Counter

from common import pe_info, pe_sections, resolve_target, sha256_file
from enigma_stub import StubError, describe_layout, discover_layout


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", help="executable to inspect")
    args = ap.parse_args()
    try:
        path = resolve_target(args.target)
    except FileNotFoundError as exc:
        print(exc)
        return 1

    buf = path.read_bytes()
    info = pe_info(buf)
    secs = pe_sections(buf)
    lower = buf.lower()
    lname = [s["name"].lower() for s in secs]
    rwx = sum(1 for s in secs if (s["chars"] & 0xE0000000) == 0xE0000000)
    ep_sec = next((s for s in secs if s["va"] <= info["entry_rva"] <
                   s["va"] + max(s["vsz"], s["rsz"])), None)
    last = secs[-1] if secs else None
    ep_in_last = bool(last and last["va"] <= info["entry_rva"] <
                      last["va"] + max(last["vsz"], last["rsz"]))
    avg_entropy = (sum(entropy(buf[s["raw"]:s["raw"] + s["rsz"]])
                       for s in secs if s["rsz"]) / max(1, len(secs)))

    markers = []
    for needle, label in [
        (b"the enigma protector", "'The Enigma Protector' string"),
        (b"enigmaprotector.com", "'enigmaprotector.com' string"),
        (b"enigma protector", "'Enigma Protector' string"),
        (b".enigma1", "'.enigma1' marker"),
        (b".enigma2", "'.enigma2' marker"),
        (b"ep_regcheckkey", "'EP_RegCheckKey' string"),
    ]:
        if needle in lower:
            markers.append(label)
    if any(n.startswith(".enigma") for n in lname):
        markers.append("section name starting with '.enigma'")

    print("=" * 72)
    print("ENIGMA / PACKER SCAN (read-only)")
    print("=" * 72)
    print(f"file         : {path}")
    print(f"size         : {len(buf):,}")
    print(f"sha256       : {sha256_file(path)}")
    print(f"machine      : {info['machine']:#x}  sections: {info['num_sections']}  "
          f"ImageBase: {info['image_base']:#x}")
    print(f"EP RVA       : {info['entry_rva']:#x}  in section: "
          f"{ep_sec['name'] if ep_sec else 'none'}  in last section: {ep_in_last}")
    print(f"RWX sections : {rwx}/{len(secs)}  avg section entropy: {avg_entropy:.2f}")
    print(f"markers      : {', '.join(markers) if markers else 'none'}")

    print("-" * 72)
    try:
        layout = discover_layout(buf)
    except StubError as exc:
        print("auto-unpack support : NO")
        print(f"reason              : {exc}")
        print("Next step           : use the manual dynamic workflow in "
              "how-to-unpack-enigma.md.")
        return 0

    print("auto-unpack support : YES (classic Enigma 1.31 stub template)")
    for line in describe_layout(layout):
        print("  " + line)
    print("Note: this extracts the mapped payload image only; IAT resolution")
    print("(stage 4) remains a live-runtime operation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

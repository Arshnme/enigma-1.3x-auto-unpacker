#!/usr/bin/env python3
"""Auto-discovery and static extraction for the classic Enigma 1.31 stub.

The outer stub of this Enigma generation follows a repeating template:

  1. an EP bootstrap locates the image base, XOR-decrypts a stage-2 code
     block, and jumps into it;
  2. stage 2 decrypts a packed BLOB with a 32-bit XOR, decompresses it with
     an aPLib-style LZ77 decoder, and fixes E8/E9/FF25 operands;
  3. a second XOR-decrypted block applies HIGHLOW relocations;
  4. a third XOR-decrypted block resolves imports at runtime and jumps to
     the payload Entry Point.

Addresses, lengths, and keys vary per protected file, so this module finds
them from signatures in the stub instead of hard-coding any one build.

Limitations (reported honestly by the tool):
  * Pattern-recognized classic Enigma 1.31 stub family only. Newer Enigma
    versions, different templates, or virtualized loaders will not match.
  * Import resolution (stage 4) is a live-Windows operation and is not
    performed. The extracted payload is a mapped memory image with an
    unresolved IAT; it is NOT a standalone executable.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
import time
from pathlib import Path

from common import (DEFAULT_OUT_DIR, load_image, pe_info, pe_sections,
                    put_u32, sha256_bytes, u16, u32)

# ------------------------------------------------------------------ patterns
# mov eax, <ep> ; add eax, ebp ; add eax, <offset> ; mov ecx, <len> ;
# mov edx, <key_imm> ; xor [eax], dl ; inc eax ; dec ecx ; jne ...
BOOTSTRAP_RE = re.compile(
    rb"\xB8(?P<ep>.{4})\x03\xC5\x81\xC0(?P<off>.{4})"
    rb"\xB9(?P<len>.{4})\xBA(?P<key>.{4})\x30\x10\x40\x49\x0F\x85",
    re.DOTALL,
)

# push <blob_len> ; push <blob_rva> ; add [esp], ebp ; push <dword_key> ; call
BLOB_SETUP_RE = re.compile(
    rb"\x68(?P<len>.{4})\x68(?P<rva>.{4})\x01\x2C\x24\x68(?P<key>.{4})\xE8",
    re.DOTALL,
)

# mov eax, <section_index> ; mov edx, 0x28 ; mul edx ; add ecx, eax ;
# mov eax, [ecx+0xc] ; add eax, ebp
DEST_SECTION_RE = re.compile(
    rb"\xB8(?P<idx>.{4})\xBA\x28\x00\x00\x00\xF7\xE2\x03\xC8"
    rb"\x8B\x81\x0C\x00\x00\x00\x03\xC5",
    re.DOTALL,
)


class StubError(RuntimeError):
    """Raised when the file does not match the auto-discoverable stub family."""


# --------------------------------------------------------------- discovery
def find_bootstraps(data: bytes | bytearray, start: int, end: int,
                    ep_rva: int) -> list[dict]:
    """Find bootstrap blocks of the form mov/add/add/mov/mov/xor-loop."""
    out: list[dict] = []
    for m in BOOTSTRAP_RE.finditer(bytes(data), start, min(end, len(data))):
        if u32(m.group("ep"), 0) != ep_rva:
            continue
        header = m.start()
        rel_pos = m.end()                       # start of JNE rel32
        jmp_pos = rel_pos + 4                   # expected E9 rel32
        if jmp_pos + 5 > len(data) or data[jmp_pos] != 0xE9:
            continue
        back_rel = struct.unpack_from("<i", data, rel_pos)[0]
        jump_rel = struct.unpack_from("<i", data, jmp_pos + 1)[0]
        code_start = jmp_pos + 5 + jump_rel
        region_rva = ep_rva + u32(m.group("off"), 0)
        length = u32(m.group("len"), 0)
        if back_rel >= 0 or length < 0x40 or length > 0x100000:
            continue
        if not (region_rva <= code_start <= region_rva + 16):
            continue
        if region_rva + length > len(data):
            continue
        out.append({
            "header_rva": header,
            "region_rva": region_rva,
            "length": length,
            "key_imm": u32(m.group("key"), 0),
            "key": u32(m.group("key"), 0) & 0xFF,
            "code_start_rva": code_start,
        })
    return out


def _xor_region(view: bytearray, rva: int, length: int, key: int) -> None:
    for i in range(length):
        view[rva + i] ^= key


def discover_layout(buf: bytes | bytearray) -> dict:
    """Locate the Enigma 1.31 stub stages and return a layout description."""
    info = pe_info(buf)
    if info["machine"] != 0x14C:
        raise StubError(f"unsupported machine {info['machine']:#x}; the classic "
                        "stub scanner handles 32-bit x86 PE files")
    img = load_image(buf, include_headers=True)
    ep = info["entry_rva"]
    sections = pe_sections(buf)

    pre = find_bootstraps(img, ep, min(ep + 0x200, len(img)), ep)
    if not pre:
        raise StubError(
            "no classic Enigma 1.31 bootstrap pattern found near the Entry Point "
            f"(EP RVA {ep:#x}). This may be a different protector version, a "
            "different stub template, or not an Enigma-packed file."
        )

    # A signature hit can theoretically occur inside data, so try every
    # bootstrap candidate until the complete downstream chain is consistent.
    stage1 = blob = None
    dest_index = dest_rva = None
    view1 = None
    s3_candidates: list[dict] = []
    last_reason = "downstream patterns not found"
    for cand1 in pre:
        try1 = bytearray(img)
        _xor_region(try1, cand1["region_rva"], cand1["length"], cand1["key"])
        region = bytes(try1[cand1["region_rva"]:
                             cand1["region_rva"] + cand1["length"]])

        blob_try = None
        for m in BLOB_SETUP_RE.finditer(region):
            cand = {
                "blob_length": u32(m.group("len"), 0),
                "blob_rva": u32(m.group("rva"), 0),
                "blob_key": u32(m.group("key"), 0),
            }
            if (cand["blob_length"] >= 0x100 and
                    cand["blob_rva"] + cand["blob_length"] <= len(img) and
                    cand["blob_key"] != 0):
                blob_try = cand
                break
        if blob_try is None:
            last_reason = ("stage-2 code decrypted, but the BLOB setup pattern "
                           "(length / RVA / dword XOR key) was not found")
            continue

        dest_index_try = dest_rva_try = None
        for m in DEST_SECTION_RE.finditer(region):
            idx = u32(m.group("idx"), 0)
            if idx < len(sections) and sections[idx]["va"]:
                dest_index_try = idx
                dest_rva_try = sections[idx]["va"]
                break
        if dest_index_try is None:
            last_reason = ("could not identify the payload destination section "
                           "(section index pattern not found)")
            continue

        s3_try = find_bootstraps(
            try1, cand1["region_rva"], cand1["region_rva"] + cand1["length"], ep)
        if not s3_try:
            last_reason = ("stage-2 code decrypted, but the stage-3 bootstrap "
                           "pattern was not found")
            continue

        stage1, blob = cand1, blob_try
        dest_index, dest_rva = dest_index_try, dest_rva_try
        view1, s3_candidates = try1, s3_try
        break

    if stage1 is None or blob is None or view1 is None:
        raise StubError("bootstrap found, but the rest of the stub chain did not "
                        f"match: {last_reason}")

    stage3 = stage4 = None
    view3 = None
    for cand3 in s3_candidates:
        try3 = bytearray(view1)
        _xor_region(try3, cand3["region_rva"], cand3["length"], cand3["key"])
        s4_try = find_bootstraps(
            try3, cand3["region_rva"], cand3["region_rva"] + cand3["length"], ep)
        if s4_try:
            stage3, stage4, view3 = cand3, s4_try[0], try3
            break
    if stage3 is None or stage4 is None:
        raise StubError("stage-3 block decrypted, but the stage-4 bootstrap "
                        "pattern was not found")

    return {
        "outer_image_base": info["image_base"],
        "outer_entry_rva": ep,
        "outer_size_of_image": info["size_of_image"],
        "outer_size_of_headers": info["size_of_headers"],
        "stage1": stage1,
        "blob_rva": blob["blob_rva"],
        "blob_length": blob["blob_length"],
        "blob_key": blob["blob_key"],
        "dest_section_index": dest_index,
        "dest_section_name": sections[dest_index]["name"],
        "dest_rva": dest_rva,
        "stage3": stage3,
        "stage4": stage4,
    }


# ------------------------------------------------------------------ decrypt
def xor_bytes_inplace(data: bytearray, key: int) -> None:
    for i in range(len(data)):
        data[i] ^= key


def xor_dwords_inplace(data: bytearray, key: int) -> None:
    for i in range(len(data) >> 2):
        off = i * 4
        put_u32(data, off, u32(data, off) ^ key)


class BitReader:
    """Bit queue with a sentinel bit, matching the stub's add/adc trick."""

    def __init__(self, src: bytes | bytearray):
        self.src = src
        self.pos = 0
        self.q = 0x80

    def get(self) -> int:
        if self.pos > len(self.src):
            raise ValueError("compressed stream ended")
        old = self.q
        self.q = (old << 1) & 0xFF
        if self.q == 0:
            if self.pos >= len(self.src):
                raise ValueError("compressed stream ended")
            value = self.src[self.pos]
            self.pos += 1
            self.q = ((value << 1) | 1) & 0xFF
            return value >> 7
        return old >> 7


def _copy_match(dst: bytearray, distance: int, length: int) -> None:
    if distance <= 0 or distance > len(dst):
        raise ValueError(f"bad LZ distance {distance} at output {len(dst):#x}")
    for _ in range(length):
        dst.append(dst[len(dst) - distance])


def depack_aplib(src: bytes | bytearray) -> bytes:
    """aPLib-style LZ77 decoder matching the Enigma 1.31 stub."""
    dst = bytearray()
    bs = BitReader(src)
    state = 2
    last = 0

    dst.append(bs.src[bs.pos])
    bs.pos += 1

    while True:
        if bs.get() == 0:                       # token 0: literal
            if bs.pos >= len(bs.src):
                raise ValueError("literal past end of stream")
            dst.append(bs.src[bs.pos])
            bs.pos += 1
            state = 2
            continue

        if bs.get() == 0:                       # token 10: full match
            value = 1
            while True:
                value = value * 2 + bs.get()
                if bs.get() == 0:
                    break
            value -= state
            state = 1
            if value == 0:
                length = 1
                while True:
                    length = length * 2 + bs.get()
                    if bs.get() == 0:
                        break
                _copy_match(dst, last, length)
            else:
                distance = ((value - 1) << 8) | bs.src[bs.pos]
                bs.pos += 1
                last = distance
                length = 1
                while True:
                    length = length * 2 + bs.get()
                    if bs.get() == 0:
                        break
                if distance >= 32000:
                    length += 1
                if distance >= 1280:
                    length += 1
                if distance < 128:
                    length += 2
                _copy_match(dst, distance, length)
            continue

        if bs.get() == 0:                       # token 110: short copy / end
            b = bs.src[bs.pos]
            bs.pos += 1
            distance = b >> 1
            if distance == 0:
                return bytes(dst)
            length = 2 + (b & 1)
            last = distance
            _copy_match(dst, distance, length)
            state = 1
            continue

        code = 0                                # token 111x: 4-bit distance
        for _ in range(4):
            code = (code << 1) | bs.get()
        if code:
            dst.append(dst[len(dst) - code])
        else:
            dst.append(0)
        state = 2


def fix_thunk_pointers(img: bytes | bytearray) -> tuple[bytearray, dict]:
    out = bytearray(img)
    off = 0
    counter = 0
    remaining = len(out) - 5
    n_rel = 0
    n_iat = 0
    while True:
        remaining -= 1
        if remaining <= 0:
            break
        if off >= len(out) - 6:
            break
        if out[off] in (0xE8, 0xE9):
            put_u32(out, off + 1, u32(out, off + 1) - off)
            off += 5
            remaining -= 4
            n_rel += 1
        elif out[off] == 0xFF and out[off + 1] == 0x25:
            put_u32(out, off + 2, u32(out, off + 2) - counter)
            counter -= 4
            off += 6
            remaining -= 5
            n_iat += 1
        else:
            off += 1
    return out, {"e8_e9_fixups": n_rel, "ff25_fixups": n_iat}


def relocate_higlow(img: bytes | bytearray, delta: int) -> tuple[bytearray, dict]:
    out = bytearray(img)
    lfanew = u32(out, 0x3C)
    pos = u32(out, lfanew + 0xA0)
    blocks = 0
    entries = 0
    if not pos:
        return out, {"blocks": 0, "higlow_entries": 0}
    while pos + 8 <= len(out):
        page = u32(out, pos)
        size = u32(out, pos + 4)
        if page == 0:
            break
        if size < 8 or pos + size > len(out):
            raise ValueError(f"bad relocation block at {pos:#x} (size {size:#x})")
        blocks += 1
        q = pos + 8
        end = pos + size
        while q + 1 < end:
            word = u16(out, q)
            if (word >> 12) == 3:
                target = page + (word & 0xFFF)
                if target + 4 <= len(out):
                    put_u32(out, target, u32(out, target) + delta)
                    entries += 1
            q += 2
        pos += size
    return out, {"blocks": blocks, "higlow_entries": entries}


# ------------------------------------------------------------------ extract
def decrypt_stage1_code(img: bytearray, layout: dict) -> bytearray:
    s1 = layout["stage1"]
    code = bytearray(img[s1["region_rva"]:s1["region_rva"] + s1["length"]])
    xor_bytes_inplace(code, s1["key"])
    return code


def extract_payload(buf: bytes | bytearray, layout: dict) -> dict:
    """Run the static stages and return payload images plus hashes."""
    img = load_image(buf, include_headers=True)
    stage1_code = decrypt_stage1_code(img, layout)

    blob = bytearray(img[layout["blob_rva"]:
                         layout["blob_rva"] + layout["blob_length"]])
    if len(blob) != layout["blob_length"]:
        raise StubError("container image is truncated at the BLOB")
    xor_dwords_inplace(blob, layout["blob_key"])
    blob_sha = sha256_bytes(blob)

    payload = depack_aplib(blob)
    try:
        payload_info = pe_info(payload)
    except Exception as exc:
        raise StubError(f"decompressed payload is not a valid PE image: {exc}")
    if payload_info["machine"] != 0x14C:
        raise StubError(f"unexpected payload machine {payload_info['machine']:#x}")
    payload_sha = sha256_bytes(payload)

    fixed, fix_stats = fix_thunk_pointers(payload)
    fixed_sha = sha256_bytes(fixed)

    declared_base = payload_info["image_base"]
    load_base = (layout["outer_image_base"] + layout["dest_rva"]) & 0xFFFFFFFF
    delta = (load_base - declared_base) & 0xFFFFFFFF
    relocated, reloc_stats = relocate_higlow(fixed, delta)
    relocated_sha = sha256_bytes(relocated)

    try:
        relocated_info = pe_info(relocated)
    except Exception as exc:
        raise StubError(f"relocated payload header became unreadable: {exc}")

    return {
        "target_size": len(buf),
        "target_sha256": hashlib.sha256(bytes(buf)).hexdigest(),
        "layout": layout,
        "stage1_code": bytes(stage1_code),
        "stage1_code_sha256": sha256_bytes(stage1_code),
        "blob_decrypted_sha256": blob_sha,
        "payload_unrelocated": payload,
        "payload_unrelocated_sha256": payload_sha,
        "payload_fixed": bytes(fixed),
        "payload_fixed_sha256": fixed_sha,
        "payload_relocated": bytes(relocated),
        "payload_relocated_sha256": relocated_sha,
        "payload_size": len(payload),
        "payload_info": payload_info,
        "relocated_info": relocated_info,
        "fix_stats": fix_stats,
        "reloc_stats": reloc_stats,
        "declared_base": declared_base,
        "load_base": load_base,
        "delta": delta,
        "entry_va": (load_base + payload_info["entry_rva"]) & 0xFFFFFFFF,
    }


def describe_layout(layout: dict) -> list[str]:
    s1, s3, s4 = layout["stage1"], layout["stage3"], layout["stage4"]
    return [
        f"outer EP RVA        : {layout['outer_entry_rva']:#x} "
        f"(ImageBase {layout['outer_image_base']:#x})",
        f"stage 1 (code XOR)  : RVA {s1['region_rva']:#x} len {s1['length']:#x} "
        f"key {s1['key']:#x} (imm {s1['key_imm']:#010x})",
        f"BLOB                : RVA {layout['blob_rva']:#x} "
        f"len {layout['blob_length']:,} key {layout['blob_key']:#010x}",
        f"payload destination : section[{layout['dest_section_index']}] "
        f"RVA {layout['dest_rva']:#x}",
        f"stage 3 (reloc code): RVA {s3['region_rva']:#x} len {s3['length']:#x} "
        f"key {s3['key']:#x} (imm {s3['key_imm']:#010x})",
        f"stage 4 (import code): RVA {s4['region_rva']:#x} len {s4['length']:#x} "
        f"key {s4['key']:#x} (imm {s4['key_imm']:#010x})",
    ]


def write_outputs(result: dict, outdir: Path | str = DEFAULT_OUT_DIR) -> dict:
    """Write payload images and reports. No input filename is stored."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    p_unreloc = outdir / "payload_unrelocated.bin"
    p_reloc = outdir / "payload_relocated.bin"
    p_stage1 = outdir / "stub_stage1.bin"
    p_unreloc.write_bytes(result["payload_unrelocated"])
    p_reloc.write_bytes(result["payload_relocated"])
    p_stage1.write_bytes(result["stage1_code"])

    pinfo = result["payload_info"]
    rinfo = result["relocated_info"]
    report = {
        "tool": "auto_unpack.py (enigma_stub.py)",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scope": (
            "Static extraction of the classic Enigma 1.31 stub payload image. "
            "IAT resolution (stage 4) is not performed; output is not a "
            "standalone executable."
        ),
        "target_size": result["target_size"],
        "target_sha256": result["target_sha256"],
        "layout": result["layout"],
        "stage1_code_sha256": result["stage1_code_sha256"],
        "blob_decrypted_sha256": result["blob_decrypted_sha256"],
        "payload_size": result["payload_size"],
        "payload_unrelocated_sha256": result["payload_unrelocated_sha256"],
        "payload_fixed_sha256": result["payload_fixed_sha256"],
        "payload_relocated_sha256": result["payload_relocated_sha256"],
        "payload": {
            "image_base": pinfo["image_base"],
            "entry_rva": pinfo["entry_rva"],
            "entry_va_when_loaded": result["entry_va"],
            "size_of_image": pinfo["size_of_image"],
            "sections": pinfo["num_sections"],
            "load_base": result["load_base"],
            "declared_base": result["declared_base"],
            "relocation_delta": result["delta"],
            "imports_resolved": False,
            "standalone_runnable": False,
        },
        "fix_stats": result["fix_stats"],
        "reloc_stats": result["reloc_stats"],
        "relocated_header_check": {
            "machine": rinfo["machine"],
            "entry_rva": rinfo["entry_rva"],
            "image_base": rinfo["image_base"],
            "size_of_image": rinfo["size_of_image"],
        },
        "outputs": {
            "payload_unrelocated": p_unreloc.name,
            "payload_relocated": p_reloc.name,
            "stage1_code": p_stage1.name,
        },
    }
    (outdir / "unpack_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = [
        "AUTO UNPACK REPORT - classic Enigma 1.31 stub family",
        "=" * 64,
        f"target size   : {result['target_size']:,} bytes",
        f"target sha256 : {result['target_sha256']}",
        "",
        *describe_layout(result["layout"]),
        "",
        f"stage 1 code  : sha256 {result['stage1_code_sha256']}",
        f"stage 2 depack: {result['payload_size']:,} bytes  "
        f"sha256 {result['payload_unrelocated_sha256']}",
        f"stage 2 fixups: {result['fix_stats']}  "
        f"sha256 {result['payload_fixed_sha256']}",
        f"stage 3 relocs: {result['reloc_stats']}  delta {result['delta']:#x}",
        f"                sha256 {result['payload_relocated_sha256']}",
        f"payload EP    : RVA {pinfo['entry_rva']:#x} -> VA {result['entry_va']:#x}",
        f"outputs       : {outdir}",
        "",
        "IAT is unresolved (stage 4 is runtime-only); payload_relocated.bin is a",
        "mapped memory image, NOT a standalone runnable executable.",
    ]
    (outdir / "unpack_report.txt").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")
    return report

#!/usr/bin/env python3
"""Shared paths, PE helpers, and small utilities.

This module contains no sample-specific addresses: all layout constants are
discovered from the target stub by enigma_stub.py.
"""
from __future__ import annotations

import hashlib
import os
import struct
import sys
from pathlib import Path

# ---------------------------------------------------------------- paths
SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_DIR = SCRIPTS_DIR.parent
DEFAULT_OUT_DIR = REPO_DIR / "out"


def resolve_target(cli_path: str | None = None, interactive: bool = True) -> Path:
    """Resolve the protected executable path.

    Order: CLI argument -> ENIGMA_TARGET environment variable -> interactive
    prompt (when stdin is a TTY). No filename is hard-coded.
    """
    if cli_path:
        p = Path(cli_path).expanduser().resolve()
        if p.is_file():
            return p
        raise FileNotFoundError(f"target not found: {p}")

    env = os.environ.get("ENIGMA_TARGET")
    if env:
        p = Path(env).expanduser().resolve()
        if p.is_file():
            return p
        raise FileNotFoundError(f"ENIGMA_TARGET does not exist: {p}")

    if interactive and sys.stdin.isatty():
        raw = input("Enter path of the protected .exe: ").strip().strip('"')
        if raw:
            p = Path(raw).expanduser().resolve()
            if p.is_file():
                return p
            raise FileNotFoundError(f"target not found: {p}")

    raise FileNotFoundError(
        "no target given. Pass a path as an argument or set ENIGMA_TARGET."
    )


# ---------------------------------------------------------------- PE helpers
def u16(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf: bytes | bytearray, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def put_u32(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<I", buf, off, value & 0xFFFFFFFF)


def put_u16(buf: bytearray, off: int, value: int) -> None:
    struct.pack_into("<H", buf, off, value & 0xFFFF)


def sha256_bytes(data: bytes | bytearray) -> str:
    return hashlib.sha256(bytes(data)).hexdigest()


def sha256_file(path: Path | str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pe_sections(buf: bytes | bytearray) -> list[dict]:
    """Return section records in RVA space."""
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        raise ValueError("not a PE file (missing MZ)")
    e = u32(buf, 0x3C)
    if e + 0x18 > len(buf) or buf[e:e + 4] != b"PE\x00\x00":
        raise ValueError("not a PE file (missing PE signature)")
    n = u16(buf, e + 6)
    out: list[dict] = []
    for i in range(n):
        sh = e + 0xF8 + i * 0x28
        if sh + 0x28 > len(buf):
            raise ValueError("truncated section table")
        name = bytes(buf[sh:sh + 8]).rstrip(b"\x00").decode("latin1", "replace")
        out.append({
            "index": i,
            "name": name or "(blank)",
            "vsz": u32(buf, sh + 8),
            "va": u32(buf, sh + 0x0C),
            "rsz": u32(buf, sh + 0x10),
            "raw": u32(buf, sh + 0x14),
            "chars": u32(buf, sh + 0x24),
        })
    return out


def pe_info(buf: bytes | bytearray) -> dict:
    if len(buf) < 0x40 or buf[:2] != b"MZ":
        raise ValueError("not a PE file (missing MZ)")
    e = u32(buf, 0x3C)
    if e + 0x60 > len(buf) or buf[e:e + 4] != b"PE\x00\x00":
        raise ValueError("not a PE file (missing PE signature)")
    magic = u16(buf, e + 0x18)
    info = {
        "lfanew": e,
        "machine": u16(buf, e + 4),
        "num_sections": u16(buf, e + 6),
        "timestamp": u32(buf, e + 8),
        "opt": e + 0x18,
        "magic": magic,
        "entry_rva": u32(buf, e + 0x28),
        "size_of_image": u32(buf, e + 0x50),
        "size_of_headers": u32(buf, e + 0x54),
        "dll_chars": u16(buf, e + 0x5E),
        "image_chars": u16(buf, e + 0x16),
    }
    if magic == 0x10B:
        info["image_base"] = u32(buf, e + 0x34)
    elif magic == 0x20B:
        info["image_base"] = struct.unpack_from("<Q", buf, e + 0x30)[0]
    else:
        raise ValueError(f"unknown optional-header magic {magic:#x}")
    return info


def load_image(buf: bytes | bytearray, include_headers: bool = True) -> bytearray:
    """Map a PE file into RVA space the way the Windows loader does."""
    info = pe_info(buf)
    soi = info["size_of_image"]
    if not (0 < soi <= 0x40000000):
        raise ValueError(f"unreasonable SizeOfImage {soi:#x}")
    img = bytearray(soi)
    if include_headers:
        n = min(info["size_of_headers"], len(buf), len(img))
        img[:n] = buf[:n]
    for s in pe_sections(buf):
        n = min(s["rsz"], s["vsz"] if s["vsz"] else s["rsz"])
        if n:
            end = min(s["va"] + n, len(img))
            if s["va"] < len(img):
                img[s["va"]:end] = buf[s["raw"]:s["raw"] + (end - s["va"])]
    return img


def rva_to_file(buf: bytes | bytearray, rva: int) -> int | None:
    for s in pe_sections(buf):
        span = max(s["vsz"], s["rsz"])
        if s["va"] <= rva < s["va"] + span:
            return s["raw"] + (rva - s["va"])
    return None


def hexdump(data: bytes | bytearray, base: int = 0, limit: int = 64) -> str:
    out = []
    for i in range(0, min(len(data), limit), 16):
        chunk = data[i:i + 16]
        out.append(f"{base + i:#010x}  {chunk.hex(' '):<47}  "
                   + "".join(chr(c) if 32 <= c < 127 else "." for c in chunk))
    return "\n".join(out)

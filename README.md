# Enigma Protector 1.31 — automatic static payload unpacker

**English** | [فارسی](README.fa.md)

A pure-Python toolkit that automatically unpacks the **classic Enigma Protector 1.31**
stub family for 32-bit Windows executables. It does not depend on a hardcoded build:
it signature-scans the stub, discovers every per-file RVA, length, and XOR key,
reverses the static stages, and verifies the result by replaying the original stub
in Unicorn. Nothing on disk is modified, and none of the analysis scripts execute
the target.

> **Documentation**
> - [how-to-unpack-enigma.md](how-to-unpack-enigma.md) — complete English walkthrough, from running the program to automatic, manual, and dynamic unpacking.
> - [how-to-unpack-enigma.fa.md](how-to-unpack-enigma.fa.md) — راهنمای کامل فارسی.
> - [README.fa.md](README.fa.md) — نسخهٔ فارسی همین فایل.

---

## What it does

- **Auto-discovers the stub layout** — parses the PE at its real Entry Point and scans
  the bootstrap templates that locate the base, decrypt the next code block, and jump
  into it.
- **Finds per-file parameters** — XOR keys, stage lengths, BLOB RVA/size, payload
  destination section, and relocation/import-stage locations are read from the stub
  itself; there is no build hash, filename, or fixed address in the extractor.
- **Reverses the static chain** — stage-1 byte XOR; BLOB dword XOR; aPLib-style LZ77
  decompression; `E8/E9` and `FF 25` pointer fix-ups; HIGHLOW relocations with the
  loader-specific delta.
- **Writes analysis artifacts** — mapped payload images, decrypted stage-1 code, and
  a JSON/text report with every discovered constant and per-stage SHA-256.
- **Verifies independently** — `emulate_verify.py` maps the original PE with headers,
  executes the original stub in Unicorn, and compares the payload memory against the
  Python output at two checkpoints.
- **Fails loudly** — a non-matching stub prints `[UNSUPPORTED]` with the reason; the
  tool never writes blind or pretends a different Enigma generation is supported.
- **Does not resolve the IAT** — stage 4 calls `GetModuleHandleA`, `LoadLibraryA`, and
  `GetProcAddress` inside a live Windows process. The extracted payload therefore is
  a **mapped memory image with an unresolved IAT**, not a standalone runnable `.exe`.

---

## End-to-end flow — one command to a verified payload

`auto_unpack.py --emulate` runs the complete static pipeline and the independent
Unicorn check. The example run takes roughly 1.5 seconds; exact timing depends on the
sample size.

```text
auto_unpack.py "C:\work\app.exe" --emulate
│
├─ ① read PE + map into RVA space (headers + sections + zero-filled virtual tails)
│
├─ ② scan near Entry Point for the bootstrap signature
│     mov eax, EP | add eax, ebp | add eax, <off> | mov ecx, <len>
│     mov edx, <key_imm> | xor [eax], dl | inc eax | dec ecx | jne | jmp <code>
│     → region_rva, length, key = key_imm & 0xFF, code_start
│
├─ ③ decrypt stage-1 code; scan it for:
│     • BLOB setup:  push len | push rva | add [esp], ebp | push dword_key | call
│     • destination: mov eax, section_index | mov edx, 0x28 | mul edx ...
│     • stage-3 bootstrap (same bootstrap template)
│
├─ ④ decrypt stage-3 block with its byte key; find stage-4 bootstrap
│
├─ ⑤ extract:
│     packed BLOB → dword XOR → aPLib-style LZ77 → payload image
│     → E8/E9 + FF 25 fix-ups
│
├─ ⑥ relocate:
│     load_base = loader.ImageBase + destination_section.VirtualAddress
│     delta     = load_base − payload.ImageBase
│     apply every IMAGE_REL_BASED_HIGHLOW entry
│
├─ ⑦ validate payload header, compute Entry VA, write:
│     payload_unrelocated.bin · payload_relocated.bin · stub_stage1.bin
│     unpack_report.json · unpack_report.txt
│
├─ ⑧ verify_output.py (optional)
│     hashes, PE fields, relocations, unresolved IAT, memory-image layout
│
└─ ⑨ verify with Unicorn (--emulate)
      original stub from real EP → stage3.code_start → stage4.code_start
      payload hashes must equal the Python results
```

### Numbered walkthrough

1. **Map the image.** The file is read, parsed as PE32, and mapped into an RVA-space
   buffer: PE headers go to offset 0, each section is copied from `PointerToRawData`
   to `VirtualAddress`, and virtual tails stay zero-filled.
2. **Find the first bootstrap.** The scanner looks for the repeating
   `mov eax, <EP>; add eax, ebp; add eax, <offset>; mov ecx, <length>;
   mov edx, <key>; xor [eax], dl; ...; jne; jmp` template near the Entry Point.
   The low byte of the immediate is the effective byte-XOR key used by `xor ..., dl`.
3. **Decrypt stage 1.** The stage-1 code block is XOR-decrypted with that byte. Its
   code begins a few bytes after the region start (the bootstrap jumps over four junk
   bytes), and it contains the BLOB parameters and a second bootstrap of the same
   form.
4. **Locate the BLOB and destination.** `push <length>; push <rva>; add [esp], ebp;
   push <dword_key>; call` yields the packed BLOB; the `mul 0x28` section-table walk
   yields the destination section index and its RVA.
5. **Decrypt stage 3 and locate stage 4.** The same bootstrap signature inside the
   stage-1 plaintext yields stage 3's region, length, and key. XOR-decrypting that
   block reveals the stage-4 bootstrap, again with the same signature.
6. **Extract the payload.** The BLOB is XORed dword-by-dword, decompressed with the
   aPLib-style decoder, and passed through the pointer fix-up pass.
7. **Apply relocations.** The payload is built for its declared `ImageBase`, while the
   loader writes it at `loader.ImageBase + destination_section.VirtualAddress`.
   HIGHLOW relocation entries receive `delta = load_base - payload.ImageBase`.
8. **Write and report.** Both payload images, decrypted stage-1 code, and a report
   containing all discovered constants and SHA-256 values are written to `out/`.
9. **Verify.** `verify_output.py` checks report/file consistency and PE structure.
   `emulate_verify.py` executes the original stub in Unicorn and compares payload
   memory after fix-ups and after relocations.

```text
≈ 0.0 s   discover layout from signatures
≈ 0.1 s   XOR + LZ depack + fix-ups + relocations
≈ 0.7 s   output written
≈ 0.9 s   Unicorn reaches stage3.code_start → payload equals fixed image
≈ 1.0 s   Unicorn reaches stage4.code_start → payload equals relocated image
after     payload image ready for static analysis (IAT still unresolved)
```

---

## Repository layout

```text
enigma-github/
├── README.md                     # this file (English)
├── README.fa.md                  # Persian README
├── how-to-unpack-enigma.md       # full English walkthrough (zero → unpacked payload)
├── how-to-unpack-enigma.fa.md    # full Persian walkthrough
├── requirements.txt              # pefile, capstone, unicorn
├── run_all.bat                   # one-click Windows pipeline (takes target path)
├── run_all.sh                    # same for Git Bash / Unix shells
├── .gitignore                    # ignores out/, __pycache__, virtualenvs
└── scripts/
    ├── auto_unpack.py            # main CLI: discover → unpack → optional Unicorn check
    ├── enigma_stub.py            # signatures, auto-discovery, XOR/LZ/fix-up/relocation
    ├── emulate_verify.py         # original stub in Unicorn, two checkpoint hashes
    ├── verify_output.py          # report/file consistency + PE/relocation/IAT checks
    ├── enigma_scan.py            # read-only Enigma marker + support detector
    ├── env_check.py              # Python, packages, target, stub recognition
    ├── common.py                 # PE parsing, RVA mapping, hashing, target resolution
    ├── s1_identify.py            # step 1: PE sections/imports + discovery summary
    ├── s2_disasm.py              # step 2: EP jump-follow disassembly + stage-1 code
    ├── s2_find_xor.py            # step 2b: immediate-key scan over three snapshots
    └── s3_xor33.py               # step 3: decrypt and dump stage-1 code
```

---

## Quick start

### Requirements

- Python **3.10+**
- `pefile`, `capstone`, `unicorn` (install from `requirements.txt`)
- A 32-bit Windows executable protected by the classic Enigma 1.31 stub

```bat
python -m pip install -r requirements.txt
```

Optional for deeper manual analysis: x64dbg/x32dbg, Scylla, ScyllaHide, Detect It Easy,
PE-bear/CFF Explorer, Ghidra/IDA, and a Windows VM.

### Run

```bat
python scripts\auto_unpack.py "C:\work\app.exe" --emulate
```

or the whole pipeline:

```bat
run_all.bat "C:\work\app.exe"
```

Git Bash / Unix shell:

```bash
python -m pip install -r requirements.txt
bash run_all.sh "/path/to/app.exe"
```

If no path is given, the scripts use the `ENIGMA_TARGET` environment variable; when
attached to a TTY they can also prompt interactively.

### Example run (values vary by target)

```text
target : C:\work\app.exe
size   : 1,146,880 bytes

Discovered stub layout:
  outer EP RVA        : 0x371238 (ImageBase 0x400000)
  stage 1 (code XOR)  : RVA 0x371284 len 0x5d3 key 0x33 (imm 0x08c1cd33)
  BLOB                : RVA 0x295d2f len 898,312 key 0xd0b59863
  payload destination : section[4] RVA 0xc000
  stage 3 (reloc code): RVA 0x3715b1 len 0x2a6 key 0x78 (imm 0x854c2278)
  stage 4 (import code): RVA 0x37165e len 0x1f9 key 0xe1 (imm 0xc059f0e1)

Static stages:
  stage 2b depack : 2,641,920 bytes  sha256 4a98c3b1...
  stage 2c fixups : {'e8_e9_fixups': 48080, 'ff25_fixups': 1382}  sha256 dd201cc2...
  stage 3 relocs  : {'blocks': 305, 'higlow_entries': 36169}, delta 0xc000  sha256 267eff1b...

emulating stub at VA 0x771238 (RVA 0x371238) ...
[PASS] after stage 1/2 (unrelocated payload)   ...  sha256 dd201cc2...
[PASS] after stage 3 (relocated payload)       ...  sha256 267eff1b...
VERDICT: Unicorn ground truth == Python static extractor
```

### Outputs

| File | Description |
|---|---|
| `out/payload_relocated.bin` | Payload after fix-ups and relocations; mapped memory image for analysis |
| `out/payload_unrelocated.bin` | Payload after decompression, before fix-ups |
| `out/stub_stage1.bin` | Stage-1 code block after XOR decryption |
| `out/unpack_report.json` | Complete machine-readable report: layout, keys, hashes, payload header |
| `out/unpack_report.txt` | Human-readable version of the report |

Use `--out-dir DIR` to redirect the outputs. `out/` is ignored by git.

---

## How it works

### The pipeline at a glance

| # | Discovered item | What happens |
|---|---|---|
| 1 | Entry Point bootstrap | `mov/add/add/mov/mov/xor-loop` template gives stage-1 region, length, byte key, and code start |
| 2 | Stage-1 plaintext | `push length; push rva; add [esp], ebp; push dword_key; call` gives the BLOB; section-table walk gives the destination |
| 3 | Stage-1 plaintext | Same bootstrap template gives the stage-3 block |
| 4 | Stage-3 plaintext | Same template gives the stage-4 block |
| 5 | Stage 2a | Dword XOR over the BLOB (`len >> 2` dwords) |
| 6 | Stage 2b | aPLib-style LZ77 decompression into the payload image |
| 7 | Stage 2c | `E8/E9` rel32 and `FF 25` disp32 pointer fix-ups |
| 8 | Stage 3 | HIGHLOW relocations with `delta = load_base - payload.ImageBase` |
| 9 | Stage 4 | Import resolver **located but not executed**; payload Entry Point computed from its PE header |

### How every address is found

No RVA, length, or key is hardcoded. The scanner navigates the PE and the stub with
the same structure the loader uses:

```text
mapped image base (ImageBase)
 ├─ +0x3C                  e_lfanew ─────────────► NT headers
 │   NT headers + 0x18     ──────────────────────► OptionalHeader
 │                                                   ├─ +0x10  AddressOfEntryPoint (RVA)
 │                                                   ├─ +0x1C  ImageBase (PE32)
 │                                                   ├─ +0x50  SizeOfImage
 │                                                   └─ +0x60  DataDirectory[0..]
 └─ NT headers + 0xF8     ───────────────────────► section table (0x28 bytes/entry)
                                                       ├─ +0x08  VirtualSize
                                                       ├─ +0x0C  VirtualAddress
                                                       ├─ +0x10  SizeOfRawData
                                                       ├─ +0x14  PointerToRawData
                                                       └─ +0x24  Characteristics
```

| Field | Where | Used for |
|---|---|---|
| `e_lfanew` | file offset `0x3C` | locating NT headers and all following fields |
| `AddressOfEntryPoint` | `e_lfanew + 0x28` | RVA where the bootstrap signature is searched |
| `ImageBase` | `e_lfanew + 0x34` (PE32) | mapping VA addresses and computing relocation delta |
| `SizeOfImage` | `e_lfanew + 0x50` | size of the mapped image / Unicorn allocation |
| `SizeOfHeaders` | `e_lfanew + 0x54` | copying headers into the mapped image (required by emulation) |
| section table | `e_lfanew + 0xF8 + i*0x28` | destination section, RVA mapping, zero-flag analysis |
| `DataDirectory[5]` | `e_lfanew + 0xA0` (PE32) | payload relocation table |

The three signature templates used by `enigma_stub.py`:

| Signature | Bytes | Yields |
|---|---|---|
| Bootstrap | `B8 <ep> 03 C5 81 C0 <off> B9 <len> BA <keyimm> 30 10 40 49 0F 85 <rel32> E9 <rel32>` | `region_rva = ep + off`, `length`, `key = keyimm & 0xFF`, `code_start` |
| BLOB setup | `68 <len> 68 <rva> 01 2C 24 68 <key> E8` | BLOB RVA, byte length, 32-bit dword XOR key |
| Destination | `B8 <idx> BA 28 00 00 00 F7 E2 03 C8 8B 81 0C 00 00 00 03 C5` | destination section index → `sections[idx].VirtualAddress` |

Every candidate bootstrap is validated before use: the immediate must equal the PE
Entry Point, `jmp` must be an `E9 rel32`, the region must lie inside the mapped image,
and the code start must sit within a few bytes of the region start. This rejects data
that merely looks like code.

### Stage 1 — bootstrap and byte XOR

The EP block computes the real image base without relocations:

```asm
pushad
call self_next          ; pushes the absolute return address
pop  ebp
sub  ebp, 0x10
sub  ebp, <EP_RVA>      ; ebp = actual ImageBase
...
mov  eax, <EP_RVA>
add  eax, ebp
add  eax, <region_off>  ; region RVA
mov  ecx, <length>
mov  edx, <key_imm>     ; only DL is used by the loop
xor  byte ptr [eax], dl
inc  eax
dec  ecx
jne  back
jmp  <code_start>       ; skips four junk bytes at the region start
```

The scanner extracts `<region_off>`, `<length>`, and `<key_imm>` from the instruction
bytes and uses `key = key_imm & 0xFF`. The decrypted block is saved as
`stub_stage1.bin`.

### The BLOB — dword XOR

Inside the stage-1 plaintext, the BLOB opener pushes its arguments in this order:

```asm
push <blob_length>
push <blob_rva>
add  dword ptr [esp], ebp        ; RVA → VA
push <dword_key>
call xor_loop
```

The loop does `shr ecx, 2` followed by `xor dword ptr [edx], eax`, so only whole
little-endian dwords are transformed. Python mirrors that with `len >> 2`; trailing
bytes (if a length is not a multiple of four) remain untouched.

### The decompressor

The payload is compressed with an aPLib-style LZ77 variant. Its bit reader uses a
sentinel-bit queue — when the queue shifts to zero, the next input byte is loaded as
`(byte << 1) | 1` so the loop always has seven data bits plus a marker.

| Token | Meaning |
|---|---|
| `0` | literal byte |
| `10` | long match: encoded distance (or repeat of previous distance) + encoded length |
| `110` | short copy: `distance = b >> 1`, `length = 2 + (b & 1)`; `distance == 0` is the end marker |
| `111` + 4 bits | copy one byte from distance `1..15`; all-zero emits literal `0x00` |

Implementation details that must match exactly:

- Bias state starts at `2` and becomes `1` after a match; the decoded distance value
  subtracts this state.
- A decoded value of `0` repeats the last distance.
- Copy-length adjustments: `+1` for distance `>= 32000`, `+1` for `>= 1280`, `+2` for
  distance `< 128`.
- A zero 4-bit code emits a literal zero byte rather than copying the previous byte.

### Pointer fix-up pass

The loader repairs two kinds of operands across the payload image:

- `E8`/`E9` (`call`/`jmp rel32`): subtract the current scan offset from the 4-byte
  displacement; advance 5 bytes.
- `FF 25` (`jmp [disp32]`): subtract a running counter that starts at 0 and decreases
  by 4 per hit; advance 6 bytes.
- Anything else: advance 1 byte.

The scan consumes a `remaining = len(image) - 5` budget and subtracts the same
instruction lengths, mirroring the stub's exact termination condition.

### Relocations

The payload is linked for its declared `ImageBase`, but the loader invokes it at:

```text
load_base = loader.ImageBase + destination_section.VirtualAddress
delta     = load_base - payload.ImageBase
```

The relocation directory is read from `DataDirectory[5]` (`e_lfanew + 0xA0` for PE32)
and walked block by block until a block with page RVA 0. Only type `3`
(`IMAGE_REL_BASED_HIGHLOW`) entries are processed: add `delta` to the dword at
`page_rva + offset`. Some payloads leave the directory's declared `Size` at zero;
like the stub, the walker ignores that field and stops on the zero-page terminator.

### Why the IAT stays unresolved

Stage 4 is located by the scanner (so its location can be reported and its code
decrypted for inspection), but the extractor does not execute it. That stage calls
three APIs from the outer loader's own IAT:

- `GetModuleHandleA` / `LoadLibraryA` for each imported DLL,
- `GetProcAddress` for every name or ordinal,
- writes resolved addresses into the payload's Import Address Table.

Those APIs need a live Windows process (or API stubs in an emulator). In the extracted
image, IAT slots still hold small RVAs pointing at hint/name records, for example a
slot value like `0x26da16` instead of an API address. That is why the output is a
mapped memory image, not a runnable executable.

### The hand-off and payload Entry Point

The stub finishes by seeding registers and jumping to the payload Entry Point:

```asm
mov eax, [esi + 0x3C]          ; payload e_lfanew
mov eax, [eax + esi + 0x28]    ; payload AddressOfEntryPoint
add eax, esi                   ; payload_base + RVA
jmp eax
```

The tool computes the same value from the extracted payload header and reports
`entry_va = load_base + payload.AddressOfEntryPoint` without executing it.

### Verification with Unicorn

`emulate_verify.py` maps the original PE with **headers included** and runs the real
stub from its Entry Point to two checkpoints:

| Checkpoint | Meaning | Expected payload |
|---|---|---|
| `stage3.code_start_rva` | after stage 1, stage 2a/2b/2c, and stage-3 code decryption | payload after fix-ups (unrelocated) |
| `stage4.code_start_rva` | after stage-3 relocations and stage-4 code decryption | payload after relocations |

Headers are essential: without `SizeOfHeaders` bytes copied at offset 0, the stub reads
`e_lfanew = 0` from the mapped image and writes the payload to the wrong address. The
emulator maps a 2 MB stack, sets `ESP`, and stops before the first import-resolver
instruction (no Windows APIs required).

---

## Verification report

`verify_output.py` checks:

| Check | What it proves |
|---|---|
| target SHA-256/size vs report | report belongs to this exact input file |
| output sizes and SHA-256 | artifacts match the reported stages |
| payload MZ/PE header, EP, ImageBase, SizeOfImage, section count | payload header is intact |
| export/import/relocation counts | PE tables were parsed from the processed image |
| first IAT slot is a small RVA | IAT is unresolved (stage 4 not run) |
| `PointerToRawData == VirtualAddress` | output is a mapped memory image |
| EP lies in a zero-`Characteristics` section | image is not directly runnable |

Example result from the development sample:

```text
RESULT: 15/15 checks passed
VERDICT: STATIC EXTRACTION VERIFIED
         The output is a mapped payload memory image, not a
         standalone executable; its IAT is still unresolved.
```

Unicorn replay:

```text
[PASS] after stage 1/2 (unrelocated payload)   sha256 dd201cc2...
[PASS] after stage 3 (relocated payload)       sha256 267eff1b...
VERDICT: Unicorn ground truth == Python static extractor
```

The auto-unpacker was also run on a test matrix of copies with changed DOS stub bytes,
PE timestamp, section names, appended overlay data, renamed paths containing spaces,
and `ENIGMA_TARGET`; every valid variant discovered the layout and produced identical
payload hashes. A different protector, a non-PE file, a truncated file, and an empty
file all exited cleanly with `[UNSUPPORTED]` (exit code 2). This confirms there is no
build-name or input-hash lock and that invalid inputs fail safely.

---

## Scope and limitations

| Area | Supported | Notes |
|---|---|---|
| Classic Enigma 1.31 stub family (32-bit) | ✅ | signature-based auto-discovery |
| Stage 1 / 2a / 2b / 2c / 3 extraction | ✅ | byte-exact Python implementation |
| Relocation application | ✅ | HIGHLOW type 3 |
| Unicorn verification | ✅ | two checkpoints against original stub |
| Stage 4 IAT resolution | ❌ | live Windows process only |
| Standalone runnable output | ❌ | payload is a mapped memory image |
| Enigma 2.x–3.x templates | ❌ | use the dynamic workflow in the guide |
| Enigma 4.x–7.x (VM/mutation) | ❌ | targeted dynamic/behavioral analysis |
| 64-bit protected binaries | ❌ | auto scanner is 32-bit only |
| Nested layers inside payload | ❌ | extract/re-analyze the payload separately |

---

## Troubleshooting

| Symptom | Cause / action |
|---|---|
| `[UNSUPPORTED] no classic Enigma 1.31 bootstrap pattern found` | Different Enigma version/template or not packed by this stub; use the guide's dynamic workflow |
| `unsupported machine 0x8664` | 64-bit binary; use x64dbg + Scylla |
| `decompressed payload is not a valid PE image` | Stub matched but compression/key differs in this build; inspect in Unicorn/IDA |
| `could not identify the payload destination section` | Destination template differs; manual analysis required |
| `verify_output` says `IAT is unresolved` | Expected; stage 4 is runtime-only |
| `payload_relocated.bin` crashes as `.exe` | It is a memory image; use a dynamic dump + Scylla for an executable |
| `ModuleNotFoundError` | `python -m pip install -r requirements.txt` |
| `target not found` | Quote paths with spaces or set `ENIGMA_TARGET` |
| `UC_ERR_READ_UNMAPPED` in Unicorn | Missing headers/stack mapping or execution went past the API boundary |

---

## FAQ

**Is this a universal Enigma unpacker?** No. It auto-handles the classic Enigma 1.31
stub family; newer generations and virtualized loaders need the manual/dynamic methods
described in the guide.

**Why does the tool not produce a runnable exe?** Because Enigma resolves imports at
runtime. A static extractor can recover the mapped payload, but building a runnable
image requires the live import resolution (`GetModuleHandleA` / `LoadLibraryA` /
`GetProcAddress`) or an IAT rebuild from a dump.

**Does it work on a different build of the same Enigma version?** The tool reads all
addresses, lengths, and keys from the stub via signatures, so a matching template with
different values is handled. If the template itself differs, it reports `[UNSUPPORTED]`
rather than producing a bad file.

**Can I analyze the payload in Ghidra/IDA?** Yes: load `payload_relocated.bin` as a raw
binary (or as a PE if your tool accepts a memory-layout image) with base equal to the
reported `ImageBase`; note that some sections have `Characteristics = 0` and the IAT is
still unresolved.

**Does it modify the input file?** No. It reads the input, writes only to `out/` (or
`--out-dir`), and does not execute the input.

---

## Notes and ethics

- **Nothing on disk is modified**; the input executable is only read.
- Analysis scripts are static except for Unicorn CPU emulation of the original stub;
  they do not launch the protected program.
- This toolkit is intended for security research, reverse-engineering education, and
  software you are authorized to analyze. Unpacking to bypass licensing or distribute
  cracked software may violate law and the vendor's rights.

---

## Links

- Full walkthrough (English): [how-to-unpack-enigma.md](how-to-unpack-enigma.md)
- Full walkthrough (Persian): [how-to-unpack-enigma.fa.md](how-to-unpack-enigma.fa.md)
- Persian README: [README.fa.md](README.fa.md)

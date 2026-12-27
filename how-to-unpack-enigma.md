# Complete Guide to Unpacking Enigma-Protected Programs

**Language:** **English** | [فارسی](how-to-unpack-enigma.fa.md) · [README English](README.md) | [README فارسی](README.fa.md)

**From absolute zero to a verified payload — a general, step-by-step workflow for any program**

This guide is a general workflow for any executable protected with **Enigma Protector**.
No address, key, or filename is assumed: the tools discover the layout from the target
file itself, and when they cannot, manual and dynamic methods are covered.

> ⚖️ **Before you start:** work only on software you own or are explicitly authorized
> to analyze. Unpacking to bypass licensing or distribute cracked software may violate
> the law and the vendor's rights.

---

## Table of contents

- [Step 0 — First, run the program](#step-0--first-run-the-program)
- [Step 1 — Identify the file and protector](#step-1--identify-the-file-and-protector)
- [Step 2 — Prepare the analysis environment](#step-2--prepare-the-analysis-environment)
- [Step 3 — Method A: automatic unpacking (Enigma 1.31)](#step-3--method-a-automatic-unpacking-enigma-131)
- [Step 4 — Method B: manual/static unpacking](#step-4--method-b-manualstatic-unpacking)
- [Step 5 — Method C: dynamic unpacking](#step-5--method-c-dynamic-unpacking)
- [Step 6 — Test and validate the output](#step-6--test-and-validate-the-output)
- [Step 7 — Troubleshooting](#step-7--troubleshooting)
- [Step 8 — Frequently asked questions](#step-8--frequently-asked-questions)
- [Appendix: quick commands, layout, glossary](#appendix)

---

## Step 0 — First, run the program

**Before any tool or disassembler, observe what the program actually does.** This step
determines the architecture, the protector generation, and which unpacking method is
likely to work.

### 0-1) Build a safe environment (VM)

For an unknown or protected executable, do not run it on your main machine. Create a
virtual machine (VMware Workstation/Player or VirtualBox) with Windows 10/11:

1. Install 64-bit Windows 10/11 (32-bit programs run there too).
2. Install drivers and basic tools.
3. Set **Network Adapter** to `Host-only` or `NAT` with a firewall; disconnect entirely
   if the program does not need network access.
4. Disable Shared Folders and Clipboard sharing.
5. Take a snapshot of the clean VM (name it `clean`).
6. Take a second snapshot after installing the program (name it `installed`), so every
   analysis can start from a clean state.

### 0-2) Copy and hash the file

```text
C:\work\
├─ original\app.exe        ← untouched file (read-only)
├─ analysis\               ← working copy
└─ tools\                  ← debuggers and utilities
```

Record SHA-256 before and after every change:

```powershell
Get-FileHash "C:\work\original\app.exe" -Algorithm SHA256
```

CMD alternative:

```bat
certutil -hashfile "C:\work\original\app.exe" SHA256
```

### 0-3) Run and observe

If it is an installer, install it first. Note:

| Observation | Why it matters |
|---|---|
| 32-bit or 64-bit? | The automatic tool is 32-bit only; 64-bit needs dynamic analysis |
| GUI or console? | GUI programs may spawn threads or reach OEP later |
| License/password/activation dialog? | Unpacking frees code; it does not remove licensing logic |
| Required side files (`license.dat`, registry, DLLs)? | Without them the program may exit before loading its real code |
| Child processes or injected processes? | The real code may be unpacked in a different process |
| Which files/registry keys it writes? | Use Process Monitor to observe |
| Anti-debug messages? | ScyllaHide will be needed in dynamic analysis |
| Any process left behind after exit? | Check Task Manager / Process Explorer |

Optional observers:

- **Process Explorer** (Sysinternals): process tree, loaded DLLs, command line
- **Process Monitor** (Sysinternals): file/registry/process activity
- **Task Manager → Details**: `(32 bit)` marker and PIDs

### 0-4) Close it and decide

1. Close all related processes.
2. Restore the `clean` snapshot (or keep `installed` if installation is required).
3. Choose the path:

| Runtime observation | Recommended path |
|---|---|
| Runs normally, only Enigma protection | Step 3 (automatic) or Step 5 (dynamic) |
| Shows a license/password error but starts | Code can still be unpacked; licensing is separate |
| Does not start at all (dependencies/hardware/online) | Prepare dependencies in the VM first; static extraction may still work |
| Spawns a child process | In dynamic analysis, target the correct process |

---

## Step 1 — Identify the file and protector

### 1-1) Automatic scan

From the repository folder:

```bat
python scripts\enigma_scan.py "C:\work\original\app.exe"
```

This is **read-only** and never executes the target. It prints:

- architecture (`0x14c` = x86 32-bit, `0x8664` = x64)
- ImageBase, Entry Point (EP), SizeOfImage
- sections, RWX flags, entropy
- Enigma string/section markers (`The Enigma Protector`, `.enigma1/.enigma2`, ...)
- whether the classic Enigma 1.31 stub template was discovered

Outcomes:

- `auto-unpack support : YES` → go to Step 3.
- `auto-unpack support : NO` → go to Step 4 or Step 5.

### 1-2) Manual identification

```bat
python scripts\s1_identify.py "C:\work\original\app.exe"
```

Graphical tools:

| Tool | Use |
|---|---|
| **Detect It Easy (DIE)** | Protector/packer identification |
| **CFF Explorer / PE-bear** | Headers, sections, data directories, imports |
| **HxD / 010 Editor** | Raw bytes and structures |
| **strings** | Enigma-related names and messages |

### 1-3) Common Enigma indicators

| Indicator | Meaning |
|---|---|
| EP inside the last section (e.g. `.PFC` or unnamed section) | Packer stub at the end of the image |
| Most/all sections `RWX` (`0xE0000040`) | Stub needs write+execute during unpacking |
| Very few imports (a handful from kernel32/user32) | Real IAT is rebuilt at runtime |
| Section with large `VirtualSize`, small `RawSize` | Likely unpack destination |
| Strings `The Enigma Protector`, `enigmaprotector.com`, `EP_Reg...` | Enigma |
| `.enigma1` / `.enigma2` sections | Enigma 2.x–3.x |
| Virtualization/VM markers, high entropy, anti-debug | Enigma 4.x+ |

### 1-4) Choose a strategy

| Likely version | Traits | Path |
|---|---|---|
| **Classic Enigma 1.x** | Simple stub, XOR + depack stages | Step 3 (automatic) or Step 4 (manual) |
| **Enigma 2.x–3.x** | `.enigma1/.enigma2`, more layers | Step 5 (dynamic) |
| **Enigma 4.x–7.x** | VM, mutation, heavy anti-debug | Step 5 + behavioral analysis; clean dump often impossible |
| **64-bit** | 64-bit stub | Step 5 (automatic tool is 32-bit only) |
| **Other packer/protector** | Themida, VMProtect, UPX, ... | Use the guide for that protector |

---

## Step 2 — Prepare the analysis environment

### 2-1) Install Python and packages

1. Install Python 3.10+ (tick **Add python.exe to PATH**).
2. In the repository folder:

```bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Packages: `pefile`, `capstone`, `unicorn`.

### 2-2) Check the environment

```bat
python scripts\env_check.py "C:\work\original\app.exe"
```

Expected:

```text
[ok] pefile ...
[ok] capstone ...
[ok] unicorn ...
[ok] target : C:\work\original\app.exe
...
READY.
```

### 2-3) Optional graphical tools

| Tool | Purpose |
|---|---|
| **x64dbg / x32dbg** | Dynamic debugging, OEP hunting |
| **Scylla** | Dump and IAT rebuild |
| **ScyllaHide** | Hide debugger from anti-debug checks |
| **Detect It Easy** | Protector/version detection |
| **PE-bear / CFF Explorer** | Header/section/import inspection and fixes |
| **Ghidra / IDA Free** | Static payload analysis |
| **Process Explorer / Process Monitor** | Runtime behavior |
| **VMware / VirtualBox** | Safe execution |

### 2-4) Working directories

```text
C:\work\
├─ original\app.exe
├─ analysis\app.exe
└─ analysis\out\
```

The scripts write to `out/` inside the repository by default. Override it:

```bat
python scripts\auto_unpack.py "C:\work\analysis\app.exe" --out-dir "C:\work\analysis\out"
```

---

## Step 3 — Method A: automatic unpacking (Enigma 1.31)

This method targets 32-bit files using the classic Enigma 1.31 stub template. The tool
discovers addresses, lengths, and keys from the stub itself; it is not tied to one build
or filename.

### 3-1) Run the auto-unpacker

```bat
python scripts\auto_unpack.py "C:\work\analysis\app.exe" --emulate
```

Internal sequence:

1. **Map the PE** into RVA space (headers + sections + stack in emulation).
2. **Find the first bootstrap** from the `mov/add/add/mov/mov/xor-loop` template near
   the Entry Point.
3. **Decrypt the stage-1 code block** using the low-byte immediate key; locate the code
   start and its jump target.
4. **Extract BLOB parameters** from `push length; push rva; add [esp],ebp; push key;
   call`.
5. **Find the destination section** from `mov eax, index; mul 0x28; ...; mov eax,
   [ecx+0xc]`.
6. **Find the stage-3 bootstrap** in the decrypted stage-1 text, then the **stage-4
   bootstrap** in the decrypted stage-3 block.
7. **Extract:** dword XOR on the BLOB → aPLib-style LZ77 decompression → `E8/E9/FF25`
   fix-ups → relocations with `delta = load_base - payload.ImageBase`.
8. **Report:** every discovered address/key/length, per-stage hashes, payload Entry
   Point, and final VA.
9. With `--emulate`: replay the original stub in **Unicorn** from the real EP and
   compare payload hashes at two checkpoints (before/after relocation).

### 3-2) Reading the output

`Discovered stub layout` shows values like (numbers differ per file):

```text
outer EP RVA        : 0x...
stage 1 (code XOR)  : RVA 0x... len 0x... key 0x...
BLOB                : RVA 0x... len ...,... key 0x........
payload destination : section[N] RVA 0x...
stage 3 (reloc code): RVA 0x... len 0x... key 0x...
stage 4 (import code): RVA 0x... len 0x... key 0x...
```

`Static stages` prints per-stage hashes. `Payload` prints image base, entry RVA, load
base, entry VA, section count, `IAT : NOT resolved`, and `standalone exe : NO`.

### 3-3) Verify the outputs

```bat
python scripts\verify_output.py "C:\work\analysis\app.exe"
python scripts\emulate_verify.py "C:\work\analysis\app.exe"
```

`verify_output.py` checks:

- target size/hash and output file hashes against the report
- payload PE header validity
- Entry RVA, ImageBase, SizeOfImage, section count against the report
- export/import/relocation counts
- **unresolved IAT** (first slot is a small RVA, not an API address)
- **memory-image layout** (`PointerToRawData == VirtualAddress`)
- **not directly runnable** (EP inside a `Characteristics=0` section)

`emulate_verify.py` executes the original stub in Unicorn and compares payload memory
with the Python output. This is the strongest independent check: if the Python port is
wrong, the hashes do not match.

### 3-4) Outputs

```text
out/
├─ payload_relocated.bin     ← after fix-ups + relocations
├─ payload_unrelocated.bin   ← after decompression, before fix-ups
├─ stub_stage1.bin           ← decrypted stage-1 code block
├─ unpack_report.json
└─ unpack_report.txt
```

### 3-5) If you see `[UNSUPPORTED]`

The classic Enigma 1.31 bootstrap template was not found. The file may be:

- a newer Enigma generation;
- a 64-bit stub;
- a different protector;
- or a modified/different stub template.

Go to Step 4 (manual) or Step 5 (dynamic).

### 3-6) Important limitations

1. **IAT is not resolved.** Enigma stage 4 builds the payload import table in a live
   process with `GetModuleHandleA` / `LoadLibraryA` / `GetProcAddress`.
2. **The output is not an executable.** `payload_relocated.bin` is a mapped memory
   image. Renaming it to `.exe` usually crashes because the IAT still contains RVAs and
   some sections have `Characteristics=0`.
3. **One stub family only.** Other Enigma versions or different instruction templates
   are not recognized.
4. **Tested on the available development sample.** "Works on every possible build" is
   not a guarantee; the tool fails loudly when the signature does not match.

---

## Step 4 — Method B: manual/static unpacking

Use this when auto-discovery fails but the stub still looks simple.

### 4-1) Read the header and find the Entry Point

1. Read `e_lfanew` at file offset `0x3C`.
2. `AddressOfEntryPoint` is at `e_lfanew + 0x28` (RVA).
3. `ImageBase` is at `e_lfanew + 0x34` (PE32).
4. `VA = ImageBase + RVA`.
5. `s1_identify.py` and `s2_disasm.py` automate this:

```bat
python scripts\s2_disasm.py "C:\work\analysis\app.exe"
```

Enigma stubs often begin with a short `jmp` over junk bytes. Linear disassembly from EP
is misleading; follow the jump target instead.

### 4-2) Find the real image base

Typical pattern:

```asm
pushad
call self_next      ; pushes the return address
pop  ebp
sub  ebp, 0x10
sub  ebp, <EP_RVA>
; ebp = actual ImageBase
```

All later addresses are formed as `ebp + RVA`.

### 4-3) Find XOR loops

Look for:

- `mov edx, <imm32>` or `mov eax, <imm32>` followed by `xor byte ptr [reg], dl` or
  `xor dword ptr [reg], eax`.
- For `xor [reg], dl`, the key is only the **low byte** of the immediate.
- For `xor dword ptr [reg], eax` with a `shr ecx, 2` loop, the key is a 32-bit dword
  key applied to whole dwords.

```bat
python scripts\s2_find_xor.py "C:\work\analysis\app.exe"
```

If auto-discovery fails, this script also prints `[UNSUPPORTED]`. Disassemble manually
with Capstone:

```python
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
code = open("stage.bin", "rb").read()
md = Cs(CS_ARCH_X86, CS_MODE_32)
for ins in md.disasm(code, 0x401000):
    print(f"{ins.address:#x}: {ins.mnemonic} {ins.op_str}")
```

### 4-4) Decrypt and decompress

1. XOR the encrypted code block with the byte key and disassemble the plaintext
   (`s3_xor33.py` does this for the first block).
2. Read the `push` arguments before `call`: BLOB length, RVA, and 32-bit key.
3. Take the BLOB from the **mapped image** (not the raw file offset), XOR it dword by
   dword.
4. Model the decompressor from the stub code. If it is aPLib-like, `depack_aplib` in
   `scripts/enigma_stub.py` is a reference implementation.
5. Compare against a Unicorn replay of the same stub (Step 4-6).

### 4-5) Fix-ups and relocations

- **Fix-ups:** the stub scans linearly and repairs `E8/E9` operands, plus `FF 25` with a
  decreasing counter. You must advance exactly like the CPU (+5, +6, or +1 bytes);
  otherwise operand bytes get rescanned and corrupted.
- **Relocations:**

```text
delta = (loader.ImageBase + destination_section_RVA) - payload.ImageBase
```

Read the relocation table from `DataDirectory[5]`. Some payloads set the directory
`Size` to zero; walk until the block with `page == 0`, like the loader.

### 4-6) Step-by-step emulation with Unicorn

To verify a manual model:

1. Map the file into RVA space **including PE headers** (forgetting headers makes
   `e_lfanew` read as zero and writes everything to the wrong address).
2. Map a 2 MB stack and set `ESP`.
3. Start at the real EP (`ImageBase + EP`).
4. Run until the first Windows API call (in Enigma 1.31: before the first call through
   the outer IAT).
5. Dump the payload destination memory and compare with the Python output.
6. To go further, stub `GetModuleHandleA`, `LoadLibraryA`, and `GetProcAddress` in the
   emulator.

### 4-7) Find the payload's inner Entry Point

If the inner PE header is intact:

```text
payload_base = address where the payload was written
e_lfanew     = [payload_base + 0x3C]
entry_rva    = [payload_base + e_lfanew + 0x28]
entry_va     = payload_base + entry_rva
```

The Enigma hand-off code computes exactly this:

```asm
mov eax, [esi + 0x3C]          ; e_lfanew
mov eax, [eax + esi + 0x28]    ; AddressOfEntryPoint
add eax, esi                   ; VA
jmp eax
```

If the header was wiped:

- set a hardware breakpoint on `ESP` after `pushad`, stop at `popad` or nearby;
- set an execute breakpoint on the code section and inspect the first EIP inside real
  program code;
- or scan the memory map for a second `MZ`/`PE` image.

---

## Step 5 — Method C: dynamic unpacking

This is the most general approach for most Enigma versions, especially when the stub is
complex/virtualized or auto-unpacking is unsupported.

### 5-1) Prepare the debugger

1. **x32dbg** for 32-bit files, **x64dbg** for 64-bit files.
2. Install/enable **ScyllaHide**; try the `VMProtect` or `Basic` profile.
3. In `Options → Preferences → Events`, make sure `Entry Breakpoint` is enabled.
4. Open the target (`File → Open`).

### 5-2) Reach the Entry Point

1. In the CPU view: `bp <EP_VA>`.
2. Press `F9` (Run) until it stops at EP.
3. If a TLS callback stops first, continue.

### 5-3) Find the OEP

Four common methods:

#### Method 1 — `pushad` / `popad` stack trick

1. At EP, if you see `pushad`, `F7` (Step Into).
2. Set a **Hardware Breakpoint** on `ESP`: right click `ESP` → Breakpoint → Hardware,
   Access → Dword.
3. Press `F9`.
4. When it stops at `popad` or nearby, the following `jmp`/`call` usually leads to OEP.
5. Step with `F7/F8` to OEP.

#### Method 2 — execute breakpoint on the code section

1. Open `View → Memory Map`; find the main code section(s).
2. Set an execution memory breakpoint on them.
3. `F9`; each time EIP enters the section, disassemble until real program code appears.

#### Method 3 — breakpoints on key APIs

1. Set `bp VirtualProtect`, `bp VirtualAlloc`, `bp GetProcAddress`, `bp LoadLibraryA`
   as relevant.
2. Inspect arguments/return addresses at each stop.
3. When `VirtualProtect` marks a section `PAGE_EXECUTE_READ`, step out with `F8` until
   execution reaches the freshly executable code.

#### Method 4 — find the second image in memory

1. Open `View → Memory Map`.
2. Look for a region containing a second `MZ`/`PE`.
3. Read its Entry RVA from the header and breakpoint `payload_base + entry_rva`.
4. When it hits, you are at the inner payload OEP.

### 5-4) Dump and rebuild the IAT with Scylla

At OEP:

1. Open **Scylla** (standalone or x64dbg plugin).
2. Attach/select the target process.
3. Click **IAT Autosearch**.
4. Click **Get Imports**; check the table. If entries look invalid, retry autosearch
   with different options.
5. Click **Dump** and save `dump.exe`.
6. Click **Fix Dump** and select `dump.exe`; Scylla writes `dump_fixed.exe`.
7. Open the fixed file in the debugger to test.

> For 64-bit processes, use the 64-bit Scylla build/plugin.

### 5-5) Fixing common dump issues

| Issue | Fix |
|---|---|
| Dump crashes immediately | Did you run `Fix Dump`? Is the IAT rebuilt? |
| `Invalid imports` | Retry IAT Autosearch or define IAT manually |
| Broken section alignment | Check `FileAlignment`/`SectionAlignment` and raw sizes in PE-bear/CFF Explorer |
| Wrong Entry Point | Set EntryPoint manually to the real OEP |
| License/anti-debug dialogs remain | Unpacking does not remove licensing logic |
| Program spawns a child | Target the child process; real code may be unpacked there |

### 5-6) Enigma 4.x+ and Virtual Machine

Newer Enigma versions convert some code to VM bytecode and add strong anti-debug/
anti-dump. A normal dump may contain unreadable or incomplete VM code. Options:

- analyze VM handlers for each important function;
- or analyze behavior with API tracing/hooking instead of full unpacking;
- accept that a "complete clean unpack" is not always possible.

---

## Step 6 — Test and validate the output

After any method:

1. **Test in the VM** (restore snapshot first if needed).
2. **Record hashes** (original, dump, fixed).
3. **Check PE structure** with `verify_output.py` for automatic outputs.
4. **Independent check:** run `emulate_verify.py` for static extraction.
5. **Compare Entry Points:** output EP should match OEP or inner payload entry.
6. **Check strings/imports:** real DLL names should be in the IAT, not small RVAs.
7. **Behavior test:** if the fixed dump runs, compare behavior with the original.

Remember:

- the **static** output of this project stops before IAT resolution; to run it you need
  stage 4 import resolution;
- a **dynamic** Scylla dump should have a resolved IAT and run directly (unless VM/
  anti-debug protections remain).

---

## Step 7 — Troubleshooting

| Symptom / error | Likely cause / action |
|---|---|
| `[UNSUPPORTED] no classic Enigma 1.31 bootstrap pattern found` | Stub is not this family; check version/architecture; use Step 5 |
| `unsupported machine ...` | 64-bit binary; auto scanner is 32-bit only; use x64dbg + Scylla |
| `decompressed payload is not a valid PE image` | Stub matched but compression/key differs in this build; analyze in Unicorn/IDA |
| `could not identify the payload destination section` | Destination template differs; manual analysis |
| `verify_output` says `IAT is unresolved` | Expected; stage 4 is runtime-only |
| `payload_relocated.bin` crashes as `.exe` | It is a memory image; use a dynamic dump + Scylla for an executable |
| x64dbg never stops at EP | Set `bp` manually; enable ScyllaHide; check TLS callbacks |
| Scylla cannot find IAT | Retry IAT Autosearch; stand at the right OEP |
| Dump crashes | Check `Fix Dump`, SectionAlignment, EntryPoint, imports |
| App refuses to run due to license | Unpacking does not remove licensing |
| `ModuleNotFoundError` | `python -m pip install -r requirements.txt` |
| `target not found` | Quote paths or set `ENIGMA_TARGET` |
| `UC_ERR_READ_UNMAPPED` in Unicorn | Missing headers/stack mapping or execution went past the API boundary |
| Hash mismatch without an error | Run `emulate_verify.py` and find the failing checkpoint |

---

## Step 8 — Frequently asked questions

**1) Is there one tool for all Enigma versions?**
No. Enigma 1.x–7.x have different stubs, algorithms, VM and protections. This toolkit
auto-detects the classic 1.31 template; for others, dynamic unpacking (Step 5) is the
most general approach.

**2) Why does the automatic tool not create a runnable executable?**
Enigma builds the IAT at runtime and then jumps to OEP. A static extractor cannot call
Windows APIs in a live process; use dynamic dump + Scylla for a runnable image.

**3) Is static processing safe on unknown files?**
The scripts only read the file and run a CPU emulator on the stub; they do not execute
the target. For dynamic analysis and executing samples, always use a VM.

**4) Does unpacking remove a license/password?**
No. It only frees compressed/encrypted code. Licensing, startup passwords, online
activation and HWID checks are separate logic that may remain.

**5) What is a "memory image"?**
An image where sections sit at their virtual addresses (`PointerToRawData ==
VirtualAddress`). It can be loaded into Ghidra/IDA as raw binary with base =
ImageBase, but it is not built for direct execution.

**6) How do I tell 32-bit from 64-bit?**
`Machine = 0x14c` → 32-bit; `0x8664` → 64-bit. On 64-bit Windows, Task Manager shows
`(32 bit)` next to a 32-bit process.

**7) What if Enigma has multiple layers?**
Follow the bootstrap again; after one unpack you may reach another stub/payload. The
automatic tool extracts one layer up to the IAT; analyze the output again or use the
debugger for further layers.

---

## Appendix

### A) Quick commands

```bat
REM install
python -m pip install -r requirements.txt

REM environment
python scripts\env_check.py "C:\work\app.exe"

REM scan / detect
python scripts\enigma_scan.py "C:\work\app.exe"

REM automatic unpack + Unicorn verification
python scripts\auto_unpack.py "C:\work\app.exe" --emulate

REM verify outputs
python scripts\verify_output.py "C:\work\app.exe"
python scripts\emulate_verify.py "C:\work\app.exe"

REM manual path
python scripts\s1_identify.py "C:\work\app.exe"
python scripts\s2_disasm.py "C:\work\app.exe"
python scripts\s2_find_xor.py "C:\work\app.exe"
python scripts\s3_xor33.py "C:\work\app.exe"

REM everything
run_all.bat "C:\work\app.exe"
```

### B) Project layout

```text
.
├─ README.md
├─ README.fa.md
├─ how-to-unpack-enigma.md
├─ how-to-unpack-enigma.fa.md
├─ requirements.txt
├─ run_all.bat
├─ run_all.sh
├─ scripts/
│  ├─ auto_unpack.py
│  ├─ enigma_stub.py
│  ├─ emulate_verify.py
│  ├─ verify_output.py
│  ├─ enigma_scan.py
│  ├─ env_check.py
│  ├─ common.py
│  ├─ s1_identify.py
│  ├─ s2_disasm.py
│  ├─ s2_find_xor.py
│  └─ s3_xor33.py
└─ out/                    ← git-ignored outputs
```

### C) Glossary

| Term | Meaning |
|---|---|
| **EP / OEP** | Current Entry Point / Original Entry Point of the real program |
| **RVA / VA** | Offset from ImageBase / full virtual address |
| **IAT** | Import Address Table |
| **Relocation** | Adjusting absolute addresses when loaded at another base |
| **HIGHLOW** | Relocation type 3; absolute dword + delta |
| **Memory image** | Mapped image in RVA space (`raw == VA`) |
| **Stub** | Protector's unpacking code at EP |
| **Payload** | Inner program/engine executed after unpacking |
| **Bootstrap** | Small code block decrypting the next block |
| **aPLib** | LZ-style compression family |
| **Dump** | Snapshot of a process's memory image |
| **Scylla** | Dump + IAT rebuild tool |

### D) Ethics and legal notes

- This guide is for **security research, malware analysis, recovering code in software
  you own, and authorized penetration testing**.
- Bypassing licensing/DRM or distributing cracked software may be illegal.
- Run unknown files only inside a VM.
- Check intellectual-property and local laws before publishing anything derived from
  an analysis.

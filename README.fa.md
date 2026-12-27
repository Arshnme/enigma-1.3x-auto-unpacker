# Enigma Protector 1.31 — آنپکر خودکار استاتیک payload

**فارسی** | [English](README.md)

یک جعبه‌ابزار پایتونی خالص که استاب **کلاسیک Enigma Protector 1.31** را برای
برنامه‌های ۳۲ بیتی ویندوز به‌صورت خودکار آنپک می‌کند. این ابزار به بیلد خاصی وابسته
نیست: الگوهای استاب را اسکن می‌کند، تمام RVAها، طول‌ها و کلیدهای XOR را برای هر فایل
جداگانه کشف می‌کند، مراحل استاتیک را برمی‌گرداند و نتیجه را با اجرای دوبارهٔ استاب
اصلی در Unicorn اعتبارسنجی می‌کند. هیچ فایلی روی دیسک تغییر نمی‌کند و اسکریپت‌های
تحلیل هیچ‌وقت فایل هدف را اجرا نمی‌کنند.

> **مستندات**
> - [how-to-unpack-enigma.fa.md](how-to-unpack-enigma.fa.md) — راهنمای کامل فارسی، از اجرای برنامه تا آنپک خودکار، دستی و داینامیک.
> - [how-to-unpack-enigma.md](how-to-unpack-enigma.md) — کامل English walkthrough.
> - [README.md](README.md) — نسخهٔ English همین فایل.

---

## چه کاری انجام می‌دهد؟

- **کشف خودکار ساختار استاب** — PE را از Entry Point واقعی می‌خواند و قالب‌های
  bootstrap را که Base را پیدا می‌کنند، بلوک کد بعدی را رمزگشایی می‌کنند و به آن
  می‌پرند اسکن می‌کند.
- **پیدا کردن پارامترهای هر فایل** — کلیدهای XOR، طول مراحل، RVA/اندازهٔ BLOB،
  سکشن مقصد payload و محل مراحل relocation/import همه از خود استاب خوانده می‌شوند؛
  هیچ هش بیلد، نام فایل یا آدرس ثابتی در استخراج‌کننده وجود ندارد.
- **برگرداندن زنجیرهٔ استاتیک** — XOR بایتی مرحلهٔ ۱؛ XOR دوردیفهٔ BLOB؛ دیکامپرس
  LZ77 سبک aPLib؛ fix-upهای `E8/E9` و `FF 25`؛ relocationهای HIGHLOW با delta
  مخصوص لودر.
- **تولید خروجی‌های تحلیل** — تصاویر مپ‌شدهٔ payload، کد رمزگشایی‌شدهٔ مرحلهٔ ۱ و
  گزارش JSON/متنی با تمام ثابت‌های کشف‌شده و SHA-256 هر مرحله.
- **اعتبارسنجی مستقل** — `emulate_verify.py` PE اصلی را همراه با هدرها مپ می‌کند،
  استاب اصلی را در Unicorn اجرا می‌کند و حافظهٔ payload را در دو checkpoint با
  خروجی پایتون مقایسه می‌کند.
- **اعلام صریح عدم پشتیبانی** — اگر استاب با الگو نخواند، `[UNSUPPORTED]` با دلیل
  چاپ می‌شود؛ ابزار هرگز کورکورانه نمی‌نویسد و ادعا نمی‌کند نسل دیگری از Enigma
  پشتیبانی می‌شود.
- **IAT را حل نمی‌کند** — مرحلهٔ ۴ در پروسهٔ زندهٔ ویندوز `GetModuleHandleA`،
  `LoadLibraryA` و `GetProcAddress` را صدا می‌زند. بنابراین payload استخراج‌شده یک
  **تصویر حافظهٔ مپ‌شده با IAT حل‌نشده** است، نه فایل `.exe` مستقل و قابل‌اجرا.

---

## جریان کامل — از یک دستور تا payload اعتبارسنجی‌شده

`auto_unpack.py --emulate` کل خط لولهٔ استاتیک و بررسی مستقل Unicorn را اجرا می‌کند.
اجرای نمونه حدود ۱.۵ ثانیه طول می‌کشد؛ زمان دقیق به اندازهٔ نمونه بستگی دارد.

```text
auto_unpack.py "C:\work\app.exe" --emulate
│
├─ ① خواندن PE + مپ به فضای RVA (هدرها + سکشن‌ها + دنبالهٔ مجازی صفر)
│
├─ ② اسکن نزدیک Entry Point برای امضای bootstrap
│     mov eax, EP | add eax, ebp | add eax, <off> | mov ecx, <len>
│     mov edx, <key_imm> | xor [eax], dl | inc eax | dec ecx | jne | jmp <code>
│     → region_rva، length، key = key_imm & 0xFF، code_start
│
├─ ③ رمزگشایی کد مرحلهٔ ۱؛ اسکن آن برای:
│     • BLOB setup:  push len | push rva | add [esp], ebp | push dword_key | call
│     • مقصد: mov eax, section_index | mov edx, 0x28 | mul edx ...
│     • bootstrap مرحلهٔ ۳ (همان قالب bootstrap)
│
├─ ④ رمزگشایی بلوک مرحلهٔ ۳ با کلید بایتی؛ پیدا کردن bootstrap مرحلهٔ ۴
│
├─ ⑤ استخراج:
│     BLOB → XOR دوردیفه → دیکامپرس LZ77 سبک aPLib → تصویر payload
│     → fix-upهای E8/E9 و FF 25
│
├─ ⑥ relocation:
│     load_base = loader.ImageBase + destination_section.VirtualAddress
│     delta     = load_base − payload.ImageBase
│     اعمال تمام ورودی‌های IMAGE_REL_BASED_HIGHLOW
│
├─ ⑦ بررسی هدر payload، محاسبهٔ Entry VA، نوشتن:
│     payload_unrelocated.bin · payload_relocated.bin · stub_stage1.bin
│     unpack_report.json · unpack_report.txt
│
├─ ⑧ verify_output.py (اختیاری)
│     هش‌ها، فیلدهای PE، relocationها، IAT حل‌نشده، چیدمان memory-image
│
└─ ⑨ اعتبارسنجی با Unicorn (--emulate)
      استاب اصلی از EP واقعی → stage3.code_start → stage4.code_start
      هش payload باید با خروجی پایتون برابر باشد
```

### توضیح مرحله‌به‌مرحله

1. **مپ کردن تصویر.** فایل خوانده، به‌عنوان PE32 تجزیه و به یک بافر RVA-space مپ
   می‌شود: هدرهای PE در آفست صفر، هر سکشن از `PointerToRawData` به `VirtualAddress`
   کپی می‌شود و دنبالهٔ مجازی صفر می‌ماند.
2. **پیدا کردن bootstrap اول.** اسکنر قالب تکرارشوندهٔ
   `mov eax, <EP>; add eax, ebp; add eax, <offset>; mov ecx, <length>;
   mov edx, <key>; xor [eax], dl; ...; jne; jmp` را نزدیک Entry Point می‌یابد.
   کم‌بایت immediate همان کلید مؤثر XOR بایتی است که `xor ..., dl` استفاده می‌کند.
3. **رمزگشایی مرحلهٔ ۱.** بلوک کد مرحلهٔ ۱ با آن بایت XOR می‌شود. کد آن چند بایت
   بعد از شروع ناحیه آغاز می‌شود (bootstrap از روی چهار بایت آشغال می‌پرد) و شامل
   پارامترهای BLOB و یک bootstrap دوم با همان قالب است.
4. **پیدا کردن BLOB و مقصد.** الگوی `push <length>; push <rva>; add [esp], ebp;
   push <dword_key>; call` BLOB فشرده را می‌دهد؛ پیمایش جدول سکشن با `mul 0x28`
   ایندکس و RVA سکشن مقصد را مشخص می‌کند.
5. **رمزگشایی مرحلهٔ ۳ و پیدا کردن مرحلهٔ ۴.** همان امضای bootstrap در متن
   رمزگشایی‌شدهٔ مرحلهٔ ۱، ناحیه، طول و کلید مرحلهٔ ۳ را می‌دهد. XOR روی آن بلوک،
   bootstrap مرحلهٔ ۴ را با همان قالب آشکار می‌کند.
6. **استخراج payload.** BLOB دوردیفه‌به‌دوردیفه XOR می‌شود، با دیکامپرسور سبک
   aPLib باز می‌شود و از pass اصلاح اشاره‌گرها عبور می‌کند.
7. **اعمال relocation.** payload برای `ImageBase` اعلام‌شدهٔ خودش ساخته شده، در
   حالی که لودر آن را در `loader.ImageBase + destination_section.VirtualAddress`
   می‌نویسد. ورودی‌های HIGHLOW مقدار
   `delta = load_base - payload.ImageBase` را می‌گیرند.
8. **نوشتن و گزارش.** هر دو تصویر payload، کد رمزگشایی‌شدهٔ مرحلهٔ ۱ و گزارشی شامل
   تمام ثابت‌های کشف‌شده و SHA-256 در `out/` نوشته می‌شوند.
9. **اعتبارسنجی.** `verify_output.py` سازگاری گزارش/فایل‌ها و ساختار PE را چک
   می‌کند. `emulate_verify.py` استاب اصلی را در Unicorn اجرا می‌کند و حافظهٔ payload
   را بعد از fix-up و بعد از relocation مقایسه می‌کند.

```text
≈ 0.0 s   کشف ساختار از روی امضاها
≈ 0.1 s   XOR + دیکامپرس LZ + fix-up + relocation
≈ 0.7 s   نوشتن خروجی‌ها
≈ 0.9 s   رسیدن Unicorn به stage3.code_start → payload برابر تصویر fixed
≈ 1.0 s   رسیدن Unicorn به stage4.code_start → payload برابر تصویر relocated
بعد از آن payload برای تحلیل استاتیک آماده است (IAT هنوز حل نشده)
```

---

## ساختار مخزن

```text
enigma-github/
├── README.md                     # همین فایل به انگلیسی
├── README.fa.md                  # نسخهٔ فارسی
├── how-to-unpack-enigma.md       # راهنمای کامل انگلیسی (از صفر تا payload)
├── how-to-unpack-enigma.fa.md    # راهنمای کامل فارسی
├── requirements.txt              # pefile، capstone، unicorn
├── run_all.bat                   # خط لولهٔ یک‌کلیکی ویندوز (مسیر هدف را می‌گیرد)
├── run_all.sh                    # همان برای Git Bash / شل‌های یونیکس
├── .gitignore                    # نادیده گرفتن out/، __pycache__، virtualenvها
└── scripts/
    ├── auto_unpack.py            # CLI اصلی: کشف → آنپک → بررسی اختیاری Unicorn
    ├── enigma_stub.py            # امضاها، کشف خودکار، XOR/LZ/fix-up/relocation
    ├── emulate_verify.py         # استاب اصلی در Unicorn، دو checkpoint هش
    ├── verify_output.py          # سازگاری گزارش/فایل + بررسی PE/relocation/IAT
    ├── enigma_scan.py            # تشخیص فقط‌خواندنی نشانه‌های Enigma و پشتیبانی
    ├── env_check.py              # Python، کتابخانه‌ها، هدف، تشخیص استاب
    ├── common.py                 # تجزیهٔ PE، نگاشت RVA، هش، پیدا کردن هدف
    ├── s1_identify.py            # مرحلهٔ ۱: سکشن‌ها/ایمپورت‌ها + خلاصهٔ کشف
    ├── s2_disasm.py              # مرحلهٔ ۲: دیس‌اسمبل EP با دنبال کردن jump + کد مرحلهٔ ۱
    ├── s2_find_xor.py            # مرحلهٔ ۲b: شکار کلیدهای immediate در سه snapshot
    └── s3_xor33.py               # مرحلهٔ ۳: رمزگشایی و ذخیرهٔ کد مرحلهٔ ۱
```

---

## شروع سریع

### پیش‌نیازها

- Python **3.10+**
- `pefile`، `capstone`، `unicorn` (از `requirements.txt` نصب می‌شوند)
- یک فایل اجرایی ۳۲ بیتی ویندوز که با استاب کلاسیک Enigma 1.31 محافظت شده باشد

```bat
python -m pip install -r requirements.txt
```

ابزارهای اختیاری برای تحلیل عمیق‌تر: x64dbg/x32dbg، Scylla، ScyllaHide،
Detect It Easy، PE-bear/CFF Explorer، Ghidra/IDA و یک VM ویندوزی.

### اجرا

```bat
python scripts\auto_unpack.py "C:\work\app.exe" --emulate
```

یا کل خط لوله:

```bat
run_all.bat "C:\work\app.exe"
```

در Git Bash / شل یونیکس:

```bash
python -m pip install -r requirements.txt
bash run_all.sh "/path/to/app.exe"
```

اگر مسیری داده نشود، اسکریپت‌ها از متغیر محیطی `ENIGMA_TARGET` استفاده می‌کنند؛
در ترمینال تعاملی می‌توانند مسیر را بپرسند.

### نمونهٔ اجرا (مقادیر برای هر هدف متفاوت است)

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

### خروجی‌ها

| فایل | توضیح |
|---|---|
| `out/payload_relocated.bin` | payload بعد از fix-up و relocation؛ تصویر حافظهٔ مپ‌شده برای تحلیل |
| `out/payload_unrelocated.bin` | payload بعد از دیکامپرس، قبل از fix-up |
| `out/stub_stage1.bin` | بلوک کد مرحلهٔ ۱ بعد از XOR |
| `out/unpack_report.json` | گزارش کامل ماشین‌خوان: ساختار، کلیدها، هش‌ها، هدر payload |
| `out/unpack_report.txt` | نسخهٔ خوانای همان گزارش |

با `--out-dir DIR` می‌توان مسیر خروجی را عوض کرد. پوشهٔ `out/` در git نادیده گرفته
می‌شود.

---

## نحوهٔ کار

### خط لوله در یک نگاه

| # | مورد کشف‌شده | چه اتفاقی می‌افتد |
|---|---|---|
| 1 | bootstrap نقطهٔ ورود | قالب `mov/add/add/mov/mov/xor-loop` ناحیه، طول، کلید بایتی و شروع کد مرحلهٔ ۱ را می‌دهد |
| 2 | متن رمزگشایی‌شدهٔ مرحلهٔ ۱ | `push length; push rva; add [esp], ebp; push dword_key; call` BLOB را می‌دهد؛ پیمایش جدول سکشن مقصد را |
| 3 | متن رمزگشایی‌شدهٔ مرحلهٔ ۱ | همان قالب bootstrap بلوک مرحلهٔ ۳ را می‌دهد |
| 4 | متن رمزگشایی‌شدهٔ مرحلهٔ ۳ | همان قالب بلوک مرحلهٔ ۴ را می‌دهد |
| 5 | مرحلهٔ ۲a | XOR دوردیفه روی BLOB (`len >> 2` dword) |
| 6 | مرحلهٔ ۲b | دیکامپرس LZ77 سبک aPLib به تصویر payload |
| 7 | مرحلهٔ ۲c | fix-upهای اشاره‌گر `E8/E9` rel32 و `FF 25` disp32 |
| 8 | مرحلهٔ ۳ | relocationهای HIGHLOW با `delta = load_base - payload.ImageBase` |
| 9 | مرحلهٔ ۴ | حل‌کنندهٔ ایمپورت **پیدا می‌شود ولی اجرا نمی‌شود**؛ Entry Point از هدر PE payload حساب می‌شود |

### هر آدرس چطور پیدا می‌شود؟

هیچ RVA، طول یا کلیدی هاردکد نشده است. اسکنر همان مسیری را در PE و استاب طی می‌کند
که خود لودر استفاده می‌کند:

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

| فیلد | کجا | برای چه |
|---|---|---|
| `e_lfanew` | آفست فایل `0x3C` | پیدا کردن NT headers و تمام فیلدهای بعدی |
| `AddressOfEntryPoint` | `e_lfanew + 0x28` | RVA جست‌وجوی امضای bootstrap |
| `ImageBase` | `e_lfanew + 0x34` (PE32) | ساخت آدرس‌های VA و محاسبهٔ delta relocation |
| `SizeOfImage` | `e_lfanew + 0x50` | اندازهٔ تصویر مپ‌شده / تخصیص Unicorn |
| `SizeOfHeaders` | `e_lfanew + 0x54` | کپی هدرها در تصویر مپ‌شده (لازم برای شبیه‌سازی) |
| جدول سکشن | `e_lfanew + 0xF8 + i*0x28` | سکشن مقصد، نگاشت RVA، تحلیل پرچم صفر |
| `DataDirectory[5]` | `e_lfanew + 0xA0` (PE32) | جدول relocation payload |

سه قالب امضای `enigma_stub.py`:

| امضا | بایت‌ها | خروجی |
|---|---|---|
| Bootstrap | `B8 <ep> 03 C5 81 C0 <off> B9 <len> BA <keyimm> 30 10 40 49 0F 85 <rel32> E9 <rel32>` | `region_rva = ep + off`، `length`، `key = keyimm & 0xFF`، `code_start` |
| BLOB setup | `68 <len> 68 <rva> 01 2C 24 68 <key> E8` | RVA، طول و کلید XOR دوردیفهٔ BLOB |
| Destination | `B8 <idx> BA 28 00 00 00 F7 E2 03 C8 8B 81 0C 00 00 00 03 C5` | ایندکس سکشن مقصد → `sections[idx].VirtualAddress` |

هر کاندید bootstrap قبل از استفاده اعتبارسنجی می‌شود: immediate باید با Entry Point
PE برابر باشد، `jmp` باید `E9 rel32` باشد، ناحیه باید داخل تصویر مپ‌شده باشد و
شروع کد باید چند بایت بعد از شروع ناحیه باشد. این کار داده‌هایی را که شبیه کد هستند
رد می‌کند.

### مرحلهٔ ۱ — bootstrap و XOR بایتی

بلوک EP بدون relocation آدرس Base واقعی را حساب می‌کند:

```asm
pushad
call self_next          ; آدرس بازگشت مطلق را push می‌کند
pop  ebp
sub  ebp, 0x10
sub  ebp, <EP_RVA>      ; ebp = ImageBase واقعی
...
mov  eax, <EP_RVA>
add  eax, ebp
add  eax, <region_off>  ; RVA ناحیه
mov  ecx, <length>
mov  edx, <key_imm>     ; حلقه فقط از DL استفاده می‌کند
xor  byte ptr [eax], dl
inc  eax
dec  ecx
jne  back
jmp  <code_start>       ; از روی چهار بایت آشغال شروع ناحیه می‌پرد
```

اسکنر `<region_off>`، `<length>` و `<key_imm>` را از بایت‌های دستورها بیرون می‌کشد
و `key = key_imm & 0xFF` را استفاده می‌کند. بلوک رمزگشایی‌شده در `stub_stage1.bin`
ذخیره می‌شود.

### BLOB — XOR دوردیفه

داخل متن رمزگشایی‌شدهٔ مرحلهٔ ۱، بازکنندهٔ BLOB آرگومان‌ها را به این ترتیب push می‌کند:

```asm
push <blob_length>
push <blob_rva>
add  dword ptr [esp], ebp        ; RVA → VA
push <dword_key>
call xor_loop
```

حلقه `shr ecx, 2` و سپس `xor dword ptr [edx], eax` دارد؛ پس فقط dwordهای کامل
little-endian تغییر می‌کنند. پایتون با `len >> 2` همین رفتار را دارد؛ بایت‌های
باقیمانده (اگر طول بر چهار بخش‌پذیر نباشد) دست‌نخورده می‌مانند.

### دیکامپرسور

payload با نوعی LZ77 سبک aPLib فشرده شده است. خوانندهٔ بیت آن از صف با بیت نشانه
(sentinel) استفاده می‌کند — وقتی صف به صفر شیفت کرد، بایت بعدی ورودی به‌صورت
`(byte << 1) | 1` بارگذاری می‌شود تا همیشه هفت بیت داده به‌علاوهٔ یک نشانه داشته
باشیم.

| توکن | معنا |
|---|---|
| `0` | بایت literal |
| `10` | match بلند: فاصلهٔ کدشده (یا تکرار فاصلهٔ قبلی) + طول کدشده |
| `110` | کپی کوتاه: `distance = b >> 1`، `length = 2 + (b & 1)`؛ `distance == 0` نشانهٔ پایان |
| `111` + ۴ بیت | کپی یک بایت از فاصلهٔ `1..15`؛ صفر مطلق بایت `0x00` تولید می‌کند |

جزئیاتی که باید دقیقاً یکی باشند:

- state اولیه `2` است و بعد از match `1` می‌شود؛ مقدار کدشدهٔ فاصله این state را کم
  می‌کند.
- مقدار صفر یعنی تکرار آخرین فاصله.
- تنظیم طول کپی: `+1` برای فاصلهٔ `>= 32000`، `+1` برای `>= 1280` و `+2` برای
  فاصلهٔ `< 128`.
- کد چهاربیتی صفر بایت صفر تولید می‌کند، نه کپی بایت قبلی.

### pass اصلاح اشاره‌گرها

لودر دو نوع operand را در تصویر payload اصلاح می‌کند:

- `E8`/`E9` (`call`/`jmp rel32`): آفست جاری اسکن از disp32 کم می‌شود؛ ۵ بایت جلو.
- `FF 25` (`jmp [disp32]`): یک شمارندهٔ نزولی که از صفر شروع شده و با هر برخورد ۴
  کم می‌شود از disp32 کم می‌شود؛ ۶ بایت جلو.
- هر چیز دیگر: ۱ بایت جلو.

اسکن بودجهٔ `remaining = len(image) - 5` را مصرف می‌کند و همان طول دستورها را کم
می‌کند؛ دقیقاً مطابق شرط پایان استاب.

### Relocationها

payload برای `ImageBase` اعلام‌شده‌اش لینک شده، ولی لودر آن را در این آدرس اجرا
می‌کند:

```text
load_base = loader.ImageBase + destination_section.VirtualAddress
delta     = load_base - payload.ImageBase
```

دایرکتوری relocation از `DataDirectory[5]` (`e_lfanew + 0xA0` برای PE32) خوانده
می‌شود و بلوک‌به‌بلوک تا بلوک با page RVA صفر جلو می‌رود. فقط ورودی‌های نوع `3`
(`IMAGE_REL_BASED_HIGHLOW`) پردازش می‌شوند: `delta` به dword در
`page_rva + offset` اضافه می‌شود. بعضی payloadها فیلد `Size` دایرکتوری را صفر
می‌گذارند؛ مانند استاب، پیمایشگر آن را نادیده می‌گیرد و با page صفر متوقف می‌شود.

### چرا IAT حل نمی‌شود؟

مرحلهٔ ۴ توسط اسکنر پیدا می‌شود (تا محل آن گزارش شود و کدش برای بررسی رمزگشایی
شود)، ولی استخراج‌کننده آن را اجرا نمی‌کند. آن مرحله سه API را از IAT خود لودر
صدا می‌زند:

- `GetModuleHandleA` / `LoadLibraryA` برای هر DLL ایمپورت‌شده،
- `GetProcAddress` برای هر نام یا ordinal،
- نوشتن آدرس‌های حل‌شده در Import Address Table payload.

این APIها به پروسهٔ زندهٔ ویندوز (یا stubهای API در شبیه‌ساز) نیاز دارند. در تصویر
استخراج‌شده، slotهای IAT هنوز RVAهای کوچک به رکوردهای hint/name دارند؛ مثلاً مقداری
مثل `0x26da16` به‌جای آدرس یک API. به همین دلیل خروجی یک memory image مپ‌شده است،
نه فایل اجرایی.

### تحویل و Entry Point payload

استاب در پایان رجیسترها را آماده و به Entry Point payload پرش می‌کند:

```asm
mov eax, [esi + 0x3C]          ; payload e_lfanew
mov eax, [eax + esi + 0x28]    ; payload AddressOfEntryPoint
add eax, esi                   ; payload_base + RVA
jmp eax
```

ابزار همین مقدار را از هدر payload استخراج‌شده حساب می‌کند و
`entry_va = load_base + payload.AddressOfEntryPoint` را بدون اجرا گزارش می‌دهد.

### اعتبارسنجی با Unicorn

`emulate_verify.py` PE اصلی را **همراه با هدرها** مپ می‌کند و استاب واقعی را از
Entry Point تا دو checkpoint اجرا می‌کند:

| Checkpoint | معنا | payload مورد انتظار |
|---|---|---|
| `stage3.code_start_rva` | بعد از مرحلهٔ ۱، ۲a/۲b/۲c و رمزگشایی کد مرحلهٔ ۳ | payload بعد از fix-up (unrelocated) |
| `stage4.code_start_rva` | بعد از relocationهای مرحلهٔ ۳ و رمزگشایی کد مرحلهٔ ۴ | payload بعد از relocation |

هدرها حیاتی هستند: اگر `SizeOfHeaders` بایت اول فایل در آفست صفر کپی نشود، استاب
`e_lfanew = 0` می‌خواند و payload را در آدرس اشتباه می‌نویسد. شبیه‌ساز یک استک
۲ مگابایتی مپ می‌کند، `ESP` را تنظیم می‌کند و قبل از اولین دستور حل‌کنندهٔ ایمپورت
متوقف می‌شود (بدون نیاز به APIهای ویندوز).

---

## گزارش اعتبارسنجی

`verify_output.py` این موارد را چک می‌کند:

| بررسی | چه چیزی را ثابت می‌کند |
|---|---|
| SHA-256/اندازهٔ هدف با گزارش | گزارش مربوط به همین فایل ورودی است |
| اندازه و SHA-256 خروجی‌ها | خروجی‌ها با مراحل گزارش‌شده می‌خوانند |
| هدر MZ/PE، EP، ImageBase، SizeOfImage، تعداد سکشن‌ها | هدر payload سالم است |
| تعداد export/import/relocation | جدول‌های PE از تصویر پردازش‌شده خوانده شده‌اند |
| اولین slot IAT یک RVA کوچک است | IAT حل نشده (مرحلهٔ ۴ اجرا نشده) |
| `PointerToRawData == VirtualAddress` | خروجی یک memory image مپ‌شده است |
| EP در سکشنی با `Characteristics=0` است | تصویر مستقیماً قابل‌اجرا نیست |

نمونهٔ نتیجه روی نمونهٔ توسعه:

```text
RESULT: 15/15 checks passed
VERDICT: STATIC EXTRACTION VERIFIED
         The output is a mapped payload memory image, not a
         standalone executable; its IAT is still unresolved.
```

اجرای دوباره در Unicorn:

```text
[PASS] after stage 1/2 (unrelocated payload)   sha256 dd201cc2...
[PASS] after stage 3 (relocated payload)       sha256 267eff1b...
VERDICT: Unicorn ground truth == Python static extractor
```

آنپکر خودکار روی یک ماتریس تست از کپی‌ها اجرا شد: تغییر بایت‌های DOS stub، تغییر
TimeDateStamp، تغییر نام سکشن‌ها، اضافه‌کردن overlay، مسیر تغییرنام‌یافته با فاصله،
و استفاده از `ENIGMA_TARGET`؛ همهٔ واریانت‌های معتبر همان هش‌های payload را تولید
کردند. یک پروتکتور متفاوت، فایل غیر-PE، فایل ناقص و فایل خالی هم همگی با پیام
تمیز `[UNSUPPORTED]` (کد خروج ۲) متوقف شدند. یعنی هیچ قفلی روی نام یا هش ورودی
وجود ندارد و ورودی‌های نامعتبر به‌صورت امن رد می‌شوند.

---

## دامنه و محدودیت‌ها

| حوزه | پشتیبانی | توضیح |
|---|---|---|
| خانوادهٔ استاب کلاسیک Enigma 1.31 (۳۲ بیتی) | ✅ | کشف خودکار بر اساس امضا |
| استخراج مرحلهٔ ۱ / ۲a / ۲b / ۲c / ۳ | ✅ | پیاده‌سازی بایت‌به‌بایت پایتون |
| اعمال relocation | ✅ | HIGHLOW نوع ۳ |
| اعتبارسنجی Unicorn | ✅ | دو checkpoint در برابر استاب اصلی |
| حل IAT مرحلهٔ ۴ | ❌ | فقط در پروسهٔ زندهٔ ویندوز |
| خروجی مستقل قابل‌اجرا | ❌ | payload یک memory image مپ‌شده است |
| قالب‌های Enigma 2.x–3.x | ❌ | از جریان داینامیک راهنما استفاده کن |
| Enigma 4.x–7.x (VM/mutation) | ❌ | تحلیل هدفمند داینامیک/رفتاری |
| فایل‌های محافظت‌شدهٔ ۶۴ بیتی | ❌ | اسکنر خودکار فقط ۳۲ بیتی است |
| لایه‌های تودرتوی داخل payload | ❌ | payload را جداگانه استخراج/تحلیل کن |

---

## عیب‌یابی

| نشانه | علت / اقدام |
|---|---|
| `[UNSUPPORTED] no classic Enigma 1.31 bootstrap pattern found` | نسخه/قالب متفاوت Enigma یا پک‌نشده با این استاب؛ از جریان داینامیک راهنما استفاده کن |
| `unsupported machine 0x8664` | فایل ۶۴ بیتی است؛ از x64dbg + Scylla استفاده کن |
| `decompressed payload is not a valid PE image` | استاب تطبیق خورد ولی فشرده‌سازی/کلید این بیلد فرق دارد؛ در Unicorn/IDA بررسی کن |
| `could not identify the payload destination section` | قالب مقصد متفاوت است؛ تحلیل دستی لازم است |
| `verify_output` می‌گوید `IAT is unresolved` | طبیعی است؛ مرحلهٔ ۴ فقط در runtime انجام می‌شود |
| `payload_relocated.bin` با پسوند `.exe` کرش می‌کند | memory image است؛ برای فایل اجرایی dump داینامیک + Scylla بگیر |
| `ModuleNotFoundError` | `python -m pip install -r requirements.txt` |
| `target not found` | مسیرهای دارای فاصله را در `"..."` بگذار یا `ENIGMA_TARGET` را ست کن |
| `UC_ERR_READ_UNMAPPED` در Unicorn | نگاشت هدر/استک ناقص است یا اجرا از مرز API گذشته |

---

## پرسش‌های متداول

**آیا این یک آنپکر جهانی Enigma است؟** نه. خانوادهٔ استاب کلاسیک Enigma 1.31 را
خودکار پوشش می‌دهد؛ نسل‌های جدیدتر و لودرهای Virtualized به روش‌های دستی/داینامیک
راهنما نیاز دارند.

**چرا ابزار فایل `.exe` قابل‌اجرا نمی‌سازد؟** چون Enigma ایمپورت‌ها را در runtime
حل می‌کند. استخراج‌کنندهٔ استاتیک می‌تواند payload مپ‌شده را بازیابی کند، ولی ساخت
تصویر قابل‌اجرا به حل زندهٔ ایمپورت‌ها (`GetModuleHandleA` / `LoadLibraryA` /
`GetProcAddress`) یا بازسازی IAT از روی dump نیاز دارد.

**روی بیلد دیگری از همان نسخهٔ Enigma کار می‌کند؟** ابزار تمام آدرس‌ها، طول‌ها و
کلیدها را با امضا از استاب می‌خواند؛ پس قالب مشابه با مقادیر متفاوت پشتیبانی
می‌شود. اگر خود قالب فرق کند، `[UNSUPPORTED]` گزارش می‌دهد و فایل خراب تولید نمی‌کند.

**می‌توانم payload را در Ghidra/IDA تحلیل کنم؟** بله:
`payload_relocated.bin` را به‌عنوان raw binary (یا PE اگر ابزارت memory-layout را
بپذیرد) با base برابر `ImageBase` گزارش‌شده باز کن؛ توجه کن که چند سکشن
`Characteristics = 0` دارند و IAT هنوز حل نشده است.

**فایل ورودی تغییر می‌کند؟** نه. فقط خوانده می‌شود و خروجی‌ها در `out/` (یا
`--out-dir`) نوشته می‌شوند؛ فایل ورودی اجرا نمی‌شود.

---

## یادداشت‌ها و اخلاق

- **هیچ چیزی روی دیسک تغییر نمی‌کند**؛ فایل اجرایی ورودی فقط خوانده می‌شود.
- اسکریپت‌های تحلیل استاتیک هستند، به‌جز شبیه‌سازی CPU با Unicorn روی استاب اصلی؛
  برنامهٔ محافظت‌شده را اجرا نمی‌کنند.
- این جعبه‌ابزار برای پژوهش امنیتی، آموزش مهندسی معکوس و نرم‌افزاری است که مجوز
  تحلیل آن را داری. آنپک کردن برای دور زدن لایسنس یا توزیع نسخهٔ کرک‌شده ممکن است
  ناقض قانون و حقوق سازنده باشد.

---

## پیوندها

- راهنمای کامل فارسی: [how-to-unpack-enigma.fa.md](how-to-unpack-enigma.fa.md)
- راهنمای کامل انگلیسی: [how-to-unpack-enigma.md](how-to-unpack-enigma.md)
- README انگلیسی: [README.md](README.md)

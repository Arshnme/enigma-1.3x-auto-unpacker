# Enigma 1.31 Unpack Toolkit

ابزار **آنپک استاتیک خودکار** برای برنامه‌های ۳۲ بیتی که با استاب کلاسیک
**Enigma Protector 1.31** بسته‌بندی شده‌اند.

این ابزار آدرس‌ها، طول‌ها و کلیدهای XOR را از روی الگوهای خود استاب پیدا می‌کند
و به هیچ بیلد یا نام فایل خاصی وابسته نیست.

> ⚠️ **محدودهٔ واقعی ابزار**
> - فقط استاب کلاسیک Enigma 1.31 (خانوادهٔ ۳۲ بیتی) را به‌صورت خودکار تشخیص می‌دهد.
> - نسخه‌های جدیدتر Enigma، استاب‌های متفاوت یا لودرهای Virtualized را پشتیبانی نمی‌کند.
> - **IAT را حل نمی‌کند** (مرحلهٔ ۴ در پروسهٔ زنده انجام می‌شود). خروجی یک
>   **memory image** است، نه فایل `.exe` مستقل و قابل‌اجرا.
> - روی نمونهٔ در دسترس توسعه تست شده است؛ «تضمین همهٔ بیلدها» ممکن نیست. اگر
>   الگوی استاب فایل هدف پیدا نشود، ابزار صریح `[UNSUPPORTED]` اعلام می‌کند.

## شروع سریع

پیش‌نیاز: Python 3.10 یا بالاتر.

```bat
python -m pip install -r requirements.txt
run_all.bat "C:\work\app.exe"
```

یا مرحله‌به‌مرحله:

```bat
python scripts\env_check.py "C:\work\app.exe"
python scripts\auto_unpack.py "C:\work\app.exe" --emulate
python scripts\verify_output.py "C:\work\app.exe"
python scripts\emulate_verify.py "C:\work\app.exe"
```

در Git Bash:

```bash
python -m pip install -r requirements.txt
bash run_all.sh "/path/to/app.exe"
```

فایل هدف را می‌توان با متغیر محیطی هم داد:

```bat
set ENIGMA_TARGET=C:\work\app.exe
python scripts\auto_unpack.py
```

## خروجی‌ها

همهٔ خروجی‌ها در `out/` ساخته می‌شوند:

| فایل | توضیح |
|---|---|
| `out/payload_relocated.bin` | تصویر payload بعد از fix-up و relocation (آمادهٔ تحلیل، غیرقابل‌اجرا به‌تنهایی) |
| `out/payload_unrelocated.bin` | تصویر payload بعد از depack و قبل از fix-up |
| `out/stub_stage1.bin` | کد مرحلهٔ ۲ که بعد از XOR مرحلهٔ ۱ خوانا شده |
| `out/unpack_report.json` | گزارش کامل: الگوی کشف‌شده، کلیدها، هش‌ها، اطلاعات PE |
| `out/unpack_report.txt` | همان گزارش به‌صورت خوانا |

> `out/payload_relocated.bin` را با پسوند `.exe` اجرا نکن؛ IAT آن هنوز RVA است
> و چند سکشن آن `Characteristics = 0` دارند.

## اسکریپت‌ها

| اسکریپت | کار |
|---|---|
| `scripts/auto_unpack.py` | **آنپکر خودکار:** تشخیص الگوی استاب → استخراج → گزارش؛ با `--emulate` اعتبارسنجی Unicorn |
| `scripts/enigma_stub.py` | هستهٔ تشخیص و استخراج: پیدا کردن bootstrapها، XOR، LZ، fix-up، relocation |
| `scripts/emulate_verify.py` | اجرای استاب اصلی در Unicorn و مقایسهٔ هش payload در دو checkpoint |
| `scripts/verify_output.py` | بررسی سازگاری گزارش و فایل‌ها، ساختار PE، relocation، IAT حل‌نشده و memory-image بودن |
| `scripts/enigma_scan.py` | تشخیص نشانه‌های Enigma و اعلام پشتیبانی یا عدم پشتیبانی خودکار |
| `scripts/env_check.py` | چک Python، کتابخانه‌ها، فایل هدف و تشخیص الگو |
| `scripts/s1_identify.py` | شناسایی PE، سکشن‌ها، ایمپورت‌ها و الگوی استاب |
| `scripts/s2_disasm.py` | دیس‌اسمبل EP با دنبال کردن jumpها + دیس‌اسمبل کد رمزگشایی‌شدهٔ مرحلهٔ ۱ |
| `scripts/s2_find_xor.py` | شکار کلیدهای XOR از immediates در سه مرحله |
| `scripts/s3_xor33.py` | رمزگشایی و ذخیرهٔ بلوک کد مرحلهٔ ۱ |

## ساختار مخزن

```text
.
├─ README.md
├─ how-to-unpack-enigma.md      ← آموزش کامل و عمومی برای همهٔ برنامه‌ها
├─ requirements.txt
├─ run_all.bat / run_all.sh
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
└─ out/                         ← خروجی اجرا (در git ignore)
```

## آموزش کامل

برای یادگیری گام‌به‌گام از صفر — از اجرای اولیهٔ برنامه در محیط ایزوله تا
تشخیص، آنپک خودکار، آنپک دستی، آنپک داینامیک با x64dbg + Scylla و رفع خطاها:

➡️ **[how-to-unpack-enigma.md](how-to-unpack-enigma.md)**

## یادداشت

این پروژه برای تحلیل امنیتی، پژوهش و برنامه‌هایی که مجوز تحلیل آن‌ها را داری
تهیه شده است. مسئولیت استفاده بر عهدهٔ کاربر است.

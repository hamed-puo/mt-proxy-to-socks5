# MTProxy / VLESS / Shadowsocks → SOCKS5

پنل وب (پیش‌فرض روی پورت **54655**) که لینک پروکسی MTProto تلگرام را می‌گیرد و روی همین سرور یک SOCKS5 با یوزر/پسورد می‌سازد، و لینک‌های `https://t.me/socks?...`، `tg://socks?...` و `socks5://user:pass@host:port` را برمی‌گرداند.

> - کانفیگ **MTProto**: فقط ترافیک خود تلگرام (اپ تلگرام، Pyrogram، Telethon) از آن رد می‌شود.
> - کانفیگ **VLESS** (`vless://...`؛ انتقال tcp، ws، grpc، httpupgrade، xhttp؛ امنیت none، tls، reality؛ رمزنگاری VLESS مثل mlkem768x25519plus): هر ترافیک TCP، از جمله Bot API و مرورگر.
> - کانفیگ **Shadowsocks** (`ss://...`؛ روش‌های AEAD و 2022 مثل 2022-blake3-aes-256-gcm، بدون plugin): مثل VLESS، هر ترافیک TCP.
> - تماس صوتی/تصویری (UDP) پشتیبانی نمی‌شود.

## استفاده برای ربات
ربات باید با کتابخانه‌ای کار کند که **مستقیم پروتکل MTProto** را صحبت می‌کند (Telethon، Pyrogram، GramJS، TDLib/MadelineProto). مثال Pyrogram:

```python
proxy = dict(scheme="socks5", hostname="SERVER_IP", port=54656, username="bot", password="s3cret")
app = Client("bot", api_id=..., api_hash=..., bot_token="...", proxy=proxy)
```

اگر فقط کانفیگ MTProto داری، ربات‌هایی که از **Bot API روی HTTPS** (`api.telegram.org`، مثل python-telegram-bot، aiogram و telegraf) استفاده می‌کنند، از این SOCKS5 رد **نمی‌شوند**. با یک کانفیگ VLESS این ربات‌ها هم کار می‌کنند.

## ساخت (روی سیستم خودت)

```bash
./build.sh            # فایل استاتیک ./mtsocks برای linux/amd64
```

فایل بیلدشدهٔ `mtsocks` داخل گیت هم هست، پس روی سرور فقط کافی است clone کنی و install را بزنی.

## نصب سرویس systemd

```bash
sudo ./install.sh                 # رمز پنل تصادفی ساخته و نمایش داده می‌شود
sudo ./install.sh 'MyPanelPass'   # یا رمز دلخواه
sudo ./install.sh uninstall       # حذف
```

- برنامه: `/opt/mtsocks/mtsocks`
- کانفیگ: `/var/lib/mtsocks/config.json`
- سرویس با کاربر `mtsocks` اجرا می‌شود.

```bash
systemctl status mtsocks
systemctl restart mtsocks
journalctl -u mtsocks -f
```

## تست

```bash
./mtsocks -selftest 'https://t.me/proxy?server=...&port=...&secret=...'   # تست لینک MTProto
./mtsocks -testsocks 'socks5://user:pass@SERVER_IP:PORT'                  # تست SOCKS5 ساخته‌شده
./mtsocks -testsocks 'https://t.me/socks?server=...&port=...&user=...&pass=...'
```

`-testsocks` مثل یک کلاینت تلگرام به هر پنج DC وصل می‌شود و منتظر جواب واقعی تلگرام می‌ماند.

## SOCKS5 اصلی (انتخاب خودکار)
در بالای پنل یک SOCKS5 ثابت می‌سازی (پورت، یوزر، پسورد). سرور هر چند ثانیه یک‌بار (پیش‌فرض ۶۰) همهٔ کانفیگ‌های فعال را تست می‌کند: اتصال کامل به تلگرام و اندازه‌گیری پینگ. هر اتصال جدید از کانفیگی می‌رود که کمترین پینگ را دارد. اگر وصل نشود، کانفیگ بعدی امتحان می‌شود و تست دوباره اجرا می‌شود. هر کانفیگ دو تیک دارد: «پروکسی تکی» (پورت SOCKS5 جدا برای خودش) و «عضو SOCKS5 اصلی». هر کدام را جدا روشن یا خاموش کن؛ کانفیگی که تیک «عضو SOCKS5 اصلی» نداشته باشد در انتخاب خودکار شرکت نمی‌کند.

## چند IP روی سرور
اگر سرور چند IP دارد، در پنل فیلد «IP خروجی» را پر کن تا اتصال به MTProxy از آن IP برقرار شود. تست از خط فرمان:

```bash
./mtsocks -selftest 'https://t.me/proxy?...' -out-ip 1.2.3.4
```

## اجرای دستی

```bash
./mtsocks -port 54655 -data data/config.json
```

## ساخت از سورس
پروژه به Go 1.26 نیاز دارد (موتور VLESS از xray-core است). اگر Go قدیمی‌تر باشد، `go` خودش نسخهٔ لازم را دانلود می‌کند.

## انواع secret پشتیبانی‌شده (MTProto)
- ساده: 16 بایت، به‌صورت hex یا base64
- `dd`: padded intermediate
- `ee`: FakeTLS (با دامنه) — پیاده‌سازی شده ولی هنوز روی یک سرور ee واقعی تست نشده

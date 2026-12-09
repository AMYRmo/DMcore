# DMcore — هسته‌ی دماوند

> **DMcore is the Rust client core behind [Damavand](https://github.com/AMYRmo/Damavand-rust): an Xray-compatible core, with an in-core Auto engine that picks the healthiest server and fails over without the user noticing.**

DMcore فورک [aimalygin/xray-rust](https://github.com/aimalygin/xray-rust) است — همان موتور راستی که دماوند با آن وصل می‌شود — با این تفاوت که مال خودمان است: تغییرها، فیکس‌ها و نسخه‌ها برای دماوند ساخته می‌شوند، نه برای upstream.

## DMcore چیست

یک هسته‌ی کلاینت به زبان Rust که کانفیگ‌های Xray-style را می‌خواند و ترافیک را از دل آن‌ها رد می‌کند:

- **خروجی‌ها (outbounds):** VLESS ،VMess AEAD ،Trojan ،Shadowsocks (2022 و AEAD کلاسیک)، Hysteria 2 ،WireGuard ،SOCKS5 ،HTTP CONNECT — به‌علاوه Freedom و blackhole و DNS.
- **ترنسپورت‌ها:** RAW ،WebSocket ،HTTPUpgrade ،gRPC ،XHTTP (H1/H2/H3)، با TLS و REALITY و `xtls-rprx-vision` و Mux/XUDP.
- **ورودی‌ها (inbounds):** SOCKS5 ،HTTP CONNECT و TUN با استک userspace.
- **روتینگ و DNS:** قانون‌های Xray با `geosite`/`geoip`، بالانسر با `observatory`، DoT/DoH/DoQ و fake IP.
- **موبایل:** C ABI پایدار با آداپتور Swift Package برای iOS/tvOS/macOS و AAR برای اندروید.

زیرمجموعه‌ی دقیق کانفیگ‌های پذیرفته‌شده در [docs/config-compatibility.md](docs/config-compatibility.md) آمده؛ فیلد پشتیبانی‌نشده با مسیر JSON آن رد می‌شود، نه با حدس.

## Auto — موتور انتخاب خودکار، داخل هسته

قلب DMcore برای دماوند، `autoselect` است: گروهی از سرورها که هر اتصال را از سالم‌ترین عضو رد می‌کند، موقع خرابی بی‌صدا عوض می‌کند و با پروب زنده، انتخاب بعدی را از قبل آماده نگه می‌دارد. پورت وفادار `proxy/autoselect` از CluvexStudio/Xray-core است و دماوند آن را دقیقاً مثل ZedSecure می‌خواند.

قانون‌هایش، به زبان ساده:

- **پروب:** هر عضو مرتب با `generate_204` اندازه‌گیری می‌شود؛ ترافیک واقعیِ ردشده از پروب مهم‌تر است — عضوی که دارد ترافیک رد می‌کند مرده حساب نمی‌شود.
- **تعویض به‌خاطر سرعت:** فقط وقتی عضو دیگری واقعاً سریع‌تر باشد و حداقل فاصله (dwell) گذشته باشد.
- **تعویض به‌خاطر خرابی:** وقتی عضو فعلی مرده یا مشکوک باشد، حداکثر هر ۱۰ ثانیه یک بار (`FAILOVER_DWELL`) — تا تونل روی یک سرور بنشیند و هی نچرخد.
- **پین:** دماوند می‌تواند یک عضو را پین کند (مثلاً بعد از افت سرعت)؛ پین یک قول است و برگشت یک عضو دیگر آن را دور نمی‌زند.

وضعیت زنده‌ی گروه (اعضا، سلامت، تأخیر، امتیاز، رویدادهای تعویض) از FFI به‌صورت JSON خوانده می‌شود؛ همان شکلی که ZedSecure می‌خواند.

## نسخه‌های AAR برای اندروید

دماوند-rust هسته را به‌صورت AAR مصرف می‌کند. هر نسخه یک ریلیز گیت‌هاب است:

| نسخه | ریلیز |
| --- | --- |
| `0.10.1-dmcore.1` | `dmcore-v0.10.1-dmcore.1` — اولین AAR دماوند |
| `0.10.1-dmcore.2` | در راه — فیکس طوفان failover (PR #18) |

هر ریلیز دو فایل دارد: `dmcore-mobile-<version>.aar` و `SHA256SUMS`. دماوند AAR را با `tools/fetch-xray-rust-aar.sh` می‌گیرد و همیشه با SHA256SUMS وریفای می‌کند — باینریِ وریفای‌نشده هیچ‌وقت وارد بیلد نمی‌شود.

## ساخت AAR

```bash
bash scripts/build-android-adapter.sh
```

خروجی: `platform/android/xraymobile/build/outputs/aar/xraymobile-debug.aar`

نیازها (پین‌شده در CI): Rust 1.96.0 با تارگت‌های اندروید، JDK 17، و Android NDK ‏`26.3.11579264`. نسخه‌ی NDK دقیقاً همین است — اسکریپت با نسخه‌ی دیگر خطا می‌دهد. CI در هر push و pull request، AAR را می‌سازد و آن را به‌عنوان آرتیفکت (`dmcore-mobile-aar`) نگه می‌دارد.

تست‌ها:

```bash
cargo test -p xray-core-rs
```

## ساختار پروژه

| بخش | چیست |
| --- | --- |
| `crates/xray-core-rs` | هسته: autoselect ،dialer ،outboundها |
| `crates/xray-config` | پارس و مدل کانفیگ Xray |
| `crates/xray-transport` | TCP ،TLS/uTLS ،REALITY ،WS ،gRPC ،XHTTP ،QUIC |
| `crates/xray-proxy` | پیاده‌سازی پروتکل‌های خروجی |
| `crates/xray-routing` | قانون‌ها و بالانسرها |
| `crates/xray-ffi` | C ABI برای SDKها |
| `platform/android` | آداپتور Kotlin و `VpnService` — خروجی‌اش AAR است |
| `platform/apple` | آداپتور Swift و سمپل iOS/tvOS/macOS |
| `xray-cli` | خط فرمان `dmcore run` |

## دماوند این هسته را چطور مصرف می‌کند

- اپ [Damavand-rust](https://github.com/AMYRmo/Damavand-rust) نسخه‌ی AAR را در `tools/fetch-xray-rust-aar.sh` پین می‌کند و در `app/build.gradle.kts` به آن لینک می‌دهد.
- `AutoSelect.kt` در اپ، وضعیت گروه را هر ثانیه می‌خواند، عضو انتخاب‌شده را نشان می‌دهد و موقع افت سرعت، بهترین عضو سالم را پین می‌کند.

## مشارکت

فیکس و فیچر با تست می‌آید (`crates/xray-core-rs/src/outbound/autoselect.rs` تست‌های خودش را دارد). هر push و pull request، CI کامل — Rust، Go-oracle، اندروید و supply-chain — را می‌چرخاند. ریلیز AAR از روی `main` ساخته می‌شود.

## لایسنس و منبع

MPL-2.0 — [LICENSE](LICENSE). این ریپو فورک [aimalygin/xray-rust](https://github.com/aimalygin/xray-rust) است؛ تغییرهای مخصوص دماوند (مثل Auto و FAILOVER_DWELL) در مستندات هر ماژول با برچسب نسخه ثبت می‌شوند.

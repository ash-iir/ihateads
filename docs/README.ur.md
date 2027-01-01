<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <b>اردو</b> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: اینڈرائیڈ کے لیے روٹ ایڈ بلاکر۔ نہ ری بوٹ، نہ VPN سلاٹ استعمال، اور ہاٹ اسپاٹ پر بھی اشتہارات بند۔">
</picture>

<p><b>اینڈرائیڈ کا ایڈ بلاکر جو صرف hosts فائل سے کہیں بڑھ کر ہے۔</b><br>
KernelSU، Magisk اور APatch کے لیے روٹ ماڈیول: DNS اور صفحے کے اندر HTTPS فلٹرنگ، ہر ایپ کے لیے فائر وال، اور آپ کے ہاٹ اسپاٹ سے جڑے آلات کے لیے نیٹ ورک کی سطح پر بلاکنگ، سب کچھ ایک Rust ڈیمن میں۔ آپ کا VPN سلاٹ خالی رہتا ہے۔</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="IHateAds کی تازہ ترین ZIP ڈاؤن لوڈ کریں"></a>

<sub>ہر فون کے لیے ایک ZIP · Android 10–17+ · دستخط شدہ اور تصدیق شدہ اپ ڈیٹس · <a href="https://github.com/ash-iir/ihateads/releases">تمام ریلیزز</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[انسٹالیشن](#install) · [خصوصیات](#features) · [موازنہ](#compare) · [عام سوالات](#faq) · [مسائل کا حل](#troubleshooting) · [ان انسٹال](#uninstall)

</div>

## <a name="install"></a>انسٹالیشن

روٹ شدہ فون درکار ہے جس میں **Android 10–17+** اور **KernelSU**، **APatch** یا **Magisk** ہو۔

1. [Releases](https://github.com/ash-iir/ihateads/releases/latest) سے `ihateads-…-universal.zip` (arm64-v8a، armeabi-v7a، x86_64، x86) ڈاؤن لوڈ کریں۔
2. اپنے روٹ مینیجر میں **Modules → Install from storage** کھولیں اور ZIP منتخب کریں۔
3. بس۔ تحفظ تقریباً 2 سیکنڈ میں شروع ہو جاتا ہے، **ری بوٹ کے بغیر**۔

**WebUI کھولیں:** KernelSU یا APatch میں IHateAds کے ساتھ **WebUI** پر ٹیپ کریں۔ Magisk پر KsuWebUI یا MMRL استعمال کریں۔

<a name="verify"></a>
<details>
<summary><b>ڈاؤن لوڈ کی تصدیق (اختیاری)</b></summary>

ہر ریلیز میں `SHA256SUMS.txt` اور اس کا Ed25519 دستخط `SHA256SUMS.txt.sig` ہوتا ہے۔ دونوں کو ZIP کے ساتھ رکھیں اور چلائیں:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

آپ کو `ihateads-v…-universal.zip: OK` اور `Signature Verified Successfully` نظر آنا چاہیے (OpenSSL 3.0 یا نیا درکار ہے)۔ ایپ کے اندر کا اپ ڈیٹر بھی کوئی اپ ڈیٹ انسٹال کرنے سے پہلے یہی جانچ کرتا ہے۔

</details>

## <a name="features"></a>خصوصیات

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>فون اور ہاٹ اسپاٹ پر اشتہارات ختم۔</b> فون کی ہر ایپ، اور وہ لیپ ٹاپ اور ٹی وی بھی جن کے ساتھ آپ انٹرنیٹ شیئر کرتے ہیں۔</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>صاف ویب اور YouTube۔</b> YouTube اشتہارات، کوکی بینرز، پاپ اپس اور اینٹی ایڈ بلاک دیواریں ہٹاتا ہے۔</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>ٹیپ کریں اور کچھ بھی چھپائیں۔</b> صفحے پر کوئی ضدی بینر منتخب کریں اور وہ ہمیشہ کے لیے غائب۔</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>دیکھیں ہر ایپ کس سے رابطہ کرتی ہے۔</b> ہر ایپ کا لائیو DNS لاگ، ایک ٹیپ میں اجازت یا بلاک، ساتھ میں ہر ایپ کے لیے فائر وال۔</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>VPN سلاٹ کے بغیر WireGuard۔</b> کرنل WireGuard، پراکسیز اور Kill Switch؛ دوسری VPN ایپس بھی چلتی رہتی ہیں۔</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>خرابی پر انٹرنیٹ کبھی بند نہیں ہوتا۔</b> اگر کچھ رک جائے تو قواعد ہٹ جاتے ہیں؛ لاگز صرف RAM میں رہتے ہیں۔</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="آپ کا فون اپنا ہاٹ اسپاٹ ایک ٹی وی، ایک لیپ ٹاپ اور ایک ٹیبلٹ کے ساتھ شیئر کرتا ہے۔ IHateAds ان میں سے ہر ایک کے لیے اشتہارات، ٹریکرز، پاپ اپ اشتہارات اور زیادہ تر کوکی بینرز نیٹ ورک کی سطح پر بلاک کرتا ہے، اور ان پر کچھ انسٹال کرنے کی ضرورت نہیں۔">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>تمام خصوصیات</b></summary>

**انکرپٹڈ DNS انجن (DoH / DoT / IPv6)**
- DoH اور DoT کنکشن پولنگ کے ساتھ LRU کیش، جو Wi-Fi / موبائل / Dual-SIM بدلنے پر خود بخود صاف ہو جاتا ہے۔
- 4 بلاک موڈز: `Null IP (0.0.0.0)`، `NXDOMAIN`، `NODATA`، `REFUSED`۔
- بلٹ اِن DNS اسپیڈ ٹیسٹ، DNS لیک ٹیسٹ (WireGuard آن ہو تو یہ IPv6 ٹریفک کے ٹنل سے باہر جانے پر بھی خبردار کرتا ہے)، DNS Rebinding سے تحفظ اور اختیاری SafeSearch (Google، YouTube، Bing، DuckDuckGo)۔
- **Trusted Wi-Fi**: اپنے Wi-Fi نیٹ ورکس پر اپنی چنی ہوئی حفاظتیں (DNS بلاکنگ، HTTPS فلٹرنگ، فائر وال، VPN) عارضی طور پر روک دیں؛ نیٹ ورک چھوڑتے ہی وہ خود بخود دوبارہ آن ہو جاتی ہیں۔
- **Settings → Advanced settings**: بلاکس کتنی دیر یاد رکھے جائیں، آپ کا اپنا بلاک ایڈریس، بوٹ اسٹریپ DNS، وہ نام جو آپ کے Wi-Fi کے اپنے DNS پر جائیں (راؤٹر، انٹرانیٹ)، Encrypted Client Hello چھپانا، نیا DNS سرور محفوظ کرنے سے پہلے ٹیسٹ، اضافی HTTPS پورٹس، وہ IP رینجز جو کبھی فلٹر نہیں ہوتیں، اور وہ ایپس جنہیں QUIC رکھنے کی اجازت ہے۔ اس کا Debug ٹیب فلٹر شدہ ٹریفک کی HAR فائل اور ہر صفحے کے اسکرپٹ لیٹس، ایررز اور چھپائے گئے عناصر کا لاگ ریکارڈ کرتا ہے۔
- **Phone maker trackers**: Xiaomi، Samsung، OPPO، Realme، OnePlus، Huawei، Honor، vivo اور iQOO فونز پر Filters میں ایک کارڈ دکھائی دیتا ہے جو ایک ٹیپ میں فون میں پہلے سے موجود ٹریکرز بلاک کر دیتا ہے۔
- HaGeZi، OISD، AdGuard، StevenBlack اور Peter Lowe کی منتخب DNS فہرستیں، جو آپ کے شیڈول پر خود بخود (ہر 6 گھنٹے سے 7 دن تک، ڈیفالٹ 24 گھنٹے، اختیاری طور پر مقررہ وقت پر اور صرف Wi-Fi پر) یا دستی طور پر اپ ڈیٹ ہوتی ہیں۔

**منتخب HTTPS فلٹرنگ**
- صرف ان براؤزرز اور ایپس پر چلتی ہے جو آپ چنیں (Chrome، DuckDuckGo اور Brave خود بخود سیٹ ہو جاتے ہیں؛ Firefox/Gecko ڈیفالٹ طور پر خارج ہے)۔ بینکنگ، ادائیگیاں، ویڈیو اسٹریمز اور ڈاؤن لوڈز ہمیشہ سیدھے گزرتے ہیں۔
- فلٹر شدہ براؤزرز کے لیے فلٹر انجن (adblock-rust): ویب فلٹر فہرستوں سے نیٹ ورک قواعد، کاسمیٹک فلٹرز اور اسکرپٹلیٹس (uBlock فلٹرز بشمول quick fixes، unbreak، پرائیویسی اور badware، EasyList، EasyPrivacy، Fanboy، URLhaus، Brave کی فہرستیں اور ایک علاقائی فہرست)۔ YouTube اشتہارات، کوکی رضامندی بینرز اور ٹریکر درخواستیں ہٹاتا ہے؛ اسکرپٹلیٹ لائبریری چلتے وقت فلٹر فہرست کی طرح ڈاؤن لوڈ ہوتی ہے۔
- اینٹی ایڈ بلاک دیواریں بھی چھپاتا ہے اور خالی اشتہاری خانے سمیٹ دیتا ہے۔
- **Auto-reject cookie banners** (Filters → Shields، بطور ڈیفالٹ آن): کوکی پاپ اپس کا جواب **Reject all** یا **Only necessary** سے دیا جاتا ہے، تاکہ سائٹس آپ کا انکار یاد رکھیں۔ یہ کبھی قبول کرنے والا بٹن نہیں دباتا اور کبھی کوئی دوسرا صفحہ نہیں کھولتا۔
- **Scam warning page** (Filters → Shields، بطور ڈیفالٹ آن): جب فلٹر شدہ براؤزر ایسی سائٹ کھولے جسے سیکیورٹی لسٹ اسکیم یا فشنگ بتاتی ہو، تو کنکشن ایرر کے بجائے صاف وارننگ صفحہ دکھتا ہے، **Close tab** (Chrome)، **Go back**، **Continue anyway** (1 گھنٹے کی اجازت) اور **Add to allow list** کے ساتھ۔ اصل سائٹ سے کبھی رابطہ نہیں ہوتا۔ آپ کی آن سیکیورٹی لسٹس استعمال ہوتی ہیں (بطور ڈیفالٹ uBO Badware Risks؛ HaGeZi TIF اور Badware Hoster جب آپ انہیں آن کریں)۔
- صفحے کے اندر عنصر چننے کا ٹول: کسی بینر پر ٹیپ کریں تاکہ وہ ہمیشہ کے لیے چھپ جائے؛ **Parent** اور **Child** سے چنا گیا حصہ ٹھیک ٹھیک طے کریں۔
- آپ کے اپنے UserScripts معیاری `GM_*` اسکرپٹ API کے ساتھ چلاتا ہے: اسکرپٹ اسٹورز سے ایک ٹیپ میں انسٹال (پہلے دکھاتا ہے کہ اسکرپٹ کیا مانگتا ہے)، کراس سائٹ درخواستیں صرف اسکرپٹ کے `@connect` ہوسٹس تک، مینو کمانڈز، Download فولڈر میں ڈاؤن لوڈز، اپ ڈیٹ کی جانچ، حالیہ خرابیاں، اور ہر اسکرپٹ کے اختیارات: منتخب سائٹس پر اسے بند کرنا، موبائل (`m.`) سائٹس پر چلانا یا اس کی سائٹس کو ڈیسک ٹاپ سائٹ کے طور پر کھولنا۔
- CAPTCHAs (Cloudflare Turnstile، hCaptcha، reCAPTCHA)، لاگ اِن/OAuth ڈائیلاگز اور سرچ بارز کو نہیں چھیڑتا۔

**Privacy Shield**
- درخواستیں فون سے نکلنے سے پہلے ٹریکنگ پیرامیٹرز (`utm_*`، `fbclid`، `gclid`، `si`، `igsh` اور مزید) ہٹا دیتا ہے۔
- **Clean links**: ایڈریس بار، لمبا دبا کر کاپی کیے گئے لنکس، اور سائٹس کے اپنے **Copy link** اور **Share** بٹن بھی صاف لنکس دیتے ہیں۔
- **Privacy report** (Home → Statistics): شیئر کرنے کے لیے تیار ایک تصویر، جو دکھاتی ہے کہ کتنے اشتہارات اور ٹریکرز بلاک ہوئے اور بلاک شدہ سرورز کہاں ہیں۔ یہ فون پر ہی بنتی ہے اور اس میں صرف اعداد ہوتے ہیں؛ ایپس کے نام تبھی دکھائی دیتے ہیں جب آپ انہیں آن کریں۔
- WebRTC کے ذریعے مقامی IP لیک بلاک کرتا ہے، جبکہ Google Meet، Discord اور WhatsApp Web کالز چلتی رہتی ہیں۔
- Global Privacy Control (GPC) ہیڈرز بھیجتا ہے اور بیٹری فنگر پرنٹنگ چھپاتا ہے۔

**WireGuard، پراکسی اور فائر وال**
- کرنل WireGuard (`wg0.conf`)، SOCKS5 اور HTTP پراکسی پروفائلز سخت IPv4 + IPv6 Kill Switch کے ساتھ، اینڈرائیڈ کے VPN سلاٹ کے بغیر۔
- Scan Live کام کرنے والی پبلک پراکسیز ڈھونڈتا ہے اور آف لائن ہونے والی پراکسی بدل دیتا ہے؛ پراکسی کارڈ دکھاتا ہے کہ وہ جواب دے رہی ہے یا نہیں، اس کی رفتار، اور ایک **Check now** بٹن۔
- اگر آپ کا اپنا WireGuard سرور جواب دینا بند کر دے تو IHateAds ایک بار دوبارہ کنیکٹ کرتا ہے اور پھر VPN بند کر دیتا ہے تاکہ انٹرنیٹ چلتا رہے (Kill Switch آن ہو تو ٹریفک بلاک ہی رہتی ہے)۔
- شامل/خارج اسپلٹ ٹنلنگ، ورک پروفائل اور کلون ایپ کی سپورٹ کے ساتھ۔
- ہر ایپ کے لیے فائر وال (Wi-Fi / موبائل / دونوں، صرف رومنگ میں، لوکل نیٹ ورک، شیڈول کے مطابق، اور نئی ایپس شروع سے ہی بلاک)، Gaming Bypass اور مکمل App Bypass فہرست۔ ہر ڈومین یا ایپ کے لیے SNI/DPI بائی پاس قواعد۔
- **Focus mode** (Apps → Firewall): آپ کی نشان زد ایپس کا انٹرنیٹ 30 منٹ، 1 گھنٹے یا 2 گھنٹے کے لیے، یا مقررہ اوقات میں بند کر دیتا ہے۔ یہ خود ہی ختم ہو جاتا ہے؛ **Stop** سے اسے پہلے ختم کیا جا سکتا ہے۔

**5G اور Dual-SIM ہاٹ اسپاٹ**
- ہاٹ اسپاٹ آلات پر اشتہارات، ٹریکرز، پاپ اپ اشتہارات اور زیادہ تر کوکی بینرز نیٹ ورک کی سطح پر بلاک ہوتے ہیں، اور ان پر کچھ انسٹال کرنے کی ضرورت نہیں۔
- نیٹ ورک یا SIM بدلنے کے بعد تیز بحالی پرانے ساکٹس اور DNS خود بخود صاف کر دیتی ہے۔
- IPv4 + IPv6 MSS clamping، تاکہ ہاٹ اسپاٹ پر ویڈیو اسٹریمنگ نہ اٹکے۔

**CA اعتماد جو آسانی سے کام کرے**
- Conscrypt APEX اور صارف CA اسٹور کے لیے ری بوٹ کے بغیر CA اعتماد، Certificate Transparency کا خیال رکھتے ہوئے۔
- **Settings → Protection → Certificates** سے کسی بھی CA سرٹیفکیٹ کو سسٹم کا قابلِ اعتماد بنائیں: PEM، DER، CRT / CER، P7B / P7C، P12 / PFX یا اینڈرائیڈ `<hash>.0` فائل اپ لوڈ یا پیسٹ کریں، یا **Trust user certificates** آن کریں تاکہ اینڈرائیڈ سیٹنگز میں انسٹال ہر چیز پر اعتماد ہو۔ کسی اور ماڈیول کی ضرورت نہیں۔
- آپ کے انسٹال کردہ دوسرے CA سرٹیفکیٹس جوں کے توں رہتے ہیں؛ غیر فعال یا ان انسٹال کرنے پر صرف وہی ہٹتا ہے جو IHateAds نے شامل کیا تھا۔
- صرف DNS چاہیے؟ Root CA بند کر دیں ([عام سوالات](#faq) دیکھیں)۔

</details>

## <a name="compare"></a>موازنہ

IHateAds آٹھوں کام کرتا ہے، MIT لائسنس کے تحت مفت۔ یہاں دیکھیں کہ hosts فائل والا بلاکر، VPN پر مبنی ایپ اور نجی DNS کیسے مقابلہ کرتے ہیں۔

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="موازنہ چارٹ: IHateAds میں آٹھوں صلاحیتیں ہیں۔ AdAway، AdGuard اور نجی DNS میں سے ہر ایک میں کئی کمی ہیں یا کوئی شرط ہے۔ مکمل جدول نیچے متن والے ورژن میں ہے۔">
</picture>

<details>
<summary><b>موازنے کا متن والا ورژن</b></summary>

| صلاحیت | IHateAds | AdAway (hosts، روٹ) | AdGuard (اینڈرائیڈ ایپ) | نجی DNS (بلٹ اِن) |
| :--- | :---: | :---: | :---: | :---: |
| ری بوٹ کے بغیر انسٹال اور اپ ڈیٹ | ✅ ہاں، تقریباً 2 سیکنڈ | ⚠️ ری بوٹ درکار ہو سکتا ہے | ✅ ہاں | ✅ ہاں |
| VPN سلاٹ خالی رہتا ہے | ✅ ہاں | ✅ ہاں | ⚠️ موڈ پر منحصر؛ روٹ پراکسی موڈ VPN استعمال نہیں کرتا | ✅ ہاں |
| ہاٹ اسپاٹ آلات کے لیے اشتہار، ٹریکر اور پاپ اپ بلاکنگ | ✅ ہاں، ساتھ زیادہ تر کوکی بینرز | ⚠️ جزوی | ❌ نہیں | ❌ نہیں |
| صفحے کے اندر کاسمیٹک، کوکی اور YouTube فلٹرنگ | ✅ ہاں | ❌ نہیں | ✅ ہاں، ادا شدہ | ❌ نہیں |
| ہر ایپ کے لیے Wi-Fi / موبائل فائر وال | ✅ ہاں | ❌ نہیں | ✅ ہاں، ادا شدہ | ❌ نہیں |
| ہر ایپ کا لائیو DNS لاگ، 1 ٹیپ میں اجازت/بلاک | ✅ ہاں | ❌ نہیں | ✅ ہاں | ⚠️ ایپ کی شناخت نہیں |
| روٹ WireGuard، پراکسی اور DPI بائی پاس | ✅ ہاں | ❌ نہیں | ❌ نہیں | ❌ نہیں |
| اوپن سورس اور مفت | ✅ ہاں، MIT | ✅ ہاں | ❌ نہیں | ⚠️ بیرونی سروس |

<sub>AdAway = روٹ موڈ میں hosts فائل بلاکنگ · AdGuard = اینڈرائیڈ ایپ · نجی DNS = اینڈرائیڈ کی بلٹ اِن سیٹنگ۔</sub>

</details>

<details>
<summary><b>ہر ایک، ایک سطر میں</b></summary>

- **AdAway (روٹ) کے مقابلے میں:** انسٹال یا اپ ڈیٹ کے لیے ری بوٹ نہیں، ہاٹ اسپاٹ آلات کے لیے اشتہار، ٹریکر اور پاپ اپ بلاکنگ، ساتھ HTTPS کاسمیٹک فلٹرنگ، ہر ایپ کے لیے فائر وال اور ہر ایپ کا لائیو DNS لاگ۔
- **AdGuard (ایپ) کے مقابلے میں:** ہر ایپ کے لیے فائر وال اور صفحے کے اندر HTTPS فلٹرنگ یہاں مفت اور اوپن سورس ہیں (AdGuard میں ادا شدہ)، ساتھ ہاٹ اسپاٹ آلات کے لیے اشتہار، ٹریکر اور پاپ اپ بلاکنگ اور روٹ WireGuard۔
- **نجی DNS کے مقابلے میں:** ایپ کے نام والے لاگ کے ساتھ ہر ایپ کے حساب سے بلاک کرتا ہے، صفحات کے اندر فلٹر کرتا ہے، اور فائر وال اور ہاٹ اسپاٹ آلات کے لیے بلاکنگ بھی دیتا ہے۔

</details>

## <a name="webui"></a>WebUI

چار الگ ڈیزائن، صرف مختلف رنگ نہیں، **Settings → Appearance** میں ایک ٹیپ سے بدلیں۔ AMOLED کے لیے موزوں، **16 زبانوں** میں مکمل RTL سپورٹ کے ساتھ۔

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="ہوم: تحفظ کی حالت، بلاک ہونے والی کوئریز کا حصہ اور پچھلے 24 گھنٹے"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="فلٹر فہرستیں: قواعد کی تعداد اور آخری اپ ڈیٹ کے ساتھ DNS فہرستیں"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="لائیو DNS لاگ: ہر کوئری اپنی ایپ کے ساتھ، بلاک یا اجازت شدہ، ایک ٹیپ میں اجازت دیں یا بلاک کریں"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="ترتیبات: DNS سرور، HTTPS فلٹرنگ، سرٹیفکیٹ اور پرائیویسی"></picture>
</div>

<div align="center"><sub>ہوم · فلٹر فہرستیں · لائیو کوئری لاگز · ترتیبات، Swiss OLED تھیم میں (آپ کی GitHub تھیم کے مطابق لائٹ یا ڈارک)۔ نمونہ ڈیٹا۔</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="WebUI کی چار تھیمز رنگوں کے نمونوں کی صورت میں: Spatial Glass، Swiss OLED، Material Expressive اور Aurora Alive۔"></div>

<sub>نمونوں میں ہر تھیم کے اپنے WebUI رنگ استعمال ہوئے ہیں۔ ٹیبز: <b>ہوم</b> · <b>فلٹرز</b> · <b>ایپس</b> · <b>لاگز</b> · <b>ترتیبات</b></sub>

<details>
<summary><b>4 تھیمز اور 16 زبانیں</b></summary>

- **Spatial Glass** (ڈیفالٹ): دو حصوں والا مرکزی کارڈ، شفاف شیشے جیسی سطحیں، تیرتا ہوا گولی نما ڈاک۔
- **Swiss OLED**: لائٹ یا خالص `#000` ڈارک (ڈیفالٹ طور پر آپ کے فون کے مطابق، یا **لائٹ** / **ڈارک** چنیں)، ساتھ میں متحرک حفاظتی ڈائل، انٹرایکٹو گھنٹہ وار چارٹس، آپ کی پسندیدہ سیٹنگز کے لیے ہوم شارٹ کٹس، اور تیرتے پاپ اپس میں کھلنے والی سیٹنگز۔
- **Material Expressive**: Material 3 کے ٹونل کنٹینرز اور شکل بدلنے والا پاور بٹن۔
- **Aurora Alive**: متحرک مرکزی پس منظر اور گردش کرتے اسٹیٹس چپس۔

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>اندرونی کارکردگی

ایک Rust بائنری (`ihateadsd`) iptables / ip6tables قواعد کے پیچھے کام کرتی ہے، اس لیے اسے کبھی اینڈرائیڈ کا VPN سلاٹ نہیں چاہیے۔ اگر یہ کبھی رک جائے تو ایک واچ ڈاگ (`supervise.sh`) قواعد ہٹا کر انٹرنیٹ چالو رکھتا ہے۔

<details>
<summary><b>ساخت کا خاکہ</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="ایپس اور ہاٹ اسپاٹ آلات iptables قواعد کے ذریعے (VPN سلاٹ کے بغیر) Rust ڈیمن ihateadsd تک جاتے ہیں، جو DNS ‏(DoH/DoT)، منتخب ایپس کے لیے HTTPS فلٹرنگ اور WireGuard/پراکسی چلاتا ہے، اور صاف انٹرنیٹ دیتا ہے۔ اگر ڈیمن رک جائے تو واچ ڈاگ انٹرنیٹ کو بغیر فلٹر کے چالو رکھتا ہے۔">
</picture>

</details>

<details>
<summary><b>سیکیورٹی اور سورس سے بلڈ</b></summary>

- میموری کے لحاظ سے محفوظ **Rust** میں لکھا گیا، 290 سے زیادہ خودکار Rust ٹیسٹس کے علاوہ JS اور shell ٹیسٹس، اور **4 ABI کے لیے GitHub Actions CI** (`arm64-v8a`، `armeabi-v7a`، `x86_64`، `x86`)۔
- ہر ریلیز ایک **Ed25519 سے دستخط شدہ `SHA256SUMS.txt`** شائع کرتی ہے، جسے ایپ کا اپ ڈیٹر انسٹال کرنے سے پہلے جانچتا ہے۔
- لاگز صرف RAM میں رہتے ہیں۔ سیٹنگز `/data/adb/ihateads/` میں رہتی ہیں اور ان انسٹال پر خود بخود بیک اپ ہو جاتی ہیں۔
- CA ہٹانا نقصان دہ نہیں: آپ کے انسٹال کردہ دوسرے CA سرٹیفکیٹس غیر فعال یا ان انسٹال کرنے پر بھی برقرار رہتے ہیں۔

ماڈیول ZIP صرف اسی ریپوزٹری سے بنتی ہے (Rust ڈیمن `src/` میں، اسکرپٹس اور WebUI `module/` میں)۔ مستند طریقہ [`.github/workflows/release.yml`](../.github/workflows/release.yml) ہے؛ مقامی طور پر:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` ‏`target/release/ihateadsd` سے صرف arm64 کی ZIP بناتا ہے۔

</details>

## <a name="faq"></a>عام سوالات

<details>
<summary><b>کیا یہ کبھی میرا انٹرنیٹ بند کر دے گا؟</b></summary>

نہیں۔ ایک واچ ڈاگ (`supervise.sh`) ڈیمن پر نظر رکھتا ہے اور اگر کچھ رک جائے تو ری ڈائریکٹ قواعد ہٹا دیتا ہے، اور آپ کا انٹرنیٹ معمول کے مطابق چلتا رہتا ہے۔

</details>

<details>
<summary><b>کیا بینکنگ ایپس، گیمز، CAPTCHAs یا ویڈیو کالز خراب ہوں گی؟</b></summary>

نہیں۔ بینکنگ، ادائیگی، سرکاری اور CAPTCHA ڈومینز کبھی روکے نہیں جاتے۔ ویڈیو کالز (Google Meet، Discord، WhatsApp Web) Privacy Shield آن ہونے پر بھی چلتی ہیں۔ گیمز کو **Gaming Bypass** میں شامل کریں، یا کسی بھی ایپ کو **Bypass** فہرست میں ڈالیں تاکہ اس کا ٹریفک فلٹر نہ ہو۔

</details>

<details>
<summary><b>میں نجی DNS یا کوئی اور VPN ایپ استعمال کرتا ہوں۔ کیا یہ ساتھ چلیں گے؟</b></summary>

ہاں۔ IHateAds کبھی اینڈرائیڈ کا VPN سلاٹ نہیں لیتا، اس لیے کوئی بھی VPN ایپ ساتھ چل سکتی ہے۔ اگر نجی DNS کسی مخصوص ہوسٹ نیم پر سیٹ ہو تو اینڈرائیڈ مقامی DNS کو بائی پاس کر دیتا ہے (انٹرنیٹ پھر بھی چلتا ہے)؛ مکمل DNS ایڈ بلاکنگ کے لیے نجی DNS کو **Off** یا **Automatic** پر رکھیں۔ کسی دوسری VPN ایپ کو استعمال کرنے والی ایپس کی DNS درخواستیں بطورِ طے شدہ اسی VPN کے DNS سرور پر جاتی ہیں؛ انہیں بھی فلٹر کرنے کے لیے **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** آن کریں (#34)۔ اگر کوئی VPN ایپ کنیکٹ ہونے میں دیر لگائے تو اسے **Apps → Bypass / VPN** میں شامل کریں: پھر اس کی اپنی DNS لک اپس سیدھی نیٹ ورک پر جاتی ہیں۔ یہ سوئچ ٹنل کے اندر ایپس کے سسٹم DNS پر لاگو ہوتا ہے۔ اپنے DNS ریزالور والی VPN ایپ (جیسے fake-IP) یہ لک اپ خود جواب دیتی ہے؛ انہیں فلٹر کرنے کے لیے اس ایپ کا اپ اسٹریم DNS `127.0.0.1:15353` رکھیں (سوئچ آن رہنے تک VPN ایپس کے لیے کھلا؛ لک اپ VPN ایپ کے نام سے لاگ ہوتے ہیں) (#36)۔

</details>

<details>
<summary><b>کیا یہ میرے ہاٹ اسپاٹ سے جڑے آلات پر اشتہارات بلاک کرتا ہے؟</b></summary>

ہاں۔ آپ کے ہاٹ اسپاٹ پر لیپ ٹاپس، ٹیبلٹس اور اسمارٹ ٹی ویز پر اشتہارات، ٹریکرز، پاپ اپ اشتہارات اور زیادہ تر کوکی بینرز نیٹ ورک کی سطح پر بلاک ہوتے ہیں، اور ان پر کچھ انسٹال کرنے کی ضرورت نہیں، ساتھ IPv4 + IPv6 MSS clamping اور Dual-SIM بدلنے پر تیز بحالی۔ صفحے کے اندر صفائی، جیسے خالی اشتہاری جگہیں چھپانا اور YouTube فلٹرنگ، صرف فون کی اپنی ایپس کے لیے ہے۔ جن آلات میں اپنا مقررہ "Secure DNS" ہو وہ فون کا DNS استعمال نہیں کرتے۔

</details>

<details>
<summary><b>کیا یہ Android 14–17+ پر چلتا ہے؟ میرے دوسرے CA سرٹیفکیٹس کا کیا ہوگا؟</b></summary>

ہاں۔ یہ Conscrypt APEX ‏(`/apex/com.android.conscrypt/cacerts`) اور صارف CA اسٹور (Chrome 158+ کے Root Store کے لیے) دونوں کو ری بوٹ کے بغیر سنبھالتا ہے۔ IHateAds کو انسٹال، اپ ڈیٹ، غیر فعال یا ان انسٹال کرتے وقت آپ کے انسٹال کردہ دوسرے CA سرٹیفکیٹس جوں کے توں رہتے ہیں۔

</details>

<details>
<summary><b>کیا ایپس میرے اپنے CA سرٹیفکیٹ پر اعتماد کر سکتی ہیں (ڈیبگنگ پراکسی، ہوم سرور یا کام کے لیے)؟</b></summary>

ہاں، کسی اضافی ماڈیول کے بغیر۔ **Settings → Protection → Certificates** کھولیں:

- **Add certificate**: PEM، DER، CRT / CER، P7B / P7C، P12 / PFX (اس کا پاس ورڈ پوچھتا ہے) یا اینڈرائیڈ `<hash>.0` فائل اپ لوڈ یا پیسٹ کریں۔ IHateAds اسے جانچتا ہے، اس کا subject، جاری کنندہ، میعاد ختم ہونے کی تاریخ اور SHA-256 فنگر پرنٹ دکھاتا ہے، اور ری بوٹ کے بغیر اسے سسٹم اسٹور میں رکھتا ہے (Android 14+ پر Conscrypt APEX، اس سے پہلے `/system/etc/security/cacerts`)۔ جو سرٹیفکیٹ CA کے طور پر نشان زد نہ ہو اس پر انتباہ آتا ہے، اور فیصلہ آپ کرتے ہیں۔
- **Trust user certificates**: اینڈرائیڈ سیٹنگز میں آپ کے انسٹال کردہ ہر CA پر بھی اعتماد کرتا ہے (تمام صارفین اور ورک پروفائلز)، اور وہاں کوئی شامل یا ہٹانے پر ساتھ اپ ڈیٹ ہوتا ہے۔

صرف وہی سرٹیفکیٹس شامل کریں جن پر آپ کو بھروسا ہو: قابلِ اعتماد CA اس HTTPS ٹریفک کو پڑھ سکتا ہے جس کے لیے وہ استعمال ہو۔ سرٹیفکیٹ ہٹانا، سیٹنگ بند کرنا، یا IHateAds کو غیر فعال یا ان انسٹال کرنا صرف وہی ہٹاتا ہے جو IHateAds نے شامل کیا تھا؛ اینڈرائیڈ سیٹنگز میں آپ کے سرٹیفکیٹس کبھی تبدیل نہیں ہوتے۔

</details>

<details>
<summary><b>مجھے صرف DNS فلٹرنگ چاہیے۔ کیا میں Root CA چھوڑ سکتا ہوں؟</b></summary>

ہاں۔ **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** بند کریں (کنفیگ کلید `"system_ca_trust": false`)۔ پھر IHateAds اپنا CA کبھی سسٹم، Conscrypt یا صارف اسٹورز میں نہیں ڈالتا، کوئی `tmpfs` ماؤنٹ نہیں کرتا اور Certificate Transparency کو نہیں چھیڑتا، نہ بوٹ پر نہ اپ ڈیٹس کے بعد۔ چلتے ہوئے اسے بند کرنے پر IHateAds کا شامل کیا ہوا ہٹ جاتا ہے (دوسرے ماڈیولز کے CAs رہتے ہیں)۔ HTTPS فلٹرنگ رک جاتی ہے؛ DNS فلٹرنگ، فائر وال، ہاٹ اسپاٹ اور WireGuard چلتے رہتے ہیں۔ پہلی بار شروع ہونے سے پہلے ہی انکار کے لیے `/data/adb/ihateads/disable_ca` فائل بنائیں۔

</details>

<details>
<summary><b>کیا یہ KernelSU Modules یا MMRL پر موجود ہے؟</b></summary>

ابھی نہیں۔ [KernelSU Modules](https://modules.kernelsu.org) کیٹلاگ اور [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (جو MMRL میں دیکھا جا سکتا ہے) میں شامل کرنے کا منصوبہ ہے ([#18](https://github.com/ash-iir/ihateads/issues/18))۔ تب تک [Releases](https://github.com/ash-iir/ihateads/releases/latest) سے ZIP انسٹال کریں۔

</details>

## <a name="troubleshooting"></a>مسائل کا حل

- **کوئی سائٹ یا ایپ ٹھیک نہیں چل رہی۔** **لاگز** میں بلاک شدہ اندراج تلاش کریں اور **اجازت دیں** پر ٹیپ کریں۔ اگر فلٹر ہونے والے براؤزر میں صرف ایک سائٹ خراب ہو تو اسے **ترتیبات → تحفظ → HTTPS فلٹرنگ اور بائی پاس → بائی پاس ڈومین** میں شامل کریں۔ اگر کسی ایپ کے لیے HTTPS فلٹرنگ آن کرنے کے بعد وہ خراب ہو گئی تو **ایپس → HTTPS** میں اسے بند کریں اور **ایپس محفوظ کریں** پر ٹیپ کریں؛ کسی ایپ کو بالکل فلٹر نہ کرنے کے لیے اسے **ایپس → بائی پاس / VPN** میں شامل کریں۔
- **اشتہار اب بھی نظر آتے ہیں۔** دیکھیں کہ تحفظ آن ہے (**ہوم**) اور فلٹر فہرستیں اپ ڈیٹ کرنے کے لیے ماڈیول کے **Action** بٹن پر ٹیپ کریں۔ اگر Android کا پرائیویٹ DNS کسی ہوسٹ نیم پر سیٹ ہے تو اسے **آف** یا **خودکار** کریں۔
- **Magisk پر WebUI بٹن نہیں ہے۔** ماڈیول کے **Action** بٹن پر ٹیپ کریں: یہ فہرستیں اپ ڈیٹ کرتا ہے اور آپ کے براؤزر میں WebUI کھولتا ہے۔ KsuWebUI اور MMRL بھی کام کرتے ہیں۔ اگر WebUI کہے کہ وہ لاک ہے تو اسے روٹ مینیجر سے دوبارہ کھولیں۔
- **صرف DNS بلاکنگ۔** **ترتیبات → تحفظ → HTTPS فلٹرنگ اور بائی پاس → سسٹم میں روٹ CA انسٹال کریں** بند کریں: کوئی سرٹیفکیٹ انسٹال نہیں ہوتا اور HTTPS فلٹرنگ رک جاتی ہے ([عام سوالات](#faq) دیکھیں)۔
- **لاگز۔** IHateAds کوئی لاگ فائل نہیں لکھتا؛ لاگز صرف RAM میں رہتے ہیں۔ **لاگز** ہر کوئری اپنی ایپ کے ساتھ دکھاتا ہے۔ کسی صفحے کے مسئلے کے لیے **ترتیبات → ایڈوانسڈ سیٹنگز → ڈیبگ** فلٹر شدہ درخواستیں ریکارڈ کرتا ہے (**HAR فائل محفوظ کریں** فائل کو Download میں رکھتا ہے) اور ہر صفحے کا لاگ بھی۔
- **مسئلہ رپورٹ کریں۔** اپنے فون، Android ورژن، روٹ مینیجر اور IHateAds ورژن کے ساتھ [بگ رپورٹ کھولیں](https://github.com/ash-iir/ihateads/issues/new/choose)۔ HAR فائل یا **لاگز** کا اسکرین شاٹ مدد دیتا ہے؛ پہلے ہر ذاتی معلومات ہٹا دیں۔ تحفظ بند کرنے پر انتظار کے دوران انٹرنیٹ چلتا رہتا ہے۔

## <a name="uninstall"></a>ان انسٹال

اپنے روٹ مینیجر (**Modules**) میں IHateAds ہٹائیں۔ صفائی اس وقت چلتی ہے جب مینیجر ماڈیول ہٹاتا ہے، زیادہ تر مینیجرز میں اگلے ری بوٹ پر۔

**ہٹایا جاتا ہے:**
- ری ڈائریکٹ اور فائر وال قواعد (iptables / ip6tables)، WireGuard انٹرفیس اور اس کے روٹس؛
- IHateAds Root CA اور IHateAds کے ذریعے شامل کیے گئے CA سرٹیفکیٹ، سسٹم اور یوزر اسٹور سے (باقی CA سرٹیفکیٹ رہتے ہیں)؛ Certificate Transparency ڈیفالٹ پر واپس آ جاتا ہے؛
- ڈیٹا فولڈر `/data/adb/ihateads/` (ترتیبات، ڈاؤن لوڈ کی گئی فہرستیں، اعداد و شمار)۔

**باقی رہتا ہے:**
- ایک بیک اپ، `/data/adb/ihateads-backup-<date>.tar.gz` (صرف روٹ پڑھ سکتا ہے): ترتیبات اور اپنے قواعد، WireGuard پروفائلز (اپنی کلیدوں سمیت)، یوزر اسکرپٹس، آپ کے اپنے CA سرٹیفکیٹ اور IHateAds Root CA۔ IHateAds دوبارہ انسٹال کرنے پر پہلی بار چلنے پر یہ بحال ہو جاتا ہے۔ صرف تازہ ترین بیک اپ رکھا جاتا ہے، اور 30 دن سے پرانا بیک اپ بحال کرنے کے بجائے حذف کر دیا جاتا ہے۔
- اگر یہ بیک اپ نہ لکھا جا سکے تو آپ کی ترتیبات `/data/adb/ihateads/` میں رہتی ہیں (صرف فہرستیں اور رن ٹائم فائلیں حذف ہوتی ہیں)۔

سب کچھ ہٹانے کے لیے بیک اپ بھی حذف کریں: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`۔

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Rust سے بنایا گیا · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">مسئلہ رپورٹ کریں</a><br>اگر IHateAds نے آپ کا فون صاف کر دیا ہے تو ایک ⭐ دوسروں کو اسے ڈھونڈنے میں مدد دیتا ہے۔</sub></div>

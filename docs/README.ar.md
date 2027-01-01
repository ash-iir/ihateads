<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <b>العربية</b> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: مانع إعلانات بصلاحيات الروت لأندرويد. دون إعادة تشغيل، ودون حجز خانة VPN، مع حظر الإعلانات على نقطة الاتصال أيضًا.">
</picture>

<p><b>مانع الإعلانات لأندرويد الذي يتجاوز مجرد ملف hosts.</b><br>
وحدة روت لـ KernelSU وMagisk وAPatch: تصفية DNS وتصفية HTTPS داخل الصفحات، وجدار حماية لكل تطبيق، وحظر على مستوى الشبكة للأجهزة المتصلة بنقطة الاتصال، كل ذلك في خدمة خلفية واحدة مكتوبة بلغة Rust. وتبقى خانة VPN لديك متاحة.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="تنزيل أحدث ملف ZIP من IHateAds"></a>

<sub>ملف ZIP واحد لكل الهواتف · Android 10–17+ · تحديثات موقّعة وموثّقة · <a href="https://github.com/ash-iir/ihateads/releases">جميع الإصدارات</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[التثبيت](#install) · [الميزات](#features) · [المقارنة](#compare) · [الأسئلة الشائعة](#faq) · [حل المشكلات](#troubleshooting) · [إلغاء التثبيت](#uninstall)

</div>

## <a name="install"></a>التثبيت

يتطلب هاتفًا بصلاحيات روت يعمل بنظام **Android 10–17+** مع **KernelSU** أو **APatch** أو **Magisk**.

1. نزّل `ihateads-…-universal.zip` (arm64-v8a، armeabi-v7a، x86_64، x86) من [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. في مدير الروت، افتح **Modules → Install from storage** واختر ملف ZIP.
3. انتهى. تبدأ الحماية خلال ثانيتين تقريبًا، **دون إعادة تشغيل**.

**فتح WebUI:** اضغط على **WebUI** بجانب IHateAds في KernelSU أو APatch. أما على Magisk فاستخدم KsuWebUI أو MMRL.

<a name="verify"></a>
<details>
<summary><b>التحقق من التنزيل (اختياري)</b></summary>

يتضمن كل إصدار الملف `SHA256SUMS.txt` وتوقيعه Ed25519 ‏`SHA256SUMS.txt.sig`. ضع الاثنين بجانب ملف ZIP ثم شغّل:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

يجب أن ترى `ihateads-v…-universal.zip: OK` و`Signature Verified Successfully` (يتطلب OpenSSL 3.0 أو أحدث). يجري المحدّث داخل التطبيق الفحص نفسه قبل تثبيت أي تحديث.

</details>

## <a name="features"></a>الميزات

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>وداعًا للإعلانات على هاتفك ونقطة الاتصال.</b> في كل تطبيق على الهاتف، وكذلك على الحواسيب المحمولة وأجهزة التلفاز التي تشاركها الاتصال.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>ويب ويوتيوب بلا إزعاج.</b> يزيل إعلانات YouTube وإشعارات ملفات تعريف الارتباط والنوافذ المنبثقة وجدران مكافحة مانعات الإعلانات.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>اضغط لإخفاء أي شيء.</b> اختر لافتة مستعصية في الصفحة لتختفي إلى الأبد.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>اعرف بمن يتصل كل تطبيق.</b> سجل DNS مباشر لكل تطبيق مع السماح أو الحظر بضغطة واحدة، إضافة إلى جدار حماية لكل تطبيق.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard دون حجز خانة VPN.</b> WireGuard على مستوى النواة، وخوادم بروكسي، وKill Switch؛ وتظل تطبيقات VPN الأخرى تعمل.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>عند العطل يفتح الاتصال، ولا يقطعك أبدًا.</b> إذا توقف أي شيء تُزال القواعد؛ وتبقى السجلات في الذاكرة RAM فقط.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="يشارك هاتفك نقطة الاتصال مع تلفاز وحاسوب محمول وجهاز لوحي. يحظر IHateAds الإعلانات وأدوات التتبع والإعلانات المنبثقة ومعظم إشعارات ملفات تعريف الارتباط على مستوى الشبكة لكل جهاز منها، دون تثبيت أي شيء عليها.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>جميع الميزات</b></summary>

**محرك DNS مشفّر (DoH / DoT / IPv6)**
- ذاكرة تخزين مؤقت LRU مع تجميع اتصالات DoH وDoT، تُفرَّغ تلقائيًا عند التبديل بين Wi-Fi وبيانات الجوال وثنائي الشريحة.
- 4 أوضاع للحظر: `Null IP (0.0.0.0)`، `NXDOMAIN`، `NODATA`، `REFUSED`.
- اختبار سرعة DNS واختبار تسرب DNS (عند تشغيل WireGuard ينبّه أيضًا إذا مرّت حركة IPv6 خارج النفق) وحماية من DNS Rebinding وSafeSearch اختياري (Google وYouTube وBing وDuckDuckGo)، كلها مدمجة.
- **Trusted Wi-Fi**: على شبكات Wi-Fi الخاصة بك، أوقف مؤقتًا وسائل الحماية التي تختارها (حظر DNS، وتصفية HTTPS، وجدار الحماية، وVPN)؛ وتعود للعمل تلقائيًا عندما تغادر.
- **Settings → Advanced settings**: مدة تذكّر عمليات الحظر، وعنوان الحظر الخاص بك، وDNS الإقلاع (bootstrap)، والأسماء التي تُرسَل إلى DNS شبكة Wi-Fi نفسها (الراوتر، الشبكة الداخلية)، وإخفاء Encrypted Client Hello، واختبار قبل حفظ خادم DNS جديد، ومنافذ HTTPS إضافية، ونطاقات IP لا تُصفّى أبدًا، والتطبيقات المسموح لها بالإبقاء على QUIC. ويسجّل تبويب Debug ملف HAR لحركة المرور المصفّاة، وسجلًا لكل صفحة بالـ scriptlets والأخطاء والعناصر المخفية.
- **Phone maker trackers**: على هواتف Xiaomi وSamsung وOPPO وRealme وOnePlus وHuawei وHonor وvivo وiQOO، يعرض قسم Filters بطاقة تحظر بلمسة واحدة أدوات التتبع المدمجة في الهاتف.
- قوائم DNS منتقاة من HaGeZi وOISD وAdGuard وStevenBlack وPeter Lowe، تُحدَّث تلقائيًا وفق الجدول الذي تحدده (من كل 6 ساعات إلى كل 7 أيام، والافتراضي 24 ساعة، مع خيار تحديد وقت من اليوم والتحديث عبر Wi-Fi فقط) أو يدويًا.

**تصفية HTTPS انتقائية**
- تعمل فقط على المتصفحات والتطبيقات التي تختارها (يُضبط Chrome وDuckDuckGo وBrave تلقائيًا؛ ويُستثنى Firefox/Gecko افتراضيًا). أما الخدمات المصرفية والمدفوعات وبث الفيديو والتنزيلات فتمر دائمًا مباشرة دون تصفية.
- محرك تصفية (adblock-rust) للمتصفحات الخاضعة للتصفية: قواعد الشبكة والمرشحات التجميلية والسكربتات المصغّرة (scriptlets) من قوائم تصفية الويب (مرشحات uBlock مع الإصلاحات السريعة وunbreak والخصوصية والبرمجيات الضارة، وEasyList وEasyPrivacy وFanboy وURLhaus وقوائم Brave وقائمة إقليمية). يزيل إعلانات YouTube وإشعارات الموافقة على ملفات تعريف الارتباط وطلبات أدوات التتبع؛ وتُنزَّل مكتبة السكربتات المصغّرة أثناء التشغيل مثل قائمة التصفية.
- يخفي أيضًا جدران مكافحة مانعات الإعلانات ويطوي حاويات الإعلانات الفارغة.
- **Auto-reject cookie banners** (Filters → Shields، مفعّل افتراضيًا): يُرَدّ على نوافذ ملفات تعريف الارتباط بـ **Reject all** أو **Only necessary**، فتتذكر المواقع رفضك. لا يضغط أبدًا على زر القبول ولا يفتح أي صفحة أخرى.
- **Scam warning page** (Filters → Shields، مفعّل افتراضيًا): عندما يفتح متصفح مُفلتر موقعًا تصنّفه قائمة أمان كاحتيال أو تصيّد، تظهر صفحة تحذير واضحة بدل خطأ الاتصال، مع **Close tab** (Chrome) و**Go back** و**Continue anyway** (مسموح لمدة ساعة) و**Add to allow list**. لا يتم الاتصال بالموقع نفسه أبدًا. تستخدم قوائم الأمان المفعّلة لديك (uBO Badware Risks افتراضيًا؛ وHaGeZi TIF وBadware Hoster عند تفعيلهما).
- أداة اختيار العناصر داخل الصفحة: اضغط على لافتة لإخفائها إلى الأبد؛ ويضبط **Parent** و**Child** ما يتم اختياره بدقة.
- يشغّل سكربتات المستخدم (UserScripts) الخاصة بك بواجهة `GM_*` القياسية: تثبيت بلمسة من متاجر السكربتات (مع عرض ما يطلبه السكربت أولًا)، وطلبات بين المواقع مقصورة على مضيفات `@connect`، وأوامر القائمة، والتنزيل إلى مجلد Download، وفحص التحديثات، وآخر الأخطاء، وخيارات لكل سكربت لإيقافه على مواقع تختارها أو تشغيله على مواقع الجوال (`m.`) أو تحميل مواقعه بنسخة سطح المكتب.
- لا يتدخل في اختبارات CAPTCHA (Cloudflare Turnstile وhCaptcha وreCAPTCHA) ونوافذ تسجيل الدخول/OAuth وأشرطة البحث.

**درع الخصوصية**
- يزيل معاملات التتبع (`utm_*` و`fbclid` و`gclid` و`si` و`igsh` وغيرها) قبل أن تغادر الطلبات هاتفك.
- **Clean links**: شريط العنوان، والروابط التي تضغط عليها مطولًا وتنسخها، وأزرار **Copy link** و**Share** الخاصة بالمواقع، كلها تعطي روابط نظيفة أيضًا.
- **Privacy report** (Home → Statistics): صورة جاهزة للمشاركة توضح عدد الإعلانات وأدوات التتبع المحظورة وأماكن الخوادم المحظورة. تُنشأ على الهاتف وتحتوي على أرقام فقط؛ ولا تظهر أسماء التطبيقات إلا إذا فعّلتها.
- يحظر تسرب عنوان IP المحلي عبر WebRTC مع استمرار عمل مكالمات Google Meet وDiscord وWhatsApp Web.
- يرسل ترويسات Global Privacy Control (GPC) ويخفي بصمة الجهاز المعتمدة على البطارية.

**WireGuard والبروكسي وجدار الحماية**
- WireGuard على مستوى النواة (`wg0.conf`)، وملفات بروكسي SOCKS5 وHTTP مع Kill Switch صارم لـ IPv4 + IPv6، دون استخدام خانة VPN في أندرويد.
- تعثر ميزة Scan Live على خوادم بروكسي عامة تعمل، وتستبدل أي خادم يتوقف عن العمل؛ وتعرض بطاقة البروكسي ما إذا كان يستجيب وسرعته وزر **Check now**.
- إذا توقف خادم WireGuard الخاص بك عن الاستجابة، يعيد IHateAds الاتصال مرة واحدة ثم يوقف VPN كي يبقى الإنترنت يعمل (عند تشغيل Kill Switch تبقى حركة المرور محظورة).
- نفق مُقسَّم بالتضمين/الاستثناء مع دعم ملف العمل والتطبيقات المستنسخة.
- جدار حماية لكل تطبيق (Wi-Fi / بيانات الجوال / كلاهما، وأثناء التجوال فقط، والشبكة المحلية، وحسب جدول زمني، وحظر التطبيقات الجديدة من البداية)، وGaming Bypass، وقائمة App Bypass كاملة. وقواعد تجاوز SNI/DPI لكل نطاق أو تطبيق.
- **Focus mode** (Apps → Firewall): يفصل التطبيقات التي تحددها عن الإنترنت لمدة 30 دقيقة أو ساعة أو ساعتين، أو في أوقات محددة. ينتهي تلقائيًا، ويمكن إنهاؤه مبكرًا بـ **Stop**.

**نقطة اتصال 5G وثنائي الشريحة**
- تحظى الأجهزة المتصلة بنقطة الاتصال بحظر الإعلانات وأدوات التتبع والإعلانات المنبثقة ومعظم إشعارات ملفات تعريف الارتباط على مستوى الشبكة، دون تثبيت أي شيء عليها.
- الاستعادة السريعة بعد تبديل الشبكة أو الشريحة تُفرّغ المقابس القديمة وذاكرة DNS تلقائيًا.
- ضبط MSS (MSS clamping) لـ IPv4 + IPv6، حتى لا يتعثر بث الفيديو عبر نقطة الاتصال.

**ثقة بشهادات CA دون تعارضات**
- ثقة بشهادات CA دون إعادة تشغيل لكلٍّ من Conscrypt APEX ومخزن شهادات CA الخاص بالمستخدم، مع معالجة Certificate Transparency.
- اجعل أي شهادة CA موثوقة على مستوى النظام من **Settings → Protection → Certificates**: ارفع أو الصق ملف PEM أو DER أو CRT / CER أو P7B / P7C أو P12 / PFX أو ملف أندرويد `<hash>.0`، أو فعّل **Trust user certificates** للوثوق بكل ما هو مثبّت في إعدادات أندرويد. لا حاجة إلى أي وحدة أخرى.
- تبقى شهادات CA الأخرى التي ثبّتّها كما هي؛ والتعطيل أو إلغاء التثبيت يزيل فقط ما أضافه IHateAds.
- تريد DNS فقط؟ أوقف شهادة الجذر Root CA (راجع [الأسئلة الشائعة](#faq)).

</details>

## <a name="compare"></a>المقارنة

يقدّم IHateAds الإمكانات الثمانية كلها، مجانًا وبرخصة MIT. وإليك كيف يقارن بمانع يعتمد على ملف hosts، وتطبيق يعتمد على VPN، وDNS الخاص.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="مخطط مقارنة: يمتلك IHateAds الإمكانات الثمانية كلها. أما AdAway وAdGuard وDNS الخاص فيفتقد كلٌّ منها عدة إمكانات أو يأتي بقيود. الجدول الكامل في النسخة النصية أدناه.">
</picture>

<details>
<summary><b>النسخة النصية من المقارنة</b></summary>

| الإمكانية | IHateAds | AdAway (hosts، روت) | AdGuard (تطبيق أندرويد) | DNS الخاص (مدمج) |
| :--- | :---: | :---: | :---: | :---: |
| التثبيت والتحديث دون إعادة تشغيل | ✅ نعم، نحو ثانيتين | ⚠️ قد يتطلب إعادة تشغيل | ✅ نعم | ✅ نعم |
| يترك خانة VPN متاحة | ✅ نعم | ✅ نعم | ⚠️ يعتمد على الوضع؛ وضع البروكسي بالروت يتجنب VPN | ✅ نعم |
| حظر الإعلانات وأدوات التتبع والنوافذ المنبثقة لأجهزة نقطة الاتصال | ✅ نعم، ومعظم إشعارات ملفات تعريف الارتباط أيضًا | ⚠️ جزئي | ❌ لا | ❌ لا |
| تصفية تجميلية وتصفية ملفات تعريف الارتباط ويوتيوب داخل الصفحة | ✅ نعم | ❌ لا | ✅ نعم، مدفوع | ❌ لا |
| جدار حماية Wi-Fi / بيانات الجوال لكل تطبيق | ✅ نعم | ❌ لا | ✅ نعم، مدفوع | ❌ لا |
| سجل DNS مباشر لكل تطبيق، سماح/حظر بضغطة واحدة | ✅ نعم | ❌ لا | ✅ نعم | ⚠️ دون تحديد التطبيق |
| WireGuard بالروت والبروكسي وتجاوز DPI | ✅ نعم | ❌ لا | ❌ لا | ❌ لا |
| مفتوح المصدر ومجاني | ✅ نعم، MIT | ✅ نعم | ❌ لا | ⚠️ خدمة مستضافة |

<sub>AdAway = الحظر عبر ملف hosts في وضع الروت · AdGuard = تطبيق أندرويد · DNS الخاص = الإعداد المدمج في أندرويد.</sub>

</details>

<details>
<summary><b>في سطر واحد لكلٍّ منها</b></summary>

- **مقارنةً بـ AdAway (روت):** دون إعادة تشغيل للتثبيت أو التحديث، وحظر الإعلانات وأدوات التتبع والنوافذ المنبثقة لأجهزة نقطة الاتصال، إضافة إلى تصفية HTTPS التجميلية وجدار حماية لكل تطبيق وسجل DNS مباشر لكل تطبيق.
- **مقارنةً بـ AdGuard (تطبيق):** جدار الحماية لكل تطبيق وتصفية HTTPS داخل الصفحات مجانيان ومفتوحا المصدر هنا (ومدفوعان في AdGuard)، إضافة إلى حظر الإعلانات وأدوات التتبع والنوافذ المنبثقة لأجهزة نقطة الاتصال وWireGuard بالروت.
- **مقارنةً بـ DNS الخاص:** يحظر لكل تطبيق مع سجل يوضح اسم التطبيق، ويصفّي داخل الصفحات، ويضيف جدار حماية وحظرًا لأجهزة نقطة الاتصال.

</details>

## <a name="webui"></a>WebUI

أربعة تصاميم مختلفة فعلًا، لا مجرد ألوان مميزة، تبدّل بينها بضغطة واحدة من **Settings → Appearance**. ملائمة لشاشات AMOLED، ومتاحة بـ **16 لغة** مع دعم كامل للكتابة من اليمين إلى اليسار.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="الرئيسية: حالة الحماية ونسبة الاستعلامات المحظورة وآخر 24 ساعة"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="قوائم التصفية: قوائم DNS مع عدد القواعد وآخر تحديث"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="سجل DNS المباشر: كل استعلام مع تطبيقه، محظور أو مسموح، مع سماح أو حظر بلمسة واحدة"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="الإعدادات: خادم DNS وتصفية HTTPS والشهادات والخصوصية"></picture>
</div>

<div align="center"><sub>الرئيسية · قوائم التصفية · سجل الاستعلامات المباشر · الإعدادات بسمة Swiss OLED (فاتحة أو داكنة حسب سمة GitHub لديك). بيانات توضيحية.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="سمات WebUI الأربع على شكل عينات ألوان: Spatial Glass وSwiss OLED وMaterial Expressive وAurora Alive."></div>

<sub>تستخدم العينات الألوان الخاصة بكل سمة في WebUI. علامات التبويب: <b>الرئيسية</b> · <b>التصفية</b> · <b>التطبيقات</b> · <b>السجلات</b> · <b>الإعدادات</b></sub>

<details>
<summary><b>السمات الأربع واللغات الست عشرة</b></summary>

- **Spatial Glass** (الافتراضية): بطاقة رئيسية مقسومة، وأسطح زجاجية شفافة، وشريط إرساء عائم على شكل كبسولة.
- **Swiss OLED**: فاتح أو داكن بلون `#000` خالص (يتبع هاتفك افتراضيًا، أو اختر **فاتح** / **داكن**)، مع مؤشر حماية متحرك، ورسوم بيانية تفاعلية لكل ساعة، واختصارات في الرئيسية لإعداداتك المفضلة، وإعدادات تُفتح في نوافذ منبثقة عائمة.
- **Material Expressive**: حاويات لونية من Material 3 مع زر طاقة متحوّل الشكل.
- **Aurora Alive**: واجهة رئيسية بخلفية محيطية متحركة مع شارات حالة مدارية.

اللغات (تُكتشف تلقائيًا): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>ما وراء الكواليس

ملف تنفيذي واحد مكتوب بـ Rust (`ihateadsd`) يعمل خلف قواعد iptables / ip6tables، لذا لا يحتاج أبدًا إلى خانة VPN في أندرويد. ويضمن مراقب (`supervise.sh`) فتح الاتصال دون تصفية إذا توقف في أي وقت.

<details>
<summary><b>مخطط البنية</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="تمر التطبيقات وأجهزة نقطة الاتصال عبر قواعد iptables (دون خانة VPN) إلى الخدمة الخلفية ihateadsd المكتوبة بـ Rust، التي تتولى DNS ‏(DoH/DoT) وتصفية HTTPS للتطبيقات المختارة وWireGuard/البروكسي، لتقدّم إنترنت نظيفًا. ويفتح مراقبٌ الاتصال دون تصفية إذا توقفت الخدمة.">
</picture>

</details>

<details>
<summary><b>الأمان والبناء من الشيفرة المصدرية</b></summary>

- مكتوب بلغة **Rust** الآمنة للذاكرة، مع أكثر من 290 اختبارًا آليًا بـ Rust إضافة إلى اختبارات JS وshell، و**تكامل مستمر عبر GitHub Actions لأربع واجهات ABI** (`arm64-v8a`، `armeabi-v7a`، `x86_64`، `x86`).
- ينشر كل إصدار **ملف `SHA256SUMS.txt` موقّعًا بـ Ed25519**، يتحقق منه المُحدِّث المدمج في التطبيق قبل التثبيت.
- تبقى السجلات في الذاكرة RAM فقط. وتُحفظ الإعدادات في `/data/adb/ihateads/` ويُنسخ منها احتياطيًا تلقائيًا عند إلغاء التثبيت.
- إزالة شهادة CA غير مدمّرة: تبقى شهادات CA الأخرى التي ثبّتّها عند التعطيل أو إلغاء التثبيت.

يُبنى ملف ZIP للوحدة من هذا المستودع فقط (الخدمة الخلفية بـ Rust في `src/`، والسكربتات وWebUI في `module/`). الوصفة المعتمدة هي [`.github/workflows/release.yml`](../.github/workflows/release.yml)؛ ومحليًا:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

يحزم `./build_module.sh` ملف ZIP لمعمارية arm64 واحدة من `target/release/ihateadsd`.

</details>

## <a name="faq"></a>الأسئلة الشائعة

<details>
<summary><b>هل يمكن أن يقطع اتصالي بالإنترنت؟</b></summary>

لا. يراقب مراقبٌ (`supervise.sh`) الخدمة الخلفية ويفتح الاتصال دون تصفية إذا توقف أي شيء: تُزال قواعد إعادة التوجيه ويستمر الإنترنت لديك في العمل بشكل طبيعي.

</details>

<details>
<summary><b>هل ستتعطل التطبيقات المصرفية أو الألعاب أو اختبارات CAPTCHA أو مكالمات الفيديو؟</b></summary>

لا. لا يُعترض أبدًا على نطاقات البنوك والمدفوعات والجهات الحكومية وCAPTCHA. وتعمل مكالمات الفيديو (Google Meet وDiscord وWhatsApp Web) مع تفعيل درع الخصوصية. أضف الألعاب إلى **Gaming Bypass**، أو ضع أي تطبيق في قائمة **Bypass** لترك حركة بياناته دون تصفية.

</details>

<details>
<summary><b>أستخدم DNS الخاص أو تطبيق VPN آخر. هل يعملان معًا؟</b></summary>

نعم. لا يحجز IHateAds خانة VPN في أندرويد أبدًا، لذا يعمل أي تطبيق VPN إلى جانبه. إذا كان DNS الخاص مضبوطًا على اسم مضيف مخصص، يتجاوز أندرويد خادم DNS المحلي (ويظل الإنترنت يعمل)؛ اضبط DNS الخاص على **Off** أو **Automatic** للحصول على حظر كامل للإعلانات عبر DNS. تذهب استعلامات التطبيقات التي تستخدم تطبيق VPN آخر افتراضيًا إلى خادم DNS الخاص بذلك الـ VPN؛ ولفلترتها أيضًا فعّل **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). إذا استغرق تطبيق VPN وقتًا طويلًا للاتصال، فأضفه ضمن **Apps → Bypass / VPN**: عندها تذهب استعلامات DNS الخاصة به مباشرة إلى الشبكة. يشمل المفتاح DNS النظام للتطبيقات داخل النفق. تطبيق VPN له محلّل DNS خاص (مثل fake-IP) يجيب عن هذه الاستعلامات بنفسه؛ لتصفيتها اضبط DNS الأعلى لذلك التطبيق على `127.0.0.1:15353` (متاح لتطبيقات VPN ما دام المفتاح مفعّلًا؛ وتظهر الاستعلامات في السجل باسم تطبيق VPN) (#36).

</details>

<details>
<summary><b>هل يحظر الإعلانات على الأجهزة المتصلة بنقطة الاتصال لديّ؟</b></summary>

نعم. تحظى الحواسيب المحمولة والأجهزة اللوحية وأجهزة التلفاز الذكية المتصلة بنقطة الاتصال بحظر الإعلانات وأدوات التتبع والإعلانات المنبثقة ومعظم إشعارات ملفات تعريف الارتباط على مستوى الشبكة، دون تثبيت أي شيء عليها، إضافة إلى ضبط MSS لـ IPv4 + IPv6 والاستعادة السريعة عند التبديل بين الشريحتين. أما التنظيف داخل الصفحات، مثل إخفاء خانات الإعلانات الفارغة وتصفية YouTube، فهو مخصص للتطبيقات على الهاتف نفسه. والأجهزة التي تستخدم "DNS آمنًا" مضمّنًا خاصًا بها تتجاوز DNS الهاتف.

</details>

<details>
<summary><b>هل يعمل على Android 14–17+؟ وماذا عن شهادات CA الأخرى لديّ؟</b></summary>

نعم. يتعامل مع كلٍّ من Conscrypt APEX ‏(`/apex/com.android.conscrypt/cacerts`) ومخزن شهادات CA الخاص بالمستخدم (لمخزن الجذر Root Store في Chrome 158+) دون إعادة تشغيل. وتبقى شهادات CA الأخرى التي ثبّتّها كما هي عند تثبيت IHateAds أو تحديثه أو تعطيله أو إلغاء تثبيته.

</details>

<details>
<summary><b>هل يمكن للتطبيقات الوثوق بشهادة CA الخاصة بي (لبروكسي تصحيح الأخطاء أو خادم منزلي أو العمل)؟</b></summary>

نعم، دون أي وحدة إضافية. افتح **Settings → Protection → Certificates**:

- **Add certificate**: ارفع أو الصق ملف PEM أو DER أو CRT / CER أو P7B / P7C أو P12 / PFX (يطلب كلمة المرور الخاصة به) أو ملف أندرويد `<hash>.0`. يتحقق IHateAds منه، ويعرض الجهة المالكة والجهة المُصدِرة وتاريخ الانتهاء وبصمة SHA-256، ثم يضعه في مخزن النظام (Conscrypt APEX على Android 14+، و`/system/etc/security/cacerts` في الإصدارات الأقدم) دون إعادة تشغيل. وإذا لم تكن الشهادة مُعلَّمة على أنها CA فستظهر لك رسالة تحذير، والقرار لك.
- **Trust user certificates**: يثق أيضًا بكل شهادات CA التي ثبّتّها في إعدادات أندرويد (لجميع المستخدمين وملفات العمل)، ويواكب أي إضافة أو إزالة تجريها هناك.

لا تُضف إلا الشهادات التي تثق بها: فشهادة CA الموثوقة يمكنها قراءة حركة HTTPS التي تُستخدم لها. وإزالة شهادة، أو إيقاف الإعداد، أو تعطيل IHateAds أو إلغاء تثبيته، لا يزيل إلا ما أضافه IHateAds؛ ولا تُغيَّر أبدًا شهاداتك في إعدادات أندرويد.

</details>

<details>
<summary><b>أريد تصفية DNS فقط. هل يمكنني الاستغناء عن شهادة الجذر Root CA؟</b></summary>

نعم. أوقف **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (مفتاح الإعداد `"system_ca_trust": false`). عندها لا يحقن IHateAds شهادته أبدًا في مخازن النظام أو Conscrypt أو المستخدم، ولا يركّب أي `tmpfs`، ولا يمسّ Certificate Transparency، سواء عند الإقلاع أو بعد التحديثات. وإيقافه أثناء التشغيل يزيل ما أضافه IHateAds (وتبقى شهادات CA الخاصة بالوحدات الأخرى). تتوقف تصفية HTTPS مؤقتًا، بينما تستمر تصفية DNS وجدار الحماية ونقطة الاتصال وWireGuard في العمل. ولإلغاء الاشتراك قبل التشغيل الأول، أنشئ الملف `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>هل هو متاح في KernelSU Modules أو MMRL؟</b></summary>

ليس بعد. إدراجه في كتالوج [KernelSU Modules](https://modules.kernelsu.org) وفي [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (الذي يمكن تصفحه في MMRL) مُخطَّط له ([#18](https://github.com/ash-iir/ihateads/issues/18)). وحتى ذلك الحين، ثبّت ملف ZIP من [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>حل المشكلات

- **موقع أو تطبيق لا يعمل جيدًا.** في **السجلات** ابحث عن الإدخال المحظور واضغط **سماح**. إذا تعطّل موقع واحد فقط في متصفح تتم تصفيته، فأضفه في **الإعدادات → الحماية → تصفية HTTPS والتجاوز → النطاقات المتجاوزة**. إذا تعطّل تطبيق بعد تشغيل تصفية HTTPS له، فأوقفه في **التطبيقات → HTTPS** واضغط **حفظ التطبيقات**؛ ولترك تطبيق دون أي تصفية، أضفه في **التطبيقات → تجاوز / VPN**.
- **ما زالت الإعلانات تظهر.** تحقق من أن الحماية مفعّلة (**الرئيسية**) واضغط زر **Action** الخاص بالوحدة لتحديث قوائم التصفية. إذا كان DNS الخاص في Android مضبوطًا على اسم مضيف، فاضبطه على **إيقاف** أو **تلقائي**.
- **لا يوجد زر WebUI في Magisk.** اضغط زر **Action** الخاص بالوحدة: فهو يحدّث القوائم ويفتح WebUI في متصفحك. يعمل KsuWebUI وMMRL أيضًا. إذا ذكرت WebUI أنها مقفلة، فافتحها مرة أخرى من مدير الروت.
- **حظر DNS فقط.** أوقف **الإعدادات → الحماية → تصفية HTTPS والتجاوز → تثبيت شهادة الجذر في النظام**: لن تُثبَّت أي شهادة وتتوقف تصفية HTTPS مؤقتًا (راجع [الأسئلة الشائعة](#faq)).
- **السجلات.** لا يكتب IHateAds أي ملف سجل؛ تبقى السجلات في الذاكرة RAM فقط. يعرض **السجلات** كل استعلام مع تطبيقه. لمشكلة في صفحة، يسجّل **الإعدادات → الإعدادات المتقدمة → تصحيح** الطلبات المصفّاة (يضع **حفظ ملف HAR** الملف في Download) وسجلًا لكل صفحة.
- **الإبلاغ عن مشكلة.** [افتح بلاغ خطأ](https://github.com/ash-iir/ihateads/issues/new/choose) مع هاتفك وإصدار Android ومدير الروت وإصدار IHateAds. يفيد ملف HAR أو لقطة شاشة من **السجلات**؛ احذف أي بيانات شخصية أولًا. إيقاف الحماية يُبقي الإنترنت يعمل أثناء الانتظار.

## <a name="uninstall"></a>إلغاء التثبيت

أزل IHateAds من مدير الروت (**الوحدات**). يجري التنظيف عندما يزيل المدير الوحدة، وفي معظم المديرين عند إعادة التشغيل التالية.

**ما يُزال:**
- قواعد إعادة التوجيه والجدار الناري (iptables / ip6tables)، وواجهة WireGuard ومساراتها؛
- شهادة IHateAds Root CA وشهادات CA التي أضفتها عبر IHateAds، من مخزني النظام والمستخدم (تبقى شهادات CA الأخرى)؛ ويعود Certificate Transparency إلى الوضع الافتراضي؛
- مجلد البيانات `/data/adb/ihateads/` (الإعدادات والقوائم المنزّلة والإحصاءات).

**ما يبقى:**
- نسخة احتياطية واحدة، `/data/adb/ihateads-backup-<date>.tar.gz` (للروت فقط): الإعدادات والقواعد المخصصة وملفات تعريف WireGuard (مع مفاتيحها) والسكربتات وشهادات CA الخاصة بك وIHateAds Root CA. عند تثبيت IHateAds مجددًا تُستعاد عند أول تشغيل. تُحفظ أحدث نسخة فقط، والنسخة الأقدم من 30 يومًا تُحذف بدل استعادتها.
- إذا تعذّرت كتابة هذه النسخة، تبقى إعداداتك في `/data/adb/ihateads/` (تُحذف القوائم وملفات التشغيل فقط).

لإزالة كل شيء، احذف النسخة الاحتياطية أيضًا: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>مبني بـ Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">سجل التغييرات</a> · <a href="https://github.com/ash-iir/ihateads/issues">الإبلاغ عن مشكلة</a><br>إذا جعل IHateAds هاتفك أنظف، فإن منحه ⭐ يساعد الآخرين على العثور عليه.</sub></div>

<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <b>हिन्दी</b> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: Android के लिए root ऐड ब्लॉकर। न रीबूट, न VPN स्लॉट की ज़रूरत, और आपके हॉटस्पॉट पर भी ऐड ब्लॉकिंग।">
</picture>

<p><b>Android ऐड ब्लॉकर, जो hosts फ़ाइल से कहीं आगे है।</b><br>
KernelSU, Magisk और APatch के लिए एक root मॉड्यूल: DNS और पेज के भीतर HTTPS फ़िल्टरिंग, हर ऐप के लिए अलग फ़ायरवॉल और आपके हॉटस्पॉट डिवाइसों के लिए नेटवर्क-स्तर की ब्लॉकिंग, सब कुछ एक ही Rust डेमन में। आपका VPN स्लॉट खाली रहता है।</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="नवीनतम IHateAds ZIP डाउनलोड करें"></a>

<sub>हर फ़ोन के लिए एक ही ZIP · Android 10–17+ · साइन किए हुए, सत्यापित अपडेट · <a href="https://github.com/ash-iir/ihateads/releases">सभी रिलीज़</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[इंस्टॉल करें](#install) · [फ़ीचर](#features) · [तुलना](#compare) · [अक्सर पूछे जाने वाले प्रश्न](#faq) · [समस्या समाधान](#troubleshooting) · [अनइंस्टॉल](#uninstall)

</div>

## <a name="install"></a>इंस्टॉल करें

इसके लिए **Android 10–17+** पर चलने वाला ऐसा rooted फ़ोन चाहिए जिसमें **KernelSU**, **APatch** या **Magisk** हो।

1. [Releases](https://github.com/ash-iir/ihateads/releases/latest) से `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) डाउनलोड करें।
2. अपने root मैनेजर में **Modules → Install from storage** खोलें और ZIP चुनें।
3. हो गया। सुरक्षा लगभग 2 सेकंड में शुरू हो जाती है, **बिना रीबूट के**।

**WebUI खोलें:** KernelSU या APatch में IHateAds के बगल में **WebUI** पर टैप करें। Magisk पर KsuWebUI या MMRL का इस्तेमाल करें।

<a name="verify"></a>
<details>
<summary><b>डाउनलोड की जाँच करें (वैकल्पिक)</b></summary>

हर रिलीज़ में `SHA256SUMS.txt` और उसका Ed25519 सिग्नेचर `SHA256SUMS.txt.sig` होता है। दोनों को ZIP के पास रखें और चलाएँ:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

आपको `ihateads-v…-universal.zip: OK` और `Signature Verified Successfully` दिखना चाहिए (OpenSSL 3.0 या नया चाहिए)। ऐप के अंदर का अपडेटर भी कोई अपडेट इंस्टॉल करने से पहले यही जाँच करता है।

</details>

## <a name="features"></a>फ़ीचर

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>फ़ोन और हॉटस्पॉट, दोनों पर ऐड ग़ायब।</b> फ़ोन का हर ऐप, साथ ही वे लैपटॉप और टीवी जिनके साथ आप हॉटस्पॉट शेयर करते हैं।</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>साफ़-सुथरा वेब और YouTube।</b> YouTube ऐड, कुकी बैनर, पॉपअप और ऐंटी-ऐडब्लॉक दीवारें हटाता है।</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>टैप करें और कुछ भी छिपाएँ।</b> पेज में किसी ज़िद्दी बैनर को चुनें और वह हमेशा के लिए ग़ायब।</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>देखें कि हर ऐप किससे संपर्क करता है।</b> हर ऐप का लाइव DNS लॉग, एक टैप में अनुमति दें या ब्लॉक करें, साथ में हर ऐप के लिए फ़ायरवॉल।</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>VPN स्लॉट के बिना WireGuard।</b> कर्नेल WireGuard, प्रॉक्सी और Kill Switch; दूसरे VPN ऐप भी चलते रहते हैं।</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>गड़बड़ी में कनेक्शन खुला रहता है, आप कभी लॉक आउट नहीं होते।</b> अगर कुछ भी रुकता है, तो नियम हट जाते हैं; लॉग केवल RAM में रहते हैं।</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="आपका फ़ोन अपना हॉटस्पॉट एक टीवी, एक लैपटॉप और एक टैबलेट के साथ शेयर करता है। IHateAds इनमें से हर एक के लिए नेटवर्क स्तर पर ऐड, ट्रैकर, पॉप-अप ऐड और ज़्यादातर कुकी बैनर ब्लॉक करता है, और उन पर कुछ भी इंस्टॉल नहीं करना पड़ता।">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>सभी फ़ीचर</b></summary>

**एन्क्रिप्टेड DNS इंजन (DoH / DoT / IPv6)**
- DoH और DoT कनेक्शन पूलिंग के साथ LRU कैश, जो Wi-Fi / मोबाइल डेटा / डुअल-SIM बदलने पर अपने-आप साफ़ हो जाता है।
- 4 ब्लॉक मोड: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`।
- बिल्ट-इन DNS स्पीड टेस्ट, DNS लीक टेस्ट (WireGuard चालू होने पर यह IPv6 ट्रैफ़िक के टनल से बाहर जाने पर भी चेतावनी देता है), DNS रीबाइंडिंग सुरक्षा और वैकल्पिक SafeSearch (Google, YouTube, Bing, DuckDuckGo)।
- **Trusted Wi-Fi**: अपने ख़ुद के Wi-Fi नेटवर्क पर अपनी चुनी हुई सुरक्षाएँ (DNS ब्लॉकिंग, HTTPS फ़िल्टरिंग, फ़ायरवॉल, VPN) रोक दें; नेटवर्क छोड़ते ही वे अपने-आप फिर चालू हो जाती हैं।
- **Settings → Advanced settings**: ब्लॉक कितनी देर याद रखे जाएँ, आपका अपना ब्लॉक पता, बूटस्ट्रैप DNS, वे नाम जो आपके Wi-Fi के अपने DNS पर जाएँ (राउटर, इंट्रानेट), Encrypted Client Hello छिपाना, नया DNS सर्वर सेव करने से पहले टेस्ट, अतिरिक्त HTTPS पोर्ट, कभी फ़िल्टर न होने वाली IP रेंज और वे ऐप जिन्हें QUIC रखने की अनुमति है। इसका Debug टैब फ़िल्टर किए गए ट्रैफ़िक की HAR फ़ाइल और हर पेज के स्क्रिप्टलेट, एरर और छिपाए गए एलिमेंट का लॉग रिकॉर्ड करता है।
- **Phone maker trackers**: Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo और iQOO फ़ोन पर Filters में एक कार्ड दिखता है, जो एक टैप में उस फ़ोन में पहले से मौजूद ट्रैकर ब्लॉक कर देता है।
- HaGeZi, OISD, AdGuard, StevenBlack और Peter Lowe की चुनी हुई DNS सूचियाँ, जो आपके तय शेड्यूल पर अपने-आप (हर 6 घंटे से 7 दिन तक, डिफ़ॉल्ट 24 घंटे, वैकल्पिक रूप से दिन का कोई समय और केवल Wi-Fi पर) या हाथ से रीफ़्रेश होती हैं।

**चुनिंदा HTTPS फ़िल्टरिंग**
- केवल आपके चुने हुए ब्राउज़रों और ऐप्स पर चलती है (Chrome, DuckDuckGo और Brave अपने-आप सेट हो जाते हैं; Firefox/Gecko डिफ़ॉल्ट रूप से बाहर रहते हैं)। बैंकिंग, पेमेंट, वीडियो स्ट्रीम और डाउनलोड हमेशा सीधे गुज़रते हैं।
- फ़िल्टर किए गए ब्राउज़रों के लिए फ़िल्टर इंजन (adblock-rust): वेब फ़िल्टर सूचियों से नेटवर्क नियम, कॉस्मेटिक फ़िल्टर और scriptlets (quick fixes, unbreak, privacy और badware के साथ uBlock filters, EasyList, EasyPrivacy, Fanboy, URLhaus, Brave की सूचियाँ और एक क्षेत्रीय सूची)। YouTube ऐड, कुकी सहमति बैनर और ट्रैकर अनुरोध हटाता है; scriptlet लाइब्रेरी किसी फ़िल्टर सूची की तरह रन टाइम पर डाउनलोड होती है।
- ऐंटी-ऐडब्लॉक दीवारें भी छिपाता है और खाली ऐड कंटेनर समेट देता है।
- **Auto-reject cookie banners** (Filters → Shields, डिफ़ॉल्ट रूप से चालू): कुकी पॉपअप का जवाब **Reject all** या **Only necessary** से दिया जाता है, ताकि साइटें आपका इनकार याद रखें। यह कभी स्वीकार करने वाला बटन नहीं दबाता और कभी कोई दूसरा पेज नहीं खोलता।
- **Scam warning page** (Filters → Shields, डिफ़ॉल्ट रूप से चालू): जब फ़िल्टर किया गया ब्राउज़र ऐसी साइट खोले जिसे सुरक्षा सूची स्कैम या फ़िशिंग बताती है, तो कनेक्शन एरर की जगह साफ़ चेतावनी पेज दिखता है, जिसमें **Close tab** (Chrome), **Go back**, **Continue anyway** (1 घंटे के लिए अनुमति) और **Add to allow list** हैं। असली साइट से कभी संपर्क नहीं होता। आपकी चालू सुरक्षा सूचियाँ इस्तेमाल होती हैं (डिफ़ॉल्ट रूप से uBO Badware Risks; HaGeZi TIF और Badware Hoster जब आप उन्हें चालू करें)।
- पेज के भीतर एलिमेंट पिकर: किसी बैनर पर टैप करें और उसे हमेशा के लिए छिपा दें; **Parent** और **Child** से चुने गए हिस्से को बारीकी से तय करें।
- आपकी अपनी UserScripts मानक `GM_*` स्क्रिप्ट API के साथ चलाता है: स्क्रिप्ट स्टोर से एक टैप में इंस्टॉल (पहले दिखाता है कि स्क्रिप्ट क्या माँगती है), क्रॉस-साइट अनुरोध केवल स्क्रिप्ट के `@connect` होस्ट तक, मेनू कमांड, Download फ़ोल्डर में डाउनलोड, अपडेट जाँच, हाल की त्रुटियाँ, और हर स्क्रिप्ट के विकल्प: चुनी हुई साइटों पर बंद करना, मोबाइल (`m.`) साइटों पर चलाना या उसकी साइटों को डेस्कटॉप साइट के रूप में लोड करना।
- CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA), लॉगिन/OAuth डायलॉग और सर्च बार को नहीं छेड़ता।

**Privacy Shield**
- अनुरोधों के आपके फ़ोन से निकलने से पहले ही ट्रैकिंग पैरामीटर (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` और भी) हटा देता है।
- **Clean links**: एड्रेस बार, लंबा दबाकर कॉपी किए गए लिंक, और साइटों के अपने **Copy link** और **Share** बटन भी साफ़ लिंक देते हैं।
- **Privacy report** (Home → Statistics): शेयर करने के लिए तैयार एक तस्वीर, जो दिखाती है कि कितने ऐड और ट्रैकर ब्लॉक हुए और ब्लॉक किए गए सर्वर कहाँ हैं। यह फ़ोन पर ही बनती है और इसमें सिर्फ़ आँकड़े होते हैं; ऐप के नाम तभी दिखते हैं जब आप उन्हें चालू करें।
- WebRTC से लोकल IP लीक होना रोकता है, जबकि Google Meet, Discord और WhatsApp Web कॉल चलती रहती हैं।
- Global Privacy Control (GPC) हेडर भेजता है और बैटरी फ़िंगरप्रिंटिंग को छिपाता है।

**WireGuard, प्रॉक्सी और फ़ायरवॉल**
- कर्नेल WireGuard (`wg0.conf`), SOCKS5 और HTTP प्रॉक्सी प्रोफ़ाइल, सख़्त IPv4 + IPv6 Kill Switch के साथ, Android के VPN स्लॉट के बिना।
- Scan Live काम करने वाली सार्वजनिक प्रॉक्सी ढूँढता है और ऑफ़लाइन हो जाने वाली प्रॉक्सी को बदल देता है; प्रॉक्सी कार्ड दिखाता है कि वह जवाब दे रही है या नहीं, उसकी स्पीड, और एक **Check now** बटन।
- अगर आपका अपना WireGuard सर्वर जवाब देना बंद कर दे, तो IHateAds एक बार फिर से कनेक्ट करता है और फिर VPN बंद कर देता है ताकि इंटरनेट चलता रहे (Kill Switch चालू हो तो ट्रैफ़िक ब्लॉक ही रहता है)।
- Work Profile और Clone App सपोर्ट के साथ include/exclude स्प्लिट टनलिंग।
- हर ऐप के लिए फ़ायरवॉल (Wi-Fi / मोबाइल डेटा / दोनों, सिर्फ़ रोमिंग में, लोकल नेटवर्क, शेड्यूल पर, और नए ऐप शुरू से ही ब्लॉक), Gaming Bypass और पूरी App Bypass सूची। हर डोमेन या ऐप के लिए SNI/DPI बायपास नियम।
- **Focus mode** (Apps → Firewall): आपके चुने हुए ऐप का इंटरनेट 30 मिनट, 1 घंटे या 2 घंटे के लिए, या तय समय पर बंद कर देता है। यह अपने-आप ख़त्म हो जाता है; **Stop** से इसे पहले ख़त्म किया जा सकता है।

**5G और डुअल-SIM हॉटस्पॉट**
- हॉटस्पॉट डिवाइसों पर नेटवर्क स्तर पर ऐड, ट्रैकर, पॉप-अप ऐड और ज़्यादातर कुकी बैनर ब्लॉक होते हैं, और उन पर कुछ भी इंस्टॉल नहीं करना पड़ता।
- नेटवर्क या SIM बदलने के बाद तेज़ रिकवरी, जो पुराने सॉकेट और DNS अपने-आप साफ़ कर देती है।
- IPv4 + IPv6 MSS क्लैंपिंग, ताकि हॉटस्पॉट पर वीडियो स्ट्रीमिंग अटके नहीं।

**CA ट्रस्ट, जो बाक़ी सिस्टम से टकराता नहीं**
- Conscrypt APEX और यूज़र CA स्टोर के लिए बिना रीबूट CA ट्रस्ट, Certificate Transparency को सँभालते हुए।
- **Settings → Protection → Certificates** से किसी भी CA सर्टिफ़िकेट को सिस्टम-ट्रस्टेड बनाएँ: PEM, DER, CRT / CER, P7B / P7C, P12 / PFX या Android `<hash>.0` फ़ाइल अपलोड या पेस्ट करें, या Android Settings में इंस्टॉल हर चीज़ पर भरोसा करने के लिए **Trust user certificates** चालू करें। किसी और मॉड्यूल की ज़रूरत नहीं।
- आपके इंस्टॉल किए दूसरे CA सर्टिफ़िकेट जस के तस रहते हैं; डिसेबल और अनइंस्टॉल करने पर केवल वही हटता है जो IHateAds ने जोड़ा था।
- सिर्फ़ DNS चाहिए? Root CA बंद कर दें ([अक्सर पूछे जाने वाले प्रश्न](#faq) देखें)।

</details>

## <a name="compare"></a>तुलना

IHateAds ये आठों काम करता है, MIT के तहत मुफ़्त। देखिए hosts-फ़ाइल ब्लॉकर, VPN-आधारित ऐप और Private DNS इसके मुक़ाबले कहाँ ठहरते हैं।

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="तुलना चार्ट: IHateAds में आठों क्षमताएँ हैं। AdAway, AdGuard और Private DNS में से हर एक में कई चीज़ें नहीं हैं या कोई शर्त जुड़ी है। पूरी तालिका नीचे टेक्स्ट संस्करण में है।">
</picture>

<details>
<summary><b>तुलना का टेक्स्ट संस्करण</b></summary>

| क्षमता | IHateAds | AdAway (hosts, root) | AdGuard (Android ऐप) | Private DNS (बिल्ट-इन) |
| :--- | :---: | :---: | :---: | :---: |
| बिना रीबूट इंस्टॉल और अपडेट | ✅ हाँ, लगभग 2 सेकंड | ⚠️ रीबूट की ज़रूरत पड़ सकती है | ✅ हाँ | ✅ हाँ |
| VPN स्लॉट खाली रहता है | ✅ हाँ | ✅ हाँ | ⚠️ मोड पर निर्भर; root प्रॉक्सी मोड VPN से बचता है | ✅ हाँ |
| हॉटस्पॉट डिवाइसों के लिए ऐड, ट्रैकर और पॉप-अप ब्लॉकिंग | ✅ हाँ, साथ में ज़्यादातर कुकी बैनर भी | ⚠️ आंशिक | ❌ नहीं | ❌ नहीं |
| पेज के भीतर कॉस्मेटिक, कुकी और YouTube फ़िल्टरिंग | ✅ हाँ | ❌ नहीं | ✅ हाँ, पेड | ❌ नहीं |
| हर ऐप के लिए Wi-Fi / मोबाइल डेटा फ़ायरवॉल | ✅ हाँ | ❌ नहीं | ✅ हाँ, पेड | ❌ नहीं |
| हर ऐप का लाइव DNS लॉग, 1 टैप में अनुमति/ब्लॉक | ✅ हाँ | ❌ नहीं | ✅ हाँ | ⚠️ ऐप की पहचान नहीं |
| Root WireGuard, प्रॉक्सी और DPI बायपास | ✅ हाँ | ❌ नहीं | ❌ नहीं | ❌ नहीं |
| ओपन सोर्स और मुफ़्त | ✅ हाँ, MIT | ✅ हाँ | ❌ नहीं | ⚠️ होस्टेड सेवा |

<sub>AdAway = root मोड में hosts-फ़ाइल ब्लॉकिंग · AdGuard = Android ऐप · Private DNS = Android की बिल्ट-इन सेटिंग।</sub>

</details>

<details>
<summary><b>एक-एक पंक्ति में</b></summary>

- **AdAway (root) की तुलना में:** इंस्टॉल या अपडेट के लिए रीबूट नहीं, हॉटस्पॉट डिवाइसों के लिए ऐड, ट्रैकर और पॉप-अप ब्लॉकिंग, साथ ही HTTPS कॉस्मेटिक फ़िल्टरिंग, हर ऐप के लिए फ़ायरवॉल और हर ऐप का लाइव DNS लॉग।
- **AdGuard (ऐप) की तुलना में:** हर ऐप के लिए फ़ायरवॉल और पेज के भीतर HTTPS फ़िल्टरिंग यहाँ मुफ़्त और ओपन सोर्स हैं (AdGuard में पेड), साथ ही हॉटस्पॉट डिवाइसों के लिए ऐड, ट्रैकर और पॉप-अप ब्लॉकिंग और root WireGuard।
- **Private DNS की तुलना में:** ऐप के नाम वाले लॉग के साथ हर ऐप के स्तर पर ब्लॉक करता है, पेजों के भीतर फ़िल्टर करता है और फ़ायरवॉल तथा हॉटस्पॉट डिवाइसों के लिए ब्लॉकिंग जोड़ता है।

</details>

## <a name="webui"></a>WebUI

चार बिल्कुल अलग डिज़ाइन, सिर्फ़ ऐक्सेंट रंग नहीं, जिन्हें **Settings → Appearance** में एक टैप से बदला जा सकता है। AMOLED के अनुकूल, **16 भाषाओं** में और पूरे RTL सपोर्ट के साथ।

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="होम: सुरक्षा की स्थिति, ब्लॉक हुई क्वेरी का हिस्सा और पिछले 24 घंटे"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="फ़िल्टर सूचियाँ: नियमों की संख्या और आख़िरी अपडेट के साथ DNS सूचियाँ"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="लाइव DNS लॉग: हर क्वेरी उसके ऐप के साथ, ब्लॉक या अनुमति, एक टैप में अनुमति दें या ब्लॉक करें"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="सेटिंग्स: DNS सर्वर, HTTPS फ़िल्टरिंग, सर्टिफ़िकेट और प्राइवेसी"></picture>
</div>

<div align="center"><sub>होम · फ़िल्टर सूचियाँ · लाइव क्वेरी लॉग · सेटिंग्स, Swiss OLED थीम में (आपकी GitHub थीम के अनुसार लाइट या डार्क)। नमूना डेटा।</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="WebUI की चार थीम, रंगों के नमूनों के रूप में: Spatial Glass, Swiss OLED, Material Expressive और Aurora Alive।"></div>

<sub>नमूनों में हर थीम के WebUI वाले अपने रंग इस्तेमाल हुए हैं। टैब: <b>होम</b> · <b>फ़िल्टर</b> · <b>ऐप्स</b> · <b>लॉग</b> · <b>सेटिंग्स</b></sub>

<details>
<summary><b>4 थीम और 16 भाषाएँ</b></summary>

- **Spatial Glass** (डिफ़ॉल्ट): स्प्लिट हीरो कार्ड, पारभासी ग्लास सतहें, तैरता हुआ पिल डॉक।
- **Swiss OLED**: लाइट या शुद्ध `#000` डार्क (डिफ़ॉल्ट रूप से आपके फ़ोन के अनुसार, या **लाइट** / **डार्क** चुनें), साथ में ऐनिमेटेड सुरक्षा डायल, इंटरैक्टिव घंटेवार चार्ट, आपकी पसंदीदा सेटिंग्स के लिए होम शॉर्टकट और फ़्लोटिंग पॉपअप में खुलने वाली सेटिंग्स।
- **Material Expressive**: आकार बदलने वाले पावर बटन के साथ Material 3 टोनल कंटेनर।
- **Aurora Alive**: ऑर्बिटल स्टेटस चिप्स के साथ एनिमेटेड ऐम्बिएंट हीरो।

भाषाएँ (अपने-आप पहचानी जाती हैं): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>अंदर क्या है

एक ही Rust बाइनरी (`ihateadsd`) iptables / ip6tables नियमों के पीछे काम करती है, इसलिए उसे कभी Android के VPN स्लॉट की ज़रूरत नहीं पड़ती। अगर यह कभी रुक जाए, तो एक वॉचडॉग (`supervise.sh`) कनेक्शन खुला छोड़ देता है।

<details>
<summary><b>आर्किटेक्चर डायग्राम</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="ऐप्स और हॉटस्पॉट डिवाइस iptables नियमों (कोई VPN स्लॉट नहीं) से होकर ihateadsd Rust डेमन तक पहुँचते हैं, जो DNS (DoH/DoT), चुने गए ऐप्स के लिए HTTPS फ़िल्टरिंग और WireGuard/प्रॉक्सी चलाता है, जिससे साफ़ इंटरनेट मिलता है। डेमन रुकने पर एक वॉचडॉग कनेक्शन खुला छोड़ देता है।">
</picture>

</details>

<details>
<summary><b>सुरक्षा और सोर्स से बिल्ड करना</b></summary>

- मेमोरी-सेफ़ **Rust** में लिखा गया, 290+ स्वचालित Rust टेस्ट के साथ JS और shell टेस्ट, और **4-ABI GitHub Actions CI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`)।
- हर रिलीज़ के साथ एक **Ed25519 से साइन की गई `SHA256SUMS.txt`** प्रकाशित होती है, जिसे ऐप के भीतर का अपडेटर इंस्टॉल करने से पहले जाँचता है।
- लॉग केवल RAM में रहते हैं। सेटिंग्स `/data/adb/ihateads/` में रहती हैं और अनइंस्टॉल करने पर अपने-आप बैकअप हो जाती हैं।
- CA हटाना सुरक्षित है: डिसेबल या अनइंस्टॉल करने पर भी आपके इंस्टॉल किए दूसरे CA सर्टिफ़िकेट बने रहते हैं।

मॉड्यूल ZIP केवल इसी रिपॉज़िटरी से बनता है (Rust डेमन `src/` में, स्क्रिप्ट और WebUI `module/` में)। आधिकारिक तरीका [`.github/workflows/release.yml`](../.github/workflows/release.yml) में है; लोकल रूप से:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` `target/release/ihateadsd` से केवल arm64 वाला सिंगल-आर्किटेक्चर ZIP बनाता है।

</details>

## <a name="faq"></a>अक्सर पूछे जाने वाले प्रश्न

<details>
<summary><b>क्या यह कभी मेरा इंटरनेट बंद कर देगा?</b></summary>

नहीं। एक वॉचडॉग (`supervise.sh`) डेमन पर नज़र रखता है और कुछ भी रुकने पर कनेक्शन खुला छोड़ देता है: रीडायरेक्ट नियम हट जाते हैं और आपका इंटरनेट सामान्य रूप से चलता रहता है।

</details>

<details>
<summary><b>क्या बैंकिंग ऐप, गेम, CAPTCHA या वीडियो कॉल ख़राब होंगे?</b></summary>

नहीं। बैंकिंग, पेमेंट, सरकारी और CAPTCHA डोमेन कभी इंटरसेप्ट नहीं किए जाते। Privacy Shield चालू रहने पर भी वीडियो कॉल (Google Meet, Discord, WhatsApp Web) काम करती हैं। गेम को **Gaming Bypass** में जोड़ें, या किसी भी ऐप का ट्रैफ़िक बिना फ़िल्टर किए छोड़ने के लिए उसे **Bypass** सूची में डालें।

</details>

<details>
<summary><b>मैं Private DNS या कोई दूसरा VPN ऐप इस्तेमाल करता/करती हूँ। क्या ये साथ में काम करेंगे?</b></summary>

हाँ। IHateAds कभी Android का VPN स्लॉट नहीं लेता, इसलिए कोई भी VPN ऐप इसके साथ-साथ चलता है। अगर Private DNS किसी कस्टम होस्टनेम पर सेट है, तो Android लोकल DNS को बायपास कर देता है (इंटरनेट फिर भी चलता है); पूरी DNS ऐड ब्लॉकिंग के लिए Private DNS को **Off** या **Automatic** पर सेट करें। किसी दूसरे VPN ऐप का उपयोग करने वाले ऐप्स के DNS लुकअप डिफ़ॉल्ट रूप से उसी VPN के DNS सर्वर पर जाते हैं; उन्हें भी फ़िल्टर करने के लिए **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** चालू करें (#34)। अगर कोई VPN ऐप कनेक्ट होने में देर लगाता है, तो उसे **Apps → Bypass / VPN** में जोड़ें: तब उसके अपने DNS लुकअप सीधे नेटवर्क पर जाते हैं। यह स्विच टनल के अंदर ऐप्स के सिस्टम DNS पर लागू होता है। अपने DNS रिज़ॉल्वर वाला VPN ऐप (जैसे fake-IP) ये लुकअप खुद जवाब देता है; इन्हें फ़िल्टर करने के लिए उस ऐप का अपस्ट्रीम DNS `127.0.0.1:15353` रखें (स्विच चालू रहने तक VPN ऐप्स के लिए खुला; लुकअप VPN ऐप के नाम से लॉग होते हैं) (#36)।

</details>

<details>
<summary><b>क्या यह मेरे हॉटस्पॉट से जुड़े डिवाइसों पर ऐड ब्लॉक करता है?</b></summary>

हाँ। आपके हॉटस्पॉट से जुड़े लैपटॉप, टैबलेट और स्मार्ट टीवी पर नेटवर्क स्तर पर ऐड, ट्रैकर, पॉप-अप ऐड और ज़्यादातर कुकी बैनर ब्लॉक होते हैं, उन पर कुछ भी इंस्टॉल किए बिना, साथ में IPv4 + IPv6 MSS क्लैंपिंग और डुअल-SIM बदलने पर तेज़ रिकवरी भी। पेज के भीतर की सफ़ाई, जैसे खाली ऐड स्लॉट छिपाना और YouTube फ़िल्टर करना, केवल फ़ोन पर मौजूद ऐप्स के लिए है। जिन डिवाइसों में अपना हार्ड-कोडेड "Secure DNS" होता है, वे फ़ोन के DNS को छोड़ देते हैं।

</details>

<details>
<summary><b>क्या यह Android 14–17+ पर काम करता है? मेरे दूसरे CA सर्टिफ़िकेट का क्या होगा?</b></summary>

हाँ। यह बिना रीबूट के Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) और यूज़र CA स्टोर (Chrome 158+ Root Store के लिए), दोनों को सँभालता है। IHateAds के इंस्टॉल, अपडेट, डिसेबल या अनइंस्टॉल होने पर आपके इंस्टॉल किए दूसरे CA सर्टिफ़िकेट जस के तस रहते हैं।

</details>

<details>
<summary><b>क्या ऐप्स मेरे अपने CA सर्टिफ़िकेट पर भरोसा कर सकते हैं (डीबगिंग प्रॉक्सी, होम सर्वर या काम के लिए)?</b></summary>

हाँ, किसी अतिरिक्त मॉड्यूल के बिना। **Settings → Protection → Certificates** खोलें:

- **Add certificate**: PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (इसका पासवर्ड माँगा जाता है) या Android `<hash>.0` फ़ाइल अपलोड या पेस्ट करें। IHateAds उसे जाँचता है, उसका subject, issuer, समाप्ति तिथि और SHA-256 फ़िंगरप्रिंट दिखाता है, और बिना रीबूट के उसे सिस्टम स्टोर में डाल देता है (Android 14+ पर Conscrypt APEX, उससे पहले `/system/etc/security/cacerts`)। जो सर्टिफ़िकेट CA के रूप में चिह्नित नहीं है, उस पर चेतावनी दिखती है और फ़ैसला आपका होता है।
- **Trust user certificates**: Android Settings में आपके इंस्टॉल किए हर CA पर भी भरोसा करता है (सभी यूज़र और वर्क प्रोफ़ाइल), और वहाँ कोई CA जोड़ने या हटाने पर उसके अनुसार बदल जाता है।

केवल वही सर्टिफ़िकेट जोड़ें जिन पर आपको भरोसा है: एक ट्रस्टेड CA उस HTTPS ट्रैफ़िक को पढ़ सकता है जिसके लिए उसका इस्तेमाल होता है। कोई सर्टिफ़िकेट हटाने, सेटिंग बंद करने, या IHateAds को डिसेबल या अनइंस्टॉल करने पर केवल वही हटता है जो IHateAds ने जोड़ा था; Android Settings में आपके सर्टिफ़िकेट कभी नहीं बदले जाते।

</details>

<details>
<summary><b>मुझे केवल DNS फ़िल्टरिंग चाहिए। क्या मैं Root CA छोड़ सकता/सकती हूँ?</b></summary>

हाँ। **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** बंद करें (config key `"system_ca_trust": false`)। इसके बाद IHateAds बूट के समय और अपडेट के बाद, कभी भी अपना CA सिस्टम, Conscrypt या यूज़र स्टोर में नहीं डालता, कोई `tmpfs` माउंट नहीं करता और Certificate Transparency को नहीं छेड़ता। चलते हुए इसे बंद करने पर IHateAds का जोड़ा हुआ सब हट जाता है (दूसरे मॉड्यूलों के CA बने रहते हैं)। HTTPS फ़िल्टरिंग रुक जाती है; DNS फ़िल्टरिंग, फ़ायरवॉल, हॉटस्पॉट और WireGuard काम करते रहते हैं। पहली बार शुरू होने से पहले ही इससे बाहर रहने के लिए `/data/adb/ihateads/disable_ca` फ़ाइल बनाएँ।

</details>

<details>
<summary><b>क्या यह KernelSU Modules या MMRL पर उपलब्ध है?</b></summary>

अभी नहीं। [KernelSU Modules](https://modules.kernelsu.org) कैटलॉग और [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (जिसे MMRL में ब्राउज़ किया जा सकता है) में लिस्टिंग की योजना है ([#18](https://github.com/ash-iir/ihateads/issues/18))। तब तक [Releases](https://github.com/ash-iir/ihateads/releases/latest) से ZIP इंस्टॉल करें।

</details>

## <a name="troubleshooting"></a>समस्या समाधान

- **कोई साइट या ऐप ठीक से नहीं चल रहा।** **लॉग** में ब्लॉक हुई एंट्री ढूँढें और **अनुमति दें** पर टैप करें। अगर फ़िल्टर हो रहे ब्राउज़र में सिर्फ़ एक साइट टूटती है, तो उसे **सेटिंग्स → सुरक्षा → HTTPS फ़िल्टरिंग और बायपास → बायपास डोमेन** में जोड़ें। अगर किसी ऐप के लिए HTTPS फ़िल्टरिंग चालू करने के बाद वह टूट गया, तो **ऐप्स → HTTPS** में उसे बंद करें और **ऐप्स सेव करें** पर टैप करें; किसी ऐप को बिल्कुल फ़िल्टर न करने के लिए उसे **ऐप्स → बायपास / VPN** में जोड़ें।
- **विज्ञापन अब भी दिखते हैं।** देखें कि सुरक्षा चालू है (**होम**) और फ़िल्टर सूचियाँ अपडेट करने के लिए मॉड्यूल के **Action** बटन पर टैप करें। अगर Android का प्राइवेट DNS किसी होस्टनेम पर सेट है, तो उसे **बंद** या **ऑटोमैटिक** करें।
- **Magisk पर WebUI बटन नहीं है।** मॉड्यूल के **Action** बटन पर टैप करें: यह सूचियाँ अपडेट करता है और आपके ब्राउज़र में WebUI खोलता है। KsuWebUI और MMRL भी काम करते हैं। अगर WebUI कहे कि वह लॉक है, तो उसे रूट मैनेजर से फिर खोलें।
- **सिर्फ़ DNS ब्लॉकिंग।** **सेटिंग्स → सुरक्षा → HTTPS फ़िल्टरिंग और बायपास → सिस्टम में रूट CA इंस्टॉल करें** बंद करें: कोई सर्टिफ़िकेट इंस्टॉल नहीं होता और HTTPS फ़िल्टरिंग रुक जाती है ([अक्सर पूछे जाने वाले प्रश्न](#faq) देखें)।
- **लॉग।** IHateAds कोई लॉग फ़ाइल नहीं लिखता; लॉग सिर्फ़ RAM में रहते हैं। **लॉग** हर क्वेरी उसके ऐप के साथ दिखाता है। किसी पेज की समस्या के लिए **सेटिंग्स → एडवांस्ड सेटिंग → डीबग** फ़िल्टर हुई रिक्वेस्ट रिकॉर्ड करता है (**HAR फ़ाइल सेव करें** फ़ाइल को Download में रखता है) और हर पेज का लॉग भी।
- **समस्या रिपोर्ट करें।** अपने फ़ोन, Android वर्ज़न, रूट मैनेजर और IHateAds वर्ज़न के साथ [बग रिपोर्ट खोलें](https://github.com/ash-iir/ihateads/issues/new/choose)। HAR फ़ाइल या **लॉग** का स्क्रीनशॉट मदद करता है; पहले हर निजी जानकारी हटा दें। सुरक्षा बंद करने पर इंतज़ार के दौरान इंटरनेट चलता रहता है।

## <a name="uninstall"></a>अनइंस्टॉल

अपने रूट मैनेजर (**Modules**) में IHateAds हटाएँ। सफ़ाई तब चलती है जब मैनेजर मॉड्यूल हटाता है, ज़्यादातर मैनेजर में अगले रीबूट पर।

**हटाया जाता है:**
- रीडायरेक्ट और फ़ायरवॉल नियम (iptables / ip6tables), WireGuard इंटरफ़ेस और उसके रूट;
- IHateAds Root CA और IHateAds से जोड़े गए CA सर्टिफ़िकेट, सिस्टम और यूज़र स्टोर से (बाकी CA सर्टिफ़िकेट रहते हैं); Certificate Transparency डिफ़ॉल्ट पर लौट आता है;
- डेटा फ़ोल्डर `/data/adb/ihateads/` (सेटिंग्स, डाउनलोड की गई सूचियाँ, आँकड़े)।

**बचा रहता है:**
- एक बैकअप, `/data/adb/ihateads-backup-<तारीख>.tar.gz` (सिर्फ़ रूट पढ़ सकता है): सेटिंग्स और अपने नियम, WireGuard प्रोफ़ाइल (उनकी कुंजियों के साथ), यूज़रस्क्रिप्ट, आपके अपने CA सर्टिफ़िकेट और IHateAds Root CA। IHateAds फिर से इंस्टॉल करने पर पहली शुरुआत में यह वापस आ जाता है। सिर्फ़ सबसे नया बैकअप रखा जाता है, और 30 दिन से पुराना बैकअप वापस लाने के बजाय मिटा दिया जाता है।
- अगर वह बैकअप नहीं लिखा जा सका, तो आपकी सेटिंग्स `/data/adb/ihateads/` में रहती हैं (सिर्फ़ सूचियाँ और रनटाइम फ़ाइलें मिटती हैं)।

सब कुछ हटाने के लिए बैकअप भी मिटाएँ: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`।

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Rust से बना · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">चेंजलॉग</a> · <a href="https://github.com/ash-iir/ihateads/issues">समस्या रिपोर्ट करें</a><br>अगर IHateAds ने आपके फ़ोन को साफ़-सुथरा बनाया है, तो एक ⭐ दूसरों को इसे ढूँढने में मदद करता है।</sub></div>

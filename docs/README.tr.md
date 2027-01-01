<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <b>Türkçe</b> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: Android için root reklam engelleyici. Yeniden başlatma yok, VPN yuvası gerekmez, hotspot'unuzda da reklam engelleme.">
</picture>

<p><b>Bir hosts dosyasından çok daha fazlası olan Android reklam engelleyici.</b><br>
KernelSU, Magisk ve APatch için bir root modülü: DNS ve sayfa içi HTTPS filtreleme, uygulama bazlı güvenlik duvarı ve hotspot'unuza bağlı cihazlar için ağ düzeyinde engelleme, hepsi tek bir Rust arka plan hizmetinde. VPN yuvanız boş kalır.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="En son IHateAds ZIP dosyasını indirin"></a>

<sub>Tüm telefonlar için tek ZIP · Android 10–17+ · imzalı, doğrulanmış güncellemeler · <a href="https://github.com/ash-iir/ihateads/releases">tüm sürümler</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Kurulum](#install) · [Özellikler](#features) · [Karşılaştırma](#compare) · [SSS](#faq) · [Sorun giderme](#troubleshooting) · [Kaldırma](#uninstall)

</div>

## <a name="install"></a>Kurulum

**KernelSU**, **APatch** veya **Magisk** ile root'lanmış, **Android 10–17+** sürümlü bir telefon gerekir.

1. [Releases](https://github.com/ash-iir/ihateads/releases/latest) sayfasından `ihateads-…-universal.zip` dosyasını (arm64-v8a, armeabi-v7a, x86_64, x86) indirin.
2. Root yöneticinizde **Modules → Install from storage** bölümünü açın ve ZIP dosyasını seçin.
3. Bu kadar. Koruma, **yeniden başlatma gerekmeden** yaklaşık 2 saniyede devreye girer.

**WebUI'yi açın:** KernelSU veya APatch'te IHateAds'in yanındaki **WebUI** düğmesine dokunun. Magisk'te KsuWebUI veya MMRL kullanın.

<a name="verify"></a>
<details>
<summary><b>İndirmeyi doğrulama (isteğe bağlı)</b></summary>

Her sürümde `SHA256SUMS.txt` ve onun Ed25519 imzası `SHA256SUMS.txt.sig` bulunur. İkisini ZIP'in yanına koyup çalıştırın:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

`ihateads-v…-universal.zip: OK` ve `Signature Verified Successfully` görmelisiniz (OpenSSL 3.0 veya üstü gerekir). Uygulama içi güncelleyici, bir güncellemeyi kurmadan önce aynı kontrolü yapar.

</details>

## <a name="features"></a>Özellikler

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Telefonunuzda ve hotspot'unuzda reklamlara son.</b> Telefondaki tüm uygulamalar ve bağlantınızı paylaştığınız dizüstü bilgisayarlar ile TV'ler.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Temiz web ve YouTube.</b> YouTube reklamlarını, çerez bannerlarını, açılır pencereleri ve reklam engelleyici karşıtı duvarları kaldırır.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Dokunarak her şeyi gizleyin.</b> Sayfadaki inatçı bir bannerı seçin, kalıcı olarak kaybolsun.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Her uygulamanın nereye bağlandığını görün.</b> Tek dokunuşla izin verme veya engelleme sunan canlı, uygulama bazlı DNS günlüğü ve uygulama bazlı güvenlik duvarı.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>VPN yuvası olmadan WireGuard.</b> Çekirdek WireGuard, proxy'ler ve Kill Switch; diğer VPN uygulamaları da çalışmaya devam eder.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Arızada açık kalır, sizi asla bağlantısız bırakmaz.</b> Herhangi bir şey durursa kurallar temizlenir; günlükler RAM'de kalır.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Telefonunuz hotspot'unu bir TV, bir dizüstü bilgisayar ve bir tabletle paylaşıyor. IHateAds, bu cihazların her birinde reklamları, izleyicileri, açılır reklamları ve çoğu çerez bannerını ağ düzeyinde engeller; cihazlara hiçbir şey kurmanız gerekmez.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Tüm özellikler</b></summary>

**Şifreli DNS motoru (DoH / DoT / IPv6)**
- DoH ve DoT bağlantı havuzlu LRU önbelleği; Wi-Fi / Mobil veri / Çift SIM geçişlerinde otomatik olarak temizlenir.
- 4 engelleme modu: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Yerleşik DNS Hız Testi, DNS Sızıntı Testi (WireGuard açıkken IPv6 trafiği tünelin dışından giderse de uyarır), DNS Rebinding Koruması ve isteğe bağlı SafeSearch (Google, YouTube, Bing, DuckDuckGo).
- **Trusted Wi-Fi**: kendi Wi-Fi ağlarınızda seçtiğiniz korumaları (DNS engelleme, HTTPS filtreleme, güvenlik duvarı, VPN) duraklatır; ağdan ayrıldığınızda kendiliğinden geri açılırlar.
- **Settings → Advanced settings**: engellemelerin ne kadar süre hatırlanacağı, kendi engelleme adresiniz, bootstrap DNS, kendi Wi-Fi'nizin DNS'ine giden adlar (modem, intranet), Encrypted Client Hello'yu gizleme, yeni bir DNS sunucusu kaydedilmeden önce test, ek HTTPS portları, hiç filtrelenmeyen IP aralıkları ve QUIC kullanmaya devam edebilecek uygulamalar. Debug sekmesi, filtrelenen trafiğin HAR dosyasını ve her sayfa için scriptlet, hata ve gizlenen öğe günlüğünü kaydeder.
- **Phone maker trackers**: Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo ve iQOO telefonlarda Filters, telefona yerleşik izleyicileri tek dokunuşla engelleyen bir kart gösterir.
- HaGeZi, OISD, AdGuard, StevenBlack ve Peter Lowe'dan özenle seçilmiş DNS listeleri; belirlediğiniz takvime göre otomatik (6 saatten 7 güne kadar, varsayılan 24 saat, isteğe bağlı saat ve yalnızca Wi-Fi seçeneği) ya da elle güncellenir.

**Seçici HTTPS filtreleme**
- Yalnızca seçtiğiniz tarayıcılarda ve uygulamalarda çalışır (Chrome, DuckDuckGo ve Brave otomatik ayarlanır; Firefox/Gecko varsayılan olarak hariç tutulur). Bankacılık, ödemeler, video akışları ve indirmeler her zaman doğrudan geçer.
- Filtrelenen tarayıcılar için filtre motoru (adblock-rust): web filtre listelerinden ağ kuralları, kozmetik filtreler ve scriptlet'ler (hızlı düzeltmeler, unbreak, gizlilik ve zararlı yazılım için uBlock filtreleri, EasyList, EasyPrivacy, Fanboy, URLhaus, Brave listeleri ve bir bölgesel liste). YouTube reklamlarını, çerez onay bannerlarını ve izleyici isteklerini kaldırır; scriptlet kütüphanesi bir filtre listesi gibi çalışma anında indirilir.
- Reklam engelleyici karşıtı duvarları da gizler ve boş reklam alanlarını daraltır.
- **Auto-reject cookie banners** (Filters → Shields, varsayılan olarak açık): çerez pencerelerine **Reject all** veya **Only necessary** ile yanıt verilir, böylece siteler reddinizi hatırlar. Hiçbir zaman kabul düğmesine dokunmaz ve başka bir sayfa açmaz.
- **Scam warning page** (Filters → Shields, varsayılan olarak açık): filtrelenen bir tarayıcı, bir güvenlik listesinin dolandırıcılık veya kimlik avı olarak işaretlediği bir siteyi açtığında bağlantı hatası yerine net bir uyarı sayfası gösterilir: **Close tab** (Chrome), **Go back**, **Continue anyway** (1 saat izin) ve **Add to allow list**. Sitenin kendisine asla bağlanılmaz. Açık olan güvenlik listelerini kullanır (varsayılan uBO Badware Risks; HaGeZi TIF ve Badware Hoster açtığınızda).
- Sayfa içi öğe seçici: bir bannera dokunun, kalıcı olarak gizlensin; **Parent** ve **Child** seçilen alanı hassas şekilde ayarlar.
- Kendi UserScript'lerinizi standart `GM_*` betik API'siyle çalıştırır: betik mağazalarından tek dokunuşla kurulum (önce betiğin ne istediğini gösterir), yalnızca betiğin `@connect` sunucularına siteler arası istekler, menü komutları, Download klasörüne indirme, güncelleme denetimi, son hatalar ve betik başına seçenekler: seçilen sitelerde kapatma, mobil (`m.`) sitelerde çalıştırma veya sitelerini masaüstü sürümüyle yükleme.
- CAPTCHA'lara (Cloudflare Turnstile, hCaptcha, reCAPTCHA), giriş/OAuth pencerelerine ve arama çubuklarına dokunmaz.

**Privacy Shield**
- İzleme parametrelerini (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` ve diğerleri) istekler telefonunuzdan çıkmadan önce temizler.
- **Clean links**: adres çubuğu, uzun basıp kopyaladığınız bağlantılar ve sitelerin kendi **Copy link** ve **Share** düğmeleri de temiz bağlantı verir.
- **Privacy report** (Home → Statistics): kaç reklam ve izleyicinin engellendiğini ve engellenen sunucuların nerede olduğunu gösteren, paylaşmaya hazır bir görsel. Telefonda oluşturulur, yalnızca sayılar içerir; uygulama adları yalnızca siz açarsanız görünür.
- Google Meet, Discord ve WhatsApp Web aramaları çalışmaya devam ederken WebRTC yerel IP sızıntılarını engeller.
- Global Privacy Control (GPC) başlıkları gönderir ve pil üzerinden parmak izi takibini maskeler.

**WireGuard, proxy ve güvenlik duvarı**
- Android'in VPN yuvasını kullanmadan çekirdek WireGuard (`wg0.conf`), SOCKS5 ve HTTP proxy profilleri ile katı bir IPv4 + IPv6 Kill Switch.
- Scan Live çalışan herkese açık proxy'leri bulur ve çevrimdışı olanı değiştirir; proxy kartı yanıt verip vermediğini, hızını ve bir **Check now** düğmesini gösterir.
- Kendi WireGuard sunucunuz yanıt vermeyi keserse IHateAds bir kez yeniden bağlanır, ardından internet çalışmaya devam etsin diye VPN'i kapatır (Kill Switch açıksa trafik engelli kalır).
- İş Profili ve Klon Uygulama desteğiyle dahil etme/hariç tutma bazlı bölünmüş tünel.
- Uygulama bazlı güvenlik duvarı (Wi-Fi / Mobil veri / İkisi de, yalnızca dolaşımda, yerel ağ, zamanlamaya göre ve yeni uygulamalar baştan engelli), Gaming Bypass ve eksiksiz bir App Bypass listesi. Alan adı veya uygulama bazında SNI/DPI atlatma kuralları.
- **Focus mode** (Apps → Firewall): işaretlediğiniz uygulamaların internetini 30 dakika, 1 saat veya 2 saat boyunca ya da belirlediğiniz saatlerde keser. Kendiliğinden biter; **Stop** daha erken bitirir.

**5G ve Çift SIM hotspot**
- Hotspot cihazlarında reklamlar, izleyiciler, açılır reklamlar ve çoğu çerez bannerı ağ düzeyinde engellenir; cihazlara hiçbir şey kurmanız gerekmez.
- Ağ veya SIM değişikliğinden sonra hızlı kurtarma, eski soketleri ve DNS'i otomatik olarak temizler.
- IPv4 + IPv6 MSS clamping sayesinde hotspot üzerinden video akışı takılmaz.

**Uyumlu çalışan CA güveni**
- Conscrypt APEX ve kullanıcı CA deposu için yeniden başlatma gerektirmeyen CA güveni; Certificate Transparency de ele alınır.
- **Settings → Protection → Certificates** bölümünden herhangi bir CA sertifikasını sistem tarafından güvenilir hale getirin: PEM, DER, CRT / CER, P7B / P7C, P12 / PFX ya da Android `<hash>.0` dosyası yükleyin veya yapıştırın; ya da Android Ayarları'nda yüklü olan her şeye güvenmek için **Trust user certificates** seçeneğini açın. Başka bir modüle gerek yok.
- Yüklediğiniz diğer CA sertifikalarına dokunulmaz; devre dışı bırakma ve kaldırma yalnızca IHateAds'in eklediklerini siler.
- Yalnızca DNS mi istiyorsunuz? Root CA'yı kapatın ([SSS](#faq) bölümüne bakın).

</details>

## <a name="compare"></a>Karşılaştırma

IHateAds sekizini birden yapar, MIT lisansıyla ücretsiz. Hosts dosyası tabanlı bir engelleyici, VPN tabanlı bir uygulama ve Özel DNS ile karşılaştırması şöyle:

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Karşılaştırma tablosu: IHateAds sekiz özelliğin tamamına sahip. AdAway, AdGuard ve Özel DNS'in her birinde birkaç özellik eksik ya da bir kısıtlama var. Tablonun tamamı aşağıdaki metin sürümünde.">
</picture>

<details>
<summary><b>Karşılaştırmanın metin sürümü</b></summary>

| Özellik | IHateAds | AdAway (hosts, root) | AdGuard (Android uygulaması) | Özel DNS (yerleşik) |
| :--- | :---: | :---: | :---: | :---: |
| Yeniden başlatmadan kurulum ve güncelleme | ✅ Evet, yaklaşık 2 sn | ⚠️ Yeniden başlatma gerekebilir | ✅ Evet | ✅ Evet |
| VPN yuvasını boş bırakır | ✅ Evet | ✅ Evet | ⚠️ Moda bağlı; root proxy modu VPN kullanmaz | ✅ Evet |
| Hotspot cihazları için reklam, izleyici ve açılır pencere engelleme | ✅ Evet, ayrıca çoğu çerez bannerı | ⚠️ Kısmen | ❌ Hayır | ❌ Hayır |
| Sayfa içi kozmetik, çerez ve YouTube filtreleme | ✅ Evet | ❌ Hayır | ✅ Evet, ücretli | ❌ Hayır |
| Uygulama bazlı Wi-Fi / Mobil veri güvenlik duvarı | ✅ Evet | ❌ Hayır | ✅ Evet, ücretli | ❌ Hayır |
| Canlı uygulama bazlı DNS günlüğü, tek dokunuşla izin/engelleme | ✅ Evet | ❌ Hayır | ✅ Evet | ⚠️ Uygulama kimliği yok |
| Root WireGuard, proxy ve DPI atlatma | ✅ Evet | ❌ Hayır | ❌ Hayır | ❌ Hayır |
| Açık kaynak ve ücretsiz | ✅ Evet, MIT | ✅ Evet | ❌ Hayır | ⚠️ Barındırılan hizmet |

<sub>AdAway = root modunda hosts dosyası ile engelleme · AdGuard = Android uygulaması · Özel DNS = Android'in yerleşik ayarı.</sub>

</details>

<details>
<summary><b>Tek cümleyle</b></summary>

- **AdAway (root) ile kıyasla:** kurulum veya güncelleme için yeniden başlatma yok; hotspot cihazları için reklam, izleyici ve açılır pencere engelleme; ayrıca HTTPS kozmetik filtreleme, uygulama bazlı güvenlik duvarı ve canlı uygulama bazlı DNS günlüğü.
- **AdGuard (uygulama) ile kıyasla:** uygulama bazlı güvenlik duvarı ve sayfa içi HTTPS filtreleme burada ücretsiz ve açık kaynak (AdGuard'da ücretli); ayrıca hotspot cihazları için reklam, izleyici ve açılır pencere engelleme ile root WireGuard.
- **Özel DNS ile kıyasla:** uygulama adlarıyla etiketlenmiş bir günlükle uygulama bazında engeller, sayfaların içini filtreler ve buna bir güvenlik duvarı ile hotspot cihazları için engelleme ekler.

</details>

## <a name="webui"></a>WebUI

Yalnızca vurgu renkleri değil, birbirinden tamamen farklı dört tasarım; **Settings → Appearance** altından tek dokunuşla değiştirilir. AMOLED dostu, tam RTL desteğiyle **16 dilde**.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Ana sayfa: koruma durumu, engellenen sorgu oranı ve son 24 saat"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Filtre listeleri: kural sayısı ve son güncellemeyle DNS listeleri"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Canlı DNS kaydı: her sorgu uygulamasıyla, engellendi veya izin verildi, tek dokunuşla İzin ver veya Engelle"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Ayarlar: DNS sunucusu, HTTPS filtreleme, sertifikalar ve gizlilik"></picture>
</div>

<div align="center"><sub>Ana sayfa · Filtre listeleri · Canlı sorgu kayıtları · Ayarlar, Swiss OLED temasında (GitHub temanıza göre açık veya koyu). Örnek veriler.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Renk örnekleri olarak dört WebUI teması: Spatial Glass, Swiss OLED, Material Expressive ve Aurora Alive."></div>

<sub>Renk örnekleri her temanın WebUI'deki kendi renklerini kullanır. Sekmeler: <b>Ana sayfa</b> · <b>Filtreler</b> · <b>Uygulamalar</b> · <b>Kayıtlar</b> · <b>Ayarlar</b></sub>

<details>
<summary><b>4 tema ve 16 dil</b></summary>

- **Spatial Glass** (varsayılan): bölünmüş hero kartı, yarı saydam cam yüzeyler, yüzen hap biçimli dock.
- **Swiss OLED**: animasyonlu koruma göstergesi, etkileşimli saatlik grafikler, sık kullandığınız ayarlar için Ana sayfa kısayolları ve kayan pencerelerde açılan ayarlarla açık ya da saf `#000` koyu (varsayılan olarak telefonunuzu izler, isterseniz **Açık** / **Koyu** seçin).
- **Material Expressive**: biçim değiştiren güç düğmesiyle Material 3 tonal kapsayıcılar.
- **Aurora Alive**: yörüngesel durum çipleriyle animasyonlu ambiyans hero alanı.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Arka planda

Tek bir Rust ikili dosyası (`ihateadsd`) iptables / ip6tables kurallarının arkasında çalışır, bu yüzden Android'in VPN yuvasına hiç ihtiyaç duymaz. Bir gözetleyici (`supervise.sh`), hizmet durursa sistemi açık konumda bırakır.

<details>
<summary><b>Mimari diyagramı</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Uygulamalar ve hotspot cihazları iptables kuralları üzerinden (VPN yuvası olmadan) ihateadsd Rust arka plan hizmetine ulaşır; hizmet DNS (DoH/DoT), seçilen uygulamalar için HTTPS filtreleme ve WireGuard/proxy işlemlerini yürüterek temiz bir internet sunar. Hizmet durursa bir gözetleyici sistemi açık konumda bırakır.">
</picture>

</details>

<details>
<summary><b>Güvenlik ve kaynaktan derleme</b></summary>

- Bellek güvenli **Rust** ile yazılmıştır; 290'dan fazla otomatik Rust testi, JS ve shell testleri ile **4-ABI GitHub Actions CI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) içerir.
- Her sürüm, uygulama içi güncelleyicinin kurulumdan önce doğruladığı **Ed25519 ile imzalanmış bir `SHA256SUMS.txt`** dosyası yayımlar.
- Günlükler yalnızca RAM'de tutulur. Ayarlar `/data/adb/ihateads/` içinde saklanır ve kaldırma sırasında otomatik olarak yedeklenir.
- CA kaldırma işlemi yıkıcı değildir: yüklediğiniz diğer CA sertifikaları devre dışı bırakma veya kaldırma sonrasında yerinde kalır.

Modül ZIP'i yalnızca bu depodan derlenir (Rust arka plan hizmeti `src/` içinde, betikler ve WebUI `module/` içinde). Resmi tarif [`.github/workflows/release.yml`](../.github/workflows/release.yml) dosyasıdır; yerelde:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh`, `target/release/ihateadsd` dosyasından tek mimarili bir arm64 ZIP paketi oluşturur.

</details>

## <a name="faq"></a>SSS

<details>
<summary><b>İnternetimi hiç keser mi?</b></summary>

Hayır. Bir gözetleyici (`supervise.sh`) arka plan hizmetini izler ve herhangi bir şey durursa sistemi açık konumda bırakır: yönlendirme kuralları temizlenir ve internetiniz normal şekilde çalışmaya devam eder.

</details>

<details>
<summary><b>Bankacılık uygulamaları, oyunlar, CAPTCHA'lar veya görüntülü aramalar bozulur mu?</b></summary>

Hayır. Bankacılık, ödeme, kamu kurumu ve CAPTCHA alan adlarına asla müdahale edilmez. Görüntülü aramalar (Google Meet, Discord, WhatsApp Web) Privacy Shield açıkken de çalışır. Oyunları **Gaming Bypass** listesine ekleyin ya da trafiğinin filtrelenmemesini istediğiniz herhangi bir uygulamayı **Bypass** listesine koyun.

</details>

<details>
<summary><b>Özel DNS veya başka bir VPN uygulaması kullanıyorum. Birlikte çalışırlar mı?</b></summary>

Evet. IHateAds, Android'in VPN yuvasını asla kullanmaz; bu yüzden herhangi bir VPN uygulaması onunla birlikte çalışır. Özel DNS özel bir ana bilgisayar adına ayarlıysa Android yerel DNS'i atlar (internet yine çalışır); tam DNS reklam engelleme için Özel DNS'i **Off** veya **Automatic** olarak ayarlayın. Başka bir VPN uygulaması kullanan uygulamaların DNS sorguları varsayılan olarak o VPN'in DNS sunucusuna gider; bunları da filtrelemek için **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** seçeneğini açın (#34). Bir VPN uygulamasının bağlanması uzun sürüyorsa onu **Apps → Bypass / VPN** altına ekleyin: uygulamanın kendi DNS sorguları doğrudan ağa gider. Anahtar, tüneldeki uygulamaların sistem DNS'ini kapsar. Kendi DNS çözümleyicisi olan bir VPN uygulaması (örneğin fake-IP) bu sorguları kendisi yanıtlar; bunları filtrelemek için o uygulamada üst DNS olarak `127.0.0.1:15353` ayarlayın (anahtar açıkken VPN uygulamalarına açıktır; sorgular VPN uygulaması adıyla kaydedilir) (#36).

</details>

<details>
<summary><b>Hotspot'uma bağlı cihazlarda da reklamları engeller mi?</b></summary>

Evet. Hotspot'unuza bağlı dizüstü bilgisayarlar, tabletler ve akıllı TV'lerde reklamlar, izleyiciler, açılır reklamlar ve çoğu çerez bannerı ağ düzeyinde engellenir; bu cihazlara hiçbir şey kurmanız gerekmez. Bunlara ek olarak IPv4 + IPv6 MSS clamping ve Çift SIM geçişlerinde hızlı kurtarma da sunulur. Boş reklam alanlarını gizleme ve YouTube filtreleme gibi sayfa içi temizlik, yalnızca telefonun kendisindeki uygulamalar içindir. Kendi sabit kodlu "Güvenli DNS" ayarına sahip cihazlar telefonun DNS'ini atlar.

</details>

<details>
<summary><b>Android 14–17+ üzerinde çalışır mı? Peki diğer CA sertifikalarım?</b></summary>

Evet. Hem Conscrypt APEX'i (`/apex/com.android.conscrypt/cacerts`) hem de kullanıcı CA deposunu (Chrome 158+ Root Store için) yeniden başlatma gerektirmeden yönetir. IHateAds kurulduğunda, güncellendiğinde, devre dışı bırakıldığında veya kaldırıldığında yüklediğiniz diğer CA sertifikalarına dokunulmaz.

</details>

<details>
<summary><b>Uygulamalar kendi CA sertifikama güvenebilir mi (hata ayıklama proxy'si, ev sunucusu veya iş için)?</b></summary>

Evet, ek bir modül gerekmeden. **Settings → Protection → Certificates** bölümünü açın:

- **Add certificate**: PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (parolasını sorar) veya Android `<hash>.0` dosyası yükleyin ya da yapıştırın. IHateAds sertifikayı kontrol eder; konusunu, düzenleyicisini, son geçerlilik tarihini ve SHA-256 parmak izini gösterir ve yeniden başlatma gerektirmeden sistem deposuna ekler (Android 14+ sürümlerinde Conscrypt APEX, öncesinde `/system/etc/security/cacerts`). CA olarak işaretlenmemiş bir sertifika için uyarı gösterilir ve kararı siz verirsiniz.
- **Trust user certificates**: Android Ayarları'nda yüklediğiniz tüm CA'lara da (tüm kullanıcılar ve iş profilleri) güvenir; oradan bir sertifika eklediğinizde veya kaldırdığınızda bunu takip eder.

Yalnızca güvendiğiniz sertifikaları ekleyin: güvenilen bir CA, kullanıldığı HTTPS trafiğini okuyabilir. Bir sertifikayı kaldırmak, ayarı kapatmak ya da IHateAds'i devre dışı bırakmak veya kaldırmak yalnızca IHateAds'in eklediklerini siler; Android Ayarları'ndaki sertifikalarınız asla değiştirilmez.

</details>

<details>
<summary><b>Yalnızca DNS filtreleme istiyorum. Root CA'yı atlayabilir miyim?</b></summary>

Evet. **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** seçeneğini kapatın (yapılandırma anahtarı `"system_ca_trust": false`). Bu durumda IHateAds, açılışta ve güncellemelerden sonra CA'sını sistem, Conscrypt veya kullanıcı depolarına asla eklemez, `tmpfs` bağlamaz ve Certificate Transparency'ye dokunmaz. Seçeneği çalışırken kapatmak IHateAds'in eklediklerini kaldırır (diğer modüllerin CA'ları yerinde kalır). HTTPS filtreleme duraklar; DNS filtreleme, güvenlik duvarı, hotspot ve WireGuard çalışmaya devam eder. İlk başlatmadan önce devre dışı bırakmak için `/data/adb/ihateads/disable_ca` dosyasını oluşturun.

</details>

<details>
<summary><b>KernelSU Modules veya MMRL'de var mı?</b></summary>

Henüz değil. [KernelSU Modules](https://modules.kernelsu.org) kataloğunda ve [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) deposunda (MMRL'de göz atılabilir) listelenmesi planlanıyor ([#18](https://github.com/ash-iir/ihateads/issues/18)). O zamana kadar ZIP dosyasını [Releases](https://github.com/ash-iir/ihateads/releases/latest) sayfasından kurun.

</details>

## <a name="troubleshooting"></a>Sorun giderme

- **Bir site veya uygulama bozuldu.** **Kayıtlar** bölümünde engellenen kaydı bulun ve **İzin ver** düğmesine dokunun. Filtrelenen bir tarayıcıda tek bir site bozuluyorsa onu **Ayarlar → Koruma → HTTPS filtreleme ve atlatma → Atlanan alan adları** altına ekleyin. Bir uygulama, HTTPS filtrelemesini açtıktan sonra bozulduysa **Uygulamalar → HTTPS** altında kapatıp **Uygulamaları kaydet** düğmesine dokunun; bir uygulamanın hiç filtrelenmemesi için onu **Uygulamalar → Atlat / VPN** altına ekleyin.
- **Reklamlar hâlâ görünüyor.** Korumanın açık olduğunu kontrol edin (**Ana sayfa**) ve filtre listelerini güncellemek için modülün **Action** düğmesine dokunun. Android'in Özel DNS ayarı bir ana makine adına ayarlıysa onu **Kapalı** veya **Otomatik** yapın.
- **Magisk'te WebUI düğmesi yok.** Modülün **Action** düğmesine dokunun: listeleri günceller ve WebUI'yi tarayıcınızda açar. KsuWebUI ve MMRL de çalışır. WebUI kilitli olduğunu söylerse onu kök yöneticisinden yeniden açın.
- **Yalnızca DNS engelleme.** **Ayarlar → Koruma → HTTPS filtreleme ve atlatma → Kök CA’yı sisteme yükle** seçeneğini kapatın: hiçbir sertifika kurulmaz ve HTTPS filtreleme duraklar (bkz. [SSS](#faq)).
- **Kayıtlar.** IHateAds günlük dosyası yazmaz; kayıtlar RAM'de kalır. **Kayıtlar** her sorguyu uygulamasıyla gösterir. Bir sayfa sorunu için **Ayarlar → Gelişmiş ayarlar → Hata ayıklama** filtrelenen istekleri (**HAR dosyasını kaydet** dosyayı Download klasörüne koyar) ve sayfa başına bir kaydı tutar.
- **Sorun bildirme.** Telefonunuz, Android sürümünüz, kök yöneticiniz ve IHateAds sürümünüzle [bir hata raporu açın](https://github.com/ash-iir/ihateads/issues/new/choose). Bir HAR dosyası veya **Kayıtlar** ekran görüntüsü yardımcı olur; önce kişisel her şeyi çıkarın. Korumayı kapatmak beklerken internetin çalışmasını sağlar.

## <a name="uninstall"></a>Kaldırma

IHateAds'i kök yöneticinizden (**Modüller**) kaldırın. Temizlik, yönetici modülü kaldırdığında çalışır; çoğu yöneticide bir sonraki yeniden başlatmada.

**Kaldırılanlar:**
- yönlendirme ve güvenlik duvarı kuralları (iptables / ip6tables), WireGuard arayüzü ve rotaları;
- IHateAds Root CA ve IHateAds üzerinden eklediğiniz CA sertifikaları, sistem ve kullanıcı depolarından (diğer CA sertifikaları kalır); Certificate Transparency varsayılana döner;
- veri klasörü `/data/adb/ihateads/` (ayarlar, indirilen listeler, istatistikler).

**Kalanlar:**
- bir yedek, `/data/adb/ihateads-backup-<tarih>.tar.gz` (yalnızca root): ayarlar ve özel kurallar, WireGuard profilleri (anahtarlarıyla), userscript'ler, kendi CA sertifikalarınız ve IHateAds Root CA. IHateAds'i yeniden kurduğunuzda ilk başlatmada geri yüklenir. Yalnızca en yeni yedek tutulur; 30 günden eski bir yedek geri yüklenmez, silinir.
- bu yedek yazılamazsa ayarlarınız `/data/adb/ihateads/` içinde kalır (yalnızca listeler ve çalışma dosyaları silinir).

Her şeyi kaldırmak için yedeği de silin: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Rust ile geliştirildi · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Değişiklik günlüğü</a> · <a href="https://github.com/ash-iir/ihateads/issues">Sorun bildir</a><br>IHateAds telefonunuzu temizlediyse, bir ⭐ başkalarının da onu bulmasına yardımcı olur.</sub></div>

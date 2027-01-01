<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <b>Bahasa Indonesia</b> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: pemblokir iklan root untuk Android. Tanpa reboot, tanpa memakai slot VPN, iklan juga diblokir di hotspot Anda.">
</picture>

<p><b>Pemblokir iklan Android yang lebih dari sekadar file hosts.</b><br>
Modul root untuk KernelSU, Magisk, dan APatch: penyaringan DNS dan HTTPS langsung di halaman, firewall per aplikasi, dan pemblokiran di tingkat jaringan untuk perangkat di hotspot Anda, semuanya dalam satu daemon Rust. Slot VPN Anda tetap kosong.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="Unduh ZIP IHateAds terbaru"></a>

<sub>Satu ZIP untuk semua ponsel · Android 10–17+ · pembaruan bertanda tangan dan terverifikasi · <a href="https://github.com/ash-iir/ihateads/releases">semua rilis</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Instalasi](#install) · [Fitur](#features) · [Perbandingan](#compare) · [FAQ](#faq) · [Pemecahan masalah](#troubleshooting) · [Copot pemasangan](#uninstall)

</div>

## <a name="install"></a>Instalasi

Butuh ponsel yang sudah di-root dengan **Android 10–17+** dan **KernelSU**, **APatch**, atau **Magisk**.

1. Unduh `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) dari [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. Di root manager Anda, buka **Modules → Install from storage** lalu pilih ZIP tersebut.
3. Selesai. Perlindungan aktif dalam sekitar 2 detik, **tanpa reboot**.

**Buka WebUI:** ketuk **WebUI** di samping IHateAds di KernelSU atau APatch. Di Magisk, gunakan KsuWebUI atau MMRL.

<a name="verify"></a>
<details>
<summary><b>Verifikasi unduhan (opsional)</b></summary>

Setiap rilis menyertakan `SHA256SUMS.txt` dan tanda tangan Ed25519-nya, `SHA256SUMS.txt.sig`. Letakkan keduanya di samping ZIP, lalu jalankan:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Anda akan melihat `ihateads-v…-universal.zip: OK` dan `Signature Verified Successfully` (perlu OpenSSL 3.0 atau lebih baru). Pembaru di dalam aplikasi menjalankan pemeriksaan yang sama sebelum memasang pembaruan.

</details>

## <a name="features"></a>Fitur

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Bebas iklan di ponsel dan hotspot.</b> Semua aplikasi di ponsel, ditambah laptop dan TV yang Anda bagikan koneksinya.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Web dan YouTube yang bersih.</b> Menghapus iklan YouTube, banner cookie, popup, dan dinding anti-adblock.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Ketuk untuk menyembunyikan apa saja.</b> Pilih banner yang membandel di halaman, dan banner itu hilang untuk selamanya.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Lihat apa yang dihubungi setiap aplikasi.</b> Log DNS langsung per aplikasi dengan izinkan atau blokir sekali ketuk, ditambah firewall per aplikasi.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard tanpa slot VPN.</b> WireGuard kernel, proxy, dan Kill Switch; aplikasi VPN lain tetap berfungsi.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Gagal terbuka, internet tidak pernah terputus.</b> Jika ada yang berhenti, aturan dihapus; log tetap di RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Ponsel Anda membagikan hotspot ke TV, laptop, dan tablet. IHateAds memblokir iklan, pelacak, iklan pop-up, dan sebagian besar banner cookie di tingkat jaringan untuk masing-masing perangkat, tanpa perlu memasang apa pun di perangkat tersebut.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Semua fitur</b></summary>

**Mesin DNS terenkripsi (DoH / DoT / IPv6)**
- Cache LRU dengan connection pooling DoH dan DoT, dikosongkan otomatis saat berpindah Wi-Fi / Seluler / Dual-SIM.
- 4 mode blokir: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Tes Kecepatan DNS, Tes Kebocoran DNS (saat WireGuard aktif, tes ini juga memperingatkan bila lalu lintas IPv6 lewat di luar tunnel), Perlindungan DNS Rebinding bawaan, dan SafeSearch opsional (Google, YouTube, Bing, DuckDuckGo).
- **Trusted Wi-Fi**: di jaringan Wi-Fi milik Anda sendiri, jeda perlindungan yang Anda pilih (pemblokiran DNS, pemfilteran HTTPS, firewall, VPN); semuanya aktif kembali sendiri saat Anda pergi.
- **Settings → Advanced settings**: berapa lama pemblokiran diingat, alamat blokir Anda sendiri, bootstrap DNS, nama yang diarahkan ke DNS Wi-Fi Anda sendiri (router, intranet), menyembunyikan Encrypted Client Hello, tes sebelum server DNS baru disimpan, port HTTPS tambahan, rentang IP yang tidak pernah difilter, dan aplikasi yang boleh tetap memakai QUIC. Tab Debug-nya merekam file HAR dari lalu lintas yang difilter dan log per halaman berisi scriptlet, error, dan elemen yang disembunyikan.
- **Phone maker trackers**: di ponsel Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo, dan iQOO, Filters menampilkan kartu sekali ketuk yang memblokir pelacak bawaan ponsel tersebut.
- Daftar DNS pilihan dari HaGeZi, OISD, AdGuard, StevenBlack, dan Peter Lowe, diperbarui otomatis sesuai jadwal Anda (setiap 6 jam hingga 7 hari, default 24 jam, opsional pada jam tertentu dan hanya lewat Wi-Fi) atau secara manual.

**Penyaringan HTTPS selektif**
- Hanya berjalan di browser dan aplikasi yang Anda pilih (Chrome, DuckDuckGo, dan Brave diatur otomatis; Firefox/Gecko dikecualikan secara default). Perbankan, pembayaran, streaming video, dan unduhan selalu diteruskan langsung.
- Mesin filter (adblock-rust) untuk browser yang disaring: aturan jaringan, filter kosmetik, dan scriptlet dari daftar filter web (filter uBlock dengan quick fixes, unbreak, privasi dan badware, EasyList, EasyPrivacy, Fanboy, URLhaus, daftar Brave, dan satu daftar regional). Menghapus iklan YouTube, banner persetujuan cookie, dan permintaan pelacak; pustaka scriptlet diunduh saat berjalan, sama seperti daftar filter.
- Juga menyembunyikan dinding anti-adblock dan merapatkan wadah iklan yang kosong.
- **Auto-reject cookie banners** (Filters → Shields, aktif secara default): popup cookie dijawab dengan **Reject all** atau **Only necessary**, sehingga situs mengingat penolakan Anda. Tidak pernah mengetuk tombol setuju dan tidak pernah membuka halaman lain.
- **Scam warning page** (Filters → Shields, aktif secara default): saat browser yang difilter membuka situs yang ditandai daftar keamanan sebagai penipuan atau phishing, muncul halaman peringatan yang jelas, bukan error koneksi, dengan **Close tab** (Chrome), **Go back**, **Continue anyway** (diizinkan 1 jam) dan **Add to allow list**. Situs itu sendiri tidak pernah dihubungi. Memakai daftar keamanan yang kamu aktifkan (uBO Badware Risks secara default; HaGeZi TIF dan Badware Hoster jika kamu mengaktifkannya).
- Pemilih elemen di halaman: ketuk sebuah banner untuk menyembunyikannya selamanya; **Parent** dan **Child** menyempurnakan apa yang dipilih.
- Menjalankan UserScripts Anda sendiri dengan API skrip standar `GM_*`: pasang sekali ketuk dari toko skrip (menampilkan dulu apa yang diminta skrip), permintaan lintas situs hanya ke host `@connect` milik skrip, perintah menu, unduhan ke folder Download, cek pembaruan, galat terbaru, dan opsi per skrip untuk mematikan skrip di situs tertentu, menjalankannya di situs seluler (`m.`), atau memuat situsnya sebagai versi desktop.
- Tidak mengganggu CAPTCHA (Cloudflare Turnstile, hCaptcha, reCAPTCHA), dialog login/OAuth, dan kolom pencarian.

**Privacy Shield**
- Menghapus parameter pelacakan (`utm_*`, `fbclid`, `gclid`, `si`, `igsh`, dan lainnya) sebelum permintaan keluar dari ponsel Anda.
- **Clean links**: bilah alamat, tautan yang Anda tekan lama lalu salin, serta tombol **Copy link** dan **Share** milik situs juga menghasilkan tautan bersih.
- **Privacy report** (Home → Statistics): gambar siap dibagikan tentang berapa banyak iklan dan pelacak yang diblokir dan di mana server yang diblokir berada. Dibuat di ponsel, hanya berisi angka; nama aplikasi hanya muncul jika Anda mengaktifkannya.
- Memblokir kebocoran IP lokal lewat WebRTC, sementara panggilan Google Meet, Discord, dan WhatsApp Web tetap berjalan.
- Mengirim header Global Privacy Control (GPC) dan menyamarkan fingerprinting baterai.

**WireGuard, proxy, dan firewall**
- WireGuard kernel (`wg0.conf`), profil proxy SOCKS5 dan HTTP dengan Kill Switch IPv4 + IPv6 yang ketat, tanpa slot VPN Android.
- Scan Live menemukan proxy publik yang berfungsi dan mengganti proxy yang offline; kartu proxy menunjukkan apakah proxy merespons, kecepatannya, dan tombol **Check now**.
- Jika server WireGuard milik Anda berhenti merespons, IHateAds menyambung ulang sekali lalu mematikan VPN agar internet tetap berjalan (jika Kill Switch aktif, lalu lintas tetap diblokir).
- Split tunneling include/exclude dengan dukungan Profil Kerja dan Aplikasi Kloning.
- Firewall per aplikasi (Wi-Fi / Seluler / Keduanya, hanya saat roaming, jaringan lokal, terjadwal, dan aplikasi baru langsung diblokir), Gaming Bypass, dan daftar App Bypass lengkap. Aturan bypass SNI/DPI per domain atau aplikasi.
- **Focus mode** (Apps → Firewall): putuskan aplikasi yang Anda tandai dari internet selama 30 menit, 1 jam, atau 2 jam, atau pada jam tertentu. Berakhir sendiri; **Stop** mengakhirinya lebih awal.

**Hotspot 5G dan Dual-SIM**
- Perangkat di hotspot mendapat pemblokiran iklan, pelacak, iklan pop-up, dan sebagian besar banner cookie di tingkat jaringan, tanpa perlu memasang apa pun di perangkat tersebut.
- Pemulihan cepat setelah berganti jaringan atau SIM mengosongkan socket dan DNS yang usang secara otomatis.
- MSS clamping IPv4 + IPv6, agar streaming video lewat hotspot tidak tersendat.

**Kepercayaan CA yang tidak merepotkan**
- Kepercayaan CA tanpa reboot untuk Conscrypt APEX dan penyimpanan CA pengguna, dengan Certificate Transparency ditangani.
- Jadikan sertifikat CA apa pun tepercaya sistem dari **Settings → Protection → Certificates**: unggah atau tempel file PEM, DER, CRT / CER, P7B / P7C, P12 / PFX, atau `<hash>.0` Android, atau aktifkan **Trust user certificates** untuk memercayai semua yang terpasang di Pengaturan Android. Tidak perlu modul lain.
- Sertifikat CA lain yang Anda pasang tetap utuh; menonaktifkan dan menghapus hanya mencabut apa yang ditambahkan IHateAds.
- Hanya butuh DNS? Matikan Root CA (lihat [FAQ](#faq)).

</details>

## <a name="compare"></a>Perbandingan

IHateAds bisa melakukan kedelapan hal ini, gratis di bawah lisensi MIT. Berikut perbandingannya dengan pemblokir berbasis file hosts, aplikasi berbasis VPN, dan DNS Pribadi.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Diagram perbandingan: IHateAds memiliki kedelapan kemampuan. AdAway, AdGuard, dan DNS Pribadi masing-masing tidak memiliki beberapa di antaranya atau punya batasan. Tabel lengkapnya ada di versi teks di bawah.">
</picture>

<details>
<summary><b>Versi teks perbandingan</b></summary>

| Kemampuan | IHateAds | AdAway (hosts, root) | AdGuard (aplikasi Android) | DNS Pribadi (bawaan) |
| :--- | :---: | :---: | :---: | :---: |
| Pasang & perbarui tanpa reboot | ✅ Ya, sekitar 2 dtk | ⚠️ Mungkin perlu reboot | ✅ Ya | ✅ Ya |
| Slot VPN tetap kosong | ✅ Ya | ✅ Ya | ⚠️ Tergantung mode; mode proxy root tidak memakai VPN | ✅ Ya |
| Blokir iklan, pelacak & pop-up untuk perangkat di hotspot | ✅ Ya, plus sebagian besar banner cookie | ⚠️ Sebagian | ❌ Tidak | ❌ Tidak |
| Penyaringan kosmetik, cookie & YouTube di halaman | ✅ Ya | ❌ Tidak | ✅ Ya, berbayar | ❌ Tidak |
| Firewall Wi-Fi / Seluler per aplikasi | ✅ Ya | ❌ Tidak | ✅ Ya, berbayar | ❌ Tidak |
| Log DNS langsung per aplikasi, izinkan/blokir 1 ketuk | ✅ Ya | ❌ Tidak | ✅ Ya | ⚠️ Tanpa ID aplikasi |
| WireGuard root, proxy & bypass DPI | ✅ Ya | ❌ Tidak | ❌ Tidak | ❌ Tidak |
| Sumber terbuka & gratis | ✅ Ya, MIT | ✅ Ya | ❌ Tidak | ⚠️ Layanan pihak ketiga |

<sub>AdAway = pemblokiran file hosts dalam mode root · AdGuard = aplikasi Android · DNS Pribadi = pengaturan bawaan Android.</sub>

</details>

<details>
<summary><b>Ringkasnya, satu baris per aplikasi</b></summary>

- **Dibandingkan AdAway (root):** tanpa reboot saat memasang atau memperbarui, pemblokiran iklan, pelacak, dan pop-up untuk perangkat di hotspot, ditambah penyaringan kosmetik HTTPS, firewall per aplikasi, dan log DNS langsung per aplikasi.
- **Dibandingkan AdGuard (aplikasi):** firewall per aplikasi dan penyaringan HTTPS di halaman gratis dan bersumber terbuka di sini (berbayar di AdGuard), ditambah pemblokiran iklan, pelacak, dan pop-up untuk perangkat di hotspot serta WireGuard root.
- **Dibandingkan DNS Pribadi:** memblokir per aplikasi dengan log berlabel aplikasi, menyaring di dalam halaman, serta menambahkan firewall dan pemblokiran untuk perangkat di hotspot.

</details>

## <a name="webui"></a>WebUI

Empat desain yang benar-benar berbeda, bukan sekadar warna aksen, diganti sekali ketuk di **Settings → Appearance**. Ramah AMOLED, tersedia dalam **16 bahasa** dengan dukungan RTL penuh.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Beranda: status perlindungan, persentase kueri yang diblokir, dan 24 jam terakhir"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Daftar Filter: daftar DNS dengan jumlah aturan dan pembaruan terakhir"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Log DNS langsung: setiap kueri beserta aplikasinya, diblokir atau diizinkan, dengan Izinkan atau Blokir sekali ketuk"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Pengaturan: server DNS, pemfilteran HTTPS, sertifikat, dan privasi"></picture>
</div>

<div align="center"><sub>Beranda · Daftar Filter · Log Kueri Langsung · Pengaturan, dengan tema Swiss OLED (terang atau gelap, mengikuti tema GitHub Anda). Data contoh.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Empat tema WebUI sebagai contoh warna: Spatial Glass, Swiss OLED, Material Expressive, dan Aurora Alive."></div>

<sub>Contoh warna memakai warna asli setiap tema dari WebUI. Tab: <b>Beranda</b> · <b>Filter</b> · <b>Aplikasi</b> · <b>Log</b> · <b>Pengaturan</b></sub>

<details>
<summary><b>4 tema dan 16 bahasa</b></summary>

- **Spatial Glass** (default): kartu utama terbelah, permukaan kaca transparan, dock berbentuk pil yang melayang.
- **Swiss OLED**: terang atau gelap `#000` murni (mengikuti ponsel Anda secara bawaan, atau pilih **Terang** / **Gelap**), dengan indikator perlindungan beranimasi, grafik per jam yang interaktif, pintasan di Beranda ke pengaturan favorit Anda, dan pengaturan yang terbuka sebagai popup mengambang.
- **Material Expressive**: wadah tonal Material 3 dengan tombol daya yang berubah bentuk.
- **Aurora Alive**: latar utama beranimasi dengan chip status yang mengorbit.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Cara kerjanya

Satu biner Rust (`ihateadsd`) bekerja di balik aturan iptables / ip6tables, sehingga tidak pernah membutuhkan slot VPN Android. Sebuah watchdog (`supervise.sh`) membuka kembali koneksi tanpa penyaringan jika daemon berhenti.

<details>
<summary><b>Diagram arsitektur</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Aplikasi dan perangkat hotspot melewati aturan iptables (tanpa slot VPN) menuju daemon Rust ihateadsd, yang menjalankan DNS (DoH/DoT), penyaringan HTTPS untuk aplikasi pilihan, dan WireGuard/proxy, sehingga internet jadi bersih. Watchdog membuka kembali koneksi tanpa penyaringan jika daemon berhenti.">
</picture>

</details>

<details>
<summary><b>Keamanan dan build dari kode sumber</b></summary>

- Ditulis dengan **Rust** yang aman memori, dengan 290+ tes Rust otomatis ditambah tes JS dan shell, serta **CI GitHub Actions untuk 4 ABI** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Setiap rilis menerbitkan **`SHA256SUMS.txt` yang ditandatangani Ed25519**, yang diperiksa oleh pembaru di dalam aplikasi sebelum memasang.
- Log hanya disimpan di RAM. Pengaturan ada di `/data/adb/ihateads/` dan dicadangkan otomatis saat modul dihapus.
- Penghapusan CA tidak merusak: sertifikat CA lain yang Anda pasang tetap ada saat dinonaktifkan atau dihapus.

ZIP modul hanya dibangun dari repositori ini (daemon Rust di `src/`, skrip dan WebUI di `module/`). Resep resminya adalah [`.github/workflows/release.yml`](../.github/workflows/release.yml); secara lokal:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` mengemas ZIP arm64 satu arsitektur dari `target/release/ihateadsd`.

</details>

## <a name="faq"></a>FAQ

<details>
<summary><b>Apakah internet saya bisa terputus?</b></summary>

Tidak. Sebuah watchdog (`supervise.sh`) memantau daemon dan membuka kembali koneksi jika ada yang berhenti: aturan pengalihan dihapus dan internet Anda tetap berjalan normal.

</details>

<details>
<summary><b>Apakah aplikasi bank, game, CAPTCHA, atau panggilan video akan rusak?</b></summary>

Tidak. Domain bank, pembayaran, pemerintah, dan CAPTCHA tidak pernah dicegat. Panggilan video (Google Meet, Discord, WhatsApp Web) tetap berjalan dengan Privacy Shield aktif. Tambahkan game ke **Gaming Bypass**, atau masukkan aplikasi apa pun ke daftar **Bypass** agar lalu lintasnya tidak disaring.

</details>

<details>
<summary><b>Saya memakai DNS Pribadi atau aplikasi VPN lain. Apakah keduanya bisa berjalan bersama?</b></summary>

Ya. IHateAds tidak pernah memakai slot VPN Android, jadi aplikasi VPN apa pun bisa berjalan bersamanya. Jika DNS Pribadi diatur ke nama host khusus, Android melewati DNS lokal (internet tetap berjalan); atur DNS Pribadi ke **Off** atau **Automatic** untuk pemblokiran iklan DNS penuh. Kueri DNS aplikasi yang memakai aplikasi VPN lain secara default dikirim ke server DNS VPN tersebut; untuk ikut memfilternya, aktifkan **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). Jika aplikasi VPN lama tersambung, tambahkan ke **Apps → Bypass / VPN**: kueri DNS miliknya sendiri lalu langsung ke jaringan. Sakelar ini mencakup DNS sistem aplikasi di dalam tunnel. Aplikasi VPN dengan resolver DNS sendiri (misalnya fake-IP) menjawab lookup itu sendiri; untuk memfilternya, atur DNS upstream aplikasi itu ke `127.0.0.1:15353` (terbuka untuk aplikasi VPN selama sakelar aktif; lookup dicatat atas nama aplikasi VPN) (#36).

</details>

<details>
<summary><b>Apakah iklan juga diblokir di perangkat yang terhubung ke hotspot saya?</b></summary>

Ya. Laptop, tablet, dan smart TV di hotspot Anda mendapat pemblokiran iklan, pelacak, iklan pop-up, dan sebagian besar banner cookie di tingkat jaringan, tanpa perlu memasang apa pun di perangkat tersebut, ditambah MSS clamping IPv4 + IPv6 dan pemulihan cepat saat berganti SIM. Pembersihan di dalam halaman, seperti menyembunyikan slot iklan kosong dan menyaring YouTube, berlaku untuk aplikasi di ponsel itu sendiri. Perangkat yang memakai "Secure DNS" bawaannya sendiri akan melewati DNS ponsel.

</details>

<details>
<summary><b>Apakah berfungsi di Android 14–17+? Bagaimana dengan sertifikat CA saya yang lain?</b></summary>

Ya. IHateAds menangani Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) dan penyimpanan CA pengguna (untuk Root Store Chrome 158+) tanpa reboot. Sertifikat CA lain yang Anda pasang tetap utuh saat IHateAds dipasang, diperbarui, dinonaktifkan, atau dihapus.

</details>

<details>
<summary><b>Bisakah aplikasi memercayai sertifikat CA saya sendiri (untuk proxy debugging, server rumah, atau kantor)?</b></summary>

Ya, tanpa modul tambahan. Buka **Settings → Protection → Certificates**:

- **Add certificate**: unggah atau tempel file PEM, DER, CRT / CER, P7B / P7C, P12 / PFX (akan meminta kata sandinya), atau `<hash>.0` Android. IHateAds memeriksanya, menampilkan subjek, penerbit, masa berlaku, dan sidik jari SHA-256, lalu menaruhnya di penyimpanan sistem (Conscrypt APEX di Android 14+, `/system/etc/security/cacerts` sebelumnya) tanpa reboot. Sertifikat yang tidak ditandai sebagai CA akan memunculkan peringatan, dan Anda yang memutuskan.
- **Trust user certificates**: juga memercayai setiap CA yang Anda pasang di Pengaturan Android (semua pengguna dan profil kerja), dan ikut menyesuaikan saat Anda menambah atau menghapusnya di sana.

Hanya tambahkan sertifikat yang Anda percayai: CA tepercaya dapat membaca lalu lintas HTTPS yang menggunakannya. Menghapus sertifikat, mematikan pengaturan, menonaktifkan, atau menghapus IHateAds hanya mencabut apa yang ditambahkan IHateAds; sertifikat Anda di Pengaturan Android tidak pernah diubah.

</details>

<details>
<summary><b>Saya hanya ingin penyaringan DNS. Bisakah tanpa Root CA?</b></summary>

Ya. Matikan **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** (kunci konfigurasi `"system_ca_trust": false`). IHateAds lalu tidak pernah menyuntikkan CA-nya ke penyimpanan sistem, Conscrypt, atau pengguna, tidak me-mount `tmpfs`, dan tidak menyentuh Certificate Transparency, baik saat boot maupun setelah pembaruan. Mematikannya saat berjalan akan mencabut apa yang ditambahkan IHateAds (CA dari modul lain tetap ada). Penyaringan HTTPS dijeda; penyaringan DNS, firewall, hotspot, dan WireGuard tetap berjalan. Untuk menolak sebelum start pertama, buat file `/data/adb/ihateads/disable_ca`.

</details>

<details>
<summary><b>Apakah tersedia di KernelSU Modules atau MMRL?</b></summary>

Belum. Pencantuman di katalog [KernelSU Modules](https://modules.kernelsu.org) dan [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (bisa dijelajahi di MMRL) sedang direncanakan ([#18](https://github.com/ash-iir/ihateads/issues/18)). Sementara itu, pasang ZIP dari [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>Pemecahan masalah

- **Situs atau aplikasi rusak.** Di **Log**, cari entri yang diblokir lalu ketuk **Izinkan**. Jika hanya satu situs yang rusak di browser yang difilter, tambahkan di **Pengaturan → Perlindungan → Pemfilteran HTTPS & Bypass → Domain yang Di-bypass**. Jika aplikasi rusak setelah Anda menyalakan pemfilteran HTTPS untuknya, matikan di **Aplikasi → HTTPS** lalu ketuk **Simpan Aplikasi**; agar aplikasi sama sekali tidak difilter, tambahkan di **Aplikasi → Bypass / VPN**.
- **Iklan masih muncul.** Pastikan perlindungan menyala (**Beranda**) dan ketuk tombol **Action** modul untuk memperbarui daftar filter. Jika DNS Pribadi Android diatur ke nama host, ubah ke **Nonaktif** atau **Otomatis**.
- **Tidak ada tombol WebUI di Magisk.** Ketuk tombol **Action** modul: tombol ini memperbarui daftar dan membuka WebUI di browser Anda. KsuWebUI dan MMRL juga bisa. Jika WebUI menyatakan terkunci, buka lagi dari pengelola root.
- **Hanya blokir DNS.** Matikan **Pengaturan → Perlindungan → Pemfilteran HTTPS & Bypass → Pasang Root CA di Sistem**: tidak ada sertifikat yang dipasang dan pemfilteran HTTPS dijeda (lihat [FAQ](#faq)).
- **Log.** IHateAds tidak menulis file log; log hanya ada di RAM. **Log** menampilkan setiap kueri beserta aplikasinya. Untuk masalah halaman, **Pengaturan → Pengaturan lanjutan → Debug** merekam permintaan yang difilter (**Simpan file HAR** menyimpan file ke Download) dan log per halaman.
- **Laporkan masalah.** [Buka laporan bug](https://github.com/ash-iir/ihateads/issues/new/choose) dengan ponsel, versi Android, pengelola root, dan versi IHateAds Anda. File HAR atau tangkapan layar **Log** sangat membantu; hapus dulu semua data pribadi. Mematikan perlindungan membuat internet tetap berjalan sambil menunggu.

## <a name="uninstall"></a>Copot pemasangan

Hapus IHateAds di pengelola root Anda (**Modul**). Pembersihan berjalan saat pengelola menghapus modul; di sebagian besar pengelola, saat mulai ulang berikutnya.

**Yang dihapus:**
- aturan pengalihan dan firewall (iptables / ip6tables), antarmuka WireGuard, dan rutenya;
- IHateAds Root CA dan sertifikat CA yang Anda tambahkan lewat IHateAds, dari penyimpanan sistem dan pengguna (sertifikat CA lain tetap ada); Certificate Transparency kembali ke bawaan;
- folder data `/data/adb/ihateads/` (pengaturan, daftar yang diunduh, statistik).

**Yang tetap ada:**
- satu cadangan, `/data/adb/ihateads-backup-<tanggal>.tar.gz` (hanya root): pengaturan dan aturan sendiri, profil WireGuard (beserta kuncinya), userscript, sertifikat CA milik Anda, dan IHateAds Root CA. Jika IHateAds dipasang lagi, cadangan dipulihkan saat mulai pertama. Hanya cadangan terbaru yang disimpan, dan cadangan yang lebih dari 30 hari dihapus, bukan dipulihkan.
- jika cadangan itu gagal ditulis, pengaturan Anda tetap ada di `/data/adb/ihateads/` (hanya daftar dan file runtime yang dihapus).

Untuk menghapus semuanya, hapus juga cadangannya: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Dibuat dengan Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">Laporkan masalah</a><br>Jika IHateAds membuat ponsel Anda lebih bersih, sebuah ⭐ membantu orang lain menemukannya.</sub></div>

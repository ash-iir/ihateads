<a name="the-all-in-one-zero-reboot-rust-adblocker-firewall--privacy-suite-for-rooted-android"></a>
<div align="center">

<p><sub>🌐 <a href="../README.md">English</a> · <a href="README.zh-CN.md">简体中文</a> · <a href="README.zh-TW.md">繁體中文</a> · <a href="README.hi.md">हिन्दी</a> · <a href="README.es.md">Español</a> · <a href="README.ar.md">العربية</a> · <a href="README.pt-BR.md">Português</a> · <a href="README.ru.md">Русский</a> · <a href="README.ur.md">اردو</a> · <a href="README.id.md">Bahasa Indonesia</a> · <a href="README.fr.md">Français</a> · <b>Deutsch</b> · <a href="README.ja.md">日本語</a> · <a href="README.ko.md">한국어</a> · <a href="README.tr.md">Türkçe</a> · <a href="README.vi.md">Tiếng Việt</a></sub></p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hero-dark.svg">
  <img src="../.github/assets/design/hero-light.svg" width="100%" alt="IHateAds: Root-Werbeblocker für Android. Kein Neustart, kein belegter VPN-Slot, Werbeblockierung auch im Hotspot.">
</picture>

<p><b>Der Android-Werbeblocker, der mehr ist als eine Hosts-Datei.</b><br>
Ein Root-Modul für KernelSU, Magisk und APatch: DNS- und HTTPS-Filterung direkt in der Seite, eine Firewall pro App und Blockierung auf Netzwerkebene für Ihre Hotspot-Geräte – alles in einem einzigen Rust-Daemon. Ihr VPN-Slot bleibt frei.</p>

<a href="https://github.com/ash-iir/ihateads/releases/latest"><img src="../.github/assets/design/cta-download.svg" width="300" alt="Neueste IHateAds-ZIP herunterladen"></a>

<sub>Eine ZIP für jedes Smartphone · Android 10–17+ · signierte, verifizierte Updates · <a href="https://github.com/ash-iir/ihateads/releases">alle Releases</a></sub>

[![Latest release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat&color=0969da&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![MIT License](https://img.shields.io/badge/license-MIT-8250df?style=flat)](../LICENSE)
[![Total downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat&color=0e7490&label=downloads)](https://github.com/ash-iir/ihateads/releases)

[Installation](#install) · [Funktionen](#features) · [Vergleich](#compare) · [FAQ](#faq) · [Fehlerbehebung](#troubleshooting) · [Deinstallieren](#uninstall)

</div>

## <a name="install"></a>Installation

Voraussetzung ist ein gerootetes Smartphone mit **Android 10–17+** und **KernelSU**, **APatch** oder **Magisk**.

1. Laden Sie `ihateads-…-universal.zip` (arm64-v8a, armeabi-v7a, x86_64, x86) unter [Releases](https://github.com/ash-iir/ihateads/releases/latest) herunter.
2. Öffnen Sie in Ihrem Root-Manager **Modules → Install from storage** und wählen Sie die ZIP aus.
3. Fertig. Der Schutz startet nach etwa 2 Sekunden, **ganz ohne Neustart**.

**WebUI öffnen:** Tippen Sie in KernelSU oder APatch neben IHateAds auf **WebUI**. Unter Magisk verwenden Sie KsuWebUI oder MMRL.

<a name="verify"></a>
<details>
<summary><b>Download prüfen (optional)</b></summary>

Jedes Release enthält `SHA256SUMS.txt` und dessen Ed25519-Signatur `SHA256SUMS.txt.sig`. Legen Sie beide neben die ZIP und führen Sie aus:

```bash
sha256sum -c SHA256SUMS.txt
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA3PT21foeARpvIgxNYB/1s+NymufED7kKouBKeg4bv8U=\n-----END PUBLIC KEY-----\n' > ihateads.pub
openssl pkeyutl -verify -pubin -inkey ihateads.pub -rawin -in SHA256SUMS.txt -sigfile SHA256SUMS.txt.sig
```

Sie sollten `ihateads-v…-universal.zip: OK` und `Signature Verified Successfully` sehen (benötigt OpenSSL 3.0 oder neuer). Der Updater in der App führt dieselbe Prüfung vor jeder Update-Installation aus.

</details>

## <a name="features"></a>Funktionen

<p><a href="#all-features"><img src="../.github/assets/design/icon-shield.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Keine Werbung mehr auf Smartphone und Hotspot.</b> Jede App auf dem Smartphone, dazu die Laptops und Fernseher, mit denen Sie die Verbindung teilen.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-play.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Sauberes Web und YouTube.</b> Entfernt YouTube-Werbung, Cookie-Banner, Pop-ups und Anti-Adblock-Sperren.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pointer.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Antippen und ausblenden.</b> Wählen Sie ein hartnäckiges Banner direkt in der Seite aus, und es ist dauerhaft verschwunden.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-list.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Sehen, womit jede App Kontakt aufnimmt.</b> Live-DNS-Protokoll pro App mit Zulassen oder Blockieren per Fingertipp, dazu eine Firewall pro App.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-lock.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>WireGuard ohne belegten VPN-Slot.</b> Kernel-WireGuard, Proxys und ein Kill Switch; andere VPN-Apps funktionieren weiterhin.</p>

<p><a href="#all-features"><img src="../.github/assets/design/icon-pulse.svg" width="20" height="20" align="absmiddle" alt=""></a> <b>Fail-open: Sie werden nie ausgesperrt.</b> Wenn etwas ausfällt, werden die Regeln aufgehoben; Protokolle bleiben im RAM.</p>

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/hotspot-dark.svg">
  <img src="../.github/assets/design/hotspot-light.svg" width="640" alt="Ihr Smartphone teilt seinen Hotspot mit einem Fernseher, einem Laptop und einem Tablet. IHateAds blockiert für jedes dieser Geräte Werbung, Tracker, Pop-up-Werbung und die meisten Cookie-Banner auf Netzwerkebene, ohne dass darauf etwas installiert werden muss.">
</picture>
</div>

<a name="all-features"></a><a name="-deep-dive-power-features"></a>
<details>
<summary><b>Alle Funktionen</b></summary>

**Verschlüsselte DNS-Engine (DoH / DoT / IPv6)**
- LRU-Cache mit Connection-Pooling für DoH und DoT, der beim Wechsel zwischen WLAN, Mobilfunk und Dual-SIM automatisch geleert wird.
- 4 Blockiermodi: `Null IP (0.0.0.0)`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Integrierter DNS-Geschwindigkeitstest, DNS-Leak-Test (bei aktivem WireGuard warnt er auch, wenn IPv6-Verkehr am Tunnel vorbeigeht), Schutz vor DNS-Rebinding und optionales SafeSearch (Google, YouTube, Bing, DuckDuckGo).
- **Trusted Wi-Fi**: In Ihren eigenen WLANs pausieren die Schutzfunktionen, die Sie auswählen (DNS-Blockierung, HTTPS-Filterung, Firewall, VPN); sobald Sie das Netz verlassen, sind sie von selbst wieder aktiv.
- **Settings → Advanced settings**: wie lange Blockierungen gespeichert bleiben, eine eigene Blockier-Adresse, Bootstrap-DNS, Namen, die an das DNS Ihres WLANs gehen (Router, Intranet), Ausblenden von Encrypted Client Hello, ein Test, bevor ein neuer DNS-Server gespeichert wird, zusätzliche HTTPS-Ports, IP-Bereiche, die nie gefiltert werden, und Apps, die QUIC behalten dürfen. Der Tab Debug zeichnet eine HAR-Datei des gefilterten Verkehrs auf und protokolliert pro Seite Scriptlets, Fehler und ausgeblendete Elemente.
- **Phone maker trackers**: Auf Smartphones von Xiaomi, Samsung, OPPO, Realme, OnePlus, Huawei, Honor, vivo und iQOO zeigt Filters eine Karte, die die im Smartphone eingebauten Tracker mit einem Tippen blockiert.
- Kuratierte DNS-Listen von HaGeZi, OISD, AdGuard, StevenBlack und Peter Lowe, die automatisch nach Ihrem Zeitplan (alle 6 h bis alle 7 Tage, standardmäßig 24 h, optional zu einer bestimmten Uhrzeit und nur im WLAN) oder manuell aktualisiert werden.

**Selektive HTTPS-Filterung**
- Greift nur bei den Browsern und Apps, die Sie auswählen (Chrome, DuckDuckGo und Brave werden automatisch eingerichtet; Firefox/Gecko ist standardmäßig ausgenommen). Banking, Zahlungen, Videostreams und Downloads werden stets direkt durchgeleitet.
- Filter-Engine (adblock-rust) für die gefilterten Browser: Netzwerkregeln, kosmetische Filter und Scriptlets aus den Web-Filterlisten (uBlock-Filter mit Quick Fixes, Unbreak, Privacy und Badware, EasyList, EasyPrivacy, Fanboy, URLhaus, die Brave-Listen und eine regionale Liste). Entfernt YouTube-Werbung, Cookie-Zustimmungsbanner und Tracker-Anfragen; die Scriptlet-Bibliothek wird zur Laufzeit wie eine Filterliste heruntergeladen.
- Blendet zudem Anti-Adblock-Sperren aus und lässt leere Werbecontainer zusammenfallen.
- **Auto-reject cookie banners** (Filters → Shields, standardmäßig an): Cookie-Pop-ups werden mit **Reject all** oder **Only necessary** beantwortet, sodass sich Websites Ihr Nein merken. Es wird nie eine Zustimmen-Schaltfläche angetippt und nie eine andere Seite geöffnet.
- **Scam warning page** (Filters → Shields, standardmäßig an): Öffnet ein gefilterter Browser eine Seite, die eine Sicherheitsliste als Betrug oder Phishing führt, erscheint statt eines Verbindungsfehlers eine klare Warnseite mit **Close tab** (Chrome), **Go back**, **Continue anyway** (1 Stunde erlaubt) und **Add to allow list**. Die Seite selbst wird nie kontaktiert. Nutzt die eingeschalteten Sicherheitslisten (standardmäßig uBO Badware Risks; HaGeZi TIF und Badware Hoster, wenn du sie einschaltest).
- Elementauswahl direkt in der Seite: Tippen Sie auf ein Banner, um es dauerhaft auszublenden; mit **Parent** und **Child** passen Sie die Auswahl genau an.
- Führt Ihre eigenen UserScripts mit der Standard-`GM_*`-Skript-API aus: Installation mit einem Tipp aus Skript-Stores (zeigt vorher, was ein Skript verlangt), seitenübergreifende Anfragen nur zu den `@connect`-Hosts des Skripts, Menübefehle, Downloads in den Download-Ordner, Update-Prüfung, letzte Fehler und Optionen pro Skript: auf gewählten Seiten ausschalten, auf mobilen Seiten (`m.`) ausführen oder seine Seiten als Desktop-Version laden.
- Lässt CAPTCHAs (Cloudflare Turnstile, hCaptcha, reCAPTCHA), Anmelde-/OAuth-Dialoge und Suchleisten unangetastet.

**Privacy Shield**
- Entfernt Tracking-Parameter (`utm_*`, `fbclid`, `gclid`, `si`, `igsh` und weitere), bevor Anfragen Ihr Smartphone verlassen.
- **Clean links**: Auch die Adressleiste, Links, die Sie lange drücken und kopieren, sowie die eigenen Schaltflächen **Copy link** und **Share** der Websites liefern saubere Links.
- **Privacy report** (Home → Statistics): ein Bild zum Teilen, das zeigt, wie viele Werbeanzeigen und Tracker blockiert wurden und wo die blockierten Server stehen. Es entsteht auf dem Smartphone und enthält nur Zahlen; App-Namen erscheinen nur, wenn Sie sie einschalten.
- Blockiert lokale IP-Leaks über WebRTC, während Anrufe über Google Meet, Discord und WhatsApp Web weiterhin funktionieren.
- Sendet Global-Privacy-Control-Header (GPC) und verschleiert Akku-Fingerprinting.

**WireGuard, Proxy und Firewall**
- Kernel-WireGuard (`wg0.conf`), SOCKS5- und HTTP-Proxyprofile mit striktem IPv4- + IPv6-Kill-Switch, ohne den VPN-Slot von Android zu belegen.
- Scan Live findet funktionierende öffentliche Proxys und tauscht einen aus, der offline geht; die Proxy-Karte zeigt, ob er antwortet, seine Geschwindigkeit und eine Schaltfläche **Check now**.
- Antwortet Ihr eigener WireGuard-Server nicht mehr, verbindet IHateAds einmal neu und schaltet das VPN dann aus, damit das Internet weiter funktioniert (bei aktivem Kill Switch bleibt der Verkehr blockiert).
- Split-Tunneling per Ein- oder Ausschluss, mit Unterstützung für Arbeitsprofil und geklonte Apps.
- Firewall pro App (WLAN / Mobilfunk / beides, nur beim Roaming, lokales Netzwerk, nach Zeitplan und neue Apps von Anfang an blockiert), Gaming Bypass und eine vollständige App-Bypass-Liste. SNI/DPI-Umgehungsregeln pro Domain oder App.
- **Focus mode** (Apps → Firewall): Trennt die markierten Apps für 30 Minuten, 1 Stunde oder 2 Stunden oder zu festen Zeiten vom Internet. Er endet von selbst; **Stop** beendet ihn vorzeitig.

**5G- und Dual-SIM-Hotspot**
- Bei Hotspot-Geräten werden Werbung, Tracker, Pop-up-Werbung und die meisten Cookie-Banner auf Netzwerkebene blockiert, ohne dass darauf etwas installiert werden muss.
- Die schnelle Wiederherstellung nach einem Netzwerk- oder SIM-Wechsel leert veraltete Sockets und den DNS-Cache automatisch.
- MSS-Clamping für IPv4 + IPv6, damit Videostreaming über den Hotspot nicht ins Stocken gerät.

**Reibungslose Zertifikatsvertrauensstellung**
- CA-Vertrauen ohne Neustart für Conscrypt APEX und den Nutzer-CA-Speicher, inklusive Berücksichtigung von Certificate Transparency.
- Machen Sie unter **Settings → Protection → Certificates** jedes beliebige CA-Zertifikat systemweit vertrauenswürdig: Laden Sie eine PEM-, DER-, CRT- / CER-, P7B- / P7C-, P12- / PFX- oder Android-`<hash>.0`-Datei hoch oder fügen Sie sie ein, oder aktivieren Sie **Trust user certificates**, um allem zu vertrauen, was in den Android-Einstellungen installiert ist. Kein weiteres Modul nötig.
- Andere von Ihnen installierte CA-Zertifikate bleiben unberührt; Deaktivieren und Deinstallieren entfernen nur, was IHateAds hinzugefügt hat.
- Nur DNS gewünscht? Schalten Sie die Root CA ab (siehe [FAQ](#faq)).

</details>

## <a name="compare"></a>Vergleich

IHateAds beherrscht alle acht Punkte, kostenlos unter MIT-Lizenz. So schneiden ein Hosts-Datei-Blocker, eine VPN-basierte App und Privates DNS im Vergleich ab.

<picture>
  <source media="(max-width: 767px) and (prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-dark.svg">
  <source media="(max-width: 767px)" srcset="../.github/assets/design/compare-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/compare-wide-dark.svg">
  <source media="(min-width: 768px)" srcset="../.github/assets/design/compare-wide-light.svg">
  <img src="../.github/assets/design/compare-light.svg" width="100%" alt="Vergleichsdiagramm: IHateAds bietet alle acht Funktionen. AdAway, AdGuard und Privates DNS fehlen jeweils mehrere davon, oder sie haben einen Haken. Die vollständige Tabelle steht in der Textversion unten.">
</picture>

<details>
<summary><b>Textversion des Vergleichs</b></summary>

| Funktion | IHateAds | AdAway (Hosts, Root) | AdGuard (Android-App) | Privates DNS (integriert) |
| :--- | :---: | :---: | :---: | :---: |
| Installation und Update ohne Neustart | ✅ Ja, etwa 2 s | ⚠️ Neustart ggf. nötig | ✅ Ja | ✅ Ja |
| Lässt den VPN-Slot frei | ✅ Ja | ✅ Ja | ⚠️ Je nach Modus; der Root-Proxy-Modus kommt ohne VPN aus | ✅ Ja |
| Werbe-, Tracker- und Pop-up-Blockierung für Hotspot-Geräte | ✅ Ja, dazu die meisten Cookie-Banner | ⚠️ Teilweise | ❌ Nein | ❌ Nein |
| Kosmetische, Cookie- und YouTube-Filterung in der Seite | ✅ Ja | ❌ Nein | ✅ Ja, kostenpflichtig | ❌ Nein |
| WLAN-/Mobilfunk-Firewall pro App | ✅ Ja | ❌ Nein | ✅ Ja, kostenpflichtig | ❌ Nein |
| Live-DNS-Protokoll pro App, Zulassen/Blockieren per Fingertipp | ✅ Ja | ❌ Nein | ✅ Ja | ⚠️ Ohne App-Zuordnung |
| Root-WireGuard, Proxy und DPI-Umgehung | ✅ Ja | ❌ Nein | ❌ Nein | ❌ Nein |
| Open Source und kostenlos | ✅ Ja, MIT | ✅ Ja | ❌ Nein | ⚠️ Gehosteter Dienst |

<sub>AdAway = Blockierung per Hosts-Datei im Root-Modus · AdGuard = die Android-App · Privates DNS = die integrierte Android-Einstellung.</sub>

</details>

<details>
<summary><b>Jeweils in einem Satz</b></summary>

- **Gegenüber AdAway (Root):** kein Neustart bei Installation oder Update, Werbe-, Tracker- und Pop-up-Blockierung für Hotspot-Geräte, dazu kosmetische HTTPS-Filterung, eine Firewall pro App und ein Live-DNS-Protokoll pro App.
- **Gegenüber AdGuard (App):** Die Firewall pro App und die HTTPS-Filterung in der Seite sind hier kostenlos und Open Source (bei AdGuard kostenpflichtig), dazu Werbe-, Tracker- und Pop-up-Blockierung für Hotspot-Geräte sowie Root-WireGuard.
- **Gegenüber Privatem DNS:** blockiert pro App mit einem nach Apps gekennzeichneten Protokoll, filtert innerhalb von Seiten und ergänzt eine Firewall sowie Blockierung für Hotspot-Geräte.

</details>

## <a name="webui"></a>WebUI

Vier eigenständige Designs, nicht bloß andere Akzentfarben, umschaltbar mit einem Fingertipp unter **Settings → Appearance**. AMOLED-freundlich, in **16 Sprachen** mit vollständiger RTL-Unterstützung.

<div align="center">
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/home-dark.webp"><img src="../.github/assets/screens/home-light.webp" width="24%" alt="Start: Schutzstatus, Anteil blockierter Anfragen und die letzten 24 Stunden"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/filters-dark.webp"><img src="../.github/assets/screens/filters-light.webp" width="24%" alt="Filterlisten: DNS-Listen mit Regelanzahl und letzter Aktualisierung"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/logs-dark.webp"><img src="../.github/assets/screens/logs-light.webp" width="24%" alt="Live-DNS-Protokoll: jede Anfrage mit ihrer App, blockiert oder erlaubt, mit Erlauben oder Blockieren per Tipp"></picture>
<picture><source media="(prefers-color-scheme: dark)" srcset="../.github/assets/screens/settings-dark.webp"><img src="../.github/assets/screens/settings-light.webp" width="24%" alt="Einstellungen: DNS-Server, HTTPS-Filterung, Zertifikate und Datenschutz"></picture>
</div>

<div align="center"><sub>Start · Filterlisten · Live-Anfrageprotokoll · Einstellungen im Theme Swiss OLED (hell oder dunkel, passend zu Ihrem GitHub-Theme). Beispieldaten.</sub></div>

<div align="center"><img src="../.github/assets/design/themes.svg" width="640" alt="Die vier WebUI-Themes als Farbfelder: Spatial Glass, Swiss OLED, Material Expressive und Aurora Alive."></div>

<sub>Die Farbfelder verwenden die jeweiligen Theme-Farben aus der WebUI. Tabs: <b>Start</b> · <b>Filter</b> · <b>Apps</b> · <b>Protokolle</b> · <b>Einstellungen</b></sub>

<details>
<summary><b>Die 4 Themes und 16 Sprachen</b></summary>

- **Spatial Glass** (Standard): geteilte Hero-Karte, durchscheinende Glasflächen, schwebendes Pill-Dock.
- **Swiss OLED**: hell oder dunkel in reinem `#000` (folgt standardmäßig Ihrem Telefon, oder wählen Sie **Hell** / **Dunkel**), mit animierter Schutzanzeige, interaktiven Stundendiagrammen, Verknüpfungen zu Ihren Lieblingseinstellungen auf der Startseite und Einstellungen, die sich als schwebende Pop-ups öffnen.
- **Material Expressive**: tonale Material-3-Container mit einem formwandelnden Power-Button.
- **Aurora Alive**: animierter Ambient-Hero-Bereich mit kreisenden Status-Chips.

Languages (auto-detected): English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt.

</details>

## <a name="under-the-hood"></a>Unter der Haube

Eine einzige Rust-Binärdatei (`ihateadsd`) arbeitet hinter iptables-/ip6tables-Regeln und benötigt daher nie den VPN-Slot von Android. Ein Watchdog (`supervise.sh`) sorgt für Fail-open, falls sie jemals ausfällt.

<details>
<summary><b>Architekturdiagramm</b></summary>
<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../.github/assets/design/arch-dark.svg">
  <img src="../.github/assets/design/arch-light.svg" width="480" alt="Apps und Hotspot-Geräte laufen über iptables-Regeln (kein VPN-Slot) zum Rust-Daemon ihateadsd, der DNS (DoH/DoT), HTTPS-Filterung für ausgewählte Apps sowie WireGuard/Proxy bereitstellt – für ein sauberes Internet. Ein Watchdog sorgt für Fail-open, falls der Daemon ausfällt.">
</picture>

</details>

<details>
<summary><b>Sicherheit und Build aus dem Quellcode</b></summary>

- Geschrieben in speichersicherem **Rust**, mit über 290 automatisierten Rust-Tests sowie JS- und Shell-Tests und einer **GitHub-Actions-CI für 4 ABIs** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`).
- Jedes Release veröffentlicht eine **mit Ed25519 signierte `SHA256SUMS.txt`**, die der integrierte Updater vor der Installation prüft.
- Protokolle bleiben ausschließlich im RAM. Einstellungen liegen unter `/data/adb/ihateads/` und werden bei der Deinstallation automatisch gesichert.
- Das Entfernen von CAs ist nicht destruktiv: Andere von Ihnen installierte CA-Zertifikate bleiben beim Deaktivieren oder Deinstallieren erhalten.

Die Modul-ZIP wird ausschließlich aus diesem Repository gebaut (Rust-Daemon in `src/`, Skripte und WebUI in `module/`). Die maßgebliche Build-Anleitung ist [`.github/workflows/release.yml`](../.github/workflows/release.yml); lokal:

```bash
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android
# Point CARGO_TARGET_<TRIPLE>_LINKER / CC_<triple> at the Android NDK clang (API 24), as in release.yml
cargo build --release --locked --target aarch64-linux-android   # repeat for each target
# Copy each binary to module/bin/<abi>/ihateadsd (arm64-v8a, armeabi-v7a, x86_64, x86), then zip the CONTENTS of module/:
cd module && zip -r -9 ../ihateads-universal.zip .
```

`./build_module.sh` erstellt aus `target/release/ihateadsd` eine arm64-ZIP für eine einzelne Architektur.

</details>

## <a name="faq"></a>FAQ

<details>
<summary><b>Kann es meine Internetverbindung unterbrechen?</b></summary>

Nein. Ein Watchdog (`supervise.sh`) überwacht den Daemon und sorgt für Fail-open, falls etwas ausfällt: Die Umleitungsregeln werden aufgehoben, und Ihr Internet funktioniert ganz normal weiter.

</details>

<details>
<summary><b>Funktionieren Banking-Apps, Spiele, CAPTCHAs oder Videoanrufe dann noch?</b></summary>

Ja. Domains von Banken, Zahlungsdiensten, Behörden und CAPTCHAs werden nie abgefangen. Videoanrufe (Google Meet, Discord, WhatsApp Web) funktionieren auch bei aktiviertem Privacy Shield. Fügen Sie Spiele zu **Gaming Bypass** hinzu oder setzen Sie eine beliebige App auf die **Bypass**-Liste, damit ihr Datenverkehr ungefiltert bleibt.

</details>

<details>
<summary><b>Ich nutze Privates DNS oder eine andere VPN-App. Funktioniert beides zusammen?</b></summary>

Ja. IHateAds belegt nie den VPN-Slot von Android, daher läuft jede VPN-App parallel. Ist Privates DNS auf einen benutzerdefinierten Hostnamen eingestellt, umgeht Android das lokale DNS (das Internet funktioniert weiterhin); stellen Sie Privates DNS für die vollständige DNS-Werbeblockierung auf **Off** oder **Automatic**. DNS-Anfragen von Apps, die eine andere VPN-App nutzen, gehen standardmäßig an den DNS-Server dieses VPNs; um sie ebenfalls zu filtern, aktivieren Sie **Settings → Advanced settings → DNS → Filter DNS inside other VPNs** (#34). Braucht eine VPN-App lange zum Verbinden, fügen Sie sie unter **Apps → Bypass / VPN** hinzu: Ihre eigenen DNS-Anfragen gehen dann direkt ins Netz. Der Schalter gilt für das System-DNS der Apps im Tunnel. Eine VPN-App mit eigenem DNS-Resolver (z. B. Fake-IP) beantwortet diese Anfragen selbst; um sie zu filtern, stelle in dieser App `127.0.0.1:15353` als Upstream-DNS ein (für VPN-Apps offen, solange der Schalter an ist; die Anfragen erscheinen im Log unter der VPN-App) (#36).

</details>

<details>
<summary><b>Blockiert es Werbung auf Geräten, die mit meinem Hotspot verbunden sind?</b></summary>

Ja. Bei Laptops, Tablets und Smart-TVs in Ihrem Hotspot werden Werbung, Tracker, Pop-up-Werbung und die meisten Cookie-Banner auf Netzwerkebene blockiert, ohne dass darauf etwas installiert werden muss; hinzu kommen MSS-Clamping für IPv4 + IPv6 und eine schnelle Wiederherstellung beim Dual-SIM-Wechsel. Die Bereinigung innerhalb von Seiten, etwa das Ausblenden leerer Werbeflächen und die YouTube-Filterung, gilt nur für Apps auf dem Smartphone selbst. Geräte mit eigenem fest eingestelltem „Sicherem DNS“ umgehen das DNS des Smartphones.

</details>

<details>
<summary><b>Funktioniert es unter Android 14–17+? Und was ist mit meinen anderen CA-Zertifikaten?</b></summary>

Ja. Es unterstützt sowohl Conscrypt APEX (`/apex/com.android.conscrypt/cacerts`) als auch den Nutzer-CA-Speicher (für den Root Store von Chrome 158+), ohne Neustart. Andere von Ihnen installierte CA-Zertifikate bleiben unberührt, wenn IHateAds installiert, aktualisiert, deaktiviert oder deinstalliert wird.

</details>

<details>
<summary><b>Können Apps meinem eigenen CA-Zertifikat vertrauen (für einen Debugging-Proxy, einen Heimserver oder die Arbeit)?</b></summary>

Ja, ganz ohne zusätzliches Modul. Öffnen Sie **Settings → Protection → Certificates**:

- **Add certificate**: Laden Sie eine PEM-, DER-, CRT- / CER-, P7B- / P7C-, P12- / PFX-Datei (fragt nach ihrem Passwort) oder eine Android-`<hash>.0`-Datei hoch oder fügen Sie sie ein. IHateAds prüft sie, zeigt Subject, Aussteller, Ablaufdatum und SHA-256-Fingerabdruck an und legt sie ohne Neustart im Systemspeicher ab (Conscrypt APEX ab Android 14, davor `/system/etc/security/cacerts`). Bei einem Zertifikat, das nicht als CA gekennzeichnet ist, erscheint eine Warnung, und Sie entscheiden.
- **Trust user certificates**: vertraut zusätzlich jeder CA, die Sie in den Android-Einstellungen installiert haben (alle Nutzer und Arbeitsprofile), und übernimmt automatisch, wenn Sie dort eine hinzufügen oder entfernen.

Fügen Sie nur Zertifikate hinzu, denen Sie vertrauen: Eine vertrauenswürdige CA kann den HTTPS-Verkehr lesen, für den sie verwendet wird. Das Entfernen eines Zertifikats, das Abschalten der Einstellung sowie das Deaktivieren oder Deinstallieren von IHateAds entfernt nur, was IHateAds hinzugefügt hat; Ihre Zertifikate in den Android-Einstellungen werden nie verändert.

</details>

<details>
<summary><b>Ich möchte nur DNS-Filterung. Kann ich auf die Root CA verzichten?</b></summary>

Ja. Schalten Sie **Settings → Protection → HTTPS Filtering & Bypass → Install Root CA in System** ab (Konfigurationsschlüssel `"system_ca_trust": false`). IHateAds schleust seine CA dann nie in den System-, Conscrypt- oder Nutzerspeicher ein, mountet kein `tmpfs` und lässt Certificate Transparency unangetastet – beim Booten wie nach Updates. Wird die Option im laufenden Betrieb abgeschaltet, entfernt IHateAds, was es hinzugefügt hat (CAs anderer Module bleiben erhalten). Die HTTPS-Filterung pausiert; DNS-Filterung, Firewall, Hotspot und WireGuard funktionieren weiter. Um dies schon vor dem ersten Start abzulehnen, legen Sie die Datei `/data/adb/ihateads/disable_ca` an.

</details>

<details>
<summary><b>Ist es bei KernelSU Modules oder MMRL verfügbar?</b></summary>

Noch nicht. Die Aufnahme in den Katalog [KernelSU Modules](https://modules.kernelsu.org) und in das [Magisk Modules Alt-Repo](https://github.com/Magisk-Modules-Alt-Repo) (in MMRL durchsuchbar) ist geplant ([#18](https://github.com/ash-iir/ihateads/issues/18)). Bis dahin installieren Sie die ZIP aus den [Releases](https://github.com/ash-iir/ihateads/releases/latest).

</details>

## <a name="troubleshooting"></a>Fehlerbehebung

- **Eine Website oder App funktioniert nicht.** Suchen Sie unter **Protokolle** den blockierten Eintrag und tippen Sie auf **Erlauben**. Funktioniert eine einzelne Website in einem gefilterten Browser nicht, fügen Sie sie unter **Einstellungen → Schutz → HTTPS-Filterung & Ausnahmen → Umgangene Domains** hinzu. Funktioniert eine App nicht mehr, seit Sie die HTTPS-Filterung für sie eingeschaltet haben, schalten Sie sie unter **Apps → HTTPS** ab und tippen Sie auf **Apps speichern**; soll eine App gar nicht gefiltert werden, fügen Sie sie unter **Apps → Umgehen / VPN** hinzu.
- **Es erscheint weiter Werbung.** Prüfen Sie, ob der Schutz eingeschaltet ist (**Start**), und tippen Sie auf die Schaltfläche **Action** des Moduls, um die Filterlisten zu aktualisieren. Ist Androids Privates DNS auf einen Hostnamen gesetzt, stellen Sie es auf **Aus** oder **Automatisch**.
- **Keine WebUI-Schaltfläche unter Magisk.** Tippen Sie auf die Schaltfläche **Action** des Moduls: Sie aktualisiert die Listen und öffnet die WebUI in Ihrem Browser. KsuWebUI und MMRL funktionieren ebenfalls. Meldet die WebUI, dass sie gesperrt ist, öffnen Sie sie erneut aus dem Root-Manager.
- **Nur DNS-Blockierung.** Schalten Sie **Einstellungen → Schutz → HTTPS-Filterung & Ausnahmen → Root-CA im System installieren** ab: Es wird kein Zertifikat installiert und die HTTPS-Filterung pausiert (siehe [FAQ](#faq)).
- **Protokolle.** IHateAds schreibt keine Logdatei; Protokolle bleiben im RAM. **Protokolle** zeigt jede Anfrage mit ihrer App. Bei Problemen mit einer Seite zeichnet **Einstellungen → Erweiterte Einstellungen → Debug** die gefilterten Anfragen auf (**HAR-Datei speichern** legt die Datei unter Download ab) und führt ein Protokoll pro Seite.
- **Problem melden.** [Erstellen Sie einen Fehlerbericht](https://github.com/ash-iir/ihateads/issues/new/choose) mit Smartphone, Android-Version, Root-Manager und IHateAds-Version. Eine HAR-Datei oder ein Screenshot von **Protokolle** hilft; entfernen Sie vorher alles Persönliche. Wenn Sie den Schutz abschalten, funktioniert das Internet in der Zwischenzeit weiter.

## <a name="uninstall"></a>Deinstallieren

Entfernen Sie IHateAds in Ihrem Root-Manager (**Module**). Die Bereinigung läuft, wenn der Manager das Modul entfernt – bei den meisten Managern beim nächsten Neustart.

**Entfernt wird:**
- die Umleitungs- und Firewall-Regeln (iptables / ip6tables), die WireGuard-Schnittstelle und ihre Routen;
- die IHateAds Root CA und die CA-Zertifikate, die Sie über IHateAds hinzugefügt haben, aus dem System- und Nutzerspeicher (andere CA-Zertifikate bleiben); Certificate Transparency kehrt zur Standardeinstellung zurück;
- der Datenordner `/data/adb/ihateads/` (Einstellungen, heruntergeladene Listen, Statistiken).

**Erhalten bleibt:**
- ein Backup, `/data/adb/ihateads-backup-<Datum>.tar.gz` (nur für Root lesbar): Einstellungen und eigene Regeln, WireGuard-Profile (mit ihren Schlüsseln), Userscripts, Ihre eigenen CA-Zertifikate und die IHateAds Root CA. Installieren Sie IHateAds erneut, wird es beim ersten Start wiederhergestellt. Nur das neueste Backup wird behalten; eines, das älter als 30 Tage ist, wird gelöscht statt wiederhergestellt.
- kann dieses Backup nicht geschrieben werden, bleiben Ihre Einstellungen in `/data/adb/ihateads/` (nur Listen und Laufzeitdateien werden gelöscht).

Um alles zu entfernen, löschen Sie auch das Backup: `su -c 'rm -f /data/adb/ihateads-backup-*.tar.gz'`.

<a name="-if-ihateads-made-your-android-cleaner-and-faster-give-it-a-star"></a>
<div align="center"><sub>Entwickelt mit Rust · <a href="../LICENSE">MIT</a> · <a href="../CHANGELOG.md">Changelog</a> · <a href="https://github.com/ash-iir/ihateads/issues">Problem melden</a><br>Wenn IHateAds Ihr Smartphone sauberer gemacht hat, hilft ein ⭐ anderen, es zu finden.</sub></div>

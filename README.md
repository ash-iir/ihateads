<div align="center">

<img src=".github/assets/banner.svg" alt="IHateAds — ad blocker for rooted Android" width="100%">

[![Release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=flat-square&color=10b981&label=release)](https://github.com/ash-iir/ihateads/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=flat-square&color=06b6d4)](https://github.com/ash-iir/ihateads/releases)
[![Android](https://img.shields.io/badge/Android-10–17-3ddc84?style=flat-square&logo=android&logoColor=white)](#-install)
[![License](https://img.shields.io/badge/license-MIT-6366f1?style=flat-square)](LICENSE)

### Block ads in every app on your phone — and on every device using your hotspot.

No VPN app. No reboot. Light on battery.

<a href="https://github.com/ash-iir/ihateads/releases/latest">
  <img src="https://img.shields.io/badge/⬇%20%20Download-10b981?style=for-the-badge&logoColor=white" alt="Download the latest release" height="40">
</a>

<sub>Current version: <b>IHateAds</b> `v1.0.111` · one ZIP for all phones · KernelSU, APatch and Magisk</sub>

[Install](#-install) · [What it does](#-what-it-does) · [FAQ](#-faq) · [Changelog](CHANGELOG.md)

</div>

---

## ✨ What it does

- 🛡️ **Blocks ads and trackers in all apps and browsers**, using 497k+ filter rules.
- 📶 **Hotspot ad blocking**: laptops, tablets or TVs connected to your phone's hotspot get ads blocked too. Nothing to install on them.
- ⚡ **No reboot**: install or update in about a second and it works right away.
- 🔑 **Your VPN slot stays free**: use any VPN app at the same time.
- 🌐 **Easy control panel (WebUI)** in 16 languages, including 简体中文, हिन्दी, اردو, العربية, Español and Русский.
- 📋 **Per‑app DNS log**: tap an app on the Dashboard to see every site it looked up (allowed and blocked, with counts), then allow or block a site for all apps or just that app in one tap.
- 🔥 **Per‑app firewall**: block Wi‑Fi, mobile data or both for any app.
- 🔐 **Built‑in WireGuard and proxy** with Kill Switch, without using Android's VPN slot.
- 🧹 **Cleaner web pages**: removes cookie popups, "disable your adblocker" walls and empty ad boxes.
- 🛟 **Safe by design**: if anything goes wrong, IHateAds steps aside and your internet keeps working.

---

## 📦 Install

**You need:** a rooted Android phone (Android 10 or newer) with **KernelSU**, **APatch** or **Magisk**.

1. Download `ihateads-…-universal.zip` from [Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. Open your root manager → **Modules** → **Install from storage** → pick the ZIP.
3. Done. Protection starts right away, no reboot needed.

**Open the control panel:** tap the **WebUI** button next to IHateAds in KernelSU or APatch. On Magisk, use a WebUI app such as **MMRL** or **KsuWebUI**.

**Update:** tap **Update** in the WebUI, or update from your root manager. No reboot.

---

## 🖥️ The control panel

| Tab | What's there |
| :--- | :--- |
| **Dashboard** | On/off switch, blocked count, top apps (tap one for its own DNS log) and blocked sites, reset statistics and choose how long to keep them |
| **Filters** | Ad lists, browser shields, user scripts |
| **HTTPS** | Extra filtering inside chosen apps, per‑app firewall |
| **Logs** | Live list of every lookup with the app that made it, filter by app, merge same domains; tap a domain to allow or block it |
| **Settings** | Language, VPN / proxy, DNS speed test, updates, backup |

---

## ❓ FAQ

<details>
<summary><b>Does it block ads on my hotspot?</b></summary>
<br>
Yes. Devices connected to your phone's hotspot use your phone for DNS, so their ads and trackers are blocked the same way, with nothing to install on them. Two things to know: the extra in‑page cleanup (HTTPS filtering) only works for apps on the phone itself, and a device that uses its own DNS (for example "Secure DNS" in Chrome, or a custom DNS setting) skips the blocking.
</details>

<details>
<summary><b>Will IHateAds ever cut my internet?</b></summary>
<br>
It's built not to. If the blocker stops or isn't ready, its rules are removed and your internet keeps working, just without ad blocking, until it's back. A watchdog checks it every few seconds.
</details>

<details>
<summary><b>I use Private DNS. Does it still work?</b></summary>
<br>
Your internet keeps working either way (tested in v1.0.106, switching back and forth). With Private DNS set to a hostname (like <code>one.one.one.one</code>), Android sends DNS straight to that server, so ad blocking is skipped. For full blocking, set Private DNS to <b>Off</b> or <b>Automatic</b>.
</details>

<details>
<summary><b>Can I still use another VPN app?</b></summary>
<br>
Yes. IHateAds never takes Android's VPN slot, even when its own WireGuard is on.
</details>

<details>
<summary><b>Will banking apps or games break?</b></summary>
<br>
No. Banking, payment and government sites are never intercepted. For games, add them under <b>Gaming bypass</b> so they skip the extra filtering. If an app still has trouble, put it on the <b>Bypass</b> list: IHateAds then leaves that app completely alone, including its DNS (your own per‑app firewall rules still apply).
</details>

<details>
<summary><b>Do video calls work in the browser?</b></summary>
<br>
Yes. Since v1.0.103, Google Meet, Discord, WhatsApp Web and similar calls work with Privacy Shield on.
</details>

<details>
<summary><b>How do I change the language?</b></summary>
<br>
The control panel starts in your phone's language. Change it under <b>Settings → System → Language</b>. Available: English, 简体中文, 繁體中文, हिन्दी, اردو, العربية, Español, Português (Brasil), Русский, Bahasa Indonesia, Türkçe, Français, Deutsch, 日本語, 한국어, Tiếng Việt. Spotted a bad translation? Please open an issue.
</details>

<details>
<summary><b>Something isn't working. What should I try?</b></summary>
<br>

1. Open the WebUI and check that protection is **On**.
2. Use the module's **Action** button to refresh the filter lists.
3. Still stuck? Turn protection off in the WebUI (your internet works normally), then [open an issue](https://github.com/ash-iir/ihateads/issues) with your phone model, Android version and root manager.
</details>

<details>
<summary><b>Where are my settings stored?</b></summary>
<br>
In <code>/data/adb/ihateads/</code>. Logs stay in memory and are never written to storage. Uninstalling keeps a backup of your settings.
</details>

---

## 🧬 More features

<details>
<summary><b>🌐 DNS</b></summary>
<br>

- Encrypted upstream DNS (DoH / DoT) with a very fast cache.
- 4 block modes: `Null IP`, `NXDOMAIN`, `NODATA`, `REFUSED`.
- Optional SafeSearch for Google, YouTube, Bing and DuckDuckGo.
- DNS rebinding protection, DNS speed test and leak test in the WebUI.
- Works on IPv6 and 5G too.
</details>

<details>
<summary><b>🔓 HTTPS filtering (optional, per app)</b></summary>
<br>

- Only the apps you choose are filtered; all others get DNS blocking only.
- Removes ads inside pages, anti‑adblock walls and cookie popups.
- Video, downloads, banking and payment sites always pass straight through.
</details>

<details>
<summary><b>🕵️ Privacy</b></summary>
<br>

- Removes tracking tags from links (`utm_*`, `fbclid`, `gclid`…).
- Hides your real IP from WebRTC and sends Global Privacy Control.
- Element picker: tap any ad in your browser and block it forever.
</details>

<details>
<summary><b>🔐 VPN, proxy and firewall</b></summary>
<br>

- Kernel WireGuard, SOCKS5 and HTTP proxy profiles with Kill Switch.
- Scan Live finds working public SOCKS5/HTTP proxies (fastest first, results appear as they are found); an active public proxy is replaced automatically when it stops working.
- Include / exclude apps from the VPN.
- Per‑app Wi‑Fi / mobile data firewall.
- Gaming bypass for zero added lag.
- Bypass list: chosen apps skip IHateAds completely (DNS, HTTPS filtering, VPN).
</details>

<details>
<summary><b>⚙️ Under the hood</b></summary>
<br>

- Written in Rust, runs as a small background service; no app, no idle wake‑ups.
- Filter lists from AdGuard, HaGeZi, OISD, StevenBlack, EasyList and more, refreshed every 24 h.
- Updates are checked against `SHA256SUMS.txt` before install.
- Release ZIPs are built by GitHub Actions for `arm64-v8a`, `armeabi-v7a`, `x86_64` and `x86`.
</details>

---

<div align="center">

**If IHateAds saved you from one more ad, drop a ⭐ — it really helps.**

<sub>Made with 🦀 Rust · <a href="LICENSE">MIT License</a> · <a href="CHANGELOG.md">Changelog</a></sub>

</div>

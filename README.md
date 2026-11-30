<div align="center">

# IHateAds

**Ultra-lightweight Rust DNS + HTTPS AdBlocker for Rooted Android — Zero Reboot, Built-in WebUI**

[![Release](https://img.shields.io/badge/release-v1.0.37-10b981?style=for-the-badge)](https://github.com/ash-iir/ihateads/releases)
[![Build Universal](https://img.shields.io/github/actions/workflow/status/ash-iir/ihateads/release.yml?style=for-the-badge&label=4-ABI%20Build)](https://github.com/ash-iir/ihateads/actions/workflows/release.yml)
[![Rust](https://img.shields.io/badge/Rust-4--ABI%20Universal-f97316?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Android](https://img.shields.io/badge/Android-10--17%20Universal-3ddc84?style=for-the-badge&logo=android&logoColor=white)](#installation)
[![Root](https://img.shields.io/badge/Magisk%20%7C%20KernelSU%20%7C%20APatch-Zero%20Reboot-06b6d4?style=for-the-badge)](#installation)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)

</div>

---

## Why IHateAds?

Most Android adblockers run inside a heavy Java/Kotlin JVM or local VPN tunnel, consuming 180–270 MB of RAM and waking the CPU constantly. **IHateAds** is a single, native, stripped ARM64 Rust daemon (`ihateadsd`) that intercepts traffic directly via kernel `iptables` / `ip6tables` — no VPN slot used, no Java overhead, and no reboot needed.

### Real Measured Resource Usage (Android 17 ARM64)

| Metric | IHateAds (`v1.0.37`) | Typical Java/Kotlin VPN AdBlocker |
| :--- | :---: | :---: |
| **RAM (with 440k+ rules)** | **~30–40 MB** | 180–270 MB (**5–7x heavier**) |
| **Idle CPU** | **~0.0%** (no GC/JIT spikes) | Periodic GC + wakelocks |
| **Battery Impact** | **< 0.5% / day** (DNS) · **~0.8–1.5% / day** (DNS + HTTPS) | 3–6% / day |
| **Binary / Module Size** | **1.8 MB** binary · **1.1 MB** flashable ZIP | 25–60 MB APK |
| **DNS Latency** | **30–60 ms** (pooled DoH/DoT) · **< 1 ms** (cached/blocked) | 80–250 ms |
| **VPN Slot Used?** | **No** (works alongside WireGuard / VPNs) | Yes (blocks other VPNs) |

---

## Features

- **Zero-Reboot Installation** — Works immediately after flashing in **KernelSU**, **APatch**, or **Magisk**. No system overlay files, no reboot required.
- **Full IPv4 + IPv6 (5G) Interception** — Native Rust IPv6 UDP `TPROXY` (`ip6tables -t mangle`) works even on Android kernels without `ip6tables -t nat`, plus DoT/DoQ port `853` blocking so opportunistic Private DNS never bypasses filtering.
- **Fast Encrypted Upstream DNS** — Persistent keep-alive **DoH** (RFC 8484), **DoT** (RFC 7858), and **Plain UDP/TCP** with built-in bootstrap IPs, LRU TTL cache, and automatic fallback.
- **18 Categorized AdGuard + HaGeZi + OISD Filters (Auto-Download)** — Grouped into `DNS`, `Cosmetic`, `Annoyances` (Cookie Notices, Popups, Experimental), and `Privacy`, with **automatic online download on first flash**, 24h background refresh, and strict isolation of browser/cosmetic lists from global DNS.
- **Automatic Browser HTTPS MITM & Cosmetic Filtering** — Auto-detects and enables installed Android browsers (Chrome, Brave, Firefox, DuckDuckGo, Via, Quetta, Edge, Samsung Internet, etc.) and auto-mounts its Root CA into Android 10–17 Conscrypt APEX & live app namespaces.
- **WebRTC & Privacy Shield** — Blocks WebRTC IP leaks (`RTCPeerConnection` ICE filtering), strips `X-Client-Data` & `Sec-CH-UA-Full-Version-List`, injects `Sec-GPC: 1`, stubs Battery Status fingerprinting, and strips `<a ping>` link tracking.
- **Universal Anti-Adblock & Popunder Blocker** — Pre-emptive JS bait defuser (`fetch` including universal cross-origin `no-cors` catch, `XMLHttpRequest`, `Image`, `<script>`, `navigator.sendBeacon`), cosmetic bait-selector sanitization, **universal popunder / ad popup blocking** (cross-origin `window.open`, hidden `_blank` `a.click()`, and invisible full-screen click-hijack overlays), and lightweight modal cleanup.
- **Root VPN / Upstream Proxy (Zero Android VPN Slot)** — Pure-Rust Linux **Generic Netlink WireGuard** (`wg_ihateads` + `MASQUERADE` + `TCPMSS` + IPv6 leak protection, zero external `wg` binary needed), **SOCKS5**, and **HTTP CONNECT** with **Multiple Saved Profiles** (country flags & 1-tap switching), `.conf` import, and live Egress IP + Country connection test — without consuming Android's VPN slot.
- **Per-App Exclusion (Split Tunneling)** — Exclude any app from DNS, HTTPS MITM, DoT blocking, and WireGuard VPN with one tap in the WebUI.
- **Sleek Mobile-First Dark WebUI (Zero Dependencies)** — Compact collapsible Accordion Settings (`All` / `DNS` / `VPN` / `HTTPS` / `Tools`), works natively inside **KernelSU / APatch / MMRL WebUI** and at `http://127.0.0.1:15380` in any browser:
  - Live **Dashboard** with animated Block-Rate ring, RAM/uptime stats, and Top Blocked Domains
  - **6 DNS Provider Cards** (AdGuard, Cloudflare, Google, Quad9, Mullvad, Custom) + protocol switcher
  - Built-in **DNS Benchmark** with ranked latency bars and 1-tap **Apply**
  - Built-in **DNS Leak Test** verifying IPv4 redirect, IPv6 TPROXY, DoT blocking, and real egress resolver IPs
  - **Filter Lists** manager, **Per-App HTTPS & Exclusion** lists with real **App Names & Launcher Icons**, **Live Query Logs** with 1-tap Allow/Block, and a built-in **GitHub Update Checker** + native **KernelSU / Magisk OTA (`updateJson`)** support

---

## Installation

> **Requirements:** Rooted Android 10–17 (`arm64-v8a`, `armeabi-v7a`, `x86_64`, or `x86`) with **KernelSU**, **APatch**, or **Magisk**.

1. Download the latest **`ihateads-v1.0.35-universal.zip`** (4-ABI Universal — automatically selects your device's ABI and removes unused binaries so only 1 binary stays on-device) from [Releases](../../releases).
2. Flash the ZIP in **KernelSU**, **APatch**, or **Magisk** — **no reboot required**!
   - The installer immediately syncs the module, starts `ihateadsd`, mounts the Root CA, auto-selects your installed browsers, and activates firewall rules.
3. Open the WebUI:
   - **KernelSU / APatch / MMRL:** Tap the **WebUI** button on the `IHateAds` module card.
   - **Magisk:** Tap the module's **Action** button or open [`http://127.0.0.1:15380`](http://127.0.0.1:15380) in your browser.

> **Tip:** For maximum ad-blocking in Chrome/Chromium browsers, disable **Use Secure DNS** in Chrome Settings → Privacy and security so browser queries go through IHateAds's encrypted DoH/DoT engine.

---

## Architecture

```mermaid
flowchart LR
    Apps["Android Apps & Browsers"] -->|"UDP/TCP 53 (IPv4)"| NAT4["iptables NAT<br/>IHATEADS_DNS"]
    Apps -->|"UDP 53 (IPv6 / 5G)"| TPROXY6["ip6tables MANGLE<br/>IHATEADS_DNS6T (TPROXY)"]
    Apps -->|"TCP/UDP 853 (DoT)"| DOT["IHATEADS_DOT<br/>(REJECT -> Port 53)"]
    Apps -->|"TCP 80/443 (Browser UIDs)"| HTTP["iptables NAT<br/>IHATEADS_HTTP"]

    NAT4 -->|"127.0.0.1:15353"| DNS["ihateadsd :: DNS Engine<br/>LRU Cache + 440k Rules"]
    TPROXY6 -->|"[::1]:15355"| DNS
    HTTP -->|"127.0.0.1:15354"| MITM["ihateadsd :: HTTPS MITM<br/>Dynamic Leaf CA + Cosmetic CSS<br/>+ Anti-Adblock Defuser"]

    DNS -->|"GID 19999 bypass<br/>Pooled DoH / DoT / Plain"| Upstream["Encrypted Upstream DNS"]
    MITM -->|"GID 19999 bypass<br/>rustls + webpki-roots"| Internet["Origin Websites"]

    WebUI["KernelSU / Browser WebUI<br/>http://127.0.0.1:15380"] <-->|"JSON REST API"| API["ihateadsd :: API Server"]
```

### Repository Structure

```text
ihateads/
├── Cargo.toml             # Pure-Rust crate (tokio, rustls, rcgen, serde, flate2)
├── src/
│   ├── main.rs            # Daemon entry point, GID 19999 bypass, browser auto-discovery
│   ├── config.rs          # Persistent JSON config, curated filter presets, browser matching
│   ├── filter.rs          # Thread-safe Hosts/AdGuard/URL/Cosmetic engine & concurrent updater
│   ├── dns.rs             # Async IPv4/IPv6 TPROXY DNS proxy, RFC 1035 parser, pooled DoH/DoT
│   ├── ca.rs              # Persistent Root CA, Android subject_hash_old .0 export, LRU leaf certs
│   ├── https.rs           # Transparent HTTPS MITM proxy, CSS injection, universal anti-adblock
│   ├── stats.rs           # Lock-free atomic counters, bounded query logs, RSS monitor
│   └── api.rs             # HTTP/1.1 REST API, DNS benchmark, DNS leak test & static WebUI server
├── module/
│   ├── module.prop        # Magisk/KernelSU/APatch metadata
│   ├── customize.sh       # Zero-reboot installer & live activation
│   ├── service.sh         # Boot & immediate detached daemon launcher
│   ├── post-fs-data.sh    # Early Root CA trust-store mount
│   ├── action.sh          # Opens WebUI from Magisk/KSU
│   ├── uninstall.sh       # Clean daemon stop, iptables teardown & data cleanup
│   ├── scripts/
│   │   ├── iptables.sh    # IPv4 NAT, IPv6 TPROXY, DoT block & per-UID HTTPS redirect
│   │   └── cacert.sh      # Android 10–17 Conscrypt APEX + nsenter live CA propagation
│   └── webroot/           # Zero-dependency dark mobile-first WebUI (HTML/CSS/JS)
└── build_module.sh        # Builds flashable ARM64 module ZIP
```

---

## Build from Source

Requires Rust (`cargo`, `rustc`) targeting `aarch64-linux-android` (or native ARM64 Android via Termux/AGY):

```bash
# 1. Run unit tests
cargo test

# 2. Build stripped, LTO-optimized ARM64 release binary (~1.8 MB)
cargo build --release

# 3. Package flashable Magisk/KernelSU/APatch module ZIP
bash build_module.sh
```

The flashable archive will be created at `./ihateads-v1.0.8-arm64.zip`.

---

## License

Released under the [MIT License](LICENSE).

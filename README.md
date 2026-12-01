<div align="center">

# IHateAds

**Ultra-lightweight Rust DNS + HTTPS AdBlocker, Per-App Firewall & Root WireGuard VPN — Zero Reboot.**

[![Release](https://img.shields.io/github/v/release/ash-iir/ihateads?style=for-the-badge&color=10b981&label=Release)](https://github.com/ash-iir/ihateads/releases/latest)
[![4-ABI CI](https://img.shields.io/github/actions/workflow/status/ash-iir/ihateads/release.yml?style=for-the-badge&label=4-ABI%20CI)](https://github.com/ash-iir/ihateads/actions/workflows/release.yml)
[![Downloads](https://img.shields.io/github/downloads/ash-iir/ihateads/total?style=for-the-badge&color=06b6d4&label=Downloads)](https://github.com/ash-iir/ihateads/releases)
[![Stars](https://img.shields.io/github/stars/ash-iir/ihateads?style=for-the-badge&color=f59e0b)](https://github.com/ash-iir/ihateads/stargazers)
[![Android](https://img.shields.io/badge/Android-10--17%20Universal-3ddc84?style=for-the-badge&logo=android&logoColor=white)](#install-in-3-steps)
[![License: MIT](https://img.shields.io/badge/License-MIT-6366f1?style=for-the-badge)](LICENSE)

### [⬇️ Download Latest Universal ZIP](https://github.com/ash-iir/ihateads/releases/latest)

*Supports `arm64-v8a`, `armeabi-v7a`, `x86_64`, and `x86` on KernelSU, APatch, and Magisk.*

</div>

---

## Why IHateAds?

| Metric | IHateAds (`v1.0.66`) | Typical Java/Kotlin VPN AdBlocker |
| :--- | :---: | :---: |
| **RAM (497k+ rules)** | **~38 MB** | 180–270 MB |
| **Idle CPU** | **0.0%** | Periodic GC + wakelocks |
| **Flash Log Writes** | **0** (RAM-only) | Continuous disk logs |
| **Install Time** | **< 1s** (Zero Reboot) | APK install + VPN setup |
| **Android VPN Slot** | **Free** (even with WireGuard ON) | Occupied (blocks other VPNs) |

---

## Key Features

- **System-Wide DNS + HTTPS AdBlocking** — `497k+` curated rules, DoH/DoT encrypted DNS, and automatic empty ad-space cleaner.
- **Zero-Reboot & Universal** — Flashes in `< 1s` on KernelSU, APatch, and Magisk across all 4 Android ABIs with no reboot required.
- **Root VPN & Proxy (Zero VPN Slot)** — Native kernel WireGuard, SOCKS5, and HTTP proxy with multi-country profiles, Kill Switch, and Exclude/Include app modes.
- **Per-App Wi-Fi / 5G Firewall** — Block Wi-Fi and/or mobile data per app with zero extra RAM overhead.
- **Browser Shields & 9 Site Scripts** — Anti-Adblock Bypass, Popunder Blocker, URL Tracking Stripper, WebRTC Privacy Shield, and built-in scripts for Instagram, X/Twitter, YouTube, Reddit, Facebook + Messenger, TikTok, and more.
- **Speed & Ping Boost** — TCP BBR, Fast Open, `< 0.5ms` Stale-While-Revalidate DNS cache, and 4 DNS blocking modes (`Null IP`, `NXDOMAIN`, `NODATA`, `REFUSED`).
- **2026 AMOLED WebUI** — Native-feeling dark UI with real app names & icons, live query logs, DNS benchmark, DNS leak test, and 1-tap auto-update.

---

## Install in 3 Steps

1. **Download** the latest `ihateads-*-universal.zip` from [GitHub Releases](https://github.com/ash-iir/ihateads/releases/latest).
2. **Flash** it in **KernelSU**, **APatch**, or **Magisk** — activates immediately with **no reboot**.
3. **Open WebUI** directly in KernelSU / APatch (or tap **Action** in Magisk / visit `http://127.0.0.1:15380`).

---

<details>
<summary><b>Architecture & Traffic Flow</b></summary>

```text
Apps ──▶ iptables/ip6tables (OUTPUT / TPROXY)
           ├─ Port 53  ──▶ ihateadsd DNS (Cache / Block / SafeSearch / Rebinding) ──▶ DoH / DoT
           ├─ Port 80/443 (Selected Apps) ──▶ ihateadsd HTTPS MITM (Ad/COSMETIC/UserScripts)
           ├─ Port 853 ──▶ REJECT (prevents opportunistic DoT bypass)
           └─ Filter   ──▶ IHATEADS_FW (Wi-Fi / 5G) + IHATEADS_WG_KS (Kill Switch)
```

- **Daemon**: `/data/adb/modules/ihateads/bin/ihateadsd` (stripped Rust binary, `oom_score_adj = -1000`, root cgroups).
- **Config & State**: `/data/adb/ihateads/` (`config.json`, `stats.json`, `wg*.conf`, `cacerts/*.0`, `webui_token`).

</details>

<details>
<summary><b>Build from Source</b></summary>

```bash
# On-device ARM64 release build + module ZIP
cargo build --release
bash build_module.sh
```

Cross-compiled 4-ABI Universal ZIPs (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) are built automatically via GitHub Actions on every release tag.

</details>

## License

[MIT](LICENSE)

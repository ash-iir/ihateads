# IHateAds Changelog

## v1.0.14
- **Real App Names & APK Launcher Icons** in both `HTTPS Filtering` and `Excluded Apps` lists (with automatic monogram fallback and search by app name, package, or UID).
- **Built-in GitHub Update Checker** (`GET /api/update`) with Dashboard update banner and Settings check button.
- **Native KernelSU / Magisk OTA Updates** via `updateJson` in `module.prop`.
- Cache-busted WebUI assets so KernelSU WebView and browsers always load the latest UI immediately after updates.

## v1.0.13
- **Pure-Rust Kernel WireGuard (Generic Netlink)** — Zero external `wg` binary needed, zero Android VPN slot used, 4-ABI cross-compile safe.
- **Per-App Exclusion (Split Tunneling)** — One-tap bypass of DNS, HTTPS MITM, DoT blocking, and WireGuard VPN for any app.
- **Compact Accordion Settings UI** with top filter pills (`All` / `DNS` / `VPN` / `HTTPS` / `Tools`).

## v1.0.12
- Added Root VPN / Upstream Proxy (WireGuard, SOCKS5, HTTP CONNECT) without using Android's VPN slot.
- Redesigned Settings into compact collapsible accordions.

## v1.0.11
- **4-ABI Universal Module** (`arm64-v8a`, `armeabi-v7a`, `x86_64`, `x86`) built automatically via GitHub Actions.
- Separated browser/cosmetic filter lists from global DNS + added Essential Push & Messaging Safety Allowlist (Instagram, Facebook/Messenger, WhatsApp, Google FCM, HeyTap).
- Live `module.prop` status description (`[🟢 Running] DNS+HTTPS • 441k rules • 36MB RAM`).

# IHateAds — AI Handoff (2026-12-16 17:00 CET)

## Project / rules
Repo github.com/ash-iir/ihateads (PUBLIC). Owner writes Roman Urdu. EVERY change updates CHANGELOG.md. Release only via v* tag; keep tag / module.prop (root + module/) / update.json / Cargo.toml + Cargo.lock / README badge version in sync; push tag, wait for CI, verify assets, then move main (update.json on main must only point at a release that exists). Test phone CPH2653 (owner's daily phone): no reboot/uninstall/config edits without asking.

## State
- main = v1.0.118 until v1.0.119 is verified. v1.0.119 (versionCode 219) = uninstall backup via `module/scripts/backup.sh`, Zygisk-Next zygote CA injection (opt-out file `skip_zygisk_ns`), TCP/443 redirect gated on the CA really being in the zygote trust store, CT overlay named `ihateads_ct` and only our own mount unmounted, clippy clean + strict in CI, home-screen WebUI shortcut (module.prop `webuiIcon`/`actionIcon`, `webroot/config.mmrl.json`, MMRL `window.$ihateads.createShortcut()`).
- v1.0.119-canary.1 is the pre-release for on-device checks; see CHANGELOG [1.0.119] and the release notes for what still needs a device test.
- Off-device tests: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `sh tests/sh/ca_trust.test.sh`, `sh tests/sh/backup.test.sh`, `node tests/js/*.test.js` (needs jsdom@24).

## Next (suggested)
1. On the phone (no reboot): `ksud module install` the canary, run `scripts/backup.sh backup|restore` against a temp `IHATEADS_DATA_DIR`, `cacert.sh --status` (expect `ct_overlay_init=legacy` until the next reboot, `ours` after), and `iptables.sh status` / the HTTPS MITM rules with system_ca_trust ON; then tag v1.0.119 on the same commit, verify assets, move main.
2. Not done: split `module/webroot/app.js` (212 KB) into modules (needs `tools/i18n/extract.js` + i18n test to read several files, and an on-device WebUI check).
3. Older open QA items: tester-1 H1/H2 (CSP hashes, picker endpoint auth), M1-M4; tester-3 M1, M2, M4-M6.

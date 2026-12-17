# IHateAds — AI Handoff (2026-12-16 17:00 CET)

## Project / rules
Repo github.com/ash-iir/ihateads (PUBLIC). Owner writes Roman Urdu. EVERY change updates CHANGELOG.md. Release only via v* tag; keep tag / module.prop (root + module/) / update.json / Cargo.toml + Cargo.lock / README badge version in sync; push tag, wait for CI, verify assets, then move main (update.json on main must only point at a release that exists). Test phone CPH2653 (owner's daily phone): no reboot/uninstall/config edits without asking.

## State
- main = v1.0.123 (versionCode 223, 2026-12-17): every child process the daemon/supervisor runs is bounded (`src/proc_run.rs`, `run_bounded`, group kill), owner-pid script locks; device-tested as v1.0.123-canary.1 (versionCode 222). v1.0.122: never pipe /proc/<pid>/cmdline into toybox tr (100% CPU spin on a dead pid; `pid_cmdline_has` helper). v1.0.121: fresh update check + popup on every WebUI open (`/api/update?open=1`, cache <= 120 s). v1.0.120 = same code as v1.0.119 (#19 fix + all v1.0.119-canary.1 fixes; device-checked on CPH2653 via hark-bridge VPS relay `vps/hark_rt.py`). Bump versionCode for every stable that follows a canary with the same code.
- v1.0.119-canary.1 is the pre-release for on-device checks; see CHANGELOG [1.0.119] and the release notes for what still needs a device test.
- Off-device tests: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `sh tests/sh/ca_trust.test.sh`, `sh tests/sh/backup.test.sh`, `node tests/js/*.test.js` (needs jsdom@24).

## Next (suggested)
1. On the phone (no reboot): `ksud module install` the canary, run `scripts/backup.sh backup|restore` against a temp `IHATEADS_DATA_DIR`, `cacert.sh --status` (expect `ct_overlay_init=legacy` until the next reboot, `ours` after), and `iptables.sh status` / the HTTPS MITM rules with system_ca_trust ON; then tag v1.0.119 on the same commit, verify assets, move main.
2. Not done: split `module/webroot/app.js` (212 KB) into modules (needs `tools/i18n/extract.js` + i18n test to read several files, and an on-device WebUI check).
3. Older open QA items: tester-1 H1/H2 (CSP hashes, picker endpoint auth), M1-M4; tester-3 M1, M2, M4-M6.

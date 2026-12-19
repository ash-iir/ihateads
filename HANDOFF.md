# IHateAds — AI Handoff (2026-12-19 CET)

## Project / rules
Repo github.com/ash-iir/ihateads (PUBLIC). Owner writes Roman Urdu. EVERY change updates CHANGELOG.md. Release only via v* tag; keep tag / module.prop (root + module/) / update.json / Cargo.toml + Cargo.lock / README badge version in sync; push tag, wait for CI, verify assets, then move main (update.json on main must only point at a release that exists). Test phone CPH2653 (owner's daily phone): no reboot/uninstall/config edits without asking.

### Canary → stable rule (owner, 2026-12-19)
Every canary must be tested on the test device through Hark Bridge (`vps/hark_rt.py` relay in ash-iir/hark-bridge, or its `agent/` channel, see AGENT.md there) and, once it passes, promoted to stable on the SAME commit: tag `vX.Y.Z` → CI green → verify assets (zip + SHA256SUMS.txt + .sig, SHA256 matches) → move main / update.json to it. Never leave a canary unpromoted. If the device is offline, record that here (which canary, what is still untested) and finish the promotion as soon as the device is back. CI stamps a canary zip with `versionCode - 1`, so the stable build of the same commit is still offered to canary users (no extra bump commit needed).

## State
- v1.0.125 (versionCode 225, 2026-12-19, #26): configurable automatic filter-list updates (`list_update_interval_hours` 0/6/12/24/72/168, default 24; `list_update_time` "HH:MM" or ""; `list_update_wifi_only`), logic in `src/list_schedule.rs`, loop in `FilterEngine::auto_update_loop`, status at `GET /api/lists/schedule`, WebUI card in Filters → Filter Lists.
- v1.0.124 (versionCode 224, 2026-12-19, #25): app icons come from Android's PackageManager through `bin/ihateads-icons.jar` (`tools/iconhelper/src/ihateads/IconDump.java`, built in CI with javac + d8, run by `src/icon_helper.rs` via `app_process`, one long-lived bounded helper); the APK scan in `src/api.rs` is only the fallback and no longer guesses arbitrary `res/` PNGs.
- v1.0.123 (versionCode 223, 2026-12-17): every child process the daemon/supervisor runs is bounded (`src/proc_run.rs`, `run_bounded`, group kill), owner-pid script locks; device-tested as v1.0.123-canary.1 (versionCode 222). v1.0.122: never pipe /proc/<pid>/cmdline into toybox tr (100% CPU spin on a dead pid; `pid_cmdline_has` helper). v1.0.121: fresh update check + popup on every WebUI open (`/api/update?open=1`, cache <= 120 s). v1.0.120 = same code as v1.0.119 (#19 fix + all v1.0.119-canary.1 fixes; device-checked on CPH2653 via hark-bridge VPS relay `vps/hark_rt.py`). (Before v1.0.124 a stable after a same-code canary needed a versionCode bump; CI now stamps canaries with versionCode - 1.)
- Off-device tests (CI only; never build locally): `cargo test`, `cargo clippy --all-targets -- -D warnings`, `sh tests/sh/ca_trust.test.sh`, `sh tests/sh/backup.test.sh`, `node tests/js/*.test.js` (needs jsdom@24).

## Next (suggested)
1. Device checks for any canary (no reboot): `ksud module install` the canary zip (the installer activates live and restarts the daemon), run `scripts/backup.sh backup|restore` against a temp `IHATEADS_DATA_DIR`, `cacert.sh --status`, the HTTPS MITM rules with system_ca_trust ON, and the feature under test; then promote (rule above).
2. Not done: split `module/webroot/app.js` (212 KB) into modules (needs `tools/i18n/extract.js` + i18n test to read several files, and an on-device WebUI check).
3. Older open QA items: tester-1 H1/H2 (CSP hashes, picker endpoint auth), M1-M4; tester-3 M1, M2, M4-M6.

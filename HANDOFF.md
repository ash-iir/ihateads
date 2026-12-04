# IHateAds — AI Handoff (2026-12-04 03:45 CET)

## Project / rules
Repo github.com/ash-iir/ihateads (PUBLIC). Owner writes Roman Urdu. EVERY change updates CHANGELOG.md. Release only via v* tag; keep tag / module.prop / update.json / Cargo version in sync; push tag, wait for CI, verify assets, then move main. Test phone CPH2653 (owner's daily phone): no reboot/uninstall/config edits without asking.

## State
- main = v1.0.97 (807d43c, versionCode 197): fixed tester-3 HIGH H1 (fail-open `iptables.sh stop` on daemon death + on SIGTERM shutdown; `/dev/.ihateads_restarting` marker during service.sh restarts), H2 (`IHATEADS_DNS6IN` ip6tables INPUT drop for the DNS6 port unless `-i lo`), H3 (Magisk Action button opens WebUI with `?t=` token), plus M3 (`iptables.sh` mkdir lock).
- `feat/collapse-empty-ads` = v1.0.98-canary.1 (prerelease published). JS test (33 checks) + cargo test (100) pass. NOT yet tested on device: install canary, check news sites, YouTube, Reddit, Google, banking for over-hiding, then release stable v1.0.98 (bump module.prop/update.json/Cargo to 1.0.98/198, merge to main).
- QA reports: tester 3 `docs/qa/2026-12-04-module-webui-report.md`; tester 1 `docs/qa/2026-12-04-rust-daemon-tester1-report.md`. Tester 2 (on-device) needs owner to run `docs/qa/device/readonly-check.sh` as root and share output.

## Next (suggested)
1. Owner tests v1.0.97 + canary on device; run tester-2 script.
2. Fix tester-1 HIGH: H1 CSP weakening (use sha256 hashes of injected scripts instead of adding 'unsafe-inline'), H2 element-picker endpoint unauthenticated (secret header, domain==Host, JSON only, cap/rate limit). MEDIUM M1-M3 fuzz crashes (checked_add in 4 chunked decoders + MITM chunk framing; CSP nonce `get(..6)`), M4 API Host allowlist + fail-closed token.
3. Tester-3 MEDIUMs: M1 versionCode stamping in CI, M2 SHA256SUMS verify in in-app update, M4 Filters chips, M5 CT flags, M6 GID 19999, M7 cacert zygote_next.

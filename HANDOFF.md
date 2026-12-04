# IHateAds — AI Handoff (2026-12-04 03:20 CET)

Paste this whole file to the next AI.

## Project
- Repo: https://github.com/ash-iir/ihateads (PUBLIC by owner's choice — no personal data in it). Rust system-wide ad blocker for rooted Android (KernelSU/APatch/Magisk): DNS + HTTPS MITM filtering, per-app firewall, root WireGuard, WebUI in `module/webroot`.
- `main` = released v1.0.96 (commit f22ebe3, versionCode 196). Release via `.github/workflows/release.yml`; keep tag / `module.prop` / `update.json` versions in sync.
- Owner's standing rule: EVERY repo change must update `CHANGELOG.md`.
- Owner writes Roman Urdu; reply in the same style.
- Test device: CPH2653 (Android 17, arm64, KernelSU). v1.0.96 installed at `/data/adb/modules/ihateads`, data at `/data/adb/ihateads`, daemon `ihateadsd` running. It is the owner's daily phone: no reboot/uninstall/config edits without asking.

## Where work stopped
Owner asked: (1) 3 testers to find bugs in the module, (2) one implementer to build a script that hides the empty space left after ads are blocked. Owner stopped the work midway.

### Implementer — branch `feat/collapse-empty-ads` (WIP, NOT merged, NOT released, NOT on device)
- `src/collapse_ads.js` (~220 lines): conservative collapse of ad-labelled boxes that have no visible content left, up to 3 wrapper levels, "Advertisement"/"Sponsored" labels, dead ad iframes/imgs (known ad hosts, IAB sizes). MutationObserver, 6 ms time budget, max 400 hides, skips Google Search, protects comments/player/captcha/login/checkout/search.
- `src/https.rs`: `COLLAPSE_ADS_SCRIPTLET` injected first (before anti-adblock scriptlet) with CSP nonce; `eff_collapse` gating (enabled, HTML GET, not range/media/CF challenge, not `filter.is_collapse_exempt_site`). Blocked `Sec-Fetch-Dest: iframe` requests get `build_blocked_frame_response()` stub that postMessages `__ihateads_blocked_frame__` to the parent.
- `src/filter.rs`: `is_collapse_exempt_site()`. `src/config.rs`: `collapse_empty_ads` (default true) + test. `src/api.rs`: exposed in settings. `module/webroot/index.html`, `app.js`: toggle.
- Tests: `tests/js/collapse_ads.test.js` + `fixture.html` (node/jsdom) — written but NOT run.
- Status: `cargo check` passes (1 warning: unused const `BLOCKED_FRAME_MESSAGE`).
- TODO: run JS test + `cargo test` + clippy; verify the JS actually listens for the frame message; build aarch64 via CI; install on device as canary and test on real sites (news sites, YouTube, Reddit, Google, banking) for over-hiding; then merge + release v1.0.97 with CHANGELOG.

### Testers
- Tester 3 (module scripts + WebUI + release) — DONE: `docs/qa/2026-12-04-module-webui-report.md`. Top bugs:
  1. HIGH: if new daemon dies right after start, `module/service.sh` 75–79 exits without removing iptables rules, and `main.rs:484` shutdown never removes them → all DNS redirected to dead ports 15353/15355 = no internet until reboot. Fix: run `iptables.sh stop` on that error path and on clean shutdown.
  2. HIGH (confirmed on phone): IPv6 DNS listener bound on `[::]:15355` UDP+TCP with IPv6 INPUT ACCEPT → open resolver to LAN/carrier. Fix: ip6tables INPUT DROP for that port unless from `lo` (or bind `::1`).
  3. HIGH: Magisk users can't unlock WebUI since v1.0.93 (Action button no longer opens it with token). KernelSU unaffected.
  - MEDIUM: canary builds reuse versionCode; in-app update doesn't verify `SHA256SUMS.txt`; no lock around `iptables.sh` (race → chain without hook = filtering silently off, suspected); WebUI Filters tab "Shields"/"Scripts" chips blank (dead section IDs); CT-disable flags don't stick (works only via overlay); bypass GID 19999 collides with last app UID; `cacert.sh` still skips zygote_next (REVIEW.md open item).
  - LOW: undefined function at `wireguard.sh:460`; `build_module.sh` packs host binary; stale update status; dead WebUI IDs (WireGuard kernel badge); watchdog checks only IPv4 rule; `uninstall.sh` deletes routing rules by number; CI lint weak + dispatch tag shell injection; README out of date; pinch-zoom disabled.
  - Verified fine: no XSS in WebUI, API on 127.0.0.1 only, repeated service.sh no dup rules, clean uninstall keeps internet.
- Tester 1 (Rust daemon static review + cargo test/clippy + local fuzz harness) — STOPPED before writing a report. Nothing recorded; redo.
- Tester 2 (live on-device functional: DNS/HTTPS blocking, leaks, DoH bypass, resources, logcat) — STOPPED before writing a report. Redo, read-only on the phone.

## Next steps (suggested order)
1. Fix the 3 HIGH bugs above on a branch, CHANGELOG entry, release.
2. Rerun tester 1 and tester 2.
3. Finish/test `feat/collapse-empty-ads`, ship as canary, then stable.

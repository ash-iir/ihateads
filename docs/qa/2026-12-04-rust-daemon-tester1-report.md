# QA Tester 1 report: ihateads v1.0.97 (commit 807d43c)

**Scope:** static review of `src/*.rs`, cargo test and clippy, and a deterministic fuzz harness for the DNS, TLS-SNI, HTTP, chunked, DER and WireGuard parsers.

**Worktree:** `/workspace/projects/07b4d00c-3e20-428b-8b20-290512d47769/work/t1`.
- The command in the brief (`git worktree add ../t1 fix/high-qa-bugs`) failed because `fix/high-qa-bugs` is already checked out in the main clone. I ran `git worktree add --detach ../t1 807d43c` instead, which is the same commit (v1.0.97).
- Nothing was committed or pushed, and the main clone was not touched.
- In t1 only, I added `qa/` (the harness) and appended a 4-line `#[cfg(test)] #[path="../qa/fuzz_<mod>.rs"] mod qa_fuzz;` hook to the end of `src/{dns,https,api,filter,proxy,ca}.rs`. `git -C t1 diff` shows only those hooks.

**Legend:** **[CONFIRMED]** means reproduced by a test or seen directly in the code path. **[SUSPECTED]** means it follows from reading the code but I did not run it end to end on a device.

---

## 0. Test and lint results

| Check | Result |
|---|---|
| `cargo test --locked` (baseline) | **97 passed**, 0 failed |
| `cargo test --locked` with the QA harness | 107 passed (97 + 4 fuzz groups + ca/filter/proxy groups + 3 repro tests). These "pass" because they log crashes rather than assert on them. |
| `cargo clippy --all-targets --locked` | 16 warnings, **all style**: sort_by_key, is_multiple_of, div_ceil, chunks_exact, io::Error::other, complex type, `&mut Vec` → `&mut [_]`, doc indentation, etc. **No correctness or suspicious lints, and no errors.** |

### Fuzz harness

**Files:**
- `qa/common.rs`: xorshift PRNG, mutator, catch_unwind driver, dedup.
- `qa/fuzz_dns.rs`, `qa/fuzz_https.rs`, `qa/fuzz_api.rs`, `qa/fuzz_filter.rs`, `qa/fuzz_proxy.rs`, `qa/fuzz_ca.rs`, `qa/fuzz_misc.rs`.

**Run it:**
```
QA_ITERS=100000 QA_FUZZ_OUT=/tmp/qa_fuzz.txt cargo test --locked qa_ -- --nocapture
```

**Release-like mode:** the release profile has no overflow checks, so I also ran with `CARGO_PROFILE_DEV_OVERFLOW_CHECKS=false CARGO_PROFILE_TEST_OVERFLOW_CHECKS=false` (target dir `/workspace/target-t1-nooc`).

**Targets** (100k inputs each, 25k for the heavier HTML, CSS and rule targets, in both overflow modes):
- **DNS:** `parse_dns_query` plus all response builders, `enforce_udp_limit`, `decode_dns_name`, `has_dns_rebinding_answer`, `extract_response_ttl`, `extract_first_a_record`, `patch_cached_response`, `try_decode_http_chunked_complete`.
- **HTTPS:** `parse_tls_sni`, `ParsedHeaders::parse/serialize`, the CSP helpers (`extract_csp_nonce`, `relax_csp_for_injected_payload`), header hardening, `strip_tracking_params_from_target`, `build_blocked_response`, `extract_host_from_raw_http`, the HTML rewriters, gzip/br bounded decompress, `parse_and_validate_picker_body`, `sanitize_cosmetic_css_for_anti_adblock`.
- **API:** `decode_http_chunked`, `extract_txt_ips`, `image_dimensions`, semver, `parse_https_url`.
- **Filter:** `decode_chunked`, `skip_dns_name`, `parse_filter_content`/`parse_rule_line` and helpers.
- **Proxy:** `decode_chunked_bytes`, `parse_wg_config`, base64, endpoint parsing, nordvpn JSON.
- **CA:** `x509_subject_hash_old`, `parse_der_tlv`.

**Crashes found (unique):**

| Target | Debug (overflow checks) | Release semantics | Reproducer (hex) |
|---|---|---|---|
| `filter::decode_chunked` | `attempt to add with overflow` (filter.rs:1971) | `slice index starts at 18 but ends at 17` (**panics in release too**) | `666666666666666666666666666666660d0a61620d0a` (`ffffffffffffffff\r\nab\r\n`) |
| `proxy::decode_chunked_bytes` | same (proxy.rs:889) | same slice panic | same |
| `api::decode_http_chunked` | same (api.rs:2800) | same slice panic | same |
| `dns::try_decode_http_chunked_complete` | same (dns.rs:2230) | same slice panic | same |
| `https::extract_csp_nonce` → `find_nonce_in_directive` | `end byte index 6 is not a char boundary` (https.rs:2382) | same (not overflow-related) | Header `Content-Security-Policy: script-src 'nonce\xADabc123'`. Full HTTP response repro is in `qa_repro_csp_nonce_char_boundary_panic`. |
| `https::ConnBuf::copy_chunked_to` (repro test, not random) | `attempt to add with overflow` (https.rs:856) | no panic: wraps to 1 → **framing desync**, then "invalid chunk size" | chunked body `ffffffffffffffff\r\nXY\r\n0\r\n\r\n` |

**No crashes** in `parse_dns_query`, `decode_dns_name`, the DNS response walkers, `parse_tls_sni`, `ParsedHeaders::parse`, the HTML rewriters, the DER parser, the WireGuard config parser, `extract_txt_ips` or `image_dimensions`. The DNS and SNI parsers look carefully bounds-checked.

---

## HIGH

### H1. The CSP of essentially every HTML page is weakened by default (`'unsafe-inline'` added, `'strict-dynamic'` and hashes removed) [CONFIRMED]

**Where:** `src/https.rs:2400-2471` (`relax_csp_for_injected_payload`), `src/https.rs:2502-2521` (`relax_directive_unsafe_inline`), called from `proxy_http1` around `src/https.rs:1454`.

**Evidence:**
- The defaults are `https_mitm_enabled`, `anti_adblock_enabled` and `privacy_shield_enabled` all `true` (`config.rs:723-725`). So `has_scripts` is true for every 200 `text/html` GET that goes through the MITM.
- When the response CSP has no nonce, which covers hash-based and host-allowlist CSPs (the common strong configurations), the code:
  - rewrites `script-src` / `script-src-elem` (or `default-src`) to add `'unsafe-inline'`;
  - deletes `'strict-dynamic'` and every `'sha256-/384-/512-'` source.
- Result: any reflected or stored XSS on a CSP-protected site (banks not in the small passthrough list, webmail, GitHub, …) becomes exploitable for the device user. Removing `'strict-dynamic'` also breaks sites that depend on it.

**Fix:**
- The injected scripts are static constants (`ANTI_ADBLOCK_SCRIPTLET`, privacy shield, `ELEMENT_PICKER_SCRIPTLET`; userscript wrappers are deterministic per body). Precompute `sha256-<b64>` for each one, or for the exact bytes injected per response, and **append those hashes** to `script-src` / `script-src-elem` (or to `default-src` if neither exists).
- Never add `'unsafe-inline'`, and never strip `'strict-dynamic'` or the existing hashes. Hash sources work together with `'strict-dynamic'` in CSP3.
- Do the same for `<style>` with `style-src` hashes.
- Keep the nonce path as it is.
- If a hash cannot be computed (for example a dynamic userscript), skip injection on that page rather than downgrading its CSP.

### H2. The element-picker endpoint lets any website, or any script it loads, permanently add cosmetic rules for *any* domain (CSRF, no auth), with unbounded config growth and a full filter reload per request [CONFIRMED by code path; opt-in feature]

**Where:** `src/https.rs:1107-1186` (`/__ihateads_picker__/add` handled in `proxy_http1` for every MITM'd or plain-HTTP host) and `src/https.rs:2569-2592` (`parse_and_validate_picker_body`).

**Evidence:**
- The endpoint is served on **every origin** that goes through the proxy. It requires no token, does not check `Origin`, `Sec-Fetch-Site` or `Content-Type`, and does not require the rule's domain to match the `Host`.
- Any page (or ad iframe) can `fetch('/__ihateads_picker__/add', {method:'POST', body:'{"rule":"bank.com##body"}'})`.
- A cross-site `<form enctype="text/plain">` POST (no CORS preflight) to `https://victim/__ihateads_picker__/add` with body `{"rule":"x.com##.y","a":"="}` also parses as JSON.
- Plain-HTTP pages go through the same handler, so a network attacker injecting into any http:// page can do the same.
- Each new unique rule triggers `cfg.custom_block.push` + `cfg.save()` (sync fsync while holding the config write lock) + `spawn_blocking(load_from_disk)` (full rebuild of every list). There is no cap, so a loop can grow `config.json` without bound and pin the CPU.

**Precondition:** `element_picker_enabled` (default `false`, `config.rs:727`).

**Fix:**
1. Generate a per-boot random secret, embed it in the injected picker script (like the nonce), and require it in a header (`X-IHA-Picker: <secret>`). Reject if it is missing or wrong (constant-time compare).
2. Require `Content-Type: application/json` and `Sec-Fetch-Site: same-origin` when the header is present.
3. Enforce that `dom` equals the request `Host` (or its registrable domain). Never accept a rule for another site.
4. Cap `custom_block` length (for example 2,000) and rate-limit (for example 10 adds per minute).
5. Move `cfg.save()` out of the lock (`spawn_blocking`) and debounce the reload.

---

## MEDIUM

### M1. Chunked decoders panic on an oversized chunk size from network input (panics in release too) [CONFIRMED by fuzzer]

**Where:**
- `src/filter.rs:1971` (`decode_chunked`: filter list downloads)
- `src/proxy.rs:889` (`decode_chunked_bytes`: NordVPN API and others)
- `src/api.rs:2800` (`decode_http_chunked`: GitHub API and update ZIP download)
- `src/dns.rs:2230` (`try_decode_http_chunked_complete`: every DoH response)

**Evidence:**
- Input `ffffffffffffffff\r\nab\r\n`: `i + chunk_len` wraps in release, so the bounds check passes and `&data[i..i+chunk_len]` panics ("slice index starts at 18 but ends at 17").
- It runs inside a tokio task, so with `panic = "unwind"` the task dies rather than the process. The effects:
  - the filter-list result is silently dropped from `UpdateSummary`, because the `JoinError` is ignored at `filter.rs:921`;
  - DoH queries from a misbehaving or compromised resolver or path fail;
  - an update check fails.
- Any future `Mutex` held across one of these calls would be poisoned.

**Fix:** `let end = i.checked_add(chunk_len)?; let end2 = end.checked_add(2)?; if end2 > data.len() { … }`. Also reject size lines longer than 16 hex digits and cap `chunk_len` to the remaining buffer. Better still, use one shared, well-tested chunked decoder.

### M2. MITM streaming `ConnBuf` chunked framing overflows on `chunk_size + 2` (debug panic, release desync) [CONFIRMED by repro test]

**Where:** `src/https.rs:856` (`copy_chunked_to`) and `src/https.rs:924` (`stream_chunked_overflow`).

**Evidence:**
- `usize::from_str_radix("ffffffffffffffff",16)` gives `usize::MAX`, and `+2` wraps to 1.
- In release this copies 1 byte of the body, then parses body bytes as chunk framing. A peer can choose framing that the proxy and the browser interpret differently on a keep-alive connection (response-splitting style desync between what the proxy filters or injects and what the client receives).
- In debug it panics.
- The same unbounded parse exists in `read_chunked_bounded` (`saturating_add` there is OK).

**Fix:** `chunk_size.checked_add(2).ok_or(InvalidData)?`, reject hex strings longer than 16 characters, and treat a missing or invalid trailing `\r\n` after a chunk as a hard error (currently `read_exact_vec(2)` discards it without checking).

### M3. Remote-triggerable panic in the CSP nonce parser (UTF-8 char boundary) [CONFIRMED]

**Where:** `src/https.rs:2382`: `inner[..6].eq_ignore_ascii_case("nonce-")`.

**Evidence:**
- Header bytes `script-src 'nonce\xADabc123'`: `ParsedHeaders::parse` uses `from_utf8_lossy`, which turns `\xAD` into U+FFFD (3 bytes at 5..8), and slicing at 6 panics.
- Any upstream server or CDN (or an injected ad response that is HTML) kills the connection task mid-response.
- Repro: `qa_repro_csp_nonce_char_boundary_panic`.

**Fix:** `inner.get(..6).map_or(false, |p| p.eq_ignore_ascii_case("nonce-"))`, or compare bytes: `inner.as_bytes()[..6].eq_ignore_ascii_case(b"nonce-")` after a length check. Grep for other `&s[..N]` on header-derived strings, for example `download_zip_with_progress`'s `line[9..]` / `line[15..]` (`api.rs:2752-2756`). Those are safe only because the prefix is ASCII-checked first.

### M4. The WebUI token is handed out fail-open, and the API never validates `Host` (DNS-rebinding path to full API control) [SUSPECTED]

**Where:** `src/api.rs:1045-1063` (`peer_may_receive_token`), `src/api.rs:799-805`, and `handle_connection` (no `Host` check).

**Evidence:**
- `GET /` injects `window.__WEBUI_TOKEN` when the UID lookup returns `None` (`api.rs:1053`) or when `packages.list` is unreadable (`trusted.is_empty()`, `api.rs:1061`).
- `Host` is never checked. A browser page at `attacker.example` rebinding to `127.0.0.1:<api_port>` reaches the API. This is possible when the browser uses its own DoH, which bypasses the daemon's port-53 rebinding protection.
- On any device where either fail-open branch triggers, that page reads `/` same-origin, gets the token, and can then:
  - `POST /api/config` (disable filtering, change upstream DNS or the proxy to the attacker);
  - `POST /api/update/apply`;
  - toggle the firewall.

**Fix:**
- Reject any request whose `Host` is not exactly `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>`. Allow `mui.kernelsu.org` only if KSU's WebView really sends it.
- Fail **closed** in `peer_may_receive_token`: the module Action already passes `?t=`.
- Compare tokens in constant time (`api.rs:208`, `api.rs:801`).

### M5. Remote userscripts and filter lists: `https://` is enforced only on the first URL, and redirects to `http://` are followed [CONFIRMED by code path; exploit needs an origin or CDN redirect to http]

**Where:** `src/filter.rs:1888-1896` (`fetch_url` redirect handling); used by `userscripts.rs:285-296` (the https check is on `source_url` only) and `filter.rs:869`.

**Evidence:**
- `loc.starts_with("http://")` is accepted, so a downgrade at any hop lets a network attacker substitute:
  - userscript JavaScript, which is then injected into every matching MITM'd page, including "all sites" scripts;
  - filter-list content, such as `@@` allow rules or blocks on essential domains.

**Fix:** In `fetch_url`, refuse an `https`→`http` redirect (error out) when the original URL was https. Ideally pin userscripts by SHA-256 when the user enables them.

### M6. Unbounded memory: HTTP body reads and gzip decode of downloads, and APK icon ZIP entries [CONFIRMED by code; SUSPECTED exploitability]

**Where:**
- `filter.rs:1839/1851` (`read_to_end` with no cap) and `filter.rs:1912-1914` (`GzDecoder::read_to_end` with no cap: gzip bomb from a list host).
- `api.rs:2460`, `api.rs:2715` (update ZIP fully buffered in RAM with no size cap).
- `api.rs:2158-2165` (`read_zip_entry`): `vec![0u8; comp_size]` and `Vec::with_capacity(uncomp_size)` take sizes straight from an installed APK's central directory, with no check against `file_len`, plus an uncapped `DeflateDecoder::read_to_end`. A 4 GiB allocation **aborts the process** (OOM is not a catchable panic). This is triggered by the WebUI icon fetch for a malicious app; whether Android's installer lets such an APK through is unverified.

**Fix:**
- Read with `take(MAX)`: for example 32 MiB for lists, 64 MiB for the update ZIP, 2 MiB for icons.
- Wrap decoders in `.take(MAX+1)` and fail if the limit is exceeded.
- In `read_zip_entry`, require `local_off + 30 + name + extra + comp_size <= file_len` and `uncomp_size <= 2 MiB` before allocating.

### M7. Blocking file I/O and sync `fsync` inside async tasks, plus unbounded per-packet task spawning in DNS [CONFIRMED by code]

**Where:**
- `dns.rs:2575-2582` and `dns.rs:2960-2963`: every UDP packet spawns a task with no limit, and each task synchronously reads the whole of `/proc/net/udp` and `/proc/net/udp6` (`lookup_local_udp_uid`, `dns.rs:2547`).
- `https.rs` calls `lookup_local_tcp_uid` (sync `/proc/net/tcp*` read) on every connection.
- `api.rs:1023` reads `packages.list` synchronously on each `GET /`.
- `Config::save()` (sync write + `sync_all`) runs while holding the tokio `RwLock` write guard (`api.rs:314` etc., `https.rs:1154`). Every DNS query's `config.read().await` stalls behind it.

**Impact:** a local app (or a burst of queries) flooding UDP 53 creates unbounded tasks, each doing O(sockets) blocking reads, which starves runtime workers. Filtering latency spikes and memory grows.

**Fix:**
- Bound concurrency with a `Semaphore` (for example 512 in-flight queries; drop or SERVFAIL beyond that).
- Do the UID lookup only when it is needed (stats or per-app rules), and cache `/proc` parsing for about 1 s. Better, use `NETLINK_SOCK_DIAG` for the single socket.
- Serialize the config to a `String` under the lock, drop the lock, then write in `spawn_blocking`.

### M8. IPv6 DNS listener binds `[::]` and relies entirely on iptables for exposure control [SUSPECTED; defence in depth]

**Where:** `dns.rs:2716` (UDP) and `dns.rs:2768` (TCP) bind `Ipv6Addr::UNSPECIFIED`. The v1.0.97 fix only added an `ip6tables INPUT` drop chain (`module/scripts/iptables.sh:15, 310-331`).

**Evidence:** if `iptables.sh` fails, is not yet applied at boot, or is torn down (`enabled=false`, the shutdown path at `main.rs:497`, or a ROM without ip6tables filter support), the daemon is again an open recursive resolver on every IPv6 interface (hotspot, Wi-Fi). It is also an amplification source.

**Fix:** In `run_udp_tproxy_v6_loop` / `run_tcp_loop` (v6), drop packets whose source is not loopback or link-local and whose `orig_dst` is absent (that is, not TPROXY'd from local OUTPUT). Or check `src_addr` against the device's own addresses.

---

## LOW

- **L1. Lossy header rewriting [CONFIRMED].** `ParsedHeaders::parse` (`https.rs:936-937`) uses `from_utf8_lossy`, and `serialize` writes back U+FFFD. Any non-UTF-8 byte in a request or response header (Latin-1 `Set-Cookie`, `Content-Disposition` filename) gets corrupted. Repro: `qa_repro_headers_lossy_rewrite`. **Fix:** keep headers as `Vec<u8>` pairs; parse names as ASCII and leave values as raw bytes.
- **L2. HTTP framing ambiguity.** Requests with both `Transfer-Encoding` and `Content-Length`, duplicate CL, or `CL: "5, 5"` are forwarded as they are, and `content_length()` takes the first value. `is_chunked()` uses `.contains("chunked")`. Values containing a bare `\n` stay in one header line and are re-emitted. **Fix:**
  - reject requests with both TE and CL, or with conflicting CLs;
  - require the final TE coding to be exactly `chunked`;
  - reject bare CR or LF in values (400).
- **L3. Filtering keys on `Host`, not SNI.** `proxy_http1` filters on `Host` while the upstream TLS session is bound to the SNI, so domain fronting (SNI = allowed, Host = blocked) bypasses URL rules. **Fix:** when `Host` and SNI differ in registrable domain, check both, or block.
- **L4. Sites can opt themselves out of filtering.** Any server returning 403/429 with `cf-mitigated: challenge` adds itself to auto-passthrough for 30 minutes (`https.rs:1347-1350`), escaping cosmetic and script filtering. Probably by design; consider requiring the actual Cloudflare/Vercel challenge body markers as well.
- **L5. CA key handling.**
  - `ca.key` and `config.json` (which holds WireGuard private keys and proxy credentials) are created with the default umask. The key is only chmodded to 0600 afterwards (`ca.rs:132-140`, ignoring errors), and existing perms are never re-checked on load. `config.rs:966` writes the tmp file with `File::create` (umask).
  - This is mitigated by `/data/adb` being 0700, but use `OpenOptions::mode(0o600)` for both.
  - The CA is unconstrained, valid for 10 years, and `BasicConstraints::Unconstrained`. Consider `pathlen:0`.
- **L6. WebUI token handling.** The token falls back to a nanosecond timestamp if `/dev/urandom` is unreadable (`config.rs:805-818`), and is accepted via `?t=` (URL bar, history, logs). **Fix:** fail hard instead of the time fallback, and prefer the header.
- **L7. Option injection into `pm`.** `/api/app-icon?pkg=-x` passes a leading `-` to `pm path` (`api.rs:733-736`, `1950`). **Fix:** reject a leading `-`.
- **L8. Rebinding-protection gaps.** `is_private_or_non_global_v4` / `_v6` (`dns.rs:529-559`) miss 100.64.0.0/10 (CGNAT), 198.18.0.0/15, NAT64 64:ff9b::/96, and IPv4-compatible or 6to4-embedded private addresses. **Fix:** extend the checks.
- **L9. Poisoned-mutex handling.** `if let Ok(guard) = mutex.lock()` throughout `dns.rs` (cache, inflight) means one poisoning panic silently disables the DNS cache or singleflight for the life of the process. **Fix:** use `lock().unwrap_or_else(|e| e.into_inner())`, as `api.rs` already does.
- **L10. No connection limits** on the API listener (`api.rs:93-101`; each connection can buffer up to 256 KiB for 15 s), the DNS TCP listener, or the HTTPS proxy accept loop. **Fix:** a semaphore per listener.
- **L11. Unsigned self-update.** The update ZIP is installed as root after only a TLS/webpki check against GitHub's CDN, with no signature or hash pinning (`api.rs:2551-2645`). A repo, token or release compromise means root on every device that clicks Update. **Fix:** sign releases (minisign or ed25519) and verify against a public key embedded in the binary before `--install-module`.

---

## Areas reviewed with nothing significant found

- **DNS packet parsing** (`parse_dns_query`, `decode_dns_name`, `skip_dns_name`, EDNS scan, TTL extraction and patching): correct bounds checks, a pointer-loop guard and a 255-octet cap.
- **TLS SNI parser:** every length is clamped to the record or body end.
- **Upstream TLS:** verification is on, including the SNI-spoof verifier, which validates against the real host.
- **Static file serving:** path traversal is blocked by `Component::Normal`.
- **Shell and command calls:** iptables, ip and wireguard calls use fixed argv with no interpolation of config strings. `su -c` is only used with a daemon-owned path.
- **Bounded structures:** stats rings and maps, the CA leaf LRU and the auto-passthrough map are all bounded.

## Files

- Report: `/workspace/projects/07b4d00c-3e20-428b-8b20-290512d47769/work/qa-tester1-report.md`
- Harness: `/workspace/projects/07b4d00c-3e20-428b-8b20-290512d47769/work/t1/qa/*.rs`, plus the hooks appended to `t1/src/{dns,https,api,filter,proxy,ca}.rs` (uncommitted, t1 only).
- Fuzz logs: `/tmp/qa_fuzz.txt` (debug) and `/tmp/qa_fuzz_nooc.txt` (release overflow semantics).
- Build dirs: `/workspace/target-t1`, `/workspace/target-t1-nooc`.

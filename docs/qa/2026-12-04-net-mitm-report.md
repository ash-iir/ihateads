# IHateAds: HTTPS MITM / transparent proxy, network & performance audit (2026-12-04)

Scope: `src/https.rs`, `src/ca.rs`, the per-request parts of `src/filter.rs`, and the `module/scripts/iptables.sh` redirect rules that matter here. Audited at HEAD `51f6c79` (feat/collapse-empty-ads, v1.0.98-canary.3), in worktree `work/net-mitm`. Line numbers refer to that commit.
I left out what tester 1 already reported (CSP `'unsafe-inline'`, the unauthenticated picker endpoint, and fuzz panics in the chunked/nonce parsers).

## How I tested

- **Harness:** `src/net_mitm_bench.rs`, hooked in at the end of `https.rs` with `#[cfg(test)] mod net_mitm_bench`. All its tests are `#[ignore]`.
  - It drives the real `proxy_http1()` between in-memory duplex "browser" and "server" streams, using tokio paused time for the 30 s+ cases.
  - It also benchmarks the real filter, built from the **default-enabled lists** downloaded fresh into `/tmp/iha_data/lists`: 309,580 domain rules, **3,391 URL rules**, and 100,281 cosmetic rules.
- **Dev dependency:** Cargo.toml gains `tokio` `test-util`, which paused time needs.
- **Run with:**
  `IHATEADS_DATA_DIR=/tmp/iha_data cargo test --release net_mitm_bench -- --ignored --nocapture --test-threads=1`
- **Patch:** `docs/qa/2026-12-04-net-mitm-qa.patch` holds the module hook, the dev-dep and the fixes for F4 and F5. With it applied, all 35 existing `https::` tests pass.
- **Timings:** these come from an x86-64 sandbox core. Expect a phone core to be about 2–4× slower, and much slower on little cores. No device was available.

## Ranked findings

| # | Sev | Finding | Effect |
|---|-----|---------|--------|
| F1 | **High** | HTTP/2 disabled on both legs (and QUIC is rejected) | 6 connections per host, head-of-line blocking, a double handshake per connection |
| F2 | **High** | Every `text/html` 200 GET is fully buffered (up to 4 MiB) before the first byte | TTFB = full download; streamed pages lose early flush; 5–6× memory |
| F3 | **High** | One 30 s `IO_TIMEOUT` covers waiting for response headers and body idle | Long-poll, SSE and slow backends get cut at 30 s |
| F4 | **High** | HTML pipeline CPU: naive case-insensitive search, 4 redundant full-document scans, `opt-level="z"`, all on async workers | 180 ms per 1.5 MiB page (x86), which blocks the worker that also serves DNS |
| F5 | **Med-High** | `strip_matching_script_tags` is O(n²) when a `<script` has no `</script` after it | **44 s** of CPU for one 2 MiB page (opt-3, x86); the page hangs |
| F6 | **High (conditional)** | Happy Eyeballs is defeated: REDIRECT makes the browser's own fallback moot, and the proxy waits 1.5 s on IPv6 first | With broken IPv6, every connection stalls ≥1.5 s (10 s without SNI) |
| F7 | **Medium** | Tunnels have no idle timeout and no TCP keepalive | A task and 2 fds leak forever when the upstream dies silently (network switch) |
| F8 | **Medium** | Upstream keep-alive close is not propagated to the browser | The next request on that socket gets an empty reply; the dead pair is held for 30 s |
| F9 | **Medium** | Per-request filter CPU: linear scan of 3,391 URL substrings; cosmetic CSS rebuilt for every GET | ~190 µs + 47 µs per request (x86), and again per `<script src>` |
| F10 | **Med-Low** | TLS server session cache: 256 entries for each of 512 per-host configs, no tickets; spoof config built per connection | Memory creep; no resumption on spoofed hosts |
| F11 | **Low-Med** | `/proc/net/tcp*` UID lookup is blocking and runs up to 2× per connection | O(all sockets) syscall work on async workers |
| F12 | **Low** | Small correctness issues: `Expect: 100-continue` deadlock; 2 KiB ClientHello peek; lossy header bytes; picker kills 304s and bfcache | See below |

---

### F1 — HTTP/2 is off on both legs (High)

- **Where:** `src/ca.rs:225` sets `server_cfg.alpn_protocols = vec![b"http/1.1"]`. `src/https.rs:159` and `:237` do the same for upstream. `module/scripts/iptables.sh:473,519` REJECTs UDP/443 for browser UIDs, so HTTP/3 is gone too.
- **Effect:**
  - Chrome falls back to HTTP/1.1, which allows at most 6 sockets per host and serves one request per socket at a time.
  - Image- or script-heavy pages (news sites, shops, YouTube's mobile web) queue requests behind each other.
  - Every new socket costs a TLS handshake to the proxy **plus** a fresh upstream TCP and TLS handshake, since connections are paired 1:1 and never pooled.
  - h2 coalescing (one connection for `www.` + `static.` on a shared cert) is lost too.
  - On cellular, this is probably the single largest "pages feel slow" factor.
- **Evidence:** the code above. There is no h2 code path. `handle_https_mitm` pipes anything that isn't HTTP/1 straight through, but with ALPN pinned to http/1.1 that never happens.
- **Fix:**
  - **Short term (cheap, big win):** stop MITMing hosts that never need HTML injection or URL blocking, so they keep native h2 or h3. These are static, image, font and API CDNs (`*.gstatic.com`, `fonts.googleapis.com`, `i.ytimg.com`, `*.fbcdn.net`, `pbs.twimg.com`, `*.akamaized.net`, `cdnjs.cloudflare.com`, …).
    - Domain-level blocking already happens in DNS. URL-pattern rules for those hosts are rare and could be checked with `filter.has_url_rules_for(host)`.
    - Add them to `DIRECT_PASSTHROUGH_DOMAINS`, or compute this dynamically: passthrough when `!filter.has_url_rules_for(sni) && !is_document_host(sni)`.
  - **Proper fix:** terminate h2 on the client side and speak h2 upstream with a pool, for example using `hyper` 1.x:

```rust
// ca.rs
server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
// https.rs build_upstream_tls_config
cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
// handle_https_mitm, after accept:
match client_tls_stream.get_ref().1.alpn_protocol() {
    Some(b"h2") => hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(client_tls_stream), service_fn(move |req| filter_and_forward(req, pool.clone())))
        .await,
    _ => proxy_http1(...).await,
}
// filter_and_forward: same block/inject logic, body = streaming injector (see F2),
// upstream via a per-(host,port) hyper client pool (http2 when upstream ALPN says h2).
```

### F2 — Whole-document buffering before the first byte (High)

- **Where:** `src/https.rs:1411-1428` (`can_inject`) and `:1431-1434`, which read the whole body with `read_chunked_bounded` or `read_exact_vec`. Nothing goes to the browser until the body is complete, decompressed and rewritten.
- **Scope:** `can_inject` does **not** check `wants_html` or `Sec-Fetch-Dest`. Anti-adblock and Privacy Shield are on by default, so **every** `text/html` 200 GET is buffered. That includes `fetch()` and XHR HTML fragments (Turbo, htmx, pjax, infinite scroll), iframes and ad frames.
- **Effect:**
  - Servers that flush `<head>` early (Google Search, Amazon, most big news sites, React/Next streaming SSR) lose that benefit. The browser cannot discover CSS, JS or preloads until the last byte arrives.
  - A slow backend's TTFB becomes its full time-to-last-byte.
  - Chunked bodies over 4 MiB are still held until 4 MiB has arrived.
  - **Memory:** `raw_body`, `plain_body`, the first `pre_stripped`, the shadowed second `pre_stripped`, `injected`, and transient `current` copies inside `inject_html_payload` are all alive at once. That is about 5–6× the document size, so ~20–24 MiB for one 4 MiB page, multiplied by parallel tabs and iframes.
- **Evidence:** `ttfb_html_buffering`. The server flushes `<head>` immediately and the rest 1.5 s later:
  ```
  Accept: text/html,...  resp text/html   first byte after 1.512 s
  Accept: */*            resp text/html   first byte after 1.503 s   <- fetch() of HTML also buffered
  Accept: */*            resp text/plain  first byte after 290 µs
  ```
- **Fix:**
  1. **Gate injection to documents now (one line):**
     ```rust
     let is_doc = matches!(req.get("sec-fetch-dest"), Some("document") | Some("iframe") | None) && wants_html;
     let can_inject = is_doc && !no_body && ... ;
     ```
  2. **Stream the injector:** buffer only until the `<head ...>` end (cap 64 KiB), write the headers with `Transfer-Encoding: chunked` (and no Content-Length), emit the head prefix plus scriptlets, then pass the remaining chunks through. Use a small carry-over window (`max(needle) - 1` bytes) for the `</head>` style insert and the `</body>` userscript insert, and for `<script src=` stripping, which can work per complete tag with a carry buffer.
  3. **Decompress streamingly:** `flate2::write::GzDecoder<Vec<u8>>` and `brotli_decompressor::DecompressorWriter` fed chunk by chunk. Keep sending identity to the browser; over loopback that is fine.
  4. If streaming is too big a change for now, at least drop `plain_body` and the first `pre_stripped` before the next step (`drop(x)` or rebinding inside blocks) to cut peak memory roughly in half.

### F3 — 30 s `IO_TIMEOUT` kills long-poll, SSE and slow responses (High)

- **Where:** `IO_TIMEOUT` (`src/https.rs:21`) wraps every `read` in `fill_more` (`:718`) and `copy_exact_to` (`:816`). That covers the wait for **upstream response headers** (`:1335`) and every idle gap in chunked or SSE bodies (`copy_chunked_to` → `read_line` → `fill_more`).
- **Effect:**
  - Any request whose server takes more than 30 s to answer gets its connection closed with no response. Examples: long-polls from chat or notification channels, Google WebChannel, Facebook/Messenger pull, comment and live-blog feeds, report or export generation, AI answers that "think" before streaming.
  - Any SSE or chunked stream that is quiet for 30 s (heartbeats every 30–60 s are common) is cut in the middle.
- **Evidence:** both tests use paused time.
  ```
  [longpoll] browser got 0 bytes after 30s; proxy result: TimedOut "read timeout"
  [sse]      stream closed after 30s, 92 bytes; proxy: TimedOut "read timeout"
  ```
- **Fix:** split the timeouts and rely on TCP keepalive (F7) for dead peers.
  ```rust
  const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);      // waiting for next request
  const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(300); // TTFB (long-poll)
  const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);       // SSE / chunked gaps
  // ConnBuf::fill_more_with(timeout) and copy_*_to(.., timeout); pass the right one per call site.
  ```
  When the response is `text/event-stream`, use no body idle timeout at all; keepalive detects dead peers.

### F4 — HTML pipeline CPU and build profile (High)

- **Where:**
  - `contains_ascii_ci`, `find_ascii_ci` and `find_ascii_case_insensitive` (`:2663`, `:2672`, `:3157`) compare `windows(n)` byte by byte.
  - `is_cloudflare_challenge_html` (3 needles over the whole document) runs **4 times per page**: `:1456`, `:2793` (strip), `:2900` (collapse), `:2930` (inject).
  - `Cargo.toml` sets `opt-level = "z"` for the whole crate graph, including flate2/miniz, brotli and rustls record processing.
  - All of this runs inline on a tokio worker (`main.rs:67`, default multi-thread runtime) shared with the DNS server.
- **Effect:**
  - A 1.5 MiB news page costs ~180 ms of CPU on an x86 core, roughly 0.4–0.7 s on a phone big core.
  - While it runs, that worker can't poll anything else: DNS replies, other tabs' sockets, and the task in its non-stealable LIFO slot.
  - Battery drain and jank on big pages.
- **Evidence:** `bench_html_injection_pipeline` (gzip-6 input, the real default filter lists, defaults: collapse + anti-adblock + privacy shield + cosmetic CSS):

  | page | opt-z (as shipped) | opt-3 | opt-z + QA patch |
  |---|---|---|---|
  | 300 KiB | 42.8 ms | 15.0 ms | 20.8 ms |
  | 1.5 MiB | **182 ms** (cf-scan 37.6, strip 59.7, collapse 38.3, inject 43.8) | 43.8 ms | **56 ms** |
  | 3.8 MiB | **443 ms** | 98.8 ms | **108 ms** |

- **Fix:**
  1. **Applied in the QA patch:** a first-byte skip search. It covers `find_ascii_ci`, `contains_ascii_ci` and `find_ascii_case_insensitive`:
     ```rust
     fn find_ascii_ci(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
         if n.is_empty() || h.len() < from + n.len() { return None; }
         let (lo, up, rest, last) = (n[0].to_ascii_lowercase(), n[0].to_ascii_uppercase(), &n[1..], h.len() - n.len());
         let mut i = from;
         while i <= last {
             i += h[i..=last].iter().position(|&b| b == lo || b == up)?;
             if h[i + 1..i + n.len()].eq_ignore_ascii_case(rest) { return Some(i); }
             i += 1;
         }
         None
     }
     ```
  2. Compute `is_cf_challenge` once in `proxy_http1` and pass it as a parameter. Remove the repeated calls inside `strip_blocked_external_scripts`, `inject_collapse_scriptlet` and `inject_html_payload`.
  3. Run decompress + strip + inject in `tokio::task::spawn_blocking`, or `block_in_place`.
  4. Use a profile override so the hot code isn't size-optimised. The binary grows a little; the CPU cost drops about 4×.
     ```toml
     [profile.release]
     opt-level = 3        # or keep "z" and add:
     [profile.release.package."*"]
     opt-level = 3
     ```
  5. Do the strip, collapse, inject and userscript inserts in **one pass**, building one output `Vec`, instead of up to 7 full-document copies.

### F5 — Quadratic `<script>` scan (Medium-High; page hang plus worker stall)

- **Where:** `strip_matching_script_tags`, `src/https.rs:2726-2729`. When no `</script` follows a `<script` tag, it does `i = tag_end + 1; continue`. Every later `<script` occurrence then re-scans to the end of the document.
- **Trigger:** a document where a `<script` has no `</script` anywhere after it. Examples: a page truncated by the server, JS or JSON payloads that mention `<script` after the last real script element, or a hostile page.
- **Effect:** the HTML response is buffered (F2), so the tab sits blank while one worker thread burns CPU. Other connections on that worker, and DNS, stall too.
- **Evidence:** `bench_unclosed_script_quadratic`, 2 MiB: **44.2 s** (opt-3, x86) before the fix, **14.5 ms** after it.
- **Fix (in the QA patch):** if no `</script` exists after this point, none can exist after any later point.
  ```rust
  let Some(close_start) = find_ascii_ci(html, b"</script", tag_end + 1) else { break; };
  ```

### F6 — Happy Eyeballs is defeated; broken IPv6 means a ≥1.5 s stall per connection (High when IPv6 is broken)

- **Where:** `connect_with_happy_eyeballs`, `src/https.rs:498-569`. The no-SNI path is `:477`. The IPv6 redirect is in `iptables.sh:496-497`.
- **Why:** ip6tables REDIRECTs browser TCP/443 to the local proxy, so the browser's IPv6 connect **always succeeds instantly**. Chrome's own 300 ms IPv4 fallback never fires.
- **What the proxy does instead:**
  - It waits **1500 ms** on the original IPv6 address, and only then **starts** a `getaddrinfo` lookup (up to 2 s) to find alternatives.
  - It keeps no memory that IPv6 is broken, so the next connection pays the delay again.
  - Without SNI (or when the host is an IP), it is a plain `connect(dst)` with the 10 s `HANDSHAKE_TIMEOUT`.
- **Effect:** on networks with half-working IPv6 (some carriers and hotel or office Wi-Fi), every new HTTPS connection takes 1.5–3.5 s before the TLS handshake starts. Combined with F1's 6 connections per host, page loads become very slow.
- **Fix (RFC 8305 style):** start the lookup right away, stagger by 250 ms, prefer the other address family, and remember failures.
  ```rust
  static V6_BROKEN_UNTIL: AtomicU64 = AtomicU64::new(0);
  let lookup = tokio::spawn(lookup_host((host.to_owned(), dst.port())));   // start immediately
  let first_delay = if dst.is_ipv6() && v6_marked_broken() { Duration::ZERO } else { Duration::from_millis(250) };
  // race: orig dst now; after first_delay the first alt of the *other* family; then +250 ms each.
  // on orig v6 timeout/ENETUNREACH while a v4 alt wins -> V6_BROKEN_UNTIL = now + 10 min
  ```
  For the no-SNI branch, use a 3 s connect timeout instead of 10 s.

### F7 — Tunnels never time out; no TCP keepalive → task and fd leaks (Medium)

- **Where:** `copy_bidirectional_with_sizes` at `:382` (SNI proxy), `:430` (passthrough), `:655` (non-HTTP after TLS) and `:1381` (WebSocket/101), plus `tokio::io::copy` for close-delimited bodies at `:1568`. No socket gets `SO_KEEPALIVE`.
- **Effect:**
  - When Android switches Wi-Fi ↔ cellular, or a NAT entry expires, upstream sockets die without a FIN or RST.
  - `copy_bidirectional` waits for **both** directions to finish. After the browser closes its side, the task still waits on the dead upstream read **forever**, holding the task, the client fd and the upstream fd.
  - Passthrough is the path for banking, captcha, video CDNs and every non-browser-allowlisted UID, so this adds up over days. It is consistent with the elevated fd count seen on a test phone.
  - There is no `RLIMIT_NOFILE` raise either. Once EMFILE hits, `accept_loop` spins on errors with a 50 ms sleep, and the proxy stops accepting.
- **Evidence:** `websocket_tunnel_never_reaped`: `proxy task still alive 6h (virtual) after browser closed: true`.
- **Fix:**
  ```rust
  fn set_keepalive(s: &TcpStream) {
      let fd = s.as_raw_fd();
      unsafe {
          let on: libc::c_int = 1; let idle: libc::c_int = 60; let intvl: libc::c_int = 15; let cnt: libc::c_int = 4;
          libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &on as *const _ as _, 4);
          libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &idle as *const _ as _, 4);
          libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &intvl as *const _ as _, 4);
          libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, &cnt as *const _ as _, 4);
      }
  }
  // call in connect_upstream_tcp() and on the SNI-proxy upstream.
  // Wrap every tunnel: once one direction hits EOF, give the other direction at most 30 s,
  // and enforce an overall idle timeout (e.g. 10 min without bytes either way) for passthrough.
  ```

### F8 — Upstream keep-alive close is not propagated (Medium)

- **Where:** the `proxy_http1` loop, `src/https.rs:1008-1011`. Between requests it waits only on `client.read_headers()`.
- **Effect:**
  - When the origin closes its idle keep-alive (Apache defaults to 5 s, many CDNs to 5–20 s), the proxy doesn't notice. It keeps the browser socket open for up to 30 s.
  - The browser reuses that socket. The proxy writes the request to the dead upstream and then `return`s with nothing sent back. The browser sees an empty reply or reset.
  - Chrome silently retries on a reused socket, which costs an extra round trip plus two new handshakes. Clients that don't retry non-idempotent requests surface an error.
  - The client already sent a POST body, which gets consumed and dropped.
- **Evidence:** `upstream_keepalive_close_race`:
  `browser conn still open after upstream FIN: true; second request got 0 bytes (""); proxy: BrokenPipe`.
- **Fix:**
  ```rust
  // sketch, at top of loop before read_headers():
  if client.buf.is_empty() {
      let mut probe = [0u8; 1];
      tokio::select! {
          r = client.fill_more() => { if r? == 0 { return Ok(()); } } // request bytes arrived -> continue to read_headers
          _ = upstream.inner.read(&mut probe) => { return Ok(()); }   // upstream EOF/garbage while idle -> close client cleanly
      }
  }
  ```
  `ConnBuf::fill_more` can be raced directly in the `select!` (it is cancel-safe because it appends only after `read` returns). Alternatively, if a request fails before any response byte arrives, reconnect upstream once and replay the buffered request headers.

### F9 — Per-request filter CPU (Medium)

- **Where:**
  - `filter.rs:674-684` and `:749-758`: `url.to_ascii_lowercase()` followed by a linear `contains` over **all 3,391** URL patterns from the default lists, on every non-blocked request. `strip_blocked_external_scripts` (`https.rs:2788`) calls it again for every `<script src>` in each page.
  - `https.rs:1267`: `filter.cosmetic_css(&domain)` runs on **every** non-range GET (images, JS, XHR). Each call builds two HashSets and a ~7 KiB string, which is then discarded unless the response is HTML.
- **Evidence:** `bench_filter_per_request_cost` with the real default lists:
  - `check_https_url` takes **131–194 µs per request**.
  - `cosmetic_css` takes **47 µs per call** and produces 7,190 bytes per call.
  - A 150-request page wastes about 35 ms of x86 CPU (≈100 ms on a phone), plus about 13 ms per page for 70 script tags.
- **Fix:**
  - Compute cosmetic CSS only once `should_inject_html && is_html` is known, i.e. move it into the `can_inject` branch. Cache it per domain in an LRU keyed by the filter generation.
  - Index URL patterns: patterns from `||host/path` go into a `HashMap<host, Vec<path>>` looked up via the domain ancestors. Remaining generic patterns go into a single `aho_corasick::AhoCorasick` built in `load_from_disk`, giving one pass per URL with no `to_ascii_lowercase` allocation (`ascii_case_insensitive(true)`).

### F10 — TLS session state and handshake costs (Medium-Low)

- **Where:** `ca.rs:206-233`. Each host gets its own `ServerConfig`, up to 512 of them. rustls 0.23.46 defaults each one to `ServerSessionMemoryCache::new(256)` + `NeverProducesTickets` + `send_tls13_tickets: 2` (`rustls/src/server/builder.rs:113-123`). Every TLS 1.3 handshake stores 2 stateful sessions in that host's cache.
- **Effect:**
  - Worst case is 512 × 256 sessions held in memory. The upper bound is in the tens of MB; I estimated this and did not measure it.
  - Separately, `build_spoof_upstream_tls_config` (`https.rs:228`) builds a new `ClientConfig` per connection with **no resumption store**, so spoofed hosts always get a full upstream handshake.
  - On a cache miss, six parallel connections to a new host each generate and sign their own leaf certificate (thundering herd). It is minor with P-256.
- **Fix:**
  ```rust
  static SESSIONS: OnceLock<Arc<dyn rustls::server::StoresServerSessions>> = ...; // ServerSessionMemoryCache::new(2048)
  server_cfg.session_storage = SESSIONS.clone();
  // or stateless: server_cfg.ticketer = rustls::crypto::ring::Ticketer::new()?; (one shared Arc)
  // spoof: cache Arc<ClientConfig> per (spoof_sni, real_host) and set
  cfg.resumption = Resumption::in_memory_sessions(256);
  ```
  For the herd, keep a per-host `OnceCell` or an in-flight map in the cert cache.

### F11 — Blocking `/proc/net/tcp*` UID lookup, duplicated (Low-Med)

- **Where:**
  - `https.rs:329` does the lookup **inside** `config.read()`.
  - `:366` does it again.
  - `:582` in `handle_https_mitm` repeats it **unconditionally**, even though `handle_client` may already have the answer.
  - `:680` does it for plain HTTP.
  - `lookup_local_tcp_uid` (`:2312`) does `read_to_string` on the whole `/proc/net/tcp{,6}`, which is O(every socket on the device) of kernel formatting, synchronously on an async worker.
- **Effect:** with hundreds of sockets this is a few hundred µs to ms of syscall and kernel time per new connection. I estimated this and did not measure it on a device. It is paid 1–3× per connection.
- **Fix:** look up once in `handle_client` and pass `client_uid` into `handle_https_mitm` and `handle_plain_http`. Do it outside the config lock, inside `spawn_blocking`. Better still, use a `NETLINK_SOCK_DIAG` exact-tuple query, which is O(1).

### F12 — Smaller correctness issues (Low)

- **a. `Expect: 100-continue` deadlock (`:1326-1330`).**
  - The proxy waits for the request body before reading the upstream's `100 Continue`, and the client waits for the 100. Both sit until the 30 s timeout.
  - Evidence: `expect_100_continue_stall`: `browser got "" after 30s`.
  - Fix: if the request has `Expect: 100-continue`, send headers, read one interim response first (or answer `100 Continue` locally), then copy the body.
- **b. 2 KiB ClientHello peek (`:314`).**
  - Chrome and Firefox ClientHellos with the X25519MLKEM768 key share (1,216 B) plus GREASE ECH and PSK run to ~1.8–2.1 KB, and Chrome **randomizes extension order**.
  - If SNI lands past byte 2048, `parse_tls_sni` returns `None`. The proxy then mints a cert for the **IP**, and the user sees an intermittent `ERR_CERT_COMMON_NAME_INVALID`.
  - Fix: `peek` into 16 KiB, and loop (within the 5 s budget) until `5 + record_len` bytes are available.
- **c. Lossy header handling (`ParsedHeaders::parse`, `:936`).**
  - `from_utf8_lossy` + `trim` rewrites any non-UTF-8 header bytes, such as Latin-1 `Content-Disposition` filenames or legacy `Set-Cookie` values, to U+FFFD.
  - Fix: keep header values as `Vec<u8>`.
- **d. Element picker (opt-in, `:1312-1317`, `:1501-1508`).**
  - It strips `If-None-Match` / `If-Modified-Since` and forces `Cache-Control: no-store` on **all** HTML. That rules out 304 revalidation and puts every page out of the back/forward cache, so back navigation does a full reload.
  - Fix: only inject the picker; let the `?v=` cache-busting handle staleness. If revalidation must go, drop validators only for the first navigation after the picker is enabled.

## Checked and looked fine

- HEAD, 204, 304 and 1xx are treated as no-body.
- Range and media requests skip injection.
- `Content-Length` is recomputed after injection, and `Content-Encoding` / `Transfer-Encoding` are dropped.
- The undecompressable path forwards the raw body with a correct `Content-Length`.
- The chunked-overflow fallback is seamless (existing test).
- 101 upgrades forward bytes that were already buffered.
- Upstream client TLS resumption is shared (1,024 sessions).
- Leaf keys are ECDSA P-256 (fast) and cached in a 512-entry LRU.
- The client TLS handshake and the upstream connection run concurrently.

## Files

- `docs/qa/2026-12-04-net-mitm-report.md` (this report)
- `docs/qa/2026-12-04-net-mitm-qa.patch`: `git diff` of the worktree, containing the F4 and F5 fixes, the bench module hook and the `tokio` `test-util` dev-dep.
- `src/net_mitm_bench.rs` (the harness; committed with the fixes)
- Benchmark filter data: `/tmp/iha_data/lists/*`, the default-enabled lists fetched 2026-12-04. This is not in the repo; regenerate by downloading each enabled `FilterList.url` to `lists/<sanitize_filename(name)>`.

---

## Fix status (branch `fix/mitm-audit`)

Measured with the same harness on the same kind of x86-64 sandbox core, release build (`opt-level = "z"` as shipped), default lists.

| # | Status | Before | After |
|---|--------|--------|-------|
| F5 | Fixed (QA patch) | unclosed-`<script>` strip, 2 MiB: **159 s** | **8.8 ms** |
| F4 | Fixed: first-byte-skip search (QA patch), one Cloudflare scan per page, rewrite on the blocking pool (bounded to 4 at once) for bodies > 64 KiB, intermediate buffers dropped between steps | pipeline 300 KiB / 1.5 MiB / 3.8 MiB: 43.8 / 190 / 465 ms | 12.9 / 28.6 / 60.0 ms |
| F2 | Minimal fix: only `Sec-Fetch-Dest: document/iframe/frame` (or no `Sec-Fetch-Dest` and `Accept` with `text/html`) is buffered and injected | `fetch()` of HTML, first byte after 1.503 s | 90 µs (documents unchanged: 1.50 s; streaming injection still TODO) |
| F9 | Partly fixed: cosmetic CSS is built only for injectable document responses and cached per host for 60 s (cleared on list reload) | 68 µs on every non-range GET | 0 for subresources; 0.2 µs per document (cache hit) |
| F3 | Fixed: client idle 60 s, upstream headers 300 s, body idle 300 s, no body idle timeout for `text/event-stream` | long-poll and SSE cut at 30 s | 45 s long-poll answered; SSE with 40 s gaps kept open |
| F7 | Fixed: TCP keepalive 60 s/15 s/4 on client and upstream sockets; tunnels give the other direction 30 s after one side ends; idle limit 10 min (passthrough, SNI proxy) / 30 min (WebSocket, non-HTTP after TLS); `accept` backs off 100 ms on EMFILE/ENFILE; soft `RLIMIT_NOFILE` raised to the hard limit | WebSocket task alive 6 h after the browser closed | reaped within 30 s |
| F8 | Fixed: between requests the proxy also watches the upstream and closes the browser side when the origin closes | browser socket kept open, next request got 0 bytes | browser socket closed right after the upstream FIN |
| F12a | Fixed: `Expect: 100-continue` answered locally, header not forwarded | stalled 30 s | `100 Continue` at once |
| F12b | Fixed: peek until the whole first TLS record is in (max 16 KiB, 5 s) | SNI past 2 KiB lost | found (test with a 3 KB ClientHello sent in two writes) |
| F6 | Fixed: DNS starts at once, 250 ms stagger, other family first, IPv6 remembered as broken for 10 min, no-SNI connect timeout 3 s | ≥1.5 s per connection with broken IPv6 | first IPv4 attempt after 250 ms (0 ms once IPv6 is marked broken) |
| F1 | TODO | | HTTP/2 on both legs (hyper) or passthrough for hosts without URL rules |
| F10 | TODO | | shared server session store / tickets; cached spoof `ClientConfig` with resumption |
| F11 | TODO | | one UID lookup per connection, off the async worker (or `NETLINK_SOCK_DIAG`) |
| F12c/d | TODO | | byte-preserving header values; picker 304/bfcache |
| F4.4 | TODO | | `opt-level = 3` for hot crates (about 2-3x more on the pipeline, larger binary) |

Regression tests: `src/https_audit_tests.rs` (21 tests, run by `cargo test`).

# IHateAds network/DNS audit: latency, hangs, failures (2026-12-04)

Scope: `src/dns.rs` and what it calls (upstream DoT/DoH/plain, pool, hedge/fallback, bootstrap,
cache, singleflight, TCP/UDP listeners, IPv6 TPROXY/REDIRECT, rebinding), plus the
network-change watcher in `src/main.rs`.
Base: `51f6c79` (v1.0.98-canary.3). Device-specific details have been removed from this copy.

**Status (branch `fix/dns-audit`):** fixed #1, #2, #3, #4, #5, #6, #8, #10 and the unused
`tuning.dns_timeout_ms`; see CHANGELOG "[Unreleased] (next canary) — network audit fixes" for
before/after timings. Still open: #7 (bootstrap), #9 (network-change detector), #11 (QNAME case),
#12 (`/proc/net/udp` read per query).

**Harness:** `src/dns_netqa_tests.rs`, included from the end of `src/dns.rs` under `#[cfg(test)]`.
The timing tests now assert the fixed behaviour. It runs local fake upstreams: a TLS DoT server with a self-signed
cert for `dot.test`, which can add a handshake delay or blackhole chosen connections, and UDP
DNS servers that can add delay or drop packets. Run it with
`cargo test netqa -- --nocapture --test-threads=1`. At audit time the full suite passed: 106 tests.

Line numbers refer to `src/dns.rs` at `51f6c79` unless another file is named.

---

## Summary (ranked by user impact)

| # | Sev | Where | What the user sees |
|---|-----|-------|------|
| 1 | HIGH | dns.rs:2961-2977 (+2716) | On devices **with** `ip6table_nat`, every IPv6 DNS reply comes from the wrong source address and is dropped. Each lookup on IPv6 DNS waits for netd's timeout (seconds), and DNS can fail outright on IPv6-only carriers. *(Code reasoning plus an IPv4 analog test. Devices without `ip6table_nat` use TPROXY and can't show this.)* |
| 2 | HIGH | dns.rs:1666-1725 | On slow or high-RTT links the 250 ms hedge always wins. That cancels the DoT/DoH connection being built, so the pool **never warms**. Every cache miss costs at least 250 ms plus a fallback RTT, and the query goes out as plaintext UDP to 8.8.8.8. **Measured.** |
| 3 | MED | dns.rs:1564-1579, 529-542 | Rebinding protection rewrites captive-portal DNS answers (private IPs) to 0.0.0.0. Android shows "connected, no internet" instead of "Sign in to network", and hotel/airport/plane Wi-Fi can't be used. |
| 4 | MED | dns.rs:1847-1865, 1916-1932, 1867/1935 | A dead pooled socket costs the full 2.5 s before a reconnect, and the reconnect gets a new 2.5 s (5 s worst case). Concurrent lookups each take a dead socket. **Measured 2556 ms.** Full impact when DNS goes through a SOCKS/HTTP proxy (no hedge). |
| 5 | MED | dns.rs:1772-1799 | Plain mode: no UDP retransmit. One lost packet means a 2.5 s stall, and the client's own retransmit is merged into the stuck singleflight. **Measured 2525 ms; the retransmit sent 1 s later still waited 1524 ms.** |
| 6 | MED | dns.rs:1083-1106, 1867-1879 | A cold page load opens one TLS handshake per concurrent miss (30 queries: 30 handshakes). Only 6 are kept, so the next burst does it again (24 more). On real links these handshakes run past 250 ms and lose to the hedge (#2). **Measured.** |
| 7 | MED | dns.rs:1949-2007, 1146-1156 | Bootstrap is fragile. It is flushed on every network change, it has no stale or negative cache, and it tries a single resolver once. `lookup_host` loops back into ihateadsd. With a DoH host not in the hardcoded list, on networks that block UDP/53 to public resolvers, every lookup burns about 1.5 s or more and DoH never comes up. |
| 8 | LOW-MED | config.rs:405-412 | Default upstream (`dns.google`, bootstrapped to 8.8.8.8) and default fallback (8.8.8.8:53) are the same IP. If Google DNS is unreachable, every lookup takes 2.5 s and then gets SERVFAIL. |
| 9 | LOW | main.rs:529-563 | The network-change detector reads only the main routing table, but Android keeps its default routes in per-network tables. `clear_tls_pool()` (and the WireGuard refresh) may never fire on Wi-Fi to LTE switches. *(Suspected; check on device.)* |
| 10 | LOW | dns.rs:1777 | The plain/fallback UDP receive buffer is 1500 bytes, and the client's EDNS size (up to 4096) is forwarded as is. Larger answers are silently cut mid-record, giving a malformed reply and a retry. |
| 11 | LOW | dns.rs:695-714, 1510 | Cached and coalesced answers repeat the first querier's QNAME case, so strict stubs that compare the question byte for byte reject them and retry. |
| 12 | LOW | dns.rs:2547-2562, 2576, 2959 | Every query (hits and blocks included) does a blocking read of `/proc/net/udp` and `/proc/net/udp6` on a tokio worker: about 110 µs in the sandbox, more on a phone with many sockets. |

Also: `tuning.dns_timeout_ms` (config.rs:127, clamped 1000-8000) is **never read**. `UPSTREAM_TIMEOUT` is
hardcoded at dns.rs:31, so a user who raises it for satellite or 2G, or lowers it, sees no change.

Checked and found OK:
- `null_ip` blocking: connecting to 0.0.0.0 or `::` is rewritten by the kernel to loopback, and nothing listens on :80 or :443, so it fails instantly with RST. The nat/HTTP chains RETURN on `-o lo`.
- HTTPS/SVCB queries for blocked names get NODATA.
- TC handling: a clean TC=1 reply, then a TCP retry. TCP 53 is redirected for v4, v6 nat and v6 TPROXY.
- Singleflight when the leader is cancelled: followers fall through and do the query themselves.
- TTL clamping, negative caching, and stale-while-revalidate.
- DoH framing: Content-Length or chunked, no wait for EOF.
- Daemon traffic bypasses the redirect via GID 19999.

---

## 1. HIGH: IPv6 UDP replies sent from the wrong source on the `ip6table_nat` (REDIRECT) path

**Where:** `run_udp_tproxy_v6_loop`, dns.rs:2961-2977. The listener is bound to `[::]` at dns.rs:2716.

**What happens:** When the kernel has `ip6table_nat`, iptables.sh:355-370 uses `REDIRECT --to-ports 15355`.
For locally generated packets, REDIRECT rewrites the destination to `::1`
(`nf_nat_redirect_ipv6`, LOCAL_OUT hook). So `IPV6_ORIGDSTADDR` reports `::1:15355`, which it reads from the
rewritten header. The code then deliberately takes the non-TPROXY branch:

```rust
Some(dst) => !(dst.ip().is_loopback() && dst.port() == listen_port),   // false for REDIRECT
...
let _ = send_udp_v6_raw(listener_c.as_raw_fd(), &resp, src_addr);      // socket bound to [::]
```

A UDP socket bound to `[::]` doesn't reply from the address the query was sent to. The kernel picks
the source by route and RFC 6724 rules. The client (netd) sent from its global address G to the
carrier DNS address. The reply goes to G, so the kernel chooses **G** as the source, not `::1`.
Conntrack expects the reply to come from `::1:15355` before it will un-NAT it back to `carrierDNS:53`. Because the source is G, nothing is
reversed: netd gets a datagram from `G:15355` and drops it, since its socket is connected to `carrierDNS:53`.
The query times out. netd waits its retransmit timeout (seconds) and then tries its next server. On
IPv6-only or DNS64 carriers, where every server is IPv6, DNS fails until netd's server stats give up on them.
IPv4 is fine because that listener is bound to `127.0.0.1` explicitly. TCP is fine because an accepted socket's
local address is `::1`. Only IPv6 UDP is affected.

**Evidence:**
- Code path as above.
- IPv4 analog run in the sandbox (`/tmp/wild.py`): a socket bound to the wildcard gets a query sent to `127.0.0.3`, and its reply arrives from `127.0.0.1`:
  `query sent to 127.0.0.3:58564, reply arrived from 127.0.0.1:58564`.
- Devices without `ip6table_nat` take the TPROXY path, which spoofs the right source, so this
  doesn't show up there.
- **Device check** on a phone where `ip6tables -t nat -S IHATEADS_DNS` exists: with ihateadsd running,
  `toybox nslookup -type=AAAA example.com <carrier-v6-dns>` should time out. `ip6tables -t nat -L IHATEADS_DNS -v` will show
  the counters going up.

**Fix:** reply with an explicit source address using `IPV6_PKTINFO`. The code below compiles, and a smoke
test passes in the harness (`netqa_pktinfo_reply_smoke`).

```rust
fn send_udp_v6_from(fd: RawFd, data: &[u8], to: SocketAddrV6, src: Ipv6Addr) -> std::io::Result<usize> {
    let dst = socket_addr_v6_to_libc(to);
    let mut iov = libc::iovec { iov_base: data.as_ptr() as *mut libc::c_void, iov_len: data.len() };
    let mut cbuf = AlignedCmsgBuf([0u8; 128]);
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &dst as *const libc::sockaddr_in6 as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    msg.msg_iov = &mut iov; msg.msg_iovlen = 1;
    msg.msg_control = cbuf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32) } as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::IPPROTO_IPV6;
        (*c).cmsg_type = libc::IPV6_PKTINFO;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
        let pi = libc::in6_pktinfo { ipi6_addr: libc::in6_addr { s6_addr: src.octets() }, ipi6_ifindex: 0 };
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::in6_pktinfo, pi);
    }
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) }
}

// in run_udp_tproxy_v6_loop, replace both plain `send_udp_v6_raw(listener_c...)` calls:
let src_ip = orig_dst.map(|d| *d.ip()).unwrap_or(Ipv6Addr::LOCALHOST);
let _ = send_udp_v6_from(listener_c.as_raw_fd(), &resp, src_addr, src_ip);
```

Another option, when `has_ip6_nat`: bind a plain UDP socket on `[::1]:DNS6_PORT` for the REDIRECT path and keep
`[::]` only for TPROXY.

---

## 2. HIGH: the hedge cancels the primary, so the DoT/DoH pool never warms on slow links

**Where:** `forward_upstream`, dns.rs:1666-1725. The connection is only checked in after a full answer
(dns.rs:1875, 1938-1940).

**What happens:** After 250 ms the hedge sends the query as plain UDP to `fallback_dns`. If the hedge
answers first, `return` drops `primary_fut`, and with it the TCP/TLS connection that was half or fully built.
Nothing was checked in. On the next miss the pool is still empty, so the same race repeats.
A fresh DoT/DoH exchange takes at least 3 RTT: TCP, TLS 1.3, and the query (plus bootstrap after a network change). So with an RTT
of about 85 ms or more (congested LTE, 3G, roaming, a distant anycast PoP) the primary **never** wins.
- Every cache-miss lookup costs `250 ms + fallback RTT`, instead of 1 RTT on a warm DoH connection.
- Every miss goes out as **plaintext** UDP/53 to 8.8.8.8, which defeats DoH (a privacy and ISP-hijack exposure).
- Each lookup spends a wasted TLS handshake (battery and data).

A dead pooled socket (#4) also never gets `clear_key`'d when the hedge wins, so each later query takes the
next dead socket and pays at least 250 ms again.

**Evidence** (`netqa_hedge_cancels_primary_pool_never_warms`, 8 sequential misses, fallback answers in 30 ms):
```
[F1] handshake_delay=0ms   latencies_ms=[55, 0, 0, 0, 0, 0, 0, 0]  served_by=[DoT x8]        dot_tls_connections=1 udp_hedge_queries=0
[F1] handshake_delay=300ms latencies_ms=[285, 283, 282, ...]     served_by=[UDP-hedge x8]  dot_tls_connections=8 udp_hedge_queries=8
```

**Fix:** let the primary finish in the background so its connection reaches the pool. Make
`forward_upstream` (and `refresh_stale_entry`) take `self: &Arc<Self>`.

```rust
// hedged branch, replacing the inline primary_fut
let (tx, rx) = tokio::sync::oneshot::channel();
{
    let me = Arc::clone(self);
    let (q, up, fbs, is_doh) = (query.to_vec(), upstream.to_string(), fallback.to_string(), mode_lower == "doh");
    tokio::spawn(async move {
        let r = if is_doh { me.forward_doh(&q, &up, &fbs, None).await }
                else      { me.forward_dot(&q, &up, &fbs, None).await };
        let _ = tx.send(r); // hedge may have won; the TLS conn is already checked in either way
    });
}
let primary_fut = async { rx.await.unwrap_or_else(|_| Err("primary task dropped".to_string())) };
tokio::pin!(primary_fut);
// ... select! unchanged
```

Also consider making `HEDGED_RACE_DELAY` adaptive, for example 2x the EWMA of the pooled-exchange RTT with a floor of 250 ms,
so a far-away PoP doesn't hedge every query.

---

## 3. MED: rebinding protection breaks captive portals and Android network validation

**Where:** dns.rs:1564-1579 (also 1410-1428 and 1493-1509). The range list is at 529-542 and the exemptions at 515-527.

**What happens:** On a captive network, DoH to 8.8.8.8:443 fails, and the hedge or fallback sends plain UDP to 8.8.8.8:53.
Portals that work by DNS hijack (common with hotel, airport and in-flight Wi-Fi controllers) answer *every* name with
the portal's private IP (10/8, 172.16/12, 192.168/16). `has_dns_rebinding_answer` sees that, and the code returns
`0.0.0.0`.
- Android's NetworkMonitor probe resolves `connectivitycheck.gstatic.com` and `www.google.com` through netd. iptables redirects
  that to ihateadsd (netd is GID 0 and not bypassed). The probe gets 0.0.0.0, the connection is refused, and the result is
  "no internet" instead of "portal". No "Sign in to Wi-Fi network" notification appears.
- The portal's own hostname (for example `login.<vendor>.com` pointing to 10.x) is also turned into 0.0.0.0, so even manual login fails.

The domain allowlist (filter.rs:1010) doesn't help, because the rebinding check runs no matter what the filter decided.
Other common false positives: `*.plex.direct`, `*.nip.io` / `sslip.io`, `fritz.box` (`.box` is not exempt), and
corporate split-horizon names.

**Fix:** exempt connectivity-check and portal names, and the well-known LAN-resolving suffixes:

```rust
pub fn is_local_or_private_domain(domain: &str) -> bool {
    let d = domain.trim_end_matches('.');
    if d.is_empty() || !d.contains('.') { return true; }
    const EXEMPT: &[&str] = &["connectivitycheck.gstatic.com", "connectivitycheck.android.com",
        "clients3.google.com", "clients1.google.com", "www.google.com", "play.googleapis.com",
        "captive.apple.com", "detectportal.firefox.com", "www.msftconnecttest.com", "nmcheck.gnome.org"];
    const SUFFIX: &[&str] = &[".localhost", ".local", ".lan", ".home", ".internal", ".arpa",
        ".box", ".plex.direct", ".nip.io", ".sslip.io"];
    d == "localhost" || EXEMPT.contains(&d) || SUFFIX.iter().any(|s| d.ends_with(s))
}
```

A stronger option: skip the rebinding rewrite for answers that came from the **fallback** path, or when the same private IP
comes back for unrelated names within a short window (the DNS-hijack signature). In that case, return it as is and log `captive?`.

---

## 4. MED: a dead pooled socket costs 2.5 s, then the reconnect gets a new 2.5 s

**Where:** `forward_dot` dns.rs:1847-1879, `forward_doh` dns.rs:1916-1944. Pool TTL is 45 s (dns.rs:38).

**What happens:** A pooled socket that is half-open swallows the write, and the read waits the full
`UPSTREAM_TIMEOUT` (2.5 s). This happens when Wi-Fi stays associated but is degraded or no longer the default network,
when a carrier CGNAT has expired the TCP mapping, or after a server-side idle close with RST lost.
Only then is `clear_key` called, and the fresh connect gets **another** 2.5 s budget, so the worst case is 5 s. Concurrent lookups
each `checkout()` a different dead socket in parallel, so they all stall together. With a direct upstream the hedge hides most of this
(but see #2: the hedge also prevents `clear_key`). With **DNS routed through SOCKS5/HTTP** (`active_tcp_proxy`), no hedge
or fallback is allowed (dns.rs:1738), so the user sees the full stall on every lookup that hits a dead socket.

**Evidence** (`netqa_dead_pooled_socket_costs_full_timeout`, 2 dead pooled sockets, healthy server otherwise):
```
[F1b] dead pooled sockets: lookup A (2556, true) ms/ok, lookup B (2556, true) ms/ok, wall 2556 ms, tls_conns=4
```

**Fix:** give the pooled attempt a short timeout, share one deadline, and discard sockets that are already dead without sending.

```rust
const POOLED_TIMEOUT: Duration = Duration::from_millis(700);
let deadline = tokio::time::Instant::now() + UPSTREAM_TIMEOUT;
if let Some(mut tls) = self.tls_pool.checkout(&pool_key) {
    match tokio::time::timeout(POOLED_TIMEOUT, exchange(&mut tls)).await {
        Ok(Ok(resp)) => { self.tls_pool.checkin(pool_key, tls); return Ok(resp); }
        _ => self.tls_pool.clear_key(&pool_key),
    }
}
tokio::time::timeout_at(deadline, async { /* fresh connect + exchange */ }).await
```

In `checkout`, drop entries whose TCP socket is readable at checkout time: an EOF or RST is pending, which you can test with a
non-blocking `poll`/`peek`. Also cut `POOL_IDLE_TTL` to about 20-25 s. Many DoT/DoH servers and CGNATs drop idle flows sooner than 45 s.

---

## 5. MED: plain mode has no UDP retransmit, and client retries are merged into the stuck query

**Where:** `forward_plain` dns.rs:1772-1799. Singleflight is at dns.rs:1474-1527.

**What happens:** The query is sent **once**. A single lost datagram (mobile loss of 1-3% is normal) means waiting the full
2.5 s `UPSTREAM_TIMEOUT`, then a second single-shot query to the fallback (1.5 s). netd or the app
retransmits meanwhile, but singleflight attaches that retransmit to the stuck leader, so it doesn't speed anything up.
In DoH/DoT mode the same single-shot logic applies to the hedge and the fallback.

**Evidence** (`netqa_plain_mode_lost_packet_stalls`, upstream drops the first packet):
```
[F3] first query (2525, "Some(5.6.7.8)"); client retransmit (sent +1000ms) (1524, "Some(5.6.7.8)"); upstream_pkts=1 fallback_pkts=1
```
The upstream got exactly one packet. It was never re-sent, even though the upstream was healthy.

**Fix:** retransmit on the same socket. Ideally also race the fallback in plain mode, as DoH already does.

```rust
let attempt_res = tokio::time::timeout(timeout, async {
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(addr).await?;
    let mut buf = vec![0u8; 65535];
    let mut rto = Duration::from_millis(400);
    loop {
        sock.send(query).await?;
        match tokio::time::timeout(rto, sock.recv(&mut buf)).await {
            Ok(r) => { let n = r?; if n >= 2 && buf[..2] == query[..2] { return Ok(buf[..n].to_vec()); } }
            Err(_) => rto = (rto * 2).min(Duration::from_millis(1200)),
        }
    }
}).await;
```

---

## 6. MED: a cold burst does one TLS handshake per query, and the pool keeps only 6

**Where:** `TlsPool::checkout/checkin` dns.rs:1083-1106 (`POOL_MAX_IDLE_PER_HOST = 6`). Fresh connects are at dns.rs:1867-1879 and 1935-1944.

**What happens:** Neither DoT nor DoH (HTTP/1.1) shares a connection. Each concurrent miss with no idle socket opens
its own TCP and TLS connection, and only 6 survive. Opening a page fires 20-40 lookups at once, so it costs 20-40 handshakes
(each 2-3 RTT plus CPU). On real links these lose to the 250 ms hedge (#2), so they are wasted and the queries leak as plaintext.
The next burst repeats it.

**Evidence** (`netqa_burst_opens_one_tls_conn_per_query`):
```
[F4] burst round 0: 30 concurrent lookups ok=30 cumulative_tls_handshakes=30 idle_pooled_after=6
[F4] burst round 1: 30 concurrent lookups ok=30 cumulative_tls_handshakes=54 idle_pooled_after=6
```

**Fix, in order of effort:**
- (a) Raise `POOL_MAX_IDLE_PER_HOST` to 16 and cap concurrent *new* connections per upstream with a `Semaphore(4)`. A query that
  can't get a permit waits up to about 50 ms for a checked-in socket.
- (b) DoT: multiplex queries on 1-2 long-lived connections (RFC 7766 pipelining). One writer task plus a reader task routes responses by
  DNS ID through a `HashMap<u16, oneshot::Sender>`. This turns 30 handshakes into 0.
- (c) DoH: HTTP/2. This needs a dependency, so it is out of scope for now.

---

## 7. MED: bootstrap is fragile (flushed on every network change, no stale or negative cache, loops into itself)

**Where:** `resolve_bootstrap` dns.rs:1949-2007. `clear_tls_pool` also wipes the bootstrap cache (dns.rs:1152-1156).

**What happens:** This applies to an upstream host that isn't in `hardcoded_bootstrap_ip`, for example `dns.controld.com`, `dns0.eu`,
`doh.dns.sb`, `doh.cleanbrowsing.org`, or any custom server.
1. Every network change, including an IPv6 privacy-address rotation (it changes the fingerprint in main.rs:544-556), deletes the cached IP.
2. Re-resolution sends **one** UDP packet to `fallback_dns` with a 1.5 s timeout and no retransmit (see #5).
3. If that fails, `tokio::net::lookup_host` runs in a blocking thread that can't be cancelled.
   - With bionic, that goes to netd, which sends UDP/53. netd isn't GID 19999, so iptables **redirects it back to ihateadsd**, which needs the same bootstrap. It is circular until netd times out (seconds), and it leaks blocking threads.
   - With a static musl build there's no `/etc/resolv.conf` on Android, so musl defaults to 127.0.0.1:53, where nothing listens.
4. There's no negative cache, so *every* cache-miss lookup repeats steps 2-3.

Networks that block UDP/53 to public resolvers but allow 443 are common (corporate, school, some hotels). On them, DoH
never comes up: each lookup burns about 1.5 s or more, and the hedge to the same blocked 8.8.8.8:53 fails too.

**Fix:**

```rust
// 1. On network change, keep entries but mark them for refresh instead of deleting:
//    entry.expires_at = Instant::now();  (don't guard.clear())
// 2. Serve the last known IP if re-resolution fails (DoH provider IPs are anycast and network-independent):
if let Some(e) = guard.get(&key) { stale = Some(e.ip); }
...
match resolve_parallel(&key, &[fallback, "1.1.1.1:53", "9.9.9.9:53"]).await {   // race, first A wins, with retransmit
    Some(ip) => { insert(ip); Ok(ip) }
    None => stale.ok_or_else(|| { neg_cache(&key, Duration::from_secs(5)); format!("bootstrap failed {}", key) }),
}
// 3. Remove the lookup_host() fallback (it can only loop through ihateadsd itself).
```

It would also help to add a second hardcoded IP per provider (8.8.4.4, 1.0.0.1, 149.112.112.112, and so on) and try the next one if TCP connect fails.

---

## 8. LOW-MED: the default upstream and default fallback are the same IP

**Where:** config.rs:405-412 (`https://dns.google/dns-query`, bootstrapped to 8.8.8.8 at dns.rs:1168, with fallback `8.8.8.8:53`).

**What happens:** If 8.8.8.8 is unreachable (blocked by the network or region, an anycast incident, a firewall that drops Google DNS), the primary times out
at 2.5 s and the hedge or fallback to the same IP fails too. Every lookup then takes 2.5 s and ends in SERVFAIL, with no diversity.

**Fix:** make the default `fallback_dns` `1.1.1.1:53` (a different operator from the DoH upstream). Better still, accept a list and try each
entry in order or in parallel.

---

## 9. LOW (suspected): the network-change detector is blind on Android

**Where:** `read_proc_net_fingerprint` main.rs:529-563. It is polled every 15 s at main.rs:400-423.

**What happens:** `/proc/net/route` shows only the **main** table. Android keeps default routes in per-network tables (`wlan0`,
`rmnet_data*`), which is why iptables.sh:532-548 reads `ip rule` and per-table routes. So `routes` is usually empty, and the
fingerprint is only the global IPv6 addresses. On IPv4-only Wi-Fi with mobile data kept up ("Mobile data always active",
on by default on many ROMs), Wi-Fi to LTE changes nothing in the fingerprint. So `clear_tls_pool()` and the WireGuard
`reload-exclude` never run (#4 then applies). Meanwhile IPv6 temporary-address rotation causes spurious flushes, which feed #7.

**Device check:** `cat /proc/net/route` on the phone. If it has no `00000000` destination rows, this is confirmed.

**Fix:** subscribe to rtnetlink (`RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE`) instead of polling. Or build
the fingerprint from the `ip rule` default-network table plus its default route and the IPv4 addresses from `getifaddrs`, and ignore
`IFA_F_TEMPORARY` IPv6 addresses.

---

## 10. LOW: the plain/fallback UDP receive buffer is 1500 bytes

**Where:** dns.rs:1777 (`let mut buf = [0u8; 1500];`).

**What happens:** The client's query, with its EDNS size of up to 4096 (Android netd advertises a large buffer), is forwarded unchanged. A larger
answer (big TXT records, DNSSEC with DO set, large HTTPS RRs) arrives in one datagram, and `recv` cuts it at 1500 bytes. The header
stays intact and TC isn't set, so the client gets a malformed answer and retries or fails. Cloudflare limits answers to 1232 bytes, so this
mostly shows up with other resolvers.

**Fix:** `vec![0u8; 65535]`. Or rewrite the OPT UDP size in the forwarded query to 1232 (DNS Flag Day 2020), which also avoids
IP fragmentation on mobile.

---

## 11. LOW: cached and coalesced replies repeat the first querier's QNAME case

**Where:** `patch_cached_response` dns.rs:695-714 (cache hits) and dns.rs:1510 (singleflight followers).

**What happens:** The cache key is the lowercased name, but the stored bytes keep the first client's question (for example `WWW.Example.com`).
A later client asking `www.example.com` gets back a question that doesn't match byte for byte. Stubs that compare the question exactly
(DNS 0x20 users, and some strict stub resolvers) discard it and retry until they time out.

**Fix:** after patching the ID, copy the client's question over the response's question. The lengths are equal, and the
compression pointers target offset 12, so they stay valid.

```rust
let qlen = parsed.question_end - DNS_HEADER_LEN;
if resp.len() >= parsed.question_end { resp[DNS_HEADER_LEN..parsed.question_end].copy_from_slice(&query[DNS_HEADER_LEN..DNS_HEADER_LEN + qlen]); }
```

---

## 12. LOW: blocking `/proc/net/udp{,6}` read per query on the async runtime

**Where:** `lookup_local_udp_uid` dns.rs:2547-2562, called at 2576 and 2959 for **every** packet, before cache, block or upstream.

**What happens:** Two synchronous procfs reads per query run on a tokio worker. That measured about 110 µs in the sandbox (nearly no sockets). On a phone with
hundreds of UDP sockets it is several times that, and the kernel walks the whole UDP hash table for each read. During a page load, 30-40
queries tie up workers that should be serving cache hits. The attribution is also mostly netd's UID, because netd sends the queries on behalf of apps.

**Fix:** read it only when per-app stats are enabled, after the response has been sent (`tokio::spawn` or `spawn_blocking` after `send_to`). Or cache the
port-to-UID map for about 2 s.

---

## Notes and limits

- There is no phone access. #1 and #9 are code reasoning plus a sandbox analog, and each includes a one-line device check.
- Findings 2, 4, 5 and 6 were measured against local fake upstreams. Real-network latencies scale with RTT; the mechanisms are the same.
- I looked at and did not report `config.write()` held across `cfg.save()` with `sync_all` (all DNS queries wait on that
  lock for the length of the fsync), or the filter-state swap dropping the old rule set while holding the write lock. Both are rare
  (only on config or rule changes) and short.

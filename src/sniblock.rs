//! Opt-in "Block ads in apps that skip DNS" (config `sni_block`, default off).
//!
//! Apps that bring their own encrypted DNS or connect to hard-coded IP addresses never ask
//! the DNS filter, and only the apps in `https_uids` go through the HTTPS filter. With
//! `sni_block` on, `iptables.sh` redirects the new TCP 443 / 80 connections of every other
//! app (never root / system UIDs, the daemon, LAN or VPN traffic, the Bypass, Gaming and
//! DNS-direct lists or apps with a per-app firewall rule) to a loopback listener here.
//!
//! The listener only *looks* at the first bytes the app sends (with `MSG_PEEK`, nothing is
//! consumed): the server name of the TLS ClientHello (SNI) or the Host header of a plain HTTP
//! request. When the same rules that DNS uses (filter lists, the user's allowlist, per-app
//! rules, the opt-in DoH bypass block) block that name, the app's connection is reset at once
//! (TCP RST via `SO_LINGER` 0), so the app fails fast instead of waiting for a timeout.
//! Everything else is connected to the original destination (`SO_ORIGINAL_DST`) and copied
//! through unchanged, the already-sent ClientHello included, because it is still queued in the
//! socket. Nothing is decrypted and no certificate is involved.
//!
//! The upstream socket is created under the app's UID (`setfsuid` around `socket()` on the
//! calling thread only), so Android's per-app network rules (Data Saver, background data
//! restrictions, Doze), per-UID routing and the data usage of the app still apply to the
//! connection as if the app had opened it itself; its GID stays the daemon's, so the IHateAds
//! redirect chains skip it (no loop) and WireGuard treats it as daemon traffic.
//!
//! Fail open: a connection whose first bytes do not arrive within `FIRST_DATA_WAIT` (a
//! server-speaks-first protocol), a ClientHello without a readable SNI, or a name that is not
//! blocked is always passed through. If the listener is not up, `iptables.sh` installs no
//! redirect at all. Idle spliced connections run no timers (no wake-ups); a dead upstream is
//! found by a slow TCP keepalive and a half-closed connection gets an inactivity grace.

use crate::config::{Config, SharedConfig};
use crate::filter::FilterEngine;
use crate::stats::Stats;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// How long to wait for the app's first bytes. TLS and HTTP clients speak first and send at
/// once; after this the connection is passed through uninspected (fail open).
const FIRST_DATA_WAIT: Duration = Duration::from_secs(3);
/// How long to wait for the rest of a ClientHello / HTTP request head that arrived in pieces.
const HELLO_WAIT: Duration = Duration::from_secs(3);
/// A plain HTTP request head is read up to this size for its Host header.
const HTTP_HEAD_MAX: usize = 8 * 1024;
/// Upstream connect limit (apps use their own, usually 10-30 s, timeouts on top).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-direction copy buffer. Small on purpose: many app connections stay open and idle.
const SPLICE_BUF: usize = 16 * 1024;
/// First peek size; enough for a typical ClientHello or HTTP request head.
const FIRST_PEEK: usize = 2048;
/// After one direction closed, the other may stay quiet this long before both are closed.
const HALF_CLOSE_GRACE: Duration = Duration::from_secs(120);
/// Connections handled at once; above it new ones are reset instead of stalling `accept`.
const MAX_CONNS: usize = 4096;
/// Upstream keepalive: only probes a connection idle for 10 min, so a dead server is noticed
/// without waking the radio for busy or short-lived connections.
const KEEPALIVE_IDLE_SECS: libc::c_int = 600;
const KEEPALIVE_INTVL_SECS: libc::c_int = 60;
const KEEPALIVE_CNT: libc::c_int = 4;

static BLOCKED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Connections reset by the SNI check since the daemon started (`/api/status`).
pub fn blocked_count() -> u64 {
    BLOCKED_TOTAL.load(Ordering::Relaxed)
}

/// What to do with one connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Connect to the original destination and copy bytes unchanged.
    Pass,
    /// Reset the app's connection; the reason is what the logs show.
    Block(&'static str),
}

/// The server name the app asked for: the TLS SNI, or the Host of a plain HTTP request
/// (lower case, without port). `None` for anything else.
pub(crate) fn requested_name(head: &[u8]) -> Option<String> {
    if crate::https::is_tls_client_hello(head) {
        return crate::https::parse_tls_sni(head);
    }
    if crate::https::is_http_request(head) {
        let raw = crate::https::extract_host_from_raw_http(head)?;
        let (host, _port) = crate::https::parse_host_header(&raw);
        return Some(host);
    }
    None
}

/// True while `head` is the start of a ClientHello or HTTP request head that is not complete
/// yet (so the name may still be missing).
pub(crate) fn needs_more(head: &[u8]) -> bool {
    if head.first() == Some(&0x16) {
        if head.len() < 6 {
            return true;
        }
        return crate::https::is_tls_client_hello(head)
            && head.len() < crate::https::tls_first_record_len(head).min(crate::https::PEEK_MAX);
    }
    if crate::https::is_http_request(head) {
        return head.len() < HTTP_HEAD_MAX && !head.windows(4).any(|w| w == b"\r\n\r\n");
    }
    // The first bytes of a request line ("GE", "POS"): wait for the method to complete.
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
        b"CONNECT ",
        b"TRACE ",
    ];
    !head.is_empty()
        && METHODS
            .iter()
            .any(|m| head.len() < m.len() && m.starts_with(head))
}

/// The SNI / Host decision, with the same rules as a DNS lookup of `host` by app `uid`.
pub(crate) fn verdict(
    cfg: &Config,
    filter: &FilterEngine,
    host: &str,
    uid: Option<u32>,
) -> Verdict {
    if !cfg.enabled || !cfg.sni_block {
        return Verdict::Pass;
    }
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty()
        || host.parse::<IpAddr>().is_ok()
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
    {
        return Verdict::Pass;
    }
    let app = uid.map(|u| u % 100_000);
    if let (Some(u), Some(app)) = (uid, app) {
        // Never root / system UIDs (also in other Android users), never apps the HTTPS
        // filter handles, never apps the user took out of filtering.
        if app < 10_000 {
            return Verdict::Pass;
        }
        if cfg.https_uids.contains(&u) && cfg.https_mitm_effective() {
            return Verdict::Pass;
        }
        let listed = |l: &[u32]| l.iter().any(|x| x % 100_000 == app);
        if listed(&cfg.excluded_uids) || listed(&cfg.gaming_uids) || listed(&cfg.dns_direct_uids) {
            return Verdict::Pass;
        }
        if cfg
            .firewall_rules
            .iter()
            .any(|r| r.uid % 100_000 == app && r.blocks_any())
        {
            return Verdict::Pass;
        }
    }
    // Carrier (IMS / MMS / NAT64) names are never filtered, as in DNS.
    if crate::dns::is_never_filtered_name(&host) {
        return Verdict::Pass;
    }
    if let Some(block) = crate::temporary::lookup(&host, uid).1 {
        return if block {
            Verdict::Block("temporary")
        } else {
            Verdict::Pass
        };
    }
    // Per-app rules: the most specific rule for this app wins, block wins a tie (as in DNS).
    if let Some(app) = app {
        if let Some(r) = cfg
            .app_rules
            .iter()
            .filter(|r| r.uid % 100_000 == app && r.matches(&host))
            .max_by_key(|r| (r.domain.trim().len(), r.is_block()))
        {
            return if r.is_block() {
                Verdict::Block("app_rule")
            } else {
                Verdict::Pass
            };
        }
    }
    let decision = filter.check_domain(&host);
    if decision.blocked {
        return Verdict::Block("sni_block");
    }
    let user_allowed = matches!(decision.reason, Some("custom_allow") | Some("allow_rule"));
    if cfg.block_doh_bypass
        && !user_allowed
        && crate::dns::is_known_doh_host(&host)
        && !crate::dns::is_private_dns_host(&host)
    {
        return Verdict::Block("doh_bypass");
    }
    Verdict::Pass
}

/// Runs the SNI check listener on `127.0.0.1:<sni_block_port>` and `[::1]:<sni_block_port>`
/// (best effort). It always runs (an idle listener costs nothing); `iptables.sh` only
/// redirects to it while `sni_block` is on and it is verified to be bound by this daemon.
pub async fn run_sni_block(config: SharedConfig, filter: Arc<FilterEngine>, stats: Arc<Stats>) {
    crate::https::raise_nofile_limit();
    let port = config.read().await.sni_block_port;
    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let mut logged = false;
    let v4 = loop {
        match TcpListener::bind(v4_addr).await {
            Ok(l) => break l,
            Err(e) => {
                // Port taken: no listener means no redirect (fail open). Retry quietly.
                if !logged {
                    eprintln!(
                        "[sniblock] cannot listen on {}: {} (retrying every 60 s)",
                        v4_addr, e
                    );
                    logged = true;
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }
    };
    eprintln!("[sniblock] SNI check listening on {}", v4_addr);
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
    let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
    if let Ok(v6) = TcpListener::bind(v6_addr).await {
        eprintln!("[sniblock] SNI check listening on {}", v6_addr);
        let (cfg, flt, st, sem) = (config.clone(), filter.clone(), stats.clone(), sem.clone());
        tokio::spawn(async move { accept_loop(v6, cfg, flt, st, sem).await });
    }
    accept_loop(v4, config, filter, stats, sem).await;
}

async fn accept_loop(
    listener: TcpListener,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    sem: Arc<tokio::sync::Semaphore>,
) {
    let mut accept_errors: u32 = 0;
    let mut over_cap: u64 = 0;
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => {
                accept_errors = 0;
                pair
            }
            Err(e) => {
                accept_errors = accept_errors.saturating_add(1);
                if accept_errors == 1 || accept_errors.is_multiple_of(100) {
                    eprintln!("[sniblock] accept error (x{}): {}", accept_errors, e);
                }
                tokio::time::sleep(crate::https::accept_error_backoff(&e)).await;
                continue;
            }
        };
        // Never block `accept` (that would stall every app's new connections): over the
        // limit the connection is reset at once and the app retries.
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            over_cap += 1;
            if over_cap == 1 || over_cap.is_multiple_of(1000) {
                eprintln!(
                    "[sniblock] {} connections open; resetting new ones (x{})",
                    MAX_CONNS, over_cap
                );
            }
            reset_now(stream);
            continue;
        };
        let (cfg, flt, st) = (config.clone(), filter.clone(), stats.clone());
        tokio::spawn(async move {
            let _permit = permit;
            handle_conn(stream, peer, cfg, flt, st).await;
        });
    }
}

/// Closes `stream` with a TCP RST (`SO_LINGER` on, 0 s) instead of a FIN.
pub(crate) fn reset_now(stream: TcpStream) {
    set_zero_linger(stream.as_raw_fd());
    drop(stream);
}

fn set_zero_linger(fd: RawFd) {
    let lg = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `fd` is a live socket owned by the caller; `lg` outlives the call and the length
    // matches its type. Failure only means a FIN instead of a RST.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &lg as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

fn set_upstream_keepalive(fd: RawFd) {
    let opts: [(libc::c_int, libc::c_int, libc::c_int); 4] = [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, KEEPALIVE_IDLE_SECS),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, KEEPALIVE_INTVL_SECS),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, KEEPALIVE_CNT),
    ];
    for (level, name, value) in opts {
        // SAFETY: as in `set_zero_linger`; failure leaves the kernel defaults.
        unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &value as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

enum FirstBytes {
    /// The app closed (or reset) before sending anything.
    Closed,
    /// Nothing arrived within `FIRST_DATA_WAIT`.
    Silent,
    Data(Vec<u8>),
}

/// Peeks (without consuming) the app's first bytes, waiting briefly for the rest of a
/// ClientHello or HTTP request head that arrives in several segments.
async fn peek_first(client: &TcpStream) -> FirstBytes {
    // Most first segments fit a small buffer; grow to the full size only for a large or
    // multi-segment ClientHello.
    let mut buf = vec![0u8; FIRST_PEEK];
    let mut n = match tokio::time::timeout(FIRST_DATA_WAIT, client.peek(&mut buf)).await {
        Err(_) => return FirstBytes::Silent,
        Ok(Err(_)) | Ok(Ok(0)) => return FirstBytes::Closed,
        Ok(Ok(n)) => n,
    };
    if n == buf.len() || needs_more(&buf[..n]) {
        buf.resize(crate::https::PEEK_MAX, 0);
        if let Ok(Ok(m)) = tokio::time::timeout(FIRST_DATA_WAIT, client.peek(&mut buf)).await {
            n = n.max(m);
        }
    }
    let deadline = tokio::time::Instant::now() + HELLO_WAIT;
    while needs_more(&buf[..n]) && tokio::time::Instant::now() < deadline {
        // `peek` returns at once while any data is queued, so pace the re-checks.
        tokio::time::sleep(Duration::from_millis(5)).await;
        match tokio::time::timeout_at(deadline, client.peek(&mut buf)).await {
            Ok(Ok(m)) if m > n => n = m,
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(_)) => {}
        }
    }
    buf.truncate(n);
    FirstBytes::Data(buf)
}

/// Sets this thread's filesystem UID for the lifetime of the guard, so a socket created
/// meanwhile is owned by that UID (`sk_uid` and the file credentials the `owner` match and
/// Android's per-UID rules use). Only for app UIDs and only when running as root; the
/// previous value is restored on drop. `setfsuid` affects the calling thread alone.
pub(crate) struct FsUidGuard {
    prev: Option<libc::uid_t>,
}

impl FsUidGuard {
    pub(crate) fn enter(uid: Option<u32>) -> Self {
        let Some(uid) = uid.filter(|u| u % 100_000 >= 10_000) else {
            return Self { prev: None };
        };
        Self::set(uid)
    }
}

impl FsUidGuard {
    /// Like `enter`, for a system UID (below 10000, never root): the daemon's own sockets that
    /// must leave outside the WireGuard tunnel (`dns::DIRECT_ROUTE_UID`).
    pub(crate) fn enter_system(uid: Option<u32>) -> Self {
        let Some(uid) = uid.filter(|u| *u != 0 && *u < 10_000) else {
            return Self { prev: None };
        };
        Self::set(uid)
    }

    fn set(uid: u32) -> Self {
        // SAFETY: plain libc calls without pointers; `setfsuid(-1)` only reads the value.
        unsafe {
            if libc::geteuid() != 0 {
                return Self { prev: None };
            }
            let prev = libc::setfsuid(uid) as libc::uid_t;
            if libc::setfsuid(libc::uid_t::MAX) as libc::uid_t != uid {
                libc::setfsuid(prev);
                return Self { prev: None };
            }
            Self { prev: Some(prev) }
        }
    }
}

impl Drop for FsUidGuard {
    fn drop(&mut self) {
        if let Some(prev) = self.prev {
            // SAFETY: restores the value read in `enter`, on the same thread (the guard never
            // lives across an `.await`).
            unsafe {
                libc::setfsuid(prev);
            }
        }
    }
}

/// Connects to `dst` with a socket owned by the app (see `FsUidGuard`).
async fn connect_as_app(dst: SocketAddr, uid: Option<u32>) -> std::io::Result<TcpStream> {
    let sock = {
        let _owner = FsUidGuard::enter(uid);
        if dst.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        }
    };
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, sock.connect(dst))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream connect timeout")
        })??;
    let _ = stream.set_nodelay(true);
    set_upstream_keepalive(stream.as_raw_fd());
    Ok(stream)
}

async fn handle_conn(
    client: TcpStream,
    peer: SocketAddr,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
) {
    let _ = client.set_nodelay(true);
    // Only redirected connections have an original destination; never connect to ourselves
    // (the redirect chain skips loopback destinations, so this is only a guard).
    let Some(dst) = crate::https::get_original_dst(&client) else {
        reset_now(client);
        return;
    };
    if dst.ip().is_loopback() || dst.ip().is_unspecified() || dst.port() == 0 {
        reset_now(client);
        return;
    }
    // Only the name is kept: the peeked bytes are freed before the connection is spliced.
    let host = match peek_first(&client).await {
        FirstBytes::Closed => return,
        FirstBytes::Silent => None,
        FirstBytes::Data(head) => requested_name(&head),
    };
    // Exact 4-tuple: the app socket is `peer` -> `dst` (dual-stack sockets included).
    let uid = crate::sockdiag::tcp_uid_async(peer, dst).await;
    if let Some(host) = host {
        let v = {
            let cfg = config.read().await;
            verdict(&cfg, &filter, &host, uid)
        };
        if let Verdict::Block(reason) = v {
            BLOCKED_TOTAL.fetch_add(1, Ordering::Relaxed);
            stats.record_sni_block(host.trim_end_matches('.'), reason, uid);
            reset_now(client);
            return;
        }
    }
    let upstream = match connect_as_app(dst, uid).await {
        Ok(s) => s,
        Err(_) => {
            // Mirror the failure to the app at once (refused / unreachable / timeout).
            reset_now(client);
            return;
        }
    };
    splice(client, upstream).await;
}

/// Milliseconds since `start` on tokio's clock.
fn ms_since(start: tokio::time::Instant) -> u64 {
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

/// Copies `r` to `w` until `r` ends. The buffer exists only while data is flowing: an idle
/// connection holds none.
async fn pump(
    r: &TcpStream,
    w: &TcpStream,
    last: &AtomicU64,
    start: tokio::time::Instant,
) -> std::io::Result<()> {
    use std::io::ErrorKind::WouldBlock;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if buf.is_empty() {
            r.readable().await?;
            buf = vec![0u8; SPLICE_BUF];
        }
        let n = match r.try_read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == WouldBlock => {
                // Drained: give the buffer back until the next data arrives.
                buf = Vec::new();
                continue;
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            // Pass the FIN on (half-close) and let the other direction finish.
            // SAFETY: plain syscall on a socket this connection owns.
            unsafe {
                libc::shutdown(w.as_raw_fd(), libc::SHUT_WR);
            }
            return Ok(());
        }
        let mut off = 0;
        while off < n {
            w.writable().await?;
            match w.try_write(&buf[off..n]) {
                Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                Ok(m) => off += m,
                Err(e) if e.kind() == WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        last.store(ms_since(start), Ordering::Relaxed);
    }
}

/// Copies both directions unchanged until both are closed. No timer runs while the
/// connection is open in both directions; an error on either side resets both (so the app
/// sees a server reset as a reset); after one side closed, the other gets
/// `HALF_CLOSE_GRACE` of inactivity.
async fn splice(client: TcpStream, upstream: TcpStream) {
    let (cfd, ufd) = (client.as_raw_fd(), upstream.as_raw_fd());
    // Shared references send no FIN when dropped, so a reset below reaches the peer as a
    // reset and not as an orderly close.
    let start = tokio::time::Instant::now();
    let last = AtomicU64::new(0);
    let up = pump(&client, &upstream, &last, start);
    let down = pump(&upstream, &client, &last, start);
    tokio::pin!(up);
    tokio::pin!(down);
    let first = tokio::select! {
        r = &mut up => r.map(|_| true),
        r = &mut down => r.map(|_| false),
    };
    let ok = match first {
        Err(_) => false,
        Ok(up_done) => {
            let grace_ms = HALF_CLOSE_GRACE.as_millis().min(u64::MAX as u128) as u64;
            last.store(ms_since(start), Ordering::Relaxed);
            let grace = async {
                loop {
                    let quiet = ms_since(start).saturating_sub(last.load(Ordering::Relaxed));
                    if quiet >= grace_ms {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(grace_ms - quiet)).await;
                }
            };
            tokio::pin!(grace);
            if up_done {
                tokio::select! {
                    r = &mut down => r.is_ok(),
                    _ = &mut grace => true,
                }
            } else {
                tokio::select! {
                    r = &mut up => r.is_ok(),
                    _ = &mut grace => true,
                }
            }
        }
    };
    if !ok {
        // The sockets stay open until `client` / `upstream` drop at the end of this function.
        set_zero_linger(cfd);
        set_zero_linger(ufd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppRule, FirewallRule};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Minimal ClientHello carrying `host` as SNI (same layout as the https.rs test helper).
    fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = 3 + name.len();
        sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);
        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[1, 0]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x01];
        let bl = body.len();
        hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn engine(cfg: &Config) -> Arc<FilterEngine> {
        let f = FilterEngine::new();
        f.load_from_disk(cfg);
        f
    }

    fn base_cfg() -> Config {
        let mut cfg = Config {
            sni_block: true,
            custom_block: vec!["ads.example.net".into(), "tracker.example.org".into()],
            custom_allow: vec!["ok.tracker.example.org".into()],
            ..Config::default()
        };
        cfg.filter_lists.clear();
        cfg
    }

    #[test]
    fn requested_name_reads_sni_and_http_host() {
        assert_eq!(
            requested_name(&client_hello("Ads.Example.NET")).as_deref(),
            Some("ads.example.net")
        );
        let http = b"GET /x HTTP/1.1\r\nHost: Ads.Example.net:8080\r\nAccept: */*\r\n\r\n";
        assert_eq!(requested_name(http).as_deref(), Some("ads.example.net"));
        assert_eq!(requested_name(b"SSH-2.0-OpenSSH_9.6\r\n"), None);
        assert_eq!(requested_name(b""), None);
        // HTTP without a Host header (HTTP/1.0) gives nothing to check.
        assert_eq!(requested_name(b"GET / HTTP/1.0\r\n\r\n"), None);
    }

    #[test]
    fn needs_more_waits_only_for_incomplete_hello_or_head() {
        let hello = client_hello("ads.example.net");
        assert!(!needs_more(&hello));
        assert!(needs_more(&hello[..hello.len() - 1]));
        assert!(needs_more(&hello[..3]));
        assert!(needs_more(b"GET / HTTP/1.1\r\nHost: a"));
        assert!(!needs_more(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
        assert!(needs_more(b"GE"));
        assert!(needs_more(b"POS"));
        assert!(!needs_more(b"SSH-2.0"));
        assert!(!needs_more(b""));
        // A huge head without an end is given up on at the cap.
        let mut big = b"GET / HTTP/1.1\r\n".to_vec();
        big.resize(HTTP_HEAD_MAX, b'a');
        assert!(!needs_more(&big));
        // A non-handshake TLS record (0x17 application data) is not waited on.
        assert!(!needs_more(&[0x17, 0x03, 0x03, 0x00, 0x10, 0x00]));
    }

    #[test]
    fn verdict_blocks_list_names_and_respects_allowlist() {
        let cfg = base_cfg();
        let f = engine(&cfg);
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(10200)),
            Verdict::Block("sni_block")
        );
        assert_eq!(
            verdict(&cfg, &f, "x.ads.example.net.", Some(10200)),
            Verdict::Block("sni_block")
        );
        assert_eq!(
            verdict(&cfg, &f, "ADS.EXAMPLE.NET", None),
            Verdict::Block("sni_block")
        );
        assert_eq!(
            verdict(&cfg, &f, "tracker.example.org", Some(10200)),
            Verdict::Block("sni_block")
        );
        // The user's allowlist wins, as in DNS.
        assert_eq!(
            verdict(&cfg, &f, "ok.tracker.example.org", Some(10200)),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&cfg, &f, "www.example.com", Some(10200)),
            Verdict::Pass
        );
        // IP literals and empty names are never "blocked names".
        assert_eq!(verdict(&cfg, &f, "203.0.113.9", Some(10200)), Verdict::Pass);
        assert_eq!(
            verdict(&cfg, &f, "[2001:db8::1]", Some(10200)),
            Verdict::Pass
        );
        assert_eq!(verdict(&cfg, &f, "", Some(10200)), Verdict::Pass);
    }

    #[test]
    fn verdict_is_off_unless_enabled() {
        let mut cfg = base_cfg();
        let f = engine(&cfg);
        cfg.sni_block = false;
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(10200)),
            Verdict::Pass
        );
        cfg.sni_block = true;
        cfg.enabled = false;
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(10200)),
            Verdict::Pass
        );
    }

    #[test]
    fn verdict_skips_system_bypass_gaming_dns_direct_firewall_and_https_apps() {
        let mut cfg = base_cfg();
        let f = engine(&cfg);
        // Root / system UIDs, also of another Android user (1001000 = system in user 10).
        for uid in [0u32, 1000, 1051, 9999, 1_001_000] {
            assert_eq!(
                verdict(&cfg, &f, "ads.example.net", Some(uid)),
                Verdict::Pass,
                "uid {}",
                uid
            );
        }
        cfg.excluded_uids = vec![10300];
        cfg.gaming_uids = vec![10301];
        cfg.dns_direct_uids = vec![10302];
        cfg.firewall_rules = vec![FirewallRule {
            uid: 10303,
            block_wifi: true,
            block_mobile: false,
            ..Default::default()
        }];
        for uid in [10300u32, 10301, 10302, 10303, 1_010_300, 1_010_303] {
            assert_eq!(
                verdict(&cfg, &f, "ads.example.net", Some(uid)),
                Verdict::Pass,
                "uid {}",
                uid
            );
        }
        // A firewall rule that blocks nothing does not exempt the app.
        cfg.firewall_rules = vec![FirewallRule {
            uid: 10304,
            block_wifi: false,
            block_mobile: false,
            ..Default::default()
        }];
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(10304)),
            Verdict::Block("sni_block")
        );
        // An app the HTTPS filter handles is not checked here while that filter is effective;
        // the same app in another user (not MITM'd there) is.
        cfg.https_uids = vec![10305];
        cfg.https_mitm_enabled = true;
        cfg.system_ca_trust = true;
        if cfg.https_mitm_effective() {
            assert_eq!(
                verdict(&cfg, &f, "ads.example.net", Some(10305)),
                Verdict::Pass
            );
        }
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(1_010_305)),
            Verdict::Block("sni_block")
        );
        cfg.https_mitm_enabled = false;
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(10305)),
            Verdict::Block("sni_block")
        );
    }

    #[test]
    fn verdict_applies_per_app_rules_like_dns() {
        let mut cfg = base_cfg();
        let f = engine(&cfg);
        cfg.app_rules = vec![
            AppRule {
                uid: 10400,
                domain: "ads.example.net".into(),
                action: "allow".into(),
            },
            AppRule {
                uid: 10401,
                domain: "cdn.example.com".into(),
                action: "block".into(),
            },
            // More specific allow beats a broader block for the same app.
            AppRule {
                uid: 10402,
                domain: "example.com".into(),
                action: "block".into(),
            },
            AppRule {
                uid: 10402,
                domain: "img.example.com".into(),
                action: "allow".into(),
            },
        ];
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(10400)),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(1_010_400)),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&cfg, &f, "ads.example.net", Some(10401)),
            Verdict::Block("sni_block")
        );
        assert_eq!(
            verdict(&cfg, &f, "a.cdn.example.com", Some(10401)),
            Verdict::Block("app_rule")
        );
        assert_eq!(
            verdict(&cfg, &f, "a.cdn.example.com", Some(10400)),
            Verdict::Pass
        );
        assert_eq!(
            verdict(&cfg, &f, "www.example.com", Some(10402)),
            Verdict::Block("app_rule")
        );
        assert_eq!(
            verdict(&cfg, &f, "img.example.com", Some(10402)),
            Verdict::Pass
        );
        // Unknown app: no per-app rule applies, the lists still do.
        assert_eq!(verdict(&cfg, &f, "a.cdn.example.com", None), Verdict::Pass);
    }

    #[test]
    fn verdict_blocks_known_doh_only_with_the_doh_switch() {
        let mut cfg = base_cfg();
        let f = engine(&cfg);
        let doh = "dns.google";
        assert!(crate::dns::is_known_doh_host(doh));
        assert_eq!(verdict(&cfg, &f, doh, Some(10200)), Verdict::Pass);
        cfg.block_doh_bypass = true;
        assert_eq!(
            verdict(&cfg, &f, doh, Some(10200)),
            Verdict::Block("doh_bypass")
        );
        // An allowlisted resolver is really allowed.
        cfg.custom_allow.push(doh.to_string());
        let f2 = engine(&cfg);
        assert_eq!(verdict(&cfg, &f2, doh, Some(10200)), Verdict::Pass);
    }

    #[test]
    fn fs_uid_guard_is_a_no_op_for_system_uids_and_without_root() {
        // System UIDs and unknown apps never change the thread's fsuid.
        assert!(FsUidGuard::enter(None).prev.is_none());
        assert!(FsUidGuard::enter(Some(1000)).prev.is_none());
        assert!(FsUidGuard::enter(Some(1_001_000)).prev.is_none());
        // SAFETY: getuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert!(FsUidGuard::enter(Some(10200)).prev.is_none());
        }
    }

    /// End to end on loopback without iptables: the connection logic after the redirect.
    /// A blocked name is reset at once; an allowed one reaches the server unchanged.
    #[tokio::test]
    async fn blocked_name_is_reset_and_allowed_bytes_pass_unchanged() {
        // "Server": echoes what it receives.
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = server.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let cfg = base_cfg();
        let f = engine(&cfg);
        // Blocked: the decision path resets the app side.
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let mut app = TcpStream::connect(addr).await.unwrap();
        let (side, _) = lst.accept().await.unwrap();
        let hello = client_hello("ads.example.net");
        app.write_all(&hello).await.unwrap();
        let FirstBytes::Data(head) = peek_first(&side).await else {
            panic!("no data")
        };
        assert_eq!(head, hello, "peek sees the whole ClientHello");
        let name = requested_name(&head).unwrap();
        assert_eq!(
            verdict(&cfg, &f, &name, Some(10200)),
            Verdict::Block("sni_block")
        );
        reset_now(side);
        let mut buf = [0u8; 16];
        let r = tokio::time::timeout(Duration::from_secs(5), app.read(&mut buf))
            .await
            .unwrap();
        assert!(
            matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "app must see a TCP reset, got {:?}",
            r
        );

        // Allowed: peeked bytes are still queued and reach the server unchanged.
        let mut app = TcpStream::connect(addr).await.unwrap();
        let (side, _) = lst.accept().await.unwrap();
        let hello = client_hello("www.example.com");
        app.write_all(&hello).await.unwrap();
        let FirstBytes::Data(head) = peek_first(&side).await else {
            panic!("no data")
        };
        let name = requested_name(&head).unwrap();
        assert_eq!(verdict(&cfg, &f, &name, Some(10200)), Verdict::Pass);
        let upstream = connect_as_app(server_addr, None).await.unwrap();
        tokio::spawn(splice(side, upstream));
        let mut echoed = vec![0u8; hello.len()];
        tokio::time::timeout(Duration::from_secs(5), app.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echoed, hello);
        app.write_all(b"more").await.unwrap();
        let mut more = [0u8; 4];
        app.read_exact(&mut more).await.unwrap();
        assert_eq!(&more, b"more");
        // Closing the app side closes the tunnel (the echo server then closes too).
        app.shutdown().await.unwrap();
        let mut rest = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), app.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn silent_and_closed_clients_are_told_apart() {
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let app = TcpStream::connect(addr).await.unwrap();
        let (side, _) = lst.accept().await.unwrap();
        drop(app);
        assert!(matches!(peek_first(&side).await, FirstBytes::Closed));

        let _app = TcpStream::connect(addr).await.unwrap();
        let (side, _) = lst.accept().await.unwrap();
        // Nothing is sent: after FIRST_DATA_WAIT (auto-advanced) the connection counts as silent.
        tokio::time::pause();
        assert!(matches!(peek_first(&side).await, FirstBytes::Silent));
    }

    #[tokio::test]
    async fn large_first_segment_is_read_past_the_small_peek() {
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let mut app = TcpStream::connect(addr).await.unwrap();
        let (side, _) = lst.accept().await.unwrap();
        let mut req = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        req.extend(std::iter::repeat_n(b'a', 3 * FIRST_PEEK));
        req.extend_from_slice(b"\r\nHost: big.example.com\r\n\r\n");
        app.write_all(&req).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let FirstBytes::Data(head) = peek_first(&side).await else {
            panic!("no data");
        };
        assert_eq!(head.len(), req.len());
        assert_eq!(requested_name(&head).as_deref(), Some("big.example.com"));
    }

    #[tokio::test]
    async fn upstream_reset_is_passed_on_to_the_app() {
        // Server that accepts and resets right away.
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((s, _)) = server.accept().await {
                // Wait for data so the reset lands on an established, used connection.
                let mut buf = [0u8; 4];
                let _ = s.peek(&mut buf).await;
                reset_now(s);
            }
        });
        let lst = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lst.local_addr().unwrap();
        let mut app = TcpStream::connect(addr).await.unwrap();
        let (side, _) = lst.accept().await.unwrap();
        let upstream = connect_as_app(server_addr, None).await.unwrap();
        let task = tokio::spawn(splice(side, upstream));
        app.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        let r = tokio::time::timeout(Duration::from_secs(5), app.read(&mut buf))
            .await
            .unwrap();
        assert!(
            matches!(&r, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset),
            "app must see the reset, got {:?}",
            r
        );
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn blocked_counter_starts_at_zero_or_counts_up() {
        let before = blocked_count();
        BLOCKED_TOTAL.fetch_add(1, Ordering::Relaxed);
        assert!(blocked_count() > before);
    }
}

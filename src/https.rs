#[path = "site_controls.rs"]
mod site_controls;

use crate::ca::CaAuthority;
use crate::config::{SharedConfig, SniProxyRule, SniSpoofRule, UserScript};
use crate::filter::FilterEngine;
use crate::stats::Stats;
use flate2::read::GzDecoder;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const SO_ORIGINAL_DST: libc::c_int = 80;
const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_COSMETIC_HTML_BYTES: usize = 4 * 1024 * 1024; // 4 MiB: first read of a chunked page, decode floor
/// Largest page (decoded, or by Content-Length) that gets in-page filtering.
const MAX_INJECT_HTML_BYTES: usize = 40 * 1024 * 1024;
/// A compressed page's decode allowance is reserved from the page budget as `raw * this`,
/// between `MAX_COSMETIC_HTML_BYTES` and `MAX_INJECT_HTML_BYTES`.
const DECODE_RESERVE_RATIO: usize = 32;
/// How long a client connection may sit idle waiting for its (next) request (F3).
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to wait for upstream response headers; long-polls legitimately take minutes (F3).
const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(300);
/// Max silence inside a request/response body. `text/event-stream` bodies have none; dead
/// peers there are found by TCP keepalive (F3/F7).
const BODY_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// Once one direction of a tunnel has ended, the other gets at most this long (F7).
const TUNNEL_HALF_CLOSE_GRACE: Duration = Duration::from_secs(30);
/// Passthrough / SNI-proxy tunnels with no bytes either way for this long are closed (F7).
const PASSTHROUGH_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Upgraded (WebSocket) and non-HTTP-after-TLS tunnels: longer, since apps may idle there (F7).
const UPGRADED_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Connect timeout when there is no hostname to fall back on (no SNI / IP literal) (F6).
const NO_SNI_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const AUTO_PASSTHROUGH_TTL: Duration = Duration::from_secs(30 * 60);
const AUTO_PASSTHROUGH_CAP: usize = 256;

fn auto_passthrough_cache() -> &'static std::sync::Mutex<std::collections::HashMap<String, Instant>>
{
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, Instant>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Returns `true` if `host` was recently marked for automatic TCP passthrough
/// due to a JA4/bot-challenge response, lazily evicting expired entries.
pub fn is_auto_passthrough_host(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let Ok(mut map) = auto_passthrough_cache().lock() else {
        return false;
    };
    let now = Instant::now();
    match map.get(&norm).copied() {
        Some(exp) if exp > now => true,
        Some(_) => {
            map.remove(&norm);
            false
        }
        None => false,
    }
}

/// Decides whether a failed MITM handshake should put the host on auto-passthrough:
/// upstream certificate / protocol errors, and the client rejecting our certificate
/// (`unknown_ca`, `bad_certificate`, `certificate_unknown`, ...). Timeouts and plain network
/// errors are not marked (they would fail the same way untouched).
fn should_auto_passthrough_after_tls_error(is_upstream: bool, e: &std::io::Error) -> bool {
    let Some(tls) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) else {
        return false;
    };
    use rustls::AlertDescription as A;
    if is_upstream {
        matches!(
            tls,
            rustls::Error::InvalidCertificate(_)
                | rustls::Error::NoApplicationProtocol
                | rustls::Error::PeerIncompatible(_)
                | rustls::Error::AlertReceived(_)
                | rustls::Error::InvalidCertRevocationList(_)
        )
    } else {
        matches!(
            tls,
            rustls::Error::AlertReceived(
                A::UnknownCA
                    | A::BadCertificate
                    | A::CertificateUnknown
                    | A::UnsupportedCertificate
                    | A::CertificateExpired
                    | A::AccessDenied
            )
        )
    }
}

/// Marks `host` for automatic TCP passthrough for 30 minutes (bounded at 256 entries).
pub fn mark_auto_passthrough_host(host: &str) {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return;
    }
    let Ok(mut map) = auto_passthrough_cache().lock() else {
        return;
    };
    let now = Instant::now();
    if map.len() >= AUTO_PASSTHROUGH_CAP && !map.contains_key(&norm) {
        map.retain(|_, exp| *exp > now);
        if map.len() >= AUTO_PASSTHROUGH_CAP {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
    }
    map.insert(norm, now + AUTO_PASSTHROUGH_TTL);
}

/// Returns `true` when an upstream response is a JA4/bot-mitigation challenge
/// (`403`/`429` with `x-vercel-mitigated: challenge`).
/// Returns `true` when response headers indicate an anti-bot / JS challenge interstitial
/// (e.g. Reddit/Fastly Bot Management `server-timing: ...p=BMA...` or `default-src 'none'` CSP + `retry-after: 0`)
/// that must be streamed untouched without HTML injection.
pub fn is_challenge_response_headers(headers: &[(String, String)]) -> bool {
    let mut has_bma_timing = false;
    let mut has_csp_none = false;
    let mut has_retry_zero = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("server-timing") && contains_ascii_ci(v.as_bytes(), b"p=bma") {
            has_bma_timing = true;
        } else if k.eq_ignore_ascii_case("content-security-policy")
            && contains_ascii_ci(v.as_bytes(), b"default-src 'none'")
        {
            has_csp_none = true;
        } else if k.eq_ignore_ascii_case("retry-after") && v.trim() == "0" {
            has_retry_zero = true;
        }
    }
    has_bma_timing || (has_csp_none && has_retry_zero)
}

pub fn is_bot_mitigation_challenge_response(status: u16, headers: &[(String, String)]) -> bool {
    if status != 403 && status != 429 {
        return false;
    }
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("x-vercel-mitigated") && v.trim().eq_ignore_ascii_case("challenge")
    })
}

/// Runs the transparent HTTP/HTTPS MITM proxy on `127.0.0.1:<http_port>` (and `[::1]:<http_port>` best-effort).
pub async fn run_https_proxy(
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    ca: Arc<CaAuthority>,
) -> std::io::Result<()> {
    let http_port = config.read().await.http_port;
    raise_nofile_limit();
    let client_tls = Arc::new(build_upstream_tls_config());

    let v4_addr = format!("127.0.0.1:{}", http_port);
    let v4_listener = TcpListener::bind(&v4_addr).await?;
    eprintln!("[https] transparent proxy listening on {}", v4_addr);

    // Best-effort IPv6 loopback listener (does not fail if IPv6 is disabled on device).
    let v6_addr = format!("[::1]:{}", http_port);
    if let Ok(v6_listener) = TcpListener::bind(&v6_addr).await {
        eprintln!("[https] transparent proxy listening on {}", v6_addr);
        let cfg = config.clone();
        let flt = filter.clone();
        let st = stats.clone();
        let ca_ref = ca.clone();
        let tls_ref = client_tls.clone();
        tokio::spawn(async move {
            accept_loop(v6_listener, cfg, flt, st, ca_ref, tls_ref).await;
        });
    }

    accept_loop(v4_listener, config, filter, stats, ca, client_tls).await;
    Ok(())
}

/// Connections accepted past the filtering limit (`tuning::FILTER_CONNS`) are tunnelled to their original
/// destination without filtering (the page keeps working) up to this many; past both
/// limits a new connection is reset so the browser retries instead of hanging.
const MAX_OVERFLOW_CONNS: usize = 1024;

/// What a freshly accepted connection gets, decided without ever waiting.
enum Admission {
    Filter(tokio::sync::OwnedSemaphorePermit),
    Passthrough(tokio::sync::OwnedSemaphorePermit),
    Reset,
}

fn admit(sem: &Arc<tokio::sync::Semaphore>, overflow: &Arc<tokio::sync::Semaphore>) -> Admission {
    if let Ok(p) = sem.clone().try_acquire_owned() {
        return Admission::Filter(p);
    }
    match overflow.clone().try_acquire_owned() {
        Ok(p) => Admission::Passthrough(p),
        Err(_) => Admission::Reset,
    }
}

/// Over the filtering limit: splice the connection to where the app meant to go, untouched.
/// No uid lookup or inspection (that is the work being shed); sinkhole and loopback
/// destinations, and connections without an original destination, are reset.
async fn overflow_passthrough(client: TcpStream, config: SharedConfig) {
    let Some(dst) = get_original_dst(&client) else {
        crate::sniblock::reset_now(client);
        return;
    };
    if crate::scam::is_sinkhole(dst.ip()) || dst.ip().is_loopback() || dst.ip().is_unspecified() {
        crate::sniblock::reset_now(client);
        return;
    }
    let _ = client.set_nodelay(true);
    set_tcp_keepalive(&client);
    let _ = passthrough_tcp(client, &config, Some(dst), None, dst.port(), None).await;
}

async fn accept_loop(
    listener: TcpListener,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    ca: Arc<CaAuthority>,
    client_tls: Arc<ClientConfig>,
) {
    let overflow = Arc::new(tokio::sync::Semaphore::new(MAX_OVERFLOW_CONNS));
    let mut accept_errors: u32 = 0;
    let mut over_cap: u64 = 0;
    loop {
        let (stream, _peer) = match listener.accept().await {
            Ok(pair) => {
                accept_errors = 0;
                pair
            }
            Err(e) => {
                accept_errors = accept_errors.saturating_add(1);
                // Log the first error of a burst and then every 100th, not every retry.
                if accept_errors == 1 || accept_errors.is_multiple_of(100) {
                    eprintln!("[https] accept error (x{}): {}", accept_errors, e);
                }
                tokio::time::sleep(accept_error_backoff(&e)).await;
                continue;
            }
        };
        // Never wait for a slot here: a blocked accept loop hangs every filtered browser.
        let permit = match admit(crate::tuning::FILTER_CONNS.sem(), &overflow) {
            Admission::Filter(p) => p,
            other => {
                over_cap += 1;
                if over_cap == 1 || over_cap.is_multiple_of(1000) {
                    eprintln!(
                        "[https] {} connections open; new ones pass through unfiltered (x{})",
                        crate::tuning::FILTER_CONNS.size(),
                        over_cap
                    );
                }
                match other {
                    Admission::Passthrough(p) => {
                        let cfg = config.clone();
                        tokio::spawn(async move {
                            let _permit = p;
                            overflow_passthrough(stream, cfg).await;
                        });
                    }
                    _ => crate::sniblock::reset_now(stream),
                }
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let cfg = config.clone();
        let flt = filter.clone();
        let st = stats.clone();
        let ca_ref = ca.clone();
        let tls_ref = client_tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_client(stream, cfg, flt, st, ca_ref, tls_ref).await;
        });
    }
}

/// Out of file descriptors: back off long enough for connections to close instead of
/// spinning on `accept` (F7). Other accept errors are transient (e.g. ECONNABORTED).
pub(crate) fn accept_error_backoff(e: &std::io::Error) -> Duration {
    match e.raw_os_error() {
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOBUFS) | Some(libc::ENOMEM) => {
            Duration::from_millis(100)
        }
        _ => Duration::from_millis(5),
    }
}

/// Raises the soft open-file limit to the hard limit so busy browsing does not hit EMFILE.
pub(crate) fn raise_nofile_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain libc calls with a valid, initialised struct.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            let want = libc::rlimit {
                rlim_cur: lim.rlim_max,
                rlim_max: lim.rlim_max,
            };
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &want);
        }
    }
}

fn build_upstream_tls_config() -> ClientConfig {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    // Request HTTP/1.1 upstream so our HTTP/1.1 inspector and CSS injector work cleanly.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    // Reuse TLS 1.3 session tickets across Google/YouTube/Facebook/Instagram/X/Reddit.
    cfg.resumption = rustls::client::Resumption::in_memory_sessions(1024);
    cfg
}

fn base_webpki_verifier() -> Arc<dyn rustls::client::danger::ServerCertVerifier> {
    static VERIFIER: std::sync::OnceLock<Arc<dyn rustls::client::danger::ServerCertVerifier>> =
        std::sync::OnceLock::new();
    VERIFIER
        .get_or_init(|| {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            rustls::client::WebPkiServerVerifier::builder(Arc::new(root_store))
                .build()
                .expect("WebPkiServerVerifier build")
        })
        .clone()
}

/// Verifies the upstream server certificate against the real `target_host` even when
/// the TLS ClientHello SNI was spoofed to bypass ISP DPI.
#[derive(Debug)]
struct SniSpoofCertVerifier {
    inner: Arc<dyn rustls::client::danger::ServerCertVerifier>,
    real_server_name: ServerName<'static>,
}

impl rustls::client::danger::ServerCertVerifier for SniSpoofCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.real_server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn build_spoof_upstream_tls_config(real_server_name: ServerName<'static>) -> ClientConfig {
    let verifier = Arc::new(SniSpoofCertVerifier {
        inner: base_webpki_verifier(),
        real_server_name,
    });
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg
}

/// Recovers original destination IP:port redirected by iptables `REDIRECT` via `SO_ORIGINAL_DST`.
pub fn get_original_dst(stream: &TcpStream) -> Option<SocketAddr> {
    let fd = stream.as_raw_fd();

    // Try IPv4 SO_ORIGINAL_DST first
    // SAFETY: `getsockopt` fills a zeroed sockaddr buffer we own, with its length passed in; the result is validated before use.
    unsafe {
        let mut addr4: libc::sockaddr_in = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let ret = libc::getsockopt(
            fd,
            libc::SOL_IP,
            SO_ORIGINAL_DST,
            &mut addr4 as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if ret == 0 && addr4.sin_family as libc::c_int == libc::AF_INET {
            let ip = Ipv4Addr::from(u32::from_be(addr4.sin_addr.s_addr));
            let port = u16::from_be(addr4.sin_port);
            if port != 0 {
                return Some(SocketAddr::new(IpAddr::V4(ip), port));
            }
        }
    }

    // Fallback to IPv6 IP6T_SO_ORIGINAL_DST
    // SAFETY: `getsockopt` fills a zeroed sockaddr buffer we own, with its length passed in; the result is validated before use.
    unsafe {
        let mut addr6: libc::sockaddr_in6 = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        let ret = libc::getsockopt(
            fd,
            libc::SOL_IPV6,
            IP6T_SO_ORIGINAL_DST,
            &mut addr6 as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if ret == 0 && addr6.sin6_family as libc::c_int == libc::AF_INET6 {
            let ip6 = Ipv6Addr::from(addr6.sin6_addr.s6_addr);
            let port = u16::from_be(addr6.sin6_port);
            if port != 0 {
                if let Some(v4) = ip6.to_ipv4_mapped() {
                    return Some(SocketAddr::new(IpAddr::V4(v4), port));
                }
                return Some(SocketAddr::new(IpAddr::V6(ip6), port));
            }
        }
    }

    None
}

/// Peeks the first bytes of a new connection without consuming them. A ClientHello with
/// post-quantum key shares, GREASE ECH and PSK can exceed 2 KiB and Chrome randomises
/// extension order, so for TLS keep peeking until the whole first record is in (up to
/// 16 KiB, within 5 s) before the SNI is parsed (F12b). `None` on EOF, error or timeout.
async fn peek_initial_bytes(client: &TcpStream) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; PEEK_MAX];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut n = match tokio::time::timeout_at(deadline, client.peek(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return None,
        Ok(Ok(n)) => n,
    };
    if is_tls_client_hello(&buf[..n]) {
        let want = tls_first_record_len(&buf[..n]).min(PEEK_MAX);
        while n < want && tokio::time::Instant::now() < deadline {
            // `peek` returns at once while any data is queued, so pace the re-checks.
            tokio::time::sleep(Duration::from_millis(5)).await;
            match tokio::time::timeout_at(deadline, client.peek(&mut buf)).await {
                Ok(Ok(m)) => n = n.max(m),
                _ => break,
            }
        }
    }
    buf.truncate(n);
    Some(buf)
}

async fn handle_client(
    client: TcpStream,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    ca: Arc<CaAuthority>,
    client_tls: Arc<ClientConfig>,
) -> std::io::Result<()> {
    let _ = client.set_nodelay(true);
    set_tcp_keepalive(&client);
    let orig_dst = get_original_dst(&client);
    // Looked up once, off the runtime and with no lock held, then passed down.
    let client_uid = connection_uid(&client, orig_dst).await;
    // Scam warning page: a browser sent here by the DNS sinkhole answer. Never dialed upstream.
    if let Some(d) = orig_dst.filter(|d| crate::scam::is_sinkhole(d.ip())) {
        return handle_scam_sinkhole(
            client,
            d.port(),
            client_uid,
            config,
            filter,
            stats,
            ca,
            client_tls,
        )
        .await;
    }
    handle_client_to(
        client, orig_dst, None, client_uid, config, filter, stats, ca, client_tls,
    )
    .await
}

/// UID of the app socket on the other end of an accepted (redirected) connection: the
/// socket whose local address is our peer and whose remote address is the original
/// destination (our own address for a direct connection).
pub(crate) async fn connection_uid(
    client: &TcpStream,
    orig_dst: Option<SocketAddr>,
) -> Option<u32> {
    let peer = client.peer_addr().ok()?;
    let remote = orig_dst.or_else(|| client.local_addr().ok())?;
    crate::sockdiag::tcp_uid_async(peer, remote).await
}

/// `handle_client` once the original destination is known (`None` = dial the host by name,
/// on `name_port` when given, else the scheme's default port).
#[allow(clippy::too_many_arguments)]
async fn handle_client_to(
    client: TcpStream,
    orig_dst: Option<SocketAddr>,
    name_port: Option<u16>,
    client_uid: Option<u32>,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    ca: Arc<CaAuthority>,
    client_tls: Arc<ClientConfig>,
) -> std::io::Result<()> {
    let (enabled, mitm_enabled, http_port, api_port) = {
        let cfg = config.read().await;
        (
            cfg.enabled,
            cfg.https_mitm_effective(),
            cfg.http_port,
            cfg.api_port,
        )
    };

    // Guard against redirect loops back into our own ports.
    if let Some(dst) = orig_dst {
        if dst.ip().is_loopback() && (dst.port() == http_port || dst.port() == api_port) {
            return Ok(());
        }
    }

    // Peek initial bytes to distinguish TLS ClientHello vs plain HTTP vs raw TCP.
    let Some(peek_buf) = peek_initial_bytes(&client).await else {
        return Ok(());
    };
    let head = &peek_buf[..];

    if is_tls_client_hello(head) {
        let sni = parse_tls_sni(head);
        let (proxy_target, skip_mitm) = {
            let cfg = config.read().await;
            let has_proxy_rules = !cfg.sni_proxy_rules.is_empty();
            let proxy_target = if has_proxy_rules {
                match_sni_proxy(sni.as_deref(), client_uid, &cfg.sni_proxy_rules)
            } else {
                None
            };
            // An empty browser list means "MITM nobody", as in iptables.sh; only SNI-proxy app
            // UIDs reach us then, and their non-matching hosts must pass through (finding 14).
            let uid_allowed_mitm = !cfg.https_uids.is_empty()
                && client_uid
                    .map(|u| cfg.https_uids.contains(&u))
                    .unwrap_or(false);
            let skip = if proxy_target.is_some() {
                false
            } else if !enabled || !mitm_enabled || !uid_allowed_mitm {
                true
            } else if let Some(ref host) = sni {
                let norm_host = host.trim().trim_end_matches('.');
                let has_sni_spoof = cfg.sni_spoof_rules.iter().any(|r| {
                    r.enabled
                        && !r.spoof_sni.trim().is_empty()
                        && host_matches_domain(norm_host, &r.domain)
                });
                if has_sni_spoof {
                    false
                } else {
                    is_direct_passthrough_sni(host, &cfg.https_skip_domains)
                        || is_auto_passthrough_host(host)
                }
            } else {
                false
            };
            (proxy_target, skip)
        };

        if let Some(proxy_addr) = proxy_target {
            if let Some(uid) = client_uid.filter(|&u| u >= 10000) {
                stats.record_app_hit(uid, false);
            }
            stats.record_country(Some(proxy_addr.ip()), sni.as_deref().unwrap_or(""));
            let mut client = client;
            let mut upstream =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(proxy_addr))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "sni proxy connect timeout",
                        )
                    })??;
            let _ = upstream.set_nodelay(true);
            set_tcp_keepalive(&upstream);
            tunnel_bidirectional(&mut client, &mut upstream, PASSTHROUGH_IDLE_TIMEOUT).await;
            return Ok(());
        }

        if skip_mitm {
            if let Some(uid) = client_uid.filter(|&u| u >= 10000) {
                stats.record_app_hit(uid, false);
            }
            if let Some(ref host) = sni {
                stats.record_country(orig_dst.map(|d| d.ip()), host);
            }
            return passthrough_tcp(
                client,
                &config,
                orig_dst,
                sni.as_deref(),
                name_port.unwrap_or(443),
                client_uid,
            )
            .await;
        }
        handle_https_mitm(
            client,
            orig_dst,
            name_port.unwrap_or(443),
            client_uid,
            sni,
            config,
            filter,
            stats,
            ca,
            client_tls,
        )
        .await
    } else if is_http_request(head) && enabled {
        handle_plain_http(
            client,
            orig_dst,
            name_port.unwrap_or(80),
            client_uid,
            config,
            filter,
            stats,
        )
        .await
    } else {
        if let Some(uid) = client_uid.filter(|&u| u >= 10000) {
            stats.record_app_hit(uid, false);
        }
        passthrough_tcp(
            client,
            &config,
            orig_dst,
            None,
            name_port.unwrap_or(80),
            client_uid,
        )
        .await
    }
}

/// What a connection to the scam sinkhole address gets (see `src/scam.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkholeRoute {
    /// The host is no longer blocked (allowed meanwhile, lists changed): normal handling,
    /// dialing the host by name (the browser may still hold the sinkhole address in its cache).
    Normal,
    /// Blocked scam host and the page is on: serve the warning page / blocked responses here.
    Page,
    /// Anything else: close, like a blocked connection.
    Close,
}

fn sinkhole_route(
    filter: &FilterEngine,
    host: &str,
    enabled: bool,
    page_on: bool,
    mitm_on: bool,
    uid_filtered: bool,
) -> SinkholeRoute {
    if host.is_empty() {
        return SinkholeRoute::Close;
    }
    if !enabled || !filter.check_domain(host).blocked {
        return SinkholeRoute::Normal;
    }
    if page_on && mitm_on && uid_filtered && filter.is_scam_domain(host) {
        SinkholeRoute::Page
    } else {
        SinkholeRoute::Close
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_scam_sinkhole(
    client: TcpStream,
    orig_port: u16,
    client_uid: Option<u32>,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    ca: Arc<CaAuthority>,
    client_tls: Arc<ClientConfig>,
) -> std::io::Result<()> {
    let Some(peek_buf) = peek_initial_bytes(&client).await else {
        return Ok(());
    };
    let is_tls = is_tls_client_hello(&peek_buf);
    let host = if is_tls {
        parse_tls_sni(&peek_buf)
    } else if is_http_request(&peek_buf) {
        extract_host_from_raw_http(&peek_buf).map(|h| parse_host_header(&h).0.to_string())
    } else {
        None
    };
    let host = host
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default();
    let route = {
        let cfg = config.read().await;
        let uid_filtered = client_uid.is_some_and(|u| cfg.https_uids.contains(&u));
        sinkhole_route(
            &filter,
            &host,
            cfg.enabled,
            cfg.scam_warning_page,
            cfg.https_mitm_effective(),
            uid_filtered,
        )
    };
    match route {
        SinkholeRoute::Normal => {
            // Dial the host by name, on the port the browser asked for.
            handle_client_to(
                client,
                None,
                Some(orig_port),
                client_uid,
                config,
                filter,
                stats,
                ca,
                client_tls,
            )
            .await
        }
        SinkholeRoute::Close => Ok(()),
        SinkholeRoute::Page => {
            if is_tls {
                let Ok(server_cfg) = ca.server_config_for_host(&host) else {
                    return Ok(());
                };
                let acceptor = TlsAcceptor::from(server_cfg);
                let Ok(Ok(tls)) =
                    tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(client)).await
                else {
                    return Ok(());
                };
                serve_scam_page(
                    ConnBuf::new(tls),
                    "https",
                    &host,
                    orig_port,
                    client_uid,
                    &config,
                    &filter,
                    &stats,
                )
                .await
            } else {
                serve_scam_page(
                    ConnBuf::new(client),
                    "http",
                    &host,
                    orig_port,
                    client_uid,
                    &config,
                    &filter,
                    &stats,
                )
                .await
            }
        }
    }
}

/// One request on the sinkhole connection, answered by the daemon itself (never forwarded):
/// the warning page for a top-level page load, the bypass endpoint, a blocked response for
/// everything else. The connection closes after the answer.
#[allow(clippy::too_many_arguments)]
async fn serve_scam_page<S: AsyncRead + AsyncWrite + Unpin>(
    mut conn: ConnBuf<S>,
    scheme: &str,
    host: &str,
    port: u16,
    client_uid: Option<u32>,
    config: &SharedConfig,
    filter: &Arc<FilterEngine>,
    stats: &Arc<Stats>,
) -> std::io::Result<()> {
    conn.set_timeout(Some(Duration::from_secs(15)));
    let Some(raw) = conn.read_headers().await? else {
        return Ok(());
    };
    let Some(req) = ParsedHeaders::parse(&raw) else {
        return Ok(());
    };
    let mut parts = req.first_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    // The Host header must name the host the connection was routed for.
    let req_host = req
        .get("host")
        .map(|h| {
            parse_host_header(h)
                .0
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    if req_host != host {
        conn.inner.write_all(b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
        let _ = conn.inner.flush().await;
        return Ok(());
    }
    let lang = crate::scam::pick_lang(req.get("accept-language"));
    let nonce = generate_csp_nonce();
    let path_only = target.split('#').next().unwrap_or("/");

    if method.eq_ignore_ascii_case("POST") && path_only == crate::scam::BYPASS_PATH {
        let len = req.content_length().unwrap_or(0);
        let body = if req.is_chunked() || len > 1024 {
            Vec::new()
        } else if len > 0 {
            conn.read_exact_vec(len).await.unwrap_or_default()
        } else {
            Vec::new()
        };
        // A site on a non-default port has that port in its Origin.
        let origin_ok = crate::scam::bypass_request_ok(
            scheme,
            &crate::scam::origin_authority(scheme, host, Some(port)),
            req.get("origin"),
            req.get("sec-fetch-site"),
            req.get("content-type"),
        );
        let parsed = crate::scam::parse_bypass_body(&body);
        // The token is used up even when the origin check fails.
        let path = parsed
            .as_ref()
            .and_then(|(tok, action)| {
                if *action == crate::scam::BypassAction::CloseTab {
                    crate::scam::take_close_token(tok, host)
                } else {
                    crate::scam::take_token(tok, host)
                }
            })
            .filter(|_| origin_ok);
        if let (Some(path), Some((_, crate::scam::BypassAction::CloseTab))) =
            (path.as_ref(), parsed.as_ref())
        {
            // "Close tab": only for the browser that asked, only while it is in front.
            let target = match client_uid {
                Some(uid) => crate::tabclose::close_package_for(Some(uid))
                    .await
                    .map(|p| (uid, p)),
                None => None,
            };
            let ready = match &target {
                Some((uid, pkg)) => crate::tabclose::check_focus(*uid, pkg).await.is_ok(),
                None => false,
            };
            if ready {
                // Answer first (the page stays as it is), then close the tab.
                conn.inner
                    .write_all(&crate::scam::no_content_response())
                    .await?;
                let _ = conn.inner.flush().await;
                drop(conn);
                if let Some((uid, pkg)) = target {
                    match crate::tabclose::send_close_keys(uid, &pkg).await {
                        Ok(()) => eprintln!("[scam] closed the warning page tab for {}", host),
                        Err(e) => eprintln!("[scam] close tab for {} not done: {:?}", host, e),
                    }
                }
            } else {
                // Not possible right now: show the page again (fresh buttons).
                eprintln!(
                    "[scam] close tab for {} refused (browser not in front)",
                    host
                );
                conn.inner
                    .write_all(&crate::scam::redirect_response(path))
                    .await?;
                let _ = conn.inner.flush().await;
            }
            return Ok(());
        }
        let resp = match (path, parsed.map(|(_, a)| a)) {
            (Some(path), Some(crate::scam::BypassAction::Temporary)) => {
                crate::scam::allow_temporarily(host);
                eprintln!("[scam] {} allowed for 1 hour from the warning page", host);
                crate::scam::redirect_response(&path)
            }
            (Some(path), Some(crate::scam::BypassAction::AllowList)) => {
                {
                    let mut cfg = config.write().await;
                    if !cfg
                        .custom_allow
                        .iter()
                        .any(|r| r.trim().eq_ignore_ascii_case(host))
                    {
                        cfg.custom_allow.push(host.to_string());
                        let _ = cfg.save();
                    }
                }
                let flt = filter.clone();
                let shared = config.clone();
                let _ = tokio::task::spawn_blocking(move || flt.load_from_shared(&shared)).await;
                eprintln!(
                    "[scam] {} added to the allow list from the warning page",
                    host
                );
                crate::scam::redirect_response(&path)
            }
            _ => crate::scam::html_response(
                "403 Forbidden",
                &crate::scam::render_expired(lang, host, &nonce),
                &nonce,
            ),
        };
        conn.inner.write_all(&resp).await?;
        let _ = conn.inner.flush().await;
        return Ok(());
    }

    // The browser can send this request on a connection it opened before "Continue anyway" /
    // "Add to allow list" took effect (a spare connection opened on the tap). The host is not
    // blocked any more, so send the browser to the same URL again: its new connection gets the
    // normal handling instead of the warning page again.
    if !filter.check_domain(host).blocked {
        conn.inner
            .write_all(&crate::scam::retry_response(&target))
            .await?;
        let _ = conn.inner.flush().await;
        return Ok(());
    }
    let full_url = format!(
        "{}://{}{}",
        scheme,
        crate::scam::origin_authority(scheme, host, Some(port)),
        crate::scam::safe_path(path_only)
    );
    if crate::scam::is_speculative(
        req.get("sec-purpose"),
        req.get("purpose")
            .or(req.get("x-purpose"))
            .or(req.get("x-moz")),
    ) {
        // Prefetch / prerender: no page, no tokens, not counted. The real navigation that
        // may follow gets the page.
        conn.inner
            .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n")
            .await?;
        let _ = conn.inner.flush().await;
        return Ok(());
    }
    if crate::scam::is_document_request(&method, req.get("sec-fetch-dest"), req.get("accept")) {
        let token = crate::scam::issue_token(host, &target);
        let close_token = match crate::tabclose::close_package_for(client_uid).await {
            Some(_) => crate::scam::issue_close_token(host, &target),
            None => None,
        };
        let page =
            crate::scam::render_page(lang, host, token.as_deref(), close_token.as_deref(), &nonce);
        crate::scam::note_page_shown();
        stats.record_https_for(
            host,
            logged_url(stats, &full_url).as_deref(),
            true,
            Some("scam_page"),
            0,
            client_uid,
        );
        if let Some(uid) = client_uid.filter(|&u| u >= 10_000) {
            stats.record_app_hit(uid, true);
        }
        conn.inner
            .write_all(&crate::scam::html_response("200 OK", &page, &nonce))
            .await?;
    } else {
        stats.record_https_for(
            host,
            logged_url(stats, &full_url).as_deref(),
            true,
            Some("scam_list"),
            0,
            client_uid,
        );
        let r = build_blocked_response(&target, req.get("accept"), false);
        conn.inner.write_all(&r).await?;
    }
    let _ = conn.inner.flush().await;
    Ok(())
}

async fn passthrough_tcp(
    mut client: TcpStream,
    config: &SharedConfig,
    orig_dst: Option<SocketAddr>,
    fallback_host: Option<&str>,
    default_port: u16,
    client_uid: Option<u32>,
) -> std::io::Result<()> {
    let mut upstream =
        connect_upstream_tcp(config, orig_dst, fallback_host, default_port, client_uid).await?;
    tunnel_bidirectional(&mut client, &mut upstream, PASSTHROUGH_IDLE_TIMEOUT).await;
    Ok(())
}

/// Private, loopback, link-local, CGNAT (100.64/10), ULA (fc00::/7) and link-local v6 addresses.
fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_lan_ip(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

async fn connect_upstream_tcp(
    config: &SharedConfig,
    orig_dst: Option<SocketAddr>,
    fallback_host: Option<&str>,
    default_port: u16,
    client_uid: Option<u32>,
) -> std::io::Result<TcpStream> {
    // LAN / link-local / ULA / CGNAT destinations are always dialed directly, never through the
    // remote SOCKS/HTTP proxy (finding 4): the router / NAS / printer is on the phone's network.
    let local_dst = orig_dst.is_some_and(|d| is_lan_ip(d.ip()))
        || fallback_host
            .and_then(|h| {
                h.trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .parse::<IpAddr>()
                    .ok()
            })
            .is_some_and(is_lan_ip);
    let (proxy_cfg, direct_mark) = {
        let cfg = config.read().await;
        let proto = cfg.proxy.protocol.to_ascii_lowercase();
        // Apps kept out of WireGuard (exclude list, or not on the include list): what IHateAds fetches for them
        // is dialed with a socket owned by the app, so it leaves the way the app's own traffic
        // does (outside the tunnel) instead of the way the daemon's traffic does.
        let direct_mark = if wg_direct_app(&cfg.proxy, client_uid) && crate::proxy::is_wg_active() {
            client_uid
        } else {
            None
        };
        let proxy_cfg = if !local_dst
            && cfg.proxy.enabled
            && cfg.proxy.route_https
            && (proto == "socks5" || proto == "http")
        {
            Some(cfg.proxy.clone())
        } else {
            None
        };
        (proxy_cfg, direct_mark)
    };

    let stream = if let Some(ref pcfg) = proxy_cfg {
        let target_port = orig_dst.map(|d| d.port()).unwrap_or(default_port);
        let target_host = match fallback_host {
            Some(h) if !h.trim().is_empty() => h.trim().to_string(),
            _ => match orig_dst {
                Some(dst) => dst.ip().to_string(),
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "no original destination or host",
                    ));
                }
            },
        };
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            crate::proxy::connect_via_proxy(pcfg, &target_host, target_port),
        )
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy connect timeout"))??
    } else if let Some(dst) = orig_dst {
        if let Some(host) = fallback_host
            .map(str::trim)
            .filter(|h| !h.is_empty() && h.parse::<IpAddr>().is_err())
        {
            connect_with_happy_eyeballs(dst, host, direct_mark).await?
        } else {
            tokio::time::timeout(NO_SNI_CONNECT_TIMEOUT, tcp_connect_marked(dst, direct_mark))
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream connect timeout")
                })??
        }
    } else if let Some(host) = fallback_host {
        let (host_only, host_port) = parse_host_header(host);
        if host_only.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "empty fallback host",
            ));
        }
        let addr = format!("{}:{}", host_only, host_port.unwrap_or(default_port));
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            tcp_connect_host_marked(&addr, direct_mark),
        )
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream connect timeout")
        })??
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no original destination or host",
        ));
    };
    let _ = stream.set_nodelay(true);
    set_tcp_keepalive(&stream);
    Ok(stream)
}

/// True when the WireGuard routing sends `uid`'s own traffic outside the tunnel: in exclude
/// mode it is on `proxy.vpn_exclude_uids`, in include mode it is NOT on `proxy.vpn_include_uids`
/// (issue #33). Only for app UIDs of an enabled WireGuard proxy. Matched by app id, so clones
/// and work-profile copies count too. What IHateAds fetches or resolves for such an app then
/// leaves the same way (outside the tunnel); wireguard.sh lets the daemon's app-owned sockets
/// out directly in both modes.
pub(crate) fn wg_direct_app(proxy: &crate::config::ProxyConfig, uid: Option<u32>) -> bool {
    let Some(uid) = uid else {
        return false;
    };
    if uid % 100_000 < 10_000 || !proxy.enabled || !proxy.protocol.eq_ignore_ascii_case("wireguard")
    {
        return false;
    }
    let same_app = |u: &u32| u % 100_000 == uid % 100_000;
    if proxy.vpn_mode == "include" {
        !proxy.vpn_include_uids.iter().any(same_app)
    } else {
        proxy.vpn_exclude_uids.iter().any(same_app)
    }
}

/// `TcpStream::connect`, or with `owner` set, through a socket created under that app UID
/// (`sniblock::FsUidGuard`; the GID stays the daemon's, so no IHateAds redirect applies to
/// it). Its traffic then follows the app's routing, e.g. outside the WireGuard tunnel for an
/// app on the "No VPN" list. (A socket mark would not do: Android's netd rewrites the
/// network part of the mark on `connect`.)
async fn tcp_connect_marked(addr: SocketAddr, owner: Option<u32>) -> std::io::Result<TcpStream> {
    if owner.is_none() {
        return TcpStream::connect(addr).await;
    }
    let sock = {
        let _owner = crate::sniblock::FsUidGuard::enter(owner);
        if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        }
    };
    sock.connect(addr).await
}

/// `host:port` variant of `tcp_connect_marked`: resolves, then tries each address in turn.
async fn tcp_connect_host_marked(addr: &str, mark: Option<u32>) -> std::io::Result<TcpStream> {
    if mark.is_none() {
        return TcpStream::connect(addr).await;
    }
    let mut last_err = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no address");
    for a in tokio::net::lookup_host(addr).await? {
        match tcp_connect_marked(a, mark).await {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Delay between starting successive connection attempts (RFC 8305 "connection attempt delay").
const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);
/// How long to prefer IPv4 after the original IPv6 destination failed or stalled.
const V6_BROKEN_FOR: Duration = Duration::from_secs(10 * 60);
/// An IPv6 attempt still pending this long when IPv4 wins counts as "IPv6 broken".
const V6_STALL_THRESHOLD: Duration = Duration::from_secs(1);
/// Max number of alternate addresses tried besides the original destination.
const HAPPY_EYEBALLS_MAX_ALTS: usize = 4;

/// Process-wide "IPv6 looks broken until" marker, in ms since `he_clock_base()`; 0 = not broken.
static V6_BROKEN_UNTIL_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn he_clock_base() -> std::time::Instant {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *BASE.get_or_init(std::time::Instant::now)
}

fn he_now_ms() -> u64 {
    he_clock_base().elapsed().as_millis().min(u64::MAX as u128) as u64
}

fn v6_marked_broken() -> bool {
    let until = V6_BROKEN_UNTIL_MS.load(std::sync::atomic::Ordering::Relaxed);
    until != 0 && he_now_ms() < until
}

fn mark_v6_broken(broken: bool) {
    let v = if broken {
        he_now_ms()
            .saturating_add(V6_BROKEN_FOR.as_millis() as u64)
            .max(1)
    } else {
        0
    };
    V6_BROKEN_UNTIL_MS.store(v, std::sync::atomic::Ordering::Relaxed);
}

/// Orders alternates for racing: the family other than `dst`'s first, then interleaved
/// (RFC 8305 section 4), capped at `HAPPY_EYEBALLS_MAX_ALTS`.
fn order_happy_eyeballs_alts(dst: SocketAddr, addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut other: Vec<SocketAddr> = Vec::new();
    let mut same: Vec<SocketAddr> = Vec::new();
    for a in addrs {
        if a == dst || other.contains(&a) || same.contains(&a) {
            continue;
        }
        if a.is_ipv6() == dst.is_ipv6() {
            same.push(a);
        } else {
            other.push(a);
        }
    }
    let mut out = Vec::with_capacity(HAPPY_EYEBALLS_MAX_ALTS);
    let (mut oi, mut si) = (other.into_iter(), same.into_iter());
    loop {
        let (o, s) = (oi.next(), si.next());
        if o.is_none() && s.is_none() {
            break;
        }
        out.extend(o);
        out.extend(s);
    }
    out.truncate(HAPPY_EYEBALLS_MAX_ALTS);
    out
}

/// Connects to the browser's original destination while racing the host's other addresses
/// (net-mitm audit F6). The browser's own Happy Eyeballs cannot help here: its connect to
/// us always succeeds at once. DNS starts immediately, attempts are staggered by 250 ms,
/// and a broken IPv6 path is remembered for 10 minutes so later connections try IPv4 first.
async fn connect_with_happy_eyeballs(
    dst: SocketAddr,
    host: &str,
    mark: Option<u32>,
) -> std::io::Result<TcpStream> {
    let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let host_owned = host.to_string();
    let port = dst.port();
    let lookup = async move {
        match tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::lookup_host((host_owned.as_str(), port)),
        )
        .await
        {
            Ok(Ok(addrs)) => addrs.collect::<Vec<_>>(),
            _ => Vec::new(),
        }
    };
    tokio::pin!(lookup);

    let mut set: tokio::task::JoinSet<(SocketAddr, std::io::Result<TcpStream>)> =
        tokio::task::JoinSet::new();
    let start_attempt = |set: &mut tokio::task::JoinSet<_>, addr: SocketAddr| {
        set.spawn(async move {
            let r = tokio::time::timeout_at(deadline, tcp_connect_marked(addr, mark))
                .await
                .unwrap_or_else(|_| {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream connect timeout",
                    ))
                });
            (addr, r)
        });
    };

    // With IPv6 known broken, the original v6 destination waits behind the IPv4 alternates.
    let defer_dst = dst.is_ipv6() && v6_marked_broken();
    let mut dst_started_at: Option<tokio::time::Instant> = None;
    let mut dst_failed = false;
    if !defer_dst {
        start_attempt(&mut set, dst);
        dst_started_at = Some(tokio::time::Instant::now());
    }
    let mut queue: std::collections::VecDeque<SocketAddr> = std::collections::VecDeque::new();
    let mut lookup_done = false;
    let mut next_start = tokio::time::Instant::now() + HAPPY_EYEBALLS_STAGGER;
    let mut last_err: Option<std::io::Error> = None;

    loop {
        if set.is_empty() && queue.is_empty() && lookup_done {
            if dst_started_at.is_none() {
                start_attempt(&mut set, dst);
                dst_started_at = Some(tokio::time::Instant::now());
                continue;
            }
            break;
        }
        tokio::select! {
            biased;
            Some(joined) = set.join_next(), if !set.is_empty() => {
                match joined {
                    Ok((addr, Ok(stream))) => {
                        set.abort_all();
                        if dst.is_ipv6() {
                            if addr.is_ipv6() {
                                mark_v6_broken(false);
                            } else if defer_dst
                                || dst_failed
                                || dst_started_at
                                    .map(|t| t.elapsed() >= V6_STALL_THRESHOLD)
                                    .unwrap_or(false)
                            {
                                mark_v6_broken(true);
                            }
                        }
                        return Ok(stream);
                    }
                    Ok((addr, Err(e))) => {
                        if addr == dst {
                            dst_failed = true;
                        }
                        last_err = Some(e);
                        // A failed attempt starts the next one right away.
                        next_start = tokio::time::Instant::now();
                    }
                    Err(_) => {}
                }
            }
            addrs = &mut lookup, if !lookup_done => {
                lookup_done = true;
                queue.extend(order_happy_eyeballs_alts(dst, addrs));
                if defer_dst {
                    queue.push_back(dst);
                    dst_started_at = None;
                }
                if set.is_empty() {
                    next_start = tokio::time::Instant::now();
                }
            }
            _ = tokio::time::sleep_until(next_start), if !queue.is_empty() => {
                if let Some(addr) = queue.pop_front() {
                    if addr == dst {
                        dst_started_at = Some(tokio::time::Instant::now());
                    }
                    start_attempt(&mut set, addr);
                }
                next_start = tokio::time::Instant::now() + HAPPY_EYEBALLS_STAGGER;
            }
            _ = tokio::time::sleep_until(deadline) => break,
        }
    }
    set.abort_all();
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream connect timeout")
    }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_https_mitm(
    client: TcpStream,
    orig_dst: Option<SocketAddr>,
    default_port: u16,
    client_uid: Option<u32>,
    sni: Option<String>,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    ca: Arc<CaAuthority>,
    client_tls: Arc<ClientConfig>,
) -> std::io::Result<()> {
    let target_host = match sni {
        Some(ref s) if !s.is_empty() => s.clone(),
        _ => match orig_dst {
            Some(dst) => dst.ip().to_string(),
            None => return Ok(()),
        },
    };
    stats.record_country(orig_dst.map(|d| d.ip()), &target_host);

    let server_cfg = match ca.server_config_for_host(&target_host) {
        Ok(c) => c,
        Err(_) => {
            // Cannot sign cert for this host; fall back to raw TCP passthrough.
            return passthrough_tcp(
                client,
                &config,
                orig_dst,
                Some(&target_host),
                default_port,
                client_uid,
            )
            .await;
        }
    };

    let real_server_name = match ServerName::try_from(target_host.clone()) {
        Ok(sn) => sn,
        Err(_) => return Ok(()),
    };

    let spoofed_sni = {
        let cfg = config.read().await;
        match_sni_spoof(&target_host, client_uid, &cfg.sni_spoof_rules)
    };
    let (upstream_server_name, upstream_tls) = match spoofed_sni
        .as_deref()
        .and_then(|s| ServerName::try_from(s.to_string()).ok())
    {
        Some(spoof_sn) => (
            spoof_sn,
            Arc::new(build_spoof_upstream_tls_config(real_server_name)),
        ),
        None => (real_server_name, client_tls),
    };

    // Run client TLS accept and upstream TCP+TLS handshake concurrently to cut 1+ RTT.
    let acceptor = TlsAcceptor::from(server_cfg);
    let connector = TlsConnector::from(upstream_tls);

    let client_fut = async {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(client))
            .await
            .map_err(|_| {
                (
                    false,
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "client tls timeout"),
                )
            })?
            .map_err(|e| (false, e))
    };
    let upstream_fut = async {
        let upstream_tcp = connect_upstream_tcp(
            &config,
            orig_dst,
            Some(&target_host),
            default_port,
            client_uid,
        )
        .await
        .map_err(|e| (true, e))?;
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            connector.connect(upstream_server_name, upstream_tcp),
        )
        .await
        .map_err(|_| {
            (
                true,
                std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream tls timeout"),
            )
        })?
        .map_err(|e| (true, e))
    };

    let (client_tls_stream, upstream_tls_stream) = match tokio::try_join!(client_fut, upstream_fut)
    {
        Ok(pair) => pair,
        Err((is_upstream, e)) => {
            // A TLS failure we cannot fix by retrying the same way (upstream certificate the
            // Mozilla roots do not accept: LAN / self-signed / private CA / expired / mTLS /
            // no shared ALPN; or an app that rejects our CA): tunnel this host raw for a while
            // so the next attempt reaches the real server and the browser/app shows its own
            // error or works (finding 4).
            if should_auto_passthrough_after_tls_error(is_upstream, &e) {
                eprintln!(
                    "[https] {} TLS handshake for {} failed ({}); passing the host through untouched for 30 min",
                    if is_upstream { "upstream" } else { "client" },
                    target_host,
                    e
                );
                mark_auto_passthrough_host(&target_host);
            }
            return Ok(());
        }
    };

    let mut cbuf = ConnBuf::new(client_tls_stream);
    let mut ubuf = ConnBuf::new(upstream_tls_stream);

    // Inspect first decrypted bytes; if non-HTTP (e.g., H2 or custom binary protocol), passthrough cleanly.
    if cbuf.fill_more().await? == 0 {
        return Ok(());
    }
    if !is_http_request(&cbuf.buf) {
        ubuf.inner.write_all(&cbuf.buf).await?;
        cbuf.buf.clear();
        tunnel_bidirectional(&mut cbuf.inner, &mut ubuf.inner, UPGRADED_IDLE_TIMEOUT).await;
        return Ok(());
    }

    proxy_http1(
        &mut cbuf,
        &mut ubuf,
        "https",
        Some(&target_host),
        client_uid,
        &config,
        &filter,
        &stats,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_plain_http(
    client: TcpStream,
    orig_dst: Option<SocketAddr>,
    default_port: u16,
    client_uid: Option<u32>,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
) -> std::io::Result<()> {
    let mut cbuf = ConnBuf::new(client);
    if cbuf.fill_more().await? == 0 {
        return Ok(());
    }
    let fallback_host = extract_host_from_raw_http(&cbuf.buf);
    let upstream = connect_upstream_tcp(
        &config,
        orig_dst,
        fallback_host.as_deref(),
        default_port,
        client_uid,
    )
    .await?;
    let mut ubuf = ConnBuf::new(upstream);

    proxy_http1(
        &mut cbuf,
        &mut ubuf,
        "http",
        fallback_host.as_deref(),
        client_uid,
        &config,
        &filter,
        &stats,
    )
    .await
}

/// Enables TCP keepalive (idle 60 s, probe every 15 s, 4 probes) so a peer that vanished
/// without FIN/RST (network switch, NAT drop) is detected in about two minutes (F7).
fn set_tcp_keepalive(stream: &TcpStream) {
    let fd = stream.as_raw_fd();
    let opts: [(libc::c_int, libc::c_int, libc::c_int); 4] = [
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 60),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4),
    ];
    for (level, name, value) in opts {
        // SAFETY: `fd` is a live socket owned by `stream`; `value` outlives the call and the
        // length matches its type. Failure is harmless (keepalive stays at kernel defaults).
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

/// Milliseconds since `start` on tokio's clock (so paused-time tests work).
fn ms_since(start: tokio::time::Instant) -> u64 {
    start.elapsed().as_millis().min(u64::MAX as u128) as u64
}

/// Copies one direction of a tunnel, recording activity in `last_activity_ms`. On EOF it
/// half-closes the writer so the peer sees the FIN.
async fn tunnel_half<R, W>(
    r: &mut R,
    w: &mut W,
    last_activity_ms: &std::sync::atomic::AtomicU64,
    start: tokio::time::Instant,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    use std::sync::atomic::Ordering;
    let mut buf = vec![0u8; 65536];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = w.shutdown().await;
            return Ok(());
        }
        last_activity_ms.store(ms_since(start), Ordering::Relaxed);
        w.write_all(&buf[..n]).await?;
        w.flush().await?;
        last_activity_ms.store(ms_since(start), Ordering::Relaxed);
    }
}

/// Bidirectional tunnel with the lifetime limits `copy_bidirectional` lacks (F7): an error in
/// either direction ends both; after one direction reaches EOF the other gets at most
/// `TUNNEL_HALF_CLOSE_GRACE` of *inactivity*; and the tunnel closes after `idle` with no bytes either way.
async fn tunnel_bidirectional<A, B>(a: &mut A, b: &mut B, idle: Duration)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    use std::sync::atomic::{AtomicU64, Ordering};
    let start = tokio::time::Instant::now();
    let last = AtomicU64::new(0);
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let a_to_b = tunnel_half(&mut ar, &mut bw, &last, start);
    let b_to_a = tunnel_half(&mut br, &mut aw, &last, start);
    tokio::pin!(a_to_b);
    tokio::pin!(b_to_a);
    let idle_ms = idle.as_millis().min(u64::MAX as u128) as u64;
    let idle_watch = async {
        loop {
            let quiet = ms_since(start).saturating_sub(last.load(Ordering::Relaxed));
            if quiet >= idle_ms {
                return;
            }
            tokio::time::sleep(Duration::from_millis(idle_ms - quiet)).await;
        }
    };
    tokio::pin!(idle_watch);
    let remaining_half = tokio::select! {
        r = &mut a_to_b => r.map(|_| true),
        r = &mut b_to_a => r.map(|_| false),
        _ = &mut idle_watch => return,
    };
    match remaining_half {
        Err(_) => {}
        Ok(a_done) => {
            // Half-close grace is an *idle* timer (finding 11): it restarts whenever the
            // remaining direction moves bytes, so a slow but live response is never cut.
            let grace_ms = TUNNEL_HALF_CLOSE_GRACE.as_millis().min(u64::MAX as u128) as u64;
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
            if a_done {
                tokio::select! {
                    _ = &mut b_to_a => {}
                    _ = &mut grace => {}
                    _ = &mut idle_watch => {}
                }
            } else {
                tokio::select! {
                    _ = &mut a_to_b => {}
                    _ = &mut grace => {}
                    _ = &mut idle_watch => {}
                }
            }
        }
    }
}

/// Lightweight buffered async stream wrapper so header parsing never loses trailing body bytes.
struct ConnBuf<S> {
    inner: S,
    buf: Vec<u8>,
    /// Read timeout used by `fill_more` and the body copy helpers; `None` waits forever.
    timeout: Option<Duration>,
}

/// Initial `ConnBuf` capacity; it grows only when a request or response needs more.
const CONN_BUF_INITIAL: usize = 8 * 1024;
/// Largest single read into a `ConnBuf`.
const CONN_READ_CHUNK: usize = 32 * 1024;
/// Spare room below which a read first makes room for `CONN_READ_CHUNK`.
const CONN_READ_MIN_SPARE: usize = 4 * 1024;
/// Largest body `read_exact_vec` sizes up front (every caller bounds its length).
const EXACT_PREALLOC_MAX: usize = 64 * 1024 * 1024;

/// Reads at most `limit` bytes straight into the spare capacity of `out` (no stack copy).
/// Cancel-safe: bytes are appended only when the read completes.
async fn read_buf_limited<R: AsyncRead + Unpin>(
    r: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
    timeout: Option<Duration>,
) -> std::io::Result<usize> {
    let spare = out.capacity() - out.len();
    let limit = limit.min(spare).max(1);
    let mut lim = r.take(limit as u64);
    let fut = lim.read_buf(out);
    match timeout {
        Some(t) => tokio::time::timeout(t, fut)
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))?,
        None => fut.await,
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> ConnBuf<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(CONN_BUF_INITIAL),
            timeout: Some(CLIENT_IDLE_TIMEOUT),
        }
    }

    fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.timeout = timeout;
    }

    /// Reads more bytes into `buf`. Cancel-safe: bytes are appended only after `read` returns.
    async fn fill_more(&mut self) -> std::io::Result<usize> {
        if self.buf.capacity() - self.buf.len() < CONN_READ_MIN_SPARE {
            self.buf.reserve(CONN_READ_CHUNK);
        }
        read_buf_limited(
            &mut self.inner,
            &mut self.buf,
            CONN_READ_CHUNK,
            self.timeout,
        )
        .await
    }

    /// Reads until `\r\n\r\n`, returning the header block (without `\r\n\r\n`).
    /// Returns `Ok(None)` on clean EOF before any bytes.
    async fn read_headers(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(pos) = find_crlf2(&self.buf) {
                let headers = self.buf[..pos].to_vec();
                self.buf.drain(..pos + 4);
                return Ok(Some(headers));
            }
            if self.buf.len() > MAX_HEADER_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP headers too large",
                ));
            }
            let n = self.fill_more().await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF before end of HTTP headers",
                ));
            }
        }
    }

    /// Reads one CRLF-terminated line (including `\r\n`).
    async fn read_line(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            if let Some(pos) = find_crlf(&self.buf) {
                let line = self.buf[..pos + 2].to_vec();
                self.buf.drain(..pos + 2);
                return Ok(line);
            }
            if self.buf.len() > MAX_HEADER_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "line too long",
                ));
            }
            if self.fill_more().await? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading line",
                ));
            }
        }
    }

    /// Reads exactly `len` bytes into a Vec sized for them (callers bound `len`).
    async fn read_exact_vec(&mut self, len: usize) -> std::io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(len.min(EXACT_PREALLOC_MAX));
        self.read_exact_append(&mut out, len).await?;
        Ok(out)
    }

    /// Appends exactly `len` bytes to `out`: buffered bytes first, then reads straight into
    /// `out`'s spare capacity, so a body is copied once.
    async fn read_exact_append(&mut self, out: &mut Vec<u8>, len: usize) -> std::io::Result<()> {
        let take = len.min(self.buf.len());
        if take > 0 {
            out.extend_from_slice(&self.buf[..take]);
            self.buf.drain(..take);
        }
        let mut need = len - take;
        while need > 0 {
            if out.capacity() == out.len() {
                out.reserve(need.min(CONN_READ_CHUNK));
            }
            let n = read_buf_limited(&mut self.inner, out, need, self.timeout).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading body",
                ));
            }
            need -= n;
        }
        Ok(())
    }

    /// Streams exactly `len` bytes to `dst` and flushes it.
    async fn copy_exact_to<W: AsyncWrite + Unpin>(
        &mut self,
        len: usize,
        dst: &mut W,
    ) -> std::io::Result<()> {
        self.copy_exact_unflushed(len, dst).await?;
        dst.flush().await
    }

    /// Streams exactly `len` bytes to `dst`, reading through the connection's own buffer
    /// once any pre-buffered bytes in `self.buf` are written. `dst` is flushed only before a
    /// read that has to wait, so data never sits unsent while the upstream is quiet (streams,
    /// SSE, long-poll), but a burst that is already in is written without a flush per read.
    /// The caller flushes at the end.
    async fn copy_exact_unflushed<W: AsyncWrite + Unpin>(
        &mut self,
        mut len: usize,
        dst: &mut W,
    ) -> std::io::Result<()> {
        if len > 0 && !self.buf.is_empty() {
            let take = len.min(self.buf.len());
            dst.write_all(&self.buf[..take]).await?;
            self.buf.drain(..take);
            len -= take;
        }
        if len == 0 {
            return Ok(());
        }
        // `self.buf` is empty here: it doubles as the copy buffer (no per-call allocation).
        if self.buf.capacity() < CONN_READ_CHUNK {
            self.buf.reserve(CONN_READ_CHUNK);
        }
        while len > 0 {
            let n = match self.read_ready(len).await {
                Some(r) => r?,
                None => {
                    dst.flush().await?;
                    read_buf_limited(&mut self.inner, &mut self.buf, len, self.timeout).await?
                }
            };
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF copying fixed body",
                ));
            }
            let res = dst.write_all(&self.buf).await;
            self.buf.clear();
            res?;
            len -= n;
        }
        Ok(())
    }

    /// Streams everything up to the upstream's EOF (or an idle timeout) to `dst`, through
    /// the connection's own buffer; `dst` is flushed before a read that has to wait. The
    /// caller flushes at the end.
    async fn copy_until_eof_to<W: AsyncWrite + Unpin>(
        &mut self,
        dst: &mut W,
    ) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            dst.write_all(&self.buf).await?;
            self.buf.clear();
        }
        if self.buf.capacity() < CONN_READ_CHUNK {
            self.buf.reserve(CONN_READ_CHUNK);
        }
        loop {
            let n = match self.read_ready(CONN_READ_CHUNK).await {
                Some(r) => r?,
                None => {
                    dst.flush().await?;
                    read_buf_limited(
                        &mut self.inner,
                        &mut self.buf,
                        CONN_READ_CHUNK,
                        self.timeout,
                    )
                    .await?
                }
            };
            if n == 0 {
                return Ok(());
            }
            let res = dst.write_all(&self.buf).await;
            self.buf.clear();
            res?;
        }
    }

    /// Reads into `buf` only what is already available: `None` when a read would wait (then
    /// nothing was read). Cancel-safe like `read_buf`.
    async fn read_ready(&mut self, limit: usize) -> Option<std::io::Result<usize>> {
        use std::future::Future as _;
        use std::task::Poll;
        let spare = self.buf.capacity() - self.buf.len();
        let mut lim = (&mut self.inner).take(limit.min(spare).max(1) as u64);
        let mut fut = std::pin::pin!(lim.read_buf(&mut self.buf));
        std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
            Poll::Ready(r) => Poll::Ready(Some(r)),
            Poll::Pending => Poll::Ready(None),
        })
        .await
    }

    /// Streams a chunked transfer-encoded body verbatim to `dst` and flushes it. Like
    /// `copy_exact_unflushed`, `dst` is flushed before waiting for the next chunk, not after
    /// every chunk.
    async fn copy_chunked_to<W: AsyncWrite + Unpin>(&mut self, dst: &mut W) -> std::io::Result<()> {
        loop {
            if find_crlf(&self.buf).is_none() {
                dst.flush().await?;
            }
            let size_line = self.read_line().await?;
            dst.write_all(&size_line).await?;
            let chunk_size = parse_chunk_size_line(&size_line)?;

            if chunk_size == 0 {
                // Forward optional trailer headers until empty line `\r\n`
                loop {
                    let trailer = self.read_line().await?;
                    dst.write_all(&trailer).await?;
                    if trailer == b"\r\n" {
                        break;
                    }
                }
                return dst.flush().await;
            }

            // Copy chunk payload, then the trailing `\r\n` (checked, finding 9).
            self.copy_exact_unflushed(chunk_size, dst).await?;
            if self.buf.len() < 2 {
                dst.flush().await?;
            }
            self.expect_crlf().await?;
            dst.write_all(b"\r\n").await?;
        }
    }

    /// Consumes the CRLF that must follow a chunk's payload; anything else is a framing error.
    async fn expect_crlf(&mut self) -> std::io::Result<()> {
        let crlf = self.read_exact_vec(2).await?;
        if crlf != b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing CRLF after chunk",
            ));
        }
        Ok(())
    }

    /// Result of bounded chunked body buffering for HTML injection.
    /// `Overflow` preserves `buffered` bytes and leaves `next_chunk_size` + trailing `\r\n`
    /// unread on `self` so the caller can seamlessly fall back to chunked streaming passthrough.
    async fn read_chunked_bounded(
        &mut self,
        max_bytes: usize,
    ) -> std::io::Result<ChunkedReadResult> {
        let mut out = Vec::new();
        loop {
            let size_line = self.read_line().await?;
            let chunk_size = parse_chunk_size_line(&size_line)?;

            if chunk_size == 0 {
                loop {
                    let trailer = self.read_line().await?;
                    if trailer == b"\r\n" {
                        break;
                    }
                }
                return Ok(ChunkedReadResult::Complete(out));
            }

            if out.len().saturating_add(chunk_size) > max_bytes {
                return Ok(ChunkedReadResult::Overflow {
                    buffered: out,
                    next_chunk_size: chunk_size,
                });
            }
            // Grow by doubling, but never past `max_bytes` (the reserved budget).
            let need = out.len() + chunk_size;
            if need > out.capacity() {
                let target = need.max(out.capacity().saturating_mul(2)).min(max_bytes);
                out.reserve_exact(target - out.len());
            }
            self.read_exact_append(&mut out, chunk_size).await?;
            self.expect_crlf().await?;
        }
    }
}

/// [`redact_url_for_log`] only when the query log is on (it is the URL's only reader), so a
/// forwarded request costs no URL copy with logging off.
fn logged_url(stats: &Stats, url: &str) -> Option<String> {
    if stats.is_logging_enabled() {
        Some(redact_url_for_log(url))
    } else {
        None
    }
}

/// URL as written to the query log / `stats.json`: scheme, host and path only. The query string
/// and fragment (OAuth codes, reset tokens, searches, session ids) are dropped and very long
/// paths are cut, so decrypted secrets never reach flash (finding 5).
fn redact_url_for_log(url: &str) -> String {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    let base = &url[..end];
    const MAX: usize = 200;
    let mut out = if base.len() > MAX {
        let mut cut = MAX;
        while !base.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}…", &base[..cut])
    } else {
        base.to_string()
    };
    if end < url.len() && url.as_bytes()[end] == b'?' {
        out.push_str("?…");
    }
    out
}

/// Parses a chunk-size line (`1a;ext=1\r\n`): 1..=16 hex digits, no sign or junk, so a huge
/// size can never wrap (finding 9 / tester1 M2).
fn parse_chunk_size_line(line: &[u8]) -> std::io::Result<usize> {
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size");
    let text = std::str::from_utf8(line).map_err(|_| bad())?;
    let hex = text
        .split(';')
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == ' ' || c == '\t' || c == '\r' || c == '\n');
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let n = u64::from_str_radix(hex, 16).map_err(|_| bad())?;
    // Leave room for the +2 CRLF arithmetic anywhere downstream.
    let n = usize::try_from(n).map_err(|_| bad())?;
    n.checked_add(2).ok_or_else(bad)?;
    Ok(n)
}

enum ChunkedReadResult {
    Complete(Vec<u8>),
    Overflow {
        buffered: Vec<u8>,
        next_chunk_size: usize,
    },
}

/// Flushes already-buffered chunked bytes, copies the overflowing chunk payload + `\r\n`,
/// and streams all remaining chunks verbatim to `dst`.
async fn stream_chunked_overflow<S, W>(
    upstream: &mut ConnBuf<S>,
    dst: &mut W,
    buffered: &[u8],
    next_chunk_size: usize,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    W: AsyncWrite + Unpin,
{
    if !buffered.is_empty() {
        let hdr = format!("{:x}\r\n", buffered.len());
        dst.write_all(hdr.as_bytes()).await?;
        dst.write_all(buffered).await?;
        dst.write_all(b"\r\n").await?;
    }
    let next_hdr = format!("{:x}\r\n", next_chunk_size);
    dst.write_all(next_hdr.as_bytes()).await?;
    upstream.copy_exact_to(next_chunk_size, dst).await?;
    upstream.expect_crlf().await?;
    dst.write_all(b"\r\n").await?;
    upstream.copy_chunked_to(dst).await?;
    dst.flush().await?;
    Ok(())
}

struct ParsedHeaders {
    first_line: String,
    headers: Vec<(String, String)>,
    /// The block was not UTF-8 (obs-text such as Latin-1 file names): each byte was read as
    /// one char U+0000..U+00FF and `serialize` writes it back as that byte.
    latin1: bool,
}

impl ParsedHeaders {
    fn parse(raw: &[u8]) -> Option<Self> {
        let (text, latin1) = match std::str::from_utf8(raw) {
            Ok(t) => (std::borrow::Cow::Borrowed(t), false),
            Err(_) => (
                std::borrow::Cow::Owned(raw.iter().map(|&b| b as char).collect::<String>()),
                true,
            ),
        };
        let mut lines = text.split("\r\n");
        let first_line = lines.next()?.to_string();
        if first_line.is_empty() {
            return None;
        }
        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if line.starts_with([' ', '\t']) {
                // obs-fold: a continuation of the previous value, joined with one space.
                if let Some((_, v)) = headers.last_mut() {
                    let more = line.trim();
                    if !more.is_empty() {
                        v.push(' ');
                        v.push_str(more);
                    }
                }
                continue;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        Some(Self {
            first_line,
            headers,
            latin1,
        })
    }

    fn push_text(&self, out: &mut Vec<u8>, s: &str) {
        if !self.latin1 {
            out.extend_from_slice(s.as_bytes());
            return;
        }
        let mut b = [0u8; 4];
        for ch in s.chars() {
            match u8::try_from(ch as u32) {
                Ok(byte) => out.push(byte),
                Err(_) => out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes()),
            }
        }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// True only when the *final* transfer coding is exactly `chunked` (RFC 9112 6.1);
    /// `xchunked` or `chunked, gzip` are not chunked framing (finding 10b).
    fn is_chunked(&self) -> bool {
        self.final_transfer_coding().as_deref() == Some("chunked")
    }

    fn has_transfer_encoding(&self) -> bool {
        self.headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
    }

    /// Last coding over all `Transfer-Encoding` headers, lowercased.
    fn final_transfer_coding(&self) -> Option<String> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"))
            .flat_map(|(_, v)| v.split(','))
            .map(|c| c.trim().to_ascii_lowercase())
            .rfind(|c| !c.is_empty())
    }

    fn content_length(&self) -> Option<usize> {
        self.content_length_strict().ok().flatten()
    }

    /// All `Content-Length` values (several headers or a comma list) must be valid decimal and
    /// identical; `Err` otherwise (finding 10b: an unparsable CL used to become 0).
    fn content_length_strict(&self) -> Result<Option<usize>, ()> {
        let mut val: Option<usize> = None;
        for (_, v) in self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            for part in v.split(',') {
                let p = part.trim();
                if p.is_empty() || p.len() > 19 || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(());
                }
                let n: usize = p.parse().map_err(|_| ())?;
                if val.is_some_and(|prev| prev != n) {
                    return Err(());
                }
                val = Some(n);
            }
        }
        Ok(val)
    }

    /// Request framing check (finding 10b / tester1 L2): reject `Transfer-Encoding` together
    /// with `Content-Length`, a TE whose final coding is not `chunked`, and invalid or
    /// conflicting `Content-Length`, instead of guessing and desyncing the connection.
    fn request_framing_error(&self) -> Option<&'static str> {
        if self.has_transfer_encoding() {
            if self
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            {
                return Some("Transfer-Encoding with Content-Length");
            }
            if !self.is_chunked() {
                return Some("unsupported Transfer-Encoding");
            }
        }
        if self.content_length_strict().is_err() {
            return Some("invalid Content-Length");
        }
        None
    }

    fn wants_close(&self) -> bool {
        self.get("connection")
            .map(|v| v.to_ascii_lowercase().contains("close"))
            .unwrap_or(false)
    }

    fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        self.push_text(&mut out, &self.first_line);
        out.extend_from_slice(b"\r\n");
        for (k, v) in &self.headers {
            self.push_text(&mut out, k);
            out.extend_from_slice(b": ");
            self.push_text(&mut out, v);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out
    }
}

/// `POST <prefix>xhr`: a remote UserScript's cross-origin request (see `gm_xhr`).
/// Returns whether the connection must close.
async fn us_xhr_endpoint<C>(
    client: &mut ConnBuf<C>,
    req: &ParsedHeaders,
    domain: &str,
    config: &SharedConfig,
) -> std::io::Result<bool>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let req_close = req.wants_close();
    let send_json = |status: &str, msg: &str| {
        let body = serde_json::json!({ "ok": false, "error": msg }).to_string();
        format!(
            "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
            status,
            body.len(),
            body
        )
    };
    // Same-origin page requests only (a fetch from the page always sends Origin on POST).
    let origin_ok = match req.get("origin") {
        Some(o) => {
            let o = o.trim().trim_end_matches('/').to_ascii_lowercase();
            o == format!("https://{}", domain.to_ascii_lowercase())
        }
        None => false,
    } && req
        .get("sec-fetch-site")
        .map(|v| v.trim().eq_ignore_ascii_case("same-origin"))
        .unwrap_or(true);
    let req_content_len = req.content_length().unwrap_or(0);
    if !origin_ok || req.is_chunked() || req_content_len > crate::gm_xhr::MAX_REQ_BYTES {
        let resp = send_json(
            if origin_ok {
                "413 Payload Too Large"
            } else {
                "403 Forbidden"
            },
            if origin_ok {
                "payload too large"
            } else {
                "forbidden"
            },
        );
        client.inner.write_all(resp.as_bytes()).await?;
        client.inner.flush().await?;
        return Ok(true);
    }
    let body_bytes = if req_content_len > 0 {
        client.read_exact_vec(req_content_len).await?
    } else {
        Vec::new()
    };
    let parsed = serde_json::from_slice::<crate::gm_xhr::XhrReq>(&body_bytes);
    let ua = req.get("user-agent").map(|s| s.to_string());
    // The response body is written after its head, not appended to it (no extra copy).
    let mut resp_body: Vec<u8> = Vec::new();
    // The body's share of the page memory budget, held until it is written.
    let mut resp_charge = None;
    let resp: Vec<u8> = match parsed {
        Err(_) => send_json("400 Bad Request", "invalid JSON body").into_bytes(),
        Ok(xr) => {
            let connects = {
                let cfg = config.read().await;
                let runs_here = us_key_ok(req, &xr.id, domain)
                    && matching_userscripts(&cfg.userscripts, domain)
                        .iter()
                        .any(|s| s.id == xr.id);
                if runs_here {
                    crate::userscripts::cached_connects(&xr.id)
                } else {
                    None
                }
            };
            match connects {
                None => send_json("403 Forbidden", "script does not run on this site").into_bytes(),
                Some(c) => match crate::gm_xhr::perform(&xr, domain, &c, ua.as_deref()).await {
                    Err(e) => send_json("502 Bad Gateway", &e).into_bytes(),
                    Ok(r) => {
                        let clean = |v: &str| -> String {
                            v.chars()
                                .filter(|c| (' '..='~').contains(c))
                                .take(2048)
                                .collect()
                        };
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Iha-Status: {}\r\nX-Iha-Status-Text: {}\r\nX-Iha-Final-Url: {}\r\nX-Iha-Headers: {}\r\nConnection: {}\r\n\r\n",
                            r.body.len(),
                            r.status,
                            clean(&r.status_text),
                            clean(&r.final_url),
                            crate::gm_xhr::headers_b64(&r.headers),
                            if req_close { "close" } else { "keep-alive" }
                        )
                        .into_bytes();
                        resp_body = r.body;
                        resp_charge = Some(r.charge);
                        head
                    }
                },
            }
        }
    };
    let closes = req_close || !resp.starts_with(b"HTTP/1.1 200");
    client.inner.write_all(&resp).await?;
    if !resp_body.is_empty() {
        client.inner.write_all(&resp_body).await?;
    }
    client.inner.flush().await?;
    drop(resp_body);
    drop(resp_charge);
    Ok(closes)
}

/// The request carries the page key issued to script `id` on this host.
fn us_key_ok(req: &ParsedHeaders, id: &str, domain: &str) -> bool {
    crate::userscripts::check_page_key(req.get(crate::userscripts::KEY_HEADER), id, domain)
}

/// A userscript endpoint request comes from the page itself (same origin, fetch/XHR).
fn us_endpoint_same_origin(req: &ParsedHeaders, domain: &str, method: &str) -> bool {
    let page_origin = format!("https://{}", domain.to_ascii_lowercase());
    req.get("sec-fetch-site")
        .map(|v| v.trim().eq_ignore_ascii_case("same-origin"))
        .unwrap_or(true)
        && req
            .get("origin")
            .map(|o| {
                o.trim()
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(&page_origin)
            })
            .unwrap_or(!method.eq_ignore_ascii_case("POST"))
        && req
            .get("sec-fetch-dest")
            .map(|v| v.trim().eq_ignore_ascii_case("empty"))
            .unwrap_or(true)
}

/// Page-key id of the in-page installer (never a valid script id).
const US_INSTALLER_KEY_ID: &str = "#us-installer";
/// Placeholder for the installer's page key in `us_installer.js`.
const US_INSTALLER_KEY_PLACEHOLDER: &str = "@@IHATEADS-US-INSTALLER-KEY@@";

/// `POST <prefix>install` comes from the installer this daemon put in the page:
/// same origin, JSON (a cross-site caller needs a preflight we never answer) and the
/// installer's page key.
fn us_install_request_ok(req: &ParsedHeaders, domain: &str) -> bool {
    let origin_ok = req
        .get("origin")
        .map(|o| {
            o.trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case(&format!("https://{}", domain))
        })
        .unwrap_or(false);
    let json = req
        .get("content-type")
        .map(|c| {
            c.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false);
    origin_ok
        && json
        && us_endpoint_same_origin(req, domain, "POST")
        && gesture_flag_set(req.get(GESTURE_HEADER))
        && us_key_ok(req, US_INSTALLER_KEY_ID, domain)
}

/// The installer scriptlet with a fresh page key for `host`; `None` when no key can be made.
fn userscript_installer_scriptlet(host: &str) -> Option<String> {
    let key = crate::userscripts::issue_page_key(US_INSTALLER_KEY_ID, host)?;
    Some(
        USERSCRIPT_INSTALLER_SCRIPTLET
            .replacen(US_INSTALLER_KEY_PLACEHOLDER, &key, 1)
            .replace(
                crate::userscripts::STORED_PREFIX,
                crate::userscripts::virtual_prefix(),
            ),
    )
}

/// `POST <prefix>dl`: `GM_download` saves a file in the Download folder.
async fn us_dl_endpoint<C>(
    client: &mut ConnBuf<C>,
    req: &ParsedHeaders,
    domain: &str,
    method: &str,
    config: &SharedConfig,
) -> std::io::Result<bool>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let n = req.content_length().unwrap_or(0);
    let origin_ok = req
        .get("origin")
        .map(|o| {
            o.trim()
                .trim_end_matches('/')
                .eq_ignore_ascii_case(&format!("https://{}", domain))
        })
        .unwrap_or(false)
        && us_endpoint_same_origin(req, domain, method);
    let (status, body): (&str, serde_json::Value) = if !method.eq_ignore_ascii_case("POST") {
        (
            "405 Method Not Allowed",
            serde_json::json!({"ok": false, "error": "method"}),
        )
    } else if !origin_ok {
        (
            "403 Forbidden",
            serde_json::json!({"ok": false, "error": "forbidden"}),
        )
    } else if req.is_chunked() || n > 64 * 1024 {
        (
            "413 Payload Too Large",
            serde_json::json!({"ok": false, "error": "payload too large"}),
        )
    } else {
        let bytes = if n > 0 {
            client.read_exact_vec(n).await?
        } else {
            Vec::new()
        };
        match serde_json::from_slice::<crate::us_download::DlReq>(&bytes) {
            Err(_) => (
                "400 Bad Request",
                serde_json::json!({"ok": false, "error": "invalid JSON body"}),
            ),
            Ok(dr) => {
                let connects = {
                    let cfg = config.read().await;
                    let runs_here = us_key_ok(req, &dr.id, domain)
                        && matching_userscripts(&cfg.userscripts, domain)
                            .iter()
                            .any(|s| s.id == dr.id);
                    if runs_here && crate::userscripts::cached_can_download(&dr.id) {
                        crate::userscripts::cached_connects(&dr.id)
                    } else {
                        None
                    }
                };
                match connects {
                    None => (
                        "403 Forbidden",
                        serde_json::json!({"ok": false, "error": "script may not download here"}),
                    ),
                    Some(mut c) => {
                        // The page's own host is always allowed, as for a browser download.
                        c.push("self".into());
                        let ua = req.get("user-agent").map(|s| s.to_string());
                        match crate::us_download::save(&dr, domain, &c, ua.as_deref()).await {
                            Ok((name, bytes)) => (
                                "200 OK",
                                serde_json::json!({"ok": true, "name": name, "bytes": bytes}),
                            ),
                            Err(e) => (
                                "502 Bad Gateway",
                                serde_json::json!({"ok": false, "error": e}),
                            ),
                        }
                    }
                }
            }
        }
    };
    let body = body.to_string();
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    client.inner.write_all(resp.as_bytes()).await?;
    client.inner.flush().await?;
    Ok(true)
}

/// `POST <prefix>inspect` (script store pages): what a `.user.js` asks for, shown by
/// the in-page installer before the user installs it (sites, `@grant`, `@connect`, libraries).
async fn us_inspect_endpoint<C>(
    client: &mut ConnBuf<C>,
    req: &ParsedHeaders,
    domain: &str,
    method: &str,
) -> std::io::Result<bool>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    #[derive(serde::Deserialize)]
    struct InspectReq {
        url: String,
    }
    let n = req.content_length().unwrap_or(0);
    let (status, body): (&str, serde_json::Value) =
        if !method.eq_ignore_ascii_case("POST") || !us_endpoint_same_origin(req, domain, method) {
            (
                "403 Forbidden",
                serde_json::json!({"ok": false, "error": "forbidden"}),
            )
        } else if req.is_chunked() || n > 4096 {
            (
                "413 Payload Too Large",
                serde_json::json!({"ok": false, "error": "payload too large"}),
            )
        } else {
            let bytes = if n > 0 {
                client.read_exact_vec(n).await?
            } else {
                Vec::new()
            };
            match serde_json::from_slice::<InspectReq>(&bytes)
                .map_err(|_| "invalid JSON body".to_string())
                .and_then(|r| validate_userscript_install_url(&r.url).map_err(|e| e.to_string()))
            {
                Err(e) => (
                    "400 Bad Request",
                    serde_json::json!({"ok": false, "error": e}),
                ),
                Ok(url) => match crate::filter::fetch_url_limited(&url, 5, 4 * 1024 * 1024).await {
                    Ok(src) if src.contains("==UserScript==") => {
                        let m = crate::userscripts::parse_meta(&src);
                        ("200 OK", userscript_meta_json(&m))
                    }
                    Ok(_) => (
                        "422 Unprocessable Entity",
                        serde_json::json!({"ok": false, "error": "not a userscript"}),
                    ),
                    Err(e) => (
                        "502 Bad Gateway",
                        serde_json::json!({"ok": false, "error": e}),
                    ),
                },
            }
        };
    let body = body.to_string();
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    );
    client.inner.write_all(resp.as_bytes()).await?;
    client.inner.flush().await?;
    Ok(true)
}

/// The parts of a script header the WebUI and the installer show.
pub fn userscript_meta_json(m: &crate::userscripts::Meta) -> serde_json::Value {
    let sites: Vec<&String> = m.matches.iter().chain(m.includes.iter()).collect();
    serde_json::json!({
        "ok": true,
        "name": m.name,
        "version": m.version,
        "author": m.author,
        "description": m.description,
        "sites": sites,
        "excludes": m.excludes.iter().chain(m.exclude_matches.iter()).collect::<Vec<_>>(),
        "grants": m.grants,
        "connects": m.connects,
        "requires": m.requires,
        "run_at": m.run_at,
        "update_url": m.update_url,
    })
}

/// `POST <prefix>err`: a userscript reports an error (kept in memory for the WebUI).
async fn us_err_endpoint<C>(
    client: &mut ConnBuf<C>,
    req: &ParsedHeaders,
    domain: &str,
    method: &str,
) -> std::io::Result<bool>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let n = req.content_length().unwrap_or(0);
    let status = if !method.eq_ignore_ascii_case("POST") {
        "405 Method Not Allowed"
    } else if !us_endpoint_same_origin(req, domain, method) {
        "403 Forbidden"
    } else if req.is_chunked() || n > crate::us_errors::MAX_BODY {
        "413 Payload Too Large"
    } else {
        let bytes = if n > 0 {
            client.read_exact_vec(n).await?
        } else {
            Vec::new()
        };
        match serde_json::from_slice::<crate::us_errors::Report>(&bytes) {
            Ok(r) => match crate::userscripts::safe_id(&r.id) {
                Some(id) if crate::userscripts::cached_version(&id).is_some() => {
                    crate::us_errors::record(&id, domain, &r.message, crate::stats::unix_now());
                    "204 No Content"
                }
                _ => "403 Forbidden",
            },
            Err(_) => "400 Bad Request",
        }
    };
    let closes = req.wants_close() || !status.starts_with("204");
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: {}\r\n\r\n",
        status,
        if closes { "close" } else { "keep-alive" }
    );
    client.inner.write_all(resp.as_bytes()).await?;
    client.inner.flush().await?;
    Ok(closes)
}

/// `GET|POST <prefix>kv`: a remote UserScript's shared values (see `gm_values`).
/// Returns whether the connection must close.
async fn us_kv_endpoint<C>(
    client: &mut ConnBuf<C>,
    req: &ParsedHeaders,
    domain: &str,
    method: &str,
    target: &str,
    config: &SharedConfig,
) -> std::io::Result<bool>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let is_get = method.eq_ignore_ascii_case("GET");
    let req_close = req.wants_close();
    let same_site = us_endpoint_same_origin(req, domain, method);
    let runs_here = |cfg: &crate::config::Config, id: &str| {
        crate::userscripts::safe_id(id).is_some()
            && matching_userscripts(&cfg.userscripts, domain)
                .iter()
                .any(|s| s.id == id)
    };
    // Only the script's own wrapper holds the page key (see `userscripts::issue_page_key`).
    let key_ok = |id: &str| us_key_ok(req, id, domain);
    let (status, body): (&str, String) = if !same_site {
        (
            "403 Forbidden",
            "{\"ok\":false,\"error\":\"forbidden\"}".into(),
        )
    } else if is_get {
        let id = target
            .split_once('?')
            .map(|(_, q)| q)
            .unwrap_or("")
            .split('&')
            .find_map(|kv| kv.strip_prefix("id="))
            .map(|v| v.replace("%2D", "-").replace("%5F", "_"))
            .unwrap_or_default();
        let ok = key_ok(&id) && {
            let cfg = config.read().await;
            runs_here(&cfg, &id)
        };
        if ok {
            ("200 OK", crate::gm_values::get_json(&id))
        } else {
            (
                "403 Forbidden",
                "{\"ok\":false,\"error\":\"script does not run on this site\"}".into(),
            )
        }
    } else if method.eq_ignore_ascii_case("POST") {
        let n = req.content_length().unwrap_or(0);
        if req.is_chunked() || n > crate::gm_values::MAX_UPDATE_BYTES {
            (
                "413 Payload Too Large",
                "{\"ok\":false,\"error\":\"payload too large\"}".into(),
            )
        } else {
            let bytes = if n > 0 {
                client.read_exact_vec(n).await?
            } else {
                Vec::new()
            };
            match serde_json::from_slice::<crate::gm_values::Update>(&bytes) {
                Err(_) => (
                    "400 Bad Request",
                    "{\"ok\":false,\"error\":\"invalid JSON body\"}".into(),
                ),
                Ok(up) => {
                    let ok = key_ok(&up.id) && {
                        let cfg = config.read().await;
                        runs_here(&cfg, &up.id)
                    };
                    if !ok {
                        (
                            "403 Forbidden",
                            "{\"ok\":false,\"error\":\"script does not run on this site\"}".into(),
                        )
                    } else {
                        match crate::gm_values::apply(&up) {
                            Ok(()) => ("200 OK", "{\"ok\":true}".into()),
                            Err(e) => (
                                "507 Insufficient Storage",
                                serde_json::json!({"ok": false, "error": e}).to_string(),
                            ),
                        }
                    }
                }
            }
        }
    } else {
        ("405 Method Not Allowed", "{\"ok\":false}".into())
    };
    let closes = req_close || !status.starts_with("200") && !is_get;
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: {}\r\n\r\n{}",
        status,
        body.len(),
        if closes { "close" } else { "keep-alive" },
        body
    );
    client.inner.write_all(resp.as_bytes()).await?;
    client.inner.flush().await?;
    Ok(closes)
}

#[allow(clippy::too_many_arguments)]
async fn proxy_http1<C, U>(
    client: &mut ConnBuf<C>,
    upstream: &mut ConnBuf<U>,
    scheme: &str,
    default_host: Option<&str>,
    client_uid: Option<u32>,
    config: &SharedConfig,
    filter: &Arc<FilterEngine>,
    stats: &Arc<Stats>,
) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let initial_net_gen = crate::dns::network_generation();
    loop {
        client.set_timeout(Some(CLIENT_IDLE_TIMEOUT));
        if crate::dns::network_generation() != initial_net_gen {
            return Ok(());
        }
        // Bytes the origin sent beyond the end of the previous response (longer body than its
        // Content-Length, an unsolicited response) must never be served as the answer to the
        // next request: close the pair instead (finding 10a).
        if !upstream.buf.is_empty() {
            return Ok(());
        }
        // Between requests on a keep-alive connection, also watch the upstream: if the origin
        // closes its idle connection, close the browser side too so the browser opens a fresh
        // connection instead of sending its next request into a dead one (F8).
        if client.buf.is_empty() && upstream.buf.is_empty() {
            let prev_up_timeout = upstream.timeout;
            upstream.set_timeout(None);
            let woke = tokio::select! {
                r = client.fill_more() => Ok(r?),
                r = upstream.fill_more() => Err(r),
            };
            upstream.set_timeout(prev_up_timeout);
            match woke {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                // Upstream EOF, error, or unsolicited bytes while idle: nothing more can be
                // served on this pair.
                Err(_) => return Ok(()),
            }
        }
        let Some(raw_req_hdrs) = client.read_headers().await? else {
            return Ok(());
        };
        if crate::dns::network_generation() != initial_net_gen {
            return Ok(());
        }
        let started = Instant::now();

        let Some(mut req) = ParsedHeaders::parse(&raw_req_hdrs) else {
            return Ok(());
        };
        if let Some(why) = req.request_framing_error() {
            let body = format!("bad request framing: {}\n", why);
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            client.inner.write_all(resp.as_bytes()).await?;
            client.inner.flush().await?;
            return Ok(());
        }

        let mut req_parts = req.first_line.split_whitespace();
        let method = req_parts.next().unwrap_or("GET").to_string();
        let mut target = req_parts.next().unwrap_or("/").to_string();
        let http_ver = req_parts.next().unwrap_or("HTTP/1.1").to_string();

        let host_hdr = req.get("host").map(|s| s.to_string());
        let (domain, _) = parse_host_header(host_hdr.as_deref().or(default_host).unwrap_or(""));

        // Over TLS the request must name the host the connection was opened (and the
        // certificate minted) for; otherwise rules and same-origin endpoints would judge
        // one name while the bytes go to another (HTTP/1.1 is forced, so browsers never
        // coalesce hosts on one connection).
        if scheme == "https"
            && !request_host_matches_sni(&target, host_hdr.as_deref(), default_host)
        {
            client
                .inner
                .write_all(b"HTTP/1.1 421 Misdirected Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await?;
            let _ = client.inner.flush().await;
            return Ok(());
        }

        let full_url = if target.starts_with("http://") || target.starts_with("https://") {
            target.clone()
        } else {
            format!("{}://{}{}", scheme, domain, target)
        };

        let is_get = method.eq_ignore_ascii_case("GET");
        let is_head = method.eq_ignore_ascii_case("HEAD");
        let is_range = req.get("range").is_some();
        let is_media = is_streaming_media_path(&target);
        let wants_html = req
            .get("accept")
            .map(|a| a.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false);
        // Only top-level documents and frames get buffered + rewritten (net-mitm audit F2);
        // fetch()/XHR HTML fragments, scripts, images etc. always stream untouched.
        let is_document_request = match req.get("sec-fetch-dest") {
            Some(dest) => {
                let dest = dest.trim();
                dest.eq_ignore_ascii_case("document")
                    || dest.eq_ignore_ascii_case("iframe")
                    || dest.eq_ignore_ascii_case("frame")
            }
            None => wants_html,
        };
        let match_html_scripts =
            is_get && !is_range && !is_media && wants_html && is_document_request;
        let is_frame_request = req
            .get("sec-fetch-dest")
            .map(|d| {
                d.trim().eq_ignore_ascii_case("iframe") || d.trim().eq_ignore_ascii_case("frame")
            })
            .unwrap_or(false);

        let is_yt = !domain.is_empty() && is_youtube_domain(&domain);
        let is_reddit = !domain.is_empty() && is_reddit_domain(&domain);
        let (
            enabled,
            anti_adblock_enabled,
            privacy_shield_enabled,
            strip_tracking_params,
            element_picker_enabled,
            collapse_empty_ads,
            cookie_auto_reject,
            fb_desktop_ua,
            us_desktop,
            mut matched_scripts,
            site,
        ) = {
            let cfg = config.read().await;
            let site = if cfg.enabled && !domain.is_empty() {
                site_controls::Controls::read(cfg.extra.get("site_controls"), &domain)
            } else {
                site_controls::Controls::default()
            };
            let matched =
                if match_html_scripts && cfg.enabled && !domain.is_empty() && !site.skip_scripts {
                    matching_userscripts(&cfg.userscripts, &domain)
                        .into_iter()
                        .filter(|s| {
                            (!is_yt && !is_reddit)
                                || (s.id != "adguard-extra" && s.id != "adguard-popup-blocker")
                        })
                        // Only pages the script can run on get its `<script src>` (the in-page
                        // guard still has the final word).
                        .filter(|s| userscript_may_run(s, &full_url))
                        // `@noframes` scripts are not added to iframe documents.
                        .filter(|s| !(is_frame_request && userscript_noframes(s)))
                        .cloned()
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
            let fb_ua = cfg.enabled
                && !site.skip_scripts
                && !domain.is_empty()
                && should_rewrite_fb_desktop_ua(&domain, &target, &cfg.userscripts);
            let us_desktop = cfg.enabled
                && !site.skip_scripts
                && !domain.is_empty()
                && userscript_desktop_site(&cfg.userscripts, &domain);
            (
                cfg.enabled,
                cfg.anti_adblock_enabled && !site.skip_ads,
                cfg.privacy_shield_enabled,
                cfg.strip_tracking_params && !site.skip_links,
                cfg.element_picker_enabled && !site.pause,
                cfg.collapse_empty_ads && !site.skip_ads,
                cfg.cookie_auto_reject && !site.skip_cookies,
                fb_ua,
                us_desktop,
                matched,
                site,
            )
        };
        let picker_cache_bypass = picker_cache_bypass_now(enabled && element_picker_enabled);
        let referer_host = req.get("referer").map(extract_referer_host).unwrap_or("");
        let eff_anti_adblock = anti_adblock_enabled
            && !is_adblock_test_domain(&domain)
            && !is_adblock_test_domain(referer_host)
            && !is_yt
            && !is_youtube_domain(referer_host)
            && !is_reddit
            && !is_reddit_domain(referer_host);

        // Same-origin virtual endpoint for a remote UserScript's shared values (GM_getValue /
        // GM_setValue), answered only on sites where that script runs.
        if enabled
            && !domain.is_empty()
            && crate::userscripts::is_endpoint(&target, crate::gm_values::KV_NAME, true)
        {
            if Box::pin(us_kv_endpoint(
                client, &req, &domain, &method, &target, config,
            ))
            .await?
            {
                return Ok(());
            }
            continue;
        }

        // Store pages: what a script asks for, shown before it is installed.
        if enabled
            && !domain.is_empty()
            && is_userscript_store_domain(&domain)
            && crate::userscripts::is_endpoint(&target, "inspect", false)
        {
            if Box::pin(us_inspect_endpoint(client, &req, &domain, &method)).await? {
                return Ok(());
            }
            continue;
        }

        // Same-origin endpoint where `GM_download` saves a file in the Download folder.
        if enabled
            && !domain.is_empty()
            && crate::userscripts::is_endpoint(&target, crate::us_download::DL_NAME, false)
        {
            if Box::pin(us_dl_endpoint(client, &req, &domain, &method, config)).await? {
                return Ok(());
            }
            continue;
        }

        // Same-origin endpoint where a remote UserScript reports its errors (WebUI error log).
        if enabled
            && !domain.is_empty()
            && crate::userscripts::is_endpoint(&target, crate::us_errors::ERR_NAME, false)
        {
            if Box::pin(us_err_endpoint(client, &req, &domain, &method)).await? {
                return Ok(());
            }
            continue;
        }

        // Same-origin virtual endpoint serving cached remote UserScripts. Only a script that
        // runs on this site is answered; anything else goes to the site like any request, so a
        // page cannot probe for installed scripts or mint keys for scripts it never runs.
        let us_virtual_id = if (is_get || is_head)
            && enabled
            && !domain.is_empty()
            && target.starts_with(crate::userscripts::virtual_prefix())
        {
            let rest = &target[crate::userscripts::virtual_prefix().len()..];
            let name = rest.split(['?', '#']).next().unwrap_or("");
            let id = name.strip_suffix(".js").unwrap_or(name);
            match crate::userscripts::safe_id(id) {
                Some(i) => {
                    let cfg = config.read().await;
                    matching_userscripts(&cfg.userscripts, &domain)
                        .iter()
                        .any(|s| s.id == i)
                        .then_some(i)
                }
                None => None,
            }
        } else {
            None
        };
        if let Some(id) = us_virtual_id {
            let safe = Some(id);
            let body = safe.as_deref().and_then(crate::userscripts::cached_body);
            // A script load gets a fresh page key in place of the placeholder; the body is
            // then never cached, or a page could read the key back from the HTTP cache.
            let key = match (&safe, &body) {
                (Some(i), Some(b))
                    if !domain.is_empty()
                        && crate::userscripts::split_at_key(b).is_some()
                        && crate::userscripts::loads_as_script(req.get("sec-fetch-dest")) =>
                {
                    crate::userscripts::issue_page_key(i, &domain)
                }
                _ => None,
            };
            let resp_head = match &body {
                Some(b) => format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: {}\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
                    b.len(),
                    if crate::userscripts::split_at_key(b).is_some() { "no-store" } else { "public, max-age=86400" }
                ),
                None => "HTTP/1.1 404 Not Found\r\nContent-Type: application/javascript\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n".to_string(),
            };
            client.inner.write_all(resp_head.as_bytes()).await?;
            if let (Some(b), false) = (&body, is_head) {
                match (key.as_deref(), crate::userscripts::split_at_key(b)) {
                    (Some(k), Some((head, tail))) => {
                        client.inner.write_all(head.as_bytes()).await?;
                        client.inner.write_all(k.as_bytes()).await?;
                        client.inner.write_all(tail.as_bytes()).await?;
                    }
                    _ => client.inner.write_all(b.as_bytes()).await?,
                }
            }
            client.inner.flush().await?;
            return Ok(());
        }

        // Debug page log: the in-page reporter's counts (only while the page log is on).
        if enabled
            && method.eq_ignore_ascii_case("POST")
            && target == "/__ihateads_dbg__/report"
            && crate::debuglog::pages_on()
        {
            let len = req.content_length().unwrap_or(0);
            if req.is_chunked() || len > 16 * 1024 {
                let resp = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                client.inner.write_all(resp.as_bytes()).await?;
                client.inner.flush().await?;
                return Ok(());
            }
            let body_bytes = if len > 0 {
                client.read_exact_vec(len).await?
            } else {
                Vec::new()
            };
            let get_hdr = |name: &str| req.get(name).map(|v| v.to_string());
            let ok = validate_picker_request(&get_hdr, &domain).is_ok();
            if ok {
                if let Some((url, hidden, top, errors)) = crate::debuglog::parse_report(&body_bytes)
                {
                    crate::debuglog::page_report(&url, hidden, top, errors);
                }
            }
            let status = if ok {
                "204 No Content"
            } else {
                "403 Forbidden"
            };
            let conn = if req.wants_close() {
                "close"
            } else {
                "keep-alive"
            };
            let resp = format!("HTTP/1.1 {}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: {}\r\n\r\n", status, conn);
            client.inner.write_all(resp.as_bytes()).await?;
            client.inner.flush().await?;
            if req.wants_close() {
                return Ok(());
            }
            continue;
        }

        // Same-origin virtual endpoint for In-Page Element Picker (zero CORS/CSP issues).
        if enabled
            && element_picker_enabled
            && method.eq_ignore_ascii_case("POST")
            && target == "/__ihateads_picker__/add"
        {
            let req_close = req.wants_close();
            let req_chunked = req.is_chunked();
            let req_content_len = req.content_length().unwrap_or(0);
            if req_content_len > 4096 {
                let err_json = r#"{"ok":false,"error":"payload too large"}"#;
                let resp = format!(
                    "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                    err_json.len(),
                    err_json
                );
                client.inner.write_all(resp.as_bytes()).await?;
                client.inner.flush().await?;
                return Ok(());
            }
            let body_bytes = if req_chunked {
                match client.read_chunked_bounded(4096).await? {
                    ChunkedReadResult::Complete(b) => b,
                    ChunkedReadResult::Overflow { .. } => {
                        let err_json = r#"{"ok":false,"error":"payload too large"}"#;
                        let resp = format!(
                            "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                            err_json.len(),
                            err_json
                        );
                        client.inner.write_all(resp.as_bytes()).await?;
                        client.inner.flush().await?;
                        return Ok(());
                    }
                }
            } else if req_content_len > 0 {
                client.read_exact_vec(req_content_len).await?
            } else {
                Vec::new()
            };

            let get_hdr = |name: &str| req.get(name).map(|v| v.to_string());
            let checked = validate_picker_add(&get_hdr, &domain)
                .map_err(|e| ("HTTP/1.1 403 Forbidden", e))
                .and_then(|()| {
                    parse_and_validate_picker_body(&body_bytes, &domain)
                        .map_err(|e| ("HTTP/1.1 400 Bad Request", e))
                });
            let (status_line, resp_body) = match checked {
                Ok(rule) => {
                    // None = duplicate (nothing to do), Some(Err) = refused, Some(Ok) = added.
                    let added = {
                        let mut cfg = config.write().await;
                        if cfg.custom_block.iter().any(|r| r == &rule) {
                            None
                        } else if cfg.custom_block.len() >= PICKER_MAX_CUSTOM_RULES {
                            Some(Err("too many custom rules"))
                        } else if !picker_rate_ok() {
                            Some(Err("too many picker requests, try again in a minute"))
                        } else {
                            cfg.custom_block.push(rule.clone());
                            let _ = cfg.save();
                            Some(Ok(cfg.clone()))
                        }
                    };
                    match added {
                        Some(Err(e)) => {
                            let json = serde_json::json!({ "ok": false, "error": e }).to_string();
                            ("HTTP/1.1 429 Too Many Requests", json)
                        }
                        other => {
                            if let Some(Ok(_)) = other {
                                schedule_picker_rebuild(filter.clone(), config.clone());
                            }
                            let json = serde_json::json!({ "ok": true, "rule": rule }).to_string();
                            ("HTTP/1.1 200 OK", json)
                        }
                    }
                }
                Err((status, err)) => {
                    let json = serde_json::json!({ "ok": false, "error": err }).to_string();
                    (status, json)
                }
            };
            let conn_hdr = if req_close { "close" } else { "keep-alive" };
            let resp = format!(
                "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: {}\r\n\r\n{}",
                status_line,
                resp_body.len(),
                conn_hdr,
                resp_body
            );
            client.inner.write_all(resp.as_bytes()).await?;
            client.inner.flush().await?;
            if req_close {
                return Ok(());
            }
            continue;
        }

        // Opening a `.user.js` link on a script store shows an install page instead of raw code.
        if enabled
            && !domain.is_empty()
            && is_get
            && req
                .get("sec-fetch-dest")
                .map(|d| d.trim().eq_ignore_ascii_case("document"))
                .unwrap_or(false)
        {
            if let Some(page) = build_userscript_install_page(&domain, &target) {
                let req_close = req.wants_close();
                let conn_hdr = if req_close { "close" } else { "keep-alive" };
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'\r\nX-Content-Type-Options: nosniff\r\nConnection: {}\r\n\r\n",
                    page.len(),
                    conn_hdr
                )
                .into_bytes();
                resp.extend_from_slice(page.as_bytes());
                client.inner.write_all(&resp).await?;
                client.inner.flush().await?;
                if req_close {
                    return Ok(());
                }
                continue;
            }
        }

        // Same-origin virtual endpoint for GM_xmlhttpRequest of remote UserScripts: the daemon
        // makes the script's cross-origin request, only to its `@connect` hosts, without cookies.
        if enabled
            && !domain.is_empty()
            && method.eq_ignore_ascii_case("POST")
            && crate::userscripts::is_endpoint(&target, crate::gm_xhr::XHR_NAME, false)
        {
            if Box::pin(us_xhr_endpoint(client, &req, &domain, config)).await? {
                return Ok(());
            }
            continue;
        }

        // Same-origin virtual endpoint for In-Browser 1-Click UserScript Installer.
        if enabled
            && !domain.is_empty()
            && is_userscript_store_domain(&domain)
            && method.eq_ignore_ascii_case("POST")
            && crate::userscripts::is_endpoint(&target, "install", false)
        {
            let req_close = req.wants_close();
            let req_chunked = req.is_chunked();
            let req_content_len = req.content_length().unwrap_or(0);
            if !us_install_request_ok(&req, &domain) {
                let err_json = r#"{"ok":false,"error":"forbidden"}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                    err_json.len(),
                    err_json
                );
                client.inner.write_all(resp.as_bytes()).await?;
                client.inner.flush().await?;
                return Ok(());
            }
            if req_content_len > 4096 {
                let err_json = r#"{"ok":false,"error":"payload too large"}"#;
                let resp = format!(
                    "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                    err_json.len(),
                    err_json
                );
                client.inner.write_all(resp.as_bytes()).await?;
                client.inner.flush().await?;
                return Ok(());
            }
            let body_bytes = if req_chunked {
                match client.read_chunked_bounded(4096).await? {
                    ChunkedReadResult::Complete(b) => b,
                    ChunkedReadResult::Overflow { .. } => {
                        let err_json = r#"{"ok":false,"error":"payload too large"}"#;
                        let resp = format!(
                            "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
                            err_json.len(),
                            err_json
                        );
                        client.inner.write_all(resp.as_bytes()).await?;
                        client.inner.flush().await?;
                        return Ok(());
                    }
                }
            } else if req_content_len > 0 {
                client.read_exact_vec(req_content_len).await?
            } else {
                Vec::new()
            };

            #[derive(serde::Deserialize)]
            struct UsInstallReq {
                #[serde(default)]
                name: String,
                url: String,
            }

            let (status_line, resp_body) = match serde_json::from_slice::<UsInstallReq>(&body_bytes)
            {
                Ok(parsed) => match validate_userscript_install_url(&parsed.url) {
                    Ok(valid_url) => {
                        let source = userscript_source_from_url(&valid_url);
                        let raw_name = parsed.name.trim();
                        let display_name = if raw_name.is_empty() {
                            valid_url
                                .rsplit('/')
                                .next()
                                .unwrap_or("UserScript")
                                .split('?')
                                .next()
                                .unwrap_or("UserScript")
                                .trim_end_matches(".user.js")
                                .to_string()
                        } else {
                            raw_name.chars().take(120).collect::<String>()
                        };

                        let mut already_installed_name: Option<String> = None;
                        let mut new_id: Option<String> = None;
                        {
                            let mut cfg = config.write().await;
                            if let Some(existing) = cfg
                                .userscripts
                                .iter_mut()
                                .find(|u| u.source_url == valid_url)
                            {
                                let changed = !existing.enabled;
                                existing.enabled = true;
                                let existing_name = existing.name.clone();
                                if changed {
                                    let _ = cfg.save();
                                }
                                already_installed_name = Some(existing_name);
                            } else {
                                let id =
                                    userscript_safe_id(&display_name, &valid_url, &cfg.userscripts);
                                cfg.userscripts.push(crate::config::UserScript {
                                    id: id.clone(),
                                    name: display_name.clone(),
                                    enabled: true,
                                    domains: vec!["*".to_string()],
                                    code: String::new(),
                                    source_url: valid_url,
                                    source,
                                    version: String::new(),
                                    updated: 0,
                                    ..Default::default()
                                });
                                let _ = cfg.save();
                                new_id = Some(id);
                            }
                        }

                        if let Some(existing_name) = already_installed_name {
                            let json = serde_json::json!({
                                "ok": true,
                                "already_installed": true,
                                "name": existing_name
                            })
                            .to_string();
                            ("HTTP/1.1 200 OK", json)
                        } else {
                            let cfg_c = config.clone();
                            tokio::spawn(async move {
                                let _ = crate::userscripts::update_remote(&cfg_c).await;
                            });
                            let json = serde_json::json!({
                                "ok": true,
                                "installed": true,
                                "id": new_id.unwrap_or_default(),
                                "name": display_name
                            })
                            .to_string();
                            ("HTTP/1.1 200 OK", json)
                        }
                    }
                    Err(err) => {
                        let json = serde_json::json!({ "ok": false, "error": err }).to_string();
                        ("HTTP/1.1 400 Bad Request", json)
                    }
                },
                Err(_) => {
                    let json = serde_json::json!({ "ok": false, "error": "invalid JSON body" })
                        .to_string();
                    ("HTTP/1.1 400 Bad Request", json)
                }
            };

            let conn_hdr = if req_close { "close" } else { "keep-alive" };
            let resp = format!(
                "{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: {}\r\n\r\n{}",
                status_line,
                resp_body.len(),
                conn_hdr,
                resp_body
            );
            client.inner.write_all(resp.as_bytes()).await?;
            client.inner.flush().await?;
            if req_close {
                return Ok(());
            }
            continue;
        }
        if enabled && !domain.is_empty() {
            if eff_anti_adblock && is_anti_adblock_loader_domain(&domain) {
                let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                stats.record_https_for(
                    &domain,
                    logged_url(stats, &full_url).as_deref(),
                    true,
                    Some("anti-adblock-loader"),
                    latency_ms,
                    client_uid,
                );
                if let Some(uid) = client_uid {
                    if uid > 0 {
                        stats.record_app_hit(uid, true);
                    }
                }
                let accept = req.get("accept");
                let resp = build_blocked_response(&target, accept, true);
                client.inner.write_all(&resp).await?;
                client.inner.flush().await?;
                return Ok(());
            }
            let origin_host = req.get("origin").and_then(extract_origin_host);
            let referer_host_opt = if referer_host.is_empty() {
                None
            } else {
                Some(referer_host)
            };
            let initiator_host = origin_host.or(referer_host_opt);
            let is_third_party =
                compute_is_third_party(&domain, initiator_host, req.get("sec-fetch-site"));
            let mut decision =
                filter.check_https_url(&domain, &full_url, initiator_host, is_third_party);
            // Then the web filters (network rules of the HTTPS filter engine), unless the
            // user's allow list or the essential-service list already let this host through.
            let mut web_redirect: Option<crate::webfilter::Redirect> = None;
            if !decision.blocked
                && !matches!(
                    decision.reason,
                    Some("custom_allow") | Some("essential_allow") | Some("temp_allow")
                )
            {
                let source_url = req
                    .get("referer")
                    .map(|r| r.trim().to_string())
                    .filter(|r| r.starts_with("http"))
                    .or_else(|| {
                        req.get("origin")
                            .map(|o| o.trim())
                            .filter(|o| o.starts_with("http"))
                            .map(|o| format!("{}/", o.trim_end_matches('/')))
                    })
                    .unwrap_or_else(|| full_url.clone());
                let rtype = crate::webfilter::request_type(req.get("sec-fetch-dest"), &target);
                if let crate::webfilter::NetDecision::Block(r) =
                    filter
                        .web()
                        .check_request(&full_url, &source_url, rtype, &method)
                {
                    decision = crate::filter::BlockDecision {
                        blocked: true,
                        reason: Some("web_filter"),
                    };
                    web_redirect = r;
                }
            }
            if decision.blocked {
                let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                stats.record_https_for(
                    &domain,
                    logged_url(stats, &full_url).as_deref(),
                    true,
                    decision.reason,
                    latency_ms,
                    client_uid,
                );
                if crate::debuglog::har_on() {
                    crate::debuglog::record_request(crate::debuglog::HarEntry {
                        started_ms: 0,
                        method: method.clone(),
                        url: crate::debuglog::clean_url(&full_url),
                        status: 0,
                        status_text: "Blocked".to_string(),
                        req_headers: crate::debuglog::clean_headers(&req.headers),
                        resp_headers: Vec::new(),
                        wait_ms: latency_ms,
                        blocked: Some(decision.reason.unwrap_or("filter").to_string()),
                        uid: client_uid,
                    });
                }
                if let Some(uid) = client_uid {
                    if uid > 0 {
                        stats.record_app_hit(uid, true);
                    }
                }
                let accept = req.get("accept");
                let req_close = req.wants_close();
                let req_chunked = req.is_chunked();
                let req_content_len = req.content_length().unwrap_or(0);
                let can_keepalive = !req_close && !req_chunked && req_content_len <= 64 * 1024;
                if can_keepalive && req_content_len > 0 {
                    client.set_timeout(Some(BODY_IDLE_TIMEOUT));
                    if client.read_exact_vec(req_content_len).await.is_err() {
                        return Ok(());
                    }
                }
                // Blocked ad iframe documents get a tiny stub that tells the parent page
                // (collapse-ads scriptlet) to collapse the now-empty frame box.
                let resp = if let Some(r) = &web_redirect {
                    build_redirect_response(r)
                } else if collapse_empty_ads && is_frame_document_request(req.get("sec-fetch-dest"))
                {
                    build_blocked_frame_response()
                } else {
                    build_blocked_response(&target, accept, eff_anti_adblock)
                };
                // Every stub has an exact length, so the connection stays open for the next
                // request (no new local and upstream handshake per blocked request).
                let resp = if can_keepalive {
                    keep_alive_stub(resp, is_head)
                } else {
                    resp
                };
                client.inner.write_all(&resp).await?;
                client.inner.flush().await?;
                if can_keepalive {
                    continue;
                }
                return Ok(());
            }
        }

        if enabled
            && strip_tracking_params
            && (is_get || is_head)
            && should_strip_tracking_for_request(&domain, &target, wants_html)
        {
            let clean_target = strip_tracking_params_from_target(&target);
            if clean_target != target {
                target = clean_target;
                req.first_line = format!("{} {} {}", method, target, http_ver);
            }
        }

        // Harden outbound request headers when Privacy Shield is enabled.
        if enabled && privacy_shield_enabled {
            harden_privacy_headers(&mut req.headers);
        }

        // Force Desktop Chrome UA on Facebook /messages, /t/, and messenger.com when
        // facebook-web-clean is enabled so Meta serves the web inbox instead of app-nag redirect.
        if fb_desktop_ua || us_desktop {
            apply_desktop_ua_headers(&mut req.headers);
        }

        let has_userscripts = !matched_scripts.is_empty();
        let us_allow_html = matched_scripts.iter().any(|s| s.allow_html);
        let is_cf_target = is_cloudflare_challenge_target(&target);
        let inject_candidate = enabled
            && is_get
            && !is_range
            && !is_media
            && !is_cf_target
            && wants_html
            && is_document_request;
        // Collapse empty ad slots on HTML pages unless the site is user-allowlisted, essential, YouTube, or Reddit.
        let eff_collapse = inject_candidate
            && collapse_empty_ads
            && !is_yt
            && !is_reddit
            && !domain.is_empty()
            && !filter.is_collapse_exempt_site(&domain);
        // Cookie banner auto-reject: same exemptions as the collapse scriptlet (user allowlist,
        // essential sites); YouTube/Google consent pages are included on purpose.
        // Clean links (address bar, page links, copy-link / share buttons): with the URL
        // Tracking Stripper, never on sign-in / OAuth pages.
        let eff_clean_links = inject_candidate
            && strip_tracking_params
            && !domain.is_empty()
            && should_strip_tracking_for_request(&domain, &target, true);
        let eff_cookie = inject_candidate
            && cookie_auto_reject
            && !domain.is_empty()
            && !filter.is_collapse_exempt_site(&domain);
        let is_us_store = enabled && !domain.is_empty() && is_userscript_store_domain(&domain);
        // An exception is for document changes only. DNS, request blocking, fraud warnings
        // and privacy headers remain active even while cosmetic filtering is paused.
        let page_filters =
            inject_candidate && !site.skip_ads && web_filters_allowed(&domain, filter);
        let focus = if inject_candidate
            && !is_frame_request
            && site.mask != 0
            && !filter.is_collapse_exempt_site(&domain)
            && web_scripts_allowed(&domain, &target)
        {
            site.mask
        } else {
            0
        };
        let mut web_page = if page_filters || focus != 0 {
            Some(WebPage {
                url: full_url.clone(),
                scripts: page_filters && web_scripts_allowed(&domain, &target),
                page_filters,
                focus,
            })
        } else {
            None
        };
        let us_desktop_page = us_desktop && inject_candidate;
        let other_payload = has_userscripts
            || us_desktop_page
            || web_page.is_some()
            || eff_anti_adblock
            || privacy_shield_enabled
            || element_picker_enabled
            || eff_collapse
            || eff_cookie
            || eff_clean_links
            || is_us_store;
        // Cosmetic CSS is built only for responses that may get injected, and only once the
        // response is known to be injectable, unless it alone decides whether to inject
        // (net-mitm audit F9). It is cached per host for a minute.
        let css_wanted = inject_candidate && !domain.is_empty() && !site.skip_ads;
        let mut cosmetic_css: Option<Arc<str>> = None;
        let mut css_computed = false;
        if css_wanted && !other_payload {
            cosmetic_css = filter.cosmetic_css_cached(&domain);
            css_computed = true;
        }
        let should_inject_html = inject_candidate && (other_payload || cosmetic_css.is_some());

        // Request br/gzip-compressed HTML (20-35% smaller via Brotli, 5x-10x smaller than identity)
        // so we can decompress in Rust, inject CSS/scripts, and serve cleanly.
        // Only encodings the client itself accepts are asked for, so a body that is forwarded
        // unchanged (injection skipped, page too large, budget busy) is always one it can read.
        if should_inject_html {
            let wanted = inject_accept_encoding(req.get("accept-encoding"));
            req.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case("accept-encoding"));
            req.headers.push(("Accept-Encoding".to_string(), wanted));
            // Right after the Element Picker is turned on, skip the browser's cached copy so 🎯
            // appears at once; later loads revalidate normally.
            if picker_cache_bypass {
                req.headers.retain(|(k, _)| {
                    !k.eq_ignore_ascii_case("if-none-match")
                        && !k.eq_ignore_ascii_case("if-modified-since")
                });
            }
        }

        let req_close = req.wants_close();
        let req_chunked = req.is_chunked();
        let req_content_len = req.content_length().unwrap_or(0);

        // `Expect: 100-continue` (F12a): answer `100 Continue` ourselves and drop the header,
        // so neither side waits on the other while we copy the body.
        let expects_continue = req
            .get("expect")
            .map(|v| v.trim().eq_ignore_ascii_case("100-continue"))
            .unwrap_or(false);
        if expects_continue {
            req.headers
                .retain(|(k, _)| !k.eq_ignore_ascii_case("expect"));
            if (req_chunked || req_content_len > 0)
                && !http_ver.eq_ignore_ascii_case("HTTP/1.0")
                && client.buf.is_empty()
            {
                client
                    .inner
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await?;
                client.inner.flush().await?;
            }
        }

        // Forward request headers + body to upstream
        client.set_timeout(Some(BODY_IDLE_TIMEOUT));
        upstream.inner.write_all(&req.serialize()).await?;
        if req_chunked {
            client.copy_chunked_to(&mut upstream.inner).await?;
        } else if req_content_len > 0 {
            client
                .copy_exact_to(req_content_len, &mut upstream.inner)
                .await?;
        }
        upstream.inner.flush().await?;

        // Read upstream response headers (loop past interim 1xx except 101). Long-polls may
        // take minutes to answer (F3).
        upstream.set_timeout(Some(UPSTREAM_HEADER_TIMEOUT));
        let resp = loop {
            let Some(raw_resp_hdrs) = upstream.read_headers().await? else {
                return Ok(());
            };
            let Some(parsed) = ParsedHeaders::parse(&raw_resp_hdrs) else {
                return Ok(());
            };
            let status: u16 = parsed
                .first_line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            if (100..200).contains(&status) && status != 101 {
                client.inner.write_all(&parsed.serialize()).await?;
                client.inner.flush().await?;
                continue;
            }
            break (status, parsed);
        };

        let (status, mut resp_hdrs) = resp;
        let is_bot_challenge = is_bot_mitigation_challenge_response(status, &resp_hdrs.headers);
        let is_resp_challenge = is_challenge_response_headers(&resp_hdrs.headers);
        if is_bot_challenge && !domain.is_empty() {
            mark_auto_passthrough_host(&domain);
        }
        let latency_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        if !domain.is_empty() {
            stats.record_https_for(
                &domain,
                logged_url(stats, &full_url).as_deref(),
                false,
                None,
                latency_ms,
                client_uid,
            );
        }
        if crate::debuglog::har_on() {
            crate::debuglog::record_request(crate::debuglog::HarEntry {
                started_ms: 0,
                method: method.clone(),
                url: crate::debuglog::clean_url(&full_url),
                status,
                status_text: resp_hdrs
                    .first_line
                    .splitn(3, ' ')
                    .nth(2)
                    .unwrap_or("")
                    .to_string(),
                req_headers: crate::debuglog::clean_headers(&req.headers),
                resp_headers: crate::debuglog::clean_headers(&resp_hdrs.headers),
                wait_ms: latency_ms,
                blocked: None,
                uid: client_uid,
            });
        }
        if let Some(uid) = client_uid {
            if uid > 0 {
                stats.record_app_hit(uid, false);
            }
        }

        // Handle WebSocket / 101 Switching Protocols upgrade
        if status == 101 {
            client.inner.write_all(&resp_hdrs.serialize()).await?;
            if !upstream.buf.is_empty() {
                client.inner.write_all(&upstream.buf).await?;
                upstream.buf.clear();
            }
            if !client.buf.is_empty() {
                upstream.inner.write_all(&client.buf).await?;
                client.buf.clear();
            }
            tunnel_bidirectional(
                &mut client.inner,
                &mut upstream.inner,
                UPGRADED_IDLE_TIMEOUT,
            )
            .await;
            return Ok(());
        }

        let resp_close = resp_hdrs.wants_close();
        let resp_chunked = resp_hdrs.is_chunked();
        // A response with Transfer-Encoding that is not chunked is close-delimited and any
        // Content-Length is ignored (RFC 9112 6.3); conflicting/invalid CL is a broken upstream.
        let resp_content_len = if resp_hdrs.has_transfer_encoding() {
            None
        } else {
            match resp_hdrs.content_length_strict() {
                Ok(v) => v,
                // HEAD / 1xx / 204 / 304 carry no body, so their CL does not frame anything.
                Err(())
                    if method.eq_ignore_ascii_case("HEAD")
                        || status == 204
                        || status == 304
                        || (100..200).contains(&status) =>
                {
                    None
                }
                Err(()) => {
                    let _ = client
                        .inner
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = client.inner.flush().await;
                    return Ok(());
                }
            }
        };
        let no_body = method.eq_ignore_ascii_case("HEAD")
            || status == 204
            || status == 304
            || (100..200).contains(&status);

        let content_type_lc = resp_hdrs
            .get("content-type")
            .map(|ct| ct.to_ascii_lowercase())
            .unwrap_or_default();
        let is_html = content_type_lc.contains("text/html");
        // Body reads: idle timeout between bytes, none at all for server-sent events (F3).
        upstream.set_timeout(if content_type_lc.contains("text/event-stream") {
            None
        } else {
            Some(BODY_IDLE_TIMEOUT)
        });
        let content_enc = resp_hdrs
            .get("content-encoding")
            .map(|ce| ce.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let is_uncompressed = content_enc.is_empty() || content_enc == "identity";
        let is_gzip = content_enc == "gzip" || content_enc == "x-gzip";
        let is_br = content_enc == "br";

        // Never rewrite a navigation that becomes a download (saved/exported HTML files), finding 12.
        let is_attachment = resp_hdrs
            .get("content-disposition")
            .map(|v| {
                v.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("attachment")
            })
            .unwrap_or(false);
        let can_inject = should_inject_html
            && !no_body
            && !is_attachment
            && !is_bot_challenge
            && !is_resp_challenge
            && status == 200
            && is_html
            && (is_uncompressed || is_gzip || is_br)
            && (resp_chunked
                || resp_content_len
                    .map(|l| l <= MAX_INJECT_HTML_BYTES)
                    .unwrap_or(false));

        // Shared memory budget for all buffered pages (the daemon runs at oom_score_adj -1000,
        // so it must not push memory pressure onto the apps): when the budget is used up by
        // other tabs, this page streams through untouched instead of being buffered.
        let mut chunked_limit = MAX_COSMETIC_HTML_BYTES;
        let html_budget = if can_inject {
            let want = resp_content_len
                .filter(|_| !resp_chunked)
                .unwrap_or(MAX_COSMETIC_HTML_BYTES);
            let kib = |b: usize| b.div_ceil(1024).max(1) as u32;
            match html_buffer_budget().try_acquire_many(kib(want)) {
                Ok(p) => Some(p),
                Err(_) if resp_chunked => {
                    chunked_limit = CHUNKED_FALLBACK_BYTES;
                    html_buffer_budget()
                        .try_acquire_many(kib(CHUNKED_FALLBACK_BYTES))
                        .ok()
                }
                Err(_) => None,
            }
        } else {
            None
        };
        let can_inject = can_inject && html_budget.is_some();

        if can_inject {
            let _html_budget = html_budget;
            let buffered_result = if resp_chunked {
                upstream.read_chunked_bounded(chunked_limit).await?
            } else if let Some(len) = resp_content_len {
                ChunkedReadResult::Complete(upstream.read_exact_vec(len).await?)
            } else {
                // Unreachable due to `can_inject` guard, but fall back cleanly.
                ChunkedReadResult::Overflow {
                    buffered: Vec::new(),
                    next_chunk_size: 0,
                }
            };

            match buffered_result {
                ChunkedReadResult::Complete(raw_body) => {
                    // Room to decode a compressed page, from the shared budget; when the budget
                    // is busy the old 4 MiB limit applies (unreserved, as before).
                    let (decode_limit, _decode_budget) = if is_br || is_gzip {
                        let want = decode_allowance(raw_body.len());
                        match html_buffer_budget().try_acquire_many(want.div_ceil(1024) as u32) {
                            Ok(p) => (want, Some(p)),
                            Err(_) => (MAX_COSMETIC_HTML_BYTES, None),
                        }
                    } else {
                        (MAX_INJECT_HTML_BYTES, None)
                    };
                    if css_wanted && !css_computed {
                        cosmetic_css = filter.cosmetic_css_cached(&domain);
                    }
                    // CSP: inject with a nonce the page's policies accept, adding that nonce to
                    // the policies when needed. Nothing is ever removed and 'unsafe-inline' is
                    // never added (findings 3 and 7). A directive that is exactly 'none' turns
                    // that part of the payload off instead.
                    let csp_plan = plan_csp_injection(&resp_hdrs.headers);
                    let scripts_ok = csp_plan.scripts_allowed;
                    let styles_ok = csp_plan.styles_allowed;
                    let eff_picker = enabled && element_picker_enabled && scripts_ok;
                    let pipe_css = if styles_ok {
                        cosmetic_css.clone()
                    } else {
                        None
                    };
                    let has_scripts = scripts_ok
                        && ((enabled
                            && (eff_anti_adblock
                                || privacy_shield_enabled
                                || element_picker_enabled))
                            || eff_collapse
                            || eff_cookie
                            || eff_clean_links
                            || is_us_store
                            || has_userscripts
                            || us_desktop_page
                            || web_page
                                .as_ref()
                                .is_some_and(|w| w.scripts || (styles_ok && w.focus != 0)));
                    let has_styles =
                        styles_ok && (pipe_css.is_some() || eff_picker || web_page.is_some());
                    let out = run_html_pipeline_offloaded(HtmlPipelineInput {
                        raw_body,
                        is_br,
                        is_gzip,
                        is_uncompressed,
                        decode_limit,
                        domain: domain.clone(),
                        filter: filter.clone(),
                        strip_scripts: enabled && !site.skip_ads,
                        collapse: eff_collapse && scripts_ok,
                        cookie_reject: eff_cookie && scripts_ok,
                        clean_links: eff_clean_links && scripts_ok,
                        desktop: us_desktop_page && scripts_ok,
                        css: pipe_css,
                        anti_adblock: enabled && eff_anti_adblock && scripts_ok,
                        privacy_shield: enabled && privacy_shield_enabled && scripts_ok,
                        element_picker: eff_picker,
                        userscripts: if scripts_ok {
                            std::mem::take(&mut matched_scripts)
                        } else {
                            Vec::new()
                        },
                        csp_nonce: Some(csp_plan.nonce.clone()),
                        meta_csp_scripts: has_scripts,
                        meta_csp_styles: has_styles,
                        web: web_page.take().map(|w| WebPage {
                            scripts: w.scripts && scripts_ok,
                            focus: if scripts_ok && styles_ok { w.focus } else { 0 },
                            ..w
                        }),
                        web_styles: styles_ok,
                    })
                    .await?;
                    match out {
                        HtmlPipelineOutput::Injected(injected) => {
                            apply_csp_injection_plan(
                                &mut resp_hdrs.headers,
                                &csp_plan,
                                has_scripts,
                                has_styles,
                            );
                            if has_userscripts && scripts_ok {
                                apply_userscript_csp_with(&mut resp_hdrs.headers, us_allow_html);
                            }
                            resp_hdrs.headers.retain(|(k, _)| {
                                !k.eq_ignore_ascii_case("content-length")
                                    && !k.eq_ignore_ascii_case("transfer-encoding")
                                    && !k.eq_ignore_ascii_case("content-encoding")
                                    // The body changed: validators/digests of the original no
                                    // longer match it (finding 12).
                                    && !k.eq_ignore_ascii_case("etag")
                                    && !k.eq_ignore_ascii_case("content-md5")
                                    && !k.eq_ignore_ascii_case("digest")
                                    && !k.eq_ignore_ascii_case("repr-digest")
                                    && !k.eq_ignore_ascii_case("content-digest")
                                    && !(enabled
                                        && picker_cache_bypass
                                        && k.eq_ignore_ascii_case("cache-control"))
                            });
                            if enabled && picker_cache_bypass {
                                resp_hdrs
                                    .headers
                                    .push(("Cache-Control".to_string(), "no-store".to_string()));
                            }
                            resp_hdrs
                                .headers
                                .push(("Content-Length".to_string(), injected.len().to_string()));
                            client.inner.write_all(&resp_hdrs.serialize()).await?;
                            client.inner.write_all(&injected).await?;
                            client.inner.flush().await?;
                        }
                        HtmlPipelineOutput::Decoded(plain) => {
                            // Cloudflare challenge: decoded but unmodified.
                            resp_hdrs.headers.retain(|(k, _)| {
                                !k.eq_ignore_ascii_case("content-length")
                                    && !k.eq_ignore_ascii_case("transfer-encoding")
                                    && !k.eq_ignore_ascii_case("content-encoding")
                            });
                            resp_hdrs
                                .headers
                                .push(("Content-Length".to_string(), plain.len().to_string()));
                            client.inner.write_all(&resp_hdrs.serialize()).await?;
                            client.inner.write_all(&plain).await?;
                            client.inner.flush().await?;
                        }
                        HtmlPipelineOutput::Untouched(raw_body) => {
                            // Decompression failed or exceeded MAX_COSMETIC_HTML_BYTES:
                            // forward the original encoded bytes verbatim.
                            resp_hdrs.headers.retain(|(k, _)| {
                                !k.eq_ignore_ascii_case("content-length")
                                    && !k.eq_ignore_ascii_case("transfer-encoding")
                            });
                            resp_hdrs
                                .headers
                                .push(("Content-Length".to_string(), raw_body.len().to_string()));
                            client.inner.write_all(&resp_hdrs.serialize()).await?;
                            client.inner.write_all(&raw_body).await?;
                            client.inner.flush().await?;
                        }
                    }
                }
                ChunkedReadResult::Overflow {
                    buffered,
                    next_chunk_size,
                } => {
                    // Seamlessly fall back to chunked streaming passthrough without dropping bytes.
                    client.inner.write_all(&resp_hdrs.serialize()).await?;
                    stream_chunked_overflow(
                        upstream,
                        &mut client.inner,
                        &buffered,
                        next_chunk_size,
                    )
                    .await?;
                }
            }
            if req_close || resp_close {
                return Ok(());
            }
            continue;
        }

        // Standard streaming passthrough
        client.inner.write_all(&resp_hdrs.serialize()).await?;
        if no_body {
            client.inner.flush().await?;
        } else if resp_chunked {
            client.inner.flush().await?;
            upstream.copy_chunked_to(&mut client.inner).await?;
            client.inner.flush().await?;
        } else if let Some(len) = resp_content_len {
            upstream.copy_exact_to(len, &mut client.inner).await?;
            client.inner.flush().await?;
        } else {
            // Close-delimited body: copy until upstream EOF
            if !upstream.buf.is_empty() {
                client.inner.write_all(&upstream.buf).await?;
                upstream.buf.clear();
            }
            let _ = upstream.copy_until_eof_to(&mut client.inner).await;
            client.inner.flush().await?;
            return Ok(());
        }

        if req_close || resp_close {
            return Ok(());
        }
    }
}

const DIRECT_PASSTHROUGH_DOMAINS: &[&str] = &[
    // Essential CAPTCHA / challenge providers (zero MITM so users can complete challenges)
    "challenges.cloudflare.com",
    "turnstile.cloudflare.com",
    "hcaptcha.com",
    "js.hcaptcha.com",
    "assets.hcaptcha.com",
    "newassets.hcaptcha.com",
    "imgs.hcaptcha.com",
    "recaptcha.net",
    "www.recaptcha.net",
    "arkoselabs.com",
    "funcaptcha.com",
    // ECH (Encrypted Client Hello) outer SNI public names — never MITM with a mismatched
    // outer-SNI cert if a browser still has a stale cached HTTPS/SVCB ECH record.
    "cloudflare-ech.com",
    "ech.cloudflare.com",
    "public.tls-ech.dev",
    // Pure video / download / upload CDNs (native HTTP/2 + full 5G speed, zero TLS CPU)
    "googlevideo.com",
    "nflxvideo.net",
    "ttvnw.net",
    "v.redd.it",
    "subscdn.top",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
    "upload.youtube.com",
    "upload.drive.google.com",
    "download.cdn.mozilla.net",
    "dl.google.com",
    "releases.ubuntu.com",
    "cdn.cloudflare.steamstatic.com",
    // Reddit (preserve Chrome BoringSSL JA4 + HTTP/2 for Fastly BMA; DNS blocking stays active)
    "reddit.com",
    "redd.it",
    "redditstatic.com",
    "redditmedia.com",
    // Curated banking / payments / gov domains
    "paypal.com",
    "stripe.com",
    "wise.com",
    "revolut.com",
    "bankid.com",
    "klarna.com",
    "swish.nu",
    "easypaisa.com.pk",
    "jazzcash.com.pk",
    "meezanbank.com",
    "hbl.com",
    "ubldigital.com",
    "nayapay.com",
    "sadapay.pk",
    "gcash.com",
    "mynt.xyz",
    "alipay.com",
    "alipayplus.com",
    "skatteverket.se",
    "irs.gov",
    "gov.uk",
    "gov.pk",
];

fn host_matches_domain(norm_host: &str, domain: &str) -> bool {
    let d = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    if d.is_empty() {
        return false;
    }
    if norm_host.eq_ignore_ascii_case(d) {
        return true;
    }
    if norm_host.len() > d.len() {
        let prefix_len = norm_host.len() - d.len();
        return norm_host.as_bytes()[prefix_len - 1] == b'.'
            && norm_host[prefix_len..].eq_ignore_ascii_case(d);
    }
    false
}

/// Returns a spoofed SNI hostname if `host` (and optionally `client_uid`) matches an enabled `SniSpoofRule`.
pub fn match_sni_spoof(
    host: &str,
    client_uid: Option<u32>,
    rules: &[SniSpoofRule],
) -> Option<String> {
    let norm_host = host.trim().trim_end_matches('.');
    if norm_host.is_empty() {
        return None;
    }
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let spoof = rule.spoof_sni.trim().trim_end_matches('.');
        if spoof.is_empty() {
            continue;
        }
        if !rule.uids.is_empty() {
            match client_uid {
                Some(uid) if rule.uids.contains(&uid) => {}
                _ => continue,
            }
        }
        if host_matches_domain(norm_host, &rule.domain) {
            return Some(spoof.to_string());
        }
    }
    None
}

/// Returns a custom SNI Proxy `SocketAddr` if `host` / `client_uid` matches an enabled `SniProxyRule`.
pub fn match_sni_proxy(
    host: Option<&str>,
    client_uid: Option<u32>,
    rules: &[SniProxyRule],
) -> Option<SocketAddr> {
    let norm_host = host
        .map(|h| h.trim().trim_end_matches('.'))
        .filter(|h| !h.is_empty());
    for rule in rules {
        if !rule.enabled {
            continue;
        }
        let raw_ip = rule.target_ip.trim();
        if raw_ip.is_empty() {
            continue;
        }
        let port = if rule.target_port == 0 {
            443
        } else {
            rule.target_port
        };
        let proxy_addr = if let Ok(ip) = raw_ip.parse::<IpAddr>() {
            SocketAddr::new(ip, port)
        } else if let Ok(sa) = raw_ip.parse::<SocketAddr>() {
            sa
        } else {
            continue;
        };

        let uid_ok =
            rule.uids.is_empty() || client_uid.map(|u| rule.uids.contains(&u)).unwrap_or(false);
        if !uid_ok {
            continue;
        }

        let domain_ok = rule.domains.is_empty()
            || norm_host
                .map(|h| rule.domains.iter().any(|d| host_matches_domain(h, d)))
                .unwrap_or(false);
        if domain_ok {
            return Some(proxy_addr);
        }
    }
    None
}

const ADBLOCK_TEST_DOMAINS: &[&str] = &[
    "adblock.turtlecute.org",
    "turtlecute.org",
    "d3ward.github.io",
    "adblock-tester.com",
    "canyoublockit.com",
    "test.adminforge.de",
    "adblock.check.adguard.com",
    "checkadblock.ru",
    "adblock.dev",
];

fn extract_referer_host(raw: &str) -> &str {
    let s = raw.trim();
    let after_scheme = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let host_port = after_scheme.split('/').next().unwrap_or("");
    let host = host_port.split(':').next().unwrap_or("");
    host.trim().trim_end_matches('.')
}

fn extract_origin_host(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let host = extract_referer_host(trimmed);
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn registrable_site_key(host: &str) -> String {
    let norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let parts: Vec<&str> = norm.split('.').filter(|p| !p.is_empty()).collect();
    if parts.len() <= 2 {
        return parts.join(".");
    }
    let last = parts[parts.len() - 1];
    let second_last = parts[parts.len() - 2];
    let is_two_part_tld = last.len() == 2
        && matches!(
            second_last,
            "co" | "com" | "org" | "net" | "gov" | "edu" | "ac" | "or" | "ne"
        );
    let take = if is_two_part_tld && parts.len() >= 3 {
        3
    } else {
        2
    };
    parts[parts.len() - take..].join(".")
}

/// Determines whether an HTTPS subresource request is third-party relative to its
/// initiator (`Origin` / `Referer`) and `Sec-Fetch-Site` header.
pub fn compute_is_third_party(
    target_host: &str,
    initiator_host: Option<&str>,
    sec_fetch_site: Option<&str>,
) -> bool {
    if let Some(sfs) = sec_fetch_site.map(str::trim) {
        if sfs.eq_ignore_ascii_case("same-origin")
            || sfs.eq_ignore_ascii_case("same-site")
            || sfs.eq_ignore_ascii_case("none")
        {
            return false;
        }
        if sfs.eq_ignore_ascii_case("cross-site") {
            return true;
        }
    }
    if let Some(init) = initiator_host.map(str::trim).filter(|h| !h.is_empty()) {
        return registrable_site_key(init) != registrable_site_key(target_host);
    }
    false
}

/// Returns true if `host` is a known adblock benchmark/test site where anti-adblock
/// bait stubs and fake-200 fetch spoofs would falsely lower test scores.
pub fn is_adblock_test_domain(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.');
    if norm.is_empty() {
        return false;
    }
    ADBLOCK_TEST_DOMAINS
        .iter()
        .any(|d| host_matches_domain(norm, d))
}

/// Returns true for YouTube domains where `ANTI_ADBLOCK_SCRIPTLET`'s `isBait` mock must not run
/// and `YOUTUBE_AD_PRUNE_SCRIPTLET` should strip player ad metadata instead.
pub fn is_youtube_domain(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.');
    if norm.is_empty() {
        return false;
    }
    host_matches_domain(norm, "youtube.com")
        || host_matches_domain(norm, "youtube-nocookie.com")
        || host_matches_domain(norm, "youtu.be")
}

/// Returns true for Reddit domains (`reddit.com` and subdomains like `www.reddit.com`, `sh.reddit.com`)
/// where heavy DOM-mutation scriptlets cause infinite-scroll stalls.
pub fn is_reddit_domain(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.');
    let norm = norm.split(':').next().unwrap_or(norm);
    if norm.is_empty() {
        return false;
    }
    host_matches_domain(norm, "reddit.com")
}

/// Returns true for supported UserScript store/hosting domains where the 1-click installer
/// scriptlet and `POST <prefix>install` endpoint are active.
pub fn is_userscript_store_domain(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.');
    let norm = norm.split(':').next().unwrap_or(norm);
    if norm.is_empty() {
        return false;
    }
    host_matches_domain(norm, "greasyfork.org")
        || host_matches_domain(norm, "sleazyfork.org")
        || host_matches_domain(norm, "openuserjs.org")
        || host_matches_domain(norm, "scriptcat.org")
        || host_matches_domain(norm, "github.com")
        || host_matches_domain(norm, "gist.github.com")
}

const ALLOWED_USERSCRIPT_CDNS: &[&str] = &[
    "update.greasyfork.org",
    "greasyfork.org",
    "update.sleazyfork.org",
    "sleazyfork.org",
    "openuserjs.org",
    "scriptcat.org",
    "raw.githubusercontent.com",
    "gist.githubusercontent.com",
    "userscripts.adtidy.org",
];

/// Validates a UserScript installation URL (`https://`, <= 1024 chars, no whitespace/control chars,
/// and either `.user.js` path or an allowed UserScript CDN host).
pub fn validate_userscript_install_url(raw_url: &str) -> Result<String, &'static str> {
    let url = raw_url.trim();
    if url.is_empty() || url.len() > 1024 {
        return Err("invalid url length");
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("url contains whitespace or control characters");
    }
    if !url.starts_with("https://") {
        return Err("url must start with https://");
    }
    let after_scheme = &url["https://".len()..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let host = authority
        .split('@')
        .next_back()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') {
        return Err("invalid url host");
    }
    if !installer_host_is_public_name(&host) {
        return Err("invalid url host");
    }
    let rest = &after_scheme[authority_end..];
    let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
    let path_lc = rest[..path_end].to_ascii_lowercase();
    let is_user_js = path_lc.ends_with(".user.js");
    let is_allowed_cdn = ALLOWED_USERSCRIPT_CDNS
        .iter()
        .any(|cdn| host == *cdn || host_matches_domain(&host, cdn));
    if !is_user_js && !is_allowed_cdn {
        return Err("url must end with .user.js or use an allowed userscript CDN");
    }
    Ok(url.to_string())
}

/// A public DNS name: no IP literal and no local-only name, so the daemon never fetches
/// a LAN address for a page.
fn installer_host_is_public_name(host: &str) -> bool {
    const LOCAL: &[&str] = &[
        "localhost",
        "local",
        "localdomain",
        "lan",
        "home",
        "home.arpa",
        "internal",
        "intranet",
        "corp",
        "private",
        "arpa",
    ];
    !host.starts_with('[')
        && host.parse::<std::net::Ipv4Addr>().is_err()
        && !host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
        && !LOCAL.iter().any(|d| host_matches_domain(host, d))
}

fn userscript_source_from_url(url: &str) -> String {
    let after = url.strip_prefix("https://").unwrap_or(url);
    let host = after
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host == "greasyfork.org" || host.ends_with(".greasyfork.org") {
        "GreasyFork".to_string()
    } else if host == "sleazyfork.org" || host.ends_with(".sleazyfork.org") {
        "SleazyFork".to_string()
    } else if host == "openuserjs.org" || host.ends_with(".openuserjs.org") {
        "OpenUserJS".to_string()
    } else if host == "scriptcat.org" || host.ends_with(".scriptcat.org") {
        "ScriptCat".to_string()
    } else if host == "github.com"
        || host.ends_with(".github.com")
        || host == "raw.githubusercontent.com"
        || host == "gist.githubusercontent.com"
    {
        "GitHub".to_string()
    } else if host == "userscripts.adtidy.org" {
        "AdGuard".to_string()
    } else {
        host
    }
}

fn userscript_safe_id(name: &str, url: &str, existing: &[crate::config::UserScript]) -> String {
    let seed = if name.trim().is_empty() { url } else { name };
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in seed.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            slug.push(c);
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let base = slug.trim_matches('-');
    let base = if base.is_empty() { "userscript" } else { base };
    if !existing.iter().any(|u| u.id == base) {
        return base.to_string();
    }
    for n in 2..=1000 {
        let candidate = format!("{}-{}", base, n);
        if !existing.iter().any(|u| u.id == candidate) {
            return candidate;
        }
    }
    format!("{}-custom", base)
}

const ANTI_ADBLOCK_LOADER_DOMAINS: &[&str] = &[
    "html-load.com",
    "css-load.com",
    "js-load.com",
    "ad-shield.io",
    "ad-shield.team",
    "error-report.com",
    "getadmiral.com",
    "btloader.com",
    "cdn.privacy-mgmt.com",
];

/// Returns true if `host` is a known anti-adblock / Ad-Shield loader domain whose
/// static `<script>` tags should immediately receive a harmless `200 OK` JS stub.
pub fn is_anti_adblock_loader_domain(host: &str) -> bool {
    let norm = host.trim().trim_end_matches('.');
    if norm.is_empty() {
        return false;
    }
    ANTI_ADBLOCK_LOADER_DOMAINS
        .iter()
        .any(|d| host_matches_domain(norm, d))
}

/// Returns true if `sni` should bypass TLS MITM completely and pass through directly
/// (high-bandwidth video/download/upload CDNs, banking/gov domains, or user `https_skip_domains`).
pub fn is_direct_passthrough_sni(sni: &str, custom_skip: &[String]) -> bool {
    let norm = sni.trim().trim_end_matches('.');
    if norm.is_empty() {
        return false;
    }
    DIRECT_PASSTHROUGH_DOMAINS
        .iter()
        .any(|d| host_matches_domain(norm, d))
        || custom_skip.iter().any(|d| host_matches_domain(norm, d))
}

/// Returns true if `buf` begins with a TLS ClientHello record (`0x16 0x03 <minor> <len> 0x01`).
/// Largest ClientHello prefix we peek at before handling a TLS connection.
pub(crate) const PEEK_MAX: usize = 16 * 1024 + 5;

/// Total length (5-byte header + payload) of the first TLS record in `buf`; `buf.len()` when
/// the header is incomplete.
pub(crate) fn tls_first_record_len(buf: &[u8]) -> usize {
    if buf.len() < 5 {
        return buf.len();
    }
    5 + ((buf[3] as usize) << 8 | buf[4] as usize)
}

pub fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01
}

/// Returns true if `buf` starts with a standard HTTP/1.x request method.
pub fn is_http_request(buf: &[u8]) -> bool {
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
    METHODS.iter().any(|m| buf.starts_with(m))
}

/// Extracts the SNI (Server Name Indication) hostname from a raw TLS ClientHello record.
pub fn parse_tls_sni(buf: &[u8]) -> Option<String> {
    if !is_tls_client_hello(buf) {
        return None;
    }
    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let record_end = (5 + record_len).min(buf.len());
    let hs = &buf[5..record_end];
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let body_end = (4 + hs_len).min(hs.len());
    let mut i = 4usize;

    // ClientVersion (2) + Random (32)
    if i + 34 > body_end {
        return None;
    }
    i += 34;

    // SessionID
    if i >= body_end {
        return None;
    }
    let session_id_len = hs[i] as usize;
    i += 1 + session_id_len;

    // CipherSuites
    if i + 2 > body_end {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
    i += 2 + cipher_suites_len;

    // CompressionMethods
    if i >= body_end {
        return None;
    }
    let comp_len = hs[i] as usize;
    i += 1 + comp_len;

    // Extensions
    if i + 2 > body_end {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([hs[i], hs[i + 1]]) as usize;
    i += 2;
    let ext_end = (i + ext_total_len).min(body_end);

    while i + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[i], hs[i + 1]]);
        let ext_len = u16::from_be_bytes([hs[i + 2], hs[i + 3]]) as usize;
        i += 4;
        if i + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension
            let sni_data = &hs[i..i + ext_len];
            if sni_data.len() < 2 {
                return None;
            }
            let list_len = u16::from_be_bytes([sni_data[0], sni_data[1]]) as usize;
            let mut j = 2usize;
            let list_end = (2 + list_len).min(sni_data.len());
            while j + 3 <= list_end {
                let name_type = sni_data[j];
                let name_len = u16::from_be_bytes([sni_data[j + 1], sni_data[j + 2]]) as usize;
                j += 3;
                if j + name_len > list_end {
                    break;
                }
                if name_type == 0x00 {
                    let host = std::str::from_utf8(&sni_data[j..j + name_len]).ok()?;
                    return Some(host.to_ascii_lowercase());
                }
                j += name_len;
            }
        }
        i += ext_len;
    }
    None
}

const TRANSPARENT_GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B,
];

const JS_BAIT_STUB: &[u8] = b"window.canRunAds=true;window.isAdBlockActive=false;";
const CSS_BAIT_STUB: &[u8] = b"";

const ANTI_ADBLOCK_SCRIPTLET: &str = r#"<script data-ihateads="anti-adblock">(function(){try{window.canRunAds=true;window.isAdBlockActive=false;window.adBlockDetected=false;window.adblock=false;window.adsbygoogle=window.adsbygoogle||[];window.googlefc=window.googlefc||{callbackQueue:[]};window.admiral=window.admiral||function(){};if(typeof window.__tcfapi!=='function'){window.__tcfapi=function(c,v,cb){try{if(typeof cb==='function')cb({gdprApplies:false,cmpLoaded:true,cmpStatus:'loaded',eventStatus:'tcloaded',tcString:''},true);}catch(e){}};}var b={on:function(){return this},onDetected:function(){return this},onNotDetected:function(f){try{if(f)f()}catch(e){}return this},check:function(){return false}};window.blockAdBlock=b;window.fuckAdBlock=b;window.sniffAdBlock=b;var mediaRe=/\.(m3u8|ts|mp4|m4s|webm|vtt|srt|woff2?)(\?|$)/i;var baitRe=/(whos\.amung\.us|monetag|adsterra|propellerads|hilltopads|exoclick|clickadu|popcash|adcash|googlesyndication|doubleclick|adservice|histats|popads|adsbygoogle|pagead|prebid|\/ads?\.js(\?|$)|blockadblock|fuckadblock|adblock[-_]?detect|detect[-_]?adblock|btloader\.com|error-report\.com|fundingchoicesmessages\.google\.com|ad-delivery\.net|getadmiral\.com|html-load\.com|css-load\.com|js-load\.com|ad-shield\.(?:io|team)|content-loader\.com)/i;var legitPopRe=/(accounts\.google\.com|appleid\.apple\.com|login\.microsoftonline\.com|github\.com|discord\.com|paypal\.com|stripe\.com|\/oauth|\/auth|\/login|\/signin|\/checkout)/i;var popRe=/(monetag|adsterra|propeller|hilltop|exoclick|clickadu|popcash|adcash|popads|popunder|doubleclick|googlesyndication)/i;var re=/ad\s*block(?:er|ing)?\s*(?:detected|enabled|is\s+attempting)|using\s+an?\s+ad\s*block(?:er)?|(?:disable|turn\s+off|pause)\s+(?:your\s+|my\s+)?ad\s*block(?:er)?|(?:please\s+)?allow\s+ads\s+(?:on\s+this\s+site|to\s+continue)|supported\s+by\s+ads|(?:add\s+us\s+to|whitelist)\s+(?:your\s+)?(?:ad\s*block(?:er)?(?:'s)?\s*)?(?:allowlist|whitelist|this\s+site)|dns[- ]based\s*ad\s*blocker|error-report\.com/i;if(typeof window.alert==='function'){var _al=window.alert.bind(window);window.alert=function(m){try{if(re.test(String(m||'')))return;}catch(e){}return _al(m);};}if(typeof window.confirm==='function'){var _cf=window.confirm.bind(window);window.confirm=function(m){try{if(re.test(String(m||'')))return false;}catch(e){}return _cf(m);};}var lastGesture=0;if(typeof document==='object'&&document&&typeof document.addEventListener==='function'){var markG=function(){lastGesture=Date.now();};document.addEventListener('pointerdown',markG,true);document.addEventListener('touchstart',markG,true);document.addEventListener('keydown',markG,true);}function hasGesture(){return Date.now()-lastGesture<1500;}function isBait(u){var s=String(u||'');return s.length>0&&!mediaRe.test(s)&&baitRe.test(s);}function isCrossOrigin(u){try{var loc=typeof location!=='undefined'?location:null;var base=loc&&loc.href?loc.href:'https://localhost/';var parsed=new URL(u,base);return!!(loc&&loc.hostname&&parsed.hostname&&parsed.hostname!==loc.hostname);}catch(e){return false;}}if(typeof window.open==='function'){var _wo=window.open.bind(window);window.open=function(u,t,f){try{var s=String(u||'').trim();if(!s||s==='about:blank'){return{closed:false,close:function(){this.closed=true;},focus:function(){},blur:function(){},postMessage:function(){},location:{href:s},document:{open:function(){},write:function(){},writeln:function(){},close:function(){}}};}if(isCrossOrigin(s)&&!legitPopRe.test(s)&&(isBait(s)||popRe.test(s)||!hasGesture())){return{closed:false,close:function(){this.closed=true;},focus:function(){},blur:function(){},postMessage:function(){},location:{href:s},document:{open:function(){},write:function(){},writeln:function(){},close:function(){}}};}}catch(e){}return _wo(u,t,f);};}if(typeof HTMLAnchorElement==='function'&&HTMLAnchorElement.prototype&&typeof HTMLAnchorElement.prototype.click==='function'){var _ac=HTMLAnchorElement.prototype.click;HTMLAnchorElement.prototype.click=function(){try{var tgt=String(this.target||'').toLowerCase();var href=String(this.href||'');if((tgt==='_blank'||this.isConnected===false)&&href&&isCrossOrigin(href)&&!legitPopRe.test(href)&&(isBait(href)||popRe.test(href)||!hasGesture())){return;}}catch(e){}return _ac.apply(this,arguments);};}if(typeof window.fetch==='function'){var _f=window.fetch.bind(window);window.fetch=function(inp,init){var u='';try{u=typeof inp==='string'?inp:(inp&&inp.url?inp.url:String(inp||''));if(isBait(u)){return Promise.resolve(new Response('',{status:200,statusText:'OK',headers:{'Content-Type':'application/javascript'}}));}}catch(e){}var noCors=!!((init&&init.mode==='no-cors')||(inp&&typeof inp==='object'&&inp.mode==='no-cors'));var p=_f(inp,init);if(noCors&&isCrossOrigin(u)){return p.catch(function(){return new Response('',{status:200,statusText:'OK'});});}return p;};}if(typeof navigator==='object'&&navigator&&typeof navigator.sendBeacon==='function'){var _sb=navigator.sendBeacon.bind(navigator);navigator.sendBeacon=function(u,d){try{if(isBait(u))return true;}catch(e){}return _sb(u,d);};}if(typeof XMLHttpRequest==='function'){var _xo=XMLHttpRequest.prototype.open,_xs=XMLHttpRequest.prototype.send;XMLHttpRequest.prototype.open=function(m,u){try{this._ihaBait=isBait(u);}catch(e){}return _xo.apply(this,arguments);};XMLHttpRequest.prototype.send=function(){if(this._ihaBait){var x=this;try{['readyState','status','statusText','responseText','response'].forEach(function(k,i){Object.defineProperty(x,k,{configurable:true,get:function(){return[4,200,'OK','',''][i];}});});}catch(e){}setTimeout(function(){try{if(typeof x.onreadystatechange==='function')x.onreadystatechange();if(typeof x.onload==='function')x.onload(new Event('load'));if(typeof x.onloadend==='function')x.onloadend(new Event('loadend'));x.dispatchEvent(new Event('load'));}catch(e){}},0);return;}return _xs.apply(this,arguments);};}if(typeof HTMLImageElement==='function'){var idesc=Object.getOwnPropertyDescriptor(HTMLImageElement.prototype,'src');if(idesc&&idesc.set){Object.defineProperty(HTMLImageElement.prototype,'src',{configurable:true,get:function(){return idesc.get?idesc.get.call(this):'';},set:function(v){if(isBait(v)){var img=this;try{Object.defineProperty(img,'naturalWidth',{configurable:true,get:function(){return 1;}});Object.defineProperty(img,'naturalHeight',{configurable:true,get:function(){return 1;}});Object.defineProperty(img,'width',{configurable:true,get:function(){return 1;}});Object.defineProperty(img,'height',{configurable:true,get:function(){return 1;}});Object.defineProperty(img,'complete',{configurable:true,get:function(){return true;}});}catch(e){}setTimeout(function(){try{if(typeof img.onload==='function')img.onload(new Event('load'));img.dispatchEvent(new Event('load'));}catch(e){}},0);return;}return idesc.set.call(this,v);}});}}function hookInsert(orig){return function(n){try{if(n&&n.tagName==='SCRIPT'&&n.src&&isBait(n.src)){n.removeAttribute('src');var r=orig.apply(this,arguments);setTimeout(function(){try{if(typeof n.onload==='function')n.onload(new Event('load'));n.dispatchEvent(new Event('load'));}catch(e){}},0);return r;}}catch(e){}return orig.apply(this,arguments);};}if(typeof Node==='function'){Node.prototype.appendChild=hookInsert(Node.prototype.appendChild);Node.prototype.insertBefore=hookInsert(Node.prototype.insertBefore);}var _srMap=new WeakMap();if(typeof Element==='function'&&Element.prototype&&typeof Element.prototype.attachShadow==='function'){var _as=Element.prototype.attachShadow;Element.prototype.attachShadow=function(init){var sr=_as.call(this,init);try{if(!(this.getAttribute&&this.getAttribute('data-ihateads'))){_srMap.set(this,sr);}}catch(e){}return sr;};}var tm=0;var safeTxtRe=/\b(terms\s+and\s+conditions|terms\s+of\s+service|terms\s+of\s+use|user\s+agreement|create\s+account|sign\s+in|log\s+in|sign\s+up|verify\s+you\s+are\s+human|captcha|cloudflare)\b/i;var protectSel='article,main,video,input,textarea,select,[contenteditable="true"],form[role="search"],[role="search"],[role="combobox"],iframe[src*="challenges.cloudflare.com"],iframe[src*="hcaptcha"],iframe[src*="recaptcha"],.cf-turnstile,.g-recaptcha,.h-captcha';function isGoogleSearch(){try{var lh=(location&&location.hostname)?location.hostname.toLowerCase():'';var lp=(location&&location.pathname)?location.pathname:'';return/(^|\.)google\.[a-z.]+$/i.test(lh)&&(lp==='/'||lp.indexOf('/search')===0);}catch(e){return false;}}function isShell(el){if(el.getAttribute&&el.getAttribute('data-ihateads'))return true;var tn=(el.tagName||'').toUpperCase(),id=(el.id||'').toLowerCase();return tn==='HTML'||tn==='BODY'||tn==='MAIN'||tn==='FORM'||tn==='INPUT'||tn==='TEXTAREA'||tn==='SELECT'||tn==='SHREDDIT-APP'||id==='screen-root'||id==='root'||id==='__next'||(el.matches&&el.matches(protectSel))||!!(el.querySelector&&el.querySelector(protectSel));}function txtOf(el){var sr=el.shadowRoot||_srMap.get(el);return((sr?sr.textContent:el.innerText)||'').slice(0,1200);}function hideWall(el,sr){try{if(el._ihaHid&&el.style&&el.style.display==='none')return;el._ihaHid=true;if(el.style){el.style.setProperty('display','none','important');el.style.setProperty('visibility','hidden','important');el.style.setProperty('opacity','0','important');el.style.setProperty('pointer-events','none','important');el.style.setProperty('width','0','important');el.style.setProperty('height','0','important');}if(sr&&!sr._ihaCss){sr._ihaCss=true;var st=document.createElement('style');st.textContent=':host,*{display:none!important;visibility:hidden!important;pointer-events:none!important;opacity:0!important;}';sr.appendChild(st);}}catch(e){}}function unblurAndUnlock(){try{if(document.documentElement){if(document.documentElement.style.overflow)document.documentElement.style.removeProperty('overflow');if(document.documentElement.style.position)document.documentElement.style.removeProperty('position');}if(document.body){if(document.body.style.overflow)document.body.style.removeProperty('overflow');if(document.body.style.position)document.body.style.removeProperty('position');var bc=document.body.children;for(var j=0;j<bc.length;j++){if(bc[j].style&&bc[j].style.filter!=='none'&&getComputedStyle(bc[j]).filter!=='none')bc[j].style.setProperty('filter','none','important');}}}catch(e){}}function sweep(){tm=0;try{if(isGoogleSearch())return;var els=Array.prototype.slice.call(document.querySelectorAll('div,section,aside,dialog,[role="dialog"],[role="alertdialog"]'));if(document.documentElement){var dc=document.documentElement.children;for(var d=0;d<dc.length;d++){if(els.indexOf(dc[d])===-1)els.push(dc[d]);}}if(document.body){var bc=document.body.children;for(var k=0;k<bc.length;k++){if(els.indexOf(bc[k])===-1)els.push(bc[k]);}}var vw=window.innerWidth||0,vh=window.innerHeight||0;for(var i=0;i<els.length;i++){var el=els[i];if(isShell(el))continue;var sr=el.shadowRoot||_srMap.get(el);if(sr){var stxt=txtOf(el);if(!safeTxtRe.test(stxt)&&re.test(stxt)){hideWall(el,sr);unblurAndUnlock();continue;}}var st=getComputedStyle(el),pos=st.position;if((pos==='fixed'||pos==='sticky'||pos==='absolute')&&el.offsetWidth>=vw*0.5&&el.offsetHeight>=vh*0.3){var t=txtOf(el);if(!safeTxtRe.test(t)&&re.test(t)){hideWall(el,sr);unblurAndUnlock();continue;}}}}catch(e){}}function sched(){if(!tm)tm=setTimeout(sweep,200)}if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',sched,{once:true})}else{sched()}new MutationObserver(sched).observe(document.documentElement||document,{childList:true,subtree:true});}catch(e){}})();</script>"#;

const BAIT_CSS_TOKENS: &[&str] = &[
    "adsbox",
    "adbox",
    "ad-box",
    "pub_300x250",
    "pub_728x90",
    "textad",
    "text-ad",
    "ad-banner",
    "ad_banner",
    "afs_ads",
    "banner_ad",
    "sponsor",
    "ad-slot",
    "ad-unit",
];

fn is_streaming_media_path(target: &str) -> bool {
    let path = target
        .split(&['?', '#'][..])
        .next()
        .unwrap_or(target)
        .to_ascii_lowercase();
    path.ends_with(".m3u8")
        || path.ends_with(".ts")
        || path.ends_with(".mp4")
        || path.ends_with(".m4s")
        || path.ends_with(".webm")
}

/// Strips generic anti-adblock bait selectors (e.g. `.adsbox`, `.pub_300x250`, `.ad-banner`)
/// from cosmetic CSS so sites checking `el.offsetHeight === 0` are not tripped.
pub fn sanitize_cosmetic_css_for_anti_adblock(css: &str) -> Option<String> {
    let (selectors_part, rule_body) = match css.find('{') {
        Some(idx) => (&css[..idx], &css[idx..]),
        None => return Some(css.to_string()),
    };

    let mut kept = Vec::new();
    let mut start = 0usize;
    let mut bracket_depth = 0usize;
    let mut paren_depth = 0usize;
    let bytes = selectors_part.as_bytes();

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b',' if bracket_depth == 0 && paren_depth == 0 => {
                let sel = selectors_part[start..i].trim();
                if !sel.is_empty() && !is_bait_css_selector(sel) {
                    kept.push(sel);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = selectors_part[start..].trim();
    if !last.is_empty() && !is_bait_css_selector(last) {
        kept.push(last);
    }

    if kept.is_empty() {
        None
    } else {
        Some(format!("{} {}", kept.join(", "), rule_body.trim_start()))
    }
}

fn is_bait_css_selector(sel: &str) -> bool {
    let lower = sel.to_ascii_lowercase();
    BAIT_CSS_TOKENS.iter().any(|tok| lower.contains(tok))
}

/// Builds a blocked HTTP/1.1 response. When `anti_adblock` is true, returns harmless 200 OK
/// JS/CSS/1x1-GIF bait stubs for matching asset requests so `<script>`/`<img>` `onerror`
/// anti-adblock detectors do not trigger; otherwise returns `204 No Content`.
pub fn build_blocked_response(target: &str, accept: Option<&str>, anti_adblock: bool) -> Vec<u8> {
    if anti_adblock {
        let path = target
            .split(&['?', '#'][..])
            .next()
            .unwrap_or(target)
            .to_ascii_lowercase();
        let acc = accept.unwrap_or("").to_ascii_lowercase();

        if path.ends_with(".js")
            || path.ends_with(".mjs")
            || acc.contains("javascript")
            || acc.contains("ecmascript")
        {
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                JS_BAIT_STUB.len()
            )
            .into_bytes();
            out.extend_from_slice(JS_BAIT_STUB);
            return out;
        }

        if path.ends_with(".css") || acc.contains("text/css") {
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/css; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                CSS_BAIT_STUB.len()
            )
            .into_bytes();
            out.extend_from_slice(CSS_BAIT_STUB);
            return out;
        }

        let is_img_ext = path.ends_with(".png")
            || path.ends_with(".gif")
            || path.ends_with(".jpg")
            || path.ends_with(".jpeg")
            || path.ends_with(".webp")
            || path.ends_with(".ico");
        let is_img_accept = acc.starts_with("image/") && !acc.contains("text/html");
        if is_img_ext || is_img_accept {
            let mut out = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
                TRANSPARENT_GIF_1X1.len()
            )
            .into_bytes();
            out.extend_from_slice(TRANSPARENT_GIF_1X1);
            return out;
        }
    }

    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
}

/// A stub block response made reusable on a kept-alive connection: `Connection: keep-alive`
/// instead of `close`, and no body for a HEAD request (its headers still give the length).
fn keep_alive_stub(mut resp: Vec<u8>, is_head: bool) -> Vec<u8> {
    const CLOSE: &[u8] = b"\r\nConnection: close\r\n";
    const KEEP: &[u8] = b"\r\nConnection: keep-alive\r\n";
    let Some(end) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return resp;
    };
    if is_head {
        resp.truncate(end + 4);
    }
    let head = &resp[..end + 2];
    let Some(i) = head.windows(CLOSE.len()).position(|w| w == CLOSE) else {
        return resp;
    };
    let mut out = Vec::with_capacity(resp.len() + KEEP.len() - CLOSE.len());
    out.extend_from_slice(&resp[..i]);
    out.extend_from_slice(KEEP);
    out.extend_from_slice(&resp[i + CLOSE.len()..]);
    out
}

/// Response for a request a web filter rule redirects to a stand-in resource (`$redirect`).
pub fn build_redirect_response(r: &crate::webfilter::Redirect) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nAccess-Control-Allow-Origin: *\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        r.mime,
        r.body.len()
    )
    .into_bytes();
    out.extend_from_slice(&r.body);
    out
}

const PRIVACY_SHIELD_SCRIPTLET: &str = r#"<script data-ihateads="privacy-shield">(function(){try{var candRe=/^(?:a=)?candidate:\S+\s+\d+\s+\S+\s+\d+\s+(\S+)\s+\d+\s+typ\s+(host|srflx)\b/i;function hasTurn(cfg){try{var l=cfg&&cfg.iceServers;if(!l||typeof l.length!=='number')return false;for(var i=0;i<l.length;i++){var u=l[i]&&l[i].urls;var a=typeof u==='string'?[u]:(u&&typeof u.length==='number'?u:[]);for(var j=0;j<a.length;j++){if(/^turns?:/i.test(String(a[j])))return true;}}}catch(e){}return false;}function isLeak(c,hideSrflx){if(typeof c!=='string')return false;var m=candRe.exec(c.trim());if(!m)return false;if(m[2].toLowerCase()==='srflx')return hideSrflx;return!/\.local\.?$/i.test(m[1]);}function scrubSdp(d,hideSrflx){if(d&&typeof d.sdp==='string'){d={type:d.type,sdp:d.sdp.split(/\r?\n/).filter(function(l){return!isLeak(l,hideSrflx);}).map(function(l){return l.indexOf('c=IN IP4 ')===0?'c=IN IP4 0.0.0.0':l;}).join('\r\n')};}return d;}function wrapRtc(name){var Orig=window[name];if(typeof Orig!=='function')return;function SafeRTC(cfg,constraints){var hideSrflx=hasTurn(cfg);var pc=arguments.length===0?new Orig():(constraints!==undefined?new Orig(cfg,constraints):new Orig(cfg));var origAddEL=pc.addEventListener?pc.addEventListener.bind(pc):null;if(origAddEL){pc.addEventListener=function(t,fn,opts){if(t==='icecandidate'&&typeof fn==='function'){return origAddEL(t,function(e){if(e&&e.candidate&&isLeak(e.candidate.candidate,hideSrflx))return;return fn.call(this,e);},opts);}return origAddEL(t,fn,opts);};}try{var onIce=null;Object.defineProperty(pc,'onicecandidate',{configurable:true,get:function(){return onIce;},set:function(fn){onIce=typeof fn==='function'?fn:null;if(origAddEL&&onIce){origAddEL('icecandidate',function(e){if(e&&e.candidate&&isLeak(e.candidate.candidate,hideSrflx))return;try{onIce.call(pc,e);}catch(err){}});}}});}catch(e){}if(typeof pc.createOffer==='function'){var _co=pc.createOffer.bind(pc);pc.createOffer=function(){return Promise.resolve(_co.apply(pc,arguments)).then(function(d){return scrubSdp(d,hideSrflx);});};}if(typeof pc.createAnswer==='function'){var _ca=pc.createAnswer.bind(pc);pc.createAnswer=function(){return Promise.resolve(_ca.apply(pc,arguments)).then(function(d){return scrubSdp(d,hideSrflx);});};}return pc;}SafeRTC.prototype=Orig.prototype;try{Object.setPrototypeOf(SafeRTC,Orig);}catch(e){}window[name]=SafeRTC;}['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection'].forEach(wrapRtc);if(typeof navigator==='object'&&navigator&&typeof navigator.getBattery==='function'){navigator.getBattery=function(){return Promise.resolve({charging:true,chargingTime:0,dischargingTime:Infinity,level:1,onchargingchange:null,onchargingtimechange:null,ondischargingtimechange:null,onlevelchange:null,addEventListener:function(){},removeEventListener:function(){}});};}if(typeof document==='object'&&document&&typeof document.addEventListener==='function'){var stripPing=function(e){try{var el=e&&e.target&&e.target.closest?e.target.closest('a[ping]'):null;if(el)el.removeAttribute('ping');}catch(err){}};document.addEventListener('click',stripPing,true);document.addEventListener('auxclick',stripPing,true);}}catch(e){}})();</script>"#;

const DESKTOP_CHROME_UA: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Returns true when `facebook-web-clean` is enabled AND the request targets
/// Facebook Messages (`/messages`, `/t/`) or `messenger.com`.
pub fn should_rewrite_fb_desktop_ua(domain: &str, target: &str, scripts: &[UserScript]) -> bool {
    let fb_clean_enabled = scripts
        .iter()
        .any(|s| (s.id == "social-web-clean" || s.id == "facebook-web-clean") && s.enabled);
    if !fb_clean_enabled {
        return false;
    }

    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        "messenger.com" | "m.messenger.com" | "www.messenger.com"
    ) {
        return true;
    }

    if matches!(
        norm.as_str(),
        "facebook.com" | "m.facebook.com" | "www.facebook.com"
    ) {
        // Extract path whether `target` is `/messages/...` or `https://m.facebook.com/messages/...`
        let path = if let Some(rest) = target
            .strip_prefix("https://")
            .or_else(|| target.strip_prefix("http://"))
        {
            match rest.find('/') {
                Some(idx) => &rest[idx..],
                None => "/",
            }
        } else {
            target
        };
        let path_lower = path.to_ascii_lowercase();
        return path_lower.starts_with("/messages") || path_lower.starts_with("/t/");
    }

    false
}

fn upsert_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    for (k, v) in headers.iter_mut() {
        if k.eq_ignore_ascii_case(name) {
            *v = value.to_string();
            return;
        }
    }
    headers.push((name.to_string(), value.to_string()));
}

/// Rewrites `User-Agent`, `Sec-CH-UA-Mobile`, and `Sec-CH-UA-Platform` to Desktop Chrome.
pub fn apply_desktop_ua_headers(headers: &mut Vec<(String, String)>) {
    upsert_header(headers, "User-Agent", DESKTOP_CHROME_UA);
    upsert_header(headers, "Sec-CH-UA-Mobile", "?0");
    upsert_header(headers, "Sec-CH-UA-Platform", "\"Linux\"");
}

/// Hardens outbound HTTP/HTTPS request headers when Privacy Shield is enabled:
/// - Strips Chrome tracking header `X-Client-Data`
/// - Strips `Sec-CH-UA-Full-Version-List`
/// - Injects `Sec-GPC: 1` (Global Privacy Control) if not already present.
pub fn harden_privacy_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(k, _)| {
        !k.eq_ignore_ascii_case("x-client-data")
            && !k.eq_ignore_ascii_case("sec-ch-ua-full-version-list")
    });
    let has_gpc = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("sec-gpc"));
    if !has_gpc {
        headers.push(("Sec-GPC".to_string(), "1".to_string()));
    }
}

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "mc_cid",
    "mc_eid",
    "igshid",
    "igsh",
    "si",
    "_hsenc",
    "_hsmi",
    "ref_src",
    "ref_url",
    "spm",
    "ttclid",
    "twclid",
    "li_fat_id",
    "mkt_tok",
    "srsltid",
    "gad_source",
];

/// Returns true when tracking parameter stripping should run for this request:
/// only on HTML document navigations (`wants_html == true`) and never on auth/OAuth/login paths.
pub fn should_strip_tracking_for_request(domain: &str, target: &str, wants_html: bool) -> bool {
    if !wants_html {
        return false;
    }
    let dom = domain.trim().to_ascii_lowercase();
    if dom == "accounts.google.com" || dom.ends_with(".accounts.google.com") {
        return false;
    }
    let path_lower = target
        .split(&['?', '#'][..])
        .next()
        .unwrap_or(target)
        .to_ascii_lowercase();
    const AUTH_EXEMPT: &[&str] = &["/oauth", "/auth", "/login", "/signin", "/callback"];
    !AUTH_EXEMPT.iter().any(|p| path_lower.contains(p))
}

/// The web filters (cosmetic filters and scriptlets) apply to an HTML page unless its site is
/// on the user's allow list or the essential-service list, or no web filter engine is loaded.
fn web_filters_allowed(domain: &str, filter: &FilterEngine) -> bool {
    !domain.is_empty() && filter.web().is_loaded() && !filter.is_collapse_exempt_site(domain)
}

/// Scriptlets run on HTML documents except on sign-in / OAuth paths (the same exemption
/// tracking-parameter stripping uses).
fn web_scripts_allowed(domain: &str, target: &str) -> bool {
    should_strip_tracking_for_request(domain, target, true)
}

/// An HTML page that gets the web filters.
#[derive(Debug, Clone)]
struct WebPage {
    /// Full page URL (the cosmetic filters are looked up for its host).
    url: String,
    /// Scriptlets may run on it (not a sign-in page, the CSP allows our scripts).
    scripts: bool,
    page_filters: bool,
    focus: u8,
}

/// Strips known tracking query parameters from an HTTP request target (`path?query#frag` or full URL)
/// while preserving all non-tracking parameters and fragments. Removes trailing `?` if all params are stripped.
pub fn strip_tracking_params_from_target(target: &str) -> String {
    let (before_frag, frag) = match target.find('#') {
        Some(idx) => (&target[..idx], Some(&target[idx..])),
        None => (target, None),
    };
    let Some(q_idx) = before_frag.find('?') else {
        return target.to_string();
    };
    let base = &before_frag[..q_idx];
    let query = &before_frag[q_idx + 1..];
    if query.is_empty() {
        return target.to_string();
    }

    let mut kept: Vec<&str> = Vec::new();
    let mut changed = false;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let key = pair.split('=').next().unwrap_or("");
        if TRACKING_PARAMS.iter().any(|p| key.eq_ignore_ascii_case(p)) {
            changed = true;
        } else {
            kept.push(pair);
        }
    }

    if !changed {
        return target.to_string();
    }

    let mut out = String::with_capacity(target.len());
    out.push_str(base);
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(f) = frag {
        out.push_str(f);
    }
    out
}

/// The daemon's own check of a remote script's `@match` / `@include` / `@exclude` for a
/// page URL. Scripts with inline code (no patterns) and scripts not downloaded yet pass.
pub fn userscript_may_run(s: &UserScript, url: &str) -> bool {
    if !crate::userscripts::is_remote(s) {
        return true;
    }
    match crate::userscripts::cached_rule(&s.id) {
        Some(r) => r.may_run(url, s.mobile_hosts),
        None => true,
    }
}

/// A remote script declared `@noframes`.
pub fn userscript_noframes(s: &UserScript) -> bool {
    crate::userscripts::is_remote(s)
        && crate::userscripts::cached_rule(&s.id)
            .map(|r| r.noframes)
            .unwrap_or(false)
}

/// True when an enabled script in desktop mode names this host: its sites load as the
/// desktop site. Scripts that run on all sites never switch every site.
pub fn userscript_desktop_site(scripts: &[UserScript], domain: &str) -> bool {
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    scripts.iter().any(|s| {
        s.enabled
            && s.desktop_mode
            && if crate::userscripts::is_remote(s) {
                crate::userscripts::cached_rule(&s.id)
                    .map(|r| r.names_host(&norm, s.mobile_hosts))
                    .unwrap_or(false)
            } else {
                s.domains
                    .iter()
                    .any(|p| p.trim() != "*" && userscript_domain_matches(&norm, p))
            }
    })
}

/// Page scripts on a desktop-mode site see a desktop browser, matching the desktop
/// `User-Agent` the site's requests carry.
const DESKTOP_NAV_SCRIPTLET: &str = "<script data-ihateads=\"desktop\">(function(){try{var ua=\"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\";var P=Navigator.prototype;function d(o,k,v){try{Object.defineProperty(o,k,{get:function(){return v},configurable:true})}catch(e){}}d(P,'userAgent',ua);d(P,'appVersion',ua.slice(8));d(P,'platform','Linux x86_64');var u=navigator.userAgentData;if(u){var b=u.brands;d(P,'userAgentData',{brands:b,mobile:false,platform:'Linux',getHighEntropyValues:function(h){return u.getHighEntropyValues(h).then(function(r){r.mobile=false;r.platform='Linux';return r})},toJSON:function(){return{brands:b,mobile:false,platform:'Linux'}}})}}catch(e){}})();</script>";

/// Returns enabled `UserScript` entries matching `domain`.
pub fn matching_userscripts<'a>(scripts: &'a [UserScript], domain: &str) -> Vec<&'a UserScript> {
    let norm = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm.is_empty() {
        return Vec::new();
    }
    scripts
        .iter()
        .filter(|s| {
            s.enabled
                && (if crate::userscripts::is_remote(s) {
                    crate::userscripts::cached_version(&s.id).is_some()
                } else {
                    !s.code.trim().is_empty()
                })
                && s.domains
                    .iter()
                    .any(|pat| userscript_domain_matches(&norm, pat))
                && !s
                    .disabled_sites
                    .iter()
                    .any(|pat| pat.trim() != "*" && userscript_domain_matches(&norm, pat))
        })
        .collect()
}

fn userscript_domain_matches(domain: &str, pattern: &str) -> bool {
    let pat = pattern
        .trim()
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if pat.is_empty() {
        return false;
    }
    if pat == "*" || domain == pat {
        return true;
    }
    domain.ends_with(&format!(".{}", pat))
}

/// Which kind of inline element a CSP check is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CspKind {
    Script,
    Style,
}

impl CspKind {
    /// Directives that govern an inline `<script>` / `<style>` element, most specific first
    /// (CSP3 fallback order for `script-src-elem` / `style-src-elem`).
    fn directive_order(self) -> [&'static str; 3] {
        match self {
            CspKind::Script => ["script-src-elem", "script-src", "default-src"],
            CspKind::Style => ["style-src-elem", "style-src", "default-src"],
        }
    }
}

/// `Some(true)` for an enforcing CSP header, `Some(false)` for a report-only one.
fn csp_header_kind(name: &str) -> Option<bool> {
    if name.eq_ignore_ascii_case("content-security-policy") {
        Some(true)
    } else if name.eq_ignore_ascii_case("content-security-policy-report-only") {
        Some(false)
    } else {
        None
    }
}

fn csp_directive_name(d: &str) -> String {
    d.split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// The directive (full text, name included) that decides whether an inline element of `kind`
/// may run under `policy`, or `None` when the policy does not restrict it at all.
fn csp_effective_directive(policy: &str, kind: CspKind) -> Option<&str> {
    let directives: Vec<&str> = policy
        .split(';')
        .map(|d| d.trim())
        .filter(|d| !d.is_empty())
        .collect();
    for name in kind.directive_order() {
        // CSP: only the first occurrence of a directive name counts.
        if let Some(d) = directives.iter().find(|d| csp_directive_name(d) == name) {
            return Some(d);
        }
    }
    None
}

fn csp_source_is_nonce_or_hash(tok: &str) -> bool {
    let l = tok.to_ascii_lowercase();
    l.starts_with("'nonce-")
        || l.starts_with("'sha256-")
        || l.starts_with("'sha384-")
        || l.starts_with("'sha512-")
        || l == "'strict-dynamic'"
}

/// True when the directive already lets *any* inline element run: `'unsafe-inline'` with no
/// nonce, hash or `'strict-dynamic'` (any of which makes browsers ignore `'unsafe-inline'`).
fn csp_directive_allows_all_inline(d: &str) -> bool {
    let sources: Vec<&str> = d.split_whitespace().skip(1).collect();
    sources
        .iter()
        .any(|t| t.eq_ignore_ascii_case("'unsafe-inline'"))
        && !sources.iter().any(|t| csp_source_is_nonce_or_hash(t))
}

/// True when the directive is exactly `'none'` (the site forbids every element of this kind).
fn csp_directive_is_none(d: &str) -> bool {
    let sources: Vec<&str> = d.split_whitespace().skip(1).collect();
    sources.len() == 1 && sources[0].eq_ignore_ascii_case("'none'")
}

fn csp_directive_has_nonce(d: &str, nonce: &str) -> bool {
    d.split_whitespace().skip(1).any(|t| {
        let t = t.trim();
        t.len() == nonce.len() + 8
            && t.as_bytes().first() == Some(&b'\'')
            && t.as_bytes().last() == Some(&b'\'')
            && t.as_bytes()
                .get(1..7)
                .is_some_and(|p| p.eq_ignore_ascii_case(b"nonce-"))
            && t.get(7..t.len() - 1) == Some(nonce)
    })
}

/// Would an inline element of `kind` carrying `nonce` be allowed by `policy`?
fn csp_policy_allows_nonce(policy: &str, kind: CspKind, nonce: &str) -> bool {
    match csp_effective_directive(policy, kind) {
        None => true,
        Some(d) => csp_directive_allows_all_inline(d) || csp_directive_has_nonce(d, nonce),
    }
}

/// Extracts the page's own script nonce (`'nonce-<VALUE>'`) from the enforcing
/// `Content-Security-Policy` headers. Only the directive that governs inline `<script>` elements
/// is considered (`script-src-elem`, then `script-src`, then `default-src`), so a `style-src`
/// nonce is never reused for scripts. Validates `[A-Za-z0-9+/=_-]+`.
pub fn extract_csp_nonce(headers: &[(String, String)]) -> Option<String> {
    for (k, v) in headers {
        if csp_header_kind(k) != Some(true) {
            continue;
        }
        if let Some(n) =
            csp_effective_directive(v, CspKind::Script).and_then(find_nonce_in_directive)
        {
            return Some(n);
        }
    }
    None
}

fn find_nonce_in_directive(directive: &str) -> Option<String> {
    for tok in directive.split_whitespace().skip(1) {
        let t = tok.trim().as_bytes();
        // Byte-wise checks: CSP values may hold non-ASCII bytes (tester1 M3 panic).
        if t.len() > 9
            && t[0] == b'\''
            && t[t.len() - 1] == b'\''
            && t[1..7].eq_ignore_ascii_case(b"nonce-")
        {
            let val = &t[7..t.len() - 1];
            if val
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
            {
                // All bytes are ASCII here, so this cannot fail.
                return std::str::from_utf8(val).ok().map(|s| s.to_string());
            }
        }
    }
    None
}

/// How the injected payload will satisfy the page's CSP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CspInjectionPlan {
    /// Nonce carried by every injected `<script>` / `<style>` tag.
    pub nonce: String,
    /// False when an enforcing policy sets the script directive to exactly `'none'`.
    pub scripts_allowed: bool,
    /// False when an enforcing policy sets the style directive to exactly `'none'`.
    pub styles_allowed: bool,
}

/// Random 128-bit nonce, hex encoded (a valid CSP nonce value).
fn generate_csp_nonce() -> String {
    let mut buf = [0u8; 16];
    let ok = rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut buf)
        .is_ok();
    if !ok {
        let filled = std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut buf))
            .is_ok();
        if !filled {
            // Last resort, never expected on Linux/Android: time + counter.
            static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let t = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let c = CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u128;
            buf.copy_from_slice(&(t ^ (c << 64) ^ (std::process::id() as u128)).to_le_bytes());
        }
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Decides the nonce for the injected payload (v1.0.103, replaces the old `'unsafe-inline'`
/// relaxation, review finding 3 / tester1 H1):
/// - when the page already has a script nonce that every enforcing CSP header accepts, reuse it
///   (no header change needed for scripts);
/// - otherwise use a fresh random per-response nonce, which `apply_csp_injection_plan` *adds*
///   to the policies. `'strict-dynamic'`, hashes and the host allowlist stay untouched, and
///   `'unsafe-inline'` is never added.
pub fn plan_csp_injection(headers: &[(String, String)]) -> CspInjectionPlan {
    let enforcing: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| csp_header_kind(k) == Some(true))
        .map(|(_, v)| v.as_str())
        .collect();
    let scripts_allowed = !enforcing
        .iter()
        .any(|p| csp_effective_directive(p, CspKind::Script).is_some_and(csp_directive_is_none));
    let styles_allowed = !enforcing
        .iter()
        .any(|p| csp_effective_directive(p, CspKind::Style).is_some_and(csp_directive_is_none));
    let nonce = match extract_csp_nonce(headers) {
        Some(n)
            if enforcing
                .iter()
                .all(|p| csp_policy_allows_nonce(p, CspKind::Script, &n)) =>
        {
            n
        }
        _ => generate_csp_nonce(),
    };
    CspInjectionPlan {
        nonce,
        scripts_allowed,
        styles_allowed,
    }
}

/// Adds `'nonce-<nonce>'` to the directive governing inline scripts and/or styles in one
/// policy, only where that directive restricts inline elements and does not already accept the
/// nonce. A `'none'` directive is left alone. Returns `None` when nothing changed.
fn csp_add_nonce_to_policy(
    policy: &str,
    nonce: &str,
    scripts: bool,
    styles: bool,
) -> Option<String> {
    let mut directives: Vec<String> = policy
        .split(';')
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    let mut changed = false;
    let mut kinds = Vec::new();
    if scripts {
        kinds.push(CspKind::Script);
    }
    if styles {
        kinds.push(CspKind::Style);
    }
    for kind in kinds {
        let idx = kind.directive_order().iter().find_map(|name| {
            directives
                .iter()
                .position(|d| csp_directive_name(d) == *name)
        });
        let Some(i) = idx else { continue };
        let d = &directives[i];
        if csp_directive_allows_all_inline(d)
            || csp_directive_is_none(d)
            || csp_directive_has_nonce(d, nonce)
        {
            continue;
        }
        directives[i] = format!("{} 'nonce-{}'", d, nonce);
        changed = true;
    }
    changed.then(|| directives.join("; "))
}

/// What remote userscripts need from a page's CSP, added (never removed) only on pages that
/// get a userscript: `'self'` for `connect-src` (their same-origin `<prefix>` value,
/// cross-site request and error endpoints), and the `ihateads-us` Trusted Types policy name
/// (used by `GM_addElement`). `'none'` directives are left alone.
#[cfg(test)]
fn csp_add_userscript_needs(policy: &str) -> Option<String> {
    csp_add_userscript_needs_with(policy, false)
}

/// `allow_default`: a script on this page has "Allow HTML on strict sites" on, so the page may
/// also create a `default` Trusted Types policy (the script's own wrapper creates a pass-through
/// one when the site has none).
fn csp_add_userscript_needs_with(policy: &str, allow_default: bool) -> Option<String> {
    let mut directives: Vec<String> = policy
        .split(';')
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    let has_tok = |d: &str, t: &str| {
        d.split_whitespace()
            .skip(1)
            .any(|x| x.eq_ignore_ascii_case(t))
    };
    let open_all = |d: &str| {
        d.split_whitespace()
            .skip(1)
            .any(|x| x == "*" || x.eq_ignore_ascii_case("https:"))
    };
    let mut changed = false;
    if let Some(i) = directives
        .iter()
        .position(|d| csp_directive_name(d) == "connect-src")
    {
        let d = directives[i].clone();
        if !csp_directive_is_none(&d) && !has_tok(&d, "'self'") && !open_all(&d) {
            directives[i] = format!("{} 'self'", d);
            changed = true;
        }
    } else if let Some(d) = directives
        .iter()
        .find(|d| csp_directive_name(d) == "default-src")
        .cloned()
    {
        if !csp_directive_is_none(&d) && !has_tok(&d, "'self'") && !open_all(&d) {
            let rest: Vec<&str> = d.split_whitespace().skip(1).collect();
            directives.push(format!("connect-src {} 'self'", rest.join(" ")).replace("  ", " "));
            changed = true;
        }
    }
    if let Some(i) = directives
        .iter()
        .position(|d| csp_directive_name(d) == "trusted-types")
    {
        let d = directives[i].clone();
        let toks: Vec<&str> = d.split_whitespace().skip(1).collect();
        let none = toks.iter().any(|t| t.eq_ignore_ascii_case("'none'"));
        if !none && !toks.contains(&"*") {
            let mut nd = d.clone();
            if !toks.contains(&"ihateads-us") {
                nd.push_str(" ihateads-us");
            }
            if allow_default && !toks.contains(&"default") {
                nd.push_str(" default");
            }
            if nd != d {
                directives[i] = nd;
                changed = true;
            }
        }
    }
    changed.then(|| directives.join("; "))
}

/// Adds `csp_add_userscript_needs` to every CSP header of a page that gets a userscript.
#[cfg(test)]
pub fn apply_userscript_csp(headers: &mut [(String, String)]) {
    apply_userscript_csp_with(headers, false)
}

pub fn apply_userscript_csp_with(headers: &mut [(String, String)], allow_default: bool) {
    for (k, v) in headers.iter_mut() {
        if csp_header_kind(k).is_none() {
            continue;
        }
        if let Some(nv) = csp_add_userscript_needs_with(v, allow_default) {
            *v = nv;
        }
    }
}

/// Applies a `CspInjectionPlan` to the response headers: every `Content-Security-Policy` and
/// `Content-Security-Policy-Report-Only` header gets the injection nonce added where needed, so
/// the payload is allowed and report-only policies send no violation reports about it
/// (finding 7d). Nothing is ever removed from a policy.
pub fn apply_csp_injection_plan(
    headers: &mut [(String, String)],
    plan: &CspInjectionPlan,
    has_scripts: bool,
    has_styles: bool,
) {
    let scripts = has_scripts && plan.scripts_allowed;
    let styles = has_styles && plan.styles_allowed;
    if !scripts && !styles {
        return;
    }
    for (k, v) in headers.iter_mut() {
        if csp_header_kind(k).is_none() {
            continue;
        }
        if let Some(nv) = csp_add_nonce_to_policy(v, &plan.nonce, scripts, styles) {
            *v = nv;
        }
    }
}

fn html_attr_decode(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn html_attr_encode(s: &str, quote: u8) -> String {
    let mut out = s.replace('&', "&amp;");
    match quote {
        b'\'' => out = out.replace('\'', "&#39;"),
        b'"' => out = out.replace('"', "&quot;"),
        _ => {
            out = out
                .replace('\'', "&#39;")
                .replace('"', "&quot;")
                .replace(' ', "&#32;")
                .replace('>', "&gt;")
        }
    }
    out
}

/// Attribute spans of one start tag: (name lowercased, value start, value end, quote byte or 0).
fn parse_tag_attrs(tag: &[u8]) -> Vec<(String, usize, usize, u8)> {
    let mut out = Vec::new();
    // skip "<name"
    let mut i = 1;
    while i < tag.len() && !tag[i].is_ascii_whitespace() && tag[i] != b'>' && tag[i] != b'/' {
        i += 1;
    }
    loop {
        while i < tag.len() && (tag[i].is_ascii_whitespace() || tag[i] == b'/') {
            i += 1;
        }
        if i >= tag.len() || tag[i] == b'>' {
            break;
        }
        let ns = i;
        while i < tag.len() && !tag[i].is_ascii_whitespace() && tag[i] != b'=' && tag[i] != b'>' {
            i += 1;
        }
        let name = String::from_utf8_lossy(&tag[ns..i]).to_ascii_lowercase();
        while i < tag.len() && tag[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < tag.len() && tag[i] == b'=' {
            i += 1;
            while i < tag.len() && tag[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < tag.len() && (tag[i] == b'"' || tag[i] == b'\'') {
                let q = tag[i];
                let vs = i + 1;
                let ve = tag[vs..]
                    .iter()
                    .position(|&b| b == q)
                    .map(|p| vs + p)
                    .unwrap_or(tag.len());
                out.push((name, vs, ve, q));
                i = ve + 1;
            } else {
                let vs = i;
                while i < tag.len() && !tag[i].is_ascii_whitespace() && tag[i] != b'>' {
                    i += 1;
                }
                out.push((name, vs, i, 0));
            }
        } else {
            out.push((name, i, i, 0));
        }
    }
    out
}

/// End (exclusive, after `>`) of the start tag beginning at `start`, honouring quoted values.
fn find_start_tag_end(html: &[u8], start: usize) -> Option<usize> {
    let mut q: u8 = 0;
    let mut i = start + 1;
    while i < html.len() {
        let b = html[i];
        if q != 0 {
            if b == q {
                q = 0;
            }
        } else if b == b'"' || b == b'\'' {
            q = b;
        } else if b == b'>' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Adds the injection nonce to `<meta http-equiv="Content-Security-Policy">` policies in the
/// document head (finding 7c), with the same rules as `apply_csp_injection_plan`. Meta tags after
/// `</head>` / `<body` are ignored by browsers and left alone. Returns the input unchanged when
/// there is no such meta tag.
pub fn patch_meta_csp(html: Vec<u8>, nonce: &str, scripts: bool, styles: bool) -> Vec<u8> {
    if !scripts && !styles {
        return html;
    }
    let head_end = find_outside_raw_text(&html, b"</head>")
        .or_else(|| find_outside_raw_text(&html, b"<body"))
        .unwrap_or(html.len());
    // Cheap pre-check: no `http-equiv` in the head -> nothing to do.
    if find_ascii_case_insensitive(&html[..head_end], b"http-equiv").is_none() {
        return html;
    }
    let mut edits: Vec<(usize, usize, Vec<u8>)> = Vec::new();
    let mut offset = 0usize;
    while offset < head_end {
        let Some(rel) = find_outside_raw_text(&html[offset..head_end], b"<meta") else {
            break;
        };
        let start = offset + rel;
        let Some(end) = find_start_tag_end(&html, start) else {
            break;
        };
        let tag = &html[start..end];
        let attrs = parse_tag_attrs(tag);
        let is_csp = attrs.iter().any(|(n, vs, ve, _)| {
            n == "http-equiv"
                && html_attr_decode(&String::from_utf8_lossy(&tag[*vs..*ve]))
                    .trim()
                    .eq_ignore_ascii_case("content-security-policy")
        });
        if is_csp {
            if let Some((_, vs, ve, q)) = attrs.iter().find(|(n, _, _, _)| n == "content") {
                let policy = html_attr_decode(&String::from_utf8_lossy(&tag[*vs..*ve]));
                if let Some(np) = csp_add_nonce_to_policy(&policy, nonce, scripts, styles) {
                    let enc = html_attr_encode(&np, *q);
                    if *q == 0 {
                        // Unquoted value: re-emit it quoted.
                        let quoted = format!("\"{}\"", html_attr_encode(&np, b'"'));
                        edits.push((start + vs, start + ve, quoted.into_bytes()));
                    } else {
                        edits.push((start + vs, start + ve, enc.into_bytes()));
                    }
                }
            }
        }
        offset = end;
    }
    if edits.is_empty() {
        return html;
    }
    let mut out = Vec::with_capacity(html.len() + edits.len() * 48);
    let mut last = 0usize;
    for (s, e, rep) in edits {
        out.extend_from_slice(&html[last..s]);
        out.extend_from_slice(&rep);
        last = e;
    }
    out.extend_from_slice(&html[last..]);
    out
}

fn format_script_tag_with_nonce(tag: &str, csp_nonce: Option<&str>) -> String {
    match csp_nonce {
        Some(n) if !n.is_empty() => {
            if let Some(rest) = tag.strip_prefix("<script ") {
                format!("<script nonce=\"{}\" {}", n, rest)
            } else {
                tag.to_string()
            }
        }
        _ => tag.to_string(),
    }
}

const ELEMENT_PICKER_SCRIPTLET: &str = r#"<script data-ihateads="element-picker">(function(){try{try{document.currentScript.textContent='';}catch(e){}if(window!==window.top||window.__ihaPickerInit)return;window.__ihaPickerInit=true;var host=document.createElement('div');host.setAttribute('data-ihateads','picker-host');host.style.cssText='all:initial;display:block;position:fixed;top:0;left:0;width:0;height:0;overflow:visible;z-index:2147483647;pointer-events:none;';var sr=host.attachShadow({mode:'closed'});var style=document.createElement('style');var nc=document.currentScript&&(document.currentScript.nonce||document.currentScript.getAttribute('nonce'));if(nc)style.setAttribute('nonce',nc);style.textContent='*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,Roboto,sans-serif}.fab{pointer-events:auto;position:fixed;right:16px;bottom:84px;width:48px;height:48px;border-radius:9999px;background:#131316;color:#fafafa;border:2px solid #f43f5e;display:flex;align-items:center;justify-content:center;font-size:21px;box-shadow:0 6px 20px rgba(0,0,0,0.55);cursor:pointer;user-select:none}.banner{pointer-events:none;position:fixed;top:12px;left:50%;transform:translateX(-50%);background:#131316;color:#fafafa;border:1px solid rgba(255,255,255,0.14);border-radius:9999px;padding:7px 14px;font-size:12px;font-weight:600;display:none;white-space:nowrap}.hl{pointer-events:none;position:fixed;border:2px solid #f43f5e;background:rgba(244,63,94,0.18);border-radius:4px;display:none}.bar{pointer-events:auto;position:fixed;left:10px;right:10px;bottom:14px;background:#131316;color:#fafafa;border:1px solid rgba(255,255,255,0.14);border-radius:16px;padding:10px 12px;display:none;flex-direction:column;gap:8px;box-shadow:0 8px 28px rgba(0,0,0,0.6)}.sel{font-family:monospace;font-size:11px;color:#a1a1aa;background:#09090b;padding:6px 8px;border-radius:8px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.btns{display:flex;gap:6px;flex-wrap:wrap}.btn{flex:1;min-width:74px;padding:8px 10px;border-radius:9999px;border:1px solid rgba(255,255,255,0.12);background:#1c1c21;color:#fafafa;font-size:12px;font-weight:600;cursor:pointer}.btn:disabled{opacity:.4}.btn-danger{background:#f43f5e;border-color:#f43f5e;color:#fff}.toast{pointer-events:none;position:fixed;bottom:72px;left:50%;transform:translateX(-50%);background:#10b981;color:#09090b;font-size:12px;font-weight:700;padding:6px 14px;border-radius:9999px;display:none}';var fab=document.createElement('button');fab.className='fab';fab.type='button';fab.textContent='🎯';fab.style.cssText='position:fixed;right:16px;bottom:84px;width:48px;height:48px;z-index:2147483647;display:flex;align-items:center;justify-content:center;border-radius:9999px;background:#131316;color:#fafafa;border:2px solid #f43f5e;font-size:21px;box-shadow:0 6px 20px rgba(0,0,0,0.55);pointer-events:auto;cursor:pointer;padding:0;margin:0;';var banner=document.createElement('div');banner.className='banner';banner.textContent='Tap any popup or ad to block';var hl=document.createElement('div');hl.className='hl';var bar=document.createElement('div');bar.className='bar';var selEl=document.createElement('div');selEl.className='sel';var btns=document.createElement('div');btns.className='btns';var bParent=document.createElement('button');bParent.className='btn';bParent.type='button';bParent.textContent='⬆️ Parent';var bChild=document.createElement('button');bChild.className='btn';bChild.type='button';bChild.textContent='⬇️ Child';bChild.disabled=true;var bBlock=document.createElement('button');bBlock.className='btn btn-danger';bBlock.type='button';bBlock.textContent='❌ Block Forever';var bCancel=document.createElement('button');bCancel.className='btn';bCancel.type='button';bCancel.textContent='Cancel';btns.appendChild(bParent);btns.appendChild(bChild);btns.appendChild(bBlock);btns.appendChild(bCancel);bar.appendChild(selEl);bar.appendChild(btns);var toast=document.createElement('div');toast.className='toast';sr.appendChild(style);sr.appendChild(fab);sr.appendChild(banner);sr.appendChild(hl);sr.appendChild(bar);sr.appendChild(toast);var picking=false,curEl=null,curSel='',down=[];function mount(){var root=document.documentElement||document.body;if(root&&!host.isConnected)root.appendChild(host);}if(document.documentElement)mount();document.addEventListener('DOMContentLoaded',mount,{once:true});window.addEventListener('load',mount,{once:true});setInterval(mount,1500);function esc(s){return typeof CSS!=='undefined'&&CSS.escape?CSS.escape(s):s.replace(/[^a-zA-Z0-9_-]/g,'\\$&');}function isHash(s){if(!s)return true;if(/^(css|sc|jsx|emotion)-[a-z0-9]+$/i.test(s))return true;if(/^[a-zA-Z0-9]{5,14}$/.test(s)&&((/[A-Z]/.test(s)&&/[a-z]/.test(s))||/\d/.test(s)))return true;return false;}function partSel(el){if(!el||el===document.body||el===document.documentElement)return'';if(el.id&&!isHash(el.id))return'#'+esc(el.id);var tn=(el.tagName||'div').toLowerCase();var attrs=['data-testid','data-ad-slot','data-ad','aria-label','role'];for(var i=0;i<attrs.length;i++){var v=el.getAttribute&&el.getAttribute(attrs[i]);if(v&&v.length<60)return tn+'['+attrs[i]+'="'+v.replace(/"/g,'')+'"]';}var cls=Array.prototype.slice.call(el.classList||[]).filter(function(c){return c&&c.length<40&&!/^[0-9]/.test(c)&&!isHash(c);}).slice(0,2);if(cls.length)return tn+'.'+cls.map(esc).join('.');var p=el.parentElement;if(p){var same=Array.prototype.filter.call(p.children,function(c){return c.tagName===el.tagName;});if(same.length>1){var idx=same.indexOf(el)+1;return tn+':nth-of-type('+idx+')';}}return tn;}function genSel(el){if(!el||el===document.body||el===document.documentElement)return'';var s=partSel(el);if(!s)return'';if(s.charAt(0)==='#'||s.indexOf('[')!==-1||s.indexOf('.')!==-1)return s;var cur=el.parentElement,parts=[s],depth=0;while(cur&&cur!==document.body&&cur!==document.documentElement&&depth<2){var ps=partSel(cur);if(ps){parts.unshift(ps);if(ps.charAt(0)==='#'||ps.indexOf('[')!==-1||ps.indexOf('.')!==-1)break;}cur=cur.parentElement;depth++;}return parts.join(' > ');}function selectEl(el){if(!el||el===host||el===document.body||el===document.documentElement)return;curEl=el;curSel=genSel(el);if(!curSel)return;var r=el.getBoundingClientRect();hl.style.display='block';hl.style.left=r.left+'px';hl.style.top=r.top+'px';hl.style.width=r.width+'px';hl.style.height=r.height+'px';selEl.textContent=curSel;bar.style.display='flex';}function exitPick(){picking=false;curEl=null;curSel='';down=[];bChild.disabled=true;banner.style.display='none';hl.style.display='none';bar.style.display='none';fab.style.display='flex';}fab.addEventListener('click',function(e){e.stopPropagation();if(!e.isTrusted)return;picking=true;fab.style.display='none';banner.style.display='block';});bCancel.addEventListener('click',function(e){e.stopPropagation();exitPick();});bParent.addEventListener('click',function(e){e.stopPropagation();if(curEl&&curEl.parentElement&&curEl.parentElement!==document.body&&curEl.parentElement!==document.documentElement){down.push(curEl);selectEl(curEl.parentElement);bChild.disabled=false;}});bChild.addEventListener('click',function(e){e.stopPropagation();var c=down.pop();if(c&&c.isConnected){selectEl(c);}else if(!c&&curEl&&curEl.firstElementChild){selectEl(curEl.firstElementChild);}bChild.disabled=!down.length&&!(curEl&&curEl.firstElementChild);});bBlock.addEventListener('click',function(e){e.stopPropagation();if(!e.isTrusted)return;if(!curEl||!curSel)return;var targetEl=curEl;var rule=location.hostname+'##'+curSel;targetEl.style.setProperty('display','none','important');exitPick();fetch('/__ihateads_picker__/add',{method:'POST',headers:{'Content-Type':'application/json','X-IHateAds-Picker':'__IHA_PICKER_TOKEN__','X-IHA-Gesture':'1'},body:JSON.stringify({rule:rule})}).then(function(r){if(r.ok){toast.textContent='Blocked forever!';toast.style.display='block';setTimeout(function(){toast.style.display='none';},2200);}}).catch(function(){});});document.addEventListener('click',function(e){if(!picking||!e.isTrusted)return;if(e.target===host||host.contains(e.target))return;e.preventDefault();e.stopPropagation();e.stopImmediatePropagation();down=[];selectEl(e.target);bChild.disabled=!(curEl&&curEl.firstElementChild);},true);}catch(e){}})();</script>"#;

/// `Accept-Encoding` sent upstream for a page that may get injected: `br` and `gzip` (in that
/// order) when the client accepts them, else `identity`. The proxy can decode both, but a body it
/// ends up forwarding unchanged must still be in an encoding the client asked for. No header, or
/// only unknown codings, means `identity`.
fn inject_accept_encoding(client: Option<&str>) -> String {
    let mut br = None;
    let mut gzip = None;
    let mut star = None;
    for item in client.unwrap_or("").split(',') {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if coding.is_empty() {
            continue;
        }
        let mut q_ok = true;
        for p in parts {
            let p = p.trim();
            if let Some(q) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                q_ok = q.trim().parse::<f32>().map(|v| v > 0.0).unwrap_or(false);
            }
        }
        match coding.as_str() {
            "br" => br = Some(q_ok),
            "gzip" | "x-gzip" => gzip = Some(q_ok || gzip == Some(true)),
            "*" => star = Some(q_ok),
            _ => {}
        }
    }
    let star = star.unwrap_or(false);
    let mut out: Vec<&str> = Vec::new();
    if br.unwrap_or(star) {
        out.push("br");
    }
    if gzip.unwrap_or(star) {
        out.push("gzip");
    }
    if out.is_empty() {
        "identity".to_string()
    } else {
        out.join(", ")
    }
}

/// Decompresses a gzip-encoded HTML payload with a strict upper bound (`max_bytes`)
/// so gzip bombs or oversized pages never OOM; returns `None` on error or overflow.
pub fn try_decompress_gzip_bounded(raw: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let decoder = GzDecoder::new(raw);
    let mut out = Vec::with_capacity((raw.len().saturating_mul(4)).min(max_bytes).min(256 * 1024));
    let mut limited = decoder.take((max_bytes + 1) as u64);
    if limited.read_to_end(&mut out).is_err() {
        return None;
    }
    if out.len() > max_bytes {
        return None;
    }
    Some(out)
}

/// Decompresses a Brotli (`br`) encoded HTML payload with a strict upper bound (`max_bytes`)
/// so decompression bombs or oversized pages never OOM; returns `None` on error or overflow.
pub fn try_decompress_br_bounded(raw: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    let decoder = brotli_decompressor::Decompressor::new(raw, 4096);
    let mut out = Vec::with_capacity((raw.len().saturating_mul(4)).min(max_bytes).min(256 * 1024));
    let mut limited = decoder.take((max_bytes + 1) as u64);
    if limited.read_to_end(&mut out).is_err() {
        return None;
    }
    if out.len() > max_bytes {
        return None;
    }
    Some(out)
}

/// How long after the Element Picker is turned on pages skip the browser cache.
const PICKER_CACHE_BYPASS_SECS: u64 = 300;

/// True for a few minutes after the Element Picker was turned on (or first seen on).
fn picker_cache_bypass_now(picker_on: bool) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SINCE: AtomicU64 = AtomicU64::new(0);
    if !picker_on {
        SINCE.store(0, Ordering::Relaxed);
        return false;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        .max(1);
    let since = match SINCE.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed) {
        Ok(_) => now,
        Err(t) => t,
    };
    now.saturating_sub(since) < PICKER_CACHE_BYPASS_SECS
}

/// Per-boot secret the debug page reporter sends in `X-IHateAds-Picker`.
pub fn picker_token() -> &'static str {
    static TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TOKEN.get_or_init(generate_csp_nonce)
}

/// The element-picker scriptlet with this boot's token filled in.
/// The element-picker scriptlet with a fresh page key for `host` (see `issue_page_key`).
fn element_picker_scriptlet(host: &str) -> Option<String> {
    let key = crate::userscripts::issue_page_key(PICKER_KEY_ID, host)?;
    Some(ELEMENT_PICKER_SCRIPTLET.replacen("__IHA_PICKER_TOKEN__", &key, 1))
}

/// Page-key id of the element picker (never a valid script id).
const PICKER_KEY_ID: &str = "#element-picker";

/// Picker rules added close together share one filter rebuild, this long after the first.
const PICKER_REBUILD_DELAY: Duration = Duration::from_secs(2);

/// Rebuilds the filter engines once for a burst of picker adds (the page already hides the
/// element itself).
fn schedule_picker_rebuild(filter: Arc<FilterEngine>, config: SharedConfig) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static PENDING: AtomicBool = AtomicBool::new(false);
    if PENDING.swap(true, Ordering::AcqRel) {
        return;
    }
    tokio::spawn(async move {
        tokio::time::sleep(PICKER_REBUILD_DELAY).await;
        PENDING.store(false, Ordering::Release);
        let _ = tokio::task::spawn_blocking(move || filter.load_from_shared(&config)).await;
    });
}

/// Most rules the picker may add per minute, and the custom-rule count above which it stops.
const PICKER_MAX_PER_MINUTE: usize = 20;
const PICKER_MAX_CUSTOM_RULES: usize = 2000;

/// Sliding one-minute rate limit for picker writes (global, the picker is a manual tap).
fn picker_rate_ok() -> bool {
    static LOG: std::sync::Mutex<std::collections::VecDeque<Instant>> =
        std::sync::Mutex::new(std::collections::VecDeque::new());
    let Ok(mut log) = LOG.lock() else {
        return false;
    };
    let now = Instant::now();
    while log
        .front()
        .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60))
    {
        log.pop_front();
    }
    if log.len() >= PICKER_MAX_PER_MINUTE {
        return false;
    }
    log.push_back(now);
    true
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Request-level checks for `POST /__ihateads_picker__/add` (finding 6 / tester1 H2):
/// the per-boot token header, a JSON content type (so a cross-site form / `text/plain` POST
/// cannot reach it without a CORS preflight, which we never answer), and same-origin
/// `Sec-Fetch-Site` / `Origin` when the browser sends them.
fn validate_picker_request(
    get: &dyn Fn(&str) -> Option<String>,
    host: &str,
) -> Result<(), &'static str> {
    let token = get("x-ihateads-picker").unwrap_or_default();
    if !ct_eq(token.trim().as_bytes(), picker_token().as_bytes()) {
        return Err("missing or wrong picker token");
    }
    picker_request_shape_ok(get, host)
}

/// `POST /__ihateads_picker__/add`: the page key the picker on this page got (it never sits
/// in the page's DOM), plus the same request shape checks.
fn validate_picker_add(
    get: &dyn Fn(&str) -> Option<String>,
    host: &str,
) -> Result<(), &'static str> {
    let key = get("x-ihateads-picker");
    if !crate::userscripts::check_page_key(key.as_deref(), PICKER_KEY_ID, host) {
        return Err("missing or wrong picker token");
    }
    if !gesture_flag_set(get(GESTURE_HEADER).as_deref()) {
        return Err("not started by a tap");
    }
    picker_request_shape_ok(get, host)
}

/// Header the picker and the installer send when the user really tapped (a trusted click):
/// their code only ever sends a rule or an install from a click the page could not fake.
const GESTURE_HEADER: &str = "x-iha-gesture";

fn gesture_flag_set(v: Option<&str>) -> bool {
    v.map(|v| v.trim() == "1").unwrap_or(false)
}

/// JSON content type and same-origin `Sec-Fetch-Site` / `Origin` when the browser sends them.
fn picker_request_shape_ok(
    get: &dyn Fn(&str) -> Option<String>,
    host: &str,
) -> Result<(), &'static str> {
    let ct = get("content-type").unwrap_or_default().to_ascii_lowercase();
    if !ct.trim_start().starts_with("application/json") {
        return Err("content type must be application/json");
    }
    if let Some(site) = get("sec-fetch-site") {
        if !site.trim().eq_ignore_ascii_case("same-origin") {
            return Err("cross-site request");
        }
    }
    if let Some(origin) = get("origin") {
        let o = origin.trim().to_ascii_lowercase();
        let after_scheme = o
            .strip_prefix("https://")
            .or_else(|| o.strip_prefix("http://"))
            .ok_or("bad origin")?;
        let o_host = after_scheme.split('/').next().unwrap_or("");
        let o_host = o_host
            .rsplit_once(':')
            .map(|(h, p)| {
                if p.bytes().all(|b| b.is_ascii_digit()) {
                    h
                } else {
                    o_host
                }
            })
            .unwrap_or(o_host);
        if o_host.trim_end_matches('.') != host.trim_end_matches('.') {
            return Err("cross-origin request");
        }
    }
    Ok(())
}

/// Validates and parses `{ "rule": "example.com##.promo-modal" }` from `/__ihateads_picker__/add`.
/// The rule must be a plain element-hiding rule for exactly the page's own host (`host`, from the
/// request's Host header): no other domain, no TLD, no domain list, no exception or scriptlet /
/// procedural syntax (finding 6).
pub fn parse_and_validate_picker_body(body: &[u8], host: &str) -> Result<String, &'static str> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "invalid JSON body")?;
    let raw = v
        .get("rule")
        .and_then(|r| r.as_str())
        .ok_or("missing rule field")?
        .trim();
    if raw.is_empty() || raw.len() > 300 {
        return Err("rule must be 1..=300 chars");
    }
    let (dom, sel) = raw.split_once("##").ok_or("rule must contain ##")?;
    let dom = dom.trim().trim_end_matches('.').to_ascii_lowercase();
    let sel = sel.trim();
    if dom.is_empty() || sel.is_empty() {
        return Err("domain and selector must be non-empty");
    }
    if !dom
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return Err("domain must be a single host name");
    }
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || dom != host {
        return Err("rule domain must be the page's own host");
    }
    if sel.contains(['<', '{', '}', ';', '\r', '\n', '\0']) {
        return Err("selector contains forbidden characters");
    }
    // `##+js(...)` scriptlets, `##^` HTML filters and uBO procedural / style operators.
    let sel_l = sel.to_ascii_lowercase();
    if sel.starts_with('+')
        || sel.starts_with('^')
        || sel.starts_with('#')
            && (sel.starts_with("#@") || sel.starts_with("#?") || sel.starts_with("#$"))
        || [
            ":style(",
            ":remove(",
            ":remove-attr(",
            ":remove-class(",
            ":matches-path(",
            ":xpath(",
        ]
        .iter()
        .any(|op| sel_l.contains(op))
    {
        return Err("only plain element-hiding selectors are allowed");
    }
    Ok(format!("{}##{}", dom, sel))
}

/// Injects `<style data-ihateads="1">...</style>` before `</head>` (case-insensitive),
/// falling back to before `<body` or `</html>`. Leaves non-HTML fragments untouched.
#[cfg(test)]
pub fn inject_cosmetic_css(html: &[u8], css: &str) -> Vec<u8> {
    inject_html_payload(
        html,
        if css.is_empty() { None } else { Some(css) },
        false,
        false,
        &[],
        None,
        false,
    )
}

/// Injects optional lightweight anti-adblock & privacy-shield `<script>`s right after `<head>`
/// (so they run BEFORE any page scripts, falling back to before `</head>`/`<body`/`</html>`),
/// optional cosmetic `<style>` before `</head>` (falling back to `<body`/`</html>`),
/// and optional domain-matched `UserScript`s + Element Picker before `</body>` (falling back to `</head>`/`</html>`).
/// When `csp_nonce` is `Some(nonce)`, attaches `nonce="..."` to every injected `<script>` tag.
const ANTI_ADBLOCK_SCRIPT_SIGNATURES: &[&[u8]] = &[
    b"html-load.com",
    b"css-load.com",
    b"js-load.com",
    b"ad-shield.io",
    b"ad-shield.team",
    b"data-sdk=\"l/",
    b"data-sdk='l/",
    b"btloader.com",
    b"getadmiral.com",
    b"error-report.com",
    b"ad-delivery.net",
    b"cdn.privacy-mgmt.com",
    b"fundingchoicesmessages.google.com",
    b"cdn.cookielaw.org",
    b"consent.cookiebot.com",
    b"sdk.privacy-center.org",
    b"app.usercentrics.eu",
    b"cmp.osano.com",
];

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    find_ascii_ci(haystack, needle, 0).is_some()
}

// QA patch (net-mitm audit): skip to candidate first bytes instead of comparing every window.
fn find_ascii_ci(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || haystack.len() < from + needle.len() {
        return None;
    }
    let lo = needle[0].to_ascii_lowercase();
    let up = needle[0].to_ascii_uppercase();
    let rest = &needle[1..];
    let last = haystack.len() - needle.len();
    let mut i = from;
    while i <= last {
        i += haystack[i..=last]
            .iter()
            .position(|&b| b == lo || b == up)?;
        if haystack[i + 1..i + needle.len()].eq_ignore_ascii_case(rest) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn strip_matching_script_tags<F>(html: &[u8], mut should_strip: F) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    let mut out: Option<Vec<u8>> = None;
    let mut last_copied = 0usize;
    let mut i = 0usize;

    while let Some(pos) = find_ascii_ci(html, b"<script", i) {
        let after = pos + 7;
        if after >= html.len() {
            break;
        }
        let next_b = html[after];
        if !next_b.is_ascii_whitespace() && next_b != b'>' {
            i = after;
            continue;
        }
        let Some(tag_end) = find_tag_end(html, after) else {
            break;
        };
        let Some(close_start) = find_ascii_ci(html, b"</script", tag_end + 1) else {
            // QA patch: no `</script` anywhere after here => no later tag can close either.
            break;
        };
        let Some(close_rel_end) = html[close_start + 8..].iter().position(|&b| b == b'>') else {
            break;
        };
        let close_end = close_start + 8 + close_rel_end;

        let open_tag = &html[pos..=tag_end];
        if should_strip(open_tag) {
            let buf = out.get_or_insert_with(|| Vec::with_capacity(html.len()));
            buf.extend_from_slice(&html[last_copied..pos]);
            last_copied = close_end + 1;
        }
        i = close_end + 1;
    }

    match out {
        Some(mut buf) => {
            buf.extend_from_slice(&html[last_copied..]);
            buf
        }
        None => html.to_vec(),
    }
}

/// Extracts the `src` attribute URL from an opening `<script ...>` tag (ignoring `data-src`, etc.).
fn extract_script_src(open_tag: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rel) = find_ascii_ci(open_tag, b"src=", pos) {
        if rel > 0 && !open_tag[rel - 1].is_ascii_whitespace() {
            pos = rel + 4;
            continue;
        }
        let val_start = rel + 4;
        if val_start >= open_tag.len() {
            return None;
        }
        let quote = open_tag[val_start];
        let raw_bytes = if quote == b'"' || quote == b'\'' {
            let inner_start = val_start + 1;
            let rel_end = open_tag[inner_start..].iter().position(|&b| b == quote)?;
            &open_tag[inner_start..inner_start + rel_end]
        } else {
            let rel_end = open_tag[val_start..]
                .iter()
                .position(|&b| b.is_ascii_whitespace() || b == b'>')
                .unwrap_or(open_tag.len() - val_start);
            &open_tag[val_start..val_start + rel_end]
        };
        let raw = std::str::from_utf8(raw_bytes).ok()?.trim();
        if raw.is_empty() {
            return None;
        }
        return Some(raw.replace("&amp;", "&"));
    }
    None
}

/// Strips `<script ... src="...">...</script>` tags whose target URL is blocked by
/// `FilterEngine::check_https_url` (so browser-cached CMP/ad/tracker scripts cannot execute).
/// The proxy itself uses the `_checked` variant inside `run_html_pipeline`.
#[cfg(test)]
pub fn strip_blocked_external_scripts(
    html: &[u8],
    page_domain: &str,
    filter: &FilterEngine,
) -> Vec<u8> {
    if is_cloudflare_challenge_html(html) {
        return html.to_vec();
    }
    strip_blocked_external_scripts_checked(html, page_domain, filter)
}

/// `strip_blocked_external_scripts` for a document already known not to be a Cloudflare
/// challenge page (the proxy checks that once per response).
fn strip_blocked_external_scripts_checked(
    html: &[u8],
    page_domain: &str,
    filter: &FilterEngine,
) -> Vec<u8> {
    if html.is_empty() || page_domain.is_empty() {
        return html.to_vec();
    }
    strip_matching_script_tags(html, |open_tag| {
        if contains_ascii_ci(open_tag, b"data-ihateads") {
            return false;
        }
        let Some(src) = extract_script_src(open_tag) else {
            return false;
        };
        let (src_host, full_url) = if let Some(rest) = src.strip_prefix("https://") {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
            (host.to_string(), src)
        } else if let Some(rest) = src.strip_prefix("http://") {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
            (host.to_string(), src)
        } else if let Some(rest) = src.strip_prefix("//") {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
            (host.to_string(), format!("https:{}", src))
        } else if src.starts_with('/') {
            (
                page_domain.to_string(),
                format!("https://{}{}", page_domain, src),
            )
        } else {
            return false;
        };
        if src_host.is_empty() {
            return false;
        }
        let is_third_party = compute_is_third_party(&src_host, Some(page_domain), None);
        filter
            .check_https_url(&src_host, &full_url, Some(page_domain), is_third_party)
            .blocked
    })
}

/// Strips entire `<script ...>...</script>` elements whose opening tag matches known
/// anti-adblock / Ad-Shield loader signatures (so inline `onload`/`onerror` payloads never run).
pub fn strip_anti_adblock_loader_scripts(html: &[u8]) -> Vec<u8> {
    strip_matching_script_tags(html, |open_tag| {
        ANTI_ADBLOCK_SCRIPT_SIGNATURES
            .iter()
            .any(|sig| contains_ascii_ci(open_tag, sig))
            || (contains_ascii_ci(open_tag, b"data-cfasync=")
                && contains_ascii_ci(open_tag, b"nowprocket"))
    })
}

pub fn is_cloudflare_challenge_target(target: &str) -> bool {
    let bytes = target.as_bytes();
    contains_ascii_ci(bytes, b"/cdn-cgi/challenge-platform")
        || contains_ascii_ci(bytes, b"/cdn-cgi/bm/")
}

pub fn is_cloudflare_challenge_html(html: &[u8]) -> bool {
    contains_ascii_ci(html, b"__cf_chl_opt")
        || contains_ascii_ci(html, b"_cf_chl_opt")
        || contains_ascii_ci(html, b"cf-turnstile")
        || contains_ascii_ci(html, b"cdn-cgi/challenge-platform/h/")
}

/// Bodies above this size run the HTML rewrite on the blocking pool instead of the async
/// worker (net-mitm audit F4), so a big page never stalls DNS or other connections.
const HTML_PIPELINE_INLINE_MAX: usize = 64 * 1024;
/// At most this many big-page rewrites run at once (each holds a few copies of a page).
const HTML_PIPELINE_MAX_CONCURRENT: usize = 4;

/// Total KiB of page bodies buffered for injection at once (Advanced setting, tuning.rs).
fn html_buffer_budget() -> &'static tokio::sync::Semaphore {
    crate::tuning::HTML_KIB.sem()
}

/// A page of unknown length (chunked) first asks for the full cap; when other pages hold the
/// budget it settles for 1 MiB, enough for nearly every page (a longer one streams the rest
/// through without in-page filtering).
const CHUNKED_FALLBACK_BYTES: usize = 1024 * 1024;

fn html_pipeline_slots() -> &'static tokio::sync::Semaphore {
    static SLOTS: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
    SLOTS.get_or_init(|| tokio::sync::Semaphore::new(HTML_PIPELINE_MAX_CONCURRENT))
}

/// Decode allowance for a compressed body of `raw_len` bytes.
fn decode_allowance(raw_len: usize) -> usize {
    raw_len
        .saturating_mul(DECODE_RESERVE_RATIO)
        .clamp(MAX_COSMETIC_HTML_BYTES, MAX_INJECT_HTML_BYTES)
}

/// Everything the HTML rewrite needs, owned so it can move to the blocking pool.
struct HtmlPipelineInput {
    raw_body: Vec<u8>,
    is_br: bool,
    is_gzip: bool,
    is_uncompressed: bool,
    /// Most bytes a compressed body may decode to.
    decode_limit: usize,
    domain: String,
    filter: Arc<FilterEngine>,
    strip_scripts: bool,
    collapse: bool,
    /// Inject the cookie-banner auto-reject scriptlet.
    cookie_reject: bool,
    /// Inject the clean-links scriptlet.
    clean_links: bool,
    /// Site is in desktop mode for a userscript: report a desktop browser to page scripts.
    desktop: bool,
    css: Option<Arc<str>>,
    anti_adblock: bool,
    privacy_shield: bool,
    element_picker: bool,
    userscripts: Vec<UserScript>,
    csp_nonce: Option<String>,
    /// Add `csp_nonce` to `<meta http-equiv="Content-Security-Policy">` script / style policies.
    meta_csp_scripts: bool,
    meta_csp_styles: bool,
    /// Web filters for this page (stylesheet + scriptlets, `webfilter::WebFilter::page_payload`).
    web: Option<WebPage>,
    /// The page's CSP accepts our `<style>` element.
    web_styles: bool,
}

enum HtmlPipelineOutput {
    /// Rewritten, uncompressed document.
    Injected(Vec<u8>),
    /// Cloudflare challenge page: decoded but deliberately left unmodified.
    Decoded(Vec<u8>),
    /// Body that could not be decompressed: forward as received (still encoded).
    Untouched(Vec<u8>),
}

/// Decompress, check for a Cloudflare challenge once, strip blocked scripts, inject the
/// collapse scriptlet and the payload. Each step consumes the previous buffer so at most
/// two copies of the page are alive at a time.
fn run_html_pipeline(inp: HtmlPipelineInput) -> HtmlPipelineOutput {
    let HtmlPipelineInput {
        raw_body,
        is_br,
        is_gzip,
        is_uncompressed,
        decode_limit,
        domain,
        filter,
        strip_scripts,
        collapse,
        cookie_reject,
        clean_links,
        desktop,
        css,
        anti_adblock,
        privacy_shield,
        element_picker,
        userscripts,
        csp_nonce,
        meta_csp_scripts,
        meta_csp_styles,
        web,
        web_styles,
    } = inp;
    let plain = if is_br {
        try_decompress_br_bounded(&raw_body, decode_limit)
    } else if is_gzip {
        try_decompress_gzip_bounded(&raw_body, decode_limit)
    } else {
        None
    };
    let plain = match plain {
        Some(p) => {
            drop(raw_body);
            p
        }
        None if is_uncompressed => raw_body,
        None => return HtmlPipelineOutput::Untouched(raw_body),
    };
    if is_cloudflare_challenge_html(&plain) {
        return HtmlPipelineOutput::Decoded(plain);
    }
    let body = if strip_scripts && !domain.is_empty() {
        strip_blocked_external_scripts_checked(&plain, &domain, &filter)
    } else {
        plain
    };
    // Collapse scriptlet goes in first, then the payload. The challenge check above ran on
    // the original page, so the anti-adblock scriptlet's `cf-turnstile` text is irrelevant.
    let body = if collapse {
        inject_head_scriptlet_checked(&body, COLLAPSE_ADS_SCRIPTLET, csp_nonce.as_deref())
    } else {
        body
    };
    let body = if cookie_reject {
        inject_head_scriptlet_checked(&body, COOKIE_REJECT_SCRIPTLET, csp_nonce.as_deref())
    } else {
        body
    };
    let body = if clean_links {
        inject_head_scriptlet_checked(&body, CLEAN_LINKS_SCRIPTLET, csp_nonce.as_deref())
    } else {
        body
    };
    let body = if desktop {
        inject_head_scriptlet_checked(&body, DESKTOP_NAV_SCRIPTLET, csp_nonce.as_deref())
    } else {
        body
    };
    let body = match (strip_scripts && meta_csp_scripts && is_userscript_store_domain(&domain))
        .then(|| userscript_installer_scriptlet(&domain))
        .flatten()
    {
        Some(s) => inject_head_scriptlet_checked(&body, &s, csp_nonce.as_deref()),
        None => body,
    };
    let script_refs: Vec<&UserScript> = userscripts.iter().collect();
    // Generic cosmetic selectors whose class/id occurs in this page (filter review #2).
    let css = css.and_then(|c| filter.page_cosmetic_css(&domain, Some(&*c), &body));
    // Web filters: their stylesheet joins the page's `<style>`; their scriptlets go first.
    let mut web_payload = web
        .as_ref()
        .filter(|w| w.page_filters)
        .map(|w| {
            filter
                .web()
                .page_payload(&w.url, &body, w.scripts, web_styles)
        })
        .unwrap_or_default();
    let debug_pages = crate::debuglog::pages_on() && web.as_ref().is_some_and(|w| w.page_filters);
    if debug_pages {
        let calls = web_payload
            .script
            .as_deref()
            .map(crate::debuglog::scriptlet_calls)
            .unwrap_or_default();
        let url = web.as_ref().map(|w| w.url.as_str()).unwrap_or("");
        let hide = css
            .as_deref()
            .map(crate::debuglog::count_hide_rules)
            .unwrap_or(0)
            + web_payload
                .css
                .as_deref()
                .map(crate::debuglog::count_hide_rules)
                .unwrap_or(0);
        crate::debuglog::record_page(url, calls, hide);
        web_payload.script = web_payload
            .script
            .map(|s| crate::debuglog::debug_scriptlets(&s));
    }
    let css = match (css, web_payload.css) {
        (Some(a), Some(b)) => Some(format!("{}\n{}", a, b)),
        (a, b) => a.or(b),
    };
    let out = inject_html_payload_checked(
        &body,
        css.as_deref(),
        anti_adblock,
        privacy_shield,
        &script_refs,
        csp_nonce.as_deref(),
        element_picker.then_some(domain.as_str()),
        !is_youtube_domain(&domain) && !is_reddit_domain(&domain),
    );
    // Scriptlets go in last at the start of `<head>`, so they run before every other script.
    let out = match web_payload.script.as_deref() {
        Some(code) => inject_head_scriptlet_checked(
            &out,
            &crate::webfilter::script_tag(code),
            csp_nonce.as_deref(),
        ),
        None => out,
    };
    let out = if let Some(page) = web.as_ref().filter(|w| w.focus != 0) {
        inject_head_scriptlet_checked(
            &out,
            &site_controls::script(page.focus),
            csp_nonce.as_deref(),
        )
    } else {
        out
    };
    // Debug page log: the reporter counts what the stylesheet hid once the page settles.
    let out = if debug_pages && web.as_ref().map(|w| w.scripts).unwrap_or(false) {
        inject_head_scriptlet_checked(
            &out,
            &crate::debuglog::reporter_script(picker_token()),
            csp_nonce.as_deref(),
        )
    } else {
        out
    };
    // YouTube fast start goes in first of all (it must wrap `fetch` before the player loads).
    let out = if web.as_ref().map(|w| w.scripts).unwrap_or(false) && yt_fast_start_applies(&domain)
    {
        inject_head_scriptlet_checked(&out, YT_FAST_START_SCRIPTLET, csp_nonce.as_deref())
    } else {
        out
    };
    let out = match csp_nonce.as_deref() {
        Some(n) if !n.is_empty() => patch_meta_csp(out, n, meta_csp_scripts, meta_csp_styles),
        _ => out,
    };
    HtmlPipelineOutput::Injected(out)
}

/// Runs `run_html_pipeline` inline for small bodies and on the blocking pool (bounded by a
/// semaphore) for bigger ones.
/// Only a small identity body is rewritten on the async worker. A compressed body's size says
/// little about the page it decodes to (a few KiB can be megabytes), so it always goes to a
/// blocking thread.
fn html_pipeline_runs_inline(raw_len: usize, is_uncompressed: bool) -> bool {
    is_uncompressed && raw_len <= HTML_PIPELINE_INLINE_MAX
}

async fn run_html_pipeline_offloaded(
    inp: HtmlPipelineInput,
) -> std::io::Result<HtmlPipelineOutput> {
    if html_pipeline_runs_inline(inp.raw_body.len(), inp.is_uncompressed) {
        return Ok(run_html_pipeline(inp));
    }
    let _permit = html_pipeline_slots()
        .acquire()
        .await
        .map_err(|_| std::io::Error::other("html pipeline closed"))?;
    tokio::task::spawn_blocking(move || run_html_pipeline(inp))
        .await
        .map_err(|_| std::io::Error::other("html pipeline task failed"))
}

/// YouTube fast start (source: `src/yt_fast_start.js`, tests: `tests/js/yt_fast_start.test.js`).
/// A video opened inside the page waits for a server backoff when its ad data was removed;
/// a full page load does not. Video links become full loads, and a backoff before playback
/// reloads the page once.
const YT_FAST_START_SCRIPTLET: &str = concat!(
    "<script data-ihateads=\"yt-fast-start\">",
    include_str!("yt_fast_start.js"),
    "</script>"
);

/// Pages that get the YouTube fast start script (mobile site only for now).
pub fn yt_fast_start_applies(domain: &str) -> bool {
    domain
        .trim_end_matches('.')
        .eq_ignore_ascii_case("m.youtube.com")
}

/// "Collapse Empty Ad Space" scriptlet (source: `src/collapse_ads.js`, tests: `tests/js/`).
/// Hides ad-labelled boxes that are left empty after their ads were blocked, plus the
/// now-empty wrappers / "Advertisement" labels around them, and dead ad iframes/images.
const COLLAPSE_ADS_SCRIPTLET: &str = concat!(
    "<script data-ihateads=\"collapse-ads\">",
    include_str!("collapse_ads.js"),
    "</script>"
);

/// "Auto-reject cookie banners" scriptlet (source: `src/cookie_reject.js`, tests:
/// `tests/js/cookie_reject.test.js`). Clicks "Reject all" on consent popups.
const COOKIE_REJECT_SCRIPTLET: &str = concat!(
    "<script data-ihateads=\"cookie-reject\">",
    include_str!("cookie_reject.js"),
    "</script>"
);

/// "Clean links" scriptlet (source: `src/clean_links.js`, tests: `tests/js/clean_links.test.js`).
/// Cleans tracking parameters from the address bar, page links and copy-link / share buttons.
const CLEAN_LINKS_SCRIPTLET: &str = concat!(
    "<script data-ihateads=\"clean-links\">",
    include_str!("clean_links.js"),
    "</script>"
);

/// "Scroll unlock" scriptlet (source: `src/scroll_unlock.js`, tests: `tests/js/scroll_unlock.test.js`).
/// Re-enables page scrolling when a consent / paywall popup that locked it was hidden by our filters.
const SCROLL_UNLOCK_SCRIPTLET: &str = concat!(
    "<script data-ihateads=\"scroll-unlock\">",
    include_str!("scroll_unlock.js"),
    "</script>"
);

fn html_esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Install page for a top-level visit to a `.user.js` file on a script store. `None` when the
/// page is not one (other hosts, other files, or `ihateads=raw` to see the code).
pub fn build_userscript_install_page(domain: &str, target: &str) -> Option<String> {
    let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let store = [
        "greasyfork.org",
        "sleazyfork.org",
        "openuserjs.org",
        "scriptcat.org",
    ]
    .iter()
    .any(|d| host_matches_domain(&host, d));
    if !store || !target.starts_with('/') {
        return None;
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    if !path.to_ascii_lowercase().ends_with(".user.js") {
        return None;
    }
    if query
        .map(|q| q.split('&').any(|kv| kv == "ihateads=raw"))
        .unwrap_or(false)
    {
        return None;
    }
    let url = format!("https://{}{}", host, target);
    let raw = match query {
        Some(_) => format!("{}&ihateads=raw", url),
        None => format!("{}?ihateads=raw", url),
    };
    let seg = path.rsplit('/').next().unwrap_or("UserScript");
    let name = crate::api::url_decode(seg);
    let name = name
        .trim_end_matches(".user.js")
        .trim_end_matches(".User.js");
    let name = if name.trim().is_empty() {
        "UserScript"
    } else {
        name.trim()
    };
    let name: String = name.chars().take(120).collect();
    let (n, u, r) = (html_esc(&name), html_esc(&url), html_esc(&raw));
    Some(format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{n}</title><style>body{{font:16px system-ui,sans-serif;margin:0;padding:24px;background:#111;color:#eee}}h2{{font-size:20px;word-break:break-word}}a{{display:inline-block;margin:8px 8px 0 0;padding:10px 16px;border-radius:8px;text-decoration:none}}.install-link{{background:#2e7d32;color:#fff}}.raw{{color:#9cf;padding-left:0}}p{{color:#aaa;word-break:break-all;font-size:13px}}</style></head><body><header><h2>{n}</h2></header><p>{u}</p><a class=\"install-link\" href=\"{u}\">Install</a><a class=\"raw\" href=\"{r}\">View code</a>{}</body></html>",
        userscript_installer_scriptlet(&host)?
    ))
}

/// In-Browser 1-Click UserScript Installer (source: `src/us_installer.js`).
const USERSCRIPT_INSTALLER_SCRIPTLET: &str = concat!(
    "<script data-ihateads=\"us-installer\">",
    include_str!("us_installer.js"),
    "</script>"
);

/// Message the blocked-frame stub posts; must match `MSG` in src/collapse_ads.js (checked in tests).
#[cfg_attr(not(test), allow(dead_code))]
pub const BLOCKED_FRAME_MESSAGE: &str = "__ihateads_blocked_frame__";

const BLOCKED_FRAME_HTML: &str = "<!doctype html><meta charset=\"utf-8\"><script>try{if(parent!==window)parent.postMessage('__ihateads_blocked_frame__','*')}catch(e){}</script>";

/// True for `Sec-Fetch-Dest: iframe` / `frame` navigations (an ad loading into a frame).
pub fn is_frame_document_request(sec_fetch_dest: Option<&str>) -> bool {
    matches!(
        sec_fetch_dest
            .map(|d| d.trim().to_ascii_lowercase())
            .as_deref(),
        Some("iframe") | Some("frame")
    )
}

/// Response for a blocked frame document: an empty page that asks the parent to collapse it.
pub fn build_blocked_frame_response() -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; script-src 'unsafe-inline'\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        BLOCKED_FRAME_HTML.len()
    )
    .into_bytes();
    out.extend_from_slice(BLOCKED_FRAME_HTML.as_bytes());
    out
}

/// Injects the collapse-ads scriptlet right after `<head>` (fallback `</head>` / `<body` /
/// `</html>`), carrying the page's CSP nonce when there is one. Non-HTML fragments and
/// Cloudflare challenge pages are returned untouched.
#[cfg(test)]
pub fn inject_collapse_scriptlet(html: &[u8], csp_nonce: Option<&str>) -> Vec<u8> {
    if is_cloudflare_challenge_html(html) {
        return html.to_vec();
    }
    inject_head_scriptlet_checked(html, COLLAPSE_ADS_SCRIPTLET, csp_nonce)
}

/// Injects a `<script>` tag right after `<head>` (fallback `</head>` / `<body` / `</html>`),
/// carrying the page's CSP nonce when present.
fn inject_head_scriptlet_checked(html: &[u8], scriptlet: &str, csp_nonce: Option<&str>) -> Vec<u8> {
    if html.is_empty() {
        return html.to_vec();
    }
    let pos = find_head_open_end(html)
        .or_else(|| find_outside_raw_text(html, b"</head>"))
        .or_else(|| find_outside_raw_text(html, b"<body"))
        .or_else(|| rfind_ascii_case_insensitive(html, b"</html>"));
    let Some(pos) = pos else {
        return html.to_vec();
    };
    let tag = format_script_tag_with_nonce(scriptlet, csp_nonce);
    let mut out = Vec::with_capacity(html.len() + tag.len());
    out.extend_from_slice(&html[..pos]);
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&html[pos..]);
    out
}

#[cfg(test)]
pub fn inject_html_payload(
    html: &[u8],
    css: Option<&str>,
    anti_adblock: bool,
    privacy_shield: bool,
    userscripts: &[&UserScript],
    csp_nonce: Option<&str>,
    element_picker: bool,
) -> Vec<u8> {
    if is_cloudflare_challenge_html(html) {
        return html.to_vec();
    }
    inject_html_payload_checked(
        html,
        css,
        anti_adblock,
        privacy_shield,
        userscripts,
        csp_nonce,
        element_picker.then_some(""),
        true,
    )
}

/// `inject_html_payload` without the Cloudflare-challenge scan (caller did it once).
#[allow(clippy::too_many_arguments)]
fn inject_html_payload_checked(
    html: &[u8],
    css: Option<&str>,
    anti_adblock: bool,
    privacy_shield: bool,
    userscripts: &[&UserScript],
    csp_nonce: Option<&str>,
    element_picker: Option<&str>,
    scroll_unlock: bool,
) -> Vec<u8> {
    let has_css = css.map(|c| !c.is_empty()).unwrap_or(false);
    if (!has_css
        && !anti_adblock
        && !privacy_shield
        && userscripts.is_empty()
        && element_picker.is_none())
        || html.is_empty()
    {
        return html.to_vec();
    }

    let mut current = if anti_adblock {
        strip_anti_adblock_loader_scripts(html)
    } else {
        html.to_vec()
    };

    // 1. Inject privacy-shield and/or anti-adblock scriptlets right after `<head>` so they run before page scripts.
    if privacy_shield || anti_adblock {
        let script_pos = find_head_open_end(&current)
            .or_else(|| find_outside_raw_text(&current, b"</head>"))
            .or_else(|| find_outside_raw_text(&current, b"<body"))
            .or_else(|| rfind_ascii_case_insensitive(&current, b"</html>"));
        if let Some(pos) = script_pos {
            let ps_tag = if privacy_shield {
                format_script_tag_with_nonce(PRIVACY_SHIELD_SCRIPTLET, csp_nonce)
            } else {
                String::new()
            };
            let aa_tag = if anti_adblock {
                format_script_tag_with_nonce(ANTI_ADBLOCK_SCRIPTLET, csp_nonce)
            } else {
                String::new()
            };
            let mut next = Vec::with_capacity(current.len() + ps_tag.len() + aa_tag.len());
            next.extend_from_slice(&current[..pos]);
            next.extend_from_slice(ps_tag.as_bytes());
            next.extend_from_slice(aa_tag.as_bytes());
            next.extend_from_slice(&current[pos..]);
            current = next;
        }
    }

    // 2a. Scroll unlock (goes before the cosmetic <style>, which must stay right before </head>): whenever we hide popups (cosmetic CSS) or walls (anti-adblock), a
    // consent / paywall script may have left `overflow:hidden` on <html>/<body>.
    if scroll_unlock && (has_css || anti_adblock) {
        let pos = find_outside_raw_text(&current, b"</head>")
            .or_else(|| find_outside_raw_text(&current, b"<body"))
            .or_else(|| rfind_ascii_case_insensitive(&current, b"</html>"));
        if let Some(pos) = pos {
            let tag = format_script_tag_with_nonce(SCROLL_UNLOCK_SCRIPTLET, csp_nonce);
            let mut next = Vec::with_capacity(current.len() + tag.len());
            next.extend_from_slice(&current[..pos]);
            next.extend_from_slice(tag.as_bytes());
            next.extend_from_slice(&current[pos..]);
            current = next;
        }
    }

    // 2. Inject cosmetic `<style>` before `</head>` (or `<body`/`</html>`).
    // When anti-adblock bypass is enabled, strip generic bait selectors (e.g. `.adsbox`)
    // so `offsetHeight === 0` bait checks are never tripped.
    let effective_css: Option<String> = match (css, anti_adblock) {
        (Some(c), true) if !c.is_empty() => sanitize_cosmetic_css_for_anti_adblock(c),
        (Some(c), false) if !c.is_empty() => Some(c.to_string()),
        _ => None,
    };
    if let Some(c) = effective_css {
        if !c.is_empty() {
            let style_pos = find_outside_raw_text(&current, b"</head>")
                .or_else(|| find_outside_raw_text(&current, b"<body"))
                .or_else(|| rfind_ascii_case_insensitive(&current, b"</html>"));
            if let Some(pos) = style_pos {
                // Carries the CSP nonce so a `style-src` nonce/hash policy accepts it (finding 7b).
                let style_tag = match csp_nonce {
                    Some(n) if !n.is_empty() => {
                        format!("<style nonce=\"{}\" data-ihateads=\"1\">{}</style>", n, c)
                    }
                    _ => format!("<style data-ihateads=\"1\">{}</style>", c),
                };
                let mut next = Vec::with_capacity(current.len() + style_tag.len());
                next.extend_from_slice(&current[..pos]);
                next.extend_from_slice(style_tag.as_bytes());
                next.extend_from_slice(&current[pos..]);
                current = next;
            }
        }
    }

    // 3. Inject matched UserScripts and optional Element Picker before `</body>` (fallback `</head>` / `</html>`).
    if !userscripts.is_empty() || element_picker.is_some() {
        let us_pos = rfind_ascii_case_insensitive(&current, b"</body>")
            .or_else(|| find_outside_raw_text(&current, b"</head>"))
            .or_else(|| rfind_ascii_case_insensitive(&current, b"</html>"));
        // `@run-at document-start` scripts go right after `<head>` (review filter #13).
        let head_pos = find_head_open_end(&current);
        if let Some(pos) = us_pos {
            let mut bundle = String::new();
            let mut start_bundle = String::new();
            for us in userscripts {
                let safe_id = us.id.replace('"', "");
                let run_at_start = head_pos.is_some()
                    && if crate::userscripts::is_remote(us) {
                        crate::userscripts::cached_run_at_start(&us.id)
                    } else {
                        crate::userscripts::parse_meta(&us.code).run_at == "document-start"
                    };
                let bundle = if run_at_start {
                    &mut start_bundle
                } else {
                    &mut bundle
                };
                if crate::userscripts::is_remote(us) {
                    // Remote scripts load from a same-origin virtual path (cached by the browser).
                    let (Some(id), Some(ver)) = (
                        crate::userscripts::safe_id(&us.id),
                        crate::userscripts::cached_version(&us.id),
                    ) else {
                        continue;
                    };
                    let ver: String = ver
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                        .collect();
                    bundle.push_str("<script ");
                    if let Some(n) = csp_nonce {
                        if !n.is_empty() {
                            bundle.push_str("nonce=\"");
                            bundle.push_str(n);
                            bundle.push_str("\" ");
                        }
                    }
                    bundle.push_str("data-ihateads=\"userscript\" data-id=\"");
                    bundle.push_str(&safe_id);
                    bundle.push_str("\" src=\"");
                    bundle.push_str(crate::userscripts::virtual_prefix());
                    bundle.push_str(&id);
                    bundle.push_str(".js?v=");
                    bundle.push_str(&ver);
                    bundle.push('.');
                    bundle.push_str(crate::userscripts::WRAP_REV);
                    if us.mobile_hosts {
                        bundle.push_str("&amp;m=1");
                    }
                    if us.allow_html {
                        bundle.push_str("&amp;h=1");
                    }
                    bundle.push_str("\"></script>");
                    continue;
                }
                bundle.push_str("<script ");
                if let Some(n) = csp_nonce {
                    if !n.is_empty() {
                        bundle.push_str("nonce=\"");
                        bundle.push_str(n);
                        bundle.push_str("\" ");
                    }
                }
                bundle.push_str("data-ihateads=\"userscript\" data-id=\"");
                bundle.push_str(&safe_id);
                bundle.push_str("\">(function(){try{");
                crate::webfilter::push_escaped_inline_script(bundle, &us.code);
                bundle.push_str("}catch(e){}})();</script>");
            }
            if let Some(picker) = element_picker.and_then(element_picker_scriptlet) {
                bundle.push_str(&format_script_tag_with_nonce(&picker, csp_nonce));
            }
            let mut next = Vec::with_capacity(current.len() + bundle.len() + start_bundle.len());
            match head_pos {
                Some(hp) if !start_bundle.is_empty() && hp <= pos => {
                    next.extend_from_slice(&current[..hp]);
                    next.extend_from_slice(start_bundle.as_bytes());
                    next.extend_from_slice(&current[hp..pos]);
                }
                _ => {
                    next.extend_from_slice(&current[..pos]);
                    next.extend_from_slice(start_bundle.as_bytes());
                }
            }
            next.extend_from_slice(bundle.as_bytes());
            next.extend_from_slice(&current[pos..]);
            current = next;
        }
    }

    current
}

/// Finds the byte index immediately after an opening `<head>` or `<head ...>` tag (case-insensitive),
/// skipping `<script>...</script>` / `<style>...</style>` blocks and ensuring it does not match `<header>`.
fn find_head_open_end(html: &[u8]) -> Option<usize> {
    let mut offset = 0usize;
    while offset + 6 <= html.len() {
        let start = find_outside_raw_text(&html[offset..], b"<head").map(|r| offset + r)?;
        let after_head = start + 5;
        if let Some(&next_ch) = html.get(after_head) {
            if next_ch == b'>' {
                return Some(after_head + 1);
            }
            if next_ch.is_ascii_whitespace() {
                if let Some(gt_rel) = html[after_head..].iter().position(|&b| b == b'>') {
                    return Some(after_head + gt_rel + 1);
                }
                return None;
            }
        }
        offset = after_head;
    }
    None
}

/// Scans `haystack` for `needle` (ASCII case-insensitive) while skipping `<script>...</script>`
/// and `<style>...</style>` raw text blocks so inline JS/CSS string literals are never matched.
fn find_outside_raw_text(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut i = 0usize;
    while i + needle.len() <= haystack.len() {
        if haystack[i] == b'<' {
            // Check for `<script` or `<style` opening tag (followed by whitespace or `>`)
            if i + 7 <= haystack.len()
                && haystack[i..i + 7].eq_ignore_ascii_case(b"<script")
                && haystack
                    .get(i + 7)
                    .map(|&b| b == b'>' || b.is_ascii_whitespace())
                    .unwrap_or(false)
            {
                if let Some(end_rel) = find_ascii_case_insensitive(&haystack[i + 7..], b"</script>")
                {
                    i = i + 7 + end_rel + 9;
                    continue;
                }
                return None;
            }
            if i + 6 <= haystack.len()
                && haystack[i..i + 6].eq_ignore_ascii_case(b"<style")
                && haystack
                    .get(i + 6)
                    .map(|&b| b == b'>' || b.is_ascii_whitespace())
                    .unwrap_or(false)
            {
                if let Some(end_rel) = find_ascii_case_insensitive(&haystack[i + 6..], b"</style>")
                {
                    i = i + 6 + end_rel + 8;
                    continue;
                }
                return None;
            }
        }
        if haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn rfind_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|w| w.eq_ignore_ascii_case(needle))
}

fn find_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    find_ascii_ci(haystack, needle, 0)
}

fn find_crlf2(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Parses an HTTP `Host` header value (`example.com:8080`, `[2001:db8::1]:8443`, `[::1]`)
/// into `(normalized_host, optional_port)`, preserving bracketed IPv6 literals.
/// For a TLS connection with SNI `sni` (`default_host`; an IP when the client sent no SNI),
/// the request's host (absolute-form target, else `Host`) must equal the SNI, port and
/// trailing dot ignored, case-insensitive. No SNI or no host named: nothing to compare.
pub(crate) fn request_host_matches_sni(
    target: &str,
    host_hdr: Option<&str>,
    sni: Option<&str>,
) -> bool {
    let Some(sni) = sni
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| !s.is_empty())
    else {
        return true;
    };
    if sni
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok()
    {
        return true;
    }
    let authority = target
        .strip_prefix("https://")
        .or_else(|| target.strip_prefix("http://"))
        .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .map(|a| a.rsplit_once('@').map(|(_, h)| h).unwrap_or(a));
    let Some(named) = authority.or(host_hdr) else {
        return true;
    };
    let (host, _) = parse_host_header(named);
    host.trim_end_matches('.').eq_ignore_ascii_case(sni)
}

pub fn parse_host_header(raw: &str) -> (String, Option<u16>) {
    let t = raw.trim();
    if t.starts_with('[') {
        if let Some(close) = t.find(']') {
            let host = t[..=close].to_ascii_lowercase();
            let port = t[close + 1..]
                .strip_prefix(':')
                .and_then(|p| p.trim().parse::<u16>().ok());
            return (host, port);
        }
    }
    if let Some((h, p)) = t.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.trim().parse::<u16>() {
                return (h.trim().to_ascii_lowercase(), Some(port));
            }
        }
    }
    (t.to_ascii_lowercase(), None)
}

pub(crate) fn extract_host_from_raw_http(buf: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(buf);
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim();
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

/// Test-only entry points into this module's private parsers for `crate::fuzz_smoke_tests`.
#[cfg(test)]
pub(crate) mod fuzz_hooks {
    pub(crate) fn parse_chunk_size_line(line: &[u8]) -> Option<usize> {
        super::parse_chunk_size_line(line).ok()
    }

    pub(crate) fn redact_url_for_log(url: &str) -> String {
        super::redact_url_for_log(url)
    }

    pub(crate) fn extract_host_from_raw_http(buf: &[u8]) -> Option<String> {
        super::extract_host_from_raw_http(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scam warning page (v1.0.150): one request on a sinkhole connection, answered locally.
    async fn scam_request(
        filter: &Arc<FilterEngine>,
        config: &SharedConfig,
        host: &str,
        req: &str,
    ) -> String {
        scam_request_on(filter, config, host, 443, req).await
    }

    async fn scam_request_on(
        filter: &Arc<FilterEngine>,
        config: &SharedConfig,
        host: &str,
        port: u16,
        req: &str,
    ) -> String {
        let (mut cli, srv) = tokio::io::duplex(256 * 1024);
        cli.write_all(req.as_bytes()).await.unwrap();
        cli.shutdown().await.unwrap();
        let stats = crate::stats::Stats::new();
        serve_scam_page(
            ConnBuf::new(srv),
            "https",
            host,
            port,
            Some(10123),
            config,
            filter,
            &stats,
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        cli.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    fn token_of(page: &str) -> String {
        let at = page.find("name=\"token\" value=\"").expect("token field") + 20;
        page[at..at + 32].to_string()
    }

    #[tokio::test]
    async fn scam_page_on_a_non_default_port_and_speculative_loads() {
        let (f, dir) = crate::filter::scam_test_engine(true);
        let mut c = crate::config::Config::default();
        c.filter_lists.clear();
        let config: SharedConfig = Arc::new(crate::config::ConfigLock::new(c));
        let host = "port.scam-a.example";
        let page = scam_request_on(
            &f,
            &config,
            host,
            8443,
            "GET /a HTTP/1.1\r\nHost: port.scam-a.example:8443\r\nSec-Fetch-Dest: document\r\n\r\n",
        )
        .await;
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{}", page);
        let tok = token_of(&page);
        let post = |tok: &str, origin: &str| {
            format!(
            "POST {} HTTP/1.1\r\nHost: port.scam-a.example:8443\r\nOrigin: {}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\ntoken={}&action=temp",
            crate::scam::BYPASS_PATH, origin, 6 + tok.len() + 12, tok)
        };
        // The origin without the port is not the page's origin.
        let r = scam_request_on(
            &f,
            &config,
            host,
            8443,
            &post(&tok, "https://port.scam-a.example"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
        let page = scam_request_on(
            &f,
            &config,
            host,
            8443,
            "GET /a HTTP/1.1\r\nHost: port.scam-a.example:8443\r\nSec-Fetch-Dest: document\r\n\r\n",
        )
        .await;
        let tok = token_of(&page);
        let r = scam_request_on(
            &f,
            &config,
            host,
            8443,
            &post(&tok, "https://port.scam-a.example:8443"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 303"), "{}", r);

        // Prerender / prefetch: no page and no token.
        for (h, v) in [
            ("Sec-Purpose", "prefetch;prerender"),
            ("Sec-Purpose", "prefetch"),
            ("Purpose", "prefetch"),
        ] {
            let r = scam_request(&f, &config, "pre.scam-a.example", &format!(
                "GET / HTTP/1.1\r\nHost: pre.scam-a.example\r\nSec-Fetch-Dest: document\r\n{}: {}\r\n\r\n", h, v)).await;
            assert!(r.starts_with("HTTP/1.1 503"), "{}", r);
            assert!(!r.contains("name=\"token\""));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn v150_sinkhole_route_decisions() {
        let (f, dir) = crate::filter::scam_test_engine(true);
        assert_eq!(
            sinkhole_route(&f, "scam-a.example", true, true, true, true),
            SinkholeRoute::Page
        );
        // Not a browser we filter, page off, HTTPS filtering off: closed like a blocked host.
        assert_eq!(
            sinkhole_route(&f, "scam-a.example", true, true, true, false),
            SinkholeRoute::Close
        );
        assert_eq!(
            sinkhole_route(&f, "scam-a.example", true, false, true, true),
            SinkholeRoute::Close
        );
        assert_eq!(
            sinkhole_route(&f, "scam-a.example", true, true, false, true),
            SinkholeRoute::Close
        );
        // Blocked but not a security host, or no host: closed.
        assert_eq!(
            sinkhole_route(&f, "ads.example", true, true, true, true),
            SinkholeRoute::Close
        );
        assert_eq!(
            sinkhole_route(&f, "", true, true, true, true),
            SinkholeRoute::Close
        );
        // Not blocked any more (allowed meanwhile): normal handling, dialed by name.
        assert_eq!(
            sinkhole_route(&f, "fine.example", true, true, true, true),
            SinkholeRoute::Normal
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn v150_scam_page_document_vs_subresource_and_bypass_tokens() {
        let (f, dir) = crate::filter::scam_test_engine(true);
        let mut c = crate::config::Config::default();
        c.filter_lists.clear();
        let config: SharedConfig = Arc::new(crate::config::ConfigLock::new(c));
        let host = "pay.scam-a.example";

        // Top-level page load: the warning page with a token, no upstream.
        let page = scam_request(&f, &config, host,
            "GET /login?next=1 HTTP/1.1\r\nHost: pay.scam-a.example\r\nSec-Fetch-Dest: document\r\nAccept-Language: de-DE,de;q=0.9\r\n\r\n").await;
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{}", page);
        assert!(page.contains("lang=\"de\"") && page.contains("pay.scam-a.example"));
        assert!(page.contains("frame-ancestors 'none'"));
        let tok = token_of(&page);

        // Sub-resources and frames: the normal blocked response, no page, no token.
        for dest in ["image", "script", "iframe", "empty"] {
            let r = scam_request(&f, &config, host, &format!(
                "GET /x.js HTTP/1.1\r\nHost: pay.scam-a.example\r\nSec-Fetch-Dest: {}\r\nAccept: text/html\r\n\r\n", dest)).await;
            assert!(!r.contains("name=\"token\""), "{}: {}", dest, r);
            assert!(
                r.starts_with("HTTP/1.1 2") && !r.contains("frame-ancestors"),
                "{}: {}",
                dest,
                r
            );
        }
        // Wrong Host header for this connection.
        let r = scam_request(
            &f,
            &config,
            host,
            "GET / HTTP/1.1\r\nHost: other.example\r\nSec-Fetch-Dest: document\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 421"));

        let post = |tok: &str, origin: &str| {
            format!(
            "POST {} HTTP/1.1\r\nHost: pay.scam-a.example\r\nOrigin: {}\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\ntoken={}&action=temp",
            crate::scam::BYPASS_PATH, origin, 6 + tok.len() + 12, tok)
        };
        // Missing token / unknown token: refused, nothing allowed.
        let r = scam_request(&f, &config, host, &format!(
            "POST {} HTTP/1.1\r\nHost: pay.scam-a.example\r\nOrigin: https://pay.scam-a.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\naction=temp", crate::scam::BYPASS_PATH)).await;
        assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
        let r = scam_request(
            &f,
            &config,
            host,
            &post(
                "0123456789abcdef0123456789abcdef",
                "https://pay.scam-a.example",
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"));
        assert!(f.check_domain(host).blocked);
        // Forged from another site: refused, and the token is burnt.
        let r = scam_request(&f, &config, host, &post(&tok, "https://evil.example")).await;
        assert!(r.starts_with("HTTP/1.1 403"));
        assert!(f.check_domain(host).blocked);
        let r = scam_request(&f, &config, host, &post(&tok, "https://pay.scam-a.example")).await;
        assert!(
            r.starts_with("HTTP/1.1 403"),
            "burnt token must not work: {}",
            r
        );

        // A fresh page's token: "Continue anyway" once, back to the page, host allowed for now.
        let page = scam_request(&f, &config, host,
            "GET /login?next=1 HTTP/1.1\r\nHost: pay.scam-a.example\r\nSec-Fetch-Dest: document\r\n\r\n").await;
        let tok = token_of(&page);
        let r = scam_request(&f, &config, host, &post(&tok, "https://pay.scam-a.example")).await;
        assert!(r.starts_with("HTTP/1.1 303"), "{}", r);
        assert!(r.contains("Location: /login?next=1\r\n"));
        assert!(!f.check_domain(host).blocked);
        assert_eq!(
            sinkhole_route(&f, host, true, true, true, true),
            SinkholeRoute::Normal
        );
        // Reused token: refused.
        let r = scam_request(&f, &config, host, &post(&tok, "https://pay.scam-a.example")).await;
        assert!(r.starts_with("HTTP/1.1 403"));
        // Other hosts of the same site stay blocked.
        assert!(f.check_domain("scam-a.example").blocked);

        // "Add to allow list": permanent, through the user's allow list.
        let host2 = "shop.scam-a.example";
        let page = scam_request(
            &f,
            &config,
            host2,
            "GET / HTTP/1.1\r\nHost: shop.scam-a.example\r\nAccept: text/html\r\n\r\n",
        )
        .await;
        let tok = token_of(&page);
        let body = format!("token={}&action=perm", tok);
        let r = scam_request(&f, &config, host2, &format!(
            "POST {} HTTP/1.1\r\nHost: shop.scam-a.example\r\nOrigin: https://shop.scam-a.example\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{}",
            crate::scam::BYPASS_PATH, body.len(), body)).await;
        assert!(r.starts_with("HTTP/1.1 303"), "{}", r);
        assert!(config.read().await.custom_allow.iter().any(|x| x == host2));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// v1.0.150-canary.1 bug: every real press of "Continue anyway" / "Add to allow list" in Chrome
    /// got the "button has expired" page. The page had referrer policy `no-referrer`, so Chrome
    /// sent `Origin: null` on the same-origin form POST (captured from Chromium 131). Both header
    /// sets real Chrome sends (old page: null; fixed page: real origin) must now work; foreign,
    /// cross-site and reused tokens still must not.
    #[tokio::test]
    async fn v150_bypass_accepts_real_chrome_headers() {
        let (f, dir) = crate::filter::scam_test_engine(true);
        let mut c = crate::config::Config::default();
        c.filter_lists.clear();
        let config: SharedConfig = Arc::new(crate::config::ConfigLock::new(c));
        let chrome_post = |host: &str, tok: &str, origin: &str, site: &str, action: &str| {
            let body = format!("token={}&action={}", tok, action);
            format!(
                "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: {}\r\nCache-Control: max-age=0\r\nOrigin: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nUpgrade-Insecure-Requests: 1\r\nUser-Agent: Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nSec-Fetch-Site: {}\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-User: ?1\r\nSec-Fetch-Dest: document\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nAccept-Language: en-US,en;q=0.9\r\n\r\n{}",
                crate::scam::BYPASS_PATH, host, body.len(), origin, site, body)
        };
        let open = |host: &str| {
            format!(
            "GET /login HTTP/1.1\r\nHost: {}\r\nSec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-User: ?1\r\nSec-Fetch-Dest: document\r\nAccept: text/html\r\n\r\n", host)
        };

        // The page now tells the browser to send the real origin.
        let page = scam_request(&f, &config, "a.scam-a.example", &open("a.scam-a.example")).await;
        assert!(page.contains("Referrer-Policy: same-origin") && !page.contains("no-referrer"));
        // No root close possible here (not on a phone): no Close tab button.
        assert!(!page.contains("value=\"close\""));

        // Fixed page: real Chrome sends its origin + same-origin → accepted.
        let tok = token_of(&page);
        let r = scam_request(
            &f,
            &config,
            "a.scam-a.example",
            &chrome_post(
                "a.scam-a.example",
                &tok,
                "https://a.scam-a.example",
                "same-origin",
                "temp",
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 303"), "{}", r);
        assert!(r.contains("Location: /login\r\n"));
        assert!(!f.check_domain("a.scam-a.example").blocked);
        // The GET after the 303 on a connection the browser opened before the allow (a spare
        // connection from the tap): sent to the same URL again, never the page again.
        let r = scam_request(&f, &config, "a.scam-a.example", &open("a.scam-a.example")).await;
        assert!(r.starts_with("HTTP/1.1 307"), "{}", r);
        assert!(r.contains("Location: /login\r\n") && r.contains("Connection: close\r\n"));
        assert!(!r.contains("name=\"token\""));
        let r = scam_request(
            &f,
            &config,
            "a.scam-a.example",
            "GET /x?q=1#frag HTTP/1.1\r\nHost: a.scam-a.example\r\nSec-Fetch-Dest: image\r\n\r\n",
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 307") && r.contains("Location: /x?q=1\r\n"),
            "{}",
            r
        );

        // A page still open from canary.1 (no-referrer): Origin null + same-origin → accepted.
        // (Own engine: "Add to allow list" reloads the filter from this test config.)
        {
            let (f2, dir2) = crate::filter::scam_test_engine(true);
            let page =
                scam_request(&f2, &config, "b.scam-a.example", &open("b.scam-a.example")).await;
            let tok = token_of(&page);
            let r = scam_request(
                &f2,
                &config,
                "b.scam-a.example",
                &chrome_post("b.scam-a.example", &tok, "null", "same-origin", "perm"),
            )
            .await;
            assert!(r.starts_with("HTTP/1.1 303"), "{}", r);
            assert!(config
                .read()
                .await
                .custom_allow
                .iter()
                .any(|x| x == "b.scam-a.example"));
            let _ = std::fs::remove_dir_all(dir2);
        }

        // Still refused: opaque origin from another site, foreign origin, missing token, reuse.
        let host = "c.scam-a.example";
        let page = scam_request(&f, &config, host, &open(host)).await;
        let tok = token_of(&page);
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(host, &tok, "null", "cross-site", "temp"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(
                host,
                &tok,
                "https://c.scam-a.example",
                "same-origin",
                "temp",
            ),
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 403"),
            "burnt by the cross-site try: {}",
            r
        );
        let page = scam_request(&f, &config, host, &open(host)).await;
        let tok = token_of(&page);
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(host, &tok, "https://evil.example", "cross-site", "temp"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"));
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(host, "", "https://c.scam-a.example", "same-origin", "temp"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"));
        // A token of another host.
        let other = scam_request(&f, &config, "d.scam-a.example", &open("d.scam-a.example")).await;
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(
                host,
                &token_of(&other),
                "https://c.scam-a.example",
                "same-origin",
                "temp",
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"));
        assert!(f.check_domain(host).blocked);

        // Close tab: a bypass token never closes; a close token never allows; a close that
        // cannot be done (no browser in front) shows the page again and leaves it usable.
        let page = scam_request(&f, &config, host, &open(host)).await;
        let tok = token_of(&page);
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(
                host,
                &tok,
                "https://c.scam-a.example",
                "same-origin",
                "close",
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
        let page = scam_request(&f, &config, host, &open(host)).await;
        let tok = token_of(&page);
        let ctok = crate::scam::issue_close_token(host, "/login").unwrap();
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(
                host,
                &ctok,
                "https://c.scam-a.example",
                "same-origin",
                "temp",
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
        let ctok = crate::scam::issue_close_token(host, "/login").unwrap();
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(host, &ctok, "https://evil.example", "cross-site", "close"),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{}", r);
        let ctok = crate::scam::issue_close_token(host, "/login").unwrap();
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(
                host,
                &ctok,
                "https://c.scam-a.example",
                "same-origin",
                "close",
            ),
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 303") && r.contains("Location: /login\r\n"),
            "{}",
            r
        );
        assert!(f.check_domain(host).blocked);
        let r = scam_request(
            &f,
            &config,
            host,
            &chrome_post(
                host,
                &ctok,
                "https://c.scam-a.example",
                "same-origin",
                "close",
            ),
        )
        .await;
        assert!(
            r.starts_with("HTTP/1.1 403"),
            "close token is single use: {}",
            r
        );
        let _ = tok;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn picker_cache_bypass_is_only_right_after_turning_on() {
        assert!(!picker_cache_bypass_now(false));
        assert!(picker_cache_bypass_now(true));
        assert!(picker_cache_bypass_now(true));
        assert!(!picker_cache_bypass_now(false));
    }

    #[test]
    fn picker_request_gate_refuses_cross_site_and_bad_token() {
        use std::collections::HashMap;
        let tok = picker_token().to_string();
        let run = |h: &[(&str, &str)], host: &str| {
            let m: HashMap<String, String> = h
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            validate_picker_request(&|n: &str| m.get(n).cloned(), host)
        };
        let j = ("content-type", "application/json");
        let t = ("x-ihateads-picker", tok.as_str());
        assert!(run(&[t, j], "bank.example").is_ok());
        assert!(run(
            &[
                t,
                ("content-type", "application/json; charset=utf-8"),
                ("origin", "http://bank.example:8080")
            ],
            "bank.example"
        )
        .is_ok());
        assert!(run(
            &[
                t,
                j,
                ("origin", "https://bank.example"),
                ("sec-fetch-site", "same-origin")
            ],
            "bank.example"
        )
        .is_ok());
        assert!(run(&[j], "bank.example").is_err());
        assert!(run(&[("x-ihateads-picker", "wrong"), j], "bank.example").is_err());
        assert!(run(&[t, ("content-type", "text/plain")], "bank.example").is_err());
        assert!(run(&[t], "bank.example").is_err());
        assert!(run(&[t, j, ("origin", "https://evil.example")], "bank.example").is_err());
        assert!(run(&[t, j, ("origin", "null")], "bank.example").is_err());
        assert!(run(&[t, j, ("sec-fetch-site", "cross-site")], "bank.example").is_err());
    }

    /// Builds a minimal valid TLS 1.2/1.3 ClientHello containing an SNI extension.
    fn build_client_hello(sni: &str) -> Vec<u8> {
        let host_bytes = sni.as_bytes();
        // server_name list entry: type(1)=0x00, len(2), host
        let mut sni_ext_body = Vec::new();
        let list_len = (1 + 2 + host_bytes.len()) as u16;
        sni_ext_body.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_body.push(0x00);
        sni_ext_body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_ext_body.extend_from_slice(host_bytes);

        let mut extensions = Vec::new();
        // Dummy extension 0x0017 (extended_master_secret, len 0) before SNI
        extensions.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
        // SNI extension 0x0000
        extensions.extend_from_slice(&0x0000u16.to_be_bytes());
        extensions.extend_from_slice(&(sni_ext_body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&sni_ext_body);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        ch_body.extend_from_slice(&[0xAA; 32]); // Random
        ch_body.push(0x00); // SessionID len = 0
        ch_body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
        ch_body.extend_from_slice(&[0x01, 0x00]); // 1 compression method (null)
        ch_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&extensions);

        let mut handshake = Vec::new();
        handshake.push(0x01); // ClientHello
        let hs_len = ch_body.len();
        handshake.push(((hs_len >> 16) & 0xFF) as u8);
        handshake.push(((hs_len >> 8) & 0xFF) as u8);
        handshake.push((hs_len & 0xFF) as u8);
        handshake.extend_from_slice(&ch_body);

        let mut record = Vec::new();
        record.push(0x16); // Handshake
        record.extend_from_slice(&[0x03, 0x01]); // TLS 1.0 record layer
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    #[test]
    fn v130_wg_direct_app_matches_app_id_in_both_modes() {
        let mut p = crate::config::ProxyConfig {
            enabled: true,
            protocol: "wireguard".to_string(),
            vpn_exclude_uids: vec![10189],
            ..Default::default()
        };
        assert!(wg_direct_app(&p, Some(10189)));
        assert!(
            wg_direct_app(&p, Some(1_010_189)),
            "clone / work profile copy"
        );
        assert!(!wg_direct_app(&p, Some(10190)));
        assert!(!wg_direct_app(&p, None));
        assert!(!wg_direct_app(&p, Some(1000)), "system uids never");
        // Issue #33: include mode, apps NOT on the include list are direct.
        p.vpn_mode = "include".to_string();
        p.vpn_include_uids = vec![10200];
        assert!(wg_direct_app(&p, Some(10189)));
        assert!(!wg_direct_app(&p, Some(10200)));
        assert!(
            !wg_direct_app(&p, Some(1_010_200)),
            "included in another user"
        );
        p.vpn_mode = "exclude".to_string();
        p.protocol = "socks5".to_string();
        assert!(!wg_direct_app(&p, Some(10189)));
        p.protocol = "wireguard".to_string();
        p.enabled = false;
        assert!(!wg_direct_app(&p, Some(10189)));
    }

    #[test]
    fn test_parse_tls_sni_valid() {
        let pkt = build_client_hello("Ads.Example.COM");
        assert!(is_tls_client_hello(&pkt));
        assert_eq!(parse_tls_sni(&pkt).as_deref(), Some("ads.example.com"));
    }

    #[test]
    fn test_parse_tls_sni_non_tls_and_truncated() {
        assert!(!is_tls_client_hello(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        assert!(is_http_request(
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
        ));
        assert_eq!(parse_tls_sni(b"GET / HTTP/1.1\r\n"), None);
        assert_eq!(parse_tls_sni(&[0x16, 0x03, 0x01, 0x00, 0x02, 0x01]), None);
    }

    #[test]
    fn test_inject_cosmetic_css_before_head_case_insensitive() {
        let html = b"<!doctype html><html><HEAD><title>Test</title></HEAD><body><div class='ad'>hi</div></body></html>";
        let css = ".ad, #banner { display: none !important; }";
        let res = inject_cosmetic_css(html, css);
        let res_str = String::from_utf8(res).unwrap();
        assert!(res_str.contains(
            "<style data-ihateads=\"1\">.ad, #banner { display: none !important; }</style></HEAD>"
        ));
    }

    #[test]
    fn test_inject_cosmetic_css_fallback_to_body_and_non_html() {
        let html_no_head = b"<html><body><div class='ad'>hi</div></body></html>";
        let css = ".ad { display: none !important; }";
        let res = String::from_utf8(inject_cosmetic_css(html_no_head, css)).unwrap();
        assert!(res.contains(
            "<style data-ihateads=\"1\">.ad { display: none !important; }</style><body>"
        ));

        let json_body = br#"{"hello":"world"}"#;
        let unchanged = inject_cosmetic_css(json_body, css);
        assert_eq!(unchanged, json_body);
    }

    #[test]
    fn test_anti_adblock_bait_stubs() {
        // JS bait stub (extension with query string)
        let js_resp = build_blocked_response("/ads/adsbygoogle.js?client=ca-pub-123", None, true);
        let js_str = String::from_utf8(js_resp).unwrap();
        assert!(js_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(js_str.contains("Content-Type: application/javascript; charset=utf-8\r\n"));
        assert!(js_str.contains("window.canRunAds=true;window.isAdBlockActive=false;"));

        // CSS bait stub
        let css_resp = build_blocked_response("/static/adbanner.css", None, true);
        let css_str = String::from_utf8(css_resp).unwrap();
        assert!(css_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(css_str.contains("Content-Type: text/css; charset=utf-8\r\n"));
        assert!(css_str.ends_with("\r\n\r\n") && css_str.contains("Content-Length: 0\r\n"));

        // 1x1 transparent GIF bait stub (43 bytes)
        let img_resp = build_blocked_response("/pixel/track.png?id=1", None, true);
        let hdr_end = find_crlf2(&img_resp).unwrap();
        let hdr_str = String::from_utf8_lossy(&img_resp[..hdr_end]);
        assert!(hdr_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(hdr_str.contains("Content-Type: image/gif\r\n"));
        assert!(hdr_str.contains("Content-Length: 43\r\n"));
        assert_eq!(&img_resp[hdr_end + 4..], TRANSPARENT_GIF_1X1);
        assert_eq!(TRANSPARENT_GIF_1X1.len(), 43);

        // Non-asset or anti_adblock disabled -> 204 No Content
        let other = String::from_utf8(build_blocked_response("/api/track", None, true)).unwrap();
        assert!(other.starts_with("HTTP/1.1 204 No Content\r\n"));

        let disabled =
            String::from_utf8(build_blocked_response("/ads/adsbygoogle.js", None, false)).unwrap();
        assert!(disabled.starts_with("HTTP/1.1 204 No Content\r\n"));
    }

    #[test]
    fn test_inject_anti_adblock_scriptlet_with_and_without_css() {
        let html = b"<!doctype html><html><head><script src=\"/app.js\"></script><title>Stream</title></head><body><main>ok</main></body></html>";

        // Anti-adblock injected right after <head> (BEFORE page scripts); bait selectors (.adsbox, .ad-slot)
        // are stripped while safe cosmetic selectors (.popup-promo) are preserved before </head>.
        let both = String::from_utf8(inject_html_payload(
            html,
            Some(".adsbox, .ad-slot, .pub_300x250, .popup-promo { display: none !important; }"),
            true,
            false,
            &[],
            None,
            false,
        ))
        .unwrap();
        assert!(both.contains("<head><script data-ihateads=\"anti-adblock\">"));
        let script_idx = both
            .find("<script data-ihateads=\"anti-adblock\">")
            .unwrap();
        let app_js_idx = both.find("<script src=\"/app.js\"></script>").unwrap();
        assert!(
            script_idx < app_js_idx,
            "defuser must execute before page scripts"
        );
        assert!(both.contains("window.canRunAds=true"));
        assert!(both.contains("window.adsbygoogle=window.adsbygoogle||[]"));
        assert!(both.contains("window.blockAdBlock=b;window.fuckAdBlock=b"));
        assert!(both.contains("googlesyndication"));
        assert!(both.contains("accounts\\.google\\.com"));
        assert!(both.contains("whos\\.amung\\.us"));
        assert!(both.contains("HTMLImageElement"));
        assert!(both.contains("window.open="));
        assert!(both.contains("HTMLAnchorElement.prototype.click="));
        assert!(both.contains("window.fetch="));
        assert!(both.contains("XMLHttpRequest.prototype.open="));
        assert!(both.contains("MutationObserver"));
        assert!(both.contains(
            "<style data-ihateads=\"1\">.popup-promo { display: none !important; }</style></head>"
        ));
        assert!(!both.contains(".adsbox"));
        assert!(!both.contains(".ad-slot"));
        assert!(!both.contains(".pub_300x250"));

        // If all selectors are bait selectors, omit the <style> tag completely
        assert_eq!(
            sanitize_cosmetic_css_for_anti_adblock(
                ".adsbox, #ad-banner { display: none !important; }"
            ),
            None
        );

        // Streaming media paths are detected so they are never buffered
        assert!(is_streaming_media_path("/hls/master.m3u8?token=abc"));
        assert!(is_streaming_media_path("/seg/chunk_01.ts"));
        assert!(!is_streaming_media_path("/home"));

        // Anti-adblock standalone (no cosmetic rules for domain) + <header> must NOT be matched as <head>
        let no_head = b"<html><header>top</header><body><main>ok</main></body></html>";
        let only_script = String::from_utf8(inject_html_payload(
            no_head,
            None,
            true,
            false,
            &[],
            None,
            false,
        ))
        .unwrap();
        assert!(!only_script.contains("<header><script"));
        assert!(only_script.contains("<script data-ihateads=\"anti-adblock\">"));
        assert!(only_script.contains("</script><body>"));

        // Non-HTML payload stays untouched
        let json = br#"{"status":"ok"}"#;
        assert_eq!(
            inject_html_payload(json, None, true, true, &[], None, true),
            json
        );
    }

    #[test]
    fn test_privacy_shield_scriptlet_and_header_hardening() {
        let html = b"<!doctype html><html><head><script src=\"/leak.js\"></script></head><body>ok</body></html>";
        let injected = String::from_utf8(inject_html_payload(
            html,
            None,
            true,
            true,
            &[],
            None,
            false,
        ))
        .unwrap();
        assert!(injected.contains("<head><script data-ihateads=\"privacy-shield\">"));
        assert!(injected.contains("RTCPeerConnection"));
        assert!(injected.contains("navigator.getBattery"));
        assert!(injected.contains("removeAttribute('ping')"));
        let shield_idx = injected
            .find("<script data-ihateads=\"privacy-shield\">")
            .unwrap();
        let page_js_idx = injected.find("<script src=\"/leak.js\"></script>").unwrap();
        assert!(
            shield_idx < page_js_idx,
            "privacy shield must execute before page scripts"
        );

        // Header hardening: strip X-Client-Data & Sec-CH-UA-Full-Version-List, add Sec-GPC: 1
        let mut hdrs = vec![
            ("Host".to_string(), "example.com".to_string()),
            ("X-Client-Data".to_string(), "CIW2yQEIpbbJAQ==".to_string()),
            (
                "sec-ch-ua-full-version-list".to_string(),
                "\"Chromium\";v=\"131.0.0.0\"".to_string(),
            ),
            ("User-Agent".to_string(), "Mozilla/5.0".to_string()),
        ];
        harden_privacy_headers(&mut hdrs);
        assert!(!hdrs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("x-client-data")));
        assert!(!hdrs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("sec-ch-ua-full-version-list")));
        assert_eq!(
            hdrs.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("sec-gpc"))
                .count(),
            1
        );
        assert_eq!(
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("sec-gpc"))
                .unwrap()
                .1,
            "1"
        );

        // Calling again must not duplicate Sec-GPC
        harden_privacy_headers(&mut hdrs);
        assert_eq!(
            hdrs.iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("sec-gpc"))
                .count(),
            1
        );
    }

    #[test]
    fn test_strip_tracking_params_from_target() {
        // Preserves non-tracking params & fragment
        assert_eq!(
            strip_tracking_params_from_target(
                "/watch?v=dQw4w9WgXcQ&utm_source=share&si=abc123&t=42#player"
            ),
            "/watch?v=dQw4w9WgXcQ&t=42#player"
        );

        // Removes trailing `?` when all params are tracking
        assert_eq!(
            strip_tracking_params_from_target("/article?fbclid=IwAR123&UTM_MEDIUM=social&gclid=99"),
            "/article"
        );

        // Preserves fragment when all params are stripped
        assert_eq!(
            strip_tracking_params_from_target("/page?igshid=xyz&_hsenc=1#sec"),
            "/page#sec"
        );

        // Leaves non-tracking URLs untouched
        assert_eq!(
            strip_tracking_params_from_target("/search?q=rust+async&page=2"),
            "/search?q=rust+async&page=2"
        );
    }

    #[test]
    fn test_userscript_run_at_document_start_goes_after_head() {
        let early = UserScript {
            id: "early".to_string(),
            name: "Early".to_string(),
            enabled: true,
            domains: vec!["*".to_string()],
            code: "// ==UserScript==\n// @run-at document-start\n// ==/UserScript==\nwindow.__e=1;"
                .to_string(),
            ..Default::default()
        };
        let late = UserScript {
            id: "late".to_string(),
            name: "Late".to_string(),
            enabled: true,
            domains: vec!["*".to_string()],
            code: "window.__l=1;".to_string(),
            ..Default::default()
        };
        let refs = vec![&early, &late];
        let html = b"<html><head><title>t</title></head><body><p>x</p></body></html>";
        let out = String::from_utf8(inject_html_payload(
            html, None, false, false, &refs, None, false,
        ))
        .unwrap();
        assert!(
            out.starts_with("<html><head><script data-ihateads=\"userscript\" data-id=\"early\">"),
            "{}",
            out
        );
        assert!(
            out.contains("window.__l=1;}catch(e){}})();</script></body>"),
            "{}",
            out
        );
        // No <head>: both fall back to the end position, early first.
        let html2 = b"<p>x</p></body>";
        let out2 = String::from_utf8(inject_html_payload(
            html2, None, false, false, &refs, None, false,
        ))
        .unwrap();
        let e = out2.find("data-id=\"early\"").unwrap();
        let l = out2.find("data-id=\"late\"").unwrap();
        assert!(e < l && out2.ends_with("</script></body>"), "{}", out2);
    }

    #[test]
    fn test_userscript_disabled_sites_and_meta_json() {
        let mk = |d: Vec<&str>| UserScript {
            id: "local-x".into(),
            enabled: true,
            domains: vec!["*".into()],
            code: "1".into(),
            disabled_sites: d.into_iter().map(String::from).collect(),
            ..Default::default()
        };
        let a = vec![mk(vec![])];
        assert_eq!(matching_userscripts(&a, "www.example.com").len(), 1);
        let b = vec![mk(vec!["example.com"])];
        assert!(matching_userscripts(&b, "www.example.com").is_empty());
        assert!(matching_userscripts(&b, "example.com").is_empty());
        assert_eq!(matching_userscripts(&b, "example.org").len(), 1);
        // "*" in the off-list never switches a script off everywhere by accident
        let c = vec![mk(vec!["*"])];
        assert_eq!(matching_userscripts(&c, "example.org").len(), 1);
        let m = crate::userscripts::parse_meta("// ==UserScript==\n// @name N\n// @match *://a.com/*\n// @include https://b.com/*\n// @grant GM_download\n// @connect api.b.com\n// ==/UserScript==\n");
        let j = userscript_meta_json(&m);
        assert_eq!(j["name"], "N");
        assert_eq!(j["sites"].as_array().unwrap().len(), 2);
        assert_eq!(j["grants"][0], "GM_download");
        assert_eq!(j["connects"][0], "api.b.com");
    }

    #[test]
    fn test_userscript_csp_needs() {
        // connect-src without 'self' gets it; trusted-types allowlist gets our policy name
        let p = "default-src 'none'; script-src 'nonce-a'; connect-src https://api.github.com; require-trusted-types-for 'script'; trusted-types github-policy";
        let out = csp_add_userscript_needs(p).unwrap();
        assert!(
            out.contains("connect-src https://api.github.com 'self'"),
            "{}",
            out
        );
        assert!(
            out.contains("trusted-types github-policy ihateads-us"),
            "{}",
            out
        );
        assert!(out.contains("default-src 'none'"));
        // no connect-src: derived from default-src
        let out2 =
            csp_add_userscript_needs("default-src https://cdn.x.com; script-src 'self'").unwrap();
        assert!(
            out2.contains("connect-src https://cdn.x.com 'self'"),
            "{}",
            out2
        );
        // nothing to do
        assert!(csp_add_userscript_needs("connect-src 'self' https:; trusted-types *").is_none());
        assert!(csp_add_userscript_needs("connect-src 'none'; trusted-types 'none'").is_none());
        assert!(csp_add_userscript_needs("default-src 'none'").is_none());
        // "Allow HTML on strict sites": the default policy name is allowed too, never on 'none'.
        let tt = csp_add_userscript_needs_with(
            "require-trusted-types-for 'script'; trusted-types site",
            true,
        )
        .unwrap();
        assert!(
            tt.contains("trusted-types site ihateads-us default"),
            "{}",
            tt
        );
        assert!(csp_add_userscript_needs_with("trusted-types 'none'", true).is_none());
        assert!(!csp_add_userscript_needs("trusted-types site")
            .unwrap()
            .contains("default"));
        let mut h = vec![
            (
                "Content-Security-Policy".to_string(),
                "connect-src https://a.com".to_string(),
            ),
            ("X".to_string(), "connect-src https://a.com".to_string()),
        ];
        apply_userscript_csp(&mut h);
        assert_eq!(h[0].1, "connect-src https://a.com 'self'");
        assert_eq!(h[1].1, "connect-src https://a.com");
    }

    #[test]
    fn test_userscript_server_match_mobile_and_desktop_mode() {
        let src = "// ==UserScript==\n// @name Spot\n// @version 2\n// @match *://open.spotify.com/*\n// @match https://www.youtube.com/watch*\n// ==/UserScript==\nwindow.__s=1;\n";
        crate::userscripts::insert_cached_for_test("v137-spot", src);
        let mut us = UserScript {
            id: "v137-spot".into(),
            name: "Spot".into(),
            enabled: true,
            domains: vec!["*".into()],
            source_url: "https://example.org/spot.user.js".into(),
            ..Default::default()
        };
        // daemon-side @match: only pages the script can run on
        assert!(userscript_may_run(&us, "https://open.spotify.com/track/1"));
        assert!(userscript_may_run(&us, "https://www.youtube.com/watch?v=1"));
        assert!(!userscript_may_run(&us, "https://example.com/"));
        assert!(!userscript_may_run(&us, "https://m.youtube.com/watch?v=1"));
        assert!(!userscript_noframes(&us));
        crate::userscripts::insert_cached_for_test(
            "v137-nf",
            "// ==UserScript==\n// @noframes\n// ==/UserScript==\n1;\n",
        );
        let nf = UserScript {
            id: "v137-nf".into(),
            enabled: true,
            source_url: "https://e.org/a.user.js".into(),
            ..Default::default()
        };
        assert!(userscript_noframes(&nf));
        us.mobile_hosts = true;
        assert!(userscript_may_run(&us, "https://m.youtube.com/watch?v=1"));
        assert!(!userscript_may_run(&us, "https://m.youtube.com/feed"));
        // tag carries m=1 so the in-page guard tests the desktop host too
        let html = b"<html><head></head><body></body></html>";
        let refs = vec![&us];
        let out = String::from_utf8(inject_html_payload(
            html, None, false, false, &refs, None, false,
        ))
        .unwrap();
        assert!(out.contains("v137-spot.js?v=2.w13&amp;m=1\""), "{}", out);
        // desktop mode: off by default, then only for hosts the script names
        let mut list = vec![us.clone()];
        assert!(!userscript_desktop_site(&list, "open.spotify.com"));
        list[0].desktop_mode = true;
        assert!(userscript_desktop_site(&list, "open.spotify.com"));
        assert!(userscript_desktop_site(&list, "m.youtube.com"));
        assert!(!userscript_desktop_site(&list, "example.com"));
        list[0].enabled = false;
        assert!(!userscript_desktop_site(&list, "open.spotify.com"));
        // an all-sites inline script never puts every site in desktop mode
        let all = vec![UserScript {
            id: "x".into(),
            enabled: true,
            desktop_mode: true,
            domains: vec!["*".into()],
            code: "1".into(),
            ..Default::default()
        }];
        assert!(!userscript_desktop_site(&all, "open.spotify.com"));
        let one = vec![UserScript {
            id: "y".into(),
            enabled: true,
            desktop_mode: true,
            domains: vec!["spotify.com".into()],
            code: "1".into(),
            ..Default::default()
        }];
        assert!(userscript_desktop_site(&one, "open.spotify.com"));
        // the desktop scriptlet goes in right after <head>
        let page = inject_head_scriptlet_checked(
            b"<html><head><title>t</title></head></html>",
            DESKTOP_NAV_SCRIPTLET,
            None,
        );
        assert!(String::from_utf8(page)
            .unwrap()
            .starts_with("<html><head><script data-ihateads=\"desktop\">"));
    }

    #[test]
    fn test_userscript_domain_matching_and_injection() {
        let scripts = vec![
            UserScript {
                id: "yt-shorts".to_string(),
                name: "YT Shorts".to_string(),
                enabled: true,
                domains: vec!["youtube.com".to_string()],
                code: "console.log('</script>');".to_string(),
                ..Default::default()
            },
            UserScript {
                id: "disabled".to_string(),
                name: "Disabled".to_string(),
                enabled: false,
                domains: vec!["*".to_string()],
                code: "alert(1)".to_string(),
                ..Default::default()
            },
            UserScript {
                id: "global".to_string(),
                name: "Global".to_string(),
                enabled: true,
                domains: vec!["*".to_string()],
                code: "window.__ok=1;".to_string(),
                ..Default::default()
            },
        ];

        let matched_yt = matching_userscripts(&scripts, "m.youtube.com");
        assert_eq!(matched_yt.len(), 2);
        assert_eq!(matched_yt[0].id, "yt-shorts");
        assert_eq!(matched_yt[1].id, "global");

        let matched_other = matching_userscripts(&scripts, "example.org");
        assert_eq!(matched_other.len(), 1);
        assert_eq!(matched_other[0].id, "global");

        let html = b"<html><head></head><body><main>hi</main></body></html>";
        let out = String::from_utf8(inject_html_payload(
            html,
            None,
            false,
            false,
            &matched_yt,
            None,
            false,
        ))
        .unwrap();
        assert!(out.contains("<script data-ihateads=\"userscript\" data-id=\"yt-shorts\">(function(){try{console.log('<\\/script>');}catch(e){}})();</script>"));
        assert!(out.contains("<script data-ihateads=\"userscript\" data-id=\"global\">(function(){try{window.__ok=1;}catch(e){}})();</script></body>"));
        assert!(!out.contains("alert(1)"));
    }

    #[test]
    fn test_parse_proc_net_uid_requires_established() {
        let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:9A10 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100
   1: 0100007F:9A10 0100007F:3BF2 06 00000000:00000000 00:00000000 00000000  9999        0 101
   2: 0100007F:9A10 0100007F:3BF2 01 00000000:00000000 00:00000000 00000000 10189        0 102
";
        // Exact tuple: local 127.0.0.1:39440, remote 127.0.0.1:15346; LISTEN/TIME_WAIT skipped.
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(proc_tcp, "0100007F:9A10", "0100007F:3BF2"),
            Some(10189)
        );
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(proc_tcp, "0100007F:FFFF", "0100007F:3BF2"),
            None
        );
        // Same local port, other remote: not this socket.
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(proc_tcp, "0100007F:9A10", "0100007F:3BF3"),
            None
        );
    }

    #[test]
    fn test_fb_messages_desktop_ua_rewrite() {
        let enabled_scripts = vec![UserScript {
            id: "facebook-web-clean".to_string(),
            name: "Facebook & Messenger".to_string(),
            enabled: true,
            domains: vec!["facebook.com".to_string(), "messenger.com".to_string()],
            code: "1".to_string(),
            ..Default::default()
        }];
        let disabled_scripts = vec![UserScript {
            id: "facebook-web-clean".to_string(),
            name: "Facebook & Messenger".to_string(),
            enabled: false,
            domains: vec!["facebook.com".to_string(), "messenger.com".to_string()],
            code: "1".to_string(),
            ..Default::default()
        }];

        // Enabled: /messages, /t/, and messenger.com match; normal feed `/` does NOT.
        assert!(should_rewrite_fb_desktop_ua(
            "m.facebook.com",
            "/messages/t/123",
            &enabled_scripts
        ));
        assert!(should_rewrite_fb_desktop_ua(
            "www.facebook.com",
            "/t/98765",
            &enabled_scripts
        ));
        assert!(should_rewrite_fb_desktop_ua(
            "messenger.com",
            "/",
            &enabled_scripts
        ));
        assert!(should_rewrite_fb_desktop_ua(
            "www.messenger.com",
            "/t/abc",
            &enabled_scripts
        ));
        assert!(!should_rewrite_fb_desktop_ua(
            "m.facebook.com",
            "/",
            &enabled_scripts
        ));
        assert!(!should_rewrite_fb_desktop_ua(
            "m.facebook.com",
            "/home.php",
            &enabled_scripts
        ));
        assert!(!should_rewrite_fb_desktop_ua(
            "example.com",
            "/messages",
            &enabled_scripts
        ));

        // Disabled: never rewrites
        assert!(!should_rewrite_fb_desktop_ua(
            "m.facebook.com",
            "/messages",
            &disabled_scripts
        ));
        assert!(!should_rewrite_fb_desktop_ua(
            "messenger.com",
            "/",
            &disabled_scripts
        ));

        // Header rewrite replaces User-Agent, Sec-CH-UA-Mobile, Sec-CH-UA-Platform
        let mut hdrs = vec![
            ("Host".to_string(), "m.facebook.com".to_string()),
            (
                "User-Agent".to_string(),
                "Mozilla/5.0 (Linux; Android 15) Mobile".to_string(),
            ),
            ("sec-ch-ua-mobile".to_string(), "?1".to_string()),
        ];
        apply_desktop_ua_headers(&mut hdrs);
        assert_eq!(
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .unwrap()
                .1,
            DESKTOP_CHROME_UA
        );
        assert_eq!(
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("sec-ch-ua-mobile"))
                .unwrap()
                .1,
            "?0"
        );
        assert_eq!(
            hdrs.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("sec-ch-ua-platform"))
                .unwrap()
                .1,
            "\"Linux\""
        );
    }

    #[test]
    fn test_csp_nonce_extraction_injection_and_relaxation() {
        // 1. Facebook exact CSP header
        let fb_hdrs = vec![(
            "content-security-policy".to_string(),
            "default-src * data: blob:; script-src *.facebook.com *.fbcdn.net 127.0.0.1:* 'nonce-lP1Si5cB' blob: 'self' 'unsafe-eval'; style-src * 'unsafe-inline';".to_string(),
        )];
        let nonce = extract_csp_nonce(&fb_hdrs);
        assert_eq!(nonce.as_deref(), Some("lP1Si5cB"));

        // 2. inject_html_payload attaches nonce="lP1Si5cB" to all injected <script> tags
        let us = UserScript {
            id: "facebook-web-clean".to_string(),
            name: "FB Clean".to_string(),
            enabled: true,
            domains: vec!["facebook.com".to_string()],
            code: "window.__fbClean=1;".to_string(),
            ..Default::default()
        };
        let html = b"<!doctype html><html><head><title>FB</title></head><body><main>hi</main></body></html>";
        let out = String::from_utf8(inject_html_payload(
            html,
            None,
            true,
            true,
            &[&us],
            nonce.as_deref(),
            false,
        ))
        .unwrap();
        assert!(out.contains("<script nonce=\"lP1Si5cB\" data-ihateads=\"privacy-shield\">"));
        assert!(out.contains("<script nonce=\"lP1Si5cB\" data-ihateads=\"anti-adblock\">"));
        assert!(out.contains("<script nonce=\"lP1Si5cB\" data-ihateads=\"userscript\" data-id=\"facebook-web-clean\">"));

        // 3. Nonce-less restrictive CSP header: a fresh nonce is ADDED; 'strict-dynamic' and
        //    hashes stay, 'unsafe-inline' is never added (v1.0.103, finding 3).
        let mut strict_hdrs = vec![(
            "Content-Security-Policy".to_string(),
            "default-src 'self'; script-src 'self' 'strict-dynamic' 'sha256-abc123=='; style-src 'self'".to_string(),
        )];
        assert_eq!(extract_csp_nonce(&strict_hdrs), None);
        let plan = plan_csp_injection(&strict_hdrs);
        assert_eq!(plan.nonce.len(), 32);
        apply_csp_injection_plan(&mut strict_hdrs, &plan, true, true);
        let patched = &strict_hdrs[0].1;
        assert_eq!(
            patched,
            &format!(
                "default-src 'self'; script-src 'self' 'strict-dynamic' 'sha256-abc123==' 'nonce-{n}'; style-src 'self' 'nonce-{n}'",
                n = plan.nonce
            )
        );
        assert!(!patched.contains("'unsafe-inline'"));
    }

    #[test]
    fn test_collapse_ads_scriptlet_injection() {
        let js = include_str!("collapse_ads.js");
        // The scriptlet must never be able to close or confuse its own <script> element.
        let lower = js.to_ascii_lowercase();
        assert!(!lower.contains("</script"));
        assert!(!lower.contains("<!--"));
        assert!(!lower.contains("<script"));
        assert!(js.contains(BLOCKED_FRAME_MESSAGE));
        assert!(js.contains("MutationObserver"));
        assert!(js.contains("data-iha-collapsed"));

        // Injected right after <head> so its error/message listeners are in place early.
        let html = b"<!doctype html><html><head><title>t</title></head><body><div class=\"ad-slot\"></div></body></html>";
        let out = String::from_utf8(inject_collapse_scriptlet(html, None)).unwrap();
        let head = out.find("<head>").unwrap();
        let tag = out.find("<script data-ihateads=\"collapse-ads\">").unwrap();
        assert_eq!(tag, head + "<head>".len());
        assert!(tag < out.find("<title>").unwrap());
        assert!(out.ends_with("</body></html>"));
        assert_eq!(out.matches("data-ihateads=\"collapse-ads\"").count(), 1);

        // CSP nonce is carried onto the tag.
        let out = String::from_utf8(inject_collapse_scriptlet(html, Some("abc123"))).unwrap();
        assert!(out.contains("<script nonce=\"abc123\" data-ihateads=\"collapse-ads\">"));

        // Must not look like a Cloudflare challenge page itself (that would disable all injection).
        assert!(!is_cloudflare_challenge_html(js.as_bytes()));

        // Works alongside the other injected payloads (same order as proxy_http1: collapse first).
        let with_collapse = inject_collapse_scriptlet(html, Some("n1"));
        let both = String::from_utf8(inject_html_payload(
            &with_collapse,
            Some(".ad-slot"),
            true,
            true,
            &[],
            Some("n1"),
            false,
        ))
        .unwrap();
        assert!(
            both.find("data-ihateads=\"anti-adblock\"").unwrap()
                < both.find("data-ihateads=\"collapse-ads\"").unwrap()
        );
        assert!(both.contains("data-ihateads=\"anti-adblock\""));
        assert!(both.contains("data-ihateads=\"privacy-shield\""));
        assert!(both.contains("<style nonce=\"n1\" data-ihateads=\"1\">"));
        assert!(both.contains("<script nonce=\"n1\" data-ihateads=\"collapse-ads\">"));

        // Fallbacks: no <head> -> before <body>; non-HTML and Cloudflare challenges untouched.
        let no_head = b"<html><body><p>x</p></body></html>";
        let out = String::from_utf8(inject_collapse_scriptlet(no_head, None)).unwrap();
        assert!(out.find("collapse-ads").unwrap() < out.find("<body").unwrap());
        let json = b"{\"a\":1}";
        assert_eq!(inject_collapse_scriptlet(json, None), json.to_vec());
        assert_eq!(inject_collapse_scriptlet(b"", None), Vec::<u8>::new());
        let cf = b"<html><head></head><body><script>window._cf_chl_opt={}</script><div class=\"cf-turnstile\"></div></body></html>";
        assert_eq!(inject_collapse_scriptlet(cf, None), cf.to_vec());
    }

    #[test]
    fn test_blocked_frame_stub_response() {
        assert!(is_frame_document_request(Some("iframe")));
        assert!(is_frame_document_request(Some(" IFRAME ")));
        assert!(is_frame_document_request(Some("frame")));
        assert!(!is_frame_document_request(Some("document")));
        assert!(!is_frame_document_request(Some("script")));
        assert!(!is_frame_document_request(Some("image")));
        assert!(!is_frame_document_request(None));

        let resp = String::from_utf8(build_blocked_frame_response()).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(resp.contains("Content-Type: text/html"));
        assert!(resp.contains("Cache-Control: no-store"));
        assert!(!resp.contains("X-Blocked-By"));
        assert!(resp
            .contains("Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'"));
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        assert!(head.contains(&format!("Content-Length: {}", body.len())));
        assert!(body.contains(BLOCKED_FRAME_MESSAGE));
        assert!(body.contains("parent.postMessage"));
    }

    #[test]
    fn test_element_picker_validation_and_injection() {
        let h = "example.com";
        assert_eq!(
            parse_and_validate_picker_body(br##"{"rule":"Example.COM##.promo-modal"}"##, h)
                .unwrap(),
            "example.com##.promo-modal"
        );
        // Child combinators from the picker's generated selectors are fine.
        assert_eq!(
            parse_and_validate_picker_body(br##"{"rule":"example.com##div.a > span"}"##, h)
                .unwrap(),
            "example.com##div.a > span"
        );
        assert!(parse_and_validate_picker_body(br##"{"rule":"no-separator"}"##, h).is_err());
        assert!(
            parse_and_validate_picker_body(br##"{"rule":"example.com##<script>"}"##, h).is_err()
        );
        assert!(parse_and_validate_picker_body(br###"{"rule":"##.empty-domain"}"###, h).is_err());
        let too_long = format!("{{\"rule\":\"example.com##{}\"}}", "a".repeat(300));
        assert!(parse_and_validate_picker_body(too_long.as_bytes(), h).is_err());
        // Finding 6: only the page's own host, never another site, a TLD or a domain list.
        for bad in [
            br##"{"rule":"bank.example##body"}"##.as_slice(),
            br##"{"rule":"com##body"}"##,
            br##"{"rule":"example.com,bank.example##body"}"##,
            br##"{"rule":"~example.com##body"}"##,
            br##"{"rule":"*##body"}"##,
            br##"{"rule":"example.com##+js(nowebrtc)"}"##,
            br##"{"rule":"example.com##^script"}"##,
            br##"{"rule":"example.com##body:style(display:none)"}"##,
            br##"{"rule":"example.com##a{x}"}"##,
        ] {
            assert!(
                parse_and_validate_picker_body(bad, h).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        assert!(
            parse_and_validate_picker_body(br##"{"rule":"example.com##body"}"##, "com").is_err()
        );

        let html = b"<html><head></head><body><div>hi</div></body></html>";
        // Disabled -> not injected
        let off = String::from_utf8(inject_html_payload(
            html,
            None,
            false,
            false,
            &[],
            Some("n123"),
            false,
        ))
        .unwrap();
        assert!(!off.contains("element-picker"));

        // Enabled -> injected with CSP nonce before </body>
        let on = String::from_utf8(inject_html_payload(
            html,
            None,
            false,
            false,
            &[],
            Some("n123"),
            true,
        ))
        .unwrap();
        assert!(on.contains("<script nonce=\"n123\" data-ihateads=\"element-picker\">"));
        assert!(on.contains("window!==window.top"));
        assert!(on.contains("width:0;height:0;overflow:visible"));
        assert!(on.contains("getAttribute('nonce')"));
        assert!(on.contains("isHash"));
        assert!(on.contains("data-testid"));
        assert!(on.contains("bottom:84px"));
        assert!(on.contains("attachShadow"));
        assert!(on.contains("/__ihateads_picker__/add"));
        assert!(on.contains("</script></body>"));
        // A page key is filled in (no placeholder left) and the script clears its own text.
        assert!(!on.contains("__IHA_PICKER_TOKEN__"));
        let i = on.find("'X-IHateAds-Picker':'").unwrap() + "'X-IHateAds-Picker':'".len();
        assert!(on[i..i + 32].bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(!on.contains(&format!("'X-IHateAds-Picker':'{}'", picker_token())));
        assert!(on.contains("document.currentScript.textContent=''"));
        // Only a real tap opens the picker and blocks; the add says so.
        assert!(on.contains("if(!e.isTrusted)return;picking=true"));
        assert!(on.contains("'X-IHA-Gesture':'1'"));
    }

    #[test]
    fn decode_allowance_scales_with_the_body_within_limits() {
        assert_eq!(decode_allowance(0), MAX_COSMETIC_HTML_BYTES);
        assert_eq!(decode_allowance(50 * 1024), MAX_COSMETIC_HTML_BYTES);
        assert_eq!(decode_allowance(690 * 1024), 690 * 1024 * 32);
        assert_eq!(decode_allowance(4 * 1024 * 1024), MAX_INJECT_HTML_BYTES);
        assert_eq!(decode_allowance(usize::MAX), MAX_INJECT_HTML_BYTES);
        // A 6.5 MB page from a 690 KB brotli body fits.
        assert!(decode_allowance(690 * 1024) > 6_600_000);
    }

    #[test]
    fn inject_accept_encoding_only_asks_for_what_the_client_accepts() {
        assert_eq!(
            inject_accept_encoding(Some("gzip, deflate, br, zstd")),
            "br, gzip"
        );
        assert_eq!(inject_accept_encoding(Some("gzip, deflate")), "gzip");
        assert_eq!(inject_accept_encoding(Some("br")), "br");
        assert_eq!(inject_accept_encoding(Some("deflate")), "identity");
        assert_eq!(inject_accept_encoding(Some("identity")), "identity");
        assert_eq!(inject_accept_encoding(None), "identity");
        assert_eq!(inject_accept_encoding(Some("")), "identity");
        assert_eq!(inject_accept_encoding(Some("*")), "br, gzip");
        assert_eq!(inject_accept_encoding(Some("*, br;q=0")), "gzip");
        assert_eq!(inject_accept_encoding(Some("br;q=0, gzip;q=0.5")), "gzip");
        assert_eq!(
            inject_accept_encoding(Some("GZIP ; Q=1.0, BR;q=0.9")),
            "br, gzip"
        );
        assert_eq!(inject_accept_encoding(Some("x-gzip")), "gzip");
        assert_eq!(inject_accept_encoding(Some("br;q=bogus")), "identity");
    }
    #[tokio::test]
    async fn test_chunked_overflow_seamless_streaming() {
        // Simulate a chunked HTTP body whose total size exceeds max_bytes (64 bytes):
        // Chunk 1: 30 bytes ("<html><body><h1>Header</h1>...")
        // Chunk 2: 50 bytes (overflows max_bytes=64!)
        // Chunk 3: 20 bytes ("<footer>End</footer>")
        // Terminating chunk: 0\r\n\r\n
        let c1 = b"<html><body><h1>Header</h1>...";
        let c2 = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMN";
        let c3 = b"<footer>End</footer>";
        assert_eq!(c1.len(), 30);
        assert_eq!(c2.len(), 50);
        assert_eq!(c3.len(), 20);

        let mut wire = Vec::new();
        wire.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
        wire.extend_from_slice(c1);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
        wire.extend_from_slice(c2);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", c3.len()).as_bytes());
        wire.extend_from_slice(c3);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");

        let (mut up_writer, up_reader) = tokio::io::duplex(4096);
        let (mut cli_writer, mut cli_reader) = tokio::io::duplex(4096);

        tokio::spawn(async move {
            let _ = up_writer.write_all(&wire).await;
            let _ = up_writer.shutdown().await;
        });

        let mut ubuf = ConnBuf::new(up_reader);
        match ubuf.read_chunked_bounded(64).await.unwrap() {
            ChunkedReadResult::Overflow {
                buffered,
                next_chunk_size,
            } => {
                assert_eq!(buffered, c1);
                assert_eq!(next_chunk_size, c2.len());
                stream_chunked_overflow(&mut ubuf, &mut cli_writer, &buffered, next_chunk_size)
                    .await
                    .unwrap();
                cli_writer.shutdown().await.unwrap();
            }
            ChunkedReadResult::Complete(_) => panic!("expected Overflow"),
        }

        let mut streamed = Vec::new();
        cli_reader.read_to_end(&mut streamed).await.unwrap();

        // Decode the streamed chunked output and verify 100% byte-for-byte match!
        let mut decoded = Vec::new();
        let mut cursor = ConnBuf::new(std::io::Cursor::new(streamed));
        match cursor.read_chunked_bounded(1024).await.unwrap() {
            ChunkedReadResult::Complete(all) => decoded.extend_from_slice(&all),
            ChunkedReadResult::Overflow { .. } => panic!("expected Complete"),
        }
        let mut expected = Vec::new();
        expected.extend_from_slice(c1);
        expected.extend_from_slice(c2);
        expected.extend_from_slice(c3);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn test_inject_html_skips_tags_inside_inline_scripts() {
        let html = b"<!doctype html><html><head><script>var tpl=\"</head><body></body>\";</script></head><body><main>hi</main></body></html>";
        let us = UserScript {
            id: "test-us".to_string(),
            name: "Test".to_string(),
            enabled: true,
            domains: vec!["*".to_string()],
            code: "window.__u=1;".to_string(),
            ..Default::default()
        };
        let out = String::from_utf8(inject_html_payload(
            html,
            Some(".ad { display: none !important; }"),
            false,
            false,
            &[&us],
            None,
            false,
        ))
        .unwrap();

        // Inline JS string literal must stay 100% intact!
        assert!(out.contains("var tpl=\"</head><body></body>\";</script>"));
        // Style must be injected before the real </head>, not inside the <script>
        assert!(out.contains(
            "</script><style data-ihateads=\"1\">.ad { display: none !important; }</style></head>"
        ));
        // UserScript must be injected before the real final </body>, not inside the <script>
        assert!(out
            .contains("<main>hi</main><script data-ihateads=\"userscript\" data-id=\"test-us\">"));
        assert!(out.ends_with("</body></html>"));
    }

    #[test]
    fn test_strip_tracking_params_html_only_and_auth_exempt() {
        assert!(should_strip_tracking_for_request(
            "example.com",
            "/article?utm_source=x",
            true
        ));
        // Non-HTML (API/fetch/XHR) must NOT strip
        assert!(!should_strip_tracking_for_request(
            "example.com",
            "/api/data?si=123",
            false
        ));
        // Auth / OAuth / Google Accounts must NOT strip even when wants_html == true
        assert!(!should_strip_tracking_for_request(
            "accounts.google.com",
            "/ServiceLogin?si=1",
            true
        ));
        assert!(!should_strip_tracking_for_request(
            "example.com",
            "/oauth/authorize?ref_url=abc",
            true
        ));
        assert!(!should_strip_tracking_for_request(
            "example.com",
            "/auth/callback?si=xyz",
            true
        ));
    }

    #[test]
    fn test_multi_header_csp_relaxes_header_without_nonce() {
        let mut hdrs = vec![
            (
                "Content-Security-Policy".to_string(),
                "script-src 'self' 'nonce-abc123'; style-src 'self'".to_string(),
            ),
            (
                "Content-Security-Policy".to_string(),
                "script-src 'self' 'strict-dynamic'".to_string(),
            ),
        ];
        let nonce = extract_csp_nonce(&hdrs);
        assert_eq!(nonce.as_deref(), Some("abc123"));
        // Header 2 does not accept the page nonce, so a fresh one is used and added to both.
        let plan = plan_csp_injection(&hdrs);
        assert_ne!(plan.nonce, "abc123");
        apply_csp_injection_plan(&mut hdrs, &plan, true, true);
        let n = &plan.nonce;
        assert_eq!(
            hdrs[0].1,
            format!("script-src 'self' 'nonce-abc123' 'nonce-{n}'; style-src 'self' 'nonce-{n}'")
        );
        assert_eq!(
            hdrs[1].1,
            format!("script-src 'self' 'strict-dynamic' 'nonce-{n}'")
        );
        // Single header with the page nonce: reused, script-src left untouched.
        let mut one = vec![(
            "Content-Security-Policy".to_string(),
            "script-src 'self' 'nonce-abc123'; style-src 'self' 'unsafe-inline'".to_string(),
        )];
        let plan = plan_csp_injection(&one);
        assert_eq!(plan.nonce, "abc123");
        let before = one[0].1.clone();
        apply_csp_injection_plan(&mut one, &plan, true, true);
        assert_eq!(one[0].1, before);
    }

    #[test]
    fn test_gzip_html_decompression_and_injection() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use std::io::Write;

        let html = b"<!doctype html><html><head><title>Gzipped</title></head><body><div class='ad'>hi</div></body></html>";
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(html).unwrap();
        let gz_bytes = enc.finish().unwrap();

        // 1. Valid gzipped HTML within limit decompresses & injects cleanly
        let plain = try_decompress_gzip_bounded(&gz_bytes, MAX_COSMETIC_HTML_BYTES).unwrap();
        assert_eq!(plain.as_slice(), html);
        let injected = String::from_utf8(inject_html_payload(
            &plain,
            Some(".ad { display: none !important; }"),
            true,
            false,
            &[],
            None,
            false,
        ))
        .unwrap();
        assert!(injected.contains(
            "<style data-ihateads=\"1\">.ad { display: none !important; }</style></head>"
        ));
        assert!(injected.contains("<script data-ihateads=\"anti-adblock\">"));

        // 2. Gzip bomb / oversized cap returns None safely (never OOMs)
        assert_eq!(try_decompress_gzip_bounded(&gz_bytes, 32), None);

        // 3. Corrupt gzip returns None safely
        assert_eq!(try_decompress_gzip_bounded(b"not-gzip", 1024), None);
    }

    #[test]
    fn test_brotli_html_decompression_and_injection() {
        let html = b"<!doctype html><html><head><title>Brotli</title></head><body><div class=\"ad\">hi</div></body></html>";
        let br_bytes: &[u8] = &[
            0x1b, 0x62, 0x00, 0x00, 0x2c, 0x0e, 0xec, 0x58, 0x0b, 0x78, 0xa2, 0xcb, 0xb9, 0xc2,
            0xf1, 0x7d, 0xcd, 0x13, 0x46, 0x46, 0xa7, 0x7d, 0x44, 0xd2, 0xd8, 0xf6, 0x0b, 0xda,
            0x9b, 0x9c, 0xe2, 0x11, 0xaa, 0xb2, 0x34, 0xc7, 0x38, 0x01, 0x5a, 0x70, 0x81, 0xed,
            0xb6, 0x37, 0xda, 0x63, 0x6c, 0xea, 0x93, 0x48, 0x5f, 0x22, 0x00, 0x32, 0xd6, 0xf3,
            0xfe, 0x7e, 0x04, 0x5e, 0x50, 0xd2, 0xc4, 0x62, 0x90, 0x87, 0xad,
        ];

        // 1. Valid Brotli HTML within limit decompresses & injects cleanly
        let plain = try_decompress_br_bounded(br_bytes, MAX_COSMETIC_HTML_BYTES).unwrap();
        assert_eq!(plain.as_slice(), html);
        let injected = String::from_utf8(inject_html_payload(
            &plain,
            Some(".ad { display: none !important; }"),
            true,
            false,
            &[],
            None,
            false,
        ))
        .unwrap();
        assert!(injected.contains(
            "<style data-ihateads=\"1\">.ad { display: none !important; }</style></head>"
        ));
        assert!(injected.contains("<script data-ihateads=\"anti-adblock\">"));

        // 2. Brotli bomb / oversized cap returns None safely
        assert_eq!(try_decompress_br_bounded(br_bytes, 32), None);

        // 3. Corrupt Brotli returns None safely
        assert_eq!(try_decompress_br_bounded(b"not-brotli", 1024), None);
    }

    #[test]
    fn test_direct_passthrough_sni_media_banking_and_custom() {
        let custom = vec!["mybank.example".to_string(), "*.corp.internal.".to_string()];

        // Media / Download / Upload CDNs
        assert!(is_direct_passthrough_sni(
            "rr3---sn-4g5e6nsz.googlevideo.com",
            &custom
        ));
        assert!(is_direct_passthrough_sni(
            "objects.githubusercontent.com",
            &custom
        ));
        assert!(is_direct_passthrough_sni("dl.google.com", &custom));

        // TLS ECH outer SNIs
        assert!(is_direct_passthrough_sni("cloudflare-ech.com", &custom));
        assert!(is_direct_passthrough_sni("ech.cloudflare.com", &custom));
        assert!(is_direct_passthrough_sni("public.tls-ech.dev", &custom));

        // Banking / Payments / Gov
        assert!(is_direct_passthrough_sni("api-m.paypal.com", &custom));
        assert!(is_direct_passthrough_sni("checkout.stripe.com", &custom));
        assert!(is_direct_passthrough_sni("WWW.HBL.COM.", &custom));
        assert!(is_direct_passthrough_sni("login.gov.uk", &custom));
        assert!(is_direct_passthrough_sni("api.gcash.com", &custom));
        assert!(is_direct_passthrough_sni("mgs-gw.paas.mynt.xyz", &custom));
        assert!(is_direct_passthrough_sni(
            "iclientgw-sea.alipay.com",
            &custom
        ));
        assert!(!is_direct_passthrough_sni("notgcash.com", &custom));

        // Custom user skip domains
        assert!(is_direct_passthrough_sni("mybank.example", &custom));
        assert!(is_direct_passthrough_sni("app.mybank.example", &custom));
        assert!(is_direct_passthrough_sni("sso.corp.internal", &custom));

        // Reddit JA4 passthrough
        assert!(is_direct_passthrough_sni("www.reddit.com", &custom));
        assert!(is_direct_passthrough_sni("sh.reddit.com", &custom));
        assert!(is_direct_passthrough_sni("old.reddit.com", &custom));
        assert!(is_direct_passthrough_sni("redd.it", &custom));
        assert!(is_direct_passthrough_sni("www.redditstatic.com", &custom));
        assert!(is_direct_passthrough_sni(
            "external-preview.redd.it",
            &custom
        ));
        assert!(is_direct_passthrough_sni("www.redditmedia.com", &custom));

        // Non-matching / lookalike domains still get MITM
        assert!(!is_direct_passthrough_sni("www.google.com", &custom));
        assert!(!is_direct_passthrough_sni("translate.google.com", &custom));
        assert!(!is_direct_passthrough_sni("evil-paypal.com", &custom));
        assert!(!is_direct_passthrough_sni("example.com", &custom));
    }

    #[test]
    fn test_match_sni_spoof_domain_and_uid() {
        let rules = vec![
            SniSpoofRule {
                domain: "disabled.com".to_string(),
                spoof_sni: "cloudflare.com".to_string(),
                enabled: false,
                uids: vec![],
            },
            SniSpoofRule {
                domain: "x.com".to_string(),
                spoof_sni: "cloudflare.com".to_string(),
                enabled: true,
                uids: vec![10123],
            },
            SniSpoofRule {
                domain: "*.blocked.org".to_string(),
                spoof_sni: "cdn.example.net".to_string(),
                enabled: true,
                uids: vec![],
            },
        ];

        // Disabled rule never matches
        assert_eq!(match_sni_spoof("disabled.com", Some(10123), &rules), None);

        // UID-scoped rule matches exact & subdomain only for matching UID
        assert_eq!(
            match_sni_spoof("api.x.com", Some(10123), &rules),
            Some("cloudflare.com".to_string())
        );
        assert_eq!(match_sni_spoof("api.x.com", Some(10999), &rules), None);
        assert_eq!(match_sni_spoof("api.x.com", None, &rules), None);
        assert_eq!(match_sni_spoof("notx.com", Some(10123), &rules), None);

        // Global rule (empty uids) matches any UID or None
        assert_eq!(
            match_sni_spoof("sub.blocked.org.", None, &rules),
            Some("cdn.example.net".to_string())
        );
        assert_eq!(
            match_sni_spoof("blocked.org", Some(10999), &rules),
            Some("cdn.example.net".to_string())
        );
    }

    #[test]
    fn test_match_sni_proxy_youtube_app_and_domains() {
        let yt_uid = 10207u32;
        let chrome_uid = 10155u32;
        let rules = vec![
            SniProxyRule {
                name: "Disabled".to_string(),
                target_ip: "1.2.3.4".to_string(),
                target_port: 443,
                domains: vec!["youtube.com".to_string()],
                uids: vec![yt_uid],
                enabled: false,
            },
            SniProxyRule {
                name: "YouTube SNI Proxy".to_string(),
                target_ip: "91.239.7.227".to_string(),
                target_port: 443,
                domains: vec![
                    "youtubei.googleapis.com".to_string(),
                    "googlevideo.com".to_string(),
                    "youtube.com".to_string(),
                ],
                uids: vec![yt_uid],
                enabled: true,
            },
            SniProxyRule {
                name: "Catch-all App Proxy".to_string(),
                target_ip: "10.0.0.5".to_string(),
                target_port: 8443,
                domains: vec![],
                uids: vec![10333],
                enabled: true,
            },
        ];

        // YouTube app matching YouTube/googlevideo domains routes to 91.239.7.227:443
        assert_eq!(
            match_sni_proxy(
                Some("rr3---sn-4g5e6nsz.googlevideo.com"),
                Some(yt_uid),
                &rules
            ),
            Some("91.239.7.227:443".parse().unwrap())
        );
        assert_eq!(
            match_sni_proxy(Some("youtubei.googleapis.com."), Some(yt_uid), &rules),
            Some("91.239.7.227:443".parse().unwrap())
        );

        // Non-matching domain for YouTube app does not match YouTube rule
        assert_eq!(
            match_sni_proxy(Some("accounts.google.com"), Some(yt_uid), &rules),
            None
        );

        // Other app (Chrome) does not match YouTube-UID-scoped rule
        assert_eq!(
            match_sni_proxy(Some("www.youtube.com"), Some(chrome_uid), &rules),
            None
        );

        // Empty domains matches any SNI (even None) for the scoped UID
        assert_eq!(
            match_sni_proxy(None, Some(10333), &rules),
            Some("10.0.0.5:8443".parse().unwrap())
        );
    }

    #[test]
    fn test_adblock_test_domains_bypass_anti_adblock_spoof() {
        assert!(is_adblock_test_domain("adblock.turtlecute.org"));
        assert!(is_adblock_test_domain("ADBLOCK.TURTLECUTE.ORG."));
        assert!(is_adblock_test_domain("d3ward.github.io"));
        assert!(is_adblock_test_domain("www.adblock-tester.com"));
        assert!(is_adblock_test_domain("canyoublockit.com"));
        assert!(is_adblock_test_domain("test.adminforge.de"));
        assert!(is_adblock_test_domain("adblock.check.adguard.com"));
        assert!(is_adblock_test_domain("checkadblock.ru"));
        assert!(is_adblock_test_domain("adblock.dev"));

        assert!(!is_adblock_test_domain("forbes.com"));
        assert!(!is_adblock_test_domain("evil-turtlecute.org"));
        assert!(!is_adblock_test_domain(""));

        assert_eq!(
            extract_referer_host("https://adblock.turtlecute.org/index.html"),
            "adblock.turtlecute.org"
        );
        assert!(is_adblock_test_domain(extract_referer_host(
            "https://d3ward.github.io/toolz/adblock.html"
        )));
    }

    #[test]
    fn test_anti_adblock_loader_domains_and_html_load_stub() {
        assert!(is_anti_adblock_loader_domain("html-load.com"));
        assert!(is_anti_adblock_loader_domain("cdn.html-load.com."));
        assert!(is_anti_adblock_loader_domain("ad-shield.io"));
        assert!(is_anti_adblock_loader_domain("btloader.com"));
        assert!(is_anti_adblock_loader_domain("error-report.com"));
        assert!(is_anti_adblock_loader_domain("getadmiral.com"));
        assert!(!is_anti_adblock_loader_domain("www.techradar.com"));

        // Static <script src="https://html-load.com/themeBundle/3vkz-J.js"> gets 200 OK JS stub
        let stub = String::from_utf8(build_blocked_response("/themeBundle/3vkz-J.js", None, true))
            .unwrap();
        assert!(stub.starts_with("HTTP/1.1 200 OK"));
        assert!(stub.contains("application/javascript"));
        assert!(stub.contains("window.canRunAds=true"));
        assert!(!stub.to_ascii_lowercase().contains("ihateads"));
        // The page-side fakes of the anti-adblock scriptlet carry no name either.
        assert!(!ANTI_ADBLOCK_SCRIPTLET.contains("/* ihateads */"));
    }

    #[test]
    fn test_strip_ad_shield_script_tag_with_onload_onerror() {
        let html = concat!(
            "<html><head>",
            "<script src=\"/app.js\"></script>",
            "<script async=\"\" id=\"DUrYulQrRTJOTA\" data-sdk=\"l/1.2.22\" ",
            "data-cfasync=\"false\" nowprocket=\"\" ",
            "src=\"https://html-load.com/themeBundle/3vkz-J.js\" charset=\"UTF-8\" ",
            "onload=\"(()=>{if(1>0)alert('adblock')})()\" ",
            "onerror=\"document.body.innerHTML='blocked'\"></script>",
            "<script>console.log('keep me');</script>",
            "</head><body><p>Article</p></body></html>"
        );

        let stripped =
            String::from_utf8(strip_anti_adblock_loader_scripts(html.as_bytes())).unwrap();
        assert!(!stripped.contains("html-load.com"));
        assert!(!stripped.contains("data-sdk=\"l/1.2.22\""));
        assert!(!stripped.contains("onload="));
        assert!(!stripped.contains("onerror="));
        assert!(stripped.contains("<script src=\"/app.js\"></script>"));
        assert!(stripped.contains("<script>console.log('keep me');</script>"));
        assert!(stripped.contains("<p>Article</p>"));

        // Also verified end-to-end inside inject_html_payload when anti_adblock == true
        let injected = String::from_utf8(inject_html_payload(
            html.as_bytes(),
            None,
            true,
            false,
            &[],
            None,
            false,
        ))
        .unwrap();
        assert!(!injected.contains("html-load.com"));
        assert!(!injected.contains("DUrYulQrRTJOTA"));
        assert!(injected.contains("<script src=\"/app.js\"></script>"));

        let inline_adshield = concat!(
            "<html><head>",
            "<script data-cfasync=\"false\" nowprocket=\"\">((e,t,r)=>{r.alert('adblock')})()</script>",
            "<script>console.log('keep inline');</script>",
            "</head><body>ok</body></html>"
        );
        let stripped_inline = String::from_utf8(strip_anti_adblock_loader_scripts(
            inline_adshield.as_bytes(),
        ))
        .unwrap();
        assert!(!stripped_inline.contains("nowprocket"));
        assert!(!stripped_inline.contains("r.alert('adblock')"));
        assert!(stripped_inline.contains("<script>console.log('keep inline');</script>"));
    }

    #[test]
    fn test_strip_cmp_loader_scripts_and_privacy_mgmt_stub() {
        let html = concat!(
            "<html><head>",
            "<script src=\"https://cdn.privacy-mgmt.com/unified/wrapperMessagingWithoutDetection.js\"></script>",
            "<script src=\"https://cdn.cookielaw.org/scripttemplates/otSDKStub.js\"></script>",
            "<script src=\"https://consent.cookiebot.com/uc.js\"></script>",
            "<script src=\"/main.js\"></script>",
            "</head><body>ok</body></html>"
        );
        let stripped =
            String::from_utf8(strip_anti_adblock_loader_scripts(html.as_bytes())).unwrap();
        assert!(!stripped.contains("cdn.privacy-mgmt.com"));
        assert!(!stripped.contains("cdn.cookielaw.org"));
        assert!(!stripped.contains("consent.cookiebot.com"));
        assert!(stripped.contains("<script src=\"/main.js\"></script>"));
        assert!(is_anti_adblock_loader_domain("cdn.privacy-mgmt.com"));
        assert!(ANTI_ADBLOCK_SCRIPTLET.contains("window.__tcfapi"));
    }

    #[test]
    fn test_captcha_passthrough_and_cloudflare_challenge_untouched() {
        let custom: Vec<String> = vec![];
        for host in [
            "challenges.cloudflare.com",
            "turnstile.cloudflare.com",
            "hcaptcha.com",
            "js.hcaptcha.com",
            "assets.hcaptcha.com",
            "newassets.hcaptcha.com",
            "imgs.hcaptcha.com",
            "recaptcha.net",
            "www.recaptcha.net",
            "arkoselabs.com",
            "funcaptcha.com",
        ] {
            assert!(
                is_direct_passthrough_sni(host, &custom),
                "expected {} to passthrough",
                host
            );
        }

        assert!(is_cloudflare_challenge_target(
            "/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"
        ));
        assert!(is_cloudflare_challenge_target("/cdn-cgi/bm/cv/669835187"));
        assert!(!is_cloudflare_challenge_target("/articles/news"));

        let cf_html = b"<html><head><script>window.__cf_chl_opt={};</script></head><body><div class=\"cf-turnstile\"></div><script src=\"/cdn-cgi/challenge-platform/scripts/jsd/main.js\"></script></body></html>";
        assert!(is_cloudflare_challenge_html(cf_html));
        let out = inject_html_payload(
            cf_html,
            Some(".ad{display:none}"),
            true,
            true,
            &[],
            None,
            true,
        );
        assert_eq!(out, cf_html);

        // Passive Cloudflare JS-detection beacon on normal 200 OK pages (e.g. GreasyFork)
        // must NOT be treated as a challenge interstitial.
        let passive_jsd_html = b"<html><head><title>GreasyFork</title></head><body><script src=\"/cdn-cgi/challenge-platform/scripts/jsd/main.js\"></script></body></html>";
        assert!(!is_cloudflare_challenge_html(passive_jsd_html));
    }

    #[test]
    fn test_scriptlet_guards_preserve_google_search_terms_and_captcha() {
        assert!(ANTI_ADBLOCK_SCRIPTLET.contains("isGoogleSearch"));
        assert!(ANTI_ADBLOCK_SCRIPTLET.contains("safeTxtRe"));
        assert!(ANTI_ADBLOCK_SCRIPTLET.contains("terms\\s+and\\s+conditions"));
        assert!(ANTI_ADBLOCK_SCRIPTLET.contains("cf-turnstile"));
        assert!(ANTI_ADBLOCK_SCRIPTLET.contains("textarea"));
        assert!(!ANTI_ADBLOCK_SCRIPTLET.contains("zi>=9999"));

        assert!(crate::config::default_userscripts().is_empty());
    }

    #[test]
    fn test_anti_adblock_disabled_skips_custom_logic_and_keeps_cosmetic_and_userscripts() {
        let html = b"<html><head><script src=\"https://cdn.html-load.com/loader.js\"></script></head><body>hi</body></html>";
        let adguard_script = crate::config::UserScript {
            id: "adguard-extra".to_string(),
            name: "AdGuard Extra".to_string(),
            enabled: true,
            domains: vec!["*".to_string()],
            code: "window.__adguard_extra=true;".to_string(),
            ..Default::default()
        };
        let out = String::from_utf8(inject_html_payload(
            html,
            Some(".adsbox, .cookie-banner { display: none !important; }"),
            false,
            false,
            &[&adguard_script],
            None,
            false,
        ))
        .unwrap();

        // Custom anti-adblock scriptlet & loader stripper must NOT run when anti_adblock == false
        assert!(!out.contains("data-ihateads=\"anti-adblock\""));
        assert!(out.contains("https://cdn.html-load.com/loader.js"));
        // Cosmetic CSS (including .adsbox) must NOT be stripped when anti_adblock == false
        assert!(out.contains("<style data-ihateads=\"1\">.adsbox, .cookie-banner { display: none !important; }</style>"));
        // Official AdGuard UserScript must still be injected cleanly
        assert!(out.contains("window.__adguard_extra=true;"));

        // Blocked response returns 204 No Content instead of 200 OK bait stub
        let blocked = String::from_utf8(build_blocked_response(
            "/ads.js",
            Some("application/javascript"),
            false,
        ))
        .unwrap();
        assert!(blocked.starts_with("HTTP/1.1 204 No Content"));
    }

    #[test]
    fn test_auto_passthrough_on_bot_mitigation_challenge() {
        assert!(is_bot_mitigation_challenge_response(
            429,
            &[("X-Vercel-Mitigated".to_string(), "challenge".to_string())]
        ));
        assert!(!is_bot_mitigation_challenge_response(
            403,
            &[("cf-mitigated".to_string(), "challenge".to_string())]
        ));
        assert!(!is_bot_mitigation_challenge_response(
            200,
            &[("X-Vercel-Mitigated".to_string(), "challenge".to_string())]
        ));
        assert!(!is_bot_mitigation_challenge_response(
            429,
            &[("Server".to_string(), "Vercel".to_string())]
        ));

        mark_auto_passthrough_host("VentureBeat.COM.");
        assert!(is_auto_passthrough_host("venturebeat.com"));
        assert!(!is_auto_passthrough_host("unrelated.example"));

        for i in 0..260 {
            mark_auto_passthrough_host(&format!("test-cap-{}.example", i));
        }
        assert!(auto_passthrough_cache().lock().unwrap().len() <= AUTO_PASSTHROUGH_CAP);
    }

    #[test]
    fn test_third_party_https_detection_and_filter_integration() {
        assert!(compute_is_third_party(
            "web.cmp.usercentrics.eu",
            Some("www.nyteknik.se"),
            Some("cross-site"),
        ));
        assert!(!compute_is_third_party(
            "web.cmp.usercentrics.eu",
            Some("app.usercentrics.eu"),
            Some("same-site"),
        ));
        assert!(!compute_is_third_party(
            "www.nyteknik.se",
            None,
            Some("none"),
        ));
        // Fallback when Sec-Fetch-Site is absent
        assert!(compute_is_third_party(
            "web.cmp.usercentrics.eu",
            Some("www.nyteknik.se"),
            None,
        ));
        assert!(!compute_is_third_party(
            "static.nyteknik.se",
            Some("www.nyteknik.se"),
            None,
        ));
        assert!(!compute_is_third_party(
            "cdn.example.co.uk",
            Some("www.example.co.uk"),
            None,
        ));
        assert!(!compute_is_third_party(
            "web.cmp.usercentrics.eu",
            None,
            None
        ));

        assert_eq!(extract_origin_host("null"), None);
        assert_eq!(
            extract_origin_host("https://www.nyteknik.se:443"),
            Some("www.nyteknik.se")
        );
    }

    #[test]
    fn test_strip_blocked_external_scripts_blocks_cached_third_party_cmp() {
        let mut cfg = crate::config::Config::default();
        cfg.filter_lists.clear();
        cfg.custom_block = vec!["usercentrics.eu".to_string()];
        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);

        let html = concat!(
            "<html><head>",
            "<script data-ihateads=\"privacy-shield\">window.__ps=1;</script>",
            "<script src=\"https://web.cmp.usercentrics.eu/tcf/stub.js\"></script>",
            "<script src=\"https://web.cmp.usercentrics.eu/ui/loader.js\"></script>",
            "<script src=\"https://privacy-proxy.usercentrics.eu/latest/uc-block.bundle.js\"></script>",
            "<script data-src=\"https://web.cmp.usercentrics.eu/ignored.js\" src=\"/view-resources/app.js\"></script>",
            "</head><body>ok</body></html>"
        );
        let stripped = String::from_utf8(strip_blocked_external_scripts(
            html.as_bytes(),
            "www.nyteknik.se",
            &filter,
        ))
        .unwrap();
        assert!(!stripped.contains("tcf/stub.js"));
        assert!(!stripped.contains("ui/loader.js"));
        assert!(!stripped.contains("uc-block.bundle.js"));
        assert!(stripped.contains("/view-resources/app.js"));
        assert!(stripped.contains("data-ihateads=\"privacy-shield\""));
    }
    #[test]
    fn v147_cookie_reject_scriptlet_injected_with_nonce() {
        let js = include_str!("cookie_reject.js");
        assert!(js.contains("__ihaCookie"));
        assert!(
            !js.contains("</script"),
            "scriptlet must not close its own tag"
        );
        let filter = FilterEngine::new();
        let html = b"<html><head><title>x</title></head><body>ok</body></html>";
        let mk = |on: bool| HtmlPipelineInput {
            raw_body: html.to_vec(),
            is_br: false,
            is_gzip: false,
            is_uncompressed: true,
            decode_limit: MAX_INJECT_HTML_BYTES,
            domain: "news.example.com".to_string(),
            filter: filter.clone(),
            strip_scripts: true,
            collapse: false,
            cookie_reject: on,
            clean_links: false,
            desktop: false,
            css: None,
            anti_adblock: false,
            privacy_shield: false,
            element_picker: false,
            userscripts: Vec::new(),
            csp_nonce: Some("ck1".to_string()),
            meta_csp_scripts: true,
            meta_csp_styles: false,
            web: None,
            web_styles: false,
        };
        let on = match run_html_pipeline(mk(true)) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected"),
        };
        assert!(on.contains("<script nonce=\"ck1\" data-ihateads=\"cookie-reject\">"));
        assert_eq!(on.matches("data-ihateads=\"cookie-reject\"").count(), 1);
        assert!(on.find("cookie-reject").unwrap() < on.find("<title>").unwrap());
        let off = match run_html_pipeline(mk(false)) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected"),
        };
        assert!(!off.contains("cookie-reject"));
    }

    #[test]
    fn v147_clean_links_list_matches_rust_and_injects() {
        let js = include_str!("clean_links.js");
        assert!(!js.contains("</script"));
        let start = js.find("var P=[").expect("param list") + "var P=[".len();
        let end = start + js[start..].find("];").unwrap();
        let mut js_params: Vec<String> = js[start..end]
            .split(',')
            .map(|s| s.trim().trim_matches('\'').to_string())
            .collect();
        let mut rs_params: Vec<String> = TRACKING_PARAMS.iter().map(|s| s.to_string()).collect();
        js_params.sort();
        rs_params.sort();
        assert_eq!(
            js_params, rs_params,
            "src/clean_links.js and TRACKING_PARAMS must list the same params"
        );
        assert_eq!(
            strip_tracking_params_from_target("/p/abc/?igsh=MWQ1&x=1"),
            "/p/abc/?x=1"
        );
        let filter = FilterEngine::new();
        let out = match run_html_pipeline(HtmlPipelineInput {
            raw_body: b"<html><head></head><body>ok</body></html>".to_vec(),
            is_br: false,
            is_gzip: false,
            is_uncompressed: true,
            decode_limit: MAX_INJECT_HTML_BYTES,
            domain: "news.example.com".to_string(),
            filter,
            strip_scripts: true,
            collapse: false,
            cookie_reject: false,
            clean_links: true,
            desktop: false,
            css: None,
            anti_adblock: false,
            privacy_shield: false,
            element_picker: false,
            userscripts: Vec::new(),
            csp_nonce: Some("cl1".to_string()),
            meta_csp_scripts: true,
            meta_csp_styles: false,
            web: None,
            web_styles: false,
        }) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected"),
        };
        assert!(out.contains("<script nonce=\"cl1\" data-ihateads=\"clean-links\">"));
    }

    #[test]
    fn test_scroll_unlock_injected_with_css_and_nonce() {
        let html = b"<html><head><title>x</title></head><body><p>hi</p></body></html>";
        let out = inject_html_payload(
            html,
            Some(".promo{display:none!important}"),
            false,
            false,
            &[],
            Some("abc123"),
            false,
        );
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("<script nonce=\"abc123\" data-ihateads=\"scroll-unlock\">"));
        assert!(s.find("scroll-unlock").unwrap() < s.find("</head>").unwrap());
        let plain = inject_html_payload(html, None, false, false, &[], None, false);
        assert!(!String::from_utf8(plain).unwrap().contains("scroll-unlock"));
    }

    #[test]
    fn test_parse_host_header_ipv6_and_ports() {
        assert_eq!(
            parse_host_header("[2001:db8::1]:8443"),
            ("[2001:db8::1]".to_string(), Some(8443))
        );
        assert_eq!(parse_host_header("[::1]"), ("[::1]".to_string(), None));
        assert_eq!(
            parse_host_header("Example.COM:8080"),
            ("example.com".to_string(), Some(8080))
        );
        assert_eq!(
            parse_host_header("example.com"),
            ("example.com".to_string(), None)
        );
        let raw = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n";
        assert_eq!(
            extract_host_from_raw_http(raw).as_deref(),
            Some("[2001:db8::1]:8080")
        );
    }

    #[test]
    fn v131_yt_fast_start_only_on_mobile_youtube() {
        assert!(yt_fast_start_applies("m.youtube.com"));
        assert!(yt_fast_start_applies("M.YouTube.com."));
        assert!(!yt_fast_start_applies("www.youtube.com"));
        assert!(!yt_fast_start_applies("music.youtube.com"));
        assert!(!yt_fast_start_applies("m.youtube.com.evil.example"));
        assert!(YT_FAST_START_SCRIPTLET.starts_with("<script data-ihateads=\"yt-fast-start\">"));
        assert!(YT_FAST_START_SCRIPTLET.ends_with("</script>"));
        assert_eq!(YT_FAST_START_SCRIPTLET.matches("</script").count(), 1);
        let html = b"<html><head><title>x</title></head><body></body></html>";
        let out = String::from_utf8(inject_head_scriptlet_checked(
            html,
            YT_FAST_START_SCRIPTLET,
            Some("n0nce"),
        ))
        .unwrap();
        assert!(
            out.starts_with("<html><head><script nonce=\"n0nce\" data-ihateads=\"yt-fast-start\">"),
            "{}",
            &out[..80]
        );
    }

    #[test]
    fn test_youtube_domain_exempts_anti_adblock_and_gets_no_own_player_script() {
        assert!(is_youtube_domain("m.youtube.com"));
        assert!(is_youtube_domain("www.youtube.com"));
        assert!(is_youtube_domain("youtube.com"));
        assert!(is_youtube_domain("youtube-nocookie.com"));
        assert!(is_youtube_domain("youtu.be"));
        assert!(!is_youtube_domain("notyoutube.com"));

        let filter = FilterEngine::new();
        let html = b"<html><head><title>YT</title></head><body>ok</body></html>";

        // YouTube: no own player script (the web filters handle it); anti-adblock and scroll-unlock NOT injected
        let yt_out = match run_html_pipeline(HtmlPipelineInput {
            raw_body: html.to_vec(),
            is_br: false,
            is_gzip: false,
            is_uncompressed: true,
            decode_limit: MAX_INJECT_HTML_BYTES,
            domain: "m.youtube.com".to_string(),
            filter: filter.clone(),
            strip_scripts: true,
            collapse: false,
            cookie_reject: false,
            clean_links: false,
            desktop: false,
            css: Some(".ad-banner { display: none; }".into()),
            anti_adblock: false,
            privacy_shield: false,
            element_picker: false,
            userscripts: Vec::new(),
            csp_nonce: Some("yt123".to_string()),
            meta_csp_scripts: true,
            meta_csp_styles: true,
            web: None,
            web_styles: false,
        }) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected output for m.youtube.com"),
        };
        assert!(!yt_out.contains("yt-ad-prune"));
        assert!(yt_out.contains("data-ihateads=\"1\">.ad-banner { display: none; }</style>"));
        assert!(!yt_out.contains("data-ihateads=\"anti-adblock\""));
        assert!(!yt_out.contains("data-ihateads=\"scroll-unlock\""));
        assert!(!yt_out.contains("data-ihateads=\"collapse-ads\""));

        // Non-YouTube: anti-adblock injected
        let other_out = match run_html_pipeline(HtmlPipelineInput {
            raw_body: html.to_vec(),
            is_br: false,
            is_gzip: false,
            is_uncompressed: true,
            decode_limit: MAX_INJECT_HTML_BYTES,
            domain: "forbes.com".to_string(),
            filter,
            strip_scripts: true,
            collapse: false,
            cookie_reject: false,
            clean_links: false,
            desktop: false,
            css: None,
            anti_adblock: true,
            privacy_shield: false,
            element_picker: false,
            userscripts: Vec::new(),
            csp_nonce: None,
            meta_csp_scripts: true,
            meta_csp_styles: false,
            web: None,
            web_styles: false,
        }) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected output for forbes.com"),
        };
        assert!(other_out.contains("data-ihateads=\"anti-adblock\""));
        assert!(!other_out.contains("data-ihateads=\"yt-ad-prune\""));
    }

    #[test]
    fn test_userscript_store_domain_installer_and_url_validation() {
        assert!(is_userscript_store_domain("greasyfork.org"));
        assert!(is_userscript_store_domain("update.greasyfork.org"));
        assert!(is_userscript_store_domain("sleazyfork.org"));
        assert!(is_userscript_store_domain("openuserjs.org"));
        assert!(is_userscript_store_domain("scriptcat.org"));
        assert!(is_userscript_store_domain("github.com"));
        assert!(is_userscript_store_domain("gist.github.com"));
        assert!(!is_userscript_store_domain("example.com"));
        assert!(!is_userscript_store_domain("notgreasyfork.org"));

        assert!(validate_userscript_install_url(
            "https://update.greasyfork.org/scripts/431691/Bypass%20All%20Shortlinks.user.js"
        )
        .is_ok());
        assert!(validate_userscript_install_url(
            "https://example.org/custom/my-script.user.js?v=1"
        )
        .is_ok());
        assert!(validate_userscript_install_url(
            "https://raw.githubusercontent.com/user/repo/main/script.js"
        )
        .is_ok());
        assert!(
            validate_userscript_install_url("http://greasyfork.org/scripts/1/test.user.js")
                .is_err()
        );
        assert!(validate_userscript_install_url("https://evil.example.com/payload.js").is_err());
        assert!(validate_userscript_install_url(
            "https://greasyfork.org/scripts/1/bad space.user.js"
        )
        .is_err());
        let too_long = format!("https://greasyfork.org/{}.user.js", "a".repeat(1020));
        assert!(validate_userscript_install_url(&too_long).is_err());

        let filter = FilterEngine::new();
        let html = b"<html><head><title>Store</title></head><body>ok</body></html>";

        let gf_out = match run_html_pipeline(HtmlPipelineInput {
            raw_body: html.to_vec(),
            is_br: false,
            is_gzip: false,
            is_uncompressed: true,
            decode_limit: MAX_INJECT_HTML_BYTES,
            domain: "greasyfork.org".to_string(),
            filter: filter.clone(),
            strip_scripts: true,
            collapse: false,
            cookie_reject: false,
            clean_links: false,
            desktop: false,
            css: None,
            anti_adblock: false,
            privacy_shield: false,
            element_picker: false,
            userscripts: Vec::new(),
            csp_nonce: Some("gf123".to_string()),
            meta_csp_scripts: true,
            meta_csp_styles: false,
            web: None,
            web_styles: false,
        }) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected output for greasyfork.org"),
        };
        assert!(gf_out.contains("nonce=\"gf123\" data-ihateads=\"us-installer\""));

        let ex_out = match run_html_pipeline(HtmlPipelineInput {
            raw_body: html.to_vec(),
            is_br: false,
            is_gzip: false,
            is_uncompressed: true,
            decode_limit: MAX_INJECT_HTML_BYTES,
            domain: "example.com".to_string(),
            filter,
            strip_scripts: true,
            collapse: false,
            cookie_reject: false,
            clean_links: false,
            desktop: false,
            css: None,
            anti_adblock: true,
            privacy_shield: false,
            element_picker: false,
            userscripts: Vec::new(),
            csp_nonce: None,
            meta_csp_scripts: true,
            meta_csp_styles: false,
            web: None,
            web_styles: false,
        }) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected output for example.com"),
        };
        assert!(!ex_out.contains("data-ihateads=\"us-installer\""));
    }

    #[test]
    fn test_reddit_domain_and_challenge_response_headers() {
        assert!(is_reddit_domain("reddit.com"));
        assert!(is_reddit_domain("www.reddit.com"));
        assert!(is_reddit_domain("old.reddit.com"));
        assert!(is_reddit_domain("sh.reddit.com"));
        assert!(is_reddit_domain("m.reddit.com"));
        assert!(!is_reddit_domain("notreddit.com"));
        assert!(!is_reddit_domain("example.com"));

        assert!(is_challenge_response_headers(&[(
            "server-timing".to_string(),
            "reddit-ct;desc=\"dn=FT,p=BMA,cs=HIT\"".to_string(),
        )]));
        assert!(is_challenge_response_headers(&[
            (
                "Content-Security-Policy".to_string(),
                "default-src 'none'; script-src 'nonce-abc';".to_string(),
            ),
            ("Retry-After".to_string(), "0".to_string()),
        ]));
        assert!(!is_challenge_response_headers(&[(
            "Content-Security-Policy".to_string(),
            "default-src 'none';".to_string(),
        )]));
        assert!(!is_challenge_response_headers(&[(
            "server-timing".to_string(),
            "cdn-cache;desc=HIT".to_string(),
        )]));

        let filter = FilterEngine::new();
        let html = b"<html><head><title>Reddit</title></head><body>ok</body></html>";
        let reddit_out = match run_html_pipeline(HtmlPipelineInput {
            raw_body: html.to_vec(),
            is_br: false,
            is_gzip: false,
            is_uncompressed: true,
            decode_limit: MAX_INJECT_HTML_BYTES,
            domain: "www.reddit.com".to_string(),
            filter,
            strip_scripts: true,
            collapse: false,
            cookie_reject: false,
            clean_links: false,
            desktop: false,
            css: Some(".promotedlink { display: none; }".into()),
            anti_adblock: false,
            privacy_shield: true,
            element_picker: false,
            userscripts: Vec::new(),
            csp_nonce: Some("rd123".to_string()),
            meta_csp_scripts: true,
            meta_csp_styles: true,
            web: None,
            web_styles: false,
        }) {
            HtmlPipelineOutput::Injected(b) => String::from_utf8(b).unwrap(),
            _ => panic!("expected Injected output for www.reddit.com"),
        };
        assert!(reddit_out.contains("data-ihateads=\"1\">.promotedlink { display: none; }</style>"));
        assert!(reddit_out.contains("data-ihateads=\"privacy-shield\""));
        assert!(!reddit_out.contains("data-ihateads=\"anti-adblock\""));
        assert!(!reddit_out.contains("data-ihateads=\"collapse-ads\""));
        assert!(!reddit_out.contains("data-ihateads=\"scroll-unlock\""));
    }
    #[test]
    fn userscript_install_page_only_for_store_user_js() {
        let p = build_userscript_install_page(
            "update.greasyfork.org",
            "/scripts/1/Free%20All%20%3Cx%3E.user.js",
        )
        .unwrap();
        assert!(p.contains("Free All &lt;x&gt;"));
        assert!(p.contains("class=\"install-link\" href=\"https://update.greasyfork.org/scripts/1/Free%20All%20%3Cx%3E.user.js\""));
        assert!(p.contains("?ihateads=raw"));
        assert!(p.contains("data-ihateads=\"us-installer\""));
        assert!(build_userscript_install_page(
            "update.greasyfork.org",
            "/scripts/1/a.user.js?ihateads=raw"
        )
        .is_none());
        assert!(
            build_userscript_install_page("update.greasyfork.org", "/scripts/1/a.js").is_none()
        );
        assert!(build_userscript_install_page("example.com", "/a.user.js").is_none());
        assert!(
            build_userscript_install_page("raw.githubusercontent.com", "/a/b/a.user.js").is_none()
        );
        let q =
            build_userscript_install_page("openuserjs.org", "/install/u/a.user.js?x=1").unwrap();
        assert!(q.contains("?x=1&amp;ihateads=raw"));
    }
}

#[cfg(test)]
#[path = "net_mitm_bench.rs"]
mod net_mitm_bench;

#[cfg(test)]
#[path = "https_audit_tests.rs"]
mod https_audit_tests;

#[cfg(test)]
#[path = "https_review_fix_tests.rs"]
mod https_review_fix_tests;

#[cfg(test)]
mod stream_flush_tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    /// Records bytes written and, at every flush, how many bytes were out by then.
    #[derive(Clone, Default)]
    struct Probe(Arc<Mutex<(Vec<u8>, Vec<usize>)>>);

    impl AsyncWrite for Probe {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.0.lock().unwrap().0.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let mut g = self.0.lock().unwrap();
            let n = g.0.len();
            g.1.push(n);
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn fixed_body_is_flushed_before_waiting_not_per_read() {
        let (mut up, conn_side) = tokio::io::duplex(1 << 20);
        let mut conn = ConnBuf::new(conn_side);
        let probe = Probe::default();
        let mut out = probe.clone();
        up.write_all(&[1u8; 200_000]).await.unwrap();
        let task = tokio::spawn(async move { conn.copy_exact_to(260_000, &mut out).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        {
            // Several reads were ready at once: one flush, right before the copy had to wait,
            // and everything that arrived is out.
            let g = probe.0.lock().unwrap();
            assert_eq!(g.0.len(), 200_000);
            assert_eq!(g.1, vec![200_000]);
        }
        up.write_all(&[2u8; 60_000]).await.unwrap();
        task.await.unwrap().unwrap();
        let g = probe.0.lock().unwrap();
        assert_eq!(g.0.len(), 260_000);
        assert_eq!(*g.1.last().unwrap(), 260_000);
        assert!(g.1.len() <= 4, "{:?}", g.1);
    }

    #[tokio::test]
    async fn chunked_body_is_flushed_before_each_wait() {
        let (mut up, conn_side) = tokio::io::duplex(1 << 20);
        let mut conn = ConnBuf::new(conn_side);
        let probe = Probe::default();
        let mut out = probe.clone();
        // Two events arrive together, then the stream goes quiet (SSE-like).
        up.write_all(b"5\r\nhello\r\n5\r\nworld\r\n").await.unwrap();
        let task = tokio::spawn(async move { conn.copy_chunked_to(&mut out).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        {
            let g = probe.0.lock().unwrap();
            assert_eq!(&g.0[..], b"5\r\nhello\r\n5\r\nworld\r\n");
            assert_eq!(g.1.last().copied(), Some(g.0.len()));
        }
        up.write_all(b"1\r\n!\r\n0\r\n\r\n").await.unwrap();
        task.await.unwrap().unwrap();
        let g = probe.0.lock().unwrap();
        assert_eq!(&g.0[..], b"5\r\nhello\r\n5\r\nworld\r\n1\r\n!\r\n0\r\n\r\n");
        assert_eq!(g.1.last().copied(), Some(g.0.len()));
    }

    #[tokio::test]
    async fn close_delimited_body_is_flushed_before_waiting() {
        let (mut up, conn_side) = tokio::io::duplex(1 << 20);
        let mut conn = ConnBuf::new(conn_side);
        let probe = Probe::default();
        let mut out = probe.clone();
        up.write_all(&[7u8; 100_000]).await.unwrap();
        let task = tokio::spawn(async move { conn.copy_until_eof_to(&mut out).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(probe.0.lock().unwrap().1, vec![100_000]);
        drop(up);
        task.await.unwrap().unwrap();
        assert_eq!(probe.0.lock().unwrap().0.len(), 100_000);
    }
}

#[cfg(test)]
mod keep_alive_stub_tests {
    use super::*;

    fn split(resp: &[u8]) -> (String, Vec<u8>) {
        let end = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        (
            String::from_utf8(resp[..end].to_vec()).unwrap(),
            resp[end..].to_vec(),
        )
    }

    fn content_length(head: &str) -> usize {
        head.lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    #[test]
    fn every_stub_keeps_the_connection_with_an_exact_length() {
        let stubs = [
            build_blocked_response("/ad.js", None, true),
            build_blocked_response("/ad.css", None, true),
            build_blocked_response("/ad.gif", None, true),
            build_blocked_response("/ad", None, false),
            build_blocked_frame_response(),
        ];
        for stub in stubs {
            let (head, body) = split(&keep_alive_stub(stub, false));
            assert!(head.contains("\r\nConnection: keep-alive\r\n"), "{}", head);
            assert!(!head.contains("Connection: close"), "{}", head);
            assert_eq!(content_length(&head), body.len(), "{}", head);
        }
    }

    #[test]
    fn head_request_stub_has_no_body() {
        let stub = build_blocked_response("/ad.js", None, true);
        let (_, full_body) = split(&stub);
        let (head, body) = split(&keep_alive_stub(stub, true));
        assert!(body.is_empty());
        assert_eq!(content_length(&head), full_body.len());
        assert!(head.contains("Connection: keep-alive"));
    }
}

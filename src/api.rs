use crate::config::{module_prop_path, Config, SharedConfig};
use crate::filter::FilterEngine;
use crate::stats::{process_rss_kb, Stats};
use flate2::read::DeflateDecoder;
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

const MAX_REQUEST_BYTES: usize = 256 * 1024;
/// Request line + headers. Bodies are capped per route by `max_body_for`.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Body cap for routes that never take large payloads.
const MAX_SMALL_BODY_BYTES: usize = 16 * 1024;
/// Concurrent API connections; excess connections are dropped instead of letting a
/// local app exhaust the process fd limit shared with the DNS/HTTPS listeners.
const MAX_API_CONNECTIONS: usize = 48;
const MAX_CACHED_ICONS: usize = 256;
const UPDATE_CACHE_TTL_SECS: u64 = 1800;
/// Max cache age for the check the WebUI runs each time it is opened.
const UPDATE_OPEN_MAX_AGE_SECS: u64 = 120;

static APK_PATH_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static UID_APP_CACHE: OnceLock<Mutex<HashMap<u32, (String, String)>>> = OnceLock::new();
/// Cached app icon: image bytes + MIME type (None = the app has no usable icon).
type CachedIcon = Option<(Vec<u8>, &'static str)>;
static ICON_CACHE: OnceLock<Mutex<HashMap<String, CachedIcon>>> = OnceLock::new();
static UPDATE_CACHE: OnceLock<Mutex<Option<(Instant, String, UpdateInfo)>>> = OnceLock::new();

#[derive(Debug, Serialize)]
struct AppInfo {
    package: String,
    label: String,
    uid: u32,
    mitm: bool,
    excluded: bool,
    block_wifi: bool,
    block_mobile: bool,
    vpn_include: bool,
    gaming: bool,
    is_system: bool,
}

#[derive(Debug, Clone, Serialize)]
struct UpdateInfo {
    ok: bool,
    current_version: String,
    latest_version: String,
    update_available: bool,
    /// True when the offer is a move between channels (a canary build on the
    /// Release channel being offered the stable build), even if that build's
    /// version number is lower.
    channel_switch: bool,
    release_url: String,
    download_url: String,
    published_at: String,
    notes: String,
    /// Size GitHub reports for the ZIP asset (0 = unknown).
    #[serde(skip)]
    asset_size: u64,
    /// URL of the release's SHA256SUMS.txt asset ("" = none published).
    #[serde(skip)]
    sha256_url: String,
    /// URL of the release's SHA256SUMS.txt.sig asset ("" = none published).
    #[serde(skip)]
    sig_url: String,
}

struct ApiStream {
    inner: TcpStream,
    cors_origin: Option<String>,
}

fn allowed_cors_origin(origin: Option<&str>, api_port: u16) -> Option<String> {
    let orig = origin?.trim();
    if orig.is_empty() || orig == "*" || orig.eq_ignore_ascii_case("null") {
        return None;
    }
    let local_ip = format!("http://127.0.0.1:{}", api_port);
    let local_host = format!("http://localhost:{}", api_port);
    if orig == local_ip
        || orig == local_host
        || orig == "https://mui.kernelsu.org"
        || orig == "http://mui.kernelsu.org"
    {
        Some(orig.to_string())
    } else {
        None
    }
}

/// Issue #28: the WebUI port is only open while the WebUI is used. The WebUI (through the
/// root manager's bridge), the Action button and the install script wake it with a datagram
/// on this root-only socket (`ihateadsd --wake-api`); it closes again after
/// `webui_idle_minutes` without a request (0 = always open).
pub fn api_wake_socket_path() -> std::path::PathBuf {
    crate::config::data_dir().join("api.wake")
}

/// `/data/adb/ihateads/webui_open_access` (the same opt-out as the port gate) keeps the
/// port open all the time, as before v1.0.135.
fn api_always_open_flag() -> bool {
    crate::config::data_dir().join("webui_open_access").exists()
}

fn bind_wake_socket() -> Option<tokio::net::UnixDatagram> {
    let path = api_wake_socket_path();
    let _ = std::fs::remove_file(&path);
    match tokio::net::UnixDatagram::bind(&path) {
        Ok(sock) => {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            Some(sock)
        }
        Err(e) => {
            // Fail open for the user: without a wake channel the port stays open (the
            // iptables gate still hides it from other apps).
            eprintln!(
                "[api] wake socket {} unavailable ({}); port stays open",
                path.display(),
                e
            );
            None
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Close the port when nothing is in flight and the last request is older than the
/// chosen idle time (0 = never close).
fn api_idle_expired(idle_minutes: u32, last_activity: u64, now: u64, in_flight: usize) -> bool {
    idle_minutes != 0
        && in_flight == 0
        && now.saturating_sub(last_activity) >= idle_minutes as u64 * 60
}

/// Keeps the in-flight count and the last-activity stamp right however a connection ends.
/// A health probe connection does not count as use.
struct ApiActivity {
    in_flight: Arc<std::sync::atomic::AtomicUsize>,
    last: Arc<std::sync::atomic::AtomicU64>,
    probe: std::sync::atomic::AtomicBool,
}

impl Drop for ApiActivity {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        if !self.probe.load(Ordering::Relaxed) {
            self.last.store(now_secs(), Ordering::Relaxed);
        }
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

pub async fn run_api_server(
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    let port = config.read().await.api_port;
    let addr = format!("127.0.0.1:{}", port);
    clear_stale_update_status();
    let wake = bind_wake_socket();
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_API_CONNECTIONS));
    let in_flight = Arc::new(AtomicUsize::new(0));
    let last = Arc::new(AtomicU64::new(now_secs()));
    let mut wake_buf = [0u8; 64];

    loop {
        let always_open =
            wake.is_none() || api_always_open_flag() || config.read().await.webui_idle_minutes == 0;
        if !always_open {
            if let Some(w) = wake.as_ref() {
                // Closed: wait for a wake, re-checking now and then whether the user switched
                // to "always open" meanwhile.
                tokio::select! {
                    r = w.recv_from(&mut wake_buf) => {
                        if answer_ping(w, &wake_buf, r).await {
                            continue;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                }
            }
        }
        let listener = match TcpListener::bind(&addr).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[api] cannot listen on {}: {}", addr, e);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        eprintln!("[api] listening on http://{}", addr);
        last.store(now_secs(), Ordering::Relaxed);
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        tick.tick().await;
        loop {
            tokio::select! {
                acc = listener.accept() => {
                    let (stream, _peer) = match acc {
                        Ok(v) => v,
                        Err(e) => {
                            // EMFILE/ENFILE/ECONNABORTED: back off briefly instead of ending the
                            // server (and the supervisor's growing restart delay).
                            eprintln!("[api] accept error: {}", e);
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            continue;
                        }
                    };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    // Activity is stamped when the request ends (ApiActivity::drop); while it
                    // runs, in_flight keeps the port open.
                    in_flight.fetch_add(1, Ordering::Relaxed);
                    let activity = ApiActivity {
                        in_flight: in_flight.clone(),
                        last: last.clone(),
                        probe: std::sync::atomic::AtomicBool::new(false),
                    };
                    let cfg = config.clone();
                    let flt = filter.clone();
                    let st = stats.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _activity = activity;
                        let _ = handle_connection(stream, port, cfg, flt, st, Some(&_activity.probe)).await;
                    });
                }
                r = async {
                    match wake.as_ref() {
                        Some(w) => w.recv_from(&mut wake_buf).await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(w) = wake.as_ref() {
                        if r.is_ok() && !answer_ping(w, &wake_buf, r).await {
                            last.store(now_secs(), Ordering::Relaxed);
                        }
                    }
                }
                _ = tick.tick() => {
                    let idle = if wake.is_none() || api_always_open_flag() {
                        0
                    } else {
                        config.read().await.webui_idle_minutes
                    };
                    if api_idle_expired(idle, last.load(Ordering::Relaxed), now_secs(), in_flight.load(Ordering::Relaxed)) {
                        break;
                    }
                }
            }
        }
        drop(listener);
        eprintln!("[api] WebUI not used for a while: port closed until the WebUI opens again");
    }
}

/// `ping` on the wake socket is the supervisor's liveness probe while the port is closed:
/// answered with `pong` from the API task itself, and it opens nothing. `dnsq` asks whether the
/// DNS upstream path is stuck (`wedged` / `ok`). Returns true for either probe.
async fn answer_ping(
    w: &tokio::net::UnixDatagram,
    buf: &[u8],
    r: std::io::Result<(usize, tokio::net::unix::SocketAddr)>,
) -> bool {
    let Ok((n, from)) = r else { return false };
    let reply: &[u8] = match &buf[..n.min(buf.len())] {
        b"ping" => b"pong",
        // `dnsq`: is the DNS upstream path stuck (lookups open, none ending for a minute)?
        b"dnsq" if crate::dns::upstream_wedged() => b"wedged",
        b"dnsq" => b"ok",
        _ => return false,
    };
    if let Some(path) = from.as_pathname() {
        let _ = w.send_to(reply, path).await;
    }
    true
}

/// Liveness probe through the wake socket (used by `--health` when the port is closed).
pub fn cli_ping_api(timeout: Duration) -> bool {
    let me = crate::config::data_dir().join(format!("api.ping.{}", std::process::id()));
    let _ = std::fs::remove_file(&me);
    let Ok(sock) = std::os::unix::net::UnixDatagram::bind(&me) else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let ok = sock.send_to(b"ping", api_wake_socket_path()).is_ok() && {
        let mut buf = [0u8; 8];
        matches!(sock.recv(&mut buf), Ok(4) if &buf[..4] == b"pong")
    };
    let _ = std::fs::remove_file(&me);
    ok
}

/// Asks the running daemon whether its DNS upstream path is stuck. `None` when it does not
/// answer (an older build, or the API task is busy): unknown, never a reason to fail open.
pub fn cli_dns_wedged(timeout: Duration) -> Option<bool> {
    let me = crate::config::data_dir().join(format!("api.dnsq.{}", std::process::id()));
    let _ = std::fs::remove_file(&me);
    let sock = std::os::unix::net::UnixDatagram::bind(&me).ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let res = if sock.send_to(b"dnsq", api_wake_socket_path()).is_ok() {
        let mut buf = [0u8; 16];
        match sock.recv(&mut buf) {
            Ok(n) if &buf[..n] == b"wedged" => Some(true),
            Ok(n) if &buf[..n] == b"ok" => Some(false),
            _ => None,
        }
    } else {
        None
    };
    let _ = std::fs::remove_file(&me);
    res
}

/// `ihateadsd --wake-api`: open the WebUI port of the running daemon (if it is closed) and
/// wait until it accepts connections. Exit 0 when it does.
pub fn cli_wake_api(port: u16, wait: Duration) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
        // Already open: still send a wake so the idle timer starts again.
        let _ = std::os::unix::net::UnixDatagram::unbound()
            .and_then(|s| s.send_to(b"wake", api_wake_socket_path()));
        return true;
    }
    let deadline = std::time::Instant::now() + wait;
    while std::time::Instant::now() < deadline {
        // Sent again on every try: the daemon may be (re)starting and bind its socket later.
        let _ = std::os::unix::net::UnixDatagram::unbound()
            .and_then(|s| s.send_to(b"wake", api_wake_socket_path()));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Most lines `/api/rules/check` looks at per list.
const MAX_RULE_CHECK_LINES: usize = 20_000;

/// Body cap per route: only the config/profile endpoints take large payloads.
fn max_body_for(method: &str, path: &str) -> usize {
    match (method, path) {
        ("POST", "/api/config")
        | ("POST", "/api/proxy/profiles")
        | ("POST", "/api/certs/preview")
        | ("POST", "/api/certs/install")
        | ("POST", "/api/rules/check") => MAX_REQUEST_BYTES,
        // Userscript values restored from a backup (each script's store is capped at 4 MB).
        ("POST", "/api/userscripts/values") => 8 * 1024 * 1024,
        // Privacy report picture (PNG, base64).
        ("POST", "/api/report/save") => 4 * 1024 * 1024,
        _ => MAX_SMALL_BODY_BYTES,
    }
}

/// DNS-rebinding guard: the API only answers requests addressed to loopback.
fn host_header_allowed(host: Option<&str>, api_port: u16) -> bool {
    let Some(h) = host else { return true }; // HTTP/1.0 clients (curl -0, scripts)
    let h = h.trim().to_ascii_lowercase();
    let port = api_port.to_string();
    let name = match h.rsplit_once(':') {
        Some((n, p)) if !n.ends_with(':') && (n.starts_with('[') == n.ends_with(']')) => {
            if p != port {
                return false;
            }
            n.to_string()
        }
        _ => h.clone(),
    };
    matches!(name.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

/// `?t=` is only honoured where a header cannot be sent: the Action-button page load
/// and `<img>` app icons. Every other API call must use the X-WebUI-Token header.
fn query_token_route(method: &str, path: &str) -> bool {
    method == "GET" && (path == "/" || path == "/index.html" || path == "/api/app-icon")
}

/// Key for `<img>` app icons (`/api/app-icon?k=`), handed out only with the token (in
/// `/api/status` and `/api/apps`). It opens nothing but the icons, so icon URLs no longer
/// carry the API token and the icon cache survives a new token.
fn icon_key() -> &'static str {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    KEY.get_or_init(crate::config::icon_key)
}

fn icon_key_ok(method: &str, path: &str, query: Option<&str>) -> bool {
    method == "GET"
        && path == "/api/app-icon"
        && parse_query_str(query, "k")
            .map(|k| token_eq(&k, icon_key()))
            .unwrap_or(false)
}

async fn handle_connection(
    raw_stream: TcpStream,
    api_port: u16,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    probe: Option<&std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    let peer = raw_stream.peer_addr().ok();
    let local = raw_stream.local_addr().ok();
    let mut stream = ApiStream {
        inner: raw_stream,
        cors_origin: None,
    };
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = match tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let n = stream.inner.read(&mut tmp).await?;
            if n == 0 {
                return Ok::<Option<usize>, std::io::Error>(None);
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some(pos));
            }
            if buf.len() > MAX_HEADER_BYTES {
                return Ok(Some(usize::MAX));
            }
        }
    })
    .await
    {
        Ok(Ok(Some(usize::MAX))) => {
            write_json(
                &mut stream,
                413,
                &json!({"ok": false, "error": "payload too large"}),
            )
            .await?;
            return Ok(());
        }
        Ok(Ok(Some(pos))) => pos,
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => return Ok(()),
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");

    let mut content_length: usize = 0;
    let mut webui_token_hdr: Option<String> = None;
    let mut origin_hdr: Option<String> = None;
    let mut host_hdr: Option<String> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("host") {
                host_hdr = Some(v.trim().to_string());
            } else if key.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("x-webui-token") {
                webui_token_hdr = Some(v.trim().to_string());
            } else if key.eq_ignore_ascii_case("origin") {
                origin_hdr = Some(v.trim().to_string());
            }
        }
    }
    stream.cors_origin = allowed_cors_origin(origin_hdr.as_deref(), api_port);

    if !host_header_allowed(host_hdr.as_deref(), api_port) {
        write_json(
            &mut stream,
            421,
            &json!({"ok": false, "error": "misdirected request"}),
        )
        .await?;
        return Ok(());
    }

    if method == "OPTIONS" {
        write_raw(&mut stream, 204, "text/plain", &[]).await?;
        return Ok(());
    }

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };
    // The supervisor's liveness probe (`--health`) is not WebUI use: it must not keep the
    // WebUI port open (issue #28).
    if method == "GET" && path == "/api/health" {
        if let Some(flag) = probe {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // Every API call must present the WebUI token. The check runs right after the
    // headers, before any body is read, so unauthenticated clients cannot make the
    // daemon buffer request bodies. Requests from a foreign web origin are refused
    // even with a token (CSRF with a leaked `?t=`).
    if path.starts_with("/api/") {
        let expected = crate::config::webui_token();
        let provided = webui_token_hdr.clone().or_else(|| {
            if query_token_route(method, path) {
                parse_query_str(query, "t")
            } else {
                None
            }
        });
        let origin_ok = origin_hdr.is_none() || stream.cors_origin.is_some();
        let token_ok = provided.map(|t| token_eq(&t, &expected)).unwrap_or(false)
            || icon_key_ok(method, path, query);
        if !(origin_ok && token_ok) {
            write_json(
                &mut stream,
                403,
                &json!({ "ok": false, "error": "unauthorized" }),
            )
            .await?;
            return Ok(());
        }
    }

    if content_length > max_body_for(method, path) {
        write_json(
            &mut stream,
            413,
            &json!({"ok": false, "error": "payload too large"}),
        )
        .await?;
        return Ok(());
    }

    let body_start = header_end + 4;
    if tokio::time::timeout(Duration::from_secs(15), async {
        while buf.len() < body_start + content_length {
            let n = stream.inner.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .is_err()
    {
        return Ok(());
    }
    let body = &buf[body_start..buf.len().min(body_start + content_length)];

    match (method, path) {
        ("GET", "/api/status") => {
            let cfg = config.read().await.clone();
            let ca_installed = crate::config::data_dir().join("ca.pem").exists();
            let wg_supported = crate::proxy::is_wg_supported().await;
            let wg_on = cfg.proxy.enabled && cfg.proxy.protocol.eq_ignore_ascii_case("wireguard");
            let proxy_active = if !cfg.proxy.enabled {
                false
            } else if cfg.proxy.protocol.eq_ignore_ascii_case("wireguard") {
                crate::proxy::is_wg_active()
            } else {
                !cfg.proxy.host.trim().is_empty() && cfg.proxy.port > 0
            };
            let installed_ver = read_installed_module_version();
            let version_clean = installed_ver.trim_start_matches(['v', 'V']).to_string();
            let oem = crate::oem::detect()
                .await
                .map(|o| json!({ "name": o.name, "list_url": o.list_url }));
            let scam_info = {
                let (marked, bytes) = filter.scam_filter_info();
                json!({
                    "listed": marked,
                    "bytes": bytes,
                    "shown": crate::scam::pages_shown(),
                    "temp_allowed": crate::scam::temp_allow_count(),
                })
            };
            let payload = json!({
                "oem": oem,
                "enabled": cfg.enabled,
                "https_mitm_enabled": cfg.https_mitm_enabled,
                "system_ca_trust": cfg.system_ca_trust,
                "ca_trust_effective": cfg.ca_trust_effective(),
                "ca_disable_flag": crate::config::ca_disable_flag_present(),
                "https_mitm_effective": cfg.https_mitm_effective(),
                "anti_adblock_enabled": cfg.anti_adblock_enabled,
                "privacy_shield_enabled": cfg.privacy_shield_enabled,
                "strip_tracking_params": cfg.strip_tracking_params,
                "element_picker_enabled": cfg.element_picker_enabled,
                "collapse_empty_ads": cfg.collapse_empty_ads,
                "cookie_auto_reject": cfg.cookie_auto_reject,
                "scam_warning_page": cfg.scam_warning_page,
                "query_logging_enabled": cfg.query_logging_enabled,
                "dns_rebinding_protection": cfg.dns_rebinding_protection,
                "safe_search_enabled": cfg.safe_search_enabled,
                "block_doh_bypass": cfg.block_doh_bypass,
                "filter_vpn_dns": cfg.filter_vpn_dns,
                "strict_encrypted_dns": cfg.strict_encrypted_dns,
                "sni_block": cfg.sni_block,
                "sni_blocked": crate::sniblock::blocked_count(),
                "dns_block_mode": cfg.dns_block_mode,
                "ca_installed": ca_installed,
                "version": version_clean,
                "uptime_secs": stats.uptime_secs(),
                "rss_kb": process_rss_kb(),
                "dns_port": cfg.dns_port,
                "dns6_port": cfg.dns6_port,
                "http_port": cfg.http_port,
                "api_port": cfg.api_port,
                "upstream_mode": cfg.upstream_mode,
                "upstream_dns": cfg.upstream_dns,
                "rules": filter.stats(),
                "scam_page": scam_info,
                "excluded_count": cfg.excluded_uids.len(),
                "firewall_count": cfg.firewall_rules.iter().filter(|r| r.blocks_any()).count(),
                "userscripts_active": cfg.userscripts.iter().filter(|u| u.enabled).count(),
                "gaming_count": cfg.gaming_uids.len(),
                "tuning_status": crate::config::read_tuning_status(),
                "proxy": {
                    "enabled": cfg.proxy.enabled,
                    "protocol": cfg.proxy.protocol,
                    "active": proxy_active,
                    "busy": crate::proxy::wg_busy(),
                    "no_response": wg_on && crate::proxy::wg_stalled_secs() >= crate::proxy::WG_STALL_SECS,
                    "nord_repicks": crate::proxy::nord_repicks(),
                    "nord_gave_up": crate::proxy::nord_gave_up(),
                    "gave_up": crate::proxy::vpn_gave_up(),
                    "wg_supported": wg_supported,
                    "active_proxy_id": cfg.active_proxy_id,
                    "kill_switch": cfg.proxy.kill_switch,
                    "vpn_mode": cfg.proxy.vpn_mode,
                    "trusted_paused": crate::trusted_wifi::vpn_paused(),
                },
                "trusted_wifi": crate::trusted_wifi::status(),
                "icon_key": icon_key(),
                "config_rev": crate::config::config_rev(),
            });
            let mut payload = payload;
            payload["profile_mode"] = json!(crate::profiles::mode(&cfg));
            payload["trust_user_certs"] = json!(cfg.trust_user_certs);
            payload["web_filter"] = json!(filter.web().info());
            // First start: the WebUI shows the list download instead of a near-empty rule count.
            let (lists_running, lists_done, lists_total, _, _) = filter.progress();
            payload["lists_update"] = json!({
                "running": lists_running,
                "done": lists_done,
                "total": lists_total,
                "initial": filter.needs_initial_download(&cfg),
            });
            write_json(&mut stream, 200, &payload).await?;
        }
        ("GET", "/api/network/activity") => {
            let payload = crate::network_tools::activity(&config).await;
            write_json(&mut stream, 200, &payload).await?;
        }
        ("GET", "/api/stats") => {
            let snap = stats.snapshot(10);
            // Keep the module description fresh whenever the WebUI is open / polling
            stats.maybe_refresh_module_prop(&config, &filter).await;
            let top_apps_enriched = enrich_top_apps(&snap.top_apps).await;
            let mut val = serde_json::to_value(&snap).unwrap_or_else(|_| json!({}));
            if let Some(obj) = val.as_object_mut() {
                obj.insert("top_apps".to_string(), json!(top_apps_enriched));
            }
            write_json(&mut stream, 200, &val).await?;
        }
        ("GET", "/api/logs") => {
            let limit = parse_query_usize(query, "limit").unwrap_or(200);
            let uid_f = parse_query_str(query, "uid").and_then(|u| u.parse::<u32>().ok());
            let dom_f =
                parse_query_str(query, "domain").map(|d| url_decode(&d).to_ascii_lowercase());
            let logs: Vec<crate::stats::QueryLog> = if uid_f.is_some() || dom_f.is_some() {
                stats
                    .recent_logs(usize::MAX)
                    .into_iter()
                    .filter(|l| uid_f.is_none_or(|u| l.uid == Some(u)))
                    .filter(|l| {
                        dom_f
                            .as_deref()
                            .is_none_or(|d| l.domain.eq_ignore_ascii_case(d))
                    })
                    .take(limit)
                    .collect()
            } else {
                stats.recent_logs(limit)
            };
            // Labels for the apps in this page (issue #15: source app per entry).
            let uids: Vec<u32> = logs.iter().filter_map(|l| l.uid).collect();
            let apps = app_labels(&uids).await;
            write_json(&mut stream, 200, &json!({ "logs": logs, "apps": apps })).await?;
        }
        ("GET", "/api/app_log") => {
            // Issue #15: everything one app looked up, merged per domain with counts.
            let Some(uid) = parse_query_str(query, "uid").and_then(|u| u.parse::<u32>().ok())
            else {
                write_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "uid required" }),
                )
                .await?;
                return Ok(());
            };
            let domains = stats.app_domains(uid);
            let recent: Vec<crate::stats::QueryLog> = stats
                .recent_logs(usize::MAX)
                .into_iter()
                .filter(|l| l.uid == Some(uid))
                .take(200)
                .collect();
            let labels = app_labels(&[uid]).await;
            let (total, blocked) = stats
                .top_apps(usize::MAX)
                .into_iter()
                .find(|a| a.uid == uid)
                .map(|a| (a.total, a.blocked))
                .unwrap_or((0, 0));
            let cfg = config.read().await;
            let app_rules: Vec<&crate::config::AppRule> = cfg
                .app_rules
                .iter()
                .filter(|r| r.uid % 100_000 == uid % 100_000)
                .collect();
            let fw = cfg.firewall_rules.iter().find(|r| r.uid == uid);
            let payload = json!({
                "uid": uid,
                "app": labels.get(&uid.to_string()),
                "total": total,
                "blocked": blocked,
                "excluded": cfg.excluded_uids.contains(&uid),
                "dns_direct": cfg.dns_direct_uids.contains(&uid),
                "block_wifi": fw.map(|f| f.block_wifi).unwrap_or(false),
                "block_mobile": fw.map(|f| f.block_mobile).unwrap_or(false),
                "app_rules": app_rules,
                "domains": domains,
                "recent": recent,
                "stats_since": stats.stats_since(),
            });
            drop(cfg);
            write_json(&mut stream, 200, &payload).await?;
        }
        ("GET", "/api/domain_info") => {
            // Issue #15: rule state of one domain + which apps looked it up.
            let domain = parse_query_str(query, "domain")
                .map(|d| {
                    url_decode(&d)
                        .trim()
                        .trim_end_matches('.')
                        .to_ascii_lowercase()
                })
                .unwrap_or_default();
            if domain.is_empty() || domain.len() > 253 {
                write_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "domain required" }),
                )
                .await?;
                return Ok(());
            }
            let decision = filter.check_domain(&domain);
            let apps_raw = stats.domain_apps(&domain);
            let uids: Vec<u32> = apps_raw.iter().map(|a| a.0).collect();
            let labels = app_labels(&uids).await;
            let apps: Vec<serde_json::Value> = apps_raw
                .iter()
                .map(|(u, t, b)| json!({ "uid": u, "total": t, "blocked": b, "app": labels.get(&u.to_string()) }))
                .collect();
            let recent: Vec<crate::stats::QueryLog> = stats
                .recent_logs(usize::MAX)
                .into_iter()
                .filter(|l| l.domain.eq_ignore_ascii_case(&domain))
                .take(100)
                .collect();
            let cfg = config.read().await;
            let in_block = cfg
                .custom_block
                .iter()
                .any(|r| custom_rule_domain(r).as_deref() == Some(domain.as_str()));
            let in_allow = cfg
                .custom_allow
                .iter()
                .any(|r| custom_rule_domain(r).as_deref() == Some(domain.as_str()));
            let app_rules: Vec<&crate::config::AppRule> = cfg
                .app_rules
                .iter()
                .filter(|r| r.domain.eq_ignore_ascii_case(&domain))
                .collect();
            let payload = json!({
                "domain": domain,
                "blocked_now": decision.blocked,
                "reason": decision.reason,
                "custom_block": in_block,
                "custom_allow": in_allow,
                "app_rules": app_rules,
                "apps": apps,
                "recent": recent,
            });
            drop(cfg);
            write_json(&mut stream, 200, &payload).await?;
        }
        ("POST", "/api/stats/reset") => {
            // Issue #15: reset the dashboard stats (or one app's) without touching the config.
            let uid = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("uid").and_then(|u| u.as_u64()))
                .map(|u| u as u32);
            match uid {
                Some(u) => stats.reset_app(u),
                None => stats.reset_stats(),
            }
            stats.save_to_file(&crate::stats::stats_file());
            write_json(
                &mut stream,
                200,
                &json!({ "ok": true, "stats_since": stats.stats_since() }),
            )
            .await?;
        }
        ("DELETE", "/api/logs") => {
            stats.clear_logs();
            write_json(&mut stream, 200, &json!({ "ok": true })).await?;
        }
        ("GET", "/api/trusted_wifi/current") => {
            // The Wi-Fi network the phone is on now, for "Trust this network" (and its access
            // point, saved with it when access point binding is on).
            let now = crate::trusted_wifi::current(true).await.unwrap_or_default();
            write_json(
                &mut stream,
                200,
                &json!({ "ssid": now.ssid, "bssid": now.bssid }),
            )
            .await?;
        }
        ("POST", "/api/companion") => {
            let (code, payload) = crate::tile_pause::apply(&config, body).await;
            write_json(&mut stream, code, &payload).await?;
        }
        ("GET" | "POST", "/api/temporary") => {
            let (code, result) = match crate::temporary::api((method == "POST").then_some(body)) {
                Ok(v) => (200, v),
                Err(error) => (400, json!({"ok":false,"error":error})),
            };
            write_json(&mut stream, code, &result).await?;
        }
        ("GET", "/api/config") => {
            let cfg = config.read().await.clone();
            write_json(&mut stream, 200, &cfg).await?;
        }
        ("POST", "/api/config") => {
            match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(mut val) => {
                    // Incremental edits (rule add/remove, list toggle by URL) are applied
                    // to the live config under the write lock, so a WebUI holding a stale
                    // copy no longer overwrites picker rules or list download results.
                    let ops = take_config_ops(&mut val);
                    let prev_snapshot;
                    // Issue #17: read the previous CA trust value under the same write lock
                    // as the merge, so two overlapping POSTs can never both miss a flip.
                    // v1.0.129: the previous proxy settings too (they decide how much of the
                    // tunnel a change touches, and what a failed rules refresh rolls back to).
                    let (prev_ca_trust, prev_user_certs, merge_res): (
                        bool,
                        bool,
                        Result<Config, String>,
                    ) = {
                        let mut cfg = config.write().await;
                        prev_snapshot = (cfg.proxy.clone(), cfg.active_proxy_id.clone());
                        let prev_ca_trust = cfg.system_ca_trust;
                        let prev_user_certs = cfg.trust_user_certs;
                        // Applied to a copy first: a failing op leaves the live config
                        // exactly as it was (nothing half-applied for a later save).
                        let mut next = cfg.clone();
                        let res = match apply_config_post(&mut next, &val, &ops) {
                            Err(e) => Err(e),
                            Ok(()) => {
                                *cfg = next;
                                let _ = cfg.save();
                                Ok(cfg.clone())
                            }
                        };
                        (prev_ca_trust, prev_user_certs, res)
                    };
                    let updated = match merge_res {
                        Ok(c) => c,
                        Err(e) => {
                            write_json(&mut stream, 400, &json!({ "ok": false, "error": e }))
                                .await?;
                            return Ok(());
                        }
                    };
                    stats.set_logging_enabled(updated.query_logging_enabled);
                    // Focus mode on/off now instead of at the next 30 s sync.
                    if val.get("focus_mode").is_some() {
                        crate::request_iptables_sync();
                    }
                    let us_changed = val.get("userscripts").is_some()
                        || USERSCRIPT_OP_KEYS.iter().any(|k| ops.contains_key(*k));
                    if us_changed {
                        crate::userscripts::prune_removed(&updated.userscripts);
                    }
                    if us_changed && crate::userscripts::any_missing(&updated.userscripts) {
                        let us_cfg = config.clone();
                        tokio::spawn(async move {
                            let _ = crate::userscripts::update_remote(&us_cfg).await;
                        });
                    }
                    let needs_filter_reload = ops
                        .keys()
                        .any(|k| !USERSCRIPT_OP_KEYS.contains(&k.as_str()))
                        || val.get("filter_lists").is_some()
                        || val.get("custom_block").is_some()
                        || val.get("custom_allow").is_some()
                        || val.get("scam_warning_page").is_some();
                    let fstats = if needs_filter_reload {
                        let flt = filter.clone();
                        let shared = config.clone();
                        tokio::task::spawn_blocking(move || flt.load_from_shared(&shared))
                            .await
                            .unwrap_or_else(|_| filter.stats())
                    } else {
                        filter.stats()
                    };
                    crate::config::update_module_prop_status(
                        true,
                        updated.enabled,
                        updated.https_mitm_effective(),
                        fstats.total_rules,
                        process_rss_kb(),
                    );
                    if needs_filter_reload && filter.needs_download(&updated.filter_lists) {
                        let dl_flt = filter.clone();
                        let dl_cfg = config.clone();
                        tokio::spawn(async move {
                            if let Ok(summary) = dl_flt.download_missing_lists(&dl_cfg).await {
                                let (enabled, https_mitm) = {
                                    let cfg = dl_cfg.read().await;
                                    (cfg.enabled, cfg.https_mitm_effective())
                                };
                                crate::config::update_module_prop_status(
                                    true,
                                    enabled,
                                    https_mitm,
                                    summary.stats.total_rules,
                                    process_rss_kb(),
                                );
                            }
                        });
                    }
                    if needs_filter_reload
                        || val.get("list_update_interval_hours").is_some()
                        || val.get("list_update_time").is_some()
                        || val.get("list_update_wifi_only").is_some()
                    {
                        filter.wake_auto_update();
                    }
                    if val.get("tuning").is_some() {
                        let tuning = updated.tuning.clone();
                        let apply = move || crate::config::apply_network_tuning(&tuning);
                        let _ = tokio::task::spawn_blocking(apply).await;
                    }
                    if val.get("trusted_wifi").is_some() {
                        crate::trusted_wifi::request_recheck();
                    }
                    let mut wg_pending = false;
                    let wg_change = if val.get("proxy").is_some() {
                        crate::proxy::classify_wg_change(
                            &prev_snapshot.0,
                            &updated.proxy,
                            crate::proxy::is_wg_active(),
                        )
                    } else {
                        crate::proxy::WgChange::None
                    };
                    if wg_change == crate::proxy::WgChange::Rules {
                        // v1.0.129: routing mode / include list / route_* / kill switch. The
                        // config is saved above; the tunnel stays up and only its rules are
                        // refreshed (coalesced: rapid switches apply the last saved one).
                        match apply_wg_rules_bounded().await {
                            Ok(done) => wg_pending = !done,
                            Err(err) => {
                                let rolled = rollback_wg_rule_fields(
                                    &config,
                                    &prev_snapshot.0,
                                    &updated.proxy,
                                )
                                .await;
                                tokio::spawn(async {
                                    if let Err(e) = crate::proxy::apply_wireguard_rules().await {
                                        eprintln!("[proxy] WireGuard rules re-apply after rollback failed: {}", e);
                                    }
                                });
                                write_json(
                                    &mut stream,
                                    500,
                                    &json!({ "ok": false, "error": err, "config": rolled }),
                                )
                                .await?;
                                return Ok(());
                            }
                        }
                    } else if wg_change == crate::proxy::WgChange::Full {
                        if let Err(err) = crate::proxy::sync_wireguard(&updated.proxy).await {
                            if updated.proxy.enabled
                                && updated.proxy.protocol.eq_ignore_ascii_case("wireguard")
                            {
                                // Roll back both proxy and active_proxy_id cleanly to previous snapshot
                                {
                                    let mut cfg = config.write().await;
                                    cfg.proxy = prev_snapshot.0;
                                    cfg.active_proxy_id = prev_snapshot.1;
                                    cfg.proxy.enabled = false;
                                    let _ = cfg.save();
                                }
                                write_json(&mut stream, 400, &json!({ "ok": false, "error": err }))
                                    .await?;
                                return Ok(());
                            }
                        }
                    } else if val.get("tuning").is_some() && crate::proxy::is_wg_active() {
                        // MTU and friends: `wireguard.sh up` sets them.
                        let proxy_cfg = updated.proxy.clone();
                        tokio::spawn(async move {
                            crate::proxy::reload_wireguard_exclude(&proxy_cfg).await;
                        });
                    } else if (val.get("excluded_uids").is_some()
                        || ops.contains_key("excluded_add")
                        || ops.contains_key("excluded_remove"))
                        && crate::proxy::is_wg_active()
                    {
                        tokio::spawn(async {
                            if let Err(e) = crate::proxy::apply_wireguard_rules().await {
                                eprintln!("[proxy] WireGuard rules refresh failed: {}", e);
                            }
                        });
                    }
                    if ca_trust_changed(prev_ca_trust, &updated) {
                        // Issue #17: ordered CA (un)install + redirect reload, never a window
                        // where browsers are MITM'd without a trusted CA.
                        apply_ca_trust_change(updated.system_ca_trust);
                    } else {
                        trigger_iptables_reload();
                        if prev_user_certs != updated.trust_user_certs {
                            // v1.0.127: put the user-store CAs into (or take them out of) the
                            // system store right away.
                            crate::certs_api::request_sync();
                        }
                    }
                    write_json(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "config": updated, "wg_pending": wg_pending }),
                    )
                    .await?;
                }
                Err(e) => {
                    write_json(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": format!("invalid JSON: {}", e) }),
                    )
                    .await?;
                }
            }
        }
        ("POST", "/api/config/reset") => {
            let keep_profiles = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("keep_profiles").and_then(|b| b.as_bool()))
                .unwrap_or(true);
            // Browser lookup (cmd package / pm, up to seconds) runs before the config write
            // lock, so DNS and new HTTPS connections never wait on it.
            let browsers =
                tokio::task::spawn_blocking(crate::config::discover_default_browser_uids)
                    .await
                    .unwrap_or_default();
            let (prev_ca_trust, updated) = {
                let mut cfg = config.write().await;
                let prev_ca_trust = cfg.system_ca_trust;
                // trust_user_certs survives a reset (reset_to_defaults keeps it).
                cfg.reset_to_defaults(keep_profiles);
                let _ = cfg.apply_discovered_browser_uids(browsers);
                let _ = cfg.save();
                (prev_ca_trust, cfg.clone())
            };
            stats.set_logging_enabled(updated.query_logging_enabled);
            let fstats = {
                let flt = filter.clone();
                let shared = config.clone();
                tokio::task::spawn_blocking(move || flt.load_from_shared(&shared))
                    .await
                    .unwrap_or_else(|_| filter.stats())
            };
            let tuning = updated.tuning.clone();
            let apply = move || crate::config::apply_network_tuning(&tuning);
            let _ = tokio::task::spawn_blocking(apply).await;
            filter.wake_auto_update();
            crate::config::update_module_prop_status(
                true,
                updated.enabled,
                updated.https_mitm_effective(),
                fstats.total_rules,
                process_rss_kb(),
            );
            if ca_trust_changed(prev_ca_trust, &updated) {
                apply_ca_trust_change(updated.system_ca_trust);
            } else {
                trigger_iptables_reload();
            }
            write_json(&mut stream, 200, &json!({ "ok": true, "config": updated })).await?;
        }
        ("POST", "/api/toggle") => {
            let requested: Option<bool> = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()));
            let (was_enabled, enabled, https_mitm) = {
                let mut cfg = config.write().await;
                let prev = cfg.enabled;
                crate::tile_pause::cancel(&mut cfg, None);
                cfg.enabled = requested.unwrap_or(!cfg.enabled);
                let _ = cfg.save();
                (prev, cfg.enabled, cfg.https_mitm_effective())
            };
            if !was_enabled && enabled {
                crate::dns::clear_tls_pool();
            }
            crate::config::update_module_prop_status(
                true,
                enabled,
                https_mitm,
                filter.stats().total_rules,
                process_rss_kb(),
            );
            trigger_iptables_reload();
            write_json(&mut stream, 200, &json!({ "ok": true, "enabled": enabled })).await?;
        }
        ("POST", "/api/lists/update") => match filter.update_lists(&config).await {
            Ok(summary) => {
                let (enabled, https_mitm) = {
                    let cfg = config.read().await;
                    (cfg.enabled, cfg.https_mitm_effective())
                };
                crate::config::update_module_prop_status(
                    true,
                    enabled,
                    https_mitm,
                    summary.stats.total_rules,
                    process_rss_kb(),
                );
                filter.wake_auto_update();
                write_json(&mut stream, 200, &json!({ "ok": true, "summary": summary })).await?;
            }
            Err(e) => {
                write_json(&mut stream, 500, &json!({ "ok": false, "error": e })).await?;
            }
        },
        // Recent userscript errors (in memory), shown in Site Scripts -> script options.
        ("GET", "/api/userscripts/errors") => {
            write_json(
                &mut stream,
                200,
                &json!({ "ok": true, "errors": crate::us_errors::snapshot() }),
            )
            .await?;
        }
        // Header of each downloaded script (sites, @grant, @connect, version) for the WebUI.
        ("GET", "/api/userscripts/meta") => {
            let mut out = serde_json::Map::new();
            for (id, m) in crate::userscripts::cached_metas() {
                out.insert(id, crate::https::userscript_meta_json(&m));
            }
            write_json(&mut stream, 200, &json!({ "ok": true, "meta": out })).await?;
        }
        // Saved values (GM_setValue) of every installed script, for the settings backup.
        ("GET", "/api/userscripts/values") => {
            let ids: Vec<String> = config
                .read()
                .await
                .userscripts
                .iter()
                .map(|u| u.id.clone())
                .collect();
            let mut out = serde_json::Map::new();
            for id in ids {
                if crate::userscripts::safe_id(&id).is_none() {
                    continue;
                }
                let m = crate::gm_values::get_map(&id);
                if !m.is_empty() {
                    out.insert(id, serde_json::Value::Object(m));
                }
            }
            write_json(&mut stream, 200, &json!({ "ok": true, "values": out })).await?;
        }
        // Restore saved values from a backup: merged into each script's store.
        ("POST", "/api/userscripts/values") => {
            let parsed = serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(body);
            match parsed {
                Err(_) => {
                    write_json(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": "invalid JSON body" }),
                    )
                    .await?
                }
                Ok(map) => {
                    let mut restored = 0usize;
                    let mut errors = Vec::new();
                    for (id, v) in map {
                        let (Some(id), serde_json::Value::Object(set)) =
                            (crate::userscripts::safe_id(&id), v)
                        else {
                            continue;
                        };
                        match crate::gm_values::apply(&crate::gm_values::Update {
                            id: id.clone(),
                            set,
                            del: vec![],
                        }) {
                            Ok(()) => restored += 1,
                            Err(e) => errors.push(format!("{}: {}", id, e)),
                        }
                    }
                    write_json(
                        &mut stream,
                        200,
                        &json!({ "ok": errors.is_empty(), "restored": restored, "errors": errors }),
                    )
                    .await?;
                }
            }
        }
        ("POST", "/api/userscripts/errors/clear") => {
            let id = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("id").and_then(|i| i.as_str()).map(|s| s.to_string()));
            crate::us_errors::clear(id.as_deref());
            write_json(&mut stream, 200, &json!({ "ok": true })).await?;
        }
        // v1.0.127: Settings -> Certificates (custom CAs + user-certificate trust).
        ("GET", "/api/certs/export") => {
            let which = parse_query_str(query, "which").unwrap_or_default();
            let (code, payload) =
                tokio::task::spawn_blocking(move || crate::certs_api::export(&which))
                    .await
                    .unwrap_or_else(|_| (500, json!({ "ok": false, "error": "internal error" })));
            write_json(&mut stream, code, &payload).await?;
        }
        ("GET", "/api/certs") => {
            let payload = {
                let cfg = config.read().await.clone();
                tokio::task::spawn_blocking(move || crate::certs_api::status(&cfg))
                    .await
                    .unwrap_or_else(|_| json!({ "ok": false, "error": "internal error" }))
            };
            write_json(&mut stream, 200, &payload).await?;
        }
        ("POST", "/api/certs/preview")
        | ("POST", "/api/certs/install")
        | ("POST", "/api/certs/remove") => {
            let body_owned = body.to_vec();
            let route = path.to_string();
            let (code, payload) = tokio::task::spawn_blocking(move || match route.as_str() {
                "/api/certs/preview" => crate::certs_api::preview(&body_owned),
                "/api/certs/install" => crate::certs_api::install(&body_owned),
                _ => crate::certs_api::remove(&body_owned),
            })
            .await
            .unwrap_or_else(|_| (500, json!({ "ok": false, "error": "internal error" })));
            write_json(&mut stream, code, &payload).await?;
        }
        ("POST", "/api/certs/apply") => {
            crate::certs_api::request_sync();
            write_json(&mut stream, 200, &json!({ "ok": true, "started": true })).await?;
        }
        ("POST", "/api/packs/preview") => {
            let payload = crate::filter::packs::preview(&config, &stats, body).await;
            write_json(&mut stream, 200, &payload).await?;
        }
        ("GET", "/api/lists/schedule") => {
            // Issue #26: update schedule, last and next automatic update.
            let sched = {
                let cfg = config.read().await;
                filter.schedule_status(&cfg, crate::stats::unix_now())
            };
            write_json(&mut stream, 200, &sched).await?;
        }
        ("POST", "/api/lists/preview") => {
            // "Test" a custom list URL before adding it: download + count, nothing saved.
            let v = serde_json::from_slice::<serde_json::Value>(body).ok();
            let field = |k: &str| {
                v.as_ref()
                    .and_then(|v| v.get(k))
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string()
            };
            let (url, name) = (field("url"), field("name"));
            if url.is_empty() {
                write_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "url is required" }),
                )
                .await?;
            } else {
                let preview = crate::filter::preview_list(&url, &name).await;
                write_json(&mut stream, 200, &preview).await?;
            }
        }
        ("POST", "/api/rules/check") => {
            // Custom rules: count the lines neither filter engine understands (nothing saved).
            let v = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
            let lines = |k: &str| -> Vec<String> {
                v.get(k)
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .take(MAX_RULE_CHECK_LINES)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let (block, allow) = (lines("block"), lines("allow"));
            let result = tokio::task::spawn_blocking(move || {
                let bad = |list: &[String], allow: bool| -> Vec<String> {
                    list.iter()
                        .filter(|l| !crate::filter::custom_rule_recognised(l, allow))
                        .cloned()
                        .collect()
                };
                (bad(&block, false), bad(&allow, true))
            })
            .await;
            match result {
                Ok((bad_block, bad_allow)) => {
                    write_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "invalid": bad_block.len() + bad_allow.len(),
                            "invalid_block": bad_block.iter().take(20).collect::<Vec<_>>(),
                            "invalid_allow": bad_allow.iter().take(20).collect::<Vec<_>>(),
                        }),
                    )
                    .await?;
                }
                Err(_) => {
                    write_json(
                        &mut stream,
                        500,
                        &json!({ "ok": false, "error": "check failed" }),
                    )
                    .await?;
                }
            }
        }
        ("GET", "/api/dns/selection") => {
            let report = auto_dns::info(&*config.read().await);
            write_json(&mut stream, 200, &report).await?;
        }
        ("POST", "/api/dns/benchmark") => {
            let requested_mode = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| {
                    v.get("mode")
                        .and_then(|m| m.as_str())
                        .map(|s| s.to_ascii_lowercase())
                });
            let mode = match requested_mode.as_deref() {
                Some(mode @ ("doh" | "dot" | "plain")) => mode.to_string(),
                _ => config.read().await.upstream_mode.to_ascii_lowercase(),
            };
            let results = run_dns_benchmark(&mode, None).await;
            write_json(
                &mut stream,
                200,
                &json!({ "ok": true, "mode": mode, "results": results }),
            )
            .await?;
        }
        ("GET", "/api/debug") => {
            write_json(&mut stream, 200, &crate::debuglog::status_json()).await?;
        }
        ("POST", "/api/debug") => {
            let v = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
            if let Some(on) = v.get("har").and_then(|x| x.as_bool()) {
                crate::debuglog::set_har(on);
            }
            if let Some(on) = v.get("pages").and_then(|x| x.as_bool()) {
                crate::debuglog::set_pages(on);
            }
            if v.get("clear").and_then(|x| x.as_bool()).unwrap_or(false) {
                crate::debuglog::clear();
            }
            write_json(&mut stream, 200, &crate::debuglog::status_json()).await?;
        }
        ("GET", "/api/debug/pages") => {
            write_json(&mut stream, 200, &crate::debuglog::pages_json()).await?;
        }
        ("POST", "/api/debug/har/save") => {
            // Written to the Download folder, where any file manager or share sheet finds it.
            let har = crate::debuglog::export_har(env!("CARGO_PKG_VERSION"));
            let n = har["log"]["entries"]
                .as_array()
                .map(|a| a.len())
                .unwrap_or(0);
            let name = format!(
                "ihateads-{}.har",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            );
            let res = match serde_json::to_vec_pretty(&har) {
                Ok(b) => crate::us_download::save_bytes(&name, &b).await,
                Err(e) => Err(e.to_string()),
            };
            match res {
                Ok(path) => {
                    write_json(
                        &mut stream,
                        200,
                        &json!({ "ok": true, "path": path, "entries": n }),
                    )
                    .await?
                }
                Err(e) => write_json(&mut stream, 200, &json!({ "ok": false, "error": e })).await?,
            }
        }
        ("POST", "/api/report/save") => {
            // v1.0.147: the WebUI draws the privacy report; it is saved to the Download folder.
            let res = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("png").and_then(|p| p.as_str()).map(|s| s.to_string()))
                .ok_or_else(|| "missing picture".to_string())
                .and_then(|b64| decode_report_png(&b64));
            let res = match res {
                Ok(bytes) => {
                    let name = format!(
                        "IHateAds-report-{}.png",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0)
                    );
                    crate::us_download::save_bytes(&name, &bytes).await
                }
                Err(e) => Err(e),
            };
            match res {
                Ok(path) => {
                    write_json(&mut stream, 200, &json!({ "ok": true, "path": path })).await?
                }
                Err(e) => write_json(&mut stream, 200, &json!({ "ok": false, "error": e })).await?,
            }
        }
        ("POST", "/api/dns/test") => {
            let v = serde_json::from_slice::<serde_json::Value>(body).unwrap_or_default();
            let mode = v
                .get("mode")
                .and_then(|m| m.as_str())
                .unwrap_or("doh")
                .to_ascii_lowercase();
            let upstream = v
                .get("upstream")
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let res = if upstream.is_empty() || !matches!(mode.as_str(), "doh" | "dot" | "plain") {
                Err("choose a DNS server first".to_string())
            } else {
                let ctx =
                    crate::dns::DnsContext::new(config.clone(), filter.clone(), stats.clone(), 16);
                ctx.test_upstream(&mode, &upstream).await
            };
            match res {
                Ok(ms) => write_json(&mut stream, 200, &json!({ "ok": true, "ms": ms })).await?,
                Err(e) => write_json(&mut stream, 200, &json!({ "ok": false, "error": e })).await?,
            }
        }
        ("POST", "/api/dns/leak-test") => {
            let cfg = config.read().await.clone();
            let report = run_dns_leak_test(&cfg).await;
            write_json(&mut stream, 200, &report).await?;
        }
        ("POST", "/api/proxy/toggle") => {
            let patch = serde_json::from_slice::<serde_json::Value>(body).ok();
            let base_cfg = config.read().await.proxy.clone();
            let mut next_cfg = match &patch {
                Some(v) => merge_proxy_patch(&base_cfg, v),
                None => base_cfg.clone(),
            };
            let explicit_enabled = patch
                .as_ref()
                .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()));
            next_cfg.enabled = explicit_enabled.unwrap_or(!base_cfg.enabled);

            let active_id_patch = patch.as_ref().and_then(|v| {
                v.get("active_proxy_id")
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string())
            });

            // v1.0.129: save first, then bring the tunnel in line. wireguard.sh reads the routing
            // settings (vpn_mode, include list, route_*, kill switch) from config.json, so
            // running it before the save applied the previous ones.
            let res = persist_then_sync(
                &config,
                next_cfg.clone(),
                active_id_patch,
                |c| {
                    let _ = c.save();
                },
                |p| async move { crate::proxy::sync_wireguard(&p).await },
            )
            .await;
            let active_proxy_id = match res {
                Ok(id) => id,
                Err(err) => {
                    write_json(
                        &mut stream,
                        400,
                        &json!({
                            "ok": false,
                            "enabled": false,
                            "protocol": next_cfg.protocol,
                            "error": err,
                        }),
                    )
                    .await?;
                    return Ok(());
                }
            };
            write_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "enabled": next_cfg.enabled,
                    "protocol": next_cfg.protocol,
                    "active_proxy_id": active_proxy_id,
                }),
            )
            .await?;
        }
        ("POST", "/api/proxy/profiles") => {
            let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
                write_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "invalid JSON" }),
                )
                .await?;
                return Ok(());
            };
            let action = val.get("action").and_then(|a| a.as_str()).unwrap_or("save");
            match action {
                "save" => {
                    let prof_val = val.get("profile").unwrap_or(&val);
                    let mut prof: crate::config::ProxyProfile =
                        match serde_json::from_value(prof_val.clone()) {
                            Ok(p) => p,
                            Err(e) => {
                                write_json(
                                &mut stream,
                                400,
                                &json!({ "ok": false, "error": format!("invalid profile: {}", e) }),
                            )
                            .await?;
                                return Ok(());
                            }
                        };
                    if prof.id.trim().is_empty() {
                        prof.id = format!("p_{}", crate::stats::unix_now());
                    }
                    let (profiles, active_id) = {
                        let mut cfg = config.write().await;
                        if let Some(existing) =
                            cfg.proxy_profiles.iter_mut().find(|p| p.id == prof.id)
                        {
                            *existing = prof.clone();
                        } else {
                            cfg.proxy_profiles.push(prof.clone());
                        }
                        let _ = cfg.save();
                        (cfg.proxy_profiles.clone(), cfg.active_proxy_id.clone())
                    };
                    write_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "profile": prof,
                            "proxy_profiles": profiles,
                            "active_proxy_id": active_id,
                        }),
                    )
                    .await?;
                }
                "delete" => {
                    let id = val.get("id").and_then(|s| s.as_str()).unwrap_or("");
                    let (profiles, active_id) = {
                        let mut cfg = config.write().await;
                        cfg.proxy_profiles.retain(|p| p.id != id);
                        if cfg.active_proxy_id == id {
                            cfg.active_proxy_id.clear();
                        }
                        let _ = cfg.save();
                        (cfg.proxy_profiles.clone(), cfg.active_proxy_id.clone())
                    };
                    write_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "proxy_profiles": profiles,
                            "active_proxy_id": active_id,
                        }),
                    )
                    .await?;
                }
                "activate" => {
                    let id = val.get("id").and_then(|s| s.as_str()).unwrap_or("");
                    let connect = val.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true);
                    let target_prof = {
                        let cfg = config.read().await;
                        cfg.proxy_profiles.iter().find(|p| p.id == id).cloned()
                    };
                    let Some(prof) = target_prof else {
                        write_json(
                            &mut stream,
                            404,
                            &json!({ "ok": false, "error": "profile not found" }),
                        )
                        .await?;
                        return Ok(());
                    };
                    let mut next_proxy = config.read().await.proxy.clone();
                    next_proxy.enabled = connect;
                    next_proxy.protocol = prof.protocol.clone();
                    next_proxy.host = prof.host.clone();
                    next_proxy.port = prof.port;
                    next_proxy.username = prof.username.clone();
                    next_proxy.password = prof.password.clone();
                    next_proxy.wg_config = prof.wg_config.clone();

                    if next_proxy.enabled && next_proxy.protocol.eq_ignore_ascii_case("wireguard") {
                        if let Err(err) = crate::proxy::sync_wireguard(&next_proxy).await {
                            write_json(&mut stream, 400, &json!({ "ok": false, "error": err }))
                                .await?;
                            return Ok(());
                        }
                    } else {
                        let _ = crate::proxy::sync_wireguard(&next_proxy).await;
                    }

                    let updated = {
                        let mut cfg = config.write().await;
                        cfg.proxy = next_proxy;
                        cfg.active_proxy_id = prof.id.clone();
                        let _ = cfg.save();
                        cfg.clone()
                    };
                    stats.set_logging_enabled(updated.query_logging_enabled);
                    write_json(
                        &mut stream,
                        200,
                        &json!({
                            "ok": true,
                            "active_proxy_id": updated.active_proxy_id,
                            "proxy": updated.proxy,
                        }),
                    )
                    .await?;
                }
                _ => {
                    write_json(
                        &mut stream,
                        400,
                        &json!({ "ok": false, "error": "unknown action" }),
                    )
                    .await?;
                }
            }
        }
        ("GET", "/api/proxy/public/status") => {
            let (active, selected) = {
                let cfg = config.read().await;
                (
                    crate::proxy::active_public_proxy(&cfg).map(|a| a.id),
                    crate::proxy::selected_public_proxy(&cfg).map(|a| a.id),
                )
            };
            write_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "active_public_id": active,
                    "selected_public_id": selected,
                    "status": crate::proxy::public_proxy_status(),
                }),
            )
            .await?;
        }
        ("POST", "/api/proxy/public/refresh") => {
            let res = crate::proxy::refresh_public_proxy(&config).await;
            write_json(&mut stream, 200, &res).await?;
        }
        ("GET", "/api/proxy/nordvpn/countries") => {
            let res = match crate::nordvpn::countries().await {
                Ok(list) => json!({
                    "ok": true,
                    "token_page": crate::nordvpn::TOKEN_PAGE,
                    "countries": list.iter().map(|c| json!({ "id": c.id, "code": c.code, "name": c.name })).collect::<Vec<_>>(),
                }),
                Err(e) => {
                    json!({ "ok": false, "error": e, "token_page": crate::nordvpn::TOKEN_PAGE })
                }
            };
            write_json(&mut stream, 200, &res).await?;
        }
        // NordVPN: the access token is used once (login) to read the account's NordLynx key;
        // only that key is kept (root-only file). Connect picks a fresh server each time.
        ("GET", "/api/proxy/nordvpn/status") => {
            write_json(
                &mut stream,
                200,
                &json!({ "ok": true, "signed_in": crate::nordvpn::saved_key().is_some(), "token_page": crate::nordvpn::TOKEN_PAGE }),
            )
            .await?;
        }
        ("POST", "/api/proxy/nordvpn/login") => {
            let val: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
            let token = val
                .get("token")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let res = match crate::nordvpn::private_key(&token).await {
                Err(e) => json!({ "ok": false, "error": e }),
                Ok(key) => match crate::nordvpn::save_key(&key) {
                    Ok(()) => json!({ "ok": true, "signed_in": true }),
                    Err(e) => json!({ "ok": false, "error": e }),
                },
            };
            write_json(&mut stream, 200, &res).await?;
        }
        ("POST", "/api/proxy/nordvpn/logout") => {
            // Sign out removes every copy of the key: the key file, the NordVPN profile, the
            // live tunnel config, the config backup and the tunnel file.
            let key = crate::nordvpn::saved_key().unwrap_or_default();
            crate::nordvpn::forget_key();
            let (was_live, proxy_now, cfg_now) = {
                let mut cfg = config.write().await;
                let live = crate::nordvpn::scrub_config(&mut cfg, &key);
                let _ = cfg.save();
                (live, cfg.proxy.clone(), cfg.clone())
            };
            // Twice: the first save moves the old config (with the key) to the backup, the
            // second replaces that backup with the clean one. Saves run in the background
            // and coalesce, so wait for the first before queueing the second.
            crate::config::wait_saves().await;
            {
                let cfg = config.read().await;
                let _ = cfg.save();
            }
            crate::config::wait_saves().await;
            if was_live {
                let _ = crate::proxy::sync_wireguard(&proxy_now).await;
            }
            let wg_file = crate::proxy::wg_config_path();
            let stale = key.is_empty()
                || std::fs::read_to_string(&wg_file)
                    .map(|t| t.contains(&key))
                    .unwrap_or(false);
            if stale && !crate::proxy::is_wg_active() {
                let _ = std::fs::remove_file(&wg_file);
            }
            write_json(
                &mut stream,
                200,
                &json!({ "ok": true, "signed_in": false, "config": cfg_now }),
            )
            .await?;
        }
        ("POST", "/api/proxy/nordvpn/connect") => {
            let val: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
            let country_id = val
                .get("country_id")
                .and_then(|c| c.as_u64())
                .and_then(|c| u32::try_from(c).ok())
                .filter(|c| *c > 0);
            let res = match crate::nordvpn::saved_key() {
                None => json!({ "ok": false, "error": "not signed in" }),
                Some(key) => match crate::nordvpn::best_server(country_id).await {
                    Err(e) => json!({ "ok": false, "error": e }),
                    Ok(srv) => json!({
                        "ok": true,
                        "wg_config": crate::nordvpn::wg_config(&key, &srv),
                        "name": format!("NordVPN {}", srv.country).trim().to_string(),
                        "country": srv.country,
                        "country_code": srv.country_code,
                        "server": srv.hostname,
                    }),
                },
            };
            write_json(&mut stream, 200, &res).await?;
        }
        ("POST", "/api/proxy/test") => {
            let base_cfg = config.read().await.proxy.clone();
            let test_cfg = match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(patch) => merge_proxy_patch(&base_cfg, &patch),
                Err(_) => base_cfg,
            };
            let res = crate::proxy::test_proxy_connection(&test_cfg).await;
            write_json(&mut stream, 200, &res).await?;
        }
        ("GET", "/api/proxies/discover") => {
            let (mode, country) = discover_params(query);
            let proxies = crate::proxy::discover_public_proxies(&mode, &country).await;
            write_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "mode": mode,
                    "country": country,
                    "proxies": proxies,
                }),
            )
            .await?;
        }
        ("POST", "/api/proxies/scan") => {
            // Starts a background scan and returns at once; poll GET /api/proxies/scan.
            let (mode, country) = discover_params(query);
            let snap = crate::proxy::start_public_scan(&mode, &country);
            write_json(&mut stream, 200, &json!({ "ok": true, "scan": snap })).await?;
        }
        ("GET", "/api/proxies/scan") => {
            let snap = crate::proxy::public_scan_snapshot();
            write_json(&mut stream, 200, &json!({ "ok": true, "scan": snap })).await?;
        }
        ("POST", "/api/proxies/scan/stop") => {
            let snap = crate::proxy::stop_public_scan();
            write_json(&mut stream, 200, &json!({ "ok": true, "scan": snap })).await?;
        }
        ("GET", "/api/apps") => {
            let cfg_snap = config.read().await.clone();
            let apps = list_android_apps(&cfg_snap).await;
            write_json(
                &mut stream,
                200,
                &json!({ "apps": apps, "icon_key": icon_key() }),
            )
            .await?;
        }
        ("GET", "/api/app-icon") => {
            let pkg = parse_query_str(query, "pkg").unwrap_or_default();
            if pkg.is_empty()
                || !pkg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            {
                write_json(
                    &mut stream,
                    400,
                    &json!({ "ok": false, "error": "invalid pkg" }),
                )
                .await?;
            } else if let Some((bytes, mime)) = get_app_icon_bytes(&pkg).await {
                write_raw_cached(&mut stream, 200, mime, &bytes, "private, max-age=86400").await?;
            } else {
                write_json(
                    &mut stream,
                    404,
                    &json!({ "ok": false, "error": "icon not found" }),
                )
                .await?;
            }
        }
        ("GET", "/api/update") => {
            let force = parse_query_str(query, "force").as_deref() == Some("1");
            // `open=1`: the WebUI was just opened. Use a cached answer only if it is
            // at most UPDATE_OPEN_MAX_AGE_SECS old, so a fresh release shows up at once.
            let opened = parse_query_str(query, "open").as_deref() == Some("1");
            let channel = config.read().await.update_channel.clone();
            let info =
                check_github_update_max_age(update_cache_max_age(force, opened), &channel).await;
            write_json(&mut stream, 200, &info).await?;
        }
        ("GET", "/api/update/status") => {
            let job = read_update_job().await;
            write_json(&mut stream, 200, &job).await?;
        }
        ("POST", "/api/update/apply") => {
            if !try_begin_update_check() {
                write_json(
                    &mut stream,
                    409,
                    &json!({ "ok": false, "error": "update already in progress" }),
                )
                .await?;
            } else {
                let channel = config.read().await.update_channel.clone();
                let info = check_github_update(true, &channel).await;
                if !info.update_available
                    || info.download_url.is_empty()
                    || !info.download_url.ends_with(".zip")
                {
                    set_job("idle", 0, 0, "", "");
                    write_json(
                        &mut stream,
                        200,
                        &json!({ "ok": false, "error": "no update available" }),
                    )
                    .await?;
                } else {
                    // Flush stats to disk before the update restarts the daemon
                    stats.save_to_file(&crate::stats::stats_file());
                    set_job(
                        "downloading",
                        0,
                        info.asset_size,
                        "Starting download",
                        &info.latest_version,
                    );
                    let job_info = info.clone();
                    tokio::spawn(async move {
                        run_update_job(&job_info).await;
                    });
                    write_json(
                        &mut stream,
                        202,
                        &json!({
                            "ok": true,
                            "state": "downloading",
                            "target_version": info.latest_version
                        }),
                    )
                    .await?;
                }
            }
        }
        ("GET", _) => {
            let query_token_ok = query_token_route(method, path)
                && parse_query_str(query, "t")
                    .map(|t| token_eq(&t, &crate::config::webui_token()))
                    .unwrap_or(false);
            let token = TokenCheck {
                query_token_ok,
                peer,
                local,
            };
            serve_static(&mut stream, path, token).await?;
        }
        _ => {
            write_json(
                &mut stream,
                404,
                &json!({ "ok": false, "error": "not found" }),
            )
            .await?;
        }
    }

    Ok(())
}

/// Keys of `POST /api/config` that are incremental operations, not config fields.
const CONFIG_OP_KEYS: &[&str] = &[
    "custom_block_add",
    "custom_block_remove",
    "custom_allow_add",
    "custom_allow_remove",
    "filter_list_set",
    "filter_list_remove",
    "filter_list_add",
    "app_rule_add",
    "app_rule_remove",
    "excluded_add",
    "excluded_remove",
    "dns_direct_add",
    "dns_direct_remove",
    "firewall_set",
    "userscript_set",
    "userscript_remove",
];

/// Ops that only touch userscripts (no filter reload needed).
const USERSCRIPT_OP_KEYS: &[&str] = &["userscript_set", "userscript_remove"];

fn take_config_ops(val: &mut serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
    let mut ops = serde_json::Map::new();
    if let Some(obj) = val.as_object_mut() {
        for k in CONFIG_OP_KEYS {
            if let Some(v) = obj.remove(*k) {
                ops.insert(k.to_string(), v);
            }
        }
    }
    ops
}

/// `POST /api/config` on `cfg`: the JSON merge, then the ops. On error `cfg` may be partly
/// changed, so callers apply it to a copy.
fn apply_config_post(
    cfg: &mut Config,
    val: &serde_json::Value,
    ops: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    crate::profiles::apply(cfg, val)?;
    apply_config_ops(cfg, ops)?;
    crate::tile_pause::changed(cfg, val, ops);
    if val.get("https_uids").is_some() || val.get("https_mitm_enabled").is_some() {
        cfg.https_uids_customized = true;
    }
    Ok(())
}

/// Apply incremental edits to the live config:
/// - `custom_{block,allow}_{add,remove}`: arrays of rule strings;
/// - `filter_list_set`: `{"url", "enabled"}` toggles the list with that URL;
/// - `filter_list_remove`: URL string;
/// - `filter_list_add`: a filter list object (ignored if its URL already exists);
/// - `userscript_set`: array of userscript objects, each replacing the one with its id
///   (or added when the id is new);
/// - `userscript_remove`: array of userscript ids.
fn apply_config_ops(
    cfg: &mut Config,
    ops: &serde_json::Map<String, serde_json::Value>,
) -> Result<(), String> {
    fn strings(v: &serde_json::Value, key: &str) -> Result<Vec<String>, String> {
        v.as_array()
            .ok_or_else(|| format!("{} must be an array", key))?
            .iter()
            .map(|x| {
                x.as_str()
                    .map(|s| s.trim().to_string())
                    .ok_or_else(|| format!("{} must contain strings", key))
            })
            .filter(|r| r.as_ref().map(|s| !s.is_empty()).unwrap_or(true))
            .collect()
    }
    for (key, v) in ops {
        match key.as_str() {
            "userscript_set" => {
                let arr = v.as_array().ok_or("userscript_set must be an array")?;
                for item in arr {
                    let us: crate::config::UserScript = serde_json::from_value(item.clone())
                        .map_err(|e| format!("userscript_set: {}", e))?;
                    if us.id.trim().is_empty() {
                        return Err("userscript_set needs an id".to_string());
                    }
                    if let Some(x) = cfg.userscripts.iter_mut().find(|u| u.id == us.id) {
                        *x = us;
                    } else {
                        cfg.userscripts.push(us);
                    }
                }
            }
            "userscript_remove" => {
                let ids = strings(v, key)?;
                cfg.userscripts.retain(|u| !ids.contains(&u.id));
            }
            "custom_block_remove" | "custom_allow_remove" => {
                let del = strings(v, key)?;
                let list = if key == "custom_block_remove" {
                    &mut cfg.custom_block
                } else {
                    &mut cfg.custom_allow
                };
                list.retain(|r| !del.iter().any(|d| d == r.trim()));
            }
            _ => {}
        }
    }
    for (key, v) in ops {
        match key.as_str() {
            "custom_block_add" | "custom_allow_add" => {
                let add = strings(v, key)?;
                let list = if key == "custom_block_add" {
                    &mut cfg.custom_block
                } else {
                    &mut cfg.custom_allow
                };
                for r in add {
                    if !list.iter().any(|x| x.trim() == r) {
                        list.push(r);
                    }
                }
            }
            "app_rule_add" | "app_rule_remove" => {
                let uid = v
                    .get("uid")
                    .and_then(|u| u.as_u64())
                    .ok_or(format!("{} needs uid", key))? as u32;
                let domain = v
                    .get("domain")
                    .and_then(|d| d.as_str())
                    .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                    .filter(|d| {
                        !d.is_empty()
                            && d.len() <= 253
                            && d.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_'
                            })
                    })
                    .ok_or(format!("{} needs a valid domain", key))?;
                cfg.app_rules
                    .retain(|r| !(r.uid == uid && r.domain.eq_ignore_ascii_case(&domain)));
                if key == "app_rule_add" {
                    let action = v.get("action").and_then(|a| a.as_str()).unwrap_or("block");
                    if action != "block" && action != "allow" {
                        return Err("app_rule_add action must be block or allow".to_string());
                    }
                    if cfg.app_rules.len() >= 2000 {
                        return Err("too many per-app rules (2000)".to_string());
                    }
                    cfg.app_rules.push(crate::config::AppRule {
                        uid,
                        domain,
                        action: action.to_string(),
                    });
                }
            }
            "excluded_add" | "excluded_remove" => {
                let uid = v.as_u64().ok_or(format!("{} must be a uid", key))? as u32;
                cfg.excluded_uids.retain(|u| *u != uid);
                if key == "excluded_add" && uid >= 10_000 {
                    cfg.excluded_uids.push(uid);
                }
            }
            "dns_direct_add" | "dns_direct_remove" => {
                let uid = v.as_u64().ok_or(format!("{} must be a uid", key))? as u32;
                cfg.dns_direct_uids.retain(|u| *u != uid);
                if key == "dns_direct_add" && uid >= 10_000 {
                    cfg.dns_direct_uids.push(uid);
                }
            }
            "firewall_set" => {
                let uid = v
                    .get("uid")
                    .and_then(|u| u.as_u64())
                    .ok_or("firewall_set needs uid")? as u32;
                let b = |k: &str| v.get(k).and_then(|b| b.as_bool()).unwrap_or(false);
                let n = |k: &str| v.get(k).and_then(|b| b.as_u64()).unwrap_or(0);
                let mut rule = crate::config::FirewallRule {
                    uid,
                    pkg: crate::fw_newapps::package_of(uid).unwrap_or_default(),
                    block_wifi: b("block_wifi"),
                    block_mobile: b("block_mobile"),
                    block_roaming: b("block_roaming"),
                    block_lan: b("block_lan"),
                    sched_days: n("sched_days").min(0x7f) as u8,
                    sched_start: n("sched_start").min(1439) as u16,
                    sched_end: n("sched_end").min(1439) as u16,
                };
                rule.sanitize();
                cfg.firewall_rules.retain(|r| r.uid != uid);
                if rule.blocks_any() && uid >= 10_000 {
                    cfg.firewall_rules.push(rule);
                }
            }
            "filter_list_set" => {
                let url = v
                    .get("url")
                    .and_then(|u| u.as_str())
                    .ok_or("filter_list_set needs url")?;
                let enabled = v
                    .get("enabled")
                    .and_then(|e| e.as_bool())
                    .ok_or("filter_list_set needs enabled")?;
                let l = cfg
                    .filter_lists
                    .iter_mut()
                    .find(|l| l.url == url)
                    .ok_or("filter list not found")?;
                l.enabled = enabled;
            }
            "filter_list_remove" => {
                let url = v.as_str().ok_or("filter_list_remove must be a URL")?;
                cfg.filter_lists.retain(|l| l.url != url);
            }
            "filter_list_add" => {
                let l: crate::config::FilterList = serde_json::from_value(v.clone())
                    .map_err(|e| format!("filter_list_add: {}", e))?;
                if l.url.trim().is_empty() || l.name.trim().is_empty() {
                    return Err("filter_list_add needs name and url".to_string());
                }
                if !cfg.filter_lists.iter().any(|x| x.url == l.url) {
                    cfg.filter_lists.push(l);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// How long `POST /api/config` waits for a WireGuard rules refresh before it answers anyway
/// (the refresh then finishes in the background and the answer says `wg_pending`).
const WG_RULES_RESPONSE_WAIT: std::time::Duration = std::time::Duration::from_secs(3);

/// Runs the (coalesced) WireGuard rules refresh, waiting at most `WG_RULES_RESPONSE_WAIT`.
/// Ok(true) = applied, Ok(false) = still running in the background, Err = it failed.
async fn apply_wg_rules_bounded() -> Result<bool, String> {
    let task = tokio::spawn(async {
        let r = crate::proxy::apply_wireguard_rules().await;
        if let Err(e) = &r {
            eprintln!("[proxy] WireGuard rules refresh failed: {}", e);
        }
        r
    });
    match tokio::time::timeout(WG_RULES_RESPONSE_WAIT, task).await {
        Ok(Ok(r)) => r.map(|_| true),
        Ok(Err(e)) => Err(format!("rules refresh task failed: {}", e)),
        Err(_) => Ok(false),
    }
}

/// A rules refresh failed: put the routing fields back to `prev`, unless a newer change was
/// saved meanwhile (then that one stands). Returns the config as it is now.
async fn rollback_wg_rule_fields(
    config: &crate::config::SharedConfig,
    prev: &crate::config::ProxyConfig,
    attempted: &crate::config::ProxyConfig,
) -> Config {
    let mut cfg = config.write().await;
    if crate::proxy::wg_rule_fields_eq(&cfg.proxy, attempted) {
        crate::proxy::copy_wg_rule_fields(&mut cfg.proxy, prev);
        let _ = cfg.save();
    }
    cfg.clone()
}

/// `POST /api/proxy/toggle` (v1.0.129): saves `next` (and the active profile id) BEFORE it runs
/// `sync`, because wireguard.sh reads the routing settings from the saved config. When a wanted
/// WireGuard tunnel cannot start, the settings stay saved with `enabled = false` (as before).
/// Returns the active profile id.
async fn persist_then_sync<S, F, Fut>(
    config: &crate::config::SharedConfig,
    next: crate::config::ProxyConfig,
    active_id: Option<String>,
    save: S,
    sync: F,
) -> Result<String, String>
where
    S: Fn(&Config),
    F: FnOnce(crate::config::ProxyConfig) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let want_wg = next.enabled && next.protocol.eq_ignore_ascii_case("wireguard");
    let active = {
        let mut cfg = config.write().await;
        cfg.proxy = next.clone();
        if let Some(id) = active_id {
            cfg.active_proxy_id = id;
        }
        let saved: &Config = &cfg;
        save(saved);
        cfg.active_proxy_id.clone()
    };
    match sync(next.clone()).await {
        Err(err) if want_wg => {
            let mut cfg = config.write().await;
            // Only switch off what this call switched on (a newer change stands).
            if serde_json::to_value(&cfg.proxy).ok() == serde_json::to_value(&next).ok() {
                cfg.proxy.enabled = false;
                let saved: &Config = &cfg;
                save(saved);
            }
            Err(err)
        }
        _ => Ok(active),
    }
}

fn merge_proxy_patch(
    base: &crate::config::ProxyConfig,
    patch: &serde_json::Value,
) -> crate::config::ProxyConfig {
    if let Ok(mut curr_val) = serde_json::to_value(base) {
        if let (Some(co), Some(po)) = (curr_val.as_object_mut(), patch.as_object()) {
            for (k, v) in po {
                co.insert(k.clone(), v.clone());
            }
        }
        if let Ok(merged) = serde_json::from_value(curr_val) {
            return merged;
        }
    }
    base.clone()
}

/// Best-effort async reload of module iptables rules when running as root on Android.
pub(crate) fn trigger_iptables_reload() {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let script = Path::new("/data/adb/modules/ihateads/scripts/iptables.sh");
    if !script.exists() {
        return;
    }
    tokio::spawn(async move {
        let _ = crate::proc_run::output(
            crate::proc_run::cmd(
                "sh",
                ["/data/adb/modules/ihateads/scripts/iptables.sh", "reload"],
            ),
            crate::proc_run::SCRIPT_TIMEOUT,
        )
        .await;
    });
}

const CACERT_SCRIPT: &str = "/data/adb/modules/ihateads/scripts/cacert.sh";
const IPTABLES_SCRIPT_PATH: &str = "/data/adb/modules/ihateads/scripts/iptables.sh";

/// Issue #17: did this config change flip `system_ca_trust`?
pub(crate) fn ca_trust_changed(prev: bool, updated: &Config) -> bool {
    prev != updated.system_ca_trust
}

/// The ordered steps for a `system_ca_trust` change (issue #17), as (script, arg) pairs.
/// Off: drop the HTTPS MITM redirect FIRST (iptables.sh reads the new setting), then remove
/// the IHateAds CA, its tmpfs overlays and the CT changes. On: install the CA first, then
/// reload the redirect, so a browser is never sent to the MITM proxy without trusting it.
pub(crate) fn ca_trust_change_steps(enabled: bool) -> [(&'static str, &'static str); 2] {
    if enabled {
        [(CACERT_SCRIPT, ""), (IPTABLES_SCRIPT_PATH, "reload")]
    } else {
        [
            (IPTABLES_SCRIPT_PATH, "reload"),
            (CACERT_SCRIPT, "--remove"),
        ]
    }
}

/// Serializes live CA trust changes (issue #17). Without it a quick OFF -> ON could run the
/// ON injection before the OFF `--remove`, leaving trust "on" with the MITM redirect live but
/// no CA installed (broken TLS in browsers).
pub(crate) fn ca_trust_change_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Generation of the newest requested CA trust change; an older queued change is skipped
/// because the newer one (which runs after it, under the same lock) supersedes it.
static CA_TRUST_CHANGE_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Apply a `system_ca_trust` change live (no reboot), in the background, as root only.
pub(crate) fn apply_ca_trust_change(enabled: bool) {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let my_gen = CA_TRUST_CHANGE_GEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    tokio::spawn(async move {
        let _guard = ca_trust_change_lock().lock().await;
        if CA_TRUST_CHANGE_GEN.load(std::sync::atomic::Ordering::SeqCst) != my_gen {
            // A newer change was requested meanwhile; it runs next and sets the final state.
            return;
        }
        for (script, arg) in ca_trust_change_steps(enabled) {
            if !Path::new(script).exists() {
                continue;
            }
            let mut cmd = tokio::process::Command::new("sh");
            cmd.arg(script);
            if !arg.is_empty() {
                cmd.arg(arg);
            }
            // cacert.sh waits up to 3 min for a running injection; never hang here forever.
            // On timeout the whole process group is killed (proc_run), never left orphaned.
            if let Err(e) = crate::proc_run::status(cmd, Duration::from_secs(240)).await {
                eprintln!("[ca] {} {} failed: {}", script, arg, e);
            }
        }
        eprintln!(
            "[ca] system CA trust {} (issue #17)",
            if enabled {
                "enabled: IHateAds CA installed"
            } else {
                "disabled: IHateAds CA and CT changes removed"
            }
        );
    });
}

/// Forgets the cached app names, so the next lookup reads the app list again (called when
/// `packages.list` changed: an uninstalled app's uid can be reused by another app).
pub fn invalidate_app_cache() {
    if let Some(cache) = UID_APP_CACHE.get() {
        if let Ok(mut map) = cache.lock() {
            map.clear();
        }
    }
}

/// `uid -> {package, label}` for the given app UIDs (issue #15). Unknown UIDs get "UID n".
async fn app_labels(uids: &[u32]) -> serde_json::Map<String, serde_json::Value> {
    let mut out = serde_json::Map::new();
    if uids.is_empty() {
        return out;
    }
    let needs_populate = {
        let cache = UID_APP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        cache.lock().map(|m| m.is_empty()).unwrap_or(true)
    };
    if needs_populate {
        let _ = list_android_apps(&Config::default()).await;
    }
    let cache = UID_APP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let guard = cache.lock().ok();
    for &uid in uids {
        if out.contains_key(&uid.to_string()) {
            continue;
        }
        let (package, label) = guard
            .as_ref()
            .and_then(|m| m.get(&uid).or_else(|| m.get(&(uid % 100_000))))
            .cloned()
            .unwrap_or_else(|| (format!("uid.{}", uid), format!("UID {}", uid)));
        out.insert(
            uid.to_string(),
            json!({ "package": package, "label": label }),
        );
    }
    out
}

/// The plain domain a simple custom rule targets (`example.com`, `||example.com^`,
/// `@@||example.com^`), or None for anything more complex (paths, cosmetic, modifiers).
fn custom_rule_domain(rule: &str) -> Option<String> {
    let r = rule.trim();
    let r = r.strip_prefix("@@").unwrap_or(r);
    let r = r.strip_prefix("||").unwrap_or(r);
    let r = r.strip_suffix('^').unwrap_or(r);
    let r = r.trim_end_matches('.');
    if r.is_empty()
        || !r
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(r.to_ascii_lowercase())
}

/// Minimal %XX decoder for query-string values.
pub(crate) fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn enrich_top_apps(top_apps: &[crate::stats::AppStatEntry]) -> Vec<serde_json::Value> {
    if top_apps.is_empty() {
        return Vec::new();
    }
    let needs_populate = {
        let cache = UID_APP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        cache.lock().map(|m| m.is_empty()).unwrap_or(true)
    };
    if needs_populate {
        let _ = list_android_apps(&Config::default()).await;
    }
    let cache = UID_APP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let guard = cache.lock().ok();
    top_apps
        .iter()
        .map(|entry| {
            let (package, label) = guard
                .as_ref()
                .and_then(|m| m.get(&entry.uid))
                .cloned()
                .unwrap_or_else(|| (format!("uid.{}", entry.uid), format!("UID {}", entry.uid)));
            json!({
                "uid": entry.uid,
                "package": package,
                "label": label,
                "blocked": entry.blocked,
                "total": entry.total,
            })
        })
        .collect()
}

async fn list_android_apps(cfg: &Config) -> Vec<AppInfo> {
    let mitm_uids: HashSet<u32> = cfg.https_uids.iter().copied().collect();
    let excluded_uids: HashSet<u32> = cfg.excluded_uids.iter().copied().collect();
    let vpn_inc_uids: HashSet<u32> = cfg.proxy.vpn_include_uids.iter().copied().collect();
    let gaming_uids: HashSet<u32> = cfg.gaming_uids.iter().copied().collect();
    let fw_map: HashMap<u32, (bool, bool)> = cfg
        .firewall_rules
        .iter()
        .map(|r| (r.uid, (r.block_wifi, r.block_mobile)))
        .collect();

    let (output, output_3p) = tokio::join!(
        crate::proc_run::output(
            crate::proc_run::cmd("pm", ["list", "packages", "-f", "-U"]),
            crate::proc_run::TOOL_TIMEOUT
        ),
        crate::proc_run::output(
            crate::proc_run::cmd("pm", ["list", "packages", "-3"]),
            crate::proc_run::TOOL_TIMEOUT
        )
    );

    let mut third_party: HashSet<String> = HashSet::new();
    if let Ok(out3) = output_3p {
        if out3.status.success() {
            let s3 = String::from_utf8_lossy(&out3.stdout);
            for line in s3.lines() {
                if let Some(p) = line.trim().strip_prefix("package:") {
                    if !p.is_empty() {
                        third_party.insert(p.to_string());
                    }
                }
            }
        }
    }

    let mut apps = Vec::new();
    let mut path_updates: Vec<(String, String)> = Vec::new();
    let mut uid_updates: Vec<(u32, String, String)> = Vec::new();

    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            // Format: "package:/data/app/.../base.apk=com.example.app uid:10234"
            let mut pkg = None;
            let mut apk = None;
            let mut uid = None;
            for tok in line.split_whitespace() {
                if let Some(rest) = tok.strip_prefix("package:") {
                    if let Some((path, p)) = rest.rsplit_once('=') {
                        apk = Some(path.to_string());
                        pkg = Some(p.to_string());
                    } else {
                        pkg = Some(rest.to_string());
                    }
                } else if let Some(u) = tok.strip_prefix("uid:") {
                    uid = u.split(',').next().and_then(|s| s.parse::<u32>().ok());
                }
            }
            if let (Some(package), Some(u)) = (pkg, uid) {
                let is_system = if !third_party.is_empty() {
                    !third_party.contains(&package)
                } else {
                    !apk.as_deref().unwrap_or("").starts_with("/data/app/")
                };
                if let Some(path) = apk {
                    path_updates.push((package.clone(), path));
                }
                let label = app_label(&package);
                uid_updates.push((u, package.clone(), label.clone()));
                let (block_wifi, block_mobile) = fw_map.get(&u).copied().unwrap_or((false, false));
                apps.push(AppInfo {
                    package,
                    label,
                    uid: u,
                    mitm: mitm_uids.contains(&u),
                    excluded: excluded_uids.contains(&u),
                    block_wifi,
                    block_mobile,
                    vpn_include: vpn_inc_uids.contains(&u),
                    gaming: gaming_uids.contains(&u),
                    is_system,
                });
            }
        }
    }

    if !path_updates.is_empty() {
        let cache = APK_PATH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut map) = cache.lock() {
            for (pkg, path) in path_updates {
                map.insert(pkg, path);
            }
        }
    }
    if !uid_updates.is_empty() {
        let ucache = UID_APP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut map) = ucache.lock() {
            for (u, pkg, lbl) in uid_updates {
                // Newest scan wins: Android reuses the uid of an uninstalled app.
                map.insert(u, (pkg, lbl));
            }
        }
    }

    apps.sort_by(|a, b| {
        let a_active =
            a.mitm || a.excluded || a.block_wifi || a.block_mobile || a.vpn_include || a.gaming;
        let b_active =
            b.mitm || b.excluded || b.block_wifi || b.block_mobile || b.vpn_include || b.gaming;
        b_active
            .cmp(&a_active)
            .then_with(|| {
                a.label
                    .to_ascii_lowercase()
                    .cmp(&b.label.to_ascii_lowercase())
            })
            .then_with(|| a.package.cmp(&b.package))
    });
    apps
}

fn webroot_dir() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_WEBROOT") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return pb;
        }
    }
    let module_webroot = PathBuf::from("/data/adb/modules/ihateads/webroot");
    if module_webroot.is_dir() {
        return module_webroot;
    }
    PathBuf::from("./module/webroot")
}

/// Android root-manager / WebUI host apps whose UID may read the WebUI token from
/// the daemon-served index page (KernelSU, KernelSU Next, SukiSU, APatch, Magisk
/// variants, KsuWebUI standalone and MMRL). Keep in sync with `API_TRUSTED_PACKAGES` in
/// `module/scripts/iptables.sh`, which lets the same apps through the WebUI access gate.
const TOKEN_TRUSTED_PACKAGES: &[&str] = &[
    "me.weishu.kernelsu",
    "com.rifsxd.ksunext",
    "com.sukisu.ultra",
    "com.sukisu.nova",
    "org.bakasu.bakasu",
    "com.resukisu.resukisu",
    "me.bmax.apatch",
    "com.topjohnwu.magisk",
    "io.github.vvb2060.magisk",
    "io.github.huskydg.magisk",
    "io.github.a13e300.ksuwebui",
    "com.dergoogler.mmrl",
    "com.dergoogler.mmrl.wx",
];

/// UIDs of the trusted manager apps, re-read only when `packages.list` changes. Blocking.
fn trusted_manager_uids() -> HashSet<u32> {
    type Cached = Option<(std::time::SystemTime, HashSet<u32>)>;
    static CACHE: std::sync::Mutex<Cached> = std::sync::Mutex::new(None);
    let mtime = std::fs::metadata("/data/system/packages.list")
        .and_then(|m| m.modified())
        .ok();
    if let (Some(mtime), Ok(guard)) = (mtime, CACHE.lock()) {
        if let Some((at, uids)) = guard.as_ref() {
            if *at == mtime {
                return uids.clone();
            }
        }
    }
    let uids = read_trusted_manager_uids();
    if let (Some(mtime), Ok(mut guard)) = (mtime, CACHE.lock()) {
        if !uids.is_empty() {
            *guard = Some((mtime, uids.clone()));
        }
    }
    uids
}

fn read_trusted_manager_uids() -> HashSet<u32> {
    let mut uids = HashSet::new();
    if let Ok(list) = std::fs::read_to_string("/data/system/packages.list") {
        for line in list.lines() {
            let mut cols = line.split_whitespace();
            if let (Some(pkg), Some(uid)) = (cols.next(), cols.next()) {
                if TOKEN_TRUSTED_PACKAGES.contains(&pkg) {
                    if let Ok(u) = uid.parse::<u32>() {
                        uids.insert(u);
                    }
                }
            }
        }
    }
    uids
}

/// Decide whether the local client behind `peer` may receive the WebUI token embedded
/// in index.html. Only root, system, shell and the root-manager apps get it
/// automatically; a browser opened through the module's Action button carries the
/// token in `?t=` instead, and KernelSU/APatch/MMRL read it through `ksu.exec`.
///
/// This decision fails CLOSED: whenever the client cannot be attributed with
/// certainty (no exact socket row, unreadable `/proc`, unreadable `packages.list`)
/// the page is served without the token. It only ever withholds the token; it never
/// blocks the page, DNS or any traffic, so it cannot cut the device's internet.
async fn peer_may_receive_token(
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
) -> bool {
    // Non-root dev/desktop runs: /proc UID attribution is meaningless, keep old behaviour.
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 {
        return true;
    }
    let (Some(peer), Some(local)) = (peer, local) else {
        return false;
    };
    // The client's socket: local end = `peer`, remote end = our listener address.
    let Some(uid) = crate::sockdiag::tcp_uid_async(peer, local).await else {
        return false;
    };
    if uid_may_receive_token(uid, &HashSet::new()) {
        return true;
    }
    tokio::task::spawn_blocking(move || uid_may_receive_token(uid, &trusted_manager_uids()))
        .await
        .unwrap_or(false)
}

fn uid_may_receive_token(uid: u32, trusted: &HashSet<u32>) -> bool {
    let app_id = uid % 100_000;
    if matches!(app_id, 0 | 1000 | 2000) {
        return true;
    }
    // An empty set (packages.list unreadable) trusts nobody.
    trusted.contains(&uid)
}

/// Constant-time comparison for the WebUI token.
fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() || b.is_empty() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// What decides whether a served page may carry the WebUI token. Checked only for HTML.
struct TokenCheck {
    query_token_ok: bool,
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
}

impl TokenCheck {
    async fn allowed(&self) -> bool {
        self.query_token_ok || peer_may_receive_token(self.peer, self.local).await
    }
}

async fn serve_static(
    stream: &mut ApiStream,
    req_path: &str,
    token: TokenCheck,
) -> std::io::Result<()> {
    let rel = if req_path == "/" || req_path.is_empty() {
        "index.html"
    } else {
        req_path.trim_start_matches('/')
    };

    let mut safe_rel = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(c) => safe_rel.push(c),
            Component::CurDir => {}
            _ => {
                write_json(stream, 403, &json!({ "ok": false, "error": "forbidden" })).await?;
                return Ok(());
            }
        }
    }

    let full = webroot_dir().join(&safe_rel);
    match tokio::fs::read(&full).await {
        Ok(bytes) => {
            let mime = guess_mime(&full);
            let is_html = mime.starts_with("text/html");
            if is_html && !token.allowed().await {
                write_raw(stream, 200, mime, &bytes).await
            } else if is_html {
                let html = inject_webui_token(
                    &String::from_utf8_lossy(&bytes),
                    &crate::config::webui_token(),
                );
                write_raw(stream, 200, mime, html.as_bytes()).await
            } else {
                write_raw(stream, 200, mime, &bytes).await
            }
        }
        Err(_) => write_json(stream, 404, &json!({ "ok": false, "error": "not found" })).await,
    }
}

/// Puts the WebUI token into the served page as `<meta name="ihateads-token">` (app.js reads
/// it). A meta tag, not an inline script: the page's Content-Security-Policy allows no inline
/// script besides its own hashed ones.
fn inject_webui_token(html: &str, token: &str) -> String {
    let token: String = token.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    let meta = format!("<meta name=\"ihateads-token\" content=\"{token}\">");
    if html.contains("</head>") {
        html.replacen("</head>", &format!("{meta}</head>"), 1)
    } else {
        // Pages without a </head> tag
        format!("{html}\n{meta}")
    }
}

fn guess_mime(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn parse_query_usize(query: Option<&str>, key: &str) -> Option<usize> {
    parse_query_str(query, key)?.parse().ok()
}

/// `mode` (sni|socks5|http, default sni) and `country` (letters only, default ALL) of a
/// proxy discovery request.
fn discover_params(query: Option<&str>) -> (String, String) {
    let raw_mode = parse_query_str(query, "mode")
        .unwrap_or_else(|| "sni".to_string())
        .to_ascii_lowercase();
    let mode = match raw_mode.as_str() {
        "sni" | "socks5" | "http" => raw_mode,
        _ => "sni".to_string(),
    };
    let raw_country: String = parse_query_str(query, "country")
        .unwrap_or_else(|| "ALL".to_string())
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .take(8)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let country = if raw_country.is_empty() {
        "ALL".to_string()
    } else {
        raw_country
    };
    (mode, country)
}

fn parse_query_str(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

async fn write_json<T: Serialize>(
    stream: &mut ApiStream,
    status: u16,
    value: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_raw(stream, status, "application/json; charset=utf-8", &body).await
}

async fn write_raw(
    stream: &mut ApiStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write_raw_cached(stream, status, content_type, body, "no-cache").await
}

async fn write_raw_cached(
    stream: &mut ApiStream,
    status: u16,
    content_type: &str,
    body: &[u8],
    cache_control: &str,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let cors_hdrs = match stream.cors_origin.as_deref() {
        Some(orig) => format!(
            "Access-Control-Allow-Origin: {}\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-WebUI-Token\r\n",
            orig
        ),
        None => "Vary: Origin\r\n".to_string(),
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: {}\r\n{}Connection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len(),
        cache_control,
        cors_hdrs
    );
    // A client that stops reading must not hold a connection slot (and the port) forever.
    let write = async {
        stream.inner.write_all(header.as_bytes()).await?;
        if !body.is_empty() {
            stream.inner.write_all(body).await?;
        }
        stream.inner.flush().await
    };
    match tokio::time::timeout(API_WRITE_TIMEOUT, write).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "response write timed out",
        )),
    }
}

/// Longest time one API response may take to be written to the client.
const API_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------
// DNS Benchmark & Leak Test (#56)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct BenchmarkResult {
    samples: usize,
    id: String,
    name: String,
    endpoint: String,
    avg_ms: u32,
    min_ms: u32,
    max_ms: u32,
    ok: bool,
    recommended: bool,
}

#[derive(Debug, Clone, Serialize)]
struct LeakCheck {
    name: String,
    ok: bool,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct LeakTestReport {
    ok: bool,
    status: String,
    upstream_mode: String,
    upstream_dns: String,
    resolver_ips: Vec<String>,
    ipv4_intercept: bool,
    ipv6_tproxy: bool,
    dot_blocked: bool,
    private_dns_mode: String,
    checks: Vec<LeakCheck>,
}

struct BenchProvider {
    id: &'static str,
    name: &'static str,
    ip: &'static str,
    host: &'static str,
    doh_endpoint: &'static str,
    doh_path: &'static str,
    dot_endpoint: &'static str,
    plain_endpoint: Option<&'static str>,
}

const BENCH_PROVIDERS: &[BenchProvider] = &[
    BenchProvider {
        id: "cloudflare",
        name: "Cloudflare",
        ip: "1.1.1.1",
        host: "cloudflare-dns.com",
        doh_endpoint: "https://cloudflare-dns.com/dns-query",
        doh_path: "/dns-query",
        dot_endpoint: "tls://1.1.1.1:853",
        plain_endpoint: Some("1.1.1.1:53"),
    },
    BenchProvider {
        id: "google",
        name: "Google DNS",
        ip: "8.8.8.8",
        host: "dns.google",
        doh_endpoint: "https://dns.google/dns-query",
        doh_path: "/dns-query",
        dot_endpoint: "tls://dns.google:853",
        plain_endpoint: Some("8.8.8.8:53"),
    },
    BenchProvider {
        id: "adguard",
        name: "AdGuard DNS",
        ip: "94.140.14.14",
        host: "dns.adguard-dns.com",
        doh_endpoint: "https://dns.adguard-dns.com/dns-query",
        doh_path: "/dns-query",
        dot_endpoint: "tls://dns.adguard-dns.com:853",
        plain_endpoint: Some("94.140.14.14:53"),
    },
    BenchProvider {
        id: "quad9",
        name: "Quad9",
        ip: "9.9.9.9",
        host: "dns.quad9.net",
        doh_endpoint: "https://dns.quad9.net/dns-query",
        doh_path: "/dns-query",
        dot_endpoint: "tls://dns.quad9.net:853",
        plain_endpoint: Some("9.9.9.9:53"),
    },
    BenchProvider {
        id: "mullvad",
        name: "Mullvad DNS",
        ip: "194.242.2.3",
        host: "adblock.dns.mullvad.net",
        doh_endpoint: "https://adblock.dns.mullvad.net/dns-query",
        doh_path: "/dns-query",
        dot_endpoint: "tls://adblock.dns.mullvad.net:853",
        plain_endpoint: None,
    },
];

const BENCH_DOMAINS: &[&str] = &["example.com", "cloudflare.com", "github.com"];

fn build_dns_query(txid: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        if !label.is_empty() && label.len() <= 63 {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

fn make_tls_connector() -> TlsConnector {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(tls_cfg))
}

#[path = "auto_dns.rs"]
pub(crate) mod auto_dns;
async fn run_dns_benchmark(mode: &str, only: Option<&[String]>) -> Vec<BenchmarkResult> {
    let connector = make_tls_connector();
    let mut handles = Vec::new();

    for p in BENCH_PROVIDERS {
        if only.is_some_and(|ids| !ids.iter().any(|id| id == p.id)) {
            continue;
        }
        let endpoint = match mode {
            "dot" => p.dot_endpoint.to_string(),
            "plain" => match p.plain_endpoint {
                Some(ep) => ep.to_string(),
                None => continue,
            },
            _ => p.doh_endpoint.to_string(),
        };
        let mode_owned = mode.to_string();
        let conn = connector.clone();
        let id = p.id;
        let name = p.name;
        let ip = p.ip;
        let host = p.host;
        let path = p.doh_path;

        handles.push(tokio::spawn(async move {
            let samples = match mode_owned.as_str() {
                "dot" => bench_dot(conn, ip, host).await,
                "plain" => bench_plain(ip).await,
                _ => bench_doh(conn, ip, host, path).await,
            };
            if samples.is_empty() {
                BenchmarkResult {
                    samples: samples.len(),
                    id: id.to_string(),
                    name: name.to_string(),
                    endpoint,
                    avg_ms: 0,
                    min_ms: 0,
                    max_ms: 0,
                    ok: false,
                    recommended: false,
                }
            } else {
                let sum: u64 = samples.iter().map(|&v| v as u64).sum();
                let avg_ms = ((sum as f64) / (samples.len() as f64)).round() as u32;
                let min_ms = *samples.iter().min().unwrap_or(&0);
                let max_ms = *samples.iter().max().unwrap_or(&0);
                BenchmarkResult {
                    samples: samples.len(),
                    id: id.to_string(),
                    name: name.to_string(),
                    endpoint,
                    avg_ms,
                    min_ms,
                    max_ms,
                    ok: true,
                    recommended: false,
                }
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }

    results.sort_by(|a, b| {
        b.ok.cmp(&a.ok)
            .then_with(|| a.avg_ms.cmp(&b.avg_ms))
            .then_with(|| a.name.cmp(&b.name))
    });
    if let Some(first) = results.first_mut() {
        if first.ok {
            first.recommended = true;
        }
    }
    results
}

async fn bench_doh(connector: TlsConnector, ip: &str, host: &str, path: &str) -> Vec<u32> {
    let addr = format!("{}:443", ip);
    let tcp =
        match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                s
            }
            _ => return Vec::new(),
        };
    let Ok(sni) = ServerName::try_from(host.to_string()) else {
        return Vec::new();
    };
    let mut tls = match tokio::time::timeout(
        Duration::from_millis(2500),
        connector.connect(sni, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return Vec::new(),
    };

    let mut samples = Vec::with_capacity(BENCH_DOMAINS.len());
    for (i, domain) in BENCH_DOMAINS.iter().enumerate() {
        let query = build_dns_query(0x5100 + i as u16, domain, 1);
        let req_hdr = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            path,
            host,
            query.len()
        );
        let started = Instant::now();
        let ok = tokio::time::timeout(Duration::from_millis(2500), async {
            tls.write_all(req_hdr.as_bytes()).await?;
            tls.write_all(&query).await?;
            tls.flush().await?;
            read_http1_response(&mut tls).await
        })
        .await;
        match ok {
            Ok(Ok(true)) => {
                samples.push(started.elapsed().as_millis().max(1) as u32);
            }
            _ => break,
        }
    }
    samples
}

async fn read_http1_response<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> std::io::Result<bool> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(false);
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16384 {
            return Ok(false);
        }
    };
    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let status_ok = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .map(|c| (200..300).contains(&c))
        .unwrap_or(false);

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in header_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body_start = header_end + 4;
    if let Some(cl) = content_length {
        // Only the status matters: read at most 64 KiB of body, whatever the length says.
        let want = body_start.saturating_add(cl).min(65536);
        while buf.len() < want {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    } else if chunked {
        while !buf[body_start..].windows(5).any(|w| w == b"0\r\n\r\n") {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > 65536 {
                break;
            }
        }
    }
    Ok(status_ok)
}

async fn bench_dot(connector: TlsConnector, ip: &str, host: &str) -> Vec<u32> {
    let addr = format!("{}:853", ip);
    let tcp =
        match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(&addr)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                s
            }
            _ => return Vec::new(),
        };
    let Ok(sni) = ServerName::try_from(host.to_string()) else {
        return Vec::new();
    };
    let mut tls = match tokio::time::timeout(
        Duration::from_millis(2500),
        connector.connect(sni, tcp),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return Vec::new(),
    };

    let mut samples = Vec::with_capacity(BENCH_DOMAINS.len());
    for (i, domain) in BENCH_DOMAINS.iter().enumerate() {
        let query = build_dns_query(0x5200 + i as u16, domain, 1);
        let len_prefix = (query.len() as u16).to_be_bytes();
        let started = Instant::now();
        let ok = tokio::time::timeout(Duration::from_millis(2500), async {
            tls.write_all(&len_prefix).await?;
            tls.write_all(&query).await?;
            tls.flush().await?;
            let mut rlen = [0u8; 2];
            tls.read_exact(&mut rlen).await?;
            let n = u16::from_be_bytes(rlen) as usize;
            let mut rbuf = vec![0u8; n];
            tls.read_exact(&mut rbuf).await?;
            Ok::<bool, std::io::Error>(n >= 12)
        })
        .await;
        match ok {
            Ok(Ok(true)) => {
                samples.push(started.elapsed().as_millis().max(1) as u32);
            }
            _ => break,
        }
    }
    samples
}

async fn bench_plain(ip: &str) -> Vec<u32> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return Vec::new();
    };
    let target = format!("{}:53", ip);
    let mut samples = Vec::with_capacity(BENCH_DOMAINS.len());
    let mut buf = [0u8; 512];
    for (i, domain) in BENCH_DOMAINS.iter().enumerate() {
        let query = build_dns_query(0x5300 + i as u16, domain, 1);
        let started = Instant::now();
        if sock.send_to(&query, &target).await.is_err() {
            continue;
        }
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(2500), sock.recv_from(&mut buf)).await
        {
            if n >= 12 {
                samples.push(started.elapsed().as_millis().max(1) as u32);
            }
        }
    }
    samples
}

async fn run_dns_leak_test(cfg: &Config) -> LeakTestReport {
    let dns_addr = format!("127.0.0.1:{}", cfg.dns_port);

    // Query both TXT resolver-identity endpoints through local ihateadsd concurrently
    let q1 = query_txt_ips(&dns_addr, "o-o.myaddr.l.google.com", 0x6101);
    let q2 = query_txt_ips(&dns_addr, "whoami.ds.akahelp.net", 0x6102);
    let fw = check_firewall_state();
    let vpn6 = check_vpn_ipv6(cfg);
    let (ips1, ips2, (ipv4_intercept, ipv6_tproxy, dot_blocked, private_dns_mode), vpn6) =
        tokio::join!(q1, q2, fw, vpn6);

    let mut seen = HashSet::new();
    let mut resolver_ips = Vec::new();
    for ip in ips1.into_iter().chain(ips2) {
        if seen.insert(ip.clone()) {
            resolver_ips.push(ip);
        }
    }

    let status = if !cfg.enabled || !ipv4_intercept {
        "leaking".to_string()
    } else if ipv4_intercept && ipv6_tproxy && dot_blocked && !resolver_ips.is_empty() {
        "protected".to_string()
    } else {
        "warning".to_string()
    };

    let mut checks = vec![
        LeakCheck {
            name: "IPv4 Redirect".to_string(),
            ok: ipv4_intercept,
            detail: if ipv4_intercept {
                format!("IHATEADS_DNS active -> 127.0.0.1:{}", cfg.dns_port)
            } else {
                "IHATEADS_DNS NAT chain not active".to_string()
            },
        },
        LeakCheck {
            name: "IPv6 TPROXY".to_string(),
            ok: ipv6_tproxy,
            detail: if ipv6_tproxy {
                format!("IHATEADS_DNS6T mangle active -> [::1]:{}", cfg.dns6_port)
            } else {
                "IHATEADS_DNS6T IPv6 TPROXY chain not active".to_string()
            },
        },
        LeakCheck {
            name: "DoT 853 Blocked".to_string(),
            ok: dot_blocked,
            detail: if dot_blocked {
                format!("Port 853 blocked (Private DNS: {})", private_dns_mode)
            } else {
                format!(
                    "IHATEADS_DOT not active (Private DNS: {})",
                    private_dns_mode
                )
            },
        },
        LeakCheck {
            name: "Resolver Check".to_string(),
            ok: !resolver_ips.is_empty(),
            detail: if resolver_ips.is_empty() {
                "No egress resolver IP returned".to_string()
            } else {
                format!("Egress via {}", resolver_ips.join(", "))
            },
        },
    ];
    // v1.0.147: with the WireGuard VPN on, IPv6 must go through the tunnel or be blocked,
    // otherwise IPv6 sites see the real address.
    let mut status = status;
    if let Some((ok, detail)) = vpn6 {
        if !ok && status == "protected" {
            status = "warning".to_string();
        }
        checks.push(LeakCheck {
            name: "VPN IPv6".to_string(),
            ok,
            detail,
        });
    }

    LeakTestReport {
        ok: true,
        status,
        upstream_mode: cfg.upstream_mode.clone(),
        upstream_dns: cfg.upstream_dns.clone(),
        resolver_ips,
        ipv4_intercept,
        ipv6_tproxy,
        dot_blocked,
        private_dns_mode,
        checks,
    }
}

async fn query_txt_ips(dns_addr: &str, domain: &str, txid: u16) -> Vec<String> {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
        return Vec::new();
    };
    let query = build_dns_query(txid, domain, 16); // QTYPE=TXT
    if sock.send_to(&query, dns_addr).await.is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1024];
    let Ok(Ok((n, _))) =
        tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await
    else {
        return Vec::new();
    };
    extract_txt_ips(&buf[..n])
}

fn extract_txt_ips(pkt: &[u8]) -> Vec<String> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name_api(pkt, off).saturating_add(4);
    }
    let mut ips = Vec::new();
    for _ in 0..ancount {
        if off >= pkt.len() {
            break;
        }
        off = skip_dns_name_api(pkt, off);
        if off + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rdlen = u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]) as usize;
        off += 10;
        if off + rdlen > pkt.len() {
            break;
        }
        if rtype == 16 {
            // TXT RDATA: sequence of <len><text>
            let end = off + rdlen;
            let mut p = off;
            while p < end {
                let slen = pkt[p] as usize;
                p += 1;
                if p + slen > end {
                    break;
                }
                let s = String::from_utf8_lossy(&pkt[p..p + slen]);
                for tok in s.split_whitespace() {
                    let clean = tok.trim_matches(|c: char| c == '"' || c == ',' || c == ';');
                    if clean.parse::<IpAddr>().is_ok() && !ips.contains(&clean.to_string()) {
                        ips.push(clean.to_string());
                    }
                }
                p += slen;
            }
        }
        off += rdlen;
    }
    ips
}

fn skip_dns_name_api(pkt: &[u8], mut off: usize) -> usize {
    let mut jumps = 0;
    while off < pkt.len() && jumps < 16 {
        let len = pkt[off];
        if len == 0 {
            return off + 1;
        }
        if (len & 0xC0) == 0xC0 {
            return off + 2;
        }
        off += 1 + (len as usize);
        jumps += 1;
    }
    pkt.len()
}

async fn check_firewall_state() -> (bool, bool, bool, String) {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    let is_root = unsafe { libc::geteuid() } == 0;
    let ipv4 = if is_root {
        cmd_ok("iptables", &["-t", "nat", "-S", "IHATEADS_DNS"]).await
    } else {
        false
    };
    let ipv6 = if is_root {
        cmd_ok("ip6tables", &["-t", "mangle", "-S", "IHATEADS_DNS6T"]).await
    } else {
        false
    };
    let dot = if is_root {
        cmd_ok("iptables", &["-t", "filter", "-S", "IHATEADS_DOT"]).await
    } else {
        false
    };
    let pdns = crate::proc_run::output(
        crate::proc_run::cmd("settings", ["get", "global", "private_dns_mode"]),
        crate::proc_run::TOOL_TIMEOUT,
    )
    .await
    .ok()
    .filter(|o| o.status.success())
    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
    .filter(|s| !s.is_empty() && s != "null")
    .unwrap_or_else(|| "unknown".to_string());
    (ipv4, ipv6, dot, pdns)
}

/// Decodes the privacy report picture: base64 PNG, at most 3 MB.
pub(crate) fn decode_report_png(b64: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| "picture is not base64".to_string())?;
    if bytes.len() > 3 * 1024 * 1024 {
        return Err("picture too large".to_string());
    }
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("not a PNG picture".to_string());
    }
    Ok(bytes)
}

/// What the VPN IPv6 check concludes from what it saw (`None`: VPN off, no check).
pub(crate) fn vpn_ipv6_verdict(
    vpn_on: bool,
    tunnel_v6: bool,
    v6_blocked: bool,
    phone_global_v6: bool,
) -> Option<(bool, String)> {
    if !vpn_on {
        return None;
    }
    Some(if tunnel_v6 {
        (true, "IPv6 goes through the VPN".to_string())
    } else if v6_blocked {
        (true, "IPv6 blocked while the VPN is on".to_string())
    } else if !phone_global_v6 {
        (true, "No IPv6 on this network".to_string())
    } else {
        (
            false,
            "IPv6 goes around the VPN: turn on Block IPv6 on IPv4-only VPN".to_string(),
        )
    })
}

/// True when `ip -6 addr` output shows a global address on an interface other than the
/// VPN tunnel (`wg_ihateads`) or loopback.
pub(crate) fn has_global_v6_outside_tunnel(ip6_addr: &str) -> bool {
    let mut iface = String::new();
    for line in ip6_addr.lines() {
        let t = line.trim_start();
        if !line.starts_with(' ') {
            // "3: wlan0: <...>" -> "wlan0"
            iface = line
                .split(':')
                .nth(1)
                .map(|s| s.trim().split('@').next().unwrap_or("").to_string())
                .unwrap_or_default();
            continue;
        }
        if t.starts_with("inet6 ")
            && t.contains("scope global")
            && iface != "lo"
            && iface != "wg_ihateads"
            && !iface.starts_with("tun")
            && !iface.starts_with("dummy")
        {
            return true;
        }
    }
    false
}

async fn check_vpn_ipv6(cfg: &Config) -> Option<(bool, String)> {
    let vpn_on = cfg.proxy.enabled
        && cfg.proxy.protocol.eq_ignore_ascii_case("wireguard")
        && crate::proxy::is_wg_active();
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if !vpn_on || unsafe { libc::geteuid() } != 0 {
        return None;
    }
    let tunnel = crate::proc_run::output(
        crate::proc_run::cmd("ip", ["-6", "addr", "show", "dev", "wg_ihateads"]),
        crate::proc_run::TOOL_TIMEOUT,
    );
    let all = crate::proc_run::output(
        crate::proc_run::cmd("ip", ["-6", "addr", "show", "scope", "global"]),
        crate::proc_run::TOOL_TIMEOUT,
    );
    let blk = cmd_ok("ip6tables", &["-t", "filter", "-S", "IHATEADS_WG6_BLK"]);
    let (tunnel, all, blk) = tokio::join!(tunnel, all, blk);
    let text = |r: std::io::Result<std::process::Output>| {
        r.ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    };
    let tunnel_v6 = text(tunnel)
        .lines()
        .any(|l| l.trim_start().starts_with("inet6 ") && l.contains("scope global"));
    let phone_v6 = has_global_v6_outside_tunnel(&text(all));
    vpn_ipv6_verdict(true, tunnel_v6, blk, phone_v6)
}

async fn cmd_ok(bin: &str, args: &[&str]) -> bool {
    crate::proc_run::output(
        crate::proc_run::cmd(bin, args),
        crate::proc_run::TOOL_TIMEOUT,
    )
    .await
    .map(|o| o.status.success())
    .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// App Labels, Pure-Rust APK Launcher Icon Extractor & GitHub Update Checker
// ---------------------------------------------------------------------------

fn app_label(pkg: &str) -> String {
    let known = match pkg {
        "com.android.chrome" => Some("Chrome"),
        "com.chrome.beta" => Some("Chrome Beta"),
        "com.chrome.dev" => Some("Chrome Dev"),
        "com.chrome.canary" => Some("Chrome Canary"),
        "org.chromium.chrome" => Some("Chromium"),
        "com.brave.browser" => Some("Brave"),
        "com.brave.browser_beta" => Some("Brave Beta"),
        "com.brave.browser_nightly" => Some("Brave Nightly"),
        "org.mozilla.firefox" => Some("Firefox"),
        "org.mozilla.firefox_beta" => Some("Firefox Beta"),
        "org.mozilla.fenix" => Some("Firefox Nightly"),
        "org.ironfoxoss.ironfox" => Some("IronFox"),
        "io.github.forkmaintainers.iceraven" => Some("Iceraven"),
        "com.microsoft.emmx" => Some("Edge"),
        "com.microsoft.emmx.beta" => Some("Edge Beta"),
        "com.opera.browser" => Some("Opera"),
        "com.opera.mini.native" => Some("Opera Mini"),
        "com.opera.touch" => Some("Opera Touch"),
        "com.vivaldi.browser" => Some("Vivaldi"),
        "com.sec.android.app.sbrowser" => Some("Samsung Internet"),
        "com.duckduckgo.mobile.android" => Some("DuckDuckGo"),
        "com.kiwibrowser.browser" => Some("Kiwi Browser"),
        "org.cromite.cromite" => Some("Cromite"),
        "net.quetta.browser" => Some("Quetta"),
        "mark.via.gp" | "mark.via" => Some("Via"),
        "com.heytap.browser" => Some("HeyTap Browser"),
        "com.coloros.browser" => Some("ColorOS Browser"),
        "com.mi.globalbrowser" => Some("Mi Browser"),
        "com.yandex.browser" => Some("Yandex Browser"),
        "org.torproject.torbrowser" => Some("Tor Browser"),
        "com.whatsapp" => Some("WhatsApp"),
        "com.whatsapp.w4b" => Some("WhatsApp Business"),
        "com.instagram.android" => Some("Instagram"),
        "com.facebook.katana" => Some("Facebook"),
        "com.facebook.lite" => Some("Facebook Lite"),
        "com.facebook.orca" => Some("Messenger"),
        "com.twitter.android" => Some("X"),
        "com.reddit.frontpage" => Some("Reddit"),
        "org.telegram.messenger" | "org.telegram.messenger.web" => Some("Telegram"),
        "org.thoughtcrime.securesms" => Some("Signal"),
        "com.discord" => Some("Discord"),
        "com.snapchat.android" => Some("Snapchat"),
        "com.zhiliaoapp.musically" | "com.ss.android.ugc.trill" => Some("TikTok"),
        "com.pinterest" => Some("Pinterest"),
        "com.linkedin.android" => Some("LinkedIn"),
        "com.google.android.youtube" => Some("YouTube"),
        "app.revanced.android.youtube" => Some("YouTube ReVanced"),
        "com.google.android.apps.youtube.music" => Some("YouTube Music"),
        "com.spotify.music" => Some("Spotify"),
        "com.netflix.mediaclient" => Some("Netflix"),
        "com.amazon.avod.thirdpartyclient" => Some("Prime Video"),
        "tv.twitch.android.app" => Some("Twitch"),
        "org.videolan.vlc" => Some("VLC"),
        "com.mxtech.videoplayer.ad" | "com.mxtech.videoplayer.pro" => Some("MX Player"),
        "com.android.vending" => Some("Play Store"),
        "com.google.android.gms" => Some("Google Play Services"),
        "com.google.android.webview" => Some("Android WebView"),
        "com.google.android.gm" => Some("Gmail"),
        "com.google.android.apps.maps" => Some("Google Maps"),
        "com.google.android.apps.docs" => Some("Google Drive"),
        "com.google.android.apps.photos" => Some("Google Photos"),
        "com.google.android.googlequicksearchbox" => Some("Google"),
        "com.google.android.apps.messaging" => Some("Google Messages"),
        "com.google.android.dialer" => Some("Phone"),
        "com.google.android.calendar" => Some("Google Calendar"),
        "com.google.android.keep" => Some("Google Keep"),
        "com.google.android.apps.translate" => Some("Google Translate"),
        "com.amazon.mShop.android.shopping" => Some("Amazon"),
        "in.amazon.mShop.android.shopping" => Some("Amazon India"),
        "com.flipkart.android" => Some("Flipkart"),
        "com.ubercab" => Some("Uber"),
        "com.phonepe.app" => Some("PhonePe"),
        "net.one97.paytm" => Some("Paytm"),
        "com.google.android.apps.nbu.paisa.user" => Some("Google Pay"),
        "com.openai.chatgpt" => Some("ChatGPT"),
        "com.anthropic.claude" => Some("Claude"),
        "com.github.android" => Some("GitHub"),
        "com.termux" => Some("Termux"),
        "me.weishu.kernelsu" => Some("KernelSU"),
        "me.bmax.apatch" => Some("APatch"),
        "com.topjohnwu.magisk" => Some("Magisk"),
        "com.dergoogler.mmrl" => Some("MMRL"),
        "app.pwhs.blockads" => Some("BlockAds"),
        "com.agy" | "com.agy.dev" => Some("Antigravity"),
        _ => None,
    };
    if let Some(name) = known {
        return name.to_string();
    }

    // Smart fallback: pick meaningful package segment(s) and Title-Case
    let noise = [
        "com",
        "org",
        "net",
        "io",
        "me",
        "co",
        "in",
        "tv",
        "app",
        "apps",
        "android",
        "mobile",
        "gp",
        "google",
        "sec",
        "client",
        "frontpage",
        "mediaclient",
        "inc",
        "ltd",
        "global",
        "intl",
        "user",
        "lite",
    ];
    let parts: Vec<&str> = pkg.split('.').collect();
    let meaningful: Vec<&str> = parts
        .iter()
        .copied()
        .filter(|s| !s.is_empty() && !noise.contains(&s.to_ascii_lowercase().as_str()))
        .collect();
    let chosen = meaningful
        .last()
        .copied()
        .or_else(|| parts.last().copied())
        .unwrap_or(pkg);

    chosen
        .split(['_', '-'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut chars = w.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<String>>()
        .join(" ")
}

async fn get_app_icon_bytes(pkg: &str) -> Option<(Vec<u8>, &'static str)> {
    let cache = ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(map) = cache.lock() {
        if let Some(hit) = map.get(pkg) {
            return hit.clone();
        }
    }

    // #25: PackageManager first (the launcher icon Android itself shows); the APK scan below
    // is only the fallback when the helper is missing or cannot run on this ROM.
    let mut helper_answered = false;
    if let Some(svc) = crate::icon_helper::service() {
        match svc.icon(pkg, crate::icon_helper::ICON_SIZE).await {
            crate::icon_helper::IconAnswer::Png(bytes) => {
                let hit: CachedIcon = Some((bytes, "image/png"));
                if let Ok(mut map) = cache.lock() {
                    if map.len() >= MAX_CACHED_ICONS {
                        map.clear();
                    }
                    map.insert(pkg.to_string(), hit.clone());
                }
                return hit;
            }
            crate::icon_helper::IconAnswer::NoIcon => helper_answered = true,
            crate::icon_helper::IconAnswer::Unavailable => {}
        }
    }

    let mut apk_paths: Vec<String> = Vec::new();
    {
        let pcache = APK_PATH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(m) = pcache.lock() {
            if let Some(p) = m.get(pkg) {
                apk_paths.push(p.clone());
            }
        }
    }
    if let Ok(out) = crate::proc_run::output(
        crate::proc_run::cmd("pm", ["path", pkg]),
        crate::proc_run::TOOL_TIMEOUT,
    )
    .await
    {
        if out.status.success() {
            let s = String::from_utf8_lossy(&out.stdout);
            for line in s.lines() {
                if let Some(p) = line.trim().strip_prefix("package:") {
                    let p_str = p.to_string();
                    if !apk_paths.contains(&p_str) {
                        apk_paths.push(p_str);
                    }
                }
            }
        }
    }

    let extracted = if !apk_paths.is_empty() {
        tokio::task::spawn_blocking(move || extract_best_icon_across_apks(&apk_paths))
            .await
            .ok()
            .flatten()
    } else {
        None
    };

    // A miss is only remembered when the helper really answered (or there is no helper):
    // a helper that was briefly unavailable must not pin a fallback result for the session.
    if extracted.is_some() || helper_answered || crate::icon_helper::service().is_none() {
        if let Ok(mut map) = cache.lock() {
            if map.len() >= MAX_CACHED_ICONS {
                map.clear();
            }
            map.insert(pkg.to_string(), extracted.clone());
        }
    }
    extracted
}

fn extract_best_icon_across_apks(apk_paths: &[String]) -> Option<(Vec<u8>, &'static str)> {
    let mut candidates: Vec<PathBuf> = apk_paths.iter().map(PathBuf::from).collect();
    if let Some(first) = candidates.first().cloned() {
        if let Some(parent) = first.parent() {
            if let Ok(entries) = std::fs::read_dir(parent) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                        let lower = fname.to_ascii_lowercase();
                        if lower.ends_with(".apk")
                            && lower.contains("split_config")
                            && lower.contains("dpi")
                            && !candidates.contains(&p)
                        {
                            candidates.push(p);
                        }
                    }
                }
            }
        }
    }
    let mut best: Option<(u32, Vec<u8>, &'static str)> = None;
    for path in candidates {
        if let Some((score, bytes, mime)) = extract_apk_icon_scored(&path) {
            if best.as_ref().map(|b| score > b.0).unwrap_or(true) {
                best = Some((score, bytes, mime));
            }
        }
    }
    best.map(|(_, bytes, mime)| (bytes, mime))
}

#[cfg(test)]
fn extract_apk_icon(apk_path: &Path) -> Option<(Vec<u8>, &'static str)> {
    extract_apk_icon_scored(apk_path).map(|(_, bytes, mime)| (bytes, mime))
}

/// Pure-Rust ZIP central directory scanner extracting the best raster launcher icon from an APK.
fn extract_apk_icon_scored(apk_path: &Path) -> Option<(u32, Vec<u8>, &'static str)> {
    let mut file = std::fs::File::open(apk_path).ok()?;
    let file_len = file.metadata().ok()?.len();
    if file_len < 22 {
        return None;
    }

    let tail_len = file_len.min(65557) as usize;
    file.seek(SeekFrom::Start(file_len - tail_len as u64))
        .ok()?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).ok()?;

    // Locate EOCD signature 0x06054b50 from the end
    let eocd_pos = (0..=tail_len - 22)
        .rev()
        .find(|&i| &tail[i..i + 4] == b"PK\x05\x06")?;
    let cd_size = u32::from_le_bytes([
        tail[eocd_pos + 12],
        tail[eocd_pos + 13],
        tail[eocd_pos + 14],
        tail[eocd_pos + 15],
    ]) as u64;
    let cd_offset = u32::from_le_bytes([
        tail[eocd_pos + 16],
        tail[eocd_pos + 17],
        tail[eocd_pos + 18],
        tail[eocd_pos + 19],
    ]) as u64;
    if cd_offset + cd_size > file_len || cd_size > 16 * 1024 * 1024 {
        return None;
    }

    file.seek(SeekFrom::Start(cd_offset)).ok()?;
    let mut cd = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd).ok()?;

    let mut best: Option<(u32, u16, u32, u32, u64, &'static str)> = None;
    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([cd[pos + 10], cd[pos + 11]]);
        let comp_size =
            u32::from_le_bytes([cd[pos + 20], cd[pos + 21], cd[pos + 22], cd[pos + 23]]);
        let uncomp_size =
            u32::from_le_bytes([cd[pos + 24], cd[pos + 25], cd[pos + 26], cd[pos + 27]]);
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let local_off =
            u32::from_le_bytes([cd[pos + 42], cd[pos + 43], cd[pos + 44], cd[pos + 45]]) as u64;

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[name_start..name_end]);
        pos = name_end + extra_len + comment_len;

        if (method != 0 && method != 8)
            || uncomp_size == 0
            || uncomp_size as usize > MAX_ICON_ENTRY_BYTES
        {
            continue;
        }
        if let Some((score, mime)) = score_icon_entry(&name) {
            let full_score = score * 1000;
            if best.map(|b| full_score > b.0).unwrap_or(true) {
                best = Some((full_score, method, comp_size, uncomp_size, local_off, mime));
            }
        }
        // #25: no "any square PNG under res/" guess any more: with obfuscated resource names it
        // returned unrelated images (radio buttons, QR codes). The WebUI's letter avatar is
        // better than a wrong icon.
    }

    let (chosen_score, method, comp_size, uncomp_size, local_off, mime) = best?;
    let bytes = read_zip_entry(
        &mut file,
        file_len,
        method,
        comp_size,
        uncomp_size,
        local_off,
    )?;
    Some((chosen_score, bytes, mime))
}

fn read_zip_entry(
    file: &mut std::fs::File,
    file_len: u64,
    method: u16,
    comp_size: u32,
    uncomp_size: u32,
    local_off: u64,
) -> Option<Vec<u8>> {
    if local_off + 30 > file_len {
        return None;
    }
    file.seek(SeekFrom::Start(local_off)).ok()?;
    let mut lhdr = [0u8; 30];
    file.read_exact(&mut lhdr).ok()?;
    if &lhdr[0..4] != b"PK\x03\x04" {
        return None;
    }
    let l_name_len = u16::from_le_bytes([lhdr[26], lhdr[27]]) as u64;
    let l_extra_len = u16::from_le_bytes([lhdr[28], lhdr[29]]) as u64;
    let data_off = local_off + 30 + l_name_len + l_extra_len;
    // Bound the compressed read too: never allocate more than the icon limit or
    // read past the end of the file (crafted central directories lie).
    if comp_size as usize > MAX_ICON_ENTRY_BYTES || data_off + comp_size as u64 > file_len {
        return None;
    }
    if method == 0 && comp_size != uncomp_size {
        return None;
    }
    file.seek(SeekFrom::Start(data_off)).ok()?;

    let mut comp_buf = vec![0u8; comp_size as usize];
    file.read_exact(&mut comp_buf).ok()?;
    if method == 0 {
        Some(comp_buf)
    } else {
        inflate_bounded(&comp_buf, uncomp_size as usize)
    }
}

/// Max bytes an APK icon entry may occupy, compressed or inflated.
const MAX_ICON_ENTRY_BYTES: usize = 512 * 1024;

/// Inflate a raw DEFLATE stream, refusing anything that inflates past the size the
/// central directory declared (zip bomb guard). Never allocates more than
/// `declared + 1` bytes.
fn inflate_bounded(comp: &[u8], declared: usize) -> Option<Vec<u8>> {
    if declared > MAX_ICON_ENTRY_BYTES {
        return None;
    }
    let dec = DeflateDecoder::new(comp);
    let mut out = Vec::with_capacity(declared);
    dec.take(declared as u64 + 1).read_to_end(&mut out).ok()?;
    if out.len() > declared {
        return None;
    }
    Some(out)
}

#[cfg(test)] // only the tests still read image sizes (the res/ guess is gone, #25)
fn image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG: 8-byte signature + IHDR chunk (width @ 16..20, height @ 20..24)
    if bytes.len() >= 24 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some((w, h));
    }
    // WebP: RIFF....WEBP + VP8 / VP8L / VP8X
    if bytes.len() >= 30 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let chunk = &bytes[12..16];
        if chunk == b"VP8 " && &bytes[23..26] == b"\x9d\x01\x2a" {
            let w = (u16::from_le_bytes([bytes[26], bytes[27]]) as u32) & 0x3FFF;
            let h = (u16::from_le_bytes([bytes[28], bytes[29]]) as u32) & 0x3FFF;
            return Some((w, h));
        } else if chunk == b"VP8L" && bytes[20] == 0x2f {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3FFF) + 1;
            let h = ((bits >> 14) & 0x3FFF) + 1;
            return Some((w, h));
        } else if chunk == b"VP8X" {
            let w = 1 + (bytes[24] as u32 | ((bytes[25] as u32) << 8) | ((bytes[26] as u32) << 16));
            let h = 1 + (bytes[27] as u32 | ((bytes[28] as u32) << 8) | ((bytes[29] as u32) << 16));
            return Some((w, h));
        }
    }
    None
}

fn score_icon_entry(name: &str) -> Option<(u32, &'static str)> {
    let lower = name.to_ascii_lowercase();
    // Adaptive-icon layers are not the icon: the background is a plain fill and the
    // monochrome layer is a themed-icon silhouette (#25).
    if lower.ends_with(".9.png") || lower.contains("background") || lower.contains("monochrome") {
        return None;
    }
    let mime = if lower.ends_with(".png") {
        "image/png"
    } else if lower.ends_with(".webp") {
        "image/webp"
    } else {
        return None;
    };

    let density_bonus = if lower.contains("xxxhdpi") {
        32
    } else if lower.contains("xxhdpi") {
        30
    } else if lower.contains("xhdpi") {
        25
    } else if lower.contains("hdpi") {
        20
    } else if lower.contains("mdpi") {
        10
    } else {
        5
    };

    // Checked first: `ic_launcher_foreground` also contains `ic_launcher` and used to outrank
    // the real full icon (#25). It is only a last resort.
    if lower.contains("foreground") {
        Some((40 + density_bonus, mime))
    } else if lower.contains("ic_launcher_round") {
        Some((120 + density_bonus, mime))
    } else if lower.contains("ic_launcher") {
        Some((110 + density_bonus, mime))
    } else if lower.contains("app_icon")
        || lower.contains("icon_launcher")
        || lower.contains("ic_app")
    {
        Some((95 + density_bonus, mime))
    } else if lower.contains("launcher") {
        Some((80 + density_bonus, mime))
    } else if lower.contains("mipmap") {
        Some((50 + density_bonus, mime))
    } else {
        None
    }
}

fn read_installed_module_version() -> String {
    if let Ok(raw) = std::fs::read_to_string(module_prop_path()) {
        for line in raw.lines() {
            if let Some(v) = line.trim().strip_prefix("version=") {
                let v = v.trim();
                if !v.is_empty() {
                    return v.to_string();
                }
            }
        }
    }
    format!("v{}", env!("CARGO_PKG_VERSION"))
}

/// Parse "v1.2.3" / "v1.2.3-canary.4" into a sortable key:
/// (major, minor, patch, is_final_release, pre_release_number).
/// A final release sorts above any pre-release of the same version, and
/// canary.2 sorts above canary.1.
fn parse_semver_tuple(v: &str) -> (u32, u32, u32, u8, u32) {
    let clean = v.trim().trim_start_matches(['v', 'V']);
    let (core, pre) = match clean.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (clean, None),
    };
    let mut parts = core.split('.');
    let mut next = || {
        parts
            .next()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    };
    let (major, minor, patch) = (next(), next(), next());
    match pre {
        None => (major, minor, patch, 1, 0),
        Some(p) => {
            let num = p
                .rsplit(|c: char| !c.is_ascii_digit())
                .find(|s| !s.is_empty())
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            (major, minor, patch, 0, num)
        }
    }
}

fn is_newer_version(current: &str, latest: &str) -> bool {
    parse_semver_tuple(latest) > parse_semver_tuple(current)
}

fn is_prerelease(v: &str) -> bool {
    parse_semver_tuple(v).3 == 0
}

/// Decide whether `latest` should be offered to a device running `current`.
/// Returns (update_available, channel_switch).
/// On the Release channel a device still on a canary build is always offered
/// the latest stable release (it is a different build line), even when its
/// version number is lower, so switching Canary → Release actually moves the
/// device back onto stable.
fn update_offer(current: &str, latest: &str, canary: bool) -> (bool, bool) {
    if is_newer_version(current, latest) {
        return (true, false);
    }
    if !canary && is_prerelease(current) && !is_prerelease(latest) {
        let same = parse_semver_tuple(current) == parse_semver_tuple(latest);
        return (!same, !same);
    }
    (false, false)
}

/// How old a cached update answer may be: 0 (always fetch) when forced,
/// UPDATE_OPEN_MAX_AGE_SECS when the WebUI was just opened, else UPDATE_CACHE_TTL_SECS.
fn update_cache_max_age(force: bool, opened: bool) -> u64 {
    if force {
        0
    } else if opened {
        UPDATE_OPEN_MAX_AGE_SECS
    } else {
        UPDATE_CACHE_TTL_SECS
    }
}

async fn check_github_update(force: bool, channel: &str) -> UpdateInfo {
    check_github_update_max_age(update_cache_max_age(force, false), channel).await
}

async fn check_github_update_max_age(max_age_secs: u64, channel: &str) -> UpdateInfo {
    let canary = channel == "canary";
    let current_version = read_installed_module_version();
    let cache = UPDATE_CACHE.get_or_init(|| Mutex::new(None));
    if max_age_secs > 0 {
        if let Ok(guard) = cache.lock() {
            if let Some((ts, ref cached_channel, ref cached)) = *guard {
                if cached_channel == channel && ts.elapsed().as_secs() < max_age_secs {
                    let mut out = cached.clone();
                    out.current_version = current_version.clone();
                    let (avail, switch) =
                        update_offer(&current_version, &out.latest_version, canary);
                    out.update_available = avail;
                    out.channel_switch = switch;
                    return out;
                }
            }
        }
    }

    let fetched = fetch_github_release(canary).await.and_then(|val| {
        match val.get("tag_name").and_then(|v| v.as_str()) {
            Some(t) if !t.trim().is_empty() => Ok(val),
            // Never turn an unexpected payload into "Up to date".
            _ => Err("GitHub reply has no release tag".to_string()),
        }
    });
    match fetched {
        Ok(val) => {
            let latest_version = val
                .get("tag_name")
                .and_then(|v| v.as_str())
                .unwrap_or(&current_version)
                .to_string();
            let release_url = val
                .get("html_url")
                .and_then(|v| v.as_str())
                .unwrap_or("https://github.com/ash-iir/ihateads/releases")
                .to_string();
            let published_at = val
                .get("published_at")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let notes = val
                .get("body")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .chars()
                .take(400)
                .collect::<String>();

            let mut download_url = String::new();
            let mut asset_size = 0u64;
            let mut sha256_url = String::new();
            let mut sig_url = String::new();
            let mut have_universal = false;
            if let Some(assets) = val.get("assets").and_then(|a| a.as_array()) {
                for a in assets {
                    let name = a.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    let url = a
                        .get("browser_download_url")
                        .and_then(|u| u.as_str())
                        .unwrap_or("");
                    let size = a.get("size").and_then(|n| n.as_u64()).unwrap_or(0);
                    if name == "SHA256SUMS.txt" {
                        sha256_url = url.to_string();
                    } else if name == "SHA256SUMS.txt.sig" {
                        sig_url = url.to_string();
                    } else if have_universal {
                        continue;
                    } else if name.ends_with("-universal.zip") {
                        download_url = url.to_string();
                        asset_size = size;
                        have_universal = true;
                    } else if download_url.is_empty() && name.ends_with(".zip") {
                        download_url = url.to_string();
                        asset_size = size;
                    }
                }
            }
            if download_url.is_empty() {
                download_url = release_url.clone();
            }

            let (update_available, channel_switch) =
                update_offer(&current_version, &latest_version, canary);
            let info = UpdateInfo {
                ok: true,
                update_available,
                channel_switch,
                current_version,
                latest_version,
                release_url,
                download_url,
                published_at,
                notes,
                asset_size,
                sha256_url,
                sig_url,
            };
            if let Ok(mut guard) = cache.lock() {
                *guard = Some((Instant::now(), channel.to_string(), info.clone()));
            }
            info
        }
        Err(e) => UpdateInfo {
            ok: false,
            latest_version: current_version.clone(),
            current_version,
            update_available: false,
            channel_switch: false,
            release_url: "https://github.com/ash-iir/ihateads/releases".to_string(),
            download_url: String::new(),
            published_at: String::new(),
            notes: e,
            asset_size: 0,
            sha256_url: String::new(),
            sig_url: String::new(),
        },
    }
}

/// Stable: GitHub's "latest" release (pre-releases excluded by GitHub).
/// Canary: the highest-versioned non-draft release, pre-releases included.
async fn fetch_github_release(canary: bool) -> Result<serde_json::Value, String> {
    if !canary {
        return fetch_github_json("/repos/ash-iir/ihateads/releases/latest").await;
    }
    let list = fetch_github_json("/repos/ash-iir/ihateads/releases?per_page=15").await?;
    let releases = list
        .as_array()
        .ok_or_else(|| "unexpected GitHub releases payload".to_string())?;
    pick_canary_release(releases)
        .cloned()
        .ok_or_else(|| "no releases found".to_string())
}

/// Highest version among the non-draft releases; equal versions go to the newest one.
fn pick_canary_release(releases: &[serde_json::Value]) -> Option<&serde_json::Value> {
    let key = |r: &serde_json::Value| {
        (
            parse_semver_tuple(r.get("tag_name").and_then(|t| t.as_str()).unwrap_or("")),
            r.get("published_at")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string(),
        )
    };
    releases
        .iter()
        .filter(|r| !r.get("draft").and_then(|d| d.as_bool()).unwrap_or(false))
        .filter(|r| r.get("tag_name").and_then(|t| t.as_str()).is_some())
        .max_by(|a, b| key(a).cmp(&key(b)))
}

async fn fetch_github_json(api_path: &str) -> Result<serde_json::Value, String> {
    let url = format!("https://api.github.com{}", api_path);
    let (status, body) = https_get(
        &url,
        "application/vnd.github+json",
        2 * 1024 * 1024,
        Duration::from_secs(8),
        Duration::from_secs(12),
        |_, _| {},
    )
    .await?;
    github_json_from_reply(status, &body)
}

/// Turn a GitHub API reply into JSON, refusing non-200 replies (rate limit 403/429,
/// 5xx) so they surface as errors instead of "Up to date".
fn github_json_from_reply(status: u16, body: &[u8]) -> Result<serde_json::Value, String> {
    if status != 200 {
        let msg = serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| {
                v.get("message")
                    .and_then(|m| m.as_str())
                    .map(|m| m.to_string())
            })
            .unwrap_or_default();
        let msg: String = msg.chars().take(160).collect();
        return Err(if msg.to_ascii_lowercase().contains("rate limit") {
            format!(
                "GitHub rate limit reached (HTTP {}); try again later",
                status
            )
        } else if msg.is_empty() {
            format!("GitHub API error (HTTP {})", status)
        } else {
            format!("GitHub API error (HTTP {}): {}", status, msg)
        });
    }
    serde_json::from_slice(body).map_err(|e| format!("invalid GitHub JSON: {}", e))
}

fn try_begin_update_check() -> bool {
    let mut guard = update_job().lock().unwrap_or_else(|e| e.into_inner());
    let busy = matches!(
        guard.get("state").and_then(|v| v.as_str()),
        Some("checking") | Some("downloading") | Some("installing")
    );
    if busy {
        return false;
    }
    *guard = json!({
        "state": "checking",
        "downloaded": 0,
        "total": 0,
        "message": "Checking for updates...",
        "target_version": ""
    });
    true
}

fn update_job() -> &'static Mutex<serde_json::Value> {
    static JOB: OnceLock<Mutex<serde_json::Value>> = OnceLock::new();
    JOB.get_or_init(|| {
        Mutex::new(json!({
            "state": "idle",
            "downloaded": 0,
            "total": 0,
            "message": "",
            "target_version": ""
        }))
    })
}

fn set_job(state: &str, downloaded: u64, total: u64, message: &str, target: &str) {
    let job = json!({
        "state": state,
        "downloaded": downloaded,
        "total": total,
        "message": message,
        "target_version": target,
    });
    if let Ok(mut guard) = update_job().lock() {
        *guard = job.clone();
    }
    // Persist so the WebUI can still see the last state after the daemon
    // restarts itself mid-install.
    if let Ok(bytes) = serde_json::to_vec(&job) {
        let _ = std::fs::write(update_status_path(), bytes);
    }
}

fn update_status_path() -> String {
    let data_dir =
        std::env::var("IHATEADS_DATA_DIR").unwrap_or_else(|_| "/data/adb/ihateads".to_string());
    format!("{}/update.status", data_dir)
}

/// What a persisted update.status means to a daemon that has just started: no job
/// can be running yet, so a busy state is either a finished install (the installer
/// restarted us) or an interrupted one.
fn reconcile_update_status(
    job: &serde_json::Value,
    installed: &str,
    age_secs: u64,
) -> serde_json::Value {
    let state = job.get("state").and_then(|v| v.as_str()).unwrap_or("idle");
    let target = job
        .get("target_version")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let norm = |v: &str| v.trim().trim_start_matches(['v', 'V']).to_string();
    let reached = !target.is_empty() && norm(target) == norm(installed);
    let mk = |state: &str, msg: &str| json!({ "state": state, "downloaded": 0, "total": 0, "message": msg, "target_version": target });
    match state {
        "installing" | "failed" if reached => mk("done", "Module updated"),
        "installing" => mk("failed", "Install was interrupted; please try again"),
        "checking" | "downloading" => mk("idle", ""),
        // Finished states stay visible for a while after the restart, then expire.
        _ if age_secs > 600 => mk("idle", ""),
        _ => job.clone(),
    }
}

fn clear_stale_update_status() {
    let path = update_status_path();
    let Ok(bytes) = std::fs::read(&path) else {
        return;
    };
    let age = std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX);
    let job = serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_else(|_| json!({}));
    let fixed = reconcile_update_status(&job, &read_installed_module_version(), age);
    if let Ok(mut guard) = update_job().lock() {
        *guard = fixed.clone();
    }
    if fixed.get("state").and_then(|v| v.as_str()) == Some("idle") {
        let _ = std::fs::remove_file(&path);
    } else if fixed != job {
        if let Ok(b) = serde_json::to_vec(&fixed) {
            let _ = std::fs::write(&path, b);
        }
    }
}

/// The live in-memory job is authoritative; the file only seeds it at startup
/// (`clear_stale_update_status`).
async fn read_update_job() -> serde_json::Value {
    update_job()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

async fn run_update_job(info: &UpdateInfo) {
    let ver = info.latest_version.as_str();
    let data_dir =
        std::env::var("IHATEADS_DATA_DIR").unwrap_or_else(|_| "/data/adb/ihateads".to_string());
    let dest = format!("{}/update.zip", data_dir);
    let part = format!("{}.part", dest);
    let _ = tokio::fs::remove_file(&dest).await;
    match download_verified_zip(info, &part).await {
        Ok(len) => {
            if let Err(e) = tokio::fs::rename(&part, &dest).await {
                let _ = tokio::fs::remove_file(&part).await;
                set_job("failed", 0, 0, &format!("rename {}: {}", part, e), ver);
                return;
            }
            set_job(
                "installing",
                len,
                len,
                "Installing module (daemon restarts automatically)...",
                ver,
            );
            // Settings as they were before the update, in case it is rolled back by hand.
            if let Some(code) = read_installed_version_code() {
                let cfg_path = crate::config::config_path();
                // Only the newest copy is kept.
                if let Some(dir) = cfg_path.parent() {
                    if let Ok(mut rd) = tokio::fs::read_dir(dir).await {
                        while let Ok(Some(e)) = rd.next_entry().await {
                            if e.file_name()
                                .to_string_lossy()
                                .starts_with("config.json.pre-")
                            {
                                let _ = tokio::fs::remove_file(e.path()).await;
                            }
                        }
                    }
                }
                let _ = tokio::fs::copy(
                    &cfg_path,
                    cfg_path.with_file_name(format!("config.json.pre-{}", code)),
                )
                .await;
            }
            let res = install_module_zip(&dest).await;
            let _ = tokio::fs::remove_file(&dest).await;
            match res {
                Ok(msg) => {
                    // The installer exits 0 even when the live copy failed (e.g. storage full):
                    // it then keeps modules_update + the marker so a reboot finishes the
                    // install. Clear them only when the live module really is the new version.
                    let live = tokio::fs::read_to_string(module_prop_path())
                        .await
                        .unwrap_or_default();
                    if live_module_is(&live, &info.latest_version) {
                        let _ = tokio::fs::remove_file("/data/adb/modules/ihateads/update").await;
                        let _ = tokio::fs::remove_file("/data/adb/modules/ihateads/remove").await;
                        let _ =
                            tokio::fs::remove_dir_all("/data/adb/modules_update/ihateads").await;
                        set_job("done", 0, 0, &msg, ver);
                    } else {
                        set_job(
                            "failed",
                            0,
                            0,
                            "installed for the next boot only (the live copy failed, e.g. storage full); reboot to finish the update",
                            ver,
                        );
                    }
                }
                Err(e) => set_job("failed", 0, 0, &e, ver),
            }
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&part).await;
            set_job("failed", 0, 0, &e, ver);
        }
    }
}

const MAX_UPDATE_ZIP_BYTES: usize = 64 * 1024 * 1024;

/// Ed25519 public key that signs `SHA256SUMS.txt` of every release from v1.0.109 on.
/// The private key lives only in the repo secret `RELEASE_SIGNING_KEY` (release.yml).
const RELEASE_SIGNING_PUBKEY: [u8; 32] = [
    0xdc, 0xf4, 0xf6, 0xd5, 0xfa, 0x1e, 0x01, 0x1a, 0x6f, 0x22, 0x0c, 0x4d, 0x60, 0x1f, 0xf5, 0xb3,
    0xe3, 0x72, 0x9a, 0xe7, 0xc4, 0x0f, 0xb9, 0x0a, 0xa2, 0xe0, 0x4a, 0x7a, 0x0e, 0x1b, 0xbf, 0xc5,
];

/// True when `sig` is a valid Ed25519 signature of `data` by the release key.
fn release_signature_ok(data: &[u8], sig: &[u8]) -> bool {
    use ring::signature::{UnparsedPublicKey, ED25519};
    sig.len() == 64
        && UnparsedPublicKey::new(&ED25519, &RELEASE_SIGNING_PUBKEY[..])
            .verify(data, sig)
            .is_ok()
}

/// Every update must carry a valid `SHA256SUMS.txt.sig` (review api #4 / module #11), whatever
/// its tag: the tag comes from the GitHub API and is not covered by the signature, so it
/// must never decide whether the signature is checked.
async fn verify_sums_signature(info: &UpdateInfo, sums: &[u8]) -> Result<(), String> {
    if info.sig_url.is_empty() {
        return Err("release has no SHA256SUMS.txt.sig; refusing an unsigned update".to_string());
    }
    let (st, sig) = https_get(
        &info.sig_url,
        "*/*",
        4 * 1024,
        Duration::from_secs(20),
        Duration::from_secs(60),
        |_, _| {},
    )
    .await
    .map_err(|e| format!("SHA256SUMS.txt.sig: {}", e))?;
    if st != 200 {
        return Err(format!("SHA256SUMS.txt.sig: HTTP {}", st));
    }
    if !release_signature_ok(sums, &sig) {
        return Err("SHA256SUMS.txt signature is not valid; refusing the update".to_string());
    }
    Ok(())
}

/// Download the release ZIP and its SHA256SUMS.txt, and only write the ZIP to
/// `part` once size and hash match. Returns the ZIP length.
async fn download_verified_zip(info: &UpdateInfo, part: &str) -> Result<u64, String> {
    let ver = info.latest_version.as_str();
    let url = info.download_url.as_str();
    if info.sha256_url.is_empty() {
        return Err(
            "release has no SHA256SUMS.txt; refusing to install an unverified ZIP".to_string(),
        );
    }
    let zip_name = url.rsplit('/').next().unwrap_or("").to_string();
    let (st, sums) = https_get(
        &info.sha256_url,
        "*/*",
        64 * 1024,
        Duration::from_secs(20),
        Duration::from_secs(60),
        |_, _| {},
    )
    .await
    .map_err(|e| format!("SHA256SUMS.txt: {}", e))?;
    if st != 200 {
        return Err(format!("SHA256SUMS.txt: HTTP {}", st));
    }
    verify_sums_signature(info, &sums).await?;
    let expected = expected_sha256_for(&String::from_utf8_lossy(&sums), &zip_name)
        .ok_or_else(|| format!("SHA256SUMS.txt has no entry for {}", zip_name))?;

    set_job(
        "downloading",
        0,
        info.asset_size,
        "Downloading module ZIP...",
        ver,
    );
    let mut last = Instant::now();
    let (st, data) = https_get(
        url,
        "*/*",
        MAX_UPDATE_ZIP_BYTES,
        Duration::from_secs(30),
        Duration::from_secs(900),
        |done, total| {
            if last.elapsed() >= Duration::from_millis(400) {
                last = Instant::now();
                set_job_progress(done, total.unwrap_or(info.asset_size), ver);
            }
        },
    )
    .await?;
    if st != 200 {
        return Err(format!("HTTP {} downloading the module ZIP", st));
    }
    if info.asset_size > 0 && data.len() as u64 != info.asset_size {
        return Err(format!(
            "download incomplete: got {} of {} bytes",
            data.len(),
            info.asset_size
        ));
    }
    if data.len() < 4 || &data[..2] != b"PK" {
        return Err("downloaded file is not a valid module ZIP".to_string());
    }
    let got = sha256_hex(&data);
    if !got.eq_ignore_ascii_case(&expected) {
        return Err("SHA-256 mismatch: download corrupted or tampered with".to_string());
    }
    // The signature covers the sums file only, not the tag: tie the ZIP to the release it
    // was offered as, and never install an older build than the one running (except the
    // move back to stable the user asked for by switching channel).
    let prop = zip_module_prop(&data).ok_or("the ZIP has no readable module.prop")?;
    check_update_identity(
        &prop,
        &info.latest_version,
        read_installed_version_code(),
        Some(read_installed_module_version().as_str()),
        info.channel_switch,
    )?;
    set_job_progress(data.len() as u64, data.len() as u64, ver);
    tokio::fs::write(part, &data)
        .await
        .map_err(|e| format!("write {}: {}", part, e))?;
    Ok(data.len() as u64)
}

/// `versionCode=` of the installed module.prop, if readable.
fn read_installed_version_code() -> Option<u64> {
    let raw = std::fs::read_to_string(module_prop_path()).ok()?;
    prop_value(&raw, "versionCode")?.parse().ok()
}

/// The live module.prop text is the release `tag` (leading `v` ignored).
fn live_module_is(prop: &str, tag: &str) -> bool {
    let norm = |v: &str| v.trim().trim_start_matches(['v', 'V']).to_string();
    prop_value(prop, "version").is_some_and(|v| !norm(v).is_empty() && norm(v) == norm(tag))
}

/// Value of `key=` in a module.prop text.
fn prop_value<'a>(prop: &'a str, key: &str) -> Option<&'a str> {
    prop.lines().find_map(|l| {
        let (k, v) = l.trim().split_once('=')?;
        (k.trim() == key).then(|| v.trim())
    })
}

/// The downloaded module must be the release it was offered as: module.prop `version` equals
/// the release tag, and its `versionCode` is above the installed one. An equal code is accepted
/// when the tag is a newer version than the installed one: a canary ships the code of the
/// previous stable, so canary.1 -> canary.2 and stable -> next canary keep the same code.
/// A lower code is accepted only for a channel switch (a canary build moving back to the stable
/// line the user chose), and then only to a stable version.
fn check_update_identity(
    prop: &str,
    tag: &str,
    installed_code: Option<u64>,
    installed_version: Option<&str>,
    channel_switch: bool,
) -> Result<(), String> {
    let norm = |v: &str| v.trim().trim_start_matches(['v', 'V']).to_string();
    let version = prop_value(prop, "version").ok_or("module.prop in the ZIP has no version")?;
    if norm(version).is_empty() || norm(version) != norm(tag) {
        return Err(format!(
            "the ZIP is version {} but the release is {}; refusing the update",
            version, tag
        ));
    }
    let code: u64 = prop_value(prop, "versionCode")
        .and_then(|c| c.parse().ok())
        .ok_or("module.prop in the ZIP has no valid versionCode")?;
    let Some(installed) = installed_code else {
        return Ok(());
    };
    if code > installed {
        return Ok(());
    }
    if code == installed
        && installed_version.is_some_and(|v| !norm(v).is_empty() && is_newer_version(v, tag))
    {
        return Ok(());
    }
    // Channel switch back to stable: only to the stable line next to the canary (at most one
    // code below), never to an arbitrary older signed release.
    if channel_switch && !is_prerelease(tag) && code + 1 >= installed {
        return Ok(());
    }
    Err(format!(
        "the ZIP (versionCode {}) is not newer than the installed module ({}); refusing a downgrade",
        code, installed
    ))
}

/// Read `module.prop` from a module ZIP held in memory (stored or deflated entry).
fn zip_module_prop(zip: &[u8]) -> Option<String> {
    const MAX_PROP: usize = 64 * 1024;
    let le16 = |b: &[u8], i: usize| -> Option<usize> {
        Some(u16::from_le_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize)
    };
    let le32 = |b: &[u8], i: usize| -> Option<usize> {
        Some(
            u32::from_le_bytes([*b.get(i)?, *b.get(i + 1)?, *b.get(i + 2)?, *b.get(i + 3)?])
                as usize,
        )
    };
    if zip.len() < 22 {
        return None;
    }
    let lowest = zip.len().saturating_sub(65557);
    let eocd = (lowest..=zip.len() - 22)
        .rev()
        .find(|&i| &zip[i..i + 4] == b"PK\x05\x06")?;
    let cd_size = le32(zip, eocd + 12)?;
    let cd_off = le32(zip, eocd + 16)?;
    let cd = zip.get(cd_off..cd_off.checked_add(cd_size)?)?;
    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            return None;
        }
        let method = le16(cd, pos + 10)?;
        let comp_size = le32(cd, pos + 20)?;
        let uncomp_size = le32(cd, pos + 24)?;
        let name_len = le16(cd, pos + 28)?;
        let extra_len = le16(cd, pos + 30)?;
        let comment_len = le16(cd, pos + 32)?;
        let local_off = le32(cd, pos + 42)?;
        let name = cd.get(pos + 46..pos + 46 + name_len)?;
        pos += 46 + name_len + extra_len + comment_len;
        if name != b"module.prop" {
            continue;
        }
        if uncomp_size > MAX_PROP || comp_size > MAX_PROP {
            return None;
        }
        let lhdr = zip.get(local_off..local_off.checked_add(30)?)?;
        if &lhdr[0..4] != b"PK\x03\x04" {
            return None;
        }
        let data_off = local_off + 30 + le16(lhdr, 26)? + le16(lhdr, 28)?;
        let comp = zip.get(data_off..data_off.checked_add(comp_size)?)?;
        let raw = match method {
            0 if comp_size == uncomp_size => comp.to_vec(),
            8 => inflate_bounded(comp, uncomp_size)?,
            _ => return None,
        };
        return String::from_utf8(raw).ok();
    }
    None
}

/// Find `<64 hex>  <name>` (sha256sum format, optional `*` binary marker) in a
/// SHA256SUMS file.
fn expected_sha256_for(sums: &str, file_name: &str) -> Option<String> {
    if file_name.is_empty() {
        return None;
    }
    for line in sums.lines() {
        let mut it = line.split_whitespace();
        let (Some(hash), Some(name)) = (it.next(), it.next()) else {
            continue;
        };
        let name = name.trim_start_matches('*');
        let name = name.rsplit('/').next().unwrap_or(name);
        if name == file_name && hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Progress update kept in memory only (the file is written on state changes).
fn set_job_progress(downloaded: u64, total: u64, target: &str) {
    if let Ok(mut guard) = update_job().lock() {
        *guard = json!({
            "state": "downloading",
            "downloaded": downloaded,
            "total": total,
            "message": "Downloading module ZIP...",
            "target_version": target,
        });
    }
}

/// Deadline of the root manager's module install.
const MODULE_INSTALL_TIMEOUT: Duration = Duration::from_secs(300);

async fn install_module_zip(zip_path: &str) -> Result<String, String> {
    // The manager binary is not always on the daemon's PATH. Magisk lives at
    // /data/adb/magisk/magisk, KernelSU at /data/adb/ksu/bin/ksud and APatch at
    // /data/adb/ap/bin/apd, so check PATH first, then those well-known paths.
    const MANAGERS: &[ManagerEntry] = &[
        ("magisk", "/data/adb/magisk/magisk", &["--install-module"]),
        ("ksud", "/data/adb/ksu/bin/ksud", &["module", "install"]),
        ("apd", "/data/adb/ap/bin/apd", &["module", "install"]),
    ];
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    let is_root = unsafe { libc::geteuid() } == 0;
    // The manager that owns this root goes first (a Magisk binary left over after moving to
    // KernelSU / APatch fails without magiskd); a manager that exits non-zero falls through
    // to the next one instead of failing the update.
    let ksu = executable_at("/data/adb/ksu/bin/ksud").await;
    let ap = executable_at("/data/adb/ap/bin/apd").await;
    let mut first_err: Option<String> = None;
    for &(name, abs_path, args) in manager_order(MANAGERS, ksu, ap).iter() {
        let prog = if command_exists(name).await {
            name.to_string()
        } else if executable_at(abs_path).await {
            abs_path.to_string()
        } else {
            continue;
        };
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        // Bounded (stability #12): a manager that hangs (binder wait, a prompt) is killed with
        // its whole process group and the job is marked failed instead of "installing" forever.
        let out = if is_root {
            let mut c = crate::proc_run::cmd(&prog, &argv);
            c.arg(zip_path);
            crate::proc_run::output(c, MODULE_INSTALL_TIMEOUT)
                .await
                .map_err(|e| {
                    format!(
                        "{} {}: {}",
                        name,
                        if e.kind() == std::io::ErrorKind::TimedOut {
                            "timed out"
                        } else {
                            "spawn"
                        },
                        e
                    )
                })?
        } else {
            // Daemon runs without root: elevate through su instead of failing.
            let cmdline = format!("{} {} \"{}\"", prog, argv.join(" "), zip_path);
            crate::proc_run::output(
                crate::proc_run::cmd("su", ["-c".to_string(), cmdline]),
                MODULE_INSTALL_TIMEOUT,
            )
            .await
            .map_err(|e| format!("su ({}): {}", name, e))?
        };
        let stdout: String = String::from_utf8_lossy(&out.stdout)
            .chars()
            .take(500)
            .collect();
        let stderr: String = String::from_utf8_lossy(&out.stderr)
            .chars()
            .take(500)
            .collect();
        if out.status.success() {
            return Ok(format!("installed via {} (daemon restarting...)", name));
        }
        first_err.get_or_insert(format!(
            "{} failed: {} {}",
            name,
            stderr.trim(),
            stdout.trim()
        ));
    }
    Err(first_err.unwrap_or_else(|| {
        "no module manager found (magisk/ksud/apd). Use Download ZIP and flash it from your root manager app instead"
            .to_string()
    }))
}

type ManagerEntry = (&'static str, &'static str, &'static [&'static str]);

/// Managers in the order to try: KernelSU's ksud first when present, else APatch's apd, then
/// the rest in their listed order.
fn manager_order(all: &[ManagerEntry], ksu: bool, ap: bool) -> Vec<ManagerEntry> {
    let lead = if ksu {
        Some("ksud")
    } else if ap {
        Some("apd")
    } else {
        None
    };
    let mut out: Vec<ManagerEntry> = all.iter().filter(|m| Some(m.0) == lead).copied().collect();
    out.extend(all.iter().filter(|m| Some(m.0) != lead).copied());
    out
}

async fn executable_at(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match tokio::fs::metadata(path).await {
        Ok(m) => m.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

async fn command_exists(bin: &str) -> bool {
    crate::proc_run::status(
        crate::proc_run::cmd(
            "sh",
            [
                "-c".to_string(),
                format!("command -v {} >/dev/null 2>&1", bin),
            ],
        ),
        crate::proc_run::TOOL_TIMEOUT,
    )
    .await
    .map(|s| s.success())
    .unwrap_or(false)
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| "only https URLs are supported".to_string())?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse().map_err(|_| "bad port".to_string())?,
        ),
        None => (authority.to_string(), 443),
    };
    Ok((host, port, path.to_string()))
}

/// HTTPS GET following up to 5 redirects (https only). The body is read in a
/// streaming loop with an *idle* timeout per read plus an overall deadline, and
/// `progress(done, content_length)` is called as bytes arrive. A Content-Length
/// mismatch or a malformed/truncated chunked body is an error. Returns the final
/// status and the body (bodies of non-200 replies are returned too, for messages).
async fn https_get<F: FnMut(u64, Option<u64>)>(
    url: &str,
    accept: &str,
    max_bytes: usize,
    idle: Duration,
    total: Duration,
    mut progress: F,
) -> Result<(u16, Vec<u8>), String> {
    let deadline = Instant::now() + total;
    let mut current = url.to_string();
    for _redirect in 0..6 {
        let (host, port, path) = parse_https_url(&current)?;
        let left = deadline.saturating_duration_since(Instant::now());
        let mut addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
            left.min(Duration::from_secs(8)),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| format!("DNS timeout resolving {}", host))?
        .map_err(|e| format!("DNS error: {}", e))?
        .collect();
        addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
        let addr = addrs
            .into_iter()
            .next()
            .ok_or_else(|| format!("no IP for {}", host))?;

        let left = deadline.saturating_duration_since(Instant::now());
        let mut tls = tokio::time::timeout(left.min(Duration::from_secs(15)), async {
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("connect {}: {}", host, e))?;
            let connector = make_tls_connector();
            let sni = ServerName::try_from(host.clone()).map_err(|_| "invalid SNI".to_string())?;
            connector
                .connect(sni, tcp)
                .await
                .map_err(|e| format!("tls error: {}", e))
        })
        .await
        .map_err(|_| format!("connect to {} timed out", host))??;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ihateadsd\r\nAccept: {}\r\nConnection: close\r\n\r\n",
            path, host, accept
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write error: {}", e))?;

        let mut tmp = vec![0u8; 16 * 1024];
        let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
        let hdr_end = loop {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
            if buf.len() > 64 * 1024 {
                return Err("HTTP headers too large".to_string());
            }
            let n = read_with_idle(&mut tls, &mut tmp, idle, deadline, &host).await?;
            if n == 0 {
                return Err(format!("{} closed the connection before replying", host));
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = parse_http_head(&String::from_utf8_lossy(&buf[..hdr_end]))?;

        if (300..400).contains(&head.status) {
            let loc = head
                .location
                .ok_or_else(|| format!("redirect {} without Location", head.status))?;
            current = resolve_redirect(&current, &loc)?;
            continue;
        }
        if let Some(cl) = head.content_len {
            if cl > max_bytes as u64 {
                return Err(format!("reply too large ({} bytes)", cl));
            }
        }
        let mut body = buf.split_off(hdr_end + 4);
        // Chunk framing adds a little overhead on top of the payload cap.
        let raw_cap = max_bytes + max_bytes / 8 + 4096;
        progress(body.len() as u64, head.content_len);
        loop {
            if !head.chunked {
                if let Some(cl) = head.content_len {
                    if body.len() as u64 >= cl {
                        break;
                    }
                }
            }
            if body.len() > raw_cap {
                return Err("reply too large".to_string());
            }
            let n = read_with_idle(&mut tls, &mut tmp, idle, deadline, &host).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
            progress(body.len() as u64, head.content_len);
        }
        let data = if head.chunked {
            decode_http_chunked(&body)?
        } else if let Some(cl) = head.content_len {
            if (body.len() as u64) < cl {
                return Err(format!(
                    "download truncated: got {} of {} bytes",
                    body.len(),
                    cl
                ));
            }
            body.truncate(cl as usize);
            body
        } else {
            body
        };
        if data.len() > max_bytes {
            return Err("reply too large".to_string());
        }
        return Ok((head.status, data));
    }
    Err("too many redirects".to_string())
}

/// One read with an idle timeout, bounded by the overall deadline. A TLS peer that
/// closes without close_notify is treated as EOF; framing checks catch truncation.
async fn read_with_idle<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
    tmp: &mut [u8],
    idle: Duration,
    deadline: Instant,
    host: &str,
) -> Result<usize, String> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(format!("download from {} took too long", host));
    }
    match tokio::time::timeout(idle.min(left), s.read(tmp)).await {
        Err(_) => Err(format!(
            "no data from {} for {}s",
            host,
            idle.min(left).as_secs()
        )),
        Ok(Ok(n)) => Ok(n),
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(0),
        Ok(Err(e)) => Err(format!("read error: {}", e)),
    }
}

struct HttpHead {
    status: u16,
    location: Option<String>,
    chunked: bool,
    content_len: Option<u64>,
}

fn parse_http_head(hdr_str: &str) -> Result<HttpHead, String> {
    let status: u16 = hdr_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| "bad status line".to_string())?;
    let mut head = HttpHead {
        status,
        location: None,
        chunked: false,
        content_len: None,
    };
    for line in hdr_str.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let k = k.trim();
        if k.eq_ignore_ascii_case("location") {
            head.location = Some(v.trim().to_string());
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            head.chunked = v.to_ascii_lowercase().contains("chunked");
        } else if k.eq_ignore_ascii_case("content-length") {
            head.content_len = Some(
                v.trim()
                    .parse()
                    .map_err(|_| "bad Content-Length".to_string())?,
            );
        }
    }
    Ok(head)
}

fn resolve_redirect(current: &str, loc: &str) -> Result<String, String> {
    if loc.starts_with("http") {
        return Ok(loc.to_string());
    }
    let idx = current
        .find("://")
        .ok_or_else(|| "bad redirect location".to_string())?;
    let rest = &current[idx + 3..];
    let origin_end = rest.find('/').map(|p| idx + 3 + p).unwrap_or(current.len());
    Ok(format!(
        "{}/{}",
        &current[..origin_end],
        loc.trim_start_matches('/')
    ))
}

/// Strict chunked-transfer decoder: a malformed size line, a short chunk or a
/// missing terminating 0-size chunk is an error (a truncated body used to decode
/// silently into a shorter, still PK-prefixed ZIP).
fn decode_http_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let rel = data
            .get(i..)
            .and_then(|d| d.windows(2).position(|w| w == b"\r\n"))
            .ok_or_else(|| "chunked body truncated".to_string())?;
        let sz_s = String::from_utf8_lossy(&data[i..i + rel]);
        let len = usize::from_str_radix(sz_s.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| "malformed chunk size".to_string())?;
        i += rel + 2;
        if len == 0 {
            return Ok(out);
        }
        let end = i
            .checked_add(len)
            .ok_or_else(|| "malformed chunk size".to_string())?;
        // `get` instead of `end + 2`: a 16-digit chunk size must not overflow (fuzz smoke suite).
        if data
            .get(end..)
            .is_none_or(|rest| !rest.starts_with(b"\r\n"))
        {
            return Err("chunked body truncated".to_string());
        }
        out.extend_from_slice(&data[i..end]);
        i = end + 2;
    }
}

/// Minimal SHA-256 (FIPS 180-4) so the updater can check SHA256SUMS.txt without a
/// new crate dependency.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut tail = Vec::with_capacity(128);
    let full = data.len() / 64 * 64;
    tail.extend_from_slice(&data[full..]);
    tail.push(0x80);
    while tail.len() % 64 != 56 {
        tail.push(0);
    }
    tail.extend_from_slice(&bit_len.to_be_bytes());
    for block in data[..full]
        .as_chunks::<64>()
        .0
        .iter()
        .chain(tail.as_chunks::<64>().0.iter())
    {
        let mut w = [0u32; 64];
        for t in 0..16 {
            w[t] = u32::from_be_bytes([
                block[4 * t],
                block[4 * t + 1],
                block[4 * t + 2],
                block[4 * t + 3],
            ]);
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16]
                .wrapping_add(s0)
                .wrapping_add(w[t - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for t in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{:08x}", x)).collect()
}

/// Test-only entry points into this module's private parsers for `crate::fuzz_smoke_tests`.
#[cfg(test)]
pub(crate) mod fuzz_hooks {
    use crate::config::{Config, ProxyConfig};

    pub(crate) fn decode_http_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
        super::decode_http_chunked(data)
    }

    /// `(status, location, chunked, content_length)` of a response head.
    pub(crate) fn parse_http_head(
        hdr: &str,
    ) -> Result<(u16, Option<String>, bool, Option<u64>), String> {
        super::parse_http_head(hdr).map(|h| (h.status, h.location, h.chunked, h.content_len))
    }

    pub(crate) fn resolve_redirect(current: &str, loc: &str) -> Result<String, String> {
        super::resolve_redirect(current, loc)
    }

    pub(crate) fn parse_https_url(url: &str) -> Result<(String, u16, String), String> {
        super::parse_https_url(url)
    }

    pub(crate) fn url_decode(s: &str) -> String {
        super::url_decode(s)
    }

    pub(crate) fn parse_query_str(query: Option<&str>, key: &str) -> Option<String> {
        super::parse_query_str(query, key)
    }

    pub(crate) fn discover_params(query: Option<&str>) -> (String, String) {
        super::discover_params(query)
    }

    pub(crate) fn host_header_allowed(host: Option<&str>, api_port: u16) -> bool {
        super::host_header_allowed(host, api_port)
    }

    pub(crate) fn allowed_cors_origin(origin: Option<&str>, api_port: u16) -> Option<String> {
        super::allowed_cors_origin(origin, api_port)
    }

    pub(crate) fn extract_txt_ips(pkt: &[u8]) -> Vec<String> {
        super::extract_txt_ips(pkt)
    }

    pub(crate) fn parse_semver_tuple(v: &str) -> (u32, u32, u32, u8, u32) {
        super::parse_semver_tuple(v)
    }

    pub(crate) fn custom_rule_domain(rule: &str) -> Option<String> {
        super::custom_rule_domain(rule)
    }

    pub(crate) fn expected_sha256_for(sums: &str, file_name: &str) -> Option<String> {
        super::expected_sha256_for(sums, file_name)
    }

    /// The `POST /api/config` op handling: ops are taken out of `patch` and applied to `cfg`.
    pub(crate) fn apply_config_ops(
        cfg: &mut Config,
        patch: &mut serde_json::Value,
    ) -> Result<(), String> {
        let ops = super::take_config_ops(patch);
        super::apply_config_ops(cfg, &ops)
    }

    pub(crate) fn merge_proxy_patch(base: &ProxyConfig, patch: &serde_json::Value) -> ProxyConfig {
        super::merge_proxy_patch(base, patch)
    }
}

#[cfg(test)]
mod app_cache_tests {
    use super::*;

    #[test]
    fn app_cache_is_dropped_when_the_app_list_changes() {
        let cache = UID_APP_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        cache
            .lock()
            .unwrap()
            .insert(19_999, ("com.old".into(), "Old".into()));
        invalidate_app_cache();
        assert!(!cache.lock().unwrap().contains_key(&19_999));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn webui_token_is_a_meta_tag_not_a_script() {
        let tok = "0123456789abcdef0123456789abcdef";
        let out = inject_webui_token(
            "<html><head><title>x</title></head><body></body></html>",
            tok,
        );
        assert_eq!(
            out,
            "<html><head><title>x</title><meta name=\"ihateads-token\" content=\"0123456789abcdef0123456789abcdef\"></head><body></body></html>"
        );
        assert!(!out.contains("<script"));
        // Only the first </head> is used; a page without one gets the tag at the end.
        assert_eq!(
            inject_webui_token("a</head></head>", tok)
                .matches("ihateads-token")
                .count(),
            1
        );
        assert!(inject_webui_token("<p>x</p>", tok)
            .ends_with("content=\"0123456789abcdef0123456789abcdef\">"));
        // Anything but hex is dropped, so the value can never leave the attribute.
        assert!(inject_webui_token("</head>", "ab\"><svg>").contains("content=\"ab\">"));
    }

    #[test]
    fn v147_report_png_checked() {
        use base64::Engine as _;
        let png = b"\x89PNG\r\n\x1a\nrest";
        let ok = base64::engine::general_purpose::STANDARD.encode(png);
        assert_eq!(decode_report_png(&ok).unwrap(), png.to_vec());
        let gif = base64::engine::general_purpose::STANDARD.encode(b"GIF89a....");
        assert!(decode_report_png(&gif).is_err());
        assert!(decode_report_png("%%%").is_err());
        assert_eq!(max_body_for("POST", "/api/report/save"), 4 * 1024 * 1024);
    }

    #[test]
    fn v147_vpn_ipv6_leak_check() {
        assert!(vpn_ipv6_verdict(false, false, false, true).is_none());
        assert!(vpn_ipv6_verdict(true, true, false, true).unwrap().0);
        assert!(vpn_ipv6_verdict(true, false, true, true).unwrap().0);
        assert!(vpn_ipv6_verdict(true, false, false, false).unwrap().0);
        assert!(!vpn_ipv6_verdict(true, false, false, true).unwrap().0);
        let out = "1: lo: <LOOPBACK,UP>\n    inet6 ::1/128 scope host\n\
3: rmnet_data0: <UP>\n    inet6 2a00:1:2::5/64 scope global dynamic\n";
        assert!(has_global_v6_outside_tunnel(out));
        let only_wg = "9: wg_ihateads: <POINTOPOINT>\n    inet6 fd00::2/128 scope global\n\
4: wlan0: <UP>\n    inet6 fe80::1/64 scope link\n";
        assert!(!has_global_v6_outside_tunnel(only_wg));
        assert!(!has_global_v6_outside_tunnel(""));
    }

    use super::*;

    // ---- v1.0.129: config before WireGuard ----
    fn v129_next_proxy(shared_default: &Config) -> crate::config::ProxyConfig {
        let mut next = shared_default.proxy.clone();
        next.enabled = true;
        next.protocol = "wireguard".to_string();
        next.vpn_mode = "include".to_string();
        next.vpn_include_uids = vec![10189];
        next
    }

    /// The toggle used to run wireguard.sh first and save afterwards, so the script built
    /// its rules from the previous vpn_mode. Now the save comes first and the tunnel step sees
    /// the new values in the saved config.
    #[tokio::test]
    async fn v129_toggle_saves_config_before_wireguard_runs() {
        let shared: crate::config::SharedConfig =
            std::sync::Arc::new(crate::config::ConfigLock::new(Config::default()));
        let next = v129_next_proxy(&Config::default());
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (l1, l2, sh) = (log.clone(), log.clone(), shared.clone());
        let r = persist_then_sync(
            &shared,
            next,
            Some("prof-1".to_string()),
            move |c| {
                l1.lock()
                    .unwrap()
                    .push(format!("save {} {}", c.proxy.vpn_mode, c.proxy.enabled))
            },
            move |p| async move {
                let saved = sh.read().await.proxy.clone();
                l2.lock().unwrap().push(format!(
                    "sync {} sees saved {} {:?}",
                    p.vpn_mode, saved.vpn_mode, saved.vpn_include_uids
                ));
                Ok(())
            },
        )
        .await;
        assert_eq!(r, Ok("prof-1".to_string()));
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "save include true".to_string(),
                "sync include sees saved include [10189]".to_string()
            ]
        );
        let cfg = shared.read().await;
        assert!(cfg.proxy.enabled);
        assert_eq!(cfg.active_proxy_id, "prof-1");
    }

    /// A tunnel that cannot start: the new settings stay saved, switched off.
    #[tokio::test]
    async fn v129_toggle_failure_keeps_settings_switched_off() {
        let shared: crate::config::SharedConfig =
            std::sync::Arc::new(crate::config::ConfigLock::new(Config::default()));
        let next = v129_next_proxy(&Config::default());
        let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (l1, l2) = (log.clone(), log.clone());
        let r = persist_then_sync(
            &shared,
            next,
            None,
            move |c| {
                l1.lock()
                    .unwrap()
                    .push(format!("save {} {}", c.proxy.vpn_mode, c.proxy.enabled))
            },
            move |_p| async move {
                l2.lock().unwrap().push("sync".to_string());
                Err("no handshake".to_string())
            },
        )
        .await;
        assert_eq!(r, Err("no handshake".to_string()));
        assert_eq!(
            *log.lock().unwrap(),
            vec![
                "save include true".to_string(),
                "sync".to_string(),
                "save include false".to_string()
            ]
        );
        let cfg = shared.read().await;
        assert!(!cfg.proxy.enabled);
        assert_eq!(cfg.proxy.vpn_mode, "include");
        assert_eq!(cfg.proxy.vpn_include_uids, vec![10189]);
    }

    /// Switching the tunnel off never "fails" the toggle (stop path), as before.
    #[tokio::test]
    async fn v129_toggle_off_ignores_stop_errors() {
        let shared: crate::config::SharedConfig =
            std::sync::Arc::new(crate::config::ConfigLock::new(Config::default()));
        let mut next = v129_next_proxy(&Config::default());
        next.enabled = false;
        let r = persist_then_sync(
            &shared,
            next,
            None,
            |_c| {},
            |_p| async { Err("x".to_string()) },
        )
        .await;
        assert!(r.is_ok());
        assert_eq!(shared.read().await.proxy.vpn_mode, "include");
    }

    /// A failed rules refresh rolls the routing fields back, but never over a newer change.
    #[tokio::test]
    async fn v129_rules_rollback_only_undoes_its_own_change() {
        let mut base = Config {
            proxy: v129_next_proxy(&Config::default()),
            ..Default::default()
        };
        base.proxy.vpn_mode = "exclude".to_string();
        let prev = base.proxy.clone();
        let mut attempted = prev.clone();
        attempted.vpn_mode = "include".to_string();
        let mut saved = base.clone();
        saved.proxy = attempted.clone();
        let shared: crate::config::SharedConfig =
            std::sync::Arc::new(crate::config::ConfigLock::new(saved));
        let now = rollback_wg_rule_fields(&shared, &prev, &attempted).await;
        assert_eq!(now.proxy.vpn_mode, "exclude");
        assert_eq!(now.proxy.vpn_include_uids, vec![10189]);
        // newer change saved meanwhile: left alone
        let mut newer = attempted.clone();
        newer.vpn_include_uids = vec![10189, 10200];
        shared.write().await.proxy = newer.clone();
        let now = rollback_wg_rule_fields(&shared, &prev, &attempted).await;
        assert_eq!(now.proxy.vpn_mode, "include");
        assert_eq!(now.proxy.vpn_include_uids, vec![10189, 10200]);
    }

    // ---- v1.0.103 api fixes ----

    #[test]
    fn release_signature_check() {
        // Signed with the release key by openssl (pkeyutl -sign -rawin).
        let data = b"abc  x.zip\n";
        let sig = hex_decode(SIG_HEX);
        assert!(release_signature_ok(data, &sig));
        assert!(!release_signature_ok(b"abd  x.zip\n", &sig));
        let mut bad = sig.clone();
        bad[5] ^= 1;
        assert!(!release_signature_ok(data, &bad));
        assert!(!release_signature_ok(data, &sig[..63]));
    }

    const SIG_HEX: &str = "5ba15f652eef6c294eaddbff19323bc17ef1b475b2074af5b566477c8c723b4604d39a08c8cf316ac377a9e0b92fa06e107ed7d9741b9eb5f2e12408bf4d7f06";

    fn hex_decode(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Network test (run with --ignored): downloads the real latest release ZIP,
    /// checks it against SHA256SUMS.txt, and refuses a wrong size.
    #[tokio::test]
    #[ignore]
    async fn fix_net_verified_release_download() {
        let tmp = std::env::temp_dir().join("ihateads_fix_upd");
        let _ = std::fs::create_dir_all(&tmp);
        std::env::set_var("IHATEADS_DATA_DIR", &tmp);
        let info = check_github_update(true, "release").await;
        assert!(info.ok, "{}", info.notes);
        assert!(!info.sha256_url.is_empty() && info.asset_size > 0);
        let part = tmp.join("u.zip.part");
        let n = download_verified_zip(&info, part.to_str().unwrap())
            .await
            .unwrap();
        assert_eq!(n, info.asset_size);
        let mut bad = info.clone();
        bad.asset_size += 1;
        assert!(download_verified_zip(&bad, part.to_str().unwrap())
            .await
            .is_err());
        let mut nosum = info.clone();
        nosum.sha256_url.clear();
        assert!(download_verified_zip(&nosum, part.to_str().unwrap())
            .await
            .is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Live kernel check (Linux only): a half-closed client and a client bound to
    /// 127.0.0.2:<same port as the server> are both attributed to *this* process's uid,
    /// never to the server side socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn fix_token_lookup_live_proc_net() {
        use std::io::Write;
        use std::os::unix::io::FromRawFd;
        if std::fs::read_to_string("/proc/net/tcp").is_err() {
            return;
        }
        // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
        let me = unsafe { libc::geteuid() };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let srv = listener.local_addr().unwrap();

        // 1) half-close
        let mut c = std::net::TcpStream::connect(srv).unwrap();
        let (_s, peer) = listener.accept().unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(crate::sockdiag::tcp_uid(peer, srv), Some(me));

        // 2) client bound to 127.0.0.2:<srv port>
        // SAFETY: `socket` has no preconditions; it returns a fresh fd (or -1), which the code checks below.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
        assert!(fd >= 0);
        let mk = |ip: [u8; 4], port: u16| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip),
            },
            sin_zero: [0; 8],
        };
        let one: libc::c_int = 1;
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: `setsockopt` reads a valid 4-byte `c_int` and `bind` a fully initialised `sockaddr_in`, both owned here; fd >= 0 was asserted above.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &one as *const _ as *const libc::c_void,
                4,
            );
            let b = mk([127, 0, 0, 2], srv.port());
            if libc::bind(fd, &b as *const _ as *const libc::sockaddr, len) != 0 {
                libc::close(fd);
                return; // 127.0.0.2 not routable here
            }
            let d = mk([127, 0, 0, 1], srv.port());
            assert_eq!(
                libc::connect(fd, &d as *const _ as *const libc::sockaddr, len),
                0
            );
        }
        // SAFETY: takes sole ownership of the fd opened above; it is not used or closed anywhere else.
        let _c2 = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        let (_s2, peer2) = listener.accept().unwrap();
        assert_eq!(peer2.port(), srv.port());
        assert_eq!(crate::sockdiag::tcp_uid(peer2, srv), Some(me));
        // The server end of that connection (local = srv) is never the answer for a
        // tuple nobody owns.
        let ghost: std::net::SocketAddr = format!("127.0.0.3:{}", srv.port()).parse().unwrap();
        assert_eq!(crate::sockdiag::tcp_uid(ghost, srv), None);
    }

    const PROC_HDR: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    #[test]
    fn fix_proc_net_addr_hex_matches_kernel_format() {
        let a: std::net::SocketAddr = "127.0.0.1:15380".parse().unwrap();
        if cfg!(target_endian = "little") {
            assert_eq!(crate::sockdiag::proc_net_addr_hex(a), "0100007F:3C14");
            let b: std::net::SocketAddr = "127.0.0.2:15380".parse().unwrap();
            assert_eq!(crate::sockdiag::proc_net_addr_hex(b), "0200007F:3C14");
            let v6: std::net::SocketAddr = "[::1]:80".parse().unwrap();
            assert_eq!(
                crate::sockdiag::proc_net_addr_hex(v6),
                "00000000000000000000000001000000:0050"
            );
        }
    }

    #[test]
    fn fix_token_lookup_half_closed_client_is_attributed() {
        // Client sent the request and shutdown(SHUT_WR): client FIN_WAIT2, server CLOSE_WAIT.
        let t = format!("{}{}{}", PROC_HDR,
            "   0: 0100007F:3C14 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1\n",
            "   1: 0100007F:9C40 0100007F:3C14 05 00000000:00000000 00:00000000 00000000 10123        0 201 1\n");
        let t = format!("{}{}", t,
            "   2: 0100007F:3C14 0100007F:9C40 08 00000000:00000000 00:00000000 00000000     0        0 202 1\n");
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(&t, "0100007F:9C40", "0100007F:3C14"),
            Some(10123)
        );
        assert!(!uid_may_receive_token(10123, &HashSet::new()));
    }

    #[test]
    fn fix_token_lookup_ignores_same_port_on_other_address() {
        // Attacker bound 127.0.0.2:15380 and connected to 127.0.0.1:15380. The daemon's
        // accepted socket (uid 0, local port 15380) must not be taken for the client.
        let t = format!("{}{}{}{}", PROC_HDR,
            "   0: 0100007F:3C14 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1\n",
            "   1: 0100007F:3C14 0200007F:3C14 01 00000000:00000000 00:00000000 00000000     0        0 301 1\n",
            "   2: 0200007F:3C14 0100007F:3C14 01 00000000:00000000 00:00000000 00000000 10456        0 302 1\n");
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(&t, "0200007F:3C14", "0100007F:3C14"),
            Some(10456)
        );
        // Unknown tuple -> None (token withheld).
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(&t, "0300007F:3C14", "0100007F:3C14"),
            None
        );
    }

    #[test]
    fn fix_token_lookup_skips_orphan_timewait_and_conflicts() {
        // Orphaned FIN_WAIT2 / TIME_WAIT minisocks print uid 0 and inode 0.
        let t = format!("{}{}{}", PROC_HDR,
            "   0: 0100007F:9C40 0100007F:3C14 05 00000000:00000000 00:00000000 00000000     0        0 0 1\n",
            "   1: 0100007F:9C40 0100007F:3C14 06 00000000:00000000 00:00000000 00000000     0        0 0 1\n");
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(&t, "0100007F:9C40", "0100007F:3C14"),
            None
        );
        let c = format!("{}{}{}", PROC_HDR,
            "   0: 0100007F:9C40 0100007F:3C14 01 00000000:00000000 00:00000000 00000000 10001        0 5 1\n",
            "   1: 0100007F:9C40 0100007F:3C14 01 00000000:00000000 00:00000000 00000000     0        0 6 1\n");
        assert_eq!(
            crate::sockdiag::proc_tcp_uid_in(&c, "0100007F:9C40", "0100007F:3C14"),
            None
        );
    }

    #[test]
    fn fix_token_trust_fails_closed() {
        let empty = HashSet::new();
        assert!(uid_may_receive_token(0, &empty));
        assert!(uid_may_receive_token(1000, &empty));
        assert!(uid_may_receive_token(2000, &empty));
        assert!(uid_may_receive_token(1_002_000, &empty));
        assert!(!uid_may_receive_token(10_123, &empty));
        let mut t = HashSet::new();
        t.insert(10_200u32);
        assert!(uid_may_receive_token(10_200, &t));
        assert!(!uid_may_receive_token(10_201, &t));
    }

    #[test]
    fn fix_token_eq_and_query_routes() {
        assert!(token_eq("abcd", "abcd"));
        assert!(!token_eq("abce", "abcd"));
        assert!(!token_eq("abc", "abcd"));
        assert!(!token_eq("", ""));
        assert!(query_token_route("GET", "/"));
        assert!(query_token_route("GET", "/api/app-icon"));
        assert!(!query_token_route("POST", "/api/toggle"));
        assert!(!query_token_route("GET", "/api/config"));
        let k = format!("pkg=com.x&iv=2&k={}", icon_key());
        assert_eq!(icon_key().len(), 32);
        assert!(icon_key_ok("GET", "/api/app-icon", Some(&k)));
        assert!(!icon_key_ok("GET", "/api/apps", Some(&k)));
        assert!(!icon_key_ok("GET", "/api/config", Some(&k)));
        assert!(!icon_key_ok("POST", "/api/app-icon", Some(&k)));
        assert!(!icon_key_ok("GET", "/api/app-icon", Some("pkg=com.x&k=")));
        assert!(!icon_key_ok(
            "GET",
            "/api/app-icon",
            Some("pkg=com.x&k=00000000000000000000000000000000")
        ));
        assert!(!icon_key_ok("GET", "/api/app-icon", None));
        assert_eq!(max_body_for("POST", "/api/config"), MAX_REQUEST_BYTES);
        assert_eq!(max_body_for("POST", "/api/toggle"), MAX_SMALL_BODY_BYTES);
    }

    #[test]
    fn fix_host_header_rebinding_guard() {
        assert!(host_header_allowed(None, 15380));
        assert!(host_header_allowed(Some("127.0.0.1:15380"), 15380));
        assert!(host_header_allowed(Some("localhost:15380"), 15380));
        assert!(host_header_allowed(Some("127.0.0.1"), 15380));
        assert!(host_header_allowed(Some("[::1]:15380"), 15380));
        assert!(!host_header_allowed(Some("evil.example"), 15380));
        assert!(!host_header_allowed(Some("evil.example:15380"), 15380));
        assert!(!host_header_allowed(Some("127.0.0.1:9999"), 15380));
    }

    #[test]
    fn fix_icon_inflate_is_bounded() {
        use flate2::write::DeflateEncoder;
        use std::io::Write;
        let mut enc = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(&vec![0u8; 4 * 1024 * 1024]).unwrap();
        let comp = enc.finish().unwrap();
        // Declared 100 KB, really 4 MB -> refused without inflating it all.
        assert!(inflate_bounded(&comp, 100 * 1024).is_none());
        let mut enc = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(b"hello icon").unwrap();
        let comp = enc.finish().unwrap();
        assert_eq!(inflate_bounded(&comp, 10).unwrap(), b"hello icon");
        assert!(inflate_bounded(&comp, MAX_ICON_ENTRY_BYTES + 1).is_none());
    }

    #[test]
    fn fix_chunked_decoder_is_strict() {
        assert_eq!(
            decode_http_chunked(b"4\r\nPK\x03\x04\r\n0\r\n\r\n").unwrap(),
            b"PK\x03\x04"
        );
        assert_eq!(
            decode_http_chunked(b"2;x=y\r\nab\r\n1\r\nc\r\n0\r\n\r\n").unwrap(),
            b"abc"
        );
        // Truncated: no terminating chunk / short chunk / garbage size.
        assert!(decode_http_chunked(b"4\r\nPK\x03\x04\r\n").is_err());
        assert!(decode_http_chunked(b"10\r\nPK\x03\x04\r\n0\r\n\r\n").is_err());
        assert!(decode_http_chunked(b"zz\r\nab\r\n0\r\n\r\n").is_err());
        assert!(decode_http_chunked(b"").is_err());
    }

    #[test]
    fn fix_sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(&vec![b'a'; 1_000_000]),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn fix_sha256sums_lookup() {
        let sums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF  ihateads-v1.0.103-universal.zip\n\
                    ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff *other.zip\n";
        assert_eq!(
            expected_sha256_for(sums, "ihateads-v1.0.103-universal.zip").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert!(expected_sha256_for(sums, "other.zip").is_some());
        assert!(expected_sha256_for(sums, "missing.zip").is_none());
        assert!(expected_sha256_for("abc  x.zip", "x.zip").is_none());
    }

    #[test]
    fn v135_api_port_closes_only_when_idle_and_nothing_in_flight() {
        // 15 min idle, last request 14:59 ago -> still open
        assert!(!api_idle_expired(15, 1000, 1000 + 899, 0));
        // 15:00 ago, nothing in flight -> close
        assert!(api_idle_expired(15, 1000, 1000 + 900, 0));
        // a long request (list update) still running -> stay open
        assert!(!api_idle_expired(15, 1000, 1000 + 5000, 1));
        // "always open"
        assert!(!api_idle_expired(0, 0, u64::MAX, 0));
        // clock going backwards never closes early
        assert!(!api_idle_expired(5, 2000, 1000, 0));
    }

    #[tokio::test]
    async fn v135_ping_is_answered_and_is_not_a_wake() {
        let dir = std::env::temp_dir().join(format!("iha_ping_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let server = tokio::net::UnixDatagram::bind(dir.join("srv")).unwrap();
        let client = tokio::net::UnixDatagram::bind(dir.join("cli")).unwrap();
        let mut buf = [0u8; 64];
        client.send_to(b"ping", dir.join("srv")).await.unwrap();
        let r = server.recv_from(&mut buf).await;
        assert!(answer_ping(&server, &buf, r).await, "ping recognised");
        let mut got = [0u8; 8];
        let n = client.recv(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"pong");
        client.send_to(b"wake", dir.join("srv")).await.unwrap();
        let r = server.recv_from(&mut buf).await;
        assert!(!answer_ping(&server, &buf, r).await, "wake is not a ping");
        client.send_to(b"dnsq", dir.join("srv")).await.unwrap();
        let r = server.recv_from(&mut buf).await;
        assert!(
            answer_ping(&server, &buf, r).await,
            "dnsq is a probe, not a wake"
        );
        let n = client.recv(&mut got).await.unwrap();
        assert_eq!(&got[..n], b"ok");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v135_wake_api_without_daemon_gives_up_quickly() {
        let t0 = std::time::Instant::now();
        // An unused port and no wake socket: false within the wait, never a hang.
        assert!(!cli_wake_api(1, Duration::from_millis(600)));
        assert!(t0.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn fix_rate_limited_github_is_an_error_not_up_to_date() {
        let body = br#"{"message":"API rate limit exceeded for 1.2.3.4.","documentation_url":"x"}"#;
        let e = github_json_from_reply(403, body).unwrap_err();
        assert!(e.contains("rate limit"), "{}", e);
        assert!(github_json_from_reply(500, b"oops").is_err());
        assert!(github_json_from_reply(200, br#"{"tag_name":"v1"}"#).is_ok());
    }

    #[test]
    fn fix_http_head_parsing() {
        let h = parse_http_head("HTTP/1.1 302 Found\r\nLocation: https://x/y\r\nContent-Length: 0")
            .unwrap();
        assert_eq!(h.status, 302);
        assert_eq!(h.location.as_deref(), Some("https://x/y"));
        let h = parse_http_head("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked").unwrap();
        assert!(h.chunked);
        assert!(parse_http_head("HTTP/1.1 200 OK\r\nContent-Length: nope").is_err());
        assert_eq!(
            resolve_redirect("https://a.b/c/d", "/e").unwrap(),
            "https://a.b/e"
        );
    }

    #[test]
    fn webui_open_update_check_uses_short_cache() {
        assert_eq!(update_cache_max_age(true, true), 0);
        assert_eq!(update_cache_max_age(true, false), 0);
        assert_eq!(update_cache_max_age(false, true), UPDATE_OPEN_MAX_AGE_SECS);
        assert_eq!(update_cache_max_age(false, false), UPDATE_CACHE_TTL_SECS);
    }

    #[test]
    fn fix_stale_update_status_reconciled() {
        let job = json!({"state":"installing","target_version":"v1.0.103","downloaded":0,"total":0,"message":""});
        assert_eq!(reconcile_update_status(&job, "1.0.103", 5)["state"], "done");
        assert_eq!(
            reconcile_update_status(&job, "v1.0.102", 5)["state"],
            "failed"
        );
        let dl = json!({"state":"downloading","target_version":"v1.0.103"});
        assert_eq!(reconcile_update_status(&dl, "v1.0.102", 5)["state"], "idle");
        let done = json!({"state":"done","target_version":"v1.0.103"});
        assert_eq!(
            reconcile_update_status(&done, "v1.0.103", 5)["state"],
            "done"
        );
        assert_eq!(
            reconcile_update_status(&done, "v1.0.103", 4000)["state"],
            "idle"
        );
    }

    #[test]
    fn fix_config_ops_do_not_clobber_concurrent_changes() {
        let mut cfg = Config {
            custom_block: vec!["picker.example##.ad".into(), "old.example".into()],
            custom_allow: vec![],
            ..Config::default()
        };
        let n0 = cfg.filter_lists.len();
        cfg.filter_lists.push(crate::config::FilterList {
            name: "A".into(),
            url: "https://a.example/list.txt".into(),
            enabled: true,
            category: "custom".into(),
            last_updated: 7,
            rule_count: 42,
        });
        let mut patch = json!({
            "custom_block_add": ["new.example"],
            "custom_block_remove": ["old.example"],
            "custom_allow_add": ["ok.example"],
            "filter_list_set": {"url": "https://a.example/list.txt", "enabled": false},
            "enabled": true
        });
        let ops = take_config_ops(&mut patch);
        assert_eq!(ops.len(), 4);
        assert!(patch.get("custom_block_add").is_none() && patch.get("enabled").is_some());
        apply_config_ops(&mut cfg, &ops).unwrap();
        assert_eq!(
            cfg.custom_block,
            vec!["picker.example##.ad".to_string(), "new.example".to_string()]
        );
        assert_eq!(cfg.custom_allow, vec!["ok.example".to_string()]);
        let a = cfg
            .filter_lists
            .iter()
            .find(|l| l.url == "https://a.example/list.txt")
            .unwrap();
        assert!(!a.enabled);
        assert_eq!(a.rule_count, 42); // download results kept
        let mut p2 = json!({"filter_list_remove": "https://a.example/list.txt",
                            "filter_list_add": {"name": "B", "url": "https://b.example/l.txt", "category": "custom"}});
        let ops2 = take_config_ops(&mut p2);
        apply_config_ops(&mut cfg, &ops2).unwrap();
        assert_eq!(cfg.filter_lists.len(), n0 + 1);
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url == "https://b.example/l.txt" && l.enabled));
        let mut bad = json!({"filter_list_set": {"url": "https://nope", "enabled": true}});
        assert!(apply_config_ops(&mut cfg, &take_config_ops(&mut bad)).is_err());
    }

    #[test]
    fn userscript_ops_touch_only_their_script() {
        let mut cfg = Config {
            userscripts: vec![
                crate::config::UserScript {
                    id: "a".into(),
                    name: "A".into(),
                    ..Default::default()
                },
                crate::config::UserScript {
                    id: "b".into(),
                    name: "B".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let mut p = json!({"userscript_set": [{"id": "a", "name": "A2", "enabled": true},
            {"id": "c", "name": "C"}], "userscript_remove": ["b"]});
        apply_config_ops(&mut cfg, &take_config_ops(&mut p)).unwrap();
        let names: Vec<_> = cfg
            .userscripts
            .iter()
            .map(|u| (u.id.as_str(), u.name.as_str(), u.enabled))
            .collect();
        assert_eq!(names, vec![("a", "A2", true), ("c", "C", false)]);
        let mut bad = json!({"userscript_set": [{"name": "no id"}]});
        assert!(apply_config_ops(&mut cfg, &take_config_ops(&mut bad)).is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn api_write_gives_up_on_a_stalled_reader() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (srv, _) = l.accept().await.unwrap();
        let mut st = ApiStream {
            inner: srv,
            cors_origin: None,
        };
        let body = vec![b'x'; 64 << 20];
        let e = write_raw(&mut st, 200, "text/plain", &body)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn canary_pick_prefers_newest_of_equal_versions() {
        let list = vec![
            json!({"tag_name": "v1.0.5", "published_at": "2026-12-20T10:00:00Z", "id": 3}),
            json!({"tag_name": "v1.0.6", "published_at": "2026-12-21T10:00:00Z", "id": 2}),
            json!({"tag_name": "v1.0.6", "published_at": "2026-12-19T10:00:00Z", "id": 1}),
            json!({"tag_name": "v1.0.9", "draft": true, "id": 0}),
        ];
        assert_eq!(pick_canary_release(&list).unwrap()["id"], 2);
        assert!(pick_canary_release(&[]).is_none());
    }

    #[tokio::test]
    async fn bench_reader_caps_body_and_survives_huge_length() {
        let mut huge: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\nabc";
        assert!(read_http1_response(&mut huge).await.unwrap());
        // A long body stops being read at 64 KiB.
        let mut long = b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\n".to_vec();
        long.extend(std::iter::repeat_n(b'x', 200_000));
        let mut r: &[u8] = &long;
        assert!(read_http1_response(&mut r).await.unwrap());
        assert!(r.len() > 100_000, "the rest of the body is left unread");
    }

    #[test]
    fn config_post_error_leaves_live_config_untouched() {
        let live = Config::default();
        let mut val = json!({"query_logging_enabled": !live.query_logging_enabled,
            "excluded_add": 10200, "userscript_set": [{"name": "no id"}]});
        let ops = take_config_ops(&mut val);
        let mut next = live.clone();
        assert!(apply_config_post(&mut next, &val, &ops).is_err());
        // The copy got the merge and the first op; the live config (what is kept) did not.
        assert_ne!(next.query_logging_enabled, live.query_logging_enabled);
        assert!(!live.excluded_uids.contains(&10200));
        let mut val = json!({"https_uids": [10100]});
        let ops = take_config_ops(&mut val);
        let mut next = live.clone();
        apply_config_post(&mut next, &val, &ops).unwrap();
        assert!(next.https_uids_customized && next.https_uids == vec![10100]);
    }

    #[test]
    fn firewall_set_keeps_roaming_lan_and_schedule() {
        let mut cfg = Config::default();
        let mut p = json!({"firewall_set": {"uid": 10300, "block_roaming": true, "block_lan": true,
            "sched_days": 255, "sched_start": 540, "sched_end": 9999}});
        apply_config_ops(&mut cfg, &take_config_ops(&mut p)).unwrap();
        let r = cfg.firewall_rules.iter().find(|r| r.uid == 10300).unwrap();
        assert!(r.block_roaming && r.block_lan && !r.block_wifi && !r.block_mobile);
        assert_eq!((r.sched_days, r.sched_start, r.sched_end), (127, 540, 1439));
        assert!(r.blocks_any());
        // Old configs and rules without the new fields stay compact and load as before.
        let plain = crate::config::FirewallRule {
            uid: 10400,
            block_wifi: true,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&plain).unwrap(),
            r#"{"uid":10400,"block_wifi":true,"block_mobile":false}"#
        );
        let old: crate::config::FirewallRule =
            serde_json::from_str(r#"{"uid":10400,"block_mobile":true}"#).unwrap();
        assert!(old.block_mobile && old.sched_days == 0 && !old.block_lan);
        // A schedule alone blocks nothing: the rule is dropped.
        let mut p = json!({"firewall_set": {"uid": 10300, "sched_days": 31}});
        apply_config_ops(&mut cfg, &take_config_ops(&mut p)).unwrap();
        assert!(!cfg.firewall_rules.iter().any(|r| r.uid == 10300));
    }

    #[test]
    fn issue15_app_rule_bypass_and_firewall_ops() {
        let mut cfg = Config::default();
        let mut p = json!({
            "app_rule_add": {"uid": 10123, "domain": "Ads.Example.com.", "action": "block"},
            "excluded_add": 10200,
            "firewall_set": {"uid": 10300, "block_wifi": true, "block_mobile": false}
        });
        let ops = take_config_ops(&mut p);
        assert_eq!(ops.len(), 3);
        apply_config_ops(&mut cfg, &ops).unwrap();
        assert_eq!(
            cfg.app_rules,
            vec![crate::config::AppRule {
                uid: 10123,
                domain: "ads.example.com".into(),
                action: "block".into()
            }]
        );
        assert!(cfg.excluded_uids.contains(&10200));
        assert!(cfg
            .firewall_rules
            .iter()
            .any(|r| r.uid == 10300 && r.block_wifi && !r.block_mobile));
        // same app + domain: replaced, not duplicated
        let mut p = json!({"app_rule_add": {"uid": 10123, "domain": "ads.example.com", "action": "allow"}, "excluded_add": 10200});
        apply_config_ops(&mut cfg, &take_config_ops(&mut p)).unwrap();
        assert_eq!(cfg.app_rules.len(), 1);
        assert_eq!(cfg.app_rules[0].action, "allow");
        assert_eq!(cfg.excluded_uids.iter().filter(|u| **u == 10200).count(), 1);
        let mut p = json!({"app_rule_remove": {"uid": 10123, "domain": "ads.example.com"}, "excluded_remove": 10200,
                           "firewall_set": {"uid": 10300, "block_wifi": false, "block_mobile": false}});
        apply_config_ops(&mut cfg, &take_config_ops(&mut p)).unwrap();
        assert!(cfg.app_rules.is_empty() && !cfg.excluded_uids.contains(&10200));
        assert!(!cfg.firewall_rules.iter().any(|r| r.uid == 10300));
        // bad input refused
        for bad in [
            json!({"app_rule_add": {"uid": 10123, "domain": "a b", "action": "block"}}),
            json!({"app_rule_add": {"uid": 10123, "domain": "x.example", "action": "maybe"}}),
            json!({"app_rule_add": {"domain": "x.example"}}),
        ] {
            let mut b = bad;
            assert!(apply_config_ops(&mut cfg, &take_config_ops(&mut b)).is_err());
        }
        assert_eq!(
            custom_rule_domain("||Ads.Example.com^").as_deref(),
            Some("ads.example.com")
        );
        assert_eq!(
            custom_rule_domain("@@||ok.example^").as_deref(),
            Some("ok.example")
        );
        assert_eq!(custom_rule_domain("example.com##.ad"), None);
        assert_eq!(url_decode("a%2Eb.c%zz%"), "a.b.c%zz%");
        assert_eq!(url_decode("%E4%B8%AD"), "中");
    }

    #[test]
    fn test_app_label_and_semver_compare() {
        assert_eq!(app_label("com.android.chrome"), "Chrome");
        assert_eq!(app_label("com.instagram.android"), "Instagram");
        assert_eq!(app_label("net.quetta.browser"), "Quetta");
        assert_eq!(app_label("com.example.my_cool_app"), "My Cool App");

        assert!(is_newer_version("v1.0.13", "v1.0.14"));
        assert!(is_newer_version("v1.0.9", "v1.0.10"));
        assert!(!is_newer_version("v1.0.14", "v1.0.14"));
        assert!(!is_newer_version("v1.1.0", "v1.0.99"));
        // Canary / pre-release ordering
        assert!(is_newer_version("v1.0.91", "v1.0.92-canary.1"));
        assert!(is_newer_version("v1.0.92-canary.1", "v1.0.92-canary.2"));
        assert!(is_newer_version("v1.0.92-canary.9", "v1.0.92"));
        assert!(!is_newer_version("v1.0.92", "v1.0.92-canary.3"));
        assert!(!is_newer_version("v1.0.92-canary.2", "v1.0.92-canary.2"));
        // Release channel: a canary device is offered stable even if lower.
        assert_eq!(
            update_offer("v1.0.93-canary.7", "v1.0.92", false),
            (true, true)
        );
        assert_eq!(
            update_offer("v1.0.93-canary.7", "v1.0.93", false),
            (true, false)
        );
        assert_eq!(update_offer("v1.0.92", "v1.0.92", false), (false, false));
        // Canary channel keeps normal ordering.
        assert_eq!(
            update_offer("v1.0.93-canary.7", "v1.0.92", true),
            (false, false)
        );
        assert!(is_newer_version("v1.0.92-canary.10", "v1.0.93-canary.1"));
    }

    #[test]
    fn test_merge_proxy_patch_for_toggle() {
        let base = crate::config::ProxyConfig::default();
        let patch = serde_json::json!({
            "enabled": true,
            "protocol": "wireguard",
            "wg_config": "[Interface]\nPrivateKey = AAAA\n"
        });
        let merged = merge_proxy_patch(&base, &patch);
        assert!(merged.enabled);
        assert_eq!(merged.protocol, "wireguard");
        assert!(merged.wg_config.contains("PrivateKey = AAAA"));
        assert_eq!(merged.port, 1080);
    }

    #[test]
    fn test_extract_apk_icon_from_minimal_zip() {
        // Build a minimal stored ZIP containing res/mipmap-xxhdpi/ic_launcher.png
        let name = b"res/mipmap-xxhdpi/ic_launcher.png";
        let payload = b"\x89PNG\r\n\x1a\nMOCKPNG";
        let mut zip = Vec::new();
        // Local file header
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes()); // version
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&0u16.to_le_bytes()); // method=0 (stored)
        zip.extend_from_slice(&0u32.to_le_bytes()); // time/date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
        zip.extend_from_slice(name);
        zip.extend_from_slice(payload);

        let cd_offset = zip.len() as u32;
        // Central directory header
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // method=0
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        zip.extend_from_slice(name);

        let cd_size = (zip.len() as u32) - cd_offset;
        // EOCD
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&1u16.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());

        let tmp = std::env::temp_dir().join("ihateads_mock_app.apk");
        std::fs::write(&tmp, &zip).unwrap();
        let (bytes, mime) = extract_apk_icon(&tmp).unwrap();
        assert_eq!(mime, "image/png");
        assert_eq!(bytes, payload);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_extract_txt_ips_from_dns_response() {
        // Minimal DNS TXT response for o-o.myaddr.l.google.com -> "74.125.18.133"
        let mut pkt = build_dns_query(0x6101, "o-o.myaddr.l.google.com", 16);
        pkt[2] = 0x81;
        pkt[3] = 0x80;
        pkt[7] = 1; // ANCOUNT=1
                    // Name pointer to offset 12
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&16u16.to_be_bytes()); // TXT
        pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
        pkt.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let txt = b"74.125.18.133";
        pkt.extend_from_slice(&((txt.len() + 1) as u16).to_be_bytes());
        pkt.push(txt.len() as u8);
        pkt.extend_from_slice(txt);

        let ips = extract_txt_ips(&pkt);
        assert_eq!(ips, vec!["74.125.18.133".to_string()]);
    }

    #[test]
    fn test_allowed_cors_origin_rejects_untrusted_and_accepts_webui() {
        assert_eq!(
            allowed_cors_origin(Some("http://127.0.0.1:15380"), 15380).as_deref(),
            Some("http://127.0.0.1:15380")
        );
        assert_eq!(
            allowed_cors_origin(Some("http://localhost:15380"), 15380).as_deref(),
            Some("http://localhost:15380")
        );
        assert_eq!(
            allowed_cors_origin(Some("https://mui.kernelsu.org"), 15380).as_deref(),
            Some("https://mui.kernelsu.org")
        );
        assert_eq!(
            allowed_cors_origin(Some("http://mui.kernelsu.org"), 15380).as_deref(),
            Some("http://mui.kernelsu.org")
        );
        assert!(allowed_cors_origin(Some("https://evil.example"), 15380).is_none());
        assert!(allowed_cors_origin(Some("null"), 15380).is_none());
        assert!(allowed_cors_origin(Some("*"), 15380).is_none());
        assert!(allowed_cors_origin(Some("http://127.0.0.1:9999"), 15380).is_none());
        assert!(allowed_cors_origin(None, 15380).is_none());
    }

    #[test]
    fn test_try_begin_update_check_prevents_concurrent_race() {
        assert!(try_begin_update_check());
        assert!(!try_begin_update_check());
        set_job("idle", 0, 0, "", "");
        assert!(try_begin_update_check());
        set_job("idle", 0, 0, "", "");
    }

    #[test]
    fn update_zip_must_match_tag_and_be_newer() {
        let prop = b"id=ihateads\nversion=v1.0.151\nversionCode=251\n";
        let zip = mock_stored_zip(&[("META-INF/x", b"y"), ("module.prop", prop)]);
        let got = zip_module_prop(&zip).unwrap();
        assert!(check_update_identity(&got, "v1.0.151", Some(250), None, false).is_ok());
        assert!(check_update_identity(&got, "1.0.151", None, None, false).is_ok());
        // Replayed under another tag.
        assert!(check_update_identity(&got, "v1.0.152", Some(250), None, false).is_err());
        // Not newer than installed.
        assert!(check_update_identity(&got, "v1.0.151", Some(251), None, false).is_err());
        assert!(check_update_identity(&got, "v1.0.151", Some(300), None, false).is_err());
        // Channel switch back to stable may go to a lower code, never to a canary.
        assert!(check_update_identity(&got, "v1.0.151", Some(252), None, true).is_ok());
        let canary = "version=v1.0.151-canary.2\nversionCode=250\n";
        assert!(check_update_identity(canary, "v1.0.151-canary.2", Some(251), None, true).is_err());
        assert!(check_update_identity(canary, "v1.0.151-canary.2", Some(249), None, false).is_ok());
        // Missing / bad fields.
        assert!(
            check_update_identity("versionCode=300\n", "v1.0.151", Some(1), None, false).is_err()
        );
        assert!(check_update_identity(
            "version=v1.0.151\nversionCode=abc\n",
            "v1.0.151",
            Some(1),
            None,
            false
        )
        .is_err());
        assert!(zip_module_prop(&mock_stored_zip(&[("sub/module.prop", prop)])).is_none());
        assert!(zip_module_prop(b"PK").is_none());
        assert!(zip_module_prop(&zip[..zip.len() - 3]).is_none());
    }

    #[test]
    fn active_root_manager_is_tried_first() {
        const M: &[ManagerEntry] = &[("magisk", "a", &[]), ("ksud", "b", &[]), ("apd", "c", &[])];
        let names = |v: Vec<ManagerEntry>| v.iter().map(|m| m.0).collect::<Vec<_>>();
        assert_eq!(
            names(manager_order(M, true, false)),
            ["ksud", "magisk", "apd"]
        );
        assert_eq!(
            names(manager_order(M, false, true)),
            ["apd", "magisk", "ksud"]
        );
        assert_eq!(
            names(manager_order(M, true, true)),
            ["ksud", "magisk", "apd"]
        );
        assert_eq!(
            names(manager_order(M, false, false)),
            ["magisk", "ksud", "apd"]
        );
    }

    #[test]
    fn markers_cleared_only_when_live_module_is_the_new_version() {
        assert!(live_module_is(
            "id=ihateads\nversion=v1.0.152\nversionCode=252\n",
            "v1.0.152"
        ));
        assert!(live_module_is(
            "version=v1.0.152-canary.1\n",
            "1.0.152-canary.1"
        ));
        assert!(!live_module_is("version=v1.0.151\n", "v1.0.152"));
        assert!(!live_module_is("", "v1.0.152"));
        assert!(!live_module_is("version=\n", "v"));
    }

    #[test]
    fn canary_updates_with_shared_version_code_are_accepted() {
        // Real pairs: every canary ships the code of the previous stable.
        let c2 = "version=v1.0.151-canary.2\nversionCode=250\n";
        assert!(check_update_identity(
            c2,
            "v1.0.151-canary.2",
            Some(250),
            Some("v1.0.151-canary.1"),
            false
        )
        .is_ok());
        let n1 = "version=v1.0.152-canary.1\nversionCode=251\n";
        assert!(
            check_update_identity(n1, "v1.0.152-canary.1", Some(251), Some("v1.0.151"), false)
                .is_ok()
        );
        let n2 = "version=v1.0.152-canary.2\nversionCode=251\n";
        assert!(check_update_identity(
            n2,
            "v1.0.152-canary.2",
            Some(251),
            Some("v1.0.152-canary.1"),
            false
        )
        .is_ok());
        let st = "version=v1.0.151\nversionCode=251\n";
        assert!(
            check_update_identity(st, "v1.0.151", Some(250), Some("v1.0.151-canary.2"), false)
                .is_ok()
        );
        // Same code but not a newer version: reinstall, replay of an older canary, or unknown installed version.
        assert!(check_update_identity(
            c2,
            "v1.0.151-canary.2",
            Some(250),
            Some("v1.0.151-canary.2"),
            false
        )
        .is_err());
        let c1 = "version=v1.0.151-canary.1\nversionCode=250\n";
        assert!(check_update_identity(
            c1,
            "v1.0.151-canary.1",
            Some(250),
            Some("v1.0.151-canary.2"),
            false
        )
        .is_err());
        assert!(
            check_update_identity(n1, "v1.0.152-canary.1", Some(251), Some("v1.0.152"), false)
                .is_err()
        );
        assert!(check_update_identity(c2, "v1.0.151-canary.2", Some(250), None, false).is_err());
        assert!(
            check_update_identity(c2, "v1.0.151-canary.2", Some(250), Some(""), false).is_err()
        );
        // A channel switch goes back at most one code (the stable line next to the canary).
        assert!(
            check_update_identity(st, "v1.0.151", Some(252), Some("v1.0.153-canary.1"), true)
                .is_ok()
        );
        assert!(
            check_update_identity(st, "v1.0.151", Some(255), Some("v1.0.156-canary.1"), true)
                .is_err()
        );
        // A newer version never makes a lower code acceptable.
        assert!(
            check_update_identity(n1, "v1.0.152-canary.1", Some(252), Some("v1.0.151"), false)
                .is_err()
        );
    }

    #[test]
    fn update_zip_reads_deflated_module_prop() {
        use std::io::Write;
        let prop = b"version=v2.0.0\nversionCode=300\n";
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(prop).unwrap();
        let comp = enc.finish().unwrap();
        let mut zip = mock_stored_zip(&[("module.prop", &comp)]);
        // Patch method (8) and uncompressed size in the local and central headers.
        zip[8] = 8;
        zip[22..26].copy_from_slice(&(prop.len() as u32).to_le_bytes());
        let cd = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        zip[cd + 10] = 8;
        zip[cd + 24..cd + 28].copy_from_slice(&(prop.len() as u32).to_le_bytes());
        assert_eq!(zip_module_prop(&zip).unwrap().as_bytes(), prop);
    }

    fn mock_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut zip = Vec::new();
        let mut cd = Vec::new();
        for (name, payload) in entries {
            let off = zip.len() as u32;
            zip.extend_from_slice(b"PK\x03\x04");
            zip.extend_from_slice(&20u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(&0u32.to_le_bytes());
            zip.extend_from_slice(&0u32.to_le_bytes());
            zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes());
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(payload);
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0u8; 12]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(&cd);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u32.to_le_bytes());
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip
    }

    #[test]
    fn issue25_apk_scan_never_guesses_and_prefers_full_icon_over_layers() {
        // Layers: foreground ranks below every real launcher icon, monochrome/background never.
        let full = score_icon_entry("res/mipmap-mdpi/ic_launcher.png")
            .unwrap()
            .0;
        let fg = score_icon_entry("res/mipmap-xxxhdpi/ic_launcher_foreground.png")
            .unwrap()
            .0;
        assert!(
            fg < full,
            "foreground {fg} must rank below ic_launcher {full}"
        );
        assert!(score_icon_entry("res/mipmap-xxxhdpi/ic_launcher_monochrome.png").is_none());
        assert!(score_icon_entry("res/mipmap-xxxhdpi/ic_launcher_background.png").is_none());
        // Obfuscated names are not guessed.
        assert!(score_icon_entry("res/a3.png").is_none());
        assert!(score_icon_entry("res/eC.png").is_none());

        let png = b"\x89PNG\r\n\x1a\nFULL";
        let fg_png = b"\x89PNG\r\n\x1a\nFG";
        let tmp = std::env::temp_dir().join(format!("ihateads_i25_{}.apk", std::process::id()));
        // Real icon + a higher-density foreground layer: the real icon wins.
        std::fs::write(
            &tmp,
            mock_stored_zip(&[
                ("res/mipmap-xxxhdpi/ic_launcher_foreground.png", &fg_png[..]),
                ("res/mipmap-hdpi/ic_launcher.png", &png[..]),
            ]),
        )
        .unwrap();
        assert_eq!(extract_apk_icon(&tmp).unwrap().0, png.to_vec());
        // Only obfuscated square-ish PNGs (QR code, radio button...): no icon, the WebUI shows
        // the letter avatar instead of an unrelated image.
        let mut big = b"\x89PNG\r\n\x1a\n".to_vec();
        big.extend_from_slice(&13u32.to_be_bytes());
        big.extend_from_slice(b"IHDR");
        big.extend_from_slice(&96u32.to_be_bytes());
        big.extend_from_slice(&96u32.to_be_bytes());
        big.resize(4096, 0);
        std::fs::write(
            &tmp,
            mock_stored_zip(&[
                ("res/a3.png", big.as_slice()),
                ("res/eC.png", big.as_slice()),
            ]),
        )
        .unwrap();
        assert!(extract_apk_icon(&tmp).is_none());
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_image_dimensions_png_and_webp() {
        // Minimal 24-byte PNG IHDR (192x192)
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&192u32.to_be_bytes());
        png.extend_from_slice(&192u32.to_be_bytes());
        assert_eq!(image_dimensions(&png), Some((192, 192)));

        // Minimal 30-byte WebP VP8X (144x144)
        let mut webp = vec![0u8; 30];
        webp[0..4].copy_from_slice(b"RIFF");
        webp[8..12].copy_from_slice(b"WEBP");
        webp[12..16].copy_from_slice(b"VP8X");
        webp[24] = 143; // w - 1
        webp[27] = 143; // h - 1
        assert_eq!(image_dimensions(&webp), Some((144, 144)));
    }

    // ---- issue #17: system CA trust toggle ----

    #[test]
    fn ca_trust_change_detection() {
        let mut cfg = Config::default();
        assert!(!ca_trust_changed(true, &cfg));
        cfg.system_ca_trust = false;
        assert!(ca_trust_changed(true, &cfg));
        assert!(!ca_trust_changed(false, &cfg));
    }

    #[test]
    fn ca_trust_change_steps_are_ordered_safely() {
        // Off: redirect removed before the CA goes away; then the explicit full removal.
        let off = ca_trust_change_steps(false);
        assert!(off[0].0.ends_with("/iptables.sh") && off[0].1 == "reload");
        assert!(off[1].0.ends_with("/cacert.sh") && off[1].1 == "--remove");
        // On: CA installed before the redirect is put back.
        let on = ca_trust_change_steps(true);
        assert!(on[0].0.ends_with("/cacert.sh") && on[0].1.is_empty());
        assert!(on[1].0.ends_with("/iptables.sh") && on[1].1 == "reload");
    }
}

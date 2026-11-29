use crate::config::{Config, SharedConfig};
use crate::filter::FilterEngine;
use crate::stats::{process_rss_kb, Stats};
use rustls::pki_types::ServerName;
use serde::Serialize;
use serde_json::json;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

const MAX_REQUEST_BYTES: usize = 256 * 1024;

#[derive(Debug, Serialize)]
struct AppInfo {
    package: String,
    uid: u32,
    mitm: bool,
    excluded: bool,
}

pub async fn run_api_server(
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
) -> std::io::Result<()> {
    let port = config.read().await.api_port;
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    eprintln!("[api] listening on http://{}", addr);

    loop {
        let (stream, _) = listener.accept().await?;
        let cfg = config.clone();
        let flt = filter.clone();
        let st = stats.clone();
        tokio::spawn(async move {
            let _ = handle_connection(stream, cfg, flt, st).await;
        });
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
) -> std::io::Result<()> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_REQUEST_BYTES {
            write_json(&mut stream, 413, &json!({"ok": false, "error": "payload too large"})).await?;
            return Ok(());
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let raw_target = parts.next().unwrap_or("/");

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
    }

    if content_length > MAX_REQUEST_BYTES {
        write_json(&mut stream, 413, &json!({"ok": false, "error": "payload too large"})).await?;
        return Ok(());
    }

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = &buf[body_start..buf.len().min(body_start + content_length)];

    if method == "OPTIONS" {
        write_raw(&mut stream, 204, "text/plain", &[]).await?;
        return Ok(());
    }

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    match (method, path) {
        ("GET", "/api/status") => {
            let cfg = config.read().await.clone();
            let ca_installed = crate::config::data_dir().join("ca.pem").exists();
            let wg_supported = crate::proxy::is_wg_supported().await;
            let proxy_active = if !cfg.proxy.enabled {
                false
            } else if cfg.proxy.protocol.eq_ignore_ascii_case("wireguard") {
                crate::proxy::is_wg_active()
            } else {
                !cfg.proxy.host.trim().is_empty() && cfg.proxy.port > 0
            };
            let payload = json!({
                "enabled": cfg.enabled,
                "https_mitm_enabled": cfg.https_mitm_enabled,
                "anti_adblock_enabled": cfg.anti_adblock_enabled,
                "ca_installed": ca_installed,
                "version": env!("CARGO_PKG_VERSION"),
                "uptime_secs": stats.uptime_secs(),
                "rss_kb": process_rss_kb(),
                "dns_port": cfg.dns_port,
                "dns6_port": cfg.dns6_port,
                "http_port": cfg.http_port,
                "api_port": cfg.api_port,
                "upstream_mode": cfg.upstream_mode,
                "upstream_dns": cfg.upstream_dns,
                "rules": filter.stats(),
                "excluded_count": cfg.excluded_uids.len(),
                "proxy": {
                    "enabled": cfg.proxy.enabled,
                    "protocol": cfg.proxy.protocol,
                    "active": proxy_active,
                    "wg_supported": wg_supported,
                },
            });
            write_json(&mut stream, 200, &payload).await?;
        }
        ("GET", "/api/stats") => {
            let snap = stats.snapshot(10);
            write_json(&mut stream, 200, &snap).await?;
        }
        ("GET", "/api/logs") => {
            let limit = parse_query_usize(query, "limit").unwrap_or(200);
            let logs = stats.recent_logs(limit);
            write_json(&mut stream, 200, &json!({ "logs": logs })).await?;
        }
        ("DELETE", "/api/logs") => {
            stats.clear_logs();
            write_json(&mut stream, 200, &json!({ "ok": true })).await?;
        }
        ("GET", "/api/config") => {
            let cfg = config.read().await.clone();
            write_json(&mut stream, 200, &cfg).await?;
        }
        ("POST", "/api/config") => {
            match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(val) => {
                    let updated = {
                        let mut cfg = config.write().await;
                        if let Err(e) = cfg.merge_json(&val) {
                            write_json(&mut stream, 400, &json!({ "ok": false, "error": e })).await?;
                            return Ok(());
                        }
                        if val.get("https_uids").is_some() || val.get("https_mitm_enabled").is_some() {
                            cfg.https_uids_customized = true;
                        }
                        let _ = cfg.save();
                        cfg.clone()
                    };
                    let fstats = filter.load_from_disk(&updated);
                    crate::config::update_module_prop_status(
                        true,
                        updated.enabled,
                        updated.https_mitm_enabled,
                        fstats.total_rules,
                        process_rss_kb(),
                    );
                    if val.get("proxy").is_some() {
                        let proxy_cfg = updated.proxy.clone();
                        tokio::spawn(async move {
                            let _ = crate::proxy::sync_wireguard(&proxy_cfg).await;
                        });
                    } else if val.get("excluded_uids").is_some() && crate::proxy::is_wg_active() {
                        let proxy_cfg = updated.proxy.clone();
                        tokio::spawn(async move {
                            crate::proxy::reload_wireguard_exclude(&proxy_cfg).await;
                        });
                    }
                    trigger_iptables_reload();
                    write_json(&mut stream, 200, &json!({ "ok": true, "config": updated })).await?;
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
        ("POST", "/api/toggle") => {
            let requested: Option<bool> = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()));
            let (enabled, https_mitm) = {
                let mut cfg = config.write().await;
                cfg.enabled = requested.unwrap_or(!cfg.enabled);
                let _ = cfg.save();
                (cfg.enabled, cfg.https_mitm_enabled)
            };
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
                    (cfg.enabled, cfg.https_mitm_enabled)
                };
                crate::config::update_module_prop_status(
                    true,
                    enabled,
                    https_mitm,
                    summary.stats.total_rules,
                    process_rss_kb(),
                );
                write_json(&mut stream, 200, &json!({ "ok": true, "summary": summary })).await?;
            }
            Err(e) => {
                write_json(&mut stream, 500, &json!({ "ok": false, "error": e })).await?;
            }
        },
        ("POST", "/api/dns/benchmark") => {
            let requested_mode = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("mode").and_then(|m| m.as_str()).map(|s| s.to_ascii_lowercase()));
            let mode = match requested_mode.as_deref() {
                Some("doh") | Some("dot") | Some("plain") => requested_mode.unwrap(),
                _ => config.read().await.upstream_mode.to_ascii_lowercase(),
            };
            let results = run_dns_benchmark(&mode).await;
            write_json(
                &mut stream,
                200,
                &json!({ "ok": true, "mode": mode, "results": results }),
            )
            .await?;
        }
        ("POST", "/api/dns/leak-test") => {
            let cfg = config.read().await.clone();
            let report = run_dns_leak_test(&cfg).await;
            write_json(&mut stream, 200, &report).await?;
        }
        ("POST", "/api/proxy/toggle") => {
            let requested: Option<bool> = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()));
            let mut next_cfg = config.read().await.proxy.clone();
            next_cfg.enabled = requested.unwrap_or(!next_cfg.enabled);

            if next_cfg.enabled && next_cfg.protocol.eq_ignore_ascii_case("wireguard") {
                if let Err(err) = crate::proxy::sync_wireguard(&next_cfg).await {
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
            } else {
                let _ = crate::proxy::sync_wireguard(&next_cfg).await;
            }

            {
                let mut cfg = config.write().await;
                cfg.proxy.enabled = next_cfg.enabled;
                let _ = cfg.save();
            }
            write_json(
                &mut stream,
                200,
                &json!({
                    "ok": true,
                    "enabled": next_cfg.enabled,
                    "protocol": next_cfg.protocol,
                }),
            )
            .await?;
        }
        ("POST", "/api/proxy/test") => {
            let mut test_cfg = config.read().await.proxy.clone();
            if let Ok(patch) = serde_json::from_slice::<serde_json::Value>(body) {
                if let Ok(mut curr_val) = serde_json::to_value(&test_cfg) {
                    if let (Some(co), Some(po)) = (curr_val.as_object_mut(), patch.as_object()) {
                        for (k, v) in po {
                            co.insert(k.clone(), v.clone());
                        }
                    }
                    if let Ok(merged) = serde_json::from_value(curr_val) {
                        test_cfg = merged;
                    }
                }
            }
            let res = crate::proxy::test_proxy_connection(&test_cfg).await;
            write_json(&mut stream, 200, &res).await?;
        }
        ("GET", "/api/apps") => {
            let (mitm_uids, excluded_uids) = {
                let cfg = config.read().await;
                (
                    cfg.https_uids.iter().copied().collect::<HashSet<u32>>(),
                    cfg.excluded_uids.iter().copied().collect::<HashSet<u32>>(),
                )
            };
            let apps = list_android_apps(&mitm_uids, &excluded_uids).await;
            write_json(&mut stream, 200, &json!({ "apps": apps })).await?;
        }
        ("GET", _) => {
            serve_static(&mut stream, path).await?;
        }
        _ => {
            write_json(&mut stream, 404, &json!({ "ok": false, "error": "not found" })).await?;
        }
    }

    Ok(())
}

/// Best-effort async reload of module iptables rules when running as root on Android.
pub(crate) fn trigger_iptables_reload() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let script = Path::new("/data/adb/modules/ihateads/scripts/iptables.sh");
    if !script.exists() {
        return;
    }
    tokio::spawn(async move {
        let _ = tokio::process::Command::new("sh")
            .args(["/data/adb/modules/ihateads/scripts/iptables.sh", "reload"])
            .output()
            .await;
    });
}

async fn list_android_apps(mitm_uids: &HashSet<u32>, excluded_uids: &HashSet<u32>) -> Vec<AppInfo> {
    let output = tokio::process::Command::new("pm")
        .args(["list", "packages", "-U"])
        .output()
        .await;

    let mut apps = Vec::new();
    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            // Format: "package:com.example.app uid:10234"
            let mut pkg = None;
            let mut uid = None;
            for tok in line.split_whitespace() {
                if let Some(p) = tok.strip_prefix("package:") {
                    pkg = Some(p.to_string());
                } else if let Some(u) = tok.strip_prefix("uid:") {
                    // Some devices emit comma-separated uids; take the first
                    uid = u.split(',').next().and_then(|s| s.parse::<u32>().ok());
                }
            }
            if let (Some(package), Some(u)) = (pkg, uid) {
                apps.push(AppInfo {
                    package,
                    uid: u,
                    mitm: mitm_uids.contains(&u),
                    excluded: excluded_uids.contains(&u),
                });
            }
        }
    }
    apps.sort_by(|a, b| a.package.cmp(&b.package));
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

async fn serve_static(stream: &mut TcpStream, req_path: &str) -> std::io::Result<()> {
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
            write_raw(stream, 200, mime, &bytes).await
        }
        Err(_) => {
            write_json(stream, 404, &json!({ "ok": false, "error": "not found" })).await
        }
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
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return v.parse().ok();
            }
        }
    }
    None
}

async fn write_json<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    value: &T,
) -> std::io::Result<()> {
    let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    write_raw(stream, status, "application/json; charset=utf-8", &body).await
}

async fn write_raw(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, DELETE, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nConnection: close\r\n\r\n",
        status,
        reason,
        content_type,
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

// ---------------------------------------------------------------------------
// DNS Benchmark & Leak Test (#56)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
struct BenchmarkResult {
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

async fn run_dns_benchmark(mode: &str) -> Vec<BenchmarkResult> {
    let connector = make_tls_connector();
    let mut handles = Vec::new();

    for p in BENCH_PROVIDERS {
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
    let tcp = match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(&addr)).await
    {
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

async fn read_http1_response<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<bool> {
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
        while buf.len() < body_start + cl {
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
    let tcp = match tokio::time::timeout(Duration::from_millis(2500), TcpStream::connect(&addr)).await
    {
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
    let (ips1, ips2, (ipv4_intercept, ipv6_tproxy, dot_blocked, private_dns_mode)) =
        tokio::join!(q1, q2, fw);

    let mut seen = HashSet::new();
    let mut resolver_ips = Vec::new();
    for ip in ips1.into_iter().chain(ips2.into_iter()) {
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

    let checks = vec![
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
                format!("IHATEADS_DOT not active (Private DNS: {})", private_dns_mode)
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
    let pdns = tokio::process::Command::new("settings")
        .args(["get", "global", "private_dns_mode"])
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty() && s != "null")
        .unwrap_or_else(|| "unknown".to_string());
    (ipv4, ipv6, dot, pdns)
}

async fn cmd_ok(bin: &str, args: &[&str]) -> bool {
    tokio::process::Command::new(bin)
        .args(args)
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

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
}


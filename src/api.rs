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
const MAX_CACHED_ICONS: usize = 256;
const UPDATE_CACHE_TTL_SECS: u64 = 1800;

static APK_PATH_CACHE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
static UID_APP_CACHE: OnceLock<Mutex<HashMap<u32, (String, String)>>> = OnceLock::new();
static ICON_CACHE: OnceLock<Mutex<HashMap<String, Option<(Vec<u8>, &'static str)>>>> =
    OnceLock::new();
static UPDATE_CACHE: OnceLock<Mutex<Option<(Instant, String, UpdateInfo)>>> = OnceLock::new();
#[allow(dead_code)]
static UPDATE_JOB: OnceLock<Mutex<serde_json::Value>> = OnceLock::new();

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
        let (stream, _peer) = listener.accept().await?;
        let cfg = config.clone();
        let flt = filter.clone();
        let st = stats.clone();
        tokio::spawn(async move {
            let _ = handle_connection(stream, port, cfg, flt, st).await;
        });
    }
}

async fn handle_connection(
    raw_stream: TcpStream,
    api_port: u16,
    config: SharedConfig,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
) -> std::io::Result<()> {
    let peer = raw_stream.peer_addr().ok();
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
            if buf.len() > MAX_REQUEST_BYTES {
                return Ok(Some(usize::MAX));
            }
        }
    })
    .await
    {
        Ok(Ok(Some(usize::MAX))) => {
            write_json(&mut stream, 413, &json!({"ok": false, "error": "payload too large"})).await?;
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
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if key.eq_ignore_ascii_case("x-webui-token") {
                webui_token_hdr = Some(v.trim().to_string());
            } else if key.eq_ignore_ascii_case("origin") {
                origin_hdr = Some(v.trim().to_string());
            }
        }
    }
    stream.cors_origin = allowed_cors_origin(origin_hdr.as_deref(), api_port);

    if content_length > MAX_REQUEST_BYTES {
        write_json(&mut stream, 413, &json!({"ok": false, "error": "payload too large"})).await?;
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

    if method == "OPTIONS" {
        write_raw(&mut stream, 204, "text/plain", &[]).await?;
        return Ok(());
    }

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    // Every API call must present the WebUI token (header or ?t= query parameter).
    // The token is injected into index.html by serve_static, so only the bundled
    // WebUI knows it; other local apps are rejected with 403.
    if path.starts_with("/api/") {
        let expected = crate::config::webui_token();
        let provided = webui_token_hdr.or_else(|| parse_query_str(query, "t"));
        match provided {
            Some(t) if t == expected => {}
            _ => {
                write_json(
                    &mut stream,
                    403,
                    &json!({ "ok": false, "error": "unauthorized" }),
                )
                .await?;
                return Ok(());
            }
        }
    }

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
            let installed_ver = read_installed_module_version();
            let version_clean = installed_ver.trim_start_matches(['v', 'V']).to_string();
            let payload = json!({
                "enabled": cfg.enabled,
                "https_mitm_enabled": cfg.https_mitm_enabled,
                "anti_adblock_enabled": cfg.anti_adblock_enabled,
                "privacy_shield_enabled": cfg.privacy_shield_enabled,
                "strip_tracking_params": cfg.strip_tracking_params,
                "element_picker_enabled": cfg.element_picker_enabled,
                "collapse_empty_ads": cfg.collapse_empty_ads,
                "brave_scriptlets_enabled": cfg.brave_scriptlets_enabled,
                "query_logging_enabled": cfg.query_logging_enabled,
                "dns_rebinding_protection": cfg.dns_rebinding_protection,
                "safe_search_enabled": cfg.safe_search_enabled,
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
                "excluded_count": cfg.excluded_uids.len(),
                "firewall_count": cfg.firewall_rules.iter().filter(|r| r.block_wifi || r.block_mobile).count(),
                "userscripts_active": cfg.userscripts.iter().filter(|u| u.enabled).count(),
                "gaming_count": cfg.gaming_uids.len(),
                "tuning_status": crate::config::read_tuning_status(),
                "proxy": {
                    "enabled": cfg.proxy.enabled,
                    "protocol": cfg.proxy.protocol,
                    "active": proxy_active,
                    "wg_supported": wg_supported,
                    "active_proxy_id": cfg.active_proxy_id,
                    "kill_switch": cfg.proxy.kill_switch,
                    "vpn_mode": cfg.proxy.vpn_mode,
                },
            });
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
                    let prev_snapshot = {
                        let cfg = config.read().await;
                        (cfg.proxy.clone(), cfg.active_proxy_id.clone())
                    };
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
                    stats.set_logging_enabled(updated.query_logging_enabled);
                    if val.get("userscripts").is_some()
                        && crate::userscripts::any_missing(&updated.userscripts)
                    {
                        let us_cfg = config.clone();
                        tokio::spawn(async move {
                            let _ = crate::userscripts::update_remote(&us_cfg).await;
                        });
                    }
                    let needs_filter_reload = val.get("filter_lists").is_some()
                        || val.get("custom_block").is_some()
                        || val.get("custom_allow").is_some()
                        || val.get("brave_scriptlets_enabled").is_some();
                    let fstats = if needs_filter_reload {
                        let flt = filter.clone();
                        let cfg_c = updated.clone();
                        tokio::task::spawn_blocking(move || flt.load_from_disk(&cfg_c))
                            .await
                            .unwrap_or_else(|_| filter.stats())
                    } else {
                        filter.stats()
                    };
                    crate::config::update_module_prop_status(
                        true,
                        updated.enabled,
                        updated.https_mitm_enabled,
                        fstats.total_rules,
                        process_rss_kb(),
                    );
                    if val.get("tuning").is_some() {
                        crate::config::apply_network_tuning(&updated.tuning);
                    }
                    if val.get("proxy").is_some() {
                        if let Err(err) = crate::proxy::sync_wireguard(&updated.proxy).await {
                            if updated.proxy.enabled
                                && updated.proxy.protocol.eq_ignore_ascii_case("wireguard")
                            {
                                // Roll back both proxy and active_proxy_id cleanly to previous snapshot
                                let mut cfg = config.write().await;
                                cfg.proxy = prev_snapshot.0;
                                cfg.active_proxy_id = prev_snapshot.1;
                                cfg.proxy.enabled = false;
                                let _ = cfg.save();
                                write_json(
                                    &mut stream,
                                    400,
                                    &json!({ "ok": false, "error": err }),
                                )
                                .await?;
                                return Ok(());
                            }
                        }
                    } else if (val.get("excluded_uids").is_some() || val.get("tuning").is_some())
                        && crate::proxy::is_wg_active()
                    {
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
        ("POST", "/api/config/reset") => {
            let keep_profiles = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("keep_profiles").and_then(|b| b.as_bool()))
                .unwrap_or(true);
            let updated = {
                let mut cfg = config.write().await;
                cfg.reset_to_defaults(keep_profiles);
                let _ = cfg.auto_populate_browser_uids();
                let _ = cfg.save();
                cfg.clone()
            };
            stats.set_logging_enabled(updated.query_logging_enabled);
            let fstats = {
                let flt = filter.clone();
                let cfg_c = updated.clone();
                tokio::task::spawn_blocking(move || flt.load_from_disk(&cfg_c))
                    .await
                    .unwrap_or_else(|_| filter.stats())
            };
            crate::config::apply_network_tuning(&updated.tuning);
            crate::config::update_module_prop_status(
                true,
                updated.enabled,
                updated.https_mitm_enabled,
                fstats.total_rules,
                process_rss_kb(),
            );
            trigger_iptables_reload();
            write_json(&mut stream, 200, &json!({ "ok": true, "config": updated })).await?;
        }
        ("POST", "/api/toggle") => {
            let requested: Option<bool> = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()));
            let (was_enabled, enabled, https_mitm) = {
                let mut cfg = config.write().await;
                let prev = cfg.enabled;
                cfg.enabled = requested.unwrap_or(!cfg.enabled);
                let _ = cfg.save();
                (prev, cfg.enabled, cfg.https_mitm_enabled)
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

            let active_id_patch = patch
                .as_ref()
                .and_then(|v| v.get("active_proxy_id").and_then(|s| s.as_str()).map(|s| s.to_string()));

            if next_cfg.enabled && next_cfg.protocol.eq_ignore_ascii_case("wireguard") {
                if let Err(err) = crate::proxy::sync_wireguard(&next_cfg).await {
                    // Persist any updated form fields (e.g. pasted wg_config) with enabled=false
                    next_cfg.enabled = false;
                    {
                        let mut cfg = config.write().await;
                        cfg.proxy = next_cfg.clone();
                        if let Some(id) = active_id_patch {
                            cfg.active_proxy_id = id;
                        }
                        let _ = cfg.save();
                    }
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

            let active_proxy_id = {
                let mut cfg = config.write().await;
                cfg.proxy = next_cfg.clone();
                if let Some(id) = active_id_patch {
                    cfg.active_proxy_id = id;
                }
                let _ = cfg.save();
                cfg.active_proxy_id.clone()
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
                write_json(&mut stream, 400, &json!({ "ok": false, "error": "invalid JSON" }))
                    .await?;
                return Ok(());
            };
            let action = val
                .get("action")
                .and_then(|a| a.as_str())
                .unwrap_or("save");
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
                        if let Some(existing) = cfg.proxy_profiles.iter_mut().find(|p| p.id == prof.id)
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
                    write_json(&mut stream, 400, &json!({ "ok": false, "error": "unknown action" }))
                        .await?;
                }
            }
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
        ("GET", "/api/apps") => {
            let cfg_snap = config.read().await.clone();
            let apps = list_android_apps(&cfg_snap).await;
            write_json(&mut stream, 200, &json!({ "apps": apps })).await?;
        }
        ("GET", "/api/app-icon") => {
            let pkg = parse_query_str(query, "pkg").unwrap_or_default();
            if pkg.is_empty()
                || !pkg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
            {
                write_json(&mut stream, 400, &json!({ "ok": false, "error": "invalid pkg" })).await?;
            } else if let Some((bytes, mime)) = get_app_icon_bytes(&pkg).await {
                write_raw_cached(&mut stream, 200, mime, &bytes, "public, max-age=86400").await?;
            } else {
                write_json(&mut stream, 404, &json!({ "ok": false, "error": "icon not found" })).await?;
            }
        }
        ("GET", "/api/update") => {
            let force = parse_query_str(query, "force").as_deref() == Some("1");
            let channel = config.read().await.update_channel.clone();
            let info = check_github_update(force, &channel).await;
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
                    set_job("downloading", 0, 0, "Starting download", &info.latest_version);
                    let url = info.download_url.clone();
                    let ver = info.latest_version.clone();
                    tokio::spawn(async move {
                        run_update_job(&url, &ver).await;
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
            let query_token_ok = parse_query_str(query, "t")
                .map(|t| t == crate::config::webui_token())
                .unwrap_or(false);
            let may_inject_token = query_token_ok || peer_may_receive_token(peer);
            serve_static(&mut stream, path, may_inject_token).await?;
        }
        _ => {
            write_json(&mut stream, 404, &json!({ "ok": false, "error": "not found" })).await?;
        }
    }

    Ok(())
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
        tokio::process::Command::new("pm")
            .args(["list", "packages", "-f", "-U"])
            .output(),
        tokio::process::Command::new("pm")
            .args(["list", "packages", "-3"])
            .output()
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
                map.entry(u).or_insert((pkg, lbl));
            }
        }
    }

    apps.sort_by(|a, b| {
        let a_active = a.mitm || a.excluded || a.block_wifi || a.block_mobile || a.vpn_include || a.gaming;
        let b_active = b.mitm || b.excluded || b.block_wifi || b.block_mobile || b.vpn_include || b.gaming;
        b_active
            .cmp(&a_active)
            .then_with(|| a.label.to_ascii_lowercase().cmp(&b.label.to_ascii_lowercase()))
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
/// variants, KsuWebUI standalone and MMRL).
const TOKEN_TRUSTED_PACKAGES: &[&str] = &[
    "me.weishu.kernelsu",
    "com.rifsxd.ksunext",
    "com.sukisu.ultra",
    "me.bmax.apatch",
    "com.topjohnwu.magisk",
    "io.github.vvb2060.magisk",
    "io.github.huskydg.magisk",
    "io.github.a13e300.ksuwebui",
    "com.dergoogler.mmrl",
    "com.dergoogler.mmrl.wx",
];

fn trusted_manager_uids() -> HashSet<u32> {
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
/// in index.html. Previously every local app could GET `/` and scrape the token, which
/// made the API token useless against other apps on the device. Now only root, system,
/// shell and the root-manager apps get it automatically; a browser opened through the
/// module's Action button carries the token in `?t=` instead.
fn peer_may_receive_token(peer: Option<std::net::SocketAddr>) -> bool {
    // Non-root dev/desktop runs: /proc UID attribution is meaningless, keep old behaviour.
    if unsafe { libc::geteuid() } != 0 {
        return true;
    }
    let Some(peer) = peer else { return true };
    match crate::https::lookup_local_tcp_uid(peer) {
        // Fail open if the kernel hides /proc/net/tcp so the WebUI never bricks.
        None => true,
        Some(uid) => {
            let app_id = uid % 100_000;
            if matches!(app_id, 0 | 1000 | 2000) {
                return true;
            }
            let trusted = trusted_manager_uids();
            // packages.list unreadable (SELinux / odd ROM): fail open rather than lock the WebUI.
            trusted.is_empty() || trusted.contains(&uid)
        }
    }
}

async fn serve_static(
    stream: &mut ApiStream,
    req_path: &str,
    may_inject_token: bool,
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
            if mime.starts_with("text/html") && !may_inject_token {
                write_raw(stream, 200, mime, &bytes).await
            } else if mime.starts_with("text/html") {
                let token = crate::config::webui_token();
                let inject = format!(
                    "<script>window.__WEBUI_TOKEN='{}';</script></head>",
                    token
                );
                let html = String::from_utf8_lossy(&bytes).replacen("</head>", &inject, 1);
                let html = if html.contains("__WEBUI_TOKEN") {
                    html
                } else {
                    // Fallback for pages without a </head> tag
                    format!(
                        "{}\n<script>window.__WEBUI_TOKEN='{}';</script>",
                        html, token
                    )
                };
                write_raw(stream, 200, mime, html.as_bytes()).await
            } else {
                write_raw(stream, 200, mime, &bytes).await
            }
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
    parse_query_str(query, key)?.parse().ok()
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
    stream.inner.write_all(header.as_bytes()).await?;
    if !body.is_empty() {
        stream.inner.write_all(body).await?;
    }
    stream.inner.flush().await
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
        "com", "org", "net", "io", "me", "co", "in", "tv", "app", "apps", "android", "mobile",
        "gp", "google", "sec", "client", "frontpage", "mediaclient", "inc", "ltd", "global",
        "intl", "user", "lite",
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
        .split(|c| c == '_' || c == '-')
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

    let mut apk_paths: Vec<String> = Vec::new();
    {
        let pcache = APK_PATH_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(m) = pcache.lock() {
            if let Some(p) = m.get(pkg) {
                apk_paths.push(p.clone());
            }
        }
    }
    if let Ok(out) = tokio::process::Command::new("pm")
        .args(["path", pkg])
        .output()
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

    if let Ok(mut map) = cache.lock() {
        if map.len() >= MAX_CACHED_ICONS {
            map.clear();
        }
        map.insert(pkg.to_string(), extracted.clone());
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

#[allow(dead_code)]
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
    file.seek(SeekFrom::Start(file_len - tail_len as u64)).ok()?;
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
    let mut fallback_cands: Vec<(u32, u16, u32, u32, u64, &'static str)> = Vec::new();
    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if &cd[pos..pos + 4] != b"PK\x01\x02" {
            break;
        }
        let method = u16::from_le_bytes([cd[pos + 10], cd[pos + 11]]);
        let comp_size = u32::from_le_bytes([cd[pos + 20], cd[pos + 21], cd[pos + 22], cd[pos + 23]]);
        let uncomp_size = u32::from_le_bytes([cd[pos + 24], cd[pos + 25], cd[pos + 26], cd[pos + 27]]);
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let local_off = u32::from_le_bytes([cd[pos + 42], cd[pos + 43], cd[pos + 44], cd[pos + 45]]) as u64;

        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > cd.len() {
            break;
        }
        let name = String::from_utf8_lossy(&cd[name_start..name_end]);
        pos = name_end + extra_len + comment_len;

        if (method != 0 && method != 8) || uncomp_size == 0 || uncomp_size > 512 * 1024 {
            continue;
        }
        if let Some((score, mime)) = score_icon_entry(&name) {
            let full_score = score * 1000;
            if best.map(|b| full_score > b.0).unwrap_or(true) {
                best = Some((full_score, method, comp_size, uncomp_size, local_off, mime));
            }
        } else {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("res/")
                && !lower.ends_with(".9.png")
                && (1024..=131072).contains(&uncomp_size)
            {
                let mime_opt = if lower.ends_with(".png") {
                    Some("image/png")
                } else if lower.ends_with(".webp") {
                    Some("image/webp")
                } else {
                    None
                };
                if let Some(mime) = mime_opt {
                    let fb_score = if uncomp_size <= 65536 {
                        20_000 + uncomp_size
                    } else {
                        10_000 + (131072 - uncomp_size)
                    };
                    fallback_cands.push((fb_score, method, comp_size, uncomp_size, local_off, mime));
                }
            }
        }
    }

    if let Some((chosen_score, method, comp_size, uncomp_size, local_off, mime)) = best {
        let bytes = read_zip_entry(&mut file, file_len, method, comp_size, uncomp_size, local_off)?;
        return Some((chosen_score, bytes, mime));
    }

    fallback_cands.sort_by(|a, b| b.0.cmp(&a.0));
    fallback_cands.truncate(16);
    for (chosen_score, method, comp_size, uncomp_size, local_off, mime) in fallback_cands {
        let Some(bytes) = read_zip_entry(&mut file, file_len, method, comp_size, uncomp_size, local_off) else {
            continue;
        };
        if let Some((w, h)) = image_dimensions(&bytes) {
            if w == h && (48..=512).contains(&w) {
                return Some((chosen_score, bytes, mime));
            }
        }
    }
    None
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
    file.seek(SeekFrom::Start(local_off + 30 + l_name_len + l_extra_len))
        .ok()?;

    let mut comp_buf = vec![0u8; comp_size as usize];
    file.read_exact(&mut comp_buf).ok()?;
    if method == 0 {
        Some(comp_buf)
    } else {
        let mut dec = DeflateDecoder::new(&comp_buf[..]);
        let mut out = Vec::with_capacity(uncomp_size as usize);
        dec.read_to_end(&mut out).ok()?;
        Some(out)
    }
}

fn image_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    // PNG: 8-byte signature + IHDR chunk (width @ 16..20, height @ 20..24)
    if bytes.len() >= 24
        && &bytes[0..8] == b"\x89PNG\r\n\x1a\n"
        && &bytes[12..16] == b"IHDR"
    {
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
    if lower.ends_with(".9.png") || lower.contains("background") {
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

    if lower.contains("ic_launcher_round") {
        Some((120 + density_bonus, mime))
    } else if lower.contains("ic_launcher") {
        Some((110 + density_bonus, mime))
    } else if lower.contains("app_icon") || lower.contains("icon_launcher") || lower.contains("ic_app") {
        Some((95 + density_bonus, mime))
    } else if lower.contains("launcher") {
        Some((80 + density_bonus, mime))
    } else if lower.contains("foreground") {
        Some((60 + density_bonus, mime))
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
    let mut next = || parts.next().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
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

async fn check_github_update(force: bool, channel: &str) -> UpdateInfo {
    let canary = channel == "canary";
    let current_version = read_installed_module_version();
    let cache = UPDATE_CACHE.get_or_init(|| Mutex::new(None));
    if !force {
        if let Ok(guard) = cache.lock() {
            if let Some((ts, ref cached_channel, ref cached)) = *guard {
                if cached_channel == channel && ts.elapsed().as_secs() < UPDATE_CACHE_TTL_SECS {
                    let mut out = cached.clone();
                    out.current_version = current_version.clone();
                    let (avail, switch) = update_offer(&current_version, &out.latest_version, canary);
                    out.update_available = avail;
                    out.channel_switch = switch;
                    return out;
                }
            }
        }
    }

    match fetch_github_release(canary).await {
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
            if let Some(assets) = val.get("assets").and_then(|a| a.as_array()) {
                for a in assets {
                    let name = a.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    let url = a
                        .get("browser_download_url")
                        .and_then(|u| u.as_str())
                        .unwrap_or("");
                    if name.ends_with("-universal.zip") {
                        download_url = url.to_string();
                        break;
                    } else if download_url.is_empty() && name.ends_with(".zip") {
                        download_url = url.to_string();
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
    releases
        .iter()
        .filter(|r| !r.get("draft").and_then(|d| d.as_bool()).unwrap_or(false))
        .filter(|r| r.get("tag_name").and_then(|t| t.as_str()).is_some())
        .max_by_key(|r| parse_semver_tuple(r.get("tag_name").and_then(|t| t.as_str()).unwrap_or("")))
        .cloned()
        .ok_or_else(|| "no releases found".to_string())
}

async fn fetch_github_json(api_path: &str) -> Result<serde_json::Value, String> {
    let host = "api.github.com";
    let mut addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((host, 443)),
    )
    .await
    .map_err(|_| "DNS timeout resolving api.github.com".to_string())?
    .map_err(|e| format!("DNS error: {}", e))?
    .collect();
    addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    let addr = addrs
        .into_iter()
        .next()
        .ok_or_else(|| "no IP for api.github.com".to_string())?;

    let raw = tokio::time::timeout(Duration::from_secs(4), async {
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect api.github.com: {}", e))?;
        let connector = make_tls_connector();
        let sni = ServerName::try_from(host.to_string())
            .map_err(|_| "invalid SNI".to_string())?;
        let mut tls = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("tls error: {}", e))?;
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: api.github.com\r\nUser-Agent: ihateadsd\r\nAccept: application/vnd.github+json\r\nConnection: close\r\n\r\n",
            api_path
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write error: {}", e))?;
        let mut buf = Vec::with_capacity(16 * 1024);
        tls.read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read error: {}", e))?;
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| "GitHub API request timed out (4s)".to_string())??;

    let hdr_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
    let is_chunked = hdr_str
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
    let body_raw = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_http_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    serde_json::from_slice(&body).map_err(|e| format!("invalid GitHub JSON: {}", e))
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
    let data_dir = std::env::var("IHATEADS_DATA_DIR")
        .unwrap_or_else(|_| "/data/adb/ihateads".to_string());
    if let Ok(bytes) = serde_json::to_vec(&job) {
        let _ = std::fs::write(format!("{}/update.status", data_dir), bytes);
    }
}

async fn read_update_job() -> serde_json::Value {
    let data_dir = std::env::var("IHATEADS_DATA_DIR")
        .unwrap_or_else(|_| "/data/adb/ihateads".to_string());
    if let Ok(bytes) = tokio::fs::read(format!("{}/update.status", data_dir)).await {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
            return v;
        }
    }
    update_job()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

async fn run_update_job(url: &str, ver: &str) {
    let data_dir = std::env::var("IHATEADS_DATA_DIR")
        .unwrap_or_else(|_| "/data/adb/ihateads".to_string());
    let dest = format!("{}/update.zip", data_dir);
    match download_zip_with_progress(url, &dest, ver).await {
        Ok(data) => {
            if data.len() < 4 || &data[..2] != b"PK" {
                set_job("failed", 0, 0, "downloaded file is not a valid module ZIP", ver);
                return;
            }
            set_job(
                "installing",
                data.len() as u64,
                data.len() as u64,
                "Installing module (daemon restarts automatically)...",
                ver,
            );
            let res = install_module_zip(&dest).await;
            let _ = tokio::fs::remove_file(&dest).await;
            match res {
                Ok(msg) => {
                    // Clear KernelSU/Magisk pending-reboot markers when live module is already synced
                    if tokio::fs::metadata("/data/adb/modules/ihateads/module.prop")
                        .await
                        .is_ok()
                    {
                        let _ = tokio::fs::remove_file("/data/adb/modules/ihateads/update").await;
                        let _ = tokio::fs::remove_file("/data/adb/modules/ihateads/remove").await;
                        let _ = tokio::fs::remove_dir_all("/data/adb/modules_update/ihateads").await;
                    }
                    set_job("done", 0, 0, &msg, ver);
                }
                Err(e) => set_job("failed", 0, 0, &e, ver),
            }
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(&dest).await;
            set_job("failed", 0, 0, &e, ver);
        }
    }
}

async fn install_module_zip(zip_path: &str) -> Result<String, String> {
    // The manager binary is not always on the daemon's PATH. Magisk lives at
    // /data/adb/magisk/magisk, KernelSU at /data/adb/ksu/bin/ksud and APatch at
    // /data/adb/ap/bin/apd, so check PATH first, then those well-known paths.
    const MANAGERS: &[(&str, &str, &[&str])] = &[
        ("magisk", "/data/adb/magisk/magisk", &["--install-module"]),
        ("ksud", "/data/adb/ksu/bin/ksud", &["module", "install"]),
        ("apd", "/data/adb/ap/bin/apd", &["module", "install"]),
    ];
    let is_root = unsafe { libc::geteuid() } == 0;
    for &(name, abs_path, args) in MANAGERS {
        let prog = if command_exists(name).await {
            name.to_string()
        } else if executable_at(abs_path).await {
            abs_path.to_string()
        } else {
            continue;
        };
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let out = if is_root {
            tokio::process::Command::new(&prog)
                .args(&argv)
                .arg(zip_path)
                .output()
                .await
                .map_err(|e| format!("spawn {}: {}", name, e))?
        } else {
            // Daemon runs without root: elevate through su instead of failing.
            let cmdline = format!("{} {} \"{}\"", prog, argv.join(" "), zip_path);
            tokio::process::Command::new("su")
                .arg("-c")
                .arg(&cmdline)
                .output()
                .await
                .map_err(|e| format!("spawn su ({}): {}", name, e))?
        };
        let stdout: String = String::from_utf8_lossy(&out.stdout).chars().take(500).collect();
        let stderr: String = String::from_utf8_lossy(&out.stderr).chars().take(500).collect();
        if out.status.success() {
            return Ok(format!("installed via {} (daemon restarting...)", name));
        }
        return Err(format!(
            "{} failed: {} {}",
            name,
            stderr.trim(),
            stdout.trim()
        ));
    }
    Err(
        "no module manager found (magisk/ksud/apd). Use Download ZIP and flash it from your root manager app instead"
            .to_string(),
    )
}

async fn executable_at(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match tokio::fs::metadata(path).await {
        Ok(m) => m.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

async fn command_exists(bin: &str) -> bool {
    tokio::process::Command::new("sh")
        .arg("-c")
        .arg(format!("command -v {} >/dev/null 2>&1", bin))
        .status()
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
        Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "bad port".to_string())?),
        None => (authority.to_string(), 443),
    };
    Ok((host, port, path.to_string()))
}

/// Download a module ZIP over HTTPS, following redirects (GitHub release assets
/// redirect to the CDN), reporting progress into the shared update job state.
async fn download_zip_with_progress(url: &str, dest: &str, ver: &str) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _redirect in 0..6 {
        let (host, port, path) = parse_https_url(&current)?;
        let addr = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host((host.as_str(), port)),
        )
        .await
        .map_err(|_| "DNS timeout".to_string())?
        .map_err(|e| format!("DNS error: {}", e))?
        .next()
        .ok_or_else(|| format!("no IP for {}", host))?;

        let raw = tokio::time::timeout(Duration::from_secs(90), async {
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("connect {}: {}", host, e))?;
            let connector = make_tls_connector();
            let sni = ServerName::try_from(host.clone())
                .map_err(|_| "invalid SNI".to_string())?;
            let mut tls = connector
                .connect(sni, tcp)
                .await
                .map_err(|e| format!("tls error: {}", e))?;
            let req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ihateadsd\r\nAccept: */*\r\nConnection: close\r\n\r\n",
                path, host
            );
            tls.write_all(req.as_bytes())
                .await
                .map_err(|e| format!("write error: {}", e))?;
            let mut buf = Vec::new();
            tls.read_to_end(&mut buf)
                .await
                .map_err(|e| format!("read error: {}", e))?;
            Ok::<Vec<u8>, String>(buf)
        })
        .await
        .map_err(|_| "download timed out (90s)")??;

        let hdr_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| "malformed HTTP response".to_string())?;
        let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
        let status: u16 = hdr_str
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| "bad status line".to_string())?;
        let mut location: Option<String> = None;
        let mut chunked = false;
        let mut content_len: Option<usize> = None;
        for line in hdr_str.lines().skip(1) {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("location:") {
                location = Some(line[9..].trim().to_string());
            } else if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                chunked = true;
            } else if lower.starts_with("content-length:") {
                content_len = line[15..].trim().parse().ok();
            }
        }
        let body = &raw[hdr_end + 4..];

        if (300..400).contains(&status) {
            let loc = location.ok_or_else(|| format!("redirect {} without Location", status))?;
            current = if loc.starts_with("http") {
                loc
            } else if let Some(idx) = current.find("://") {
                let rest = &current[idx + 3..];
                let origin_end = rest
                    .find('/')
                    .map(|p| idx + 3 + p)
                    .unwrap_or(current.len());
                format!(
                    "{}/{}",
                    &current[..origin_end],
                    loc.trim_start_matches('/')
                )
            } else {
                return Err("bad redirect location".to_string());
            };
            continue;
        }
        if status != 200 {
            return Err(format!("HTTP {} for {}", status, host));
        }
        let data = if chunked { decode_http_chunked(body) } else { body.to_vec() };
        set_job(
            "downloading",
            data.len() as u64,
            content_len.map(|c| c as u64).unwrap_or(data.len() as u64),
            "Downloading module ZIP...",
            ver,
        );
        tokio::fs::write(dest, &data)
            .await
            .map_err(|e| format!("write {}: {}", dest, e))?;
        return Ok(data);
    }
    Err("too many redirects".to_string())
}

fn decode_http_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        let Some(rel) = data[i..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let sz_s = String::from_utf8_lossy(&data[i..i + rel]);
        let Ok(len) = usize::from_str_radix(sz_s.split(';').next().unwrap_or("").trim(), 16) else {
            break;
        };
        i += rel + 2;
        if len == 0 || i + len > data.len() {
            break;
        }
        out.extend_from_slice(&data[i..i + len]);
        i += len;
        if data.get(i..i + 2) == Some(b"\r\n") {
            i += 2;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(update_offer("v1.0.93-canary.7", "v1.0.92", false), (true, true));
        assert_eq!(update_offer("v1.0.93-canary.7", "v1.0.93", false), (true, false));
        assert_eq!(update_offer("v1.0.92", "v1.0.92", false), (false, false));
        // Canary channel keeps normal ordering.
        assert_eq!(update_offer("v1.0.93-canary.7", "v1.0.92", true), (false, false));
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
}


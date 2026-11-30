mod api;
mod ca;
mod config;
mod dns;
mod filter;
mod https;
mod proxy;
mod stats;

use crate::ca::CaAuthority;
use crate::config::Config;
use crate::filter::FilterEngine;
use crate::stats::Stats;
use std::sync::Arc;
use tokio::sync::RwLock;

const BYPASS_GID: libc::gid_t = 19999;

fn main() {
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "ihateadsd {} - Ultra-lightweight Rust DNS + HTTPS AdBlocker\n\n\
                     USAGE:\n  ihateadsd [OPTIONS]\n\n\
                     OPTIONS:\n  -h, --help       Print help information\n  -V, --version    Print version information\n\n\
                     ENVIRONMENT:\n  IHATEADS_CONFIG   Path to config.json (default: /data/adb/ihateads/config.json)\n  IHATEADS_DATA_DIR Data directory for lists & CA (default: parent of config)\n  IHATEADS_WEBROOT  WebUI static directory",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            "-V" | "--version" => {
                println!("ihateadsd {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            _ => {}
        }
    }

    // Set dedicated GID 19999 BEFORE creating the Tokio runtime so every worker
    // thread and outbound socket inherits GID 19999 (bionic setgid is per-thread).
    // This lets iptables bypass ihateadsd via `--gid-owner 19999` while still
    // intercepting Android `netd` (UID 0, GID 0).
    unsafe {
        if libc::geteuid() == 0 {
            if libc::setgid(BYPASS_GID) != 0 {
                eprintln!(
                    "[ihateadsd] warning: setgid({}) failed: {}",
                    BYPASS_GID,
                    std::io::Error::last_os_error()
                );
            } else {
                eprintln!("[ihateadsd] process GID set to {} for iptables bypass", BYPASS_GID);
            }
        }
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
}

async fn async_main() {
    // Install rustls ring crypto provider explicitly.
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut cfg = Config::load();
    let tstatus = crate::config::apply_network_tuning(&cfg.tuning);
    eprintln!(
        "[tuning] cc={} (bbr_avail={}) tfo={} wg_mtu={}",
        tstatus.congestion_control,
        tstatus.bbr_available,
        tstatus.tcp_fastopen,
        cfg.tuning.wg_mtu
    );
    let filter = FilterEngine::new();
    let fstats = filter.load_from_disk(&cfg);
    eprintln!(
        "[ihateadsd] v{} loaded {} rules (domains={}, allow={}, url={}, cosmetic={})",
        env!("CARGO_PKG_VERSION"),
        fstats.total_rules,
        fstats.domain_rules,
        fstats.allow_rules,
        fstats.url_rules,
        fstats.cosmetic_rules
    );

    // Initialize persistent Root CA & auto-tick installed browsers for HTTPS MITM
    // when `https_uids` has not been manually customized yet.
    let ca_opt = match CaAuthority::load_or_generate() {
        Ok(ca) => {
            eprintln!(
                "[ca] ready (hash={}, exported={})",
                ca.subject_hash_old(),
                ca.cacert_path().display()
            );
            let auto_browsers = cfg.auto_populate_browser_uids();
            if !auto_browsers.is_empty() {
                let summary: Vec<String> = auto_browsers
                    .iter()
                    .map(|(p, u)| format!("{}({})", p, u))
                    .collect();
                eprintln!(
                    "[https] auto-selected {} default browser(s): {}",
                    auto_browsers.len(),
                    summary.join(", ")
                );
                api::trigger_iptables_reload();
            }
            Some(ca)
        }
        Err(e) => {
            eprintln!("[ca] warning: failed to init Root CA ({}); HTTPS MITM disabled", e);
            None
        }
    };

    // Publish live status to module.prop for KernelSU / Magisk module cards
    crate::config::update_module_prop_status(
        true,
        cfg.enabled,
        cfg.https_mitm_enabled,
        fstats.total_rules,
        crate::stats::process_rss_kb(),
    );

    // Start WireGuard tunnel on boot if enabled (Zero Android VPN Slot)
    if cfg.proxy.enabled && cfg.proxy.protocol.eq_ignore_ascii_case("wireguard") {
        let wg_cfg = cfg.proxy.clone();
        tokio::spawn(async move {
            if let Err(e) = proxy::sync_wireguard(&wg_cfg).await {
                eprintln!("[proxy] boot WireGuard start skipped: {}", e);
            }
        });
    }

    let shared_config = Arc::new(RwLock::new(cfg));
    let stats = Stats::new();

    // Start DNS adblocking proxy (IPv4 + IPv6 UDP/TCP)
    let dns_cfg = shared_config.clone();
    let dns_flt = filter.clone();
    let dns_st = stats.clone();
    tokio::spawn(async move {
        dns::run_dns_server(dns_cfg, dns_flt, dns_st).await;
    });

    // Start transparent HTTP/HTTPS MITM proxy if Root CA is ready
    if let Some(ca) = ca_opt {
        let https_cfg = shared_config.clone();
        let https_flt = filter.clone();
        let https_st = stats.clone();
        tokio::spawn(async move {
            if let Err(e) = https::run_https_proxy(https_cfg, https_flt, https_st, ca).await {
                eprintln!("[https] proxy error: {}", e);
            }
        });
    }

    // Start local WebUI + JSON API server
    let api_handle = tokio::spawn(api::run_api_server(
        shared_config.clone(),
        filter.clone(),
        stats.clone(),
    ));

    // Automatic online filter download on fresh install / missing lists + 24h periodic refresh
    {
        let bg_cfg = shared_config.clone();
        let bg_flt = filter.clone();
        tokio::spawn(async move {
            let need_now = {
                let c = bg_cfg.read().await;
                bg_flt.needs_initial_download(&c)
            };
            if need_now {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                eprintln!("[filter] auto-downloading missing/initial enabled filter lists...");
                match bg_flt.update_lists(&bg_cfg).await {
                    Ok(summary) => {
                        let (enabled, https_mitm) = {
                            let c = bg_cfg.read().await;
                            (c.enabled, c.https_mitm_enabled)
                        };
                        crate::config::update_module_prop_status(
                            true,
                            enabled,
                            https_mitm,
                            summary.stats.total_rules,
                            crate::stats::process_rss_kb(),
                        );
                        eprintln!(
                            "[filter] auto-download complete: {} rules loaded",
                            summary.stats.total_rules
                        );
                    }
                    Err(e) => eprintln!("[filter] auto-download failed: {}", e),
                }
            }

            // Lightweight 24h periodic refresh loop
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(86400)).await;
                if let Ok(summary) = bg_flt.update_lists(&bg_cfg).await {
                    let (enabled, https_mitm) = {
                        let c = bg_cfg.read().await;
                        (c.enabled, c.https_mitm_enabled)
                    };
                    crate::config::update_module_prop_status(
                        true,
                        enabled,
                        https_mitm,
                        summary.stats.total_rules,
                        crate::stats::process_rss_kb(),
                    );
                }
            }
        });
    }

    // Background Wi-Fi <-> 5G network-change watcher for active WireGuard tunnel (Bug #4)
    {
        let net_cfg = shared_config.clone();
        tokio::spawn(async move {
            let mut last_table: Option<String> = None;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(8)).await;
                let wg_active_cfg = {
                    let c = net_cfg.read().await;
                    c.proxy.enabled && c.proxy.protocol.eq_ignore_ascii_case("wireguard")
                };
                if !wg_active_cfg || !proxy::is_wg_active() {
                    last_table = None;
                    continue;
                }
                if let Some(curr_table) = detect_active_net_table().await {
                    if let Some(ref prev) = last_table {
                        if prev != &curr_table {
                            eprintln!(
                                "[proxy] network table changed ({} -> {}); refreshing WireGuard routes",
                                prev, curr_table
                            );
                            let _ = tokio::process::Command::new("sh")
                                .args([
                                    "/data/adb/modules/ihateads/scripts/wireguard.sh",
                                    "reload-exclude",
                                ])
                                .output()
                                .await;
                        }
                    }
                    last_table = Some(curr_table);
                }
            }
        });
    }

    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
                return;
            }
        }
        let _ = tokio::signal::ctrl_c().await;
    };

    tokio::select! {
        res = api_handle => {
            match res {
                Ok(Err(e)) => eprintln!("[api] server exited with error: {}", e),
                Err(e) => eprintln!("[api] task panicked: {}", e),
                Ok(Ok(())) => {}
            }
        }
        _ = shutdown => {
            eprintln!("[ihateadsd] shutting down cleanly");
            crate::config::update_module_prop_status(false, false, false, 0, 0);
        }
    }
}

async fn detect_active_net_table() -> Option<String> {
    // Mirror scripts/wireguard.sh get_active_net_table(): Android marks its ACTIVE
    // network with `fwmark 0x0/0xffff lookup <table>` policy rules. The 32000 rule
    // is the `from all unreachable` trap and must never be treated as a table name.
    let out = tokio::process::Command::new("ip")
        .args(["rule", "show"])
        .output()
        .await
        .ok()?;
    if out.status.success() {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut tbl: Option<String> = None;
        for line in stdout.lines() {
            if !line.contains("fwmark 0x0/0xffff") || !line.contains("lookup") {
                continue;
            }
            let last = match line.split_whitespace().last() {
                Some(t) => t,
                None => continue,
            };
            if last == "unreachable" || last == "local_network" || last == "198" {
                continue;
            }
            tbl = Some(last.to_string());
        }
        if let Some(t) = tbl {
            return Some(t);
        }
    }

    // Fallback: the default route through wlan/rmnet/eth/ccmni carries the table id.
    let out = tokio::process::Command::new("ip")
        .args(["route", "show", "table", "all"])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if !line.starts_with("default via ") {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let dev_ok = tokens
            .iter()
            .any(|d| {
                d.starts_with("wlan")
                    || d.starts_with("rmnet")
                    || d.starts_with("eth")
                    || d.starts_with("ccmni")
            });
        if !dev_ok {
            continue;
        }
        for (i, tok) in tokens.iter().enumerate() {
            if *tok == "table" {
                if let Some(t) = tokens.get(i + 1) {
                    if !t.is_empty() && *t != "198" {
                        return Some(t.to_string());
                    }
                }
            }
        }
    }
    None
}

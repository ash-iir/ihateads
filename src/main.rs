mod api;
mod brave;
mod ca;
mod config;
mod dns;
mod filter;
mod https;
mod proxy;
mod stats;
mod userscripts;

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
                     OPTIONS:\n  -h, --help       Print help information\n  --update-lists   Ask the running daemon to re-download all enabled filter lists\n  -V, --version    Print version information\n\n\
                     ENVIRONMENT:\n  IHATEADS_CONFIG   Path to config.json (default: /data/adb/ihateads/config.json)\n  IHATEADS_DATA_DIR Data directory for lists & CA (default: parent of config)\n  IHATEADS_WEBROOT  WebUI static directory",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            "--update-lists" => {
                std::process::exit(cli_update_lists());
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

    // Never sit in an app cgroup: Android freezes cached apps' whole cgroup,
    // which would stall DNS for the entire device while the manager app is
    // backgrounded.
    detach_from_app_cgroup();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");
    rt.block_on(async_main());
}

/// Keep a long-lived engine task alive: if it exits or panics, restart it with
/// exponential backoff (1s..60s) instead of silently losing filtering until reboot.
async fn supervise<F, Fut>(name: &'static str, mut start_task: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut backoff: u64 = 1;
    loop {
        let handle = tokio::spawn(start_task());
        let outcome = match handle.await {
            Ok(()) => "exited",
            Err(e) if e.is_panic() => "panicked",
            Err(_) => "cancelled",
        };
        eprintln!(
            "[supervisor] {} task {}; restarting in {}s",
            name, outcome, backoff
        );
        tokio::time::sleep(std::time::Duration::from_secs(backoff)).await;
        backoff = (backoff.saturating_mul(2)).min(60);
    }
}

/// Protect daemon from LMKD/OPLUS throttling & re-home out of ALL app cgroups
/// across both cgroup v2 and v1 hierarchies (`0::/`, `freezer`, `cpu`, `cpuset`, `blkio`, `stune`).
///
/// Zero-reboot installs and in-app updates start ihateadsd from the root-manager app's
/// su session, inheriting `/apps/uid_*` and `/top-app` cgroups. Android's app freezer and
/// ColorOS/OPLUS HANS throttle/freeze those cgroups when the manager app is backgrounded,
/// stalling DNS/HTTPS for the entire device until the app is reopened.
fn detach_from_app_cgroup() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }

    // 1. Protect from LMKD / OPLUS background killer
    match std::fs::write("/proc/self/oom_score_adj", "-1000\n") {
        Ok(()) => eprintln!("[ihateadsd] oom_score_adj set to -1000"),
        Err(e) => eprintln!("[ihateadsd] warning: failed to set oom_score_adj: {}", e),
    }

    // 2. Re-home into root `/` across ALL mounted cgroup v2 & v1 hierarchies
    let pid_line = format!("{}\n", std::process::id());
    const ROOT_CGROUP_PROCS: &[(&str, &str)] = &[
        ("v2", "/sys/fs/cgroup/cgroup.procs"),
        ("freezer", "/dev/freezer/cgroup.procs"),
        ("cpu", "/dev/cpuctl/cgroup.procs"),
        ("cpuset", "/dev/cpuset/cgroup.procs"),
        ("blkio", "/dev/blkio/cgroup.procs"),
        ("stune", "/dev/stune/cgroup.procs"),
    ];
    let mut moved: Vec<&str> = Vec::new();
    for &(name, procs_path) in ROOT_CGROUP_PROCS {
        if std::path::Path::new(procs_path).exists()
            && std::fs::write(procs_path, &pid_line).is_ok()
        {
            moved.push(name);
        }
    }
    if !moved.is_empty() {
        eprintln!(
            "[cgroup] re-homed pid {} to root cgroups: {}",
            std::process::id(),
            moved.join(", ")
        );
    }
}

/// Lightweight periodic check ensuring OPLUS/Android never re-attaches ihateadsd to an app cgroup.
fn ensure_root_cgroups_quiet() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Ok(cg) = std::fs::read_to_string("/proc/self/cgroup") else {
        return;
    };
    let in_non_root = cg.lines().any(|l| {
        if let Some((_, path)) = l.rsplit_once(':') {
            !path.is_empty() && path != "/"
        } else {
            false
        }
    });
    if in_non_root {
        let pid_line = format!("{}\n", std::process::id());
        for procs_path in [
            "/sys/fs/cgroup/cgroup.procs",
            "/dev/freezer/cgroup.procs",
            "/dev/cpuctl/cgroup.procs",
            "/dev/cpuset/cgroup.procs",
            "/dev/blkio/cgroup.procs",
            "/dev/stune/cgroup.procs",
        ] {
            if std::path::Path::new(procs_path).exists() {
                let _ = std::fs::write(procs_path, &pid_line);
            }
        }
    }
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
        "[ihateadsd] v{} loaded {} rules (domains={}, allow={}, url={}, cosmetic={}, brave_scriptlets={})",
        env!("CARGO_PKG_VERSION"),
        fstats.total_rules,
        fstats.domain_rules,
        fstats.allow_rules,
        fstats.url_rules,
        fstats.cosmetic_rules,
        fstats.scriptlet_rules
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

    let query_logging_enabled = cfg.query_logging_enabled;
    let shared_config = Arc::new(RwLock::new(cfg));
    // Load persisted stats so query counts / blocked domains survive module updates
    let stats = Stats::load_from_file(&crate::stats::stats_file());
    stats.set_logging_enabled(query_logging_enabled);
    stats.sync_live_counters();

    // Periodic persistence + module.prop description refresh (every 30s)
    {
        let st = stats.clone();
        let cfg2 = shared_config.clone();
        let flt2 = filter.clone();
        tokio::spawn(async move {
            let path = crate::stats::stats_file();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                st.save_if_dirty(&path);
                st.maybe_refresh_module_prop(&cfg2, &flt2).await;
            }
        });
    }

    // Start DNS adblocking proxy (IPv4 + IPv6 UDP/TCP), supervised so a panic can
    // never silently kill filtering until the next reboot.
    let dns_cfg = shared_config.clone();
    let dns_flt = filter.clone();
    let dns_st = stats.clone();
    tokio::spawn(supervise("dns", move || {
        let cfg = dns_cfg.clone();
        let flt = dns_flt.clone();
        let st = dns_st.clone();
        async move { dns::run_dns_server(cfg, flt, st).await }
    }));

    // Start transparent HTTP/HTTPS MITM proxy if Root CA is ready
    if let Some(ca) = ca_opt {
        let https_cfg = shared_config.clone();
        let https_flt = filter.clone();
        let https_st = stats.clone();
        tokio::spawn(supervise("https", move || {
            let cfg = https_cfg.clone();
            let flt = https_flt.clone();
            let st = https_st.clone();
            let ca = ca.clone();
            async move {
                if let Err(e) = https::run_https_proxy(cfg, flt, st, ca).await {
                    eprintln!("[https] proxy error: {}", e);
                }
            }
        }));
    }

    // Start local WebUI + JSON API server (supervised; an API crash no longer
    // takes the whole daemon down, and shutdown is now signal-driven only)
    let api_cfg = shared_config.clone();
    let api_flt = filter.clone();
    let api_st = stats.clone();
    tokio::spawn(supervise("api", move || {
        let cfg = api_cfg.clone();
        let flt = api_flt.clone();
        let st = api_st.clone();
        async move {
            if let Err(e) = api::run_api_server(cfg, flt, st).await {
                eprintln!("[api] server exited with error: {}", e);
            }
        }
    }));

    // Remote UserScripts: load cached copies, fetch any enabled-but-missing ones.
    {
        let us_cfg = shared_config.clone();
        let missing = {
            let c = us_cfg.read().await;
            userscripts::load_from_disk(&c.userscripts);
            userscripts::any_missing(&c.userscripts)
        };
        if missing {
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                for r in userscripts::update_remote(&us_cfg).await {
                    eprintln!(
                        "[userscripts] {} {} {}",
                        if r.ok { "updated" } else { "failed" },
                        r.id,
                        r.error.unwrap_or(r.version)
                    );
                }
            });
        }
    }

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

    // Background VoLTE / 5G / Wi-Fi network-change & firewall survival watcher (15s poll).
    // Runs continuously whether WireGuard is ON or OFF so stale DoH/DoT sockets are dropped
    // on ERR_NETWORK_CHANGED, WireGuard routes refresh, and flushed iptables chains auto-restore.
    {
        let net_cfg = shared_config.clone();
        tokio::spawn(async move {
            let mut last_fp: Option<String> = None;
            let mut ticks: u32 = 0;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                ticks = ticks.wrapping_add(1);

                let (enabled, wg_active_cfg) = {
                    let c = net_cfg.read().await;
                    (
                        c.enabled,
                        c.proxy.enabled && c.proxy.protocol.eq_ignore_ascii_case("wireguard"),
                    )
                };

                let mut net_changed = false;
                if let Some(curr_fp) = read_proc_net_fingerprint() {
                    if let Some(ref prev) = last_fp {
                        if prev != &curr_fp {
                            net_changed = true;
                            eprintln!(
                                "[net] network changed ({} -> {}); clearing stale DNS TLS pool",
                                prev, curr_fp
                            );
                            dns::clear_tls_pool();
                            if wg_active_cfg && proxy::is_wg_active() {
                                eprintln!("[net] refreshing WireGuard routes after network change");
                                let _ = tokio::process::Command::new("sh")
                                    .args([
                                        "/data/adb/modules/ihateads/scripts/wireguard.sh",
                                        "reload-exclude",
                                    ])
                                    .output()
                                    .await;
                            }
                        }
                    }
                    last_fp = Some(curr_fp);
                }

                // Periodically ensure OPLUS/Android hasn't moved us back into an app cgroup (every 30s, pure Rust)
                if ticks % 2 == 0 {
                    ensure_root_cgroups_quiet();
                }

                // Firewall survival check on network change or every 300s (20 ticks)
                if enabled && unsafe { libc::geteuid() } == 0 && (net_changed || ticks % 20 == 0) {
                    let script = std::path::Path::new("/data/adb/modules/ihateads/scripts/iptables.sh");
                    if script.exists() {
                        let ok = tokio::process::Command::new("iptables")
                            .args(["-t", "nat", "-C", "OUTPUT", "-j", "IHATEADS_DNS"])
                            .output()
                            .await
                            .map(|o| o.status.success())
                            .unwrap_or(true);
                        if !ok {
                            eprintln!(
                                "[net] IHATEADS_DNS missing from nat OUTPUT; re-applying iptables.sh start"
                            );
                            let _ = tokio::process::Command::new("sh")
                                .args(["/data/adb/modules/ihateads/scripts/iptables.sh", "start"])
                                .output()
                                .await;
                        }
                    }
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

    shutdown.await;
    eprintln!("[ihateadsd] shutting down cleanly");
    remove_redirect_rules_on_shutdown();
    crate::config::update_module_prop_status(false, false, false, 0, 0);
}

/// Marker written by service.sh while it restarts the daemon. While it exists the
/// new instance re-applies the rules itself, so the old one must not tear them down.
const RESTART_MARKER: &str = "/dev/.ihateads_restarting";
const IPTABLES_SCRIPT: &str = "/data/adb/modules/ihateads/scripts/iptables.sh";

/// Fail open on shutdown: once our listeners are gone, the nat REDIRECT / mangle TPROXY
/// rules would send every app's DNS to a closed port (no internet until reboot).
fn remove_redirect_rules_on_shutdown() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    // A marker older than 2 minutes is stale (service.sh was killed); ignore it.
    let restarting = std::fs::metadata(RESTART_MARKER)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|age| age.as_secs() < 120)
        .unwrap_or(false);
    if restarting {
        eprintln!("[ihateadsd] restart in progress; leaving redirect rules for the new instance");
        return;
    }
    if !std::path::Path::new(IPTABLES_SCRIPT).exists() {
        return;
    }
    match std::process::Command::new("sh")
        .args([IPTABLES_SCRIPT, "stop"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(_) => eprintln!("[ihateadsd] redirect rules removed (fail open)"),
        Err(e) => eprintln!("[ihateadsd] could not remove redirect rules: {}", e),
    }
}

/// Pure-Rust network fingerprint from `/proc/net/route` and `/proc/net/if_inet6`
/// (zero subprocess forks when idle).
fn read_proc_net_fingerprint() -> Option<String> {
    let mut routes: Vec<String> = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/net/route") {
        for line in raw.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 8 && cols[1] == "00000000" {
                let iface = cols[0];
                if iface != "lo" && iface != "dummy0" {
                    routes.push(format!("{}:{}:{}", iface, cols[2], cols[6]));
                }
            }
        }
    }
    routes.sort();

    let mut v6s: Vec<String> = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/net/if_inet6") {
        for line in raw.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            // Global-scope IPv6 addresses have scope == "00"
            if cols.len() >= 6 && cols[3] == "00" {
                let iface = cols[5];
                if iface != "lo" && iface != "dummy0" {
                    v6s.push(format!("{}:{}", iface, cols[0]));
                }
            }
        }
    }
    v6s.sort();

    if routes.is_empty() && v6s.is_empty() {
        return None;
    }
    Some(format!("{}|{}", routes.join(","), v6s.join(",")))
}

/// `ihateadsd --update-lists`: tiny blocking HTTP client used by the module's Action
/// button. Asks the running daemon to refresh every enabled filter list and prints a
/// per-list result. Needs no curl/wget on the device.
fn cli_update_lists() -> i32 {
    use std::io::{Read, Write};
    use std::time::Duration;

    let port = Config::load_from(&crate::config::config_path())
        .map(|c| c.api_port)
        .unwrap_or(15380);
    // Read the token file directly: never regenerate it from the CLI, or the
    // running daemon would no longer match.
    let token = std::fs::read_to_string(crate::config::data_dir().join("webui_token"))
        .map(|t| t.trim().to_string())
        .unwrap_or_default();
    if token.is_empty() {
        println!("! WebUI token not found. Is the daemon running?");
        return 1;
    }

    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = match std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(s) => s,
        Err(e) => {
            println!("! Cannot reach daemon on 127.0.0.1:{}: {}", port, e);
            return 1;
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(180)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format!(
        "POST /api/lists/update HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-WebUI-Token: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        port, token
    );
    if let Err(e) = stream.write_all(req.as_bytes()) {
        println!("! Request failed: {}", e);
        return 1;
    }
    let mut raw = Vec::new();
    if let Err(e) = stream.read_to_end(&mut raw) {
        if raw.is_empty() {
            println!("! No response from daemon: {}", e);
            return 1;
        }
    }
    let text = String::from_utf8_lossy(&raw);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    let v: serde_json::Value = match serde_json::from_str(body.trim()) {
        Ok(v) => v,
        Err(_) => {
            println!("! Unexpected response: {}", text.lines().next().unwrap_or(""));
            return 1;
        }
    };
    if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
        let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("unknown error");
        println!("! Update failed: {}", err);
        return 1;
    }
    let summary = &v["summary"];
    let mut ok_n = 0;
    let mut fail_n = 0;
    if let Some(lists) = summary["lists"].as_array() {
        for l in lists {
            let name = l["name"].as_str().unwrap_or("?");
            if l["ok"].as_bool() == Some(true) {
                ok_n += 1;
                println!("  \u{2713} {} ({} rules)", name, l["rule_count"].as_u64().unwrap_or(0));
            } else {
                fail_n += 1;
                println!("  \u{2717} {}: {}", name, l["error"].as_str().unwrap_or("failed"));
            }
        }
    }
    if let Some(scripts) = summary["userscripts"].as_array() {
        for u in scripts {
            let name = u["name"].as_str().unwrap_or("?");
            if u["ok"].as_bool() == Some(true) {
                println!("  \u{2713} UserScript {} v{}", name, u["version"].as_str().unwrap_or("?"));
            } else {
                println!("  \u{2717} UserScript {}: {}", name, u["error"].as_str().unwrap_or("failed"));
            }
        }
    }
    let total = summary["stats"]["total_rules"].as_u64().unwrap_or(0);
    println!("- {} updated, {} failed. Active rules: {}", ok_n, fail_n, total);
    if ok_n == 0 && fail_n > 0 { 1 } else { 0 }
}

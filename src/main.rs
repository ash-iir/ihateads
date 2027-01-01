// The status payload in api.rs is one large json! literal.
#![recursion_limit = "512"]

mod api;
mod ca;
mod certparse;
mod certs_api;
mod config;
mod debuglog;
mod dns;
mod dnsadv;
mod filter;
#[cfg(test)]
mod fuzz_smoke_tests;
mod fw_newapps;
mod gm_values;
mod gm_xhr;
mod https;
mod icon_helper;
mod list_schedule;
mod network_tools;
mod nordvpn;
mod oem;
mod proc_run;
mod profiles;
mod proxy;
mod requester;
mod scam;
mod sniblock;
mod sockdiag;
mod stats;
mod tabclose;
mod temporary;
mod tile_pause;
mod trusted_wifi;
mod tuning;
mod us_download;
mod us_errors;
mod us_match;
mod userscripts;
mod web_resources;
mod webfilter;

use crate::ca::CaAuthority;
use crate::config::Config;
use crate::filter::FilterEngine;
use crate::stats::Stats;
use std::sync::Arc;

const BYPASS_GID: libc::gid_t = 19999;

/// Android system tool directories, searched before anything inherited.
const SYSTEM_PATH: &str = "/system/bin:/system/xbin:/vendor/bin:/product/bin:/data/adb/ksu/bin:/data/adb/ap/bin:/data/adb/magisk";

/// PATH with the system directories first, keeping inherited entries after them.
fn system_first_path(inherited: Option<&str>) -> String {
    let mut out: Vec<&str> = SYSTEM_PATH.split(':').collect();
    for p in inherited.unwrap_or("").split(':') {
        if !p.is_empty() && !out.contains(&p) {
            out.push(p);
        }
    }
    out.join(":")
}

/// A daemon started from a terminal app (Termux and similar) inherits that app's PATH and
/// `LD_PRELOAD`; the helper scripts then do not find `iptables` and rules cannot be set or
/// removed. Runs first thing in `main`, before any thread exists.
fn sanitize_child_env() {
    let path = system_first_path(std::env::var("PATH").ok().as_deref());
    std::env::set_var("PATH", path);
    std::env::remove_var("LD_PRELOAD");
    std::env::remove_var("LD_LIBRARY_PATH");
}

fn main() {
    sanitize_child_env();
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "ihateadsd {} - Ultra-lightweight Rust DNS + HTTPS AdBlocker\n\n\
                     USAGE:\n  ihateadsd [OPTIONS]\n\n\
                     OPTIONS:\n  -h, --help       Print help information\n  --update-lists   Ask the running daemon to re-download all enabled filter lists\n  --health         Probe the running daemon (API + DNS); exit 0 = answering, 1 = unresponsive\n  --wake-api       Open the WebUI port of the running daemon (it closes again when unused)\n  -V, --version    Print version information\n\n\
                     ENVIRONMENT:\n  IHATEADS_CONFIG   Path to config.json (default: /data/adb/ihateads/config.json)\n  IHATEADS_DATA_DIR Data directory for lists & CA (default: parent of config)\n  IHATEADS_WEBROOT  WebUI static directory",
                    env!("CARGO_PKG_VERSION")
                );
                return;
            }
            "--update-lists" => {
                std::process::exit(cli_update_lists());
            }
            "--health" => {
                std::process::exit(cli_health());
            }
            "--wake-api" => {
                let port = Config::load_from(&crate::config::config_path())
                    .map(|c| c.api_port)
                    .unwrap_or(15380);
                let ok = api::cli_wake_api(port, std::time::Duration::from_secs(5));
                std::process::exit(if ok { 0 } else { 1 });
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
    // SAFETY: `setgid` is always safe to call; failure only returns -1, which is reported.
    unsafe {
        if libc::geteuid() == 0 {
            if libc::setgid(BYPASS_GID) != 0 {
                eprintln!(
                    "[ihateadsd] warning: setgid({}) failed: {}",
                    BYPASS_GID,
                    std::io::Error::last_os_error()
                );
            } else {
                eprintln!(
                    "[ihateadsd] process GID set to {} for iptables bypass",
                    BYPASS_GID
                );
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
        let started = std::time::Instant::now();
        let handle = tokio::spawn(start_task());
        let outcome = match handle.await {
            Ok(()) => "exited",
            Err(e) if e.is_panic() => "panicked",
            Err(_) => "cancelled",
        };
        backoff = next_backoff(backoff, started.elapsed());
        eprintln!(
            "[supervisor] {} task {}; restarting in {}s",
            name, outcome, backoff
        );
        // A listener task is gone: fail open right away. `iptables.sh sync` only keeps
        // redirects to listeners it verifies are bound by this daemon, so it removes the
        // rules for the dead one now instead of waiting for the next watcher tick.
        if task_owns_listener(name) {
            request_iptables_sync();
        }
        tokio::time::sleep(std::time::Duration::from_secs(backoff)).await;
        backoff = (backoff.saturating_mul(2)).min(60);
        if task_owns_listener(name) {
            // Re-add the redirects once the restarted task has (hopefully) bound again.
            tokio::spawn(async {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                request_iptables_sync();
            });
        }
    }
}

/// A task that ran this long was healthy: its next failure restarts it after 1 s again.
const SUPERVISOR_HEALTHY_RUN: std::time::Duration = std::time::Duration::from_secs(300);

/// Delay before the next restart: the current backoff, or 1 s after a healthy run.
fn next_backoff(current: u64, ran_for: std::time::Duration) -> u64 {
    if ran_for >= SUPERVISOR_HEALTHY_RUN {
        1
    } else {
        current.max(1)
    }
}

/// Stats housekeeping period, and how many periods between full stats saves (10 min).
const STATS_TICK: std::time::Duration = std::time::Duration::from_secs(30);
const STATS_FULL_SAVE_TICKS: u32 = 20;

/// Tasks whose sockets are targets of iptables redirects.
fn task_owns_listener(name: &str) -> bool {
    matches!(name, "dns" | "https" | "sniblock")
}

/// Run `iptables.sh sync` in the background (root only; no-op elsewhere, e.g. tests).
pub(crate) fn request_iptables_sync() {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 || !std::path::Path::new(IPTABLES_SCRIPT).exists() {
        return;
    }
    tokio::spawn(async {
        let _ = run_iptables_sync().await;
    });
}

/// `iptables.sh sync`: re-checks listeners, Private DNS mode, config and every hook jump,
/// and re-applies on drift. Returns the script's exit code (0 ok, 3 re-applied, 2 busy).
async fn run_iptables_sync() -> Option<i32> {
    crate::proc_run::output(
        crate::proc_run::cmd("sh", [IPTABLES_SCRIPT, "sync"]),
        crate::proc_run::SCRIPT_TIMEOUT,
    )
    .await
    .ok()
    .and_then(|o| o.status.code())
}

/// Protect daemon from LMKD/OPLUS throttling & re-home out of ALL app cgroups
/// across both cgroup v2 and v1 hierarchies (`0::/`, `freezer`, `cpu`, `cpuset`, `blkio`, `stune`).
///
/// Zero-reboot installs and in-app updates start ihateadsd from the root-manager app's
/// su session, inheriting `/apps/uid_*` and `/top-app` cgroups. Android's app freezer and
/// ColorOS/OPLUS HANS throttle/freeze those cgroups when the manager app is backgrounded,
/// stalling DNS/HTTPS for the entire device until the app is reopened.
fn detach_from_app_cgroup() {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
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
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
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
    // Temp files an earlier run left behind (killed during a list download or a save).
    sweep_stale_temp_files(std::process::id());
    // Create the WebUI token now (it used to appear only on the first API request), so the
    // Action button's `--update-lists` works on a fresh install before the WebUI was opened.
    let _ = crate::config::webui_token();
    let tuning = cfg.tuning.clone();
    let apply = move || crate::config::apply_network_tuning(&tuning);
    let tstatus = tokio::task::spawn_blocking(apply)
        .await
        .unwrap_or_else(|_| crate::config::read_tuning_status());
    eprintln!(
        "[tuning] cc={} (bbr_avail={}) tfo={} wg_mtu={}",
        tstatus.congestion_control, tstatus.bbr_available, tstatus.tcp_fastopen, cfg.tuning.wg_mtu
    );
    let filter = FilterEngine::new();
    // DNS rules first: the DNS listener starts as soon as they are in; the HTTPS filter
    // engine is built next on a blocking thread (the HTTPS listener waits for it).
    let fstats = filter.load_dns_at_start(&cfg);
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
            eprintln!(
                "[ca] warning: failed to init Root CA ({}); HTTPS MITM disabled",
                e
            );
            None
        }
    };

    // Publish live status to module.prop for KernelSU / Magisk module cards
    crate::config::update_module_prop_status(
        true,
        cfg.enabled,
        cfg.https_mitm_effective(),
        fstats.total_rules,
        crate::stats::process_rss_kb(),
    );

    let query_logging_enabled = cfg.query_logging_enabled;
    let shared_config = Arc::new(crate::config::ConfigLock::new(cfg));
    let web_ready = {
        let f = filter.clone();
        let c = shared_config.clone();
        tokio::task::spawn_blocking(move || f.load_web_from_shared(&c))
    };

    // Start the WireGuard tunnel on boot if enabled (Zero Android VPN Slot) and keep it up:
    // the watchdog tries at once and then retries with backoff (boot before the network is up,
    // failed reconnects), so tunnel + kill switch come back instead of staying off for the
    // whole session. While it is down the phone stays online (fail open, owner rule).
    proxy::spawn_wireguard_watchdog(shared_config.clone());
    fw_newapps::spawn(shared_config.clone());
    network_tools::spawn(shared_config.clone());
    tile_pause::spawn(shared_config.clone());
    // Keep an active public SOCKS5/HTTP profile working: re-check it every minute and switch
    // to a fresh proxy from the maintained lists when it stops working.
    proxy::spawn_public_proxy_watchdog(shared_config.clone());
    // User-set performance limits (Advanced settings), kept in step with the config.
    crate::tuning::spawn_watch(shared_config.clone());

    // Load persisted stats so query counts / blocked domains survive module updates
    let stats = Stats::load_from_file(&crate::stats::stats_file());
    stats.set_logging_enabled(query_logging_enabled);
    stats.sync_live_counters();
    profiles::spawn(shared_config.clone(), stats.clone());
    api::auto_dns::spawn(shared_config.clone());

    // Periodic persistence (perf #4): the small counters file every 30 s when the numbers
    // moved, the full file (domain tables, logs, per-app tables) every 10 min, right after a
    // reset / retention cut, and on shutdown. Writes run off the async workers.
    // The module.prop description is rewritten only when its text changes.
    {
        let st0 = stats.clone();
        let cfg0 = shared_config.clone();
        let flt0 = filter.clone();
        tokio::spawn(supervise("stats-saver", move || {
            let (st, cfg2, flt2) = (st0.clone(), cfg0.clone(), flt0.clone());
            async move {
                let path = crate::stats::stats_file();
                let mut tick: u32 = 0;
                loop {
                    tokio::time::sleep(STATS_TICK).await;
                    tick = tick.wrapping_add(1);
                    // Stats retention (issue #15): 0 = keep until the user resets.
                    let keep_days = cfg2.read().await.stats_retention_days;
                    st.apply_retention(keep_days);
                    let full =
                        st.take_full_save_soon() || tick.is_multiple_of(STATS_FULL_SAVE_TICKS);
                    let (st_c, path_c) = (st.clone(), path.clone());
                    let _ = tokio::task::spawn_blocking(move || {
                        if !(full && st_c.save_if_dirty(&path_c)) {
                            st_c.save_counters_if_changed(&path_c);
                        }
                    })
                    .await;
                    st.maybe_refresh_module_prop(&cfg2, &flt2).await;
                }
            }
        }));
    }

    // Phone maker (for the "built-in trackers" suggestion): read once, off the start path.
    tokio::spawn(async {
        let _ = crate::oem::detect().await;
    });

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

    // Faster start: re-sync the redirect rules as soon as the DNS / HTTPS listeners are
    // bound, instead of waiting for the next 30 s watcher tick. After an install or a
    // toggle, service.sh's own `iptables.sh start` can run before a listener is up (it then
    // fails open and leaves that redirect out); this closes the gap in ~1-5 s.
    tokio::spawn(async {
        for delay in [1u64, 2, 3, 5, 10, 20] {
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            request_iptables_sync();
        }
    });

    // The HTTPS filter engine is ready before HTTPS traffic is taken (as before); the DNS
    // listener above is already running.
    let _ = web_ready.await;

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

    // Opt-in SNI check for apps that are not HTTPS-filtered (`sni_block`). The listener
    // always runs (idle it costs nothing); iptables.sh only redirects to it while the
    // setting is on and the listener is verified, and it needs no CA.
    {
        let sb_cfg = shared_config.clone();
        let sb_flt = filter.clone();
        let sb_st = stats.clone();
        tokio::spawn(supervise("sniblock", move || {
            let cfg = sb_cfg.clone();
            let flt = sb_flt.clone();
            let st = sb_st.clone();
            async move { sniblock::run_sni_block(cfg, flt, st).await }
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

    // Filter list download on fresh install / missing lists, then a wall-clock based
    // refresh on the user's schedule (issue #26: off / 6 h .. 7 days, default 24 h, optional
    // time of day and Wi-Fi only; survives restarts and deep sleep).
    {
        let (f, c) = (filter.clone(), shared_config.clone());
        tokio::spawn(supervise("list-updates", move || {
            f.clone().auto_update_loop(c.clone())
        }));
    }

    // v1.0.127: keep the system store in step with Settings -> Certificates (custom CAs and,
    // when trusted, the certificates the user installs or removes in Android Settings).
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } == 0 {
        let c = shared_config.clone();
        tokio::spawn(supervise("certs-watch", move || {
            certs_api::watch_loop(c.clone())
        }));
    }

    // Private DNS mode watcher (`cmd settings` over binder, ~10 ms, no JVM).
    // Device test 2026-12-12 (v1.0.105): switching Android Private DNS to strict while the
    // 853 reject was live left the whole phone without DNS ("Private DNS server cannot be
    // accessed") until the 30 s sync + 20 s mode cache caught up. A mode change refreshes the
    // script's mode cache and runs `iptables.sh sync` at once (fail open: strict mode drops
    // the 853 reject; Automatic / Off puts it back).
    // Poll every 3 s only while that 853 reject is installed (or its state is unknown) and for
    // 2 min after a network change, else every 30 s; a network change also re-reads at once
    // (perf #6). Without the 853 reject a strict-mode switch cannot cut DNS.
    {
        let pdns_cfg0 = shared_config.clone();
        // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
        let root = unsafe { libc::geteuid() } == 0;
        if root {
            tokio::spawn(supervise("pdns-watch", move || {
                let pdns_cfg = pdns_cfg0.clone();
                async move {
                    let mut last: Option<&'static str> = None;
                    let mut spec_tick: u32 = 0;
                    loop {
                        let state = read_redirect_state_opt(&redirect_state_path());
                        let wait = pdns_poll_interval(state.as_ref(), net_change_age());
                        tokio::select! {
                            _ = tokio::time::sleep(wait) => {}
                            _ = net_changed_notify().notified() => {}
                        }
                        let enabled = pdns_cfg.read().await.enabled;
                        if !enabled || !std::path::Path::new(IPTABLES_SCRIPT).exists() {
                            last = None;
                            continue;
                        }
                        // proc_run: on timeout the child is killed (was: dropped and left running).
                        let raw = match proc_run::output(
                            proc_run::cmd("cmd", ["settings", "get", "global", "private_dns_mode"]),
                            std::time::Duration::from_secs(3),
                        )
                        .await
                        {
                            Ok(o) if o.status.success() => {
                                String::from_utf8_lossy(&o.stdout).to_string()
                            }
                            _ => continue,
                        };
                        let Some(mode) = normalize_pdns_mode(&raw) else {
                            continue;
                        };
                        // Private DNS hostname, so the opt-in DoH bypass block never NXDOMAINs it.
                        spec_tick = spec_tick.wrapping_add(1);
                        if pdns_cfg.read().await.block_doh_bypass
                            && (spec_tick % 10 == 1 || pdns_mode_needs_sync(last, mode))
                        {
                            if let Ok(o) = proc_run::output(
                                proc_run::cmd(
                                    "cmd",
                                    ["settings", "get", "global", "private_dns_specifier"],
                                ),
                                std::time::Duration::from_secs(3),
                            )
                            .await
                            {
                                if o.status.success() {
                                    crate::dns::set_private_dns_specifier(
                                        &String::from_utf8_lossy(&o.stdout),
                                    );
                                }
                            }
                        }
                        if pdns_mode_needs_sync(last, mode) {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let _ = std::fs::write(PDNS_CACHE, format!("t {} {}\n", mode, now));
                            eprintln!(
                                "[net] Private DNS mode {} -> {}; re-syncing rules now",
                                last.unwrap_or("?"),
                                mode
                            );
                            // Lock busy (exit 2): keep the old mode so the next tick tries again.
                            if run_iptables_sync().await == Some(2) {
                                continue;
                            }
                        }
                        last = Some(mode);
                    }
                }
            }));
        }
    }

    // Dual-SIM / VoLTE / 5G / Wi-Fi network-change & firewall survival watcher (perf #5).
    // Woken by NETLINK_ROUTE events (link, address and route changes), debounced by 500 ms,
    // with a slow fallback poll (60 s; 2 s when the netlink socket is not available). Runs
    // whether WireGuard is on or off so stale DoH/DoT/HTTPS sockets and ISP-bound DNS cache
    // entries are dropped right after a SIM switch or ERR_NETWORK_CHANGED.
    {
        let net_cfg0 = shared_config.clone();
        let net_filter0 = filter.clone();
        tokio::spawn(supervise("net-watch", move || {
            let (net_cfg, net_filter) = (net_cfg0.clone(), net_filter0.clone());
            async move {
                // Opened once: a restarted watcher keeps the listener that is already running.
                static NETLINK_OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
                let netlink = *NETLINK_OK.get_or_init(|| match open_route_netlink() {
                    // SAFETY: the fd was just created here and is owned by the AsyncFd from now on.
                    Ok(fd) => match unsafe { tokio::io::unix::AsyncFd::register(fd) } {
                        Ok(afd) => {
                            tokio::spawn(run_netlink_listener(afd));
                            true
                        }
                        Err(e) => {
                            eprintln!("[net] netlink watch unavailable ({}); polling every 2 s", e);
                            false
                        }
                    },
                    Err(e) => {
                        eprintln!("[net] netlink watch unavailable ({}); polling every 2 s", e);
                        false
                    }
                });
                let fp_poll = if netlink {
                    NET_FALLBACK_POLL
                } else {
                    NET_POLL_NO_NETLINK
                };
                let mut saved = crate::config::config_saved_events();
                saved.borrow_and_update();
                let mut saved_open = true;
                let mut last_fp: Option<String> = None;
                let mut last_fp_check: Option<std::time::Instant> = None;
                let mut last_sync = std::time::Instant::now();
                let mut last_housekeeping: Option<std::time::Instant> = None;
                let mut first = true;
                loop {
                    let mut event = false;
                    let mut config_changed = false;
                    if !first {
                        let wait = fp_poll.min(HOUSEKEEPING_EVERY);
                        tokio::select! {
                            _ = net_event_notify().notified() => {
                                event = true;
                                // Debounce: one fingerprint for a burst of netlink messages.
                                tokio::time::sleep(NET_DEBOUNCE).await;
                                let _ = tokio::time::timeout(
                                    std::time::Duration::ZERO,
                                    net_event_notify().notified(),
                                )
                                .await;
                            }
                            r = saved.changed(), if saved_open => {
                                match r {
                                    Ok(()) => config_changed = true,
                                    Err(_) => saved_open = false,
                                }
                            }
                            _ = tokio::time::sleep(wait) => {}
                        }
                    }
                    first = false;
                    let now = std::time::Instant::now();

                    let (enabled, wg_active_cfg) = {
                        let c = net_cfg.read().await;
                        (
                            c.enabled,
                            c.proxy.enabled && c.proxy.protocol.eq_ignore_ascii_case("wireguard"),
                        )
                    };

                    let mut net_changed = false;
                    let fp_due = last_fp_check.is_none_or(|t| now.duration_since(t) >= fp_poll);
                    if event || fp_due {
                        last_fp_check = Some(now);
                        if let Some(curr_fp) =
                            tokio::task::spawn_blocking(read_proc_net_fingerprint)
                                .await
                                .ok()
                                .flatten()
                        {
                            if let Some(ref prev) = last_fp {
                                if prev != &curr_fp {
                                    net_changed = true;
                                    mark_net_changed();
                                    let gen = dns::on_network_changed();
                                    // A list download that failed while offline retries now.
                                    net_filter.wake_after_network_change();
                                    eprintln!(
                                    "[net] network changed ({} -> {}); flushed DNS TLS pool + cache (gen={})",
                                    prev, curr_fp, gen
                                );
                                    if wg_active_cfg && proxy::is_wg_active() {
                                        eprintln!(
                                        "[net] refreshing WireGuard routes after network change"
                                    );
                                        let _ = crate::proc_run::output(
                                        crate::proc_run::cmd(
                                            "sh",
                                            [
                                                "/data/adb/modules/ihateads/scripts/wireguard.sh",
                                                "reload-exclude",
                                            ],
                                        ),
                                        crate::proc_run::WG_SCRIPT_TIMEOUT,
                                    )
                                    .await;
                                    }
                                }
                            }
                            last_fp = Some(curr_fp);
                        }
                    }

                    let housekeeping = last_housekeeping
                        .is_none_or(|t| now.duration_since(t) >= HOUSEKEEPING_EVERY);
                    if housekeeping {
                        last_housekeeping = Some(now);
                    }

                    // Trusted Wi-Fi: read the network only when networks are saved (on a network
                    // change, every 30 s, or right after the settings changed).
                    let trusted = net_cfg.read().await.trusted_wifi.clone();
                    let recheck = crate::trusted_wifi::take_recheck();
                    if recheck || (!trusted.ssids.is_empty() && (net_changed || housekeeping)) {
                        let read = if trusted.ssids.is_empty() {
                            Ok(crate::trusted_wifi::WifiNow::default())
                        } else {
                            crate::trusted_wifi::current(trusted.bind_bssid).await
                        };
                        // A failed read keeps the current pause state (no un-pause / re-pause
                        // flapping); the next tick reads again.
                        if read.is_err() && recheck {
                            crate::trusted_wifi::request_recheck();
                        }
                        if let Ok(now) = read {
                            let parts = crate::trusted_wifi::paused_parts(
                                &trusted,
                                now.ssid.as_deref(),
                                now.bssid.as_deref(),
                            );
                            let (rules_changed, vpn_changed) =
                                crate::trusted_wifi::apply(now, parts.clone());
                            if rules_changed || vpn_changed {
                                eprintln!("[net] trusted Wi-Fi: paused [{}]", parts.join(" "));
                            }
                            if rules_changed {
                                net_changed = true;
                            }
                            if vpn_changed {
                                let proxy_cfg = net_cfg.read().await.proxy.clone();
                                proxy::wake_watchdogs();
                                tokio::spawn(async move {
                                    if let Err(e) = proxy::sync_wireguard(&proxy_cfg).await {
                                        eprintln!("[net] trusted Wi-Fi: VPN change failed: {}", e);
                                    }
                                });
                            }
                        }
                    }

                    // Periodically ensure OPLUS/Android hasn't moved us back into an app cgroup.
                    if housekeeping {
                        ensure_root_cgroups_quiet();
                        ensure_supervisor_running();
                    }

                    // Rule survival + fail-open sync on a network change, a config change and
                    // every 2 min (5 min while protection is off). `iptables.sh sync` (under the
                    // script lock, `iptables -w`) re-checks:
                    //  - every hook jump it installed, v4 + v6, and the `ip -6 rule` netd may
                    //    flush;
                    //  - that each redirect target listener is still bound by this daemon
                    //    (removes the redirect when it is not: fail open; a listener task that
                    //    ends also asks for a sync at once);
                    //  - Android's Private DNS mode (strict hostname mode = no 853 reject,
                    //    otherwise DNS would be dead for the whole phone);
                    //  - config / user changes.
                    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
                    if unsafe { libc::geteuid() } == 0
                        && std::path::Path::new(IPTABLES_SCRIPT).exists()
                        && should_run_sync(
                            enabled,
                            net_changed,
                            config_changed,
                            now.duration_since(last_sync),
                        )
                    {
                        last_sync = now;
                        match run_iptables_sync().await {
                            Some(3) => eprintln!("[net] iptables state drifted; rules re-applied"),
                            Some(2) => {
                                eprintln!("[net] iptables lock busy; sync retried shortly");
                                // Retry after ~one housekeeping period instead of a full interval.
                                last_sync = now
                                    .checked_sub(
                                        sync_interval(enabled).saturating_sub(HOUSEKEEPING_EVERY),
                                    )
                                    .unwrap_or(now);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }));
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
    stats.save_if_dirty(&crate::stats::stats_file());
    crate::gm_values::flush_all();
    // Settings changed just before the signal are still on their way to disk.
    if !crate::config::flush_config_saves(std::time::Duration::from_secs(10)) {
        eprintln!("[ihateadsd] a config save did not finish before shutdown");
    }
    remove_redirect_rules_on_shutdown();
    if restart_in_progress() {
        // An update or service restart: the new daemon is coming, so the module card says
        // "Starting" instead of a scary "Stopped" for those few seconds.
        crate::config::update_module_prop_starting();
    } else {
        crate::config::update_module_prop_status(false, false, false, 0, 0);
    }
}

/// True while service.sh restarts the daemon (fresh RESTART_MARKER). A marker older than
/// 2 minutes is stale (service.sh was killed) and ignored.
fn restart_in_progress() -> bool {
    std::fs::metadata(RESTART_MARKER)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .map(|age| age.as_secs() < 120)
        .unwrap_or(false)
}

/// Marker written by service.sh while it restarts the daemon. While it exists the
/// new instance re-applies the rules itself, so the old one must not tear them down.
const RESTART_MARKER: &str = "/dev/.ihateads_restarting";
const IPTABLES_SCRIPT: &str = "/data/adb/modules/ihateads/scripts/iptables.sh";

/// Fail open on shutdown: once our listeners are gone, the nat REDIRECT / mangle TPROXY
/// rules would send every app's DNS to a closed port (no internet until reboot).
fn remove_redirect_rules_on_shutdown() {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if restart_in_progress() {
        eprintln!("[ihateadsd] restart in progress; leaving redirect rules for the new instance");
        return;
    }
    if !std::path::Path::new(IPTABLES_SCRIPT).exists() {
        return;
    }
    let mut stop = std::process::Command::new("sh");
    stop.args([IPTABLES_SCRIPT, "stop"]);
    match proc_run::blocking_output(stop, proc_run::SCRIPT_TIMEOUT, false) {
        Ok(_) => eprintln!("[ihateadsd] redirect rules removed (fail open)"),
        Err(e) => eprintln!("[ihateadsd] could not remove redirect rules: {}", e),
    }
}

/// Same cache file `iptables.sh` reads (`private_dns_mode`, format "t <mode> <unix_secs>").
const PDNS_CACHE: &str = "/dev/.ihateads_pdns.cache";

/// Normalize `settings get global private_dns_mode` the way `iptables.sh` does.
/// "null" (never set) is Android's default, opportunistic. Unknown output -> None.
fn normalize_pdns_mode(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" | "0" => Some("off"),
        "hostname" | "strict" | "2" => Some("hostname"),
        "opportunistic" | "null" | "1" => Some("opportunistic"),
        _ => None,
    }
}

/// A sync is needed only on a real change; the first reading just records the mode
/// (the 30 s watcher already applied rules for it).
fn pdns_mode_needs_sync(last: Option<&str>, now: &str) -> bool {
    matches!(last, Some(prev) if prev != now)
}

/// Periodic `iptables.sh sync` interval: 2 min while protection is on, 5 min while it is off
/// (only the IPv6 input guard is kept then).
fn sync_interval(enabled: bool) -> std::time::Duration {
    std::time::Duration::from_secs(if enabled { 120 } else { 300 })
}

/// When the watcher runs `iptables.sh sync`: right after a network or config change, and
/// otherwise once per `sync_interval`.
fn should_run_sync(
    enabled: bool,
    net_changed: bool,
    config_changed: bool,
    since_last: std::time::Duration,
) -> bool {
    net_changed || config_changed || since_last >= sync_interval(enabled)
}

/// Debounce for bursts of netlink route / address / link messages.
const NET_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(500);
/// Fallback network fingerprint poll while netlink events are received.
const NET_FALLBACK_POLL: std::time::Duration = std::time::Duration::from_secs(60);
/// Fingerprint poll when no netlink socket could be opened (old behaviour).
const NET_POLL_NO_NETLINK: std::time::Duration = std::time::Duration::from_secs(2);
/// Trusted Wi-Fi re-read and cgroup check period.
const HOUSEKEEPING_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Private DNS mode poll: fast while the 853 reject is (or may be) installed and shortly
/// after a network change, slow otherwise.
const PDNS_FAST_POLL: std::time::Duration = std::time::Duration::from_secs(3);
const PDNS_SLOW_POLL: std::time::Duration = std::time::Duration::from_secs(30);
const PDNS_FAST_AFTER_NET_CHANGE: std::time::Duration = std::time::Duration::from_secs(120);

fn pdns_poll_interval(
    state: Option<&RedirectState>,
    since_net_change: Option<std::time::Duration>,
) -> std::time::Duration {
    let recent_change = since_net_change.is_some_and(|d| d < PDNS_FAST_AFTER_NET_CHANGE);
    // Unknown state (file missing or unreadable): assume the reject may be live.
    let reject_live = state.is_none_or(|s| s.dot);
    if reject_live || recent_change {
        PDNS_FAST_POLL
    } else {
        PDNS_SLOW_POLL
    }
}

fn net_event_notify() -> &'static tokio::sync::Notify {
    static N: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

fn net_changed_notify() -> &'static tokio::sync::Notify {
    static N: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();
    N.get_or_init(tokio::sync::Notify::new)
}

static LAST_NET_CHANGE: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// A confirmed network change: remember when, and wake the Private DNS watcher.
fn mark_net_changed() {
    if let Ok(mut g) = LAST_NET_CHANGE.lock() {
        *g = Some(std::time::Instant::now());
    }
    net_changed_notify().notify_one();
}

fn net_change_age() -> Option<std::time::Duration> {
    LAST_NET_CHANGE
        .lock()
        .ok()
        .and_then(|g| g.map(|t| t.elapsed()))
}

/// Non-blocking NETLINK_ROUTE socket subscribed to link, address and route changes.
fn open_route_netlink() -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    const RTMGRP_LINK: u32 = 0x1;
    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV4_ROUTE: u32 = 0x40;
    // Android picks the default network with an `ip rule` (fwmark 0x0/0xffff iif lo), not with
    // a main-table route: a switch with no address change is only visible as a rule change.
    const RTMGRP_IPV4_RULE: u32 = 0x80;
    const RTNLGRP_IPV6_RULE: libc::c_int = 19;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;
    const RTMGRP_IPV6_ROUTE: u32 = 0x400;
    // SAFETY: `socket` has no preconditions; it returns a fresh fd (or -1), which the code checks below.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: takes sole ownership of the raw fd opened above; it is not used or closed anywhere else.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV4_RULE
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV6_ROUTE;
    // SAFETY: binds an owned socket fd; the sockaddr argument points at a fully initialised struct we own that outlives the call.
    let rc = unsafe {
        use std::os::fd::AsRawFd;
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // Best effort: without it IPv6-only default-network switches wait for the periodic check.
    // SAFETY: the option argument is a valid pointer to an initialised value we own that outlives the call.
    unsafe {
        use std::os::fd::AsRawFd;
        let group = RTNLGRP_IPV6_RULE;
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            &group as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    Ok(fd)
}

/// Drain netlink messages and wake the network watcher (contents are not needed: the
/// watcher compares fingerprints). A read error such as ENOBUFS (messages lost) also counts
/// as an event.
async fn run_netlink_listener(afd: tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>) {
    use std::os::fd::AsRawFd;
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let mut guard = match afd.readable().await {
            Ok(g) => g,
            Err(e) => {
                eprintln!(
                    "[net] netlink watch stopped ({}); relying on the fallback poll",
                    e
                );
                return;
            }
        };
        let mut got = false;
        loop {
            // SAFETY: the buffer pointers come from an owned, fully allocated buffer that stays valid for the duration of the call.
            let n = unsafe {
                libc::recv(
                    afd.get_ref().as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n > 0 {
                got = true;
                continue;
            }
            let err = std::io::Error::last_os_error();
            if n < 0 && err.kind() == std::io::ErrorKind::WouldBlock {
                guard.clear_ready();
                break;
            }
            if n < 0 && err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // ENOBUFS (overflow) or anything else: treat as a change and keep listening.
            got = true;
            if n == 0 {
                guard.clear_ready();
            }
            break;
        }
        if got {
            net_event_notify().notify_one();
        }
    }
}

/// Pure-Rust network fingerprint from `/proc/net/route`, `/proc/net/ipv6_route`,
/// `/proc/net/if_inet6`, and `/proc/net/fib_trie` (zero subprocess forks).
/// Detects Dual-SIM 5G carrier switches, IPv4/IPv6 PDP address renewals, and hotspot state changes.
/// Global IPv6 addresses (`iface:addr`, sorted) from `/proc/net/if_inet6` for the network
/// fingerprint. Temporary (privacy) addresses are left out: they are replaced regularly while
/// the network stays the same.
fn v6_fingerprint_addrs(raw: &str) -> Vec<String> {
    const IFA_F_TEMPORARY: u32 = 0x01;
    let mut v6s: Vec<String> = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Global-scope IPv6 addresses have scope == "00"
        if cols.len() >= 6 && cols[3] == "00" {
            let flags = u32::from_str_radix(cols[4], 16).unwrap_or(0);
            if flags & IFA_F_TEMPORARY != 0 {
                continue;
            }
            let iface = cols[5];
            if iface != "lo" && iface != "dummy0" {
                v6s.push(format!("{}:{}", iface, cols[0]));
            }
        }
    }
    v6s.sort();
    v6s
}

#[cfg(test)]
mod v6_fingerprint_tests {
    #[test]
    fn temporary_addresses_do_not_change_the_fingerprint() {
        let a = "\
20010db8000000000000000000000001 0f 40 00 00 wlan0
20010db80000000011223344aabbccdd 0f 40 00 01 wlan0
fe800000000000000000000000000001 0f 40 20 80 wlan0
00000000000000000000000000000001 01 80 10 80 lo
";
        let b = a.replace("11223344aabbccdd", "99887766eeff0011");
        assert_eq!(
            super::v6_fingerprint_addrs(a),
            vec!["wlan0:20010db8000000000000000000000001".to_string()]
        );
        assert_eq!(
            super::v6_fingerprint_addrs(a),
            super::v6_fingerprint_addrs(&b)
        );
        let c = a.replace(
            "0000000000000001 0f 40 00 00",
            "0000000000000002 0f 40 00 00",
        );
        assert_ne!(
            super::v6_fingerprint_addrs(a),
            super::v6_fingerprint_addrs(&c)
        );
    }
}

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

    let mut v6_routes: Vec<String> = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/net/ipv6_route") {
        for line in raw.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 && cols[0] == "00000000000000000000000000000000" && cols[1] == "00"
            {
                let iface = cols[9];
                if iface != "lo" && iface != "dummy0" {
                    v6_routes.push(format!("{}:{}", iface, cols[4]));
                }
            }
        }
    }
    v6_routes.sort();
    v6_routes.dedup();

    let mut v4_addrs: Vec<String> = Vec::new();
    if let Ok(raw) = std::fs::read_to_string("/proc/net/fib_trie") {
        let mut prev_ip: Option<&str> = None;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed == "/32 host LOCAL" {
                if let Some(ip) = prev_ip {
                    if !ip.starts_with("127.") {
                        v4_addrs.push(ip.to_string());
                    }
                }
                prev_ip = None;
            } else if let Some(ip) = trimmed.strip_prefix("|-- ") {
                prev_ip = Some(ip.trim());
            } else {
                prev_ip = None;
            }
        }
    }
    v4_addrs.sort();
    v4_addrs.dedup();

    let v6s = std::fs::read_to_string("/proc/net/if_inet6")
        .map(|raw| v6_fingerprint_addrs(&raw))
        .unwrap_or_default();

    if routes.is_empty() && v6_routes.is_empty() && v4_addrs.is_empty() && v6s.is_empty() {
        return None;
    }
    // The table Android's default-network rule points at (per family), so a switch between two
    // networks that both stay up (Wi-Fi without internet -> mobile) counts as a change.
    let dr = |family: u8| {
        default_network_rule_table(family)
            .map(|t| t.to_string())
            .unwrap_or_default()
    };
    Some(format!(
        "{}|{}|{}|{}|dr={},{}",
        routes.join(","),
        v6_routes.join(","),
        v4_addrs.join(","),
        v6s.join(","),
        dr(libc::AF_INET as u8),
        dr(libc::AF_INET6 as u8)
    ))
}

/// pid of a temp file written by `write_file_atomic` / list downloads / stats / config saves:
/// `<name>.dl.<pid>.<n>`, `<name>.tmp.<pid>.<n>`, `<name>.json.<pid>.<n>.tmp`. (Scripts write
/// `<name>.tmp.<their pid>`, which never matches.)
fn temp_file_pid(name: &str) -> Option<u32> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let parts: Vec<&str> = name.split('.').collect();
    let n = parts.len();
    if n >= 4
        && (parts[n - 3] == "dl" || parts[n - 3] == "tmp")
        && digits(parts[n - 2])
        && digits(parts[n - 1])
    {
        return parts[n - 2].parse().ok();
    }
    if n >= 4 && parts[n - 1] == "tmp" && digits(parts[n - 3]) && digits(parts[n - 2]) {
        return parts[n - 3].parse().ok();
    }
    None
}

/// Delete temp files of other (dead) daemon runs in the data dir and the lists dir.
fn sweep_stale_temp_files(own_pid: u32) {
    let data = crate::config::data_dir();
    for dir in [data.clone(), data.join("lists")] {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if temp_file_pid(&name).is_some_and(|p| p != own_pid)
                && e.file_type().map(|t| t.is_file()).unwrap_or(false)
            {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

const SUPERVISOR_SCRIPT: &str = "/data/adb/modules/ihateads/scripts/supervise.sh";

/// True if `/proc/<pid>/cmdline` contains `needle` (NULs dropped, like the scripts' check).
fn pid_cmdline_has(pid: &str, needle: &str) -> bool {
    std::fs::read(format!("/proc/{}/cmdline", pid.trim()))
        .map(|b| {
            let s: String = b.iter().filter(|&&c| c != 0).map(|&c| c as char).collect();
            s.contains(needle)
        })
        .unwrap_or(false)
}

/// The fail-open supervisor is a plain shell; if an OEM task killer removed it, start it again
/// (it exits at once when another one is alive). Not during a service restart or while the
/// module is turned off.
fn ensure_supervisor_running() {
    use std::path::Path;
    if !Path::new(SUPERVISOR_SCRIPT).is_file()
        || Path::new("/dev/.ihateads_restarting").exists()
        || Path::new("/dev/.ihateads_svc.lock").exists()
        || Path::new("/dev/.ihateads_deactivated").exists()
    {
        return;
    }
    if let Ok(pid) = std::fs::read_to_string("/dev/.ihateads_supervisor.pid") {
        let pid = pid.trim();
        if !pid.is_empty() && pid_cmdline_has(pid, "supervise") {
            return;
        }
    }
    eprintln!("[supervisor] not running, starting it again");
    match std::process::Command::new("setsid")
        .args(["sh", SUPERVISOR_SCRIPT])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        // Reap it whenever it exits, so no zombie is left behind.
        Ok(mut child) => {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
        }
        Err(e) => eprintln!("[supervisor] could not start: {}", e),
    }
}

const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_UID_RANGE: u16 = 20;
const RTM_NEWRULE: u16 = 32;
const RTM_GETRULE: u16 = 34;

/// Table of the default-network rule (`fwmark 0x0/0xffff iif lo lookup X`, no uid range) for
/// one address family, read with an RTM_GETRULE dump (no fork). Lowest priority wins.
fn default_network_rule_table(family: u8) -> Option<u32> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: `socket` has no preconditions; it returns a fresh fd (or -1), which the code checks below.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return None;
    }
    // SAFETY: takes sole ownership of the raw fd opened above; it is not used or closed anywhere else.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 500_000,
    };
    // SAFETY: the option argument is a valid pointer to an initialised value we own that outlives the call.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    // nlmsghdr (16) + fib_rule_hdr (12)
    let mut req = Vec::with_capacity(28);
    req.extend_from_slice(&28u32.to_ne_bytes());
    req.extend_from_slice(&RTM_GETRULE.to_ne_bytes());
    req.extend_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16).to_ne_bytes());
    req.extend_from_slice(&1u32.to_ne_bytes());
    req.extend_from_slice(&0u32.to_ne_bytes());
    req.push(family);
    req.extend_from_slice(&[0u8; 11]);
    // SAFETY: the buffer pointers come from an owned, fully allocated buffer that stays valid for the duration of the call.
    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
        )
    };
    if sent != req.len() as isize {
        return None;
    }
    let mut best: Option<(u32, u32)> = None;
    let mut buf = vec![0u8; 32 * 1024];
    // Bounded: a dump is a few messages; never loop forever on a misbehaving socket.
    for _ in 0..64 {
        // SAFETY: the buffer pointers come from an owned, fully allocated buffer that stays valid for the duration of the call.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n <= 0 {
            break;
        }
        let (found, done) = parse_rule_dump(&buf[..n as usize], family);
        for (prio, table) in found {
            if best.is_none_or(|(p, _)| prio < p) {
                best = Some((prio, table));
            }
        }
        if done {
            break;
        }
    }
    best.map(|(_, t)| t)
}

/// Parse one recv() worth of an RTM_GETRULE dump: the (priority, table) of every
/// default-network rule of `family`, and whether the dump ended (NLMSG_DONE / NLMSG_ERROR).
fn parse_rule_dump(buf: &[u8], family: u8) -> (Vec<(u32, u32)>, bool) {
    let u16_at = |b: &[u8], i: usize| b.get(i..i + 2).map(|x| u16::from_ne_bytes([x[0], x[1]]));
    let u32_at = |b: &[u8], i: usize| {
        b.get(i..i + 4)
            .map(|x| u32::from_ne_bytes([x[0], x[1], x[2], x[3]]))
    };
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let Some(len) = u32_at(buf, off).map(|l| l as usize) else {
            break;
        };
        let ty = u16_at(buf, off + 4).unwrap_or(0);
        if len < 16 || off + len > buf.len() {
            break;
        }
        if ty == libc::NLMSG_DONE as u16 || ty == libc::NLMSG_ERROR as u16 {
            return (out, true);
        }
        let msg = &buf[off..off + len];
        if ty == RTM_NEWRULE && msg.len() >= 28 && msg[16] == family {
            let hdr_table = msg[20] as u32;
            let (mut prio, mut table, mut mark, mut mask) = (0u32, hdr_table, None, None);
            let (mut iif_lo, mut uid_range) = (false, false);
            let mut a = 28usize;
            while a + 4 <= msg.len() {
                let alen = u16_at(msg, a).unwrap_or(0) as usize;
                let aty = u16_at(msg, a + 2).unwrap_or(0) & 0x3fff;
                if alen < 4 || a + alen > msg.len() {
                    break;
                }
                let val = &msg[a + 4..a + alen];
                match aty {
                    FRA_PRIORITY => prio = u32_at(val, 0).unwrap_or(0),
                    FRA_TABLE => table = u32_at(val, 0).unwrap_or(table),
                    FRA_FWMARK => mark = u32_at(val, 0),
                    FRA_FWMASK => mask = u32_at(val, 0),
                    FRA_IIFNAME => iif_lo = val.split(|&b| b == 0).next() == Some(b"lo"),
                    FRA_UID_RANGE => uid_range = true,
                    _ => {}
                }
                a += (alen + 3) & !3;
            }
            if mark == Some(0) && mask == Some(0xffff) && iif_lo && !uid_range {
                out.push((prio, table));
            }
        }
        off += (len + 3) & !3;
    }
    (out, false)
}

/// `ihateadsd --health`: used by the module supervisor. Exit 0 when the running daemon
/// answers, 1 when it does not (process alive but wedged: frozen cgroup, deadlocked
/// runtime, fd exhaustion). Never touches the daemon's state.
///
/// * While iptables redirects DNS to the daemon (per the applied-state file), its DNS
///   listener must answer: a wedged DNS path would leave the whole phone without DNS even
///   though the API still answers.
/// * While iptables redirects browsers to the HTTPS proxy, its port must accept a TCP
///   connection.
/// * Otherwise the API (or its wake socket) or DNS answering is enough, as before.
fn cli_health() -> i32 {
    use std::time::Duration;
    let (api_port, dns_port, http_port) = Config::load_from(&crate::config::config_path())
        .map(|c| (c.api_port, c.dns_port, c.http_port))
        .unwrap_or((15380, 15353, 15354));
    let redirects = read_redirect_state(&redirect_state_path());
    let mut alive = false;
    if redirects.dns {
        if !probe_dns_answers(dns_port, Duration::from_secs(4)) {
            println!(
                "! dns 127.0.0.1:{} did not answer while DNS is redirected to it",
                dns_port
            );
            return 1;
        }
        // The listener answers, but are lookups to the upstream stuck? Only a definite yes
        // counts; no answer from the daemon is unknown and keeps the probe healthy.
        if api::cli_dns_wedged(Duration::from_secs(2)) == Some(true) {
            println!("! dns upstream lookups stuck for over a minute");
            return 1;
        }
        alive = true;
    }
    if redirects.https {
        if !probe_https_proxy_serves(http_port, Duration::from_secs(3)) {
            println!(
                "! https proxy 127.0.0.1:{} refused while browsers are redirected to it",
                http_port
            );
            return 1;
        }
        alive = true;
    }
    if alive {
        println!("ok: redirected listeners answered");
        return 0;
    }
    if probe_http_answers(api_port, Duration::from_secs(4)) {
        println!("ok: api 127.0.0.1:{} answered", api_port);
        return 0;
    }
    // The WebUI port is closed while the WebUI is not used (issue #28): ask the API task
    // through its root-only wake socket instead (opens nothing).
    if api::cli_ping_api(Duration::from_secs(4)) {
        println!("ok: api answered on its wake socket (port closed while unused)");
        return 0;
    }
    if probe_dns_answers(dns_port, Duration::from_secs(4)) {
        println!("ok: dns 127.0.0.1:{} answered (api did not)", dns_port);
        return 0;
    }
    println!(
        "! daemon unresponsive: no answer on api :{} nor dns :{}",
        api_port, dns_port
    );
    1
}

/// Which listeners iptables currently redirects traffic to.
#[derive(Debug, Default, PartialEq, Eq)]
struct RedirectState {
    dns: bool,
    https: bool,
    /// The port-853 (DoT) reject is installed.
    dot: bool,
}

/// `iptables.sh` keeps its applied state in `$RUN_DIR/.ihateads_ipt.state` (RAM only).
fn redirect_state_path() -> std::path::PathBuf {
    let dir = std::env::var("IHATEADS_RUN_DIR")
        .ok()
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| "/dev".to_string());
    std::path::Path::new(&dir).join(".ihateads_ipt.state")
}

fn read_redirect_state(path: &std::path::Path) -> RedirectState {
    read_redirect_state_opt(path).unwrap_or_default()
}

/// None when the state file is missing or has no `SIG` line.
fn read_redirect_state_opt(path: &std::path::Path) -> Option<RedirectState> {
    let raw = std::fs::read_to_string(path).ok()?;
    raw.lines()
        .any(|l| l.trim().starts_with("SIG=\""))
        .then(|| parse_redirect_state(&raw))
}

/// Parse the `SIG="..."` line: `d4u=1 d4t=1 d6u=1 d6t=1` are the DNS redirects,
/// `h4=1 h6=1` the HTTPS proxy redirects. A missing or unknown file means none.
fn parse_redirect_state(raw: &str) -> RedirectState {
    let Some(sig) = raw.lines().find_map(|l| {
        l.trim()
            .strip_prefix("SIG=\"")
            .map(|r| r.trim_end_matches('"'))
    }) else {
        return RedirectState::default();
    };
    let on = |key: &str| sig.split_whitespace().any(|kv| kv == format!("{}=1", key));
    RedirectState {
        dns: ["d4u", "d4t", "d6u", "d6t"].iter().any(|k| on(k)),
        https: on("h4") || on("h6"),
        dot: on("dot"),
    }
}

#[cfg(test)]
fn probe_tcp_accepts(port: u16, timeout: std::time::Duration) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, timeout).is_ok()
}

/// The HTTPS proxy really serves connections, not only the kernel's listen backlog: a direct
/// connection to it is a redirect loop, which a live proxy closes at once (its own port as
/// the original destination). Data, EOF or a reset within `timeout` = alive; silence = the
/// accept loop or the runtime is stuck.
fn probe_https_proxy_serves(port: u16, timeout: std::time::Duration) -> bool {
    use std::io::{ErrorKind, Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    // A request too, so a proxy that does not see the loop still answers or closes.
    let _ = stream.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(_n) => true,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

fn probe_http_answers(port: u16, timeout: std::time::Duration) -> bool {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = std::net::TcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        port
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 16];
    let mut got = 0usize;
    while got < 5 {
        match stream.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(_) => break,
        }
    }
    is_http_status_prefix(&buf[..got])
}

fn is_http_status_prefix(b: &[u8]) -> bool {
    b.len() >= 5 && &b[..5] == b"HTTP/"
}

fn probe_dns_answers(port: u16, timeout: std::time::Duration) -> bool {
    let Ok(sock) = std::net::UdpSocket::bind(("127.0.0.1", 0)) else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let id: u16 = (std::process::id() as u16) ^ 0x5a17;
    let query = build_health_query(id);
    if sock.send_to(&query, ("127.0.0.1", port)).is_err() {
        return false;
    }
    let mut buf = [0u8; 1500];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => is_dns_response_for(&buf[..n], id),
        Err(_) => false,
    }
}

/// Minimal DNS query: `localhost. IN A`, RD set.
fn build_health_query(id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    q.push(9);
    q.extend_from_slice(b"localhost");
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    q
}

/// Any well-formed reply (QR bit set) with our id counts, whatever its rcode.
fn is_dns_response_for(resp: &[u8], id: u16) -> bool {
    resp.len() >= 12 && resp[0..2] == id.to_be_bytes() && (resp[2] & 0x80) != 0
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

    // The WebUI port is only open while it is used (issue #28): open it first.
    api::cli_wake_api(port, Duration::from_secs(5));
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
            println!(
                "! Unexpected response: {}",
                text.lines().next().unwrap_or("")
            );
            return 1;
        }
    };
    if v.get("ok").and_then(|o| o.as_bool()) != Some(true) {
        let err = v
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("unknown error");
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
                println!(
                    "  \u{2713} {} ({} rules)",
                    name,
                    l["rule_count"].as_u64().unwrap_or(0)
                );
            } else {
                fail_n += 1;
                println!(
                    "  \u{2717} {}: {}",
                    name,
                    l["error"].as_str().unwrap_or("failed")
                );
            }
        }
    }
    if let Some(scripts) = summary["userscripts"].as_array() {
        for u in scripts {
            let name = u["name"].as_str().unwrap_or("?");
            if u["ok"].as_bool() == Some(true) {
                println!(
                    "  \u{2713} UserScript {} v{}",
                    name,
                    u["version"].as_str().unwrap_or("?")
                );
            } else {
                println!(
                    "  \u{2717} UserScript {}: {}",
                    name,
                    u["error"].as_str().unwrap_or("failed")
                );
            }
        }
    }
    let total = summary["stats"]["total_rules"].as_u64().unwrap_or(0);
    println!(
        "- {} updated, {} failed. Active rules: {}",
        ok_n, fail_n, total
    );
    if ok_n == 0 && fail_n > 0 {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod module_fix_tests {
    use super::*;

    #[test]
    fn health_query_is_well_formed() {
        let q = build_health_query(0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(q[2] & 0x80, 0, "a query must not have QR set");
        assert_eq!(&q[4..6], &[0, 1], "one question");
        assert_eq!(q[12], 9);
        assert_eq!(&q[13..22], b"localhost");
        assert_eq!(q[22], 0);
        assert_eq!(&q[23..27], &[0, 1, 0, 1]);
    }

    #[test]
    fn dns_response_check_requires_id_and_qr() {
        let mut r = build_health_query(0xbeef);
        assert!(
            !is_dns_response_for(&r, 0xbeef),
            "a query is not a response"
        );
        r[2] |= 0x80;
        assert!(is_dns_response_for(&r, 0xbeef));
        assert!(!is_dns_response_for(&r, 0xbeee), "wrong id");
        // SERVFAIL still proves the DNS loop answers
        r[3] = (r[3] & 0xf0) | 2;
        assert!(is_dns_response_for(&r, 0xbeef));
        assert!(!is_dns_response_for(&r[..11], 0xbeef), "truncated header");
    }

    #[test]
    fn http_status_prefix() {
        assert!(is_http_status_prefix(b"HTTP/1.1 403 Forbidden"));
        assert!(is_http_status_prefix(b"HTTP/"));
        assert!(!is_http_status_prefix(b"HTTP"));
        assert!(!is_http_status_prefix(b"SSH-2.0"));
        assert!(!is_http_status_prefix(b""));
    }

    #[test]
    fn listener_tasks_trigger_fail_open_sync() {
        assert!(task_owns_listener("dns"));
        assert!(task_owns_listener("https"));
        assert!(task_owns_listener("sniblock"));
        assert!(!task_owns_listener("api"));
    }

    #[test]
    fn pdns_mode_normalizes_like_iptables_script() {
        assert_eq!(normalize_pdns_mode("hostname\n"), Some("hostname"));
        assert_eq!(normalize_pdns_mode(" OFF "), Some("off"));
        assert_eq!(normalize_pdns_mode("opportunistic"), Some("opportunistic"));
        assert_eq!(normalize_pdns_mode("null"), Some("opportunistic"));
        assert_eq!(normalize_pdns_mode("2"), Some("hostname"));
        assert_eq!(normalize_pdns_mode("1"), Some("opportunistic"));
        assert_eq!(normalize_pdns_mode("0"), Some("off"));
        assert_eq!(normalize_pdns_mode(""), None);
        assert_eq!(normalize_pdns_mode("Error: binder"), None);
    }

    #[test]
    fn pdns_mode_syncs_only_on_change() {
        assert!(!pdns_mode_needs_sync(None, "hostname"));
        assert!(!pdns_mode_needs_sync(
            Some("opportunistic"),
            "opportunistic"
        ));
        assert!(pdns_mode_needs_sync(Some("opportunistic"), "hostname"));
        assert!(pdns_mode_needs_sync(Some("hostname"), "off"));
    }

    #[test]
    fn sync_cadence() {
        use std::time::Duration;
        // Network or config change always syncs.
        assert!(should_run_sync(true, true, false, Duration::ZERO));
        assert!(should_run_sync(false, true, false, Duration::ZERO));
        assert!(should_run_sync(true, false, true, Duration::ZERO));
        // Enabled: every 2 min.
        assert!(should_run_sync(
            true,
            false,
            false,
            Duration::from_secs(120)
        ));
        assert!(!should_run_sync(
            true,
            false,
            false,
            Duration::from_secs(119)
        ));
        // Disabled: every 5 min.
        assert!(!should_run_sync(
            false,
            false,
            false,
            Duration::from_secs(120)
        ));
        assert!(should_run_sync(
            false,
            false,
            false,
            Duration::from_secs(300)
        ));
    }

    #[test]
    fn pdns_poll_is_fast_only_when_dns_could_break() {
        use std::time::Duration;
        let reject = RedirectState {
            dns: true,
            https: false,
            dot: true,
        };
        let no_reject = RedirectState {
            dns: true,
            https: false,
            dot: false,
        };
        // Unknown state: fast (safe side).
        assert_eq!(pdns_poll_interval(None, None), PDNS_FAST_POLL);
        assert_eq!(pdns_poll_interval(Some(&reject), None), PDNS_FAST_POLL);
        assert_eq!(pdns_poll_interval(Some(&no_reject), None), PDNS_SLOW_POLL);
        assert_eq!(
            pdns_poll_interval(Some(&no_reject), Some(Duration::from_secs(30))),
            PDNS_FAST_POLL
        );
        assert_eq!(
            pdns_poll_interval(Some(&no_reject), Some(Duration::from_secs(121))),
            PDNS_SLOW_POLL
        );
        let dir = std::env::temp_dir().join(format!("iha-ipt-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(".ihateads_ipt.state");
        std::fs::write(&f, "HOOKS=\"\"\n").unwrap();
        assert_eq!(read_redirect_state_opt(&f), None, "no SIG line = unknown");
        std::fs::write(&f, "SIG=\"e=true d4u=1 dot=1\"\n").unwrap();
        assert_eq!(
            read_redirect_state_opt(&f),
            Some(RedirectState {
                dns: true,
                https: false,
                dot: true
            })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn netlink_route_socket_opens_and_listens() {
        // Opening needs no privileges; on a sandbox without netlink this is skipped.
        let Ok(fd) = open_route_netlink() else { return };
        // SAFETY: registers an fd just opened and solely owned; it is not registered with any other reactor.
        let afd = unsafe { tokio::io::unix::AsyncFd::register(fd) }.unwrap();
        let task = tokio::spawn(run_netlink_listener(afd));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!task.is_finished());
        task.abort();
    }

    #[test]
    fn health_probe_against_local_servers() {
        use std::io::{Read, Write};
        // HTTP: a server that answers 403 like the real API without a token.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            }
        });
        assert!(probe_http_answers(port, std::time::Duration::from_secs(2)));
        t.join().unwrap();

        // HTTP: a listener that accepts but never answers (wedged runtime) = no answer.
        let l2 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = l2.local_addr().unwrap().port();
        assert!(!probe_http_answers(
            port2,
            std::time::Duration::from_millis(300)
        ));
        drop(l2);

        // DNS: echo the query back with QR set.
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dport = u.local_addr().unwrap().port();
        let t2 = std::thread::spawn(move || {
            let mut b = [0u8; 512];
            if let Ok((n, from)) = u.recv_from(&mut b) {
                b[2] |= 0x80;
                let _ = u.send_to(&b[..n], from);
            }
        });
        assert!(probe_dns_answers(dport, std::time::Duration::from_secs(2)));
        t2.join().unwrap();

        // DNS: nobody listening -> false (ICMP refused or timeout)
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);
        assert!(!probe_dns_answers(
            dead_port,
            std::time::Duration::from_millis(300)
        ));
    }
    #[test]
    fn https_probe_tells_a_serving_proxy_from_a_stuck_one() {
        use std::io::Read;
        // Serving: accepts and closes.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut b = [0u8; 16];
            let _ = s.read(&mut b);
        });
        assert!(probe_https_proxy_serves(
            port,
            std::time::Duration::from_secs(2)
        ));
        h.join().unwrap();
        // Stuck: listening (kernel backlog accepts) but nobody ever accepts.
        let stuck = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sport = stuck.local_addr().unwrap().port();
        assert!(!probe_https_proxy_serves(
            sport,
            std::time::Duration::from_millis(300)
        ));
        drop(stuck);
    }

    #[test]
    fn stale_temp_files_are_recognised() {
        assert_eq!(temp_file_pid("hagezi.txt.dl.1234.7"), Some(1234));
        assert_eq!(temp_file_pid("config.json.tmp.99.1"), Some(99));
        assert_eq!(temp_file_pid("stats.json.4321.2.tmp"), Some(4321));
        assert_eq!(temp_file_pid("ca_names.tmp.55"), None);
        assert_eq!(temp_file_pid("config.json"), None);
        assert_eq!(temp_file_pid("stats.json"), None);
        assert_eq!(temp_file_pid("list.1.2"), None);
        assert_eq!(temp_file_pid("my.tmp.list"), None);
        assert_eq!(temp_file_pid("webui_token"), None);
    }

    #[test]
    fn default_network_rule_is_read_from_a_rule_dump() {
        fn attr(ty: u16, val: &[u8]) -> Vec<u8> {
            let mut a = Vec::new();
            a.extend_from_slice(&((4 + val.len()) as u16).to_ne_bytes());
            a.extend_from_slice(&ty.to_ne_bytes());
            a.extend_from_slice(val);
            while a.len() % 4 != 0 {
                a.push(0);
            }
            a
        }
        fn rule(
            family: u8,
            prio: u32,
            table: u32,
            mark: u32,
            mask: u32,
            iif: &[u8],
            uid: bool,
        ) -> Vec<u8> {
            let mut body = vec![family, 0, 0, 0, 252, 0, 0, 1, 0, 0, 0, 0];
            body.extend(attr(FRA_PRIORITY, &prio.to_ne_bytes()));
            body.extend(attr(FRA_TABLE, &table.to_ne_bytes()));
            body.extend(attr(FRA_FWMARK, &mark.to_ne_bytes()));
            body.extend(attr(FRA_FWMASK, &mask.to_ne_bytes()));
            body.extend(attr(FRA_IIFNAME, iif));
            if uid {
                body.extend(attr(FRA_UID_RANGE, &[0u8; 8]));
            }
            let mut m = Vec::new();
            m.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
            m.extend_from_slice(&RTM_NEWRULE.to_ne_bytes());
            m.extend_from_slice(&[0u8; 10]);
            m.extend(body);
            m
        }
        let v4 = libc::AF_INET as u8;
        let mut dump = Vec::new();
        dump.extend(rule(v4, 31000, 1042, 0, 0xffff, b"lo\0", false)); // default network
        dump.extend(rule(v4, 12000, 1030, 0, 0xffff, b"lo\0", true)); // per-app (uid range)
        dump.extend(rule(v4, 13000, 1050, 0x10063, 0x1ffff, b"lo\0", false)); // explicit network
        dump.extend(rule(
            libc::AF_INET6 as u8,
            31000,
            1099,
            0,
            0xffff,
            b"lo\0",
            false,
        ));
        let (found, done) = parse_rule_dump(&dump, v4);
        assert_eq!(found, vec![(31000, 1042)]);
        assert!(!done);
        let mut end = Vec::new();
        end.extend_from_slice(&16u32.to_ne_bytes());
        end.extend_from_slice(&(libc::NLMSG_DONE as u16).to_ne_bytes());
        end.extend_from_slice(&[0u8; 10]);
        assert_eq!(parse_rule_dump(&end, v4), (vec![], true));
        // Truncated input never panics.
        for cut in 0..dump.len() {
            let _ = parse_rule_dump(&dump[..cut], v4);
        }
    }

    #[test]
    fn redirect_state_from_applied_sig() {
        let raw = "SIG=\"e=true tw=000 d4u=1 d4t=1 d6u=0 d6t=0 h4=0 h6=0 dot=1\"\nHOOKS=\"x\"\n";
        assert_eq!(
            parse_redirect_state(raw),
            RedirectState {
                dns: true,
                https: false,
                dot: true
            }
        );
        let raw = "SIG=\"e=true tw=000 d4u=0 d4t=0 d6u=0 d6t=0 h4=1 h6=1\"\n";
        assert_eq!(
            parse_redirect_state(raw),
            RedirectState {
                dns: false,
                https: true,
                dot: false
            }
        );
        let raw = "SIG=\"e=false d4u=0 h4=0 sni=11\"\n";
        assert_eq!(parse_redirect_state(raw), RedirectState::default());
        assert_eq!(parse_redirect_state(""), RedirectState::default());
        // "d4u=10" or "xh4=1" must not count.
        let raw = "SIG=\"d4u=10 xh4=1\"\n";
        assert_eq!(parse_redirect_state(raw), RedirectState::default());
        assert_eq!(
            read_redirect_state(std::path::Path::new("/nonexistent/.ihateads_ipt.state")),
            RedirectState::default()
        );
    }

    #[test]
    fn supervisor_backoff_resets_after_healthy_run() {
        use std::time::Duration;
        assert_eq!(next_backoff(32, Duration::from_secs(10)), 32);
        assert_eq!(next_backoff(60, Duration::from_secs(299)), 60);
        assert_eq!(next_backoff(60, Duration::from_secs(300)), 1);
        assert_eq!(next_backoff(0, Duration::from_secs(1)), 1);
    }

    #[test]
    fn tcp_probe_sees_listener() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert!(probe_tcp_accepts(port, std::time::Duration::from_secs(1)));
        drop(l);
        assert!(!probe_tcp_accepts(
            port,
            std::time::Duration::from_millis(300)
        ));
    }

    #[test]
    fn system_path_comes_first() {
        let p = super::system_first_path(Some("/data/user/0/com.x/files/usr/bin:/system/bin"));
        assert!(p.starts_with("/system/bin:/system/xbin:"));
        assert!(p.ends_with(":/data/user/0/com.x/files/usr/bin"));
        assert_eq!(p.matches("/system/bin").count(), 1);
        assert!(super::system_first_path(None).starts_with("/system/bin"));
    }
}

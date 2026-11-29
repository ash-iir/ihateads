use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

pub const DEFAULT_DATA_DIR: &str = "/data/adb/ihateads";
pub const DEFAULT_CONFIG_PATH: &str = "/data/adb/ihateads/config.json";

pub type SharedConfig = Arc<RwLock<Config>>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilterList {
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub last_updated: u64,
    #[serde(default)]
    pub rule_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Upstream proxy/VPN protocol: "wireguard" | "socks5" | "http"
    #[serde(default = "default_proxy_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_proxy_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub wg_config: String,
    #[serde(default = "default_true")]
    pub route_dns: bool,
    #[serde(default = "default_true")]
    pub route_https: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: default_proxy_protocol(),
            host: String::new(),
            port: default_proxy_port(),
            username: String::new(),
            password: String::new(),
            wg_config: String::new(),
            route_dns: true,
            route_https: true,
        }
    }
}

fn default_proxy_protocol() -> String {
    "wireguard".to_string()
}

fn default_proxy_port() -> u16 {
    1080
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_dns_port")]
    pub dns_port: u16,
    #[serde(default = "default_dns6_port")]
    pub dns6_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    /// Upstream DNS transport: "doh" | "dot" | "plain"
    #[serde(default = "default_upstream_mode")]
    pub upstream_mode: String,
    #[serde(default = "default_upstream_dns")]
    pub upstream_dns: String,
    #[serde(default = "default_fallback_dns")]
    pub fallback_dns: String,
    #[serde(default = "default_true")]
    pub https_mitm_enabled: bool,
    #[serde(default = "default_true")]
    pub anti_adblock_enabled: bool,
    #[serde(default)]
    pub https_uids: Vec<u32>,
    /// App UIDs completely excluded from IHateAds (bypass DNS, HTTPS MITM & WireGuard VPN).
    #[serde(default)]
    pub excluded_uids: Vec<u32>,
    /// Set to `true` once the user manually edits `https_uids` or `https_mitm_enabled`
    /// so startup auto-discovery never overrides manual choices.
    #[serde(default)]
    pub https_uids_customized: bool,
    #[serde(default = "default_filter_lists")]
    pub filter_lists: Vec<FilterList>,
    #[serde(default)]
    pub custom_block: Vec<String>,
    #[serde(default)]
    pub custom_allow: Vec<String>,
    #[serde(default = "default_cache_size")]
    pub cache_size: usize,
    #[serde(default)]
    pub proxy: ProxyConfig,
}

fn default_true() -> bool {
    true
}
fn default_dns_port() -> u16 {
    15353
}
fn default_dns6_port() -> u16 {
    15355
}
fn default_http_port() -> u16 {
    15354
}
fn default_api_port() -> u16 {
    15380
}
fn default_upstream_mode() -> String {
    "doh".to_string()
}
fn default_upstream_dns() -> String {
    "https://dns.google/dns-query".to_string()
}
fn default_fallback_dns() -> String {
    "8.8.8.8:53".to_string()
}
fn default_cache_size() -> usize {
    4096
}

fn default_filter_lists() -> Vec<FilterList> {
    vec![
        // Enabled by default: high coverage, low false positives, lean RAM
        FilterList {
            name: "AdGuard DNS Filter".to_string(),
            url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt".to_string(),
            enabled: true,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "HaGeZi Multi Normal".to_string(),
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt".to_string(),
            enabled: true,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "AdGuard Mobile Ads Filter".to_string(),
            url: "https://filters.adtidy.org/android/filters/11_optimized.txt".to_string(),
            enabled: true,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "AdGuard Base Filter (Cosmetic)".to_string(),
            url: "https://filters.adtidy.org/android/filters/2_optimized.txt".to_string(),
            enabled: true,
            last_updated: 0,
            rule_count: 0,
        },
        // Optional presets (disabled by default to keep RAM & false positives low)
        FilterList {
            name: "StevenBlack Unified Hosts".to_string(),
            url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts".to_string(),
            enabled: false,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "AdGuard Tracking Protection".to_string(),
            url: "https://filters.adtidy.org/android/filters/3_optimized.txt".to_string(),
            enabled: false,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "AdGuard Annoyances Filter".to_string(),
            url: "https://filters.adtidy.org/android/filters/14_optimized.txt".to_string(),
            enabled: false,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "OISD Big".to_string(),
            url: "https://big.oisd.nl/domainswild2".to_string(),
            enabled: false,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "HaGeZi Pro".to_string(),
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt".to_string(),
            enabled: false,
            last_updated: 0,
            rule_count: 0,
        },
        FilterList {
            name: "HaGeZi Threat Intelligence (TIF)".to_string(),
            url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt".to_string(),
            enabled: false,
            last_updated: 0,
            rule_count: 0,
        },
    ]
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: default_true(),
            dns_port: default_dns_port(),
            dns6_port: default_dns6_port(),
            http_port: default_http_port(),
            api_port: default_api_port(),
            upstream_mode: default_upstream_mode(),
            upstream_dns: default_upstream_dns(),
            fallback_dns: default_fallback_dns(),
            https_mitm_enabled: default_true(),
            anti_adblock_enabled: default_true(),
            https_uids: Vec::new(),
            excluded_uids: Vec::new(),
            https_uids_customized: false,
            filter_lists: default_filter_lists(),
            custom_block: Vec::new(),
            custom_allow: Vec::new(),
            cache_size: default_cache_size(),
            proxy: ProxyConfig::default(),
        }
    }
}

pub fn config_path() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_CONFIG") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(DEFAULT_CONFIG_PATH)
}

pub fn data_dir() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_DATA_DIR") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    config_path()
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR))
}

impl Config {
    pub fn load() -> Self {
        let path = config_path();
        match Self::load_from(&path) {
            Ok(mut cfg) => {
                if cfg.merge_default_lists() {
                    if let Err(e) = cfg.save_to(&path) {
                        eprintln!(
                            "[config] could not persist merged default lists to {}: {}",
                            path.display(),
                            e
                        );
                    }
                }
                cfg
            }
            Err(_) => {
                let cfg = Self::default();
                if let Err(e) = cfg.save_to(&path) {
                    eprintln!("[config] could not write default config to {}: {}", path.display(), e);
                }
                cfg
            }
        }
    }

    /// Merge any new built-in default filter lists (matched by URL) into this config
    /// without duplicating or overwriting existing user entries.
    pub fn merge_default_lists(&mut self) -> bool {
        let mut changed = false;
        for preset in default_filter_lists() {
            let exists = self
                .filter_lists
                .iter()
                .any(|existing| existing.url.trim().eq_ignore_ascii_case(preset.url.trim()));
            if !exists {
                self.filter_lists.push(preset);
                changed = true;
            }
        }
        changed
    }

    pub fn load_from(path: &Path) -> io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_to(&config_path())
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Merge a partial JSON object into this config cleanly.
    pub fn merge_json(&mut self, patch: &serde_json::Value) -> Result<(), String> {
        let mut current = serde_json::to_value(&*self).map_err(|e| e.to_string())?;
        if let (Some(curr_obj), Some(patch_obj)) = (current.as_object_mut(), patch.as_object()) {
            for (k, v) in patch_obj {
                if k == "proxy" {
                    if let (Some(curr_p), Some(patch_p)) = (
                        curr_obj.get_mut("proxy").and_then(|x| x.as_object_mut()),
                        v.as_object(),
                    ) {
                        for (pk, pv) in patch_p {
                            curr_p.insert(pk.clone(), pv.clone());
                        }
                        continue;
                    }
                }
                curr_obj.insert(k.clone(), v.clone());
            }
        } else {
            return Err("config payload must be a JSON object".to_string());
        }
        let updated: Config = serde_json::from_value(current).map_err(|e| e.to_string())?;
        *self = updated;
        Ok(())
    }

    /// Auto-discover installed Android browser UIDs when `https_uids` is empty and
    /// the user has not manually customized it yet (`!https_uids_customized`).
    /// Returns the list of `(package, uid)` pairs discovered.
    pub fn auto_populate_browser_uids(&mut self) -> Vec<(String, u32)> {
        if !self.https_uids.is_empty() || self.https_uids_customized {
            return Vec::new();
        }
        let found = discover_default_browser_uids();
        if found.is_empty() {
            return found;
        }
        self.https_uids = found.iter().map(|(_, uid)| *uid).collect();
        self.https_mitm_enabled = true;
        let _ = self.save();
        found
    }
}

/// Curated list of verified Android browsers for safe HTTPS MITM filtering
/// (aligned with BlockAds `assets/preset/browsers.txt` + popular Android browsers).
pub const DEFAULT_BROWSER_PACKAGES: &[&str] = &[
    "com.android.chrome",
    "com.chrome.beta",
    "com.chrome.canary",
    "com.chrome.dev",
    "org.chromium.chrome",
    "com.google.android.apps.searchlite",
    "com.brave.browser",
    "com.brave.browser_beta",
    "com.brave.browser_nightly",
    "com.microsoft.emmx",
    "com.microsoft.emmx.canary",
    "com.microsoft.emmx.beta",
    "com.microsoft.emmx.dev",
    "org.mozilla.firefox",
    "org.mozilla.firefox_beta",
    "org.mozilla.fenix",
    "org.mozilla.fenix.nightly",
    "org.mozilla.fennec",
    "org.mozilla.fennec_fdroid",
    "cn.mozilla.firefox",
    "org.ironfoxoss.ironfox",
    "io.github.forkmaintainers.iceraven",
    "com.sec.android.app.sbrowser",
    "com.sec.android.app.sbrowser.beta",
    "com.opera.browser",
    "com.opera.browser.beta",
    "com.opera.mini.native",
    "com.opera.touch",
    "com.duckduckgo.mobile.android",
    "com.kiwibrowser.browser",
    "com.vivaldi.browser",
    "com.vivaldi.browser.snapshot",
    "org.bromite.bromite",
    "org.cromite.cromite",
    "app.vanadium.browser",
    "net.quetta.browser",
    "mark.via.gp",
    "mark.via",
    "acr.browser.barebones",
    "acr.browser.lightning",
    "acr.browser.lightningpro",
    "com.yandex.browser",
    "com.yandex.browser.alpha",
    "com.yandex.browser.beta",
    "com.yandex.browser.lite",
    "com.huawei.browser",
    "com.mi.globalbrowser",
    "com.coloros.browser",
    "com.heytap.browser",
    "com.vivo.browser",
    "org.torproject.torbrowser",
    "org.torproject.torbrowser_alpha",
    "jp.co.fenrir.android.sleipnir",
    "jp.hazuki.yuzubrowser",
    "com.fevdev.nakedbrowser",
    "com.fevdev.nakedbrowserpro",
    "com.ghostery.android.ghostery",
    "com.hsv.freeadblockerbrowser",
    "org.adblockplus.browser",
    "com.UCMobile.intl",
    "com.soul.browser",
];

pub fn discover_default_browser_uids() -> Vec<(String, u32)> {
    let mut query_pkgs: Vec<String> = Vec::new();
    if let Ok(out) = std::process::Command::new("cmd")
        .args([
            "package",
            "query-activities",
            "--brief",
            "-a",
            "android.intent.action.VIEW",
            "-d",
            "https://example.com",
        ])
        .output()
    {
        if out.status.success() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines() {
                let t = line.trim();
                if let Some((pkg, _act)) = t.split_once('/') {
                    if !pkg.is_empty() && pkg.contains('.') && !pkg.contains(' ') {
                        query_pkgs.push(pkg.to_string());
                    }
                }
            }
        }
    }

    let pm_out = match std::process::Command::new("pm")
        .args(["list", "packages", "-U"])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return Vec::new(),
    };

    match_browser_uids(&pm_out, &query_pkgs)
}

fn match_browser_uids(pm_list_output: &str, extra_pkgs: &[String]) -> Vec<(String, u32)> {
    let mut seen_uids = std::collections::HashSet::new();
    let mut found: Vec<(String, u32)> = Vec::new();

    for line in pm_list_output.lines() {
        let mut pkg = None;
        let mut uid = None;
        for tok in line.split_whitespace() {
            if let Some(p) = tok.strip_prefix("package:") {
                pkg = Some(p);
            } else if let Some(u) = tok.strip_prefix("uid:") {
                uid = u.split(',').next().and_then(|s| s.parse::<u32>().ok());
            }
        }
        if let (Some(p), Some(u)) = (pkg, uid) {
            let is_known = DEFAULT_BROWSER_PACKAGES.contains(&p)
                || extra_pkgs.iter().any(|ep| ep == p);
            if is_known && seen_uids.insert(u) {
                found.push((p.to_string(), u));
            }
        }
    }
    found.sort_by_key(|(_, u)| *u);
    found
}

pub const DEFAULT_MODULE_PROP_PATH: &str = "/data/adb/modules/ihateads/module.prop";

pub fn module_prop_path() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_MODULE_PROP") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(DEFAULT_MODULE_PROP_PATH)
}

/// Update ONLY the `description=` line of `module.prop` with live daemon status,
/// preserving all other lines verbatim. Silent no-op if the file does not exist or is not writable.
pub fn update_module_prop_status(
    running: bool,
    enabled: bool,
    https_mitm: bool,
    total_rules: usize,
    rss_kb: u64,
) {
    let path = module_prop_path();
    let _ = update_module_prop_status_at(&path, running, enabled, https_mitm, total_rules, rss_kb);
}

pub fn update_module_prop_status_at(
    path: &Path,
    running: bool,
    enabled: bool,
    https_mitm: bool,
    total_rules: usize,
    rss_kb: u64,
) -> io::Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let raw = std::fs::read_to_string(path)?;
    let desc_line = format_module_description(running, enabled, https_mitm, total_rules, rss_kb);

    let mut out = String::with_capacity(raw.len() + 64);
    let mut replaced = false;
    for line in raw.lines() {
        if line.starts_with("description=") {
            out.push_str(&desc_line);
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str(&desc_line);
        out.push('\n');
    }

    let tmp = path.with_extension("prop.tmp");
    if std::fs::write(&tmp, &out).is_ok() && std::fs::rename(&tmp, path).is_ok() {
        return Ok(());
    }
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(path, out)
}

fn format_module_description(
    running: bool,
    enabled: bool,
    https_mitm: bool,
    total_rules: usize,
    rss_kb: u64,
) -> String {
    let rss_mb = (rss_kb + 512) / 1024;
    if !running {
        "description=[🔴 Stopped] Daemon stopped | Ultra-lightweight Rust AdBlocker with WebUI"
            .to_string()
    } else if !enabled {
        format!(
            "description=[⏸️ Paused] Protection paused • {}MB RAM | Ultra-lightweight Rust AdBlocker with WebUI",
            rss_mb
        )
    } else {
        let mode = if https_mitm { "DNS+HTTPS" } else { "DNS" };
        let rules_str = if total_rules >= 1_000_000 {
            format!("{:.1}M", (total_rules as f64) / 1_000_000.0)
        } else if total_rules >= 1000 {
            format!("{}k", (total_rules + 500) / 1000)
        } else {
            total_rules.to_string()
        };
        format!(
            "description=[🟢 Running] {} • {} rules • {}MB RAM | Ultra-lightweight Rust AdBlocker with WebUI",
            mode, rules_str, rss_mb
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_default_lists_preserves_user_entries_without_duplicates() {
        let mut cfg = Config {
            filter_lists: vec![
                FilterList {
                    name: "My Custom AdGuard DNS".to_string(),
                    url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
                        .to_string(),
                    enabled: false, // user explicitly disabled
                    last_updated: 12345,
                    rule_count: 999,
                },
                FilterList {
                    name: "Custom List".to_string(),
                    url: "https://example.com/custom.txt".to_string(),
                    enabled: true,
                    last_updated: 0,
                    rule_count: 0,
                },
            ],
            ..Config::default()
        };

        assert!(cfg.merge_default_lists());
        // Second merge is a no-op
        assert!(!cfg.merge_default_lists());

        // Existing entry was preserved untouched
        let adg: Vec<&FilterList> = cfg
            .filter_lists
            .iter()
            .filter(|l| l.url.contains("AdGuardSDNSFilter"))
            .collect();
        assert_eq!(adg.len(), 1);
        assert_eq!(adg[0].name, "My Custom AdGuard DNS");
        assert!(!adg[0].enabled);

        // New defaults (e.g. HaGeZi Multi Normal, AdGuard Mobile Ads) were added
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("hagezi/dns-blocklists@latest/adblock/multi.txt") && l.enabled));
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("filters/11_optimized.txt") && l.enabled));
    }

    #[test]
    fn test_match_browser_uids_and_customized_guard() {
        let pm_out = "\
package:com.android.chrome uid:10189
package:com.brave.browser uid:10431
package:com.example.bank uid:10999
package:org.mozilla.firefox uid:10485
package:com.custom.browser uid:10500
";
        let extra = vec!["com.custom.browser".to_string()];
        let matched = match_browser_uids(pm_out, &extra);
        let pkgs: Vec<&str> = matched.iter().map(|(p, _)| p.as_str()).collect();
        let uids: Vec<u32> = matched.iter().map(|(_, u)| *u).collect();
        assert_eq!(
            pkgs,
            vec![
                "com.android.chrome",
                "com.brave.browser",
                "org.mozilla.firefox",
                "com.custom.browser"
            ]
        );
        assert_eq!(uids, vec![10189, 10431, 10485, 10500]);

        // Guard: when https_uids_customized is true, auto_populate_browser_uids is a no-op
        let mut cfg = Config {
            https_uids: Vec::new(),
            https_uids_customized: true,
            ..Config::default()
        };
        assert!(cfg.auto_populate_browser_uids().is_empty());
        assert!(cfg.https_uids.is_empty());
    }

    #[test]
    fn test_update_module_prop_status_preserves_fields() {
        let tmp = std::env::temp_dir().join("ihateads_test_module.prop");
        let initial = "\
id=ihateads
name=IHateAds
version=v1.0.10
versionCode=110
author=ihateads
description=[⚡ Ready] Ultra-lightweight Rust DNS + HTTPS AdBlocker with WebUI
";
        std::fs::write(&tmp, initial).unwrap();

        update_module_prop_status_at(&tmp, true, true, true, 442_220, 37_888).unwrap();
        let running = std::fs::read_to_string(&tmp).unwrap();
        assert!(running.contains("id=ihateads\n"));
        assert!(running.contains("version=v1.0.10\n"));
        assert!(running.contains("versionCode=110\n"));
        assert!(running.contains(
            "description=[🟢 Running] DNS+HTTPS • 442k rules • 37MB RAM | Ultra-lightweight Rust AdBlocker with WebUI\n"
        ));

        update_module_prop_status_at(&tmp, true, false, true, 442_220, 36_864).unwrap();
        let paused = std::fs::read_to_string(&tmp).unwrap();
        assert!(paused.contains(
            "description=[⏸️ Paused] Protection paused • 36MB RAM | Ultra-lightweight Rust AdBlocker with WebUI\n"
        ));

        update_module_prop_status_at(&tmp, false, true, true, 442_220, 0).unwrap();
        let stopped = std::fs::read_to_string(&tmp).unwrap();
        assert!(stopped.contains(
            "description=[🔴 Stopped] Daemon stopped | Ultra-lightweight Rust AdBlocker with WebUI\n"
        ));
        assert!(stopped.contains("author=ihateads\n"));

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn test_excluded_uids_and_proxy_deep_merge() {
        let mut cfg = Config::default();
        cfg.proxy.host = "127.0.0.1".to_string();
        cfg.proxy.port = 1080;

        let patch = serde_json::json!({
            "excluded_uids": [10189, 10431],
            "proxy": { "enabled": true, "protocol": "socks5" }
        });
        cfg.merge_json(&patch).unwrap();
        assert_eq!(cfg.excluded_uids, vec![10189, 10431]);
        assert!(cfg.proxy.enabled);
        assert_eq!(cfg.proxy.protocol, "socks5");
        assert_eq!(cfg.proxy.host, "127.0.0.1");
        assert_eq!(cfg.proxy.port, 1080);
    }
}


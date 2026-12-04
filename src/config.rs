use serde::{Deserialize, Serialize};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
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
    /// Category: "dns" | "cosmetic" | "annoyances" | "privacy" | "custom"
    #[serde(default)]
    pub category: String,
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
    #[serde(default)]
    pub kill_switch: bool,
    /// VPN routing mode: "exclude" (all except excluded_uids) | "include" (only vpn_include_uids)
    #[serde(default = "default_vpn_mode")]
    pub vpn_mode: String,
    #[serde(default)]
    pub vpn_include_uids: Vec<u32>,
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
            kill_switch: false,
            vpn_mode: default_vpn_mode(),
            vpn_include_uids: Vec::new(),
        }
    }
}

fn default_vpn_mode() -> String {
    "exclude".to_string()
}

fn default_proxy_protocol() -> String {
    "wireguard".to_string()
}

fn default_proxy_port() -> u16 {
    1080
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyProfile {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub flag: String,
    #[serde(default)]
    pub provider: String,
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
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TuningConfig {
    #[serde(default = "default_wg_mtu")]
    pub wg_mtu: u16,
    #[serde(default = "default_true")]
    pub tcp_bbr: bool,
    #[serde(default = "default_true")]
    pub tcp_fastopen: bool,
    #[serde(default = "default_true")]
    pub tcp_low_latency: bool,
    #[serde(default = "default_true")]
    pub block_ipv6_on_v4_vpn: bool,
    #[serde(default = "default_dns_timeout_ms")]
    pub dns_timeout_ms: u32,
    /// One-time migration marker: v1.0.98 shipped a 2.5 s default that is too tight for slow
    /// carrier DoT. Configs still at exactly that old default are moved to the new default once;
    /// any other value (a user choice) is never touched.
    #[serde(default)]
    pub dns_timeout_v2: bool,
}

impl Default for TuningConfig {
    fn default() -> Self {
        Self {
            wg_mtu: default_wg_mtu(),
            tcp_bbr: true,
            tcp_fastopen: true,
            tcp_low_latency: true,
            block_ipv6_on_v4_vpn: true,
            dns_timeout_ms: default_dns_timeout_ms(),
            dns_timeout_v2: true,
        }
    }
}

impl TuningConfig {
    /// Move a config still on the old 2.5 s default to the new default, once. Returns true if
    /// anything changed (the marker itself counts, so it is persisted).
    pub fn migrate_dns_timeout(&mut self) -> bool {
        if self.dns_timeout_v2 {
            return false;
        }
        if self.dns_timeout_ms == OLD_DEFAULT_DNS_TIMEOUT_MS {
            self.dns_timeout_ms = default_dns_timeout_ms();
        }
        self.dns_timeout_v2 = true;
        true
    }

    pub fn clamp_bounds(&mut self) {
        self.wg_mtu = self.wg_mtu.clamp(1280, 1500);
        self.dns_timeout_ms = self.dns_timeout_ms.clamp(1000, 8000);
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TuningStatus {
    pub bbr_available: bool,
    pub congestion_control: String,
    pub tcp_fastopen: u32,
}

fn default_wg_mtu() -> u16 {
    1420
}

fn default_dns_timeout_ms() -> u32 {
    5000
}

/// Old (v1.0.98) default; see `TuningConfig::dns_timeout_v2`.
const OLD_DEFAULT_DNS_TIMEOUT_MS: u32 = 2500;

fn default_dns_block_mode() -> String {
    "null_ip".to_string()
}

pub fn normalize_dns_block_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "nxdomain" => "nxdomain".to_string(),
        "refused" => "refused".to_string(),
        "nodata" => "nodata".to_string(),
        _ => "null_ip".to_string(),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallRule {
    pub uid: u32,
    #[serde(default)]
    pub block_wifi: bool,
    #[serde(default)]
    pub block_mobile: bool,
}

fn default_443() -> u16 {
    443
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SniSpoofRule {
    pub domain: String,
    pub spoof_sni: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub uids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SniProxyRule {
    #[serde(default)]
    pub name: String,
    pub target_ip: String,
    #[serde(default = "default_443")]
    pub target_port: u16,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub uids: Vec<u32>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserScript {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub code: String,
    /// Upstream `.user.js` URL for remote scripts (empty = inline `code`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_url: String,
    /// Who publishes a remote script (shown in the WebUI, e.g. "AdGuard").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Last downloaded `@version` of a remote script.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    /// Unix time of the last successful remote download.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub updated: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn remote_userscript(id: &str, name: &str, source: &str, url: &str, enabled: bool) -> UserScript {
    UserScript {
        id: id.to_string(),
        name: name.to_string(),
        enabled,
        domains: vec!["*".to_string()],
        code: String::new(),
        source_url: url.to_string(),
        source: source.to_string(),
        version: String::new(),
        updated: 0,
    }
}

pub fn default_userscripts() -> Vec<UserScript> {
    vec![
        // Remote, verified upstream scripts (official AdGuard userscripts).
        // Only Popup Blocker is on by default. AdGuard Extra (~900 KB of JS on every page) is off by
        // default: too heavy and too often the cause of broken pages. Downloaded + cached by the daemon.
        remote_userscript(
            "adguard-extra",
            "AdGuard Extra (anti ad-reinsertion)",
            "AdGuard",
            "https://userscripts.adtidy.org/release/adguard-extra/1.0/adguard-extra.user.js",
            false,
        ),
        remote_userscript(
            "adguard-popup-blocker",
            "AdGuard Popup Blocker",
            "AdGuard",
            "https://userscripts.adtidy.org/release/popup-blocker/2.5/popupblocker.user.js",
            true,
        ),
        remote_userscript(
            "adguard-disable-amp",
            "AdGuard Disable AMP",
            "AdGuard",
            "https://userscripts.adtidy.org/release/disable-amp/1.0/disable-amp.user.js",
            false,
        ),
    ]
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
    #[serde(default = "default_true")]
    pub privacy_shield_enabled: bool,
    #[serde(default = "default_true")]
    pub strip_tracking_params: bool,
    #[serde(default)]
    pub element_picker_enabled: bool,
    /// Collapse the empty boxes/space blocked ads leave behind (injected `collapse-ads` scriptlet).
    #[serde(default = "default_true")]
    pub collapse_empty_ads: bool,
    /// Run filter-list `+js(...)` scriptlets through Brave's adblock engine (adblock-rust) on
    /// HTTPS-filtered pages.
    #[serde(default = "default_true")]
    pub brave_scriptlets_enabled: bool,
    #[serde(default = "default_true")]
    pub query_logging_enabled: bool,
    /// In-app update channel: "stable" (GitHub latest release) or "canary"
    /// (newest release including pre-releases such as v1.0.92-canary.1).
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    #[serde(default = "default_true")]
    pub dns_rebinding_protection: bool,
    #[serde(default)]
    pub safe_search_enabled: bool,
    /// DNS blocking response mode: "null_ip" | "nxdomain" | "refused" | "nodata"
    #[serde(default = "default_dns_block_mode")]
    pub dns_block_mode: String,
    #[serde(default)]
    pub https_uids: Vec<u32>,
    /// App UIDs completely excluded from IHateAds (bypass DNS, HTTPS MITM & WireGuard VPN).
    #[serde(default)]
    pub excluded_uids: Vec<u32>,
    /// Per-app Wi-Fi / Mobile firewall rules.
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    /// Gaming low-latency UIDs that bypass HTTPS MITM inspection.
    #[serde(default)]
    pub gaming_uids: Vec<u32>,
    /// Domains (exact or parent suffix) that bypass HTTPS MITM and stream directly.
    #[serde(default)]
    pub https_skip_domains: Vec<String>,
    /// Per-domain / per-app SNI spoofing rules for DPI bypass.
    #[serde(default)]
    pub sni_spoof_rules: Vec<SniSpoofRule>,
    /// Per-app / per-domain SNI proxy routing rules (zero-VPN, zero-MITM TCP/443 forwarding).
    #[serde(default)]
    pub sni_proxy_rules: Vec<SniProxyRule>,
    /// UserScripts injected into matching text/html responses.
    #[serde(default = "default_userscripts")]
    pub userscripts: Vec<UserScript>,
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
    #[serde(default)]
    pub proxy_profiles: Vec<ProxyProfile>,
    #[serde(default)]
    pub active_proxy_id: String,
    #[serde(default)]
    pub tuning: TuningConfig,
}

fn default_update_channel() -> String {
    "stable".to_string()
}

/// Normalise the update channel to one of the supported values.
pub fn normalize_update_channel(v: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "canary" | "dev" | "developer" | "beta" => "canary".to_string(),
        _ => "stable".to_string(),
    }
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
    "1.1.1.1:53".to_string()
}
fn default_cache_size() -> usize {
    4096
}

fn default_filter_lists() -> Vec<FilterList> {
    let mk = |name: &str, url: &str, enabled: bool, category: &str| FilterList {
        name: name.to_string(),
        url: url.to_string(),
        enabled,
        category: category.to_string(),
        last_updated: 0,
        rule_count: 0,
    };
    let mut lists = vec![
        // DNS & Ad Blocking (7)
        mk(
            "AdGuard DNS Filter",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            true,
            "dns",
        ),
        mk(
            "HaGeZi Multi Normal",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
            true,
            "dns",
        ),
        mk(
            "HaGeZi Multi Pro",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt",
            false,
            "dns",
        ),
        mk(
            "HaGeZi Multi Ultimate",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.txt",
            false,
            "dns",
        ),
        mk(
            "OISD Small",
            "https://small.oisd.nl/domainswild2",
            false,
            "dns",
        ),
        mk(
            "OISD Big",
            "https://big.oisd.nl/domainswild2",
            false,
            "dns",
        ),
        mk(
            "StevenBlack Unified Hosts",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            false,
            "dns",
        ),
        // Cosmetic & Mobile (4)
        mk(
            "AdGuard Mobile Ads Filter",
            "https://filters.adtidy.org/android/filters/11_optimized.txt",
            true,
            "cosmetic",
        ),
        mk(
            "AdGuard Base Filter",
            "https://filters.adtidy.org/android/filters/2_optimized.txt",
            true,
            "cosmetic",
        ),
        mk(
            "AdGuard Social Media Filter",
            "https://filters.adtidy.org/android/filters/4_optimized.txt",
            false,
            "cosmetic",
        ),
        mk(
            "AdGuard Experimental Filter",
            "https://filters.adtidy.org/android/filters/5_optimized.txt",
            false,
            "cosmetic",
        ),
        // Annoyances & Popups (5)
        mk(
            "AdGuard Cookie Notices",
            "https://filters.adtidy.org/android/filters/18_optimized.txt",
            true,
            "annoyances",
        ),
        mk(
            "EasyList Cookie",
            "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
            true,
            "annoyances",
        ),
        mk(
            "AdGuard Popups Filter",
            "https://filters.adtidy.org/android/filters/19_optimized.txt",
            true,
            "annoyances",
        ),
        mk(
            "AdGuard Mobile App Banners",
            "https://filters.adtidy.org/android/filters/20_optimized.txt",
            false,
            "annoyances",
        ),
        mk(
            "AdGuard Annoyances (Full)",
            "https://filters.adtidy.org/android/filters/14_optimized.txt",
            false,
            "annoyances",
        ),
        // Privacy & Security (3)
        mk(
            "AdGuard Tracking Protection",
            "https://filters.adtidy.org/android/filters/3_optimized.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Threat Intelligence Feeds (TIF)",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
            false,
            "privacy",
        ),
        mk(
            "Peter Lowe Ad & Tracking",
            "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext",
            false,
            "privacy",
        ),
        // ── v1.0.93: more verified upstream lists (all checked live 2026-12-02) ──
        mk(
            "HaGeZi Light",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt",
            false,
            "dns",
        ),
        mk(
            "HaGeZi Pro++",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt",
            false,
            "dns",
        ),
        mk(
            "HaGeZi Pop-Up Ads",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/popupads.txt",
            true,
            "dns",
        ),
        mk(
            "EasyList",
            "https://easylist.to/easylist/easylist.txt",
            true,
            "cosmetic",
        ),
        mk(
            "uBlock Origin Filters",
            "https://ublockorigin.github.io/uAssets/filters/filters.txt",
            true,
            "cosmetic",
        ),
        mk(
            "uBlock Origin Quick Fixes",
            "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt",
            true,
            "cosmetic",
        ),
        mk(
            "uBlock Origin Unbreak",
            "https://ublockorigin.github.io/uAssets/filters/unbreak.txt",
            true,
            "cosmetic",
        ),
        mk(
            "AdGuard Other Annoyances",
            "https://filters.adtidy.org/android/filters/21_optimized.txt",
            false,
            "annoyances",
        ),
        mk(
            "AdGuard Widgets",
            "https://filters.adtidy.org/android/filters/22_optimized.txt",
            false,
            "annoyances",
        ),
        mk(
            "Fanboy Annoyances",
            "https://easylist.to/easylist/fanboy-annoyance.txt",
            false,
            "annoyances",
        ),
        mk(
            "EasyPrivacy",
            "https://easylist.to/easylist/easyprivacy.txt",
            true,
            "privacy",
        ),
        mk(
            "AdGuard URL Tracking",
            "https://filters.adtidy.org/android/filters/17_optimized.txt",
            false,
            "privacy",
        ),
        mk(
            "uBlock Origin Privacy",
            "https://ublockorigin.github.io/uAssets/filters/privacy.txt",
            true,
            "privacy",
        ),
        mk(
            "uBlock Origin Badware Risks",
            "https://ublockorigin.github.io/uAssets/filters/badware.txt",
            true,
            "privacy",
        ),
        mk(
            "HaGeZi Badware Hoster",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/hoster.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: Xiaomi",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.xiaomi.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: Samsung",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.samsung.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: OPPO / Realme / OnePlus",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.oppo-realme.txt",
            false,
            "privacy",
        ),
        // ── Brave Browser official Cookie / Popups / Unbreak lists (verified HTTP 200) ──
        mk(
            "uBO Annoyances – Cookies",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-cookies.txt",
            true,
            "annoyances",
        ),
        mk(
            "uBO Annoyances – Popups/Overlays",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-others.txt",
            false,
            "annoyances",
        ),
        mk(
            "Brave Cookie Specific",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-cookie-specific.txt",
            true,
            "annoyances",
        ),
        mk(
            "Brave Unbreak",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-unbreak.txt",
            true,
            "cosmetic",
        ),
    ];
    for (name, url, enabled, _) in BRAVE_CATALOG_LISTS {
        lists.push(mk(name, url, *enabled, "brave"));
    }
    lists
}

/// Brave's own filter list catalog (brave/adblock-resources `filter_lists/list_catalog.json`),
/// one entry per source URL so each list can be switched on/off on its own. Columns:
/// (name, url, Brave's default on/off, Brave `permission_mask`). iOS-only lists and the
/// brave-lists/brave-unbreak.txt stub are left out;
/// sources that are already presets above (uBO filters, EasyList, ...) are not repeated.
/// Brave's default state applies to fresh installs and to entries newly added to an existing
/// config; an entry the user already has keeps its own toggle.
pub const BRAVE_CATALOG_LISTS: &[(&str, &str, bool, u8)] = &[
    ("Brave · Default Adblock Filters (filters-2020.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2020.txt", true, 1),
    ("Brave · Default Adblock Filters (filters-2021.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2021.txt", true, 1),
    ("Brave · Default Adblock Filters (filters-2022.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2022.txt", true, 1),
    ("Brave · Default Adblock Filters (filters-2023.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2023.txt", true, 1),
    ("Brave · Default Adblock Filters (filters-2024.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2024.txt", true, 1),
    ("Brave · Default Adblock Filters (filters-2025.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2025.txt", true, 1),
    ("Brave · Default Adblock Filters (filters-2026.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2026.txt", true, 1),
    ("Brave · Default Adblock Filters (filters-general.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-general.txt", true, 1),
    ("Brave · Default Adblock Filters (resource-abuse.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt", true, 1),
    ("Brave · Default Adblock Filters (ubo-link-shorteners.txt)", "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/ubo-link-shorteners.txt", true, 1),
    ("Brave · Default Adblock Filters (urlhaus-filter-agh-online.txt)", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh-online.txt", true, 1),
    ("Brave · Default Adblock Filters (brave-specific.txt)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-specific.txt", true, 1),
    ("Brave · Default Adblock Filters (brave-social.txt)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-social.txt", true, 1),
    // Brave's catalog also lists `brave-lists/brave-unbreak.txt`, a 24-byte stub upstream that
    // the "Brave Unbreak" preset above already migrates to the real root `brave-unbreak.txt`.
    ("Brave · Default Adblock Filters (brave-android-specific.txt)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-android-specific.txt", true, 1),
    ("Brave · Default Adblock Filters (brave-sugarcoat.txt)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-sugarcoat.txt", true, 1),
    ("Brave · First Party Adblock Filters (brave-firstparty.txt)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-firstparty.txt", true, 1),
    ("Brave · First Party Adblock Filters (brave-firstparty-regional.txt)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-firstparty-regional.txt", true, 1),
    ("Brave · Allow Facebook Embeds", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/embed-exceptions-facebook.txt", false, 0),
    ("Brave · Allow X/Twitter Embeds", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/embed-exceptions-twitter.txt", false, 0),
    ("Brave · Allow LinkedIn Embeds", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/embed-exceptions-linkedin.txt", false, 0),
    ("Brave · Cookie notice blocker (fanboy-cookiemonster_ubo.txt)", "https://secure.fanboy.co.nz/fanboy-cookiemonster_ubo.txt", true, 1),
    ("Brave · cookie notice blocker exceptions", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-cookie-notice-blocker-exceptions.txt", true, 1),
    ("Brave · Annoying distractions blocker (fanboy-annoyance_ubo.txt)", "https://secure.fanboy.co.nz/fanboy-annoyance_ubo.txt", false, 1),
    ("Brave · AI suggestions blocker", "https://raw.githubusercontent.com/easylist/easylist/refs/heads/master/fanboy-addon/fanboy_ai_suggestions.txt", false, 1),
    ("Brave · Newsletter popup blocker", "https://secure.fanboy.co.nz/fanboy-newsletter.txt", false, 1),
    ("Brave · Mobile app promo blocker", "https://secure.fanboy.co.nz/fanboy-mobile-notifications.txt", true, 1),
    ("Brave · Social media blocker", "https://easylist-downloads.adblockplus.org/fanboy-social.txt", false, 1),
    ("Brave · YouTube Shorts blocker", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/yt-shorts.txt", false, 1),
    ("Brave · YouTube Playables blocker", "https://raw.githubusercontent.com/easylist/easylist/refs/heads/master/custom-lists/youtube-playables.txt", false, 1),
    ("Brave · YouTube recommendations blocker (mobile-only)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/yt-recommended.txt", false, 1),
    ("Brave · YouTube autodubbed videos blocker", "https://raw.githubusercontent.com/easylist/easylist/refs/heads/master/custom-lists/youtube-autodubbed.txt", false, 1),
    ("Brave · YouTube end video elements blocker", "https://raw.githubusercontent.com/easylist/easylist/refs/heads/master/custom-lists/youtube-endscreen-elements.txt", false, 1),
    ("Brave · YouTube members-only video blocker", "https://raw.githubusercontent.com/easylist/easylist/refs/heads/master/custom-lists/youtube-membersonly.txt", false, 1),
    ("Brave · YouTube distractions elements blocker (mobile-only)", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/yt-distracting.txt", false, 1),
    ("Brave · YouTube thumbnail image blocker", "https://raw.githubusercontent.com/easylist/easylist/refs/heads/master/custom-lists/youtube-nothumbnails.txt", false, 1),
    ("Brave · Chat app blocker", "https://raw.githubusercontent.com/easylist/easylist/master/fanboy-addon/fanboy_chatapps_third-party.txt", false, 1),
    ("Brave · Porn blocker", "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/nsfw.txt", false, 0),
    ("Brave · Arabic website ad blocker", "https://easylist-downloads.adblockplus.org/Liste_AR.txt", false, 0),
    ("Brave · Bulgarian website ad blocker", "https://stanev.org/abp/adblock_bg.txt", false, 0),
    ("Brave · Chinese website ad blocker", "https://filters.adtidy.org/extension/ublock/filters/224.txt", false, 0),
    ("Brave · Chinese website annoyances blocker", "https://raw.githubusercontent.com/cjx82630/cjxlist/master/cjx-annoyance.txt", false, 0),
    ("Brave · Czech and Slovak website ad blocker", "https://raw.githubusercontent.com/tomasko126/easylistczechandslovak/master/filters.txt", false, 0),
    ("Brave · Dutch website ad blocker", "https://filters.adtidy.org/extension/ublock/filters/8.txt", false, 0),
    ("Brave · Estonian website ad blocker", "https://ubo-et.lepik.io/list.txt", false, 0),
    ("Brave · Finnish website ad blocker", "https://raw.githubusercontent.com/finnish-easylist-addition/finnish-easylist-addition/gh-pages/Finland_adb.txt", false, 0),
    ("Brave · French website ad blocker", "https://filters.adtidy.org/extension/ublock/filters/16.txt", false, 0),
    ("Brave · German website ad blocker", "https://easylist-downloads.adblockplus.org/easylistgermany.txt", false, 0),
    ("Brave · Greek website ad blocker", "https://raw.githubusercontent.com/kargig/greek-adblockplus-filter/master/void-gr-filters.txt", false, 0),
    ("Brave · Hebrew website ad blocker (EasyListHebrew.txt)", "https://raw.githubusercontent.com/easylist/EasyListHebrew/master/EasyListHebrew.txt", false, 0),
    ("Brave · Hebrew website ad blocker (EasyListHebrew-uBO.txt)", "https://raw.githubusercontent.com/easylist/EasyListHebrew/refs/heads/master/EasyListHebrew-uBO.txt", false, 0),
    ("Brave · Hindi website ad blocker", "https://easylist-downloads.adblockplus.org/indianlist.txt", false, 0),
    ("Brave · Hungarian website ad blocker", "https://cdn.jsdelivr.net/gh/hufilter/hufilter@gh-pages/hufilter-ublock.txt", false, 0),
    ("Brave · Icelandic website ad blocker", "https://raw.githubusercontent.com/brave/adblock-lists/master/custom/is.txt", false, 0),
    ("Brave · Indonesian website ad blocker", "https://raw.githubusercontent.com/heradhis/indonesianadblockrules/master/subscriptions/abpindo.txt", false, 0),
    ("Brave · Italian website ad blocker", "https://easylist-downloads.adblockplus.org/easylistitaly.txt", false, 0),
    ("Brave · Japanese website ad blocker", "https://filters.adtidy.org/extension/ublock/filters/7.txt", false, 0),
    ("Brave · Korean website ad blocker", "https://cdn.jsdelivr.net/npm/@filteringdev/filterslists-ko@latest/dist/filterslist-uBlockOrigin-classic.txt", false, 0),
    ("Brave · Latvian website ad blocker", "https://raw.githubusercontent.com/Latvian-List/adblock-latvian/master/lists/latvian-list.txt", false, 0),
    ("Brave · Lithuanian website ad blocker", "https://raw.githubusercontent.com/EasyList-Lithuania/easylist_lithuania/master/easylistlithuania.txt", false, 0),
    ("Brave · Macedonian website ad blocker", "https://raw.githubusercontent.com/DeepSpaceHarbor/Macedonian-adBlock-Filters/master/Filters", false, 0),
    ("Brave · Nordic website ad blocker", "https://raw.githubusercontent.com/DandelionSprout/adfilt/master/NorwegianList.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlocker-Deprecated.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlocker-Deprecated.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlockerAds.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlockerAds.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlockerTrackers.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlockerTrackers.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlockerCensor.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlockerCensor.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlockerHalfPrice.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlockerHalfPrice.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlockerMalware.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlockerMalware.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlockerPhishing.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlockerPhishing.txt", false, 0),
    ("Brave · Persian website ad blocker (PersianBlockerMobile.txt)", "https://raw.githubusercontent.com/MasterKia/PersianBlocker/main/PersianBlockerMobile.txt", false, 0),
    ("Brave · Polish website ad blocker", "https://raw.githubusercontent.com/MajkiIT/polish-ads-filter/master/polish-adblock-filters/adblock.txt", false, 0),
    ("Brave · Romanian website ad blocker (road-block-filters-light.txt)", "https://raw.githubusercontent.com/tcptomato/ROad-Block/master/road-block-filters-light.txt", false, 0),
    ("Brave · Romanian website ad blocker (road-ubo.txt)", "https://raw.githubusercontent.com/tcptomato/ROad-Block/master/road-ubo.txt", false, 0),
    ("Brave · Russian website ad blocker - AdGuard Russian", "https://filters.adtidy.org/extension/ublock/filters/1.txt", false, 0),
    ("Brave · Russian website ad blocker - RU AdList (advblock.txt)", "https://easylist-downloads.adblockplus.org/advblock.txt", false, 0),
    ("Brave · Russian website ad blocker - RU AdList (js-fixes-experimental.txt)", "https://raw.githubusercontent.com/easylist/ruadlist/master/js-fixes-experimental.txt", false, 0),
    ("Brave · Slovenian website ad blocker", "https://raw.githubusercontent.com/betterwebleon/slovenian-list/master/filters.txt", false, 0),
    ("Brave · Spanish website ad blocker", "https://easylist-downloads.adblockplus.org/easylistspanish.txt", false, 0),
    ("Brave · Spanish and Portuguese website ad blocker", "https://filters.adtidy.org/extension/ublock/filters/9.txt", false, 0),
    ("Brave · Swedish website ad blocker", "https://raw.githubusercontent.com/lassekongo83/Frellwits-filter-lists/master/Frellwits-Swedish-Filter.txt", false, 0),
    ("Brave · Thai website ad blocker", "https://raw.githubusercontent.com/easylist-thailand/easylist-thailand/master/subscription/easylist-thailand.txt", false, 0),
    ("Brave · Turkish website ad blocker", "https://filters.adtidy.org/extension/ublock/filters/13.txt", false, 0),
    ("Brave · Vietnamese website ad blocker", "https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn_ublock.txt", false, 0),
    ("Brave · Adblock Only Mode supplemental list", "https://raw.githubusercontent.com/easylist/easylist/refs/heads/master/easyprivacy/easyprivacy_trackingservers_admiral.txt", false, 1),
    ("Brave · Experimental ad blocker", "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/experimental.txt", false, 1),
];

/// Brave catalog sources that duplicate one of our older presets (same file, maybe another
/// mirror), with Brave's `permission_mask`, so those lists get Brave's scriptlet permission.
const BRAVE_CATALOG_PRESET_PERMISSIONS: &[(&str, u8)] = &[
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt", 1),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt", 1),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/unbreak.txt", 1),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/quick-fixes.txt", 1),
    ("https://easylist.to/easylist/easylist.txt", 1),
    ("https://raw.githubusercontent.com/brave/adblock-lists/master/brave-unbreak.txt", 1),
    ("https://easylist.to/easylist/easyprivacy.txt", 1),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt", 1),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-cookies.txt", 1),
    ("https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-cookie-specific.txt", 1),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-others.txt", 1),
];

/// Canonical form of a list URL used to spot the same list under another mirror.
pub fn canonical_list_url(url: &str) -> String {
    let u = url.trim().to_ascii_lowercase();
    if let Some(rest) = u.strip_prefix("https://ublockorigin.github.io/uassets/filters/") {
        return format!("https://raw.githubusercontent.com/ublockorigin/uassets/master/filters/{}", rest);
    }
    if u == "https://filters.adtidy.org/android/filters/17_optimized.txt" {
        return "https://raw.githubusercontent.com/adguardteam/filtersregistry/master/filters/filter_17_trackparam/filter.txt".to_string();
    }
    u
}

/// adblock-rust `PermissionMask` bits Brave grants a list (bit 0: may run uBO's trusted
/// scriptlets). Lists outside Brave's catalog get none.
pub fn brave_list_permission(url: &str) -> u8 {
    let c = canonical_list_url(url);
    BRAVE_CATALOG_LISTS
        .iter()
        .map(|(_, u, _, p)| (*u, *p))
        .chain(BRAVE_CATALOG_PRESET_PERMISSIONS.iter().copied())
        .find(|(u, _)| canonical_list_url(u) == c)
        .map(|(_, p)| p)
        .unwrap_or(0)
}

pub fn infer_filter_category(name: &str, url: &str) -> String {
    let u = url.trim().to_ascii_lowercase();
    for preset in default_filter_lists() {
        if preset.url.trim().eq_ignore_ascii_case(&u) {
            return preset.category;
        }
    }
    let n = name.to_ascii_lowercase();
    if n.contains("cookie") || n.contains("popup") || n.contains("banner") || n.contains("annoyance")
        || u.contains("/filters/14_") || u.contains("/filters/18_")
        || u.contains("/filters/19_") || u.contains("/filters/20_")
    {
        "annoyances".to_string()
    } else if n.contains("cosmetic") || n.contains("mobile") || n.contains("base filter")
        || n.contains("social") || n.contains("experimental")
        || u.contains("/filters/2_") || u.contains("/filters/4_")
        || u.contains("/filters/5_") || u.contains("/filters/11_")
    {
        "cosmetic".to_string()
    } else if n.contains("tracking") || n.contains("privacy") || n.contains("threat")
        || n.contains("tif") || n.contains("peter lowe") || u.contains("/filters/3_")
    {
        "privacy".to_string()
    } else if n.contains("dns") || n.contains("hagezi") || n.contains("oisd")
        || n.contains("stevenblack") || n.contains("hosts")
    {
        "dns".to_string()
    } else {
        "custom".to_string()
    }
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
            privacy_shield_enabled: default_true(),
            strip_tracking_params: default_true(),
            element_picker_enabled: false,
            collapse_empty_ads: default_true(),
            brave_scriptlets_enabled: default_true(),
            query_logging_enabled: default_true(),
            update_channel: default_update_channel(),
            dns_rebinding_protection: default_true(),
            safe_search_enabled: false,
            dns_block_mode: default_dns_block_mode(),
            https_uids: Vec::new(),
            excluded_uids: Vec::new(),
            firewall_rules: Vec::new(),
            gaming_uids: Vec::new(),
            https_skip_domains: Vec::new(),
            sni_spoof_rules: Vec::new(),
            sni_proxy_rules: Vec::new(),
            userscripts: default_userscripts(),
            https_uids_customized: false,
            filter_lists: default_filter_lists(),
            custom_block: Vec::new(),
            custom_allow: Vec::new(),
            cache_size: default_cache_size(),
            proxy: ProxyConfig::default(),
            proxy_profiles: Vec::new(),
            active_proxy_id: String::new(),
            tuning: TuningConfig::default(),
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

/// WebUI API token: 32 random hex chars, persisted in the data dir with 0600 perms.
/// Every /api/* request must present this token (header or ?t= query parameter).
static WEBUI_TOKEN: OnceLock<String> = OnceLock::new();

pub fn webui_token() -> String {
    if let Some(t) = WEBUI_TOKEN.get() {
        return t.clone();
    }
    let path = data_dir().join("webui_token");
    let token = match std::fs::read_to_string(&path) {
        Ok(s) => {
            let t = s.trim().to_string();
            if t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit()) {
                t
            } else {
                regenerate_webui_token(&path)
            }
        }
        Err(_) => regenerate_webui_token(&path),
    };
    let _ = WEBUI_TOKEN.set(token.clone());
    token
}

fn regenerate_webui_token(path: &Path) -> String {
    let t = generate_webui_token();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
    {
        use std::io::Write;
        let _ = writeln!(f, "{}", t);
    }
    t
}

fn generate_webui_token() -> String {
    use std::io::Read;
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{:02x}", b)).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:032x}", nanos)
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
                let norm_mode = normalize_dns_block_mode(&cfg.dns_block_mode);
                let changed_mode = cfg.dns_block_mode != norm_mode;
                cfg.dns_block_mode = norm_mode;
                let changed_lists = cfg.merge_default_lists();
                let changed_scripts = cfg.merge_default_userscripts();
                let changed_dns_timeout = cfg.tuning.migrate_dns_timeout();
                if changed_lists || changed_scripts || changed_mode || changed_dns_timeout {
                    if let Err(e) = cfg.save_to(&path) {
                        eprintln!(
                            "[config] could not persist merged defaults to {}: {}",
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
    /// without duplicating or overwriting existing user entries, and backfill missing categories.
    pub fn merge_default_lists(&mut self) -> bool {
        let mut changed = false;
        // Migrate list URLs that went dead upstream (matched exactly, user lists untouched).
        const MOVED: &[(&str, &str)] = &[
            (
                "https://easylist.to/easylist/easylist-cookie.txt",
                "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
            ),
            // The brave-lists/ copy is an empty stub (24 bytes); the real list is at the repo root.
            (
                "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-unbreak.txt",
                "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-unbreak.txt",
            ),
        ];
        for l in &mut self.filter_lists {
            if let Some((_, new)) = MOVED.iter().find(|(old, _)| l.url == *old) {
                l.url = (*new).to_string();
                changed = true;
            }
        }
        for existing in &mut self.filter_lists {
            if existing.category.trim().is_empty() {
                existing.category = infer_filter_category(&existing.name, &existing.url);
                changed = true;
            }
        }
        for preset in default_filter_lists() {
            let exists = self
                .filter_lists
                .iter()
                .any(|existing| canonical_list_url(&existing.url) == canonical_list_url(&preset.url));
            if !exists {
                self.filter_lists.push(preset);
                changed = true;
            }
        }
        changed
    }

    /// Merge any new built-in UserScript presets (by `id`), migrate away legacy 9-script IDs,
    /// and refresh existing built-in scripts' name/domains/code while preserving user `enabled` toggles.
    pub fn merge_default_userscripts(&mut self) -> bool {
        const LEGACY_IDS: &[&str] = &[
            "yt-shorts-hider",
            "reddit-nag-remover",
            "scroll-unlock",
            "empty-ad-collapser",
            "instagram-web-unlock",
            "x-twitter-clean",
            "tiktok-web-clean",
            "facebook-web-clean",
            "quora-pinterest-unlock",
            "ad-space-cleaner",
            "social-web-clean",
            "youtube-clean",
            "reddit-web-clean",
        ];
        let before_len = self.userscripts.len();
        self.userscripts
            .retain(|u| !LEGACY_IDS.contains(&u.id.as_str()));
        let mut changed = self.userscripts.len() != before_len;

        for preset in default_userscripts() {
            if let Some(existing) = self.userscripts.iter_mut().find(|u| u.id == preset.id) {
                if existing.name != preset.name
                    || existing.domains != preset.domains
                    || existing.code != preset.code
                    || existing.source_url != preset.source_url
                    || existing.source != preset.source
                {
                    existing.name = preset.name;
                    existing.domains = preset.domains;
                    existing.code = preset.code;
                    existing.source_url = preset.source_url;
                    existing.source = preset.source;
                    changed = true;
                }
            } else {
                self.userscripts.push(preset);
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
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.tmp.{}.{}", std::process::id(), seq));
        let write_res = (|| -> io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }

    /// Merge a partial JSON object into this config cleanly.
    pub fn merge_json(&mut self, patch: &serde_json::Value) -> Result<(), String> {
        let mut current = serde_json::to_value(&*self).map_err(|e| e.to_string())?;
        if let (Some(curr_obj), Some(patch_obj)) = (current.as_object_mut(), patch.as_object()) {
            for (k, v) in patch_obj {
                if k == "proxy" || k == "tuning" {
                    if let (Some(curr_sub), Some(patch_sub)) = (
                        curr_obj.get_mut(k).and_then(|x| x.as_object_mut()),
                        v.as_object(),
                    ) {
                        for (pk, pv) in patch_sub {
                            curr_sub.insert(pk.clone(), pv.clone());
                        }
                        continue;
                    }
                }
                curr_obj.insert(k.clone(), v.clone());
            }
        } else {
            return Err("config payload must be a JSON object".to_string());
        }
        let mut updated: Config = serde_json::from_value(current).map_err(|e| e.to_string())?;
        updated.tuning.clamp_bounds();
        if patch.get("tuning").and_then(|t| t.get("dns_timeout_ms")).is_some() {
            updated.tuning.dns_timeout_v2 = true; // an explicit user choice is never migrated
        }
        updated.dns_block_mode = normalize_dns_block_mode(&updated.dns_block_mode);
        updated.update_channel = normalize_update_channel(&updated.update_channel);
        *self = updated;
        Ok(())
    }

    /// Reset DNS, cache, protection toggles, privacy shield, anti-adblock, and tuning
    /// to optimal defaults while optionally preserving saved VPN profiles and filter metadata.
    pub fn reset_to_defaults(&mut self, keep_profiles: bool) {
        let old_lists = self.filter_lists.clone();
        let old_profiles = self.proxy_profiles.clone();
        let old_active_id = self.active_proxy_id.clone();
        let old_proxy = self.proxy.clone();

        let mut fresh = Config::default();
        // Preserve downloaded rule counts & timestamps for matching default lists
        for item in &mut fresh.filter_lists {
            if let Some(prev) = old_lists
                .iter()
                .find(|l| l.url.trim().eq_ignore_ascii_case(item.url.trim()))
            {
                item.last_updated = prev.last_updated;
                item.rule_count = prev.rule_count;
            }
        }
        if keep_profiles {
            fresh.proxy_profiles = old_profiles;
            fresh.active_proxy_id = old_active_id;
            fresh.proxy = old_proxy;
        }
        *self = fresh;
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
pub const DEFAULT_MODULES_UPDATE_PROP_PATH: &str = "/data/adb/modules_update/ihateads/module.prop";

pub fn module_prop_path() -> PathBuf {
    if let Ok(p) = std::env::var("IHATEADS_MODULE_PROP") {
        if !p.trim().is_empty() {
            return PathBuf::from(p);
        }
    }
    PathBuf::from(DEFAULT_MODULE_PROP_PATH)
}

/// Update ONLY the `description=` line of `module.prop` with live daemon status,
/// preserving all other lines verbatim. Also updates `/data/adb/modules_update/ihateads/module.prop`
/// if it exists (KernelSU Manager reads `modules_update` after an in-app update until reboot).
pub fn update_module_prop_status(
    running: bool,
    enabled: bool,
    https_mitm: bool,
    total_rules: usize,
    rss_kb: u64,
) {
    let path = module_prop_path();
    let _ = update_module_prop_status_at(&path, running, enabled, https_mitm, total_rules, rss_kb);
    if std::env::var("IHATEADS_MODULE_PROP")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        let upd_path = Path::new(DEFAULT_MODULES_UPDATE_PROP_PATH);
        if upd_path.is_file() {
            let _ = update_module_prop_status_at(
                upd_path,
                running,
                enabled,
                https_mitm,
                total_rules,
                rss_kb,
            );
        }
    }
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
    let blocked = crate::stats::LIVE_BLOCKED.load(std::sync::atomic::Ordering::Relaxed);
    let fmt_k = |n: u64| -> String {
        if n >= 1_000_000 {
            format!("{:.1}M", (n as f64) / 1_000_000.0)
        } else if n >= 1000 {
            format!("{}k", (n + 500) / 1000)
        } else {
            n.to_string()
        }
    };
    let blocked_part = if blocked > 0 {
        format!("{} blocked • ", fmt_k(blocked))
    } else {
        String::new()
    };
    if !running {
        "description=[🔴 Stopped] Daemon stopped | Ultra-lightweight Rust AdBlocker with WebUI"
            .to_string()
    } else if !enabled {
        format!(
            "description=[⏸️ Paused] Protection paused • {}{}MB RAM | Ultra-lightweight Rust AdBlocker with WebUI",
            blocked_part, rss_mb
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
            "description=[🟢 Running] {} • {}{} rules • {}MB RAM | Ultra-lightweight Rust AdBlocker with WebUI",
            mode, blocked_part, rules_str, rss_mb
        )
    }
}

pub fn read_tuning_status() -> TuningStatus {
    let avail = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let bbr_available = avail.split_whitespace().any(|w| w == "bbr");
    let congestion_control = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string());
    let tcp_fastopen = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_fastopen")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    TuningStatus {
        bbr_available,
        congestion_control,
        tcp_fastopen,
    }
}

/// Apply safe kernel TCP/network sysctl tuning when running as root (`uid 0`).
/// Silently skips unsupported sysctls without failing.
pub fn apply_network_tuning(t: &TuningConfig) -> TuningStatus {
    if unsafe { libc::geteuid() } != 0 {
        return read_tuning_status();
    }
    let avail = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let bbr_available = avail.split_whitespace().any(|w| w == "bbr");

    // Leave stock pfifo_fast (if previously set to fq_codel, restore pfifo_fast so
    // Qualcomm 5G HARQ jitter doesn't drop forwarded hotspot packets).
    if std::fs::read_to_string("/proc/sys/net/core/default_qdisc")
        .map(|s| s.trim() == "fq_codel")
        .unwrap_or(false)
    {
        let _ = std::fs::write("/proc/sys/net/core/default_qdisc", "pfifo_fast");
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for ent in entries.flatten() {
                if let Some(dev) = ent.file_name().to_str() {
                    if dev.starts_with("rmnet_data") {
                        let _ = std::process::Command::new("tc")
                            .args(["qdisc", "replace", "dev", dev, "root", "pfifo_fast"])
                            .output();
                    }
                }
            }
        }
    }

    if t.tcp_bbr && bbr_available {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_congestion_control", "bbr");
    } else {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_congestion_control", "cubic");
    }

    let _ = std::fs::write(
        "/proc/sys/net/ipv4/tcp_fastopen",
        if t.tcp_fastopen { "1" } else { "0" },
    );

    // Always keep tcp_low_latency=0, tcp_mtu_probing=0, and tcp_slow_start_after_idle=1
    // for Qualcomm 5G hotspot + CGNAT stability, leaving native rmem/wmem untouched.
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_low_latency", "0");
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_mtu_probing", "0");
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "1");

    if t.tcp_low_latency {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_timestamps", "1");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_sack", "1");
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_window_scaling", "1");
        let _ = std::fs::write("/proc/sys/net/core/netdev_max_backlog", "4096");
    }

    read_tuning_status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_brave_catalog_presets_added_without_touching_user_toggles() {
        // An existing install that has uBO Filters (other mirror) turned off and nothing from
        // Brave's catalog yet.
        let mut cfg = Config {
            filter_lists: vec![FilterList {
                name: "uBlock Origin Filters".to_string(),
                url: "https://ublockorigin.github.io/uAssets/filters/filters.txt".to_string(),
                enabled: false,
                category: "cosmetic".to_string(),
                last_updated: 1,
                rule_count: 5,
            }],
            ..Config::default()
        };
        assert!(cfg.merge_default_lists());
        // The user's own toggle stays, and the same list is not added again under Brave's mirror.
        let ubo: Vec<&FilterList> = cfg
            .filter_lists
            .iter()
            .filter(|l| canonical_list_url(&l.url).ends_with("/uassets/master/filters/filters.txt"))
            .collect();
        assert_eq!(ubo.len(), 1);
        assert!(!ubo[0].enabled);
        // Every Brave catalog entry is its own list, with Brave's default state.
        for (name, url, enabled, _) in BRAVE_CATALOG_LISTS {
            let l = cfg.filter_lists.iter().find(|l| l.url == *url).expect(name);
            assert_eq!(l.enabled, *enabled, "{}", name);
            assert_eq!(l.name, *name);
            assert_eq!(l.category, "brave");
        }
        // Names stay unique (each list has its own file on disk).
        let mut names: Vec<String> = cfg.filter_lists.iter().map(|l| l.name.to_ascii_lowercase()).collect();
        names.sort();
        let n = names.len();
        names.dedup();
        assert_eq!(n, names.len());
        // Brave's permission mask: uBO lists may use trusted scriptlets, regional lists not.
        assert_eq!(brave_list_permission("https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt"), 1);
        assert_eq!(brave_list_permission("https://easylist-downloads.adblockplus.org/easylistgermany.txt"), 0);
        assert_eq!(brave_list_permission("https://example.com/custom.txt"), 0);
        // Fresh installs: the scriptlet engine is on by default.
        assert!(Config::default().brave_scriptlets_enabled);
    }

    #[test]
    fn test_merge_default_lists_preserves_user_entries_without_duplicates() {
        let mut cfg = Config {
            filter_lists: vec![
                FilterList {
                    name: "My Custom AdGuard DNS".to_string(),
                    url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
                        .to_string(),
                    enabled: false, // user explicitly disabled
                    category: String::new(),
                    last_updated: 12345,
                    rule_count: 999,
                },
                FilterList {
                    name: "Custom List".to_string(),
                    url: "https://example.com/custom.txt".to_string(),
                    enabled: true,
                    category: String::new(),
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
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("annoyances-cookies.txt") && l.enabled));
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("annoyances-others.txt") && !l.enabled));
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("brave-cookie-specific.txt") && l.enabled));
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("brave-unbreak.txt") && l.enabled));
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

    #[test]
    fn test_tuning_defaults_clamping_and_reset() {
        let mut cfg = Config::default();
        assert_eq!(cfg.tuning.wg_mtu, 1420);
        assert!(cfg.tuning.tcp_bbr);
        assert!(cfg.tuning.tcp_fastopen);
        assert!(cfg.tuning.tcp_low_latency);
        assert!(cfg.tuning.block_ipv6_on_v4_vpn);
        assert_eq!(cfg.tuning.dns_timeout_ms, 5000);
        assert!(cfg.tuning.dns_timeout_v2);

        // Old configs still on the v1.0.98 default (2500) move to 5000 once; others are kept.
        let mut old: TuningConfig =
            serde_json::from_value(serde_json::json!({ "dns_timeout_ms": 2500 })).unwrap();
        assert!(old.migrate_dns_timeout());
        assert_eq!(old.dns_timeout_ms, 5000);
        assert!(!old.migrate_dns_timeout());
        let mut custom: TuningConfig =
            serde_json::from_value(serde_json::json!({ "dns_timeout_ms": 3000 })).unwrap();
        assert!(custom.migrate_dns_timeout());
        assert_eq!(custom.dns_timeout_ms, 3000);
        let mut chosen = Config::default();
        chosen.tuning.dns_timeout_v2 = false;
        chosen
            .merge_json(&serde_json::json!({ "tuning": { "dns_timeout_ms": 2500 } }))
            .unwrap();
        assert!(!chosen.tuning.migrate_dns_timeout());
        assert_eq!(chosen.tuning.dns_timeout_ms, 2500);

        // Out-of-range values clamp cleanly on merge
        let patch = serde_json::json!({
            "tuning": { "wg_mtu": 900, "dns_timeout_ms": 99999, "tcp_bbr": false }
        });
        cfg.merge_json(&patch).unwrap();
        assert_eq!(cfg.tuning.wg_mtu, 1280);
        assert_eq!(cfg.tuning.dns_timeout_ms, 8000);
        assert!(!cfg.tuning.tcp_bbr);
        assert!(cfg.tuning.tcp_fastopen); // untouched by partial merge

        // Reset preserves saved VPN profiles when keep_profiles=true
        cfg.proxy_profiles.push(ProxyProfile {
            id: "us1".to_string(),
            name: "US NordVPN".to_string(),
            ..ProxyProfile::default()
        });
        cfg.active_proxy_id = "us1".to_string();
        cfg.cache_size = 1024;
        cfg.reset_to_defaults(true);
        assert_eq!(cfg.tuning.wg_mtu, 1420);
        assert!(cfg.tuning.tcp_bbr);
        assert_eq!(cfg.cache_size, 4096);
        assert_eq!(cfg.proxy_profiles.len(), 1);
        assert_eq!(cfg.active_proxy_id, "us1");

        cfg.reset_to_defaults(false);
        assert!(cfg.proxy_profiles.is_empty());
        assert!(cfg.strip_tracking_params);
        assert!(cfg.dns_rebinding_protection);
        assert!(!cfg.safe_search_enabled);
        assert_eq!(cfg.userscripts.len(), default_userscripts().len());
    }

    #[test]
    fn test_v1_0_37_firewall_userscripts_and_proxy_modes() {
        let mut cfg = Config {
            userscripts: vec![
                UserScript {
                    id: "yt-shorts-hider".to_string(),
                    name: "YT".to_string(),
                    enabled: true,
                    domains: vec!["youtube.com".to_string()],
                    code: "/* legacy */".to_string(),
                    ..Default::default()
                },
                UserScript {
                    id: "my-custom-script".to_string(),
                    name: "Custom".to_string(),
                    enabled: true,
                    domains: vec!["example.com".to_string()],
                    code: "console.log(1);".to_string(),
                    ..Default::default()
                },
            ],
            ..Config::default()
        };
        assert!(cfg.merge_default_userscripts());
        assert!(!cfg.merge_default_userscripts());
        assert_eq!(cfg.userscripts.len(), default_userscripts().len() + 1);
        assert!(cfg.userscripts.iter().any(|u| u.id == "my-custom-script"));
        assert!(!cfg.userscripts.iter().any(|u| u.id == "yt-shorts-hider"));
        assert!(!cfg.userscripts.iter().any(|u| u.id == "youtube-clean"));
        assert!(!cfg.userscripts.iter().any(|u| u.id == "ad-space-cleaner"));
        assert!(!cfg.userscripts.iter().any(|u| u.id == "social-web-clean"));
        assert!(!cfg.userscripts.iter().any(|u| u.id == "reddit-web-clean"));
        assert!(!cfg.userscripts.iter().find(|u| u.id == "adguard-extra").unwrap().enabled);
        assert!(cfg.userscripts.iter().find(|u| u.id == "adguard-popup-blocker").unwrap().enabled);
        assert!(!cfg.userscripts.iter().find(|u| u.id == "adguard-disable-amp").unwrap().enabled);
        assert!(Config::default().anti_adblock_enabled);
        assert!(Config::default().collapse_empty_ads);

        let patch = serde_json::json!({
            "firewall_rules": [{ "uid": 10189, "block_wifi": true, "block_mobile": false }],
            "gaming_uids": [10555],
            "proxy": { "kill_switch": true, "vpn_mode": "include", "vpn_include_uids": [10189] }
        });
        cfg.merge_json(&patch).unwrap();
        assert_eq!(cfg.firewall_rules.len(), 1);
        assert!(cfg.firewall_rules[0].block_wifi);
        assert!(!cfg.firewall_rules[0].block_mobile);
        assert_eq!(cfg.gaming_uids, vec![10555]);
        assert!(cfg.proxy.kill_switch);
        assert_eq!(cfg.proxy.vpn_mode, "include");
        assert_eq!(cfg.proxy.vpn_include_uids, vec![10189]);

        assert_eq!(cfg.dns_block_mode, "null_ip");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "NXDOMAIN" })).unwrap();
        assert_eq!(cfg.dns_block_mode, "nxdomain");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "invalid" })).unwrap();
        assert_eq!(cfg.dns_block_mode, "null_ip");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "nodata" })).unwrap();
        assert_eq!(cfg.dns_block_mode, "nodata");
        cfg.reset_to_defaults(true);
        assert_eq!(cfg.dns_block_mode, "null_ip");
    }

    #[test]
    fn test_webui_token_is_stable_and_valid() {
        let t1 = webui_token();
        let t2 = webui_token();
        assert_eq!(t1, t2);
        assert_eq!(t1.len(), 32);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
    }
}

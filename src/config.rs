use serde::{Deserialize, Serialize};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

pub const DEFAULT_DATA_DIR: &str = "/data/adb/ihateads";
pub const DEFAULT_CONFIG_PATH: &str = "/data/adb/ihateads/config.json";

pub type SharedConfig = Arc<ConfigLock>;

/// The live config behind a lock, with a revision that moves on every write, so readers can
/// keep a derived copy (the DNS hot path) and rebuild it only after a change.
pub struct ConfigLock {
    inner: RwLock<Config>,
    revision: std::sync::atomic::AtomicU64,
}

/// Write access to the config. The revision moves when the guard is dropped, while the lock is
/// still held, so a reader that sees the new revision reads the new config.
pub struct ConfigWriteGuard<'a> {
    guard: tokio::sync::RwLockWriteGuard<'a, Config>,
    revision: &'a std::sync::atomic::AtomicU64,
}

impl std::ops::Deref for ConfigWriteGuard<'_> {
    type Target = Config;
    fn deref(&self) -> &Config {
        &self.guard
    }
}

impl std::ops::DerefMut for ConfigWriteGuard<'_> {
    fn deref_mut(&mut self) -> &mut Config {
        &mut self.guard
    }
}

impl Drop for ConfigWriteGuard<'_> {
    fn drop(&mut self) {
        self.revision
            .fetch_add(1, std::sync::atomic::Ordering::Release);
    }
}

impl ConfigLock {
    pub fn new(cfg: Config) -> Self {
        Self {
            inner: RwLock::new(cfg),
            revision: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// Changes with every write (also one that changed nothing).
    pub fn revision(&self) -> u64 {
        self.revision.load(std::sync::atomic::Ordering::Acquire)
    }

    pub async fn read(&self) -> tokio::sync::RwLockReadGuard<'_, Config> {
        self.inner.read().await
    }

    pub fn try_read(
        &self,
    ) -> Result<tokio::sync::RwLockReadGuard<'_, Config>, tokio::sync::TryLockError> {
        self.inner.try_read()
    }

    pub async fn write(&self) -> ConfigWriteGuard<'_> {
        ConfigWriteGuard {
            guard: self.inner.write().await,
            revision: &self.revision,
        }
    }

    /// For non-async callers only (panics inside the runtime, like the tokio lock).
    pub fn blocking_read(&self) -> tokio::sync::RwLockReadGuard<'_, Config> {
        self.inner.blocking_read()
    }

    /// For non-async callers only (panics inside the runtime, like the tokio lock).
    #[allow(dead_code)]
    pub fn blocking_write(&self) -> ConfigWriteGuard<'_> {
        ConfigWriteGuard {
            guard: self.inner.blocking_write(),
            revision: &self.revision,
        }
    }
}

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
    /// Exclude mode only: apps kept out of the WireGuard tunnel while IHateAds keeps filtering
    /// them (unlike `excluded_uids`, the Bypass list, which also skips all filtering).
    #[serde(default)]
    pub vpn_exclude_uids: Vec<u32>,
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
            vpn_exclude_uids: Vec::new(),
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
        }
    }
}

impl TuningConfig {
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
    2500
}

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
    /// Package that owned `uid` when the rule was made. A rule whose package is gone is
    /// dropped, so an app that later gets the same uid never inherits it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pkg: String,
    #[serde(default)]
    pub block_wifi: bool,
    #[serde(default)]
    pub block_mobile: bool,
    /// Block mobile data only while the phone is roaming.
    #[serde(default, skip_serializing_if = "is_false")]
    pub block_roaming: bool,
    /// Block the local network (router, printers, other devices); DNS keeps working.
    #[serde(default, skip_serializing_if = "is_false")]
    pub block_lan: bool,
    /// Days the blocks apply (bit 0 = Monday … bit 6 = Sunday); 0 = every day, all day.
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub sched_days: u8,
    /// Window on those days in minutes after midnight (`start == end` = the whole day;
    /// `end < start` runs past midnight).
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub sched_start: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub sched_end: u16,
}

impl FirewallRule {
    /// True when the rule blocks anything at all.
    pub fn blocks_any(&self) -> bool {
        self.block_wifi || self.block_mobile || self.block_roaming || self.block_lan
    }

    /// Clamps the schedule to valid values.
    pub fn sanitize(&mut self) {
        self.sched_days &= 0x7f;
        self.sched_start = self.sched_start.min(1439);
        self.sched_end = self.sched_end.min(1439);
    }
}

impl Config {
    /// Drops uid-keyed per-app settings of uninstalled apps (`app_ids` = uid % 100000), so an app that
    /// gets a recycled uid starts clean. Lists where an empty list means "all apps" are kept.
    /// Returns true when something changed.
    pub fn forget_app_ids(&mut self, app_ids: &std::collections::BTreeSet<u32>) -> bool {
        if app_ids.is_empty() {
            return false;
        }
        let gone = |u: &u32| *u >= 10_000 && app_ids.contains(&(*u % 100_000));
        let mut changed = false;
        for list in [
            &mut self.https_uids,
            &mut self.excluded_uids,
            &mut self.dns_direct_uids,
            &mut self.quic_allowed_uids,
            &mut self.gaming_uids,
            &mut self.focus_mode.uids,
            &mut self.proxy.vpn_exclude_uids,
        ] {
            let n = list.len();
            list.retain(|u| !gone(u));
            changed |= list.len() != n;
        }
        let n = self.app_rules.len();
        self.app_rules.retain(|r| !gone(&r.uid));
        changed |= self.app_rules.len() != n;
        changed
    }
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}
fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

/// Focus mode (v1.0.147): its apps lose Wi-Fi and mobile data inside the schedule, or until
/// `until` ("Focus now"). Applied by `iptables.sh` (`json_get_firewall_rules`) with the
/// per-app firewall; the 30 s sync turns it on and off.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FocusMode {
    #[serde(default)]
    pub uids: Vec<u32>,
    /// Days (bit 0 = Monday … bit 6 = Sunday); 0 = no schedule.
    #[serde(default)]
    pub sched_days: u8,
    /// Window in minutes after midnight (`end < start` runs past midnight, equal = all day).
    #[serde(default)]
    pub sched_start: u16,
    #[serde(default)]
    pub sched_end: u16,
    /// "Focus now": on until this Unix time in seconds (0 = off).
    #[serde(default)]
    pub until: u64,
}

impl FocusMode {
    /// Clamps the schedule, keeps app uids only (>= 10000), no duplicates, at most 500 apps.
    pub fn sanitize(&mut self) {
        self.sched_days &= 0x7f;
        self.sched_start = self.sched_start.min(1439);
        self.sched_end = self.sched_end.min(1439);
        let mut seen = std::collections::HashSet::new();
        self.uids.retain(|u| *u >= 10_000 && seen.insert(*u));
        self.uids.truncate(500);
        // "Focus now" never lasts more than a day.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if now > 0 && self.until > now + 86_400 {
            self.until = now + 86_400;
        }
    }
}

/// Per-app DNS rule (issue #15, AdGuard-style "only for this app"): `action` is "block" or
/// "allow" for `domain` and its subdomains, applied only when the lookup is attributed to `uid`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRule {
    pub uid: u32,
    pub domain: String,
    pub action: String,
}

impl AppRule {
    pub fn is_block(&self) -> bool {
        self.action.eq_ignore_ascii_case("block")
    }
    /// `qname` is the rule's domain or one of its subdomains.
    pub fn matches(&self, qname: &str) -> bool {
        domain_matches(&self.domain, qname)
    }
}

/// `qname` equals `domain` or is a subdomain of it (case-insensitive, trailing dots ignored).
pub fn domain_matches(domain: &str, qname: &str) -> bool {
    let d = domain.trim().trim_end_matches('.');
    let q = qname.trim_end_matches('.');
    if d.is_empty() || q.len() < d.len() {
        return false;
    }
    // Compare bytes: a non-ASCII qname (DNS label bytes >= 0x80 decode to 2-byte chars) must
    // never be sliced inside a character.
    let (qb, db) = (q.as_bytes(), d.as_bytes());
    let cut = qb.len() - db.len();
    qb[cut..].eq_ignore_ascii_case(db) && (cut == 0 || qb[cut - 1] == b'.')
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
    /// Also run on the mobile host of a site the script names (`m.` / `mobile.` are
    /// matched as `www.` and the bare domain). Off by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub mobile_hosts: bool,
    /// Load the sites the script names as the desktop site (desktop browser
    /// User-Agent for that site). Off by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub desktop_mode: bool,
    /// Sites (host and its subdomains) where the user switched this script off.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled_sites: Vec<String>,
    /// "Allow HTML on strict sites": on Trusted Types pages, a pass-through `default` policy is
    /// created right before this script runs (only when the site has none), so scripts that set
    /// `innerHTML` work. Off by default: it relaxes that page's own Trusted Types protection.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_html: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Built-in userscripts. None since v1.0.131: what they did (popup and ad re-insertion
/// blocking, AMP pages) is the web filters' job now. Scripts the user adds are kept as before.
pub fn default_userscripts() -> Vec<UserScript> {
    Vec::new()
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
    /// Issue #17: install the IHateAds Root CA into the system trust store (system /
    /// Conscrypt APEX tmpfs overlays + user store) and relax Certificate Transparency.
    /// Default on (existing behaviour). Off = DNS-only: the module scripts skip every CA
    /// injection, tmpfs mount and CT change, remove what IHateAds injected earlier, and
    /// HTTPS MITM is ineffective (`https_mitm_effective()`), while `https_mitm_enabled`
    /// keeps the user's choice for when trust is turned back on.
    /// Shell scripts read it from config.json; `<data_dir>/disable_ca` forces it off.
    #[serde(default = "default_true")]
    pub system_ca_trust: bool,
    /// v1.0.127: also put every CA certificate the user installed in Android Settings
    /// (`/data/misc/user/<id>/cacerts-added`) into the system trust store, next to the
    /// IHateAds CA. Default off, also for configs written before it existed. cacert.sh reads
    /// it from config.json; the user stores themselves are never changed.
    #[serde(default)]
    pub trust_user_certs: bool,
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
    /// Answer cookie / consent banners with "Reject all" (injected `cookie-reject` scriptlet).
    #[serde(default = "default_true")]
    pub cookie_auto_reject: bool,
    /// Browsers get a local warning page instead of a connection error for hosts on a
    /// security (scam / phishing) list (`src/scam.rs`). Needs HTTPS filtering.
    #[serde(default = "default_true")]
    pub scam_warning_page: bool,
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
    /// Opt-in (review module #6b): answer NXDOMAIN for well-known public DoH/DoT resolver
    /// hostnames so apps with built-in encrypted DNS fall back to the system resolver.
    /// Default off: with Android Private DNS set to one of these hosts in strict mode it would
    /// break DNS, so the WebUI warns about that.
    #[serde(default)]
    pub block_doh_bypass: bool,
    /// Opt-in "Filter DNS inside other VPNs" (issue #34). By default DNS that leaves through
    /// another VPN's tunnel (tun / ppp / ipsec interfaces) goes to that VPN's own DNS server
    /// untouched. When on, `iptables.sh` leaves out those VPN exceptions in its DNS rules, so
    /// these lookups are filtered too. Default off: nothing changes for existing setups.
    #[serde(default)]
    pub filter_vpn_dns: bool,
    /// Opt-in (review DNS #3): with DoH/DoT upstream, never fall back to plaintext UDP/53.
    /// A failed encrypted lookup returns SERVFAIL. Default off: a blocked DoH/DoT path would
    /// otherwise mean no DNS at all.
    #[serde(default)]
    pub strict_encrypted_dns: bool,
    /// Opt-in "Block ads in apps that skip DNS" (default off). New TCP 443 / 80 connections of
    /// apps that are not HTTPS-filtered (not in `https_uids`, not on the Bypass, Gaming or
    /// DNS-direct lists, no per-app firewall rule) are redirected to a local listener on
    /// `sni_block_port` that reads only the TLS server name (SNI) or the HTTP Host header.
    /// A name the DNS rules block (same lists, allowlist and per-app rules) gets an immediate
    /// TCP reset; every other connection is passed through unchanged (`src/sniblock.rs`).
    /// QUIC (UDP 443) of those apps is rejected so they fall back to TCP.
    #[serde(default)]
    pub sni_block: bool,
    /// Loopback port of the SNI check listener (`iptables.sh` reads it from config.json).
    #[serde(default = "default_sni_block_port")]
    pub sni_block_port: u16,
    /// DNS blocking response mode: "null_ip" | "nxdomain" | "refused" | "nodata"
    #[serde(default = "default_dns_block_mode")]
    pub dns_block_mode: String,
    #[serde(default)]
    pub https_uids: Vec<u32>,
    /// App UIDs on the Bypass list: no ad filtering (DNS answers unfiltered, no HTTPS MITM,
    /// no QUIC/DoT reject) and outside the WireGuard VPN. Their DNS still resolves through
    /// IHateAds's fast upstream (issue #19); see `dns_direct_uids` to skip the resolver too.
    #[serde(default)]
    pub excluded_uids: Vec<u32>,
    /// App UIDs whose own port-53 DNS is never redirected to IHateAds and goes straight to the
    /// network's DNS server (issue #19). Lookups Android sends through netd still reach
    /// IHateAds, where these apps are answered unfiltered.
    #[serde(default)]
    pub dns_direct_uids: Vec<u32>,
    /// Per-app Wi-Fi / Mobile firewall rules.
    #[serde(default)]
    pub firewall_rules: Vec<FirewallRule>,
    /// Focus mode: cut chosen apps off on a schedule or for a while (`FocusMode`).
    #[serde(default)]
    pub focus_mode: FocusMode,
    /// Newly installed apps get a firewall rule blocking Wi-Fi and/or mobile data.
    #[serde(default)]
    pub fw_new_apps_wifi: bool,
    #[serde(default)]
    pub fw_new_apps_mobile: bool,
    // ---- Advanced settings: performance limits (v1.0.157, see tuning.rs) ----
    #[serde(default = "default_html_buffer_mb")]
    pub html_buffer_mb: u32,
    #[serde(default = "default_us_parallel_requests")]
    pub us_parallel_requests: u32,
    #[serde(default = "default_max_filtered_conns")]
    pub max_filtered_conns: u32,
    /// Failed health checks (30 s apart) before the watchdog turns filtering off.
    #[serde(default = "default_watchdog_checks")]
    pub watchdog_checks: u32,
    // ---- Advanced settings (v1.0.142) ----
    /// How long apps keep a blocked answer, in seconds (0..=86400).
    #[serde(default = "default_blocked_ttl")]
    pub blocked_ttl: u32,
    /// Address returned for blocked A / AAAA lookups in "null IP" mode; empty = 0.0.0.0 / ::.
    #[serde(default)]
    pub block_ip4: String,
    #[serde(default)]
    pub block_ip6: String,
    /// Plain DNS servers (IP or IP:port, comma separated) that look up the encrypted DNS
    /// server's own name; empty = automatic.
    #[serde(default)]
    pub bootstrap_dns: String,
    /// Names (and their subdomains) answered by the DNS server of the network in use, not
    /// the chosen upstream: intranet, router, captive portals.
    #[serde(default)]
    pub fallback_domains: Vec<String>,
    /// Local names (.lan, .home, .internal, .home.arpa, single-label) go to the network's DNS.
    #[serde(default = "default_true")]
    pub local_names_to_network: bool,
    /// Remove the Encrypted Client Hello key from HTTPS DNS records, so browsers send the
    /// site name in the clear where the HTTPS filter and the SNI check can see it.
    #[serde(default)]
    pub block_ech: bool,
    /// Test a new upstream DNS server in the WebUI before it is saved.
    #[serde(default = "default_true")]
    pub validate_upstream: bool,
    /// Extra TCP ports filtered like 443 / 80 for HTTPS-filtered apps (e.g. 8080, 8443).
    #[serde(default)]
    pub https_extra_ports: Vec<u16>,
    /// IPv4 / IPv6 ranges (CIDR) the HTTPS filter, SNI check and QUIC block never touch.
    #[serde(default)]
    pub never_filter_ranges: Vec<String>,
    /// Apps whose QUIC (UDP 443) is never blocked.
    #[serde(default)]
    pub quic_allowed_uids: Vec<u32>,
    /// Trusted Wi-Fi: saved networks and what pauses while the phone is on one of them.
    #[serde(default)]
    pub trusted_wifi: TrustedWifi,
    /// Per-app DNS allow/block rules (issue #15).
    #[serde(default)]
    pub app_rules: Vec<AppRule>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub dns_rewrites: std::collections::BTreeMap<String, std::net::IpAddr>,
    /// Days of statistics to keep (issue #15); 0 = keep until reset.
    #[serde(default)]
    pub stats_retention_days: u32,
    /// Issue #28: minutes the WebUI port stays open after the last request, one of
    /// `WEBUI_IDLE_CHOICES`; 0 = always open. Default 15.
    #[serde(default = "default_webui_idle_minutes")]
    pub webui_idle_minutes: u32,
    /// Issue #26: automatic filter-list updates every N hours, one of
    /// `LIST_UPDATE_INTERVALS` (0 = off, manual only). Default 24 (the old fixed behaviour).
    #[serde(default = "default_list_update_interval_hours")]
    pub list_update_interval_hours: u32,
    /// Issue #26: preferred local time of day for automatic updates, "HH:MM", or "" for any time.
    #[serde(default)]
    pub list_update_time: String,
    /// Issue #26: hold automatic updates while the default network is mobile data.
    #[serde(default)]
    pub list_update_wifi_only: bool,
    /// How many filter lists are downloaded at the same time, 1..=10 (default 3).
    #[serde(default = "default_list_download_concurrency")]
    pub list_download_concurrency: u32,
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
    /// Preset filter-list URLs this config has already been offered. A preset missing from
    /// `filter_lists` but listed here was removed by the user and is not re-added.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_preset_lists: Vec<String>,
    /// Same for preset userscript ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_preset_scripts: Vec<String>,
    /// The one-time move to the web filter lists (v1.0.131) has run on this config.
    #[serde(default)]
    pub web_filters_migrated: bool,
    /// Settings this version does not know (written by a newer version), kept as they are so
    /// a downgrade or a channel switch does not drop them on the next save.
    #[serde(flatten, default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

fn default_update_channel() -> String {
    "stable".to_string()
}

/// Allowed WebUI auto-close times in minutes (issue #28); 0 = always open.
pub const WEBUI_IDLE_CHOICES: &[u32] = &[5, 15, 30, 60, 0];
pub const DEFAULT_WEBUI_IDLE_MINUTES: u32 = 15;

fn default_webui_idle_minutes() -> u32 {
    DEFAULT_WEBUI_IDLE_MINUTES
}

/// Allowed automatic filter-list update intervals in hours (issue #26); 0 = off.
pub const LIST_UPDATE_INTERVALS: &[u32] = &[0, 6, 12, 24, 72, 168];
pub const DEFAULT_LIST_UPDATE_INTERVAL_HOURS: u32 = 24;

fn default_list_update_interval_hours() -> u32 {
    DEFAULT_LIST_UPDATE_INTERVAL_HOURS
}

/// Filter lists downloaded at the same time: default and allowed range (memory bound).
pub const DEFAULT_LIST_DOWNLOAD_CONCURRENCY: u32 = 3;
pub const MAX_LIST_DOWNLOAD_CONCURRENCY: u32 = 10;

fn default_list_download_concurrency() -> u32 {
    DEFAULT_LIST_DOWNLOAD_CONCURRENCY
}

/// Any number becomes a valid download concurrency (1..=10).
pub fn clamp_list_download_concurrency(n: u64) -> u32 {
    n.clamp(1, MAX_LIST_DOWNLOAD_CONCURRENCY as u64) as u32
}

/// An allowed interval stays, anything else becomes the default (24 h).
pub fn normalize_list_update_interval(hours: u32) -> u32 {
    if LIST_UPDATE_INTERVALS.contains(&hours) {
        hours
    } else {
        DEFAULT_LIST_UPDATE_INTERVAL_HOURS
    }
}

/// Parse a preferred update time: `Some(None)` for "" (any time), `Some(Some(minutes after
/// midnight))` for a valid "H:MM" / "HH:MM", `None` when invalid.
pub fn parse_list_update_time(raw: &str) -> Option<Option<u32>> {
    let v = raw.trim();
    if v.is_empty() {
        return Some(None);
    }
    let (h, m) = v.split_once(':')?;
    if h.is_empty() || h.len() > 2 || m.len() != 2 {
        return None;
    }
    if !h.bytes().all(|b| b.is_ascii_digit()) || !m.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    if h > 23 || m > 59 {
        return None;
    }
    Some(Some(h * 60 + m))
}

/// Canonical "HH:MM", or "" for any time / an invalid value.
pub fn normalize_list_update_time(raw: &str) -> String {
    match parse_list_update_time(raw).flatten() {
        Some(min) => format!("{:02}:{:02}", min / 60, min % 60),
        None => String::new(),
    }
}

/// Normalise the update channel to one of the supported values.
pub fn normalize_update_channel(v: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "canary" | "dev" | "developer" | "beta" => "canary".to_string(),
        _ => "stable".to_string(),
    }
}

fn default_blocked_ttl() -> u32 {
    60
}

fn default_html_buffer_mb() -> u32 {
    crate::tuning::HTML_MB_DEFAULT
}
fn default_us_parallel_requests() -> u32 {
    crate::tuning::US_PARALLEL_DEFAULT
}
fn default_max_filtered_conns() -> u32 {
    crate::tuning::FILTER_CONNS_DEFAULT
}
fn default_watchdog_checks() -> u32 {
    crate::tuning::WATCHDOG_CHECKS_DEFAULT
}

/// Ports the HTTPS filter already covers or that must never be redirected.
const RESERVED_EXTRA_PORTS: &[u16] = &[53, 80, 443, 853];

/// `a.b.c.d/n` or `x::y/n` (prefix optional). Returns the normalized text.
pub fn normalize_cidr(raw: &str) -> Option<String> {
    let t = raw.trim();
    let (ip, pfx) = match t.split_once('/') {
        Some((a, b)) => (a.trim(), Some(b.trim())),
        None => (t, None),
    };
    let addr: std::net::IpAddr = ip.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let n: u32 = match pfx {
        Some(p) => p.parse().ok().filter(|n| *n <= max)?,
        None => max,
    };
    Some(format!("{}/{}", addr, n))
}

/// Comma / space separated plain DNS servers: each an IP or IP:port ([v6]:port).
pub fn parse_dns_server_list(raw: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for part in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|p| !p.is_empty())
    {
        if part.parse::<std::net::IpAddr>().is_ok() || part.parse::<std::net::SocketAddr>().is_ok()
        {
            out.push(part.to_string());
        } else {
            return None;
        }
    }
    Some(out)
}

/// Lowercase domain without leading "*." / "." / trailing dot; None when it is not a name.
pub fn normalize_domain_entry(raw: &str) -> Option<String> {
    let d = raw
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if d.is_empty()
        || d.len() > 253
        || !d
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return None;
    }
    Some(d)
}

/// Trusted Wi-Fi settings. By default DNS blocking and HTTPS filtering pause on a saved
/// network; the firewall and the VPN keep running unless the user turns those on too.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TrustedWifi {
    #[serde(default)]
    pub ssids: Vec<String>,
    #[serde(default = "default_true")]
    pub pause_dns: bool,
    #[serde(default = "default_true")]
    pub pause_https: bool,
    #[serde(default)]
    pub pause_firewall: bool,
    #[serde(default)]
    pub pause_vpn: bool,
    /// Pause only on the access points saved for a network, not on any network with that name.
    #[serde(default)]
    pub bind_bssid: bool,
    /// Saved access points (lower-case BSSIDs) per network name, used when `bind_bssid` is on.
    #[serde(default)]
    pub bssids: std::collections::BTreeMap<String, Vec<String>>,
}

impl Default for TrustedWifi {
    fn default() -> Self {
        Self {
            ssids: Vec::new(),
            pause_dns: true,
            pause_https: true,
            pause_firewall: false,
            pause_vpn: false,
            bind_bssid: false,
            bssids: std::collections::BTreeMap::new(),
        }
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
fn default_sni_block_port() -> u16 {
    15356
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

pub fn default_filter_lists() -> Vec<FilterList> {
    let mk = |name: &str, url: &str, enabled: bool, category: &str| FilterList {
        name: name.to_string(),
        url: url.to_string(),
        enabled,
        category: category.to_string(),
        last_updated: 0,
        rule_count: 0,
    };
    vec![
        // DNS filtering
        mk(
            "AdGuard DNS Filter",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            true,
            "dns",
        ),
        mk(
            "HaGeZi Multi Normal",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt",
            false,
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
            true,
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
            true,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: Huawei / Honor",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.huawei.txt",
            false,
            "privacy",
        ),
        mk(
            "HaGeZi Native Tracker: vivo / iQOO",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.vivo.txt",
            false,
            "privacy",
        ),
        // Web filters (HTTPS filtering engine, `src/webfilter.rs`): network rules, cosmetic
        // filters and scriptlets for the pages HTTPS filtering rewrites. Never used for DNS.
        mk(
            "uBO Filters",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters 2020",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2020.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters 2021",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2021.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters 2022",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2022.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters 2023",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2023.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters 2024",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2024.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters 2025",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2025.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters 2026",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2026.txt",
            true,
            "web",
        ),
        mk(
            "uBO Filters – General",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-general.txt",
            true,
            "web",
        ),
        mk(
            "uBO Badware Risks",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
            true,
            "web",
        ),
        mk(
            "uBO Resource Abuse",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/resource-abuse.txt",
            false,
            "web",
        ),
        mk(
            "uBO Unbreak",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/unbreak.txt",
            false,
            "web",
        ),
        mk(
            "uBO Quick Fixes",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/quick-fixes.txt",
            false,
            "web",
        ),
        mk(
            "uBO Link Shorteners",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/ubo-link-shorteners.txt",
            false,
            "web",
        ),
        mk(
            "uBO Privacy",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt",
            true,
            "web",
        ),
        mk(
            "uBO Annoyances – Cookies",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-cookies.txt",
            true,
            "web",
        ),
        mk(
            "uBO Annoyances – Popups/Overlays",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-others.txt",
            true,
            "web",
        ),
        mk(
            "EasyList",
            "https://easylist.to/easylist/easylist.txt",
            false,
            "web",
        ),
        mk(
            "EasyPrivacy",
            "https://easylist.to/easylist/easyprivacy.txt",
            false,
            "web",
        ),
        mk(
            "Fanboy Cookie Monster",
            "https://secure.fanboy.co.nz/fanboy-cookiemonster_ubo.txt",
            true,
            "web",
        ),
        mk(
            "Fanboy Mobile Notifications",
            "https://secure.fanboy.co.nz/fanboy-mobile-notifications.txt",
            false,
            "web",
        ),
        mk(
            "Fanboy Annoyances",
            "https://secure.fanboy.co.nz/fanboy-annoyance_ubo.txt",
            false,
            "web",
        ),
        mk(
            "URLhaus Malicious URLs",
            "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh-online.txt",
            false,
            "web",
        ),
        mk(
            "Brave Unbreak",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-unbreak.txt",
            true,
            "web",
        ),
        mk(
            "Brave Specific",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-specific.txt",
            false,
            "web",
        ),
        mk(
            "Brave Social",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-social.txt",
            false,
            "web",
        ),
        mk(
            "Brave Android Specific",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-android-specific.txt",
            false,
            "web",
        ),
        mk(
            "Brave SugarCoat",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-sugarcoat.txt",
            false,
            "web",
        ),
        mk(
            "Brave First Party",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-firstparty.txt",
            false,
            "web",
        ),
        mk(
            "Brave First Party Regional",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-firstparty-regional.txt",
            false,
            "web",
        ),
        mk(
            "Brave Cookie Specific",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-cookie-specific.txt",
            true,
            "web",
        ),
        mk(
            "Brave Cookie Notice Resources",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-elc-resources.txt",
            false,
            "web",
        ),
        mk(
            "Brave Cookie Notice Exceptions",
            "https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-cookie-notice-blocker-exceptions.txt",
            false,
            "web",
        ),
        mk(
            "IndianList (regional)",
            "https://easylist-downloads.adblockplus.org/indianlist.txt",
            false,
            "web",
        ),
    ]
}

/// Browser filter lists that were presets before v1.0.131, with their default switch. The
/// web filter lists replace them: an untouched one is removed once, one the user switched
/// moves to the web filters as it is (`Config::migrate_web_lists`).
const RETIRED_PRESETS_V131: &[(&str, bool)] = &[
    (
        "https://filters.adtidy.org/android/filters/11_optimized.txt",
        true,
    ),
    (
        "https://filters.adtidy.org/android/filters/2_optimized.txt",
        true,
    ),
    (
        "https://filters.adtidy.org/android/filters/4_optimized.txt",
        false,
    ),
    (
        "https://filters.adtidy.org/android/filters/5_optimized.txt",
        false,
    ),
    (
        "https://filters.adtidy.org/android/filters/18_optimized.txt",
        true,
    ),
    ("https://secure.fanboy.co.nz/fanboy-cookiemonster.txt", true),
    (
        "https://filters.adtidy.org/android/filters/19_optimized.txt",
        true,
    ),
    (
        "https://filters.adtidy.org/android/filters/20_optimized.txt",
        false,
    ),
    (
        "https://filters.adtidy.org/android/filters/14_optimized.txt",
        true,
    ),
    (
        "https://filters.adtidy.org/android/filters/3_optimized.txt",
        false,
    ),
    (
        "https://ublockorigin.github.io/uAssets/filters/filters.txt",
        true,
    ),
    (
        "https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt",
        false,
    ),
    (
        "https://ublockorigin.github.io/uAssets/filters/unbreak.txt",
        false,
    ),
    (
        "https://filters.adtidy.org/android/filters/21_optimized.txt",
        false,
    ),
    (
        "https://filters.adtidy.org/android/filters/22_optimized.txt",
        false,
    ),
    ("https://easylist.to/easylist/fanboy-annoyance.txt", false),
    (
        "https://filters.adtidy.org/android/filters/17_optimized.txt",
        false,
    ),
    (
        "https://ublockorigin.github.io/uAssets/filters/privacy.txt",
        true,
    ),
    (
        "https://ublockorigin.github.io/uAssets/filters/badware.txt",
        true,
    ),
];

/// Former default-on presets and the web presets that replace them (new URLs). A user who had
/// switched the old one off gets the new ones switched off (`Config::migrate_web_filters`).
const SUCCESSORS_V131: &[(&str, &[&str])] = &[
    (
        "https://ublockorigin.github.io/uAssets/filters/filters.txt",
        &[
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2020.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2021.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2022.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2023.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2024.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2025.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-2026.txt",
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters-general.txt",
        ],
    ),
    (
        "https://ublockorigin.github.io/uAssets/filters/privacy.txt",
        &["https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt"],
    ),
    (
        "https://ublockorigin.github.io/uAssets/filters/badware.txt",
        &["https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt"],
    ),
    (
        "https://secure.fanboy.co.nz/fanboy-cookiemonster.txt",
        &["https://secure.fanboy.co.nz/fanboy-cookiemonster_ubo.txt"],
    ),
];

/// Presets before v1.0.131 that are web filter lists now (same URL), with their old default.
const MOVED_TO_WEB_V131: &[(&str, bool)] = &[
    ("https://easylist.to/easylist/easylist.txt", false),
    ("https://easylist.to/easylist/easyprivacy.txt", false),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-cookies.txt", true),
    ("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-others.txt", true),
    ("https://raw.githubusercontent.com/brave/adblock-lists/master/brave-lists/brave-cookie-specific.txt", true),
    ("https://raw.githubusercontent.com/brave/adblock-lists/master/brave-unbreak.txt", true),
];

pub fn infer_filter_category(name: &str, url: &str) -> String {
    let u = url.trim().to_ascii_lowercase();
    for preset in default_filter_lists() {
        if preset.url.trim().eq_ignore_ascii_case(&u) {
            return preset.category;
        }
    }
    let n = name.to_ascii_lowercase();
    if n.contains("cookie")
        || n.contains("popup")
        || n.contains("banner")
        || n.contains("annoyance")
        || u.contains("/filters/14_")
        || u.contains("/filters/18_")
        || u.contains("/filters/19_")
        || u.contains("/filters/20_")
    {
        "annoyances".to_string()
    } else if n.contains("cosmetic")
        || n.contains("mobile")
        || n.contains("base filter")
        || n.contains("social")
        || n.contains("experimental")
        || u.contains("/filters/2_")
        || u.contains("/filters/4_")
        || u.contains("/filters/5_")
        || u.contains("/filters/11_")
    {
        "cosmetic".to_string()
    } else if n.contains("tracking")
        || n.contains("privacy")
        || n.contains("threat")
        || n.contains("tif")
        || n.contains("peter lowe")
        || u.contains("/filters/3_")
    {
        "privacy".to_string()
    } else if n.contains("dns")
        || n.contains("hagezi")
        || n.contains("oisd")
        || n.contains("stevenblack")
        || n.contains("hosts")
    {
        "dns".to_string()
    } else {
        "custom".to_string()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            extra: serde_json::Map::new(),
            enabled: default_true(),
            dns_port: default_dns_port(),
            dns6_port: default_dns6_port(),
            http_port: default_http_port(),
            api_port: default_api_port(),
            upstream_mode: default_upstream_mode(),
            upstream_dns: default_upstream_dns(),
            fallback_dns: default_fallback_dns(),
            https_mitm_enabled: default_true(),
            system_ca_trust: default_true(),
            trust_user_certs: false,
            anti_adblock_enabled: default_true(),
            privacy_shield_enabled: default_true(),
            strip_tracking_params: default_true(),
            element_picker_enabled: false,
            collapse_empty_ads: default_true(),
            cookie_auto_reject: default_true(),
            scam_warning_page: default_true(),
            query_logging_enabled: default_true(),
            update_channel: default_update_channel(),
            dns_rebinding_protection: default_true(),
            safe_search_enabled: false,
            block_doh_bypass: false,
            filter_vpn_dns: false,
            strict_encrypted_dns: false,
            sni_block: false,
            sni_block_port: default_sni_block_port(),
            dns_block_mode: default_dns_block_mode(),
            https_uids: Vec::new(),
            excluded_uids: Vec::new(),
            dns_direct_uids: Vec::new(),
            firewall_rules: Vec::new(),
            focus_mode: FocusMode::default(),
            fw_new_apps_wifi: false,
            fw_new_apps_mobile: false,
            html_buffer_mb: default_html_buffer_mb(),
            us_parallel_requests: default_us_parallel_requests(),
            max_filtered_conns: default_max_filtered_conns(),
            watchdog_checks: default_watchdog_checks(),
            blocked_ttl: default_blocked_ttl(),
            block_ip4: String::new(),
            block_ip6: String::new(),
            bootstrap_dns: String::new(),
            fallback_domains: Vec::new(),
            local_names_to_network: true,
            block_ech: false,
            validate_upstream: true,
            https_extra_ports: Vec::new(),
            never_filter_ranges: Vec::new(),
            quic_allowed_uids: Vec::new(),
            trusted_wifi: TrustedWifi::default(),
            app_rules: Vec::new(),
            dns_rewrites: Default::default(),
            stats_retention_days: 0,
            webui_idle_minutes: default_webui_idle_minutes(),
            list_update_interval_hours: default_list_update_interval_hours(),
            list_update_time: String::new(),
            list_update_wifi_only: false,
            list_download_concurrency: default_list_download_concurrency(),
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
            known_preset_lists: Vec::new(),
            known_preset_scripts: Vec::new(),
            web_filters_migrated: true,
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
/// The file is re-read when its mtime changes, so `action.sh` can rotate the token for each
/// Magisk browser launch without a daemon restart (review api #9).
static WEBUI_TOKEN: std::sync::Mutex<Option<(String, Option<std::time::SystemTime>)>> =
    std::sync::Mutex::new(None);

fn valid_token(t: &str) -> bool {
    t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit())
}

/// Config revision: moves on every `Config::save()`, so the WebUI can skip re-reading the
/// full config (with every site script's code) while nothing changed. Starts at the daemon's
/// start time in ms, so a restarted daemon never repeats a revision the WebUI already saw.
static CONFIG_REV_BUMPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static CONFIG_REV_BASE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();

fn config_rev_base() -> u64 {
    *CONFIG_REV_BASE.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(1)
    })
}

pub fn config_rev() -> u64 {
    config_rev_base() + CONFIG_REV_BUMPS.load(std::sync::atomic::Ordering::Acquire)
}

pub fn bump_config_rev() {
    config_rev_base();
    CONFIG_REV_BUMPS.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
}

pub fn webui_token() -> String {
    let path = data_dir().join("webui_token");
    let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    let mut guard = WEBUI_TOKEN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((t, seen)) = guard.as_ref() {
        // Unchanged file, or no readable file at all: keep the token in memory.
        if *seen == mtime || mtime.is_none() {
            return t.clone();
        }
    }
    let token = match std::fs::read_to_string(&path) {
        Ok(s) if valid_token(s.trim()) => s.trim().to_string(),
        // A file that is not a valid token (mid-rotation, damaged) keeps the last good token.
        _ if guard.is_some() => {
            return guard.as_ref().map(|(t, _)| t.clone()).unwrap_or_default();
        }
        _ => regenerate_webui_token(&path),
    };
    let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    *guard = Some((token.clone(), mtime));
    token
}

/// Key for `<img>` app icon URLs (`/api/app-icon?k=`). Kept in its own file (never rotated
/// with the WebUI token), so the WebView's icon cache stays valid across token changes and
/// daemon restarts. An unreadable or damaged file gets a new key.
pub fn icon_key() -> String {
    let path = data_dir().join("icon_key");
    match std::fs::read_to_string(&path) {
        Ok(s) if valid_token(s.trim()) => s.trim().to_string(),
        _ => regenerate_webui_token(&path),
    }
}

fn regenerate_webui_token(path: &Path) -> String {
    let t = generate_webui_token();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // Written to a temp file and renamed, so a reader never sees a half-written token.
    let tmp = path.with_file_name(format!(
        "{}.tmp.{}.0",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("webui_token"),
        std::process::id()
    ));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| {
            use std::io::Write;
            writeln!(f, "{}", t)?;
            f.sync_all()
        });
    if written.is_err() || std::fs::rename(&tmp, path).is_err() {
        let _ = std::fs::remove_file(&tmp);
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
    // No /dev/urandom: use the kernel CSPRNG through ring (getrandom), never a clock value
    // (review api #10).
    use ring::rand::SecureRandom;
    if ring::rand::SystemRandom::new().fill(&mut buf).is_ok() {
        return buf.iter().map(|b| format!("{:02x}", b)).collect();
    }
    panic!("no secure random source for the WebUI token");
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

/// File flag that forces `system_ca_trust` off for the module scripts and the daemon (issue
/// #17). Lets a user opt out before the first start (no config.json yet) or without the WebUI.
pub const CA_DISABLE_FLAG: &str = "disable_ca";

/// True when `<data_dir>/disable_ca` exists. Cached for a few seconds: it is consulted on
/// hot paths (every DNS query / TLS connection), so the file is stat'ed at most every 5 s.
pub fn ca_disable_flag_present() -> bool {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    static CHECKED_AT: AtomicU64 = AtomicU64::new(0);
    static PRESENT: AtomicBool = AtomicBool::new(false);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = CHECKED_AT.load(Ordering::Relaxed);
    if last != 0 && now.saturating_sub(last) < 5 {
        return PRESENT.load(Ordering::Relaxed);
    }
    let present = data_dir().join(CA_DISABLE_FLAG).exists();
    PRESENT.store(present, Ordering::Relaxed);
    CHECKED_AT.store(now.max(1), Ordering::Relaxed);
    present
}

impl Config {
    /// Issue #17: HTTPS MITM only works while the IHateAds CA is trusted by the system.
    /// With CA trust off every MITM decision (iptables redirect, TLS interception, HTTPS/SVCB
    /// DNS suppression, status line) treats MITM as off.
    pub fn https_mitm_effective(&self) -> bool {
        self.https_mitm_enabled && self.ca_trust_effective()
    }

    /// `system_ca_trust`, unless the `disable_ca` file flag forces it off.
    pub fn ca_trust_effective(&self) -> bool {
        self.system_ca_trust && !ca_disable_flag_present()
    }

    pub fn load() -> Self {
        Self::load_or_recover(&config_path())
    }

    /// Load `path`, never losing the user's settings (code review 2026-12-12 filter #1).
    ///
    /// * Missing file: restore `<path>.bak` when it is valid, otherwise start from defaults.
    /// * Unparsable file: keep a copy as `<path>.corrupt-<unix_ts>`, then recover every
    ///   key / list entry that still deserializes (dropping only the broken ones), or the
    ///   last good `.bak`, or defaults. If the copy cannot be written, saves to `path`
    ///   are refused for the rest of this run so the only copy is never overwritten.
    /// * Any other read error (EIO, EACCES ...): retried, then run with `.bak` / defaults in
    ///   memory with saves refused, so a transient error never overwrites the real file.
    pub fn load_or_recover(path: &Path) -> Self {
        let (mut cfg, mut persist) = match read_config_with_retry(path) {
            Ok(raw) => match serde_json::from_str::<Config>(&raw) {
                Ok(c) => {
                    mark_known_good(path);
                    (c, false)
                }
                Err(e) => {
                    eprintln!(
                        "[config] !!! {} is not a valid config ({}); NOT overwriting it with defaults",
                        path.display(),
                        e
                    );
                    let kept = preserve_corrupt_config(path, &raw);
                    if !kept {
                        block_config_saves(path, "could not keep a copy of the unparsable config");
                    }
                    let (c, how) = recover_config(path, &raw);
                    eprintln!("[config] recovered settings from {}", how);
                    (c, kept)
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                match Self::load_from(&backup_path(path)) {
                    Ok(c) => {
                        eprintln!(
                            "[config] {} missing; restored settings from {}",
                            path.display(),
                            backup_path(path).display()
                        );
                        (c, true)
                    }
                    Err(_) => (Self::default(), true),
                }
            }
            Err(e) => {
                eprintln!(
                    "[config] !!! cannot read {} ({}); running with backup/default settings and NOT saving over it",
                    path.display(),
                    e
                );
                block_config_saves(path, "config file could not be read");
                let c = Self::load_from(&backup_path(path)).unwrap_or_default();
                (c, false)
            }
        };
        let norm_mode = normalize_dns_block_mode(&cfg.dns_block_mode);
        if cfg.dns_block_mode != norm_mode {
            cfg.dns_block_mode = norm_mode;
            persist = true;
        }
        if cfg.normalize_list_update() {
            persist = true;
        }
        if cfg.migrate_web_filters() {
            persist = true;
        }
        if cfg.merge_default_lists() {
            persist = true;
        }
        if cfg.merge_default_userscripts() {
            persist = true;
        }
        if persist {
            if let Err(e) = cfg.save_to(path) {
                eprintln!(
                    "[config] could not persist config to {}: {}",
                    path.display(),
                    e
                );
            }
        }
        cfg
    }

    /// One-time move to the web filter lists (v1.0.131). The browser lists that were presets
    /// before are replaced by the web filter lists: an untouched one (still at its old
    /// default switch) is removed, one the user switched on or off is kept as it is and moves
    /// to the web filters. A former preset that is a web list now (same URL) moves too and
    /// takes the new default switch unless the user had changed it. The three former built-in
    /// userscripts (`adguard-extra`, `adguard-popup-blocker`, `adguard-disable-amp`) are
    /// switched off, not removed (their job is the web filters' now). Scripts the user added
    /// are untouched.
    pub fn migrate_web_filters(&mut self) -> bool {
        if self.web_filters_migrated {
            return false;
        }
        self.web_filters_migrated = true;
        let defaults = default_filter_lists();
        let same = |a: &str, b: &str| a.trim().eq_ignore_ascii_case(b.trim());
        // Web presets that replace a former preset the user had switched off: they are added
        // switched off too, so the upgrade never turns that list back on under its new URL.
        let mut keep_off: Vec<&'static str> = Vec::new();
        self.filter_lists.retain_mut(|l| {
            if let Some((_, old_on)) = RETIRED_PRESETS_V131.iter().find(|(u, _)| same(u, &l.url)) {
                if l.enabled == *old_on {
                    return false;
                }
                if *old_on && !l.enabled {
                    if let Some((_, next)) = SUCCESSORS_V131.iter().find(|(u, _)| same(u, &l.url)) {
                        keep_off.extend_from_slice(next);
                    }
                }
                l.category = crate::webfilter::WEB_CATEGORY.to_string();
            } else if let Some((_, old_on)) =
                MOVED_TO_WEB_V131.iter().find(|(u, _)| same(u, &l.url))
            {
                if l.enabled == *old_on {
                    if let Some(p) = defaults.iter().find(|p| same(&p.url, &l.url)) {
                        l.enabled = p.enabled;
                    }
                }
                l.category = crate::webfilter::WEB_CATEGORY.to_string();
            }
            true
        });
        for url in keep_off {
            if let Some(mut p) = defaults.iter().find(|p| same(&p.url, url)).cloned() {
                if !self.filter_lists.iter().any(|l| same(&l.url, url)) {
                    p.enabled = false;
                    self.filter_lists.push(p);
                }
                if !self.known_preset_lists.iter().any(|k| same(k, url)) {
                    self.known_preset_lists.push(url.to_string());
                }
            }
        }
        const RETIRED_SCRIPTS: &[&str] = &[
            "adguard-extra",
            "adguard-popup-blocker",
            "adguard-disable-amp",
        ];
        for us in &mut self.userscripts {
            if RETIRED_SCRIPTS.contains(&us.id.as_str())
                && us.source_url.contains("userscripts.adtidy.org/")
            {
                us.enabled = false;
            }
        }
        true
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
            // brave-lists/brave-unbreak.txt has been an empty stub since 2020 (0 rules);
            // Brave's real unbreak list lives at the repo root.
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
        // Tombstones (review filter #14): an empty list means a config from before
        // v1.0.103, which gets the old behaviour once (re-add missing presets).
        let first_run = self.known_preset_lists.is_empty();
        for (old, new) in MOVED {
            if self
                .known_preset_lists
                .iter()
                .any(|k| k.eq_ignore_ascii_case(old))
                && !self
                    .known_preset_lists
                    .iter()
                    .any(|k| k.eq_ignore_ascii_case(new))
            {
                self.known_preset_lists.push((*new).to_string());
                changed = true;
            }
        }
        for preset in default_filter_lists() {
            let exists = self
                .filter_lists
                .iter()
                .any(|existing| existing.url.trim().eq_ignore_ascii_case(preset.url.trim()));
            let known = self
                .known_preset_lists
                .iter()
                .any(|k| k.trim().eq_ignore_ascii_case(preset.url.trim()));
            if !known {
                self.known_preset_lists.push(preset.url.clone());
                changed = true;
            }
            if !exists && (first_run || !known) {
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

        let first_run = self.known_preset_scripts.is_empty();
        for preset in default_userscripts() {
            let known = self.known_preset_scripts.iter().any(|k| k == &preset.id);
            if !known {
                self.known_preset_scripts.push(preset.id.clone());
                changed = true;
            }
            if let Some(existing) = self.userscripts.iter_mut().find(|u| u.id == preset.id) {
                // The user's `enabled` toggle and site list (`domains`) are kept; only an
                // empty site list is reset to the preset's.
                let reset_domains = existing.domains.is_empty() && !preset.domains.is_empty();
                if existing.name != preset.name
                    || reset_domains
                    || existing.code != preset.code
                    || existing.source_url != preset.source_url
                    || existing.source != preset.source
                {
                    existing.name = preset.name;
                    if reset_domains {
                        existing.domains = preset.domains;
                    }
                    existing.code = preset.code;
                    existing.source_url = preset.source_url;
                    existing.source = preset.source;
                    changed = true;
                }
            } else if first_run || !known {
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

    /// Persist the config. Inside the daemon (a tokio runtime is running) this only takes a
    /// snapshot and returns: the write, fsync and `.bak` rotation run on a background saver
    /// thread, so a caller holding the config write lock never stalls DNS / HTTPS lookups on
    /// disk I/O. Saves are coalesced and the newest snapshot always wins. Outside a runtime
    /// (CLI, tests) the save is synchronous. A path whose saves are refused for this run
    /// still returns the error at once.
    pub fn save(&self) -> io::Result<()> {
        // Every change to the live config is saved: the WebUI sees the new revision and
        // reads the full config again only then (even when this save is refused).
        bump_config_rev();
        let path = config_path();
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Some(reason) = config_save_blocked(&path) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "saving {} is disabled for this run: {}",
                        path.display(),
                        reason
                    ),
                ));
            }
            queue_background_save(path, self.clone());
            return Ok(());
        }
        self.save_to(&path)
    }

    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SAVE_SEQ: AtomicU64 = AtomicU64::new(1);

        if let Some(reason) = config_save_blocked(path) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "saving {} is disabled for this run: {}",
                    path.display(),
                    reason
                ),
            ));
        }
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
            // 0600: the config holds WireGuard private keys and proxy passwords.
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        // Keep the previous good config as `<path>.bak` (only if it still parses).
        backup_current_config(path);
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        fsync_parent_dir(path);
        mark_known_good(path);
        config_saved_tx().send_modify(|g| *g = g.wrapping_add(1));
        Ok(())
    }

    /// Bring the issue #26 schedule fields to valid values (unknown interval -> 24 h,
    /// malformed time -> any time) and the download concurrency into 1..=10. Returns true
    /// when something changed.
    pub fn normalize_list_update(&mut self) -> bool {
        let h = normalize_list_update_interval(self.list_update_interval_hours);
        let t = normalize_list_update_time(&self.list_update_time);
        let n = clamp_list_download_concurrency(self.list_download_concurrency as u64);
        let changed = h != self.list_update_interval_hours
            || t != self.list_update_time
            || n != self.list_download_concurrency;
        self.list_update_interval_hours = h;
        self.list_update_time = t;
        self.list_download_concurrency = n;
        changed
    }

    /// Merge a partial JSON object into this config cleanly.
    pub fn merge_json(&mut self, patch: &serde_json::Value) -> Result<(), String> {
        let mut current = serde_json::to_value(&*self).map_err(|e| e.to_string())?;
        if let (Some(curr_obj), Some(patch_obj)) = (current.as_object_mut(), patch.as_object()) {
            for (k, v) in patch_obj {
                if k == "proxy" || k == "tuning" || k == "trusted_wifi" {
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
        // Issue #26: reject an unknown interval / malformed time instead of guessing.
        if let Some(v) = patch.get("list_update_interval_hours") {
            match v.as_u64() {
                Some(h) if LIST_UPDATE_INTERVALS.iter().any(|&x| x as u64 == h) => {}
                _ => {
                    return Err(format!(
                        "list_update_interval_hours must be one of {:?}",
                        LIST_UPDATE_INTERVALS
                    ))
                }
            }
        }
        if let Some(v) = patch.get("webui_idle_minutes") {
            match v.as_u64() {
                Some(m) if WEBUI_IDLE_CHOICES.iter().any(|&x| x as u64 == m) => {}
                _ => {
                    return Err(format!(
                        "webui_idle_minutes must be one of {:?}",
                        WEBUI_IDLE_CHOICES
                    ))
                }
            }
        }
        if let Some(v) = patch.get("list_update_time") {
            if v.as_str().and_then(parse_list_update_time).is_none() {
                return Err("list_update_time must be \"HH:MM\" (00:00-23:59) or empty".to_string());
            }
        }
        // Out-of-range download concurrency is clamped to 1..=10; a non-number is rejected.
        if let Some(v) = patch.get("list_download_concurrency") {
            let n = match (v.as_u64(), v.as_i64()) {
                (Some(n), _) => n,
                (None, Some(_)) => 0,
                _ => {
                    return Err(
                        "list_download_concurrency must be a whole number from 1 to 10".to_string(),
                    )
                }
            };
            current["list_download_concurrency"] =
                serde_json::json!(clamp_list_download_concurrency(n));
        }
        if let Some(v) = patch.get("block_ip4") {
            let t = v.as_str().ok_or("block_ip4 must be text")?.trim();
            if !t.is_empty() && t.parse::<std::net::Ipv4Addr>().is_err() {
                return Err("Block IPv4 address is not a valid IPv4 address".to_string());
            }
            current["block_ip4"] = serde_json::json!(t);
        }
        if let Some(v) = patch.get("block_ip6") {
            let t = v.as_str().ok_or("block_ip6 must be text")?.trim();
            if !t.is_empty() && t.parse::<std::net::Ipv6Addr>().is_err() {
                return Err("Block IPv6 address is not a valid IPv6 address".to_string());
            }
            current["block_ip6"] = serde_json::json!(t);
        }
        if let Some(v) = patch.get("bootstrap_dns") {
            let list = v.as_str().and_then(parse_dns_server_list).ok_or(
                "Bootstrap DNS must be IP addresses (optionally with :port), separated by commas",
            )?;
            current["bootstrap_dns"] = serde_json::json!(list.join(", "));
        }
        for (key, range) in [
            ("html_buffer_mb", crate::tuning::HTML_MB_RANGE),
            ("us_parallel_requests", crate::tuning::US_PARALLEL_RANGE),
            ("max_filtered_conns", crate::tuning::FILTER_CONNS_RANGE),
            ("watchdog_checks", crate::tuning::WATCHDOG_CHECKS_RANGE),
        ] {
            if let Some(v) = patch.get(key) {
                let n = v
                    .as_u64()
                    .ok_or_else(|| format!("{} must be a whole number", key))?;
                let n = (n.min(u32::MAX as u64) as u32).clamp(range.0, range.1);
                current[key] = serde_json::json!(n);
            }
        }
        if let Some(v) = patch.get("blocked_ttl") {
            let n = v
                .as_u64()
                .ok_or("blocked_ttl must be a whole number of seconds")?;
            current["blocked_ttl"] = serde_json::json!(n.min(86_400));
        }
        if let Some(v) = patch.get("fallback_domains") {
            let arr = v.as_array().ok_or("fallback_domains must be a list")?;
            let mut out: Vec<String> = Vec::new();
            for d in arr {
                let s = d.as_str().unwrap_or("");
                let n = normalize_domain_entry(s).ok_or_else(|| format!("Not a domain: {}", s))?;
                if !out.contains(&n) {
                    out.push(n);
                }
            }
            current["fallback_domains"] = serde_json::json!(out);
        }
        if let Some(v) = patch.get("https_skip_domains") {
            // One domain per entry; an older "a.com, b.com" entry is split into its domains.
            let arr = v.as_array().ok_or("https_skip_domains must be a list")?;
            let mut out: Vec<String> = Vec::new();
            for d in arr {
                let s = d.as_str().unwrap_or("");
                for part in s.split(|c: char| c == ',' || c.is_whitespace()) {
                    if part.is_empty() {
                        continue;
                    }
                    let n = normalize_domain_entry(part)
                        .ok_or_else(|| format!("Not a domain: {}", part))?;
                    if !out.contains(&n) {
                        out.push(n);
                    }
                }
            }
            current["https_skip_domains"] = serde_json::json!(out);
        }
        if let Some(v) = patch.get("never_filter_ranges") {
            let arr = v.as_array().ok_or("never_filter_ranges must be a list")?;
            let mut out: Vec<String> = Vec::new();
            for r in arr {
                let s = r.as_str().unwrap_or("");
                let n = normalize_cidr(s).ok_or_else(|| format!("Not an IP range: {}", s))?;
                if !out.contains(&n) {
                    out.push(n);
                }
            }
            current["never_filter_ranges"] = serde_json::json!(out);
        }
        if let Some(v) = patch.get("https_extra_ports") {
            let arr = v.as_array().ok_or("https_extra_ports must be a list")?;
            let mut out: Vec<u16> = Vec::new();
            for p in arr {
                let n = p
                    .as_u64()
                    .filter(|n| (1..=65_535).contains(n))
                    .ok_or("Ports are whole numbers from 1 to 65535")?
                    as u16;
                if RESERVED_EXTRA_PORTS.contains(&n) {
                    return Err(format!("Port {} is already handled", n));
                }
                if !out.contains(&n) {
                    out.push(n);
                }
            }
            if out.len() > 16 {
                return Err("At most 16 extra ports".to_string());
            }
            out.sort_unstable();
            current["https_extra_ports"] = serde_json::json!(out);
        }
        if let Some(v) = patch.get("trusted_wifi") {
            let obj = v.as_object().ok_or("trusted_wifi must be an object")?;
            if let Some(list) = obj.get("ssids") {
                let arr = list.as_array().ok_or("trusted_wifi.ssids must be a list")?;
                current["trusted_wifi"]["ssids"] =
                    serde_json::json!(crate::trusted_wifi::sanitize_ssids(arr)?);
            }
            // Saved access points: valid BSSIDs only, and only for networks still in the list
            // (removing a network forgets its access points).
            let ssids: Vec<String> = current["trusted_wifi"]["ssids"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let aps =
                crate::trusted_wifi::sanitize_bssids(&current["trusted_wifi"]["bssids"], &ssids)?;
            current["trusted_wifi"]["bssids"] = serde_json::json!(aps);
        }
        let mut updated: Config = serde_json::from_value(current).map_err(|e| e.to_string())?;
        if updated.dns_rewrites.len() > 128
            || updated.dns_rewrites.iter().any(|(host, ip)| {
                !crate::temporary::host(host)
                    || host != &host.to_ascii_lowercase()
                    || ![".lan", ".home.arpa", ".test", ".internal", ".local"]
                        .iter()
                        .any(|end| host.ends_with(end))
                    || !match ip {
                        std::net::IpAddr::V4(ip) => ip.is_private(),
                        std::net::IpAddr::V6(ip) => ip.is_unique_local(),
                    }
            })
        {
            return Err(
                "Use a local name (.lan, .home.arpa, .test, .internal, .local) and a private IP"
                    .into(),
            );
        }
        updated.tuning.clamp_bounds();
        updated.focus_mode.sanitize();
        updated.dns_block_mode = normalize_dns_block_mode(&updated.dns_block_mode);
        updated.update_channel = normalize_update_channel(&updated.update_channel);
        updated.normalize_list_update();
        if updated.sni_block_port == 0 {
            updated.sni_block_port = default_sni_block_port();
        }
        // A whole exported config from before v1.0.131 (backup import) has no
        // `web_filters_migrated`: it gets the same one-time move as an upgrade, so its old
        // browser presets do not come back switched on next to the web filters.
        if patch.get("web_filters_migrated").is_none()
            && patch.get("filter_lists").is_some()
            && patch.get("userscripts").is_some()
            && patch.get("dns_port").is_some()
        {
            updated.web_filters_migrated = false;
            updated.migrate_web_filters();
            updated.merge_default_lists();
        }
        *self = updated;
        Ok(())
    }

    /// Reset every option (DNS, cache, protection toggles, privacy shield, anti-adblock,
    /// tuning, list schedule, ...) to optimal defaults. The user's own data is kept: custom
    /// rules, added filter lists, userscripts, firewall rules, Focus, Trusted Wi-Fi, the
    /// HTTPS bypass and SNI lists and excluded apps. Saved VPN profiles are kept when
    /// `keep_profiles` is set.
    pub fn reset_to_defaults(&mut self, keep_profiles: bool) {
        let old_lists = self.filter_lists.clone();
        let old_profiles = self.proxy_profiles.clone();
        let old_active_id = self.active_proxy_id.clone();
        let old_proxy = self.proxy.clone();
        // Issue #17: a reset never silently re-installs the CA for a user who opted out.
        let old_ca_trust = self.system_ca_trust;
        // v1.0.127: nor does it silently change which user certificates are trusted.
        let old_user_certs = self.trust_user_certs;

        let mut fresh = Config {
            system_ca_trust: old_ca_trust,
            trust_user_certs: old_user_certs,
            ..Config::default()
        };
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
        // Lists the user added stay (with their on/off state); built-in lists go back to
        // their default state.
        let added: Vec<FilterList> = old_lists
            .iter()
            .filter(|l| {
                !fresh
                    .filter_lists
                    .iter()
                    .any(|d| d.url.trim().eq_ignore_ascii_case(l.url.trim()))
            })
            .cloned()
            .collect();
        fresh.filter_lists.extend(added);
        fresh.custom_block = std::mem::take(&mut self.custom_block);
        fresh.custom_allow = std::mem::take(&mut self.custom_allow);
        fresh.userscripts = std::mem::take(&mut self.userscripts);
        fresh.firewall_rules = std::mem::take(&mut self.firewall_rules);
        fresh.focus_mode = std::mem::take(&mut self.focus_mode);
        fresh.trusted_wifi = self.trusted_wifi.clone();
        fresh.https_skip_domains = std::mem::take(&mut self.https_skip_domains);
        fresh.sni_spoof_rules = std::mem::take(&mut self.sni_spoof_rules);
        fresh.sni_proxy_rules = std::mem::take(&mut self.sni_proxy_rules);
        fresh.excluded_uids = std::mem::take(&mut self.excluded_uids);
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
        self.apply_discovered_browser_uids(found)
    }

    /// Same as `auto_populate_browser_uids`, with the browsers already looked up (that lookup
    /// runs `cmd package` / `pm` for seconds, so callers holding the config lock do it first).
    pub fn apply_discovered_browser_uids(
        &mut self,
        found: Vec<(String, u32)>,
    ) -> Vec<(String, u32)> {
        if !self.https_uids.is_empty() || self.https_uids_customized || found.is_empty() {
            return Vec::new();
        }
        self.https_uids = found.iter().map(|(_, uid)| *uid).collect();
        self.https_mitm_enabled = true;
        let _ = self.save();
        found
    }
}

/// Curated list of verified Android browsers for safe HTTPS MITM filtering
/// (popular Android browsers whose TLS behaviour is known to work with the MITM proxy).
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
    let mut query = std::process::Command::new("cmd");
    query.args([
        "package",
        "query-activities",
        "--brief",
        "-a",
        "android.intent.action.VIEW",
        "-d",
        "https://example.com",
    ]);
    // Bounded (v1.0.123): a busy system_server must never stall config handling forever.
    if let Ok(out) = crate::proc_run::blocking_output(query, crate::proc_run::TOOL_TIMEOUT, true) {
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

    // Only apps that are browsers (APP_BROWSER), not every app that takes https links
    // (download managers, link interceptors): those often pin certificates and would break
    // under HTTPS filtering. Old ROMs without the category keep the VIEW result.
    let mut cat = std::process::Command::new("cmd");
    cat.args([
        "package",
        "query-activities",
        "--brief",
        "-a",
        "android.intent.action.MAIN",
        "-c",
        "android.intent.category.APP_BROWSER",
    ]);
    if let Ok(out) = crate::proc_run::blocking_output(cat, crate::proc_run::TOOL_TIMEOUT, true) {
        if out.status.success() {
            let browsers = parse_activity_packages(&String::from_utf8_lossy(&out.stdout));
            query_pkgs = only_browsers(query_pkgs, &browsers);
        }
    }

    let mut pm = std::process::Command::new("pm");
    pm.args(["list", "packages", "-U"]);
    let pm_out = match crate::proc_run::blocking_output(pm, crate::proc_run::TOOL_TIMEOUT, true) {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => return Vec::new(),
    };

    match_browser_uids(&pm_out, &query_pkgs)
}

/// Package names from `cmd package query-activities --brief` output (`pkg/activity` lines).
fn parse_activity_packages(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.trim().split_once('/').map(|(p, _)| p))
        .filter(|p| !p.is_empty() && p.contains('.') && !p.contains(' '))
        .map(str::to_string)
        .collect()
}

/// Keeps the https handlers that are also browsers; unchanged when the browser list is empty.
fn only_browsers(handlers: Vec<String>, browsers: &[String]) -> Vec<String> {
    if browsers.is_empty() {
        return handlers;
    }
    handlers
        .into_iter()
        .filter(|p| browsers.iter().any(|b| b == p))
        .collect()
}

fn is_gecko_browser_package(pkg: &str) -> bool {
    pkg.starts_with("org.mozilla.")
        || matches!(
            pkg,
            "cn.mozilla.firefox"
                | "org.ironfoxoss.ironfox"
                | "io.github.forkmaintainers.iceraven"
                | "org.torproject.torbrowser"
                | "org.torproject.torbrowser_alpha"
                | "net.waterfox.android.release"
                | "com.mull.browser"
                | "us.spotco.fennec_dos"
        )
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
            if is_gecko_browser_package(p) {
                continue;
            }
            let is_known =
                DEFAULT_BROWSER_PACKAGES.contains(&p) || extra_pkgs.iter().any(|ep| ep == p);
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
    let desc_line = format_module_description(running, enabled, https_mitm, total_rules, rss_kb);
    write_module_description_at(path, &desc_line)
}

/// Shown while the daemon restarts (update or service restart), instead of "Stopped".
pub const STARTING_DESCRIPTION: &str =
    "description=[🔄 Starting] Starting protection… | Ultra-lightweight Rust AdBlocker with WebUI";

/// Marks the module card as starting (the old daemon exits during a restart or update).
pub fn update_module_prop_starting() {
    let _ = write_module_description_at(&module_prop_path(), STARTING_DESCRIPTION);
    if std::env::var("IHATEADS_MODULE_PROP")
        .map(|v| v.trim().is_empty())
        .unwrap_or(true)
    {
        let upd_path = Path::new(DEFAULT_MODULES_UPDATE_PROP_PATH);
        if upd_path.is_file() {
            let _ = write_module_description_at(upd_path, STARTING_DESCRIPTION);
        }
    }
}

fn write_module_description_at(path: &Path, desc_line: &str) -> io::Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    // A live install is replacing module.prop right now: never write over it.
    if path.parent().is_some_and(|d| d.join(".iha_stage").exists()) {
        return Ok(());
    }
    let raw = std::fs::read_to_string(path)?;
    // Only write when the text changes (flash wear, module manager refreshes).
    if raw.lines().any(|l| l == desc_line) {
        return Ok(());
    }
    let mut out = String::with_capacity(raw.len() + 64);
    let mut replaced = false;
    for line in raw.lines() {
        if line.starts_with("description=") {
            out.push_str(desc_line);
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str(desc_line);
        out.push('\n');
    }

    let tmp = path.with_extension("prop.tmp");
    if std::fs::write(&tmp, &out).is_ok() {
        // Rename only if module.prop is still the file that was read (an update may have
        // swapped it in the meantime; putting the old version= back would undo it).
        if std::fs::read_to_string(path).ok().as_deref() == Some(raw.as_str())
            && std::fs::rename(&tmp, path).is_ok()
        {
            return Ok(());
        }
    }
    // Never rewrite module.prop in place: on a full disk that can leave it empty.
    let _ = std::fs::remove_file(&tmp);
    Ok(())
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
/// Kernel settings the tuning (and service.sh) may change. Their values before the first change
/// of this boot are saved to `SYSCTL_ORIG_FILE` (RAM only) so disabling or removing the module
/// puts them back. Keep in sync with service.sh / supervise.sh / uninstall.sh.
pub const TUNED_SYSCTLS: &[&str] = &[
    "net/ipv4/tcp_congestion_control",
    "net/ipv4/tcp_fastopen",
    "net/ipv4/tcp_low_latency",
    "net/ipv4/tcp_mtu_probing",
    "net/ipv4/tcp_slow_start_after_idle",
    "net/ipv4/tcp_timestamps",
    "net/ipv4/tcp_sack",
    "net/ipv4/tcp_window_scaling",
    "net/ipv4/tcp_ecn",
    "net/core/netdev_max_backlog",
    "net/core/default_qdisc",
];
pub const SYSCTL_ORIG_FILE: &str = "/dev/.ihateads_sysctl.orig";

/// `key=value` lines of the current values (unreadable keys left out).
fn sysctl_snapshot(read: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::new();
    for k in TUNED_SYSCTLS {
        if let Some(v) = read(k) {
            let v = v.trim();
            if !v.is_empty() && !v.contains('\n') {
                out.push_str(&format!("{}={}\n", k, v));
            }
        }
    }
    out
}

/// Value of `key` in a saved snapshot.
fn snapshot_value<'a>(snap: &'a str, key: &str) -> Option<&'a str> {
    snap.lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}

/// Save the original values once per boot (the file lives in /dev, a tmpfs).
fn save_original_sysctls() -> String {
    if let Ok(s) = std::fs::read_to_string(SYSCTL_ORIG_FILE) {
        return s;
    }
    let snap = sysctl_snapshot(|k| std::fs::read_to_string(format!("/proc/sys/{}", k)).ok());
    let tmp = format!("{}.tmp", SYSCTL_ORIG_FILE);
    if std::fs::write(&tmp, &snap).is_ok() {
        let _ = std::fs::rename(&tmp, SYSCTL_ORIG_FILE);
    }
    snap
}

/// Kernel settings the "low latency" tuning sets (key, value). They were chosen for 5G
/// hotspot and CGNAT stability; with the toggle off the phone's own values are put back.
const LOW_LATENCY_SYSCTLS: &[(&str, &str)] = &[
    ("net/ipv4/tcp_low_latency", "0"),
    ("net/ipv4/tcp_mtu_probing", "0"),
    ("net/ipv4/tcp_slow_start_after_idle", "0"),
    ("net/ipv4/tcp_timestamps", "1"),
    ("net/ipv4/tcp_sack", "1"),
    ("net/ipv4/tcp_window_scaling", "1"),
    ("net/core/netdev_max_backlog", "4096"),
];

/// The sysctl writes for `t` (key, value). A toggle that is off writes the value saved before
/// the first change of this boot (`orig`), never a fixed one; a key missing there is left alone.
fn tuning_writes(t: &TuningConfig, orig: &str, bbr_available: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut set = |key: &str, on: bool, value: &str| {
        let v = if on {
            Some(value)
        } else {
            snapshot_value(orig, key)
        };
        if let Some(v) = v {
            out.push((key.to_string(), v.to_string()));
        }
    };
    set(
        "net/ipv4/tcp_congestion_control",
        t.tcp_bbr && bbr_available,
        "bbr",
    );
    set("net/ipv4/tcp_fastopen", t.tcp_fastopen, "1");
    for &(key, value) in LOW_LATENCY_SYSCTLS {
        set(key, t.tcp_low_latency, value);
    }
    if !t.tcp_low_latency {
        set("net/core/default_qdisc", false, "");
    }
    out
}

/// Blocking (`/proc` writes and `tc` children): call it from `spawn_blocking` in async code.
pub fn apply_network_tuning(t: &TuningConfig) -> TuningStatus {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 {
        return read_tuning_status();
    }
    let orig = save_original_sysctls();
    let avail = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let bbr_available = avail.split_whitespace().any(|w| w == "bbr");

    // Low latency on: leave stock pfifo_fast (if previously set to fq_codel, restore pfifo_fast
    // so Qualcomm 5G HARQ jitter doesn't drop forwarded hotspot packets).
    let fq_codel = std::fs::read_to_string("/proc/sys/net/core/default_qdisc")
        .map(|s| s.trim() == "fq_codel")
        .unwrap_or(false);
    if t.tcp_low_latency && fq_codel {
        let _ = std::fs::write("/proc/sys/net/core/default_qdisc", "pfifo_fast");
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for ent in entries.flatten() {
                if let Some(dev) = ent.file_name().to_str() {
                    if dev.starts_with("rmnet_data") {
                        let mut tc = std::process::Command::new("tc");
                        tc.args(["qdisc", "replace", "dev", dev, "root", "pfifo_fast"]);
                        let _ = crate::proc_run::blocking_output(
                            tc,
                            crate::proc_run::TOOL_TIMEOUT,
                            false,
                        );
                    }
                }
            }
        }
    }

    for (key, value) in tuning_writes(t, &orig, bbr_available) {
        let path = format!("/proc/sys/{}", key);
        // Unchanged values are not rewritten.
        let current = std::fs::read_to_string(&path).unwrap_or_default();
        if current.trim() == value {
            continue;
        }
        let _ = std::fs::write(&path, value);
    }

    read_tuning_status()
}

// ---------------------------------------------------------------------------------------
// Config durability helpers (code review 2026-12-12 filter #1)
// ---------------------------------------------------------------------------------------

/// Paths whose saves are refused for this run (with the reason), because the file on disk
/// could not be read or preserved and overwriting it could lose the user's settings.
static CONFIG_SAVE_BLOCKS: std::sync::Mutex<Vec<(PathBuf, String)>> =
    std::sync::Mutex::new(Vec::new());

fn block_config_saves(path: &Path, reason: &str) {
    eprintln!(
        "[config] saves to {} disabled for this run: {}",
        path.display(),
        reason
    );
    if let Ok(mut v) = CONFIG_SAVE_BLOCKS.lock() {
        v.push((path.to_path_buf(), reason.to_string()));
    }
}

fn config_save_blocked(path: &Path) -> Option<String> {
    CONFIG_SAVE_BLOCKS
        .lock()
        .ok()?
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, r)| r.clone())
}

/// `<path>.bak`, e.g. `config.json.bak`.
pub fn backup_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".bak");
    PathBuf::from(os)
}

fn read_config_with_retry(path: &Path) -> io::Result<String> {
    let mut last = None;
    for attempt in 0..3 {
        match std::fs::read_to_string(path) {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(e),
            Err(e) => {
                last = Some(e);
                if attempt < 2 {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("read failed")))
}

/// Write a private copy of an unparsable config next to it. Returns true when the copy
/// is safely on disk (only then may the original be replaced by the recovered config).
fn preserve_corrupt_config(path: &Path, raw: &str) -> bool {
    use std::io::Write;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".corrupt-{}", ts));
    let dest = PathBuf::from(os);
    let res = (|| -> io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dest)?;
        f.write_all(raw.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();
    match res {
        Ok(()) => {
            fsync_parent_dir(&dest);
            eprintln!(
                "[config] kept a copy of the unparsable config at {}",
                dest.display()
            );
            true
        }
        Err(e) => {
            eprintln!(
                "[config] could not keep a copy at {}: {}",
                dest.display(),
                e
            );
            false
        }
    }
}

/// Best recovery for an unparsable config: the user's own file with only the broken
/// keys / list entries dropped, else the last good `.bak`, else defaults.
fn recover_config(path: &Path, raw: &str) -> (Config, String) {
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some((cfg, dropped)) = lenient_config_from_value(&value) {
            return (
                cfg,
                if dropped.is_empty() {
                    "the original file".to_string()
                } else {
                    format!(
                        "the original file (dropped invalid: {})",
                        dropped.join(", ")
                    )
                },
            );
        }
    }
    if let Ok(cfg) = Config::load_from(&backup_path(path)) {
        return (cfg, backup_path(path).display().to_string());
    }
    (
        Config::default(),
        "built-in defaults (no usable original or backup)".to_string(),
    )
}

/// Deserialize `value` key by key on top of the defaults, keeping every top-level key,
/// array element and nested object field that is valid and dropping only the bad ones.
/// Returns the config and the names of what was dropped.
pub fn lenient_config_from_value(value: &serde_json::Value) -> Option<(Config, Vec<String>)> {
    use serde_json::Value;
    let obj = value.as_object()?;
    let mut base = serde_json::to_value(Config::default()).ok()?;
    let ok = |v: &Value| serde_json::from_value::<Config>(v.clone()).is_ok();
    let mut dropped = Vec::new();
    for (k, v) in obj {
        let mut trial = base.clone();
        trial[k.as_str()] = v.clone();
        if ok(&trial) {
            base = trial;
            continue;
        }
        if let Some(arr) = v.as_array() {
            let mut kept = Vec::new();
            for (i, el) in arr.iter().enumerate() {
                let mut t = base.clone();
                t[k.as_str()] = Value::Array(vec![el.clone()]);
                if ok(&t) {
                    kept.push(el.clone());
                } else {
                    dropped.push(format!("{}[{}]", k, i));
                }
            }
            base[k.as_str()] = Value::Array(kept);
            continue;
        }
        if let (Some(sub), Some(base_sub)) = (
            v.as_object(),
            base.get(k.as_str()).and_then(|b| b.as_object()).cloned(),
        ) {
            let mut merged = base_sub;
            for (sk, sv) in sub {
                let mut t = base.clone();
                let mut m = merged.clone();
                m.insert(sk.clone(), sv.clone());
                t[k.as_str()] = Value::Object(m.clone());
                if ok(&t) {
                    merged = m;
                } else {
                    dropped.push(format!("{}.{}", k, sk));
                }
            }
            base[k.as_str()] = Value::Object(merged);
            continue;
        }
        dropped.push(k.clone());
    }
    let cfg = serde_json::from_value::<Config>(base).ok()?;
    Some((cfg, dropped))
}

/// Identity of a file on disk: (device, inode, size, mtime seconds, mtime nanoseconds).
type FileIdentity = (u64, u64, u64, i64, i64);

fn file_identity(path: &Path) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.size(), m.mtime(), m.mtime_nsec()))
}

/// Config files this run knows to be valid as they are on disk (it parsed or wrote them),
/// so the `.bak` rotation can skip re-reading and re-parsing them.
static KNOWN_GOOD: std::sync::Mutex<Vec<(PathBuf, FileIdentity)>> =
    std::sync::Mutex::new(Vec::new());

fn mark_known_good(path: &Path) {
    let Some(id) = file_identity(path) else {
        return;
    };
    if let Ok(mut v) = KNOWN_GOOD.lock() {
        v.retain(|(p, _)| p != path);
        v.push((path.to_path_buf(), id));
    }
}

fn is_known_good(path: &Path) -> bool {
    let Some(id) = file_identity(path) else {
        return false;
    };
    KNOWN_GOOD
        .lock()
        .map(|v| v.iter().any(|(p, i)| p == path && *i == id))
        .unwrap_or(false)
}

/// Keep the current config (if it is a valid config) as `<path>.bak` before it is replaced.
///
/// The current file is never modified in place (saves replace it by rename), so the backup
/// is a hard link to it: no data is copied and nothing new needs an fsync. When the file
/// system refuses hard links it falls back to a plain copy. A file this run did not parse
/// or write itself (changed behind our back) is parsed once first, so a broken file never
/// replaces a good backup.
fn backup_current_config(path: &Path) {
    if !path.is_file() {
        return;
    }
    if !is_known_good(path) {
        let Ok(raw) = std::fs::read_to_string(path) else {
            return;
        };
        if serde_json::from_str::<Config>(&raw).is_err() {
            return;
        }
    }
    let bak = backup_path(path);
    let mut os = bak.as_os_str().to_os_string();
    os.push(format!(".tmp.{}", std::process::id()));
    let tmp = PathBuf::from(os);
    let _ = std::fs::remove_file(&tmp);
    let res = (|| -> io::Result<()> {
        if std::fs::hard_link(path, &tmp).is_err() {
            std::fs::copy(path, &tmp)?;
            std::fs::File::open(&tmp)?.sync_all()?;
        }
        std::fs::rename(&tmp, &bak)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn config_saved_tx() -> &'static tokio::sync::watch::Sender<u64> {
    static TX: std::sync::OnceLock<tokio::sync::watch::Sender<u64>> = std::sync::OnceLock::new();
    TX.get_or_init(|| tokio::sync::watch::channel(0).0)
}

/// Changes after every config file written to disk: background loops (iptables sync,
/// proxy watchdogs) wake on it instead of polling the config.
pub fn config_saved_events() -> tokio::sync::watch::Receiver<u64> {
    config_saved_tx().subscribe()
}

/// Pending background saves: the newest snapshot per path, and whether the saver runs.
struct SaveQueue {
    pending: Vec<(PathBuf, Box<Config>)>,
    running: bool,
    /// Bumped whenever a queued snapshot was written (or failed), for `flush_config_saves`.
    done_seq: u64,
    queued_seq: u64,
}

static SAVE_QUEUE: std::sync::Mutex<SaveQueue> = std::sync::Mutex::new(SaveQueue {
    pending: Vec::new(),
    running: false,
    done_seq: 0,
    queued_seq: 0,
});
static SAVE_DONE: std::sync::Condvar = std::sync::Condvar::new();

/// Queue `cfg` to be written to `path` off the async runtime. A newer snapshot for the
/// same path replaces one that is still waiting, so the last change always wins.
pub fn queue_background_save(path: PathBuf, cfg: Config) {
    let mut q = SAVE_QUEUE.lock().unwrap_or_else(|e| e.into_inner());
    q.queued_seq += 1;
    q.pending.retain(|(p, _)| p != &path);
    q.pending.push((path, Box::new(cfg)));
    if q.running {
        return;
    }
    q.running = true;
    drop(q);
    let spawned = std::thread::Builder::new()
        .name("config-save".into())
        .spawn(run_background_saves);
    if spawned.is_err() {
        // No thread available: write inline rather than lose the change.
        run_background_saves();
    }
}

fn run_background_saves() {
    loop {
        let (job, seq) = {
            let mut q = SAVE_QUEUE.lock().unwrap_or_else(|e| e.into_inner());
            if q.pending.is_empty() {
                q.running = false;
                q.done_seq = q.queued_seq;
                SAVE_DONE.notify_all();
                return;
            }
            let job = q.pending.remove(0);
            (job, q.queued_seq)
        };
        // A panic in one save must not leave `running` set forever (nothing would be saved
        // again and every script start would wait 10 s).
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job.1.save_to(&job.0))) {
            Ok(Err(e)) => eprintln!("[config] could not save {}: {}", job.0.display(), e),
            Err(_) => eprintln!("[config] save of {} panicked", job.0.display()),
            Ok(Ok(())) => {}
        }
        let mut q = SAVE_QUEUE.lock().unwrap_or_else(|e| e.into_inner());
        if q.pending.is_empty() {
            q.done_seq = q.done_seq.max(seq);
        }
        SAVE_DONE.notify_all();
    }
}

/// True while a queued config save has not reached the disk yet.
pub fn saves_pending() -> bool {
    let q = SAVE_QUEUE.lock().unwrap_or_else(|e| e.into_inner());
    q.running || q.done_seq < q.queued_seq
}

/// Async wait until the saves queued so far are on disk (at most 10 s). Helper scripts read
/// `config.json`, so they run only after this.
pub async fn wait_saves() {
    if !saves_pending() {
        return;
    }
    let _ = tokio::task::spawn_blocking(|| flush_config_saves(std::time::Duration::from_secs(10)))
        .await;
}

/// Wait (up to `timeout`) until every queued config save is on disk. Used on shutdown.
pub fn flush_config_saves(timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    let mut q = SAVE_QUEUE.lock().unwrap_or_else(|e| e.into_inner());
    let target = q.queued_seq;
    while q.running || q.done_seq < target {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return false;
        }
        q = match SAVE_DONE.wait_timeout(q, left) {
            Ok((g, _)) => g,
            Err(e) => e.into_inner().0,
        };
    }
    true
}

/// fsync the directory holding `path` so a completed rename survives a power loss.
pub fn fsync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

#[cfg(test)]
mod tuning_writes_tests {
    use super::*;

    const ORIG: &str = "net/ipv4/tcp_congestion_control=cubic\nnet/ipv4/tcp_fastopen=1\n\
                        net/ipv4/tcp_mtu_probing=1\nnet/core/default_qdisc=fq_codel\n";

    fn value<'a>(w: &'a [(String, String)], key: &str) -> Option<&'a str> {
        w.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    #[test]
    fn toggles_on_set_the_tuned_values() {
        let w = tuning_writes(&TuningConfig::default(), ORIG, true);
        assert_eq!(value(&w, "net/ipv4/tcp_congestion_control"), Some("bbr"));
        assert_eq!(value(&w, "net/ipv4/tcp_fastopen"), Some("1"));
        assert_eq!(value(&w, "net/ipv4/tcp_mtu_probing"), Some("0"));
        assert_eq!(value(&w, "net/core/netdev_max_backlog"), Some("4096"));
        assert_eq!(value(&w, "net/core/default_qdisc"), None);
    }

    #[test]
    fn toggles_off_restore_the_original_values() {
        let t = TuningConfig {
            tcp_bbr: false,
            tcp_fastopen: false,
            tcp_low_latency: false,
            ..Default::default()
        };
        let w = tuning_writes(&t, ORIG, true);
        assert_eq!(value(&w, "net/ipv4/tcp_congestion_control"), Some("cubic"));
        assert_eq!(value(&w, "net/ipv4/tcp_fastopen"), Some("1"));
        assert_eq!(value(&w, "net/ipv4/tcp_mtu_probing"), Some("1"));
        assert_eq!(value(&w, "net/core/default_qdisc"), Some("fq_codel"));
        // Keys without a saved value are not touched.
        assert_eq!(value(&w, "net/ipv4/tcp_slow_start_after_idle"), None);
        // BBR missing from the kernel: the original algorithm.
        let w = tuning_writes(&TuningConfig::default(), ORIG, false);
        assert_eq!(value(&w, "net/ipv4/tcp_congestion_control"), Some("cubic"));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn icon_key_is_kept_and_separate_from_the_token() {
        let dir = std::env::temp_dir().join(format!("iha-iconkey-{}", std::process::id()));
        let path = dir.join("icon_key");
        let k = super::regenerate_webui_token(&path);
        assert!(super::valid_token(&k));
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), k);
        std::fs::write(&path, "damaged").unwrap();
        let k2 = super::regenerate_webui_token(&path);
        assert_ne!(k, k2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn webui_token_file_is_replaced_whole() {
        let dir = std::env::temp_dir().join(format!("iha-token-{}", std::process::id()));
        let path = dir.join("webui_token");
        let t = super::regenerate_webui_token(&path);
        assert_eq!(std::fs::read_to_string(&path).unwrap().trim(), t);
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["webui_token".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_real_browsers_are_auto_selected() {
        let view = super::parse_activity_packages(
            "    com.android.chrome/com.google.android.apps.chrome.IntentDispatcher\n    io.github.muntashirakon.AppManager/.intercept.ActivityInterceptor\n",
        );
        let browsers = super::parse_activity_packages(
            "    com.android.chrome/com.google.android.apps.chrome.Main\n    org.mozilla.firefox/org.mozilla.fenix.IntentReceiverActivity\n",
        );
        assert_eq!(
            super::only_browsers(view.clone(), &browsers),
            vec!["com.android.chrome".to_string()]
        );
        assert_eq!(super::only_browsers(view.clone(), &[]), view);
    }

    #[test]
    fn unknown_settings_from_a_newer_version_survive_a_save() {
        let raw = r#"{"enabled":true,"future_feature":{"on":true,"n":3},"future_flag":false}"#;
        let cfg: super::Config = serde_json::from_str(raw).unwrap();
        assert_eq!(
            cfg.extra.get("future_flag"),
            Some(&serde_json::json!(false))
        );
        let out: serde_json::Value = serde_json::to_value(&cfg).unwrap();
        assert_eq!(out["future_feature"]["n"], serde_json::json!(3));
        assert_eq!(out["enabled"], serde_json::json!(true));
        // Known fields never end up in `extra`.
        assert!(!cfg.extra.contains_key("enabled"));
        let plain = serde_json::to_value(super::Config::default()).unwrap();
        assert!(plain.get("extra").is_none());
    }

    #[test]
    fn sysctl_snapshot_round_trip() {
        let snap = super::sysctl_snapshot(|k| match k {
            "net/ipv4/tcp_congestion_control" => Some("cubic\n".into()),
            "net/ipv4/tcp_ecn" => Some("2".into()),
            "net/ipv4/tcp_sack" => Some("".into()),
            _ => None,
        });
        assert_eq!(
            snap,
            "net/ipv4/tcp_congestion_control=cubic\nnet/ipv4/tcp_ecn=2\n"
        );
        assert_eq!(super::snapshot_value(&snap, "net/ipv4/tcp_ecn"), Some("2"));
        assert_eq!(
            super::snapshot_value(&snap, "net/ipv4/tcp_congestion_control"),
            Some("cubic")
        );
        assert_eq!(super::snapshot_value(&snap, "net/ipv4/tcp_sack"), None);
        assert_eq!(super::snapshot_value(&snap, "net/ipv4/tcp"), None);
    }

    use super::*;

    #[test]
    fn performance_limits_are_clamped() {
        let mut c = Config::default();
        assert_eq!(
            (
                c.html_buffer_mb,
                c.max_filtered_conns,
                c.us_parallel_requests,
                c.watchdog_checks
            ),
            (64, 512, 6, 2)
        );
        c.merge_json(&serde_json::json!({
            "html_buffer_mb": 1, "max_filtered_conns": 99999, "us_parallel_requests": 4, "watchdog_checks": 50
        }))
        .unwrap();
        assert_eq!(
            (
                c.html_buffer_mb,
                c.max_filtered_conns,
                c.us_parallel_requests,
                c.watchdog_checks
            ),
            (8, 2048, 4, 10)
        );
        assert!(c
            .merge_json(&serde_json::json!({ "watchdog_checks": "x" }))
            .is_err());
    }

    #[test]
    fn advanced_settings_are_checked_and_normalized() {
        let mut c = Config::default();
        assert_eq!(
            (c.blocked_ttl, c.local_names_to_network, c.validate_upstream),
            (60, true, true)
        );
        c.merge_json(&serde_json::json!({
            "blocked_ttl": 999999, "block_ip4": " 10.0.0.9 ", "block_ip6": "",
            "bootstrap_dns": "9.9.9.9 , [2620:fe::fe]:53", "fallback_domains": ["*.Corp.Example.", "corp.example"],
            "never_filter_ranges": ["10.8.0.0/16", "fd00::/8", "1.2.3.4"], "https_extra_ports": [8443, 8080, 8080]
        })).unwrap();
        assert_eq!(c.blocked_ttl, 86_400);
        assert_eq!(c.block_ip4, "10.0.0.9");
        assert_eq!(c.bootstrap_dns, "9.9.9.9, [2620:fe::fe]:53");
        assert_eq!(c.fallback_domains, vec!["corp.example"]);
        assert_eq!(
            c.never_filter_ranges,
            vec!["10.8.0.0/16", "fd00::/8", "1.2.3.4/32"]
        );
        assert_eq!(c.https_extra_ports, vec![8080, 8443]);
        c.merge_json(&serde_json::json!({"https_skip_domains": ["MyBank.com, cdn.example.net", "mybank.com"]}))
            .unwrap();
        assert_eq!(c.https_skip_domains, vec!["mybank.com", "cdn.example.net"]);
        for bad in [
            serde_json::json!({"block_ip4": "::1"}),
            serde_json::json!({"block_ip6": "1.2.3.4"}),
            serde_json::json!({"bootstrap_dns": "dns.google"}),
            serde_json::json!({"fallback_domains": ["bad name"]}),
            serde_json::json!({"https_skip_domains": ["bank/example"]}),
            serde_json::json!({"never_filter_ranges": ["10.0.0.0/33"]}),
            serde_json::json!({"https_extra_ports": [443]}),
            serde_json::json!({"https_extra_ports": [0]}),
        ] {
            let before = serde_json::to_string(&c).unwrap();
            assert!(c.merge_json(&bad).is_err(), "{bad}");
            assert_eq!(serde_json::to_string(&c).unwrap(), before);
        }
        // Old configs without the keys load with the defaults.
        let old: Config = serde_json::from_str("{}").unwrap();
        assert_eq!(
            (old.blocked_ttl, old.local_names_to_network, old.block_ech),
            (60, true, false)
        );
    }

    fn tmp_cfg_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "iha-cfg-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_config_parse_error_never_loses_user_settings() {
        // Review filter #1: one out-of-range field used to replace the config with defaults.
        let dir = tmp_cfg_dir("corrupt");
        let path = dir.join("config.json");
        let cfg = Config {
            custom_block: vec!["||mine.example^".to_string()],
            custom_allow: vec!["keep.example".to_string()],
            ..Config::default()
        };
        cfg.save_to(&path).unwrap();
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        v["dns_port"] = serde_json::json!(70000);
        v["filter_lists"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"name": 5, "url": "x"}));
        let bad = serde_json::to_string(&v).unwrap();
        std::fs::write(&path, &bad).unwrap();

        let loaded = Config::load_or_recover(&path);
        assert_eq!(loaded.custom_block, vec!["||mine.example^".to_string()]);
        assert_eq!(loaded.custom_allow, vec!["keep.example".to_string()]);
        assert_eq!(loaded.dns_port, default_dns_port());
        assert_eq!(loaded.filter_lists.len(), cfg.filter_lists.len());
        // The broken original is kept verbatim.
        let corrupt: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("config.json.corrupt-")
            })
            .collect();
        assert_eq!(corrupt.len(), 1);
        assert_eq!(std::fs::read_to_string(corrupt[0].path()).unwrap(), bad);
        // The repaired file on disk still has the user's rules.
        let disk = Config::load_from(&path).unwrap();
        assert_eq!(disk.custom_block, vec!["||mine.example^".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_config_truncated_json_restores_backup() {
        let dir = tmp_cfg_dir("trunc");
        let path = dir.join("config.json");
        let mut cfg = Config {
            custom_block: vec!["first.example".to_string()],
            ..Config::default()
        };
        cfg.save_to(&path).unwrap();
        cfg.custom_block.push("second.example".to_string());
        cfg.save_to(&path).unwrap(); // .bak now holds the first save
        assert!(backup_path(&path).is_file());
        let raw = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, &raw[..raw.len() / 2]).unwrap();
        let loaded = Config::load_or_recover(&path);
        assert_eq!(loaded.custom_block, vec!["first.example".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_config_missing_file_restores_backup_and_save_blocking() {
        let dir = tmp_cfg_dir("missing");
        let path = dir.join("config.json");
        let cfg = Config {
            custom_allow: vec!["a.example".to_string()],
            ..Config::default()
        };
        cfg.save_to(&path).unwrap();
        cfg.save_to(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let loaded = Config::load_or_recover(&path);
        assert_eq!(loaded.custom_allow, vec!["a.example".to_string()]);
        assert!(path.is_file());
        // A blocked path is never written.
        let other = dir.join("blocked.json");
        block_config_saves(&other, "test");
        assert!(Config::default().save_to(&other).is_err());
        assert!(!other.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn module_prop_is_rewritten_only_when_text_changes() {
        use std::os::unix::fs::MetadataExt;
        let dir = tmp_cfg_dir("prop");
        let path = dir.join("module.prop");
        std::fs::write(&path, "id=ihateads\ndescription=old\n").unwrap();
        // "Stopped" text has no live counters, so parallel tests cannot change it.
        update_module_prop_status_at(&path, false, false, false, 0, 0).unwrap();
        let ino = std::fs::metadata(&path).unwrap().ino();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("description=") && !text.contains("description=old"));
        update_module_prop_status_at(&path, false, false, false, 0, 0).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            ino,
            "same text: not rewritten"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        update_module_prop_status_at(&path, true, true, false, 1234, 2048).unwrap();
        assert_ne!(std::fs::read_to_string(&path).unwrap(), text);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn background_save_is_flushed_and_rotates_backup() {
        let dir = tmp_cfg_dir("bgsave");
        let path = dir.join("config.json");
        let first = Config {
            custom_block: vec!["one.example".to_string()],
            ..Config::default()
        };
        queue_background_save(path.clone(), first);
        assert!(flush_config_saves(std::time::Duration::from_secs(10)));
        assert!(!saves_pending());
        let mut cfg = Config::load_from(&path).unwrap();
        assert_eq!(cfg.custom_block, vec!["one.example".to_string()]);
        // Several quick saves coalesce; the newest snapshot wins.
        for i in 0..5 {
            cfg.custom_block = vec![format!("n{}.example", i)];
            queue_background_save(path.clone(), cfg.clone());
        }
        assert!(flush_config_saves(std::time::Duration::from_secs(10)));
        assert_eq!(
            Config::load_from(&path).unwrap().custom_block,
            vec!["n4.example".to_string()]
        );
        // The backup is a valid earlier config.
        assert!(Config::load_from(&backup_path(&path)).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn backup_never_takes_a_file_changed_behind_our_back() {
        let dir = tmp_cfg_dir("bakguard");
        let path = dir.join("config.json");
        let mut cfg = Config {
            custom_allow: vec!["first.example".to_string()],
            ..Config::default()
        };
        cfg.save_to(&path).unwrap();
        cfg.custom_allow = vec!["second.example".to_string()];
        cfg.save_to(&path).unwrap();
        assert_eq!(
            Config::load_from(&backup_path(&path)).unwrap().custom_allow,
            vec!["first.example".to_string()]
        );
        // Broken in place by something else: the next save must not back it up.
        std::fs::write(&path, b"{ broken").unwrap();
        cfg.custom_allow = vec!["third.example".to_string()];
        cfg.save_to(&path).unwrap();
        assert_eq!(
            Config::load_from(&backup_path(&path)).unwrap().custom_allow,
            vec!["first.example".to_string()]
        );
        // A good file written by this run is backed up without re-reading it, and the
        // backup is not affected by later saves.
        cfg.custom_allow = vec!["fourth.example".to_string()];
        cfg.save_to(&path).unwrap();
        assert_eq!(
            Config::load_from(&backup_path(&path)).unwrap().custom_allow,
            vec!["third.example".to_string()]
        );
        assert_eq!(
            Config::load_from(&path).unwrap().custom_allow,
            vec!["fourth.example".to_string()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn save_inside_runtime_does_not_block_and_wait_saves_flushes() {
        let dir = tmp_cfg_dir("asyncsave");
        let path = dir.join("config.json");
        let cfg = Config {
            custom_block: vec!["async.example".to_string()],
            ..Config::default()
        };
        queue_background_save(path.clone(), cfg);
        wait_saves().await;
        assert!(!saves_pending());
        assert_eq!(
            Config::load_from(&path).unwrap().custom_block,
            vec!["async.example".to_string()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_removed_presets_stay_removed() {
        // Review filter #14.
        let mut cfg = Config::default();
        assert!(cfg.merge_default_lists());
        let n = cfg.filter_lists.len();
        cfg.filter_lists
            .retain(|l| l.name != "AdGuard DNS Filter" && l.name != "EasyList");
        assert!(!cfg.merge_default_lists());
        assert!(!cfg.merge_default_userscripts());
        assert_eq!(cfg.filter_lists.len(), n - 2);
        // A config from before the tombstones still gets missing presets once.
        let mut old = Config::default();
        old.known_preset_lists.clear();
        old.filter_lists
            .retain(|l| l.name != "AdGuard DNS Filter" && l.name != "EasyList");
        assert!(old.merge_default_lists());
        assert_eq!(old.filter_lists.len(), n);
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

        // New defaults (e.g. HaGeZi Multi Ultimate, the web filter lists) were added
        assert!(cfg.filter_lists.iter().any(|l| l
            .url
            .contains("hagezi/dns-blocklists@latest/adblock/ultimate.txt")
            && l.enabled));
        for (url, on) in [
            ("uAssets/master/filters/filters.txt", true),
            ("uAssets/master/filters/quick-fixes.txt", false),
            ("easylist.to/easylist/easylist.txt", false),
            ("easylist.to/easylist/easyprivacy.txt", false),
            ("annoyances-cookies.txt", true),
            ("annoyances-others.txt", true),
            ("brave-cookie-specific.txt", true),
            ("master/brave-unbreak.txt", true),
        ] {
            let l = cfg
                .filter_lists
                .iter()
                .find(|l| l.url.contains(url))
                .unwrap();
            assert_eq!((l.enabled, l.category.as_str()), (on, "web"), "{url}");
        }
        assert!(!cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("filters/11_optimized.txt")));
    }

    #[test]
    fn v131_default_lists_match_the_old_defaults() {
        let on: Vec<String> = default_filter_lists()
            .into_iter()
            .filter(|l| l.enabled)
            .map(|l| l.name)
            .collect();
        for n in [
            "AdGuard DNS Filter",
            "HaGeZi Multi Ultimate",
            "HaGeZi Pop-Up Ads",
            "uBO Filters",
            "uBO Privacy",
            "Brave Unbreak",
        ] {
            assert!(on.iter().any(|x| x == n), "{n} should be on");
        }
        for n in [
            "HaGeZi Multi Normal",
            "HaGeZi Multi Pro",
            "OISD Small",
            "OISD Big",
            "StevenBlack Unified Hosts",
            "HaGeZi Pro++",
            "HaGeZi Light",
            "EasyList",
            "EasyPrivacy",
            "uBO Quick Fixes",
            "Brave Specific",
        ] {
            assert!(!on.iter().any(|x| x == n), "{n} should be off");
        }
    }

    #[test]
    fn v131_old_browser_presets_move_to_the_web_filters_once() {
        let old = |url: &str, enabled: bool, category: &str| FilterList {
            name: url.rsplit('/').next().unwrap().to_string(),
            url: url.to_string(),
            enabled,
            category: category.to_string(),
            last_updated: 5,
            rule_count: 9,
        };
        let us = |id: &str, url: &str| UserScript {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            domains: vec!["*".to_string()],
            source_url: url.to_string(),
            ..Default::default()
        };
        let mut cfg = Config {
            filter_lists: vec![
                // Untouched former presets: removed.
                old("https://filters.adtidy.org/android/filters/2_optimized.txt", true, "cosmetic"),
                old("https://ublockorigin.github.io/uAssets/filters/quick-fixes.txt", false, "cosmetic"),
                // Switched by the user: kept, now a web list.
                old("https://filters.adtidy.org/android/filters/14_optimized.txt", false, "annoyances"),
                old("https://filters.adtidy.org/android/filters/4_optimized.txt", true, "cosmetic"),
                // Same URL as a web list: new default unless the user had changed it.
                old("https://easylist.to/easylist/easylist.txt", false, "cosmetic"),
                old("https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/annoyances-others.txt", true, "annoyances"),
                old("https://easylist.to/easylist/easyprivacy.txt", true, "privacy"),
                // DNS lists and the user's own lists stay as they are.
                old("https://small.oisd.nl/domainswild2", true, "dns"),
                old("https://lists.example/mine.txt", true, "custom"),
            ],
            userscripts: vec![
                us("adguard-extra", "https://userscripts.adtidy.org/release/adguard-extra/1.0/adguard-extra.user.js"),
                us("yt-downloader", "https://greasyfork.org/scripts/1/code/x.user.js"),
            ],
            known_preset_lists: vec!["x".to_string()],
            web_filters_migrated: false,
            ..Config::default()
        };
        assert!(cfg.migrate_web_filters());
        assert!(!cfg.migrate_web_filters());
        let get = |c: &Config, u: &str| {
            c.filter_lists
                .iter()
                .find(|l| l.url.contains(u))
                .map(|l| (l.enabled, l.category.clone()))
        };
        assert_eq!(get(&cfg, "/2_optimized"), None);
        assert_eq!(
            get(&cfg, "ublockorigin.github.io/uAssets/filters/quick-fixes"),
            None
        );
        assert_eq!(get(&cfg, "/14_optimized"), Some((false, "web".into())));
        assert_eq!(get(&cfg, "/4_optimized"), Some((true, "web".into())));
        assert_eq!(get(&cfg, "easylist.txt"), Some((false, "web".into())));
        assert_eq!(get(&cfg, "annoyances-others"), Some((true, "web".into())));
        assert_eq!(get(&cfg, "easyprivacy"), Some((true, "web".into())));
        assert_eq!(get(&cfg, "oisd"), Some((true, "dns".into())));
        assert_eq!(get(&cfg, "mine.txt"), Some((true, "custom".into())));
        // Former built-in script switched off (kept), the user's own script untouched.
        assert!(
            !cfg.userscripts
                .iter()
                .find(|u| u.id == "adguard-extra")
                .unwrap()
                .enabled
        );
        assert!(
            cfg.userscripts
                .iter()
                .find(|u| u.id == "yt-downloader")
                .unwrap()
                .enabled
        );
        // The web filter presets are offered next.
        assert!(cfg.merge_default_lists());
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("uAssets/master/filters/quick-fixes.txt") && !l.enabled));
        // A fresh config needs no move.
        assert!(!Config::default().migrate_web_filters());
    }

    #[test]
    fn clean_install_enables_exactly_the_old_default_lists() {
        // Owner rule: a clean install switches on only the lists that were on in v1.0.130.
        let mut want = vec![
            "AdGuard DNS Filter",
            "HaGeZi Multi Ultimate",
            "HaGeZi Pop-Up Ads",
            "HaGeZi Native Tracker: OPPO / Realme / OnePlus",
            "uBO Filters",
            "uBO Filters 2020",
            "uBO Filters 2021",
            "uBO Filters 2022",
            "uBO Filters 2023",
            "uBO Filters 2024",
            "uBO Filters 2025",
            "uBO Filters 2026",
            "uBO Filters \u{2013} General",
            "uBO Badware Risks",
            "uBO Privacy",
            "uBO Annoyances \u{2013} Cookies",
            "uBO Annoyances \u{2013} Popups/Overlays",
            "Fanboy Cookie Monster",
            "Brave Cookie Specific",
            "Brave Unbreak",
        ];
        want.sort_unstable();
        let mut cfg = Config::default();
        cfg.migrate_web_filters();
        cfg.merge_default_lists();
        let mut on: Vec<&str> = cfg
            .filter_lists
            .iter()
            .filter(|l| l.enabled)
            .map(|l| l.name.as_str())
            .collect();
        on.sort_unstable();
        assert_eq!(on, want);
    }

    #[test]
    fn v131_old_default_on_presets_switched_off_stay_off_under_new_urls() {
        let mut cfg = Config {
            filter_lists: vec![FilterList {
                name: "uBlock filters".to_string(),
                url: "https://ublockorigin.github.io/uAssets/filters/filters.txt".to_string(),
                enabled: false,
                category: "cosmetic".to_string(),
                last_updated: 1,
                rule_count: 1,
            }],
            known_preset_lists: vec![
                "https://ublockorigin.github.io/uAssets/filters/filters.txt".to_string()
            ],
            web_filters_migrated: false,
            ..Config::default()
        };
        assert!(cfg.migrate_web_filters());
        cfg.merge_default_lists();
        for part in [
            "filters.txt",
            "filters-2020.txt",
            "filters-2026.txt",
            "filters-general.txt",
        ] {
            let u = format!(
                "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/{part}"
            );
            let l: Vec<&FilterList> = cfg.filter_lists.iter().filter(|l| l.url == u).collect();
            assert_eq!(l.len(), 1, "{part}");
            assert!(!l[0].enabled, "{part} must stay off");
        }
        // Lists the user had not switched off still get their default.
        assert!(cfg
            .filter_lists
            .iter()
            .any(|l| l.url.ends_with("master/filters/privacy.txt") && l.enabled));
    }

    #[test]
    fn v131_backup_import_from_old_version_is_migrated() {
        let mut cfg = Config::default();
        let mut old = serde_json::to_value(Config {
            filter_lists: vec![FilterList {
                name: "AdGuard Base".to_string(),
                url: "https://filters.adtidy.org/android/filters/2_optimized.txt".to_string(),
                enabled: true,
                category: "cosmetic".to_string(),
                last_updated: 1,
                rule_count: 1,
            }],
            ..Config::default()
        })
        .unwrap();
        old.as_object_mut().unwrap().remove("web_filters_migrated");
        cfg.merge_json(&old).unwrap();
        assert!(cfg.web_filters_migrated);
        assert!(!cfg
            .filter_lists
            .iter()
            .any(|l| l.url.contains("2_optimized")));
        // A normal WebUI save with the key present is not touched.
        let mut cfg2 = Config::default();
        let v = serde_json::to_value(&cfg2).unwrap();
        cfg2.merge_json(&v).unwrap();
        assert_eq!(
            cfg2.filter_lists.len(),
            Config::default().filter_lists.len()
        );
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
        let extra = vec![
            "com.custom.browser".to_string(),
            "org.mozilla.firefox".to_string(),
        ];
        let matched = match_browser_uids(pm_out, &extra);
        let pkgs: Vec<&str> = matched.iter().map(|(p, _)| p.as_str()).collect();
        let uids: Vec<u32> = matched.iter().map(|(_, u)| *u).collect();
        assert_eq!(
            pkgs,
            vec![
                "com.android.chrome",
                "com.brave.browser",
                "com.custom.browser"
            ]
        );
        assert_eq!(uids, vec![10189, 10431, 10500]);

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

        write_module_description_at(&tmp, STARTING_DESCRIPTION).unwrap();
        let starting = std::fs::read_to_string(&tmp).unwrap();
        assert!(starting.contains("versionCode=110\n"));
        assert!(starting.contains("description=[🔄 Starting]"));
        assert!(!starting.contains("Stopped"));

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
    fn list_update_schedule_defaults_and_migration() {
        // Issue #26: defaults keep the old behaviour (24 h, any time, any network).
        let d = Config::default();
        assert_eq!(d.list_update_interval_hours, 24);
        assert_eq!(d.list_update_time, "");
        assert!(!d.list_update_wifi_only);
        // A pre-1.0.125 config without the keys loads with the defaults ...
        let old: Config =
            serde_json::from_str(r#"{"enabled": true, "custom_block": ["a.example"]}"#).unwrap();
        assert_eq!(old.list_update_interval_hours, 24);
        assert_eq!(old.list_update_time, "");
        assert!(!old.list_update_wifi_only);
        // ... and load_or_recover writes them back, normalising bad hand edits.
        let dir = tmp_cfg_dir("lsched");
        let path = dir.join("config.json");
        std::fs::write(
            &path,
            r#"{"enabled": true, "list_update_interval_hours": 5, "list_update_time": "4:7"}"#,
        )
        .unwrap();
        let loaded = Config::load_or_recover(&path);
        assert_eq!(loaded.list_update_interval_hours, 24);
        assert_eq!(loaded.list_update_time, "");
        let disk: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(disk["list_update_interval_hours"], 24);
        assert_eq!(disk["list_update_wifi_only"], false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_download_concurrency_default_and_clamp() {
        assert_eq!(Config::default().list_download_concurrency, 3);
        let old: Config =
            serde_json::from_str(r#"{"enabled": true, "custom_block": ["a.example"]}"#).unwrap();
        assert_eq!(old.list_download_concurrency, 3);
        assert_eq!(clamp_list_download_concurrency(0), 1);
        assert_eq!(clamp_list_download_concurrency(1), 1);
        assert_eq!(clamp_list_download_concurrency(7), 7);
        assert_eq!(clamp_list_download_concurrency(10), 10);
        assert_eq!(clamp_list_download_concurrency(11), 10);
        assert_eq!(clamp_list_download_concurrency(u64::MAX), 10);
        let mut cfg = Config::default();
        cfg.merge_json(&serde_json::json!({ "list_download_concurrency": 6 }))
            .unwrap();
        assert_eq!(cfg.list_download_concurrency, 6);
        cfg.merge_json(&serde_json::json!({ "list_download_concurrency": 50 }))
            .unwrap();
        assert_eq!(cfg.list_download_concurrency, 10);
        cfg.merge_json(&serde_json::json!({ "list_download_concurrency": 0 }))
            .unwrap();
        assert_eq!(cfg.list_download_concurrency, 1);
        cfg.merge_json(&serde_json::json!({ "list_download_concurrency": -4 }))
            .unwrap();
        assert_eq!(cfg.list_download_concurrency, 1);
        cfg.merge_json(&serde_json::json!({ "list_download_concurrency": 99_999_999_999u64 }))
            .unwrap();
        assert_eq!(cfg.list_download_concurrency, 10);
        for bad in [
            serde_json::json!("4"),
            serde_json::json!(2.5),
            serde_json::json!(null),
        ] {
            assert!(cfg
                .merge_json(&serde_json::json!({ "list_download_concurrency": bad }))
                .is_err());
        }
        assert_eq!(cfg.list_download_concurrency, 10);
        // A bad value on disk is brought back into range.
        cfg.list_download_concurrency = 0;
        assert!(cfg.normalize_list_update());
        assert_eq!(cfg.list_download_concurrency, 1);
        assert!(!cfg.normalize_list_update());
    }

    #[test]
    fn list_update_schedule_validation() {
        assert_eq!(parse_list_update_time(""), Some(None));
        assert_eq!(parse_list_update_time("  "), Some(None));
        assert_eq!(parse_list_update_time("04:00"), Some(Some(240)));
        assert_eq!(parse_list_update_time("4:30"), Some(Some(270)));
        assert_eq!(parse_list_update_time("23:59"), Some(Some(1439)));
        for bad in [
            "24:00", "12:60", "12", "1:2", "aa:bb", "-1:00", "12:00:00", "+1:00", "123:00",
        ] {
            assert_eq!(parse_list_update_time(bad), None, "{bad}");
        }
        assert_eq!(normalize_list_update_time("4:30"), "04:30");
        assert_eq!(normalize_list_update_time("bad"), "");
        for h in [0, 6, 12, 24, 72, 168] {
            assert_eq!(normalize_list_update_interval(h), h);
        }
        assert_eq!(normalize_list_update_interval(1), 24);
        assert_eq!(normalize_list_update_interval(48), 24);

        let mut cfg = Config::default();
        cfg.merge_json(&serde_json::json!({
            "list_update_interval_hours": 6, "list_update_time": "4:05", "list_update_wifi_only": true
        }))
        .unwrap();
        assert_eq!(cfg.list_update_interval_hours, 6);
        assert_eq!(cfg.list_update_time, "04:05");
        assert!(cfg.list_update_wifi_only);
        cfg.merge_json(
            &serde_json::json!({ "list_update_interval_hours": 0, "list_update_time": "" }),
        )
        .unwrap();
        assert_eq!(cfg.list_update_interval_hours, 0);
        assert_eq!(cfg.list_update_time, "");
        // Invalid values are refused and leave the config untouched.
        for bad in [
            serde_json::json!({ "list_update_interval_hours": 5 }),
            serde_json::json!({ "list_update_interval_hours": "24" }),
            serde_json::json!({ "list_update_interval_hours": -6 }),
            serde_json::json!({ "list_update_time": "25:00" }),
            serde_json::json!({ "list_update_time": 400 }),
        ] {
            assert!(cfg.merge_json(&bad).is_err(), "{bad}");
        }
        assert_eq!(cfg.list_update_interval_hours, 0);
        // Reset to defaults goes back to 24 h.
        cfg.reset_to_defaults(true);
        assert_eq!(cfg.list_update_interval_hours, 24);
        assert!(!cfg.list_update_wifi_only);
    }

    #[test]
    fn test_tuning_defaults_clamping_and_reset() {
        let mut cfg = Config::default();
        assert_eq!(cfg.tuning.wg_mtu, 1420);
        assert!(cfg.tuning.tcp_bbr);
        assert!(cfg.tuning.tcp_fastopen);
        assert!(cfg.tuning.tcp_low_latency);
        assert!(cfg.tuning.block_ipv6_on_v4_vpn);
        assert_eq!(cfg.tuning.dns_timeout_ms, 2500);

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
        assert!(!cfg.block_doh_bypass);
        assert!(!cfg.strict_encrypted_dns);
        assert!(cfg.app_rules.is_empty());
        assert_eq!(cfg.stats_retention_days, 0);
        assert_eq!(cfg.webui_idle_minutes, 15);
        assert!(domain_matches("example.com", "a.Example.COM."));
        assert!(domain_matches("example.com", "example.com"));
        assert!(!domain_matches("example.com", "badexample.com"));
        assert!(!domain_matches("", "example.com"));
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
        assert!(Config::default().anti_adblock_enabled);
        assert!(Config::default().collapse_empty_ads);
        assert!(Config::default().cookie_auto_reject);
        let mut c = Config::default();
        c.merge_json(
            &serde_json::json!({"focus_mode": {"uids": [10100, 99, 10100, 10200],
            "sched_days": 255, "sched_start": 5000, "sched_end": 60, "until": u64::MAX}}),
        )
        .unwrap();
        assert_eq!(c.focus_mode.uids, vec![10100, 10200]);
        assert_eq!(
            (
                c.focus_mode.sched_days,
                c.focus_mode.sched_start,
                c.focus_mode.sched_end
            ),
            (127, 1439, 60)
        );
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(c.focus_mode.until <= now + 86_400 + 5);
        let old: Config = serde_json::from_str("{}").unwrap();
        assert!(
            old.cookie_auto_reject,
            "configs from before 1.0.147 get the default"
        );
        assert_eq!(old.focus_mode, FocusMode::default());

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
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "NXDOMAIN" }))
            .unwrap();
        assert_eq!(cfg.dns_block_mode, "nxdomain");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "invalid" }))
            .unwrap();
        assert_eq!(cfg.dns_block_mode, "null_ip");
        cfg.merge_json(&serde_json::json!({ "dns_block_mode": "nodata" }))
            .unwrap();
        assert_eq!(cfg.dns_block_mode, "nodata");
        cfg.reset_to_defaults(true);
        assert_eq!(cfg.dns_block_mode, "null_ip");
    }

    #[test]
    fn test_webui_token_valid_format() {
        assert!(valid_token("0123456789abcdef0123456789ABCDEF"));
        assert!(!valid_token("0123456789abcdef"));
        assert!(!valid_token("0123456789abcdef0123456789abcdeg"));
        assert_eq!(generate_webui_token().len(), 32);
        assert_ne!(generate_webui_token(), generate_webui_token());
    }

    #[test]
    fn test_webui_token_is_stable_and_valid() {
        let t1 = webui_token();
        let t2 = webui_token();
        assert_eq!(t1, t2);
        assert_eq!(t1.len(), 32);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // ---- issue #17: system CA trust toggle ----

    #[test]
    fn test_system_ca_trust_defaults_on_for_existing_configs() {
        // A config written before #17 has no key: existing users keep CA injection + MITM.
        let cfg: Config =
            serde_json::from_str(r#"{"enabled": true, "https_mitm_enabled": true}"#).unwrap();
        assert!(cfg.system_ca_trust);
        assert!(cfg.https_mitm_effective());
        assert!(Config::default().system_ca_trust);
        let v = serde_json::to_value(Config::default()).unwrap();
        assert_eq!(v["system_ca_trust"], serde_json::json!(true));
    }

    #[test]
    fn test_system_ca_trust_off_disables_mitm_but_keeps_choice() {
        let mut cfg = Config {
            https_mitm_enabled: true,
            ..Config::default()
        };
        cfg.merge_json(&serde_json::json!({ "system_ca_trust": false }))
            .unwrap();
        assert!(!cfg.system_ca_trust);
        assert!(!cfg.ca_trust_effective());
        assert!(
            !cfg.https_mitm_effective(),
            "MITM must be off without a trusted CA"
        );
        assert!(
            cfg.https_mitm_enabled,
            "the user's MITM choice is kept for later"
        );
        // DNS / firewall settings are untouched.
        assert!(cfg.enabled);
        cfg.merge_json(&serde_json::json!({ "system_ca_trust": true }))
            .unwrap();
        assert!(cfg.https_mitm_effective());
        cfg.https_mitm_enabled = false;
        assert!(!cfg.https_mitm_effective());
    }

    #[test]
    fn test_system_ca_trust_round_trip_and_top_level_key() {
        let dir = tmp_cfg_dir("catrust");
        let path = dir.join("config.json");
        let cfg = Config {
            system_ca_trust: false,
            ..Config::default()
        };
        cfg.save_to(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        // The shell scripts read it as a top-level JSON scalar (no jq on Android).
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["system_ca_trust"], serde_json::json!(false));
        assert!(raw.contains("\"system_ca_trust\": false"));
        let back = Config::load_from(&path).unwrap();
        assert!(!back.system_ca_trust);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_trust_user_certs_defaults_off_and_round_trips() {
        // Configs written before v1.0.127 have no key: user certificates stay untrusted.
        let old: Config =
            serde_json::from_str(r#"{"enabled": true, "system_ca_trust": true}"#).unwrap();
        assert!(!old.trust_user_certs);
        assert!(!Config::default().trust_user_certs);
        let mut cfg = Config::default();
        cfg.merge_json(&serde_json::json!({ "trust_user_certs": true }))
            .unwrap();
        assert!(cfg.trust_user_certs);
        let raw = serde_json::to_string_pretty(&cfg).unwrap();
        assert!(
            raw.contains("\"trust_user_certs\": true"),
            "top-level key for cacert.sh"
        );
        let back: Config = serde_json::from_str(&raw).unwrap();
        assert!(back.trust_user_certs);
        // A reset keeps the choice either way.
        cfg.reset_to_defaults(true);
        assert!(cfg.trust_user_certs);
    }

    #[test]
    fn test_reset_keeps_system_ca_trust_opt_out() {
        let mut cfg = Config {
            system_ca_trust: false,
            https_mitm_enabled: false,
            ..Config::default()
        };
        cfg.reset_to_defaults(true);
        assert!(
            !cfg.system_ca_trust,
            "reset must not silently re-install the CA"
        );
        assert!(cfg.https_mitm_enabled);
        assert!(!cfg.https_mitm_effective());
    }

    #[test]
    fn test_sni_block_defaults_off_and_round_trips() {
        // Configs written before the setting existed: off, default port.
        let old: Config =
            serde_json::from_str(r#"{"enabled": true, "block_doh_bypass": true}"#).unwrap();
        assert!(!old.sni_block);
        assert_eq!(old.sni_block_port, 15356);
        assert!(!Config::default().sni_block);
        let mut cfg = Config::default();
        cfg.merge_json(&serde_json::json!({ "sni_block": true }))
            .unwrap();
        assert!(cfg.sni_block);
        let raw = serde_json::to_string_pretty(&cfg).unwrap();
        assert!(
            raw.contains("\"sni_block\": true"),
            "top-level key for iptables.sh"
        );
        assert!(raw.contains("\"sni_block_port\": 15356"));
        let back: Config = serde_json::from_str(&raw).unwrap();
        assert!(back.sni_block);
        // Port 0 would leave the listener on a random port: refused back to the default.
        cfg.merge_json(&serde_json::json!({ "sni_block_port": 0 }))
            .unwrap();
        assert_eq!(cfg.sni_block_port, 15356);
        // A settings reset turns it off like the other opt-in protection switches.
        cfg.reset_to_defaults(true);
        assert!(!cfg.sni_block);
    }

    #[test]
    fn test_filter_vpn_dns_defaults_off_and_round_trips() {
        // Issue #34: configs written before the setting existed keep DNS inside other VPNs as is.
        let old: Config = serde_json::from_str(r#"{"enabled": true}"#).unwrap();
        assert!(!old.filter_vpn_dns);
        assert!(!Config::default().filter_vpn_dns);
        let mut cfg = Config::default();
        cfg.merge_json(&serde_json::json!({ "filter_vpn_dns": true }))
            .unwrap();
        assert!(cfg.filter_vpn_dns);
        let raw = serde_json::to_string_pretty(&cfg).unwrap();
        assert!(
            raw.contains("\"filter_vpn_dns\": true"),
            "top-level key for iptables.sh"
        );
        let back: Config = serde_json::from_str(&raw).unwrap();
        assert!(back.filter_vpn_dns);
        // A wrong type is refused and leaves the config as it was.
        let before = serde_json::to_string(&cfg).unwrap();
        assert!(cfg
            .merge_json(&serde_json::json!({ "filter_vpn_dns": "yes" }))
            .is_err());
        assert_eq!(serde_json::to_string(&cfg).unwrap(), before);
        // iptables.sh reads exactly this key and only "true" turns it on.
        let ipt = include_str!("../module/scripts/iptables.sh");
        assert!(
            ipt.contains("filter_vpn_dns=*) [ \"$val\" = \"true\" ] && FILTER_VPN_DNS=\"true\" ;;")
        );
        // A settings reset turns it off like the other opt-in switches.
        cfg.reset_to_defaults(true);
        assert!(!cfg.filter_vpn_dns);
    }

    #[test]
    fn test_reset_keeps_user_data() {
        let mut cfg = Config::default();
        let defaults = cfg.filter_lists.len();
        cfg.custom_block.push("ads.example.com".to_string());
        cfg.custom_allow.push("ok.example.com".to_string());
        cfg.excluded_uids.push(10123);
        cfg.https_skip_domains.push("bank.example".to_string());
        cfg.filter_lists.push(FilterList {
            name: "Mine".to_string(),
            url: "https://example.com/mine.txt".to_string(),
            enabled: false,
            category: "custom".to_string(),
            last_updated: 0,
            rule_count: 0,
        });
        cfg.cache_size = 1024;
        cfg.reset_to_defaults(true);
        assert_eq!(cfg.cache_size, 4096);
        assert_eq!(cfg.custom_block, vec!["ads.example.com".to_string()]);
        assert_eq!(cfg.custom_allow, vec!["ok.example.com".to_string()]);
        assert_eq!(cfg.excluded_uids, vec![10123]);
        assert_eq!(cfg.https_skip_domains, vec!["bank.example".to_string()]);
        assert_eq!(cfg.filter_lists.len(), defaults + 1);
        assert!(!cfg.filter_lists.last().unwrap().enabled);
    }
}

#[cfg(test)]
mod config_rev_tests {
    #[test]
    fn config_rev_moves_on_every_bump_and_starts_at_start_time() {
        let a = super::config_rev();
        assert!(a > 1_600_000_000_000, "starts at the start time in ms");
        super::bump_config_rev();
        let b = super::config_rev();
        assert!(b > a);
    }
}

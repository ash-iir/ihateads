use crate::config::{data_dir, Config, SharedConfig};
use crate::stats::unix_now;
use flate2::read::GzDecoder;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const MAX_GLOBAL_COSMETIC: usize = 20_000;

/// Always-on cosmetic selectors for the biggest consent-management platforms (CMPs).
/// Applied first in cosmetic_css() so cookie / privacy dialogs are never crowded out
/// by the bounded generic selector cap, and keep working even if every list is
/// disabled. User exception rules (@@##) still unhide them.
const BUILTIN_CMP_SELECTORS: &[&str] = &[
    // OneTrust (used by livescience.com and most news sites)
    "#onetrust-consent-sdk",
    "#onetrust-banner-sdk",
    ".onetrust-pc-dark-filter",
    // Cookiebot
    "#CybotCookiebotDialog",
    "#CybotCookiebotDialogBodyUnderlay",
    // CookieYes / WebToffee
    ".cky-consent-container",
    ".cky-overlay",
    "#cookie-law-info-bar",
    "#cookie-notice",
    ".cookie-notice",
    // Didomi
    "#didomi-host",
    // Usercentrics
    "#usercentrics-root",
    // Quantcast Choice
    "#qc-cmp2",
    "#qc-cmp2-container",
    "#qc-cmp2-ui",
    // Sourcepoint
    ".sp_message_container",
    ".sp-fancybox-outer",
    "#sp_privacy_manager_container",
    // TrustArc / Evidon
    "#truste-consent-track",
    "#consent_blackbar",
    // Osano
    "#osano-cmp-dom",
    // Klaro!
    "#klaro",
    ".klaro",
    // WordPress CMP plugins
    "#cmplz-cookiebanner",
    "#BorlabsCookieBox",
    "#moove_gdpr_cookie_info_bar",
    // tarteaucitron
    "#tarteaucitronRoot",
    "#tarteaucitronAlertBig",
    // iubenda
    "#iubenda-cs-banner",
    // Cookie-Script
    "#cookiescript_injected",
    // Common generic wrappers
    "#cookie-banner",
    ".cookie-banner",
    ".cookie-consent",
    "#cookie-consent",
    ".cc-window",
    ".cc-banner",
    // Google Funding Choices
    ".fc-consent-root",
    ".fc-dialog-overlay",
    ".fc-dialog-container",
    // ConsentManager / CMP
    "#cmpbox",
    "#cmpbox2",
    "#cmpwrapper",
    ".cmp-root",
    // CookieHub / CookieFirst / Axeptio / Ketch / Civic / Termly / UniConsent / Sirdata / LiveRamp
    ".ch2",
    ".ch2-container",
    ".cookiefirst-root",
    "#axeptio_overlay",
    "#lanyard_root",
    "#ccc",
    "#ccc-overlay",
    "#termly-code-snippet-support",
    "#uniccmp",
    ".sd-cmp",
    "[id^=\"sp_message_container_\"]",
    // Standard ARIA & semantic cookie modals
    "[role=\"dialog\"][aria-label*=\"cookie\" i]",
    "[role=\"dialog\"][aria-label*=\"consent\" i]",
    "[role=\"alertdialog\"][aria-label*=\"cookie\" i]",
    "[data-testid*=\"cookie\" i]",
    "#gdpr-cookie-message",
    ".gdpr-banner",
    ".cookie-modal",
    "#cookie-modal",
    "#cookieModal",
    ".cookie-overlay",
    ".cookie-popup",
    "#cookiePopup",
    // Privacy Policy & EU TCF v2.2 consent iframes & modals
    "iframe[id^=\"sp_message_iframe\"]",
    "iframe[title*=\"privacy\" i]",
    "iframe[title*=\"consent\" i]",
    "iframe[title*=\"cookie\" i]",
    "iframe[src*=\"privacy-mgmt\"]",
    "iframe[src*=\"consent.\"]",
    "[id^=\"sp_message_container\"]",
    "[class*=\"privacy-modal\"]",
    "[class*=\"privacy-banner\"]",
    "[id*=\"privacy-modal\"]",
    "[id*=\"privacy-banner\"]",
    "[role=\"dialog\"][aria-label*=\"privacy\" i]",
    // CMP dark backdrops / veils
    ".sp_veil",
    ".sp-veil",
    "[class*=\"sp_veil\"]",
    ".didomi-popup-backdrop",
    ".qc-cmp2-backdrop",
    ".cmp-backdrop",
    "#didomi-popup",
    ".fc-monetization-dialog-container",
];
const MAX_PAGE_GENERIC_COSMETIC: usize = 240;
const MAX_PAGE_CSS_BYTES: usize = 24 * 1024;

/// Essential push notification & messaging domains that must never be broken by
/// upstream DNS filter lists (still overrideable via explicit `custom_block`).
const ESSENTIAL_PUSH_ALLOWLIST: &[&str] = &[
    "mtalk.google.com",
    "fcm.googleapis.com",
    "android.clients.google.com",
    "g.whatsapp.net",
    "whatsapp.net",
    "graph.whatsapp.net",
    "i.instagram.com",
    "graph.instagram.com",
    "edge-chat.instagram.com",
    "gateway.instagram.com",
    "i-fallback.instagram.com",
    "graph-fallback.instagram.com",
    "mqtt-mini.facebook.com",
    "edge-mqtt.facebook.com",
    "graph.facebook.com",
    "z-m-gateway.facebook.com",
    "graph-fallback.facebook.com",
    "push.heytapmobile.com",
    "mcs.heytapmobile.com",
];

fn is_cosmetic_only_list(name: &str, url: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let u = url.to_ascii_lowercase();
    const ADGUARD_BROWSER_IDS: &[&str] = &[
        "/filters/2_",
        "/filters/3_",
        "/filters/4_",
        "/filters/5_",
        "/filters/11_",
        "/filters/14_",
        "/filters/18_",
        "/filters/19_",
        "/filters/20_",
        "/filters/21_",
        "/filters/22_",
        "/filters/2.txt",
        "/filters/3.txt",
        "/filters/4.txt",
        "/filters/5.txt",
        "/filters/11.txt",
        "/filters/14.txt",
        "/filters/18.txt",
        "/filters/19.txt",
        "/filters/20.txt",
        "/filters/21.txt",
        "/filters/22.txt",
    ];
    n.contains("cosmetic")
        || n.contains("base filter")
        || n.contains("mobile ads")
        || n.contains("annoyances")
        || n.contains("cookie notices")
        || n.contains("cookie")
        || n.contains("popups filter")
        || n.contains("app banners")
        || n.contains("social media")
        || n.contains("experimental")
        || ADGUARD_BROWSER_IDS.iter().any(|p| u.contains(p))
}

fn is_annoyances_list(name: &str, url: &str) -> bool {
    let n = name.to_ascii_lowercase();
    let u = url.to_ascii_lowercase();
    n.contains("cookie")
        || n.contains("annoyance")
        || n.contains("popup")
        || n.contains("app banner")
        || u.contains("cookiemonster")
        || u.contains("annoyances")
        || u.contains("brave-cookie")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FilterStats {
    pub domain_rules: usize,
    pub allow_rules: usize,
    pub url_rules: usize,
    pub cosmetic_rules: usize,
    pub total_rules: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListUpdateResult {
    pub name: String,
    pub url: String,
    pub ok: bool,
    pub rule_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateSummary {
    pub lists: Vec<ListUpdateResult>,
    pub stats: FilterStats,
    #[serde(default)]
    pub userscripts: Vec<crate::userscripts::ScriptUpdateResult>,
}

#[derive(Debug, Clone, Copy)]
pub struct BlockDecision {
    pub blocked: bool,
    pub reason: Option<&'static str>,
}

#[derive(Default)]
struct DomainSet {
    arena: String,
    spans: Vec<(u32, u32)>,
    sorted: bool,
}

impl DomainSet {
    fn insert(&mut self, dom: &str) {
        let start = self.arena.len();
        if start.saturating_add(dom.len()) > u32::MAX as usize {
            return;
        }
        self.arena.push_str(dom);
        self.spans.push((start as u32, dom.len() as u32));
        self.sorted = false;
    }

    #[inline]
    fn slice(&self, span: (u32, u32)) -> &str {
        let s = span.0 as usize;
        let e = s + span.1 as usize;
        &self.arena[s..e]
    }

    fn finalize(&mut self) {
        if self.spans.is_empty() {
            self.arena.clear();
            self.arena.shrink_to_fit();
            self.spans.shrink_to_fit();
            self.sorted = true;
            return;
        }
        let arena_ref = &self.arena;
        self.spans.sort_unstable_by(|&(s1, l1), &(s2, l2)| {
            arena_ref[s1 as usize..s1 as usize + l1 as usize]
                .cmp(&arena_ref[s2 as usize..s2 as usize + l2 as usize])
        });
        let mut unique_spans: Vec<(u32, u32)> = Vec::with_capacity(self.spans.len());
        let mut total_bytes: usize = 0;
        let mut prev: Option<&str> = None;
        for &(s, l) in &self.spans {
            let cur = &self.arena[s as usize..s as usize + l as usize];
            if prev == Some(cur) {
                continue;
            }
            prev = Some(cur);
            total_bytes += l as usize;
        }
        let mut compact = String::with_capacity(total_bytes);
        prev = None;
        for &(s, l) in &self.spans {
            let cur = &self.arena[s as usize..s as usize + l as usize];
            if prev == Some(cur) {
                continue;
            }
            prev = Some(cur);
            let new_start = compact.len() as u32;
            compact.push_str(cur);
            unique_spans.push((new_start, l));
        }
        unique_spans.shrink_to_fit();
        self.arena = compact;
        self.spans = unique_spans;
        self.sorted = true;
    }

    #[inline]
    fn len(&self) -> usize {
        self.spans.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    #[inline]
    fn contains(&self, domain: &str) -> bool {
        if self.sorted {
            self.spans
                .binary_search_by(|&span| self.slice(span).cmp(domain))
                .is_ok()
        } else {
            self.spans.iter().any(|&span| self.slice(span) == domain)
        }
    }

    fn is_covered_by_parent(
        &self,
        domain: &str,
        allowed: &DomainSet,
        custom_allowed: &HashSet<String>,
    ) -> bool {
        if allowed.contains(domain) || custom_allowed.contains(domain) {
            return false;
        }
        let mut rest = domain;
        while let Some(pos) = rest.find('.') {
            rest = &rest[pos + 1..];
            if allowed.contains(rest) || custom_allowed.contains(rest) {
                return false;
            }
            if self.contains(rest) {
                return true;
            }
        }
        false
    }

    /// Prune subdomains whose parent domain is already in `self`, unless an exact or
    /// intermediate suffix is present in `allowed` or `custom_allowed`.
    fn prune_covered_subdomains(&mut self, allowed: &DomainSet, custom_allowed: &HashSet<String>) {
        if !self.sorted || self.spans.is_empty() {
            return;
        }
        let mut kept_bytes: usize = 0;
        let mut kept_count: usize = 0;
        for &span in &self.spans {
            let dom = self.slice(span);
            if !self.is_covered_by_parent(dom, allowed, custom_allowed) {
                kept_bytes += span.1 as usize;
                kept_count += 1;
            }
        }
        if kept_count == self.spans.len() {
            return;
        }
        let mut compact = String::with_capacity(kept_bytes);
        let mut new_spans: Vec<(u32, u32)> = Vec::with_capacity(kept_count);
        for &span in &self.spans {
            let dom = self.slice(span);
            if !self.is_covered_by_parent(dom, allowed, custom_allowed) {
                let start = compact.len() as u32;
                compact.push_str(dom);
                new_spans.push((start, span.1));
            }
        }
        compact.shrink_to_fit();
        new_spans.shrink_to_fit();
        self.arena = compact;
        self.spans = new_spans;
    }
}

#[derive(Default)]
struct FilterState {
    blocked_domains: DomainSet,
    allowed_domains: DomainSet,
    custom_blocked_domains: HashSet<String>,
    custom_allowed_domains: HashSet<String>,
    url_patterns: Vec<String>,
    third_party_blocked_domains: DomainSet,
    third_party_allowed_domains: DomainSet,
    third_party_site_allows: HashMap<String, Vec<String>>,
    third_party_site_blocks: HashMap<String, Vec<String>>,
    third_party_url_patterns: Vec<String>,
    annoyances_global_cosmetic: Vec<String>,
    global_cosmetic: Vec<String>,
    domain_cosmetic: HashMap<String, Vec<String>>,
    domain_cosmetic_style: HashMap<String, Vec<String>>,
    domain_cosmetic_except: HashMap<String, HashSet<String>>,
    in_annoyances_list: bool,
    stats: FilterStats,
}

pub struct FilterEngine {
    state: RwLock<FilterState>,
    /// Per-host cosmetic CSS cache (net-mitm audit F9). Cleared on every reload.
    cosmetic_cache: Mutex<HashMap<String, CosmeticCacheEntry>>,
    /// Serializes `update_lists` (review filter #10).
    update_lock: tokio::sync::Mutex<()>,
    /// Start time and result of the last completed update, for coalescing waiters.
    last_update: Mutex<Option<(Instant, UpdateSummary)>>,
}

/// When a host's stylesheet was built, and the stylesheet (`None`: nothing to inject).
type CosmeticCacheEntry = (Instant, Option<Arc<str>>);

/// How long a host's built cosmetic stylesheet is reused before being rebuilt.
const COSMETIC_CACHE_TTL: Duration = Duration::from_secs(60);
/// Bound on cached hosts; the cache is simply cleared when it fills up.
const COSMETIC_CACHE_CAP: usize = 256;

impl FilterEngine {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(FilterState::default()),
            cosmetic_cache: Mutex::new(HashMap::new()),
            update_lock: tokio::sync::Mutex::new(()),
            last_update: Mutex::new(None),
        })
    }

    pub fn lists_dir() -> PathBuf {
        data_dir().join("lists")
    }

    pub fn load_from_disk(&self, config: &Config) -> FilterStats {
        let mut next = FilterState::default();
        let dir = Self::lists_dir();

        for list in &config.filter_lists {
            if !list.enabled {
                continue;
            }
            let path = list_cache_path(&dir, &list.name);
            if let Ok(content) = std::fs::read_to_string(&path) {
                let cosmetic_only = is_cosmetic_only_list(&list.name, &list.url);
                next.in_annoyances_list = is_annoyances_list(&list.name, &list.url);
                parse_filter_content(&content, &mut next, false, cosmetic_only);
            }
        }
        next.in_annoyances_list = false;

        // Built-in Essential Push & Messaging Safety Allowlist (overrideable by custom_block)
        for dom in ESSENTIAL_PUSH_ALLOWLIST {
            next.allowed_domains.insert(dom);
        }

        // Custom block rules
        for rule in &config.custom_block {
            parse_rule_line(rule, &mut next, true, false, false);
        }
        // Custom allow rules
        for rule in &config.custom_allow {
            parse_rule_line(rule, &mut next, true, true, false);
        }

        next.url_patterns.sort();
        next.url_patterns.dedup();
        next.third_party_url_patterns.sort();
        next.third_party_url_patterns.dedup();
        next.annoyances_global_cosmetic.sort();
        next.annoyances_global_cosmetic.dedup();
        if next.annoyances_global_cosmetic.len() > MAX_GLOBAL_COSMETIC {
            next.annoyances_global_cosmetic.truncate(MAX_GLOBAL_COSMETIC);
        }
        next.global_cosmetic.sort();
        next.global_cosmetic.dedup();
        if next.global_cosmetic.len() > MAX_GLOBAL_COSMETIC {
            next.global_cosmetic.truncate(MAX_GLOBAL_COSMETIC);
        }

        // Compact sorted arenas & prune redundant subdomains before releasing slack capacity
        next.blocked_domains.finalize();
        next.allowed_domains.finalize();
        next.third_party_blocked_domains.finalize();
        next.third_party_allowed_domains.finalize();
        next.blocked_domains
            .prune_covered_subdomains(&next.allowed_domains, &next.custom_allowed_domains);
        next.custom_blocked_domains.shrink_to_fit();
        next.custom_allowed_domains.shrink_to_fit();
        next.url_patterns.shrink_to_fit();
        next.third_party_url_patterns.shrink_to_fit();
        next.third_party_site_allows.shrink_to_fit();
        next.third_party_site_blocks.shrink_to_fit();
        next.annoyances_global_cosmetic.shrink_to_fit();
        next.global_cosmetic.shrink_to_fit();
        for v in next.domain_cosmetic.values_mut() {
            v.shrink_to_fit();
        }
        next.domain_cosmetic.shrink_to_fit();
        for v in next.domain_cosmetic_style.values_mut() {
            v.shrink_to_fit();
        }
        next.domain_cosmetic_style.shrink_to_fit();
        next.domain_cosmetic_except.shrink_to_fit();

        let cosmetic_count = next.annoyances_global_cosmetic.len()
            + next.global_cosmetic.len()
            + next.domain_cosmetic.values().map(|v| v.len()).sum::<usize>()
            + next.domain_cosmetic_style.values().map(|v| v.len()).sum::<usize>();
        let domain_rules = next.blocked_domains.len()
            + next.custom_blocked_domains.len()
            + next.third_party_blocked_domains.len();
        let allow_rules = next.allowed_domains.len()
            + next.custom_allowed_domains.len()
            + next.third_party_allowed_domains.len();
        let url_rules = next.url_patterns.len() + next.third_party_url_patterns.len();

        next.stats = FilterStats {
            domain_rules,
            allow_rules,
            url_rules,
            cosmetic_rules: cosmetic_count,
            total_rules: domain_rules + allow_rules + url_rules + cosmetic_count,
        };

        let stats = next.stats.clone();
        // Swap under the lock, drop the old engine after releasing it, so DNS / HTTPS
        // checks never wait for the old state's deallocation (review filter #12).
        let old = match self.state.write() {
            Ok(mut guard) => Some(std::mem::replace(&mut *guard, next)),
            Err(_) => None,
        };
        if let Ok(mut c) = self.cosmetic_cache.lock() {
            c.clear();
        }
        drop(old);
        stats
    }

    /// `cosmetic_css` with a short per-host cache, so the stylesheet is built at most once
    /// a minute per host instead of once per HTML response.
    pub fn cosmetic_css_cached(&self, domain: &str) -> Option<Arc<str>> {
        let now = Instant::now();
        if let Ok(c) = self.cosmetic_cache.lock() {
            if let Some((at, css)) = c.get(domain) {
                if now.duration_since(*at) < COSMETIC_CACHE_TTL {
                    return css.clone();
                }
            }
        }
        let css: Option<Arc<str>> = self.cosmetic_css(domain).map(Arc::from);
        if let Ok(mut c) = self.cosmetic_cache.lock() {
            if c.len() >= COSMETIC_CACHE_CAP && !c.contains_key(domain) {
                c.retain(|_, (at, _)| now.duration_since(*at) < COSMETIC_CACHE_TTL);
                if c.len() >= COSMETIC_CACHE_CAP {
                    c.clear();
                }
            }
            c.insert(domain.to_string(), (now, css.clone()));
        }
        css
    }

    pub fn stats(&self) -> FilterStats {
        self.state
            .read()
            .map(|s| s.stats.clone())
            .unwrap_or_default()
    }

    /// Returns `true` when no rules are loaded yet OR any enabled filter list has
    /// never been downloaded or is missing its cached file on disk.
    pub fn needs_initial_download(&self, config: &Config) -> bool {
        let enabled_lists: Vec<_> = config.filter_lists.iter().filter(|l| l.enabled).collect();
        if enabled_lists.is_empty() {
            return false;
        }
        if self.stats().total_rules == 0 {
            return true;
        }
        let dir = Self::lists_dir();
        for list in enabled_lists {
            if list.last_updated == 0 || !list_cache_path(&dir, &list.name).is_file() {
                return true;
            }
        }
        false
    }

    #[allow(dead_code)]
    pub fn is_domain_blocked(&self, domain: &str) -> bool {
        self.check_domain(domain).blocked
    }

    /// True when page-level ad-space collapsing must be skipped for this site: the user
    /// allowlisted it (`custom_allow`) or it is on the curated essential-service allowlist.
    pub fn is_collapse_exempt_site(&self, domain: &str) -> bool {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return true;
        }
        if is_essential_service_domain(&norm) {
            return true;
        }
        match self.state.read() {
            Ok(guard) => matches_domain_or_parent(&norm, &guard.custom_allowed_domains),
            Err(_) => true,
        }
    }

    pub fn check_domain(&self, domain: &str) -> BlockDecision {
        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return BlockDecision {
                blocked: false,
                reason: None,
            };
        }

        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return BlockDecision {
                    blocked: false,
                    reason: None,
                }
            }
        };

        if matches_domain_or_parent(&norm, &guard.custom_allowed_domains) {
            return BlockDecision {
                blocked: false,
                reason: Some("custom_allow"),
            };
        }
        if matches_domain_or_parent(&norm, &guard.custom_blocked_domains) {
            return BlockDecision {
                blocked: true,
                reason: Some("custom_block"),
            };
        }
        if is_essential_service_domain(&norm) {
            return BlockDecision {
                blocked: false,
                reason: Some("essential_allow"),
            };
        }
        if matches_domain_set_or_parent(&norm, &guard.allowed_domains) {
            return BlockDecision {
                blocked: false,
                reason: Some("allow_rule"),
            };
        }
        if matches_domain_set_or_parent(&norm, &guard.blocked_domains) {
            return BlockDecision {
                blocked: true,
                reason: Some("domain_rule"),
            };
        }

        BlockDecision {
            blocked: false,
            reason: None,
        }
    }

    #[allow(dead_code)]
    pub fn is_url_blocked(&self, domain: &str, url: &str) -> bool {
        self.check_url(domain, url).blocked
    }

    pub fn check_url(&self, domain: &str, url: &str) -> BlockDecision {
        let norm = normalize_domain(domain);
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return BlockDecision {
                    blocked: false,
                    reason: None,
                }
            }
        };

        if !norm.is_empty() {
            if matches_domain_or_parent(&norm, &guard.custom_allowed_domains) {
                return BlockDecision {
                    blocked: false,
                    reason: Some("custom_allow"),
                };
            }
            if matches_domain_or_parent(&norm, &guard.custom_blocked_domains) {
                return BlockDecision {
                    blocked: true,
                    reason: Some("custom_block"),
                };
            }
            if is_essential_service_domain(&norm) {
                return BlockDecision {
                    blocked: false,
                    reason: Some("essential_allow"),
                };
            }
            if matches_domain_set_or_parent(&norm, &guard.allowed_domains) {
                return BlockDecision {
                    blocked: false,
                    reason: Some("allow_rule"),
                };
            }
            if matches_domain_set_or_parent(&norm, &guard.blocked_domains) {
                return BlockDecision {
                    blocked: true,
                    reason: Some("domain_rule"),
                };
            }
        }

        if !guard.url_patterns.is_empty() {
            let lower_url = url.to_ascii_lowercase();
            for pat in &guard.url_patterns {
                if lower_url.contains(pat.as_str()) {
                    return BlockDecision {
                        blocked: true,
                        reason: Some("url_rule"),
                    };
                }
            }
        }

        BlockDecision {
            blocked: false,
            reason: None,
        }
    }

    /// HTTPS-aware request check enforcing both standard domain/URL rules and
    /// `$third-party` / `$script,third-party` / `@@||...$domain=...` rules when `is_third_party` is true.
    pub fn check_https_url(
        &self,
        domain: &str,
        url: &str,
        initiator_domain: Option<&str>,
        is_third_party: bool,
    ) -> BlockDecision {
        let base = self.check_url(domain, url);
        if base.blocked
            || matches!(
                base.reason,
                Some("custom_allow") | Some("essential_allow") | Some("allow_rule")
            )
            || !is_third_party
        {
            return base;
        }

        let norm = normalize_domain(domain);
        if norm.is_empty() {
            return base;
        }
        let init_norm = initiator_domain.map(normalize_domain).unwrap_or_default();
        let Ok(guard) = self.state.read() else {
            return base;
        };

        if matches_domain_set_or_parent(&norm, &guard.third_party_allowed_domains) {
            return BlockDecision {
                blocked: false,
                reason: Some("third_party_allow"),
            };
        }
        if !init_norm.is_empty()
            && matches_third_party_site_map(&norm, &init_norm, &guard.third_party_site_allows)
        {
            return BlockDecision {
                blocked: false,
                reason: Some("third_party_allow"),
            };
        }
        if matches_domain_set_or_parent(&norm, &guard.third_party_blocked_domains) {
            return BlockDecision {
                blocked: true,
                reason: Some("third_party_rule"),
            };
        }
        if !init_norm.is_empty()
            && matches_third_party_site_map(&norm, &init_norm, &guard.third_party_site_blocks)
        {
            return BlockDecision {
                blocked: true,
                reason: Some("third_party_rule"),
            };
        }
        if !guard.third_party_url_patterns.is_empty() {
            let lower_url = url.to_ascii_lowercase();
            for pat in &guard.third_party_url_patterns {
                if lower_url.contains(pat.as_str()) {
                    return BlockDecision {
                        blocked: true,
                        reason: Some("third_party_url"),
                    };
                }
            }
        }

        BlockDecision {
            blocked: false,
            reason: None,
        }
    }

    /// Returns a compact, safe CSS snippet hiding cosmetic ad selectors for `domain`, or `None`.
    pub fn cosmetic_css(&self, domain: &str) -> Option<String> {
        let norm = normalize_domain(domain);
        let guard = self.state.read().ok()?;

        let mut excluded: HashSet<&str> = HashSet::new();
        for cand in domain_ancestors(&norm) {
            if let Some(exc) = guard.domain_cosmetic_except.get(cand) {
                for s in exc {
                    excluded.insert(s.as_str());
                }
            }
        }

        let mut seen: HashSet<&str> = HashSet::new();
        let mut selectors: Vec<&str> = Vec::new();
        let mut approx_bytes: usize = 36;

        // 0. Built-in CMP selectors first so consent dialogs are never crowded
        //    out by the bounded generic selector cap.
        for s in BUILTIN_CMP_SELECTORS {
            let sel = *s;
            if excluded.contains(sel) || !seen.insert(sel) {
                continue;
            }
            if approx_bytes + sel.len() + 2 > MAX_PAGE_CSS_BYTES {
                break;
            }
            approx_bytes += sel.len() + 2;
            selectors.push(sel);
        }

        // 1. Prioritize domain-specific selectors first
        for cand in domain_ancestors(&norm) {
            if let Some(list) = guard.domain_cosmetic.get(cand) {
                for s in list {
                    let sel = s.as_str();
                    if excluded.contains(sel) || !seen.insert(sel) {
                        continue;
                    }
                    if approx_bytes + sel.len() + 2 > MAX_PAGE_CSS_BYTES {
                        break;
                    }
                    approx_bytes += sel.len() + 2;
                    selectors.push(sel);
                }
            }
        }

        // 2. Prioritize annoyances/cookie global cosmetic selectors, then general global selectors
        let mut generic_added = 0usize;
        for s in guard
            .annoyances_global_cosmetic
            .iter()
            .chain(guard.global_cosmetic.iter())
        {
            if generic_added >= MAX_PAGE_GENERIC_COSMETIC {
                break;
            }
            let sel = s.as_str();
            if excluded.contains(sel) || !seen.insert(sel) {
                continue;
            }
            if approx_bytes + sel.len() + 2 > MAX_PAGE_CSS_BYTES {
                break;
            }
            approx_bytes += sel.len() + 2;
            selectors.push(sel);
            generic_added += 1;
        }

        let mut out = String::new();
        if !selectors.is_empty() {
            out.push_str(&selectors.join(", "));
            out.push_str(" { display: none !important; }");
        }

        // 3. Append domain-scoped CSS action rules (`#$#` / `:style(...)`, e.g. overflow: auto)
        for cand in domain_ancestors(&norm) {
            if let Some(rules) = guard.domain_cosmetic_style.get(cand) {
                for r in rules {
                    if approx_bytes + r.len() + 1 > MAX_PAGE_CSS_BYTES {
                        break;
                    }
                    if !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str(r);
                    approx_bytes += r.len() + 1;
                }
            }
        }

        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }

    /// Downloads enabled filter lists (at most `LIST_DOWNLOAD_CONCURRENCY` at a time), saves
    /// them atomically, updates config metadata (by URL) and reloads rules.
    ///
    /// Concurrent callers (auto-refresh loop, Action button, WebUI) are serialized; a caller
    /// that had to wait for an update which *started after its own request* gets that
    /// update's result instead of downloading everything again.
    pub async fn update_lists(self: &Arc<Self>, config: &SharedConfig) -> Result<UpdateSummary, String> {
        let requested_at = Instant::now();
        let _guard = self.update_lock.lock().await;
        if let Ok(last) = self.last_update.lock() {
            if let Some((started, summary)) = last.as_ref() {
                if *started >= requested_at {
                    return Ok(summary.clone());
                }
            }
        }
        let started = Instant::now();
        let res = self.update_lists_inner(config).await;
        if let Ok(summary) = &res {
            if let Ok(mut last) = self.last_update.lock() {
                *last = Some((started, summary.clone()));
            }
        }
        res
    }

    async fn update_lists_inner(self: &Arc<Self>, config: &SharedConfig) -> Result<UpdateSummary, String> {
        let lists_snapshot = {
            let cfg = config.read().await;
            cfg.filter_lists.clone()
        };
        let all_names: Vec<String> = lists_snapshot.iter().map(|l| l.name.clone()).collect();

        let dir = Self::lists_dir();
        if let Err(e) = tokio::fs::create_dir_all(&dir).await {
            return Err(format!("failed to create lists dir {}: {}", dir.display(), e));
        }

        let slots = Arc::new(tokio::sync::Semaphore::new(LIST_DOWNLOAD_CONCURRENCY));
        let mut handles = Vec::new();
        for list in lists_snapshot.into_iter() {
            if !list.enabled {
                continue;
            }
            let dir_c = dir.clone();
            let slots = slots.clone();
            let all_names = all_names.clone();
            let name = list.name.clone();
            let url = list.url.clone();
            let h = tokio::spawn(async move {
                let _permit = slots.acquire_owned().await.ok();
                match fetch_url(&list.url, 5).await.and_then(validate_list_body) {
                    Ok(body) => {
                        let count = count_non_comment_lines(&body);
                        let path = dir_c.join(sanitize_filename(&list.name));
                        let legacy = dir_c.join(legacy_sanitize_filename(&list.name));
                        let write = tokio::task::spawn_blocking(move || {
                            let r = write_file_atomic(&path, body.as_bytes());
                            drop(body);
                            if r.is_ok() && legacy != path && legacy.is_file() {
                                // Old (collision-prone) cache name: remove it unless another
                                // list still maps to that exact file.
                                let shared = all_names.iter().any(|n| {
                                    let f = std::path::Path::new(&sanitize_filename(n)).to_path_buf();
                                    legacy.file_name() == f.file_name()
                                });
                                if !shared {
                                    let _ = std::fs::remove_file(&legacy);
                                }
                            }
                            r
                        })
                        .await
                        .unwrap_or_else(|e| Err(std::io::Error::new(std::io::ErrorKind::Other, e.to_string())));
                        if let Err(e) = write {
                            (
                                None,
                                ListUpdateResult {
                                    name: list.name,
                                    url: list.url,
                                    ok: false,
                                    rule_count: 0,
                                    error: Some(format!("write error: {}", e)),
                                },
                            )
                        } else {
                            let now = unix_now();
                            (
                                Some((list.url.clone(), now, count)),
                                ListUpdateResult {
                                    name: list.name,
                                    url: list.url,
                                    ok: true,
                                    rule_count: count,
                                    error: None,
                                },
                            )
                        }
                    }
                    Err(e) => (
                        None,
                        ListUpdateResult {
                            name: list.name,
                            url: list.url,
                            ok: false,
                            rule_count: 0,
                            error: Some(e),
                        },
                    ),
                }
            });
            handles.push((name, url, h));
        }

        let mut results = Vec::with_capacity(handles.len());
        let mut updates: Vec<(String, u64, usize)> = Vec::new();
        for (name, url, h) in handles {
            match h.await {
                Ok((upd, res)) => {
                    if let Some(u) = upd {
                        updates.push(u);
                    }
                    results.push(res);
                }
                // A panicked download task is reported, not silently dropped.
                Err(e) => results.push(ListUpdateResult {
                    name,
                    url,
                    ok: false,
                    rule_count: 0,
                    error: Some(format!("download task failed: {}", e)),
                }),
            }
        }

        let cfg_clone = {
            let mut cfg = config.write().await;
            // Metadata is matched by URL: lists may have been removed / reordered meanwhile.
            for (url, ts, cnt) in updates {
                for item in cfg.filter_lists.iter_mut().filter(|l| l.url == url) {
                    item.last_updated = ts;
                    item.rule_count = cnt;
                }
            }
            let _ = cfg.save();
            cfg.clone()
        };

        let flt = Arc::clone(self);
        let stats = tokio::task::spawn_blocking(move || flt.load_from_disk(&cfg_clone))
            .await
            .map_err(|e| format!("filter reload task failed: {}", e))?;
        let userscripts = crate::userscripts::update_remote(config).await;
        Ok(UpdateSummary {
            lists: results,
            stats,
            userscripts,
        })
    }

    /// True when an enabled list's last successful download is older than `max_age_secs`
    /// (wall clock, so it survives restarts and deep sleep), or was never downloaded.
    pub fn lists_due(config: &Config, now: u64, max_age_secs: u64) -> bool {
        config
            .filter_lists
            .iter()
            .filter(|l| l.enabled)
            .any(|l| l.last_updated == 0 || now.saturating_sub(l.last_updated) >= max_age_secs || l.last_updated > now + 86_400)
    }

    /// Background refresh: downloads missing lists at start, then checks every 30 min
    /// (plus jitter) whether any enabled list is older than 24 h by the wall clock and
    /// updates when it is due, backing off after failures. Replaces the old monotonic
    /// 24 h sleep, which restarted on every daemon start and paused in deep sleep.
    pub async fn auto_update_loop(self: Arc<Self>, config: SharedConfig) {
        const CHECK_EVERY: u64 = 30 * 60;
        const MAX_AGE: u64 = 24 * 60 * 60;
        let mut backoff: u64 = 0;
        let mut first = true;
        loop {
            let wait = if first {
                2
            } else {
                CHECK_EVERY + (std::process::id() as u64 * 7919 + unix_now()) % 300 + backoff
            };
            first = false;
            tokio::time::sleep(Duration::from_secs(wait)).await;
            let due = {
                let c = config.read().await;
                self.needs_initial_download(&c) || Self::lists_due(&c, unix_now(), MAX_AGE)
            };
            if !due {
                continue;
            }
            eprintln!("[filter] filter lists due for refresh, updating...");
            match self.update_lists(&config).await {
                Ok(summary) => {
                    let failed = summary.lists.iter().filter(|r| !r.ok).count();
                    backoff = if failed > 0 && failed == summary.lists.len() {
                        (backoff * 2).clamp(15 * 60, 6 * 60 * 60)
                    } else {
                        0
                    };
                    let (enabled, https_mitm) = {
                        let c = config.read().await;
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
                        "[filter] list refresh done: {} rules loaded, {} list(s) failed",
                        summary.stats.total_rules, failed
                    );
                }
                Err(e) => {
                    backoff = (backoff * 2).clamp(15 * 60, 6 * 60 * 60);
                    eprintln!("[filter] list refresh failed: {}", e);
                }
            }
        }
    }
}

/// How many lists are downloaded at the same time (memory bound, review filter #12).
const LIST_DOWNLOAD_CONCURRENCY: usize = 3;

/// Write `data` to `path` atomically: unique temp file, fsync, rename, fsync dir.
fn write_file_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".tmp.{}.{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let tmp = PathBuf::from(os);
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    } else {
        crate::config::fsync_parent_dir(path);
    }
    res
}

/// Cache file name for a list. Lossless names keep the historical form
/// (`AdGuard DNS Filter` -> `adguard_dns_filter.txt`); names that lose characters
/// (punctuation, non-ASCII) get a short hash of the full name so they never collide.
fn sanitize_filename(name: &str) -> String {
    let base = legacy_sanitize_stem(name);
    let lossy = base.is_empty()
        || name
            .chars()
            .any(|ch| !(ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == ' '));
    let stem = if base.is_empty() { "list".to_string() } else { base };
    if lossy {
        let mut h: u64 = 0xcbf29ce484222325;
        for b in name.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        format!("{}-{:08x}.txt", stem, (h ^ (h >> 32)) as u32)
    } else {
        format!("{}.txt", stem)
    }
}

/// Pre-v1.0.103 cache file name (collision-prone), still read as a fallback.
fn legacy_sanitize_filename(name: &str) -> String {
    let stem = legacy_sanitize_stem(name);
    if stem.is_empty() {
        "list.txt".to_string()
    } else {
        format!("{}.txt", stem)
    }
}

fn legacy_sanitize_stem(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == ' ' {
            out.push('_');
        }
    }
    out
}

/// The cached file of a list: the current name, or the legacy name until the next update.
fn list_cache_path(dir: &std::path::Path, name: &str) -> PathBuf {
    let p = dir.join(sanitize_filename(name));
    if p.is_file() {
        return p;
    }
    let legacy = dir.join(legacy_sanitize_filename(name));
    if legacy.is_file() {
        return legacy;
    }
    p
}

/// Curated anti-breakage allowlist for essential platform, push/auth, link-redirect,
/// CAPTCHA, CDN, and messaging domains that third-party blocklists occasionally over-block.
/// Checked after user `custom_allowed_domains` and `custom_blocked_domains` (so explicit
/// user `custom_block` still wins) and before third-party `blocked_domains` / `url_patterns`.
fn is_essential_service_domain(norm: &str) -> bool {
    // Keep Google beacon/telemetry subdomains under gvt2/gvt3 blocked while allowing Play/CDN gvt1/gvt2.
    if norm.starts_with("beacons") && (norm.ends_with(".gvt2.com") || norm.ends_with(".gvt3.com")) {
        return false;
    }

    const EXACT_OR_SUB: &[&str] = &[
        // Google / Android / Notification / Auth / Push / Play / CDN
        "notifications.googleapis.com",
        "mtalk.google.com",
        "alt1-mtalk.google.com",
        "alt2-mtalk.google.com",
        "alt3-mtalk.google.com",
        "alt4-mtalk.google.com",
        "alt5-mtalk.google.com",
        "alt6-mtalk.google.com",
        "alt7-mtalk.google.com",
        "alt8-mtalk.google.com",
        "fcm.googleapis.com",
        "firebaseinstallations.googleapis.com",
        "firebaseremoteconfig.googleapis.com",
        "android.clients.google.com",
        "play.googleapis.com",
        "accounts.google.com",
        "oauth2.googleapis.com",
        "connectivitycheck.gstatic.com",
        "clients3.google.com",
        "clients4.google.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "ssl.gstatic.com",
        "www.gstatic.com",
        "ajax.googleapis.com",
        "maps.googleapis.com",
        "translate.googleapis.com",
        "youtubei.googleapis.com",
        "s.youtube.com",
        "gvt1.com",
        "gvt2.com",
        "dl.google.com",
        "update.googleapis.com",
        "lh3.googleusercontent.com",
        "play-lh.googleusercontent.com",
        "i.ytimg.com",
        "yt3.ggpht.com",
        "encrypted-tbn0.gstatic.com",
        // Link / email / social redirects
        "t.co",
        "bit.ly",
        "tinyurl.com",
        "ow.ly",
        "buff.ly",
        "aka.ms",
        "go.microsoft.com",
        "l.facebook.com",
        "lm.facebook.com",
        "l.instagram.com",
        "lnkd.in",
        "redd.it",
        "out.reddit.com",
        "app.link",
        "click.discord.com",
        "urldefense.com",
        "safelinks.protection.outlook.com",
        // CAPTCHA / CDN / Auth / Messaging
        "challenges.cloudflare.com",
        "turnstile.cloudflare.com",
        "cdnjs.cloudflare.com",
        "hcaptcha.com",
        "recaptcha.net",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "raw.githubusercontent.com",
        "objects.githubusercontent.com",
        "api.github.com",
        "g.whatsapp.net",
        "static.whatsapp.net",
        "media.whatsapp.net",
        "cdn.discordapp.com",
        "media.discordapp.net",
    ];
    for &dom in EXACT_OR_SUB {
        if norm == dom
            || (norm.len() > dom.len()
                && norm.ends_with(dom)
                && norm.as_bytes()[norm.len() - dom.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn domain_ancestors(domain: &str) -> Vec<&str> {
    let mut out = Vec::new();
    if domain.is_empty() {
        return out;
    }
    out.push(domain);
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if !rest.is_empty() {
            out.push(rest);
        }
    }
    out
}

fn matches_domain_set_or_parent(domain: &str, set: &DomainSet) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(domain) {
        return true;
    }
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

fn matches_domain_or_parent(domain: &str, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(domain) {
        return true;
    }
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

fn is_valid_domain_token(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || !s.contains('.') {
        return false;
    }
    if matches!(
        s,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "0.0.0.0"
            | "127.0.0.1"
    ) {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
}

fn parse_filter_content(
    content: &str,
    state: &mut FilterState,
    is_custom: bool,
    cosmetic_only: bool,
) {
    for line in content.lines() {
        parse_rule_line(line, state, is_custom, false, cosmetic_only);
    }
}

fn parse_rule_line(
    raw: &str,
    state: &mut FilterState,
    is_custom: bool,
    force_allow: bool,
    cosmetic_only: bool,
) {
    let line = raw.trim();
    if line.is_empty()
        || line.starts_with('!')
        || line.starts_with('[')
        || (line.starts_with('#') && !line.starts_with("##") && !line.starts_with("#@#"))
    {
        return;
    }

    // Skip extended/procedural/scriptlet/HTML filtering rules not supported in pure CSS
    if line.contains("#?#")
        || line.contains("#%#")
        || line.contains("#@?#")
        || line.contains("#@$#")
        || line.contains("#@%#")
        || line.contains("$$")
        || line.contains("$@$")
    {
        return;
    }

    // CSS injection rule: domains#$#selector { declarations }
    if let Some((domains_part, css_rule)) = line.split_once("#$#") {
        if let Some((sel_raw, rest)) = css_rule.split_once('{') {
            if let Some((decls_raw, tail)) = rest.split_once('}') {
                let sel = sel_raw.trim();
                let decls = decls_raw.trim();
                if tail.trim().is_empty()
                    && is_safe_css_selector(sel)
                    && is_safe_css_declarations(decls)
                {
                    let formatted = if decls.ends_with(';') {
                        format!("{} {{ {} }}", sel, decls)
                    } else {
                        format!("{} {{ {}; }}", sel, decls)
                    };
                    for d in domains_part.split(',') {
                        let d = d.trim();
                        if d.is_empty() || d.starts_with('~') {
                            continue;
                        }
                        let norm = normalize_domain(d);
                        if !norm.is_empty() {
                            state
                                .domain_cosmetic_style
                                .entry(norm)
                                .or_default()
                                .push(formatted.clone());
                        }
                    }
                }
            }
        }
        return;
    }

    // Cosmetic exception: domain#@#selector
    if let Some((domains_part, selector)) = line.split_once("#@#") {
        let sel = selector.trim();
        if is_safe_css_selector(sel) {
            for d in domains_part.split(',') {
                let d = normalize_domain(d);
                if !d.is_empty() {
                    state
                        .domain_cosmetic_except
                        .entry(d)
                        .or_default()
                        .insert(sel.to_string());
                }
            }
        }
        return;
    }

    // Cosmetic rule: [domains]##selector (including domain##selector:style(decls))
    if let Some((domains_part, selector)) = line.split_once("##") {
        let sel = selector.trim();
        let domains_part = domains_part.trim();
        if !domains_part.is_empty() {
            if let Some((base_sel_raw, decls_raw)) = sel.rsplit_once(":style(") {
                if let Some(decls) = decls_raw.strip_suffix(')') {
                    let base_sel = base_sel_raw.trim();
                    let decls = decls.trim();
                    if is_safe_css_selector(base_sel) && is_safe_css_declarations(decls) {
                        let formatted = if decls.ends_with(';') {
                            format!("{} {{ {} }}", base_sel, decls)
                        } else {
                            format!("{} {{ {}; }}", base_sel, decls)
                        };
                        for d in domains_part.split(',') {
                            let d = d.trim();
                            if d.is_empty() || d.starts_with('~') {
                                continue;
                            }
                            let norm = normalize_domain(d);
                            if !norm.is_empty() {
                                state
                                    .domain_cosmetic_style
                                    .entry(norm)
                                    .or_default()
                                    .push(formatted.clone());
                            }
                        }
                    }
                }
                return;
            }
        }
        if !is_safe_css_selector(sel) {
            return;
        }
        if domains_part.is_empty() {
            // Keep generic cosmetic rules compact (safe class/id/attribute selectors)
            let target = if state.in_annoyances_list {
                &mut state.annoyances_global_cosmetic
            } else {
                &mut state.global_cosmetic
            };
            if target.len() < MAX_GLOBAL_COSMETIC * 2
                && (sel.starts_with('.') || sel.starts_with('#') || sel.starts_with('['))
            {
                target.push(sel.to_string());
            }
        } else {
            for d in domains_part.split(',') {
                let d = d.trim();
                if d.starts_with('~') {
                    let exc = normalize_domain(&d[1..]);
                    if !exc.is_empty() {
                        state
                            .domain_cosmetic_except
                            .entry(exc)
                            .or_default()
                            .insert(sel.to_string());
                    }
                } else {
                    let norm = normalize_domain(d);
                    if !norm.is_empty() {
                        state
                            .domain_cosmetic
                            .entry(norm)
                            .or_default()
                            .push(sel.to_string());
                    }
                }
            }
        }
        return;
    }

    // AdGuard / ABP allow rule: @@||domain^
    if let Some(rest) = line.strip_prefix("@@") {
        let (rule, opts) = split_adguard_rule(rest);
        if !cosmetic_only && (is_custom || is_dns_safe_options(opts)) {
            if let Some(dom) = extract_adguard_domain(rule) {
                if is_custom || force_allow {
                    state.custom_allowed_domains.insert(dom);
                } else {
                    state.allowed_domains.insert(&dom);
                }
            }
        } else if let Some(tp) = parse_third_party_options(opts, true) {
            if let Some(dom) = extract_adguard_domain(rule) {
                match tp {
                    ThirdPartyOpts::Unscoped => state.third_party_allowed_domains.insert(&dom),
                    ThirdPartyOpts::Scoped {
                        sites,
                        negated_only: false,
                    } => {
                        let entry = state.third_party_site_allows.entry(dom).or_default();
                        for s in sites {
                            entry.push(s.to_ascii_lowercase());
                        }
                    }
                    ThirdPartyOpts::Scoped {
                        negated_only: true, ..
                    } => {}
                }
            }
        }
        return;
    }

    // AdGuard / ABP domain or URL rule: ||domain^ or ||domain/path
    if let Some(rest) = line.strip_prefix("||") {
        let (rule, opts) = split_adguard_rule(rest);
        if is_custom || is_dns_safe_options(opts) {
            if let Some(dom) = extract_adguard_domain(rule) {
                if !cosmetic_only {
                    insert_domain(state, dom, is_custom, force_allow);
                }
                return;
            }
            // URL pattern like ||example.com/ads/
            let pat = rule.trim_end_matches('^').to_ascii_lowercase();
            if pat.len() >= 4 && pat.contains('/') {
                state.url_patterns.push(pat);
            }
        } else if let Some(tp) = parse_third_party_options(opts, false) {
            if let Some(dom) = extract_adguard_domain(rule) {
                match tp {
                    ThirdPartyOpts::Unscoped => {
                        state.third_party_blocked_domains.insert(&dom);
                    }
                    ThirdPartyOpts::Scoped {
                        sites,
                        negated_only: true,
                    } => {
                        state.third_party_blocked_domains.insert(&dom);
                        let entry = state.third_party_site_allows.entry(dom).or_default();
                        for s in sites {
                            entry.push(s.to_ascii_lowercase());
                        }
                    }
                    ThirdPartyOpts::Scoped {
                        sites,
                        negated_only: false,
                    } => {
                        let entry = state.third_party_site_blocks.entry(dom).or_default();
                        for s in sites {
                            entry.push(s.to_ascii_lowercase());
                        }
                    }
                }
                return;
            }
            if matches!(tp, ThirdPartyOpts::Unscoped) {
                let pat = rule.trim_end_matches('^').to_ascii_lowercase();
                if pat.len() >= 4 && pat.contains('/') {
                    state.third_party_url_patterns.push(pat);
                }
            }
        }
        return;
    }

    // Hosts file format: "0.0.0.0 domain.com # comment" or "127.0.0.1 domain.com"
    let no_comment = line.split('#').next().unwrap_or("").trim();
    let mut parts = no_comment.split_whitespace();
    if let Some(first) = parts.next() {
        if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" {
            if !cosmetic_only {
                for tok in parts {
                    let dom = normalize_domain(tok);
                    if is_valid_domain_token(&dom) {
                        insert_domain(state, dom, is_custom, force_allow);
                    }
                }
            }
            return;
        }
    }

    // Plain domain line or wildcard *.domain.com
    let (plain_rule, plain_opts) = split_adguard_rule(no_comment);
    if is_custom || is_dns_safe_options(plain_opts) {
        let trimmed = plain_rule.trim_start_matches("*.");
        let norm = normalize_domain(trimmed);
        if is_valid_domain_token(&norm) {
            if !cosmetic_only {
                insert_domain(state, norm, is_custom, force_allow);
            }
            return;
        }
    }

    // URL substring / path pattern (e.g. "/ads/banner.js" or "adserver.php?")
    if (line.starts_with('/') || line.contains('/')) && !line.contains(' ') && line.len() >= 4 {
        let (url_rule, url_opts) = split_adguard_rule(line);
        if is_custom || is_dns_safe_options(url_opts) {
            let pat = url_rule.to_ascii_lowercase();
            if pat.len() >= 4 {
                state.url_patterns.push(pat);
            }
        }
    }
}

fn is_safe_css_selector(sel: &str) -> bool {
    if sel.is_empty() || sel.len() > 120 {
        return false;
    }
    // Reject HTML/CSS injection characters and procedural pseudo-classes
    if sel.contains('{')
        || sel.contains('}')
        || sel.contains('<')
        || sel.contains(';')
        || sel.contains('\n')
        || sel.contains('\r')
    {
        return false;
    }
    let lower = sel.to_ascii_lowercase();
    if lower.contains(":has(")
        || lower.contains(":has-text(")
        || lower.contains(":xpath(")
        || lower.contains(":matches-css(")
        || lower.contains(":matches-path(")
        || lower.contains(":matches-attr(")
        || lower.contains(":matches-media(")
        || lower.contains(":min-text-length(")
        || lower.contains(":watch-attr(")
        || lower.contains(":others(")
        || lower.contains(":upward(")
        || lower.contains(":remove(")
        || lower.contains(":-abp-")
        || lower.contains(":style(")
        || lower.contains("+js(")
    {
        return false;
    }
    true
}

fn insert_domain(state: &mut FilterState, dom: String, is_custom: bool, force_allow: bool) {
    if force_allow {
        state.custom_allowed_domains.insert(dom);
    } else if is_custom {
        state.custom_blocked_domains.insert(dom);
    } else {
        state.blocked_domains.insert(&dom);
    }
}

fn split_adguard_rule(s: &str) -> (&str, Option<&str>) {
    match s.split_once('$') {
        Some((rule, opts)) => (rule.trim(), Some(opts.trim())),
        None => (s.trim(), None),
    }
}

/// Only allow unscoped / DNS-safe AdGuard options (`important`, `all`) to affect global DNS domain sets.
/// Browser-scoped options (`domain=`, `third-party`, `script`, `badfilter`, `document`, `elemhide`, etc.)
/// must NOT become global DNS allow or block rules.
fn is_dns_safe_options(opts: Option<&str>) -> bool {
    let Some(opts) = opts else {
        return true;
    };
    if opts.is_empty() {
        return true;
    }
    opts.split(',').all(|opt| {
        let o = opt.trim().to_ascii_lowercase();
        o == "important" || o == "all"
    })
}

enum ThirdPartyOpts<'a> {
    Unscoped,
    Scoped {
        sites: Vec<&'a str>,
        negated_only: bool,
    },
}

/// Parse `$third-party` / `$script,third-party` / `$domain=...` options for HTTPS MITM enforcement.
fn parse_third_party_options<'a>(opts: Option<&'a str>, is_allow: bool) -> Option<ThirdPartyOpts<'a>> {
    let opts = opts?.trim();
    if opts.is_empty() {
        return None;
    }
    let mut has_third_party = false;
    let mut domain_list: Option<&'a str> = None;
    for raw_opt in opts.split(',') {
        let opt = raw_opt.trim();
        if opt.is_empty() {
            continue;
        }
        let lower = opt.to_ascii_lowercase();
        if lower == "third-party" || lower == "3p" {
            has_third_party = true;
            continue;
        }
        if let Some(doms) = opt.strip_prefix("domain=").or_else(|| opt.strip_prefix("DOMAIN=")) {
            domain_list = Some(doms.trim());
            continue;
        }
        let allowed_tok = matches!(
            lower.as_str(),
            "script"
                | "subdocument"
                | "xmlhttprequest"
                | "xhr"
                | "stylesheet"
                | "image"
                | "font"
                | "media"
                | "other"
                | "important"
                | "all"
        ) || (is_allow && lower == "document");
        if !allowed_tok {
            return None;
        }
    }
    if !is_allow && !has_third_party {
        return None;
    }
    if let Some(doms) = domain_list {
        let mut pos = Vec::new();
        let mut neg = Vec::new();
        for d in doms.split('|') {
            let d = d.trim();
            if d.is_empty() {
                continue;
            }
            if let Some(stripped) = d.strip_prefix('~') {
                if !stripped.is_empty() {
                    neg.push(stripped);
                }
            } else {
                pos.push(d);
            }
        }
        if !pos.is_empty() && neg.is_empty() {
            return Some(ThirdPartyOpts::Scoped {
                sites: pos,
                negated_only: false,
            });
        }
        if !neg.is_empty() && pos.is_empty() {
            return Some(ThirdPartyOpts::Scoped {
                sites: neg,
                negated_only: true,
            });
        }
        return None;
    }
    if has_third_party {
        Some(ThirdPartyOpts::Unscoped)
    } else {
        None
    }
}

fn is_safe_css_declarations(decls: &str) -> bool {
    if decls.is_empty() || decls.len() > 180 {
        return false;
    }
    if decls.contains('{')
        || decls.contains('}')
        || decls.contains('<')
        || decls.contains('\n')
        || decls.contains('\r')
    {
        return false;
    }
    let lower = decls.to_ascii_lowercase();
    !lower.contains("url(")
        && !lower.contains("expression(")
        && !lower.contains("javascript:")
        && !lower.contains("@import")
}

fn site_pattern_matches(initiator: &str, pattern: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.');
    if pat.is_empty() {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(".*") {
        // e.g. "zalando.*" matches "zalando.de", "www.zalando.co.uk"
        let dot_prefix = format!("{}.", prefix);
        if initiator.starts_with(&dot_prefix) {
            return true;
        }
        let mid = format!(".{}.", prefix);
        return initiator.contains(&mid);
    }
    initiator == pat
        || (initiator.len() > pat.len()
            && initiator.ends_with(pat)
            && initiator.as_bytes()[initiator.len() - pat.len() - 1] == b'.')
}

fn matches_third_party_site_map(
    target_norm: &str,
    initiator_norm: &str,
    map: &HashMap<String, Vec<String>>,
) -> bool {
    if map.is_empty() {
        return false;
    }
    for cand in domain_ancestors(target_norm) {
        if let Some(sites) = map.get(cand) {
            if sites.iter().any(|p| site_pattern_matches(initiator_norm, p)) {
                return true;
            }
        }
    }
    false
}

fn extract_adguard_domain(s: &str) -> Option<String> {
    let stripped = s.strip_prefix("||").unwrap_or(s);
    if stripped.contains('/') || stripped.contains('*') {
        return None;
    }
    let dom = stripped.trim_end_matches('^');
    let norm = normalize_domain(dom);
    if is_valid_domain_token(&norm) {
        Some(norm)
    } else {
        None
    }
}

/// Reject a 200 response that is not a usable filter list (an HTML error / captive-portal
/// page, or a list with no rules), so a bad download never replaces the cached good copy
/// and the UI reports it as failed instead of silently showing 0 rules.
fn validate_list_body(body: String) -> Result<String, String> {
    let head: String = body.trim_start().chars().take(256).collect::<String>().to_ascii_lowercase();
    if head.starts_with("<!doctype html") || head.starts_with("<html") {
        return Err("server returned an HTML page, not a filter list".to_string());
    }
    if count_non_comment_lines(&body) == 0 {
        return Err("list is empty upstream (0 rules); URL probably moved".to_string());
    }
    Ok(body)
}

fn count_non_comment_lines(content: &str) -> usize {
    content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .count()
}

/// Resolve IPv4 A records directly via UDP/53 (bypassing Android `netd` so list updates
/// never stall or loop through local DNS interception).
async fn resolve_ipv4_udp(host: &str) -> Vec<std::net::Ipv4Addr> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return vec![ip];
    }
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&[0x42, 0x19, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Vec::new();
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    for resolver in ["8.8.8.8:53", "1.1.1.1:53"] {
        let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        if sock.send_to(&query, resolver).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await else {
            continue;
        };
        if n < 12 || buf[0] != 0x42 || buf[1] != 0x19 {
            continue;
        }
        let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let mut off = 12usize;
        // Skip questions
        for _ in 0..qdcount {
            off = skip_dns_name(&buf[..n], off);
            off = off.saturating_add(4);
        }
        let mut ips = Vec::new();
        for _ in 0..ancount {
            if off >= n {
                break;
            }
            off = skip_dns_name(&buf[..n], off);
            if off + 10 > n {
                break;
            }
            let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let rclass = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
            let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
            off += 10;
            if off + rdlen > n {
                break;
            }
            if rtype == 1 && rclass == 1 && rdlen == 4 {
                ips.push(std::net::Ipv4Addr::new(
                    buf[off],
                    buf[off + 1],
                    buf[off + 2],
                    buf[off + 3],
                ));
            }
            off += rdlen;
        }
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> usize {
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

/// Connect preferring direct UDP/53 IPv4 resolution (immune to Android `netd` stalls)
/// with per-address connect timeout and `lookup_host` fallback.
async fn connect_prefer_ipv4(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut addrs: Vec<std::net::SocketAddr> = resolve_ipv4_udp(host)
        .await
        .into_iter()
        .map(|ip| std::net::SocketAddr::new(std::net::IpAddr::V4(ip), port))
        .collect();

    if addrs.is_empty() {
        addrs = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| format!("DNS timeout resolving {}:{}", host, port))?
        .map_err(|e| format!("DNS error resolving {}:{}: {}", host, port, e))?
        .collect();
        addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    }

    if addrs.is_empty() {
        return Err(format!("no addresses resolved for {}:{}", host, port));
    }

    let mut last_err = String::new();
    for addr in addrs {
        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = format!("connect {}: {}", addr, e);
            }
            Err(_) => {
                last_err = format!("connect timeout {}", addr);
            }
        }
    }
    Err(if last_err.is_empty() {
        format!("failed to connect to {}:{}", host, port)
    } else {
        last_err
    })
}

/// Largest filter list accepted (decoded). The biggest default list is ~6 MB.
pub(crate) const MAX_LIST_BYTES: usize = 32 * 1024 * 1024;

/// Minimal pure-Rust async HTTP/HTTPS GET client for filter list updates.
pub(crate) async fn fetch_url(url: &str, max_redirects: usize) -> Result<String, String> {
    fetch_url_limited(url, max_redirects, MAX_LIST_BYTES).await
}

/// `fetch_url` with an explicit cap on the body size (raw, dechunked and gunzipped).
/// Truncated bodies (short `Content-Length`, missing last chunk) are errors, redirects keep
/// the port of relative `Location`s, and an https -> http downgrade is refused.
pub(crate) async fn fetch_url_limited(
    url: &str,
    max_redirects: usize,
    max_bytes: usize,
) -> Result<String, String> {
    // Headers + chunk framing on top of the body cap.
    let read_cap = (max_bytes as u64).saturating_add(256 * 1024);
    let mut current = url.to_string();
    for _ in 0..=max_redirects {
        let (is_https, host, port, path) = parse_http_url(&current)?;
        let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) {
            host.clone()
        } else {
            format!("{}:{}", host, port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ihateadsd/0.1\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
            path, host_hdr
        );

        let raw = tokio::time::timeout(Duration::from_secs(25), async {
            let tcp = connect_prefer_ipv4(&host, port).await?;
            let mut buf = Vec::with_capacity(64 * 1024);
            if is_https {
                let mut root_store = rustls::RootCertStore::empty();
                root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let tls_cfg = rustls::ClientConfig::builder()
                    .with_root_certificates(root_store)
                    .with_no_client_auth();
                let connector = TlsConnector::from(Arc::new(tls_cfg));
                let server_name = ServerName::try_from(host.clone())
                    .map_err(|_| format!("invalid TLS host: {}", host))?;
                let mut stream = connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(|e| format!("tls handshake {}: {}", host, e))?;
                stream
                    .write_all(req.as_bytes())
                    .await
                    .map_err(|e| format!("tls write: {}", e))?;
                (&mut stream)
                    .take(read_cap + 1)
                    .read_to_end(&mut buf)
                    .await
                    .map_err(|e| format!("tls read: {}", e))?;
            } else {
                let mut stream = tcp;
                stream
                    .write_all(req.as_bytes())
                    .await
                    .map_err(|e| format!("tcp write: {}", e))?;
                (&mut stream)
                    .take(read_cap + 1)
                    .read_to_end(&mut buf)
                    .await
                    .map_err(|e| format!("tcp read: {}", e))?;
            }
            if buf.len() as u64 > read_cap {
                return Err(format!("response larger than {} bytes", max_bytes));
            }
            Ok::<Vec<u8>, String>(buf)
        })
        .await
        .map_err(|_| format!("timeout fetching {}", current))??;

        let header_end = find_header_end(&raw)
            .ok_or_else(|| "malformed HTTP response (missing header separator)".to_string())?;
        let header_str = String::from_utf8_lossy(&raw[..header_end]);
        let mut lines = header_str.lines();
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        let mut location: Option<String> = None;
        let mut is_chunked = false;
        let mut is_gzip = false;
        let mut content_length: Option<usize> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let k = k.trim().to_ascii_lowercase();
                let v = v.trim();
                if k == "location" {
                    location = Some(v.to_string());
                } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                } else if k == "content-encoding" && v.to_ascii_lowercase().contains("gzip") {
                    is_gzip = true;
                } else if k == "content-length" {
                    content_length = v.parse::<usize>().ok();
                }
            }
        }

        if (300..400).contains(&status_code) {
            if let Some(loc) = location {
                let next = resolve_redirect(is_https, &host, port, &path, &loc)?;
                if is_https && next.starts_with("http://") {
                    return Err(format!("refusing https -> http redirect to {}", next));
                }
                current = next;
                continue;
            }
        }

        if !(200..300).contains(&status_code) {
            return Err(format!("HTTP {} for {}", status_code, current));
        }

        let body_slice = &raw[header_end + 4..];
        let decoded_body = if is_chunked {
            decode_chunked(body_slice)?
        } else if let Some(cl) = content_length {
            if body_slice.len() < cl {
                return Err(format!(
                    "truncated download: got {} of {} bytes",
                    body_slice.len(),
                    cl
                ));
            }
            body_slice[..cl].to_vec()
        } else {
            body_slice.to_vec()
        };
        drop(raw);
        if decoded_body.len() > max_bytes {
            return Err(format!("response larger than {} bytes", max_bytes));
        }

        let final_bytes = if is_gzip {
            let gz = GzDecoder::new(&decoded_body[..]);
            let mut out = Vec::new();
            gz.take(max_bytes as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("gzip decode error: {}", e))?;
            if out.len() > max_bytes {
                return Err(format!("decompressed response larger than {} bytes", max_bytes));
            }
            out
        } else {
            decoded_body
        };

        return Ok(String::from_utf8_lossy(&final_bytes).into_owned());
    }
    Err("too many redirects".to_string())
}

/// Resolve a `Location` header against the current request URL, keeping the port.
fn resolve_redirect(is_https: bool, host: &str, port: u16, path: &str, loc: &str) -> Result<String, String> {
    let loc = loc.trim();
    if loc.is_empty() {
        return Err("empty redirect Location".to_string());
    }
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Ok(loc.to_string());
    }
    let scheme = if is_https { "https" } else { "http" };
    if let Some(rest) = loc.strip_prefix("//") {
        return Ok(format!("{}://{}", scheme, rest));
    }
    if lower.contains("://") || lower.starts_with("javascript:") || lower.starts_with("data:") {
        return Err(format!("unsupported redirect Location: {}", loc));
    }
    let authority = if (is_https && port == 443) || (!is_https && port == 80) {
        host.to_string()
    } else {
        format!("{}:{}", host, port)
    };
    if loc.starts_with('/') {
        return Ok(format!("{}://{}{}", scheme, authority, loc));
    }
    // Relative path: resolve against the directory of the current path.
    let base_path = path.split(['?', '#']).next().unwrap_or("/");
    let dir = match base_path.rfind('/') {
        Some(i) => &base_path[..=i],
        None => "/",
    };
    Ok(format!("{}://{}{}{}", scheme, authority, dir, loc))
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (is_https, rest, default_port) = if let Some(r) = url.strip_prefix("https://") {
        (true, r, 443u16)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err(format!("unsupported URL scheme: {}", url));
    };

    let (authority, path) = match rest.find(['/', '?', '#']) {
        Some(idx) if rest.as_bytes()[idx] == b'/' => (&rest[..idx], rest[idx..].to_string()),
        Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
        None => (rest, "/".to_string()),
    };
    let path = path.split('#').next().unwrap_or("/").to_string();

    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') => {
            let parsed = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {}", url))?;
            (h.to_string(), parsed)
        }
        _ => (authority.to_string(), default_port),
    };

    if host.is_empty() {
        return Err(format!("empty host in URL: {}", url));
    }
    if host.contains('@') || host.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(format!("invalid host in URL: {}", url));
    }
    Ok((is_https, host, port, path))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Decode a chunked body. A missing terminal `0` chunk or a short chunk is an error
/// (truncated download), and chunk sizes are bounds-checked (no overflow panic).
fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    loop {
        let Some(rel_end) = data.get(i..).and_then(|d| d.windows(2).position(|w| w == b"\r\n")) else {
            return Err("truncated chunked download (missing final chunk)".to_string());
        };
        let size_line = String::from_utf8_lossy(&data[i..i + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("bad chunk size line {:?}", size_hex))?;
        i += rel_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        let end = i
            .checked_add(chunk_len)
            .filter(|e| *e <= data.len())
            .ok_or_else(|| "truncated chunked download (short chunk)".to_string())?;
        out.extend_from_slice(&data[i..end]);
        i = end;
        if data.get(i..i + 2) == Some(b"\r\n") {
            i += 2;
        } else {
            return Err("malformed chunked encoding (missing CRLF after chunk)".to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn validate_list_body_rejects_empty_and_html() {
        assert!(super::validate_list_body("! Brave desktop filters\n".to_string()).is_err());
        assert!(super::validate_list_body("  <!DOCTYPE html><html><body>404</body></html>".to_string()).is_err());
        assert!(super::validate_list_body("<html><head></head></html>".to_string()).is_err());
        assert!(super::validate_list_body("! Title: x\n||ads.example^\n".to_string()).is_ok());
    }

    use super::*;

    #[test]
    fn test_filter_rules_domains_allow_url_cosmetic() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        let sample = "\
# Comment
! AdGuard comment
0.0.0.0 ads.example.com
127.0.0.1 tracker.net
||doubleclick.net^
@@||safe.doubleclick.net^
||cdn.site.com/ads/banner
/adserver/pixel.gif
##.global-ad-banner
news.example.org##.promo-box
news.example.org#@#.global-ad-banner
";
        parse_filter_content(sample, &mut state, false, false);
        *engine.state.write().unwrap() = state;

        assert!(engine.is_domain_blocked("ads.example.com"));
        assert!(engine.is_domain_blocked("sub.ads.example.com"));
        assert!(engine.is_domain_blocked("tracker.net"));
        assert!(engine.is_domain_blocked("a.b.doubleclick.net"));
        assert!(!engine.is_domain_blocked("safe.doubleclick.net"));
        assert!(!engine.is_domain_blocked("sub.safe.doubleclick.net"));
        assert!(!engine.is_domain_blocked("clean.example.com"));

        assert!(engine.is_url_blocked("cdn.site.com", "https://cdn.site.com/ads/banner.js"));
        assert!(engine.is_url_blocked("clean.org", "https://clean.org/adserver/pixel.gif?id=1"));
        assert!(!engine.is_url_blocked("clean.org", "https://clean.org/index.html"));

        let css_other = engine.cosmetic_css("other.org").unwrap();
        assert!(css_other.contains(".global-ad-banner"));
        assert!(!css_other.contains(".promo-box"));

        let css_news = engine.cosmetic_css("sub.news.example.org").unwrap();
        assert!(css_news.contains(".promo-box"));
        assert!(!css_news.contains(".global-ad-banner"));
    }

    #[test]
    fn test_cosmetic_skips_procedural_and_scriptlets() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        let sample = "\
##.valid-ad
###ad_slot_1
##div:has(.sponsored)
##div:has-text(Sponsored)
example.com#?#div:xpath(//ad)
example.com#%#//scriptlet('abort-on-property-read')
example.com##.site-ad
example.com##.bad{color:red}
";
        parse_filter_content(sample, &mut state, false, false);
        *engine.state.write().unwrap() = state;

        let css = engine.cosmetic_css("example.com").unwrap();
        assert!(css.contains(".site-ad"));
        assert!(css.contains(".valid-ad"));
        assert!(css.contains("#ad_slot_1"));
        assert!(!css.contains(":has("));
        assert!(!css.contains(":has-text("));
        assert!(!css.contains("xpath"));
        assert!(!css.contains("scriptlet"));
        assert!(!css.contains(".bad"));
    }

    #[test]
    fn test_scoped_adguard_options_do_not_leak_to_global_dns() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        let sample = "\
||doubleclick.net^
@@||doubleclick.net^$domain=example.com
@@||doubleclick.net^$third-party,script
||google.com^$third-party,domain=foo.com
||cdn.example.net^$badfilter
||ads.important.test^$important
@@||ok.important.test^$important
";
        parse_filter_content(sample, &mut state, false, false);
        *engine.state.write().unwrap() = state;

        assert!(engine.is_domain_blocked("ad.doubleclick.net"));
        assert!(!engine.is_domain_blocked("google.com"));
        assert!(!engine.is_domain_blocked("cdn.example.net"));
        assert!(engine.is_domain_blocked("ads.important.test"));
        assert!(!engine.is_domain_blocked("ok.important.test"));
    }

    #[test]
    fn test_cosmetic_only_lists_and_push_safety_allowlist() {
        assert!(is_cosmetic_only_list(
            "AdGuard Base Filter (Cosmetic)",
            "https://filters.adtidy.org/android/filters/2_optimized.txt"
        ));
        assert!(is_cosmetic_only_list(
            "AdGuard Mobile Ads Filter",
            "https://filters.adtidy.org/android/filters/11_optimized.txt"
        ));
        assert!(!is_cosmetic_only_list(
            "AdGuard DNS Filter",
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
        ));
        assert!(!is_cosmetic_only_list(
            "HaGeZi Multi Normal",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt"
        ));

        let engine = FilterEngine::new();
        let mut state = FilterState::default();

        // Cosmetic-only list: domain rules ignored for DNS, cosmetic + URL rules kept
        let cosmetic_sample = "\
||graph.instagram.com^
||some-app-api.example.com^
||cdn.site.com/ads/banner
example.com##.promo-banner
";
        parse_filter_content(cosmetic_sample, &mut state, false, true);

        // Even if a DNS list tries to block push/messaging domains, safety allowlist protects them
        let dns_sample = "\
||ad.doubleclick.net^
||pagead2.googlesyndication.com^
||i.instagram.com^
||edge-mqtt.facebook.com^
||graph.facebook.com^
||push.heytapmobile.com^
||mtalk.google.com^
||g.whatsapp.net^
";
        parse_filter_content(dns_sample, &mut state, false, false);
        for dom in ESSENTIAL_PUSH_ALLOWLIST {
            state.allowed_domains.insert(dom);
        }
        state.blocked_domains.finalize();
        state.allowed_domains.finalize();
        *engine.state.write().unwrap() = state;

        assert!(!engine.is_domain_blocked("some-app-api.example.com"));
        assert!(!engine.is_domain_blocked("i.instagram.com"));
        assert!(!engine.is_domain_blocked("graph.instagram.com"));
        assert!(!engine.is_domain_blocked("edge-mqtt.facebook.com"));
        assert!(!engine.is_domain_blocked("graph.facebook.com"));
        assert!(!engine.is_domain_blocked("push.heytapmobile.com"));
        assert!(!engine.is_domain_blocked("mtalk.google.com"));
        assert!(!engine.is_domain_blocked("g.whatsapp.net"));

        assert!(engine.is_domain_blocked("ad.doubleclick.net"));
        assert!(engine.is_domain_blocked("pagead2.googlesyndication.com"));
        assert!(engine.is_url_blocked("cdn.site.com", "https://cdn.site.com/ads/banner.js"));
        assert!(engine.cosmetic_css("example.com").unwrap().contains(".promo-banner"));
    }

    #[test]
    fn test_custom_block_cosmetic_rule_applies_to_domain() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.custom_block = vec!["example.com##.promo-modal".to_string()];
        let engine = FilterEngine::new();
        engine.load_from_disk(&cfg);
        let css = engine.cosmetic_css("example.com").expect("cosmetic CSS expected");
        assert!(css.contains(".promo-modal"), "got css: {}", css);
        assert!(
            !engine
                .cosmetic_css("other.com")
                .unwrap_or_default()
                .contains(".promo-modal")
        );
    }

    #[test]
    fn test_check_url_custom_block_overrides_upstream_allowlist() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        parse_rule_line("@@||tracker.example.com^", &mut state, false, false, false);
        parse_rule_line("tracker.example.com", &mut state, true, false, false);
        *engine.state.write().unwrap() = state;

        let dns_dec = engine.check_domain("tracker.example.com");
        assert!(dns_dec.blocked);
        assert_eq!(dns_dec.reason, Some("custom_block"));

        let url_dec = engine.check_url("tracker.example.com", "https://tracker.example.com/pixel.js");
        assert!(url_dec.blocked);
        assert_eq!(url_dec.reason, Some("custom_block"));
    }

    #[test]
    fn test_domain_set_arena_dedup_and_parent_match() {
        let mut set = DomainSet::default();
        set.insert("ads.example.com");
        set.insert("track.net");
        set.insert("ads.example.com"); // duplicate
        set.finalize();
        assert_eq!(set.len(), 2);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("track.net"));
        assert!(!set.contains("example.com"));
        assert!(matches_domain_set_or_parent("sub.ads.example.com", &set));
        assert!(!matches_domain_set_or_parent("good.example.com", &set));
    }

    #[test]
    fn test_subdomain_pruning_preserves_allowlist_exceptions() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        for dom in ["ads.com", "a.ads.com", "b.ads.com", "bad.good.ads.com"] {
            state.blocked_domains.insert(dom);
        }
        state.allowed_domains.insert("good.ads.com");
        state.blocked_domains.finalize();
        state.allowed_domains.finalize();
        state
            .blocked_domains
            .prune_covered_subdomains(&state.allowed_domains, &state.custom_allowed_domains);

        // a.ads.com and b.ads.com are pruned; ads.com and bad.good.ads.com remain
        assert_eq!(state.blocked_domains.len(), 2);
        assert!(state.blocked_domains.contains("ads.com"));
        assert!(state.blocked_domains.contains("bad.good.ads.com"));
        assert!(!state.blocked_domains.contains("a.ads.com"));
        assert!(!state.blocked_domains.contains("b.ads.com"));

        *engine.state.write().unwrap() = state;
        assert!(engine.is_domain_blocked("a.ads.com"));
        assert!(engine.is_domain_blocked("b.ads.com"));
        assert!(!engine.is_domain_blocked("good.ads.com"));
        assert!(!engine.is_domain_blocked("other.good.ads.com"));
        assert!(!engine.is_domain_blocked("bad.good.ads.com"));
    }

    #[test]
    fn test_collapse_exempt_sites() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        state.custom_allowed_domains.insert("mybank.example".to_string());
        *engine.state.write().unwrap() = state;
        // User-allowlisted sites (and their subdomains) are exempt.
        assert!(engine.is_collapse_exempt_site("mybank.example"));
        assert!(engine.is_collapse_exempt_site("www.MyBank.example"));
        // Essential-service allowlist is exempt.
        assert!(engine.is_collapse_exempt_site("accounts.google.com"));
        // Empty host is exempt (nothing to match against).
        assert!(engine.is_collapse_exempt_site(""));
        // Ordinary news sites are not exempt.
        assert!(!engine.is_collapse_exempt_site("www.news.example"));
        assert!(!engine.is_collapse_exempt_site("example.org"));
    }

    #[test]
    fn test_essential_service_allowlist_and_custom_block_override() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        // Simulate third-party blocklists blocking essential services as well as real ad/telemetry domains
        for dom in [
            "notifications.googleapis.com",
            "mtalk.google.com",
            "alt1-mtalk.google.com",
            "s.youtube.com",
            "t.co",
            "bit.ly",
            "cloudflare.com",
            "challenges.cloudflare.com",
            "hcaptcha.com",
            "recaptcha.net",
            "cdn.jsdelivr.net",
            "g.whatsapp.net",
            "gvt2.com",
            "beacons.gvt2.com",
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "google-analytics.com",
            "app-measurement.com",
            "firebase-settings.crashlytics.com",
            "an.facebook.com",
            "pixel.facebook.com",
            "logging.instagram.com",
            "static.cloudflareinsights.com",
        ] {
            state.blocked_domains.insert(dom);
        }
        state.blocked_domains.finalize();
        // User explicitly custom-blocks cdnjs.cloudflare.com
        state
            .custom_blocked_domains
            .insert("cdnjs.cloudflare.com".to_string());
        *engine.state.write().unwrap() = state;

        // Essential service domains are allowed despite third-party blocklists
        for allowed in [
            "notifications.googleapis.com",
            "mtalk.google.com",
            "alt1-mtalk.google.com",
            "s.youtube.com",
            "t.co",
            "bit.ly",
            "challenges.cloudflare.com",
            "turnstile.cloudflare.com",
            "hcaptcha.com",
            "js.hcaptcha.com",
            "assets.hcaptcha.com",
            "newassets.hcaptcha.com",
            "imgs.hcaptcha.com",
            "recaptcha.net",
            "www.recaptcha.net",
            "cdn.jsdelivr.net",
            "g.whatsapp.net",
            "r1---sn-4g5e6nsz.gvt2.com",
        ] {
            let dec = engine.check_domain(allowed);
            assert!(!dec.blocked, "{} should be allowed", allowed);
            assert_eq!(dec.reason, Some("essential_allow"));
            assert!(!engine.is_url_blocked(allowed, &format!("https://{}/api.js", allowed)));
        }

        // Ad, tracker, and telemetry domains remain 100% blocked
        for blocked in [
            "beacons.gvt2.com",
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "google-analytics.com",
            "app-measurement.com",
            "firebase-settings.crashlytics.com",
            "an.facebook.com",
            "pixel.facebook.com",
            "logging.instagram.com",
            "static.cloudflareinsights.com",
        ] {
            assert!(
                engine.is_domain_blocked(blocked),
                "{} should remain blocked",
                blocked
            );
        }

        // User custom_block still overrides essential service allowlist
        let custom_dec = engine.check_domain("cdnjs.cloudflare.com");
        assert!(custom_dec.blocked);
        assert_eq!(custom_dec.reason, Some("custom_block"));
    }

    #[test]
    fn test_brave_and_ubo_cosmetic_exception_parsing() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        let sample = "\
! Title: Brave / uBO / Fanboy Cookie & Annoyances sample
##.cookie-banner-global
example.com##.site-cookie-modal
example.com#@#.cookie-banner-global
example.com##div:has-text(Accept Cookies)
example.com##div:upward(2)
example.com##div:watch-attr(class)
example.com##+js(set-cookie, consent, 1)
example.com#$#body { overflow: auto !important; }
||example.com/cookie-consent.js$script,third-party
||cdn.example.net^$third-party
";
        parse_filter_content(sample, &mut state, false, false);
        *engine.state.write().unwrap() = state;

        // Global cosmetic rule applies to arbitrary domains, except where #@#-exempted
        let other_css = engine.cosmetic_css("other.org").unwrap();
        assert!(other_css.contains(".cookie-banner-global"));
        assert!(!other_css.contains("has-text"));
        assert!(!other_css.contains("watch-attr"));
        assert!(!other_css.contains("+js("));

        let ex_css = engine.cosmetic_css("example.com").unwrap();
        assert!(ex_css.contains(".site-cookie-modal"));
        assert!(!ex_css.contains(".cookie-banner-global"));

        // Path-scoped and browser-modifier rules must NOT become whole-domain DNS blocks
        assert!(!engine.is_domain_blocked("example.com"));
        assert!(!engine.is_domain_blocked("cdn.example.net"));
    }

    #[test]
    fn test_third_party_https_cmp_blocking_and_style_rules() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        let sample = "\
||usercentrics.eu^$third-party
||consent.cookiebot.com^$script,third-party
||cdn.cookielaw.org/scripttemplates/^$third-party
@@||usercentrics.eu^$script,subdocument,xmlhttprequest,domain=zalando.de|zalando.*
nyteknik.se#$#body { overflow: auto !important; }
nyteknik.se##html:style(overflow: visible !important)
";
        state.in_annoyances_list = true;
        parse_filter_content(sample, &mut state, false, true);
        state.in_annoyances_list = false;
        state.third_party_blocked_domains.finalize();
        state.third_party_allowed_domains.finalize();
        *engine.state.write().unwrap() = state;

        // DNS must NOT block third-party-only rules
        assert!(!engine.is_domain_blocked("web.cmp.usercentrics.eu"));
        assert!(!engine.is_domain_blocked("consent.cookiebot.com"));

        // First-party HTTPS request to usercentrics.eu is allowed
        let fp = engine.check_https_url(
            "web.cmp.usercentrics.eu",
            "https://web.cmp.usercentrics.eu/ui/loader.js",
            Some("usercentrics.eu"),
            false,
        );
        assert!(!fp.blocked);

        // Third-party HTTPS request from nyteknik.se to usercentrics.eu is BLOCKED
        let tp = engine.check_https_url(
            "web.cmp.usercentrics.eu",
            "https://web.cmp.usercentrics.eu/ui/loader.js",
            Some("www.nyteknik.se"),
            true,
        );
        assert!(tp.blocked);
        assert_eq!(tp.reason, Some("third_party_rule"));

        // Third-party $script,third-party and URL pattern also blocked
        let cb = engine.check_https_url(
            "consent.cookiebot.com",
            "https://consent.cookiebot.com/uc.js",
            Some("www.nyteknik.se"),
            true,
        );
        assert!(cb.blocked);
        assert_eq!(cb.reason, Some("third_party_rule"));

        let ot = engine.check_https_url(
            "cdn.cookielaw.org",
            "https://cdn.cookielaw.org/scripttemplates/otSDKStub.js",
            Some("www.nyteknik.se"),
            true,
        );
        assert!(ot.blocked);
        assert_eq!(ot.reason, Some("third_party_url"));

        // Scoped @@||usercentrics.eu^$...,domain=zalando.de|zalando.* allows zalando.de & zalando.fr
        let zal = engine.check_https_url(
            "web.cmp.usercentrics.eu",
            "https://web.cmp.usercentrics.eu/ui/loader.js",
            Some("www.zalando.de"),
            true,
        );
        assert!(!zal.blocked);
        assert_eq!(zal.reason, Some("third_party_allow"));

        let zal_fr = engine.check_https_url(
            "web.cmp.usercentrics.eu",
            "https://web.cmp.usercentrics.eu/ui/loader.js",
            Some("www.zalando.fr"),
            true,
        );
        assert!(!zal_fr.blocked);

        // #$# and :style(...) rules emit valid CSS for nyteknik.se
        let css = engine.cosmetic_css("www.nyteknik.se").unwrap();
        assert!(css.contains("body { overflow: auto !important; }"));
        assert!(css.contains("html { overflow: visible !important; }"));
    }

    // ---- v1.0.103 review fixes (code-review-2026-12-12/filter.md) ----

    async fn serve_once(l: &tokio::net::TcpListener, resp: Vec<u8>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf).await;
        let _ = s.write_all(&resp).await;
        let _ = s.shutdown().await;
    }

    #[tokio::test]
    async fn fetch_url_rejects_truncation_and_keeps_redirect_port() {
        let l = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = l.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{}/list.txt", port);
        // Relative redirect keeps the port (#10).
        let l1 = l.clone();
        let h = tokio::spawn(async move {
            serve_once(&l1, b"HTTP/1.1 302 Found\r\nLocation: /list2.txt\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
            serve_once(&l1, b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n||a.example^\n".to_vec()).await;
        });
        let r = fetch_url(&url, 5).await;
        h.await.unwrap();
        assert_eq!(r.unwrap(), "||a.example^\n");
        // Truncated chunked body (#10).
        let l2 = l.clone();
        let h = tokio::spawn(async move {
            serve_once(&l2, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n||a.example^\n||b.\r\n400\r\nexample^\n||c.example^\n".to_vec()).await;
        });
        assert!(fetch_url(&url, 5).await.is_err());
        h.await.unwrap();
        // Short Content-Length body (#10).
        let l3 = l.clone();
        let h = tokio::spawn(async move {
            serve_once(&l3, b"HTTP/1.1 200 OK\r\nContent-Length: 500000\r\n\r\n||a.example^\n||b.exa".to_vec()).await;
        });
        assert!(fetch_url(&url, 5).await.is_err());
        h.await.unwrap();
        // Complete chunked body still works.
        let l4 = l.clone();
        let h = tokio::spawn(async move {
            serve_once(&l4, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nd\r\n||a.example^\n\r\n0\r\n\r\n".to_vec()).await;
        });
        assert_eq!(fetch_url(&url, 5).await.unwrap(), "||a.example^\n");
        h.await.unwrap();
        // Size cap (#9).
        let l5 = l.clone();
        let h = tokio::spawn(async move {
            let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n".to_vec();
            resp.extend(std::iter::repeat(b'a').take(4096));
            serve_once(&l5, resp).await;
        });
        assert!(fetch_url_limited(&url, 5, 1024).await.is_err());
        h.await.unwrap();
    }

    #[test]
    fn decode_chunked_overflow_and_redirect_rules() {
        // T1-M1: huge chunk size must not panic (#9).
        assert!(decode_chunked(b"ffffffffffffffff\r\nabc\r\n").is_err());
        assert!(decode_chunked(b"3\r\nabc\r\n").is_err()); // no terminal chunk
        assert_eq!(decode_chunked(b"3\r\nabc\r\n0\r\n\r\n").unwrap(), b"abc");
        // Relative Location keeps scheme + port; https -> http is refused in fetch_url.
        assert_eq!(
            resolve_redirect(true, "h.example", 8443, "/a/b.txt", "/c.txt").unwrap(),
            "https://h.example:8443/c.txt"
        );
        assert_eq!(
            resolve_redirect(false, "h.example", 80, "/a/b.txt?x=1", "c.txt").unwrap(),
            "http://h.example/a/c.txt"
        );
        assert_eq!(
            resolve_redirect(true, "h.example", 443, "/", "//cdn.example/x").unwrap(),
            "https://cdn.example/x"
        );
        assert!(parse_http_url("http://h.example:99999/").is_err());
    }

    #[test]
    fn sanitize_filename_no_collisions_and_legacy_names_kept() {
        // Lossless names keep their historical cache file (no re-download on upgrade).
        assert_eq!(sanitize_filename("AdGuard DNS Filter"), "adguard_dns_filter.txt");
        assert_eq!(sanitize_filename("EasyList"), "easylist.txt");
        // Punctuation / non-ASCII variants no longer collide (#15).
        assert_ne!(sanitize_filename("Ad-List (v2)"), sanitize_filename("Ad-List v2"));
        assert_ne!(sanitize_filename("Список рекламы"), sanitize_filename("中文广告"));
        assert!(sanitize_filename("中文广告").starts_with("list-"));
        assert_eq!(legacy_sanitize_filename("中文广告"), "list.txt");
        // Every preset still gets a unique file.
        let names: HashSet<String> = crate::config::Config::default()
            .filter_lists
            .iter()
            .map(|l| sanitize_filename(&l.name))
            .collect();
        assert_eq!(names.len(), crate::config::Config::default().filter_lists.len());
    }

    #[test]
    fn lists_due_uses_wall_clock_age() {
        let mut cfg = crate::config::Config::default();
        for l in &mut cfg.filter_lists {
            l.last_updated = 1_000_000;
        }
        assert!(!FilterEngine::lists_due(&cfg, 1_000_000 + 3600, 86_400));
        assert!(FilterEngine::lists_due(&cfg, 1_000_000 + 86_400, 86_400));
        // Clock far in the past relative to a stamp (wrong RTC at boot) also refreshes.
        assert!(FilterEngine::lists_due(&cfg, 1_000, 86_400));
    }

}



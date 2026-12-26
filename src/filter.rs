use crate::config::{data_dir, Config, SharedConfig};
use crate::stats::unix_now;
use flate2::read::GzDecoder;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A list download fails when no byte arrives for this long (connect + headers keep 60 s).
const LIST_BODY_IDLE: Duration = Duration::from_secs(30);
/// Hard limit for one list body, however slowly it arrives.
const LIST_BODY_MAX: Duration = Duration::from_secs(15 * 60);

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
    /// The server said the list did not change since the cached copy (HTTP 304).
    #[serde(default)]
    pub unchanged: bool,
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
    /// Open-addressing index over `spans` for the per-query lookup (built by `finalize`):
    /// slot = `span index + 1`, 0 = empty; a hit is always confirmed against the arena.
    table: Vec<u32>,
}

/// Hasher for the user's own domain sets (checked on every query): multiply-rotate,
/// much cheaper than the default SipHash for short keys that come from the user.
#[derive(Default, Clone, Copy)]
struct DomainHasher(u64);

impl std::hash::Hasher for DomainHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(8) {
            let mut buf = [0u8; 8];
            buf[..c.len()].copy_from_slice(c);
            self.0 = (self.0.rotate_left(5) ^ u64::from_le_bytes(buf))
                .wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
    #[inline]
    fn write_u8(&mut self, b: u8) {
        self.0 = (self.0.rotate_left(5) ^ b as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type DomainNameSet = HashSet<String, std::hash::BuildHasherDefault<DomainHasher>>;

/// Sets this large (16 M names) keep the sorted search only: slots hold a 24-bit index.
const TABLE_MAX_ENTRIES: usize = (1 << 24) - 1;
const TABLE_TAG_MASK: u32 = 0xff00_0000;

/// Tag bits of a slot, from hash bits the slot position does not use.
#[inline]
fn table_tag(h: u64) -> u32 {
    (h as u32) & TABLE_TAG_MASK
}

/// Fast 64-bit hash of a domain name (multiply-rotate over 8-byte words), used only for
/// the in-memory lookup table; the high bits pick the slot.
#[inline]
fn domain_hash(s: &str) -> u64 {
    const K: u64 = 0x9e37_79b9_7f4a_7c15;
    let b = s.as_bytes();
    let mut h: u64 = (b.len() as u64).wrapping_mul(K);
    let (chunks, rest) = b.as_chunks::<8>();
    for c in chunks {
        h = (h.rotate_left(23) ^ u64::from_le_bytes(*c)).wrapping_mul(K);
    }
    if !rest.is_empty() {
        let mut buf = [0u8; 8];
        buf[..rest.len()].copy_from_slice(rest);
        h = (h.rotate_left(23) ^ u64::from_le_bytes(buf)).wrapping_mul(K);
    }
    // Final mix so every input bit reaches the high bits.
    h ^= h >> 29;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^ (h >> 32)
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
        self.table = Vec::new();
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
            self.table = Vec::new();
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
        self.build_table();
    }

    /// (Re)builds the lookup table: 4 bytes per slot, load factor 2/5 .. 4/5. A slot holds
    /// an 8-bit tag of the hash (top byte) and `span index + 1`, so most probes that do not
    /// match never touch the arena.
    fn build_table(&mut self) {
        let n = self.spans.len();
        if n == 0 || n >= TABLE_MAX_ENTRIES {
            self.table = Vec::new();
            return;
        }
        let cap = (n + n / 4 + 1).next_power_of_two().max(16);
        let mask = cap - 1;
        let shift = 64 - cap.trailing_zeros();
        let mut table = vec![0u32; cap];
        for (i, &span) in self.spans.iter().enumerate() {
            let h = domain_hash(self.slice(span));
            let mut slot = (h >> shift) as usize;
            while table[slot] != 0 {
                slot = (slot + 1) & mask;
            }
            table[slot] = table_tag(h) | (i as u32 + 1);
        }
        self.table = table;
    }

    /// Index in `spans` through the lookup table.
    #[inline]
    fn table_lookup(&self, domain: &str) -> Option<usize> {
        let cap = self.table.len();
        let mask = cap - 1;
        let shift = 64 - cap.trailing_zeros();
        let h = domain_hash(domain);
        let tag = table_tag(h);
        let mut slot = (h >> shift) as usize;
        loop {
            let e = self.table[slot];
            if e == 0 {
                return None;
            }
            if e & TABLE_TAG_MASK == tag {
                let i = ((e & !TABLE_TAG_MASK) - 1) as usize;
                if self.slice(self.spans[i]) == domain {
                    return Some(i);
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.spans.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    /// Position of `domain` in the sorted set (only after `finalize`).
    #[inline]
    fn index_of(&self, domain: &str) -> Option<usize> {
        if !self.sorted {
            return None;
        }
        if !self.table.is_empty() {
            return self.table_lookup(domain);
        }
        self.spans
            .binary_search_by(|&span| self.slice(span).cmp(domain))
            .ok()
    }

    #[inline]
    fn contains(&self, domain: &str) -> bool {
        if !self.table.is_empty() {
            self.table_lookup(domain).is_some()
        } else if self.sorted {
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
        custom_allowed: &DomainNameSet,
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
    #[cfg(test)]
    fn prune_covered_subdomains(&mut self, allowed: &DomainSet, custom_allowed: &DomainNameSet) {
        self.prune_covered_subdomains_keeping(allowed, custom_allowed, |_| false);
    }

    /// `prune_covered_subdomains`, but entries for which `keep_anyway` is true are kept.
    fn prune_covered_subdomains_keeping(
        &mut self,
        allowed: &DomainSet,
        custom_allowed: &DomainNameSet,
        keep_anyway: impl Fn(&str) -> bool,
    ) {
        if !self.sorted || self.spans.is_empty() {
            return;
        }
        // One check per entry; the copy pass reuses the result.
        let keep: Vec<bool> = self
            .spans
            .iter()
            .map(|&span| {
                let d = self.slice(span);
                !self.is_covered_by_parent(d, allowed, custom_allowed) || keep_anyway(d)
            })
            .collect();
        let kept_count = keep.iter().filter(|k| **k).count();
        if kept_count == self.spans.len() {
            return;
        }
        // The old index is not needed for the copy: free it first (lower peak memory).
        self.table = Vec::new();
        let kept_bytes: usize = self
            .spans
            .iter()
            .zip(&keep)
            .filter(|(_, k)| **k)
            .map(|(span, _)| span.1 as usize)
            .sum();
        let mut compact = String::with_capacity(kept_bytes);
        let mut new_spans: Vec<(u32, u32)> = Vec::with_capacity(kept_count);
        for (&span, _) in self.spans.iter().zip(&keep).filter(|(_, k)| **k) {
            let start = compact.len() as u32;
            compact.push_str(self.slice(span));
            new_spans.push((start, span.1));
        }
        drop(keep);
        compact.shrink_to_fit();
        new_spans.shrink_to_fit();
        self.arena = compact;
        self.spans = new_spans;
        self.build_table();
    }
}

#[derive(Default)]
struct FilterState {
    blocked_domains: DomainSet,
    allowed_domains: DomainSet,
    /// `||d^$important`: wins over list allow rules (not over the user's custom allow).
    important_blocked_domains: DomainSet,
    /// `*.d` / `||*.d^`: blocks subdomains of d, not d itself.
    subdomain_blocked: DomainSet,
    custom_blocked_domains: DomainNameSet,
    custom_allowed_domains: DomainNameSet,
    url_rules: UrlRuleSet,
    url_allow_rules: UrlRuleSet,
    third_party_blocked_domains: DomainSet,
    /// Type-limited `$third-party,image` rules: domain -> request-type mask.
    third_party_typed_blocks: HashMap<String, u16>,
    third_party_allowed_domains: DomainSet,
    third_party_site_allows: HashMap<String, Vec<String>>,
    /// domain -> (initiator site pattern, request-type mask; 0 = all types)
    third_party_site_blocks: HashMap<String, Vec<(String, u16)>>,
    third_party_url_rules: UrlRuleSet,
    generic: GenericCosmetics,
    domain_cosmetic: HashMap<String, Vec<String>>,
    domain_cosmetic_style: HashMap<String, Vec<String>>,
    domain_cosmetic_except: HashMap<String, HashSet<String>>,
    has_entity_cosmetic: bool,
    /// Normalized rules cancelled by `$badfilter` (cleared after loading).
    badfilters: Badfilters,
    /// Scam warning page (v1.0.150): one bit per entry of `blocked_domains` /
    /// `important_blocked_domains`, set when that entry (or a parent) is on a security list.
    /// Empty when the page is off or no security list is enabled.
    scam_bits: Vec<u64>,
    scam_bits_important: Vec<u64>,
    scam_marked: usize,
    stats: FilterStats,
}

pub struct FilterEngine {
    state: RwLock<FilterState>,
    /// HTTPS filter engine for the web lists (`src/webfilter.rs`), rebuilt with this one.
    web: crate::webfilter::WebFilter,
    /// Per-host cosmetic CSS cache (net-mitm audit F9). Cleared on every reload.
    cosmetic_cache: Mutex<HashMap<String, CosmeticCacheEntry>>,
    /// Serializes `update_lists` (review filter #10).
    update_lock: tokio::sync::Mutex<()>,
    /// Start time and result of the last completed update, for coalescing waiters.
    last_update: Mutex<Option<(Instant, UpdateSummary)>>,
    /// State of the automatic update loop, for `/api/lists/schedule` (issue #26).
    auto: Mutex<AutoUpdateState>,
    /// Wakes the automatic update loop when its settings change.
    auto_wake: tokio::sync::Notify,
    /// Live progress of the running list update (v1.0.126, Settings -> Filter updates).
    progress: Arc<RunProgress>,
    /// Result of the last finished list update (manual or automatic), since the daemon started.
    last_result: Mutex<Option<RunRecord>>,
    /// Reloads asked for through `load_from_shared`, and the newest such request a finished
    /// reload already covered: a burst of saves while a reload runs costs one more reload.
    reload_requested: AtomicU64,
    reload_covered: AtomicU64,
    /// Reloads `load_from_shared` actually ran (tests).
    reload_runs: AtomicU64,
    /// Start-up: the HTTPS filter engine is still being built after the DNS one.
    web_pending: std::sync::atomic::AtomicBool,
}

/// Who started a list update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateTrigger {
    /// WebUI "Update now" / "Update Lists", the module Action button, `ihateadsd --update-lists`.
    Manual,
    /// The automatic schedule (issue #26).
    Auto,
    /// First download of lists that were never fetched or whose file is missing.
    Missing,
}

impl UpdateTrigger {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateTrigger::Manual => "manual",
            UpdateTrigger::Auto => "auto",
            UpdateTrigger::Missing => "missing",
        }
    }
}

/// Live progress of a list update: lists finished / lists to download.
#[derive(Debug, Default)]
pub struct RunProgress {
    running: std::sync::atomic::AtomicBool,
    started: std::sync::atomic::AtomicU64,
    done: std::sync::atomic::AtomicUsize,
    total: std::sync::atomic::AtomicUsize,
    trigger: Mutex<Option<UpdateTrigger>>,
}

/// One list that failed in the last update.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FailedList {
    pub name: String,
    pub error: String,
}

/// Outcome of the last finished list update, for `/api/lists/schedule`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RunRecord {
    pub trigger: &'static str,
    pub started: u64,
    pub finished: u64,
    /// Lists that were downloaded (enabled lists, or only the missing ones).
    pub total: usize,
    /// Lists that succeeded: `updated + unchanged`.
    pub ok: usize,
    /// Lists downloaded again because they changed (or had no cached copy).
    pub updated: usize,
    /// Lists the server reported unchanged since the cached copy.
    pub unchanged: usize,
    pub failed: usize,
    /// At most `MAX_FAILED_REPORTED` entries.
    pub failed_lists: Vec<FailedList>,
    /// Set when the whole run failed (e.g. lists dir not writable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

const MAX_FAILED_REPORTED: usize = 20;

impl RunRecord {
    pub fn from_result(
        trigger: UpdateTrigger,
        started: u64,
        finished: u64,
        res: &Result<UpdateSummary, String>,
    ) -> Self {
        match res {
            Ok(sum) => {
                let failed: Vec<&ListUpdateResult> = sum.lists.iter().filter(|r| !r.ok).collect();
                let ok = sum.lists.len() - failed.len();
                let unchanged = sum.lists.iter().filter(|r| r.ok && r.unchanged).count();
                RunRecord {
                    trigger: trigger.as_str(),
                    started,
                    finished,
                    total: sum.lists.len(),
                    ok,
                    updated: ok - unchanged,
                    unchanged,
                    failed: failed.len(),
                    failed_lists: failed
                        .iter()
                        .take(MAX_FAILED_REPORTED)
                        .map(|r| FailedList {
                            name: r.name.clone(),
                            error: truncate_chars(r.error.as_deref().unwrap_or("error"), 160),
                        })
                        .collect(),
                    error: None,
                }
            }
            Err(e) => RunRecord {
                trigger: trigger.as_str(),
                started,
                finished,
                total: 0,
                ok: 0,
                updated: 0,
                unchanged: 0,
                failed: 0,
                failed_lists: Vec::new(),
                error: Some(truncate_chars(e, 200)),
            },
        }
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max).collect();
        t.push('…');
        t
    }
}

/// Marks a run as finished when dropped (also on early return / error / panic).
struct RunningGuard<'a>(&'a RunProgress);

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0
            .running
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// What the automatic update loop is waiting for (issue #26).
#[derive(Debug, Clone, Default)]
pub struct AutoUpdateState {
    /// No automatic attempt before this (failure back-off), unix secs.
    pub retry_after: u64,
    /// Wi-Fi-only is on and the default network was mobile data; re-checked at this time.
    pub wifi_wait_until: u64,
    /// When the last automatic update started (0 = none since the daemon started).
    pub last_run: u64,
    /// Lists that failed in the last automatic update.
    pub last_failed: usize,
    /// Network type at the last Wi-Fi-only check.
    pub last_net: Option<crate::list_schedule::NetType>,
}

/// Rule reloads run one at a time: two at once (settings save + list update) doubled the
/// peak memory and could finish in the wrong order, leaving the older config's rules loaded.
static RELOAD_LOCK: Mutex<()> = Mutex::new(());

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
            web: crate::webfilter::WebFilter::new(),
            cosmetic_cache: Mutex::new(HashMap::new()),
            update_lock: tokio::sync::Mutex::new(()),
            last_update: Mutex::new(None),
            auto: Mutex::new(AutoUpdateState::default()),
            auto_wake: tokio::sync::Notify::new(),
            progress: Arc::new(RunProgress::default()),
            last_result: Mutex::new(None),
            reload_requested: AtomicU64::new(0),
            reload_covered: AtomicU64::new(0),
            reload_runs: AtomicU64::new(0),
            web_pending: std::sync::atomic::AtomicBool::new(false),
        })
    }

    pub fn lists_dir() -> PathBuf {
        data_dir().join("lists")
    }

    /// The HTTPS filter engine (web lists, cosmetic filters, scriptlets).
    pub fn web(&self) -> &crate::webfilter::WebFilter {
        &self.web
    }

    /// Reloads both engines: this one (DNS and the HTTPS domain / URL rules of the non-web
    /// lists) and the HTTPS filter engine (web lists + custom lists + custom rules).
    #[cfg(test)]
    pub fn load_from_disk(&self, config: &Config) -> FilterStats {
        let _one_at_a_time = RELOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.load_from_disk_locked(config)
    }

    /// `load_from_disk` with the config read from `config` once this reload's turn comes, so
    /// a reload that waited (or a list update that started before a settings change) never
    /// puts back the lists of an older config. Call from a blocking thread.
    ///
    /// Reloads are coalesced: a caller whose request a reload already covered (one that
    /// started after the request, so it read that config and those list files) gets that
    /// reload's result instead of running another one. Callers save the config / list files
    /// first, then call this; it returns once their change is loaded.
    pub fn load_from_shared(&self, config: &SharedConfig) -> FilterStats {
        let ticket = self.reload_requested.fetch_add(1, AtomicOrdering::SeqCst) + 1;
        let _one_at_a_time = RELOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if self.reload_covered.load(AtomicOrdering::SeqCst) >= ticket {
            return self.stats();
        }
        let upto = self.reload_requested.load(AtomicOrdering::SeqCst);
        let cfg = config.blocking_read().clone();
        let stats = self.load_from_disk_locked(&cfg);
        self.reload_covered.fetch_max(upto, AtomicOrdering::SeqCst);
        self.reload_runs.fetch_add(1, AtomicOrdering::SeqCst);
        stats
    }

    fn load_from_disk_locked(&self, config: &Config) -> FilterStats {
        let stats = self.load_dns_from_disk(config);
        self.web.load(
            config,
            &Self::lists_dir(),
            &crate::web_resources::cache_path(),
        );
        self.web_pending.store(false, AtomicOrdering::SeqCst);
        stats
    }

    /// Start-up, step 1: only the DNS engine, so DNS filtering can start right away.
    /// Follow with `load_web_from_shared` (the HTTPS filter engine).
    pub fn load_dns_at_start(&self, config: &Config) -> FilterStats {
        let _one_at_a_time = RELOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        self.web_pending.store(true, AtomicOrdering::SeqCst);
        self.load_dns_from_disk(config)
    }

    /// Start-up, step 2: the HTTPS filter engine, from the config current when its turn
    /// comes; skipped when a full reload already built it. Call from a blocking thread.
    pub fn load_web_from_shared(&self, config: &SharedConfig) {
        let _one_at_a_time = RELOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        if !self.web_pending.load(AtomicOrdering::SeqCst) {
            return;
        }
        let cfg = config.blocking_read().clone();
        self.web.load(
            &cfg,
            &Self::lists_dir(),
            &crate::web_resources::cache_path(),
        );
        self.web_pending.store(false, AtomicOrdering::SeqCst);
    }

    fn load_dns_from_disk(&self, config: &Config) -> FilterStats {
        self.load_dns_from_dir(config, &Self::lists_dir())
    }

    /// `load_dns_from_disk` reading the list files from `dir`.
    pub(crate) fn load_dns_from_dir(&self, config: &Config, dir: &std::path::Path) -> FilterStats {
        let mut next = FilterState::default();
        let dir = dir.to_path_buf();

        // Pass 1: `$badfilter` rules from every enabled list and the custom rules (#4).
        // The web lists only feed the HTTPS filter engine.
        for list in config
            .filter_lists
            .iter()
            .filter(|l| l.enabled && !crate::webfilter::is_web_only_list(l))
        {
            for_each_list_line(&list_cache_path(&dir, &list.name), |line| {
                collect_badfilter_line(line, &mut next.badfilters)
            });
        }
        collect_badfilters(&config.custom_block.join("\n"), &mut next.badfilters);

        // Pass 2: the rules (files are streamed line by line, never held whole). Hosts of
        // the security lists are hashed in the same read for the scam warning page.
        let mut security_hashes: Vec<u64> = Vec::new();
        for list in &config.filter_lists {
            if !list.enabled || crate::webfilter::is_web_only_list(list) {
                continue;
            }
            let path = list_cache_path(&dir, &list.name);
            let cosmetic_only = is_cosmetic_only_list(&list.name, &list.url);
            let security = config.scam_warning_page && crate::scam::is_security_list(&list.url);
            for_each_list_line(&path, |line| {
                parse_rule_line(line, &mut next, false, false, cosmetic_only);
                if security {
                    crate::scam::collect_security_hashes(line, &mut security_hashes);
                }
            });
        }
        if config.scam_warning_page {
            // Security lists that only feed the HTTPS engine still mark DNS entries.
            for list in config.filter_lists.iter().filter(|l| {
                l.enabled
                    && crate::webfilter::is_web_only_list(l)
                    && crate::scam::is_security_list(&l.url)
            }) {
                for_each_list_line(&list_cache_path(&dir, &list.name), |line| {
                    crate::scam::collect_security_hashes(line, &mut security_hashes)
                });
            }
        }
        security_hashes.sort_unstable();
        security_hashes.dedup();

        // Built-in Essential Push & Messaging Safety Allowlist (overrideable by custom_block)
        for dom in ESSENTIAL_PUSH_ALLOWLIST {
            next.allowed_domains.insert(dom);
        }

        // Custom block rules
        for rule in &config.custom_block {
            parse_rule_line(rule, &mut next, true, false, false);
        }
        // Custom allow rules (only ever allow / unhide, review filter #6)
        for rule in &config.custom_allow {
            parse_rule_line(rule, &mut next, true, true, false);
        }
        next.badfilters = Badfilters::default();

        next.url_rules.finalize();
        next.url_allow_rules.finalize();
        next.third_party_url_rules.finalize();
        next.generic.finalize();

        // Compact sorted arenas & prune redundant subdomains before releasing slack capacity
        next.blocked_domains.finalize();
        next.allowed_domains.finalize();
        next.important_blocked_domains.finalize();
        next.subdomain_blocked.finalize();
        next.third_party_blocked_domains.finalize();
        next.third_party_allowed_domains.finalize();
        // Security-list hosts stay even under a listed parent, so their own entry (and the
        // scam warning page) is found for them.
        next.blocked_domains.prune_covered_subdomains_keeping(
            &next.allowed_domains,
            &next.custom_allowed_domains,
            |d| crate::scam::entry_is_security(d, &security_hashes),
        );
        if config.scam_warning_page {
            build_scam_bits(&mut next, security_hashes);
        }
        next.custom_blocked_domains.shrink_to_fit();
        next.custom_allowed_domains.shrink_to_fit();
        next.third_party_typed_blocks.shrink_to_fit();
        next.third_party_site_allows.shrink_to_fit();
        next.third_party_site_blocks.shrink_to_fit();
        for v in next.domain_cosmetic.values_mut() {
            v.shrink_to_fit();
        }
        next.domain_cosmetic.shrink_to_fit();
        for v in next.domain_cosmetic_style.values_mut() {
            v.shrink_to_fit();
        }
        next.domain_cosmetic_style.shrink_to_fit();
        next.domain_cosmetic_except.shrink_to_fit();

        let cosmetic_count = next.generic.len()
            + next
                .domain_cosmetic
                .values()
                .map(|v| v.len())
                .sum::<usize>()
            + next
                .domain_cosmetic_style
                .values()
                .map(|v| v.len())
                .sum::<usize>();
        let domain_rules = next.blocked_domains.len()
            + next.important_blocked_domains.len()
            + next.subdomain_blocked.len()
            + next.custom_blocked_domains.len()
            + next.third_party_blocked_domains.len()
            + next.third_party_typed_blocks.len();
        let allow_rules = next.allowed_domains.len()
            + next.custom_allowed_domains.len()
            + next.third_party_allowed_domains.len()
            + next.url_allow_rules.len();
        let url_rules = next.url_rules.len() + next.third_party_url_rules.len();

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
        // A poisoned lock still takes the new engine (the stats returned describe it), and
        // readers see it again: the state was replaced whole.
        let old = {
            let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *guard, next)
        };
        self.state.clear_poison();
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
        if self.stats().total_rules == 0
            && !self.web.is_loaded()
            && !self.web_pending.load(AtomicOrdering::SeqCst)
        {
            return true;
        }
        let dir = Self::lists_dir();
        for list in &enabled_lists {
            if list.last_updated == 0 || !list_cache_path(&dir, &list.name).is_file() {
                return true;
            }
        }
        // The HTTPS filter engine's scriptlet library is fetched with the lists.
        enabled_lists
            .iter()
            .any(|l| crate::webfilter::is_web_only_list(l))
            && !crate::web_resources::cache_path().is_file()
    }

    #[allow(dead_code)]
    pub fn is_domain_blocked(&self, domain: &str) -> bool {
        self.check_domain(domain).blocked
    }

    /// True when page-level ad-space collapsing must be skipped for this site: the user
    /// allowlisted it (`custom_allow`) or it is on the curated essential-service allowlist.
    pub fn is_collapse_exempt_site(&self, domain: &str) -> bool {
        let norm = query_domain(domain);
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

    /// True when `domain` is blocked by the list domain rules **and** the entry that blocks it
    /// is on a security list (scam warning page). Never true for a domain the lists do not
    /// already block, nor for the user's own block rules or a temporarily allowed host.
    pub fn is_scam_domain(&self, domain: &str) -> bool {
        let norm = query_domain(domain);
        if norm.is_empty() {
            return false;
        }
        let Ok(guard) = self.state.read() else {
            return false;
        };
        scam_decision(&guard, &norm)
    }

    /// Entries marked as security-list hosts and the bytes the marks take.
    pub fn scam_filter_info(&self) -> (usize, usize) {
        self.state
            .read()
            .map(|g| {
                (
                    g.scam_marked,
                    (g.scam_bits.capacity() + g.scam_bits_important.capacity()) * 8,
                )
            })
            .unwrap_or((0, 0))
    }

    pub fn check_domain(&self, domain: &str) -> BlockDecision {
        let norm = query_domain(domain);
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
        domain_decision(&guard, &norm).unwrap_or(BlockDecision {
            blocked: false,
            reason: None,
        })
    }

    #[allow(dead_code)]
    pub fn is_url_blocked(&self, domain: &str, url: &str) -> bool {
        self.check_url(domain, url).blocked
    }

    pub fn check_url(&self, domain: &str, url: &str) -> BlockDecision {
        let norm = query_domain(domain);
        let guard = match self.state.read() {
            Ok(g) => g,
            Err(_) => {
                return BlockDecision {
                    blocked: false,
                    reason: None,
                }
            }
        };
        url_decision(&guard, &norm, url, 0)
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
        let norm = query_domain(domain);
        let Ok(guard) = self.state.read() else {
            return BlockDecision {
                blocked: false,
                reason: None,
            };
        };
        let req_type = infer_request_type(url);
        let base = url_decision(&guard, &norm, url, req_type);
        if base.blocked
            || matches!(
                base.reason,
                Some("custom_allow") | Some("allow_rule") | Some("url_allow")
            )
            || !is_third_party
            || norm.is_empty()
        {
            return base;
        }
        let essential = base.reason == Some("essential_allow");
        let init_norm = initiator_domain.map(normalize_domain).unwrap_or_default();

        // Essential-service hosts skip the domain-wide third-party sets (they exist to stop
        // whole-host blocks of shared hosts) but still get host-anchored URL rules (#5).
        if !essential {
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
            if req_type != 0 && !guard.third_party_typed_blocks.is_empty() {
                for cand in domain_ancestors(&norm) {
                    if let Some(mask) = guard.third_party_typed_blocks.get(cand) {
                        if mask & req_type != 0 {
                            return BlockDecision {
                                blocked: true,
                                reason: Some("third_party_rule"),
                            };
                        }
                    }
                }
            }
            if !init_norm.is_empty()
                && matches_third_party_site_block(
                    &norm,
                    &init_norm,
                    req_type,
                    &guard.third_party_site_blocks,
                )
            {
                return BlockDecision {
                    blocked: true,
                    reason: Some("third_party_rule"),
                };
            }
        }
        if !guard.third_party_url_rules.rules.is_empty() {
            let lower_url = url.to_ascii_lowercase();
            if guard
                .third_party_url_rules
                .matches(&lower_url, &norm, req_type, essential)
            {
                return BlockDecision {
                    blocked: true,
                    reason: Some("third_party_url"),
                };
            }
        }
        base
    }

    /// Exceptions (`#@#`) that apply on `norm`, generic exceptions included.
    fn cosmetic_exclusions<'a>(guard: &'a FilterState, keys: &[String]) -> HashSet<&'a str> {
        let mut excluded: HashSet<&str> = HashSet::new();
        for cand in keys {
            if let Some(exc) = guard.domain_cosmetic_except.get(cand.as_str()) {
                for s in exc {
                    excluded.insert(s.as_str());
                }
            }
        }
        for s in &guard.generic.except {
            excluded.insert(s.as_str());
        }
        excluded
    }

    /// Returns a compact, safe CSS snippet hiding cosmetic ad selectors for `domain`, or `None`.
    /// Holds everything that does not depend on the page: built-in CMP selectors, the
    /// site's own rules, `:style()` rules and the always-on generic bucket. Token-matched
    /// generic selectors are added per page by `page_cosmetic_css`.
    pub fn cosmetic_css(&self, domain: &str) -> Option<String> {
        let norm = query_domain(domain);
        let guard = self.state.read().ok()?;
        let keys = cosmetic_keys(&norm, guard.has_entity_cosmetic);
        let excluded = Self::cosmetic_exclusions(&guard, &keys);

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

        // 1. Domain-specific selectors
        for cand in &keys {
            if let Some(list) = guard.domain_cosmetic.get(cand.as_str()) {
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

        // 2. Generic selectors: all of them for a small set, else the always-on bucket.
        let small = guard.generic.len() <= SMALL_GENERIC_SET;
        let generic_iter: Box<dyn Iterator<Item = &u32>> = if small {
            Box::new(
                guard
                    .generic
                    .by_token
                    .values()
                    .flatten()
                    .chain(guard.generic.always.iter()),
            )
        } else {
            Box::new(guard.generic.always.iter())
        };
        let mut generic_idx: Vec<u32> = generic_iter.copied().collect();
        generic_idx.sort_unstable();
        for i in generic_idx {
            let sel: &str = &guard.generic.selectors[i as usize];
            if excluded.contains(sel) || !seen.insert(sel) {
                continue;
            }
            if approx_bytes + sel.len() + 2 > MAX_PAGE_CSS_BYTES {
                break;
            }
            approx_bytes += sel.len() + 2;
            selectors.push(sel);
        }

        let mut out = String::new();
        if !selectors.is_empty() {
            out.push_str(&selectors.join(", "));
            out.push_str(" { display: none !important; }");
        }

        // 3. Append domain-scoped CSS action rules (`#$#` / `:style(...)`, e.g. overflow: auto)
        for cand in &keys {
            if let Some(rules) = guard.domain_cosmetic_style.get(cand.as_str()) {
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

    /// The stylesheet for one HTML page: `host_css` (from `cosmetic_css_cached`) plus the
    /// generic selectors whose class / id token occurs in the page's markup (review
    /// filter #2). Fail-open: on any problem it returns `host_css` unchanged.
    pub fn page_cosmetic_css(
        &self,
        domain: &str,
        host_css: Option<&str>,
        html: &[u8],
    ) -> Option<String> {
        let Ok(guard) = self.state.read() else {
            return host_css.map(|c| c.to_string());
        };
        if guard.generic.len() <= SMALL_GENERIC_SET || guard.generic.by_token.is_empty() {
            return host_css.map(|c| c.to_string());
        }
        let tokens = collect_page_tokens(html);
        if tokens.is_empty() {
            return host_css.map(|c| c.to_string());
        }
        let mut idx: Vec<u32> = Vec::new();
        for t in &tokens {
            if let Some(list) = guard.generic.by_token.get(*t) {
                idx.extend_from_slice(list);
            }
        }
        if idx.is_empty() {
            return host_css.map(|c| c.to_string());
        }
        idx.sort_unstable();
        idx.dedup();
        let norm = query_domain(domain);
        let keys = cosmetic_keys(&norm, guard.has_entity_cosmetic);
        let excluded = Self::cosmetic_exclusions(&guard, &keys);
        let mut extra: Vec<&str> = Vec::new();
        let mut bytes = 0usize;
        for i in idx {
            let sel: &str = &guard.generic.selectors[i as usize];
            if excluded.contains(sel) || BUILTIN_CMP_SELECTORS.contains(&sel) {
                continue;
            }
            if bytes + sel.len() + 2 > MAX_PAGE_GENERIC_CSS_BYTES {
                break;
            }
            bytes += sel.len() + 2;
            extra.push(sel);
        }
        merge_hide_selectors(host_css, &extra)
    }

    /// Downloads enabled filter lists (at most `list_download_concurrency` at a time, default 3; 6 while several lists have no cached copy yet),
    /// saves them atomically, updates config metadata (by URL) and reloads rules. A list whose
    /// server answers "not modified" (ETag / Last-Modified of the cached copy) keeps its file.
    ///
    /// Concurrent callers (auto-refresh loop, Action button, WebUI) are serialized; a caller
    /// that had to wait for an update which *started after its own request* gets that
    /// update's result instead of downloading everything again.
    pub async fn update_lists(
        self: &Arc<Self>,
        config: &SharedConfig,
    ) -> Result<UpdateSummary, String> {
        self.update_lists_by(config, UpdateTrigger::Manual).await
    }

    /// `update_lists`, recording who started it (shown in Settings -> Filter updates).
    pub async fn update_lists_by(
        self: &Arc<Self>,
        config: &SharedConfig,
        trigger: UpdateTrigger,
    ) -> Result<UpdateSummary, String> {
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
        let res = self.run_recorded(config, false, trigger).await;
        if let Ok(summary) = &res {
            if let Ok(mut last) = self.last_update.lock() {
                *last = Some((started, summary.clone()));
            }
        }
        res
    }

    /// True when `list` is enabled and either has never been updated or its cache file is missing.
    pub fn list_needs_download_in(dir: &std::path::Path, list: &crate::config::FilterList) -> bool {
        list.enabled && (list.last_updated == 0 || !list_cache_path(dir, &list.name).is_file())
    }

    /// True when any enabled filter list needs an initial download.
    pub fn needs_download(&self, lists: &[crate::config::FilterList]) -> bool {
        let dir = Self::lists_dir();
        lists.iter().any(|l| Self::list_needs_download_in(&dir, l))
    }

    /// Download only enabled filter lists that have never been updated or lack a cache file,
    /// then update their metadata, save config, and reload rules from disk.
    pub async fn download_missing_lists(
        self: &Arc<Self>,
        config: &SharedConfig,
    ) -> Result<UpdateSummary, String> {
        let _guard = self.update_lock.lock().await;
        self.run_recorded(config, true, UpdateTrigger::Missing)
            .await
    }

    /// Runs one update (caller holds `update_lock`) with live progress and keeps its result.
    async fn run_recorded(
        self: &Arc<Self>,
        config: &SharedConfig,
        only_missing: bool,
        trigger: UpdateTrigger,
    ) -> Result<UpdateSummary, String> {
        use std::sync::atomic::Ordering;
        let started = unix_now();
        self.progress.done.store(0, Ordering::SeqCst);
        self.progress.total.store(0, Ordering::SeqCst);
        self.progress.started.store(started, Ordering::SeqCst);
        if let Ok(mut t) = self.progress.trigger.lock() {
            *t = Some(trigger);
        }
        self.progress.running.store(true, Ordering::SeqCst);
        let _running = RunningGuard(&self.progress);
        let res = self.update_lists_inner(config, only_missing).await;
        // A first download of nothing (all lists present) is not worth reporting.
        let nothing =
            matches!(&res, Ok(s) if s.lists.is_empty()) && trigger == UpdateTrigger::Missing;
        if !nothing {
            let rec = RunRecord::from_result(trigger, started, unix_now(), &res);
            if let Ok(mut l) = self.last_result.lock() {
                *l = Some(rec);
            }
        }
        res
    }

    /// Result of the last finished list update, if any since the daemon started.
    pub fn last_result(&self) -> Option<RunRecord> {
        self.last_result.lock().ok().and_then(|l| l.clone())
    }

    /// `(running, done, total, started, trigger)` of the current list update.
    pub fn progress(&self) -> (bool, usize, usize, u64, Option<&'static str>) {
        use std::sync::atomic::Ordering;
        let p = &self.progress;
        let running = p.running.load(Ordering::SeqCst);
        let trig = p.trigger.lock().ok().and_then(|t| *t).map(|t| t.as_str());
        (
            running,
            p.done.load(Ordering::SeqCst),
            p.total.load(Ordering::SeqCst),
            p.started.load(Ordering::SeqCst),
            if running { trig } else { None },
        )
    }

    async fn update_lists_inner(
        self: &Arc<Self>,
        config: &SharedConfig,
        only_missing: bool,
    ) -> Result<UpdateSummary, String> {
        let (lists_snapshot, concurrency) = {
            let cfg = config.read().await;
            (
                cfg.filter_lists.clone(),
                crate::config::clamp_list_download_concurrency(
                    cfg.list_download_concurrency as u64,
                ),
            )
        };
        let all_names: Vec<String> = lists_snapshot.iter().map(|l| l.name.clone()).collect();

        let dir = Self::lists_dir();
        if let Err(e) = tokio::fs::create_dir_all(&dir).await {
            return Err(format!(
                "failed to create lists dir {}: {}",
                dir.display(),
                e
            ));
        }

        // First fill (several lists have no cached copy yet, e.g. a clean install): the
        // downloads stream to disk, so more of them at once costs little memory and shortens
        // the time the phone runs on built-in rules only. A setting other than the default
        // is the user's choice and is kept.
        let missing_now = lists_snapshot
            .iter()
            .filter(|l| Self::list_needs_download_in(&dir, l))
            .count();
        let concurrency = if missing_now >= FIRST_FILL_MIN_MISSING
            && concurrency == crate::config::DEFAULT_LIST_DOWNLOAD_CONCURRENCY
        {
            FIRST_FILL_CONCURRENCY
        } else {
            concurrency
        };
        let slots = Arc::new(tokio::sync::Semaphore::new(concurrency as usize));
        let to_fetch = lists_snapshot
            .iter()
            .filter(|l| l.enabled && (!only_missing || Self::list_needs_download_in(&dir, l)))
            .count();
        self.progress
            .total
            .store(to_fetch, std::sync::atomic::Ordering::SeqCst);
        let mut handles = Vec::new();
        for list in lists_snapshot.into_iter() {
            if !list.enabled {
                continue;
            }
            if only_missing && !Self::list_needs_download_in(&dir, &list) {
                continue;
            }
            let dir_c = dir.clone();
            let slots = slots.clone();
            let all_names = all_names.clone();
            let name = list.name.clone();
            let url = list.url.clone();
            let progress = Arc::clone(&self.progress);
            let h = tokio::spawn(async move {
                let _permit = slots.acquire_owned().await.ok();
                // Counted as done when this task ends, whatever the outcome.
                struct Done(Arc<RunProgress>);
                impl Drop for Done {
                    fn drop(&mut self) {
                        self.0
                            .done
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                }
                let _done = Done(progress);
                let path = dir_c.join(sanitize_filename(&list.name));
                // Conditional request when the cached copy and its validators are there.
                let cond = read_validators(&path, &list.url);
                // Streamed straight to disk (review filter #12); the old file stays on any error.
                let mut res = fetch_list_to_file_cond(&list.url, &path, 5, cond.as_ref()).await;
                if matches!(res, Ok(ListFetch::NotModified)) && !path.is_file() {
                    // The cached copy vanished meanwhile: download the list in full.
                    res = fetch_list_to_file_cond(&list.url, &path, 5, None).await;
                }
                match res {
                    Ok(ListFetch::NotModified) => {
                        let count = cond
                            .as_ref()
                            .map(|c| c.rules)
                            .filter(|&n| n > 0)
                            .unwrap_or(list.rule_count);
                        (
                            Some((list.url.clone(), unix_now(), count, false)),
                            ListUpdateResult {
                                name: list.name,
                                url: list.url,
                                ok: true,
                                rule_count: count,
                                error: None,
                                unchanged: true,
                            },
                        )
                    }
                    Ok(ListFetch::Updated { rules: count }) => {
                        // Old (collision-prone) cache name: remove it unless another list
                        // still maps to that exact file (one stat, rarely one unlink).
                        let legacy = dir_c.join(legacy_sanitize_filename(&list.name));
                        if legacy != path && legacy.is_file() {
                            let shared = all_names.iter().any(|n| {
                                let f = std::path::Path::new(&sanitize_filename(n)).to_path_buf();
                                legacy.file_name() == f.file_name()
                            });
                            if !shared {
                                let _ = std::fs::remove_file(&legacy);
                            }
                        }
                        let now = unix_now();
                        (
                            Some((list.url.clone(), now, count, true)),
                            ListUpdateResult {
                                name: list.name,
                                url: list.url,
                                ok: true,
                                rule_count: count,
                                error: None,
                                unchanged: false,
                            },
                        )
                    }
                    Err(e) => (
                        None,
                        ListUpdateResult {
                            name: list.name,
                            url: list.url,
                            ok: false,
                            rule_count: 0,
                            error: Some(e),
                            unchanged: false,
                        },
                    ),
                }
            });
            handles.push((name, url, h));
        }

        if handles.is_empty() && crate::web_resources::cache_path().is_file() {
            return Ok(UpdateSummary {
                lists: Vec::new(),
                stats: self.stats(),
                userscripts: Vec::new(),
            });
        }

        // The scriptlet library of the HTTPS filter engine is refreshed with the lists (and
        // fetched at once when it is missing), at the same time as the list downloads rather
        // than after them. A failed refresh keeps the cached copy.
        let res_path = crate::web_resources::cache_path();
        let want_resources = !only_missing || !res_path.is_file();
        let resources_fut = async {
            if want_resources {
                Some(crate::web_resources::refresh(&res_path).await)
            } else {
                None
            }
        };
        let lists_fut = async {
            let mut results = Vec::with_capacity(handles.len() + 1);
            // (url, checked at, rule count, downloaded again)
            let mut updates: Vec<(String, u64, usize, bool)> = Vec::new();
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
                        unchanged: false,
                    }),
                }
            }
            (results, updates)
        };
        let ((mut results, updates), resources) = tokio::join!(lists_fut, resources_fut);
        let mut resources_changed = false;
        if let Some(r) = resources {
            if let Ok(ok) = &r {
                resources_changed = ok.changed;
            }
            results.push(match r {
                Ok(ok) => ListUpdateResult {
                    name: crate::web_resources::LIBRARY_NAME.to_string(),
                    url: crate::web_resources::SCRIPTLET_LIBRARY_BASE.to_string(),
                    ok: true,
                    rule_count: ok.count,
                    error: None,
                    unchanged: !ok.changed,
                },
                Err(e) => ListUpdateResult {
                    name: crate::web_resources::LIBRARY_NAME.to_string(),
                    url: crate::web_resources::SCRIPTLET_LIBRARY_BASE.to_string(),
                    ok: false,
                    rule_count: 0,
                    error: Some(e),
                    unchanged: false,
                },
            });
        }

        let downloaded_any = updates.iter().any(|u| u.3) || resources_changed;
        {
            let mut cfg = config.write().await;
            // Metadata is matched by URL: lists may have been removed / reordered meanwhile.
            for (url, ts, cnt, _) in updates {
                for item in cfg.filter_lists.iter_mut().filter(|l| l.url == url) {
                    item.last_updated = ts;
                    item.rule_count = cnt;
                }
            }
            let _ = cfg.save();
        }

        // Nothing new on disk (every list unchanged or failed) and rules already loaded: the
        // engine already holds these files, so the full re-parse is skipped.
        let current = self.stats();
        let stats = if !downloaded_any && current.total_rules > 0 {
            current
        } else {
            let flt = Arc::clone(self);
            let shared = Arc::clone(config);
            tokio::task::spawn_blocking(move || flt.load_from_shared(&shared))
                .await
                .map_err(|e| format!("filter reload task failed: {}", e))?
        };
        let userscripts = if only_missing {
            Vec::new()
        } else {
            crate::userscripts::update_remote(config).await
        };
        Ok(UpdateSummary {
            lists: results,
            stats,
            userscripts,
        })
    }

    /// Tell the automatic update loop that its schedule may have changed (settings saved,
    /// manual update, reset), so it recomputes the next update time at once.
    pub fn wake_auto_update(&self) {
        self.auto_wake.notify_one();
    }

    /// The network changed: a list update that failed (typically offline after install) is
    /// retried now instead of after its back-off. The usual minimum gaps still apply.
    pub fn wake_after_network_change(&self) {
        let failed = self
            .auto
            .lock()
            .map(|a| a.retry_after > 0 && a.last_failed > 0)
            .unwrap_or(false);
        if failed {
            self.with_auto_state(|a| a.retry_after = 0);
            self.auto_wake.notify_one();
        }
    }

    fn auto_state(&self) -> AutoUpdateState {
        self.auto.lock().map(|a| a.clone()).unwrap_or_default()
    }

    fn with_auto_state(&self, f: impl FnOnce(&mut AutoUpdateState)) {
        if let Ok(mut a) = self.auto.lock() {
            f(&mut a);
        }
    }

    /// Schedule, last / next automatic update, for the WebUI (issue #26).
    pub fn schedule_status(&self, c: &Config, now: u64) -> serde_json::Value {
        use crate::list_schedule as ls;
        let off = ls::local_offset_secs;
        let st = self.auto_state();
        let (running, done, total, run_started, run_trigger) = self.progress();
        let run_started = if running { run_started } else { 0 };
        let enabled: Vec<_> = c.filter_lists.iter().filter(|l| l.enabled).collect();
        let last_updated = enabled.iter().map(|l| l.last_updated).max().unwrap_or(0);
        let oldest_updated = enabled.iter().map(|l| l.last_updated).min().unwrap_or(0);
        let interval = crate::config::normalize_list_update_interval(c.list_update_interval_hours);
        let missing = self.needs_initial_download(c);
        let due = ls::next_due(c, now, &off);
        let not_before = st
            .retry_after
            .max(st.wifi_wait_until)
            .max(st.last_run.saturating_add(AUTO_MIN_GAP));
        let waiting_wifi = c.list_update_wifi_only && st.wifi_wait_until > now;
        let (next, reason) = if enabled.is_empty() {
            (None, "no_lists")
        } else if missing {
            (Some(now.max(st.retry_after)), "missing")
        } else if interval == 0 {
            (None, "off")
        } else {
            match due {
                Some(d) => {
                    let n = d.max(not_before);
                    let why = if n == d {
                        "scheduled"
                    } else if waiting_wifi && n == st.wifi_wait_until {
                        "waiting_wifi"
                    } else if n == st.retry_after {
                        "retry"
                    } else {
                        "scheduled"
                    };
                    (Some(n), why)
                }
                None => (None, "off"),
            }
        };
        let mut v = serde_json::json!({
            "ok": true,
            "now": now,
            "interval_hours": interval,
            "time": c.list_update_time,
            "wifi_only": c.list_update_wifi_only,
            "download_concurrency": crate::config::clamp_list_download_concurrency(c.list_download_concurrency as u64),
            "intervals": crate::config::LIST_UPDATE_INTERVALS,
            "enabled_lists": enabled.len(),
            "last_updated": last_updated,
            "oldest_updated": oldest_updated,
            "next_update": next,
            "next_reason": reason,
            "retry_after": st.retry_after,
            "last_auto_update": st.last_run,
            "last_auto_failed": st.last_failed,
            "network": st.last_net,
            "utc_offset_secs": off(now as i64),
        });
        // v1.0.126: live progress and the last finished run (Settings -> Filter updates).
        v["running"] = serde_json::json!(running);
        v["running_trigger"] = serde_json::json!(run_trigger);
        v["progress_done"] = serde_json::json!(done);
        v["progress_total"] = serde_json::json!(total);
        v["run_started"] = serde_json::json!(run_started);
        v["last_result"] = serde_json::json!(self.last_result());
        v
    }

    /// Background refresh (issue #26: user-configurable schedule). Downloads missing lists
    /// at start; then sleeps until the next list is due by the wall clock (at most 30 min at
    /// a time, so it survives deep sleep, where the monotonic clock pauses) or until the
    /// settings change, and updates when due. Off = manual only (missing lists are still
    /// downloaded). With Wi-Fi only, an update due on mobile data waits for Wi-Fi.
    /// Failures back off (doubling, 15 min .. 12 h), and two automatic runs are at least
    /// `AUTO_MIN_GAP` apart.
    pub async fn auto_update_loop(self: Arc<Self>, config: SharedConfig) {
        use crate::list_schedule as ls;
        const CHECK_EVERY: u64 = 30 * 60;
        const WIFI_RECHECK: u64 = 10 * 60;
        const RETRY_MIN: u64 = 15 * 60;
        const RETRY_MIN_MISSING: u64 = 60;
        const RETRY_MAX: u64 = 12 * 60 * 60;
        const RETRY_MAX_MISSING: u64 = 15 * 60;
        let mut retry_backoff: u64 = 0;
        let mut first = true;
        loop {
            let wait = if first {
                2
            } else {
                let now = unix_now();
                let st = self.auto_state();
                let (next, missing) = {
                    let c = config.read().await;
                    (
                        ls::next_due(&c, now, &ls::local_offset_secs),
                        self.needs_initial_download(&c),
                    )
                };
                // Lists still missing are retried after a minute (and the failure back-off),
                // not after the 15-minute gap between scheduled refreshes.
                let gap = if missing {
                    RETRY_MIN_MISSING
                } else {
                    AUTO_MIN_GAP
                };
                let not_before = st
                    .retry_after
                    .max(st.wifi_wait_until)
                    .max(st.last_run.saturating_add(gap));
                let w = ls::sleep_secs(now, next, not_before, CHECK_EVERY);
                if w >= CHECK_EVERY {
                    w + (std::process::id() as u64 * 7919 + now) % 300
                } else {
                    w
                }
            };
            first = false;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
                _ = self.auto_wake.notified() => {
                    // Settings changed: give a burst of saves a moment, then re-evaluate.
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            }
            let now = unix_now();
            let st = self.auto_state();
            let (missing, due, refresh_due, wifi_only) = {
                let c = config.read().await;
                let missing = self.needs_initial_download(&c);
                let due = ls::next_due(&c, now, &ls::local_offset_secs).is_some_and(|d| d <= now);
                // Due for its scheduled refresh, not counting lists never downloaded (those are
                // "due" at once and are what `missing` covers).
                let refresh_due =
                    ls::next_refresh_due(&c, now, &ls::local_offset_secs).is_some_and(|d| d <= now);
                (missing, due, refresh_due, c.list_update_wifi_only)
            };
            if !missing && !due {
                self.with_auto_state(|a| a.wifi_wait_until = 0);
                continue;
            }
            let gap = if missing {
                RETRY_MIN_MISSING
            } else {
                AUTO_MIN_GAP
            };
            if now < st.retry_after || now < st.last_run.saturating_add(gap) {
                continue;
            }
            if !missing && wifi_only {
                let net = ls::active_net_type().await;
                let on_mobile = net == ls::NetType::Mobile;
                if on_mobile && st.wifi_wait_until == 0 {
                    eprintln!("[filter] filter lists due, waiting for Wi-Fi (Wi-Fi only is on)");
                }
                self.with_auto_state(|a| {
                    a.last_net = Some(net);
                    a.wifi_wait_until = if on_mobile { now + WIFI_RECHECK } else { 0 };
                });
                if on_mobile {
                    continue;
                }
            } else {
                self.with_auto_state(|a| a.wifi_wait_until = 0);
            }
            eprintln!(
                "[filter] filter lists {}, updating...",
                if missing {
                    "missing"
                } else {
                    "due for refresh"
                }
            );
            self.with_auto_state(|a| a.last_run = now);
            // Only missing lists (first start, a list just switched on): fetch just those, not
            // every list again, and never ignore Wi-Fi only for lists that are already there.
            let run = if missing && !refresh_due {
                self.download_missing_lists(&config).await
            } else {
                self.update_lists_by(&config, UpdateTrigger::Auto).await
            };
            let failed = match run {
                Ok(summary) => {
                    let failed = summary.lists.iter().filter(|r| !r.ok).count();
                    let (enabled, https_mitm) = {
                        let c = config.read().await;
                        (c.enabled, c.https_mitm_effective())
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
                    failed
                }
                Err(e) => {
                    eprintln!("[filter] list refresh failed: {}", e);
                    1
                }
            };
            if failed > 0 {
                // Lists still missing (first start, network not up yet): retry within a minute,
                // backing off from there, instead of running on built-in rules for 15 minutes.
                let min = if missing {
                    RETRY_MIN_MISSING
                } else {
                    RETRY_MIN
                };
                // Missing lists never wait more than 15 min (until then only built-in rules).
                let max = if missing {
                    RETRY_MAX_MISSING
                } else {
                    RETRY_MAX
                };
                retry_backoff = (retry_backoff * 2).clamp(min, max);
                let until = unix_now() + retry_backoff;
                self.with_auto_state(|a| {
                    a.retry_after = until;
                    a.last_failed = failed;
                });
            } else {
                retry_backoff = 0;
                self.with_auto_state(|a| {
                    a.retry_after = 0;
                    a.last_failed = 0;
                });
            }
        }
    }
}

/// Lists downloaded at once while at least `FIRST_FILL_MIN_MISSING` lists have no cached copy.
const FIRST_FILL_CONCURRENCY: u32 = 6;
const FIRST_FILL_MIN_MISSING: usize = 4;

/// Minimum gap between two automatic update runs (a list whose stamp cannot advance, e.g.
/// one whose URL changed mid-download, must never cause back-to-back downloads).
const AUTO_MIN_GAP: u64 = 15 * 60;

/// Write `data` to `path` atomically: unique temp file, fsync, rename, fsync dir.
#[allow(dead_code)] // kept for tests / other callers
fn write_file_atomic(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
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
    let stem = if base.is_empty() {
        "list".to_string()
    } else {
        base
    };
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
pub(crate) fn list_cache_path(dir: &std::path::Path, name: &str) -> PathBuf {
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
/// user `custom_block` still wins) and before third-party `blocked_domains` / URL rules.
fn is_essential_service_domain(norm: &str) -> bool {
    // Keep Google beacon/telemetry subdomains under gvt2/gvt3 blocked while allowing Play/CDN gvt1/gvt2.
    if norm.starts_with("beacons") && (norm.ends_with(".gvt2.com") || norm.ends_with(".gvt3.com")) {
        return false;
    }

    // Exact host or any parent of it on the list (one hash lookup per label, no list scan).
    static SET: std::sync::OnceLock<
        HashSet<&'static str, std::hash::BuildHasherDefault<DomainHasher>>,
    > = std::sync::OnceLock::new();
    let set = SET.get_or_init(|| ESSENTIAL_EXACT_OR_SUB.iter().copied().collect());
    let mut rest = norm;
    loop {
        if set.contains(rest) {
            return true;
        }
        match rest.find('.') {
            Some(pos) => rest = &rest[pos + 1..],
            None => return false,
        }
    }
}

const ESSENTIAL_EXACT_OR_SUB: &[&str] = &[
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

/// Domain-level decision shared by `check_domain` / `check_url` (None = no rule).
fn domain_decision(guard: &FilterState, norm: &str) -> Option<BlockDecision> {
    if matches_domain_or_parent(norm, &guard.custom_allowed_domains) {
        return Some(BlockDecision {
            blocked: false,
            reason: Some("custom_allow"),
        });
    }
    if matches_domain_or_parent(norm, &guard.custom_blocked_domains) {
        return Some(BlockDecision {
            blocked: true,
            reason: Some("custom_block"),
        });
    }
    // "Continue anyway" on the scam warning page: list rules step aside for one hour.
    if crate::scam::temp_allowed(norm) {
        return Some(BlockDecision {
            blocked: false,
            reason: Some("temp_allow"),
        });
    }
    if is_essential_service_domain(norm) {
        return Some(BlockDecision {
            blocked: false,
            reason: Some("essential_allow"),
        });
    }
    // `$important` blocks override list exception rules (#15).
    if matches_domain_set_or_parent(norm, &guard.important_blocked_domains) {
        return Some(BlockDecision {
            blocked: true,
            reason: Some("domain_rule"),
        });
    }
    if matches_domain_set_or_parent(norm, &guard.allowed_domains) {
        return Some(BlockDecision {
            blocked: false,
            reason: Some("allow_rule"),
        });
    }
    if matches_domain_set_or_parent(norm, &guard.blocked_domains)
        || norm
            .split_once('.')
            .map(|(_, parent)| matches_domain_set_or_parent(parent, &guard.subdomain_blocked))
            .unwrap_or(false)
    {
        return Some(BlockDecision {
            blocked: true,
            reason: Some("domain_rule"),
        });
    }
    None
}

fn bit_set(bits: &[u64], i: usize) -> bool {
    bits.get(i / 64)
        .is_some_and(|w| w & (1u64 << (i % 64)) != 0)
}

/// Marks the blocked-set entries that are security-list hosts (see `FilterState::scam_bits`).
/// The security domains are only hashed for this pass and dropped afterwards.
fn build_scam_bits(next: &mut FilterState, hashes: Vec<u64>) {
    if hashes.is_empty() {
        return;
    }
    let mut marked = 0usize;
    let mut mark = |set: &DomainSet| -> Vec<u64> {
        let mut bits = vec![0u64; set.len().div_ceil(64)];
        let mut any = false;
        for (i, &span) in set.spans.iter().enumerate() {
            if crate::scam::entry_is_security(set.slice(span), &hashes) {
                bits[i / 64] |= 1u64 << (i % 64);
                marked += 1;
                any = true;
            }
        }
        if any {
            bits
        } else {
            Vec::new()
        }
    };
    next.scam_bits = mark(&next.blocked_domains);
    next.scam_bits_important = mark(&next.important_blocked_domains);
    next.scam_marked = marked;
}

/// See `FilterEngine::is_scam_domain`.
fn scam_decision(guard: &FilterState, norm: &str) -> bool {
    if guard.scam_marked == 0 {
        return false;
    }
    match domain_decision(guard, norm) {
        Some(d) if d.blocked && d.reason == Some("domain_rule") => {}
        _ => return false,
    }
    // Same order as `domain_decision`: an `$important` entry first, then the plain list entry
    // that matched (the nearest one, exact host first).
    for (set, bits) in [
        (&guard.important_blocked_domains, &guard.scam_bits_important),
        (&guard.blocked_domains, &guard.scam_bits),
    ] {
        if set.is_empty() {
            continue;
        }
        for cand in domain_ancestors(norm) {
            if let Some(i) = set.index_of(cand) {
                return bit_set(bits, i);
            }
        }
    }
    false
}

/// Domain + URL decision. The essential-service allowlist only bypasses domain-wide
/// rules; `||host/path` rules anchored on that host still apply (review filter #5).
fn url_decision(guard: &FilterState, norm: &str, url: &str, req_type: u16) -> BlockDecision {
    let mut essential = false;
    // "Continue anyway" lets the host itself through, but URL / path rules still apply
    // (rust-bugs #4).
    let mut temp_allow = false;
    if !norm.is_empty() {
        match domain_decision(guard, norm) {
            Some(d) if d.reason == Some("essential_allow") => essential = true,
            Some(d) if d.reason == Some("temp_allow") => temp_allow = true,
            Some(d) => return d,
            None => {}
        }
    }
    let has_rules = !guard.url_rules.rules.is_empty();
    if has_rules {
        let lower_url = url.to_ascii_lowercase();
        if !guard.url_allow_rules.rules.is_empty()
            && guard
                .url_allow_rules
                .matches(&lower_url, norm, req_type, false)
        {
            return BlockDecision {
                blocked: false,
                reason: Some("url_allow"),
            };
        }
        if guard
            .url_rules
            .matches(&lower_url, norm, req_type, essential)
        {
            return BlockDecision {
                blocked: true,
                reason: Some("url_rule"),
            };
        }
    }
    BlockDecision {
        blocked: false,
        reason: if temp_allow {
            Some("temp_allow")
        } else if essential {
            Some("essential_allow")
        } else {
            None
        },
    }
}

fn matches_third_party_site_block(
    target_norm: &str,
    initiator_norm: &str,
    req_type: u16,
    map: &HashMap<String, Vec<(String, u16)>>,
) -> bool {
    if map.is_empty() {
        return false;
    }
    for cand in domain_ancestors(target_norm) {
        if let Some(sites) = map.get(cand) {
            if sites.iter().any(|(p, mask)| {
                (*mask == 0 || mask & req_type != 0) && site_pattern_matches(initiator_norm, p)
            }) {
                return true;
            }
        }
    }
    false
}

/// Calls `f` for every line of the file at `path` (line ending stripped), reading it in
/// chunks instead of loading it whole. Lines that are not UTF-8 are skipped. False when the
/// file can not be opened.
fn for_each_list_line(path: &std::path::Path, mut f: impl FnMut(&str)) -> bool {
    use std::io::BufRead;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut r = std::io::BufReader::with_capacity(64 * 1024, file);
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    loop {
        buf.clear();
        match r.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let mut line: &[u8] = &buf;
        if let Some(l) = line.strip_suffix(b"\n") {
            line = l.strip_suffix(b"\r").unwrap_or(l);
        }
        if let Ok(l) = std::str::from_utf8(line) {
            f(l);
        }
    }
    true
}

/// `normalize_domain` for the per-query paths: borrows when the name is already clean
/// (the usual case), so a lookup allocates nothing.
fn query_domain(domain: &str) -> std::borrow::Cow<'_, str> {
    let t = domain.trim().trim_end_matches('.');
    if t.bytes().any(|b| b.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(t.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(t)
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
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

fn matches_domain_or_parent(domain: &str, set: &DomainNameSet) -> bool {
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

#[cfg(test)]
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

// ---------------------------------------------------------------------------------------------
// "Test" preview of a custom list URL (Filters -> Custom Rules & URLs): download it with the
// same limits and checks as a real update, count what IHateAds can use, keep nothing.

/// Rule lines of a list by kind.
#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct RuleKinds {
    /// Domain and URL block / allow rules (DNS and HTTPS filtering).
    pub network: usize,
    /// Element hiding and style rules.
    pub cosmetic: usize,
    /// Rule lines IHateAds does not use (unsupported syntax, scriptlets, regex rules, ...).
    pub other: usize,
}

/// Answer of `POST /api/lists/preview`.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct ListPreview {
    pub ok: bool,
    pub rules: RuleKinds,
    /// Size of the downloaded list (after decompression).
    pub bytes: u64,
    /// The first few usable rules.
    pub sample: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ListPreview {
    fn failed(e: &str) -> Self {
        ListPreview {
            error: Some(truncate_chars(e, 200)),
            ..Default::default()
        }
    }
}

const PREVIEW_SAMPLE: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleKind {
    Network,
    Cosmetic,
    Other,
}

/// What one list line becomes in the engine, using the real parser on an empty state.
/// `None` for comments, headers and blank lines.
fn classify_rule_line(raw: &str, cosmetic_only: bool) -> Option<RuleKind> {
    let line = raw.trim();
    if line.is_empty()
        || line.starts_with('!')
        || line.starts_with('[')
        || (line.starts_with('#') && !line.starts_with("##") && !line.starts_with("#@#"))
    {
        return None;
    }
    let mut st = FilterState::default();
    parse_rule_line(line, &mut st, false, false, cosmetic_only);
    let network = !st.blocked_domains.is_empty()
        || !st.allowed_domains.is_empty()
        || !st.important_blocked_domains.is_empty()
        || !st.subdomain_blocked.is_empty()
        || !st.custom_blocked_domains.is_empty()
        || !st.custom_allowed_domains.is_empty()
        || st.url_rules.len() > 0
        || st.url_allow_rules.len() > 0
        || !st.third_party_blocked_domains.is_empty()
        || !st.third_party_typed_blocks.is_empty()
        || !st.third_party_allowed_domains.is_empty()
        || !st.third_party_site_allows.is_empty()
        || !st.third_party_site_blocks.is_empty()
        || st.third_party_url_rules.len() > 0;
    let cosmetic = st.generic.len() > 0
        || !st.generic.except.is_empty()
        || !st.domain_cosmetic.is_empty()
        || !st.domain_cosmetic_style.is_empty()
        || !st.domain_cosmetic_except.is_empty();
    Some(if network {
        RuleKind::Network
    } else if cosmetic {
        RuleKind::Cosmetic
    } else {
        RuleKind::Other
    })
}

/// Count the rules of a list by kind and keep the first usable ones as a sample.
fn summarize_list<R: std::io::BufRead>(
    mut r: R,
    cosmetic_only: bool,
) -> std::io::Result<(RuleKinds, Vec<String>)> {
    let mut kinds = RuleKinds::default();
    let mut sample = Vec::new();
    let mut buf = Vec::with_capacity(512);
    loop {
        buf.clear();
        if r.read_until(b'\n', &mut buf)? == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        match classify_rule_line(&line, cosmetic_only) {
            Some(RuleKind::Network) => kinds.network += 1,
            Some(RuleKind::Cosmetic) => kinds.cosmetic += 1,
            Some(RuleKind::Other) => {
                kinds.other += 1;
                continue;
            }
            None => continue,
        }
        if sample.len() < PREVIEW_SAMPLE {
            sample.push(truncate_chars(line.trim(), 200));
        }
    }
    Ok((kinds, sample))
}

/// One preview download at a time (each may hold up to `MAX_LIST_BYTES` on disk).
static LIST_PREVIEW_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

struct PreviewBusy;

impl Drop for PreviewBusy {
    fn drop(&mut self) {
        LIST_PREVIEW_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Download `url` into a temp file (same size cap, redirect, truncation, HTML / empty-list
/// checks as an update), count its rules with the real parser, delete it. Nothing is saved.
/// `name` is the list name the user typed (some names mark cosmetic-only lists).
pub async fn preview_list(url: &str, name: &str) -> ListPreview {
    let url = url.trim();
    if url.is_empty() {
        return ListPreview::failed("url is required");
    }
    if url.len() > 2048 {
        return ListPreview::failed("URL is too long");
    }
    if let Err(e) = parse_http_url(url) {
        return ListPreview::failed(&e);
    }
    if LIST_PREVIEW_BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) {
        return ListPreview::failed("another list test is running");
    }
    let _busy = PreviewBusy;
    let dir = FilterEngine::lists_dir();
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return ListPreview::failed(&format!(
            "failed to create lists dir {}: {}",
            dir.display(),
            e
        ));
    }
    let tmp = dir.join(format!(".preview.{}.tmp", std::process::id()));
    let res = match fetch_list_to_tmp(url, &tmp, 5, MAX_LIST_BYTES, None).await {
        Ok(_) => {
            let t = tmp.clone();
            let cosmetic_only = is_cosmetic_only_list(name, url);
            tokio::task::spawn_blocking(move || -> Result<ListPreview, String> {
                let f = std::fs::File::open(&t).map_err(|e| format!("read error: {}", e))?;
                let bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
                let (rules, sample) = summarize_list(
                    std::io::BufReader::with_capacity(64 * 1024, f),
                    cosmetic_only,
                )
                .map_err(|e| format!("read error: {}", e))?;
                Ok(ListPreview {
                    ok: true,
                    rules,
                    bytes,
                    sample,
                    error: None,
                })
            })
            .await
            .unwrap_or_else(|e| Err(format!("preview task failed: {}", e)))
        }
        Err(e) => Err(e),
    };
    let _ = tokio::fs::remove_file(&tmp).await;
    res.unwrap_or_else(|e| ListPreview::failed(&e))
}

/// Normalized text of a rule for `$badfilter` matching: the rule part plus its options
/// lower-cased and sorted, with the `badfilter` option itself removed.
fn badfilter_key(line: &str) -> String {
    let line = line.trim();
    match line.rsplit_once('$') {
        Some((rule, opts)) if !rule.is_empty() && !opts.contains('/') && !opts.contains('#') => {
            let mut parts: Vec<String> = opts
                .split(',')
                .map(|o| o.trim().to_ascii_lowercase())
                .filter(|o| !o.is_empty() && o != "badfilter")
                .collect();
            parts.sort();
            parts.dedup();
            if parts.is_empty() {
                rule.to_string()
            } else {
                format!("{}${}", rule, parts.join(","))
            }
        }
        _ => line.to_string(),
    }
}

/// Rules cancelled by `$badfilter` lines, normalised by `badfilter_key`.
#[derive(Default)]
struct Badfilters {
    keys: DomainNameSet,
    /// Every key plus its part before the last `$`: a line whose rule part is not here can
    /// not be cancelled, so most lines skip building their key.
    prefixes: DomainNameSet,
}

impl Badfilters {
    fn insert(&mut self, key: String) {
        if let Some((pre, _)) = key.rsplit_once('$') {
            self.prefixes.insert(pre.to_string());
        }
        self.prefixes.insert(key.clone());
        self.keys.insert(key);
    }
    fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// First pass of `$badfilter` support (review filter #4): collect the rules cancelled by
/// `...$badfilter` lines so the second pass skips them in every list.
fn collect_badfilters(content: &str, out: &mut Badfilters) {
    for line in content.lines() {
        collect_badfilter_line(line, out);
    }
}

#[inline]
fn collect_badfilter_line(line: &str, out: &mut Badfilters) {
    // Cheap reject first: only option lines can carry `badfilter`.
    if !line.contains('$') {
        return;
    }
    let l = line.trim();
    if l.starts_with('!') || l.contains("##") || l.contains("#@#") {
        return;
    }
    if let Some((_, opts)) = l.rsplit_once('$') {
        if opts
            .split(',')
            .any(|o| o.trim().eq_ignore_ascii_case("badfilter"))
        {
            out.insert(badfilter_key(l));
        }
    }
}

fn is_badfiltered(line: &str, set: &Badfilters) -> bool {
    if set.is_empty() {
        return false;
    }
    if !line.contains('$') {
        return set.keys.contains(line);
    }
    let pre = line.trim().rsplit_once('$').map_or(line, |(p, _)| p);
    if !set.prefixes.contains(pre) {
        return false;
    }
    set.keys.contains(&badfilter_key(line))
}

/// Split a selector list on top-level commas (outside brackets, parens and quotes).
fn split_selector_list(sel: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let b = sel.as_bytes();
    let (mut depth_b, mut depth_p) = (0i32, 0i32);
    let mut quote: Option<u8> = None;
    let mut start = 0;
    for (i, &c) in b.iter().enumerate() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'[' => depth_b += 1,
            b']' => depth_b -= 1,
            b'(' => depth_p += 1,
            b')' => depth_p -= 1,
            b',' if depth_b == 0 && depth_p == 0 => {
                let s = sel[start..i].trim();
                if !s.is_empty() {
                    out.push(s);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let s = sel[start..].trim();
    if !s.is_empty() {
        out.push(s);
    }
    out
}

/// Add a hide rule `##sel` that is valid for every site (minus exceptions).
fn add_generic_cosmetic(state: &mut FilterState, sel: &str) {
    for one in split_selector_list(sel) {
        state.generic.add(one);
    }
}

/// Custom allow entries (review filter #6): only domain exceptions, `#@#` cosmetic
/// exceptions and URL exceptions are accepted; nothing in the allow list can ever
/// block or hide anything.
fn parse_custom_allow(line: &str, state: &mut FilterState) {
    // Scriptlet entries (`dom##+js(x)`) are exceptions for the HTTPS filter engine only.
    if is_scriptlet_rule(line) {
        return;
    }
    // Cosmetic: `dom##sel` / `dom#@#sel` both mean "do not hide sel on dom".
    let cosmetic = line
        .split_once("#@#")
        .or_else(|| line.split_once("##"))
        .filter(|(d, _)| !d.contains('/') && !d.contains('$'));
    if let Some((domains_part, selector)) = cosmetic {
        let sel = selector.trim();
        if !is_safe_css_selector(sel) {
            return;
        }
        let domains_part = domains_part.trim();
        if domains_part.is_empty() {
            for s in split_selector_list(sel) {
                state.generic.except.insert(s.to_string());
            }
        } else {
            for d in domains_part.split(',') {
                let d = d.trim();
                if d.is_empty() || d.starts_with('~') {
                    continue;
                }
                let d = normalize_domain(d);
                if !d.is_empty() {
                    let e = state.domain_cosmetic_except.entry(d).or_default();
                    for s in split_selector_list(sel) {
                        e.insert(s.to_string());
                    }
                }
            }
        }
        return;
    }
    if line.contains("#$#") || line.contains("#?#") || line.contains("#%#") {
        return;
    }
    let body = line.strip_prefix("@@").unwrap_or(line);
    let (rule, _opts) = split_adguard_rule(body);
    // Domain forms: `||d^`, `d`, `*.d`, hosts line.
    if let Some(dom) = extract_adguard_domain(rule) {
        state.custom_allowed_domains.insert(dom);
        return;
    }
    let no_comment = rule.split('#').next().unwrap_or("").trim();
    let mut parts = no_comment.split_whitespace();
    if let (Some(first), Some(second)) = (parts.next(), parts.next()) {
        if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
            let dom = normalize_domain(second);
            if is_valid_domain_token(&dom) {
                state.custom_allowed_domains.insert(dom);
            }
            return;
        }
    }
    let plain = normalize_domain(no_comment.trim_start_matches("*."));
    if is_valid_domain_token(&plain) {
        state.custom_allowed_domains.insert(plain);
        return;
    }
    // URL / path exception: unblocks matching URLs only.
    if !rule.contains(' ') && rule.len() >= 4 && (rule.contains('/') || rule.starts_with('|')) {
        state.url_allow_rules.add(rule, 0);
    }
}

/// True when the options scope the rule to some sites / party (so it must never become a
/// device-wide DNS block, even from the user's own custom block list).
fn has_scope_options(opts: Option<&str>) -> bool {
    let Some(opts) = opts else { return false };
    opts.split(',').any(|o| {
        let o = o.trim().to_ascii_lowercase();
        o.starts_with("domain=")
            || o == "third-party"
            || o == "3p"
            || o.starts_with('~')
            || o == "first-party"
            || o == "1p"
            || o.starts_with("denyallow=")
            || o.starts_with("from=")
            || o.starts_with("to=")
            || o == "badfilter"
    })
}

fn has_important_option(opts: Option<&str>) -> bool {
    opts.map(|o| {
        o.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("important"))
    })
    .unwrap_or(false)
}

fn insert_cosmetic_style(state: &mut FilterState, domains_part: &str, formatted: &str) {
    for d in domains_part.split(',') {
        let d = d.trim();
        if d.is_empty() || d.starts_with('~') {
            continue;
        }
        let norm = normalize_domain(d);
        if !norm.is_empty() {
            if norm.ends_with(".*") {
                state.has_entity_cosmetic = true;
            }
            state
                .domain_cosmetic_style
                .entry(norm)
                .or_default()
                .push(formatted.to_string());
        }
    }
}

/// `dom##+js(...)`, `dom#@#+js(...)`, `dom#%#//scriptlet(...)`, `dom#@%#//scriptlet(...)`.
/// How many entries a parse left in `s` (any table). Used to tell whether a custom rule line
/// did anything in this engine.
fn state_entries(s: &FilterState) -> usize {
    s.blocked_domains.spans.len()
        + s.allowed_domains.spans.len()
        + s.important_blocked_domains.spans.len()
        + s.subdomain_blocked.spans.len()
        + s.custom_blocked_domains.len()
        + s.custom_allowed_domains.len()
        + s.url_rules.len()
        + s.url_allow_rules.len()
        + s.third_party_blocked_domains.spans.len()
        + s.third_party_typed_blocks.len()
        + s.third_party_allowed_domains.spans.len()
        + s.third_party_site_allows.len()
        + s.third_party_site_blocks.len()
        + s.third_party_url_rules.len()
        + s.generic.len()
        + s.domain_cosmetic.len()
        + s.domain_cosmetic_style.len()
        + s.domain_cosmetic_except.len()
        + usize::from(s.has_entity_cosmetic)
}

/// True when a line of the user's custom block (`allow == false`) or allow list is understood
/// by the DNS engine or the HTTPS filter engine. Comments and blank lines count as understood.
pub fn custom_rule_recognised(raw: &str, allow: bool) -> bool {
    let line = raw.trim();
    if line.is_empty()
        || line.starts_with('!')
        || line.starts_with('[')
        || (line.starts_with('#') && !line.starts_with("##") && !line.starts_with("#@#"))
        || line.contains("$badfilter")
    {
        return true;
    }
    let mut st = FilterState::default();
    parse_rule_line(line, &mut st, true, allow, false);
    state_entries(&st) > 0 || crate::webfilter::user_rule_recognised(line, allow)
}

fn is_scriptlet_rule(line: &str) -> bool {
    line.contains("##+js(")
        || line.contains("#@#+js(")
        || line.contains("#%#")
        || line.contains("#@%#")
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
    if is_badfiltered(line, &state.badfilters) {
        return;
    }
    if force_allow {
        parse_custom_allow(line, state);
        return;
    }

    // Scriptlets (`dom##+js(...)`, `dom#%#//scriptlet(...)`) run in the HTTPS filter engine.
    if is_scriptlet_rule(line) {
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
                    insert_cosmetic_style(state, domains_part, &formatted);
                }
            }
        }
        return;
    }

    // Cosmetic exception: [domains]#@#selector (empty domains = generic exception)
    if let Some((domains_part, selector)) = line.split_once("#@#") {
        let sel = selector.trim();
        if is_safe_css_selector(sel) {
            if domains_part.trim().is_empty() {
                for s in split_selector_list(sel) {
                    state.generic.except.insert(s.to_string());
                }
            }
            for d in domains_part.split(',') {
                let d = d.trim();
                if d.is_empty() || d.starts_with('~') {
                    continue;
                }
                let d = normalize_domain(d);
                if !d.is_empty() {
                    if d.ends_with(".*") {
                        state.has_entity_cosmetic = true;
                    }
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
                        insert_cosmetic_style(state, domains_part, &formatted);
                    }
                }
                return;
            }
        }
        if !is_safe_css_selector(sel) {
            return;
        }
        if domains_part.is_empty() {
            add_generic_cosmetic(state, sel);
        } else {
            let mut any_positive = false;
            for d in domains_part.split(',') {
                let d = d.trim();
                if let Some(neg) = d.strip_prefix('~') {
                    let exc = normalize_domain(neg);
                    if !exc.is_empty() {
                        if exc.ends_with(".*") {
                            state.has_entity_cosmetic = true;
                        }
                        state
                            .domain_cosmetic_except
                            .entry(exc)
                            .or_default()
                            .insert(sel.to_string());
                    }
                } else {
                    let norm = normalize_domain(d);
                    if !norm.is_empty() {
                        any_positive = true;
                        if norm.ends_with(".*") {
                            state.has_entity_cosmetic = true;
                        }
                        state
                            .domain_cosmetic
                            .entry(norm)
                            .or_default()
                            .push(sel.to_string());
                    }
                }
            }
            // `~a.com##.x` (only negated domains) = generic rule except on a.com (#15).
            if !any_positive {
                add_generic_cosmetic(state, sel);
            }
        }
        return;
    }

    // AdGuard / ABP allow rule: @@||domain^ / @@||host/path / @@/path
    if let Some(rest) = line.strip_prefix("@@") {
        let (rule, opts) = split_adguard_rule(rest);
        if !cosmetic_only && (is_custom || is_dns_safe_options(opts)) {
            if let Some(dom) = extract_adguard_domain(rule) {
                if is_custom {
                    state.custom_allowed_domains.insert(dom);
                } else {
                    state.allowed_domains.insert(&dom);
                }
            } else if !rule.contains(' ') && rule.len() >= 4 && rule.contains('/') {
                // URL exception: only ever unblocks.
                state.url_allow_rules.add(rule, 0);
            }
        } else if let Some((tp, _mask)) = parse_third_party_options(opts, true) {
            // Allow rules ignore the type mask (wider allow = fail-open).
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

    // AdGuard / ABP block rule: ||domain^, ||host/path, |https://..., ||*.domain^
    if line.starts_with('|') {
        let (rule, opts) = split_adguard_rule(line);
        let dns_ok = is_dns_safe_options(opts) || (is_custom && !has_scope_options(opts));
        if dns_ok {
            if let Some(host_rule) = rule.strip_prefix("||") {
                if let Some(sub) = host_rule.strip_prefix("*.") {
                    // `||*.example.org^`: subdomains only (#15).
                    if let Some(dom) = extract_adguard_domain(sub) {
                        if !cosmetic_only {
                            if is_custom {
                                state.custom_blocked_domains.insert(dom);
                            } else {
                                state.subdomain_blocked.insert(&dom);
                            }
                        }
                        return;
                    }
                }
                if let Some(dom) = extract_adguard_domain(host_rule) {
                    if !cosmetic_only {
                        if has_important_option(opts) && !is_custom {
                            state.important_blocked_domains.insert(&dom);
                        } else {
                            insert_domain(state, dom, is_custom, false);
                        }
                    }
                    return;
                }
            }
            if rule.len() >= 4 && (rule.contains('/') || rule.starts_with("|http")) {
                state.url_rules.add(rule, 0);
            }
        } else if let Some((tp, mask)) = parse_third_party_options(opts, false) {
            if let Some(dom) = rule.strip_prefix("||").and_then(extract_adguard_domain) {
                match tp {
                    ThirdPartyOpts::Unscoped => {
                        if mask == 0 {
                            state.third_party_blocked_domains.insert(&dom);
                        } else {
                            *state.third_party_typed_blocks.entry(dom).or_insert(0) |= mask;
                        }
                    }
                    ThirdPartyOpts::Scoped {
                        sites,
                        negated_only: true,
                    } => {
                        if mask == 0 {
                            state.third_party_blocked_domains.insert(&dom);
                        } else {
                            *state
                                .third_party_typed_blocks
                                .entry(dom.clone())
                                .or_insert(0) |= mask;
                        }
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
                            entry.push((s.to_ascii_lowercase(), mask));
                        }
                    }
                }
                return;
            }
            if matches!(tp, ThirdPartyOpts::Unscoped) && rule.len() >= 4 && rule.contains('/') {
                state.third_party_url_rules.add(rule, mask);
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
                        insert_domain(state, dom, is_custom, false);
                    }
                }
            }
            return;
        }
    }

    // Plain domain line or wildcard *.domain.com
    let (plain_rule, plain_opts) = split_adguard_rule(no_comment);
    if is_dns_safe_options(plain_opts) || (is_custom && !has_scope_options(plain_opts)) {
        let (subdomains_only, trimmed) = match plain_rule.strip_prefix("*.") {
            Some(t) => (true, t),
            None => (false, plain_rule),
        };
        let norm = normalize_domain(trimmed);
        if is_valid_domain_token(&norm) {
            if !cosmetic_only {
                if subdomains_only && !is_custom {
                    // `*.example.org` blocks subdomains, not the apex (#15).
                    state.subdomain_blocked.insert(&norm);
                } else {
                    insert_domain(state, norm, is_custom, false);
                }
            }
            return;
        }
    }

    // URL substring / path pattern (e.g. "/ads/banner.js" or "adserver.php?")
    if line.contains('/') && !line.contains(' ') && line.len() >= 4 {
        let (url_rule, url_opts) = split_adguard_rule(line);
        if is_dns_safe_options(url_opts) || (is_custom && !has_scope_options(url_opts)) {
            if url_rule.len() >= 4 {
                state.url_rules.add(url_rule, 0);
            }
        } else if let Some((ThirdPartyOpts::Unscoped, mask)) =
            parse_third_party_options(url_opts, false)
        {
            if url_rule.len() >= 4 {
                state.third_party_url_rules.add(url_rule, mask);
            }
        }
    }
}

/// CSS pseudo-classes / pseudo-elements every supported browser parses. Anything else
/// (uBO/AdGuard procedural operators such as `:remove-attr()`, `:contains()`,
/// `:matches-css-before()`, `:if()`, `:nth-ancestor()`, `:has()` ...) makes the whole
/// selector invalid, and one invalid selector would drop the whole injected hide rule.
const CSS_PSEUDO_CLASSES: &[&str] = &[
    "first-child",
    "last-child",
    "only-child",
    "first-of-type",
    "last-of-type",
    "only-of-type",
    "empty",
    "root",
    "link",
    "visited",
    "hover",
    "focus",
    "focus-within",
    "focus-visible",
    "active",
    "checked",
    "disabled",
    "enabled",
    "target",
    "any-link",
    "required",
    "optional",
    "read-only",
    "read-write",
    "placeholder-shown",
    "default",
    "indeterminate",
    "valid",
    "invalid",
    "in-range",
    "out-of-range",
    "defined",
    "scope",
    "before",
    "after",
    "first-line",
    "first-letter",
];
const CSS_PSEUDO_ELEMENTS: &[&str] = &[
    "before",
    "after",
    "first-line",
    "first-letter",
    "placeholder",
    "selection",
    "marker",
    "backdrop",
];

struct SelParser<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> SelParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }
    fn skip_ws(&mut self) -> bool {
        let start = self.i;
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
        self.i > start
    }
    fn is_name_char(c: u8) -> bool {
        c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c >= 0x80
    }
    fn ident(&mut self) -> Option<&'a str> {
        let start = self.i;
        let mut j = self.i;
        if self.b.get(j) == Some(&b'-') {
            j += 1;
            if self.b.get(j) == Some(&b'-') {
                j += 1;
            }
        }
        match self.b.get(j) {
            Some(&c) if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 => {}
            _ => return None,
        }
        while matches!(self.b.get(j), Some(&c) if Self::is_name_char(c)) {
            j += 1;
        }
        self.i = j;
        std::str::from_utf8(&self.b[start..j]).ok()
    }
    fn string(&mut self) -> bool {
        let Some(q) = self.peek() else { return false };
        if q != b'"' && q != b'\'' {
            return false;
        }
        self.i += 1;
        while let Some(c) = self.peek() {
            self.i += 1;
            if c == q {
                return true;
            }
            if c == b'\\' || c == b'\n' {
                return false;
            }
        }
        false
    }
    fn attribute(&mut self) -> bool {
        // after '['
        self.skip_ws();
        if self.ident().is_none() {
            return false;
        }
        self.skip_ws();
        match self.peek() {
            Some(b']') => {
                self.i += 1;
                return true;
            }
            Some(b'=') => self.i += 1,
            Some(b'~' | b'|' | b'^' | b'$' | b'*') => {
                self.i += 1;
                if self.peek() != Some(b'=') {
                    return false;
                }
                self.i += 1;
            }
            _ => return false,
        }
        self.skip_ws();
        if matches!(self.peek(), Some(b'"' | b'\'')) {
            if !self.string() {
                return false;
            }
        } else if self.ident().is_none() {
            // unquoted value must be an identifier (digits-first values are invalid)
            return false;
        }
        self.skip_ws();
        if matches!(self.peek(), Some(b'i' | b'I' | b's' | b'S')) {
            self.i += 1;
            self.skip_ws();
        }
        if self.peek() == Some(b']') {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn nth_arg(&mut self) -> bool {
        let start = self.i;
        while let Some(c) = self.peek() {
            if c == b')' {
                break;
            }
            if !(c.is_ascii_digit()
                || matches!(
                    c,
                    b'n' | b'N' | b'+' | b'-' | b' ' | b'o' | b'd' | b'e' | b'v'
                ))
            {
                return false;
            }
            self.i += 1;
        }
        let arg = String::from_utf8_lossy(&self.b[start..self.i])
            .trim()
            .to_ascii_lowercase();
        if arg.is_empty() {
            return false;
        }
        arg == "odd"
            || arg == "even"
            || arg
                .bytes()
                .all(|c| c.is_ascii_digit() || matches!(c, b'n' | b'+' | b'-' | b' '))
    }
    fn pseudo(&mut self, depth: usize) -> bool {
        // after ':'
        let element = if self.peek() == Some(b':') {
            self.i += 1;
            true
        } else {
            false
        };
        let Some(name) = self.ident() else {
            return false;
        };
        let name = name.to_ascii_lowercase();
        if self.peek() == Some(b'(') {
            if element {
                return false;
            }
            self.i += 1;
            let ok = match name.as_str() {
                "not" | "is" | "where" if depth < 3 => self.selector_list(depth + 1),
                "nth-child" | "nth-last-child" | "nth-of-type" | "nth-last-of-type" => {
                    self.nth_arg()
                }
                "lang" | "dir" => {
                    self.skip_ws();
                    let ok = self.ident().is_some();
                    self.skip_ws();
                    ok
                }
                _ => false,
            };
            if !ok || self.peek() != Some(b')') {
                return false;
            }
            self.i += 1;
            return true;
        }
        if element {
            CSS_PSEUDO_ELEMENTS.contains(&name.as_str())
        } else {
            CSS_PSEUDO_CLASSES.contains(&name.as_str())
        }
    }
    fn compound(&mut self, depth: usize) -> bool {
        let mut any = false;
        if self.peek() == Some(b'*') {
            self.i += 1;
            any = true;
        } else if self.ident().is_some() {
            any = true;
        }
        loop {
            match self.peek() {
                Some(b'.') => {
                    self.i += 1;
                    if self.ident().is_none() {
                        return false;
                    }
                }
                Some(b'#') => {
                    self.i += 1;
                    if self.ident().is_none() {
                        return false;
                    }
                }
                Some(b'[') => {
                    self.i += 1;
                    if !self.attribute() {
                        return false;
                    }
                }
                Some(b':') => {
                    self.i += 1;
                    if !self.pseudo(depth) {
                        return false;
                    }
                }
                _ => break,
            }
            any = true;
        }
        any
    }
    fn complex(&mut self, depth: usize) -> bool {
        self.skip_ws();
        // Relative selectors (leading combinator) are only valid inside :has(), which we reject.
        if !self.compound(depth) {
            return false;
        }
        loop {
            let ws = self.skip_ws();
            match self.peek() {
                Some(b'>' | b'+' | b'~') => {
                    self.i += 1;
                    self.skip_ws();
                    if !self.compound(depth) {
                        return false;
                    }
                }
                Some(b',' | b')') | None => return true,
                Some(_) if ws => {
                    if !self.compound(depth) {
                        return false;
                    }
                }
                Some(_) => return false,
            }
        }
    }
    fn selector_list(&mut self, depth: usize) -> bool {
        loop {
            if !self.complex(depth) {
                return false;
            }
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.i += 1;
                continue;
            }
            return true;
        }
    }
}

/// Strict check that `sel` is a standard CSS selector list a browser accepts
/// (review filter #3). Rejects procedural operators, HTML filters (`^...`), comments,
/// escapes, unbalanced brackets/quotes, hosts-file banner lines (`#####`) etc.
fn is_safe_css_selector(sel: &str) -> bool {
    if sel.is_empty() || sel.len() > 250 {
        return false;
    }
    if sel.contains('{')
        || sel.contains('}')
        || sel.contains('<')
        || sel.contains(';')
        || sel.contains('\n')
        || sel.contains('\r')
        || sel.contains('\\')
        || sel.contains("/*")
        || sel.contains("+js(")
    {
        return false;
    }
    let mut p = SelParser {
        b: sel.as_bytes(),
        i: 0,
    };
    p.selector_list(0) && p.i == sel.len()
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
    // Options follow the last `$` (a `$` inside a regex/URL path comes before it).
    match s.rsplit_once('$') {
        Some((rule, opts)) if !opts.contains('/') => (rule.trim(), Some(opts.trim())),
        _ => (s.trim(), None),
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

/// Request types a `$third-party` rule can be limited to (review filter #8).
const RT_SCRIPT: u16 = 1;
const RT_IMAGE: u16 = 2;
const RT_STYLESHEET: u16 = 4;
const RT_FONT: u16 = 8;
const RT_MEDIA: u16 = 16;
const RT_XHR: u16 = 32;
const RT_SUBDOCUMENT: u16 = 64;
const RT_OTHER: u16 = 128;

/// Best-effort request type from the URL path (the MITM request check has no
/// `Sec-Fetch-Dest`). `0` = unknown: type-limited rules then do NOT apply (fail-open).
fn infer_request_type(url: &str) -> u16 {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("");
    let ext = match path.rsplit_once('.') {
        Some((_, e)) => e.to_ascii_lowercase(),
        None => return 0,
    };
    match ext.as_str() {
        "js" | "mjs" | "cjs" => RT_SCRIPT,
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "avif" | "svg" | "ico" | "bmp" => RT_IMAGE,
        "css" => RT_STYLESHEET,
        "woff" | "woff2" | "ttf" | "otf" | "eot" => RT_FONT,
        "mp4" | "webm" | "m3u8" | "mpd" | "mp3" | "m4s" | "m4a" | "aac" | "ogg" => RT_MEDIA,
        "json" => RT_XHR,
        _ => 0,
    }
}

/// Parse `$third-party` / `$script,third-party` / `$domain=...` options for HTTPS MITM
/// enforcement. Returns the scope and a request-type mask (`0` = every type).
fn parse_third_party_options<'a>(
    opts: Option<&'a str>,
    is_allow: bool,
) -> Option<(ThirdPartyOpts<'a>, u16)> {
    let opts = opts?.trim();
    if opts.is_empty() {
        return None;
    }
    let mut has_third_party = false;
    let mut domain_list: Option<&'a str> = None;
    let mut mask: u16 = 0;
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
        if lower.starts_with("domain=") {
            domain_list = Some(opt[7..].trim());
            continue;
        }
        let bit = match lower.as_str() {
            "script" => RT_SCRIPT,
            "image" => RT_IMAGE,
            "stylesheet" | "css" => RT_STYLESHEET,
            "font" => RT_FONT,
            "media" => RT_MEDIA,
            "xmlhttprequest" | "xhr" => RT_XHR,
            "subdocument" | "frame" => RT_SUBDOCUMENT,
            "other" => RT_OTHER,
            "important" | "all" => 0,
            "document" | "doc" if is_allow => 0,
            _ => return None,
        };
        mask |= bit;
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
            return Some((
                ThirdPartyOpts::Scoped {
                    sites: pos,
                    negated_only: false,
                },
                mask,
            ));
        }
        if !neg.is_empty() && pos.is_empty() {
            return Some((
                ThirdPartyOpts::Scoped {
                    sites: neg,
                    negated_only: true,
                },
                mask,
            ));
        }
        return None;
    }
    if has_third_party {
        Some((ThirdPartyOpts::Unscoped, mask))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------------------
// URL rules (review filter #7): real ABP pattern semantics (`||`, `|`, `*`, `^`) with a
// host index for `||host/...` rules and a token index for the rest.
// ---------------------------------------------------------------------------------------

struct UrlRule {
    pattern: Box<str>,
    /// Request-type mask (0 = any type).
    mask: u16,
}

#[derive(Default)]
struct UrlRuleSet {
    rules: Vec<UrlRule>,
    by_host: HashMap<Box<str>, Vec<u32>>,
    by_token: HashMap<Box<str>, Vec<u32>>,
    fallback: Vec<u32>,
    seen: HashSet<Box<str>>,
}

fn is_url_sep(c: u8) -> bool {
    !(c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'%'))
}

impl UrlRuleSet {
    fn len(&self) -> usize {
        self.rules.len()
    }

    /// Add an ABP URL pattern (the part before `$`). Regex rules are skipped.
    fn add(&mut self, raw: &str, mask: u16) -> bool {
        let pat = raw.trim().to_ascii_lowercase();
        if pat.len() < 3 || pat.contains(' ') {
            return false;
        }
        if pat.len() > 2 && pat.starts_with('/') && pat.ends_with('/') {
            let inner = &pat[1..pat.len() - 1];
            if inner.bytes().any(|c| b"\\()[]{}?+|$^".contains(&c)) {
                return false; // regex rule: not supported
            }
        }
        if pat.starts_with("||") && pat.len() < 5 {
            return false;
        }
        let key: Box<str> = format!("{}\u{0}{}", mask, pat).into_boxed_str();
        if !self.seen.insert(key) {
            return false;
        }
        let idx = self.rules.len() as u32;
        // Host index for `||host...`
        if let Some(rest) = pat.strip_prefix("||") {
            let end = rest
                .find(['/', '^', '*', '|', ':', '?'])
                .unwrap_or(rest.len());
            let host = &rest[..end];
            if is_valid_domain_token(host) {
                self.by_host.entry(host.into()).or_default().push(idx);
                // `||host*` / `||host` with nothing after it also match longer host names
                // (`host` is then only the start of one): index those by a token too.
                let open_end = end == rest.len() || rest.as_bytes()[end] == b'*';
                if open_end {
                    match host_label_token(host).or_else(|| best_pattern_token(&pat)) {
                        Some(tok) => self.by_token.entry(tok.into()).or_default().push(idx),
                        None => self.fallback.push(idx),
                    }
                }
                self.rules.push(UrlRule {
                    pattern: pat.into_boxed_str(),
                    mask,
                });
                return true;
            }
        }
        match best_pattern_token(&pat) {
            Some(tok) => self.by_token.entry(tok.into()).or_default().push(idx),
            None => self.fallback.push(idx),
        }
        self.rules.push(UrlRule {
            pattern: pat.into_boxed_str(),
            mask,
        });
        true
    }

    fn finalize(&mut self) {
        self.seen = HashSet::new();
        self.rules.shrink_to_fit();
        self.by_host.shrink_to_fit();
        self.by_token.shrink_to_fit();
        self.fallback.shrink_to_fit();
    }

    fn rule_ok(&self, idx: u32, url: &str, req_type: u16) -> bool {
        let r = &self.rules[idx as usize];
        if r.mask != 0 && (req_type & r.mask) == 0 {
            return false;
        }
        abp_pattern_matches(&r.pattern, url)
    }

    /// `url` must be lower-case. `host_rules_only`: evaluate only `||host` rules anchored
    /// on this request's host (used for essential-service hosts, review filter #5).
    fn matches(&self, url: &str, host: &str, req_type: u16, host_rules_only: bool) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        // No host given: the URL's own.
        let host = if host.is_empty() { url_host(url) } else { host };
        if !self.by_host.is_empty() && !host.is_empty() {
            let mut cand = host;
            loop {
                if let Some(list) = self.by_host.get(cand) {
                    if list.iter().any(|&i| self.rule_ok(i, url, req_type)) {
                        return true;
                    }
                }
                match cand.find('.') {
                    Some(pos) if pos + 1 < cand.len() => cand = &cand[pos + 1..],
                    _ => break,
                }
            }
        }
        if host_rules_only {
            return false;
        }
        if !self.by_token.is_empty() {
            for tok in url
                .split(|c: char| !c.is_ascii_alphanumeric())
                .filter(|t| t.len() >= 3)
            {
                if let Some(list) = self.by_token.get(tok) {
                    if list.iter().any(|&i| self.rule_ok(i, url, req_type)) {
                        return true;
                    }
                }
            }
        }
        self.fallback
            .iter()
            .any(|&i| self.rule_ok(i, url, req_type))
    }
}

/// A whole label (>= 3 letters / digits, followed by a `.`) of the host part of a `||host`
/// pattern: `||` starts at a label, so it is a whole token of every URL the rule matches.
fn host_label_token(host: &str) -> Option<&str> {
    let (complete, _) = host.rsplit_once('.')?;
    complete
        .split('.')
        .filter(|l| l.len() >= 3 && l.bytes().all(|b| b.is_ascii_alphanumeric()))
        .max_by_key(|l| l.len())
}

/// Lower-case host of an URL (`scheme://host[:port]/...`, or the start of a bare one).
fn url_host(url: &str) -> &str {
    let start = url.find("://").map_or(0, |i| i + 3);
    let rest = &url[start..];
    let end = rest.find(['/', '?', '#', ':']).unwrap_or(rest.len());
    rest[..end].trim_end_matches('.')
}

/// The longest alphanumeric run (>= 3 chars) in a pattern that is delimited on both
/// sides by a literal non-alphanumeric character, so it is guaranteed to be a whole
/// token of any URL the pattern matches.
fn best_pattern_token(pat: &str) -> Option<&str> {
    let b = pat.as_bytes();
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphanumeric() {
            let start = i;
            while i < b.len() && b[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let before_ok = start > 0 && !matches!(b[start - 1], b'*' | b'|') && start >= 1;
            let after_ok = i < b.len() && b[i] != b'*' && b[i] != b'|';
            // `||` prefix: the char before the first token is '|' (host start) -> not safe.
            if before_ok
                && after_ok
                && i - start >= 3
                && best.map(|(s, e)| e - s < i - start).unwrap_or(true)
            {
                best = Some((start, i));
            }
        } else {
            i += 1;
        }
    }
    best.map(|(s, e)| &pat[s..e])
}

/// ABP pattern match on a lower-case URL.
fn abp_pattern_matches(pat: &str, url: &str) -> bool {
    let u = url.as_bytes();
    if let Some(rest) = pat.strip_prefix("||") {
        // Start of host or after any '.' in the host.
        let host_start = match url.find("://") {
            Some(i) => i + 3,
            None => 0,
        };
        let host_end = url[host_start..]
            .find(['/', '?', '#', ':'])
            .map(|i| host_start + i)
            .unwrap_or(u.len());
        let p = rest.as_bytes();
        let mut s = host_start;
        while s < host_end {
            if (s == host_start || u[s - 1] == b'.') && glob_match(p, &u[s..], true) {
                return true;
            }
            s += 1;
        }
        return false;
    }
    if let Some(rest) = pat.strip_prefix('|') {
        return glob_match(rest.as_bytes(), u, true);
    }
    // Unanchored: try every start.
    let p = pat.as_bytes();
    (0..=u.len()).any(|s| glob_match(p, &u[s..], true))
}

/// Match `p` (with `*`, `^` and an optional trailing `|` end anchor) against the start
/// of `s`. Without the end anchor the pattern only has to match a prefix.
fn glob_match(p: &[u8], s: &[u8], _prefix: bool) -> bool {
    let (p, end_anchor) = match p.last() {
        Some(b'|') => (&p[..p.len() - 1], true),
        _ => (p, false),
    };
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    loop {
        if pi == p.len() {
            if !end_anchor || si == s.len() {
                return true;
            }
        } else {
            let pc = p[pi];
            if pc == b'*' {
                star = Some((pi, si));
                pi += 1;
                continue;
            }
            if si < s.len() {
                let sc = s[si];
                let ok = if pc == b'^' { is_url_sep(sc) } else { pc == sc };
                if ok {
                    pi += 1;
                    si += 1;
                    continue;
                }
            } else if pc == b'^' {
                // `^` also matches the end of the address.
                pi += 1;
                continue;
            }
        }
        // mismatch: backtrack to the last '*'
        match star {
            Some((sp, ss)) if ss < s.len() => {
                star = Some((sp, ss + 1));
                pi = sp + 1;
                si = ss + 1;
            }
            _ => return false,
        }
    }
}

// ---------------------------------------------------------------------------------------
// Generic cosmetic filtering (review filter #2): generic `##sel` rules are indexed by
// the first class / id token they require; a page only gets the selectors whose token
// occurs in its own `class="..."` / `id="..."` attributes (like uBO), plus a small
// always-on bucket of token-less selectors (attribute / tag selectors).
// ---------------------------------------------------------------------------------------

/// Upper bound on stored generic selectors (memory guard).
const MAX_GENERIC_SELECTORS: usize = 80_000;
/// Upper bound on token-less generic selectors applied to every page.
const MAX_ALWAYS_ON_GENERIC: usize = 300;
/// When a whole configuration has at most this many generic selectors they are simply
/// all applied on every page (no page scan needed).
const SMALL_GENERIC_SET: usize = MAX_PAGE_GENERIC_COSMETIC;
/// Budget for token-matched generic selectors added per page.
const MAX_PAGE_GENERIC_CSS_BYTES: usize = 24 * 1024;
/// Upper bound on distinct class/id tokens read from one page.
const MAX_PAGE_TOKENS: usize = 20_000;

#[derive(Default)]
struct GenericCosmetics {
    selectors: Vec<Box<str>>,
    by_token: HashMap<Box<str>, Vec<u32>>,
    always: Vec<u32>,
    /// Generic `#@#sel` exceptions: never applied anywhere.
    except: HashSet<String>,
    dedup: HashSet<Box<str>>,
}

impl GenericCosmetics {
    fn len(&self) -> usize {
        self.selectors.len()
    }

    fn add(&mut self, sel: &str) {
        if self.selectors.len() >= MAX_GENERIC_SELECTORS {
            return;
        }
        let key = selector_key_token(sel);
        if key.is_none() && self.always.len() >= MAX_ALWAYS_ON_GENERIC {
            return;
        }
        if !self.dedup.insert(sel.into()) {
            return;
        }
        let idx = self.selectors.len() as u32;
        self.selectors.push(sel.into());
        match key {
            Some(tok) => self.by_token.entry(tok.into()).or_default().push(idx),
            None => self.always.push(idx),
        }
    }

    fn finalize(&mut self) {
        self.dedup = HashSet::new();
        self.selectors.shrink_to_fit();
        self.by_token.shrink_to_fit();
        self.always.shrink_to_fit();
        self.except.shrink_to_fit();
    }
}

/// The first `.class` or `#id` token of a selector that is outside any `[...]`, `(...)`
/// or string, i.e. a token every element the selector matches must carry.
fn selector_key_token(sel: &str) -> Option<&str> {
    let b = sel.as_bytes();
    let (mut db, mut dp) = (0i32, 0i32);
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' => quote = Some(c),
            b'[' => db += 1,
            b']' => db -= 1,
            b'(' => dp += 1,
            b')' => dp -= 1,
            b'.' | b'#' if db == 0 && dp == 0 => {
                let start = i + 1;
                let mut j = start;
                while j < b.len()
                    && (b[j].is_ascii_alphanumeric()
                        || b[j] == b'-'
                        || b[j] == b'_'
                        || b[j] >= 0x80)
                {
                    j += 1;
                }
                if j > start {
                    return Some(&sel[start..j]);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Class names and ids used in a page's markup (`class="a b"`, `id="c"`).
fn collect_page_tokens(html: &[u8]) -> HashSet<&str> {
    let mut out: HashSet<&str> = HashSet::new();
    let n = html.len();
    let mut i = 0;
    while i + 3 < n && out.len() < MAX_PAGE_TOKENS {
        // find "class" or "id" attribute names preceded by whitespace
        let c = html[i] | 0x20;
        let is_class = c == b'c' && i + 5 <= n && html[i..i + 5].eq_ignore_ascii_case(b"class");
        let is_id = !is_class && c == b'i' && html[i + 1] | 0x20 == b'd';
        if !(is_class || is_id) || i == 0 || !html[i - 1].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let mut j = i + if is_class { 5 } else { 2 };
        while j < n && html[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= n || html[j] != b'=' {
            i += 1;
            continue;
        }
        j += 1;
        while j < n && html[j].is_ascii_whitespace() {
            j += 1;
        }
        if j >= n {
            break;
        }
        let (start, end) = if html[j] == b'"' || html[j] == b'\'' {
            let q = html[j];
            let s = j + 1;
            let mut e = s;
            while e < n && html[e] != q && e - s < 4096 {
                e += 1;
            }
            (s, e)
        } else {
            let s = j;
            let mut e = s;
            while e < n && !html[e].is_ascii_whitespace() && html[e] != b'>' && e - s < 512 {
                e += 1;
            }
            (s, e)
        };
        if let Ok(v) = std::str::from_utf8(&html[start..end.min(n)]) {
            if is_class {
                for t in v.split_ascii_whitespace() {
                    out.insert(t);
                }
            } else {
                let t = v.trim();
                if !t.is_empty() {
                    out.insert(t);
                }
            }
        }
        i = end.max(i + 1);
    }
    out
}

/// Keys a host's cosmetic rules can be stored under: the host and its parents, plus the
/// entity forms (`example.*`) when any entity rule is loaded (review filter #15).
fn cosmetic_keys(norm: &str, with_entities: bool) -> Vec<String> {
    let anc = domain_ancestors(norm);
    let mut out: Vec<String> = anc.iter().map(|s| s.to_string()).collect();
    if with_entities {
        for a in anc {
            if let Some((first, rest)) = a.split_once('.') {
                if !rest.is_empty() {
                    out.push(format!("{}.*", first));
                }
            }
        }
    }
    out
}

/// Insert extra hide selectors into the first `... { display: none !important; }` rule of
/// `css` (so the anti-adblock bait filter, which reads that first rule, still sees them).
fn merge_hide_selectors(css: Option<&str>, extra: &[&str]) -> Option<String> {
    if extra.is_empty() {
        return css.map(|c| c.to_string());
    }
    let joined = extra.join(", ");
    match css {
        Some(c) if !c.is_empty() => {
            if let Some(idx) = c.find(" { display: none !important; }") {
                if !c[..idx].contains('{') {
                    let mut out = String::with_capacity(c.len() + joined.len() + 2);
                    out.push_str(&c[..idx]);
                    out.push_str(", ");
                    out.push_str(&joined);
                    out.push_str(&c[idx..]);
                    return Some(out);
                }
            }
            Some(format!("{} {{ display: none !important; }}\n{}", joined, c))
        }
        _ => Some(format!("{} {{ display: none !important; }}", joined)),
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
            if sites
                .iter()
                .any(|p| site_pattern_matches(initiator_norm, p))
            {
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
#[allow(dead_code)] // kept for tests / other callers
fn validate_list_body(body: String) -> Result<String, String> {
    let head: String = body
        .trim_start()
        .chars()
        .take(256)
        .collect::<String>()
        .to_ascii_lowercase();
    if head.starts_with("<!doctype html") || head.starts_with("<html") {
        return Err("server returned an HTML page, not a filter list".to_string());
    }
    if count_non_comment_lines(&body) == 0 {
        return Err("list is empty upstream (0 rules); URL probably moved".to_string());
    }
    Ok(body)
}

#[allow(dead_code)] // kept for tests / other callers
fn count_non_comment_lines(content: &str) -> usize {
    content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .count()
}

/// IPv4 addresses for the daemon's own downloads (filter lists, userscripts, VPN API), never
/// through Android `netd` (whose lookups are redirected back into IHateAds). Asks the user's
/// own upstream first (DoH/DoT and proxy as set); falls back to direct UDP/53 unless the user
/// allows only encrypted DNS.
pub(crate) async fn resolve_ipv4_udp(host: &str) -> Vec<std::net::Ipv4Addr> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return vec![ip];
    }
    match crate::dns::upstream_a_lookup(host).await {
        Ok(resp) => {
            let ips = parse_udp_a_answers(&resp);
            if !ips.is_empty() {
                return ips;
            }
        }
        Err(false) => return Vec::new(),
        Err(true) => {}
    }
    resolve_ipv4_direct_udp(host).await
}

/// A records straight from public resolvers over UDP/53: random query ID, connected socket
/// (the kernel drops datagrams from any other source) and the question checked in the answer.
pub(crate) async fn resolve_ipv4_direct_udp(host: &str) -> Vec<std::net::Ipv4Addr> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return vec![ip];
    }
    let Some(query) = build_a_query(host) else {
        return Vec::new();
    };
    for resolver in ["8.8.8.8:53", "1.1.1.1:53"] {
        let Ok(sock) = tokio::net::UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        if sock.connect(resolver).await.is_err() || sock.send(&query).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await
        else {
            continue;
        };
        if !a_answer_matches(&buf[..n], &query) {
            continue;
        }
        let ips = parse_udp_a_answers(&buf[..n]);
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
}

/// An A/IN query for `host` with a random ID; `None` for a name that is not valid.
fn build_a_query(host: &str) -> Option<Vec<u8>> {
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&crate::dns::random_query_id().to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    query.extend_from_slice(&[0u8; 6]); // AN/NS/AR
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Some(query)
}

/// A reply to `query`: same ID, QR set, and the same question (names compared ignoring case).
fn a_answer_matches(resp: &[u8], query: &[u8]) -> bool {
    if resp.len() < query.len() || resp[..2] != query[..2] || resp[2] & 0x80 == 0 {
        return false;
    }
    resp[4..6] == query[4..6] && resp[12..query.len()].eq_ignore_ascii_case(&query[12..])
}

/// IPv4 addresses of the A records (class IN) in the Answer section of a UDP DNS reply.
/// Malformed replies yield what was read before the damage (never panics).
fn parse_udp_a_answers(resp: &[u8]) -> Vec<std::net::Ipv4Addr> {
    let n = resp.len();
    let mut ips = Vec::new();
    if n < 12 {
        return ips;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut off = 12usize;
    // Skip questions
    for _ in 0..qdcount {
        off = skip_dns_name(resp, off);
        off = off.saturating_add(4);
    }
    for _ in 0..ancount {
        if off >= n {
            break;
        }
        off = skip_dns_name(resp, off);
        if off + 10 > n {
            break;
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rclass = u16::from_be_bytes([resp[off + 2], resp[off + 3]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > n {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(std::net::Ipv4Addr::new(
                resp[off],
                resp[off + 1],
                resp[off + 2],
                resp[off + 3],
            ));
        }
        off += rdlen;
    }
    ips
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
#[allow(dead_code)] // kept for tests / other callers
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
    fetch_url_with_headers(url, max_redirects, max_bytes, &[]).await
}

/// `fetch_url_limited` with extra request headers. The headers go only to the first host:
/// a redirect to another host is refused while any are set (no credentials leak).
pub(crate) async fn fetch_url_with_headers(
    url: &str,
    max_redirects: usize,
    max_bytes: usize,
    extra: &[(&str, &str)],
) -> Result<String, String> {
    let mut extra_hdrs = String::new();
    for (k, v) in extra {
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err("invalid request header".to_string());
        }
        extra_hdrs.push_str(&format!("{}: {}\r\n", k, v));
    }
    let first_host = parse_http_url(url)?.1;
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
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ihateadsd/0.1\r\nAccept-Encoding: gzip\r\n{}Connection: close\r\n\r\n",
            path, host_hdr, extra_hdrs
        );
        if !extra.is_empty() && !host.eq_ignore_ascii_case(&first_host) {
            return Err(format!("refusing redirect to another host: {}", host));
        }

        let raw = tokio::time::timeout(Duration::from_secs(25), async {
            let tcp = connect_prefer_ipv4(&host, port).await?;
            let mut buf = Vec::with_capacity(64 * 1024);
            if is_https {
                let connector = crate::gm_xhr::tls_connector();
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
                return Err(format!(
                    "decompressed response larger than {} bytes",
                    max_bytes
                ));
            }
            out
        } else {
            decoded_body
        };

        return Ok(String::from_utf8_lossy(&final_bytes).into_owned());
    }
    Err("too many redirects".to_string())
}

// ---------------------------------------------------------------------------------------------
// Streaming list download (review filter #12): the body goes from the socket through the
// chunked / gzip decoders straight into a temp file, so a 30 MB list no longer needs several
// full in-memory copies (raw + dechunked + gunzipped + String) per download.

/// Counts filter rules and keeps the first bytes while list data is written out.
struct ListSink<W: std::io::Write> {
    out: W,
    written: usize,
    max: usize,
    head: Vec<u8>,
    rules: usize,
    /// 0 = at line start (only whitespace so far), 1 = inside a line already classified
    line_state: u8,
}

impl<W: std::io::Write> ListSink<W> {
    fn new(out: W, max: usize) -> Self {
        Self {
            out,
            written: 0,
            max,
            head: Vec::with_capacity(256),
            rules: 0,
            line_state: 0,
        }
    }
    fn into_inner(self) -> W {
        self.out
    }
}

impl<W: std::io::Write> std::io::Write for ListSink<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written + buf.len() > self.max {
            return Err(std::io::Error::other(format!(
                "list larger than {} bytes",
                self.max
            )));
        }
        if self.head.len() < 256 {
            let take = (256 - self.head.len()).min(buf.len());
            self.head.extend_from_slice(&buf[..take]);
        }
        for &b in buf {
            if b == b'\n' {
                self.line_state = 0;
            } else if self.line_state == 0 && !b.is_ascii_whitespace() {
                if b != b'#' && b != b'!' {
                    self.rules += 1;
                }
                self.line_state = 1;
            }
        }
        self.out.write_all(buf)?;
        self.written += buf.len();
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

/// Incremental `Transfer-Encoding: chunked` decoder.
#[derive(Default)]
struct ChunkedDecoder {
    line: Vec<u8>,
    remaining: u64,
    /// 0 = reading size line, 1 = data, 2 = CRLF after data, 3 = trailers, 4 = done
    state: u8,
}

impl ChunkedDecoder {
    fn feed(&mut self, mut data: &[u8], out: &mut dyn std::io::Write) -> Result<(), String> {
        while !data.is_empty() && self.state != 4 {
            match self.state {
                0 | 2 | 3 => {
                    let Some(nl) = data.iter().position(|&b| b == b'\n') else {
                        self.line.extend_from_slice(data);
                        if self.line.len() > 4096 {
                            return Err("bad chunked framing (line too long)".to_string());
                        }
                        return Ok(());
                    };
                    self.line.extend_from_slice(&data[..nl]);
                    data = &data[nl + 1..];
                    let line = std::mem::take(&mut self.line);
                    let line = String::from_utf8_lossy(&line);
                    let line = line.trim();
                    match self.state {
                        0 => {
                            let size_str = line.split(';').next().unwrap_or("").trim();
                            let size = u64::from_str_radix(size_str, 16)
                                .map_err(|_| format!("bad chunk size {:?}", size_str))?;
                            if size == 0 {
                                self.state = 3;
                            } else {
                                self.remaining = size;
                                self.state = 1;
                            }
                        }
                        2 => {
                            if !line.is_empty() {
                                return Err("bad chunked framing (missing CRLF)".to_string());
                            }
                            self.state = 0;
                        }
                        _ => {
                            if line.is_empty() {
                                self.state = 4;
                            }
                        }
                    }
                }
                1 => {
                    let n = (self.remaining.min(data.len() as u64)) as usize;
                    std::io::Write::write_all(out, &data[..n]).map_err(|e| e.to_string())?;
                    self.remaining -= n as u64;
                    data = &data[n..];
                    if self.remaining == 0 {
                        self.state = 2;
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }
    fn done(&self) -> bool {
        self.state == 4
    }
}

// ---------------------------------------------------------------------------------------------
// Conditional list downloads: the `ETag` / `Last-Modified` of each cached list are kept in a
// small sidecar (`<cache file>.http.json`) and sent back as `If-None-Match` /
// `If-Modified-Since`, so an unchanged list costs one short request instead of a download.

/// HTTP validators of a cached list, stored next to its cache file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ListValidators {
    /// The URL the validators belong to (a list whose URL changed downloads in full).
    #[serde(default)]
    url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_modified: Option<String>,
    /// Rule count of the cached file, reported again when the list is unchanged.
    #[serde(default)]
    rules: usize,
}

impl ListValidators {
    /// `If-None-Match` / `If-Modified-Since` lines (each ending in CRLF) for the request;
    /// empty when there is nothing safe to send.
    fn request_headers(&self) -> String {
        let mut h = String::new();
        if let Some(v) = self.etag.as_deref().filter(|v| safe_header_value(v)) {
            h.push_str("If-None-Match: ");
            h.push_str(v);
            h.push_str("\r\n");
        }
        if let Some(v) = self
            .last_modified
            .as_deref()
            .filter(|v| safe_header_value(v))
        {
            h.push_str("If-Modified-Since: ");
            h.push_str(v);
            h.push_str("\r\n");
        }
        h
    }
}

/// A response header value that can be stored and sent back verbatim: printable ASCII only
/// (no CR / LF, so nothing can be injected into the next request), at most 512 bytes.
fn safe_header_value(v: &str) -> bool {
    !v.is_empty() && v.len() <= 512 && v.bytes().all(|b| b == b'\t' || (0x20..0x7f).contains(&b))
}

fn validators_path(cache: &std::path::Path) -> PathBuf {
    let mut os = cache.as_os_str().to_os_string();
    os.push(".http.json");
    PathBuf::from(os)
}

/// Validators to send for `url`, only when its cache file exists and is not empty (a 304 must
/// always have a cached copy to fall back on) and they were stored for this same URL.
fn read_validators(cache: &std::path::Path, url: &str) -> Option<ListValidators> {
    let meta = std::fs::metadata(cache).ok()?;
    if !meta.is_file() || meta.len() == 0 {
        return None;
    }
    let data = std::fs::read(validators_path(cache)).ok()?;
    if data.len() > 8 * 1024 {
        return None;
    }
    let v: ListValidators = serde_json::from_slice(&data).ok()?;
    if v.url != url || v.request_headers().is_empty() {
        return None;
    }
    Some(v)
}

/// Store (or, without any validator, remove) the sidecar of a freshly written cache file.
fn write_validators(cache: &std::path::Path, v: &ListValidators) {
    let side = validators_path(cache);
    if v.etag.is_none() && v.last_modified.is_none() {
        let _ = std::fs::remove_file(&side);
        return;
    }
    match serde_json::to_vec(v) {
        Ok(data) => {
            if write_file_atomic(&side, &data).is_err() {
                let _ = std::fs::remove_file(&side);
            }
        }
        Err(_) => {
            let _ = std::fs::remove_file(&side);
        }
    }
}

/// Result of a (possibly conditional) list download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListFetch {
    /// A new copy was written; its rule count.
    Updated { rules: usize },
    /// HTTP 304: the cached copy is current and was left untouched.
    NotModified,
}

/// What `fetch_list_to_tmp` got: a list body in the temp file, or "not modified".
#[derive(Debug, Clone, PartialEq, Eq)]
enum TmpFetch {
    Body {
        rules: usize,
        etag: Option<String>,
        last_modified: Option<String>,
    },
    NotModified,
}

/// Download a filter list straight to `path` (temp file + fsync + rename) and return its rule
/// count. Same checks as `fetch_url` + `validate_list_body`: size cap, truncation, https -> http
/// redirect refused, HTML page / 0 rules rejected. The old file stays untouched on any error.
#[cfg(test)]
pub(crate) async fn fetch_list_to_file(
    url: &str,
    path: &std::path::Path,
    max_redirects: usize,
) -> Result<usize, String> {
    match fetch_list_to_file_cond(url, path, max_redirects, None).await? {
        ListFetch::Updated { rules } => Ok(rules),
        ListFetch::NotModified => Err("unexpected HTTP 304".to_string()),
    }
}

/// `fetch_list_to_file` with the cached copy's validators: the request is conditional when
/// `cond` has any, and a 304 answer leaves `path` untouched (`ListFetch::NotModified`). After
/// a full download the new validators (or none) are stored next to `path`.
async fn fetch_list_to_file_cond(
    url: &str,
    path: &std::path::Path,
    max_redirects: usize,
    cond: Option<&ListValidators>,
) -> Result<ListFetch, String> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(
        ".dl.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let tmp = PathBuf::from(os);
    let res = fetch_list_to_tmp(url, &tmp, max_redirects, MAX_LIST_BYTES, cond).await;
    match res {
        Ok(TmpFetch::NotModified) => {
            let _ = std::fs::remove_file(&tmp);
            Ok(ListFetch::NotModified)
        }
        Ok(TmpFetch::Body {
            rules,
            etag,
            last_modified,
        }) => {
            let p = path.to_path_buf();
            let t = tmp.clone();
            let validators = ListValidators {
                url: url.to_string(),
                etag,
                last_modified,
                rules,
            };
            let mv = tokio::task::spawn_blocking(move || {
                std::fs::rename(&t, &p)?;
                crate::config::fsync_parent_dir(&p);
                write_validators(&p, &validators);
                Ok::<(), std::io::Error>(())
            })
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r.map_err(|e| format!("write error: {}", e)));
            if let Err(e) = mv {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
            Ok(ListFetch::Updated { rules })
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

enum BodySink {
    Plain(ListSink<std::io::BufWriter<std::fs::File>>),
    Gzip(Box<flate2::write::GzDecoder<ListSink<std::io::BufWriter<std::fs::File>>>>),
}

impl std::io::Write for BodySink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            BodySink::Plain(s) => s.write(buf),
            BodySink::Gzip(g) => g.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            BodySink::Plain(s) => s.flush(),
            BodySink::Gzip(g) => g.flush(),
        }
    }
}

async fn fetch_list_to_tmp(
    url: &str,
    tmp: &std::path::Path,
    max_redirects: usize,
    max_bytes: usize,
    cond: Option<&ListValidators>,
) -> Result<TmpFetch, String> {
    let cond_headers = cond.map(|c| c.request_headers()).unwrap_or_default();
    let mut current = url.to_string();
    for _ in 0..=max_redirects {
        let (is_https, host, port, path) = parse_http_url(&current)?;
        let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) {
            host.clone()
        } else {
            format!("{}:{}", host, port)
        };
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: ihateadsd/0.1\r\nAccept-Encoding: gzip\r\n{}Connection: close\r\n\r\n",
            path, host_hdr, cond_headers
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut stream: Box<dyn tokio::io::AsyncRead + Unpin + Send> =
            tokio::time::timeout_at(deadline, async {
                let tcp = connect_prefer_ipv4(&host, port).await?;
                if is_https {
                    let connector = crate::gm_xhr::tls_connector();
                    let server_name = ServerName::try_from(host.clone())
                        .map_err(|_| format!("invalid TLS host: {}", host))?;
                    let mut s = connector
                        .connect(server_name, tcp)
                        .await
                        .map_err(|e| format!("tls handshake {}: {}", host, e))?;
                    s.write_all(req.as_bytes())
                        .await
                        .map_err(|e| format!("tls write: {}", e))?;
                    Ok::<Box<dyn tokio::io::AsyncRead + Unpin + Send>, String>(Box::new(s))
                } else {
                    let mut s = tcp;
                    s.write_all(req.as_bytes())
                        .await
                        .map_err(|e| format!("tcp write: {}", e))?;
                    Ok::<Box<dyn tokio::io::AsyncRead + Unpin + Send>, String>(Box::new(s))
                }
            })
            .await
            .map_err(|_| format!("timeout fetching {}", current))??;

        // Headers (cap 64 KiB).
        let mut buf = vec![0u8; 64 * 1024];
        let mut have = 0usize;
        let header_end = loop {
            if let Some(h) = find_header_end(&buf[..have]) {
                break h;
            }
            if have == buf.len() {
                return Err("HTTP headers too large".to_string());
            }
            let n = tokio::time::timeout_at(deadline, stream.read(&mut buf[have..]))
                .await
                .map_err(|_| format!("timeout fetching {}", current))?
                .map_err(|e| format!("read: {}", e))?;
            if n == 0 {
                return Err("malformed HTTP response (missing header separator)".to_string());
            }
            have += n;
        };
        let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_str.lines();
        let status_code: u16 = lines
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut location = None;
        let mut is_chunked = false;
        let mut is_gzip = false;
        let mut content_length: Option<u64> = None;
        let mut etag: Option<String> = None;
        let mut last_modified: Option<String> = None;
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
                    content_length = v.parse::<u64>().ok();
                } else if k == "etag" && safe_header_value(v) {
                    etag = Some(v.to_string());
                } else if k == "last-modified" && safe_header_value(v) {
                    last_modified = Some(v.to_string());
                }
            }
        }
        if status_code == 304 {
            // Only meaningful as the answer to our own conditional request.
            if cond_headers.is_empty() {
                return Err(format!(
                    "HTTP 304 for {} without a conditional request",
                    current
                ));
            }
            return Ok(TmpFetch::NotModified);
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
        if content_length.is_some_and(|cl| cl > max_bytes as u64) {
            return Err(format!("response larger than {} bytes", max_bytes));
        }

        let file = std::fs::File::create(tmp).map_err(|e| format!("write error: {}", e))?;
        let sink = ListSink::new(
            std::io::BufWriter::with_capacity(64 * 1024, file),
            max_bytes,
        );
        let mut body: BodySink = if is_gzip {
            BodySink::Gzip(Box::new(flate2::write::GzDecoder::new(sink)))
        } else {
            BodySink::Plain(sink)
        };
        let mut chunked = if is_chunked {
            Some(ChunkedDecoder::default())
        } else {
            None
        };
        let mut raw_seen: u64 = 0;
        let raw_cap = max_bytes as u64 + 256 * 1024;
        let feed = |data: &[u8],
                    body: &mut BodySink,
                    chunked: &mut Option<ChunkedDecoder>,
                    raw_seen: &mut u64|
         -> Result<(), String> {
            *raw_seen += data.len() as u64;
            let raw_seen = *raw_seen;
            if raw_seen > raw_cap {
                return Err(format!("response larger than {} bytes", max_bytes));
            }
            let data = match content_length {
                Some(cl) if !is_chunked => {
                    let before = raw_seen - data.len() as u64;
                    let keep = cl.saturating_sub(before).min(data.len() as u64) as usize;
                    &data[..keep]
                }
                _ => data,
            };
            match chunked {
                Some(c) => c.feed(data, body),
                None => std::io::Write::write_all(body, data).map_err(|e| e.to_string()),
            }
            .map_err(|e| {
                if e.contains("larger than") {
                    e
                } else {
                    format!("download error: {}", e)
                }
            })
        };
        let first = buf[header_end + 4..have].to_vec();
        let mut last_byte = first.last().copied();
        feed(&first, &mut body, &mut chunked, &mut raw_seen)?;
        // Body: an idle timeout instead of the 60 s total, so a large list still finishes on a
        // slow link (throttled data, weak 3G) as long as bytes keep coming; hard cap 15 min.
        let body_cap = tokio::time::Instant::now() + LIST_BODY_MAX;
        loop {
            if chunked.as_ref().is_some_and(|c| c.done()) {
                break;
            }
            if let Some(cl) = content_length {
                if !is_chunked && raw_seen >= cl {
                    break;
                }
            }
            let until = (tokio::time::Instant::now() + LIST_BODY_IDLE).min(body_cap);
            let n = tokio::time::timeout_at(until, stream.read(&mut buf))
                .await
                .map_err(|_| format!("timeout fetching {}", current))?
                .map_err(|e| format!("read: {}", e))?;
            if n == 0 {
                break;
            }
            last_byte = Some(buf[n - 1]);
            feed(&buf[..n], &mut body, &mut chunked, &mut raw_seen)?;
        }
        drop(stream);
        // Plain HTTP with no length and no chunking: the end of the body is only the close of
        // the connection, which also happens when it is cut. A list cut mid-line is refused
        // (the cached copy stays); gzip bodies are checked by the decoder.
        if content_length.is_none()
            && !is_chunked
            && current.starts_with("http://")
            && matches!(body, BodySink::Plain(_))
            && last_byte.is_some_and(|b| b != b'\n')
        {
            return Err("truncated download (connection closed mid-line)".to_string());
        }
        if chunked.as_ref().is_some_and(|c| !c.done()) {
            return Err("truncated chunked download (missing final chunk)".to_string());
        }
        if let Some(cl) = content_length {
            if !is_chunked && raw_seen < cl {
                return Err(format!(
                    "truncated download: got {} of {} bytes",
                    raw_seen, cl
                ));
            }
        }
        // Finish the decoder, flush and fsync the temp file.
        let sink = match body {
            BodySink::Plain(s) => s,
            BodySink::Gzip(g) => g
                .finish()
                .map_err(|e| format!("gzip decode error: {}", e))?,
        };
        let (rules, head) = (sink.rules, sink.head.clone());
        let file = sink
            .into_inner()
            .into_inner()
            .map_err(|e| format!("write error: {}", e))?;
        file.sync_all().map_err(|e| format!("write error: {}", e))?;
        drop(file);
        let head = String::from_utf8_lossy(&head)
            .trim_start()
            .to_ascii_lowercase();
        if head.starts_with("<!doctype html") || head.starts_with("<html") {
            return Err("server returned an HTML page, not a filter list".to_string());
        }
        if rules == 0 {
            return Err("list is empty upstream (0 rules); URL probably moved".to_string());
        }
        return Ok(TmpFetch::Body {
            rules,
            etag,
            last_modified,
        });
    }
    Err("too many redirects".to_string())
}

/// Resolve a `Location` header against the current request URL, keeping the port.
pub(crate) fn resolve_redirect(
    is_https: bool,
    host: &str,
    port: u16,
    path: &str,
    loc: &str,
) -> Result<String, String> {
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

pub(crate) fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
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
    if host.contains('@')
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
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
        let Some(rel_end) = data
            .get(i..)
            .and_then(|d| d.windows(2).position(|w| w == b"\r\n"))
        else {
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

/// Test-only entry points into this module's private parsers for `crate::fuzz_smoke_tests`.
#[cfg(test)]
pub(crate) mod fuzz_hooks {
    use super::*;

    /// An engine loaded the way `load_from_disk` loads it, from in-memory list text plus custom
    /// block / allow rules (no files).
    pub(crate) fn engine_from_rules(
        list: &str,
        cosmetic_only: bool,
        custom_block: &[String],
        custom_allow: &[String],
    ) -> Arc<FilterEngine> {
        let mut next = FilterState::default();
        collect_badfilters(list, &mut next.badfilters);
        collect_badfilters(&custom_block.join("\n"), &mut next.badfilters);
        parse_filter_content(list, &mut next, false, cosmetic_only);
        for rule in custom_block {
            parse_rule_line(rule, &mut next, true, false, false);
        }
        for rule in custom_allow {
            parse_rule_line(rule, &mut next, true, true, false);
        }
        next.badfilters = Badfilters::default();
        next.url_rules.finalize();
        next.url_allow_rules.finalize();
        next.third_party_url_rules.finalize();
        next.generic.finalize();
        next.blocked_domains.finalize();
        next.allowed_domains.finalize();
        next.important_blocked_domains.finalize();
        next.subdomain_blocked.finalize();
        next.third_party_blocked_domains.finalize();
        next.third_party_allowed_domains.finalize();
        next.blocked_domains
            .prune_covered_subdomains(&next.allowed_domains, &next.custom_allowed_domains);
        let engine = FilterEngine::new();
        if let Ok(mut guard) = engine.state.write() {
            *guard = next;
        }
        engine
    }

    pub(crate) fn is_safe_css_selector(sel: &str) -> bool {
        super::is_safe_css_selector(sel)
    }

    pub(crate) fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
        super::decode_chunked(data)
    }

    /// Feeds `data` to the streaming chunked decoder in pieces split at `cuts`.
    pub(crate) fn chunked_decoder(data: &[u8], cuts: &[usize]) -> Result<(Vec<u8>, bool), String> {
        let mut dec = ChunkedDecoder::default();
        let mut out: Vec<u8> = Vec::new();
        let mut start = 0usize;
        for &c in cuts.iter().chain(std::iter::once(&data.len())) {
            let end = c.clamp(start, data.len());
            dec.feed(&data[start..end], &mut out)?;
            start = end;
        }
        Ok((out, dec.done()))
    }

    pub(crate) fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), String> {
        super::parse_http_url(url)
    }

    pub(crate) fn resolve_redirect(
        is_https: bool,
        host: &str,
        port: u16,
        path: &str,
        loc: &str,
    ) -> Result<String, String> {
        super::resolve_redirect(is_https, host, port, path, loc)
    }

    pub(crate) fn parse_udp_a_answers(resp: &[u8]) -> Vec<std::net::Ipv4Addr> {
        super::parse_udp_a_answers(resp)
    }

    pub(crate) fn validate_list_body(body: &str) -> bool {
        super::validate_list_body(body.to_string()).is_ok()
    }
}

#[cfg(test)]
/// Scam warning page (v1.0.150): the security marks come only from security lists and
/// only ever apply to domains the main lists already block.
pub(crate) fn scam_test_engine(page_on: bool) -> (Arc<FilterEngine>, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "iha-scam-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = crate::config::Config::default();
    for l in cfg.filter_lists.iter_mut() {
        l.enabled = false;
    }
    let mk = |name: &str, url: &str| crate::config::FilterList {
        name: name.to_string(),
        url: url.to_string(),
        enabled: true,
        category: "dns".to_string(),
        last_updated: 1,
        rule_count: 0,
    };
    // Main DNS list: ads + two scam hosts (one via its parent) + an allowed scam host.
    std::fs::write(
        list_cache_path(&dir, "Main"),
        "||ads.example^\n||scam-a.example^\n||evil-parent.example^\n||allowed-scam.example^\n@@||allowed-scam.example^\n",
    )
    .unwrap();
    // Security list (web-only uBO badware file): scam hosts, one that the main list does
    // NOT block, rules that are not domain-wide.
    std::fs::write(
        list_cache_path(&dir, "uBO Badware Risks"),
        "! security\n||scam-a.example^$doc\n||evil-parent.example^\n||only-in-security.example^\n||allowed-scam.example^\n||ads.example/path^\n||ads.example^$doc,domain=x.com\n",
    )
    .unwrap();
    cfg.filter_lists = vec![
        mk("Main", "https://lists.example/main.txt"),
        crate::config::FilterList {
            category: "web".to_string(),
            ..mk(
                "uBO Badware Risks",
                "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt",
            )
        },
    ];
    cfg.scam_warning_page = page_on;
    let e = FilterEngine::new();
    e.load_dns_from_dir(&cfg, &dir);
    (e, dir)
}

#[cfg(test)]
mod tests {
    #[test]
    fn custom_rule_lines_are_checked_against_both_engines() {
        use super::custom_rule_recognised as ok;
        for line in [
            "ads.example",
            "||track.example^",
            "0.0.0.0 tracker.example",
            "news.site##.banner",
            "##.ad-box",
            "example.com##+js(set-constant, foo, true)",
            "/banner/*$image",
            "! a comment",
            "",
        ] {
            assert!(ok(line, false), "block line should be recognised: {line:?}");
        }
        for line in [
            "good.example",
            "@@||cdn.example^",
            "news.site##.banner",
            "news.site#@#.ad",
        ] {
            assert!(ok(line, true), "allow line should be recognised: {line:?}");
        }
        for line in ["##", "example.com##", "||^$"] {
            assert!(!ok(line, false), "block line should be rejected: {line:?}");
        }
        assert!(
            !ok("##.banner", true),
            "a generic hide rule is not an allow rule"
        );
    }

    #[test]
    fn validate_list_body_rejects_empty_and_html() {
        assert!(super::validate_list_body("! Brave desktop filters\n".to_string()).is_err());
        assert!(super::validate_list_body(
            "  <!DOCTYPE html><html><body>404</body></html>".to_string()
        )
        .is_err());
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
        assert!(engine
            .cosmetic_css("example.com")
            .unwrap()
            .contains(".promo-banner"));
    }

    #[test]
    fn test_custom_block_cosmetic_rule_applies_to_domain() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.custom_block = vec!["example.com##.promo-modal".to_string()];
        let engine = FilterEngine::new();
        engine.load_from_disk(&cfg);
        let css = engine
            .cosmetic_css("example.com")
            .expect("cosmetic CSS expected");
        assert!(css.contains(".promo-modal"), "got css: {}", css);
        assert!(!engine
            .cosmetic_css("other.com")
            .unwrap_or_default()
            .contains(".promo-modal"));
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

        let url_dec = engine.check_url(
            "tracker.example.com",
            "https://tracker.example.com/pixel.js",
        );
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
    fn start_loads_dns_first_then_web() {
        let e = FilterEngine::new();
        let cfg = Config::default();
        e.load_dns_at_start(&cfg);
        assert!(e.web_pending.load(AtomicOrdering::SeqCst));
        let shared: SharedConfig = Arc::new(crate::config::ConfigLock::new(cfg));
        e.load_web_from_shared(&shared);
        assert!(!e.web_pending.load(AtomicOrdering::SeqCst));
        // A second call (or one after a full reload) does nothing.
        e.load_web_from_shared(&shared);
    }

    #[test]
    fn domain_set_table_agrees_with_sorted_search() {
        let mut set = DomainSet::default();
        let names: Vec<String> = (0..5000)
            .map(|i| format!("h{}.d{}.example{}.com", i, i % 37, i % 5))
            .collect();
        for n in &names {
            set.insert(n);
        }
        set.insert("a.b");
        set.finalize();
        assert!(!set.table.is_empty());
        for (i, &span) in set.spans.iter().enumerate() {
            assert_eq!(set.index_of(set.slice(span)), Some(i));
        }
        for n in &names {
            assert!(set.contains(n));
            // Near misses never match (hit is confirmed against the stored name).
            assert!(!set.contains(&format!("{}x", n)));
            assert!(!set.contains(&n[1..]));
        }
        assert!(!set.contains("") && !set.contains("b") && set.contains("a.b"));
        // Pruning rebuilds the table for the entries that are left.
        set.insert("example0.com");
        set.finalize();
        set.prune_covered_subdomains(&DomainSet::default(), &DomainNameSet::default());
        assert!(set.contains("example0.com") && !set.contains("h0.d0.example0.com"));
        assert!(set.contains("h1.d1.example1.com"));
        for (i, &span) in set.spans.iter().enumerate() {
            assert_eq!(set.index_of(set.slice(span)), Some(i));
        }
        assert!(is_essential_service_domain("fcm.googleapis.com"));
        assert!(is_essential_service_domain("x.y.fcm.googleapis.com"));
        assert!(!is_essential_service_domain("xfcm.googleapis.com"));
        assert!(!is_essential_service_domain("googleapis.com"));
        assert!(!is_essential_service_domain("beacons.gvt2.com"));
        assert_eq!(query_domain(" Ads.Example.COM. "), "ads.example.com");
        assert!(matches!(
            query_domain("a.com"),
            std::borrow::Cow::Borrowed("a.com")
        ));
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
        state
            .custom_allowed_domains
            .insert("mybank.example".to_string());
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
    fn test_negated_cosmetic_exception_does_not_exempt_domain() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        let sample = "\
##.ad-banner
~example.com#@#.ad-banner
";
        parse_filter_content(sample, &mut state, false, false);
        *engine.state.write().unwrap() = state;

        let css = engine.cosmetic_css("example.com").unwrap();
        assert!(
            css.contains(".ad-banner"),
            "~example.com#@#.ad-banner must not exempt example.com"
        );
    }

    #[test]
    fn test_third_party_https_cmp_blocking_and_style_rules() {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        let sample = "\
||usercentrics.eu^$third-party
||consent.cookiebot.com^$script,third-party
||cdn.cookielaw.org/scripttemplates/$third-party
@@||usercentrics.eu^$script,subdocument,xmlhttprequest,domain=zalando.de|zalando.*
nyteknik.se#$#body { overflow: auto !important; }
nyteknik.se##html:style(overflow: visible !important)
";
        parse_filter_content(sample, &mut state, false, true);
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
    async fn streamed_list_download_matches_in_memory_rules() {
        let l = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = l.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{}/list.txt", port);
        let dir = std::env::temp_dir().join(format!("iha_stream_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("l.txt");
        // redirect + chunked + gzip, chunk boundaries mid-line
        let body = b"! title\n# c\n||a.example^\n  \n||b.example^\n0.0.0.0 c.example\n";
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, body).unwrap();
        let gz = gz.finish().unwrap();
        let mut chunked: Vec<u8> = Vec::new();
        for part in gz.chunks(7) {
            chunked.extend(format!("{:x}\r\n", part.len()).as_bytes());
            chunked.extend_from_slice(part);
            chunked.extend(b"\r\n");
        }
        chunked.extend(b"0\r\n\r\n");
        let mut resp =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
                .to_vec();
        resp.extend(chunked);
        let l1 = l.clone();
        let h = tokio::spawn(async move {
            serve_once(
                &l1,
                b"HTTP/1.1 301 Moved\r\nLocation: /l2\r\nContent-Length: 0\r\n\r\n".to_vec(),
            )
            .await;
            serve_once(&l1, resp).await;
        });
        let n = fetch_list_to_file(&url, &path, 5).await.unwrap();
        h.await.unwrap();
        assert_eq!(n, 3);
        assert_eq!(
            n,
            count_non_comment_lines(std::str::from_utf8(body).unwrap())
        );
        assert_eq!(std::fs::read(&path).unwrap(), body.to_vec());
        // Truncated body / HTML / empty list: error and the old file is kept untouched.
        for bad in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n||x.example^\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\n<!DOCTYPE html><p>hi\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\n! a\n#\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nd\r\n||y.example^\n\r\n"
                .to_vec(),
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            // No length, no chunking, connection closed mid-line.
            b"HTTP/1.1 200 OK\r\n\r\n||x.example^\n||y.exa".to_vec(),
        ] {
            let l2 = l.clone();
            let h = tokio::spawn(async move {
                serve_once(&l2, bad).await;
            });
            assert!(fetch_list_to_file(&url, &path, 5).await.is_err());
            h.await.unwrap();
            assert_eq!(
                std::fs::read(&path).unwrap(),
                body.to_vec(),
                "old list must survive a failed update"
            );
        }
        // No length but a complete last line: accepted.
        let l3 = l.clone();
        let h = tokio::spawn(async move {
            serve_once(
                &l3,
                b"HTTP/1.1 200 OK\r\n\r\n||x.example^\n||y.example^\n".to_vec(),
            )
            .await;
        });
        assert_eq!(fetch_list_to_file(&url, &path, 5).await.unwrap(), 2);
        h.await.unwrap();
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        assert_eq!(leftovers, 1, "temp files left behind");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_url_rejects_truncation_and_keeps_redirect_port() {
        let l = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = l.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{}/list.txt", port);
        // Relative redirect keeps the port (#10).
        let l1 = l.clone();
        let h = tokio::spawn(async move {
            serve_once(
                &l1,
                b"HTTP/1.1 302 Found\r\nLocation: /list2.txt\r\nContent-Length: 0\r\n\r\n".to_vec(),
            )
            .await;
            serve_once(
                &l1,
                b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n||a.example^\n".to_vec(),
            )
            .await;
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
            serve_once(
                &l3,
                b"HTTP/1.1 200 OK\r\nContent-Length: 500000\r\n\r\n||a.example^\n||b.exa".to_vec(),
            )
            .await;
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
            resp.extend(std::iter::repeat_n(b'a', 4096));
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
        assert_eq!(
            sanitize_filename("AdGuard DNS Filter"),
            "adguard_dns_filter.txt"
        );
        assert_eq!(sanitize_filename("EasyList"), "easylist.txt");
        // Punctuation / non-ASCII variants no longer collide (#15).
        assert_ne!(
            sanitize_filename("Ad-List (v2)"),
            sanitize_filename("Ad-List v2")
        );
        assert_ne!(
            sanitize_filename("Список рекламы"),
            sanitize_filename("中文广告")
        );
        assert!(sanitize_filename("中文广告").starts_with("list-"));
        assert_eq!(legacy_sanitize_filename("中文广告"), "list.txt");
        // Every preset still gets a unique file.
        let names: HashSet<String> = crate::config::Config::default()
            .filter_lists
            .iter()
            .map(|l| sanitize_filename(&l.name))
            .collect();
        assert_eq!(
            names.len(),
            crate::config::Config::default().filter_lists.len()
        );
    }

    #[test]
    fn schedule_status_reports_settings_and_next_update() {
        let engine = FilterEngine::new();
        let mut cfg = crate::config::Config {
            list_update_interval_hours: 6,
            list_update_time: "04:00".into(),
            list_update_wifi_only: true,
            ..Default::default()
        };
        for l in &mut cfg.filter_lists {
            l.enabled = false;
        }
        let v = engine.schedule_status(&cfg, 1_800_000_000);
        assert_eq!(v["interval_hours"], 6);
        assert_eq!(v["time"], "04:00");
        assert_eq!(v["wifi_only"], true);
        assert_eq!(v["next_reason"], "no_lists");
        assert!(v["next_update"].is_null());
        // An enabled list that was never downloaded is fetched at once, even when off.
        cfg.filter_lists[0].enabled = true;
        cfg.list_update_interval_hours = 0;
        let v = engine.schedule_status(&cfg, 1_800_000_000);
        assert_eq!(v["next_reason"], "missing");
        assert_eq!(v["next_update"], 1_800_000_000u64);
    }

    fn lur(name: &str, ok: bool, err: Option<&str>) -> ListUpdateResult {
        ListUpdateResult {
            name: name.into(),
            url: format!("https://example.invalid/{}", name),
            ok,
            rule_count: if ok { 10 } else { 0 },
            error: err.map(|e| e.to_string()),
            unchanged: false,
        }
    }

    #[test]
    fn run_record_counts_ok_and_failed_lists() {
        let sum = UpdateSummary {
            lists: vec![
                lur("A", true, None),
                lur("B", false, Some("HTTP 404")),
                lur("C", true, None),
            ],
            stats: FilterStats::default(),
            userscripts: Vec::new(),
        };
        let r = RunRecord::from_result(UpdateTrigger::Auto, 100, 130, &Ok(sum));
        assert_eq!((r.trigger, r.started, r.finished), ("auto", 100, 130));
        assert_eq!((r.total, r.ok, r.failed), (3, 2, 1));
        assert_eq!(
            r.failed_lists,
            vec![FailedList {
                name: "B".into(),
                error: "HTTP 404".into()
            }]
        );
        assert!(r.error.is_none());
        let r = RunRecord::from_result(UpdateTrigger::Manual, 1, 2, &Err("disk full".into()));
        assert_eq!((r.trigger, r.total, r.ok, r.failed), ("manual", 0, 0, 0));
        assert_eq!(r.error.as_deref(), Some("disk full"));
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["error"], "disk full");
        // Long errors and long failure lists are bounded.
        let many: Vec<ListUpdateResult> = (0..30)
            .map(|i| lur(&format!("L{}", i), false, Some(&"x".repeat(500))))
            .collect();
        let sum = UpdateSummary {
            lists: many,
            stats: FilterStats::default(),
            userscripts: Vec::new(),
        };
        let r = RunRecord::from_result(UpdateTrigger::Missing, 0, 0, &Ok(sum));
        assert_eq!(
            (r.trigger, r.failed, r.failed_lists.len()),
            ("missing", 30, MAX_FAILED_REPORTED)
        );
        assert!(r.failed_lists[0].error.chars().count() <= 161);
        assert_eq!(UpdateTrigger::Manual.as_str(), "manual");
    }

    #[test]
    fn schedule_status_reports_progress_and_last_result() {
        use std::sync::atomic::Ordering;
        let engine = FilterEngine::new();
        let cfg = crate::config::Config::default();
        let v = engine.schedule_status(&cfg, 1_800_000_000);
        assert_eq!(v["running"], false);
        assert!(v["last_result"].is_null());
        assert!(v["running_trigger"].is_null());
        assert_eq!(v["run_started"], 0);
        // While a run is going, done / total and who started it are reported.
        engine
            .progress
            .started
            .store(1_799_999_990, Ordering::SeqCst);
        engine.progress.total.store(17, Ordering::SeqCst);
        engine.progress.done.store(5, Ordering::SeqCst);
        *engine.progress.trigger.lock().unwrap() = Some(UpdateTrigger::Manual);
        engine.progress.running.store(true, Ordering::SeqCst);
        let v = engine.schedule_status(&cfg, 1_800_000_000);
        assert_eq!(v["running"], true);
        assert_eq!(v["running_trigger"], "manual");
        assert_eq!(
            (v["progress_done"].as_u64(), v["progress_total"].as_u64()),
            (Some(5), Some(17))
        );
        assert_eq!(v["run_started"], 1_799_999_990u64);
        {
            let _g = RunningGuard(&engine.progress);
        }
        assert!(!engine.progress().0, "guard clears running on drop");
        *engine.last_result.lock().unwrap() = Some(RunRecord {
            trigger: "auto",
            started: 10,
            finished: 20,
            total: 2,
            ok: 1,
            updated: 1,
            unchanged: 0,
            failed: 1,
            failed_lists: vec![FailedList {
                name: "B".into(),
                error: "timeout".into(),
            }],
            error: None,
        });
        let v = engine.schedule_status(&cfg, 1_800_000_000);
        assert_eq!(v["running"], false);
        assert_eq!(v["last_result"]["trigger"], "auto");
        assert_eq!(v["last_result"]["failed_lists"][0]["name"], "B");
        assert_eq!(v["last_result"]["ok"], 1);
    }

    fn engine_from(sample: &str) -> Arc<FilterEngine> {
        let engine = FilterEngine::new();
        let mut state = FilterState::default();
        collect_badfilters(sample, &mut state.badfilters);
        parse_filter_content(sample, &mut state, false, false);
        state.badfilters = Badfilters::default();
        state.url_rules.finalize();
        state.generic.finalize();
        state.blocked_domains.finalize();
        state.allowed_domains.finalize();
        state.important_blocked_domains.finalize();
        state.subdomain_blocked.finalize();
        state.third_party_blocked_domains.finalize();
        state.third_party_allowed_domains.finalize();
        *engine.state.write().unwrap() = state;
        engine
    }

    fn engine_from_config(custom_block: &[&str], custom_allow: &[&str]) -> Arc<FilterEngine> {
        let mut cfg = crate::config::Config::default();
        cfg.filter_lists.clear();
        cfg.custom_block = custom_block.iter().map(|s| s.to_string()).collect();
        cfg.custom_allow = custom_allow.iter().map(|s| s.to_string()).collect();
        let e = FilterEngine::new();
        e.load_from_disk(&cfg);
        e
    }

    #[test]
    fn generic_cosmetics_are_matched_by_page_tokens() {
        // Review #2: >240 cookie-list ID selectors used to crowd out every generic ad rule.
        let mut sample = String::new();
        for i in 0..2000 {
            sample.push_str(&format!("###-cookie-consent-{}\n", i));
        }
        sample.push_str("##.ad-banner\n##.adsbygoogle\n###AC_ad\n##.ad-space:not(.textads)\n##[id^=\"div-gpt-ad\"]\n");
        let e = engine_from(&sample);
        let host = e.cosmetic_css_cached("news.example").map(|c| c.to_string());
        // Token-less selectors are always on; token selectors are not in the host part.
        assert!(host.as_deref().unwrap().contains("[id^=\"div-gpt-ad\"]"));
        assert!(!host.as_deref().unwrap().contains(".adsbygoogle"));
        let html = br#"<html><head></head><body><ins class="adsbygoogle  x"></ins><div id=AC_ad></div><div class='ad-space'></div><p data-id="ad-banner">t</p></body></html>"#;
        let css = e
            .page_cosmetic_css("news.example", host.as_deref(), html)
            .unwrap();
        assert!(css.contains(".adsbygoogle"));
        assert!(css.contains("#AC_ad"));
        assert!(css.contains(".ad-space:not(.textads)"));
        assert!(
            !css.contains(".ad-banner"),
            "data-id is not an id attribute"
        );
        assert!(!css.contains("-cookie-consent-1"));
        // Still one hide rule first (the anti-adblock bait filter reads the first rule).
        assert_eq!(css.matches("{ display: none !important; }").count(), 1);
        assert!(css.starts_with("#onetrust-consent-sdk"));
        // An exception on the site removes the generic selector.
        let e2 = engine_from(&format!("{}news.example#@#.adsbygoogle\n", sample));
        let css2 = e2
            .page_cosmetic_css(
                "news.example",
                e2.cosmetic_css("news.example").as_deref(),
                html,
            )
            .unwrap();
        assert!(!css2.contains(".adsbygoogle"));
    }

    #[test]
    fn invalid_selectors_are_rejected() {
        // Review #3: one invalid selector drops the whole hide rule in a browser.
        for bad in [
            "html.show-intro-popup:remove-class(show-intro-popup)",
            "body:remove-attr(style)",
            ".sponsor:contains(Ad)",
            "div[class^=\"ad\"]:matches-css-before(content: /Ad/)",
            ".x:-abp-contains(Ad)",
            ".foo/*",
            "################################################",
            "### Version Information #",
            "^script:has-text(ad)",
            ".a:if(.b)",
            ".a:nth-ancestor(2)",
            "div:has(> .ad)",
            ".a[b=\"c\"",
            "#123",
            ".a(",
        ] {
            assert!(!is_safe_css_selector(bad), "should reject {}", bad);
        }
        for good in [
            ".ad-banner",
            "#AC_ad",
            ".ad-space:not(.textads)",
            "div[id^=\"div-gpt-ad\"] > iframe",
            "a[href*='doubleclick.net']",
            "ul > li:nth-child(2n+1) + li ~ .x",
            ".a, .b",
            "[data-ad]",
            "amp-ad",
            "div.ad:is(.x, .y)::before",
        ] {
            assert!(is_safe_css_selector(good), "should accept {}", good);
        }
        let e = engine_from("example.com##.sponsor:contains(Ad)\nexample.com##.promo\n#####\n");
        let css = e.cosmetic_css("example.com").unwrap();
        assert!(css.contains(".promo"));
        assert!(!css.contains("contains("));
        assert!(!css.contains("###"));
    }

    #[test]
    fn badfilter_cancels_rules_across_lists() {
        let e = engine_from("||ads.example.com^\n||ads.example.com^$badfilter\n||keep.example^\n");
        assert!(!e.is_domain_blocked("ads.example.com"));
        assert!(e.is_domain_blocked("keep.example"));
        let e = engine_from(
            "||t.example^$third-party,script\n||t.example^$script,third-party,badfilter\n",
        );
        assert!(
            !e.check_https_url("t.example", "https://t.example/a.js", Some("x.org"), true)
                .blocked
        );
    }

    #[test]
    fn essential_hosts_still_get_host_anchored_url_rules() {
        // Review #5.
        let e = engine_from("||raw.githubusercontent.com/om5678774/kt4567/main/landing2.txt\n||tinyurl.com/setup-full-version\n/generic-path/\n");
        assert!(
            e.check_url(
                "raw.githubusercontent.com",
                "https://raw.githubusercontent.com/om5678774/kt4567/main/landing2.txt"
            )
            .blocked
        );
        assert!(
            e.check_https_url(
                "tinyurl.com",
                "https://tinyurl.com/setup-full-version",
                Some("x.com"),
                true
            )
            .blocked
        );
        // Domain-wide and generic path rules still never break essential hosts.
        let d = e.check_url(
            "raw.githubusercontent.com",
            "https://raw.githubusercontent.com/x/generic-path/y",
        );
        assert!(!d.blocked);
        assert_eq!(d.reason, Some("essential_allow"));
    }

    #[test]
    fn custom_allow_never_blocks_and_scoped_custom_block_stays_scoped() {
        // Review #6.
        let e = engine_from_config(
            &[
                "||cdn.shared.com^$third-party,domain=badsite.com",
                "||ads.example/banner.js",
            ],
            &[
                "||cdn.example.com/player/ads.js",
                "/api/ads/",
                "example.com##.article-body",
                "@@||ads.example/banner.js",
            ],
        );
        assert!(
            !e.check_url("cdn.example.com", "https://cdn.example.com/player/ads.js")
                .blocked
        );
        assert!(
            !e.check_url("shop.example", "https://shop.example/api/ads/list")
                .blocked
        );
        assert!(!e
            .cosmetic_css("example.com")
            .unwrap_or_default()
            .contains(".article-body"));
        // Allow URL entry beats the custom URL block.
        assert!(
            !e.check_url("ads.example", "https://ads.example/banner.js")
                .blocked
        );
        // Scoped custom block is not a DNS block, but applies on the scoped site.
        assert!(!e.is_domain_blocked("cdn.shared.com"));
        assert!(
            e.check_https_url(
                "cdn.shared.com",
                "https://cdn.shared.com/x.js",
                Some("www.badsite.com"),
                true
            )
            .blocked
        );
        assert!(
            !e.check_https_url(
                "cdn.shared.com",
                "https://cdn.shared.com/x.js",
                Some("good.org"),
                true
            )
            .blocked
        );
        // Allow entries that are cosmetic exceptions with explicit #@# still work.
        let e2 = engine_from_config(&["example.org##.promo"], &["example.org#@#.promo"]);
        assert!(!e2
            .cosmetic_css("example.org")
            .unwrap_or_default()
            .contains(".promo"));
    }

    #[test]
    fn url_rules_follow_abp_semantics() {
        // Review #7.
        let e = engine_from("||example.com/ads/*.js\n||ads.example.com^*/banner/\n||trk.example/p\n|https://evil.example/x|\n/ad[0-9]+/\n/adserver/\n");
        assert!(e.is_url_blocked("example.com", "https://example.com/ads/x.js"));
        assert!(e.is_url_blocked(
            "www.example.com",
            "https://www.example.com/ads/deep/x.js?a=1"
        ));
        assert!(!e.is_url_blocked("example.com", "https://example.com/ads/x.css"));
        assert!(e.is_url_blocked("ads.example.com", "https://ads.example.com/a/banner/1"));
        assert!(e.is_url_blocked("trk.example", "https://trk.example/page"));
        assert!(!e.is_url_blocked("nottrk.example", "https://nottrk.example/page"));
        assert!(!e.is_url_blocked("news.site", "https://news.site/?ref=trk.example/profile"));
        assert!(e.is_url_blocked("evil.example", "https://evil.example/x"));
        assert!(!e.is_url_blocked("evil.example", "https://evil.example/xy"));
        assert!(e.is_url_blocked("clean.org", "https://clean.org/adserver/pixel.gif"));
        assert!(!e.is_url_blocked("clean.org", "https://clean.org/ad5/x"));
        // Separator semantics.
        assert!(glob_match(b"ads^", b"ads/x", true));
        assert!(glob_match(b"ads^", b"ads", true));
        assert!(!glob_match(b"ads^", b"adsx", true));
    }

    #[test]
    fn open_ended_host_url_rules_match_longer_hosts() {
        let mut u = UrlRuleSet::default();
        for r in [
            "||ads.livetv*.me^",
            "||open.adhost",
            "||cdn.example.com/x",
            "||v.newsportal*.ru^",
        ] {
            assert!(u.add(r, 0));
        }
        u.finalize();
        let m = |url: &str, host: &str| u.matches(url, host, 0, false);
        assert!(m("https://ads.livetv5.me/a", "ads.livetv5.me"));
        assert!(m("https://open.adhost.net/p", "open.adhost.net"));
        assert!(m("https://open.adhost/p", "open.adhost"));
        assert!(m("https://v.newsportal1.ru/", "v.newsportal1.ru"));
        assert!(!m("https://ads.livetv.org/a", "ads.livetv.org"));
        // A separator after the host still needs the whole host.
        assert!(!m(
            "https://cdn.example.com.evil.net/x",
            "cdn.example.com.evil.net"
        ));
        assert!(!m("https://cdn.example.co/x", "cdn.example.co"));
        // No host given: taken from the URL.
        assert!(m("https://cdn.example.com/x", ""));
        assert!(m("https://sub.cdn.example.com/x", ""));
        // Essential hosts still get the rules anchored on them.
        assert!(u.matches("https://open.adhost/p", "open.adhost", 0, true));
        assert_eq!(url_host("https://A.b.c./x"), "A.b.c");
        assert_eq!(host_label_token("ads.livetv"), Some("ads"));
        assert_eq!(host_label_token("v.newsportal"), None);
    }

    #[test]
    fn typed_third_party_rules_only_block_their_type() {
        // Review #8.
        let e = engine_from("||cdn.example.net^$third-party,image\n||s.example^$script,third-party,domain=news.site\n");
        assert!(
            !e.check_https_url(
                "cdn.example.net",
                "https://cdn.example.net/app.js",
                Some("news.site"),
                true
            )
            .blocked
        );
        assert!(
            e.check_https_url(
                "cdn.example.net",
                "https://cdn.example.net/a.png",
                Some("news.site"),
                true
            )
            .blocked
        );
        assert!(
            !e.check_https_url(
                "cdn.example.net",
                "https://cdn.example.net/api",
                Some("news.site"),
                true
            )
            .blocked
        );
        assert!(
            e.check_https_url(
                "s.example",
                "https://s.example/t.js",
                Some("www.news.site"),
                true
            )
            .blocked
        );
        assert!(
            !e.check_https_url(
                "s.example",
                "https://s.example/t.css",
                Some("www.news.site"),
                true
            )
            .blocked
        );
    }

    #[test]
    fn syntax_gaps_important_negated_generic_entity_wildcard() {
        // Review #15.
        let e = engine_from(
            "||tracker.example^$important\n@@||tracker.example^\n*.example.org\n||*.wild.test^\n",
        );
        assert!(e.is_domain_blocked("tracker.example"));
        assert!(!e.is_domain_blocked("example.org"));
        assert!(e.is_domain_blocked("a.example.org"));
        assert!(!e.is_domain_blocked("wild.test"));
        assert!(e.is_domain_blocked("x.wild.test"));
        let e = engine_from("~example.com##.gen-ad\n##.x-ad\n#@#.x-ad\nexample.*##.entity-ad\n");
        assert!(e
            .cosmetic_css("other.org")
            .unwrap_or_default()
            .contains(".gen-ad"));
        assert!(!e
            .cosmetic_css("example.com")
            .unwrap_or_default()
            .contains(".gen-ad"));
        assert!(!e
            .cosmetic_css("other.org")
            .unwrap_or_default()
            .contains(".x-ad"));
        assert!(e
            .cosmetic_css("www.example.co.uk")
            .unwrap_or_default()
            .contains(".entity-ad"));
        assert!(e
            .cosmetic_css("example.de")
            .unwrap_or_default()
            .contains(".entity-ad"));
        assert!(!e
            .cosmetic_css("notexample.de")
            .unwrap_or_default()
            .contains(".entity-ad"));
    }

    /// Real default lists end-to-end (network): `IHATEADS_DATA_DIR=/tmp/iha_data cargo test
    /// --release real_default_lists -- --ignored --nocapture`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore]
    async fn real_default_lists_end_to_end() {
        let cfg = crate::config::Config::default();
        let shared: SharedConfig = Arc::new(crate::config::ConfigLock::new(cfg.clone()));
        let e = FilterEngine::new();
        if std::env::var("IHA_SKIP_DL").is_err() {
            let t = Instant::now();
            let sum = e.update_lists(&shared).await.unwrap();
            for r in &sum.lists {
                eprintln!(
                    "{} ok={} rules={} err={:?}",
                    r.name, r.ok, r.rule_count, r.error
                );
            }
            eprintln!("update took {:?}", t.elapsed());
        }
        let cfg = shared.read().await.clone();
        let t = Instant::now();
        let stats = e.load_from_disk(&cfg);
        eprintln!("load {:?}: {:?}", t.elapsed(), stats);
        {
            let g = e.state.read().unwrap();
            eprintln!(
                "generic={} tokens={} always={} url_rules={} host={} token={} fallback={} 3p_url={} typed3p={}",
                g.generic.len(),
                g.generic.by_token.len(),
                g.generic.always.len(),
                g.url_rules.len(),
                g.url_rules.by_host.len(),
                g.url_rules.by_token.len(),
                g.url_rules.fallback.len(),
                g.third_party_url_rules.len(),
                g.third_party_typed_blocks.len()
            );
        }
        eprintln!("linksprf.com -> {:?}", e.check_domain("linksprf.com"));
        eprintln!(
            "badware -> {:?}",
            e.check_https_url(
                "raw.githubusercontent.com",
                "https://raw.githubusercontent.com/om5678774/kt4567/main/landing2.txt",
                Some("x.com"),
                true
            )
        );
        let urls: Vec<String> = (0..2000)
            .map(|i| {
                format!(
                    "https://cdn{}.example-site.com/static/js/app.{}.chunk.js?v={}",
                    i % 50,
                    i,
                    i * 7
                )
            })
            .collect();
        let t = Instant::now();
        let mut blocked = 0;
        for u in &urls {
            if e.check_https_url("cdn.example-site.com", u, Some("www.news.site"), true)
                .blocked
            {
                blocked += 1;
            }
        }
        eprintln!(
            "check_https_url avg {:?} (blocked {})",
            t.elapsed() / 2000,
            blocked
        );
        let html = br#"<html><head></head><body><div class="ad-banner advertisement"></div><ins class="adsbygoogle"></ins><div id="ad-banner"></div><div class="ad-container"></div></body></html>"#;
        let host = e.cosmetic_css("www.some-news.example");
        let t = Instant::now();
        let css = e
            .page_cosmetic_css("www.some-news.example", host.as_deref(), html)
            .unwrap();
        eprintln!("page css {:?}, {} bytes", t.elapsed(), css.len());
        for s in [
            ".ad-banner",
            ".adsbygoogle",
            ".advertisement",
            ".ad-container",
            "#ad-banner",
        ] {
            eprintln!("  {} in page css: {}", s, css.contains(s));
        }
        // every injected selector passes the strict grammar
        let first = css.split(" { display: none !important; }").next().unwrap();
        let bad: Vec<&str> = split_selector_list(first)
            .into_iter()
            .filter(|s| !is_safe_css_selector(s))
            .collect();
        eprintln!("invalid selectors in page css: {:?}", bad);
        if let Ok(rss) = std::fs::read_to_string("/proc/self/status") {
            for l in rss
                .lines()
                .filter(|l| l.starts_with("VmRSS") || l.starts_with("VmHWM"))
            {
                eprintln!("{}", l);
            }
        }
        let t = Instant::now();
        e.load_from_disk(&cfg);
        eprintln!("reload {:?}", t.elapsed());
        if let Ok(rss) = std::fs::read_to_string("/proc/self/status") {
            for l in rss
                .lines()
                .filter(|l| l.starts_with("VmRSS") || l.starts_with("VmHWM"))
            {
                eprintln!("after reload {}", l);
            }
        }
    }

    #[test]
    fn test_list_needs_download_in() {
        let dir = std::env::temp_dir().join(format!("iha_needs_dl_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut list = crate::config::FilterList {
            name: "Test List".to_string(),
            url: "https://example.com/list.txt".to_string(),
            enabled: false,
            category: "ads".to_string(),
            last_updated: 0,
            rule_count: 0,
        };
        assert!(!FilterEngine::list_needs_download_in(&dir, &list));

        list.enabled = true;
        assert!(FilterEngine::list_needs_download_in(&dir, &list));

        list.last_updated = 1_700_000_000;
        assert!(FilterEngine::list_needs_download_in(&dir, &list));

        std::fs::write(list_cache_path(&dir, &list.name), "||ads.example^\n").unwrap();
        assert!(!FilterEngine::list_needs_download_in(&dir, &list));

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Conditional list downloads, download concurrency, "Test" preview ----

    /// Answers one connection with `resp` and returns the request head it got.
    async fn serve_capture(l: &tokio::net::TcpListener, resp: Vec<u8>) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut s, _) = l.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 2048];
        while find_header_end(&req).is_none() {
            let n = s.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
        }
        let _ = s.write_all(&resp).await;
        let _ = s.shutdown().await;
        String::from_utf8_lossy(&req).into_owned()
    }

    #[test]
    fn list_validators_headers_and_sidecar() {
        assert!(safe_header_value("\"abc\""));
        assert!(safe_header_value("W/\"5f-1a\""));
        assert!(safe_header_value("Sat, 19 Dec 2026 04:00:00 GMT"));
        assert!(!safe_header_value(""));
        assert!(!safe_header_value("\"a\"\r\nX-Evil: 1"));
        assert!(!safe_header_value("caf\u{e9}"));
        assert!(!safe_header_value(&"a".repeat(513)));
        let v = ListValidators {
            url: "https://l.example/a.txt".into(),
            etag: Some("\"v1\"".into()),
            last_modified: Some("Sat, 19 Dec 2026 04:00:00 GMT".into()),
            rules: 7,
        };
        assert_eq!(
            v.request_headers(),
            "If-None-Match: \"v1\"\r\nIf-Modified-Since: Sat, 19 Dec 2026 04:00:00 GMT\r\n"
        );
        let bad = ListValidators {
            etag: Some("x\ny".into()),
            ..Default::default()
        };
        assert_eq!(bad.request_headers(), "");

        let dir = std::env::temp_dir().join(format!("iha_validators_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = dir.join("a.txt");
        assert_eq!(validators_path(&cache), dir.join("a.txt.http.json"));
        write_validators(&cache, &v);
        // No cache file: never conditional (a 304 would have nothing to keep).
        assert_eq!(read_validators(&cache, &v.url), None);
        std::fs::write(&cache, "").unwrap();
        assert_eq!(read_validators(&cache, &v.url), None, "empty cache file");
        std::fs::write(&cache, "||a.example^\n").unwrap();
        assert_eq!(read_validators(&cache, &v.url), Some(v.clone()));
        assert_eq!(
            read_validators(&cache, "https://l.example/other.txt"),
            None,
            "URL changed"
        );
        std::fs::write(validators_path(&cache), "not json").unwrap();
        assert_eq!(read_validators(&cache, &v.url), None);
        // A download without validators removes the old ones.
        write_validators(&cache, &v);
        write_validators(
            &cache,
            &ListValidators {
                url: v.url.clone(),
                rules: 3,
                ..Default::default()
            },
        );
        assert!(!validators_path(&cache).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn conditional_download_304_keeps_cached_list() {
        let l = Arc::new(tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = l.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{}/list.txt", port);
        let dir = std::env::temp_dir().join(format!("iha_cond_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("l.txt");
        let body = "! t\n||a.example^\n||b.example^\n";

        // 1) First download: unconditional, validators stored next to the file.
        let l1 = l.clone();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nLast-Modified: Sat, 19 Dec 2026 04:00:00 GMT\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let h = tokio::spawn(async move { serve_capture(&l1, resp.into_bytes()).await });
        let r = fetch_list_to_file_cond(&url, &path, 5, None).await.unwrap();
        let req = h.await.unwrap();
        assert_eq!(r, ListFetch::Updated { rules: 2 });
        assert!(
            !req.contains("If-None-Match") && !req.contains("If-Modified-Since"),
            "{req}"
        );
        let v = read_validators(&path, &url).expect("validators stored");
        assert_eq!(v.etag.as_deref(), Some("\"v1\""));
        assert_eq!(
            v.last_modified.as_deref(),
            Some("Sat, 19 Dec 2026 04:00:00 GMT")
        );
        assert_eq!(v.rules, 2);

        // 2) 304: request carries both validators, the cached file stays as it is.
        let l2 = l.clone();
        let h = tokio::spawn(async move {
            serve_capture(
                &l2,
                b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n".to_vec(),
            )
            .await
        });
        let r = fetch_list_to_file_cond(&url, &path, 5, Some(&v))
            .await
            .unwrap();
        let req = h.await.unwrap();
        assert_eq!(r, ListFetch::NotModified);
        assert!(req.contains("\r\nIf-None-Match: \"v1\"\r\n"), "{req}");
        assert!(
            req.contains("\r\nIf-Modified-Since: Sat, 19 Dec 2026 04:00:00 GMT\r\n"),
            "{req}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);

        // 3) Redirect, then 304: validators are sent on every hop, result is "not modified".
        let l3 = l.clone();
        let h = tokio::spawn(async move {
            let a = serve_capture(
                &l3,
                b"HTTP/1.1 302 Found\r\nLocation: /l2.txt\r\nContent-Length: 0\r\n\r\n".to_vec(),
            )
            .await;
            let b = serve_capture(&l3, b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec()).await;
            (a, b)
        });
        let r = fetch_list_to_file_cond(&url, &path, 5, Some(&v))
            .await
            .unwrap();
        let (a, b) = h.await.unwrap();
        assert_eq!(r, ListFetch::NotModified);
        assert!(
            a.contains("If-None-Match")
                && b.starts_with("GET /l2.txt ")
                && b.contains("If-None-Match"),
            "{b}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);

        // 4) A 304 to an unconditional request is an error, the file is untouched.
        let l4 = l.clone();
        let h = tokio::spawn(async move {
            serve_capture(&l4, b"HTTP/1.1 304 Not Modified\r\n\r\n".to_vec()).await
        });
        assert!(fetch_list_to_file_cond(&url, &path, 5, None).await.is_err());
        h.await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);

        // 5) Changed upstream (200 without validators): new body, old validators dropped.
        let l5 = l.clone();
        let h = tokio::spawn(async move {
            serve_capture(
                &l5,
                b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n||c.example^\n".to_vec(),
            )
            .await
        });
        let r = fetch_list_to_file_cond(&url, &path, 5, Some(&v))
            .await
            .unwrap();
        h.await.unwrap();
        assert_eq!(r, ListFetch::Updated { rules: 1 });
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "||c.example^\n");
        assert_eq!(read_validators(&path, &url), None);

        // 6) An error with validators (HTML page) keeps file and validators.
        write_validators(&path, &v);
        let l6 = l.clone();
        let h = tokio::spawn(async move {
            serve_capture(&l6, b"HTTP/1.1 200 OK\r\nETag: \"v2\"\r\nContent-Length: 22\r\n\r\n<!DOCTYPE html><p>hi\n".to_vec()).await
        });
        assert!(fetch_list_to_file_cond(&url, &path, 5, Some(&v))
            .await
            .is_err());
        h.await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "||c.example^\n");
        assert_eq!(read_validators(&path, &url), Some(v.clone()));

        // Only the list and its sidecar are left (no temp files).
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["l.txt".to_string(), "l.txt.http.json".to_string()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_record_counts_unchanged_lists() {
        let mut same = lur("B", true, None);
        same.unchanged = true;
        let sum = UpdateSummary {
            lists: vec![lur("A", true, None), same, lur("C", false, Some("timeout"))],
            stats: FilterStats::default(),
            userscripts: Vec::new(),
        };
        let r = RunRecord::from_result(UpdateTrigger::Manual, 1, 2, &Ok(sum));
        assert_eq!(
            (r.total, r.ok, r.updated, r.unchanged, r.failed),
            (3, 2, 1, 1, 1)
        );
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(
            (v["updated"].as_u64(), v["unchanged"].as_u64()),
            (Some(1), Some(1))
        );
        let r = RunRecord::from_result(UpdateTrigger::Auto, 1, 2, &Err("x".into()));
        assert_eq!((r.updated, r.unchanged), (0, 0));
        // Older summaries without the flag still parse.
        let old: ListUpdateResult =
            serde_json::from_str(r#"{"name":"A","url":"u","ok":true,"rule_count":1}"#).unwrap();
        assert!(!old.unchanged);
    }

    #[test]
    fn schedule_status_reports_download_concurrency() {
        let engine = FilterEngine::new();
        let mut cfg = crate::config::Config::default();
        assert_eq!(
            engine.schedule_status(&cfg, 1_800_000_000)["download_concurrency"],
            3
        );
        cfg.list_download_concurrency = 42;
        assert_eq!(
            engine.schedule_status(&cfg, 1_800_000_000)["download_concurrency"],
            10
        );
        cfg.list_download_concurrency = 0;
        assert_eq!(
            engine.schedule_status(&cfg, 1_800_000_000)["download_concurrency"],
            1
        );
    }

    #[test]
    fn preview_counts_rules_by_kind() {
        let list = "! Title: test\n\
            [Adblock Plus 2.0]\n\
            # hosts comment\n\
            \n\
            ||ads.example^\n\
            0.0.0.0 tracker.example\n\
            example.com##.banner\n\
            ##.ad-box\n\
            example.com#%#//scriptlet('abort-on-property-read', 'x')\n\
            example.com#?#div:has(> a.ad)\n\
            ||cdn.example/ads/*.js\n";
        let (k, sample) = summarize_list(list.as_bytes(), false).unwrap();
        assert_eq!(k.cosmetic, 2, "{k:?}");
        assert_eq!(k.network, 3, "{k:?}");
        assert_eq!(k.other, 2, "{k:?}");
        assert_eq!(
            sample,
            vec![
                "||ads.example^",
                "0.0.0.0 tracker.example",
                "example.com##.banner",
                "##.ad-box",
                "||cdn.example/ads/*.js"
            ]
        );
        // At most PREVIEW_SAMPLE sample lines, counts still complete.
        let many: String = (0..20).map(|i| format!("||a{}.example^\n", i)).collect();
        let (k, sample) = summarize_list(many.as_bytes(), false).unwrap();
        assert_eq!((k.network, sample.len()), (20, PREVIEW_SAMPLE));
        // Comments and blank lines are not rules.
        assert_eq!(classify_rule_line("! x", false), None);
        assert_eq!(classify_rule_line("   ", false), None);
        assert_eq!(classify_rule_line("# x", false), None);
        assert_eq!(classify_rule_line("##.x", false), Some(RuleKind::Cosmetic));
        // Bytes that are not UTF-8 do not stop the count.
        let (k, _) = summarize_list(&b"||a.example^\n\xff\xfe\n##.x\n"[..], false).unwrap();
        assert_eq!((k.network, k.cosmetic), (1, 1));
    }

    #[tokio::test]
    async fn preview_rejects_bad_urls_without_downloading() {
        for (url, want) in [
            ("", "url is required"),
            ("ftp://h.example/l.txt", "unsupported URL scheme"),
        ] {
            let p = preview_list(url, "").await;
            assert!(!p.ok);
            assert!(
                p.error.as_deref().unwrap_or("").contains(want),
                "{:?}",
                p.error
            );
            assert_eq!(p.rules, RuleKinds::default());
        }
        let long = format!("https://h.example/{}", "a".repeat(3000));
        assert!(!preview_list(&long, "").await.ok);
        let v = serde_json::to_value(preview_list("", "").await).unwrap();
        assert_eq!(v["ok"], false);
        assert!(v["rules"]["network"].is_u64() && v["sample"].is_array());
    }

    #[test]
    fn v150_scam_marks_only_blocked_security_hosts() {
        let (e, dir) = scam_test_engine(true);
        assert!(e.check_domain("scam-a.example").blocked);
        assert!(e.is_scam_domain("scam-a.example"));
        assert!(e.is_scam_domain("login.scam-a.example"));
        assert!(e.is_scam_domain("www.evil-parent.example"));
        // Blocked, but not a security host: no page.
        assert!(e.check_domain("ads.example").blocked);
        assert!(!e.is_scam_domain("ads.example"));
        // On the security list only: never blocked and never a scam page (guard).
        assert!(!e.check_domain("only-in-security.example").blocked);
        assert!(!e.is_scam_domain("only-in-security.example"));
        // Allowed by a list exception: not blocked, no page.
        assert!(!e.is_scam_domain("allowed-scam.example"));
        assert!(!e.is_scam_domain("unknown.example"));
        assert!(!e.is_scam_domain(""));
        let (marked, bytes) = e.scam_filter_info();
        // scam-a, evil-parent and the list-allowed entry (its allow rule still wins).
        assert_eq!(marked, 3);
        assert!(bytes > 0 && bytes <= 64);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn security_host_under_listed_parent_keeps_scam_page() {
        let dir = std::env::temp_dir().join(format!("iha-scam-prune-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::Config::default();
        let mk = |name: &str, url: &str| crate::config::FilterList {
            name: name.to_string(),
            url: url.to_string(),
            enabled: true,
            category: "dns".to_string(),
            last_updated: 1,
            rule_count: 0,
        };
        cfg.filter_lists = vec![
            mk("Ads", "https://lists.example/ads.txt"),
            mk(
                "TIF",
                "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt",
            ),
        ];
        cfg.scam_warning_page = true;
        // CRLF line endings and no final newline are read like LF files.
        std::fs::write(
            list_cache_path(&dir, "Ads"),
            "||parent.example^\r\n||ads.parent.example^\r\n||x.example^",
        )
        .unwrap();
        std::fs::write(list_cache_path(&dir, "TIF"), "||evil.parent.example^\n").unwrap();
        let e = FilterEngine::new();
        e.load_dns_from_dir(&cfg, &dir);
        assert!(e.check_domain("x.example").blocked);
        assert!(e.check_domain("ads.parent.example").blocked);
        assert!(e.is_scam_domain("evil.parent.example"));
        assert!(e.is_scam_domain("a.evil.parent.example"));
        assert!(!e.is_scam_domain("parent.example"));
        assert!(!e.is_scam_domain("ads.parent.example"));
        {
            let g = e.state.read().unwrap();
            // The plain child is still pruned, the security one kept.
            assert!(!g.blocked_domains.contains("ads.parent.example"));
            assert!(g.blocked_domains.contains("evil.parent.example"));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn badfilter_prefix_check_matches_full_keys() {
        let mut b = Badfilters::default();
        collect_badfilters(
            "||a.example^$badfilter\n/x$y/$third-party,badfilter\n/p$q/$badfilter\n||c.example^$Script,BadFilter,domain=z.com\n",
            &mut b,
        );
        for (line, cancelled) in [
            ("||a.example^", true),
            ("||a.example^$important", false),
            ("/x$y/$third-party", true),
            ("/x$y/$third-party,image", false),
            ("/p$q/", true),
            ("||c.example^$domain=z.com,script", true),
            ("||c.example^$script", false),
            ("||b.example^", false),
        ] {
            assert_eq!(is_badfiltered(line, &b), cancelled, "{}", line);
            assert_eq!(b.keys.contains(&badfilter_key(line)), cancelled, "{}", line);
        }
    }

    #[test]
    fn v150_scam_marks_off_when_page_off() {
        let (e, dir) = scam_test_engine(false);
        assert!(e.check_domain("scam-a.example").blocked);
        assert!(!e.is_scam_domain("scam-a.example"));
        assert_eq!(e.scam_filter_info(), (0, 0));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn v150_temp_allow_unblocks_only_that_host() {
        let (e, dir) = scam_test_engine(true);
        assert!(e.check_domain("tmp.evil-parent.example").blocked);
        crate::scam::allow_temporarily("tmp.evil-parent.example");
        let d = e.check_domain("tmp.evil-parent.example");
        assert!(!d.blocked);
        assert_eq!(d.reason, Some("temp_allow"));
        assert!(!e.is_scam_domain("tmp.evil-parent.example"));
        assert!(!e.check_domain("a.tmp.evil-parent.example").blocked);
        // Siblings and the parent stay blocked.
        assert!(e.check_domain("evil-parent.example").blocked);
        assert!(e.check_domain("other.evil-parent.example").blocked);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reloads_during_a_reload_are_coalesced() {
        let e = FilterEngine::new();
        let shared: SharedConfig = Arc::new(crate::config::ConfigLock::new(
            crate::config::Config::default(),
        ));
        {
            let mut c = shared.blocking_write();
            c.filter_lists.clear();
            c.custom_block = vec!["first.example".to_string()];
        }
        // A reload is running (lock held): six saves arrive meanwhile.
        let guard = RELOAD_LOCK.lock().unwrap_or_else(|x| x.into_inner());
        let mut handles = Vec::new();
        for _ in 0..6 {
            let (e2, s2) = (Arc::clone(&e), Arc::clone(&shared));
            handles.push(std::thread::spawn(move || e2.load_from_shared(&s2)));
        }
        while e.reload_requested.load(AtomicOrdering::SeqCst) < 6 {
            std::thread::sleep(Duration::from_millis(5));
        }
        shared
            .blocking_write()
            .custom_block
            .push("last.example".to_string());
        drop(guard);
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            e.reload_runs.load(AtomicOrdering::SeqCst),
            1,
            "one reload covers the burst"
        );
        // That one reload read the newest config.
        assert!(e.check_domain("first.example").blocked && e.check_domain("last.example").blocked);
        // A request after it runs again.
        shared
            .blocking_write()
            .custom_block
            .push("later.example".to_string());
        e.load_from_shared(&shared);
        assert_eq!(e.reload_runs.load(AtomicOrdering::SeqCst), 2);
        assert!(e.check_domain("later.example").blocked);
    }

    #[test]
    fn temp_allow_keeps_url_rules() {
        let dir = std::env::temp_dir().join(format!(
            "iha-tmpurl-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::Config::default();
        std::fs::write(
            list_cache_path(&dir, "Main"),
            "||kit-host.example^\n||kit-host.example/kit.js\n",
        )
        .unwrap();
        cfg.filter_lists = vec![crate::config::FilterList {
            name: "Main".to_string(),
            url: "https://lists.example/main.txt".to_string(),
            enabled: true,
            category: "dns".to_string(),
            last_updated: 1,
            rule_count: 0,
        }];
        let e = FilterEngine::new();
        e.load_dns_from_dir(&cfg, &dir);
        assert!(
            e.check_url("kit-host.example", "https://kit-host.example/")
                .blocked
        );
        crate::scam::allow_temporarily("kit-host.example");
        let page = e.check_url("kit-host.example", "https://kit-host.example/");
        assert!(!page.blocked);
        assert_eq!(page.reason, Some("temp_allow"));
        let kit = e.check_url("kit-host.example", "https://kit-host.example/kit.js");
        assert!(
            kit.blocked,
            "path rules still apply while the host is allowed for now"
        );
        assert_eq!(kit.reason, Some("url_rule"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod scam_size_probe {
    use super::*;
    /// Not a CI test: `IHA_REAL_LISTS=/dir cargo test scam_size_probe -- --ignored --nocapture`
    /// with `<list name>.raw` files in `/dir` (measures the security marks on real lists).
    #[test]
    #[ignore]
    fn scam_size_probe() {
        let Ok(src) = std::env::var("IHA_REAL_LISTS") else {
            return;
        };
        let src = std::path::PathBuf::from(src);
        let tif = std::env::var("IHA_TIF").is_ok();
        let dir = std::env::temp_dir().join(format!("iha-probe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::Config::default();
        let mut wanted = vec![
            "AdGuard DNS Filter",
            "HaGeZi Multi Ultimate",
            "HaGeZi Pop-Up Ads",
            "uBO Badware Risks",
        ];
        if tif {
            wanted.push("HaGeZi Threat Intelligence Feeds (TIF)");
        }
        for l in cfg.filter_lists.iter_mut() {
            l.enabled = wanted.contains(&l.name.as_str());
            if l.enabled {
                let raw = if l.name.contains("TIF") {
                    src.join("tif.raw")
                } else {
                    src.join(format!("{}.raw", l.name))
                };
                std::fs::copy(raw, list_cache_path(&dir, &l.name)).unwrap();
            }
        }
        for on in [false, true] {
            cfg.scam_warning_page = on;
            let e = FilterEngine::new();
            let t = std::time::Instant::now();
            let st = e.load_dns_from_dir(&cfg, &dir);
            let (marked, bytes) = e.scam_filter_info();
            let blocked = e.state.read().unwrap().blocked_domains.len();
            println!("page_on={} tif={} domain_rules={} blocked_entries={} marked={} bytes={} load_ms={}",
                on, tif, st.domain_rules, blocked, marked, bytes, t.elapsed().as_millis());
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod direct_udp_lookup_tests {
    use super::*;

    fn reply_to(query: &[u8]) -> Vec<u8> {
        let mut r = query.to_vec();
        r[2] |= 0x80; // QR
        r[7] = 1; // ANCOUNT
        r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]); // name, A, IN
        r.extend_from_slice(&[0, 0, 0, 60, 0, 4, 192, 0, 2, 9]); // TTL, length, address
        r
    }

    #[test]
    fn query_ids_are_random_and_names_checked() {
        let a = build_a_query("Lists.Example.").unwrap();
        let b = build_a_query("lists.example").unwrap();
        assert!(build_a_query("bad..name").is_none());
        assert_eq!(a[2..4], [0x01, 0x00]);
        assert_ne!(a[..2], b[..2], "fixed query id");
        let resp = reply_to(&a);
        assert!(a_answer_matches(&resp, &a));
        assert_eq!(
            parse_udp_a_answers(&resp),
            vec![std::net::Ipv4Addr::new(192, 0, 2, 9)]
        );
        // Another ID, a query echoed back or another name is not an answer.
        assert!(!a_answer_matches(&reply_to(&b), &a));
        assert!(!a_answer_matches(&a, &a));
        let other = build_a_query("other.example").unwrap();
        let mut spoofed = reply_to(&other);
        spoofed[..2].copy_from_slice(&a[..2]);
        assert!(!a_answer_matches(&spoofed, &a));
    }
}

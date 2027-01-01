use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 1000;
/// Per-app domain table (issue #15): apps tracked and distinct domains kept per app.
const MAX_APPS_WITH_DOMAINS: usize = 64;
const MAX_DOMAINS_PER_APP: usize = 300;
const MAX_TRACKED_DOMAINS: usize = 4096;
/// Max characters of a logged HTTPS URL (scheme + host + path, never the query).
const MAX_LOGGED_URL_CHARS: usize = 200;

/// Reduce a decrypted URL to `scheme://host/path` before it is kept in the log ring or written to
/// `stats.json`: the query string and fragment (OAuth codes, reset tokens, searches, session ids)
/// and any `user:pass@` are dropped, and the result is capped at `MAX_LOGGED_URL_CHARS`
/// (review HTTPS #5). Non-URL input is returned capped.
pub fn sanitize_logged_url(url: &str) -> String {
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    let mut u = &url[..cut];
    let owned;
    if let Some(scheme_end) = u.find("://") {
        let after = &u[scheme_end + 3..];
        let auth_end = after.find('/').unwrap_or(after.len());
        if let Some(at) = after[..auth_end].rfind('@') {
            owned = format!("{}{}", &u[..scheme_end + 3], &after[at + 1..]);
            u = owned.as_str();
        }
    }
    if u.chars().count() > MAX_LOGGED_URL_CHARS {
        let mut out: String = u.chars().take(MAX_LOGGED_URL_CHARS).collect();
        out.push('…');
        out
    } else {
        u.to_string()
    }
}

/// Total live blocked-query counter shared with module.prop status rendering.
pub static LIVE_BLOCKED: AtomicU64 = AtomicU64::new(0);
static LAST_PROP_REFRESH: AtomicU64 = AtomicU64::new(0);
static LAST_PROP_STATE: AtomicU64 = AtomicU64::new(u64::MAX);

const MULTI_LABEL_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au", "co.jp", "or.jp", "ne.jp",
    "com.br", "com.tr", "co.in", "net.in", "org.in", "com.pk", "co.kr", "com.cn", "co.nz",
    "com.mx", "co.id", "com.sa", "com.ar", "co.th", "com.my", "com.ph", "com.vn", "com.sg",
    "co.il", "com.ua", "co.ke", "com.ng", "com.eg", "com.bd", "com.hk",
];

/// Best-effort registrable domain (eTLD+1) for grouping subdomains in stats.
pub fn registrable_domain(domain: &str) -> String {
    let d = domain.trim().to_ascii_lowercase();
    let stripped = d.strip_prefix("www.").unwrap_or(&d);
    let d = stripped.to_string();
    let labels: Vec<&str> = d.split('.').filter(|s| !s.is_empty()).collect();
    if labels.len() <= 2 {
        return d;
    }
    let last2 = labels[labels.len() - 2..].join(".");
    let last3 = labels[labels.len() - 3..].join(".");
    if MULTI_LABEL_SUFFIXES.contains(&last3.as_str()) {
        last3
    } else {
        last2
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLog {
    pub timestamp: u64,
    /// "dns", "https", or "sni" (a connection reset by the SNI check); static, so a log
    /// entry allocates no string for it.
    pub kind: std::borrow::Cow<'static, str>,
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub blocked: bool,
    pub cached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub latency_ms: u32,
    /// App (Android UID) the request is attributed to, when known (issue #15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// One domain as seen from one app (issue #15): merged counts, newest state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppDomainStat {
    pub total: u64,
    pub blocked: u64,
    pub last: u64,
    #[serde(default)]
    pub last_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppDomainRow {
    pub domain: String,
    #[serde(flatten)]
    pub stat: AppDomainStat,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainCount {
    pub domain: String,
    pub count: u64,
    /// Number of distinct subdomains aggregated into this registrable-domain row
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subdomains: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppStatEntry {
    pub uid: u32,
    pub blocked: u64,
    pub total: u64,
}

/// One hour of activity for the dashboard chart (`hour` = unix seconds / 3600).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct HourBucket {
    pub hour: u64,
    pub total: u64,
    pub blocked: u64,
}

const HOURLY_BUCKETS: usize = 24;

/// Add one hour's packed counts (`total | blocked << 32`) to the chart history: merged into
/// the newest bucket when it is the same hour (a bucket loaded from disk), else appended.
fn push_hour(h: &mut VecDeque<HourBucket>, hour: u64, packed: u64) {
    let total = packed & 0xffff_ffff;
    let blocked = packed >> 32;
    if total == 0 && blocked == 0 {
        return;
    }
    match h.back_mut() {
        Some(b) if b.hour == hour => {
            b.total += total;
            b.blocked += blocked;
        }
        _ => {
            h.push_back(HourBucket {
                hour,
                total,
                blocked,
            });
            while h.len() > HOURLY_BUCKETS {
                h.pop_front();
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub dns_total: u64,
    pub dns_blocked: u64,
    pub dns_cached: u64,
    pub https_total: u64,
    pub https_blocked: u64,
    pub block_rate_pct: f64,
    pub rss_kb: u64,
    pub uptime_secs: u64,
    pub top_blocked: Vec<DomainCount>,
    #[serde(default)]
    pub top_apps: Vec<AppStatEntry>,
    #[serde(default)]
    pub top_countries: Vec<CountryStat>,
    /// Last 24 hours, oldest first, zero-filled (always 24 entries).
    #[serde(default)]
    pub hourly: Vec<HourBucket>,
    /// Answers served from the plaintext UDP/53 fallback while DoH/DoT is set (since start).
    #[serde(default)]
    pub dns_plain_fallbacks: u64,
    /// Unix time the current stats period started (last reset / retention roll-over).
    #[serde(default)]
    pub stats_since: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CountryStat {
    pub code: String,
    pub name: String,
    pub flag: String,
    pub count: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct StatsPersist {
    pub dns_total: u64,
    pub dns_blocked: u64,
    pub dns_cached: u64,
    pub https_total: u64,
    pub https_blocked: u64,
    #[serde(default)]
    pub blocked_domains: HashMap<String, u64>,
    #[serde(default)]
    pub app_stats: HashMap<u32, (u64, u64)>,
    #[serde(default)]
    pub country_stats: HashMap<String, u64>,
    #[serde(default)]
    pub logs: Vec<QueryLog>,
    #[serde(default)]
    pub hourly: Vec<HourBucket>,
    #[serde(default)]
    pub app_domains: HashMap<u32, HashMap<String, AppDomainStat>>,
    #[serde(default)]
    pub stats_since: u64,
    pub saved_at: u64,
}

/// Path of the persisted stats file (inside the module data dir, survives updates).
pub fn stats_file() -> std::path::PathBuf {
    crate::config::data_dir().join("stats.json")
}

/// The small counters file kept next to the full stats file (`stats.json` ->
/// `stats.counters.json`). It is rewritten often; the full file only every few minutes.
pub fn counters_file_for(path: &std::path::Path) -> std::path::PathBuf {
    path.with_extension("counters.json")
}

/// The part of the stats that is cheap to write: totals and the 24 h chart.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct StatsCounters {
    pub dns_total: u64,
    pub dns_blocked: u64,
    pub dns_cached: u64,
    pub https_total: u64,
    pub https_blocked: u64,
    #[serde(default)]
    pub hourly: Vec<HourBucket>,
    #[serde(default)]
    pub stats_since: u64,
    pub saved_at: u64,
}

/// Write `bytes` to `path` through a unique temp file and a rename.
fn write_atomic(path: &std::path::Path, bytes: &[u8]) {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
    if std::fs::write(&tmp, bytes).is_ok() {
        if std::fs::rename(&tmp, path).is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

pub struct Stats {
    pub dns_total: AtomicU64,
    pub dns_blocked: AtomicU64,
    pub dns_cached: AtomicU64,
    pub https_total: AtomicU64,
    pub https_blocked: AtomicU64,
    /// Answers that came from the plaintext UDP/53 fallback while DoH/DoT is configured
    /// (since daemon start; review DNS #3). Shown in the stats snapshot.
    pub dns_plain_fallbacks: AtomicU64,
    dirty: AtomicBool,
    /// Set by resets, retention and log clearing: the full file is written at the next
    /// tick instead of waiting for the slow full-save period.
    full_save_soon: AtomicBool,
    /// Fingerprint of the counters last written to the counters file.
    counters_saved_key: AtomicU64,
    logging_enabled: AtomicBool,
    started_at: Instant,
    logs: Mutex<VecDeque<QueryLog>>,
    blocked_domains: Mutex<HashMap<String, u64>>,
    app_stats: Mutex<HashMap<u32, (u64, u64)>>,
    country_stats: Mutex<HashMap<String, u64>>,
    /// Closed hours of the 24 h chart (and, after a load, possibly the current one).
    hourly: Mutex<VecDeque<HourBucket>>,
    /// Hour (`unix / 3600`) that `hourly_cur` counts; 0 = none yet. The hot path only reads
    /// it and does one `fetch_add`; the mutex is taken once per hour to roll the bucket over.
    hourly_cur_hour: AtomicU64,
    /// Current hour's counts packed as `total | blocked << 32`, so one atomic add keeps
    /// both in step (2^32 queries in one hour cannot happen).
    hourly_cur: AtomicU64,
    app_domains: Mutex<HashMap<u32, HashMap<String, AppDomainStat>>>,
    stats_since: AtomicU64,
}

impl Stats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            dns_total: AtomicU64::new(0),
            dns_blocked: AtomicU64::new(0),
            dns_cached: AtomicU64::new(0),
            https_total: AtomicU64::new(0),
            https_blocked: AtomicU64::new(0),
            dns_plain_fallbacks: AtomicU64::new(0),
            dirty: AtomicBool::new(false),
            full_save_soon: AtomicBool::new(false),
            counters_saved_key: AtomicU64::new(u64::MAX),
            logging_enabled: AtomicBool::new(true),
            started_at: Instant::now(),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            blocked_domains: Mutex::new(HashMap::new()),
            app_stats: Mutex::new(HashMap::new()),
            country_stats: Mutex::new(HashMap::new()),
            hourly: Mutex::new(VecDeque::with_capacity(HOURLY_BUCKETS + 1)),
            hourly_cur_hour: AtomicU64::new(0),
            hourly_cur: AtomicU64::new(0),
            app_domains: Mutex::new(HashMap::new()),
            stats_since: AtomicU64::new(unix_now()),
        })
    }

    /// Load persisted counters/domain counts/logs so stats survive updates and restarts.
    pub fn load_from_file(path: &std::path::Path) -> Arc<Self> {
        let s = Self::new();
        let mut full_saved_at = 0u64;
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(p) = serde_json::from_str::<StatsPersist>(&raw) {
                s.dns_total.store(p.dns_total, Ordering::Relaxed);
                s.dns_blocked.store(p.dns_blocked, Ordering::Relaxed);
                s.dns_cached.store(p.dns_cached, Ordering::Relaxed);
                s.https_total.store(p.https_total, Ordering::Relaxed);
                s.https_blocked.store(p.https_blocked, Ordering::Relaxed);
                if let Ok(mut map) = s.blocked_domains.lock() {
                    *map = p.blocked_domains;
                    if map.len() > MAX_TRACKED_DOMAINS {
                        prune_low_counts(&mut map, MAX_TRACKED_DOMAINS);
                    }
                }
                if let Ok(mut amap) = s.app_stats.lock() {
                    *amap = p.app_stats;
                }
                if let Ok(mut cmap) = s.country_stats.lock() {
                    *cmap = p.country_stats;
                }
                if let Ok(mut logs) = s.logs.lock() {
                    // Older builds persisted full URLs with query strings: scrub them on load.
                    let mut v = p.logs;
                    let keep = v.len().saturating_sub(MAX_LOG_ENTRIES);
                    v.drain(..keep);
                    let mut scrubbed = false;
                    for e in v.iter_mut() {
                        if let Some(u) = e.url.as_mut() {
                            let clean = sanitize_logged_url(u);
                            if clean != *u {
                                *u = clean;
                                scrubbed = true;
                            }
                        }
                    }
                    *logs = v.into();
                    if scrubbed {
                        s.dirty.store(true, Ordering::Relaxed); // rewrite the scrubbed file soon
                    }
                }
                if let Ok(mut ad) = s.app_domains.lock() {
                    *ad = p.app_domains;
                }
                if p.stats_since > 0 {
                    s.stats_since.store(p.stats_since, Ordering::Relaxed);
                }
                s.set_hourly(p.hourly);
                full_saved_at = p.saved_at;
            }
        }
        // Newer totals from the counters file (written more often than the full file).
        if let Ok(raw) = std::fs::read_to_string(counters_file_for(path)) {
            if let Ok(c) = serde_json::from_str::<StatsCounters>(&raw) {
                if c.saved_at > full_saved_at {
                    s.apply_counters(c);
                }
            }
        }
        s.counters_saved_key
            .store(s.counters_key(), Ordering::Relaxed);
        s
    }

    fn apply_counters(&self, c: StatsCounters) {
        self.dns_total.store(c.dns_total, Ordering::Relaxed);
        self.dns_blocked.store(c.dns_blocked, Ordering::Relaxed);
        self.dns_cached.store(c.dns_cached, Ordering::Relaxed);
        self.https_total.store(c.https_total, Ordering::Relaxed);
        self.https_blocked.store(c.https_blocked, Ordering::Relaxed);
        self.set_hourly(c.hourly);
        if c.stats_since > 0 {
            self.stats_since.store(c.stats_since, Ordering::Relaxed);
        }
    }

    fn counters_snapshot(&self, saved_at: u64) -> StatsCounters {
        StatsCounters {
            dns_total: self.dns_total.load(Ordering::Relaxed),
            dns_blocked: self.dns_blocked.load(Ordering::Relaxed),
            dns_cached: self.dns_cached.load(Ordering::Relaxed),
            https_total: self.https_total.load(Ordering::Relaxed),
            https_blocked: self.https_blocked.load(Ordering::Relaxed),
            hourly: self.hourly_buckets(),
            stats_since: self.stats_since.load(Ordering::Relaxed),
            saved_at,
        }
    }

    /// Changes whenever a counter or the period start changes.
    fn counters_key(&self) -> u64 {
        let mut k: u64 = 0xcbf2_9ce4_8422_2325;
        for v in [
            self.dns_total.load(Ordering::Relaxed),
            self.dns_blocked.load(Ordering::Relaxed),
            self.dns_cached.load(Ordering::Relaxed),
            self.https_total.load(Ordering::Relaxed),
            self.https_blocked.load(Ordering::Relaxed),
            self.stats_since.load(Ordering::Relaxed),
        ] {
            k = (k ^ v).wrapping_mul(0x0100_0000_01b3);
        }
        k
    }

    /// Write the small counters file when the counters changed since the last write.
    /// Returns true when it was written.
    pub fn save_counters_if_changed(&self, path: &std::path::Path) -> bool {
        let key = self.counters_key();
        if key == self.counters_saved_key.load(Ordering::Relaxed) {
            return false;
        }
        let snap = self.counters_snapshot(unix_now());
        if let Ok(bytes) = serde_json::to_vec(&snap) {
            write_atomic(&counters_file_for(path), &bytes);
            self.counters_saved_key.store(key, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// True when a reset / retention / log clear wants the full file written now.
    pub fn take_full_save_soon(&self) -> bool {
        self.full_save_soon.swap(false, Ordering::Relaxed)
    }

    /// Write stats to disk only when new queries/logs were recorded since the last flush.
    pub fn save_if_dirty(&self, path: &std::path::Path) -> bool {
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return false;
        }
        self.save_to_file(path);
        true
    }

    /// Atomically write current stats to disk (serialized + unique tmp file + rename).
    pub fn save_to_file(&self, path: &std::path::Path) {
        static SAVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        let _guard = SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let saved_at = unix_now();
        let counters_key = self.counters_key();
        let persist = StatsPersist {
            dns_total: self.dns_total.load(Ordering::Relaxed),
            dns_blocked: self.dns_blocked.load(Ordering::Relaxed),
            dns_cached: self.dns_cached.load(Ordering::Relaxed),
            https_total: self.https_total.load(Ordering::Relaxed),
            https_blocked: self.https_blocked.load(Ordering::Relaxed),
            blocked_domains: self
                .blocked_domains
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default(),
            app_stats: self.app_stats.lock().map(|m| m.clone()).unwrap_or_default(),
            country_stats: self
                .country_stats
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default(),
            logs: self
                .logs
                .lock()
                .map(|l| l.iter().cloned().collect())
                .unwrap_or_default(),
            hourly: self.hourly_buckets(),
            app_domains: self
                .app_domains
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default(),
            stats_since: self.stats_since.load(Ordering::Relaxed),
            saved_at,
        };
        if let Ok(bytes) = serde_json::to_vec(&persist) {
            write_atomic(path, &bytes);
        }
        // Keep the counters file in step, so an older one never overrides this save.
        if let Ok(bytes) = serde_json::to_vec(&self.counters_snapshot(saved_at)) {
            write_atomic(&counters_file_for(path), &bytes);
            self.counters_saved_key
                .store(counters_key, Ordering::Relaxed);
        }
    }

    /// Enable or disable capturing new entries into the in-memory `logs` ring buffer.
    pub fn set_logging_enabled(&self, enabled: bool) {
        self.logging_enabled.store(enabled, Ordering::Relaxed);
    }

    #[allow(dead_code)]
    pub fn is_logging_enabled(&self) -> bool {
        self.logging_enabled.load(Ordering::Relaxed)
    }

    /// Push live blocked total into the shared counter used by module.prop text.
    pub fn sync_live_counters(&self) {
        let total =
            self.dns_blocked.load(Ordering::Relaxed) + self.https_blocked.load(Ordering::Relaxed);
        LIVE_BLOCKED.store(total, Ordering::Relaxed);
    }

    /// Refresh the module.prop description line at most every 25s
    /// (periodic timer + WebUI open / stats polling).
    pub async fn maybe_refresh_module_prop(
        &self,
        config: &crate::config::ConfigLock,
        filter: &crate::filter::FilterEngine,
    ) {
        let now = unix_now();
        if now.saturating_sub(LAST_PROP_REFRESH.load(Ordering::Relaxed)) < 25 {
            return;
        }
        LAST_PROP_REFRESH.store(now, Ordering::Relaxed);
        let (enabled, mitm) = {
            let c = config.read().await;
            (c.enabled, c.https_mitm_effective())
        };
        let rules = filter.stats().total_rules + filter.web().info().rules;
        self.sync_live_counters();
        let total_blocked = LIVE_BLOCKED.load(Ordering::Relaxed);
        let state_key = ((enabled as u64) << 63)
            | ((mitm as u64) << 62)
            | (total_blocked & 0x3FFF_FFFF_FFFF_FFFF);
        if state_key == LAST_PROP_STATE.load(Ordering::Relaxed) {
            return;
        }
        LAST_PROP_STATE.store(state_key, Ordering::Relaxed);
        crate::config::update_module_prop_status(true, enabled, mitm, rules, process_rss_kb());
    }

    #[cfg(test)]
    pub fn record_dns(
        &self,
        domain: &str,
        blocked: bool,
        cached: bool,
        reason: Option<&str>,
        latency_ms: u32,
    ) {
        self.record_dns_for(domain, blocked, cached, reason, latency_ms, None);
    }

    /// `record_dns` with the app the lookup is attributed to (issue #15).
    pub fn record_dns_for(
        &self,
        domain: &str,
        blocked: bool,
        cached: bool,
        reason: Option<&str>,
        latency_ms: u32,
        uid: Option<u32>,
    ) {
        let uid = uid.filter(|u| *u >= 10_000);
        if let Some(u) = uid {
            self.bump_app_domain(u, domain, blocked, reason);
        }
        self.dirty.store(true, Ordering::Relaxed);
        self.dns_total.fetch_add(1, Ordering::Relaxed);
        self.bump_hourly(blocked);
        if blocked {
            self.dns_blocked.fetch_add(1, Ordering::Relaxed);
            self.bump_blocked_domain(domain);
        }
        if cached {
            self.dns_cached.fetch_add(1, Ordering::Relaxed);
        }
        if self.logging_enabled.load(Ordering::Relaxed) {
            self.push_log(QueryLog {
                timestamp: unix_now(),
                kind: std::borrow::Cow::Borrowed("dns"),
                domain: domain.to_string(),
                url: None,
                blocked,
                cached,
                reason: reason.map(|s| s.to_string()),
                latency_ms,
                uid,
            });
        }
    }

    #[cfg(test)]
    pub fn record_https(
        &self,
        domain: &str,
        url: Option<&str>,
        blocked: bool,
        reason: Option<&str>,
        latency_ms: u32,
    ) {
        self.record_https_for(domain, url, blocked, reason, latency_ms, None);
    }

    /// `record_https` with the app the request came from (issue #15).
    pub fn record_https_for(
        &self,
        domain: &str,
        url: Option<&str>,
        blocked: bool,
        reason: Option<&str>,
        latency_ms: u32,
        uid: Option<u32>,
    ) {
        self.record_https_kind("https", domain, url, blocked, reason, latency_ms, uid);
    }

    /// A connection the SNI check (`sni_block`) reset: counted like a blocked HTTPS request,
    /// logged as kind "sni", and added to the app's domain list and blocked count, so the
    /// per-app log shows which names were cut off for that app.
    pub fn record_sni_block(&self, domain: &str, reason: &str, uid: Option<u32>) {
        let uid = uid.filter(|u| *u >= 10_000);
        if let Some(u) = uid {
            self.bump_app_domain(u, domain, true, Some(reason));
            self.record_app_hit(u, true);
        }
        self.record_https_kind("sni", domain, None, true, Some(reason), 0, uid);
    }

    #[allow(clippy::too_many_arguments)]
    fn record_https_kind(
        &self,
        kind: &'static str,
        domain: &str,
        url: Option<&str>,
        blocked: bool,
        reason: Option<&str>,
        latency_ms: u32,
        uid: Option<u32>,
    ) {
        let uid = uid.filter(|u| *u >= 10_000);
        self.dirty.store(true, Ordering::Relaxed);
        self.https_total.fetch_add(1, Ordering::Relaxed);
        self.bump_hourly(blocked);
        if blocked {
            self.https_blocked.fetch_add(1, Ordering::Relaxed);
            self.bump_blocked_domain(domain);
        }
        if self.logging_enabled.load(Ordering::Relaxed) {
            self.push_log(QueryLog {
                timestamp: unix_now(),
                kind: std::borrow::Cow::Borrowed(kind),
                domain: domain.to_string(),
                url: url.map(sanitize_logged_url),
                blocked,
                cached: false,
                reason: reason.map(|s| s.to_string()),
                latency_ms,
                uid,
            });
        }
    }

    fn bump_hourly(&self, blocked: bool) {
        let hour = unix_now() / 3600;
        let inc = 1 | ((blocked as u64) << 32);
        // A clock that went back keeps counting into the newest hour (no lock per query).
        if hour <= self.hourly_cur_hour.load(Ordering::Acquire) {
            self.hourly_cur.fetch_add(inc, Ordering::Relaxed);
            return;
        }
        let mut h = self.hourly.lock().unwrap_or_else(|e| e.into_inner());
        let cur = self.hourly_cur_hour.load(Ordering::Acquire);
        if hour > cur {
            let packed = self.hourly_cur.swap(0, Ordering::Relaxed);
            if cur != 0 {
                push_hour(&mut h, cur, packed);
            }
            self.hourly_cur_hour.store(hour, Ordering::Release);
        }
        self.hourly_cur.fetch_add(inc, Ordering::Relaxed);
    }

    /// Replace the chart history (load / counters file); the current-hour counter restarts.
    fn set_hourly(&self, mut v: Vec<HourBucket>) {
        let keep = v.len().saturating_sub(HOURLY_BUCKETS);
        v.drain(..keep);
        let mut h = self.hourly.lock().unwrap_or_else(|e| e.into_inner());
        *h = v.into();
        self.hourly_cur.store(0, Ordering::Relaxed);
        self.hourly_cur_hour.store(0, Ordering::Release);
    }

    /// Stored hours plus the live current hour, oldest first, at most `HOURLY_BUCKETS`.
    fn hourly_buckets(&self) -> Vec<HourBucket> {
        let h = self.hourly.lock().unwrap_or_else(|e| e.into_inner());
        let mut d = h.clone();
        // Read under the lock: no roll-over can move these counts meanwhile.
        let cur = self.hourly_cur_hour.load(Ordering::Acquire);
        let packed = self.hourly_cur.load(Ordering::Relaxed);
        drop(h);
        if cur != 0 {
            push_hour(&mut d, cur, packed);
        }
        let mut v: Vec<HourBucket> = d.into();
        let keep = v.len().saturating_sub(HOURLY_BUCKETS);
        v.drain(..keep);
        v
    }

    /// Last 24 hours ending at the current hour, oldest first, zero-filled.
    pub fn hourly_series(&self) -> Vec<HourBucket> {
        let now_h = unix_now() / 3600;
        let start = now_h + 1 - HOURLY_BUCKETS as u64;
        let mut out: Vec<HourBucket> = (start..=now_h)
            .map(|hour| HourBucket {
                hour,
                total: 0,
                blocked: 0,
            })
            .collect();
        for b in self.hourly_buckets() {
            if b.hour >= start && b.hour <= now_h {
                out[(b.hour - start) as usize] = b;
            }
        }
        out
    }

    pub fn record_app_hit(&self, uid: u32, blocked: bool) {
        if uid == 0 {
            return;
        }
        self.dirty.store(true, Ordering::Relaxed);
        if let Ok(mut map) = self.app_stats.lock() {
            if let Some(entry) = map.get_mut(&uid) {
                entry.1 += 1;
                if blocked {
                    entry.0 += 1;
                }
            } else if map.len() < 1024 {
                map.insert(uid, (if blocked { 1 } else { 0 }, 1));
            }
        }
    }

    pub fn top_apps(&self, top_n: usize) -> Vec<AppStatEntry> {
        if let Ok(map) = self.app_stats.lock() {
            let mut items: Vec<AppStatEntry> = map
                .iter()
                .map(|(&uid, &(blocked, total))| AppStatEntry {
                    uid,
                    blocked,
                    total,
                })
                .collect();
            items.sort_by(|a, b| {
                b.total
                    .cmp(&a.total)
                    .then_with(|| b.blocked.cmp(&a.blocked))
                    .then_with(|| a.uid.cmp(&b.uid))
            });
            items.truncate(top_n);
            items
        } else {
            Vec::new()
        }
    }

    /// Count of plaintext-fallback answers since daemon start.
    pub fn record_dns_plain_fallback(&self) {
        self.dns_plain_fallbacks.fetch_add(1, Ordering::Relaxed);
    }

    fn bump_blocked_domain(&self, domain: &str) {
        if let Ok(mut map) = self.blocked_domains.lock() {
            if let Some(cnt) = map.get_mut(domain) {
                *cnt += 1;
            } else {
                if map.len() >= MAX_TRACKED_DOMAINS {
                    // Full: drop the lowest-count quarter (amortised O(1) per insert) instead of
                    // freezing "Top blocked" forever (review DNS #10).
                    prune_low_counts(&mut map, MAX_TRACKED_DOMAINS * 3 / 4);
                }
                map.insert(domain.to_string(), 1);
            }
        }
    }

    fn push_log(&self, entry: QueryLog) {
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= MAX_LOG_ENTRIES {
                logs.pop_front();
            }
            logs.push_back(entry);
        }
    }

    fn bump_app_domain(&self, uid: u32, domain: &str, blocked: bool, reason: Option<&str>) {
        if domain.is_empty() {
            return;
        }
        let now = unix_now();
        let Ok(mut all) = self.app_domains.lock() else {
            return;
        };
        if !all.contains_key(&uid) && all.len() >= MAX_APPS_WITH_DOMAINS {
            // Drop the app that was seen least recently.
            let oldest = all
                .iter()
                .map(|(u, m)| (*u, m.values().map(|d| d.last).max().unwrap_or(0)))
                .min_by_key(|(_, last)| *last)
                .map(|(u, _)| u);
            if let Some(o) = oldest {
                all.remove(&o);
            }
        }
        let map = all.entry(uid).or_default();
        if let Some(d) = map.get_mut(domain) {
            d.total += 1;
            if blocked {
                d.blocked += 1;
            }
            d.last = now;
            d.last_blocked = blocked;
            // Repeat lookups mostly keep their reason: no new string then.
            if d.reason.as_deref() != reason {
                d.reason = reason.map(|r| r.to_string());
            }
            return;
        }
        if map.len() >= MAX_DOMAINS_PER_APP {
            // Keep the busiest / newest three quarters.
            let mut items: Vec<(String, AppDomainStat)> = map.drain().collect();
            items.sort_by(|a, b| {
                b.1.total
                    .cmp(&a.1.total)
                    .then_with(|| b.1.last.cmp(&a.1.last))
            });
            items.truncate(MAX_DOMAINS_PER_APP * 3 / 4);
            map.extend(items);
        }
        map.insert(
            domain.to_string(),
            AppDomainStat {
                total: 1,
                blocked: blocked as u64,
                last: now,
                last_blocked: blocked,
                reason: reason.map(|r| r.to_string()),
            },
        );
    }

    /// Every domain one app looked up (merged, newest first), for the per-app log (issue #15).
    pub fn app_domains(&self, uid: u32) -> Vec<AppDomainRow> {
        let Ok(all) = self.app_domains.lock() else {
            return Vec::new();
        };
        let mut rows: Vec<AppDomainRow> = all
            .get(&uid)
            .map(|m| {
                m.iter()
                    .map(|(d, st)| AppDomainRow {
                        domain: d.clone(),
                        stat: st.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        rows.sort_by(|a, b| {
            b.stat
                .last
                .cmp(&a.stat.last)
                .then_with(|| b.stat.total.cmp(&a.stat.total))
        });
        rows
    }

    /// Apps that looked up `domain` (uid, total, blocked), busiest first.
    pub fn domain_apps(&self, domain: &str) -> Vec<(u32, u64, u64)> {
        let Ok(all) = self.app_domains.lock() else {
            return Vec::new();
        };
        let mut v: Vec<(u32, u64, u64)> = all
            .iter()
            .filter_map(|(u, m)| m.get(domain).map(|d| (*u, d.total, d.blocked)))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    }

    /// Unix time the current stats period started.
    pub fn stats_since(&self) -> u64 {
        self.stats_since.load(Ordering::Relaxed)
    }

    fn reset_summary_counters(&self, since: u64) {
        self.dns_total.store(0, Ordering::Relaxed);
        self.dns_blocked.store(0, Ordering::Relaxed);
        self.dns_cached.store(0, Ordering::Relaxed);
        self.https_total.store(0, Ordering::Relaxed);
        self.https_blocked.store(0, Ordering::Relaxed);
        self.dns_plain_fallbacks.store(0, Ordering::Relaxed);
        if let Ok(mut m) = self.blocked_domains.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.app_stats.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.country_stats.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.hourly.lock() {
            m.clear();
            self.hourly_cur.store(0, Ordering::Relaxed);
        }
        self.stats_since.store(since, Ordering::Relaxed);
        self.sync_live_counters();
        LAST_PROP_STATE.store(u64::MAX, Ordering::Relaxed);
        self.dirty.store(true, Ordering::Relaxed);
        self.full_save_soon.store(true, Ordering::Relaxed);
    }

    /// Reset the dashboard statistics (issue #15): totals, 24 h chart, top blocked domains,
    /// active apps ranking, countries and the per-app domain tables. The query log is kept
    /// (it has its own Clear button).
    pub fn reset_stats(&self) {
        if let Ok(mut m) = self.app_domains.lock() {
            m.clear();
        }
        self.reset_summary_counters(unix_now());
    }

    /// Forget one app: its ranking entry, its domain table and its log entries.
    pub fn reset_app(&self, uid: u32) {
        if let Ok(mut m) = self.app_stats.lock() {
            m.remove(&uid);
        }
        if let Ok(mut m) = self.app_domains.lock() {
            m.remove(&uid);
        }
        if let Ok(mut l) = self.logs.lock() {
            l.retain(|e| e.uid != Some(uid));
        }
        self.dirty.store(true, Ordering::Relaxed);
        self.full_save_soon.store(true, Ordering::Relaxed);
    }

    /// Stats retention (issue #15). `days == 0` keeps everything. Otherwise log entries and
    /// per-app domains older than `days` are dropped, and the aggregated dashboard numbers
    /// (totals, rankings, countries) restart once the current period is older than `days`.
    /// Returns true when something was removed.
    pub fn apply_retention(&self, days: u32) -> bool {
        self.apply_retention_at(days, unix_now())
    }

    pub fn apply_retention_at(&self, days: u32, now: u64) -> bool {
        if days == 0 {
            return false;
        }
        let horizon = now.saturating_sub(days as u64 * 86_400);
        let mut changed = false;
        if let Ok(mut l) = self.logs.lock() {
            let before = l.len();
            l.retain(|e| e.timestamp >= horizon);
            changed |= l.len() != before;
        }
        if let Ok(mut all) = self.app_domains.lock() {
            for m in all.values_mut() {
                let before = m.len();
                m.retain(|_, d| d.last >= horizon);
                changed |= m.len() != before;
            }
            all.retain(|_, m| !m.is_empty());
        }
        if self.stats_since.load(Ordering::Relaxed) < horizon {
            self.reset_summary_counters(now);
            changed = true;
        }
        if changed {
            self.dirty.store(true, Ordering::Relaxed);
            self.full_save_soon.store(true, Ordering::Relaxed);
        }
        changed
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn recent_logs(&self, limit: usize) -> Vec<QueryLog> {
        let cap = limit.min(MAX_LOG_ENTRIES);
        if let Ok(logs) = self.logs.lock() {
            logs.iter().rev().take(cap).cloned().collect()
        } else {
            Vec::new()
        }
    }

    pub fn clear_logs(&self) {
        self.dirty.store(true, Ordering::Relaxed);
        self.full_save_soon.store(true, Ordering::Relaxed);
        if let Ok(mut logs) = self.logs.lock() {
            logs.clear();
        }
    }

    pub fn top_blocked(&self, top_n: usize) -> Vec<DomainCount> {
        if let Ok(map) = self.blocked_domains.lock() {
            // Group subdomains under their registrable (eTLD+1) domain so
            // ad.example.com / track.example.com roll into one "example.com" row.
            let mut grouped: HashMap<String, (u64, u32)> = HashMap::new();
            for (d, &c) in map.iter() {
                let base = registrable_domain(d);
                let e = grouped.entry(base).or_insert((0u64, 0u32));
                e.0 += c;
                e.1 += 1;
            }
            let mut items: Vec<DomainCount> = grouped
                .into_iter()
                .map(|(domain, (count, subs))| DomainCount {
                    domain,
                    count,
                    subdomains: if subs > 1 { Some(subs) } else { None },
                })
                .collect();
            items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
            items.truncate(top_n);
            items
        } else {
            Vec::new()
        }
    }

    pub fn snapshot(&self, top_n: usize) -> StatsSnapshot {
        let dns_total = self.dns_total.load(Ordering::Relaxed);
        let dns_blocked = self.dns_blocked.load(Ordering::Relaxed);
        let dns_cached = self.dns_cached.load(Ordering::Relaxed);
        let https_total = self.https_total.load(Ordering::Relaxed);
        let https_blocked = self.https_blocked.load(Ordering::Relaxed);
        let total = dns_total + https_total;
        let blocked = dns_blocked + https_blocked;
        let block_rate_pct = if total > 0 {
            ((blocked as f64) * 1000.0 / (total as f64)).round() / 10.0
        } else {
            0.0
        };

        StatsSnapshot {
            dns_total,
            dns_blocked,
            dns_cached,
            https_total,
            https_blocked,
            block_rate_pct,
            rss_kb: process_rss_kb(),
            uptime_secs: self.uptime_secs(),
            top_blocked: self.top_blocked(top_n),
            top_apps: self.top_apps(top_n),
            top_countries: self.top_countries(8),
            hourly: self.hourly_series(),
            dns_plain_fallbacks: self.dns_plain_fallbacks.load(Ordering::Relaxed),
            stats_since: self.stats_since.load(Ordering::Relaxed),
        }
    }

    pub fn record_country(&self, ip: Option<std::net::IpAddr>, domain: &str) {
        let code = resolve_country_code(ip, domain);
        self.dirty.store(true, Ordering::Relaxed);
        if let Ok(mut map) = self.country_stats.lock() {
            if let Some(cnt) = map.get_mut(code) {
                *cnt += 1;
            } else if map.len() < 64 {
                map.insert(code.to_string(), 1);
            }
        }
    }

    pub fn top_countries(&self, top_n: usize) -> Vec<CountryStat> {
        let Ok(map) = self.country_stats.lock() else {
            return Vec::new();
        };
        let mut items: Vec<CountryStat> = map
            .iter()
            .map(|(code, &count)| {
                let (name, flag) = country_meta(code);
                CountryStat {
                    code: code.clone(),
                    name: name.to_string(),
                    flag: flag.to_string(),
                    count,
                }
            })
            .collect();
        items.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.code.cmp(&b.code)));
        items.truncate(top_n);
        items
    }
}

fn country_meta(code: &str) -> (&'static str, &'static str) {
    match code {
        "US" => ("United States", "🇺🇸"),
        "DE" => ("Germany", "🇩🇪"),
        "NL" => ("Netherlands", "🇳🇱"),
        "GB" => ("United Kingdom", "🇬🇧"),
        "SE" => ("Sweden", "🇸🇪"),
        "FR" => ("France", "🇫🇷"),
        "IE" => ("Ireland", "🇮🇪"),
        "SG" => ("Singapore", "🇸🇬"),
        "JP" => ("Japan", "🇯🇵"),
        "PK" => ("Pakistan", "🇵🇰"),
        "IN" => ("India", "🇮🇳"),
        "CA" => ("Canada", "🇨🇦"),
        "AU" => ("Australia", "🇦🇺"),
        "BR" => ("Brazil", "🇧🇷"),
        "KR" => ("South Korea", "🇰🇷"),
        "CN" => ("China", "🇨🇳"),
        "RU" => ("Russia", "🇷🇺"),
        "FI" => ("Finland", "🇫🇮"),
        "CH" => ("Switzerland", "🇨🇭"),
        _ => ("United States", "🇺🇸"),
    }
}

fn resolve_country_code(ip: Option<std::net::IpAddr>, domain: &str) -> &'static str {
    let lower = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(tld) = lower.rsplit('.').next() {
        match tld {
            "se" => return "SE",
            "pk" => return "PK",
            "uk" => return "GB",
            "de" => return "DE",
            "nl" => return "NL",
            "fr" => return "FR",
            "ie" => return "IE",
            "sg" => return "SG",
            "jp" => return "JP",
            "in" => return "IN",
            "ca" => return "CA",
            "au" => return "AU",
            "br" => return "BR",
            "kr" => return "KR",
            "cn" => return "CN",
            "ru" => return "RU",
            "fi" => return "FI",
            "ch" => return "CH",
            _ => {}
        }
    }
    if let Some(std::net::IpAddr::V4(v4)) = ip {
        let [a, b, _, _] = v4.octets();
        // Hetzner Finland / Germany
        if (a == 95 && (b == 216 || b == 217))
            || (a == 65 && (b == 108 || b == 109))
            || (a == 135 && b == 181)
        {
            return "FI";
        }
        if (a == 116 && (b == 202 || b == 203))
            || (a == 138 && b == 201)
            || (a == 144 && b == 76)
            || (a == 148 && b == 251)
            || (a == 157 && b == 90)
            || (a == 159 && b == 69)
            || (a == 162 && b == 55)
            || (a == 167 && b == 235)
            || (a == 168 && b == 119)
            || (a == 176 && b == 9)
            || (a == 188 && b == 40)
            || (a == 195 && b == 201)
            || (a == 213 && (b == 133 || b == 239))
            || (a == 49 && (b == 12 || b == 13))
            || (a == 5 && b == 9)
            || (a == 78 && b == 46)
            || (a == 88 && (b == 99 || b == 198))
            || (a == 94 && b == 130)
            // AWS eu-central-1 (Frankfurt)
            || (a == 3 && (64..=79).contains(&b))
            || (a == 18 && (156..=199).contains(&b))
            || (a == 52 && (b == 28 || b == 29 || b == 57 || b == 58 || b == 59))
        {
            return "DE";
        }
        // OVH France / Canada
        if (a == 192 && b == 99)
            || (a == 198 && (b == 27 || b == 50))
            || (a == 142 && b == 44)
            || (a == 144 && b == 217)
            || (a == 149 && b == 56)
            || (a == 158 && b == 69)
            || (a == 167 && b == 114)
            || (a == 51 && (b == 79 || b == 161 || b == 222))
        {
            return "CA";
        }
        if (a == 51 && matches!(b, 38 | 68 | 75 | 77 | 83 | 89 | 91))
            || (a == 54 && matches!(b, 36..=38))
            || (a == 137 && b == 74)
            || (a == 145 && b == 239)
            || (a == 147 && b == 135)
            || (a == 151 && b == 80)
            || (a == 164 && b == 132)
            || (a == 176 && b == 31)
            || (a == 178 && (b == 32 || b == 33))
            || (a == 188 && b == 165)
            || (a == 193 && b == 70)
            || (a == 213 && b == 32)
            || (a == 5 && (b == 135 || b == 196))
            || (a == 37 && (b == 59 || b == 187))
            || (a == 46 && b == 105)
            || (a == 91 && (b == 121 || b == 134))
        {
            return "FR";
        }
        // AWS eu-west-1 (Ireland)
        if (a == 34 && (240..=255).contains(&b))
            || (a == 52 && matches!(b, 16..=21 | 30 | 31))
            || (a == 54 && matches!(b, 72..=78 | 154 | 155 | 170 | 171 | 194 | 195 | 228 | 229))
            || (a == 18 && (200..=203).contains(&b))
        {
            return "IE";
        }
        // AWS ap-southeast-1 (Singapore)
        if (a == 13 && (b == 228 || b == 229 || b == 250 || b == 251))
            || (a == 52 && (74..=77).contains(&b))
            || (a == 54 && matches!(b, 169 | 179 | 251 | 254 | 255))
        {
            return "SG";
        }
        // AWS ap-northeast-1 (Tokyo)
        if (a == 13 && ((112..=115).contains(&b) || b == 230 || b == 231))
            || (a == 52 && (b == 68 || b == 69 || (192..=199).contains(&b)))
            || (a == 54 && matches!(b, 64 | 65 | 92 | 178 | 199 | 238 | 248..=250))
        {
            return "JP";
        }
        // AWS ap-southeast-2 (Sydney)
        if (a == 13 && (b == 210 || b == 211))
            || (a == 52 && (62..=65).contains(&b))
            || (a == 54 && matches!(b, 66 | 79 | 153 | 206 | 252 | 253))
        {
            return "AU";
        }
        // AWS ap-south-1 (Mumbai)
        if (a == 13 && (b == 126 || b == 127 || (232..=235).contains(&b))) || (a == 52 && b == 66) {
            return "IN";
        }
        // AWS sa-east-1 (Sao Paulo)
        if (a == 18 && (228..=231).contains(&b))
            || (a == 52 && b == 67)
            || (a == 54 && matches!(b, 94 | 207 | 232 | 233))
        {
            return "BR";
        }
        // AWS ap-northeast-2 (Seoul)
        if (a == 13 && (b == 124 || b == 125))
            || (a == 52 && (b == 78 || b == 79))
            || (a == 15 && (b == 164 || b == 165))
        {
            return "KR";
        }
        // Major US CDNs / clouds (Google, Cloudflare, Meta, Fastly, Akamai, Microsoft, GitHub)
        if (a == 142 && (b == 250 || b == 251))
            || (a == 172 && (b == 217 || b == 253 || (64..=71).contains(&b)))
            || (a == 216 && b == 58)
            || (a == 74 && b == 125)
            || (a == 173 && b == 194)
            || (a == 108 && b == 177)
            || (a == 104 && ((16..=31).contains(&b) || (64..=127).contains(&b)))
            || (a == 1 && (b == 1 || b == 0))
            || (a == 157 && b == 240)
            || (a == 31 && b == 13)
            || (a == 151 && b == 101)
            || (a == 199 && b == 232)
            || (a == 23 && (192..=223).contains(&b))
            || (a == 185 && b == 199)
        {
            return "US";
        }
    }
    "US"
}

pub fn process_rss_kb() -> u64 {
    let raw = match std::fs::read_to_string("/proc/self/statm") {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let pages: u64 = raw
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions; -1 on error is handled below.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_bytes = if page_size > 0 {
        page_size as u64
    } else {
        4096
    };
    (pages * page_bytes) / 1024
}

/// Keep the `keep` highest-count entries (ties: lexicographically smallest name kept).
fn prune_low_counts(map: &mut HashMap<String, u64>, keep: usize) {
    if map.len() <= keep {
        return;
    }
    let mut items: Vec<(String, u64)> = map.drain().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(keep);
    map.extend(items);
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stats_counters_logs_and_top_blocked() {
        let stats = Stats::new();
        stats.record_dns("ads.example.com", true, false, Some("domain_rule"), 1);
        stats.record_dns("ads.example.com", true, false, Some("domain_rule"), 1);
        stats.record_dns("good.example.com", false, true, None, 0);
        stats.record_https("tracker.io", Some("/track.js"), true, Some("url_rule"), 3);

        let snap = stats.snapshot(5);
        assert_eq!(snap.dns_total, 3);
        assert_eq!(snap.dns_blocked, 2);
        assert_eq!(snap.dns_cached, 1);
        assert_eq!(snap.https_total, 1);
        assert_eq!(snap.https_blocked, 1);
        assert_eq!(snap.block_rate_pct, 75.0);
        assert_eq!(snap.top_blocked[0].domain, "example.com");
        assert_eq!(snap.top_blocked[0].count, 2);

        let logs = stats.recent_logs(10);
        assert_eq!(logs.len(), 4);
        assert_eq!(logs[0].domain, "tracker.io");

        stats.record_app_hit(10189, true);
        stats.record_app_hit(10189, false);
        stats.record_app_hit(10431, true);
        stats.record_app_hit(10431, true);
        let snap2 = stats.snapshot(5);
        assert_eq!(snap2.top_apps.len(), 2);
        assert_eq!(snap2.top_apps[0].uid, 10431);
        assert_eq!(snap2.top_apps[0].blocked, 2);
        assert_eq!(snap2.top_apps[0].total, 2);

        stats.record_country(Some("142.250.185.78".parse().unwrap()), "www.google.com");
        stats.record_country(Some("116.202.1.1".parse().unwrap()), "api.example.de");
        stats.record_country(None, "bank.example.pk");
        let snap3 = stats.snapshot(5);
        assert_eq!(snap3.top_countries.len(), 3);
        assert!(snap3
            .top_countries
            .iter()
            .any(|c| c.code == "DE" && c.count == 1));
        assert!(snap3
            .top_countries
            .iter()
            .any(|c| c.code == "PK" && c.count == 1));
    }

    #[test]
    fn test_stats_query_logging_disabled_keeps_counters_and_skips_log_ring() {
        let stats = Stats::new();
        assert!(stats.is_logging_enabled());
        stats.set_logging_enabled(false);
        assert!(!stats.is_logging_enabled());

        stats.record_dns("ads.example.com", true, false, Some("domain_rule"), 1);
        stats.record_https("tracker.io", Some("/t.js"), true, Some("url_rule"), 2);

        let snap = stats.snapshot(5);
        assert_eq!(snap.dns_total, 1);
        assert_eq!(snap.dns_blocked, 1);
        assert_eq!(snap.https_total, 1);
        assert_eq!(snap.https_blocked, 1);
        assert_eq!(snap.top_blocked.len(), 2);
        assert!(stats.recent_logs(10).is_empty());

        stats.set_logging_enabled(true);
        stats.record_dns("ok.example.com", false, true, None, 0);
        assert_eq!(stats.recent_logs(10).len(), 1);
    }

    #[test]
    fn test_record_sni_block_counts_logs_and_attributes_to_app() {
        let stats = Stats::new();
        stats.record_sni_block("ads.example.net", "sni_block", Some(10234));
        stats.record_sni_block("ads.example.net", "sni_block", Some(10234));
        // System UIDs are never attributed to an app.
        stats.record_sni_block("t.example.org", "app_rule", Some(1000));

        let snap = stats.snapshot(5);
        assert_eq!(snap.https_total, 3);
        assert_eq!(snap.https_blocked, 3);
        assert_eq!(snap.dns_total, 0);
        assert_eq!(snap.top_apps.len(), 1);
        assert_eq!(snap.top_apps[0].uid, 10234);
        assert_eq!(snap.top_apps[0].blocked, 2);

        let logs = stats.recent_logs(10);
        assert_eq!(logs.len(), 3);
        assert!(logs.iter().all(|l| l.kind == "sni" && l.blocked));
        assert_eq!(logs[0].uid, None);
        assert_eq!(logs[0].reason.as_deref(), Some("app_rule"));
        assert_eq!(logs[1].uid, Some(10234));

        let rows = stats.app_domains(10234);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].domain, "ads.example.net");
        assert_eq!(rows[0].stat.blocked, 2);
        assert_eq!(rows[0].stat.reason.as_deref(), Some("sni_block"));
        assert!(stats.app_domains(1000).is_empty());
    }
}

#[cfg(test)]
mod hourly_tests {
    use super::*;

    #[test]
    fn hourly_series_is_24_and_counts_current_hour() {
        let s = Stats::new();
        s.record_dns("ads.example.com", true, false, None, 1);
        s.record_dns("example.com", false, false, None, 1);
        let h = s.hourly_series();
        assert_eq!(h.len(), 24);
        let last = h.last().unwrap();
        assert_eq!(last.total, 2);
        assert_eq!(last.blocked, 1);
        assert!(h[..23].iter().all(|b| b.total == 0));
    }

    #[test]
    fn hourly_counts_stay_exact_across_threads() {
        let s = Stats::new();
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let s = s.clone();
                std::thread::spawn(move || {
                    for n in 0..2000 {
                        s.record_dns("t.example", (n + i) % 4 == 0, false, None, 0);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let total: u64 = s.hourly_series().iter().map(|b| b.total).sum();
        let blocked: u64 = s.hourly_series().iter().map(|b| b.blocked).sum();
        assert_eq!(total, 16_000);
        assert_eq!(blocked, 4_000);
    }

    #[test]
    fn hourly_loaded_current_hour_is_merged_and_history_capped() {
        let s = Stats::new();
        let now_h = unix_now() / 3600;
        let mut v: Vec<HourBucket> = (0..30)
            .map(|i| HourBucket {
                hour: now_h - 30 + i,
                total: 5,
                blocked: 1,
            })
            .collect();
        v.push(HourBucket {
            hour: now_h,
            total: 10,
            blocked: 3,
        });
        s.set_hourly(v);
        s.record_dns("a.example", true, false, None, 0);
        let b = s.hourly_buckets();
        assert_eq!(b.len(), HOURLY_BUCKETS);
        let last = b.last().unwrap();
        assert_eq!((last.hour, last.total, last.blocked), (now_h, 11, 4));
        let series = s.hourly_series();
        assert_eq!(series.len(), 24);
        assert_eq!(series[23].total, 11);
        assert_eq!(series[22].total, 5);
        // The counters snapshot carries the live hour too, and a reset clears it.
        assert_eq!(s.counters_snapshot(0).hourly.last().unwrap().total, 11);
        s.reset_stats();
        assert!(s.hourly_series().iter().all(|b| b.total == 0));
        s.record_dns("a.example", false, false, None, 0);
        assert_eq!(s.hourly_series()[23].total, 1);
    }

    #[test]
    fn push_hour_merges_same_hour_and_skips_empty() {
        let mut d = VecDeque::new();
        push_hour(&mut d, 7, 0);
        assert!(d.is_empty());
        push_hour(&mut d, 7, 3 | (1 << 32));
        push_hour(&mut d, 7, 2);
        push_hour(&mut d, 8, 1 | (1 << 32));
        assert_eq!(d.len(), 2);
        assert_eq!((d[0].total, d[0].blocked), (5, 1));
        assert_eq!((d[1].hour, d[1].total, d[1].blocked), (8, 1, 1));
        for h in 9..60 {
            push_hour(&mut d, h, 1);
        }
        assert_eq!(d.len(), HOURLY_BUCKETS);
        assert_eq!(d.back().unwrap().hour, 59);
    }

    #[test]
    fn https_urls_are_scrubbed_before_log_and_persist() {
        assert_eq!(
            sanitize_logged_url("https://accounts.example.com/oauth/cb?code=SECRET&state=x#frag"),
            "https://accounts.example.com/oauth/cb"
        );
        assert_eq!(
            sanitize_logged_url("https://user:pw@host.test/p?q=1"),
            "https://host.test/p"
        );
        assert_eq!(
            sanitize_logged_url("https://h.test/#access_token=abc"),
            "https://h.test/"
        );
        let long = format!("https://h.test/{}", "a".repeat(500));
        assert!(sanitize_logged_url(&long).chars().count() <= MAX_LOGGED_URL_CHARS + 1);

        let s = Stats::new();
        s.record_https(
            "h.test",
            Some("https://h.test/reset?token=TOPSECRET"),
            false,
            None,
            1,
        );
        let dir = std::env::temp_dir().join(format!("ihastats-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats.json");
        s.save_to_file(&path);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("TOPSECRET"));
        assert!(raw.contains("https://h.test/reset"));

        // An old stats.json with a full URL is scrubbed on load.
        let old = raw.replace(
            "https://h.test/reset",
            "https://h.test/reset?token=OLDSECRET",
        );
        std::fs::write(&path, old).unwrap();
        let s2 = Stats::load_from_file(&path);
        let logs = s2.recent_logs(10);
        assert_eq!(logs[0].url.as_deref(), Some("https://h.test/reset"));
        assert!(s2.save_if_dirty(&path));
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("OLDSECRET"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn top_blocked_keeps_tracking_new_domains_when_full() {
        let s = Stats::new();
        for _ in 0..5 {
            s.record_dns("hot.ads.test", true, false, None, 1);
        }
        for i in 0..(MAX_TRACKED_DOMAINS + 10) {
            s.record_dns(&format!("r{}.cdn{}.test", i, i), true, false, None, 1);
        }
        s.record_dns("brand-new.tracker.test", true, false, None, 1);
        s.record_dns("brand-new.tracker.test", true, false, None, 1);
        let map = s.blocked_domains.lock().unwrap();
        assert!(map.len() <= MAX_TRACKED_DOMAINS);
        assert_eq!(
            map.get("hot.ads.test"),
            Some(&5),
            "high counts survive pruning"
        );
        assert_eq!(
            map.get("brand-new.tracker.test"),
            Some(&2),
            "new names still tracked"
        );
    }

    #[test]
    fn issue15_per_app_domains_reset_and_retention() {
        let s = Stats::new();
        s.record_dns_for("a.example", false, false, None, 1, Some(10123));
        s.record_dns_for(
            "a.example",
            true,
            false,
            Some("domain_rule"),
            1,
            Some(10123),
        );
        s.record_dns_for("b.example", false, false, None, 1, Some(10123));
        s.record_dns_for("a.example", false, false, None, 1, Some(10456));
        s.record_dns_for("sys.example", false, false, None, 1, Some(0)); // root: no app table
        s.record_app_hit(10123, true);
        let rows = s.app_domains(10123);
        assert_eq!(rows.len(), 2);
        let a = rows.iter().find(|r| r.domain == "a.example").unwrap();
        assert_eq!(
            (a.stat.total, a.stat.blocked, a.stat.last_blocked),
            (2, 1, true)
        );
        assert_eq!(s.domain_apps("a.example").len(), 2);
        assert!(s.app_domains(0).is_empty());
        let logs = s.recent_logs(10);
        assert_eq!(logs.iter().filter(|l| l.uid == Some(10123)).count(), 3);
        assert_eq!(logs.iter().filter(|l| l.uid.is_none()).count(), 1);
        // JSON: uid only when known
        let j = serde_json::to_string(&logs).unwrap();
        assert!(j.contains("\"uid\":10123"));
        // reset one app
        s.reset_app(10456);
        assert!(s.app_domains(10456).is_empty());
        assert_eq!(s.domain_apps("a.example").len(), 1);
        // persist + reload keeps the per-app table and the period start
        let path = std::env::temp_dir().join(format!("iha_stats15_{}.json", std::process::id()));
        s.save_to_file(&path);
        let s2 = Stats::load_from_file(&path);
        assert_eq!(s2.app_domains(10123).len(), 2);
        assert_eq!(s2.stats_since(), s.stats_since());
        let _ = std::fs::remove_file(&path);
        // retention: entries older than N days go, totals restart when the period is older
        let now = unix_now();
        assert!(
            !s.apply_retention_at(0, now + 400 * 86_400),
            "0 = keep forever"
        );
        assert!(s.apply_retention_at(7, now + 8 * 86_400));
        assert!(s.app_domains(10123).is_empty());
        assert!(s.recent_logs(10).is_empty());
        assert_eq!(s.snapshot(5).dns_total, 0);
        assert!(s.top_apps(5).is_empty());
        assert_eq!(s.stats_since(), now + 8 * 86_400);
        // full reset
        s.record_dns_for("c.example", true, false, None, 1, Some(10123));
        s.reset_stats();
        let snap = s.snapshot(5);
        assert_eq!((snap.dns_total, snap.dns_blocked), (0, 0));
        assert!(snap.top_blocked.is_empty() && snap.top_apps.is_empty());
        assert_eq!(s.recent_logs(10).len(), 1, "query log kept on stats reset");
    }

    #[test]
    fn plain_fallback_counter_in_snapshot() {
        let s = Stats::new();
        s.record_dns_plain_fallback();
        assert_eq!(s.snapshot(5).dns_plain_fallbacks, 1);
    }

    #[test]
    fn retention_rollover_keeps_recent_logs_and_atomic_save() {
        let s = Stats::new();
        let now = unix_now();
        s.stats_since
            .store(now.saturating_sub(10 * 86_400), Ordering::Relaxed);
        s.record_dns_for("fresh.example", true, false, None, 1, Some(10234));
        assert!(s.apply_retention_at(7, now));
        assert_eq!(s.snapshot(5).dns_total, 0);
        assert_eq!(s.recent_logs(10).len(), 1);
        assert_eq!(s.app_domains(10234).len(), 1);

        let dir = std::env::temp_dir().join(format!("iha_stats_atomic_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats.json");
        let mut handles = Vec::new();
        for _ in 0..4 {
            let st = s.clone();
            let p = path.clone();
            handles.push(std::thread::spawn(move || st.save_to_file(&p)));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(path.exists());
        let left_tmp = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!left_tmp);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn counters_file_is_small_and_newer_counters_win_on_load() {
        let dir = std::env::temp_dir().join(format!("iha_stats_counters_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("stats.json");
        let s = Stats::new();
        s.record_dns_for(
            "ads.example",
            true,
            false,
            Some("domain_rule"),
            1,
            Some(10123),
        );
        s.save_to_file(&path);
        assert!(counters_file_for(&path).is_file());
        // Nothing moved: no counters write.
        assert!(!s.save_counters_if_changed(&path));
        for _ in 0..5 {
            s.record_dns_for("ok.example", false, false, None, 1, None);
        }
        // Force the counters file to look newer than the full file.
        let mut full: StatsPersist =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        full.saved_at -= 10;
        std::fs::write(&path, serde_json::to_vec(&full).unwrap()).unwrap();
        assert!(s.save_counters_if_changed(&path));
        let small = std::fs::read_to_string(counters_file_for(&path)).unwrap();
        assert!(
            !small.contains("ads.example"),
            "maps stay out of the counters file"
        );
        let loaded = Stats::load_from_file(&path);
        assert_eq!(loaded.dns_total.load(Ordering::Relaxed), 6);
        assert_eq!(loaded.dns_blocked.load(Ordering::Relaxed), 1);
        assert!(loaded
            .top_blocked(5)
            .iter()
            .any(|d| d.domain.contains("ads.example")));
        // An older counters file never overrides a newer full save.
        let mut c: StatsCounters = serde_json::from_str(&small).unwrap();
        c.saved_at = 1;
        c.dns_total = 999;
        std::fs::write(counters_file_for(&path), serde_json::to_vec(&c).unwrap()).unwrap();
        assert_eq!(
            Stats::load_from_file(&path)
                .dns_total
                .load(Ordering::Relaxed),
            1
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resets_ask_for_a_prompt_full_save() {
        let s = Stats::new();
        assert!(!s.take_full_save_soon());
        s.reset_stats();
        assert!(s.take_full_save_soon());
        assert!(!s.take_full_save_soon());
        s.clear_logs();
        assert!(s.take_full_save_soon());
    }
}

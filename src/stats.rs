use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 500;
const MAX_TRACKED_DOMAINS: usize = 4096;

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
    /// "dns" or "https"
    pub kind: String,
    pub domain: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub blocked: bool,
    pub cached: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub latency_ms: u32,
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
    pub logs: Vec<QueryLog>,
    pub saved_at: u64,
}

/// Path of the persisted stats file (inside the module data dir, survives updates).
pub fn stats_file() -> std::path::PathBuf {
    crate::config::data_dir().join("stats.json")
}

pub struct Stats {
    pub dns_total: AtomicU64,
    pub dns_blocked: AtomicU64,
    pub dns_cached: AtomicU64,
    pub https_total: AtomicU64,
    pub https_blocked: AtomicU64,
    dirty: AtomicBool,
    started_at: Instant,
    logs: Mutex<VecDeque<QueryLog>>,
    blocked_domains: Mutex<HashMap<String, u64>>,
    app_stats: Mutex<HashMap<u32, (u64, u64)>>,
}

impl Stats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            dns_total: AtomicU64::new(0),
            dns_blocked: AtomicU64::new(0),
            dns_cached: AtomicU64::new(0),
            https_total: AtomicU64::new(0),
            https_blocked: AtomicU64::new(0),
            dirty: AtomicBool::new(false),
            started_at: Instant::now(),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            blocked_domains: Mutex::new(HashMap::new()),
            app_stats: Mutex::new(HashMap::new()),
        })
    }

    /// Load persisted counters/domain counts/logs so stats survive updates and restarts.
    pub fn load_from_file(path: &std::path::Path) -> Arc<Self> {
        let s = Self::new();
        if let Ok(raw) = std::fs::read_to_string(path) {
            if let Ok(p) = serde_json::from_str::<StatsPersist>(&raw) {
                s.dns_total.store(p.dns_total, Ordering::Relaxed);
                s.dns_blocked.store(p.dns_blocked, Ordering::Relaxed);
                s.dns_cached.store(p.dns_cached, Ordering::Relaxed);
                s.https_total.store(p.https_total, Ordering::Relaxed);
                s.https_blocked.store(p.https_blocked, Ordering::Relaxed);
                if let Ok(mut map) = s.blocked_domains.lock() {
                    *map = p.blocked_domains;
                }
                if let Ok(mut amap) = s.app_stats.lock() {
                    *amap = p.app_stats;
                }
                if let Ok(mut logs) = s.logs.lock() {
                    *logs = p.logs.into();
                }
            }
        }
        s
    }

    /// Write stats to disk only when new queries/logs were recorded since the last flush.
    pub fn save_if_dirty(&self, path: &std::path::Path) -> bool {
        if !self.dirty.swap(false, Ordering::Relaxed) {
            return false;
        }
        self.save_to_file(path);
        true
    }

    /// Atomically write current stats to disk (tmp file + rename).
    pub fn save_to_file(&self, path: &std::path::Path) {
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
            app_stats: self
                .app_stats
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default(),
            logs: self
                .logs
                .lock()
                .map(|l| l.iter().cloned().collect())
                .unwrap_or_default(),
            saved_at: unix_now(),
        };
        if let Ok(bytes) = serde_json::to_vec(&persist) {
            let tmp = path.with_extension("json.tmp");
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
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
        config: &tokio::sync::RwLock<crate::config::Config>,
        filter: &crate::filter::FilterEngine,
    ) {
        let now = unix_now();
        if now.saturating_sub(LAST_PROP_REFRESH.load(Ordering::Relaxed)) < 25 {
            return;
        }
        LAST_PROP_REFRESH.store(now, Ordering::Relaxed);
        let (enabled, mitm) = {
            let c = config.read().await;
            (c.enabled, c.https_mitm_enabled)
        };
        let rules = filter.stats().total_rules;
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

    pub fn record_dns(
        &self,
        domain: &str,
        blocked: bool,
        cached: bool,
        reason: Option<&str>,
        latency_ms: u32,
    ) {
        self.dirty.store(true, Ordering::Relaxed);
        self.dns_total.fetch_add(1, Ordering::Relaxed);
        if blocked {
            self.dns_blocked.fetch_add(1, Ordering::Relaxed);
            self.bump_blocked_domain(domain);
        }
        if cached {
            self.dns_cached.fetch_add(1, Ordering::Relaxed);
        }
        self.push_log(QueryLog {
            timestamp: unix_now(),
            kind: "dns".to_string(),
            domain: domain.to_string(),
            url: None,
            blocked,
            cached,
            reason: reason.map(|s| s.to_string()),
            latency_ms,
        });
    }

    pub fn record_https(
        &self,
        domain: &str,
        url: Option<&str>,
        blocked: bool,
        reason: Option<&str>,
        latency_ms: u32,
    ) {
        self.dirty.store(true, Ordering::Relaxed);
        self.https_total.fetch_add(1, Ordering::Relaxed);
        if blocked {
            self.https_blocked.fetch_add(1, Ordering::Relaxed);
            self.bump_blocked_domain(domain);
        }
        self.push_log(QueryLog {
            timestamp: unix_now(),
            kind: "https".to_string(),
            domain: domain.to_string(),
            url: url.map(|s| s.to_string()),
            blocked,
            cached: false,
            reason: reason.map(|s| s.to_string()),
            latency_ms,
        });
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
                b.blocked
                    .cmp(&a.blocked)
                    .then_with(|| b.total.cmp(&a.total))
                    .then_with(|| a.uid.cmp(&b.uid))
            });
            items.truncate(top_n);
            items
        } else {
            Vec::new()
        }
    }

    fn bump_blocked_domain(&self, domain: &str) {
        if let Ok(mut map) = self.blocked_domains.lock() {
            if let Some(cnt) = map.get_mut(domain) {
                *cnt += 1;
            } else if map.len() < MAX_TRACKED_DOMAINS {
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
        }
    }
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
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_bytes = if page_size > 0 { page_size as u64 } else { 4096 };
    (pages * page_bytes) / 1024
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
    }
}

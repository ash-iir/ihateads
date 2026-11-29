use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_LOG_ENTRIES: usize = 500;
const MAX_TRACKED_DOMAINS: usize = 4096;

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
}

pub struct Stats {
    pub dns_total: AtomicU64,
    pub dns_blocked: AtomicU64,
    pub dns_cached: AtomicU64,
    pub https_total: AtomicU64,
    pub https_blocked: AtomicU64,
    started_at: Instant,
    logs: Mutex<VecDeque<QueryLog>>,
    blocked_domains: Mutex<HashMap<String, u64>>,
}

impl Stats {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            dns_total: AtomicU64::new(0),
            dns_blocked: AtomicU64::new(0),
            dns_cached: AtomicU64::new(0),
            https_total: AtomicU64::new(0),
            https_blocked: AtomicU64::new(0),
            started_at: Instant::now(),
            logs: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            blocked_domains: Mutex::new(HashMap::new()),
        })
    }

    pub fn record_dns(
        &self,
        domain: &str,
        blocked: bool,
        cached: bool,
        reason: Option<&str>,
        latency_ms: u32,
    ) {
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
        if let Ok(mut logs) = self.logs.lock() {
            logs.clear();
        }
    }

    pub fn top_blocked(&self, top_n: usize) -> Vec<DomainCount> {
        if let Ok(map) = self.blocked_domains.lock() {
            let mut items: Vec<DomainCount> = map
                .iter()
                .map(|(d, &c)| DomainCount {
                    domain: d.clone(),
                    count: c,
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
        assert_eq!(snap.top_blocked[0].domain, "ads.example.com");
        assert_eq!(snap.top_blocked[0].count, 2);

        let logs = stats.recent_logs(10);
        assert_eq!(logs.len(), 4);
        assert_eq!(logs[0].domain, "tracker.io");
    }
}


//! Automatic selection only runs for explicitly selected, encrypted providers.
//! It never edits the saved resolver or sends benchmark traffic around a VPN.
use super::{BenchmarkResult, BENCH_DOMAINS, BENCH_PROVIDERS};
use crate::{
    config::{Config, SharedConfig},
    list_schedule::{self, NetType},
    stats::unix_now,
};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(PartialEq, Clone)]
struct Selection {
    mode: String,
    ids: Vec<String>,
}

fn selection(cfg: &Config) -> Option<Selection> {
    if !cfg.enabled || cfg.proxy.enabled || !matches!(cfg.upstream_mode.as_str(), "doh" | "dot") {
        return None;
    }
    let ids = cfg.extra.get("automatic_dns")?.as_array()?;
    let ids = BENCH_PROVIDERS
        .iter()
        .filter(|p| ids.iter().any(|id| id.as_str() == Some(p.id)))
        .map(|p| p.id.into())
        .collect::<Vec<_>>();
    (ids.len() >= 2).then(|| Selection {
        mode: cfg.upstream_mode.clone(),
        ids,
    })
}

struct Race {
    for_settings: Selection,
    endpoint: String,
    net: NetType,
    history: Vec<Value>,
}
static LAST: Mutex<Option<Race>> = Mutex::new(None);

pub fn endpoint(cfg: &Config) -> String {
    if let Some(key) = selection(cfg) {
        let last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = last.as_ref().filter(|r| r.for_settings == key) {
            return r.endpoint.clone();
        }
    }
    cfg.upstream_dns.clone()
}
pub fn info(cfg: &Config) -> Value {
    if let Some(key) = selection(cfg) {
        let last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(r) = last.as_ref().filter(|r| r.for_settings == key) {
            return json!({"selected":r.endpoint,"network":r.net,"history":r.history});
        }
    }
    json!({})
}
fn best(rows: &[BenchmarkResult]) -> Option<&BenchmarkResult> {
    rows.iter()
        .filter(|r| r.ok && r.samples >= 2)
        .min_by_key(|r| {
            (
                BENCH_DOMAINS.len().saturating_sub(r.samples),
                r.avg_ms
                    .saturating_add(r.max_ms.saturating_sub(r.min_ms) / 4),
            )
        })
}
pub fn spawn(config: SharedConfig) {
    tokio::spawn(crate::supervise("dns-choice", move || {
        watch(config.clone())
    }));
}
async fn watch(config: SharedConfig) {
    let mut events = crate::config::config_saved_events();
    let mut previous = None;
    let mut due = Instant::now();
    loop {
        let current = selection(&*config.read().await);
        if let Some(choice) = current {
            let net = list_schedule::active_net_type().await;
            let same = previous.as_ref() == Some(&(choice.clone(), net));
            if !same || Instant::now() >= due {
                if selection(&*config.read().await) != Some(choice.clone()) {
                    continue;
                }
                let rows = super::run_dns_benchmark(&choice.mode, Some(&choice.ids)).await;
                let selected = best(&rows);
                let cfg = config.write().await;
                if selection(&cfg) != Some(choice.clone()) {
                    continue;
                }
                let retry = selected.is_none();
                let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
                let mut history = last
                    .take()
                    .filter(|r| r.for_settings == choice)
                    .map(|r| r.history)
                    .unwrap_or_default();
                let endpoint = selected
                    .map(|r| r.endpoint.clone())
                    .unwrap_or_else(|| cfg.upstream_dns.clone());
                history.insert(0,json!({"time":unix_now(),"network":net,"selected":selected.map(|r|&r.name),"results":rows,"probes":BENCH_DOMAINS.len()}));
                history.truncate(8);
                *last = Some(Race {
                    for_settings: choice.clone(),
                    net,
                    endpoint,
                    history,
                });
                drop(last);
                // Dropping the config write guard invalidates the DNS snapshot.
                drop(cfg);
                crate::dns::clear_tls_pool();
                previous = Some((choice, net));
                due = Instant::now() + Duration::from_secs(if retry { 120 } else { 1800 });
            }
            tokio::select! {
            _=tokio::time::sleep(Duration::from_secs(60))=>{},
            result=events.changed()=>if result.is_err(){break}
            }
        } else {
            previous = None;
            *LAST.lock().unwrap_or_else(|e| e.into_inner()) = None;
            if events.changed().await.is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn opt_in_encrypted_only_and_no_tunnel() {
        let mut cfg = Config::default();
        assert!(selection(&cfg).is_none());
        cfg.extra.insert(
            "automatic_dns".into(),
            json!(["google", "quad9", "quad9", "not-a-resolver"]),
        );
        assert_eq!(selection(&cfg).unwrap().ids.len(), 2);
        cfg.proxy.enabled = true;
        assert!(selection(&cfg).is_none());
        cfg.proxy.enabled = false;
        cfg.upstream_mode = "plain".into();
        assert!(selection(&cfg).is_none());
    }
    #[test]
    fn loss_before_speed() {
        let r = |samples, avg_ms| BenchmarkResult {
            id: String::new(),
            name: String::new(),
            endpoint: String::new(),
            avg_ms,
            min_ms: 1,
            max_ms: avg_ms,
            samples,
            ok: true,
            recommended: false,
        };
        assert_eq!(best(&[r(2, 2), r(3, 12)]).unwrap().avg_ms, 12);
        assert!(best(&[r(1, 1)]).is_none());
    }
}

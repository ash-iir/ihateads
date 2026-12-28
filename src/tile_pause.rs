//! Daemon-owned expiration for the Android controls. Restore even if the app stops,
//! the UI closes or the daemon restarts. A later manual choice takes precedence.
use crate::config::{Config, FirewallRule, SharedConfig};
use crate::stats::unix_now;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::time::Duration;

static WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();
const KEY: &str = "companion_timers_v1";

#[derive(Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct Timers {
    resume: u64,
    rules: Vec<(u64, FirewallRule)>,
}

impl Timers {
    fn read(cfg: &Config) -> Self {
        cfg.extra
            .get(KEY)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default()
    }

    fn set(self, cfg: &mut Config) {
        if self.resume == 0 && self.rules.is_empty() {
            cfg.extra.remove(KEY);
        } else {
            cfg.extra.insert(KEY.into(), json!(self));
        }
    }

    fn restore(&mut self, cfg: &mut Config, now: u64, owner: impl Fn(u32) -> Option<String>) {
        if self.resume != 0 && !active(self.resume, now) {
            cfg.enabled = true;
            self.resume = 0;
        }
        self.rules.retain(|(end, rule)| {
            if active(*end, now) {
                return true;
            }
            // Never install a stale rule on a different application after UID reuse.
            if cfg.firewall_rules.iter().any(|r| r.uid == rule.uid)
                || !(10_000..20_000).contains(&rule.uid)
                || rule.pkg.is_empty()
            {
                return false;
            }
            match owner(rule.uid) {
                // A failed read during startup must not discard the saved rule.
                None => return true,
                Some(pkg) if pkg == rule.pkg => cfg.firewall_rules.push(rule.clone()),
                _ => {}
            }
            false
        });
    }
}

fn active(end: u64, now: u64) -> bool {
    end > now && end.saturating_sub(now) <= 900
}

/// None cancels the master timer. A UID cancels its own temporary grant.
pub(crate) fn cancel(cfg: &mut Config, uid: Option<u32>) {
    if !cfg.extra.contains_key(KEY) {
        return;
    }
    let mut t = Timers::read(cfg);
    if let Some(uid) = uid {
        t.rules.retain(|(_, r)| r.uid != uid);
    } else {
        t.resume = 0;
    }
    t.set(cfg);
}

pub(crate) fn changed(cfg: &mut Config, val: &Value, ops: &Map<String, Value>) {
    if val.get("enabled").is_some() {
        cancel(cfg, None);
    }
    if let Some(uid) = ops
        .get("firewall_set")
        .and_then(|r| r.get("uid"))
        .and_then(Value::as_u64)
    {
        cancel(cfg, Some(uid as u32));
    }
}

#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Pause {
        minutes: u64,
    },
    Access {
        uid: u32,
        package: String,
        minutes: u64,
    },
}

fn edit(
    cfg: &mut Config,
    request: Request,
    now: u64,
    owner: Option<String>,
) -> Result<u64, &'static str> {
    let mut t = Timers::read(cfg);
    let end = match request {
        Request::Pause {
            minutes: m @ (5 | 15),
        } => {
            if cfg.proxy.enabled && cfg.proxy.kill_switch {
                return Err("Kill switch is active");
            }
            if !cfg.enabled && !active(t.resume, now) {
                return Err("Protection already off");
            }
            t.resume = now + m * 60;
            cfg.enabled = false;
            t.resume
        }
        Request::Access {
            uid,
            package,
            minutes: m @ (5 | 10 | 15),
        } if (10_000..20_000).contains(&uid) && owner.as_ref() == Some(&package) => {
            if !cfg.enabled || t.rules.len() >= 32 || t.rules.iter().any(|(_, r)| r.uid == uid) {
                return Err("Access timer unavailable");
            }
            let index = cfg
                .firewall_rules
                .iter()
                .position(|r| r.uid == uid && r.pkg == package && r.blocks_any())
                .ok_or("Block this app first")?;
            let rule = cfg.firewall_rules.remove(index);
            let until = now + m * 60;
            t.rules.push((until, rule));
            until
        }
        _ => return Err("Invalid duration or app"),
    };
    t.set(cfg);
    Ok(end)
}

// An empty string represents a missing or shared UID. Failure to read the package
// database is different from a successful lookup which confirms that an app is gone.
fn owners(uids: &[u32]) -> Option<BTreeMap<u32, String>> {
    let list = std::fs::read_to_string("/data/system/packages.list").ok()?;
    if list.trim().is_empty() || !list.ends_with('\n') {
        return None;
    }
    let mut result = BTreeMap::<u32, String>::new();
    for row in list.lines() {
        let mut fields = row.split_whitespace();
        let package = fields.next()?;
        let uid = fields.next()?.parse::<u32>().ok()?;
        if uids.contains(&uid) {
            result
                .entry(uid)
                .and_modify(|p| p.clear())
                .or_insert_with(|| package.to_string());
        }
    }
    for &uid in uids {
        result.entry(uid).or_default();
    }
    Some(result)
}

pub(crate) async fn apply(config: &SharedConfig, body: &[u8]) -> (u16, Value) {
    let Ok(req) = serde_json::from_slice::<Request>(body) else {
        return (400, json!({"ok":false,"error":"Invalid timer"}));
    };
    let owner = match &req {
        Request::Access { uid, .. } => {
            let uid = *uid;
            tokio::task::spawn_blocking(move || {
                owners(&[uid])?.remove(&uid).filter(|s| !s.is_empty())
            })
            .await
            .ok()
            .flatten()
        }
        _ => None,
    };
    let mut guard = config.write().await;
    let mut next = guard.clone();
    match edit(&mut next, req, unix_now(), owner) {
        Ok(end) => {
            if next.save().is_err() {
                return (500, json!({"ok":false,"error":"Cannot save timer"}));
            }
            *guard = next;
            drop(guard);
            crate::api::trigger_iptables_reload();
            WAKE.notify_one();
            (200, json!({"ok":true,"until":end}))
        }
        Err(e) => (400, json!({"ok":false,"error":e})),
    }
}

pub(crate) fn spawn(config: SharedConfig) {
    tokio::spawn(crate::supervise("companion-timers", move || {
        watch(config.clone())
    }));
}

async fn watch(config: SharedConfig) {
    loop {
        let now = unix_now();
        let t = Timers::read(&*config.read().await);
        if t.resume == 0 && t.rules.is_empty() {
            WAKE.notified().await;
            continue;
        }
        let mut due = Vec::new();
        for (end, rule) in &t.rules {
            if !active(*end, now) {
                due.push(rule.uid);
            }
        }
        if (t.resume != 0 && !active(t.resume, now)) || !due.is_empty() {
            let current = if due.is_empty() {
                BTreeMap::new()
            } else {
                tokio::task::spawn_blocking(move || owners(&due))
                    .await
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            };
            if !current.is_empty() || (t.resume != 0 && !active(t.resume, now)) {
                let mut cfg = config.write().await;
                if Timers::read(&cfg) == t {
                    let mut next = t;
                    next.restore(&mut cfg, now, |u| current.get(&u).cloned());
                    next.set(&mut cfg);
                    let _ = cfg.save();
                    drop(cfg);
                    crate::api::trigger_iptables_reload();
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => (),
            _ = WAKE.notified() => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pause_survives_reload_but_manual_changes_win() {
        let mut cfg = Config::default();
        assert!(edit(&mut cfg, Request::Pause { minutes: 3 }, 100, None).is_err());
        cfg.proxy.enabled = true;
        cfg.proxy.kill_switch = true;
        assert!(edit(&mut cfg, Request::Pause { minutes: 5 }, 100, None).is_err());
        cfg.proxy.enabled = false;
        assert_eq!(
            edit(&mut cfg, Request::Pause { minutes: 5 }, 100, None),
            Ok(400)
        );
        let mut c: Config = serde_json::from_value(json!(cfg)).unwrap();
        assert!(!c.enabled);
        Timers::read(&c).restore(&mut c, 401, |_| None);
        assert!(c.enabled);
        cancel(&mut cfg, None);
        Timers::read(&cfg).restore(&mut cfg, 401, |_| None);
        assert!(!cfg.enabled);
    }
    #[test]
    fn temporary_access_restores_only_the_original_package() {
        let mut cfg = Config::default();
        let r = FirewallRule {
            uid: 10104,
            pkg: "app.test".into(),
            block_wifi: true,
            ..Default::default()
        };
        cfg.firewall_rules.push(r.clone());
        let req = || Request::Access {
            uid: r.uid,
            package: r.pkg.clone(),
            minutes: 10,
        };
        assert!(edit(&mut cfg, req(), 100, None).is_err());
        assert_eq!(edit(&mut cfg, req(), 100, Some(r.pkg.clone())), Ok(700));
        assert!(cfg.firewall_rules.is_empty());
        let mut waiting = Timers::read(&cfg);
        waiting.restore(&mut cfg, 700, |_| None);
        assert_eq!(waiting.rules.len(), 1);
        assert!(cfg.firewall_rules.is_empty());
        Timers::read(&cfg).restore(&mut cfg, 700, |_| Some("another.app".into()));
        assert!(cfg.firewall_rules.is_empty());
        Timers::read(&cfg).restore(&mut cfg, 700, |_| Some(r.pkg.clone()));
        assert_eq!(cfg.firewall_rules, vec![r]);
    }
}

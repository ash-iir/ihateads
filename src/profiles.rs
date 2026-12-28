//! Reversible protection presets. Only these switches can be snapshotted. In
//! particular, no certificate trust, scripts, proxy credentials or app history.
use crate::config::{Config, SharedConfig};
use crate::list_schedule::{self, NetType};
use crate::stats::unix_now;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Debug)]
struct Switches {
    https_mitm_enabled: bool,
    privacy_shield_enabled: bool,
    strip_tracking_params: bool,
    cookie_auto_reject: bool,
    collapse_empty_ads: bool,
    safe_search_enabled: bool,
    block_doh_bypass: bool,
    scam_warning_page: bool,
    query_logging_enabled: bool,
    dns_rebinding_protection: bool,
    anti_adblock_enabled: bool,
    list_update_wifi_only: bool,
}
impl Switches {
    fn from(c: &Config) -> Self {
        Self {
            https_mitm_enabled: c.https_mitm_enabled,
            privacy_shield_enabled: c.privacy_shield_enabled,
            strip_tracking_params: c.strip_tracking_params,
            cookie_auto_reject: c.cookie_auto_reject,
            collapse_empty_ads: c.collapse_empty_ads,
            safe_search_enabled: c.safe_search_enabled,
            block_doh_bypass: c.block_doh_bypass,
            scam_warning_page: c.scam_warning_page,
            query_logging_enabled: c.query_logging_enabled,
            dns_rebinding_protection: c.dns_rebinding_protection,
            anti_adblock_enabled: c.anti_adblock_enabled,
            list_update_wifi_only: c.list_update_wifi_only,
        }
    }
    fn apply(self, c: &mut Config) {
        c.https_mitm_enabled = self.https_mitm_enabled;
        c.privacy_shield_enabled = self.privacy_shield_enabled;
        c.strip_tracking_params = self.strip_tracking_params;
        c.cookie_auto_reject = self.cookie_auto_reject;
        c.collapse_empty_ads = self.collapse_empty_ads;
        c.safe_search_enabled = self.safe_search_enabled;
        c.block_doh_bypass = self.block_doh_bypass;
        c.scam_warning_page = self.scam_warning_page;
        c.query_logging_enabled = self.query_logging_enabled;
        c.dns_rebinding_protection = self.dns_rebinding_protection;
        c.anti_adblock_enabled = self.anti_adblock_enabled;
        c.list_update_wifi_only = self.list_update_wifi_only;
    }
    fn preset(mut self, mode: &str) -> Result<Self, String> {
        match mode {
            "balanced" | "privacy" | "family" => {
                self.privacy_shield_enabled = true;
                self.cookie_auto_reject = true;
                self.strip_tracking_params = true;
                self.collapse_empty_ads = true;
                self.scam_warning_page = true;
                self.dns_rebinding_protection = true;
                self.anti_adblock_enabled = true;
                if mode == "privacy" {
                    self.block_doh_bypass = true;
                }
                if mode == "family" {
                    self.safe_search_enabled = true;
                }
            }
            "gaming" => {
                self.https_mitm_enabled = false;
                self.query_logging_enabled = false;
            }
            "battery" => {
                self.query_logging_enabled = false;
                self.list_update_wifi_only = true;
            }
            "dns" => {
                self.https_mitm_enabled = false;
            }
            "custom" => {}
            _ => return Err("Unknown profile".into()),
        }
        Ok(self)
    }
}
pub fn mode(c: &Config) -> &str {
    c.extra
        .get("profile_mode")
        .and_then(Value::as_str)
        .unwrap_or("custom")
}

fn set(c: &mut Config, m: &str) -> Result<(), String> {
    let base: Switches = c
        .extra
        .get("profile_base")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| Switches::from(c));
    base.clone().preset(m)?.apply(c);
    if m == "custom" {
        c.extra.remove("profile_base");
    } else {
        c.extra.insert("profile_base".into(), json!(base));
    }
    c.extra.insert("profile_mode".into(), json!(m));
    Ok(())
}

#[derive(Deserialize, Clone, PartialEq)]
struct Schedule {
    mode: String,
    network: String,
    start: u16,
    end: u16,
}
impl Schedule {
    fn matches(&self, n: NetType, minute: u16) -> bool {
        let net = match self.network.as_str() {
            "wifi" => n == NetType::Wifi,
            "mobile" => n == NetType::Mobile,
            "all" => true,
            _ => false,
        };
        net && if self.start == self.end {
            true
        } else if self.start < self.end {
            (self.start..self.end).contains(&minute)
        } else {
            minute >= self.start || minute < self.end
        }
    }
}
fn schedule(c: &Config) -> Option<Schedule> {
    c.extra
        .get("profile_schedule")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
}

pub fn apply(c: &mut Config, patch: &Value) -> Result<(), String> {
    let old = Switches::from(c);
    if ["profile_base", "profile_history", "companion_timers_v1"]
        .iter()
        .any(|key| patch.get(key).is_some())
    {
        return Err("Internal setting".into());
    }
    c.merge_json(patch)?;
    if let Some(new) = patch.get("profile_schedule") {
        if !new.is_null() {
            let s = schedule(c).ok_or("Invalid schedule")?;
            if s.start >= 1440
                || s.end >= 1440
                || !matches!(s.network.as_str(), "wifi" | "mobile" | "all")
                || !matches!(
                    s.mode.as_str(),
                    "family" | "privacy" | "battery" | "gaming" | "balanced"
                )
            {
                return Err("Invalid schedule".into());
            }
        }
        set(c, "custom")?;
    }
    if let Some(m) = patch.get("profile_mode") {
        let name = m.as_str().ok_or("Invalid profile")?;
        set(c, name)?;
        c.extra.remove("profile_schedule");
        if name == "dns" {
            c.system_ca_trust = false;
        }
    } else if Switches::from(c) != old && patch.get("profile_schedule").is_none() {
        c.extra.remove("profile_base");
        c.extra.remove("profile_mode");
        c.extra.remove("profile_schedule");
    }
    if old != Switches::from(c) {
        let mut h = c
            .extra
            .remove("profile_history")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        h.insert(0, json!({"time":unix_now(),"settings":old}));
        h.truncate(6);
        c.extra.insert("profile_history".into(), Value::Array(h));
    }
    Ok(())
}

pub fn spawn(config: SharedConfig, stats: std::sync::Arc<crate::stats::Stats>) {
    tokio::spawn(crate::supervise("profiles", move || {
        watch(config.clone(), stats.clone())
    }));
}
async fn watch(config: SharedConfig, stats: std::sync::Arc<crate::stats::Stats>) {
    let mut events = crate::config::config_saved_events();
    loop {
        let s = schedule(&*config.read().await);
        if let Some(s) = s {
            let net = if s.network == "all" {
                NetType::Unknown
            } else {
                list_schedule::active_net_type().await
            };
            let t = unix_now() as i64;
            let minute = (t + list_schedule::local_offset_secs(t)).rem_euclid(86400) / 60;
            let wanted = if s.matches(net, minute as u16) {
                &s.mode
            } else {
                "custom"
            };
            if mode(&*config.read().await) != wanted {
                let mut c = config.write().await;
                if schedule(&c).as_ref() == Some(&s) && set(&mut c, wanted).is_ok() {
                    let _ = c.save();
                    stats.set_logging_enabled(c.query_logging_enabled);
                    drop(c);
                    crate::api::trigger_iptables_reload();
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        } else if events.changed().await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profiles_are_reversible_and_never_raise_trust() {
        let mut c = Config::default();
        let orig = Switches::from(&c);
        apply(&mut c, &json!({"profile_mode":"gaming"})).unwrap();
        assert!(!c.query_logging_enabled);
        apply(&mut c, &json!({"profile_mode":"family"})).unwrap();
        assert!(c.safe_search_enabled);
        assert_eq!(orig.query_logging_enabled, c.query_logging_enabled);
        apply(&mut c, &json!({"profile_mode":"dns"})).unwrap();
        assert!(!c.system_ca_trust);
        apply(&mut c, &json!({"profile_mode":"custom"})).unwrap();
        assert_eq!(orig, Switches::from(&c));
        assert!(!c.system_ca_trust);
        let hist = c.extra["profile_history"].as_array().unwrap();
        assert!(hist.len() <= 6 && hist[0]["settings"].get("proxy").is_none());
    }
    #[test]
    fn overnight_and_network() {
        let s = Schedule {
            mode: "gaming".into(),
            network: "wifi".into(),
            start: 1410,
            end: 90,
        };
        assert!(s.matches(NetType::Wifi, 0));
        assert!(!s.matches(NetType::Mobile, 1430));
        assert!(!s.matches(NetType::Wifi, 90));
    }
}

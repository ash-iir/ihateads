//! Trusted Wi-Fi: while the phone is on one of the user's saved Wi-Fi networks, the
//! protections the user picked (DNS blocking, HTTPS filtering, firewall, VPN) pause, and come
//! back as soon as it leaves that network.
//!
//! The daemon only reads the current network name (`cmd wifi status`, a native binder call,
//! ~30 ms) when at least one network is saved, on every network change and every 30 s.
//! `iptables.sh` reads what to pause from [`FLAG_FILE`] (RAM only); the VPN pause is applied by
//! `proxy::sync_wireguard`. Fail open: no flag file means nothing is paused.

use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// Space separated parts to pause (`dns https fw vpn`), read by `iptables.sh`. RAM only.
pub const FLAG_FILE: &str = "/dev/.ihateads_trusted";
/// Most saved networks.
pub const MAX_SSIDS: usize = 50;

static PAUSE_VPN: AtomicBool = AtomicBool::new(false);
static RECHECK: AtomicBool = AtomicBool::new(true);
static STATUS: Mutex<Option<TrustedStatus>> = Mutex::new(None);

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct TrustedStatus {
    /// The Wi-Fi network the phone is on, when it was last read.
    pub ssid: Option<String>,
    /// The phone is on a saved network and something is paused.
    pub active: bool,
    /// What is paused right now: "dns", "https", "fw", "vpn".
    pub paused: Vec<&'static str>,
}

/// True while the VPN should stay down because the phone is on a trusted network.
pub fn vpn_paused() -> bool {
    PAUSE_VPN.load(Ordering::SeqCst)
}

/// Asks the watcher to read the network again on its next tick (settings changed).
pub fn request_recheck() {
    RECHECK.store(true, Ordering::SeqCst);
}

pub fn take_recheck() -> bool {
    RECHECK.swap(false, Ordering::SeqCst)
}

pub fn status() -> TrustedStatus {
    STATUS
        .lock()
        .map(|s| s.clone().unwrap_or_default())
        .unwrap_or_default()
}

/// Network name from `cmd wifi status`: `Wifi is connected to "Name"`. Names Android shows
/// without quotes (not UTF-8) are taken as printed. `None` when not connected.
pub fn parse_ssid(out: &str) -> Option<String> {
    for line in out.lines() {
        let l = line.trim();
        let Some(rest) = l.strip_prefix("Wifi is connected to ") else {
            continue;
        };
        let name = if rest.len() >= 2 && rest.starts_with('"') && rest.ends_with('"') {
            &rest[1..rest.len() - 1]
        } else {
            rest
        };
        if name.is_empty() || name == "<unknown ssid>" {
            return None;
        }
        return Some(name.to_string());
    }
    None
}

/// Reads the current Wi-Fi network name (root only). `Err` when `cmd wifi status` could not
/// be read (timeout, busy system_server): the caller keeps the state it has.
pub async fn current_ssid() -> Result<Option<String>, ()> {
    let out = crate::proc_run::output(
        crate::proc_run::cmd("cmd", ["wifi", "status"]),
        std::time::Duration::from_secs(5),
    )
    .await
    .map_err(|_| ())?;
    let text = String::from_utf8_lossy(&out.stdout);
    // Android 10 has no `cmd wifi status`: read `dumpsys wifi` instead.
    if !text.contains("Wifi is") {
        let out = crate::proc_run::output(
            crate::proc_run::cmd("dumpsys", ["wifi"]),
            std::time::Duration::from_secs(5),
        )
        .await
        .map_err(|_| ())?;
        let dump = String::from_utf8_lossy(&out.stdout);
        if !dump.contains("mWifiInfo") && !dump.contains("Wi-Fi is") {
            return Err(());
        }
        return Ok(parse_dumpsys_ssid(&dump));
    }
    Ok(parse_ssid(&text))
}

/// Network name from `dumpsys wifi` (`mWifiInfo SSID: "Name", BSSID: …, Supplicant state:
/// COMPLETED`). `None` when not connected.
pub fn parse_dumpsys_ssid(dump: &str) -> Option<String> {
    let line = dump.lines().find(|l| l.contains("mWifiInfo SSID: "))?;
    if !line.contains("state: COMPLETED") {
        return None;
    }
    let rest = &line[line.find("mWifiInfo SSID: ")? + 16..];
    let name = rest.split(", BSSID:").next()?.trim();
    let name = if name.len() >= 2 && name.starts_with('"') && name.ends_with('"') {
        &name[1..name.len() - 1]
    } else {
        name
    };
    if name.is_empty() || name == "<unknown ssid>" {
        return None;
    }
    Some(name.to_string())
}

/// What to pause for this network, in a fixed order.
pub fn paused_parts(cfg: &crate::config::TrustedWifi, ssid: Option<&str>) -> Vec<&'static str> {
    let Some(ssid) = ssid else { return Vec::new() };
    if !cfg.ssids.iter().any(|s| s == ssid) {
        return Vec::new();
    }
    let mut v = Vec::new();
    if cfg.pause_dns {
        v.push("dns");
    }
    if cfg.pause_https {
        v.push("https");
    }
    if cfg.pause_firewall {
        v.push("fw");
    }
    if cfg.pause_vpn {
        v.push("vpn");
    }
    v
}

/// Valid saved network list: 1..=32 bytes, no control characters, no duplicates, at most
/// [`MAX_SSIDS`].
pub fn sanitize_ssids(list: &[serde_json::Value]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for v in list {
        let s = v.as_str().ok_or("Network names must be text")?;
        if s.is_empty() || s.len() > 32 {
            return Err("A Wi-Fi name has 1 to 32 bytes".to_string());
        }
        if s.chars().any(|c| c.is_control()) {
            return Err("A Wi-Fi name cannot contain control characters".to_string());
        }
        if !out.iter().any(|x| x == s) {
            out.push(s.to_string());
        }
    }
    if out.len() > MAX_SSIDS {
        return Err(format!("At most {} trusted networks", MAX_SSIDS));
    }
    Ok(out)
}

/// Records the new state and writes / removes the flag file. Returns (rules changed, VPN
/// pause changed).
pub fn apply(ssid: Option<String>, parts: Vec<&'static str>) -> (bool, bool) {
    let fw_parts: Vec<&str> = parts.iter().copied().filter(|p| *p != "vpn").collect();
    let want_vpn = parts.contains(&"vpn");
    let prev = status();
    let prev_fw: Vec<&str> = prev
        .paused
        .iter()
        .copied()
        .filter(|p| *p != "vpn")
        .collect();
    let rules_changed =
        prev_fw != fw_parts || (fw_parts.is_empty() != !std::path::Path::new(FLAG_FILE).exists());
    if rules_changed {
        if fw_parts.is_empty() {
            let _ = std::fs::remove_file(FLAG_FILE);
        } else {
            let _ = std::fs::write(FLAG_FILE, format!("{}\n", fw_parts.join(" ")));
        }
    }
    let vpn_changed = PAUSE_VPN.swap(want_vpn, Ordering::SeqCst) != want_vpn;
    if let Ok(mut s) = STATUS.lock() {
        *s = Some(TrustedStatus {
            ssid,
            active: !parts.is_empty(),
            paused: parts,
        });
    }
    (rules_changed, vpn_changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TrustedWifi;

    #[test]
    fn parses_connected_and_not_connected() {
        let on = "Wifi is enabled\n==== ClientModeManager ====\nWifi is connected to \"Home 5G\"\nWifiInfo: SSID: \"Home 5G\"";
        assert_eq!(parse_ssid(on).as_deref(), Some("Home 5G"));
        assert_eq!(parse_ssid("Wifi is enabled\nWifi is not connected\n"), None);
        assert_eq!(parse_ssid("Wifi is connected to \"<unknown ssid>\""), None);
        assert_eq!(
            parse_ssid("Wifi is connected to 0x4142").as_deref(),
            Some("0x4142")
        );
    }

    #[test]
    fn pauses_only_on_saved_network_and_chosen_parts() {
        let cfg = TrustedWifi {
            ssids: vec!["Home".into()],
            pause_dns: true,
            pause_https: false,
            pause_firewall: true,
            pause_vpn: true,
        };
        assert_eq!(paused_parts(&cfg, Some("Home")), vec!["dns", "fw", "vpn"]);
        assert!(paused_parts(&cfg, Some("home")).is_empty());
        assert!(paused_parts(&cfg, Some("Cafe")).is_empty());
        assert!(paused_parts(&cfg, None).is_empty());
    }

    #[test]
    fn sanitizes_names() {
        let ok = sanitize_ssids(&[
            serde_json::json!("A"),
            serde_json::json!("A"),
            serde_json::json!(" B "),
        ])
        .unwrap();
        assert_eq!(ok, vec!["A".to_string(), " B ".to_string()]);
        assert!(sanitize_ssids(&[serde_json::json!("")]).is_err());
        assert!(sanitize_ssids(&[serde_json::json!("x".repeat(33))]).is_err());
        assert!(sanitize_ssids(&[serde_json::json!("a\nb")]).is_err());
        assert!(sanitize_ssids(&[serde_json::json!(5)]).is_err());
    }

    #[test]
    fn android_10_dumpsys_ssid() {
        let d = "Wi-Fi is enabled\nmWifiInfo SSID: \"Home 5G\", BSSID: aa:bb:cc:dd:ee:ff, MAC: x, Supplicant state: COMPLETED, RSSI: -50\n";
        assert_eq!(parse_dumpsys_ssid(d).as_deref(), Some("Home 5G"));
        let off = "mWifiInfo SSID: <unknown ssid>, BSSID: <none>, Supplicant state: DISCONNECTED";
        assert_eq!(parse_dumpsys_ssid(off), None);
    }

    #[test]
    fn default_settings_keep_vpn_and_firewall() {
        let d = TrustedWifi::default();
        assert!(
            d.ssids.is_empty() && d.pause_dns && d.pause_https && !d.pause_firewall && !d.pause_vpn
        );
        let parsed: TrustedWifi = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, d);
    }
}

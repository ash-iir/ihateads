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
/// Most saved access points per network (mesh systems and dual-band routers have several).
pub const MAX_BSSIDS: usize = 16;

static PAUSE_VPN: AtomicBool = AtomicBool::new(false);
static RECHECK: AtomicBool = AtomicBool::new(true);
static STATUS: Mutex<Option<TrustedStatus>> = Mutex::new(None);

#[derive(Clone, Debug, Default, Serialize, PartialEq)]
pub struct TrustedStatus {
    /// The Wi-Fi network the phone is on, when it was last read.
    pub ssid: Option<String>,
    /// Its access point (lower-case BSSID), when Android reports it.
    pub bssid: Option<String>,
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

/// The Wi-Fi network the phone is on.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WifiNow {
    pub ssid: Option<String>,
    /// Lower-case BSSID; `None` when not reported (hidden by Android or not connected).
    pub bssid: Option<String>,
}

/// Reads the current Wi-Fi network (root only). The access point is read only when `want_bssid`
/// is set: `cmd wifi status` may hide it, and then `dumpsys wifi` (slower) is read instead.
/// `Err` when the network could not be read (timeout, busy system_server): the caller keeps
/// the state it has.
pub async fn current(want_bssid: bool) -> Result<WifiNow, ()> {
    let out = crate::proc_run::output(
        crate::proc_run::cmd("cmd", ["wifi", "status"]),
        std::time::Duration::from_secs(5),
    )
    .await
    .map_err(|_| ())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if text.contains("Wifi is") {
        let ssid = parse_ssid(&text);
        let mut bssid = ssid
            .as_deref()
            .and_then(|n| parse_bssid_after(&text, "WifiInfo: SSID: ", n));
        if want_bssid && ssid.is_some() && bssid.is_none() {
            // Hidden in `cmd wifi status`: `dumpsys wifi` shows it. Only taken when it is for
            // the same network.
            if let Ok(dump) = read_dumpsys().await {
                if parse_dumpsys_ssid(&dump) == ssid {
                    bssid = parse_dumpsys_bssid(&dump);
                }
            }
        }
        return Ok(WifiNow { ssid, bssid });
    }
    // Android 10 has no `cmd wifi status`: read `dumpsys wifi` instead.
    let dump = read_dumpsys().await?;
    if !dump.contains("mWifiInfo") && !dump.contains("Wi-Fi is") {
        return Err(());
    }
    let ssid = parse_dumpsys_ssid(&dump);
    let bssid = if ssid.is_some() {
        parse_dumpsys_bssid(&dump)
    } else {
        None
    };
    Ok(WifiNow { ssid, bssid })
}

async fn read_dumpsys() -> Result<String, ()> {
    let out = crate::proc_run::output(
        crate::proc_run::cmd("dumpsys", ["wifi"]),
        std::time::Duration::from_secs(5),
    )
    .await
    .map_err(|_| ())?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Reads the BSSID that follows `<prefix>"<ssid>", BSSID: ` (or the unquoted form Android uses
/// for names that are not UTF-8). The known name is part of the match, so a network name that
/// itself contains ", BSSID: …" cannot fake an access point.
fn parse_bssid_after(text: &str, prefix: &str, ssid: &str) -> Option<String> {
    let quoted = format!("{}\"{}\", BSSID: ", prefix, ssid);
    let plain = format!("{}{}, BSSID: ", prefix, ssid);
    for line in text.lines() {
        for pat in [&quoted, &plain] {
            if let Some(i) = line.find(pat.as_str()) {
                return normalize_bssid(line[i + pat.len()..].get(..17)?);
            }
        }
    }
    None
}

/// Access point from `dumpsys wifi` (`mWifiInfo SSID: "Name", BSSID: …`), for the connected
/// network only.
pub fn parse_dumpsys_bssid(dump: &str) -> Option<String> {
    let line = dump.lines().find(|l| l.contains("mWifiInfo SSID: "))?;
    if !line.contains("state: COMPLETED") {
        return None;
    }
    parse_dumpsys_ssid(line)?;
    let i = line.rfind(", BSSID: ")? + 9;
    normalize_bssid(line.get(i..i + 17)?)
}

/// `aa:bb:cc:dd:ee:ff` in lower case, or `None` for anything else, including the placeholder
/// Android shows when it hides the access point (`02:00:00:00:00:00`) and an all-zero address.
pub fn normalize_bssid(s: &str) -> Option<String> {
    let b = s.as_bytes();
    if b.len() != 17 {
        return None;
    }
    for (i, c) in b.iter().enumerate() {
        let ok = if i % 3 == 2 {
            *c == b':'
        } else {
            c.is_ascii_hexdigit()
        };
        if !ok {
            return None;
        }
    }
    let v = s.to_ascii_lowercase();
    if v == "02:00:00:00:00:00" || v == "00:00:00:00:00:00" || v == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(v)
}

/// Network name from `dumpsys wifi` (`mWifiInfo SSID: "Name", BSSID: …, Supplicant state:
/// COMPLETED`). `None` when not connected.
pub fn parse_dumpsys_ssid(dump: &str) -> Option<String> {
    let line = dump.lines().find(|l| l.contains("mWifiInfo SSID: "))?;
    if !line.contains("state: COMPLETED") {
        return None;
    }
    let rest = &line[line.find("mWifiInfo SSID: ")? + 16..];
    // The last ", BSSID:" ends the name: a name that itself contains one stays whole.
    let name = rest[..rest.rfind(", BSSID:")?].trim();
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

/// True when this network is trusted: its name is saved and, with access point binding on,
/// the access point is one saved for it. An access point that cannot be read is not trusted.
pub fn is_trusted(cfg: &crate::config::TrustedWifi, ssid: &str, bssid: Option<&str>) -> bool {
    if !cfg.ssids.iter().any(|s| s == ssid) {
        return false;
    }
    if !cfg.bind_bssid {
        return true;
    }
    let Some(bssid) = bssid else { return false };
    cfg.bssids
        .get(ssid)
        .is_some_and(|list| list.iter().any(|b| b.eq_ignore_ascii_case(bssid)))
}

/// What to pause for this network, in a fixed order.
pub fn paused_parts(
    cfg: &crate::config::TrustedWifi,
    ssid: Option<&str>,
    bssid: Option<&str>,
) -> Vec<&'static str> {
    let Some(ssid) = ssid else { return Vec::new() };
    if !is_trusted(cfg, ssid, bssid) {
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

/// Valid saved access points: an object of network name -> list of BSSIDs. Names that are not
/// in `ssids` are dropped, BSSIDs are lower-cased and de-duplicated, at most [`MAX_BSSIDS`]
/// per network. A missing value (`null`) is an empty map.
pub fn sanitize_bssids(
    v: &serde_json::Value,
    ssids: &[String],
) -> Result<std::collections::BTreeMap<String, Vec<String>>, String> {
    let mut out = std::collections::BTreeMap::new();
    if v.is_null() {
        return Ok(out);
    }
    let obj = v
        .as_object()
        .ok_or("trusted_wifi.bssids must be an object")?;
    for (name, list) in obj {
        let arr = list.as_array().ok_or("Access points must be a list")?;
        let mut aps: Vec<String> = Vec::new();
        for b in arr {
            let b = b
                .as_str()
                .and_then(normalize_bssid)
                .ok_or("An access point must look like aa:bb:cc:dd:ee:ff")?;
            if !aps.contains(&b) {
                aps.push(b);
            }
        }
        if aps.len() > MAX_BSSIDS {
            return Err(format!("At most {} access points per network", MAX_BSSIDS));
        }
        if !aps.is_empty() && ssids.iter().any(|s| s == name) {
            out.insert(name.clone(), aps);
        }
    }
    Ok(out)
}

/// Records the new state and writes / removes the flag file. Returns (rules changed, VPN
/// pause changed).
pub fn apply(now: WifiNow, parts: Vec<&'static str>) -> (bool, bool) {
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
            ssid: now.ssid,
            bssid: now.bssid,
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
            ..Default::default()
        };
        assert_eq!(
            paused_parts(&cfg, Some("Home"), None),
            vec!["dns", "fw", "vpn"]
        );
        assert!(paused_parts(&cfg, Some("home"), None).is_empty());
        assert!(paused_parts(&cfg, Some("Cafe"), None).is_empty());
        assert!(paused_parts(&cfg, None, None).is_empty());
    }

    #[test]
    fn bssid_binding_pauses_only_on_saved_access_points() {
        let mut cfg = TrustedWifi {
            ssids: vec!["Home".into(), "Office".into()],
            bind_bssid: true,
            ..Default::default()
        };
        cfg.bssids
            .insert("Home".into(), vec!["aa:bb:cc:dd:ee:ff".into()]);
        let ap = Some("aa:bb:cc:dd:ee:ff");
        assert_eq!(paused_parts(&cfg, Some("Home"), ap), vec!["dns", "https"]);
        assert!(is_trusted(&cfg, "Home", Some("AA:BB:CC:DD:EE:FF")));
        // Same name, other access point, unknown access point, or no access point saved.
        assert!(paused_parts(&cfg, Some("Home"), Some("11:22:33:44:55:66")).is_empty());
        assert!(paused_parts(&cfg, Some("Home"), None).is_empty());
        assert!(paused_parts(&cfg, Some("Office"), ap).is_empty());
        // Binding off: the name alone is enough, as before.
        cfg.bind_bssid = false;
        assert!(is_trusted(&cfg, "Office", None));
        assert!(is_trusted(&cfg, "Home", Some("11:22:33:44:55:66")));
    }

    #[test]
    fn parses_bssid_from_cmd_and_dumpsys() {
        let on = "Wifi is connected to \"Home 5G\"\nWifiInfo: SSID: \"Home 5G\", BSSID: AA:BB:cc:dd:ee:01, MAC: 02:00:00:00:00:00, Supplicant state: COMPLETED";
        let ssid = parse_ssid(on).unwrap();
        assert_eq!(
            parse_bssid_after(on, "WifiInfo: SSID: ", &ssid).as_deref(),
            Some("aa:bb:cc:dd:ee:01")
        );
        let hidden = "Wifi is connected to \"Home\"\nWifiInfo: SSID: \"Home\", BSSID: 02:00:00:00:00:00, MAC: x";
        assert_eq!(parse_bssid_after(hidden, "WifiInfo: SSID: ", "Home"), None);
        let none = "WifiInfo: SSID: \"Home\", BSSID: <none>, MAC: x";
        assert_eq!(parse_bssid_after(none, "WifiInfo: SSID: ", "Home"), None);
        // A name that carries a fake ", BSSID: " part cannot set the access point.
        let fake = "Wifi is connected to \"Home\", BSSID: aa:bb:cc:dd:ee:ff, X: \"\"\nWifiInfo: SSID: \"Home\", BSSID: aa:bb:cc:dd:ee:ff, X: \"\", BSSID: 11:22:33:44:55:66, MAC: x";
        let fake_ssid = parse_ssid(fake).unwrap();
        assert_eq!(
            parse_bssid_after(fake, "WifiInfo: SSID: ", &fake_ssid).as_deref(),
            Some("11:22:33:44:55:66")
        );
        let unquoted = "WifiInfo: SSID: 0x4142, BSSID: 00:11:22:33:44:55, MAC: x";
        assert_eq!(
            parse_bssid_after(unquoted, "WifiInfo: SSID: ", "0x4142").as_deref(),
            Some("00:11:22:33:44:55")
        );
        let d = "mWifiInfo SSID: \"Home 5G\", BSSID: aa:bb:cc:dd:ee:ff, MAC: x, Supplicant state: COMPLETED, RSSI: -50\n";
        assert_eq!(parse_dumpsys_bssid(d).as_deref(), Some("aa:bb:cc:dd:ee:ff"));
        let off = "mWifiInfo SSID: <unknown ssid>, BSSID: <none>, Supplicant state: DISCONNECTED";
        assert_eq!(parse_dumpsys_bssid(off), None);
        let fake = "mWifiInfo SSID: \"Home\", BSSID: aa:bb:cc:dd:ee:ff, X: \"\", BSSID: 11:22:33:44:55:66, MAC: x, Supplicant state: COMPLETED";
        assert_eq!(
            parse_dumpsys_ssid(fake).as_deref(),
            Some("Home\", BSSID: aa:bb:cc:dd:ee:ff, X: \"")
        );
        assert_eq!(
            parse_dumpsys_bssid(fake).as_deref(),
            Some("11:22:33:44:55:66")
        );
    }

    #[test]
    fn sanitizes_access_points() {
        let ssids = vec!["Home".to_string()];
        let v = serde_json::json!({
            "Home": ["AA:BB:CC:DD:EE:FF", "aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55"],
            "Gone": ["00:11:22:33:44:66"],
            "Empty": []
        });
        let out = sanitize_bssids(&v, &ssids).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out["Home"], vec!["aa:bb:cc:dd:ee:ff", "00:11:22:33:44:55"]);
        assert!(sanitize_bssids(&serde_json::Value::Null, &ssids)
            .unwrap()
            .is_empty());
        assert!(sanitize_bssids(&serde_json::json!({"Home": ["nope"]}), &ssids).is_err());
        assert!(sanitize_bssids(&serde_json::json!({"Home": "aa"}), &ssids).is_err());
        assert!(
            sanitize_bssids(&serde_json::json!({"Home": ["02:00:00:00:00:00"]}), &ssids).is_err()
        );
        let many: Vec<String> = (0..17)
            .map(|i| format!("00:11:22:33:44:{:02x}", i))
            .collect();
        assert!(sanitize_bssids(&serde_json::json!({ "Home": many }), &ssids).is_err());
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
        assert!(!d.bind_bssid && d.bssids.is_empty());
        let parsed: TrustedWifi = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed, d);
    }
}

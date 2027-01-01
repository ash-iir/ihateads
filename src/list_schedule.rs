//! Automatic filter-list update schedule (issue #26).
//!
//! The pure parts (when is the next update due, how long to sleep, which interface is
//! the default route) live here so they can be unit tested; `FilterEngine::auto_update_loop`
//! drives them.

use crate::config::Config;
use serde::Serialize;

pub const HOUR: u64 = 3600;
pub const DAY: u64 = 86_400;

/// The schedule as configured: how often, and optionally around which local time of day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schedule {
    /// 0 = off (manual updates only).
    pub interval_secs: u64,
    /// Preferred local time of day, minutes after midnight.
    pub time_of_day: Option<u32>,
}

impl Schedule {
    pub fn from_config(c: &Config) -> Self {
        let hours = crate::config::normalize_list_update_interval(c.list_update_interval_hours);
        Self {
            interval_secs: hours as u64 * HOUR,
            time_of_day: crate::config::parse_list_update_time(&c.list_update_time).flatten(),
        }
    }

    pub fn is_off(&self) -> bool {
        self.interval_secs == 0
    }
}

/// When a list last downloaded at `last` (unix secs) is due again.
///
/// Without a preferred time: `last + interval`. With one, updates land on a grid of local
/// times: `time`, `time + step`, ... where `step = min(interval, 24 h)` (6 h and 12 h divide
/// a day, so "every 6 h around 04:00" means 04:00, 10:00, 16:00, 22:00; 3 and 7 days use the
/// daily slot). The update runs at the slot nearest to `last + interval`, i.e. the first slot
/// at or after `last + interval - step / 2`, so the real gap stays within half a step of the
/// interval instead of drifting.
///
/// `offset` returns the local UTC offset (seconds east of UTC) at a unix time.
/// `None` when the schedule is off. `last == 0` (never downloaded) is due at once.
pub fn next_due_for(last: u64, s: &Schedule, offset: &dyn Fn(i64) -> i64) -> Option<u64> {
    if s.is_off() {
        return None;
    }
    if last == 0 {
        return Some(0);
    }
    let target = last.saturating_add(s.interval_secs);
    let tod = match s.time_of_day {
        Some(m) => m as i64 * 60,
        None => return Some(target),
    };
    let step = s.interval_secs.min(DAY) as i64;
    let threshold = target as i64 - step / 2;
    let off = offset(threshold);
    let local = threshold + off;
    let day_start = local - local.rem_euclid(DAY as i64);
    let mut slot = day_start + tod.rem_euclid(step) - step;
    while slot < local {
        slot += step;
    }
    let mut utc = slot - off;
    // Across a DST change the slot's own offset differs from the threshold's.
    let off2 = offset(utc);
    if off2 != off {
        utc = slot - off2;
    }
    Some(utc.max(0) as u64)
}

/// The earliest time any enabled list is due, or `None` when the schedule is off or no
/// list is enabled. A stamp more than a day in the future (wrong clock when it was written)
/// is due now.
pub fn next_due(c: &Config, now: u64, offset: &dyn Fn(i64) -> i64) -> Option<u64> {
    let s = Schedule::from_config(c);
    if s.is_off() {
        return None;
    }
    c.filter_lists
        .iter()
        .filter(|l| l.enabled)
        .filter_map(|l| {
            if l.last_updated > now.saturating_add(DAY) {
                Some(now)
            } else {
                next_due_for(l.last_updated, &s, offset)
            }
        })
        .min()
}

/// `next_due` over the lists downloaded at least once (a never-downloaded list is due at
/// once; the update loop fetches those on their own).
pub fn next_refresh_due(c: &Config, now: u64, offset: &dyn Fn(i64) -> i64) -> Option<u64> {
    let s = Schedule::from_config(c);
    if s.is_off() {
        return None;
    }
    c.filter_lists
        .iter()
        .filter(|l| l.enabled && l.last_updated > 0)
        .filter_map(|l| {
            if l.last_updated > now.saturating_add(DAY) {
                Some(now)
            } else {
                next_due_for(l.last_updated, &s, offset)
            }
        })
        .min()
}

/// Seconds the loop sleeps before its next check: until the next due time (or
/// `not_before`, a retry back-off or Wi-Fi wait, whichever is later), never less than
/// `MIN_SLEEP` and never more than `max` (the loop also re-checks after deep sleep, where
/// the monotonic clock pauses).
pub fn sleep_secs(now: u64, next: Option<u64>, not_before: u64, max: u64) -> u64 {
    const MIN_SLEEP: u64 = 5;
    let mut target = next.unwrap_or(now.saturating_add(max));
    if not_before > target {
        target = not_before;
    }
    target.saturating_sub(now).clamp(MIN_SLEEP, max)
}

/// Local UTC offset in seconds at unix time `ts` (bionic reads the device time zone).
#[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
pub fn local_offset_secs(ts: i64) -> i64 {
    let t = ts as libc::time_t;
    // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `localtime_r` fully initialises the zeroed `tm` we own; a null return is checked.
    let r = unsafe { libc::localtime_r(&t, &mut tm) };
    if r.is_null() {
        0
    } else {
        tm.tm_gmtoff as i64
    }
}

/// Kind of network the default route uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetType {
    Wifi,
    Mobile,
    Unknown,
}

/// wlan*/eth* = Wi-Fi (unmetered), rmnet*/ccmni*/... = mobile data.
pub fn classify_iface(dev: &str) -> NetType {
    let d = dev.trim();
    const MOBILE: &[&str] = &[
        "rmnet",
        "rev_rmnet",
        "v4-rmnet",
        "ccmni",
        "v4-ccmni",
        "seth_lte",
        "sipa",
        "wwan",
        "pdp",
    ];
    if d.starts_with("wlan") || d.starts_with("v4-wlan") || d.starts_with("eth") {
        NetType::Wifi
    } else if MOBILE.iter().any(|p| d.starts_with(p)) {
        NetType::Mobile
    } else {
        NetType::Unknown
    }
}

/// The routing table Android uses for unmarked (default network) traffic, from `ip rule show`:
/// the last `fwmark 0x0/0xffff ... lookup <table>` rule, as in `iptables.sh get_active_net_type`.
pub fn default_table_from_rules(rules: &str) -> Option<String> {
    let mut found = None;
    for line in rules.lines() {
        if !line.contains("fwmark 0x0/0xffff") || !line.contains(" lookup ") {
            continue;
        }
        if let Some(t) = line.split_whitespace().last() {
            if !matches!(t, "unreachable" | "local_network" | "198" | "197") {
                found = Some(t.to_string());
            }
        }
    }
    found
}

/// `dev` of the first `default` route in `ip route show` output.
pub fn default_dev(routes: &str) -> Option<String> {
    routes
        .lines()
        .find(|l| l.trim_start().starts_with("default "))
        .and_then(dev_of)
}

/// `dev` of the first `default via ... dev wlan|rmnet|ccmni|eth...` route in `ip route show table all`.
pub fn default_dev_any(routes: &str) -> Option<String> {
    routes
        .lines()
        .filter(|l| l.trim_start().starts_with("default via "))
        .filter_map(dev_of)
        .find(|d| classify_iface(d) != NetType::Unknown)
}

fn dev_of(line: &str) -> Option<String> {
    let mut it = line.split_whitespace();
    while let Some(w) = it.next() {
        if w == "dev" {
            return it.next().map(|s| s.to_string());
        }
    }
    None
}

async fn ip_out(args: &[&str]) -> Option<String> {
    let out = crate::proc_run::output(
        crate::proc_run::cmd("ip", args),
        std::time::Duration::from_secs(5),
    )
    .await
    .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Kind of the active default network (two `ip` calls, only when Wi-Fi-only is on and an
/// update is due).
pub async fn active_net_type() -> NetType {
    if let Some(rules) = ip_out(&["rule", "show"]).await {
        if let Some(table) = default_table_from_rules(&rules) {
            if let Some(routes) = ip_out(&["route", "show", "table", table.as_str()]).await {
                if let Some(dev) = default_dev(&routes) {
                    return classify_iface(&dev);
                }
            }
        }
    }
    match ip_out(&["route", "show", "table", "all"]).await {
        Some(all) => default_dev_any(&all)
            .map(|d| classify_iface(&d))
            .unwrap_or(NetType::Unknown),
        None => NetType::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc_offset(_: i64) -> i64 {
        0
    }
    const UTC: &dyn Fn(i64) -> i64 = &utc_offset;
    // 2026-12-19 00:00:00 UTC
    const D0: u64 = 1_797_638_400;

    fn sched(hours: u64, tod: Option<u32>) -> Schedule {
        Schedule {
            interval_secs: hours * HOUR,
            time_of_day: tod,
        }
    }

    #[test]
    fn off_is_never_due() {
        assert_eq!(next_due_for(D0, &sched(0, None), UTC), None);
        assert_eq!(next_due_for(0, &sched(0, Some(240)), UTC), None);
    }

    #[test]
    fn never_downloaded_is_due_now() {
        assert_eq!(next_due_for(0, &sched(24, None), UTC), Some(0));
    }

    #[test]
    fn plain_interval_adds_to_last_update() {
        for h in [6u64, 12, 24, 72, 168] {
            assert_eq!(
                next_due_for(D0 + 123, &sched(h, None), UTC),
                Some(D0 + 123 + h * HOUR)
            );
        }
    }

    #[test]
    fn daily_at_preferred_time() {
        // Updated 04:05 -> next 04:00 the next day (not two days later).
        let last = D0 + 4 * HOUR + 5 * 60;
        assert_eq!(
            next_due_for(last, &sched(24, Some(240)), UTC),
            Some(D0 + DAY + 4 * HOUR)
        );
        // Manual update at 20:00: 04:00 two days later is 8 h after last + 24 h, 04:00 the
        // next day would be 16 h early, so the later slot wins.
        let last = D0 + 20 * HOUR;
        assert_eq!(
            next_due_for(last, &sched(24, Some(240)), UTC),
            Some(D0 + 2 * DAY + 4 * HOUR)
        );
        // Updated 15:00 -> threshold 03:00 next day -> 04:00 next day.
        let last = D0 + 15 * HOUR;
        assert_eq!(
            next_due_for(last, &sched(24, Some(240)), UTC),
            Some(D0 + DAY + 4 * HOUR)
        );
    }

    #[test]
    fn six_hours_uses_slots_around_the_preferred_time() {
        // Slots 04:00, 10:00, 16:00, 22:00. Updated 04:02 -> 10:00.
        let last = D0 + 4 * HOUR + 2 * 60;
        assert_eq!(
            next_due_for(last, &sched(6, Some(240)), UTC),
            Some(D0 + 10 * HOUR)
        );
        // Updated 23:30 -> threshold 02:30 -> 04:00.
        let last = D0 + 23 * HOUR + 30 * 60;
        assert_eq!(
            next_due_for(last, &sched(6, Some(240)), UTC),
            Some(D0 + DAY + 4 * HOUR)
        );
        // 12 h, slots 04:00 / 16:00. Updated 09:00 -> threshold 15:00 -> 16:00.
        let last = D0 + 9 * HOUR;
        assert_eq!(
            next_due_for(last, &sched(12, Some(240)), UTC),
            Some(D0 + 16 * HOUR)
        );
    }

    #[test]
    fn multi_day_uses_daily_slot() {
        let last = D0 + 4 * HOUR + 10 * 60;
        assert_eq!(
            next_due_for(last, &sched(72, Some(240)), UTC),
            Some(D0 + 3 * DAY + 4 * HOUR)
        );
        assert_eq!(
            next_due_for(last, &sched(168, Some(240)), UTC),
            Some(D0 + 7 * DAY + 4 * HOUR)
        );
    }

    #[test]
    fn preferred_time_is_local_time() {
        // UTC+8 (China): 04:00 local = 20:00 UTC the previous day.
        let cst: &dyn Fn(i64) -> i64 = &|_| 8 * 3600;
        let last = D0 - 4 * HOUR; // 2026-12-18 20:00 UTC = 12-19 04:00 local
        assert_eq!(
            next_due_for(last, &sched(24, Some(240)), cst),
            Some(D0 + DAY - 4 * HOUR)
        );
        // UTC-5: 04:00 local = 09:00 UTC.
        let est: &dyn Fn(i64) -> i64 = &|_| -5 * 3600;
        let last = D0 + 9 * HOUR;
        assert_eq!(
            next_due_for(last, &sched(24, Some(240)), est),
            Some(D0 + DAY + 9 * HOUR)
        );
    }

    #[test]
    fn result_is_within_half_a_step_of_the_interval() {
        for h in [6u64, 12, 24, 72, 168] {
            for tod in [0u32, 59, 240, 754, 1439] {
                for k in 0..48u64 {
                    let last = D0 + k * 1800 + 7;
                    let s = sched(h, Some(tod));
                    let due = next_due_for(last, &s, UTC).unwrap();
                    let step = (h * HOUR).min(DAY);
                    assert!(due + step / 2 >= last + h * HOUR, "h={h} tod={tod} k={k}");
                    assert!(due <= last + h * HOUR + step / 2, "h={h} tod={tod} k={k}");
                    let local_min = (due % DAY) / 60;
                    assert_eq!(
                        local_min % (step / 60),
                        tod as u64 % (step / 60),
                        "h={h} tod={tod}"
                    );
                }
            }
        }
    }

    #[test]
    fn next_due_takes_oldest_enabled_list() {
        let mut c = Config::default();
        for l in &mut c.filter_lists {
            l.last_updated = D0;
        }
        let i = c.filter_lists.iter().position(|l| l.enabled).unwrap();
        c.filter_lists[i].last_updated = D0 - 10 * HOUR;
        assert_eq!(next_due(&c, D0, UTC), Some(D0 + 14 * HOUR));
        // Disabled lists do not count.
        let j = c.filter_lists.iter().position(|l| !l.enabled).unwrap();
        c.filter_lists[j].last_updated = 1;
        assert_eq!(next_due(&c, D0, UTC), Some(D0 + 14 * HOUR));
        // Future stamp (bad clock) is due now.
        c.filter_lists[i].last_updated = D0 + 3 * DAY;
        assert_eq!(next_due(&c, D0, UTC), Some(D0));
        // Off.
        c.list_update_interval_hours = 0;
        assert_eq!(next_due(&c, D0, UTC), None);
        // No enabled list.
        c.list_update_interval_hours = 24;
        for l in &mut c.filter_lists {
            l.enabled = false;
        }
        assert_eq!(next_due(&c, D0, UTC), None);
    }

    #[test]
    fn sleep_is_bounded() {
        let now = D0;
        assert_eq!(sleep_secs(now, Some(now + 60), 0, 1800), 60);
        assert_eq!(sleep_secs(now, Some(now + 7200), 0, 1800), 1800);
        assert_eq!(sleep_secs(now, None, 0, 1800), 1800);
        // Due already but backing off: wait for the back-off, not a busy loop.
        assert_eq!(sleep_secs(now, Some(now - 100), now + 600, 1800), 600);
        assert_eq!(sleep_secs(now, Some(now - 100), 0, 1800), 5);
    }

    #[test]
    fn iface_classification() {
        assert_eq!(classify_iface("wlan0"), NetType::Wifi);
        assert_eq!(classify_iface("eth0"), NetType::Wifi);
        assert_eq!(classify_iface("rmnet_data2"), NetType::Mobile);
        assert_eq!(classify_iface("ccmni1"), NetType::Mobile);
        assert_eq!(classify_iface("seth_lte0"), NetType::Mobile);
        assert_eq!(classify_iface("tun0"), NetType::Unknown);
        assert_eq!(classify_iface(""), NetType::Unknown);
    }

    #[test]
    fn parses_android_ip_rule_and_route() {
        let rules = "0:\tfrom all lookup local\n\
            10000:\tfrom all fwmark 0xc0000/0xd0000 lookup legacy_system\n\
            13000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup local_network\n\
            31000:\tfrom all fwmark 0x0/0xffff iif lo lookup wlan0\n\
            32000:\tfrom all unreachable\n";
        assert_eq!(default_table_from_rules(rules).as_deref(), Some("wlan0"));
        let rules_mobile = "31000:\tfrom all fwmark 0x0/0xffff iif lo lookup 1021\n";
        assert_eq!(
            default_table_from_rules(rules_mobile).as_deref(),
            Some("1021")
        );
        assert_eq!(
            default_table_from_rules("31000: from all fwmark 0x0/0xffff iif lo lookup 198\n"),
            None
        );
        let routes = "default via 192.168.1.1 dev wlan0 proto static\n192.168.1.0/24 dev wlan0 proto kernel scope link src 192.168.1.5\n";
        assert_eq!(default_dev(routes).as_deref(), Some("wlan0"));
        let all = "default dev wg_ihateads table 198 scope link\ndefault via 10.0.0.1 dev rmnet_data0 table 1021 proto static\n";
        assert_eq!(default_dev_any(all).as_deref(), Some("rmnet_data0"));
        assert_eq!(default_dev(""), None);
    }
}

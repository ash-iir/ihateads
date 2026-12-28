//! Optional network activity and data budgets. No polling of Android services until opted in.
//! Only accumulated bytes and user-selected rules survive a restart, never socket history.
use crate::{config::SharedConfig, list_schedule::local_offset_secs, proc_run, stats::unix_now};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

#[derive(Default, Deserialize)]
#[serde(default)]
struct Options {
    enabled: bool,
    limits: Vec<Limit>,
    devices: Vec<Device>,
    regions: Vec<Region>,
}
#[derive(Deserialize)]
struct Limit {
    uid: u32,
    package: String,
    mb: u64,
    monthly: bool,
    #[serde(default)]
    mobile: bool,
}
#[derive(Deserialize)]
struct Device {
    mac: String,
    start: u16,
    end: u16,
    #[serde(default)]
    until: u64,
    #[serde(default)]
    kbps: u32,
}
#[derive(Deserialize)]
struct Region {
    code: String,
    cidr: String,
    block: bool,
}
#[derive(Default, Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Pair {
    rx: u64,
    tx: u64,
}
impl Pair {
    fn add(&mut self, p: Self) {
        self.rx = self.rx.saturating_add(p.rx);
        self.tx = self.tx.saturating_add(p.tx);
    }
    fn difference(self, old: Self) -> Self {
        Self {
            rx: self.rx.saturating_sub(old.rx),
            tx: self.tx.saturating_sub(old.tx),
        }
    }
    fn bytes(&self) -> u64 {
        self.tx.saturating_add(self.rx)
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Usage {
    #[serde(skip)]
    last: Option<Pair>,
    day: Pair,
    month: Pair,
}
#[derive(Default, Serialize, Deserialize)]
struct Ledger {
    day: i64,
    month: i32,
    totals: BTreeMap<String, Usage>,
}
impl Ledger {
    fn roll(&mut self, now: u64) -> u16 {
        let local = now as i64 + local_offset_secs(now as i64);
        let day = local.div_euclid(86400);
        let date = time::OffsetDateTime::from_unix_timestamp(local)
            .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
        let month = date.year() * 12 + date.month() as i32;
        if day != self.day || month != self.month {
            for v in self.totals.values_mut() {
                v.day = Pair::default();
                if month != self.month {
                    v.month = Pair::default();
                }
            }
            self.day = day;
            self.month = month;
        }
        (local.rem_euclid(86400) / 60) as u16
    }
    fn sample(&mut self, key: String, p: Pair) {
        let u = self.totals.entry(key).or_default();
        if let Some(old) = u.last.replace(p) {
            let delta = p.difference(old);
            u.day.add(delta);
            u.month.add(delta);
        }
    }
}

fn app_uid(u: u32) -> bool {
    (10000..20000).contains(&u)
}
fn per_uid(s: &str, legacy: bool) -> BTreeMap<u32, Pair> {
    let mut counts = BTreeMap::<u32, Pair>::new();
    let mut rows = legacy;
    for line in s.lines() {
        if !rows {
            if line.trim() == "uid rxBytes rxPackets txBytes txPackets" {
                rows = true;
            }
            continue;
        }
        let mut cols = line.split_ascii_whitespace();
        if legacy {
            if cols.nth(2) != Some("0x0") {
                continue;
            }
        }
        let Some(uid) = cols.next().and_then(|u| u.parse::<u32>().ok()) else {
            if !legacy {
                break;
            }
            continue;
        };
        if !app_uid(uid) {
            continue;
        }
        if legacy {
            cols.next();
        }
        let Some(rx) = cols.next().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let Some(tx) = cols.nth(1).and_then(|n| n.parse().ok()) else {
            continue;
        };
        counts.entry(uid).or_default().add(Pair { rx, tx });
        if counts.len() == 2048 {
            break;
        }
    }
    counts
}

async fn tool(name: &str, args: &[&str]) -> String {
    proc_run::output(proc_run::cmd(name, args), Duration::from_secs(3))
        .await
        .ok()
        .filter(|o| o.status.success() && o.stdout.len() <= 4 * 1024 * 1024)
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}
async fn counters() -> BTreeMap<u32, Pair> {
    let legacy = tokio::fs::read_to_string("/proc/net/xt_qtaguid/stats")
        .await
        .unwrap_or_default();
    let mut stats = per_uid(&legacy, true);
    if stats.is_empty() {
        stats = per_uid(&tool("dumpsys", &["netstats", "--bpfDetail"]).await, false);
    }
    stats
}
fn interfaces(s: &str) -> BTreeMap<String, Pair> {
    let mut out = BTreeMap::new();
    for l in s.lines() {
        let Some((name, counters)) = l.trim().split_once(':') else {
            continue;
        };
        if !(name.starts_with("wlan")
            || name.starts_with("eth")
            || name.starts_with("rmnet_data")
            || name.starts_with("ccmni")
            || name.starts_with("swlan")
            || name.starts_with("seth_lte")
            || name.starts_with("sipa_eth"))
        {
            continue;
        }
        let mut cols = counters.split_ascii_whitespace();
        if let (Some(rx), Some(tx)) = (
            cols.next().and_then(|v| v.parse().ok()),
            cols.nth(7).and_then(|v| v.parse().ok()),
        ) {
            out.insert(name.to_string(), Pair { rx, tx });
        }
    }
    out
}
fn socket_address(s: &str) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if port == 0 || !addr.is_ascii() {
        return None;
    }
    let ip: IpAddr = match addr.len() {
        8 => Ipv4Addr::from(u32::from_str_radix(addr, 16).ok()?.to_ne_bytes()).into(),
        32 => {
            let mut b = [0u8; 16];
            for i in 0..4 {
                b[i * 4..i * 4 + 4].copy_from_slice(
                    &u32::from_str_radix(&addr[i * 8..i * 8 + 8], 16)
                        .ok()?
                        .to_ne_bytes(),
                );
            }
            Ipv6Addr::from(b).to_canonical()
        }
        _ => return None,
    };
    (!ip.is_unspecified() && !ip.is_loopback()).then_some((ip, port))
}
fn valid_mac(s: &str) -> bool {
    s.len() == 17
        && s != "00:00:00:00:00:00"
        && s.split(':').count() == 6
        && s.split(':')
            .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        && u8::from_str_radix(&s[..2], 16).is_ok_and(|v| v & 1 == 0)
}
fn tether_ifaces(s: &str) -> BTreeSet<&str> {
    s.lines()
        .skip_while(|l| l.trim() != "Tether state:")
        .skip(1)
        .take(32)
        .take_while(|l| !l.trim_start().starts_with("Upstream wanted:"))
        .filter_map(|line| {
            let (name, state) = line.trim().split_once(" - ")?;
            (state.starts_with("TetheredState")
                && name.len() <= 15
                && !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
            .then_some(name)
        })
        .collect()
}
#[derive(Debug, Clone, Serialize)]
struct Client {
    mac: String,
    device: String,
    ips: Vec<IpAddr>,
}
fn clients(state: &str, neighbors: &str) -> BTreeMap<String, Client> {
    let ifaces = tether_ifaces(state);
    let mut out = BTreeMap::new();
    for line in neighbors.lines().take(512) {
        let mut cols = line.split_ascii_whitespace();
        let (Some(ip), Some("dev"), Some(d), Some("lladdr"), Some(mac)) = (
            cols.next().and_then(|i| i.parse::<IpAddr>().ok()),
            cols.next(),
            cols.next(),
            cols.next(),
            cols.next(),
        ) else {
            continue;
        };
        if !ifaces.contains(d)
            || !valid_mac(mac)
            || !cols.any(|s| matches!(s, "REACHABLE" | "DELAY" | "STALE" | "PROBE" | "PERMANENT"))
        {
            continue;
        }
        let m = mac.to_ascii_lowercase();
        let c = out.entry(m.clone()).or_insert_with(|| Client {
            mac: m,
            device: d.into(),
            ips: Vec::new(),
        });
        if c.ips.len() < 8 {
            c.ips.push(ip);
        }
    }
    out
}
type Networks = Vec<(IpAddr, u32, String, bool)>;
fn regions(opts: &Options) -> Networks {
    opts.regions
        .iter()
        .take(64)
        .filter_map(|r| {
            if r.code.len() != 2 || !r.code.bytes().all(|b| b.is_ascii_uppercase()) {
                return None;
            }
            let (ip, n) = r.cidr.split_once('/')?;
            let n = n.parse::<u32>().ok()?;
            let ip = ip.parse::<IpAddr>().ok()?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return None;
            }
            match ip {
                IpAddr::V4(v)
                    if (8..=32).contains(&n)
                        && !v.is_private()
                        && !v.is_link_local()
                        && u32::from(v).trailing_zeros() >= 32 - n => {}
                IpAddr::V6(v)
                    if (16..=128).contains(&n)
                        && v.segments()[0] >> 13 == 1
                        && u128::from(v).trailing_zeros() >= 128 - n => {}
                _ => return None,
            }
            Some((ip, n, r.code.clone(), r.block))
        })
        .collect()
}
fn country(ip: IpAddr, nets: &Networks) -> Option<&str> {
    nets.iter()
        .filter(|(network, n, _, _)| match (*network, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros() >= *n,
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros() >= *n,
            _ => false,
        })
        .max_by_key(|r| r.1)
        .map(|r| r.2.as_str())
}
async fn sockets(nets: &Networks) -> Vec<Value> {
    let mut out = Vec::new();
    for protocol in ["tcp", "tcp6", "udp", "udp6"] {
        use tokio::io::AsyncReadExt;
        let Ok(file) = tokio::fs::File::open(format!("/proc/net/{protocol}")).await else {
            continue;
        };
        let mut text = String::new();
        if file
            .take(512 * 1024)
            .read_to_string(&mut text)
            .await
            .is_err()
        {
            continue;
        }
        for line in text.lines().skip(1) {
            let mut cols = line.split_ascii_whitespace();
            let Some((ip, port)) = cols.nth(2).and_then(socket_address) else {
                continue;
            };
            if cols.next() != Some("01") {
                continue;
            }
            let Some(uid) = cols
                .nth(3)
                .and_then(|s| s.parse::<u32>().ok())
                .filter(|u| app_uid(*u))
            else {
                continue;
            };
            out.push(json!({"ip":ip,"port":port,"protocol":protocol,"uid":uid,"country":country(ip,nets)}));
            if out.len() == 128 {
                return out;
            }
        }
    }
    out
}

fn within(start: u16, end: u16, minute: u16) -> bool {
    if start >= 1440 || end >= 1440 || start == end {
        return false;
    }
    if start < end {
        (start..end).contains(&minute)
    } else {
        minute >= start || minute < end
    }
}
fn plan(
    opts: &Options,
    nets: &Networks,
    clients: &BTreeMap<String, Client>,
    ledger: &Ledger,
    now: u64,
    minute: u16,
    packages: &BTreeMap<u32, String>,
) -> String {
    let mut rules = String::new();
    for l in opts.limits.iter().take(24) {
        if !app_uid(l.uid) || l.mb == 0 || packages.get(&l.uid) != Some(&l.package) {
            continue;
        }
        let Some(usage) = ledger.totals.get(&l.uid.to_string()) else {
            continue;
        };
        let used = if l.monthly {
            usage.month.bytes()
        } else {
            usage.day.bytes()
        };
        if used >= l.mb.saturating_mul(1024 * 1024) {
            rules.push_str(&format!(
                "app {} {}\n",
                l.uid,
                if l.mobile { "mobile" } else { "all" }
            ));
        }
    }
    for device in opts.devices.iter().take(32) {
        let Some(c) = clients.get(&device.mac) else {
            continue;
        };
        if within(device.start, device.end, minute) || now < device.until {
            rules.push_str(&format!("peer {} {} 0\n", c.device, c.mac));
        } else if (16..=100_000).contains(&device.kbps) {
            rules.push_str(&format!("peer {} {} {}\n", c.device, c.mac, device.kbps));
        }
    }
    for (ip, n, _, block) in nets {
        if *block {
            rules.push_str(&format!("region {ip}/{n}\n"));
        }
    }
    rules
}
#[derive(Default)]
struct Monitor {
    ledger: Ledger,
    initialized: bool,
    last_save: Option<Instant>,
    latest: Option<Instant>,
    last_clients: Option<Instant>,
    revision: u64,
    clients: BTreeMap<String, Client>,
    has_counts: bool,
    has_tether: bool,
    previous: String,
    recent: Value,
}
static STATE: tokio::sync::Mutex<Option<Monitor>> = tokio::sync::Mutex::const_new(None);
const PLAN: &str = "/dev/.ihateads_limits";
async fn store(path: &std::path::Path, bytes: &[u8]) -> bool {
    use tokio::io::AsyncWriteExt;
    let tmp = path.with_extension("limits.tmp");
    let _ = tokio::fs::remove_file(&tmp).await;
    let Ok(mut f) = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .await
    else {
        return false;
    };
    f.write_all(bytes).await.is_ok()
        && f.flush().await.is_ok()
        && tokio::fs::rename(tmp, path).await.is_ok()
}
async fn sample(config: &SharedConfig, visible: bool) -> Value {
    let mut guard = STATE.lock().await;
    let (enabled, opts, rev) = {
        let c = config.read().await;
        let Some(v) = c.extra.get("network_tools") else {
            if guard.is_none() && !std::path::Path::new(PLAN).exists() {
                return json!({"enabled":false});
            }
            drop(c);
            return clear(&mut guard).await;
        };
        (
            c.enabled,
            serde_json::from_value::<Options>(v.clone()).unwrap_or_default(),
            config.revision(),
        )
    };
    if !opts.enabled {
        return clear(&mut guard).await;
    }
    let state = guard.get_or_insert_with(Monitor::default);
    let file = crate::config::data_dir().join("traffic_totals.json");
    if !state.initialized {
        if let Ok(bytes) = tokio::fs::read(&file).await {
            state.ledger = serde_json::from_slice(&bytes).unwrap_or_default();
        }
        state.initialized = true;
    }
    let force = state.revision != rev;
    let now = unix_now();
    let minute = state.ledger.roll(now);
    let nets = regions(&opts);
    if (visible || !opts.devices.is_empty())
        && (force
            || state
                .last_clients
                .is_none_or(|t| t.elapsed().as_secs() >= 15))
    {
        let tether = tool("dumpsys", &["tethering"]).await;
        state.has_tether = tether.contains("Tether state:");
        let neigh = if tether_ifaces(&tether).is_empty() {
            String::new()
        } else {
            tool("ip", &["neigh", "show"]).await
        };
        state.clients = clients(&tether, &neigh);
        state.last_clients = Some(Instant::now());
    }
    if force
        || state
            .latest
            .is_none_or(|t| t.elapsed().as_secs() >= if visible { 3 } else { 25 })
    {
        let counts = counters().await;
        state.has_counts = !counts.is_empty();
        let devices = interfaces(
            &tokio::fs::read_to_string("/proc/net/dev")
                .await
                .unwrap_or_default(),
        );
        let mut traffic = Pair::default();
        let mut mobile = Pair::default();
        for (name, bytes) in &devices {
            traffic.add(*bytes);
            if crate::list_schedule::classify_iface(name) == crate::list_schedule::NetType::Mobile {
                mobile.add(*bytes);
            }
        }
        if !devices.is_empty() {
            state.ledger.sample("mobile".into(), mobile);
            state.ledger.sample("all".into(), traffic);
        }
        let mut packages = BTreeMap::new();
        if !opts.limits.is_empty() {
            for line in tokio::fs::read_to_string("/data/system/packages.list")
                .await
                .unwrap_or_default()
                .lines()
            {
                let mut fields = line.split_whitespace();
                if let (Some(pkg), Some(uid)) =
                    (fields.next(), fields.next().and_then(|u| u.parse().ok()))
                {
                    if app_uid(uid) {
                        packages.entry(uid).or_insert_with(|| pkg.to_string());
                    }
                }
            }
        }
        for (uid, pair) in &counts {
            state.ledger.sample(uid.to_string(), *pair);
        }
        let rules = if enabled {
            plan(
                &opts,
                &nets,
                &state.clients,
                &state.ledger,
                now,
                minute,
                &packages,
            )
        } else {
            String::new()
        };
        if config.revision() != rev {
            return json!({"enabled":true,"refresh":true});
        }
        let change = rules != state.previous;
        let mut synced = true;
        if !rules.is_empty() {
            let content = format!("{} {}\n{}", std::process::id(), now + 120, rules);
            synced = store(std::path::Path::new(PLAN), content.as_bytes()).await;
        } else if change || force || state.latest.is_none() {
            let _ = tokio::fs::remove_file(PLAN).await;
        }
        if synced && change {
            crate::request_iptables_sync();
            state.previous = rules;
        }
        if state.last_save.is_none_or(|t| t.elapsed().as_secs() >= 300) || change {
            if let Ok(bytes) = serde_json::to_vec(&state.ledger) {
                if store(&file, &bytes).await {
                    state.last_save = Some(Instant::now());
                }
            }
        }
        state.latest = Some(Instant::now());
        state.revision = rev;
        state.recent = json!({"at":now,"bytes":traffic,"apps":counts,"rules_saved":synced});
    }
    if !visible {
        return Value::Null;
    }
    let connections = sockets(&nets).await;
    let mut result = state.recent.clone();
    result["enabled"] = json!(true);
    result["protection"] = json!(enabled);
    result["counters"] = json!(state.has_counts);
    result["tether"] = json!(state.has_tether);
    result["usage"] = json!(&state.ledger.totals);
    result["clients"] = json!(&state.clients);
    result["connections"] = json!(connections);
    result
}
async fn clear(guard: &mut Option<Monitor>) -> Value {
    if guard.take().is_some() || std::path::Path::new(PLAN).exists() {
        if tokio::fs::remove_file(PLAN).await.is_ok() {
            crate::request_iptables_sync();
        }
        let _ = tokio::fs::remove_file(crate::config::data_dir().join("traffic_totals.json")).await;
    }
    json!({"enabled":false})
}
pub async fn activity(config: &SharedConfig) -> Value {
    sample(config, true).await
}
pub fn spawn(config: SharedConfig) {
    tokio::spawn(async move {
        loop {
            sample(&config, false).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catches_network_rollover_and_counter_reset() {
        let mut a = Ledger::default();
        a.roll(1710550000);
        for n in [55, 57, 0, 9] {
            a.sample("x".into(), Pair { rx: n, tx: 0 });
        }
        assert_eq!(a.totals["x"].day.rx, 11);
        a.roll(1710550000 + 86400);
        assert_eq!(a.totals["x"].day.rx, 0);
        assert_eq!(a.totals["x"].month.rx, 11);
        a.roll(1710550000 + 86400 * 32);
        assert_eq!(a.totals["x"].month.rx, 0);
        assert!(within(1380, 420, 65));
        assert!(!within(1380, 420, 420));
        assert!(!within(0, 0, 420));
    }
    #[test]
    fn android_netstats_and_socket_formats() {
        assert_eq!(per_uid("mAppUidStatsMap:\n uid rxBytes rxPackets txBytes txPackets\n 10040 120 2 300 3\n 0 4 2 4 2\n",false)[&10040].bytes(),420);
        assert_eq!(
            per_uid(
                "1 wlan0 0x0 10021 0 10 1 11 2\n2 wlan0 0x001 10021 0 3 1 4 2\n",
                true
            )[&10021]
                .bytes(),
            21
        );
        assert_eq!(
            socket_address("08080808:01BB"),
            Some(("8.8.8.8".parse().unwrap(), 443))
        );
        assert_eq!(
            socket_address("0000000000000000FFFF000008080808:0035"),
            Some(("8.8.8.8".parse().unwrap(), 53))
        );
        assert!(socket_address("x").is_none());
    }
    #[test]
    fn only_tethered_devices_and_selected_packages() {
        let c=clients(" Tether state:\n wlan1 - TetheredState - lastError = 0\n wlan0 - AvailableState\n Upstream wanted: true","192.168.8.20 dev wlan1 lladdr 02:01:02:03:04:05 REACHABLE\n192.168.1.1 dev wlan0 lladdr 06:12:34:56:78:88 REACHABLE");
        assert_eq!(c.len(), 1);
        assert!(!valid_mac("01:00:00:00:00:00"));
        let opts:Options=serde_json::from_value(json!({"limits":[{"uid":10021,"package":"example","mb":1,"monthly":false}],"devices":[{"mac":"02:01:02:03:04:05","start":0,"end":0,"until":80}],"regions":[{"code":"GB","cidr":"8.8.8.0/24","block":true},{"code":"AZ","cidr":"0.0.0.0/0","block":true}]})).unwrap();
        let nets = regions(&opts);
        assert_eq!(nets.len(), 1);
        assert_eq!(country("8.8.8.8".parse().unwrap(), &nets), Some("GB"));
        let mut ledger = Ledger::default();
        ledger.totals.entry("10021".into()).or_default().day.tx = 1 << 20;
        let a = plan(&opts, &nets, &c, &ledger, 60, 55, &BTreeMap::new());
        assert_eq!(a, "peer wlan1 02:01:02:03:04:05 0\nregion 8.8.8.0/24\n");
        let a = plan(
            &opts,
            &nets,
            &c,
            &ledger,
            90,
            55,
            &BTreeMap::from([(10021, "example".to_string())]),
        );
        assert_eq!(a, "app 10021 all\nregion 8.8.8.0/24\n");
    }
}

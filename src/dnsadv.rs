//! Advanced DNS settings (v1.0.142): custom block addresses, names answered by the network's
//! own DNS server, and removing the Encrypted Client Hello key from HTTPS records.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::RwLock;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------- block addresses

struct BlockIps {
    raw4: String,
    raw6: String,
    v4: [u8; 4],
    v6: [u8; 16],
}

static BLOCK_IPS: RwLock<BlockIps> = RwLock::new(BlockIps {
    raw4: String::new(),
    raw6: String::new(),
    v4: [0; 4],
    v6: [0; 16],
});

/// Keep the addresses used for blocked A / AAAA answers in step with the config. Cheap when
/// nothing changed (two string compares under a read lock).
pub fn sync_block_ips(raw4: &str, raw6: &str) {
    if let Ok(g) = BLOCK_IPS.read() {
        if g.raw4 == raw4 && g.raw6 == raw6 {
            return;
        }
    }
    let v4 = raw4.trim().parse::<Ipv4Addr>().map(|a| a.octets()).unwrap_or([0; 4]);
    let v6 = raw6.trim().parse::<Ipv6Addr>().map(|a| a.octets()).unwrap_or([0; 16]);
    if let Ok(mut g) = BLOCK_IPS.write() {
        g.raw4 = raw4.to_string();
        g.raw6 = raw6.to_string();
        g.v4 = v4;
        g.v6 = v6;
    }
}

pub fn block_ip4() -> [u8; 4] {
    BLOCK_IPS.read().map(|g| g.v4).unwrap_or([0; 4])
}

pub fn block_ip6() -> [u8; 16] {
    BLOCK_IPS.read().map(|g| g.v6).unwrap_or([0; 16])
}

// ---------------------------------------------------------------- network DNS names

/// Suffixes that only the local network's DNS server can answer.
const LOCAL_SUFFIXES: &[&str] = &[".lan", ".home", ".internal", ".home.arpa", ".localdomain", ".fritz.box"];

/// True when `qname` should be asked to the DNS server of the network in use.
pub fn wants_network_dns(qname: &str, local_names: bool, fallback_domains: &[String]) -> bool {
    let d = qname.trim_end_matches('.');
    if d.is_empty() {
        return false;
    }
    let lower;
    let d = if d.bytes().any(|b| b.is_ascii_uppercase()) {
        lower = d.to_ascii_lowercase();
        lower.as_str()
    } else {
        d
    };
    if fallback_domains
        .iter()
        .any(|f| d == f || (d.len() > f.len() && d.ends_with(f.as_str()) && d.as_bytes()[d.len() - f.len() - 1] == b'.'))
    {
        return true;
    }
    if !local_names {
        return false;
    }
    // Reverse lookups for private addresses belong to the local network too.
    if d.ends_with(".in-addr.arpa") {
        let rev: Vec<&str> = d.trim_end_matches(".in-addr.arpa").split('.').collect();
        if let Some(first) = rev.last() {
            let second = rev.get(rev.len().wrapping_sub(2)).copied().unwrap_or("");
            return *first == "10"
                || (*first == "192" && second == "168")
                || (*first == "172" && second.parse::<u8>().map(|n| (16..=31).contains(&n)).unwrap_or(false));
        }
        return false;
    }
    !d.contains('.') || LOCAL_SUFFIXES.iter().any(|s| d.ends_with(s))
}

struct NetDns {
    at: Option<Instant>,
    generation: u64,
    servers: Vec<String>,
}

static NET_DNS: RwLock<NetDns> = RwLock::new(NetDns { at: None, generation: 0, servers: Vec::new() });
const NET_DNS_MAX_AGE: Duration = Duration::from_secs(60);

/// Parse `dumpsys connectivity`: the DNS servers of each network, Wi-Fi / Ethernet first.
pub fn parse_network_dns(dump: &str) -> Vec<String> {
    let mut wifi = Vec::new();
    let mut other = Vec::new();
    for line in dump.lines() {
        let Some(i) = line.find("InterfaceName: ") else { continue };
        let iface = line[i + 15..].split_whitespace().next().unwrap_or("");
        let Some(j) = line.find("DnsAddresses: [") else { continue };
        let rest = &line[j + 15..];
        let list = &rest[..rest.find(']').unwrap_or(rest.len())];
        let is_wifi = iface.starts_with("wlan") || iface.starts_with("eth");
        for a in list.split(',') {
            let ip = a.trim().trim_start_matches('/');
            if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
                let s = match addr {
                    std::net::IpAddr::V4(v) => format!("{}:53", v),
                    std::net::IpAddr::V6(v) => format!("[{}]:53", v),
                };
                if !wifi.contains(&s) && !other.contains(&s) {
                    if is_wifi { wifi.push(s) } else { other.push(s) }
                }
            }
        }
    }
    wifi.extend(other);
    wifi
}

/// The DNS servers of the networks in use (refreshed after a network change or a minute).
pub async fn network_dns_servers(generation: u64) -> Vec<String> {
    if let Ok(g) = NET_DNS.read() {
        if g.generation == generation && g.at.map(|t| t.elapsed() < NET_DNS_MAX_AGE).unwrap_or(false) {
            return g.servers.clone();
        }
    }
    let dump = tokio::task::spawn_blocking(|| {
        std::process::Command::new("dumpsys")
            .arg("connectivity")
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default()
    })
    .await
    .unwrap_or_default();
    let servers = parse_network_dns(&dump);
    if let Ok(mut g) = NET_DNS.write() {
        g.at = Some(Instant::now());
        g.generation = generation;
        g.servers = servers.clone();
    }
    servers
}

// ---------------------------------------------------------------- ECH

const TYPE_HTTPS: u16 = 65;
const SVC_KEY_ECH: u16 = 5;

/// Walk a (possibly compressed) name at `pos`; returns the end of the name in place and the
/// lowest compression-pointer target seen.
fn skip_name(p: &[u8], mut pos: usize, min_ptr: &mut usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *p.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            let target = ((len & 0x3F) << 8) | *p.get(pos + 1)? as usize;
            *min_ptr = (*min_ptr).min(target);
            // Names pointed to are earlier in the packet; they were checked when walked.
            return Some(pos + 2);
        }
        pos += 1 + len;
    }
    None
}

/// Remove the `ech` SvcParam from every HTTPS record in `resp`. Returns None when there was
/// nothing to remove or the packet cannot be rewritten safely (a compression pointer would
/// point past a removed byte).
pub fn strip_ech(resp: &[u8]) -> Option<Vec<u8>> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let rr_total = (u16::from_be_bytes([resp[6], resp[7]])
        + u16::from_be_bytes([resp[8], resp[9]])
        + u16::from_be_bytes([resp[10], resp[11]])) as usize;
    let mut min_ptr = usize::MAX;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(resp, pos, &mut min_ptr)? + 4;
    }
    // (rdlength offset, ech param start, ech param end)
    let mut cuts: Vec<(usize, usize, usize)> = Vec::new();
    for _ in 0..rr_total {
        pos = skip_name(resp, pos, &mut min_ptr)?;
        let rtype = u16::from_be_bytes([*resp.get(pos)?, *resp.get(pos + 1)?]);
        let rdlen_at = pos + 8;
        let rdlen = u16::from_be_bytes([*resp.get(rdlen_at)?, *resp.get(rdlen_at + 1)?]) as usize;
        let start = rdlen_at + 2;
        let end = start + rdlen;
        if end > resp.len() {
            return None;
        }
        if rtype == TYPE_HTTPS && rdlen >= 3 {
            // priority(2) + TargetName (uncompressed per RFC 9460) + SvcParams
            let mut q = start + 2;
            let mut ignore = usize::MAX;
            q = skip_name(&resp[..end], q, &mut ignore)?;
            while q + 4 <= end {
                let key = u16::from_be_bytes([resp[q], resp[q + 1]]);
                let len = u16::from_be_bytes([resp[q + 2], resp[q + 3]]) as usize;
                let pend = q + 4 + len;
                if pend > end {
                    return None;
                }
                if key == SVC_KEY_ECH {
                    cuts.push((rdlen_at, q, pend));
                }
                q = pend;
            }
        }
        pos = end;
    }
    if cuts.is_empty() {
        return None;
    }
    if min_ptr != usize::MAX && min_ptr >= cuts[0].1 {
        return None;
    }
    let mut out = Vec::with_capacity(resp.len());
    let mut last = 0;
    let mut fix: Vec<(usize, usize)> = Vec::new(); // (rdlength offset in out, bytes removed)
    for (rdlen_at, a, b) in &cuts {
        out.extend_from_slice(&resp[last..*a]);
        fix.push((*rdlen_at - removed_before(&cuts, *rdlen_at), b - a));
        last = *b;
    }
    out.extend_from_slice(&resp[last..]);
    for (at, n) in fix {
        let old = u16::from_be_bytes([out[at], out[at + 1]]) as usize;
        let new = (old - n) as u16;
        out[at..at + 2].copy_from_slice(&new.to_be_bytes());
    }
    Some(out)
}

fn removed_before(cuts: &[(usize, usize, usize)], offset: usize) -> usize {
    cuts.iter().filter(|(_, _, b)| *b <= offset).map(|(_, a, b)| b - a).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn https_resp(with_ech: bool, two: bool) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, if two { 2 } else { 1 }, 0, 0, 0, 0];
        p.extend_from_slice(b"\x07example\x03com\x00");
        p.extend_from_slice(&[0, 65, 0, 1]);
        for _ in 0..if two { 2 } else { 1 } {
            p.extend_from_slice(&[0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 0, 60]);
            let mut rd = vec![0, 1, 0]; // priority 1, TargetName "."
            rd.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']); // alpn=h2
            if with_ech {
                rd.extend_from_slice(&[0, 5, 0, 4, 0xAA, 0xBB, 0xCC, 0xDD]);
            }
            rd.extend_from_slice(&[0, 4, 0, 4, 1, 2, 3, 4]); // ipv4hint
            p.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            p.extend_from_slice(&rd);
        }
        p
    }

    #[test]
    fn ech_is_removed_and_lengths_fixed() {
        let with = https_resp(true, true);
        let without = https_resp(false, true);
        assert_eq!(strip_ech(&with).unwrap(), without);
        assert!(strip_ech(&without).is_none());
        assert_eq!(strip_ech(&https_resp(true, false)).unwrap(), https_resp(false, false));
        assert!(strip_ech(&with[..with.len() - 3]).is_none());
    }

    #[test]
    fn network_names() {
        let fb = vec!["corp.example".to_string()];
        assert!(wants_network_dns("intranet.corp.example", false, &fb));
        assert!(wants_network_dns("corp.example.", false, &fb));
        assert!(!wants_network_dns("notcorp.example", false, &fb));
        assert!(wants_network_dns("router.lan", true, &[]));
        assert!(wants_network_dns("nas", true, &[]));
        assert!(wants_network_dns("1.1.168.192.in-addr.arpa", true, &[]));
        assert!(!wants_network_dns("8.8.8.8.in-addr.arpa", true, &[]));
        assert!(!wants_network_dns("router.lan", false, &[]));
        assert!(!wants_network_dns("example.com", true, &[]));
    }

    #[test]
    fn parses_dumpsys() {
        let d = "  NetworkAgentInfo{... InterfaceName: rmnet_data5 LinkAddresses: [ 100.1.1.2/30 ] DnsAddresses: [ /80.251.201.178,/2a02:aa0::56 ] Domains: null\n\
                 InterfaceName: wlan0 LinkAddresses: [ 192.168.43.24/24 ] DnsAddresses: [ /192.168.43.1 ]\n\
                 InterfaceName: rmnet_data2 LinkAddresses: [ ] DnsAddresses: [ ]";
        assert_eq!(parse_network_dns(d), vec!["192.168.43.1:53", "80.251.201.178:53", "[2a02:aa0::56]:53"]);
    }

    #[test]
    fn block_ips_follow_config() {
        sync_block_ips("10.0.0.9", "");
        assert_eq!(block_ip4(), [10, 0, 0, 9]);
        assert_eq!(block_ip6(), [0; 16]);
        sync_block_ips("", "");
        assert_eq!(block_ip4(), [0; 4]);
    }
}

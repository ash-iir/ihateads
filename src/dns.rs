use crate::config::{ProxyConfig, SharedConfig};
use crate::filter::FilterEngine;
use crate::stats::Stats;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
#[cfg(any(target_os = "linux", target_os = "android"))]
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::broadcast;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const DNS_HEADER_LEN: usize = 12;
const MAX_UDP_PACKET: usize = 4096;
const STANDARD_UDP_LIMIT: usize = 512;
const MAX_TCP_PACKET: usize = 65535;
const BLOCKED_TTL: u32 = 60;
const SAFESEARCH_TTL: u32 = 300;
const STALE_GRACE_TTL: Duration = Duration::from_secs(300);
const STALE_RESPONSE_TTL: u32 = 5;
const MIN_CACHE_TTL: u32 = 10;
const MAX_CACHE_TTL: u32 = 3600;
const DEFAULT_NEGATIVE_TTL: u32 = 60;
/// Default whole-lookup budget; overridden at runtime by `tuning.dns_timeout_ms`.
const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(2500);

/// Upstream lookups always end (answer, error or timeout) within a few seconds, so lookups still
/// open with none ending for this long mean the upstream path is stuck, not that the network is
/// down (a real outage ends every lookup with a timeout).
pub const UPSTREAM_WEDGED_AFTER: Duration = Duration::from_secs(60);
static UP_INFLIGHT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static UP_PROGRESS_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Monotonic milliseconds (does not run while the phone sleeps).
fn mono_ms() -> u64 {
    static BASE: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    BASE.get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

/// Counts one upstream lookup while it is open; starting the first one or ending any one is progress.
struct UpstreamTrack;

impl UpstreamTrack {
    fn start() -> Self {
        use std::sync::atomic::Ordering;
        if UP_INFLIGHT.fetch_add(1, Ordering::AcqRel) == 0 {
            UP_PROGRESS_MS.store(mono_ms(), Ordering::Release);
        }
        UpstreamTrack
    }
}

impl Drop for UpstreamTrack {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering;
        UP_PROGRESS_MS.store(mono_ms(), Ordering::Release);
        UP_INFLIGHT.fetch_sub(1, Ordering::AcqRel);
    }
}

/// True when upstream lookups are open and none started from idle or ended for
/// `UPSTREAM_WEDGED_AFTER`.
pub fn upstream_wedged() -> bool {
    use std::sync::atomic::Ordering;
    upstream_wedged_at(
        UP_INFLIGHT.load(Ordering::Acquire),
        UP_PROGRESS_MS.load(Ordering::Acquire),
        mono_ms(),
    )
}

fn upstream_wedged_at(inflight: usize, progress_ms: u64, now_ms: u64) -> bool {
    inflight > 0 && now_ms.saturating_sub(progress_ms) > UPSTREAM_WEDGED_AFTER.as_millis() as u64
}
/// Budget for one exchange on an already-open pooled connection (1 RTT). Scaled up with a larger
/// `dns_timeout_ms` (28% of it) so satellite/2G users don't discard healthy-but-slow sockets.
const POOLED_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(700);
/// Plain UDP retransmit schedule: first resend after 400 ms, then 800 ms, then every 1200 ms.
const PLAIN_RETRANSMIT_INITIAL: Duration = Duration::from_millis(400);
const PLAIN_RETRANSMIT_MAX: Duration = Duration::from_millis(1200);
/// UDP receive buffer for upstream replies (max datagram size, never truncate EDNS answers).
const UPSTREAM_UDP_RECV_BUF: usize = 65535;
/// Max concurrent new TCP+TLS connections (handshake + first exchange) per upstream.
const POOL_MAX_NEW_CONNS_PER_HOST: usize = 4;
/// Backstop re-check of the pool for a query waiting for a handshake slot; normally a
/// returned connection wakes it at once.
const POOL_WAIT_POLL: Duration = Duration::from_millis(250);
/// Max encrypted (DoH/DoT) attempts allowed to keep running in the background after the
/// plain-UDP hedge already answered. Beyond this the primary runs inline (old behaviour).
const MAX_DETACHED_PRIMARIES: usize = 64;
const FALLBACK_TIMEOUT: Duration = Duration::from_millis(1500);
/// Whole budget for asking the local network's own DNS server (discovery + two servers).
const NETWORK_DNS_TOTAL_TIMEOUT: Duration = Duration::from_millis(3500);
/// Whole budget of one cache-miss lookup (slot wait, upstream, last resorts), kept below the
/// ~5 s after which Android's resolver gives up and asks again. Raised with `dns_timeout_ms`.
const LOOKUP_DEADLINE_MIN: Duration = Duration::from_millis(4800);
/// Part of the lookup budget kept for the network's own DNS as the fail-open last resort.
const NETWORK_LAST_RESORT_RESERVE: Duration = Duration::from_millis(800);
/// Extra wait for a coalesced follower beyond the leader's budget.
const FOLLOWER_GRACE: Duration = Duration::from_millis(250);
const HEDGED_RACE_DELAY: Duration = Duration::from_millis(250);
const HOT_PREFETCH_MIN_HITS: u32 = 3;
const TCP_CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const BOOTSTRAP_TTL: Duration = Duration::from_secs(600);
const POOL_MAX_IDLE_PER_HOST: usize = 16;
// Many DoT/DoH servers and carrier CGNATs drop idle TCP flows well before 45 s.
const POOL_IDLE_TTL: Duration = Duration::from_secs(20);
/// Max concurrent upstream lookups (cache-miss leaders). Past it a lookup waits for a slot
/// (no socket held while waiting) instead of opening more sockets (review DNS #4: EMFILE).
const MAX_INFLIGHT_UPSTREAM: usize = 256;
/// Max concurrent per-datagram query tasks per UDP listener; extra datagrams are dropped
/// (the client retransmits) so a flood cannot grow memory without bound.
const MAX_PENDING_UDP_QUERIES: usize = 4096;
/// Max concurrent DNS-over-TCP client connections (netd only uses TCP for TC=1 retries).
const MAX_TCP_CLIENTS: usize = 64;
/// Cache TTL cap for answers that came from the plaintext UDP/53 fallback while the
/// configured mode is DoH/DoT, so the encrypted upstream replaces them soon (review DNS #3).
const PLAIN_FALLBACK_MAX_TTL: u32 = 60;
/// Total byte budget of the DNS answer cache (review DNS #9).
const CACHE_MAX_BYTES: usize = 8 * 1024 * 1024;
/// Answers larger than this are served but not cached.
const CACHE_MAX_ENTRY_BYTES: usize = 8192;

// Common DNS QTYPEs (RFC 1035, 3596, 9460, etc.)
pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SRV: u16 = 33;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_SVCB: u16 = 64;
pub const QTYPE_HTTPS: u16 = 65;
pub const QTYPE_ANY: u16 = 255;

pub const QCLASS_IN: u16 = 1;

// DNS Header Flags
const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const RCODE_NOERROR: u16 = 0;
const RCODE_SERVFAIL: u16 = 2;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_REFUSED: u16 = 5;
const RCODE_FORMERR: u16 = 1;
const RCODE_NOTIMP: u16 = 4;
const OPCODE_MASK: u16 = 0x7800;
const QTYPE_DNAME: u16 = 39;

/// Parsed DNS query metadata from an RFC 1035 wire packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Byte offset immediately after the first question (QNAME + QTYPE + QCLASS).
    pub question_end: usize,
    /// Client advertised EDNS0 UDP payload size if OPT record present.
    pub edns_udp_size: Option<u16>,
}

/// Parse an RFC 1035 DNS query packet.
pub fn parse_dns_query(packet: &[u8]) -> Result<DnsQuestion, &'static str> {
    if packet.len() < DNS_HEADER_LEN {
        return Err("packet shorter than 12-byte DNS header");
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);
    let nscount = u16::from_be_bytes([packet[8], packet[9]]);
    let arcount = u16::from_be_bytes([packet[10], packet[11]]);

    if qdcount == 0 {
        return Err("DNS query has zero questions");
    }

    let (qname, offset) = decode_dns_name(packet, DNS_HEADER_LEN)?;
    if offset + 4 > packet.len() {
        return Err("truncated question section");
    }

    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    let question_end = offset + 4;

    // Optionally scan for EDNS0 OPT record in additional section to learn client UDP payload size.
    let edns_udp_size = if arcount > 0 {
        scan_edns_udp_size(packet, question_end, qdcount, ancount, nscount, arcount)
    } else {
        None
    };

    Ok(DnsQuestion {
        id,
        flags,
        qname,
        qtype,
        qclass,
        question_end,
        edns_udp_size,
    })
}

/// `decode_dns_name` error for a label that contains a '.' byte (answered with FORMERR).
pub const ERR_DOT_IN_LABEL: &str = "DNS label contains '.'";

/// Header-only FORMERR reply (no question section) for a query that cannot be parsed
/// safely. None when the packet is too short to carry an id.
pub fn build_formerr_header(query: &[u8]) -> Option<Vec<u8>> {
    build_rcode_header(query, RCODE_FORMERR)
}

/// Header-only reply with `rcode`. None when the packet is too short to carry an id.
fn build_rcode_header(query: &[u8], rcode: u16) -> Option<Vec<u8>> {
    if query.len() < DNS_HEADER_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let opcode = flags & OPCODE_MASK;
    let resp_flags = FLAG_QR | opcode | (flags & FLAG_RD) | FLAG_RA | rcode;
    let mut out = Vec::with_capacity(DNS_HEADER_LEN);
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    Some(out)
}

/// A packet that must not be handled as a standard query: `Some(reply)` (`Some(None)` = drop
/// it). Responses (QR=1) are dropped, other opcodes (NOTIFY, UPDATE, ...) get NOTIMP, and a
/// query that cannot be parsed gets FORMERR at once instead of silence (the client would wait
/// for its timeout). `None` for a normal query.
fn non_query_reply(
    query: &[u8],
    parsed: &Result<DnsQuestion, &'static str>,
) -> Option<Option<Vec<u8>>> {
    if query.len() < DNS_HEADER_LEN {
        return Some(None);
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & FLAG_QR != 0 {
        return Some(None);
    }
    if flags & OPCODE_MASK != 0 {
        return Some(build_rcode_header(query, RCODE_NOTIMP));
    }
    match parsed {
        Ok(_) => None,
        Err(_) => Some(build_formerr_header(query)),
    }
}

/// Decode a DNS domain name starting at `start`, supporting RFC 1035 compression pointers.
/// Returns `(normalized_lowercase_domain, next_offset_after_name_in_packet)`.
pub fn decode_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    let mut name = String::with_capacity(64);
    let mut pos = start;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    loop {
        if pos >= packet.len() {
            return Err("unexpected EOF while decoding DNS name");
        }
        let len = packet[pos];

        if len == 0 {
            if next_offset.is_none() {
                next_offset = Some(pos + 1);
            }
            break;
        }

        // Compression pointer (top two bits set: 0b11xx_xxxx)
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return Err("truncated DNS compression pointer");
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() {
                return Err("DNS compression pointer out of bounds");
            }
            if next_offset.is_none() {
                next_offset = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return Err("DNS compression pointer loop detected");
            }
            pos = ptr;
            continue;
        }

        // Reserved label types (01 or 10)
        if (len & 0xC0) != 0 {
            return Err("invalid DNS label type");
        }

        let label_len = len as usize;
        pos += 1;
        if pos + label_len > packet.len() {
            return Err("truncated DNS label");
        }
        // A '.' inside one label would decode to the same text as several labels
        // (`\x0cwww.bank.com` == `www` `bank` `com`) and could poison the cache entry of
        // the real name (rust-bugs #3). No real host name has one.
        if packet[pos..pos + label_len].contains(&b'.') {
            return Err(ERR_DOT_IN_LABEL);
        }

        total_len += label_len + 1;
        if total_len > 255 {
            return Err("DNS name exceeds 255 octets");
        }

        if !name.is_empty() {
            name.push('.');
        }
        for &b in &packet[pos..pos + label_len] {
            name.push((b as char).to_ascii_lowercase());
        }
        pos += label_len;
    }

    Ok((name, next_offset.unwrap_or(pos)))
}

/// Skip a DNS name in `packet` starting at `start`, returning the offset right after it.
fn skip_dns_name(packet: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < packet.len() {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if pos + 2 <= packet.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
    None
}

fn scan_edns_udp_size(
    packet: &[u8],
    mut pos: usize,
    qdcount: u16,
    ancount: u16,
    nscount: u16,
    arcount: u16,
) -> Option<u16> {
    for _ in 1..qdcount {
        pos = skip_dns_name(packet, pos)?;
        pos = pos.checked_add(4)?;
        if pos > packet.len() {
            return None;
        }
    }
    for _ in 0..(ancount as usize + nscount as usize) {
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos = pos.checked_add(10 + rdlen)?;
        if pos > packet.len() {
            return None;
        }
    }
    for _ in 0..arcount {
        pos = skip_dns_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        if rtype == QTYPE_OPT {
            return Some(rclass.clamp(STANDARD_UDP_LIMIT as u16, MAX_UDP_PACKET as u16));
        }
        pos = pos.checked_add(10 + rdlen)?;
        if pos > packet.len() {
            return None;
        }
    }
    None
}

/// Synthesize a fast blocked DNS response according to `mode`:
/// - `"null_ip"` (default): `RCODE=0`, `0.0.0.0` for `A`, `::` for `AAAA`, `NODATA` (SOA) for others
/// - `"nxdomain"`: `RCODE=3` (`NXDOMAIN`), `ANCOUNT=0`, minimal SOA authority record
/// - `"refused"`: `RCODE=5` (`REFUSED`), `ANCOUNT=0`, `NSCOUNT=0`
/// - `"nodata"`: `RCODE=0` (`NOERROR`), `ANCOUNT=0`, minimal SOA authority record for all QTYPEs
///
/// Echoes an EDNS0 OPT record when the client query included EDNS0 (RFC 6891).
/// Scam warning page (`src/scam.rs`): `A` = the local sinkhole address, `AAAA` = no data, both
/// with TTL 0 so the system resolver never caches the answer and hands it to another app.
pub fn build_scam_sinkhole_response(query: &[u8], parsed: &DnsQuestion) -> Vec<u8> {
    if parsed.qtype != QTYPE_A {
        return build_blocked_response_with_ttl(query, parsed, "nodata", 0);
    }
    let mut resp = build_blocked_response_with_ttl(query, parsed, "null_ip", 0);
    // The A answer's RDATA is the last 4 bytes before an optional OPT record.
    // name pointer (2) + type (2) + class (2) + TTL (4) + RDLENGTH (2) after the question.
    let rdata_at = parsed.question_end + 12;
    if resp.len() >= rdata_at + 4 {
        resp[rdata_at..rdata_at + 4].copy_from_slice(&crate::scam::SINKHOLE_V4);
    }
    resp
}

pub fn build_blocked_response(query: &[u8], parsed: &DnsQuestion, mode: &str) -> Vec<u8> {
    build_blocked_response_with_ttl(query, parsed, mode, BLOCKED_TTL)
}

fn build_blocked_response_with_ttl(
    query: &[u8],
    parsed: &DnsQuestion,
    mode: &str,
    ttl: u32,
) -> Vec<u8> {
    let rd = parsed.flags & FLAG_RD;
    let norm_mode = mode.trim().to_ascii_lowercase();
    let (rcode, ancount, nscount): (u16, u16, u16) = match norm_mode.as_str() {
        "nxdomain" => (RCODE_NXDOMAIN, 0, 1),
        "refused" => (RCODE_REFUSED, 0, 0),
        "nodata" => (RCODE_NOERROR, 0, 1),
        _ => match parsed.qtype {
            QTYPE_A | QTYPE_AAAA => (RCODE_NOERROR, 1, 0),
            _ => (RCODE_NOERROR, 0, 1),
        },
    };
    let resp_flags = FLAG_QR | rd | FLAG_RA | rcode;
    let question_bytes = &query[DNS_HEADER_LEN..parsed.question_end];
    let arcount: u16 = if parsed.edns_udp_size.is_some() { 1 } else { 0 };

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_bytes.len() + 80);

    // 12-byte header
    out.extend_from_slice(&parsed.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&arcount.to_be_bytes());

    // Echo original question section
    out.extend_from_slice(question_bytes);

    if ancount == 1 {
        match parsed.qtype {
            QTYPE_A => {
                out.extend_from_slice(&[0xC0, 0x0C]);
                out.extend_from_slice(&QTYPE_A.to_be_bytes());
                out.extend_from_slice(&QCLASS_IN.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&crate::dnsadv::block_ip4()); // 0.0.0.0 unless set
            }
            QTYPE_AAAA => {
                out.extend_from_slice(&[0xC0, 0x0C]);
                out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&QCLASS_IN.to_be_bytes());
                out.extend_from_slice(&ttl.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&crate::dnsadv::block_ip6()); // :: unless set
            }
            _ => {}
        }
    } else if nscount == 1 {
        // Minimal RFC 2308 SOA authority record (TTL = 60s)
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&QTYPE_SOA.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        let rdata_len: u16 = 2 + 20;
        out.extend_from_slice(&rdata_len.to_be_bytes());
        out.push(0x00); // MNAME = .
        out.push(0x00); // RNAME = .
        out.extend_from_slice(&1u32.to_be_bytes()); // serial
        out.extend_from_slice(&ttl.to_be_bytes()); // refresh
        out.extend_from_slice(&ttl.to_be_bytes()); // retry
        out.extend_from_slice(&ttl.to_be_bytes()); // expire
        out.extend_from_slice(&ttl.to_be_bytes()); // minimum
    }

    // Echo minimal EDNS0 OPT record if client used EDNS0 (keeps Android netd happy).
    if arcount == 1 {
        out.push(0x00); // root name
        out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        out.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size
        out.extend_from_slice(&0u32.to_be_bytes()); // extended RCODE / flags
        out.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH = 0
    }

    out
}

/// Build a SERVFAIL response for an unresolvable query.
pub fn build_servfail_response(query: &[u8], parsed: &DnsQuestion) -> Vec<u8> {
    let rd = parsed.flags & FLAG_RD;
    let resp_flags = FLAG_QR | rd | FLAG_RA | RCODE_SERVFAIL;
    let question_bytes = &query[DNS_HEADER_LEN..parsed.question_end];

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_bytes.len());
    out.extend_from_slice(&parsed.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question_bytes);
    out
}

/// Build a synthetic A / AAAA / NODATA DNS response with a custom IPv4/IPv6 VIP and TTL.
fn build_synthetic_ip_response(
    query: &[u8],
    parsed: &DnsQuestion,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    ttl: u32,
) -> Vec<u8> {
    let rd = parsed.flags & FLAG_RD;
    let resp_flags = FLAG_QR | rd | FLAG_RA | RCODE_NOERROR;
    let question_bytes = &query[DNS_HEADER_LEN..parsed.question_end];

    let (ancount, nscount): (u16, u16) = match (parsed.qtype, v4, v6) {
        (QTYPE_A, Some(_), _) | (QTYPE_AAAA, _, Some(_)) => (1, 0),
        _ => (0, 1),
    };
    let arcount: u16 = if parsed.edns_udp_size.is_some() { 1 } else { 0 };

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_bytes.len() + 80);
    out.extend_from_slice(&parsed.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ancount.to_be_bytes());
    out.extend_from_slice(&nscount.to_be_bytes());
    out.extend_from_slice(&arcount.to_be_bytes());
    out.extend_from_slice(question_bytes);

    match (parsed.qtype, v4, v6) {
        (QTYPE_A, Some(ip), _) => {
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&QTYPE_A.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        }
        (QTYPE_AAAA, _, Some(ip)) => {
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&ip.octets());
        }
        _ => {
            // NODATA with minimal SOA so IPv6-capable clients fall back to SafeSearch A VIP
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&QTYPE_SOA.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            let rdata_len: u16 = 2 + 20;
            out.extend_from_slice(&rdata_len.to_be_bytes());
            out.push(0x00);
            out.push(0x00);
            out.extend_from_slice(&1u32.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
        }
    }

    if arcount == 1 {
        out.push(0x00);
        out.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        out.extend_from_slice(&1232u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
    }

    out
}

/// SafeSearch VIP enforcement for Google, YouTube, Bing, and DuckDuckGo (`A`, `AAAA`, and `HTTPS` RR NODATA).
pub fn build_safesearch_response(query: &[u8], parsed: &DnsQuestion) -> Option<Vec<u8>> {
    if parsed.qtype != QTYPE_A
        && parsed.qtype != QTYPE_AAAA
        && parsed.qtype != QTYPE_HTTPS
        && parsed.qtype != QTYPE_SVCB
    {
        return None;
    }
    let dom = parsed.qname.as_str();

    let is_google = dom == "google.com" || dom == "www.google.com" || is_google_cc_domain(dom);
    let is_youtube = matches!(
        dom,
        "youtube.com"
            | "www.youtube.com"
            | "m.youtube.com"
            | "youtubei.googleapis.com"
            | "youtube.googleapis.com"
            | "www.youtube-nocookie.com"
            | "youtube-nocookie.com"
    );
    if is_google || is_youtube {
        let v4 = Some(Ipv4Addr::new(216, 239, 38, 120));
        let v6 = Some(Ipv6Addr::new(
            0x2001, 0x4860, 0x4802, 0x0032, 0, 0, 0, 0x0078,
        ));
        return Some(build_synthetic_ip_response(
            query,
            parsed,
            v4,
            v6,
            SAFESEARCH_TTL,
        ));
    }

    if dom == "bing.com" || dom == "www.bing.com" {
        let v4 = Some(Ipv4Addr::new(204, 79, 197, 220));
        return Some(build_synthetic_ip_response(
            query,
            parsed,
            v4,
            None,
            SAFESEARCH_TTL,
        ));
    }

    if dom == "duckduckgo.com" || dom == "www.duckduckgo.com" {
        let v4 = Some(Ipv4Addr::new(52, 149, 247, 1));
        return Some(build_synthetic_ip_response(
            query,
            parsed,
            v4,
            None,
            SAFESEARCH_TTL,
        ));
    }

    None
}

/// Google search domains (`google.<suffix>`) from https://www.google.com/supported_domains
/// (fetched 2026-12-12, 187 entries). SafeSearch must cover every one of them.
const GOOGLE_SEARCH_SUFFIXES: &[&str] = &[
    "com", "ad", "ae", "com.af", "com.ag", "al", "am", "co.ao", "com.ar", "as", "at", "com.au",
    "az", "ba", "com.bd", "be", "bf", "bg", "com.bh", "bi", "bj", "com.bn", "com.bo", "com.br",
    "bs", "bt", "co.bw", "by", "com.bz", "ca", "cd", "cf", "cg", "ch", "ci", "co.ck", "cl", "cm",
    "cn", "com.co", "co.cr", "com.cu", "cv", "com.cy", "cz", "de", "dj", "dk", "dm", "com.do",
    "dz", "com.ec", "ee", "com.eg", "es", "com.et", "fi", "com.fj", "fm", "fr", "ga", "ge", "gg",
    "com.gh", "com.gi", "gl", "gm", "gr", "com.gt", "gy", "com.hk", "hn", "hr", "ht", "hu",
    "co.id", "ie", "co.il", "im", "co.in", "iq", "is", "it", "je", "com.jm", "jo", "co.jp",
    "co.ke", "com.kh", "ki", "kg", "co.kr", "com.kw", "kz", "la", "com.lb", "li", "lk", "co.ls",
    "lt", "lu", "lv", "com.ly", "co.ma", "md", "me", "mg", "mk", "ml", "com.mm", "mn", "com.mt",
    "mu", "mv", "mw", "com.mx", "com.my", "co.mz", "com.na", "com.ng", "com.ni", "ne", "nl", "no",
    "com.np", "nr", "nu", "co.nz", "com.om", "com.pa", "com.pe", "com.pg", "com.ph", "com.pk",
    "pl", "pn", "com.pr", "ps", "pt", "com.py", "com.qa", "ro", "ru", "rw", "com.sa", "com.sb",
    "sc", "se", "com.sg", "sh", "si", "sk", "com.sl", "sn", "so", "sm", "sr", "st", "com.sv", "td",
    "tg", "co.th", "com.tj", "tl", "tm", "tn", "to", "com.tr", "tt", "com.tw", "co.tz", "com.ua",
    "co.ug", "co.uk", "com.uy", "co.uz", "com.vc", "co.ve", "co.vi", "com.vn", "vu", "ws", "rs",
    "co.za", "co.zm", "co.zw", "cat",
];

/// `google.<suffix>` or `www.google.<suffix>` for every Google search domain.
fn is_google_cc_domain(dom: &str) -> bool {
    let rest = dom.strip_prefix("www.").unwrap_or(dom);
    let Some(tld) = rest.strip_prefix("google.") else {
        return false;
    };
    GOOGLE_SEARCH_SUFFIXES.contains(&tld)
}

/// OS connectivity-check / captive-portal probe names: a portal answering these with its
/// private IP must reach the client, or Android shows "no internet" instead of "Sign in".
const CONNECTIVITY_CHECK_NAMES: &[&str] = &[
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "captive.apple.com",
    "www.msftconnecttest.com",
    "detectportal.firefox.com",
    "nmcheck.gnome.org",
];

/// `true` for an OS connectivity-check / captive-portal probe name (case-insensitive,
/// trailing dot ignored). These are asked from the network's own DNS first, so a captive
/// portal that only allows its own resolver still gets its "Sign in" prompt.
pub(crate) fn is_connectivity_check_name(qname: &str) -> bool {
    let d = qname.trim_end_matches('.');
    CONNECTIVITY_CHECK_NAMES
        .iter()
        .any(|n| n.eq_ignore_ascii_case(d))
}

/// The network's own DNS is tried as a last resort only when the upstream path gave no usable
/// answer (error, timeout, SERVFAIL/NOTIMP/REFUSED; NXDOMAIN is a real answer), it was not
/// already asked for this name, and no proxy carries DNS.
fn wants_network_last_resort(
    res: &Result<(Vec<u8>, bool), String>,
    already_tried: bool,
    proxy_active: bool,
) -> bool {
    let usable = matches!(res, Ok((r, _)) if !is_soft_fail(r));
    !usable && !already_tried && !proxy_active
}

/// Returns `true` if the queried hostname is a local/private name exempt from DNS rebinding checks.
pub fn is_local_or_private_domain(domain: &str) -> bool {
    let d = domain.trim_end_matches('.');
    if d.is_empty() || !d.contains('.') {
        return true;
    }
    // Suffixes that legitimately resolve to LAN addresses (router UIs, Plex, wildcard-IP DNS).
    const LAN_SUFFIXES: &[&str] = &[
        ".localhost",
        ".local",
        ".lan",
        ".home",
        ".internal",
        ".arpa",
        // `.box` is a real open gTLD (review DNS #6): only AVM's FRITZ!Box names are exempt.
        ".fritz.box",
        ".plex.direct",
        ".nip.io",
        ".sslip.io",
    ];
    let lower;
    let d = if d.bytes().any(|b| b.is_ascii_uppercase()) {
        lower = d.to_ascii_lowercase();
        lower.as_str()
    } else {
        d
    };
    d == "localhost"
        || d == "fritz.box"
        || CONNECTIVITY_CHECK_NAMES.contains(&d)
        || LAN_SUFFIXES.iter().any(|s| d.ends_with(s))
}

fn is_private_or_non_global_v4(ip: Ipv4Addr) -> bool {
    // 0.0.0.0 is commonly returned by upstream adblockers (e.g. AdGuard/Mullvad)
    // as a null-route block response, not a DNS rebinding attack.
    if ip.is_unspecified() {
        return false;
    }
    let o = ip.octets();
    o[0] == 0 // 0.0.0.0/8 ("this" network, excluding 0.0.0.0)
        || o[0] == 10 // 10.0.0.0/8 (RFC 1918)
        || o[0] == 127 // 127.0.0.0/8 (loopback)
        || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 (link-local)
        || (o[0] == 172 && (16..=31).contains(&o[1])) // 172.16.0.0/12 (RFC 1918)
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16 (RFC 1918)
        || (224..=239).contains(&o[0]) // 224.0.0.0/4 (multicast)
        || o == [255, 255, 255, 255] // limited broadcast
                                     // 100.64.0.0/10 (CGNAT) is deliberately NOT treated as private: carrier-internal services
                                     // (MMS/IMS/APN hosts) and Tailscale names legitimately resolve there, and blocking them would
                                     // cut those services (owner's fail-open rule). See review DNS #6 notes.
}

fn is_private_or_non_global_v6(ip: Ipv6Addr) -> bool {
    // `::` is an upstream adblock null-IP response, not DNS rebinding.
    if ip.is_unspecified() {
        return false;
    }
    if ip.is_loopback() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_private_or_non_global_v4(v4);
    }
    let seg = ip.segments();
    // NAT64 well-known prefix 64:ff9b::/96 embedding a private IPv4 (e.g. 64:ff9b::c0a8:101).
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
        let o = ip.octets();
        let v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
        return !v4.is_unspecified() && is_private_or_non_global_v4(v4);
    }
    // RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48: RFC 6052 puts the IPv4 in octets 6-7 and
    // 9-10 (octet 8 is the reserved "u" byte).
    if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001 {
        let o = ip.octets();
        let v4 = Ipv4Addr::new(o[6], o[7], o[9], o[10]);
        return !v4.is_unspecified() && is_private_or_non_global_v4(v4);
    }
    // 6to4 2002::/16 embeds an IPv4 in segments 1-2 (2002:c0a8:0101:: = 192.168.1.1).
    if seg[0] == 0x2002 {
        let o = ip.octets();
        let v4 = Ipv4Addr::new(o[2], o[3], o[4], o[5]);
        return !v4.is_unspecified() && is_private_or_non_global_v4(v4);
    }
    // Deprecated IPv4-compatible ::a.b.c.d (still routed by some stacks to the IPv4 address).
    if seg[..6] == [0, 0, 0, 0, 0, 0] {
        let o = ip.octets();
        let v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
        return !v4.is_unspecified() && is_private_or_non_global_v4(v4);
    }
    let seg0 = seg[0];
    // fc00::/7 (Unique Local), fe80::/10 (Link-Local), fec0::/10 (old site-local), ff00::/8 (multicast)
    (seg0 & 0xFE00) == 0xFC00
        || (seg0 & 0xFFC0) == 0xFE80
        || (seg0 & 0xFFC0) == 0xFEC0
        || (seg0 & 0xFF00) == 0xFF00
}

/// Names a response aliases the query to: CNAME / DNAME targets in the Answer section and the
/// TargetName of HTTPS/SVCB AliasMode (priority 0) records. Used for CNAME-uncloaking
/// (review DNS #1). Malformed packets yield what was decoded so far (never panics).
pub fn response_alias_targets(resp: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if resp.len() < DNS_HEADER_LEN {
        return out;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x000F) != RCODE_NOERROR && (flags & 0x000F) != RCODE_NXDOMAIN {
        return out;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return out;
        };
        pos = next + 4;
        if pos > resp.len() {
            return out;
        }
    }
    for _ in 0..ancount.min(64) {
        let Some(next) = skip_dns_name(resp, pos) else {
            return out;
        };
        pos = next;
        if pos + 10 > resp.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return out;
        }
        let target_at = match rtype {
            QTYPE_CNAME | QTYPE_DNAME if rdlen > 0 => Some(pos),
            QTYPE_HTTPS | QTYPE_SVCB if rdlen >= 3 && resp[pos] == 0 && resp[pos + 1] == 0 => {
                Some(pos + 2)
            }
            _ => None,
        };
        if let Some(at) = target_at {
            if let Ok((name, _)) = decode_dns_name(resp, at) {
                let name = name.trim_end_matches('.').to_string();
                if !name.is_empty() && !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        pos += rdlen;
    }
    out
}

/// RCODE that means "this resolver could not answer" rather than an authoritative answer:
/// SERVFAIL, NOTIMP or REFUSED (review DNS #2). Such answers never win a race over a usable one.
fn is_soft_fail(resp: &[u8]) -> bool {
    resp.len() < DNS_HEADER_LEN || matches!(resp[3] & 0x0F, 2 | 4 | 5)
}

/// Byte range of the first question (header end .. after QTYPE/QCLASS) of a DNS message.
fn question_range(msg: &[u8]) -> Option<std::ops::Range<usize>> {
    if msg.len() < DNS_HEADER_LEN || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let end = skip_dns_name(msg, DNS_HEADER_LEN)?.checked_add(4)?;
    (end <= msg.len()).then_some(DNS_HEADER_LEN..end)
}

/// A reply really answers `query`: same ID, QR=1 and the same question (case-insensitive).
/// An error reply without a question section (e.g. FORMERR) is accepted.
fn response_matches_query(resp: &[u8], query: &[u8]) -> bool {
    if query.len() < 2 || resp.get(..2) != Some(&query[..2]) {
        return false;
    }
    response_matches_question(resp, query)
}

/// [`response_matches_query`] without the ID check (DoH: the ID carries no meaning there).
fn response_matches_question(resp: &[u8], query: &[u8]) -> bool {
    if resp.len() < DNS_HEADER_LEN || query.len() < 2 {
        return false;
    }
    if resp[2] & 0x80 == 0 {
        return false; // QR=0: not a response
    }
    let Some(qr) = question_range(query) else {
        return true; // cannot parse our own query: keep old ID-only behaviour
    };
    let resp_qd = u16::from_be_bytes([resp[4], resp[5]]);
    if resp_qd == 0 {
        return resp[3] & 0x0F != 0;
    }
    match question_range(resp) {
        Some(rr) => resp[rr].eq_ignore_ascii_case(&query[qr]),
        None => false,
    }
}

/// EDNS DO bit of the query's OPT RR (false when there is no OPT).
fn query_do_bit(packet: &[u8], parsed: &DnsQuestion) -> bool {
    if parsed.edns_udp_size.is_none() {
        return false;
    }
    match find_opt_rr(packet) {
        Some((start, _)) => {
            // OPT RR: name(1) type(2) class(2) ttl(4: ext-rcode, version, flags hi, flags lo)
            packet
                .get(start + 1 + 2 + 2 + 2)
                .is_some_and(|b| b & 0x80 != 0)
        }
        None => false,
    }
}

/// Locate the OPT RR in the Additional section: `(start, end)` byte offsets.
fn find_opt_rr(msg: &[u8]) -> Option<(usize, usize)> {
    if msg.len() < DNS_HEADER_LEN {
        return None;
    }
    let qd = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let an = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let ns = u16::from_be_bytes([msg[8], msg[9]]) as usize;
    let ar = u16::from_be_bytes([msg[10], msg[11]]) as usize;
    if ar == 0 {
        return None;
    }
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qd {
        pos = skip_dns_name(msg, pos)?.checked_add(4)?;
        if pos > msg.len() {
            return None;
        }
    }
    for i in 0..(an + ns + ar) {
        let start = pos;
        pos = skip_dns_name(msg, pos)?;
        if pos + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
        let rdlen = u16::from_be_bytes([msg[pos + 8], msg[pos + 9]]) as usize;
        pos = pos.checked_add(10 + rdlen)?;
        if pos > msg.len() {
            return None;
        }
        if i >= an + ns && rtype == QTYPE_OPT {
            return Some((start, pos));
        }
    }
    None
}

/// Make a cached/shared response fit the current client (review DNS #7, QA #11):
/// echo the client's own question bytes (QNAME case) and drop the OPT RR when the client sent
/// no EDNS (RFC 6891 6.1.1), then apply the UDP size limit.
fn finalize_for_client(
    mut resp: Vec<u8>,
    query: &[u8],
    parsed: &DnsQuestion,
    is_tcp: bool,
) -> Vec<u8> {
    if let (Some(rr), Some(qr)) = (question_range(&resp), question_range(query)) {
        if rr.len() == qr.len() && resp[rr.clone()].eq_ignore_ascii_case(&query[qr.clone()]) {
            resp[rr].copy_from_slice(&query[qr]);
        }
    }
    if parsed.edns_udp_size.is_none() {
        if let Some((start, end)) = find_opt_rr(&resp) {
            resp.drain(start..end);
            let ar = u16::from_be_bytes([resp[10], resp[11]]).saturating_sub(1);
            resp[10..12].copy_from_slice(&ar.to_be_bytes());
        }
    }
    enforce_udp_limit(resp, query, parsed, is_tcp)
}

/// Inspect Answer RRs of an upstream `NOERROR` response for private/non-global A or AAAA records
/// (DNS rebinding attack indicator).
pub fn has_dns_rebinding_answer(resp: &[u8]) -> bool {
    if resp.len() < DNS_HEADER_LEN {
        return false;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    if (flags & 0x000F) != RCODE_NOERROR {
        return false;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return false;
    }

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return false;
        };
        pos = next + 4;
        if pos > resp.len() {
            return false;
        }
    }

    for _ in 0..ancount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return false;
        };
        pos = next;
        if pos + 10 > resp.len() {
            return false;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return false;
        }
        if rtype == QTYPE_A && rdlen == 4 {
            let ip = Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]);
            if is_private_or_non_global_v4(ip) {
                return true;
            }
        } else if rtype == QTYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[pos..pos + 16]);
            if is_private_or_non_global_v6(Ipv6Addr::from(octets)) {
                return true;
            }
        } else if (rtype == QTYPE_HTTPS || rtype == QTYPE_SVCB)
            && svcb_hints_private(resp, pos, pos + rdlen)
        {
            // Browsers connect straight to ipv4hint/ipv6hint addresses of HTTPS records
            // (review DNS #6 follow-up): a private hint is the same rebinding vector as an A record.
            return true;
        }
        pos += rdlen;
    }
    false
}

/// True when an HTTPS/SVCB ServiceMode RDATA (`resp[start..end]`) carries an `ipv4hint` (key 4)
/// or `ipv6hint` (key 6) with a private / non-global address. Malformed data = false.
fn svcb_hints_private(resp: &[u8], start: usize, end: usize) -> bool {
    if end > resp.len() || start + 2 > end {
        return false;
    }
    let priority = u16::from_be_bytes([resp[start], resp[start + 1]]);
    if priority == 0 {
        return false; // AliasMode has no SvcParams
    }
    // TargetName is uncompressed in SVCB RDATA (RFC 9460 §2.2): walk its labels.
    let mut pos = start + 2;
    loop {
        if pos >= end {
            return false;
        }
        let Some(&len) = resp.get(pos) else {
            return false;
        };
        if len & 0xC0 != 0 {
            return false;
        }
        pos += 1 + len as usize;
        if len == 0 {
            break;
        }
        if pos > end {
            return false;
        }
    }
    while pos + 4 <= end {
        let key = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let vlen = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]) as usize;
        pos += 4;
        if pos + vlen > end {
            return false;
        }
        let val = &resp[pos..pos + vlen];
        match key {
            4 => {
                for c in val.as_chunks::<4>().0 {
                    if is_private_or_non_global_v4(Ipv4Addr::new(c[0], c[1], c[2], c[3])) {
                        return true;
                    }
                }
            }
            6 => {
                for c in val.as_chunks::<16>().0 {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(c);
                    if is_private_or_non_global_v6(Ipv6Addr::from(o)) {
                        return true;
                    }
                }
            }
            _ => {}
        }
        pos += vlen;
    }
    false
}

/// Build a clean RFC 1035 truncated (TC=1) response containing only header + question,
/// so UDP clients cleanly retry over TCP instead of receiving a corrupted mid-RR slice.
fn build_truncated_response(query: &[u8], parsed: &DnsQuestion) -> Vec<u8> {
    let rd = parsed.flags & FLAG_RD;
    let resp_flags = FLAG_QR | FLAG_TC | rd | FLAG_RA | RCODE_NOERROR;
    let question_bytes = &query[DNS_HEADER_LEN..parsed.question_end];

    let mut out = Vec::with_capacity(DNS_HEADER_LEN + question_bytes.len());
    out.extend_from_slice(&parsed.id.to_be_bytes());
    out.extend_from_slice(&resp_flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question_bytes);
    out
}

/// Set every TTL in a DNS response to 0 (OPT pseudo-RR left alone) so resolvers do not cache it.
pub fn zero_response_ttls(resp: &mut [u8]) {
    cap_response_ttls(resp, 0);
}

fn cap_temp_allow_ttl(mut resp: Vec<u8>, temp_allow: bool) -> Vec<u8> {
    if temp_allow {
        cap_response_ttls(&mut resp, TEMP_ALLOW_MAX_TTL);
    }
    resp
}

/// Longest TTL handed out for a host allowed for now with "Continue anyway", so apps and
/// netd stop using the answer soon after the allow ends (rust-bugs #4).
pub const TEMP_ALLOW_MAX_TTL: u32 = 60;

/// Lower every TTL in a DNS response (and the SOA MINIMUM) to at most `max` (OPT pseudo-RR
/// left alone).
pub fn cap_response_ttls(resp: &mut [u8], max: u32) {
    if resp.len() < DNS_HEADER_LEN {
        return;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let rr = u16::from_be_bytes([resp[6], resp[7]]) as usize
        + u16::from_be_bytes([resp[8], resp[9]]) as usize
        + u16::from_be_bytes([resp[10], resp[11]]) as usize;
    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qd {
        match skip_dns_name(resp, pos) {
            Some(p) if p + 4 <= resp.len() => pos = p + 4,
            _ => return,
        }
    }
    for _ in 0..rr {
        pos = match skip_dns_name(resp, pos) {
            Some(p) => p,
            None => return,
        };
        if pos + 10 > resp.len() {
            return;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        if rtype != QTYPE_OPT {
            let cap = |b: &mut [u8]| {
                let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
                if v > max {
                    b.copy_from_slice(&max.to_be_bytes());
                }
            };
            cap(&mut resp[pos + 4..pos + 8]);
            if rtype == QTYPE_SOA && pos + 10 + rdlen <= resp.len() && rdlen >= 4 {
                // SOA MINIMUM is the last 4 bytes of RDATA (negative-caching TTL).
                let m = pos + 10 + rdlen - 4;
                cap(&mut resp[m..m + 4]);
            }
        }
        pos += 10 + rdlen;
        if pos > resp.len() {
            return;
        }
    }
}

/// Extract the minimum TTL from a DNS response's Answer (or Authority) RRs.
/// Returns `None` if the packet is malformed or has RCODE=SERVFAIL/FORMERR (should not be cached).
pub fn extract_response_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < DNS_HEADER_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let rcode = flags & 0x000F;
    if rcode != 0 && rcode != 3 {
        return None;
    }
    if (flags & FLAG_TC) != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let nscount = u16::from_be_bytes([resp[8], resp[9]]) as usize;

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos)?;
        pos = pos.checked_add(4)?;
        if pos > resp.len() {
            return None;
        }
    }

    let mut min_ttl: Option<u32> = None;
    for _ in 0..(ancount + nscount) {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos = pos.checked_add(10 + rdlen)?;
        if pos > resp.len() {
            break;
        }
        if rtype == QTYPE_OPT {
            continue;
        }
        min_ttl = Some(match min_ttl {
            Some(cur) => cur.min(ttl),
            None => ttl,
        });
    }

    let ttl = min_ttl.unwrap_or(DEFAULT_NEGATIVE_TTL);
    if ttl == 0 {
        return None;
    }
    Some(ttl.clamp(MIN_CACHE_TTL, MAX_CACHE_TTL))
}

/// Rewrite transaction ID, preserve RD flag, and either decrement TTLs by `elapsed_secs`
/// or clamp them to `fixed_ttl` (used when serving stale-while-revalidate responses).
fn patch_cached_response(
    mut resp: Vec<u8>,
    req_id: u16,
    req_flags: u16,
    elapsed_secs: u32,
    fixed_ttl: Option<u32>,
) -> Vec<u8> {
    if resp.len() < DNS_HEADER_LEN {
        return resp;
    }
    let id_bytes = req_id.to_be_bytes();
    resp[0] = id_bytes[0];
    resp[1] = id_bytes[1];

    // Mirror client's RD bit into response flags
    let cur_flags = u16::from_be_bytes([resp[2], resp[3]]);
    let new_flags = (cur_flags & !FLAG_RD) | (req_flags & FLAG_RD) | FLAG_QR | FLAG_RA;
    let fb = new_flags.to_be_bytes();
    resp[2] = fb[0];
    resp[3] = fb[1];

    if elapsed_secs == 0 && fixed_ttl.is_none() {
        return resp;
    }

    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let nscount = u16::from_be_bytes([resp[8], resp[9]]) as usize;

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(&resp, pos) else {
            return resp;
        };
        pos = next + 4;
        if pos > resp.len() {
            return resp;
        }
    }

    for _ in 0..(ancount + nscount) {
        let Some(next) = skip_dns_name(&resp, pos) else {
            return resp;
        };
        pos = next;
        if pos + 10 > resp.len() {
            return resp;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        if rtype != QTYPE_OPT {
            let remaining = if let Some(fttl) = fixed_ttl {
                fttl
            } else {
                let ttl = u32::from_be_bytes([
                    resp[pos + 4],
                    resp[pos + 5],
                    resp[pos + 6],
                    resp[pos + 7],
                ]);
                ttl.saturating_sub(elapsed_secs).max(1)
            };
            let rem_bytes = remaining.to_be_bytes();
            resp[pos + 4..pos + 8].copy_from_slice(&rem_bytes);
        }
        pos += 10 + rdlen;
        if pos > resp.len() {
            return resp;
        }
    }

    resp
}

pub fn qtype_name(qtype: u16) -> &'static str {
    match qtype {
        QTYPE_A => "A",
        QTYPE_NS => "NS",
        QTYPE_CNAME => "CNAME",
        QTYPE_SOA => "SOA",
        QTYPE_PTR => "PTR",
        QTYPE_MX => "MX",
        QTYPE_TXT => "TXT",
        QTYPE_AAAA => "AAAA",
        QTYPE_SRV => "SRV",
        QTYPE_SVCB => "SVCB",
        QTYPE_HTTPS => "HTTPS",
        QTYPE_ANY => "ANY",
        _ => "OTHER",
    }
}

// ============================================================================
// Bounded O(1) In-Memory LRU DNS Cache
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Shared by the cache map key, its LRU node and the in-flight map (one allocation).
    pub qname: Arc<str>,
    pub qtype: u16,
    pub qclass: u16,
    /// EDNS DO bit of the query: DNSSEC-validating clients get their own (RRSIG) answers.
    pub do_bit: bool,
    /// Resolved outside the WireGuard tunnel (issue #33): apps kept out of the tunnel get
    /// answers from the direct path, never one fetched through the tunnel, and the other way.
    pub direct: bool,
}

/// UID of the daemon's upstream DNS sockets that must leave outside the WireGuard tunnel
/// (issue #33). AID_NOBODY: a system UID (Android's per-app firewall and doze rules let
/// UIDs below 10000 through), never an app. wireguard.sh lets every daemon socket (GID 19999)
/// that is not owned by root out directly, the same way as the app-owned HTTPS sockets.
pub(crate) const DIRECT_ROUTE_UID: u32 = 9999;

tokio::task_local! {
    /// Set for a lookup made for an app whose traffic WireGuard keeps out of the tunnel.
    static UPSTREAM_DIRECT: bool;
}

/// True inside a lookup that must reach the upstream outside the WireGuard tunnel.
fn upstream_direct() -> bool {
    UPSTREAM_DIRECT.try_with(|d| *d).unwrap_or(false)
}

/// Runs `fut` with the upstream route of the calling lookup (spawned work keeps it).
fn with_upstream_route<F: std::future::Future>(
    direct: bool,
    fut: F,
) -> impl std::future::Future<Output = F::Output> {
    UPSTREAM_DIRECT.scope(direct, fut)
}

/// Owner of the next upstream socket: `DIRECT_ROUTE_UID` on the direct route, else the daemon.
fn upstream_socket_owner() -> crate::sniblock::FsUidGuard {
    crate::sniblock::FsUidGuard::enter_system(upstream_direct().then_some(DIRECT_ROUTE_UID))
}

/// UDP socket for an upstream query, owned for the route of the current lookup.
fn bind_upstream_udp(bind_addr: SocketAddr) -> std::io::Result<UdpSocket> {
    let std_sock = {
        let _owner = upstream_socket_owner();
        std::net::UdpSocket::bind(bind_addr)?
    };
    std_sock.set_nonblocking(true)?;
    UdpSocket::from_std(std_sock)
}

/// TCP connection to an upstream, owned for the route of the current lookup.
async fn connect_upstream_tcp(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let sock = {
        let _owner = upstream_socket_owner();
        if addr.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        }
    };
    sock.connect(addr).await
}

/// WireGuard splits the phone's traffic (issue #33): the tunnel is up, it carries the daemon's
/// DNS (`route_dns`), and some apps stay outside it (include mode, or an exclude list).
fn wg_dns_split(proxy: &ProxyConfig, wg_up: bool) -> bool {
    wg_up
        && proxy.enabled
        && proxy.protocol.eq_ignore_ascii_case("wireguard")
        && proxy.route_dns
        && (proxy.vpn_mode == "include" || !proxy.vpn_exclude_uids.is_empty())
}

/// Whether a lookup for `uid` goes upstream outside the tunnel. Apps follow their own routing
/// (`wg_direct_app`); other system UIDs are outside the tunnel only in include mode; netd /
/// root (app unknown) and no UID stay in the tunnel, so an included app's lookups never leak.
fn dns_route_direct(proxy: &ProxyConfig, uid: Option<u32>) -> bool {
    match uid {
        Some(u) if u % 100_000 >= 10_000 => crate::https::wg_direct_app(proxy, Some(u)),
        Some(u) if u == crate::requester::AID_ROOT || u == crate::requester::AID_DNS => false,
        Some(u) => proxy.vpn_mode == "include" && !proxy.vpn_include_uids.contains(&u),
        None => false,
    }
}

/// Route of a lookup netd made: direct only when every app waiting on netd is direct.
fn dns_route_direct_all(proxy: &ProxyConfig, apps: &[u32]) -> bool {
    !apps.is_empty() && apps.iter().all(|a| dns_route_direct(proxy, Some(*a)))
}

#[derive(Debug, Clone)]
pub struct CacheHit {
    pub response: Vec<u8>,
    pub needs_refresh: bool,
}

struct LruNode {
    key: CacheKey,
    response: Vec<u8>,
    inserted_at: Instant,
    expires_at: Instant,
    ttl_secs: u32,
    hits: u32,
    refreshing: bool,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Compact arena-backed O(1) LRU cache with per-entry TTL expiration.
pub struct DnsCache {
    capacity: usize,
    map: HashMap<CacheKey, usize>,
    nodes: Vec<Option<LruNode>>,
    free_list: Vec<usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
    /// Sum of cached response sizes, bounded by `max_bytes` (review DNS #9).
    bytes: usize,
    max_bytes: usize,
    /// Network generation when this cache was last populated/cleared.
    generation: u64,
}

impl DnsCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: HashMap::with_capacity(capacity.min(4096)),
            nodes: Vec::with_capacity(capacity.min(4096)),
            free_list: Vec::new(),
            head: None,
            tail: None,
            bytes: 0,
            max_bytes: CACHE_MAX_BYTES,
            generation: network_generation(),
        }
    }

    pub fn clear(&mut self, generation: u64) {
        self.map.clear();
        self.nodes.clear();
        self.free_list.clear();
        self.head = None;
        self.tail = None;
        self.bytes = 0;
        self.generation = generation;
    }

    pub fn sync_generation(&mut self, net_gen: u64) -> bool {
        if self.generation != net_gen {
            self.clear(net_gen);
            true
        } else {
            false
        }
    }

    #[allow(dead_code)]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn set_capacity(&mut self, capacity: usize) {
        self.capacity = capacity;
        while self.map.len() > self.capacity {
            if !self.evict_lru() {
                break;
            }
        }
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn get(
        &mut self,
        key: &CacheKey,
        req_id: u16,
        req_flags: u16,
        now: Instant,
    ) -> Option<CacheHit> {
        if self.capacity == 0 {
            return None;
        }
        if self.sync_generation(network_generation()) {
            return None;
        }
        let &idx = self.map.get(key)?;
        enum State {
            Fresh(Vec<u8>, u32, bool),
            Stale(Vec<u8>, bool),
            HardExpired,
        }
        let state = {
            let node = self.nodes[idx].as_mut()?;
            if now < node.expires_at {
                node.hits = node.hits.saturating_add(1);
                let elapsed = now.saturating_duration_since(node.inserted_at).as_secs() as u32;
                let total_ms = (node.ttl_secs as u128) * 1000;
                let rem_ms = node.expires_at.saturating_duration_since(now).as_millis();
                let should_prefetch = !node.refreshing
                    && node.hits >= HOT_PREFETCH_MIN_HITS
                    && total_ms > 0
                    && rem_ms * 100 < total_ms * 15;
                if should_prefetch {
                    node.refreshing = true;
                }
                State::Fresh(node.response.clone(), elapsed, should_prefetch)
            } else if now < node.expires_at + STALE_GRACE_TTL {
                let should_refresh = !node.refreshing;
                if should_refresh {
                    node.refreshing = true;
                }
                State::Stale(node.response.clone(), should_refresh)
            } else {
                State::HardExpired
            }
        };

        match state {
            State::Fresh(resp, elapsed, should_prefetch) => {
                self.move_to_front(idx);
                Some(CacheHit {
                    response: patch_cached_response(resp, req_id, req_flags, elapsed, None),
                    needs_refresh: should_prefetch,
                })
            }
            State::Stale(resp, should_refresh) => {
                self.move_to_front(idx);
                Some(CacheHit {
                    response: patch_cached_response(
                        resp,
                        req_id,
                        req_flags,
                        0,
                        Some(STALE_RESPONSE_TTL),
                    ),
                    needs_refresh: should_refresh,
                })
            }
            State::HardExpired => {
                self.remove_node(idx);
                None
            }
        }
    }

    pub fn clear_refreshing(&mut self, key: &CacheKey) {
        if let Some(&idx) = self.map.get(key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                node.refreshing = false;
            }
        }
    }

    pub fn remove_key(&mut self, key: &CacheKey) {
        if let Some(&idx) = self.map.get(key) {
            self.remove_node(idx);
        }
    }

    pub fn insert(&mut self, key: CacheKey, response: Vec<u8>, ttl_secs: u32, now: Instant) {
        if self.capacity == 0 || ttl_secs == 0 {
            return;
        }
        self.sync_generation(network_generation());
        if response.len() > CACHE_MAX_ENTRY_BYTES {
            // Oversized answers are served but not cached; drop any older copy of the key.
            self.remove_key(&key);
            return;
        }
        let expires_at = now + Duration::from_secs(ttl_secs as u64);

        if let Some(&idx) = self.map.get(&key) {
            if let Some(node) = self.nodes[idx].as_mut() {
                self.bytes = self.bytes - node.response.len() + response.len();
                node.response = response;
                node.inserted_at = now;
                node.expires_at = expires_at;
                node.ttl_secs = ttl_secs;
                node.refreshing = false;
            }
            self.move_to_front(idx);
            while self.bytes > self.max_bytes && self.tail != Some(idx) {
                if !self.evict_lru() {
                    break;
                }
            }
            return;
        }

        while self.map.len() >= self.capacity
            || (self.bytes + response.len() > self.max_bytes && !self.map.is_empty())
        {
            if !self.evict_lru() {
                break;
            }
        }
        self.bytes += response.len();

        let node = LruNode {
            key: key.clone(),
            response,
            inserted_at: now,
            expires_at,
            ttl_secs,
            hits: 1,
            refreshing: false,
            prev: None,
            next: self.head,
        };

        let idx = if let Some(slot) = self.free_list.pop() {
            self.nodes[slot] = Some(node);
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(Some(node));
            slot
        };

        if let Some(old_head) = self.head {
            if let Some(h) = self.nodes[old_head].as_mut() {
                h.prev = Some(idx);
            }
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
        self.map.insert(key, idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        let (prev, next) = match self.nodes[idx].as_ref() {
            Some(n) => (n.prev, n.next),
            None => return,
        };

        if let Some(p) = prev {
            if let Some(pn) = self.nodes[p].as_mut() {
                pn.next = next;
            }
        }
        if let Some(n) = next {
            if let Some(nn) = self.nodes[n].as_mut() {
                nn.prev = prev;
            }
        } else {
            self.tail = prev;
        }

        let old_head = self.head;
        if let Some(oh) = old_head {
            if let Some(ohn) = self.nodes[oh].as_mut() {
                ohn.prev = Some(idx);
            }
        }
        if let Some(cur) = self.nodes[idx].as_mut() {
            cur.prev = None;
            cur.next = old_head;
        }
        self.head = Some(idx);
        if self.tail.is_none() {
            self.tail = Some(idx);
        }
    }

    fn remove_node(&mut self, idx: usize) {
        let Some(node) = self.nodes[idx].take() else {
            return;
        };
        self.bytes = self.bytes.saturating_sub(node.response.len());
        self.map.remove(&node.key);
        if let Some(p) = node.prev {
            if let Some(pn) = self.nodes[p].as_mut() {
                pn.next = node.next;
            }
        } else {
            self.head = node.next;
        }
        if let Some(n) = node.next {
            if let Some(nn) = self.nodes[n].as_mut() {
                nn.prev = node.prev;
            }
        } else {
            self.tail = node.prev;
        }
        self.free_list.push(idx);
    }

    fn evict_lru(&mut self) -> bool {
        if let Some(tail_idx) = self.tail {
            self.remove_node(tail_idx);
            true
        } else {
            false
        }
    }
}

// ============================================================================
// Persistent Keep-Alive TLS Connection Pool (DoH & DoT)
// ============================================================================

struct PooledTls {
    stream: TlsStream<TcpStream>,
    last_used: Instant,
}

struct TlsPool {
    idle: Mutex<HashMap<String, Vec<PooledTls>>>,
    /// Per-upstream cap on concurrent new connections (see `POOL_MAX_NEW_CONNS_PER_HOST`).
    new_conn_slots: Mutex<HashMap<String, Arc<PoolGate>>>,
}

/// Per-upstream new-connection slots, and a signal when a connection is returned to the pool.
struct PoolGate {
    slots: Arc<tokio::sync::Semaphore>,
    returned: tokio::sync::Notify,
}

impl PoolGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            slots: Arc::new(tokio::sync::Semaphore::new(POOL_MAX_NEW_CONNS_PER_HOST)),
            returned: tokio::sync::Notify::new(),
        })
    }
}

/// Non-blocking check whether an idle pooled socket was already closed by the peer
/// (FIN/RST pending). Pending TLS bytes (e.g. a late session ticket) are left untouched:
/// MSG_PEEK never consumes, so rustls still sees them.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn idle_tls_socket_is_dead(stream: &TlsStream<TcpStream>) -> bool {
    let fd = stream.get_ref().0.as_raw_fd();
    let mut b = [0u8; 1];
    // SAFETY: fd is a valid, open socket owned by `stream`; buffer is 1 byte and writable.
    let n = unsafe {
        libc::recv(
            fd,
            b.as_mut_ptr() as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if n == 0 {
        return true; // orderly EOF
    }
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        );
    }
    false
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn idle_tls_socket_is_dead(_stream: &TlsStream<TcpStream>) -> bool {
    false
}

impl TlsPool {
    fn new() -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            new_conn_slots: Mutex::new(HashMap::new()),
        }
    }

    /// Pop a fresh (non-expired, not peer-closed) idle TLS stream from the pool. Never blocks on I/O.
    fn checkout(&self, key: &str) -> Option<TlsStream<TcpStream>> {
        let mut guard = self.idle.lock().ok()?;
        let list = guard.get_mut(key)?;
        let now = Instant::now();
        while let Some(entry) = list.pop() {
            if now.saturating_duration_since(entry.last_used) < POOL_IDLE_TTL
                && !idle_tls_socket_is_dead(&entry.stream)
            {
                return Some(entry.stream);
            }
        }
        None
    }

    /// True if at least one non-expired idle connection is pooled for `key`.
    fn has_idle(&self, key: &str) -> bool {
        let Ok(guard) = self.idle.lock() else {
            return false;
        };
        let now = Instant::now();
        guard.get(key).is_some_and(|list| {
            list.iter()
                .any(|e| now.saturating_duration_since(e.last_used) < POOL_IDLE_TTL)
        })
    }

    /// Slots limiting concurrent new connections to one upstream, plus its return signal.
    fn new_conn_slots(&self, key: &str) -> Arc<PoolGate> {
        match self.new_conn_slots.lock() {
            Ok(mut guard) => guard
                .entry(key.to_string())
                .or_insert_with(PoolGate::new)
                .clone(),
            // Poisoned lock: fall back to a private gate (old behaviour).
            Err(_) => PoolGate::new(),
        }
    }

    /// Return a healthy keep-alive TLS stream to the pool and wake queries waiting for one.
    fn checkin(&self, key: String, stream: TlsStream<TcpStream>) {
        let gate = self
            .new_conn_slots
            .lock()
            .ok()
            .and_then(|g| g.get(&key).cloned());
        if let Ok(mut guard) = self.idle.lock() {
            let list = guard.entry(key).or_default();
            if list.len() < POOL_MAX_IDLE_PER_HOST {
                list.push(PooledTls {
                    stream,
                    last_used: Instant::now(),
                });
            }
        }
        if let Some(gate) = gate {
            gate.returned.notify_waiters();
        }
    }

    /// Drop all idle pooled connections for a single upstream key (e.g. after a socket error).
    fn clear_key(&self, key: &str) {
        if let Ok(mut guard) = self.idle.lock() {
            guard.remove(key);
        }
    }

    /// Drop all idle pooled connections across all upstreams (e.g. on network interface/IP change).
    fn clear(&self) -> usize {
        if let Ok(mut guard) = self.idle.lock() {
            let dropped: usize = guard.values().map(|v| v.len()).sum();
            guard.clear();
            dropped
        } else {
            0
        }
    }
}

static GLOBAL_TLS_POOL: OnceLock<Arc<TlsPool>> = OnceLock::new();
static GLOBAL_BOOTSTRAP_CACHE: OnceLock<Arc<Mutex<HashMap<String, BootstrapEntry>>>> =
    OnceLock::new();
/// The running DNS server, for direct bootstrap lookups from other modules (`resolve_direct`).
static BOOTSTRAP_CTX: Mutex<Option<std::sync::Weak<DnsContext>>> = Mutex::new(None);

/// Resolve `host` (IPv4) the way DoH/DoT server names are resolved: well-known addresses, the
/// bootstrap cache, then direct UDP/53 to the bootstrap / fallback servers from the daemon's
/// own sockets. Never goes through netd, the local DNS listener or a proxy.
pub async fn resolve_direct(host: String) -> Option<IpAddr> {
    match running_ctx() {
        Some(ctx) => {
            let fallback = ctx.config.read().await.fallback_dns.clone();
            ctx.resolve_bootstrap(&host, &fallback).await.ok()
        }
        None => crate::filter::resolve_ipv4_direct_udp(&host)
            .await
            .first()
            .copied()
            .map(IpAddr::V4),
    }
}

fn running_ctx() -> Option<Arc<DnsContext>> {
    BOOTSTRAP_CTX
        .lock()
        .ok()
        .and_then(|g| g.as_ref().and_then(std::sync::Weak::upgrade))
}

/// Answer to an A query for `host` from the user's own upstream (DoH/DoT, proxy and strict
/// mode as set), for the daemon's own downloads. `Err(plain_ok)` when the DNS server is not
/// running or the lookup failed; `plain_ok` is false when only encrypted DNS is allowed.
pub async fn upstream_a_lookup(host: &str) -> Result<Vec<u8>, bool> {
    let ctx = running_ctx().ok_or(true)?;
    let (mode, upstream, fallback, proxy) = {
        let cfg = ctx.config.read().await;
        (
            cfg.upstream_mode.clone(),
            cfg.upstream_dns.clone(),
            cfg.fallback_dns.clone(),
            cfg.proxy.clone(),
        )
    };
    let encrypted = mode.eq_ignore_ascii_case("doh") || mode.eq_ignore_ascii_case("dot");
    let strict = encrypted && ctx.snapshot().await.strict_encrypted_dns;
    let query = build_simple_a_query(&host.trim_end_matches('.').to_ascii_lowercase());
    let lookup = ctx.forward_upstream(&query, &mode, &upstream, &fallback, &proxy);
    match tokio::time::timeout(ctx.lookup_budget(), lookup).await {
        Ok(Ok(resp)) if response_matches_question(&resp, &query) => Ok(resp),
        _ => Err(!strict),
    }
}

static NET_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Monotonic counter incremented on every detected network/SIM/IP change.
/// Both `DnsCache` and `https.rs` upstream connection pools watch this counter
/// to drop stale SIM-1 sockets and ISP-specific CDN DNS entries immediately.
pub fn network_generation() -> u64 {
    NET_GENERATION.load(std::sync::atomic::Ordering::Acquire)
}

/// Flush all pooled DNS upstream sockets, bootstrap entries, and bump `network_generation()`
/// so `DnsCache` and `https.rs` drop stale SIM-1 connections and CDN IPs on SIM/network switch.
/// Time spent in suspend since the first call (CLOCK_BOOTTIME - CLOCK_MONOTONIC, relative).
pub fn suspended_since_start() -> Duration {
    fn now_ns(clock: libc::clockid_t) -> Option<u128> {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: writes a `timespec` we own; `clock_gettime` has no other preconditions and failure is checked.
        (unsafe { libc::clock_gettime(clock, &mut ts) } == 0)
            .then(|| ts.tv_sec as u128 * 1_000_000_000 + ts.tv_nsec as u128)
    }
    static BASE: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let gap = match (now_ns(libc::CLOCK_BOOTTIME), now_ns(libc::CLOCK_MONOTONIC)) {
        (Some(b), Some(m)) => b.saturating_sub(m),
        _ => return Duration::ZERO,
    };
    let base = *BASE.get_or_init(|| gap);
    Duration::from_nanos(gap.saturating_sub(base).min(u64::MAX as u128) as u64)
}

/// `Instant::now()` that also advances while the phone sleeps. `Instant` (CLOCK_MONOTONIC)
/// stops in suspend, so a 1 h TTL could last a whole night; caches and expiries use this.
pub fn boot_now() -> Instant {
    Instant::now() + suspended_since_start()
}

pub fn on_network_changed() -> u64 {
    clear_tls_pool();
    NET_GENERATION.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

fn global_tls_pool() -> Arc<TlsPool> {
    GLOBAL_TLS_POOL
        .get_or_init(|| Arc::new(TlsPool::new()))
        .clone()
}

fn global_bootstrap_cache() -> Arc<Mutex<HashMap<String, BootstrapEntry>>> {
    GLOBAL_BOOTSTRAP_CACHE
        .get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
        .clone()
}

/// Clear all cached keep-alive DoH/DoT TLS connections and dynamic bootstrap entries.
/// Call this on network interface/IP changes (VoLTE calls, 5G<->4G, Wi-Fi<->5G) so stale
/// TCP/TLS sockets never hang after `ERR_NETWORK_CHANGED`.
pub fn clear_tls_pool() {
    let dropped = if let Some(pool) = GLOBAL_TLS_POOL.get() {
        pool.clear()
    } else {
        0
    };
    if let Some(bcache) = GLOBAL_BOOTSTRAP_CACHE.get() {
        if let Ok(mut guard) = bcache.lock() {
            guard.clear();
        }
    }
    if dropped > 0 {
        eprintln!(
            "[dns] cleared {} pooled DoH/DoT TLS connection(s) after network change",
            dropped
        );
    }
}

/// App ids of the installed VPN apps, written by iptables.sh (RAM file; line 1 = cache key,
/// line 2 = space-separated app ids). Read again only when the file changes.
const VPN_APPS_FILE: &str = "/dev/.ihateads_vpnapps";
/// TTL of the local answer for IHateAds' own upstream hostname (issue #36).
const OWN_UPSTREAM_TTL: u32 = 60;

fn parse_vpn_app_ids(text: &str) -> Vec<u32> {
    let mut ids: Vec<u32> = text
        .lines()
        .nth(1)
        .unwrap_or("")
        .split_ascii_whitespace()
        .filter_map(|t| t.parse::<u32>().ok())
        .filter(|a| (10_000..100_000).contains(a))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

type VpnAppsCache = Option<((std::time::SystemTime, u64), Vec<u32>)>;

/// True when `uid` (any user) belongs to an installed VPN app.
fn is_vpn_app(uid: u32) -> bool {
    static CACHE: Mutex<VpnAppsCache> = Mutex::new(None);
    let Ok(meta) = std::fs::metadata(VPN_APPS_FILE) else {
        return false;
    };
    let key = (meta.modified().unwrap_or(std::time::UNIX_EPOCH), meta.len());
    let Ok(mut guard) = CACHE.lock() else {
        return false;
    };
    if guard.as_ref().map(|(k, _)| *k) != Some(key) {
        let ids = std::fs::read_to_string(VPN_APPS_FILE)
            .map(|t| parse_vpn_app_ids(&t))
            .unwrap_or_default();
        *guard = Some((key, ids));
    }
    guard
        .as_ref()
        .is_some_and(|(_, ids)| ids.binary_search(&(uid % 100_000)).is_ok())
}

/// Hostname of the encrypted upstream (DoH / DoT) IHateAds itself uses, lowercase, when it is
/// a name and not an IP literal.
fn upstream_hostname(mode: &str, upstream: &str) -> Option<String> {
    let host = match mode.trim().to_ascii_lowercase().as_str() {
        "doh" => parse_doh_url(upstream).ok().map(|(h, _, _)| h),
        "dot" => parse_dot_target(upstream).ok().map(|(h, _)| h),
        _ => None,
    }?;
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!h.is_empty() && h.parse::<IpAddr>().is_err()).then_some(h)
}

/// Well-known DoH/DoT bootstrap IPs so initial connection never blocks on DNS resolution.
fn hardcoded_bootstrap_ip(host_lower: &str) -> Option<IpAddr> {
    match host_lower {
        "dns.google" | "dns.google.com" => Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        "cloudflare-dns.com" | "one.one.one.one" | "mozilla.cloudflare-dns.com" => {
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        }
        "dns.adguard-dns.com" | "dns.adguard.com" => {
            Some(IpAddr::V4(Ipv4Addr::new(94, 140, 14, 14)))
        }
        "dns.quad9.net" | "dns9.quad9.net" => Some(IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))),
        "doh.opendns.com" | "dns.opendns.com" => Some(IpAddr::V4(Ipv4Addr::new(208, 67, 222, 222))),
        "dns.nextdns.io" => Some(IpAddr::V4(Ipv4Addr::new(45, 90, 28, 0))),
        "adblock.dns.mullvad.net" => Some(IpAddr::V4(Ipv4Addr::new(194, 242, 2, 3))),
        "dns.mullvad.net" => Some(IpAddr::V4(Ipv4Addr::new(194, 242, 2, 2))),
        "dns.alidns.com" => Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
        "doh.pub" | "dot.pub" | "sm2.doh.pub" => Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12))),
        "dns.pub" => Some(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29))),
        "doh.360.cn" | "dot.360.cn" => Some(IpAddr::V4(Ipv4Addr::new(101, 226, 4, 6))),
        "dns.sb" | "doh.dns.sb" | "dot.sb" => Some(IpAddr::V4(Ipv4Addr::new(185, 222, 222, 222))),
        "dns.quad101.com" | "dns.twnic.tw" => Some(IpAddr::V4(Ipv4Addr::new(101, 101, 101, 101))),
        _ => None,
    }
}

// ============================================================================
// Upstream Forwarding (Plain UDP/TCP, Persistent DoH RFC 8484, Persistent DoT RFC 7858)
// ============================================================================

struct BootstrapEntry {
    ip: IpAddr,
    expires_at: Instant,
}

type InflightMap = HashMap<CacheKey, broadcast::Sender<Result<Vec<u8>, String>>>;

struct InflightGuard<'a> {
    map: &'a Mutex<InflightMap>,
    key: CacheKey,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            guard.remove(&self.key);
        }
    }
}

/// Names IHateAds never filters (review module #7): carrier service names
/// (`*.3gppnetwork.org`, used for IMS/VoLTE, Wi-Fi calling, MMS), the NAT64 prefix
/// discovery name `ipv4only.arpa` and every reverse lookup under `.arpa`.
pub(crate) fn is_never_filtered_name(qname: &str) -> bool {
    let n = qname.trim_end_matches('.').to_ascii_lowercase();
    n == "3gppnetwork.org" || n.ends_with(".3gppnetwork.org") || n == "arpa" || n.ends_with(".arpa")
}

/// Firefox's DoH canary domain (`use-application-dns.net`). Answering it with NXDOMAIN
/// keeps Firefox's default ("automatic") DNS-over-HTTPS off, so the filter still sees it.
pub(crate) fn is_doh_canary(qname: &str) -> bool {
    qname
        .trim_end_matches('.')
        .eq_ignore_ascii_case("use-application-dns.net")
}

/// Well-known public DoH/DoT resolver hostnames (review module #6b). Only blocked when the
/// user turns on `block_doh_bypass`; a name matches itself and every subdomain.
const KNOWN_DOH_HOSTS: &[&str] = &[
    "dns.google",
    "dns64.dns.google",
    "cloudflare-dns.com",
    "one.one.one.one",
    "dns.quad9.net",
    "dns9.quad9.net",
    "dns10.quad9.net",
    "dns11.quad9.net",
    "doh.opendns.com",
    "dns.adguard.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "doh.cleanbrowsing.org",
    "doh.dns.sb",
    "dns.mullvad.net",
    "doh.mullvad.net",
    "dns.controld.com",
    "freedns.controld.com",
    "doh.xfinity.com",
    "dns.alidns.com",
    "doh.pub",
    "dns.twnic.tw",
];

/// Android Private DNS hostname (`private_dns_specifier`), refreshed by the watcher in main.rs.
/// The opt-in DoH bypass block never answers NXDOMAIN for it (or a parent of it): in strict
/// mode that would take the whole phone's DNS down.
static PRIVATE_DNS_SPECIFIER: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

pub(crate) fn set_private_dns_specifier(spec: &str) {
    let v = spec.trim().trim_end_matches('.').to_ascii_lowercase();
    let v = if v == "null" { String::new() } else { v };
    if let Ok(mut g) = PRIVATE_DNS_SPECIFIER.lock() {
        *g = v;
    }
}

pub(crate) fn is_private_dns_host(qname: &str) -> bool {
    let n = qname.trim_end_matches('.').to_ascii_lowercase();
    let Ok(spec) = PRIVATE_DNS_SPECIFIER.lock() else {
        return false;
    };
    !spec.is_empty()
        && !n.is_empty()
        && (*spec == n
            || (spec.len() > n.len()
                && spec.ends_with(&n)
                && spec.as_bytes()[spec.len() - n.len() - 1] == b'.'))
}

pub(crate) fn is_known_doh_host(qname: &str) -> bool {
    let n = qname.trim_end_matches('.').to_ascii_lowercase();
    KNOWN_DOH_HOSTS.iter().any(|h| {
        n == *h
            || (n.len() > h.len() && n.ends_with(h) && n.as_bytes()[n.len() - h.len() - 1] == b'.')
    })
}

fn block_mode_static(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "nxdomain" => "nxdomain",
        "refused" => "refused",
        "nodata" => "nodata",
        _ => "null_ip",
    }
}

/// What the DNS path reads from the config, derived once per config change (not per query):
/// no lock on the hot path, no per-query copies of the per-app rules or app lists.
struct DnsSnapshot {
    /// `ConfigLock::revision` this was built from.
    revision: u64,
    enabled: bool,
    /// Bypass + DNS-direct apps (`uid % 100000`), sorted, no duplicates. Empty while disabled.
    bypass_apps: Vec<u32>,
    /// Per-app rules. Empty while disabled.
    app_rules: Vec<crate::config::AppRule>,
    rewrites: std::collections::BTreeMap<String, std::net::IpAddr>,
    /// Block mode for per-app blocks ("null_ip" while disabled, as before).
    app_block_mode: &'static str,
    blocked_ttl: u32,
    cache_size: usize,
    dns_rebinding_protection: bool,
    safe_search_enabled: bool,
    /// `https_mitm_enabled && system_ca_trust`; the `disable_ca` flag is checked per query.
    https_mitm_wanted: bool,
    dns_block_mode: &'static str,
    block_doh_bypass: bool,
    local_names_to_network: bool,
    fallback_domains: Vec<String>,
    block_ech: bool,
    scam_warning_page: bool,
    https_uids: Vec<u32>,
    strict_encrypted_dns: bool,
    upstream_mode: String,
    upstream_dns: String,
    fallback_dns: String,
    proxy: ProxyConfig,
    dns_timeout_ms: u32,
    /// "Filter DNS inside other VPNs" (issue #34, #36).
    filter_vpn_dns: bool,
}

impl DnsSnapshot {
    fn build(cfg: &crate::config::Config, revision: u64) -> Self {
        let (bypass_apps, app_rules, app_block_mode, blocked_ttl) = if cfg.enabled {
            let mut apps: Vec<u32> = cfg
                .excluded_uids
                .iter()
                .chain(cfg.dns_direct_uids.iter())
                .map(|u| u % 100_000)
                .collect();
            apps.sort_unstable();
            apps.dedup();
            (
                apps,
                cfg.app_rules.clone(),
                block_mode_static(&cfg.dns_block_mode),
                cfg.blocked_ttl,
            )
        } else {
            (Vec::new(), Vec::new(), "null_ip", BLOCKED_TTL)
        };
        Self {
            revision,
            enabled: cfg.enabled,
            bypass_apps,
            rewrites: cfg.dns_rewrites.clone(),
            app_rules,
            app_block_mode,
            blocked_ttl,
            cache_size: cfg.cache_size,
            dns_rebinding_protection: cfg.dns_rebinding_protection,
            safe_search_enabled: cfg.safe_search_enabled,
            https_mitm_wanted: cfg.https_mitm_enabled && cfg.system_ca_trust,
            dns_block_mode: block_mode_static(&cfg.dns_block_mode),
            block_doh_bypass: cfg.block_doh_bypass,
            local_names_to_network: cfg.local_names_to_network,
            fallback_domains: cfg.fallback_domains.clone(),
            block_ech: cfg.block_ech,
            scam_warning_page: cfg.scam_warning_page,
            https_uids: cfg.https_uids.clone(),
            strict_encrypted_dns: cfg.strict_encrypted_dns,
            upstream_mode: cfg.upstream_mode.clone(),
            upstream_dns: crate::api::auto_dns::endpoint(cfg),
            fallback_dns: cfg.fallback_dns.clone(),
            proxy: cfg.proxy.clone(),
            dns_timeout_ms: cfg.tuning.dns_timeout_ms,
            filter_vpn_dns: cfg.filter_vpn_dns,
        }
    }

    fn is_bypassed(&self, uid: u32) -> bool {
        uid >= 10_000
            && self.bypass_apps.binary_search(&(uid % 100_000)).is_ok()
            // Issue #36: with "Filter DNS inside other VPNs" on, a VPN app may use the local
            // resolver as the upstream of its own DNS. Those queries carry its tunnel's lookups,
            // so they are filtered even when the VPN app itself is on the Bypass list.
            && !(self.filter_vpn_dns && is_vpn_app(uid))
    }

    /// Same as `Config::https_mitm_effective`.
    fn https_mitm_effective(&self) -> bool {
        self.https_mitm_wanted && !crate::config::ca_disable_flag_present()
    }
}

pub struct DnsContext {
    config: SharedConfig,
    /// Derived from `config`, rebuilt on the first query after a config change.
    snapshot: Mutex<Option<Arc<DnsSnapshot>>>,
    filter: Arc<FilterEngine>,
    stats: Arc<Stats>,
    cache: Mutex<DnsCache>,
    tls_connector: TlsConnector,
    tls_pool: Arc<TlsPool>,
    bootstrap_cache: Arc<Mutex<HashMap<String, BootstrapEntry>>>,
    inflight: Mutex<InflightMap>,
    /// `tuning.dns_timeout_ms`, refreshed from config on every cache-miss lookup.
    upstream_timeout_ms: std::sync::atomic::AtomicU64,
    /// Encrypted attempts still running in the background after the hedge answered.
    detached_primaries: Arc<std::sync::atomic::AtomicUsize>,
    /// Concurrent upstream lookups (cache-miss leaders + background refreshes), review #4.
    upstream_slots: Arc<tokio::sync::Semaphore>,
    /// Concurrent per-datagram query tasks (per process, shared by the UDP listeners).
    udp_query_slots: Arc<tokio::sync::Semaphore>,
    /// Concurrent DNS-over-TCP client connections.
    tcp_client_slots: Arc<tokio::sync::Semaphore>,
    /// Tests: the network's DNS servers, instead of asking the system.
    #[cfg(test)]
    test_network_dns: Mutex<Option<Vec<String>>>,
}

/// Slot in `DnsContext::detached_primaries`; released on drop.
struct DetachedSlot(Arc<std::sync::atomic::AtomicUsize>);

impl DetachedSlot {
    fn try_acquire(counter: &Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        use std::sync::atomic::Ordering;
        if counter.fetch_add(1, Ordering::AcqRel) >= MAX_DETACHED_PRIMARIES {
            counter.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(DetachedSlot(Arc::clone(counter)))
    }
}

impl Drop for DetachedSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

fn clamp_dns_timeout_ms(ms: u32) -> u64 {
    u64::from(ms.clamp(1000, 8000))
}

impl DnsContext {
    pub fn new(
        config: SharedConfig,
        filter: Arc<FilterEngine>,
        stats: Arc<Stats>,
        initial_cache_size: usize,
    ) -> Arc<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let timeout_ms = config
            .try_read()
            .map(|c| clamp_dns_timeout_ms(c.tuning.dns_timeout_ms))
            .unwrap_or(UPSTREAM_TIMEOUT.as_millis() as u64);

        Arc::new(Self {
            config,
            snapshot: Mutex::new(None),
            filter,
            stats,
            cache: Mutex::new(DnsCache::new(initial_cache_size)),
            tls_connector: TlsConnector::from(Arc::new(tls_cfg)),
            tls_pool: global_tls_pool(),
            bootstrap_cache: global_bootstrap_cache(),
            inflight: Mutex::new(HashMap::new()),
            upstream_timeout_ms: std::sync::atomic::AtomicU64::new(timeout_ms),
            detached_primaries: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            upstream_slots: Arc::new(tokio::sync::Semaphore::new(MAX_INFLIGHT_UPSTREAM)),
            udp_query_slots: Arc::new(tokio::sync::Semaphore::new(MAX_PENDING_UDP_QUERIES)),
            tcp_client_slots: Arc::new(tokio::sync::Semaphore::new(MAX_TCP_CLIENTS)),
            #[cfg(test)]
            test_network_dns: Mutex::new(None),
        })
    }

    /// Issue #36: the IP IHateAds connects to when `qname` is the hostname of its own
    /// encrypted upstream (well-known bootstrap IP or the cached bootstrap answer).
    fn own_upstream_ip(&self, snap: &DnsSnapshot, qname: &str) -> Option<IpAddr> {
        let host = upstream_hostname(&snap.upstream_mode, &snap.upstream_dns)?;
        if !qname.trim_end_matches('.').eq_ignore_ascii_case(&host) {
            return None;
        }
        if let Some(ip) = hardcoded_bootstrap_ip(&host) {
            return Some(ip);
        }
        let now = boot_now();
        let guard = self.bootstrap_cache.lock().ok()?;
        guard
            .get(&host)
            .filter(|e| now < e.expires_at)
            .map(|e| e.ip)
    }

    /// Whole-lookup upstream budget (`tuning.dns_timeout_ms`, default 2.5 s).
    fn upstream_timeout(&self) -> Duration {
        Duration::from_millis(
            self.upstream_timeout_ms
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Whole budget of one cache-miss lookup (see `LOOKUP_DEADLINE_MIN`).
    fn lookup_budget(&self) -> Duration {
        (self.upstream_timeout() + Duration::from_millis(2300)).max(LOOKUP_DEADLINE_MIN)
    }

    /// Budget for one exchange on an already-open pooled connection.
    fn pooled_attempt_timeout(&self) -> Duration {
        POOLED_ATTEMPT_TIMEOUT.max(self.upstream_timeout() * 28 / 100)
    }

    fn set_upstream_timeout_ms(&self, ms: u32) {
        self.upstream_timeout_ms.store(
            clamp_dns_timeout_ms(ms),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    /// Pre-warm 2 persistent TLS connections to the configured DoH/DoT upstream on startup.
    pub async fn prewarm_upstream(&self) {
        let (mode, upstream, fallback, proxy) = {
            let cfg = self.config.read().await;
            (
                cfg.upstream_mode.clone(),
                cfg.upstream_dns.clone(),
                cfg.fallback_dns.clone(),
                cfg.proxy.clone(),
            )
        };
        let mode_lower = mode.to_ascii_lowercase();
        let target = match mode_lower.as_str() {
            "doh" => parse_doh_url(&upstream).ok().map(|(h, p, _)| ("doh", h, p)),
            "dot" => parse_dot_target(&upstream).ok().map(|(h, p)| ("dot", h, p)),
            _ => None,
        };
        let Some((proto, host, port)) = target else {
            return;
        };
        let tcp_proxy = active_tcp_proxy(&proxy);
        let pool_key = tls_pool_key(proto, &host, port, tcp_proxy);
        for _ in 0..2 {
            if let Ok(stream) = self.connect_tls(&host, port, &fallback, tcp_proxy).await {
                self.tls_pool.checkin(pool_key.clone(), stream);
            }
        }
    }

    async fn connect_tls(
        &self,
        host: &str,
        port: u16,
        fallback: &str,
        proxy: Option<&ProxyConfig>,
    ) -> Result<TlsStream<TcpStream>, String> {
        let tcp = if let Some(pcfg) = proxy {
            crate::proxy::connect_via_proxy(pcfg, host, port)
                .await
                .map_err(|e| format!("proxy connect {}:{}: {}", host, port, e))?
        } else {
            let ip = self.resolve_bootstrap(host, fallback).await?;
            let addr = SocketAddr::new(ip, port);
            connect_upstream_tcp(addr)
                .await
                .map_err(|e| format!("tcp connect {}: {}", addr, e))?
        };
        let _ = tcp.set_nodelay(true);
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| format!("invalid TLS server name: {}", host))?;
        self.tls_connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("tls handshake {}: {}", host, e))
    }

    /// The config as the DNS path needs it. Rebuilt (one config read) only when the config
    /// changed since the last build; otherwise a lock-free revision check and an `Arc` clone.
    async fn snapshot(&self) -> Arc<DnsSnapshot> {
        // Read before the config lock: a write that lands meanwhile moves the revision again,
        // so the next query rebuilds (never a stale copy marked as current).
        let revision = self.config.revision();
        if let Some(snap) = self
            .snapshot
            .lock()
            .ok()
            .and_then(|g| g.as_ref().filter(|s| s.revision == revision).cloned())
        {
            return snap;
        }
        let snap = {
            let cfg = self.config.read().await;
            crate::dnsadv::sync_block_ips(&cfg.block_ip4, &cfg.block_ip6);
            Arc::new(DnsSnapshot::build(&cfg, revision))
        };
        if let Ok(mut g) = self.snapshot.lock() {
            // Keep a newer copy another query built meanwhile.
            if g.as_ref().is_none_or(|s| s.revision <= revision) {
                *g = Some(Arc::clone(&snap));
            }
        }
        snap
    }

    /// Process a single raw DNS query packet and return the wire response.
    #[cfg(test)]
    pub async fn handle_query(self: &Arc<Self>, query: &[u8], is_tcp: bool) -> Option<Vec<u8>> {
        self.handle_query_with_uid(query, is_tcp, None).await
    }

    /// Process a single raw DNS query packet with optional client app UID attribution (`uid >= 10000`).
    ///
    /// Apps on the Bypass list (`excluded_uids`) get their DNS answered unfiltered. Android sends
    /// app lookups from netd (root / AID_DNS), so the real app is found from the lookups netd has
    /// in progress (see `requester`); a query is only passed unfiltered when every app waiting on
    /// netd right now is on the Bypass list, so other apps are never left unfiltered.
    pub async fn handle_query_with_uid(
        self: &Arc<Self>,
        query: &[u8],
        is_tcp: bool,
        client_uid: Option<u32>,
    ) -> Option<Vec<u8>> {
        let arrived = Instant::now();
        let snap = self.snapshot().await;
        let enabled = snap.enabled;
        let excluded_apps = &snap.bypass_apps;
        let app_rules = &snap.app_rules;
        let block_mode = snap.app_block_mode;
        let blocked_ttl_val = if excluded_apps.is_empty() && app_rules.is_empty() {
            snap.blocked_ttl
        } else {
            0
        };
        let is_bypassed = |uid: u32| snap.is_bypassed(uid);
        // Issue #33: WireGuard keeps some apps out of the tunnel while it carries the daemon's
        // DNS. Their lookups then go upstream outside the tunnel too (same exit as their traffic).
        let split = wg_dns_split(&snap.proxy, crate::proxy::is_wg_active());
        let mut netd_apps: Option<Vec<u32>> = None;
        let attribution = enabled
            && needs_app_attribution(
                excluded_apps,
                app_rules,
                self.stats.is_logging_enabled() || crate::temporary::active(),
            );
        // Attribute the lookup to an app (Bypass, per-app rules, per-app log: issues #14, #15).
        // Android sends app lookups from netd as root / AID_DNS; the app is found from the
        // lookups netd has in progress. With several apps waiting at once it stays unknown.
        let (bypass, uid) = match client_uid {
            Some(u) if is_bypassed(u) => (true, Some(u)),
            Some(u)
                if (u == crate::requester::AID_ROOT || u == crate::requester::AID_DNS)
                    && (attribution || split) =>
            {
                // A dump of every unix socket on the phone: only when a feature needs the app,
                // off the async workers, and one dump serves a whole burst of lookups.
                let pending = crate::requester::pending_lookup_uids_since(arrived).await;
                let apps: Vec<u32> = pending.into_iter().filter(|p| *p >= 10_000).collect();
                let apps = netd_apps.insert(apps);
                if !attribution {
                    (false, client_uid)
                } else if !excluded_apps.is_empty()
                    && !apps.is_empty()
                    && apps.iter().all(|p| is_bypassed(*p))
                {
                    (true, Some(apps[0]))
                } else if apps.len() == 1 {
                    (false, Some(apps[0]))
                } else {
                    (false, client_uid)
                }
            }
            other => (false, other),
        };
        let route_direct = split
            && match &netd_apps {
                Some(apps) => dns_route_direct_all(&snap.proxy, apps),
                None => dns_route_direct(&snap.proxy, uid.or(client_uid)),
            };
        let mut bypass = bypass;
        // While the routes are split, netd must not cache an answer and hand it to an app on
        // the other route (its cache is shared by every app on the network); the daemon's own
        // cache keeps the two routes apart.
        let mut zero_ttl = bypass || split;
        // Parsed once for the per-app rules and the lookup itself.
        let parsed_query = parse_dns_query(query);
        if let Some(reply) = non_query_reply(query, &parsed_query) {
            return reply;
        }
        let mut temporary = false;
        if enabled && !bypass {
            if let Ok(parsed) = &parsed_query {
                let (scoped, rule) = crate::temporary::lookup(&parsed.qname, uid);
                zero_ttl |= scoped;
                if let Some(block) = rule {
                    temporary = true;
                    zero_ttl = true;
                    if block {
                        let mut response = build_blocked_response(query, parsed, block_mode);
                        zero_response_ttls(&mut response);
                        self.record(&parsed.qname, true, false, Some("temporary"), arrived, uid);
                        return Some(enforce_udp_limit(response, query, parsed, is_tcp));
                    }
                    bypass = true;
                }
            }
        }
        if !temporary && !app_rules.is_empty() {
            if let Ok(parsed) = &parsed_query {
                if app_rules.iter().any(|r| r.matches(&parsed.qname)) {
                    // A per-app answer must never be cached by netd and shared with other apps.
                    zero_ttl = true;
                    if let Some(u) = uid.filter(|u| *u >= 10_000) {
                        let app = u % 100_000;
                        // Most specific rule for this app wins; block wins a tie.
                        let rule = app_rules
                            .iter()
                            .filter(|r| r.uid % 100_000 == app && r.matches(&parsed.qname))
                            .max_by_key(|r| (r.domain.trim().len(), r.is_block()));
                        if let Some(r) = rule {
                            if r.is_block() && !bypass {
                                let started = Instant::now();
                                let mut resp = build_blocked_response(query, parsed, block_mode);
                                zero_response_ttls(&mut resp);
                                self.record(
                                    &parsed.qname,
                                    true,
                                    false,
                                    Some("app_rule"),
                                    started,
                                    Some(u),
                                );
                                return Some(enforce_udp_limit(resp, query, parsed, is_tcp));
                            } else if !r.is_block() {
                                bypass = true;
                            }
                        }
                    }
                }
            }
        }
        if enabled && !bypass && !snap.rewrites.is_empty() {
            if let Ok(q) = &parsed_query {
                if let Some(ip) = snap.rewrites.get(&q.qname.to_ascii_lowercase()) {
                    let (v4, v6) = match ip {
                        std::net::IpAddr::V4(ip) => (Some(*ip), None),
                        std::net::IpAddr::V6(ip) => (None, Some(*ip)),
                    };
                    let response = build_synthetic_ip_response(query, q, v4, v6, 0);
                    self.record(&q.qname, false, false, Some("rewrite"), arrived, uid);
                    return Some(enforce_udp_limit(response, query, q, is_tcp));
                }
            }
        }
        let resp = with_upstream_route(
            route_direct,
            self.handle_query_impl(
                &snap,
                query,
                parsed_query,
                is_tcp,
                uid,
                bypass,
                blocked_ttl_val,
            ),
        )
        .await?;
        if zero_ttl {
            // Never let netd cache (and share with other apps) an answer meant for one app.
            let mut resp = resp;
            zero_response_ttls(&mut resp);
            return Some(resp);
        }
        Some(resp)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_query_impl(
        self: &Arc<Self>,
        snap: &Arc<DnsSnapshot>,
        query: &[u8],
        parsed_query: Result<DnsQuestion, &'static str>,
        is_tcp: bool,
        client_uid: Option<u32>,
        bypass: bool,
        blocked_ttl_val: u32,
    ) -> Option<Vec<u8>> {
        let started = Instant::now();
        let parsed = match parsed_query {
            Ok(q) => q,
            Err(e) if e == ERR_DOT_IN_LABEL => return build_formerr_header(query),
            Err(_) => return None,
        };
        // Carrier (IMS / MMS / NAT64) and reverse-lookup names are never filtered (review module #7):
        // blocking them can break VoLTE, Wi-Fi calling or 464XLAT, and they carry no ads.
        let bypass = bypass || is_never_filtered_name(&parsed.qname);

        // Zero-clone config hot path: read only Copy/static fields for filter & cache hits.
        let (
            enabled,
            cache_size,
            dns_rebinding_protection,
            safe_search_enabled,
            https_mitm_enabled,
            dns_block_mode,
            block_doh_bypass,
            to_network,
            block_ech,
            scam_sinkhole_ok,
        ) = {
            let cfg = &**snap;
            (
                cfg.enabled,
                cfg.cache_size,
                cfg.dns_rebinding_protection,
                cfg.safe_search_enabled,
                cfg.https_mitm_effective(),
                cfg.dns_block_mode,
                cfg.block_doh_bypass,
                crate::dnsadv::wants_network_dns(
                    &parsed.qname,
                    cfg.local_names_to_network,
                    &cfg.fallback_domains,
                ),
                cfg.block_ech,
                // Scam warning page: only for a browser whose HTTPS traffic IHateAds filters.
                // (HTTPS filtering being active is checked below with `https_mitm_enabled`.)
                cfg.scam_warning_page
                    && client_uid.is_some_and(|u| u >= 10_000 && cfg.https_uids.contains(&u)),
            )
        };
        let enabled = enabled && !bypass;
        let safe_search_enabled = safe_search_enabled && !bypass;

        // 1. Check filter rules first (so newly blocked domains take effect immediately).
        let mut decision_reason: Option<&'static str> = None;
        // Allowed only for now ("Continue anyway"): short TTLs, see TEMP_ALLOW_MAX_TTL.
        let mut temp_allow = false;
        if enabled && !parsed.qname.is_empty() {
            // 0. Firefox DoH canary (review module #6): NXDOMAIN tells Firefox not to switch
            // on its own DNS-over-HTTPS by default, so its lookups keep coming through here.
            // A user who turned DoH on by hand in Firefox is not affected (Firefox rule).
            // The user's own allowlist (and allow rules) win over the DoH canary and the opt-in
            // DoH bypass block, so an allowlisted resolver is really allowed and never counted
            // as blocked (issue #19).
            let user_allows = |name: &str| {
                matches!(
                    self.filter.check_domain(name).reason,
                    Some("custom_allow") | Some("allow_rule")
                )
            };
            if is_doh_canary(&parsed.qname) && !user_allows(&parsed.qname) {
                let resp =
                    build_blocked_response_with_ttl(query, &parsed, "nxdomain", blocked_ttl_val);
                self.record(
                    &parsed.qname,
                    true,
                    false,
                    Some("doh_canary"),
                    started,
                    client_uid,
                );
                return Some(resp);
            }
            // 0b. Opt-in DoH/DoT bypass block (review module #6b, default off).
            if block_doh_bypass
                && is_known_doh_host(&parsed.qname)
                && !is_private_dns_host(&parsed.qname)
                && !user_allows(&parsed.qname)
            {
                let resp =
                    build_blocked_response_with_ttl(query, &parsed, "nxdomain", blocked_ttl_val);
                self.record(
                    &parsed.qname,
                    true,
                    false,
                    Some("doh_bypass"),
                    started,
                    client_uid,
                );
                return Some(resp);
            }
            let decision = self.filter.check_domain(&parsed.qname);
            if decision.blocked {
                if scam_sinkhole_ok
                    && https_mitm_enabled
                    && (parsed.qtype == QTYPE_A || parsed.qtype == QTYPE_AAAA)
                    && self.filter.is_scam_domain(&parsed.qname)
                {
                    let resp = build_scam_sinkhole_response(query, &parsed);
                    self.record(
                        &parsed.qname,
                        true,
                        false,
                        Some("scam_list"),
                        started,
                        client_uid,
                    );
                    return Some(resp);
                }
                let resp = build_blocked_response_with_ttl(
                    query,
                    &parsed,
                    dns_block_mode,
                    blocked_ttl_val,
                );
                self.record(
                    &parsed.qname,
                    true,
                    false,
                    decision.reason,
                    started,
                    client_uid,
                );
                return Some(resp);
            }
            decision_reason = decision.reason;
            temp_allow = decision.reason == Some("temp_allow");

            // 1b. SafeSearch enforcement (Google, YouTube, Bing, DuckDuckGo)
            if safe_search_enabled {
                if let Some(ss_resp) = build_safesearch_response(query, &parsed) {
                    self.record(
                        &parsed.qname,
                        false,
                        false,
                        Some("safesearch"),
                        started,
                        client_uid,
                    );
                    return Some(enforce_udp_limit(ss_resp, query, &parsed, is_tcp));
                }
            }

            // 1c. Suppress HTTPS (65) / SVCB (64) records when HTTPS MITM is active so
            // browsers do not negotiate Cloudflare/CDN ECH (outer SNI `cloudflare-ech.com`)
            // or HTTP/3 QUIC, preventing TLS certificate name-mismatch warnings.
            if https_mitm_enabled && (parsed.qtype == QTYPE_HTTPS || parsed.qtype == QTYPE_SVCB) {
                let nodata = build_synthetic_ip_response(query, &parsed, None, None, 60);
                self.record(
                    &parsed.qname,
                    false,
                    false,
                    Some("https_svcb_nodata"),
                    started,
                    client_uid,
                );
                return Some(enforce_udp_limit(nodata, query, &parsed, is_tcp));
            }
        }

        // Issue #36: a tunnel app that uses this resolver as the upstream of its own DNS asks it
        // for the name of IHateAds' upstream before it carries IHateAds' upstream connection.
        // Asking that upstream would wait on itself (a query loop), so the name is answered with
        // the IP IHateAds connects to. Filtering above still applies; only while the switch is on.
        if snap.filter_vpn_dns
            && parsed.qclass == 1
            && (parsed.qtype == QTYPE_A || parsed.qtype == QTYPE_AAAA)
        {
            if let Some(ip) = self.own_upstream_ip(snap, &parsed.qname) {
                let (v4, v6) = match ip {
                    IpAddr::V4(a) => (Some(a), None),
                    IpAddr::V6(a) => (None, Some(a)),
                };
                let resp = build_synthetic_ip_response(query, &parsed, v4, v6, OWN_UPSTREAM_TTL);
                self.record(&parsed.qname, false, false, None, started, client_uid);
                return Some(resp);
            }
        }

        // An explicit allow of the queried name wins over CNAME-uncloaking, and the user's own
        // allowlist also exempts it from rebinding protection (split-DNS home labs, review #6).
        let name_allowed = matches!(
            decision_reason,
            Some("custom_allow") | Some("essential_allow") | Some("allow_rule")
        );
        let check_cname = enabled && !name_allowed;
        let check_rebind = enabled
            && dns_rebinding_protection
            && decision_reason != Some("custom_allow")
            && !to_network
            && !is_local_or_private_domain(&parsed.qname);

        // 2. Check in-memory LRU cache (lock released immediately, never held across .await).
        let cache_key = CacheKey {
            qname: Arc::from(parsed.qname.as_str()),
            qtype: parsed.qtype,
            qclass: parsed.qclass,
            do_bit: query_do_bit(query, &parsed),
            direct: upstream_direct(),
        };
        let mut rejoined = false;
        let inflight_tx = loop {
            if cache_size > 0 {
                let hit = {
                    if let Ok(mut guard) = self.cache.lock() {
                        if guard.capacity != cache_size {
                            guard.set_capacity(cache_size);
                        }
                        guard.get(&cache_key, parsed.id, parsed.flags, boot_now())
                    } else {
                        None
                    }
                };
                if let Some(hit) = hit {
                    if let Some(reason) = self.answer_block_reason(
                        &hit.response,
                        &parsed.qname,
                        check_cname,
                        check_rebind,
                    ) {
                        if reason == "rebinding" {
                            if let Ok(mut guard) = self.cache.lock() {
                                guard.remove_key(&cache_key);
                            }
                        }
                        let blocked_resp = build_blocked_response_with_ttl(
                            query,
                            &parsed,
                            dns_block_mode,
                            blocked_ttl_val,
                        );
                        self.record(
                            &parsed.qname,
                            true,
                            false,
                            Some(reason),
                            started,
                            client_uid,
                        );
                        return Some(enforce_udp_limit(blocked_resp, query, &parsed, is_tcp));
                    }
                    if hit.needs_refresh {
                        let ctx_bg = Arc::clone(self);
                        let q_bg = query.to_vec();
                        let key_bg = cache_key.clone();
                        let qname_bg = parsed.qname.clone();
                        tokio::spawn(with_upstream_route(key_bg.direct, async move {
                            let snap_bg = ctx_bg.snapshot().await;
                            ctx_bg
                                .refresh_stale_entry(
                                    &q_bg,
                                    key_bg,
                                    &qname_bg,
                                    &snap_bg.upstream_mode,
                                    &snap_bg.upstream_dns,
                                    &snap_bg.fallback_dns,
                                    &snap_bg.proxy,
                                    to_network,
                                    block_ech,
                                    check_rebind,
                                )
                                .await;
                        }));
                    }
                    let resp = cap_temp_allow_ttl(
                        finalize_for_client(hit.response, query, &parsed, is_tcp),
                        temp_allow,
                    );
                    let reason = decision_reason.or_else(|| Some(qtype_name(parsed.qtype)));
                    self.record(&parsed.qname, false, true, reason, started, client_uid);
                    return Some(resp);
                }
            }

            // 3. In-flight singleflight coalescing: only one upstream query per cache key.
            let (inflight_tx, inflight_rx) = {
                let mut guard = self.inflight.lock().ok();
                if let Some(ref mut map) = guard {
                    if let Some(existing_tx) = map.get(&cache_key) {
                        (None, Some(existing_tx.subscribe()))
                    } else {
                        let (tx, _) = broadcast::channel(16);
                        map.insert(cache_key.clone(), tx.clone());
                        (Some(tx), None)
                    }
                } else {
                    (None, None)
                }
            };

            let Some(mut rx) = inflight_rx else {
                break inflight_tx;
            };
            // Bounded: a follower never waits longer than the leader's own deadline.
            match tokio::time::timeout(self.lookup_budget() + FOLLOWER_GRACE, rx.recv()).await {
                Ok(Ok(shared_res)) => {
                    let resp = match shared_res {
                        Ok(raw_resp) => {
                            if let Some(reason) = self.answer_block_reason(
                                &raw_resp,
                                &parsed.qname,
                                check_cname,
                                check_rebind,
                            ) {
                                let blocked_resp = build_blocked_response_with_ttl(
                                    query,
                                    &parsed,
                                    dns_block_mode,
                                    blocked_ttl_val,
                                );
                                self.record(
                                    &parsed.qname,
                                    true,
                                    false,
                                    Some(reason),
                                    started,
                                    client_uid,
                                );
                                return Some(enforce_udp_limit(
                                    blocked_resp,
                                    query,
                                    &parsed,
                                    is_tcp,
                                ));
                            }
                            let patched =
                                patch_cached_response(raw_resp, parsed.id, parsed.flags, 0, None);
                            cap_temp_allow_ttl(
                                finalize_for_client(patched, query, &parsed, is_tcp),
                                temp_allow,
                            )
                        }
                        Err(_) => build_servfail_response(query, &parsed),
                    };
                    let reason = decision_reason.or_else(|| Some(qtype_name(parsed.qtype)));
                    self.record(&parsed.qname, false, false, reason, started, client_uid);
                    return Some(resp);
                }
                // The leader finished just before we subscribed: its answer is usually cached
                // by now, so look again (once) instead of running a second upstream lookup.
                Ok(Err(_)) if !rejoined => {
                    rejoined = true;
                    continue;
                }
                Ok(Err(_)) => break None,
                Err(_) => {
                    let reason = decision_reason.or_else(|| Some(qtype_name(parsed.qtype)));
                    self.record(&parsed.qname, false, false, reason, started, client_uid);
                    return Some(build_servfail_response(query, &parsed));
                }
            }
        };

        let _inflight_guard = inflight_tx.as_ref().map(|_| InflightGuard {
            map: &self.inflight,
            key: cache_key.clone(),
        });

        // Upstream settings from the snapshot (no copy of the proxy / WireGuard config per miss).
        // Taken again here: the config may have changed while this query waited.
        let snap = self.snapshot().await;
        self.set_upstream_timeout_ms(snap.dns_timeout_ms);
        let (upstream_mode, upstream_dns, fallback_dns, proxy) = (
            &snap.upstream_mode,
            &snap.upstream_dns,
            &snap.fallback_dns,
            &snap.proxy,
        );

        // 4. Forward to upstream (persistent DoH / DoT / Plain), with fast fallback.
        // Bounded concurrency (review #4): waiting for a slot holds no socket or fd.
        let deadline = tokio::time::Instant::now() + self.lookup_budget();
        let slot_deadline = (tokio::time::Instant::now() + self.upstream_timeout()).min(deadline);
        let upstream_res: Result<(Vec<u8>, bool), String> = match tokio::time::timeout_at(
            slot_deadline,
            Arc::clone(&self.upstream_slots).acquire_owned(),
        )
        .await
        {
            Ok(Ok(_permit)) => {
                self.resolve_upstream(
                    deadline,
                    query,
                    &parsed.qname,
                    parsed.qtype,
                    to_network,
                    block_ech,
                    upstream_mode,
                    upstream_dns,
                    fallback_dns,
                    proxy,
                )
                .await
            }
            _ => Err("too many concurrent upstream lookups".to_string()),
        };

        if let Some(tx) = inflight_tx {
            let _ = tx.send(
                upstream_res
                    .as_ref()
                    .map(|(r, _)| r.clone())
                    .map_err(|e| e.clone()),
            );
        }
        drop(_inflight_guard);

        let resp = match upstream_res {
            Ok((mut raw_resp, via_plain_fallback)) => {
                // Ensure response ID and RD/QR/RA flags match client query cleanly
                if raw_resp.len() >= DNS_HEADER_LEN {
                    let id_b = parsed.id.to_be_bytes();
                    raw_resp[0] = id_b[0];
                    raw_resp[1] = id_b[1];
                }
                if via_plain_fallback {
                    self.stats.record_dns_plain_fallback();
                }
                // 4b. Rebinding protection + CNAME-uncloaking (review #1) before caching.
                // The raw answer is still cached: the hit path re-runs both checks cheaply, so a
                // later allow/block rule change applies to cached answers too.
                let verdict =
                    self.answer_block_reason(&raw_resp, &parsed.qname, check_cname, check_rebind);
                if cache_size > 0 && verdict != Some("rebinding") {
                    if let Some(mut ttl) = extract_response_ttl(&raw_resp) {
                        if via_plain_fallback {
                            ttl = ttl.min(PLAIN_FALLBACK_MAX_TTL);
                        }
                        if let Ok(mut guard) = self.cache.lock() {
                            guard.insert(cache_key, raw_resp.clone(), ttl, boot_now());
                        }
                    }
                }
                if let Some(reason) = verdict {
                    let blocked_resp = build_blocked_response_with_ttl(
                        query,
                        &parsed,
                        dns_block_mode,
                        blocked_ttl_val,
                    );
                    self.record(
                        &parsed.qname,
                        true,
                        false,
                        Some(reason),
                        started,
                        client_uid,
                    );
                    return Some(enforce_udp_limit(blocked_resp, query, &parsed, is_tcp));
                }
                cap_temp_allow_ttl(
                    finalize_for_client(raw_resp, query, &parsed, is_tcp),
                    temp_allow,
                )
            }
            Err(e) => {
                eprintln!("[dns] upstream error for {}: {}", parsed.qname, e);
                build_servfail_response(query, &parsed)
            }
        };

        let reason = decision_reason.or_else(|| Some(qtype_name(parsed.qtype)));
        self.record(&parsed.qname, false, false, reason, started, client_uid);
        Some(resp)
    }

    /// Record one answered query in stats (and the per-app counter for app UIDs).
    fn record(
        &self,
        qname: &str,
        blocked: bool,
        cached: bool,
        reason: Option<&str>,
        started: Instant,
        client_uid: Option<u32>,
    ) {
        let ms = started.elapsed().as_millis() as u32;
        self.stats
            .record_dns_for(qname, blocked, cached, reason, ms, client_uid);
        if let Some(uid) = client_uid {
            if uid >= 10000 {
                self.stats.record_app_hit(uid, blocked);
            }
        }
    }

    /// Why an upstream/cached answer must be replaced by a block answer, if at all:
    /// `"cname"` when a CNAME/DNAME/SVCB-alias target is blocked by the filter (CNAME cloaking,
    /// review #1), `"rebinding"` when it carries a private IP for a public name.
    fn answer_block_reason(
        &self,
        resp: &[u8],
        qname: &str,
        check_cname: bool,
        check_rebind: bool,
    ) -> Option<&'static str> {
        if check_cname {
            for target in response_alias_targets(resp) {
                if target != qname && self.filter.check_domain(&target).blocked {
                    return Some("cname");
                }
            }
        }
        if check_rebind && has_dns_rebinding_answer(resp) {
            return Some("rebinding");
        }
        None
    }

    /// Resolve a cache miss or a background refresh with the same rules: names only the local
    /// network knows go to its own DNS server first, then the configured upstream, then the
    /// fail-open last resorts; ECH is stripped from HTTPS records when "Block ECH" is on.
    #[allow(clippy::too_many_arguments)]
    async fn resolve_upstream(
        self: &Arc<Self>,
        deadline: tokio::time::Instant,
        query: &[u8],
        qname: &str,
        qtype: u16,
        to_network: bool,
        block_ech: bool,
        upstream_mode: &str,
        upstream_dns: &str,
        fallback_dns: &str,
        proxy: &ProxyConfig,
    ) -> Result<(Vec<u8>, bool), String> {
        let network_first = to_network || is_connectivity_check_name(qname);
        let local = if network_first && active_tcp_proxy(proxy).is_none() {
            // Bounded as a whole (server discovery + two servers), so a slow
            // `dumpsys` can never pin this upstream slot; the upstream keeps its own budget.
            let until = (tokio::time::Instant::now() + NETWORK_DNS_TOTAL_TIMEOUT).min(
                deadline
                    .checked_sub(self.upstream_timeout())
                    .unwrap_or(deadline),
            );
            tokio::time::timeout_at(until, self.forward_network_dns(query))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let res = match local {
            Some(r) => Ok((r, false)),
            None => {
                // Leave a little of the budget for the network's own DNS (captive portals),
                // unless it was already asked first.
                let up_until = if network_first {
                    deadline
                } else {
                    deadline
                        .checked_sub(NETWORK_LAST_RESORT_RESERVE)
                        .unwrap_or(deadline)
                };
                let res = tokio::time::timeout_at(
                    up_until,
                    self.forward_upstream_tagged(
                        query,
                        upstream_mode,
                        upstream_dns,
                        fallback_dns,
                        proxy,
                    ),
                )
                .await
                .unwrap_or_else(|_| Err("lookup deadline".to_string()));
                self.network_dns_last_resort(
                    deadline,
                    query,
                    res,
                    upstream_mode,
                    proxy,
                    network_first,
                )
                .await
            }
        };
        match res {
            Ok((r, fb)) if block_ech && qtype == QTYPE_HTTPS => {
                Ok((crate::dnsadv::strip_ech(&r).unwrap_or(r), fb))
            }
            other => other,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn refresh_stale_entry(
        self: &Arc<Self>,
        query: &[u8],
        cache_key: CacheKey,
        qname: &str,
        upstream_mode: &str,
        upstream_dns: &str,
        fallback_dns: &str,
        proxy: &ProxyConfig,
        to_network: bool,
        block_ech: bool,
        check_rebind: bool,
    ) {
        // Background refresh never waits for a slot: under load it is simply skipped.
        let permit = Arc::clone(&self.upstream_slots).try_acquire_owned().ok();
        let res = match permit {
            Some(_permit) => {
                let qtype = cache_key.qtype;
                let deadline = tokio::time::Instant::now() + self.lookup_budget();
                self.resolve_upstream(
                    deadline,
                    query,
                    qname,
                    qtype,
                    to_network,
                    block_ech,
                    upstream_mode,
                    upstream_dns,
                    fallback_dns,
                    proxy,
                )
                .await
            }
            None => Err("busy".to_string()),
        };
        match res {
            Ok((raw_resp, via_plain_fallback)) => {
                if check_rebind && has_dns_rebinding_answer(&raw_resp) {
                    if let Ok(mut guard) = self.cache.lock() {
                        guard.remove_key(&cache_key);
                    }
                    let _ = qname;
                    return;
                }
                if let Some(mut ttl) = extract_response_ttl(&raw_resp) {
                    if via_plain_fallback {
                        self.stats.record_dns_plain_fallback();
                        ttl = ttl.min(PLAIN_FALLBACK_MAX_TTL);
                    }
                    if let Ok(mut guard) = self.cache.lock() {
                        guard.insert(cache_key, raw_resp, ttl, boot_now());
                        return;
                    }
                }
                if let Ok(mut guard) = self.cache.lock() {
                    guard.clear_refreshing(&cache_key);
                }
            }
            Err(_) => {
                if let Ok(mut guard) = self.cache.lock() {
                    guard.clear_refreshing(&cache_key);
                }
            }
        }
    }

    /// Resolve via the configured upstream. `Ok((answer, via_plain_fallback))`, where the flag is
    /// true when DoH/DoT is configured but the answer came from the plaintext UDP/53 fallback.
    /// SERVFAIL/NOTIMP/REFUSED never win over a usable answer from the other path (review #2).
    async fn forward_upstream(
        self: &Arc<Self>,
        query: &[u8],
        mode: &str,
        upstream: &str,
        fallback: &str,
        proxy: &ProxyConfig,
    ) -> Result<Vec<u8>, String> {
        self.forward_upstream_tagged(query, mode, upstream, fallback, proxy)
            .await
            .map(|(r, _)| r)
    }

    async fn forward_upstream_tagged(
        self: &Arc<Self>,
        query: &[u8],
        mode: &str,
        upstream: &str,
        fallback: &str,
        proxy: &ProxyConfig,
    ) -> Result<(Vec<u8>, bool), String> {
        let _track = UpstreamTrack::start();
        let tcp_proxy = active_tcp_proxy(proxy);
        let mode_lower = mode.to_ascii_lowercase();
        let encrypted = mode_lower == "doh" || mode_lower == "dot";
        let fb_owned = effective_fallback(&mode_lower, upstream, fallback);
        let fb_target = fb_owned.as_str();
        let upstream_timeout = self.upstream_timeout();
        // Opt-in strict encrypted DNS (review DNS #3): with DoH/DoT configured, never answer from
        // the plaintext UDP/53 hedge/fallback; a failed encrypted lookup returns SERVFAIL instead.
        // Default off (fail-open). The resolver's own hostname may still be bootstrapped over UDP.
        let strict = encrypted && self.snapshot().await.strict_encrypted_dns;

        let res = self
            .forward_upstream_inner(
                query,
                &mode_lower,
                upstream,
                fb_target,
                tcp_proxy,
                upstream_timeout,
                strict,
            )
            .await;
        let res = res.map(|(r, via_fb)| (r, via_fb && encrypted));

        // Fail-open last resort: a user fallback on the same private/LAN server as the primary is
        // kept (their own filtering/logging, review #3), but if that server is down entirely we
        // still resolve through a public resolver rather than kill the device's DNS.
        if tcp_proxy.is_none() && !strict {
            if let Some(last) = last_resort_fallback(&mode_lower, upstream, fallback) {
                let unusable = match &res {
                    Err(_) => true,
                    Ok((r, _)) => is_soft_fail(r),
                };
                if unusable && last != fb_target {
                    if let Ok(r) = self.forward_plain(query, &last, FALLBACK_TIMEOUT).await {
                        if !is_soft_fail(&r) {
                            return Ok((r, encrypted));
                        }
                    }
                }
            }
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    async fn forward_upstream_inner(
        self: &Arc<Self>,
        query: &[u8],
        mode_lower: &str,
        upstream: &str,
        fb_target: &str,
        tcp_proxy: Option<&ProxyConfig>,
        upstream_timeout: Duration,
        strict: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        let fb_owned = fb_target.to_string();
        let pick = |p: Result<Vec<u8>, String>, f: Result<Vec<u8>, String>| {
            pick_upstream_answer(p, f, upstream, fb_target)
        };

        // 5G tail-latency hedged race: when DoH/DoT is direct (no TCP proxy) and stalls,
        // race fallback_dns UDP/53 in parallel and return whichever succeeds first.
        if tcp_proxy.is_none()
            && !strict
            && (mode_lower == "doh" || mode_lower == "dot")
            && fb_target != upstream.trim()
        {
            let is_doh = mode_lower == "doh";
            // With a warm pooled connection the encrypted path answers in ~1 RTT, so only hedge
            // once the pooled attempt would have given up (dead socket). Cold: hedge at 250 ms.
            let warm = upstream_pool_key(is_doh, upstream, None)
                .is_some_and(|k| self.tls_pool.has_idle(&k));
            let hedge_delay = if warm {
                self.pooled_attempt_timeout()
            } else {
                HEDGED_RACE_DELAY
            };

            // Run the encrypted attempt as its own task so that, if the hedge wins, the TCP/TLS
            // connection still completes and lands in the pool (otherwise it never warms on
            // links where a handshake takes longer than the hedge delay). The task is bounded
            // by the upstream deadline and by MAX_DETACHED_PRIMARIES; past the cap it runs inline.
            let primary_fut: std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + '_>,
            > = match DetachedSlot::try_acquire(&self.detached_primaries) {
                Some(slot) => {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    let me = Arc::clone(self);
                    let q = query.to_vec();
                    let up = upstream.to_string();
                    let fb = fb_owned.clone();
                    let direct = upstream_direct();
                    tokio::spawn(with_upstream_route(direct, async move {
                        let _slot = slot;
                        let r = if is_doh {
                            me.forward_doh(&q, &up, &fb, None).await
                        } else {
                            me.forward_dot(&q, &up, &fb, None).await
                        };
                        let _ = tx.send(r); // receiver gone = hedge won; conn is pooled anyway
                    }));
                    Box::pin(async move {
                        rx.await
                            .unwrap_or_else(|_| Err("primary task dropped".to_string()))
                    })
                }
                None => Box::pin(async move {
                    if is_doh {
                        self.forward_doh(query, upstream, fb_target, None).await
                    } else {
                        self.forward_dot(query, upstream, fb_target, None).await
                    }
                }),
            };
            tokio::pin!(primary_fut);

            tokio::select! {
                res = &mut primary_fut => {
                    return match res {
                        Ok(resp) if !is_soft_fail(&resp) => Ok((resp, false)),
                        other => {
                            let fb = self.forward_plain(query, fb_target, FALLBACK_TIMEOUT).await;
                            pick(other, fb)
                        }
                    };
                }
                _ = tokio::time::sleep(hedge_delay) => {
                    let hedge_fut = self.forward_plain(query, fb_target, FALLBACK_TIMEOUT);
                    tokio::pin!(hedge_fut);
                    tokio::select! {
                        res = &mut primary_fut => {
                            return match res {
                                Ok(resp) if !is_soft_fail(&resp) => Ok((resp, false)),
                                other => {
                                    let fb = hedge_fut.await;
                                    pick(other, fb)
                                }
                            };
                        }
                        h_res = &mut hedge_fut => {
                            return match h_res {
                                Ok(resp) if !is_soft_fail(&resp) => Ok((resp, true)),
                                // Hedge errored or said SERVFAIL/REFUSED: keep waiting for the
                                // encrypted answer (bounded by its own deadline).
                                other => {
                                    let p = primary_fut.await;
                                    pick(p, other)
                                }
                            };
                        }
                    }
                }
            }
        }

        let primary_res = match mode_lower {
            "doh" => {
                self.forward_doh(query, upstream, fb_target, tcp_proxy)
                    .await
            }
            "dot" => {
                self.forward_dot(query, upstream, fb_target, tcp_proxy)
                    .await
            }
            _ => self.forward_plain(query, upstream, upstream_timeout).await,
        };

        match primary_res {
            Ok(resp) if !is_soft_fail(&resp) => Ok((resp, false)),
            other => {
                // When DNS is routed through SOCKS5/HTTP proxy, NEVER fall back to
                // unproxied plaintext UDP/53 (would leak DNS queries outside the proxy).
                if tcp_proxy.is_some() || strict || fb_target == upstream.trim() {
                    return other.map(|r| (r, false));
                }
                let fb = self.forward_plain(query, fb_target, FALLBACK_TIMEOUT).await;
                pick(other, fb)
            }
        }
    }

    /// Plain DNS over UDP with retransmits on the same socket (after 400 ms, 800 ms, then every
    /// 1200 ms, all within `timeout`), reply-ID verification, 1 retry on transient network-change
    /// errors (ENETUNREACH/ECONNABORTED) and automatic TCP fallback on TC (truncated) bit.
    /// Look up a test name through `upstream` only (no plain-DNS fallback). Returns the time
    /// it took in milliseconds. Used before the WebUI saves a new DNS server.
    pub async fn test_upstream(
        self: &Arc<Self>,
        mode: &str,
        upstream: &str,
    ) -> Result<u64, String> {
        let mode_lower = mode.to_ascii_lowercase();
        let fallback = self.config.read().await.fallback_dns.clone();
        let query = build_simple_a_query("example.com");
        let started = Instant::now();
        let (resp, _) = self
            .forward_upstream_inner(
                &query,
                &mode_lower,
                upstream.trim(),
                &fallback,
                None,
                Duration::from_secs(5),
                true,
            )
            .await?;
        if resp.len() < DNS_HEADER_LEN || is_soft_fail(&resp) {
            return Err("the server gave no usable answer".to_string());
        }
        Ok(started.elapsed().as_millis() as u64)
    }

    /// Ask the DNS servers of the network in use (Wi-Fi first). None when there is none or
    /// none answered usefully, so the normal upstream answers instead.
    /// Fail-open last resort: when the chosen upstream and the public fallback both failed
    /// (error, timeout, SERVFAIL/REFUSED; never NXDOMAIN), ask the network's own DNS servers.
    /// Networks that only allow their own resolver (captive portals before sign-in, many
    /// hotel, school and corporate Wi-Fis) then keep working instead of losing DNS for the
    /// whole phone. Skipped with a proxy, in strict encrypted mode, and when the network's
    /// DNS was already asked first for this name. Answers are cached for at most 60 s.
    async fn network_dns_last_resort(
        &self,
        deadline: tokio::time::Instant,
        query: &[u8],
        res: Result<(Vec<u8>, bool), String>,
        mode: &str,
        proxy: &ProxyConfig,
        already_tried: bool,
    ) -> Result<(Vec<u8>, bool), String> {
        if !wants_network_last_resort(&res, already_tried, active_tcp_proxy(proxy).is_some()) {
            return res;
        }
        let m = mode.to_ascii_lowercase();
        if (m == "doh" || m == "dot") && self.config.read().await.strict_encrypted_dns {
            return res;
        }
        // Gets what is left of the lookup budget, at most the usual network DNS budget.
        let until = (tokio::time::Instant::now() + NETWORK_DNS_TOTAL_TIMEOUT).min(deadline);
        match tokio::time::timeout_at(until, self.forward_network_dns(query)).await {
            Ok(Some(mut r)) => {
                cap_response_ttls(&mut r, PLAIN_FALLBACK_MAX_TTL);
                Ok((r, true))
            }
            _ => res,
        }
    }

    async fn forward_network_dns(&self, query: &[u8]) -> Option<Vec<u8>> {
        #[cfg(test)]
        if let Some(list) = self.test_network_dns.lock().ok().and_then(|g| g.clone()) {
            return self.ask_network_dns(query, &list).await;
        }
        // Tests never touch the process-wide network DNS cache (shared with dnsadv tests).
        if cfg!(test) {
            return None;
        }
        let servers = crate::dnsadv::network_dns_servers(network_generation()).await;
        self.ask_network_dns(query, &servers).await
    }

    async fn ask_network_dns(&self, query: &[u8], servers: &[String]) -> Option<Vec<u8>> {
        let budget = FALLBACK_TIMEOUT.min(Duration::from_millis(1500));
        for s in servers.iter().take(2) {
            if let Ok(r) = self.forward_plain(query, s, budget).await {
                if !is_soft_fail(&r) {
                    return Some(r);
                }
            }
        }
        None
    }

    async fn forward_plain(
        &self,
        query: &[u8],
        target: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        let addr = parse_socket_addr(target, 53)?;
        let bind_addr: SocketAddr = match addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let query_id = query.get(..2).ok_or("query too short")?;
        let deadline = tokio::time::Instant::now() + timeout;

        let mut last_err = String::new();
        let mut udp_res: Option<Vec<u8>> = None;
        for attempt in 0..2 {
            let attempt_res = tokio::time::timeout_at(deadline, async {
                let sock = bind_upstream_udp(bind_addr)?;
                sock.connect(addr).await?;
                // Reserved, not zero-filled: the datagram is written into the spare capacity.
                let mut buf: Vec<u8> = Vec::with_capacity(UPSTREAM_UDP_RECV_BUF);
                let mut rto = PLAIN_RETRANSMIT_INITIAL;
                loop {
                    sock.send(query).await?;
                    let resend_at = tokio::time::Instant::now() + rto;
                    // Wait for a reply to *this* query; ignore stray/mismatched datagrams.
                    loop {
                        buf.clear();
                        let Ok(r) =
                            tokio::time::timeout_at(resend_at, sock.recv_buf(&mut buf)).await
                        else {
                            break;
                        };
                        let n = r?;
                        // ID + QR + same question (review #3): a stray or spoofed datagram
                        // for another question is ignored, not accepted as the answer.
                        if n >= DNS_HEADER_LEN
                            && buf.get(..2) == Some(query_id)
                            && response_matches_query(&buf[..n], query)
                        {
                            return Ok::<Vec<u8>, std::io::Error>(buf[..n].to_vec());
                        }
                    }
                    rto = (rto * 2).min(PLAIN_RETRANSMIT_MAX);
                }
            })
            .await;

            match attempt_res {
                Ok(Ok(buf)) => {
                    udp_res = Some(buf);
                    break;
                }
                Ok(Err(io_err)) => {
                    let retryable = is_transient_net_io_err(&io_err);
                    last_err = format!("plain UDP ({}): {}", addr, io_err);
                    if attempt == 0 && retryable {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    return Err(last_err);
                }
                Err(_) => return Err(format!("plain UDP timeout ({})", addr)),
            }
        }

        let udp_res = udp_res.ok_or(last_err)?;

        if udp_res.len() >= DNS_HEADER_LEN {
            let flags = u16::from_be_bytes([udp_res[2], udp_res[3]]);
            if (flags & FLAG_TC) != 0 {
                return self.forward_plain_tcp(query, addr, timeout).await;
            }
        }

        Ok(udp_res)
    }

    async fn forward_plain_tcp(
        &self,
        query: &[u8],
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        tokio::time::timeout(timeout, async {
            let mut stream = connect_upstream_tcp(addr)
                .await
                .map_err(|e| format!("tcp connect {}: {}", addr, e))?;
            let _ = stream.set_nodelay(true);
            write_tcp_dns_frame(&mut stream, query)
                .await
                .map_err(|e| format!("tcp write: {}", e))?;
            let resp = read_tcp_dns_frame(&mut stream)
                .await
                .map_err(|e| format!("tcp read: {}", e))?;
            if !response_matches_query(&resp, query) {
                return Err(format!("plain TCP ({}): reply does not match query", addr));
            }
            Ok(resp)
        })
        .await
        .map_err(|_| format!("plain TCP timeout ({})", addr))?
    }

    /// Persistent DoT (DNS-over-TLS, RFC 7858) over port 853 with connection reuse.
    async fn forward_dot(
        &self,
        query: &[u8],
        upstream: &str,
        fallback: &str,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Vec<u8>, String> {
        let (host, port) = parse_dot_target(upstream)?;
        let pool_key = tls_pool_key("dot", &host, port, proxy);
        self.pooled_tls_exchange(
            TlsProto::Dot,
            query,
            query,
            &pool_key,
            &host,
            port,
            fallback,
            proxy,
        )
        .await
        .map_err(|e| e.unwrap_or_else(|| format!("DoT timeout ({}:{})", host, port)))
    }

    /// Persistent DoH (DNS-over-HTTPS, RFC 8484 POST `application/dns-message`)
    /// with HTTP/1.1 keep-alive connection pooling and automatic reconnect on stale sockets.
    async fn forward_doh(
        &self,
        query: &[u8],
        upstream: &str,
        fallback: &str,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Vec<u8>, String> {
        let (host, port, path) = parse_doh_url(upstream)?;
        let pool_key = tls_pool_key("doh", &host, port, proxy);

        let host_header = if port == 443 {
            host.clone()
        } else {
            format!("{}:{}", host, port)
        };

        let mut req = Vec::with_capacity(160 + path.len() + host_header.len() + query.len());
        let _ = write!(
            req,
            "POST {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Content-Type: application/dns-message\r\n\
             Accept: application/dns-message\r\n\
             Content-Length: {}\r\n\
             Connection: keep-alive\r\n\r\n",
            path,
            host_header,
            query.len()
        );
        req.extend_from_slice(query);

        self.pooled_tls_exchange(
            TlsProto::Doh,
            &req,
            query,
            &pool_key,
            &host,
            port,
            fallback,
            proxy,
        )
        .await
        .map_err(|e| e.unwrap_or_else(|| format!("DoH timeout ({})", upstream)))
    }

    /// One request/response on a TLS stream. Returns (dns bytes, connection reusable).
    /// An answer to another question (a stream out of step) is an error, so the connection
    /// is dropped instead of serving and caching a wrong answer.
    async fn tls_exchange(
        proto: TlsProto,
        tls: &mut TlsStream<TcpStream>,
        payload: &[u8],
        query: &[u8],
    ) -> Result<(Vec<u8>, bool), String> {
        match proto {
            TlsProto::Dot => {
                write_tcp_dns_frame(tls, payload)
                    .await
                    .map_err(|e| format!("dot write: {}", e))?;
                let resp = read_tcp_dns_frame(tls)
                    .await
                    .map_err(|e| format!("dot read: {}", e))?;
                if !response_matches_query(&resp, query) {
                    return Err("dot answer does not match the query".to_string());
                }
                Ok((resp, true))
            }
            TlsProto::Doh => {
                let (resp, keep) = send_and_read_doh_exchange(tls, payload).await?;
                if !response_matches_question(&resp, query) {
                    return Err("doh answer does not match the query".to_string());
                }
                Ok((resp, keep))
            }
        }
    }

    /// Shared DoT/DoH connection logic, all under ONE deadline (`tuning.dns_timeout_ms`):
    /// 1. reuse a pooled connection with a short per-attempt budget (dead sockets cost ~700 ms,
    ///    not the whole timeout; peer-closed ones are dropped at checkout without sending);
    /// 2. otherwise open a new connection, at most `POOL_MAX_NEW_CONNS_PER_HOST` at a time per
    ///    upstream; queries over the cap wait for a pooled connection or a free slot.
    ///
    /// `Err(None)` means the deadline expired (caller formats its own timeout message).
    #[allow(clippy::too_many_arguments)]
    async fn pooled_tls_exchange(
        &self,
        proto: TlsProto,
        payload: &[u8],
        query: &[u8],
        pool_key: &str,
        host: &str,
        port: u16,
        fallback: &str,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Vec<u8>, Option<String>> {
        let pooled_budget = self.pooled_attempt_timeout();
        let gate = self.tls_pool.new_conn_slots(pool_key);
        let work = async {
            // One place in the slot queue for the whole wait (FIFO among waiting queries).
            let acquire = Arc::clone(&gate.slots).acquire_owned();
            tokio::pin!(acquire);
            loop {
                // Registered before the pool is checked, so a connection returned right after
                // the check still wakes this query.
                let returned = gate.returned.notified();
                tokio::pin!(returned);
                returned.as_mut().enable();
                // 1. Pooled keep-alive connection (~1 RTT).
                if let Some(mut tls) = self.tls_pool.checkout(pool_key) {
                    match tokio::time::timeout(
                        pooled_budget,
                        Self::tls_exchange(proto, &mut tls, payload, query),
                    )
                    .await
                    {
                        Ok(Ok((resp, keep_alive))) => {
                            if keep_alive {
                                self.tls_pool.checkin(pool_key.to_string(), tls);
                            }
                            return Ok(resp);
                        }
                        _ => {
                            // Stale pooled connection (BrokenPipe/Reset/Timeout/ENETUNREACH):
                            // drop it and the remaining idle sockets for this host, then retry.
                            self.tls_pool.clear_key(pool_key);
                            continue;
                        }
                    }
                }

                // 2. New connection, capped per upstream; or a connection returned meanwhile.
                tokio::select! {
                    permit = &mut acquire => {
                        let _permit = permit.map_err(|_| "connection slot closed".to_string())?;
                        if self.tls_pool.has_idle(pool_key) {
                            // A connection was checked in while we waited.
                            acquire.set(Arc::clone(&gate.slots).acquire_owned());
                            continue;
                        }
                        let mut tls = self.connect_tls(host, port, fallback, proxy).await?;
                        let (resp, keep_alive) =
                            Self::tls_exchange(proto, &mut tls, payload, query).await?;
                        if keep_alive {
                            self.tls_pool.checkin(pool_key.to_string(), tls);
                        }
                        return Ok::<Vec<u8>, String>(resp);
                    }
                    _ = &mut returned => {}
                    _ = tokio::time::sleep(POOL_WAIT_POLL) => {}
                }
            }
        };
        match tokio::time::timeout(self.upstream_timeout(), work).await {
            Ok(r) => r.map_err(Some),
            Err(_) => Err(None),
        }
    }

    /// Resolve a DoH/DoT hostname instantly via hardcoded well-known IPs, cached bootstrap,
    /// or direct UDP/53 query to `fallback_dns` (avoiding any local DNS loops).
    async fn resolve_bootstrap(&self, host: &str, fallback: &str) -> Result<IpAddr, String> {
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(ip);
        }

        let key = trimmed.to_ascii_lowercase();
        if let Some(ip) = hardcoded_bootstrap_ip(&key) {
            return Ok(ip);
        }

        let now = boot_now();
        if let Ok(guard) = self.bootstrap_cache.lock() {
            if let Some(entry) = guard.get(&key) {
                if now < entry.expires_at {
                    return Ok(entry.ip);
                }
            }
        }

        let query = build_simple_a_query(&key);
        let budget = FALLBACK_TIMEOUT.min(Duration::from_millis(1200));
        // User-chosen bootstrap servers first, in order.
        let custom = self.config.read().await.bootstrap_dns.clone();
        for r in crate::config::parse_dns_server_list(&custom).unwrap_or_default() {
            if let Ok(resp) = self.forward_plain(&query, &r, budget).await {
                if let Some(ip) = extract_first_a_record(&resp) {
                    if let Ok(mut guard) = self.bootstrap_cache.lock() {
                        guard.insert(
                            key,
                            BootstrapEntry {
                                ip,
                                expires_at: boot_now() + BOOTSTRAP_TTL,
                            },
                        );
                    }
                    return Ok(ip);
                }
            }
        }
        let resolver = if fallback.trim().is_empty() {
            "8.8.8.8:53"
        } else {
            fallback.trim()
        };
        if let Ok(resp) = self.forward_plain(&query, resolver, budget).await {
            if let Some(ip) = extract_first_a_record(&resp) {
                if let Ok(mut guard) = self.bootstrap_cache.lock() {
                    guard.insert(
                        key,
                        BootstrapEntry {
                            ip,
                            expires_at: boot_now() + BOOTSTRAP_TTL,
                        },
                    );
                }
                return Ok(ip);
            }
        }

        // Fallback failed (e.g. 8.8.8.8/1.1.1.1 unreachable on this network): race multi-region
        // direct UDP/53 bootstrap resolvers (bypassing netd so we never loop into 127.0.0.1:15353).
        const DIRECT_BOOTSTRAP_RESOLVERS: &[&str] = &[
            "223.5.5.5:53",
            "119.29.29.29:53",
            "1.1.1.1:53",
            "8.8.8.8:53",
            "9.9.9.9:53",
        ];
        let mut set = tokio::task::JoinSet::new();
        for &r in DIRECT_BOOTSTRAP_RESOLVERS {
            if r == resolver {
                continue;
            }
            let q = query.clone();
            set.spawn(async move {
                let addr: SocketAddr = r.parse().ok()?;
                let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
                // Connected: the kernel drops datagrams from any other source.
                sock.connect(addr).await.ok()?;
                let res = tokio::time::timeout(budget, async {
                    sock.send(&q).await.ok()?;
                    let mut buf = [0u8; 512];
                    let n = sock.recv(&mut buf).await.ok()?;
                    if n < DNS_HEADER_LEN || !response_matches_query(&buf[..n], &q) {
                        return None;
                    }
                    extract_first_a_record(&buf[..n])
                })
                .await;
                res.ok().flatten()
            });
        }
        while let Some(res) = set.join_next().await {
            if let Ok(Some(ip)) = res {
                set.abort_all();
                if let Ok(mut guard) = self.bootstrap_cache.lock() {
                    guard.insert(
                        key,
                        BootstrapEntry {
                            ip,
                            expires_at: boot_now() + BOOTSTRAP_TTL,
                        },
                    );
                }
                return Ok(ip);
            }
        }

        Err(format!(
            "bootstrap resolve {}: all direct UDP/53 resolvers failed",
            trimmed
        ))
    }
}

fn is_transient_net_io_err(err: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::ConnectionAborted
            | ErrorKind::ConnectionReset
            | ErrorKind::BrokenPipe
            | ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkDown
            | ErrorKind::AddrNotAvailable
    ) {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(libc::ENETUNREACH)
            | Some(libc::ECONNABORTED)
            | Some(libc::ENETDOWN)
            | Some(libc::EHOSTUNREACH)
            | Some(libc::EADDRNOTAVAIL)
    )
}

/// Returns `Some(proxy)` when DNS TCP traffic (DoH/DoT) should be chained through SOCKS5/HTTP.
#[derive(Clone, Copy)]
enum TlsProto {
    Dot,
    Doh,
}

/// Pool key of a direct DoH/DoT upstream (used to ask whether the pool is warm).
fn upstream_pool_key(is_doh: bool, upstream: &str, proxy: Option<&ProxyConfig>) -> Option<String> {
    if is_doh {
        let (h, p, _) = parse_doh_url(upstream).ok()?;
        Some(tls_pool_key("doh", &h, p, proxy))
    } else {
        let (h, p) = parse_dot_target(upstream).ok()?;
        Some(tls_pool_key("dot", &h, p, proxy))
    }
}

/// Operator of a well-known public resolver IP (to keep fallback on a different provider).
fn public_resolver_provider(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => match v4.octets() {
            [8, 8, 8, 8] | [8, 8, 4, 4] => Some("google"),
            [1, 1, 1, 1] | [1, 0, 0, 1] => Some("cloudflare"),
            [9, 9, 9, 9] | [149, 112, 112, 112] => Some("quad9"),
            _ => None,
        },
        IpAddr::V6(_) => None,
    }
}

/// Plain-UDP fallback actually used. A fallback that is the same server (or the same public
/// operator) as the primary adds no resilience: if that operator is unreachable both fail and
/// every lookup costs the full timeout. Replace it with 1.1.1.1:53 (8.8.8.8:53 when the primary
/// is Cloudflare). An empty fallback gets the same default.
fn effective_fallback(mode_lower: &str, upstream: &str, fallback: &str) -> String {
    let fb = fallback.trim();
    let primary: Option<(IpAddr, Option<u16>)> = match mode_lower {
        "doh" => parse_doh_url(upstream)
            .ok()
            .and_then(|(h, _, _)| {
                let h = h
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase();
                h.parse::<IpAddr>()
                    .ok()
                    .or_else(|| hardcoded_bootstrap_ip(&h))
            })
            .map(|ip| (ip, None)),
        "dot" => parse_dot_target(upstream)
            .ok()
            .and_then(|(h, _)| {
                let h = h
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase();
                h.parse::<IpAddr>()
                    .ok()
                    .or_else(|| hardcoded_bootstrap_ip(&h))
            })
            .map(|ip| (ip, None)),
        // Plain mode: same IP on another port (e.g. a local resolver) is a different server.
        _ => parse_socket_addr(upstream, 53)
            .ok()
            .map(|a| (a.ip(), Some(a.port()))),
    };
    let alternative = match primary.and_then(|(ip, _)| public_resolver_provider(ip)) {
        Some("cloudflare") => "8.8.8.8:53",
        _ => "1.1.1.1:53",
    };
    if fb.is_empty() {
        return alternative.to_string();
    }
    let (Some((p_ip, p_port)), Ok(fb_addr)) = (primary, parse_socket_addr(fb, 53)) else {
        return fb.to_string();
    };
    let same_server = p_ip == fb_addr.ip()
        && match p_port {
            None => true,
            Some(p) => p == fb_addr.port(),
        };
    // A user's own resolver on a LAN/private IP (e.g. DoT `tls://192.168.1.2` with fallback
    // `192.168.1.2:53`) is kept so their filtering/logging is not bypassed by Cloudflare
    // (review #3). `last_resort_fallback` keeps DNS working if that server is down entirely.
    if same_server && is_lan_resolver_ip(fb_addr.ip()) {
        return fb.to_string();
    }
    let same_operator = public_resolver_provider(p_ip).is_some()
        && public_resolver_provider(p_ip) == public_resolver_provider(fb_addr.ip());
    if same_server || same_operator {
        alternative.to_string()
    } else {
        fb.to_string()
    }
}

/// Private / loopback / CGNAT / link-local resolver address (a user's own server).
fn is_lan_resolver_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            is_private_or_non_global_v4(v4) || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => is_private_or_non_global_v6(v6),
    }
}

/// Public resolver tried only when the primary and a kept same-server LAN fallback both failed
/// (see `effective_fallback`). `None` when the normal fallback already is a different server.
fn last_resort_fallback(mode_lower: &str, upstream: &str, fallback: &str) -> Option<String> {
    let fb = fallback.trim();
    let fb_addr = parse_socket_addr(fb, 53).ok()?;
    if !is_lan_resolver_ip(fb_addr.ip()) {
        return None;
    }
    let effective = effective_fallback(mode_lower, upstream, fallback);
    if effective != fb {
        return None; // fallback was already replaced by a public one
    }
    // Same-server check without the LAN exemption: only then is a last resort needed.
    let primary_ip: Option<IpAddr> = match mode_lower {
        "doh" => parse_doh_url(upstream).ok().and_then(|(h, _, _)| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok()
        }),
        "dot" => parse_dot_target(upstream).ok().and_then(|(h, _)| {
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .ok()
        }),
        _ => parse_socket_addr(upstream, 53)
            .ok()
            .and_then(|a| (a.port() == fb_addr.port()).then_some(a.ip())),
    };
    (primary_ip == Some(fb_addr.ip())).then(|| "1.1.1.1:53".to_string())
}

/// Choose between the primary's and the fallback's result: a usable answer from the primary,
/// else a usable fallback answer, else the primary's error answer, else the fallback's, else
/// both errors. "Usable" = not SERVFAIL/NOTIMP/REFUSED. The bool is "answer came from fallback".
fn pick_upstream_answer(
    primary: Result<Vec<u8>, String>,
    fallback: Result<Vec<u8>, String>,
    upstream: &str,
    fb_target: &str,
) -> Result<(Vec<u8>, bool), String> {
    match (primary, fallback) {
        (Ok(p), _) if !is_soft_fail(&p) => Ok((p, false)),
        (_, Ok(f)) if !is_soft_fail(&f) => Ok((f, true)),
        (Ok(p), _) => Ok((p, false)),
        (Err(_), Ok(f)) => Ok((f, true)),
        (Err(pe), Err(fe)) => Err(format!(
            "primary ({}) failed: {}; fallback ({}) failed: {}",
            upstream, pe, fb_target, fe
        )),
    }
}

/// Raise the soft RLIMIT_NOFILE to the hard limit at DNS start (review #4): the HTTPS module
/// did this only when it started, leaving DNS-only setups at the 1024 default.
fn raise_nofile_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: plain libc calls with a valid, initialised struct.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            let want = libc::rlimit {
                rlim_cur: lim.rlim_max,
                rlim_max: lim.rlim_max,
            };
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &want);
        }
    }
}

fn active_tcp_proxy(proxy: &ProxyConfig) -> Option<&ProxyConfig> {
    if !proxy.enabled || !proxy.route_dns {
        return None;
    }
    let proto = proxy.protocol.to_ascii_lowercase();
    if proto == "socks5" || proto == "http" {
        Some(proxy)
    } else {
        None
    }
}

/// Separate direct and proxied TLS pool keys so toggling or switching proxies never reuses a stale direct/proxied socket.
fn tls_pool_key(proto: &str, host: &str, port: u16, proxy: Option<&ProxyConfig>) -> String {
    match proxy {
        Some(p) => format!(
            "{}:{}:{}:via:{}:{}:{}",
            proto,
            host,
            port,
            p.protocol.to_ascii_lowercase(),
            p.host.trim(),
            p.port
        ),
        None if upstream_direct() => format!("{}:{}:{}:direct", proto, host, port),
        None => format!("{}:{}:{}", proto, host, port),
    }
}

/// Send one pre-built DoH HTTP/1.1 POST request over `stream` and read the exact HTTP/1.1 response
/// without waiting for EOF on keep-alive connections.
/// Returns `(dns_wire_bytes, can_reuse_keepalive)`.
async fn send_and_read_doh_exchange<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    req: &[u8],
) -> Result<(Vec<u8>, bool), String> {
    stream
        .write_all(req)
        .await
        .map_err(|e| format!("doh write: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("doh flush: {}", e))?;

    read_doh_http_keepalive(stream).await
}

/// Read an HTTP/1.1 response on a potentially keep-alive stream, stopping immediately
/// once `Content-Length` bytes or the chunked terminator (`0\r\n\r\n`) is received.
async fn read_doh_http_keepalive<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<(Vec<u8>, bool), String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];

    // 1. Read until end of HTTP headers (\r\n\r\n)
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16384 {
            return Err("DoH HTTP headers too large".to_string());
        }
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|e| format!("doh header read: {}", e))?;
        if n == 0 {
            return Err("DoH connection closed before headers".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut conn_close = false;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("connection")
                && v.to_ascii_lowercase().contains("close")
            {
                conn_close = true;
            }
        }
    }

    let body_start = header_end + 4;

    if status != 200 {
        return Err(format!("DoH HTTP status {}", status));
    }

    // 2. Read exact body based on Content-Length, chunked framing, or EOF
    if let Some(clen) = content_length {
        if clen > MAX_TCP_PACKET {
            return Err("DoH Content-Length exceeds max DNS size".to_string());
        }
        let total_needed = body_start + clen;
        while buf.len() < total_needed {
            let remaining = total_needed - buf.len();
            let to_read = remaining.min(tmp.len());
            let n = reader
                .read(&mut tmp[..to_read])
                .await
                .map_err(|e| format!("doh body read: {}", e))?;
            if n == 0 {
                return Err("DoH connection closed mid-body".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let dns_bytes = buf[body_start..total_needed].to_vec();
        if dns_bytes.len() < DNS_HEADER_LEN {
            return Err("DoH body shorter than DNS header".to_string());
        }
        // Only reuse keep-alive when no unconsumed trailing bytes sit in `buf` (prevents stream desync).
        let can_reuse = !conn_close && buf.len() == total_needed;
        return Ok((dns_bytes, can_reuse));
    }

    if is_chunked {
        loop {
            if let Some((decoded, exact_end)) =
                try_decode_http_chunked_complete_exact(&buf[body_start..])
            {
                if decoded.len() < DNS_HEADER_LEN {
                    return Err("DoH chunked body shorter than DNS header".to_string());
                }
                return Ok((decoded, !conn_close && exact_end));
            }
            if buf.len() > MAX_TCP_PACKET + 4096 {
                return Err("DoH chunked response too large".to_string());
            }
            let n = reader
                .read(&mut tmp)
                .await
                .map_err(|e| format!("doh chunked read: {}", e))?;
            if n == 0 {
                return Err("DoH connection closed before chunk terminator".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    // Fallback: no Content-Length and not chunked -> read until EOF, cannot reuse socket.
    loop {
        if buf.len() > MAX_TCP_PACKET + 4096 {
            return Err("DoH response too large".to_string());
        }
        let n = reader
            .read(&mut tmp)
            .await
            .map_err(|e| format!("doh eof read: {}", e))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let dns_bytes = buf[body_start..].to_vec();
    if dns_bytes.len() < DNS_HEADER_LEN {
        return Err("DoH body shorter than DNS header".to_string());
    }
    Ok((dns_bytes, false))
}

/// Decode HTTP/1.1 chunked body ONLY if the final `0\r\n...\r\n` terminator is present.
#[cfg(test)]
fn try_decode_http_chunked_complete(data: &[u8]) -> Option<Vec<u8>> {
    try_decode_http_chunked_complete_exact(data).map(|(out, _)| out)
}

/// Like `try_decode_http_chunked_complete`, also returning whether `data` ended cleanly
/// right at the final `0\r\n\r\n` terminator with no trailing unparsed bytes.
fn try_decode_http_chunked_complete_exact(data: &[u8]) -> Option<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        let rel_end = data[i..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&data[i..i + rel_end]).ok()?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || size_hex.len() > 8 {
            return None; // > 4 GiB chunk or garbage: never a DNS message (review DNS #8)
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        if chunk_len > MAX_TCP_PACKET {
            return None;
        }
        i += rel_end + 2;
        if chunk_len == 0 {
            // Wait for final CRLF after 0-length chunk
            if data.get(i..i + 2) == Some(b"\r\n") {
                return Some((out, data.len() == i + 2));
            }
            return None;
        }
        let end = i.checked_add(chunk_len)?;
        if end.checked_add(2)? > data.len() {
            return None;
        }
        if &data[end..end + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&data[i..end]);
        if out.len() > MAX_TCP_PACKET {
            return None;
        }
        i = end + 2;
    }
}

/// Enforce UDP payload size limits cleanly: if response exceeds client's UDP limit,
/// return a valid RFC 1035 TC=1 header+question response instead of slicing mid-RR.
fn enforce_udp_limit(resp: Vec<u8>, query: &[u8], parsed: &DnsQuestion, is_tcp: bool) -> Vec<u8> {
    if is_tcp {
        return resp;
    }
    let limit = parsed
        .edns_udp_size
        .map(|s| s as usize)
        .unwrap_or(STANDARD_UDP_LIMIT);
    if resp.len() > limit {
        return build_truncated_response(query, parsed);
    }
    resp
}

async fn write_tcp_dns_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    msg: &[u8],
) -> std::io::Result<()> {
    let len = (msg.len().min(MAX_TCP_PACKET)) as u16;
    let mut frame = Vec::with_capacity(2 + len as usize);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(&msg[..len as usize]);
    writer.write_all(&frame).await?;
    writer.flush().await
}

async fn read_tcp_dns_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "empty TCP DNS frame",
        ));
    }
    // Grow as bytes arrive instead of allocating 64 KiB up front (review DNS #4).
    let mut buf = Vec::with_capacity(len.min(2048));
    AsyncReadExt::take(&mut *reader, len as u64)
        .read_to_end(&mut buf)
        .await?;
    if buf.len() != len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "short TCP DNS frame",
        ));
    }
    Ok(buf)
}

fn parse_socket_addr(target: &str, default_port: u16) -> Result<SocketAddr, String> {
    let t = target.trim();
    if let Ok(sa) = t.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = t
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
    {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(format!("invalid DNS socket address: {}", target))
}

fn strip_invisible_ws(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            !c.is_whitespace()
                && !matches!(
                    c,
                    '\u{00a0}' | '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{feff}'
                )
        })
        .collect()
}

fn parse_doh_url(url: &str) -> Result<(String, u16, String), String> {
    let cleaned = strip_invisible_ws(url);
    let rest = cleaned
        .strip_prefix("https://")
        .ok_or_else(|| format!("DoH URL must start with https://: {}", url))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/dns-query".to_string()),
    };
    let (host, port) = split_host_port(authority, 443);
    if host.is_empty() {
        return Err(format!("empty DoH host in URL: {}", url));
    }
    Ok((host, port, path))
}

fn parse_dot_target(target: &str) -> Result<(String, u16), String> {
    let cleaned = strip_invisible_ws(target);
    let without_scheme = cleaned.strip_prefix("tls://").unwrap_or(&cleaned);
    let authority = without_scheme.split('/').next().unwrap_or(without_scheme);
    let (host, port) = split_host_port(authority, 853);
    if host.is_empty() {
        return Err(format!("empty DoT host: {}", target));
    }
    Ok((host, port))
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            if let Some(p) = tail.strip_prefix(':') {
                if let Ok(port) = p.parse::<u16>() {
                    return (ip.to_string(), port);
                }
            }
            return (ip.to_string(), default_port);
        }
    }
    if let Some((h, p)) = authority.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h.to_string(), port);
            }
        }
    }
    (authority.to_string(), default_port)
}

/// An unpredictable 16-bit DNS query ID (SipHash with the process's random keys over a
/// counter and the clock).
pub(crate) fn random_query_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u64(SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        h.write_u128(d.as_nanos());
    }
    h.finish() as u16
}

fn build_simple_a_query(domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&random_query_id().to_be_bytes()); // ID
    pkt.extend_from_slice(&FLAG_RD.to_be_bytes()); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0u8; 6]); // AN/NS/AR = 0
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    pkt
}

fn extract_first_a_record(resp: &[u8]) -> Option<IpAddr> {
    if resp.len() < DNS_HEADER_LEN {
        return None;
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qdcount {
        pos = skip_dns_name(resp, pos)?;
        pos = pos.checked_add(4)?;
        if pos > resp.len() {
            return None;
        }
    }
    for _ in 0..ancount {
        pos = skip_dns_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            return None;
        }
        if rtype == QTYPE_A && rdlen == 4 {
            return Some(IpAddr::V4(Ipv4Addr::new(
                resp[pos],
                resp[pos + 1],
                resp[pos + 2],
                resp[pos + 3],
            )));
        }
        if rtype == QTYPE_AAAA && rdlen == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[pos..pos + 16]);
            return Some(IpAddr::V6(Ipv6Addr::from(octets)));
        }
        pos += rdlen;
    }
    None
}

// ============================================================================
// Server Loops (IPv4 UDP+TCP and IPv6 UDP+TCP)
// ============================================================================

/// Start the async DNS proxy on IPv4 (`127.0.0.1:<dns_port>`) and IPv6 (`[::1]:<dns6_port>`),
/// serving both UDP and TCP.
pub async fn run_dns_server(config: SharedConfig, filter: Arc<FilterEngine>, stats: Arc<Stats>) {
    let (dns_port, dns6_port, cache_size) = {
        let cfg = config.read().await;
        (cfg.dns_port, cfg.dns6_port, cfg.cache_size)
    };

    raise_nofile_limit();
    let ctx = DnsContext::new(config, filter, stats, cache_size);
    if let Ok(mut slot) = BOOTSTRAP_CTX.lock() {
        *slot = Some(Arc::downgrade(&ctx));
    }

    // Pre-warm persistent upstream TLS connections in the background so the first query is fast.
    {
        let ctx_warm = ctx.clone();
        tokio::spawn(async move {
            ctx_warm.prewarm_upstream().await;
        });
    }

    let ports = (dns_port, dns6_port);
    let mut set: tokio::task::JoinSet<DnsListener> = tokio::task::JoinSet::new();
    let mut missing: Vec<DnsListener> = Vec::new();
    for kind in DnsListener::ALL {
        match bind_dns_listener(kind, ports, &ctx).await {
            Ok(fut) => {
                set.spawn(async move {
                    fut.await;
                    kind
                });
            }
            Err(e) => {
                eprintln!("[dns] could not bind {}: {}", kind.label(), e);
                missing.push(kind);
            }
        }
    }

    if set.is_empty() {
        eprintln!("[dns] no listeners could be bound; exiting DNS server task");
        return;
    }

    // Supervision (stability #9): when any listener ends, return so the supervisor restarts
    // the whole server (dropping the JoinSet stops the others). A listener that failed to
    // bind (e.g. the port still held during a fast restart) is retried with backoff and the
    // redirect rules are re-synced once it is up.
    let mut retry_in = DNS_REBIND_FIRST;
    loop {
        let retry = !missing.is_empty();
        tokio::select! {
            ended = set.join_next() => {
                match ended {
                    Some(Ok(kind)) => eprintln!("[dns] {} listener ended; restarting DNS server", kind.label()),
                    Some(Err(e)) => eprintln!("[dns] a listener task failed ({}); restarting DNS server", e),
                    None => {}
                }
                return;
            }
            _ = tokio::time::sleep(retry_in), if retry => {
                let mut still = Vec::new();
                let mut bound_any = false;
                for kind in missing.drain(..) {
                    match bind_dns_listener(kind, ports, &ctx).await {
                        Ok(fut) => {
                            eprintln!("[dns] {} bound on retry", kind.label());
                            set.spawn(async move {
                                fut.await;
                                kind
                            });
                            bound_any = true;
                        }
                        Err(_) => still.push(kind),
                    }
                }
                missing = still;
                retry_in = next_rebind_delay(retry_in);
                if bound_any {
                    crate::request_iptables_sync();
                }
            }
        }
    }
}

/// First retry of a listener that could not bind, then doubling up to the maximum.
const DNS_REBIND_FIRST: Duration = Duration::from_secs(2);
const DNS_REBIND_MAX: Duration = Duration::from_secs(300);

fn next_rebind_delay(cur: Duration) -> Duration {
    cur.saturating_mul(2).min(DNS_REBIND_MAX)
}

/// The DNS server's listening sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsListener {
    V4Udp,
    V4Tcp,
    V6Udp,
    V6Tcp,
}

impl DnsListener {
    const ALL: [DnsListener; 4] = [Self::V4Udp, Self::V4Tcp, Self::V6Udp, Self::V6Tcp];

    fn label(self) -> &'static str {
        match self {
            Self::V4Udp => "IPv4 UDP",
            Self::V4Tcp => "IPv4 TCP",
            Self::V6Udp => "IPv6 UDP",
            Self::V6Tcp => "IPv6 TCP",
        }
    }
}

type ListenerFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Bind one listener; returns its serve loop.
async fn bind_dns_listener(
    kind: DnsListener,
    (dns_port, dns6_port): (u16, u16),
    ctx: &Arc<DnsContext>,
) -> std::io::Result<ListenerFuture> {
    let v4_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dns_port);
    let ctx_c = ctx.clone();
    match kind {
        DnsListener::V4Udp => {
            let sock = UdpSocket::bind(v4_addr).await?;
            eprintln!("[dns] listening UDP on {}", v4_addr);
            Ok(Box::pin(run_udp_loop(Arc::new(sock), ctx_c)))
        }
        DnsListener::V4Tcp => {
            let listener = TcpListener::bind(v4_addr).await?;
            eprintln!("[dns] listening TCP on {}", v4_addr);
            Ok(Box::pin(run_tcp_loop(listener, ctx_c)))
        }
        // IPv6 UDP (native TPROXY on Linux/Android with IPV6_TRANSPARENT + IPV6_RECVORIGDSTADDR)
        #[cfg(any(target_os = "linux", target_os = "android"))]
        DnsListener::V6Udp => {
            let (async_fd, actual_port, transparent) = bind_ipv6_tproxy_udp(dns6_port)?;
            eprintln!(
                "[dns] listening IPv6 UDP on [::]:{} (tproxy={})",
                actual_port, transparent
            );
            Ok(Box::pin(run_udp_tproxy_v6_loop(
                Arc::new(async_fd),
                actual_port,
                ctx_c,
            )))
        }
        // IPv6 TCP (best-effort IPV6_TRANSPARENT on Linux/Android so TPROXY TCP also works)
        #[cfg(any(target_os = "linux", target_os = "android"))]
        DnsListener::V6Tcp => {
            let (listener, transparent) = bind_ipv6_tproxy_tcp(dns6_port)?;
            eprintln!(
                "[dns] listening IPv6 TCP on [::]:{} (tproxy={})",
                dns6_port, transparent
            );
            Ok(Box::pin(run_tcp_loop(listener, ctx_c)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        DnsListener::V6Udp => {
            let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), dns6_port);
            let sock = UdpSocket::bind(v6_addr).await?;
            eprintln!("[dns] listening UDP on {}", v6_addr);
            Ok(Box::pin(run_udp_loop(Arc::new(sock), ctx_c)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        DnsListener::V6Tcp => {
            let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), dns6_port);
            let listener = TcpListener::bind(v6_addr).await?;
            eprintln!("[dns] listening TCP on {}", v6_addr);
            Ok(Box::pin(run_tcp_loop(listener, ctx_c)))
        }
    }
}

/// UID of the socket on local port `port_hex` (`:PPPP`), when exactly one owner has it.
fn parse_proc_net_udp_uid(contents: &str, port_hex: &str) -> Option<u32> {
    let mut found: Option<u32> = None;
    for line in contents.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(local_addr) = cols.nth(1) else {
            continue;
        };
        if !local_addr.ends_with(port_hex) {
            continue;
        }
        // Columns: 0:sl 1:local_address 2:rem_address 3:st 4:tx_queue:rx_queue 5:tr:tm->when 6:retrnsmt 7:uid
        if let Some(uid) = cols.nth(5).and_then(|u| u.parse::<u32>().ok()) {
            match found {
                None => found = Some(uid),
                Some(prev) if prev == uid => {}
                // Two owners share the port: the sender is unknown.
                Some(_) => return None,
            }
        }
    }
    found
}

/// Whether a lookup sent by netd must be attributed to the app waiting on it: only for
/// Bypass / Direct DNS apps, per-app rules, or the per-app query log.
fn needs_app_attribution(
    excluded_apps: &[u32],
    app_rules: &[crate::config::AppRule],
    per_app_log: bool,
) -> bool {
    !excluded_apps.is_empty() || !app_rules.is_empty() || per_app_log
}

/// How long the uid of netd's (root / AID_DNS) query socket is remembered by source port.
const NETD_UID_CACHE_TTL: Duration = Duration::from_secs(2);
const NETD_UID_CACHE_MAX: usize = 1024;

/// (is_v6, local port) -> (uid, cached at).
type NetdUidMap = HashMap<(bool, u16), (u32, Instant)>;
static NETD_UID_CACHE: std::sync::Mutex<Option<NetdUidMap>> = std::sync::Mutex::new(None);

fn netd_uid_cache_get(peer: SocketAddr, now: Instant) -> Option<u32> {
    let guard = NETD_UID_CACHE.lock().ok()?;
    let (uid, at) = guard.as_ref()?.get(&(peer.is_ipv6(), peer.port()))?;
    (now.duration_since(*at) < NETD_UID_CACHE_TTL).then_some(*uid)
}

fn netd_uid_cache_put(peer: SocketAddr, uid: u32, now: Instant) {
    // Only netd's own sockets: an app's port can be reused by another app.
    if uid != crate::requester::AID_ROOT && uid != crate::requester::AID_DNS {
        return;
    }
    if let Ok(mut guard) = NETD_UID_CACHE.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        if map.len() >= NETD_UID_CACHE_MAX {
            map.retain(|_, (_, at)| now.duration_since(*at) < NETD_UID_CACHE_TTL);
            if map.len() >= NETD_UID_CACHE_MAX {
                map.clear();
            }
        }
        map.insert((peer.is_ipv6(), peer.port()), (uid, now));
    }
}

/// `lookup_local_udp_uid` off the async workers, with a short cache for netd's sockets.
pub async fn lookup_local_udp_uid_async(peer: SocketAddr) -> Option<u32> {
    if let Some(uid) = netd_uid_cache_get(peer, Instant::now()) {
        return Some(uid);
    }
    // At most UID_LOOKUP_PARALLEL /proc reads at once: a DNS burst (app start, network change)
    // used to fan out to hundreds of blocking-pool threads. A lookup that cannot start within
    // UID_LOOKUP_WAIT goes on without the uid (same as an unreadable /proc).
    static SLOTS: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    let slots = SLOTS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(UID_LOOKUP_PARALLEL)));
    let permit = tokio::time::timeout(UID_LOOKUP_WAIT, Arc::clone(slots).acquire_owned())
        .await
        .ok()?
        .ok()?;
    let uid = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        lookup_local_udp_uid(peer)
    })
    .await
    .ok()
    .flatten();
    if let Some(u) = uid {
        netd_uid_cache_put(peer, u, Instant::now());
    }
    uid
}

const UID_LOOKUP_PARALLEL: usize = 16;
const UID_LOOKUP_WAIT: Duration = Duration::from_millis(250);

/// Best-effort lookup of the local app UID for a UDP DNS peer by scanning `/proc/net/udp{,6}`:
/// the socket bound exactly to `peer` (its address and port); only when there is none, a
/// socket on that port alone, and then only if a single owner has that port.
pub fn lookup_local_udp_uid(peer: SocketAddr) -> Option<u32> {
    let peer = crate::sockdiag::normalize(peer);
    let read = |p: &str| std::fs::read_to_string(p).ok();
    // (table, is the v6 table); IPv4 peers may also sit on a dual-stack socket in udp6.
    let tables: Vec<(String, bool)> = if peer.is_ipv6() {
        read("/proc/net/udp6")
            .map(|c| (c, true))
            .into_iter()
            .collect()
    } else {
        [
            read("/proc/net/udp").map(|c| (c, false)),
            read("/proc/net/udp6").map(|c| (c, true)),
        ]
        .into_iter()
        .flatten()
        .collect()
    };
    for (c, v6) in &tables {
        if let Some(uid) = crate::sockdiag::udp_uid_in(c, peer, None, *v6) {
            return Some(uid);
        }
    }
    let port_hex = format!(":{:04X}", peer.port());
    tables
        .iter()
        .find_map(|(c, _)| parse_proc_net_udp_uid(c, &port_hex))
}

async fn run_udp_loop(sock: Arc<UdpSocket>, ctx: Arc<DnsContext>) {
    let mut buf = vec![0u8; MAX_UDP_PACKET];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, peer)) => {
                if n < DNS_HEADER_LEN {
                    continue;
                }
                // Bounded task count: past the cap the datagram is dropped (client retransmits).
                let Ok(slot) = Arc::clone(&ctx.udp_query_slots).try_acquire_owned() else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                let sock_c = sock.clone();
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let uid = lookup_local_udp_uid_async(peer).await;
                    if let Some(resp) = ctx_c.handle_query_with_uid(&packet, false, uid).await {
                        let _ = sock_c.send_to(&resp, peer).await;
                    }
                });
            }
            Err(e) => {
                eprintln!("[dns] udp recv error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn run_tcp_loop(listener: TcpListener, ctx: Arc<DnsContext>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                // Bounded connection count (review #4); over the cap the connection is closed
                // at once and the client retries over UDP / later.
                let Ok(slot) = Arc::clone(&ctx.tcp_client_slots).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    handle_tcp_client(stream, peer, ctx_c).await;
                });
            }
            Err(e) => {
                eprintln!("[dns] tcp accept error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_tcp_client(mut stream: TcpStream, peer: SocketAddr, ctx: Arc<DnsContext>) {
    // The app (or netd) behind this connection, by its exact socket tuple, so Bypass, per-app
    // rules and the per-app log apply over TCP too. Redirected connections carry their
    // original destination; TPROXY ones keep it as the local address.
    let dst = crate::https::get_original_dst(&stream).or_else(|| stream.local_addr().ok());
    let uid = match dst {
        Some(dst) => crate::sockdiag::tcp_uid_async(peer, dst).await,
        None => None,
    };
    loop {
        let frame =
            match tokio::time::timeout(TCP_CLIENT_IDLE_TIMEOUT, read_tcp_dns_frame(&mut stream))
                .await
            {
                Ok(Ok(data)) => data,
                _ => break,
            };

        if let Some(resp) = ctx.handle_query_with_uid(&frame, true, uid).await {
            if write_tcp_dns_frame(&mut stream, &resp).await.is_err() {
                break;
            }
        } else {
            break;
        }
    }
}

// ============================================================================
// Native Linux/Android IPv6 TPROXY (IPV6_TRANSPARENT + IPV6_RECVORIGDSTADDR)
// ============================================================================

#[cfg(any(target_os = "linux", target_os = "android"))]
const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
#[cfg(any(target_os = "linux", target_os = "android"))]
const IPV6_ORIGDSTADDR: libc::c_int = 74;
#[cfg(any(target_os = "linux", target_os = "android"))]
const IPV6_TRANSPARENT: libc::c_int = 75;
#[cfg(any(target_os = "linux", target_os = "android"))]
/// Above Android's socket-mark bits (0-20), so no app's netId mark can equal it.
const TPROXY_V6_MARK: libc::c_int = 0x35a0_0000;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[repr(C, align(8))]
struct AlignedCmsgBuf([u8; 128]);

#[cfg(any(target_os = "linux", target_os = "android"))]
fn socket_addr_v6_to_libc(addr: SocketAddrV6) -> libc::sockaddr_in6 {
    // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
    let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    sa.sin6_port = addr.port().to_be();
    sa.sin6_flowinfo = addr.flowinfo();
    sa.sin6_addr = libc::in6_addr {
        s6_addr: addr.ip().octets(),
    };
    sa.sin6_scope_id = addr.scope_id();
    sa
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn libc_to_socket_addr_v6(sa: &libc::sockaddr_in6) -> SocketAddrV6 {
    SocketAddrV6::new(
        Ipv6Addr::from(sa.sin6_addr.s6_addr),
        u16::from_be(sa.sin6_port),
        sa.sin6_flowinfo,
        sa.sin6_scope_id,
    )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_sockopt_int(
    fd: RawFd,
    level: libc::c_int,
    opt: libc::c_int,
    val: libc::c_int,
) -> std::io::Result<()> {
    // SAFETY: the option argument is a valid pointer to an initialised value we own that outlives the call.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &val as *const libc::c_int as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Bind an IPv6 UDP socket on `[::]:<port>` with `IPV6_V6ONLY=1`, `SO_REUSEADDR=1`,
/// `IPV6_RECVORIGDSTADDR=1`, and best-effort `IPV6_TRANSPARENT=1` (graceful fallback if non-root).
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_ipv6_tproxy_udp(port: u16) -> std::io::Result<(AsyncFd<OwnedFd>, u16, bool)> {
    // SAFETY: `socket` has no preconditions; it returns a fresh fd (or -1), which the code checks below.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: takes sole ownership of the raw fd opened above; it is not used or closed anywhere else.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned.as_raw_fd();

    let _ = set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    let _ = set_sockopt_int(fd, libc::IPPROTO_IPV6, IPV6_RECVORIGDSTADDR, 1);
    let transparent = match set_sockopt_int(fd, libc::IPPROTO_IPV6, IPV6_TRANSPARENT, 1) {
        Ok(()) => true,
        Err(e) => {
            eprintln!(
                "[dns] warning: IPV6_TRANSPARENT unavailable on UDP (non-root?): {}",
                e
            );
            false
        }
    };

    let sa = socket_addr_v6_to_libc(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    // SAFETY: binds an owned socket fd; the sockaddr argument points at a fully initialised struct we own that outlives the call.
    let bind_ret = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if bind_ret < 0 {
        return Err(std::io::Error::last_os_error());
    }

    // Query actual bound port (supports port=0 in unit tests)
    // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
    let mut bound_sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut bound_len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let actual_port = if unsafe {
        libc::getsockname(
            fd,
            &mut bound_sa as *mut libc::sockaddr_in6 as *mut libc::sockaddr,
            &mut bound_len,
        )
    } == 0
    {
        u16::from_be(bound_sa.sin6_port)
    } else {
        port
    };

    // SAFETY: `owned` is an `OwnedFd` moved into `AsyncFd`, guaranteeing the fd remains valid for the lifetime of the registration.
    let async_fd = unsafe { AsyncFd::register(owned) }?;
    Ok((async_fd, actual_port, transparent))
}

/// Bind an IPv6 TCP listener on `[::]:<port>` with `IPV6_V6ONLY=1` and best-effort `IPV6_TRANSPARENT=1`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn bind_ipv6_tproxy_tcp(port: u16) -> std::io::Result<(TcpListener, bool)> {
    // SAFETY: `socket` has no preconditions; it returns a fresh fd (or -1), which the code checks below.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: takes sole ownership of the raw fd opened above; it is not used or closed anywhere else.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned.as_raw_fd();

    let _ = set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    let transparent = set_sockopt_int(fd, libc::IPPROTO_IPV6, IPV6_TRANSPARENT, 1).is_ok();

    let sa = socket_addr_v6_to_libc(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0));
    // SAFETY: binds an owned socket fd; the sockaddr argument points at a fully initialised struct we own that outlives the call.
    let bind_ret = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if bind_ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `listen` on the owned socket fd bound above; beyond a valid fd it has no preconditions.
    if unsafe { libc::listen(fd, 128) } < 0 {
        return Err(std::io::Error::last_os_error());
    }

    let std_listener = std::net::TcpListener::from(owned);
    let tokio_listener = TcpListener::from_std(std_listener)?;
    Ok((tokio_listener, transparent))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn recv_tproxy_v6(
    async_fd: &AsyncFd<OwnedFd>,
    buf: &mut [u8],
) -> std::io::Result<(usize, SocketAddrV6, Option<SocketAddrV6>)> {
    loop {
        let mut guard = async_fd.readable().await?;
        let res = guard.try_io(|inner| {
            let fd = inner.as_raw_fd();
            // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
            let mut src_sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut cmsg_storage = AlignedCmsgBuf([0u8; 128]);
            // SAFETY: an all-zero bit pattern is valid for this plain C struct; every field is set before use.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_name = &mut src_sa as *mut libc::sockaddr_in6 as *mut libc::c_void;
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            msg.msg_iov = &mut iov as *mut libc::iovec;
            msg.msg_iovlen = 1;
            msg.msg_control = cmsg_storage.0.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = cmsg_storage.0.len() as _;

            // SAFETY: `msg` points at buffers we own (the receive slice and the cmsg storage) that stay valid for the call.
            let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_DONTWAIT) };
            if n < 0 {
                return Err(std::io::Error::last_os_error());
            }

            let src_addr = libc_to_socket_addr_v6(&src_sa);
            let mut orig_dst: Option<SocketAddrV6> = None;

            // SAFETY: walks the ancillary data `recvmsg` just wrote into `cmsg_storage` using libc's CMSG macros; `read_unaligned` loads the sockaddr_in6 the kernel stored there.
            unsafe {
                let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
                while !cmsg.is_null() {
                    if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                        && (*cmsg).cmsg_type == IPV6_ORIGDSTADDR
                    {
                        let data_ptr = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6;
                        let dst_sa = std::ptr::read_unaligned(data_ptr);
                        if dst_sa.sin6_family as libc::c_int == libc::AF_INET6 {
                            orig_dst = Some(libc_to_socket_addr_v6(&dst_sa));
                        }
                        break;
                    }
                    cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
                }
            }

            Ok((n as usize, src_addr, orig_dst))
        });

        match res {
            Ok(result) => return result,
            Err(_would_block) => continue,
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_udp_v6_raw(fd: RawFd, data: &[u8], to: SocketAddrV6) -> std::io::Result<usize> {
    let dst_sa = socket_addr_v6_to_libc(to);
    // SAFETY: the buffer pointers come from an owned, fully allocated buffer that stays valid for the duration of the call.
    let sent = unsafe {
        libc::sendto(
            fd,
            data.as_ptr() as *const libc::c_void,
            data.len(),
            0,
            &dst_sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(sent as usize)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
static TPROXY_V6_REPLY_FDS: OnceLock<Mutex<ReplyFdCache>> = OnceLock::new();
/// Cached reply sockets (one per spoofed source address).
#[cfg(any(target_os = "linux", target_os = "android"))]
const TPROXY_V6_REPLY_FDS_MAX: usize = 16;

/// Least-recently-used cache of reply sockets: (socket, last use).
#[cfg(any(target_os = "linux", target_os = "android"))]
type ReplyFdCache = LruSmall<SocketAddrV6, Arc<OwnedFd>>;

/// A small map that evicts its least recently used entry when full.
struct LruSmall<K, V> {
    map: HashMap<K, (V, u64)>,
    tick: u64,
    max: usize,
}

impl<K: std::hash::Hash + Eq + Clone, V: Clone> LruSmall<K, V> {
    fn new(max: usize) -> Self {
        Self {
            map: HashMap::with_capacity(max),
            tick: 0,
            max,
        }
    }

    fn get(&mut self, k: &K) -> Option<V> {
        self.tick += 1;
        let t = self.tick;
        self.map.get_mut(k).map(|(v, used)| {
            *used = t;
            v.clone()
        })
    }

    fn insert(&mut self, k: K, v: V) {
        if self.map.len() >= self.max && !self.map.contains_key(&k) {
            if let Some(oldest) = self
                .map
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(k, _)| k.clone())
            {
                self.map.remove(&oldest);
            }
        }
        self.tick += 1;
        self.map.insert(k, (v, self.tick));
    }

    fn remove(&mut self, k: &K) {
        self.map.remove(k);
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn create_tproxy_v6_reply_fd(orig_dst: SocketAddrV6) -> std::io::Result<Arc<OwnedFd>> {
    // Non-blocking: called on an async worker; a full send buffer drops the reply (the client
    // retransmits) instead of blocking the thread.
    // SAFETY: `socket` has no preconditions; it returns a fresh fd (or -1), which the code checks below.
    let raw_fd = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: takes sole ownership of the raw fd opened above; it is not used or closed anywhere else.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let fd = owned.as_raw_fd();

    let _ = set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    let _ = set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1);
    let _ = set_sockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1);
    set_sockopt_int(fd, libc::IPPROTO_IPV6, IPV6_TRANSPARENT, 1)?;
    // Mark reply socket with TPROXY_V6_MARK so Android policy routing (`fwmark <mark> lookup 197 -> local ::/0 dev lo`)
    // always delivers the spoofed reply locally to netd even during VoLTE/5G rmnet_data* transitions
    // (eliminating `ENETUNREACH (os error 101)`).
    let _ = set_sockopt_int(fd, libc::SOL_SOCKET, libc::SO_MARK, TPROXY_V6_MARK);

    let bind_sa = socket_addr_v6_to_libc(orig_dst);
    // SAFETY: binds an owned socket fd; the sockaddr argument points at a fully initialised struct we own that outlives the call.
    let bind_ret = unsafe {
        libc::bind(
            fd,
            &bind_sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if bind_ret < 0 {
        return Err(std::io::Error::last_os_error());
    }

    Ok(Arc::new(owned))
}

/// Send an IPv6 DNS reply spoofed from `orig_dst` (the carrier's IPv6 DNS IP:53) back to `client`,
/// reusing up to `TPROXY_V6_REPLY_FDS_MAX` cached `SO_MARK=TPROXY_V6_MARK` `IPV6_TRANSPARENT`
/// sockets so 5G replies take 1 `sendto`.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_tproxy_v6_reply(
    orig_dst: SocketAddrV6,
    client: SocketAddrV6,
    resp: &[u8],
) -> std::io::Result<()> {
    let cache =
        TPROXY_V6_REPLY_FDS.get_or_init(|| Mutex::new(LruSmall::new(TPROXY_V6_REPLY_FDS_MAX)));
    let cached = cache.lock().ok().and_then(|mut map| map.get(&orig_dst));

    let sock_fd = match cached {
        Some(fd) => fd,
        None => {
            let new_fd = create_tproxy_v6_reply_fd(orig_dst)?;
            if let Ok(mut map) = cache.lock() {
                map.insert(orig_dst, new_fd.clone());
            }
            new_fd
        }
    };

    if let Err(err) = send_udp_v6_raw(sock_fd.as_raw_fd(), resp, client) {
        if err.kind() == std::io::ErrorKind::WouldBlock {
            // Send buffer full: dropped like a lost datagram; the socket stays usable.
            return Ok(());
        }
        if let Ok(mut map) = cache.lock() {
            map.remove(&orig_dst);
        }
        return Err(err);
    }
    Ok(())
}

/// Send a UDP reply with an explicit IPv6 source address (IPV6_PKTINFO). Used on the
/// `ip6table_nat` REDIRECT path, where the query's destination was rewritten to `::1`: the reply
/// must come from `::1:<port>` or conntrack can't reverse the NAT and netd drops it. A socket
/// bound to `[::]` would otherwise pick the global address by route.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn send_udp_v6_from(
    fd: RawFd,
    data: &[u8],
    to: SocketAddrV6,
    src: Ipv6Addr,
) -> std::io::Result<usize> {
    let dst = socket_addr_v6_to_libc(to);
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let mut cbuf = AlignedCmsgBuf([0u8; 128]);
    // SAFETY: msghdr is plain data; every pointer set below outlives the sendmsg call, and the
    // control buffer (128 bytes, aligned) is larger than CMSG_SPACE(in6_pktinfo) (= 40 bytes).
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &dst as *const libc::sockaddr_in6 as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen =
        // SAFETY: `CMSG_SPACE` is a pure size computation over a type size; it touches no memory.
        unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as u32) } as _;
    // SAFETY: fills the cmsghdr in `cbuf` (sized via CMSG_SPACE above) with libc's CMSG macros; the pktinfo payload is fully initialised.
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        if c.is_null() {
            return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
        }
        (*c).cmsg_level = libc::IPPROTO_IPV6;
        (*c).cmsg_type = libc::IPV6_PKTINFO;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as u32) as _;
        let pi = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr {
                s6_addr: src.octets(),
            },
            ipi6_ifindex: 0,
        };
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::in6_pktinfo, pi);
    }
    // SAFETY: fd is the listener's open UDP socket; msg is fully initialised above.
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
async fn run_udp_tproxy_v6_loop(
    listener: Arc<AsyncFd<OwnedFd>>,
    listen_port: u16,
    ctx: Arc<DnsContext>,
) {
    let mut buf = vec![0u8; MAX_UDP_PACKET];
    loop {
        match recv_tproxy_v6(&listener, &mut buf).await {
            Ok((n, src_addr, orig_dst)) => {
                if n < DNS_HEADER_LEN {
                    continue;
                }
                let Ok(slot) = Arc::clone(&ctx.udp_query_slots).try_acquire_owned() else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                let listener_c = listener.clone();
                let ctx_c = ctx.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let uid = lookup_local_udp_uid_async(SocketAddr::V6(src_addr)).await;
                    if let Some(resp) = ctx_c.handle_query_with_uid(&packet, false, uid).await {
                        let use_tproxy_reply = match orig_dst {
                            Some(dst) => !(dst.ip().is_loopback() && dst.port() == listen_port),
                            None => false,
                        };
                        if use_tproxy_reply {
                            if let Some(dst) = orig_dst {
                                if let Err(e) = send_tproxy_v6_reply(dst, src_addr, &resp) {
                                    eprintln!(
                                        "[dns] ipv6 tproxy reply from {} to {} failed: {}",
                                        dst, src_addr, e
                                    );
                                    let _ =
                                        send_udp_v6_raw(listener_c.as_raw_fd(), &resp, src_addr);
                                }
                                return;
                            }
                        }
                        // REDIRECT path (dst rewritten to ::1): reply from that address so
                        // conntrack can un-NAT it. On any error fall back to the old send.
                        let sent_from = match orig_dst {
                            Some(dst) => {
                                send_udp_v6_from(listener_c.as_raw_fd(), &resp, src_addr, *dst.ip())
                                    .is_ok()
                            }
                            None => false,
                        };
                        if !sent_from {
                            let _ = send_udp_v6_raw(listener_c.as_raw_fd(), &resp, src_addr);
                        }
                    }
                });
            }
            Err(e) => {
                eprintln!("[dns] ipv6 udp recvmsg error: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

/// Test-only entry points into this module's private parsers for `crate::fuzz_smoke_tests`.
#[cfg(test)]
pub(crate) mod fuzz_hooks {
    use super::DnsQuestion;

    pub(crate) fn response_matches_query(resp: &[u8], query: &[u8]) -> bool {
        super::response_matches_query(resp, query)
    }

    pub(crate) fn is_soft_fail(resp: &[u8]) -> bool {
        super::is_soft_fail(resp)
    }

    pub(crate) fn query_do_bit(packet: &[u8], parsed: &DnsQuestion) -> bool {
        super::query_do_bit(packet, parsed)
    }

    pub(crate) fn finalize_for_client(
        resp: Vec<u8>,
        query: &[u8],
        parsed: &DnsQuestion,
        is_tcp: bool,
    ) -> Vec<u8> {
        super::finalize_for_client(resp, query, parsed, is_tcp)
    }

    pub(crate) fn patch_cached_response(
        resp: Vec<u8>,
        req_id: u16,
        req_flags: u16,
        elapsed_secs: u32,
        fixed_ttl: Option<u32>,
    ) -> Vec<u8> {
        super::patch_cached_response(resp, req_id, req_flags, elapsed_secs, fixed_ttl)
    }

    pub(crate) fn decode_http_chunked_exact(data: &[u8]) -> Option<(Vec<u8>, bool)> {
        super::try_decode_http_chunked_complete_exact(data)
    }

    pub(crate) fn extract_first_a_record(resp: &[u8]) -> Option<std::net::IpAddr> {
        super::extract_first_a_record(resp)
    }

    pub(crate) fn parse_doh_url(url: &str) -> Result<(String, u16, String), String> {
        super::parse_doh_url(url)
    }

    pub(crate) fn parse_dot_target(target: &str) -> Result<(String, u16), String> {
        super::parse_dot_target(target)
    }
}

#[cfg(test)]
mod non_query_tests {
    use super::*;

    fn rcode(resp: &[u8]) -> u8 {
        resp[3] & 0x0F
    }

    #[test]
    fn responses_are_dropped_other_opcodes_and_garbage_answered() {
        let q = build_simple_a_query("a.example");
        assert!(non_query_reply(&q, &parse_dns_query(&q)).is_none());
        // A response (QR=1) is never processed or forwarded.
        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert_eq!(non_query_reply(&resp, &parse_dns_query(&resp)), Some(None));
        // NOTIFY (opcode 4): NOTIMP.
        let mut notify = q.clone();
        notify[2] |= 4 << 3;
        let r = non_query_reply(&notify, &parse_dns_query(&notify));
        let r = r.unwrap().unwrap();
        assert_eq!(rcode(&r), 4);
        assert_eq!(r[..2], q[..2]);
        // Truncated question: FORMERR right away.
        let cut = &q[..q.len() - 3];
        let r = non_query_reply(cut, &parse_dns_query(cut));
        let r = r.unwrap().unwrap();
        assert_eq!(rcode(&r), 1);
        assert_ne!(r[2] & 0x80, 0);
        let short = &q[..5];
        assert_eq!(non_query_reply(short, &parse_dns_query(short)), Some(None));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn upstream_wedge_needs_open_lookups_and_no_progress() {
        assert!(!upstream_wedged_at(0, 0, 10_000_000));
        assert!(!upstream_wedged_at(3, 100_000, 130_000));
        assert!(!upstream_wedged_at(3, 100_000, 160_000));
        assert!(upstream_wedged_at(3, 100_000, 160_001));
        assert!(!upstream_wedged_at(1, 200_000, 100_000));
    }

    #[tokio::test]
    async fn upstream_track_counts_and_marks_progress() {
        use std::sync::atomic::Ordering;
        let before = UP_INFLIGHT.load(Ordering::Acquire);
        let t = UpstreamTrack::start();
        assert!(UP_INFLIGHT.load(Ordering::Acquire) > before);
        assert!(!upstream_wedged());
        drop(t);
        assert!(!upstream_wedged());
    }

    #[test]
    fn network_dns_last_resort_rules_and_probe_names() {
        let mut ok = vec![0u8; DNS_HEADER_LEN];
        ok[2] = 0x81;
        ok[3] = 0x80;
        let mut nx = ok.clone();
        nx[3] = 0x83;
        let mut servfail = ok.clone();
        servfail[3] = 0x82;
        let mut refused = ok.clone();
        refused[3] = 0x85;
        let err: Result<(Vec<u8>, bool), String> = Err("timeout".into());
        assert!(wants_network_last_resort(&err, false, false));
        assert!(wants_network_last_resort(
            &Ok((servfail.clone(), false)),
            false,
            false
        ));
        assert!(wants_network_last_resort(
            &Ok((refused, true)),
            false,
            false
        ));
        assert!(!wants_network_last_resort(&Ok((ok, false)), false, false));
        assert!(!wants_network_last_resort(&Ok((nx, false)), false, false));
        assert!(!wants_network_last_resort(&err, true, false));
        assert!(!wants_network_last_resort(
            &Ok((servfail, false)),
            false,
            true
        ));
        assert!(is_connectivity_check_name("connectivitycheck.gstatic.com"));
        assert!(is_connectivity_check_name("ConnectivityCheck.Android.com."));
        assert!(is_connectivity_check_name("captive.apple.com"));
        assert!(!is_connectivity_check_name(
            "x.connectivitycheck.gstatic.com"
        ));
        assert!(!is_connectivity_check_name("gstatic.com"));
        assert!(is_local_or_private_domain("connectivitycheck.gstatic.com"));
    }

    use super::*;
    use crate::config::Config;

    /// Scam warning page (v1.0.150): only a filtered browser asking for a blocked security
    /// host gets the sinkhole address (TTL 0); everyone else keeps the normal block answer.
    #[tokio::test]
    async fn v150_scam_sinkhole_only_for_filtered_browsers() {
        let (filter, dir) = crate::filter::scam_test_engine(true);
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.https_mitm_enabled = true;
        cfg.system_ca_trust = true;
        cfg.https_uids = vec![10123];
        cfg.scam_warning_page = true;
        let shared = Arc::new(crate::config::ConfigLock::new(cfg));
        let ctx = DnsContext::new(shared.clone(), filter, crate::stats::Stats::new(), 64);
        let sink = IpAddr::V4(Ipv4Addr::from(crate::scam::SINKHOLE_V4));
        let zero = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let ask = |name: &str, qtype: u16, uid: Option<u32>| {
            let ctx = ctx.clone();
            let q = make_query(0x1234, name, qtype);
            async move { ctx.handle_query_with_uid(&q, false, uid).await.unwrap() }
        };
        let r = ask("login.scam-a.example", QTYPE_A, Some(10123)).await;
        assert_eq!(extract_first_a_record(&r), Some(sink));
        // TTL 0: never cached (by us or netd), so never handed to another app.
        let qend = parse_dns_query(&make_query(0x1234, "login.scam-a.example", QTYPE_A))
            .unwrap()
            .question_end;
        assert_eq!(&r[qend + 6..qend + 10], &[0, 0, 0, 0]);
        assert_eq!(extract_response_ttl(&r), None);
        let r6 = ask("login.scam-a.example", QTYPE_AAAA, Some(10123)).await;
        assert_eq!(u16::from_be_bytes([r6[6], r6[7]]), 0, "AAAA: no address");
        // Another app, an unknown requester, a blocked non-security host: unchanged.
        assert_eq!(
            extract_first_a_record(&ask("login.scam-a.example", QTYPE_A, Some(10999)).await),
            Some(zero)
        );
        assert_eq!(
            extract_first_a_record(&ask("login.scam-a.example", QTYPE_A, None).await),
            Some(zero)
        );
        assert_eq!(
            extract_first_a_record(&ask("ads.example", QTYPE_A, Some(10123)).await),
            Some(zero)
        );
        // HTTPS filtering off (DNS-only) or the page off: unchanged.
        shared.write().await.https_mitm_enabled = false;
        assert_eq!(
            extract_first_a_record(&ask("scam-a.example", QTYPE_A, Some(10123)).await),
            Some(zero)
        );
        {
            let mut c = shared.write().await;
            c.https_mitm_enabled = true;
            c.scam_warning_page = false;
        }
        assert_eq!(
            extract_first_a_record(&ask("scam-a.example", QTYPE_A, Some(10123)).await),
            Some(zero)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    fn make_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&FLAG_RD.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0u8; 6]);
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
        pkt
    }

    #[test]
    fn test_parse_dns_query_basic_and_normalization() {
        let pkt = make_query(0xABCD, "Ads.DoubleClick.NET", QTYPE_A);
        let q = parse_dns_query(&pkt).expect("should parse valid A query");
        assert_eq!(q.id, 0xABCD);
        assert_eq!(q.qname, "ads.doubleclick.net");
        assert_eq!(q.qtype, QTYPE_A);
        assert_eq!(q.qclass, QCLASS_IN);
        assert_eq!(q.question_end, pkt.len());
        assert_eq!(q.edns_udp_size, None);
    }

    #[test]
    fn test_parse_dns_query_https_and_edns0() {
        let mut pkt = make_query(0x1234, "tracker.example.com", QTYPE_HTTPS);
        pkt[10] = 0;
        pkt[11] = 1;
        pkt.push(0x00);
        pkt.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        pkt.extend_from_slice(&1232u16.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        let q = parse_dns_query(&pkt).expect("should parse HTTPS query with OPT");
        assert_eq!(q.qname, "tracker.example.com");
        assert_eq!(q.qtype, QTYPE_HTTPS);
        assert_eq!(q.edns_udp_size, Some(1232));

        // Blocked response for EDNS0 query should echo ARCOUNT=1 OPT record
        let resp = build_blocked_response(&pkt, &q, "null_ip");
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 1);
    }

    #[test]
    fn test_decode_compression_pointer_and_loop_guard() {
        let mut pkt = vec![0u8; 12];
        pkt.extend_from_slice(&[
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
        ]);
        let ptr_start = pkt.len();
        pkt.extend_from_slice(&[3, b'w', b'w', b'w', 0xC0, 12]);
        let (name, next) = decode_dns_name(&pkt, ptr_start).expect("valid compressed name");
        assert_eq!(name, "www.example.com");
        assert_eq!(next, pkt.len());

        let mut loop_pkt = vec![0u8; 12];
        loop_pkt.extend_from_slice(&[0xC0, 0x0C]);
        assert!(decode_dns_name(&loop_pkt, 12).is_err());
    }

    #[test]
    fn test_build_blocked_response_a_aaaa_and_other() {
        let q_a = make_query(0x4242, "ads.example.com", QTYPE_A);
        let parsed_a = parse_dns_query(&q_a).unwrap();
        let resp_a = build_blocked_response(&q_a, &parsed_a, "null_ip");
        assert_eq!(&resp_a[0..2], &[0x42, 0x42]);
        assert_eq!(u16::from_be_bytes([resp_a[6], resp_a[7]]), 1);
        assert_eq!(&resp_a[resp_a.len() - 4..], &[0, 0, 0, 0]);
        assert_eq!(
            extract_first_a_record(&resp_a),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(extract_response_ttl(&resp_a), Some(BLOCKED_TTL));

        let q_aaaa = make_query(0x5555, "ads.example.com", QTYPE_AAAA);
        let parsed_aaaa = parse_dns_query(&q_aaaa).unwrap();
        let resp_aaaa = build_blocked_response(&q_aaaa, &parsed_aaaa, "null_ip");
        assert_eq!(&resp_aaaa[0..2], &[0x55, 0x55]);
        assert_eq!(u16::from_be_bytes([resp_aaaa[6], resp_aaaa[7]]), 1);
        assert_eq!(&resp_aaaa[resp_aaaa.len() - 16..], &[0u8; 16]);
        assert_eq!(
            extract_first_a_record(&resp_aaaa),
            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );

        let q_https = make_query(0x7777, "ads.example.com", QTYPE_HTTPS);
        let parsed_https = parse_dns_query(&q_https).unwrap();
        let resp_https = build_blocked_response(&q_https, &parsed_https, "null_ip");
        let flags = u16::from_be_bytes([resp_https[2], resp_https[3]]);
        assert_eq!(flags & 0x000F, RCODE_NOERROR);
        assert_eq!(u16::from_be_bytes([resp_https[6], resp_https[7]]), 0);
        assert_eq!(u16::from_be_bytes([resp_https[8], resp_https[9]]), 1);
        assert_eq!(extract_response_ttl(&resp_https), Some(BLOCKED_TTL));
    }

    #[test]
    fn test_build_blocked_response_all_four_modes_with_edns0() {
        let mut q = make_query(0x9090, "tracker.example.com", QTYPE_A);
        // Add EDNS0 OPT record
        q[10] = 0;
        q[11] = 1;
        q.push(0x00);
        q.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        q.extend_from_slice(&1232u16.to_be_bytes());
        q.extend_from_slice(&0u32.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
        let parsed = parse_dns_query(&q).unwrap();

        // 1. null_ip
        let r_null = build_blocked_response(&q, &parsed, "null_ip");
        assert_eq!(
            u16::from_be_bytes([r_null[2], r_null[3]]) & 0x000F,
            RCODE_NOERROR
        );
        assert_eq!(u16::from_be_bytes([r_null[6], r_null[7]]), 1); // ANCOUNT=1
        assert_eq!(u16::from_be_bytes([r_null[10], r_null[11]]), 1); // ARCOUNT=1 (EDNS0)
        assert_eq!(
            extract_first_a_record(&r_null),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );

        // 2. nxdomain
        let r_nx = build_blocked_response(&q, &parsed, "nxdomain");
        assert_eq!(
            u16::from_be_bytes([r_nx[2], r_nx[3]]) & 0x000F,
            RCODE_NXDOMAIN
        );
        assert_eq!(u16::from_be_bytes([r_nx[6], r_nx[7]]), 0); // ANCOUNT=0
        assert_eq!(u16::from_be_bytes([r_nx[8], r_nx[9]]), 1); // NSCOUNT=1 (SOA)
        assert_eq!(u16::from_be_bytes([r_nx[10], r_nx[11]]), 1); // ARCOUNT=1 (EDNS0)
        assert_eq!(extract_response_ttl(&r_nx), Some(BLOCKED_TTL));

        // 3. refused
        let r_ref = build_blocked_response(&q, &parsed, "refused");
        assert_eq!(
            u16::from_be_bytes([r_ref[2], r_ref[3]]) & 0x000F,
            RCODE_REFUSED
        );
        assert_eq!(u16::from_be_bytes([r_ref[6], r_ref[7]]), 0); // ANCOUNT=0
        assert_eq!(u16::from_be_bytes([r_ref[8], r_ref[9]]), 0); // NSCOUNT=0
        assert_eq!(u16::from_be_bytes([r_ref[10], r_ref[11]]), 1); // ARCOUNT=1 (EDNS0)

        // 4. nodata
        let r_nd = build_blocked_response(&q, &parsed, "nodata");
        assert_eq!(
            u16::from_be_bytes([r_nd[2], r_nd[3]]) & 0x000F,
            RCODE_NOERROR
        );
        assert_eq!(u16::from_be_bytes([r_nd[6], r_nd[7]]), 0); // ANCOUNT=0
        assert_eq!(u16::from_be_bytes([r_nd[8], r_nd[9]]), 1); // NSCOUNT=1 (SOA)
        assert_eq!(u16::from_be_bytes([r_nd[10], r_nd[11]]), 1); // ARCOUNT=1 (EDNS0)
        assert_eq!(extract_response_ttl(&r_nd), Some(BLOCKED_TTL));
    }

    #[test]
    fn test_dns_cache_hit_lru_eviction_and_expiry() {
        let mut cache = DnsCache::new(2);
        let base = Instant::now();

        let q1 = make_query(0x0001, "one.example.com", QTYPE_A);
        let p1 = parse_dns_query(&q1).unwrap();
        let r1 = build_blocked_response(&q1, &p1, "null_ip");
        let k1 = CacheKey {
            qname: "one.example.com".into(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };

        let q2 = make_query(0x0002, "two.example.com", QTYPE_A);
        let p2 = parse_dns_query(&q2).unwrap();
        let r2 = build_blocked_response(&q2, &p2, "null_ip");
        let k2 = CacheKey {
            qname: "two.example.com".into(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };

        let q3 = make_query(0x0003, "three.example.com", QTYPE_A);
        let p3 = parse_dns_query(&q3).unwrap();
        let r3 = build_blocked_response(&q3, &p3, "null_ip");
        let k3 = CacheKey {
            qname: "three.example.com".into(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };

        cache.insert(k1.clone(), r1, 30, base);
        cache.insert(k2.clone(), r2, 30, base);
        assert_eq!(cache.len(), 2);

        let hit = cache
            .get(&k1, 0x9999, FLAG_RD, base + Duration::from_secs(5))
            .expect("k1 should hit");
        assert!(!hit.needs_refresh);
        assert_eq!(
            u16::from_be_bytes([hit.response[0], hit.response[1]]),
            0x9999
        );
        assert_eq!(extract_response_ttl(&hit.response), Some(BLOCKED_TTL - 5));

        cache.insert(k3.clone(), r3, 30, base + Duration::from_secs(6));
        assert_eq!(cache.len(), 2);
        assert!(cache
            .get(&k2, 0x1111, FLAG_RD, base + Duration::from_secs(7))
            .is_none());
        assert!(cache
            .get(&k1, 0x1112, FLAG_RD, base + Duration::from_secs(7))
            .is_some());

        // Stale-while-revalidate grace window (30s..330s): returns immediately with TTL=5s and needs_refresh=true
        let stale_hit = cache
            .get(&k1, 0x1113, FLAG_RD, base + Duration::from_secs(31))
            .expect("k1 should serve stale within 300s grace window");
        assert!(stale_hit.needs_refresh);
        assert_eq!(
            extract_response_ttl(&stale_hit.response),
            Some(MIN_CACHE_TTL)
        ); // 5s clamped to MIN_CACHE_TTL=10 on extract, check raw RR TTL=5 below

        // Second concurrent stale hit does NOT trigger duplicate refresh
        let stale_hit_2 = cache
            .get(&k1, 0x1114, FLAG_RD, base + Duration::from_secs(32))
            .expect("k1 should still serve stale");
        assert!(!stale_hit_2.needs_refresh);

        // Hard expiry after expires_at + 300s (30 + 300 = 330s)
        assert!(cache
            .get(&k1, 0x1115, FLAG_RD, base + Duration::from_secs(331))
            .is_none());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_stale_while_revalidate_returns_ttl_5_and_flags_refresh() {
        let mut cache = DnsCache::new(4);
        let base = Instant::now();

        let q = make_query(0x7001, "swr.example.com", QTYPE_A);
        let p = parse_dns_query(&q).unwrap();
        let resp = build_blocked_response(&q, &p, "null_ip");
        let key = CacheKey {
            qname: "swr.example.com".into(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };

        cache.insert(key.clone(), resp, 60, base);

        // At +65s (5s past 60s expiry, inside 300s grace): immediate hit, needs_refresh=true, wire TTL=5s
        let hit = cache
            .get(&key, 0x7002, FLAG_RD, base + Duration::from_secs(65))
            .expect("stale hit expected");
        assert!(hit.needs_refresh);
        assert_eq!(
            u16::from_be_bytes([hit.response[0], hit.response[1]]),
            0x7002
        );
        // Answer RR TTL is at the last 10 bytes (before 4-byte IP): [ttl(4), rdlen(2), ip(4)]
        let ttl_offset = hit.response.len() - 10;
        let wire_ttl = u32::from_be_bytes([
            hit.response[ttl_offset],
            hit.response[ttl_offset + 1],
            hit.response[ttl_offset + 2],
            hit.response[ttl_offset + 3],
        ]);
        assert_eq!(wire_ttl, STALE_RESPONSE_TTL);
    }

    #[tokio::test]
    async fn test_handle_query_blocks_and_records_stats() {
        let mut cfg = Config::default();
        cfg.custom_block.push("ads.test.local".to_string());
        cfg.filter_lists.clear();

        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let stats = Stats::new();
        let shared_cfg = Arc::new(crate::config::ConfigLock::new(cfg));
        let ctx = DnsContext::new(shared_cfg, filter, stats.clone(), 64);

        let q = make_query(0xBEEF, "sub.ads.test.local", QTYPE_A);
        let resp = ctx
            .handle_query(&q, false)
            .await
            .expect("should return blocked response");
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xBEEF);
        assert_eq!(
            extract_first_a_record(&resp),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );

        let snap = stats.snapshot(5);
        assert_eq!(snap.dns_total, 1);
        assert_eq!(snap.dns_blocked, 1);
        assert_eq!(snap.dns_cached, 0);
        assert_eq!(snap.top_blocked[0].domain, "test.local");
    }

    /// Issue #36: with "Filter DNS inside other VPNs" on, the hostname of IHateAds' own
    /// encrypted upstream is answered locally, so a tunnel app that uses the local resolver as
    /// its upstream never has to ask IHateAds' upstream for itself. Blocking still wins.
    #[tokio::test]
    async fn v187_own_upstream_host_answered_locally_with_vpn_dns() {
        let ctx_for = |block_doh: bool| {
            let mut cfg = Config::default();
            cfg.filter_lists.clear();
            cfg.filter_vpn_dns = true;
            cfg.block_doh_bypass = block_doh;
            cfg.upstream_mode = "doh".into();
            cfg.upstream_dns = "https://dns.google/dns-query".into();
            let filter = FilterEngine::new();
            filter.load_from_disk(&cfg);
            let shared = Arc::new(crate::config::ConfigLock::new(cfg));
            DnsContext::new(shared, filter, Stats::new(), 64)
        };
        let ctx = ctx_for(false);
        let r = ctx
            .handle_query_with_uid(
                &make_query(0x0101, "DNS.Google", QTYPE_A),
                false,
                Some(10321),
            )
            .await
            .unwrap();
        assert_eq!(u16::from_be_bytes([r[0], r[1]]), 0x0101);
        assert_eq!(
            extract_first_a_record(&r),
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
        let r6 = ctx
            .handle_query(&make_query(0x0102, "dns.google", QTYPE_AAAA), false)
            .await
            .unwrap();
        assert_eq!(r6[3] & 0x0f, 0, "AAAA: NOERROR");
        assert_eq!(u16::from_be_bytes([r6[6], r6[7]]), 0, "AAAA: no address");
        // The opt-in DoH bypass block still answers first.
        let ctx = ctx_for(true);
        let rb = ctx
            .handle_query(&make_query(0x0103, "dns.google", QTYPE_A), false)
            .await
            .unwrap();
        assert_eq!(rb[3] & 0x0f, 3, "blocked: NXDOMAIN");
        // A custom upstream host uses its cached bootstrap answer; unknown = normal path.
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.filter_vpn_dns = true;
        cfg.upstream_mode = "dot".into();
        cfg.upstream_dns = "tls://resolver.example.net".into();
        let snap = DnsSnapshot::build(&cfg, 1);
        let filter = FilterEngine::new();
        let ctx = DnsContext::new(
            Arc::new(crate::config::ConfigLock::new(cfg)),
            filter,
            Stats::new(),
            64,
        );
        ctx.bootstrap_cache
            .lock()
            .unwrap()
            .remove("resolver.example.net");
        assert_eq!(ctx.own_upstream_ip(&snap, "resolver.example.net"), None);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
        ctx.bootstrap_cache.lock().unwrap().insert(
            "resolver.example.net".into(),
            BootstrapEntry {
                ip,
                expires_at: boot_now() + Duration::from_secs(60),
            },
        );
        assert_eq!(
            ctx.own_upstream_ip(&snap, "resolver.example.net."),
            Some(ip)
        );
        assert_eq!(ctx.own_upstream_ip(&snap, "example.net"), None);
        ctx.bootstrap_cache
            .lock()
            .unwrap()
            .remove("resolver.example.net");
    }

    #[test]
    fn v187_upstream_hostname_and_vpn_app_ids() {
        assert_eq!(
            upstream_hostname("doh", "https://dns.google/dns-query").as_deref(),
            Some("dns.google")
        );
        assert_eq!(
            upstream_hostname("DoT", "tls://Dns.Quad9.net:853").as_deref(),
            Some("dns.quad9.net")
        );
        assert_eq!(upstream_hostname("doh", "https://1.1.1.1/dns-query"), None);
        assert_eq!(upstream_hostname("dot", "[2606:4700::1111]:853"), None);
        assert_eq!(upstream_hostname("plain", "8.8.8.8:53"), None);
        assert_eq!(
            parse_vpn_app_ids("2 1700000000 12345\n10775 10189 abc 999 10189 123456\n"),
            vec![10189, 10775]
        );
        assert!(parse_vpn_app_ids("2 1 2\n").is_empty());
        assert!(parse_vpn_app_ids("").is_empty());
    }

    #[tokio::test]
    async fn test_handle_query_serves_cached_response() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let stats = Stats::new();
        let shared_cfg = Arc::new(crate::config::ConfigLock::new(cfg));
        let ctx = DnsContext::new(shared_cfg, filter, stats.clone(), 64);

        let seed_q = make_query(0x0001, "allowed.example.com", QTYPE_A);
        let parsed = parse_dns_query(&seed_q).unwrap();
        let seed_resp = build_blocked_response(&seed_q, &parsed, "null_ip");
        {
            let mut guard = ctx.cache.lock().unwrap();
            guard.insert(
                CacheKey {
                    qname: "allowed.example.com".into(),
                    qtype: QTYPE_A,
                    qclass: QCLASS_IN,
                    do_bit: false,
                    direct: false,
                },
                seed_resp,
                120,
                Instant::now(),
            );
        }

        let live_q = make_query(0xCAFE, "allowed.example.com", QTYPE_A);
        let resp = ctx
            .handle_query(&live_q, false)
            .await
            .expect("should hit cache");
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xCAFE);

        let snap = stats.snapshot(5);
        assert_eq!(snap.dns_total, 1);
        assert_eq!(snap.dns_blocked, 0);
        assert_eq!(snap.dns_cached, 1);
    }

    #[test]
    fn test_upstream_target_parsers_and_bootstrap() {
        assert_eq!(
            parse_doh_url("https://dns.google/dns-query").unwrap(),
            ("dns.google".to_string(), 443, "/dns-query".to_string())
        );
        assert_eq!(
            parse_doh_url("https://1.1.1.1:8443/custom").unwrap(),
            ("1.1.1.1".to_string(), 8443, "/custom".to_string())
        );
        assert_eq!(
            parse_dot_target("tls://dns.quad9.net").unwrap(),
            ("dns.quad9.net".to_string(), 853)
        );
        assert_eq!(
            parse_dot_target("1.1.1.1:853").unwrap(),
            ("1.1.1.1".to_string(), 853)
        );
        assert_eq!(
            parse_socket_addr("8.8.8.8", 53).unwrap(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53)
        );
        assert_eq!(
            hardcoded_bootstrap_ip("dns.google"),
            Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("cloudflare-dns.com"),
            Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)))
        );
    }

    #[test]
    fn test_chunked_complete_decoder_and_udp_truncation() {
        // Incomplete chunked body returns None
        assert!(try_decode_http_chunked_complete(b"4\r\nTEST\r\n").is_none());
        // Complete chunked body returns decoded bytes
        assert_eq!(
            try_decode_http_chunked_complete(b"4\r\nTEST\r\n0\r\n\r\n"),
            Some(b"TEST".to_vec())
        );

        // Oversized UDP response without EDNS0 produces clean TC=1 header+question
        let q = make_query(0x2222, "big.example.com", QTYPE_TXT);
        let parsed = parse_dns_query(&q).unwrap();
        let big = vec![0u8; 600];
        let trunc = enforce_udp_limit(big, &q, &parsed, false);
        assert_eq!(trunc.len(), q.len());
        let flags = u16::from_be_bytes([trunc[2], trunc[3]]);
        assert_ne!(flags & FLAG_TC, 0);
        assert_eq!(u16::from_be_bytes([trunc[6], trunc[7]]), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn test_ipv6_tproxy_udp_recv_origdst_and_reply() {
        let (async_fd, port, _transparent) = match bind_ipv6_tproxy_udp(0) {
            Ok(v) => v,
            Err(_) => return, // Skip cleanly if IPv6 loopback disabled in kernel
        };
        let listener = Arc::new(async_fd);

        let mut cfg = Config::default();
        cfg.custom_block.push("ads.v6test.local".to_string());
        cfg.filter_lists.clear();
        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let stats = Stats::new();
        let ctx = DnsContext::new(
            Arc::new(crate::config::ConfigLock::new(cfg)),
            filter,
            stats,
            32,
        );

        let server = tokio::spawn(run_udp_tproxy_v6_loop(listener, port, ctx));

        let client = UdpSocket::bind(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0))
            .await
            .unwrap();
        let query = make_query(0x6666, "ads.v6test.local", QTYPE_AAAA);
        client
            .send_to(&query, SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))
            .await
            .unwrap();

        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("should receive IPv6 DNS reply")
            .unwrap();
        let resp = &buf[..n];
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x6666);
        assert_eq!(
            extract_first_a_record(resp),
            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );

        server.abort();
    }

    #[test]
    fn test_tcp_proxy_selection_and_pool_key_isolation() {
        let mut p = ProxyConfig::default();
        // Disabled -> None
        assert!(active_tcp_proxy(&p).is_none());
        assert_eq!(
            tls_pool_key("doh", "dns.google", 443, None),
            "doh:dns.google:443"
        );

        // WireGuard enabled -> None (handled at kernel routing level, not TCP proxy)
        p.enabled = true;
        p.protocol = "wireguard".to_string();
        assert!(active_tcp_proxy(&p).is_none());

        // SOCKS5 enabled + route_dns=true -> Some, distinct pool key
        p.protocol = "socks5".to_string();
        p.host = "127.0.0.1".to_string();
        p.port = 1080;
        p.route_dns = true;
        let sel = active_tcp_proxy(&p);
        assert!(sel.is_some());
        assert_eq!(
            tls_pool_key("doh", "dns.google", 443, sel),
            "doh:dns.google:443:via:socks5:127.0.0.1:1080"
        );

        // HTTP enabled + route_dns=false -> None
        p.protocol = "http".to_string();
        p.route_dns = false;
        assert!(active_tcp_proxy(&p).is_none());
    }

    #[test]
    fn test_clear_tls_pool_and_transient_net_err() {
        // Calling clear_tls_pool() is safe even when pool is empty
        clear_tls_pool();

        let enetunreach = std::io::Error::from_raw_os_error(libc::ENETUNREACH);
        let econnaborted = std::io::Error::from_raw_os_error(libc::ECONNABORTED);
        let einval = std::io::Error::from_raw_os_error(libc::EINVAL);
        assert!(is_transient_net_io_err(&enetunreach));
        assert!(is_transient_net_io_err(&econnaborted));
        assert!(!is_transient_net_io_err(&einval));
    }

    #[test]
    fn test_on_network_changed_flushes_cache_and_bumps_generation() {
        let mut cache = DnsCache::new(8);
        let q = make_query(0x1234, "r1---sn.googlevideo.com", QTYPE_A);
        let p = parse_dns_query(&q).unwrap();
        let resp = build_blocked_response(&q, &p, "null_ip");
        let key = CacheKey {
            qname: "r1---sn.googlevideo.com".into(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };
        let now = Instant::now();
        cache.insert(key.clone(), resp, 120, now);
        assert!(cache.get(&key, 0x1111, FLAG_RD, now).is_some());

        // Same generation does not evict
        let g = network_generation();
        assert!(!cache.sync_generation(g));
        assert_eq!(cache.len(), 1);

        // Advancing generation (simulating on_network_changed()) immediately evicts stale SIM-1 CDN entries
        assert!(cache.sync_generation(g + 1));
        assert!(cache.get(&key, 0x2222, FLAG_RD, now).is_none());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn test_svcb_hints_private_respects_end_boundary() {
        // Malformed SVCB RDATA: priority=1, unterminated TargetName label "a" (len=1, 'a'),
        // truncated right at `end` (start+4), followed immediately by a NUL + private ipv4hint
        // outside `end` that must NOT be read.
        let rdata_start = 2;
        let end = rdata_start + 4;
        let buf = [
            0x00, 0x00, // padding before start
            0x00, 0x01, // priority = 1
            0x01, b'a', // unterminated TargetName ending at `end`
            0x00, // NUL terminator OUTSIDE `end`
            0x00, 0x04, 0x00, 0x04, 127, 0, 0, 1, // private ipv4hint OUTSIDE `end`
        ];
        assert!(!svcb_hints_private(&buf, rdata_start, end));
    }

    #[tokio::test]
    async fn test_read_doh_http_keepalive_rejects_reuse_on_trailing_bytes() {
        use tokio::io::AsyncWriteExt;

        // 1. Exact Content-Length -> can_reuse = true
        let (mut client, mut server) = tokio::io::duplex(1024);
        let body = [0u8; 12];
        let mut msg =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        msg.extend_from_slice(&body);
        server.write_all(&msg).await.unwrap();
        drop(server);
        let (got, can_reuse) = read_doh_http_keepalive(&mut client).await.unwrap();
        assert_eq!(got, body);
        assert!(can_reuse);

        // 2. Trailing extra bytes past Content-Length -> can_reuse = false
        let (mut client2, mut server2) = tokio::io::duplex(1024);
        let mut msg2 =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        msg2.extend_from_slice(&body);
        msg2.extend_from_slice(b"EXTRA");
        server2.write_all(&msg2).await.unwrap();
        drop(server2);
        let (got2, can_reuse2) = read_doh_http_keepalive(&mut client2).await.unwrap();
        assert_eq!(got2, body);
        assert!(!can_reuse2);

        // 3. Chunked with trailing bytes past 0\r\n\r\n -> exact_end = false
        assert_eq!(
            try_decode_http_chunked_complete_exact(b"4\r\nTEST\r\n0\r\n\r\n"),
            Some((b"TEST".to_vec(), true))
        );
        assert_eq!(
            try_decode_http_chunked_complete_exact(b"4\r\nTEST\r\n0\r\n\r\nEXTRA"),
            Some((b"TEST".to_vec(), false))
        );
    }

    #[test]
    fn test_chinese_and_custom_doh_bootstrap_ips_and_url_sanitization() {
        assert_eq!(
            hardcoded_bootstrap_ip("dns.alidns.com"),
            Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("doh.pub"),
            Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("dot.pub"),
            Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("sm2.doh.pub"),
            Some(IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("dns.pub"),
            Some(IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("doh.360.cn"),
            Some(IpAddr::V4(Ipv4Addr::new(101, 226, 4, 6)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("dns.sb"),
            Some(IpAddr::V4(Ipv4Addr::new(185, 222, 222, 222)))
        );
        assert_eq!(
            hardcoded_bootstrap_ip("dns.quad101.com"),
            Some(IpAddr::V4(Ipv4Addr::new(101, 101, 101, 101)))
        );

        // Copy-pasted URLs with NBSP / ZWSP / spaces must parse cleanly
        let (h1, p1, path1) =
            parse_doh_url("\u{00a0} https://dns.alidns.com/dns-query\u{200b} ").unwrap();
        assert_eq!(
            (h1.as_str(), p1, path1.as_str()),
            ("dns.alidns.com", 443, "/dns-query")
        );
        let (h2, p2, path2) = parse_doh_url("https://doh.pub\u{feff}/dns-query").unwrap();
        assert_eq!(
            (h2.as_str(), p2, path2.as_str()),
            ("doh.pub", 443, "/dns-query")
        );
    }

    #[tokio::test]
    #[ignore = "requires live internet access to AliDNS & DNSPod"]
    async fn live_verify_alidns_and_dnspod_forward_doh() {
        let cfg = Arc::new(crate::config::ConfigLock::new(Config::default()));
        let filter = FilterEngine::new();
        let stats = Stats::new();
        let ctx = DnsContext::new(cfg, filter, stats, 64);
        let q = make_query(0x7788, "example.com", QTYPE_A);
        for url in [
            "https://dns.alidns.com/dns-query",
            "https://doh.pub/dns-query",
        ] {
            let resp = ctx
                .forward_doh(&q, url, "1.1.1.1:53", None)
                .await
                .unwrap_or_else(|e| panic!("{} failed: {}", url, e));
            assert!(
                extract_first_a_record(&resp).is_some(),
                "{} returned no A record",
                url
            );
        }
    }

    #[test]
    fn test_dns_rebinding_protection_v4_v6_and_local_exemptions() {
        // Local/private domains are exempt
        assert!(is_local_or_private_domain("localhost"));
        assert!(is_local_or_private_domain("router.local"));
        assert!(is_local_or_private_domain("nas.lan"));
        assert!(is_local_or_private_domain("printer.home"));
        assert!(is_local_or_private_domain("corp.internal"));
        assert!(is_local_or_private_domain("singlelabel"));
        assert!(!is_local_or_private_domain("evil.rebind.example.com"));

        // Private IPv4 answer -> detected
        let q4 = make_query(0x1010, "rebind.example.com", QTYPE_A);
        let p4 = parse_dns_query(&q4).unwrap();
        let resp_private_v4 =
            build_synthetic_ip_response(&q4, &p4, Some(Ipv4Addr::new(192, 168, 1, 1)), None, 60);
        assert!(has_dns_rebinding_answer(&resp_private_v4));

        // Loopback IPv4 answer -> detected
        let resp_loop_v4 =
            build_synthetic_ip_response(&q4, &p4, Some(Ipv4Addr::new(127, 0, 0, 1)), None, 60);
        assert!(has_dns_rebinding_answer(&resp_loop_v4));

        // Public IPv4 answer -> allowed
        let resp_pub_v4 =
            build_synthetic_ip_response(&q4, &p4, Some(Ipv4Addr::new(93, 184, 216, 34)), None, 60);
        assert!(!has_dns_rebinding_answer(&resp_pub_v4));

        // Private IPv6 (fc00::/7, fe80::/10, ::1) -> detected; global 2001:4860:: -> allowed
        let q6 = make_query(0x2020, "rebind6.example.com", QTYPE_AAAA);
        let p6 = parse_dns_query(&q6).unwrap();
        let resp_ula = build_synthetic_ip_response(
            &q6,
            &p6,
            None,
            Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            60,
        );
        assert!(has_dns_rebinding_answer(&resp_ula));

        let resp_pub_v6 = build_synthetic_ip_response(
            &q6,
            &p6,
            None,
            Some(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 1, 0, 0, 0, 0)),
            60,
        );
        assert!(!has_dns_rebinding_answer(&resp_pub_v6));
    }

    #[tokio::test]
    async fn test_safesearch_synthesis_and_stats() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.safe_search_enabled = true;
        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let stats = Stats::new();
        let ctx = DnsContext::new(
            Arc::new(crate::config::ConfigLock::new(cfg)),
            filter,
            stats.clone(),
            64,
        );

        // Google A -> 216.239.38.120
        let q_g = make_query(0x3001, "www.google.com", QTYPE_A);
        let r_g = ctx.handle_query(&q_g, false).await.unwrap();
        assert_eq!(
            extract_first_a_record(&r_g),
            Some(IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120)))
        );

        // YouTube A -> 216.239.38.120
        let q_yt = make_query(0x3002, "m.youtube.com", QTYPE_A);
        let r_yt = ctx.handle_query(&q_yt, false).await.unwrap();
        assert_eq!(
            extract_first_a_record(&r_yt),
            Some(IpAddr::V4(Ipv4Addr::new(216, 239, 38, 120)))
        );

        // Bing A -> 204.79.197.220, AAAA -> NODATA (forces IPv4 SafeSearch VIP)
        let q_b = make_query(0x3003, "www.bing.com", QTYPE_A);
        let r_b = ctx.handle_query(&q_b, false).await.unwrap();
        assert_eq!(
            extract_first_a_record(&r_b),
            Some(IpAddr::V4(Ipv4Addr::new(204, 79, 197, 220)))
        );
        let q_b6 = make_query(0x3004, "www.bing.com", QTYPE_AAAA);
        let r_b6 = ctx.handle_query(&q_b6, false).await.unwrap();
        assert_eq!(u16::from_be_bytes([r_b6[6], r_b6[7]]), 0); // ANCOUNT=0 NODATA

        // DuckDuckGo A -> 52.149.247.1
        let q_ddg = make_query(0x3005, "duckduckgo.com", QTYPE_A);
        let r_ddg = ctx.handle_query(&q_ddg, false).await.unwrap();
        assert_eq!(
            extract_first_a_record(&r_ddg),
            Some(IpAddr::V4(Ipv4Addr::new(52, 149, 247, 1)))
        );

        // HTTPS (QTYPE=65) RR on SafeSearch domains -> NODATA so Chromium uses SafeSearch VIPs
        for (idx, dom) in [
            "www.google.com",
            "www.youtube.com",
            "www.bing.com",
            "duckduckgo.com",
        ]
        .iter()
        .enumerate()
        {
            let q_https = make_query(0x3100 + idx as u16, dom, QTYPE_HTTPS);
            let r_https = ctx.handle_query(&q_https, false).await.unwrap();
            assert_eq!(
                u16::from_be_bytes([r_https[2], r_https[3]]) & 0x000F,
                RCODE_NOERROR
            );
            assert_eq!(u16::from_be_bytes([r_https[6], r_https[7]]), 0); // ANCOUNT=0 NODATA
            assert_eq!(u16::from_be_bytes([r_https[8], r_https[9]]), 1); // NSCOUNT=1 SOA
        }

        // Logged as safesearch, NOT counted as ad-blocked
        let snap = stats.snapshot(5);
        assert_eq!(snap.dns_total, 9);
        assert_eq!(snap.dns_blocked, 0);
        let logs = stats.recent_logs(5);
        assert_eq!(logs[0].reason.as_deref(), Some("safesearch"));
    }

    #[tokio::test]
    async fn test_rebinding_ignores_null_ip_and_blocks_cached_private_ip() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.dns_rebinding_protection = true;
        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let stats = Stats::new();
        let ctx = DnsContext::new(
            Arc::new(crate::config::ConfigLock::new(cfg)),
            filter,
            stats.clone(),
            64,
        );

        // 0.0.0.0 and :: (upstream adblock null-IP responses) are NOT flagged as rebinding
        let q4 = make_query(0x4100, "adblock-upstream.example.com", QTYPE_A);
        let p4 = parse_dns_query(&q4).unwrap();
        let r_zero4 = build_synthetic_ip_response(&q4, &p4, Some(Ipv4Addr::UNSPECIFIED), None, 60);
        assert!(!has_dns_rebinding_answer(&r_zero4));

        let q6 = make_query(0x4101, "adblock-upstream.example.com", QTYPE_AAAA);
        let p6 = parse_dns_query(&q6).unwrap();
        let r_zero6 = build_synthetic_ip_response(&q6, &p6, None, Some(Ipv6Addr::UNSPECIFIED), 60);
        assert!(!has_dns_rebinding_answer(&r_zero6));

        // Seed cache with a private RFC1918 IP (simulating entry cached before protection was enabled)
        let q_reb = make_query(0x4102, "rebind-cached.example.com", QTYPE_A);
        let p_reb = parse_dns_query(&q_reb).unwrap();
        let r_priv = build_synthetic_ip_response(
            &q_reb,
            &p_reb,
            Some(Ipv4Addr::new(10, 0, 0, 5)),
            None,
            120,
        );
        {
            let mut guard = ctx.cache.lock().unwrap();
            guard.insert(
                CacheKey {
                    qname: "rebind-cached.example.com".into(),
                    qtype: QTYPE_A,
                    qclass: QCLASS_IN,
                    do_bit: false,
                    direct: false,
                },
                r_priv,
                120,
                Instant::now(),
            );
        }

        // Cache hit must be caught by DNS rebinding protection, blocked, and evicted
        let resp = ctx.handle_query(&q_reb, false).await.unwrap();
        assert_eq!(
            extract_first_a_record(&resp),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        let snap = stats.snapshot(5);
        assert_eq!(snap.dns_blocked, 1);
        assert_eq!(stats.recent_logs(1)[0].reason.as_deref(), Some("rebinding"));
        assert_eq!(ctx.cache.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn test_singleflight_coalescing_txid_rewrite_and_cleanup() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let stats = Stats::new();
        let ctx = DnsContext::new(
            Arc::new(crate::config::ConfigLock::new(cfg)),
            filter,
            stats.clone(),
            64,
        );

        let key = CacheKey {
            qname: "coalesce.example.com".into(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };

        // Simulate an in-flight leader in `ctx.inflight` with a Drop guard
        let (tx, _) = broadcast::channel(16);
        {
            let mut map = ctx.inflight.lock().unwrap();
            map.insert(key.clone(), tx.clone());
        }
        let guard = InflightGuard {
            map: &ctx.inflight,
            key: key.clone(),
        };

        // Concurrent follower queries for the same domain with distinct TXIDs
        let q_a = make_query(0xAAAA, "coalesce.example.com", QTYPE_A);
        let q_b = make_query(0xBBBB, "coalesce.example.com", QTYPE_A);
        let ctx_a = ctx.clone();
        let ctx_b = ctx.clone();
        let h_a = tokio::spawn(async move { ctx_a.handle_query(&q_a, false).await });
        let h_b = tokio::spawn(async move { ctx_b.handle_query(&q_b, false).await });

        // Yield briefly so both followers subscribe to `tx`
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Leader broadcasts a single upstream response (TXID 0x1111, IP 93.184.216.34)
        let q_leader = make_query(0x1111, "coalesce.example.com", QTYPE_A);
        let p_leader = parse_dns_query(&q_leader).unwrap();
        let leader_resp = build_synthetic_ip_response(
            &q_leader,
            &p_leader,
            Some(Ipv4Addr::new(93, 184, 216, 34)),
            None,
            120,
        );
        let _ = tx.send(Ok(leader_resp));
        drop(guard);

        let r_a = h_a.await.unwrap().unwrap();
        let r_b = h_b.await.unwrap().unwrap();
        assert_eq!(u16::from_be_bytes([r_a[0], r_a[1]]), 0xAAAA);
        assert_eq!(u16::from_be_bytes([r_b[0], r_b[1]]), 0xBBBB);
        assert_eq!(
            extract_first_a_record(&r_a),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
        assert_eq!(
            extract_first_a_record(&r_b),
            Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
        );
        // InflightGuard cleaned up the key
        assert!(ctx.inflight.lock().unwrap().is_empty());
    }

    #[test]
    fn test_proactive_hot_domain_prefetch_threshold() {
        let mut cache = DnsCache::new(4);
        let base = Instant::now();
        let q = make_query(0x8801, "hot.example.com", QTYPE_A);
        let p = parse_dns_query(&q).unwrap();
        let resp = build_blocked_response(&q, &p, "null_ip");
        let key = CacheKey {
            qname: "hot.example.com".into(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };

        // Insert with 100s TTL (hits=1). Threshold: hits >= 3 and remaining < 15s (15%).
        cache.insert(key.clone(), resp, 100, base);

        // Hit #2 at +90s (10% remaining, but hits == 2 < 3) -> should NOT prefetch
        let h2 = cache
            .get(&key, 0x8802, FLAG_RD, base + Duration::from_secs(90))
            .unwrap();
        assert!(!h2.needs_refresh);

        // Hit #3 at +50s (hits == 3 >= 3, but 50% remaining >= 15%) -> should NOT prefetch
        let h3 = cache
            .get(&key, 0x8803, FLAG_RD, base + Duration::from_secs(50))
            .unwrap();
        assert!(!h3.needs_refresh);

        // Hit #4 at +88s (hits == 4 >= 3 AND 12% remaining < 15%) -> triggers proactive prefetch!
        let h4 = cache
            .get(&key, 0x8804, FLAG_RD, base + Duration::from_secs(88))
            .unwrap();
        assert!(h4.needs_refresh);

        // Hit #5 at +89s (already refreshing) -> deduplicated, needs_refresh == false
        let h5 = cache
            .get(&key, 0x8805, FLAG_RD, base + Duration::from_secs(89))
            .unwrap();
        assert!(!h5.needs_refresh);
    }

    #[test]
    fn test_never_filtered_carrier_and_arpa_names() {
        assert!(is_never_filtered_name(
            "epdg.epc.mnc001.mcc240.pub.3gppnetwork.org"
        ));
        assert!(is_never_filtered_name("ims.mnc001.mcc240.3GPPNETWORK.org."));
        assert!(is_never_filtered_name("ipv4only.arpa"));
        assert!(is_never_filtered_name("1.0.168.192.in-addr.arpa"));
        assert!(!is_never_filtered_name("3gppnetwork.org.evil.com"));
        assert!(!is_never_filtered_name("ads.example.com"));
        assert!(!is_never_filtered_name("myarpa"));
    }

    #[test]
    fn test_known_doh_hosts() {
        assert!(is_known_doh_host("dns.google"));
        assert!(is_known_doh_host("DNS.Google."));
        assert!(is_known_doh_host("mozilla.cloudflare-dns.com"));
        assert!(is_known_doh_host("abc123.dns.nextdns.io"));
        assert!(!is_known_doh_host("google.com"));
        assert!(!is_known_doh_host("evilcloudflare-dns.com"));
        assert!(!is_known_doh_host("dns.google.evil.com"));
        assert!(!crate::config::Config::default().block_doh_bypass);
    }

    #[test]
    fn test_doh_canary_nxdomain() {
        assert!(is_doh_canary("use-application-dns.net"));
        assert!(is_doh_canary("USE-Application-DNS.net."));
        assert!(!is_doh_canary("x.use-application-dns.net"));
        assert!(!is_doh_canary("application-dns.net"));
        let q = make_query(9, "use-application-dns.net", QTYPE_A);
        let parsed = parse_dns_query(&q).unwrap();
        let r = build_blocked_response(&q, &parsed, "nxdomain");
        assert_eq!(u16::from_be_bytes([r[2], r[3]]) & 0x000F, RCODE_NXDOMAIN);
    }

    #[test]
    fn test_zero_response_ttls_blocked_a_and_soa() {
        let q = make_query(7, "ads.example.com", QTYPE_A);
        let parsed = parse_dns_query(&q).unwrap();
        let mut a = build_blocked_response(&q, &parsed, "null_ip");
        assert!(extract_response_ttl(&a).is_some());
        zero_response_ttls(&mut a);
        assert_eq!(extract_response_ttl(&a), None); // TTL 0 -> not cacheable
        let mut nx = build_blocked_response(&q, &parsed, "nxdomain");
        zero_response_ttls(&mut nx);
        assert_eq!(extract_response_ttl(&nx), None);
    }

    #[test]
    fn small_lru_evicts_least_recently_used() {
        let mut c = LruSmall::new(3);
        c.insert(1, "a");
        c.insert(2, "b");
        c.insert(3, "c");
        assert_eq!(c.get(&1), Some("a"));
        c.insert(4, "d");
        assert_eq!(c.get(&2), None, "least recently used evicted");
        assert_eq!(c.get(&1), Some("a"));
        assert_eq!(c.get(&3), Some("c"));
        c.insert(3, "c2");
        assert_eq!(c.map.len(), 3);
        c.remove(&3);
        assert_eq!(c.get(&3), None);
    }

    #[test]
    fn bootstrap_query_ids_are_random() {
        let ids: std::collections::HashSet<u16> = (0..64)
            .map(|_| {
                u16::from_be_bytes(build_simple_a_query("dns.example")[..2].try_into().unwrap())
            })
            .collect();
        assert!(ids.len() > 32, "{} distinct ids", ids.len());
    }

    fn wg_proxy(mode: &str) -> ProxyConfig {
        ProxyConfig {
            enabled: true,
            protocol: "wireguard".to_string(),
            route_dns: true,
            vpn_mode: mode.to_string(),
            vpn_include_uids: vec![10200],
            vpn_exclude_uids: vec![10189],
            ..Default::default()
        }
    }

    #[test]
    fn issue33_split_only_when_the_tunnel_carries_dns_and_some_apps_stay_out() {
        let p = wg_proxy("include");
        assert!(wg_dns_split(&p, true));
        assert!(!wg_dns_split(&p, false), "tunnel down");
        let mut q = p.clone();
        q.route_dns = false;
        assert!(
            !wg_dns_split(&q, true),
            "daemon DNS already outside the tunnel"
        );
        let mut q = wg_proxy("exclude");
        assert!(wg_dns_split(&q, true));
        q.vpn_exclude_uids.clear();
        assert!(
            !wg_dns_split(&q, true),
            "everything goes through the tunnel"
        );
        q.vpn_exclude_uids = vec![1];
        q.protocol = "socks5".to_string();
        assert!(!wg_dns_split(&q, true));
    }

    #[test]
    fn issue33_dns_route_follows_the_apps_routing() {
        let inc = wg_proxy("include");
        assert!(dns_route_direct(&inc, Some(10189)), "not included = direct");
        assert!(!dns_route_direct(&inc, Some(10200)), "included = tunnel");
        assert!(
            !dns_route_direct(&inc, Some(1_010_200)),
            "included, other user"
        );
        assert!(
            dns_route_direct(&inc, Some(1000)),
            "system uid outside include list"
        );
        assert!(
            !dns_route_direct(&inc, Some(0)),
            "root / netd: unknown app stays in tunnel"
        );
        assert!(!dns_route_direct(&inc, Some(1051)));
        assert!(!dns_route_direct(&inc, None));
        let exc = wg_proxy("exclude");
        assert!(dns_route_direct(&exc, Some(10189)), "excluded = direct");
        assert!(!dns_route_direct(&exc, Some(10200)));
        assert!(
            !dns_route_direct(&exc, Some(1000)),
            "system uid in exclude mode = tunnel"
        );
        // Several apps waiting on netd: direct only when all of them are.
        assert!(dns_route_direct_all(&inc, &[10189, 10300]));
        assert!(!dns_route_direct_all(&inc, &[10189, 10200]));
        assert!(!dns_route_direct_all(&inc, &[]));
    }

    #[tokio::test]
    async fn issue33_direct_route_has_its_own_pools_and_cache_keys() {
        assert!(!upstream_direct());
        assert_eq!(
            tls_pool_key("doh", "dns.example", 443, None),
            "doh:dns.example:443"
        );
        let (key, inner) = with_upstream_route(true, async {
            let k = tls_pool_key("doh", "dns.example", 443, None);
            let inner = tokio::spawn(with_upstream_route(upstream_direct(), async {
                upstream_direct()
            }))
            .await
            .unwrap();
            (k, inner)
        })
        .await;
        assert_eq!(key, "doh:dns.example:443:direct");
        assert!(inner, "spawned work keeps the route");
        assert!(!upstream_direct());
        let mut cache = DnsCache::new(8);
        let base = CacheKey {
            qname: Arc::from("example.com"),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
            do_bit: false,
            direct: false,
        };
        let direct = CacheKey {
            direct: true,
            ..base.clone()
        };
        assert_ne!(base, direct);
        let q = make_query(0x0001, "example.com", QTYPE_A);
        let resp = build_blocked_response(&q, &parse_dns_query(&q).unwrap(), "null_ip");
        let now = Instant::now();
        cache.insert(base.clone(), resp, 60, now);
        assert!(cache.get(&base, 1, 0x0100, now).is_some());
        assert!(
            cache.get(&direct, 1, 0x0100, now).is_none(),
            "routes never share answers"
        );
    }

    #[test]
    fn test_parse_proc_net_udp_uid() {
        let sample = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  12: 0100007F:9F1A 00000000:0000 07 00000000:00000000 00:00000000 00000000 10189        0 12345 2 0000000000000000 0
  13: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 12346 2 0000000000000000 0
";
        assert_eq!(parse_proc_net_udp_uid(sample, ":9F1A"), Some(10189));
        assert_eq!(parse_proc_net_udp_uid(sample, ":0035"), Some(0));
        assert_eq!(parse_proc_net_udp_uid(sample, ":FFFF"), None);
        // Same port, two owners (another address): the sender is unknown.
        let two = format!(
            "{}  14: 0A000005:9F1A 00000000:0000 07 00000000:00000000 00:00000000 00000000 10200        0 12347 2 0000000000000000 0\n",
            sample
        );
        assert_eq!(parse_proc_net_udp_uid(&two, ":9F1A"), None);
        assert_eq!(parse_proc_net_udp_uid(&two, ":0035"), Some(0));
    }

    #[tokio::test]
    async fn test_https_svcb_nodata_when_mitm_enabled() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.custom_block.push("blocked.example.com".to_string());
        cfg.dns_block_mode = "nxdomain".to_string();
        cfg.https_mitm_enabled = true;

        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let stats = Stats::new();
        let ctx = DnsContext::new(
            Arc::new(crate::config::ConfigLock::new(cfg)),
            filter,
            stats,
            64,
        );

        // Allowed domain HTTPS (65) with EDNS0 over UDP -> NOERROR, ANCOUNT=0, NSCOUNT=1, ARCOUNT=1
        let mut q_https = make_query(0x5001, "smailpro.com", QTYPE_HTTPS);
        q_https[10] = 0;
        q_https[11] = 1;
        q_https.push(0x00);
        q_https.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        q_https.extend_from_slice(&1232u16.to_be_bytes());
        q_https.extend_from_slice(&0u32.to_be_bytes());
        q_https.extend_from_slice(&0u16.to_be_bytes());

        let r_https = ctx.handle_query(&q_https, false).await.unwrap();
        assert_eq!(u16::from_be_bytes([r_https[0], r_https[1]]), 0x5001);
        assert_eq!(
            u16::from_be_bytes([r_https[2], r_https[3]]) & 0x000F,
            RCODE_NOERROR
        );
        assert_eq!(u16::from_be_bytes([r_https[6], r_https[7]]), 0); // ANCOUNT=0
        assert_eq!(u16::from_be_bytes([r_https[8], r_https[9]]), 1); // NSCOUNT=1 (SOA)
        assert_eq!(u16::from_be_bytes([r_https[10], r_https[11]]), 1); // ARCOUNT=1 (EDNS0)

        // Allowed domain SVCB (64) over TCP -> NOERROR, ANCOUNT=0, NSCOUNT=1
        let q_svcb = make_query(0x5002, "smailpro.com", QTYPE_SVCB);
        let r_svcb = ctx.handle_query(&q_svcb, true).await.unwrap();
        assert_eq!(u16::from_be_bytes([r_svcb[0], r_svcb[1]]), 0x5002);
        assert_eq!(
            u16::from_be_bytes([r_svcb[2], r_svcb[3]]) & 0x000F,
            RCODE_NOERROR
        );
        assert_eq!(u16::from_be_bytes([r_svcb[6], r_svcb[7]]), 0); // ANCOUNT=0
        assert_eq!(u16::from_be_bytes([r_svcb[8], r_svcb[9]]), 1); // NSCOUNT=1 (SOA)

        // Blocked domain still respects dns_block_mode (NXDOMAIN) before step 1c
        let q_blk = make_query(0x5003, "blocked.example.com", QTYPE_HTTPS);
        let r_blk = ctx.handle_query(&q_blk, false).await.unwrap();
        assert_eq!(
            u16::from_be_bytes([r_blk[2], r_blk[3]]) & 0x000F,
            RCODE_NXDOMAIN
        );
    }

    /// The DNS path's config copy is reused while the config is unchanged and rebuilt after
    /// every write (DN-13).
    #[tokio::test]
    async fn dns_snapshot_follows_config_writes() {
        let mut cfg = Config::default();
        cfg.filter_lists.clear();
        cfg.excluded_uids = vec![10_123, 110_123, 10_050];
        cfg.dns_direct_uids = vec![10_050, 10_200];
        let filter = FilterEngine::new();
        filter.load_from_disk(&cfg);
        let shared = Arc::new(crate::config::ConfigLock::new(cfg));
        let ctx = DnsContext::new(shared.clone(), filter, Stats::new(), 32);
        let a = ctx.snapshot().await;
        assert_eq!(a.bypass_apps, vec![10_050, 10_123, 10_200]);
        assert!(a.is_bypassed(1_010_200) && !a.is_bypassed(10_201) && !a.is_bypassed(50));
        let b = ctx.snapshot().await;
        assert!(Arc::ptr_eq(&a, &b));
        let before = shared.revision();
        shared.write().await.strict_encrypted_dns = true;
        assert_ne!(shared.revision(), before);
        let c = ctx.snapshot().await;
        assert!(!Arc::ptr_eq(&a, &c));
        assert!(c.strict_encrypted_dns);
        shared.write().await.enabled = false;
        let d = ctx.snapshot().await;
        assert!(!d.enabled && d.bypass_apps.is_empty() && d.app_block_mode == "null_ip");
    }
}

#[cfg(test)]
#[path = "dns_netqa_tests.rs"]
mod netqa_tests;

#[cfg(test)]
#[path = "dns_review_fix_tests.rs"]
mod review_fix_tests;

//! Owner UID of a local socket, found by its exact address tuple.
//!
//! A connection redirected to one of our listeners is attributed to the app whose socket
//! has `local == peer` (the address we see the connection coming from) and
//! `remote == original destination`. Matching the local port alone is not enough: Linux
//! lets sockets share a local port when the rest of the tuple differs.
//!
//! TCP lookups ask the kernel first (`NETLINK_SOCK_DIAG`, an exact hash lookup that returns
//! one socket) and fall back to an exact-tuple scan of `/proc/net/tcp{,6}`. UDP lookups use
//! `/proc/net/udp{,6}` (local address exact, remote exact or unconnected).
//!
//! The plain functions block (a netlink round trip or a `/proc` read): call the `*_async`
//! variants from async code, and never while holding a lock that the hot path needs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Kernel TCP states a live client socket can be in. LISTEN, TIME_WAIT, CLOSE and the
/// request-socket states (SYN_RECV, NEW_SYN_RECV) never belong to an app's live socket and
/// are reported with uid 0, so they are skipped.
const LIVE_TCP_STATES: [u8; 7] = [1, 2, 4, 5, 8, 9, 11];

/// UID of the TCP socket whose local address is `local` and remote address is `remote`.
/// IPv4 and v4-mapped IPv6 addresses are treated alike (Android apps often use dual-stack
/// sockets for IPv4). `None` when no live socket, or more than one owner, matches.
/// Blocking.
pub fn tcp_uid(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    let (local, remote) = normalize_pair(local, remote)?;
    // Not found (e.g. a socket bound to a device, which the exact lookup skips, or a kernel
    // without inet_diag) or netlink not usable here: the `/proc` scan decides.
    if let Ok(Some(uid)) = netlink_tcp_uid(local, remote) {
        return Some(uid);
    }
    proc_tcp_uid(local, remote)
}

/// [`tcp_uid`] on the blocking pool.
pub async fn tcp_uid_async(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    tokio::task::spawn_blocking(move || tcp_uid(local, remote))
        .await
        .ok()
        .flatten()
}

/// UID of the UDP socket bound to `local`. A socket connected to `remote` wins (with `remote`
/// unknown, any one socket bound exactly to `local`); otherwise an unconnected socket on `local`
/// (or on the wildcard address with that port) counts.
/// `None` when nothing or more than one owner matches. Blocking.
#[allow(dead_code)] // shared helper for DNS attribution
pub fn udp_uid(local: SocketAddr, remote: Option<SocketAddr>) -> Option<u32> {
    let local = normalize(local);
    let remote = remote.map(normalize);
    let read = |p: &str| std::fs::read_to_string(p).ok();
    if local.is_ipv4() {
        if let Some(c) = read("/proc/net/udp") {
            if let Some(uid) = udp_uid_in(&c, local, remote, false) {
                return Some(uid);
            }
        }
    }
    let c = read("/proc/net/udp6")?;
    udp_uid_in(&c, local, remote, true)
}

/// [`udp_uid`] on the blocking pool.
#[allow(dead_code)] // shared helper for DNS attribution
pub async fn udp_uid_async(local: SocketAddr, remote: Option<SocketAddr>) -> Option<u32> {
    tokio::task::spawn_blocking(move || udp_uid(local, remote))
        .await
        .ok()
        .flatten()
}

/// v4-mapped IPv6 becomes plain IPv4.
pub fn normalize(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), a.port()),
            None => a,
        },
        IpAddr::V4(_) => a,
    }
}

fn normalize_pair(local: SocketAddr, remote: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
    let (l, r) = (normalize(local), normalize(remote));
    (l.is_ipv4() == r.is_ipv4()).then_some((l, r))
}

fn v4_mapped(a: SocketAddr) -> SocketAddr {
    match a.ip() {
        IpAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.to_ipv6_mapped()), a.port()),
        IpAddr::V6(_) => a,
    }
}

// ---------------------------------------------------------------------------------------
// /proc/net scan
// ---------------------------------------------------------------------------------------

/// `addr:port` the way `/proc/net/{tcp,udp}{,6}` prints it (32-bit words in host order).
pub fn proc_net_addr_hex(addr: SocketAddr) -> String {
    match addr.ip() {
        IpAddr::V4(v4) => format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(v4.octets()),
            addr.port()
        ),
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut s = String::with_capacity(37);
            for w in o.as_chunks::<4>().0 {
                s.push_str(&format!(
                    "{:08X}",
                    u32::from_ne_bytes([w[0], w[1], w[2], w[3]])
                ));
            }
            s.push_str(&format!(":{:04X}", addr.port()));
            s
        }
    }
}

fn proc_tcp_uid(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    if local.is_ipv4() {
        if let Ok(c) = std::fs::read_to_string("/proc/net/tcp") {
            let hit = proc_tcp_uid_in(&c, &proc_net_addr_hex(local), &proc_net_addr_hex(remote));
            if hit.is_some() {
                return hit;
            }
        }
        let c = std::fs::read_to_string("/proc/net/tcp6").ok()?;
        return proc_tcp_uid_in(
            &c,
            &proc_net_addr_hex(v4_mapped(local)),
            &proc_net_addr_hex(v4_mapped(remote)),
        );
    }
    let c = std::fs::read_to_string("/proc/net/tcp6").ok()?;
    proc_tcp_uid_in(&c, &proc_net_addr_hex(local), &proc_net_addr_hex(remote))
}

/// Exact-tuple match over a `/proc/net/tcp{,6}` table. Only live states and rows with a
/// socket inode count; two different owners for one tuple means "unknown".
pub(crate) fn proc_tcp_uid_in(content: &str, local_hex: &str, remote_hex: &str) -> Option<u32> {
    let mut found: Option<u32> = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().take(10).collect();
        if cols.len() < 10 {
            continue;
        }
        let (local, rem, st, uid_s, inode) = (cols[1], cols[2], cols[3], cols[7], cols[9]);
        if !local.eq_ignore_ascii_case(local_hex) || !rem.eq_ignore_ascii_case(remote_hex) {
            continue;
        }
        let live = u8::from_str_radix(st, 16).is_ok_and(|s| LIVE_TCP_STATES.contains(&s));
        if !live || inode == "0" {
            continue;
        }
        let Ok(uid) = uid_s.parse::<u32>() else {
            continue;
        };
        match found {
            Some(prev) if prev != uid => return None,
            _ => found = Some(uid),
        }
    }
    found
}

/// UDP match over a `/proc/net/udp{,6}` table (see [`udp_uid`]).
pub(crate) fn udp_uid_in(
    content: &str,
    local: SocketAddr,
    remote: Option<SocketAddr>,
    v6_table: bool,
) -> Option<u32> {
    let conv = |a: SocketAddr| if v6_table { v4_mapped(a) } else { a };
    if !v6_table && local.is_ipv6() {
        return None;
    }
    let local_hex = proc_net_addr_hex(conv(local));
    let any_ip = if v6_table {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    };
    let wildcard_hex = proc_net_addr_hex(SocketAddr::new(any_ip, local.port()));
    let unconnected_hex = proc_net_addr_hex(SocketAddr::new(any_ip, 0));
    let remote_hex = remote.map(|r| proc_net_addr_hex(conv(r)));
    // Best match per tier: 0 connected to `remote`, 1 unconnected on `local`, 2 wildcard.
    let mut tiers: [Option<Option<u32>>; 3] = [None, None, None];
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().take(10).collect();
        if cols.len() < 10 || cols[9] == "0" {
            continue;
        }
        let (l, r) = (cols[1], cols[2]);
        let Ok(uid) = cols[7].parse::<u32>() else {
            continue;
        };
        let tier = if l.eq_ignore_ascii_case(&local_hex) {
            if remote_hex
                .as_deref()
                .is_some_and(|rh| r.eq_ignore_ascii_case(rh))
            {
                0
            } else if remote_hex.is_none() || r.eq_ignore_ascii_case(&unconnected_hex) {
                1
            } else {
                continue;
            }
        } else if l.eq_ignore_ascii_case(&wildcard_hex) && r.eq_ignore_ascii_case(&unconnected_hex)
        {
            2
        } else {
            continue;
        };
        tiers[tier] = match tiers[tier] {
            None => Some(Some(uid)),
            Some(Some(prev)) if prev == uid => Some(Some(prev)),
            // Ambiguous within this tier.
            _ => Some(None),
        };
    }
    tiers.into_iter().flatten().next().flatten()
}

// ---------------------------------------------------------------------------------------
// NETLINK_SOCK_DIAG exact lookup
// ---------------------------------------------------------------------------------------

const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_HDR_LEN: usize = 16;
const INET_DIAG_REQ_V2_LEN: usize = 56;
const INET_DIAG_MSG_LEN: usize = 72;
const NETLINK_TIMEOUT: Duration = Duration::from_millis(250);

/// Request bytes for an exact lookup of the TCP socket `local` → `remote` (both IPv4 or
/// both IPv6; v4-mapped already folded to IPv4).
pub(crate) fn build_diag_request(local: SocketAddr, remote: SocketAddr, seq: u32) -> Vec<u8> {
    let total = NLMSG_HDR_LEN + INET_DIAG_REQ_V2_LEN;
    let mut b = Vec::with_capacity(total);
    b.extend_from_slice(&(total as u32).to_ne_bytes());
    b.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    b.extend_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    b.extend_from_slice(&seq.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    let family = if local.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    b.push(family as u8);
    b.push(libc::IPPROTO_TCP as u8);
    b.push(0); // idiag_ext
    b.push(0); // pad
    b.extend_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states: all
    b.extend_from_slice(&local.port().to_be_bytes());
    b.extend_from_slice(&remote.port().to_be_bytes());
    b.extend_from_slice(&addr16(local.ip()));
    b.extend_from_slice(&addr16(remote.ip()));
    b.extend_from_slice(&0u32.to_ne_bytes()); // idiag_if
    b.extend_from_slice(&u32::MAX.to_ne_bytes()); // cookie: INET_DIAG_NOCOOKIE
    b.extend_from_slice(&u32::MAX.to_ne_bytes());
    debug_assert_eq!(b.len(), total);
    b
}

fn addr16(ip: IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => out[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out = v6.octets(),
    }
    out
}

/// Outcome of parsing the kernel's answer.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DiagReply {
    /// A socket with that tuple; its state and owner.
    Found { state: u8, uid: u32 },
    /// An error message (negative errno, e.g. -ENOENT).
    Error(i32),
    /// Nothing usable for our sequence number.
    Unknown,
}

/// Parses the reply datagram(s) to request `seq`, checking that the socket returned is the
/// one asked for.
pub(crate) fn parse_diag_reply(
    buf: &[u8],
    seq: u32,
    local: SocketAddr,
    remote: SocketAddr,
) -> DiagReply {
    let mut off = 0usize;
    while off + NLMSG_HDR_LEN <= buf.len() {
        let h = &buf[off..];
        let len = u32::from_ne_bytes([h[0], h[1], h[2], h[3]]) as usize;
        if len < NLMSG_HDR_LEN || off + len > buf.len() {
            break;
        }
        let ty = u16::from_ne_bytes([h[4], h[5]]);
        let mseq = u32::from_ne_bytes([h[8], h[9], h[10], h[11]]);
        let body = &h[NLMSG_HDR_LEN..len];
        if mseq == seq {
            if ty == NLMSG_ERROR && body.len() >= 4 {
                let err = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                if err != 0 {
                    return DiagReply::Error(err);
                }
            } else if ty == SOCK_DIAG_BY_FAMILY && body.len() >= INET_DIAG_MSG_LEN {
                let id = &body[4..52];
                let sport = u16::from_be_bytes([id[0], id[1]]);
                let dport = u16::from_be_bytes([id[2], id[3]]);
                let alen = if local.is_ipv4() { 4 } else { 16 };
                let src_ok = id[4..4 + alen] == addr16(local.ip())[..alen];
                let dst_ok = id[20..20 + alen] == addr16(remote.ip())[..alen];
                if sport == local.port() && dport == remote.port() && src_ok && dst_ok {
                    let uid = u32::from_ne_bytes([body[64], body[65], body[66], body[67]]);
                    return DiagReply::Found {
                        state: body[1],
                        uid,
                    };
                }
                return DiagReply::Unknown;
            }
        }
        // Messages are 4-byte aligned.
        off += (len + 3) & !3;
    }
    DiagReply::Unknown
}

/// `Ok(Some(uid))` for a live socket, `Ok(None)` when the kernel has no live socket with
/// that tuple, `Err` when netlink could not be used.
fn netlink_tcp_uid(local: SocketAddr, remote: SocketAddr) -> std::io::Result<Option<u32>> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    // SAFETY: plain socket call; the descriptor is owned by `fd` right away.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, valid descriptor nobody else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: NETLINK_TIMEOUT.as_micros() as libc::suseconds_t,
    };
    // SAFETY: valid fd and a correctly sized option value.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    static SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let req = build_diag_request(local, remote, seq);
    // SAFETY: a zeroed sockaddr_nl with pid 0 addresses the kernel.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: `req` and `sa` outlive the call; lengths match.
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut buf = [0u8; 8192];
    // A couple of reads at most: the answer is one message (or one error).
    for _ in 0..4 {
        // SAFETY: `buf` is valid for `buf.len()` bytes.
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        match parse_diag_reply(&buf[..n as usize], seq, local, remote) {
            DiagReply::Found { state, uid } => {
                return Ok(LIVE_TCP_STATES.contains(&state).then_some(uid));
            }
            DiagReply::Error(e) if e == -libc::ENOENT => return Ok(None),
            DiagReply::Error(e) => return Err(std::io::Error::from_raw_os_error(-e)),
            DiagReply::Unknown => continue,
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "no sock_diag answer",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn my_uid() -> u32 {
        // SAFETY: getuid has no failure mode.
        unsafe { libc::getuid() }
    }

    const HDR: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";

    fn row(local: SocketAddr, remote: SocketAddr, st: &str, uid: u32, inode: u32) -> String {
        format!(
            "   0: {} {} {} 00000000:00000000 00:00000000 00000000 {:>5}        0 {} 1 0000000000000000 20 4 30 10 -1\n",
            proc_net_addr_hex(local),
            proc_net_addr_hex(remote),
            st,
            uid,
            inode
        )
    }

    #[test]
    fn proc_scan_matches_the_full_tuple_not_the_local_port() {
        // Two sockets share local port 41234 with different destinations (legal on Linux).
        let a_local = sa("10.0.0.5:41234");
        let table = format!(
            "{HDR}{}{}",
            row(a_local, sa("1.1.1.1:443"), "01", 10150, 11),
            row(a_local, sa("2.2.2.2:443"), "01", 10200, 12)
        );
        let l = proc_net_addr_hex(a_local);
        assert_eq!(
            proc_tcp_uid_in(&table, &l, &proc_net_addr_hex(sa("2.2.2.2:443"))),
            Some(10200)
        );
        assert_eq!(
            proc_tcp_uid_in(&table, &l, &proc_net_addr_hex(sa("1.1.1.1:443"))),
            Some(10150)
        );
        assert_eq!(
            proc_tcp_uid_in(&table, &l, &proc_net_addr_hex(sa("3.3.3.3:443"))),
            None
        );
    }

    #[test]
    fn proc_scan_skips_dead_states_orphans_and_ambiguity() {
        let (l, r) = (sa("10.0.0.5:5000"), sa("9.9.9.9:443"));
        let (lh, rh) = (proc_net_addr_hex(l), proc_net_addr_hex(r));
        for st in ["06", "0A", "07", "03", "0C"] {
            let t = format!("{HDR}{}", row(l, r, st, 10150, 5));
            assert_eq!(proc_tcp_uid_in(&t, &lh, &rh), None, "state {st}");
        }
        let orphan = format!("{HDR}{}", row(l, r, "01", 0, 0));
        assert_eq!(proc_tcp_uid_in(&orphan, &lh, &rh), None);
        let half_closed = format!("{HDR}{}", row(l, r, "04", 10150, 5));
        assert_eq!(proc_tcp_uid_in(&half_closed, &lh, &rh), Some(10150));
        let ambiguous = format!(
            "{HDR}{}{}",
            row(l, r, "01", 10150, 5),
            row(l, r, "01", 10151, 6)
        );
        assert_eq!(proc_tcp_uid_in(&ambiguous, &lh, &rh), None);
    }

    #[test]
    fn mapped_addresses_fold_to_ipv4() {
        let m = sa("[::ffff:10.0.0.5]:41234");
        assert_eq!(normalize(m), sa("10.0.0.5:41234"));
        assert!(normalize_pair(m, sa("1.1.1.1:443")).is_some());
        assert!(normalize_pair(sa("[2001:db8::1]:5"), sa("1.1.1.1:443")).is_none());
        assert_eq!(
            proc_net_addr_hex(v4_mapped(sa("127.0.0.1:80"))),
            proc_net_addr_hex(sa("[::ffff:127.0.0.1]:80"))
        );
    }

    #[test]
    fn udp_prefers_connected_then_unconnected_then_wildcard() {
        let l = sa("10.0.0.5:5353");
        let r = sa("8.8.8.8:53");
        let any = sa("0.0.0.0:0");
        let t = format!(
            "{HDR}{}{}{}",
            row(sa("0.0.0.0:5353"), any, "07", 1000, 1),
            row(l, any, "07", 10100, 2),
            row(l, r, "01", 10200, 3)
        );
        assert_eq!(udp_uid_in(&t, l, Some(r), false), Some(10200));
        assert_eq!(
            udp_uid_in(&t, l, Some(sa("1.1.1.1:53")), false),
            Some(10100)
        );
        let t2 = format!("{HDR}{}", row(sa("0.0.0.0:5353"), any, "07", 1000, 1));
        assert_eq!(udp_uid_in(&t2, l, None, false), Some(1000));
        // Same local port, other local address, connected elsewhere: not ours.
        let t3 = format!("{HDR}{}", row(sa("10.0.0.6:5353"), r, "01", 10300, 4));
        assert_eq!(udp_uid_in(&t3, l, Some(r), false), None);
        // Remote unknown: a socket bound exactly to `local` counts, connected or not.
        assert_eq!(
            udp_uid_in(&t, l, None, false),
            None,
            "two owners on `local`"
        );
        let t4 = format!(
            "{HDR}{}{}",
            row(sa("0.0.0.0:5353"), any, "07", 1000, 1),
            row(l, r, "01", 10200, 3)
        );
        assert_eq!(udp_uid_in(&t4, l, None, false), Some(10200));
        let t5 = format!(
            "{HDR}{}{}",
            row(l, r, "01", 10200, 3),
            row(l, sa("1.1.1.1:53"), "01", 10300, 5)
        );
        assert_eq!(udp_uid_in(&t5, l, None, false), None, "ambiguous");
    }

    #[test]
    fn diag_request_layout_and_reply_parsing() {
        let (l, r) = (sa("10.0.0.5:41234"), sa("1.1.1.1:443"));
        let req = build_diag_request(l, r, 7);
        assert_eq!(req.len(), 72);
        assert_eq!(u16::from_ne_bytes([req[4], req[5]]), SOCK_DIAG_BY_FAMILY);
        assert_eq!(req[16], libc::AF_INET as u8);
        assert_eq!(req[17], libc::IPPROTO_TCP as u8);
        assert_eq!(&req[24..26], &41234u16.to_be_bytes());
        assert_eq!(&req[26..28], &443u16.to_be_bytes());
        assert_eq!(&req[28..32], &[10, 0, 0, 5]);
        assert_eq!(&req[44..48], &[1, 1, 1, 1]);

        // Build a reply: header + inet_diag_msg echoing the id.
        let mut msg = vec![0u8; NLMSG_HDR_LEN + INET_DIAG_MSG_LEN];
        let len = msg.len() as u32;
        msg[0..4].copy_from_slice(&len.to_ne_bytes());
        msg[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        msg[8..12].copy_from_slice(&7u32.to_ne_bytes());
        msg[16] = libc::AF_INET as u8;
        msg[17] = 1;
        msg[20..68].copy_from_slice(&req[24..72]);
        msg[16 + 64..16 + 68].copy_from_slice(&10150u32.to_ne_bytes());
        assert_eq!(
            parse_diag_reply(&msg, 7, l, r),
            DiagReply::Found {
                state: 1,
                uid: 10150
            }
        );
        assert_eq!(parse_diag_reply(&msg, 8, l, r), DiagReply::Unknown);
        // A socket other than the one asked for is never accepted.
        assert_eq!(
            parse_diag_reply(&msg, 7, l, sa("1.1.1.2:443")),
            DiagReply::Unknown
        );

        let mut err = vec![0u8; 36];
        err[0..4].copy_from_slice(&36u32.to_ne_bytes());
        err[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        err[8..12].copy_from_slice(&7u32.to_ne_bytes());
        err[16..20].copy_from_slice(&(-libc::ENOENT).to_ne_bytes());
        assert_eq!(
            parse_diag_reply(&err, 7, l, r),
            DiagReply::Error(-libc::ENOENT)
        );
        assert_eq!(parse_diag_reply(&err[..10], 7, l, r), DiagReply::Unknown);
    }

    #[test]
    fn live_loopback_connection_is_attributed_to_its_owner() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(server).unwrap();
        let (_accepted, peer) = listener.accept().unwrap();
        assert_eq!(peer, client.local_addr().unwrap());
        // Neither netlink nor /proc may exist in every build sandbox: then nothing is found,
        // which must never be a wrong uid.
        match tcp_uid(peer, server) {
            Some(uid) => assert_eq!(uid, my_uid()),
            None => eprintln!("socket lookup unavailable here; skipped"),
        }
        // Kernels without inet_diag answer ENOENT for everything (`Ok(None)`); a kernel that
        // finds the socket must name its real owner.
        if let Ok(Some(uid)) = netlink_tcp_uid(peer, server) {
            assert_eq!(uid, my_uid());
            // Same local port, other remote: no such socket.
            let other = SocketAddr::new(server.ip(), server.port().wrapping_add(1).max(1));
            assert_eq!(netlink_tcp_uid(peer, other).unwrap_or(None), None);
        }
        if std::path::Path::new("/proc/net/tcp").exists() {
            assert_eq!(proc_tcp_uid(peer, server), Some(my_uid()));
        }
        let unused = sa("127.0.0.1:1");
        assert_eq!(tcp_uid(unused, server), None);
    }

    #[tokio::test]
    async fn async_variant_runs_off_the_runtime() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(server).unwrap();
        let local = client.local_addr().unwrap();
        if let Some(uid) = tcp_uid_async(local, server).await {
            assert_eq!(uid, my_uid());
        }
        assert_eq!(tcp_uid_async(sa("127.0.0.1:1"), server).await, None);
    }
}

//! Per-app attribution of DNS queries that Android's resolver (netd) forwards on an app's behalf.
//!
//! On modern Android every app DNS lookup (bionic `getaddrinfo`, `InetAddress`, `DnsResolver`)
//! is sent by netd from its own socket, owned by root and tagged as AID_DNS. iptables
//! `--uid-owner` therefore never sees the app, so the per-app Bypass list cannot skip DNS
//! filtering at the firewall layer (GitHub issue #14).
//!
//! What *is* visible: while netd works on a lookup, the requesting app stays connected to
//! netd's `/dev/socket/dnsproxyd` stream socket. A NETLINK_SOCK_DIAG dump of established
//! AF_UNIX sockets (with peer inode and owner UID) tells us exactly which apps have a lookup
//! in progress at the moment a forwarded query reaches the IHateAds resolver.

use std::collections::HashMap;

const NETLINK_SOCK_DIAG: libc::c_int = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;

const TCP_ESTABLISHED: u32 = 1;
const UDIAG_SHOW_NAME: u32 = 0x01;
const UDIAG_SHOW_PEER: u32 = 0x04;
const UDIAG_SHOW_UID: u32 = 0x40;

const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_PEER: u16 = 2;
const UNIX_DIAG_UID: u16 = 7;

/// Android system UIDs netd uses for forwarded lookups.
pub const AID_ROOT: u32 = 0;
pub const AID_DNS: u32 = 1051;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct UnixSock {
    pub ino: u32,
    pub name: Option<String>,
    pub peer: Option<u32>,
    pub uid: Option<u32>,
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Where a netlink dump stands after one buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpState {
    /// More messages follow.
    More,
    /// The dump ended normally (`NLMSG_DONE`).
    Done,
    /// The kernel refused the dump (`NLMSG_ERROR`) or a message was cut: the table is unknown.
    Failed,
}

/// Parse a buffer of netlink messages carrying `unix_diag_msg` records into `out`.
pub fn parse_unix_diag(buf: &[u8], out: &mut Vec<UnixSock>) -> DumpState {
    let mut pos = 0usize;
    while pos + 16 <= buf.len() {
        let len = u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        let ty = u16::from_ne_bytes([buf[pos + 4], buf[pos + 5]]);
        if len < 16 || pos + len > buf.len() {
            return DumpState::Failed;
        }
        if ty == NLMSG_DONE {
            return DumpState::Done;
        }
        if ty == NLMSG_ERROR {
            // `struct nlmsgerr { int error; ... }`: 0 is a plain acknowledgement.
            let err = buf
                .get(pos + 16..pos + 20)
                .map(|e| i32::from_ne_bytes([e[0], e[1], e[2], e[3]]))
                .unwrap_or(-1);
            return if err == 0 {
                DumpState::Done
            } else {
                DumpState::Failed
            };
        }
        if ty == SOCK_DIAG_BY_FAMILY {
            let body = &buf[pos + 16..pos + len];
            // struct unix_diag_msg { u8 family, type, state, pad; u32 ino; u32 cookie[2]; }
            if body.len() >= 16 {
                let mut s = UnixSock {
                    ino: u32::from_ne_bytes([body[4], body[5], body[6], body[7]]),
                    ..Default::default()
                };
                let mut a = 16usize;
                while a + 4 <= body.len() {
                    let alen = u16::from_ne_bytes([body[a], body[a + 1]]) as usize;
                    let aty = u16::from_ne_bytes([body[a + 2], body[a + 3]]) & 0x3fff;
                    if alen < 4 || a + alen > body.len() {
                        break;
                    }
                    let data = &body[a + 4..a + alen];
                    match aty {
                        UNIX_DIAG_NAME => {
                            let trimmed: Vec<u8> =
                                data.iter().copied().take_while(|b| *b != 0).collect();
                            if !trimmed.is_empty() {
                                s.name = Some(String::from_utf8_lossy(&trimmed).into_owned());
                            }
                        }
                        UNIX_DIAG_PEER if data.len() >= 4 => {
                            s.peer = Some(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]));
                        }
                        UNIX_DIAG_UID if data.len() >= 4 => {
                            s.uid = Some(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]));
                        }
                        _ => {}
                    }
                    a += align4(alen);
                }
                out.push(s);
            }
        }
        pos += align4(len);
    }
    DumpState::More
}

/// From a socket table, the owner UIDs of clients currently connected to netd's DNS proxy
/// socket(s) (`/dev/socket/dnsproxyd`, and OEM variants such as `oplus_dnsproxyd`).
pub fn dnsproxyd_client_uids(socks: &[UnixSock]) -> Vec<u32> {
    let by_ino: HashMap<u32, &UnixSock> = socks.iter().map(|s| (s.ino, s)).collect();
    let mut uids: Vec<u32> = Vec::new();
    for s in socks {
        let is_proxy = s
            .name
            .as_deref()
            .map(|n| n.starts_with("/dev/socket/") && n.ends_with("dnsproxyd"))
            .unwrap_or(false);
        if !is_proxy {
            continue;
        }
        let Some(peer) = s.peer else { continue };
        if let Some(client) = by_ino.get(&peer) {
            if let Some(uid) = client.uid {
                if !uids.contains(&uid) {
                    uids.push(uid);
                }
            }
        }
    }
    uids
}

/// Dump established AF_UNIX sockets via NETLINK_SOCK_DIAG. `None` on any error.
fn dump_unix_established() -> Option<Vec<UnixSock>> {
    // SAFETY: the block only makes libc calls on fds and structs owned here: `socket` has no preconditions (its return is checked), the netlink message is fully initialised and the buffers are sized and owned.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_SOCK_DIAG,
        );
        if fd < 0 {
            return None;
        }
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        // nlmsghdr (16) + unix_diag_req (24)
        let mut req = [0u8; 40];
        req[0..4].copy_from_slice(&40u32.to_ne_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&1u32.to_ne_bytes());
        req[16] = libc::AF_UNIX as u8;
        req[20..24].copy_from_slice(&(1u32 << TCP_ESTABLISHED).to_ne_bytes());
        req[28..32]
            .copy_from_slice(&(UDIAG_SHOW_NAME | UDIAG_SHOW_PEER | UDIAG_SHOW_UID).to_ne_bytes());
        req[32..36].copy_from_slice(&u32::MAX.to_ne_bytes());
        req[36..40].copy_from_slice(&u32::MAX.to_ne_bytes());

        let mut sa: libc::sockaddr_nl = std::mem::zeroed();
        sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = libc::sendto(
            fd,
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
        if sent < 0 {
            libc::close(fd);
            return None;
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32 * 1024];
        let mut ok = false;
        for _ in 0..512 {
            let n = libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0);
            if n <= 0 {
                break;
            }
            match parse_unix_diag(&buf[..n as usize], &mut out) {
                DumpState::More => {}
                DumpState::Done => {
                    ok = true;
                    break;
                }
                DumpState::Failed => break,
            }
        }
        libc::close(fd);
        if ok {
            Some(out)
        } else {
            None
        }
    }
}

/// UIDs of apps with a DNS lookup in progress inside netd right now.
pub fn pending_lookup_uids() -> Vec<u32> {
    dump_unix_established()
        .map(|s| dnsproxyd_client_uids(&s))
        .unwrap_or_default()
}

/// The latest dump and when it started.
pub(crate) struct PendingSnapshot {
    started: std::time::Instant,
    uids: Vec<u32>,
}

static PENDING_SHARED: tokio::sync::Mutex<Option<PendingSnapshot>> =
    tokio::sync::Mutex::const_new(None);

/// [`pending_lookup_uids`] for a query that reached the resolver at `arrived`, shared by a
/// burst: a dump that started after `arrived` already shows every lookup netd had open for
/// this query, so it is reused instead of dumping again. Runs off the async workers.
pub async fn pending_lookup_uids_since(arrived: std::time::Instant) -> Vec<u32> {
    pending_shared_since(&PENDING_SHARED, arrived, || async {
        tokio::task::spawn_blocking(pending_lookup_uids)
            .await
            .unwrap_or_default()
    })
    .await
}

pub(crate) async fn pending_shared_since<F, Fut>(
    slot: &tokio::sync::Mutex<Option<PendingSnapshot>>,
    arrived: std::time::Instant,
    dump: F,
) -> Vec<u32>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Vec<u32>>,
{
    // One dump at a time; queries waiting behind it reuse it when it is recent enough.
    let mut g = slot.lock().await;
    if let Some(snap) = g.as_ref() {
        if snap.started >= arrived {
            return snap.uids.clone();
        }
    }
    let started = std::time::Instant::now();
    let uids = dump().await;
    *g = Some(PendingSnapshot {
        started,
        uids: uids.clone(),
    });
    uids
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pending_dump_is_shared_only_when_newer_than_the_query() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};
        let slot = Arc::new(tokio::sync::Mutex::new(None));
        let dumps = Arc::new(AtomicUsize::new(0));
        let run = |arrived: Instant| {
            let slot = slot.clone();
            let dumps = dumps.clone();
            tokio::spawn(async move {
                pending_shared_since(&slot, arrived, || async move {
                    let n = dumps.fetch_add(1, Ordering::SeqCst) as u32;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    vec![10_000 + n]
                })
                .await
            })
        };
        // First query dumps; a burst arriving while it runs shares one second dump.
        let first = run(Instant::now());
        while dumps.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let burst: Vec<_> = (0..20).map(|_| run(Instant::now())).collect();
        assert_eq!(first.await.unwrap(), vec![10_000]);
        for b in burst {
            assert_eq!(b.await.unwrap(), vec![10_001]);
        }
        assert_eq!(dumps.load(Ordering::SeqCst), 2);
        // An older query reuses the newer dump; a newer one never reuses an older dump.
        let old = Instant::now() - Duration::from_secs(1);
        assert_eq!(run(old).await.unwrap(), vec![10_001]);
        assert_eq!(run(Instant::now()).await.unwrap(), vec![10_002]);
        assert_eq!(dumps.load(Ordering::SeqCst), 3);
    }

    fn attr(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        v.extend_from_slice(&ty.to_ne_bytes());
        v.extend_from_slice(data);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn msg(ino: u32, name: Option<&str>, peer: u32, uid: u32) -> Vec<u8> {
        let mut body = vec![libc::AF_UNIX as u8, 1, 1, 0];
        body.extend_from_slice(&ino.to_ne_bytes());
        body.extend_from_slice(&[0u8; 8]);
        if let Some(n) = name {
            body.extend(attr(UNIX_DIAG_NAME, n.as_bytes()));
        }
        body.extend(attr(UNIX_DIAG_PEER, &peer.to_ne_bytes()));
        body.extend(attr(UNIX_DIAG_UID, &uid.to_ne_bytes()));
        let mut m = Vec::new();
        m.extend_from_slice(&((16 + body.len()) as u32).to_ne_bytes());
        m.extend_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        m.extend_from_slice(&[0u8; 10]);
        m.extend(body);
        m
    }

    #[test]
    fn finds_dnsproxyd_clients_and_their_uids() {
        let mut buf = Vec::new();
        buf.extend(msg(100, Some("/dev/socket/dnsproxyd"), 200, 0)); // netd side
        buf.extend(msg(200, None, 100, 10747)); // app side
        buf.extend(msg(300, Some("/dev/socket/oplus_dnsproxyd"), 400, 0));
        buf.extend(msg(400, None, 300, 10123));
        buf.extend(msg(500, Some("/dev/socket/fwmarkd"), 600, 0)); // unrelated
        buf.extend(msg(600, None, 500, 10999));
        let mut socks = Vec::new();
        assert_eq!(parse_unix_diag(&buf, &mut socks), DumpState::More);
        assert_eq!(socks.len(), 6);
        let mut uids = dnsproxyd_client_uids(&socks);
        uids.sort();
        assert_eq!(uids, vec![10123, 10747]);
    }

    #[test]
    fn done_message_stops_parse() {
        let mut m = vec![0u8; 20];
        m[0..4].copy_from_slice(&20u32.to_ne_bytes());
        m[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        let mut socks = Vec::new();
        assert_eq!(parse_unix_diag(&m, &mut socks), DumpState::Done);
        assert!(socks.is_empty());
    }

    #[test]
    fn error_or_truncated_dump_is_a_failure() {
        let mut m = vec![0u8; 36];
        m[0..4].copy_from_slice(&36u32.to_ne_bytes());
        m[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        m[16..20].copy_from_slice(&(-13i32).to_ne_bytes()); // EACCES
        let mut socks = Vec::new();
        assert_eq!(parse_unix_diag(&m, &mut socks), DumpState::Failed);
        // An acknowledgement (error 0) ends the dump normally.
        m[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert_eq!(parse_unix_diag(&m, &mut socks), DumpState::Done);
        // A message longer than what arrived.
        let mut cut = msg(100, None, 200, 10_100);
        cut.truncate(cut.len() - 4);
        assert_eq!(parse_unix_diag(&cut, &mut socks), DumpState::Failed);
    }
}

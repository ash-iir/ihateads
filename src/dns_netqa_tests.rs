//! QA harness (2026-12-04 net/DNS audit). Local fake upstreams to measure latency
//! behaviour of forward_upstream / forward_dot / handle_query. Test-only.
//! Each timing test prints its measurements and asserts the post-fix behaviour.
use super::*;
use crate::config::{Config, ProxyConfig};
use std::sync::atomic::{AtomicUsize, Ordering};

fn make_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&FLAG_RD.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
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

fn answer(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let p = parse_dns_query(query).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[DNS_HEADER_LEN..p.question_end]);
    out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
    out.extend_from_slice(&ip);
    out
}

struct FakeDot {
    port: u16,
    accepted: Arc<AtomicUsize>,
    connector: TlsConnector,
}

/// TLS DoT server for "dot.test". `handshake_delay` simulates RTTs spent in TCP+TLS setup.
/// Connections whose 1-based accept index is in `blackhole` complete TLS but never answer.
async fn fake_dot(handshake_delay: Duration, blackhole: Vec<usize>) -> FakeDot {
    fake_dot_with(handshake_delay, blackhole, |q| answer(q, [1, 2, 3, 4])).await
}

async fn fake_dot_with(
    handshake_delay: Duration,
    blackhole: Vec<usize>,
    reply: fn(&[u8]) -> Vec<u8>,
) -> FakeDot {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ck = rcgen::generate_simple_self_signed(vec!["dot.test".to_string()]).unwrap();
    let cert_der = ck.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der()).unwrap();
    let scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let ccfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let acc2 = accepted.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let idx = acc2.fetch_add(1, Ordering::SeqCst) + 1;
            let acceptor = acceptor.clone();
            let bh = blackhole.contains(&idx);
            tokio::spawn(async move {
                tokio::time::sleep(handshake_delay).await;
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                loop {
                    let Ok(q) = read_tcp_dns_frame(&mut tls).await else {
                        return;
                    };
                    if bh {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return;
                    }
                    let r = reply(&q);
                    if write_tcp_dns_frame(&mut tls, &r).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    FakeDot {
        port,
        accepted,
        connector: TlsConnector::from(Arc::new(ccfg)),
    }
}

/// UDP DNS server answering 5.6.7.8 after `delay`, dropping the first `drop_first` packets.
async fn fake_udp(delay: Duration, drop_first: usize) -> (u16, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = sock.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            let k = seen2.fetch_add(1, Ordering::SeqCst);
            if k < drop_first {
                continue;
            }
            let q = buf[..n].to_vec();
            let s = sock.clone();
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = s.send_to(&answer(&q, [5, 6, 7, 8]), peer).await;
            });
        }
    });
    (port, seen)
}

fn ctx_with(cfg: Config, connector: Option<TlsConnector>) -> Arc<DnsContext> {
    let filter = FilterEngine::new();
    filter.load_from_disk(&cfg);
    let stats = Stats::new();
    let base = DnsContext::new(
        Arc::new(crate::config::ConfigLock::new(cfg)),
        filter,
        stats,
        256,
    );
    let mut ctx = Arc::try_unwrap(base).ok().unwrap();
    if let Some(c) = connector {
        ctx.tls_connector = c;
    }
    // Private pool and bootstrap cache so tests don't share sockets or bootstrap entries.
    // (The bootstrap cache is process-global; `clear_tls_pool()` in another test wiped the
    // seeded "dot.test" entry mid-burst, so the first wave of new connections failed on CI.)
    ctx.tls_pool = Arc::new(TlsPool::new());
    ctx.bootstrap_cache = Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    Arc::new(ctx)
}

fn seed_bootstrap(ctx: &DnsContext) {
    ctx.bootstrap_cache.lock().unwrap().insert(
        "dot.test".to_string(),
        BootstrapEntry {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            expires_at: Instant::now() + Duration::from_secs(600),
        },
    );
}

fn first_ip(resp: &[u8]) -> String {
    format!("{:?}", extract_first_a_record(resp))
}

/// F1: when the DoT/DoH handshake takes longer than HEDGED_RACE_DELAY, the hedge wins and the
/// primary future (with its freshly built TLS connection) is dropped -> the pool never warms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_hedge_cancels_primary_pool_never_warms() {
    for delay_ms in [0u64, 300] {
        let dot = fake_dot(Duration::from_millis(delay_ms), vec![]).await;
        let (udp_port, udp_seen) = fake_udp(Duration::from_millis(30), 0).await;
        let ctx = ctx_with(Config::default(), Some(dot.connector.clone()));
        seed_bootstrap(&ctx);
        let up = format!("tls://dot.test:{}", dot.port);
        let fb = format!("127.0.0.1:{}", udp_port);
        let mut lat = Vec::new();
        let mut via = Vec::new();
        for i in 0..8 {
            let q = make_query(i, &format!("n{}.example.com", i), QTYPE_A);
            let t = Instant::now();
            let r = ctx
                .forward_upstream(&q, "dot", &up, &fb, &ProxyConfig::default())
                .await
                .unwrap();
            lat.push(t.elapsed().as_millis());
            via.push(if first_ip(&r).contains("1.2.3.4") {
                "DoT"
            } else {
                "UDP-hedge"
            });
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        println!(
            "[F1] handshake_delay={}ms latencies_ms={:?} served_by={:?} dot_tls_connections={} udp_hedge_queries={}",
            delay_ms, lat, via, dot.accepted.load(Ordering::SeqCst), udp_seen.load(Ordering::SeqCst)
        );
        // Fixed: the encrypted attempt survives a hedge win and warms the pool, so every query
        // after the first is served over DoT on one reused connection.
        assert!(
            dot.accepted.load(Ordering::SeqCst) <= 2,
            "pool did not warm"
        );
        assert!(
            via[1..].iter().all(|v| *v == "DoT"),
            "later queries leaked to UDP: {:?}",
            via
        );
        assert!(
            lat[1..].iter().all(|&l| l < 150),
            "warm lookups slow: {:?}",
            lat
        );
    }
}

/// F1b: a dead pooled socket costs the full UPSTREAM_TIMEOUT (2.5 s) before a fresh connect is
/// even tried, and the fresh connect then gets a *new* 2.5 s budget (worst case 5 s).
/// Hedge is bypassed here by calling forward_dot directly (the same path proxied DNS takes).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_dead_pooled_socket_costs_full_timeout() {
    // Connection #1 and #2 (prewarm-style) are blackholed; #3+ are healthy.
    let dot = fake_dot(Duration::from_millis(0), vec![1, 2]).await;
    let ctx = ctx_with(Config::default(), Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let up = format!("tls://dot.test:{}", dot.port);
    let key = tls_pool_key("dot", "dot.test", dot.port, None);
    for _ in 0..2 {
        let s = ctx
            .connect_tls("dot.test", dot.port, "", None)
            .await
            .unwrap();
        ctx.tls_pool.checkin(key.clone(), s);
    }
    // Two concurrent lookups each pick one dead pooled socket.
    let t = Instant::now();
    let c1 = ctx.clone();
    let c2 = ctx.clone();
    let u1 = up.clone();
    let u2 = up.clone();
    let a = tokio::spawn(async move {
        let t = Instant::now();
        let r = c1
            .forward_dot(&make_query(1, "a.example.com", QTYPE_A), &u1, "", None)
            .await;
        (t.elapsed().as_millis(), r.is_ok())
    });
    let b = tokio::spawn(async move {
        let t = Instant::now();
        let r = c2
            .forward_dot(&make_query(2, "b.example.com", QTYPE_A), &u2, "", None)
            .await;
        (t.elapsed().as_millis(), r.is_ok())
    });
    let (ra, rb) = (a.await.unwrap(), b.await.unwrap());
    println!(
        "[F1b] dead pooled sockets: lookup A {:?} ms/ok, lookup B {:?} ms/ok, wall {} ms, tls_conns={}",
        ra, rb, t.elapsed().as_millis(), dot.accepted.load(Ordering::SeqCst)
    );
    // Fixed: ~700 ms pooled-attempt budget + reconnect under one shared deadline (was 2556 ms).
    assert!(ra.1 && rb.1);
    assert!(
        ra.0 < 1300 && rb.0 < 1300,
        "dead pooled socket still slow: {:?} {:?}",
        ra,
        rb
    );
}

/// F3: plain mode, one lost UDP packet -> no retransmit; the lookup waits the full 2.5 s and
/// then the fallback. A client retransmit 1 s later is coalesced by singleflight and waits too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_plain_mode_lost_packet_stalls() {
    let (up_port, up_seen) = fake_udp(Duration::from_millis(20), 1).await;
    let (fb_port, fb_seen) = fake_udp(Duration::from_millis(20), 0).await;
    let mut cfg = Config::default();
    cfg.filter_lists.clear();
    cfg.upstream_mode = "plain".to_string();
    cfg.upstream_dns = format!("127.0.0.1:{}", up_port);
    cfg.fallback_dns = format!("127.0.0.1:{}", fb_port);
    let ctx = ctx_with(cfg, None);
    let q1 = make_query(0x1111, "lossy.example.com", QTYPE_A);
    let q2 = make_query(0x2222, "lossy.example.com", QTYPE_A);
    let c1 = ctx.clone();
    let t = Instant::now();
    let a = tokio::spawn(async move {
        let r = c1.handle_query(&q1, false).await.unwrap();
        (t.elapsed().as_millis(), first_ip(&r))
    });
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let c2 = ctx.clone();
    let b = tokio::spawn(async move {
        let t2 = Instant::now();
        let r = c2.handle_query(&q2, false).await.unwrap();
        (t2.elapsed().as_millis(), first_ip(&r))
    });
    let (ra, rb) = (a.await.unwrap(), b.await.unwrap());
    println!(
        "[F3] first query {:?}; client retransmit (sent +1000ms) {:?}; upstream_pkts={} fallback_pkts={}",
        ra, rb, up_seen.load(Ordering::SeqCst), fb_seen.load(Ordering::SeqCst)
    );
    // Fixed: resent after 400 ms on the same socket (was 2525 ms + fallback).
    assert!(ra.0 < 800, "lost packet still stalls: {:?}", ra);
    assert!(ra.1.contains("5.6.7.8"));
    assert_eq!(up_seen.load(Ordering::SeqCst), 2);
    assert_eq!(fb_seen.load(Ordering::SeqCst), 0);
    assert!(
        rb.0 < 100,
        "client retransmit should be a cache hit: {:?}",
        rb
    );
}

/// F4: a cold page load (N concurrent cache misses) opens one TLS connection per query; only 6 are kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_burst_opens_one_tls_conn_per_query() {
    let dot = fake_dot(Duration::from_millis(0), vec![]).await;
    let ctx = ctx_with(Config::default(), Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let up = format!("tls://dot.test:{}", dot.port);
    let mut handshakes_after = Vec::new();
    for round in 0..2 {
        let t = Instant::now();
        let mut hs = Vec::new();
        for i in 0..30u16 {
            let c = ctx.clone();
            let u = up.clone();
            hs.push(tokio::spawn(async move {
                c.forward_dot(
                    &make_query(i, &format!("r{}-{}.example.com", round, i), QTYPE_A),
                    &u,
                    "",
                    None,
                )
                .await
                .is_ok()
            }));
        }
        let ok = futures_ok(hs).await;
        let idle = ctx
            .tls_pool
            .idle
            .lock()
            .unwrap()
            .values()
            .map(|v| v.len())
            .sum::<usize>();
        println!("[F4] burst round {}: 30 concurrent lookups ok={} cumulative_tls_handshakes={} idle_pooled_after={} wall_ms={}",
            round, ok, dot.accepted.load(Ordering::SeqCst), idle, t.elapsed().as_millis());
        assert_eq!(ok, 30);
        assert!(idle <= POOL_MAX_IDLE_PER_HOST);
        handshakes_after.push(dot.accepted.load(Ordering::SeqCst));
    }
    // Fixed: new connections per upstream are capped (was 30 then 54 handshakes).
    // Measured 8-9 then +4-5; bounds leave room for scheduler noise on a loaded CI box.
    assert!(
        handshakes_after[0] <= 16,
        "burst opened {} connections",
        handshakes_after[0]
    );
    assert!(
        handshakes_after[1] - handshakes_after[0] <= 8,
        "second burst re-handshook: {:?}",
        handshakes_after
    );
}

/// #4: at most POOL_MAX_NEW_CONNS_PER_HOST handshakes are in flight at once, even when the
/// handshake is slow (others wait for a slot or a pooled connection).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_slow_handshake_burst_is_capped() {
    let dot = fake_dot(Duration::from_millis(150), vec![]).await;
    // Generous deadline: this test checks the handshake cap, not latency, and slow
    // debug-mode CI runners must not turn queued lookups into timeouts.
    let mut cfg = Config::default();
    cfg.tuning.dns_timeout_ms = 8000;
    let ctx = ctx_with(cfg, Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let up = format!("tls://dot.test:{}", dot.port);
    let t = Instant::now();
    let mut hs = Vec::new();
    for i in 0..20u16 {
        let c = ctx.clone();
        let u = up.clone();
        hs.push(tokio::spawn(async move {
            c.forward_dot(
                &make_query(i, &format!("s{}.example.com", i), QTYPE_A),
                &u,
                "",
                None,
            )
            .await
            .is_ok()
        }));
    }
    // While the first wave is still handshaking, no more than 4 connections were accepted.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let early = dot.accepted.load(Ordering::SeqCst);
    let ok = futures_ok(hs).await;
    println!("[F4b] 20 lookups, 150ms handshake: accepted_during_first_wave={} total_handshakes={} ok={} wall_ms={}",
        early, dot.accepted.load(Ordering::SeqCst), ok, t.elapsed().as_millis());
    assert_eq!(ok, 20);
    assert!(
        early <= POOL_MAX_NEW_CONNS_PER_HOST,
        "{} concurrent handshakes",
        early
    );
    assert!(dot.accepted.load(Ordering::SeqCst) <= 8);
}

/// #4: a pooled socket the server already closed (FIN pending) is discarded at checkout,
/// without spending the pooled-attempt budget on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_peer_closed_pooled_socket_dropped_at_checkout() {
    let dot = fake_dot(Duration::from_millis(0), vec![]).await;
    let ctx = ctx_with(Config::default(), Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let key = tls_pool_key("dot", "dot.test", dot.port, None);
    // A real closed connection: a TLS client to a listener that closes right after the handshake.
    let closer = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cport = closer.local_addr().unwrap().port();
    let _ = rustls::crypto::ring::default_provider().install_default();
    let ck = rcgen::generate_simple_self_signed(vec!["dot.test".to_string()]).unwrap();
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(ck.key_pair.serialize_der()).unwrap();
    let mut scfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key_der)
        .unwrap();
    // No post-handshake tickets, so the only thing pending on the client socket is the FIN.
    // (With pending TLS bytes the check keeps the socket and the first read fails instantly.)
    scfg.send_tls13_tickets = 0;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(scfg));
    tokio::spawn(async move {
        let (tcp, _) = closer.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await;
        drop(tls); // close immediately
    });
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ck.cert.der().clone()).unwrap();
    let ccfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = TcpStream::connect(("127.0.0.1", cport)).await.unwrap();
    let dead = TlsConnector::from(Arc::new(ccfg))
        .connect(ServerName::try_from("dot.test".to_string()).unwrap(), tcp)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        idle_tls_socket_is_dead(&dead),
        "peer-closed socket not detected"
    );
    ctx.tls_pool.checkin(key.clone(), dead);
    let t = Instant::now();
    let r = ctx
        .forward_dot(
            &make_query(7, "closed.example.com", QTYPE_A),
            &format!("tls://dot.test:{}", dot.port),
            "",
            None,
        )
        .await;
    let ms = t.elapsed().as_millis();
    println!(
        "[F1c] peer-closed pooled socket: lookup {} ms ok={}",
        ms,
        r.is_ok()
    );
    assert!(r.is_ok());
    assert!(
        ms < 300,
        "peer-closed socket was not dropped at checkout ({} ms)",
        ms
    );
}

/// #8/#2 (tuning): `tuning.dns_timeout_ms` drives the upstream budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_dns_timeout_ms_is_used() {
    let mut cfg = Config::default();
    cfg.tuning.dns_timeout_ms = 1000;
    let ctx = ctx_with(cfg, None);
    assert_eq!(ctx.upstream_timeout(), Duration::from_millis(1000));
    assert_eq!(ctx.pooled_attempt_timeout(), POOLED_ATTEMPT_TIMEOUT);
    ctx.set_upstream_timeout_ms(8000);
    assert_eq!(ctx.pooled_attempt_timeout(), Duration::from_millis(2240));
    ctx.set_upstream_timeout_ms(99_999);
    assert_eq!(ctx.upstream_timeout(), Duration::from_millis(8000));
    // A blackholed DoT upstream gives up after the configured budget, not 2.5 s.
    let dot = fake_dot(Duration::from_millis(0), vec![1]).await;
    let mut cfg = Config::default();
    cfg.tuning.dns_timeout_ms = 1000;
    let ctx = ctx_with(cfg, Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let t = Instant::now();
    let r = ctx
        .forward_dot(
            &make_query(9, "t.example.com", QTYPE_A),
            &format!("tls://dot.test:{}", dot.port),
            "",
            None,
        )
        .await;
    let ms = t.elapsed().as_millis();
    println!(
        "[T] dns_timeout_ms=1000 blackholed DoT upstream: {} ms err={:?}",
        ms,
        r.as_ref().err()
    );
    assert!(r.is_err());
    assert!((900..1400).contains(&ms), "{} ms", ms);
}

/// #5: replies whose ID doesn't match the query are ignored; the real reply still arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_plain_ignores_mismatched_reply_id() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let q = buf[..n].to_vec();
        let mut bogus = answer(&q, [6, 6, 6, 6]);
        bogus[0] ^= 0xFF;
        let _ = sock.send_to(&bogus, peer).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = sock.send_to(&answer(&q, [5, 6, 7, 8]), peer).await;
    });
    let ctx = ctx_with(Config::default(), None);
    let r = ctx
        .forward_plain(
            &make_query(0x4242, "id.example.com", QTYPE_A),
            &format!("127.0.0.1:{}", port),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(first_ip(&r), "Some(5.6.7.8)");
}

/// #10: UDP replies larger than 1500 bytes are received whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_plain_receives_large_udp_reply() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
        let mut big = answer(&buf[..n], [5, 6, 7, 8]);
        big.resize(4000, 0); // padding stands in for a large EDNS answer
        let _ = sock.send_to(&big, peer).await;
    });
    let ctx = ctx_with(Config::default(), None);
    let r = ctx
        .forward_plain(
            &make_query(0x0102, "big.example.com", QTYPE_TXT),
            &format!("127.0.0.1:{}", port),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(r.len(), 4000);
}

/// #2: when the hedge wins, the encrypted attempt keeps running and its connection is pooled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_hedge_win_still_pools_connection() {
    let dot = fake_dot(Duration::from_millis(400), vec![]).await;
    let (udp_port, _) = fake_udp(Duration::from_millis(10), 0).await;
    let ctx = ctx_with(Config::default(), Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let up = format!("tls://dot.test:{}", dot.port);
    let key = tls_pool_key("dot", "dot.test", dot.port, None);
    let t = Instant::now();
    let r = ctx
        .forward_upstream(
            &make_query(1, "h.example.com", QTYPE_A),
            "dot",
            &up,
            &format!("127.0.0.1:{}", udp_port),
            &ProxyConfig::default(),
        )
        .await
        .unwrap();
    let first_ms = t.elapsed().as_millis();
    assert_eq!(
        first_ip(&r),
        "Some(5.6.7.8)",
        "hedge should win the first lookup"
    );
    assert!(first_ms < 400);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        ctx.tls_pool.has_idle(&key),
        "encrypted attempt was cancelled; pool cold"
    );
    assert_eq!(
        ctx.detached_primaries.load(Ordering::SeqCst),
        0,
        "detached task slot leaked"
    );
}

async fn futures_ok(hs: Vec<tokio::task::JoinHandle<bool>>) -> usize {
    let mut n = 0;
    for h in hs {
        if h.await.unwrap() {
            n += 1;
        }
    }
    n
}

/// #1: IPV6_PKTINFO reply with an explicit source address (loopback smoke test).
#[tokio::test]
async fn netqa_pktinfo_reply_smoke() {
    let Ok(cli) = std::net::UdpSocket::bind("[::1]:0") else {
        println!("[v6] no ::1 in sandbox; compile-only");
        return;
    };
    let (fd, port, _) = bind_ipv6_tproxy_udp(0).unwrap();
    let cport = cli.local_addr().unwrap().port();
    let to = SocketAddrV6::new(Ipv6Addr::LOCALHOST, cport, 0, 0);
    let r = send_udp_v6_from(fd.as_raw_fd(), b"hi", to, Ipv6Addr::LOCALHOST);
    cli.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let mut b = [0u8; 8];
    let got = cli.recv_from(&mut b);
    println!(
        "[v6] pktinfo send={:?} recv={:?} (listener port {})",
        r, got, port
    );
}

#[test]
fn rebinding_exempts_connectivity_checks_and_lan_suffixes() {
    for d in [
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "captive.apple.com",
        "www.msftconnecttest.com",
        "detectportal.firefox.com",
        "nmcheck.gnome.org",
        "fritz.box",
        "abc.plex.direct",
        "10.0.0.1.nip.io",
        "192-168-1-1.sslip.io",
        "Captive.Apple.com.",
    ] {
        assert!(is_local_or_private_domain(d), "{} should be exempt", d);
    }
    for d in [
        "example.com",
        "evil-captive.apple.com.attacker.net",
        "plex.directx.com",
        "nip.io.evil.com",
    ] {
        assert!(!is_local_or_private_domain(d), "{} should not be exempt", d);
    }
}

#[test]
fn fallback_differs_from_primary_provider() {
    // Default config: dns.google DoH + old saved fallback 8.8.8.8:53 -> 1.1.1.1:53.
    assert_eq!(
        effective_fallback("doh", "https://dns.google/dns-query", "8.8.8.8:53"),
        "1.1.1.1:53"
    );
    assert_eq!(
        effective_fallback("doh", "https://dns.google/dns-query", "8.8.4.4"),
        "1.1.1.1:53"
    );
    assert_eq!(
        effective_fallback("doh", "https://dns.google/dns-query", ""),
        "1.1.1.1:53"
    );
    assert_eq!(
        effective_fallback("doh", "https://dns.google/dns-query", "9.9.9.9:53"),
        "9.9.9.9:53"
    );
    assert_eq!(
        effective_fallback("dot", "tls://one.one.one.one", "1.0.0.1:53"),
        "8.8.8.8:53"
    );
    assert_eq!(
        effective_fallback("doh", "https://cloudflare-dns.com/dns-query", ""),
        "8.8.8.8:53"
    );
    assert_eq!(
        effective_fallback("plain", "8.8.8.8:53", "8.8.8.8:53"),
        "1.1.1.1:53"
    );
    // Same IP, other port in plain mode is a different server (local resolver); unknown hosts kept.
    assert_eq!(
        effective_fallback("plain", "127.0.0.1:5353", "127.0.0.1:53"),
        "127.0.0.1:53"
    );
    assert_eq!(
        effective_fallback("doh", "https://doh.example/dns-query", "8.8.8.8:53"),
        "8.8.8.8:53"
    );
    assert_eq!(Config::default().fallback_dns, "1.1.1.1:53");
}

/// DNS #3 (opt-in strict encrypted DNS): a DoT upstream that stalls is not covered by the
/// plaintext hedge/fallback when `strict_encrypted_dns` is on; off keeps the fail-open hedge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_strict_encrypted_dns_never_uses_plain_fallback() {
    // DoT handshake slower than the upstream timeout, plain UDP answers at once.
    let dot = fake_dot(Duration::from_millis(3000), vec![]).await;
    let (udp_port, hits) = fake_udp(Duration::from_millis(5), 0).await;
    let up = format!("tls://dot.test:{}", dot.port);
    let fb = format!("127.0.0.1:{}", udp_port);

    let mut cfg = Config::default();
    cfg.tuning.dns_timeout_ms = 800;
    let relaxed = ctx_with(cfg.clone(), Some(dot.connector.clone()));
    seed_bootstrap(&relaxed);
    relaxed.set_upstream_timeout_ms(800);
    let r = relaxed
        .forward_upstream(
            &make_query(7, "s.example.com", QTYPE_A),
            "dot",
            &up,
            &fb,
            &ProxyConfig::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        first_ip(&r),
        "Some(5.6.7.8)",
        "default mode keeps the plaintext hedge"
    );
    let plain_hits = hits.load(Ordering::SeqCst);
    assert!(plain_hits >= 1);

    cfg.strict_encrypted_dns = true;
    let strict = ctx_with(cfg, Some(dot.connector.clone()));
    seed_bootstrap(&strict);
    strict.set_upstream_timeout_ms(800);
    let r = strict
        .forward_upstream(
            &make_query(8, "s.example.com", QTYPE_A),
            "dot",
            &up,
            &fb,
            &ProxyConfig::default(),
        )
        .await;
    assert!(
        r.is_err() || first_ip(r.as_ref().unwrap()) != "Some(5.6.7.8)",
        "strict mode answered from plaintext"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        plain_hits,
        "strict mode sent a plaintext query"
    );
}

/// UDP DNS server answering every query with one HTTPS record that carries an `ech` param.
async fn fake_udp_https_ech() -> (u16, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = sock.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            seen2.fetch_add(1, Ordering::SeqCst);
            let q = &buf[..n];
            let p = parse_dns_query(q).unwrap();
            let mut out = Vec::new();
            out.extend_from_slice(&q[0..2]);
            out.extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA).to_be_bytes());
            out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
            out.extend_from_slice(&q[DNS_HEADER_LEN..p.question_end]);
            out.extend_from_slice(&[0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 1, 44]);
            let mut rd = vec![0, 1, 0];
            rd.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
            rd.extend_from_slice(&[0, 5, 0, 4, 0xAA, 0xBB, 0xCC, 0xDD]);
            out.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            out.extend_from_slice(&rd);
            let _ = sock.send_to(&out, peer).await;
        }
    });
    (port, seen)
}

fn plain_cfg(up_port: u16) -> Config {
    let mut cfg = Config::default();
    cfg.filter_lists.clear();
    cfg.upstream_mode = "plain".to_string();
    cfg.upstream_dns = format!("127.0.0.1:{}", up_port);
    cfg.fallback_dns = cfg.upstream_dns.clone();
    cfg
}

/// A local name refreshed in the background goes to the network's own DNS again, never to
/// the configured upstream (which would answer NXDOMAIN and leak the name).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_refresh_keeps_local_names_on_network_dns() {
    let (net_port, net_seen) = fake_udp(Duration::from_millis(1), 0).await;
    let (up_port, up_seen) = fake_udp(Duration::from_millis(1), 0).await;
    let cfg = plain_cfg(up_port);
    let up = cfg.upstream_dns.clone();
    let ctx = ctx_with(cfg, None);
    *ctx.test_network_dns.lock().unwrap() = Some(vec![format!("127.0.0.1:{}", net_port)]);
    let q = make_query(0x4242, "nas.lan", QTYPE_A);
    let r = ctx.handle_query(&q, false).await.unwrap();
    assert_eq!(first_ip(&r), "Some(5.6.7.8)");
    assert_eq!(net_seen.load(Ordering::SeqCst), 1);
    assert_eq!(up_seen.load(Ordering::SeqCst), 0);
    let key = CacheKey {
        qname: "nas.lan".into(),
        qtype: QTYPE_A,
        qclass: QCLASS_IN,
        do_bit: false,
        direct: false,
    };
    ctx.refresh_stale_entry(
        &q,
        key,
        "nas.lan",
        "plain",
        &up,
        &up,
        &ProxyConfig::default(),
        true,
        false,
        false,
    )
    .await;
    assert_eq!(
        net_seen.load(Ordering::SeqCst),
        2,
        "refresh asked the network"
    );
    assert_eq!(
        up_seen.load(Ordering::SeqCst),
        0,
        "refresh leaked to upstream"
    );
}

/// With "Block ECH" on, a background refresh caches the HTTPS record without `ech`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_refresh_strips_ech() {
    let (up_port, up_seen) = fake_udp_https_ech().await;
    let cfg = plain_cfg(up_port);
    let up = cfg.upstream_dns.clone();
    let ctx = ctx_with(cfg, None);
    let q = make_query(0x5151, "ech.example.com", QTYPE_HTTPS);
    let key = CacheKey {
        qname: "ech.example.com".into(),
        qtype: QTYPE_HTTPS,
        qclass: QCLASS_IN,
        do_bit: false,
        direct: false,
    };
    ctx.refresh_stale_entry(
        &q,
        key.clone(),
        "ech.example.com",
        "plain",
        &up,
        &up,
        &ProxyConfig::default(),
        false,
        true,
        false,
    )
    .await;
    assert_eq!(up_seen.load(Ordering::SeqCst), 1);
    let hit = ctx
        .cache
        .lock()
        .unwrap()
        .get(&key, 0x5151, FLAG_RD, boot_now())
        .expect("refreshed entry cached");
    assert!(
        crate::dnsadv::strip_ech(&hit.response).is_none(),
        "cached answer still carries ech"
    );
}

/// A cache miss (leader and coalesced follower) ends within one lookup budget even when the
/// network's DNS and the upstream are both silent, below the client's own retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn netqa_lookup_has_one_deadline() {
    let (net1, _) = fake_udp(Duration::ZERO, usize::MAX).await;
    let (net2, _) = fake_udp(Duration::ZERO, usize::MAX).await;
    let (up_port, _) = fake_udp(Duration::ZERO, usize::MAX).await;
    let ctx = ctx_with(plain_cfg(up_port), None);
    *ctx.test_network_dns.lock().unwrap() = Some(vec![
        format!("127.0.0.1:{}", net1),
        format!("127.0.0.1:{}", net2),
    ]);
    let budget = ctx.lookup_budget();
    assert_eq!(budget, LOOKUP_DEADLINE_MIN);
    let t = Instant::now();
    let mut tasks = Vec::new();
    for id in [0x6001u16, 0x6002] {
        let c = ctx.clone();
        tasks.push(tokio::spawn(async move {
            let q = make_query(id, "printer.lan", QTYPE_A);
            let r = c.handle_query(&q, false).await.unwrap();
            (t.elapsed(), r[3] & 0x0F)
        }));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for task in tasks {
        let (took, rcode) = task.await.unwrap();
        println!("[DN-5] lookup ended after {:?} rcode={}", took, rcode);
        assert!(
            took < budget + FOLLOWER_GRACE + Duration::from_millis(300),
            "{:?}",
            took
        );
        assert_ne!(rcode, 0, "no answer expected");
    }
}

/// A DoT answer for another question (a stream out of step) is never used or pooled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_dot_rejects_answer_for_other_question() {
    let dot = fake_dot_with(Duration::ZERO, vec![], |q| {
        let other = make_query(u16::from_be_bytes([q[0], q[1]]), "other.example", QTYPE_A);
        answer(&other, [6, 6, 6, 6])
    })
    .await;
    let ctx = ctx_with(Config::default(), Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let up = format!("tls://dot.test:{}", dot.port);
    let r = ctx
        .forward_dot(&make_query(0x7777, "t.example.com", QTYPE_A), &up, "", None)
        .await;
    assert!(r.is_err(), "mismatched answer accepted: {:?}", r);
    assert!(!ctx
        .tls_pool
        .has_idle(&tls_pool_key("dot", "dot.test", dot.port, None)));
    // A matching answer still passes.
    let good = fake_dot(Duration::ZERO, vec![]).await;
    let ctx = ctx_with(Config::default(), Some(good.connector.clone()));
    seed_bootstrap(&ctx);
    let r = ctx
        .forward_dot(
            &make_query(0x7778, "t.example.com", QTYPE_A),
            &format!("tls://dot.test:{}", good.port),
            "",
            None,
        )
        .await
        .unwrap();
    assert_eq!(first_ip(&r), "Some(1.2.3.4)");
}

/// A query waiting for a handshake slot takes a connection the moment one is returned to
/// the pool (no polling delay).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_pool_waiter_wakes_on_checkin() {
    let dot = fake_dot(Duration::ZERO, vec![]).await;
    let ctx = ctx_with(Config::default(), Some(dot.connector.clone()));
    seed_bootstrap(&ctx);
    let up = format!("tls://dot.test:{}", dot.port);
    let key = tls_pool_key("dot", "dot.test", dot.port, None);
    ctx.forward_dot(&make_query(1, "w.example.com", QTYPE_A), &up, "", None)
        .await
        .unwrap();
    let held = ctx.tls_pool.checkout(&key).expect("warm connection");
    let gate = ctx.tls_pool.new_conn_slots(&key);
    let _all = Arc::clone(&gate.slots)
        .acquire_many_owned(POOL_MAX_NEW_CONNS_PER_HOST as u32)
        .await
        .unwrap();
    let c = ctx.clone();
    let q = tokio::spawn(async move {
        c.forward_dot(&make_query(2, "w.example.com", QTYPE_A), &up, "", None)
            .await
            .map(|_| Instant::now())
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    let back = Instant::now();
    ctx.tls_pool.checkin(key.clone(), held);
    let done = q.await.unwrap().unwrap();
    let waited = done.duration_since(back);
    println!(
        "[DN-8] answered {:?} after the connection came back",
        waited
    );
    assert!(waited < Duration::from_millis(150), "{:?}", waited);
    assert_eq!(dot.accepted.load(Ordering::SeqCst), 1, "no extra handshake");
}

/// DNS over TCP still answers with the connection's app looked up first (smoke test; the
/// sandbox user is not an app uid, so the per-app paths themselves are covered elsewhere).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn netqa_tcp_client_with_attribution_answers() {
    let mut cfg = Config::default();
    cfg.filter_lists.clear();
    cfg.custom_block = vec!["blocked.example".to_string()];
    let ctx = ctx_with(cfg, None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(run_tcp_loop(listener, ctx));
    let mut s = TcpStream::connect(addr).await.unwrap();
    let q = make_query(0x0909, "blocked.example", QTYPE_A);
    write_tcp_dns_frame(&mut s, &q).await.unwrap();
    let r = tokio::time::timeout(Duration::from_secs(3), read_tcp_dns_frame(&mut s))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&r[..2], &q[..2]);
    assert_eq!(first_ip(&r), "Some(0.0.0.0)");
}

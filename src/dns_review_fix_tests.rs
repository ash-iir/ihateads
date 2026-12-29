//! v1.0.103 regression tests for the 2026-12-12 DNS code review (findings #1-#10, QA #11).
//! Helpers are taken from the review's repro file `qa/code-review-2026-12-12/tests/dns_review_tests.rs`;
//! each test asserts the FIXED behaviour.
use super::*;
use crate::config::Config;
use std::sync::atomic::{AtomicUsize, Ordering};

fn q(id: u16, domain: &str, qtype: u16, edns: Option<(u16, bool)>) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&FLAG_RD.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 0]);
    p.extend_from_slice(&(if edns.is_some() { 1u16 } else { 0 }).to_be_bytes());
    for l in domain.split('.') {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&QCLASS_IN.to_be_bytes());
    if let Some((size, do_bit)) = edns {
        p.push(0);
        p.extend_from_slice(&QTYPE_OPT.to_be_bytes());
        p.extend_from_slice(&size.to_be_bytes());
        p.extend_from_slice(&[0, 0, if do_bit { 0x80 } else { 0 }, 0]);
        p.extend_from_slice(&0u16.to_be_bytes());
    }
    p
}

fn name_wire(d: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for l in d.split('.') {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

/// Response: optional CNAME to `cname`, then A `ip`; echoes an OPT if query had one; rcode.
fn resp(query: &[u8], cname: Option<&str>, ip: [u8; 4], rcode: u16) -> Vec<u8> {
    let p = parse_dns_query(query).unwrap();
    let has_opt = p.edns_udp_size.is_some();
    let mut out = Vec::new();
    out.extend_from_slice(&query[0..2]);
    out.extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA | rcode).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let an: u16 = if rcode != 0 {
        0
    } else if cname.is_some() {
        2
    } else {
        1
    };
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(if has_opt { 1u16 } else { 0 }).to_be_bytes());
    out.extend_from_slice(&query[DNS_HEADER_LEN..p.question_end]);
    if rcode == 0 {
        if let Some(c) = cname {
            let w = name_wire(c);
            out.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 1, 44]);
            out.extend_from_slice(&(w.len() as u16).to_be_bytes());
            let target_off = out.len();
            out.extend_from_slice(&w);
            out.extend_from_slice(&[0xC0 | ((target_off >> 8) as u8), target_off as u8]);
            out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
        } else {
            out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4]);
        }
        out.extend_from_slice(&ip);
    }
    if has_opt {
        out.extend_from_slice(&[0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0]);
    }
    out
}

type Responder = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

async fn udp_server(f: Responder) -> (u16, Arc<AtomicUsize>) {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = sock.local_addr().unwrap().port();
    let seen = Arc::new(AtomicUsize::new(0));
    let s2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            let (n, peer) = sock.recv_from(&mut buf).await.unwrap();
            s2.fetch_add(1, Ordering::SeqCst);
            if let Some(r) = f(&buf[..n]) {
                let _ = sock.send_to(&r, peer).await;
            }
        }
    });
    (port, seen)
}

fn ctx(cfg: Config) -> Arc<DnsContext> {
    let filter = FilterEngine::new();
    filter.load_from_disk(&cfg);
    let base = DnsContext::new(
        Arc::new(crate::config::ConfigLock::new(cfg)),
        filter,
        Stats::new(),
        256,
    );
    let mut c = Arc::try_unwrap(base).ok().unwrap();
    c.tls_pool = Arc::new(TlsPool::new());
    c.bootstrap_cache = Arc::new(std::sync::Mutex::new(HashMap::new()));
    Arc::new(c)
}

fn plain_cfg(port: u16, fb: &str) -> Config {
    let mut cfg = Config::default();
    cfg.filter_lists.clear();
    cfg.upstream_mode = "plain".into();
    cfg.upstream_dns = format!("127.0.0.1:{}", port);
    cfg.fallback_dns = fb.into();
    cfg
}

fn first_a(r: &[u8]) -> Option<IpAddr> {
    extract_first_a_record(r)
}

#[tokio::test]
async fn fix1_cname_cloaked_tracker_is_blocked() {
    let (port, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(
            qq,
            Some("collect.tracker-cdn.test"),
            [93, 184, 216, 34],
            0,
        ))
    }))
    .await;
    let mut cfg = plain_cfg(port, "127.0.0.1:9");
    cfg.custom_block.push("tracker-cdn.test".into());
    let c = ctx(cfg);
    let r = c
        .handle_query(&q(1, "collect.tracker-cdn.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    // Cloaked first-party alias: leader path
    let r = c
        .handle_query(&q(2, "metrics.news-site.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        "cname-cloaked tracker must be blocked"
    );
    // ...and the cache-hit path
    let r = c
        .handle_query(&q(3, "metrics.news-site.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    let logs = c.stats.recent_logs(5);
    assert!(logs
        .iter()
        .any(|l| l.reason.as_deref() == Some("cname") && l.blocked));
}

#[tokio::test]
async fn fix1_allow_rule_on_queried_name_beats_cname_block() {
    let (port, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(
            qq,
            Some("collect.tracker-cdn.test"),
            [93, 184, 216, 34],
            0,
        ))
    }))
    .await;
    let mut cfg = plain_cfg(port, "127.0.0.1:9");
    cfg.custom_block.push("tracker-cdn.test".into());
    cfg.custom_allow.push("metrics.news-site.test".into());
    let c = ctx(cfg);
    let r = c
        .handle_query(&q(2, "metrics.news-site.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
}

#[test]
fn fix1_alias_targets_cname_and_svcb_alias() {
    let qq = q(1, "a.example.test", QTYPE_A, None);
    let r = resp(&qq, Some("b.cdn.test"), [1, 2, 3, 4], 0);
    assert_eq!(response_alias_targets(&r), vec!["b.cdn.test".to_string()]);
    // HTTPS AliasMode record: priority 0 + target name
    let qh = q(1, "a.example.test", QTYPE_HTTPS, None);
    let p = parse_dns_query(&qh).unwrap();
    let mut out = qh[..p.question_end].to_vec();
    out[2] = 0x81;
    out[3] = 0x80;
    out[7] = 1;
    let tgt = name_wire("svc.tracker.test");
    out.extend_from_slice(&[0xC0, 0x0C, 0, 65, 0, 1, 0, 0, 0, 60]);
    out.extend_from_slice(&((2 + tgt.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&tgt);
    assert_eq!(
        response_alias_targets(&out),
        vec!["svc.tracker.test".to_string()]
    );
}

#[tokio::test]
async fn fix2_plain_refused_primary_falls_back() {
    let (p_up, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(qq, None, [0; 4], RCODE_REFUSED))
    }))
    .await;
    let (p_fb, fb_seen) =
        udp_server(Arc::new(|qq: &[u8]| Some(resp(qq, None, [5, 6, 7, 8], 0)))).await;
    let c = ctx(plain_cfg(p_up, &format!("127.0.0.1:{}", p_fb)));
    let r = c
        .handle_query(&q(3, "example.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(r[3] & 0xF, 0);
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8))));
    assert_eq!(fb_seen.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fix2_both_refuse_returns_primary_answer_not_blanket_error() {
    let (p_up, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(qq, None, [0; 4], RCODE_REFUSED))
    }))
    .await;
    let (p_fb, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(qq, None, [0; 4], RCODE_SERVFAIL))
    }))
    .await;
    let c = ctx(plain_cfg(p_up, &format!("127.0.0.1:{}", p_fb)));
    let r = c
        .handle_query(&q(3, "example.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        r[3] & 0xF,
        RCODE_REFUSED as u8,
        "primary's own answer is passed through"
    );
}

#[tokio::test]
async fn fix2_hedge_servfail_does_not_beat_good_dot() {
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
    let l = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let dport = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let acc = acceptor.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                while let Ok(qq) = read_tcp_dns_frame(&mut tls).await {
                    let _ = write_tcp_dns_frame(&mut tls, &resp(&qq, None, [1, 2, 3, 4], 0)).await;
                }
            });
        }
    });
    let (p_fb, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(qq, None, [0; 4], RCODE_SERVFAIL))
    }))
    .await;
    let mut cfg = Config::default();
    cfg.filter_lists.clear();
    cfg.upstream_mode = "dot".into();
    cfg.upstream_dns = format!("tls://dot.test:{}", dport);
    cfg.fallback_dns = format!("127.0.0.1:{}", p_fb);
    let base = ctx(cfg);
    let mut c = Arc::try_unwrap(base).ok().unwrap();
    c.tls_connector = TlsConnector::from(Arc::new(ccfg));
    c.bootstrap_cache.lock().unwrap().insert(
        "dot.test".into(),
        BootstrapEntry {
            ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            expires_at: Instant::now() + Duration::from_secs(600),
        },
    );
    let c = Arc::new(c);
    let r = c
        .handle_query(&q(11, "good.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(r[3] & 0xF, 0);
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
}

#[tokio::test]
async fn fix3_plaintext_fallback_still_resolves_but_cache_ttl_is_capped() {
    // Fail-open kept: DoT down -> plaintext fallback answers (internet keeps working),
    // but the answer is cached for at most PLAIN_FALLBACK_MAX_TTL and counted.
    let (p_fb, _) = udp_server(Arc::new(|qq: &[u8]| Some(resp(qq, None, [6, 6, 6, 6], 0)))).await;
    let mut cfg = Config::default();
    cfg.filter_lists.clear();
    cfg.upstream_mode = "dot".into();
    cfg.upstream_dns = "tls://127.0.0.2:1".into();
    cfg.fallback_dns = format!("127.0.0.1:{}", p_fb);
    let c = ctx(cfg);
    let r = c
        .handle_query(&q(4, "bank.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::new(6, 6, 6, 6))));
    assert_eq!(c.stats.dns_plain_fallbacks.load(Ordering::Relaxed), 1);
    let key = CacheKey {
        qname: "bank.test".into(),
        qtype: QTYPE_A,
        qclass: QCLASS_IN,
        do_bit: false,
        direct: false,
    };
    let g = c.cache.lock().unwrap();
    let idx = *g.map.get(&key).expect("cached");
    assert!(g.nodes[idx].as_ref().unwrap().ttl_secs <= PLAIN_FALLBACK_MAX_TTL);
    drop(g);
}

#[test]
fn fix3_reply_must_match_question() {
    let qq = q(9, "a.test", QTYPE_A, None);
    let good = resp(&qq, None, [1, 2, 3, 4], 0);
    assert!(response_matches_query(&good, &qq));
    let other = resp(&q(9, "b.test", QTYPE_A, None), None, [6, 6, 6, 6], 0);
    assert!(
        !response_matches_query(&other, &qq),
        "same ID, other question"
    );
    let mut not_resp = good.clone();
    not_resp[2] &= 0x7F;
    assert!(!response_matches_query(&not_resp, &qq), "QR=0");
    let upper = resp(&q(9, "A.TEST", QTYPE_A, None), None, [1, 2, 3, 4], 0);
    assert!(response_matches_query(&upper, &qq), "0x20 case is fine");
}

#[test]
fn fix3_private_same_server_fallback_kept_with_last_resort() {
    assert_eq!(
        effective_fallback("dot", "tls://192.168.1.2", "192.168.1.2:53"),
        "192.168.1.2:53"
    );
    assert_eq!(
        last_resort_fallback("dot", "tls://192.168.1.2", "192.168.1.2:53").as_deref(),
        Some("1.1.1.1:53")
    );
    // public same-operator rule unchanged
    assert_eq!(
        effective_fallback("doh", "https://dns.google/dns-query", "8.8.8.8:53"),
        "1.1.1.1:53"
    );
    assert_eq!(
        last_resort_fallback("doh", "https://dns.google/dns-query", "8.8.8.8:53"),
        None
    );
    // a different LAN fallback needs no last resort
    assert_eq!(
        last_resort_fallback("dot", "tls://192.168.1.2", "192.168.1.3:53"),
        None
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fix4_unique_name_burst_stays_bounded() {
    let (p_fb, _) = udp_server(Arc::new(|_q: &[u8]| None)).await;
    let l = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let dport = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut keep = Vec::new();
        loop {
            let (s, _) = l.accept().await.unwrap();
            keep.push(s);
        }
    });
    let mut cfg = Config::default();
    cfg.filter_lists.clear();
    cfg.upstream_mode = "dot".into();
    cfg.upstream_dns = format!("tls://127.0.0.2:{}", dport);
    cfg.fallback_dns = format!("127.0.0.1:{}", p_fb);
    cfg.tuning.dns_timeout_ms = 1000;
    let c = ctx(cfg);
    let fds = || {
        std::fs::read_dir("/proc/self/fd")
            .map(|d| d.count())
            .unwrap_or(0)
    };
    let before = fds();
    let mut hs = Vec::new();
    for i in 0..1500u32 {
        let c2 = c.clone();
        hs.push(tokio::spawn(async move {
            let name = format!("r{}.flood.test", i);
            c2.handle_query(&q(i as u16, &name, QTYPE_A, None), false)
                .await
        }));
    }
    let mut peak = 0;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        peak = peak.max(fds());
    }
    println!(
        "[fix4] 1500 unique misses: fds before={} peak={} (+{})",
        before,
        peak,
        peak.saturating_sub(before)
    );
    for h in hs {
        let _ = h.await;
    }
    // <= 256 leaders x (hedge UDP socket + TCP) + 64 detached primaries + slack
    assert!(
        peak.saturating_sub(before) < 700,
        "fd growth must be bounded, got +{}",
        peak.saturating_sub(before)
    );
}

#[test]
fn fix5_safesearch_all_google_domains_and_nocookie() {
    for d in [
        "www.google.se",
        "google.se",
        "www.google.com.mx",
        "www.google.pl",
        "www.youtube-nocookie.com",
        "www.google.co.za",
    ] {
        let qq = q(9, d, QTYPE_A, None);
        let p = parse_dns_query(&qq).unwrap();
        assert!(
            build_safesearch_response(&qq, &p).is_some(),
            "{} must be enforced",
            d
        );
    }
    let qq = q(9, "www.google.se", QTYPE_SVCB, None);
    let p = parse_dns_query(&qq).unwrap();
    let r = build_safesearch_response(&qq, &p).expect("SVCB NODATA");
    assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
    let qq = q(9, "mail.google.se", QTYPE_A, None);
    let p = parse_dns_query(&qq).unwrap();
    assert!(build_safesearch_response(&qq, &p).is_none());
}

#[test]
fn fix6_rebinding_gaps() {
    assert!(!is_local_or_private_domain("attacker.box"));
    assert!(is_local_or_private_domain("fritz.box"));
    assert!(is_local_or_private_domain("nas.fritz.box"));
    assert!(is_local_or_private_domain("intranet"));
    assert!(is_private_or_non_global_v6(
        "64:ff9b::c0a8:0101".parse().unwrap()
    ));
    assert!(!is_private_or_non_global_v6(
        "64:ff9b::808:808".parse().unwrap()
    ));
    assert!(is_private_or_non_global_v6("fec0::1".parse().unwrap()));
    assert!(is_private_or_non_global_v6("ff02::1".parse().unwrap()));
    assert!(is_private_or_non_global_v4(Ipv4Addr::new(
        255, 255, 255, 255
    )));
    assert!(is_private_or_non_global_v4(Ipv4Addr::new(239, 1, 1, 1)));
    // CGNAT intentionally not private (fail-open: carrier/Tailscale services)
    assert!(!is_private_or_non_global_v4(Ipv4Addr::new(100, 64, 1, 1)));
}

#[tokio::test]
async fn fix6_custom_allow_exempts_split_dns_name_from_rebinding() {
    let (port, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(qq, None, [192, 168, 1, 10], 0))
    }))
    .await;
    let mut cfg = plain_cfg(port, "127.0.0.1:9");
    cfg.custom_allow.push("ha.example.com".into());
    let c = ctx(cfg);
    let r = c
        .handle_query(&q(1, "ha.example.com", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)))
    );
    let r = c
        .handle_query(&q(2, "other.example.com", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        "still protected without allow"
    );
}

#[tokio::test]
async fn fix7_opt_stripped_for_non_edns_and_do_bit_keyed() {
    let (port, seen) =
        udp_server(Arc::new(|qq: &[u8]| Some(resp(qq, None, [1, 2, 3, 4], 0)))).await;
    let c = ctx(plain_cfg(port, "127.0.0.1:9"));
    let _ = c
        .handle_query(&q(6, "edns.test", QTYPE_A, Some((4096, false))), false)
        .await
        .unwrap();
    let r = c
        .handle_query(&q(7, "edns.test", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([r[10], r[11]]),
        0,
        "no OPT for a non-EDNS client"
    );
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))));
    assert_eq!(seen.load(Ordering::SeqCst), 1, "non-EDNS served from cache");
    let _ = c
        .handle_query(&q(8, "edns.test", QTYPE_A, Some((1232, true))), false)
        .await
        .unwrap();
    assert_eq!(
        seen.load(Ordering::SeqCst),
        2,
        "DO=1 goes upstream (own cache key)"
    );
}

#[test]
fn fix8_chunked_huge_size_no_panic() {
    let r = std::panic::catch_unwind(|| {
        try_decode_http_chunked_complete(b"ffffffffffffffff\r\nabcd\r\n")
    });
    assert!(matches!(r, Ok(None)));
    assert_eq!(
        try_decode_http_chunked_complete(b"4\r\nabcd\r\n0\r\n\r\n"),
        Some(b"abcd".to_vec())
    );
    assert_eq!(
        try_decode_http_chunked_complete(b"4\r\nabcdXY0\r\n\r\n"),
        None,
        "bad chunk CRLF"
    );
}

#[test]
fn fix9_cache_byte_budget_and_oversize_skip() {
    let mut cache = DnsCache::new(100_000);
    let now = Instant::now();
    let key = |i: usize| CacheKey {
        qname: format!("n{}.test", i).into(),
        qtype: QTYPE_A,
        qclass: QCLASS_IN,
        do_bit: false,
        direct: false,
    };
    cache.insert(key(0), vec![0u8; CACHE_MAX_ENTRY_BYTES + 1], 60, now);
    assert_eq!(cache.len(), 0, "oversized answer not cached");
    for i in 0..3000 {
        cache.insert(key(i), vec![0u8; 4000], 60, now);
    }
    assert!(cache.bytes() <= CACHE_MAX_BYTES);
    assert!(cache.len() < 3000);
    // replacing an entry keeps accounting exact
    let before = cache.bytes();
    cache.insert(key(2999), vec![0u8; 100], 60, now);
    assert_eq!(cache.bytes(), before - 3900);
}

#[tokio::test]
async fn qa11_qname_case_echoes_client_question() {
    let (port, _) = udp_server(Arc::new(|qq: &[u8]| Some(resp(qq, None, [1, 2, 3, 4], 0)))).await;
    let c = ctx(plain_cfg(port, "127.0.0.1:9"));
    let _ = c
        .handle_query(&q(1, "WWW.Example.TEST", QTYPE_A, None), false)
        .await
        .unwrap();
    let qq2 = q(2, "www.example.test", QTYPE_A, None);
    let r = c.handle_query(&qq2, false).await.unwrap();
    let p = parse_dns_query(&qq2).unwrap();
    assert_eq!(&r[12..p.question_end], &qq2[12..p.question_end]);
}

#[test]
fn fix_fuzz_new_parsers_no_panic() {
    let mut s: u64 = 0x1234_5678_9abc_def1;
    let mut rnd = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    let qq = q(1, "a.example.com", QTYPE_A, Some((1232, true)));
    let base = resp(&qq, Some("b.example.net"), [1, 2, 3, 4], 0);
    for _ in 0..100_000 {
        let mut pkt = base.clone();
        for _ in 0..((rnd() % 6) as usize + 1) {
            let i = (rnd() as usize) % pkt.len();
            pkt[i] = rnd() as u8;
        }
        if rnd() % 4 == 0 {
            let l = (rnd() as usize) % pkt.len();
            pkt.truncate(l.max(1));
        }
        let _ = response_alias_targets(&pkt);
        let _ = response_matches_query(&pkt, &qq);
        let _ = find_opt_rr(&pkt);
        if let Ok(p) = parse_dns_query(&qq) {
            let _ = finalize_for_client(pkt.clone(), &qq, &p, false);
            let qn = q(1, "a.example.com", QTYPE_A, None);
            let pn = parse_dns_query(&qn).unwrap();
            let _ = finalize_for_client(pkt.clone(), &qn, &pn, false);
        }
        let _ = try_decode_http_chunked_complete(&pkt);
    }
}

/// DNS #6 follow-up: embedded-IPv4 IPv6 forms and HTTPS-record address hints.
#[test]
fn fix6b_rebinding_embedded_v4_and_svcb_hints() {
    assert!(
        is_private_or_non_global_v6("64:ff9b:1:c0a8:1:100::".parse().unwrap()),
        "RFC 8215 local NAT64 + 192.168.1.1"
    );
    assert!(
        !is_private_or_non_global_v6("64:ff9b:1:808:8:800::".parse().unwrap()),
        "RFC 8215 + 8.8.8.8"
    );
    assert!(
        is_private_or_non_global_v6("2002:c0a8:101::1".parse().unwrap()),
        "6to4 of 192.168.1.1"
    );
    assert!(
        !is_private_or_non_global_v6("2002:808:808::1".parse().unwrap()),
        "6to4 of 8.8.8.8"
    );
    assert!(
        is_private_or_non_global_v6("::10.0.0.1".parse().unwrap()),
        "IPv4-compatible 10.0.0.1"
    );
    assert!(!is_private_or_non_global_v6(
        "2001:4860:4860::8888".parse().unwrap()
    ));
    // CGNAT stays allowed (carrier / Tailscale, fail-open by design)
    assert!(!is_private_or_non_global_v6(
        "64:ff9b::6440:101".parse().unwrap()
    ));

    // HTTPS record: priority 1, target ".", alpn h2, ipv4hint 192.168.1.5
    let q = q(9, "svc.example.com", QTYPE_HTTPS, None);
    let p = parse_dns_query(&q).unwrap();
    let mk = |hint_key: u16, hint: &[u8]| {
        let mut rdata = vec![0, 1, 0];
        rdata.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2']);
        rdata.extend_from_slice(&hint_key.to_be_bytes());
        rdata.extend_from_slice(&(hint.len() as u16).to_be_bytes());
        rdata.extend_from_slice(hint);
        let mut out = Vec::new();
        out.extend_from_slice(&q[0..2]);
        out.extend_from_slice(&(FLAG_QR | FLAG_RD | FLAG_RA).to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
        out.extend_from_slice(&q[DNS_HEADER_LEN..p.question_end]);
        out.extend_from_slice(&[0xC0, 0x0C]);
        out.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
        out.extend_from_slice(&[0, 1, 0, 0, 1, 44]);
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
        out
    };
    assert!(has_dns_rebinding_answer(&mk(4, &[192, 168, 1, 5])));
    assert!(!has_dns_rebinding_answer(&mk(4, &[93, 184, 216, 34])));
    let v6: std::net::Ipv6Addr = "fd00::5".parse().unwrap();
    assert!(has_dns_rebinding_answer(&mk(6, &v6.octets())));
    let v6: std::net::Ipv6Addr = "2606:4700::1111".parse().unwrap();
    assert!(!has_dns_rebinding_answer(&mk(6, &v6.octets())));
    // truncated / malformed RDATA never panics and is not flagged
    let mut bad = mk(4, &[192, 168, 1, 5]);
    bad.truncate(bad.len() - 3);
    let _ = has_dns_rebinding_answer(&bad);
}

/// module #6b: the opt-in DoH host block never hits the Android Private DNS hostname.
#[test]
fn doh_bypass_block_spares_private_dns_hostname() {
    assert!(is_known_doh_host("dns.google"));
    set_private_dns_specifier("abc123.dns.nextdns.io\n");
    assert!(is_private_dns_host("abc123.dns.nextdns.io"));
    assert!(
        is_private_dns_host("dns.nextdns.io."),
        "parent of the specifier is spared too"
    );
    assert!(!is_private_dns_host("dns.google"));
    assert!(!is_private_dns_host("xdns.nextdns.io"));
    set_private_dns_specifier("null");
    assert!(!is_private_dns_host("dns.nextdns.io"));
    set_private_dns_specifier("");
}

/// Issue #15: per-app DNS rules apply only to the attributed app, answers carry TTL 0.
#[tokio::test]
async fn issue15_per_app_rules() {
    let (port, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(qq, None, [93, 184, 216, 34], 0))
    }))
    .await;
    let mut cfg = plain_cfg(port, "127.0.0.1:9");
    cfg.custom_block.push("tracker.example".into());
    cfg.app_rules.push(crate::config::AppRule {
        uid: 10123,
        domain: "shop.example".into(),
        action: "block".into(),
    });
    cfg.app_rules.push(crate::config::AppRule {
        uid: 10123,
        domain: "tracker.example".into(),
        action: "allow".into(),
    });
    let c = ctx(cfg);
    let ttl = |r: &[u8]| -> u32 {
        let p = parse_dns_query(r).unwrap();
        let o = p.question_end + 2 + 2 + 2;
        u32::from_be_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]])
    };
    // app 10123: shop blocked (and its subdomain), tracker allowed
    let r = c
        .handle_query_with_uid(&q(1, "m.shop.example", QTYPE_A, None), false, Some(10123))
        .await
        .unwrap();
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    let r = c
        .handle_query_with_uid(&q(2, "tracker.example", QTYPE_A, None), false, Some(10123))
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    assert_eq!(ttl(&r), 0, "per-app answer must not be cached by netd");
    // another app: global rules
    let r = c
        .handle_query_with_uid(&q(3, "shop.example", QTYPE_A, None), false, Some(10456))
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    assert_eq!(ttl(&r), 0, "domain with a per-app rule: TTL 0 for everyone");
    let r = c
        .handle_query_with_uid(&q(4, "tracker.example", QTYPE_A, None), false, Some(10456))
        .await
        .unwrap();
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    // unrelated domain keeps its normal TTL
    let r = c
        .handle_query_with_uid(&q(5, "news.example", QTYPE_A, None), false, Some(10456))
        .await
        .unwrap();
    assert!(ttl(&r) > 0);
    // the per-app log saw it
    let rows = c.stats.app_domains(10123);
    assert!(rows.iter().any(|r| r.domain == "m.shop.example"
        && r.stat.blocked == 1
        && r.stat.reason.as_deref() == Some("app_rule")));
    assert!(rows
        .iter()
        .any(|r| r.domain == "tracker.example" && r.stat.blocked == 0));
}

/// Issue #19: an allowlisted resolver is really allowed with "Block DoH bypass" on (not
/// answered NXDOMAIN and counted as `doh_bypass`), and a Direct DNS app is answered unfiltered.
#[tokio::test]
async fn issue19_allowlist_beats_doh_bypass_and_dns_direct_is_unfiltered() {
    let (port, _) = udp_server(Arc::new(|qq: &[u8]| {
        Some(resp(qq, None, [93, 184, 216, 34], 0))
    }))
    .await;
    let mut cfg = plain_cfg(port, "127.0.0.1:9");
    cfg.block_doh_bypass = true;
    cfg.custom_allow.push("dns.alidns.com".into());
    cfg.custom_block.push("ads.example".into());
    cfg.dns_direct_uids.push(10777);
    let c = ctx(cfg);
    // allowlisted DoH host resolves and is recorded as allowed
    let r = c
        .handle_query_with_uid(&q(1, "dns.alidns.com", QTYPE_A, None), false, Some(10123))
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    let rows = c.stats.app_domains(10123);
    assert!(rows
        .iter()
        .any(|r| r.domain == "dns.alidns.com" && r.stat.blocked == 0));
    assert!(!rows
        .iter()
        .any(|r| r.stat.reason.as_deref() == Some("doh_bypass")));
    // a DoH host the user did not allow is still blocked
    let r = c
        .handle_query_with_uid(&q(2, "dns.google", QTYPE_A, None), false, Some(10123))
        .await
        .unwrap();
    assert_ne!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    // Direct DNS app: its lookups that still reach IHateAds are not filtered
    let r = c
        .handle_query_with_uid(&q(3, "ads.example", QTYPE_A, None), false, Some(10777))
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    // other apps still filtered
    let r = c
        .handle_query_with_uid(&q(4, "ads.example", QTYPE_A, None), false, Some(10123))
        .await
        .unwrap();
    assert_eq!(first_a(&r), Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
}

// ---- rust-bugs #3: a '.' inside one label must not alias the dotted name ----

#[tokio::test]
async fn dotted_label_gets_formerr_and_never_touches_the_cache() {
    // Upstream would answer anything; the weird query must never reach it.
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let (port, _) = udp_server(Arc::new(move |qq: &[u8]| {
        h.fetch_add(1, Ordering::SeqCst);
        Some(resp(qq, None, [93, 184, 216, 34], 0))
    }))
    .await;
    let c = ctx(plain_cfg(port, "127.0.0.1:9"));
    let mut weird = Vec::new();
    weird.extend_from_slice(&0x4242u16.to_be_bytes());
    weird.extend_from_slice(&FLAG_RD.to_be_bytes());
    weird.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    weird.push(12);
    weird.extend_from_slice(b"www.bank.com");
    weird.push(0);
    weird.extend_from_slice(&QTYPE_A.to_be_bytes());
    weird.extend_from_slice(&QCLASS_IN.to_be_bytes());
    assert_eq!(parse_dns_query(&weird).err(), Some(ERR_DOT_IN_LABEL));
    let r = c.handle_query(&weird, false).await.expect("FORMERR reply");
    assert_eq!(r.len(), DNS_HEADER_LEN);
    assert_eq!(&r[0..2], &[0x42, 0x42]);
    assert_eq!(r[2] & 0x80, 0x80, "QR set");
    assert_eq!(r[3] & 0x0f, 1, "FORMERR");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "never forwarded");
    // The real name still resolves normally.
    let r = c
        .handle_query(&q(7, "www.bank.com", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    assert!(build_formerr_header(&[0u8; 5]).is_none());
}

// ---- perf #2: attribution only when needed, netd uid cache ----

#[test]
fn app_attribution_only_when_a_feature_needs_it() {
    use crate::config::AppRule;
    assert!(!needs_app_attribution(&[], &[], false));
    assert!(needs_app_attribution(&[10123], &[], false));
    let rule = AppRule {
        uid: 10123,
        domain: "x.example".into(),
        action: "block".into(),
    };
    assert!(needs_app_attribution(&[], &[rule], false));
    assert!(needs_app_attribution(&[], &[], true));
}

#[test]
fn netd_uid_cache_keeps_only_netd_and_expires() {
    let now = Instant::now();
    let netd: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let app: SocketAddr = "127.0.0.1:40002".parse().unwrap();
    netd_uid_cache_put(netd, crate::requester::AID_DNS, now);
    netd_uid_cache_put(app, 10123, now);
    assert_eq!(
        netd_uid_cache_get(netd, now),
        Some(crate::requester::AID_DNS)
    );
    assert_eq!(
        netd_uid_cache_get(app, now),
        None,
        "app sockets are never cached"
    );
    let v6: SocketAddr = "[::1]:40001".parse().unwrap();
    assert_eq!(
        netd_uid_cache_get(v6, now),
        None,
        "family is part of the key"
    );
    assert_eq!(
        netd_uid_cache_get(netd, now + NETD_UID_CACHE_TTL),
        None,
        "expired"
    );
}

// ---- rust-bugs #4: answers for a "Continue anyway" host carry short TTLs ----

#[test]
fn cap_response_ttls_lowers_only_long_ttls() {
    let qq = q(9, "short.example", QTYPE_A, None);
    let mut r = resp(&qq, None, [1, 2, 3, 4], 0);
    let ttl_at = r.len() - 10;
    r[ttl_at..ttl_at + 4].copy_from_slice(&3600u32.to_be_bytes());
    cap_response_ttls(&mut r, TEMP_ALLOW_MAX_TTL);
    assert_eq!(extract_response_ttl(&r), Some(TEMP_ALLOW_MAX_TTL));
    r[ttl_at..ttl_at + 4].copy_from_slice(&20u32.to_be_bytes());
    cap_response_ttls(&mut r, TEMP_ALLOW_MAX_TTL);
    assert_eq!(extract_response_ttl(&r), Some(20));
    zero_response_ttls(&mut r);
    assert_eq!(&r[ttl_at..ttl_at + 4], &0u32.to_be_bytes());
    assert_eq!(extract_response_ttl(&r), None, "TTL 0 is never cached");
}

#[tokio::test]
async fn temp_allowed_host_gets_capped_ttl() {
    let (port, _) = udp_server(Arc::new(|qq: &[u8]| {
        let mut r = resp(qq, None, [93, 184, 216, 34], 0);
        let at = r.len() - 10;
        r[at..at + 4].copy_from_slice(&3600u32.to_be_bytes());
        Some(r)
    }))
    .await;
    let c = ctx(plain_cfg(port, "127.0.0.1:9"));
    // Not temp allowed: the upstream TTL is kept.
    let r = c
        .handle_query(&q(1, "plain-ttl.example", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(extract_response_ttl(&r), Some(3600));
    crate::scam::allow_temporarily("ttl-scam.example");
    let r = c
        .handle_query(&q(2, "ttl-scam.example", QTYPE_A, None), false)
        .await
        .unwrap();
    assert_eq!(
        first_a(&r),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    assert_eq!(extract_response_ttl(&r), Some(TEMP_ALLOW_MAX_TTL));
    // From the cache too.
    let r = c
        .handle_query(&q(3, "ttl-scam.example", QTYPE_A, None), false)
        .await
        .unwrap();
    assert!(extract_response_ttl(&r).unwrap() <= TEMP_ALLOW_MAX_TTL);
}

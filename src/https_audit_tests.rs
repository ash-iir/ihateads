//! Regression tests for the 2026-12-04 net/MITM audit fixes (F2, F3, F4, F5, F6, F7, F8, F9,
//! F12). Several of these were `#[ignore]`d demonstrations in `net_mitm_bench.rs`; here they
//! assert the fixed behaviour. Time-based cases use tokio's paused clock.
use super::*;
use crate::config::Config;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

type ProxyHandle = tokio::task::JoinHandle<std::io::Result<()>>;

fn test_cfg() -> Config {
    let mut c = Config::default();
    c.filter_lists.clear();
    c
}

async fn spawn_proxy(cfg: Config) -> (DuplexStream, DuplexStream, ProxyHandle) {
    spawn_proxy_with(cfg, FilterEngine::new()).await
}

async fn spawn_proxy_with(
    cfg: Config,
    filter: Arc<FilterEngine>,
) -> (DuplexStream, DuplexStream, ProxyHandle) {
    spawn_proxy_for(cfg, filter, "news.example").await
}

/// As `spawn_proxy_with`, for a TLS connection whose SNI is `sni`.
async fn spawn_proxy_for(
    cfg: Config,
    filter: Arc<FilterEngine>,
    sni: &'static str,
) -> (DuplexStream, DuplexStream, ProxyHandle) {
    let (browser, proxy_c) = duplex(1 << 20);
    let (proxy_u, server) = duplex(1 << 20);
    let config: SharedConfig = Arc::new(crate::config::ConfigLock::new(cfg));
    let stats = Stats::new();
    let h = tokio::spawn(async move {
        let mut c = ConnBuf::new(proxy_c);
        let mut u = ConnBuf::new(proxy_u);
        proxy_http1(
            &mut c,
            &mut u,
            "https",
            Some(sni),
            None,
            &config,
            &filter,
            &stats,
        )
        .await
    });
    (browser, server, h)
}

async fn read_req(server: &mut DuplexStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while find_crlf2(&buf).is_none() {
        let n = server.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf
}

/// Reads one full `Content-Length` response (headers + body) from `s`.
async fn read_cl_response(s: &mut DuplexStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 65536];
    loop {
        if let Some(pos) = find_crlf2(&buf) {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let cl: usize = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())?
                })
                .unwrap_or(0);
            if buf.len() >= pos + 4 + cl {
                return (head, buf[pos + 4..pos + 4 + cl].to_vec());
            }
        }
        let n = s.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            return (String::from_utf8_lossy(&buf).to_string(), Vec::new());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

// ---------- F4 / F5: search + strip ----------

fn naive_find_ci(h: &[u8], n: &[u8], from: usize) -> Option<usize> {
    if n.is_empty() || h.len() < from + n.len() {
        return None;
    }
    h[from..]
        .windows(n.len())
        .position(|w| w.eq_ignore_ascii_case(n))
        .map(|p| p + from)
}

#[test]
fn find_ascii_ci_matches_naive_search() {
    let hay = b"xx<SCRIPT src=a></Script><scrip <script>tail</SCRIPT".as_slice();
    for needle in [
        b"<script".as_slice(),
        b"</script",
        b"tail",
        b"x",
        b"SCRIPT>",
        b"nope",
        b"</SCRIPT>",
    ] {
        for from in 0..=hay.len() + 1 {
            assert_eq!(
                find_ascii_ci(hay, needle, from),
                naive_find_ci(hay, needle, from),
                "needle {:?} from {}",
                String::from_utf8_lossy(needle),
                from
            );
        }
    }
    assert!(contains_ascii_ci(b"aBc", b"ABC"));
    assert!(!contains_ascii_ci(b"ab", b"abc"));
    assert_eq!(
        find_ascii_case_insensitive(b"..</HEAD>", b"</head>"),
        Some(2)
    );
}

#[test]
fn strip_unclosed_script_is_linear() {
    let filter = FilterEngine::new();
    let mut s = String::from("<html><head><script>var a='x';\n");
    while s.len() < 256 * 1024 {
        s.push_str("document.write('<script src=\"/x.js\">');\n");
    }
    let t = std::time::Instant::now();
    let out = strip_blocked_external_scripts(s.as_bytes(), "www.example.com", &filter);
    // Quadratic version: minutes in a debug build. Linear: milliseconds.
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "took {:?}",
        t.elapsed()
    );
    assert_eq!(out, s.as_bytes());
}

#[test]
fn pipeline_checks_cloudflare_once_on_the_original_page() {
    let base = |raw: &[u8]| HtmlPipelineInput {
        raw_body: raw.to_vec(),
        is_br: false,
        is_gzip: false,
        is_uncompressed: true,
        decode_limit: MAX_INJECT_HTML_BYTES,
        domain: "news.example".into(),
        filter: FilterEngine::new(),
        strip_scripts: true,
        collapse: true,
        cookie_reject: false,
        clean_links: false,
        desktop: false,
        css: Some(Arc::from("#cookie-wall-xyz { display: none !important; }")),
        anti_adblock: true,
        privacy_shield: true,
        element_picker: false,
        userscripts: Vec::new(),
        csp_nonce: None,
        meta_csp_scripts: false,
        meta_csp_styles: false,
        web: None,
        web_styles: false,
    };
    let page = b"<html><head><title>t</title></head><body>hi</body></html>";
    match run_html_pipeline(base(page)) {
        HtmlPipelineOutput::Injected(out) => {
            let out = String::from_utf8(out).unwrap();
            assert!(out.contains("data-ihateads=\"collapse-ads\""));
            assert!(out.contains("data-ihateads=\"anti-adblock\""));
            assert!(out.contains("data-ihateads=\"privacy-shield\""));
            assert!(out.contains("cookie-wall-xyz"));
        }
        _ => panic!("expected injection"),
    }
    let cf = b"<html><head><script>window.__cf_chl_opt={}</script></head><body></body></html>";
    match run_html_pipeline(base(cf)) {
        HtmlPipelineOutput::Decoded(out) => assert_eq!(out, cf.as_slice()),
        _ => panic!("challenge page must be left alone"),
    }
    // Undecodable gzip is forwarded as received.
    let mut bad = base(b"\x1f\x8bnot really gzip");
    bad.is_gzip = true;
    bad.is_uncompressed = false;
    match run_html_pipeline(bad) {
        HtmlPipelineOutput::Untouched(out) => assert_eq!(out, b"\x1f\x8bnot really gzip"),
        _ => panic!("expected untouched"),
    }
}

/// A page above the inline threshold goes through the blocking pool and is still injected
/// with a correct Content-Length.
#[tokio::test]
async fn big_document_is_injected_via_blocking_pool() {
    let (mut browser, mut server, _h) = spawn_proxy(test_cfg()).await;
    let mut body = String::from("<html><head><title>big</title></head><body>");
    while body.len() < 200 * 1024 {
        body.push_str("<p>lorem ipsum dolor sit amet</p>\n");
    }
    body.push_str("</body></html>");
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        server.write_all(resp.as_bytes()).await.unwrap();
        server
    });
    browser
        .write_all(b"GET / HTTP/1.1\r\nHost: news.example\r\nAccept: text/html\r\nSec-Fetch-Dest: document\r\n\r\n")
        .await
        .unwrap();
    let (head, got) = read_cl_response(&mut browser).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{}", head);
    let got = String::from_utf8(got).unwrap();
    assert!(got.contains("data-ihateads"));
    assert!(got.ends_with("</body></html>"));
    drop(srv);
}

// ---------- F2: only documents are buffered ----------

/// A fetch()/XHR of HTML (Sec-Fetch-Dest: empty) streams: the browser gets the first chunk
/// while the server is still holding the rest.
#[tokio::test]
async fn html_fetch_is_streamed_not_buffered() {
    for (accept, dest) in [
        ("*/*", Some("empty")),
        ("text/html", Some("empty")),
        ("*/*", None),
    ] {
        let (mut browser, mut server, _h) = spawn_proxy(test_cfg()).await;
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            let _ = read_req(&mut server).await;
            let head = "<html><head></head><body>";
            server
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n",
                        head.len(),
                        head
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let _ = rx.await; // only finish once the browser saw the first bytes
            let _ = server.write_all(b"0\r\n\r\n").await;
            server
        });
        let dest_hdr = dest
            .map(|d| format!("Sec-Fetch-Dest: {}\r\n", d))
            .unwrap_or_default();
        browser
            .write_all(
                format!(
                    "GET /frag HTTP/1.1\r\nHost: news.example\r\nAccept: {}\r\n{}\r\n",
                    accept, dest_hdr
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut b = [0u8; 1];
        let first = tokio::time::timeout(Duration::from_secs(5), browser.read_exact(&mut b)).await;
        assert!(
            first.is_ok(),
            "accept={} dest={:?}: response was buffered",
            accept,
            dest
        );
        let _ = tx.send(());
        drop(srv);
    }
}

/// Top-level documents (and frames) are still rewritten.
#[tokio::test]
async fn document_and_iframe_are_still_injected() {
    for (accept, dest) in [
        ("text/html,application/xhtml+xml", Some("document")),
        ("text/html", Some("iframe")),
        ("text/html,*/*", None),
    ] {
        let (mut browser, mut server, _h) = spawn_proxy(test_cfg()).await;
        let srv = tokio::spawn(async move {
            let _ = read_req(&mut server).await;
            let body = "<html><head></head><body>x</body></html>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            server.write_all(resp.as_bytes()).await.unwrap();
            server
        });
        let dest_hdr = dest
            .map(|d| format!("Sec-Fetch-Dest: {}\r\n", d))
            .unwrap_or_default();
        browser
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: news.example\r\nAccept: {}\r\n{}\r\n",
                    accept, dest_hdr
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let (_, body) = read_cl_response(&mut browser).await;
        assert!(
            String::from_utf8_lossy(&body).contains("data-ihateads"),
            "accept={} dest={:?} not injected",
            accept,
            dest
        );
        drop(srv);
    }
}

// ---------- F3: timeouts ----------

#[tokio::test(start_paused = true)]
async fn long_poll_longer_than_30s_is_answered() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        tokio::time::sleep(Duration::from_secs(120)).await;
        let _ = server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
        server
    });
    browser
        .write_all(
            b"POST /channel/bind HTTP/1.1\r\nHost: news.example\r\nContent-Length: 0\r\n\r\n",
        )
        .await
        .unwrap();
    let (head, body) = read_cl_response(&mut browser).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{}", head);
    assert_eq!(body, b"ok");
    assert!(h.await.unwrap().is_ok());
    drop(srv);
}

#[tokio::test(start_paused = true)]
async fn sse_survives_long_quiet_gaps() {
    let (mut browser, mut server, _h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\ndata: 1\r\n")
            .await
            .unwrap();
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(400)).await; // > BODY_IDLE_TIMEOUT
            if server.write_all(b"3\r\n:\n\n\r\n").await.is_err() {
                break;
            }
        }
        server
    });
    browser
        .write_all(
            b"GET /events HTTP/1.1\r\nHost: news.example\r\nAccept: text/event-stream\r\n\r\n",
        )
        .await
        .unwrap();
    let mut got = Vec::new();
    let mut tmp = [0u8; 1024];
    while got.windows(8).filter(|w| w == b"3\r\n:\n\n\r\n").count() < 3 {
        let n = browser.read(&mut tmp).await.unwrap();
        assert!(n > 0, "stream cut after {} bytes", got.len());
        got.extend_from_slice(&tmp[..n]);
    }
    drop(srv);
}

#[tokio::test(start_paused = true)]
async fn idle_client_is_closed_after_client_idle_timeout() {
    let (_browser, _server, h) = spawn_proxy(test_cfg()).await;
    let t = tokio::time::Instant::now();
    let r = h.await.unwrap();
    assert!(r.is_err());
    assert!(t.elapsed() >= CLIENT_IDLE_TIMEOUT && t.elapsed() < CLIENT_IDLE_TIMEOUT * 2);
}

// ---------- F8: upstream keep-alive close ----------

#[tokio::test(start_paused = true)]
async fn upstream_idle_close_closes_browser_side() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        drop(server); // origin idle-timeout close
    });
    browser
        .write_all(b"GET /a HTTP/1.1\r\nHost: news.example\r\n\r\n")
        .await
        .unwrap();
    let (head, body) = read_cl_response(&mut browser).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    assert_eq!(body, b"ok");
    srv.await.unwrap();
    // The proxy notices the upstream FIN and closes the browser connection.
    let r = tokio::time::timeout(Duration::from_secs(1), h).await;
    assert!(matches!(r, Ok(Ok(Ok(())))), "proxy did not close: {:?}", r);
    let mut rest = Vec::new();
    let _ = browser.read_to_end(&mut rest).await;
    assert!(rest.is_empty());
}

// ---------- F12a: Expect: 100-continue ----------

#[tokio::test(start_paused = true)]
async fn expect_100_continue_does_not_stall() {
    let (mut browser, mut server, _h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let req = read_req(&mut server).await;
        let req_s = String::from_utf8_lossy(&req).to_ascii_lowercase();
        assert!(
            !req_s.contains("expect:"),
            "Expect header forwarded: {}",
            req_s
        );
        let mut got = req[find_crlf2(&req).map(|p| p + 4).unwrap_or(req.len())..].to_vec();
        let mut tmp = [0u8; 64];
        while got.len() < 5 {
            let n = server.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(got, b"hello");
        server
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        server
    });
    let t = tokio::time::Instant::now();
    browser
        .write_all(b"PUT /upload HTTP/1.1\r\nHost: news.example\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
        .await
        .unwrap();
    let mut b = [0u8; 25];
    browser.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"HTTP/1.1 100 Continue\r\n\r\n");
    browser.write_all(b"hello").await.unwrap();
    let (head, _) = read_cl_response(&mut browser).await;
    assert!(head.starts_with("HTTP/1.1 201"), "{}", head);
    assert!(t.elapsed() < Duration::from_secs(1));
    drop(srv);
}

// ---------- F7: tunnels ----------

#[tokio::test(start_paused = true)]
async fn websocket_tunnel_is_reaped_after_browser_closes() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let _srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();
        std::future::pending::<()>().await; // dead upstream: never sends, never closes
        drop(server);
    });
    browser
        .write_all(b"GET /ws HTTP/1.1\r\nHost: news.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        .await
        .unwrap();
    let mut b = [0u8; 128];
    let _ = browser.read(&mut b).await.unwrap();
    drop(browser);
    let r = tokio::time::timeout(TUNNEL_HALF_CLOSE_GRACE + Duration::from_secs(5), h).await;
    assert!(r.is_ok(), "tunnel still alive after browser closed");
}

#[tokio::test(start_paused = true)]
async fn tunnel_closes_after_idle_timeout_and_relays_data() {
    let (mut a_peer, mut a) = duplex(4096);
    let (mut b, mut b_peer) = duplex(4096);
    let t = tokio::time::Instant::now();
    let h = tokio::spawn(async move {
        tunnel_bidirectional(&mut a, &mut b, Duration::from_secs(600)).await;
    });
    a_peer.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    b_peer.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");
    b_peer.write_all(b"pong").await.unwrap();
    a_peer.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pong");
    h.await.unwrap();
    let e = t.elapsed();
    assert!(
        e >= Duration::from_secs(600) && e < Duration::from_secs(605),
        "{:?}",
        e
    );
}

#[tokio::test(start_paused = true)]
async fn tunnel_half_close_is_propagated() {
    let (mut a_peer, mut a) = duplex(4096);
    let (mut b, mut b_peer) = duplex(4096);
    let h = tokio::spawn(async move {
        tunnel_bidirectional(&mut a, &mut b, Duration::from_secs(600)).await;
    });
    a_peer.write_all(b"req").await.unwrap();
    a_peer.shutdown().await.unwrap();
    let mut got = Vec::new();
    b_peer.read_to_end(&mut got).await.unwrap(); // sees EOF after the data
    assert_eq!(got, b"req");
    // The other direction still works during the grace period.
    b_peer.write_all(b"resp").await.unwrap();
    let mut buf = [0u8; 4];
    a_peer.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"resp");
    drop(b_peer);
    h.await.unwrap();
}

#[test]
fn accept_backoff_on_fd_exhaustion() {
    let emfile = std::io::Error::from_raw_os_error(libc::EMFILE);
    let enfile = std::io::Error::from_raw_os_error(libc::ENFILE);
    let aborted = std::io::Error::from_raw_os_error(libc::ECONNABORTED);
    assert_eq!(accept_error_backoff(&emfile), Duration::from_millis(100));
    assert_eq!(accept_error_backoff(&enfile), Duration::from_millis(100));
    assert!(accept_error_backoff(&aborted) < Duration::from_millis(100));
}

#[tokio::test]
async fn keepalive_is_enabled_on_sockets() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let s = TcpStream::connect(addr).await.unwrap();
    set_tcp_keepalive(&s);
    let get = |level, name| {
        let mut v: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: valid fd, out-pointers to properly sized locals.
        unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                level,
                name,
                &mut v as *mut libc::c_int as *mut libc::c_void,
                &mut len,
            )
        };
        v
    };
    assert_ne!(get(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE), 60);
    assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 15);
    assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPCNT), 4);
}

// ---------- F6: happy eyeballs ----------

#[test]
fn happy_eyeballs_prefers_other_family_and_interleaves() {
    let dst: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let addrs: Vec<SocketAddr> = vec![
        "[2001:db8::1]:443".parse().unwrap(),
        "[2001:db8::2]:443".parse().unwrap(),
        "[2001:db8::3]:443".parse().unwrap(),
        "192.0.2.1:443".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
        "192.0.2.1:443".parse().unwrap(),
    ];
    let out = order_happy_eyeballs_alts(dst, addrs);
    let expect: Vec<SocketAddr> = vec![
        "192.0.2.1:443".parse().unwrap(),
        "[2001:db8::2]:443".parse().unwrap(),
        "192.0.2.2:443".parse().unwrap(),
        "[2001:db8::3]:443".parse().unwrap(),
    ];
    assert_eq!(out, expect);
}

/// Original IPv6 destination unreachable, IPv4 alternative reachable: connects via IPv4
/// and remembers that IPv6 is broken.
#[tokio::test]
async fn happy_eyeballs_falls_back_to_ipv4_and_remembers() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accept = tokio::spawn(async move { l.accept().await.map(|_| ()) });
    // Nothing listens on [::1]:port (or IPv6 is unavailable): the original destination fails.
    let dst: SocketAddr = format!("[::1]:{}", port).parse().unwrap();
    mark_v6_broken(false);
    let s = tokio::time::timeout(
        Duration::from_secs(5),
        connect_with_happy_eyeballs(dst, "127.0.0.1", None),
    )
    .await
    .expect("connect hung")
    .expect("connect failed");
    assert!(s.peer_addr().unwrap().is_ipv4());
    assert!(v6_marked_broken());
    mark_v6_broken(false);
    assert!(!v6_marked_broken());
    let _ = accept.await;
}

// ---------- F9 / F12b helpers ----------

#[test]
fn cosmetic_css_is_cached_per_host() {
    let f = FilterEngine::new();
    let a = f.cosmetic_css_cached("www.example.com");
    let b = f.cosmetic_css_cached("www.example.com");
    match (a, b) {
        (Some(a), Some(b)) => assert!(Arc::ptr_eq(&a, &b)),
        (None, None) => {}
        _ => panic!("cache changed result"),
    }
}

#[test]
fn tls_record_len_from_header() {
    assert_eq!(
        tls_first_record_len(&[0x16, 0x03, 0x01, 0x07, 0xd0, 0x01]),
        5 + 2000
    );
    assert_eq!(tls_first_record_len(&[0x16, 0x03]), 2);
}

/// A ClientHello whose SNI sits past the first 2 KiB and that arrives in two pieces still
/// gets its SNI read: `handle_client` keeps peeking until the whole record is there.
#[tokio::test]
async fn sni_past_2k_in_split_client_hello_is_found() {
    // Build a ClientHello with a 3000-byte padding extension before server_name.
    let host = b"late-sni.example";
    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x15]);
    exts.extend_from_slice(&(3000u16).to_be_bytes());
    exts.extend(std::iter::repeat_n(0u8, 3000));
    let mut sni = Vec::new();
    sni.extend_from_slice(&((host.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
    sni.extend_from_slice(host);
    exts.extend_from_slice(&[0x00, 0x00]);
    exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni);
    let mut body = vec![0x03, 0x03];
    body.extend(std::iter::repeat_n(0u8, 32));
    body.push(0); // session id
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut hs = vec![0x01];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    assert!(rec.len() > 3000);
    assert_eq!(parse_tls_sni(&rec[..2048]), None);
    assert_eq!(parse_tls_sni(&rec).as_deref(), Some("late-sni.example"));

    // Real socket: send the record in two writes and peek the way handle_client does.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let rec2 = rec.clone();
    let w = tokio::spawn(async move {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&rec2[..1500]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.write_all(&rec2[1500..]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let (srv, _) = l.accept().await.unwrap();
    let head = peek_initial_bytes(&srv).await.expect("peek failed");
    assert_eq!(head.len(), rec.len());
    assert_eq!(parse_tls_sni(&head).as_deref(), Some("late-sni.example"));
    w.await.unwrap();
}

// ---------- Web filters (cosmetic filters + scriptlets of the HTTPS filter engine) ----------

/// Serves `page` (with a `script-src 'self'` CSP) for one request to `path` on news.example,
/// with the given custom rules loaded into the web filters, and returns the response head and body.
async fn fetch_with_rules(rules: &[&str], allow: &[&str], path: &str) -> (String, String) {
    let mut cfg = test_cfg();
    cfg.custom_block = rules.iter().map(|r| r.to_string()).collect();
    cfg.custom_allow = allow.iter().map(|r| r.to_string()).collect();
    let filter = FilterEngine::new();
    filter.load_from_disk(&cfg);
    filter.web().load_with(
        &cfg,
        &std::env::temp_dir(),
        crate::webfilter::test_library(),
        0,
    );
    let (mut browser, mut server, _h) = spawn_proxy_with(cfg, filter).await;
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        let body = "<html><head><title>t</title><script>var page=1;</script></head><body><div class=\"promo\">x</div>hi</body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Security-Policy: script-src 'self'\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        server.write_all(resp.as_bytes()).await.unwrap();
        server
    });
    browser
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: news.example\r\nAccept: text/html\r\nSec-Fetch-Dest: document\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let (head, got) = read_cl_response(&mut browser).await;
    drop(srv);
    (head, String::from_utf8(got).unwrap())
}

#[tokio::test]
async fn v131_web_scriptlets_are_injected_first_with_the_csp_nonce() {
    let (head, body) = fetch_with_rules(
        &[
            "news.example##+js(set-flag, adsOff)",
            "other.example##+js(set-flag, nope)",
            "##.promo",
        ],
        &[],
        "/article",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let tag = body
        .find("data-ihateads=\"scriptlets\"")
        .expect("scriptlet tag");
    // Right after `<head>`, before every other injected script and the page's own.
    assert!(body.starts_with("<html><head><script nonce=\""), "{body}");
    assert_eq!(body.find("data-ihateads="), Some(tag));
    assert!(body.contains("data-ihateads=\"privacy-shield\""));
    assert!(tag < body.find("var page=1").unwrap());
    assert!(body.contains("setFlag(\"adsOff\")"), "{body}");
    assert!(!body.contains("setFlag(\"nope\")"));
    // Generic hiding rule for a class the page uses.
    assert!(body.contains(".promo{display:none!important}"), "{body}");
    // The nonce on the tag is the one added to the page's CSP.
    let nonce_start = "<html><head><script nonce=\"".len();
    let nonce = &body[nonce_start..nonce_start + body[nonce_start..].find('"').unwrap()];
    let want = format!("'nonce-{nonce}'");
    assert!(head.contains(want.as_str()), "{head}");
}

#[tokio::test]
async fn v131_web_scriptlets_skip_sign_in_paths_allowlisted_sites_and_exceptions() {
    let rule = "news.example##+js(set-flag, adsOff)";
    let (_, body) = fetch_with_rules(&[rule], &[], "/login?next=/").await;
    assert!(!body.contains("data-ihateads=\"scriptlets\""));
    let (_, body) =
        fetch_with_rules(&[rule, "news.example#@#+js(set-flag, adsOff)"], &[], "/").await;
    assert!(!body.contains("data-ihateads=\"scriptlets\""));
    // The same line in the allow list turns it off too.
    let (_, body) = fetch_with_rules(&[rule], &[rule], "/").await;
    assert!(!body.contains("data-ihateads=\"scriptlets\""));
    // A site on the allow list gets no web filters at all.
    let (_, body) = fetch_with_rules(&[rule, "##.promo"], &["news.example"], "/").await;
    assert!(!body.contains("data-ihateads=\"scriptlets\"") && !body.contains(".promo{"));
    let (_, body) = fetch_with_rules(&[rule], &[], "/").await;
    assert!(body.contains("data-ihateads=\"scriptlets\""));
    assert!(web_scripts_allowed("other.example", "/"));
    assert!(!web_scripts_allowed("other.example", "/oauth/authorize"));
}

#[tokio::test]
async fn v131_web_network_rules_block_and_redirect() {
    // The rules are in the web filters only (as list rules would be), not in the DNS engine.
    let cfg = test_cfg();
    let mut web_cfg = test_cfg();
    web_cfg.custom_block = vec![
        "||ads.example^$third-party".to_string(),
        "||cdn.example/lib.js$script,redirect=noop.js".to_string(),
    ];
    let filter = FilterEngine::new();
    filter.load_from_disk(&cfg);
    filter.web().load_with(
        &web_cfg,
        &std::env::temp_dir(),
        crate::webfilter::test_library(),
        0,
    );
    for (host, path, want) in [
        ("cdn.example", "/lib.js", "(function(){})();"),
        ("ads.example", "/x.png", ""),
    ] {
        let (mut browser, _server, _h) = spawn_proxy_for(cfg.clone(), filter.clone(), host).await;
        browser
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nReferer: https://news.example/a\r\nSec-Fetch-Dest: script\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        // Blocked: answered by the proxy itself (the upstream side never replies here).
        let (head, body) =
            tokio::time::timeout(Duration::from_secs(5), read_cl_response(&mut browser))
                .await
                .unwrap_or_default();
        let resp = format!("{head}\r\n\r\n{}", String::from_utf8_lossy(&body));
        assert!(resp.starts_with("HTTP/1.1 "), "{host}: {resp}");
        assert!(!resp.contains("IHateAds"), "{host}: {resp}");
        if want.is_empty() {
            // Plain block: the usual stand-in (here the 1x1 image, anti-adblock is on).
            assert!(!resp.contains("application/javascript"), "{resp}");
        } else {
            assert!(
                resp.starts_with("HTTP/1.1 200") && resp.ends_with(want),
                "{resp}"
            );
            assert!(
                resp.contains("Content-Type: application/javascript"),
                "{resp}"
            );
        }
    }
}

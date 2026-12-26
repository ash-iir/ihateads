//! QA harness for the 2026-12-04 net/MITM audit. All tests are `#[ignore]`;
//! run with: IHATEADS_DATA_DIR=/tmp/iha_data cargo test --release net_mitm_bench -- --ignored --nocapture --test-threads=1
use super::*;
use crate::config::Config;
use std::io::Write;
use std::time::Instant;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

fn real_filter() -> Arc<FilterEngine> {
    if std::env::var("IHATEADS_DATA_DIR").is_err() {
        std::env::set_var("IHATEADS_DATA_DIR", "/tmp/iha_data");
    }
    let cfg = Config::default();
    let f = FilterEngine::new();
    let t = Instant::now();
    let st = f.load_from_disk(&cfg);
    eprintln!("[bench] filter load {:?}: {:?}", t.elapsed(), st);
    f
}

const SAMPLE_URLS: &[(&str, &str, Option<&str>)] = &[
    ("www.nytimes.com", "https://www.nytimes.com/2026/12/03/world/europe/some-article-title.html?smid=nytcore-ios-share", None),
    ("static01.nyt.com", "https://static01.nyt.com/images/2026/12/03/multimedia/03xyz-photo/03xyz-photo-superJumbo.jpg?quality=75&auto=webp", Some("www.nytimes.com")),
    ("cdn.jsdelivr.net", "https://cdn.jsdelivr.net/npm/react-dom@18.2.0/umd/react-dom.production.min.js", Some("example.org")),
    ("i.ytimg.com", "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg?sqp=-oaymwEcCNACELwBSFXyq4qpAw4IARUAAIhCGAFwAcABBg", Some("m.youtube.com")),
    ("www.aftonbladet.se", "https://www.aftonbladet.se/_next/static/chunks/pages/_app-5b1e4b1b2c3d4e5f.js", None),
    ("fonts.gstatic.com", "https://fonts.gstatic.com/s/roboto/v30/KFOmCnqEu92Fr1Mu4mxK.woff2", Some("www.example.com")),
];

#[test]
#[ignore]
fn bench_filter_per_request_cost() {
    let f = real_filter();
    let iters = 2000;
    let t = Instant::now();
    let mut blocked = 0;
    for _ in 0..iters {
        for (d, u, init) in SAMPLE_URLS {
            let tp = compute_is_third_party(d, *init, None);
            if f.check_https_url(d, u, *init, tp).blocked {
                blocked += 1;
            }
        }
    }
    let per = t.elapsed() / (iters * SAMPLE_URLS.len() as u32);
    eprintln!(
        "[bench] check_https_url: {:?}/request (blocked={})",
        per, blocked
    );

    let t = Instant::now();
    let mut total = 0usize;
    for _ in 0..iters {
        total += f
            .cosmetic_css("www.nytimes.com")
            .map(|s| s.len())
            .unwrap_or(0);
    }
    eprintln!(
        "[bench] cosmetic_css: {:?}/call, {} bytes/call (computed for EVERY non-range GET, incl. images/js)",
        t.elapsed() / iters,
        total / iters as usize
    );
}

fn synthetic_page(target_len: usize) -> Vec<u8> {
    let mut s = String::with_capacity(target_len + 4096);
    s.push_str(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Bench</title>",
    );
    for i in 0..40 {
        if i % 8 == 0 {
            s.push_str(&format!("<script async src=\"https://securepubads.g.doubleclick.net/tag/js/gpt{}.js\"></script>", i));
        } else {
            s.push_str(&format!(
                "<script defer src=\"/_next/static/chunks/{}-abcdef0123456789.js\"></script>",
                i
            ));
        }
    }
    s.push_str("<link rel=\"stylesheet\" href=\"/static/app.css\"></head><body>");
    // big inline hydration blob like Next.js/__NUXT__ pages
    s.push_str("<script id=\"__NEXT_DATA__\" type=\"application/json\">{\"props\":{\"items\":[");
    let mut i = 0;
    while s.len() < target_len / 2 {
        s.push_str(&format!(
            "{{\"id\":{},\"title\":\"Item number {} with some text\",\"url\":\"/a/{}\"}},",
            i, i, i
        ));
        i += 1;
    }
    s.push_str("{}]}}</script>");
    let mut j = 0;
    while s.len() < target_len {
        s.push_str(&format!("<div class=\"card c{}\"><a href=\"/article/{}\"><img src=\"/img/{}.jpg\" alt=\"\"><h3>Headline {} lorem ipsum dolor sit amet</h3></a></div>\n", j % 7, j, j, j));
        if j % 50 == 0 {
            s.push_str(&format!(
                "<script src=\"https://cdn{}.example-cdn.com/widget.js\"></script>",
                j % 5
            ));
        }
        j += 1;
    }
    s.push_str("</body></html>");
    s.into_bytes()
}

#[test]
#[ignore]
fn bench_html_injection_pipeline() {
    let f = real_filter();
    for &size in &[300 * 1024usize, 1536 * 1024, 3900 * 1024] {
        let page = synthetic_page(size);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        enc.write_all(&page).unwrap();
        let gz = enc.finish().unwrap();
        let css = f.cosmetic_css("www.example.com");

        let reps = 5u32;
        let mut t_dec = Duration::ZERO;
        let mut t_cf = Duration::ZERO;
        let mut t_strip = Duration::ZERO;
        let mut t_collapse = Duration::ZERO;
        let mut t_inject = Duration::ZERO;
        let mut out_len = 0;
        for _ in 0..reps {
            let t = Instant::now();
            let plain = try_decompress_gzip_bounded(&gz, MAX_COSMETIC_HTML_BYTES).unwrap();
            t_dec += t.elapsed();
            let t = Instant::now();
            let _ = is_cloudflare_challenge_html(&plain);
            t_cf += t.elapsed();
            let t = Instant::now();
            let stripped = strip_blocked_external_scripts(&plain, "www.example.com", &f);
            t_strip += t.elapsed();
            let t = Instant::now();
            let col = inject_collapse_scriptlet(&stripped, Some("abc"));
            t_collapse += t.elapsed();
            let t = Instant::now();
            let inj =
                inject_html_payload(&col, css.as_deref(), true, true, &[], Some("abc"), false);
            t_inject += t.elapsed();
            out_len = inj.len();
        }
        let total = (t_dec + t_cf + t_strip + t_collapse + t_inject) / reps;
        eprintln!(
            "[bench] html {} KiB (gz {} KiB): gunzip {:?}, cf-scan {:?}, strip_blocked {:?}, collapse {:?}, inject {:?} => total {:?}/page, out {} KiB (sent uncompressed)",
            page.len() / 1024,
            gz.len() / 1024,
            t_dec / reps,
            t_cf / reps,
            t_strip / reps,
            t_collapse / reps,
            t_inject / reps,
            total,
            out_len / 1024
        );
    }
}

/// The pipeline as the proxy now runs it (one Cloudflare scan, consuming buffers, cached CSS).
#[test]
#[ignore]
fn bench_html_pipeline_as_shipped() {
    let f = real_filter();
    for &size in &[300 * 1024usize, 1536 * 1024, 3900 * 1024] {
        let page = synthetic_page(size);
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(6));
        enc.write_all(&page).unwrap();
        let gz = enc.finish().unwrap();
        let reps = 5u32;
        let t = Instant::now();
        let mut out_len = 0;
        for _ in 0..reps {
            let css = f.cosmetic_css_cached("www.example.com");
            let out = run_html_pipeline(HtmlPipelineInput {
                raw_body: gz.clone(),
                is_br: false,
                is_gzip: true,
                is_uncompressed: false,
                decode_limit: MAX_INJECT_HTML_BYTES,
                domain: "www.example.com".into(),
                filter: f.clone(),
                strip_scripts: true,
                collapse: true,
                cookie_reject: false,
                clean_links: false,
                desktop: false,
                css,
                anti_adblock: true,
                privacy_shield: true,
                element_picker: false,
                userscripts: Vec::new(),
                csp_nonce: Some("abc".into()),
                meta_csp_scripts: true,
                meta_csp_styles: true,
                web: None,
                web_styles: false,
            });
            if let HtmlPipelineOutput::Injected(v) = out {
                out_len = v.len();
            }
        }
        eprintln!(
            "[bench] pipeline (fixed) html {} KiB: {:?}/page, out {} KiB",
            page.len() / 1024,
            t.elapsed() / reps,
            out_len / 1024
        );
    }
    let iters = 2000u32;
    let t = Instant::now();
    for _ in 0..iters {
        let _ = f.cosmetic_css_cached("www.nytimes.com");
    }
    eprintln!(
        "[bench] cosmetic_css_cached: {:?}/call",
        t.elapsed() / iters
    );
}

/// Pathological HTML: a `<script>` without a closing tag followed by many `<script` tags.
#[test]
#[ignore]
fn bench_unclosed_script_quadratic() {
    let f = real_filter();
    let mut s = String::from("<html><head><script>var a='x';\n");
    // 2 MiB of "<script" occurrences inside a never-closed script (e.g. truncated / document.write heavy page)
    while s.len() < 2 * 1024 * 1024 {
        s.push_str("document.write('<script src=\"/x.js\">');\n");
    }
    let t = Instant::now();
    let _ = strip_blocked_external_scripts(s.as_bytes(), "www.example.com", &f);
    eprintln!(
        "[bench] unclosed-script strip on {} KiB: {:?}",
        s.len() / 1024,
        t.elapsed()
    );
}

async fn spawn_proxy(
    cfg: Config,
) -> (
    tokio::io::DuplexStream,
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (browser, proxy_c) = duplex(1 << 20);
    let (proxy_u, server) = duplex(1 << 20);
    let config: SharedConfig = Arc::new(crate::config::ConfigLock::new(cfg));
    let filter = FilterEngine::new();
    let stats = Stats::new();
    let h = tokio::spawn(async move {
        let mut c = ConnBuf::new(proxy_c);
        let mut u = ConnBuf::new(proxy_u);
        proxy_http1(
            &mut c,
            &mut u,
            "https",
            Some("news.example"),
            None,
            &config,
            &filter,
            &stats,
        )
        .await
    });
    (browser, server, h)
}

fn test_cfg() -> Config {
    let mut c = Config::default();
    c.filter_lists.clear();
    c
}

async fn read_req(server: &mut tokio::io::DuplexStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    while find_crlf2(&buf).is_none() {
        let n = server.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    buf
}

/// Streaming HTML (early-flushed <head>) is held back until the whole document arrives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn ttfb_html_buffering() {
    for (accept, ctype) in [
        ("text/html,application/xhtml+xml", "text/html"),
        ("*/*", "text/html"),
        ("*/*", "text/plain"),
    ] {
        let (mut browser, mut server, _h) = spawn_proxy(test_cfg()).await;
        let ctype_s = ctype.to_string();
        let srv = tokio::spawn(async move {
            let _ = read_req(&mut server).await;
            let head = "<html><head><title>x</title><link rel=stylesheet href=/a.css></head><body>";
            server.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n", ctype_s, head.len(), head).as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1500)).await; // slow backend renders the body
            let body = "<p>hello</p></body></html>";
            server
                .write_all(format!("{:x}\r\n{}\r\n0\r\n\r\n", body.len(), body).as_bytes())
                .await
                .unwrap();
            server
        });
        let t = Instant::now();
        browser
            .write_all(
                format!(
                    "GET / HTTP/1.1\r\nHost: news.example\r\nAccept: {}\r\n\r\n",
                    accept
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut b = [0u8; 1];
        browser.read_exact(&mut b).await.unwrap();
        eprintln!(
            "[ttfb] Accept: {:<35} resp {:<10} first byte after {:?}",
            accept,
            ctype,
            t.elapsed()
        );
        let _ = srv.await;
    }
}

/// Long-poll / slow TTFB > 30 s is cut by IO_TIMEOUT (virtual time).
#[tokio::test(start_paused = true)]
#[ignore]
async fn long_poll_cut_at_30s() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        tokio::time::sleep(Duration::from_secs(45)).await; // server holds the long-poll
        let _ = server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
    });
    let t = tokio::time::Instant::now();
    browser.write_all(b"POST /channel/bind?TYPE=xmlhttp HTTP/1.1\r\nHost: news.example\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let _ = browser.read_to_end(&mut out).await;
    let r = h.await.unwrap();
    eprintln!(
        "[longpoll] browser got {} bytes after {:?} (virtual); proxy result: {:?}",
        out.len(),
        t.elapsed(),
        r.err()
    );
    srv.abort();
}

/// SSE stream with a 40 s heartbeat is dropped after 30 s of silence.
#[tokio::test(start_paused = true)]
#[ignore]
async fn sse_heartbeat_cut() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        server.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n7\r\ndata: 1\r\n").await.unwrap();
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_secs(40)).await;
            if server.write_all(b"3\r\n:\n\n\r\n").await.is_err() {
                break;
            }
        }
        let _ = server.write_all(b"0\r\n\r\n").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(server);
    });
    let t = tokio::time::Instant::now();
    browser.write_all(b"GET /events HTTP/1.1\r\nHost: news.example\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    let _ = browser.read_to_end(&mut out).await;
    let r = h.await.unwrap();
    eprintln!(
        "[sse] stream closed after {:?} (virtual), {} bytes; proxy: {:?}",
        t.elapsed(),
        out.len(),
        r.err()
    );
    srv.abort();
}

/// Upstream closes an idle keep-alive connection; proxy keeps the browser side open and
/// the next request gets an empty response (no 502), or a POST is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn upstream_keepalive_close_race() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nKeep-Alive: timeout=1\r\n\r\nok")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(server); // server idle-timeout close
    });
    browser
        .write_all(b"GET /a HTTP/1.1\r\nHost: news.example\r\n\r\n")
        .await
        .unwrap();
    let mut first = vec![0u8; 256];
    let n = browser.read(&mut first).await.unwrap();
    eprintln!("[keepalive] first response {} bytes", n);
    srv.await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let still_open = !h.is_finished();
    let write_ok = browser
        .write_all(b"POST /submit HTTP/1.1\r\nHost: news.example\r\nContent-Length: 5\r\n\r\nhello")
        .await
        .is_ok();
    let mut out = Vec::new();
    let _ = browser.read_to_end(&mut out).await;
    eprintln!("[keepalive] browser conn still open after upstream FIN: {}; second request written: {}, got {} bytes ({:?}); proxy: {:?}", still_open, write_ok, out.len(), String::from_utf8_lossy(&out), h.await.ok().and_then(|r| r.err()));
}

/// `Expect: 100-continue` deadlocks until the 30 s IO timeout.
#[tokio::test(start_paused = true)]
#[ignore]
async fn expect_100_continue_stall() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let srv = tokio::spawn(async move {
        let req = read_req(&mut server).await;
        if !req.is_empty() {
            let _ = server.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
        }
        let mut tmp = [0u8; 64];
        let _ = server.read(&mut tmp).await;
        let _ = server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await;
    });
    let t = tokio::time::Instant::now();
    browser.write_all(b"PUT /upload HTTP/1.1\r\nHost: news.example\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n").await.unwrap();
    let mut b = [0u8; 64];
    let n = browser.read(&mut b).await.unwrap_or(0);
    eprintln!(
        "[expect] browser got {:?} after {:?} (virtual)",
        String::from_utf8_lossy(&b[..n]),
        t.elapsed()
    );
    let _ = h.await;
    srv.abort();
}

/// After a 101 upgrade the tunnel has no idle timeout: if the upstream peer vanishes
/// (network switch, NAT drop) and only the browser closes, the task + both fds live forever.
#[tokio::test(start_paused = true)]
#[ignore]
async fn websocket_tunnel_never_reaped() {
    let (mut browser, mut server, h) = spawn_proxy(test_cfg()).await;
    let _srv = tokio::spawn(async move {
        let _ = read_req(&mut server).await;
        server.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
        // upstream path is dead: never sends, never closes
        std::future::pending::<()>().await;
        drop(server);
    });
    browser.write_all(b"GET /ws HTTP/1.1\r\nHost: news.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
    let mut b = [0u8; 128];
    let _ = browser.read(&mut b).await.unwrap();
    drop(browser); // tab closed
    tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
    eprintln!(
        "[ws] proxy task still alive 6h (virtual) after browser closed: {}",
        !h.is_finished()
    );
}

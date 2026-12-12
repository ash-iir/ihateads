//! Regression tests for the 2026-12-12 HTTPS code review fixes (v1.0.103).
//! Based on the review's repro tests (ai_documentation/ihateads/qa/code-review-2026-12-12/tests/
//! https_review_tests.rs), inverted so they assert the fixed behaviour.
use super::*;
use crate::config::Config;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

fn cfg() -> Config {
    let mut c = Config::default();
    c.filter_lists.clear();
    c
}

async fn spawn(
    c: Config,
) -> (
    DuplexStream,
    DuplexStream,
    tokio::task::JoinHandle<std::io::Result<()>>,
    SharedConfig,
) {
    let (browser, pc) = duplex(1 << 20);
    let (pu, server) = duplex(1 << 20);
    let config: SharedConfig = Arc::new(tokio::sync::RwLock::new(c));
    let cfg2 = config.clone();
    let filter = FilterEngine::new();
    let stats = Stats::new();
    let h = tokio::spawn(async move {
        let mut c = ConnBuf::new(pc);
        let mut u = ConnBuf::new(pu);
        proxy_http1(&mut c, &mut u, "https", Some("news.example"), None, &cfg2, &filter, &stats).await
    });
    (browser, server, h, config)
}

async fn read_some(s: &mut DuplexStream, ms: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 65536];
    loop {
        match tokio::time::timeout(Duration::from_millis(ms), s.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&tmp[..n]),
            _ => return out,
        }
    }
}

fn hdr(k: &str, v: &str) -> (String, String) {
    (k.to_string(), v.to_string())
}

// ---- Finding 8: non-ASCII CSP byte must not panic --------------------------------------------

#[test]
fn f8_csp_nonce_non_ascii_does_not_panic() {
    let hdrs = vec![hdr("Content-Security-Policy", "script-src 'nonce\u{FFFD}abc123'")];
    let r = std::panic::catch_unwind(|| extract_csp_nonce(&hdrs));
    assert!(r.is_ok());
    assert_eq!(r.unwrap(), None);
    let hdrs = vec![hdr("Content-Security-Policy", "script-src 'nonce-\u{e9}t\u{e9}'")];
    assert_eq!(extract_csp_nonce(&hdrs), None);
    let _ = plan_csp_injection(&hdrs);
}

// ---- Finding 3: CSP is never weakened -------------------------------------------------------

#[test]
fn f3_csp_keeps_strict_dynamic_and_hashes_and_never_adds_unsafe_inline() {
    let mut h = vec![hdr(
        "Content-Security-Policy",
        "script-src 'strict-dynamic' 'sha256-abc=' https:; object-src 'none'",
    )];
    let plan = plan_csp_injection(&h);
    assert!(plan.scripts_allowed);
    apply_csp_injection_plan(&mut h, &plan, true, false);
    let v = &h[0].1;
    assert!(v.contains("'strict-dynamic'") && v.contains("'sha256-abc='") && v.contains("https:"));
    assert!(!v.contains("unsafe-inline"), "{}", v);
    assert!(v.contains(&format!("'nonce-{}'", plan.nonce)));
    assert!(v.contains("object-src 'none'"));
}

#[test]
fn f3_page_nonce_reused_without_header_change() {
    let mut h = vec![hdr("Content-Security-Policy", "script-src 'nonce-PAGE1' 'strict-dynamic'; style-src 'self' 'unsafe-inline'")];
    let before = h.clone();
    let plan = plan_csp_injection(&h);
    assert_eq!(plan.nonce, "PAGE1");
    apply_csp_injection_plan(&mut h, &plan, true, true);
    assert_eq!(h, before);
}

#[test]
fn f3_unsafe_inline_only_policy_left_alone() {
    // Adding a nonce here would make browsers ignore 'unsafe-inline' and break the site's own
    // inline scripts, so a policy that already allows inline must stay as it is.
    let mut h = vec![hdr("Content-Security-Policy", "script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'")];
    let before = h.clone();
    let plan = plan_csp_injection(&h);
    apply_csp_injection_plan(&mut h, &plan, true, true);
    assert_eq!(h, before);
}

#[test]
fn f3_none_directive_turns_scripts_off_instead_of_overriding() {
    let h = vec![hdr("Content-Security-Policy", "default-src 'self'; script-src 'none'")];
    let plan = plan_csp_injection(&h);
    assert!(!plan.scripts_allowed);
    assert!(plan.styles_allowed);
    let mut h2 = h.clone();
    apply_csp_injection_plan(&mut h2, &plan, true, true);
    // script-src untouched; styles fall back to default-src which gets the nonce.
    assert!(h2[0].1.contains("script-src 'none'"));
    assert!(!h2[0].1.contains("script-src 'none' 'nonce"));
    assert!(h2[0].1.contains(&format!("default-src 'self' 'nonce-{}'", plan.nonce)));
}

#[test]
fn f3_fresh_nonces_differ() {
    let h = vec![hdr("Content-Security-Policy", "script-src 'self'")];
    let a = plan_csp_injection(&h).nonce;
    let b = plan_csp_injection(&h).nonce;
    assert_ne!(a, b);
    assert_eq!(a.len(), 32);
    assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
}

// ---- Finding 7: style nonce, meta CSP, report-only -----------------------------------------

#[test]
fn f7a_style_nonce_is_not_used_for_scripts() {
    let mut h = vec![hdr(
        "Content-Security-Policy",
        "script-src 'self' 'sha256-AAAA'; style-src 'nonce-STYLEONLY'",
    )];
    assert_eq!(extract_csp_nonce(&h), None);
    let plan = plan_csp_injection(&h);
    assert_ne!(plan.nonce, "STYLEONLY");
    apply_csp_injection_plan(&mut h, &plan, true, true);
    let n = &plan.nonce;
    assert_eq!(
        h[0].1,
        format!("script-src 'self' 'sha256-AAAA' 'nonce-{n}'; style-src 'nonce-STYLEONLY' 'nonce-{n}'")
    );
}

#[test]
fn f7b_cosmetic_style_carries_nonce() {
    let out = inject_html_payload(
        b"<html><head></head><body></body></html>",
        Some(".ad{display:none}"),
        false,
        false,
        &[],
        Some("N1"),
        false,
    );
    let s = String::from_utf8_lossy(&out);
    assert!(s.contains("<style nonce=\"N1\" data-ihateads=\"1\">"), "{}", s);
}

#[test]
fn f7c_meta_csp_gets_nonce() {
    let html = br#"<html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="script-src 'self' 'sha256-x='; style-src 'self'"><title>t</title></head><body>hi</body></html>"#.to_vec();
    let out = String::from_utf8(patch_meta_csp(html, "NN", true, true)).unwrap();
    assert!(
        out.contains(r#"content="script-src 'self' 'sha256-x=' 'nonce-NN'; style-src 'self' 'nonce-NN'""#),
        "{}",
        out
    );
    // single-quoted attribute: quotes are entity-encoded
    let html = b"<head><meta http-equiv='content-security-policy' content='script-src &#39;self&#39;'></head>".to_vec();
    let out = String::from_utf8(patch_meta_csp(html, "NN", true, false)).unwrap();
    assert!(out.contains("content='script-src &#39;self&#39; &#39;nonce-NN&#39;'"), "{}", out);
    // a meta in the body is ignored by browsers and left alone; no meta -> identical bytes
    let html = b"<head></head><body><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self'\"></body>".to_vec();
    assert_eq!(patch_meta_csp(html.clone(), "NN", true, true), html);
}

#[test]
fn f7d_report_only_gets_nonce_too() {
    let mut h = vec![
        hdr("Content-Security-Policy-Report-Only", "script-src 'strict-dynamic' 'nonce-RO'; report-uri https://r.example/"),
    ];
    let plan = plan_csp_injection(&h);
    apply_csp_injection_plan(&mut h, &plan, true, false);
    assert!(h[0].1.contains(&format!("'nonce-RO' 'nonce-{}'", plan.nonce)) || plan.nonce == "RO");
    assert!(h[0].1.contains("report-uri https://r.example/"));
}

// ---- Finding 6: element picker ------------------------------------------------------------

fn picker_cfg() -> Config {
    let dir = std::env::temp_dir().join(format!("iha_fix_picker_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    std::env::set_var("IHATEADS_DATA_DIR", &dir);
    let mut c = cfg();
    c.element_picker_enabled = true;
    c
}

async fn picker_post(extra_headers: &str, host: &str, body: &str) -> (String, SharedConfig) {
    let (mut b, _s, _h, config) = spawn(picker_cfg()).await;
    let req = format!(
        "POST /__ihateads_picker__/add HTTP/1.1\r\nHost: {}\r\n{}Content-Length: {}\r\n\r\n{}",
        host,
        extra_headers,
        body.len(),
        body
    );
    b.write_all(req.as_bytes()).await.unwrap();
    let resp = read_some(&mut b, 1500).await;
    (String::from_utf8_lossy(&resp).to_string(), config)
}

#[tokio::test]
async fn f6_picker_rejects_cross_site_text_plain_without_token() {
    let body = r#"{"rule":"bank.example##body","x":"="}"#;
    let (s, config) = picker_post(
        "Content-Type: text/plain\r\nOrigin: https://other.example\r\nSec-Fetch-Site: cross-site\r\n",
        "evil.example",
        body,
    )
    .await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
    assert!(!config.read().await.custom_block.iter().any(|r| r.contains("bank.example")));
}

#[tokio::test]
async fn f6_picker_rejects_other_domain_even_with_token() {
    let body = r#"{"rule":"bank.example##body"}"#;
    let hdrs = format!(
        "Content-Type: application/json\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: same-origin\r\nX-IHateAds-Picker: {}\r\n",
        picker_token()
    );
    let (s, config) = picker_post(&hdrs, "evil.example", body).await;
    assert!(s.starts_with("HTTP/1.1 400"), "{}", s);
    assert!(config.read().await.custom_block.is_empty());
}

#[tokio::test]
async fn f6_picker_rejects_wrong_token_and_cross_origin() {
    let body = r#"{"rule":"news.example##.ad"}"#;
    let (s, _) = picker_post(
        "Content-Type: application/json\r\nX-IHateAds-Picker: nope\r\n",
        "news.example",
        body,
    )
    .await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
    let hdrs = format!(
        "Content-Type: application/json\r\nOrigin: https://ads.example\r\nX-IHateAds-Picker: {}\r\n",
        picker_token()
    );
    let (s, _) = picker_post(&hdrs, "news.example", body).await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
}

#[tokio::test]
async fn f6_picker_accepts_own_host_same_origin_with_token() {
    let body = r#"{"rule":"news.example##div.promo > span"}"#;
    let hdrs = format!(
        "Content-Type: application/json\r\nOrigin: https://news.example\r\nSec-Fetch-Site: same-origin\r\nX-IHateAds-Picker: {}\r\n",
        picker_token()
    );
    let (s, config) = picker_post(&hdrs, "news.example", body).await;
    assert!(s.starts_with("HTTP/1.1 200"), "{}", s);
    assert!(config
        .read()
        .await
        .custom_block
        .iter()
        .any(|r| r == "news.example##div.promo > span"));
}

// ---- Finding 9: chunk-size overflow -------------------------------------------------------

#[test]
fn f9_chunk_size_parse_is_bounded() {
    assert_eq!(parse_chunk_size_line(b"1a\r\n").unwrap(), 26);
    assert_eq!(parse_chunk_size_line(b"1A;ext=1\r\n").unwrap(), 26);
    assert!(parse_chunk_size_line(b"ffffffffffffffff\r\n").is_err());
    assert!(parse_chunk_size_line(b"10000000000000000\r\n").is_err());
    assert!(parse_chunk_size_line(b"+5\r\n").is_err());
    assert!(parse_chunk_size_line(b"\r\n").is_err());
}

#[tokio::test]
async fn f9_bad_chunk_framing_errors_instead_of_desync() {
    let (mut b, mut s, h, _) = spawn(cfg()).await;
    b.write_all(b"GET /x HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n").await.unwrap();
    let _ = read_some(&mut s, 300).await;
    // chunk payload not followed by CRLF
    s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nXYZZ0\r\n\r\n").await.unwrap();
    let _ = read_some(&mut b, 300).await;
    let r = tokio::time::timeout(Duration::from_secs(2), h).await.expect("proxy ended");
    assert!(r.unwrap().is_err());
}

// ---- Finding 10: framing ------------------------------------------------------------------

#[tokio::test]
async fn f10b_te_and_cl_request_rejected() {
    let (mut b, mut s, _h, _) = spawn(cfg()).await;
    b.write_all(b"POST /p HTTP/1.1\r\nHost: news.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n").await.unwrap();
    let got = read_some(&mut b, 500).await;
    assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 400"));
    let up = read_some(&mut s, 200).await;
    assert!(up.is_empty(), "nothing must reach upstream");
}

#[tokio::test]
async fn f10b_bad_or_duplicate_cl_request_rejected() {
    for req in [
        &b"POST /p HTTP/1.1\r\nHost: news.example\r\nContent-Length: abc\r\n\r\n"[..],
        b"POST /p HTTP/1.1\r\nHost: news.example\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd",
        b"POST /p HTTP/1.1\r\nHost: news.example\r\nTransfer-Encoding: xchunked\r\n\r\n",
        b"POST /p HTTP/1.1\r\nHost: news.example\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
    ] {
        let (mut b, _s, _h, _) = spawn(cfg()).await;
        b.write_all(req).await.unwrap();
        let got = read_some(&mut b, 400).await;
        assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 400"), "{:?}", String::from_utf8_lossy(req));
    }
}

#[tokio::test]
async fn f10b_response_te_not_chunked_is_close_delimited() {
    let (mut b, mut s, _h, _) = spawn(cfg()).await;
    b.write_all(b"GET /x HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n").await.unwrap();
    let _ = read_some(&mut s, 300).await;
    s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await.unwrap();
    drop(s);
    let got = String::from_utf8_lossy(&read_some(&mut b, 500).await).to_string();
    // forwarded verbatim until close, not parsed as chunks
    assert!(got.ends_with("5\r\nhello\r\n0\r\n\r\n"), "{:?}", got);
}

#[tokio::test]
async fn f10a_leftover_upstream_bytes_never_become_next_response() {
    let (mut b, mut s, _h, _) = spawn(cfg()).await;
    b.write_all(b"GET /a HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n").await.unwrap();
    let _ = read_some(&mut s, 200).await;
    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nFORGED").await.unwrap();
    let first = read_some(&mut b, 300).await;
    assert!(String::from_utf8_lossy(&first).ends_with("ok"));
    let _ = b.write_all(b"GET /b HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n").await;
    let second = read_some(&mut b, 500).await;
    assert!(!String::from_utf8_lossy(&second).contains("FORGED"));
}

// ---- Finding 11: half-close grace is an idle timer ----------------------------------------

#[tokio::test(start_paused = true)]
async fn f11_half_close_does_not_cut_live_download() {
    let (mut a_user, mut a) = duplex(1 << 16);
    let (mut b, mut b_srv) = duplex(1 << 16);
    let t = tokio::spawn(async move {
        tunnel_bidirectional(&mut a, &mut b, Duration::from_secs(600)).await;
    });
    a_user.write_all(b"req").await.unwrap();
    a_user.shutdown().await.unwrap();
    let srv = tokio::spawn(async move {
        let mut r = [0u8; 3];
        let _ = b_srv.read_exact(&mut r).await;
        for _ in 0..120 {
            if b_srv.write_all(b"x").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let mut got = 0usize;
    let mut buf = [0u8; 16];
    loop {
        match a_user.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    let _ = t.await;
    let _ = srv.await;
    assert_eq!(got, 120);
}

// ---- Finding 5: URL redaction ---------------------------------------------------------------

#[test]
fn f5_logged_urls_drop_query_and_fragment() {
    assert_eq!(
        redact_url_for_log("https://login.example/cb?code=SECRET&state=1#frag"),
        "https://login.example/cb?…"
    );
    assert_eq!(redact_url_for_log("https://a.example/p#tok=1"), "https://a.example/p");
    assert_eq!(redact_url_for_log("https://a.example/p"), "https://a.example/p");
    let long = format!("https://a.example/{}", "é".repeat(300));
    assert!(redact_url_for_log(&long).chars().count() < 220);
}

// ---- Finding 4: LAN detection / passthrough decision ---------------------------------------

#[test]
fn f4_lan_ip_detection() {
    for ip in ["192.168.1.1", "10.0.0.2", "172.16.5.5", "169.254.1.1", "100.64.0.1", "127.0.0.1", "fd00::1", "fe80::1", "::ffff:192.168.0.1"] {
        assert!(is_lan_ip(ip.parse().unwrap()), "{}", ip);
    }
    for ip in ["8.8.8.8", "100.128.0.1", "2001:4860::8888", "172.32.0.1"] {
        assert!(!is_lan_ip(ip.parse().unwrap()), "{}", ip);
    }
}

#[test]
fn f4_tls_error_classification() {
    let cert = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
    );
    assert!(should_auto_passthrough_after_tls_error(true, &cert));
    let unknown_ca = std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        rustls::Error::AlertReceived(rustls::AlertDescription::UnknownCA),
    );
    assert!(should_auto_passthrough_after_tls_error(false, &unknown_ca));
    let timeout = std::io::Error::new(std::io::ErrorKind::TimedOut, "upstream tls timeout");
    assert!(!should_auto_passthrough_after_tls_error(true, &timeout));
    assert!(!should_auto_passthrough_after_tls_error(false, &timeout));
}

// ---- Finding 12: downloads are not rewritten -----------------------------------------------

#[tokio::test]
async fn f12_attachment_html_not_injected() {
    let mut c = cfg();
    c.privacy_shield_enabled = true;
    let (mut b, mut s, _h, _) = spawn(c).await;
    b.write_all(b"GET /export HTTP/1.1\r\nHost: news.example\r\nAccept: text/html\r\nSec-Fetch-Dest: document\r\n\r\n").await.unwrap();
    let _ = read_some(&mut s, 300).await;
    let body = b"<html><head></head><body>statement</body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename=\"s.html\"\r\nETag: \"abc\"\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(resp.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let got = String::from_utf8_lossy(&read_some(&mut b, 500).await).to_string();
    assert!(!got.contains("data-ihateads"), "{}", got);
    assert!(got.ends_with("statement</body></html>"));
}

#[tokio::test]
async fn f12_injected_page_drops_validators() {
    let mut c = cfg();
    c.privacy_shield_enabled = true;
    let (mut b, mut s, _h, _) = spawn(c).await;
    b.write_all(b"GET / HTTP/1.1\r\nHost: news.example\r\nAccept: text/html\r\nSec-Fetch-Dest: document\r\n\r\n").await.unwrap();
    let _ = read_some(&mut s, 300).await;
    let body = b"<html><head></head><body>hi</body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nETag: \"abc\"\r\nDigest: sha-256=x\r\nContent-Security-Policy: script-src 'self' 'strict-dynamic'\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    s.write_all(resp.as_bytes()).await.unwrap();
    s.write_all(body).await.unwrap();
    let got = String::from_utf8_lossy(&read_some(&mut b, 500).await).to_string();
    assert!(got.contains("data-ihateads=\"privacy-shield\""), "{}", got);
    let head = got.split("\r\n\r\n").next().unwrap().to_ascii_lowercase();
    assert!(!head.contains("etag:") && !head.contains("digest:"), "{}", head);
    // the CSP kept strict-dynamic and gained the nonce the script carries
    let nonce_attr = got.split("<script nonce=\"").nth(1).unwrap().split('"').next().unwrap();
    assert!(head.contains(&format!("script-src 'self' 'strict-dynamic' 'nonce-{}'", nonce_attr.to_ascii_lowercase())));
    assert!(!head.contains("unsafe-inline"));
}

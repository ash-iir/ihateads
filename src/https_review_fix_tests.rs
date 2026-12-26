//! Regression tests for the 2026-12-12 HTTPS code review fixes (v1.0.103).
//! Based on the review's repro tests (ai_documentation/ihateads/qa/code-review-2026-12-12/tests/
//! https_review_tests.rs), inverted so they assert the fixed behaviour.
use super::*;
use crate::config::Config;
use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};

/// A request written with the stored prefix, sent under this start's prefix.
fn vp(s: String) -> String {
    s.replace(
        crate::userscripts::STORED_PREFIX,
        crate::userscripts::virtual_prefix(),
    )
}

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
    spawn_for(c, "news.example").await
}

/// As `spawn`, for a TLS connection whose SNI is `sni`.
async fn spawn_for(
    c: Config,
    sni: &str,
) -> (
    DuplexStream,
    DuplexStream,
    tokio::task::JoinHandle<std::io::Result<()>>,
    SharedConfig,
) {
    let sni = sni.to_string();
    let (browser, pc) = duplex(1 << 20);
    let (pu, server) = duplex(1 << 20);
    let config: SharedConfig = Arc::new(crate::config::ConfigLock::new(c));
    let cfg2 = config.clone();
    let filter = FilterEngine::new();
    let stats = Stats::new();
    let h = tokio::spawn(async move {
        let mut c = ConnBuf::new(pc);
        let mut u = ConnBuf::new(pu);
        proxy_http1(
            &mut c,
            &mut u,
            "https",
            Some(&sni),
            None,
            &cfg2,
            &filter,
            &stats,
        )
        .await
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
    let hdrs = vec![hdr(
        "Content-Security-Policy",
        "script-src 'nonce\u{FFFD}abc123'",
    )];
    let r = std::panic::catch_unwind(|| extract_csp_nonce(&hdrs));
    assert!(r.is_ok());
    assert_eq!(r.unwrap(), None);
    let hdrs = vec![hdr(
        "Content-Security-Policy",
        "script-src 'nonce-\u{e9}t\u{e9}'",
    )];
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
    let mut h = vec![hdr(
        "Content-Security-Policy",
        "script-src 'nonce-PAGE1' 'strict-dynamic'; style-src 'self' 'unsafe-inline'",
    )];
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
    let mut h = vec![hdr(
        "Content-Security-Policy",
        "script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'",
    )];
    let before = h.clone();
    let plan = plan_csp_injection(&h);
    apply_csp_injection_plan(&mut h, &plan, true, true);
    assert_eq!(h, before);
}

#[test]
fn f3_none_directive_turns_scripts_off_instead_of_overriding() {
    let h = vec![hdr(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'none'",
    )];
    let plan = plan_csp_injection(&h);
    assert!(!plan.scripts_allowed);
    assert!(plan.styles_allowed);
    let mut h2 = h.clone();
    apply_csp_injection_plan(&mut h2, &plan, true, true);
    // script-src untouched; styles fall back to default-src which gets the nonce.
    assert!(h2[0].1.contains("script-src 'none'"));
    assert!(!h2[0].1.contains("script-src 'none' 'nonce"));
    assert!(h2[0]
        .1
        .contains(&format!("default-src 'self' 'nonce-{}'", plan.nonce)));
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
        format!(
            "script-src 'self' 'sha256-AAAA' 'nonce-{n}'; style-src 'nonce-STYLEONLY' 'nonce-{n}'"
        )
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
    assert!(
        s.contains("<style nonce=\"N1\" data-ihateads=\"1\">"),
        "{}",
        s
    );
}

#[test]
fn f7c_meta_csp_gets_nonce() {
    let html = br#"<html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="script-src 'self' 'sha256-x='; style-src 'self'"><title>t</title></head><body>hi</body></html>"#.to_vec();
    let out = String::from_utf8(patch_meta_csp(html, "NN", true, true)).unwrap();
    assert!(
        out.contains(
            r#"content="script-src 'self' 'sha256-x=' 'nonce-NN'; style-src 'self' 'nonce-NN'""#
        ),
        "{}",
        out
    );
    // single-quoted attribute: quotes are entity-encoded
    let html = b"<head><meta http-equiv='content-security-policy' content='script-src &#39;self&#39;'></head>".to_vec();
    let out = String::from_utf8(patch_meta_csp(html, "NN", true, false)).unwrap();
    assert!(
        out.contains("content='script-src &#39;self&#39; &#39;nonce-NN&#39;'"),
        "{}",
        out
    );
    // a meta in the body is ignored by browsers and left alone; no meta -> identical bytes
    let html = b"<head></head><body><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self'\"></body>".to_vec();
    assert_eq!(patch_meta_csp(html.clone(), "NN", true, true), html);
}

#[test]
fn f7d_report_only_gets_nonce_too() {
    let mut h = vec![hdr(
        "Content-Security-Policy-Report-Only",
        "script-src 'strict-dynamic' 'nonce-RO'; report-uri https://r.example/",
    )];
    let plan = plan_csp_injection(&h);
    apply_csp_injection_plan(&mut h, &plan, true, false);
    assert!(
        h[0].1
            .contains(&format!("'nonce-RO' 'nonce-{}'", plan.nonce))
            || plan.nonce == "RO"
    );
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

/// The key the picker scriptlet on a page of `host` carries.
fn picker_key(host: &str) -> String {
    crate::userscripts::issue_page_key(PICKER_KEY_ID, host).unwrap()
}

/// A picker add as the picker sends it after a real tap (with the gesture flag).
async fn picker_post(extra_headers: &str, host: &str, body: &str) -> (String, SharedConfig) {
    picker_post_raw(&format!("{extra_headers}X-IHA-Gesture: 1\r\n"), host, body).await
}

async fn picker_post_raw(extra_headers: &str, host: &str, body: &str) -> (String, SharedConfig) {
    let (mut b, _s, _h, config) = spawn_for(picker_cfg(), host).await;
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
    assert!(!config
        .read()
        .await
        .custom_block
        .iter()
        .any(|r| r.contains("bank.example")));
}

#[tokio::test]
async fn f6_picker_rejects_other_domain_even_with_token() {
    let body = r#"{"rule":"bank.example##body"}"#;
    let hdrs = format!(
        "Content-Type: application/json\r\nOrigin: https://evil.example\r\nSec-Fetch-Site: same-origin\r\nX-IHateAds-Picker: {}\r\n",
        picker_key("evil.example")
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
        picker_key("news.example")
    );
    let (s, _) = picker_post(&hdrs, "news.example", body).await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
}

#[tokio::test]
async fn f6_picker_accepts_own_host_same_origin_with_token() {
    let body = r#"{"rule":"news.example##div.promo > span"}"#;
    let hdrs = format!(
        "Content-Type: application/json\r\nOrigin: https://news.example\r\nSec-Fetch-Site: same-origin\r\nX-IHateAds-Picker: {}\r\n",
        picker_key("news.example")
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
    b.write_all(b"GET /x HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n")
        .await
        .unwrap();
    let _ = read_some(&mut s, 300).await;
    // chunk payload not followed by CRLF
    s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nXYZZ0\r\n\r\n")
        .await
        .unwrap();
    let _ = read_some(&mut b, 300).await;
    let r = tokio::time::timeout(Duration::from_secs(2), h)
        .await
        .expect("proxy ended");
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
    b.write_all(b"GET /x HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n")
        .await
        .unwrap();
    let _ = read_some(&mut s, 300).await;
    s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
        .await
        .unwrap();
    drop(s);
    let got = String::from_utf8_lossy(&read_some(&mut b, 500).await).to_string();
    // forwarded verbatim until close, not parsed as chunks
    assert!(got.ends_with("5\r\nhello\r\n0\r\n\r\n"), "{:?}", got);
}

#[tokio::test]
async fn f10a_leftover_upstream_bytes_never_become_next_response() {
    let (mut b, mut s, _h, _) = spawn(cfg()).await;
    b.write_all(b"GET /a HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n")
        .await
        .unwrap();
    let _ = read_some(&mut s, 200).await;
    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokHTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nFORGED").await.unwrap();
    let first = read_some(&mut b, 300).await;
    assert!(String::from_utf8_lossy(&first).ends_with("ok"));
    let _ = b
        .write_all(b"GET /b HTTP/1.1\r\nHost: news.example\r\nAccept: */*\r\n\r\n")
        .await;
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
    assert_eq!(
        redact_url_for_log("https://a.example/p#tok=1"),
        "https://a.example/p"
    );
    assert_eq!(
        redact_url_for_log("https://a.example/p"),
        "https://a.example/p"
    );
    let long = format!("https://a.example/{}", "é".repeat(300));
    assert!(redact_url_for_log(&long).chars().count() < 220);
}

// ---- Finding 4: LAN detection / passthrough decision ---------------------------------------

#[test]
fn f4_lan_ip_detection() {
    for ip in [
        "192.168.1.1",
        "10.0.0.2",
        "172.16.5.5",
        "169.254.1.1",
        "100.64.0.1",
        "127.0.0.1",
        "fd00::1",
        "fe80::1",
        "::ffff:192.168.0.1",
    ] {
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
    assert!(
        !head.contains("etag:") && !head.contains("digest:"),
        "{}",
        head
    );
    // the CSP kept strict-dynamic and gained the nonce the script carries
    let nonce_attr = got
        .split("<script nonce=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    assert!(head.contains(&format!(
        "script-src 'self' 'strict-dynamic' 'nonce-{}'",
        nonce_attr.to_ascii_lowercase()
    )));
    assert!(!head.contains("unsafe-inline"));
}

// ---------------------------------------------------------------------------------------
// Userscript page keys, Host/SNI match, accept admission (2026-12 audit fixes)
// ---------------------------------------------------------------------------------------

fn kv_cfg(id: &str) -> Config {
    crate::userscripts::insert_cached_for_test(
        id,
        "// ==UserScript==\n// @match *://news.example/*\n// @grant GM_setValue\n// ==/UserScript==\n1;\n",
    );
    let mut c = cfg();
    c.userscripts = vec![crate::config::UserScript {
        id: id.to_string(),
        enabled: true,
        source_url: "https://scripts.example/a.user.js".into(),
        domains: vec!["news.example".into()],
        ..Default::default()
    }];
    c
}

async fn one_request(c: Config, req: String) -> String {
    let (mut b, _s, _h, _) = spawn(c).await;
    b.write_all(req.as_bytes()).await.unwrap();
    String::from_utf8_lossy(&read_some(&mut b, 600).await).to_string()
}

#[tokio::test]
async fn us_kv_rejects_page_code_without_the_script_key() {
    let id = "kv-nokey";
    let got = one_request(
        kv_cfg(id),
        vp(format!("GET /__ihateads_us__/kv?id={id} HTTP/1.1\r\nHost: news.example\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: empty\r\n\r\n")),
    )
    .await;
    assert!(got.starts_with("HTTP/1.1 403"), "{}", got);
    // A made-up key is no better.
    let got = one_request(
        kv_cfg(id),
        vp(format!("GET /__ihateads_us__/kv?id={id} HTTP/1.1\r\nHost: news.example\r\nX-Iha-Us: 0123456789abcdef0123456789abcdef\r\n\r\n")),
    )
    .await;
    assert!(got.starts_with("HTTP/1.1 403"), "{}", got);
}

#[tokio::test]
async fn us_script_load_carries_a_key_that_unlocks_kv_for_that_script_and_host_only() {
    let id = "kv-key";
    let js = one_request(
        kv_cfg(id),
        vp(format!("GET /__ihateads_us__/{id}.js?v=1 HTTP/1.1\r\nHost: news.example\r\nSec-Fetch-Dest: script\r\n\r\n")),
    )
    .await;
    assert!(
        js.starts_with("HTTP/1.1 200"),
        "{}",
        &js[..js.len().min(300)]
    );
    assert!(js.contains("Cache-Control: no-store"), "{}", &js[..300]);
    assert!(!js.contains(crate::userscripts::KEY_PLACEHOLDER));
    let key: String = js
        .split("__K=\"")
        .nth(1)
        .unwrap()
        .chars()
        .take(32)
        .collect();
    assert!(key.chars().all(|c| c.is_ascii_hexdigit()), "{}", key);

    let kv = |k: &str, sid: &str| {
        vp(format!("GET /__ihateads_us__/kv?id={sid} HTTP/1.1\r\nHost: news.example\r\nSec-Fetch-Site: same-origin\r\nX-Iha-Us: {k}\r\n\r\n"))
    };
    let got = one_request(kv_cfg(id), kv(&key, id)).await;
    assert!(got.starts_with("HTTP/1.1 200"), "{}", got);
    // The key belongs to that script: another script's values stay closed.
    let other = "kv-other";
    let got = one_request(kv_cfg(other), kv(&key, other)).await;
    assert!(got.starts_with("HTTP/1.1 403"), "{}", got);
    // And to that host.
    assert!(!crate::userscripts::check_page_key(
        Some(&key),
        id,
        "evil.example"
    ));
    assert!(crate::userscripts::check_page_key(
        Some(&key),
        id,
        "NEWS.example."
    ));
}

#[tokio::test]
async fn us_script_body_fetched_by_page_code_has_no_key() {
    let id = "kv-fetch";
    let js = one_request(
        kv_cfg(id),
        vp(format!("GET /__ihateads_us__/{id}.js HTTP/1.1\r\nHost: news.example\r\nSec-Fetch-Dest: empty\r\n\r\n")),
    )
    .await;
    assert!(
        js.starts_with("HTTP/1.1 200"),
        "{}",
        &js[..js.len().min(300)]
    );
    assert!(js.contains(crate::userscripts::KEY_PLACEHOLDER));
    assert!(js.contains("Cache-Control: no-store"));
}

#[tokio::test]
async fn us_xhr_and_dl_need_the_key_too() {
    let id = "xhr-nokey";
    for path in ["xhr", "dl"] {
        let path = format!("{}{path}", crate::userscripts::virtual_prefix());
        let body = format!(
            r#"{{"id":"{id}","url":"https://news.example/x","method":"GET","name":"x.html","headers":[]}}"#
        );
        let got = one_request(
            kv_cfg(id),
            format!(
                "POST {path} HTTP/1.1\r\nHost: news.example\r\nOrigin: https://news.example\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Dest: empty\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            ),
        )
        .await;
        assert!(got.starts_with("HTTP/1.1 403"), "{path}: {got}");
    }
}

#[tokio::test]
async fn host_header_must_match_sni_on_tls() {
    let (mut b, mut s, _h, _) = spawn(cfg()).await;
    b.write_all(b"GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n")
        .await
        .unwrap();
    let got = String::from_utf8_lossy(&read_some(&mut b, 400).await).to_string();
    assert!(got.starts_with("HTTP/1.1 421"), "{}", got);
    assert!(
        read_some(&mut s, 100).await.is_empty(),
        "nothing may reach upstream"
    );
    // Port, case and a trailing dot do not matter.
    let (mut b, mut s, _h, _) = spawn(cfg()).await;
    b.write_all(b"GET / HTTP/1.1\r\nHost: NEWS.example.:443\r\n\r\n")
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&read_some(&mut s, 400).await).starts_with("GET / HTTP/1.1"));
}

#[test]
fn request_host_vs_sni_rules() {
    assert!(request_host_matches_sni(
        "/",
        Some("a.example"),
        Some("A.example")
    ));
    assert!(!request_host_matches_sni(
        "/",
        Some("b.example"),
        Some("a.example")
    ));
    // Absolute-form target wins over Host.
    assert!(!request_host_matches_sni(
        "https://b.example/x",
        Some("a.example"),
        Some("a.example")
    ));
    assert!(request_host_matches_sni(
        "https://u@a.example:8443/x",
        Some("b.example"),
        Some("a.example")
    ));
    // No SNI (connection made to an IP): nothing to compare.
    assert!(request_host_matches_sni(
        "/",
        Some("b.example"),
        Some("192.0.2.1")
    ));
    assert!(request_host_matches_sni("/", Some("b.example"), None));
    assert!(request_host_matches_sni("/", None, Some("a.example")));
}

#[test]
fn accept_admission_never_waits() {
    let sem = Arc::new(tokio::sync::Semaphore::new(1));
    let over = Arc::new(tokio::sync::Semaphore::new(1));
    let a = admit(&sem, &over);
    assert!(matches!(a, Admission::Filter(_)));
    let b = admit(&sem, &over);
    assert!(matches!(b, Admission::Passthrough(_)));
    assert!(matches!(admit(&sem, &over), Admission::Reset));
    drop(a);
    assert!(matches!(admit(&sem, &over), Admission::Filter(_)));
}

#[tokio::test]
async fn overflow_without_original_destination_is_reset_not_hung() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (accepted, _) = listener.accept().await.unwrap();
    let config: SharedConfig = Arc::new(crate::config::ConfigLock::new(cfg()));
    overflow_passthrough(accepted, config).await;
    let mut buf = [0u8; 8];
    let r = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
        .await
        .unwrap();
    assert!(matches!(r, Err(_) | Ok(0)), "{:?}", r);
}

// ---- 1-click installer request gate --------------------------------------------------------

/// An install as the in-page installer sends it after a real tap (with the gesture flag).
async fn install_post(extra_headers: &str) -> (String, SharedConfig) {
    install_post_raw(&format!("{extra_headers}X-IHA-Gesture: 1\r\n")).await
}

async fn install_post_raw(extra_headers: &str) -> (String, SharedConfig) {
    let (mut b, _s, _h, config) = spawn_for(picker_cfg(), "greasyfork.org").await;
    let body = r#"{"name":"t","url":"https://update.greasyfork.org/scripts/1/t.user.js"}"#;
    let req = vp(format!(
        "POST /__ihateads_us__/install HTTP/1.1\r\nHost: greasyfork.org\r\n{}Content-Length: {}\r\n\r\n{}",
        extra_headers,
        body.len(),
        body
    ));
    b.write_all(req.as_bytes()).await.unwrap();
    let resp = read_some(&mut b, 1500).await;
    (String::from_utf8_lossy(&resp).to_string(), config)
}

#[tokio::test]
async fn us_install_rejects_cross_site_no_cors_post() {
    let (s, config) = install_post(
        "Origin: https://evil.example\r\nSec-Fetch-Site: cross-site\r\nSec-Fetch-Mode: no-cors\r\nContent-Type: text/plain;charset=UTF-8\r\n",
    )
    .await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
    assert!(config
        .read()
        .await
        .userscripts
        .iter()
        .all(|u| !u.source_url.contains("/t.user.js")));
}

#[tokio::test]
async fn us_install_needs_installer_key() {
    let (s, config) = install_post(
        "Origin: https://greasyfork.org\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\n",
    )
    .await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
    assert!(config
        .read()
        .await
        .userscripts
        .iter()
        .all(|u| !u.source_url.contains("/t.user.js")));
    // A key for another host or a script key does not open it either.
    let other = crate::userscripts::issue_page_key(US_INSTALLER_KEY_ID, "sleazyfork.org").unwrap();
    let (s, _) = install_post(&format!(
        "Origin: https://greasyfork.org\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nX-IHA-US: {}\r\n",
        other
    ))
    .await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
}

#[tokio::test]
async fn us_install_from_page_installer_works() {
    let page = userscript_installer_scriptlet("greasyfork.org").unwrap();
    assert!(!page.contains(US_INSTALLER_KEY_PLACEHOLDER));
    let i = page.find("var KEY = '").unwrap() + "var KEY = '".len();
    let key = &page[i..i + 32];
    let (s, config) = install_post(&format!(
        "Origin: https://greasyfork.org\r\nSec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\nContent-Type: application/json\r\nX-IHA-US: {}\r\n",
        key
    ))
    .await;
    assert!(s.starts_with("HTTP/1.1 200"), "{}", s);
    assert!(config
        .read()
        .await
        .userscripts
        .iter()
        .any(|u| u.source_url.ends_with("/t.user.js")));
}

#[tokio::test]
async fn us_install_and_picker_need_the_tap_flag() {
    let page = userscript_installer_scriptlet("greasyfork.org").unwrap();
    assert!(page.contains("'X-IHA-Gesture': '1'") && page.contains("ev.isTrusted"));
    let i = page.find("var KEY = '").unwrap() + "var KEY = '".len();
    let key = &page[i..i + 32];
    let (s, config) = install_post_raw(&format!(
        "Origin: https://greasyfork.org\r\nSec-Fetch-Site: same-origin\r\nContent-Type: application/json\r\nX-IHA-US: {}\r\n",
        key
    ))
    .await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
    assert!(config
        .read()
        .await
        .userscripts
        .iter()
        .all(|u| !u.source_url.contains("/t.user.js")));

    let body = r#"{"rule":"news.example##div.promo"}"#;
    let hdrs = format!(
        "Content-Type: application/json\r\nOrigin: https://news.example\r\nSec-Fetch-Site: same-origin\r\nX-IHateAds-Picker: {}\r\n",
        picker_key("news.example")
    );
    let (s, config) = picker_post_raw(&hdrs, "news.example", body).await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
    assert!(config.read().await.custom_block.is_empty());
    let (s, _) =
        picker_post_raw(&format!("{hdrs}X-IHA-Gesture: 0\r\n"), "news.example", body).await;
    assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
}

#[test]
fn us_install_url_rejects_local_hosts() {
    for u in [
        "https://192.168.1.1/x.user.js",
        "https://[fd00::1]/x.user.js",
        "https://router.lan/x.user.js",
        "https://nas.local/x.user.js",
        "https://1.2.3.4.nip/x.user.js",
        "https://10.0.0.1:8080/x.user.js",
    ] {
        let r = validate_userscript_install_url(u);
        if u.contains(".nip") {
            assert!(r.is_ok(), "{}", u);
        } else {
            assert!(r.is_err(), "{}", u);
        }
    }
    assert!(validate_userscript_install_url("https://me.github.io/x.user.js").is_ok());
}

#[tokio::test]
async fn picker_add_refuses_the_boot_token_and_other_hosts_keys() {
    let body = r#"{"rule":"news.example##.x1"}"#;
    for key in [picker_token().to_string(), picker_key("other.example")] {
        let hdrs = format!(
            "Content-Type: application/json\r\nOrigin: https://news.example\r\nSec-Fetch-Site: same-origin\r\nX-IHateAds-Picker: {}\r\n",
            key
        );
        let (s, config) = picker_post(&hdrs, "news.example", body).await;
        assert!(s.starts_with("HTTP/1.1 403"), "{}", s);
        assert!(config.read().await.custom_block.is_empty());
    }
}

// ---- HTML rewrite placement and header bytes --------------------------------------------------

#[test]
fn compressed_pages_are_never_rewritten_inline() {
    assert!(html_pipeline_runs_inline(10 * 1024, true));
    assert!(!html_pipeline_runs_inline(9 * 1024, false));
    assert!(!html_pipeline_runs_inline(
        HTML_PIPELINE_INLINE_MAX + 1,
        true
    ));
}

#[test]
fn header_obs_text_and_folding_survive_forwarding() {
    let raw = b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=\"caf\xe9.txt\"\r\nX-Long: a\r\n  b\r\nSet-Cookie: k=\xff\xfe";
    let p = ParsedHeaders::parse(raw).unwrap();
    assert_eq!(p.get("x-long"), Some("a b"));
    let out = p.serialize();
    let want: &[u8] = b"filename=\"caf\xe9.txt\"";
    assert!(out.windows(want.len()).any(|w| w == want));
    assert!(out.windows(6).any(|w| w == b"k=\xff\xfe\r\n"));
    assert!(!out.windows(3).any(|w| w == "\u{FFFD}".as_bytes()));
    // UTF-8 headers are unchanged.
    let p = ParsedHeaders::parse("HTTP/1.1 200 OK\r\nX-Name: Zoë".as_bytes()).unwrap();
    assert_eq!(p.get("x-name"), Some("Zoë"));
    assert!(p.serialize().ends_with("X-Name: Zoë\r\n\r\n".as_bytes()));
}

#[tokio::test]
async fn read_exact_vec_allocates_the_body_size_once() {
    let (mut w, r) = duplex(1 << 16);
    let len = 3 * 1024 * 1024 + 123;
    let wr = tokio::spawn(async move {
        let c = vec![b'a'; 1 << 15];
        let mut l = len;
        while l > 0 {
            let n = l.min(c.len());
            w.write_all(&c[..n]).await.unwrap();
            l -= n;
        }
    });
    let mut cb = ConnBuf::new(r);
    let v = cb.read_exact_vec(len).await.unwrap();
    wr.await.unwrap();
    assert_eq!(v.len(), len);
    assert_eq!(v.capacity(), len);
    assert!(cb.buf.capacity() <= CONN_BUF_INITIAL);
}

#[tokio::test]
async fn chunked_buffering_stays_within_its_limit() {
    let (mut w, r) = duplex(1 << 16);
    let wr = tokio::spawn(async move {
        for _ in 0..100 {
            w.write_all(b"2800\r\n").await.unwrap();
            w.write_all(&[b'z'; 0x2800]).await.unwrap();
            w.write_all(b"\r\n").await.unwrap();
        }
        w.write_all(b"0\r\n\r\n").await.unwrap();
    });
    let mut cb = ConnBuf::new(r);
    let max = 100 * 0x2800;
    match cb.read_chunked_bounded(max).await.unwrap() {
        ChunkedReadResult::Complete(b) => {
            assert_eq!(b.len(), max);
            assert!(b.capacity() <= max, "{}", b.capacity());
            assert!(b.iter().all(|&c| c == b'z'));
        }
        _ => panic!("overflow"),
    }
    wr.await.unwrap();
}

#[tokio::test]
async fn virtual_script_path_goes_upstream_for_scripts_not_on_this_site() {
    let (mut b, mut server, _h, _config) = spawn_for(cfg(), "probe.example").await;
    b.write_all(vp("GET /__ihateads_us__/adguard-extra.js HTTP/1.1\r\nHost: probe.example\r\nSec-Fetch-Dest: script\r\n\r\n".into()).as_bytes())
        .await
        .unwrap();
    let up = read_some(&mut server, 1500).await;
    assert!(
        String::from_utf8_lossy(&up)
            .starts_with(&vp("GET /__ihateads_us__/adguard-extra.js".into())),
        "{}",
        String::from_utf8_lossy(&up)
    );
}

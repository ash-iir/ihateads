//! `GM_xmlhttpRequest` for remote UserScripts.
//!
//! A page cannot read another site's response (CORS), so a script's cross-origin request goes
//! to the same-origin virtual endpoint `POST /__ihateads_us__/xhr` and the daemon makes it.
//! Only hosts the script lists in `@connect` (or `self`, the page's own host) are reached,
//! never IP literals, local names or private addresses, and the browser's cookies are never
//! sent. Bodies are capped and every request has a time limit.

use flate2::read::GzDecoder;
use rustls::pki_types::ServerName;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub const XHR_PATH: &str = "/__ihateads_us__/xhr";
/// Largest request body a script may send (JSON envelope included).
pub const MAX_REQ_BYTES: usize = 2 * 1024 * 1024;
/// Largest text / JSON response handed back to a script (after dechunking and gzip).
pub const MAX_RESP_BYTES: usize = 16 * 1024 * 1024;
/// Largest binary response (`responseType` blob / arraybuffer, e.g. a download), one at a time.
pub const MAX_BIG_RESP_BYTES: usize = 64 * 1024 * 1024;
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
const BIG_TIMEOUT: Duration = Duration::from_secs(120);

fn big_slot() -> &'static tokio::sync::Semaphore {
    static S: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    S.get_or_init(|| tokio::sync::Semaphore::new(1))
}
/// Text / JSON requests in flight at once (each may hold up to MAX_RESP_BYTES): the daemon
/// runs at oom_score_adj -1000, so a burst must not push memory pressure onto the apps.
/// The count is an Advanced setting (tuning.rs).
fn text_slots() -> &'static tokio::sync::Semaphore {
    crate::tuning::US_PARALLEL.sem()
}
const MAX_REDIRECTS: usize = 5;

#[derive(Debug, serde::Deserialize)]
pub struct XhrReq {
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub data: Option<String>,
    /// `data` is base64 (binary body).
    #[serde(default)]
    pub data_b64: bool,
    /// Binary response wanted (higher size cap, one at a time).
    #[serde(default)]
    pub big: bool,
}

#[derive(Debug)]
pub struct XhrResp {
    pub status: u16,
    pub status_text: String,
    pub final_url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn host_matches(host: &str, base: &str) -> bool {
    host == base
        || (host.len() > base.len()
            && host.ends_with(base)
            && host.as_bytes()[host.len() - base.len() - 1] == b'.')
}

fn is_ip_literal(h: &str) -> bool {
    h.starts_with('[') || h.parse::<IpAddr>().is_ok()
}

/// True when `host` may be reached for a script with these `@connect` entries on `page_host`.
/// `*`, IP addresses, ports, paths and local names are never accepted.
pub fn connect_allowed(host: &str, page_host: &str, connects: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty()
        || !h.contains('.')
        || is_ip_literal(&h)
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".lan")
    {
        return false;
    }
    let page = page_host.trim().trim_end_matches('.').to_ascii_lowercase();
    connects.iter().any(|c| {
        let c = c
            .trim()
            .trim_end_matches('.')
            .trim_start_matches("*.")
            .to_ascii_lowercase();
        if c == "self" {
            return !page.is_empty() && h == page;
        }
        if c.is_empty()
            || c.contains(['*', '/', ':', '[', ' '])
            || !c.contains('.')
            || is_ip_literal(&c)
        {
            return false;
        }
        host_matches(&h, &c)
    })
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xC0) == 64)
        || (o[0] == 198 && (o[1] & 0xFE) == 18)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || o[0] >= 240)
}

fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let s = ip.segments();
    let o = ip.octets();
    let embedded = |a: usize| Ipv4Addr::new(o[a], o[a + 1], o[a + 2], o[a + 3]);
    // NAT64 (64:ff9b::/96, 64:ff9b:1::/48) and 6to4 (2002::/16) reach an embedded IPv4.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        return public_v4(embedded(12));
    }
    if s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1 {
        return false;
    }
    if s[0] == 0x2002 {
        return public_v4(embedded(2));
    }
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || s[0..6] == [0, 0, 0, 0, 0, 0] // ::/96 IPv4-compatible
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0) // site-local
}

pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

/// Resolve and connect to public addresses only (no LAN / loopback reachable via DNS).
async fn connect_public(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut addrs: Vec<SocketAddr> = crate::filter::resolve_ipv4_udp(host)
        .await
        .into_iter()
        .map(|ip| SocketAddr::new(IpAddr::V4(ip), port))
        .collect();
    if addrs.is_empty() {
        addrs = tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| format!("DNS timeout for {}", host))?
        .map_err(|e| format!("DNS error for {}: {}", host, e))?
        .collect();
        addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
    }
    addrs.retain(|a| public_ip(a.ip()));
    if addrs.is_empty() {
        return Err(format!("{} has no public address", host));
    }
    let mut last = String::new();
    for addr in addrs.into_iter().take(4) {
        match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Ok(Err(e)) => last = format!("connect {}: {}", addr, e),
            Err(_) => last = format!("connect timeout {}", addr),
        }
    }
    Err(last)
}

fn tls_connector() -> TlsConnector {
    static CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let cfg = CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    });
    TlsConnector::from(cfg.clone())
}

fn token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Request headers a script may not set (the daemon owns framing; cookies never leave).
fn forbidden_header(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    matches!(
        k.as_str(),
        "host"
            | "cookie"
            | "cookie2"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "accept-encoding"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "expect"
    ) || k.starts_with("proxy-")
        || k.starts_with("sec-")
}

pub fn normalize_method(m: &str) -> Option<&'static str> {
    match m.trim().to_ascii_uppercase().as_str() {
        "" | "GET" => Some("GET"),
        "POST" => Some("POST"),
        "HEAD" => Some("HEAD"),
        "PUT" => Some("PUT"),
        "DELETE" => Some("DELETE"),
        "PATCH" => Some("PATCH"),
        "OPTIONS" => Some("OPTIONS"),
        _ => None,
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
fn decode_chunked(data: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let mut v = data.to_vec();
    dechunk_in_place(&mut v, 0, max)?;
    Ok(v)
}

/// Decodes the chunked body that starts at `buf[start..]` in place: the payload is moved to
/// the front of `buf`, which is then cut to it (no second copy of the response).
fn dechunk_in_place(buf: &mut Vec<u8>, start: usize, max: usize) -> Result<(), String> {
    let mut i = start;
    let mut w = 0usize;
    loop {
        let line_end = buf
            .get(i..)
            .and_then(|t| t.windows(2).position(|x| x == b"\r\n"))
            .ok_or("truncated chunked body")?
            + i;
        let size_str = String::from_utf8_lossy(&buf[i..line_end]);
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| "bad chunk size")?;
        i = line_end + 2;
        if size == 0 {
            buf.truncate(w);
            return Ok(());
        }
        let end = i
            .checked_add(size)
            .filter(|&e| e <= buf.len())
            .ok_or("truncated chunked body")?;
        if w + size > max {
            return Err(format!("response larger than {} bytes", max));
        }
        buf.copy_within(i..end, w);
        w += size;
        i = end + 2;
        if i > buf.len() {
            return Err("truncated chunked body".into());
        }
    }
}

/// Content-Length of a response head, when it is plain (not chunked).
fn head_content_length(head: &[u8]) -> Option<usize> {
    let text = std::str::from_utf8(head).ok()?;
    let mut cl = None;
    for l in text.split("\r\n").skip(1) {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let k = k.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if k.eq_ignore_ascii_case("content-length") {
            cl = v.trim().parse().ok();
        }
    }
    cl
}

/// Reads the whole response (at most `read_cap + 1` bytes). Once the head is in, a body with
/// a Content-Length gets its buffer sized once instead of growing by doubling.
async fn read_response<S: tokio::io::AsyncRead + Unpin>(s: &mut S, read_cap: u64) -> Vec<u8> {
    let limit = read_cap + 1;
    let mut raw = Vec::with_capacity(32 * 1024);
    // Servers often drop TLS without close_notify; keep what was read.
    loop {
        if let Some(he) = find_header_end(&raw) {
            if let Some(cl) = head_content_length(&raw[..he]) {
                let total = (he as u64 + 4).saturating_add(cl as u64).min(limit) as usize;
                // One spare byte, so reading EOF does not grow the buffer.
                if total + 1 > raw.capacity() {
                    raw.reserve_exact(total + 1 - raw.len());
                }
            }
            break;
        }
        if raw.len() >= 64 * 1024 || raw.len() as u64 >= limit {
            break;
        }
        if raw.capacity() == raw.len() {
            raw.reserve(32 * 1024);
        }
        let room = (limit - raw.len() as u64).min((raw.capacity() - raw.len()) as u64);
        match (&mut *s).take(room).read_buf(&mut raw).await {
            Ok(n) if n > 0 => {}
            _ => return raw,
        }
    }
    let room = limit.saturating_sub(raw.len() as u64);
    let _ = (&mut *s).take(room).read_to_end(&mut raw).await;
    raw
}

/// Make one script request. `page_host` is the site the script runs on.
pub async fn perform(
    req: &XhrReq,
    page_host: &str,
    connects: &[String],
    browser_ua: Option<&str>,
) -> Result<XhrResp, String> {
    if req.big {
        let _permit = big_slot().acquire().await.map_err(|_| "busy".to_string())?;
        return tokio::time::timeout(
            BIG_TIMEOUT,
            perform_inner(req, page_host, connects, browser_ua, MAX_BIG_RESP_BYTES),
        )
        .await
        .map_err(|_| "request timed out".to_string())?;
    }
    // The wait for a slot counts against the request's own timeout.
    tokio::time::timeout(TOTAL_TIMEOUT, async {
        let _permit = text_slots()
            .acquire()
            .await
            .map_err(|_| "busy".to_string())?;
        perform_inner(req, page_host, connects, browser_ua, MAX_RESP_BYTES).await
    })
    .await
    .map_err(|_| "request timed out".to_string())?
}

async fn perform_inner(
    req: &XhrReq,
    page_host: &str,
    connects: &[String],
    browser_ua: Option<&str>,
    max: usize,
) -> Result<XhrResp, String> {
    let mut method = normalize_method(&req.method).ok_or("method not allowed")?;
    let mut body: Vec<u8> = match &req.data {
        None => Vec::new(),
        Some(d) if req.data_b64 => {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(d.as_bytes())
                .map_err(|_| "bad base64 body")?
        }
        Some(d) => d.as_bytes().to_vec(),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &req.headers {
        let k = k.trim();
        if !token_ok(k) || forbidden_header(k) || v.contains(['\r', '\n']) || v.len() > 8192 {
            continue;
        }
        headers.push((k.to_string(), v.trim().to_string()));
    }
    if headers.len() > 64 {
        headers.truncate(64);
    }
    let has_ua = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
    if !has_ua {
        if let Some(ua) = browser_ua.filter(|u| !u.contains(['\r', '\n']) && u.len() < 1024) {
            headers.push(("User-Agent".into(), ua.to_string()));
        }
    }
    let mut current = req.url.trim().to_string();
    for hop in 0..=MAX_REDIRECTS {
        let (is_https, host, port, path) = crate::filter::parse_http_url(&current)?;
        if path.bytes().any(|b| b <= b' ' || b == 0x7f) {
            return Err("invalid URL".into());
        }
        if !connect_allowed(&host, page_host, connects) {
            return Err(format!("{} is not in the script's @connect list", host));
        }
        let host_hdr = if (is_https && port == 443) || (!is_https && port == 80) {
            host.clone()
        } else {
            format!("{}:{}", host, port)
        };
        let mut head = format!("{} {} HTTP/1.1\r\nHost: {}\r\n", method, path, host_hdr);
        for (k, v) in &headers {
            head.push_str(k);
            head.push_str(": ");
            head.push_str(v);
            head.push_str("\r\n");
        }
        head.push_str("Accept-Encoding: gzip\r\nConnection: close\r\n");
        if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        head.push_str("\r\n");

        let read_cap = (max as u64) + 256 * 1024;
        let tcp = connect_public(&host, port).await?;
        let mut raw;
        if is_https {
            let name = ServerName::try_from(host.clone()).map_err(|_| "invalid TLS host")?;
            let mut s = tls_connector()
                .connect(name, tcp)
                .await
                .map_err(|e| format!("tls {}: {}", host, e))?;
            s.write_all(head.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            if !body.is_empty() {
                s.write_all(&body).await.map_err(|e| e.to_string())?;
            }
            raw = read_response(&mut s, read_cap).await;
        } else {
            let mut s = tcp;
            s.write_all(head.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            if !body.is_empty() {
                s.write_all(&body).await.map_err(|e| e.to_string())?;
            }
            raw = read_response(&mut s, read_cap).await;
        }
        if raw.len() as u64 > read_cap {
            return Err(format!("response larger than {} bytes", max));
        }
        let he = find_header_end(&raw).ok_or("no response from server")?;
        let head_str = String::from_utf8_lossy(&raw[..he]).into_owned();
        let mut lines = head_str.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let mut sp = status_line.splitn(3, ' ');
        let _ = sp.next();
        let status: u16 = sp.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let status_text = sp.next().unwrap_or("").to_string();
        let mut resp_headers = Vec::new();
        let (mut chunked, mut gzip, mut clen, mut location) =
            (false, false, None::<usize>, None::<String>);
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                let kl = k.to_ascii_lowercase();
                match kl.as_str() {
                    "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
                    "content-encoding" => gzip = v.to_ascii_lowercase().contains("gzip"),
                    "content-length" => clen = v.parse().ok(),
                    "location" => location = Some(v.to_string()),
                    _ => {}
                }
                if !matches!(
                    kl.as_str(),
                    "set-cookie"
                        | "set-cookie2"
                        | "transfer-encoding"
                        | "content-encoding"
                        | "content-length"
                        | "connection"
                ) {
                    resp_headers.push((k.to_string(), v.to_string()));
                }
            }
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) && hop < MAX_REDIRECTS {
            if let Some(loc) = location.as_deref() {
                if let Ok(next) = crate::filter::resolve_redirect(is_https, &host, port, &path, loc)
                {
                    let down = is_https && next.starts_with("http://");
                    let next_ok = crate::filter::parse_http_url(&next)
                        .map(|(_, h, _, _)| connect_allowed(&h, page_host, connects))
                        .unwrap_or(false);
                    if !down && next_ok {
                        if (301..=303).contains(&status) && method != "HEAD" {
                            method = "GET";
                            body.clear();
                            headers.retain(|(k, _)| !k.eq_ignore_ascii_case("content-type"));
                        }
                        current = next;
                        continue;
                    }
                }
            }
        }
        // The body is cut out of `raw` in place (no extra copy of the response).
        let data = if method == "HEAD" || status == 204 || status == 304 {
            Vec::new()
        } else if chunked {
            dechunk_in_place(&mut raw, he + 4, max)?;
            raw
        } else {
            let rest = raw.len() - (he + 4);
            if let Some(cl) = clen {
                if rest < cl {
                    return Err(format!("truncated response: {} of {} bytes", rest, cl));
                }
            }
            raw.drain(..he + 4);
            if let Some(cl) = clen {
                raw.truncate(cl);
            }
            raw
        };
        let data = if gzip && !data.is_empty() {
            let mut out = Vec::with_capacity(data.len().min(max + 1));
            GzDecoder::new(&data[..])
                .take(max as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("gzip: {}", e))?;
            if out.len() > max {
                return Err(format!("response larger than {} bytes", max));
            }
            drop(data);
            out
        } else {
            data
        };
        return Ok(XhrResp {
            status,
            status_text,
            final_url: current,
            headers: resp_headers,
            body: data,
        });
    }
    Err("too many redirects".into())
}

/// Response headers as one `name: value\r\n` block, base64 encoded for a header value.
pub fn headers_b64(h: &[(String, String)]) -> String {
    use base64::Engine as _;
    let mut s = String::new();
    for (k, v) in h {
        s.push_str(k);
        s.push_str(": ");
        s.push_str(v);
        s.push_str("\r\n");
    }
    base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn read_response_sizes_body_from_content_length() {
        use tokio::io::AsyncWriteExt as _;
        let body = vec![b'x'; 300_000];
        let head = format!(
            "HTTP/1.1 200 OK\r\nServer: t\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let (mut w, mut r) = tokio::io::duplex(1 << 16);
        let b2 = body.clone();
        let wr = tokio::spawn(async move {
            w.write_all(head.as_bytes()).await.unwrap();
            w.write_all(&b2).await.unwrap();
        });
        let raw = read_response(&mut r, 1 << 20).await;
        wr.await.unwrap();
        let he = find_header_end(&raw).unwrap();
        assert_eq!(&raw[he + 4..], &body[..]);
        assert!(
            raw.capacity() <= raw.len() + 1,
            "{} {}",
            raw.capacity(),
            raw.len()
        );
        assert_eq!(
            head_content_length(b"HTTP/1.1 200 OK\r\nX\r\nContent-Length: 5"),
            Some(5)
        );
        assert_eq!(
            head_content_length(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked"
            ),
            None
        );
    }

    fn c(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn v136_connect_list_is_enforced() {
        let list = c(&["tikwm.com", "googlevideo.com", "self"]);
        assert!(connect_allowed("tikwm.com", "www.tiktok.com", &list));
        assert!(connect_allowed("api.tikwm.com", "www.tiktok.com", &list));
        assert!(connect_allowed(
            "rr1---sn.googlevideo.com",
            "www.youtube.com",
            &list
        ));
        assert!(connect_allowed("www.tiktok.com", "www.tiktok.com", &list));
        assert!(!connect_allowed("eviltikwm.com", "www.tiktok.com", &list));
        assert!(!connect_allowed("example.com", "www.tiktok.com", &list));
        assert!(!connect_allowed("m.tiktok.com", "www.tiktok.com", &list));
    }

    #[test]
    fn v136_wildcard_ip_and_local_names_are_refused() {
        assert!(!connect_allowed("example.com", "a.com", &c(&["*"])));
        assert!(!connect_allowed(
            "192.168.1.1",
            "a.com",
            &c(&["192.168.1.1"])
        ));
        assert!(!connect_allowed("127.0.0.1", "a.com", &c(&["127.0.0.1"])));
        assert!(!connect_allowed("router.lan", "a.com", &c(&["router.lan"])));
        assert!(!connect_allowed("localhost", "a.com", &c(&["localhost"])));
        assert!(!connect_allowed("[::1]", "a.com", &c(&["::1"])));
        assert!(connect_allowed(
            "cdn.example.com",
            "a.com",
            &c(&["*.example.com"])
        ));
    }

    #[test]
    fn v136_private_addresses_are_not_public() {
        for ip in [
            "10.0.0.1",
            "127.0.0.1",
            "192.168.0.1",
            "172.16.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
            "64:ff9b::c0a8:101",
            "64:ff9b::7f00:1",
            "64:ff9b:1::a00:1",
            "2002:c0a8:101::1",
            "2002:a00:1::",
            "fec0::1",
            "::c0a8:101",
            "2001:db8::1",
            "192.0.0.8",
            "192.88.99.1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{}", ip);
        }
        for ip in [
            "1.1.1.1",
            "142.250.1.1",
            "2606:4700::1111",
            "64:ff9b::101:101",
            "2002:101:101::1",
        ] {
            assert!(public_ip(ip.parse().unwrap()), "{}", ip);
        }
    }

    #[test]
    fn v136_forbidden_headers_and_methods() {
        assert!(forbidden_header("Cookie"));
        assert!(forbidden_header("host"));
        assert!(forbidden_header("Proxy-Authorization"));
        assert!(forbidden_header("Sec-Fetch-Site"));
        assert!(!forbidden_header("Referer"));
        assert!(!forbidden_header("Content-Type"));
        assert_eq!(normalize_method("post"), Some("POST"));
        assert_eq!(normalize_method(""), Some("GET"));
        assert_eq!(normalize_method("CONNECT"), None);
        assert_eq!(normalize_method("TRACE"), None);
    }

    #[test]
    fn v136_chunked_decoding_is_capped() {
        assert_eq!(
            decode_chunked(b"3\r\nabc\r\n0\r\n\r\n", 10).unwrap(),
            b"abc"
        );
        assert!(decode_chunked(b"5\r\nabcde\r\n0\r\n\r\n", 3).is_err());
        assert!(decode_chunked(b"5\r\nab", 10).is_err());
        assert!(decode_chunked(b"ffffffffffffffff\r\nab", 10).is_err());
        let mut v = b"HTTP/1.1 200 OK\r\n\r\n3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n".to_vec();
        dechunk_in_place(&mut v, 19, 10).unwrap();
        assert_eq!(v, b"abcde");
    }
}

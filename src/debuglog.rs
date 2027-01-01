//! Debug tools (v1.0.143), off by default and never saved in the config, so they cost nothing
//! unless switched on and turn themselves off after a while:
//! * network recording of HTTPS-filtered requests, exported as a HAR 1.2 file (headers only,
//!   cookies and credentials hidden, no bodies);
//! * page log: for each filtered page, the scriptlets that ran (and any that failed), the
//!   number of hiding rules, and how many elements those rules hid.

use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Recording switches itself off after this long.
pub const AUTO_OFF_SECS: u64 = 30 * 60;
const MAX_REQUESTS: usize = 1000;
const MAX_PAGES: usize = 200;

/// Total size of the kept requests (URLs and headers), bytes.
const MAX_REQUEST_BYTES: usize = 8 * 1024 * 1024;

static HAR_UNTIL: AtomicU64 = AtomicU64::new(0);
/// The recording is dropped from memory at this time (one more auto-off period after
/// recording stopped, so it can still be exported); 0 = nothing to drop.
static HAR_KEEP_UNTIL: AtomicU64 = AtomicU64::new(0);
static PAGES_UNTIL: AtomicU64 = AtomicU64::new(0);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Network recording is on (cheap: one atomic load).
#[inline]
pub fn har_on() -> bool {
    let u = HAR_UNTIL.load(Ordering::Relaxed);
    if u == 0 {
        if HAR_KEEP_UNTIL.load(Ordering::Relaxed) != 0 {
            drop_old_recording(now_secs());
        }
        return false;
    }
    let now = now_secs();
    if now < u {
        return true;
    }
    drop_old_recording(now);
    false
}

/// Frees the recording once its keep time is over.
fn drop_old_recording(now: u64) {
    let keep = HAR_KEEP_UNTIL.load(Ordering::Relaxed);
    if keep == 0 || now < keep {
        return;
    }
    let (ord, fail) = (Ordering::Relaxed, Ordering::Relaxed);
    if HAR_KEEP_UNTIL.compare_exchange(keep, 0, ord, fail).is_ok() {
        clear_requests();
    }
}
/// Page log is on.
#[inline]
pub fn pages_on() -> bool {
    let u = PAGES_UNTIL.load(Ordering::Relaxed);
    u != 0 && now_secs() < u
}

pub fn set_har(on: bool) {
    let now = now_secs();
    drop_old_recording(now);
    let until = if on { now + AUTO_OFF_SECS } else { 0 };
    HAR_UNTIL.store(until, Ordering::Relaxed);
    let stop = if on { until } else { now };
    HAR_KEEP_UNTIL.store(stop + AUTO_OFF_SECS, Ordering::Relaxed);
}
pub fn set_pages(on: bool) {
    PAGES_UNTIL.store(
        if on { now_secs() + AUTO_OFF_SECS } else { 0 },
        Ordering::Relaxed,
    );
}
fn left(until: &AtomicU64) -> u64 {
    let u = until.load(Ordering::Relaxed);
    u.saturating_sub(now_secs())
}

#[derive(Clone, Serialize)]
pub struct HarEntry {
    pub started_ms: u64,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub status_text: String,
    pub req_headers: Vec<(String, String)>,
    pub resp_headers: Vec<(String, String)>,
    pub wait_ms: u32,
    pub blocked: Option<String>,
    pub uid: Option<u32>,
}

#[derive(Clone, Serialize, Default)]
pub struct PageEntry {
    pub at_ms: u64,
    pub url: String,
    pub scriptlets: Vec<String>,
    pub hide_rules: usize,
    pub hidden: Option<u32>,
    pub top_selectors: Vec<(String, u32)>,
    pub errors: Vec<String>,
}

/// The recorded requests and their total size (see [`entry_bytes`]).
struct Recording {
    list: VecDeque<HarEntry>,
    bytes: usize,
}

impl Recording {
    fn len(&self) -> usize {
        self.list.len()
    }
}

fn headers_bytes(h: &[(String, String)]) -> usize {
    h.iter().map(|(k, v)| k.len() + v.len()).sum()
}

fn entry_bytes(e: &HarEntry) -> usize {
    e.url.len() + headers_bytes(&e.req_headers) + headers_bytes(&e.resp_headers) + 64
}

static REQUESTS: Mutex<Recording> = Mutex::new(Recording {
    list: VecDeque::new(),
    bytes: 0,
});
static PAGES: Mutex<VecDeque<PageEntry>> = Mutex::new(VecDeque::new());

const SECRET_HEADERS: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-ihateads-picker",
];

/// Parts of a header or query parameter name that mark a credential.
const SECRET_NAME_PARTS: &[&str] = &[
    "token",
    "secret",
    "passw",
    "auth",
    "session",
    "csrf",
    "xsrf",
    "apikey",
    "api-key",
    "api_key",
    "signature",
    "credential",
];

/// Query parameter names that carry a credential on their own (OAuth codes, keys, tickets).
const SECRET_PARAMS: &[&str] = &[
    "code", "key", "sig", "state", "nonce", "otp", "ticket", "sid", "pwd", "pin", "hash",
];

fn is_secret_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SECRET_HEADERS.contains(&lower.as_str())
        || lower.ends_with("-key")
        || SECRET_NAME_PARTS.iter().any(|p| lower.contains(p))
}

fn is_secret_param(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let part = SECRET_NAME_PARTS.iter().any(|p| lower.contains(p));
    part || SECRET_PARAMS.contains(&lower.as_str())
}

/// The URL for the recording: values of query parameters that look like credentials (OAuth
/// codes, tokens, keys, signatures) are replaced, the rest is kept for debugging.
pub fn clean_url(url: &str) -> String {
    let url = url.split('#').next().unwrap_or(url);
    let Some((base, query)) = url.split_once('?') else {
        return url.chars().take(4096).collect();
    };
    let mut out = String::with_capacity(url.len().min(4096));
    out.push_str(base);
    out.push('?');
    for (i, part) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        match part.split_once('=') {
            Some((name, _)) if is_secret_param(name) => {
                out.push_str(name);
                out.push_str("=[hidden]");
            }
            _ => out.push_str(part),
        }
    }
    out.chars().take(4096).collect()
}

/// Header list with credentials replaced, for the recording.
pub fn clean_headers(h: &[(String, String)]) -> Vec<(String, String)> {
    h.iter()
        .take(64)
        .map(|(k, v)| {
            if is_secret_header(k) {
                (k.clone(), "[hidden]".to_string())
            } else {
                (k.clone(), v.chars().take(512).collect())
            }
        })
        .collect()
}

pub fn record_request(mut e: HarEntry) {
    if !har_on() {
        return;
    }
    if e.started_ms == 0 {
        e.started_ms = now_ms();
    }
    let size = entry_bytes(&e);
    if let Ok(mut r) = REQUESTS.lock() {
        while r.len() >= MAX_REQUESTS || r.bytes + size > MAX_REQUEST_BYTES {
            let Some(old) = r.list.pop_front() else {
                break;
            };
            r.bytes = r.bytes.saturating_sub(entry_bytes(&old));
        }
        r.bytes += size;
        r.list.push_back(e);
    }
}

const CALL_END: &str = "\n} catch ( e ) { }";

/// Byte ranges of the scriptlet calls: each is the single line between `try {\n` and the
/// engine's own `\n} catch ( e ) { }` (library code before them has other `try` blocks).
fn call_ranges(script: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = script[from..].find(CALL_END) {
        let end = from + i;
        if let Some(t) = script[..end].rfind("try {\n") {
            let start = t + 6;
            if start <= end && !script[start..end].contains('\n') {
                out.push((start, end));
            }
        }
        from = end + CALL_END.len();
    }
    out
}

/// `name(args)` of every scriptlet in an injected script.
pub fn scriptlet_calls(script: &str) -> Vec<String> {
    call_ranges(script)
        .into_iter()
        .map(|(a, b)| script[a..b].trim().chars().take(160).collect::<String>())
        .filter(|c| !c.is_empty())
        .collect()
}

/// The scriptlet code with every failure reported to the page log instead of dropped.
pub fn debug_scriptlets(script: &str) -> String {
    let mut out = String::with_capacity(script.len() + 256);
    let mut last = 0;
    for (a, b) in call_ranges(script) {
        let name: String = script[a..b]
            .split('(')
            .next()
            .unwrap_or("")
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
            .take(60)
            .collect();
        out.push_str(&script[last..b]);
        out.push_str(&format!(
            "\n}} catch ( e ) {{ try {{ (window.__ihaDbgErr = window.__ihaDbgErr || []).push('{}: ' + String(e && e.message || e)); }} catch (_) {{}} }}",
            name
        ));
        last = b + CALL_END.len();
    }
    out.push_str(&script[last..]);
    out
}

/// Number of hiding selectors (`…{display:none…}` rules) in the page's stylesheet.
pub fn count_hide_rules(css: &str) -> usize {
    css.split('}')
        .filter_map(|block| block.split_once('{'))
        .filter(|(_, body)| body.contains("display:none"))
        .map(|(sel, _)| sel.split(',').filter(|s| !s.trim().is_empty()).count())
        .sum()
}

pub fn record_page(url: &str, scriptlets: Vec<String>, hide_rules: usize) {
    if !pages_on() {
        return;
    }
    if let Ok(mut q) = PAGES.lock() {
        if q.len() >= MAX_PAGES {
            q.pop_front();
        }
        q.push_back(PageEntry {
            at_ms: now_ms(),
            url: url.chars().take(300).collect(),
            scriptlets,
            hide_rules,
            ..Default::default()
        });
    }
}

/// The page's own report (hidden elements, scriptlet errors) joins its newest log entry.
pub fn page_report(url: &str, hidden: u32, top: Vec<(String, u32)>, errors: Vec<String>) {
    if !pages_on() {
        return;
    }
    let url: String = url.chars().take(300).collect();
    if let Ok(mut q) = PAGES.lock() {
        let entry = q
            .iter_mut()
            .rev()
            .find(|p| p.url == url && p.hidden.is_none());
        let entry = match entry {
            Some(e) => e,
            None => {
                if q.len() >= MAX_PAGES {
                    q.pop_front();
                }
                q.push_back(PageEntry {
                    at_ms: now_ms(),
                    url,
                    ..Default::default()
                });
                q.back_mut().expect("just pushed")
            }
        };
        entry.hidden = Some(hidden);
        entry.top_selectors = top
            .into_iter()
            .take(10)
            .map(|(s, n)| (s.chars().take(200).collect(), n))
            .collect();
        entry.errors = errors
            .into_iter()
            .take(20)
            .map(|e| e.chars().take(300).collect())
            .collect();
    }
}

/// Parse the page's report body: `{url, hidden, top: [[selector, n]], errors: [..]}`.
/// `(url, hidden, top selectors, errors)` from a page report.
pub type PageReport = (String, u32, Vec<(String, u32)>, Vec<String>);

pub fn parse_report(body: &[u8]) -> Option<PageReport> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let url = v.get("url")?.as_str()?.to_string();
    let hidden = v
        .get("hidden")
        .and_then(|h| h.as_u64())
        .unwrap_or(0)
        .min(1_000_000) as u32;
    let top = v
        .get("top")
        .and_then(|t| t.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    Some((
                        p.get(0)?.as_str()?.to_string(),
                        p.get(1)?.as_u64()?.min(1_000_000) as u32,
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    let errors = v
        .get("errors")
        .and_then(|t| t.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|e| e.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some((url, hidden, top, errors))
}

pub fn status_json() -> serde_json::Value {
    let reqs = REQUESTS.lock().map(|q| q.len()).unwrap_or(0);
    let pages = PAGES.lock().map(|q| q.len()).unwrap_or(0);
    serde_json::json!({
        "har": har_on(), "har_left_secs": if har_on() { left(&HAR_UNTIL) } else { 0 }, "requests": reqs,
        "pages_on": pages_on(), "pages_left_secs": if pages_on() { left(&PAGES_UNTIL) } else { 0 }, "pages": pages,
    })
}

pub fn pages_json() -> serde_json::Value {
    let list: Vec<PageEntry> = PAGES
        .lock()
        .map(|q| q.iter().rev().cloned().collect())
        .unwrap_or_default();
    serde_json::json!({ "pages": list })
}

pub fn clear() {
    clear_requests();
    clear_pages();
}
fn clear_requests() {
    if let Ok(mut r) = REQUESTS.lock() {
        r.list = VecDeque::new();
        r.bytes = 0;
    }
}
fn clear_pages() {
    if let Ok(mut q) = PAGES.lock() {
        q.clear();
    }
}

fn iso(ms: u64) -> String {
    // UTC ISO-8601 without external crates.
    let secs = (ms / 1000) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y,
        mo,
        d,
        h,
        m,
        s,
        ms % 1000
    )
}

fn har_headers(h: &[(String, String)]) -> serde_json::Value {
    serde_json::Value::Array(
        h.iter()
            .map(|(k, v)| serde_json::json!({ "name": k, "value": v }))
            .collect(),
    )
}

/// The recording as a HAR 1.2 document.
pub fn export_har(version: &str) -> serde_json::Value {
    let list: Vec<HarEntry> = REQUESTS
        .lock()
        .map(|r| r.list.iter().cloned().collect())
        .unwrap_or_default();
    let entries: Vec<serde_json::Value> = list
        .iter()
        .map(|e| {
            let query: Vec<serde_json::Value> = e
                .url
                .split_once('?')
                .map(|(_, q)| {
                    q.split('&')
                        .filter(|p| !p.is_empty())
                        .take(50)
                        .map(|p| {
                            let (n, v) = p.split_once('=').unwrap_or((p, ""));
                            serde_json::json!({ "name": n, "value": v })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mime = e
                .resp_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let size: i64 = e
                .resp_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(-1);
            let mut entry = serde_json::json!({
                "startedDateTime": iso(e.started_ms),
                "time": e.wait_ms,
                "request": {
                    "method": e.method, "url": e.url, "httpVersion": "HTTP/1.1",
                    "cookies": [], "headers": har_headers(&e.req_headers), "queryString": query,
                    "headersSize": -1, "bodySize": -1
                },
                "response": {
                    "status": e.status, "statusText": e.status_text, "httpVersion": "HTTP/1.1",
                    "cookies": [], "headers": har_headers(&e.resp_headers),
                    "content": { "size": size, "mimeType": mime },
                    "redirectURL": "", "headersSize": -1, "bodySize": size
                },
                "cache": {},
                "timings": { "send": 0, "wait": e.wait_ms, "receive": 0 }
            });
            if let Some(b) = &e.blocked {
                entry["comment"] = serde_json::json!(format!("blocked by IHateAds ({})", b));
            }
            if let Some(u) = e.uid {
                entry["_uid"] = serde_json::json!(u);
            }
            entry
        })
        .collect();
    serde_json::json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "IHateAds", "version": version },
            "entries": entries
        }
    })
}

/// In-page reporter: after the page settles, counts what the IHateAds stylesheet hides and
/// sends it (with any scriptlet errors) to the same-origin debug endpoint.
pub fn reporter_script(token: &str) -> String {
    format!(
        r#"<script data-ihateads="debug">(function(){{try{{if(window!==window.top)return;var sent=0;function run(){{if(sent++)return;var n=0,top=[],seen=new Set();var ss=document.querySelectorAll('style[data-ihateads]');for(var i=0;i<ss.length;i++){{var rs;try{{rs=ss[i].sheet&&ss[i].sheet.cssRules}}catch(e){{continue}}if(!rs)continue;for(var j=0;j<rs.length&&j<4000;j++){{var t=rs[j].selectorText;if(!t)continue;var parts=t.split(/,\s*(?![^()]*\))/);for(var k=0;k<parts.length;k++){{var s=parts[k].trim();if(!s||seen.has(s))continue;seen.add(s);var c=0;try{{c=document.querySelectorAll(s).length}}catch(e){{}}if(c){{n+=c;top.push([s,c])}}}}}}}}top.sort(function(a,b){{return b[1]-a[1]}});fetch('/__ihateads_dbg__/report',{{method:'POST',headers:{{'Content-Type':'application/json','X-IHateAds-Picker':'{tok}'}},body:JSON.stringify({{url:location.href,hidden:n,top:top.slice(0,10),errors:(window.__ihaDbgErr||[]).slice(0,20)}})}}).catch(function(){{}})}}if(document.readyState==='complete')setTimeout(run,2500);else window.addEventListener('load',function(){{setTimeout(run,2500)}},{{once:true}});setTimeout(run,15000)}}catch(e){{}}}})();</script>"#,
        tok = token
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scriptlets_are_listed_and_failures_reported() {
        let s = "function a(){ try {\n x();\n } catch { }\n}\ntry {\nsetConstant(\"x\", \"1\")\n} catch ( e ) { }\ntry {\nabortOnPropertyRead(\"y\")\n} catch ( e ) { }\n";
        assert_eq!(
            scriptlet_calls(s),
            vec!["setConstant(\"x\", \"1\")", "abortOnPropertyRead(\"y\")"]
        );
        let d = debug_scriptlets(s);
        assert!(d.starts_with("function a(){ try {\n x();\n } catch { }\n}\ntry {\nsetConstant(\"x\", \"1\")\n} catch ( e ) { try { (window.__ihaDbgErr"));
        assert!(d.contains("'abortOnPropertyRead: '"));
        assert_eq!(d.matches("__ihaDbgErr").count(), 4);
        assert_eq!(debug_scriptlets("no scriptlets"), "no scriptlets");
    }

    #[test]
    fn har_is_off_by_default_and_hides_secrets() {
        set_har(false);
        record_request(HarEntry {
            started_ms: 1,
            method: "GET".into(),
            url: "https://a/".into(),
            status: 200,
            status_text: "OK".into(),
            req_headers: vec![],
            resp_headers: vec![],
            wait_ms: 1,
            blocked: None,
            uid: None,
        });
        assert_eq!(REQUESTS.lock().unwrap().len(), 0);
        set_har(true);
        let h = clean_headers(&[
            ("Cookie".into(), "sid=1".into()),
            ("Accept".into(), "*/*".into()),
        ]);
        assert_eq!(h[0].1, "[hidden]");
        record_request(HarEntry {
            started_ms: 1_766_570_400_123,
            method: "GET".into(),
            url: "https://a.example/x?q=1&b".into(),
            status: 0,
            status_text: "Blocked".into(),
            req_headers: h,
            resp_headers: vec![("Content-Type".into(), "text/html".into())],
            wait_ms: 3,
            blocked: Some("web_filter".into()),
            uid: Some(10189),
        });
        let har = export_har("v1");
        let e = &har["log"]["entries"][0];
        assert_eq!(e["startedDateTime"], "2025-12-24T10:00:00.123Z");
        assert_eq!(e["request"]["queryString"][0]["name"], "q");
        assert_eq!(e["request"]["headers"][0]["value"], "[hidden]");
        assert!(e["comment"].as_str().unwrap().contains("web_filter"));
        set_har(false);
        clear_requests();
    }

    #[test]
    fn har_hides_credentials_in_urls_and_headers() {
        assert_eq!(
            clean_url("https://a.example/cb?code=abc&lang=en&access_token=x#frag"),
            "https://a.example/cb?code=[hidden]&lang=en&access_token=[hidden]"
        );
        assert_eq!(
            clean_url("https://a.example/p?q=ads"),
            "https://a.example/p?q=ads"
        );
        assert_eq!(clean_url("https://a.example/p"), "https://a.example/p");
        for name in ["X-Api-Key", "x-goog-api-key", "Cookie"] {
            assert!(is_secret_header(name), "{}", name);
        }
        for name in ["X-CSRF-Token", "x-auth-token"] {
            assert!(is_secret_header(name), "{}", name);
        }
        for name in ["Accept", "Content-Type", "User-Agent", "Referer"] {
            assert!(!is_secret_header(name), "{}", name);
        }
    }

    #[test]
    fn page_log_joins_the_page_report() {
        set_pages(true);
        record_page("https://news.example/a", vec!["setConstant(x)".into()], 12);
        page_report(
            "https://news.example/a",
            7,
            vec![(".ad".into(), 5)],
            vec!["setConstant: boom".into()],
        );
        let j = pages_json();
        let p = &j["pages"][0];
        assert_eq!(p["hidden"], 7);
        assert_eq!(p["hide_rules"], 12);
        assert_eq!(p["errors"][0], "setConstant: boom");
        let (u, h, top, errs) =
            parse_report(br#"{"url":"https://x/","hidden":3,"top":[[".a",2]],"errors":["e"]}"#)
                .unwrap();
        assert_eq!(
            (u.as_str(), h, top.len(), errs.len()),
            ("https://x/", 3, 1, 1)
        );
        assert_eq!(
            count_hide_rules(".a,\n.b,\n#c{display:none!important}\n.d{color:red}"),
            3
        );
        set_pages(false);
        clear_pages();
    }
}

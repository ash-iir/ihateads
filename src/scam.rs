//! Scam / phishing warning page (v1.0.150).
//!
//! When HTTPS filtering is active, a browser that looks up a host that is already blocked by the
//! DNS lists **and** listed by a security list (scam / phishing / malware feeds) gets the local
//! sinkhole address [`SINKHOLE_V4`] instead of `0.0.0.0` (answer TTL 0, so the system resolver
//! never shares it with other apps). The browser's connection to that address is redirected to
//! the HTTPS filter by the existing per-browser NAT rule, which then serves a local warning page
//! itself and **never connects upstream**. Everything else keeps today's behaviour: other apps,
//! unknown requesters and DNS-only mode get the normal block answer, and non-document requests
//! to the sinkhole get the normal blocked response.
//!
//! Which lists count as security lists: [`is_security_list`]. Their domains are only used to mark
//! entries of the main blocked-domain set (one bit per entry, see `filter.rs`), so the reason can
//! never block anything the main lists do not already block.
//!
//! Bypass ("Continue anyway" = 1 hour, "Add to allow list" = permanent) needs a one-time token
//! that the page got when it was rendered: random 128 bit, bound to the host (and the page path),
//! single use, valid for [`TOKEN_TTL`]. Temporary allows live in memory only: they end after one
//! hour **or** when the daemon restarts, whichever comes first (the host is then blocked again).

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Address the DNS filter answers for scam hosts asked by a filtered browser (TEST-NET-1,
/// RFC 5737: never routed on the internet, so a connection that is not redirected goes nowhere).
pub const SINKHOLE_V4: [u8; 4] = [192, 0, 2, 86];

/// How long "Continue anyway" allows a host.
pub const TEMP_ALLOW_TTL: Duration = Duration::from_secs(60 * 60);
/// How long a page's bypass token stays valid.
pub const TOKEN_TTL: Duration = Duration::from_secs(10 * 60);
/// Path of the bypass endpoint (served only on the sinkhole connection, never forwarded).
pub const BYPASS_PATH: &str = "/__ihateads_scam__/allow";

const MAX_TOKENS: usize = 1024;
/// Live tokens of one kind per host: a page that keeps loading warning pages for one host
/// only replaces that host's oldest tokens, never another host's.
const MAX_TOKENS_PER_HOST: usize = 8;
const MAX_TEMP_ALLOWS: usize = 256;

pub fn is_sinkhole(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets() == SINKHOLE_V4,
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| v4.octets() == SINKHOLE_V4),
    }
}

// ------------------------------------------------------------------ security lists

/// True for the built-in lists that only contain scam, phishing, malware or badware hosts.
/// Matched by URL (file name), so every mirror / format of the same feed counts.
pub fn is_security_list(url: &str) -> bool {
    let u = url.trim().to_ascii_lowercase();
    let file = u
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("");
    if u.contains("hagezi")
        && matches!(
            file,
            "tif.txt" | "tif.medium.txt" | "tif.mini.txt" | "hoster.txt"
        )
    {
        return true;
    }
    if u.contains("uassets") && file == "badware.txt" {
        return true;
    }
    u.contains("malware-filter.gitlab.io/malware-filter/urlhaus-filter")
        || u.contains("malware-filter.gitlab.io/malware-filter/phishing-filter")
}

fn valid_domain(d: &str) -> bool {
    d.len() >= 3
        && d.len() <= 253
        && d.contains('.')
        && !d.starts_with('.')
        && !d.ends_with('.')
        && !d.contains("..")
        && d.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-' || b == b'_'
        })
        && d.parse::<IpAddr>().is_err()
}

/// The host a security-list line blocks as a whole, or `None` (comments, exceptions, path or
/// regex rules, rules limited to some sites or request types, cosmetic rules).
/// Accepts `||host^`, `||host^$doc|document|all|important`, hosts-file lines and plain
/// `host` / `*.host` lines.
pub fn security_line_domain(line: &str) -> Option<String> {
    let l = line.trim();
    if l.is_empty()
        || l.starts_with('!')
        || l.starts_with('#')
        || l.starts_with('[')
        || l.starts_with("@@")
    {
        return None;
    }
    if l.contains("##")
        || l.contains("#@#")
        || l.contains("#?#")
        || l.contains("#$#")
        || l.contains("#%#")
    {
        return None;
    }
    let dom: &str = if let Some(rest) = l.strip_prefix("||") {
        let (rule, opts) = match rest.split_once('$') {
            Some((r, o)) => (r, Some(o)),
            None => (rest, None),
        };
        if let Some(opts) = opts {
            let ok = opts.split(',').all(|o| {
                matches!(
                    o.trim().to_ascii_lowercase().as_str(),
                    "doc" | "document" | "all" | "important"
                )
            });
            if !ok {
                return None;
            }
        }
        let host = rule
            .strip_suffix("^|")
            .or_else(|| rule.strip_suffix('^'))
            .unwrap_or(rule);
        if host.contains(['/', '^', '*', '|', ':']) {
            return None;
        }
        host
    } else {
        let mut parts = l.split_whitespace();
        let first = parts.next()?;
        let host = if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
            parts.next()?
        } else if parts.next().is_none() {
            first.strip_prefix("*.").unwrap_or(first)
        } else {
            return None;
        };
        if host.contains(['/', '^', '*', '|', '$', ':']) {
            return None;
        }
        host
    };
    let d = dom.trim_end_matches('.').to_ascii_lowercase();
    if d == "localhost" || !valid_domain(&d) {
        return None;
    }
    Some(d)
}

/// Stable 64-bit hash used to compare security-list hosts with blocked-set entries while a
/// list reload builds the marks (the hashes are dropped afterwards).
pub fn domain_hash(d: &str) -> u64 {
    // FNV-1a 64, then a finaliser (splitmix64) for better bit spread.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in d.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Sorted, de-duplicated hashes of every host in `content` (one list file).
pub fn collect_security_hashes(content: &str, out: &mut Vec<u64>) {
    for line in content.lines() {
        if let Some(d) = security_line_domain(line) {
            out.push(domain_hash(&d));
        }
    }
}

/// True when `entry` (a blocked-set entry) or one of its parents is a security-list host.
/// `hashes` must be sorted.
pub fn entry_is_security(entry: &str, hashes: &[u64]) -> bool {
    if hashes.is_empty() {
        return false;
    }
    let mut rest = entry;
    loop {
        if hashes.binary_search(&domain_hash(rest)).is_ok() {
            return true;
        }
        match rest.find('.') {
            Some(pos) => rest = &rest[pos + 1..],
            None => return false,
        }
    }
}

// ------------------------------------------------------------------ temporary allows

/// When the last temporary allow ends, in ms on the [`temp_clock_ms`] clock (0 = none).
static TEMP_MAX_UNTIL_MS: AtomicU64 = AtomicU64::new(0);
static TEMP_ALLOWS: Mutex<Vec<(String, Instant)>> = Mutex::new(Vec::new());

/// `t` in ms since a fixed point of the boot clock (saturating at 0).
fn temp_clock_ms(t: Instant) -> u64 {
    static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let base = *BASE.get_or_init(crate::dns::boot_now);
    let ms = t.saturating_duration_since(base).as_millis();
    u64::try_from(ms).unwrap_or(u64::MAX)
}

/// True when `norm` (normalised host) or a parent was allowed with "Continue anyway" and the
/// hour has not passed yet. One atomic load (and a clock read) when nothing is allowed now,
/// including after every allow has run out.
pub fn temp_allowed(norm: &str) -> bool {
    let max_until = TEMP_MAX_UNTIL_MS.load(Ordering::Relaxed);
    if max_until == 0 {
        return false;
    }
    let now = crate::dns::boot_now();
    if temp_clock_ms(now) >= max_until {
        return false;
    }
    temp_allowed_at(norm, now)
}

fn temp_allowed_at(norm: &str, now: Instant) -> bool {
    let Ok(list) = TEMP_ALLOWS.lock() else {
        return false;
    };
    list.iter().any(|(h, until)| {
        *until > now
            && (norm == h
                || (norm.len() > h.len()
                    && norm.ends_with(h.as_str())
                    && norm.as_bytes()[norm.len() - h.len() - 1] == b'.'))
    })
}

pub fn allow_temporarily(host: &str) {
    allow_temporarily_at(host, crate::dns::boot_now(), TEMP_ALLOW_TTL);
}

fn allow_temporarily_at(host: &str, now: Instant, ttl: Duration) {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return;
    }
    if let Ok(mut list) = TEMP_ALLOWS.lock() {
        list.retain(|(x, until)| *until > now && *x != h);
        if list.len() >= MAX_TEMP_ALLOWS {
            list.remove(0);
        }
        list.push((h, now + ttl));
        // +1: never ends before the entry itself (ms rounding).
        TEMP_MAX_UNTIL_MS.fetch_max(temp_clock_ms(now + ttl) + 1, Ordering::Relaxed);
    }
}

/// Number of hosts allowed for now (expired ones are dropped).
pub fn temp_allow_count() -> usize {
    let now = crate::dns::boot_now();
    match TEMP_ALLOWS.lock() {
        Ok(mut list) => {
            list.retain(|(_, until)| *until > now);
            list.len()
        }
        Err(_) => 0,
    }
}

// ------------------------------------------------------------------ one-time tokens

struct Token {
    value: String,
    host: String,
    path: String,
    expires: Instant,
    /// A "Close tab" token: never accepted for a bypass, and a bypass token never closes.
    close: bool,
}

static TOKENS: Mutex<Vec<Token>> = Mutex::new(Vec::new());

fn random_hex(n: usize) -> Option<String> {
    use ring::rand::SecureRandom;
    let mut buf = vec![0u8; n];
    ring::rand::SystemRandom::new().fill(&mut buf).ok()?;
    Some(buf.iter().map(|b| format!("{:02x}", b)).collect())
}

/// A new single-use token for the page shown for `host` at `path`; `None` if no secure random
/// number is available (the page then has no bypass buttons).
pub fn issue_token(host: &str, path: &str) -> Option<String> {
    issue_token_at(host, path, crate::dns::boot_now())
}

/// A separate single-use token for the page's "Close tab" button (same rules as the bypass token).
pub fn issue_close_token(host: &str, path: &str) -> Option<String> {
    issue_kind_at(host, path, crate::dns::boot_now(), true)
}

fn issue_token_at(host: &str, path: &str, now: Instant) -> Option<String> {
    issue_kind_at(host, path, now, false)
}

fn issue_kind_at(host: &str, path: &str, now: Instant, close: bool) -> Option<String> {
    let value = random_hex(16)?;
    let host = host.to_ascii_lowercase();
    let mut list = TOKENS.lock().ok()?;
    list.retain(|t| t.expires > now);
    // The list is in issue order, so the first match is the oldest.
    if list
        .iter()
        .filter(|t| t.host == host && t.close == close)
        .count()
        >= MAX_TOKENS_PER_HOST
    {
        if let Some(i) = list.iter().position(|t| t.host == host && t.close == close) {
            list.remove(i);
        }
    }
    if list.len() >= MAX_TOKENS {
        list.remove(0);
    }
    list.push(Token {
        value: value.clone(),
        host,
        path: safe_path(path),
        expires: now + TOKEN_TTL,
        close,
    });
    Some(value)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Uses up `token`: returns the page path it was issued for when it is valid for `host`.
/// A token is removed on its first use, valid or not; a good one also removes every other
/// token of the same host (one decision per host).
pub fn take_token(token: &str, host: &str) -> Option<String> {
    take_token_at(token, host, crate::dns::boot_now())
}

/// Uses up a "Close tab" token (single use, host-bound, same expiry). A close does not burn the
/// page's bypass token, so the page stays usable when the tab could not be closed.
pub fn take_close_token(token: &str, host: &str) -> Option<String> {
    take_kind_at(token, host, crate::dns::boot_now(), true)
}

fn take_token_at(token: &str, host: &str, now: Instant) -> Option<String> {
    take_kind_at(token, host, now, false)
}

fn take_kind_at(token: &str, host: &str, now: Instant, close: bool) -> Option<String> {
    let host = host.to_ascii_lowercase();
    let mut list = TOKENS.lock().ok()?;
    let idx = list
        .iter()
        .position(|t| ct_eq(t.value.as_bytes(), token.as_bytes()))?;
    let t = list.remove(idx);
    if t.expires <= now || t.host != host || t.close != close {
        return None;
    }
    if !close {
        list.retain(|x| x.host != host);
    }
    Some(t.path)
}

/// A same-origin path for the redirect after a bypass: `/` unless `p` is a plain absolute path.
pub fn safe_path(p: &str) -> String {
    let p = p.trim();
    if p.starts_with('/')
        && !p.starts_with("//")
        && p.len() <= 2048
        && !p
            .bytes()
            .any(|b| b < 0x21 || b == 0x7f || b == b'\\' || b >= 0x80)
    {
        p.to_string()
    } else {
        "/".to_string()
    }
}

// ------------------------------------------------------------------ request checks

/// A top-level page load: `Sec-Fetch-Dest: document`, or (old browsers without the fetch
/// metadata headers) a GET whose `Accept` asks for HTML.
pub fn is_document_request(method: &str, dest: Option<&str>, accept: Option<&str>) -> bool {
    if !method.eq_ignore_ascii_case("GET") {
        return false;
    }
    match dest.map(|d| d.trim().to_ascii_lowercase()) {
        Some(d) => d == "document",
        None => accept
            .map(|a| a.to_ascii_lowercase().contains("text/html"))
            .unwrap_or(false),
    }
}

/// A speculative load (prefetch / prerender: `Sec-Purpose`, or the older `Purpose` /
/// `X-Purpose` / `X-Moz` headers). It gets no warning page, no tokens and no count: any site
/// could trigger many of them.
pub fn is_speculative(sec_purpose: Option<&str>, purpose: Option<&str>) -> bool {
    [sec_purpose, purpose].into_iter().flatten().any(|v| {
        let v = v.to_ascii_lowercase();
        v.contains("prefetch") || v.contains("prerender") || v.contains("preview")
    })
}

/// The `host[:port]` part of the page's origin: the port only when it is not the scheme's
/// default (that is how browsers write `Origin`).
pub fn origin_authority(scheme: &str, host: &str, port: Option<u16>) -> String {
    let default = if scheme.eq_ignore_ascii_case("http") {
        80
    } else {
        443
    };
    match port {
        Some(p) if p != default && p != 0 => format!("{}:{}", host, p),
        _ => host.to_string(),
    }
}

/// Origin / fetch-metadata checks for the bypass POST: a form on the warning page itself
/// (`scheme://authority`, see `origin_authority`) only. The token is checked separately.
///
/// `Origin: null` is what a browser sends for a same-origin form POST from a page whose referrer
/// policy is `no-referrer` (Chrome does; v1.0.150-canary.1 served the page that way, so every real
/// press failed). The page now uses `same-origin`, so the browser sends the real origin; `null` is
/// still accepted, but only together with `Sec-Fetch-Site: same-origin`, which a page cannot set
/// or fake (forbidden header): a cross-site form or a sandboxed frame says `cross-site` /
/// `same-site` there and is refused. Without fetch metadata `null` proves nothing and is refused.
pub fn bypass_request_ok(
    scheme: &str,
    host: &str,
    origin: Option<&str>,
    sec_fetch_site: Option<&str>,
    content_type: Option<&str>,
) -> bool {
    let ct = content_type.unwrap_or("").trim().to_ascii_lowercase();
    if !ct.starts_with("application/x-www-form-urlencoded") {
        return false;
    }
    if let Some(site) = sec_fetch_site {
        if !site.trim().eq_ignore_ascii_case("same-origin") {
            return false;
        }
    }
    match origin {
        Some(o) if o.trim() == "null" => {
            sec_fetch_site.is_some_and(|s| s.trim().eq_ignore_ascii_case("same-origin"))
        }
        Some(o) => {
            let o = o.trim().to_ascii_lowercase();
            o == format!("{}://{}", scheme, host.to_ascii_lowercase())
        }
        // No Origin header: only with the fetch-metadata header saying same-origin.
        None => sec_fetch_site.is_some(),
    }
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let hex = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `token=…&action=temp|perm` from the form body.
pub fn parse_bypass_body(body: &[u8]) -> Option<(String, BypassAction)> {
    if body.len() > 1024 {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut token = None;
    let mut action = None;
    for pair in text.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        match pct_decode(k).as_str() {
            "token" => token = Some(pct_decode(v)),
            "action" => {
                action = match pct_decode(v).as_str() {
                    "temp" => Some(BypassAction::Temporary),
                    "perm" => Some(BypassAction::AllowList),
                    "close" => Some(BypassAction::CloseTab),
                    _ => None,
                }
            }
            _ => {}
        }
    }
    let token = token.filter(|t| t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()))?;
    Some((token, action?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassAction {
    Temporary,
    AllowList,
    /// Close the browser tab (root, see `tabclose.rs`); needs a close token.
    CloseTab,
}

// ------------------------------------------------------------------ counters

static PAGES_SHOWN: AtomicU64 = AtomicU64::new(0);

pub fn note_page_shown() {
    PAGES_SHOWN.fetch_add(1, Ordering::Relaxed);
}

pub fn pages_shown() -> u64 {
    PAGES_SHOWN.load(Ordering::Relaxed)
}

// ------------------------------------------------------------------ page

struct Strings {
    title: &'static str,
    lead: &'static str,
    body: &'static str,
    back: &'static str,
    close: &'static str,
    cont: &'static str,
    hint: &'static str,
    allow: &'static str,
    expired: &'static str,
}

const LANGS: &[(&str, bool, Strings)] = &[
    ("en", false, Strings {
        title: "Dangerous site blocked",
        lead: "This site is on a scam or phishing list.",
        body: "Sites like this try to steal passwords, money or personal data. IHateAds stopped it before anything loaded.",
        back: "Go back",
        close: "Close tab",
        cont: "Continue anyway",
        hint: "Continue allows this site for 1 hour.",
        allow: "Add to allow list",
        expired: "This button has expired. Go back and open the site again.",
    }),
    ("zh-CN", false, Strings {
        title: "已拦截危险网站",
        lead: "此网站在诈骗或钓鱼网站列表中。",
        body: "这类网站会试图窃取密码、钱财或个人信息。IHateAds 已在加载任何内容前将其拦截。",
        back: "返回",
        close: "关闭标签页",
        cont: "仍要继续",
        hint: "继续后此网站将被允许 1 小时。",
        allow: "添加到允许列表",
        expired: "此按钮已失效。请返回后重新打开该网站。",
    }),
    ("zh-TW", false, Strings {
        title: "已封鎖危險網站",
        lead: "此網站在詐騙或網路釣魚清單中。",
        body: "這類網站會試圖竊取密碼、金錢或個人資料。IHateAds 已在載入任何內容前將其封鎖。",
        back: "返回",
        close: "關閉分頁",
        cont: "仍要繼續",
        hint: "繼續後此網站將獲准 1 小時。",
        allow: "加入允許清單",
        expired: "此按鈕已失效。請返回後重新開啟該網站。",
    }),
    ("hi", false, Strings {
        title: "खतरनाक साइट ब्लॉक की गई",
        lead: "यह साइट स्कैम या फ़िशिंग सूची में है।",
        body: "ऐसी साइटें पासवर्ड, पैसे या निजी जानकारी चुराने की कोशिश करती हैं। IHateAds ने कुछ भी लोड होने से पहले इसे रोक दिया।",
        back: "वापस जाएँ",
        close: "टैब बंद करें",
        cont: "फिर भी जारी रखें",
        hint: "जारी रखने पर यह साइट 1 घंटे के लिए अनुमत रहेगी।",
        allow: "अनुमति सूची में जोड़ें",
        expired: "यह बटन अब मान्य नहीं है। वापस जाएँ और साइट फिर से खोलें।",
    }),
    ("ur", true, Strings {
        title: "خطرناک سائٹ بلاک کر دی گئی",
        lead: "یہ سائٹ اسکیم یا فشنگ کی فہرست میں ہے۔",
        body: "ایسی سائٹیں پاس ورڈ، پیسے یا ذاتی معلومات چرانے کی کوشش کرتی ہیں۔ IHateAds نے کچھ بھی لوڈ ہونے سے پہلے اسے روک دیا۔",
        back: "واپس جائیں",
        close: "ٹیب بند کریں",
        cont: "پھر بھی جاری رکھیں",
        hint: "جاری رکھنے پر یہ سائٹ 1 گھنٹے کے لیے کھلی رہے گی۔",
        allow: "اجازت کی فہرست میں شامل کریں",
        expired: "یہ بٹن اب کام نہیں کرتا۔ واپس جائیں اور سائٹ دوبارہ کھولیں۔",
    }),
    ("ar", true, Strings {
        title: "تم حظر موقع خطير",
        lead: "هذا الموقع مدرج في قائمة مواقع الاحتيال أو التصيّد.",
        body: "تحاول مواقع كهذه سرقة كلمات المرور أو الأموال أو البيانات الشخصية. أوقفه IHateAds قبل تحميل أي شيء.",
        back: "رجوع",
        close: "إغلاق علامة التبويب",
        cont: "المتابعة على أي حال",
        hint: "المتابعة تسمح بهذا الموقع لمدة ساعة واحدة.",
        allow: "إضافة إلى قائمة السماح",
        expired: "انتهت صلاحية هذا الزر. ارجع وافتح الموقع مرة أخرى.",
    }),
    ("es", false, Strings {
        title: "Sitio peligroso bloqueado",
        lead: "Este sitio está en una lista de estafas o phishing.",
        body: "Sitios como este intentan robar contraseñas, dinero o datos personales. IHateAds lo detuvo antes de que se cargara nada.",
        back: "Volver",
        close: "Cerrar pestaña",
        cont: "Continuar de todos modos",
        hint: "Continuar permite este sitio durante 1 hora.",
        allow: "Añadir a la lista de permitidos",
        expired: "Este botón ha caducado. Vuelve y abre el sitio de nuevo.",
    }),
    ("pt-BR", false, Strings {
        title: "Site perigoso bloqueado",
        lead: "Este site está em uma lista de golpes ou phishing.",
        body: "Sites como este tentam roubar senhas, dinheiro ou dados pessoais. O IHateAds o bloqueou antes de carregar qualquer coisa.",
        back: "Voltar",
        close: "Fechar guia",
        cont: "Continuar mesmo assim",
        hint: "Continuar libera este site por 1 hora.",
        allow: "Adicionar à lista de permitidos",
        expired: "Este botão expirou. Volte e abra o site novamente.",
    }),
    ("ru", false, Strings {
        title: "Опасный сайт заблокирован",
        lead: "Этот сайт есть в списке мошеннических или фишинговых сайтов.",
        body: "Такие сайты пытаются украсть пароли, деньги или личные данные. IHateAds остановил его до загрузки.",
        back: "Назад",
        close: "Закрыть вкладку",
        cont: "Всё равно продолжить",
        hint: "Продолжение разрешит этот сайт на 1 час.",
        allow: "Добавить в список разрешённых",
        expired: "Срок действия кнопки истёк. Вернитесь и откройте сайт снова.",
    }),
    ("id", false, Strings {
        title: "Situs berbahaya diblokir",
        lead: "Situs ini ada di daftar penipuan atau phishing.",
        body: "Situs seperti ini mencoba mencuri kata sandi, uang, atau data pribadi. IHateAds menghentikannya sebelum apa pun dimuat.",
        back: "Kembali",
        close: "Tutup tab",
        cont: "Tetap lanjutkan",
        hint: "Melanjutkan mengizinkan situs ini selama 1 jam.",
        allow: "Tambahkan ke daftar izin",
        expired: "Tombol ini sudah kedaluwarsa. Kembali dan buka situsnya lagi.",
    }),
    ("tr", false, Strings {
        title: "Tehlikeli site engellendi",
        lead: "Bu site bir dolandırıcılık veya kimlik avı listesinde.",
        body: "Bu tür siteler şifreleri, parayı veya kişisel verileri çalmaya çalışır. IHateAds hiçbir şey yüklenmeden onu durdurdu.",
        back: "Geri dön",
        close: "Sekmeyi kapat",
        cont: "Yine de devam et",
        hint: "Devam etmek bu siteye 1 saat izin verir.",
        allow: "İzin listesine ekle",
        expired: "Bu düğmenin süresi doldu. Geri dönün ve siteyi yeniden açın.",
    }),
    ("fr", false, Strings {
        title: "Site dangereux bloqué",
        lead: "Ce site figure sur une liste d’arnaques ou d’hameçonnage.",
        body: "Ce type de site tente de voler des mots de passe, de l’argent ou des données personnelles. IHateAds l’a arrêté avant tout chargement.",
        back: "Retour",
        close: "Fermer l’onglet",
        cont: "Continuer quand même",
        hint: "Continuer autorise ce site pendant 1 heure.",
        allow: "Ajouter à la liste d’autorisation",
        expired: "Ce bouton a expiré. Revenez en arrière et rouvrez le site.",
    }),
    ("de", false, Strings {
        title: "Gefährliche Website blockiert",
        lead: "Diese Website steht auf einer Betrugs- oder Phishing-Liste.",
        body: "Solche Websites versuchen, Passwörter, Geld oder persönliche Daten zu stehlen. IHateAds hat sie gestoppt, bevor etwas geladen wurde.",
        back: "Zurück",
        close: "Tab schließen",
        cont: "Trotzdem fortfahren",
        hint: "Fortfahren erlaubt diese Website für 1 Stunde.",
        allow: "Zur Zulassungsliste hinzufügen",
        expired: "Diese Schaltfläche ist abgelaufen. Geh zurück und öffne die Website erneut.",
    }),
    ("ja", false, Strings {
        title: "危険なサイトをブロックしました",
        lead: "このサイトは詐欺・フィッシングのリストに載っています。",
        body: "このようなサイトはパスワード、お金、個人情報を盗もうとします。IHateAds は何も読み込まれる前に停止しました。",
        back: "戻る",
        close: "タブを閉じる",
        cont: "このまま続行",
        hint: "続行すると、このサイトを 1 時間許可します。",
        allow: "許可リストに追加",
        expired: "このボタンは期限切れです。戻ってもう一度サイトを開いてください。",
    }),
    ("ko", false, Strings {
        title: "위험한 사이트를 차단했습니다",
        lead: "이 사이트는 사기 또는 피싱 목록에 있습니다.",
        body: "이런 사이트는 비밀번호, 돈 또는 개인 정보를 훔치려고 합니다. IHateAds가 아무것도 로드되기 전에 차단했습니다.",
        back: "뒤로 가기",
        close: "탭 닫기",
        cont: "그래도 계속",
        hint: "계속하면 이 사이트가 1시간 동안 허용됩니다.",
        allow: "허용 목록에 추가",
        expired: "이 버튼은 만료되었습니다. 뒤로 가서 사이트를 다시 여세요.",
    }),
    ("vi", false, Strings {
        title: "Đã chặn trang web nguy hiểm",
        lead: "Trang này nằm trong danh sách lừa đảo hoặc giả mạo (phishing).",
        body: "Những trang như thế này cố đánh cắp mật khẩu, tiền hoặc dữ liệu cá nhân. IHateAds đã chặn nó trước khi bất cứ thứ gì được tải.",
        back: "Quay lại",
        close: "Đóng thẻ",
        cont: "Vẫn tiếp tục",
        hint: "Tiếp tục sẽ cho phép trang này trong 1 giờ.",
        allow: "Thêm vào danh sách cho phép",
        expired: "Nút này đã hết hạn. Hãy quay lại và mở lại trang.",
    }),
];

/// Index into [`LANGS`] for an `Accept-Language` header (first supported language wins).
pub fn pick_lang(accept_language: Option<&str>) -> usize {
    let Some(al) = accept_language else {
        return 0;
    };
    for part in al.split(',') {
        let tag = part
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if tag.is_empty() || tag == "*" {
            continue;
        }
        let code = if tag.starts_with("zh") {
            if tag.contains("hant")
                || tag.ends_with("-tw")
                || tag.ends_with("-hk")
                || tag.ends_with("-mo")
            {
                "zh-TW"
            } else {
                "zh-CN"
            }
        } else if tag.starts_with("pt") {
            "pt-BR"
        } else {
            let base = tag.split(['-', '_']).next().unwrap_or("");
            match base {
                "in" => "id",
                b => b,
            }
        };
        if let Some(i) = LANGS
            .iter()
            .position(|(c, _, _)| c.eq_ignore_ascii_case(code))
        {
            return i;
        }
    }
    0
}

#[cfg(test)]
pub fn lang_code(idx: usize) -> &'static str {
    LANGS.get(idx).map(|l| l.0).unwrap_or("en")
}

fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

const PAGE_CSS: &str = "*{box-sizing:border-box}html{color-scheme:light dark}body{margin:0;min-height:100vh;padding:max(24px,env(safe-area-inset-top)) 20px 28px;background:#f6f6f3;color:#111113;font:16px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,'Noto Sans',sans-serif;-webkit-text-size-adjust:100%}main{width:100%;max-width:520px;margin:0 auto}body.has-bar{padding-bottom:calc(120px + env(safe-area-inset-bottom))}.bar{position:fixed;left:0;right:0;bottom:0;padding:16px 20px calc(16px + env(safe-area-inset-bottom));background:linear-gradient(rgba(246,246,243,0),#f6f6f3 22%)}.bar form{max-width:520px;margin:0 auto}.bar button{min-height:58px;font-size:17px;border-radius:14px}.mark{width:44px;height:44px;border-radius:12px;background:#e11d48;display:flex;align-items:center;justify-content:center;margin-bottom:22px}.mark svg{width:24px;height:24px}.k{font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;color:#e11d48;margin:0 0 8px}h1{font-size:28px;line-height:1.15;font-weight:750;letter-spacing:-.02em;margin:0 0 16px}.dom{display:inline-block;max-width:100%;overflow-wrap:anywhere;direction:ltr;unicode-bidi:isolate;font:600 15px/1.4 ui-monospace,'SF Mono',Menlo,Consolas,monospace;padding:6px 10px;border-radius:8px;background:#fff;border:1px solid #e4e4e0;margin:0 0 16px}p{margin:0 0 12px;color:#3f3f46}.lead{color:#111113;font-weight:600}.act{display:flex;flex-direction:column;gap:10px;margin-top:26px}button{appearance:none;width:100%;min-height:48px;border-radius:12px;font:600 16px/1.2 inherit;font-family:inherit;padding:12px 16px;cursor:pointer;border:1px solid #d4d4cf;background:#fff;color:#111113}button.pri{background:#111113;border-color:#111113;color:#fff}button.sec{border-color:#a1a1aa}button:focus-visible{outline:3px solid #e11d48;outline-offset:2px}form{margin:0}.hint{font-size:13px;color:#5f5f68;margin:2px 0 0}.foot{margin-top:28px;font-size:12px;color:#71717a;letter-spacing:.02em}@media (prefers-color-scheme:dark){body{background:#000;color:#f4f4f5}p{color:#a1a1aa}.lead{color:#f4f4f5}.dom{background:#0c0c0e;border-color:#27272a}button{background:#0c0c0e;border-color:#2e2e33;color:#f4f4f5}button.pri{background:#f4f4f5;border-color:#f4f4f5;color:#000}button.sec{border-color:#52525b}.bar{background:linear-gradient(rgba(0,0,0,0),#000 22%)}.k{color:#fb7185}.mark{background:#e11d48}.hint{color:#8b8b94}.foot{color:#71717a}}@media (prefers-reduced-motion:no-preference){button{transition:transform .12s ease}button:active{transform:scale(.98)}}";

const MARK_SVG: &str = "<svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#fff\" stroke-width=\"2.2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M12 3 2.5 20h19z\"/><path d=\"M12 10v4.5\"/><path d=\"M12 17.5h.01\"/></svg>";

/// The warning page. `token` = `None` renders it without the bypass buttons; `close_token`
/// adds the sticky "Close tab" button (only for browsers the daemon can close a tab in, see
/// `tabclose.rs`), which then is the main button and "Go back" a secondary one.
pub fn render_page(
    lang: usize,
    host: &str,
    token: Option<&str>,
    close_token: Option<&str>,
    nonce: &str,
) -> String {
    let (code, rtl, s) = match LANGS.get(lang) {
        Some((c, r, s)) => (*c, *r, s),
        None => (LANGS[0].0, LANGS[0].1, &LANGS[0].2),
    };
    let host_e = html_escape(host);
    let mut forms = String::new();
    if let Some(tok) = token {
        let tok_e = html_escape(tok);
        forms.push_str(&format!(
            "<form method=\"post\" action=\"{p}\"><input type=\"hidden\" name=\"token\" value=\"{t}\"><input type=\"hidden\" name=\"action\" value=\"temp\"><button type=\"submit\">{c}</button></form><p class=\"hint\">{h}</p><form method=\"post\" action=\"{p}\"><input type=\"hidden\" name=\"token\" value=\"{t}\"><input type=\"hidden\" name=\"action\" value=\"perm\"><button type=\"submit\">{a}</button></form>",
            p = BYPASS_PATH,
            t = tok_e,
            c = html_escape(s.cont),
            h = html_escape(s.hint),
            a = html_escape(s.allow),
        ));
    }
    let (body_class, back_class, bar) = match close_token {
        Some(ct) => (
            " class=\"has-bar\"",
            "sec",
            format!(
                "<div class=\"bar\"><form method=\"post\" action=\"{p}\"><input type=\"hidden\" name=\"token\" value=\"{t}\"><input type=\"hidden\" name=\"action\" value=\"close\"><button type=\"submit\" class=\"pri\" id=\"iha-close\">{c}</button></form></div>",
                p = BYPASS_PATH,
                t = html_escape(ct),
                c = html_escape(s.close),
            ),
        ),
        None => ("", "pri", String::new()),
    };
    format!(
        "<!doctype html><html lang=\"{code}\" dir=\"{dir}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\"><meta name=\"color-scheme\" content=\"light dark\"><meta name=\"referrer\" content=\"same-origin\"><title>{title}</title><style nonce=\"{nonce}\">{css}</style></head><body{body_class}><main><div class=\"mark\">{svg}</div><p class=\"k\">IHateAds</p><h1>{title}</h1><div class=\"dom\">{host}</div><p class=\"lead\">{lead}</p><p>{body}</p><div class=\"act\"><button type=\"button\" class=\"{back_class}\" id=\"iha-back\">{back}</button>{forms}</div></main>{bar}<script nonce=\"{nonce}\">document.getElementById('iha-back').addEventListener('click',function(){{if(history.length>1){{history.back();}}else{{location.replace('about:blank');}}}});</script></body></html>",
        code = code,
        dir = if rtl { "rtl" } else { "ltr" },
        title = html_escape(s.title),
        nonce = nonce,
        css = PAGE_CSS,
        svg = MARK_SVG,
        host = host_e,
        lead = html_escape(s.lead),
        body = html_escape(s.body),
        back = html_escape(s.back),
        forms = forms,
        body_class = body_class,
        back_class = back_class,
        bar = bar,
    )
}

/// Small page for a missing / used / expired token.
pub fn render_expired(lang: usize, host: &str, nonce: &str) -> String {
    let (code, rtl, s) = match LANGS.get(lang) {
        Some((c, r, s)) => (*c, *r, s),
        None => (LANGS[0].0, LANGS[0].1, &LANGS[0].2),
    };
    format!(
        "<!doctype html><html lang=\"{code}\" dir=\"{dir}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\"><meta name=\"color-scheme\" content=\"light dark\"><title>{title}</title><style nonce=\"{nonce}\">{css}</style></head><body><main><div class=\"mark\">{svg}</div><p class=\"k\">IHateAds</p><h1>{title}</h1><div class=\"dom\">{host}</div><p class=\"lead\">{expired}</p><div class=\"act\"><button type=\"button\" class=\"pri\" id=\"iha-back\">{back}</button></div></main><script nonce=\"{nonce}\">document.getElementById('iha-back').addEventListener('click',function(){{if(history.length>1){{history.back();}}else{{location.replace('about:blank');}}}});</script></body></html>",
        code = code,
        dir = if rtl { "rtl" } else { "ltr" },
        title = html_escape(s.title),
        nonce = nonce,
        css = PAGE_CSS,
        svg = MARK_SVG,
        host = html_escape(host),
        expired = html_escape(s.expired),
        back = html_escape(s.back),
    )
}

/// Full HTTP response for an HTML body served by the daemon on the sinkhole connection.
///
/// `form-action` must allow every web origin: browsers apply it to the whole redirect chain of a
/// form submission, so after "Continue anyway" / "Add to allow list" (303 back to the page, which
/// now loads the real site) a site that redirects to another host (common for scam sites, e.g.
/// `files.<host>`) was blocked by `form-action 'self'` and the tab stayed on the warning page
/// (v1.0.150-canary.2). `data:` / `javascript:` form targets stay forbidden.
pub fn html_response(status: &str, body: &str, nonce: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {len}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nContent-Security-Policy: default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; img-src 'none'; form-action 'self' https: http:; frame-ancestors 'none'; base-uri 'none'\r\nX-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: same-origin\r\nX-Blocked-By: IHateAds\r\nConnection: close\r\n\r\n{body}",
        status = status,
        len = body.len(),
        nonce = nonce,
        body = body,
    )
    .into_bytes()
}

/// `204 No Content`: the browser stays on the page (answer to a "Close tab" press; the tab is
/// closed right after it).
pub fn no_content_response() -> Vec<u8> {
    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n".to_vec()
}

/// `307 Temporary Redirect` to the same URL: a request that reached the sinkhole on a
/// connection opened before the host was allowed is sent again on a new connection.
pub fn retry_response(target: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 307 Temporary Redirect\r\nLocation: {}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nReferrer-Policy: same-origin\r\nConnection: close\r\n\r\n",
        safe_path(target.split('#').next().unwrap_or("/"))
    )
    .into_bytes()
}

/// `303 See Other` back to the page after a bypass.
pub fn redirect_response(path: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 303 See Other\r\nLocation: {}\r\nContent-Length: 0\r\nCache-Control: no-store\r\nReferrer-Policy: same-origin\r\nConnection: close\r\n\r\n",
        safe_path(path)
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_lists_are_flagged_by_url() {
        assert!(is_security_list(
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt"
        ));
        assert!(is_security_list(
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium.txt"
        ));
        assert!(is_security_list(
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/hoster.txt"
        ));
        assert!(is_security_list(
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt"
        ));
        assert!(is_security_list(
            "https://ublockorigin.github.io/uAssets/filters/badware.txt"
        ));
        assert!(is_security_list(
            "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-agh-online.txt"
        ));
        assert!(!is_security_list(
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/ultimate.txt"
        ));
        assert!(!is_security_list(
            "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
        ));
        assert!(!is_security_list(
            "https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt"
        ));
        // Every flagged built-in preset really exists in the defaults.
        let presets = crate::config::default_filter_lists();
        let flagged: Vec<_> = presets
            .iter()
            .filter(|l| is_security_list(&l.url))
            .map(|l| l.name.as_str())
            .collect();
        assert!(
            flagged.contains(&"HaGeZi Threat Intelligence Feeds (TIF)"),
            "{:?}",
            flagged
        );
        assert!(flagged.contains(&"HaGeZi Badware Hoster"));
        assert!(flagged.contains(&"uBO Badware Risks"));
    }

    #[test]
    fn security_line_parsing() {
        assert_eq!(
            security_line_domain("||evil.example^").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            security_line_domain("||Evil.Example^$doc").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            security_line_domain("||evil.example^$all,important").as_deref(),
            Some("evil.example")
        );
        assert_eq!(
            security_line_domain("0.0.0.0 bad.example").as_deref(),
            Some("bad.example")
        );
        assert_eq!(
            security_line_domain("*.bad.example").as_deref(),
            Some("bad.example")
        );
        assert_eq!(
            security_line_domain("bad.example").as_deref(),
            Some("bad.example")
        );
        for skip in [
            "! comment",
            "# c",
            "@@||ok.example^",
            "||evil.example/path^",
            "||evil.example^$doc,domain=a.com",
            "||evil.example^$3p",
            "example.com##.ad",
            "/regex/",
            "||*.evil.example^",
            "||1.2.3.4^",
            "localhost",
            "0.0.0.0 localhost",
            "a b c",
            "||ex^",
        ] {
            assert_eq!(security_line_domain(skip), None, "{}", skip);
        }
    }

    #[test]
    fn entry_marking_covers_parents() {
        let mut v = Vec::new();
        collect_security_hashes("||scam.example^\n0.0.0.0 phish.test\n", &mut v);
        v.sort_unstable();
        v.dedup();
        assert!(entry_is_security("scam.example", &v));
        assert!(entry_is_security("www.scam.example", &v));
        assert!(entry_is_security("phish.test", &v));
        assert!(!entry_is_security("example", &v));
        assert!(!entry_is_security("notscam.example", &v));
        assert!(!entry_is_security("ads.example", &v));
        assert!(!entry_is_security("anything.example", &[]));
    }

    #[test]
    fn token_single_use_bound_and_expiring() {
        let now = crate::dns::boot_now();
        let t = issue_token_at("bad.example", "/login?x=1", now).unwrap();
        assert_eq!(t.len(), 32);
        // Wrong host: rejected and burnt.
        assert_eq!(take_token_at(&t, "other.example", now), None);
        assert_eq!(take_token_at(&t, "bad.example", now), None);
        // Good once, then never again.
        let t2 = issue_token_at("bad.example", "/login?x=1", now).unwrap();
        assert_eq!(
            take_token_at(&t2, "BAD.example", now).as_deref(),
            Some("/login?x=1")
        );
        assert_eq!(take_token_at(&t2, "bad.example", now), None);
        // Expired.
        let t3 = issue_token_at("bad.example", "/", now).unwrap();
        assert_eq!(
            take_token_at(&t3, "bad.example", now + TOKEN_TTL + Duration::from_secs(1)),
            None
        );
        // Unknown / missing.
        assert_eq!(
            take_token_at("00000000000000000000000000000000", "bad.example", now),
            None
        );
        assert_eq!(take_token_at("", "bad.example", now), None);
        // Using one token burns the other tokens of that host.
        let a = issue_token_at("two.example", "/", now).unwrap();
        let b = issue_token_at("two.example", "/", now).unwrap();
        assert!(take_token_at(&a, "two.example", now).is_some());
        assert_eq!(take_token_at(&b, "two.example", now), None);
        // Tokens are random.
        let x = issue_token_at("r.example", "/", now).unwrap();
        let y = issue_token_at("r.example", "/", now).unwrap();
        assert_ne!(x, y);
    }

    #[test]
    fn v150_close_tokens_are_separate() {
        let now = crate::dns::boot_now();
        let bypass = issue_token_at("close.example", "/p", now).unwrap();
        let close = issue_kind_at("close.example", "/p", now, true).unwrap();
        // A close token never allows the site, a bypass token never closes.
        assert_eq!(take_token_at(&close, "close.example", now), None);
        let close2 = issue_kind_at("close.example", "/p", now, true).unwrap();
        assert_eq!(take_kind_at(&bypass, "close.example", now, true), None);
        // Close: single use, host-bound, expiring, and it leaves the page's bypass token alone.
        let bypass2 = issue_token_at("close.example", "/p", now).unwrap();
        assert_eq!(take_kind_at(&close2, "other.example", now, true), None);
        let close3 = issue_kind_at("close.example", "/p", now, true).unwrap();
        assert_eq!(
            take_kind_at(&close3, "close.example", now, true).as_deref(),
            Some("/p")
        );
        assert_eq!(take_kind_at(&close3, "close.example", now, true), None);
        let close4 = issue_kind_at("close.example", "/p", now, true).unwrap();
        assert_eq!(
            take_kind_at(
                &close4,
                "close.example",
                now + TOKEN_TTL + Duration::from_secs(1),
                true
            ),
            None
        );
        assert_eq!(
            take_token_at(&bypass2, "close.example", now).as_deref(),
            Some("/p")
        );
    }

    #[test]
    fn temp_allow_expires() {
        let now = crate::dns::boot_now();
        allow_temporarily_at("temp.example", now, Duration::from_secs(3600));
        assert!(temp_allowed_at("temp.example", now));
        assert!(temp_allowed_at("www.temp.example", now));
        assert!(!temp_allowed_at("xtemp.example", now));
        assert!(!temp_allowed_at("example", now));
        assert!(!temp_allowed_at(
            "temp.example",
            now + Duration::from_secs(3601)
        ));
        assert!(temp_allowed("temp.example"));
        // Once every allow has run out, the check stops before the lock.
        let max = TEMP_MAX_UNTIL_MS.load(Ordering::Relaxed);
        assert!(max > temp_clock_ms(now + Duration::from_secs(3599)));
        assert!(temp_clock_ms(now + Duration::from_secs(1_000_000)) >= max);
    }

    #[test]
    fn speculative_loads_and_origin_authority() {
        assert!(is_speculative(Some("prefetch;prerender"), None));
        assert!(is_speculative(Some("prefetch"), None));
        assert!(is_speculative(None, Some("prefetch")));
        assert!(!is_speculative(None, None));
        assert!(!is_speculative(Some(""), Some("")));
        assert_eq!(
            origin_authority("https", "a.example", Some(443)),
            "a.example"
        );
        assert_eq!(
            origin_authority("https", "a.example", Some(8443)),
            "a.example:8443"
        );
        assert_eq!(origin_authority("http", "a.example", Some(80)), "a.example");
        assert_eq!(
            origin_authority("http", "a.example", Some(443)),
            "a.example:443"
        );
        assert_eq!(origin_authority("https", "a.example", None), "a.example");
        assert!(bypass_request_ok(
            "https",
            "a.example:8443",
            Some("https://a.example:8443"),
            Some("same-origin"),
            Some("application/x-www-form-urlencoded")
        ));
        assert!(!bypass_request_ok(
            "https",
            "a.example:8443",
            Some("https://a.example"),
            Some("same-origin"),
            Some("application/x-www-form-urlencoded")
        ));
    }

    #[test]
    fn token_flood_for_one_host_never_evicts_another_hosts_token() {
        let now = crate::dns::boot_now();
        let keep = issue_token_at("victim-cap.example", "/", now).unwrap();
        for _ in 0..(MAX_TOKENS_PER_HOST * 10) {
            issue_token_at("flood-cap.example", "/", now);
        }
        let flood = TOKENS
            .lock()
            .unwrap()
            .iter()
            .filter(|t| t.host == "flood-cap.example")
            .count();
        assert!(flood <= MAX_TOKENS_PER_HOST, "{}", flood);
        assert_eq!(
            take_token_at(&keep, "victim-cap.example", now).as_deref(),
            Some("/")
        );
    }

    #[test]
    fn document_detection() {
        assert!(is_document_request("GET", Some("document"), None));
        assert!(!is_document_request(
            "GET",
            Some("iframe"),
            Some("text/html")
        ));
        assert!(!is_document_request("GET", Some("image"), None));
        assert!(!is_document_request(
            "GET",
            Some("empty"),
            Some("text/html")
        ));
        assert!(!is_document_request("POST", Some("document"), None));
        assert!(is_document_request(
            "GET",
            None,
            Some("text/html,application/xhtml+xml")
        ));
        assert!(!is_document_request("GET", None, Some("*/*")));
        assert!(!is_document_request("GET", None, None));
    }

    #[test]
    fn bypass_origin_checks() {
        let form = Some("application/x-www-form-urlencoded");
        assert!(bypass_request_ok(
            "https",
            "bad.example",
            Some("https://bad.example"),
            Some("same-origin"),
            form
        ));
        assert!(bypass_request_ok(
            "https",
            "bad.example",
            Some("https://bad.example"),
            None,
            form
        ));
        assert!(bypass_request_ok(
            "https",
            "bad.example",
            None,
            Some("same-origin"),
            form
        ));
        assert!(!bypass_request_ok("https", "bad.example", None, None, form));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("https://evil.example"),
            None,
            form
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("null"),
            None,
            form
        ));
        // Real Chrome on a page with referrer policy no-referrer: `Origin: null` with
        // `Sec-Fetch-Site: same-origin` (captured from Chromium 131). Accepted only with that
        // header; a cross-site / same-site form with an opaque origin is refused.
        assert!(bypass_request_ok(
            "https",
            "bad.example",
            Some("null"),
            Some("same-origin"),
            form
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("null"),
            Some("cross-site"),
            form
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("null"),
            Some("same-site"),
            form
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("null"),
            Some("none"),
            form
        ));
        // Real Chrome on the fixed page (referrer policy same-origin).
        assert!(bypass_request_ok(
            "https",
            "bad.example",
            Some("https://bad.example"),
            Some("same-origin"),
            Some("application/x-www-form-urlencoded")
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("http://bad.example"),
            None,
            form
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("https://bad.example"),
            Some("cross-site"),
            form
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("https://bad.example"),
            Some("same-site"),
            form
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("https://bad.example"),
            None,
            Some("text/plain")
        ));
        assert!(!bypass_request_ok(
            "https",
            "bad.example",
            Some("https://bad.example"),
            None,
            None
        ));
    }

    #[test]
    fn bypass_body_parsing() {
        let tok = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            parse_bypass_body(format!("token={}&action=temp", tok).as_bytes()),
            Some((tok.to_string(), BypassAction::Temporary))
        );
        assert_eq!(
            parse_bypass_body(format!("action=perm&token={}", tok).as_bytes()),
            Some((tok.to_string(), BypassAction::AllowList))
        );
        assert_eq!(
            parse_bypass_body(format!("token={}&action=close", tok).as_bytes()),
            Some((tok.to_string(), BypassAction::CloseTab))
        );
        assert_eq!(parse_bypass_body(b"token=abc&action=temp"), None);
        assert_eq!(
            parse_bypass_body(format!("token={}&action=all", tok).as_bytes()),
            None
        );
        assert_eq!(parse_bypass_body(format!("token={}", tok).as_bytes()), None);
        assert_eq!(parse_bypass_body(&[b'a'; 2000]), None);
    }

    #[test]
    fn safe_redirect_paths() {
        assert_eq!(safe_path("/login?a=1"), "/login?a=1");
        assert_eq!(safe_path("//evil.example/"), "/");
        assert_eq!(safe_path("https://evil.example/"), "/");
        assert_eq!(safe_path("/a\r\nSet-Cookie: x"), "/");
        assert_eq!(safe_path("/\\evil"), "/");
        assert_eq!(safe_path(""), "/");
    }

    #[test]
    fn page_is_localised_escaped_and_has_no_external_loads() {
        assert_eq!(lang_code(pick_lang(Some("de-DE,de;q=0.9,en;q=0.8"))), "de");
        assert_eq!(lang_code(pick_lang(Some("zh-HK"))), "zh-TW");
        assert_eq!(lang_code(pick_lang(Some("zh-Hans-CN"))), "zh-CN");
        assert_eq!(lang_code(pick_lang(Some("pt-PT"))), "pt-BR");
        assert_eq!(lang_code(pick_lang(Some("in-ID"))), "id");
        assert_eq!(lang_code(pick_lang(Some("xx, ur;q=0.5"))), "ur");
        assert_eq!(lang_code(pick_lang(None)), "en");
        assert_eq!(LANGS.len(), 16);
        let p = render_page(
            pick_lang(Some("ur")),
            "bad.example<script>",
            Some("ab\"cd"),
            None,
            "N0NCE",
        );
        assert!(p.contains("dir=\"rtl\""));
        assert!(p.contains("bad.example&lt;script&gt;"));
        assert!(!p.contains("bad.example<script>"));
        assert!(p.contains("ab&quot;cd"));
        assert!(p.contains(BYPASS_PATH));
        assert!(
            !p.contains("http://") && !p.contains("https://"),
            "no external resources"
        );
        let no_btn = render_page(0, "bad.example", None, None, "N");
        assert!(!no_btn.contains(BYPASS_PATH));
        // Without a close token: no Close tab bar, Go back is the main button.
        assert!(!p.contains("iha-close") && !p.contains("class=\"bar\""));
        assert!(p.contains("class=\"pri\" id=\"iha-back\""));
        // With one: sticky bar with the close form, Go back becomes secondary.
        let c = render_page(0, "bad.example", Some("t1"), Some("c2"), "N");
        assert!(c.contains("<body class=\"has-bar\">"));
        assert!(c.contains("class=\"bar\""));
        assert!(c.contains("name=\"action\" value=\"close\""));
        assert!(c.contains("value=\"c2\""));
        assert!(c.contains(">Close tab</button>"));
        assert!(c.contains("class=\"sec\" id=\"iha-back\""));
        assert!(
            c.contains("viewport-fit=cover") && PAGE_CSS.contains("env(safe-area-inset-bottom)")
        );
        // Content starts at the top (not vertically centred).
        assert!(!PAGE_CSS.contains("align-items:center;justify-content:center;padding"));
        // Same-origin referrer policy, so the browser sends the real Origin on the form POST.
        assert!(p.contains("content=\"same-origin\"") && !p.contains("no-referrer"));
        for (code, _, s) in LANGS {
            for v in [
                s.title, s.lead, s.body, s.back, s.close, s.cont, s.hint, s.allow, s.expired,
            ] {
                assert!(!v.trim().is_empty(), "{} has an empty string", code);
            }
        }
        let r = String::from_utf8(html_response("200 OK", &p, "N0NCE")).unwrap();
        assert!(r.contains("frame-ancestors 'none'"));
        assert!(r.contains("Cache-Control: no-store"));
        assert!(r.contains("Referrer-Policy: same-origin"));
        // The bypass redirect chain may end on any web origin (see html_response).
        assert!(r.contains("form-action 'self' https: http:;"));
        assert!(!r.contains("form-action 'self';"));
        assert!(r.contains(&format!("Content-Length: {}", p.len())));
    }

    /// Writes the page in a few languages for screenshots:
    /// `IHA_PAGE_DUMP=/dir cargo test scam_page_dump -- --ignored`.
    #[test]
    #[ignore]
    fn scam_page_dump() {
        let Ok(dir) = std::env::var("IHA_PAGE_DUMP") else {
            return;
        };
        for code in ["en", "de", "ur"] {
            let lang = pick_lang(Some(code));
            let tok = "0123456789abcdef0123456789abcdef";
            let _ = std::fs::write(
                format!("{}/{}-close.html", dir, code),
                render_page(lang, "microsoft-winupdate.com", Some(tok), Some(tok), "N"),
            );
            let _ = std::fs::write(
                format!("{}/{}-noclose.html", dir, code),
                render_page(lang, "microsoft-winupdate.com", Some(tok), None, "N"),
            );
            let _ = std::fs::write(
                format!("{}/{}-expired.html", dir, code),
                render_expired(lang, "microsoft-winupdate.com", "N"),
            );
        }
    }

    #[test]
    fn sinkhole_address() {
        assert!(is_sinkhole("192.0.2.86".parse().unwrap()));
        assert!(is_sinkhole("::ffff:192.0.2.86".parse().unwrap()));
        assert!(!is_sinkhole("0.0.0.0".parse().unwrap()));
        assert!(!is_sinkhole("192.0.2.1".parse().unwrap()));
    }
}

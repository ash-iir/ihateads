//! Remote UserScripts: scripts that come from a trusted upstream `.user.js` URL
//! (for example AdGuard's official userscripts) instead of inline code.
//!
//! The daemon downloads each enabled remote script, parses its `==UserScript==`
//! metadata block, wraps it with a small Greasemonkey API shim plus a
//! `@match`/`@include`/`@exclude` URL guard, and caches the result on disk under
//! `<data_dir>/userscripts/<id>.js`. Pages load it from a same-origin virtual
//! path `<prefix><id>.js`, so large scripts are fetched once per site and cached by the
//! browser instead of being inlined into every HTML response. The prefix is random per
//! daemon start (`virtual_prefix`), so no fixed path reveals IHateAds to a site.

use crate::config::{SharedConfig, UserScript};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Path prefix the wrappers are written with (`wrap_script` output and the copies on disk).
/// Scripts and their endpoints are served under `virtual_prefix()` instead: a cached body
/// gets it when it is loaded into memory, the installer when it is injected.
pub const STORED_PREFIX: &str = "/__ihateads_us__/";

/// Same-origin path prefix served by the HTTPS filter for userscripts and their endpoints
/// (`kv`, `xhr`, `dl`, `err`, `inspect`, `install`). Random per daemon start, so a site
/// cannot detect IHateAds or probe for installed scripts by a well-known path.
pub fn virtual_prefix() -> &'static str {
    static P: OnceLock<String> = OnceLock::new();
    P.get_or_init(|| {
        use ring::rand::SecureRandom;
        const ABC: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
        let mut buf = [0u8; 16];
        if ring::rand::SystemRandom::new().fill(&mut buf).is_err() {
            // No system randomness: still unique per start, never the stored prefix.
            let t = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
                ^ ((std::process::id() as u128) << 64);
            for (i, b) in buf.iter_mut().enumerate() {
                *b = (t >> ((i % 16) * 8)) as u8 ^ (i as u8).wrapping_mul(97);
            }
        }
        let mut p = String::with_capacity(20);
        p.push_str("/_");
        for b in buf {
            p.push(ABC[(b & 31) as usize] as char);
        }
        p.push('/');
        p
    })
}

/// `target` is the userscript endpoint `name` (for example `kv`) under `virtual_prefix()`;
/// a query string is allowed when `query` is set.
pub fn is_endpoint(target: &str, name: &str, query: bool) -> bool {
    match target
        .strip_prefix(virtual_prefix())
        .and_then(|r| r.strip_prefix(name))
    {
        Some("") => true,
        Some(q) => query && q.starts_with('?'),
        None => false,
    }
}

/// A wrapped script as served: the stored prefix replaced by this start's prefix.
pub fn with_virtual_prefix(body: String) -> String {
    if body.contains(STORED_PREFIX) {
        body.replace(STORED_PREFIX, virtual_prefix())
    } else {
        body
    }
}

/// Request header carrying the per-page key of a script's privileged calls (values,
/// cross-origin requests, downloads). Lower case, as `ParsedHeaders::get` expects.
pub const KEY_HEADER: &str = "x-iha-us";
/// Stands in for the key in the cached wrapper; same length as a key (32 hex digits).
pub const KEY_PLACEHOLDER: &str = "@@IHATEADS-USERSCRIPT-PAGE-KEY@@";
/// A page key stays valid this long after it was issued or last used.
const KEY_TTL: std::time::Duration = std::time::Duration::from_secs(12 * 3600);
/// At most this many live page keys; the least recently used goes first.
const MAX_PAGE_KEYS: usize = 4096;
/// At most this many live keys per host, so one site cannot push out other sites' keys.
const MAX_PAGE_KEYS_PER_HOST: usize = 256;

struct PageKey {
    id: String,
    host: String,
    until: std::time::Instant,
}

fn page_keys() -> &'static std::sync::Mutex<HashMap<String, PageKey>> {
    static K: OnceLock<std::sync::Mutex<HashMap<String, PageKey>>> = OnceLock::new();
    K.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn random_key() -> Option<String> {
    use ring::rand::SecureRandom;
    let mut buf = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut buf).ok()?;
    Some(buf.iter().map(|b| format!("{:02x}", b)).collect())
}

/// Mints the key for one load of script `id` on `host`. Page code never sees it: it is
/// written into the script body the browser executes (served `no-store`) and kept in the
/// wrapper's closure.
pub fn issue_page_key(id: &str, host: &str) -> Option<String> {
    let key = random_key()?;
    let now = std::time::Instant::now();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let mut m = page_keys().lock().ok()?;
    let mut same_host = 0usize;
    let mut oldest_here: Option<(&String, std::time::Instant)> = None;
    for (k, v) in m.iter() {
        if v.host == host {
            same_host += 1;
            if oldest_here.is_none_or(|(_, t)| v.until < t) {
                oldest_here = Some((k, v.until));
            }
        }
    }
    if same_host >= MAX_PAGE_KEYS_PER_HOST {
        if let Some(k) = oldest_here.map(|(k, _)| k.clone()) {
            m.remove(&k);
        }
    }
    if m.len() >= MAX_PAGE_KEYS {
        m.retain(|_, k| k.until > now);
        if m.len() >= MAX_PAGE_KEYS {
            if let Some(oldest) = m
                .iter()
                .min_by_key(|(_, k)| k.until)
                .map(|(k, _)| k.clone())
            {
                m.remove(&oldest);
            }
        }
    }
    m.insert(
        key.clone(),
        PageKey {
            id: id.to_string(),
            host,
            until: now + KEY_TTL,
        },
    );
    Some(key)
}

/// True when `key` was issued for script `id` on `host` and has not expired (each use
/// extends it, so a long-lived page keeps working).
pub fn check_page_key(key: Option<&str>, id: &str, host: &str) -> bool {
    let Some(key) = key
        .map(str::trim)
        .filter(|k| k.len() == KEY_PLACEHOLDER.len())
    else {
        return false;
    };
    let now = std::time::Instant::now();
    let Ok(mut m) = page_keys().lock() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match m.get_mut(key) {
        Some(k) if k.until > now && k.id == id && k.host == host => {
            k.until = now + KEY_TTL;
            true
        }
        Some(k) if k.until <= now => {
            m.remove(key);
            false
        }
        _ => false,
    }
}

/// Splits a cached script body around its key placeholder, so the server can send
/// `head`, a fresh key, then `tail` without copying the script. `None` for a body wrapped
/// by an older build (no placeholder).
pub fn split_at_key(body: &str) -> Option<(&str, &str)> {
    let pos = body.find(KEY_PLACEHOLDER)?;
    Some((&body[..pos], &body[pos + KEY_PLACEHOLDER.len()..]))
}

/// Whether a request for a script body comes from the browser loading it as a script
/// (`Sec-Fetch-Dest: script`). Browsers that predate Fetch Metadata send no header. A page's
/// own `fetch()` says `empty` and gets the body without a key.
pub fn loads_as_script(sec_fetch_dest: Option<&str>) -> bool {
    sec_fetch_dest.is_none_or(|d| d.trim().eq_ignore_ascii_case("script"))
}

/// Hard cap on a downloaded script (AdGuard Extra is ~0.9 MB).
const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
/// At most this many `@require` / `@resource` entries per script.
const MAX_REQUIRES: usize = 16;
/// Cap on an `@updateURL` metadata file.
const MAX_META_BYTES: usize = 256 * 1024;
/// Cap on one `@resource` (text).
const MAX_RESOURCE_BYTES: usize = 1024 * 1024;

/// Libraries and resources a script declares, fetched with it.
#[derive(Debug, Default, Clone)]
pub struct Extras {
    pub requires: Vec<String>,
    pub resources: Vec<(String, String)>,
}

async fn fetch_extras(meta: &Meta) -> Result<Extras, String> {
    let mut ex = Extras::default();
    let mut total = 0usize;
    for u in &meta.requires {
        let u = u.trim();
        if !u.starts_with("https://") {
            return Err(format!("@require must be https: {}", u));
        }
        let code = crate::filter::fetch_url_limited(u, 5, MAX_SCRIPT_BYTES)
            .await
            .map_err(|e| format!("@require {}: {}", u, e))?;
        total += code.len();
        if total > MAX_SCRIPT_BYTES {
            return Err("@require libraries too large".into());
        }
        ex.requires.push(code);
    }
    for (name, u) in &meta.resources {
        let u = u.trim();
        if !u.starts_with("https://") {
            continue;
        }
        if let Ok(text) = crate::filter::fetch_url_limited(u, 5, MAX_RESOURCE_BYTES).await {
            total += text.len();
            if total > MAX_SCRIPT_BYTES {
                return Err("@resource data too large".into());
            }
            ex.resources.push((name.clone(), text));
        }
    }
    Ok(ex)
}

/// The `==UserScript==` block of a script, kept at the top of the wrapped file.
fn header_block(src: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in src.lines().take(400) {
        let t = line.trim();
        if t.starts_with("//") && t.contains("==UserScript==") {
            inside = true;
        }
        if inside {
            out.push_str(t);
            out.push('\n');
        }
        if t.starts_with("//") && t.contains("==/UserScript==") {
            break;
        }
    }
    if inside {
        out
    } else {
        String::new()
    }
}

#[derive(Debug, Clone)]
pub struct CachedScript {
    pub version: String,
    pub body: Arc<String>,
    /// Script declared `@run-at document-start` (should be injected right after `<head>`).
    pub run_at_start: bool,
    /// `@connect` hosts `GM_xmlhttpRequest` may reach (see `gm_xhr`).
    pub connects: Vec<String>,
    /// Wrapped by an older build: still served, but downloaded again at the next chance.
    pub stale: bool,
    /// The script's URL patterns, checked by the daemon before injecting it.
    pub rule: Arc<crate::us_match::UrlRule>,
    /// `@updateURL` / `@downloadURL` of the cached copy (https only, else empty).
    pub update_url: String,
    pub download_url: String,
    /// `@grant GM_download` / `GM.download`: may save files through the daemon.
    pub can_download: bool,
    /// The parsed header (shown in the WebUI).
    pub meta: Arc<Meta>,
}

/// Parsed headers of every cached remote script.
pub fn cached_metas() -> Vec<(String, Arc<Meta>)> {
    cache()
        .read()
        .map(|c| c.iter().map(|(k, v)| (k.clone(), v.meta.clone())).collect())
        .unwrap_or_default()
}

fn grants_download(meta: &Meta) -> bool {
    meta.grants
        .iter()
        .any(|g| g == "GM_download" || g == "GM.download")
}

/// The script may save files with `GM_download` (cached copy declares the grant).
pub fn cached_can_download(id: &str) -> bool {
    cache()
        .read()
        .ok()
        .and_then(|c| c.get(id).map(|s| s.can_download))
        .unwrap_or(false)
}

fn https_or_empty(u: &str) -> String {
    let u = u.trim();
    if u.starts_with("https://") && !u.contains(char::is_whitespace) {
        u.to_string()
    } else {
        String::new()
    }
}

/// Compare two `@version` strings the way script managers do: dot-separated parts,
/// numeric parts as numbers, other parts as text; missing parts count as 0.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let pa: Vec<&str> = a.trim().split(['.', '-', '+']).collect();
    let pb: Vec<&str> = b.trim().split(['.', '-', '+']).collect();
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or("0");
        let y = pb.get(i).copied().unwrap_or("0");
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(m), Ok(n)) => m.cmp(&n),
            _ => {
                // "2a" vs "2": compare the leading number, then the rest as text
                let lead = |s: &str| {
                    s.chars()
                        .take_while(|c| c.is_ascii_digit())
                        .collect::<String>()
                        .parse::<u64>()
                        .unwrap_or(0)
                };
                lead(x).cmp(&lead(y)).then_with(|| x.cmp(y))
            }
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    Ordering::Equal
}

fn cache() -> &'static RwLock<HashMap<String, CachedScript>> {
    static C: OnceLock<RwLock<HashMap<String, CachedScript>>> = OnceLock::new();
    C.get_or_init(|| RwLock::new(HashMap::new()))
}

fn cache_dir() -> PathBuf {
    crate::config::data_dir().join("userscripts")
}

/// Only simple ids are used as file names / URL segments.
pub fn safe_id(id: &str) -> Option<String> {
    let id = id.trim();
    if id.is_empty() || id.len() > 64 {
        return None;
    }
    if id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && !id.starts_with('.')
    {
        Some(id.to_string())
    } else {
        None
    }
}

pub fn is_remote(us: &UserScript) -> bool {
    !us.source_url.trim().is_empty()
}

/// Returns the cached version for a remote script, if it has been downloaded.
pub fn cached_version(id: &str) -> Option<String> {
    cache().read().ok()?.get(id).map(|c| c.version.clone())
}

pub fn cached_body(id: &str) -> Option<Arc<String>> {
    cache().read().ok()?.get(id).map(|c| c.body.clone())
}

/// True when the cached remote script declared `@run-at document-start`, so the HTML
/// injector should place its `<script src>` right after `<head>`, before page scripts
/// (review filter #13; the injection itself lives in `https.rs`).
#[allow(dead_code)]
pub fn cached_connects(id: &str) -> Option<Vec<String>> {
    cache()
        .read()
        .ok()
        .and_then(|c| c.get(id).map(|s| s.connects.clone()))
}

/// Put a wrapped script into the cache (tests only).
#[cfg(test)]
pub fn insert_cached_for_test(id: &str, src: &str) {
    let meta = parse_meta(src);
    let body = wrap_script(id, src, &meta);
    if let Ok(mut c) = cache().write() {
        c.insert(
            id.to_string(),
            CachedScript {
                version: if meta.version.is_empty() {
                    "1".into()
                } else {
                    meta.version.clone()
                },
                body: Arc::new(with_virtual_prefix(body)),
                run_at_start: meta.run_at == "document-start",
                connects: meta.connects.clone(),
                stale: false,
                rule: Arc::new(crate::us_match::UrlRule::from_meta(&meta)),
                update_url: https_or_empty(&meta.update_url),
                download_url: https_or_empty(&meta.download_url),
                can_download: grants_download(&meta),
                meta: Arc::new(meta.clone()),
            },
        );
    }
}

/// URL patterns of a cached remote script (None = not downloaded yet).
pub fn cached_rule(id: &str) -> Option<Arc<crate::us_match::UrlRule>> {
    cache()
        .read()
        .ok()
        .and_then(|c| c.get(id).map(|s| s.rule.clone()))
}

pub fn cached_run_at_start(id: &str) -> bool {
    cache()
        .read()
        .ok()
        .and_then(|c| c.get(id).map(|s| s.run_at_start))
        .unwrap_or(false)
}

/// Load every cached remote script from disk (called once at startup).
/// Bumped whenever `wrap_script` output changes, so browsers fetch the new copy.
pub const WRAP_REV: &str = "w13";

fn wrap_marker() -> String {
    format!("({})", WRAP_REV)
}

const OLD_MKRE: &str = "try{r.push(new RegExp(a[i]))}catch(e){}";
const NEW_MKRE: &str = "try{r.push(new RegExp(a[i],'i'))}catch(e){}";

/// Bring a cached script wrapped by an older build up to the current wrapper.
fn upgrade_wrapper(body: String) -> String {
    let head_end = body
        .char_indices()
        .nth(4096)
        .map(|(i, _)| i)
        .unwrap_or(body.len());
    match body[..head_end].find(OLD_MKRE) {
        Some(pos) => {
            let mut out = String::with_capacity(body.len() + 4);
            out.push_str(&body[..pos]);
            out.push_str(NEW_MKRE);
            out.push_str(&body[pos + OLD_MKRE.len()..]);
            out
        }
        None => body,
    }
}

pub fn load_from_disk(scripts: &[UserScript]) {
    let dir = cache_dir();
    let mut map = HashMap::new();
    for us in scripts.iter().filter(|u| is_remote(u)) {
        let Some(id) = safe_id(&us.id) else { continue };
        if let Ok(body) = std::fs::read_to_string(dir.join(format!("{}.js", id))) {
            // Copies wrapped by an older build match @match / @include case-sensitively.
            let body = upgrade_wrapper(body);
            let version = if us.version.is_empty() {
                "0".to_string()
            } else {
                us.version.clone()
            };
            let meta = parse_meta(&body);
            let run_at_start = meta.run_at == "document-start";
            let stale = !body.lines().next().unwrap_or("").contains(&wrap_marker());
            map.insert(
                id,
                CachedScript {
                    version,
                    body: Arc::new(with_virtual_prefix(body)),
                    run_at_start,
                    rule: Arc::new(crate::us_match::UrlRule::from_meta(&meta)),
                    update_url: https_or_empty(&meta.update_url),
                    download_url: https_or_empty(&meta.download_url),
                    can_download: grants_download(&meta),
                    meta: Arc::new(meta.clone()),
                    connects: meta.connects,
                    stale,
                },
            );
        }
    }
    if let Ok(mut c) = cache().write() {
        *c = map;
    }
}

/// Ids of files in `dir` (`<id>.js`, `<id>.values.json`) whose script is no longer in `keep`;
/// those files are deleted.
fn prune_dir(dir: &std::path::Path, keep: &std::collections::HashSet<String>) -> Vec<String> {
    let mut gone = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return gone;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let id = name
            .strip_suffix(".values.json")
            .or_else(|| name.strip_suffix(".js"));
        let Some(id) = id else { continue };
        if safe_id(id).as_deref() != Some(id) || keep.contains(id) {
            continue;
        }
        if std::fs::remove_file(e.path()).is_ok() && !gone.iter().any(|g| g == id) {
            gone.push(id.to_string());
        }
    }
    gone
}

/// Deletes the cached copy, saved values and error log of scripts that were removed.
pub fn prune_removed(scripts: &[UserScript]) {
    let keep: std::collections::HashSet<String> =
        scripts.iter().filter_map(|u| safe_id(&u.id)).collect();
    for id in prune_dir(&cache_dir(), &keep) {
        crate::gm_values::remove(&id);
        crate::us_errors::clear(Some(&id));
        if let Ok(mut c) = cache().write() {
            c.remove(&id);
        }
    }
}

/// True when an enabled remote script has no cached copy yet.
pub fn any_missing(scripts: &[UserScript]) -> bool {
    scripts
        .iter()
        .filter(|u| u.enabled && is_remote(u))
        .any(|u| {
            cache()
                .read()
                .ok()
                .map(|c| c.get(&u.id).map(|s| s.stale).unwrap_or(true))
                .unwrap_or(true)
        })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub name: String,
    pub version: String,
    /// `@match` patterns (Chrome match-pattern semantics).
    pub matches: Vec<String>,
    /// `@include` globs (Greasemonkey: `*` matches anything).
    pub includes: Vec<String>,
    /// `@exclude-match` patterns (match-pattern semantics).
    pub exclude_matches: Vec<String>,
    /// `@exclude` globs.
    pub excludes: Vec<String>,
    pub grants: Vec<String>,
    /// `@run-at` value (`document-start`, `document-end`, `document-idle`).
    pub run_at: String,
    /// `@connect` hosts.
    pub connects: Vec<String>,
    /// `@require` URLs (libraries run before the script).
    pub requires: Vec<String>,
    /// `@resource name url`.
    pub resources: Vec<(String, String)>,
    pub namespace: String,
    pub description: String,
    pub author: String,
    /// `@noframes`: top-level documents only.
    pub noframes: bool,
    /// `@updateURL`: small file (usually `.meta.js`) whose `@version` says if an update exists.
    pub update_url: String,
    /// `@downloadURL`: where the full script is downloaded from on update.
    pub download_url: String,
}

/// Parse the `// ==UserScript== ... // ==/UserScript==` header.
pub fn parse_meta(src: &str) -> Meta {
    let mut m = Meta::default();
    let mut inside = false;
    for line in src.lines().take(400) {
        let t = line.trim();
        if t.starts_with("//") && t.contains("==UserScript==") {
            inside = true;
            continue;
        }
        if t.starts_with("//") && t.contains("==/UserScript==") {
            break;
        }
        if !inside {
            continue;
        }
        let Some(rest) = t.strip_prefix("//") else {
            continue;
        };
        let rest = rest.trim();
        let Some(rest) = rest.strip_prefix('@') else {
            continue;
        };
        let mut parts = rest.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("");
        let val = parts.next().unwrap_or("").trim().to_string();
        match key {
            "name" if m.name.is_empty() => m.name = val,
            "namespace" if m.namespace.is_empty() => m.namespace = val,
            "description" if m.description.is_empty() => m.description = val,
            "author" if m.author.is_empty() => m.author = val,
            "noframes" => m.noframes = true,
            "updateURL" if m.update_url.is_empty() => m.update_url = val,
            "downloadURL" if m.download_url.is_empty() => m.download_url = val,
            "version" => m.version = val,
            "match" if !val.is_empty() => m.matches.push(val),
            "include" if !val.is_empty() => m.includes.push(val),
            "exclude-match" if !val.is_empty() => m.exclude_matches.push(val),
            "exclude" if !val.is_empty() => m.excludes.push(val),
            "run-at" if !val.is_empty() => m.run_at = val.to_ascii_lowercase(),
            "grant" if !val.is_empty() => m.grants.push(val),
            "connect" if !val.is_empty() && m.connects.len() < 256 => m.connects.push(val),
            "require" if !val.is_empty() && m.requires.len() < MAX_REQUIRES => m.requires.push(val),
            "resource" if !val.is_empty() && m.resources.len() < MAX_REQUIRES => {
                let mut it = val.splitn(2, char::is_whitespace);
                let name = it.next().unwrap_or("").trim().to_string();
                let url = it.next().unwrap_or("").trim().to_string();
                if !name.is_empty() && !url.is_empty() {
                    m.resources.push((name, url));
                }
            }
            _ => {}
        }
    }
    m
}

/// Convert a userscript glob (`*://*.example.com/*`) into a JS regex source.
pub(crate) fn glob_to_regex(glob: &str) -> String {
    let g = glob.trim();
    // `/regex/` style @include
    if g.len() > 2 && g.starts_with('/') && g.ends_with('/') {
        return g[1..g.len() - 1].to_string();
    }
    let mut out = String::from("^");
    for ch in g.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '.' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\' | '/' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out.push('$');
    out
}

/// Convert a Chrome/Tampermonkey `@match` pattern into a JS regex source.
/// `*://*.example.com/*` matches `example.com` and its subdomains on http(s) only, and the
/// host wildcard never spills into the path or query (review filter #13).
pub(crate) fn match_pattern_to_regex(pat: &str) -> String {
    let p = pat.trim();
    let Some((scheme, rest)) = p.split_once("://") else {
        return glob_to_regex(p);
    };
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/*"),
    };
    let esc = |t: &str| -> String {
        let mut o = String::new();
        for ch in t.chars() {
            match ch {
                '.' | '+' | '?' | '^' | '$' | '{' | '}' | '(' | ')' | '|' | '[' | ']' | '\\'
                | '/' => {
                    o.push('\\');
                    o.push(ch);
                }
                '*' => o.push_str(".*"),
                c => o.push(c),
            }
        }
        o
    };
    let scheme_re = match scheme {
        "*" => "https?".to_string(),
        s => esc(s),
    };
    let host_re = if host == "*" {
        "[^/?#]+".to_string()
    } else if let Some(base) = host.strip_prefix("*.") {
        format!("(?:[^/?#.]+\\.)*{}(?::\\d+)?", esc(base))
    } else {
        format!("{}(?::\\d+)?", esc(host))
    };
    format!("^{}:\\/\\/{}{}$", scheme_re, host_re, esc(path))
}

fn js_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn is_all_urls(g: &str) -> bool {
    let t = g.trim();
    t == "*" || t == "*://*/*" || t == "http://*/*" || t == "https://*/*" || t == "<all_urls>"
}

fn regex_source_array(globs: &[String], match_patterns: &[String]) -> String {
    let parts: Vec<String> = globs
        .iter()
        .filter(|g| !is_all_urls(g))
        .map(|g| js_string(&glob_to_regex(g)))
        .chain(
            match_patterns
                .iter()
                .filter(|g| !is_all_urls(g))
                .map(|g| js_string(&match_pattern_to_regex(g))),
        )
        .collect();
    format!("[{}]", parts.join(","))
}

/// Build the file served to pages: GM shim + URL guard + original script.
#[cfg(test)]
pub fn wrap_script(id: &str, src: &str, meta: &Meta) -> String {
    wrap_script_with(id, src, meta, &Extras::default())
}

/// `wrap_script` with the script's `@require` libraries and `@resource` texts.
pub fn wrap_script_with(id: &str, src: &str, meta: &Meta, extras: &Extras) -> String {
    let all_sites = (meta.matches.is_empty() && meta.includes.is_empty())
        || meta.matches.iter().chain(meta.includes.iter()).any(|g| {
            let t = g.trim();
            t == "*" || t == "*://*/*" || t == "<all_urls>"
        });
    let inc = if all_sites {
        "[]".to_string()
    } else {
        regex_source_array(&meta.includes, &meta.matches)
    };
    let exc = regex_source_array(&meta.excludes, &meta.exclude_matches);
    let prefix = format!("iha_gm_{}_", id);
    let mut out = String::with_capacity(src.len() + 2048);
    out.push_str("/* IHateAds remote UserScript: ");
    out.push_str(&id.replace("*/", ""));
    out.push(' ');
    out.push_str(&wrap_marker());
    out.push_str(" */\n");
    if !extras.requires.is_empty() || !extras.resources.is_empty() {
        out.push_str(&header_block(src));
    }
    out.push_str("(function(){\n");
    out.push_str("if(window.__ihateadsUS&&window.__ihateadsUS[");
    out.push_str(&js_string(id));
    out.push_str("])return;(window.__ihateadsUS=window.__ihateadsUS||{})[");
    out.push_str(&js_string(id));
    out.push_str("]=1;\n");
    out.push_str("function __mkRe(a){var r=[];for(var i=0;i<a.length;i++){");
    out.push_str(NEW_MKRE);
    out.push_str("}return r}\n");
    out.push_str("var __u=location.href,__inc=__mkRe(");
    out.push_str(&inc);
    out.push_str("),__exc=__mkRe(");
    out.push_str(&exc);
    out.push_str(");\n");
    // With the "mobile sites" option the tag carries `m=1`: `m.` / `mobile.` hosts are also
    // tested as `www.` and the bare domain (same rule as the daemon's `us_match`).
    out.push_str("var __cs=document.currentScript,__us=[__u];try{if(__cs&&/[?&]m=1(?:&|$)/.test(__cs.src||'')){var __h=location.hostname.toLowerCase(),__b=__h.indexOf('m.')===0?__h.slice(2):(__h.indexOf('mobile.')===0?__h.slice(7):'');if(__b.indexOf('.')>0){['www.'+__b,__b].forEach(function(h){var x=new URL(__u);x.hostname=h;__us.push(x.href)})}}}catch(e){}\n");
    out.push_str("if(__inc.length&&!__us.some(function(u){return __inc.some(function(r){return r.test(u)})}))return;if(__us.some(function(u){return __exc.some(function(r){return r.test(u)})}))return;\n");
    if meta.noframes {
        out.push_str("try{if(window.top!==window.self)return}catch(e){return}\n");
    }
    out.push_str("var __P=");
    out.push_str(&js_string(&prefix));
    out.push_str(",__ID=");
    out.push_str(&js_string(id));
    // Replaced by a fresh per-page key each time the browser loads the script (see
    // `page_key_body`); only this closure ever sees it.
    out.push_str(",__K=\"");
    out.push_str(KEY_PLACEHOLDER);
    out.push('"');
    out.push_str(",__RES={");
    for (i, (name, text)) in extras.resources.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&js_string(name));
        out.push(':');
        out.push_str(&js_string(text));
    }
    out.push_str("};\n");
    out.push_str(GM_SHIM);
    out.push_str(&gm_info_js(id, src, meta));
    if meta.run_at.trim().eq_ignore_ascii_case("document-start") {
        // A document-start script that fails only because the page has no <body> yet is run
        // once more when the document is ready, like script managers that inject a little later.
        let safe = id.replace(['\'', '\\'], "");
        out.push_str("function __ihaMain(){\n");
        push_requires(&mut out, extras);
        out.push_str(src);
        out.push_str("\n}\nfunction __ihaWarn(e){try{console.warn('[IHateAds] userscript ");
        out.push_str(&safe);
        out.push_str(" failed',e)}catch(_){}__ihaReport(e)}\ntry{__ihaMain()}catch(e){if(!document.body&&document.readyState==='loading'&&e instanceof TypeError){document.addEventListener('DOMContentLoaded',function(){try{__ihaMain()}catch(e2){__ihaWarn(e2)}},{once:true})}else{__ihaWarn(e)}}\n})();\n");
    } else {
        // "Allow HTML on strict sites" (tag carries `h=1`): a pass-through default Trusted Types
        // policy, created right before the script runs and only when the site has none. Never for
        // document-start scripts, which would run before the site creates its own.
        out.push_str("function __ihaTT(){try{if(__cs&&/[?&]h=1(?:&|$)/.test(__cs.src||'')&&window.trustedTypes&&trustedTypes.createPolicy&&!trustedTypes.defaultPolicy){var f=function(x){return x};trustedTypes.createPolicy('default',{createHTML:f,createScript:f,createScriptURL:f})}}catch(e){}}\n");
        out.push_str("function __ihaRun(){__ihaTT();try{\n");
        push_requires(&mut out, extras);
        out.push_str(src);
        out.push_str("\n}catch(e){try{console.warn('[IHateAds] userscript ");
        out.push_str(&id.replace(['\'', '\\'], ""));
        let run_at = meta.run_at.trim().to_ascii_lowercase();
        if run_at == "document-body" {
            out.push_str(" failed',e)}catch(_){}__ihaReport(e)}}if(document.body){__ihaRun()}else{var __ob=new MutationObserver(function(){if(document.body){__ob.disconnect();__ihaRun()}});__ob.observe(document.documentElement,{childList:true})}\n})();\n");
        } else if run_at == "document-idle" {
            out.push_str(" failed',e)}catch(_){}__ihaReport(e)}}function __ihaIdle(){setTimeout(__ihaRun,0)}if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',__ihaIdle,{once:true});}else{__ihaIdle();}\n})();\n");
        } else {
            out.push_str(" failed',e)}catch(_){}__ihaReport(e)}}if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',__ihaRun,{once:true});}else{__ihaRun();}\n})();\n");
        }
    }
    out
}

fn js_str_array(v: &[String]) -> String {
    format!(
        "[{}]",
        v.iter().map(|s| js_string(s)).collect::<Vec<_>>().join(",")
    )
}

/// `GM_info` as script managers fill it (the fields scripts read).
fn gm_info_js(id: &str, src: &str, meta: &Meta) -> String {
    let run_at = if meta.run_at.is_empty() {
        "document-end"
    } else {
        meta.run_at.as_str()
    };
    let resources = format!(
        "[{}]",
        meta.resources
            .iter()
            .map(|(n, u)| format!("{{name:{},url:{}}}", js_string(n), js_string(u)))
            .collect::<Vec<_>>()
            .join(",")
    );
    format!(
        "var GM_info={{script:{{name:{name},namespace:{ns},description:{desc},author:{author},version:{ver},matches:{matches},includes:{includes},excludes:{excludes},grant:{grant},connects:{connects},requires:{requires},resources:{resources},'run-at':{run_at},runAt:{run_at},noframes:{noframes},uuid:{uuid}}},scriptMetaStr:{meta_str},scriptHandler:'IHateAds',version:{hv},injectInto:'page',isIncognito:false}};GM.info=GM_info;\n",
        name = js_string(&meta.name),
        ns = js_string(&meta.namespace),
        desc = js_string(&meta.description),
        author = js_string(&meta.author),
        ver = js_string(&meta.version),
        matches = js_str_array(&meta.matches),
        includes = js_str_array(&meta.includes),
        excludes = js_str_array(&meta.excludes),
        grant = js_str_array(&meta.grants),
        connects = js_str_array(&meta.connects),
        requires = js_str_array(&meta.requires),
        resources = resources,
        run_at = js_string(run_at),
        noframes = meta.noframes,
        uuid = js_string(id),
        meta_str = js_string(&header_block(src)),
        hv = js_string(env!("CARGO_PKG_VERSION")),
    )
}

fn push_requires(out: &mut String, extras: &Extras) {
    for code in &extras.requires {
        out.push_str(code);
        out.push_str("\n;\n");
    }
}

const GM_SHIM: &str = r#"var unsafeWindow=window;
var __KH=(typeof __K==='string')?__K:'';function __kh(h){if(__KH)h['X-Iha-Us']=__KH;return h}
var __ERRN=0;function __ihaReport(e){try{if(++__ERRN>10)return;var m=String((e&&(e.stack||e.message))||e).split('\n').slice(0,4).join(' | ').replace(/\?[^\s)|]*/g,'');fetch('/__ihateads_us__/err',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'omit',cache:'no-store',keepalive:true,body:JSON.stringify({id:__ID,message:m})}).catch(function(){})}catch(_){}}
try{window.addEventListener('error',function(ev){try{if(ev&&ev.filename&&ev.filename.indexOf('/__ihateads_us__/'+__ID+'.js')!==-1)__ihaReport(ev.error||ev.message)}catch(_){}})}catch(_){}
var __TT=(function(){try{var u=window.__ihateadsUS;if(u&&u.__tt!==undefined)return u.__tt;var p=null;if(window.trustedTypes&&trustedTypes.createPolicy){var f=function(x){return x};p=trustedTypes.createPolicy('ihateads-us',{createHTML:f,createScript:f,createScriptURL:f})}if(u)Object.defineProperty(u,'__tt',{value:p});return p}catch(e){return null}})();
var __V=null,__VLS=false,__VQ=null,__VL={},__VLn=0;
function __vclone(v){if(v===undefined)return undefined;try{return JSON.parse(JSON.stringify(v))}catch(e){return v}}
function __vload(){if(__V)return __V;__V={};var ok=false;try{var x=new XMLHttpRequest();x.open('GET','/__ihateads_us__/kv?id='+encodeURIComponent(__ID),false);if(__KH&&x.setRequestHeader)x.setRequestHeader('X-Iha-Us',__KH);x.send(null);if(x.status===200){var o=JSON.parse(x.responseText);if(o&&typeof o==='object'&&!Array.isArray(o)){__V=o;ok=true}}}catch(e){}
var mig={},n=0;try{for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);if(k&&k.indexOf(__P)===0){var nm=k.slice(__P.length);if(!Object.prototype.hasOwnProperty.call(__V,nm)){try{__V[nm]=JSON.parse(localStorage.getItem(k));mig[nm]=__V[nm];n++}catch(e){}}}}}catch(e){}
if(!ok){__VLS=true}else if(n){__vpush(mig,[])}return __V}
function __vpush(set,del){if(__VLS){try{for(var k in set)localStorage.setItem(__P+k,JSON.stringify(set[k]));del.forEach(function(k){localStorage.removeItem(__P+k)})}catch(e){}return}
if(!__VQ){__VQ={set:{},del:{}};setTimeout(function(){var q=__VQ;__VQ=null;var d=Object.keys(q.del);try{fetch('/__ihateads_us__/kv',{method:'POST',headers:__kh({'Content-Type':'application/json'}),credentials:'omit',cache:'no-store',keepalive:true,body:JSON.stringify({id:__ID,set:q.set,del:d})}).catch(function(){})}catch(e){}},0)}
for(var k in set){__VQ.set[k]=set[k];delete __VQ.del[k]}del.forEach(function(k){delete __VQ.set[k];__VQ.del[k]=1})}
function __vfire(k,o,n){for(var id in __VL){var l=__VL[id];if(l.k===k){try{l.cb(k,o,n,false)}catch(e){}}}}
function GM_getValue(k,d){var v=__vload();return Object.prototype.hasOwnProperty.call(v,k)?__vclone(v[k]):d}
function GM_setValue(k,val){var v=__vload();var o=v[k];v[k]=__vclone(val);var s={};s[k]=v[k];__vpush(s,[]);__vfire(k,o,v[k])}
function GM_deleteValue(k){var v=__vload();if(!Object.prototype.hasOwnProperty.call(v,k))return;var o=v[k];delete v[k];__vpush({},[k]);__vfire(k,o,undefined)}
function GM_listValues(){return Object.keys(__vload())}
function GM_getValues(ks){var v=__vload(),r={};if(Array.isArray(ks)){ks.forEach(function(k){if(Object.prototype.hasOwnProperty.call(v,k))r[k]=__vclone(v[k])})}else if(ks&&typeof ks==='object'){for(var k in ks)r[k]=Object.prototype.hasOwnProperty.call(v,k)?__vclone(v[k]):ks[k]}else{for(var k2 in v)r[k2]=__vclone(v[k2])}return r}
function GM_setValues(o){for(var k in o)GM_setValue(k,o[k])}
function GM_deleteValues(ks){(ks||[]).forEach(GM_deleteValue)}
function GM_addValueChangeListener(k,cb){var id=++__VLn;__VL[id]={k:k,cb:cb};return id}
function GM_removeValueChangeListener(id){delete __VL[id]}
function GM_log(){try{console.log.apply(console,['[IHateAds]'].concat([].slice.call(arguments)))}catch(e){}}
function GM_addElement(p,t,a){if(typeof p==='string'){a=t;t=p;p=null}var e=document.createElement(t),sc=/^script$/i.test(t);a=a||{};for(var k in a){var v=a[k];if(k==='textContent'){e.textContent=(sc&&__TT)?__TT.createScript(String(v)):v}else if(k==='innerHTML'){e.innerHTML=__TT?__TT.createHTML(String(v)):v}else{try{if(sc&&k==='src'&&__TT){e.src=__TT.createScriptURL(String(v))}else{e.setAttribute(k,v)}}catch(_){}}}(p||(/^(script|style|link|meta)$/i.test(t)?(document.head||document.documentElement):(document.body||document.documentElement))).appendChild(e);return e}
function GM_getTab(cb){var t={};try{t=JSON.parse(sessionStorage.getItem(__P+'__tab')||'{}')}catch(e){}if(typeof cb==='function')cb(t);return t}
function GM_saveTab(t){try{sessionStorage.setItem(__P+'__tab',JSON.stringify(t||{}))}catch(e){}}
function GM_getTabs(cb){var r={0:GM_getTab()};if(typeof cb==='function')cb(r);return r}
var GM_cookie={list:function(d,cb){if(cb)cb(undefined,new Error('not supported'))},set:function(d,cb){if(cb)cb(new Error('not supported'))},delete:function(d,cb){if(cb)cb(new Error('not supported'))}};
function GM_getResourceText(n){return Object.prototype.hasOwnProperty.call(__RES,n)?__RES[n]:null}
function GM_getResourceURL(n){var t=GM_getResourceText(n);if(t===null)return null;try{return URL.createObjectURL(new Blob([t]))}catch(e){return 'data:text/plain;charset=utf-8,'+encodeURIComponent(t)}}
function GM_setClipboard(d){try{if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(String(d)).catch(function(){});return}}catch(e){}try{var t=document.createElement('textarea');t.value=String(d);t.style.position='fixed';t.style.opacity='0';(document.body||document.documentElement).appendChild(t);t.select();document.execCommand('copy');t.remove()}catch(e){}}
function GM_notification(d,t){try{var o=typeof d==='object'&&d?d:{text:d,title:t};console.info('[IHateAds] '+(o.title?o.title+': ':'')+(o.text||''))}catch(e){}}
(function(){try{if(window.__ihaUrlChange)return;window.__ihaUrlChange=1;var last=location.href;function chk(){if(location.href!==last){var u=location.href;last=u;try{var ev=new Event('urlchange');ev.url=u;window.dispatchEvent(ev);if(typeof window.onurlchange==='function')window.onurlchange({url:u})}catch(e){}}}['pushState','replaceState'].forEach(function(m){var f=history[m];if(typeof f==='function')history[m]=function(){var r=f.apply(this,arguments);setTimeout(chk,0);return r}});window.addEventListener('popstate',chk);window.addEventListener('hashchange',chk)}catch(e){}})();
if(window.onurlchange===undefined)window.onurlchange=null;
function GM_addStyle(c){var s=document.createElement('style');s.textContent=c;(document.head||document.documentElement).appendChild(s);return s}
var __MN=0;function __ihaMenu(){var u=window.__ihateadsUS;if(!u)return null;if(!u.__menu)Object.defineProperty(u,'__menu',{value:{items:[],host:null,box:null,btn:null}});return u.__menu}
function __ihaEl(t,css,txt){var e=document.createElement(t);for(var k in css)e.style[k]=css[k];if(txt!=null)e.textContent=txt;return e}
var __MCSS={display:'block',textAlign:'left',width:'100%',border:'none',background:'transparent',color:'#f4f4f5',fontSize:'14px',padding:'10px 12px',borderRadius:'8px',cursor:'pointer'};
function __ihaMenuDraw(){var m=__ihaMenu();if(!m)return;try{if(!m.items.length){if(m.host){m.host.remove();m.host=null}return}
if(!document.body){if(!m.wait){m.wait=1;document.addEventListener('DOMContentLoaded',function(){m.wait=0;__ihaMenuDraw()},{once:true})}return}
if(!m.host||!m.host.isConnected){var h=__ihaEl('div',{position:'fixed',right:'12px',bottom:'88px',zIndex:'2147483647',display:'flex',flexDirection:'column',alignItems:'flex-end',gap:'8px',fontFamily:'system-ui,sans-serif'});h.setAttribute('data-ihateads','menu');var r=h.attachShadow?h.attachShadow({mode:'closed'}):h;
var box=__ihaEl('div',{display:'none',flexDirection:'column',minWidth:'180px',maxWidth:'70vw',maxHeight:'60vh',overflowY:'auto',background:'rgba(24,24,27,.96)',borderRadius:'12px',padding:'6px',boxShadow:'0 6px 24px rgba(0,0,0,.35)'});
var btn=__ihaEl('button',{width:'40px',height:'40px',borderRadius:'20px',border:'none',background:'rgba(24,24,27,.85)',color:'#fff',fontSize:'20px',lineHeight:'40px',padding:'0',boxShadow:'0 2px 10px rgba(0,0,0,.3)',cursor:'pointer'},'\u22EE');btn.setAttribute('aria-label','Script commands');btn.addEventListener('click',function(ev){ev.stopPropagation();box.style.display=box.style.display==='none'?'flex':'none'});
r.appendChild(box);r.appendChild(btn);document.documentElement.addEventListener('click',function(){box.style.display='none'},true);(document.body||document.documentElement).appendChild(h);m.host=h;m.box=box;m.btn=btn}
var b=m.box;while(b.firstChild)b.removeChild(b.firstChild);m.items.forEach(function(it){var x=typeof it.make==='function'?it.make(b):null;if(!x&&typeof it.cb==='function'){x=__ihaEl('button',__MCSS,it.name);if(it.title)x.title=it.title;x.addEventListener('click',function(ev){ev.stopPropagation();b.style.display='none';try{it.cb(ev)}catch(e){__ihaReport(e)}})}if(x)b.appendChild(x)})}catch(e){}}
function GM_registerMenuCommand(name,cb,o){var m=__ihaMenu();if(!m||typeof cb!=='function')return 0;var opt=(o&&typeof o==='object')?o:{};var id=opt.id!=null?opt.id:++__MN;var key=__ID+'\u0000'+id;var nm=String(name),tt=String(opt.title||'');var it=Object.freeze({key:key,name:nm,title:tt,make:function(b){var x=__ihaEl('button',__MCSS,nm);if(tt)x.title=tt;x.addEventListener('click',function(ev){ev.stopPropagation();if(!ev.isTrusted)return;if(b)b.style.display='none';try{cb(ev)}catch(e){__ihaReport(e)}});return x}});var i=-1;m.items.forEach(function(x,j){if(x.key===key)i=j});if(i>=0)m.items[i]=it;else m.items.push(it);__ihaMenuDraw();return id}
function GM_unregisterMenuCommand(id){var m=__ihaMenu();if(!m)return;var key=__ID+'\u0000'+id;m.items=m.items.filter(function(x){return x.key!==key});__ihaMenuDraw()}
function GM_openInTab(u,opt){var w=null;try{w=window.open(u,'_blank')}catch(e){}var t={closed:!w,onclose:null,close:function(){try{w&&w.close()}catch(e){}t.closed=true;if(typeof t.onclose==='function')try{t.onclose()}catch(e){}}};return t}
function GM_xmlhttpRequest(o){o=o||{};var ctl=null,done=false,tm=null,rt=String(o.responseType||'').toLowerCase();
function fire(n,x){try{if(typeof o[n]==='function')o[n](x)}catch(e){try{console.warn('[IHateAds] GM_xmlhttpRequest '+n,e)}catch(_){}}}
function fail(n,e){if(done)return;done=true;if(tm)clearTimeout(tm);var x={status:0,statusText:'',readyState:4,finalUrl:'',responseHeaders:'',responseText:'',response:null,context:o.context,error:String((e&&e.message)||e||'')};fire(n,x);fire('onloadend',x)}
var url;try{url=new URL(o.url,location.href)}catch(e){setTimeout(function(){fail('onerror',e)},0);return {abort:function(){}}}
var hdrs=[];if(o.headers&&typeof o.headers==='object'){for(var k in o.headers){if(Object.prototype.hasOwnProperty.call(o.headers,k))hdrs.push([String(k),String(o.headers[k])])}}
if(o.user&&!hdrs.some(function(a){return a[0].toLowerCase()==='authorization'})){try{hdrs.push(['Authorization','Basic '+btoa(unescape(encodeURIComponent(o.user+':'+(o.password||''))))])}catch(e){}}
try{ctl=new AbortController()}catch(e){}
setTimeout(function(){if(!done)fire('onloadstart',{readyState:1,status:0,context:o.context})},0);
var sig=ctl?ctl.signal:undefined,p;
if(url.origin===location.origin){var h={};hdrs.forEach(function(a){h[a[0]]=a[1]});
p=fetch(url.href,{method:o.method||'GET',headers:h,body:o.data,credentials:o.anonymous?'omit':'include',signal:sig}).then(function(r){var rh='';r.headers.forEach(function(v,k){rh+=k+': '+v+'\r\n'});return {r:r,status:r.status,statusText:r.statusText,finalUrl:r.url,rh:rh}})}
else{var b64=false,d=o.data,pre;
if(d==null){pre=Promise.resolve(null)}else if(typeof d==='string'){pre=Promise.resolve(d)}else{var rq=new Response(d),ct=rq.headers.get('content-type');if(ct&&!hdrs.some(function(a){return a[0].toLowerCase()==='content-type'}))hdrs.push(['Content-Type',ct]);
pre=rq.arrayBuffer().then(function(ab){var u=new Uint8Array(ab),s='';for(var i=0;i<u.length;i+=32768)s+=String.fromCharCode.apply(null,u.subarray(i,i+32768));b64=true;return btoa(s)})}
p=pre.then(function(dd){return fetch('/__ihateads_us__/xhr',{method:'POST',headers:__kh({'Content-Type':'application/json'}),credentials:'omit',cache:'no-store',signal:sig,body:JSON.stringify({id:__ID,url:url.href,method:o.method||'GET',headers:hdrs,data:dd,data_b64:b64,big:rt==='blob'||rt==='arraybuffer'})})}).then(function(r){var st=r.headers.get('X-Iha-Status');
if(st===null){return r.text().then(function(t){var m='';try{m=JSON.parse(t).error}catch(e){m=t}throw new Error(m||('HTTP '+r.status))})}
var rh='';try{rh=decodeURIComponent(escape(atob(r.headers.get('X-Iha-Headers')||'')))}catch(e){}
return {r:r,status:Number(st),statusText:r.headers.get('X-Iha-Status-Text')||'',finalUrl:r.headers.get('X-Iha-Final-Url')||url.href,rh:rh}})}
p.then(function(m){var g=rt==='arraybuffer'?m.r.arrayBuffer():rt==='blob'?m.r.blob():m.r.text();return g.then(function(v){var x={status:m.status,statusText:m.statusText,readyState:4,finalUrl:m.finalUrl,responseHeaders:m.rh,context:o.context};
if(rt==='arraybuffer'||rt==='blob'){if(rt==='blob'){var mt=/(?:^|\n)content-type:\s*([^\r\n;]+)/i.exec(m.rh);if(mt)v=new Blob([v],{type:mt[1].trim()})}x.response=v;x.responseText=''}
else{x.responseText=v;x.response=v;if(rt==='json'){try{x.response=JSON.parse(v)}catch(e){x.response=null}}else if(rt==='document'){try{x.response=new DOMParser().parseFromString(v,'text/html')}catch(e){}}}
return x})}).then(function(x){if(done)return;done=true;if(tm)clearTimeout(tm);var sz=x.response&&(x.response.size||x.response.byteLength)||(x.responseText||'').length;fire('onprogress',{lengthComputable:true,loaded:sz,total:sz,done:sz,totalSize:sz,readyState:3,status:x.status,context:o.context});fire('onreadystatechange',x);fire('onload',x);fire('onloadend',x)}).catch(function(e){if(e&&e.name==='AbortError')return;fail('onerror',e)});
if(o.timeout>0)tm=setTimeout(function(){try{ctl&&ctl.abort()}catch(e){}fail('ontimeout',new Error('timeout'))},o.timeout);
return {abort:function(){if(done)return;done=true;if(tm)clearTimeout(tm);try{ctl&&ctl.abort()}catch(e){}var x={status:0,readyState:4,context:o.context};fire('onabort',x);fire('onloadend',x)}}}
function GM_download(u,n){var o=(typeof u==='object'&&u)?u:{url:u,name:n};
function __old(){
function viaLink(href,name){var a=document.createElement('a');a.href=href;if(name)a.download=name;a.rel='noopener';a.style.display='none';(document.body||document.documentElement).appendChild(a);a.click();setTimeout(function(){try{a.remove()}catch(_){}},1000)}
var same=false;try{same=new URL(o.url,location.href).origin===location.origin||/^(blob|data):/i.test(String(o.url))}catch(e){}
if(same){try{viaLink(o.url,o.name);if(o.onload)try{o.onload({})}catch(_){}}catch(e){if(o.onerror)try{o.onerror({error:String(e)})}catch(_){}}return {abort:function(){}}}
return GM_xmlhttpRequest({url:o.url,method:'GET',headers:o.headers,responseType:'blob',timeout:o.timeout,onload:function(x){if(x.status>=200&&x.status<300&&x.response){var b=URL.createObjectURL(x.response);viaLink(b,o.name);setTimeout(function(){try{URL.revokeObjectURL(b)}catch(_){}},60000);if(o.onload)try{o.onload(x)}catch(_){}}else{try{viaLink(o.url,o.name)}catch(_){}if(o.onerror)try{o.onerror({error:'HTTP '+x.status})}catch(_){}}},onerror:function(x){try{viaLink(o.url,o.name)}catch(_){}if(o.onerror)try{o.onerror(x)}catch(_){}},ontimeout:function(x){if(o.ontimeout)try{o.ontimeout(x)}catch(_){}}})}
var abs=null;try{abs=new URL(o.url,location.href).href}catch(e){}
if(abs&&/^https:/i.test(abs)){var ab=false,hd=[];if(o.headers&&typeof o.headers==='object'){for(var k in o.headers)hd.push([String(k),String(o.headers[k])])}
var inner=null;fetch('/__ihateads_us__/dl',{method:'POST',headers:__kh({'Content-Type':'application/json'}),credentials:'omit',cache:'no-store',body:JSON.stringify({id:__ID,url:abs,name:o.name||'',headers:hd})}).then(function(r){return r.json()}).then(function(j){if(ab)return;if(j&&j.ok){if(o.onload)try{o.onload({name:j.name,bytes:j.bytes,finalUrl:abs})}catch(_){}}else{inner=__old()}}).catch(function(){if(!ab)inner=__old()});
return {abort:function(){ab=true;try{inner&&inner.abort()}catch(_){}}}}
return __old()}
var GM={getValue:function(k,d){return Promise.resolve(GM_getValue(k,d))},setValue:function(k,v){return Promise.resolve(GM_setValue(k,v))},deleteValue:function(k){return Promise.resolve(GM_deleteValue(k))},listValues:function(){return Promise.resolve(GM_listValues())},xmlHttpRequest:function(o){o=o||{};var h;var pr=new Promise(function(res,rej){var c={};for(var k in o)c[k]=o[k];c.onload=function(x){if(o.onload)o.onload(x);res(x)};c.onerror=function(x){if(o.onerror)o.onerror(x);rej(x)};c.ontimeout=function(x){if(o.ontimeout)o.ontimeout(x);rej(x)};c.onabort=function(x){if(o.onabort)o.onabort(x);rej(x)};h=GM_xmlhttpRequest(c)});pr.abort=function(){h&&h.abort()};return pr},addStyle:GM_addStyle,openInTab:GM_openInTab,download:function(u,n){var o=(typeof u==='object'&&u)?u:{url:u,name:n};return new Promise(function(res,rej){var c={};for(var k in o)c[k]=o[k];c.onload=function(x){if(o.onload)o.onload(x);res(x)};c.onerror=function(x){if(o.onerror)o.onerror(x);rej(x)};GM_download(c)})},getResourceUrl:function(n){return Promise.resolve(GM_getResourceURL(n))},getResourceText:function(n){return Promise.resolve(GM_getResourceText(n))},setClipboard:function(d){return Promise.resolve(GM_setClipboard(d))},notification:function(d,t){return Promise.resolve(GM_notification(d,t))},registerMenuCommand:GM_registerMenuCommand,unregisterMenuCommand:GM_unregisterMenuCommand,getValues:function(k){return Promise.resolve(GM_getValues(k))},setValues:function(o){return Promise.resolve(GM_setValues(o))},deleteValues:function(k){return Promise.resolve(GM_deleteValues(k))},addValueChangeListener:function(k,c){return Promise.resolve(GM_addValueChangeListener(k,c))},removeValueChangeListener:function(i){return Promise.resolve(GM_removeValueChangeListener(i))},addElement:function(p,t,a){return Promise.resolve(GM_addElement(p,t,a))},log:function(){return Promise.resolve(GM_log.apply(null,arguments))},getTab:function(){return Promise.resolve(GM_getTab())},saveTab:function(t){return Promise.resolve(GM_saveTab(t))},getTabs:function(){return Promise.resolve(GM_getTabs())},cookie:{list:function(d){return Promise.reject(new Error('not supported'))},set:function(d){return Promise.reject(new Error('not supported'))},delete:function(d){return Promise.reject(new Error('not supported'))}}};
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScriptUpdateResult {
    pub id: String,
    pub name: String,
    pub ok: bool,
    pub version: String,
    pub bytes: usize,
    pub error: Option<String>,
}

/// Download every enabled remote script, refresh the cache, and record the
/// version + time in the config. Returns one result per script attempted.
pub async fn update_remote(config: &SharedConfig) -> Vec<ScriptUpdateResult> {
    let targets: Vec<UserScript> = {
        let cfg = config.read().await;
        cfg.userscripts
            .iter()
            .filter(|u| u.enabled && is_remote(u))
            .cloned()
            .collect()
    };
    if targets.is_empty() {
        return Vec::new();
    }
    let dir = cache_dir();
    let _ = tokio::fs::create_dir_all(&dir).await;
    let mut results = Vec::new();
    let mut updates: Vec<(String, String, u64)> = Vec::new();
    for us in targets {
        let Some(id) = safe_id(&us.id) else {
            results.push(ScriptUpdateResult {
                id: us.id.clone(),
                name: us.name.clone(),
                ok: false,
                version: String::new(),
                bytes: 0,
                error: Some("invalid id".into()),
            });
            continue;
        };
        let url = us.source_url.trim().to_string();
        if !url.starts_with("https://") {
            results.push(ScriptUpdateResult {
                id,
                name: us.name.clone(),
                ok: false,
                version: String::new(),
                bytes: 0,
                error: Some("source must be https://".into()),
            });
            continue;
        }
        // Script-manager update check: with an `@updateURL`, fetch only its metadata and
        // download the script again only when its `@version` is newer than the cached copy.
        let cached = cache().read().ok().and_then(|c| c.get(&id).cloned());
        let mut url = url;
        if let Some(c) = cached.as_ref().filter(|c| !c.stale) {
            if !c.update_url.is_empty() {
                if let Ok(m) =
                    crate::filter::fetch_url_limited(&c.update_url, 5, MAX_META_BYTES).await
                {
                    let remote = parse_meta(&m).version;
                    if !remote.is_empty()
                        && compare_versions(&remote, &c.version) != std::cmp::Ordering::Greater
                    {
                        results.push(ScriptUpdateResult {
                            id,
                            name: us.name.clone(),
                            ok: true,
                            version: c.version.clone(),
                            bytes: 0,
                            error: None,
                        });
                        continue;
                    }
                }
            }
            if !c.download_url.is_empty() {
                url = c.download_url.clone();
            }
        }
        match crate::filter::fetch_url_limited(&url, 5, MAX_SCRIPT_BYTES).await {
            Ok(src) if src.len() > MAX_SCRIPT_BYTES => results.push(ScriptUpdateResult {
                id,
                name: us.name.clone(),
                ok: false,
                version: String::new(),
                bytes: src.len(),
                error: Some("script too large".into()),
            }),
            Ok(src) if !src.contains("==UserScript==") => results.push(ScriptUpdateResult {
                id,
                name: us.name.clone(),
                ok: false,
                version: String::new(),
                bytes: src.len(),
                error: Some("not a userscript (missing ==UserScript== header)".into()),
            }),
            Ok(src) => {
                let meta = parse_meta(&src);
                let version = if meta.version.is_empty() {
                    format!("{:x}", src.len())
                } else {
                    meta.version.clone()
                };
                let extras = match fetch_extras(&meta).await {
                    Ok(e) => e,
                    Err(e) => {
                        results.push(ScriptUpdateResult {
                            id,
                            name: us.name.clone(),
                            ok: false,
                            version: String::new(),
                            bytes: src.len(),
                            error: Some(e),
                        });
                        continue;
                    }
                };
                let body = wrap_script_with(&id, &src, &meta, &extras);
                let path = dir.join(format!("{}.js", id));
                let tmp = dir.join(format!("{}.js.tmp", id));
                let write_ok = tokio::fs::write(&tmp, body.as_bytes()).await.is_ok()
                    && tokio::fs::rename(&tmp, &path).await.is_ok();
                if !write_ok {
                    eprintln!(
                        "userscript {}: failed to write cache {}",
                        id,
                        path.display()
                    );
                }
                let bytes = body.len();
                if let Ok(mut c) = cache().write() {
                    c.insert(
                        id.clone(),
                        CachedScript {
                            version: version.clone(),
                            body: Arc::new(with_virtual_prefix(body)),
                            run_at_start: meta.run_at == "document-start",
                            connects: meta.connects.clone(),
                            stale: false,
                            rule: Arc::new(crate::us_match::UrlRule::from_meta(&meta)),
                            update_url: https_or_empty(&meta.update_url),
                            download_url: https_or_empty(&meta.download_url),
                            can_download: grants_download(&meta),
                            meta: Arc::new(meta.clone()),
                        },
                    );
                }
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                updates.push((id.clone(), version.clone(), now));
                results.push(ScriptUpdateResult {
                    id,
                    name: us.name.clone(),
                    ok: true,
                    version,
                    bytes,
                    error: None,
                });
            }
            Err(e) => results.push(ScriptUpdateResult {
                id,
                name: us.name.clone(),
                ok: false,
                version: String::new(),
                bytes: 0,
                error: Some(e),
            }),
        }
    }
    if !updates.is_empty() {
        let mut cfg = config.write().await;
        for (id, version, now) in &updates {
            if let Some(u) = cfg.userscripts.iter_mut().find(|u| &u.id == id) {
                u.version = version.clone();
                u.updated = *now;
            }
        }
        let _ = cfg.save();
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_prefix_is_random_looking_and_stable_per_start() {
        let p = virtual_prefix();
        assert_eq!(p.len(), 19, "{}", p);
        assert!(p.starts_with("/_") && p.ends_with('/'));
        assert!(p[2..18]
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)));
        assert_ne!(p, STORED_PREFIX);
        assert!(!p.contains("ihateads"));
        assert_eq!(virtual_prefix(), p);
    }

    #[test]
    fn endpoints_answer_only_under_this_starts_prefix() {
        let p = virtual_prefix();
        assert!(is_endpoint(&format!("{p}kv"), "kv", true));
        assert!(is_endpoint(&format!("{p}kv?id=x"), "kv", true));
        assert!(!is_endpoint(&format!("{p}kv?id=x"), "kv", false));
        assert!(!is_endpoint(&format!("{p}kvx"), "kv", true));
        assert!(is_endpoint(&format!("{p}install"), "install", false));
        assert!(!is_endpoint("/__ihateads_us__/kv", "kv", true));
        assert!(!is_endpoint("/__ihateads_us__/install", "install", false));
        let w = with_virtual_prefix(wrap_script("demo", SAMPLE, &parse_meta(SAMPLE)));
        assert!(!w.contains(STORED_PREFIX));
        assert!(w.contains(&format!("{p}kv")) && w.contains(&format!("{p}xhr")));
    }

    const SAMPLE: &str = "// ==UserScript==\n// @name  Demo\n// @version 1.2.3\n// @match *://*.example.com/*\n// @exclude *://example.com/skip*\n// @run-at document-start\n// @grant GM_getValue\n// ==/UserScript==\nwindow.__demo=1;\n";

    #[test]
    fn v137_versions_and_update_urls() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("1.10", "1.9"), Greater);
        assert_eq!(compare_versions("1.0", "1"), Equal);
        assert_eq!(compare_versions("2.0.1", "2.0.10"), Less);
        assert_eq!(compare_versions("2024.12.1", "2024.11.30"), Greater);
        assert_eq!(compare_versions("1.2b", "1.2a"), Greater);
        let m = parse_meta("// ==UserScript==\n// @updateURL https://u.example/x.meta.js\n// @downloadURL https://u.example/x.user.js\n// ==/UserScript==\n");
        assert_eq!(m.update_url, "https://u.example/x.meta.js");
        assert_eq!(m.download_url, "https://u.example/x.user.js");
        assert_eq!(https_or_empty("http://u.example/x"), "");
        assert_eq!(
            https_or_empty(" https://u.example/x "),
            "https://u.example/x"
        );
    }

    #[test]
    fn parses_meta() {
        let m = parse_meta(SAMPLE);
        assert_eq!(m.name, "Demo");
        assert_eq!(m.version, "1.2.3");
        assert_eq!(m.matches, vec!["*://*.example.com/*"]);
        assert_eq!(m.excludes, vec!["*://example.com/skip*"]);
        assert_eq!(m.run_at, "document-start");
        assert_eq!(m.grants, vec!["GM_getValue"]);
    }

    #[test]
    fn wraps_with_guard_and_shim() {
        let m = parse_meta(SAMPLE);
        let w = wrap_script("demo", SAMPLE, &m);
        assert!(w.contains("function GM_getValue"));
        assert!(w.contains("window.__demo=1;"));
        assert!(w.contains("__inc=__mkRe(["));
        assert!(w.contains("iha_gm_demo_"));
    }

    #[test]
    fn wrapper_holds_a_key_placeholder_and_privileged_calls_send_it() {
        let w = wrap_script("demo", SAMPLE, &parse_meta(SAMPLE));
        let (head, tail) = split_at_key(&w).expect("placeholder");
        assert!(head.ends_with("__K=\""), "{}", &head[head.len() - 40..]);
        assert!(tail.starts_with('"'));
        assert_eq!(KEY_PLACEHOLDER.len(), 32);
        for path in ["kv", "xhr", "dl"] {
            let call = format!(
                "fetch('/__ihateads_us__/{}',{{method:'POST',headers:__kh(",
                path
            );
            assert!(GM_SHIM.contains(&call), "{}", path);
        }
        assert!(GM_SHIM.contains("x.setRequestHeader('X-Iha-Us',__KH)"));
        // The key never lands on a page global.
        assert!(!GM_SHIM.contains("window.__K") && !GM_SHIM.contains("window.__KH"));
    }

    #[test]
    fn one_host_cannot_flood_page_keys() {
        let keep = issue_page_key("pk-keep", "keep.example").unwrap();
        let first = issue_page_key("pk-f", "flood.example").unwrap();
        for _ in 0..MAX_PAGE_KEYS_PER_HOST + 50 {
            issue_page_key("pk-f", "flood.example").unwrap();
        }
        let n = page_keys()
            .lock()
            .unwrap()
            .values()
            .filter(|k| k.host == "flood.example")
            .count();
        assert!(n <= MAX_PAGE_KEYS_PER_HOST, "{}", n);
        assert!(!check_page_key(Some(&first), "pk-f", "flood.example"));
        assert!(check_page_key(Some(&keep), "pk-keep", "keep.example"));
    }

    #[test]
    fn page_keys_are_bound_to_script_and_host() {
        let k = issue_page_key("pk-a", "Site.Example").unwrap();
        assert_eq!(k.len(), 32);
        assert!(check_page_key(Some(&k), "pk-a", "site.example"));
        assert!(!check_page_key(Some(&k), "pk-b", "site.example"));
        assert!(!check_page_key(Some(&k), "pk-a", "other.example"));
        assert!(!check_page_key(None, "pk-a", "site.example"));
        assert!(!check_page_key(
            Some(KEY_PLACEHOLDER),
            "pk-a",
            "site.example"
        ));
        assert_ne!(k, issue_page_key("pk-a", "site.example").unwrap());
        assert!(loads_as_script(Some("script")) && loads_as_script(None));
        assert!(!loads_as_script(Some("empty")) && !loads_as_script(Some("document")));
    }

    #[test]
    fn all_sites_has_empty_include() {
        let src = "// ==UserScript==\n// @match *://*/*\n// ==/UserScript==\nx();";
        let w = wrap_script("a", src, &parse_meta(src));
        assert!(w.contains("__inc=__mkRe([])"));
    }

    #[test]
    fn safe_ids_only() {
        assert!(safe_id("adguard-extra").is_some());
        assert!(safe_id("../etc").is_none());
        assert!(safe_id("a/b").is_none());
        assert!(safe_id("").is_none());
    }

    #[test]
    fn match_pattern_host_semantics() {
        // Review #13: `*.host` covers the apex and never matches across into the path/query.
        let re = match_pattern_to_regex("*://*.example.com/*");
        assert_eq!(
            re,
            "^https?:\\/\\/(?:[^/?#.]+\\.)*example\\.com(?::\\d+)?\\/.*$"
        );
        let re2 = match_pattern_to_regex("https://*.facebook.com/*");
        assert!(re2.starts_with("^https:"));
        // @include globs keep Greasemonkey semantics.
        assert_eq!(glob_to_regex("*://a.com/*"), "^.*:\\/\\/a\\.com\\/.*$");
        let w = wrap_script("demo", SAMPLE, &parse_meta(SAMPLE));
        assert!(w.contains("(?:[^/?#.]+"));
    }

    #[test]
    fn glob_regex() {
        assert_eq!(glob_to_regex("*://a.com/*"), "^.*:\\/\\/a\\.com\\/.*$");
        assert_eq!(glob_to_regex("/^https?:/"), "^https?:");
    }

    #[test]
    fn v136_require_and_resource_are_wrapped_before_the_script() {
        let src = "// ==UserScript==\n// @name R\n// @require https://example.com/lib.js\n// @resource css https://example.com/a.css\n// @connect api.example.com\n// ==/UserScript==\nwindow.__r=LIB;";
        let meta = parse_meta(src);
        assert_eq!(meta.requires, vec!["https://example.com/lib.js"]);
        assert_eq!(
            meta.resources,
            vec![("css".to_string(), "https://example.com/a.css".to_string())]
        );
        assert_eq!(meta.connects, vec!["api.example.com"]);
        let ex = Extras {
            requires: vec!["var LIB=1;".into()],
            resources: vec![("css".into(), "a{}".into())],
        };
        let w = wrap_script_with("r", src, &meta, &ex);
        let lib = w.find("var LIB=1;").unwrap();
        let body = w.find("window.__r=LIB;").unwrap();
        assert!(lib < body);
        assert!(w.contains("__RES={\"css\":\"a{}\"}"));
        assert!(w
            .lines()
            .next()
            .unwrap()
            .contains(&format!("({})", WRAP_REV)));
        // The header stays near the top, so the cached copy still parses.
        assert_eq!(parse_meta(&w).connects, vec!["api.example.com"]);
    }

    #[test]
    fn v136_gm_info_noframes_and_run_at() {
        let src = "// ==UserScript==\n// @name N\n// @namespace ns.example\n// @description D\n// @author A\n// @noframes\n// @run-at document-body\n// @grant GM_getValue\n// ==/UserScript==\nx();";
        let meta = parse_meta(src);
        assert!(meta.noframes);
        assert_eq!(meta.namespace, "ns.example");
        let w = wrap_script("n", src, &meta);
        assert!(w.contains("if(window.top!==window.self)return"));
        assert!(w.contains("namespace:\"ns.example\""));
        assert!(w.contains("runAt:\"document-body\""));
        assert!(w.contains("scriptMetaStr:"));
        assert!(w.contains("new MutationObserver(function(){if(document.body)"));
        let idle_src = "// ==UserScript==\n// @run-at document-idle\n// ==/UserScript==\nx();";
        assert!(wrap_script("i", idle_src, &parse_meta(idle_src)).contains("__ihaIdle"));
    }

    #[test]
    fn v136_match_is_case_insensitive_and_old_cache_upgrades() {
        let src = "// ==UserScript==\n// @include https://www.tikTok.com/*\n// ==/UserScript==\nwindow.__ok=1;";
        let w = wrap_script("ci", src, &parse_meta(src));
        assert!(w.contains(NEW_MKRE));
        assert!(!w.contains(OLD_MKRE));
        let old = w.replace(NEW_MKRE, OLD_MKRE);
        let up = upgrade_wrapper(old);
        assert_eq!(up, w);
        assert_eq!(upgrade_wrapper(w.clone()), w);
    }

    #[test]
    fn wrap_script_isolates_invalid_regex() {
        let src = "// ==UserScript==\n// @include /[unclosed/\n// @include *://example.com/*\n// ==/UserScript==\nwindow.__ok=1;";
        let w = wrap_script("bad-re", src, &parse_meta(src));
        assert!(w.contains("function __mkRe(a)"));
        assert!(w.contains("try{r.push(new RegExp(a[i],'i'))}catch(e){}"));
        assert!(w.contains("\"[unclosed\""));
    }

    #[test]
    fn wrap_script_run_at_and_gm_download() {
        let start_src = "// ==UserScript==\n// @name Start\n// @run-at document-start\n// ==/UserScript==\nwindow.__start=1;";
        let start_w = wrap_script("start-id", start_src, &parse_meta(start_src));
        // Runs at once; only a failure for want of <body> is retried when the document is ready.
        assert!(!start_w.contains("function __ihaRun()"));
        assert!(start_w.contains("try{__ihaMain()}catch(e){if(!document.body&&document.readyState==='loading'&&e instanceof TypeError)"));
        assert!(start_w.contains("function GM_download("));
        assert!(start_w.contains("download:function("));

        let default_src = "// ==UserScript==\n// @name Default\n// @grant GM_download\n// ==/UserScript==\ndocument.body.appendChild(document.createElement('div'));";
        let default_w = wrap_script("default-id", default_src, &parse_meta(default_src));
        assert!(default_w.contains("function __ihaRun()"));
        assert!(default_w.contains("DOMContentLoaded"));
        assert!(default_w.contains("function GM_download("));
    }
    #[test]
    fn prune_dir_removes_only_removed_scripts() {
        let dir = std::env::temp_dir().join(format!("iha-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for f in [
            "keep.js",
            "keep.values.json",
            "gone.js",
            "gone.values.json",
            "notes.txt",
            "a.values.js",
        ] {
            std::fs::write(dir.join(f), "x").unwrap();
        }
        let keep: std::collections::HashSet<String> = ["keep".to_string(), "a.values".to_string()]
            .into_iter()
            .collect();
        let mut gone = prune_dir(&dir, &keep);
        gone.sort();
        assert_eq!(gone, vec!["gone".to_string()]);
        for f in ["keep.js", "keep.values.json", "notes.txt", "a.values.js"] {
            assert!(dir.join(f).exists(), "{f}");
        }
        assert!(!dir.join("gone.js").exists() && !dir.join("gone.values.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

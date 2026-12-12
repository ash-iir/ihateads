//! Remote UserScripts: scripts that come from a trusted upstream `.user.js` URL
//! (for example AdGuard's official userscripts) instead of inline code.
//!
//! The daemon downloads each enabled remote script, parses its `==UserScript==`
//! metadata block, wraps it with a small Greasemonkey API shim plus a
//! `@match`/`@include`/`@exclude` URL guard, and caches the result on disk under
//! `<data_dir>/userscripts/<id>.js`. Pages load it from the same-origin virtual
//! path `/__ihateads_us__/<id>.js`, so large scripts are fetched once per site and
//! cached by the browser instead of being inlined into every HTML response.

use crate::config::{SharedConfig, UserScript};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Virtual same-origin path prefix served by the HTTPS MITM.
pub const VIRTUAL_PREFIX: &str = "/__ihateads_us__/";

/// Hard cap on a downloaded script (AdGuard Extra is ~0.9 MB).
const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CachedScript {
    pub version: String,
    pub body: Arc<String>,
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

/// Load every cached remote script from disk (called once at startup).
pub fn load_from_disk(scripts: &[UserScript]) {
    let dir = cache_dir();
    let mut map = HashMap::new();
    for us in scripts.iter().filter(|u| is_remote(u)) {
        let Some(id) = safe_id(&us.id) else { continue };
        if let Ok(body) = std::fs::read_to_string(dir.join(format!("{}.js", id))) {
            let version = if us.version.is_empty() {
                "0".to_string()
            } else {
                us.version.clone()
            };
            map.insert(
                id,
                CachedScript {
                    version,
                    body: Arc::new(body),
                },
            );
        }
    }
    if let Ok(mut c) = cache().write() {
        *c = map;
    }
}

/// True when an enabled remote script has no cached copy yet.
pub fn any_missing(scripts: &[UserScript]) -> bool {
    scripts
        .iter()
        .filter(|u| u.enabled && is_remote(u))
        .any(|u| cached_version(&u.id).is_none())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Meta {
    pub name: String,
    pub version: String,
    pub matches: Vec<String>,
    pub excludes: Vec<String>,
    pub grants: Vec<String>,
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
        let Some(rest) = t.strip_prefix("//") else { continue };
        let rest = rest.trim();
        let Some(rest) = rest.strip_prefix('@') else { continue };
        let mut parts = rest.splitn(2, char::is_whitespace);
        let key = parts.next().unwrap_or("");
        let val = parts.next().unwrap_or("").trim().to_string();
        match key {
            "name" if m.name.is_empty() => m.name = val,
            "version" => m.version = val,
            "match" | "include" if !val.is_empty() => m.matches.push(val),
            "exclude" | "exclude-match" if !val.is_empty() => m.excludes.push(val),
            "grant" if !val.is_empty() => m.grants.push(val),
            _ => {}
        }
    }
    m
}

/// Convert a userscript glob (`*://*.example.com/*`) into a JS regex source.
fn glob_to_regex(glob: &str) -> String {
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

fn js_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

fn regex_array(globs: &[String]) -> String {
    let parts: Vec<String> = globs
        .iter()
        .filter(|g| {
            let t = g.trim();
            !(t == "*" || t == "*://*/*" || t == "http://*/*" || t == "https://*/*" || t == "<all_urls>")
        })
        .map(|g| format!("new RegExp({})", js_string(&glob_to_regex(g))))
        .collect();
    format!("[{}]", parts.join(","))
}

/// Build the file served to pages: GM shim + URL guard + original script.
pub fn wrap_script(id: &str, src: &str, meta: &Meta) -> String {
    let all_sites = meta.matches.is_empty()
        || meta.matches.iter().any(|g| {
            let t = g.trim();
            t == "*" || t == "*://*/*" || t == "<all_urls>"
        });
    let inc = if all_sites {
        "[]".to_string()
    } else {
        regex_array(&meta.matches)
    };
    let exc = regex_array(&meta.excludes);
    let prefix = format!("iha_gm_{}_", id);
    let mut out = String::with_capacity(src.len() + 2048);
    out.push_str("/* IHateAds remote UserScript: ");
    out.push_str(&id.replace("*/", ""));
    out.push_str(" */\n(function(){\n");
    out.push_str("if(window.__ihateadsUS&&window.__ihateadsUS[");
    out.push_str(&js_string(id));
    out.push_str("])return;(window.__ihateadsUS=window.__ihateadsUS||{})[");
    out.push_str(&js_string(id));
    out.push_str("]=1;\n");
    out.push_str("var __u=location.href,__inc=");
    out.push_str(&inc);
    out.push_str(",__exc=");
    out.push_str(&exc);
    out.push_str(";if(__inc.length&&!__inc.some(function(r){return r.test(__u)}))return;if(__exc.some(function(r){return r.test(__u)}))return;\n");
    out.push_str("var __P=");
    out.push_str(&js_string(&prefix));
    out.push_str(";\n");
    out.push_str(GM_SHIM);
    out.push_str("var GM_info={script:{name:");
    out.push_str(&js_string(&meta.name));
    out.push_str(",version:");
    out.push_str(&js_string(&meta.version));
    out.push_str("},scriptHandler:'IHateAds'};GM.info=GM_info;\n");
    out.push_str("try{\n");
    out.push_str(src);
    out.push_str("\n}catch(e){try{console.warn('[IHateAds] userscript ");
    out.push_str(&id.replace(['\'', '\\'], ""));
    out.push_str(" failed',e)}catch(_){}}\n})();\n");
    out
}

const GM_SHIM: &str = r#"var unsafeWindow=window;
function GM_getValue(k,d){try{var v=localStorage.getItem(__P+k);return v===null?d:JSON.parse(v)}catch(e){return d}}
function GM_setValue(k,v){try{localStorage.setItem(__P+k,JSON.stringify(v))}catch(e){}}
function GM_deleteValue(k){try{localStorage.removeItem(__P+k)}catch(e){}}
function GM_listValues(){var r=[];try{for(var i=0;i<localStorage.length;i++){var k=localStorage.key(i);if(k&&k.indexOf(__P)===0)r.push(k.slice(__P.length))}}catch(e){}return r}
function GM_getResourceURL(){return ''}
function GM_getResourceText(){return ''}
function GM_addStyle(c){var s=document.createElement('style');s.textContent=c;(document.head||document.documentElement).appendChild(s);return s}
function GM_registerMenuCommand(){return 0}
function GM_unregisterMenuCommand(){}
function GM_openInTab(u){try{window.open(u,'_blank')}catch(e){}}
function GM_xmlhttpRequest(o){o=o||{};try{fetch(o.url,{method:o.method||'GET',headers:o.headers,body:o.data,credentials:'include'}).then(function(r){return r.text().then(function(t){var x={status:r.status,statusText:r.statusText,responseText:t,response:t,finalUrl:r.url,readyState:4};o.onload&&o.onload(x);o.onloadend&&o.onloadend(x)})}).catch(function(e){o.onerror&&o.onerror(e);o.onloadend&&o.onloadend(e)})}catch(e){o.onerror&&o.onerror(e)}return {abort:function(){}}}
var GM={getValue:function(k,d){return Promise.resolve(GM_getValue(k,d))},setValue:function(k,v){return Promise.resolve(GM_setValue(k,v))},deleteValue:function(k){return Promise.resolve(GM_deleteValue(k))},listValues:function(){return Promise.resolve(GM_listValues())},xmlHttpRequest:GM_xmlhttpRequest,addStyle:GM_addStyle,openInTab:GM_openInTab,getResourceUrl:function(){return Promise.resolve('')},registerMenuCommand:GM_registerMenuCommand};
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
                let body = wrap_script(&id, &src, &meta);
                let path = dir.join(format!("{}.js", id));
                let tmp = dir.join(format!("{}.js.tmp", id));
                let write_ok = tokio::fs::write(&tmp, body.as_bytes()).await.is_ok()
                    && tokio::fs::rename(&tmp, &path).await.is_ok();
                if !write_ok {
                    eprintln!("userscript {}: failed to write cache {}", id, path.display());
                }
                let bytes = body.len();
                if let Ok(mut c) = cache().write() {
                    c.insert(
                        id.clone(),
                        CachedScript {
                            version: version.clone(),
                            body: Arc::new(body),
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

    const SAMPLE: &str = "// ==UserScript==\n// @name  Demo\n// @version 1.2.3\n// @match *://*.example.com/*\n// @exclude *://example.com/skip*\n// @grant GM_getValue\n// ==/UserScript==\nwindow.__demo=1;\n";

    #[test]
    fn parses_meta() {
        let m = parse_meta(SAMPLE);
        assert_eq!(m.name, "Demo");
        assert_eq!(m.version, "1.2.3");
        assert_eq!(m.matches, vec!["*://*.example.com/*"]);
        assert_eq!(m.excludes, vec!["*://example.com/skip*"]);
        assert_eq!(m.grants, vec!["GM_getValue"]);
    }

    #[test]
    fn wraps_with_guard_and_shim() {
        let m = parse_meta(SAMPLE);
        let w = wrap_script("demo", SAMPLE, &m);
        assert!(w.contains("function GM_getValue"));
        assert!(w.contains("window.__demo=1;"));
        assert!(w.contains("__inc=[new RegExp("));
        assert!(w.contains("iha_gm_demo_"));
    }

    #[test]
    fn all_sites_has_empty_include() {
        let src = "// ==UserScript==\n// @match *://*/*\n// ==/UserScript==\nx();";
        let w = wrap_script("a", src, &parse_meta(src));
        assert!(w.contains("__inc=[]"));
    }

    #[test]
    fn safe_ids_only() {
        assert!(safe_id("adguard-extra").is_some());
        assert!(safe_id("../etc").is_none());
        assert!(safe_id("a/b").is_none());
        assert!(safe_id("").is_none());
    }

    #[test]
    fn glob_regex() {
        assert_eq!(glob_to_regex("*://a.com/*"), "^.*:\\/\\/a\\.com\\/.*$");
        assert_eq!(glob_to_regex("/^https?:/"), "^https?:");
    }
}

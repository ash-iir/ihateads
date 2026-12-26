//! Filter engine for HTTPS filtering (adblock-rust): network request rules, cosmetic
//! filters (element hiding, `:style()`) and scriptlet injection for the pages the HTTPS
//! filter rewrites.
//!
//! It is fed by the "web" filter lists (`config::default_filter_lists`, category `web`), the
//! user's custom lists and the user's own rules. DNS filtering keeps its own engine
//! (`src/filter.rs`); the web lists never reach DNS.
//!
//! Scriptlets come from the resource library in `src/web_resources.rs` (downloaded at run
//! time). The engine is rebuilt in the background whenever the lists, the custom rules or
//! the library change, and swapped in at once; requests keep using the previous engine
//! until then.

use crate::config::{Config, FilterList};
use adblock::lists::{FilterSet, ParseOptions};
use adblock::request::Request;
use adblock::resources::{PermissionMask, Resource};
use adblock::Engine;
use base64::Engine as _;
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

/// Filter-list category that feeds this engine.
pub const WEB_CATEGORY: &str = "web";

/// Most stylesheet bytes injected into one page.
const MAX_PAGE_CSS_BYTES: usize = 256 * 1024;
/// Most class / id names read from one page for the generic hiding rules.
const MAX_PAGE_TOKENS: usize = 20_000;

/// True for the lists this engine reads: the web lists, and the user's lists that are not
/// pure DNS lists (custom, cosmetic, annoyances).
pub fn is_web_list(list: &FilterList) -> bool {
    let c = list.category.trim().to_ascii_lowercase();
    matches!(
        c.as_str(),
        WEB_CATEGORY | "custom" | "cosmetic" | "annoyances"
    )
}

/// True for the lists only this engine reads (DNS filtering skips them).
pub fn is_web_only_list(list: &FilterList) -> bool {
    list.category.trim().eq_ignore_ascii_case(WEB_CATEGORY)
}

/// Built-in web lists may use the trusted scriptlets; user lists and rules may not.
fn list_permission(list: &FilterList) -> PermissionMask {
    let builtin = is_web_only_list(list)
        && crate::config::default_filter_lists()
            .iter()
            .any(|p| p.url.eq_ignore_ascii_case(list.url.trim()));
    if builtin {
        PermissionMask::from_bits(crate::web_resources::TRUSTED_PERMISSION)
    } else {
        PermissionMask::default()
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WebFilterInfo {
    /// An engine is loaded (lists or custom rules were found).
    pub loaded: bool,
    /// Lists read into the engine.
    pub lists: usize,
    /// Non-comment lines handed to the engine (lists + custom rules).
    pub rules: usize,
    /// Resources (scriptlets) the engine can inject.
    pub resources: usize,
    /// Time the last build took.
    pub build_ms: u64,
    /// Unix time of the resource library on disk (0 = none yet).
    pub resources_updated: u64,
}

/// What a blocked request gets instead of the real response.
#[derive(Debug, Clone, PartialEq)]
pub struct Redirect {
    pub mime: String,
    pub body: Vec<u8>,
}

/// Network decision for one request.
#[derive(Debug, Clone, PartialEq)]
pub enum NetDecision {
    Allow,
    Block(Option<Redirect>),
}

/// What one HTML page gets.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PagePayload {
    /// Hiding / `:style()` rules, one per selector.
    pub css: Option<String>,
    /// Scriptlet code (to run before the page's own scripts).
    pub script: Option<String>,
}

#[derive(Default)]
pub struct WebFilter {
    engine: RwLock<Option<Arc<Engine>>>,
    info: Mutex<WebFilterInfo>,
}

impl WebFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn info(&self) -> WebFilterInfo {
        self.info.lock().map(|i| i.clone()).unwrap_or_default()
    }

    pub fn is_loaded(&self) -> bool {
        self.engine.read().map(|e| e.is_some()).unwrap_or(false)
    }

    fn engine(&self) -> Option<Arc<Engine>> {
        self.engine.read().ok().and_then(|e| e.clone())
    }

    /// Rebuilds the engine from the enabled web / custom lists cached in `dir`, the custom
    /// rules and the resource library at `resources`.
    pub fn load(&self, config: &Config, dir: &Path, resources: &Path) {
        let updated = std::fs::metadata(resources)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.load_with(
            config,
            dir,
            crate::web_resources::load_cached(resources),
            updated,
        );
    }

    /// `load` with the resource library given (`resources_updated`: its age, for the WebUI).
    pub fn load_with(
        &self,
        config: &Config,
        dir: &Path,
        library: Vec<Resource>,
        resources_updated: u64,
    ) {
        let started = std::time::Instant::now();
        let mut set = FilterSet::new(false);
        let mut lists = 0usize;
        let mut rules = 0usize;
        for list in config
            .filter_lists
            .iter()
            .filter(|l| l.enabled && is_web_list(l))
        {
            let path = crate::filter::list_cache_path(dir, &list.name);
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            rules += count_rules(&text);
            lists += 1;
            set.add_filter_list(
                text,
                ParseOptions {
                    permissions: list_permission(list),
                    ..Default::default()
                },
            );
        }
        let user = user_rules(config);
        if !user.is_empty() {
            rules += count_rules(&user);
            set.add_filter_list(user, ParseOptions::default());
        }
        let next = if lists == 0 && rules == 0 {
            None
        } else {
            let mut engine = Engine::new_with_filter_set(set);
            let n = library.len();
            engine.use_resources(library);
            Some((Arc::new(engine), n))
        };
        let info = WebFilterInfo {
            loaded: next.is_some(),
            lists,
            rules,
            resources: next.as_ref().map(|n| n.1).unwrap_or(0),
            build_ms: started.elapsed().as_millis() as u64,
            resources_updated,
        };
        // Swap, then drop the old engine outside the lock.
        let old = match self.engine.write() {
            Ok(mut g) => std::mem::replace(&mut *g, next.map(|n| n.0)),
            Err(_) => None,
        };
        drop(old);
        if let Ok(mut i) = self.info.lock() {
            *i = info;
        }
    }

    /// Network decision for `url`, requested by the page at `source_url`. `request_type` is
    /// one of the engine's types (see `request_type`).
    pub fn check_request(
        &self,
        url: &str,
        source_url: &str,
        request_type: &str,
        method: &str,
    ) -> NetDecision {
        let Some(engine) = self.engine() else {
            return NetDecision::Allow;
        };
        let Ok(req) = Request::new(url, source_url, request_type, method) else {
            return NetDecision::Allow;
        };
        let res = engine.check_network_request(&req);
        if !res.should_block() {
            return NetDecision::Allow;
        }
        NetDecision::Block(res.redirect.as_deref().and_then(parse_data_url))
    }

    /// Stylesheet and scriptlets for the HTML page at `page_url` with markup `html`.
    /// `scripts` / `styles` say which parts the page may get (CSP, sign-in pages).
    pub fn page_payload(
        &self,
        page_url: &str,
        html: &[u8],
        scripts: bool,
        styles: bool,
    ) -> PagePayload {
        let Some(engine) = self.engine() else {
            return PagePayload::default();
        };
        if !scripts && !styles {
            return PagePayload::default();
        }
        let res = engine.url_cosmetic_resources(page_url);
        let script = if scripts && !res.injected_script.trim().is_empty() {
            Some(res.injected_script)
        } else {
            None
        };
        let css = if styles {
            let mut selectors: Vec<String> = res.hide_selectors.into_iter().collect();
            if !res.generichide {
                let (classes, ids) = page_classes_and_ids(html);
                selectors.extend(engine.hidden_class_id_selectors(&classes, &ids, &res.exceptions));
            }
            let mut styled: Vec<String> = Vec::new();
            for p in &res.procedural_actions {
                match procedural_to_css(p) {
                    Some(CssRule::Hide(s)) => selectors.push(s),
                    Some(CssRule::Style(r)) => styled.push(r),
                    None => {}
                }
            }
            build_css(selectors, styled)
        } else {
            None
        };
        PagePayload { css, script }
    }
}

/// The user's own rules for this engine: every block rule, plus the allow-list lines that are
/// exceptions in filter syntax (`@@…`, `#@#…`). A `site##+js(…)` (or `site##sel`) line in the
/// allow list turns that rule off for the site (`site#@#+js(…)`). Plain domains in the allow
/// list are handled before this engine is asked (the site is skipped entirely).
fn user_rules(config: &Config) -> String {
    let mut out = String::new();
    for r in &config.custom_block {
        let r = r.trim();
        if !r.is_empty() {
            out.push_str(r);
            out.push('\n');
        }
    }
    for r in &config.custom_allow {
        if let Some(rule) = allow_line_rule(r) {
            out.push_str(&rule);
            out.push('\n');
        }
    }
    out
}

/// The engine rule for one line of the user's allow list, if it has one.
fn allow_line_rule(r: &str) -> Option<String> {
    let r = r.trim();
    if r.is_empty() || r.starts_with('!') {
        return None;
    }
    if r.starts_with("@@")
        || r.contains("#@#")
        || r.contains("#@%#")
        || r.contains("#@$#")
        || r.contains("#@?#")
    {
        Some(r.to_string())
    } else if let Some((sites, rest)) = r.split_once("##") {
        if !sites.trim().is_empty() && !rest.trim().is_empty() {
            Some(format!("{sites}#@#{rest}"))
        } else {
            None
        }
    } else {
        None
    }
}

/// True when this engine can parse a line of the user's block list (`allow == false`) or
/// allow list.
pub fn user_rule_recognised(line: &str, allow: bool) -> bool {
    let rule = if allow {
        match allow_line_rule(line) {
            Some(r) => r,
            None => return false,
        }
    } else {
        line.trim().to_string()
    };
    adblock::lists::parse_filter(&rule, false, ParseOptions::default()).is_ok()
}

fn count_rules(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('['))
        .count()
}

/// Engine request type for a request with `Sec-Fetch-Dest: dest` (or none) and `url`.
pub fn request_type(sec_fetch_dest: Option<&str>, url: &str) -> &'static str {
    match sec_fetch_dest
        .map(|d| d.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("document") => "document",
        Some("iframe") | Some("frame") | Some("fencedframe") => "subdocument",
        Some("script")
        | Some("worker")
        | Some("sharedworker")
        | Some("serviceworker")
        | Some("audioworklet")
        | Some("paintworklet") => "script",
        Some("style") => "stylesheet",
        Some("image") => "image",
        Some("font") => "font",
        Some("audio") | Some("video") | Some("track") => "media",
        Some("object") | Some("embed") => "object",
        Some("empty") => "xmlhttprequest",
        Some(_) => "other",
        None => {
            let path = url
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let ext = path
                .rsplit('/')
                .next()
                .and_then(|f| f.rsplit_once('.'))
                .map(|(_, e)| e);
            match ext {
                Some("js") | Some("mjs") => "script",
                Some("css") => "stylesheet",
                Some("png") | Some("jpg") | Some("jpeg") | Some("gif") | Some("webp")
                | Some("svg") | Some("ico") | Some("avif") => "image",
                Some("woff") | Some("woff2") | Some("ttf") | Some("otf") => "font",
                Some("mp4") | Some("webm") | Some("mp3") | Some("m4a") | Some("ogg") => "media",
                _ => "other",
            }
        }
    }
}

/// `data:<mime>;base64,<data>` -> body.
fn parse_data_url(s: &str) -> Option<Redirect> {
    let rest = s.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    let mime = meta.strip_suffix(";base64")?;
    let body = base64::engine::general_purpose::STANDARD
        .decode(data)
        .ok()?;
    let mime = if mime.is_empty() {
        "application/octet-stream"
    } else {
        mime
    };
    if !mime.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return None;
    }
    Some(Redirect {
        mime: mime.to_string(),
        body,
    })
}

enum CssRule {
    Hide(String),
    Style(String),
}

/// A procedural filter that plain CSS can express: a single CSS selector, hidden, removed
/// (hidden) or restyled. Filters with procedural operators are not applied.
fn procedural_to_css(json: &str) -> Option<CssRule> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let sel = v.get("selector")?.as_array()?;
    if sel.len() != 1 || sel[0].get("type")?.as_str()? != "css-selector" {
        return None;
    }
    let selector = sel[0].get("arg")?.as_str()?.trim().to_string();
    if selector.is_empty() || !is_plain_css_selector(&selector) {
        return None;
    }
    match v.get("action") {
        None | Some(serde_json::Value::Null) => Some(CssRule::Hide(selector)),
        Some(a) => match a.get("type")?.as_str()? {
            "remove" => Some(CssRule::Hide(selector)),
            "style" => {
                let decl = a.get("arg")?.as_str()?.trim();
                if decl.is_empty() || !is_safe_css(decl) {
                    return None;
                }
                Some(CssRule::Style(format!("{}{{{}}}", selector, decl)))
            }
            _ => None,
        },
    }
}

/// No way to close the rule early or leave the `<style>` element.
fn is_safe_css(s: &str) -> bool {
    !s.contains(['{', '}', '<'])
}

/// Procedural operators that are not CSS; a hiding rule using one is not applied (the
/// engine is built without CSS validation, so such rules can arrive as plain selectors).
const PROCEDURAL_OPERATORS: &[&str] = &[
    ":has-text(",
    ":-abp-contains(",
    ":-abp-has(",
    ":contains(",
    ":matches-attr(",
    ":matches-css(",
    ":matches-css-before(",
    ":matches-css-after(",
    ":matches-media(",
    ":matches-path(",
    ":matches-prop(",
    ":min-text-length(",
    ":nth-ancestor(",
    ":others(",
    ":remove(",
    ":remove-attr(",
    ":remove-class(",
    ":shadow(",
    ":upward(",
    ":watch-attr(",
    ":xpath(",
    ":if(",
    ":if-not(",
    ":-abp-properties(",
    ":style(",
];

fn is_plain_css_selector(s: &str) -> bool {
    is_safe_css(s) && !PROCEDURAL_OPERATORS.iter().any(|op| s.contains(op))
}

/// One rule per selector, so an invalid selector only drops its own rule.
fn build_css(mut selectors: Vec<String>, styled: Vec<String>) -> Option<String> {
    selectors.sort_unstable();
    selectors.dedup();
    let mut out = String::new();
    for s in selectors {
        let s = s.trim();
        if s.is_empty() || !is_plain_css_selector(s) {
            continue;
        }
        if out.len() + s.len() + 32 > MAX_PAGE_CSS_BYTES {
            break;
        }
        out.push_str(s);
        out.push_str("{display:none!important}\n");
    }
    for r in styled {
        if out.len() + r.len() + 1 > MAX_PAGE_CSS_BYTES {
            break;
        }
        out.push_str(&r);
        out.push('\n');
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// `class` and `id` attribute values in `html` (bounded).
fn page_classes_and_ids(html: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut classes: HashSet<String> = HashSet::new();
    let mut ids: HashSet<String> = HashSet::new();
    let mut i = 0;
    let n = html.len();
    while i + 3 < n && classes.len() + ids.len() < MAX_PAGE_TOKENS {
        let is_class = html[i..].len() >= 5 && html[i..i + 5].eq_ignore_ascii_case(b"class");
        let is_id = html[i..i + 2].eq_ignore_ascii_case(b"id");
        let name_len = if is_class {
            5
        } else if is_id {
            2
        } else {
            0
        };
        let before_ok = i > 0 && matches!(html[i - 1], b' ' | b'\n' | b'\t' | b'\r' | b'"' | b'\'');
        if name_len == 0 || !before_ok {
            i += 1;
            continue;
        }
        let mut j = i + name_len;
        while j < n && html[j] == b' ' {
            j += 1;
        }
        if j >= n || html[j] != b'=' {
            i += 1;
            continue;
        }
        j += 1;
        while j < n && html[j] == b' ' {
            j += 1;
        }
        if j >= n {
            break;
        }
        let (start, end) = match html[j] {
            q @ (b'"' | b'\'') => {
                let s = j + 1;
                let e = html[s..]
                    .iter()
                    .position(|&c| c == q)
                    .map(|p| s + p)
                    .unwrap_or(n);
                (s, e)
            }
            _ => {
                let s = j;
                let e = html[s..]
                    .iter()
                    .position(|&c| matches!(c, b' ' | b'>' | b'\n' | b'\t' | b'\r'))
                    .map(|p| s + p)
                    .unwrap_or(n);
                (s, e)
            }
        };
        if end - start <= 4096 {
            if let Ok(v) = std::str::from_utf8(&html[start..end]) {
                if is_class {
                    for c in v.split_ascii_whitespace() {
                        if c.len() <= 128 {
                            classes.insert(c.to_string());
                        }
                    }
                } else {
                    let v = v.trim();
                    if !v.is_empty() && v.len() <= 128 && !v.contains(char::is_whitespace) {
                        ids.insert(v.to_string());
                    }
                }
            }
        }
        i = end.max(i + 1);
    }
    (classes.into_iter().collect(), ids.into_iter().collect())
}

/// Script text that is safe inside an inline `<script>` element: it can neither end the
/// element early (`</script` in any letter case) nor switch the HTML parser into its "double
/// escaped" script state (`<!--`), which would swallow the rest of the page.
pub fn escape_inline_script(code: &str) -> String {
    let mut safe = String::with_capacity(code.len() + 16);
    push_escaped_inline_script(&mut safe, code);
    safe
}

/// [`escape_inline_script`] written straight into `out` (no extra copy of the code).
pub fn push_escaped_inline_script(out: &mut String, code: &str) {
    let mut rest = code;
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail
            .as_bytes()
            .get(1..8)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"/script"))
        {
            out.push_str("<\\/");
            rest = &tail[2..];
        } else if let Some(r) = tail.strip_prefix("<!--") {
            out.push_str("<\\!--");
            rest = r;
        } else {
            out.push('<');
            rest = &tail[1..];
        }
    }
    out.push_str(rest);
}

/// Wraps scriptlet code in a `<script>` element (without nonce; the caller adds it); the code
/// is escaped with [`escape_inline_script`].
pub fn script_tag(code: &str) -> String {
    let safe = escape_inline_script(code);
    // uBlock Origin's scriptlets (their `safeSelf` helper) read a `scriptletGlobals` object that
    // the injecting extension defines; an empty one is what they expect without logging. It sits
    // in an outer scope so the library may still declare its own.
    format!(
        "<script data-ihateads=\"scriptlets\">(function(){{var scriptletGlobals={{}};(function(){{\n{}\n}})();}})();</script>",
        safe
    )
}

/// A tiny resource library for tests: `set-flag(name)` (`function setFlag(name) { window[name] = true; }`)
/// and `noop.js`.
#[cfg(test)]
pub fn test_library() -> Vec<Resource> {
    serde_json::from_str(
        r#"[{"name":"set-flag.js","aliases":["set-flag"],"kind":{"mime":"application/javascript"},
             "content":"ZnVuY3Rpb24gc2V0RmxhZyhuYW1lKSB7IHdpbmRvd1tuYW1lXSA9IHRydWU7IH0="},
            {"name":"noop.js","aliases":["noopjs"],"kind":{"mime":"application/javascript"},
             "content":"KGZ1bmN0aW9uKCl7fSkoKTs="}]"#,
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_script_escape_handles_close_tag_and_comment_open() {
        let code = "var s='<!--<script>';var e='</SCRIPT>';a<b;";
        let safe = escape_inline_script(code);
        assert_eq!(safe, "var s='<\\!--<script>';var e='<\\/SCRIPT>';a<b;");
        assert!(!safe.contains("<!--"));
        assert!(!safe.to_ascii_lowercase().contains("</script"));
        assert_eq!(escape_inline_script("\u{20ac}<"), "\u{20ac}<");
    }

    fn engine_with(rules: &str) -> WebFilter {
        let w = WebFilter::new();
        let mut set = FilterSet::new(false);
        set.add_filter_list(
            rules.to_string(),
            ParseOptions {
                permissions: PermissionMask::from_bits(crate::web_resources::TRUSTED_PERMISSION),
                ..Default::default()
            },
        );
        let mut e = Engine::new_with_filter_set(set);
        e.use_resources(test_library());
        *w.engine.write().unwrap() = Some(Arc::new(e));
        w
    }

    #[test]
    fn v131_network_rules_block_with_type_and_party() {
        let w = engine_with(
            "||ads.example^$third-party\n/banner/*$image\n||cdn.example/lib.js$script,redirect=noop.js\n@@||ads.example/ok^\n",
        );
        let b = |u: &str, s: &str, t: &str| w.check_request(u, s, t, "GET");
        assert!(matches!(
            b("https://ads.example/x.js", "https://news.site/", "script"),
            NetDecision::Block(_)
        ));
        assert_eq!(
            b("https://ads.example/x.js", "https://ads.example/", "script"),
            NetDecision::Allow
        );
        assert_eq!(
            b("https://ads.example/ok", "https://news.site/", "script"),
            NetDecision::Allow
        );
        assert!(matches!(
            b(
                "https://news.site/banner/a.png",
                "https://news.site/",
                "image"
            ),
            NetDecision::Block(_)
        ));
        assert_eq!(
            b(
                "https://news.site/banner/a.js",
                "https://news.site/",
                "script"
            ),
            NetDecision::Allow
        );
        match b("https://cdn.example/lib.js", "https://news.site/", "script") {
            NetDecision::Block(Some(r)) => {
                assert_eq!(r.mime, "application/javascript");
                assert_eq!(r.body, b"(function(){})();");
            }
            other => panic!("{:?}", other),
        }
    }

    #[test]
    fn v131_page_payload_has_css_generic_and_scriptlets() {
        let w = engine_with(
            "news.site##.promo\n##.ad-box\nnews.site##+js(set-flag, adsOff)\nnews.site##.top:style(margin-top: 0 !important)\nnews.site##.x:has-text(Sponsored)\nother.site#@#.ad-box\n",
        );
        let html = br#"<html><body><div class="ad-box big"></div><p id=main></p></body></html>"#;
        let p = w.page_payload("https://news.site/a", html, true, true);
        let css = p.css.unwrap();
        assert!(css.contains(".promo{display:none!important}"), "{}", css);
        assert!(css.contains(".ad-box{display:none!important}"), "{}", css);
        assert!(css.contains(".top{margin-top: 0 !important}"), "{}", css);
        assert!(!css.contains("has-text"), "{}", css);
        let js = p.script.unwrap();
        assert!(
            js.contains("function setFlag(name)") && js.contains("setFlag(\"adsOff\")"),
            "{}",
            js
        );
        // Exception for the generic rule on another site; no scriptlets there.
        let o = w.page_payload("https://other.site/", html, true, true);
        assert!(!o.css.unwrap_or_default().contains(".ad-box"));
        assert!(o.script.is_none());
        // Scripts not allowed (CSP / sign-in page): CSS only.
        let n = w.page_payload("https://news.site/a", html, false, true);
        assert!(n.script.is_none() && n.css.is_some());
    }

    #[test]
    fn v131_user_rules_and_allow_list_exceptions() {
        let c = Config {
            custom_block: vec!["news.site##.mine".into(), "||track.example^".into()],
            custom_allow: vec![
                "example.org".into(),
                "news.site##+js(set-flag, adsOff)".into(),
                "@@||cdn.example^".into(),
            ],
            ..Config::default()
        };
        let u = user_rules(&c);
        assert!(u.contains("news.site##.mine\n"));
        assert!(u.contains("||track.example^\n"));
        assert!(u.contains("news.site#@#+js(set-flag, adsOff)\n"));
        assert!(u.contains("@@||cdn.example^\n"));
        assert!(!u.contains("example.org"));
    }

    #[test]
    fn v131_engine_reads_web_and_custom_lists_but_not_dns_lists() {
        let dir = std::env::temp_dir().join(format!("iha-web-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mk = |name: &str, cat: &str, body: &str| {
            std::fs::write(crate::filter::list_cache_path(&dir, name), body).unwrap();
            FilterList {
                name: name.into(),
                url: format!("https://lists.example/{}.txt", name),
                enabled: true,
                category: cat.into(),
                last_updated: 1,
                rule_count: 0,
            }
        };
        let mut c = Config {
            filter_lists: vec![
                mk(
                    "weblist",
                    "web",
                    "||webads.example^\nnews.site##+js(set-flag, x)\n",
                ),
                mk("mine", "custom", "||mine.example^\n"),
                mk("dnslist", "dns", "||dnsonly.example^\n"),
            ],
            ..Config::default()
        };
        let w = WebFilter::new();
        w.load_with(&c, &dir, test_library(), 0);
        let b = |u: &str| {
            w.check_request(u, "https://news.site/", "script", "GET") != NetDecision::Allow
        };
        assert!(b("https://webads.example/a.js"));
        assert!(b("https://mine.example/a.js"));
        assert!(!b("https://dnsonly.example/a.js"));
        let info = w.info();
        assert!(info.loaded);
        assert_eq!((info.lists, info.rules, info.resources), (2, 3, 2));
        // A list that is not a built-in preset gets no trusted permission; the scriptlet
        // here needs none, so it runs.
        assert!(w
            .page_payload("https://news.site/", b"", true, true)
            .script
            .is_some());
        // Nothing enabled: no engine.
        c.filter_lists.clear();
        w.load_with(&c, &dir, test_library(), 0);
        assert!(!w.is_loaded());
        assert_eq!(
            w.check_request(
                "https://webads.example/a.js",
                "https://news.site/",
                "script",
                "GET"
            ),
            NetDecision::Allow
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn v131_request_types_and_data_urls() {
        assert_eq!(request_type(Some("document"), "/"), "document");
        assert_eq!(request_type(Some("iframe"), "/"), "subdocument");
        assert_eq!(request_type(Some("empty"), "/api"), "xmlhttprequest");
        assert_eq!(request_type(None, "/a/b.js?x=1"), "script");
        assert_eq!(request_type(None, "/a/b"), "other");
        let r = parse_data_url("data:image/gif;base64,R0lGODlh").unwrap();
        assert_eq!(r.mime, "image/gif");
        assert!(parse_data_url("data:text/html,<b>").is_none());
    }

    #[test]
    fn v131_class_and_id_tokens_are_read_from_markup() {
        let (c, i) = page_classes_and_ids(
            br#"<div class="a  b" id='x'><span class=c>valid</span><p data-class="no"></p></div>"#,
        );
        let c: HashSet<_> = c.into_iter().collect();
        assert!(c.contains("a") && c.contains("b") && c.contains("c"));
        assert!(!c.contains("no"));
        assert_eq!(i, vec!["x".to_string()]);
    }

    #[test]
    fn v131_script_tag_cannot_be_closed_early() {
        let t = script_tag("var s='</script><b>';");
        assert!(t.contains("var scriptletGlobals={};"), "{}", t);
        assert!(!t[..t.len() - 9].contains("</script"));
        assert!(t.starts_with("<script data-ihateads=\"scriptlets\">"));
    }

    #[test]
    fn script_tag_escapes_any_case_close_and_comment_open() {
        let t = script_tag("a(\"</ScRiPt><img src=x>\"); b(\"<!--<script>\"); c(1<2);");
        let inner = &t[..t.len() - "</script>".len()];
        assert!(!inner.to_ascii_lowercase().contains("</script"), "{t}");
        assert!(!inner.contains("<!--"), "{t}");
        assert!(t.contains("<\\/ScRiPt>"), "{t}");
        assert!(t.contains("c(1<2)"), "{t}");
    }

    #[test]
    fn v131_css_rules_are_one_per_selector_and_safe() {
        let css = build_css(
            vec![
                ".b".into(),
                ".a".into(),
                ".a".into(),
                "x}</style><script>".into(),
            ],
            vec![],
        )
        .unwrap();
        assert_eq!(
            css,
            ".a{display:none!important}\n.b{display:none!important}\n"
        );
    }
}

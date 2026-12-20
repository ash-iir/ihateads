//! Scriptlet rules for the HTTPS cosmetic engine: `example.com##+js(name, args...)`,
//! `example.com#%#//scriptlet('name', 'args'...)` and their exceptions (`#@#+js(...)`,
//! `#@%#//scriptlet(...)`, `example.com#@#+js()` = no scriptlets on that site).
//!
//! Rules are parsed while the filter lists load (`parse_rule` + `ScriptletStore::add`), every
//! distinct call is stored once and sites keep only indices into that table. For an HTML page,
//! `ScriptletStore::select` builds the call list for the host and `script_tag` wraps it together
//! with the page-side library (`src/scriptlets.js`) into one inline `<script>`.

use std::collections::{HashMap, HashSet};

/// Page-side library: a function expression that takes the list of calls.
const LIBRARY: &str = include_str!("scriptlets.js");

/// Most scriptlet calls / bytes of call data injected into one page.
const MAX_CALLS_PER_PAGE: usize = 64;
const MAX_CALL_BYTES_PER_PAGE: usize = 32 * 1024;
/// Longest accepted rule body and most arguments per call.
const MAX_BODY_BYTES: usize = 2048;
const MAX_ARGS: usize = 10;

/// What a scriptlet rule asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum ScriptletBody {
    /// One supported call: canonical name followed by the arguments.
    Call(Vec<String>),
    /// Empty body (`#@#+js()`): no scriptlets at all on the listed sites.
    DisableAll,
    /// Scriptlet syntax with an unknown name or a malformed body: ignored.
    Ignored,
}

/// One parsed scriptlet rule.
#[derive(Debug, PartialEq, Eq)]
pub struct ScriptletRule<'a> {
    /// The raw domain list before the marker (may be empty).
    pub domains: &'a str,
    pub exception: bool,
    pub body: ScriptletBody,
}

/// Recognises scriptlet syntax in a filter line. `None`: not a scriptlet rule.
pub fn parse_rule(line: &str) -> Option<ScriptletRule<'_>> {
    // (marker, exception, quoted-call dialect)
    const MARKERS: [(&str, bool, bool); 6] = [
        ("#@#+js(", true, false),
        ("##+js(", false, false),
        ("#@#script:inject(", true, false),
        ("##script:inject(", false, false),
        ("#@%#//scriptlet(", true, true),
        ("#%#//scriptlet(", false, true),
    ];
    for (marker, exception, quoted_dialect) in MARKERS {
        if let Some(pos) = line.find(marker) {
            return Some(ScriptletRule {
                domains: &line[..pos],
                exception,
                body: parse_body(&line[pos + marker.len()..], quoted_dialect),
            });
        }
    }
    None
}

fn parse_body(rest: &str, quoted_dialect: bool) -> ScriptletBody {
    let Some(inner) = rest.trim_end().strip_suffix(')') else {
        return ScriptletBody::Ignored;
    };
    if inner.len() > MAX_BODY_BYTES {
        return ScriptletBody::Ignored;
    }
    let Some(args) = split_args(inner) else {
        return ScriptletBody::Ignored;
    };
    let Some(raw_name) = args.first() else {
        return ScriptletBody::DisableAll;
    };
    if args.len() > MAX_ARGS + 1 {
        return ScriptletBody::Ignored;
    }
    let Some(name) = canonical_name(raw_name) else {
        return ScriptletBody::Ignored;
    };
    let native_fetch = quoted_dialect && raw_name.trim().eq_ignore_ascii_case("prevent-fetch");
    let mut call = Vec::with_capacity(args.len() + 1);
    call.push(name.to_string());
    call.extend(args.into_iter().skip(1));
    // In the quoted-call syntax `prevent-fetch` answers with `{}` unless a body is given.
    if native_fetch && call.len() == 2 {
        call.push("emptyObj".to_string());
    }
    ScriptletBody::Call(call)
}

/// Splits `a, 'b, c', "d"` into arguments. Quoted arguments keep everything up to the matching
/// quote (`\'` escapes it); unquoted ones end at a comma (`\,` is a literal comma) and are
/// trimmed. Other backslashes are kept, so regular expressions pass through unchanged.
/// `None` for an unterminated quote or text after a closing quote.
fn split_args(s: &str) -> Option<Vec<String>> {
    let v: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    loop {
        while i < v.len() && v[i].is_whitespace() {
            i += 1;
        }
        if i >= v.len() {
            break;
        }
        let q = v[i];
        let mut arg = String::new();
        if q == '\'' || q == '"' || q == '`' {
            i += 1;
            let mut closed = false;
            while i < v.len() {
                let c = v[i];
                i += 1;
                if c == '\\' && i < v.len() && v[i] == q {
                    arg.push(q);
                    i += 1;
                } else if c == q {
                    closed = true;
                    break;
                } else {
                    arg.push(c);
                }
            }
            if !closed {
                return None;
            }
            out.push(arg);
            while i < v.len() && v[i].is_whitespace() {
                i += 1;
            }
            if i >= v.len() {
                break;
            }
            if v[i] != ',' {
                return None;
            }
            i += 1;
        } else {
            let mut more = false;
            while i < v.len() {
                let c = v[i];
                i += 1;
                if c == '\\' && i < v.len() && v[i] == ',' {
                    arg.push(',');
                    i += 1;
                } else if c == ',' {
                    more = true;
                    break;
                } else {
                    arg.push(c);
                }
            }
            out.push(arg.trim_end().to_string());
            if !more {
                break;
            }
        }
    }
    Some(out)
}

/// Maps the short and long names a list may use (optionally `.js`, `ubo-` / `abp-` prefixed,
/// any case) to the name the page-side library knows. `None` for unsupported scriptlets.
pub fn canonical_name(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    let n = lower.strip_suffix(".js").unwrap_or(&lower);
    let n = n
        .strip_prefix("ubo-")
        .or_else(|| n.strip_prefix("abp-"))
        .unwrap_or(n);
    Some(match n {
        "abort-on-property-read" | "aopr" => "abort-on-property-read",
        "abort-on-property-write" | "aopw" => "abort-on-property-write",
        "abort-current-inline-script" | "acis" => "abort-current-inline-script",
        "abort-current-script" | "acs" => "abort-current-script",
        "set-constant" | "set" => "set-constant",
        "json-prune" => "json-prune",
        "no-settimeout-if" | "nostif" | "settimeout-defuser" | "prevent-settimeout" => {
            "prevent-setTimeout"
        }
        "no-setinterval-if" | "nosiif" | "setinterval-defuser" | "prevent-setinterval" => {
            "prevent-setInterval"
        }
        "addeventlistener-defuser" | "aeld" | "prevent-addeventlistener" => {
            "prevent-addEventListener"
        }
        "no-fetch-if" | "prevent-fetch" => "prevent-fetch",
        "no-xhr-if" | "prevent-xhr" => "prevent-xhr",
        "remove-attr" | "ra" => "remove-attr",
        "remove-class" | "rc" => "remove-class",
        _ => return None,
    })
}

/// A call as a JSON array that is safe inside an inline `<script>` (no `<`, `>` or `&`).
fn call_json(call: &[String]) -> Option<String> {
    let json = serde_json::to_string(call).ok()?;
    Some(
        json.replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('&', "\\u0026"),
    )
}

fn push_unique(v: &mut Vec<u32>, i: u32) {
    if !v.contains(&i) {
        v.push(i);
    }
}

/// All scriptlet rules of the loaded lists.
#[derive(Default)]
pub struct ScriptletStore {
    /// Every distinct call once, as its JSON array.
    calls: Vec<Box<str>>,
    /// Call -> index while loading; dropped by `finalize`.
    index: HashMap<Box<str>, u32>,
    /// Site -> calls to run there.
    by_domain: HashMap<String, Vec<u32>>,
    /// Site -> calls not to run there (`site#@#+js(...)`, `~site` in a rule's domain list).
    except: HashMap<String, Vec<u32>>,
    /// Calls disabled everywhere (`#@#+js(...)` without domains).
    generic_except: HashSet<u32>,
    /// Sites with no scriptlets at all (`site#@#+js()`).
    disabled: HashSet<String>,
    /// `#@#+js()` without domains.
    disabled_everywhere: bool,
}

impl ScriptletStore {
    fn intern(&mut self, call: &[String]) -> Option<u32> {
        let json = call_json(call)?;
        if let Some(&i) = self.index.get(json.as_str()) {
            return Some(i);
        }
        let i = u32::try_from(self.calls.len()).ok()?;
        let key: Box<str> = json.into_boxed_str();
        self.index.insert(key.clone(), i);
        self.calls.push(key);
        Some(i)
    }

    /// Stores one rule. Returns `true` when its domain list uses an entity (`example.*`).
    pub fn add(&mut self, rule: ScriptletRule<'_>) -> bool {
        let generic = rule.domains.trim().is_empty();
        let mut entity = false;
        let mut pos: Vec<String> = Vec::new();
        let mut neg: Vec<String> = Vec::new();
        for d in rule.domains.split(',') {
            let d = d.trim();
            let (negated, d) = match d.strip_prefix('~') {
                Some(n) => (true, n),
                None => (false, d),
            };
            let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if d.is_empty() || d.contains(|c: char| c.is_whitespace() || c == '/' || c == '$') {
                continue;
            }
            entity |= d.ends_with(".*");
            if negated {
                neg.push(d);
            } else {
                pos.push(d);
            }
        }
        match rule.body {
            ScriptletBody::Ignored => return false,
            ScriptletBody::DisableAll => {
                if !rule.exception {
                    return false;
                }
                if generic {
                    self.disabled_everywhere = true;
                }
                self.disabled.extend(pos);
            }
            ScriptletBody::Call(call) => {
                if rule.exception {
                    if !generic && pos.is_empty() {
                        return false;
                    }
                    let Some(i) = self.intern(&call) else { return false };
                    if generic {
                        self.generic_except.insert(i);
                    }
                    for d in pos {
                        push_unique(self.except.entry(d).or_default(), i);
                    }
                } else {
                    // Scriptlets without a site to run on are not applied anywhere.
                    if pos.is_empty() {
                        return false;
                    }
                    let Some(i) = self.intern(&call) else { return false };
                    for d in pos {
                        push_unique(self.by_domain.entry(d).or_default(), i);
                    }
                    for d in neg {
                        push_unique(self.except.entry(d).or_default(), i);
                    }
                }
            }
        }
        entity
    }

    /// Drops the loading index and spare capacity.
    pub fn finalize(&mut self) {
        self.index = HashMap::new();
        self.calls.shrink_to_fit();
        for v in self.by_domain.values_mut() {
            v.shrink_to_fit();
        }
        self.by_domain.shrink_to_fit();
        for v in self.except.values_mut() {
            v.shrink_to_fit();
        }
        self.except.shrink_to_fit();
        self.generic_except.shrink_to_fit();
        self.disabled.shrink_to_fit();
    }

    /// Number of (site, call) rules.
    pub fn len(&self) -> usize {
        self.by_domain.values().map(|v| v.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_domain.is_empty()
    }

    /// The JSON array of calls for a host, given the keys its rules can be stored under (the
    /// host, its parents and entity forms), or `None` when nothing applies.
    pub fn select(&self, keys: &[String]) -> Option<String> {
        if self.by_domain.is_empty() || self.disabled_everywhere {
            return None;
        }
        if keys.iter().any(|k| self.disabled.contains(k.as_str())) {
            return None;
        }
        let mut except: Vec<u32> = Vec::new();
        for k in keys {
            if let Some(v) = self.except.get(k.as_str()) {
                except.extend_from_slice(v);
            }
        }
        let mut picked: Vec<u32> = Vec::new();
        let mut bytes = 2usize;
        'keys: for k in keys {
            let Some(v) = self.by_domain.get(k.as_str()) else {
                continue;
            };
            for &i in v {
                if picked.contains(&i) || except.contains(&i) || self.generic_except.contains(&i) {
                    continue;
                }
                let len = self.calls[i as usize].len() + 1;
                if picked.len() >= MAX_CALLS_PER_PAGE || bytes + len > MAX_CALL_BYTES_PER_PAGE {
                    break 'keys;
                }
                bytes += len;
                picked.push(i);
            }
        }
        if picked.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(bytes);
        out.push('[');
        for (n, &i) in picked.iter().enumerate() {
            if n > 0 {
                out.push(',');
            }
            out.push_str(&self.calls[i as usize]);
        }
        out.push(']');
        Some(out)
    }
}

/// The inline `<script>` running `calls` (from `ScriptletStore::select`) through the library.
pub fn script_tag(calls: &str) -> String {
    let mut out = String::with_capacity(LIBRARY.len() + calls.len() + 64);
    out.push_str("<script data-ihateads=\"scriptlets\">");
    out.push_str(LIBRARY);
    out.push('(');
    out.push_str(calls);
    out.push_str(");</script>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(line: &str) -> Vec<String> {
        match parse_rule(line).expect("scriptlet rule").body {
            ScriptletBody::Call(c) => c,
            other => panic!("not a call: {other:?}"),
        }
    }

    fn store(rules: &str) -> ScriptletStore {
        let mut s = ScriptletStore::default();
        for l in rules.lines() {
            if let Some(r) = parse_rule(l.trim()) {
                s.add(r);
            }
        }
        s.finalize();
        s
    }

    fn keys(host: &str) -> Vec<String> {
        let mut out = vec![host.to_string()];
        let mut rest = host;
        while let Some(p) = rest.find('.') {
            rest = &rest[p + 1..];
            out.push(rest.to_string());
        }
        out
    }

    #[test]
    fn parses_short_and_long_names_and_both_syntaxes() {
        assert_eq!(call("example.com##+js(aopr, adblock)"), ["abort-on-property-read", "adblock"]);
        assert_eq!(
            call("example.com##+js(set-constant.js, ads.enabled, false)"),
            ["set-constant", "ads.enabled", "false"]
        );
        assert_eq!(
            call("example.com#%#//scriptlet('set-constant', 'a.b', 'noopFunc')"),
            ["set-constant", "a.b", "noopFunc"]
        );
        assert_eq!(
            call("example.com#%#//scriptlet(\"ubo-nostif.js\", \"adblock\", '3000')"),
            ["prevent-setTimeout", "adblock", "3000"]
        );
        assert_eq!(call("example.com##+js(aeld, scroll)"), ["prevent-addEventListener", "scroll"]);
        assert_eq!(call("example.com##+js(No-SetInterval-If, ads)"), ["prevent-setInterval", "ads"]);
        assert_eq!(call("example.com##script:inject(acis.js, Math, /ad/)"), [
            "abort-current-inline-script",
            "Math",
            "/ad/"
        ]);
        assert_eq!(call("example.com##+js(ra, onclick|href, a.ad)"), ["remove-attr", "onclick|href", "a.ad"]);
        assert_eq!(call("example.com##+js(rc, blur, body)"), ["remove-class", "blur", "body"]);
        assert_eq!(call("example.com##+js(no-xhr-if, ads.js)"), ["prevent-xhr", "ads.js"]);
        assert_eq!(call("example.com##+js(json-prune, a.[].ad b)"), ["json-prune", "a.[].ad b"]);
        // The quoted dialect's prevent-fetch answers `{}` by default, the short dialect ''.
        assert_eq!(
            call("example.com#%#//scriptlet('prevent-fetch', 'pagead2')"),
            ["prevent-fetch", "pagead2", "emptyObj"]
        );
        assert_eq!(call("example.com##+js(no-fetch-if, pagead2)"), ["prevent-fetch", "pagead2"]);
    }

    #[test]
    fn argument_escapes_quotes_and_regexes() {
        assert_eq!(call(r"a.com##+js(set, a\, b, 1)"), ["set-constant", "a, b", "1"]);
        assert_eq!(call("a.com##+js(set, x, '')"), ["set-constant", "x", ""]);
        assert_eq!(
            call(r"a.com##+js(acis, document.createElement, /\.ads?\(/)"),
            ["abort-current-inline-script", "document.createElement", r"/\.ads?\(/"]
        );
        assert_eq!(
            call(r"a.com#%#//scriptlet('acis', 'Math', 'it\'s, ok')"),
            ["abort-current-inline-script", "Math", "it's, ok"]
        );
        // Malformed or unknown -> recognised but ignored.
        assert_eq!(parse_rule("a.com##+js(set, 'x)").unwrap().body, ScriptletBody::Ignored);
        assert_eq!(parse_rule("a.com##+js(set, a").unwrap().body, ScriptletBody::Ignored);
        assert_eq!(parse_rule("a.com##+js(no-such-thing, a)").unwrap().body, ScriptletBody::Ignored);
        assert_eq!(parse_rule("a.com#@#+js()").unwrap().body, ScriptletBody::DisableAll);
        assert!(parse_rule("a.com##.ad").is_none());
        assert!(parse_rule("a.com#%#window.x=1").is_none());
    }

    #[test]
    fn selection_scoping_exceptions_and_dedup() {
        let s = store(
            "example.com,~www.example.com##+js(aopr, adblock)
            example.com##+js(set, ads, false)
            news.example.com##+js(set-constant, ads, false)
            other.org##+js(set, ads, false)
            ##+js(aopr, generic)
            other.org#@#+js(set, ads, false)
            example.com#@#+js(nostif, x)
            off.example.com#@#+js()",
        );
        // Same call on three sites is stored once.
        assert_eq!(s.calls.len(), 3);
        assert_eq!(s.len(), 4);
        let news = s.select(&keys("news.example.com")).unwrap();
        assert_eq!(
            news,
            r#"[["set-constant","ads","false"],["abort-on-property-read","adblock"]]"#
        );
        // ~www.example.com
        assert_eq!(s.select(&keys("www.example.com")).unwrap(), r#"[["set-constant","ads","false"]]"#);
        // Domain exception wins; generic rules never apply.
        assert!(s.select(&keys("other.org")).is_none());
        assert!(s.select(&keys("unrelated.net")).is_none());
        // `site#@#+js()` turns every scriptlet off there.
        assert!(s.select(&keys("off.example.com")).is_none());
        assert!(s.select(&keys("a.off.example.com")).is_none());

        let g = store("a.com##+js(set, x, 1)\nb.com##+js(set, x, 1)\n#@#+js(set, x, 1)");
        assert!(g.select(&keys("a.com")).is_none());
        let all_off = store("a.com##+js(set, x, 1)\n#@#+js()");
        assert!(all_off.select(&keys("a.com")).is_none());
        assert!(ScriptletStore::default().is_empty());
    }

    #[test]
    fn page_cap_and_script_safety() {
        let mut rules = String::new();
        for n in 0..(MAX_CALLS_PER_PAGE + 20) {
            rules.push_str(&format!("a.com##+js(set, v{n}, 1)\n"));
        }
        let s = store(&rules);
        let sel = s.select(&keys("a.com")).unwrap();
        assert_eq!(sel.matches("set-constant").count(), MAX_CALLS_PER_PAGE);

        let s = store("a.com##+js(acis, x, </script><b>&)");
        let sel = s.select(&keys("a.com")).unwrap();
        assert!(!sel.contains('<') && !sel.contains('>') && !sel.contains('&'));
        let tag = script_tag(&sel);
        assert!(tag.starts_with("<script data-ihateads=\"scriptlets\">"));
        assert_eq!(tag.matches("</script").count(), 1);
        assert!(!LIBRARY.contains("</") && !LIBRARY.contains("<!--"));
        let body = &tag["<script data-ihateads=\"scriptlets\">".len()..tag.len() - "</script>".len()];
        assert!(body.trim_end().ends_with(");"));
    }
}

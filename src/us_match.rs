//! Server-side `@match` / `@include` / `@exclude` check for remote userscripts.
//!
//! The wrapped script keeps its own URL guard in the page (the final word), but the
//! daemon already knows every script's patterns, so it only adds a `<script src>` to
//! pages the script can run on. Pages where no script matches get nothing.
//!
//! The check is conservative: a pattern the daemon cannot evaluate (a `/regex/`
//! include with syntax the Rust engine does not support) counts as "may match", so a
//! script is never left out of a page where the in-page guard would have run it.
//!
//! Mobile hosts: with the per-script option on, `m.example.com` and
//! `mobile.example.com` are also tested as `www.example.com` and `example.com`.

use crate::userscripts::Meta;
use regex::{Regex, RegexBuilder};

#[derive(Debug, Clone)]
enum Pat {
    Re(Regex),
    /// Could not be compiled here: decided by the in-page guard.
    Unknown,
}

impl Pat {
    fn test(&self, url: &str) -> Option<bool> {
        match self {
            Pat::Re(r) => Some(r.is_match(url)),
            Pat::Unknown => None,
        }
    }
}

/// Host part of a pattern, as a regex over a bare host name (no port).
#[derive(Debug, Clone)]
enum HostPat {
    Re(Regex),
    Unknown,
}

#[derive(Debug, Clone, Default)]
pub struct UrlRule {
    /// Runs everywhere (no include patterns, or an all-sites pattern).
    all: bool,
    inc: Vec<Pat>,
    exc: Vec<Pat>,
    inc_hosts: Vec<HostPat>,
    /// `@noframes`: never injected into iframe documents.
    pub noframes: bool,
}

fn build(src: &str) -> Pat {
    match RegexBuilder::new(src)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
    {
        Ok(r) => Pat::Re(r),
        Err(_) => Pat::Unknown,
    }
}

fn is_all_urls(g: &str) -> bool {
    let t = g.trim();
    t == "*" || t == "*://*/*" || t == "http://*/*" || t == "https://*/*" || t == "<all_urls>"
}

fn host_glob_regex(host: &str) -> Option<Regex> {
    let host = host.split(':').next().unwrap_or("");
    if host.is_empty() {
        return None;
    }
    let src = if host == "*" {
        "^[^/?#]+$".to_string()
    } else if let Some(base) = host.strip_prefix("*.") {
        format!("^(?:[^/?#.]+\\.)*{}$", regex::escape(base))
    } else {
        let mut o = String::from("^");
        for ch in host.chars() {
            if ch == '*' {
                o.push_str("[^/?#]*");
            } else {
                o.push_str(&regex::escape(&ch.to_string()));
            }
        }
        o.push('$');
        o
    };
    RegexBuilder::new(&src).case_insensitive(true).build().ok()
}

/// Host pattern of a `scheme://host/path` glob or match pattern.
fn host_pat(p: &str) -> HostPat {
    let t = p.trim();
    if t.len() > 2 && t.starts_with('/') && t.ends_with('/') {
        return HostPat::Unknown;
    }
    let rest = match t.split_once("://") {
        Some((_, r)) => r,
        // `*example.com*`-style globs: the host is somewhere in the string.
        None => return HostPat::Unknown,
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    // `*example.com` (no dot after the star) can match any suffix: let the page decide.
    if host.contains('*') && host != "*" && !host.starts_with("*.") {
        return HostPat::Unknown;
    }
    match host_glob_regex(host) {
        Some(r) => HostPat::Re(r),
        None => HostPat::Unknown,
    }
}

impl UrlRule {
    pub fn from_meta(meta: &Meta) -> UrlRule {
        let all = (meta.matches.is_empty() && meta.includes.is_empty())
            || meta.matches.iter().chain(meta.includes.iter()).any(|g| {
                let t = g.trim();
                t == "*" || t == "*://*/*" || t == "<all_urls>"
            });
        let mut inc = Vec::new();
        let mut inc_hosts = Vec::new();
        if !all {
            for g in &meta.includes {
                if is_all_urls(g) {
                    continue;
                }
                inc.push(build(&crate::userscripts::glob_to_regex(g)));
                inc_hosts.push(host_pat(g));
            }
            for g in &meta.matches {
                if is_all_urls(g) {
                    continue;
                }
                inc.push(build(&crate::userscripts::match_pattern_to_regex(g)));
                inc_hosts.push(host_pat(g));
            }
        }
        let exc = meta
            .excludes
            .iter()
            .filter(|g| !is_all_urls(g))
            .map(|g| build(&crate::userscripts::glob_to_regex(g)))
            .chain(
                meta.exclude_matches
                    .iter()
                    .filter(|g| !is_all_urls(g))
                    .map(|g| build(&crate::userscripts::match_pattern_to_regex(g))),
            )
            .collect();
        UrlRule {
            all,
            inc,
            exc,
            inc_hosts,
            noframes: meta.noframes,
        }
    }

    fn one(&self, url: &str) -> (bool, bool) {
        // (included-or-unknown, definitely-excluded)
        let included =
            self.all || self.inc.is_empty() || self.inc.iter().any(|p| p.test(url) != Some(false));
        let excluded = self.exc.iter().any(|p| p.test(url) == Some(true));
        (included, excluded)
    }

    /// May the script run on `url`? `false` only when the daemon is sure it would not.
    pub fn may_run(&self, url: &str, mobile_hosts: bool) -> bool {
        let mut cands = vec![url.to_string()];
        if mobile_hosts {
            cands.extend(mobile_alternates(url));
        }
        let mut inc = false;
        for c in &cands {
            let (i, e) = self.one(c);
            if e {
                return false;
            }
            inc |= i;
        }
        inc
    }

    /// Does one of the script's include patterns name this host (for per-site settings
    /// such as desktop mode)? All-sites scripts and patterns the daemon cannot read
    /// do not count, so a site-wide setting never spreads to every site.
    pub fn names_host(&self, host: &str, mobile_hosts: bool) -> bool {
        if self.all {
            return false;
        }
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let mut hosts = vec![host.clone()];
        if mobile_hosts {
            hosts.extend(mobile_host_alternates(&host));
        }
        self.inc_hosts.iter().any(|hp| match hp {
            HostPat::Re(r) => hosts.iter().any(|h| r.is_match(h)),
            HostPat::Unknown => false,
        })
    }
}

/// `m.x.com` / `mobile.x.com` → `www.x.com`, `x.com`.
pub fn mobile_host_alternates(host: &str) -> Vec<String> {
    let h = host.to_ascii_lowercase();
    let base = h.strip_prefix("m.").or_else(|| h.strip_prefix("mobile."));
    match base {
        Some(b) if b.contains('.') => vec![format!("www.{}", b), b.to_string()],
        _ => Vec::new(),
    }
}

/// The same URL with its mobile host swapped for the desktop hosts.
pub fn mobile_alternates(url: &str) -> Vec<String> {
    let Some((scheme, rest)) = url.split_once("://") else {
        return Vec::new();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (hostport, tail) = rest.split_at(end);
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => (h, format!(":{}", p)),
        _ => (hostport, String::new()),
    };
    mobile_host_alternates(host)
        .into_iter()
        .map(|h| format!("{}://{}{}{}", scheme, h, port, tail))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::userscripts::parse_meta;

    fn rule(h: &str) -> UrlRule {
        UrlRule::from_meta(&parse_meta(&format!(
            "// ==UserScript==\n{}\n// ==/UserScript==\n",
            h
        )))
    }

    #[test]
    fn match_and_exclude() {
        let r = rule("// @match *://www.youtube.com/*\n// @exclude *://www.youtube.com/embed*");
        assert!(r.may_run("https://www.youtube.com/watch?v=1", false));
        assert!(r.may_run("https://WWW.YouTube.com/watch?v=1", false));
        assert!(!r.may_run("https://www.youtube.com/embed/1", false));
        assert!(!r.may_run("https://m.youtube.com/watch?v=1", false));
        assert!(!r.may_run("https://example.com/", false));
    }

    #[test]
    fn mobile_hosts_option() {
        let r = rule("// @match https://www.youtube.com/watch*");
        assert!(r.may_run("https://m.youtube.com/watch?v=1", true));
        assert!(!r.may_run("https://m.youtube.com/feed", true));
        let r2 = rule("// @include https://twitter.com/*");
        assert!(r2.may_run("https://mobile.twitter.com/home", true));
        assert!(!r2.may_run("https://mobile.twitter.com/home", false));
        // exclusions apply to the desktop form too
        let r3 = rule("// @match *://www.x.com/*\n// @exclude *://www.x.com/private*");
        assert!(!r3.may_run("https://m.x.com/private/1", true));
        assert_eq!(
            mobile_alternates("https://m.a.com:8443/p?q"),
            vec!["https://www.a.com:8443/p?q", "https://a.com:8443/p?q"]
        );
        assert!(mobile_alternates("https://m.com/").is_empty());
    }

    #[test]
    fn all_sites_and_unknown_regex_are_kept() {
        assert!(rule("// @match *://*/*").may_run("https://any.site/", false));
        assert!(rule("// @name no patterns").may_run("https://any.site/", false));
        // lookbehind is not supported by the Rust engine: the page decides
        assert!(rule("// @include /(?<=x)y/").may_run("https://example.com/", false));
        assert!(!rule("// @include /^https:\\/\\/a\\.com\\//").may_run("https://b.com/", false));
    }

    #[test]
    fn names_host() {
        let r = rule("// @match *://open.spotify.com/*\n// @include https://*.example.org/x*");
        assert!(r.names_host("open.spotify.com", false));
        assert!(r.names_host("a.b.example.org", false));
        assert!(r.names_host("example.org", false));
        assert!(!r.names_host("spotify.com", false));
        assert!(!rule("// @match *://*/*").names_host("open.spotify.com", false));
        let y = rule("// @match *://www.youtube.com/*");
        assert!(!y.names_host("m.youtube.com", false));
        assert!(y.names_host("m.youtube.com", true));
    }
}

#[cfg(test)]
#[test]
fn perf_may_run_is_cheap() {
    // 20 scripts x 5 patterns, 10k page checks (debug build ~0.3 ms per page, release far less).
    let rules: Vec<UrlRule> = (0..20)
        .map(|i| {
            let mut h = String::from("// ==UserScript==\n");
            for j in 0..5 {
                h.push_str(&format!("// @match *://*.site{}x{}.com/path/*\n", i, j));
            }
            h.push_str("// @exclude *://*/login*\n// ==/UserScript==\n");
            UrlRule::from_meta(&crate::userscripts::parse_meta(&h))
        })
        .collect();
    let t = std::time::Instant::now();
    let mut hits = 0;
    for k in 0..10_000 {
        let url = format!("https://www.example{}.com/some/long/path?q={}", k % 7, k);
        for r in &rules {
            if r.may_run(&url, true) {
                hits += 1;
            }
        }
    }
    let per_page = t.elapsed() / 10_000;
    eprintln!("may_run: {:?} per page (20 scripts)", per_page);
    assert_eq!(hits, 0);
    assert!(
        per_page < std::time::Duration::from_millis(5),
        "{:?}",
        per_page
    );
}

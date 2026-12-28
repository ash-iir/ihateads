//! DNS list preview on an observed sample, without swapping the live engine.
//! Only observed domain suffixes and the matching rule lines are retained.
use super::{FilterEngine, FilterState};
use crate::config::SharedConfig;
use crate::stats::Stats;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::{BufRead, Read};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

const SAMPLE: usize = 512;
const MAX_LINE: u64 = 8192;
const MAX_MATCH_BYTES: usize = 256 * 1024;

struct Temporary(PathBuf);

impl Drop for Temporary {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(crate) async fn preview(config: &SharedConfig, stats: &Stats, body: &[u8]) -> Value {
    match run(config, stats, body).await {
        Ok(v) => v,
        Err(e) => json!({"ok":false,"error":e}),
    }
}

async fn run(config: &SharedConfig, stats: &Stats, body: &[u8]) -> Result<Value, &'static str> {
    let request: Value = serde_json::from_slice(body).map_err(|_| "invalid request")?;
    let id = request["id"]
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("missing list")?;
    let list = config
        .read()
        .await
        .filter_lists
        .get(id)
        .cloned()
        .ok_or("list removed")?;
    if crate::webfilter::is_web_only_list(&list)
        || super::is_cosmetic_only_list(&list.name, &list.url)
        || request["name"].as_str() != Some(list.name.as_str())
    {
        return Err("select a DNS list");
    }
    if super::LIST_PREVIEW_BUSY.swap(true, Ordering::SeqCst) {
        return Err("another preview is running");
    }
    let guard = super::PreviewBusy;
    let dir = FilterEngine::lists_dir();
    let mut path = super::list_cache_path(&dir, &list.name);
    let mut temp = None;
    if !path.is_file() {
        // Never fetch a URL supplied by the preview caller. A separate tap authorizes
        // a missing built-in list only. No browsing data is sent to the list host.
        let official = crate::config::default_filter_lists().iter().any(|entry| {
            entry.name == list.name && entry.url == list.url && entry.url.starts_with("https://")
        });
        if !official || request["download"] != true {
            return Ok(json!({"ok":true,"missing":true,"downloadable":official}));
        }
        tokio::fs::create_dir_all(&dir)
            .await
            .map_err(|_| "cache unavailable")?;
        path = dir.join(format!(".packs.{}.tmp", std::process::id()));
        temp = Some(Temporary(path.clone()));
        super::fetch_list_to_tmp(&list.url, &path, 5, super::MAX_LIST_BYTES, None)
            .await
            .map_err(|_| "download failed")?;
    }
    // Never clone full URL histories. Drop unrelated fields before the scan.
    let mut seen = HashSet::new();
    let mut sample = Vec::new();
    if stats.is_logging_enabled() {
        for row in stats.recent_logs(SAMPLE) {
            if row.kind == "dns"
                && super::is_valid_domain_token(&row.domain)
                && seen.insert(row.domain.clone())
            {
                sample.push(row.domain);
            }
        }
    }
    tokio::task::spawn_blocking(move || {
        let (_guard, _temp) = (guard, temp);
        let source = std::fs::File::open(path).map_err(|_| "list unavailable")?;
        let hits = scan(source, &sample)?;
        Ok(json!({"ok":true,"domains":hits,"sample":sample.len(),"id":id,"name":list.name}))
    })
    .await
    .map_err(|_| "preview interrupted")?
}

// Only select DNS-shaped lines. Use the actual engine for precedence, exceptions,
// $badfilter, $important, wildcard subdomains and essential-service protections.
fn relevant(line: &str, suffixes: &HashSet<&str>) -> bool {
    if line.starts_with(['!', '#', '[']) || line.contains("##") || line.contains("#@#") {
        return false;
    }
    let host_part = line.split(['$', '#']).next().unwrap_or("").trim();
    let mut words = host_part.split_ascii_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    let found = |name: &str| suffixes.contains(super::query_domain(name).as_ref());
    if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
        return words.any(found);
    }
    let raw = first
        .trim_start_matches("@@")
        .trim_start_matches("||")
        .trim_start_matches("*.")
        .trim_end_matches('^');
    words.next().is_none() && found(raw)
}

fn scan(source: impl Read, sample: &[String]) -> Result<Vec<String>, &'static str> {
    if sample.is_empty() {
        return Ok(Vec::new());
    }
    let suffixes: HashSet<&str> = sample
        .iter()
        .flat_map(|d| super::domain_ancestors(d).into_iter().take(24))
        .collect();
    let mut reader =
        std::io::BufReader::with_capacity(64 * 1024, source.take(super::MAX_LIST_BYTES as u64 + 1));
    let mut buf = Vec::with_capacity(256);
    let mut lines = String::new();
    let mut total = 0;
    loop {
        buf.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|_| "list read failed")?;
        if n == 0 {
            break;
        }
        total += n;
        if total > super::MAX_LIST_BYTES || n as u64 > MAX_LINE {
            return Err("list exceeds preview limit");
        }
        let Ok(line) = std::str::from_utf8(&buf) else {
            continue;
        };
        let line = line.trim();
        if relevant(line, &suffixes) {
            if lines.len() + line.len() + 1 > MAX_MATCH_BYTES {
                return Err("too many matching rules");
            }
            lines.push_str(line);
            lines.push('\n');
        }
    }
    let mut st = FilterState::default();
    super::collect_badfilters(&lines, &mut st.badfilters);
    for line in lines.lines() {
        let (_, opts) = super::split_adguard_rule(line);
        if super::is_dns_safe_options(opts) {
            super::parse_rule_line(line, &mut st, false, false, false);
        }
    }
    st.blocked_domains.finalize();
    st.allowed_domains.finalize();
    st.important_blocked_domains.finalize();
    st.subdomain_blocked.finalize();
    Ok(sample
        .iter()
        .filter(|host| super::domain_decision(&st, host).is_some_and(|d| d.blocked))
        .cloned()
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_observed_dns_rules() {
        let list=b"! demo\n||ads.example^\n||ads.example^\n@@||ok.ads.example^\n0.0.0.0 a.example b.example\n*.cdn.example\nnot.example\n||media.example^$script\n||disabled.example^\n||disabled.example^$badfilter\n";
        let names = [
            "ok.ads.example",
            "sub.ads.example",
            "cdn.example",
            "a.cdn.example",
            "b.example",
            "media.example",
            "disabled.example",
            "adsexample.test",
        ]
        .map(String::from);
        assert_eq!(
            scan(&list[..], &names).unwrap(),
            ["sub.ads.example", "a.cdn.example", "b.example"]
        );
    }

    #[test]
    fn preview_caps_and_empty_sample() {
        let bad = vec![b'a'; MAX_LINE as usize + 20];
        assert!(scan(&bad[..], &[]).unwrap().is_empty());
        assert!(scan(&bad[..], &["app.example".into()]).is_err());
    }
}

// Short-lived overrides for the DNS log. Never saved in a backup, exported, or renewed by wall-clock changes.
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
struct Change {
    domain: String,
    uid: Option<u32>,
    action: String,
    #[serde(default)]
    seconds: u64,
}
struct Rule {
    domain: String,
    uid: Option<u32>,
    block: bool,
    end: Instant,
}
static ACTIVE: AtomicBool = AtomicBool::new(false);
static RULES: Mutex<Vec<Rule>> = Mutex::new(Vec::new());
pub fn active() -> bool {
    ACTIVE.load(Ordering::Acquire)
}

pub fn host(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
        && !crate::dns::is_never_filtered_name(name)
}
fn update(list: &mut Vec<Rule>, mut c: Change, now: Instant) -> Result<(), &'static str> {
    c.domain = c.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if !host(&c.domain)
        || c.uid
            .is_some_and(|x| !(10_000..=19_999).contains(&(x % 100_000)))
    {
        return Err("Invalid app or domain");
    }
    if !matches!(c.action.as_str(), "block" | "allow" | "remove")
        || (c.action != "remove" && !matches!(c.seconds, 300 | 900 | 3600 | 86400))
    {
        return Err("Invalid operation or duration");
    }
    list.retain(|r| r.end > now && (r.domain != c.domain || r.uid != c.uid));
    if c.action != "remove" {
        if list.len() >= 128 {
            return Err("Too many temporary rules");
        }
        list.push(Rule {
            domain: c.domain,
            uid: c.uid,
            block: c.action == "block",
            end: now + Duration::from_secs(c.seconds),
        });
    }
    Ok(())
}

pub fn api(body: Option<&[u8]>) -> Result<Value, &'static str> {
    let now = Instant::now();
    let mut list = RULES.lock().unwrap_or_else(|e| e.into_inner());
    list.retain(|r| r.end > now);
    if let Some(b) = body {
        update(
            &mut list,
            serde_json::from_slice(b).map_err(|_| "Invalid rule")?,
            now,
        )?;
    }
    ACTIVE.store(!list.is_empty(), Ordering::Release);
    let rules=list.iter().map(|r|json!({"domain":r.domain,"uid":r.uid,"action":if r.block{"block"}else{"allow"},"seconds":r.end.saturating_duration_since(now).as_secs()})).collect::<Vec<_>>();
    Ok(json!({"ok":true,"rules":rules}))
}
fn find(list: &[Rule], domain: &str, uid: Option<u32>, now: Instant) -> (bool, Option<bool>) {
    let mut scoped = false;
    let mut any = None;
    for r in list {
        if r.end <= now || !r.domain.eq_ignore_ascii_case(domain.trim_end_matches('.')) {
            continue;
        }
        if r.uid.is_some() {
            scoped = true;
            if r.uid == uid {
                return (true, Some(r.block));
            }
        } else {
            any = Some(r.block)
        }
    }
    (scoped, any)
}
pub fn lookup(domain: &str, uid: Option<u32>) -> (bool, Option<bool>) {
    if !active() {
        return (false, None);
    }
    let mut list = RULES.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    list.retain(|r| r.end > now);
    if list.is_empty() {
        ACTIVE.store(false, Ordering::Release)
    }
    find(&list, domain, uid, now)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scoped_exact_and_expiring() {
        let mut v = vec![];
        let now = Instant::now();
        let change = |uid, action: &str| Change {
            uid,
            action: action.into(),
            domain: "CDN.example.".into(),
            seconds: 300,
        };
        update(&mut v, change(None, "block"), now).unwrap();
        update(&mut v, change(Some(10100), "allow"), now).unwrap();
        assert_eq!(
            find(&v, "cdn.example", Some(10100), now),
            (true, Some(false))
        );
        assert_eq!(
            find(&v, "cdn.example", Some(110100), now),
            (true, Some(true))
        );
        assert_eq!(find(&v, "x.cdn.example", Some(10100), now), (false, None));
        assert_eq!(
            find(
                &v,
                "cdn.example",
                Some(10100),
                now + Duration::from_secs(300)
            ),
            (false, None)
        );
        assert!(update(&mut v, change(Some(0), "block"), now).is_err());
        update(&mut v, change(Some(10100), "remove"), now).unwrap();
        assert_eq!(
            find(&v, "cdn.example", Some(10100), now),
            (false, Some(true))
        );
    }
}

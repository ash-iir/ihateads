//! Recent errors of each userscript, for the WebUI (Site Scripts → script options).
//!
//! The wrapped script reports an error it throws (and uncaught errors from its own file)
//! to the same-origin `POST /__ihateads_us__/err` endpoint. Only the site host, the
//! message and the time are kept, in memory, at most `PER_SCRIPT` per script; nothing is
//! written to disk and nothing leaves the phone.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

pub const ERR_PATH: &str = "/__ihateads_us__/err";
const PER_SCRIPT: usize = 20;
const MAX_SCRIPTS: usize = 256;
const MAX_MSG: usize = 300;
pub const MAX_BODY: usize = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct ScriptError {
    pub time: u64,
    pub host: String,
    pub message: String,
    /// How many times the same message came in a row.
    pub count: u32,
}

#[derive(Debug, Deserialize)]
pub struct Report {
    pub id: String,
    #[serde(default)]
    pub message: String,
}

fn store() -> &'static Mutex<HashMap<String, VecDeque<ScriptError>>> {
    static S: OnceLock<Mutex<HashMap<String, VecDeque<ScriptError>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

fn clean(s: &str) -> String {
    let one_line: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let t = one_line.trim();
    if t.chars().count() > MAX_MSG {
        let mut o: String = t.chars().take(MAX_MSG).collect();
        o.push('…');
        o
    } else {
        t.to_string()
    }
}

pub fn record(id: &str, host: &str, message: &str, now: u64) {
    let msg = clean(message);
    if msg.is_empty() {
        return;
    }
    let host = clean(host).to_ascii_lowercase();
    let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
    if !s.contains_key(id) && s.len() >= MAX_SCRIPTS {
        return;
    }
    let q = s.entry(id.to_string()).or_default();
    if let Some(last) = q.back_mut() {
        if last.message == msg && last.host == host {
            last.count = last.count.saturating_add(1);
            last.time = now;
            return;
        }
    }
    if q.len() >= PER_SCRIPT {
        q.pop_front();
    }
    q.push_back(ScriptError {
        time: now,
        host,
        message: msg,
        count: 1,
    });
}

/// Newest first, per script id.
pub fn snapshot() -> HashMap<String, Vec<ScriptError>> {
    let s = store().lock().unwrap_or_else(|e| e.into_inner());
    s.iter()
        .map(|(k, v)| (k.clone(), v.iter().rev().cloned().collect()))
        .collect()
}

pub fn clear(id: Option<&str>) {
    let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
    match id {
        Some(i) => {
            s.remove(i);
        }
        None => s.clear(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_dedupe_and_trim() {
        clear(Some("t-err"));
        for i in 0..25 {
            record("t-err", "Example.COM", &format!("boom {}", i), i);
        }
        record("t-err", "example.com", "boom 24", 99);
        record("t-err", "example.com", "  \n ", 100);
        let snap = snapshot();
        let v = &snap["t-err"];
        assert_eq!(v.len(), PER_SCRIPT);
        assert_eq!(v[0].message, "boom 24");
        assert_eq!(v[0].count, 2);
        assert_eq!(v[0].time, 99);
        assert_eq!(v[0].host, "example.com");
        assert_eq!(v.last().unwrap().message, "boom 5");
        record("t-err", "x", &"a".repeat(1000), 1);
        assert!(snapshot()["t-err"][0].message.chars().count() <= MAX_MSG + 1);
        clear(Some("t-err"));
        assert!(!snapshot().contains_key("t-err"));
    }
}

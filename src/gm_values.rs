//! Shared `GM_setValue` / `GM_getValue` storage for remote UserScripts.
//!
//! Script managers keep one value store per script, shared by every site the script runs on
//! (a value set on one site can be read on another) and out of the page's own storage. The
//! daemon keeps it in `<data_dir>/userscripts/<id>.values.json`; pages reach it through the
//! same-origin `<prefix>kv` endpoint (`userscripts::virtual_prefix`), and only on sites where that script runs.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

pub const KV_NAME: &str = "kv";
/// Largest stored object per script (serialized JSON).
pub const MAX_STORE_BYTES: usize = 4 * 1024 * 1024;
/// Largest single update request.
pub const MAX_UPDATE_BYTES: usize = 2 * 1024 * 1024;
const MAX_KEYS: usize = 10_000;
const MAX_KEY_LEN: usize = 1024;

/// One script's values plus the exact size of their serialized JSON object.
struct Entry {
    map: Map<String, Value>,
    bytes: usize,
    /// A write to disk is scheduled.
    dirty: bool,
}

fn store() -> &'static Mutex<HashMap<String, Entry>> {
    static S: OnceLock<Mutex<HashMap<String, Entry>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Serializes file writes, so the newest state always lands last.
fn write_lock() -> &'static Mutex<()> {
    static W: OnceLock<Mutex<()>> = OnceLock::new();
    W.get_or_init(|| Mutex::new(()))
}

/// Values set in a burst are written once, this long after the first change.
const WRITE_DELAY: std::time::Duration = std::time::Duration::from_millis(1500);

/// Bytes `"key":value` adds to the compact JSON object.
fn entry_bytes(k: &str, v: &Value) -> usize {
    serde_json::to_string(k).map(|s| s.len()).unwrap_or(0)
        + 1
        + serde_json::to_vec(v).map(|s| s.len()).unwrap_or(0)
}

fn object_bytes(sum: usize, n: usize) -> usize {
    2 + sum + n.saturating_sub(1)
}

fn new_entry(map: Map<String, Value>) -> Entry {
    let sum = map.iter().map(|(k, v)| entry_bytes(k, v)).sum();
    let bytes = object_bytes(sum, map.len());
    Entry {
        map,
        bytes,
        dirty: false,
    }
}

fn path_for(id: &str) -> PathBuf {
    #[cfg(test)]
    let base = std::env::temp_dir().join("ihateads-test-values");
    #[cfg(not(test))]
    let base = crate::config::data_dir().join("userscripts");
    base.join(format!("{}.values.json", id))
}

fn load(id: &str) -> Map<String, Value> {
    std::fs::read(path_for(id))
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| match v {
            Value::Object(m) => Some(m),
            _ => None,
        })
        .unwrap_or_default()
}

/// All values of one script as a JSON object.
pub fn get_json(id: &str) -> String {
    let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
    let e = s
        .entry(id.to_string())
        .or_insert_with(|| new_entry(load(id)));
    serde_json::to_string(&e.map).unwrap_or_else(|_| "{}".into())
}

#[derive(Debug, serde::Deserialize)]
pub struct Update {
    pub id: String,
    #[serde(default)]
    pub set: Map<String, Value>,
    #[serde(default)]
    pub del: Vec<String>,
}

/// Apply an update in memory; the file is rewritten shortly after (one write per burst).
/// Refuses updates past the size caps.
pub fn apply(up: &Update) -> Result<(), String> {
    if up.set.keys().any(|k| k.len() > MAX_KEY_LEN) {
        return Err("key too long".into());
    }
    let schedule = {
        let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
        let e = s
            .entry(up.id.clone())
            .or_insert_with(|| new_entry(load(&up.id)));
        // Work out the result's size and key count before touching the map.
        let mut sum = e.bytes - 2 - e.map.len().saturating_sub(1);
        let mut n = e.map.len();
        let mut gone: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for k in &up.del {
            if !up.set.contains_key(k) && gone.insert(k.as_str()) {
                if let Some(v) = e.map.get(k) {
                    sum -= entry_bytes(k, v);
                    n -= 1;
                }
            }
        }
        for (k, v) in &up.set {
            match e.map.get(k) {
                Some(old) => sum -= entry_bytes(k, old),
                None => n += 1,
            }
            sum += entry_bytes(k, v);
        }
        if n > MAX_KEYS {
            return Err("too many values".into());
        }
        let bytes = object_bytes(sum, n);
        if bytes > MAX_STORE_BYTES {
            return Err("value storage full".into());
        }
        for k in &up.del {
            e.map.remove(k);
        }
        for (k, v) in &up.set {
            e.map.insert(k.clone(), v.clone());
        }
        e.bytes = bytes;
        let first = !e.dirty;
        e.dirty = true;
        first
    };
    if schedule {
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                let id = up.id.clone();
                h.spawn(async move {
                    tokio::time::sleep(WRITE_DELAY).await;
                    let _ = tokio::task::spawn_blocking(move || write_now(&id)).await;
                });
            }
            Err(_) => write_now(&up.id),
        }
    }
    Ok(())
}

/// Writes one script's values to disk now (tmp file, fsync, rename).
fn write_now(id: &str) {
    let _w = write_lock().lock().unwrap_or_else(|e| e.into_inner());
    let body = {
        let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
        let Some(e) = s.get_mut(id) else {
            return; // removed meanwhile
        };
        if !e.dirty {
            return;
        }
        e.dirty = false;
        match serde_json::to_vec(&e.map) {
            Ok(b) => b,
            Err(_) => return,
        }
    };
    let path = path_for(id);
    let tmp = path.with_extension("json.tmp");
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let res = (|| {
        use std::io::Write as _;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    })();
    if let Err(err) = res {
        eprintln!("[ihateadsd] userscript values not saved: {}", err);
        let _ = std::fs::remove_file(&tmp);
    }
}

/// Writes every pending change now (on shutdown).
pub fn flush_all() {
    let ids: Vec<String> = store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(_, e)| e.dirty)
        .map(|(k, _)| k.clone())
        .collect();
    for id in ids {
        write_now(&id);
    }
}

/// All values of one script (for the settings backup).
pub fn get_map(id: &str) -> Map<String, Value> {
    let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
    s.entry(id.to_string())
        .or_insert_with(|| new_entry(load(id)))
        .map
        .clone()
}

/// Forget a removed script's values.
pub fn remove(id: &str) {
    let _w = write_lock().lock().unwrap_or_else(|e| e.into_inner());
    store().lock().unwrap_or_else(|e| e.into_inner()).remove(id);
    let _ = std::fs::remove_file(path_for(id));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v136_values_roundtrip_and_caps() {
        let id = format!("kvtest-{}", std::process::id());
        let mut set = Map::new();
        set.insert("a".into(), Value::from(1));
        set.insert("b".into(), serde_json::json!({"x": [1, 2]}));
        apply(&Update {
            id: id.clone(),
            set,
            del: vec![],
        })
        .unwrap();
        let v: Value = serde_json::from_str(&get_json(&id)).unwrap();
        assert_eq!(v["a"], 1);
        assert_eq!(v["b"]["x"][1], 2);
        apply(&Update {
            id: id.clone(),
            set: Map::new(),
            del: vec!["a".into()],
        })
        .unwrap();
        let v: Value = serde_json::from_str(&get_json(&id)).unwrap();
        assert!(v.get("a").is_none());
        let mut big = Map::new();
        big.insert("k".repeat(2000), Value::from(1));
        assert!(apply(&Update {
            id: id.clone(),
            set: big,
            del: vec![]
        })
        .is_err());
        let mut huge = Map::new();
        huge.insert("h".into(), Value::from("x".repeat(MAX_STORE_BYTES + 1)));
        assert!(apply(&Update {
            id: id.clone(),
            set: huge,
            del: vec![]
        })
        .is_err());
        remove(&id);
    }

    #[test]
    fn tracked_size_matches_serialized_json() {
        let id = format!("kvsize-{}", std::process::id());
        let mut set = Map::new();
        set.insert(
            "a\"b".into(),
            serde_json::json!({"x": "ü\n", "y": [1, 2.5]}),
        );
        set.insert("c".into(), Value::from(7));
        apply(&Update {
            id: id.clone(),
            set,
            del: vec!["zz".into()],
        })
        .unwrap();
        let mut set = Map::new();
        set.insert("c".into(), Value::from("longer"));
        apply(&Update {
            id: id.clone(),
            set,
            del: vec!["a\"b".into(), "a\"b".into(), "c".into()],
        })
        .unwrap();
        {
            let s = store().lock().unwrap();
            let e = s.get(&id).unwrap();
            assert_eq!(e.bytes, serde_json::to_vec(&e.map).unwrap().len());
            assert_eq!(e.map.len(), 1);
        }
        // Written to disk (no runtime here, so at once) and read back after a reload.
        store().lock().unwrap().remove(&id);
        let v: Value = serde_json::from_str(&get_json(&id)).unwrap();
        assert_eq!(v["c"], "longer");
        apply(&Update {
            id: id.clone(),
            set: Map::new(),
            del: vec!["c".into()],
        })
        .unwrap();
        let s = store().lock().unwrap();
        assert_eq!(s.get(&id).unwrap().bytes, 2);
        drop(s);
        remove(&id);
    }
}

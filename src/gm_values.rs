//! Shared `GM_setValue` / `GM_getValue` storage for remote UserScripts.
//!
//! Script managers keep one value store per script, shared by every site the script runs on
//! (a value set on one site can be read on another) and out of the page's own storage. The
//! daemon keeps it in `<data_dir>/userscripts/<id>.values.json`; pages reach it through the
//! same-origin `/__ihateads_us__/kv` endpoint, and only on sites where that script runs.

use serde_json::{Map, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

pub const KV_PATH: &str = "/__ihateads_us__/kv";
/// Largest stored object per script (serialized JSON).
pub const MAX_STORE_BYTES: usize = 4 * 1024 * 1024;
/// Largest single update request.
pub const MAX_UPDATE_BYTES: usize = 2 * 1024 * 1024;
const MAX_KEYS: usize = 10_000;
const MAX_KEY_LEN: usize = 1024;

fn store() -> &'static Mutex<HashMap<String, Map<String, Value>>> {
    static S: OnceLock<Mutex<HashMap<String, Map<String, Value>>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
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
    let m = s.entry(id.to_string()).or_insert_with(|| load(id));
    serde_json::to_string(m).unwrap_or_else(|_| "{}".into())
}

#[derive(Debug, serde::Deserialize)]
pub struct Update {
    pub id: String,
    #[serde(default)]
    pub set: Map<String, Value>,
    #[serde(default)]
    pub del: Vec<String>,
}

/// Apply an update in memory, then on disk. Refuses updates past the size caps.
pub fn apply(up: &Update) -> Result<(), String> {
    let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
    let cur = s.entry(up.id.clone()).or_insert_with(|| load(&up.id));
    let mut next = cur.clone();
    for k in &up.del {
        next.remove(k);
    }
    for (k, v) in &up.set {
        if k.len() > MAX_KEY_LEN {
            return Err("key too long".into());
        }
        next.insert(k.clone(), v.clone());
    }
    if next.len() > MAX_KEYS {
        return Err("too many values".into());
    }
    let body = serde_json::to_vec(&next).map_err(|e| e.to_string())?;
    if body.len() > MAX_STORE_BYTES {
        return Err("value storage full".into());
    }
    let path = path_for(&up.id);
    let tmp = path.with_extension("json.tmp");
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    std::fs::write(&tmp, &body)
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| format!("write: {}", e))?;
    *cur = next;
    Ok(())
}

/// All values of one script (for the settings backup).
pub fn get_map(id: &str) -> Map<String, Value> {
    let mut s = store().lock().unwrap_or_else(|e| e.into_inner());
    s.entry(id.to_string()).or_insert_with(|| load(id)).clone()
}

/// Forget a removed script's values.
pub fn remove(id: &str) {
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
}

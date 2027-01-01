//! Settings -> Certificates (v1.0.127): the API behind the custom CA folder and the
//! "Trust user certificates" setting, plus the check that keeps the system store in sync.
//!
//! The daemon never mounts anything itself: every change runs `cacert.sh` (the same script as
//! at boot), serialized with the system CA trust switch, so the two never race.

use crate::certparse::{self, CertError, CertInfo, Parsed};
use crate::config::{Config, SharedConfig};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

const CACERT_SCRIPT: &str = "/data/adb/modules/ihateads/scripts/cacert.sh";
const USER_STORE_ROOT: &str = "/data/misc/user";
const APEX_CACERTS: &str = "/apex/com.android.conscrypt/cacerts";
const SYSTEM_CACERTS: &str = "/system/etc/security/cacerts";
/// How often the user stores / custom folder are checked for changes.
const WATCH_INTERVAL: Duration = Duration::from_secs(30);
/// Progress of a running cacert.sh ("<done> <total>" namespaces), written by the script.
const PROGRESS_FILE: &str = "/dev/.ihateads_ca_progress";
/// Hard limit for one Apply / sync (v1.0.128: the whole run, every app namespace included, is
/// synchronous now and takes seconds; on timeout the run is killed and reported as failed, so
/// the page never stays on "Applying…").
const SYNC_TIMEOUT: Duration = Duration::from_secs(120);

/// `"<done> <total>"` -> `(done, total)`; anything else (missing, partial write) -> None.
pub(crate) fn parse_progress(text: &str) -> Option<(u32, u32)> {
    let mut it = text.split_whitespace();
    let done: u32 = it.next()?.parse().ok()?;
    let total: u32 = it.next()?.parse().ok()?;
    if it.next().is_some() || total == 0 {
        return None;
    }
    Some((done.min(total), total))
}

static SYNC_GEN: AtomicU64 = AtomicU64::new(0);
static SYNC_RUNNING: AtomicBool = AtomicBool::new(false);
/// (unix time, ok) of the last finished sync.
static LAST_SYNC: Mutex<Option<(u64, bool)>> = Mutex::new(None);

fn custom_dir() -> PathBuf {
    crate::config::data_dir().join(certparse::CUSTOM_DIR)
}

fn injected_list_path() -> PathBuf {
    crate::config::data_dir().join("cacerts_injected.list")
}

/// Names (`<hash>.N`) cacert.sh put into the system store for custom / user CAs.
fn injected_names() -> Vec<String> {
    std::fs::read_to_string(injected_list_path())
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| certparse::valid_store_name(l))
        .collect()
}

/// DER of IHateAds's own CA (exported to `<data_dir>/cacerts`), left out of the user list.
fn own_ca_ders() -> Vec<Vec<u8>> {
    certparse::list_dir(&crate::config::data_dir().join("cacerts"))
        .into_iter()
        .map(|c| c.der)
        .collect()
}

/// DER of every injected certificate the live system store holds right now, as init's mount
/// namespace sees it (the one cacert.sh injects first and every app's zygote copies).
fn live_injected_ders() -> Vec<Vec<u8>> {
    let names = injected_names();
    let mut out = Vec::new();
    for &dir in trust_store_dirs(android_sdk()) {
        let in_init = PathBuf::from(format!("/proc/1/root{}", dir));
        let listed = certparse::list_dir(if in_init.is_dir() {
            &in_init
        } else {
            Path::new(dir)
        });
        for c in listed.into_iter().filter(|c| names.contains(&c.file)) {
            out.push(c.der);
        }
    }
    out
}

/// The system CA stores Android reads: Conscrypt uses its APEX store only on SDK >= 34
/// (an updated Conscrypt module on 11-13 ships the folder but nothing reads it). Unknown SDK:
/// both, as before.
fn trust_store_dirs(sdk: Option<u32>) -> &'static [&'static str] {
    match sdk {
        Some(s) if s < 34 => &[SYSTEM_CACERTS],
        _ => &[APEX_CACERTS, SYSTEM_CACERTS],
    }
}

/// `ro.build.version.sdk`, read once.
fn android_sdk() -> Option<u32> {
    static SDK: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *SDK.get_or_init(|| {
        std::process::Command::new("getprop")
            .arg("ro.build.version.sdk")
            .output()
            .ok()
            .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
    })
}

fn now() -> u64 {
    crate::stats::unix_now()
}

fn cert_json(info: &CertInfo, der: &[u8], live: &[Vec<u8>]) -> Value {
    let now = now() as i64;
    json!({
        "hash": info.hash,
        "name": info.name,
        "subject": info.subject,
        "issuer": info.issuer,
        "not_before": info.not_before,
        "not_after": info.not_after,
        "expired": info.not_after < now,
        "sha256": info.sha256,
        "serial": info.serial,
        "is_ca": info.is_ca,
        "has_basic_constraints": info.has_basic_constraints,
        "self_signed": info.self_signed,
        "trusted_now": live.iter().any(|d| d.as_slice() == der),
    })
}

/// `GET /api/certs`
pub(crate) fn status(cfg: &Config) -> Value {
    let live = live_injected_ders();
    let custom: Vec<Value> = certparse::list_dir(&custom_dir())
        .iter()
        .map(|c| {
            let mut v = cert_json(&c.info, &c.der, &live);
            v["file"] = json!(c.file);
            v
        })
        .collect();
    let own = own_ca_ders();
    let user_store = certparse::list_user_stores(Path::new(USER_STORE_ROOT), &[]);
    let in_user = user_store.iter().any(|(_, c)| own.contains(&c.der));
    let user: Vec<Value> = user_store
        .iter()
        .map(|(uid, c)| {
            let mut v = cert_json(&c.info, &c.der, &live);
            v["file"] = json!(c.file);
            v["user"] = json!(uid);
            v["module"] = json!(own.contains(&c.der));
            v
        })
        .collect();
    let last = LAST_SYNC.lock().ok().and_then(|g| *g);
    let applying = SYNC_RUNNING.load(Ordering::SeqCst);
    let progress = if applying {
        std::fs::read_to_string(PROGRESS_FILE)
            .ok()
            .as_deref()
            .and_then(parse_progress)
    } else {
        None
    };
    json!({
        "ok": true,
        "trust_user_certs": cfg.trust_user_certs,
        "system_ca_trust": cfg.system_ca_trust,
        "ca_trust_effective": cfg.ca_trust_effective(),
        "custom": custom,
        "user": user,
        "injected": injected_names(),
        "applying": applying,
        "progress": progress.map(|(done, total)| json!({ "done": done, "total": total })),
        "last_apply": last.map(|(at, ok)| json!({ "at": at, "ok": ok })),
        "max_custom": certparse::MAX_CUSTOM,
        "root": root_info(&own, in_user),
    })
}

/// True when a system CA store Android reads holds `der` right now, as init's mount namespace
/// sees it (the store every app's zygote copies).
fn in_system_store(der: &[u8]) -> bool {
    trust_store_dirs(android_sdk()).iter().any(|&dir| {
        let in_init = PathBuf::from(format!("/proc/1/root{}", dir));
        let listed = certparse::list_dir(if in_init.is_dir() {
            &in_init
        } else {
            Path::new(dir)
        });
        listed.iter().any(|c| c.der == der)
    })
}

/// The module's own root certificate, if it has been created on this device, and where it is
/// trusted: the system store and/or Android Settings (user store).
fn root_info(own: &[Vec<u8>], in_user: bool) -> Value {
    let Some(der) = own.first() else {
        return json!({ "present": false, "in_system": false, "in_user": false });
    };
    let mut v = match certparse::parse_x509(der) {
        Ok((info, _)) => json!({
            "present": true,
            "name": info.name,
            "subject": info.subject,
            "sha256": info.sha256,
            "not_after": info.not_after,
        }),
        Err(_) => json!({ "present": true }),
    };
    v["in_system"] = json!(in_system_store(der));
    v["in_user"] = json!(in_user);
    v
}

/// IHateAds's own root: the system-store file name (`<hash>.0`) and its PEM.
/// A certificate the user added is never returned.
fn module_ca() -> Option<(String, String)> {
    let dir = crate::config::data_dir();
    let stores = certparse::list_dir(&dir.join("cacerts"));
    if let Ok(text) = std::fs::read_to_string(dir.join("ca.pem")) {
        if let Ok(parsed) = certparse::parse_input(text.as_bytes(), None) {
            if let Some((info, der)) = parsed.certs.into_iter().next() {
                let name = stores
                    .iter()
                    .find(|c| c.der == der)
                    .map(|c| c.file.clone())
                    .unwrap_or_else(|| format!("{}.0", info.hash));
                return Some((name, certparse::to_pem(&der)));
            }
        }
    }
    let c = stores.into_iter().next()?;
    Some((c.file, certparse::to_pem(&c.der)))
}

/// One export response. `system` keeps the system-store file name; `user` is the same
/// certificate as a `.crt` for Android's "Install a certificate" screen.
fn export_of(which: &str, store_name: &str, pem: &str) -> (u16, Value) {
    if store_name.is_empty() || pem.is_empty() {
        return (404, json!({ "ok": false, "code": "no_root" }));
    }
    match which {
        "system" => (
            200,
            json!({ "ok": true, "filename": store_name, "pem": pem }),
        ),
        "user" => (
            200,
            json!({ "ok": true, "filename": "ihateads-user-ca.crt", "pem": pem }),
        ),
        _ => (400, json!({ "ok": false, "code": "bad_which" })),
    }
}

/// `GET /api/certs/export?which=system|user`.
/// Both files are IHateAds's own root. `system` is the file the module installs into the
/// system trust store. `user` is that same certificate as a `.crt`, so it can be installed
/// by hand in Android Settings. No other certificate is included.
pub(crate) fn export(which: &str) -> (u16, Value) {
    match module_ca() {
        Some((name, pem)) => export_of(which, &name, &pem),
        None => (404, json!({ "ok": false, "code": "no_root" })),
    }
}

/// The bytes of an upload (`b64`, a file read in the browser) or a paste (`text`).
fn input_of(v: &Value) -> Result<(Vec<u8>, Option<String>), String> {
    let password = v
        .get("password")
        .and_then(|p| p.as_str())
        .map(|s| s.to_string());
    if let Some(b) = v.get("b64").and_then(|b| b.as_str()) {
        return certparse::base64_decode(b)
            .map(|d| (d, password))
            .ok_or_else(|| "the uploaded file could not be read".to_string());
    }
    if let Some(t) = v.get("text").and_then(|t| t.as_str()) {
        return Ok((t.trim().as_bytes().to_vec(), password));
    }
    Err("no certificate given".to_string())
}

fn error_json(e: &CertError) -> Value {
    json!({ "ok": false, "code": e.code(), "error": e.to_string() })
}

fn parse_body(body: &[u8]) -> Result<Parsed, (u16, Value)> {
    let v: Value = serde_json::from_slice(body).map_err(|e| {
        (
            400,
            json!({ "ok": false, "code": "invalid", "error": format!("invalid JSON: {}", e) }),
        )
    })?;
    let (data, password) =
        input_of(&v).map_err(|e| (400, json!({ "ok": false, "code": "invalid", "error": e })))?;
    certparse::parse_input(&data, password.as_deref()).map_err(|e| (422, error_json(&e)))
}

fn preview_json(p: &Parsed) -> Value {
    let installed = certparse::list_dir(&custom_dir());
    let certs: Vec<Value> = p
        .certs
        .iter()
        .map(|(info, der)| {
            let mut v = cert_json(info, der, &[]);
            v["already_installed"] = json!(installed.iter().any(|c| c.der == *der));
            v
        })
        .collect();
    json!({
        "ok": true,
        "format": p.format,
        "certs": certs,
        "skipped_non_ca": p.skipped_non_ca,
        "needs_confirm_non_ca": p.certs.iter().any(|(i, _)| !i.is_ca),
    })
}

/// `POST /api/certs/preview` {text | b64, password?}: what would be installed, nothing written.
pub(crate) fn preview(body: &[u8]) -> (u16, Value) {
    match parse_body(body) {
        Ok(p) => (200, preview_json(&p)),
        Err(e) => e,
    }
}

/// `POST /api/certs/install` {text | b64, password?, allow_non_ca?}
pub(crate) fn install(body: &[u8]) -> (u16, Value) {
    let parsed = match parse_body(body) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let allow_non_ca = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("allow_non_ca").and_then(|b| b.as_bool()))
        .unwrap_or(false);
    if !allow_non_ca && parsed.certs.iter().any(|(i, _)| !i.is_ca) {
        let mut v = preview_json(&parsed);
        v["ok"] = json!(false);
        v["code"] = json!("not_ca");
        v["error"] = json!("a certificate is not marked as a CA; confirm to add it anyway");
        return (409, v);
    }
    let dir = custom_dir();
    let existing = certparse::list_dir(&dir);
    let new_count = parsed
        .certs
        .iter()
        .filter(|(_, d)| !existing.iter().any(|c| c.der == *d))
        .count();
    if existing.len() + new_count > certparse::MAX_CUSTOM {
        return (
            400,
            json!({ "ok": false, "code": "too_many", "error": format!("at most {} custom certificates", certparse::MAX_CUSTOM) }),
        );
    }
    let mut results = Vec::new();
    let mut added = 0usize;
    for (info, der) in &parsed.certs {
        match certparse::install_into(&dir, info, der) {
            Ok((file, already)) => {
                if !already {
                    added += 1;
                }
                results.push(json!({ "file": file, "name": info.name, "hash": info.hash, "already_installed": already }));
            }
            Err(e) => {
                if added > 0 {
                    request_sync();
                }
                return (
                    500,
                    json!({ "ok": false, "code": "write_failed", "error": e, "installed": results }),
                );
            }
        }
    }
    if added > 0 {
        request_sync();
    }
    eprintln!(
        "[certs] installed {} custom CA(s) ({} new) from {}",
        results.len(),
        added,
        parsed.format
    );
    (
        200,
        json!({ "ok": true, "format": parsed.format, "installed": results, "added": added, "skipped_non_ca": parsed.skipped_non_ca }),
    )
}

/// `POST /api/certs/remove` {file}
pub(crate) fn remove(body: &[u8]) -> (u16, Value) {
    let file = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("file")
                .and_then(|f| f.as_str())
                .map(|s| s.to_string())
        })
        .unwrap_or_default();
    match certparse::remove_from(&custom_dir(), &file) {
        Ok(removed) => {
            if removed {
                request_sync();
                eprintln!("[certs] removed custom CA {}", file);
            }
            (200, json!({ "ok": true, "removed": removed }))
        }
        Err(e) => (400, json!({ "ok": false, "code": "invalid", "error": e })),
    }
}

/// Runs cacert.sh in the background (root only), after any running CA change, so the system
/// store matches the custom folder and the user-certificate setting. A newer request replaces
/// a queued older one.
pub(crate) fn request_sync() {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 || !Path::new(CACERT_SCRIPT).exists() {
        return;
    }
    let my_gen = SYNC_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    SYNC_RUNNING.store(true, Ordering::SeqCst);
    tokio::spawn(async move {
        let _guard = crate::api::ca_trust_change_lock().lock().await;
        if SYNC_GEN.load(Ordering::SeqCst) != my_gen {
            return;
        }
        SYNC_RUNNING.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(PROGRESS_FILE);
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg(CACERT_SCRIPT);
        // Whole run in the foreground (no detached phase 2): the result and the progress are real.
        cmd.env("IHATEADS_CA_SYNC", "1");
        let ok = matches!(
            crate::proc_run::status(cmd, SYNC_TIMEOUT).await,
            Ok(s) if s.success()
        );
        let _ = std::fs::remove_file(PROGRESS_FILE);
        if let Ok(mut g) = LAST_SYNC.lock() {
            *g = Some((now(), ok));
        }
        if SYNC_GEN.load(Ordering::SeqCst) == my_gen {
            SYNC_RUNNING.store(false, Ordering::SeqCst);
        }
        eprintln!(
            "[certs] system store sync {}",
            if ok { "done" } else { "failed" }
        );
    });
}

/// Cheap fingerprint of what cacert.sh would inject: names, sizes and mtimes of the custom
/// folder and (when trusted) of every user store, without IHateAds's own CA (cacert.sh
/// rewrites that copy on every run).
fn sources_fingerprint(trust_user: bool) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    trust_user.hash(&mut h);
    let own: Vec<String> = std::fs::read_dir(crate::config::data_dir().join("cacerts"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    let mut dirs = vec![custom_dir()];
    if trust_user {
        if let Ok(rd) = std::fs::read_dir(USER_STORE_ROOT) {
            let mut users: Vec<PathBuf> = rd
                .flatten()
                .map(|e| e.path().join("cacerts-added"))
                .collect();
            users.sort();
            dirs.extend(users);
        }
    }
    for d in dirs {
        d.hash(&mut h);
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut entries: Vec<(String, u64, i64)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if !certparse::valid_store_name(&name) || own.contains(&name) {
                    return None;
                }
                let md = e.metadata().ok()?;
                use std::os::unix::fs::MetadataExt;
                Some((name, md.len(), md.mtime()))
            })
            .collect();
        entries.sort();
        entries.hash(&mut h);
    }
    h.finish()
}

/// Re-syncs the system store when the user adds / removes a certificate in Android Settings
/// (with "Trust user certificates" on) or the custom folder changes behind the API's back.
/// First check shortly after the daemon starts.
pub(crate) async fn watch_loop(config: SharedConfig) {
    // SAFETY: `geteuid` takes no arguments and has no preconditions; it cannot be unsound.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut last: Option<u64> = None;
    loop {
        let trust_user = config.read().await.trust_user_certs;
        let fp = tokio::task::spawn_blocking(move || sources_fingerprint(trust_user))
            .await
            .unwrap_or(0);
        let changed = match last {
            None => {
                // Daemon start: sync once when there is anything to inject or to clean up.
                let custom_any = !certparse::list_dir(&custom_dir()).is_empty();
                custom_any || trust_user || injected_list_path().exists()
            }
            Some(prev) => prev != fp,
        };
        if changed {
            request_sync();
        }
        last = Some(fp);
        tokio::time::sleep(WATCH_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn apex_store_only_counts_on_android_14_and_later() {
        assert_eq!(super::trust_store_dirs(Some(33)), &[super::SYSTEM_CACERTS]);
        assert_eq!(super::trust_store_dirs(Some(30)), &[super::SYSTEM_CACERTS]);
        assert_eq!(
            super::trust_store_dirs(Some(34)),
            &[super::APEX_CACERTS, super::SYSTEM_CACERTS]
        );
        assert_eq!(
            super::trust_store_dirs(None),
            &[super::APEX_CACERTS, super::SYSTEM_CACERTS]
        );
    }

    use super::parse_progress;

    #[test]
    fn apply_progress_file_is_parsed_strictly() {
        assert_eq!(parse_progress("37 118\n"), Some((37, 118)));
        assert_eq!(parse_progress("118 118"), Some((118, 118)));
        assert_eq!(
            parse_progress("120 118"),
            Some((118, 118)),
            "never more than the total"
        );
        assert_eq!(
            parse_progress("0 0"),
            None,
            "no namespaces yet = no progress"
        );
        assert_eq!(parse_progress(""), None);
        assert_eq!(parse_progress("12"), None, "partial write");
        assert_eq!(parse_progress("a b"), None);
        assert_eq!(parse_progress("1 2 3"), None);
    }

    #[test]
    fn export_is_only_the_module_certificate() {
        let pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let (code, user) = super::export_of("user", "aabbccdd.0", pem);
        assert_eq!(code, 200);
        assert_eq!(user["filename"], "ihateads-user-ca.crt");
        assert_eq!(user["pem"], pem);
        let (code, system) = super::export_of("system", "aabbccdd.0", pem);
        assert_eq!(code, 200);
        assert_eq!(system["filename"], "aabbccdd.0");
        assert_eq!(system["pem"], pem);
        assert_eq!(user["pem"], system["pem"]);
        assert_eq!(super::export_of("other", "aabbccdd.0", pem).0, 400);
        assert_eq!(super::export_of("user", "", pem).0, 404);
        assert_eq!(super::export_of("system", "aabbccdd.0", "").0, 404);
    }
}

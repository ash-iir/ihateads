//! `GM_download` straight to the phone's Download folder.
//!
//! A script with `@grant GM_download` asks the daemon (same-origin
//! `POST /__ihateads_us__/dl`) to fetch a file and save it in the Download folder, so large
//! files do not pass through page memory as a blob and the browser's "multiple downloads"
//! prompt does not get in the way. The same rules as `GM_xmlhttpRequest` apply: https only,
//! the script's `@connect` hosts (or the page host), public IPs only, no browser cookies.
//! Only file types on the allowlist are saved, names are cleaned, and an existing file is
//! never replaced.

use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const DL_PATH: &str = "/__ihateads_us__/dl";

#[derive(Debug, Deserialize)]
pub struct DlReq {
    pub id: String,
    pub url: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
}

/// File types a script may save (media, documents, archives, subtitles, text).
const ALLOWED_EXT: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "webp", "avif", "bmp", "svg", "heic", "mp4", "webm", "mkv", "mov", "m4v", "avi",
    "3gp", "ts", "mp3", "m4a", "aac", "ogg", "opus", "wav", "flac", "pdf", "epub", "txt", "md", "json", "csv",
    "xml", "html", "srt", "vtt", "ass", "lrc", "zip", "7z", "rar", "tar", "gz", "cbz", "cbr", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "odt", "ods",
];

fn downloads_dir() -> PathBuf {
    #[cfg(test)]
    {
        std::env::temp_dir().join("ihateads-test-downloads")
    }
    #[cfg(not(test))]
    {
        PathBuf::from("/data/media/0/Download")
    }
}

fn ext_of(name: &str) -> Option<String> {
    let (stem, ext) = name.rsplit_once('.')?;
    if stem.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

/// Last path segment of a URL, percent-decoded where it is plain UTF-8.
fn name_from_url(url: &str) -> String {
    let path = url.split(['?', '#']).next().unwrap_or("");
    let seg = path.rsplit('/').next().unwrap_or("");
    let mut out = Vec::new();
    let b = seg.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&seg[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

/// A safe file name: no path parts, no control or reserved characters, at most 120 chars,
/// with an allowed extension. `None` when the type is not allowed.
pub fn safe_name(name: &str, url: &str) -> Option<String> {
    let raw = if name.trim().is_empty() { name_from_url(url) } else { name.to_string() };
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut clean: String = base
        .chars()
        .map(|c| if c.is_control() || "<>:\"|?*".contains(c) { '_' } else { c })
        .collect();
    clean = clean.trim().trim_start_matches('.').trim().to_string();
    if clean.chars().count() > 120 {
        let ext = ext_of(&clean).unwrap_or_default();
        let keep: String = clean.chars().take(110).collect();
        clean = if ext.is_empty() { keep } else { format!("{}.{}", keep.trim_end_matches('.'), ext) };
    }
    let ext = ext_of(&clean)?;
    if !ALLOWED_EXT.contains(&ext.as_str()) {
        return None;
    }
    Some(clean)
}

/// `name.ext`, `name (1).ext`, … : the first that does not exist yet.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    for i in 1..1000 {
        let n = if ext.is_empty() { format!("{} ({})", stem, i) } else { format!("{} ({}).{}", stem, i, ext) };
        let q = dir.join(n);
        if !q.exists() {
            return q;
        }
    }
    dir.join(format!("{}-{}", crate::stats::unix_now(), name))
}

/// Fetch `req.url` (rules of `gm_xhr`) and save it. Returns (file name, bytes).
pub async fn save(
    req: &DlReq,
    page_host: &str,
    connects: &[String],
    browser_ua: Option<&str>,
) -> Result<(String, usize), String> {
    if !req.url.trim().starts_with("https://") {
        return Err("only https downloads".into());
    }
    // Check the type before fetching when the name already tells it.
    if !req.name.trim().is_empty() && safe_name(&req.name, &req.url).is_none() {
        return Err("file type not allowed".into());
    }
    let xr = crate::gm_xhr::XhrReq {
        id: req.id.clone(),
        url: req.url.clone(),
        method: "GET".into(),
        headers: req.headers.clone(),
        data: None,
        data_b64: false,
        big: true,
    };
    let r = crate::gm_xhr::perform(&xr, page_host, connects, browser_ua).await?;
    if !(200..300).contains(&r.status) {
        return Err(format!("HTTP {}", r.status));
    }
    let name = safe_name(&req.name, &r.final_url)
        .or_else(|| safe_name(&req.name, &req.url))
        .ok_or_else(|| "file type not allowed".to_string())?;
    let dir = downloads_dir();
    tokio::fs::create_dir_all(&dir).await.map_err(|e| e.to_string())?;
    let path = unique_path(&dir, &name);
    let tmp = dir.join(format!(".ihateads-{}.part", crate::stats::unix_now()));
    tokio::fs::write(&tmp, &r.body).await.map_err(|e| e.to_string())?;
    if let Err(e) = tokio::fs::rename(&tmp, &path).await {
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(e.to_string());
    }
    finish_file(&path).await;
    let saved = path.file_name().and_then(|n| n.to_str()).unwrap_or(&name).to_string();
    Ok((saved, r.body.len()))
}

/// Save `bytes` as `name` in the Download folder (a new name when one exists). Returns the
/// path as the Files app shows it.
pub async fn save_bytes(name: &str, bytes: &[u8]) -> Result<String, String> {
    let dir = downloads_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = unique_path(&dir, name);
    std::fs::write(&path, bytes).map_err(|e| e.to_string())?;
    finish_file(&path).await;
    Ok(path.to_string_lossy().replace("/data/media/0/", "/storage/emulated/0/"))
}

/// Give the file to the media storage owner and let the gallery / Files app see it.
#[cfg(not(test))]
async fn finish_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o664));
    // media_rw (1023): the owner of files in /data/media.
    let _ = std::os::unix::fs::chown(path, Some(1023), Some(1023));
    let shown = path.to_string_lossy().replace("/data/media/0/", "/storage/emulated/0/");
    let mut cmd = tokio::process::Command::new("am");
    cmd.args([
        "broadcast",
        "-a",
        "android.intent.action.MEDIA_SCANNER_SCAN_FILE",
        "-d",
        &format!("file://{}", shown),
    ]);
    let _ = crate::proc_run::status(cmd, std::time::Duration::from_secs(5)).await;
}

#[cfg(test)]
async fn finish_file(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned_and_typed() {
        assert_eq!(safe_name("video.mp4", "").as_deref(), Some("video.mp4"));
        assert_eq!(safe_name("../../etc/passwd.txt", "").as_deref(), Some("passwd.txt"));
        assert_eq!(safe_name("a/b\\c.png", "").as_deref(), Some("c.png"));
        assert_eq!(safe_name("x<y>:z.JPG", "").as_deref(), Some("x_y__z.JPG"));
        assert_eq!(safe_name("", "https://cdn.x/v/My%20Clip.webm?sig=1").as_deref(), Some("My Clip.webm"));
        assert!(safe_name("app.apk", "").is_none());
        assert!(safe_name("run.sh", "").is_none());
        assert!(safe_name("noext", "").is_none());
        assert!(safe_name(".mp4", "").is_none());
        assert!(safe_name("", "https://cdn.x/").is_none());
        let long = format!("{}.mp4", "a".repeat(300));
        let n = safe_name(&long, "").unwrap();
        assert!(n.chars().count() <= 120 && n.ends_with(".mp4"));
    }

    #[test]
    fn unique_names() {
        let d = std::env::temp_dir().join("ihateads-test-unique");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(unique_path(&d, "a.mp4"), d.join("a.mp4"));
        std::fs::write(d.join("a.mp4"), b"1").unwrap();
        assert_eq!(unique_path(&d, "a.mp4"), d.join("a (1).mp4"));
        std::fs::write(d.join("a (1).mp4"), b"1").unwrap();
        assert_eq!(unique_path(&d, "a.mp4"), d.join("a (2).mp4"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn refuses_before_fetching() {
        let r = DlReq { id: "x".into(), url: "http://a.com/v.mp4".into(), name: String::new(), headers: vec![] };
        assert!(save(&r, "a.com", &["self".into()], None).await.is_err());
        let r2 = DlReq { id: "x".into(), url: "https://a.com/v.apk".into(), name: "v.apk".into(), headers: vec![] };
        assert_eq!(save(&r2, "a.com", &["self".into()], None).await.unwrap_err(), "file type not allowed");
    }
}

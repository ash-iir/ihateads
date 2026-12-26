//! `GM_download` straight to the phone's Download folder.
//!
//! A script with `@grant GM_download` asks the daemon (same-origin
//! `POST <prefix>dl`) to fetch a file and save it in the Download folder, so large
//! files do not pass through page memory as a blob and the browser's "multiple downloads"
//! prompt does not get in the way. The same rules as `GM_xmlhttpRequest` apply: https only,
//! the script's `@connect` hosts (or the page host), public IPs only, no browser cookies.
//! Only file types on the allowlist are saved, names are cleaned, and an existing file is
//! never replaced.

use serde::Deserialize;
use std::path::{Path, PathBuf};

pub const DL_NAME: &str = "dl";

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
    "jpg", "jpeg", "png", "gif", "webp", "avif", "bmp", "svg", "heic", "mp4", "webm", "mkv", "mov",
    "m4v", "avi", "3gp", "ts", "mp3", "m4a", "aac", "ogg", "opus", "wav", "flac", "pdf", "epub",
    "txt", "md", "json", "csv", "xml", "html", "srt", "vtt", "ass", "lrc", "zip", "7z", "rar",
    "tar", "gz", "cbz", "cbr", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods",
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
        if b[i] == b'%' {
            // On bytes: a `%` followed by a multi-byte character must not split it.
            let hex = b
                .get(i + 1..i + 3)
                .and_then(|h| std::str::from_utf8(h).ok());
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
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
    let raw = if name.trim().is_empty() {
        name_from_url(url)
    } else {
        name.to_string()
    };
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut clean: String = base
        .chars()
        .map(|c| {
            if c.is_control() || "<>:\"|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    clean = clean.trim().trim_start_matches('.').trim().to_string();
    if clean.chars().count() > 120 {
        let ext = ext_of(&clean).unwrap_or_default();
        let keep: String = clean.chars().take(110).collect();
        clean = if ext.is_empty() {
            keep
        } else {
            format!("{}.{}", keep.trim_end_matches('.'), ext)
        };
    }
    let ext = ext_of(&clean)?;
    if !ALLOWED_EXT.contains(&ext.as_str()) {
        return None;
    }
    Some(clean)
}

/// The names tried for `name`, in order: `name.ext`, `name (1).ext`, …, `name (999).ext`.
fn candidate_names(name: &str) -> impl Iterator<Item = String> + '_ {
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    std::iter::once(name.to_string()).chain((1..1000).map(move |i| {
        if ext.is_empty() {
            format!("{} ({})", stem, i)
        } else {
            format!("{} ({}).{}", stem, i, ext)
        }
    }))
}

/// `name.ext`, `name (1).ext`, … : the first name that is free (a symlink, even a dangling
/// one, counts as taken). Only a hint: `write_new_file` claims the name atomically.
#[cfg(test)]
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    candidate_names(name)
        .map(|n| dir.join(n))
        .find(|p| std::fs::symlink_metadata(p).is_err())
        .unwrap_or_else(|| dir.join(format!("{}-{}", random_hex(4), name)))
}

fn random_hex(n: usize) -> String {
    use ring::rand::SecureRandom;
    let mut buf = vec![0u8; n];
    if ring::rand::SystemRandom::new().fill(&mut buf).is_err() {
        // Still unique enough for a temp name next to `O_EXCL`; never predictable alone.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        return format!("{:x}{:x}", t, std::process::id());
    }
    buf.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Writes `bytes` to a new file in `dir` named `name` (or `name (n).ext` when taken) and
/// returns its path. Never follows a symlink and never replaces anything: the data goes to a
/// fresh random temp file opened with `O_CREAT|O_EXCL|O_NOFOLLOW`, gets its mode and owner on
/// the open descriptor, and is then hard-linked under the final name (which fails if the name
/// exists, symlinks included). Blocking.
fn write_new_file(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = dir.join(format!(".ihateads-{}.part", random_hex(12)));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o664)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    let res = (|| {
        f.write_all(bytes)?;
        set_owner_on_fd(&f)?;
        f.sync_all()
    })();
    drop(f);
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let mut last = std::io::Error::new(std::io::ErrorKind::AlreadyExists, "no free file name");
    let names = candidate_names(name).chain(std::iter::once(format!("{}-{}", random_hex(4), name)));
    for n in names {
        let path = dir.join(n);
        match std::fs::hard_link(&tmp, &path) {
            Ok(()) => {
                let _ = std::fs::remove_file(&tmp);
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = e,
            // A file system without hard links: rename onto a name that was free a moment
            // ago (rename never follows a symlink at the target, it would replace the link).
            Err(_) if std::fs::symlink_metadata(&path).is_err() => {
                match std::fs::rename(&tmp, &path) {
                    Ok(()) => return Ok(path),
                    Err(e) => {
                        last = e;
                        break;
                    }
                }
            }
            Err(e) => last = e,
        }
    }
    let _ = std::fs::remove_file(&tmp);
    Err(last)
}

/// Mode 0664 and the media storage owner (media_rw, 1023), set on the open file so nothing
/// a path could point elsewhere is touched.
fn set_owner_on_fd(f: &std::fs::File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: `f` is an open file for the duration of both calls.
    unsafe {
        if libc::fchmod(f.as_raw_fd(), 0o664) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::geteuid() == 0 && !cfg!(test) {
            libc::fchown(f.as_raw_fd(), 1023, 1023);
        }
    }
    Ok(())
}

async fn write_new_file_async(
    dir: PathBuf,
    name: String,
    bytes: Vec<u8>,
) -> Result<PathBuf, String> {
    tokio::task::spawn_blocking(move || write_new_file(&dir, &name, &bytes))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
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
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| e.to_string())?;
    let len = r.body.len();
    let path = write_new_file_async(dir, name.clone(), r.body).await?;
    finish_file(&path).await;
    let saved = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&name)
        .to_string();
    Ok((saved, len))
}

/// Save `bytes` as `name` in the Download folder (a new name when one exists). Returns the
/// path as the Files app shows it.
pub async fn save_bytes(name: &str, bytes: &[u8]) -> Result<String, String> {
    let dir = downloads_dir();
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| e.to_string())?;
    let path = write_new_file_async(dir, name.to_string(), bytes.to_vec()).await?;
    finish_file(&path).await;
    Ok(path
        .to_string_lossy()
        .replace("/data/media/0/", "/storage/emulated/0/"))
}

/// Let the gallery / Files app see the file (its mode and owner were set when it was written).
#[cfg(not(test))]
async fn finish_file(path: &Path) {
    let shown = path
        .to_string_lossy()
        .replace("/data/media/0/", "/storage/emulated/0/");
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
    fn percent_before_multibyte_character_does_not_panic() {
        assert_eq!(name_from_url("https://x/f%\u{20ac}.mp4"), "f%\u{20ac}.mp4");
        assert_eq!(
            name_from_url("https://x/f%a\u{20ac}.mp4"),
            "f%a\u{20ac}.mp4"
        );
        assert_eq!(name_from_url("https://x/a%41.mp4"), "aA.mp4");
        assert_eq!(name_from_url("https://x/a%4"), "a%4");
    }

    #[test]
    fn names_are_cleaned_and_typed() {
        assert_eq!(safe_name("video.mp4", "").as_deref(), Some("video.mp4"));
        assert_eq!(
            safe_name("../../etc/passwd.txt", "").as_deref(),
            Some("passwd.txt")
        );
        assert_eq!(safe_name("a/b\\c.png", "").as_deref(), Some("c.png"));
        assert_eq!(safe_name("x<y>:z.JPG", "").as_deref(), Some("x_y__z.JPG"));
        assert_eq!(
            safe_name("", "https://cdn.x/v/My%20Clip.webm?sig=1").as_deref(),
            Some("My Clip.webm")
        );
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
        std::os::unix::fs::symlink(d.join("gone"), d.join("a (2).mp4")).unwrap();
        assert_eq!(unique_path(&d, "a.mp4"), d.join("a (3).mp4"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn writes_never_follow_or_replace() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("ihateads-test-newfile-{}", random_hex(4)));
        std::fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim.txt");
        std::fs::write(&victim, b"keep").unwrap();
        // A dangling and a live symlink under the wanted names.
        std::os::unix::fs::symlink(d.join("nowhere"), d.join("a.png")).unwrap();
        std::os::unix::fs::symlink(&victim, d.join("a (1).png")).unwrap();
        let p = write_new_file(&d, "a.png", b"PNG").unwrap();
        assert_eq!(p, d.join("a (2).png"));
        assert_eq!(std::fs::read(&p).unwrap(), b"PNG");
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert!(!d.join("nowhere").exists());
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o664
        );
        // An existing regular file is never replaced either.
        let q = write_new_file(&d, "victim.txt", b"new").unwrap();
        assert_eq!(q, d.join("victim (1).txt"));
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        // No temp files left behind; temp names are random.
        let leftovers: Vec<_> = std::fs::read_dir(&d)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".part"))
            .collect();
        assert!(leftovers.is_empty());
        assert_ne!(random_hex(12), random_hex(12));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[tokio::test]
    async fn refuses_before_fetching() {
        let r = DlReq {
            id: "x".into(),
            url: "http://a.com/v.mp4".into(),
            name: String::new(),
            headers: vec![],
        };
        assert!(save(&r, "a.com", &["self".into()], None).await.is_err());
        let r2 = DlReq {
            id: "x".into(),
            url: "https://a.com/v.apk".into(),
            name: "v.apk".into(),
            headers: vec![],
        };
        assert_eq!(
            save(&r2, "a.com", &["self".into()], None)
                .await
                .unwrap_err(),
            "file type not allowed"
        );
    }
}

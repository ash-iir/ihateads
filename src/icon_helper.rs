//! App icons through Android's PackageManager (issue #25, v1.0.124).
//!
//! Scanning an APK's ZIP entries by file name picks wrong images for apps with obfuscated
//! resource names (`res/a3.png`), adaptive / vector (XML) launcher icons, or a
//! `ic_launcher_foreground` layer. Only the framework resolves `android:icon` correctly, so the
//! daemon keeps ONE small helper (`ihateads.IconDump`, run with `app_process` from
//! `bin/ihateads-icons.jar`) that asks PackageManager for the launcher icon and returns PNG bytes.
//!
//! Bounded like every other child (v1.0.123): own process group, whole group killed on a
//! stuck request, on idle (no request for `IDLE_SECS`) and when the daemon exits
//! (`kill_on_drop`). A helper that cannot start is not retried for `RETRY_BACKOFF`, and the
//! caller falls back to the APK scan.

use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

pub const HELPER_JAR: &str = "/data/adb/modules/ihateads/bin/ihateads-icons.jar";
const HELPER_CLASS: &str = "ihateads.IconDump";
const HANDSHAKE: &str = "IHAI1";
/// Icon edge in px (the WebUI shows 40-48 CSS px on 3-4x screens).
pub const ICON_SIZE: u32 = 192;
/// Larger answers are treated as a broken stream.
const MAX_ICON_BYTES: usize = 4 * 1024 * 1024;
const IDLE_SECS: u64 = 45;
const RETRY_BACKOFF: Duration = Duration::from_secs(600);

#[derive(Clone, Copy)]
pub struct Limits {
    /// app_process start + PackageManager connect.
    pub start: Duration,
    /// One icon (resource load + render + PNG encode).
    pub request: Duration,
}

pub const LIMITS: Limits = Limits {
    start: Duration::from_secs(15),
    request: Duration::from_secs(8),
};

/// One request's outcome.
#[derive(Debug, PartialEq, Eq)]
pub enum IconAnswer {
    /// PNG bytes from PackageManager.
    Png(Vec<u8>),
    /// The helper answered: package unknown / nothing to draw.
    NoIcon,
    /// The helper is unavailable or broke (start failure, timeout, bad stream).
    Unavailable,
}

struct Helper {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    last_used: Instant,
}

impl Helper {
    fn kill(mut self) {
        if let Some(pid) = self.child.id() {
            if pid > 1 && pid <= i32::MAX as u32 {
                // SAFETY: `kill` only sends a signal; the negative pid targets the child's process group and the pid is a live child id in range.
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
        }
        let _ = self.child.start_kill();
    }
}

#[derive(Default)]
struct State {
    helper: Option<Helper>,
    failed_at: Option<Instant>,
}

/// A long-lived helper process speaking the IconDump protocol.
pub struct IconService {
    state: Mutex<State>,
    program: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
    limits: Limits,
    reaper_started: AtomicBool,
}

impl IconService {
    pub fn new(program: &str, args: &[&str], env: &[(&str, &str)], limits: Limits) -> Self {
        IconService {
            state: Mutex::new(State::default()),
            program: program.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            limits,
            reaper_started: AtomicBool::new(false),
        }
    }

    /// The real helper: `CLASSPATH=<jar> app_process /system/bin ihateads.IconDump`.
    pub fn android() -> Self {
        let app_process = if Path::new("/system/bin/app_process").exists() {
            "/system/bin/app_process"
        } else {
            "app_process"
        };
        IconService::new(
            app_process,
            &["/system/bin", HELPER_CLASS],
            &[("CLASSPATH", HELPER_JAR)],
            LIMITS,
        )
    }

    async fn spawn(&self) -> Option<Helper> {
        let mut cmd = tokio::process::Command::new(&self.program);
        cmd.args(&self.args);
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        // The daemon's own cwd is often a deleted installer dir (`/dev/tmp (deleted)` after a
        // zero-reboot install), and ART's app_process segfaults on start in a deleted cwd.
        cmd.current_dir("/");
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::null());
        cmd.process_group(0);
        cmd.kill_on_drop(true);
        let mut child = cmd.spawn().ok()?;
        let stdin = child.stdin.take()?;
        let stdout = BufReader::new(child.stdout.take()?);
        let mut helper = Helper {
            child,
            stdin,
            stdout,
            last_used: Instant::now(),
        };
        let mut line = String::new();
        let ok = matches!(
            tokio::time::timeout(self.limits.start, helper.stdout.read_line(&mut line)).await,
            Ok(Ok(n)) if n > 0 && line.trim_end() == HANDSHAKE
        );
        if ok {
            Some(helper)
        } else {
            eprintln!("[icons] icon helper did not start; using the APK scan");
            helper.kill();
            None
        }
    }

    async fn ask(
        &self,
        helper: &mut Helper,
        pkg: &str,
        size: u32,
    ) -> std::io::Result<Option<Vec<u8>>> {
        let req = format!("{} {}\n", pkg, size);
        let io = async {
            helper.stdin.write_all(req.as_bytes()).await?;
            helper.stdin.flush().await?;
            let mut len = [0u8; 4];
            helper.stdout.read_exact(&mut len).await?;
            let n = u32::from_be_bytes(len) as usize;
            if n == 0 {
                return Ok(None);
            }
            if n > MAX_ICON_BYTES {
                return Err(std::io::Error::other("icon answer too large"));
            }
            let mut buf = vec![0u8; n];
            helper.stdout.read_exact(&mut buf).await?;
            Ok(Some(buf))
        };
        match tokio::time::timeout(self.limits.request, io).await {
            Ok(r) => r,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "icon helper timed out",
            )),
        }
    }

    /// Ask the helper for `pkg`'s launcher icon. `pkg` must already be validated.
    pub async fn icon(&'static self, pkg: &str, size: u32) -> IconAnswer {
        if !valid_package(pkg) {
            return IconAnswer::NoIcon;
        }
        self.start_reaper();
        let mut st = self.state.lock().await;
        if st.helper.is_none() {
            if st.failed_at.is_some_and(|t| t.elapsed() < RETRY_BACKOFF) {
                return IconAnswer::Unavailable;
            }
            match self.spawn().await {
                Some(h) => {
                    st.helper = Some(h);
                    st.failed_at = None;
                }
                None => {
                    st.failed_at = Some(Instant::now());
                    return IconAnswer::Unavailable;
                }
            }
        }
        let Some(helper) = st.helper.as_mut() else {
            return IconAnswer::Unavailable;
        };
        let res = self.ask(helper, pkg, size).await;
        helper.last_used = Instant::now();
        match res {
            Ok(Some(bytes)) if is_png(&bytes) => IconAnswer::Png(bytes),
            Ok(Some(_)) | Ok(None) => IconAnswer::NoIcon,
            Err(e) => {
                eprintln!("[icons] {}: {}; helper killed", pkg, e);
                if let Some(h) = st.helper.take() {
                    h.kill();
                }
                IconAnswer::Unavailable
            }
        }
    }

    /// Stop an idle helper (it holds ~40 MB of ART heap while running).
    pub async fn reap_idle(&self, idle: Duration) -> bool {
        let mut st = self.state.lock().await;
        if st
            .helper
            .as_ref()
            .is_some_and(|h| h.last_used.elapsed() >= idle)
        {
            if let Some(h) = st.helper.take() {
                h.kill();
            }
            return true;
        }
        false
    }

    #[cfg(test)]
    pub async fn is_running(&self) -> bool {
        self.state.lock().await.helper.is_some()
    }

    fn start_reaper(&'static self) {
        if self.reaper_started.swap(true, Ordering::SeqCst) {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        tokio::spawn(crate::supervise("icon-reaper", move || async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                self.reap_idle(Duration::from_secs(IDLE_SECS)).await;
            }
        }));
    }
}

pub fn valid_package(pkg: &str) -> bool {
    !pkg.is_empty()
        && pkg.len() <= 255
        && pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

pub fn is_png(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n")
}

static SERVICE: std::sync::OnceLock<IconService> = std::sync::OnceLock::new();

/// The daemon's helper, or None when the module ships no helper jar.
pub fn service() -> Option<&'static IconService> {
    if !Path::new(HELPER_JAR).is_file() {
        return None;
    }
    Some(SERVICE.get_or_init(IconService::android))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: Limits = Limits {
        start: Duration::from_secs(5),
        request: Duration::from_millis(1500),
    };

    // A stand-in for IconDump: handshake, then "good" -> 8-byte PNG signature,
    // "bad" -> 4 non-PNG bytes, "hang" -> never answers, anything else -> no icon.
    // It only shakes hands when started in `/` (app_process crashes in a deleted cwd).
    const FAKE: &str = r#"[ "$(pwd)" = / ] || exit 3
printf 'IHAI1\n'
while read p s; do
  case "$p" in
    good) printf '\000\000\000\010\211PNG\r\n\032\n' ;;
    bad) printf '\000\000\000\004abcd' ;;
    hang) sleep 30 ;;
    *) printf '\000\000\000\000' ;;
  esac
done"#;

    fn leak(s: IconService) -> &'static IconService {
        Box::leak(Box::new(s))
    }

    #[tokio::test]
    async fn helper_protocol_png_noicon_and_reuse() {
        let svc = leak(IconService::new("sh", &["-c", FAKE], &[], FAST));
        assert_eq!(
            svc.icon("good", 192).await,
            IconAnswer::Png(b"\x89PNG\r\n\x1a\n".to_vec())
        );
        assert!(svc.is_running().await);
        // Same process answers the next requests.
        assert_eq!(
            svc.icon("com.example.missing", 192).await,
            IconAnswer::NoIcon
        );
        assert_eq!(svc.icon("bad", 192).await, IconAnswer::NoIcon);
        assert_eq!(
            svc.icon("good", 192).await,
            IconAnswer::Png(b"\x89PNG\r\n\x1a\n".to_vec())
        );
        // Invalid package names never reach the helper.
        assert_eq!(svc.icon("a b", 192).await, IconAnswer::NoIcon);
        assert_eq!(svc.icon("x\ngood", 192).await, IconAnswer::NoIcon);
        assert!(svc.reap_idle(Duration::from_secs(0)).await);
        assert!(!svc.is_running().await);
        // Restarts on demand after the idle stop.
        assert_eq!(
            svc.icon("good", 192).await,
            IconAnswer::Png(b"\x89PNG\r\n\x1a\n".to_vec())
        );
    }

    #[tokio::test]
    async fn helper_hang_is_killed_and_restarted() {
        let svc = leak(IconService::new("sh", &["-c", FAKE], &[], FAST));
        let t = Instant::now();
        assert_eq!(svc.icon("hang", 192).await, IconAnswer::Unavailable);
        assert!(t.elapsed() < Duration::from_secs(10));
        assert!(!svc.is_running().await);
        // A hang is not a start failure: the next request starts a fresh helper.
        assert_eq!(
            svc.icon("good", 192).await,
            IconAnswer::Png(b"\x89PNG\r\n\x1a\n".to_vec())
        );
    }

    #[tokio::test]
    async fn helper_that_cannot_start_backs_off() {
        // No handshake: prints something else and exits.
        let svc = leak(IconService::new("sh", &["-c", "echo nope"], &[], FAST));
        assert_eq!(svc.icon("good", 192).await, IconAnswer::Unavailable);
        assert!(!svc.is_running().await);
        // Within the back-off window it is not started again (answers at once).
        let t = Instant::now();
        assert_eq!(svc.icon("good", 192).await, IconAnswer::Unavailable);
        assert!(t.elapsed() < Duration::from_millis(500));
        let missing = leak(IconService::new("/nonexistent/app_process", &[], &[], FAST));
        assert_eq!(missing.icon("good", 192).await, IconAnswer::Unavailable);
    }

    #[test]
    fn package_validation() {
        assert!(valid_package("com.facebook.aura.clone1"));
        assert!(valid_package("org.chromium.webapk.a2bb3e88c653fd87e_v2"));
        assert!(!valid_package(""));
        assert!(!valid_package("com.x;id"));
        assert!(!valid_package(&"a".repeat(256)));
        assert!(is_png(b"\x89PNG\r\n\x1a\nrest"));
        assert!(!is_png(b"RIFF....WEBP"));
    }
}

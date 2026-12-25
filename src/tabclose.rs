//! "Close tab" on the scam warning page (v1.0.150).
//!
//! A web page cannot close a tab the user opened (`window.close()` is ignored), so the daemon
//! closes it with root: it sends the browser's own "close tab" keyboard shortcut (Ctrl+W) to the
//! phone screen. This is only offered where it was verified to work and is only ever sent when it
//! can only reach the browser that asked:
//!
//! - the requesting app (socket owner uid of the warning-page connection) is exactly one package
//!   from [`CLOSE_TAB_PACKAGES`] (Chrome channels);
//! - Android 13+ (`input keycombination`);
//! - right before the keys are sent, that package owns the focused window **and** the focused
//!   activity of the built-in screen (display 0) for the same Android user; otherwise nothing is
//!   sent;
//! - the request carries a one-time close token of the warning page (see `scam.rs`), so another
//!   site can never trigger it.

use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Browsers whose "close tab" shortcut (Ctrl+W) was checked on a real device.
pub const CLOSE_TAB_PACKAGES: &[&str] = &[
    "com.android.chrome",
    "com.chrome.beta",
    "com.chrome.dev",
    "com.chrome.canary",
];

const TOOL_LIMIT: Duration = Duration::from_secs(5);
const FOCUS_TRIES: u32 = 6;
const FOCUS_RETRY_GAP: Duration = Duration::from_millis(150);
const PKG_CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const PKG_CACHE_MAX: usize = 32;

/// `package:<name> uid:<uid>` lines of `cmd package list packages --uid <uid> --user <user>`
/// → package names whose uid matches. The listing is for the uid's own Android user, so a row
/// that shows only the app id (`uid % 100000`) counts as well.
pub fn parse_uid_packages(out: &str, uid: u32) -> Vec<String> {
    let mut pkgs = Vec::new();
    for line in out.lines() {
        let mut name = None;
        let mut line_uid = None;
        for part in line.split_whitespace() {
            if let Some(p) = part.strip_prefix("package:") {
                name = Some(p);
            } else if let Some(u) = part.strip_prefix("uid:") {
                line_uid = u.split(',').next().and_then(|u| u.parse::<u32>().ok());
            }
        }
        if let (Some(n), Some(u)) = (name, line_uid) {
            if (u == uid || u == uid % 100_000)
                && !n.is_empty()
                && !pkgs.iter().any(|p: &String| p == n)
            {
                pkgs.push(n.to_string());
            }
        }
    }
    pkgs
}

/// The one supported browser package behind `uid` (`None` for shared uids or other apps).
pub fn supported_package(pkgs: &[String]) -> Option<String> {
    match pkgs {
        [one] if CLOSE_TAB_PACKAGES.contains(&one.as_str()) => Some(one.clone()),
        _ => None,
    }
}

/// An Android user id and a package name.
type Owner = (u32, String);

/// `(user, package)` from `Window{hash u0 pkg/activity}` or `ActivityRecord{hash u0 pkg/act t1}`.
fn parse_record(rec: &str) -> Option<Owner> {
    let inner = rec.split_once('{')?.1;
    let inner = inner.trim_end_matches('}');
    let mut it = inner.split_whitespace();
    let _hash = it.next()?;
    let user = it.next()?.strip_prefix('u')?.parse::<u32>().ok()?;
    let comp = it.next()?;
    let (pkg, _act) = comp.split_once('/')?;
    if pkg.is_empty() || pkg.contains(' ') {
        return None;
    }
    Some((user, pkg.to_string()))
}

/// Focused window and focused activity of display `display` in `dumpsys window displays`.
pub fn parse_display_focus(dump: &str, display: u32) -> (Option<Owner>, Option<Owner>) {
    let mut in_display = false;
    let mut window = None;
    let mut app = None;
    for line in dump.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Display: mDisplayId=") {
            if in_display {
                break;
            }
            let id = rest
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or("");
            in_display = id.parse::<u32>().ok() == Some(display);
            continue;
        }
        if !in_display {
            continue;
        }
        if let Some(rec) = t.strip_prefix("mCurrentFocus=") {
            if window.is_none() {
                window = Some(parse_record(rec));
            }
        } else if let Some(rec) = t.strip_prefix("mFocusedApp=") {
            if app.is_none() {
                app = Some(parse_record(rec));
            }
        }
    }
    (window.flatten(), app.flatten())
}

/// True only when `pkg` (Android user of `uid`) owns both the focused window and the focused
/// activity of the built-in screen.
pub fn browser_has_focus(dump: &str, uid: u32, pkg: &str) -> bool {
    let user = uid / 100_000;
    let (win, app) = parse_display_focus(dump, 0);
    matches!((win, app), (Some((wu, wp)), Some((au, ap))) if wu == user && au == user && wp == pkg && ap == pkg)
}

// ------------------------------------------------------------------ device side

static SDK: AtomicI32 = AtomicI32::new(0);
#[allow(clippy::type_complexity)]
static PKG_CACHE: Mutex<Vec<(u32, Vec<String>, Instant)>> = Mutex::new(Vec::new());

async fn tool_stdout(prog: &str, args: &[&str]) -> Option<String> {
    let out = crate::proc_run::output(crate::proc_run::cmd(prog, args), TOOL_LIMIT)
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

async fn sdk_level() -> i32 {
    let cached = SDK.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let v = tool_stdout("getprop", &["ro.build.version.sdk"])
        .await
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(-1);
    if v > 0 {
        SDK.store(v, Ordering::Relaxed);
    }
    v
}

async fn packages_for_uid(uid: u32) -> Vec<String> {
    let now = Instant::now();
    if let Ok(cache) = PKG_CACHE.lock() {
        if let Some((_, p, _)) = cache
            .iter()
            .find(|(u, _, at)| *u == uid && now.duration_since(*at) < PKG_CACHE_TTL)
        {
            return p.clone();
        }
    }
    let uid_s = uid.to_string();
    // Without `--user` the listing is for user 0 only, so a work-profile or secondary-user
    // browser (uid 10xxxxx and up) would never be found.
    let user_s = (uid / 100_000).to_string();
    let Some(out) = tool_stdout("cmd", &package_list_args(&uid_s, &user_s)).await else {
        return Vec::new();
    };
    let pkgs = parse_uid_packages(&out, uid);
    if let Ok(mut cache) = PKG_CACHE.lock() {
        cache.retain(|(u, _, at)| *u != uid && now.duration_since(*at) < PKG_CACHE_TTL);
        if cache.len() >= PKG_CACHE_MAX {
            cache.remove(0);
        }
        cache.push((uid, pkgs.clone(), now));
    }
    pkgs
}

/// Arguments of the package listing for one uid of one Android user.
fn package_list_args<'a>(uid: &'a str, user: &'a str) -> [&'a str; 7] {
    ["package", "list", "packages", "--uid", uid, "--user", user]
}

/// The browser package "Close tab" may act for, when the page is shown to `uid`.
pub async fn close_package_for(uid: Option<u32>) -> Option<String> {
    let uid = uid.filter(|&u| u % 100_000 >= 10_000)?;
    if sdk_level().await < 33 {
        return None;
    }
    supported_package(&packages_for_uid(uid).await)
}

/// Why a close was not done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseRefused {
    Unsupported,
    NotFocused,
    InputFailed,
}

/// Checks that the browser is in front, then reports whether the keys may be sent. Split from
/// [`send_close_keys`] so the HTTP answer goes out before the tab disappears.
pub async fn check_focus(uid: u32, pkg: &str) -> Result<(), CloseRefused> {
    if !CLOSE_TAB_PACKAGES.contains(&pkg) {
        return Err(CloseRefused::Unsupported);
    }
    // The press itself can briefly move focus (touch feedback, a closing popup, another app's
    // floating overlay): look a few times before refusing, so one press is enough.
    for attempt in 0..FOCUS_TRIES {
        if attempt > 0 {
            tokio::time::sleep(FOCUS_RETRY_GAP).await;
        }
        if let Some(dump) = tool_stdout("dumpsys", &["window", "displays"]).await {
            if browser_has_focus(&dump, uid, pkg) {
                return Ok(());
            }
        }
    }
    Err(CloseRefused::NotFocused)
}

/// Sends Ctrl+W to the built-in screen, only if the browser still has focus right now. One
/// look, no retries, and the keys follow at once: the shorter the gap, the smaller the chance
/// that the user switched tabs or apps in between.
pub async fn send_close_keys(uid: u32, pkg: &str) -> Result<(), CloseRefused> {
    if !CLOSE_TAB_PACKAGES.contains(&pkg) {
        return Err(CloseRefused::Unsupported);
    }
    match tool_stdout("dumpsys", &["window", "displays"]).await {
        Some(dump) if browser_has_focus(&dump, uid, pkg) => {}
        _ => return Err(CloseRefused::NotFocused),
    }
    let st = crate::proc_run::status(
        crate::proc_run::cmd(
            "input",
            [
                "-d",
                "0",
                "keycombination",
                "KEYCODE_CTRL_LEFT",
                "KEYCODE_W",
            ],
        ),
        TOOL_LIMIT,
    )
    .await
    .map_err(|_| CloseRefused::InputFailed)?;
    if st.success() {
        Ok(())
    } else {
        Err(CloseRefused::InputFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = "WINDOW MANAGER DISPLAY CONTENTS (dumpsys window displays)
  Display: mDisplayId=74
  mCurrentFocus=null
  mFocusedApp=null
  Display: mDisplayId=65 (organized)
  mCurrentFocus=Window{a3bb7ab u0 com.google.android.projection.gearhead/com.google.android.apps.auto.carservice.car.activity.virtualdevice.CarVirtualDeviceActivity}
  mFocusedApp=ActivityRecord{82494544 u0 com.google.android.projection.gearhead/com.google.Car t81290}
  Display: mDisplayId=0 (organized)
    init=1440x3168 640dpi
  mCurrentFocus=Window{c079783 u0 com.android.chrome/com.google.android.apps.chrome.Main}
  mFocusedApp=ActivityRecord{58777764 u0 com.android.chrome/com.google.android.apps.chrome.Main t81246}
";

    #[test]
    fn v150_uid_packages() {
        let out = "package:com.android.chrome uid:10189\npackage:com.other uid:10190\n";
        assert_eq!(
            parse_uid_packages(out, 10189),
            vec!["com.android.chrome".to_string()]
        );
        assert!(parse_uid_packages(out, 10000).is_empty());
        assert_eq!(
            supported_package(&parse_uid_packages(out, 10189)).as_deref(),
            Some("com.android.chrome")
        );
        // Shared uid, other browsers, nothing: never.
        assert_eq!(
            supported_package(&["com.android.chrome".into(), "com.x".into()]),
            None
        );
        assert_eq!(supported_package(&["org.mozilla.firefox".into()]), None);
        assert_eq!(supported_package(&[]), None);
    }

    #[test]
    fn package_listing_names_the_android_user() {
        assert_eq!(
            package_list_args("1010189", "10"),
            ["package", "list", "packages", "--uid", "1010189", "--user", "10"]
        );
        // Work profile: the row may carry the full uid or only the app id.
        let full = "package:com.android.chrome uid:1010189\n";
        let short = "package:com.android.chrome uid:10189\n";
        assert_eq!(
            parse_uid_packages(full, 1_010_189),
            vec!["com.android.chrome".to_string()]
        );
        assert_eq!(
            parse_uid_packages(short, 1_010_189),
            vec!["com.android.chrome".to_string()]
        );
        assert!(parse_uid_packages("package:com.x uid:10190\n", 1_010_189).is_empty());
    }

    #[test]
    fn v150_focus_retry_is_short() {
        // One press must be enough, but a refusal must still come quickly.
        const { assert!(FOCUS_TRIES > 1) };
        assert!(FOCUS_RETRY_GAP * (FOCUS_TRIES - 1) <= Duration::from_secs(1));
    }

    #[test]
    fn v150_focus_only_on_the_phone_screen() {
        assert!(browser_has_focus(DUMP, 10189, "com.android.chrome"));
        // Another Android user, another package.
        assert!(!browser_has_focus(DUMP, 1_010_189, "com.android.chrome"));
        assert!(!browser_has_focus(DUMP, 10189, "com.chrome.beta"));
        // The browser focused only on another display (car screen) does not count.
        let car = DUMP
            .replace("mDisplayId=0 ", "mDisplayId=9 ")
            .replace("mDisplayId=65 ", "mDisplayId=0 ");
        assert!(!browser_has_focus(&car, 10189, "com.android.chrome"));
        // Something else in front (dialog of another app, launcher, nothing).
        let other = DUMP.replace(
            "mCurrentFocus=Window{c079783 u0 com.android.chrome/com.google.android.apps.chrome.Main}",
            "mCurrentFocus=Window{1 u0 com.other.overlay/com.other.Bubble}",
        );
        assert!(!browser_has_focus(&other, 10189, "com.android.chrome"));
        let none = DUMP.replace(
            "mCurrentFocus=Window{c079783 u0 com.android.chrome/com.google.android.apps.chrome.Main}",
            "mCurrentFocus=null",
        );
        assert!(!browser_has_focus(&none, 10189, "com.android.chrome"));
        let popup = DUMP.replace(
            "mCurrentFocus=Window{c079783 u0 com.android.chrome/com.google.android.apps.chrome.Main}",
            "mCurrentFocus=Window{2 u0 PopupWindow:5f1}",
        );
        assert!(!browser_has_focus(&popup, 10189, "com.android.chrome"));
        assert!(!browser_has_focus("", 10189, "com.android.chrome"));
    }
}

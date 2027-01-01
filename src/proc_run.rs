//! Bounded child processes (v1.0.123).
//!
//! Every helper script / Android tool the daemon runs gets a deadline. A child is started in
//! its own process group; on timeout the WHOLE group is SIGKILLed, so a hung `sh` script never
//! leaves an orphaned grandchild behind (v1.0.122 incident: an `iptables.sh sync` child `tr`
//! spun at 100% CPU for 10 h and the 30 s network watcher, which awaited the sync with no
//! deadline, was frozen the whole time).
//!
//! Limits are far above the normal run time (a sync is < 2 s, its lock wait <= 30 s), so only a
//! truly stuck child is ever killed; a killed `iptables.sh` run is retried by the next tick.

use std::io;
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

/// `iptables.sh sync|reload|start|stop`: lock wait (<= 30 s) + rule work.
pub const SCRIPT_TIMEOUT: Duration = Duration::from_secs(120);
/// `wireguard.sh up|stop|reload-exclude`: lock wait (<= 30 s) + routes.
pub const WG_SCRIPT_TIMEOUT: Duration = Duration::from_secs(90);
/// `pm`, `cmd`, `settings`, `ip`, `iptables -S`: binder / netlink round-trips.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(20);

/// `Command::new(prog).args(args)`, for use with [`output`] / [`status`].
pub fn cmd<I, S>(prog: &str, args: I) -> tokio::process::Command
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    let mut c = tokio::process::Command::new(prog);
    c.args(args);
    c
}

/// Helper scripts (`sh ...`) read `config.json`; they must see the latest saved settings.
fn is_script_runner(prog: &std::ffi::OsStr) -> bool {
    let p = prog.to_string_lossy();
    p == "sh" || p.ends_with("/sh")
}

/// Config saves run in the background; a script started right after a change waits for
/// them so it never reads the previous settings.
async fn wait_config_for(prog: &std::ffi::OsStr) {
    if is_script_runner(prog) {
        crate::config::wait_saves().await;
    }
}

fn kill_group(pid: Option<u32>) {
    if let Some(pid) = pid {
        if pid > 1 && pid <= i32::MAX as u32 {
            // Negative pid = the whole process group the child leads.
            // SAFETY: `kill` only sends a signal; the negative pid targets the child's process group and the pid is a live child id in range.
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
    }
}

fn timed_out(what: &str, limit: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "{} timed out after {} s (process group killed)",
            what,
            limit.as_secs()
        ),
    )
}

fn describe(cmd: &tokio::process::Command) -> String {
    let std_cmd = cmd.as_std();
    let mut s = std_cmd.get_program().to_string_lossy().into_owned();
    for a in std_cmd.get_args().take(2) {
        s.push(' ');
        s.push_str(&a.to_string_lossy());
    }
    s
}

/// Like `Command::output()`, with a deadline. Stdin defaults to null (a child must never wait
/// on the daemon's stdin). On timeout the child's process group is killed and `TimedOut` is
/// returned.
pub async fn output(mut cmd: tokio::process::Command, limit: Duration) -> io::Result<Output> {
    wait_config_for(cmd.as_std().get_program()).await;
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.process_group(0);
    cmd.kill_on_drop(true);
    let what = describe(&cmd);
    let child = cmd.spawn()?;
    let pid = child.id();
    match tokio::time::timeout(limit, child.wait_with_output()).await {
        Ok(r) => r,
        Err(_) => {
            kill_group(pid);
            eprintln!(
                "[proc] {} timed out after {} s; process group killed",
                what,
                limit.as_secs()
            );
            Err(timed_out(&what, limit))
        }
    }
}

/// Exit status only (stdout/stderr discarded), with a deadline.
pub async fn status(
    mut cmd: tokio::process::Command,
    limit: Duration,
) -> io::Result<std::process::ExitStatus> {
    wait_config_for(cmd.as_std().get_program()).await;
    cmd.stdout(Stdio::null());
    cmd.stderr(Stdio::null());
    cmd.stdin(Stdio::null());
    cmd.process_group(0);
    cmd.kill_on_drop(true);
    let what = describe(&cmd);
    let mut child = cmd.spawn()?;
    let pid = child.id();
    match tokio::time::timeout(limit, child.wait()).await {
        Ok(r) => r,
        Err(_) => {
            kill_group(pid);
            eprintln!(
                "[proc] {} timed out after {} s; process group killed",
                what,
                limit.as_secs()
            );
            Err(timed_out(&what, limit))
        }
    }
}

/// Blocking variant for non-async contexts (shutdown path, config discovery). Stdout is
/// discarded unless `capture` is set; then it is drained on a helper thread, because
/// `pm list packages` output can exceed the pipe buffer and would otherwise block the child.
pub fn blocking_output(
    mut cmd: std::process::Command,
    limit: Duration,
    capture: bool,
) -> io::Result<Output> {
    use std::io::Read;
    use std::os::unix::process::CommandExt;
    if is_script_runner(cmd.get_program()) {
        crate::config::flush_config_saves(Duration::from_secs(10));
    }
    cmd.stdin(Stdio::null());
    cmd.stderr(Stdio::null());
    cmd.stdout(if capture {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    cmd.process_group(0);
    let mut child = cmd.spawn()?;
    let pid = child.id();
    let reader = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait()? {
            Some(st) => break st,
            None if start.elapsed() >= limit => {
                kill_group(Some(pid));
                let _ = child.kill();
                let _ = child.wait();
                if let Some(r) = reader {
                    let _ = r.join();
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "child timed out (process group killed)",
                ));
            }
            None => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    let stdout = reader.and_then(|r| r.join().ok()).unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn output_returns_normally_within_limit() {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", "echo hi"]);
        let o = output(c, Duration::from_secs(10)).await.unwrap();
        assert!(o.status.success());
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "hi");
    }

    #[tokio::test]
    async fn timeout_kills_whole_group_including_grandchild() {
        let marker = std::env::temp_dir().join(format!("iha-proc-{}", std::process::id()));
        let _ = std::fs::remove_file(&marker);
        // The grandchild writes its pid, then would sleep 30 s; the group kill must take it too.
        let script = format!(
            "sh -c 'echo $$ > {}; exec sleep 30' & wait",
            marker.display()
        );
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", &script]);
        let t0 = Instant::now();
        let r = output(c, Duration::from_millis(700)).await;
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(300));
        let gpid: i32 = std::fs::read_to_string(&marker)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&marker);
        // kill(pid, 0) fails with ESRCH once the grandchild is gone (zombies are reaped by init).
        // SAFETY: `kill(pid, 0)` only probes whether the process exists; it sends no signal.
        let alive = unsafe { libc::kill(gpid, 0) } == 0
            && std::fs::read_to_string(format!("/proc/{}/stat", gpid))
                .map(|s| !s.contains(") Z "))
                .unwrap_or(false);
        assert!(!alive, "grandchild {} survived the group kill", gpid);
    }

    #[tokio::test]
    async fn status_times_out() {
        let mut c = tokio::process::Command::new("sh");
        c.args(["-c", "sleep 30"]);
        let r = status(c, Duration::from_millis(300)).await;
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn blocking_output_captures_and_times_out() {
        let mut c = std::process::Command::new("sh");
        c.args(["-c", "echo ok"]);
        let o = blocking_output(c, Duration::from_secs(10), true).unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout).trim(), "ok");

        let mut c = std::process::Command::new("sh");
        c.args(["-c", "sleep 30 & wait"]);
        let t0 = Instant::now();
        let r = blocking_output(c, Duration::from_millis(400), false);
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(t0.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn blocking_output_drains_large_stdout() {
        let mut c = std::process::Command::new("sh");
        c.args([
            "-c",
            "i=0; while [ $i -lt 20000 ]; do echo package:com.example.app$i; i=$((i+1)); done",
        ]);
        let o = blocking_output(c, Duration::from_secs(20), true).unwrap();
        assert!(o.stdout.len() > 200_000);
    }
}

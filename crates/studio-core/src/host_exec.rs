//! Hard guard for legacy host-local command execution.
//!
//! `--behavior-diff`, `--render-trace-d3d11` and `--render-trace-d2d` are legacy paths that run a
//! target on the host. They are disabled by default at the CLI; when explicitly opted in, every
//! spawned command is bounded by a wall-clock timeout and, on Windows, assigned to a Job Object
//! with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` so timeout/exit cannot leave a hung process tree.

use std::io::Read;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_HOST_EXEC_TIMEOUT_MS: u64 = 15_000;
pub const MIN_HOST_EXEC_TIMEOUT_MS: u64 = 50;
pub const MAX_HOST_EXEC_TIMEOUT_MS: u64 = 300_000;

/// Bounded default timeout for one host-local step. Overridable with `OMNI_HOST_EXEC_TIMEOUT_MS`
/// within 50 ms..=300 s; invalid values fall back to 15 s.
pub fn default_host_exec_timeout() -> Duration {
    let ms = std::env::var("OMNI_HOST_EXEC_TIMEOUT_MS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_HOST_EXEC_TIMEOUT_MS)
        .clamp(MIN_HOST_EXEC_TIMEOUT_MS, MAX_HOST_EXEC_TIMEOUT_MS);
    Duration::from_millis(ms)
}

fn tail(text: &str, max_chars: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_chars { text.to_string() } else { chars[chars.len() - max_chars..].iter().collect() }
}

/// Run a command with stdin null, captured stdout/stderr, a hard wall-clock timeout and (on
/// Windows) a `KILL_ON_JOB_CLOSE` Job Object. Failure to create/assign the Job Object on Windows
/// fails closed before the command is allowed to run.
pub fn run_command_with_timeout(mut cmd: Command, timeout: Duration) -> Result<Output, String> {
    if timeout.is_zero() {
        return Err("HOST_EXEC_TIMEOUT: timeout must be greater than zero".to_string());
    }
    let label = format!("{:?}", cmd.get_program());
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("HOST_EXEC_SPAWN: {}: {}", label, e))?;

    #[cfg(windows)]
    let job = {
        let job = crate::guest_runner::win_job::WinJobObject::create_kill_on_close().map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            format!("HOST_EXEC_JOB_OBJECT_UNAVAILABLE: {}", e)
        })?;
        if let Err(e) = job.assign(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("HOST_EXEC_JOB_OBJECT_UNAVAILABLE: {}", e));
        }
        job
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe { let _ = pipe.read_to_end(&mut buf); }
        buf
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe { let _ = pipe.read_to_end(&mut buf); }
        buf
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                // Dropping `job` on return closes the Job handle and kills any descendants.
                return Err(format!("HOST_EXEC_WAIT: {}: {}", label, e));
            }
        }
    };

    // Close the Job handle before joining reader threads: this kills any descendants that
    // inherited the job and might otherwise keep stdout/stderr pipes open forever.
    #[cfg(windows)]
    drop(job);

    if timed_out {
        #[cfg(windows)]
        {
            let stdout = stdout_reader.join().unwrap_or_default();
            let stderr = stderr_reader.join().unwrap_or_default();
            return Err(format!(
                "HOST_EXEC_TIMEOUT: {} exceeded {} ms (child killed; Windows Job Object KILL_ON_JOB_CLOSE closed); stdout_tail={:?} stderr_tail={:?}",
                label,
                timeout.as_millis(),
                tail(&String::from_utf8_lossy(&stdout), 240),
                tail(&String::from_utf8_lossy(&stderr), 240),
            ));
        }
        #[cfg(not(windows))]
        {
            // Best-effort Unix direct-child kill; do not block on reader threads after timeout.
            drop(stdout_reader);
            drop(stderr_reader);
            return Err(format!("HOST_EXEC_TIMEOUT: {} exceeded {} ms (child killed)", label, timeout.as_millis()));
        }
    }

    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    let status = status.ok_or_else(|| "HOST_EXEC_STATUS: missing exit status".to_string())?;
    Ok(Output { status, stdout, stderr })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(not(windows))]
    use std::path::Path;
    use std::process::Command;
    use std::time::Instant;

    fn pid_alive(pid: u32) -> bool {
        #[cfg(windows)]
        {
            let out = Command::new("tasklist").args(["/FI", &format!("PID eq {}", pid), "/FO", "CSV", "/NH"]).output();
            match out {
                Ok(o) => String::from_utf8_lossy(&o.stdout).lines().any(|l| l.split(',').nth(1).map(|s| s.trim().trim_matches('"') == pid.to_string()).unwrap_or(false)),
                Err(_) => false,
            }
        }
        #[cfg(target_os = "linux")]
        {
            Path::new(&format!("/proc/{}", pid)).exists()
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            Command::new("kill").args(["-0", &pid.to_string()]).status().map(|s| s.success()).unwrap_or(false)
        }
    }

    #[test]
    fn captures_stdout_stderr_and_exit_code() {
        #[cfg(windows)]
        let cmd = { let mut c = Command::new("cmd"); c.args(["/C", "echo out-hello & echo err-hello 1>&2 & exit /b 7"]); c };
        #[cfg(unix)]
        let cmd = { let mut c = Command::new("sh"); c.args(["-c", "echo out-hello; echo err-hello >&2; exit 7"]); c };
        let out = run_command_with_timeout(cmd, Duration::from_secs(5)).expect("command should complete");
        assert_eq!(out.status.code(), Some(7));
        assert!(String::from_utf8_lossy(&out.stdout).contains("out-hello"));
        assert!(String::from_utf8_lossy(&out.stderr).contains("err-hello"));
    }

    #[test]
    fn timeout_returns_bounded_error() {
        #[cfg(windows)]
        let cmd = { let mut c = Command::new("ping"); c.args(["-n", "20", "127.0.0.1"]); c };
        #[cfg(unix)]
        let cmd = { let mut c = Command::new("sleep"); c.arg("20"); c };
        let started = Instant::now();
        let err = run_command_with_timeout(cmd, Duration::from_millis(300)).expect_err("must time out");
        let elapsed = started.elapsed();
        assert!(err.contains("HOST_EXEC_TIMEOUT"), "{}", err);
        assert!(elapsed < Duration::from_secs(5), "timeout guard took too long: {:?}", elapsed);
    }

    /// Helper for the Windows descendant-tree test. Runs only in a child test process.
    #[cfg(windows)]
    #[test]
    #[allow(clippy::zombie_processes)]
    fn host_exec_descendant_helper() {
        if std::env::var("OMNI_HOST_EXEC_HELPER").ok().as_deref() != Some("1") { return; }
        let pid_file = std::env::var("OMNI_HOST_EXEC_HELPER_PIDFILE").expect("pidfile env");
        let child = Command::new("ping").args(["-n", "30", "127.0.0.1"]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("spawn ping");
        let tmp = format!("{}.tmp", pid_file);
        fs::write(&tmp, child.id().to_string()).expect("write helper pid");
        fs::rename(&tmp, &pid_file).expect("publish helper pid");
        loop {
            std::thread::sleep(Duration::from_millis(250));
            std::hint::black_box(&child);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_job_object_kills_descendants_on_timeout() {
        let exe = std::env::current_exe().expect("current exe");
        let dir = std::env::temp_dir().join(format!("omni-host-exec-job-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("grandchild.pid");
        let mut cmd = Command::new(exe);
        cmd.arg("host_exec_descendant_helper").arg("--nocapture")
            .env("OMNI_HOST_EXEC_HELPER", "1")
            .env("OMNI_HOST_EXEC_HELPER_PIDFILE", &pid_file);
        let err = run_command_with_timeout(cmd, Duration::from_millis(2000)).expect_err("helper must time out");
        assert!(err.contains("HOST_EXEC_TIMEOUT"), "{}", err);
        let read_deadline = Instant::now() + Duration::from_secs(3);
        let mut pid: Option<u32> = None;
        while Instant::now() < read_deadline {
            if let Ok(text) = fs::read_to_string(&pid_file) {
                if let Ok(v) = text.trim().parse::<u32>() { pid = Some(v); break; }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let pid = pid.expect("helper should have published grandchild pid before timeout");
        let dead_deadline = Instant::now() + Duration::from_secs(5);
        while pid_alive(pid) && Instant::now() < dead_deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let still_alive = pid_alive(pid);
        if still_alive { let _ = Command::new("taskkill").args(["/PID", &pid.to_string(), "/F"]).status(); }
        let _ = fs::remove_dir_all(&dir);
        assert!(!still_alive, "grandchild {} survived host-exec Job Object timeout cleanup", pid);
    }
}

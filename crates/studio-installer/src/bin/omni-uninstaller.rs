use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const SELF_ENV: &str = "OMNI_UNINSTALL_SELF_7F3A";
const DIR_ENV: &str = "OMNI_UNINSTALL_DIR_7F3A";

#[cfg(windows)]
fn message_box(title: &str, text: &str, yes_no: bool) -> bool {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32;
    }
    let wide = |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect() };
    let t = wide(text);
    let c = wide(title);
    let r = unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), if yes_no { 0x4 | 0x30 } else { 0x40 }) };
    r == 6
}

fn safe_dir(dir: &Path) -> Result<(), String> {
    if !dir.is_dir() { return Err("uninstall directory does not exist".into()); }
    if dir.parent().is_none() { return Err("refusing to uninstall a drive root".into()); }
    let has_marker = dir.join("OmniREStudio.exe").is_file()
        && dir.join("runtime").is_dir()
        && dir.join("uninstall.exe").is_file();
    if !has_marker { return Err("refusing: directory does not look like an OmniRE Studio installation".into()); }
    Ok(())
}

fn absolute_dir(raw: PathBuf) -> PathBuf {
    if raw.is_absolute() {
        raw
    } else {
        env::current_dir().map(|cwd| cwd.join(&raw)).unwrap_or(raw)
    }
}

fn is_self(entry: &Path, self_path: Option<&Path>) -> bool {
    let Some(s) = self_path else { return false; };
    if s == entry { return true; }
    match (fs::canonicalize(s), fs::canonicalize(entry)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// cmd.exe cleanup loop. Target paths are supplied through environment variables so
/// the script itself contains no user-controlled quoting. It retries until the running
/// uninstall.exe is unlocked by the parent exit, then removes the now-empty directory.
fn cleanup_script() -> String {
    format!(
        "for /L %i in (1,1,50000) do @(del /f /q \"%{SELF_ENV}%\" >nul 2>&1 & if not exist \"%{SELF_ENV}%\" (rd /s /q \"%{DIR_ENV}%\" >nul 2>&1 & if not exist \"%{DIR_ENV}%\" exit /b 0))"
    )
}

#[cfg(windows)]
fn spawn_cmd_helper(exe: &Path, dir: &Path) -> Result<std::process::Child, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    let comspec = env::var_os("ComSpec").unwrap_or_else(|| "cmd.exe".into());
    let script = cleanup_script();
    let build = |flags: u32| -> std::io::Result<std::process::Child> {
        let mut c = Command::new(&comspec);
        c.arg("/D").arg("/Q").arg("/S").arg("/C");
        c.raw_arg(format!("\"{}\"", script));
        c.env(SELF_ENV, exe);
        c.env(DIR_ENV, dir);
        c.current_dir(env::temp_dir());
        c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        c.creation_flags(flags);
        c.spawn()
    };
    match build(CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB) {
        Ok(child) => Ok(child),
        Err(_) => build(CREATE_NO_WINDOW).map_err(|e| format!("spawn cmd.exe cleanup helper: {}", e)),
    }
}

#[cfg(windows)]
fn spawn_powershell_fallback(exe: &Path, dir: &Path) -> Result<(), String> {
    let exe_ps = exe.to_string_lossy().replace('\'', "''");
    let dir_ps = dir.to_string_lossy().replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'; for($i=0;$i -lt 600;$i++){{ Remove-Item -LiteralPath '{exe_ps}' -Force -ErrorAction SilentlyContinue; if(-not (Test-Path -LiteralPath '{exe_ps}')){{ Remove-Item -LiteralPath '{dir_ps}' -Recurse -Force -ErrorAction SilentlyContinue; if(-not (Test-Path -LiteralPath '{dir_ps}')){{ exit 0 }} }}; Start-Sleep -Milliseconds 100 }}"
    );
    Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &script])
        .current_dir(env::temp_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("spawn powershell cleanup fallback: {}", e))
}

#[cfg(windows)]
fn spawn_cleanup(exe: &Path, dir: &Path) -> Result<(), String> {
    let mut child = spawn_cmd_helper(exe, dir)?;
    // Keep the parent alive long enough for cmd.exe to start and enter its retry
    // loop; if the helper already exited, the script failed and the PowerShell
    // fallback takes over.
    std::thread::sleep(Duration::from_millis(150));
    if matches!(child.try_wait(), Ok(Some(_))) {
        return spawn_powershell_fallback(exe, dir);
    }
    Ok(())
}

#[cfg(not(windows))]
fn spawn_cleanup(exe: &Path, dir: &Path) -> Result<(), String> {
    let exe_sh = exe.to_string_lossy().replace('\'', "'\\''");
    let dir_sh = dir.to_string_lossy().replace('\'', "'\\''");
    let script = format!("sleep 1; rm -f -- '{}'; rm -rf -- '{}'", exe_sh, dir_sh);
    Command::new("sh")
        .args(["-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("spawn cleanup helper: {}", e))
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let silent = args.iter().any(|a| a == "--silent");
    let dir: PathBuf = args.iter().position(|a| a == "--dir").and_then(|i| args.get(i + 1)).map(PathBuf::from)
        .map(absolute_dir)
        .or_else(|| env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf())))
        .unwrap_or_else(|| PathBuf::from("."));
    if args.iter().any(|a| a == "--help" || a == "-h") { println!("OmniRE Studio Uninstaller\n  uninstall.exe [--silent] [--dir <install-dir>]\nRemoves the entire installation directory (including runtime data/models/config). No user-profile cache is touched because none is created."); return; }
    if let Err(e) = safe_dir(&dir) { eprintln!("UNINSTALL REFUSED: {}", e); if !silent { #[cfg(windows)] { message_box("OmniRE Studio Uninstaller", &format!("Uninstall refused: {}", e), false); } } std::process::exit(2); }
    if !silent {
        #[cfg(windows)] { if !message_box("OmniRE Studio Uninstaller", &format!("Uninstall OmniRE Studio and delete the entire install directory?\n\n{}\n\nAll programs, models, logs and config inside it will be deleted. User files outside the directory are untouched.", dir.display()), true) { return; } }
    }
    #[cfg(windows)] {
        for img in ["OmniREStudio.exe", "llama-server.exe"] { let _ = Command::new("taskkill").args(["/IM", img, "/F"]).stdout(Stdio::null()).stderr(Stdio::null()).status(); }
    }
    let self_path = env::current_exe().ok();
    let mut failed = 0usize;
    if let Ok(rd) = fs::read_dir(&dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if is_self(&p, self_path.as_deref()) { continue; }
            let res = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
            if res.is_err() { failed += 1; }
        }
    }
    if failed > 0 && !silent { eprintln!("WARNING: {} entries could not be removed immediately; the cleanup helper will retry.", failed); }
    // Remove the currently running uninstall.exe and the now-empty directory after this
    // process exits. cmd.exe retries in a tight loop (no fixed sleep, no PowerShell cold
    // start) and is detached from the caller's job when the job permits breakaway.
    let self_for_cleanup = self_path.unwrap_or_else(|| dir.join("uninstall.exe"));
    match spawn_cleanup(&self_for_cleanup, &dir) {
        Ok(()) => { if !silent { println!("OmniRE Studio uninstalled: {}", dir.display()); } }
        Err(e) => {
            eprintln!("UNINSTALL CLEANUP FAILED: {}", e);
            if !silent {
                #[cfg(windows)]
                { message_box("OmniRE Studio Uninstaller", &format!("The installation files were removed, but the cleanup helper could not be started:\n\n{}\n\nPlease delete the remaining folder manually.", e), false); }
            }
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = env::temp_dir().join(format!("omni-uninstaller-test-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn fake_install(tag: &str) -> PathBuf {
        let dir = temp_dir(tag);
        fs::create_dir_all(dir.join("runtime")).unwrap();
        fs::write(dir.join("OmniREStudio.exe"), b"stub").unwrap();
        fs::write(dir.join("uninstall.exe"), b"stub").unwrap();
        dir
    }

    #[test]
    fn safe_dir_requires_install_markers() {
        let dir = temp_dir("safe-dir");
        assert!(safe_dir(&dir).is_err());
        fs::write(dir.join("OmniREStudio.exe"), b"stub").unwrap();
        assert!(safe_dir(&dir).is_err());
        fs::create_dir_all(dir.join("runtime")).unwrap();
        fs::write(dir.join("uninstall.exe"), b"stub").unwrap();
        safe_dir(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_script_uses_env_vars_and_retries_without_fixed_sleep() {
        let script = cleanup_script();
        assert!(script.contains(&format!("%{}%", SELF_ENV)));
        assert!(script.contains(&format!("%{}%", DIR_ENV)));
        assert!(script.contains("del /f /q"));
        assert!(script.contains("rd /s /q"));
        assert!(script.contains("exit /b 0"));
        assert!(!script.to_lowercase().contains("start-sleep"));
        assert!(!script.to_lowercase().contains("powershell"));
    }

    #[test]
    fn is_self_matches_only_the_running_uninstaller() {
        let dir = fake_install("is-self");
        let self_path = dir.join("uninstall.exe");
        let other = dir.join("OmniREStudio.exe");
        assert!(is_self(&self_path, Some(&self_path)));
        assert!(!is_self(&other, Some(&self_path)));
        assert!(!is_self(&self_path, None));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absolute_dir_keeps_absolute_paths() {
        let p = PathBuf::from("C:\\OmniREStudio");
        if p.is_absolute() {
            assert_eq!(absolute_dir(p.clone()), p);
        }
    }
}

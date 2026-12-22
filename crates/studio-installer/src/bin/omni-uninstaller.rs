use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
fn message_box(title: &str, text: &str, yes_no: bool) -> bool {
    use std::ffi::OsStr; use std::os::windows::ffi::OsStrExt;
    #[link(name = "user32")] unsafe extern "system" { fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32; }
    let wide = |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect() };
    let t = wide(text); let c = wide(title);
    let r = unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), if yes_no { 0x4 | 0x30 } else { 0x40 }) };
    r == 6
}

fn safe_dir(dir: &Path) -> Result<(), String> {
    if !dir.is_dir() { return Err("uninstall directory does not exist".into()); }
    if dir.parent().is_none() { return Err("refusing to uninstall a drive root".into()); }
    let has_marker = dir.join("OmniREStudio.exe").is_file() && dir.join("runtime").is_dir() && dir.join("uninstall.exe").is_file();
    if !has_marker { return Err("refusing: directory does not look like an OmniRE Studio installation".into()); }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let silent = args.iter().any(|a| a == "--silent");
    let dir: PathBuf = args.iter().position(|a| a == "--dir").and_then(|i| args.get(i + 1)).map(PathBuf::from)
        .or_else(|| env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf()))).unwrap_or_else(|| PathBuf::from("."));
    if args.iter().any(|a| a == "--help" || a == "-h") { println!("OmniRE Studio Uninstaller\n  uninstall.exe [--silent] [--dir <install-dir>]\nRemoves the entire installation directory (including runtime data/models/config). No user-profile cache is touched because none is created."); return; }
    if let Err(e) = safe_dir(&dir) { eprintln!("UNINSTALL REFUSED: {}", e); if !silent { #[cfg(windows)] { message_box("OmniRE Studio Uninstaller", &format!("Uninstall refused: {}", e), false); } } std::process::exit(2); }
    if !silent {
        #[cfg(windows)] { if !message_box("OmniRE Studio Uninstaller", &format!("Uninstall OmniRE Studio and delete the entire install directory?\n\n{}\n\nAll programs, models, logs and config inside it will be deleted. User files outside the directory are untouched.", dir.display()), true) { return; } }
    }
    #[cfg(windows)] {
        for img in ["OmniREStudio.exe", "llama-server.exe"] { let _ = Command::new("taskkill").args(["/IM", img, "/F"]).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status(); }
    }
    let self_path = env::current_exe().ok();
    if let Ok(rd) = fs::read_dir(&dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if self_path.as_deref().map(|s| fs::canonicalize(s).ok() == fs::canonicalize(&p).ok()).unwrap_or(false) { continue; }
            let _ = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) };
        }
    }
    // Remove uninstaller itself and the now-empty directory after process exit (no files written outside).
    let dir_ps = dir.to_string_lossy().replace('\'', "''");
    let ps_cmd = format!("Start-Sleep -Seconds 2; Remove-Item -LiteralPath '{}' -Recurse -Force -ErrorAction SilentlyContinue", dir_ps);
    let _ = Command::new("powershell").args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps_cmd]).current_dir(env::temp_dir()).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
    if !silent { println!("OmniRE Studio uninstalled: {}", dir.display()); }
}
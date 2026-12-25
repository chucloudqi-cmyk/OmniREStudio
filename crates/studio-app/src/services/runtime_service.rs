//! Runtime discovery, local model process startup and non-blocking Guest job orchestration.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use studio_core::ir::AnalysisIR;
use studio_core::model::LlamaCppGateway;

pub fn default_data_dir() -> PathBuf {
    if let Ok(v) = env::var("OMNI_STUDIO_DATA_DIR") {
        if !v.trim().is_empty() { return PathBuf::from(v); }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(d) = exe.parent() { return d.join("data"); }
    }
    PathBuf::from("data")
}

pub fn runtime_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(v) = env::var("OMNI_STUDIO_RUNTIME_DIR") {
        if !v.trim().is_empty() { roots.push(PathBuf::from(v)); }
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(d) = exe.parent() {
            roots.push(d.join("runtime"));
            roots.push(d.to_path_buf());
            if let Some(p) = d.parent() { roots.push(p.join("runtime")); }
            roots.push(d.join("..").join("..").join("dist").join("OmniREStudio_final").join("runtime"));
        }
    }
    roots.push(PathBuf::from("runtime"));
    roots.push(PathBuf::from("dist").join("OmniREStudio").join("runtime"));
    roots.push(PathBuf::from("dist").join("OmniREStudio_final").join("runtime"));
    roots
}

pub fn find_llama_server() -> Option<PathBuf> {
    for root in runtime_roots() {
        for rel in ["llama/llama-server.exe", "llama-server.exe"] {
            let p = root.join(rel);
            if p.is_file() { return Some(p); }
        }
    }
    None
}

pub fn find_gguf_model() -> Option<PathBuf> {
    for root in runtime_roots() {
        for sub in ["models", "llama", "downloads", ""] {
            let d = if sub.is_empty() { root.clone() } else { root.join(sub) };
            if let Ok(rd) = fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("gguf")).unwrap_or(false) && p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

pub fn local_endpoint_port() -> u16 {
    env::var("OMNI_LLAMA_ENDPOINT")
        .ok()
        .and_then(|ep| ep.rsplit(':').next().and_then(|p| p.trim_matches('/').parse::<u16>().ok()))
        .unwrap_or(8080)
}

/// Start the bundled llama.cpp server in a cleared environment, isolated cwd and loopback-only.
pub fn maybe_autostart_llama(data_dir: &Path) -> Option<Child> {
    if env::var("OMNI_STUDIO_NO_AUTOSTART").ok().as_deref() == Some("1") { return None; }
    let gateway = LlamaCppGateway::default_local();
    if gateway.status().reachable { return None; }
    let deployed_model = studio_core::model_deploy::find_models_dir()
        .and_then(|d| studio_core::model_deploy::selected_model_path(data_dir, &d));
    let server = find_llama_server()?;
    let model = deployed_model.or_else(find_gguf_model)?;
    let logs = data_dir.join("logs");
    let sandbox = data_dir.join("model-sandbox");
    let sandbox_tmp = sandbox.join("tmp");
    let _ = fs::create_dir_all(&logs);
    let _ = fs::create_dir_all(&sandbox_tmp);
    let log = fs::File::create(logs.join("llama-server.log")).ok()?;
    let log2 = log.try_clone().ok()?;
    let port = local_endpoint_port().to_string();
    let mut cmd = Command::new(&server);
    cmd.arg("-m").arg(&model)
        .args(["--host", "127.0.0.1", "--port", &port, "-c", "4096", "-t", "6", "-ngl", "0", "--no-webui", "-np", "1"])
        .current_dir(&sandbox)
        .env_clear();
    let sysroot = env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    cmd.env("SystemRoot", &sysroot)
        .env("WINDIR", &sysroot)
        .env("PATH", format!("{}\\System32;{}", sysroot, sysroot))
        .env("TEMP", &sandbox_tmp).env("TMP", &sandbox_tmp)
        .env("HOME", &sandbox).env("USERPROFILE", &sandbox)
        .env("LOCALAPPDATA", &sandbox_tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log2));
    cmd.spawn().ok()
}

pub fn fmt_rect(v: &serde_json::Value) -> String {
    let nums: Vec<String> = v.as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).map(|n| n.to_string()).collect()).unwrap_or_default();
    format!("[{}]", nums.join(","))
}

pub fn load_guest_sample(data_dir: &Path) -> (Option<serde_json::Value>, Option<egui::ColorImage>) {
    let rp = data_dir.join("guest-sample-loop").join("sample-loop-report.json");
    let Ok(txt) = fs::read_to_string(&rp) else { return (None, None); };
    let Ok(rep) = serde_json::from_str::<serde_json::Value>(&txt) else { return (None, None); };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = rep.pointer("/capture/path").and_then(|v| v.as_str()) { candidates.push(PathBuf::from(p)); }
    candidates.push(data_dir.join("guest-sample-loop").join("sample-capture.png"));
    candidates.push(data_dir.join("guest-sample-loop").join("sample-capture.bmp"));
    let img = candidates.iter().find_map(|p| fs::read(p).ok()).and_then(|bytes| {
        image::load_from_memory(&bytes).ok().map(|im| {
            let rgba = im.to_rgba8();
            let (w, h) = rgba.dimensions();
            egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw())
        })
    });
    (Some(rep), img)
}


/// Load the most recent Guest render-capture result written by the CLI child (`guest-actions/`).
/// Returns (evidence JSON, decoded frame, mode) so Runtime Lab can surface the real artifact after
/// a job completes or after restart without fabricating a preview.
pub fn load_latest_guest_capture(data_dir: &Path) -> (Option<serde_json::Value>, Option<egui::ColorImage>, Option<GuestCaptureMode>) {
    let dir = data_dir.join("guest-actions");
    let rp = dir.join("render-evidence-v2.json");
    let Ok(txt) = fs::read_to_string(&rp) else { return (None, None, None); };
    let Ok(rep) = serde_json::from_str::<serde_json::Value>(&txt) else { return (None, None, None); };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = rep.pointer("/frames/0/artifactPath").and_then(|v| v.as_str()) { candidates.push(PathBuf::from(p)); }
    candidates.push(dir.join("render-frame-l1-dxgi.png"));
    candidates.push(dir.join("render-frame-l0-gdi.png"));
    let img = candidates.iter().find_map(|p| fs::read(p).ok()).and_then(|bytes| {
        image::load_from_memory(&bytes).ok().map(|im| {
            let rgba = im.to_rgba8();
            let (w, h) = rgba.dimensions();
            egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw())
        })
    });
    (Some(rep), img, Some(GuestCaptureMode::RenderCapture))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestCaptureMode {
    RenderCapture,
    GuiUia,
    FridaApiSequence,
}

impl GuestCaptureMode {
    pub fn label(self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            GuestCaptureMode::RenderCapture => tr(lang, "runtime.cap.render"),
            GuestCaptureMode::GuiUia => tr(lang, "runtime.cap.uia"),
            GuestCaptureMode::FridaApiSequence => tr(lang, "runtime.cap.frida"),
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            GuestCaptureMode::RenderCapture => "render-capture",
            GuestCaptureMode::GuiUia => "gui-uia",
            GuestCaptureMode::FridaApiSequence => "frida-api-sequence",
        }
    }
}

#[derive(Debug)]
pub struct GuestJobResult {
    pub mode: GuestCaptureMode,
    pub exit_code: Option<i32>,
    pub stdout_tail: String,
    pub stderr_tail: String,
    pub duration_ms: u64,
}

fn tail_chars(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max { s.to_owned() } else { chars[chars.len() - max..].iter().collect() }
}

/// Build the explicit CLI invocation for a Guest capture run. Commands are constructed as argv
/// vectors (never shell strings) and always target the isolated guest.
pub fn build_guest_command(exe: &Path, data_dir: &Path, mode: GuestCaptureMode, accel: &str, ir: Option<&AnalysisIR>) -> Result<(Vec<String>, PathBuf), String> {
    let mut args: Vec<String> = Vec::new();
    let out_dir = match mode {
        GuestCaptureMode::RenderCapture | GuestCaptureMode::GuiUia => {
            args.push("--guest-action".into());
            args.push(if mode == GuestCaptureMode::RenderCapture { "render-capture".into() } else { "gui-uia".into() });
            args.push("--accel".into());
            args.push(accel.to_owned());
            data_dir.join("guest-actions")
        }
        GuestCaptureMode::FridaApiSequence => {
            let Some(ir) = ir else { return Err("Frida API sequence capture requires an analyzed sample (Analysis IR).".into()); };
            let ir_path = data_dir.join("sessions").join(&ir.analysis_id).join("analysis-ir.json");
            if !ir_path.is_file() { return Err(format!("Analysis IR file not found: {}", ir_path.display())); }
            let target = PathBuf::from(&ir.sample.target);
            if !target.exists() { return Err(format!("Sample path not found: {}", target.display())); }
            let out = data_dir.join("guest-frida-evidence");
            args.extend([
                "--guest-frida".into(),
                "--sample".into(), target.display().to_string(),
                "--ir".into(), ir_path.display().to_string(),
                "--out".into(), out.display().to_string(),
                "--duration".into(), "5".into(),
                "--accel".into(), accel.to_owned(),
            ]);
            out
        }
    };
    args.extend(["--data-dir".into(), data_dir.display().to_string(), "--json".into()]);
    let _ = exe;
    Ok((args, out_dir))
}

pub fn spawn_guest_job(exe: &Path, data_dir: &Path, mode: GuestCaptureMode, accel: &str, ir: Option<&AnalysisIR>) -> Result<(Receiver<GuestJobResult>, Vec<String>), String> {
    let (args, _out) = build_guest_command(exe, data_dir, mode, accel, ir)?;
    let mut cmd = Command::new(exe);
    cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let started = std::time::Instant::now();
    let child = cmd.spawn().map_err(|e| format!("spawn guest capture: {}", e))?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let out = child.wait_with_output();
        let res = match out {
            Ok(o) => GuestJobResult {
                mode,
                exit_code: o.status.code(),
                stdout_tail: tail_chars(&String::from_utf8_lossy(&o.stdout), 6000),
                stderr_tail: tail_chars(&String::from_utf8_lossy(&o.stderr), 3000),
                duration_ms: started.elapsed().as_millis() as u64,
            },
            Err(e) => GuestJobResult {
                mode,
                exit_code: None,
                stdout_tail: String::new(),
                stderr_tail: format!("wait guest capture: {}", e),
                duration_ms: started.elapsed().as_millis() as u64,
            },
        };
        let _ = tx.send(res);
    });
    Ok((rx, args))
}

pub fn guest_action_timeout_hint() -> Duration { Duration::from_secs(180) }

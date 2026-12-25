//! Real Ghidra headless decompilation job service for the Workbench Decompiler tab.
//! This spawns the current OmniRE Studio binary in CLI mode (`--ghidra-headless ... --mode decompile`),
//! so the GUI and CLI share exactly one official adapter path and produce the same ToolRunResult/export.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Instant;

use studio_core::tool_runner::{GhidraHeadlessAdapter, GhidraHeadlessMode};

#[derive(Clone, Debug)]
pub struct GhidraJobResult {
    pub analysis_id: String,
    pub exit_code: Option<i32>,
    pub elapsed_ms: u64,
    pub stdout: String,
    pub stderr: String,
    pub output_dir: PathBuf,
}

#[derive(Clone, Debug)]
pub struct GhidraFunctionRow {
    pub raw_index: usize,
    pub name: String,
    pub entry: String,
    pub size: u64,
    pub decompiled_chars: usize,
}

#[derive(Clone, Debug)]
pub struct GhidraExportView {
    pub analysis_id: String,
    pub program: String,
    pub language: String,
    pub functions: Vec<GhidraFunctionRow>,
    pub decompiled_count: usize,
    pub pseudocode_chars: usize,
    pub total_functions: usize,
    pub raw: serde_json::Value,
    pub selected_raw_index: Option<usize>,
    pub filter: String,
}

impl GhidraExportView {
    pub fn from_value(analysis_id: &str, raw: serde_json::Value) -> Option<Self> {
        let arr = raw.get("functions")?.as_array()?;
        let mut functions = Vec::with_capacity(arr.len());
        let mut decompiled_count = 0usize;
        let mut pseudocode_chars = 0usize;
        for (i, f) in arr.iter().enumerate() {
            let text = f.get("decompiled").and_then(|x| x.as_str()).unwrap_or("");
            let chars = text.chars().count();
            if chars > 0 { decompiled_count += 1; pseudocode_chars += chars; }
            functions.push(GhidraFunctionRow {
                raw_index: i,
                name: f.get("name").and_then(|x| x.as_str()).unwrap_or("(unnamed)").to_string(),
                entry: f.get("entry").and_then(|x| x.as_str()).unwrap_or("?").to_string(),
                size: f.get("size").and_then(|x| x.as_u64()).unwrap_or(0),
                decompiled_chars: chars,
            });
        }
        let total = raw.get("functionCount").and_then(|x| x.as_u64()).map(|n| n as usize).unwrap_or(arr.len());
        let selected = functions.iter().position(|f| f.decompiled_chars > 0).map(|i| functions[i].raw_index);
        Some(Self {
            analysis_id: analysis_id.to_string(),
            program: raw.get("program").and_then(|x| x.as_str()).unwrap_or("?").to_string(),
            language: raw.get("language").and_then(|x| x.as_str()).unwrap_or("?").to_string(),
            functions, decompiled_count, pseudocode_chars, total_functions: total,
            raw, selected_raw_index: selected, filter: String::new(),
        })
    }

    pub fn coverage_percent(&self) -> f64 {
        if self.total_functions == 0 { 0.0 } else { (self.decompiled_count as f64 / self.total_functions as f64) * 100.0 }
    }

    pub fn selected_function(&self) -> Option<&serde_json::Value> {
        let idx = self.selected_raw_index?;
        self.raw.get("functions")?.get(idx)
    }
}

pub fn output_dir(data_dir: &Path, analysis_id: &str) -> PathBuf {
    data_dir.join("sessions").join(analysis_id).join("ghidra-decompile")
}

pub fn load_export(data_dir: &Path, analysis_id: &str) -> Option<serde_json::Value> {
    let path = output_dir(data_dir, analysis_id).join("ghidra-decompile.json");
    let text = fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    if v.get("functions").and_then(|f| f.as_array()).is_some() { Some(v) } else { None }
}

/// Resolve a local Ghidra home from UI preference, environment, or the conventional per-user install.
pub fn resolve_ghidra_home(pref: &str) -> Option<PathBuf> {
    let pref = pref.trim();
    if !pref.is_empty() { return Some(PathBuf::from(pref)); }
    for key in ["OMNI_GHIDRA_HOME", "GHIDRA_HOME", "GHIDRA_INSTALL_DIR"] {
        if let Ok(v) = env::var(key) {
            let p = PathBuf::from(v.trim());
            if !v.trim().is_empty() && p.join("support").join("analyzeHeadless.bat").is_file() { return Some(p); }
        }
    }
    if let Ok(local) = env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local).join("Programs");
        if let Ok(rd) = fs::read_dir(base) {
            let mut dirs: Vec<PathBuf> = rd.flatten().map(|e| e.path())
                .filter(|p| p.file_name().and_then(|n| n.to_str()).map(|n| n.to_ascii_lowercase().starts_with("ghidra-")).unwrap_or(false))
                .filter(|p| p.join("support").join("analyzeHeadless.bat").is_file())
                .collect();
            dirs.sort();
            if let Some(p) = dirs.pop() { return Some(p); }
        }
    }
    None
}

pub fn discover(pref: &str) -> Result<GhidraHeadlessAdapter, String> {
    let home = resolve_ghidra_home(pref);
    GhidraHeadlessAdapter::discover(home.as_deref())
}

pub fn build_args(sample: &Path, data_dir: &Path, analysis_id: &str, ghidra_home: Option<&Path>) -> Vec<String> {
    let mut args = vec![
        "--ghidra-headless".to_string(),
        sample.display().to_string(),
        "--mode".to_string(), GhidraHeadlessMode::Decompile.script_arg().to_string(),
        "--out".to_string(), output_dir(data_dir, analysis_id).display().to_string(),
        "--json".to_string(),
        "--data-dir".to_string(), data_dir.display().to_string(),
    ];
    if let Some(home) = ghidra_home {
        args.push("--ghidra-home".to_string());
        args.push(home.display().to_string());
    }
    args
}

/// Launch a real headless decompile job in a background thread. The child is the same
/// release/debug executable in CLI mode, so the UI exercises the official CLI adapter end-to-end.
pub fn spawn_decompile(exe: &Path, sample: &Path, data_dir: &Path, analysis_id: &str, ghidra_home: Option<&Path>) -> Result<(Receiver<GhidraJobResult>, PathBuf, Vec<String>), String> {
    if !sample.is_file() { return Err(format!("sample not found: {}", sample.display())); }
    let out_dir = output_dir(data_dir, analysis_id);
    fs::create_dir_all(&out_dir).map_err(|e| format!("create ghidra output dir: {}", e))?;
    let args = build_args(sample, data_dir, analysis_id, ghidra_home);
    let mut cmd = Command::new(exe);
    cmd.args(&args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if let Some(dir) = exe.parent() { cmd.current_dir(dir); }
    let started = Instant::now();
    let child = cmd.spawn().map_err(|e| format!("spawn ghidra headless: {}", e))?;
    let (tx, rx) = mpsc::channel();
    let aid = analysis_id.to_string();
    let out_dir_job = out_dir.clone();
    thread::spawn(move || {
        let res = match child.wait_with_output() {
            Ok(o) => GhidraJobResult {
                analysis_id: aid,
                exit_code: o.status.code(),
                elapsed_ms: started.elapsed().as_millis() as u64,
                stdout: String::from_utf8_lossy(&o.stdout).to_string(),
                stderr: String::from_utf8_lossy(&o.stderr).to_string(),
                output_dir: out_dir_job.clone(),
            },
            Err(e) => GhidraJobResult {
                analysis_id: aid,
                exit_code: None,
                elapsed_ms: started.elapsed().as_millis() as u64,
                stdout: String::new(),
                stderr: format!("wait ghidra headless: {}", e),
                output_dir: out_dir_job,
            },
        };
        let _ = tx.send(res);
    });
    Ok((rx, out_dir, args))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_view_counts_and_coverage() {
        let raw = serde_json::json!({
            "schemaVersion": 1, "program": "sample.exe", "language": "x86:LE:64:default", "functionCount": 2,
            "functions": [
                {"entry": "0x1000", "name": "main", "size": 42, "decompiled": "int main(void) { return 0; }"},
                {"entry": "0x2000", "name": "helper", "size": 8}
            ]
        });
        let view = GhidraExportView::from_value("an_test", raw).unwrap();
        assert_eq!(view.total_functions, 2);
        assert_eq!(view.decompiled_count, 1);
        assert_eq!(view.functions.len(), 2);
        assert_eq!(view.selected_raw_index, Some(0));
        assert!((view.coverage_percent() - 50.0).abs() < 0.001);
        assert!(view.selected_function().unwrap()["decompiled"].as_str().unwrap().contains("return 0"));
    }

    #[test]
    fn args_target_decompile_mode_and_explicit_out() {
        let args = build_args(Path::new("C:/x/sample.exe"), Path::new("C:/data"), "an_1", Some(Path::new("C:/ghidra")));
        assert!(args.contains(&"--ghidra-headless".to_string()));
        assert_eq!(args[args.iter().position(|a| a == "--mode").unwrap() + 1], "decompile");
        assert_eq!(args[args.iter().position(|a| a == "--ghidra-home").unwrap() + 1], "C:/ghidra");
        assert!(args.contains(&"--json".to_string()));
        assert!(args.iter().any(|a| a.ends_with("ghidra-decompile")));
    }
}

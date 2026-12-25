//! Deterministic static-analysis helpers used by GUI pages and background tasks.

use std::fs;
use std::path::{Path, PathBuf};

use studio_core::analysis::{analyze_target, AnalysisRequest, AnalysisSummary};
use studio_core::broker::SandboxProfile;
use studio_core::dossier::run_static_dossier;
use studio_core::ir::{AnalysisIR, Entity};
use studio_core::testrun::run_static_test_suite;
use studio_core::toolpack::ToolCatalog;

pub fn load_sessions(data_dir: &Path) -> Vec<AnalysisIR> {
    let mut history = Vec::new();
    if let Ok(entries) = fs::read_dir(data_dir.join("sessions")) {
        let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
        dirs.sort();
        for d in dirs {
            if let Ok(text) = fs::read_to_string(d.join("analysis-ir.json")) {
                if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&text) { history.push(ir); }
            }
        }
    }
    history
}

pub fn analyze_target_static(target: &Path, data_dir: &Path, catalog: &ToolCatalog, profile: &SandboxProfile) -> Result<AnalysisSummary, String> {
    let req = AnalysisRequest {
        target: target.to_path_buf(),
        data_dir: data_dir.to_path_buf(),
        catalog: catalog.clone(),
        profile: profile.clone(),
    };
    analyze_target(&req).map_err(|e| e.to_string())
}

pub fn static_test_suite(data_dir: &Path, ir_path: &Path) -> Result<String, String> {
    let rep = run_static_test_suite(data_dir, ir_path).map_err(|e| e.to_string())?;
    Ok(format!("Static test suite: {}/{} passed, failed={}, skipped={}", rep.passed, rep.results.len(), rep.failed, rep.skipped))
}

pub fn static_dossier(data_dir: &Path, ir_path: &Path) -> Result<String, String> {
    let rep = run_static_dossier(data_dir, ir_path, None).map_err(|e| e.to_string())?;
    Ok(format!("Static dossier [{}]: {}", rep.overall, rep.output_dir))
}

pub fn run_static_disassembly(adapter: &Path, primary: &Path, out_dir: &Path) -> Result<serde_json::Value, String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create disassembly dir: {}", e))?;
    let out = std::process::Command::new(adapter)
        .args(["--sample", &primary.display().to_string(), "--out", &out_dir.display().to_string(), "--max-insns", "80"])
        .output()
        .map_err(|e| format!("static-disasm spawn failed: {}", e))?;
    if !out.status.success() {
        return Err(format!("static-disasm failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let text = fs::read_to_string(out_dir.join("disassembly.json")).map_err(|e| format!("static-disasm output missing: {}", e))?;
    serde_json::from_str(&text).map_err(|e| format!("static-disasm output invalid JSON: {}", e))
}

pub fn read_preview_lines(path: &str, max_lines: usize) -> Vec<String> {
    fs::read_to_string(path)
        .map(|s| s.lines().take(max_lines).map(|l| l.to_string()).collect())
        .unwrap_or_default()
}

pub fn hex_lines(path: &str, max_rows: usize) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else { return Vec::new(); };
    let mut out = Vec::new();
    for (row, chunk) in bytes.chunks(16).take(max_rows).enumerate() {
        let mut hex = String::new();
        let mut ascii = String::new();
        for (i, b) in chunk.iter().enumerate() {
            hex.push_str(&format!("{:02X} ", b));
            if i == 7 { hex.push(' '); }
            ascii.push(if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' });
        }
        out.push(format!("{:08X}  {:<49}  |{}|", row * 16, hex.trim_end(), ascii));
    }
    out
}

pub fn entity_kind_count(ir: &AnalysisIR, kind: &str) -> usize {
    ir.entities.iter().filter(|e| e.kind == kind).count()
}

pub fn entity_by_id<'a>(ir: &'a AnalysisIR, id: &str) -> Option<&'a Entity> {
    ir.entities.iter().find(|e| e.id == id)
}

pub fn file_name_of(path: &str) -> String {
    Path::new(path).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| path.to_string())
}

pub fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max).collect::<String>() + "…" }
}

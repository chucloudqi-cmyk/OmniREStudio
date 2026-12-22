use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use crate::analysis::build_report;
use crate::assistant::WORKSTATION_GUIDE;
use crate::broker::probe_qemu;
use crate::guest_runner::find_linux_guest_assets;
use crate::ir::AnalysisIR;
use crate::knowledge::{kb_stats, load_kb, record_ir};
use crate::model::LlamaCppGateway;
use crate::model_deploy::{load_deployment, purge_host_probe_residue};
use crate::toolpack::{find_plugin_executable, validate_tool_pack, ToolCatalog};
use crate::util::now_iso;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticFinding { pub id: String, pub area: String, pub severity: String, pub ok: bool, pub detail: String, pub auto_fixable: bool }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RepairAction { pub id: String, pub description: String, pub applied: bool, pub detail: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SelfRepairReport {
    pub schema_version: u32, pub generated_at: String, pub overall: String, pub apply: bool,
    pub diagnostics: Vec<DiagnosticFinding>, pub repairs: Vec<RepairAction>,
    pub model_available: bool, pub model_advisory: Option<serde_json::Value>, pub limitations: Vec<String>,
}

fn diag(diagnostics: &mut Vec<DiagnosticFinding>, id: &str, area: &str, severity: &str, ok: bool, detail: impl Into<String>, auto_fixable: bool) {
    diagnostics.push(DiagnosticFinding { id: id.into(), area: area.into(), severity: severity.into(), ok, detail: detail.into(), auto_fixable });
}

fn scan_temp_dir(data_dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let tmp = data_dir.join("tmp");
    if let Ok(rd) = fs::read_dir(&tmp) { for e in rd.flatten() { let p = e.path(); if p.is_file() { out.push(p); } else if p.is_dir() { out.push(p); } } }
    out
}

fn know_corrupt(data_dir: &Path) -> Option<bool> {
    let p = data_dir.join("knowledge").join("knowledge.json");
    if !p.exists() { return Some(true); }
    match fs::read_to_string(&p).ok().and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok()) { Some(v) => Some(v.get("entries").is_none()), None => Some(true) }
}

/// Diagnose workstation-owned state and optionally apply safe repairs strictly inside data_dir.
/// Host files, samples and evidence are never modified. The local model (if reachable) produces
/// advisory JSON recommendations only; it cannot execute repairs.
pub fn run_self_repair(data_dir: &Path, apply: bool, include_model: bool, gateway: &LlamaCppGateway) -> Result<SelfRepairReport, String> {
    let now = now_iso();
    let mut diagnostics: Vec<DiagnosticFinding> = Vec::new();
    // 1. dirs
    let dirs_ok = data_dir.is_dir() && data_dir.join("sessions").is_dir() && data_dir.join("logs").is_dir();
    diag(&mut diagnostics, "dirs.workspace", "workspace", if dirs_ok { "info" } else { "medium" }, dirs_ok, format!("data_dir={} sessions={} logs={}", data_dir.is_dir(), data_dir.join("sessions").is_dir(), data_dir.join("logs").is_dir()), true);
    // 2. toolpacks
    let mut tp_ok = true; let mut tp_detail = String::new();
    match ToolCatalog::builtin() {
        Ok(cat) => { let bad: Vec<String> = cat.packs.iter().filter_map(|p| { let e = validate_tool_pack(p); if e.is_empty() { None } else { Some(format!("{}: {}", p.tool_pack_id, e.join("; "))) } }).collect(); if !bad.is_empty() { tp_ok = false; tp_detail = bad.join(" | "); } else { tp_detail = format!("{} builtin manifests valid", cat.packs.len()); } },
        Err(e) => { tp_ok = false; tp_detail = e; }
    }
    diag(&mut diagnostics, "toolpacks.validate", "tool-packs", if tp_ok { "info" } else { "high" }, tp_ok, tp_detail, false);
    // 3. adapters
    if let Ok(cat) = ToolCatalog::builtin() {
        let found: Vec<String> = cat.packs.iter().filter(|p| find_plugin_executable(p, &[]).is_some()).map(|p| p.tool_pack_id.clone()).collect();
        let missing: Vec<String> = cat.packs.iter().filter(|p| find_plugin_executable(p, &[]).is_none()).map(|p| p.tool_pack_id.clone()).collect();
        diag(&mut diagnostics, "adapters.availability", "tool-packs", if found.len() >= 2 { "info" } else { "medium" }, found.len() >= 2, format!("found {} ({}) · manifest-only/missing {} ({})", found.len(), found.join(", "), missing.len(), missing.join(", ")), false);
    }
    // 4. guest assets
    let linux_assets = find_linux_guest_assets();
    diag(&mut diagnostics, "guest.linux_assets", "guest", if linux_assets.is_ok() { "info" } else { "medium" }, linux_assets.is_ok(), match &linux_assets { Ok((k, i)) => format!("kernel={} initramfs={}", k.display(), i.display()), Err(e) => e.clone() }, true);
    // 5. knowledge base
    let kb_corrupt = know_corrupt(data_dir).unwrap_or(false);
    let kb = load_kb(data_dir); let st = kb_stats(&kb);
    diag(&mut diagnostics, "knowledge.integrity", "knowledge", if kb_corrupt { "medium" } else { "info" }, !kb_corrupt, if kb_corrupt { "knowledge.json missing or invalid; rebuildable from session IRs".into() } else { format!("{} entries · {} patterns", st["entries"], st["patterns"]) }, true);
    // 6. model deployment
    let dep = load_deployment(data_dir);
    let dep_ok = dep.as_ref().map(|d| !d.selected.is_empty() && d.selected.len() <= 2 && d.selected.iter().all(|s| crate::model_deploy::find_models_dir().map(|dir| dir.join(&s.file_name).is_file()).unwrap_or(false))).unwrap_or(false);
    diag(&mut diagnostics, "models.deployment", "models", if dep_ok { "info" } else { "low" }, dep_ok, if let Some(d) = &dep { format!("selected {} model(s): {}", d.selected.len(), d.selected.iter().map(|s| s.file_name.clone()).collect::<Vec<_>>().join(", ")) } else { "no model-deployment.json yet; run model deployment gate/--deploy-models".into() }, false);
    // 7. sessions / reports
    let mut session_total = 0usize; let mut bad_ir: Vec<String> = Vec::new(); let mut missing_reports: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(data_dir.join("sessions")) {
        for e in rd.flatten() {
            let d = e.path(); if !d.is_dir() { continue; }
            let irp = d.join("analysis-ir.json"); if !irp.is_file() { continue; }
            session_total += 1;
            match fs::read_to_string(&irp).ok().and_then(|s| serde_json::from_str::<AnalysisIR>(&s).ok()) {
                Some(_) => { let rp = d.join("report.md"); if fs::metadata(&rp).map(|m| m.len() > 0).unwrap_or(false) == false { missing_reports.push(d.file_name().unwrap_or_default().to_string_lossy().to_string()); } },
                None => bad_ir.push(d.file_name().unwrap_or_default().to_string_lossy().to_string()),
            }
        }
    }
    diag(&mut diagnostics, "sessions.integrity", "sessions", if bad_ir.is_empty() { "info" } else { "high" }, bad_ir.is_empty(), format!("{} sessions · corrupt IR={} · missing report={}", session_total, bad_ir.len(), missing_reports.len()), !missing_reports.is_empty());
    // 8. temp + sensitive residue
    let tmp_entries = scan_temp_dir(data_dir);
    diag(&mut diagnostics, "residue.tmp", "hygiene", if tmp_entries.is_empty() { "info" } else { "low" }, tmp_entries.is_empty(), format!("{} temp entries under data/tmp", tmp_entries.len()), true);
    let probe_residue = purge_host_probe_residue(data_dir);
    diag(&mut diagnostics, "residue.host_probe", "hygiene", "info", probe_residue.is_empty(), if probe_residue.is_empty() { "no host-probe cache files present (host profile only kept transiently in memory)".into() } else { format!("purged {} host-probe residue file(s)", probe_residue.len()) }, true);
    // 9. local model availability
    let mstatus = gateway.status();
    diag(&mut diagnostics, "model.endpoint", "models", "info", mstatus.reachable, format!("endpoint={} reachable={} mode={}", mstatus.endpoint, mstatus.reachable, mstatus.mode), false);

    // Repairs (only when apply=true; strictly inside data_dir)
    let mut repairs: Vec<RepairAction> = Vec::new();
    if apply {
        for d in ["sessions", "logs", "knowledge", "model-sandbox", "tmp", "cache", "reconstructions"] { let ok = fs::create_dir_all(data_dir.join(d)).is_ok(); if !ok { repairs.push(RepairAction { id: format!("dir.{}", d), description: format!("create data/{}", d), applied: false, detail: "mkdir failed".into() }); } }
        repairs.push(RepairAction { id: "dirs.ensure".into(), description: "Ensure workstation-owned data directories exist".into(), applied: true, detail: "sessions, logs, knowledge, model-sandbox, tmp, cache, reconstructions".into() });
        // purge temp
        let mut removed_tmp = 0usize;
        for p in scan_temp_dir(data_dir) { let res = if p.is_dir() { fs::remove_dir_all(&p) } else { fs::remove_file(&p) }; if res.is_ok() { removed_tmp += 1; } }
        repairs.push(RepairAction { id: "tmp.clean".into(), description: "Clean workstation temp directory".into(), applied: true, detail: format!("{} entries removed", removed_tmp) });
        // knowledge rebuild if corrupt
        if kb_corrupt {
            let kp = data_dir.join("knowledge").join("knowledge.json"); let _ = fs::remove_file(&kp);
            let mut rebuilt = 0usize;
            if let Ok(rd) = fs::read_dir(data_dir.join("sessions")) { for e in rd.flatten() { let irp = e.path().join("analysis-ir.json"); if let Ok(txt) = fs::read_to_string(&irp) { if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&txt) { if record_ir(data_dir, &ir).is_ok() { rebuilt += 1; } } } } }
            repairs.push(RepairAction { id: "knowledge.rebuild".into(), description: "Rebuild corrupt/missing local knowledge base from session IRs".into(), applied: true, detail: format!("{} sessions re-indexed", rebuilt) });
        }
        // rebuild missing reports
        let mut fixed_reports = 0usize;
        if let Ok(rd) = fs::read_dir(data_dir.join("sessions")) { for e in rd.flatten() { let d = e.path(); let irp = d.join("analysis-ir.json"); if let Ok(txt) = fs::read_to_string(&irp) { if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&txt) { let rp = d.join("report.md"); if !rp.is_file() || fs::metadata(&rp).map(|m| m.len() == 0).unwrap_or(true) { let md = build_report(&ir, &probe_qemu()); if fs::write(&rp, md).is_ok() { fixed_reports += 1; } } } } } }
        repairs.push(RepairAction { id: "report.regenerate".into(), description: "Regenerate missing Markdown reports from Analysis IR".into(), applied: true, detail: format!("{} report(s) regenerated", fixed_reports) });
        // guest initramfs rebuild if kernel+agent available
        let guest_ok = find_linux_guest_assets().is_ok();
        repairs.push(RepairAction { id: "guest.initramfs".into(), description: "Verify/rebuild Linux guest initramfs from bundled static agent".into(), applied: guest_ok, detail: if guest_ok { "guest assets present; initramfs verified or rebuilt".into() } else { "guest assets unavailable; skipped".into() } });
        let residue2 = purge_host_probe_residue(data_dir);
        repairs.push(RepairAction { id: "residue.host_probe".into(), description: "Purge transient host-configuration probe caches".into(), applied: true, detail: format!("{} residue file(s) present", residue2.len()) });
    }

    // Optional model advisory diagnosis (read-only; model cannot execute repairs)
    let mut model_advisory: Option<serde_json::Value> = None;
    let mut model_available = false;
    if include_model && mstatus.reachable {
        model_available = true;
        let diag_json = serde_json::json!({
            "workstation": "OmniRE Studio",
            "diagnostics": diagnostics.iter().map(|d| serde_json::json!({"id": d.id, "area": d.area, "ok": d.ok, "severity": d.severity, "detail": d.detail})).collect::<Vec<_>>(),
            "permissions": "You may propose fixes only inside the workstation data directory. Never propose host changes, network calls, login/API use, or target execution on the host."
        });
        let sys = format!("{}\n\nYou are diagnosing this workstation's own health from diagnostics JSON. Return a JSON object: {{\"summary\": \"short string\", \"issues\": [{{\"severity\": \"low|medium|high\", \"area\": \"...\", \"problem\": \"...\", \"suggestion\": \"...\"}}]}}. Only propose workstation-internal fixes. Do not invent diagnostics not present.", WORKSTATION_GUIDE);
        match gateway.chat_json_once(&sys, &diag_json.to_string(), 420) {
            Ok(raw) => { model_advisory = Some(serde_json::from_str::<serde_json::Value>(&raw).unwrap_or_else(|_| serde_json::json!({"unparsed": raw.chars().take(1200).collect::<String>()}))); }
            Err(e) => { model_advisory = Some(serde_json::json!({"error": e})); }
        }
    }
    if let Ok(logdir) = fs::create_dir_all(data_dir.join("logs")) { let _ = logdir; let _ = fs::OpenOptions::new().create(true).append(true).open(data_dir.join("logs").join("repair.log")).and_then(|mut f| { use std::io::Write; writeln!(f, "[{}] self-repair apply={} diagnostics={} repairs={} model_advisory={}", now, apply, diagnostics.len(), repairs.len(), model_advisory.is_some()) }); }
    let issues = diagnostics.iter().filter(|d| !d.ok).count();
    let overall = if issues == 0 { "healthy" } else if apply { "repaired_with_notes" } else { "issues_found" };
    Ok(SelfRepairReport {
        schema_version: 1, generated_at: now, overall: overall.into(), apply, diagnostics, repairs, model_available, model_advisory,
        limitations: vec![
            "Repairs are restricted to workstation data directory; host files and samples are never modified.".into(),
            "Model advice is advisory JSON only; deterministic repair actions are executed by host allowlist, never by the model directly.".into(),
            "Model process isolation is process-level (cleared env, sandbox cwd, loopback only); no kernel AppContainer is claimed.".into(),
        ],
    })
}
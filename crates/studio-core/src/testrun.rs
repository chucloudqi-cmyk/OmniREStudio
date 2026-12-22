use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use crate::analysis::build_report;
use crate::broker::probe_qemu;
use crate::evidence::EvidenceStore;
use crate::ir::{AnalysisIR, ClaimState, Evidence, TrustDomain};
use crate::knowledge::record_ir;
use crate::toolpack::{validate_tool_pack, ToolCatalog};
use crate::util::{make_id, now_iso, sha256_hex};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TestCaseResult { pub id: String, pub name: String, pub kind: String, pub status: String, pub detail: String, pub duration_ms: u64 }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TestRunReport {
    pub schema_version: u32, pub analysis_id: String, pub target: String, pub executed_at: String,
    pub overall: String, pub passed: usize, pub failed: usize, pub skipped: usize,
    pub results: Vec<TestCaseResult>, pub model_plan: Vec<serde_json::Value>,
    pub limitations: Vec<String>, pub run_artifact: String,
}

fn run_one(results: &mut Vec<TestCaseResult>, id: &str, name: &str, kind: &str, skip_reason: Option<&str>, f: impl FnOnce() -> Result<String, String>) {
    let t = Instant::now();
    let (status, detail) = if let Some(reason) = skip_reason {
        ("skipped".to_string(), reason.to_string())
    } else { match f() { Ok(d) => ("passed".to_string(), d), Err(e) => ("failed".to_string(), e) } };
    results.push(TestCaseResult { id: id.into(), name: name.into(), kind: kind.into(), status, detail, duration_ms: t.elapsed().as_millis() as u64 });
}

fn model_plan_from_ir(ir: &AnalysisIR) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    if let Some(ev) = ir.evidence.iter().rev().find(|e| e.kind == "model-role:testgen") {
        if let Some((_, js)) = ev.summary.split_once(":: ") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(js) {
                if let Some(arr) = v.get("tests").and_then(|x| x.as_array()) {
                    for t in arr.iter().take(12) {
                        out.push(serde_json::json!({
                            "source": "model-role:testgen (ModelInferred plan)",
                            "executed": false,
                            "requiresGuest": t.get("requiresGuest").and_then(|x| x.as_bool()).unwrap_or(true),
                            "goal": t.get("goal").cloned().unwrap_or(serde_json::Value::Null),
                            "expectedEvidence": t.get("expectedEvidence").cloned().unwrap_or(serde_json::Value::Null),
                            "status": "planned_not_executed"
                        }));
                    }
                }
            }
        }
    }
    out
}

/// Execute deterministic static test assertions against an Analysis IR, persist the run artifact,
/// append ToolDerived evidence, rebuild the report and update the local knowledge base.
pub fn run_static_test_suite(data_dir: &Path, ir_path: &Path) -> Result<TestRunReport, String> {
    let text = fs::read_to_string(ir_path).map_err(|e| format!("read IR: {}", e))?;
    let mut ir: AnalysisIR = serde_json::from_str(&text).map_err(|e| format!("parse IR: {}", e))?;
    let session_dir = ir_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| data_dir.join("sessions").join(&ir.analysis_id));
    let report_path = session_dir.join("report.md");
    let mut results: Vec<TestCaseResult> = Vec::new();

    run_one(&mut results, "ir.identity", "IR schema version and identity fields", "unit", None, || {
        if ir.schema_version != 1 { return Err(format!("unexpected schemaVersion {}", ir.schema_version)); }
        if ir.analysis_id.trim().is_empty() || ir.sample.target.trim().is_empty() { return Err("missing analysisId or sample.target".into()); }
        Ok(format!("schemaVersion=1 analysisId={} format={}", ir.analysis_id, ir.sample.format))
    });
    run_one(&mut results, "sample.cas_sha256", "Sample SHA-256 matches CAS blob and IR", "integration", if ir.sample.sha256.is_none() { Some("directory or unhashed sample") } else { None }, || {
        let sha = ir.sample.sha256.as_deref().unwrap();
        let dir = data_dir.join("cas").join("blobs").join(&sha[..2]);
        let blob = dir.join(sha);
        let p = if blob.is_file() { blob } else { session_dir.join("sample.bin") };
        if !p.is_file() { return Err(format!("sample CAS blob not found for {}", sha)); }
        let bytes = fs::read(&p).map_err(|e| e.to_string())?;
        let actual = sha256_hex(&bytes);
        if actual != sha { return Err(format!("CAS hash mismatch: expected {} got {}", sha, actual)); }
        Ok(format!("CAS blob hash verified ({} bytes)", bytes.len()))
    });
    run_one(&mut results, "claims.evidence_links", "Every claim evidence link resolves to Evidence", "unit", None, || {
        let ids: BTreeSet<&str> = ir.evidence.iter().map(|e| e.id.as_str()).collect();
        let mut links = 0usize; let mut bad = Vec::new();
        for c in &ir.claims { for e in &c.evidence_ids { links += 1; if !ids.contains(e.as_str()) { bad.push(format!("{} -> {}", c.id, e)); } } }
        if !bad.is_empty() { return Err(format!("dangling claim evidence links: {}", bad.join(", "))); }
        if ir.claims.iter().any(|c| c.evidence_ids.is_empty()) { return Err("claim without evidenceIds found".into()); }
        Ok(format!("{} claims, {} evidence links valid", ir.claims.len(), links))
    });
    run_one(&mut results, "claims.dynamic_guard", "Confirmed claims require guest-observed evidence", "security", None, || {
        let by_id: std::collections::BTreeMap<&str, &Evidence> = ir.evidence.iter().map(|e| (e.id.as_str(), e)).collect();
        let mut confirmed = 0usize; let mut bad = Vec::new();
        for c in &ir.claims { if c.state == ClaimState::Confirmed { confirmed += 1; let has_guest = c.evidence_ids.iter().any(|id| by_id.get(id.as_str()).map(|e| e.trust_domain == TrustDomain::GuestObserved).unwrap_or(false)); if !has_guest { bad.push(c.id.clone()); } } }
        if !bad.is_empty() { return Err(format!("Confirmed claims without guest-observed evidence: {}", bad.join(", "))); }
        Ok(format!("{} Confirmed claims all guest-backed; dynamic gating holds", confirmed))
    });
    run_one(&mut results, "evidence.model_advisory", "Model role outputs remain ModelInferred advisory evidence", "security", None, || {
        let models: Vec<&Evidence> = ir.evidence.iter().filter(|e| e.kind.starts_with("model-role:")).collect();
        let bad: Vec<&str> = models.iter().filter(|e| e.trust_domain != TrustDomain::ModelInferred).map(|e| e.id.as_str()).collect();
        if !bad.is_empty() { return Err(format!("non-ModelInferred model evidence: {}", bad.join(", "))); }
        Ok(format!("{} model evidence records all TrustDomain=ModelInferred", models.len()))
    });
    run_one(&mut results, "entities.url_redaction", "URL/route entity queries are redacted", "security", None, || {
        let mut checked = 0usize;
        for e in ir.entities.iter().filter(|e| e.kind == "route" || e.kind == "endpoint") {
            checked += 1;
            if let Some((_, q)) = e.name.split_once('?') { if !q.is_empty() && q != "redacted" { return Err(format!("unredacted query in {}: {}", e.id, e.name)); } }
        }
        Ok(format!("{} route/endpoint entities checked; query redaction holds", checked))
    });
    run_one(&mut results, "graph.relation_integrity", "All relation endpoints resolve to entities", "unit", None, || {
        let ids: BTreeSet<&str> = ir.entities.iter().map(|e| e.id.as_str()).collect();
        let bad: Vec<&str> = ir.relations.iter().filter(|r| !ids.contains(r.from.as_str()) || !ids.contains(r.to.as_str())).map(|r| r.id.as_str()).collect();
        if !bad.is_empty() { return Err(format!("dangling relations: {}", bad.join(", "))); }
        Ok(format!("{} relations resolve to {} entities", ir.relations.len(), ir.entities.len()))
    });
    run_one(&mut results, "unknowns.evidence_links", "Unknown notes only cite existing Evidence", "unit", None, || {
        let ids: BTreeSet<&str> = ir.evidence.iter().map(|e| e.id.as_str()).collect();
        let mut bad = Vec::new();
        for u in &ir.unknowns { for e in &u.evidence_ids { if !ids.contains(e.as_str()) { bad.push(format!("{} -> {}", u.id, e)); } } }
        if !bad.is_empty() { return Err(format!("dangling unknown evidence links: {}", bad.join(", "))); }
        Ok(format!("{} unknowns checked", ir.unknowns.len()))
    });
    run_one(&mut results, "report.sections", "Report contains sample, claims and evidence sections", "integration", None, || {
        let md = fs::read_to_string(&report_path).map_err(|e| format!("read report {}: {}", report_path.display(), e))?;
        for need in ["# OmniRE Studio Static Analysis Report", "## Sample", "## Claims", "## Evidence"] { if !md.contains(need) { return Err(format!("missing section: {}", need)); } }
        Ok(format!("report.md verified ({} bytes)", md.len()))
    });
    run_one(&mut results, "toolpacks.validate", "Built-in Tool Pack manifests pass validation", "unit", None, || {
        let cat = ToolCatalog::builtin()?;
        for p in &cat.packs { let errs = validate_tool_pack(p); if !errs.is_empty() { return Err(format!("{} invalid: {}", p.tool_pack_id, errs.join("; "))); } }
        Ok(format!("{} tool packs valid", cat.packs.len()))
    });

    let passed = results.iter().filter(|r| r.status == "passed").count();
    let failed = results.iter().filter(|r| r.status == "failed").count();
    let skipped = results.iter().filter(|r| r.status == "skipped").count();
    let overall = if failed == 0 { "passed" } else { "failed" };
    let now = now_iso();
    let model_plan = model_plan_from_ir(&ir);
    let tests_dir = session_dir.join("tests");
    fs::create_dir_all(&tests_dir).map_err(|e| e.to_string())?;
    let run_path = tests_dir.join("static-test-run.json");
    let limitations = vec![
        "Static test suite only: no target code was executed on the host.".to_string(),
        "Model-planned TestGen cases requiring a guest are recorded as planned_not_executed; they are never reported as passed.".to_string(),
        "Guest execution remains gated by QEMU guest availability; Linux TCG guest transport is verified via --guest-selftest, Windows guest image is not built.".to_string(),
    ];
    let mut report = TestRunReport {
        schema_version: 1, analysis_id: ir.analysis_id.clone(), target: ir.sample.target.clone(), executed_at: now.clone(),
        overall: overall.into(), passed, failed, skipped, results, model_plan, limitations,
        run_artifact: run_path.to_string_lossy().to_string(),
    };
    // Persist artifact before adding evidence so the anchor exists.
    fs::write(&run_path, serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n").map_err(|e| e.to_string())?;
    let ev_id = make_id("ev", &format!("static-test-suite:{}:{}", ir.analysis_id, now));
    ir.evidence.retain(|e| e.kind != "static-test-suite");
    ir.evidence.push(Evidence {
        id: ev_id, kind: "static-test-suite".into(), title: "Deterministic static test suite".into(),
        method: "omni-testgen-runner/1".into(), confidence: "observed".into(), trust_domain: TrustDomain::ToolDerived,
        summary: format!("overall={} passed={} failed={} skipped={} modelPlannedGuestTests={} (planned_not_executed) :: {}", overall, passed, failed, skipped, report.model_plan.len(), report.results.iter().map(|r| format!("{}={}", r.id, r.status)).collect::<Vec<_>>().join(", ")),
        anchor: Some(report.run_artifact.clone()), artifact_ref: Some(report.run_artifact.clone()), tags: vec!["tests".into(), "static-only".into(), "tool-derived".into()], created_at: now.clone(),
    });
    fs::write(ir_path, serde_json::to_string_pretty(&ir).map_err(|e| e.to_string())? + "\n").map_err(|e| e.to_string())?;
    let md = build_report(&ir, &probe_qemu());
    fs::write(&report_path, md).map_err(|e| format!("write report: {}", e))?;
    let _ = record_ir(data_dir, &ir);
    // Ensure CAS directory exists for callers that only inspect paths.
    let _ = EvidenceStore::new(data_dir);
    let _ = report; 
    Ok(serde_json::from_str(&fs::read_to_string(&run_path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?)
}
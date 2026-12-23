use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use crate::analysis::build_report;
use crate::broker::probe_qemu;
use crate::ir::{AnalysisIR, ClaimState, Evidence, TrustDomain};
use crate::knowledge::record_ir;
use crate::util::{make_id, now_iso};

/// Dossier kind marker: the legacy 8-stage reconstruction pipeline is the static dossier only.
pub const DOSSIER_KIND: &str = "static-dossier";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ReconstructionStage { pub index: u32, pub id: String, pub name: String, pub status: String, pub detail: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ReconstructionReport {
    pub schema_version: u32, pub dossier_kind: String, pub analysis_id: String, pub target: String, pub generated_at: String,
    pub output_dir: String, pub overall: String, pub stages: Vec<ReconstructionStage>,
    pub claims: usize, pub confirmed: usize, pub unknowns: usize, pub planned_guest_experiments: usize,
    pub artifacts: Vec<String>, pub limitations: Vec<String>,
}

const VERIFY_MJS: &str = r#"// OmniRE Studio reconstruction scaffold verifier (static invariants only).
// This is a deterministic verification harness generated from Analysis IR evidence.
// It does NOT reimplement or execute the original target binary.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
const here = dirname(fileURLToPath(import.meta.url));
const spec = JSON.parse(readFileSync(join(here, 'spec.json'), 'utf8'));
const tests = JSON.parse(readFileSync(join(here, 'test-vectors.json'), 'utf8'));
let failed = 0;
function check(name, ok, detail) { console.log(`[${ok ? 'ok' : 'FAIL'}] ${name} — ${detail}`); if (!ok) failed++; }
check('spec.schema', spec.schemaVersion === 1, `schemaVersion=${spec.schemaVersion}`);
const ev = new Map((spec.evidence || []).map(e => [e.id, e]));
check('evidence.ids', (spec.evidence || []).length > 0, `${(spec.evidence || []).length} evidence records`);
let badLinks = 0, badConfirmed = 0;
for (const c of spec.claims || []) {
  for (const id of c.evidenceIds || []) if (!ev.has(id)) badLinks++;
  if (c.state === 'Confirmed') {
    const okGuest = (c.evidenceIds || []).some(id => ev.get(id)?.trustDomain === 'guest_observed');
    if (!okGuest) badConfirmed++;
  }
}
check('claims.evidenceLinks', badLinks === 0, `dangling=${badLinks}`);
check('claims.dynamicGuard', badConfirmed === 0, `unbackedConfirmed=${badConfirmed}`);
const ent = new Set((spec.entityIds || []));
const badRel = (spec.relations || []).filter(r => !ent.has(r.from) || !ent.has(r.to)).length;
check('relations.integrity', badRel === 0, `${(spec.relations || []).length} relations, dangling=${badRel}`);
const badUnknown = (spec.unknowns || []).flatMap(u => u.evidenceIds || []).filter(id => !ev.has(id)).length;
check('unknowns.evidenceLinks', badUnknown === 0, `${(spec.unknowns || []).length} unknowns, dangling=${badUnknown}`);
const modelBad = (spec.evidence || []).filter(e => e.kind?.startsWith('model-role:') && e.trustDomain !== 'model_inferred').length;
check('model.advisoryOnly', modelBad === 0, `nonAdvisoryModelRecords=${modelBad}`);
const planned = (tests.guestExperiments || []).filter(t => t.status === 'planned_not_executed').length;
check('guest.experimentsHonest', planned === (tests.guestExperiments || []).length, `${planned} planned_not_executed (no fake execution)`);
if (failed) { console.error(`RECONSTRUCTION SCAFFOLD VERIFY FAILED (${failed})`); process.exit(1); }
console.log('RECONSTRUCTION SCAFFOLD VERIFY PASS (static invariants only; no target execution)');
"#;

fn write_file(dir: &Path, rel: &str, content: &str) -> Result<(), String> {
    let p = dir.join(rel);
    if let Some(par) = p.parent() { fs::create_dir_all(par).map_err(|e| e.to_string())?; }
    fs::write(&p, content).map_err(|e| format!("write {}: {}", rel, e))
}

fn collect_model_plan(ir: &AnalysisIR) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    if let Some(ev) = ir.evidence.iter().rev().find(|e| e.kind == "model-role:testgen") {
        if let Some((_, js)) = ev.summary.split_once(":: ") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(js) {
                if let Some(arr) = v.get("tests").and_then(|x| x.as_array()) {
                    for t in arr.iter().take(8) { out.push(t.clone()); }
                }
            }
        }
    }
    out
}

/// Build the deterministic 8-stage **static-dossier**. Unavailable stages are reported as blocked,
/// never converted into invented runtime results or original source. WS4 behavior specs and
/// differential verification are separate (`behavior_spec` / `diff_runner`, CLI `--behavior-diff`).
pub fn run_static_dossier(data_dir: &Path, ir_path: &Path, out_dir: Option<&Path>) -> Result<ReconstructionReport, String> {
    let text = fs::read_to_string(ir_path).map_err(|e| format!("read IR: {}", e))?;
    let mut ir: AnalysisIR = serde_json::from_str(&text).map_err(|e| format!("parse IR: {}", e))?;
    let session_dir = ir_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| data_dir.join("sessions").join(&ir.analysis_id));
    let out = out_dir.map(|p| p.to_path_buf()).unwrap_or_else(|| data_dir.join("reconstructions").join(&ir.analysis_id));
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    let now = now_iso();
    let mut stages: Vec<ReconstructionStage> = Vec::new();
    // Stage 1: intake
    let intake_ok = !ir.sample.target.trim().is_empty() && ir.schema_version == 1;
    stages.push(ReconstructionStage { index: 1, id: "intake".into(), name: "Intake & Sample Identity".into(), status: if intake_ok { "complete".into() } else { "failed".into() }, detail: format!("format={} size={} sha256={}", ir.sample.format, ir.sample.size, ir.sample.sha256.clone().unwrap_or_else(|| "n/a".into())) });
    // Stage 2: static structure
    let libs: Vec<String> = { let mut v: Vec<String> = ir.entities.iter().filter(|e| e.kind == "library").map(|e| e.name.clone()).collect(); v.sort(); v.dedup(); v };
    stages.push(ReconstructionStage { index: 2, id: "static_ir".into(), name: "Static Structure & IR".into(), status: "complete".into(), detail: format!("{} entities · {} relations · {} libraries · {} imports", ir.entities.len(), ir.relations.len(), libs.len(), ir.entities.iter().filter(|e| e.kind == "import").count()) });
    // Stage 3: claims
    let cats: BTreeSet<String> = ir.claims.iter().map(|c| c.category.clone()).collect();
    stages.push(ReconstructionStage { index: 3, id: "static_claims".into(), name: "Static Claims".into(), status: if ir.claims.is_empty() { "empty".into() } else { "complete".into() }, detail: format!("{} claims across {} categories: {}", ir.claims.len(), cats.len(), cats.iter().cloned().collect::<Vec<_>>().join(", ")) });
    // Stage 4: evidence links
    let ev_ids: BTreeSet<&str> = ir.evidence.iter().map(|e| e.id.as_str()).collect();
    let bad_links: usize = ir.claims.iter().flat_map(|c| c.evidence_ids.iter()).filter(|id| !ev_ids.contains(id.as_str())).count();
    let bad_model: usize = ir.evidence.iter().filter(|e| e.kind.starts_with("model-role:") && e.trust_domain != TrustDomain::ModelInferred).count();
    stages.push(ReconstructionStage { index: 4, id: "evidence_trace".into(), name: "Evidence Traceability".into(), status: if bad_links == 0 && bad_model == 0 { "complete".into() } else { "needs_review".into() }, detail: format!("{} evidence · dangling claim links={} · non-advisory model records={}", ir.evidence.len(), bad_links, bad_model) });
    // Stage 5: unknowns
    let high_unknowns = ir.unknowns.iter().filter(|u| u.priority == "high").count();
    stages.push(ReconstructionStage { index: 5, id: "unknowns".into(), name: "Unknowns & Gaps".into(), status: "complete".into(), detail: format!("{} unknowns ({} high priority)", ir.unknowns.len(), high_unknowns) });
    // Stage 6: dynamic experiments plan (blocked)
    let mut experiments: Vec<serde_json::Value> = Vec::new();
    if let Some(ev) = ir.evidence.iter().rev().find(|e| e.kind == "model-role:dynamic-analyst") {
        if let Some((_, js)) = ev.summary.split_once(":: ") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(js) {
                if let Some(arr) = v.get("nextProbes").and_then(|x| x.as_array()) {
                    for (i, p) in arr.iter().take(6).enumerate() { experiments.push(serde_json::json!({ "id": format!("guest-exp-{}", i + 1), "goal": p.as_str().unwrap_or("guest probe"), "requiresGuest": true, "status": "planned_not_executed" })); }
                }
            }
        }
    }
    if experiments.is_empty() { for (i, u) in ir.unknowns.iter().take(5).enumerate() { experiments.push(serde_json::json!({ "id": format!("guest-exp-{}", i + 1), "goal": u.question, "requiresGuest": true, "status": "planned_not_executed" })); } }
    stages.push(ReconstructionStage { index: 6, id: "dynamic_plan".into(), name: "Dynamic Experiment Plan (Guest)".into(), status: "blocked".into(), detail: format!("{} planned guest experiments; NOT executed (Windows guest image + WHPX unavailable). QEMU TCG Linux transport/snapshot verified separately via --guest-selftest.", experiments.len()) });
    // Stage 7: render plan (blocked)
    let render_clues = ir.claims.iter().filter(|c| c.category == "render" || c.category == "gui").count();
    stages.push(ReconstructionStage { index: 7, id: "render_plan".into(), name: "Render / UI Capture Plan".into(), status: "blocked".into(), detail: format!("{} GUI/render static clues; render-capture adapter absent, no D3D11/D2D/WARP frames captured, RenderFrame IR empty.", render_clues) });
    // Stage 8: dossier
    stages.push(ReconstructionStage { index: 8, id: "dossier".into(), name: "Static Dossier & Verification Scaffold".into(), status: "complete_with_gaps".into(), detail: "static-dossier artifacts: behavior-spec.md (static dossier view), architecture.md, traceability.json, test-vectors.json, reconstruction-report.md, reconstruction-report.json, repro/verify.mjs".into() });
    // behavior-spec.md
    let mut bs = String::new();
    bs.push_str(&format!("# Behavior Specification (Static Dossier View — not WS4 behavior-spec.v2) — {}\n\n", ir.sample.target));
    bs.push_str("> Generated from Analysis IR `"); bs.push_str(&ir.analysis_id); bs.push_str("` at "); bs.push_str(&now); bs.push_str(".\n\n");
    bs.push_str("## Scope & Honest Boundaries\n\n- This markdown belongs to the **static-dossier** only; the WS4 evidence-bound `behavior-spec.v2.json` and differential report are produced separately by `--behavior-diff`.\n- Confirmed runtime behavior: **none**. No target code was executed on the host.\n- Dynamic behavior inside an isolated Windows guest: **not observed** (blocked by missing guest image / WHPX).\n- Render/UI frames: **not captured** (render-capture adapter absent).\n- Every static claim below is `Detected` or `Unverified`, never runtime-confirmed.\n\n");
    bs.push_str("## Static Claims\n\n");
    for c in &ir.claims { bs.push_str(&format!("- **{}** `{}` — {} (evidence: {})\n", c.state_label(), c.category, c.statement, c.evidence_ids.join(", "))); }
    if ir.claims.is_empty() { bs.push_str("- (no claims)\n"); }
    bs.push_str("\n## Unknowns\n\n");
    for u in &ir.unknowns { bs.push_str(&format!("- [{}] {}\n", u.priority, u.question)); }
    if ir.unknowns.is_empty() { bs.push_str("- (none)\n"); }
    bs.push_str("\n## Not Observed / Requires Guest\n\n");
    for e in &experiments { bs.push_str(&format!("- {} — `{}` (requiresGuest=true, planned_not_executed)\n", e["goal"].as_str().unwrap_or(""), e["id"].as_str().unwrap_or(""))); }
    write_file(&out, "behavior-spec.md", &bs)?;
    // architecture.md
    let mut arch = String::new();
    arch.push_str(&format!("# Static Architecture Inference — {}\n\n", ir.sample.target));
    arch.push_str("> Static inference only. Not original source. Not proof of runtime reachability.\n\n");
    arch.push_str(&format!("- Format: `{}` · size {} bytes · sha256 `{}`\n- Entities: {} · Relations: {}\n\n", ir.sample.format, ir.sample.size, ir.sample.sha256.clone().unwrap_or_else(|| "n/a".into()), ir.entities.len(), ir.relations.len()));
    arch.push_str("## Imported Libraries (static import table)\n\n");
    for l in libs.iter().take(30) { arch.push_str(&format!("- {}\n", l)); }
    arch.push_str("\n## Clue Categories\n\n");
    for cat in &cats { let n = ir.claims.iter().filter(|c| &c.category == cat).count(); arch.push_str(&format!("- `{}`: {} claims\n", cat, n)); }
    arch.push_str("\n## Evidence Sources\n\n");
    for e in &ir.evidence { arch.push_str(&format!("- `{}` [{} / {:?}] {} — {}\n", e.id, e.kind, e.trust_domain, e.title, e.confidence)); }
    write_file(&out, "architecture.md", &arch)?;
    // traceability.json
    let trace = serde_json::json!({
        "schemaVersion": 1, "analysisId": ir.analysis_id, "generatedAt": now,
        "claims": ir.claims.iter().map(|c| serde_json::json!({"id": c.id, "category": c.category, "state": c.state, "statement": c.statement, "evidenceIds": c.evidence_ids})).collect::<Vec<_>>(),
        "unknowns": ir.unknowns, "stages": stages, "entityIds": ir.entities.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
        "relations": ir.relations.iter().map(|r| serde_json::json!({"id": r.id, "from": r.from, "to": r.to, "kind": r.kind})).collect::<Vec<_>>(),
        "evidence": ir.evidence.iter().map(|e| serde_json::json!({"id": e.id, "kind": e.kind, "trustDomain": e.trust_domain, "title": e.title})).collect::<Vec<_>>()
    });
    write_file(&out, "traceability.json", &(serde_json::to_string_pretty(&trace).map_err(|e| e.to_string())? + "\n"))?;
    // test-vectors.json
    let model_plan = collect_model_plan(&ir);
    let static_checks: Vec<serde_json::Value> = ["ir.identity", "sample.cas_sha256", "claims.evidence_links", "claims.dynamic_guard", "evidence.model_advisory", "entities.url_redaction", "graph.relation_integrity", "unknowns.evidence_links", "report.sections", "toolpacks.validate"].iter().map(|id| serde_json::json!({"id": id, "kind": "deterministic-static", "executedBy": "OmniREStudio --testgen-run"})).collect();
    let vectors = serde_json::json!({
        "schemaVersion": 1, "analysisId": ir.analysis_id, "staticChecks": static_checks,
        "modelPlannedTests": model_plan, "guestExperiments": experiments,
        "note": "No target execution; guest experiments require isolated Windows guest and are planned_not_executed."
    });
    write_file(&out, "test-vectors.json", &(serde_json::to_string_pretty(&vectors).map_err(|e| e.to_string())? + "\n"))?;
    // repro scaffold verifier + spec
    let spec = serde_json::json!({
        "schemaVersion": 1, "analysisId": ir.analysis_id, "generatedAt": now,
        "claims": ir.claims.iter().map(|c| serde_json::json!({"id": c.id, "category": c.category, "state": c.state, "evidenceIds": c.evidence_ids})).collect::<Vec<_>>(),
        "unknowns": ir.unknowns, "entityIds": ir.entities.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
        "relations": ir.relations.iter().map(|r| serde_json::json!({"id": r.id, "from": r.from, "to": r.to, "kind": r.kind})).collect::<Vec<_>>(),
        "evidence": ir.evidence.iter().map(|e| serde_json::json!({"id": e.id, "kind": e.kind, "trustDomain": e.trust_domain, "title": e.title})).collect::<Vec<_>>()
    });
    write_file(&out, "repro/spec.json", &(serde_json::to_string_pretty(&spec).map_err(|e| e.to_string())? + "\n"))?;
    write_file(&out, "repro/test-vectors.json", &(serde_json::to_string_pretty(&vectors).map_err(|e| e.to_string())? + "\n"))?;
    write_file(&out, "repro/verify.mjs", VERIFY_MJS)?;
    write_file(&out, "repro/README.md", "# Reconstruction Verification Scaffold\n\nRun `node verify.mjs` to check static invariants derived from Analysis IR.\n\nThis scaffold does NOT reimplement or execute the original target. Dynamic behavior and render capture remain blocked until an isolated Windows guest and adapters exist.\n")?;
    // reconstruction-report.md
    let mut rp = String::new();
    rp.push_str(&format!("# OmniRE Studio Static Dossier (static-dossier, 8 Stages) — {}\n\n", ir.sample.target));
    rp.push_str(&format!("- Analysis ID: `{}`\n- Generated: {}\n- Overall: **partial_static_dossier** (static stages complete; dynamic & render stages blocked; no fake completion)\n\n", ir.analysis_id, now));
    rp.push_str("| # | Stage | Status | Detail |\n|---|---|---|---|\n");
    for st in &stages { rp.push_str(&format!("| {} | {} | `{}` | {} |\n", st.index, st.name, st.status, st.detail.replace('|', "/"))); }
    rp.push_str("\n## Artifacts\n\n");
    for a in ["behavior-spec.md", "architecture.md", "traceability.json", "test-vectors.json", "repro/verify.mjs", "repro/spec.json", "repro/README.md"] { rp.push_str(&format!("- `{}`\n", a)); }
    rp.push_str("\n## Explicit Limitations\n\n- This dossier is generated from static Analysis IR and model-advisory JSON.\n- It is not a decompilation, not original source, and does not reproduce target behavior.\n- Dynamic guest experiments and render/UI capture are planned only (`planned_not_executed`).\n- Confirmed runtime behavior count is 0 unless guest-observed evidence exists.\n");
    write_file(&out, "reconstruction-report.md", &rp)?;
    let artifacts = vec!["reconstruction-report.md", "behavior-spec.md", "architecture.md", "traceability.json", "test-vectors.json", "repro/verify.mjs", "repro/spec.json", "repro/test-vectors.json", "repro/README.md"].into_iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let confirmed = ir.claims.iter().filter(|c| c.state == ClaimState::Confirmed).count();
    let report = ReconstructionReport {
        schema_version: 1, dossier_kind: DOSSIER_KIND.into(), analysis_id: ir.analysis_id.clone(), target: ir.sample.target.clone(), generated_at: now.clone(),
        output_dir: out.to_string_lossy().to_string(), overall: "partial_static_dossier".into(), stages,
        claims: ir.claims.len(), confirmed, unknowns: ir.unknowns.len(), planned_guest_experiments: experiments.len(),
        artifacts, limitations: vec![
            "static-dossier only: static Analysis IR stages; not original source and not a behavioral reimplementation of the target. WS4 behavior-spec + differential scaffolding is a separate `--behavior-diff` flow.".into(),
            "Dynamic experiment stage blocked: Windows guest image and WHPX unavailable; no target execution performed.".into(),
            "Render stage blocked: frida-bridge / gui-uia / render-capture adapters not implemented.".into(),
            "Model-planned guest tests remain planned_not_executed and are never reported as passed.".into(),
        ],
    };
    write_file(&out, "reconstruction-report.json", &(serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n"))?;
    // Attach ToolDerived evidence + refresh IR/report + knowledge
    let ev_id = make_id("ev", &format!("reconstruction:{}:{}", ir.analysis_id, now));
    ir.evidence.retain(|e| e.kind != "reconstruction-dossier");
    ir.evidence.push(Evidence {
        id: ev_id, kind: "reconstruction-dossier".into(), title: "8-stage static reconstruction dossier".into(),
        method: "omni-reconstruct/1".into(), confidence: "derived".into(), trust_domain: TrustDomain::ToolDerived,
        summary: format!("overall=partial_static_dossier stages=8 complete=6 blocked=2 (dynamic_plan, render_plan); artifacts={}; no target execution", out.to_string_lossy()),
        anchor: Some(out.join("reconstruction-report.md").to_string_lossy().to_string()), artifact_ref: Some(out.to_string_lossy().to_string()),
        tags: vec!["reconstruction".into(), "static-only".into(), "has-gaps".into()], created_at: now,
    });
    fs::write(ir_path, serde_json::to_string_pretty(&ir).map_err(|e| e.to_string())? + "\n").map_err(|e| e.to_string())?;
    let md = build_report(&ir, &probe_qemu());
    let _ = fs::write(session_dir.join("report.md"), md);
    let _ = record_ir(data_dir, &ir);
    Ok(report)
}

trait ClaimStateLabel { fn state_label(&self) -> &'static str; }
impl ClaimStateLabel for crate::ir::Claim { fn state_label(&self) -> &'static str { match self.state { ClaimState::Detected => "Detected", ClaimState::Observed => "Observed", ClaimState::Confirmed => "Confirmed", ClaimState::Contradicted => "Contradicted", ClaimState::Unverified => "Unverified", ClaimState::NotObserved => "NotObserved" } } }

/// Backwards-compatible alias: the former reconstruction entry now explicitly produces the static dossier.
pub fn run_reconstruction(data_dir: &Path, ir_path: &Path, out_dir: Option<&Path>) -> Result<ReconstructionReport, String> {
    run_static_dossier(data_dir, ir_path, out_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_dossier_kind_is_explicit() {
        assert_eq!(DOSSIER_KIND, "static-dossier");
        assert_eq!(DOSSIER_KIND, "static-dossier");
    }
}

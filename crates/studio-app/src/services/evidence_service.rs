//! Evidence / Claim / Unknown lookup and cross-object search over AnalysisIR.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use studio_core::ir::{AnalysisIR, TrustDomain};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchHitKind { Entity, Claim, Evidence, Unknown }

#[derive(Clone, Debug)]
pub struct SearchHit {
    pub kind: SearchHitKind,
    pub title: String,
    pub subtitle: String,
    pub index: usize,
    pub entity_id: Option<String>,
}

pub fn claims_for_evidence(ir: &AnalysisIR, evidence_id: &str) -> Vec<usize> {
    ir.claims.iter().enumerate().filter(|(_, c)| c.evidence_ids.iter().any(|e| e == evidence_id)).map(|(i, _)| i).collect()
}

pub fn evidence_indices_for_claim(ir: &AnalysisIR, claim_index: usize) -> Vec<usize> {
    let Some(claim) = ir.claims.get(claim_index) else { return Vec::new(); };
    ir.evidence.iter().enumerate()
        .filter(|(_, e)| claim.evidence_ids.iter().any(|id| id == &e.id))
        .map(|(i, _)| i)
        .collect()
}

pub fn unknowns_for_evidence(ir: &AnalysisIR, evidence_id: &str) -> Vec<usize> {
    ir.unknowns.iter().enumerate().filter(|(_, u)| u.evidence_ids.iter().any(|e| e == evidence_id)).map(|(i, _)| i).collect()
}

pub fn entities_for_evidence(ir: &AnalysisIR, evidence_id: &str) -> Vec<usize> {
    let mut ids: Vec<&str> = Vec::new();
    for rel in &ir.relations {
        if rel.evidence_ids.iter().any(|e| e == evidence_id) {
            for endpoint in [&rel.from, &rel.to] {
                if !ids.contains(&endpoint.as_str()) { ids.push(endpoint.as_str()); }
            }
        }
    }
    ir.entities.iter().enumerate().filter(|(_, e)| ids.iter().any(|id| *id == e.id)).map(|(i, _)| i).collect()
}

pub fn claims_for_unknown(ir: &AnalysisIR, unknown_index: usize) -> Vec<usize> {
    // Unknowns link evidence; show claims sharing the same evidence reference only as a hint.
    let Some(u) = ir.unknowns.get(unknown_index) else { return Vec::new(); };
    ir.claims.iter().enumerate()
        .filter(|(_, c)| c.evidence_ids.iter().any(|e| u.evidence_ids.iter().any(|x| x == e)))
        .map(|(i, _)| i)
        .collect()
}

pub fn trust_counts(ir: &AnalysisIR) -> Vec<(TrustDomain, usize)> {
    [
        TrustDomain::HostObserved,
        TrustDomain::GuestObserved,
        TrustDomain::ToolDerived,
        TrustDomain::ModelInferred,
    ]
    .into_iter()
    .map(|d| {
        let count = ir.evidence.iter().filter(|e| e.trust_domain == d).count();
        (d, count)
    })
    .collect()
}

pub fn contradiction_count(ir: &AnalysisIR) -> usize {
    ir.claims.iter().filter(|c| matches!(c.state, studio_core::ir::ClaimState::Contradicted)).count()
}

pub fn search_ir(ir: &AnalysisIR, raw_query: &str, limit: usize) -> Vec<SearchHit> {
    let q = raw_query.trim().to_lowercase();
    if q.is_empty() { return Vec::new(); }
    let mut hits: Vec<SearchHit> = Vec::new();
    let matches = |hay: &str| hay.to_lowercase().contains(&q);

    for (i, e) in ir.entities.iter().enumerate() {
        let hay = format!("{} {} {} {} {}", e.name, e.kind, e.id, e.address.clone().unwrap_or_default(), e.tags.join(" "));
        if matches(&hay) {
            hits.push(SearchHit {
                kind: SearchHitKind::Entity,
                title: e.name.clone(),
                subtitle: format!("{} · {}", e.kind, e.id),
                index: i,
                entity_id: Some(e.id.clone()),
            });
        }
    }
    for (i, c) in ir.claims.iter().enumerate() {
        let hay = format!("{} {} {} {} {} {}", c.id, c.statement, c.category, c.confidence, c.dynamic_observation, c.state.as_str());
        if matches(&hay) {
            hits.push(SearchHit {
                kind: SearchHitKind::Claim,
                title: c.statement.clone(),
                subtitle: format!("Claim · {} · {}", c.category, c.id),
                index: i,
                entity_id: None,
            });
        }
    }
    for (i, e) in ir.evidence.iter().enumerate() {
        let hay = format!("{} {} {} {} {} {}", e.id, e.title, e.kind, e.summary, e.method, e.tags.join(" "));
        if matches(&hay) {
            hits.push(SearchHit {
                kind: SearchHitKind::Evidence,
                title: e.title.clone(),
                subtitle: format!("Evidence · {} · {}", e.kind, e.id),
                index: i,
                entity_id: None,
            });
        }
    }
    for (i, u) in ir.unknowns.iter().enumerate() {
        let hay = format!("{} {} {} {}", u.id, u.question, u.impact, u.priority);
        if matches(&hay) {
            hits.push(SearchHit {
                kind: SearchHitKind::Unknown,
                title: u.question.clone(),
                subtitle: format!("Unknown · {} · {}", u.priority, u.id),
                index: i,
                entity_id: None,
            });
        }
    }
    hits.truncate(limit);
    hits
}

/// First evidence referenced by a static relation touching `entity_id`.
pub fn evidence_for_entity(ir: &AnalysisIR, entity_id: &str) -> Option<usize> {
    for rel in &ir.relations {
        if rel.from == entity_id || rel.to == entity_id {
            for ev_id in &rel.evidence_ids {
                if let Some((i, _)) = ir.evidence.iter().enumerate().find(|(_, e)| &e.id == ev_id) {
                    return Some(i);
                }
            }
        }
    }
    None
}

/// First entity linked to an evidence record through a relation (used by cross-view jumps).
pub fn first_entity_for_evidence(ir: &AnalysisIR, ev_index: usize) -> Option<String> {
    let ev = ir.evidence.get(ev_index)?;
    entities_for_evidence(ir, &ev.id).into_iter().find_map(|i| ir.entities.get(i).map(|e| e.id.clone()))
}

/// First entity reachable from a claim via its supporting evidence.
pub fn first_entity_for_claim(ir: &AnalysisIR, claim_index: usize) -> Option<String> {
    for ei in evidence_indices_for_claim(ir, claim_index) {
        if let Some(id) = first_entity_for_evidence(ir, ei) { return Some(id); }
    }
    None
}

/// Advisory sign-off log path. Sign-offs are intentionally stored BESIDE the Analysis IR,
/// never inside it: approving a ModelInferred advisory does not mutate evidence trust domains
/// or claim states and does not promote anything to Verified.
pub fn advisory_approval_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join("approvals").join("advisory-approvals.jsonl")
}

/// Append an immutable advisory sign-off record. Returns the log path.
pub fn record_advisory_approval(data_dir: &Path, analysis_id: &str, evidence_id: &str) -> Result<PathBuf, String> {
    let path = advisory_approval_log_path(data_dir);
    if let Some(parent) = path.parent() { fs::create_dir_all(parent).map_err(|e| format!("create approvals dir: {}", e))?; }
    let rec = serde_json::json!({
        "schemaVersion": 1,
        "recordedAt": studio_core::util::now_iso(),
        "analysisId": analysis_id,
        "evidenceId": evidence_id,
        "decision": "advisory-approved",
        "trustDomain": "model_inferred",
        "claimStateMutated": false,
        "verifiedPromoted": false
    });
    let line = serde_json::to_string(&rec).map_err(|e| format!("serialize approval: {}", e))?;
    let mut f = OpenOptions::new().create(true).append(true).open(&path).map_err(|e| format!("open approval log: {}", e))?;
    writeln!(f, "{}", line).map_err(|e| format!("append approval log: {}", e))?;
    Ok(path)
}

/// Load evidence ids already signed off (for restoring badges after restart).
pub fn load_advisory_approvals(data_dir: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(advisory_approval_log_path(data_dir)) else { return Vec::new(); };
    text.lines().filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|v| v.get("decision").and_then(|x| x.as_str()) == Some("advisory-approved"))
        .filter_map(|v| v.get("evidenceId").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use studio_core::ir::{ClaimState, EnvironmentFingerprint, SampleInfo};

    fn tiny_ir_with_model_evidence() -> AnalysisIR {
        let mut ir = AnalysisIR::new(
            "an_test".into(), "fp_test".into(), EnvironmentFingerprint::default(),
            SampleInfo { target: "sample.exe".into(), kind: "file".into(), format: "pe".into(), sha256: None, size: 1, files: 1, entropy: None, primary_candidate: None },
        );
        let ev = ir.add_evidence("model-role:planner", "Model role · Planner", "llama.cpp-local", "inferred", TrustDomain::ModelInferred, "advisory", None, &["model"]);
        ir.add_claim("model-note", "Advisory model suggestion", ClaimState::Unverified, "low", &[ev.as_str()], "");
        ir
    }

    #[test]
    fn advisory_approval_is_logged_outside_ir_and_never_promotes_model_evidence() {
        let dir = std::env::temp_dir().join(format!("omnire-approval-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        let ir = tiny_ir_with_model_evidence();
        let before = serde_json::to_string(&ir).unwrap();
        let ev_id = ir.evidence[0].id.clone();
        let path = record_advisory_approval(&dir, &ir.analysis_id, &ev_id).unwrap();
        assert!(path.is_file());
        assert_eq!(load_advisory_approvals(&dir), vec![ev_id.clone()]);
        let log = fs::read_to_string(&path).unwrap();
        let rec: serde_json::Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
        assert_eq!(rec["trustDomain"], "model_inferred");
        assert_eq!(rec["claimStateMutated"], false);
        assert_eq!(rec["verifiedPromoted"], false);
        assert_eq!(rec["decision"], "advisory-approved");
        // The IR itself is untouched by the approval operation.
        assert_eq!(serde_json::to_string(&ir).unwrap(), before);
        assert_eq!(ir.evidence[0].trust_domain, TrustDomain::ModelInferred);
        assert!(ir.claims.iter().all(|c| c.state != ClaimState::Confirmed));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cross_view_lookup_maps_entity_claim_and_evidence() {
        let mut ir = tiny_ir_with_model_evidence();
        let ev_id = ir.evidence[0].id.clone();
        let cid = ir.claims[0].id.clone();
        ir.entities.push(studio_core::ir::Entity { id: "en_test".into(), kind: "import".into(), name: "CreateFileW".into(), address: None, source: None, tags: vec![] });
        ir.relations.push(studio_core::ir::Relation { id: "rel_test".into(), from: "en_test".into(), to: "en_other".into(), kind: "related".into(), evidence_ids: vec![ev_id.clone()] });
        assert_eq!(evidence_for_entity(&ir, "en_test"), Some(0));
        assert_eq!(first_entity_for_evidence(&ir, 0).as_deref(), Some("en_test"));
        assert_eq!(first_entity_for_claim(&ir, 0).as_deref(), Some("en_test"));
        assert_eq!(ir.claims[0].id, cid);
    }

    #[test]
    fn repository_fixture_model_inferred_ir_approval_never_mutates_trust_or_claims() {
        let raw = include_str!("../../tests/fixtures/model-inferred-ir.json");
        let ir: AnalysisIR = serde_json::from_str(raw).expect("fixture IR should deserialize");
        ir.validate_ir().expect("fixture IR should validate");
        assert_eq!(ir.evidence.len(), 1);
        assert_eq!(ir.evidence[0].trust_domain, TrustDomain::ModelInferred);
        assert_eq!(ir.claims[0].state, ClaimState::Unverified);
        let before = serde_json::to_string(&ir).unwrap();
        let dir = std::env::temp_dir().join(format!("omnire-approval-fixture-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir); fs::create_dir_all(&dir).unwrap();
        record_advisory_approval(&dir, &ir.analysis_id, &ir.evidence[0].id).unwrap();
        // Sign-off is an external audit record: the IR object/JSON stays byte-identical.
        assert_eq!(serde_json::to_string(&ir).unwrap(), before);
        assert_eq!(ir.evidence[0].trust_domain, TrustDomain::ModelInferred);
        assert_ne!(ir.claims[0].state, ClaimState::Confirmed);
        let log = fs::read_to_string(advisory_approval_log_path(&dir)).unwrap();
        assert!(log.contains("\"trustDomain\":\"model_inferred\""));
        assert!(log.contains("\"claimStateMutated\":false"));
        assert!(log.contains("\"verifiedPromoted\":false"));
        fs::remove_dir_all(&dir).ok();
    }
}

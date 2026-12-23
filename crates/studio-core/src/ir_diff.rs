//! Structural Analysis IR diff shared by the standalone `diff-verify` tool pack and the M3
//! Case Run Diff views. This compares semantic record signatures only; it never claims runtime
//! behavioral equivalence.

use crate::ir::AnalysisIR;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Default, Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuralDiff {
    pub claims_added: Vec<String>,
    pub claims_removed: Vec<String>,
    pub entities_added: Vec<String>,
    pub entities_removed: Vec<String>,
    pub evidence_added: Vec<String>,
    pub evidence_removed: Vec<String>,
    pub unknowns_added: Vec<String>,
    pub unknowns_removed: Vec<String>,
    pub relations_added: Vec<String>,
    pub relations_removed: Vec<String>,
    pub claim_set_equal: bool,
    pub entity_set_equal: bool,
    pub evidence_equal: bool,
    pub unknowns_equal: bool,
    pub relations_equal: bool,
    pub overall_structural_equal: bool,
    pub original_validation_errors: Vec<String>,
    pub candidate_validation_errors: Vec<String>,
}

fn set_diff(a: &BTreeSet<String>, b: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    let added = b.difference(a).cloned().collect();
    let removed = a.difference(b).cloned().collect();
    (added, removed)
}

fn signature_set<T, F>(items: &[T], sig: F) -> BTreeSet<String>
where F: FnMut(&T) -> String {
    items.iter().map(sig).collect()
}

pub fn claim_signature(c: &crate::ir::Claim) -> String {
    serde_json::json!({
        "category": c.category, "state": c.state.as_str(), "statement": c.statement,
        "confidence": c.confidence, "evidenceIds": c.evidence_ids, "note": c.note
    }).to_string()
}

pub fn entity_signature(e: &crate::ir::Entity) -> String {
    serde_json::json!({"kind": e.kind, "name": e.name, "address": e.address, "source": e.source, "tags": e.tags}).to_string()
}

pub fn evidence_signature(e: &crate::ir::Evidence) -> String {
    serde_json::json!({
        "id": e.id, "kind": e.kind, "title": e.title, "method": e.method,
        "confidence": e.confidence, "trustDomain": format!("{:?}", e.trust_domain),
        "summary": e.summary, "anchor": e.anchor, "artifactRef": e.artifact_ref, "tags": e.tags
    }).to_string()
}

pub fn unknown_signature(u: &crate::ir::Unknown) -> String {
    serde_json::json!({"question": u.question, "impact": u.impact, "priority": u.priority, "evidenceIds": u.evidence_ids}).to_string()
}

pub fn relation_signature(r: &crate::ir::Relation) -> String {
    serde_json::json!({"from": r.from, "to": r.to, "kind": r.kind, "evidenceIds": r.evidence_ids}).to_string()
}

pub fn compare_ir_structural(a: &AnalysisIR, b: &AnalysisIR) -> StructuralDiff {
    let (claims_added, claims_removed) = set_diff(
        &signature_set(&a.claims, claim_signature),
        &signature_set(&b.claims, claim_signature),
    );
    let (entities_added, entities_removed) = set_diff(
        &signature_set(&a.entities, entity_signature),
        &signature_set(&b.entities, entity_signature),
    );
    let (evidence_added, evidence_removed) = set_diff(
        &signature_set(&a.evidence, evidence_signature),
        &signature_set(&b.evidence, evidence_signature),
    );
    let (unknowns_added, unknowns_removed) = set_diff(
        &signature_set(&a.unknowns, unknown_signature),
        &signature_set(&b.unknowns, unknown_signature),
    );
    let (relations_added, relations_removed) = set_diff(
        &signature_set(&a.relations, relation_signature),
        &signature_set(&b.relations, relation_signature),
    );
    let claim_set_equal = claims_added.is_empty() && claims_removed.is_empty();
    let entity_set_equal = entities_added.is_empty() && entities_removed.is_empty();
    let evidence_equal = evidence_added.is_empty() && evidence_removed.is_empty();
    let unknowns_equal = unknowns_added.is_empty() && unknowns_removed.is_empty();
    let relations_equal = relations_added.is_empty() && relations_removed.is_empty();
    let overall_structural_equal = claim_set_equal && entity_set_equal && evidence_equal && unknowns_equal && relations_equal;
    let original_validation_errors = a.validate_ir().err().unwrap_or_default();
    let candidate_validation_errors = b.validate_ir().err().unwrap_or_default();
    StructuralDiff {
        claims_added, claims_removed, entities_added, entities_removed, evidence_added, evidence_removed,
        unknowns_added, unknowns_removed, relations_added, relations_removed,
        claim_set_equal, entity_set_equal, evidence_equal, unknowns_equal, relations_equal,
        overall_structural_equal, original_validation_errors, candidate_validation_errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ClaimState, EnvironmentFingerprint, SampleInfo, TrustDomain};

    fn build_ir(name: &str, statement: &str, with_relation: bool, with_unknown: bool, extra_evidence: bool) -> AnalysisIR {
        let mut ir = AnalysisIR::new(format!("an_{}", name), "fp".into(), EnvironmentFingerprint::default(), SampleInfo::default());
        let ev = ir.add_evidence("binary-identity", "identity", "test", "derived", TrustDomain::HostObserved, "payload", None, &[]);
        if extra_evidence {
            ir.add_evidence("process-io", "stdout", "test", "observed", TrustDomain::GuestObserved, "extra", None, &[]);
        }
        let e1 = ir.add_entity("module", name, None, None, &[]);
        let e2 = ir.add_entity("section", ".text", None, None, &[]);
        ir.add_claim("static", statement, ClaimState::Detected, "high", &[ev.as_str()], "");
        if with_relation { ir.add_relation(&e1, &e2, "contains-section", &[ev.as_str()]); }
        if with_unknown { ir.add_unknown("what else?", "coverage", "medium", &[ev.as_str()]); }
        ir
    }

    #[test]
    fn structural_comparison_splits_all_dimensions() {
        let a = build_ir("mod", "statement", true, true, false);
        let same = compare_ir_structural(&a, &a);
        assert!(same.overall_structural_equal);
        let mut b = a.clone();
        b.claims[0].statement = "changed".into();
        let d = compare_ir_structural(&a, &b);
        assert!(!d.claim_set_equal && !d.overall_structural_equal);
        let mut b = a.clone();
        b.entities[0].name = "renamed".into();
        assert!(!compare_ir_structural(&a, &b).entity_set_equal);
        let b = build_ir("mod", "statement", true, true, true);
        assert!(!compare_ir_structural(&a, &b).evidence_equal);
    }

    #[test]
    fn structural_comparison_reports_ir_validation_errors() {
        let mut bad = AnalysisIR::new("an_bad".into(), "fp".into(), EnvironmentFingerprint::default(), SampleInfo::default());
        let ev = bad.add_evidence("binary-identity", "identity", "test", "derived", TrustDomain::HostObserved, "payload", None, &[]);
        bad.add_claim("static", "dangling", ClaimState::Detected, "low", &[ev.as_str(), "ev_missing"], "");
        let good = build_ir("good", "ok", false, false, false);
        let d = compare_ir_structural(&bad, &good);
        assert!(d.original_validation_errors.iter().any(|e| e.contains("ev_missing")));
        assert!(d.candidate_validation_errors.is_empty());
    }
}

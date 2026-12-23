use goblin::Object;
use serde_json::json;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::PathBuf;
use studio_core::ir::AnalysisIR;
use studio_core::util::{now_iso, sha256_hex};

const VERSION: &str = "1.0.0";
const TOOL_PACK_ID: &str = "org.omnire.diff-verify";

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter().position(|a| a == key).and_then(|i| args.get(i + 1)).cloned()
}

fn set_diff(a: &BTreeSet<String>, b: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    let added = b.difference(a).cloned().collect();
    let removed = a.difference(b).cloned().collect();
    (added, removed)
}

#[derive(Default)]
struct PeSummary { sections: BTreeSet<String>, libraries: BTreeSet<String>, imports: BTreeSet<String> }

fn pe_summary(bytes: &[u8]) -> Option<PeSummary> {
    match Object::parse(bytes).ok()? {
        Object::PE(pe) => {
            let mut s = PeSummary::default();
            for sec in &pe.sections { s.sections.insert(sec.name().unwrap_or("?").to_string()); }
            for lib in &pe.libraries { s.libraries.insert(lib.to_ascii_lowercase()); }
            for imp in &pe.imports { s.imports.insert(format!("{}!{}", imp.dll.to_ascii_lowercase(), imp.name)); }
            Some(s)
        }
        _ => None,
    }
}

fn detect(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"MZ") { "pe" } else if bytes.starts_with(b"\x7fELF") { "elf" } else if bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce]) || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf]) { "macho" } else { "unknown" }
}

#[derive(Default, Debug)]
struct StructuralDiff {
    claims_added: Vec<String>,
    claims_removed: Vec<String>,
    entities_added: Vec<String>,
    entities_removed: Vec<String>,
    evidence_added: Vec<String>,
    evidence_removed: Vec<String>,
    unknowns_added: Vec<String>,
    unknowns_removed: Vec<String>,
    relations_added: Vec<String>,
    relations_removed: Vec<String>,
    claim_set_equal: bool,
    entity_set_equal: bool,
    evidence_equal: bool,
    unknowns_equal: bool,
    relations_equal: bool,
    overall_structural_equal: bool,
    original_validation_errors: Vec<String>,
    candidate_validation_errors: Vec<String>,
}

fn signature_set<T, F>(items: &[T], sig: F) -> BTreeSet<String>
where F: FnMut(&T) -> String {
    items.iter().map(sig).collect()
}

fn claim_signature(c: &studio_core::ir::Claim) -> String {
    json!({
        "category": c.category, "state": c.state.as_str(), "statement": c.statement,
        "confidence": c.confidence, "evidenceIds": c.evidence_ids, "note": c.note
    }).to_string()
}

fn entity_signature(e: &studio_core::ir::Entity) -> String {
    json!({"kind": e.kind, "name": e.name, "address": e.address, "source": e.source, "tags": e.tags}).to_string()
}

fn evidence_signature(e: &studio_core::ir::Evidence) -> String {
    json!({
        "id": e.id, "kind": e.kind, "title": e.title, "method": e.method,
        "confidence": e.confidence, "trustDomain": format!("{:?}", e.trust_domain),
        "summary": e.summary, "anchor": e.anchor, "artifactRef": e.artifact_ref, "tags": e.tags
    }).to_string()
}

fn unknown_signature(u: &studio_core::ir::Unknown) -> String {
    json!({"question": u.question, "impact": u.impact, "priority": u.priority, "evidenceIds": u.evidence_ids}).to_string()
}

fn relation_signature(r: &studio_core::ir::Relation) -> String {
    json!({"from": r.from, "to": r.to, "kind": r.kind, "evidenceIds": r.evidence_ids}).to_string()
}

fn compare_ir_structural(a: &AnalysisIR, b: &AnalysisIR) -> StructuralDiff {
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

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") { println!("diff-verify {}", VERSION); return; }
    let (Some(orig_arg), Some(cand_arg)) = (arg_value(&args, "--original"), arg_value(&args, "--candidate")) else {
        eprintln!("usage: diff-verify --original <path> --candidate <path> --out <dir>"); std::process::exit(2);
    };
    let out_dir = arg_value(&args, "--out").unwrap_or_else(|| ".".into());
    let orig_path = PathBuf::from(&orig_arg);
    let cand_path = PathBuf::from(&cand_arg);
    let orig = match fs::read(&orig_path) { Ok(b) => b, Err(e) => { eprintln!("read original failed: {}", e); std::process::exit(1); } };
    let cand = match fs::read(&cand_path) { Ok(b) => b, Err(e) => { eprintln!("read candidate failed: {}", e); std::process::exit(1); } };
    let sha_o = sha256_hex(&orig);
    let sha_c = sha256_hex(&cand);
    let mut details = serde_json::Map::new();
    let mut identical = sha_o == sha_c && orig.len() == cand.len();
    let mut mode = "raw-bytes";
    let mut summary = serde_json::Map::new();
    let mut summary_extra: Vec<(&str, serde_json::Value)> = Vec::new();
    let mut print_equal = format!("identical={}", identical);

    // Analysis IR diff (JSON) if both parse as AnalysisIR
    let ir_o = serde_json::from_slice::<AnalysisIR>(&orig).ok();
    let ir_c = serde_json::from_slice::<AnalysisIR>(&cand).ok();
    if let (Some(a), Some(b)) = (ir_o, ir_c) {
        mode = "analysis-ir";
        let d = compare_ir_structural(&a, &b);
        let cap = |v: &Vec<String>| v.iter().take(80).cloned().collect::<Vec<_>>();
        details.insert("ir".into(), json!({
            "originalAnalysisId": a.analysis_id, "candidateAnalysisId": b.analysis_id,
            "claimsAdded": d.claims_added, "claimsRemoved": d.claims_removed,
            "entitiesAdded": d.entities_added, "entitiesRemoved": d.entities_removed,
            "evidenceAdded": cap(&d.evidence_added), "evidenceAddedCount": d.evidence_added.len(),
            "evidenceRemoved": cap(&d.evidence_removed), "evidenceRemovedCount": d.evidence_removed.len(),
            "unknownsAdded": cap(&d.unknowns_added), "unknownsAddedCount": d.unknowns_added.len(),
            "unknownsRemoved": cap(&d.unknowns_removed), "unknownsRemovedCount": d.unknowns_removed.len(),
            "relationsAdded": cap(&d.relations_added), "relationsAddedCount": d.relations_added.len(),
            "relationsRemoved": cap(&d.relations_removed), "relationsRemovedCount": d.relations_removed.len(),
            "unknownsOriginal": a.unknowns.len(), "unknownsCandidate": b.unknowns.len(),
            "evidenceOriginal": a.evidence.len(), "evidenceCandidate": b.evidence.len(),
            "originalValid": d.original_validation_errors.is_empty(),
            "originalValidationErrors": d.original_validation_errors,
            "candidateValid": d.candidate_validation_errors.is_empty(),
            "candidateValidationErrors": d.candidate_validation_errors
        }));
        summary_extra = vec![
            ("claimSetEqual", json!(d.claim_set_equal)),
            ("entitySetEqual", json!(d.entity_set_equal)),
            ("evidenceEqual", json!(d.evidence_equal)),
            ("unknownsEqual", json!(d.unknowns_equal)),
            ("relationsEqual", json!(d.relations_equal)),
            ("overallStructuralEqual", json!(d.overall_structural_equal)),
        ];
        print_equal = format!("overallStructuralEqual={}", d.overall_structural_equal);
    } else if let (Some(a), Some(b)) = (pe_summary(&orig), pe_summary(&cand)) {
        mode = "pe-structure";
        let (sec_a, sec_r) = set_diff(&a.sections, &b.sections);
        let (lib_a, lib_r) = set_diff(&a.libraries, &b.libraries);
        let (imp_a, imp_r) = set_diff(&a.imports, &b.imports);
        identical = sha_o == sha_c && sec_a.is_empty() && sec_r.is_empty() && lib_a.is_empty() && lib_r.is_empty() && imp_a.is_empty() && imp_r.is_empty();
        details.insert("pe".into(), json!({
            "sectionsAdded": sec_a, "sectionsRemoved": sec_r,
            "librariesAdded": lib_a, "librariesRemoved": lib_r,
            "importsAddedCount": imp_a.len(), "importsRemovedCount": imp_r.len(),
            "importsAdded": imp_a.iter().take(80).collect::<Vec<_>>(), "importsRemoved": imp_r.iter().take(80).collect::<Vec<_>>()
        }));
        print_equal = format!("identical={}", identical);
    }
    summary.insert("hashChanged".into(), json!(sha_o != sha_c));
    summary.insert("sizeDeltaBytes".into(), json!(cand.len() as i64 - orig.len() as i64));
    if mode == "analysis-ir" {
        for (k, v) in summary_extra { summary.insert(k.into(), v); }
    } else {
        summary.insert("identical".into(), json!(identical));
    }

    let result = json!({
        "schema": "diff-result/v1",
        "toolPackId": TOOL_PACK_ID,
        "version": VERSION,
        "generatedAt": now_iso(),
        "trustDomain": "tool_derived",
        "mode": mode,
        "original": { "path": orig_path.to_string_lossy(), "bytes": orig.len(), "sha256": sha_o, "format": detect(&orig) },
        "candidate": { "path": cand_path.to_string_lossy(), "bytes": cand.len(), "sha256": sha_c, "format": detect(&cand) },
        "summary": serde_json::Value::Object(summary),
        "details": details,
        "limitations": [
            "This MVP compares file identity and PE/IR structure; it does not prove behavioral equivalence.",
            "Runtime behavior, GUI visuals, and shader output require dynamic capture in an isolated guest."
        ]
    });
    let dir = PathBuf::from(&out_dir);
    if let Err(e) = fs::create_dir_all(&dir) { eprintln!("create out dir failed: {}", e); std::process::exit(1); }
    let out_path = dir.join("diff-result.json");
    if let Err(e) = fs::write(&out_path, serde_json::to_vec_pretty(&result).unwrap_or_default()) { eprintln!("write diff-result failed: {}", e); std::process::exit(1); }
    println!("diff-verify: mode={} {} -> {}", mode, print_equal, out_path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_diff_finds_added_and_removed() {
        let a: BTreeSet<String> = ["a", "b"].iter().map(|s| s.to_string()).collect();
        let b: BTreeSet<String> = ["b", "c"].iter().map(|s| s.to_string()).collect();
        let (added, removed) = set_diff(&a, &b);
        assert_eq!(added, vec!["c".to_string()]);
        assert_eq!(removed, vec!["a".to_string()]);
    }

    fn build_ir(name: &str, statement: &str, with_relation: bool, with_unknown: bool, extra_evidence: bool) -> AnalysisIR {
        use studio_core::ir::{ClaimState, EnvironmentFingerprint, SampleInfo, TrustDomain};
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
        assert!(same.claim_set_equal && same.entity_set_equal && same.evidence_equal && same.unknowns_equal && same.relations_equal && same.overall_structural_equal);

        let mut b = a.clone();
        b.claims[0].statement = "changed statement".into();
        let d = compare_ir_structural(&a, &b);
        assert!(!d.claim_set_equal);
        assert!(d.entity_set_equal && d.evidence_equal && d.unknowns_equal && d.relations_equal);
        assert!(!d.overall_structural_equal);

        let mut b = a.clone();
        b.entities[0].name = "renamed-module".into();
        let d = compare_ir_structural(&a, &b);
        assert!(d.claim_set_equal && !d.entity_set_equal && d.evidence_equal && d.unknowns_equal && d.relations_equal);

        let b = build_ir("mod", "statement", true, true, true);
        let d = compare_ir_structural(&a, &b);
        assert!(!d.evidence_equal && d.claim_set_equal && d.entity_set_equal && d.unknowns_equal && d.relations_equal);

        let b = build_ir("mod", "statement", true, false, false);
        let d = compare_ir_structural(&a, &b);
        assert!(!d.unknowns_equal && d.claim_set_equal && d.entity_set_equal && d.evidence_equal && d.relations_equal);

        let b = build_ir("mod", "statement", false, true, false);
        let d = compare_ir_structural(&a, &b);
        assert!(!d.relations_equal && d.claim_set_equal && d.entity_set_equal && d.evidence_equal && d.unknowns_equal);
    }

    #[test]
    fn structural_comparison_reports_ir_validation_errors() {
        use studio_core::ir::{ClaimState, EnvironmentFingerprint, SampleInfo, TrustDomain};
        let mut bad = AnalysisIR::new("an_bad".into(), "fp".into(), EnvironmentFingerprint::default(), SampleInfo::default());
        let ev = bad.add_evidence("binary-identity", "identity", "test", "derived", TrustDomain::HostObserved, "payload", None, &[]);
        bad.add_claim("static", "dangling", ClaimState::Detected, "low", &[ev.as_str(), "ev_missing"], "");
        let good = build_ir("good", "ok", false, false, false);
        let d = compare_ir_structural(&bad, &good);
        assert!(!d.original_validation_errors.is_empty());
        assert!(d.original_validation_errors.iter().any(|e| e.contains("ev_missing")));
        assert!(d.candidate_validation_errors.is_empty());
    }
}

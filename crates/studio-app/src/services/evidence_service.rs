//! Evidence / Claim / Unknown lookup and cross-object search over AnalysisIR.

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

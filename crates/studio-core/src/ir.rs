use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use crate::util::{make_id, now_iso, sha256_hex};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub enum ClaimState { Detected, Observed, Confirmed, Contradicted, Unverified, NotObserved }

impl ClaimState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ClaimState::Detected => "Detected",
            ClaimState::Observed => "Observed",
            ClaimState::Confirmed => "Confirmed",
            ClaimState::Contradicted => "Contradicted",
            ClaimState::Unverified => "Unverified",
            ClaimState::NotObserved => "NotObserved",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustDomain { HostObserved, GuestObserved, ModelInferred, ToolDerived }

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentFingerprint {
    pub schema_version: u32,
    pub product: String,
    pub omni_version: String,
    pub rules_version: String,
    pub platform: String,
    pub arch: String,
    pub execution_level: String,
    pub network_policy: String,
    pub dynamic_enabled: bool,
    pub vm_backend: Option<String>,
    pub model_mode: String,
    pub tool_packs: Vec<String>,
    pub sample_fingerprint: Option<String>,
    pub analysis_profile_hash: String,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct SampleInfo {
    pub target: String,
    pub kind: String,
    pub format: String,
    pub sha256: Option<String>,
    pub size: u64,
    pub files: usize,
    pub entropy: Option<f64>,
    pub primary_candidate: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub method: String,
    pub confidence: String,
    pub trust_domain: TrustDomain,
    pub summary: String,
    pub anchor: Option<String>,
    pub artifact_ref: Option<String>,
    pub tags: Vec<String>,
    pub created_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Claim {
    pub id: String,
    pub statement: String,
    pub category: String,
    pub state: ClaimState,
    pub confidence: String,
    pub evidence_ids: Vec<String>,
    pub dynamic_observation: String,
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Unknown {
    pub id: String,
    pub question: String,
    pub impact: String,
    pub priority: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Entity {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub address: Option<String>,
    pub source: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Relation {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityStateItem {
    pub category: String,
    pub state: ClaimState,
    pub dynamic_observation: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct CapabilityStates {
    pub items: Vec<CapabilityStateItem>,
    pub counts: BTreeMap<String, usize>,
    pub dynamic_executed: bool,
    pub note: String,
}

impl CapabilityStates {
    pub fn from_claims(claims: &[Claim], dynamic_executed: bool) -> Self {
        let mut map: BTreeMap<String, CapabilityStateItem> = BTreeMap::new();
        for c in claims {
            let e = map.entry(c.category.clone()).or_insert_with(|| CapabilityStateItem {
                category: c.category.clone(),
                state: c.state.clone(),
                dynamic_observation: if dynamic_executed { "NotObserved".into() } else { "Unverified".into() },
                evidence_ids: Vec::new(),
            });
            // A dynamically confirmed claim upgrades the category; Contradicted wins otherwise.
            if c.state == ClaimState::Confirmed || c.state == ClaimState::Contradicted {
                e.state = c.state.clone();
            }
            for ev in &c.evidence_ids {
                if !e.evidence_ids.contains(ev) { e.evidence_ids.push(ev.clone()); }
            }
        }
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        for s in ["Detected", "Observed", "Confirmed", "Contradicted", "Unverified", "NotObserved"] {
            counts.insert(s.to_string(), 0);
        }
        for item in map.values_mut() {
            if item.state == ClaimState::Confirmed {
                item.dynamic_observation = "Confirmed".into();
            } else if item.state == ClaimState::Contradicted {
                item.dynamic_observation = "Contradicted".into();
            } else if dynamic_executed {
                item.dynamic_observation = "NotObserved".into();
            } else {
                item.dynamic_observation = "Unverified".into();
            }
            *counts.entry(item.state.as_str().to_string()).or_insert(0) += 1;
            if item.dynamic_observation == "NotObserved" {
                *counts.entry("NotObserved".to_string()).or_insert(0) += 1;
            }
        }
        Self {
            items: map.into_values().collect(),
            counts,
            dynamic_executed,
            note: "NotObserved only means the behavior was not seen in this dynamic window; it does NOT mean unimplemented.".into(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RouteAttempt {
    pub candidate: String,
    pub available: bool,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ToolRouteRecord {
    pub capability: String,
    pub selected: Option<String>,
    pub explicit: bool,
    pub attempts: Vec<RouteAttempt>,
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisIR {
    pub schema_version: u32,
    pub analysis_id: String,
    pub environment_fingerprint: String,
    pub environment: EnvironmentFingerprint,
    pub sample: SampleInfo,
    pub entities: Vec<Entity>,
    pub relations: Vec<Relation>,
    pub evidence: Vec<Evidence>,
    pub claims: Vec<Claim>,
    pub unknowns: Vec<Unknown>,
    pub capability_states: CapabilityStates,
    pub tool_routing: Vec<ToolRouteRecord>,
}

impl AnalysisIR {
    pub fn new(analysis_id: String, environment_fingerprint: String, environment: EnvironmentFingerprint, sample: SampleInfo) -> Self {
        Self {
            schema_version: 1,
            analysis_id,
            environment_fingerprint,
            environment,
            sample,
            entities: Vec::new(),
            relations: Vec::new(),
            evidence: Vec::new(),
            claims: Vec::new(),
            unknowns: Vec::new(),
            capability_states: CapabilityStates::default(),
            tool_routing: Vec::new(),
        }
    }
    #[allow(clippy::too_many_arguments)]
    pub fn add_evidence(&mut self, kind: &str, title: &str, method: &str, confidence: &str, trust: TrustDomain, summary: &str, anchor: Option<&str>, tags: &[&str]) -> String {
        let seq = self.evidence.len();
        let id = make_id("ev", &format!("{}|{}|{}|{}", self.analysis_id, kind, title, seq));
        self.evidence.push(Evidence {
            id: id.clone(), kind: kind.into(), title: title.into(), method: method.into(),
            confidence: confidence.into(), trust_domain: trust, summary: summary.into(),
            anchor: anchor.map(|s| s.to_string()), artifact_ref: None,
            tags: tags.iter().map(|s| s.to_string()).collect(), created_at: now_iso(),
        });
        id
    }
    pub fn add_claim(&mut self, category: &str, statement: &str, state: ClaimState, confidence: &str, evidence_ids: &[&str], note: &str) -> String {
        let seq = self.claims.len();
        let id = make_id("cl", &format!("{}|{}|{}|{}", self.analysis_id, category, statement, seq));
        self.claims.push(Claim {
            id: id.clone(), statement: statement.into(), category: category.into(), state,
            confidence: confidence.into(), evidence_ids: evidence_ids.iter().map(|s| s.to_string()).collect(),
            dynamic_observation: "Unverified".into(), note: if note.is_empty() { None } else { Some(note.into()) },
        });
        id
    }
    pub fn add_entity(&mut self, kind: &str, name: &str, address: Option<&str>, source: Option<&str>, tags: &[&str]) -> String {
        let id = make_id("en", &format!("{}|{}|{}|{}", self.analysis_id, kind, name, self.entities.len()));
        self.entities.push(Entity {
            id: id.clone(), kind: kind.into(), name: name.into(),
            address: address.map(|s| s.to_string()), source: source.map(|s| s.to_string()),
            tags: tags.iter().map(|s| s.to_string()).collect(),
        });
        id
    }
    pub fn add_relation(&mut self, from: &str, to: &str, kind: &str, evidence_ids: &[&str]) {
        let id = make_id("rel", &format!("{}|{}|{}|{}|{}", self.analysis_id, from, to, kind, self.relations.len()));
        self.relations.push(Relation {
            id, from: from.into(), to: to.into(), kind: kind.into(),
            evidence_ids: evidence_ids.iter().map(|s| s.to_string()).collect(),
        });
    }
    pub fn add_unknown(&mut self, question: &str, impact: &str, priority: &str, evidence_ids: &[&str]) {
        let id = make_id("unk", &format!("{}|{}|{}", self.analysis_id, question, self.unknowns.len()));
        self.unknowns.push(Unknown {
            id, question: question.into(), impact: impact.into(), priority: priority.into(),
            evidence_ids: evidence_ids.iter().map(|s| s.to_string()).collect(),
        });
    }
    pub fn finalize_capability_states(&mut self, dynamic_executed: bool) {
        self.capability_states = CapabilityStates::from_claims(&self.claims, dynamic_executed);
    }
    pub fn profile_hash(profile_json: &str) -> String { sha256_hex(profile_json.as_bytes()) }

    /// Structural integrity validation for Analysis IR:
    /// - every Evidence ID must be non-empty and unique;
    /// - every Claim evidence reference must resolve to an existing Evidence record;
    /// - every Relation must reference existing Entities and existing Evidence records.
    ///
    /// Returns all violations together so callers can report them without failing on the first one.
    pub fn validate_ir(&self) -> Result<(), Vec<String>> {
        let mut errors: Vec<String> = Vec::new();
        let mut evidence_counts: BTreeMap<&str, usize> = BTreeMap::new();
        for ev in &self.evidence {
            if ev.id.trim().is_empty() {
                errors.push("evidence record has an empty id".to_string());
            }
            *evidence_counts.entry(ev.id.as_str()).or_insert(0) += 1;
        }
        for (id, count) in &evidence_counts {
            if *count > 1 {
                errors.push(format!("duplicate evidence id '{}' ({} occurrences)", id, count));
            }
        }
        let evidence_ids: BTreeSet<&str> = evidence_counts.keys().copied().filter(|id| !id.is_empty()).collect();
        let entity_ids: BTreeSet<&str> = self.entities.iter().map(|e| e.id.as_str()).filter(|id| !id.is_empty()).collect();
        for claim in &self.claims {
            for ev_id in &claim.evidence_ids {
                if !evidence_ids.contains(ev_id.as_str()) {
                    errors.push(format!("claim '{}' references missing evidence '{}'", claim.id, ev_id));
                }
            }
        }
        for rel in &self.relations {
            if !entity_ids.contains(rel.from.as_str()) {
                errors.push(format!("relation '{}' references missing source entity '{}'", rel.id, rel.from));
            }
            if !entity_ids.contains(rel.to.as_str()) {
                errors.push(format!("relation '{}' references missing target entity '{}'", rel.id, rel.to));
            }
            for ev_id in &rel.evidence_ids {
                if !evidence_ids.contains(ev_id.as_str()) {
                    errors.push(format!("relation '{}' references missing evidence '{}'", rel.id, ev_id));
                }
            }
        }
        if errors.is_empty() { Ok(()) } else { Err(errors) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_ir() -> (AnalysisIR, String, String, String) {
        let mut ir = AnalysisIR::new("an_validate_test".into(), "fp_test".into(), EnvironmentFingerprint::default(), SampleInfo::default());
        let ev = ir.add_evidence("binary-identity", "sample identity", "test", "derived", TrustDomain::HostObserved, "payload", None, &["test"]);
        let e1 = ir.add_entity("module", "sample.exe", None, None, &[]);
        let e2 = ir.add_entity("section", ".text", None, None, &[]);
        ir.add_claim("static", "contains .text section", ClaimState::Detected, "high", &[ev.as_str()], "");
        ir.add_relation(&e1, &e2, "contains-section", &[ev.as_str()]);
        (ir, ev, e1, e2)
    }

    #[test]
    fn validate_ir_accepts_consistent_ir() {
        let (ir, _, _, _) = base_ir();
        assert!(ir.validate_ir().is_ok(), "{:?}", ir.validate_ir().err());
    }

    #[test]
    fn validate_ir_reports_duplicate_evidence_ids() {
        let (mut ir, _, _, _) = base_ir();
        let mut dup = ir.evidence[0].clone();
        dup.kind = "duplicate-record".into();
        ir.evidence.push(dup);
        let errs = ir.validate_ir().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("duplicate evidence id")), "{:?}", errs);
    }

    #[test]
    fn validate_ir_reports_dangling_claim_and_relation_refs() {
        let (mut ir, _, _, _) = base_ir();
        ir.claims[0].evidence_ids.push("ev_missing_claim".into());
        ir.relations[0].evidence_ids.push("ev_missing_rel".into());
        ir.relations[0].from = "en_missing_from".into();
        ir.relations[0].to = "en_missing_to".into();
        let errs = ir.validate_ir().unwrap_err();
        let joined = errs.join("\n");
        assert!(joined.contains("claim") && joined.contains("ev_missing_claim"), "{}", joined);
        assert!(joined.contains("ev_missing_rel"), "{}", joined);
        assert!(joined.contains("en_missing_from") && joined.contains("en_missing_to"), "{}", joined);
    }
}

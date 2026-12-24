//! WS9 API sequence evidence v3: turns captured Frida Interceptor API calls into a
//! formal v3 evidence artifact and links it to static AnalysisIR claims.
//!
//! The evidence is a bounded observation window over a fixed allowlisted set of Win32
//! APIs. It links each observed API category back to static claims (upgrading matching
//! claims from Detected/Observed to Confirmed and marking unobserved claims NotObserved),
//! or creates a dynamic-only claim when no static claim existed for that category.

use crate::frida_bridge::FridaHookReport;
use crate::ir::{AnalysisIR, ClaimState, TrustDomain};
use crate::util::{now_iso, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const API_SEQUENCE_EVIDENCE_SCHEMA_VERSION: u32 = 3;
pub const API_SEQUENCE_EVIDENCE_KIND: &str = "api-sequence-evidence";
/// Number of hook specs in the bundled Frida probe shipped in runtime/frida/frida_probe.py
/// (used only as a documented fallback when a source report does not carry allowlistSize).
pub const FRIDA_BUNDLED_HOOK_ALLOWLIST_SIZE: usize = 15;
pub const API_SEQUENCE_COVERAGE_WINDOW: &str = "api-sequence-window";
pub const API_SEQUENCE_COVERAGE_UNAVAILABLE: &str = "api-sequence-unavailable";
pub const API_SEQUENCE_ORDERING: &str = "onLeave-completion-order";

type ClaimSnapshot = (String, String, String, ClaimState, Vec<String>, Option<String>);

pub const API_CATEGORIES: [&str; 6] = [
    "file-system", "dynamic-load", "registry", "process-control", "gui", "steam-runtime",
];

/// Map a hooked Win32 API name to the same claim category taxonomy used by static analysis.
pub fn api_category(api: &str) -> Option<&'static str> {
    match api {
        "CreateFileW" | "CreateFileA" | "CreateFile2" | "FindFirstFileW" => Some("file-system"),
        "LoadLibraryW" | "LoadLibraryExW" | "GetProcAddress" => Some("dynamic-load"),
        "RegOpenKeyExW" | "RegQueryValueExW" | "RegCreateKeyExW" | "RegSetValueExW" => Some("registry"),
        "CreateProcessW" | "ShellExecuteExW" | "ShellExecuteW" => Some("process-control"),
        "MessageBoxW" | "CreateWindowExW" => Some("gui"),
        "SteamAPI_Init" | "SteamAPI_RestartAppIfNecessary" | "SteamAPI_Shutdown" => Some("steam-runtime"),
        _ => None,
    }
}

pub fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiSequenceTargetV3 {
    pub file_name: String,
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiCaptureProvenanceV3 {
    pub capture_source: String,
    pub transport: String,
    pub token_protected: bool,
    pub fresh_snapshot: bool,
    pub frida_client_version: String,
    pub frida_server: String,
    pub guest_os: String,
    pub guest_arch: String,
    pub accelerator: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launched_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_window_seconds: Option<u64>,
    pub captured_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiCaptureCompletenessV3 {
    pub allowlist_size: usize,
    pub allowlist_size_basis: String,
    pub hooked_count: usize,
    #[serde(default)]
    pub hooked_apis: Vec<String>,
    pub observed_distinct_apis: usize,
    pub total_calls_observed: usize,
    pub calls_included_in_sequence: usize,
    pub dropped_calls: usize,
    pub unreadable_args: usize,
    pub sequence_truncated: bool,
    pub sequence_ordering: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ApiCallV3 {
    pub seq: usize,
    pub api: String,
    pub module: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub args: Value,
    #[serde(default)]
    pub ret: Value,
    #[serde(default)]
    pub thread_id: Option<u64>,
    #[serde(default)]
    pub guest_wall_clock_ms: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiCategorySummaryV3 {
    pub category: String,
    pub call_count: usize,
    pub apis: Vec<String>,
    pub call_seqs: Vec<usize>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiSequenceSummaryV3 {
    pub distinct_apis: Vec<String>,
    pub distinct_api_count: usize,
    pub total_calls: usize,
    pub categories: Vec<ApiCategorySummaryV3>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StaticIrLinkV3 {
    pub analysis_id: String,
    pub ir_canonical_sha256: String,
    pub target_sha256: String,
    pub target_sha256_matches: bool,
    pub claims_evaluated: usize,
    pub claims_upgraded: usize,
    pub claims_created: usize,
    pub claims_not_observed: usize,
    pub linked_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ClaimLinkV3 {
    pub claim_id: String,
    pub category: String,
    pub claim_statement: String,
    pub link_kind: String,
    pub from_state: String,
    pub to_state: String,
    pub dynamic_observation: String,
    pub prior_evidence_ids: Vec<String>,
    pub observed_apis: Vec<String>,
    pub call_seqs: Vec<usize>,
    pub call_count: usize,
    pub ir_evidence_id: String,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ApiSequenceEvidenceV3 {
    pub schema_version: u32,
    pub kind: String,
    pub status: String,
    pub coverage: String,
    pub target: ApiSequenceTargetV3,
    pub provenance: ApiCaptureProvenanceV3,
    pub completeness: ApiCaptureCompletenessV3,
    pub sequence: Vec<ApiCallV3>,
    pub summary: ApiSequenceSummaryV3,
    #[serde(default)]
    pub static_ir: Option<StaticIrLinkV3>,
    #[serde(default)]
    pub claim_links: Vec<ClaimLinkV3>,
    #[serde(default)]
    pub unobserved_static_claim_ids: Vec<String>,
    #[serde(default)]
    pub dynamic_only_categories: Vec<String>,
    #[serde(default)]
    pub ir_evidence_id: Option<String>,
    pub limitations: Vec<String>,
    pub generated_at: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ApiSequenceLinkSummary {
    pub analysis_id: String,
    pub ir_evidence_id: String,
    pub observed_categories: Vec<String>,
    pub confirmed_claim_ids: Vec<String>,
    pub unobserved_claim_ids: Vec<String>,
    pub dynamic_only_categories: Vec<String>,
    pub claims_evaluated: usize,
    pub claims_upgraded: usize,
    pub claims_created: usize,
    pub claims_not_observed: usize,
    pub ir_canonical_sha256: String,
}

/// SHA-256 of the compact serde_json serialization of an AnalysisIR (pre-link identity).
pub fn canonical_ir_sha256(ir: &AnalysisIR) -> String {
    match serde_json::to_vec(ir) {
        Ok(bytes) => sha256_hex(&bytes),
        Err(_) => String::new(),
    }
}

fn arg_value_unreadable(v: &Value) -> bool {
    match v {
        Value::String(s) => s.contains("<unreadable") || s.contains("<argerr:") || s == "<reterr>",
        Value::Array(a) => a.iter().any(arg_value_unreadable),
        Value::Object(o) => o.values().any(arg_value_unreadable),
        _ => false,
    }
}

fn call_unreadable_arg(call: &ApiCallV3) -> bool {
    arg_value_unreadable(&call.args)
}

pub fn build_api_sequence_summary(sequence: &[ApiCallV3]) -> ApiSequenceSummaryV3 {
    let mut distinct: BTreeSet<String> = BTreeSet::new();
    let mut by_cat: BTreeMap<String, (usize, BTreeSet<String>, Vec<usize>)> = BTreeMap::new();
    for call in sequence {
        distinct.insert(call.api.clone());
        if let Some(cat) = &call.category {
            let e = by_cat.entry(cat.clone()).or_insert_with(|| (0, BTreeSet::new(), Vec::new()));
            e.0 += 1;
            e.1.insert(call.api.clone());
            e.2.push(call.seq);
        }
    }
    let categories = by_cat.into_iter().map(|(category, (call_count, apis, call_seqs))| ApiCategorySummaryV3 {
        category, call_count, apis: apis.into_iter().collect(), call_seqs,
    }).collect();
    let distinct_apis: Vec<String> = distinct.into_iter().collect();
    ApiSequenceSummaryV3 { distinct_api_count: distinct_apis.len(), distinct_apis, total_calls: sequence.len(), categories }
}

fn dedup_push(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) { v.push(s.to_string()); }
}

impl ApiSequenceEvidenceV3 {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != API_SEQUENCE_EVIDENCE_SCHEMA_VERSION {
            return Err(format!("api-sequence evidence v3 schemaVersion must be 3 (got {})", self.schema_version));
        }
        if self.kind != API_SEQUENCE_EVIDENCE_KIND {
            return Err(format!("api-sequence evidence v3 kind must be '{}' (got '{}')", API_SEQUENCE_EVIDENCE_KIND, self.kind));
        }
        if !matches!(self.status.as_str(), "confirmed" | "no_hooks" | "error") {
            return Err(format!("api-sequence evidence v3 unsupported status '{}'", self.status));
        }
        if !matches!(self.coverage.as_str(), API_SEQUENCE_COVERAGE_WINDOW | API_SEQUENCE_COVERAGE_UNAVAILABLE) {
            return Err(format!("api-sequence evidence v3 unsupported coverage '{}'", self.coverage));
        }
        if self.target.file_name.trim().is_empty() { return Err("api-sequence v3 target.fileName must not be empty".into()); }
        if !is_lower_sha256_hex(&self.target.sha256) { return Err("api-sequence v3 target.sha256 must be lowercase sha256 hex".into()); }
        let p = &self.provenance;
        if !matches!(p.capture_source.as_str(), "guest-frida" | "unavailable") {
            return Err(format!("api-sequence v3 unsupported captureSource '{}'", p.capture_source));
        }
        if !matches!(p.transport.as_str(), "hostfwd" | "virtio-serial" | "com-bridge") {
            return Err(format!("api-sequence v3 unsupported transport '{}'", p.transport));
        }
        for (name, val) in [
            ("fridaClientVersion", &p.frida_client_version), ("fridaServer", &p.frida_server),
            ("guestOs", &p.guest_os), ("guestArch", &p.guest_arch), ("accelerator", &p.accelerator),
            ("capturedAt", &p.captured_at),
        ] {
            if val.trim().is_empty() { return Err(format!("api-sequence v3 provenance.{} must not be empty", name)); }
        }
        if self.limitations.is_empty() { return Err("api-sequence evidence v3 requires at least one honest limitation".into()); }
        if self.generated_at.trim().is_empty() { return Err("api-sequence evidence v3 generatedAt must not be empty".into()); }

        let c = &self.completeness;
        if c.hooked_count != c.hooked_apis.len() { return Err(format!("v3 completeness.hookedCount {} != hookedApis length {}", c.hooked_count, c.hooked_apis.len())); }
        if c.allowlist_size < c.hooked_count { return Err(format!("v3 completeness.allowlistSize {} < hookedCount {}", c.allowlist_size, c.hooked_count)); }
        if !matches!(c.allowlist_size_basis.as_str(), "probe-reported" | "bundled-probe-allowlist-v1" | "hooked-count-lower-bound") {
            return Err(format!("v3 completeness.allowlistSizeBasis unsupported '{}'", c.allowlist_size_basis));
        }
        if c.sequence_ordering != API_SEQUENCE_ORDERING {
            return Err(format!("v3 completeness.sequenceOrdering must be '{}'", API_SEQUENCE_ORDERING));
        }
        if c.calls_included_in_sequence != self.sequence.len() {
            return Err(format!("v3 completeness.callsIncludedInSequence {} != sequence length {}", c.calls_included_in_sequence, self.sequence.len()));
        }
        if c.total_calls_observed < c.calls_included_in_sequence {
            return Err(format!("v3 completeness.totalCallsObserved {} < callsIncludedInSequence {}", c.total_calls_observed, c.calls_included_in_sequence));
        }
        if c.dropped_calls != c.total_calls_observed - c.calls_included_in_sequence {
            return Err(format!("v3 completeness.droppedCalls {} != totalCallsObserved-callsIncludedInSequence", c.dropped_calls));
        }
        if c.sequence_truncated != (c.dropped_calls > 0) {
            return Err("v3 completeness.sequenceTruncated must equal (droppedCalls > 0)".into());
        }
        if self.status == "confirmed" {
            if self.sequence.is_empty() { return Err("v3 status=confirmed requires at least one API call".into()); }
            if self.coverage != API_SEQUENCE_COVERAGE_WINDOW { return Err("v3 status=confirmed requires coverage=api-sequence-window".into()); }
        } else {
            if !self.sequence.is_empty() { return Err(format!("v3 status={} must not contain API calls", self.status)); }
            if self.coverage != API_SEQUENCE_COVERAGE_UNAVAILABLE { return Err(format!("v3 status={} requires coverage=api-sequence-unavailable", self.status)); }
        }
        let total_unreadable = self.sequence.iter().filter(|call| call_unreadable_arg(call)).count();
        if c.unreadable_args != total_unreadable {
            return Err(format!("v3 completeness.unreadableArgs {} != computed {}", c.unreadable_args, total_unreadable));
        }
        let mut seen_apis: BTreeSet<&str> = BTreeSet::new();
        for (idx, call) in self.sequence.iter().enumerate() {
            if call.seq != idx { return Err(format!("v3 sequence[{}]: seq {} must equal index {}", idx, call.seq, idx)); }
            if call.api.trim().is_empty() { return Err(format!("v3 sequence[{}]: api must not be empty", idx)); }
            if call.module.trim().is_empty() { return Err(format!("v3 sequence[{}]: module must not be empty", idx)); }
            let expected_cat = api_category(&call.api).map(|s| s.to_string());
            if call.category != expected_cat {
                return Err(format!("v3 sequence[{}]: category {:?} != expected {:?} for API '{}'", idx, call.category, expected_cat, call.api));
            }
            if let Some(cat) = &call.category {
                if !API_CATEGORIES.contains(&cat.as_str()) { return Err(format!("v3 sequence[{}]: unsupported category '{}'", idx, cat)); }
            }
            if !call.args.is_array() { return Err(format!("v3 sequence[{}]: args must be a JSON array", idx)); }
            if !(call.ret.is_null() || call.ret.is_string()) { return Err(format!("v3 sequence[{}]: ret must be string or null", idx)); }
            seen_apis.insert(call.api.as_str());
        }
        if c.observed_distinct_apis != seen_apis.len() {
            return Err(format!("v3 completeness.observedDistinctApis {} != computed {}", c.observed_distinct_apis, seen_apis.len()));
        }
        let expected_summary = build_api_sequence_summary(&self.sequence);
        if self.summary != expected_summary {
            return Err("v3 summary does not match computed summary from sequence".into());
        }
        let linked_ids: BTreeSet<&str> = self.claim_links.iter().map(|l| l.claim_id.as_str()).collect();
        if linked_ids.len() != self.claim_links.len() { return Err("v3 claimLinks contains duplicate claimId".into()); }
        let mut seen_unobserved: BTreeSet<&str> = BTreeSet::new();
        for id in &self.unobserved_static_claim_ids {
            if id.trim().is_empty() { return Err("v3 unobservedStaticClaimIds contains empty id".into()); }
            if !seen_unobserved.insert(id.as_str()) { return Err(format!("v3 unobservedStaticClaimIds duplicate '{}'", id)); }
            if linked_ids.contains(id.as_str()) { return Err(format!("v3 claim '{}' both linked and unobserved", id)); }
        }
        let mut dyn_cats: BTreeSet<&str> = BTreeSet::new();
        for cat in &self.dynamic_only_categories {
            if !API_CATEGORIES.contains(&cat.as_str()) { return Err(format!("v3 dynamicOnlyCategories unsupported '{}'", cat)); }
            if !dyn_cats.insert(cat.as_str()) { return Err(format!("v3 dynamicOnlyCategories duplicate '{}'", cat)); }
        }
        if let Some(sir) = &self.static_ir {
            let ir_ev_id = self.ir_evidence_id.as_deref().unwrap_or("");
            if ir_ev_id.trim().is_empty() { return Err("v3 linked evidence requires irEvidenceId".into()); }
            if sir.analysis_id.trim().is_empty() { return Err("v3 staticIr.analysisId must not be empty".into()); }
            if !is_lower_sha256_hex(&sir.ir_canonical_sha256) { return Err("v3 staticIr.irCanonicalSha256 must be lowercase sha256 hex".into()); }
            if sir.target_sha256 != self.target.sha256 { return Err("v3 staticIr.targetSha256 must equal target.sha256".into()); }
            if !sir.target_sha256_matches { return Err("v3 staticIr.targetSha256Matches must be true for linked evidence".into()); }
            if sir.linked_at.trim().is_empty() { return Err("v3 staticIr.linkedAt must not be empty".into()); }
            let upgraded_count = self.claim_links.iter().filter(|l| l.link_kind == "static-claim-upgraded").count();
            let created_count = self.claim_links.iter().filter(|l| l.link_kind == "dynamic-claim-created").count();
            if sir.claims_upgraded != upgraded_count { return Err(format!("v3 staticIr.claimsUpgraded {} != {}", sir.claims_upgraded, upgraded_count)); }
            if sir.claims_created != created_count { return Err(format!("v3 staticIr.claimsCreated {} != {}", sir.claims_created, created_count)); }
            if sir.claims_not_observed != self.unobserved_static_claim_ids.len() { return Err("v3 staticIr.claimsNotObserved must match unobservedStaticClaimIds length".into()); }
            if sir.claims_upgraded + sir.claims_not_observed > sir.claims_evaluated { return Err("v3 staticIr claim counts exceed claimsEvaluated".into()); }
            let mut created_cats: BTreeSet<&str> = BTreeSet::new();
            for (idx, link) in self.claim_links.iter().enumerate() {
                let ctx = format!("v3 claimLinks[{}]", idx);
                if link.claim_id.trim().is_empty() { return Err(format!("{}: claimId must not be empty", ctx)); }
                if !API_CATEGORIES.contains(&link.category.as_str()) { return Err(format!("{}: unsupported category '{}'", ctx, link.category)); }
                if link.claim_statement.trim().is_empty() { return Err(format!("{}: claimStatement must not be empty", ctx)); }
                if link.reason.trim().is_empty() { return Err(format!("{}: reason must not be empty", ctx)); }
                if link.to_state != "Confirmed" || link.dynamic_observation != "Confirmed" { return Err(format!("{}: toState/dynamicObservation must be Confirmed", ctx)); }
                match link.link_kind.as_str() {
                    "static-claim-upgraded" => {
                        if !matches!(link.from_state.as_str(), "Detected" | "Observed" | "Unverified" | "NotObserved") { return Err(format!("{}: static-claim-upgraded invalid fromState '{}'", ctx, link.from_state)); }
                    }
                    "static-claim-already-confirmed" => {
                        if link.from_state != "Confirmed" { return Err(format!("{}: static-claim-already-confirmed requires fromState=Confirmed", ctx)); }
                    }
                    "dynamic-claim-created" => {
                        if link.from_state != "None" { return Err(format!("{}: dynamic-claim-created requires fromState=None", ctx)); }
                        if !link.prior_evidence_ids.is_empty() { return Err(format!("{}: dynamic-claim-created must have empty priorEvidenceIds", ctx)); }
                        created_cats.insert(link.category.as_str());
                    }
                    other => return Err(format!("{}: unsupported linkKind '{}'", ctx, other)),
                }
                if link.ir_evidence_id != ir_ev_id { return Err(format!("{}: irEvidenceId must equal root irEvidenceId", ctx)); }
                if link.call_seqs.is_empty() { return Err(format!("{}: callSeqs must not be empty", ctx)); }
                if link.call_count != link.call_seqs.len() { return Err(format!("{}: callCount {} != callSeqs length", ctx, link.call_count)); }
                if !link.call_seqs.windows(2).all(|w| w[0] < w[1]) { return Err(format!("{}: callSeqs must be strictly increasing", ctx)); }
                let mut expected_apis: BTreeSet<String> = BTreeSet::new();
                for seq in &link.call_seqs {
                    let call = self.sequence.get(*seq).ok_or_else(|| format!("{}: callSeq {} out of range", ctx, seq))?;
                    if call.category.as_deref() != Some(link.category.as_str()) { return Err(format!("{}: callSeq {} category {:?} != link category '{}'", ctx, seq, call.category, link.category)); }
                    expected_apis.insert(call.api.clone());
                }
                let expected_apis: Vec<String> = expected_apis.into_iter().collect();
                if link.observed_apis != expected_apis { return Err(format!("{}: observedApis must equal sorted unique APIs at callSeqs", ctx)); }
            }
            if created_cats != dyn_cats { return Err("v3 dynamicOnlyCategories must equal categories of dynamic-claim-created links".into()); }
        } else {
            if !self.claim_links.is_empty() { return Err("v3 unlinked evidence must not contain claimLinks".into()); }
            if self.ir_evidence_id.is_some() { return Err("v3 unlinked evidence must not contain irEvidenceId".into()); }
            if !self.unobserved_static_claim_ids.is_empty() || !self.dynamic_only_categories.is_empty() { return Err("v3 unlinked evidence must not contain static IR claim links".into()); }
        }
        Ok(())
    }
}

pub fn validate_api_sequence_evidence_value(value: &Value) -> Result<ApiSequenceEvidenceV3, String> {
    let ev: ApiSequenceEvidenceV3 = serde_json::from_value(value.clone()).map_err(|e| format!("api-sequence-evidence v3 JSON decode failed: {}", e))?;
    ev.validate()?;
    Ok(ev)
}
fn normalize_ret(v: &Value) -> Value {
    if v.is_null() || v.is_string() { v.clone() }
    else if v.is_number() || v.is_boolean() { Value::String(v.to_string()) }
    else { Value::String("<unserializable>".into()) }
}

/// Convert a captured FridaHookReport into formal API sequence evidence v3 (not yet linked to a static IR).
pub fn api_sequence_evidence_from_frida_report(report: &FridaHookReport) -> Result<ApiSequenceEvidenceV3, String> {
    let target_sha = report.sample_sha256.trim().to_ascii_lowercase();
    if !is_lower_sha256_hex(&target_sha) { return Err(format!("frida report sampleSha256 is not lowercase sha256 hex: '{}'", report.sample_sha256)); }
    if report.sample_file.trim().is_empty() { return Err("frida report sampleFile must not be empty".into()); }
    let hooked_apis = report.hooked_apis.clone();
    let hooked_count = hooked_apis.len();
    let (allowlist_size, basis) = match report.hook_allowlist_size {
        Some(n) => (n.max(hooked_count), "probe-reported"),
        None if hooked_count > FRIDA_BUNDLED_HOOK_ALLOWLIST_SIZE => (hooked_count, "hooked-count-lower-bound"),
        None => (FRIDA_BUNDLED_HOOK_ALLOWLIST_SIZE, "bundled-probe-allowlist-v1"),
    };
    let mut sequence: Vec<ApiCallV3> = Vec::new();
    for (idx, raw) in report.hook_calls.iter().enumerate() {
        let api = raw.get("api").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if api.is_empty() { return Err(format!("frida hookCalls[{}] missing api", idx)); }
        let module = raw.get("module").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()).unwrap_or("unknown").to_string();
        let args = match raw.get("args") { Some(v) if v.is_array() => v.clone(), _ => Value::Array(Vec::new()) };
        let ret = normalize_ret(raw.get("ret").unwrap_or(&Value::Null));
        let thread_id = raw.get("threadId").and_then(|v| v.as_u64());
        let guest_wall_clock_ms = raw.get("ts").and_then(|v| v.as_u64());
        let category = api_category(&api).map(|s| s.to_string());
        sequence.push(ApiCallV3 { seq: idx, api, module, category, args, ret, thread_id, guest_wall_clock_ms });
    }
    let summary = build_api_sequence_summary(&sequence);
    let observed_distinct_apis = summary.distinct_api_count;
    let included = sequence.len();
    let total = report.total_hook_calls.max(included);
    let dropped = total.saturating_sub(included);
    let unreadable = sequence.iter().filter(|c| call_unreadable_arg(c)).count();
    let status = if report.status == "error" {
        if !sequence.is_empty() { return Err("frida report status=error must not contain API calls".into()); }
        "error"
    } else if !sequence.is_empty() { "confirmed" } else { "no_hooks" };
    let coverage = if sequence.is_empty() { API_SEQUENCE_COVERAGE_UNAVAILABLE } else { API_SEQUENCE_COVERAGE_WINDOW };
    let generated_at = now_iso();
    let captured_at = if report.finished_at.trim().is_empty() { generated_at.clone() } else { report.finished_at.clone() };
    let mut limitations: Vec<String> = Vec::new();
    for l in &report.limitations { dedup_push(&mut limitations, l); }
    dedup_push(&mut limitations, "API sequence is recorded in Frida Interceptor onLeave completion order; concurrent threads may interleave, and onEnter entry order is not reconstructed.");
    dedup_push(&mut limitations, "Only the fixed allowlisted Win32 hooks are captured; absence from this window is NotObserved, not proof that the program does not call the API.");
    dedup_push(&mut limitations, "Dynamic API calls confirm observed allowlisted runtime calls/categories only; they do not prove intent, dataflow, or every static import clue.");
    dedup_push(&mut limitations, "Transport uses isolated guest Frida server access; this evidence is an observation window, not complete program API coverage.");
    if dropped > 0 { dedup_push(&mut limitations, &format!("API sequence includes the first {} of {} observed calls ({} dropped by the capture cap); sequenceTruncated=true.", included, total, dropped)); }
    if hooked_apis.is_empty() && !summary.distinct_apis.is_empty() {
        dedup_push(&mut limitations, "Source Frida report did not include the hooked API list; hookedCount reflects only the provided list.");
    }
    let evidence = ApiSequenceEvidenceV3 {
        schema_version: API_SEQUENCE_EVIDENCE_SCHEMA_VERSION,
        kind: API_SEQUENCE_EVIDENCE_KIND.into(),
        status: status.into(),
        coverage: coverage.into(),
        target: ApiSequenceTargetV3 { file_name: report.sample_file.clone(), sha256: target_sha },
        provenance: ApiCaptureProvenanceV3 {
            capture_source: "guest-frida".into(),
            transport: report.transport.clone().filter(|s| matches!(s.as_str(), "hostfwd" | "virtio-serial" | "com-bridge")).unwrap_or_else(|| "hostfwd".into()),
            token_protected: report.token_protected.unwrap_or(true),
            fresh_snapshot: report.fresh_snapshot.unwrap_or(true),
            frida_client_version: if report.frida_client_version.trim().is_empty() { "unknown".into() } else { report.frida_client_version.clone() },
            frida_server: if report.frida_server.trim().is_empty() { "unknown".into() } else { report.frida_server.clone() },
            guest_os: if report.guest_os.trim().is_empty() { "unknown".into() } else { report.guest_os.clone() },
            guest_arch: if report.guest_arch.trim().is_empty() { "unknown".into() } else { report.guest_arch.clone() },
            accelerator: if report.accelerator.trim().is_empty() { "unknown".into() } else { report.accelerator.clone() },
            launched_pid: report.launched_pid,
            capture_window_seconds: report.capture_window_seconds,
            captured_at,
        },
        completeness: ApiCaptureCompletenessV3 {
            allowlist_size,
            allowlist_size_basis: basis.into(),
            hooked_count,
            hooked_apis,
            observed_distinct_apis,
            total_calls_observed: total,
            calls_included_in_sequence: included,
            dropped_calls: dropped,
            unreadable_args: unreadable,
            sequence_truncated: dropped > 0,
            sequence_ordering: API_SEQUENCE_ORDERING.into(),
        },
        sequence,
        summary,
        static_ir: None,
        claim_links: Vec::new(),
        unobserved_static_claim_ids: Vec::new(),
        dynamic_only_categories: Vec::new(),
        ir_evidence_id: None,
        limitations,
        generated_at,
    };
    evidence.validate()?;
    Ok(evidence)
}

/// Link API sequence evidence v3 to a static AnalysisIR: append a GuestObserved evidence record, upgrade
/// matching static claims to Confirmed, create dynamic-only claims when needed, and mark unobserved
/// static claims NotObserved. The evidence records the pre-link canonical IR hash and claim links.
pub fn link_api_sequence_to_ir(
    ir: &mut AnalysisIR,
    evidence: &mut ApiSequenceEvidenceV3,
    artifact_ref: Option<&str>,
    static_ir_canonical_sha256: &str,
) -> Result<ApiSequenceLinkSummary, String> {
    evidence.validate()?;
    if evidence.static_ir.is_some() || !evidence.claim_links.is_empty() || evidence.ir_evidence_id.is_some() {
        return Err("api-sequence evidence is already linked to a static IR".into());
    }
    if !is_lower_sha256_hex(static_ir_canonical_sha256) { return Err("static IR canonical sha256 must be lowercase sha256 hex".into()); }
    let ir_target_sha = ir.sample.sha256.clone().unwrap_or_default().to_ascii_lowercase();
    if ir_target_sha != evidence.target.sha256 {
        let shown = if ir_target_sha.is_empty() { "<missing>".to_string() } else { ir_target_sha.clone() };
        return Err(format!("api-sequence target sha256 {} does not match static IR target sha256 {}", evidence.target.sha256, shown));
    }
    let mut observed: BTreeMap<String, Vec<(usize, String)>> = BTreeMap::new();
    for call in &evidence.sequence {
        if let Some(cat) = &call.category {
            observed.entry(cat.clone()).or_default().push((call.seq, call.api.clone()));
        }
    }
    let observed_categories: Vec<String> = observed.keys().cloned().collect();
    let claims_evaluated = ir.claims.len();
    let static_categories: BTreeSet<String> = ir.claims.iter().map(|c| c.category.clone()).collect();
    let title = format!("Frida API sequence · {}", evidence.target.file_name);
    let summary = format!(
        "Frida API sequence evidence v3: {} allowlisted calls, {} distinct APIs, {} observed categories; allowlist {}/{} hooked, dropped={}, unreadableArgs={}, ordering={}.",
        evidence.summary.total_calls, evidence.summary.distinct_api_count, evidence.summary.categories.len(),
        evidence.completeness.hooked_count, evidence.completeness.allowlist_size,
        evidence.completeness.dropped_calls, evidence.completeness.unreadable_args, evidence.completeness.sequence_ordering,
    );
    let dyn_ev_id = ir.add_evidence("api-sequence", &title, "frida-interceptor-guest", "derived", TrustDomain::GuestObserved, &summary, artifact_ref, &["dynamic", "frida", "api-sequence", "evidence-v3"]);
    if let Some(ev) = ir.evidence.iter_mut().rev().find(|e| e.id == dyn_ev_id) { ev.artifact_ref = artifact_ref.map(|s| s.to_string()); }
    let snapshots: Vec<ClaimSnapshot> = ir.claims.iter().map(|c| (c.id.clone(), c.category.clone(), c.statement.clone(), c.state.clone(), c.evidence_ids.clone(), c.note.clone())).collect();
    let mut claim_links: Vec<ClaimLinkV3> = Vec::new();
    let mut unobserved: Vec<String> = Vec::new();
    let mut confirmed_ids: Vec<String> = Vec::new();
    for (idx, (cid, category, statement, prior_state, prior_ev_ids, prior_note)) in snapshots.into_iter().enumerate() {
        if let Some(calls) = observed.get(&category) {
            if prior_state == ClaimState::Contradicted { continue; }
            let seqs: Vec<usize> = calls.iter().map(|(s, _)| *s).collect();
            let apis: Vec<String> = calls.iter().map(|(_, a)| a.clone()).collect::<BTreeSet<_>>().into_iter().collect();
            let link_kind = if prior_state == ClaimState::Confirmed { "static-claim-already-confirmed" } else { "static-claim-upgraded" };
            let from_state = prior_state.as_str().to_string();
            let reason = format!("Dynamic Frida API sequence evidence v3 observed category '{}' via [{}] in {} call(s) at seq {:?}; upgrades static '{}' category '{}' to 'Confirmed'. Confirmation applies to observed allowlisted runtime API calls/category, not every static import clue or intent.", category, apis.join(", "), calls.len(), seqs, from_state, category);
            let note = format!("Dynamic API sequence link ({}): observed [{}] via [{}]; confirmation applies to observed allowlisted runtime API calls/category, not every static import clue or intent.", dyn_ev_id, category, apis.join(", "));
            let claim = &mut ir.claims[idx];
            claim.state = ClaimState::Confirmed;
            claim.dynamic_observation = "Confirmed".into();
            if !claim.evidence_ids.contains(&dyn_ev_id) { claim.evidence_ids.push(dyn_ev_id.clone()); }
            claim.note = Some(match prior_note { Some(n) if !n.trim().is_empty() => format!("{} | {}", n, note), _ => note });
            claim_links.push(ClaimLinkV3 { claim_id: cid.clone(), category: category.clone(), claim_statement: statement, link_kind: link_kind.into(), from_state, to_state: "Confirmed".into(), dynamic_observation: "Confirmed".into(), prior_evidence_ids: prior_ev_ids, observed_apis: apis, call_seqs: seqs, call_count: calls.len(), ir_evidence_id: dyn_ev_id.clone(), reason });
            confirmed_ids.push(cid);
        } else if matches!(prior_state, ClaimState::Detected | ClaimState::Observed | ClaimState::Unverified) {
            let claim = &mut ir.claims[idx];
            claim.dynamic_observation = "NotObserved".into();
            unobserved.push(cid);
        }
    }
    let mut dynamic_only: Vec<String> = Vec::new();
    for (category, calls) in &observed {
        if static_categories.contains(category) { continue; }
        let seqs: Vec<usize> = calls.iter().map(|(s, _)| *s).collect();
        let apis: Vec<String> = calls.iter().map(|(_, a)| a.clone()).collect::<BTreeSet<_>>().into_iter().collect();
        let statement = format!("Dynamic API sequence observed [{}]: {}", category, apis.join(", "));
        let reason = format!("No equivalent static claim existed; created from Frida API sequence evidence v3 ({} call(s), seq {:?}). Confirmed for observed allowlisted runtime calls only.", calls.len(), seqs);
        let new_id = ir.add_claim(category, &statement, ClaimState::Confirmed, "derived", &[dyn_ev_id.as_str()], &reason);
        if let Some(c) = ir.claims.iter_mut().find(|c| c.id == new_id) { c.dynamic_observation = "Confirmed".into(); }
        claim_links.push(ClaimLinkV3 { claim_id: new_id.clone(), category: category.clone(), claim_statement: statement, link_kind: "dynamic-claim-created".into(), from_state: "None".into(), to_state: "Confirmed".into(), dynamic_observation: "Confirmed".into(), prior_evidence_ids: Vec::new(), observed_apis: apis, call_seqs: seqs, call_count: calls.len(), ir_evidence_id: dyn_ev_id.clone(), reason });
        confirmed_ids.push(new_id);
        dynamic_only.push(category.clone());
    }
    ir.finalize_capability_states(true);
    ir.validate_ir().map_err(|errs| format!("enriched IR validation failed: {}", errs.join("; ")))?;
    let claims_upgraded = claim_links.iter().filter(|l| l.link_kind == "static-claim-upgraded").count();
    let claims_created = dynamic_only.len();
    let claims_not_observed = unobserved.len();
    let target_sha_for_link = evidence.target.sha256.clone();
    evidence.ir_evidence_id = Some(dyn_ev_id.clone());
    evidence.static_ir = Some(StaticIrLinkV3 {
        analysis_id: ir.analysis_id.clone(),
        ir_canonical_sha256: static_ir_canonical_sha256.to_string(),
        target_sha256: target_sha_for_link,
        target_sha256_matches: true,
        claims_evaluated,
        claims_upgraded,
        claims_created,
        claims_not_observed,
        linked_at: now_iso(),
    });
    evidence.claim_links = claim_links;
    evidence.unobserved_static_claim_ids = unobserved.clone();
    evidence.dynamic_only_categories = dynamic_only.clone();
    evidence.validate()?;
    Ok(ApiSequenceLinkSummary {
        analysis_id: ir.analysis_id.clone(),
        ir_evidence_id: dyn_ev_id,
        observed_categories,
        confirmed_claim_ids: confirmed_ids,
        unobserved_claim_ids: unobserved,
        dynamic_only_categories: dynamic_only,
        claims_evaluated,
        claims_upgraded,
        claims_created,
        claims_not_observed,
        ir_canonical_sha256: static_ir_canonical_sha256.to_string(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::frida_bridge::FridaHookReport;
    use crate::ir::{AnalysisIR, EnvironmentFingerprint, SampleInfo};
    use crate::VERSION;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn sample_ir(sha: &str, cats: &[&str]) -> AnalysisIR {
        let env = EnvironmentFingerprint { omni_version: VERSION.to_string(), ..Default::default() };
        let sample = SampleInfo {
            target: "C:/samples/uia-test-app.exe".into(), kind: "file".into(), format: "pe".into(),
            sha256: Some(sha.into()), size: 1_214_747, files: 1, ..Default::default()
        };
        let mut ir = AnalysisIR::new("an_ws9_test".into(), "envfp-ws9".into(), env, sample);
        let ev = ir.add_evidence("binary-structure", "Binary structure", "internal-pe", "derived", TrustDomain::HostObserved, "pe headers", None, &["static"]);
        for cat in cats {
            ir.add_claim(cat, &format!("Static import clue [{}]", cat), ClaimState::Detected, "inferred", &[ev.as_str()], "static import note");
        }
        ir.finalize_capability_states(false);
        ir
    }

    fn sample_report(sha: &str) -> FridaHookReport {
        let calls = vec![
            json!({"api":"CreateFileW","module":"kernel32.dll","args":["C:/out.txt","3","0"],"ret":"0x40","threadId":10,"ts":1000}),
            json!({"api":"CreateWindowExW","module":"user32.dll","args":["0","OmniRE UIA Test App","Window","0"],"ret":"0x100","threadId":10,"ts":1001}),
            json!({"api":"GetProcAddress","module":"kernel32.dll","args":["<unreadable>"],"ret":"0x7ff900001000","threadId":10,"ts":1002}),
            json!({"api":"RegOpenKeyExW","module":"advapi32.dll","args":["0x80000001","Software/OmniRE","0"],"ret":"0","threadId":10,"ts":1003}),
            json!({"api":"CreateFileW","module":"kernel32.dll","args":["C:/out.txt","1","0"],"ret":"0x44","threadId":10,"ts":1004}),
        ];
        let mut api_counts = BTreeMap::new();
        for c in &calls { *api_counts.entry(c["api"].as_str().unwrap().to_string()).or_insert(0) += 1; }
        FridaHookReport {
            schema_version: 1, status: "confirmed".into(), sample_file: "uia-test-app.exe".into(), sample_sha256: sha.into(),
            payload_dir: "C:/payload".into(), guest_os: "windows".into(), guest_arch: "x86_64".into(), accelerator: "whpx".into(),
            host_port: 49728, frida_client_version: "17.32.1".into(), frida_server: "bundled frida-server.exe".into(), launched_pid: Some(4444),
            total_hook_calls: calls.len(), distinct_apis: api_counts.keys().cloned().collect(), api_counts, hook_calls: calls,
            confirmed_claims: Vec::new(), hooked_apis: vec!["kernel32.dll!CreateFileW".into(), "user32.dll!CreateWindowExW".into(),
                "kernel32.dll!GetProcAddress".into(), "advapi32.dll!RegOpenKeyExW".into(), "kernel32.dll!LoadLibraryExW".into(), "kernel32.dll!CreateProcessW".into()],
            hook_allowlist_size: Some(15), transport: Some("hostfwd".into()), token_protected: Some(true), fresh_snapshot: Some(true), capture_window_seconds: Some(5),
            client_report_path: "client.json".into(), report_path: "report.json".into(), log_path: "log.txt".into(), events: Vec::new(),
            limitations: vec!["allowlisted hook window only".into()], finished_at: "2026-12-24T00:00:00Z".into(),
        }
    }

    #[test]
    fn standalone_evidence_v3_builds_and_validates() {
        let sha = "a".repeat(64);
        let report = sample_report(&sha);
        let ev = api_sequence_evidence_from_frida_report(&report).expect("convert");
        assert_eq!(ev.schema_version, 3);
        assert_eq!(ev.kind, "api-sequence-evidence");
        assert_eq!(ev.status, "confirmed");
        assert_eq!(ev.coverage, "api-sequence-window");
        assert_eq!(ev.sequence.len(), 5);
        assert_eq!(ev.sequence.iter().map(|c| c.seq).collect::<Vec<_>>(), vec![0, 1, 2, 3, 4]);
        assert_eq!(ev.sequence[0].category.as_deref(), Some("file-system"));
        assert_eq!(ev.sequence[2].category.as_deref(), Some("dynamic-load"));
        assert_eq!(ev.summary.distinct_api_count, 4);
        assert_eq!(ev.summary.distinct_apis, vec!["CreateFileW", "CreateWindowExW", "GetProcAddress", "RegOpenKeyExW"]);
        assert_eq!(ev.summary.categories.len(), 4);
        assert_eq!(ev.completeness.allowlist_size, 15);
        assert_eq!(ev.completeness.allowlist_size_basis, "probe-reported");
        assert_eq!(ev.completeness.hooked_count, 6);
        assert_eq!(ev.completeness.observed_distinct_apis, 4);
        assert_eq!(ev.completeness.total_calls_observed, 5);
        assert_eq!(ev.completeness.calls_included_in_sequence, 5);
        assert_eq!(ev.completeness.dropped_calls, 0);
        assert_eq!(ev.completeness.unreadable_args, 1);
        assert!(!ev.completeness.sequence_truncated);
        assert!(ev.static_ir.is_none());
        ev.validate().expect("standalone evidence v3 valid");
        let raw = serde_json::to_value(&ev).unwrap();
        let decoded = validate_api_sequence_evidence_value(&raw).expect("raw JSON re-decodes");
        assert_eq!(decoded.sequence.len(), 5);
    }

    #[test]
    fn link_upgrades_static_claims_and_creates_dynamic_only_claims() {
        let sha = "b".repeat(64);
        let mut ir = sample_ir(&sha, &["file-system", "gui", "network"]);
        let before = canonical_ir_sha256(&ir);
        let mut ev = api_sequence_evidence_from_frida_report(&sample_report(&sha)).unwrap();
        let link = link_api_sequence_to_ir(&mut ir, &mut ev, Some("evidence/api-sequence-evidence.v3.json"), &before).expect("link");
        assert_eq!(link.claims_evaluated, 3);
        assert_eq!(link.claims_upgraded, 2);
        assert_eq!(link.claims_created, 2);
        assert_eq!(link.claims_not_observed, 1);
        assert_eq!(link.dynamic_only_categories, vec!["dynamic-load", "registry"]);
        assert_eq!(link.unobserved_claim_ids.len(), 1);
        assert_eq!(link.confirmed_claim_ids.len(), 4);
        assert_eq!(ir.evidence.len(), 2);
        let dyn_ev = ir.evidence.iter().find(|e| e.id == link.ir_evidence_id).expect("dynamic evidence record");
        assert_eq!(dyn_ev.kind, "api-sequence");
        assert_eq!(dyn_ev.trust_domain, TrustDomain::GuestObserved);
        assert_eq!(dyn_ev.artifact_ref.as_deref(), Some("evidence/api-sequence-evidence.v3.json"));
        let fs_claim = ir.claims.iter().find(|c| c.category == "file-system").unwrap();
        assert_eq!(fs_claim.state, ClaimState::Confirmed);
        assert_eq!(fs_claim.dynamic_observation, "Confirmed");
        assert!(fs_claim.evidence_ids.contains(&link.ir_evidence_id));
        assert!(fs_claim.note.as_deref().unwrap().contains("Dynamic API sequence link"));
        let gui_claim = ir.claims.iter().find(|c| c.category == "gui").unwrap();
        assert_eq!(gui_claim.state, ClaimState::Confirmed);
        let net_claim = ir.claims.iter().find(|c| c.category == "network").unwrap();
        assert_eq!(net_claim.state, ClaimState::Detected);
        assert_eq!(net_claim.dynamic_observation, "NotObserved");
        assert!(!net_claim.evidence_ids.contains(&link.ir_evidence_id));
        let dl_claim = ir.claims.iter().find(|c| c.category == "dynamic-load").unwrap();
        assert_eq!(dl_claim.state, ClaimState::Confirmed);
        assert!(dl_claim.statement.contains("Dynamic API sequence observed"));
        let fs_link = ev.claim_links.iter().find(|l| l.category == "file-system").unwrap();
        assert_eq!(fs_link.link_kind, "static-claim-upgraded");
        assert_eq!(fs_link.from_state, "Detected");
        assert_eq!(fs_link.call_seqs, vec![0, 4]);
        assert_eq!(fs_link.observed_apis, vec!["CreateFileW"]);
        assert_eq!(fs_link.call_count, 2);
        let dl_link = ev.claim_links.iter().find(|l| l.category == "dynamic-load").unwrap();
        assert_eq!(dl_link.link_kind, "dynamic-claim-created");
        assert_eq!(dl_link.from_state, "None");
        let sir = ev.static_ir.as_ref().unwrap();
        assert_eq!(sir.ir_canonical_sha256, before);
        assert_eq!(sir.claims_upgraded, 2);
        assert_eq!(sir.claims_created, 2);
        assert_eq!(sir.claims_not_observed, 1);
        ev.validate().expect("linked evidence valid");
        ir.validate_ir().expect("enriched IR valid");
        assert!(ir.capability_states.dynamic_executed);
        assert_eq!(ir.capability_states.counts.get("Confirmed").copied(), Some(4));
        assert_eq!(ir.capability_states.counts.get("NotObserved").copied(), Some(1));
        let err = link_api_sequence_to_ir(&mut ir, &mut ev, None, &before).unwrap_err();
        assert!(err.contains("already linked"), "{}", err);
    }

    #[test]
    fn link_rejects_target_mismatch_and_validation_catches_tampering() {
        let sha_a = "c".repeat(64);
        let sha_b = "d".repeat(64);
        let mut ir = sample_ir(&sha_b, &["file-system"]);
        let before = canonical_ir_sha256(&ir);
        let mut ev = api_sequence_evidence_from_frida_report(&sample_report(&sha_a)).unwrap();
        let err = link_api_sequence_to_ir(&mut ir, &mut ev, None, &before).unwrap_err();
        assert!(err.contains("does not match static IR target sha256"), "{}", err);
        let mut bad = api_sequence_evidence_from_frida_report(&sample_report(&sha_a)).unwrap();
        bad.sequence[1].seq = 99;
        assert!(bad.validate().unwrap_err().contains("seq"));
        let mut bad2 = api_sequence_evidence_from_frida_report(&sample_report(&sha_a)).unwrap();
        bad2.claim_links.push(ClaimLinkV3 {
            claim_id: "cl_x".into(), category: "gui".into(), claim_statement: "x".into(), link_kind: "static-claim-upgraded".into(),
            from_state: "Detected".into(), to_state: "Confirmed".into(), dynamic_observation: "Confirmed".into(), prior_evidence_ids: Vec::new(),
            observed_apis: vec!["CreateWindowExW".into()], call_seqs: vec![1], call_count: 1, ir_evidence_id: "ev_x".into(), reason: "x".into(),
        });
        assert!(bad2.validate().unwrap_err().contains("unlinked evidence"));
        let mut no_hooks = sample_report(&sha_a);
        no_hooks.status = "no_hooks".into(); no_hooks.hook_calls.clear(); no_hooks.total_hook_calls = 0; no_hooks.distinct_apis.clear(); no_hooks.api_counts.clear();
        let mut ev_empty = api_sequence_evidence_from_frida_report(&no_hooks).expect("no_hooks evidence");
        assert_eq!(ev_empty.status, "no_hooks");
        assert_eq!(ev_empty.coverage, "api-sequence-unavailable");
        ev_empty.validate().expect("no_hooks evidence validates");
        let mut ir2 = sample_ir(&sha_a, &["file-system"]);
        let before2 = canonical_ir_sha256(&ir2);
        let link2 = link_api_sequence_to_ir(&mut ir2, &mut ev_empty, None, &before2).expect("link no_hooks");
        assert_eq!(link2.claims_upgraded, 0);
        assert_eq!(link2.claims_not_observed, 1);
        assert_eq!(ir2.claims[0].state, ClaimState::Detected);
        assert_eq!(ir2.claims[0].dynamic_observation, "NotObserved");
        assert!(validate_api_sequence_evidence_value(&json!({"schemaVersion": 2})).is_err());
    }

    #[test]
    fn v3_schema_file_declares_required_fields() {
        let schema_txt = include_str!("../../../schemas/api-sequence-evidence.v3.schema.json");
        let schema: Value = serde_json::from_str(schema_txt).expect("schema JSON");
        let req = schema["required"].as_array().expect("required array");
        for k in ["schemaVersion", "kind", "status", "coverage", "target", "provenance", "completeness", "sequence", "summary", "claimLinks", "limitations", "generatedAt"] {
            assert!(req.iter().any(|v| v.as_str() == Some(k)), "schema missing required field {}", k);
        }
        assert_eq!(schema["properties"]["schemaVersion"]["const"], 3);
        assert_eq!(schema["properties"]["kind"]["const"], "api-sequence-evidence");
    }
}

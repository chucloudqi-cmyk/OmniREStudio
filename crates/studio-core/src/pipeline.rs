use crate::analysis::build_report;
use crate::broker::probe_qemu;
use crate::evidence::EvidenceStore;
use crate::ir::{AnalysisIR, TrustDomain};
use crate::model::{default_roles, LlamaCppGateway};
use crate::model_router::{ModelRoute, ModelRouter};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoleOutput {
    pub role_id: String,
    pub title: String,
    pub schema: String,
    pub raw: String,
    pub parsed: Option<Value>,
    pub valid_json: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_endpoint: Option<String>,
}

pub fn extract_json_object(raw: &str) -> Option<Value> {
    let start = raw.find('{')?;
    let end = raw.rfind('}')?;
    if end < start { return None; }
    serde_json::from_str::<Value>(&raw[start..=end]).ok()
}

pub fn run_model_pipeline<F: Fn(&str, &str, &str)>(
    data_dir: &Path,
    ir_path: &Path,
    endpoint: Option<&str>,
    progress: F,
) -> Result<Vec<RoleOutput>, String> {
    run_model_pipeline_with_router(data_dir, ir_path, endpoint, None, progress)
}

/// Run the 8-role model pipeline with an optional WS5 `ModelRouter`. When a router is supplied,
/// each role is routed through its declared profile (`planner` / `code` / `reviewer`) and uses
/// the profile's loopback endpoint when present; otherwise the default endpoint is used.
pub fn run_model_pipeline_with_router<F: Fn(&str, &str, &str)>(
    data_dir: &Path,
    ir_path: &Path,
    endpoint: Option<&str>,
    router: Option<&ModelRouter>,
    progress: F,
) -> Result<Vec<RoleOutput>, String> {
    let default_gateway = endpoint.map(LlamaCppGateway::new).unwrap_or_else(LlamaCppGateway::default_local);
    let routes: Option<BTreeMap<String, ModelRoute>> = match router {
        Some(r) => {
            let plan = r.route_plan().map_err(|e| format!("model router: {}", e))?;
            Some(plan.into_iter().map(|route| (route.role.clone(), route)).collect())
        }
        None => None,
    };
    if let Some(route_map) = &routes {
        let mut checked: Vec<String> = Vec::new();
        for (role, route) in route_map {
            let ep = route.endpoint.clone().unwrap_or_else(|| default_gateway.endpoint.clone());
            if checked.iter().any(|e| e == &ep) { continue; }
            let gw = LlamaCppGateway::new(ep);
            if !gw.status().reachable {
                return Err(format!("local llama.cpp endpoint {} for role {} / profile {} is not reachable; start the corresponding local model server", gw.endpoint, role, route.profile_id));
            }
            checked.push(gw.endpoint);
        }
    } else if !default_gateway.status().reachable {
        return Err("local llama.cpp endpoint is not reachable; the role pipeline requires the bundled local model server".into());
    }
    let text = fs::read_to_string(ir_path).map_err(|e| format!("read IR: {}", e))?;
    let mut ir: AnalysisIR = serde_json::from_str(&text).map_err(|e| format!("parse IR: {}", e))?;
    let roles = default_roles();
    let claims_lines: Vec<String> = ir.claims.iter().take(10).map(|c| format!("- {} [{}] state={} evidence={}", c.statement.chars().take(120).collect::<String>(), c.category, c.state.as_str(), c.evidence_ids.join(","))).collect();
    let evidence_ids: Vec<String> = ir.evidence.iter().take(10).map(|e| format!("{}:{}", e.id, e.kind)).collect();
    let context = format!("Sample: {} format={} sha256={}\nStatic claims:\n{}\nUnknowns: {}; Evidence: {}\nDynamic trace: NONE (guest unavailable, fail-closed); GUI capture: NONE.", ir.sample.target, ir.sample.format, ir.sample.sha256.as_deref().unwrap_or("n/a"), if claims_lines.is_empty() { "(none)".to_string() } else { claims_lines.join("\n") }, ir.unknowns.len(), if evidence_ids.is_empty() { "(none)".to_string() } else { evidence_ids.join(", ") });
    let tasks: Vec<(&str, &str, &str)> = vec![
        ("planner", "Plan", "Return JSON keys: goals (max 3 {id,title,why}), toolPlan (max 4 short strings), questions (max 3 short strings). Plan how to validate the static clues; do not invent facts."),
        ("static-analyst", "Static Analysis", "Return JSON keys: findings (max 3 {claimId,category,interpretation,uncertainty}), limitations (max 3 short strings). Interpret only supplied static clues; never claim runtime behavior. Keep every string under 18 words."),
        ("dynamic-analyst", "Dynamic Analysis", "There is NO dynamic trace. Return JSON keys: observed (empty array), notObserved (max 4 short strings), nextProbes (max 3 short strings), limitations (max 2 short strings). Never invent runtime observations."),
        ("gui-render-mapper", "GUI / Render Mapping", "There is NO screenshot or drawcall capture. Return JSON keys: uiRenderClues (max 4 short strings taken only from static claims), unmapped (max 3 short strings), capturePlan (max 3 short strings)."),
        ("reviewer", "Independent Review", "Return JSON keys: unsupported (max 4 short strings), missingEvidence (max 3 short strings), nextExperiments (max 3 short strings), verdict (short string). Review critically; reject unsupported runtime claims."),
        ("spec-writer", "Spec Draft", "Return JSON keys: title (short string), detectedOnly (max 5 short strings), unverified (max 3 short strings), openQuestions (max 3 short strings). There is NO confirmed list; dynamic confirmation does not exist yet."),
        ("testgen", "Test Generation", "Return JSON keys: tests (max 3 items {id,goal,expectedEvidence,requiresGuest:true}), notes (max 1 short string). expectedEvidence must be a short phrase like guest trace, never an ID. Tests are planned, not executed."),
        ("retriever", "Evidence Retrieval", "Return JSON keys: evidenceIds (max 6 ids copied only from the Evidence list in context), notes (max 3 short strings), gaps (max 3 short strings). Never invent evidence ids."),
    ];
    let mut outputs: Vec<RoleOutput> = Vec::new();
    let mut prev = String::new();
    for (role_id, stage, task) in tasks {
        let role = roles.iter().find(|r| r.id == role_id).cloned().unwrap_or_else(|| {
            let mut r = roles[0].clone(); r.id = role_id.into(); r.output_schema = "json-object/v1".into(); r
        });
        progress(role_id, "running", stage);
        let route = routes.as_ref().and_then(|m| m.get(role_id));
        let gateway = route.and_then(|r| r.endpoint.clone()).map(LlamaCppGateway::new).unwrap_or_else(|| default_gateway.clone());
        let system = format!("{} Output schema: {}. Return ONLY valid JSON without markdown fences.", role.system_prompt, role.output_schema);
        let user = format!("{}\n\nPrevious role output (may be empty):\n{}\n\nTask: {}", context, if prev.is_empty() { "(none)".to_string() } else { prev.clone() }, task);
        let raw = gateway.chat_json_once(&system, &user, 400).map_err(|e| format!("role {} failed: {}", role_id, e))?;
        let parsed = extract_json_object(&raw);
        let valid = parsed.is_some();
        let rendered = parsed.as_ref().map(|v| serde_json::to_string_pretty(v).unwrap_or_else(|_| raw.clone())).unwrap_or_else(|| raw.clone());
        let profile_tag = route.map(|r| format!("profile:{}", r.profile_id));
        let mut tags: Vec<&str> = vec!["model-role", role_id, if valid { "json-valid" } else { "json-invalid" }];
        if let Some(t) = &profile_tag { tags.push(t.as_str()); }
        let route_prefix = route.map(|r| format!("profile={} purpose={} ", r.profile_id, r.purpose.as_str())).unwrap_or_default();
        let ev = ir.add_evidence(
            &format!("model-role:{}", role_id),
            &format!("Model role · {} ({})", role.title, stage),
            "llama.cpp-local",
            "inferred",
            TrustDomain::ModelInferred,
            &format!("{}schema={} validJson={} :: {}", route_prefix, role.output_schema, valid, rendered.chars().take(2000).collect::<String>()),
            Some(&ir_path.to_string_lossy()),
            &tags,
        );
        progress(role_id, "done", &format!("evidence {}", ev));
        outputs.push(RoleOutput { role_id: role.id.clone(), title: role.title.clone(), schema: role.output_schema.clone(), raw: raw.clone(), parsed, valid_json: valid, model_profile: route.map(|r| r.profile_id.clone()), model_endpoint: Some(gateway.endpoint.clone()) });
        prev = rendered.chars().take(800).collect();
    }
    ir.add_unknown(
        "Model role pipeline outputs are ModelInferred advisory only (Planner / Static Analyst / Reviewer / Spec Writer); without independent dynamic confirmation they must not be treated as Confirmed conclusions",
        &format!("model role evidence: {}", outputs.iter().map(|o| format!("{}:{}", o.role_id, if o.valid_json { "json" } else { "text" })).collect::<Vec<_>>().join(", ")),
        "medium",
        &[],
    );
    let store = EvidenceStore::new(data_dir).map_err(|e| e.to_string())?;
    store.write_session_json(&ir.analysis_id, "analysis-ir.json", &ir).map_err(|e| e.to_string())?;
    let report = build_report(&ir, &probe_qemu());
    store.write_session_text(&ir.analysis_id, "report.md", &report).map_err(|e| e.to_string())?;
    Ok(outputs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_json_handles_fences_and_noise() {
        let raw = "Here is the result:\n```json\n{\"goals\":[{\"id\":\"g1\"}],\"verdict\":\"needs_dynamic_validation\"}\n```\nDone.";
        let v = extract_json_object(raw).unwrap();
        assert_eq!(v["verdict"], "needs_dynamic_validation");
        assert!(v["goals"].is_array());
        assert!(extract_json_object("not json at all").is_none());
    }
}

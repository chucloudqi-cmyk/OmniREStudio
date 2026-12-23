//! WS5 multi-model profile manifest and routing.
//!
//! Users may bring 1-2 local GGUF models (never bundled in the repository or distribution
//! beyond the single default runtime model). Each profile declares its path, SHA-256,
//! quantization, license and one or more purposes (`planner`, `code`, `reviewer`). The router
//! validates the manifest, verifies model file hashes on demand and produces deterministic
//! role -> profile routes for the 8-role local model pipeline.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use crate::util::sha256_file;

pub const MODEL_PROFILE_SCHEMA_VERSION: u32 = 1;
pub const MAX_MODEL_PROFILES: usize = 2;

/// Roles executed in pipeline order; mapped to one of the three declared model purposes.
pub const WORKFLOW_ROLES: [&str; 8] = [
    "planner", "static-analyst", "dynamic-analyst", "gui-render-mapper",
    "reviewer", "spec-writer", "testgen", "retriever",
];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum ModelPurpose { Planner, Code, Reviewer }

impl ModelPurpose {
    pub fn as_str(self) -> &'static str {
        match self { ModelPurpose::Planner => "planner", ModelPurpose::Code => "code", ModelPurpose::Reviewer => "reviewer" }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "planner" => Some(ModelPurpose::Planner),
            "code" => Some(ModelPurpose::Code),
            "reviewer" => Some(ModelPurpose::Reviewer),
            _ => None,
        }
    }
    /// Map the existing 8-role pipeline ids onto planner / code / reviewer.
    pub fn from_role(role_id: &str) -> Self {
        match role_id {
            "planner" => ModelPurpose::Planner,
            "reviewer" => ModelPurpose::Reviewer,
            _ => ModelPurpose::Code,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelProfile {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Absolute path, or a path relative to the manifest file directory.
    pub path: String,
    /// Lowercase hex SHA-256 of the model file bytes.
    pub sha256: String,
    pub quantization: String,
    pub license: String,
    /// Non-empty subset of planner / code / reviewer.
    pub purposes: Vec<ModelPurpose>,
    /// Optional loopback llama.cpp endpoint dedicated to this profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelProfileManifest {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// 1-2 user-supplied local models. Model weights are never embedded in this manifest.
    pub models: Vec<ModelProfile>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelFileVerification {
    pub profile_id: String,
    pub resolved_path: String,
    pub exists: bool,
    pub expected_sha256: String,
    pub actual_sha256: Option<String>,
    pub sha256_matches: bool,
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ModelRoute {
    pub role: String,
    pub purpose: ModelPurpose,
    pub profile_id: String,
    pub display_name: String,
    pub model_path: String,
    pub quantization: String,
    pub license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// True when the reviewer route uses a different profile from the planner route.
    pub independent_reviewer_slot: bool,
}

pub fn is_loopback_endpoint(endpoint: &str) -> bool {
    let Some(rest) = endpoint.trim().strip_prefix("http://") else { return false; };
    let hostport = rest.split('/').next().unwrap_or("");
    let Some((host, port)) = hostport.rsplit_once(':') else { return false; };
    let host_ok = matches!(host, "127.0.0.1" | "localhost" | "[::1]");
    host_ok && port.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_profile_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 { return false; }
    if !(bytes[0] as char).is_ascii_alphanumeric() { return false; }
    bytes.iter().all(|b| {
        let c = *b as char;
        c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-'
    })
}

/// Validate the manifest structure and policy. File existence/hash verification is a
/// separate step (`ModelRouter::verify_files`) so manifests can be inspected without reading
/// multi-GB weights.
pub fn validate_manifest(manifest: &ModelProfileManifest) -> Vec<String> {
    let mut errors = Vec::new();
    if manifest.schema_version != MODEL_PROFILE_SCHEMA_VERSION {
        errors.push(format!("schemaVersion must be {} (got {})", MODEL_PROFILE_SCHEMA_VERSION, manifest.schema_version));
    }
    if manifest.models.is_empty() || manifest.models.len() > MAX_MODEL_PROFILES {
        errors.push(format!(
            "manifest must declare 1 or 2 local models (got {}); more than 2 models is not supported and weights are never bundled",
            manifest.models.len()
        ));
    }
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    for (idx, model) in manifest.models.iter().enumerate() {
        let label = if model.id.trim().is_empty() { format!("models[{}]", idx) } else { model.id.clone() };
        if !valid_profile_id(&model.id) {
            errors.push(format!("{}: id must match [A-Za-z0-9][A-Za-z0-9._-]{{0,63}}", label));
        } else if !ids.insert(model.id.as_str()) {
            errors.push(format!("{}: duplicate model profile id", label));
        }
        let path = model.path.trim();
        if path.is_empty() {
            errors.push(format!("{}: path is required", label));
        } else {
            let normalized = Path::new(path).to_string_lossy().replace('\\', "/");
            if !paths.insert(normalized) {
                errors.push(format!("{}: duplicate model path '{}'", label, path));
            }
        }
        if !is_valid_sha256_hex(&model.sha256) {
            errors.push(format!("{}: sha256 must be 64 lowercase hex characters", label));
        }
        let quant = model.quantization.trim();
        if quant.is_empty() || quant.len() > 32 {
            errors.push(format!("{}: quantization is required (1-32 chars, e.g. Q4_K_M)", label));
        }
        if model.license.trim().is_empty() {
            errors.push(format!("{}: license is required (e.g. Apache-2.0, MIT, LicenseRef-...)", label));
        }
        if model.purposes.is_empty() {
            errors.push(format!("{}: purposes must include at least one of planner/code/reviewer", label));
        }
        let mut seen: BTreeSet<ModelPurpose> = BTreeSet::new();
        for purpose in &model.purposes {
            if !seen.insert(*purpose) {
                errors.push(format!("{}: duplicate purpose '{}'", label, purpose.as_str()));
            }
        }
        if let Some(ep) = &model.endpoint {
            if !is_loopback_endpoint(ep) {
                errors.push(format!("{}: endpoint must be a loopback URL like http://127.0.0.1:8080", label));
            }
        }
    }
    errors
}

#[derive(Clone, Debug)]
pub struct ModelRouter {
    pub manifest: ModelProfileManifest,
    pub base_dir: PathBuf,
    pub manifest_path: Option<PathBuf>,
}

impl ModelRouter {
    pub fn from_manifest(manifest: ModelProfileManifest, base_dir: impl Into<PathBuf>) -> Result<Self, String> {
        let errors = validate_manifest(&manifest);
        if !errors.is_empty() { return Err(errors.join("; ")); }
        Ok(Self { manifest, base_dir: base_dir.into(), manifest_path: None })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("read model profile manifest {}: {}", path.display(), e))?;
        let manifest: ModelProfileManifest = serde_json::from_str(&text).map_err(|e| format!("parse model profile manifest: {}", e))?;
        let base_dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new(".")).to_path_buf();
        let mut router = Self::from_manifest(manifest, base_dir)?;
        router.manifest_path = Some(path.to_path_buf());
        Ok(router)
    }

    pub fn default_manifest_path(data_dir: &Path) -> PathBuf { data_dir.join("model-profiles.json") }

    pub fn resolve_profile_path(&self, profile: &ModelProfile) -> PathBuf {
        let p = Path::new(&profile.path);
        if p.is_absolute() { p.to_path_buf() } else { self.base_dir.join(p) }
    }

    /// Stream-hash every declared model file and check it against the manifest.
    pub fn verify_files(&self) -> Vec<ModelFileVerification> {
        self.manifest.models.iter().map(|profile| {
            let resolved = self.resolve_profile_path(profile);
            let resolved_path = resolved.to_string_lossy().to_string();
            let meta = fs::metadata(&resolved).ok();
            let exists = meta.as_ref().map(|m| m.is_file()).unwrap_or(false);
            if !exists {
                return ModelFileVerification {
                    profile_id: profile.id.clone(), resolved_path, exists: false,
                    expected_sha256: profile.sha256.clone(), actual_sha256: None, sha256_matches: false,
                    size_bytes: None, error: Some("model file not found or not a regular file".into()),
                };
            }
            match sha256_file(&resolved) {
                Ok(actual) => ModelFileVerification {
                    profile_id: profile.id.clone(), resolved_path, exists: true,
                    expected_sha256: profile.sha256.clone(), sha256_matches: actual == profile.sha256,
                    actual_sha256: Some(actual), size_bytes: meta.map(|m| m.len()), error: None,
                },
                Err(e) => ModelFileVerification {
                    profile_id: profile.id.clone(), resolved_path, exists: true,
                    expected_sha256: profile.sha256.clone(), actual_sha256: None, sha256_matches: false,
                    size_bytes: meta.map(|m| m.len()), error: Some(e),
                },
            }
        }).collect()
    }

    pub fn verify_files_ok(&self) -> bool {
        self.verify_files().iter().all(|v| v.exists && v.sha256_matches)
    }

    /// Deterministically pick a profile for a purpose. With two profiles, the reviewer
    /// purpose prefers a different profile from the planner when one is available.
    pub fn route_purpose(&self, purpose: ModelPurpose) -> Result<&ModelProfile, String> {
        let candidates: Vec<&ModelProfile> = self.manifest.models.iter().filter(|m| m.purposes.contains(&purpose)).collect();
        if candidates.is_empty() {
            return Err(format!("no model profile declares purpose '{}'", purpose.as_str()));
        }
        if purpose == ModelPurpose::Reviewer && self.manifest.models.len() > 1 {
            if let Some(planner) = self.manifest.models.iter().find(|m| m.purposes.contains(&ModelPurpose::Planner)) {
                if let Some(other) = candidates.iter().find(|m| m.id != planner.id) { return Ok(*other); }
            }
            if let Some(dedicated) = candidates.iter().find(|m| m.purposes.len() == 1) { return Ok(*dedicated); }
        }
        Ok(candidates[0])
    }

    pub fn route_role(&self, role_id: &str) -> Result<ModelRoute, String> {
        let purpose = ModelPurpose::from_role(role_id);
        let profile = self.route_purpose(purpose)?;
        let planner_id = self.route_purpose(ModelPurpose::Planner).ok().map(|p| p.id.clone());
        let independent_reviewer_slot = purpose == ModelPurpose::Reviewer && planner_id.as_deref().map(|id| id != profile.id).unwrap_or(true);
        Ok(ModelRoute {
            role: role_id.to_string(),
            purpose,
            profile_id: profile.id.clone(),
            display_name: profile.display_name.clone().unwrap_or_else(|| profile.id.clone()),
            model_path: self.resolve_profile_path(profile).to_string_lossy().to_string(),
            quantization: profile.quantization.clone(),
            license: profile.license.clone(),
            endpoint: profile.endpoint.clone(),
            independent_reviewer_slot,
        })
    }

    pub fn route_plan(&self) -> Result<Vec<ModelRoute>, String> {
        let mut routes = Vec::new();
        for role in WORKFLOW_ROLES { routes.push(self.route_role(role)?); }
        Ok(routes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::sha256_hex;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("omni-model-router-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p); fs::create_dir_all(&p).unwrap(); p
    }

    fn profile(id: &str, path: &str, sha: &str, purposes: Vec<ModelPurpose>) -> ModelProfile {
        ModelProfile {
            id: id.into(), display_name: Some(format!("Model {}", id)), path: path.into(), sha256: sha.into(),
            quantization: "Q4_K_M".into(), license: "Apache-2.0".into(), purposes, endpoint: None, notes: None,
        }
    }

    #[test]
    fn manifest_accepts_one_or_two_profiles_with_required_fields() {
        let one = ModelProfileManifest { schema_version: 1, description: None, models: vec![
            profile("solo", "models/solo.gguf", &"a".repeat(64), vec![ModelPurpose::Planner, ModelPurpose::Code, ModelPurpose::Reviewer]),
        ]};
        assert!(validate_manifest(&one).is_empty());
        let two = ModelProfileManifest { schema_version: 1, description: Some("dual local".into()), models: vec![
            profile("coder", "models/coder.gguf", &"a".repeat(64), vec![ModelPurpose::Planner, ModelPurpose::Code]),
            profile("reviewer", "models/reviewer.gguf", &"b".repeat(64), vec![ModelPurpose::Reviewer]),
        ]};
        assert!(validate_manifest(&two).is_empty());
    }

    #[test]
    fn manifest_rejects_zero_three_models_bad_sha_and_duplicates() {
        let mut m = ModelProfileManifest { schema_version: 1, description: None, models: vec![] };
        assert!(validate_manifest(&m).iter().any(|e| e.contains("1 or 2")));
        m.models = vec![
            profile("a", "models/a.gguf", &"a".repeat(64), vec![ModelPurpose::Code]),
            profile("b", "models/b.gguf", &"b".repeat(64), vec![ModelPurpose::Planner]),
            profile("c", "models/c.gguf", &"c".repeat(64), vec![ModelPurpose::Reviewer]),
        ];
        assert!(validate_manifest(&m).iter().any(|e| e.contains("1 or 2")));
        m.models.truncate(2);
        m.models[0].sha256 = "ABC".into();
        assert!(validate_manifest(&m).iter().any(|e| e.contains("sha256")));
        m.models[0].sha256 = "a".repeat(64);
        m.models[0].purposes = vec![ModelPurpose::Code, ModelPurpose::Code];
        assert!(validate_manifest(&m).iter().any(|e| e.contains("duplicate purpose")));
        m.models[0].purposes = vec![ModelPurpose::Code];
        m.models[1].path = m.models[0].path.clone();
        assert!(validate_manifest(&m).iter().any(|e| e.contains("duplicate model path")));
        m.models[1].path = "models/b.gguf".into();
        m.models[1].endpoint = Some("http://example.com:8080".into());
        assert!(validate_manifest(&m).iter().any(|e| e.contains("loopback")));
        m.models[1].endpoint = Some("http://127.0.0.1:18081".into());
        assert!(validate_manifest(&m).is_empty(), "{:?}", validate_manifest(&m));
    }

    #[test]
    fn routes_roles_to_purposes_and_prefers_independent_reviewer_with_two_models() {
        let two = ModelProfileManifest { schema_version: 1, description: None, models: vec![
            profile("worker", "models/worker.gguf", &"a".repeat(64), vec![ModelPurpose::Planner, ModelPurpose::Code, ModelPurpose::Reviewer]),
            profile("critic", "models/critic.gguf", &"b".repeat(64), vec![ModelPurpose::Planner, ModelPurpose::Code, ModelPurpose::Reviewer]),
        ]};
        let router = ModelRouter::from_manifest(two, "C:/profiles").unwrap();
        let plan = router.route_plan().unwrap();
        assert_eq!(plan.len(), WORKFLOW_ROLES.len());
        let planner = plan.iter().find(|r| r.role == "planner").unwrap();
        let coder = plan.iter().find(|r| r.role == "static-analyst").unwrap();
        let reviewer = plan.iter().find(|r| r.role == "reviewer").unwrap();
        assert_eq!(planner.profile_id, "worker");
        assert_eq!(coder.profile_id, "worker");
        assert_eq!(coder.purpose, ModelPurpose::Code);
        assert_eq!(reviewer.profile_id, "critic");
        assert_eq!(reviewer.purpose, ModelPurpose::Reviewer);
        assert!(reviewer.independent_reviewer_slot);
        assert!(!planner.independent_reviewer_slot);
        assert!(planner.model_path.replace('\\', "/").ends_with("C:/profiles/models/worker.gguf"));
    }

    #[test]
    fn single_model_manifest_reports_shared_reviewer_slot() {
        let one = ModelProfileManifest { schema_version: 1, description: None, models: vec![
            profile("solo", "solo.gguf", &"a".repeat(64), vec![ModelPurpose::Planner, ModelPurpose::Code, ModelPurpose::Reviewer]),
        ]};
        let router = ModelRouter::from_manifest(one, ".").unwrap();
        let reviewer = router.route_role("reviewer").unwrap();
        assert_eq!(reviewer.profile_id, "solo");
        assert!(!reviewer.independent_reviewer_slot);
        assert!(router.route_role("retriever").unwrap().purpose == ModelPurpose::Code);
    }

    #[test]
    fn missing_purpose_is_reported() {
        let manifest = ModelProfileManifest { schema_version: 1, description: None, models: vec![
            profile("solo", "solo.gguf", &"a".repeat(64), vec![ModelPurpose::Planner]),
        ]};
        let router = ModelRouter::from_manifest(manifest, ".").unwrap();
        let err = router.route_plan().unwrap_err();
        assert!(err.contains("purpose 'code'"), "{}", err);
    }

    #[test]
    fn verify_files_checks_streaming_sha256_and_reports_missing() {
        let base = tmp_dir("verify");
        let bytes = b"GGUF-fake-local-model-bytes".to_vec();
        fs::write(base.join("worker.gguf"), &bytes).unwrap();
        let good_hash = sha256_hex(&bytes);
        let mut manifest = ModelProfileManifest { schema_version: 1, description: None, models: vec![
            profile("worker", "worker.gguf", &good_hash, vec![ModelPurpose::Planner, ModelPurpose::Code]),
            profile("critic", "missing.gguf", &"b".repeat(64), vec![ModelPurpose::Reviewer]),
        ]};
        let router = ModelRouter::from_manifest(manifest.clone(), &base).unwrap();
        let checks = router.verify_files();
        assert_eq!(checks.len(), 2);
        assert!(checks[0].exists && checks[0].sha256_matches && checks[0].size_bytes == Some(bytes.len() as u64));
        assert!(!checks[1].exists && !checks[1].sha256_matches && checks[1].error.is_some());
        assert!(!router.verify_files_ok());
        manifest.models[0].sha256 = "0".repeat(64);
        let bad = ModelRouter::from_manifest(manifest, &base).unwrap().verify_files();
        assert!(bad[0].exists && !bad[0].sha256_matches);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn load_resolves_relative_paths_against_manifest_directory() {
        let base = tmp_dir("load");
        let manifest = ModelProfileManifest { schema_version: 1, description: None, models: vec![
            profile("worker", "models/worker.gguf", &"a".repeat(64), vec![ModelPurpose::Planner, ModelPurpose::Code, ModelPurpose::Reviewer]),
        ]};
        let mp = base.join("model-profiles.json");
        fs::write(&mp, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
        let router = ModelRouter::load(&mp).unwrap();
        let p = router.resolve_profile_path(&router.manifest.models[0]);
        assert!(p.ends_with("models/worker.gguf") || p.ends_with("models\\worker.gguf"));
        assert!(p.starts_with(&base));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn manifest_json_round_trips_required_declarations() {
        let json = r#"{
          "schemaVersion": 1,
          "models": [
            {"id": "solo", "path": "solo.gguf", "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
             "quantization": "Q4_K_M", "license": "Apache-2.0", "purposes": ["planner", "code", "reviewer"]}
          ]
        }"#;
        let manifest: ModelProfileManifest = serde_json::from_str(json).unwrap();
        assert!(validate_manifest(&manifest).is_empty(), "{:?}", validate_manifest(&manifest));
        let back = serde_json::to_value(&manifest).unwrap();
        assert_eq!(back["models"][0]["purposes"], serde_json::json!(["planner", "code", "reviewer"]));
        assert_eq!(back["models"][0]["sha256"].as_str().unwrap().len(), 64);
    }
}

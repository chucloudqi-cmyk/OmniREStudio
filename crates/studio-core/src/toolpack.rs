use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::path::{Path, PathBuf};
use crate::util::{now_iso, sha256_hex};

pub const ALLOWED_PERMISSIONS: &[&str] = &[
    "sample.read", "sample.write.copy", "process.trace", "process.memory.read", "process.memory.write",
    "gui.input", "gui.screenshot", "fs.guest.read", "fs.guest.write", "registry.guest.read",
    "registry.guest.write", "service.guest", "network.loopback", "driver.guest.load", "debug.guest",
];

pub const ALLOWED_CAPABILITIES: &[&str] = &[
    "triage", "disassemble", "decompile", "debug", "instrument", "trace", "gui.snapshot", "gui.input",
    "render.capture", "scan", "memory.forensics", "emulate", "fuzz", "diff", "config.parse", "test.generate",
];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum DistributionClass { BundledOpenSource, OfficialAdapter, UserSupplied, LocalBuilt }

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum AdapterKind { Cli, PythonApiBridge, DaemonRpc, GuiAutomation }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Publisher { pub id: String, pub display_name: String, #[serde(default)] pub key_fingerprint: Option<String> }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LicenseInfo {
    pub spdx: String,
    pub name: String,
    #[serde(default)] pub text_path: Option<String>,
    pub acceptance_required: bool,
    #[serde(default)] pub license_ref: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GuestCompatibility { pub os: String, #[serde(default)] pub min_build: Option<u32>, pub arch: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CapabilitySpec {
    pub id: String,
    pub input_kinds: Vec<String>,
    pub output_schemas: Vec<String>,
    #[serde(default)] pub cost_hint: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Entrypoint {
    pub argv: Vec<String>,
    pub timeout_ms: u64,
    pub shell: bool,
    #[serde(default)] pub working_dir: Option<String>,
    #[serde(default)] pub max_memory_mb: Option<u64>,
    #[serde(default)] pub requires_user_installed_path: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactSpec { pub kind: String, pub mime: String, pub schema_ref: String, pub max_bytes: u64 }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HealthCheck {
    pub command: String,
    #[serde(default)] pub args: Vec<String>,
    #[serde(default)] pub expect_regex: Option<String>,
    #[serde(default)] pub timeout_ms: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    #[serde(default)] pub max_output_bytes: Option<u64>,
    #[serde(default)] pub max_memory_mb: Option<u64>,
    #[serde(default)] pub timeout_ms: Option<u64>,
    #[serde(default)] pub max_processes: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AdapterSpec {
    pub kind: AdapterKind,
    pub protocol_version: u32,
    #[serde(default)] pub executable: Option<String>,
    #[serde(default)] pub args: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ToolPack {
    pub schema_version: u32,
    pub tool_pack_id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub publisher: Publisher,
    pub distribution_class: DistributionClass,
    pub redistribution_allowed: bool,
    pub license: LicenseInfo,
    pub guest_compatibility: GuestCompatibility,
    pub capabilities: Vec<CapabilitySpec>,
    pub entrypoints: BTreeMap<String, Entrypoint>,
    pub permissions: Vec<String>,
    #[serde(default)] pub artifacts: Vec<ArtifactSpec>,
    #[serde(default)] pub health_check: Option<HealthCheck>,
    #[serde(default)] pub limits: Option<Limits>,
    pub adapter: AdapterSpec,
}

impl ToolPack {
    pub fn supports(&self, capability: &str) -> bool {
        self.capabilities.iter().any(|c| c.id == capability)
    }
    pub fn digest(&self) -> String {
        let text = serde_json::to_string(self).unwrap_or_default();
        sha256_hex(text.as_bytes())
    }
    pub fn id_version(&self) -> String {
        format!("{}@{}#{}", self.tool_pack_id, self.version, &self.digest()[..12])
    }
}

fn is_valid_pack_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() < 2 || bytes.len() > 128 { return false; }
    let first = bytes[0] as char;
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) { return false; }
    bytes.iter().all(|b| {
        let c = *b as char;
        c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-'
    })
}

fn valid_version(s: &str) -> bool {
    let core = s.split('-').next().unwrap_or("").split('+').next().unwrap_or("");
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

pub fn validate_tool_pack(pack: &ToolPack) -> Vec<String> {
    let mut errors = Vec::new();
    if pack.schema_version != 1 { errors.push("schemaVersion must be 1".into()); }
    if !is_valid_pack_id(&pack.tool_pack_id) { errors.push("toolPackId must match allowed lowercase id pattern".into()); }
    if pack.name.trim().is_empty() { errors.push("name is required".into()); }
    if !valid_version(&pack.version) { errors.push("version must be SemVer-like x.y.z".into()); }
    if pack.publisher.id.trim().is_empty() { errors.push("publisher.id is required".into()); }
    match pack.distribution_class {
        DistributionClass::BundledOpenSource | DistributionClass::OfficialAdapter => {
            if !pack.redistribution_allowed { errors.push("bundled/official-adapter packs must set redistributionAllowed=true".into()); }
        }
        DistributionClass::UserSupplied => {
            if pack.redistribution_allowed { errors.push("user-supplied packs must set redistributionAllowed=false".into()); }
            if !pack.license.acceptance_required { errors.push("user-supplied packs must require license acceptance".into()); }
        }
        DistributionClass::LocalBuilt => {}
    }
    if !pack.redistribution_allowed && !pack.license.acceptance_required {
        errors.push("redistributionAllowed=false requires acceptanceRequired=true".into());
    }
    if pack.license.spdx.trim().is_empty() || pack.license.name.trim().is_empty() {
        errors.push("license spdx/name required".into());
    }
    if pack.capabilities.is_empty() { errors.push("capabilities must not be empty".into()); }
    for cap in &pack.capabilities {
        if !ALLOWED_CAPABILITIES.contains(&cap.id.as_str()) { errors.push(format!("unknown capability id: {}", cap.id)); }
        if cap.input_kinds.is_empty() || cap.output_schemas.is_empty() { errors.push(format!("capability {} needs inputKinds and outputSchemas", cap.id)); }
    }
    if pack.entrypoints.is_empty() { errors.push("entrypoints must not be empty".into()); }
    for (name, ep) in &pack.entrypoints {
        if ep.shell { errors.push(format!("entrypoint {} must set shell=false (argv only)", name)); }
        if ep.argv.is_empty() || ep.argv.iter().any(|a| a.is_empty()) { errors.push(format!("entrypoint {} has invalid argv", name)); }
        if ep.timeout_ms < 100 || ep.timeout_ms > 3_600_000 { errors.push(format!("entrypoint {} timeoutMs out of range", name)); }
        for arg in &ep.argv {
            if arg.contains("${") || arg.contains('|') || arg.contains("&&") || arg.contains("..") {
                errors.push(format!("entrypoint {} contains forbidden shell/path token: {}", name, arg));
            }
        }
    }
    if pack.permissions.is_empty() { errors.push("permissions must not be empty".into()); }
    for p in &pack.permissions {
        if p.starts_with("host.") { errors.push(format!("host permission is never allowed: {}", p)); }
        else if !ALLOWED_PERMISSIONS.contains(&p.as_str()) { errors.push(format!("unknown or disallowed guest permission: {}", p)); }
    }
    if pack.adapter.protocol_version != 1 { errors.push("adapter.protocolVersion must be 1".into()); }
    errors
}

pub const BUILTIN_PACK_JSON: &[(&str, &str)] = &[
    ("org.omnire.static-disasm", include_str!("../../../resources/toolpacks/static-disasm.json")),
    ("org.omnire.ghidra-headless", include_str!("../../../resources/toolpacks/ghidra-headless.json")),
    ("org.omnire.dynamic-frida", include_str!("../../../resources/toolpacks/dynamic-frida.json")),
    ("org.omnire.gui-uia", include_str!("../../../resources/toolpacks/gui-uia.json")),
    ("org.omnire.render-capture", include_str!("../../../resources/toolpacks/render-capture.json")),
    ("org.omnire.diff-verify", include_str!("../../../resources/toolpacks/diff-verify.json")),
];

pub fn plugin_search_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(v) = env::var("OMNI_STUDIO_PLUGIN_DIR") { if !v.trim().is_empty() { dirs.push(PathBuf::from(v)); } }
    if let Ok(v) = env::var("OMNI_STUDIO_RUNTIME_DIR") { if !v.trim().is_empty() { dirs.push(PathBuf::from(v).join("plugins")); } }
    if let Ok(exe) = env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.join("plugins"));
            dirs.push(d.join("runtime").join("plugins"));
            dirs.push(d.join("..").join("..").join("dist").join("OmniREStudio_final").join("runtime").join("plugins"));
            if let Some(p) = d.parent() {
                dirs.push(p.join("runtime").join("plugins"));
                if let Some(pp) = p.parent() { dirs.push(pp.join("runtime").join("plugins")); }
            }
        }
    }
    if let Ok(cwd) = env::current_dir() {
        dirs.push(cwd.join("runtime").join("plugins"));
        dirs.push(cwd.join("dist").join("OmniREStudio").join("runtime").join("plugins"));
        dirs.push(cwd.join("dist").join("OmniREStudio_final").join("runtime").join("plugins"));
        dirs.push(cwd.join("plugins"));
        dirs.push(cwd.join("target").join("debug"));
        dirs.push(cwd.join("target").join("release"));
    }
    dirs
}

/// Locate the executable declared by a pack's first entrypoint.
/// Bundled manifests are not proof that an adapter executable exists; callers use this
/// to mark missing plugins unavailable instead of falsely routing work to them.
pub fn find_plugin_executable(pack: &ToolPack, extra_dirs: &[PathBuf]) -> Option<PathBuf> {
    if pack.distribution_class == DistributionClass::UserSupplied { return None; }
    if pack.tool_pack_id == crate::tool_runner::GHIDRA_TOOL_PACK_ID {
        if let Ok(adapter) = crate::tool_runner::GhidraHeadlessAdapter::discover(None) { return Some(adapter.analyze_headless); }
        return None;
    }
    let first = pack.entrypoints.values().next()?;
    let argv0 = first.argv.first()?;
    let exe_name = Path::new(argv0).file_name()?.to_string_lossy().to_string();
    if exe_name.is_empty() { return None; }
    for dir in plugin_search_dirs().into_iter().chain(extra_dirs.iter().cloned()) {
        let p = dir.join(&exe_name);
        if p.is_file() { return Some(p); }
    }
    if let Some(paths) = env::var_os("PATH") {
        for dir in env::split_paths(&paths) {
            let p = dir.join(&exe_name);
            if p.is_file() { return Some(p); }
        }
    }
    None
}

pub fn load_builtin_packs() -> Result<Vec<ToolPack>, String> {
    let mut out = Vec::new();
    for (id, json) in BUILTIN_PACK_JSON {
        let pack: ToolPack = serde_json::from_str(json).map_err(|e| format!("builtin pack {} parse error: {}", id, e))?;
        let errs = validate_tool_pack(&pack);
        if !errs.is_empty() { return Err(format!("builtin pack {} invalid: {}", id, errs.join("; "))); }
        out.push(pack);
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseAttestation {
    pub confirmed_legal_license: bool,
    pub attested_by: String,
    pub license_ref: String,
    #[serde(default)] pub note: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallRecord {
    pub tool_pack_id: String,
    pub version: String,
    pub digest: String,
    pub distribution_class: DistributionClass,
    pub source: String,
    pub installed_at: String,
    #[serde(default)] pub attestation: Option<LicenseAttestation>,
}

#[derive(Clone, Debug, Default)]
pub struct ToolCatalog {
    pub packs: Vec<ToolPack>,
    pub records: Vec<InstallRecord>,
}

impl ToolCatalog {
    pub fn builtin() -> Result<Self, String> {
        let packs = load_builtin_packs()?;
        let records = packs.iter().map(|p| InstallRecord {
            tool_pack_id: p.tool_pack_id.clone(), version: p.version.clone(), digest: p.digest(),
            distribution_class: p.distribution_class.clone(), source: "bundled".into(),
            installed_at: now_iso(), attestation: None,
        }).collect();
        Ok(Self { packs, records })
    }

    pub fn install(&mut self, pack: ToolPack, attestation: Option<LicenseAttestation>) -> Result<InstallRecord, String> {
        if self.records.iter().any(|r| r.tool_pack_id == pack.tool_pack_id && r.version == pack.version) {
            return Err(format!("tool pack {} already installed", pack.id_version()));
        }
        let errs = validate_tool_pack(&pack);
        if !errs.is_empty() { return Err(errs.join("; ")); }
        if pack.distribution_class == DistributionClass::UserSupplied {
            let att = attestation.as_ref().ok_or_else(|| "user-supplied pack requires license attestation".to_string())?;
            if !att.confirmed_legal_license { return Err("user attestation must confirm legal license".into()); }
            if att.license_ref.trim().is_empty() || att.attested_by.trim().is_empty() {
                return Err("attestation requires licenseRef and attestedBy".into());
            }
        }
        let rec = InstallRecord {
            tool_pack_id: pack.tool_pack_id.clone(), version: pack.version.clone(), digest: pack.digest(),
            distribution_class: pack.distribution_class.clone(),
            source: if pack.distribution_class == DistributionClass::UserSupplied { "user-supplied".into() } else { "local".into() },
            installed_at: now_iso(), attestation,
        };
        self.records.push(rec.clone());
        self.packs.push(pack);
        Ok(rec)
    }

    pub fn installed_packs(&self) -> Vec<&ToolPack> {
        self.packs.iter().filter(|p| self.records.iter().any(|r| r.tool_pack_id == p.tool_pack_id && r.version == p.version)).collect()
    }
    pub fn pack_ids(&self) -> Vec<String> {
        self.records.iter().map(|r| format!("{}@{}", r.tool_pack_id, r.version)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_packs_validate() {
        let packs = load_builtin_packs().unwrap();
        assert_eq!(packs.len(), 6);
        let ghidra = packs.iter().find(|p| p.tool_pack_id == "org.omnire.ghidra-headless").expect("ghidra official pack");
        assert_eq!(ghidra.distribution_class, DistributionClass::OfficialAdapter);
        assert_eq!(ghidra.license.spdx, "Apache-2.0");
        assert!(ghidra.redistribution_allowed);
        assert!(ghidra.supports("decompile") && ghidra.supports("disassemble"));
        for p in &packs {
            assert!(validate_tool_pack(p).is_empty(), "{:?}", validate_tool_pack(p));
            assert!(p.capabilities.iter().all(|c| ALLOWED_CAPABILITIES.contains(&c.id.as_str())));
        }
    }

    #[test]
    fn user_supplied_requires_attestation_and_no_redistribution() {
        let sources = [
            ("IDA", include_str!("../../../examples/tool-pack.ida-user-supplied.json")),
            ("Binary Ninja", include_str!("../../../examples/tool-pack.binaryninja-user-supplied.json")),
            ("BinDiff", include_str!("../../../examples/tool-pack.bindiff-user-supplied.json")),
        ];
        for (label, raw) in sources {
            let mut pack: ToolPack = serde_json::from_str(raw).unwrap();
            assert!(pack.tool_pack_id.starts_with("user."), "{} pack id", label);
            assert_eq!(pack.distribution_class, DistributionClass::UserSupplied);
            assert!(!pack.redistribution_allowed);
            assert!(validate_tool_pack(&pack).is_empty(), "{}: {:?}", label, validate_tool_pack(&pack));
            assert!(find_plugin_executable(&pack, &[]).is_none(), "{} must never be auto-discovered as bundled", label);
            let mut cat = ToolCatalog::default();
            assert!(cat.install(pack.clone(), None).is_err());
            let bad = LicenseAttestation { confirmed_legal_license: false, attested_by: "tester".into(), license_ref: "user-attested".into(), note: None };
            assert!(cat.install(pack.clone(), Some(bad)).is_err());
            let good = LicenseAttestation { confirmed_legal_license: true, attested_by: "tester".into(), license_ref: "user-attested".into(), note: None };
            let rec = cat.install(pack.clone(), Some(good)).unwrap();
            assert_eq!(rec.distribution_class, DistributionClass::UserSupplied);
            assert_eq!(rec.attestation.as_ref().unwrap().attested_by, "tester");
            pack.redistribution_allowed = true;
            assert!(!validate_tool_pack(&pack).is_empty(), "{} must reject redistributionAllowed=true", label);
        }
    }

    #[test]
    fn rejects_host_permissions_and_shell_entrypoints() {
        let mut pack: ToolPack = serde_json::from_str(include_str!("../../../resources/toolpacks/render-capture.json")).unwrap();
        pack.permissions.push("host.fs.write".into());
        assert!(validate_tool_pack(&pack).iter().any(|e| e.contains("host permission")));
        let mut pack2: ToolPack = serde_json::from_str(include_str!("../../../resources/toolpacks/render-capture.json")).unwrap();
        pack2.entrypoints.values_mut().next().unwrap().shell = true;
        assert!(validate_tool_pack(&pack2).iter().any(|e| e.contains("shell=false")));
    }
}

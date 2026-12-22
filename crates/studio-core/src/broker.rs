use serde::{Deserialize, Serialize};
use std::env;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Duration;
use crate::toolpack::ALLOWED_CAPABILITIES;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ExportPolicy {
    pub max_artifact_mb: u64,
    pub max_pixels: u64,
    pub allow_binary_cas: bool,
}

impl Default for ExportPolicy {
    fn default() -> Self { Self { max_artifact_mb: 512, max_pixels: 64_000_000, allow_binary_cas: true } }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SandboxProfile {
    pub profile_id: String,
    pub vm_image_digest: Option<String>,
    pub guest_os: String,
    pub acceleration: String,
    pub network: String,
    pub host_mounts: String,
    pub gpu_passthrough: bool,
    pub clipboard: String,
    pub usb: String,
    pub max_vcpu: u32,
    pub max_memory_mb: u32,
    pub max_runtime_sec: u64,
    pub max_disk_gb: u32,
    pub allowed_tool_packs: Vec<String>,
    pub export_policy: ExportPolicy,
}

impl SandboxProfile {
    pub fn offline_default() -> Self {
        Self {
            profile_id: "windows-pe-offline-v1".into(),
            vm_image_digest: None,
            guest_os: "windows-10-x64".into(),
            acceleration: "whpx".into(),
            network: "none".into(),
            host_mounts: "none".into(),
            gpu_passthrough: false,
            clipboard: "disabled".into(),
            usb: "disabled".into(),
            max_vcpu: 6,
            max_memory_mb: 8192,
            max_runtime_sec: 1800,
            max_disk_gb: 64,
            allowed_tool_packs: vec![
                "org.omnire.static-disasm".into(), "org.omnire.dynamic-frida".into(),
                "org.omnire.gui-uia".into(), "org.omnire.render-capture".into(), "org.omnire.diff-verify".into(),
            ],
            export_policy: ExportPolicy::default(),
        }
    }

    pub fn validate(&self) -> Result<(), BrokerError> {
        if self.network != "none" {
            return Err(BrokerError::new("NETWORK_NOT_ALLOWED", "sandbox profile must be fully offline (network=none)"));
        }
        if self.host_mounts != "none" {
            return Err(BrokerError::new("HOST_MOUNT_NOT_ALLOWED", "host mounts are not allowed by the offline sandbox profile"));
        }
        if self.clipboard != "disabled" || self.usb != "disabled" {
            return Err(BrokerError::new("HOST_DEVICE_NOT_ALLOWED", "clipboard and USB must stay disabled"));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TargetRef { pub kind: String, pub artifact_key: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ActionConstraints {
    pub timeout_ms: u64,
    pub max_memory_mb: u64,
    pub max_output_bytes: u64,
    pub network: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ActionEnvelope {
    pub schema_version: u32,
    pub action_id: String,
    pub analysis_id: String,
    pub experiment_id: String,
    pub capability: String,
    #[serde(default)] pub tool_pack_id: Option<String>,
    pub target_ref: TargetRef,
    #[serde(default)] pub args: serde_json::Value,
    pub constraints: ActionConstraints,
    #[serde(default)] pub evidence_requirements: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ToolRef { pub tool_pack_id: String, pub version: String, pub digest: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactHandle {
    pub artifact_key: String,
    pub kind: String,
    pub mime: String,
    pub schema_ref: String,
    pub size: u64,
    #[serde(default)] pub sha256_hint: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ResultEnvelope {
    pub schema_version: u32,
    pub action_id: String,
    pub status: String,
    pub exit_code: Option<i32>,
    pub tool: Option<ToolRef>,
    pub trust_domain: String,
    pub capture_backend: Option<String>,
    pub artifacts: Vec<ArtifactHandle>,
    pub warnings: Vec<String>,
    pub capture_limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct VmProbe {
    pub backend: String,
    pub qemu_available: bool,
    pub qemu_path: Option<String>,
    pub whpx_acceleration: String,
    pub guest_image_ready: bool,
    pub guest_image_source: Option<String>,
    pub iso_source: Option<String>,
    pub reasons: Vec<String>,
    pub ready: bool,
}

fn which_in_path(names: &[&str]) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        for name in names {
            let p = dir.join(name);
            if p.is_file() { return Some(p); }
        }
    }
    None
}

fn probe_whpx(qemu: &Path) -> bool {
    static CACHE: OnceLock<bool> = OnceLock::new();
    *CACHE.get_or_init(|| {
        let mut child = match Command::new(qemu)
            .args(["-accel", "whpx", "-M", "q35", "-m", "64", "-display", "none", "-nodefaults", "-S", "-monitor", "none", "-serial", "none"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()
        { Ok(c) => c, Err(_) => return false };
        for _ in 0..10 {
            std::thread::sleep(Duration::from_millis(60));
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) => {}
                Err(_) => { let _ = child.kill(); return false; }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        true
    })
}

pub fn probe_qemu() -> VmProbe {
    let mut reasons = Vec::new();
    let mut qemu_path: Option<PathBuf> = None;
    if let Ok(p) = env::var("OMNI_QEMU_PATH") {
        let pb = PathBuf::from(p);
        if pb.is_file() { qemu_path = Some(pb); } else { reasons.push("OMNI_QEMU_PATH does not point to a file".into()); }
    }
    if qemu_path.is_none() {
        qemu_path = which_in_path(&["qemu-system-x86_64.exe", "qemu-system-x86_64"]);
    }
    if qemu_path.is_none() {
        let candidates = [
            "vendor/qemu/qemu-system-x86_64.exe",
            "runtime/qemu/qemu-system-x86_64.exe",
            "C:/Program Files/qemu/qemu-system-x86_64.exe",
            "D:/AI WORK/omni-studio/vendor/qemu/qemu-system-x86_64.exe",
        ];
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                for rel in ["vendor/qemu/qemu-system-x86_64.exe", "runtime/qemu/qemu-system-x86_64.exe", "../vendor/qemu/qemu-system-x86_64.exe"] {
                    let p = dir.join(rel);
                    if p.is_file() { qemu_path = Some(p); break; }
                }
            }
        }
        if qemu_path.is_none() {
            for c in candidates { let p = PathBuf::from(c); if p.is_file() { qemu_path = Some(p); break; } }
        }
    }
    let qemu_available = qemu_path.is_some();
    if !qemu_available { reasons.push("qemu-system-x86_64 not found (PATH, OMNI_QEMU_PATH, vendor/qemu)".into()); }

    let image: Option<PathBuf> = crate::guest_runner::find_windows_guest_image();
    if image.is_none() {
        if let Ok(p) = env::var("OMNI_QEMU_IMAGE") { if !PathBuf::from(&p).is_file() { reasons.push("OMNI_QEMU_IMAGE does not point to an installed guest image".into()); } }
    }
    let iso_source = env::var("OMNI_WINDOWS_ISO").ok().filter(|p| PathBuf::from(p).is_file())
        .or_else(|| { let p = "D:/zh-cn_windows_10_business_editions_version_22h2_updated_oct_2025_x64_dvd_d4e92df7.iso"; if PathBuf::from(p).is_file() { Some(p.to_string()) } else { None } });
    let guest_image_ready = image.is_some();
    if !guest_image_ready {
        reasons.push("installed Windows guest image not found (set OMNI_QEMU_IMAGE or place runtime/guest/windows/windows10-pro.qcow2)".into());
    }
    let whpx = if let Ok(accel) = env::var("OMNI_QEMU_ACCEL") {
        if accel == "whpx" || accel == "tcg" { format!("{} (configured via OMNI_QEMU_ACCEL)", accel) } else { "unavailable".into() }
    } else if let Some(qp) = &qemu_path {
        if probe_whpx(qp) { "available (whpx)".into() } else { "unavailable (no accelerator found)".into() }
    } else {
        "unavailable".into()
    };
    let ready = qemu_available && guest_image_ready;
    VmProbe {
        backend: "qemu".into(), qemu_available,
        qemu_path: qemu_path.map(|p| p.to_string_lossy().to_string()),
        whpx_acceleration: whpx,
        guest_image_ready,
        guest_image_source: image.map(|p| p.to_string_lossy().to_string()),
        iso_source, reasons, ready,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerError { pub code: String, pub message: String }

impl BrokerError {
    pub fn new(code: &str, message: &str) -> Self { Self { code: code.into(), message: message.into() } }
}
impl fmt::Display for BrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}: {}", self.code, self.message) }
}
impl std::error::Error for BrokerError {}

pub trait VmBackend {
    fn name(&self) -> &str;
    fn execute(&mut self, action: &ActionEnvelope, profile: &SandboxProfile) -> Result<ResultEnvelope, BrokerError>;
}

pub struct QemuBackend { probe: VmProbe }

impl QemuBackend {
    pub fn new(probe: VmProbe) -> Self { Self { probe } }
}

impl VmBackend for QemuBackend {
    fn name(&self) -> &str { "qemu" }
    fn execute(&mut self, action: &ActionEnvelope, _profile: &SandboxProfile) -> Result<ResultEnvelope, BrokerError> {
        if !self.probe.qemu_available {
            return Err(BrokerError::new("VM_BACKEND_UNAVAILABLE", "QEMU is not installed; dynamic execution is denied (fail-closed)"));
        }
        if !self.probe.guest_image_ready {
            return Err(BrokerError::new("VM_IMAGE_UNAVAILABLE", "installed guest image is missing; build from ISO or set OMNI_QEMU_IMAGE"));
        }
        let image = self.probe.guest_image_source.as_ref().map(PathBuf::from)
            .ok_or_else(|| BrokerError::new("VM_IMAGE_UNAVAILABLE", "guest image path missing from VmProbe"))?;
        let accel = if self.probe.whpx_acceleration.starts_with("available") { "whpx".to_string() }
            else { env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| "tcg".to_string()) };
        let data_root = env::var("OMNI_STUDIO_DATA_DIR").map(PathBuf::from).unwrap_or_else(|_| env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("data"))).unwrap_or_else(|| PathBuf::from("data")));
        let work = data_root.join("guest-actions");
        let boot_timeout = Duration::from_millis(action.constraints.timeout_ms.clamp(30_000, 600_000));
        let memory_mb = action.constraints.max_memory_mb.clamp(4096, 8192);
        match crate::guest_runner::run_guest_capability(&image, &accel, memory_mb, &work, boot_timeout, &action.capability, &action.args) {
            Ok(rep) => {
                let artifacts: Vec<ArtifactHandle> = rep.artifact.iter().map(|a| ArtifactHandle {
                    artifact_key: a.path.clone(), kind: a.kind.clone(), mime: a.mime.clone(), schema_ref: "guest-observed-artifact/v1".into(),
                    size: a.size, sha256_hint: Some(a.sha256.clone()),
                }).collect();
                Ok(ResultEnvelope {
                    schema_version: 1,
                    action_id: action.action_id.clone(),
                    status: rep.status.clone(),
                    exit_code: Some(0),
                    tool: None,
                    trust_domain: "guest_observed".into(),
                    capture_backend: Some(format!("qemu-qmp+serial-agent · {}", rep.adapter)),
                    artifacts,
                    warnings: rep.warnings,
                    capture_limitations: rep.limitations,
                })
            }
            Err(e) => Err(BrokerError::new("VM_GUEST_AGENT_UNAVAILABLE", &e)),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum BoundaryAction {
    ExportArtifact { artifact_key: String },
    EnableNetwork,
    MountHostDirectory { path: String },
    UsbPassthrough,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "decision", rename_all = "camelCase")]
pub enum BoundaryDecision {
    AllowedThroughSanitizer,
    Blocked { code: String, reason: String },
}

pub struct ExecutionBroker {
    pub profile: SandboxProfile,
    pub probe: VmProbe,
}

impl ExecutionBroker {
    pub fn new(profile: SandboxProfile) -> Self { let probe = probe_qemu(); Self { profile, probe } }
    pub fn with_probe(profile: SandboxProfile, probe: VmProbe) -> Self { Self { profile, probe } }

    pub fn check_boundary(&self, action: &BoundaryAction) -> BoundaryDecision {
        match action {
            BoundaryAction::EnableNetwork => BoundaryDecision::Blocked { code: "NETWORK_FORBIDDEN".into(), reason: "offline workstation: guest network is permanently disabled".into() },
            BoundaryAction::MountHostDirectory { .. } => BoundaryDecision::Blocked { code: "HOST_MOUNT_FORBIDDEN".into(), reason: "host filesystem mounts are disabled by profile".into() },
            BoundaryAction::UsbPassthrough => BoundaryDecision::Blocked { code: "USB_FORBIDDEN".into(), reason: "USB passthrough is disabled by profile".into() },
            BoundaryAction::ExportArtifact { .. } => BoundaryDecision::AllowedThroughSanitizer,
        }
    }

    pub fn dispatch(&mut self, action: &ActionEnvelope) -> Result<ResultEnvelope, BrokerError> {
        self.profile.validate()?;
        if action.schema_version != 1 { return Err(BrokerError::new("SCHEMA_VERSION", "unsupported ActionEnvelope schemaVersion")); }
        if action.constraints.network != "none" { return Err(BrokerError::new("NETWORK_NOT_ALLOWED", "action constraints must specify network=none")); }
        if !ALLOWED_CAPABILITIES.contains(&action.capability.as_str()) {
            return Err(BrokerError::new("CAPABILITY_NOT_ALLOWED", &format!("unknown capability: {}", action.capability)));
        }
        if let Some(tp) = &action.tool_pack_id {
            if !self.profile.allowed_tool_packs.contains(tp) {
                return Err(BrokerError::new("TOOL_PACK_NOT_ALLOWED", &format!("tool pack not allowed by profile: {}", tp)));
            }
        }
        let mut backend = QemuBackend::new(self.probe.clone());
        backend.execute(action, &self.profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(cap: &str) -> ActionEnvelope {
        ActionEnvelope {
            schema_version: 1, action_id: "act_test".into(), analysis_id: "an_test".into(), experiment_id: "exp_1".into(),
            capability: cap.into(), tool_pack_id: None,
            target_ref: TargetRef { kind: "sample".into(), artifact_key: "sample-001".into() },
            args: serde_json::json!({ "backend": "warp" }),
            constraints: ActionConstraints { timeout_ms: 30_000, max_memory_mb: 1024, max_output_bytes: 1_048_576, network: "none".into() },
            evidence_requirements: vec!["captureLimitations".into()],
        }
    }

    fn no_backend_probe() -> VmProbe {
        VmProbe { backend: "qemu".into(), qemu_available: false, qemu_path: None, whpx_acceleration: "unavailable".into(), guest_image_ready: false, guest_image_source: None, iso_source: None, reasons: vec!["test".into()], ready: false }
    }

    #[test]
    fn default_profile_is_offline() {
        let p = SandboxProfile::offline_default();
        assert_eq!(p.network, "none");
        assert_eq!(p.host_mounts, "none");
        assert!(!p.gpu_passthrough);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn dynamic_actions_fail_closed_without_vm() {
        let profile = SandboxProfile::offline_default();
        let mut broker = ExecutionBroker::with_probe(profile, no_backend_probe());
        let err = broker.dispatch(&action("render.capture")).unwrap_err();
        assert_eq!(err.code, "VM_BACKEND_UNAVAILABLE");
    }

    #[test]
    fn network_and_host_boundaries_are_blocked() {
        let mut profile = SandboxProfile::offline_default();
        profile.network = "bridge".into();
        assert_eq!(profile.validate().unwrap_err().code, "NETWORK_NOT_ALLOWED");
        let broker = ExecutionBroker::with_probe(SandboxProfile::offline_default(), no_backend_probe());
        assert!(matches!(broker.check_boundary(&BoundaryAction::EnableNetwork), BoundaryDecision::Blocked { .. }));
        assert!(matches!(broker.check_boundary(&BoundaryAction::MountHostDirectory { path: "C:/".into() }), BoundaryDecision::Blocked { .. }));
        assert_eq!(broker.check_boundary(&BoundaryAction::ExportArtifact { artifact_key: "a".into() }), BoundaryDecision::AllowedThroughSanitizer);
    }

    #[test]
    fn action_with_network_is_rejected() {
        let mut broker = ExecutionBroker::with_probe(SandboxProfile::offline_default(), no_backend_probe());
        let mut a = action("trace");
        a.constraints.network = "allowed".into();
        assert_eq!(broker.dispatch(&a).unwrap_err().code, "NETWORK_NOT_ALLOWED");
    }
}

//! Application state for the modern OmniRE Studio shell.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Child;
use std::sync::mpsc::Receiver;
use std::time::Instant;

use studio_core::assistant::AssistantReply;
use studio_core::broker::{SandboxProfile, VmProbe};
use studio_core::ir::{AnalysisIR, TrustDomain};
use studio_core::model::{LlamaCppGateway, ModelStatus};
use studio_core::model_deploy::ModelCandidate;
use studio_core::selfrepair::SelfRepairReport;
use studio_core::toolpack::ToolCatalog;
use studio_core::pipeline::RoleOutput;

use crate::app::navigation::{BehaviorFilter, BottomTab, EvidenceTab, Page, WbTab};
use crate::i18n::Lang;
use crate::services::runtime_service::{GuestCaptureMode, GuestJobResult};
use crate::settings::{GuestProvisioningStatus, ThemeDensity, ThemeMode, UiPreferences};

pub const PIPELINE_ROLE_IDS: [&str; 8] = ["planner", "static-analyst", "dynamic-analyst", "gui-render-mapper", "reviewer", "spec-writer", "testgen", "retriever"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoleStatus { Pending, Running, Done, Failed }

#[derive(Clone, Debug)]
pub struct RoleState {
    pub id: String,
    pub title: String,
    pub schema: String,
    pub independent: bool,
    pub status: RoleStatus,
    pub output: String,
    pub valid_json: Option<bool>,
    pub detail: String,
}

pub enum PipelineEvent {
    Progress { role: String, status: String, detail: String },
    Finished(Result<Vec<RoleOutput>, String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToastTone { Info, Success, Warning, Danger }

#[derive(Clone, Debug)]
pub struct Toast {
    pub message: String,
    pub tone: ToastTone,
    pub born: Instant,
    pub ttl_ms: u64,
}

#[derive(Clone, Debug)]
pub enum ConfirmAction {
    LaunchGuestCapture(GuestCaptureMode),
    ApproveModelEvidence(String),
}

#[derive(Clone, Debug)]
pub struct ConfirmDialog {
    pub title: String,
    pub body: String,
    pub confirm_label: String,
    pub cancel_label: String,
    pub danger: bool,
    pub born: Instant,
    pub action: ConfirmAction,
}

pub struct StudioApp {
    pub data_dir: PathBuf,
    pub prefs: UiPreferences,
    pub lang: Lang,
    pub guest_status: GuestProvisioningStatus,
    pub catalog: ToolCatalog,
    pub profile: SandboxProfile,
    pub model: LlamaCppGateway,
    pub model_status: ModelStatus,
    pub vm_probe: VmProbe,
    pub role_states: Vec<RoleState>,
    pub history: Vec<AnalysisIR>,
    pub current: Option<usize>,
    pub page: Page,
    pub path_input: String,
    pub status: String,
    pub selected_entity: Option<String>,
    pub selected_evidence: Option<usize>,
    pub selected_claim: Option<usize>,
    pub selected_unknown: Option<usize>,
    pub wb_tab: WbTab,
    pub wb_tree_query: String,
    pub wb_tree_groups: BTreeMap<String, bool>,
    pub wb_hover_region: Option<String>,
    pub wb_selected_region: Option<String>,
    pub wb_scroll_to_region: bool,
    pub disasm_preview: Option<serde_json::Value>,
    pub disasm_analysis_id: Option<String>,
    pub evidence_tab: EvidenceTab,
    pub evidence_query: String,
    pub evidence_trust_filter: Option<TrustDomain>,
    pub behavior_filter: BehaviorFilter,
    pub behavior_selected_node: Option<String>,
    pub behavior_show_edges: bool,
    pub bottom_tab: BottomTab,
    pub global_search_query: String,
    pub command_palette_open: bool,
    pub command_query: String,
    pub command_selected: usize,
    pub toast: Option<Toast>,
    pub confirm: Option<ConfirmDialog>,
    pub guest_capture_mode: GuestCaptureMode,
    pub guest_job_rx: Option<Receiver<GuestJobResult>>,
    pub guest_job_active: bool,
    pub guest_job_log: Vec<String>,
    pub guest_last_report: Option<serde_json::Value>,
    pub guest_last_image: Option<egui::ColorImage>,
    pub guest_last_tex: Option<egui::TextureHandle>,
    pub guest_last_mode: Option<GuestCaptureMode>,
    pub ghidra_job_rx: Option<Receiver<crate::services::ghidra_service::GhidraJobResult>>,
    pub ghidra_job_active: bool,
    pub ghidra_job_analysis_id: Option<String>,
    pub ghidra_exports: BTreeMap<String, crate::services::ghidra_service::GhidraExportView>,
    pub ghidra_loaded_for: Option<String>,
    pub ghidra_tool_result: Option<serde_json::Value>,
    pub ghidra_error: Option<String>,
    pub ghidra_last_elapsed_ms: Option<u64>,
    pub ghidra_out_dir: Option<PathBuf>,
    pub approved_model_evidence: BTreeSet<String>,
    pub docs_tab: usize,
    pub selected_role: Option<String>,
    pub plugin_paths: BTreeMap<String, Option<PathBuf>>,
    pub pipeline_rx: Option<Receiver<PipelineEvent>>,
    pub pipeline_active: bool,
    pub output_log: Vec<String>,
    pub llama_child: Option<Child>,
    pub last_probe: Instant,
    pub smoke_start: Instant,
    pub smoke_ms: Option<u64>,
    pub deployment_gate: bool,
    pub deployment_candidates: Vec<ModelCandidate>,
    pub deployment_selected: Vec<String>,
    pub repair_rx: Option<Receiver<Result<SelfRepairReport, String>>>,
    pub repair_active: bool,
    pub repair_summary: Option<String>,
    pub chat_input: String,
    pub chat_log: Vec<(String, String)>,
    pub chat_rx: Option<Receiver<Result<AssistantReply, String>>>,
    pub chat_active: bool,
    pub guest_sample: Option<serde_json::Value>,
    pub guest_sample_image: Option<egui::ColorImage>,
    pub guest_sample_tex: Option<egui::TextureHandle>,
    pub applied_theme: Option<ThemeMode>,
    pub applied_density: Option<ThemeDensity>,
    pub viewport_width: f32,
    pub last_panel_height: f32,
}


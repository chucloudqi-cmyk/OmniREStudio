use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Align2, Color32, FontId, Pos2, Rect, RichText, Stroke, Vec2};
use studio_core::analysis::{analyze_target, AnalysisRequest};
use studio_core::broker::{probe_qemu, ActionConstraints, ActionEnvelope, ExecutionBroker, SandboxProfile, TargetRef, VmProbe};
use studio_core::ir::{AnalysisIR, ClaimState, Entity, Relation, TrustDomain};
use studio_core::model::{default_roles, LlamaCppGateway, ModelRole, ModelStatus};
use studio_core::pipeline::{run_model_pipeline, RoleOutput};
use studio_core::testrun::run_static_test_suite;
use studio_core::dossier::run_static_dossier;
use studio_core::knowledge::{kb_stats, load_kb};
use studio_core::model_deploy::{deploy_models, find_models_dir, load_deployment, scan_model_candidates, selected_model_path, ModelCandidate};
use studio_core::assistant::{ask_workstation_assistant, AssistantReply};
use studio_core::selfrepair::{run_self_repair, SelfRepairReport};
use studio_core::toolpack::{find_plugin_executable, validate_tool_pack, ToolCatalog};
use studio_core::{PRODUCT, VERSION};

use crate::file_dialog::pick_local_file;
use crate::i18n::{tr, Lang};
use crate::settings::{mirror_report_to_pref_dir, probe_guest_provisioning, CheckState, GuestProvisioningStatus, GuestTransportPref, ThemeDensity, UiPreferences};

#[path = "ui_surface.rs"]
mod ui_surface;
use ui_surface::*;

pub const C_BG: Color32 = Color32::from_rgb(6, 10, 17);
pub const C_TOP: Color32 = Color32::from_rgb(11, 18, 30);
pub const C_SIDE: Color32 = Color32::from_rgb(9, 15, 25);
pub const C_PANEL: Color32 = Color32::from_rgb(14, 22, 36);
pub const C_CARD: Color32 = Color32::from_rgb(19, 30, 50);
pub const C_CARD2: Color32 = Color32::from_rgb(27, 42, 68);
pub const C_INPUT: Color32 = Color32::from_rgb(12, 20, 34);
pub const C_BORDER: Color32 = Color32::from_rgb(46, 64, 94);
pub const C_TEXT: Color32 = Color32::from_rgb(242, 247, 253);
pub const C_MUTED: Color32 = Color32::from_rgb(164, 179, 202);
pub const C_DIM: Color32 = Color32::from_rgb(120, 137, 162);
pub const C_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
pub const C_CYAN: Color32 = Color32::from_rgb(34, 211, 238);
pub const C_GREEN: Color32 = Color32::from_rgb(52, 211, 153);
pub const C_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const C_RED: Color32 = Color32::from_rgb(248, 113, 113);
pub const C_PURPLE: Color32 = Color32::from_rgb(167, 139, 250);
pub const C_TEAL: Color32 = Color32::from_rgb(45, 212, 191);

fn claim_color(s: &ClaimState) -> Color32 {
    match s {
        ClaimState::Confirmed => C_GREEN,
        ClaimState::Detected => C_BLUE,
        ClaimState::Observed => C_TEAL,
        ClaimState::Contradicted => C_RED,
        ClaimState::Unverified => C_MUTED,
        ClaimState::NotObserved => C_AMBER,
    }
}

fn kind_color(kind: &str) -> Color32 {
    match kind {
        "sample" => C_CYAN,
        "module" => C_GREEN,
        "file" => Color32::from_rgb(96, 165, 250),
        "library" => C_PURPLE,
        "section" => C_DIM,
        "route" | "endpoint" => C_TEAL,
        "ipc-channel" | "registry-ref" => C_AMBER,
        "string" => Color32::from_rgb(125, 180, 220),
        "import" => C_MUTED,
        _ => C_BLUE,
    }
}

fn clock() -> String {
    let iso = studio_core::util::now_iso();
    iso.get(11..19).unwrap_or("--:--:--").to_string()
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(v) = env::var("OMNI_STUDIO_DATA_DIR") { if !v.trim().is_empty() { return PathBuf::from(v); } }
    if let Ok(exe) = env::current_exe() { if let Some(d) = exe.parent() { return d.join("data"); } }
    PathBuf::from("data")
}

pub fn runtime_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(v) = env::var("OMNI_STUDIO_RUNTIME_DIR") { if !v.trim().is_empty() { roots.push(PathBuf::from(v)); } }
    if let Ok(exe) = env::current_exe() {
        if let Some(d) = exe.parent() {
            roots.push(d.join("runtime"));
            roots.push(d.to_path_buf());
            if let Some(p) = d.parent() { roots.push(p.join("runtime")); }
            roots.push(d.join("..").join("..").join("dist").join("OmniREStudio_final").join("runtime"));
        }
    }
    roots.push(PathBuf::from("runtime"));
    roots.push(PathBuf::from("dist").join("OmniREStudio").join("runtime"));
    roots.push(PathBuf::from("dist").join("OmniREStudio_final").join("runtime"));
    roots
}

pub fn find_llama_server() -> Option<PathBuf> {
    for root in runtime_roots() {
        for rel in ["llama/llama-server.exe", "llama-server.exe"] {
            let p = root.join(rel);
            if p.is_file() { return Some(p); }
        }
    }
    None
}

pub fn find_gguf_model() -> Option<PathBuf> {
    for root in runtime_roots() {
        for sub in ["models", "llama", "downloads", ""] {
            let d = if sub.is_empty() { root.clone() } else { root.join(sub) };
            if let Ok(rd) = fs::read_dir(&d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.extension().and_then(|x| x.to_str()).map(|x| x.eq_ignore_ascii_case("gguf")).unwrap_or(false) && p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

fn local_endpoint_port() -> u16 {
    env::var("OMNI_LLAMA_ENDPOINT").ok().and_then(|ep| ep.rsplit(':').next().and_then(|p| p.trim_matches('/').parse::<u16>().ok())).unwrap_or(8080)
}

fn maybe_autostart_llama(data_dir: &Path) -> Option<Child> {
    if env::var("OMNI_STUDIO_NO_AUTOSTART").ok().as_deref() == Some("1") { return None; }
    let gateway = LlamaCppGateway::default_local();
    if gateway.status().reachable { return None; }
    let deployed_model = find_models_dir().and_then(|d| selected_model_path(data_dir, &d));
    let server = find_llama_server()?;
    let model = deployed_model.or_else(find_gguf_model)?;
    let logs = data_dir.join("logs");
    let sandbox = data_dir.join("model-sandbox");
    let sandbox_tmp = sandbox.join("tmp");
    let _ = fs::create_dir_all(&logs);
    let _ = fs::create_dir_all(&sandbox_tmp);
    let log = fs::File::create(logs.join("llama-server.log")).ok()?;
    let log2 = log.try_clone().ok()?;
    let port = local_endpoint_port().to_string();
    let mut cmd = Command::new(&server);
    cmd.arg("-m").arg(&model)
        .args(["--host", "127.0.0.1", "--port", &port, "-c", "4096", "-t", "6", "-ngl", "0", "--no-webui", "-np", "1"])
        .current_dir(&sandbox)
        .env_clear();
    // Process-level isolation: cleared environment (no API keys/tokens inherited), sandbox cwd/temp, loopback only, no tools, no web UI.
    let sysroot = env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    cmd.env("SystemRoot", &sysroot)
        .env("WINDIR", &sysroot)
        .env("PATH", format!("{}\\System32;{}", sysroot, sysroot))
        .env("TEMP", &sandbox_tmp).env("TMP", &sandbox_tmp)
        .env("HOME", &sandbox).env("USERPROFILE", &sandbox)
        .env("LOCALAPPDATA", &sandbox_tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log2));
    cmd.spawn().ok()
}

pub const PIPELINE_ROLE_IDS: [&str; 8] = ["planner", "static-analyst", "dynamic-analyst", "gui-render-mapper", "reviewer", "spec-writer", "testgen", "retriever"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View { Dashboard, Workbench, Behavior, Pipeline, Render, Evidence, ToolPacks, Runtime, Docs, Settings }

#[derive(Clone, Copy, PartialEq, Eq)]
enum DashTab { Claims, Entities, Preview }
#[derive(Clone, Copy, PartialEq, Eq)]
enum WbCenterTab { Preview, Hex, Strings, Disassembly, Mapped }
#[derive(Clone, Copy, PartialEq, Eq)]
enum WbRightTab { Graph, Imports, Evidence, UiSurface }
#[derive(Clone, Copy, PartialEq, Eq)]
enum DocsTab { Overview, Status, Report, IrJson, BuildInfo }

#[derive(Clone, Copy, PartialEq, Eq)]
enum RoleStatus { Pending, Running, Done, Failed }

#[derive(Clone)]
struct RoleState {
    id: String,
    title: String,
    schema: String,
    independent: bool,
    status: RoleStatus,
    output: String,
    valid_json: Option<bool>,
    detail: String,
}

enum PipelineEvent {
    Progress { role: String, status: String, detail: String },
    Finished(Result<Vec<RoleOutput>, String>),
}

struct StudioApp {
    data_dir: PathBuf,
    prefs: UiPreferences,
    lang: Lang,
    guest_status: GuestProvisioningStatus,
    catalog: ToolCatalog,
    profile: SandboxProfile,
    model: LlamaCppGateway,
    model_status: ModelStatus,
    vm_probe: VmProbe,
    roles: Vec<ModelRole>,
    role_states: Vec<RoleState>,
    history: Vec<AnalysisIR>,
    current: Option<usize>,
    view: View,
    path_input: String,
    status: String,
    selected_entity: Option<String>,
    selected_evidence: Option<usize>,
    selected_claim: Option<usize>,
    dash_tab: DashTab,
    wb_center_tab: WbCenterTab,
    wb_right_tab: WbRightTab,
    wb_hover_region: Option<String>,
    wb_selected_region: Option<String>,
    wb_scroll_to_region: bool,
    docs_tab: DocsTab,
    plugin_paths: BTreeMap<String, Option<PathBuf>>,
    pipeline_rx: Option<Receiver<PipelineEvent>>,
    pipeline_active: bool,
    output_log: Vec<String>,
    llama_child: Option<Child>,
    last_probe: Instant,
    smoke_start: Instant,
    smoke_ms: Option<u64>,
    #[allow(dead_code)]
    render_calibration_note: String,
    disasm_preview: Option<serde_json::Value>,
    disasm_analysis_id: Option<String>,
    pipeline_selected_role: Option<String>,
    viewport_diag: bool,
    deployment_gate: bool,
    deployment_candidates: Vec<ModelCandidate>,
    deployment_selected: Vec<String>,
    repair_rx: Option<Receiver<Result<SelfRepairReport, String>>>,
    repair_active: bool,
    repair_summary: Option<String>,
    chat_input: String,
    chat_log: Vec<(String, String)>,
    chat_rx: Option<Receiver<Result<AssistantReply, String>>>,
    chat_active: bool,
    guest_sample: Option<serde_json::Value>,
    guest_sample_image: Option<egui::ColorImage>,
    guest_sample_tex: Option<egui::TextureHandle>,
}

fn fmt_rect(v: &serde_json::Value) -> String {
    let nums: Vec<String> = v.as_array().map(|a| a.iter().filter_map(|x| x.as_i64()).map(|n| n.to_string()).collect()).unwrap_or_default();
    format!("[{}]", nums.join(","))
}

fn load_guest_sample(data_dir: &Path) -> (Option<serde_json::Value>, Option<egui::ColorImage>) {
    let rp = data_dir.join("guest-sample-loop").join("sample-loop-report.json");
    let Ok(txt) = fs::read_to_string(&rp) else { return (None, None); };
    let Ok(rep) = serde_json::from_str::<serde_json::Value>(&txt) else { return (None, None); };
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(p) = rep.pointer("/capture/path").and_then(|v| v.as_str()) { candidates.push(PathBuf::from(p)); }
    candidates.push(data_dir.join("guest-sample-loop").join("sample-capture.png"));
    candidates.push(data_dir.join("guest-sample-loop").join("sample-capture.bmp"));
    let img = candidates.iter().find_map(|p| fs::read(p).ok()).and_then(|bytes| {
        image::load_from_memory(&bytes).ok().map(|im| {
            let rgba = im.to_rgba8();
            let (w, h) = rgba.dimensions();
            egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw())
        })
    });
    (Some(rep), img)
}

fn read_runtime_doc(rel: &str, fallback: &str) -> String {
    let mut bases: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() { bases.push(cwd); }
    if let Ok(exe) = std::env::current_exe() { if let Some(dir) = exe.parent() { bases.push(dir.to_path_buf()); } }
    for base in bases { if let Ok(text) = fs::read_to_string(base.join(rel)) { return text; } }
    fallback.to_string()
}

fn density_style_spacing(style: &mut egui::Style, density: ThemeDensity) {
    match density {
        ThemeDensity::Comfortable => {
            style.spacing.item_spacing = egui::vec2(8.0, 7.0);
            style.spacing.button_padding = egui::vec2(10.0, 6.0);
        }
        ThemeDensity::Compact => {
            style.spacing.item_spacing = egui::vec2(5.0, 4.0);
            style.spacing.button_padding = egui::vec2(7.0, 4.0);
        }
    }
}

fn apply_density(ctx: &egui::Context, density: ThemeDensity) {
    let mut style = (*ctx.style()).clone();
    density_style_spacing(&mut style, density);
    ctx.set_style(style);
}

fn install_fonts_and_style(ctx: &egui::Context, density: ThemeDensity) {
    let mut fonts = egui::FontDefinitions::default();
    // egui built-in fonts have no CJK glyphs: load a system CJK font as fallback so Chinese labels never render as tofu.
    for candidate in [
        "C:/Windows/Fonts/msyh.ttc",
        "C:/Windows/Fonts/msyhbd.ttc",
        "C:/Windows/Fonts/simhei.ttf",
        "C:/Windows/Fonts/simsun.ttc",
        "C:/Windows/Fonts/msjh.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    ] {
        if let Ok(bytes) = fs::read(candidate) {
            fonts.font_data.insert("cjk".to_owned(), egui::FontData::from_owned(bytes));
            if let Some(f) = fonts.families.get_mut(&egui::FontFamily::Proportional) { f.push("cjk".to_owned()); }
            if let Some(f) = fonts.families.get_mut(&egui::FontFamily::Monospace) { f.push("cjk".to_owned()); }
            break;
        }
    }
    if let Ok(bytes) = fs::read("C:/Windows/Fonts/segoeui.ttf") {
        fonts.font_data.insert("segoe".to_owned(), egui::FontData::from_owned(bytes));
        if let Some(f) = fonts.families.get_mut(&egui::FontFamily::Proportional) { f.insert(0, "segoe".to_owned()); }
    }
    if let Ok(bytes) = fs::read("C:/Windows/Fonts/consola.ttf") {
        fonts.font_data.insert("consolas".to_owned(), egui::FontData::from_owned(bytes));
        if let Some(f) = fonts.families.get_mut(&egui::FontFamily::Monospace) { f.insert(0, "consolas".to_owned()); }
    }
    ctx.set_fonts(fonts);
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = C_BG;
    visuals.window_fill = C_PANEL;
    visuals.extreme_bg_color = C_INPUT;
    visuals.faint_bg_color = C_CARD;
    visuals.override_text_color = Some(C_TEXT);
    visuals.selection.bg_fill = Color32::from_rgb(23, 58, 98);
    visuals.selection.stroke = Stroke::new(1.0_f32, C_BLUE);
    visuals.widgets.inactive.bg_fill = C_CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, C_BORDER);
    visuals.widgets.hovered.bg_fill = C_CARD2;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, C_BLUE);
    visuals.widgets.active.bg_fill = Color32::from_rgb(27, 54, 88);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, C_CYAN);
    ctx.set_visuals(visuals);
    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (egui::TextStyle::Heading, egui::FontId::proportional(22.0)),
        (egui::TextStyle::Body, egui::FontId::proportional(13.5)),
        (egui::TextStyle::Button, egui::FontId::proportional(12.5)),
        (egui::TextStyle::Small, egui::FontId::proportional(11.5)),
        (egui::TextStyle::Monospace, egui::FontId::monospace(12.5)),
    ].into_iter().collect();
    density_style_spacing(&mut style, density);
    ctx.set_style(style);
}

impl StudioApp {
    pub fn new(cc: &eframe::CreationContext<'_>, data_dir: PathBuf, plan: UiViewportPlan) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let prefs = UiPreferences::load(&data_dir);
        prefs.apply_to_env();
        let _ = prefs.save(&data_dir);
        let lang = prefs.language;
        install_fonts_and_style(&cc.egui_ctx, prefs.density);
        cc.egui_ctx.set_zoom_factor(plan.zoom);
        let catalog = ToolCatalog::builtin().unwrap_or_else(|_| ToolCatalog::default());
        let profile = SandboxProfile::offline_default();
        let vm_probe = probe_qemu();
        let guest_status = probe_guest_provisioning(&data_dir);
        let models_dir = find_models_dir();
        let deployment_candidates = models_dir.as_deref().map(scan_model_candidates).unwrap_or_default();
        if load_deployment(&data_dir).is_none() && env::var("OMNI_STUDIO_AUTO_DEPLOY").ok().as_deref() == Some("1") {
            if let Some(md) = &models_dir {
                let keep: Vec<String> = deployment_candidates.iter().filter(|c| c.recommended).map(|c| c.file_name.clone()).take(2).collect();
                if !keep.is_empty() { let _ = deploy_models(&data_dir, md, &keep); }
            }
        }
        let deployment_gate = load_deployment(&data_dir).is_none() && !deployment_candidates.is_empty();
        let deployment_selected: Vec<String> = deployment_candidates.iter().filter(|c| c.recommended).map(|c| c.file_name.clone()).take(2).collect();
        let llama_child = if deployment_gate { None } else { maybe_autostart_llama(&data_dir) };
        let model = LlamaCppGateway::default_local();
        let model_status = model.status();
        let roles = default_roles();
        let role_states: Vec<RoleState> = roles.iter().map(|r| RoleState {
            id: r.id.clone(), title: r.title.clone(), schema: r.output_schema.clone(), independent: r.independent_context,
            status: RoleStatus::Pending, output: String::new(), valid_json: None, detail: String::new(),
        }).collect();
        let mut history = Vec::new();
        if let Ok(entries) = fs::read_dir(data_dir.join("sessions")) {
            let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
            dirs.sort();
            for d in dirs {
                if let Ok(text) = fs::read_to_string(d.join("analysis-ir.json")) {
                    if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&text) { history.push(ir); }
                }
            }
        }
        let current = if history.is_empty() { None } else { Some(history.len() - 1) };
        let (guest_sample, guest_sample_image) = load_guest_sample(&data_dir);
        let mut plugin_paths = BTreeMap::new();
        for p in &catalog.packs { if p.distribution_class == studio_core::toolpack::DistributionClass::BundledOpenSource { plugin_paths.insert(p.tool_pack_id.clone(), find_plugin_executable(p, &[])); } }
        let smoke_ms = env::var("OMNI_STUDIO_SMOKE_MS").ok().and_then(|v| v.parse::<u64>().ok());
        let path_input = env::var("OMNI_STUDIO_SAMPLE").unwrap_or_default();
        let start_view = match env::var("OMNI_STUDIO_START_VIEW").ok().as_deref() {
            Some("workbench") => View::Workbench, Some("behavior") => View::Behavior, Some("pipeline") => View::Pipeline, Some("render") => View::Render, Some("evidence") => View::Evidence, Some("toolpacks") => View::ToolPacks, Some("runtime") => View::Runtime, Some("docs") => View::Docs, Some("settings") => View::Settings, _ => View::Dashboard,
        };
        let mut app = Self {
            data_dir, prefs, lang, guest_status, catalog, profile, model, model_status, vm_probe, roles, role_states, history, current,
            view: start_view, path_input,
            status: tr(lang, "status.ready_line").to_string(),
            selected_entity: None, selected_evidence: None, selected_claim: None,
            dash_tab: DashTab::Claims, wb_center_tab: WbCenterTab::Preview, wb_right_tab: WbRightTab::Graph, wb_hover_region: None, wb_selected_region: None, wb_scroll_to_region: false,
            docs_tab: DocsTab::Overview, plugin_paths, pipeline_rx: None, pipeline_active: false,
            output_log: Vec::new(), llama_child, last_probe: Instant::now(),
            smoke_start: Instant::now(), smoke_ms,
            render_calibration_note: "RenderFrame capture is not available until the isolated Windows guest + render-capture adapter are ready.".into(),
            disasm_preview: None, disasm_analysis_id: None, pipeline_selected_role: None, viewport_diag: false,
            deployment_gate, deployment_candidates, deployment_selected,
            repair_rx: None, repair_active: false, repair_summary: None,
            chat_input: String::new(), chat_log: Vec::new(), chat_rx: None, chat_active: false,
            guest_sample, guest_sample_image, guest_sample_tex: None,
        };
        app.append_log("GUI started · egui native shell · offline policy loaded");
        app.append_log(format!("Tool packs: {} manifests · {} adapter executables found", app.catalog.packs.len(), app.plugin_paths.values().filter(|v| v.is_some()).count()));
        app.append_log("Dynamic execution: fail-closed until QEMU guest image + WHPX are available");
        if let Some(ir) = app.current_ir().cloned() { app.sync_roles_from_ir(&ir); }
        let initial_ir = app.current_ir().cloned();
        if let Some(ir) = initial_ir {
            let is_binary = matches!(ir.sample.format.as_str(), "pe" | "elf" | "macho" | "binary" | "native");
            if is_binary && has_ui_surface_profile(&ir) {
                app.wb_center_tab = WbCenterTab::Mapped;
                app.wb_right_tab = WbRightTab::UiSurface;
            } else if is_binary {
                app.wb_center_tab = WbCenterTab::Hex;
            }
        }
        app
    }

    fn sync_roles_from_ir(&mut self, ir: &AnalysisIR) {
        for r in &mut self.role_states {
            if !PIPELINE_ROLE_IDS.contains(&r.id.as_str()) { continue; }
            let kind = format!("model-role:{}", r.id);
            if let Some(ev) = ir.evidence.iter().rev().find(|e| e.kind == kind) {
                r.status = RoleStatus::Done;
                r.valid_json = Some(ev.summary.contains("validJson=true"));
                r.output = ev.summary.split_once(":: ").map(|(_, x)| x.trim().to_string()).unwrap_or_else(|| ev.summary.clone());
                r.detail = "stored ModelInferred evidence".into();
            } else {
                r.status = RoleStatus::Pending; r.output.clear(); r.valid_json = None; r.detail.clear();
            }
        }
    }

    fn start_self_repair(&mut self) {
        if self.repair_active { return; }
        self.repair_active = true;
        self.repair_summary = Some("running diagnostics + safe workstation repairs (model advisory)…".into());
        let (tx, rx) = mpsc::channel();
        self.repair_rx = Some(rx);
        let data_dir = self.data_dir.clone();
        let endpoint = self.model.endpoint.clone();
        std::thread::spawn(move || {
            let gw = LlamaCppGateway::new(endpoint);
            let res = run_self_repair(&data_dir, true, true, &gw);
            let _ = tx.send(res);
        });
    }

    fn poll_repair(&mut self) {
        let mut done: Option<Result<SelfRepairReport, String>> = None;
        if let Some(rx) = &self.repair_rx { if let Ok(res) = rx.try_recv() { done = Some(res); } }
        if let Some(res) = done {
            self.repair_rx = None; self.repair_active = false;
            match res {
                Ok(rep) => {
                    let issues = rep.diagnostics.iter().filter(|d| !d.ok).count();
                    let applied = rep.repairs.iter().filter(|r| r.applied).count();
                    let msg = format!("Self-repair [{}]: issues={} · repairsApplied={} · modelAdvisory={}", rep.overall, issues, applied, if rep.model_advisory.is_some() { "yes" } else { "no" });
                    self.repair_summary = Some(msg.clone());
                    self.append_log(msg);
                    self.status = format!("Self-repair complete · overall={}", rep.overall);
                }
                Err(e) => { let msg = format!("Self-repair failed: {}", e); self.repair_summary = Some(msg.clone()); self.append_log(msg); }
            }
        }
    }

    fn send_chat(&mut self) {
        if self.chat_active { return; }
        let prompt = self.chat_input.trim().to_string();
        if prompt.is_empty() { return; }
        self.chat_log.push(("user".into(), prompt.clone()));
        self.chat_input.clear();
        self.chat_active = true;
        let (tx, rx) = mpsc::channel();
        self.chat_rx = Some(rx);
        let data_dir = self.data_dir.clone();
        let endpoint = self.model.endpoint.clone();
        let allow_web = !self.prefs.no_web;
        std::thread::spawn(move || {
            let gw = LlamaCppGateway::new(endpoint);
            let res = ask_workstation_assistant(&data_dir, &gw, &prompt, allow_web);
            let _ = tx.send(res);
        });
    }

    fn poll_chat(&mut self) {
        let mut done: Option<Result<AssistantReply, String>> = None;
        if let Some(rx) = &self.chat_rx { if let Ok(res) = rx.try_recv() { done = Some(res); } }
        if let Some(res) = done {
            self.chat_rx = None; self.chat_active = false;
            match res {
                Ok(rep) => {
                    self.chat_log.push(("assistant".into(), rep.answer.clone()));
                    if self.chat_log.len() > 40 { let n = self.chat_log.len() - 40; self.chat_log.drain(0..n); }
                    let msg = format!("Assistant reply · boundary={} usedNetwork={} sources={} · {}", rep.boundary_detected, rep.used_network, rep.sources.len(), rep.policy_note);
                    self.append_log(msg);
                }
                Err(e) => { self.chat_log.push(("assistant".into(), format!("(assistant unavailable: {})", e))); self.append_log(format!("Assistant error: {}", e)); }
            }
        }
    }

    fn page_deployment_gate(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(12.0);
            badge(ui, "PRE-WORKSTATION DEPLOYMENT GATE", C_CYAN);
            ui.label(RichText::new("Model Selection & Isolation").color(C_TEXT).size(26.0).strong());
            ui.label(RichText::new("Select 1-2 local GGUF models to enter the workstation - no external API, no model login, offline by default").color(C_MUTED).size(12.6));
        });
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                badge(ui, "LOCAL GGUF ONLY", C_GREEN);
                badge(ui, "NO API / NO LOGIN", C_CYAN);
                badge(ui, "NO TELEMETRY", C_CYAN);
                badge(ui, "HOST PROBE TRANSIENT · ZEROIZED", C_PURPLE);
            });
            ui.add_space(4.0);
            ui.label(RichText::new("Flow: 1) transiently read host CPU/RAM/free disk to assess model fit (in memory only, overwritten/zeroized immediately, no config/cache written) -> 2) confirm 1-2 models -> 3) automatically delete unselected managed models -> 4) create a redacted deployment config and enter the workstation. Models run in an isolated sandbox process (cleared environment, separate cwd, loopback only, no tools/web UI).").color(C_MUTED).size(11.2));
        });
        ui.add_space(8.0);
        let candidates = self.deployment_candidates.clone();
        if candidates.is_empty() {
            ui.label(RichText::new("No GGUF models found in runtime/models. Place a GGUF model file in the managed models directory or set OMNI_MODELS_DIR, then restart.").color(C_AMBER).size(12.0));
        } else {
            ui.horizontal_wrapped(|ui| {
                for c in &candidates {
                    let selected = self.deployment_selected.contains(&c.file_name);
                    let _resp = egui::Frame::none().fill(if selected { Color32::from_rgb(20, 44, 74) } else { C_CARD }).stroke(Stroke::new(if selected { 1.6 } else { 1.0_f32 }, if selected { C_CYAN } else { C_BORDER })).rounding(egui::Rounding::same(8.0)).inner_margin(egui::Margin::same(12.0)).show(ui, |ui| {
                        ui.set_min_size(Vec2::new(330.0, 148.0));
                        ui.set_max_width(360.0);
                        ui.horizontal(|ui| { ui.label(RichText::new(truncate_chars(&c.file_name, 34)).color(C_TEXT).size(13.0).strong()); if c.recommended { badge(ui, "RECOMMENDED", C_CYAN); } });
                        ui.label(RichText::new(format!("{:.1} MB · quant {} · estimated RAM {} MB", c.size_mb, c.quant_hint, c.ram_estimate_mb)).color(C_MUTED).size(10.8));
                        ui.horizontal_wrapped(|ui| {
                            badge(ui, if c.gguf_magic { "GGUF MAGIC OK" } else { "INVALID GGUF" }, if c.gguf_magic { C_GREEN } else { C_RED });
                            badge(ui, if c.compatible { "COMPATIBLE" } else { "RAM MARGIN LOW" }, if c.compatible { C_GREEN } else { C_AMBER });
                        });
                        ui.add_space(6.0);
                        if selected { if ghost_button(ui, "✓ Selected — click to deselect") { self.deployment_selected.retain(|x| x != &c.file_name); } }
                        else if primary_button(ui, "Select model") {
                            if self.deployment_selected.len() >= 2 { self.status = "Keep at most 2 models; deselect one first.".into(); }
                            else { self.deployment_selected.push(c.file_name.clone()); }
                        }
                    });
                }
            });
            ui.add_space(8.0);
            card_frame().show(ui, |ui| {
                ui.horizontal(|ui| {
                    let n = self.deployment_selected.len();
                    badge(ui, &format!("SELECTED {}/2", n), if (1..=2).contains(&n) { C_GREEN } else { C_AMBER });
                    ui.label(RichText::new(format!("{} candidate model(s) in managed directory", candidates.len())).color(C_MUTED).size(11.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let can = (1..=2).contains(&n) && self.deployment_selected.iter().all(|k| candidates.iter().any(|c| c.file_name == *k && c.gguf_magic));
                        if ui.add_enabled(can, egui::Button::new(RichText::new("Confirm · Delete Unselected · Enter Workstation").color(C_TEXT).size(12.4).strong()).fill(if can { C_BLUE } else { Color32::from_rgb(35, 48, 72) })).clicked() {
                            if let Some(md) = find_models_dir() {
                                match deploy_models(&self.data_dir, &md, &self.deployment_selected) {
                                    Ok(dep) => {
                                        self.deployment_gate = false;
                                        self.deployment_candidates = scan_model_candidates(&md);
                                        self.append_log(format!("Model deployment confirmed · kept {} model(s) [{}] · unselected deleted · host probe zeroized · no host profile persisted", dep.selected.len(), dep.selected.iter().map(|s| s.file_name.clone()).collect::<Vec<_>>().join(", ")));
                                        self.llama_child = maybe_autostart_llama(&self.data_dir);
                                        self.refresh_runtime();
                                    }
                                    Err(e) => { self.status = format!("Model deployment failed: {}", e); self.append_log(self.status.clone()); }
                                }
                            } else { self.status = "Managed models directory not found.".into(); }
                        }
                    });
                });
                ui.label(RichText::new("After confirmation: unselected GGUF files in the managed models directory are deleted; only 1-2 selected models remain; transient host-probe cache is zeroized (hostProfilePersisted=false).").color(C_DIM).size(10.6));
                if !self.status.is_empty() && self.status != "Ready" { ui.label(RichText::new(&self.status).color(C_AMBER).size(10.8)); }
            });
        }
    }

    fn ensure_guest_sample_tex(&mut self, ctx: &egui::Context) -> Option<egui::TextureId> {
        if self.guest_sample_tex.is_none() {
            if let Some(img) = &self.guest_sample_image {
                let tex = ctx.load_texture("guest-sample-capture", img.clone(), egui::TextureOptions::LINEAR);
                self.guest_sample_tex = Some(tex);
            }
        }
        self.guest_sample_tex.as_ref().map(|t| t.id())
    }

    fn guest_sample_report(&self) -> Option<serde_json::Value> { self.guest_sample.clone() }

    fn page_guest_sample_card(&mut self, ui: &mut egui::Ui) {
        let Some(rep) = self.guest_sample_report() else { return; };
        let tex = self.ensure_guest_sample_tex(ui.ctx());
        let status = rep.get("status").and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
        let sample_file = rep.get("sampleFile").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| rep.get("sampleCommand").and_then(|v| v.as_str()).unwrap_or("sample").to_string());
        let injection = rep.get("injection").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let launched_name = rep.get("launchedName").and_then(|v| v.as_str()).unwrap_or("-").to_string();
        let launched_pid = rep.get("launchedPid").and_then(|v| v.as_u64()).map(|v| v.to_string()).unwrap_or_else(|| "?".into());
        let new_count = rep.get("newProcesses").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let win_count = rep.get("sampleWindows").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
        let top_win = rep.get("sampleWindows").and_then(|v| v.as_array()).and_then(|a| a.iter().find(|w| w.get("visible").and_then(|x| x.as_bool()).unwrap_or(false)).or_else(|| a.first())).map(|w| {
            format!("{} · class {} · rect {}", { let t = w.get("title").and_then(|x| x.as_str()).unwrap_or(""); if t.is_empty() { "(untitled)" } else { t } }, w.get("class").and_then(|x| x.as_str()).unwrap_or(""), fmt_rect(w.get("rect").unwrap_or(&serde_json::Value::Null)))
        }).unwrap_or_else(|| "(none)".into());
        let capture = rep.get("capture").cloned().unwrap_or(serde_json::Value::Null);
        let cw = capture.get("width").and_then(|v| v.as_u64()).unwrap_or(16).max(1) as f32;
        let ch = capture.get("height").and_then(|v| v.as_u64()).unwrap_or(10).max(1) as f32;
        let mut open_render = false;
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_caption(ui, tr(self.lang, "dash.guest_sample"));
                badge(ui, if status == "captured" { "CAPTURED" } else { "PARTIAL" }, if status == "captured" { C_GREEN } else { C_AMBER });
                badge(ui, "WINDOWS GUEST · WHPX", C_CYAN);
                badge(ui, "Win32 GDI", C_PURPLE);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ghost_button(ui, tr(self.lang, "dash.open_render")) { open_render = true; }
                });
            });
            ui.add_space(4.0);
            ui.horizontal_top(|ui| {
                if let Some(id) = tex {
                    let tw = 330.0f32; let th = (tw * ch / cw).clamp(140.0, 260.0);
                    ui.add(egui::Image::new(egui::load::SizedTexture::new(id, Vec2::new(tw, th))));
                    ui.add_space(8.0);
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new(format!("Target: {}  ·  injection: {}", sample_file, truncate_chars(&injection, 46))).color(C_TEXT).size(12.0).strong());
                    ui.label(RichText::new(format!("Process: {} · pid {} · new processes {} · sample windows {}", launched_name, launched_pid, new_count, win_count)).color(C_CYAN).size(11.2).monospace());
                    ui.label(RichText::new(format!("Top window: {}", top_win)).color(C_MUTED).size(11.0));
                    if !capture.is_null() {
                        ui.label(RichText::new(format!("Capture: {} {}×{} · {} bytes · sha256 {}…", capture.get("format").and_then(|v| v.as_str()).unwrap_or("?"), capture.get("width").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("height").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("sha256").and_then(|v| v.as_str()).unwrap_or("").chars().take(16).collect::<String>())).color(C_MUTED).size(10.8).monospace());
                    }
                    ui.label(RichText::new("Real process/window inventory and Win32 GDI frame (GDI only coverage) returned from the isolated Windows Guest via guest agent. No host screen capture; L2 D3D11 / L3 D2D pipeline traces are separate host-local Frida passes.").color(C_DIM).size(10.2));
                    if let Some(sha) = rep.get("sampleSha256").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) { ui.label(RichText::new(format!("Sample SHA-256: {}", sha)).color(C_DIM).size(10.0).monospace()); }
                });
            });
        });
        if open_render { self.view = View::Render; }
    }

    fn page_guest_render_capture(&mut self, ui: &mut egui::Ui) {
        let Some(rep) = self.guest_sample_report() else { return; };
        let tex = self.ensure_guest_sample_tex(ui.ctx());
        let capture = rep.get("capture").cloned().unwrap_or(serde_json::Value::Null);
        if capture.is_null() { return; }
        let launched_name = rep.get("launchedName").and_then(|v| v.as_str()).unwrap_or("-").to_string();
        let launched_pid = rep.get("launchedPid").and_then(|v| v.as_u64()).map(|v| v.to_string()).unwrap_or_else(|| "?".into());
        let sample_file = rep.get("sampleFile").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string()).unwrap_or_else(|| rep.get("sampleCommand").and_then(|v| v.as_str()).unwrap_or("sample").to_string());
        let cw = capture.get("width").and_then(|v| v.as_u64()).unwrap_or(16).max(1) as f32;
        let ch = capture.get("height").and_then(|v| v.as_u64()).unwrap_or(10).max(1) as f32;
        let windows = rep.get("sampleWindows").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_caption(ui, tr(self.lang, "dash.capture_frame"));
                badge(ui, if rep.get("status").and_then(|v| v.as_str()) == Some("captured") { "REAL GUEST CAPTURE" } else { "PARTIAL" }, C_GREEN);
                badge(ui, &format!("{} {}×{}", capture.get("format").and_then(|v| v.as_str()).unwrap_or("?"), capture.get("width").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("height").and_then(|v| v.as_u64()).unwrap_or(0)), C_CYAN);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new("guest pixels · not DWM/D3D11 swapchain · no host capture").color(C_DIM).size(10.2)); });
            });
            ui.add_space(4.0);
            ui.horizontal_top(|ui| {
                if let Some(id) = tex {
                    let tw = 460.0f32; let th = (tw * ch / cw).clamp(180.0, 360.0);
                    ui.add(egui::Image::new(egui::load::SizedTexture::new(id, Vec2::new(tw, th))));
                    ui.add_space(10.0);
                }
                ui.vertical(|ui| {
                    ui.label(RichText::new(format!("Sample: {}", sample_file)).color(C_TEXT).size(12.4).strong());
                    ui.label(RichText::new(format!("Process: {} pid {}", launched_name, launched_pid)).color(C_CYAN).size(11.2).monospace());
                    ui.label(RichText::new(format!("Artifact: {}", capture.get("path").and_then(|v| v.as_str()).unwrap_or(""))).color(C_MUTED).size(10.2).monospace());
                    ui.label(RichText::new(format!("Bytes: {} · sha256: {}", capture.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("sha256").and_then(|v| v.as_str()).unwrap_or(""))).color(C_MUTED).size(10.0).monospace());
                    ui.add_space(4.0);
                    ui.label(RichText::new("Captured sample windows (guest EnumWindows):").color(C_TEXT).size(11.0).strong());
                    for w in windows.iter().take(6) {
                        ui.label(RichText::new(format!("• hwnd {} · pid {} · visible={} · {} · rect {}", w.get("hwnd").and_then(|v| v.as_i64()).unwrap_or(0), w.get("pid").and_then(|v| v.as_u64()).unwrap_or(0), w.get("visible").and_then(|v| v.as_bool()).unwrap_or(false), w.get("title").and_then(|v| v.as_str()).unwrap_or("(untitled)"), fmt_rect(w.get("rect").unwrap_or(&serde_json::Value::Null)))).color(C_MUTED).size(10.0).monospace());
                    }
                });
            });
        });
    }

    fn append_log(&mut self, line: impl Into<String>) {
        self.output_log.push(format!("[{}] {}", clock(), line.into()));
        if self.output_log.len() > 300 { let drop_n = self.output_log.len() - 300; self.output_log.drain(0..drop_n); }
    }

    fn current_ir(&self) -> Option<&AnalysisIR> { self.current.and_then(|i| self.history.get(i)) }

    fn load_ir_file(&mut self, path: &Path) -> Result<(), String> {
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let ir: AnalysisIR = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        let is_binary = matches!(ir.sample.format.as_str(), "pe" | "elf" | "macho" | "binary" | "native");
        let ui_surface_profile = is_binary && has_ui_surface_profile(&ir);
        if let Some(pos) = self.history.iter().position(|x| x.analysis_id == ir.analysis_id) {
            self.history[pos] = ir;
            self.current = Some(pos);
        } else {
            self.history.push(ir);
            self.current = Some(self.history.len() - 1);
        }
        self.selected_entity = None; self.selected_evidence = None; self.selected_claim = None;
        self.wb_hover_region = None; self.wb_selected_region = None; self.wb_scroll_to_region = false;
        let ui_surface = ui_surface_profile;
        if ui_surface { self.wb_center_tab = WbCenterTab::Mapped; self.wb_right_tab = WbRightTab::UiSurface; }
        else { self.wb_center_tab = if is_binary { WbCenterTab::Hex } else { WbCenterTab::Preview }; self.wb_right_tab = WbRightTab::Graph; }
        if let Some(ir) = self.current_ir().cloned() { self.sync_roles_from_ir(&ir); }
        Ok(())
    }

    fn analyze_path(&mut self, raw: &str) {
        let cleaned = raw.trim().trim_matches('"');
        if cleaned.is_empty() { self.status = "Enter a sample file or directory path first.".into(); return; }
        self.status = format!("Static analysis running on {} ...", cleaned);
        self.append_log(format!("Intake → static pipeline: {}", cleaned));
        let req = AnalysisRequest { target: PathBuf::from(cleaned), data_dir: self.data_dir.clone(), catalog: self.catalog.clone(), profile: self.profile.clone() };
        match analyze_target(&req) {
            Ok(summary) => {
                match self.load_ir_file(Path::new(&summary.ir_path)) {
                    Ok(()) => {
                        if let Ok(txt) = fs::read_to_string(&summary.ir_path) { if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&txt) { let _ = studio_core::knowledge::record_ir(&self.data_dir, &ir); } }
                        self.status = format!("Static analysis complete: {} · {} claims · {} evidence · {} unknowns", summary.analysis_id, summary.claims, summary.evidence, summary.unknowns);
                        self.append_log(format!("Validate → claims={} evidence={} unknowns={}", summary.claims, summary.evidence, summary.unknowns));
                        if !self.prefs.report_dir.trim().is_empty() {
                            match mirror_report_to_pref_dir(&self.prefs, &self.data_dir, &summary.analysis_id, Path::new(&summary.report_path), Path::new(&summary.ir_path)) {
                                Ok(Some(out)) => self.append_log(format!("Report + IR copied to {}", out.display())),
                                Ok(None) => {}
                                Err(e) => self.append_log(format!("Report mirror failed: {}", e)),
                            }
                        }
                        self.append_log(format!("Done → {} (dynamic_executed=false)", summary.report_path));
                        self.view = View::Dashboard;
                    }
                    Err(e) => { self.status = format!("Analysis written but loading IR failed: {}", e); self.append_log(format!("ERROR loading IR: {}", e)); }
                }
            }
            Err(e) => { self.status = format!("Analysis failed: {}", e); self.append_log(format!("ERROR analysis: {}", e)); }
        }
    }

    fn refresh_runtime(&mut self) {
        self.last_probe = Instant::now();
        self.model_status = self.model.status();
        self.vm_probe = probe_qemu();
        self.guest_status = probe_guest_provisioning(&self.data_dir);
        for p in &self.catalog.packs {
            if p.distribution_class == studio_core::toolpack::DistributionClass::BundledOpenSource {
                self.plugin_paths.insert(p.tool_pack_id.clone(), find_plugin_executable(p, &[]));
            }
        }
    }

    fn save_prefs(&mut self) {
        let _ = self.prefs.save(&self.data_dir);
    }

    fn set_language(&mut self, ctx: &egui::Context, lang: Lang) {
        if self.lang != lang {
            self.lang = lang;
            self.prefs.language = lang;
            self.prefs.apply_to_env();
            self.save_prefs();
            self.status = tr(lang, "settings.saved").to_string();
            ctx.request_repaint();
        }
    }

    fn import_local_file(&mut self) {
        let title = tr(self.lang, "dash.browse_title");
        if let Some(path) = pick_local_file(title) {
            self.path_input = path.display().to_string();
            self.view = View::Dashboard;
            self.append_log(format!("Local file selected: {}", path.display()));
            let p = self.path_input.clone();
            self.analyze_path(&p);
        }
    }

    fn import_dropped_files(&mut self, files: &[egui::DroppedFile]) {
        let mut paths: Vec<PathBuf> = Vec::new();
        for f in files {
            if let Some(p) = &f.path {
                if p.exists() {
                    paths.push(p.clone());
                    continue;
                }
            }
            if let Some(bytes) = &f.bytes {
                let name = if f.name.trim().is_empty() { "dropped.bin" } else { f.name.as_str() };
                let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
                let dir = self.data_dir.join("imports");
                if fs::create_dir_all(&dir).is_ok() {
                    let dst = dir.join(&safe);
                    if fs::write(&dst, bytes.as_ref()).is_ok() {
                        paths.push(dst);
                    }
                }
            }
        }
        if paths.is_empty() {
            self.status = tr(self.lang, "drop.invalid").to_string();
            self.append_log("Dropped item had no readable local path or bytes");
            return;
        }
        let chosen = paths[0].clone();
        if paths.len() > 1 {
            let others: Vec<String> = paths.iter().skip(1).take(3).map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()).collect();
            self.append_log(format!("{} items dropped; analyzing first: {} (also dropped: {})", paths.len(), chosen.display(), others.join(", ")));
        }
        self.path_input = chosen.display().to_string();
        self.view = View::Dashboard;
        self.append_log(format!("Dropped local target accepted: {}", chosen.display()));
        let p = self.path_input.clone();
        self.analyze_path(&p);
    }

    fn apply_settings_and_probe(&mut self) {
        self.prefs.language = self.lang;
        self.prefs.apply_to_env();
        self.save_prefs();
        // Path edits apply to the environment immediately; the live QEMU/WHPX probe runs on
        // the periodic refresh or when the user clicks Refresh status (no blocking per keystroke).
        self.guest_status = probe_guest_provisioning(&self.data_dir);
    }

    fn start_model_pipeline(&mut self) {
        if self.pipeline_active { return; }
        let Some(ir) = self.current_ir() else { self.status = "Run a static analysis first; the role pipeline needs an Analysis IR.".into(); return; };
        if !self.model_status.reachable { self.status = "Local llama.cpp endpoint is not reachable; model role pipeline stays offline.".into(); self.append_log("Model pipeline skipped: endpoint unreachable"); return; }
        let ir_path = self.data_dir.join("sessions").join(&ir.analysis_id).join("analysis-ir.json");
        if !ir_path.is_file() { self.status = "IR file missing on disk; re-run static analysis.".into(); return; }
        for r in &mut self.role_states {
            if PIPELINE_ROLE_IDS.contains(&r.id.as_str()) {
                r.status = RoleStatus::Pending; r.output.clear(); r.valid_json = None; r.detail.clear();
            }
        }
        self.pipeline_active = true;
        self.append_log("Agent pipeline start: Planner → Static Analyst → Reviewer → Spec Writer");
        self.status = "Local model role pipeline running (4 roles, loopback only) ...".into();
        let (tx, rx) = mpsc::channel::<PipelineEvent>();
        self.pipeline_rx = Some(rx);
        let data_dir = self.data_dir.clone();
        std::thread::spawn(move || {
            let tx2 = tx.clone();
            let result = run_model_pipeline(&data_dir, &ir_path, None, |role, status, detail| {
                let _ = tx2.send(PipelineEvent::Progress { role: role.to_string(), status: status.to_string(), detail: detail.to_string() });
            });
            let _ = tx.send(PipelineEvent::Finished(result));
        });
    }

    fn poll_pipeline(&mut self) {
        let mut events: Vec<PipelineEvent> = Vec::new();
        if let Some(rx) = &self.pipeline_rx { while let Ok(ev) = rx.try_recv() { events.push(ev); } }
        let mut finished: Option<Result<Vec<RoleOutput>, String>> = None;
        for ev in events {
            match ev {
                PipelineEvent::Progress { role, status, detail } => {
                    if let Some(r) = self.role_states.iter_mut().find(|r| r.id == role) {
                        r.status = if status == "running" { RoleStatus::Running } else { RoleStatus::Done };
                        r.detail = detail.clone();
                    }
                    if status == "running" { self.append_log(format!("Model pipeline · {} running", role)); }
                    else { self.append_log(format!("Model pipeline · {} done ({})", role, detail)); }
                }
                PipelineEvent::Finished(res) => finished = Some(res),
            }
        }
        if let Some(res) = finished {
            self.pipeline_active = false;
            self.pipeline_rx = None;
            match res {
                Ok(outputs) => {
                    let mut valid_count = 0usize;
                    for o in &outputs {
                        if let Some(r) = self.role_states.iter_mut().find(|r| r.id == o.role_id) {
                            r.status = RoleStatus::Done;
                            r.output = o.parsed.as_ref().map(|v| serde_json::to_string_pretty(v).unwrap_or_else(|_| o.raw.clone())).unwrap_or_else(|| o.raw.clone());
                            r.valid_json = Some(o.valid_json);
                            r.detail = format!("schema {}", o.schema);
                        }
                        if o.valid_json { valid_count += 1; }
                    }
                    if let Some(ir) = self.current_ir() {
                        let ir_path = self.data_dir.join("sessions").join(&ir.analysis_id).join("analysis-ir.json");
                        let _ = self.load_ir_file(&ir_path);
                    }
                    self.status = format!("Role pipeline complete: {}/{} valid JSON · all outputs stored as ModelInferred evidence", valid_count, outputs.len());
                    self.append_log(format!("Pipeline finished: {}/{} JSON-valid · report refreshed", valid_count, outputs.len()));
                }
                Err(e) => {
                    for r in &mut self.role_states { if r.status == RoleStatus::Running { r.status = RoleStatus::Failed; r.detail = e.clone(); } }
                    self.status = format!("Role pipeline failed: {}", e);
                    self.append_log(format!("Pipeline ERROR: {}", e));
                }
            }
        }
    }

    fn test_broker_failclosed(&mut self) {
        let action = ActionEnvelope {
            schema_version: 1, action_id: "gui_broker_probe".into(), analysis_id: self.current_ir().map(|i| i.analysis_id.clone()).unwrap_or_else(|| "an_gui_probe".into()),
            experiment_id: "exp_gui".into(), capability: "render.capture".into(), tool_pack_id: None,
            target_ref: TargetRef { kind: "sample".into(), artifact_key: "probe".into() }, args: serde_json::json!({"backend":"warp"}),
            constraints: ActionConstraints { timeout_ms: 5000, max_memory_mb: 512, max_output_bytes: 1_048_576, network: "none".into() },
            evidence_requirements: vec!["captureLimitations".into()],
        };
        let mut broker = ExecutionBroker::new(self.profile.clone());
        match broker.dispatch(&action) {
            Ok(_) => { self.append_log("Broker probe: UNEXPECTED dispatch success"); }
            Err(e) => {
                self.append_log(format!("Broker fail-closed probe: {} · {}", e.code, e.message));
                self.status = format!("Broker fail-closed verified: {}", e.code);
            }
        }
    }
}

impl Drop for StudioApp {
    fn drop(&mut self) {
        if let Some(mut child) = self.llama_child.take() {
            let pid = child.id().to_string();
            let _ = child.kill();
            let _ = child.wait();
            #[cfg(windows)]
            { let _ = Command::new("taskkill").args(["/PID", &pid, "/T", "/F"]).output(); }
        }
    }
}

#[derive(Clone, Copy)]
pub struct UiViewportPlan { inner_logical: Vec2, outer_logical: Pos2, zoom: f32 }

fn system_display() -> (f32, f32, f32) {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        unsafe extern "system" {
            fn SetProcessDPIAware();
            fn GetDpiForSystem() -> u32;
            fn GetSystemMetrics(n_index: i32) -> i32;
        }
        unsafe {
            SetProcessDPIAware();
            let dpi = GetDpiForSystem().max(96) as f32;
            let scale = (dpi / 96.0).clamp(1.0, 3.0);
            let w = GetSystemMetrics(0).max(1024) as f32;
            let h = GetSystemMetrics(1).max(720) as f32;
            (w, h, scale)
        }
    }
    #[cfg(not(windows))]
    { (1920.0, 1080.0, 1.0) }
}

fn plan_viewport() -> UiViewportPlan {
    let (phys_w, phys_h, scale) = system_display();
    let win_phys_w = (phys_w * 0.92).clamp(1100.0, (phys_w - 60.0).max(1100.0));
    let win_phys_h = (phys_h * 0.86).clamp(640.0, (phys_h - 90.0).max(640.0));
    let ui_ppp = 1.35_f32.min(win_phys_w / 1240.0).max(0.95);
    let zoom = (ui_ppp / scale).clamp(0.35, 2.0);
    let inner_logical = Vec2::new(win_phys_w / scale, win_phys_h / scale);
    let outer_logical = Pos2::new(
        ((phys_w - win_phys_w) * 0.5 / scale).max(4.0 / scale),
        ((phys_h - win_phys_h) * 0.38 / scale).max(4.0 / scale),
    );
    UiViewportPlan { inner_logical, outer_logical, zoom }
}

pub fn run_gui(data_dir: PathBuf) -> Result<(), eframe::Error> {
    let renderer = match env::var("OMNI_STUDIO_RENDERER").ok().as_deref() {
        Some("wgpu") => eframe::Renderer::Wgpu,
        _ => eframe::Renderer::Glow,
    };
    let plan = plan_viewport();
    let _ = fs::create_dir_all(data_dir.join("logs"));
    let _ = fs::write(data_dir.join("logs").join("viewport.log"), format!("plan: inner={:?} outer={:?} zoom={}\n", plan.inner_logical, plan.outer_logical, plan.zoom));
    let options = eframe::NativeOptions {
        renderer,
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(plan.inner_logical)
            .with_min_inner_size([820.0, 560.0])
            .with_position(plan.outer_logical)
            .with_title(format!("{} — Local Reverse-Engineering Workstation", PRODUCT)),
        ..Default::default()
    };
    eframe::run_native("OmniRE Studio", options, Box::new(move |cc| Ok(Box::new(StudioApp::new(cc, data_dir, plan)) as Box<dyn eframe::App>)))
}

fn card_frame() -> egui::Frame {
    egui::Frame::none().fill(C_CARD).stroke(Stroke::new(1.0_f32, C_BORDER)).rounding(egui::Rounding::same(8.0)).inner_margin(egui::Margin::same(12.0))
}

fn flat_card() -> egui::Frame {
    egui::Frame::none().fill(Color32::from_rgb(14, 22, 37)).stroke(Stroke::new(1.0_f32, Color32::from_rgb(28, 41, 62))).rounding(egui::Rounding::same(7.0)).inner_margin(egui::Margin::same(10.0))
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::none().fill(Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 26)).stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 70))).rounding(egui::Rounding::same(4.0))
        .inner_margin(egui::Margin::symmetric(6.0, 2.0)).show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(11.7).strong());
        });
}

fn dot(ui: &mut egui::Ui, color: Color32) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(10.0), egui::Sense::hover());
    painter.circle_filled(resp.rect.center(), 3.5, color);
}

fn section_caption(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).color(C_MUTED).size(12.3).strong());
}

fn page_title(ui: &mut egui::Ui, caption: &str, title: &str, desc: &str) {
    ui.label(RichText::new(caption).color(C_CYAN).size(11.7).strong());
    ui.label(RichText::new(title).color(C_TEXT).size(22.7).strong());
    if !desc.is_empty() { ui.label(RichText::new(truncate_chars(desc, 104)).color(C_MUTED).size(12.9)); }
    ui.add_space(4.0);
}

fn nav_item(ui: &mut egui::Ui, selected: bool, label: &str, hint: &str, dot_color: Color32) -> bool {
    let text = if hint.is_empty() { format!("   {}", label) } else { format!("   {}    {}", label, hint) };
    let resp = ui.add_sized([ui.available_width(), 31.0], egui::Button::new(RichText::new(text).color(if selected { C_TEXT } else { C_MUTED }).size(13.4)).fill(if selected { Color32::from_rgb(19, 37, 63) } else { Color32::TRANSPARENT }).stroke(if selected { Stroke::new(1.0_f32, Color32::from_rgb(35, 72, 118)) } else { Stroke::NONE }));
    ui.painter().circle_filled(Pos2::new(resp.rect.left() + 12.0, resp.rect.center().y), 2.8, dot_color);
    if selected { ui.painter().rect_filled(Rect::from_min_size(resp.rect.min, Vec2::new(3.0, resp.rect.height())), 2.0, C_BLUE); }
    resp.clicked()
}

fn draw_logo(ui: &mut egui::Ui, size: f32) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::hover());
    let r = resp.rect;
    painter.rect_filled(r.shrink(1.0), 9.0, Color32::from_rgb(14, 31, 54));
    let pts = vec![
        Pos2::new(r.center().x, r.top() + 3.0), Pos2::new(r.right() - 4.0, r.top() + size * 0.25),
        Pos2::new(r.right() - 4.0, r.bottom() - size * 0.25), Pos2::new(r.center().x, r.bottom() - 3.0),
        Pos2::new(r.left() + 4.0, r.bottom() - size * 0.25), Pos2::new(r.left() + 4.0, r.top() + size * 0.25),
    ];
    painter.add(egui::Shape::convex_polygon(pts, Color32::from_rgb(24, 79, 145), Stroke::new(1.6_f32, C_CYAN)));
    painter.text(r.center(), Align2::CENTER_CENTER, "OR", FontId::proportional(size * 0.34), Color32::WHITE);
}

fn draw_ring(ui: &mut egui::Ui, diameter: f32, fraction: f32, color: Color32, center: &str, sub: &str) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(diameter), egui::Sense::hover());
    let c = resp.rect.center();
    let r = diameter * 0.40;
    painter.circle_stroke(c, r, Stroke::new(7.0_f32, Color32::from_rgb(28, 42, 66)));
    let frac = fraction.clamp(0.0, 1.0);
    let steps = ((frac * 64.0).round() as i32).max(1);
    let mut prev: Option<Pos2> = None;
    for i in 0..=steps {
        let a = -std::f32::consts::FRAC_PI_2 + (i as f32 / 64.0) * std::f32::consts::TAU;
        let pt = Pos2::new(c.x + r * a.cos(), c.y + r * a.sin());
        if let Some(p0) = prev { painter.line_segment([p0, pt], Stroke::new(7.0_f32, color)); }
        prev = Some(pt);
    }
    painter.text(Pos2::new(c.x, c.y - 4.0), Align2::CENTER_CENTER, center, FontId::proportional(diameter * 0.25), C_TEXT);
    painter.text(Pos2::new(c.x, c.y + diameter * 0.17), Align2::CENTER_CENTER, sub, FontId::proportional(11.0), C_MUTED);
}

fn draw_radar(ui: &mut egui::Ui, size: Vec2, axes: &[(&str, f32)], color: Color32) {
    let (resp, painter) = ui.allocate_painter(size, egui::Sense::hover());
    let rect = resp.rect.shrink2(Vec2::new(34.0, 26.0));
    let center = rect.center();
    let radius = rect.width().min(rect.height()) * 0.46;
    let n = axes.len();
    if n < 3 { return; }
    for ring in [0.33_f32, 0.66, 1.0] {
        let mut pts: Vec<Pos2> = Vec::new();
        for i in 0..n {
            let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::TAU / n as f32;
            pts.push(Pos2::new(center.x + radius * ring * a.cos(), center.y + radius * ring * a.sin()));
        }
        for i in 0..n { painter.line_segment([pts[i], pts[(i + 1) % n]], Stroke::new(1.0_f32, Color32::from_rgb(30, 46, 70))); }
    }
    let mut val_pts: Vec<Pos2> = Vec::new();
    for (i, (label, value)) in axes.iter().enumerate() {
        let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::TAU / n as f32;
        let axis_end = Pos2::new(center.x + radius * a.cos(), center.y + radius * a.sin());
        painter.line_segment([center, axis_end], Stroke::new(1.0_f32, Color32::from_rgb(30, 46, 70)));
        let v = value.clamp(0.0, 1.0).max(0.06);
        val_pts.push(Pos2::new(center.x + radius * v * a.cos(), center.y + radius * v * a.sin()));
        let lp = Pos2::new(center.x + (radius + 19.0) * a.cos(), center.y + (radius + 15.0) * a.sin());
        painter.text(lp, Align2::CENTER_CENTER, *label, FontId::proportional(10.8), C_MUTED);
    }
    painter.add(egui::Shape::convex_polygon(val_pts.clone(), Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 55), Stroke::new(1.8_f32, color)));
    for p0 in val_pts { painter.circle_filled(p0, 2.4, color); }
}

fn kpi(ui: &mut egui::Ui, label: &str, value: &str, sub: &str, color: Color32) {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).color(C_MUTED).size(10.0).strong());
        ui.horizontal(|ui| {
            ui.label(RichText::new(value).color(color).size(18.4).strong());
            if !sub.is_empty() { ui.label(RichText::new(sub).color(if color == C_TEXT { C_MUTED } else { color }).size(11.1)); }
        });
    });
}

fn primary_button(ui: &mut egui::Ui, label: &str) -> bool {
    ui.add(egui::Button::new(RichText::new(label).color(Color32::WHITE).size(13.5).strong()).fill(Color32::from_rgb(37, 99, 235)).stroke(Stroke::new(1.0_f32, Color32::from_rgb(80, 140, 255)))).clicked()
}

fn ghost_button(ui: &mut egui::Ui, label: &str) -> bool {
    ui.add(egui::Button::new(RichText::new(label).color(C_TEXT).size(12.9)).fill(C_CARD).stroke(Stroke::new(1.0_f32, C_BORDER))).clicked()
}

fn tab_button(ui: &mut egui::Ui, label: &str, selected: bool) -> bool {
    let resp = ui.add(egui::Button::new(RichText::new(label).color(if selected { C_TEXT } else { C_MUTED }).size(12.9)).fill(if selected { Color32::from_rgb(23, 43, 72) } else { Color32::TRANSPARENT }).stroke(Stroke::new(1.0_f32, if selected { Color32::from_rgb(45, 86, 138) } else { Color32::TRANSPARENT })));
    if selected { ui.painter().line_segment([Pos2::new(resp.rect.left() + 4.0, resp.rect.bottom()), Pos2::new(resp.rect.right() - 4.0, resp.rect.bottom())], Stroke::new(2.0_f32, C_BLUE)); }
    resp.clicked()
}

fn timeline_row(ui: &mut egui::Ui, color: Color32, title: &str, time: &str, detail: &str) {
    ui.horizontal(|ui| {
        let (r, p) = ui.allocate_painter(Vec2::new(14.0, 30.0), egui::Sense::hover());
        p.circle_stroke(r.rect.center(), 5.0, Stroke::new(1.5_f32, color));
        p.circle_filled(r.rect.center(), 2.2, color);
        ui.vertical(|ui| {
            ui.horizontal(|ui| { ui.label(RichText::new(title).color(C_TEXT).size(12.9).strong()); if !time.is_empty() { ui.label(RichText::new(time).color(C_DIM).size(11.1)); } });
            if !detail.is_empty() { ui.label(RichText::new(detail).color(C_MUTED).size(11.1)); }
        });
    });
}

impl StudioApp {
    fn run_static_disasm(&mut self) {
        let Some(ir) = self.current_ir() else { self.status = "No sample loaded.".into(); return; };
        let Some(primary) = ir.sample.primary_candidate.clone() else { self.status = "No primary candidate for disassembly.".into(); return; };
        let aid = ir.analysis_id.clone();
        let Some(exe) = self.plugin_paths.get("org.omnire.static-disasm").and_then(|o| o.clone()) else {
            self.status = "static-disasm adapter executable not found (expected runtime/plugins/static-disasm.exe).".into();
            self.append_log("static-disasm adapter missing");
            return;
        };
        let out_dir = self.data_dir.join("sessions").join(&aid).join("plugin-disasm");
        let _ = fs::create_dir_all(&out_dir);
        self.append_log(format!("static-disasm adapter (read-only static) on {}", primary));
        match Command::new(&exe).args(["--sample", &primary, "--out", &out_dir.to_string_lossy(), "--max-insns", "80"]).output() {
            Ok(out) if out.status.success() => {
                match fs::read_to_string(out_dir.join("disassembly.json")).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) {
                    Some(v) => {
                        let n = v.get("instructions").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
                        self.status = format!("static-disasm adapter complete: {} instructions (entry window)", n);
                        self.append_log(format!("static-disasm: {} instructions -> {}", n, out_dir.display()));
                        self.disasm_preview = Some(v);
                        self.disasm_analysis_id = Some(aid);
                    }
                    None => { self.status = "static-disasm produced no parsable output".into(); }
                }
            }
            Ok(out) => { self.status = format!("static-disasm failed: {}", String::from_utf8_lossy(&out.stderr)); self.append_log(self.status.clone()); }
            Err(e) => { self.status = format!("static-disasm spawn failed: {}", e); self.append_log(self.status.clone()); }
        }
    }
}

impl eframe::App for StudioApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.viewport_diag {
            self.viewport_diag = true;
            let info = ctx.input(|i| {
                let vp = i.viewport();
                format!("frame: inner={:?} outer={:?} native_ppp={:?} ppp={:.3} screen={:?}\n", vp.inner_rect, vp.outer_rect, vp.native_pixels_per_point, i.pixels_per_point(), i.screen_rect())
            });
            let logp = self.data_dir.join("logs").join("viewport.log");
            let prev = fs::read_to_string(&logp).unwrap_or_default();
            let _ = fs::write(&logp, prev + &info);
        }
        if self.deployment_gate {
            if let Some(ms) = self.smoke_ms { if self.smoke_start.elapsed() >= Duration::from_millis(ms) { ctx.send_viewport_cmd(egui::ViewportCommand::Close); } }
            egui::CentralPanel::default().frame(egui::Frame::none().fill(C_BG).inner_margin(egui::Margin::same(26.0))).show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| { self.page_deployment_gate(ui); });
            });
            return;
        }
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() {
            self.import_dropped_files(&dropped);
        }
        self.poll_pipeline();
        self.poll_repair();
        self.poll_chat();
        if self.repair_active || self.chat_active { ctx.request_repaint_after(Duration::from_millis(150)); }
        if self.last_probe.elapsed() >= Duration::from_secs(2) { self.refresh_runtime(); }
        if let Some(ms) = self.smoke_ms {
            if self.smoke_start.elapsed() >= Duration::from_millis(ms) { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
            ctx.request_repaint_after(Duration::from_millis(60));
        }
        if self.pipeline_active { ctx.request_repaint_after(Duration::from_millis(150)); }
        let current = self.current_ir().cloned();

        egui::TopBottomPanel::top("top_shell").exact_height(70.0).frame(egui::Frame::none().fill(C_TOP).inner_margin(egui::Margin::symmetric(14.0, 8.0))).show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                draw_logo(ui, 36.0);
                ui.add_space(2.0);
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(PRODUCT).color(C_TEXT).size(18.4).strong());
                        badge(ui, &format!("v{}", VERSION), C_BLUE);
                    });
                    ui.label(RichText::new(tr(self.lang, "top.subtitle")).color(C_MUTED).size(10.0).strong());
                });
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);
                let (claims, evidence, unknowns, detected, confirmed) = match &current {
                    Some(ir) => (ir.claims.len(), ir.evidence.len(), ir.unknowns.len(), ir.capability_states.counts.get("Detected").copied().unwrap_or(0), ir.capability_states.counts.get("Confirmed").copied().unwrap_or(0)),
                    None => (0, 0, 0, 0, 0),
                };
                kpi(ui, tr(self.lang, "top.kpi.analyses"), &format!("{}", self.history.len()), "", C_CYAN);
                ui.add_space(10.0);
                kpi(ui, tr(self.lang, "top.kpi.claims"), &format!("{}", claims), "", C_TEXT);
                ui.add_space(10.0);
                kpi(ui, tr(self.lang, "top.kpi.evidence"), &format!("{}", evidence), "", C_PURPLE);
                ui.add_space(10.0);
                kpi(ui, tr(self.lang, "top.kpi.detected"), &format!("{} / {}", detected, confirmed), "", C_BLUE);
                ui.add_space(10.0);
                kpi(ui, tr(self.lang, "top.kpi.unknowns"), &format!("{}", unknowns), "", if unknowns > 0 { C_AMBER } else { C_GREEN });
                ui.add_space(8.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let online = self.model_status.reachable;
                    badge(ui, if online { tr(self.lang, "top.model_online") } else { tr(self.lang, "top.model_offline") }, if online { C_GREEN } else { C_AMBER });
                    badge(ui, if self.vm_probe.qemu_available { tr(self.lang, "top.qemu_ready") } else { tr(self.lang, "top.vm_fail_closed") }, if self.vm_probe.qemu_available { C_GREEN } else { C_AMBER });
                    if ghost_button(ui, tr(self.lang, "top.docs")) { self.view = View::Docs; }
                    if primary_button(ui, tr(self.lang, "top.analyze")) { if self.path_input.trim().is_empty() { self.view = View::Dashboard; } else { let p = self.path_input.clone(); self.analyze_path(&p); } }
                });
            });
        });

        egui::TopBottomPanel::bottom("bottom_status").exact_height(25.0).frame(egui::Frame::none().fill(C_TOP).inner_margin(egui::Margin::symmetric(14.0, 4.0))).show(ctx, |ui| {
            ui.horizontal(|ui| {
                dot(ui, C_GREEN);
                ui.label(RichText::new(&self.status).color(C_MUTED).size(11.7));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(format!("{} · {} · {} {} · {} {} · {} {}", if self.profile.network == "none" { tr(self.lang, "status.offline") } else { tr(self.lang, "status.online") }, self.profile.profile_id, tr(self.lang, "status.qemu"), if self.vm_probe.qemu_available { tr(self.lang, "status.ready") } else { tr(self.lang, "status.missing") }, tr(self.lang, "sidebar.guest_image"), if self.vm_probe.guest_image_ready { tr(self.lang, "status.ready") } else { tr(self.lang, "status.missing") }, tr(self.lang, "status.whpx"), if whpx_available(&self.vm_probe) { tr(self.lang, "status.ready") } else { tr(self.lang, "status.unavailable") })).color(C_DIM).size(11.1));
                });
            });
        });

        egui::SidePanel::left("left_nav").resizable(false).exact_width(216.0).frame(egui::Frame::none().fill(C_SIDE).inner_margin(egui::Margin::symmetric(9.0, 10.0))).show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                section_caption(ui, tr(self.lang, "nav.workspace"));
                if nav_item(ui, self.view == View::Dashboard, tr(self.lang, "nav.dashboard"), "", C_CYAN) { self.view = View::Dashboard; }
                if nav_item(ui, self.view == View::Workbench, tr(self.lang, "nav.workbench"), "", C_BLUE) { self.view = View::Workbench; }
                if nav_item(ui, self.view == View::Behavior, tr(self.lang, "nav.behavior"), "", C_TEAL) { self.view = View::Behavior; }
                if nav_item(ui, self.view == View::Pipeline, tr(self.lang, "nav.pipeline"), tr(self.lang, "nav.pipeline_hint"), C_GREEN) { self.view = View::Pipeline; }
                ui.add_space(8.0);
                section_caption(ui, tr(self.lang, "nav.analysis"));
                if nav_item(ui, self.view == View::Render, tr(self.lang, "nav.render"), "", C_PURPLE) { self.view = View::Render; }
                if nav_item(ui, self.view == View::Evidence, tr(self.lang, "nav.evidence"), "", C_AMBER) { self.view = View::Evidence; }
                if nav_item(ui, self.view == View::ToolPacks, tr(self.lang, "nav.toolpacks"), &format!("{}", self.catalog.packs.len()), C_BLUE) { self.view = View::ToolPacks; }
                ui.add_space(8.0);
                section_caption(ui, tr(self.lang, "nav.system"));
                if nav_item(ui, self.view == View::Runtime, tr(self.lang, "nav.runtime"), "", C_RED) { self.view = View::Runtime; }
                if nav_item(ui, self.view == View::Docs, tr(self.lang, "nav.docs"), "", C_MUTED) { self.view = View::Docs; }
                if nav_item(ui, self.view == View::Settings, tr(self.lang, "nav.settings"), "", C_AMBER) { self.view = View::Settings; }

                ui.add_space(14.0);
                ui.separator();
                ui.add_space(8.0);
                let frame = flat_card();
                frame.show(ui, |ui| {
                    ui.set_min_width(160.0);
                    ui.horizontal(|ui| { dot(ui, C_GREEN); ui.label(RichText::new(tr(self.lang, "sidebar.offline_guarantee")).color(C_GREEN).size(11.1).strong()); });
                    ui.add_space(2.0);
                    ui.label(RichText::new(format!("{}: {}", tr(self.lang, "sidebar.network"), self.profile.network)).color(C_MUTED).size(11.1));
                    ui.label(RichText::new(format!("{}: {}", tr(self.lang, "sidebar.host_mounts"), self.profile.host_mounts)).color(C_MUTED).size(11.1));
                    ui.label(RichText::new(format!("{}: {}", tr(self.lang, "sidebar.model"), if self.model_status.reachable { tr(self.lang, "sidebar.model_local") } else { tr(self.lang, "sidebar.model_offline") })).color(if self.model_status.reachable { C_GREEN } else { C_AMBER }).size(11.1));
                    ui.label(RichText::new(format!("{}: {}", tr(self.lang, "sidebar.guest_image"), if self.vm_probe.guest_image_ready { tr(self.lang, "sidebar.guest_ready") } else { tr(self.lang, "sidebar.guest_not_built") })).color(if self.vm_probe.guest_image_ready { C_GREEN } else { C_AMBER }).size(11.1));
                    let (dyn_key, dyn_color) = if self.vm_probe.ready && whpx_available(&self.vm_probe) { ("sidebar.dynamic_ready", C_GREEN) } else if self.vm_probe.ready { ("sidebar.dynamic_needs_whpx", C_AMBER) } else { ("sidebar.dynamic_fail_closed", C_AMBER) };
                    ui.label(RichText::new(format!("{}: {}", tr(self.lang, "sidebar.dynamic"), tr(self.lang, dyn_key))).color(dyn_color).size(11.1));
                });
                if let Some(ir) = &current {
                    ui.add_space(8.0);
                    let frame = flat_card();
                    frame.show(ui, |ui| {
                        ui.set_min_width(160.0);
                        section_caption(ui, tr(self.lang, "sidebar.current_sample"));
                        ui.label(RichText::new(ir.sample.format.to_uppercase()).color(C_CYAN).size(13.4).strong());
                        ui.label(RichText::new(Path::new(&ir.sample.target).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default()).color(C_TEXT).size(11.7));
                        ui.label(RichText::new(&ir.analysis_id).color(C_DIM).size(10.0));
                    });
                }
            });
        });

        egui::CentralPanel::default().frame(egui::Frame::none().fill(C_BG).inner_margin(egui::Margin::same(14.0))).show(ctx, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                match self.view {
                    View::Dashboard => self.page_dashboard(ui, current.as_ref()),
                    View::Workbench => self.page_workbench(ui, current.as_ref()),
                    View::Behavior => self.page_behavior(ui, current.as_ref()),
                    View::Pipeline => self.page_pipeline(ui, current.as_ref()),
                    View::Render => self.page_render(ui, current.as_ref()),
                    View::Evidence => self.page_evidence(ui, current.as_ref()),
                    View::ToolPacks => self.page_toolpacks(ui),
                    View::Runtime => self.page_runtime(ui),
                    View::Docs => self.page_docs(ui, current.as_ref()),
                    View::Settings => self.page_settings(ui),
                }
            });
        });

        // Full-window drop target feedback while files are dragged over the app.
        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("drop_overlay")));
            painter.rect_filled(screen, 0.0, Color32::from_rgba_unmultiplied(6, 10, 17, 228));
            painter.rect_stroke(screen.shrink(22.0), egui::Rounding::same(12.0), Stroke::new(2.0_f32, C_CYAN));
            painter.text(screen.center(), Align2::CENTER_CENTER, tr(self.lang, "drop.title"), FontId::proportional(26.0), C_TEXT);
            painter.text(screen.center() + Vec2::new(0.0, 36.0), Align2::CENTER_CENTER, tr(self.lang, "drop.subtitle"), FontId::proportional(13.0), C_MUTED);
        }
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max).collect::<String>() + "…" }
}

fn entity_kind_count(ir: &AnalysisIR, kind: &str) -> usize { ir.entities.iter().filter(|e| e.kind == kind).count() }

fn read_preview_lines(path: &str, max_lines: usize) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else { return vec!["(preview unavailable)".into()]; };
    let start = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
    let probe = &bytes[start..bytes.len().min(start + 4096)];
    let control = probe.iter().filter(|b| **b == 0 || (**b < 0x20 && !matches!(**b, 0x09 | 0x0a | 0x0d | 0x0c | 0x1b))).count();
    let invalid_utf8 = std::str::from_utf8(&bytes[start..]).is_err();
    if !probe.is_empty() && (control * 10 > probe.len() || invalid_utf8) {
        return vec!["(binary data — text preview disabled; use Hex / Strings / Disassembly)".into()];
    }
    let slice = &bytes[start..bytes.len().min(start + 12_000)];
    let text = String::from_utf8_lossy(slice);
    text.lines().take(max_lines).map(|l| truncate_chars(l, 130)).collect()
}

fn hex_lines(path: &str, max_rows: usize) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else { return vec!["(hex preview unavailable)".into()]; };
    let mut out = Vec::new();
    for (row, chunk) in bytes.chunks(12).take(max_rows).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{:02x}", b)).collect();
        let ascii: String = chunk.iter().map(|b| if (0x20..=0x7e).contains(b) { *b as char } else { '.' }).collect();
        out.push(format!("{:08x}  {:35}  {}", row * 12, hex.join(" "), ascii));
    }
    out
}

fn status_check(ui: &mut egui::Ui, ok: bool, color: Color32, size: f32) {
    let (resp, painter) = ui.allocate_painter(Vec2::splat(size), egui::Sense::hover());
    let c = resp.rect.center();
    painter.circle_filled(c, size * 0.45, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 35));
    painter.circle_stroke(c, size * 0.45, Stroke::new(1.4_f32, color));
    let mark = if ok { "✓" } else { "!" };
    painter.text(c, Align2::CENTER_CENTER, mark, FontId::proportional(size * 0.46), color);
}

fn summary_line(ui: &mut egui::Ui, color: Color32, label: &str, value: &str) {
    ui.horizontal(|ui| {
        dot(ui, color);
        ui.label(RichText::new(label).color(C_MUTED).size(12.3));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(RichText::new(value).color(C_TEXT).size(12.3).strong());
        });
    });
}

fn choice_button(ui: &mut egui::Ui, label: &str, selected: bool) -> bool {
    let fill = if selected { Color32::from_rgb(23, 58, 98) } else { C_CARD2 };
    let stroke = if selected { Stroke::new(1.0_f32, C_CYAN) } else { Stroke::new(1.0_f32, C_BORDER) };
    ui.add(egui::Button::new(RichText::new(label).color(if selected { C_TEXT } else { C_MUTED }).size(12.2)).fill(fill).stroke(stroke)).clicked()
}

fn settings_section_title(ui: &mut egui::Ui, title: &str, desc: &str) {
    ui.label(RichText::new(title).color(C_TEXT).size(15.4).strong());
    ui.add(egui::Label::new(RichText::new(desc).color(C_MUTED).size(11.4)).wrap());
    ui.add_space(4.0);
}

fn settings_hint(ui: &mut egui::Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).color(C_DIM).size(10.6)).wrap());
}

fn settings_path_row(ui: &mut egui::Ui, label: &str, hint: &str, value: &mut String, badge_text: &str, badge_color: Color32, placeholder: &str) -> bool {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(label).color(C_TEXT).size(12.3).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            badge(ui, badge_text, badge_color);
        });
    });
    let mut changed = false;
    let resp = ui.add(egui::TextEdit::singleline(value).desired_width(ui.available_width()).hint_text(placeholder));
    if resp.changed() { changed = true; }
    settings_hint(ui, hint);
    changed
}

fn check_state_badge(state: CheckState, lang: Lang) -> (&'static str, Color32) {
    match state {
        CheckState::Ok => (tr(lang, "settings.status.ok"), C_GREEN),
        CheckState::Warn => (tr(lang, "settings.status.unavailable"), C_AMBER),
        CheckState::Missing => (tr(lang, "settings.status.not_found"), C_RED),
        CheckState::Unknown => (tr(lang, "settings.status.unknown"), C_DIM),
    }
}

fn whpx_available(vm: &VmProbe) -> bool {
    let a = vm.whpx_acceleration.to_ascii_lowercase();
    a.starts_with("available") || a.starts_with("whpx")
}

/// Honest placeholder for UI Surface when there is no runtime capture and no dedicated app_model.
/// Returns a navigation target when the user clicks "Open Runtime" or "Check QEMU / guest settings".
fn ui_surface_empty_panel(ui: &mut egui::Ui, ir: &AnalysisIR, lang: Lang, state: UiSurfaceState, compact: bool) -> Option<View> {
    let mut nav: Option<View> = None;
    let gui_claims = ir.claims.iter().filter(|c| matches!(c.category.as_str(), "gui" | "render")).count();
    let imports = ir.entities.iter().filter(|e| e.kind == "import").count();
    let strings = ir.entities.iter().filter(|e| e.kind == "string").count();
    let is_empty = state == UiSurfaceState::Empty;
    let box_h = if compact { 172.0 } else { 152.0 };
    let (resp, painter) = ui.allocate_painter(Vec2::new(ui.available_width().max(240.0), box_h), egui::Sense::hover());
    painter.rect_filled(resp.rect, 8.0, Color32::from_rgb(10, 18, 31));
    painter.rect_stroke(resp.rect, 8.0, Stroke::new(1.0_f32, C_BORDER));
    let c = resp.rect.center();
    let win = Rect::from_center_size(Pos2::new(c.x, c.y - 14.0), Vec2::new(78.0, 42.0));
    painter.rect_stroke(win, 6.0, Stroke::new(1.4_f32, C_DIM));
    painter.line_segment([Pos2::new(win.left(), win.top() + 11.0), Pos2::new(win.right(), win.top() + 11.0)], Stroke::new(1.0_f32, C_DIM));
    for (i, col) in [C_RED, C_AMBER, C_GREEN].iter().enumerate() {
        painter.circle_filled(Pos2::new(win.left() + 9.0 + i as f32 * 8.0, win.top() + 6.0), 2.0, *col);
    }
    painter.line_segment([Pos2::new(win.left() + 12.0, win.top() + 23.0), Pos2::new(win.right() - 12.0, win.top() + 23.0)], Stroke::new(1.0_f32, Color32::from_rgb(55, 72, 98)));
    painter.text(Pos2::new(c.x, resp.rect.top() + 14.0), Align2::CENTER_CENTER, tr(lang, if is_empty { "wb.ui_surface.empty.badge" } else { "wb.ui_surface.runtime_badge" }), FontId::proportional(10.2), if is_empty { C_AMBER } else { C_GREEN });
    painter.text(Pos2::new(c.x, resp.rect.bottom() - 22.0), Align2::CENTER_CENTER, tr(lang, if is_empty { "wb.ui_surface.empty.title" } else { "wb.ui_surface.runtime_only.title" }), FontId::proportional(if compact { 16.5 } else { 14.8 }), C_TEXT);
    ui.add_space(4.0);
    ui.add(egui::Label::new(RichText::new(tr(lang, if is_empty { "wb.ui_surface.empty.desc" } else { "wb.ui_surface.runtime_only.desc" })).color(C_MUTED).size(11.0)).wrap());
    ui.add_space(2.0);
    let facts = tr(lang, "wb.ui_surface.empty.static_facts").replace("{gui}", &gui_claims.to_string()).replace("{imports}", &imports.to_string()).replace("{strings}", &strings.to_string());
    ui.label(RichText::new(facts).color(C_DIM).size(10.4));
    ui.horizontal_wrapped(|ui| {
        if ghost_button(ui, tr(lang, "wb.ui_surface.empty.runtime_btn")) { nav = Some(View::Runtime); }
        if ghost_button(ui, tr(lang, "wb.ui_surface.empty.settings_btn")) { nav = Some(View::Settings); }
    });
    nav
}

fn settings_status_row(ui: &mut egui::Ui, label: &str, badge_text: &str, badge_color: Color32, detail: &str, basis: &str) {
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        dot(ui, badge_color);
        ui.label(RichText::new(label).color(C_TEXT).size(12.2).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            badge(ui, badge_text, badge_color);
        });
    });
    if !detail.is_empty() {
        ui.add(egui::Label::new(RichText::new(detail).color(C_MUTED).size(10.8).monospace()).wrap());
    }
    ui.label(RichText::new(basis).color(C_DIM).size(10.2));
}

impl StudioApp {
    fn page_dashboard(&mut self, ui: &mut egui::Ui, ir: Option<&AnalysisIR>) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr(lang, "dash.caption")).color(C_CYAN).size(11.1).strong());
                ui.label(RichText::new(tr(lang, "dash.title")).color(C_TEXT).size(19.4).strong());
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                badge(ui, tr(lang, "dash.badge.offline"), C_GREEN);
                badge(ui, tr(lang, "dash.badge.no_host"), C_PURPLE);
                badge(ui, tr(lang, "dash.badge.evidence"), C_BLUE);
            });
        });
        ui.add_space(2.0);
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "dash.analyze_label")).color(C_MUTED).size(12.3).strong());
                let resp = ui.add(egui::TextEdit::singleline(&mut self.path_input).hint_text(tr(lang, "dash.path_hint")).desired_width(390.0));
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { let p = self.path_input.clone(); self.analyze_path(&p); }
                if ghost_button(ui, tr(lang, "dash.browse_local")) { self.import_local_file(); }
                if primary_button(ui, tr(lang, "dash.run_static")) { let p = self.path_input.clone(); self.analyze_path(&p); }
                if self.current.is_some() && ghost_button(ui, tr(lang, "dash.reload_ir")) { if let Some(cur) = self.current_ir() { let p = self.data_dir.join("sessions").join(&cur.analysis_id).join("analysis-ir.json"); let _ = self.load_ir_file(&p); } }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(format!("{} {} · {} {}", self.history.len(), tr(lang, "dash.sessions"), self.catalog.packs.len(), tr(lang, "dash.toolpacks"))).color(C_DIM).size(11.1));
                });
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                badge(ui, tr(lang, "drop.badge"), C_CYAN);
                ui.label(RichText::new(tr(lang, "drop.hint")).color(C_DIM).size(10.8));
            });
        });
        ui.add_space(8.0);
        self.page_guest_sample_card(ui);
        ui.add_space(8.0);

        let Some(ir) = ir else {
            let frame = card_frame();
            frame.show(ui, |ui| {
                ui.add_space(24.0);
                ui.vertical_centered(|ui| {
                    draw_logo(ui, 54.0);
                    ui.add_space(6.0);
                    ui.label(RichText::new(tr(lang, "dash.no_sample")).color(C_TEXT).size(19.4).strong());
                    ui.label(RichText::new(tr(lang, "dash.no_sample_desc")).color(C_MUTED).size(12.9));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.add_space((ui.available_width() - 560.0).max(0.0) / 2.0);
                        badge(ui, "ANALYSIS IR", C_CYAN); badge(ui, "EVIDENCE CAS", C_PURPLE); badge(ui, "TOOL PACKS", C_BLUE); badge(ui, "LOCAL MODEL ROLES", C_GREEN); badge(ui, "QEMU BUNDLED", C_AMBER);
                    });
                });
                ui.add_space(24.0);
            });
            return;
        };

        // Hero summary card (reference 01: sample + score ring + risk summary + overview + audit status)
        let counts = &ir.capability_states.counts;
        let detected = counts.get("Detected").copied().unwrap_or(0);
        let confirmed = counts.get("Confirmed").copied().unwrap_or(0);
        let contradicted = counts.get("Contradicted").copied().unwrap_or(0);
        let unverified = counts.get("Unverified").copied().unwrap_or(0);
        let coverage = ((ir.evidence.len() * 7 + ir.claims.len() * 6 + confirmed * 12).min(96)) as f32;
        let score_color = if coverage >= 60.0 { C_GREEN } else if coverage >= 30.0 { C_CYAN } else { C_AMBER };
        let file_name = Path::new(&ir.sample.target).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "sample".into());
        let sha_short = ir.sample.sha256.as_deref().map(|h| format!("{}…", &h[..h.len().min(20)])).unwrap_or_else(|| "directory-fingerprint".into());
        let frame = card_frame();
        frame.show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.spacing_mut().item_spacing.x = 10.0;
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(Vec2::new(250.0, 118.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&file_name).color(C_TEXT).size(18.4).strong());
                        badge(ui, if ir.claims.is_empty() { "TRIAGED" } else { "STATIC ANALYZED" }, if ir.claims.is_empty() { C_MUTED } else { C_GREEN });
                    });
                    ui.label(RichText::new(truncate_chars(&ir.sample.target, 36)).color(C_MUTED).size(10.6));
                    ui.label(RichText::new(format!("Format: {}  Size: {}  Files: {}", ir.sample.format.to_uppercase(), studio_core::util::format_size(ir.sample.size), ir.sample.files)).color(C_MUTED).size(11.0));
                    ui.label(RichText::new(format!("SHA-256: {}", sha_short)).color(C_DIM).size(10.0).monospace());
                    ui.label(RichText::new(format!("Analysis ID: {}", truncate_chars(&ir.analysis_id, 30))).color(C_CYAN).size(9.9).monospace());
                });
                ui.allocate_ui_with_layout(Vec2::new(100.0, 118.0), egui::Layout::top_down(egui::Align::Center), |ui| {
                    draw_ring(ui, 96.0, coverage / 100.0, score_color, &format!("{:.0}", coverage), "Static Score");
                    ui.label(RichText::new(if coverage >= 60.0 { "Good" } else if coverage >= 30.0 { "Partial" } else { "Early" }).color(score_color).size(10.8).strong());
                });
                ui.allocate_ui_with_layout(Vec2::new(166.0, 118.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    section_caption(ui, tr(lang, "dash.findings"));
                    summary_line(ui, C_BLUE, "Detected clues", &format!("{}", detected));
                    summary_line(ui, C_GREEN, "Confirmed", &format!("{}", confirmed));
                    summary_line(ui, C_RED, "Contradicted", &format!("{}", contradicted));
                    summary_line(ui, C_MUTED, "Unverified", &format!("{}", unverified));
                    summary_line(ui, C_AMBER, "Unknowns", &format!("{}", ir.unknowns.len()));
                });
                ui.allocate_ui_with_layout(Vec2::new(176.0, 118.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                    section_caption(ui, tr(lang, "dash.sample_overview"));
                    summary_line(ui, C_MUTED, "Libraries", &format!("{}", entity_kind_count(ir, "library")));
                    summary_line(ui, C_MUTED, "Imports", &format!("{}", entity_kind_count(ir, "import")));
                    summary_line(ui, C_MUTED, "Sections", &format!("{}", entity_kind_count(ir, "section")));
                    summary_line(ui, C_MUTED, "Strings", &format!("{}", entity_kind_count(ir, "string")));
                    summary_line(ui, C_MUTED, "Routes/Endpoints", &format!("{}", entity_kind_count(ir, "route") + entity_kind_count(ir, "endpoint")));
                });
                ui.allocate_ui_with_layout(Vec2::new(128.0, 118.0), egui::Layout::top_down(egui::Align::Center), |ui| {
                    status_check(ui, !ir.claims.is_empty(), if ir.claims.is_empty() { C_AMBER } else { C_GREEN }, 40.0);
                    ui.label(RichText::new(if ir.claims.is_empty() { "Triaged" } else { "Static Complete" }).color(if ir.claims.is_empty() { C_AMBER } else { C_GREEN }).size(12.9).strong());
                    ui.label(RichText::new(ir.environment.created_at.get(11..19).unwrap_or("")).color(C_MUTED).size(10.0));
                    badge(ui, "DYNAMIC NOT RUN", C_AMBER);
                });
            });
        });
        ui.add_space(10.0);

        // Three-column body
        let total_w = ui.available_width();
        let w_left = (total_w * 0.36).max(330.0);
        let w_mid = (total_w * 0.33).max(300.0);
        let w_right = (total_w - w_left - w_mid - 24.0).max(250.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(w_left, 470.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                self.dashboard_left(ui, ir);
            });
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(Vec2::new(w_mid, 470.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                self.dashboard_claims(ui, ir);
            });
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(Vec2::new(w_right, 470.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                self.dashboard_right(ui, ir, detected, confirmed, unverified);
            });
        });
        ui.add_space(10.0);

        // Bottom row
        ui.columns(3, |cols| {
            let frame = card_frame();
            frame.show(&mut cols[0], |ui| {
                ui.set_min_width(260.0);
                ui.horizontal(|ui| { status_check(ui, true, C_PURPLE, 18.0); ui.label(RichText::new("AI Analysis Insight").color(C_TEXT).size(13.4).strong()); });
                ui.add_space(3.0);
                if let Some(ev) = ir.evidence.iter().rev().find(|e| e.kind == "model-review" || e.kind.starts_with("model-role:")) {
                    ui.label(RichText::new(truncate_chars(&ev.summary, 280)).color(C_MUTED).size(11.7));
                } else if let Some(u) = ir.unknowns.first() {
                    ui.label(RichText::new(truncate_chars(&u.question, 220)).color(C_MUTED).size(11.7));
                } else {
                    ui.label(RichText::new("Run the local 8-role pipeline to get planner / analyst / reviewer / spec-writer outputs.").color(C_MUTED).size(11.7));
                }
                ui.add_space(4.0);
                if self.pipeline_active { badge(ui, "MODEL PIPELINE RUNNING", C_CYAN); }
                else if primary_button(ui, tr(lang, "dash.run_pipeline")) { self.start_model_pipeline(); }
            });
            let frame = card_frame();
            frame.show(&mut cols[1], |ui| {
                ui.set_min_width(260.0);
                ui.label(RichText::new("Recommendations").color(C_TEXT).size(13.4).strong());
                ui.add_space(3.0);
                let mut recs: Vec<String> = Vec::new();
                for c in &ir.claims {
                    match c.category.as_str() {
                        "render" => recs.push("Enable WARP + D3D11/D2D API hooks in the guest to verify actual DrawCall/Shader calls".into()),
                        "network" | "embedded-urls" | "network-endpoints" => recs.push("Hook socket/WinINet exports in an offline guest to verify real connection attempts".into()),
                        "electron-ipc" | "http-routes" => recs.push("Dynamically trigger route/IPC handlers and record requests/responses".into()),
                        "potential-hooking" | "process-memory" => recs.push("Trace Hook/remote-memory API call stacks and arguments in the guest".into()),
                        _ => {}
                    }
                }
                if recs.is_empty() {
                    for u in ir.unknowns.iter().take(3) { recs.push(format!("[{}] {}", u.priority.to_uppercase(), truncate_chars(&u.question, 78))); }
                }
                recs.dedup();
                for r in recs.iter().take(4) {
                    ui.horizontal(|ui| { status_check(ui, false, C_GREEN, 13.0); ui.label(RichText::new(truncate_chars(r, 82)).color(C_MUTED).size(11.5)); });
                }
                if recs.is_empty() { ui.label(RichText::new("No immediate recommendations from static clues.").color(C_DIM).size(11.7)); }
            });
            let frame = card_frame();
            frame.show(&mut cols[2], |ui| {
                ui.set_min_width(260.0);
                ui.label(RichText::new("Analysis Timeline").color(C_TEXT).size(13.4).strong());
                let has_model = ir.evidence.iter().any(|e| e.kind.starts_with("model-role:") || e.kind == "model-review");
                let t = ir.environment.created_at.get(11..19).unwrap_or("--:--:--").to_string();
                timeline_row(ui, C_GREEN, "Sample intake & SHA-256", &t, &format!("{} · {}", ir.sample.format, studio_core::util::format_size(ir.sample.size)));
                timeline_row(ui, C_GREEN, "Static triage & claims", &t, &format!("{} claims · {} evidence", ir.claims.len(), ir.evidence.len()));
                timeline_row(ui, if has_model { C_GREEN } else { C_DIM }, "Local model role pipeline", if has_model { &t } else { "pending" }, if has_model { "ModelInferred evidence stored" } else { "4 roles ready" });
                timeline_row(ui, C_AMBER, "Dynamic guest capture", "pending", "requires WHPX + Windows guest image");
            });
        });
    }

    fn dashboard_left(&mut self, ui: &mut egui::Ui, ir: &AnalysisIR) {
        let lang = self.lang;
        let frame = card_frame();
        frame.show(ui, |ui| {
            ui.set_min_width(300.0);
            ui.horizontal(|ui| {
                section_caption(ui, tr(lang, "dash.source_evidence"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if tab_button(ui, tr(lang, "dash.tab.preview"), self.dash_tab == DashTab::Preview) { self.dash_tab = DashTab::Preview; }
                    if tab_button(ui, tr(lang, "dash.tab.entities"), self.dash_tab == DashTab::Entities) { self.dash_tab = DashTab::Entities; }
                    if tab_button(ui, tr(lang, "dash.tab.claims"), self.dash_tab == DashTab::Claims) { self.dash_tab = DashTab::Claims; }
                });
            });
            ui.separator();
            egui::ScrollArea::vertical().id_salt("dash_left_scroll").max_height(342.0).show(ui, |ui| {
                match self.dash_tab {
                    DashTab::Claims => {
                        for (i, c) in ir.claims.iter().enumerate() {
                            let selected = self.selected_claim == Some(i);
                            let resp = ui.add(egui::Button::new(RichText::new(format!("{:<3} {:>2}  {}", if selected { ">" } else { " " }, i + 1, truncate_chars(&c.statement, 92))).monospace().color(if selected { C_TEXT } else { C_MUTED }).size(11.5)).fill(if selected { Color32::from_rgb(20, 38, 64) } else { Color32::TRANSPARENT }).stroke(Stroke::NONE));
                            if resp.clicked() { self.selected_claim = Some(i); }
                        }
                    }
                    DashTab::Entities => {
                        for e in ir.entities.iter().take(46) {
                            let selected = self.selected_entity.as_deref() == Some(e.id.as_str());
                            let resp = ui.add(egui::Button::new(RichText::new(format!("{:<12} {}", format!("[{}]", e.kind), truncate_chars(&e.name, 76))).monospace().color(if selected { C_TEXT } else { C_MUTED }).size(11.1)).fill(if selected { Color32::from_rgb(20, 38, 64) } else { Color32::TRANSPARENT }).stroke(Stroke::NONE));
                            if resp.clicked() { self.selected_entity = Some(e.id.clone()); }
                        }
                    }
                    DashTab::Preview => {
                        let target = ir.sample.primary_candidate.as_deref().unwrap_or(&ir.sample.target);
                        for (i, line) in read_preview_lines(target, 40).iter().enumerate() {
                            let color = if line.trim_start().starts_with("//") || line.trim_start().starts_with("#") { Color32::from_rgb(106, 153, 117) } else if line.contains("http") || line.contains("key") { Color32::from_rgb(220, 179, 110) } else { Color32::from_rgb(170, 190, 214) };
                            ui.label(RichText::new(format!("{:>3}  {}", i + 1, line)).monospace().color(color).size(10.9));
                        }
                    }
                }
            });
            ui.separator();
            ui.horizontal(|ui| {
                badge(ui, &ir.sample.format.to_uppercase(), C_CYAN);
                badge(ui, &format!("{} entities", ir.entities.len()), C_MUTED);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ghost_button(ui, tr(lang, "dash.open_workbench")) { self.view = View::Workbench; }
                });
            });
        });
    }

    fn dashboard_claims(&mut self, ui: &mut egui::Ui, ir: &AnalysisIR) {
        let lang = self.lang;
        let frame = card_frame();
        frame.show(ui, |ui| {
            ui.set_min_width(280.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Findings & Claims").color(C_TEXT).size(14.6).strong());
                badge(ui, &format!("All ({})", ir.claims.len()), C_BLUE);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { if ghost_button(ui, tr(lang, "dash.evidence_arrow")) { self.view = View::Evidence; } });
            });
            ui.add_space(2.0);
            egui::ScrollArea::vertical().id_salt("dash_claims_scroll").max_height(360.0).show(ui, |ui| {
                if ir.claims.is_empty() {
                    ui.add_space(20.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("No static claims").color(C_TEXT).size(14.6).strong());
                        ui.label(RichText::new("The current rules found no import/string/JS clues. Try a JS/TS project or PE binary.").color(C_MUTED).size(11.7));
                    });
                }
                for (i, c) in ir.claims.iter().enumerate() {
                    let color = claim_color(&c.state);
                    let resp = flat_card().show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                let (r, p) = ui.allocate_painter(Vec2::new(14.0, 26.0), egui::Sense::hover());
                                let pts = vec![Pos2::new(r.rect.center().x, r.rect.center().y - 6.0), Pos2::new(r.rect.center().x + 6.0, r.rect.center().y + 5.0), Pos2::new(r.rect.center().x - 6.0, r.rect.center().y + 5.0)];
                                p.add(egui::Shape::convex_polygon(pts, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 60), Stroke::new(1.2_f32, color)));
                                ui.label(RichText::new(&c.category).color(C_TEXT).size(12.9).strong());
                            });
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, c.state.as_str().to_uppercase().as_str(), color); });
                        });
                        ui.label(RichText::new(truncate_chars(&c.statement, 150)).color(C_MUTED).size(11.5));
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("evidence {}", c.evidence_ids.first().map(|s| s.as_str()).unwrap_or("-"))).color(C_DIM).size(10.6).monospace());
                            ui.label(RichText::new(format!("· confidence {}", c.confidence)).color(C_DIM).size(10.6));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { if ui.add(egui::Button::new(RichText::new("Details ›").color(C_CYAN).size(11.1)).fill(Color32::TRANSPARENT).stroke(Stroke::NONE)).clicked() { self.selected_claim = Some(i); self.view = View::Evidence; } });
                        });
                    });
                    let _ = resp;
                }
            });
            ui.separator();
            ui.label(RichText::new("Static claims are clues only. Confirmation requires dynamic evidence from an isolated guest.").color(C_DIM).size(10.6));
        });
    }

    fn dashboard_right(&mut self, ui: &mut egui::Ui, ir: &AnalysisIR, _detected: usize, _confirmed: usize, _unverified: usize) {
        let lang = self.lang;
        let count_kw = |kws: &[&str]| -> usize { ir.claims.iter().filter(|c| { let cat = c.category.to_ascii_lowercase(); kws.iter().any(|k| cat.contains(k)) }).count() };
        let axes = [
            ("Network", (count_kw(&["network", "url", "endpoint", "http"]) as f32 / 3.0).min(1.0)),
            ("File/Reg", (count_kw(&["file-system", "registry"]) as f32 / 3.0).min(1.0)),
            ("GUI/Rend", (count_kw(&["gui", "render"]) as f32 / 2.0).min(1.0)),
            ("Native", (count_kw(&["dynamic-load", "crypto", "process"]) as f32 / 3.0).min(1.0)),
            ("Code/JS", (count_kw(&["routes", "ipc", "dynamic-code"]) as f32 / 3.0).min(1.0)),
        ];
        let frame = card_frame();
        frame.show(ui, |ui| {
            ui.set_min_width(240.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Capability Breakdown").color(C_TEXT).size(14.0).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, "STATIC", C_CYAN); });
            });
            draw_radar(ui, Vec2::new(ui.available_width().max(220.0), 182.0), &axes, C_BLUE);
            ui.horizontal(|ui| { dot(ui, C_BLUE); ui.label(RichText::new("Static clue coverage (not runtime confirmation)").color(C_MUTED).size(10.6)); });
        });
        ui.add_space(8.0);
        let frame = card_frame();
        frame.show(ui, |ui| {
            ui.set_min_width(240.0);
            section_caption(ui, tr(lang, "dash.runtime_model"));
            summary_line(ui, C_GREEN, "Offline policy", "network=none");
            summary_line(ui, if self.vm_probe.qemu_available { C_GREEN } else { C_AMBER }, "QEMU embedded", if self.vm_probe.qemu_available { "found" } else { "missing" });
            summary_line(ui, if self.vm_probe.whpx_acceleration.starts_with("available") { C_GREEN } else { C_AMBER }, "WHPX acceleration", &truncate_chars(&self.vm_probe.whpx_acceleration, 28));
            summary_line(ui, if self.vm_probe.guest_image_ready { C_GREEN } else { C_AMBER }, "Guest image", if self.vm_probe.guest_image_ready { "ready" } else { "not built" });
            summary_line(ui, if self.model_status.reachable { C_GREEN } else { C_AMBER }, "Local model", if self.model_status.reachable { "llama.cpp online" } else { "heuristic offline" });
            summary_line(ui, C_PURPLE, "Model roles", &format!("{} defined", self.roles.len()));
            ui.add_space(5.0);
            ui.horizontal(|ui| {
                if self.pipeline_active { badge(ui, "PIPELINE RUNNING…", C_CYAN); }
                else if primary_button(ui, tr(lang, "dash.run_8role")) { self.start_model_pipeline(); }
                if ghost_button(ui, tr(lang, "dash.runtime_arrow")) { self.view = View::Runtime; }
            });
        });
    }
}

#[allow(dead_code)]
fn graph_layer_defs() -> [(&'static str, Color32); 10] {
    [
        ("sample", C_CYAN), ("module", C_GREEN), ("file", Color32::from_rgb(96, 165, 250)),
        ("registry-ref", C_AMBER), ("library", C_PURPLE), ("route", C_TEAL),
        ("ipc-channel", C_AMBER), ("endpoint", C_RED), ("string", Color32::from_rgb(125, 180, 220)), ("import", C_MUTED),
    ]
}

fn paint_entity_graph(painter: &egui::Painter, rect: Rect, ir: &AnalysisIR, selected: Option<&str>, max_per_col: usize, node_size: Vec2, font_size: f32) -> Vec<(Rect, String)> {
    painter.rect_filled(rect, 6.0, Color32::from_rgb(7, 13, 24));
    painter.rect_stroke(rect, 6.0, Stroke::new(1.0_f32, Color32::from_rgb(24, 38, 62)));
    let mut gx = rect.left() + 22.0;
    while gx < rect.right() { let mut gy = rect.top() + 20.0; while gy < rect.bottom() { painter.circle_filled(Pos2::new(gx, gy), 0.8, Color32::from_rgb(24, 38, 60)); gy += 28.0; } gx += 28.0; }
    let cols: Vec<(Color32, Vec<&Entity>)> = vec![
        (C_CYAN, ir.entities.iter().filter(|e| e.kind == "sample").take(2).collect()),
        (C_GREEN, ir.entities.iter().filter(|e| e.kind == "module" || e.kind == "file").take(max_per_col.max(2)).collect()),
        (C_PURPLE, ir.entities.iter().filter(|e| matches!(e.kind.as_str(), "library" | "route" | "ipc-channel" | "endpoint" | "registry-ref")).take(max_per_col).collect()),
        (Color32::from_rgb(125, 180, 220), ir.entities.iter().filter(|e| e.kind == "string").take(max_per_col).collect()),
        (C_MUTED, ir.entities.iter().filter(|e| e.kind == "import").take(max_per_col).collect()),
    ];
    let active: Vec<(Color32, Vec<&Entity>)> = cols.into_iter().filter(|(_, v)| !v.is_empty()).collect();
    let n = active.len().max(1) as f32;
    let margin_x = (node_size.x * 0.55).min(54.0) + 6.0;
    let usable_w = (rect.width() - margin_x * 2.0).max(10.0);
    let spacing = if active.len() > 1 { usable_w / (n - 1.0) } else { usable_w };
    let node_w = node_size.x.min((spacing - 6.0).max(42.0));
    let node_sz = Vec2::new(node_w, node_size.y);
    let mut pos: std::collections::HashMap<&str, Pos2> = std::collections::HashMap::new();
    for (ci, (_, members)) in active.iter().enumerate() {
        let x = if active.len() == 1 { rect.center().x } else { rect.left() + margin_x + ci as f32 * usable_w / (n - 1.0).max(1.0) };
        let usable_h = rect.height() - 56.0;
        let step = usable_h / (members.len() as f32 + 0.2);
        for (mi, e) in members.iter().enumerate() {
            let y = rect.top() + 34.0 + (mi as f32 + 0.6) * step;
            pos.insert(e.id.as_str(), Pos2::new(x, y));
        }
    }
    for r in ir.relations.iter().take(300) {
        if let (Some(a), Some(b)) = (pos.get(r.from.as_str()), pos.get(r.to.as_str())) {
            painter.line_segment([*a, *b], Stroke::new(0.9_f32, Color32::from_rgba_unmultiplied(88, 140, 196, 48)));
        }
    }
    let mut hits = Vec::new();
    for (_, members) in active.iter() {
        for e in members.iter() {
            if let Some(p) = pos.get(e.id.as_str()) {
                let color = kind_color(&e.kind);
                let nr = Rect::from_center_size(*p, node_sz);
                let sel = selected == Some(e.id.as_str());
                painter.rect_filled(nr, 5.0, if sel { Color32::from_rgb(25, 51, 84) } else { Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 24) });
                painter.rect_stroke(nr, 5.0, Stroke::new(if sel { 1.7 } else { 1.0_f32 }, if sel { C_CYAN } else { Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 170) }));
                painter.circle_filled(Pos2::new(nr.left() + 8.0, nr.center().y), 2.2, color);
                let max_chars = ((node_sz.x - 20.0) / (font_size * 0.60)).max(4.0) as usize;
                painter.text(Pos2::new(nr.center().x + 4.0, nr.center().y), Align2::CENTER_CENTER, truncate_chars(&e.name, max_chars), FontId::proportional(font_size), C_TEXT);
                hits.push((nr, e.id.clone()));
            }
        }
    }
    hits
}


impl StudioApp {
    fn page_workbench(&mut self, ui: &mut egui::Ui, ir: Option<&AnalysisIR>) {
        let lang = self.lang;
        let Some(ir) = ir else {
            page_title(ui, tr(lang, "wb.caption"), tr(lang, "wb.no_sample"), tr(lang, "wb.no_sample_desc"));
            return;
        };
        let file_name = Path::new(&ir.sample.target).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "sample".into());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr(lang, "wb.caption")).color(C_CYAN).size(11.1).strong());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&file_name).color(C_TEXT).size(20.5).strong());
                    badge(ui, &ir.sample.format.to_uppercase(), C_CYAN);
                    badge(ui, &format!("{} entities", ir.entities.len()), C_MUTED);
                    badge(ui, &format!("{} evidence", ir.evidence.len()), C_PURPLE);
                });
            });
            ui.allocate_ui_with_layout(Vec2::new(560.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ghost_button(ui, tr(lang, "wb.behavior_arrow")) { self.view = View::Behavior; }
                if ghost_button(ui, tr(lang, "nav.dashboard")) { self.view = View::Dashboard; }
                if ui_surface_state(ir) != UiSurfaceState::Empty && ghost_button(ui, tr(lang, "wb.ui_inspector")) { self.wb_center_tab = WbCenterTab::Mapped; self.wb_right_tab = WbRightTab::UiSurface; self.wb_scroll_to_region = true; }
            });
        });
        ui.add_space(4.0);

        let total_w = ui.available_width();
        let left_w = 214.0;
        let right_w = (total_w * 0.32).clamp(300.0, 560.0);
        let center_w = (total_w - left_w - right_w - 20.0).max(360.0);
        ui.horizontal_top(|ui| {
            // Left entity tree
            ui.allocate_ui_with_layout(Vec2::new(left_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.horizontal(|ui| { section_caption(ui, tr(lang, "wb.entities_tree")); ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, &format!("{}", ir.entities.len()), C_BLUE); }); });
                    ui.separator();
                    egui::ScrollArea::vertical().id_salt("wb_tree").max_height(492.0).show(ui, |ui| {
                        let mut last_kind = "";
                        for e in ir.entities.iter().filter(|e| e.kind != "section").take(96) {
                            if e.kind != last_kind { last_kind = &e.kind; ui.add_space(3.0); ui.label(RichText::new(format!("▸ {}", e.kind.to_uppercase())).color(kind_color(&e.kind)).size(10.4).strong()); }
                            let sel = self.selected_entity.as_deref() == Some(e.id.as_str());
                            let resp = ui.add(egui::Button::new(RichText::new(format!("   {}", truncate_chars(&e.name, 28))).monospace().color(if sel { C_TEXT } else { C_MUTED }).size(10.9)).fill(if sel { Color32::from_rgb(20, 38, 64) } else { Color32::TRANSPARENT }).stroke(Stroke::NONE));
                            if resp.clicked() { self.selected_entity = Some(e.id.clone()); }
                        }
                    });
                });
            });
            ui.add_space(8.0);
            // Center code/data viewer
            ui.allocate_ui_with_layout(Vec2::new(center_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(center_w - 24.0);
                    let is_binary = matches!(ir.sample.format.as_str(), "pe" | "elf" | "macho" | "binary" | "native");
                    if is_binary && self.wb_center_tab == WbCenterTab::Preview { self.wb_center_tab = WbCenterTab::Hex; }
                    ui.horizontal_wrapped(|ui| {
                        section_caption(ui, tr(lang, "wb.code_viewer"));
                        if tab_button(ui, tr(lang, "wb.tab.ui_code"), self.wb_center_tab == WbCenterTab::Mapped) { self.wb_center_tab = WbCenterTab::Mapped; self.wb_right_tab = WbRightTab::UiSurface; self.wb_scroll_to_region = true; }
                        if tab_button(ui, tr(lang, "wb.tab.disassembly"), self.wb_center_tab == WbCenterTab::Disassembly) { self.wb_center_tab = WbCenterTab::Disassembly; }
                        if tab_button(ui, tr(lang, "wb.tab.strings"), self.wb_center_tab == WbCenterTab::Strings) { self.wb_center_tab = WbCenterTab::Strings; }
                        if tab_button(ui, tr(lang, "wb.tab.hex"), self.wb_center_tab == WbCenterTab::Hex) { self.wb_center_tab = WbCenterTab::Hex; }
                        if !is_binary && tab_button(ui, tr(lang, "dash.tab.preview"), self.wb_center_tab == WbCenterTab::Preview) { self.wb_center_tab = WbCenterTab::Preview; }
                    });
                    ui.separator();
                    let target = ir.sample.primary_candidate.clone().unwrap_or_else(|| ir.sample.target.clone());
                    egui::ScrollArea::vertical().id_salt("wb_center_scroll").max_height(474.0).show(ui, |ui| {
                        match self.wb_center_tab {
                            WbCenterTab::Mapped => {
                                let state = ui_surface_state(ir);
                                if state != UiSurfaceState::DedicatedAppModel {
                                    if let Some(next) = ui_surface_empty_panel(ui, ir, lang, state, true) { self.view = next; }
                                } else {
                                let active = self.wb_hover_region.clone().or_else(|| self.wb_selected_region.clone());
                                let dock = is_dock_sample(ir);
                                let mapped = mapped_ui_lines(dock, &file_name);
                                ui.horizontal_wrapped(|ui| {
                                    badge(ui, "STATIC MAPPING", C_AMBER);
                                    badge(ui, "RECONSTRUCTED · NOT ORIGINAL SOURCE", C_MUTED);
                                    if let Some(a) = active.as_deref() { let info = ui_region_info(a); badge(ui, &format!("Inspector: {}", truncate_chars(info.selector, 34)), C_CYAN); }
                                });
                                ui.label(RichText::new(if dock { "Simulated DemoApp surface → reconstructed API mapping. Hover a region on the right to highlight; click to pin. NOT original source and NOT runtime-captured evidence." } else { "No bespoke UI model for this sample; generic simulated mapping. Hover a region on the right to highlight; NOT original source." }).color(C_MUTED).size(10.8));
                                ui.add_space(4.0);
                                let mut scrolled = false;
                                egui::ScrollArea::vertical().id_salt("wb_mapped_scroll").max_height(486.0).show(ui, |ui| {
                                    for (i, line) in mapped.iter().enumerate() {
                                        let hi = active.as_deref().map(|a| mapped_region_matches(line.region, a)).unwrap_or(false);
                                        let (tag_txt, tag_col) = match line.tag { "IMPORT" => ("IMPORT", C_GREEN), "STATIC CLUE" => ("CLUE", C_AMBER), "EVIDENCE" => ("EVID", C_PURPLE), "LAYER" => ("LAYER", C_DIM), _ => ("MAPPED", C_MUTED) };
                                        let frame = egui::Frame::none().fill(if hi { Color32::from_rgb(21, 47, 80) } else { Color32::TRANSPARENT }).stroke(if hi { Stroke::new(1.0_f32, C_CYAN) } else { Stroke::NONE }).rounding(egui::Rounding::same(4.0)).inner_margin(egui::Margin::symmetric(6.0, 2.0));
                                        let resp = frame.show(ui, |ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(RichText::new(format!("{:>3}", i + 1)).monospace().color(if hi { C_CYAN } else { C_DIM }).size(10.4));
                                                ui.label(RichText::new(format!("{:<5}", tag_txt)).monospace().color(tag_col).size(9.6));
                                                ui.label(RichText::new(truncate_chars(&line.text, 128)).monospace().color(if line.tag == "LAYER" { C_MUTED } else if hi { C_TEXT } else { Color32::from_rgb(178, 196, 220) }).size(11.0));
                                            });
                                        });
                                        if hi && !scrolled { ui.scroll_to_rect(resp.response.rect, Some(egui::Align::Center)); scrolled = true; self.wb_scroll_to_region = false; }
                                    }
                                });
                                if !scrolled { self.wb_scroll_to_region = false; }

                                }
                            }
                            WbCenterTab::Preview => {
                                if is_binary {
                                    ui.label(RichText::new("Binary sample — text preview disabled. Use Hex, Strings, or Disassembly.").color(C_MUTED).size(12.3));
                                } else {
                                for (i, line) in read_preview_lines(&target, 56).iter().enumerate() {
                                    let t = line.trim_start();
                                    let color = if t.starts_with("//") || t.starts_with('#') || t.starts_with("/*") { Color32::from_rgb(106, 153, 117) } else if t.starts_with("const ") || t.starts_with("function ") || t.starts_with("import ") || t.starts_with("class ") { Color32::from_rgb(147, 172, 227) } else { Color32::from_rgb(176, 194, 216) };
                                    ui.label(RichText::new(format!("{:>4}  {}", i + 1, line)).monospace().color(color).size(11.2));
                                }
                            }
                                }
                            WbCenterTab::Hex => {
                                for line in hex_lines(&target, 34) { ui.label(RichText::new(line).monospace().color(Color32::from_rgb(134, 190, 226)).size(11.1)); }
                            }
                            WbCenterTab::Strings => {
                                let mut shown = 0;
                                for e in ir.entities.iter().filter(|e| e.kind == "string") {
                                    let sel = self.selected_entity.as_deref() == Some(e.id.as_str());
                                    let off = e.address.as_deref().unwrap_or("");
                                    let resp = ui.add(egui::Button::new(RichText::new(format!("{:<16}  {}", off, truncate_chars(&e.name, 88))).monospace().color(if sel { C_TEXT } else { Color32::from_rgb(170, 190, 214) }).size(11.1)).fill(if sel { Color32::from_rgb(20, 38, 64) } else { Color32::TRANSPARENT }).stroke(Stroke::NONE));
                                    if resp.clicked() { self.selected_entity = Some(e.id.clone()); }
                                    shown += 1; if shown >= 120 { break; }
                                }
                                if shown == 0 { ui.label(RichText::new("No extracted ASCII strings for this sample (binary strings are extracted for PE/ELF).").color(C_MUTED).size(12.3)); }
                            }
                            WbCenterTab::Disassembly => {
                                let exe_ok = self.plugin_paths.get("org.omnire.static-disasm").and_then(|x| x.as_ref()).is_some();
                                ui.horizontal(|ui| {
                                    badge(ui, if exe_ok { "static-disasm.exe READY" } else { "ADAPTER MISSING" }, if exe_ok { C_GREEN } else { C_AMBER });
                                    badge(ui, "iced-x86", C_PURPLE);
                                    badge(ui, "entry window only", C_MUTED);
                                    if exe_ok && !self.pipeline_active && primary_button(ui, tr(lang, "wb.disassemble")) { self.run_static_disasm(); }
                                });
                                ui.label(RichText::new("Runs the bundled static adapter on host over bytes only; the target is never executed. Full function recovery is a later milestone.").color(C_DIM).size(10.8));
                                ui.add_space(4.0);
                                if self.disasm_analysis_id.as_deref() == Some(ir.analysis_id.as_str()) {
                                    if let Some(v) = &self.disasm_preview {
                                        let sample = &v["sample"];
                                        ui.label(RichText::new(format!("entry {}  ·  file offset {}  ·  image base {}  ·  {} instructions", sample["entry"], sample["entryFileOffset"], sample["imageBase"], v["instructions"].as_array().map(|a| a.len()).unwrap_or(0))).color(C_CYAN).size(11.1).monospace());
                                        ui.separator();
                                        if let Some(arr) = v["instructions"].as_array() {
                                            for ins in arr.iter().take(80) {
                                                let addr = ins["address"].as_str().unwrap_or("");
                                                let bytes = ins["bytes"].as_str().unwrap_or("");
                                                let text = ins["text"].as_str().unwrap_or("");
                                                ui.label(RichText::new(format!("{:<12}  {:<22}  {}", addr, bytes, text)).monospace().color(Color32::from_rgb(166, 195, 224)).size(10.9));
                                            }
                                        }
                                    }
                                } else {
                                    ui.add_space(8.0);
                                    ui.label(RichText::new("No disassembly preview yet for this session. Click the button above to run the bundled static-disasm adapter.").color(C_MUTED).size(11.7));
                                }
                            }
                        }
                    });
                    ui.separator();
                    ui.horizontal(|ui| {
                        badge(ui, &ir.sample.format.to_uppercase(), C_CYAN);
                        ui.label(RichText::new(truncate_chars(&ir.sample.target, 64)).color(C_MUTED).size(10.8).monospace());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new(format!("SHA {}…", ir.sample.sha256.as_deref().unwrap_or("dir").get(0..12).unwrap_or("dir"))).color(C_DIM).size(10.6)); });
                    });
                });
            });
            ui.add_space(8.0);
            // Right tabs panel
            ui.allocate_ui_with_layout(Vec2::new(right_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.horizontal(|ui| {
                        section_caption(ui, tr(lang, "wb.inspector"));
                        if self.wb_right_tab == WbRightTab::UiSurface {
                            let st = ui_surface_state(ir);
                            if st == UiSurfaceState::DedicatedAppModel { badge(ui, "SIMULATED", C_AMBER); }
                            else if st == UiSurfaceState::Empty { badge(ui, tr(lang, "wb.ui_surface.empty.badge"), C_AMBER); }
                            else { badge(ui, tr(lang, "wb.ui_surface.runtime_badge"), C_GREEN); }
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        if tab_button(ui, tr(lang, "wb.tab.graph"), self.wb_right_tab == WbRightTab::Graph) { self.wb_right_tab = WbRightTab::Graph; }
                        if tab_button(ui, tr(lang, "wb.tab.imports"), self.wb_right_tab == WbRightTab::Imports) { self.wb_right_tab = WbRightTab::Imports; }
                        if tab_button(ui, tr(lang, "wb.tab.evidence"), self.wb_right_tab == WbRightTab::Evidence) { self.wb_right_tab = WbRightTab::Evidence; }
                        if tab_button(ui, tr(lang, "wb.tab.ui_surface"), self.wb_right_tab == WbRightTab::UiSurface) { self.wb_right_tab = WbRightTab::UiSurface; self.wb_center_tab = WbCenterTab::Mapped; self.wb_scroll_to_region = true; }
                    });
                    ui.separator();
                    match self.wb_right_tab {
                        WbRightTab::Graph => {
                            let (resp, painter) = ui.allocate_painter(Vec2::new(ui.available_width().max(250.0), 252.0), egui::Sense::click());
                            let hits = paint_entity_graph(&painter, resp.rect, ir, self.selected_entity.as_deref(), 3, Vec2::new(72.0, 19.0), 7.8);
                            if resp.clicked() { if let Some(pt) = resp.interact_pointer_pos() { for (r, id) in hits { if r.contains(pt) { self.selected_entity = Some(id); } } } }
                            ui.label(RichText::new(format!("{} nodes · {} relations · click a node", ir.entities.len(), ir.relations.len())).color(C_DIM).size(10.6));
                        }
                        WbRightTab::Imports => {
                            egui::ScrollArea::vertical().id_salt("wb_imports").max_height(360.0).show(ui, |ui| {
                                ui.label(RichText::new("LIBRARIES").color(C_PURPLE).size(10.4).strong());
                                for e in ir.entities.iter().filter(|e| e.kind == "library").take(60) {
                                    let resp = ui.add(egui::Button::new(RichText::new(format!("  {}", truncate_chars(&e.name, 36))).monospace().color(C_MUTED).size(11.0)).fill(Color32::TRANSPARENT).stroke(Stroke::NONE));
                                    if resp.clicked() { self.selected_entity = Some(e.id.clone()); }
                                }
                                ui.add_space(4.0);
                                ui.label(RichText::new("IMPORTS").color(C_BLUE).size(10.4).strong());
                                for e in ir.entities.iter().filter(|e| e.kind == "import").take(70) {
                                    let sel = self.selected_entity.as_deref() == Some(e.id.as_str());
                                    let resp = ui.add(egui::Button::new(RichText::new(format!("  {}", truncate_chars(&e.name, 38))).monospace().color(if sel { C_TEXT } else { C_MUTED }).size(11.0)).fill(if sel { Color32::from_rgb(20, 38, 64) } else { Color32::TRANSPARENT }).stroke(Stroke::NONE));
                                    if resp.clicked() { self.selected_entity = Some(e.id.clone()); }
                                }
                            });
                        }
                        WbRightTab::Evidence => {
                            egui::ScrollArea::vertical().id_salt("wb_evidence").max_height(230.0).show(ui, |ui| {
                                for (i, e) in ir.evidence.iter().enumerate() {
                                    let marker = match e.trust_domain { TrustDomain::HostObserved => "HOST", TrustDomain::GuestObserved => "GUEST", TrustDomain::ModelInferred => "MODEL", TrustDomain::ToolDerived => "TOOL" };
                                    if ui.selectable_label(self.selected_evidence == Some(i), RichText::new(format!("{} · {}", marker, truncate_chars(&e.title, 32))).size(11.2)).clicked() { self.selected_evidence = Some(i); }
                                }
                            });
                            if let Some(i) = self.selected_evidence {
                                if let Some(e) = ir.evidence.get(i) {
                                    ui.separator();
                                    ui.label(RichText::new(&e.title).color(C_CYAN).size(12.3).strong());
                                    ui.label(RichText::new(truncate_chars(&e.summary, 420)).color(C_MUTED).size(10.8));
                                }
                            }
                        }
                        WbRightTab::UiSurface => {
                            let state = ui_surface_state(ir);
                            if state != UiSurfaceState::DedicatedAppModel {
                                egui::ScrollArea::vertical().id_salt("wb_ui_surface_empty").max_height(560.0).show(ui, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        section_caption(ui, tr(lang, "wb.ui_surface.caption"));
                                        badge(ui, if state == UiSurfaceState::Empty { tr(lang, "wb.ui_surface.empty.badge") } else { tr(lang, "wb.ui_surface.runtime_badge") }, if state == UiSurfaceState::Empty { C_AMBER } else { C_GREEN });
                                        badge(ui, tr(lang, "wb.ui_surface.not_runtime"), C_RED);
                                    });
                                    ui.add_space(4.0);
                                    if let Some(next) = ui_surface_empty_panel(ui, ir, lang, state, false) { self.view = next; }
                                });
                            } else {
                            let dock = true;
                            let title = "DemoApp".to_string();
                            egui::ScrollArea::vertical().id_salt("wb_ui_surface").max_height(560.0).show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    section_caption(ui, tr(lang, "wb.simulated_ui"));
                                    badge(ui, "STATIC-DERIVED", C_AMBER);
                                    badge(ui, "NOT RUNTIME", C_RED);
                                });
                                ui.label(RichText::new("Simulated DemoApp runtime view inferred from static Claims/Imports. Hover a region to highlight mapped UI code on the left; click to pin. Not actual runtime capture.").color(C_MUTED).size(10.6));
                                ui.add_space(4.0);
                                let sw = ui.available_width().max(240.0);
                                let (resp, painter) = ui.allocate_painter(Vec2::new(sw, 300.0), egui::Sense::click());
                                let current_active = self.wb_hover_region.clone().or_else(|| self.wb_selected_region.clone());
                                let pointer = resp.hover_pos().filter(|p| resp.rect.contains(*p));
                                let hits = paint_ui_surface(&painter, resp.rect, &title, current_active.as_deref(), pointer, dock);
                                let mut new_hover: Option<String> = None;
                                if let Some(pt) = pointer {
                                    if let Some((_, id)) = hits.iter().rev().find(|(r, _)| r.contains(pt)) { new_hover = Some((*id).to_string()); }
                                }
                                if new_hover != self.wb_hover_region {
                                    if new_hover.is_some() { self.wb_scroll_to_region = true; ui.ctx().request_repaint(); }
                                    self.wb_hover_region = new_hover;
                                }
                                if resp.clicked() {
                                    if let Some(pt) = resp.interact_pointer_pos() {
                                        if let Some((_, id)) = hits.iter().rev().find(|(r, _)| r.contains(pt)) {
                                            self.wb_selected_region = Some((*id).to_string());
                                            self.wb_hover_region = Some((*id).to_string());
                                            self.wb_center_tab = WbCenterTab::Mapped;
                                            self.wb_scroll_to_region = true;
                                        }
                                    }
                                }
                                let active = self.wb_hover_region.clone().or_else(|| self.wb_selected_region.clone());
                                ui.add_space(5.0);
                                flat_card().show(ui, |ui| {
                                    if let Some(id) = active.as_deref() {
                                        let info = ui_region_info(id);
                                        ui.horizontal_wrapped(|ui| { badge(ui, "INSPECTING", C_CYAN); ui.label(RichText::new(info.name).color(C_TEXT).size(12.2).strong()); });
                                        ui.label(RichText::new(info.selector).color(C_CYAN).size(10.2).monospace());
                                        ui.label(RichText::new(info.hint).color(C_MUTED).size(10.6));
                                        let count = mapped_ui_lines(dock, &file_name).iter().filter(|l| mapped_region_matches(l.region, id)).count();
                                        ui.label(RichText::new(format!("mapped code lines: {}  ·  pinned={}", count, self.wb_selected_region.as_deref() == Some(id))).color(C_DIM).size(10.0));
                                    } else {
                                        ui.label(RichText::new("HOVER A REGION").color(C_TEXT).size(11.8).strong());
                                        ui.label(RichText::new("Hover the simulated view: menu bar, main window, preview window, context menu, dock shelf, icons, tooltip, glass/reflection layers.").color(C_MUTED).size(10.4));
                                    }
                                });
                                ui.add_space(5.0);
                                ui.label(RichText::new("RENDER LAYERS · click to pin").color(C_MUTED).size(10.4).strong());
                                for (code, name, region) in UI_LAYERS {
                                    let sel = self.wb_selected_region.as_deref() == Some(region);
                                    let r = ui.add(egui::Button::new(RichText::new(format!("{:<3}  {}", code, name)).color(if sel { C_CYAN } else { C_MUTED }).size(10.8)).fill(if sel { Color32::from_rgb(18, 40, 68) } else { Color32::TRANSPARENT }).stroke(if sel { Stroke::new(1.0_f32, C_CYAN) } else { Stroke::NONE }).min_size(Vec2::new(ui.available_width(), 22.0)));
                                    if r.clicked() { self.wb_selected_region = Some(region.to_string()); self.wb_hover_region = Some(region.to_string()); self.wb_center_tab = WbCenterTab::Mapped; self.wb_scroll_to_region = true; }
                                }
                            });
                        }
                            }
                    }
                    if self.wb_right_tab != WbRightTab::UiSurface {
                        ui.separator();
                        if let Some(eid) = self.selected_entity.as_deref() {
                            if let Some(e) = ir.entities.iter().find(|e| e.id == eid) {
                                flat_card().show(ui, |ui| {
                                    ui.horizontal(|ui| { dot(ui, kind_color(&e.kind)); ui.label(RichText::new(format!("[{}]", e.kind)).color(kind_color(&e.kind)).size(10.9).strong()); });
                                    ui.label(RichText::new(truncate_chars(&e.name, 70)).color(C_TEXT).size(11.7).strong());
                                    if let Some(a) = &e.address { ui.label(RichText::new(format!("location: {}", a)).color(C_MUTED).size(10.6).monospace()); }
                                    let rel_count = ir.relations.iter().filter(|r| r.from == e.id || r.to == e.id).count();
                                    ui.label(RichText::new(format!("relations: {}", rel_count)).color(C_DIM).size(10.6));
                                });
                            }
                        }
                    }
                });
            });
        });
        ui.add_space(8.0);
        let frame = flat_card();
        frame.show(ui, |ui| {
            ui.horizontal(|ui| {
                section_caption(ui, tr(lang, "wb.output"));
                ui.label(RichText::new(self.output_log.last().cloned().unwrap_or_else(|| "Ready.".into())).color(C_MUTED).size(10.8).monospace());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ghost_button(ui, tr(lang, "wb.open_pipeline")) { self.view = View::Pipeline; }
                    badge(ui, "STATIC ONLY", C_CYAN);
                });
            });
        });
    }
}

fn role_label(s: RoleStatus) -> &'static str {
    match s { RoleStatus::Pending => "PENDING", RoleStatus::Running => "RUNNING", RoleStatus::Done => "DONE", RoleStatus::Failed => "FAILED" }
}
fn role_color(s: RoleStatus) -> Color32 {
    match s { RoleStatus::Pending => C_DIM, RoleStatus::Running => C_CYAN, RoleStatus::Done => C_GREEN, RoleStatus::Failed => C_RED }
}

fn pipeline_stage(ui: &mut egui::Ui, num: usize, title: &str, desc: &str, status: RoleStatus, detail: &str, active: bool) {
    let col = role_color(status);
    let fill = if active { Color32::from_rgb(18, 33, 56) } else { Color32::from_rgb(13, 21, 36) };
    egui::Frame::none().fill(fill).stroke(Stroke::new(if active { 1.4 } else { 1.0_f32 }, if active { C_BLUE } else { Color32::from_rgb(28, 42, 64) })).rounding(egui::Rounding::same(8.0)).inner_margin(egui::Margin::same(10.0)).show(ui, |ui| {
        ui.horizontal(|ui| {
            let (r, p) = ui.allocate_painter(Vec2::splat(28.0), egui::Sense::hover());
            p.circle_filled(r.rect.center(), 12.0, Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 28));
            p.circle_stroke(r.rect.center(), 12.0, Stroke::new(1.3_f32, col));
            if status == RoleStatus::Done { p.text(r.rect.center(), Align2::CENTER_CENTER, "✓", FontId::proportional(13.0), col); }
            else { p.text(r.rect.center(), Align2::CENTER_CENTER, num.to_string(), FontId::proportional(10.5), col); }
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).color(C_TEXT).size(14.0).strong());
                    badge(ui, role_label(status), col);
                });
                ui.label(RichText::new(desc).color(C_MUTED).size(11.2));
                if !detail.is_empty() { ui.label(RichText::new(truncate_chars(detail, 110)).color(C_DIM).size(10.6)); }
            });
        });
    });
}

impl StudioApp {
    fn page_behavior(&mut self, ui: &mut egui::Ui, ir: Option<&AnalysisIR>) {
        let lang = self.lang;
        let Some(ir) = ir else { page_title(ui, tr(lang, "behavior.caption"), tr(lang, "behavior.title"), tr(lang, "behavior.no_sample")); return; };
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_title(ui, tr(lang, "behavior.caption"), tr(lang, "behavior.title"), tr(lang, "behavior.desc"));
            });
            ui.allocate_ui_with_layout(Vec2::new(420.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                badge(ui, "STATIC RELATIONS", C_CYAN);
                badge(ui, "CLICK TO INSPECT", C_BLUE);
                if ghost_button(ui, tr(lang, "dash.open_workbench")) { self.view = View::Workbench; }
            });
        });
        ui.add_space(2.0);
        let total_w = ui.available_width();
        let left_w = 210.0;
        let right_w = 270.0;
        let center_w = (total_w - left_w - right_w - 20.0).max(380.0);
        ui.horizontal_top(|ui| {
            // Left: stats + hot entities
            ui.allocate_ui_with_layout(Vec2::new(left_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.label(RichText::new("STATS").color(C_MUTED).size(11.1).strong());
                    summary_line(ui, C_BLUE, "Entities", &format!("{}", ir.entities.len()));
                    summary_line(ui, C_CYAN, "Relations", &format!("{}", ir.relations.len()));
                    summary_line(ui, C_PURPLE, "Evidence", &format!("{}", ir.evidence.len()));
                    summary_line(ui, C_AMBER, "Claims", &format!("{}", ir.claims.len()));
                });
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.label(RichText::new("HOT ENTITIES").color(C_MUTED).size(11.1).strong());
                    ui.label(RichText::new("Highest degree — the load-bearing nodes").color(C_DIM).size(10.4));
                    ui.add_space(3.0);
                    let mut deg: Vec<(usize, &Entity)> = ir.entities.iter().map(|e| (ir.relations.iter().filter(|r| r.from == e.id || r.to == e.id).count(), e)).collect();
                    deg.sort_by_key(|(d, _)| std::cmp::Reverse(*d));
                    egui::ScrollArea::vertical().id_salt("hot_entities").max_height(420.0).show(ui, |ui| {
                        for (d, e) in deg.into_iter().filter(|(d, _)| *d > 0).take(16) {
                            let sel = self.selected_entity.as_deref() == Some(e.id.as_str());
                            let resp = ui.add(egui::Button::new(RichText::new(format!("  {:<24} {:>2}", truncate_chars(&e.name, 24), d)).monospace().color(if sel { C_TEXT } else { C_MUTED }).size(10.8)).fill(if sel { Color32::from_rgb(20, 38, 64) } else { Color32::TRANSPARENT }).stroke(Stroke::NONE));
                            if resp.clicked() { self.selected_entity = Some(e.id.clone()); }
                        }
                        if ir.relations.is_empty() { ui.label(RichText::new("No relations in this IR yet.").color(C_DIM).size(11.1)); }
                    });
                });
            });
            ui.add_space(8.0);
            // Center graph canvas
            ui.allocate_ui_with_layout(Vec2::new(center_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                let (resp, painter) = ui.allocate_painter(Vec2::new(center_w.max(360.0), 620.0), egui::Sense::click());
                let hits = paint_entity_graph(&painter, resp.rect, ir, self.selected_entity.as_deref(), 8, Vec2::new(108.0, 27.0), 9.4);
                painter.text(Pos2::new(resp.rect.left() + 14.0, resp.rect.top() + 14.0), Align2::LEFT_CENTER, "STATIC CAUSAL GRAPH", FontId::proportional(9.5), C_MUTED);
                painter.text(Pos2::new(resp.rect.right() - 14.0, resp.rect.top() + 14.0), Align2::RIGHT_CENTER, format!("{} nodes · {} edges", ir.entities.len(), ir.relations.len()), FontId::proportional(9.0), C_DIM);
                // legend
                let ly = resp.rect.bottom() - 18.0;
                let mut lx = resp.rect.left() + 14.0;
                for (label, color) in [("hot / selected", C_CYAN), ("clue", C_BLUE), ("library", C_PURPLE), ("endpoint / route", C_TEAL)] {
                    painter.circle_filled(Pos2::new(lx, ly), 3.0, color);
                    painter.text(Pos2::new(lx + 7.0, ly), Align2::LEFT_CENTER, label, FontId::proportional(8.5), C_MUTED);
                    lx += 112.0;
                }
                if resp.clicked() { if let Some(pt) = resp.interact_pointer_pos() { for (r, id) in hits { if r.contains(pt) { self.selected_entity = Some(id); } } } }
            });
            ui.add_space(8.0);
            // Right inspector
            ui.allocate_ui_with_layout(Vec2::new(right_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    if let Some(eid) = self.selected_entity.as_deref() {
                        if let Some(e) = ir.entities.iter().find(|e| e.id == eid) {
                            ui.label(RichText::new("SELECTED NODE").color(C_CYAN).size(11.1).strong());
                            ui.horizontal(|ui| { dot(ui, kind_color(&e.kind)); ui.label(RichText::new(&e.kind).color(kind_color(&e.kind)).size(11.7).strong()); });
                            ui.label(RichText::new(truncate_chars(&e.name, 54)).color(C_TEXT).size(13.4).strong());
                            if let Some(a) = &e.address { ui.label(RichText::new(format!("location: {}", a)).color(C_MUTED).size(10.6).monospace()); }
                            if let Some(s) = &e.source { ui.label(RichText::new(format!("source: {}", truncate_chars(s, 40))).color(C_DIM).size(10.6)); }
                            if !e.tags.is_empty() { ui.label(RichText::new(format!("tags: {}", e.tags.join(", "))).color(C_MUTED).size(10.6)); }
                            ui.separator();
                            let rels: Vec<&Relation> = ir.relations.iter().filter(|r| r.from == e.id || r.to == e.id).collect();
                            ui.label(RichText::new(format!("NEIGHBORS ({})", rels.len())).color(C_MUTED).size(10.6).strong());
                            egui::ScrollArea::vertical().id_salt("neighbors").max_height(190.0).show(ui, |ui| {
                                for r in rels.iter().take(20) {
                                    let (other_id, dir) = if r.from == e.id { (&r.to, "→") } else { (&r.from, "←") };
                                    let other = ir.entities.iter().find(|x| &x.id == other_id).map(|x| x.name.clone()).unwrap_or_else(|| other_id.clone());
                                    ui.label(RichText::new(format!("  {} [{}] {}", dir, r.kind, truncate_chars(&other, 26))).monospace().color(C_MUTED).size(10.5));
                                }
                                if rels.is_empty() { ui.label(RichText::new("Leaf node — no relations yet.").color(C_DIM).size(10.8)); }
                            });
                            ui.separator();
                            ui.horizontal(|ui| { if ghost_button(ui, tr(lang, "behavior.open_workbench")) { self.view = View::Workbench; } });
                        }
                    } else {
                        ui.label(RichText::new("NOTHING SELECTED").color(C_TEXT).size(13.4).strong());
                        ui.add_space(4.0);
                        ui.label(RichText::new("Click any node on the graph or a hot entity on the left to inspect its neighbors and evidence.").color(C_MUTED).size(11.7));
                        ui.add_space(6.0);
                        ui.separator();
                        ui.label(RichText::new("HOW TO READ THIS").color(C_MUTED).size(10.6).strong());
                        ui.label(RichText::new("Edges are derived from static structure and string/JS clues. They do not prove runtime reachability or causality.").color(C_DIM).size(10.9));
                        ui.add_space(4.0);
                        badge(ui, "EVIDENCE-BACKED STATIC GRAPH", C_CYAN);
                    }
                });
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.label(RichText::new("NEXT BEST EVIDENCE").color(C_TEXT).size(13.5).strong());
                    for u in ir.unknowns.iter().take(3) {
                        ui.horizontal(|ui| { badge(ui, u.priority.to_uppercase().as_str(), if u.priority == "high" { C_AMBER } else { C_MUTED }); });
                        ui.label(RichText::new(truncate_chars(&u.question, 120)).color(C_MUTED).size(11.0));
                    }
                    ui.add_space(4.0);
                    if self.pipeline_active { badge(ui, "MODEL PIPELINE RUNNING", C_CYAN); }
                    else if primary_button(ui, tr(lang, "pipeline.run_local")) { self.start_model_pipeline(); }
                });
            });
        });
    }

    fn page_pipeline(&mut self, ui: &mut egui::Ui, ir: Option<&AnalysisIR>) {
        let lang = self.lang;
        let roles = self.role_states.clone();
        let role_by = |id: &str| roles.iter().find(|r| r.id == id).cloned();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_title(ui, tr(lang, "pipeline.caption"), tr(lang, "pipeline.title"), tr(lang, "pipeline.desc"));
            });
            ui.allocate_ui_with_layout(Vec2::new(420.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.pipeline_active { badge(ui, "PIPELINE RUNNING…", C_CYAN); }
                else if primary_button(ui, tr(lang, "pipeline.run_8role")) { self.start_model_pipeline(); }
                badge(ui, if self.model_status.reachable { "LOCAL MODEL ONLINE" } else { "MODEL OFFLINE" }, if self.model_status.reachable { C_GREEN } else { C_AMBER });
            });
        });
        ui.add_space(2.0);
        // Agent state machine strip (reference 05: explicit phases)
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                section_caption(ui, tr(lang, "pipeline.state_machine"));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new("explicit phases · guarded transitions · no silent host fallback").color(C_DIM).size(10.6)); });
            });
            ui.add_space(3.0);
            let planner_done = role_by("planner").map(|r| r.status == RoleStatus::Done).unwrap_or(false);
            let reviewer_done = role_by("reviewer").map(|r| r.status == RoleStatus::Done).unwrap_or(false);
            let has_ir = ir.is_some();
            let states = [
                ("1", "Intake", if has_ir { RoleStatus::Done } else { RoleStatus::Pending }),
                ("2", "Plan", if planner_done { RoleStatus::Done } else if self.pipeline_active { RoleStatus::Running } else { RoleStatus::Pending }),
                ("3", "Act / Tools", if has_ir { RoleStatus::Done } else { RoleStatus::Pending }),
                ("4", "Validate", if has_ir { RoleStatus::Done } else { RoleStatus::Pending }),
                ("5", "Independent Review", if reviewer_done { RoleStatus::Done } else { RoleStatus::Pending }),
                ("6", "Report", if has_ir { RoleStatus::Done } else { RoleStatus::Pending }),
            ];
            ui.horizontal_wrapped(|ui| {
                for (i, (num, name, st)) in states.iter().enumerate() {
                    let col = role_color(*st);
                    egui::Frame::none().fill(Color32::from_rgb(12, 21, 37)).stroke(Stroke::new(1.0_f32, if *st == RoleStatus::Running { C_BLUE } else { Color32::from_rgb(28, 42, 64) })).rounding(egui::Rounding::same(6.0)).inner_margin(egui::Margin::symmetric(10.0, 5.0)).show(ui, |ui| {
                        ui.horizontal(|ui| { ui.label(RichText::new(*num).color(col).size(11.1).strong()); ui.label(RichText::new(*name).color(if *st == RoleStatus::Pending { C_MUTED } else { C_TEXT }).size(11.7).strong()); });
                    });
                    if i + 1 < states.len() { ui.label(RichText::new("→").color(C_DIM).size(12.9)); }
                }
            });
        });
        ui.add_space(8.0);
        let total_w = ui.available_width();
        let left_w = (total_w * 0.42).clamp(360.0, 520.0);
        let right_w = (total_w - left_w - 12.0).max(340.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(left_w, 730.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.horizontal(|ui| { ui.label(RichText::new("Autonomous pipeline").color(C_TEXT).size(15.7).strong()); ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, if self.pipeline_active { "LIVE" } else if ir.is_some() { "IDLE · READY" } else { "WAITING" }, if self.pipeline_active { C_CYAN } else { C_MUTED }); }); });
                    ui.label(RichText::new("Plan → Scope → Analyze → Validate → Review → Report").color(C_MUTED).size(11.7));
                    ui.add_space(5.0);
                    let planner = role_by("planner"); let analyst = role_by("static-analyst"); let reviewer = role_by("reviewer"); let writer = role_by("spec-writer");
                    let active_id = roles.iter().find(|r| r.status == RoleStatus::Running).map(|r| r.id.clone());
                    let intake_detail = ir.map(|i| format!("{} · {}", i.sample.format, studio_core::util::format_size(i.sample.size))).unwrap_or_default();
                    let plan_detail = planner.as_ref().map(|r| r.detail.clone()).unwrap_or_default();
                    let static_detail = ir.map(|i| format!("{} claims · {} evidence · {} entities", i.claims.len(), i.evidence.len(), i.entities.len())).unwrap_or_default();
                    let review_detail = reviewer.as_ref().map(|r| r.detail.clone()).unwrap_or_default();
                    let spec_detail = writer.as_ref().map(|r| r.detail.clone()).unwrap_or_default();
                    let report_detail = ir.map(|i| i.analysis_id.clone()).unwrap_or_default();
                    pipeline_stage(ui, 1, "Intake", "Normalize input, hash sample, create Analysis IR", if ir.is_some() { RoleStatus::Done } else { RoleStatus::Pending }, &intake_detail, false);
                    pipeline_stage(ui, 2, "Plan", "Planner role: goals, tool plan, open questions", planner.as_ref().map(|r| r.status).unwrap_or(RoleStatus::Pending), &plan_detail, active_id.as_deref() == Some("planner"));
                    pipeline_stage(ui, 3, "Static Analysis", "Static Analyst role + deterministic parser / JS rules", analyst.as_ref().map(|r| r.status).unwrap_or(if ir.is_some() { RoleStatus::Done } else { RoleStatus::Pending }), &static_detail, active_id.as_deref() == Some("static-analyst"));
                    pipeline_stage(ui, 4, "Validate", "Evidence/IR constraints checked; dynamic gaps recorded as Unknown", if ir.is_some() { RoleStatus::Done } else { RoleStatus::Pending }, "", false);
                    pipeline_stage(ui, 5, "Independent Review", "Reviewer role with independent context critiques claims", reviewer.as_ref().map(|r| r.status).unwrap_or(RoleStatus::Pending), &review_detail, active_id.as_deref() == Some("reviewer"));
                    pipeline_stage(ui, 6, "Spec Draft", "Spec Writer role drafts only Detected/unverified items", writer.as_ref().map(|r| r.status).unwrap_or(RoleStatus::Pending), &spec_detail, active_id.as_deref() == Some("spec-writer"));
                    pipeline_stage(ui, 7, "Report", "Analysis IR + Markdown + Evidence CAS persisted", if ir.is_some() { RoleStatus::Done } else { RoleStatus::Pending }, &report_detail, false);
                    if !self.model_status.reachable {
                        ui.add_space(4.0);
                        ui.label(RichText::new("Local model endpoint offline: role stages stay pending, deterministic static analysis still works.").color(C_AMBER).size(10.9));
                    }
                });
            });
            ui.add_space(10.0);
            ui.allocate_ui_with_layout(Vec2::new(right_w, 730.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.horizontal(|ui| { ui.label(RichText::new("Activity").color(C_TEXT).size(15.7).strong()); ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new("8 role prompts · full advisory pipeline").color(C_DIM).size(10.6)); }); });
                    ui.add_space(2.0);
                    egui::ScrollArea::vertical().id_salt("role_activity").max_height(530.0).show(ui, |ui| {
                        for (idx, r) in roles.iter().enumerate() {
                            let executed = PIPELINE_ROLE_IDS.contains(&r.id.as_str());
                            let st = if executed { r.status } else { RoleStatus::Pending };
                            let col = role_color(st);
                            let selected = self.pipeline_selected_role.as_deref() == Some(r.id.as_str());
                            let frame = egui::Frame::none().fill(if selected { Color32::from_rgb(19, 34, 58) } else { Color32::from_rgb(13, 21, 36) }).stroke(Stroke::new(if selected { 1.3 } else { 1.0_f32 }, if selected { C_BLUE } else { Color32::from_rgb(28, 42, 64) })).rounding(egui::Rounding::same(7.0)).inner_margin(egui::Margin::same(9.0));
                            let desc = if executed { if !r.detail.is_empty() { r.detail.clone() } else if st == RoleStatus::Running { "running local inference…".into() } else { truncate_chars(&self.roles[idx].system_prompt, 120) } } else { format!("prompt only · schema {}", r.schema) };
                            let resp = frame.show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    let (pr, p) = ui.allocate_painter(Vec2::splat(26.0), egui::Sense::hover());
                                    let initials: String = r.title.split_whitespace().take(2).map(|w| w.chars().next().unwrap_or('R')).collect();
                                    p.circle_filled(pr.rect.center(), 12.0, Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 26));
                                    p.circle_stroke(pr.rect.center(), 12.0, Stroke::new(1.1_f32, Color32::from_rgba_unmultiplied(col.r(), col.g(), col.b(), 140)));
                                    p.text(pr.rect.center(), Align2::CENTER_CENTER, initials, FontId::proportional(9.0), col);
                                    ui.label(RichText::new(&r.title).color(C_TEXT).size(13.5).strong());
                                    ui.label(RichText::new(&r.id).color(C_DIM).size(10.4).monospace());
                                    if r.independent { badge(ui, "INDEPENDENT", C_PURPLE); }
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        if executed { badge(ui, role_label(st), col); if let Some(v) = r.valid_json { badge(ui, if v { "JSON" } else { "TEXT" }, if v { C_GREEN } else { C_AMBER }); } }
                                        else { badge(ui, "READY", C_DIM); }
                                    });
                                });
                                ui.label(RichText::new(truncate_chars(&desc, 118)).color(C_MUTED).size(10.8));
                            });
                            if resp.response.clicked() { self.pipeline_selected_role = Some(r.id.clone()); }
                            ui.add_space(4.0);
                        }
                    });
                });
            });
        });
        ui.add_space(8.0);
        // Output panel
        let ir_path_opt = ir.map(|i| self.data_dir.join("sessions").join(&i.analysis_id).join("analysis-ir.json"));
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                section_caption(ui, tr(lang, "wb.output"));
                let selected_role = self.pipeline_selected_role.clone().and_then(|id| role_by(&id));
                if let Some(r) = &selected_role { badge(ui, &r.title, C_CYAN); if let Some(v) = r.valid_json { badge(ui, if v { "VALID JSON" } else { "UNSTRUCTURED TEXT" }, if v { C_GREEN } else { C_AMBER }); } }
                if let Some(p) = &ir_path_opt {
                    if ghost_button(ui, tr(lang, "pipeline.static_tests")) {
                        match run_static_test_suite(&self.data_dir, p) {
                            Ok(rep) => { let msg = format!("Static test suite: {}/{} passed, failed={}, skipped={}", rep.passed, rep.results.len(), rep.failed, rep.skipped); self.append_log(msg.clone()); self.status = msg.clone(); let _ = self.load_ir_file(p); }
                            Err(e) => { let msg = format!("Static test suite failed: {}", e); self.append_log(msg.clone()); self.status = msg; }
                        }
                    }
                    if ghost_button(ui, tr(lang, "pipeline.build_dossier")) {
                        match run_static_dossier(&self.data_dir, p, None) {
                            Ok(rep) => { let msg = format!("Static dossier (static-dossier) [{}]: {}", rep.overall, rep.output_dir); self.append_log(msg.clone()); self.status = msg.clone(); let _ = self.load_ir_file(p); }
                            Err(e) => { let msg = format!("Reconstruction failed: {}", e); self.append_log(msg.clone()); self.status = msg; }
                        }
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new(format!("{} log lines", self.output_log.len())).color(C_DIM).size(10.6)); });
            });
            ui.separator();
            ui.columns(2, |cols| {
                cols[0].vertical(|ui| {
                    ui.label(RichText::new("ROLE OUTPUT").color(C_MUTED).size(10.4).strong());
                    egui::ScrollArea::vertical().id_salt("role_output").max_height(190.0).show(ui, |ui| {
                        if let Some(id) = &self.pipeline_selected_role {
                            if let Some(r) = roles.iter().find(|r| &r.id == id) {
                                if r.output.is_empty() { ui.label(RichText::new(if r.status == RoleStatus::Pending { "Role not executed yet. Run the 8-role local pipeline." } else { "Waiting for output…" }).color(C_DIM).size(11.2)); }
                                else { ui.label(RichText::new(&r.output).monospace().color(Color32::from_rgb(176, 198, 224)).size(10.8)); }
                            }
                        } else { ui.label(RichText::new("Select a role card above to inspect its structured output.").color(C_DIM).size(11.2)); }
                    });
                });
                cols[1].vertical(|ui| {
                    ui.label(RichText::new("LIVE LOG").color(C_MUTED).size(10.4).strong());
                    egui::ScrollArea::vertical().id_salt("live_log").max_height(190.0).show(ui, |ui| {
                        for line in self.output_log.iter().rev().take(18).collect::<Vec<_>>().into_iter().rev() {
                            ui.label(RichText::new(format!("› {}", line)).monospace().color(Color32::from_rgb(142, 177, 208)).size(10.5));
                        }
                    });
                });
            });
        });
        ui.add_space(8.0);
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                section_caption(ui, tr(lang, "pipeline.assistant"));
                badge(ui, "LOCAL MODEL", C_GREEN);
                badge(ui, "OFFLINE BY DEFAULT · BAIDU ONLY ON KNOWLEDGE BOUNDARY", C_AMBER);
                if self.chat_active { badge(ui, "THINKING…", C_CYAN); }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new("no external API · no login · host config never cached").color(C_DIM).size(10.0)); });
            });
            ui.label(RichText::new("Chat / RE learning / workstation diagnostics. Offline by default; Baidu domains are allowed only when the local model emits KNOWLEDGE_BOUNDARY (strict allowlist, no off-site redirects, no API, no cookies, no login).").color(C_MUTED).size(10.8));
            if self.chat_log.is_empty() {
                ui.label(RichText::new("Try: 'What can this workstation do?' - 'Explain the relationship between the PE import table and IAT' - 'Diagnose the workstation state'").color(C_DIM).size(10.6));
            }
            for (role, msg) in self.chat_log.iter().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
                let col = if role == "user" { C_CYAN } else { C_TEXT };
                ui.label(RichText::new(format!("{}: {}", if role == "user" { "You" } else { "Assistant" }, truncate_chars(msg, 760))).color(col).size(11.0));
            }
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let avail = (ui.available_width() - 120.0).max(180.0);
                let resp = ui.add(egui::TextEdit::singleline(&mut self.chat_input).hint_text("Ask about reverse engineering, this workstation, or request a study note…").desired_width(avail).font(egui::TextStyle::Body));
                let enter = resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let clicked = ui.add_enabled(!self.chat_active, egui::Button::new("Send")).clicked() || (enter && !self.chat_active && !self.chat_input.trim().is_empty());
                if clicked { self.send_chat(); }
            });
            ui.label(RichText::new("Permissions: full authority only inside workstation data dir; model process is isolated (env_clear, sandbox cwd/tmp, 127.0.0.1 loopback, no tools, no web UI).").color(C_DIM).size(10.0));
        });
    }
}

fn stage_card(ui: &mut egui::Ui, num: &str, title: &str, sub: &str, color: Color32, status: &str) {
    egui::Frame::none().fill(C_CARD).stroke(Stroke::new(1.0_f32, C_BORDER)).rounding(egui::Rounding::same(8.0)).inner_margin(egui::Margin::same(10.0)).show(ui, |ui| {
        ui.set_min_width(142.0);
        ui.horizontal(|ui| { badge(ui, num, color); ui.label(RichText::new(status).color(if status == "READY" { C_GREEN } else { C_AMBER }).size(10.0).strong()); });
        ui.add_space(2.0);
        ui.label(RichText::new(title).color(C_TEXT).size(13.5).strong());
        ui.label(RichText::new(sub).color(C_MUTED).size(10.8));
    });
}

fn paint_er_box(painter: &egui::Painter, rect: Rect, title: &str, header: Color32, rows: &[(String, String)]) {
    painter.rect_filled(rect, 5.0, Color32::from_rgb(11, 19, 32));
    painter.rect_stroke(rect, 5.0, Stroke::new(1.0_f32, Color32::from_rgb(36, 54, 82)));
    let header_rect = Rect::from_min_size(rect.min, Vec2::new(rect.width(), 24.0));
    painter.rect_filled(header_rect, 5.0, Color32::from_rgba_unmultiplied(header.r(), header.g(), header.b(), 210));
    painter.text(Pos2::new(rect.left() + 8.0, header_rect.center().y), Align2::LEFT_CENTER, title, FontId::proportional(12.0), Color32::WHITE);
    let mut y = header_rect.bottom() + 13.0;
    let row_h = 17.0;
    let max_chars_key = ((rect.width() * 0.34) / 5.6).max(8.0) as usize;
    let max_chars_val = ((rect.width() * 0.62) / 5.8).max(10.0) as usize;
    for (k, v) in rows {
        if y + row_h > rect.bottom() - 2.0 { break; }
        painter.text(Pos2::new(rect.left() + 8.0, y), Align2::LEFT_CENTER, truncate_chars(k, max_chars_key), FontId::monospace(9.9), C_CYAN);
        painter.text(Pos2::new(rect.left() + rect.width() * 0.40, y), Align2::LEFT_CENTER, truncate_chars(v, max_chars_val), FontId::monospace(9.9), C_TEXT);
        y += row_h;
    }
}

impl StudioApp {
    fn page_render(&mut self, ui: &mut egui::Ui, ir: Option<&AnalysisIR>) {
        let lang = self.lang;
        let render_ev = fs::read_to_string(self.data_dir.join("guest-actions").join("render-evidence-v2.json")).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
        let render_cov = render_ev.as_ref().and_then(|v| v.get("coverage")).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let render_cov_label = if render_cov.is_empty() { "NO FRAME CAPTURED" } else { studio_core::render_capture::coverage_label(&render_cov) };
        let render_cov_color = match render_cov.as_str() { "pixels-only" => C_AMBER, "frame-only" => C_CYAN, "pipeline-partial" => C_PURPLE, "pipeline-complete" => C_GREEN, _ => C_DIM };
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_title(ui, tr(lang, "render.caption"), tr(lang, "render.title"), tr(lang, "render.desc"));
            });
            ui.allocate_ui_with_layout(Vec2::new(420.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                badge(ui, if self.vm_probe.ready { "GUEST READY" } else { "GUEST BLOCKED" }, if self.vm_probe.ready { C_GREEN } else { C_AMBER });
                badge(ui, render_cov_label, render_cov_color);
                if ghost_button(ui, tr(lang, "render.broker_arrow")) { self.view = View::Runtime; }
            });
        });
        ui.add_space(2.0);
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| { section_caption(ui, tr(lang, "render.pipeline")); ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new("application frame capture ≠ DWM composition capture").color(C_DIM).size(10.6)); }); });
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                stage_card(ui, "01", "UI / Scene", "Windows, control trees, scene graph", C_CYAN, "PLAN");
                ui.label(RichText::new("→").color(C_DIM));
                stage_card(ui, "02", "Layout / Compose", "D2D / DirectComposition", C_TEAL, "PLAN");
                ui.label(RichText::new("→").color(C_DIM));
                stage_card(ui, "03", "Draw Calls", "D3D11 Draw*/Clear", C_BLUE, "PLAN");
                ui.label(RichText::new("→").color(C_DIM));
                stage_card(ui, "04", "WARP / GPU API", "WARP device + DXGI", C_AMBER, "PLAN");
                ui.label(RichText::new("→").color(C_DIM));
                stage_card(ui, "05", "Shader / RT", "DXBC / DXIL · textures", C_PURPLE, "PLAN");
                ui.label(RichText::new("→").color(C_DIM));
                stage_card(ui, "06", "Correlated Code", "function / pseudo / resource", C_GREEN, "PLAN");
            });
        });
        ui.add_space(8.0);
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_caption(ui, tr(lang, "render.evidence"));
                badge(ui, render_cov_label, render_cov_color);
                if let Some(ev) = &render_ev {
                    let backend = ev.get("backend").and_then(|v| v.as_str()).unwrap_or("?");
                    let frames = ev.get("frames").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
                    let fallback = ev.get("fallbackUsed").and_then(|v| v.as_bool()).unwrap_or(false);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(format!("backend={} · frames={} · fallback={}", backend, frames, fallback)).color(C_MUTED).size(10.4).monospace());
                    });
                } else {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new("run: OmniREStudio --guest-action render-capture --json").color(C_DIM).size(10.2).monospace());
                    });
                }
            });
            if let Some(ev) = &render_ev {
                ui.add_space(3.0);
                if let Some(reason) = ev.get("fallbackReason").and_then(|v| v.as_str()) { ui.label(RichText::new(format!("L1 fallback reason: {}", reason)).color(C_AMBER).size(10.4).monospace()); }
                let lims = ev.get("limitations").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                for l in lims.iter().take(3) { ui.label(RichText::new(format!("• {}", l.as_str().unwrap_or(""))).color(C_MUTED).size(10.3)); }
                let frames = ev.get("frames").and_then(|v| v.as_array()).cloned().unwrap_or_default();
                for fr in frames.iter().take(2) {
                    let w = fr.get("width").and_then(|v| v.as_u64()).unwrap_or(0); let h = fr.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
                    let sha = fr.get("imageSha256").and_then(|v| v.as_str()).unwrap_or(""); let path = fr.get("artifactPath").and_then(|v| v.as_str()).unwrap_or("");
                    ui.label(RichText::new(format!("frame: {}×{} · {} · sha256 {}… · {}", w, h, fr.get("format").and_then(|v| v.as_str()).unwrap_or("?"), sha.chars().take(16).collect::<String>(), path)).color(C_CYAN).size(10.2).monospace());
                    let has_pipeline = fr.get("drawCalls").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false);
                    ui.label(RichText::new(if has_pipeline { "pipeline arrays present (L2/L3)" } else { "pixels only — drawCalls/shaders/resources/swapchain omitted (never faked as empty pipeline arrays)" }).color(C_DIM).size(10.0));
                }
            } else {
                ui.add_space(3.0);
                ui.label(RichText::new("No render-evidence-v2.json found under data/guest-actions. L0 = GDI only; L1 = Frame only (DXGI Desktop Duplication, automatic fallback to L0); L2 D3D11 pipeline trace = pipeline-partial (host Frida, --render-trace-d3d11 --target <exe>); L3 D2D pipeline trace = pipeline-partial (host Frida, --render-trace-d2d --target <exe>).").color(C_DIM).size(10.4));
            }
        });
        ui.add_space(8.0);
        self.page_guest_render_capture(ui);
        ui.add_space(8.0);
        let total_w = ui.available_width();
        let left_w = (total_w * 0.62).max(420.0);
        let right_w = (total_w - left_w - 12.0).max(280.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(left_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    let (resp, painter) = ui.allocate_painter(Vec2::new(ui.available_width().max(400.0), 292.0), egui::Sense::hover());
                    let r = resp.rect;
                    painter.rect_filled(r, 6.0, Color32::from_rgb(7, 13, 24));
                    painter.rect_stroke(r, 6.0, Stroke::new(1.0_f32, Color32::from_rgb(24, 38, 62)));
                    // draw empty frame illustration
                    let fr = Rect::from_center_size(r.center() + Vec2::new(0.0, -12.0), Vec2::new(270.0, 150.0));
                    painter.rect_filled(fr, 8.0, Color32::from_rgb(10, 18, 31));
                    painter.rect_stroke(fr, 8.0, Stroke::new(1.2_f32, Color32::from_rgb(39, 63, 98)));
                    for i in 0..7 { let y = fr.top() + 18.0 + i as f32 * 17.0; painter.line_segment([Pos2::new(fr.left() + 18.0, y), Pos2::new(fr.right() - 18.0 - (i % 3) as f32 * 30.0, y)], Stroke::new(2.0_f32, Color32::from_rgb(24, 39, 63))); }
                    painter.text(r.center() + Vec2::new(0.0, 84.0), Align2::CENTER_CENTER, "NO RENDER FRAME CAPTURED", FontId::proportional(12.5), C_MUTED);
                    painter.text(r.center() + Vec2::new(0.0, 103.0), Align2::CENTER_CENTER, "QEMU guest + render-capture adapter are required; the broker fails closed", FontId::proportional(9.3), C_DIM);
                    painter.text(Pos2::new(r.left() + 12.0, r.top() + 13.0), Align2::LEFT_CENTER, "RenderFrame IR · empty", FontId::monospace(9.0), C_DIM);
                });
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.label(RichText::new("Capture Layers & Honest Limitations").color(C_TEXT).size(13.4).strong());
                    for line in [
                        "R1  WARP bootstrap: create a WARP device, render calibration frame, read back staging texture; record backend=warp and WARP/driver version.",
                        "R2  API hooks: DXGI Present / D3D11 Create*Shader, Draw*, Clear* / D2D — capture call args, pipeline state, shader bytecode and resource bindings.",
                        "R3  Frame readback: correlate Present with render-target snapshot + frame hash; record captureLimitations when a target is not readable (MSAA / protected surfaces).",
                        "R4  Optional passthrough: forward calls to the real device without claiming pixel-identical parity with hardware GPU output.",
                        "DWM caveat: dwm.exe composites in a separate process; application-side hooks capture application frames, NOT DWM composite frames. Final frame capture uses PrintWindow / Desktop Duplication when available.",
                        "Shader bytecode is captured at shader/PSO creation; disassembly is derived output, never labeled original source.",
                    ] { ui.label(RichText::new(format!("• {}", line)).color(C_MUTED).size(11.2)); }
                });
            });
            ui.add_space(10.0);
            ui.allocate_ui_with_layout(Vec2::new(right_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.label(RichText::new("Capture Gate").color(C_TEXT).size(13.4).strong());
                    summary_line(ui, if self.vm_probe.qemu_available { C_GREEN } else { C_AMBER }, "QEMU binary", if self.vm_probe.qemu_available { "bundled" } else { "missing" });
                    summary_line(ui, if whpx_available(&self.vm_probe) { C_GREEN } else { C_AMBER }, tr(lang, "settings.probe.whpx"), &truncate_chars(&self.vm_probe.whpx_acceleration, 40));
                    summary_line(ui, if self.vm_probe.guest_image_ready { C_GREEN } else { C_AMBER }, "Guest image", if self.vm_probe.guest_image_ready { "ready" } else { "not built" });
                    summary_line(ui, if ir.is_some() { C_GREEN } else { C_MUTED }, "Static render clues", &format!("{}", ir.map(|x| x.claims.iter().filter(|c| c.category == "render").count()).unwrap_or(0)));
                    ui.add_space(4.0);
                    ui.label(RichText::new("ISO source detected").color(C_MUTED).size(10.8).strong());
                    ui.label(RichText::new(truncate_chars(self.vm_probe.iso_source.as_deref().unwrap_or("not found"), 46)).color(C_DIM).size(10.4).monospace());
                    ui.add_space(5.0);
                    if primary_button(ui, tr(lang, "runtime.test_broker")) { self.test_broker_failclosed(); }
                });
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.label(RichText::new("RenderFrame IR contract (planned)").color(C_TEXT).size(13.5).strong());
                    for line in [
                        "{\"schema\":\"render-frame/v1\",",
                        " \"frameId\":\"...\", \"backend\":\"warp|native|passthrough\",",
                        " \"api\":\"d3d11|d2d1|dxgi\", \"frameHash\":\"sha256:...\",",
                        " \"drawCalls\":[], \"pipelineStates\":[], \"shaders\":[],",
                        " \"renderTargets\":[], \"resources\":[],",
                        " \"captureLimitations\":[ ... ]}",
                    ] { ui.label(RichText::new(line).monospace().color(Color32::from_rgb(152, 183, 216)).size(10.3)); }
                    ui.add_space(4.0);
                    badge(ui, "NOT YET IMPLEMENTED", C_AMBER);
                });
                if let Some(ir) = ir {
                    let render_claims: Vec<_> = ir.claims.iter().filter(|c| c.category == "render").collect();
                    if !render_claims.is_empty() {
                        ui.add_space(8.0);
                        card_frame().show(ui, |ui| {
                            ui.set_min_width(right_w - 24.0);
                            ui.label(RichText::new("Static render clues").color(C_TEXT).size(13.5).strong());
                            for c in render_claims { ui.label(RichText::new(truncate_chars(&c.statement, 150)).color(C_MUTED).size(10.8)); }
                        });
                    }
                }
            });
        });
    }

    fn page_evidence(&mut self, ui: &mut egui::Ui, ir: Option<&AnalysisIR>) {
        let lang = self.lang;
        let Some(ir) = ir else { page_title(ui, tr(lang, "nav.evidence"), tr(lang, "evidence.title"), tr(lang, "evidence.no_sample")); return; };
        ui.horizontal(|ui| {
            ui.vertical(|ui| { page_title(ui, tr(lang, "evidence.caption"), tr(lang, "evidence.title"), tr(lang, "evidence.desc")); });
            ui.allocate_ui_with_layout(Vec2::new(420.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                badge(ui, "STABLE IDs", C_CYAN);
                badge(ui, &format!("{} evidence", ir.evidence.len()), C_PURPLE);
                if ghost_button(ui, tr(lang, "evidence.analysis_lab")) { self.view = View::Workbench; }
            });
        });
        ui.add_space(2.0);
        let total_w = ui.available_width();
        let left_w = 190.0;
        let right_w = 262.0;
        let center_w = (total_w - left_w - right_w - 20.0).max(380.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(left_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.label(RichText::new("ANALYSIS IR").color(C_MUTED).size(11.1).strong());
                    ui.label(RichText::new("Evidence Graph").color(C_TEXT).size(13.4).strong());
                    ui.add_space(3.0);
                    for (label, count, color) in [
                        ("Samples", 1usize, C_CYAN), ("Entities", ir.entities.len(), C_BLUE), ("Relations", ir.relations.len(), C_TEAL),
                        ("Evidence", ir.evidence.len(), C_PURPLE), ("Claims", ir.claims.len(), C_GREEN), ("Unknowns", ir.unknowns.len(), C_AMBER),
                        ("Tool routes", ir.tool_routing.len(), C_MUTED), ("Model roles", self.roles.len(), C_PINK_FALLBACK),
                    ] {
                        ui.horizontal(|ui| { dot(ui, color); ui.label(RichText::new(label).color(C_MUTED).size(11.7)); ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new(format!("{}", count)).color(C_TEXT).size(11.7).strong()); }); });
                    }
                    ui.separator();
                    ui.label(RichText::new("TRUST DOMAINS").color(C_MUTED).size(10.6).strong());
                    for (label, color) in [("HostObserved", C_GREEN), ("GuestObserved", C_CYAN), ("ToolDerived", C_BLUE), ("ModelInferred", C_PURPLE)] {
                        ui.horizontal(|ui| { dot(ui, color); ui.label(RichText::new(label).color(C_MUTED).size(11.0)); });
                    }
                    ui.separator();
                    ui.label(RichText::new("NotObserved ≠ unimplemented. Dynamic behavior is Unverified until a guest experiment observes it.").color(C_DIM).size(10.4));
                });
            });
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(Vec2::new(center_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                let (resp, painter) = ui.allocate_painter(Vec2::new(center_w.max(360.0), 598.0), egui::Sense::hover());
                let r = resp.rect;
                painter.rect_filled(r, 6.0, Color32::from_rgb(7, 13, 24));
                painter.rect_stroke(r, 6.0, Stroke::new(1.0_f32, Color32::from_rgb(24, 38, 62)));
                let bx = |fx: f32, fy: f32, fw: f32, fh: f32| Rect::from_min_size(Pos2::new(r.left() + fx * r.width(), r.top() + fy * r.height()), Vec2::new(fw * r.width(), fh * r.height()));
                let b_sample = bx(0.035, 0.07, 0.27, 0.21);
                let b_claims = bx(0.37, 0.045, 0.30, 0.30);
                let b_entities = bx(0.705, 0.08, 0.265, 0.31);
                let b_evidence = bx(0.065, 0.50, 0.31, 0.33);
                let b_unknowns = bx(0.52, 0.52, 0.35, 0.27);
                // connectors first
                for ((a, b), label) in [((b_sample.right_center(), b_claims.left_center()), "derives"), ((b_sample.right_bottom(), b_evidence.left_top()), "hashed"), ((b_evidence.right_center(), b_entities.left_center()), "supports"), ((Pos2::new(b_claims.center().x, b_claims.bottom()), b_unknowns.left_top()), "gaps"), ((b_claims.right_bottom(), b_evidence.right_top()), "cites")] {
                    let _ = label;
                    painter.line_segment([a, b], Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(90, 140, 200, 110)));
                }
                let sample_rows = vec![
                    ("target".to_string(), truncate_chars(Path::new(&ir.sample.target).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default().as_str(), 20)),
                    ("format".to_string(), ir.sample.format.clone()),
                    ("size".to_string(), studio_core::util::format_size(ir.sample.size)),
                    ("sha256".to_string(), ir.sample.sha256.as_deref().unwrap_or("dir").chars().take(16).collect::<String>()),
                    ("files".to_string(), format!("{}", ir.sample.files)),
                ];
                paint_er_box(&painter, b_sample, "samples", C_CYAN, &sample_rows);
                let claim_rows: Vec<(String, String)> = ir.claims.iter().take(5).map(|c| (truncate_chars(&c.id, 11), format!("{} · {}", truncate_chars(&c.category, 12), c.state.as_str()))).collect();
                paint_er_box(&painter, b_claims, "claims", C_GREEN, &claim_rows);
                let mut kind_counts: BTreeMap<&str, usize> = BTreeMap::new();
                for e in &ir.entities { *kind_counts.entry(e.kind.as_str()).or_insert(0) += 1; }
                let entity_rows: Vec<(String, String)> = kind_counts.iter().take(7).map(|(k, v)| (k.to_string(), format!("{} rows", v))).collect();
                paint_er_box(&painter, b_entities, "entities", C_BLUE, &entity_rows);
                let ev_rows: Vec<(String, String)> = ir.evidence.iter().take(6).map(|e| (truncate_chars(&e.kind, 12), truncate_chars(&e.title, 22))).collect();
                paint_er_box(&painter, b_evidence, "evidence", C_PURPLE, &ev_rows);
                let unk_rows: Vec<(String, String)> = ir.unknowns.iter().take(5).map(|u| (u.priority.clone(), truncate_chars(&u.question, 28))).collect();
                paint_er_box(&painter, b_unknowns, "unknowns", C_AMBER, &unk_rows);
                painter.text(Pos2::new(r.left() + 12.0, r.bottom() - 12.0), Align2::LEFT_CENTER, format!("Analysis IR · {} · schema v{}", ir.analysis_id, ir.schema_version), FontId::monospace(9.0), C_DIM);
                painter.text(Pos2::new(r.right() - 12.0, r.bottom() - 12.0), Align2::RIGHT_CENTER, "ER-style projection of Analysis IR", FontId::monospace(9.0), C_DIM);
            });
            ui.add_space(8.0);
            ui.allocate_ui_with_layout(Vec2::new(right_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.horizontal(|ui| { ui.label(RichText::new("Evidence Drawer").color(C_TEXT).size(13.4).strong()); ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, &format!("{}", ir.evidence.len()), C_PURPLE); }); });
                    egui::ScrollArea::vertical().id_salt("er_evidence").max_height(212.0).show(ui, |ui| {
                        for (i, e) in ir.evidence.iter().enumerate() {
                            let marker = match e.trust_domain { TrustDomain::HostObserved => "HOST", TrustDomain::GuestObserved => "GUEST", TrustDomain::ModelInferred => "MODEL", TrustDomain::ToolDerived => "TOOL" };
                            let label = format!("{} · {} · {}", marker, e.kind, truncate_chars(&e.title, 26));
                            if ui.selectable_label(self.selected_evidence == Some(i), RichText::new(label).size(11.0)).clicked() { self.selected_evidence = Some(i); }
                        }
                    });
                    ui.separator();
                    if let Some(i) = self.selected_evidence {
                        if let Some(e) = ir.evidence.get(i) {
                            ui.horizontal(|ui| { badge(ui, &e.kind, C_BLUE); badge(ui, &format!("{:?}", e.trust_domain), C_PURPLE); });
                            ui.label(RichText::new(&e.title).color(C_TEXT).size(12.9).strong());
                            ui.label(RichText::new(truncate_chars(&e.summary, 480)).color(C_MUTED).size(10.9));
                            if let Some(a) = &e.anchor { ui.label(RichText::new(truncate_chars(a, 46)).color(C_DIM).size(10.3).monospace()); }
                            ui.label(RichText::new(&e.id).color(C_DIM).size(10.0).monospace());
                        }
                    } else { ui.label(RichText::new("Select evidence to inspect its summary, anchor and trust domain.").color(C_DIM).size(11.1)); }
                });
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.label(RichText::new("Claims Audit").color(C_TEXT).size(13.4).strong());
                    egui::ScrollArea::vertical().id_salt("er_claims").max_height(258.0).show(ui, |ui| {
                        for c in &ir.claims {
                            ui.horizontal(|ui| { badge(ui, c.state.as_str(), claim_color(&c.state)); ui.label(RichText::new(&c.category).color(C_TEXT).size(11.2).strong()); });
                            ui.label(RichText::new(truncate_chars(&c.statement, 128)).color(C_MUTED).size(10.6));
                            ui.label(RichText::new(format!("evidence: {}", c.evidence_ids.join(", "))).color(C_DIM).size(10.0).monospace());
                            ui.add_space(2.0);
                        }
                    });
                });
            });
        });
    }
}

const C_PINK_FALLBACK: Color32 = Color32::from_rgb(244, 114, 182);

fn arch_box(ui: &mut egui::Ui, title: &str, sub: &str, color: Color32, min_w: f32) {
    egui::Frame::none().fill(Color32::from_rgb(13, 22, 38)).stroke(Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 150))).rounding(egui::Rounding::same(7.0)).inner_margin(egui::Margin::symmetric(10.0, 7.0)).show(ui, |ui| {
        ui.set_min_width(min_w);
        ui.label(RichText::new(title).color(C_TEXT).size(12.3).strong());
        if !sub.is_empty() { ui.label(RichText::new(sub).color(C_MUTED).size(10.4)); }
    });
}

impl StudioApp {
    fn page_toolpacks(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_title(ui, tr(lang, "toolpacks.caption"), tr(lang, "toolpacks.title"), tr(lang, "toolpacks.desc"));
            });
            ui.allocate_ui_with_layout(Vec2::new(420.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ready = self.plugin_paths.values().filter(|v| v.is_some()).count();
                badge(ui, &format!("{} / {} ADAPTER EXES BUILT", ready, self.catalog.packs.len()), if ready > 0 { C_GREEN } else { C_AMBER });
                badge(ui, "NO VENDOR BINARIES", C_PURPLE);
                badge(ui, "USER-SUPPLIED LICENSE ONLY", C_CYAN);
            });
        });
        ui.add_space(2.0);
        // Reference 06: plugin manager IPC isolation diagram
        card_frame().show(ui, |ui| {
            section_caption(ui, tr(lang, "toolpacks.system"));
            ui.add_space(3.0);
            ui.vertical_centered(|ui| { arch_box(ui, "OMNI STUDIO HOST · PLUGIN MANAGER / EXECUTION BROKER", "policy · registry · ActionEnvelope / ResultEnvelope · audit · zero host mounts", C_BLUE, 430.0); });
            ui.vertical_centered(|ui| { ui.label(RichText::new("↓  IPC (structured envelopes only; guest-internal auto-allow, host boundary zero-trust)  ↓").color(C_DIM).size(10.6)); });
            ui.add_space(3.0);
            let box_w = ((ui.available_width() - 40.0) / 5.0).clamp(176.0, 278.0);
            ui.horizontal_wrapped(|ui| {
                for p in &self.catalog.packs {
                    let exe = self.plugin_paths.get(&p.tool_pack_id).and_then(|v| v.as_ref());
                    let built = exe.is_some();
                    let color = if built { C_GREEN } else { C_AMBER };
                    ui.allocate_ui_with_layout(Vec2::new(box_w, 124.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                        egui::Frame::none().fill(Color32::from_rgb(12, 20, 35)).stroke(Stroke::new(1.0_f32, Color32::from_rgb(30, 46, 72))).rounding(egui::Rounding::same(7.0)).inner_margin(egui::Margin::same(9.0)).show(ui, |ui| {
                            ui.set_min_width(box_w - 20.0); ui.set_max_width(box_w - 20.0);
                            ui.horizontal(|ui| { dot(ui, color); ui.label(RichText::new(truncate_chars(&p.name, 19)).color(C_TEXT).size(11.5).strong()); });
                            ui.label(RichText::new(truncate_chars(&p.tool_pack_id, 24)).color(C_DIM).size(9.4).monospace());
                            badge(ui, if built { "ADAPTER EXE FOUND" } else { "MANIFEST ONLY" }, color);
                            ui.add(egui::Label::new(RichText::new(if built { "Isolated process · read-only static adapter validated" } else { "Guest required · adapter not implemented yet" }).color(C_MUTED).size(10.0)).wrap());
                            ui.label(RichText::new(truncate_chars(&format!("IPC {:?} v{}", p.adapter.kind, p.adapter.protocol_version), 26)).color(C_DIM).size(9.4));
                        });
                    });
                }
            });
            ui.vertical_centered(|ui| { ui.label(RichText::new("↓").color(C_DIM).size(13.4)); arch_box(ui, "GUEST EXECUTION PLANE · QEMU 11.2.0 (fail-closed)", "network=none · hostMounts=none · snapshots/rollback · Guest Agent RPC pending", C_AMBER, 460.0); });
        });
        ui.add_space(8.0);
        // Pack cards grid
        let packs = self.catalog.packs.clone();
        for chunk in packs.chunks(2) {
            ui.columns(2, |cols| {
                for (i, p) in chunk.iter().enumerate() {
                    let ui_ref = &mut cols[i];
                    let errs = validate_tool_pack(p);
                    let exe = self.plugin_paths.get(&p.tool_pack_id).and_then(|v| v.as_ref());
                    card_frame().show(ui_ref, |ui| {
                        ui.set_min_width(320.0); ui.set_max_width(880.0);
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&p.name).color(C_TEXT).size(14.6).strong());
                            badge(ui, if errs.is_empty() { "VALID" } else { "INVALID" }, if errs.is_empty() { C_GREEN } else { C_RED });
                            if let Some(path) = exe { badge(ui, "EXE", C_GREEN); if let Some(name) = path.file_name() { ui.label(RichText::new(name.to_string_lossy()).color(C_DIM).size(10.4).monospace()); } }
                        });
                        ui.label(RichText::new(format!("{}  ·  v{}  ·  {:?}", p.tool_pack_id, p.version, p.distribution_class)).color(C_MUTED).size(10.8).monospace());
                        ui.add(egui::Label::new(RichText::new(&p.description).color(C_MUTED).size(11.2)).wrap());
                        ui.horizontal_wrapped(|ui| { for c in &p.capabilities { badge(ui, &c.id, C_BLUE); } });
                        ui.add(egui::Label::new(RichText::new(format!("License: {} ({}) · redistributionAllowed={}", p.license.spdx, p.license.name, p.redistribution_allowed)).color(C_DIM).size(10.4)).wrap());
                        ui.add(egui::Label::new(RichText::new(format!("Guest permissions: {}", p.permissions.join(", "))).color(C_DIM).size(10.4)).wrap());
                        ui.add(egui::Label::new(RichText::new(format!("Adapter {:?} · protocol v{} · digest {}…", p.adapter.kind, p.adapter.protocol_version, &p.digest()[..16])).color(C_DIM).size(10.1)).wrap());
                        if !errs.is_empty() { ui.label(RichText::new(errs.join("; ")).color(C_RED).size(10.6)); }
                    });
                }
            });
            ui.add_space(6.0);
        }
        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Commercial adapters — user-supplied only").color(C_TEXT).size(13.4).strong());
            ui.label(RichText::new("IDA · Binary Ninja · BinDiff are NOT bundled, cracked, patched or hidden. examples/tool-pack.ida-user-supplied.json and tool-pack.binaryninja-user-supplied.json are manifests only; offline import requires signature verification + legal-license attestation + user-installed executable path.").color(C_MUTED).size(11.1));
            ui.label(RichText::new("Built-in adapters: static-disasm.exe, diff-verify.exe and the verified Frida API-hook loop (firewall pre-authorized in the guest image, per-run token auth, 10/10 automated acceptance runs). gui-uia is verified COM UI Automation (Control View, bounded depth/nodes, worker timeout, authorized actions); render-capture remains partial (DWM GDI capture only).").color(C_DIM).size(10.8));
        });
    }

    fn page_runtime(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                page_title(ui, tr(lang, "runtime.caption"), tr(lang, "runtime.title"), tr(lang, "runtime.desc"));
            });
            ui.allocate_ui_with_layout(Vec2::new(680.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ghost_button(ui, tr(lang, "runtime.refresh")) { self.refresh_runtime(); self.status = tr(lang, "runtime.refreshed").to_string(); }
                if primary_button(ui, tr(lang, "runtime.test_broker")) { self.test_broker_failclosed(); }
                if self.repair_active { badge(ui, "SELF-REPAIR RUNNING…", C_CYAN); }
                else if ghost_button(ui, tr(lang, "runtime.self_repair")) { self.start_self_repair(); }
                if self.chat_active { badge(ui, "ASSISTANT BUSY", C_CYAN); }
            });
        });
        if let Some(sum) = self.repair_summary.clone() { ui.label(RichText::new(format!("Self-repair: {}", truncate_chars(&sum, 110))).color(C_CYAN).size(10.8)); }
        ui.add_space(2.0);
        // Reference 08: layered Execution Broker architecture
        card_frame().show(ui, |ui| {
            section_caption(ui, tr(lang, "runtime.architecture"));
            ui.add_space(4.0);
            ui.vertical_centered(|ui| { arch_box(ui, "AI AGENT CONTROL PLANE", &format!("Planner · Static Analyst · Reviewer · Spec Writer · {} local roles", self.roles.len()), C_PURPLE, 520.0); });
            ui.vertical_centered(|ui| { ui.label(RichText::new("↓  structured ActionEnvelope only · no shell strings · schema validated").color(C_DIM).size(10.6)); });
            ui.horizontal_wrapped(|ui| {
                arch_box(ui, "STATIC TOOLS", "static-disasm · diff-verify · parser", C_GREEN, 150.0);
                arch_box(ui, "DYNAMIC INSTRUMENTATION", "Frida bridge · verified (10/10)", C_BLUE, 170.0);
                arch_box(ui, "GUI AUTOMATION", "UIA tree / input · pending guest", C_TEAL, 170.0);
                arch_box(ui, "RENDER CAPTURE", "L0/L1 verified · L2/L3 trace partial", C_PURPLE, 180.0);
            });
            ui.vertical_centered(|ui| { ui.label(RichText::new("↓").color(C_DIM).size(13.4)); });
            egui::Frame::none().fill(Color32::from_rgb(13, 24, 41)).stroke(Stroke::new(1.2_f32, Color32::from_rgb(44, 82, 128))).rounding(egui::Rounding::same(8.0)).inner_margin(egui::Margin::same(11.0)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("ISOLATION LAYER · ONE PER ACTION").color(C_TEXT).size(12.9).strong());
                    badge(ui, if self.vm_probe.qemu_available { tr(lang, "top.qemu_ready") } else { "QEMU MISSING" }, if self.vm_probe.qemu_available { C_GREEN } else { C_RED });
                    badge(ui, if self.vm_probe.whpx_acceleration.starts_with("available") { "WHPX READY" } else { "WHPX UNAVAILABLE" }, if self.vm_probe.whpx_acceleration.starts_with("available") { C_GREEN } else { C_AMBER });
                    badge(ui, if self.vm_probe.guest_image_ready { "GUEST IMAGE READY" } else { "GUEST IMAGE NOT BUILT" }, if self.vm_probe.guest_image_ready { C_GREEN } else { C_AMBER });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, "SANDBOX ESCAPE BLOCKED", C_RED); });
                });
                ui.label(RichText::new(format!("QEMU: {}  ·  guest OS: {}  ·  image: {}  ·  ISO source: {}", self.vm_probe.qemu_path.as_deref().unwrap_or("not found"), self.profile.guest_os, self.vm_probe.guest_image_source.as_deref().unwrap_or("not built"), self.vm_probe.iso_source.as_deref().unwrap_or("not found"))).color(C_MUTED).size(10.6).monospace());
                if self.vm_probe.whpx_acceleration.contains("unavailable") { ui.label(RichText::new("WHPX probe: no accelerator found. Enabling Windows Hypervisor Platform requires administrator elevation + reboot; until then QEMU guest execution is fail-closed.").color(C_AMBER).size(10.6)); }
            });
            ui.vertical_centered(|ui| { ui.label(RichText::new("↓").color(C_DIM).size(13.4)); });
            ui.horizontal_wrapped(|ui| {
                for (title, sub, c) in [
                    ("DEFAULT-DENY EGRESS", "network=none", C_GREEN), ("HOST MOUNTS", "none", C_GREEN), ("CPU / RAM / TIME CAPS", "profile enforced", C_BLUE),
                    ("CREDENTIALS", "none in guest", C_PURPLE), ("IN-GUEST APPROVAL", "auto-allow", C_CYAN), ("AUDIT LOG", "append-only", C_AMBER),
                ] { arch_box(ui, title, sub, c, 118.0); }
            });
            ui.vertical_centered(|ui| { ui.label(RichText::new("↓  outcomes").color(C_DIM).size(10.6)); });
            ui.horizontal_wrapped(|ui| {
                arch_box(ui, "ALLOWED ACTIONS", "executed only inside guest", C_GREEN, 180.0);
                arch_box(ui, "BLOCKED ACTIONS", "host boundary / network / mounts", C_RED, 200.0);
                arch_box(ui, "LOGGED EVENTS", "evidence + audit records", C_BLUE, 180.0);
            });
        });
        ui.add_space(8.0);
        let total_w = ui.available_width();
        let left_w = (total_w * 0.52).max(380.0);
        let right_w = (total_w - left_w - 12.0).max(320.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(left_w, 760.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.label(RichText::new(tr(lang, "runtime.probe")).color(C_TEXT).size(14.0).strong());
                    summary_line(ui, if self.vm_probe.qemu_available { C_GREEN } else { C_RED }, "QEMU available", if self.vm_probe.qemu_available { "yes" } else { "no" });
                    summary_line(ui, C_MUTED, "QEMU path", &truncate_chars(self.vm_probe.qemu_path.as_deref().unwrap_or("not found"), 46));
                    summary_line(ui, C_AMBER, "WHPX acceleration", &truncate_chars(&self.vm_probe.whpx_acceleration, 40));
                    summary_line(ui, if self.vm_probe.guest_image_ready { C_GREEN } else { C_AMBER }, "Guest image ready", if self.vm_probe.guest_image_ready { "yes" } else { "no" });
                    summary_line(ui, if self.model_status.reachable { C_GREEN } else { C_AMBER }, "Local llama.cpp", if self.model_status.reachable { "reachable" } else { "offline" });
                    summary_line(ui, C_MUTED, "Model endpoint", &self.model_status.endpoint);
                    summary_line(ui, C_PURPLE, "Bundled llama-server", &truncate_chars(find_llama_server().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "not found".into()).as_str(), 46));
                    summary_line(ui, C_PURPLE, "Bundled GGUF", &truncate_chars(find_gguf_model().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "not found".into()).as_str(), 46));
                    ui.separator();
                    ui.label(RichText::new("Profile").color(C_MUTED).size(11.1).strong());
                    ui.label(RichText::new(format!("{} · network={} · hostMounts={} · gpuPassthrough={} · clipboard={} · usb={}", self.profile.profile_id, self.profile.network, self.profile.host_mounts, self.profile.gpu_passthrough, self.profile.clipboard, self.profile.usb)).color(C_MUTED).size(10.9));
                    ui.label(RichText::new(format!("budget: vCPU={} RAM={}MB timeout={}s disk={}GB", self.profile.max_vcpu, self.profile.max_memory_mb, self.profile.max_runtime_sec, self.profile.max_disk_gb)).color(C_DIM).size(10.6));
                    if !self.vm_probe.reasons.is_empty() {
                        ui.add_space(4.0);
                        for r in &self.vm_probe.reasons { ui.label(RichText::new(format!("• {}", r)).color(C_AMBER).size(10.6)); }
                    }
                });
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(left_w - 24.0);
                    ui.label(RichText::new("Local Model Gateway · 8 Role Prompts").color(C_TEXT).size(14.0).strong());
                    for r in &self.role_states {
                        let st = r.status; let col = role_color(st);
                        ui.horizontal(|ui| {
                            dot(ui, col);
                            ui.label(RichText::new(&r.title).color(C_TEXT).size(11.5).strong());
                            ui.label(RichText::new(&r.id).color(C_DIM).size(10.3).monospace());
                            if r.independent { badge(ui, "INDEPENDENT", C_PURPLE); }
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, if PIPELINE_ROLE_IDS.contains(&r.id.as_str()) { role_label(st) } else { "PROMPT ONLY" }, if PIPELINE_ROLE_IDS.contains(&r.id.as_str()) { col } else { C_DIM }); });
                        });
                    }
                    ui.label(RichText::new("Remote endpoints are refused. Inference never leaves 127.0.0.1. Model outputs are ModelInferred advisory evidence.").color(C_DIM).size(10.6));
                });
            });
            ui.add_space(10.0);
            ui.allocate_ui_with_layout(Vec2::new(right_w, 760.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.label(RichText::new(tr(lang, "runtime.status")).color(C_TEXT).size(14.0).strong());
                    let win_guest_state: &str = if self.vm_probe.guest_image_ready { if self.vm_probe.whpx_acceleration.starts_with("available") || self.vm_probe.whpx_acceleration == "whpx" { "DONE" } else { "PARTIAL" } } else { "PENDING" };
                    for (name, state) in [
                        ("Analysis IR + Evidence CAS + Analysis ID", "DONE"),
                        ("Tool Pack validation + capability router + availability check", "DONE"),
                        ("Execution Broker fail-closed + Agent state machine", "DONE"),
                        ("Static pipeline: PE/ELF structure, strings, JS/TS rules", "DONE"),
                        ("Bundled llama.cpp + Qwen 8-role JSON-mode pipeline", "DONE"),
                        ("Native egui shell (glow default; wgpu optional)", "DONE"),
                        ("static-disasm.exe + diff-verify.exe adapters", "DONE"),
                        ("QEMU guest runner + Guest Agent + snapshot rollback", "DONE"),
                        ("Linux TCG guest transport + snapshot rollback verified", "DONE"),
                        ("Windows guest image + WHPX boot + Win32 guest ops", win_guest_state),
                        ("Guest action adapters + minimal sample loop (real sample injection → GUI/process/capture → Dashboard/Render)", "DONE"),
                        ("8-role orchestration (advisory, JSON mode via llama.cpp)", "DONE"),
                        ("static-dossier (8 static stages; dynamic/render blocked)", "PARTIAL"),
                        ("WS4 BehaviorSpecV2 + clean-room Rust/Python diff (benign CLI verified; general target partial)", "PARTIAL"),
                        ("WS5 ModelProfileManifest router (1-2 user models; planner/code/reviewer) + Ghidra official adapter (fake-install verified; live Ghidra optional)", "PARTIAL"),
                        ("Static test suite execution + local knowledge base", "DONE"),
                        ("Model deployment gate (1-2 models) + sandboxed llama process", "DONE"),
                        ("Workstation assistant + Baidu-only boundary fallback (off by default)", "DONE"),
                        ("Self-diagnosis & safe self-repair (data-dir only; model advisory)", "DONE"),
                    ] {
                        ui.horizontal(|ui| {
                            let col = if state == "DONE" { C_GREEN } else if state == "PARTIAL" { C_CYAN } else { C_AMBER };
                            badge(ui, state, col);
                            ui.label(RichText::new(name).color(if state == "DONE" { C_TEXT } else { C_MUTED }).size(11.2));
                        });
                    }
                });
                ui.add_space(8.0);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.label(RichText::new("Agent state machine").color(C_TEXT).size(13.4).strong());
                    for (s, d) in [("intake", "normalize input, validate schema"), ("plan", "decide next step / create plan"), ("act", "execute tool / worker via broker"), ("validate", "check output against rules"), ("failed", "record reason, emit trace"), ("recover", "retry only through guarded path"), ("done", "final output, terminal state")] {
                        ui.horizontal(|ui| { badge(ui, s, C_BLUE); ui.label(RichText::new(d).color(C_MUTED).size(10.8)); });
                    }
                });
                ui.add_space(8.0);
                let kb = load_kb(&self.data_dir);
                let st = kb_stats(&kb);
                card_frame().show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(tr(lang, "runtime.kb")).color(C_TEXT).size(13.4).strong());
                        let lbl = format!("{} entries", st["entries"]);
                        badge(ui, &lbl, C_PURPLE);
                    });
                    ui.label(RichText::new(format!("patterns={} · samples={} · local only (data/knowledge/knowledge.json)", st["patterns"], st["samples"])).color(C_MUTED).size(10.6));
                    for e in kb.entries.iter().filter(|e| e.kind == "pattern").take(4) {
                        ui.label(RichText::new(format!("• {}  (obs={})", truncate_chars(&e.title, 50), e.observations)).color(C_MUTED).size(10.4));
                    }
                    if kb.entries.is_empty() { ui.label(RichText::new("Run an analysis or test suite to populate cross-sample patterns.").color(C_DIM).size(10.6)); }
                });
            });
        });
    }

    fn page_settings(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let lang = self.lang;
        let mut lang_clicked: Option<Lang> = None;
        let mut density_clicked: Option<ThemeDensity> = None;
        let mut transport_clicked: Option<GuestTransportPref> = None;
        let mut changed = false;
        let mut refresh_clicked = false;
        let mut save_clicked = false;

        let data_dir = self.data_dir.clone();
        let vm_whpx = self.vm_probe.whpx_acceleration.clone();
        let vm_whpx_ok = whpx_available(&self.vm_probe);
        let vm_qemu_available = self.vm_probe.qemu_available;
        let vm_qemu_path = self.vm_probe.qemu_path.clone().unwrap_or_default();
        let vm_guest_ready = self.vm_probe.guest_image_ready;
        let vm_guest_source = self.vm_probe.guest_image_source.clone().unwrap_or_default();
        let guest_status = self.guest_status.clone();
        let profile_network = self.profile.network.clone();
        let profile_mounts = self.profile.host_mounts.clone();

        page_title(ui, tr(lang, "settings.caption"), tr(lang, "settings.title"), tr(lang, "settings.desc"));
        ui.horizontal(|ui| {
            badge(ui, tr(lang, "settings.badge.config"), C_BLUE);
            badge(ui, tr(lang, "settings.badge.readonly"), C_CYAN);
            ui.label(RichText::new(UiPreferences::config_path(&data_dir).display().to_string()).color(C_DIM).size(10.4).monospace());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, tr(lang, "settings.save_apply")) { save_clicked = true; }
            });
        });
        ui.add_space(6.0);

        // 1) General
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            settings_section_title(ui, tr(lang, "settings.general.title"), tr(lang, "settings.general.desc"));
            ui.label(RichText::new(tr(lang, "settings.language.label")).color(C_TEXT).size(12.3).strong());
            ui.horizontal(|ui| {
                if choice_button(ui, Lang::Zh.display_name(), self.prefs.language == Lang::Zh) { lang_clicked = Some(Lang::Zh); }
                if choice_button(ui, Lang::En.display_name(), self.prefs.language == Lang::En) { lang_clicked = Some(Lang::En); }
                badge(ui, tr(lang, "settings.badge.config"), C_BLUE);
            });
            settings_hint(ui, tr(lang, "settings.language.hint"));
            ui.separator();
            ui.label(RichText::new(tr(lang, "settings.density.label")).color(C_TEXT).size(12.3).strong());
            ui.horizontal(|ui| {
                if choice_button(ui, ThemeDensity::Comfortable.label(lang), self.prefs.density == ThemeDensity::Comfortable) { density_clicked = Some(ThemeDensity::Comfortable); }
                if choice_button(ui, ThemeDensity::Compact.label(lang), self.prefs.density == ThemeDensity::Compact) { density_clicked = Some(ThemeDensity::Compact); }
            });
            settings_hint(ui, tr(lang, "settings.density.hint"));
            ui.separator();
            let report_effective = self.prefs.effective_report_dir(&data_dir);
            let (report_badge, report_color) = if self.prefs.report_dir.trim().is_empty() {
                (tr(lang, "settings.status.configured").to_string(), C_MUTED)
            } else if report_effective.is_dir() {
                (tr(lang, "settings.status.exists").to_string(), C_GREEN)
            } else {
                (tr(lang, "settings.status.not_found").to_string(), C_AMBER)
            };
            let placeholder = data_dir.join("reports").display().to_string();
            if settings_path_row(ui, tr(lang, "settings.report_dir.label"), tr(lang, "settings.report_dir.hint"), &mut self.prefs.report_dir, &report_badge, report_color, &placeholder) {
                changed = true;
            }
            ui.label(RichText::new(format!("{}: {}", tr(lang, "settings.effective"), report_effective.display())).color(C_DIM).size(10.4).monospace());
        });
        ui.add_space(8.0);

        // 2) Guest & QEMU
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            settings_section_title(ui, tr(lang, "settings.guest.title"), tr(lang, "settings.guest.desc"));
            let qemu_configured = self.prefs.qemu_path.trim().to_string();
            let qemu_effective = if !qemu_configured.is_empty() { qemu_configured.clone() } else { vm_qemu_path.clone() };
            let (qemu_badge, qemu_color) = if !qemu_configured.is_empty() {
                if Path::new(&qemu_configured).is_file() { (tr(lang, "settings.status.exists").to_string(), C_GREEN) }
                else { (tr(lang, "settings.status.not_found").to_string(), C_RED) }
            } else if vm_qemu_available {
                (tr(lang, "status.ready").to_string(), C_GREEN)
            } else {
                (tr(lang, "settings.status.not_found").to_string(), C_AMBER)
            };
            if settings_path_row(ui, tr(lang, "settings.qemu.label"), tr(lang, "settings.qemu.hint"), &mut self.prefs.qemu_path, &qemu_badge, qemu_color, "auto-detect (OMNI_QEMU_PATH)") {
                changed = true;
            }
            ui.label(RichText::new(format!("{}: {}", tr(lang, "settings.effective"), if qemu_effective.is_empty() { "-" } else { qemu_effective.as_str() })).color(C_DIM).size(10.4).monospace());

            let image_configured = self.prefs.guest_image_path.trim().to_string();
            let image_effective = if !image_configured.is_empty() { image_configured.clone() } else { vm_guest_source.clone() };
            let (image_badge, image_color) = if !image_configured.is_empty() {
                if Path::new(&image_configured).is_file() { (tr(lang, "settings.status.exists").to_string(), C_GREEN) }
                else { (tr(lang, "settings.status.not_found").to_string(), C_RED) }
            } else if vm_guest_ready {
                (tr(lang, "status.ready").to_string(), C_GREEN)
            } else {
                (tr(lang, "settings.status.not_found").to_string(), C_AMBER)
            };
            if settings_path_row(ui, tr(lang, "settings.image.label"), tr(lang, "settings.image.hint"), &mut self.prefs.guest_image_path, &image_badge, image_color, "auto-detect (OMNI_QEMU_IMAGE)") {
                changed = true;
            }
            ui.label(RichText::new(format!("{}: {}", tr(lang, "settings.effective"), if image_effective.is_empty() { "-" } else { image_effective.as_str() })).color(C_DIM).size(10.4).monospace());
            ui.separator();

            ui.label(RichText::new(tr(lang, "settings.transport.label")).color(C_TEXT).size(12.3).strong());
            ui.horizontal(|ui| {
                if choice_button(ui, GuestTransportPref::VirtioSerial.label(lang), self.prefs.guest_transport == GuestTransportPref::VirtioSerial) { transport_clicked = Some(GuestTransportPref::VirtioSerial); }
                if choice_button(ui, GuestTransportPref::Com2.label(lang), self.prefs.guest_transport == GuestTransportPref::Com2) { transport_clicked = Some(GuestTransportPref::Com2); }
                badge(ui, self.prefs.guest_transport.code(), C_CYAN);
            });
            settings_hint(ui, tr(lang, "settings.transport.hint"));
            ui.separator();

            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "settings.probe.title")).color(C_TEXT).size(12.6).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ghost_button(ui, tr(lang, "settings.probe.refresh")) { refresh_clicked = true; }
                });
            });
            let (whpx_badge, whpx_color) = if vm_whpx_ok { (tr(lang, "settings.status.ok"), C_GREEN) } else { (tr(lang, "settings.status.unavailable"), C_AMBER) };
            settings_status_row(ui, tr(lang, "settings.probe.whpx"), whpx_badge, whpx_color, &vm_whpx, tr(lang, "settings.probe.live"));

            let (vio_badge, vio_color) = check_state_badge(guest_status.vioserial.state, lang);
            let vio_detail = if guest_status.vioserial.detail.is_empty() { tr(lang, "settings.probe.unknown") } else { guest_status.vioserial.detail.as_str() };
            settings_status_row(ui, tr(lang, "settings.probe.vioserial"), vio_badge, vio_color, vio_detail, tr(lang, "settings.probe.guest_evidence"));

            let (task_badge, task_color) = check_state_badge(guest_status.scheduled_task.state, lang);
            let task_detail = if guest_status.scheduled_task.detail.is_empty() { tr(lang, "settings.probe.unknown") } else { guest_status.scheduled_task.detail.as_str() };
            settings_status_row(ui, tr(lang, "settings.probe.task"), task_badge, task_color, task_detail, tr(lang, "settings.probe.guest_evidence"));

            if let Some(ep) = &guest_status.evidence_path {
                ui.label(RichText::new(format!("{}: {}", tr(lang, "settings.probe.evidence_source"), truncate_chars(ep, 86))).color(C_DIM).size(10.2).monospace());
            }
            if let Some(sha) = &guest_status.image_sha256 {
                ui.label(RichText::new(format!("guest image SHA-256: {}{}", truncate_chars(sha, 20), guest_status.generated_at.as_ref().map(|t| format!(" · evidence@{}", t)).unwrap_or_default())).color(C_DIM).size(10.2).monospace());
            }
        });
        ui.add_space(8.0);

        // 3) Models & Tools
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            settings_section_title(ui, tr(lang, "settings.models.title"), tr(lang, "settings.models.desc"));
            let profiles_effective = self.prefs.effective_model_profiles_path(&data_dir);
            let (profiles_badge, profiles_color) = if profiles_effective.is_file() { (tr(lang, "settings.status.exists").to_string(), C_GREEN) } else { (tr(lang, "settings.status.not_found").to_string(), C_AMBER) };
            if settings_path_row(ui, tr(lang, "settings.model_profiles.label"), tr(lang, "settings.model_profiles.hint"), &mut self.prefs.model_profiles_path, &profiles_badge, profiles_color, &profiles_effective.display().to_string()) {
                changed = true;
            }
            ui.label(RichText::new(format!("{}: {}", tr(lang, "settings.effective"), profiles_effective.display())).color(C_DIM).size(10.4).monospace());

            let ghidra_effective = self.prefs.ghidra_home.trim().to_string();
            let (ghidra_badge, ghidra_color) = if ghidra_effective.is_empty() {
                (tr(lang, "settings.status.unknown").to_string(), C_AMBER)
            } else if Path::new(&ghidra_effective).exists() {
                (tr(lang, "settings.status.exists").to_string(), C_GREEN)
            } else {
                (tr(lang, "settings.status.not_found").to_string(), C_RED)
            };
            if settings_path_row(ui, tr(lang, "settings.ghidra.label"), tr(lang, "settings.ghidra.hint"), &mut self.prefs.ghidra_home, &ghidra_badge, ghidra_color, "auto-detect (OMNI_GHIDRA_HOME / GHIDRA_HOME)") {
                changed = true;
            }
            ui.separator();
            let resp = ui.add(egui::Checkbox::new(&mut self.prefs.no_web, RichText::new(tr(lang, "settings.no_web.label")).color(C_TEXT).size(12.4).strong()));
            if resp.changed() { changed = true; }
            settings_hint(ui, tr(lang, "settings.no_web.hint"));
        });
        ui.add_space(8.0);

        // 4) Safety boundaries
        egui::Frame::none()
            .fill(Color32::from_rgb(28, 21, 13))
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(120, 76, 30)))
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::same(13.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                settings_section_title(ui, tr(lang, "settings.safety.title"), "");
                ui.horizontal_wrapped(|ui| {
                    badge(ui, tr(lang, "settings.safety.badge.guest_default"), C_GREEN);
                    badge(ui, tr(lang, "settings.safety.badge.host_disabled"), C_RED);
                    badge(ui, "NETWORK=NONE", C_GREEN);
                    badge(ui, "HOST MOUNTS=NONE", C_GREEN);
                });
                ui.add_space(4.0);
                ui.label(RichText::new(tr(lang, "settings.safety.guest_title")).color(C_GREEN).size(13.8).strong());
                ui.add(egui::Label::new(RichText::new(tr(lang, "settings.safety.guest_desc")).color(C_TEXT).size(11.5)).wrap());
                ui.add_space(6.0);
                ui.label(RichText::new(tr(lang, "settings.safety.legacy_title")).color(C_AMBER).size(13.8).strong());
                ui.add(egui::Label::new(RichText::new(tr(lang, "settings.safety.legacy_desc")).color(C_MUTED).size(11.5)).wrap());
                ui.add_space(6.0);
                egui::Frame::none().fill(Color32::from_rgb(16, 24, 38)).stroke(Stroke::new(1.0_f32, C_BORDER)).rounding(egui::Rounding::same(6.0)).inner_margin(egui::Margin::same(9.0)).show(ui, |ui| {
                    summary_line(ui, C_GREEN, tr(lang, "settings.safety.fact.network"), &profile_network);
                    summary_line(ui, C_GREEN, tr(lang, "settings.safety.fact.mounts"), &profile_mounts);
                    summary_line(ui, C_AMBER, tr(lang, "settings.safety.fact.hostlocal"), tr(lang, "settings.safety.fact.hostlocal_value"));
                });
            });

        if let Some(l) = lang_clicked {
            self.set_language(&ctx, l);
        }
        if let Some(d) = density_clicked {
            if self.prefs.density != d {
                self.prefs.density = d;
                self.save_prefs();
                apply_density(&ctx, d);
                self.status = tr(self.lang, "settings.saved").to_string();
                ctx.request_repaint();
            }
        }
        if let Some(t) = transport_clicked {
            if self.prefs.guest_transport != t {
                self.prefs.guest_transport = t;
                changed = true;
            }
        }
        if changed {
            self.apply_settings_and_probe();
            self.status = tr(self.lang, "settings.saved").to_string();
        }
        if refresh_clicked {
            self.refresh_runtime();
            self.status = tr(self.lang, "runtime.refreshed").to_string();
        }
        if save_clicked {
            self.prefs.language = self.lang;
            self.prefs.apply_to_env();
            self.save_prefs();
            self.refresh_runtime();
            self.status = tr(self.lang, "settings.saved").to_string();
            ctx.request_repaint();
        }
    }

    fn page_docs(&mut self, ui: &mut egui::Ui, ir: Option<&AnalysisIR>) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.vertical(|ui| { page_title(ui, tr(lang, "docs.caption"), tr(lang, "docs.title"), tr(lang, "docs.desc")); });
            ui.allocate_ui_with_layout(Vec2::new(420.0, 48.0), egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, tr(lang, "docs.offline"), C_GREEN); badge(ui, &tr(lang, "docs.tab.build").to_uppercase(), C_BLUE); });
        });
        ui.add_space(2.0);
        let total_w = ui.available_width();
        let left_w = (total_w * 0.46).max(360.0);
        let right_w = (total_w - left_w - 12.0).max(360.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(left_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                egui::Frame::none().fill(Color32::from_rgb(246, 248, 252)).rounding(egui::Rounding::same(9.0)).inner_margin(egui::Margin::same(18.0)).show(ui, |ui| {
                    ui.set_min_width(left_w - 36.0);
                    ui.horizontal(|ui| {
                        let dark = Color32::from_rgb(30, 45, 68);
                        for (label, tab) in [(tr(lang, "docs.tab.overview"), DocsTab::Overview), (tr(lang, "docs.tab.status"), DocsTab::Status)] {
                            let sel = self.docs_tab == tab || (tab == DocsTab::Status && matches!(self.docs_tab, DocsTab::Report | DocsTab::IrJson | DocsTab::BuildInfo));
                            if ui.add(egui::Button::new(RichText::new(label).color(if sel { Color32::from_rgb(16, 44, 80) } else { dark }).size(12.3).strong()).fill(if sel { Color32::from_rgb(219, 234, 254) } else { Color32::TRANSPARENT }).stroke(Stroke::NONE)).clicked() { self.docs_tab = tab; }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { ui.label(RichText::new(format!("{} {}", PRODUCT, VERSION)).color(Color32::from_rgb(100, 116, 139)).size(10.6)); });
                    });
                    ui.separator();
                    egui::ScrollArea::vertical().id_salt("paper_docs").max_height(596.0).show(ui, |ui| {
                        let document = if self.docs_tab == DocsTab::Overview {
                            "OmniRE Studio is a fully local, offline, evidence-first reverse-engineering workstation written in native Rust (egui).

PRINCIPLES
• Model is a planner/reasoner, not a source of truth. Every claim must cite evidence and stay retraceable.
• Target samples never execute on the host. Dynamic work belongs in an isolated guest; when the guest is unavailable the broker fails closed.
• Claims carry explicit states: Detected, Observed, Confirmed, Contradicted, Unverified, NotObserved. NotObserved does not mean unimplemented.
• Evidence carries a trust domain: host-observed, guest-observed, tool-derived, model-inferred.

WORKSPACE
• Dashboard — console overview with evidence score, findings, capability radar, timeline.
• Workbench — multi-pane entity tree, code/hex/strings viewer, inspector and graph.
• Behavior Graph — causal map of entities and static relations.
• Agent Pipeline — explicit state machine + Planner / Static Analyst / Independent Reviewer / Spec Writer on the local llama.cpp server.
• Render Graph — L0 DWM GDI + L1 DXGI Desktop Duplication frames; L2 D3D11 and L3 D2D pipeline traces = pipeline-partial (host Frida).
• Evidence / ER — stable-ID projection of Analysis IR.
• Tool Packs — plugin isolation diagram + manifest/license validation.
• Runtime / Broker — layered Execution Broker and live probes.

QUICK START
1) Run OmniREStudio.exe --doctor --json to inspect runtime readiness.
2) Enter a sample path on Dashboard and Run Static Analysis.
3) Open Pipeline to run the 8-role local model pipeline.
4) Use Workbench and Behavior Graph to inspect entities/evidence.

SECURITY & COMPLIANCE
• network=none, no telemetry, loopback-only model.
• IDA / Binary Ninja / BinDiff are never bundled or cracked; only user-supplied license adapters are supported.
• Windows guest ISO/image is user-supplied and not redistributed."
                        } else {
                            include_str!("../../../docs/04-implementation-status.md")
                        };
                        for line in document.lines() {
                            let trimmed = line.trim();
                            if trimmed.is_empty() { ui.add_space(3.0); continue; }
                            if let Some(h) = trimmed.strip_prefix("### ") { ui.label(RichText::new(h).color(Color32::from_rgb(15, 43, 74)).size(13.4).strong()); }
                            else if let Some(h) = trimmed.strip_prefix("## ") { ui.add_space(3.0); ui.label(RichText::new(h).color(Color32::from_rgb(15, 43, 74)).size(15.1).strong()); }
                            else if let Some(h) = trimmed.strip_prefix("# ") { ui.label(RichText::new(h).color(Color32::from_rgb(15, 43, 74)).size(17.9).strong()); }
                            else { ui.label(RichText::new(line).color(Color32::from_rgb(30, 41, 59)).size(11.2)); }
                        }
                    });
                });
            });
            ui.add_space(10.0);
            ui.allocate_ui_with_layout(Vec2::new(right_w, 620.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                egui::Frame::none().fill(Color32::from_rgb(8, 14, 25)).stroke(Stroke::new(1.0_f32, Color32::from_rgb(28, 43, 66))).rounding(egui::Rounding::same(9.0)).inner_margin(egui::Margin::same(12.0)).show(ui, |ui| {
                    ui.set_min_width(right_w - 24.0);
                    ui.horizontal(|ui| {
                        for (label, tab) in [(tr(lang, "docs.tab.report"), DocsTab::Report), (tr(lang, "docs.tab.ir"), DocsTab::IrJson), (tr(lang, "docs.tab.build"), DocsTab::BuildInfo)] {
                            if tab_button(ui, label, self.docs_tab == tab) { self.docs_tab = tab; }
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { badge(ui, tr(lang, "docs.dark_view"), C_BLUE); });
                    });
                    ui.separator();
                    let (title, content) = match self.docs_tab {
                        DocsTab::Report => {
                            let p = ir.map(|i| self.data_dir.join("sessions").join(&i.analysis_id).join("report.md")).filter(|p| p.is_file());
                            let content = p.and_then(|p| fs::read_to_string(p).ok()).unwrap_or_else(|| read_runtime_doc("docs/evidence/static-report.md", "Static analysis report is not included in this source checkout. Run a static analysis to generate one."));
                            ("report.md".to_string(), content)
                        }
                        DocsTab::IrJson => {
                            let p = ir.map(|i| self.data_dir.join("sessions").join(&i.analysis_id).join("analysis-ir.json")).filter(|p| p.is_file());
                            ("analysis-ir.json".to_string(), p.and_then(|p| fs::read_to_string(p).ok()).unwrap_or_else(|| "// No Analysis IR yet".into()))
                        }
                        DocsTab::BuildInfo => ("build-info.json".to_string(), read_runtime_doc("docs/build-info.json", "{\n  \"note\": \"build-info.json is generated in a local release bundle\"\n}")),
                        _ => {
                            let p = ir.map(|i| self.data_dir.join("sessions").join(&i.analysis_id).join("report.md")).filter(|p| p.is_file());
                            ("report.md".to_string(), p.and_then(|p| fs::read_to_string(p).ok()).unwrap_or_else(|| "# No report yet
Run a static analysis to generate report.md".into()))
                        }
                    };
                    ui.horizontal(|ui| { dot(ui, C_GREEN); ui.label(RichText::new(format!("{}  ·  {}", title, tr(lang, "docs.readonly"))).color(C_MUTED).size(10.8).monospace()); });
                    ui.add_space(3.0);
                    egui::ScrollArea::vertical().id_salt("code_view").max_height(566.0).show(ui, |ui| {
                        for (i, line) in content.lines().take(220).enumerate() {
                            let col = if line.trim_start().starts_with('#') { C_CYAN } else if line.contains("trustDomain") || line.contains("state") { Color32::from_rgb(196, 181, 253) } else if line.contains("analysisId") || line.contains("schemaVersion") { Color32::from_rgb(134, 239, 172) } else { Color32::from_rgb(170, 190, 214) };
                            ui.label(RichText::new(format!("{:>3}  {}", i + 1, truncate_chars(line, 86))).monospace().color(col).size(10.5));
                        }
                    });
                });
            });
        });
    }
}

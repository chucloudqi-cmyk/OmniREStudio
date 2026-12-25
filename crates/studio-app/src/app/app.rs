//! StudioApp backend actions and eframe update loop for the modern UI shell.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use eframe::egui;
use egui::{Frame, Key, Margin, Modifiers, Pos2, Vec2};
use studio_core::analysis::analyze_target;
use studio_core::broker::{probe_qemu, ActionConstraints, ActionEnvelope, ExecutionBroker, SandboxProfile, TargetRef, VmProbe};
use studio_core::assistant::ask_workstation_assistant;
use studio_core::ir::AnalysisIR;
use studio_core::knowledge::record_ir;
use studio_core::model::{default_roles, LlamaCppGateway};
use studio_core::model_deploy::{deploy_models, find_models_dir, load_deployment, scan_model_candidates};
use studio_core::pipeline::run_model_pipeline;
use studio_core::selfrepair::run_self_repair;
use studio_core::toolpack::{find_plugin_executable, ToolCatalog};
use studio_core::{PRODUCT, VERSION};

use crate::app::app_state::{
    ConfirmAction, PipelineEvent, RoleState, RoleStatus, Toast, ToastTone, PIPELINE_ROLE_IDS,
};
pub use crate::app::app_state::StudioApp;
use crate::app::navigation::{BottomTab, Page, WbTab};
use crate::design_system::typography;
use crate::i18n::{tr, Lang};
use crate::layout::{app_shell, bottom_panel, inspector, workspace};
use crate::pages;
use crate::services::analysis_service::{self, load_sessions};
use crate::services::evidence_service::{load_advisory_approvals, record_advisory_approval, SearchHit};
use crate::services::ghidra_service::{self, GhidraExportView};
use crate::services::runtime_service::{
    load_guest_sample, load_latest_guest_capture, maybe_autostart_llama, spawn_guest_job, GuestCaptureMode, GuestJobResult,
};
use crate::settings::{mirror_report_to_pref_dir, probe_guest_provisioning, ThemeMode, UiPreferences};
use crate::themes::{apply_theme, Theme};


pub fn whpx_available(vm: &VmProbe) -> bool {
    vm.whpx_acceleration.starts_with("available") || vm.whpx_acceleration == "whpx"
}

pub fn role_status_label(status: RoleStatus, lang: Lang) -> &'static str {
    match status {
        RoleStatus::Pending => tr(lang, "role.pending"),
        RoleStatus::Running => tr(lang, "role.running"),
        RoleStatus::Done => tr(lang, "role.done"),
        RoleStatus::Failed => tr(lang, "role.failed"),
    }
}

#[derive(Clone, Copy)]
pub struct UiViewportPlan {
    inner_logical: Vec2,
    outer_logical: Pos2,
    zoom: f32,
}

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
    let win_phys_h = (phys_h * 0.86).clamp(650.0, (phys_h - 90.0).max(650.0));
    let ui_ppp = 1.30_f32.min(win_phys_w / 1240.0).max(0.95);
    let zoom = (ui_ppp / scale).clamp(0.35, 2.0);
    let inner_logical = Vec2::new(win_phys_w / scale, win_phys_h / scale);
    let outer_logical = Pos2::new(
        ((phys_w - win_phys_w) * 0.5 / scale).max(4.0 / scale),
        ((phys_h - win_phys_h) * 0.38 / scale).max(4.0 / scale),
    );
    // QA / visual-regression viewport override: emulate a logical window at a target DPI scale.
    // Format: OMNI_STUDIO_QA_VIEWPORT="980x640@2.0" (logical pixels @ egui pixels-per-point).
    if let Ok(qa) = env::var("OMNI_STUDIO_QA_VIEWPORT") {
        let qa = qa.trim();
        let (size_part, ppp_part) = qa.split_once('@').unwrap_or((qa, ""));
        let mut it = size_part.split(['x', 'X']);
        if let (Some(w), Some(h)) = (
            it.next().and_then(|v| v.parse::<f32>().ok()),
            it.next().and_then(|v| v.parse::<f32>().ok()),
        ) {
            let ppp_env = env::var("OMNI_STUDIO_QA_PPP").ok().and_then(|v| v.trim().parse::<f32>().ok());
            let ppp = ppp_env.or_else(|| ppp_part.trim().parse::<f32>().ok()).unwrap_or(2.0).clamp(0.5, 4.0);
            let logical_w = w.clamp(320.0, 4096.0);
            let logical_h = h.clamp(240.0, 4096.0);
            let phys_w = logical_w * ppp;
            let phys_h = logical_h * ppp;
            let inner_logical = Vec2::new(phys_w / scale, phys_h / scale);
            let outer_logical = Pos2::new(24.0 / scale, 16.0 / scale);
            let zoom = (ppp / scale).clamp(0.35, 4.0);
            return UiViewportPlan { inner_logical, outer_logical, zoom };
        }
    }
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
            .with_min_inner_size([980.0, 640.0])
            .with_position(plan.outer_logical)
            .with_title(format!("{} — Modern Workstation", PRODUCT)),
        ..Default::default()
    };
    eframe::run_native("OmniRE Studio", options, Box::new(move |cc| Ok(Box::new(StudioApp::new(cc, data_dir, plan)) as Box<dyn eframe::App>)))
}

impl StudioApp {
    pub fn new(cc: &eframe::CreationContext<'_>, data_dir: PathBuf, plan: UiViewportPlan) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let prefs = UiPreferences::load(&data_dir);
        prefs.apply_to_env();
        let _ = prefs.save(&data_dir);
        let lang = prefs.language;
        typography::install_fonts(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, Theme::from_mode(prefs.theme), prefs.density);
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
        let history = load_sessions(&data_dir);
        let current = if history.is_empty() { None } else { Some(history.len() - 1) };
        let (guest_sample, guest_sample_image) = load_guest_sample(&data_dir);
        let mut plugin_paths = BTreeMap::new();
        for p in &catalog.packs {
            if p.distribution_class == studio_core::toolpack::DistributionClass::BundledOpenSource {
                plugin_paths.insert(p.tool_pack_id.clone(), find_plugin_executable(p, &[]));
            }
        }
        let smoke_ms = env::var("OMNI_STUDIO_SMOKE_MS").ok().and_then(|v| v.parse::<u64>().ok());
        let path_input = env::var("OMNI_STUDIO_SAMPLE").unwrap_or_default();
        let page = env::var("OMNI_STUDIO_START_VIEW").ok().map(|v| Page::from_env(&v)).unwrap_or(Page::Home);
        let initial_search = env::var("OMNI_STUDIO_SEARCH").unwrap_or_default();
        let initial_theme = prefs.theme;
        let initial_density = prefs.density;
        let initial_panel_height = prefs.layout.bottom_panel_height;
        let (guest_last_report, guest_last_image, guest_last_mode) = load_latest_guest_capture(&data_dir);
        let approved_model_evidence: BTreeSet<String> = load_advisory_approvals(&data_dir).into_iter().collect();
        let mut app = Self {
            data_dir, prefs, lang, guest_status, catalog, profile, model, model_status, vm_probe, role_states, history, current,
            page, path_input,
            status: tr(lang, "status.ready_line").to_string(),
            selected_entity: None, selected_evidence: None, selected_claim: None, selected_unknown: None,
            wb_tab: WbTab::Preview, wb_tree_query: String::new(), wb_tree_groups: BTreeMap::new(),
            wb_hover_region: None, wb_selected_region: None, wb_scroll_to_region: false,
            disasm_preview: None, disasm_analysis_id: None,
            evidence_tab: crate::app::navigation::EvidenceTab::Evidence, evidence_query: String::new(), evidence_trust_filter: None,
            behavior_filter: crate::app::navigation::BehaviorFilter::All, behavior_selected_node: None, behavior_show_edges: true,
            bottom_tab: BottomTab::Log, global_search_query: initial_search,
            command_palette_open: false, command_query: String::new(), command_selected: 0,
            toast: None, confirm: None,
            guest_capture_mode: GuestCaptureMode::RenderCapture, guest_job_rx: None, guest_job_active: false, guest_job_log: Vec::new(),
            guest_last_report, guest_last_image, guest_last_tex: None, guest_last_mode,
            ghidra_job_rx: None, ghidra_job_active: false, ghidra_job_analysis_id: None,
            ghidra_exports: BTreeMap::new(), ghidra_loaded_for: None, ghidra_tool_result: None,
            ghidra_error: None, ghidra_last_elapsed_ms: None, ghidra_out_dir: None,
            approved_model_evidence,
            docs_tab: 0, selected_role: None,
            plugin_paths, pipeline_rx: None, pipeline_active: false, output_log: Vec::new(), llama_child,
            last_probe: Instant::now(), smoke_start: Instant::now(), smoke_ms,
            deployment_gate, deployment_candidates, deployment_selected,
            repair_rx: None, repair_active: false, repair_summary: None,
            chat_input: String::new(), chat_log: Vec::new(), chat_rx: None, chat_active: false,
            guest_sample, guest_sample_image, guest_sample_tex: None,
            applied_theme: Some(initial_theme), applied_density: Some(initial_density),
            viewport_width: 0.0, last_panel_height: initial_panel_height,
        };
        app.append_log(format!("UI started · OmniRE Studio v{} · {} theme · evidence-first shell", VERSION, app.prefs.theme.code()));
        app.append_log(format!("Tool packs: {} manifests · {} adapter executables found", app.catalog.packs.len(), app.plugin_paths.values().filter(|v| v.is_some()).count()));
        app.append_log("Dynamic execution: fail-closed until QEMU guest image + WHPX are available");
        if let Some(ir) = app.current_ir().cloned() {
            app.sync_roles_from_ir(&ir);
            app.apply_default_workbench_tab(&ir);
        }
        app
    }

    pub fn append_log(&mut self, line: impl Into<String>) {
        let iso = studio_core::util::now_iso();
        let t = iso.get(11..19).unwrap_or("--:--:--");
        self.output_log.push(format!("[{}] {}", t, line.into()));
        if self.output_log.len() > 400 {
            let drop_n = self.output_log.len() - 400;
            self.output_log.drain(0..drop_n);
        }
    }

    pub fn current_ir(&self) -> Option<&AnalysisIR> { self.current.and_then(|i| self.history.get(i)) }

    pub fn toast(&mut self, msg: impl Into<String>, tone: ToastTone) {
        self.toast = Some(Toast { message: msg.into(), tone, born: Instant::now(), ttl_ms: 3400 });
    }

    pub fn save_prefs(&mut self) {
        let _ = self.prefs.save(&self.data_dir);
    }

    pub fn apply_current_theme(&mut self, ctx: &egui::Context) {
        apply_theme(ctx, Theme::from_mode(self.prefs.theme), self.prefs.density);
        self.applied_theme = Some(self.prefs.theme);
        self.applied_density = Some(self.prefs.density);
        ctx.request_repaint();
    }

    pub fn set_theme(&mut self, ctx: &egui::Context, mode: ThemeMode) {
        if self.prefs.theme != mode {
            self.prefs.theme = mode;
            self.save_prefs();
            self.apply_current_theme(ctx);
            let msg = format!("{}: {}", tr(self.lang, "settings.theme.applied"), mode.label(self.lang));
            self.status = msg.clone();
            self.toast(msg, ToastTone::Success);
            self.append_log(format!("Theme switched to {} (data and selection state preserved)", mode.code()));
        }
    }

    pub fn toggle_theme(&mut self, ctx: &egui::Context) {
        let next = self.prefs.theme.toggled();
        self.set_theme(ctx, next);
    }

    pub fn toggle_left_nav(&mut self) {
        self.prefs.layout.left_nav_collapsed = !self.prefs.layout.left_nav_collapsed;
        self.save_prefs();
    }

    pub fn toggle_right_inspector(&mut self) {
        self.prefs.layout.right_inspector_collapsed = !self.prefs.layout.right_inspector_collapsed;
        self.save_prefs();
    }

    pub fn toggle_bottom_panel(&mut self) {
        self.prefs.layout.bottom_panel_visible = !self.prefs.layout.bottom_panel_visible;
        self.save_prefs();
    }

    pub fn reset_layout(&mut self) {
        let theme = self.prefs.theme;
        let density = self.prefs.density;
        self.prefs.layout = crate::settings::LayoutPreferences {
            bottom_panel_height: crate::design_system::tokens::BOTTOM_PANEL_DEFAULT_HEIGHT,
            inspector_width: crate::design_system::tokens::RIGHT_INSPECTOR_WIDTH,
            ..Default::default()
        };
        self.prefs.theme = theme;
        self.prefs.density = density;
        self.save_prefs();
        self.status = tr(self.lang, "settings.layout.reset_done").to_string();
    }

    pub fn set_language(&mut self, ctx: &egui::Context, lang: Lang) {
        if self.lang != lang {
            self.lang = lang;
            self.prefs.language = lang;
            self.prefs.apply_to_env();
            self.save_prefs();
            self.status = tr(lang, "settings.saved").to_string();
            self.toast(tr(lang, "settings.saved"), ToastTone::Success);
            ctx.request_repaint();
        }
    }

    pub fn select_entity(&mut self, id: String) {
        self.selected_entity = Some(id);
        self.selected_claim = None;
        self.selected_evidence = None;
        self.selected_unknown = None;
    }

    pub fn select_claim(&mut self, idx: usize) {
        self.selected_claim = Some(idx);
        self.selected_entity = None;
        self.selected_evidence = None;
        self.selected_unknown = None;
    }

    pub fn select_evidence(&mut self, idx: usize) {
        self.selected_evidence = Some(idx);
        self.selected_entity = None;
        self.selected_claim = None;
        self.selected_unknown = None;
    }

    pub fn select_unknown(&mut self, idx: usize) {
        self.selected_unknown = Some(idx);
        self.selected_entity = None;
        self.selected_claim = None;
        self.selected_evidence = None;
    }

    pub fn clear_selection(&mut self) {
        self.selected_entity = None;
        self.selected_claim = None;
        self.selected_evidence = None;
        self.selected_unknown = None;
        self.behavior_selected_node = None;
    }

    pub fn switch_case(&mut self, idx: usize) {
        if idx < self.history.len() {
            self.current = Some(idx);
            self.clear_selection();
            self.disasm_preview = None;
            self.disasm_analysis_id = None;
            self.selected_role = None;
            if let Some(ir) = self.current_ir().cloned() {
                self.sync_roles_from_ir(&ir);
            }
            self.append_log(format!("Switched case to session index {}", idx + 1));
        }
    }

    pub fn navigate_to_hit(&mut self, hit: &SearchHit) {
        use crate::services::evidence_service::SearchHitKind;
        match hit.kind {
            SearchHitKind::Entity => {
                if let Some(id) = &hit.entity_id { self.select_entity(id.clone()); }
                if let Some(id) = &hit.entity_id { self.behavior_selected_node = Some(format!("entity:{}", id)); }
                self.page = Page::Workbench;
            }
            SearchHitKind::Claim => {
                self.select_claim(hit.index);
                self.page = Page::Evidence;
                self.evidence_tab = crate::app::navigation::EvidenceTab::Claims;
                self.evidence_query.clear();
                self.behavior_selected_node = Some(format!("claim:{}", hit.index));
            }
            SearchHitKind::Evidence => {
                self.select_evidence(hit.index);
                self.page = Page::Evidence;
                self.evidence_tab = crate::app::navigation::EvidenceTab::Evidence;
                self.evidence_query.clear();
                self.behavior_selected_node = Some(format!("evidence:{}", hit.index));
            }
            SearchHitKind::Unknown => {
                self.select_unknown(hit.index);
                self.page = Page::Evidence;
                self.evidence_tab = crate::app::navigation::EvidenceTab::Unknowns;
                self.evidence_query.clear();
            }
        }
    }

    fn apply_default_workbench_tab(&mut self, ir: &AnalysisIR) {
        let is_binary = matches!(ir.sample.format.as_str(), "pe" | "elf" | "macho" | "binary" | "native");
        if crate::ui_surface::has_dedicated_app_model(ir) {
            self.wb_tab = WbTab::UiSurface;
        } else if is_binary {
            self.wb_tab = WbTab::Hex;
        } else {
            self.wb_tab = WbTab::Preview;
        }
    }

    pub fn sync_roles_from_ir(&mut self, ir: &AnalysisIR) {
        for r in &mut self.role_states {
            if !PIPELINE_ROLE_IDS.contains(&r.id.as_str()) { continue; }
            let kind = format!("model-role:{}", r.id);
            if let Some(ev) = ir.evidence.iter().rev().find(|e| e.kind == kind) {
                r.status = RoleStatus::Done;
                r.valid_json = Some(ev.summary.contains("validJson=true"));
                r.output = ev.summary.split_once(":: ").map(|(_, x)| x.trim().to_string()).unwrap_or_else(|| ev.summary.clone());
                r.detail = "stored ModelInferred evidence".into();
            } else {
                r.status = RoleStatus::Pending;
                r.output.clear();
                r.valid_json = None;
                r.detail.clear();
            }
        }
    }

    pub fn load_ir_file(&mut self, path: &Path) -> Result<(), String> {
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let ir: AnalysisIR = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        if let Some(pos) = self.history.iter().position(|x| x.analysis_id == ir.analysis_id) {
            self.history[pos] = ir;
            self.current = Some(pos);
        } else {
            self.history.push(ir);
            self.current = Some(self.history.len() - 1);
        }
        self.clear_selection();
        self.wb_hover_region = None;
        self.wb_selected_region = None;
        self.wb_scroll_to_region = false;
        if let Some(ir) = self.current_ir().cloned() {
            self.sync_roles_from_ir(&ir);
            self.apply_default_workbench_tab(&ir);
        }
        Ok(())
    }

    pub fn analyze_path(&mut self, raw: &str) {
        let cleaned = raw.trim().trim_matches('"');
        if cleaned.is_empty() { self.status = "Enter a sample file or directory path first.".into(); self.toast(self.status.clone(), ToastTone::Warning); return; }
        self.status = format!("Static analysis running on {} ...", cleaned);
        self.append_log(format!("Intake → static pipeline: {}", cleaned));
        let req = studio_core::analysis::AnalysisRequest {
            target: PathBuf::from(cleaned), data_dir: self.data_dir.clone(), catalog: self.catalog.clone(), profile: self.profile.clone(),
        };
        match analyze_target(&req) {
            Ok(summary) => {
                match self.load_ir_file(Path::new(&summary.ir_path)) {
                    Ok(()) => {
                        if let Ok(txt) = fs::read_to_string(&summary.ir_path) {
                            if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&txt) { let _ = record_ir(&self.data_dir, &ir); }
                        }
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
                        self.page = Page::Workbench;
                        self.toast(format!("Static analysis complete · {} evidence", summary.evidence), ToastTone::Success);
                    }
                    Err(e) => {
                        self.status = format!("Analysis written but loading IR failed: {}", e);
                        self.append_log(format!("ERROR loading IR: {}", e));
                        self.toast(self.status.clone(), ToastTone::Danger);
                    }
                }
            }
            Err(e) => {
                self.status = format!("Analysis failed: {}", e);
                self.append_log(format!("ERROR analysis: {}", e));
                self.toast(format!("Analysis failed: {}", e), ToastTone::Danger);
            }
        }
    }

    pub fn refresh_runtime(&mut self) {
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

    pub fn import_local_file(&mut self) {
        let title = tr(self.lang, "dash.browse_title");
        if let Some(path) = crate::file_dialog::pick_local_file(title) {
            self.path_input = path.display().to_string();
            self.append_log(format!("Local file selected: {}", path.display()));
            let p = self.path_input.clone();
            self.analyze_path(&p);
        }
    }

    pub fn import_dropped_files(&mut self, files: &[egui::DroppedFile]) {
        let mut paths: Vec<PathBuf> = Vec::new();
        for f in files {
            if let Some(p) = &f.path {
                if p.exists() { paths.push(p.clone()); continue; }
            }
            if let Some(bytes) = &f.bytes {
                let name = if f.name.trim().is_empty() { "dropped.bin" } else { f.name.as_str() };
                let safe: String = name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' }).collect();
                let dir = self.data_dir.join("imports");
                if fs::create_dir_all(&dir).is_ok() {
                    let dst = dir.join(&safe);
                    if fs::write(&dst, bytes.as_ref()).is_ok() { paths.push(dst); }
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
        self.append_log(format!("Dropped local target accepted: {}", chosen.display()));
        self.status = format!("Import accepted: {} · starting static analysis", chosen.display());
        self.toast(tr(self.lang, "drop.accepted"), ToastTone::Info);
        let p = self.path_input.clone();
        self.analyze_path(&p);
    }

    pub fn apply_settings_and_probe(&mut self) {
        self.prefs.language = self.lang;
        self.prefs.apply_to_env();
        self.save_prefs();
        self.guest_status = probe_guest_provisioning(&self.data_dir);
    }

    pub fn start_self_repair(&mut self) {
        if self.repair_active { return; }
        self.repair_active = true;
        self.repair_summary = Some(tr(self.lang, "runtime.self_repair_running").into());
        let (tx, rx) = mpsc::channel();
        self.repair_rx = Some(rx);
        let data_dir = self.data_dir.clone();
        let endpoint = self.model.endpoint.clone();
        std::thread::spawn(move || {
            let gw = LlamaCppGateway::new(endpoint);
            let res = run_self_repair(&data_dir, true, true, &gw);
            let _ = tx.send(res);
        });
        self.append_log("Self-repair diagnostics started (safe repairs + advisory model)");
    }

    pub fn poll_repair(&mut self) {
        let mut done: Option<Result<studio_core::selfrepair::SelfRepairReport, String>> = None;
        if let Some(rx) = &self.repair_rx { if let Ok(res) = rx.try_recv() { done = Some(res); } }
        if let Some(res) = done {
            self.repair_rx = None;
            self.repair_active = false;
            match res {
                Ok(rep) => {
                    let issues = rep.diagnostics.iter().filter(|d| !d.ok).count();
                    let applied = rep.repairs.iter().filter(|r| r.applied).count();
                    let msg = format!("Self-repair [{}]: issues={} · repairsApplied={} · modelAdvisory={}", rep.overall, issues, applied, if rep.model_advisory.is_some() { "yes" } else { "no" });
                    self.repair_summary = Some(msg.clone());
                    self.append_log(msg.clone());
                    self.status = format!("Self-repair complete · overall={}", rep.overall);
                    self.toast(msg, ToastTone::Success);
                }
                Err(e) => {
                    let msg = format!("Self-repair failed: {}", e);
                    self.repair_summary = Some(msg.clone());
                    self.append_log(msg.clone());
                    self.toast(msg, ToastTone::Danger);
                }
            }
        }
    }

    pub fn send_chat(&mut self) {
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
        self.append_log("Assistant request queued (local model; offline policy enforced)");
    }

    pub fn poll_chat(&mut self) {
        let mut done: Option<Result<studio_core::assistant::AssistantReply, String>> = None;
        if let Some(rx) = &self.chat_rx { if let Ok(res) = rx.try_recv() { done = Some(res); } }
        if let Some(res) = done {
            self.chat_rx = None;
            self.chat_active = false;
            match res {
                Ok(rep) => {
                    self.chat_log.push(("assistant".into(), rep.answer.clone()));
                    if self.chat_log.len() > 40 { let n = self.chat_log.len() - 40; self.chat_log.drain(0..n); }
                    let msg = format!("Assistant reply · boundary={} usedNetwork={} sources={} · {}", rep.boundary_detected, rep.used_network, rep.sources.len(), rep.policy_note);
                    self.append_log(msg);
                }
                Err(e) => {
                    self.chat_log.push(("assistant".into(), format!("(assistant unavailable: {})", e)));
                    self.append_log(format!("Assistant error: {}", e));
                    self.toast(format!("Assistant unavailable: {}", e), ToastTone::Warning);
                }
            }
        }
    }

    pub fn start_model_pipeline(&mut self) {
        if self.pipeline_active { return; }
        let Some(ir) = self.current_ir() else {
            self.status = "Run a static analysis first; the role pipeline needs an Analysis IR.".into();
            self.toast(self.status.clone(), ToastTone::Warning);
            return;
        };
        if !self.model_status.reachable {
            self.status = "Local llama.cpp endpoint is not reachable; model role pipeline stays offline.".into();
            self.append_log("Model pipeline skipped: endpoint unreachable");
            self.toast(self.status.clone(), ToastTone::Warning);
            return;
        }
        let ir_path = self.data_dir.join("sessions").join(&ir.analysis_id).join("analysis-ir.json");
        if !ir_path.is_file() {
            self.status = "IR file missing on disk; re-run static analysis.".into();
            self.toast(self.status.clone(), ToastTone::Warning);
            return;
        }
        for r in &mut self.role_states {
            if PIPELINE_ROLE_IDS.contains(&r.id.as_str()) {
                r.status = RoleStatus::Pending;
                r.output.clear();
                r.valid_json = None;
                r.detail.clear();
            }
        }
        self.pipeline_active = true;
        self.selected_role = None;
        self.prefs.layout.bottom_panel_visible = true;
        self.bottom_tab = BottomTab::Tasks;
        self.save_prefs();
        self.append_log("Agent pipeline start: Planner → Static Analyst → Reviewer → Spec Writer");
        self.status = "Local model role pipeline running (8-role table, loopback only) ...".into();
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

    pub fn poll_pipeline(&mut self) {
        let mut events: Vec<PipelineEvent> = Vec::new();
        if let Some(rx) = &self.pipeline_rx { while let Ok(ev) = rx.try_recv() { events.push(ev); } }
        let mut finished: Option<Result<Vec<studio_core::pipeline::RoleOutput>, String>> = None;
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
                    self.toast(self.status.clone(), ToastTone::Success);
                }
                Err(e) => {
                    for r in &mut self.role_states { if r.status == RoleStatus::Running { r.status = RoleStatus::Failed; r.detail = e.clone(); } }
                    self.status = format!("Role pipeline failed: {}", e);
                    self.append_log(format!("Pipeline ERROR: {}", e));
                    self.toast(self.status.clone(), ToastTone::Danger);
                }
            }
        }
    }

    pub fn run_static_tests_current(&mut self, ir_path: PathBuf) {
        match analysis_service::static_test_suite(&self.data_dir, &ir_path) {
            Ok(msg) => {
                self.append_log(msg.clone());
                self.status = msg.clone();
                self.toast(msg, ToastTone::Success);
                let _ = self.load_ir_file(&ir_path);
            }
            Err(e) => {
                let msg = format!("Static test suite failed: {}", e);
                self.append_log(msg.clone());
                self.status = msg.clone();
                self.toast(msg, ToastTone::Danger);
            }
        }
    }

    pub fn run_static_dossier_current(&mut self, ir_path: PathBuf) {
        match analysis_service::static_dossier(&self.data_dir, &ir_path) {
            Ok(msg) => {
                self.append_log(msg.clone());
                self.status = msg.clone();
                self.toast(msg, ToastTone::Success);
                let _ = self.load_ir_file(&ir_path);
            }
            Err(e) => {
                let msg = format!("Reconstruction failed: {}", e);
                self.append_log(msg.clone());
                self.status = msg.clone();
                self.toast(msg, ToastTone::Danger);
            }
        }
    }

    pub fn run_static_disasm(&mut self) {
        let Some(ir) = self.current_ir() else { self.status = "No sample loaded.".into(); self.toast(self.status.clone(), ToastTone::Warning); return; };
        let Some(primary) = ir.sample.primary_candidate.clone() else { self.status = "No primary candidate for disassembly.".into(); return; };
        let aid = ir.analysis_id.clone();
        let Some(exe) = self.plugin_paths.get("org.omnire.static-disasm").and_then(|o| o.clone()) else {
            self.status = "static-disasm adapter executable not found (expected runtime/plugins/static-disasm.exe).".into();
            self.append_log("static-disasm adapter missing");
            self.toast(self.status.clone(), ToastTone::Warning);
            return;
        };
        let out_dir = self.data_dir.join("sessions").join(&aid).join("plugin-disasm");
        self.append_log(format!("static-disasm adapter (read-only static) on {}", primary));
        match analysis_service::run_static_disassembly(&exe, Path::new(&primary), &out_dir) {
            Ok(v) => {
                let n = v.get("instructions").and_then(|x| x.as_array()).map(|a| a.len()).unwrap_or(0);
                self.status = format!("static-disasm adapter complete: {} instructions (entry window)", n);
                self.append_log(format!("static-disasm: {} instructions -> {}", n, out_dir.display()));
                self.disasm_preview = Some(v);
                self.disasm_analysis_id = Some(aid);
                self.toast(self.status.clone(), ToastTone::Success);
            }
            Err(e) => {
                self.status = e.clone();
                self.append_log(e.clone());
                self.toast(e, ToastTone::Danger);
            }
        }
    }

    pub fn test_broker_failclosed(&mut self) {
        let action = ActionEnvelope {
            schema_version: 1,
            action_id: "gui_broker_probe".into(),
            analysis_id: self.current_ir().map(|i| i.analysis_id.clone()).unwrap_or_else(|| "an_gui_probe".into()),
            experiment_id: "exp_gui".into(),
            capability: "render.capture".into(),
            tool_pack_id: None,
            target_ref: TargetRef { kind: "sample".into(), artifact_key: "probe".into() },
            args: serde_json::json!({"backend": "warp"}),
            constraints: ActionConstraints { timeout_ms: 5000, max_memory_mb: 512, max_output_bytes: 1_048_576, network: "none".into() },
            evidence_requirements: vec!["captureLimitations".into()],
        };
        let mut broker = ExecutionBroker::new(self.profile.clone());
        match broker.dispatch(&action) {
            Ok(_) => {
                self.append_log("Broker probe: UNEXPECTED dispatch success");
                self.toast("Broker probe returned unexpected dispatch success", ToastTone::Warning);
            }
            Err(e) => {
                self.append_log(format!("Broker fail-closed probe: {} · {}", e.code, e.message));
                self.status = format!("Broker fail-closed verified: {}", e.code);
                self.toast(format!("Broker fail-closed verified: {}", e.code), ToastTone::Success);
            }
        }
    }

    pub fn ensure_guest_sample_tex(&mut self, ctx: &egui::Context) -> Option<egui::TextureId> {
        if self.guest_sample_tex.is_none() {
            if let Some(img) = &self.guest_sample_image {
                let tex = ctx.load_texture("guest-sample-capture", img.clone(), egui::TextureOptions::LINEAR);
                self.guest_sample_tex = Some(tex);
            }
        }
        self.guest_sample_tex.as_ref().map(|t| t.id())
    }

    pub fn start_guest_capture(&mut self, mode: GuestCaptureMode) {
        if self.guest_job_active {
            self.toast("A Guest capture job is already running", ToastTone::Warning);
            return;
        }
        if !(self.vm_probe.ready && whpx_available(&self.vm_probe)) {
            self.status = "Guest capture requires QEMU, the Windows guest image and WHPX to be ready.".into();
            self.append_log(self.status.clone());
            self.toast(self.status.clone(), ToastTone::Warning);
            return;
        }
        let exe = match env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                let msg = format!("Cannot resolve current executable: {}", e);
                self.status = msg.clone(); self.append_log(msg.clone()); self.toast(msg, ToastTone::Danger);
                return;
            }
        };
        let accel = if whpx_available(&self.vm_probe) { "whpx" } else { "tcg" };
        let ir = self.current_ir().cloned();
        match spawn_guest_job(&exe, &self.data_dir, mode, accel, ir.as_ref()) {
            Ok((rx, args)) => {
                self.guest_job_rx = Some(rx);
                self.guest_job_active = true;
                self.guest_job_log.clear();
                let cmdline = format!("OmniREStudio.exe {}", args.join(" "));
                self.guest_job_log.push(format!("launch: {}", cmdline));
                self.append_log(format!("Guest capture job launched ({}) → {}", mode.code(), cmdline));
                self.status = format!("Guest capture running: {}", mode.code());
                self.toast(format!("Guest capture started: {}", mode.label(self.lang)), ToastTone::Info);
                self.prefs.layout.bottom_panel_visible = true;
                self.bottom_tab = BottomTab::Log;
                self.save_prefs();
            }
            Err(e) => {
                self.status = format!("Guest capture failed to start: {}", e);
                self.append_log(self.status.clone());
                self.toast(self.status.clone(), ToastTone::Danger);
            }
        }
    }

    pub fn poll_guest_job(&mut self) {
        let mut done: Option<GuestJobResult> = None;
        if let Some(rx) = &self.guest_job_rx {
            if let Ok(res) = rx.try_recv() { done = Some(res); }
        }
        if let Some(res) = done {
            self.guest_job_rx = None;
            self.guest_job_active = false;
            let ok = res.exit_code == Some(0);
            let head = format!("Guest capture {} finished: mode={} exit={:?} elapsed={} ms", if ok { "SUCCESS" } else { "FAILED" }, res.mode.code(), res.exit_code, res.duration_ms);
            self.append_log(head.clone());
            self.guest_job_log.push(head.clone());
            for line in res.stdout_tail.lines().rev().take(8).collect::<Vec<_>>().into_iter().rev() {
                if !line.trim().is_empty() { self.guest_job_log.push(format!("stdout: {}", line)); }
            }
            for line in res.stderr_tail.lines().rev().take(4).collect::<Vec<_>>().into_iter().rev() {
                if !line.trim().is_empty() { self.guest_job_log.push(format!("stderr: {}", line)); }
            }
            self.status = head.clone();
            self.toast(head, if ok { ToastTone::Success } else { ToastTone::Danger });
            // Refresh the local Guest sample card if the run produced/updated a sample-loop report.
            let (rep, img) = load_guest_sample(&self.data_dir);
            if rep.is_some() {
                self.guest_sample = rep;
                self.guest_sample_image = img;
                self.guest_sample_tex = None;
            }
            let (latest_report, latest_img, latest_mode) = load_latest_guest_capture(&self.data_dir);
            if latest_report.is_some() {
                self.guest_last_report = latest_report;
                self.guest_last_image = latest_img;
                self.guest_last_tex = None;
                self.guest_last_mode = latest_mode.or(Some(res.mode));
            }
            if res.mode == GuestCaptureMode::FridaApiSequence {
                let out = self.data_dir.join("guest-frida-evidence");
                self.append_log(format!("Frida evidence output directory: {} (enriched IR remains as generated artifact, not auto-merged)", out.display()));
            }
        }
    }

    /// Load an existing Ghidra export for the current case once, when the Decompiler tab is shown.
    pub fn ensure_ghidra_loaded_for_current(&mut self, ir: &AnalysisIR) {
        if self.ghidra_loaded_for.as_deref() == Some(ir.analysis_id.as_str()) { return; }
        self.ghidra_loaded_for = Some(ir.analysis_id.clone());
        if !self.ghidra_exports.contains_key(&ir.analysis_id) {
            if let Some(raw) = ghidra_service::load_export(&self.data_dir, &ir.analysis_id) {
                if let Some(view) = GhidraExportView::from_value(&ir.analysis_id, raw) {
                    self.ghidra_exports.insert(ir.analysis_id.clone(), view);
                }
            }
        }
        self.ghidra_error = None;
        self.ghidra_tool_result = None;
        self.ghidra_last_elapsed_ms = None;
    }

    /// Launch a real Ghidra 12.2 headless decompile through the shared CLI adapter. Output is
    /// written under the session directory and shown only after the tool actually returns it.
    pub fn start_ghidra_decompile(&mut self) {
        if self.ghidra_job_active {
            self.toast("Ghidra decompile is already running", ToastTone::Warning);
            return;
        }
        let Some(ir) = self.current_ir().cloned() else {
            self.status = "No sample loaded.".into();
            self.toast(self.status.clone(), ToastTone::Warning);
            return;
        };
        let primary = ir.sample.primary_candidate.clone().filter(|p| Path::new(p).is_file())
            .or_else(|| { let t = ir.sample.target.clone(); if Path::new(&t).is_file() { Some(t) } else { None } });
        let Some(primary) = primary else {
            let msg = "Ghidra decompile requires a readable sample file on disk.".to_string();
            self.ghidra_error = Some(msg.clone()); self.status = msg.clone(); self.append_log(msg.clone()); self.toast(msg, ToastTone::Danger);
            return;
        };
        let exe = match env::current_exe() {
            Ok(p) => p,
            Err(e) => { let msg = format!("Cannot resolve current executable: {}", e); self.ghidra_error = Some(msg.clone()); self.status = msg.clone(); self.append_log(msg.clone()); self.toast(msg, ToastTone::Danger); return; }
        };
        let home = ghidra_service::resolve_ghidra_home(&self.prefs.ghidra_home);
        if let Err(e) = ghidra_service::discover(&self.prefs.ghidra_home) {
            let msg = format!("Ghidra headless unavailable: {}", e);
            self.ghidra_error = Some(msg.clone()); self.append_log(msg.clone()); self.status = msg.clone(); self.toast(msg, ToastTone::Danger);
            return;
        }
        match ghidra_service::spawn_decompile(&exe, Path::new(&primary), &self.data_dir, &ir.analysis_id, home.as_deref()) {
            Ok((rx, out_dir, args)) => {
                self.ghidra_job_rx = Some(rx);
                self.ghidra_job_active = true;
                self.ghidra_job_analysis_id = Some(ir.analysis_id.clone());
                // Hide any previous export while the fresh tool run is in flight; it is
                // re-inserted only when poll_ghidra_job receives the real CLI result.
                self.ghidra_exports.remove(&ir.analysis_id);
                self.ghidra_loaded_for = Some(ir.analysis_id.clone());
                self.ghidra_error = None;
                self.ghidra_tool_result = None;
                self.ghidra_last_elapsed_ms = None;
                self.ghidra_out_dir = Some(out_dir.clone());
                let cmdline = format!("OmniREStudio.exe {}", args.join(" "));
                self.append_log(format!("Ghidra decompile launched (official headless adapter) → {}", cmdline));
                self.status = format!("Ghidra decompile running · {}", ir.analysis_id);
                self.toast("Ghidra decompile started (official headless adapter)", ToastTone::Info);
                self.prefs.layout.bottom_panel_visible = true;
                self.bottom_tab = BottomTab::Log;
                self.save_prefs();
            }
            Err(e) => {
                let msg = format!("Ghidra decompile failed to start: {}", e);
                self.ghidra_error = Some(msg.clone()); self.append_log(msg.clone()); self.status = msg.clone(); self.toast(msg, ToastTone::Danger);
            }
        }
    }

    pub fn poll_ghidra_job(&mut self) {
        let mut done = None;
        if let Some(rx) = &self.ghidra_job_rx {
            if let Ok(res) = rx.try_recv() { done = Some(res); }
        }
        let Some(res) = done else { return; };
        self.ghidra_job_active = false;
        self.ghidra_job_rx = None;
        self.ghidra_job_analysis_id = None;
        self.ghidra_last_elapsed_ms = Some(res.elapsed_ms);
        self.ghidra_out_dir = Some(res.output_dir.clone());
        let tool_result = serde_json::from_str::<serde_json::Value>(res.stdout.trim()).ok().or_else(|| {
            let a = res.stdout.find('{')?; let b = res.stdout.rfind('}')?;
            serde_json::from_str::<serde_json::Value>(&res.stdout[a..=b]).ok()
        });
        self.ghidra_tool_result = tool_result.clone();
        let explicit_error = tool_result.as_ref().and_then(|v| v.get("unavailableReason")).and_then(|v| v.as_str());
        let ok = res.exit_code == Some(0) && explicit_error.is_none();
        if ok {
            if let Some(raw) = ghidra_service::load_export(&self.data_dir, &res.analysis_id) {
                if let Some(view) = GhidraExportView::from_value(&res.analysis_id, raw) {
                    let summary = format!(
                        "Ghidra decompile complete: {} functions · {} with pseudocode ({:.2}%) · {} chars · {:.1} s",
                        view.total_functions, view.decompiled_count, view.coverage_percent(), view.pseudocode_chars, res.elapsed_ms as f64 / 1000.0
                    );
                    self.ghidra_exports.insert(res.analysis_id.clone(), view);
                    self.ghidra_loaded_for = Some(res.analysis_id.clone());
                    self.ghidra_error = None;
                    self.status = summary.clone();
                    self.append_log(summary.clone());
                    self.toast(summary, ToastTone::Success);
                    return;
                }
            }
            let msg = format!("Ghidra exited 0 but produced no valid export under {}", res.output_dir.display());
            self.ghidra_error = Some(msg.clone()); self.append_log(msg.clone()); self.status = msg.clone(); self.toast(msg, ToastTone::Danger);
        } else {
            let reason = explicit_error.map(|s| s.to_string()).or_else(|| {
                let err = res.stderr.trim();
                if !err.is_empty() { Some(crate::services::analysis_service::truncate_chars(err, 600)) }
                else { Some(format!("exit code {:?}", res.exit_code)) }
            }).unwrap_or_else(|| "unknown error".into());
            let msg = format!("Ghidra decompile failed: {}", reason);
            self.ghidra_error = Some(msg.clone()); self.append_log(msg.clone()); self.status = msg.clone(); self.toast(msg, ToastTone::Danger);
        }
    }

    // ---- Shared cross-view focus navigation (Workbench <-> Evidence Center <-> Behavior Graph) ----

    pub fn open_workbench_for_focus(&mut self, ir: &AnalysisIR) {
        use crate::services::evidence_service as es;
        if let Some(ci) = self.selected_claim {
            if let Some(ei) = es::evidence_indices_for_claim(ir, ci).first().copied() {
                if let Some(eid) = es::first_entity_for_evidence(ir, ei) {
                    self.selected_entity = Some(eid);
                    self.selected_claim = None; self.selected_evidence = None; self.selected_unknown = None;
                }
            }
            self.wb_tab = WbTab::Evidence;
        } else if let Some(ei) = self.selected_evidence {
            if let Some(eid) = es::first_entity_for_evidence(ir, ei) {
                self.selected_entity = Some(eid);
                self.selected_claim = None; self.selected_evidence = None; self.selected_unknown = None;
            }
            self.wb_tab = WbTab::Evidence;
        } else if self.selected_unknown.is_some() {
            self.wb_tab = WbTab::Evidence;
        }
        self.page = Page::Workbench;
    }

    pub fn open_evidence_for_focus(&mut self, ir: &AnalysisIR) {
        use crate::services::evidence_service as es;
        use crate::app::navigation::EvidenceTab;
        self.evidence_query.clear();
        if let Some(eid) = self.selected_entity.clone() {
            if let Some(ei) = es::evidence_for_entity(ir, &eid) {
                self.selected_evidence = Some(ei);
                self.selected_entity = None; self.selected_claim = None; self.selected_unknown = None;
                self.evidence_tab = EvidenceTab::Evidence;
            }
        } else if self.selected_claim.is_some() {
            self.evidence_tab = EvidenceTab::Claims;
        } else if self.selected_evidence.is_some() {
            self.evidence_tab = EvidenceTab::Evidence;
        } else if self.selected_unknown.is_some() {
            self.evidence_tab = EvidenceTab::Unknowns;
        }
        self.page = Page::Evidence;
    }

    pub fn open_behavior_for_focus(&mut self) {
        if let Some(id) = &self.selected_entity {
            self.behavior_selected_node = Some(format!("entity:{}", id));
        } else if let Some(i) = self.selected_claim {
            self.behavior_selected_node = Some(format!("claim:{}", i));
        } else if let Some(i) = self.selected_evidence {
            self.behavior_selected_node = Some(format!("evidence:{}", i));
        }
        self.page = Page::Behavior;
    }

    pub fn execute_confirm_action(&mut self, action: ConfirmAction, ctx: &egui::Context) {
        match action {
            ConfirmAction::LaunchGuestCapture(mode) => {
                self.start_guest_capture(mode);
            }
            ConfirmAction::ApproveModelEvidence(id) => {
                self.approved_model_evidence.insert(id.clone());
                let aid = self.current_ir().map(|ir| ir.analysis_id.clone()).unwrap_or_default();
                let audit = match record_advisory_approval(&self.data_dir, &aid, &id) {
                    Ok(path) => format!(" · sign-off logged to {}", path.display()),
                    Err(e) => format!(" · audit log error: {}", e),
                };
                let msg = format!("Advisory approval recorded for {} · trust domain remains ModelInferred (not Verified){}", id, audit);
                self.append_log(msg.clone());
                self.status = msg.clone();
                self.toast(msg, ToastTone::Success);
            }
        }
        ctx.request_repaint();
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

impl eframe::App for StudioApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Apply pending theme/density preference changes before drawing.
        if self.applied_theme != Some(self.prefs.theme) || self.applied_density != Some(self.prefs.density) {
            self.apply_current_theme(ctx);
        }
        let theme = Theme::from_mode(self.prefs.theme);

        if self.deployment_gate {
            if let Some(ms) = self.smoke_ms { if self.smoke_start.elapsed() >= Duration::from_millis(ms) { ctx.send_viewport_cmd(egui::ViewportCommand::Close); } }
            egui::CentralPanel::default().frame(Frame::none().fill(theme.palette.bg)).show(ctx, |ui| {
                Frame::none().inner_margin(workspace::page_margin()).show(ui, |ui| {
                    pages::settings::deployment_gate(self, ui, &theme);
                });
            });
            return;
        }

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() { self.import_dropped_files(&dropped); }
        self.poll_pipeline();
        self.poll_repair();
        self.poll_chat();
        self.poll_guest_job();
        self.poll_ghidra_job();
        if self.repair_active || self.chat_active || self.pipeline_active || self.guest_job_active || self.ghidra_job_active {
            ctx.request_repaint_after(Duration::from_millis(150));
        }
        if self.last_probe.elapsed() >= Duration::from_secs(2) { self.refresh_runtime(); }
        if let Some(ms) = self.smoke_ms {
            if self.smoke_start.elapsed() >= Duration::from_millis(ms) { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
            ctx.request_repaint_after(Duration::from_millis(60));
        }

        // Keyboard shortcuts (M4): command palette, layout toggles, theme, import.
        let ctrl_k = ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::K));
        let ctrl_b = ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::B));
        let ctrl_j = ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::J));
        let ctrl_i = ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::I));
        let ctrl_shift_l = ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::L));
        let ctrl_o = ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::O));
        if ctrl_k {
            self.command_palette_open = !self.command_palette_open;
            self.command_query.clear();
            self.command_selected = 0;
            if self.command_palette_open {
                ctx.memory_mut(|m| m.request_focus(egui::Id::new("command_query")));
            }
        }
        if ctrl_b { self.toggle_left_nav(); }
        if ctrl_j { self.toggle_bottom_panel(); }
        if ctrl_i { self.toggle_right_inspector(); }
        if ctrl_shift_l { self.toggle_theme(ctx); }
        if ctrl_o { self.import_local_file(); }
        if ctx.input(|i| i.key_pressed(Key::Escape)) && self.confirm.is_none() && !self.command_palette_open {
            self.global_search_query.clear();
        }

        let current = self.current_ir().cloned();
        let screen_w = ctx.screen_rect().width();
        let screen_h = ctx.screen_rect().height();
        self.viewport_width = screen_w;

        app_shell::draw_top_bar(self, ctx, current.as_ref(), &theme);

        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(crate::design_system::tokens::STATUS_BAR_HEIGHT)
            .frame(Frame::none().fill(theme.palette.surface).inner_margin(Margin::symmetric(10.0, 0.0)))
            .show(ctx, |ui| app_shell::draw_status_bar(self, ui, &theme));

        if self.prefs.layout.bottom_panel_visible {
            // Short viewports start with the dock at its 96 px compact height so pages keep
            // enough vertical workspace; the desktop preference itself is left untouched.
            let effective_bottom_h = if screen_h < 720.0 { self.prefs.layout.bottom_panel_height.min(crate::design_system::tokens::BOTTOM_PANEL_MIN_HEIGHT) } else { self.prefs.layout.bottom_panel_height };
            let resp = egui::TopBottomPanel::bottom("bottom_dock")
                .resizable(true)
                .default_height(effective_bottom_h.clamp(crate::design_system::tokens::BOTTOM_PANEL_MIN_HEIGHT, crate::design_system::tokens::BOTTOM_PANEL_MAX_HEIGHT))
                .min_height(crate::design_system::tokens::BOTTOM_PANEL_MIN_HEIGHT)
                .max_height(crate::design_system::tokens::BOTTOM_PANEL_MAX_HEIGHT)
                .frame(Frame::none().fill(theme.palette.surface).inner_margin(Margin::symmetric(12.0, 4.0)))
                .show(ctx, |ui| bottom_panel::draw(self, ui, current.as_ref(), &theme));
            let h = resp.response.rect.height();
            self.last_panel_height = h;
            if (h - effective_bottom_h).abs() > 1.0 && ctx.input(|i| i.pointer.any_released()) {
                self.prefs.layout.bottom_panel_height = h.clamp(crate::design_system::tokens::BOTTOM_PANEL_MIN_HEIGHT, crate::design_system::tokens::BOTTOM_PANEL_MAX_HEIGHT);
                self.save_prefs();
            }
        }

        let nav_collapsed = self.prefs.layout.left_nav_collapsed || screen_w < crate::design_system::tokens::NAV_AUTO_COLLAPSE_BREAKPOINT;
        let nav_w = if nav_collapsed { crate::design_system::tokens::LEFT_NAV_COLLAPSED_WIDTH } else { crate::design_system::tokens::LEFT_NAV_WIDTH };
        egui::SidePanel::left("left_nav")
            .resizable(false)
            .exact_width(nav_w)
            .frame(Frame::none().fill(theme.palette.bg).inner_margin(Margin::symmetric(if nav_collapsed { 6.0 } else { 8.0 }, 4.0)))
            .show(ctx, |ui| app_shell::draw_left_nav(self, ui, &theme, nav_collapsed));

        let show_inspector = !self.prefs.layout.right_inspector_collapsed && screen_w >= 1120.0;
        if show_inspector {
            egui::SidePanel::right("inspector")
                .resizable(false)
                .exact_width(self.prefs.layout.inspector_width)
                .frame(Frame::none().fill(theme.palette.surface).inner_margin(Margin::symmetric(12.0, 8.0)))
                .show(ctx, |ui| inspector::draw(self, ui, current.as_ref(), &theme));
        }

        egui::CentralPanel::default()
            .frame(Frame::none().fill(theme.palette.bg))
            .show(ctx, |ui| {
                Frame::none().inner_margin(workspace::page_margin()).show(ui, |ui| {
                    pages::dispatch(self, ui, current.as_ref(), &theme);
                });
            });

        app_shell::draw_global_search_results(self, ctx, current.as_ref(), &theme);
        app_shell::draw_command_palette(self, ctx, &theme);
        app_shell::draw_confirm_dialog(self, ctx, &theme);
        app_shell::draw_toast(self, ctx, &theme);
        app_shell::draw_drop_overlay(self, ctx, &theme);

        if self.toast.is_some() {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
    }
}


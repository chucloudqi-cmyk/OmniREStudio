//! 02 Analysis Workbench — entity tree, multi-tab code/data viewer and cross-reference evidence.
//! The shell supplies the right Inspector and bottom panel; this page supplies the tree + viewer columns.

use std::collections::BTreeMap;

use egui::{Color32, Frame, Layout, Margin, RichText, ScrollArea, Sense, Stroke, Ui, Vec2};
use studio_core::ir::{AnalysisIR, TrustDomain};

use crate::app::app::StudioApp;
use crate::app::app_state::ToastTone;
use crate::app::navigation::{Page, WbTab};
use crate::design_system::components::{badge, button, button_enabled, caption, card, code_block, empty_state, hline, metric_card, section_title, tab_bar, tag, tree_group, tree_leaf, trust_tag, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::services::analysis_service::{entity_kind_count, file_name_of, hex_lines, read_preview_lines, truncate_chars};
use crate::themes::Theme;
use crate::ui_surface::{is_dock_sample, mapped_region_matches, mapped_ui_lines, ui_region_info, ui_surface_state, UiSurfaceState};

#[derive(Clone)]
struct EntityRow {
    id: String,
    name: String,
    address: String,
    source: String,
}

pub fn show(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let Some(ir) = ir else {
        ui.label(RichText::new(tr(lang, "page.workbench")).color(p.muted).size(11.0).strong());
        ui.add_space(2.0);
        ui.label(RichText::new(tr(lang, "wb.no_sample")).color(p.text).font(typography::page_title()).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(tr(lang, "wb.no_sample_desc")).color(p.muted).size(12.5));
        ui.add_space(12.0);
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if empty_state(ui, theme, tr(lang, "wb.no_sample"), tr(lang, "wb.no_sample_desc"), Some(tr(lang, "dash.browse_local"))) {
                app.import_local_file();
            }
        });
        return;
    };
    let file_name = file_name_of(&ir.sample.target);
    let lang_key = app.lang;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(format!("02 · {}", tr(lang_key, "page.workbench.eyebrow"))).color(p.muted).size(11.0).strong());
            ui.add_space(1.0);
            ui.label(RichText::new(&file_name).color(p.text).font(typography::page_title()).strong());
            ui.add_space(2.0);
            ui.label(RichText::new(format!(
                "{} · {} entities · {} evidence · {} claims · {} unknowns",
                ir.sample.format.to_uppercase(), ir.entities.len(), ir.evidence.len(), ir.claims.len(), ir.unknowns.len()
            )).color(p.muted).size(12.5));
        });
        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
            if button(ui, theme, tr(lang_key, "wb.open_evidence"), ButtonKind::Secondary) { app.open_evidence_for_focus(ir); }
            if button(ui, theme, tr(lang_key, "wb.behavior_arrow"), ButtonKind::Ghost) { app.open_behavior_for_focus(); }
        });
    });
    ui.add_space(8.0);
    super::focus_strip(app, ui, Some(ir), theme, Page::Workbench);

    let body_h = ui.available_height().max(260.0);
    ui.horizontal_top(|ui| {
        let total_w = ui.available_width();
        let show_tree = total_w >= 720.0;
        if show_tree {
            let tree_w = (total_w * 0.25).clamp(210.0, 260.0);
            ui.allocate_ui_with_layout(Vec2::new(tree_w, body_h), Layout::top_down(egui::Align::Min), |ui| {
                entity_tree(app, ui, ir, theme, body_h);
            });
            ui.add_space(8.0);
        }
        let center_w = ui.available_width().max(260.0);
        ui.allocate_ui_with_layout(Vec2::new(center_w, body_h), Layout::top_down(egui::Align::Min), |ui| {
            center_viewer(app, ui, ir, theme, body_h);
        });
    });
}

fn entity_tree(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme, body_h: f32) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height((body_h - 28.0).max(200.0));
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr(lang, "wb.entities_tree")).color(p.text).font(typography::module_title()).strong());
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                tag(ui, theme, &format!("{}", ir.entities.len()));
            });
        });
        ui.add_space(6.0);
        let search_w = ui.available_width();
        super::text_input(ui, theme, "wb_tree_query", &mut app.wb_tree_query, tr(lang, "wb.tree_search_hint"), search_w);
        ui.add_space(6.0);
        hline(ui, theme);
        ui.add_space(2.0);
        let q = app.wb_tree_query.trim().to_lowercase();
        let mut groups: BTreeMap<String, Vec<EntityRow>> = BTreeMap::new();
        for e in &ir.entities {
            if !q.is_empty() {
                let hay = format!("{} {} {} {} {}", e.name, e.kind, e.id, e.address.clone().unwrap_or_default(), e.tags.join(" ")).to_lowercase();
                if !hay.contains(&q) { continue; }
            }
            groups.entry(e.kind.clone()).or_default().push(EntityRow {
                id: e.id.clone(),
                name: e.name.clone(),
                address: e.address.clone().unwrap_or_default(),
                source: e.source.clone().unwrap_or_default(),
            });
        }
        let order = ["sample", "module", "library", "import", "string", "section", "route", "endpoint", "ipc-channel", "registry-ref"];
        let mut kinds: Vec<String> = order.iter().filter(|k| groups.contains_key(**k)).map(|k| k.to_string()).collect();
        for k in groups.keys() { if !kinds.contains(k) { kinds.push(k.clone()); } }
        let scroll_h = (body_h - 104.0).max(120.0);
        ScrollArea::vertical().id_salt("wb_entity_tree").max_height(scroll_h).auto_shrink([false, false]).show(ui, |ui| {
            if groups.is_empty() {
                ui.label(RichText::new(tr(lang, "wb.tree_no_matches")).color(p.muted).size(12.0));
                return;
            }
            for kind in kinds {
                let Some(list) = groups.get(&kind) else { continue; };
                let expanded = *app.wb_tree_groups.entry(kind.clone()).or_insert(true);
                let color = p.kind_color(&kind);
                if tree_group(ui, theme, &kind.to_uppercase(), list.len(), color, expanded).clicked() {
                    app.wb_tree_groups.insert(kind.clone(), !expanded);
                }
                if !expanded { continue; }
                let limit = 60usize.min(list.len());
                for e in &list[..limit] {
                    let selected = app.selected_entity.as_deref() == Some(e.id.as_str());
                    let detail = if e.address.is_empty() { truncate_chars(&e.id, 9) } else { truncate_chars(&e.address, 12) };
                    let resp = tree_leaf(ui, theme, &e.name, &detail, 14.0, selected);
                    let mut action: Option<u8> = None;
                    resp.context_menu(|ui| {
                        if ui.button(tr(lang, "ctx.copy_id")).clicked() { action = Some(0); ui.close_menu(); }
                        if ui.button(tr(lang, "ctx.show_behavior")).clicked() { action = Some(1); ui.close_menu(); }
                        if ui.button(tr(lang, "ctx.open_evidence")).clicked() { action = Some(2); ui.close_menu(); }
                    });
                    if resp.clicked() { app.select_entity(e.id.clone()); }
                    if let Some(a) = action {
                        match a {
                            0 => {
                                ui.ctx().copy_text(e.id.clone());
                                app.toast(tr(lang, "common.copied"), ToastTone::Info);
                            }
                            1 => {
                                app.select_entity(e.id.clone());
                                app.behavior_selected_node = Some(format!("entity:{}", e.id));
                                app.page = Page::Behavior;
                            }
                            _ => {
                                if let Some(ei) = evidence_for_entity(ir, &e.id) {
                                    app.select_evidence(ei);
                                    app.page = Page::Evidence;
                                    app.evidence_tab = crate::app::navigation::EvidenceTab::Evidence;
                                } else {
                                    app.page = Page::Evidence;
                                }
                            }
                        }
                    }
                }
                if list.len() > limit {
                    caption(ui, theme, &format!("+ {} more ({} total)", list.len() - limit, list.len()));
                }
            }
        });
    });
}

fn center_viewer(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme, body_h: f32) {
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height((body_h - 28.0).max(200.0));
        let tabs: Vec<(String, bool)> = WbTab::ALL.iter().map(|t| (t.label(lang).to_owned(), app.wb_tab == *t)).collect();
        let refs: Vec<(&str, bool)> = tabs.iter().map(|(s, b)| (s.as_str(), *b)).collect();
        if let Some(i) = tab_bar(ui, theme, "wb_tabs", &refs) {
            app.wb_tab = WbTab::ALL[i];
        }
        hline(ui, theme);
        ui.add_space(4.0);
        let scroll_h = (body_h - 82.0).max(120.0);
        ScrollArea::vertical().id_salt("wb_main_scroll").max_height(scroll_h).auto_shrink([false, false]).show(ui, |ui| {
            match app.wb_tab {
                WbTab::Preview => tab_preview(ui, ir, theme),
                WbTab::Hex => tab_hex(ui, ir, theme),
                WbTab::Disassembly => tab_disassembly(app, ui, ir, theme),
                WbTab::Decompiler => tab_decompiler(app, ui, ir, theme),
                WbTab::Strings => tab_strings(app, ui, ir, theme),
                WbTab::Imports => tab_entities(app, ui, ir, theme, &["import"], "wb.imports_hint"),
                WbTab::Exports => tab_entities(app, ui, ir, theme, &["export", "exports", "symbol"], "wb.exports_hint"),
                WbTab::Resources => tab_entities(app, ui, ir, theme, &["resource", "section"], "wb.resources_hint"),
                WbTab::XRefs => tab_xrefs(app, ui, ir, theme),
                WbTab::Evidence => tab_evidence(app, ui, ir, theme),
                WbTab::UiSurface => tab_ui_surface(app, ui, ir, theme),
            }
        });
    });
}

fn tab_preview(ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    let p = theme.palette;
    let target = ir.sample.primary_candidate.clone().unwrap_or_else(|| ir.sample.target.clone());
    let is_binary = matches!(ir.sample.format.as_str(), "pe" | "elf" | "macho" | "binary" | "native");
    if is_binary {
        ui.label(RichText::new("Binary sample — text preview is not applicable. Use Hex, Strings, Disassembly or Imports.").color(p.muted).size(12.0));
        return;
    }
    let lines = read_preview_lines(&target, 240);
    if lines.is_empty() {
        ui.label(RichText::new("No readable text preview for this target (directory or binary input).").color(p.muted).size(12.0));
        return;
    }
    let mut text = String::new();
    for (i, line) in lines.iter().enumerate() { text.push_str(&format!("{:>4}  {}\n", i + 1, line)); }
    code_block(ui, theme, &text, 460.0);
}

fn tab_hex(ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    let p = theme.palette;
    let target = ir.sample.primary_candidate.clone().unwrap_or_else(|| ir.sample.target.clone());
    caption(ui, theme, &format!("{} · first 160 rows · 16 bytes/row", target));
    ui.add_space(4.0);
    let lines = hex_lines(&target, 160);
    if lines.is_empty() {
        ui.label(RichText::new("Sample bytes are not readable on disk for this session.").color(p.muted).size(12.0));
        return;
    }
    code_block(ui, theme, &lines.join("\n"), 460.0);
}

fn tab_disassembly(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let adapter_ready = app.plugin_paths.get("org.omnire.static-disasm").and_then(|x| x.as_ref()).is_some();
    ui.horizontal_wrapped(|ui| {
        badge(ui, theme, if adapter_ready { tr(lang, "wb.adapter_ready") } else { tr(lang, "wb.adapter_missing") }, if adapter_ready { Status::Confirmed } else { Status::Pending });
        tag(ui, theme, "iced-x86");
        tag(ui, theme, tr(lang, "wb.entry_window_only"));
        ui.add_space(4.0);
        if button(ui, theme, tr(lang, "wb.disassemble"), ButtonKind::Primary) {
            app.run_static_disasm();
        }
    });
    ui.add_space(4.0);
    ui.label(RichText::new(tr(lang, "wb.disasm_note")).color(p.muted).size(11.5));
    ui.add_space(8.0);
    if app.disasm_analysis_id.as_deref() == Some(ir.analysis_id.as_str()) {
        if let Some(v) = app.disasm_preview.clone() {
            let sample = &v["sample"];
            let count = v["instructions"].as_array().map(|a| a.len()).unwrap_or(0);
            ui.label(RichText::new(format!(
                "entry {}  ·  file offset {}  ·  image base {}  ·  {} instructions",
                sample["entry"], sample["entryFileOffset"], sample["imageBase"], count
            )).color(p.accent).size(11.5).monospace());
            ui.add_space(4.0);
            let mut text = String::new();
            if let Some(arr) = v["instructions"].as_array() {
                for ins in arr.iter().take(120) {
                    let addr = ins["address"].as_str().unwrap_or("");
                    let bytes = ins["bytes"].as_str().unwrap_or("");
                    let insn = ins["text"].as_str().unwrap_or("");
                    text.push_str(&format!("{:<12}  {:<24}  {}\n", addr, bytes, insn));
                }
            }
            code_block(ui, theme, &text, 420.0);
            return;
        }
    }
    empty_state(ui, theme, tr(lang, "wb.no_disasm_title"), tr(lang, "wb.no_disasm_desc"), None);
}

fn tab_decompiler(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    app.ensure_ghidra_loaded_for_current(ir);
    let p = theme.palette;
    let lang = app.lang;
    let sample = ir.sample.primary_candidate.clone().unwrap_or_else(|| ir.sample.target.clone());
    let sample_ok = std::path::Path::new(&sample).is_file();
    let adapter = crate::services::ghidra_service::discover(&app.prefs.ghidra_home);
    let job_running = app.ghidra_job_active && app.ghidra_job_analysis_id.as_deref() == Some(ir.analysis_id.as_str());
    let mut launch = false;

    Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(12.0)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, theme, tr(lang, "wb.decompiler.title"), tr(lang, "wb.decompiler.desc"));
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(tr(lang, "wb.decompiler.note")).color(p.muted).size(11.6)).wrap());
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            match &adapter {
                Ok(a) => {
                    let _ = badge(ui, theme, tr(lang, "wb.decompiler.adapter_ready"), Status::Confirmed);
                    tag(ui, theme, &format!("Ghidra {}", a.version));
                    tag(ui, theme, &crate::services::analysis_service::truncate_chars(&a.home.display().to_string(), 64));
                }
                Err(e) => {
                    let _ = badge(ui, theme, tr(lang, "wb.decompiler.adapter_missing"), Status::Failed);
                    tag(ui, theme, &crate::services::analysis_service::truncate_chars(e, 96));
                }
            }
            tag(ui, theme, &format!("sample: {}", crate::services::analysis_service::truncate_chars(&sample, 48)));
        });
        ui.add_space(7.0);
        ui.horizontal_wrapped(|ui| {
            if job_running {
                ui.spinner();
                ui.label(RichText::new(tr(lang, "wb.decompiler.running")).color(p.text).size(12.0).strong());
            } else if button_enabled(ui, theme, tr(lang, "wb.decompiler.run"), ButtonKind::Primary, sample_ok && adapter.is_ok()) {
                launch = true;
            }
            caption(ui, theme, tr(lang, "wb.decompiler.launch_hint"));
        });
        if !sample_ok { caption(ui, theme, tr(lang, "wb.decompiler.no_sample")); }
        if let Some(err) = &app.ghidra_error {
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(format!("{}: {}", tr(lang, "wb.decompiler.failed"), crate::services::analysis_service::truncate_chars(err, 600))).color(p.danger).size(11.2)).wrap());
        }
        if let Some(ms) = app.ghidra_last_elapsed_ms {
            if !job_running { caption(ui, theme, &format!("{} · {:.1} s", tr(lang, "wb.decompiler.last_run"), ms as f64 / 1000.0)); }
        }
        if let Some(tr) = &app.ghidra_tool_result {
            let line = if let Some(reason) = tr.get("unavailableReason").and_then(|v| v.as_str()) {
                format!("ToolRunResult unavailable: {}", crate::services::analysis_service::truncate_chars(reason, 180))
            } else {
                let ver = tr.get("version").and_then(|v| v.as_str()).unwrap_or("?");
                let cov = tr.get("coverage").and_then(|v| v.as_str()).unwrap_or("?");
                let hash = tr.get("outputHash").and_then(|v| v.as_str()).map(|h| crate::services::analysis_service::truncate_chars(h, 16)).unwrap_or_else(|| "none".into());
                format!("ToolRunResult · Ghidra {} · coverage={} · outputHash={}…", ver, cov, hash)
            };
            caption(ui, theme, &line);
        }
    });
    if launch { app.start_ghidra_decompile(); }
    ui.add_space(8.0);

    if let Some(view) = app.ghidra_exports.get_mut(&ir.analysis_id) {
        ui.columns(4, |cols| {
            metric_card(&mut cols[0], theme, tr(lang, "wb.decompiler.functions"), &view.total_functions.to_string(), &view.program, Some(Status::Detected));
            metric_card(&mut cols[1], theme, tr(lang, "wb.decompiler.decompiled"), &view.decompiled_count.to_string(), &format!("{:.2}%", view.coverage_percent()), Some(Status::Confirmed));
            metric_card(&mut cols[2], theme, tr(lang, "wb.decompiler.coverage"), &format!("{:.2}%", view.coverage_percent()), &view.language, None);
            metric_card(&mut cols[3], theme, tr(lang, "wb.decompiler.chars"), &view.pseudocode_chars.to_string(), "ExportFunctions.java", None);
        });
        ui.add_space(8.0);
        let total_w = ui.available_width();
        let list_w = (total_w * 0.36).clamp(220.0, 360.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(list_w, 384.0), Layout::top_down(egui::Align::Min), |ui| {
                card(theme).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.set_min_height(340.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(tr(lang, "wb.decompiler.list_title")).color(p.text).font(typography::module_title()).strong());
                        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| { tag(ui, theme, &view.functions.len().to_string()); });
                    });
                    ui.add_space(4.0);
                    let fw = ui.available_width();
                    super::text_input(ui, theme, "ghidra_fn_filter", &mut view.filter, tr(lang, "wb.decompiler.filter_hint"), fw);
                    ui.add_space(4.0);
                    hline(ui, theme);
                    ui.add_space(2.0);
                    let q = view.filter.trim().to_lowercase();
                    let matches: Vec<usize> = view.functions.iter().enumerate()
                        .filter(|(_, f)| q.is_empty() || f.name.to_lowercase().contains(&q) || f.entry.to_lowercase().contains(&q))
                        .map(|(i, _)| i).collect();
                    if matches.is_empty() {
                        ui.label(RichText::new(tr(lang, "wb.decompiler.no_match")).color(p.muted).size(11.8));
                    } else {
                        let selected_raw = view.selected_raw_index;
                        let mut clicked_raw: Option<usize> = None;
                        ScrollArea::vertical().id_salt("ghidra_fn_list").max_height(288.0).auto_shrink([false, false]).show_rows(ui, 28.0, matches.len(), |ui, range| {
                            for pos in range {
                                let f = &view.functions[matches[pos]];
                                let label = format!("{}  {}", f.entry, crate::services::analysis_service::truncate_chars(&f.name, 25));
                                let detail = if f.decompiled_chars > 0 { format!("{}c", f.decompiled_chars) } else { "—".into() };
                                if tree_leaf(ui, theme, &label, &detail, 2.0, selected_raw == Some(f.raw_index)).clicked() {
                                    clicked_raw = Some(f.raw_index);
                                }
                            }
                        });
                        if let Some(raw) = clicked_raw { view.selected_raw_index = Some(raw); }
                    }
                });
            });
            ui.add_space(8.0);
            let code_w = ui.available_width().max(240.0);
            ui.allocate_ui_with_layout(Vec2::new(code_w, 384.0), Layout::top_down(egui::Align::Min), |ui| {
                let Some(sel) = view.selected_raw_index else {
                    card(theme).show(ui, |ui| {
                        ui.set_min_width(ui.available_width()); ui.set_min_height(340.0);
                        ui.label(RichText::new(tr(lang, "wb.decompiler.pick_function")).color(p.muted).size(12.0));
                    });
                    return;
                };
                let f = &view.raw["functions"][sel];
                let name = f.get("name").and_then(|v| v.as_str()).unwrap_or("(unnamed)");
                let entry = f.get("entry").and_then(|v| v.as_str()).unwrap_or("?");
                let size = f.get("size").and_then(|v| v.as_u64()).unwrap_or(0);
                let text = f.get("decompiled").and_then(|v| v.as_str()).unwrap_or("");
                ui.horizontal_wrapped(|ui| {
                    tag(ui, theme, name);
                    tag(ui, theme, entry);
                    tag(ui, theme, &format!("{} bytes", size));
                    if !text.is_empty() { let _ = badge(ui, theme, &format!("{} chars", text.chars().count()), Status::Confirmed); }
                });
                ui.add_space(5.0);
                if text.is_empty() {
                    Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(12.0)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(tr(lang, "wb.decompiler.no_pseudocode")).color(p.muted).size(11.8)).wrap());
                    });
                } else {
                    code_block(ui, theme, text, 330.0);
                }
            });
        });
    } else if job_running {
        Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(12.0)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| { ui.spinner(); ui.label(RichText::new(tr(lang, "wb.decompiler.running")).color(p.text).size(12.0).strong()); });
            ui.add_space(4.0);
            caption(ui, theme, tr(lang, "wb.decompiler.launch_hint"));
        });
    } else if empty_state(ui, theme, tr(lang, "wb.decompiler.empty_title"), tr(lang, "wb.decompiler.empty_desc"), None) {
        // no action button: the primary button lives in the header card above
    }

    ui.add_space(12.0);
    section_title(ui, theme, tr(lang, "wb.decompiler.capabilities"), "");
    ui.add_space(4.0);
    let decompile_routes: Vec<_> = ir.tool_routing.iter().filter(|r| r.capability.to_lowercase().contains("decomp")).collect();
    if decompile_routes.is_empty() {
        ui.label(RichText::new(tr(lang, "wb.decompiler.no_route")).color(p.muted).size(11.8));
    } else {
        for r in decompile_routes {
            Frame::none().fill(p.surface).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(5.0)).inner_margin(Margin::same(9.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    tag(ui, theme, &r.capability);
                    badge(ui, theme, if r.selected.is_some() { tr(lang, "status.detected") } else { tr(lang, "status.unknown") }, if r.selected.is_some() { Status::Detected } else { Status::Unknown });
                    if let Some(sel) = &r.selected { ui.label(RichText::new(sel).color(p.text).size(11.5).monospace()); }
                });
                if let Some(note) = &r.note { ui.label(RichText::new(note).color(p.muted).size(11.0)); }
            });
            ui.add_space(4.0);
        }
    }
}

fn entity_rows(ir: &AnalysisIR, kinds: &[&str]) -> Vec<EntityRow> {
    ir.entities.iter().filter(|e| kinds.iter().any(|k| e.kind == *k)).map(|e| EntityRow {
        id: e.id.clone(), name: e.name.clone(),
        address: e.address.clone().unwrap_or_default(), source: e.source.clone().unwrap_or_default(),
    }).collect()
}

fn tab_strings(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    let lang = app.lang;
    let rows = entity_rows(ir, &["string"]);
    if rows.is_empty() {
        empty_state(ui, theme, tr(lang, "wb.no_strings_title"), tr(lang, "wb.no_strings_desc"), None);
        return;
    }
    caption(ui, theme, &format!("{} string entities · static extraction", rows.len()));
    ui.add_space(4.0);
    let mut clicked: Option<String> = None;
    let mut copied: Option<String> = None;
    for e in rows.iter().take(300) {
        let selected = app.selected_entity.as_deref() == Some(e.id.as_str());
        let resp = tree_leaf(ui, theme, &e.name, &e.address, 4.0, selected);
        if resp.clicked() { clicked = Some(e.id.clone()); }
        let mut copy = false;
        resp.context_menu(|ui| {
            if ui.button(tr(lang, "ctx.copy_entity_id")).clicked() { copy = true; ui.close_menu(); }
        });
        if copy { copied = Some(e.id.clone()); }
    }
    if let Some(id) = clicked { app.select_entity(id); }
    if let Some(id) = copied { ui.ctx().copy_text(id); app.toast(tr(lang, "common.copied"), ToastTone::Info); }
    if rows.len() > 300 { caption(ui, theme, &format!("Showing first 300 of {} strings", rows.len())); }
}

fn tab_entities(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme, kinds: &[&str], hint_key: &str) {
    let p = theme.palette;
    let lang = app.lang;
    let rows = entity_rows(ir, kinds);
    ui.horizontal_wrapped(|ui| {
        tag(ui, theme, &format!("{} {}", tr(lang, "wb.entries"), rows.len()));
        if kinds.contains(&"import") {
            tag(ui, theme, &format!("{} libraries", entity_kind_count(ir, "library")));
        }
    });
    ui.add_space(4.0);
    ui.label(RichText::new(tr(lang, hint_key)).color(p.muted).size(11.5));
    ui.add_space(6.0);
    if rows.is_empty() {
        empty_state(ui, theme, tr(lang, "wb.no_entries_title"), tr(lang, "wb.no_entries_desc"), None);
        return;
    }
    let mut clicked: Option<String> = None;
    let mut copied: Option<String> = None;
    for e in rows.iter().take(320) {
        let selected = app.selected_entity.as_deref() == Some(e.id.as_str());
        let detail = if !e.source.is_empty() { e.source.clone() } else if !e.address.is_empty() { e.address.clone() } else { String::new() };
        let resp = tree_leaf(ui, theme, &e.name, &truncate_chars(&detail, 22), 4.0, selected);
        if resp.clicked() { clicked = Some(e.id.clone()); }
        let mut copy = false;
        let mut go_behavior = false;
        resp.context_menu(|ui| {
            if ui.button(tr(lang, "ctx.copy_name")).clicked() { copy = true; ui.close_menu(); }
            if ui.button(tr(lang, "ctx.show_behavior")).clicked() { go_behavior = true; ui.close_menu(); }
        });
        if copy { copied = Some(e.name.clone()); }
        if go_behavior {
            app.select_entity(e.id.clone());
            app.behavior_selected_node = Some(format!("entity:{}", e.id));
            app.page = Page::Behavior;
            return;
        }
    }
    if let Some(id) = clicked { app.select_entity(id); }
    if let Some(name) = copied { ui.ctx().copy_text(name); app.toast(tr(lang, "common.copied"), ToastTone::Info); }
    if rows.len() > 320 { caption(ui, theme, &format!("Showing first 320 of {}", rows.len())); }
}

fn tab_xrefs(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let selected_id = app.selected_entity.clone();
    let Some(eid) = selected_id else {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for r in &ir.relations { *counts.entry(r.kind.as_str()).or_insert(0) += 1; }
        section_title(ui, theme, tr(lang, "wb.xrefs_overview"), tr(lang, "wb.xrefs_hint"));
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            for (k, n) in counts { tag(ui, theme, &format!("{} · {}", k, n)); }
        });
        ui.add_space(8.0);
        for r in ir.relations.iter().take(12) {
            let from = ir.entities.iter().find(|e| e.id == r.from).map(|e| truncate_chars(&e.name, 32)).unwrap_or_else(|| r.from.clone());
            let to = ir.entities.iter().find(|e| e.id == r.to).map(|e| truncate_chars(&e.name, 32)).unwrap_or_else(|| r.to.clone());
            ui.label(RichText::new(format!("{} → {}  [{}]", from, to, r.kind)).monospace().color(p.muted).size(11.0));
        }
        return;
    };
    let Some(ent) = ir.entities.iter().find(|e| e.id == eid) else { return; };
    ui.horizontal_wrapped(|ui| {
        tag(ui, theme, &ent.kind);
        ui.label(RichText::new(&ent.name).color(p.text).size(13.0).strong());
        if let Some(a) = &ent.address { ui.label(RichText::new(a).monospace().color(p.muted).size(11.0)); }
    });
    ui.add_space(6.0);
    let rels: Vec<(String, String, String, String, Vec<String>)> = ir.relations.iter().filter(|r| r.from == eid || r.to == eid).take(40).map(|r| {
        let from_name = ir.entities.iter().find(|e| e.id == r.from).map(|e| e.name.clone()).unwrap_or_else(|| r.from.clone());
        let to_name = ir.entities.iter().find(|e| e.id == r.to).map(|e| e.name.clone()).unwrap_or_else(|| r.to.clone());
        (r.kind.clone(), r.from.clone(), from_name, r.to.clone() + "\u{1f}" + &to_name, r.evidence_ids.clone())
    }).collect();
    if rels.is_empty() {
        empty_state(ui, theme, tr(lang, "wb.no_xrefs_title"), tr(lang, "wb.no_xrefs_desc"), None);
        return;
    }
    for (kind, from_id, from_name, to_packed, ev_ids) in rels {
        let (to_id, to_name) = to_packed.split_once('\u{1f}').unwrap_or(("", ""));
        let row = Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(5.0)).inner_margin(Margin::symmetric(8.0, 5.0)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                tag(ui, theme, &kind);
                ui.label(RichText::new(from_name.clone()).color(p.text).size(11.8).monospace());
                ui.label(RichText::new("→").color(p.muted).size(12.0));
                ui.label(RichText::new(to_name.to_owned()).color(p.text).size(11.8).monospace());
                if !ev_ids.is_empty() { tag(ui, theme, &format!("{} ev", ev_ids.len())); }
            });
        }).response.interact(Sense::click());
        if row.clicked() { app.select_entity(if from_id == eid { to_id.to_owned() } else { from_id }); }
        ui.add_space(4.0);
    }
}

fn tab_evidence(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ui.horizontal(|ui| {
        caption(ui, theme, &format!("{} evidence objects linked to this Analysis IR", ir.evidence.len()));
        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
            if button(ui, theme, tr(lang, "wb.open_evidence"), ButtonKind::Secondary) { app.open_evidence_for_focus(ir); }
        });
    });
    ui.add_space(6.0);
    let rows: Vec<(usize, String, String, String, String, TrustDomain)> = ir.evidence.iter().enumerate().map(|(i, e)| (i, e.kind.clone(), e.title.clone(), e.summary.clone(), e.id.clone(), e.trust_domain.clone())).collect();
    let mut clicked: Option<usize> = None;
    let mut copied: Option<String> = None;
    for (i, kind, title, summary, id, domain) in rows {
        let selected = app.selected_evidence == Some(i);
        let resp = super::row_clickable_frame(ui, theme, selected, |ui| {
            ui.horizontal_wrapped(|ui| {
                tag(ui, theme, &kind);
                trust_tag(ui, theme, &domain, lang);
                ui.label(RichText::new(&title).color(p.text).size(12.0).strong());
                ui.label(RichText::new(&id).monospace().color(p.muted).size(10.5));
            });
            ui.label(RichText::new(truncate_chars(&summary, 160)).color(p.muted).size(11.2));
        });
        if resp.clicked() { clicked = Some(i); }
        let mut copy = false;
        resp.context_menu(|ui| {
            if ui.button(tr(lang, "ctx.copy_evidence_id")).clicked() { copy = true; ui.close_menu(); }
        });
        if copy { copied = Some(id.clone()); }
        ui.add_space(4.0);
    }
    if let Some(i) = clicked { app.select_evidence(i); }
    if let Some(id) = copied { ui.ctx().copy_text(id); app.toast(tr(lang, "common.copied"), ToastTone::Info); }
}

fn tab_ui_surface(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let state = ui_surface_state(ir);
    match state {
        UiSurfaceState::Empty => {
            let gui_claims = ir.claims.iter().filter(|c| matches!(c.category.as_str(), "gui" | "render")).count();
            let imports = entity_kind_count(ir, "import");
            let strings = entity_kind_count(ir, "string");
            Frame::none().fill(p.surface).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(14.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| { badge(ui, theme, tr(lang, "wb.ui_surface.empty.badge"), Status::Unknown); });
                ui.add_space(6.0);
                ui.label(RichText::new(tr(lang, "wb.ui_surface.empty.title")).color(p.text).font(typography::module_title()).strong());
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(tr(lang, "wb.ui_surface.empty.desc")).color(p.muted).size(12.0)).wrap());
                ui.add_space(6.0);
                caption(ui, theme, &format!("{}: guiClaims={} · imports={} · strings={}", tr(lang, "wb.ui_surface.static_facts_label"), gui_claims, imports, strings));
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    if button(ui, theme, tr(lang, "wb.ui_surface.empty.runtime_btn"), ButtonKind::Secondary) { app.page = Page::Runtime; }
                    if button(ui, theme, tr(lang, "wb.ui_surface.empty.settings_btn"), ButtonKind::Ghost) { app.page = Page::Settings; }
                });
            });
        }
        UiSurfaceState::RuntimeCaptured => {
            Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(14.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    badge(ui, theme, tr(lang, "wb.ui_surface.runtime_badge"), Status::Confirmed);
                    tag(ui, theme, tr(lang, "wb.ui_surface.not_original"));
                });
                ui.add_space(6.0);
                ui.label(RichText::new(tr(lang, "wb.ui_surface.runtime_only.title")).color(p.text).font(typography::module_title()).strong());
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(tr(lang, "wb.ui_surface.runtime_only.desc")).color(p.muted).size(12.0)).wrap());
                ui.add_space(8.0);
                if button(ui, theme, tr(lang, "home.open_evidence"), ButtonKind::Secondary) { app.page = Page::Evidence; }
            });
        }
        UiSurfaceState::DedicatedAppModel => {
            let file_name = file_name_of(&ir.sample.target);
            let dock = is_dock_sample(ir);
            let mapped = mapped_ui_lines(dock, &file_name);
            ui.horizontal_wrapped(|ui| {
                badge(ui, theme, "SIMULATED / STATIC MAPPING", Status::Pending);
                tag(ui, theme, tr(lang, "wb.ui_surface.reconstructed"));
                if let Some(a) = app.wb_selected_region.as_deref().or(app.wb_hover_region.as_deref()) {
                    let info = ui_region_info(a);
                    tag(ui, theme, &format!("{} · {}", info.name, truncate_chars(info.selector, 28)));
                }
            });
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(tr(lang, "wb.ui_surface.dedicated_note")).color(p.muted).size(11.5)).wrap());
            ui.add_space(6.0);
            let active = app.wb_selected_region.clone().or(app.wb_hover_region.clone());
            for (i, line) in mapped.iter().enumerate() {
                let hi = active.as_deref().map(|a| mapped_region_matches(line.region, a)).unwrap_or(false);
                let bg = if hi { p.selected } else if i % 2 == 0 { p.code_bg } else { Color32::TRANSPARENT };
                let resp = Frame::none().fill(bg).stroke(Stroke::new(1.0_f32, if hi { p.accent } else { Color32::TRANSPARENT })).rounding(egui::Rounding::same(3.0)).inner_margin(Margin::symmetric(6.0, 2.0)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("{:>3}", i + 1)).monospace().color(p.muted).size(10.5));
                        ui.label(RichText::new(format!("{:<6}", line.tag)).monospace().color(if line.tag == "IMPORT" { p.success } else if line.tag == "STATIC CLUE" { p.warning } else { p.muted }).size(10.0));
                        ui.add(egui::Label::new(RichText::new(truncate_chars(&line.text, 140)).monospace().color(if hi { p.text } else { p.muted }).size(11.2)).wrap());
                    });
                }).response.interact(Sense::click());
                if resp.hovered() { app.wb_hover_region = Some(line.region.to_string()); }
                if resp.clicked() { app.wb_selected_region = Some(line.region.to_string()); }
            }
        }
    }
}

fn evidence_for_entity(ir: &AnalysisIR, entity_id: &str) -> Option<usize> {
    for rel in &ir.relations {
        if rel.from == entity_id || rel.to == entity_id {
            for ev_id in &rel.evidence_ids {
                if let Some((i, _)) = ir.evidence.iter().enumerate().find(|(_, e)| &e.id == ev_id) {
                    return Some(i);
                }
            }
        }
    }
    None
}

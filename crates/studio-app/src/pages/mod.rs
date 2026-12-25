pub mod agent;
pub mod analysis;
pub mod behavior_graph;
pub mod docs;
pub mod evidence;
pub mod home;
pub mod runtime;
pub mod settings;
pub mod toolpacks;

use egui::{Frame, Layout, Margin, Response, RichText, Sense, Stroke, Ui};
use studio_core::ir::AnalysisIR;

use crate::app::app::StudioApp;
use crate::app::navigation::Page;
use crate::design_system::components::{badge, button, ButtonKind, Status};
use crate::i18n::tr;
use crate::design_system::typography;
use crate::themes::Theme;

pub fn dispatch(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    match app.page {
        Page::Home => home::show(app, ui, ir, theme),
        Page::Workbench => analysis::show(app, ui, ir, theme),
        Page::Behavior => behavior_graph::show(app, ui, ir, theme),
        Page::Evidence => evidence::show(app, ui, ir, theme),
        Page::Runtime => runtime::show(app, ui, ir, theme),
        Page::Agent => agent::show(app, ui, ir, theme),
        Page::ToolPacks => toolpacks::show(app, ui, theme),
        Page::Docs => docs::show(app, ui, ir, theme),
        Page::Settings => settings::show(app, ui, theme),
    }
}

/// Single-line input styled with design-system tokens.
pub fn text_input(ui: &mut Ui, theme: &Theme, id: &str, value: &mut String, hint: &str, width: f32) -> Response {
    let p = theme.palette;
    let focused = ui.memory(|m| m.has_focus(egui::Id::new(id)));
    Frame::none()
        .fill(p.input_bg)
        .stroke(egui::Stroke::new(1.0_f32, if focused { p.accent } else { p.border }))
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(Margin::symmetric(9.0, 6.0))
        .show(ui, |ui| {
            let inner_w = (width - 18.0).max(40.0);
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            ui.add(
                egui::TextEdit::singleline(value)
                    .id(egui::Id::new(id))
                    .frame(false)
                    .hint_text(RichText::new(hint).color(p.muted).size(12.5))
                    .desired_width((inner_w - 4.0).max(20.0))
                    .font(typography::body()),
            )
        })
        .inner
}

pub fn choice_button(ui: &mut Ui, theme: &Theme, label: &str, selected: bool) -> bool {
    crate::design_system::components::choice_button(ui, theme, label, selected)
}


/// Shared cross-view focus strip shown on the three connected work surfaces. It keeps the
/// current selection visible and maps it to linked objects when switching Workbench / Evidence /
/// Behavior Graph, which is the pre-v3.2 unified-graph linkage foundation.
pub fn focus_strip(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme, active: Page) {
    let Some(ir) = ir else { return; };
    let p = theme.palette;
    let lang = app.lang;
    let mut kind_key: Option<&'static str> = None;
    let mut title = String::new();
    let mut sub = String::new();
    let mut st = Status::Unknown;
    if let Some(id) = &app.selected_entity {
        if let Some(e) = ir.entities.iter().find(|e| &e.id == id) {
            kind_key = Some("focus.entity");
            title = crate::services::analysis_service::truncate_chars(&e.name, 52);
            sub = format!("{} · {}", e.kind, e.id);
            st = Status::Detected;
        }
    } else if let Some(i) = app.selected_claim {
        if let Some(c) = ir.claims.get(i) {
            kind_key = Some("focus.claim");
            title = crate::services::analysis_service::truncate_chars(&c.statement, 64);
            sub = format!("{} · {}", c.category, c.id);
            st = Status::from_claim_state(c.state.clone());
        }
    } else if let Some(i) = app.selected_evidence {
        if let Some(e) = ir.evidence.get(i) {
            kind_key = Some("focus.evidence_item");
            title = crate::services::analysis_service::truncate_chars(&e.title, 64);
            sub = format!("{} · {}", e.kind, e.id);
            st = Status::Detected;
        }
    } else if let Some(i) = app.selected_unknown {
        if let Some(u) = ir.unknowns.get(i) {
            kind_key = Some("focus.unknown");
            title = crate::services::analysis_service::truncate_chars(&u.question, 64);
            sub = format!("{} · {}", u.priority, u.id);
            st = Status::Unknown;
        }
    }
    let mut go_workbench = false;
    let mut go_evidence = false;
    let mut go_behavior = false;
    Frame::none().fill(p.surface).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::symmetric(10.0, 6.0)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr(lang, "focus.label")).color(p.muted).size(11.0).strong());
            if let Some(k) = kind_key {
                badge(ui, theme, tr(lang, k), st);
                ui.add(egui::Label::new(RichText::new(&title).color(p.text).size(11.8).strong()).wrap());
                if !sub.is_empty() { ui.label(RichText::new(&sub).color(p.muted).size(10.8).monospace()); }
            } else {
                ui.add(egui::Label::new(RichText::new(tr(lang, "focus.none")).color(p.muted).size(11.4)).wrap());
            }
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                let kb = if active == Page::Behavior { ButtonKind::Secondary } else { ButtonKind::Ghost };
                let ke = if active == Page::Evidence { ButtonKind::Secondary } else { ButtonKind::Ghost };
                let kw = if active == Page::Workbench { ButtonKind::Secondary } else { ButtonKind::Ghost };
                if button(ui, theme, tr(lang, "focus.behavior"), kb) { go_behavior = true; }
                if button(ui, theme, tr(lang, "focus.evidence"), ke) { go_evidence = true; }
                if button(ui, theme, tr(lang, "focus.workbench"), kw) { go_workbench = true; }
            });
        });
    });
    ui.add_space(6.0);
    if go_workbench { app.open_workbench_for_focus(ir); }
    if go_evidence { app.open_evidence_for_focus(ir); }
    if go_behavior { app.open_behavior_for_focus(); }
}

pub fn row_clickable_frame(ui: &mut Ui, theme: &Theme, selected: bool, add_contents: impl FnOnce(&mut Ui)) -> Response {
    let p = theme.palette;
    Frame::none()
        .fill(if selected { p.selected } else { egui::Color32::TRANSPARENT })
        .stroke(egui::Stroke::new(1.0_f32, if selected { p.accent } else { p.border }))
        .rounding(egui::Rounding::same(6.0))
        .inner_margin(Margin::symmetric(9.0, 6.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add_contents(ui);
        })
        .response
        .interact(Sense::click())
}

pub fn check_badge(state: crate::settings::CheckState) -> Status {
    match state {
        crate::settings::CheckState::Ok => Status::Confirmed,
        crate::settings::CheckState::Warn => Status::Pending,
        crate::settings::CheckState::Missing => Status::Failed,
        crate::settings::CheckState::Unknown => Status::Unknown,
    }
}



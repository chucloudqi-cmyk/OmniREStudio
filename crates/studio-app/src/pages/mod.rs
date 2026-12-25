pub mod agent;
pub mod analysis;
pub mod behavior_graph;
pub mod docs;
pub mod evidence;
pub mod home;
pub mod runtime;
pub mod settings;
pub mod toolpacks;

use egui::{Frame, Margin, Response, RichText, Sense, Ui};
use studio_core::ir::AnalysisIR;

use crate::app::app::StudioApp;
use crate::app::navigation::Page;
use crate::design_system::components::Status;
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



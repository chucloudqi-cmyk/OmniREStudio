use egui::{RichText, ScrollArea, Ui};
use studio_core::ir::AnalysisIR;

use crate::app::app::{role_status_label, StudioApp};
use crate::app::app_state::RoleStatus;
use crate::app::navigation::{BottomTab, Page};
use crate::design_system::components::{badge, claim_badge, hline, tab_bar, tag, trust_tag, Status};
use crate::i18n::tr;
use crate::themes::Theme;

pub fn draw(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ui.add_space(3.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr(lang, "bottom.title")).color(p.muted).size(11.5).strong());
        ui.add_space(8.0);
        let tabs: Vec<(String, bool)> = BottomTab::ALL.iter().map(|t| (t.label(lang).to_owned(), app.bottom_tab == *t)).collect();
        let refs: Vec<(&str, bool)> = tabs.iter().map(|(s, b)| (s.as_str(), *b)).collect();
        if let Some(i) = tab_bar(ui, theme, "bottom_tabs", &refs) {
            app.bottom_tab = BottomTab::ALL[i];
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let counts = match app.bottom_tab {
                BottomTab::Log => format!("{} lines", app.output_log.len()),
                BottomTab::Calls => format!("{} evidence", ir.map(|i| i.evidence.len()).unwrap_or(0)),
                BottomTab::Tasks => format!("{} roles", app.role_states.len()),
            };
            ui.label(RichText::new(counts).color(p.muted).size(11.0));
        });
    });
    hline(ui, theme);
    ui.add_space(4.0);
    match app.bottom_tab {
        BottomTab::Log => {
            ScrollArea::vertical().id_salt("bottom_log").stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
                if app.output_log.is_empty() {
                    ui.label(RichText::new(tr(lang, "bottom.log_empty")).color(p.muted).size(11.5));
                } else {
                    for line in app.output_log.iter().rev().take(120).collect::<Vec<_>>().into_iter().rev() {
                        let color = if line.contains("ERROR") || line.contains("failed") { p.danger } else if line.contains("WARN") || line.contains("skipped") { p.warning } else { p.muted };
                        ui.label(RichText::new(line).monospace().color(color).size(11.2));
                    }
                }
            });
        }
        BottomTab::Calls => {
            ScrollArea::vertical().id_salt("bottom_calls").auto_shrink([false, false]).show(ui, |ui| {
                let Some(ir) = ir else {
                    ui.label(RichText::new(tr(lang, "bottom.calls_no_sample")).color(p.muted).size(11.5));
                    return;
                };
                let dynamic_evidence: Vec<_> = ir.evidence.iter().filter(|e| matches!(e.trust_domain, studio_core::ir::TrustDomain::GuestObserved) || e.kind == "api-sequence").collect();
                if dynamic_evidence.is_empty() {
                    ui.label(RichText::new(tr(lang, "bottom.calls_empty")).color(p.muted).size(11.5));
                    return;
                }
                for ev in dynamic_evidence.iter().take(24) {
                    ui.horizontal_wrapped(|ui| {
                        tag(ui, theme, &ev.kind);
                        trust_tag(ui, theme, &ev.trust_domain, lang);
                        ui.label(RichText::new(&ev.title).color(p.text).size(11.8).strong());
                    });
                    ui.label(RichText::new(&ev.summary).monospace().color(p.muted).size(11.0));
                    ui.add_space(3.0);
                }
                let dyn_claims: Vec<_> = ir.claims.iter().filter(|c| c.dynamic_observation != "NotObserved" && !c.dynamic_observation.is_empty()).collect();
                for c in dyn_claims.iter().take(12) {
                    ui.horizontal_wrapped(|ui| {
                        claim_badge(ui, theme, c.state.clone(), lang);
                        tag(ui, theme, &c.category);
                        ui.label(RichText::new(format!("dynamicObservation={}", c.dynamic_observation)).color(p.muted).size(10.8).monospace());
                        ui.label(RichText::new(crate::services::analysis_service::truncate_chars(&c.statement, 96)).color(p.text).size(11.5));
                    });
                }
            });
        }
        BottomTab::Tasks => {
            ScrollArea::vertical().id_salt("bottom_tasks").auto_shrink([false, false]).show(ui, |ui| {
                if app.guest_job_active {
                    ui.horizontal(|ui| {
                        badge(ui, theme, &format!("{} · {}", tr(lang, "bottom.guest_job_active"), app.guest_capture_mode.code()), Status::Running);
                        ui.label(RichText::new(tr(lang, "bottom.guest_job_hint")).color(p.muted).size(11.0));
                    });
                    ui.add_space(4.0);
                }
                for r in app.role_states.clone() {
                    let st = match r.status {
                        RoleStatus::Pending => Status::Pending,
                        RoleStatus::Running => Status::Running,
                        RoleStatus::Done => Status::Confirmed,
                        RoleStatus::Failed => Status::Failed,
                    };
                    let selected = app.selected_role.as_deref() == Some(r.id.as_str());
                    let resp = egui::Frame::none().fill(if selected { p.selected } else { egui::Color32::TRANSPARENT }).rounding(egui::Rounding::same(4.0)).inner_margin(egui::Margin::symmetric(6.0, 3.0)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&r.title).color(p.text).size(11.8).strong());
                            ui.label(RichText::new(&r.id).color(p.muted).size(10.5).monospace());
                            badge(ui, theme, role_status_label(r.status, lang), st);
                            if !r.detail.is_empty() {
                                ui.label(RichText::new(crate::services::analysis_service::truncate_chars(&r.detail, 80)).color(p.muted).size(10.8));
                            }
                        });
                    }).response.interact(egui::Sense::click());
                    if resp.clicked() {
                        app.selected_role = Some(r.id.clone());
                        app.page = Page::Agent;
                    }
                }
            });
        }
    }
}

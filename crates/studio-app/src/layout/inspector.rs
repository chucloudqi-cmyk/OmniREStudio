use egui::{RichText, ScrollArea, Ui};
use studio_core::ir::{AnalysisIR, ClaimState};

use crate::app::app::StudioApp;
use crate::app::navigation::Page;
use crate::design_system::components::{badge, button, claim_badge, copy_button, hline, kv_row, section_title, tag, trust_tag, ButtonKind, Status};
use crate::design_system::icons::Icon;
use crate::design_system::typography;
use crate::i18n::tr;
use crate::themes::Theme;

pub fn draw(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ui.add_space(2.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(tr(lang, "inspector.title")).color(p.text).font(typography::module_title()).strong());
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if crate::design_system::components::icon_button(ui, theme, Icon::Close, tr(lang, "inspector.collapse"), false) {
                app.prefs.layout.right_inspector_collapsed = true;
                app.save_prefs();
            }
        });
    });
    hline(ui, theme);
    ui.add_space(4.0);

    ScrollArea::vertical().id_salt("inspector_scroll").auto_shrink([false, false]).show(ui, |ui| {
        if let Some(ir) = ir {
            if let Some(idx) = app.selected_evidence {
                if let Some(ev) = ir.evidence.get(idx) {
                    draw_evidence(app, ui, ir, ev, idx, theme);
                    return;
                }
            }
            if let Some(idx) = app.selected_claim {
                if let Some(claim) = ir.claims.get(idx) {
                    draw_claim(app, ui, ir, claim, idx, theme);
                    return;
                }
            }
            if let Some(idx) = app.selected_unknown {
                if let Some(u) = ir.unknowns.get(idx) {
                    draw_unknown(app, ui, ir, u, idx, theme);
                    return;
                }
            }
            if let Some(id) = &app.selected_entity {
                if let Some(ent) = ir.entities.iter().find(|e| &e.id == id) {
                    draw_entity(app, ui, ir, ent, theme);
                    return;
                }
            }
        }
        if app.page == Page::Agent {
            if let Some(role_id) = &app.selected_role {
                if let Some((idx, r)) = app.role_states.iter().enumerate().find(|(_, r)| &r.id == role_id) {
                    let title = r.title.clone();
                    let status = r.status;
                    let detail = r.detail.clone();
                    let schema = r.schema.clone();
                    let output = r.output.clone();
                    let valid = r.valid_json;
                    section_title(ui, theme, &title, "");
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        badge(ui, theme, crate::app::app::role_status_label(status, lang), role_status_badge(status));
                    });
                    ui.add_space(6.0);
                    kv_row(ui, theme, tr(lang, "agent.role_id"), role_id, true);
                    kv_row(ui, theme, tr(lang, "agent.role_schema"), &schema, true);
                    if !detail.is_empty() { kv_row(ui, theme, tr(lang, "agent.role_detail"), &detail, false); }
                    if let Some(v) = valid { kv_row(ui, theme, "JSON", if v { "valid" } else { "unstructured" }, true); }
                    ui.add_space(8.0);
                    section_title(ui, theme, tr(lang, "agent.role_output"), "");
                    ui.add_space(4.0);
                    if output.is_empty() {
                        ui.label(RichText::new(tr(lang, "agent.role_output_empty")).color(p.muted).size(12.0));
                    } else {
                        crate::design_system::components::code_block(ui, theme, &output, 300.0);
                    }
                    ui.add_space(8.0);
                    if button(ui, theme, tr(lang, "inspector.open_agent"), ButtonKind::Secondary) {
                        app.page = Page::Agent;
                    }
                    let _ = idx;
                    return;
                }
            }
        }
        draw_context(app, ui, ir, theme);
    });
}

fn role_status_badge(status: crate::app::app_state::RoleStatus) -> Status {
    match status {
        crate::app::app_state::RoleStatus::Pending => Status::Pending,
        crate::app::app_state::RoleStatus::Running => Status::Running,
        crate::app::app_state::RoleStatus::Done => Status::Confirmed,
        crate::app::app_state::RoleStatus::Failed => Status::Failed,
    }
}

fn draw_evidence(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, ev: &studio_core::ir::Evidence, idx: usize, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ui.horizontal(|ui| {
        tag(ui, theme, &ev.kind);
        trust_tag(ui, theme, &ev.trust_domain, lang);
    });
    ui.add_space(6.0);
    ui.add(egui::Label::new(RichText::new(&ev.title).color(p.text).font(typography::module_title()).strong()).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&ev.id).monospace().color(p.muted).size(11.0));
        if copy_button(ui, theme, &ev.id, tr(lang, "common.copy_id")) {
            app.toast(tr(lang, "common.copied"), crate::app::app_state::ToastTone::Info);
        }
    });
    ui.add_space(8.0);
    kv_row(ui, theme, tr(lang, "ev.field.method"), &ev.method, false);
    kv_row(ui, theme, tr(lang, "ev.field.confidence"), &ev.confidence, false);
    kv_row(ui, theme, tr(lang, "ev.field.created"), &ev.created_at, true);
    if let Some(anchor) = &ev.anchor { kv_row(ui, theme, tr(lang, "ev.field.anchor"), anchor, true); }
    if let Some(artifact) = &ev.artifact_ref { kv_row(ui, theme, tr(lang, "ev.field.artifact"), artifact, true); }
    if !ev.tags.is_empty() {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| { for t in &ev.tags { tag(ui, theme, t); } });
    }
    ui.add_space(8.0);
    ui.label(RichText::new(tr(lang, "ev.field.summary")).color(p.muted).size(11.5).strong());
    ui.add_space(3.0);
    ui.add(egui::Label::new(RichText::new(&ev.summary).color(p.text).size(12.0)).wrap());

    let claims = crate::services::evidence_service::claims_for_evidence(ir, &ev.id);
    ui.add_space(10.0);
    section_title(ui, theme, tr(lang, "inspector.linked_claims"), "");
    if claims.is_empty() {
        ui.label(RichText::new(tr(lang, "inspector.no_linked_claims")).color(p.muted).size(12.0));
    } else {
        for ci in claims.into_iter().take(8) {
            if let Some(c) = ir.claims.get(ci) {
                let label = format!("{} · {}", crate::design_system::components::status_label(Status::from_claim_state(c.state.clone()), lang), c.category);
                if ui.add(egui::Button::new(RichText::new(format!("{} · {}", label, truncate(&c.statement, 46))).color(p.text).size(11.5)).fill(p.elevated).stroke(egui::Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(5.0))).clicked() {
                    app.select_claim(ci);
                    app.page = Page::Evidence;
                    app.evidence_tab = crate::app::navigation::EvidenceTab::Claims;
                }
            }
        }
    }
    let entities = crate::services::evidence_service::entities_for_evidence(ir, &ev.id);
    if !entities.is_empty() {
        ui.add_space(8.0);
        section_title(ui, theme, tr(lang, "inspector.linked_entities"), "");
        for ei in entities.into_iter().take(8) {
            if let Some(e) = ir.entities.get(ei) {
                if ui.add(egui::Button::new(RichText::new(format!("{} · {}", e.kind, truncate(&e.name, 30))).color(p.muted).size(11.0).monospace()).fill(egui::Color32::TRANSPARENT).stroke(egui::Stroke::NONE)).clicked() {
                    let id = e.id.clone();
                    app.select_entity(id);
                    app.page = Page::Workbench;
                }
            }
        }
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if button(ui, theme, tr(lang, "inspector.open_behavior"), ButtonKind::Ghost) {
            app.behavior_selected_node = Some(format!("evidence:{}", idx));
            app.page = Page::Behavior;
        }
        if let Some(eid) = crate::services::evidence_service::first_entity_for_evidence(ir, idx) {
            if button(ui, theme, tr(lang, "inspector.open_workbench"), ButtonKind::Secondary) {
                app.select_entity(eid);
                app.wb_tab = crate::app::navigation::WbTab::Evidence;
                app.page = Page::Workbench;
            }
        }
    });
}

fn draw_claim(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, claim: &studio_core::ir::Claim, _idx: usize, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    claim_badge(ui, theme, claim.state.clone(), lang);
    ui.add_space(6.0);
    ui.add(egui::Label::new(RichText::new(&claim.statement).color(p.text).font(typography::module_title()).strong()).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&claim.id).monospace().color(p.muted).size(11.0));
        if copy_button(ui, theme, &claim.id, tr(lang, "common.copy_id")) {
            app.toast(tr(lang, "common.copied"), crate::app::app_state::ToastTone::Info);
        }
    });
    ui.add_space(8.0);
    kv_row(ui, theme, tr(lang, "ev.field.category"), &claim.category, true);
    kv_row(ui, theme, tr(lang, "ev.field.confidence"), &claim.confidence, false);
    kv_row(ui, theme, tr(lang, "ev.field.dynamic_observation"), &claim.dynamic_observation, true);
    if let Some(note) = &claim.note { kv_row(ui, theme, tr(lang, "ev.field.note"), note, false); }

    ui.add_space(10.0);
    section_title(ui, theme, tr(lang, "inspector.supporting_evidence"), "");
    let evs = crate::services::evidence_service::evidence_indices_for_claim(ir, ir.claims.iter().position(|c| c.id == claim.id).unwrap_or(0));
    if evs.is_empty() {
        ui.label(RichText::new(tr(lang, "inspector.no_evidence")).color(p.muted).size(12.0));
    } else {
        for ei in evs {
            if let Some(ev) = ir.evidence.get(ei) {
                let resp = egui::Frame::none().fill(p.elevated).stroke(egui::Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(5.0)).inner_margin(egui::Margin::same(7.0)).show(ui, |ui| {
                    ui.horizontal(|ui| { tag(ui, theme, &ev.kind); trust_tag(ui, theme, &ev.trust_domain, lang); });
                    ui.label(RichText::new(&ev.title).color(p.text).size(11.8).strong());
                    ui.label(RichText::new(&ev.id).monospace().color(p.muted).size(10.5));
                }).response.interact(egui::Sense::click());
                if resp.clicked() {
                    app.select_evidence(ei);
                    app.page = Page::Evidence;
                    app.evidence_tab = crate::app::navigation::EvidenceTab::Evidence;
                }
                ui.add_space(4.0);
            }
        }
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if button(ui, theme, tr(lang, "inspector.open_evidence"), ButtonKind::Secondary) {
            app.evidence_tab = crate::app::navigation::EvidenceTab::Claims;
            app.page = Page::Evidence;
        }
        if button(ui, theme, tr(lang, "inspector.open_behavior"), ButtonKind::Ghost) {
            if let Some(i) = ir.claims.iter().position(|c| c.id == claim.id) {
                app.behavior_selected_node = Some(format!("claim:{}", i));
            }
            app.page = Page::Behavior;
        }
        if button(ui, theme, tr(lang, "inspector.open_workbench"), ButtonKind::Ghost) {
            app.open_workbench_for_focus(ir);
        }
    });
}

fn draw_unknown(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, u: &studio_core::ir::Unknown, _idx: usize, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let st = match u.priority.as_str() { "high" | "critical" => Status::Pending, _ => Status::Unknown };
    badge(ui, theme, &u.priority, st);
    ui.add_space(6.0);
    ui.add(egui::Label::new(RichText::new(&u.question).color(p.text).font(typography::module_title()).strong()).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&u.id).monospace().color(p.muted).size(11.0));
        if copy_button(ui, theme, &u.id, tr(lang, "common.copy_id")) {
            app.toast(tr(lang, "common.copied"), crate::app::app_state::ToastTone::Info);
        }
    });
    ui.add_space(8.0);
    ui.label(RichText::new(tr(lang, "ev.field.impact")).color(p.muted).size(11.5).strong());
    ui.add(egui::Label::new(RichText::new(&u.impact).color(p.text).size(12.0)).wrap());
    if !u.evidence_ids.is_empty() {
        ui.add_space(8.0);
        section_title(ui, theme, tr(lang, "inspector.supporting_evidence"), "");
        for id in &u.evidence_ids {
            if let Some((ei, ev)) = ir.evidence.iter().enumerate().find(|(_, e)| &e.id == id) {
                if ui.add(egui::Button::new(RichText::new(format!("{} · {}", ev.kind, ev.title)).color(p.muted).size(11.2)).fill(egui::Color32::TRANSPARENT).stroke(egui::Stroke::NONE)).clicked() {
                    app.select_evidence(ei);
                    app.page = Page::Evidence;
                }
            }
        }
    }
}

fn draw_entity(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, ent: &studio_core::ir::Entity, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ui.horizontal(|ui| {
        tag(ui, theme, &ent.kind);
        if !ent.tags.is_empty() { tag(ui, theme, &ent.tags.join(", ")); }
    });
    ui.add_space(6.0);
    ui.add(egui::Label::new(RichText::new(&ent.name).color(p.text).font(typography::module_title()).strong()).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&ent.id).monospace().color(p.muted).size(11.0));
        if copy_button(ui, theme, &ent.id, tr(lang, "common.copy_id")) {
            app.toast(tr(lang, "common.copied"), crate::app::app_state::ToastTone::Info);
        }
    });
    ui.add_space(8.0);
    if let Some(addr) = &ent.address { kv_row(ui, theme, tr(lang, "ev.field.address"), addr, true); }
    if let Some(source) = &ent.source { kv_row(ui, theme, tr(lang, "ev.field.source"), source, true); }

    let out_refs: Vec<&studio_core::ir::Relation> = ir.relations.iter().filter(|r| r.from == ent.id).take(12).collect();
    let in_refs: Vec<&studio_core::ir::Relation> = ir.relations.iter().filter(|r| r.to == ent.id).take(12).collect();
    ui.add_space(10.0);
    section_title(ui, theme, tr(lang, "inspector.relations"), &format!("{} out · {} in", out_refs.len(), in_refs.len()));
    for rel in out_refs {
        let target = ir.entities.iter().find(|e| e.id == rel.to).map(|e| format!("{} · {}", e.kind, truncate(&e.name, 28))).unwrap_or_else(|| rel.to.clone());
        if ui.add(egui::Button::new(RichText::new(format!("{} → {}", rel.kind, target)).color(p.muted).size(11.0).monospace()).fill(egui::Color32::TRANSPARENT).stroke(egui::Stroke::NONE)).clicked() {
            let id = rel.to.clone();
            app.select_entity(id);
        }
    }
    for rel in in_refs {
        let source = ir.entities.iter().find(|e| e.id == rel.from).map(|e| format!("{} · {}", e.kind, truncate(&e.name, 28))).unwrap_or_else(|| rel.from.clone());
        if ui.add(egui::Button::new(RichText::new(format!("{} ← {}", rel.kind, source)).color(p.muted).size(11.0).monospace()).fill(egui::Color32::TRANSPARENT).stroke(egui::Stroke::NONE)).clicked() {
            let id = rel.from.clone();
            app.select_entity(id);
        }
    }
    ui.add_space(10.0);
    ui.horizontal_wrapped(|ui| {
        if button(ui, theme, tr(lang, "inspector.open_workbench"), ButtonKind::Secondary) {
            app.page = Page::Workbench;
        }
        if button(ui, theme, tr(lang, "inspector.open_behavior"), ButtonKind::Ghost) {
            app.page = Page::Behavior;
            app.behavior_selected_node = Some(format!("entity:{}", ent.id));
        }
    });
}

fn draw_context(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    section_title(ui, theme, tr(lang, "inspector.context_title"), tr(lang, "inspector.context_hint"));
    ui.add_space(8.0);
    if let Some(ir) = ir {
        kv_row(ui, theme, tr(lang, "inspector.case"), &crate::services::analysis_service::file_name_of(&ir.sample.target), false);
        kv_row(ui, theme, tr(lang, "inspector.analysis_id"), &ir.analysis_id, true);
        kv_row(ui, theme, tr(lang, "inspector.format"), &ir.sample.format.to_uppercase(), true);
        kv_row(ui, theme, tr(lang, "inspector.entities"), &ir.entities.len().to_string(), false);
        kv_row(ui, theme, tr(lang, "inspector.evidence"), &ir.evidence.len().to_string(), false);
        kv_row(ui, theme, tr(lang, "inspector.claims"), &ir.claims.len().to_string(), false);
        kv_row(ui, theme, tr(lang, "inspector.unknowns"), &ir.unknowns.len().to_string(), false);
        ui.add_space(10.0);
        let conflicts = crate::services::evidence_service::contradiction_count(ir);
        let confirmations = ir.claims.iter().filter(|c| matches!(c.state, ClaimState::Confirmed)).count();
        let detected = ir.claims.iter().filter(|c| matches!(c.state, ClaimState::Detected | ClaimState::Observed)).count();
        ui.horizontal_wrapped(|ui| {
            badge(ui, theme, &format!("{} {}", confirmations, tr(lang, "status.confirmed")), Status::Confirmed);
            badge(ui, theme, &format!("{} {}", detected, tr(lang, "status.detected")), Status::Detected);
            badge(ui, theme, &format!("{} {}", conflicts, tr(lang, "status.contradicted")), if conflicts > 0 { Status::Contradicted } else { Status::Unknown });
        });
    } else {
        ui.add(egui::Label::new(RichText::new(tr(lang, "inspector.no_case")).color(p.muted).size(12.0)).wrap());
    }
    ui.add_space(12.0);
    crate::design_system::components::hline(ui, theme);
    ui.add_space(8.0);
    section_title(ui, theme, tr(lang, "inspector.status_legend"), "");
    ui.add_space(4.0);
    for (st, key) in [
        (Status::Confirmed, "inspector.legend.confirmed"),
        (Status::Detected, "inspector.legend.detected"),
        (Status::Unknown, "inspector.legend.unknown"),
        (Status::Contradicted, "inspector.legend.contradicted"),
        (Status::Pending, "inspector.legend.pending"),
    ] {
        ui.horizontal(|ui| {
            badge(ui, theme, tr(lang, key), st);
            let desc = match st {
                Status::Confirmed => tr(lang, "inspector.legend.confirmed_desc"),
                Status::Detected => tr(lang, "inspector.legend.detected_desc"),
                Status::Unknown => tr(lang, "inspector.legend.unknown_desc"),
                Status::Contradicted => tr(lang, "inspector.legend.contradicted_desc"),
                _ => tr(lang, "inspector.legend.pending_desc"),
            };
            ui.add(egui::Label::new(RichText::new(desc).color(p.muted).size(11.0)).wrap());
        });
    }
}

fn truncate(s: &str, max: usize) -> String {
    crate::services::analysis_service::truncate_chars(s, max)
}

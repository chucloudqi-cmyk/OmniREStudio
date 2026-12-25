//! 04 Evidence Center — list + detail dual pane with bidirectional Claim ↔ Evidence navigation.

use egui::{Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui, Vec2};
use studio_core::ir::{AnalysisIR, ClaimState, TrustDomain};

use crate::app::app::StudioApp;
use crate::app::app_state::ToastTone;
use crate::app::navigation::{EvidenceTab, Page};
use crate::design_system::components::{badge, button, caption, card, claim_badge, copy_button, empty_state, hline, kv_row, section_title, status_label, tab_bar, tag, trust_label, trust_tag, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::services::analysis_service::truncate_chars;
use crate::services::evidence_service::{claims_for_evidence, contradiction_count, entities_for_evidence, evidence_indices_for_claim, trust_counts, unknowns_for_evidence};
use crate::themes::Theme;

#[derive(Clone)]
enum ListRow {
    Claim { idx: usize, state: ClaimState, category: String, statement: String, ev_count: usize, id: String },
    Evidence { idx: usize, kind: String, title: String, summary: String, id: String, domain: TrustDomain },
    Unknown { idx: usize, priority: String, question: String, id: String },
}

enum Selection { Claim(usize), Evidence(usize), Unknown(usize) }

pub fn show(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let Some(ir) = ir else {
        ui.label(RichText::new(tr(lang, "page.evidence.eyebrow")).color(p.muted).size(11.0).strong());
        ui.add_space(1.0);
        ui.label(RichText::new(tr(lang, "evidence.title")).color(p.text).font(typography::page_title()).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(tr(lang, "evidence.no_sample")).color(p.muted).size(12.5));
        ui.add_space(12.0);
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if empty_state(ui, theme, tr(lang, "evidence.no_sample"), tr(lang, "evidence.desc"), Some(tr(lang, "dash.browse_local"))) {
                app.import_local_file();
            }
        });
        return;
    };

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(format!("04 · {}", tr(lang, "page.evidence.eyebrow"))).color(p.muted).size(11.0).strong());
            ui.add_space(1.0);
            ui.label(RichText::new(tr(lang, "evidence.title")).color(p.text).font(typography::page_title()).strong());
            ui.add_space(2.0);
            ui.label(RichText::new(tr(lang, "evidence.desc")).color(p.muted).size(12.5));
        });
        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
            if button(ui, theme, tr(lang, "ev.open_workbench"), ButtonKind::Secondary) { app.open_workbench_for_focus(ir); }
        });
    });
    ui.add_space(8.0);
    super::focus_strip(app, ui, Some(ir), theme, Page::Evidence);

    // Trust-domain summary strip
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            for (domain, count) in trust_counts(ir) {
                let color = p.trust_color(&domain);
                crate::design_system::components::dot(ui, color);
                ui.label(RichText::new(format!("{} {}", trust_label(&domain, lang), count)).color(p.text).size(11.5));
                ui.add_space(6.0);
            }
            let conflicts = contradiction_count(ir);
            badge(ui, theme, &format!("{} {}", conflicts, tr(lang, "status.contradicted")), if conflicts > 0 { Status::Contradicted } else { Status::Unknown });
            badge(ui, theme, &format!("{} {}", ir.claims.len(), tr(lang, "ev.tab.claims")), Status::Detected);
            badge(ui, theme, &format!("{} {}", ir.unknowns.len(), tr(lang, "ev.tab.unknowns")), if ir.unknowns.is_empty() { Status::Confirmed } else { Status::Pending });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(tr(lang, "ev.notobserved_note")).color(p.muted).size(11.0));
            });
        });
    });
    ui.add_space(8.0);

    let wide = ui.available_width() >= 760.0;
    if wide {
        let body_h = ui.available_height().max(260.0);
        let total_w = ui.available_width();
        let list_w = (total_w * 0.40).clamp(300.0, 400.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(Vec2::new(list_w, body_h), Layout::top_down(egui::Align::Min), |ui| {
                list_pane(app, ui, ir, theme, body_h);
            });
            ui.add_space(8.0);
            let detail_w = ui.available_width().max(280.0);
            ui.allocate_ui_with_layout(Vec2::new(detail_w, body_h), Layout::top_down(egui::Align::Min), |ui| {
                detail_pane(app, ui, ir, theme, body_h);
            });
        });
    } else {
        ScrollArea::vertical().id_salt("evidence_narrow").auto_shrink([false, false]).show(ui, |ui| {
            list_pane(app, ui, ir, theme, 280.0);
            ui.add_space(8.0);
            detail_pane(app, ui, ir, theme, 420.0);
        });
    }
}

fn filter_matches_query(q: &str, parts: &[&str]) -> bool {
    if q.is_empty() { return true; }
    let hay = parts.join(" ").to_lowercase();
    hay.contains(q)
}

fn claim_matches_trust(ir: &AnalysisIR, claim: &studio_core::ir::Claim, filter: Option<&TrustDomain>) -> bool {
    let Some(domain) = filter else { return true; };
    claim.evidence_ids.iter().any(|id| ir.evidence.iter().any(|e| &e.id == id && &e.trust_domain == domain))
}

fn list_pane(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme, body_h: f32) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height((body_h - 28.0).max(200.0));
        let tabs: Vec<(String, bool)> = EvidenceTab::ALL.iter().map(|t| (t.label(lang).to_owned(), app.evidence_tab == *t)).collect();
        let refs: Vec<(&str, bool)> = tabs.iter().map(|(s, b)| (s.as_str(), *b)).collect();
        if let Some(i) = tab_bar(ui, theme, "ev_list_tabs", &refs) { app.evidence_tab = EvidenceTab::ALL[i]; }
        ui.add_space(4.0);
        let trust_cycle_label = match app.evidence_trust_filter {
            None => tr(lang, "ev.trust.all"),
            Some(TrustDomain::HostObserved) => tr(lang, "trust.host"),
            Some(TrustDomain::GuestObserved) => tr(lang, "trust.guest"),
            Some(TrustDomain::ToolDerived) => tr(lang, "trust.tool"),
            Some(TrustDomain::ModelInferred) => tr(lang, "trust.model"),
        };
        let row_w = ui.available_width();
        let filter_w = 104.0;
        ui.horizontal(|ui| {
            super::text_input(ui, theme, "ev_query", &mut app.evidence_query, tr(lang, "ev.search_hint"), (row_w - filter_w - 8.0).max(100.0));
            if button(ui, theme, trust_cycle_label, if app.evidence_trust_filter.is_some() { ButtonKind::Secondary } else { ButtonKind::Ghost }) {
                app.evidence_trust_filter = match app.evidence_trust_filter {
                    None => Some(TrustDomain::HostObserved),
                    Some(TrustDomain::HostObserved) => Some(TrustDomain::GuestObserved),
                    Some(TrustDomain::GuestObserved) => Some(TrustDomain::ToolDerived),
                    Some(TrustDomain::ToolDerived) => Some(TrustDomain::ModelInferred),
                    Some(TrustDomain::ModelInferred) => None,
                };
            }
        });
        ui.add_space(4.0);
        hline(ui, theme);
        ui.add_space(2.0);
        let q = app.evidence_query.trim().to_lowercase();
        let filter = app.evidence_trust_filter.clone();
        let rows: Vec<ListRow> = match app.evidence_tab {
            EvidenceTab::Claims => ir.claims.iter().enumerate().filter(|(_, c)| {
                let hay = [c.statement.as_str(), c.category.as_str(), c.id.as_str(), c.state.as_str()];
                filter_matches_query(&q, &hay) && claim_matches_trust(ir, c, filter.as_ref())
            }).map(|(i, c)| ListRow::Claim { idx: i, state: c.state.clone(), category: c.category.clone(), statement: c.statement.clone(), ev_count: c.evidence_ids.len(), id: c.id.clone() }).collect(),
            EvidenceTab::Evidence => ir.evidence.iter().enumerate().filter(|(_, e)| {
                let tags = e.tags.join(" ");
                let hay = [e.title.as_str(), e.kind.as_str(), e.summary.as_str(), e.id.as_str(), tags.as_str()];
                filter_matches_query(&q, &hay) && filter.as_ref().map(|d| &e.trust_domain == d).unwrap_or(true)
            }).map(|(i, e)| ListRow::Evidence { idx: i, kind: e.kind.clone(), title: e.title.clone(), summary: e.summary.clone(), id: e.id.clone(), domain: e.trust_domain.clone() }).collect(),
            EvidenceTab::Unknowns => ir.unknowns.iter().enumerate().filter(|(_, u)| {
                let hay = [u.question.as_str(), u.impact.as_str(), u.priority.as_str(), u.id.as_str()];
                filter_matches_query(&q, &hay)
            }).map(|(i, u)| ListRow::Unknown { idx: i, priority: u.priority.clone(), question: u.question.clone(), id: u.id.clone() }).collect(),
        };
        caption(ui, theme, &format!("{} · {} {}", rows.len(), tr(lang, "ev.items"), if q.is_empty() { "" } else { tr(lang, "ev.filtered") }));
        ui.add_space(4.0);
        let scroll_h = (body_h - 140.0).max(110.0);
        let mut selection: Option<Selection> = None;
        let mut copied: Option<String> = None;
        ScrollArea::vertical().id_salt("ev_list_scroll").max_height(scroll_h).auto_shrink([false, false]).show(ui, |ui| {
            if rows.is_empty() {
                ui.label(RichText::new(tr(lang, "ev.list_empty")).color(p.muted).size(12.0));
                return;
            }
            for row in &rows {
                match row {
                    ListRow::Claim { idx, state, category, statement, ev_count, id } => {
                        let selected = app.selected_claim == Some(*idx);
                        let resp = super::row_clickable_frame(ui, theme, selected, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                claim_badge(ui, theme, state.clone(), lang);
                                tag(ui, theme, category);
                                tag(ui, theme, &format!("{} ev", ev_count));
                            });
                            ui.add_space(2.0);
                            ui.label(RichText::new(truncate_chars(statement, 130)).color(p.text).size(12.0));
                            ui.label(RichText::new(id).monospace().color(p.muted).size(10.5));
                        });
                        if resp.clicked() { selection = Some(Selection::Claim(*idx)); }
                        let mut copy = false;
                        resp.context_menu(|ui| {
                            if ui.button(tr(lang, "ctx.copy_claim_id")).clicked() { copy = true; ui.close_menu(); }
                        });
                        if copy { copied = Some(id.clone()); }
                    }
                    ListRow::Evidence { idx, kind, title, summary, id, domain } => {
                        let selected = app.selected_evidence == Some(*idx);
                        let resp = super::row_clickable_frame(ui, theme, selected, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                tag(ui, theme, kind);
                                trust_tag(ui, theme, domain, lang);
                                ui.label(RichText::new(id).monospace().color(p.muted).size(10.5));
                            });
                            ui.add_space(2.0);
                            ui.label(RichText::new(truncate_chars(title, 110)).color(p.text).size(12.0).strong());
                            ui.label(RichText::new(truncate_chars(summary, 140)).color(p.muted).size(11.0));
                        });
                        if resp.clicked() { selection = Some(Selection::Evidence(*idx)); }
                        let mut copy = false;
                        resp.context_menu(|ui| {
                            if ui.button(tr(lang, "ctx.copy_evidence_id")).clicked() { copy = true; ui.close_menu(); }
                        });
                        if copy { copied = Some(id.clone()); }
                    }
                    ListRow::Unknown { idx, priority, question, id } => {
                        let selected = app.selected_unknown == Some(*idx);
                        let st = if matches!(priority.as_str(), "high" | "critical") { Status::Pending } else { Status::Unknown };
                        let resp = super::row_clickable_frame(ui, theme, selected, |ui| {
                            ui.horizontal(|ui| { badge(ui, theme, priority, st); ui.label(RichText::new(id).monospace().color(p.muted).size(10.5)); });
                            ui.add_space(2.0);
                            ui.add(egui::Label::new(RichText::new(truncate_chars(question, 150)).color(p.text).size(12.0)).wrap());
                        });
                        if resp.clicked() { selection = Some(Selection::Unknown(*idx)); }
                    }
                }
                ui.add_space(4.0);
            }
        });
        match selection {
            Some(Selection::Claim(i)) => app.select_claim(i),
            Some(Selection::Evidence(i)) => app.select_evidence(i),
            Some(Selection::Unknown(i)) => app.select_unknown(i),
            None => {}
        }
        if let Some(id) = copied {
            ui.ctx().copy_text(id);
            app.toast(tr(lang, "common.copied"), ToastTone::Info);
        }
    });
}

fn detail_pane(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, theme: &Theme, body_h: f32) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.set_min_height((body_h - 28.0).max(200.0));
        ui.horizontal(|ui| {
            ui.label(RichText::new(tr(lang, "ev.detail.title")).color(p.text).font(typography::module_title()).strong());
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(tr(lang, "ev.detail.hint")).color(p.muted).size(10.8));
            });
        });
        ui.add_space(4.0);
        hline(ui, theme);
        ui.add_space(4.0);
        let scroll_h = (body_h - 86.0).max(120.0);
        ScrollArea::vertical().id_salt("ev_detail_scroll").max_height(scroll_h).auto_shrink([false, false]).show(ui, |ui| {
            if let Some(idx) = app.selected_evidence {
                if let Some(ev) = ir.evidence.get(idx) { detail_evidence(app, ui, ir, ev, idx, theme); return; }
            }
            if let Some(idx) = app.selected_claim {
                if let Some(c) = ir.claims.get(idx) { detail_claim(app, ui, ir, c, theme); return; }
            }
            if let Some(idx) = app.selected_unknown {
                if let Some(u) = ir.unknowns.get(idx) { detail_unknown(app, ui, ir, u, theme); return; }
            }
            empty_state(ui, theme, tr(lang, "ev.select_title"), tr(lang, "ev.select_desc"), None);
        });
    });
}

fn detail_evidence(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, ev: &studio_core::ir::Evidence, idx: usize, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let linked_claims = claims_for_evidence(ir, &ev.id);
    let conflicts = linked_claims.iter().filter(|ci| ir.claims.get(**ci).map(|c| matches!(c.state, ClaimState::Contradicted)).unwrap_or(false)).count();
    ui.horizontal_wrapped(|ui| {
        tag(ui, theme, &ev.kind);
        trust_tag(ui, theme, &ev.trust_domain, lang);
        badge(ui, theme, if conflicts > 0 { tr(lang, "status.contradicted") } else { tr(lang, "ev.integrity.no_conflict") }, if conflicts > 0 { Status::Contradicted } else { Status::Confirmed });
    });
    ui.add_space(6.0);
    ui.add(egui::Label::new(RichText::new(&ev.title).color(p.text).font(typography::page_title()).strong()).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&ev.id).monospace().color(p.muted).size(11.2));
        if copy_button(ui, theme, &ev.id, tr(lang, "common.copy_id")) { app.toast(tr(lang, "common.copied"), ToastTone::Info); }
    });
    ui.add_space(8.0);
    Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(egui::Label::new(RichText::new(&ev.summary).color(p.text).size(12.3)).wrap());
    });
    ui.add_space(8.0);
    kv_row(ui, theme, tr(lang, "ev.field.method"), &ev.method, false);
    kv_row(ui, theme, tr(lang, "ev.field.confidence"), &ev.confidence, false);
    kv_row(ui, theme, tr(lang, "ev.field.trust_domain"), trust_label(&ev.trust_domain, lang), false);
    kv_row(ui, theme, tr(lang, "ev.field.created"), &ev.created_at, true);
    if let Some(a) = &ev.anchor { kv_row(ui, theme, tr(lang, "ev.field.anchor"), a, true); }
    if let Some(a) = &ev.artifact_ref { kv_row(ui, theme, tr(lang, "ev.field.artifact"), a, true); }
    if !ev.tags.is_empty() {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| { for t in &ev.tags { tag(ui, theme, t); } });
    }

    ui.add_space(10.0);
    section_title(ui, theme, &format!("{} ({})", tr(lang, "ev.linked_claims"), linked_claims.len()), "");
    ui.add_space(4.0);
    if linked_claims.is_empty() {
        ui.label(RichText::new(tr(lang, "ev.no_linked_claims")).color(p.muted).size(11.8));
    } else {
        let mut jump_claim: Option<usize> = None;
        for ci in linked_claims {
            if let Some(c) = ir.claims.get(ci) {
                let resp = super::row_clickable_frame(ui, theme, false, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        claim_badge(ui, theme, c.state.clone(), lang);
                        tag(ui, theme, &c.category);
                        ui.label(RichText::new(&c.id).monospace().color(p.muted).size(10.5));
                    });
                    ui.label(RichText::new(truncate_chars(&c.statement, 150)).color(p.text).size(11.8));
                });
                if resp.clicked() { jump_claim = Some(ci); }
                ui.add_space(4.0);
            }
        }
        if let Some(ci) = jump_claim {
            app.select_claim(ci);
            app.evidence_tab = EvidenceTab::Claims;
            app.evidence_query.clear();
        }
    }

    let linked_unknowns = unknowns_for_evidence(ir, &ev.id);
    if !linked_unknowns.is_empty() {
        ui.add_space(8.0);
        section_title(ui, theme, &format!("{} ({})", tr(lang, "ev.linked_unknowns"), linked_unknowns.len()), "");
        let mut jump_unknown: Option<usize> = None;
        for ui_idx in linked_unknowns {
            if let Some(u) = ir.unknowns.get(ui_idx) {
                let resp = super::row_clickable_frame(ui, theme, false, |ui| {
                    ui.label(RichText::new(truncate_chars(&u.question, 130)).color(p.text).size(11.8));
                });
                if resp.clicked() { jump_unknown = Some(ui_idx); }
                ui.add_space(3.0);
            }
        }
        if let Some(i) = jump_unknown { app.select_unknown(i); app.evidence_tab = EvidenceTab::Unknowns; app.evidence_query.clear(); }
    }

    let linked_entities = entities_for_evidence(ir, &ev.id);
    if !linked_entities.is_empty() {
        ui.add_space(8.0);
        section_title(ui, theme, &format!("{} ({})", tr(lang, "ev.linked_entities"), linked_entities.len()), "");
        let mut jump_entity: Option<String> = None;
        for ei in linked_entities.into_iter().take(12) {
            if let Some(e) = ir.entities.get(ei) {
                let resp = super::row_clickable_frame(ui, theme, false, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        tag(ui, theme, &e.kind);
                        ui.label(RichText::new(truncate_chars(&e.name, 56)).color(p.text).size(11.8));
                    });
                });
                if resp.clicked() { jump_entity = Some(e.id.clone()); }
                ui.add_space(3.0);
            }
        }
        if let Some(id) = jump_entity {
            app.select_entity(id);
            app.page = Page::Workbench;
        }
    }

    ui.add_space(8.0);
    Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            badge(ui, theme, if conflicts > 0 { tr(lang, "status.contradicted") } else { tr(lang, "status.confirmed") }, if conflicts > 0 { Status::Contradicted } else { Status::Confirmed });
            ui.label(RichText::new(if conflicts > 0 { tr(lang, "ev.integrity.conflict") } else { tr(lang, "ev.integrity.ok") }).color(p.text).size(11.8).strong());
        });
        ui.add_space(3.0);
        ui.add(egui::Label::new(RichText::new(tr(lang, "ev.integrity.boundary")).color(p.muted).size(11.2)).wrap());
    });

    ui.add_space(10.0);
    ui.horizontal_wrapped(|ui| {
        if button(ui, theme, tr(lang, "ev.open_behavior"), ButtonKind::Secondary) {
            app.behavior_selected_node = Some(format!("evidence:{}", idx));
            app.page = Page::Behavior;
        }
        if button(ui, theme, tr(lang, "ev.open_workbench"), ButtonKind::Ghost) { app.open_workbench_for_focus(ir); }
    });
}

fn detail_claim(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, c: &studio_core::ir::Claim, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ui.horizontal_wrapped(|ui| {
        claim_badge(ui, theme, c.state.clone(), lang);
        tag(ui, theme, &c.category);
        tag(ui, theme, &format!("dynamic={}", c.dynamic_observation));
    });
    ui.add_space(6.0);
    ui.add(egui::Label::new(RichText::new(&c.statement).color(p.text).font(typography::page_title()).strong()).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&c.id).monospace().color(p.muted).size(11.2));
        if copy_button(ui, theme, &c.id, tr(lang, "common.copy_id")) { app.toast(tr(lang, "common.copied"), ToastTone::Info); }
    });
    ui.add_space(8.0);
    kv_row(ui, theme, tr(lang, "ev.field.confidence"), &c.confidence, false);
    kv_row(ui, theme, tr(lang, "ev.field.state"), status_label(Status::from_claim_state(c.state.clone()), lang), false);
    kv_row(ui, theme, tr(lang, "ev.field.dynamic_observation"), &c.dynamic_observation, true);
    if let Some(note) = &c.note { kv_row(ui, theme, tr(lang, "ev.field.note"), note, false); }

    let ev_ids = evidence_indices_for_claim(ir, ir.claims.iter().position(|x| x.id == c.id).unwrap_or(0));
    ui.add_space(10.0);
    section_title(ui, theme, &format!("{} ({})", tr(lang, "inspector.supporting_evidence"), ev_ids.len()), "");
    ui.add_space(4.0);
    if ev_ids.is_empty() {
        ui.label(RichText::new(tr(lang, "ev.no_evidence_linked")).color(p.muted).size(11.8));
    } else {
        let mut jump_ev: Option<usize> = None;
        for ei in ev_ids {
            if let Some(ev) = ir.evidence.get(ei) {
                let resp = super::row_clickable_frame(ui, theme, false, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        tag(ui, theme, &ev.kind);
                        trust_tag(ui, theme, &ev.trust_domain, lang);
                        ui.label(RichText::new(&ev.id).monospace().color(p.muted).size(10.5));
                    });
                    ui.label(RichText::new(truncate_chars(&ev.title, 110)).color(p.text).size(12.0).strong());
                    ui.label(RichText::new(truncate_chars(&ev.summary, 140)).color(p.muted).size(11.0));
                });
                if resp.clicked() { jump_ev = Some(ei); }
                ui.add_space(4.0);
            }
        }
        if let Some(ei) = jump_ev {
            app.select_evidence(ei);
            app.evidence_tab = EvidenceTab::Evidence;
            app.evidence_query.clear();
        }
    }
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if button(ui, theme, tr(lang, "ev.open_behavior"), ButtonKind::Secondary) {
            if let Some(i) = ir.claims.iter().position(|x| x.id == c.id) { app.behavior_selected_node = Some(format!("claim:{}", i)); }
            app.page = Page::Behavior;
        }
        if button(ui, theme, tr(lang, "ev.open_workbench"), ButtonKind::Ghost) { app.open_workbench_for_focus(ir); }
    });
}

fn detail_unknown(app: &mut StudioApp, ui: &mut Ui, ir: &AnalysisIR, u: &studio_core::ir::Unknown, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let st = if matches!(u.priority.as_str(), "high" | "critical") { Status::Pending } else { Status::Unknown };
    ui.horizontal_wrapped(|ui| {
        badge(ui, theme, &u.priority, st);
        badge(ui, theme, tr(lang, "status.unknown"), Status::Unknown);
    });
    ui.add_space(6.0);
    ui.add(egui::Label::new(RichText::new(&u.question).color(p.text).font(typography::page_title()).strong()).wrap());
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new(&u.id).monospace().color(p.muted).size(11.2));
        if copy_button(ui, theme, &u.id, tr(lang, "common.copy_id")) { app.toast(tr(lang, "common.copied"), ToastTone::Info); }
    });
    ui.add_space(8.0);
    ui.label(RichText::new(tr(lang, "ev.field.impact")).color(p.muted).size(11.5).strong());
    ui.add_space(2.0);
    ui.add(egui::Label::new(RichText::new(&u.impact).color(p.text).size(12.2)).wrap());
    ui.add_space(10.0);
    section_title(ui, theme, &format!("{} ({})", tr(lang, "inspector.supporting_evidence"), u.evidence_ids.len()), "");
    let mut jump_ev: Option<usize> = None;
    for id in &u.evidence_ids {
        if let Some((ei, ev)) = ir.evidence.iter().enumerate().find(|(_, e)| &e.id == id) {
            let resp = super::row_clickable_frame(ui, theme, false, |ui| {
                ui.horizontal_wrapped(|ui| { tag(ui, theme, &ev.kind); trust_tag(ui, theme, &ev.trust_domain, lang); });
                ui.label(RichText::new(truncate_chars(&ev.title, 110)).color(p.text).size(11.8));
            });
            if resp.clicked() { jump_ev = Some(ei); }
            ui.add_space(4.0);
        }
    }
    if let Some(ei) = jump_ev {
        app.select_evidence(ei);
        app.evidence_tab = EvidenceTab::Evidence;
        app.evidence_query.clear();
    }
    ui.add_space(8.0);
    Frame::none().fill(p.elevated).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.add(egui::Label::new(RichText::new(tr(lang, "ev.unknown_boundary")).color(p.muted).size(11.5)).wrap());
    });
}

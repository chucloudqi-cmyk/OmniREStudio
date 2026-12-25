//! 06 Agent Workspace — objective/plan, local 8-role pipeline, approval boundaries, evidence and assistant.

use egui::{Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui, Vec2};
use studio_core::ir::{AnalysisIR, TrustDomain};

use crate::app::app::{role_status_label, StudioApp};
use crate::app::app_state::{ConfirmAction, ConfirmDialog, RoleStatus};
use crate::app::navigation::{BottomTab, Page};
use crate::design_system::components::{badge, button, button_enabled, caption, card, card_tight, dot, hline, section_title, tag, trust_tag, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::services::analysis_service::{file_name_of, truncate_chars};
use crate::themes::Theme;

pub fn show(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ScrollArea::vertical().id_salt("agent_page_scroll").auto_shrink([false, false]).show(ui, |ui| {
        let ir_path_opt = ir.map(|i| app.data_dir.join("sessions").join(&i.analysis_id).join("analysis-ir.json"));
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("06 · {}", tr(lang, "page.agent.eyebrow"))).color(p.muted).size(11.0).strong());
                ui.add_space(1.0);
                ui.label(RichText::new(tr(lang, "agent.title")).color(p.text).font(typography::page_title()).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(tr(lang, "agent.desc")).color(p.muted).size(12.5));
            });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "nav.settings"), ButtonKind::Ghost) { app.page = Page::Settings; }
                if let Some(path) = &ir_path_opt {
                    if button(ui, theme, tr(lang, "pipeline.build_dossier"), ButtonKind::Secondary) {
                        app.run_static_dossier_current(path.clone());
                    }
                    if button(ui, theme, tr(lang, "pipeline.static_tests"), ButtonKind::Secondary) {
                        app.run_static_tests_current(path.clone());
                    }
                }
                let can_run = ir.is_some() && app.model_status.reachable && !app.pipeline_active;
                if button_enabled(ui, theme, tr(lang, "agent.run_pipeline"), ButtonKind::Primary, can_run) {
                    app.start_model_pipeline();
                }
                if app.pipeline_active { badge(ui, theme, tr(lang, "status.running"), Status::Running); }
            });
        });
        ui.add_space(8.0);

        // Objective + plan
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                section_title(ui, theme, tr(lang, "agent.plan.title"), tr(lang, "agent.plan.desc"));
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    badge(ui, theme, if app.model_status.reachable { tr(lang, "top.model_online") } else { tr(lang, "top.model_offline") }, if app.model_status.reachable { Status::Confirmed } else { Status::Pending });
                    badge(ui, theme, tr(lang, "agent.modelinferred_only"), Status::Pending);
                });
            });
            ui.add_space(6.0);
            let objective = match ir {
                Some(ir) => format!("{} {} → {}", tr(lang, "agent.objective_prefix"), file_name_of(&ir.sample.target), tr(lang, "agent.objective_suffix")),
                None => tr(lang, "agent.objective_none").to_owned(),
            };
            Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(RichText::new(tr(lang, "agent.objective_label")).color(p.muted).size(10.8).strong());
                ui.add_space(2.0);
                ui.add(egui::Label::new(RichText::new(objective).color(p.text).size(13.0).strong()).wrap());
            });
            ui.add_space(8.0);
            let (ev_count, claims_count, unknown_count, contradictions) = match ir {
                Some(ir) => (ir.evidence.len(), ir.claims.len(), ir.unknowns.len(), ir.claims.iter().filter(|c| matches!(c.state, studio_core::ir::ClaimState::Contradicted)).count()),
                None => (0, 0, 0, 0),
            };
            let done_roles = app.role_states.iter().filter(|r| matches!(r.status, RoleStatus::Done)).count();
            let model_ev_ids: Vec<String> = ir.map(|ir| ir.evidence.iter().filter(|e| matches!(e.trust_domain, TrustDomain::ModelInferred)).map(|e| e.id.clone()).collect()).unwrap_or_default();
            let approved = model_ev_ids.iter().filter(|id| app.approved_model_evidence.contains(*id)).count();
            let stages: Vec<(String, String, Status, String)> = vec![
                ("01".into(), tr(lang, "agent.stage.intake").to_owned(), if ir.is_some() { Status::Confirmed } else { Status::Pending }, if let Some(ir) = ir { format!("{} · {}", ir.sample.format.to_uppercase(), truncate_chars(&ir.analysis_id, 26)) } else { tr(lang, "agent.stage.intake_pending").to_owned() }),
                ("02".into(), tr(lang, "agent.stage.validate").to_owned(), if contradictions > 0 { Status::Contradicted } else if ev_count > 0 { Status::Confirmed } else { Status::Pending }, format!("{} evidence · {} claims · {} unknowns", ev_count, claims_count, unknown_count)),
                ("03".into(), tr(lang, "agent.stage.pipeline").to_owned(), if app.pipeline_active { Status::Running } else if done_roles > 0 { Status::Confirmed } else if app.model_status.reachable { Status::Detected } else { Status::Pending }, format!("{}/{} roles done · {}", done_roles, app.role_states.len(), tr(lang, "agent.stage.pipeline_hint"))),
                ("04".into(), tr(lang, "agent.stage.approval").to_owned(), if !model_ev_ids.is_empty() && approved == model_ev_ids.len() { Status::Confirmed } else if model_ev_ids.is_empty() { Status::Unknown } else { Status::Pending }, format!("{}/{} ModelInferred approved", approved, model_ev_ids.len())),
            ];
            let gap = 8.0;
            let card_w = ((ui.available_width() - gap * 3.0) / 4.0).max(140.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(gap, gap);
                for (num, title, st, detail) in &stages {
                    ui.allocate_ui_with_layout(Vec2::new(card_w, 90.0), Layout::top_down(egui::Align::Min), |ui| {
                        card_tight(theme).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                tag(ui, theme, num);
                                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                                    dot(ui, p.status_color(*st));
                                });
                            });
                            ui.add_space(3.0);
                            ui.label(RichText::new(title).color(p.text).size(12.2).strong());
                            ui.add_space(2.0);
                            ui.add(egui::Label::new(RichText::new(detail).color(p.muted).size(10.6)).wrap());
                        });
                    });
                }
            });
            if !app.model_status.reachable {
                ui.add_space(6.0);
                caption(ui, theme, tr(lang, "agent.model_offline_note"));
            }
            if app.pipeline_active {
                ui.add_space(4.0);
                caption(ui, theme, tr(lang, "agent.pipeline_running_note"));
            }
        });
        ui.add_space(10.0);

        // Roles + approvals
        let wide = ui.available_width() >= 760.0;
        if wide {
            ui.columns(2, |cols| {
                roles_panel(app, &mut cols[0], theme);
                approval_panel(app, &mut cols[1], ir, theme);
            });
        } else {
            roles_panel(app, ui, theme);
            ui.add_space(10.0);
            approval_panel(app, ui, ir, theme);
        }
        ui.add_space(10.0);

        assistant_panel(app, ui, theme);
    });
}

fn roles_panel(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            section_title(ui, theme, tr(lang, "agent.roles.title"), "");
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                tag(ui, theme, &format!("{} {}", app.role_states.len(), tr(lang, "agent.roles_count")));
            });
        });
        ui.add_space(4.0);
        ui.label(RichText::new(tr(lang, "agent.roles.desc")).color(p.muted).size(11.5));
        ui.add_space(6.0);
        let roles = app.role_states.clone();
        for r in roles {
            let st = match r.status {
                RoleStatus::Pending => Status::Pending,
                RoleStatus::Running => Status::Running,
                RoleStatus::Done => Status::Confirmed,
                RoleStatus::Failed => Status::Failed,
            };
            let selected = app.selected_role.as_deref() == Some(r.id.as_str());
            let resp = super::row_clickable_frame(ui, theme, selected, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&r.title).color(p.text).size(12.4).strong());
                    ui.label(RichText::new(&r.id).color(p.muted).size(10.6).monospace());
                    badge(ui, theme, role_status_label(r.status, lang), st);
                    if r.independent { tag(ui, theme, tr(lang, "agent.role_independent")); }
                    if let Some(valid) = r.valid_json { badge(ui, theme, if valid { "JSON valid" } else { "text" }, if valid { Status::Confirmed } else { Status::Pending }); }
                });
                let detail = if !r.detail.is_empty() { r.detail.clone() } else if r.status == RoleStatus::Running { tr(lang, "agent.role_running").to_owned() } else if r.status == RoleStatus::Pending { format!("{} · {}", tr(lang, "agent.role_pending"), r.schema) } else { String::new() };
                if !detail.is_empty() {
                    ui.label(RichText::new(truncate_chars(&detail, 120)).color(p.muted).size(11.0));
                }
            });
            if resp.clicked() {
                app.selected_role = Some(r.id.clone());
            }
            ui.add_space(4.0);
        }
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if button(ui, theme, tr(lang, "agent.open_log"), ButtonKind::Ghost) {
                app.prefs.layout.bottom_panel_visible = true;
                app.bottom_tab = BottomTab::Log;
                app.save_prefs();
            }
            if button(ui, theme, tr(lang, "agent.open_tasks"), ButtonKind::Ghost) {
                app.prefs.layout.bottom_panel_visible = true;
                app.bottom_tab = BottomTab::Tasks;
                app.save_prefs();
            }
        });
    });
}

fn approval_panel(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, theme, tr(lang, "agent.approval.title"), "");
        ui.add_space(4.0);
        Frame::none().fill(p.warning_soft).stroke(Stroke::new(1.0_f32, p.warning)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(9.0)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.add(egui::Label::new(RichText::new(tr(lang, "agent.approval.boundary")).color(p.text).size(11.5)).wrap());
        });
        ui.add_space(6.0);
        let Some(ir) = ir else {
            ui.label(RichText::new(tr(lang, "agent.approval.no_ir")).color(p.muted).size(11.8));
            return;
        };
        let model_evs: Vec<(usize, String, String, String, String)> = ir.evidence.iter().enumerate().filter(|(_, e)| matches!(e.trust_domain, TrustDomain::ModelInferred)).map(|(i, e)| (i, e.id.clone(), e.kind.clone(), e.title.clone(), e.summary.clone())).collect();
        if model_evs.is_empty() {
            ui.label(RichText::new(tr(lang, "agent.approval.no_model_evidence")).color(p.muted).size(11.8));
        } else {
            for (i, id, kind, title, summary) in model_evs {
                let approved = app.approved_model_evidence.contains(&id);
                Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(9.0)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        tag(ui, theme, &kind);
                        trust_tag(ui, theme, &TrustDomain::ModelInferred, lang);
                        badge(ui, theme, if approved { tr(lang, "agent.approval.approved") } else { tr(lang, "agent.approval.pending") }, if approved { Status::Confirmed } else { Status::Pending });
                    });
                    ui.add_space(2.0);
                    ui.label(RichText::new(truncate_chars(&title, 80)).color(p.text).size(12.0).strong());
                    ui.add(egui::Label::new(RichText::new(truncate_chars(&summary, 140)).color(p.muted).size(11.0)).wrap());
                    if approved {
                        ui.add(egui::Label::new(RichText::new(tr(lang, "agent.approval.signed_only")).color(p.muted).size(10.8)).wrap());
                    }
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&id).monospace().color(p.muted).size(10.2));
                        let _ = i;
                        if !approved {
                            if button(ui, theme, tr(lang, "agent.approval.approve_btn"), ButtonKind::Secondary) {
                                app.confirm = Some(ConfirmDialog {
                                    title: tr(lang, "agent.approval.confirm_title").to_owned(),
                                    body: format!("{}\n\n{}", tr(lang, "agent.approval.confirm_body"), id),
                                    confirm_label: tr(lang, "agent.approval.confirm_action").to_owned(),
                                    cancel_label: tr(lang, "common.cancel").to_owned(),
                                    danger: false,
                                    born: std::time::Instant::now(),
                                    action: ConfirmAction::ApproveModelEvidence(id.clone()),
                                });
                            }
                        } else if button(ui, theme, tr(lang, "agent.approval.open_evidence"), ButtonKind::Ghost) {
                            app.select_evidence(ir.evidence.iter().position(|e| e.id == id).unwrap_or(0));
                            app.page = Page::Evidence;
                            app.evidence_tab = crate::app::navigation::EvidenceTab::Evidence;
                        }
                    });
                });
                ui.add_space(5.0);
            }
        }
        ui.add_space(4.0);
        hline(ui, theme);
        ui.add_space(6.0);
        ui.add(egui::Label::new(RichText::new(tr(lang, "agent.approval.signed_only")).color(p.muted).size(10.8)).wrap());
        let approved_count = ir.evidence.iter().filter(|e| matches!(e.trust_domain, TrustDomain::ModelInferred) && app.approved_model_evidence.contains(&e.id)).count();
        if approved_count > 0 {
            let log = crate::services::evidence_service::advisory_approval_log_path(&app.data_dir);
            ui.add(egui::Label::new(RichText::new(format!("{}: {}", tr(lang, "agent.approval.logged"), log.display())).monospace().color(p.muted).size(10.2)).wrap());
        }
        ui.add_space(4.0);
        let conflicts = ir.claims.iter().filter(|c| matches!(c.state, studio_core::ir::ClaimState::Contradicted)).count();
        ui.horizontal(|ui| {
            badge(ui, theme, &format!("{} {}", conflicts, tr(lang, "status.contradicted")), if conflicts > 0 { Status::Contradicted } else { Status::Unknown });
            ui.add(egui::Label::new(RichText::new(tr(lang, "agent.approval.conflict_note")).color(p.muted).size(11.0)).wrap());
        });
    });
}

fn assistant_panel(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            section_title(ui, theme, tr(lang, "pipeline.assistant"), "");
            badge(ui, theme, tr(lang, "agent.assistant.local_only"), if app.model_status.reachable { Status::Confirmed } else { Status::Pending });
            badge(ui, theme, tr(lang, "agent.assistant.offline_default"), Status::Detected);
            if app.chat_active { badge(ui, theme, tr(lang, "status.running"), Status::Running); }
        });
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(tr(lang, "agent.assistant.desc")).color(p.muted).size(11.5)).wrap());
        ui.add_space(6.0);
        if app.chat_log.is_empty() {
            ui.label(RichText::new(tr(lang, "agent.assistant.empty")).color(p.muted).size(11.5));
        } else {
            let log = app.chat_log.clone();
            ScrollArea::vertical().id_salt("agent_chat_log").max_height(170.0).auto_shrink([false, false]).show(ui, |ui| {
                for (role, msg) in log.iter().rev().take(8).collect::<Vec<_>>().into_iter().rev() {
                    let is_user = role == "user";
                    Frame::none().fill(if is_user { p.selected } else { p.elevated }).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(8.0)).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.label(RichText::new(if is_user { tr(lang, "agent.chat.you") } else { tr(lang, "agent.chat.assistant") }).color(if is_user { p.accent } else { p.success }).size(10.8).strong());
                        ui.add(egui::Label::new(RichText::new(truncate_chars(msg, 900)).color(p.text).size(11.8)).wrap());
                    });
                    ui.add_space(4.0);
                }
            });
        }
        ui.add_space(6.0);
        let row_w = ui.available_width();
        ui.horizontal(|ui| {
            let resp = super::text_input(ui, theme, "agent_chat_input", &mut app.chat_input, tr(lang, "agent.chat.hint"), (row_w - 92.0).max(160.0));
            let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let send = button_enabled(ui, theme, tr(lang, "agent.chat.send"), ButtonKind::Primary, !app.chat_active && !app.chat_input.trim().is_empty()) || (enter && !app.chat_active && !app.chat_input.trim().is_empty());
            if send { app.send_chat(); }
        });
        ui.add_space(4.0);
        caption(ui, theme, tr(lang, "agent.assistant.permissions"));
    });
}

use egui::{Layout, RichText, ScrollArea, Sense, Ui, Vec2};
use studio_core::ir::AnalysisIR;

use crate::app::app::StudioApp;
use crate::app::app_state::ToastTone;
use crate::app::navigation::Page;
use crate::design_system::components::{badge, button, card, data_table_row, empty_state, hline, metric_card, section_title, tag, trust_tag, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::services::analysis_service::{file_name_of, truncate_chars};
use crate::themes::Theme;

pub fn show(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ScrollArea::vertical().id_salt("home_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(tr(lang, "page.home.eyebrow")).color(p.muted).size(11.0).strong());
                ui.add_space(1.0);
                ui.label(RichText::new(tr(lang, "page.home.title")).color(p.text).font(typography::page_title()).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(tr(lang, "page.home.subtitle")).color(p.muted).size(12.5));
            });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "home.open_runtime"), ButtonKind::Ghost) { app.page = Page::Runtime; }
                if button(ui, theme, tr(lang, "home.open_evidence"), ButtonKind::Ghost) { app.page = Page::Evidence; }
                if button(ui, theme, tr(lang, "home.open_workbench"), ButtonKind::Secondary) { app.page = Page::Workbench; }
            });
        });
        ui.add_space(12.0);

        // Sample intake card (high-frequency action)
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "home.intake.title"), tr(lang, "home.intake.subtitle"));
            ui.add_space(6.0);
            let width = ui.available_width();
            let input_w = (width - 250.0).clamp(160.0, 620.0);
            ui.horizontal(|ui| {
                let resp = super::text_input(ui, theme, "home_path_input", &mut app.path_input, tr(lang, "dash.path_hint"), input_w);
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if button(ui, theme, tr(lang, "dash.browse_local"), ButtonKind::Secondary) {
                    app.import_local_file();
                }
                if button(ui, theme, tr(lang, "dash.run_static"), ButtonKind::Primary) || enter {
                    if app.path_input.trim().is_empty() { app.import_local_file(); }
                    else { let path = app.path_input.clone(); app.analyze_path(&path); }
                }
            });
            ui.add_space(5.0);
            ui.horizontal_wrapped(|ui| {
                tag(ui, theme, tr(lang, "drop.badge"));
                ui.label(RichText::new(tr(lang, "drop.hint")).color(p.muted).size(11.5));
            });
        });
        ui.add_space(10.0);

        // Overview metric cards
        let evidence_total = ir.map(|i| i.evidence.len()).unwrap_or(0);
        let confirmed = ir.map(|i| i.claims.iter().filter(|c| matches!(c.state, studio_core::ir::ClaimState::Confirmed)).count()).unwrap_or(0);
        let detected = ir.map(|i| i.claims.iter().filter(|c| matches!(c.state, studio_core::ir::ClaimState::Detected | studio_core::ir::ClaimState::Observed)).count()).unwrap_or(0);
        let unknowns = ir.map(|i| i.unknowns.len()).unwrap_or(0);
        let conflicts = ir.map(|i| i.claims.iter().filter(|c| matches!(c.state, studio_core::ir::ClaimState::Contradicted)).count()).unwrap_or(0);
        let guest_ready = app.vm_probe.ready && crate::app::app::whpx_available(&app.vm_probe);
        let cards: Vec<(String, String, String, Option<Status>)> = vec![
            (tr(lang, "home.kpi.cases").to_owned(), app.history.len().to_string(), tr(lang, "home.kpi.cases_hint").to_owned(), None),
            (tr(lang, "home.kpi.evidence").to_owned(), evidence_total.to_string(), tr(lang, "home.kpi.evidence_hint").to_owned(), None),
            (tr(lang, "home.kpi.claims").to_owned(), format!("{} / {}", confirmed, detected), tr(lang, "home.kpi.claims_hint").to_owned(), Some(Status::Confirmed)),
            (tr(lang, "home.kpi.unknowns").to_owned(), unknowns.to_string(), if conflicts > 0 { format!("{} · {} {}", tr(lang, "status.contradicted"), conflicts, tr(lang, "home.kpi.conflicts_suffix")) } else { tr(lang, "home.kpi.unknowns_hint").to_owned() }, if unknowns > 0 { Some(Status::Pending) } else { Some(Status::Confirmed) }),
            (tr(lang, "home.kpi.runtime").to_owned(), if guest_ready { tr(lang, "status.ready").to_owned() } else { tr(lang, "home.kpi.fail_closed").to_owned() }, tr(lang, "home.kpi.runtime_hint").to_owned(), Some(if guest_ready { Status::Confirmed } else { Status::Pending })),
        ];
        let gap = 8.0;
        let n = cards.len() as f32;
        let card_w = ((ui.available_width() - gap * (n - 1.0) - 2.0) / n).floor().max(142.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(gap, gap);
            for (label, value, hint, st) in &cards {
                ui.allocate_ui_with_layout(Vec2::new(card_w, 92.0), Layout::top_down(egui::Align::Min), |ui| {
                    metric_card(ui, theme, label, value, hint, *st);
                });
            }
        });
        ui.add_space(12.0);

        // Recent cases + next actions / environment
        let wide = ui.available_width() >= 760.0;
        if wide {
            ui.columns(2, |cols| {
                recent_cases_panel(app, &mut cols[0], theme);
                next_actions_panel(app, &mut cols[1], ir, theme);
            });
        } else {
            recent_cases_panel(app, ui, theme);
            ui.add_space(10.0);
            next_actions_panel(app, ui, ir, theme);
        }
        ui.add_space(12.0);

        recent_evidence_panel(app, ui, ir, theme);
        ui.add_space(12.0);

        if let Some(rep) = app.guest_sample.clone() {
            guest_capture_panel(app, ui, &rep, theme);
            ui.add_space(12.0);
        }

        if ir.is_none() {
            card(theme).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                empty_state(ui, theme, tr(lang, "dash.no_sample"), tr(lang, "dash.no_sample_desc"), Some(tr(lang, "dash.browse_local")));
            });
        }
    });
}

fn recent_cases_panel(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            section_title(ui, theme, tr(lang, "home.recent_cases"), "");
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                tag(ui, theme, &format!("{} {}", app.history.len(), tr(lang, "dash.sessions")));
            });
        });
        ui.add_space(6.0);
        if app.history.is_empty() {
            ui.label(RichText::new(tr(lang, "home.no_cases")).color(p.muted).size(12.0));
            return;
        }
        let cases: Vec<(usize, String, String, String, usize, usize, String)> = app.history.iter().enumerate().map(|(i, ir)| {
            let name = file_name_of(&ir.sample.target);
            let fmt = ir.sample.format.to_uppercase();
            let aid = ir.analysis_id.clone();
            let claims = ir.claims.len();
            let ev = ir.evidence.len();
            let date = ir.environment.created_at.get(0..16).unwrap_or("").replace('T', " ");
            (i, name, fmt, aid, claims, ev, date)
        }).collect();
        let mut switch: Option<usize> = None;
        let mut open_workbench = false;
        ScrollArea::vertical().id_salt("home_cases").max_height(196.0).show(ui, |ui| {
            for (i, name, fmt, aid, claims, ev, date) in cases.iter().rev().take(8) {
                let selected = app.current == Some(*i);
                let mut copy_id = false;
                let resp = data_table_row(ui, theme, selected, 0.0, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(name).color(p.text).size(12.5).strong());
                                tag(ui, theme, fmt);
                                if selected { badge(ui, theme, tr(lang, "home.current"), Status::Detected); }
                            });
                            ui.label(RichText::new(format!("{} · {} claims · {} evidence · {}", truncate_chars(aid, 26), claims, ev, date)).color(p.muted).size(10.8).monospace());
                        });
                        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                            if button(ui, theme, tr(lang, "home.open_short"), ButtonKind::Ghost) { open_workbench = true; }
                        });
                    });
                });
                if resp.clicked() { switch = Some(*i); }
                resp.context_menu(|ui| {
                    if ui.button(tr(lang, "common.copy_analysis_id")).clicked() {
                        copy_id = true;
                        ui.close_menu();
                    }
                    if ui.button(tr(lang, "home.open_workbench")).clicked() {
                        open_workbench = true;
                        ui.close_menu();
                    }
                });
                if copy_id {
                    ui.ctx().copy_text(aid.clone());
                    app.toast(tr(lang, "common.copied"), ToastTone::Info);
                }
            }
        });
        if let Some(i) = switch {
            app.switch_case(i);
            app.toast(format!("{} {}", tr(lang, "home.switched_case"), cases[i].1), ToastTone::Info);
        }
        if open_workbench {
            app.page = Page::Workbench;
        }
    });
}

fn next_actions_panel(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, theme, tr(lang, "home.next_actions"), "");
        ui.add_space(6.0);
        let mut suggestions: Vec<String> = Vec::new();
        if let Some(ir) = ir {
            if !ir.unknowns.is_empty() { suggestions.push(format!("{}: {} · {}", tr(lang, "home.next.review_unknowns"), ir.unknowns.len(), truncate_chars(&ir.unknowns[0].question, 64))); }
            if !ir.claims.iter().any(|c| matches!(c.state, studio_core::ir::ClaimState::Confirmed)) { suggestions.push(tr(lang, "home.next.confirm_dynamic").to_owned()); }
            if !app.model_status.reachable { suggestions.push(tr(lang, "home.next.configure_model").to_owned()); }
            if !(app.vm_probe.ready && crate::app::app::whpx_available(&app.vm_probe)) { suggestions.push(tr(lang, "home.next.check_runtime").to_owned()); }
            if !ir.evidence.iter().any(|e| matches!(e.trust_domain, studio_core::ir::TrustDomain::GuestObserved)) { suggestions.push(tr(lang, "home.next.capture_guest").to_owned()); }
        } else {
            suggestions.push(tr(lang, "home.next.import_sample").to_owned());
            suggestions.push(tr(lang, "home.next.open_settings").to_owned());
        }
        for s in suggestions.iter().take(4) {
            ui.horizontal_top(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::new(12.0, 18.0), Sense::hover());
                ui.painter().circle_filled(egui::Pos2::new(r.center().x, r.top() + 8.0), 2.2, p.accent);
                ui.add(egui::Label::new(RichText::new(s).color(p.text).size(12.0)).wrap());
            });
            ui.add_space(2.0);
        }
        ui.add_space(8.0);
        hline(ui, theme);
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if button(ui, theme, tr(lang, "home.open_evidence"), ButtonKind::Secondary) { app.page = Page::Evidence; }
            if button(ui, theme, tr(lang, "home.open_agent"), ButtonKind::Ghost) { app.page = Page::Agent; }
            if button(ui, theme, tr(lang, "nav.settings"), ButtonKind::Ghost) { app.page = Page::Settings; }
        });
        ui.add_space(8.0);
        ui.label(RichText::new(tr(lang, "home.environment")).color(p.muted).size(11.5).strong());
        ui.add_space(4.0);
        let rows = [
            (tr(lang, "home.env.qemu"), if app.vm_probe.qemu_available { tr(lang, "status.ready") } else { tr(lang, "status.missing") }, app.vm_probe.qemu_available),
            (tr(lang, "home.env.guest"), if app.vm_probe.guest_image_ready { tr(lang, "status.ready") } else { tr(lang, "status.missing") }, app.vm_probe.guest_image_ready),
            (tr(lang, "home.env.whpx"), if crate::app::app::whpx_available(&app.vm_probe) { tr(lang, "status.ready") } else { tr(lang, "status.unavailable") }, crate::app::app::whpx_available(&app.vm_probe)),
            (tr(lang, "home.env.model"), if app.model_status.reachable { tr(lang, "top.model_online") } else { tr(lang, "top.model_offline") }, app.model_status.reachable),
        ];
        for (k, v, ok) in rows {
            ui.horizontal(|ui| {
                crate::design_system::components::dot(ui, if ok { p.success } else { p.warning });
                ui.label(RichText::new(k).color(p.muted).size(11.5));
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(v).color(if ok { p.success } else { p.warning }).size(11.5));
                });
            });
        }
    });
}

fn recent_evidence_panel(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            section_title(ui, theme, tr(lang, "home.recent_evidence"), "");
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "home.view_all_evidence"), ButtonKind::Ghost) { app.page = Page::Evidence; }
            });
        });
        ui.add_space(6.0);
        let Some(ir) = ir else {
            ui.label(RichText::new(tr(lang, "home.no_evidence")).color(p.muted).size(12.0));
            return;
        };
        if ir.evidence.is_empty() {
            empty_state(ui, theme, tr(lang, "home.no_evidence_title"), tr(lang, "home.no_evidence"), None);
            return;
        }
        let evs: Vec<(usize, String, String, String, studio_core::ir::TrustDomain)> = ir.evidence.iter().enumerate().rev().take(5).map(|(i, e)| (i, e.kind.clone(), e.title.clone(), e.summary.clone(), e.trust_domain.clone())).collect();
        let mut open_evidence: Option<usize> = None;
        for (i, kind, title, summary, domain) in evs {
            let resp = data_table_row(ui, theme, false, 0.0, |ui| {
                ui.horizontal(|ui| {
                    tag(ui, theme, &kind);
                    trust_tag(ui, theme, &domain, lang);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&title).color(p.text).size(12.2).strong());
                        ui.label(RichText::new(truncate_chars(&summary, 120)).color(p.muted).size(11.0));
                    });
                });
            });
            if resp.clicked() { open_evidence = Some(i); }
            ui.add_space(4.0);
        }
        if let Some(i) = open_evidence {
            app.select_evidence(i);
            app.page = Page::Evidence;
            app.evidence_tab = crate::app::navigation::EvidenceTab::Evidence;
        }
    });
}

fn guest_capture_panel(app: &mut StudioApp, ui: &mut Ui, rep: &serde_json::Value, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            section_title(ui, theme, tr(lang, "dash.guest_sample"), "");
            let status = rep.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
            badge(ui, theme, if status == "captured" { tr(lang, "status.confirmed") } else { tr(lang, "status.pending") }, if status == "captured" { Status::Confirmed } else { Status::Pending });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "dash.open_render"), ButtonKind::Ghost) { app.page = Page::Runtime; }
            });
        });
        ui.add_space(6.0);
        let tex = app.ensure_guest_sample_tex(ui.ctx());
        let sample_file = rep.get("sampleFile").and_then(|v| v.as_str()).unwrap_or("sample");
        let launched_name = rep.get("launchedName").and_then(|v| v.as_str()).unwrap_or("-");
        let launched_pid = rep.get("launchedPid").and_then(|v| v.as_u64()).map(|v| v.to_string()).unwrap_or_else(|| "?".into());
        let capture = rep.get("capture").cloned().unwrap_or(serde_json::Value::Null);
        ui.horizontal_top(|ui| {
            if let Some(id) = tex {
                let cw = capture.get("width").and_then(|v| v.as_u64()).unwrap_or(16).max(1) as f32;
                let ch = capture.get("height").and_then(|v| v.as_u64()).unwrap_or(10).max(1) as f32;
                let tw = 280.0f32;
                let th = (tw * ch / cw).clamp(120.0, 220.0);
                ui.add(egui::Image::new(egui::load::SizedTexture::new(id, Vec2::new(tw, th))));
                ui.add_space(12.0);
            }
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("{} · {} · pid {}", sample_file, launched_name, launched_pid)).color(p.text).size(12.2).strong());
                if !capture.is_null() {
                    ui.label(RichText::new(format!("{} {}×{} · {} bytes · sha256 {}…", capture.get("format").and_then(|v| v.as_str()).unwrap_or("?"), capture.get("width").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("height").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0), truncate_chars(capture.get("sha256").and_then(|v| v.as_str()).unwrap_or(""), 16))).color(p.muted).size(11.0).monospace());
                }
                ui.label(RichText::new(tr(lang, "home.guest_capture_note")).color(p.muted).size(11.5));
            });
        });
    });
}

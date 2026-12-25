//! Settings — language, theme, density, paths, read-only environment probes, models/tools and safety boundaries.

use std::path::Path;

use egui::{Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui, Vec2};
use studio_core::model_deploy::{deploy_models, find_models_dir, scan_model_candidates};

use crate::app::app::{whpx_available, StudioApp};
use crate::app::app_state::ToastTone;
use crate::design_system::components::{badge, button, caption, card, dot, hline, kv_row, section_title, tag, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::{tr, Lang};
use crate::services::runtime_service::maybe_autostart_llama;
use crate::settings::{CheckState, GuestTransportPref, ThemeDensity, ThemeMode, UiPreferences};
use crate::themes::Theme;

pub fn show(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let ctx = ui.ctx().clone();
    let p = theme.palette;
    let lang = app.lang;
    let mut lang_clicked: Option<Lang> = None;
    let mut theme_clicked: Option<ThemeMode> = None;
    let mut density_clicked: Option<ThemeDensity> = None;
    let mut transport_clicked: Option<GuestTransportPref> = None;
    let mut changed = false;
    let mut refresh_clicked = false;
    let mut save_clicked = false;
    let mut reset_layout = false;

    let data_dir = app.data_dir.clone();
    let vm_whpx = app.vm_probe.whpx_acceleration.clone();
    let vm_whpx_ok = whpx_available(&app.vm_probe);
    let vm_qemu_available = app.vm_probe.qemu_available;
    let vm_qemu_path = app.vm_probe.qemu_path.clone().unwrap_or_default();
    let vm_guest_ready = app.vm_probe.guest_image_ready;
    let vm_guest_source = app.vm_probe.guest_image_source.clone().unwrap_or_default();
    let guest_status = app.guest_status.clone();
    let profile_network = app.profile.network.clone();
    let profile_mounts = app.profile.host_mounts.clone();
    let config_path = UiPreferences::config_path(&data_dir).display().to_string();

    ScrollArea::vertical().id_salt("settings_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("S · {}", tr(lang, "page.settings.eyebrow"))).color(p.muted).size(11.0).strong());
                ui.add_space(1.0);
                ui.label(RichText::new(tr(lang, "settings.title")).color(p.text).font(typography::page_title()).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(tr(lang, "settings.desc")).color(p.muted).size(12.5));
            });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "settings.save_apply"), ButtonKind::Primary) { save_clicked = true; }
            });
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            tag(ui, theme, tr(lang, "settings.badge.config"));
            tag(ui, theme, tr(lang, "settings.badge.readonly"));
            ui.label(RichText::new(&config_path).color(p.muted).size(10.5).monospace());
        });
        ui.add_space(10.0);

        // 1) General: language, theme, density, report dir
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "settings.general.title"), tr(lang, "settings.general.desc"));
            ui.add_space(8.0);
            ui.label(RichText::new(tr(lang, "settings.language.label")).color(p.text).size(12.3).strong());
            ui.horizontal(|ui| {
                if super::choice_button(ui, theme, Lang::Zh.display_name(), app.prefs.language == Lang::Zh) { lang_clicked = Some(Lang::Zh); }
                if super::choice_button(ui, theme, Lang::En.display_name(), app.prefs.language == Lang::En) { lang_clicked = Some(Lang::En); }
            });
            caption(ui, theme, tr(lang, "settings.language.hint"));
            ui.add_space(6.0);
            hline(ui, theme);
            ui.add_space(6.0);

            ui.label(RichText::new(tr(lang, "settings.theme.label")).color(p.text).size(12.3).strong());
            ui.horizontal(|ui| {
                if super::choice_button(ui, theme, tr(lang, "settings.theme.dark"), app.prefs.theme == ThemeMode::Dark) { theme_clicked = Some(ThemeMode::Dark); }
                if super::choice_button(ui, theme, tr(lang, "settings.theme.light"), app.prefs.theme == ThemeMode::Light) { theme_clicked = Some(ThemeMode::Light); }
            });
            caption(ui, theme, tr(lang, "settings.theme.hint"));
            ui.add_space(6.0);
            hline(ui, theme);
            ui.add_space(6.0);

            ui.label(RichText::new(tr(lang, "settings.density.label")).color(p.text).size(12.3).strong());
            ui.horizontal(|ui| {
                if super::choice_button(ui, theme, ThemeDensity::Comfortable.label(lang), app.prefs.density == ThemeDensity::Comfortable) { density_clicked = Some(ThemeDensity::Comfortable); }
                if super::choice_button(ui, theme, ThemeDensity::Compact.label(lang), app.prefs.density == ThemeDensity::Compact) { density_clicked = Some(ThemeDensity::Compact); }
            });
            caption(ui, theme, tr(lang, "settings.density.hint"));
            ui.add_space(6.0);
            hline(ui, theme);
            ui.add_space(6.0);

            let report_effective = app.prefs.effective_report_dir(&data_dir);
            let (report_st, report_label) = if app.prefs.report_dir.trim().is_empty() {
                (Status::Unknown, tr(lang, "settings.status.configured"))
            } else if report_effective.is_dir() {
                (Status::Confirmed, tr(lang, "settings.status.exists"))
            } else {
                (Status::Pending, tr(lang, "settings.status.not_found"))
            };
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "settings.report_dir.label")).color(p.text).size(12.3).strong());
                badge(ui, theme, report_label, report_st);
            });
            let w = ui.available_width();
            let resp = super::text_input(ui, theme, "settings_report_dir", &mut app.prefs.report_dir, &data_dir.join("reports").display().to_string(), w);
            if resp.changed() { changed = true; }
            caption(ui, theme, tr(lang, "settings.report_dir.hint"));
            caption(ui, theme, &format!("{}: {}", tr(lang, "settings.effective"), report_effective.display()));
        });
        ui.add_space(10.0);

        // 2) Guest & QEMU
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "settings.guest.title"), tr(lang, "settings.guest.desc"));
            ui.add_space(8.0);

            let qemu_configured = app.prefs.qemu_path.trim().to_string();
            let qemu_effective = if !qemu_configured.is_empty() { qemu_configured.clone() } else { vm_qemu_path.clone() };
            let (qemu_st, qemu_label) = if !qemu_configured.is_empty() {
                if Path::new(&qemu_configured).is_file() { (Status::Confirmed, tr(lang, "settings.status.exists")) } else { (Status::Failed, tr(lang, "settings.status.not_found")) }
            } else if vm_qemu_available { (Status::Confirmed, tr(lang, "status.ready")) } else { (Status::Pending, tr(lang, "settings.status.not_found")) };
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "settings.qemu.label")).color(p.text).size(12.3).strong());
                badge(ui, theme, qemu_label, qemu_st);
            });
            let w = ui.available_width();
            let resp = super::text_input(ui, theme, "settings_qemu_path", &mut app.prefs.qemu_path, "auto-detect (OMNI_QEMU_PATH)", w);
            if resp.changed() { changed = true; }
            caption(ui, theme, tr(lang, "settings.qemu.hint"));
            caption(ui, theme, &format!("{}: {}", tr(lang, "settings.effective"), if qemu_effective.is_empty() { "-" } else { qemu_effective.as_str() }));
            ui.add_space(6.0);

            let image_configured = app.prefs.guest_image_path.trim().to_string();
            let image_effective = if !image_configured.is_empty() { image_configured.clone() } else { vm_guest_source.clone() };
            let (image_st, image_label) = if !image_configured.is_empty() {
                if Path::new(&image_configured).is_file() { (Status::Confirmed, tr(lang, "settings.status.exists")) } else { (Status::Failed, tr(lang, "settings.status.not_found")) }
            } else if vm_guest_ready { (Status::Confirmed, tr(lang, "status.ready")) } else { (Status::Pending, tr(lang, "settings.status.not_found")) };
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "settings.image.label")).color(p.text).size(12.3).strong());
                badge(ui, theme, image_label, image_st);
            });
            let w = ui.available_width();
            let resp = super::text_input(ui, theme, "settings_guest_image", &mut app.prefs.guest_image_path, "auto-detect (OMNI_QEMU_IMAGE)", w);
            if resp.changed() { changed = true; }
            caption(ui, theme, tr(lang, "settings.image.hint"));
            caption(ui, theme, &format!("{}: {}", tr(lang, "settings.effective"), if image_effective.is_empty() { "-" } else { image_effective.as_str() }));
            ui.add_space(6.0);
            hline(ui, theme);
            ui.add_space(6.0);

            ui.label(RichText::new(tr(lang, "settings.transport.label")).color(p.text).size(12.3).strong());
            ui.horizontal(|ui| {
                if super::choice_button(ui, theme, GuestTransportPref::VirtioSerial.label(lang), app.prefs.guest_transport == GuestTransportPref::VirtioSerial) { transport_clicked = Some(GuestTransportPref::VirtioSerial); }
                if super::choice_button(ui, theme, GuestTransportPref::Com2.label(lang), app.prefs.guest_transport == GuestTransportPref::Com2) { transport_clicked = Some(GuestTransportPref::Com2); }
                tag(ui, theme, app.prefs.guest_transport.code());
            });
            caption(ui, theme, tr(lang, "settings.transport.hint"));
            ui.add_space(6.0);
            hline(ui, theme);
            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "settings.probe.title")).color(p.text).size(12.6).strong());
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if button(ui, theme, tr(lang, "settings.probe.refresh"), ButtonKind::Secondary) { refresh_clicked = true; }
                });
            });
            ui.add_space(4.0);
            let (whpx_st, whpx_lbl) = if vm_whpx_ok { (Status::Confirmed, tr(lang, "settings.status.ok")) } else { (Status::Pending, tr(lang, "settings.status.unavailable")) };
            settings_status_row(ui, theme, tr(lang, "settings.probe.whpx"), whpx_lbl, whpx_st, &vm_whpx, tr(lang, "settings.probe.live"));
            let (vio_st, vio_lbl) = check_state_badge(guest_status.vioserial.state, lang);
            let vio_detail = if guest_status.vioserial.detail.is_empty() { tr(lang, "settings.probe.unknown") } else { guest_status.vioserial.detail.as_str() };
            settings_status_row(ui, theme, tr(lang, "settings.probe.vioserial"), vio_lbl, vio_st, vio_detail, tr(lang, "settings.probe.guest_evidence"));
            let (task_st, task_lbl) = check_state_badge(guest_status.scheduled_task.state, lang);
            let task_detail = if guest_status.scheduled_task.detail.is_empty() { tr(lang, "settings.probe.unknown") } else { guest_status.scheduled_task.detail.as_str() };
            settings_status_row(ui, theme, tr(lang, "settings.probe.task"), task_lbl, task_st, task_detail, tr(lang, "settings.probe.guest_evidence"));
            if let Some(ep) = &guest_status.evidence_path {
                caption(ui, theme, &format!("{}: {}", tr(lang, "settings.probe.evidence_source"), crate::services::analysis_service::truncate_chars(ep, 90)));
            }
            if let Some(sha) = &guest_status.image_sha256 {
                caption(ui, theme, &format!("guest image SHA-256: {} · evidence@{}", crate::services::analysis_service::truncate_chars(sha, 24), guest_status.generated_at.as_deref().unwrap_or("?")));
            }
        });
        ui.add_space(10.0);

        // 3) Models & Tools
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "settings.models.title"), tr(lang, "settings.models.desc"));
            ui.add_space(8.0);
            let profiles_effective = app.prefs.effective_model_profiles_path(&data_dir);
            let (prof_st, prof_label) = if profiles_effective.is_file() { (Status::Confirmed, tr(lang, "settings.status.exists")) } else { (Status::Pending, tr(lang, "settings.status.not_found")) };
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "settings.model_profiles.label")).color(p.text).size(12.3).strong());
                badge(ui, theme, prof_label, prof_st);
            });
            let w = ui.available_width();
            let r = super::text_input(ui, theme, "settings_model_profiles", &mut app.prefs.model_profiles_path, &profiles_effective.display().to_string(), w);
            if r.changed() { changed = true; }
            caption(ui, theme, tr(lang, "settings.model_profiles.hint"));
            caption(ui, theme, &format!("{}: {}", tr(lang, "settings.effective"), profiles_effective.display()));
            ui.add_space(6.0);
            let ghidra_effective = app.prefs.ghidra_home.trim().to_string();
            let (gh_st, gh_label) = if ghidra_effective.is_empty() { (Status::Unknown, tr(lang, "settings.status.unknown")) } else if Path::new(&ghidra_effective).exists() { (Status::Confirmed, tr(lang, "settings.status.exists")) } else { (Status::Failed, tr(lang, "settings.status.not_found")) };
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr(lang, "settings.ghidra.label")).color(p.text).size(12.3).strong());
                badge(ui, theme, gh_label, gh_st);
            });
            let w = ui.available_width();
            let r = super::text_input(ui, theme, "settings_ghidra_home", &mut app.prefs.ghidra_home, "auto-detect (OMNI_GHIDRA_HOME / GHIDRA_HOME)", w);
            if r.changed() { changed = true; }
            caption(ui, theme, tr(lang, "settings.ghidra.hint"));
            ui.add_space(6.0);
            hline(ui, theme);
            ui.add_space(6.0);
            let resp = ui.add(egui::Checkbox::new(&mut app.prefs.no_web, RichText::new(tr(lang, "settings.no_web.label")).color(p.text).size(12.4).strong()));
            if resp.changed() { changed = true; }
            caption(ui, theme, tr(lang, "settings.no_web.hint"));
        });
        ui.add_space(10.0);

        // 4) Workspace layout
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "settings.layout.title"), tr(lang, "settings.layout.desc"));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                tag(ui, theme, &format!("nav={} px", if app.prefs.layout.left_nav_collapsed { 56 } else { 220 }));
                tag(ui, theme, &format!("inspector={} px", app.prefs.layout.inspector_width.round() as i32));
                tag(ui, theme, &format!("bottom={} px", app.prefs.layout.bottom_panel_height.round() as i32));
                tag(ui, theme, if app.prefs.layout.bottom_panel_visible { "bottom=visible" } else { "bottom=hidden" });
            });
            ui.add_space(6.0);
            if button(ui, theme, tr(lang, "settings.layout.reset"), ButtonKind::Secondary) { reset_layout = true; }
        });
        ui.add_space(10.0);

        // 5) Safety
        Frame::none().fill(p.warning_soft).stroke(Stroke::new(1.0_f32, p.warning)).rounding(egui::Rounding::same(8.0)).inner_margin(Margin::same(14.0)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "settings.safety.title"), "");
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                badge(ui, theme, tr(lang, "settings.safety.badge.guest_default"), Status::Confirmed);
                badge(ui, theme, tr(lang, "settings.safety.badge.host_disabled"), Status::Contradicted);
                tag(ui, theme, "NETWORK=NONE");
                tag(ui, theme, "HOST MOUNTS=NONE");
            });
            ui.add_space(6.0);
            ui.label(RichText::new(tr(lang, "settings.safety.guest_title")).color(p.text).size(13.5).strong());
            ui.add(egui::Label::new(RichText::new(tr(lang, "settings.safety.guest_desc")).color(p.text).size(11.8)).wrap());
            ui.add_space(6.0);
            ui.label(RichText::new(tr(lang, "settings.safety.legacy_title")).color(p.text).size(13.5).strong());
            ui.add(egui::Label::new(RichText::new(tr(lang, "settings.safety.legacy_desc")).color(p.muted).size(11.8)).wrap());
            ui.add_space(8.0);
            Frame::none().fill(p.surface).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                kv_row(ui, theme, tr(lang, "settings.safety.fact.network"), &profile_network, false);
                kv_row(ui, theme, tr(lang, "settings.safety.fact.mounts"), &profile_mounts, false);
                kv_row(ui, theme, tr(lang, "settings.safety.fact.hostlocal"), tr(lang, "settings.safety.fact.hostlocal_value"), false);
            });
        });
    });

    if let Some(l) = lang_clicked {
        app.set_language(&ctx, l);
        app.toast(tr(app.lang, "settings.saved"), ToastTone::Success);
    }
    if let Some(t) = theme_clicked {
        app.set_theme(&ctx, t);
    }
    if let Some(d) = density_clicked {
        if app.prefs.density != d {
            app.prefs.density = d;
            app.save_prefs();
            app.apply_current_theme(&ctx);
            app.status = tr(app.lang, "settings.saved").to_string();
            app.toast(tr(app.lang, "settings.saved"), ToastTone::Success);
            ctx.request_repaint();
        }
    }
    if let Some(t) = transport_clicked {
        if app.prefs.guest_transport != t {
            app.prefs.guest_transport = t;
            changed = true;
        }
    }
    if changed {
        app.apply_settings_and_probe();
        app.status = tr(app.lang, "settings.saved").to_string();
    }
    if refresh_clicked {
        app.refresh_runtime();
        app.status = tr(app.lang, "runtime.refreshed").to_string();
        app.toast(tr(app.lang, "runtime.refreshed"), ToastTone::Success);
    }
    if reset_layout {
        app.reset_layout();
        app.toast(tr(app.lang, "settings.layout.reset_done"), ToastTone::Success);
    }
    if save_clicked {
        app.prefs.language = app.lang;
        app.prefs.apply_to_env();
        app.save_prefs();
        app.refresh_runtime();
        app.status = tr(app.lang, "settings.saved").to_string();
        app.toast(tr(app.lang, "settings.saved"), ToastTone::Success);
        ctx.request_repaint();
    }
}

fn check_state_badge(state: CheckState, lang: Lang) -> (Status, &'static str) {
    match state {
        CheckState::Ok => (Status::Confirmed, tr(lang, "settings.status.ok")),
        CheckState::Warn => (Status::Pending, tr(lang, "settings.status.unknown")),
        CheckState::Missing => (Status::Failed, tr(lang, "settings.status.not_found")),
        CheckState::Unknown => (Status::Unknown, tr(lang, "settings.status.unknown")),
    }
}

fn settings_status_row(ui: &mut Ui, theme: &Theme, label: &str, badge_label: &str, badge_st: Status, detail: &str, basis: &str) {
    let p = theme.palette;
    Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(5.0)).inner_margin(Margin::same(8.0)).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal_wrapped(|ui| {
            dot(ui, p.status_color(badge_st));
            ui.label(RichText::new(label).color(p.text).size(12.2).strong());
            badge(ui, theme, badge_label, badge_st);
            tag(ui, theme, basis);
        });
        if !detail.is_empty() {
            ui.add(egui::Label::new(RichText::new(crate::services::analysis_service::truncate_chars(detail, 160)).color(p.muted).size(10.8).monospace()).wrap());
        }
    });
    ui.add_space(4.0);
}

/// First-run deployment gate for managed local GGUF models (no external API, no login).
pub fn deployment_gate(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ScrollArea::vertical().id_salt("deploy_gate_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.add_space(18.0);
        ui.vertical_centered(|ui| {
            ui.label(RichText::new("PRE-WORKSTATION DEPLOYMENT GATE").color(p.muted).size(11.0).strong());
            ui.add_space(2.0);
            ui.label(RichText::new("Model Selection & Isolation").color(p.text).font(typography::page_title()).strong());
            ui.add_space(2.0);
            ui.label(RichText::new("Select 1–2 local GGUF models to enter the workstation — no external API, no model login, offline by default.").color(p.muted).size(12.5));
        });
        ui.add_space(14.0);
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                badge(ui, theme, "LOCAL GGUF ONLY", Status::Confirmed);
                tag(ui, theme, "NO API / NO LOGIN");
                tag(ui, theme, "NO TELEMETRY");
                tag(ui, theme, "HOST PROBE TRANSIENT · ZEROIZED");
            });
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(tr(lang, "deploy.flow")).color(p.muted).size(11.8)).wrap());
        });
        ui.add_space(10.0);
        let candidates = app.deployment_candidates.clone();
        if candidates.is_empty() {
            ui.label(RichText::new("No GGUF models found in runtime/models. Place a GGUF model file in the managed models directory or set OMNI_MODELS_DIR, then restart.").color(p.warning).size(12.0));
        } else {
            let gap = 10.0;
            let card_w = ((ui.available_width() - gap) / 2.0).max(280.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(gap, gap);
                for c in &candidates {
                    let selected = app.deployment_selected.contains(&c.file_name);
                    ui.allocate_ui_with_layout(Vec2::new(card_w, 156.0), Layout::top_down(egui::Align::Min), |ui| {
                        let fill = if selected { p.selected } else { p.surface };
                        Frame::none().fill(fill).stroke(Stroke::new(if selected { 1.5_f32 } else { 1.0_f32 }, if selected { p.accent } else { p.border })).rounding(egui::Rounding::same(8.0)).inner_margin(Margin::same(12.0)).show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(crate::services::analysis_service::truncate_chars(&c.file_name, 36)).color(p.text).size(13.0).strong());
                                if c.recommended { badge(ui, theme, "RECOMMENDED", Status::Detected); }
                            });
                            ui.label(RichText::new(format!("{:.1} MB · quant {} · est. RAM {} MB", c.size_mb, c.quant_hint, c.ram_estimate_mb)).color(p.muted).size(10.8));
                            ui.horizontal_wrapped(|ui| {
                                badge(ui, theme, if c.gguf_magic { "GGUF MAGIC OK" } else { "INVALID GGUF" }, if c.gguf_magic { Status::Confirmed } else { Status::Failed });
                                badge(ui, theme, if c.compatible { "COMPATIBLE" } else { "RAM MARGIN LOW" }, if c.compatible { Status::Confirmed } else { Status::Pending });
                            });
                            ui.add_space(6.0);
                            if selected {
                                if button(ui, theme, "Selected — click to deselect", ButtonKind::Secondary) {
                                    app.deployment_selected.retain(|x| x != &c.file_name);
                                }
                            } else if button(ui, theme, "Select model", ButtonKind::Secondary) {
                                if app.deployment_selected.len() >= 2 { app.status = "Keep at most 2 models; deselect one first.".into(); }
                                else { app.deployment_selected.push(c.file_name.clone()); }
                            }
                        });
                    });
                }
            });
            ui.add_space(10.0);
            card(theme).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let n = app.deployment_selected.len();
                ui.horizontal(|ui| {
                    badge(ui, theme, &format!("SELECTED {}/2", n), if (1..=2).contains(&n) { Status::Confirmed } else { Status::Pending });
                    ui.label(RichText::new(format!("{} candidate model(s) in managed directory", candidates.len())).color(p.muted).size(11.5));
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        let can = (1..=2).contains(&n) && app.deployment_selected.iter().all(|k| candidates.iter().any(|c| c.file_name == *k && c.gguf_magic));
                        if button_enabled_danger(ui, theme, "Confirm · Delete Unselected · Enter Workstation", can) {
                            if let Some(md) = find_models_dir() {
                                match deploy_models(&app.data_dir, &md, &app.deployment_selected) {
                                    Ok(dep) => {
                                        app.deployment_gate = false;
                                        app.deployment_candidates = scan_model_candidates(&md);
                                        app.append_log(format!("Model deployment confirmed · kept {} model(s) [{}] · unselected deleted · host probe zeroized · no host profile persisted", dep.selected.len(), dep.selected.iter().map(|s| s.file_name.clone()).collect::<Vec<_>>().join(", ")));
                                        app.llama_child = maybe_autostart_llama(&app.data_dir);
                                        app.refresh_runtime();
                                    }
                                    Err(e) => { app.status = format!("Model deployment failed: {}", e); app.append_log(app.status.clone()); }
                                }
                            } else { app.status = "Managed models directory not found.".into(); }
                        }
                    });
                });
                ui.add_space(4.0);
                caption(ui, theme, "After confirmation: unselected GGUF files in the managed models directory are deleted; only 1–2 selected models remain; transient host-probe cache is zeroized (hostProfilePersisted=false).");
                if !app.status.is_empty() { ui.add_space(4.0); ui.label(RichText::new(&app.status).color(p.warning).size(11.2)); }
            });
        }
    });
}

fn button_enabled_danger(ui: &mut Ui, theme: &Theme, label: &str, enabled: bool) -> bool {
    crate::design_system::components::button_enabled(ui, theme, label, ButtonKind::Primary, enabled)
}


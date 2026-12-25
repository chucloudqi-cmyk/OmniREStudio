//! 05 Runtime Lab — guest environment status, isolation profile, capture controls and dangerous-action confirmation.

use egui::{Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui, Vec2};
use studio_core::ir::AnalysisIR;

use crate::app::app::{whpx_available, StudioApp};
use crate::app::app_state::{ConfirmAction, ConfirmDialog, ToastTone};
use crate::app::navigation::{BottomTab, Page};
use crate::design_system::components::{badge, button, button_enabled, caption, card, dot, hline, kv_row, section_title, tag, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::services::runtime_service::{build_guest_command, find_gguf_model, find_llama_server, GuestCaptureMode};
use crate::themes::Theme;

pub fn show(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ScrollArea::vertical().id_salt("runtime_page_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("05 · {}", tr(lang, "page.runtime.eyebrow"))).color(p.muted).size(11.0).strong());
                ui.add_space(1.0);
                ui.label(RichText::new(tr(lang, "runtime.title")).color(p.text).font(typography::page_title()).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(tr(lang, "runtime.desc")).color(p.muted).size(12.5));
            });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "nav.settings"), ButtonKind::Ghost) { app.page = Page::Settings; }
                if app.repair_active {
                    badge(ui, theme, tr(lang, "runtime.self_repair_running"), Status::Running);
                } else if button(ui, theme, tr(lang, "runtime.self_repair"), ButtonKind::Secondary) {
                    app.start_self_repair();
                }
                if button(ui, theme, tr(lang, "runtime.test_broker"), ButtonKind::Secondary) {
                    app.test_broker_failclosed();
                }
                if button(ui, theme, tr(lang, "runtime.refresh"), ButtonKind::Primary) {
                    app.refresh_runtime();
                    app.status = tr(lang, "runtime.refreshed").to_string();
                    app.toast(tr(lang, "runtime.refreshed"), ToastTone::Success);
                }
            });
        });
        if let Some(sum) = &app.repair_summary {
            ui.add_space(4.0);
            caption(ui, theme, &format!("Self-repair: {}", crate::services::analysis_service::truncate_chars(sum, 130)));
        }
        ui.add_space(10.0);

        // Top status cards
        let items: Vec<(String, String, String, Status)> = vec![
            (tr(lang, "runtime.env.qemu").to_owned(), if app.vm_probe.qemu_available { tr(lang, "status.ready").to_owned() } else { tr(lang, "status.missing").to_owned() }, app.vm_probe.qemu_path.as_deref().map(|p| crate::services::analysis_service::truncate_chars(p, 44)).unwrap_or_default(), if app.vm_probe.qemu_available { Status::Confirmed } else { Status::Failed }),
            (tr(lang, "runtime.env.guest").to_owned(), if app.vm_probe.guest_image_ready { tr(lang, "status.ready").to_owned() } else { tr(lang, "status.missing").to_owned() }, app.vm_probe.guest_image_source.as_deref().map(|p| crate::services::analysis_service::truncate_chars(p, 44)).unwrap_or_default(), if app.vm_probe.guest_image_ready { Status::Confirmed } else { Status::Pending }),
            (tr(lang, "runtime.env.whpx").to_owned(), if whpx_available(&app.vm_probe) { tr(lang, "status.ready").to_owned() } else { tr(lang, "status.unavailable").to_owned() }, app.vm_probe.whpx_acceleration.clone(), if whpx_available(&app.vm_probe) { Status::Confirmed } else { Status::Pending }),
            (tr(lang, "runtime.env.transport").to_owned(), app.prefs.guest_transport.code().to_owned(), tr(lang, "runtime.env.transport_hint").to_owned(), if app.prefs.guest_transport.code() == "virtio-serial" { Status::Detected } else { Status::Pending }),
        ];
        let gap = 8.0;
        let content_w = ui.available_width();
        let cols = if content_w < 920.0 { 2.0 } else { 4.0 };
        let card_w = ((content_w - gap * (cols - 1.0) - 2.0) / cols).floor().max(160.0);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(gap, gap);
            for (label, value, hint, st) in &items {
                ui.allocate_ui_with_layout(Vec2::new(card_w, 92.0), Layout::top_down(egui::Align::Min), |ui| {
                    card(theme).show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(label).color(p.muted).size(11.5).strong());
                            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                                dot(ui, p.status_color(*st));
                            });
                        });
                        ui.add_space(4.0);
                        ui.label(RichText::new(value).color(p.status_color(*st)).size(19.0).strong());
                        ui.add_space(2.0);
                        ui.add(egui::Label::new(RichText::new(crate::services::analysis_service::truncate_chars(hint, 60)).color(p.muted).size(11.0).monospace()).wrap());
                    });
                });
            }
        });
        ui.add_space(12.0);

        let wide = ui.available_width() >= 760.0;
        if wide {
            ui.columns(2, |cols| {
                environment_column(app, &mut cols[0], theme);
                capture_column(app, &mut cols[1], ir, theme);
            });
        } else {
            environment_column(app, ui, theme);
            ui.add_space(10.0);
            capture_column(app, ui, ir, theme);
        }
        ui.add_space(12.0);

        let rep_opt = app.guest_sample.clone();
        if let Some(rep) = rep_opt {
            guest_capture_card(app, ui, &rep, theme);
            ui.add_space(12.0);
        }

        // Local model + tool pack summary
        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "runtime.models.title"), tr(lang, "runtime.models.desc"));
            ui.add_space(6.0);
            kv_row(ui, theme, tr(lang, "runtime.models.endpoint"), &app.model_status.endpoint, true);
            kv_row(ui, theme, tr(lang, "runtime.models.status"), if app.model_status.reachable { tr(lang, "top.model_online") } else { tr(lang, "top.model_offline") }, false);
            kv_row(ui, theme, tr(lang, "runtime.models.server"), &find_llama_server().map(|p| p.display().to_string()).unwrap_or_else(|| "not found".into()), true);
            kv_row(ui, theme, tr(lang, "runtime.models.gguf"), &find_gguf_model().map(|p| p.display().to_string()).unwrap_or_else(|| "not found".into()), true);
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if button(ui, theme, tr(lang, "nav.toolpacks"), ButtonKind::Secondary) { app.page = Page::ToolPacks; }
                if button(ui, theme, tr(lang, "home.open_agent"), ButtonKind::Ghost) { app.page = Page::Agent; }
                if button(ui, theme, tr(lang, "runtime.open_bottom_log"), ButtonKind::Ghost) {
                    app.prefs.layout.bottom_panel_visible = true;
                    app.bottom_tab = BottomTab::Log;
                    app.save_prefs();
                }
            });
        });
    });
}

fn environment_column(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        section_title(ui, theme, tr(lang, "runtime.isolation.title"), tr(lang, "runtime.isolation.desc"));
        ui.add_space(6.0);
        kv_row(ui, theme, tr(lang, "runtime.isolation.profile"), &app.profile.profile_id, true);
        kv_row(ui, theme, tr(lang, "runtime.isolation.network"), &app.profile.network, true);
        kv_row(ui, theme, tr(lang, "runtime.isolation.mounts"), &app.profile.host_mounts, true);
        kv_row(ui, theme, tr(lang, "runtime.isolation.gpu"), &app.profile.gpu_passthrough.to_string(), true);
        kv_row(ui, theme, tr(lang, "runtime.isolation.clipboard"), &app.profile.clipboard, true);
        kv_row(ui, theme, tr(lang, "runtime.isolation.usb"), &app.profile.usb, true);
        kv_row(ui, theme, tr(lang, "runtime.isolation.budget"), &format!("vCPU {} · RAM {} MB · timeout {} s · disk {} GB", app.profile.max_vcpu, app.profile.max_memory_mb, app.profile.max_runtime_sec, app.profile.max_disk_gb), false);
        if !app.vm_probe.reasons.is_empty() {
            ui.add_space(6.0);
            for reason in &app.vm_probe.reasons {
                ui.horizontal_top(|ui| { dot(ui, p.warning); ui.add(egui::Label::new(RichText::new(reason).color(p.warning).size(11.2)).wrap()); });
            }
        }
        ui.add_space(8.0);
        hline(ui, theme);
        ui.add_space(8.0);
        section_title(ui, theme, tr(lang, "runtime.provisioning.title"), tr(lang, "runtime.provisioning.desc"));
        ui.add_space(4.0);
        let gs = app.guest_status.clone();
        provision_row(ui, theme, tr(lang, "settings.probe.vioserial"), crate::pages::check_badge(gs.vioserial.state), &gs.vioserial.detail);
        provision_row(ui, theme, tr(lang, "settings.probe.task"), crate::pages::check_badge(gs.scheduled_task.state), &gs.scheduled_task.detail);
        provision_row(ui, theme, tr(lang, "settings.probe.whpx"), if whpx_available(&app.vm_probe) { Status::Confirmed } else { Status::Pending }, &app.vm_probe.whpx_acceleration);
        if let Some(evp) = &gs.evidence_path { caption(ui, theme, &format!("{}: {}", tr(lang, "settings.probe.evidence_source"), crate::services::analysis_service::truncate_chars(evp, 70))); }
        if let Some(sha) = &gs.image_sha256 { caption(ui, theme, &format!("guest image SHA-256: {}", crate::services::analysis_service::truncate_chars(sha, 36))); }
    });
}

fn provision_row(ui: &mut Ui, theme: &Theme, label: &str, st: Status, detail: &str) {
    let p = theme.palette;
    ui.horizontal_top(|ui| {
        let _ = crate::design_system::components::dot(ui, p.status_color(st));
        ui.vertical(|ui| {
            ui.label(RichText::new(label).color(p.text).size(12.0).strong());
            if !detail.is_empty() { ui.add(egui::Label::new(RichText::new(crate::services::analysis_service::truncate_chars(detail, 120)).color(p.muted).size(10.8).monospace()).wrap()); }
        });
    });
    ui.add_space(3.0);
}

fn capture_column(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let ready = app.vm_probe.ready && whpx_available(&app.vm_probe);
    if app.guest_last_tex.is_none() {
        if let Some(img) = &app.guest_last_image {
            app.guest_last_tex = Some(ui.ctx().load_texture("guest-render-last", img.clone(), egui::TextureOptions::LINEAR));
        }
    }
    let last_report = app.guest_last_report.clone();
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            section_title(ui, theme, tr(lang, "runtime.capture.title"), "");
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if app.guest_job_active { badge(ui, theme, tr(lang, "status.running"), Status::Running); }
                else { badge(ui, theme, if ready { tr(lang, "runtime.capture.ready") } else { tr(lang, "runtime.capture.not_ready") }, if ready { Status::Confirmed } else { Status::Pending }); }
            });
        });
        ui.add_space(2.0);
        ui.label(RichText::new(tr(lang, "runtime.capture.desc")).color(p.muted).size(11.8));
        ui.add_space(8.0);
        // Mode selector
        let modes = [GuestCaptureMode::RenderCapture, GuestCaptureMode::GuiUia, GuestCaptureMode::FridaApiSequence];
        ui.horizontal_wrapped(|ui| {
            for m in modes {
                let selected = app.guest_capture_mode == m;
                if super::choice_button(ui, theme, m.label(lang), selected) {
                    app.guest_capture_mode = m;
                }
            }
        });
        ui.add_space(4.0);
        let mode_desc = match app.guest_capture_mode {
            GuestCaptureMode::RenderCapture => tr(lang, "runtime.cap.render_desc"),
            GuestCaptureMode::GuiUia => tr(lang, "runtime.cap.uia_desc"),
            GuestCaptureMode::FridaApiSequence => tr(lang, "runtime.cap.frida_desc"),
        };
        ui.add(egui::Label::new(RichText::new(mode_desc).color(p.muted).size(11.2)).wrap());
        ui.add_space(6.0);

        let accel = if whpx_available(&app.vm_probe) { "whpx" } else { "tcg" };
        let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("OmniREStudio.exe"));
        let cmd_preview = match build_guest_command(&exe, &app.data_dir, app.guest_capture_mode, accel, ir) {
            Ok((args, _)) => format!("OmniREStudio.exe {}", args.join(" ")),
            Err(e) => format!("Unavailable: {}", e),
        };
        Frame::none().fill(p.code_bg).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(5.0)).inner_margin(Margin::same(8.0)).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(tr(lang, "runtime.capture.command")).color(p.muted).size(10.5).strong());
            ui.add(egui::Label::new(RichText::new(&cmd_preview).monospace().color(p.muted).size(10.5)).wrap());
        });
        ui.add_space(6.0);
        // Preconditions
        let pre = [
            (tr(lang, "runtime.capture.pre.qemu"), app.vm_probe.qemu_available),
            (tr(lang, "runtime.capture.pre.guest"), app.vm_probe.guest_image_ready),
            (tr(lang, "runtime.capture.pre.whpx"), whpx_available(&app.vm_probe)),
            (tr(lang, "runtime.capture.pre.ir"), ir.is_some()),
        ];
        for (k, ok) in pre {
            ui.horizontal(|ui| {
                dot(ui, if ok { p.success } else { p.warning });
                ui.label(RichText::new(k).color(p.muted).size(11.2));
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(if ok { tr(lang, "status.ready") } else { tr(lang, "status.missing") }).color(if ok { p.success } else { p.warning }).size(11.0));
                });
            });
        }
        ui.add_space(8.0);
        let can_launch = ready && !app.guest_job_active && !(app.guest_capture_mode == GuestCaptureMode::FridaApiSequence && ir.is_none());
        if button_enabled(ui, theme, tr(lang, "runtime.capture.launch"), ButtonKind::Danger, can_launch) {
            let mode = app.guest_capture_mode;
            let title = format!("{} · {}", tr(lang, "runtime.capture.confirm_title"), mode.label(lang));
            let body = format!(
                "{}\n\n{}\n\n{}\n{}",
                tr(lang, "runtime.capture.confirm_body"),
                tr(lang, "runtime.capture.confirm_isolation"),
                tr(lang, "runtime.capture.command"),
                cmd_preview
            );
            app.confirm = Some(ConfirmDialog {
                title,
                body,
                confirm_label: tr(lang, "runtime.capture.confirm_action").to_owned(),
                cancel_label: tr(lang, "common.cancel").to_owned(),
                danger: true,
                born: std::time::Instant::now(),
                action: ConfirmAction::LaunchGuestCapture(mode),
            });
        }
        if !ready {
            ui.add_space(4.0);
            caption(ui, theme, tr(lang, "runtime.capture.need_ready"));
        }
        if app.guest_job_active {
            ui.add_space(4.0);
            caption(ui, theme, tr(lang, "runtime.capture.running_hint"));
        }
        if !app.guest_job_log.is_empty() {
            ui.add_space(8.0);
            hline(ui, theme);
            ui.add_space(4.0);
            ui.label(RichText::new(tr(lang, "runtime.capture.last_result")).color(p.muted).size(11.0).strong());
            for line in app.guest_job_log.iter().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
                ui.add(egui::Label::new(RichText::new(crate::services::analysis_service::truncate_chars(line, 170)).monospace().color(p.muted).size(10.5)).wrap());
            }
        }
        if let Some(rep) = &last_report {
            ui.add_space(8.0);
            hline(ui, theme);
            ui.add_space(5.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(tr(lang, "runtime.result.title")).color(p.text).size(12.0).strong());
                let backend = rep.get("backend").and_then(|v| v.as_str()).unwrap_or("?");
                let coverage = rep.get("coverage").and_then(|v| v.as_str()).unwrap_or("?");
                let fallback = rep.get("fallbackUsed").and_then(|v| v.as_bool()).unwrap_or(false);
                let hooks = rep.get("pipelineHooksUsed").and_then(|v| v.as_bool()).unwrap_or(false);
                let _ = badge(ui, theme, backend, Status::Confirmed);
                tag(ui, theme, &format!("coverage={}", coverage));
                tag(ui, theme, &format!("pipelineHooks={}", hooks));
                tag(ui, theme, &format!("fallback={}", if fallback { tr(lang, "status.detected") } else { tr(lang, "runtime.result.none") }));
            });
            if let Some(frame) = rep.pointer("/frames/0") {
                let w = frame.get("width").and_then(|v| v.as_u64()).unwrap_or(0);
                let h = frame.get("height").and_then(|v| v.as_u64()).unwrap_or(0);
                let bytes = frame.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
                let fmt = frame.get("format").and_then(|v| v.as_str()).unwrap_or("?");
                let sha = frame.get("imageSha256").and_then(|v| v.as_str()).unwrap_or("");
                let path = frame.get("artifactPath").and_then(|v| v.as_str()).unwrap_or("");
                ui.add_space(4.0);
                ui.horizontal_wrapped(|ui| {
                    tag(ui, theme, &format!("{} {}×{} · {} B · {}", tr(lang, "runtime.result.frame"), w, h, bytes, fmt.to_uppercase()));
                    if let Some(tex) = &app.guest_last_tex {
                        if w > 0 && h > 0 {
                            let tw = 380.0_f32;
                            let th = (tw * h as f32 / w as f32).clamp(120.0, 300.0);
                            ui.add(egui::Image::new(egui::load::SizedTexture::new(tex.id(), Vec2::new(tw, th))));
                        }
                    }
                });
                if !sha.is_empty() {
                    ui.add(egui::Label::new(RichText::new(format!("{}: {}", tr(lang, "runtime.result.sha"), sha)).monospace().color(p.muted).size(10.2)).wrap());
                }
                if !path.is_empty() {
                    ui.add(egui::Label::new(RichText::new(crate::services::analysis_service::truncate_chars(path, 150)).monospace().color(p.muted).size(10.2)).wrap());
                }
            }
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(tr(lang, "runtime.result.frame_only_note")).color(p.muted).size(10.8)).wrap());
        }
    });
}

fn guest_capture_card(app: &mut StudioApp, ui: &mut Ui, rep: &serde_json::Value, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            section_title(ui, theme, tr(lang, "dash.guest_sample"), "");
            let status = rep.get("status").and_then(|v| v.as_str()).unwrap_or("unknown");
            badge(ui, theme, if status == "captured" { tr(lang, "status.confirmed") } else { tr(lang, "status.pending") }, if status == "captured" { Status::Confirmed } else { Status::Pending });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "home.open_evidence"), ButtonKind::Secondary) { app.page = Page::Evidence; }
            });
        });
        ui.add_space(6.0);
        let tex = app.ensure_guest_sample_tex(ui.ctx());
        let sample_file = rep.get("sampleFile").and_then(|v| v.as_str()).unwrap_or("sample");
        let launched_name = rep.get("launchedName").and_then(|v| v.as_str()).unwrap_or("-");
        let launched_pid = rep.get("launchedPid").and_then(|v| v.as_u64()).map(|v| v.to_string()).unwrap_or_else(|| "?".into());
        let capture = rep.get("capture").cloned().unwrap_or(serde_json::Value::Null);
        let windows = rep.get("sampleWindows").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        ui.horizontal_top(|ui| {
            if let Some(id) = tex {
                let cw = capture.get("width").and_then(|v| v.as_u64()).unwrap_or(16).max(1) as f32;
                let ch = capture.get("height").and_then(|v| v.as_u64()).unwrap_or(10).max(1) as f32;
                let tw = 420.0f32.min(ui.available_width() * 0.48);
                let th = (tw * ch / cw).clamp(160.0, 320.0);
                ui.add(egui::Image::new(egui::load::SizedTexture::new(id, Vec2::new(tw, th))));
                ui.add_space(12.0);
            }
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("{} · {} · pid {}", sample_file, launched_name, launched_pid)).color(p.text).size(12.4).strong());
                if !capture.is_null() {
                    ui.label(RichText::new(format!("{} {}×{} · {} bytes · sha256 {}", capture.get("format").and_then(|v| v.as_str()).unwrap_or("?"), capture.get("width").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("height").and_then(|v| v.as_u64()).unwrap_or(0), capture.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0), crate::services::analysis_service::truncate_chars(capture.get("sha256").and_then(|v| v.as_str()).unwrap_or(""), 20))).color(p.muted).size(11.0).monospace());
                }
                ui.label(RichText::new(tr(lang, "home.guest_capture_note")).color(p.muted).size(11.5));
                for w in windows.iter().take(4) {
                    ui.label(RichText::new(format!("window hwnd {} · pid {} · {}", w.get("hwnd").and_then(|v| v.as_i64()).unwrap_or(0), w.get("pid").and_then(|v| v.as_u64()).unwrap_or(0), crate::services::runtime_service::fmt_rect(w.get("rect").unwrap_or(&serde_json::Value::Null)))).monospace().color(p.muted).size(10.6));
                }
            });
        });
    });
}

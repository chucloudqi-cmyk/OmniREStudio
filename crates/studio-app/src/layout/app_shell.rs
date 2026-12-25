//! Top toolbar, left navigation, status bar, command palette, global search results,
//! confirmation dialogs, toasts and drag-drop overlay.

use egui::{Align2, Area, Color32, FontId, Frame, Id, Key, Layout, Margin, Order, Pos2, Rect, RichText, ScrollArea, Sense, Stroke, Ui, Vec2};
use studio_core::ir::AnalysisIR;

use crate::app::app::{whpx_available, StudioApp};
use crate::app::app_state::ToastTone;
use crate::app::navigation::Page;
use crate::design_system::components::{
    badge, button, hline, icon_button, modal_frame, search_field,
    toast_frame, ButtonKind, Status,
};
use crate::design_system::icons::{paint_icon, Icon};
use crate::design_system::{tokens, typography};
use crate::i18n::tr;
use crate::services::analysis_service::file_name_of;
use crate::services::evidence_service::{search_ir, SearchHit, SearchHitKind};
use crate::themes::Theme;

pub fn draw_top_bar(app: &mut StudioApp, ctx: &egui::Context, _ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    egui::TopBottomPanel::top("top_bar")
        .exact_height(tokens::TOP_BAR_HEIGHT)
        .frame(Frame::none().fill(p.surface).inner_margin(Margin::symmetric(10.0, 0.0)))
        .show(ctx, |ui| {
            ui.horizontal_centered(|ui| {
                if icon_button(ui, theme, Icon::Menu, tr(lang, "top.toggle_nav"), false) {
                    app.toggle_left_nav();
                }
                ui.add_space(2.0);
                draw_logo(ui, theme, 28.0);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("OmniRE Studio").color(p.text).size(14.5).strong());
                    ui.label(RichText::new(format!("v{} · {}", studio_core::VERSION, tr(lang, "top.tagline"))).color(p.muted).size(10.5));
                });
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                draw_case_picker(app, ui, theme);
                ui.add_space(8.0);

                let right_reserve = 338.0;
                let search_w = (ui.available_width() - right_reserve).clamp(120.0, 430.0);
                let search_resp = search_field(ui, theme, "global_search", &mut app.global_search_query, tr(lang, "top.search_hint"), search_w);
                if search_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) && !app.global_search_query.trim().is_empty() {
                    // Keep the result list focused; navigation happens by clicking a match.
                    app.append_log("Global search submitted; choose a result from the list.");
                }
                ui.add_space(6.0);

                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if button(ui, theme, tr(lang, "top.analyze"), ButtonKind::Primary) {
                        if app.path_input.trim().is_empty() {
                            app.import_local_file();
                        } else {
                            let path = app.path_input.clone();
                            app.analyze_path(&path);
                        }
                    }
                    let guest_ready = app.vm_probe.ready && whpx_available(&app.vm_probe);
                    let guest_status = if guest_ready { Status::Confirmed } else { Status::Pending };
                    let guest_badge = badge(ui, theme, if guest_ready { tr(lang, "top.guest_ready") } else { tr(lang, "top.guest_closed") }, guest_status);
                    let tip = format!(
                        "QEMU: {} · Guest image: {} · WHPX: {}",
                        if app.vm_probe.qemu_available { tr(lang, "status.ready") } else { tr(lang, "status.missing") },
                        if app.vm_probe.guest_image_ready { tr(lang, "status.ready") } else { tr(lang, "status.missing") },
                        if whpx_available(&app.vm_probe) { tr(lang, "status.ready") } else { tr(lang, "status.unavailable") }
                    );
                    guest_badge.on_hover_text(tip);
                    ui.add_space(2.0);
                    let inspector_visible = !app.prefs.layout.right_inspector_collapsed && ui.ctx().screen_rect().width() >= 1120.0;
                    if icon_button(ui, theme, Icon::PanelRight, tr(lang, "top.toggle_inspector"), inspector_visible) {
                        app.toggle_right_inspector();
                    }
                    let bottom_visible = app.prefs.layout.bottom_panel_visible;
                    if icon_button(ui, theme, Icon::PanelBottom, tr(lang, "top.toggle_bottom"), bottom_visible) {
                        app.toggle_bottom_panel();
                    }
                    let theme_icon = if p.is_light { Icon::Moon } else { Icon::Sun };
                    if icon_button(ui, theme, theme_icon, tr(lang, "top.toggle_theme"), false) {
                        app.toggle_theme(ctx);
                    }
                });
            });
            let r = ui.max_rect();
            ui.painter().line_segment([r.left_bottom(), r.right_bottom()], Stroke::new(1.0_f32, p.border));
        });
}

fn draw_logo(ui: &mut Ui, theme: &Theme, size: f32) {
    let p = theme.palette;
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().rect_filled(rect, 6.0, p.accent);
    let fg = if p.is_light { Color32::WHITE } else { Color32::from_rgb(0x0D, 0x14, 0x1E) };
    ui.painter().text(rect.center() + Vec2::new(0.0, -0.5), Align2::CENTER_CENTER, "OR", FontId::proportional(size * 0.36), fg);
}

fn draw_case_picker(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    let cases: Vec<(String, String)> = app.history.iter().map(|ir| {
        let name = file_name_of(&ir.sample.target);
        let detail = format!("{} · {} ev", ir.sample.format.to_uppercase(), ir.evidence.len());
        (name, detail)
    }).collect();
    let selected_text = match app.current.and_then(|i| cases.get(i)) {
        Some((name, _)) => format!("{} · {}", app.current.map(|i| i + 1).unwrap_or(0), name),
        None => tr(lang, "top.no_case").to_owned(),
    };
    let mut chosen: Option<usize> = None;
    ui.scope(|ui| {
        ui.visuals_mut().widgets.inactive.bg_fill = p.elevated;
        ui.visuals_mut().widgets.inactive.weak_bg_fill = p.elevated;
        ui.visuals_mut().widgets.hovered.bg_fill = p.hover;
        ui.visuals_mut().widgets.hovered.weak_bg_fill = p.hover;
        egui::ComboBox::from_id_salt("top_case_picker")
            .width(176.0)
            .selected_text(RichText::new(selected_text).color(p.text).size(12.0))
            .show_ui(ui, |ui| {
                if cases.is_empty() {
                    ui.label(RichText::new(tr(lang, "top.no_cases_hint")).color(p.muted).size(12.0));
                }
                for (i, (name, detail)) in cases.iter().enumerate() {
                    let is_cur = app.current == Some(i);
                    if ui.selectable_label(is_cur, format!("{} · {}", name, detail)).clicked() {
                        chosen = Some(i);
                        ui.close_menu();
                    }
                }
            });
    });
    if let Some(i) = chosen {
        app.switch_case(i);
    }
}

pub fn draw_left_nav(app: &mut StudioApp, ui: &mut Ui, theme: &Theme, collapsed: bool) {
    let p = theme.palette;
    let lang = app.lang;
    ui.add_space(8.0);
    if collapsed {
        ui.add_space(4.0);
    } else {
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            ui.label(RichText::new(tr(lang, "nav.workspace")).color(p.muted).size(10.5).strong());
        });
        ui.add_space(2.0);
    }
    for page in Page::PRIMARY {
        if nav_row(app, ui, page, theme, collapsed, page_badge_count(app, page)) {
            app.page = page;
        }
    }
    ui.add_space(10.0);
    if !collapsed {
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            ui.label(RichText::new(tr(lang, "nav.system")).color(p.muted).size(10.5).strong());
        });
        ui.add_space(2.0);
    }
    for page in [Page::ToolPacks, Page::Docs] {
        if nav_row(app, ui, page, theme, collapsed, None) {
            app.page = page;
        }
    }
    ui.with_layout(Layout::bottom_up(egui::Align::Min), |ui| {
        if nav_row(app, ui, Page::Settings, theme, collapsed, None) {
            app.page = Page::Settings;
        }
        ui.add_space(4.0);
        if !collapsed {
            Frame::none().fill(p.elevated).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(8.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let ready = app.vm_probe.ready && whpx_available(&app.vm_probe);
                let (label, st) = if ready { (tr(lang, "sidebar.dynamic_ready"), Status::Confirmed) } else if app.vm_probe.qemu_available { (tr(lang, "sidebar.dynamic_needs_whpx"), Status::Pending) } else { (tr(lang, "sidebar.dynamic_fail_closed"), Status::Pending) };
                ui.horizontal(|ui| {
                    crate::design_system::components::dot(ui, p.status_color(st));
                    ui.label(RichText::new(tr(lang, "sidebar.dynamic")).color(p.text).size(11.5).strong());
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(label).color(p.status_color(st)).size(10.8));
                    });
                });
                ui.label(RichText::new(format!("QEMU {} · Guest {} · WHPX {}", if app.vm_probe.qemu_available { "✓" } else { "—" }, if app.vm_probe.guest_image_ready { "✓" } else { "—" }, if whpx_available(&app.vm_probe) { "✓" } else { "—" })).color(p.muted).size(10.2));
                ui.label(RichText::new(format!("{} · {}", if app.model_status.reachable { tr(lang, "sidebar.model_local") } else { tr(lang, "sidebar.model_offline") }, tr(lang, "status.offline"))).color(p.muted).size(10.2));
            });
            if let Some(ir) = app.current_ir() {
                ui.add_space(4.0);
                Frame::none().fill(Color32::TRANSPARENT).inner_margin(Margin::symmetric(4.0, 2.0)).show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(RichText::new(tr(lang, "sidebar.current_sample")).color(p.muted).size(10.0).strong());
                    ui.label(RichText::new(file_name_of(&ir.sample.target)).color(p.text).size(11.5).strong());
                    ui.label(RichText::new(crate::services::analysis_service::truncate_chars(&ir.analysis_id, 26)).color(p.muted).size(9.8).monospace());
                });
            }
        } else {
            let ready = app.vm_probe.ready && whpx_available(&app.vm_probe);
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 26.0), Sense::click());
            ui.painter().circle_filled(rect.center(), 3.2, if ready { p.success } else { p.warning });
            resp.on_hover_text(format!("{}: {}", tr(lang, "sidebar.dynamic"), if ready { tr(lang, "sidebar.dynamic_ready") } else { tr(lang, "sidebar.dynamic_fail_closed") }));
        }
    });
}

fn page_badge_count(app: &StudioApp, page: Page) -> Option<usize> {
    let ir = app.current_ir()?;
    match page {
        Page::Evidence => Some(ir.evidence.len()),
        Page::Behavior => Some(ir.entities.len()),
        _ => None,
    }
}

fn nav_row(app: &StudioApp, ui: &mut Ui, page: Page, theme: &Theme, collapsed: bool, count: Option<usize>) -> bool {
    let p = theme.palette;
    let lang = app.lang;
    let selected = app.page == page;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.0), Sense::click());
    if selected {
        ui.painter().rect_filled(rect.shrink2(Vec2::new(0.0, 1.0)), 6.0, p.selected);
        ui.painter().rect_filled(Rect::from_min_size(Pos2::new(rect.left(), rect.top() + 7.0), Vec2::new(3.0, rect.height() - 14.0)), 1.5, p.accent);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect.shrink2(Vec2::new(0.0, 1.0)), 6.0, p.hover);
    }
    let fg = if selected || resp.hovered() { p.text } else { p.muted };
    let icon_color = if selected { p.accent } else { fg };
    if collapsed {
        let ir = Rect::from_center_size(rect.center(), Vec2::splat(18.0));
        paint_icon(ui.painter(), ir, page.icon(), icon_color, 1.6);
    } else {
        ui.painter().text(Pos2::new(rect.left() + 10.0, rect.center().y), Align2::LEFT_CENTER, page.index_label(), typography::aux(), if selected { p.accent } else { p.muted });
        let ir = Rect::from_min_size(Pos2::new(rect.left() + 28.0, rect.center().y - 8.0), Vec2::splat(16.0));
        paint_icon(ui.painter(), ir, page.icon(), icon_color, 1.6);
        ui.painter().text(Pos2::new(rect.left() + 51.0, rect.center().y), Align2::LEFT_CENTER, page.title(lang), typography::body(), fg);
        if let Some(n) = count {
            ui.painter().text(Pos2::new(rect.right() - 10.0, rect.center().y), Align2::RIGHT_CENTER, n.to_string(), typography::aux(), p.muted);
        }
    }
    let tip = format!("{} — {}", page.title(lang), page.index_label());
    resp.on_hover_text(tip).clicked()
}

pub fn draw_status_bar(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ui.horizontal_centered(|ui| {
        let guest_ready = app.vm_probe.ready && whpx_available(&app.vm_probe);
        let (c, key) = if guest_ready { (p.success, "status.guest_ready") } else if app.vm_probe.qemu_available { (p.warning, "status.guest_needs_whpx") } else { (p.warning, "status.guest_closed") };
        crate::design_system::components::dot(ui, c);
        ui.label(RichText::new(tr(lang, key)).color(p.muted).size(11.0).strong());
        ui.label(RichText::new("·").color(p.border).size(11.5));
        let status_text = crate::services::analysis_service::truncate_chars(&app.status, 118);
        ui.label(RichText::new(status_text).color(p.text).size(11.5));
        ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
            let right = format!(
                "{} · {} · {} · {} {}",
                tr(lang, if app.profile.network == "none" { "status.offline" } else { "status.online" }),
                app.profile.profile_id,
                tr(lang, "status.qemu"),
                if app.vm_probe.qemu_available { tr(lang, "status.ready") } else { tr(lang, "status.missing") },
                if whpx_available(&app.vm_probe) { "WHPX ✓" } else { "WHPX —" }
            );
            ui.label(RichText::new(right).color(p.muted).size(10.8));
        });
    });
    let r = ui.max_rect();
    ui.painter().line_segment([r.left_top(), r.right_top()], Stroke::new(1.0_f32, p.border));
}

#[derive(Clone)]
enum CommandAction {
    Page(Page),
    ImportFile,
    AnalyzePath,
    ToggleTheme,
    ToggleNav,
    ToggleInspector,
    ToggleBottom,
    RefreshRuntime,
    TestBroker,
}

#[derive(Clone)]
struct CommandEntry {
    label: String,
    hint: String,
    action: CommandAction,
}

fn build_commands(app: &StudioApp) -> Vec<CommandEntry> {
    let lang = app.lang;
    let mut entries: Vec<CommandEntry> = Vec::new();
    for page in [
        Page::Home, Page::Workbench, Page::Behavior, Page::Evidence, Page::Runtime, Page::Agent,
        Page::ToolPacks, Page::Docs, Page::Settings,
    ] {
        entries.push(CommandEntry {
            label: format!("{} · {}", page.index_label(), page.title(lang)),
            hint: tr(lang, "cmd.hint.page").to_owned(),
            action: CommandAction::Page(page),
        });
    }
    entries.push(CommandEntry { label: tr(lang, "cmd.import").to_owned(), hint: "Ctrl+O".to_owned(), action: CommandAction::ImportFile });
    entries.push(CommandEntry { label: tr(lang, "cmd.analyze").to_owned(), hint: "Enter".to_owned(), action: CommandAction::AnalyzePath });
    entries.push(CommandEntry { label: tr(lang, "cmd.toggle_theme").to_owned(), hint: "Ctrl+Shift+L".to_owned(), action: CommandAction::ToggleTheme });
    entries.push(CommandEntry { label: tr(lang, "cmd.toggle_nav").to_owned(), hint: "Ctrl+B".to_owned(), action: CommandAction::ToggleNav });
    entries.push(CommandEntry { label: tr(lang, "cmd.toggle_inspector").to_owned(), hint: "Ctrl+I".to_owned(), action: CommandAction::ToggleInspector });
    entries.push(CommandEntry { label: tr(lang, "cmd.toggle_bottom").to_owned(), hint: "Ctrl+J".to_owned(), action: CommandAction::ToggleBottom });
    entries.push(CommandEntry { label: tr(lang, "cmd.refresh_runtime").to_owned(), hint: tr(lang, "cmd.hint.safe").to_owned(), action: CommandAction::RefreshRuntime });
    entries.push(CommandEntry { label: tr(lang, "cmd.test_broker").to_owned(), hint: tr(lang, "cmd.hint.safe").to_owned(), action: CommandAction::TestBroker });
    entries
}

fn execute_command(app: &mut StudioApp, ctx: &egui::Context, action: CommandAction) {
    match action {
        CommandAction::Page(page) => { app.page = page; }
        CommandAction::ImportFile => app.import_local_file(),
        CommandAction::AnalyzePath => {
            if app.path_input.trim().is_empty() { app.import_local_file(); }
            else { let p = app.path_input.clone(); app.analyze_path(&p); }
        }
        CommandAction::ToggleTheme => app.toggle_theme(ctx),
        CommandAction::ToggleNav => app.toggle_left_nav(),
        CommandAction::ToggleInspector => app.toggle_right_inspector(),
        CommandAction::ToggleBottom => app.toggle_bottom_panel(),
        CommandAction::RefreshRuntime => {
            app.refresh_runtime();
            app.status = tr(app.lang, "runtime.refreshed").to_string();
            app.toast(tr(app.lang, "runtime.refreshed"), ToastTone::Success);
        }
        CommandAction::TestBroker => app.test_broker_failclosed(),
    }
}

pub fn draw_command_palette(app: &mut StudioApp, ctx: &egui::Context, theme: &Theme) {
    if !app.command_palette_open { return; }
    let p = theme.palette;
    let lang = app.lang;
    let screen = ctx.screen_rect();
    let backdrop = Area::new(Id::new("command_backdrop"))
        .order(Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, 0.0, p.overlay);
            resp
        });
    if backdrop.inner.clicked() {
        app.command_palette_open = false;
        return;
    }
    let esc = ctx.input(|i| i.key_pressed(Key::Escape));
    if esc {
        app.command_palette_open = false;
        return;
    }
    let up = ctx.input(|i| i.key_pressed(Key::ArrowUp));
    let down = ctx.input(|i| i.key_pressed(Key::ArrowDown));
    let enter = ctx.input(|i| i.key_pressed(Key::Enter));
    let commands = build_commands(app);
    let q = app.command_query.trim().to_lowercase();
    let filtered: Vec<CommandEntry> = commands.into_iter().filter(|c| q.is_empty() || c.label.to_lowercase().contains(&q) || c.hint.to_lowercase().contains(&q)).collect();
    if filtered.is_empty() { app.command_selected = 0; }
    else {
        if down { app.command_selected = (app.command_selected + 1) % filtered.len(); }
        if up { app.command_selected = (app.command_selected + filtered.len() - 1) % filtered.len(); }
        app.command_selected = app.command_selected.min(filtered.len() - 1);
    }
    let width = 580.0_f32.min(screen.width() - 32.0);
    let mut chosen: Option<CommandAction> = None;
    let mut close = false;
    Area::new(Id::new("command_palette"))
        .order(Order::Foreground)
        .fixed_pos(Pos2::new(screen.center().x - width * 0.5, screen.top() + 72.0))
        .show(ctx, |ui| {
            modal_frame(theme).show(ui, |ui| {
                ui.set_width(width - 36.0);
                let resp = search_field(ui, theme, "command_query", &mut app.command_query, tr(lang, "cmd.placeholder"), width - 36.0);
                if !resp.has_focus() {
                    resp.request_focus();
                }
                ui.add_space(6.0);
                hline(ui, theme);
                ui.add_space(4.0);
                ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
                    if filtered.is_empty() {
                        ui.label(RichText::new(tr(lang, "cmd.no_matches")).color(p.muted).size(12.0));
                    }
                    for (i, cmd) in filtered.iter().enumerate() {
                        let selected = i == app.command_selected;
                        let resp = Frame::none()
                            .fill(if selected { p.selected } else { Color32::TRANSPARENT })
                            .rounding(egui::Rounding::same(5.0))
                            .inner_margin(Margin::symmetric(8.0, 6.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(&cmd.label).color(p.text).size(12.5).strong());
                                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                                        ui.label(RichText::new(&cmd.hint).color(p.muted).size(10.8).monospace());
                                    });
                                });
                            })
                            .response
                            .interact(Sense::click());
                        if resp.clicked() { chosen = Some(cmd.action.clone()); close = true; }
                    }
                });
                ui.add_space(4.0);
                hline(ui, theme);
                ui.add_space(3.0);
                ui.label(RichText::new(tr(lang, "cmd.footer")).color(p.muted).size(10.5));
            });
        });
    if close { app.command_palette_open = false; }
    if enter && chosen.is_none() && !filtered.is_empty() {
        chosen = Some(filtered[app.command_selected].action.clone());
        close = true;
    }
    if close { app.command_palette_open = false; }
    if let Some(action) = chosen {
        execute_command(app, ctx, action);
    }
}

pub fn draw_global_search_results(app: &mut StudioApp, ctx: &egui::Context, ir: Option<&AnalysisIR>, theme: &Theme) {
    if app.command_palette_open { return; }
    let q = app.global_search_query.trim().to_owned();
    if q.is_empty() { return; }
    let p = theme.palette;
    let lang = app.lang;
    let hits = ir.map(|ir| search_ir(ir, &q, 10)).unwrap_or_default();
    let screen = ctx.screen_rect();
    let width = 600.0_f32.min(screen.width() - 32.0);
    let mut chosen: Option<SearchHit> = None;
    Area::new(Id::new("global_search_results"))
        .order(Order::Foreground)
        .fixed_pos(Pos2::new(screen.center().x - width * 0.5, tokens::TOP_BAR_HEIGHT + 4.0))
        .show(ctx, |ui| {
            modal_frame(theme).show(ui, |ui| {
                ui.set_width(width - 36.0);
                if ir.is_none() {
                    ui.label(RichText::new(tr(lang, "search.no_case")).color(p.muted).size(12.0));
                } else if hits.is_empty() {
                    ui.label(RichText::new(tr(lang, "search.no_matches")).color(p.muted).size(12.0));
                } else {
                    ScrollArea::vertical().max_height(330.0).show(ui, |ui| {
                        for hit in &hits {
                            let resp = Frame::none()
                                .fill(Color32::TRANSPARENT)
                                .rounding(egui::Rounding::same(5.0))
                                .inner_margin(Margin::symmetric(7.0, 5.0))
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (kind_label, st) = match hit.kind {
                                            SearchHitKind::Entity => (tr(lang, "search.kind.entity"), Status::Detected),
                                            SearchHitKind::Claim => (tr(lang, "search.kind.claim"), Status::Confirmed),
                                            SearchHitKind::Evidence => (tr(lang, "search.kind.evidence"), Status::Detected),
                                            SearchHitKind::Unknown => (tr(lang, "search.kind.unknown"), Status::Unknown),
                                        };
                                        let _ = badge(ui, theme, kind_label, st);
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(crate::services::analysis_service::truncate_chars(&hit.title, 78)).color(p.text).size(12.0).strong());
                                            ui.label(RichText::new(&hit.subtitle).color(p.muted).size(10.8).monospace());
                                        });
                                    });
                                })
                                .response
                                .interact(Sense::click());
                            if resp.hovered() { ui.painter().rect_filled(resp.rect, 5.0, p.hover); }
                            if resp.clicked() { chosen = Some(hit.clone()); }
                        }
                    });
                }
                ui.add_space(4.0);
                ui.label(RichText::new(tr(lang, "search.footer")).color(p.muted).size(10.5));
            });
        });
    if let Some(hit) = chosen {
        app.global_search_query.clear();
        app.navigate_to_hit(&hit);
    }
}

pub fn draw_confirm_dialog(app: &mut StudioApp, ctx: &egui::Context, theme: &Theme) {
    let Some(dlg) = app.confirm.clone() else { return; };
    let p = theme.palette;
    let screen = ctx.screen_rect();
    // Ignore button clicks for the first 180 ms: on the frame a dialog is opened the pointer
    // release that opened it can overlap a dialog button (e.g. bottom-right Approve cards).
    let accept_clicks = dlg.born.elapsed() >= std::time::Duration::from_millis(180);
    let _backdrop = Area::new(Id::new("confirm_backdrop"))
        .order(Order::Foreground)
        .fixed_pos(screen.min)
        .show(ctx, |ui| {
            let (rect, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
            ui.painter().rect_filled(rect, 0.0, p.overlay);
            resp
        });
    let esc = ctx.input(|i| i.key_pressed(Key::Escape));
    if esc {
        app.confirm = None;
        return;
    }
    let mut confirmed = false;
    let mut cancelled = false;
    Area::new(Id::new("confirm_dialog"))
        .order(Order::Foreground)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            modal_frame(theme).show(ui, |ui| {
                ui.set_width(430.0);
                ui.horizontal(|ui| {
                    let icon = if dlg.danger { Icon::Warning } else { Icon::Shield };
                    let col = if dlg.danger { p.danger } else { p.accent };
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                    paint_icon(ui.painter(), r, icon, col, 1.7);
                    ui.label(RichText::new(&dlg.title).color(p.text).font(typography::module_title()).strong());
                });
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(&dlg.body).color(p.muted).size(12.5)).wrap());
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                        let kind = if dlg.danger { ButtonKind::Danger } else { ButtonKind::Primary };
                        if button(ui, theme, &dlg.confirm_label, kind) && accept_clicks { confirmed = true; }
                        if button(ui, theme, &dlg.cancel_label, ButtonKind::Secondary) && accept_clicks { cancelled = true; }
                    });
                });
            });
        });
    if cancelled { app.confirm = None; }
    if confirmed {
        app.confirm = None;
        app.execute_confirm_action(dlg.action, ctx);
    }
}

pub fn draw_toast(app: &mut StudioApp, ctx: &egui::Context, theme: &Theme) {
    if let Some(t) = &app.toast {
        if t.born.elapsed().as_millis() as u64 >= t.ttl_ms {
            app.toast = None;
            return;
        }
        let status = match t.tone {
            ToastTone::Info => Status::Detected,
            ToastTone::Success => Status::Confirmed,
            ToastTone::Warning => Status::Pending,
            ToastTone::Danger => Status::Failed,
        };
        Area::new(Id::new("toast_area"))
            .order(Order::Foreground)
            .anchor(Align2::RIGHT_BOTTOM, [-18.0, -38.0])
            .interactable(false)
            .show(ctx, |ui| {
                toast_frame(ui, theme, &t.message, status);
            });
        if let Some(t) = &app.toast {
            let left = t.ttl_ms.saturating_sub(t.born.elapsed().as_millis() as u64);
            ctx.request_repaint_after(std::time::Duration::from_millis(left.min(250)));
        }
    }
}

pub fn draw_drop_overlay(app: &mut StudioApp, ctx: &egui::Context, theme: &Theme) {
    if ctx.input(|i| i.raw.hovered_files.is_empty()) { return; }
    let p = theme.palette;
    let lang = app.lang;
    let screen = ctx.screen_rect();
    let painter = ctx.layer_painter(egui::LayerId::new(Order::Foreground, Id::new("drop_overlay")));
    painter.rect_filled(screen, 0.0, p.overlay);
    painter.rect_stroke(screen.shrink(24.0), 10.0, Stroke::new(2.0_f32, p.accent));
    let center = screen.center();
    let r = Rect::from_center_size(center - Vec2::new(0.0, 22.0), Vec2::splat(46.0));
    painter.rect_filled(r, 10.0, p.accent);
    paint_icon(&painter, r.shrink(9.0), Icon::Folder, if p.is_light { Color32::WHITE } else { Color32::from_rgb(0x0D, 0x14, 0x1E) }, 1.8);
    painter.text(center + Vec2::new(0.0, 28.0), Align2::CENTER_CENTER, tr(lang, "drop.title"), typography::page_title(), p.text);
    painter.text(center + Vec2::new(0.0, 60.0), Align2::CENTER_CENTER, tr(lang, "drop.subtitle"), typography::body(), p.muted);
}


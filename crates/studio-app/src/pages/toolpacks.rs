//! Tool Packs — plugin manifests, validated adapters and license / redistribution boundaries.

use egui::{Layout, RichText, ScrollArea, Ui};

use crate::app::app::StudioApp;
use crate::app::navigation::Page;
use crate::design_system::components::{badge, button, card, kv_row, section_title, tag, ButtonKind, Status};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::themes::Theme;
use studio_core::toolpack::validate_tool_pack;

pub fn show(app: &mut StudioApp, ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ScrollArea::vertical().id_salt("toolpacks_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("T · {}", tr(lang, "page.toolpacks.eyebrow"))).color(p.muted).size(11.0).strong());
                ui.add_space(1.0);
                ui.label(RichText::new(tr(lang, "toolpacks.title")).color(p.text).font(typography::page_title()).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(tr(lang, "toolpacks.desc")).color(p.muted).size(12.5));
            });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                if button(ui, theme, tr(lang, "home.open_runtime"), ButtonKind::Secondary) { app.page = Page::Runtime; }
                let ready = app.plugin_paths.values().filter(|v| v.is_some()).count();
                badge(ui, theme, &format!("{} / {} exe", ready, app.catalog.packs.len()), if ready > 0 { Status::Confirmed } else { Status::Pending });
            });
        });
        ui.add_space(10.0);

        let packs = app.catalog.packs.clone();
        for pack in &packs {
            let errs = validate_tool_pack(pack);
            let exe = app.plugin_paths.get(&pack.tool_pack_id).and_then(|v| v.as_ref()).cloned();
            card(theme).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&pack.name).color(p.text).font(typography::module_title()).strong());
                    badge(ui, theme, if errs.is_empty() { tr(lang, "status.confirmed") } else { "INVALID" }, if errs.is_empty() { Status::Confirmed } else { Status::Failed });
                    if exe.is_some() { badge(ui, theme, tr(lang, "toolpacks.adapter_found"), Status::Confirmed); }
                    else { badge(ui, theme, tr(lang, "toolpacks.manifest_only"), Status::Pending); }
                    tag(ui, theme, &pack.tool_pack_id);
                    tag(ui, theme, &format!("v{}", pack.version));
                });
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(&pack.description).color(p.muted).size(12.0)).wrap());
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| { for c in &pack.capabilities { tag(ui, theme, &c.id); } });
                ui.add_space(6.0);
                kv_row(ui, theme, tr(lang, "toolpacks.license"), &format!("{} ({}) · redistributionAllowed={}", pack.license.spdx, pack.license.name, pack.redistribution_allowed), false);
                kv_row(ui, theme, tr(lang, "toolpacks.permissions"), &pack.permissions.join(", "), false);
                kv_row(ui, theme, tr(lang, "toolpacks.adapter"), &format!("{:?} · protocol v{} · digest {}…", pack.adapter.kind, pack.adapter.protocol_version, &pack.digest()[..16]), true);
                if let Some(path) = &exe {
                    kv_row(ui, theme, tr(lang, "toolpacks.path"), &path.display().to_string(), true);
                }
                if !errs.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(errs.join("; ")).color(p.danger).size(11.2));
                }
            });
            ui.add_space(8.0);
        }

        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            section_title(ui, theme, tr(lang, "toolpacks.commercial.title"), "");
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(tr(lang, "toolpacks.commercial.desc")).color(p.muted).size(11.8)).wrap());
            ui.add_space(4.0);
            ui.add(egui::Label::new(RichText::new(tr(lang, "toolpacks.builtin.desc")).color(p.muted).size(11.5)).wrap());
        });
    });
}


//! Docs & Reports — offline documentation viewer plus the current session report / IR JSON.

use std::fs;
use std::path::{Path, PathBuf};

use egui::{Frame, Layout, Margin, RichText, ScrollArea, Stroke, Ui};
use studio_core::ir::AnalysisIR;

use crate::app::app::StudioApp;
use crate::design_system::components::{caption, card, empty_state, hline, tab_bar, tag};
use crate::design_system::typography;
use crate::i18n::tr;
use crate::themes::Theme;

const DOCS: &[(&str, &str)] = &[
    ("docs.docs.readme", "README.md"),
    ("docs.docs.release", "docs/releases/v3.1.0.md"),
    ("docs.docs.changelog", "CHANGELOG.md"),
    ("docs.docs.tests", "docs/10-test-records.md"),
    ("docs.docs.ui", "docs/31-ui-redesign.md"),
];

fn find_repo_file(data_dir: &Path, rel: &str) -> Option<PathBuf> {
    let mut bases: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = std::env::current_dir() { bases.push(cwd); }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let mut cur = dir.to_path_buf();
            for _ in 0..6 { bases.push(cur.clone()); cur = cur.parent().map(|p| p.to_path_buf()).unwrap_or_default(); if cur.as_os_str().is_empty() { break; } }
        }
    }
    bases.push(data_dir.to_path_buf());
    bases.into_iter().map(|b| b.join(rel)).find(|p| p.is_file())
}

pub fn show(app: &mut StudioApp, ui: &mut Ui, ir: Option<&AnalysisIR>, theme: &Theme) {
    let p = theme.palette;
    let lang = app.lang;
    ScrollArea::vertical().id_salt("docs_page_scroll").auto_shrink([false, false]).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new(format!("D · {}", tr(lang, "page.docs.eyebrow"))).color(p.muted).size(11.0).strong());
                ui.add_space(1.0);
                ui.label(RichText::new(tr(lang, "docs.title")).color(p.text).font(typography::page_title()).strong());
                ui.add_space(2.0);
                ui.label(RichText::new(tr(lang, "docs.desc")).color(p.muted).size(12.5));
            });
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                tag(ui, theme, tr(lang, "docs.readonly"));
            });
        });
        ui.add_space(10.0);

        card(theme).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mut tabs: Vec<(String, bool)> = DOCS.iter().enumerate().map(|(i, (key, _))| (tr(lang, key).to_owned(), app.docs_tab == i)).collect();
            let report_idx = DOCS.len();
            let ir_idx = DOCS.len() + 1;
            tabs.push((tr(lang, "docs.tab.report").to_owned(), app.docs_tab == report_idx));
            tabs.push((tr(lang, "docs.tab.ir").to_owned(), app.docs_tab == ir_idx));
            let refs: Vec<(&str, bool)> = tabs.iter().map(|(s, b)| (s.as_str(), *b)).collect();
            if let Some(i) = tab_bar(ui, theme, "docs_tabs", &refs) { app.docs_tab = i; }
            ui.add_space(4.0);
            hline(ui, theme);
            ui.add_space(6.0);

            let (title, path_label, content) = if app.docs_tab == report_idx {
                match ir {
                    Some(ir) => {
                        let path = app.data_dir.join("sessions").join(&ir.analysis_id).join("report.md");
                        let text = fs::read_to_string(&path).unwrap_or_else(|_| tr(lang, "docs.missing_report").to_owned());
                        (tr(lang, "docs.tab.report").to_owned(), path.display().to_string(), text)
                    }
                    None => (tr(lang, "docs.tab.report").to_owned(), tr(lang, "docs.no_case").to_owned(), String::new()),
                }
            } else if app.docs_tab == ir_idx {
                match ir {
                    Some(ir) => {
                        let path = app.data_dir.join("sessions").join(&ir.analysis_id).join("analysis-ir.json");
                        let text = fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()).map(|v| serde_json::to_string_pretty(&v).unwrap_or_default()).unwrap_or_else(|| tr(lang, "docs.missing_ir").to_owned());
                        (tr(lang, "docs.tab.ir").to_owned(), path.display().to_string(), text)
                    }
                    None => (tr(lang, "docs.tab.ir").to_owned(), tr(lang, "docs.no_case").to_owned(), String::new()),
                }
            } else {
                let (key, rel) = DOCS.get(app.docs_tab).copied().unwrap_or(DOCS[0]);
                let path = find_repo_file(&app.data_dir, rel);
                let text = path.as_ref().and_then(|p| fs::read_to_string(p).ok()).unwrap_or_else(|| tr(lang, "docs.missing_doc").to_owned());
                (tr(lang, key).to_owned(), path.map(|p| p.display().to_string()).unwrap_or_else(|| rel.to_owned()), text)
            };

            ui.horizontal(|ui| {
                ui.label(RichText::new(&title).color(p.text).font(typography::module_title()).strong());
                ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new(&path_label).color(p.muted).size(10.5).monospace());
                });
            });
            ui.add_space(6.0);
            if content.is_empty() {
                empty_state(ui, theme, tr(lang, "docs.empty_title"), tr(lang, "docs.empty_desc"), None);
                return;
            }
            let char_limit = 26_000usize;
            let (shown, truncated) = if content.chars().count() > char_limit {
                (content.chars().take(char_limit).collect::<String>(), true)
            } else { (content, false) };
            Frame::none().fill(p.code_bg).stroke(Stroke::new(1.0_f32, p.border)).rounding(egui::Rounding::same(6.0)).inner_margin(Margin::same(10.0)).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ScrollArea::both().id_salt("docs_text_scroll").max_height(520.0).auto_shrink([false, false]).show(ui, |ui| {
                    for (i, line) in shown.lines().take(1600).enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("{:>4}", i + 1)).monospace().color(p.muted).size(10.5));
                            ui.add(egui::Label::new(RichText::new(line).monospace().color(p.text).size(11.8)).wrap());
                        });
                    }
                });
            });
            if truncated || shown.lines().count() > 1600 {
                ui.add_space(4.0);
                caption(ui, theme, tr(lang, "docs.truncated"));
            }
        });
    });
}

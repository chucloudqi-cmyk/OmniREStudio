//! Shared component library: Buttons, status Badges, Data Tables, Tree rows, Inspector rows,
//! Tab bars, Timelines, Graph nodes, Modals, Toasts, Empty states and Command Palette helpers.

use egui::{Align2, Color32, Frame, Margin, Pos2, Rect, Response, RichText, Rounding, Sense, Stroke, Ui, Vec2};
use studio_core::ir::{ClaimState, TrustDomain};

use crate::design_system::colors::{alpha, mix};
pub use crate::design_system::colors::Status;
use crate::design_system::icons::{paint_icon, Icon};
use crate::design_system::typography;
use crate::i18n::{tr, Lang};
use crate::themes::Theme;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

pub fn button(ui: &mut Ui, theme: &Theme, label: &str, kind: ButtonKind) -> bool {
    button_enabled(ui, theme, label, kind, true)
}

pub fn button_enabled(ui: &mut Ui, theme: &Theme, label: &str, kind: ButtonKind, enabled: bool) -> bool {
    let p = theme.palette;
    let (fill, hover, active, stroke, fg) = match kind {
        ButtonKind::Primary => {
            let fg = if p.is_light { Color32::WHITE } else { Color32::from_rgb(0x0D, 0x14, 0x1E) };
            (p.accent, mix(p.accent, if p.is_light { Color32::BLACK } else { Color32::WHITE }, 0.10), mix(p.accent, p.bg, 0.14), Stroke::NONE, fg)
        }
        ButtonKind::Secondary => (p.elevated, p.hover, p.selected, Stroke::new(1.0_f32, p.border), p.text),
        ButtonKind::Ghost => (Color32::TRANSPARENT, p.hover, p.selected, Stroke::NONE, p.text),
        ButtonKind::Danger => {
            let fg = if p.is_light { Color32::WHITE } else { Color32::from_rgb(0x1A, 0x0B, 0x0B) };
            (p.danger, mix(p.danger, Color32::WHITE, 0.12), mix(p.danger, p.bg, 0.15), Stroke::NONE, fg)
        }
    };
    let mut visuals = ui.visuals().clone();
    visuals.widgets.inactive.weak_bg_fill = fill;
    visuals.widgets.inactive.bg_fill = fill;
    visuals.widgets.inactive.bg_stroke = stroke;
    visuals.widgets.hovered.weak_bg_fill = hover;
    visuals.widgets.hovered.bg_fill = hover;
    visuals.widgets.hovered.bg_stroke = if stroke == Stroke::NONE { Stroke::NONE } else { Stroke::new(1.0_f32, mix(p.border, p.accent, 0.4)) };
    visuals.widgets.active.weak_bg_fill = active;
    visuals.widgets.active.bg_fill = active;
    visuals.widgets.active.bg_stroke = stroke;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, fg);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, fg);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, fg);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, fg);
    let text_color = if enabled { fg } else { alpha(p.muted, 150) };
    ui.scope(|ui| {
        *ui.visuals_mut() = visuals;
        let btn = egui::Button::new(RichText::new(label).color(text_color).size(13.0))
            .rounding(Rounding::same(6.0))
            .min_size(Vec2::new(0.0, 30.0));
        ui.add_enabled(enabled, btn).clicked()
    })
    .inner
}

pub fn icon_button(ui: &mut Ui, theme: &Theme, icon: Icon, tooltip: &str, active: bool) -> bool {
    let p = theme.palette;
    let size = Vec2::splat(30.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let bg = if active { p.selected } else if resp.hovered() { p.hover } else { Color32::TRANSPARENT };
    if bg != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect, 6.0, bg);
    }
    let col = if active { p.accent } else if resp.hovered() { p.text } else { p.muted };
    paint_icon(ui.painter(), rect, icon, col, 1.5);
    if tooltip.is_empty() { resp.clicked() } else { resp.on_hover_text(tooltip).clicked() }
}

pub fn dot(ui: &mut Ui, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.2, color);
    resp
}

pub fn status_label(status: Status, lang: Lang) -> &'static str {
    match status {
        Status::Confirmed => tr(lang, "status.confirmed"),
        Status::Detected => tr(lang, "status.detected"),
        Status::Unknown => tr(lang, "status.unknown"),
        Status::Contradicted => tr(lang, "status.contradicted"),
        Status::Pending => tr(lang, "status.pending"),
        Status::Running => tr(lang, "status.running"),
        Status::Failed => tr(lang, "status.failed"),
    }
}

pub fn badge(ui: &mut Ui, theme: &Theme, label: &str, status: Status) -> Response {
    let p = theme.palette;
    let fg = p.status_color(status);
    let bg = p.status_soft(status);
    Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, mix(bg, fg, 0.30)))
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(fg).size(11.0).strong());
        })
        .response
}

pub fn claim_badge(ui: &mut Ui, theme: &Theme, state: ClaimState, lang: Lang) -> Response {
    let st = Status::from_claim_state(state);
    badge(ui, theme, status_label(st, lang), st)
}

pub fn trust_label(domain: &TrustDomain, lang: Lang) -> &'static str {
    match domain {
        TrustDomain::HostObserved => tr(lang, "trust.host"),
        TrustDomain::GuestObserved => tr(lang, "trust.guest"),
        TrustDomain::ToolDerived => tr(lang, "trust.tool"),
        TrustDomain::ModelInferred => tr(lang, "trust.model"),
    }
}

pub fn trust_tag(ui: &mut Ui, theme: &Theme, domain: &TrustDomain, lang: Lang) -> Response {
    let c = theme.palette.trust_color(domain);
    let bg = theme.palette.trust_soft(domain);
    Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, mix(bg, c, 0.25)))
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(trust_label(domain, lang)).color(c).size(10.5).strong());
        })
        .response
}

pub fn tag(ui: &mut Ui, theme: &Theme, label: &str) -> Response {
    let p = theme.palette;
    Frame::none()
        .fill(Color32::TRANSPARENT)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(Rounding::same(4.0))
        .inner_margin(Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(p.muted).size(10.5));
        })
        .response
}

pub fn card(theme: &Theme) -> Frame {
    let p = theme.palette;
    Frame::none()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::same(14.0))
}

pub fn card_tight(theme: &Theme) -> Frame {
    let p = theme.palette;
    Frame::none()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::same(10.0))
}

pub fn elevated_panel(theme: &Theme) -> Frame {
    let p = theme.palette;
    Frame::none()
        .fill(p.elevated)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::same(10.0))
}

pub fn hline(ui: &mut Ui, theme: &Theme) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment([rect.left_center(), rect.right_center()], Stroke::new(1.0_f32, theme.palette.border));
}

pub fn page_header(ui: &mut Ui, theme: &Theme, eyebrow: &str, title: &str, subtitle: &str) {
    if !eyebrow.is_empty() {
        ui.label(RichText::new(eyebrow.to_uppercase()).color(theme.palette.muted).size(11.0).strong());
        ui.add_space(2.0);
    }
    ui.label(RichText::new(title).color(theme.palette.text).font(typography::page_title()).strong());
    if !subtitle.is_empty() {
        ui.add_space(2.0);
        ui.label(RichText::new(subtitle).color(theme.palette.muted).size(12.5));
    }
}

pub fn page_header_row(ui: &mut Ui, theme: &Theme, eyebrow: &str, title: &str, subtitle: &str, right: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            page_header(ui, theme, eyebrow, title, subtitle);
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            right(ui);
        });
    });
}

pub fn section_title(ui: &mut Ui, theme: &Theme, title: &str, subtitle: &str) {
    ui.label(RichText::new(title).color(theme.palette.text).font(typography::module_title()).strong());
    if !subtitle.is_empty() {
        ui.add_space(2.0);
        ui.label(RichText::new(subtitle).color(theme.palette.muted).size(12.0));
    }
}

pub fn caption(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.label(RichText::new(text).color(theme.palette.muted).size(11.5));
}

pub fn search_field(ui: &mut Ui, theme: &Theme, id: &str, value: &mut String, hint: &str, width: f32) -> Response {
    let p = theme.palette;
    let focused = ui.memory(|m| m.has_focus(egui::Id::new(id)));
    let border = if focused { p.accent } else { p.border };
    let resp = Frame::none()
        .fill(p.input_bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::symmetric(8.0, 5.0))
        .show(ui, |ui| {
            let inner_w = (width - 16.0).max(40.0);
            ui.allocate_ui_with_layout(
                Vec2::new(inner_w, 22.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    let (ir, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
                    paint_icon(ui.painter(), ir, Icon::Search, p.muted, 1.4);
                    ui.add_space(2.0);
                    ui.add(
                        egui::TextEdit::singleline(value)
                            .id(egui::Id::new(id))
                            .frame(false)
                            .hint_text(RichText::new(hint).color(p.muted).size(12.5))
                            .desired_width((inner_w - 34.0).max(20.0))
                            .font(typography::body()),
                    )
                },
            )
            .inner
        })
        .inner;
    resp
}

pub fn choice_button(ui: &mut Ui, theme: &Theme, label: &str, selected: bool) -> bool {
    let p = theme.palette;
    let fg = if selected { p.accent } else { p.text };
    let galley = ui.painter().layout_no_wrap(label.to_owned(), typography::body(), fg);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(galley.size().x + 24.0, 28.0), Sense::click());
    if selected {
        ui.painter().rect_filled(rect, 6.0, p.accent_soft);
        ui.painter().rect_stroke(rect, 6.0, Stroke::new(1.0_f32, p.accent));
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, 6.0, p.hover);
        ui.painter().rect_stroke(rect, 6.0, Stroke::new(1.0_f32, mix(p.border, p.accent, 0.35)));
    } else {
        ui.painter().rect_filled(rect, 6.0, p.surface);
        ui.painter().rect_stroke(rect, 6.0, Stroke::new(1.0_f32, p.border));
    }
    ui.painter().galley(Pos2::new(rect.left() + 12.0, rect.center().y - galley.size().y * 0.5), galley, fg);
    resp.clicked()
}

pub fn tab_button(ui: &mut Ui, theme: &Theme, label: &str, selected: bool) -> Response {
    let p = theme.palette;
    let font = typography::body();
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, p.text);
    let size = Vec2::new(galley.size().x + 20.0, 30.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.hovered() && !selected {
        ui.painter().rect_filled(rect, 5.0, p.hover);
    }
    if selected {
        ui.painter().rect_filled(Rect::from_min_size(Pos2::new(rect.left() + 8.0, rect.bottom() - 2.0), Vec2::new(rect.width() - 16.0, 2.0)), 1.0, p.accent);
    }
    let color = if selected || resp.hovered() { p.text } else { p.muted };
    ui.painter().galley(Pos2::new(rect.left() + 10.0, rect.center().y - galley.size().y * 0.5), galley, color);
    resp
}

pub fn tab_bar(ui: &mut Ui, theme: &Theme, id: &str, tabs: &[(&str, bool)]) -> Option<usize> {
    let mut clicked = None;
    let _ = id;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(2.0, 4.0);
        for (i, (label, selected)) in tabs.iter().enumerate() {
            if tab_button(ui, theme, label, *selected).clicked() {
                clicked = Some(i);
            }
        }
    });
    clicked
}

pub fn tree_group(ui: &mut Ui, theme: &Theme, label: &str, count: usize, color: Color32, expanded: bool) -> Response {
    let p = theme.palette;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 25.0), Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, 4.0, p.hover);
    }
    let icon_rect = Rect::from_min_size(Pos2::new(rect.left() + 4.0, rect.center().y - 7.0), Vec2::splat(14.0));
    paint_icon(ui.painter(), icon_rect, if expanded { Icon::ChevronDown } else { Icon::ChevronRight }, p.muted, 1.4);
    ui.painter().circle_filled(Pos2::new(rect.left() + 26.0, rect.center().y), 2.6, color);
    ui.painter().text(Pos2::new(rect.left() + 34.0, rect.center().y), Align2::LEFT_CENTER, label, typography::aux(), p.muted);
    ui.painter().text(Pos2::new(rect.right() - 8.0, rect.center().y), Align2::RIGHT_CENTER, count.to_string(), typography::aux(), p.muted);
    resp
}

pub fn tree_leaf(ui: &mut Ui, theme: &Theme, label: &str, detail: &str, indent: f32, selected: bool) -> Response {
    let p = theme.palette;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::click());
    let bg = if selected { p.selected } else if resp.hovered() { p.hover } else { Color32::TRANSPARENT };
    if bg != Color32::TRANSPARENT {
        ui.painter().rect_filled(rect.shrink2(Vec2::new(0.0, 1.0)), 4.0, bg);
    }
    if selected {
        ui.painter().rect_filled(Rect::from_min_size(Pos2::new(rect.left(), rect.top() + 3.0), Vec2::new(2.0, rect.height() - 6.0)), 1.0, p.accent);
    }
    let text_color = if selected || resp.hovered() { p.text } else { p.muted };
    let x = rect.left() + indent;
    let detail_galley = if detail.is_empty() { None } else { Some(ui.painter().layout_no_wrap(detail.to_owned(), typography::aux(), p.muted)) };
    // Reserve the real right-aligned detail width plus a readable 10 px gutter before truncating the label.
    let detail_w = detail_galley.as_ref().map(|g| g.size().x + 10.0).unwrap_or(0.0);
    let label_w = (rect.right() - x - detail_w - 8.0).max(24.0);
    let max_chars = ((label_w / 7.0).floor().max(4.0)) as usize;
    let truncated: String = if label.chars().count() > max_chars { label.chars().take(max_chars.saturating_sub(1)).collect::<String>() + "…" } else { label.to_owned() };
    ui.painter().text(Pos2::new(x, rect.center().y), Align2::LEFT_CENTER, truncated, typography::body(), text_color);
    if let Some(g) = detail_galley {
        ui.painter().galley(Pos2::new(rect.right() - 6.0 - g.size().x, rect.center().y - g.size().y * 0.5), g, p.muted);
    }
    resp
}

pub fn kv_row(ui: &mut Ui, theme: &Theme, key: &str, value: &str, mono: bool) {
    let p = theme.palette;
    ui.horizontal_top(|ui| {
        ui.add_sized([90.0, 18.0], egui::Label::new(RichText::new(key).color(p.muted).size(11.5)));
        ui.vertical(|ui| {
            let mut t = RichText::new(value).color(p.text).size(12.0);
            if mono { t = t.monospace().size(11.5); }
            ui.add(egui::Label::new(t).wrap());
        });
    });
}

pub fn code_block(ui: &mut Ui, theme: &Theme, text: &str, max_height: f32) {
    let p = theme.palette;
    Frame::none()
        .fill(p.code_bg)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(Rounding::same(6.0))
        .inner_margin(Margin::same(10.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::ScrollArea::both().id_salt("code_block").max_height(max_height).show(ui, |ui| {
                ui.label(RichText::new(text).monospace().color(p.text).size(12.0));
            });
        });
}

pub fn data_table_row(ui: &mut Ui, theme: &Theme, selected: bool, height: f32, add_contents: impl FnOnce(&mut Ui)) -> Response {
    let p = theme.palette;
    let frame = Frame::none()
        .fill(if selected { p.selected } else { Color32::TRANSPARENT })
        .stroke(Stroke::new(1.0_f32, if selected { mix(p.border, p.accent, 0.45) } else { p.border }))
        .rounding(Rounding::same(5.0))
        .inner_margin(Margin::symmetric(10.0, 6.0));
    let resp = frame.show(ui, |ui| {
        ui.set_min_height(height);
        add_contents(ui);
    }).response;
    if !selected && resp.hovered() {
        // Hover feedback is subtle and drawn under the content on the next frame only.
    }
    resp
}

pub fn timeline_item(ui: &mut Ui, theme: &Theme, status: Status, title: &str, time: &str, detail: &str, selected: bool) -> Response {
    let p = theme.palette;
    let color = p.status_color(status);
    let frame = Frame::none()
        .fill(if selected { p.selected } else { Color32::TRANSPARENT })
        .rounding(Rounding::same(5.0))
        .inner_margin(Margin::symmetric(6.0, 5.0));
    let resp = frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::new(14.0, 30.0), Sense::hover());
            let painter = ui.painter();
            painter.circle_stroke(r.center(), 4.5, Stroke::new(1.4_f32, color));
            painter.circle_filled(r.center(), 2.0, color);
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(title).color(p.text).size(12.5).strong());
                    if !time.is_empty() {
                        ui.label(RichText::new(time).color(p.muted).size(11.0).monospace());
                    }
                });
                if !detail.is_empty() {
                    ui.add(egui::Label::new(RichText::new(detail).color(p.muted).size(11.5)).wrap());
                }
            });
        });
    }).response;
    resp.interact(Sense::click())
}

pub fn empty_state(ui: &mut Ui, theme: &Theme, title: &str, desc: &str, action_label: Option<&str>) -> bool {
    let p = theme.palette;
    let mut clicked = false;
    ui.vertical_centered(|ui| {
        ui.add_space(18.0);
        let (eresp, painter) = ui.allocate_painter(Vec2::new(44.0, 44.0), Sense::hover());
        let rect = eresp.rect;
        painter.rect_stroke(rect.shrink(2.0), 8.0, Stroke::new(1.2_f32, p.border));
        paint_icon(&painter, rect.shrink(8.0), Icon::Evidence, p.muted, 1.4);
        ui.add_space(8.0);
        ui.label(RichText::new(title).color(p.text).font(typography::module_title()).strong());
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(desc).color(p.muted).size(12.5)).wrap());
        if let Some(label) = action_label {
            ui.add_space(10.0);
            clicked = button(ui, theme, label, ButtonKind::Primary);
        }
        ui.add_space(18.0);
    });
    clicked
}

pub fn metric_card(ui: &mut Ui, theme: &Theme, label: &str, value: &str, hint: &str, status: Option<Status>) {
    let p = theme.palette;
    let color = status.map(|s| p.status_color(s)).unwrap_or(p.text);
    card(theme).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.label(RichText::new(label).color(p.muted).size(11.5).strong());
        ui.add_space(4.0);
        ui.label(RichText::new(value).color(color).size(24.0).strong());
        if !hint.is_empty() {
            ui.add_space(2.0);
            ui.label(RichText::new(hint).color(p.muted).size(11.5));
        }
    });
}

pub fn modal_frame(theme: &Theme) -> Frame {
    let p = theme.palette;
    Frame::none()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::same(18.0))
        .shadow(egui::epaint::Shadow { offset: Vec2::new(0.0, 6.0), blur: 22.0, spread: 0.0, color: alpha(Color32::BLACK, if p.is_light { 48 } else { 110 }) })
}

pub fn dialog_buttons(ui: &mut Ui, theme: &Theme, danger: bool) {
    let _ = ui;
    let _ = theme;
    let _ = danger;
}

pub fn toast_frame(ui: &mut Ui, theme: &Theme, message: &str, status: Status) {
    let p = theme.palette;
    let c = p.status_color(status);
    Frame::none()
        .fill(p.elevated)
        .stroke(Stroke::new(1.0_f32, mix(p.border, c, 0.45)))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 9.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::new(14.0, 16.0), Sense::hover());
                paint_icon(ui.painter(), r, Icon::Check, c, 1.6);
                ui.label(RichText::new(message).color(p.text).size(12.5));
            });
        });
}

/// Node drawing helper for the Behavior Graph and other compact diagrams.
#[allow(clippy::too_many_arguments)]
pub fn graph_node(ui: &mut Ui, theme: &Theme, pos: Pos2, size: Vec2, title: &str, subtitle: &str, accent: Color32, selected: bool, dashed: bool) -> Rect {
    let p = theme.palette;
    let rect = Rect::from_min_size(pos, size);
    let fill = if selected { mix(p.surface, accent, 0.16) } else { p.surface };
    let stroke = Stroke::new(if selected { 1.6_f32 } else { 1.0_f32 }, if selected { accent } else { mix(p.border, accent, 0.25) });
    let painter = ui.painter();
    painter.rect_filled(rect, 6.0, fill);
    painter.rect_stroke(rect, 6.0, stroke);
    if dashed {
        let y = rect.top() + 4.0;
        let mut x = rect.left() + 6.0;
        while x < rect.right() - 6.0 {
            painter.line_segment([Pos2::new(x, y), Pos2::new((x + 4.0).min(rect.right() - 6.0), y)], Stroke::new(1.2_f32, accent));
            x += 8.0;
        }
    }
    painter.rect_filled(Rect::from_min_size(Pos2::new(rect.left() + 8.0, rect.top() + 10.0), Vec2::new(3.0, size.y - 20.0)), 1.5, accent);
    painter.text(Pos2::new(rect.left() + 18.0, rect.top() + 11.0), Align2::LEFT_TOP, truncate_label(title, ((size.x - 28.0) / 6.6).max(8.0) as usize), typography::aux(), p.text);
    painter.text(Pos2::new(rect.left() + 18.0, rect.top() + 27.0), Align2::LEFT_TOP, truncate_label(subtitle, ((size.x - 28.0) / 6.0).max(8.0) as usize), typography::aux(), p.muted);
    rect
}

pub fn truncate_label(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars { s.to_owned() } else { s.chars().take(max_chars.saturating_sub(1)).collect::<String>() + "…" }
}

pub fn copy_button(ui: &mut Ui, theme: &Theme, value: &str, tooltip: &str) -> bool {
    if icon_button(ui, theme, Icon::Copy, tooltip, false) {
        ui.ctx().copy_text(value.to_owned());
        true
    } else {
        false
    }
}

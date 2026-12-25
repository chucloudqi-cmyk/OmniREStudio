use egui::{Context, Rounding, Stroke};
use crate::design_system::colors::{mix, Palette};
use crate::design_system::typography;
use crate::settings::{ThemeDensity, ThemeMode};
use super::{dark, light};

#[derive(Clone, Copy, Debug)]
pub struct Theme {
    pub mode: ThemeMode,
    pub palette: Palette,
}

impl Theme {
    pub fn from_mode(mode: ThemeMode) -> Self {
        let palette = match mode {
            ThemeMode::Dark => dark::palette(),
            ThemeMode::Light => light::palette(),
        };
        Self { mode, palette }
    }

    pub fn p(&self) -> &Palette { &self.palette }
}

/// Apply egui visuals and typography for the selected theme. Only presentation state is touched.
pub fn apply_theme(ctx: &Context, theme: Theme, density: ThemeDensity) {
    let p = theme.palette;
    let mut visuals = if p.is_light { egui::Visuals::light() } else { egui::Visuals::dark() };
    visuals.panel_fill = p.bg;
    visuals.window_fill = p.surface;
    visuals.window_stroke = Stroke::new(1.0_f32, p.border);
    visuals.window_rounding = Rounding::same(8.0);
    visuals.menu_rounding = Rounding::same(6.0);
    visuals.extreme_bg_color = p.input_bg;
    visuals.faint_bg_color = p.surface;
    visuals.code_bg_color = p.code_bg;
    visuals.override_text_color = Some(p.text);
    visuals.hyperlink_color = p.accent;
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.danger;
    visuals.selection.bg_fill = mix(p.surface, p.accent, 0.35);
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);

    let w = &mut visuals.widgets;
    w.noninteractive.bg_fill = p.surface;
    w.noninteractive.weak_bg_fill = p.surface;
    w.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.noninteractive.rounding = Rounding::same(6.0);
    w.inactive.bg_fill = p.elevated;
    w.inactive.weak_bg_fill = p.elevated;
    w.inactive.bg_stroke = Stroke::new(1.0_f32, p.border);
    w.inactive.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.inactive.rounding = Rounding::same(6.0);
    w.hovered.bg_fill = p.hover;
    w.hovered.weak_bg_fill = p.hover;
    w.hovered.bg_stroke = Stroke::new(1.0_f32, mix(p.border, p.accent, 0.45));
    w.hovered.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.hovered.rounding = Rounding::same(6.0);
    w.active.bg_fill = p.selected;
    w.active.weak_bg_fill = p.selected;
    w.active.bg_stroke = Stroke::new(1.0_f32, p.accent);
    w.active.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.active.rounding = Rounding::same(6.0);
    w.open.bg_fill = p.elevated;
    w.open.weak_bg_fill = p.elevated;
    w.open.bg_stroke = Stroke::new(1.0_f32, p.border);
    w.open.fg_stroke = Stroke::new(1.0_f32, p.text);
    w.open.rounding = Rounding::same(6.0);

    ctx.set_visuals(visuals);
    typography::apply_text_styles(ctx, density);
}

#![allow(dead_code)]
use egui::{Sense, Stroke, Ui, Vec2};
use crate::themes::Theme;

pub fn vertical_divider(ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(9.0, ui.available_height()), Sense::hover());
    ui.painter().line_segment([rect.left_center() + Vec2::new(4.5, 0.0), rect.right_center() - Vec2::new(4.5, 0.0)], Stroke::new(1.0_f32, p.border));
}

pub fn horizontal_divider(ui: &mut Ui, theme: &Theme) {
    let p = theme.palette;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 9.0), Sense::hover());
    ui.painter().line_segment([rect.center_top(), rect.center_bottom()], Stroke::new(1.0_f32, p.border));
}

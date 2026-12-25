use egui::Margin;
use crate::design_system::spacing;

pub fn page_margin() -> Margin {
    Margin::symmetric(spacing::PAGE_PAD_X, spacing::PAGE_PAD_Y)
}

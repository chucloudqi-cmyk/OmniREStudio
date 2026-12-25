use egui::{Margin, Style, Vec2};
use crate::settings::ThemeDensity;

pub const XS: f32 = 4.0;
pub const SM: f32 = 8.0;
pub const MD: f32 = 12.0;
pub const LG: f32 = 16.0;
pub const XL: f32 = 24.0;

pub const PAGE_PAD_X: f32 = 20.0;
pub const PAGE_PAD_Y: f32 = 16.0;
pub const CARD_PAD: f32 = 14.0;

pub fn apply_density(style: &mut Style, density: ThemeDensity) {
    match density {
        ThemeDensity::Comfortable => {
            style.spacing.item_spacing = Vec2::new(8.0, 7.0);
            style.spacing.button_padding = Vec2::new(10.0, 6.0);
            style.spacing.interact_size = Vec2::new(36.0, 28.0);
            style.spacing.scroll = egui::style::ScrollStyle::thin();
        }
        ThemeDensity::Compact => {
            style.spacing.item_spacing = Vec2::new(5.0, 4.0);
            style.spacing.button_padding = Vec2::new(7.0, 4.0);
            style.spacing.interact_size = Vec2::new(30.0, 24.0);
            style.spacing.scroll = egui::style::ScrollStyle::thin();
        }
    }
}

pub fn margin_sm() -> Margin {
    Margin::symmetric(SM, SM)
}

pub fn margin_md() -> Margin {
    Margin::symmetric(MD, MD)
}

#![allow(dead_code)]
pub mod dark;
pub mod light;
pub mod theme_manager;

pub use theme_manager::{apply_theme, Theme};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::design_system::colors::Status;
    use crate::settings::ThemeMode;
    use egui::Color32;

    #[test]
    fn spec_palettes_cover_dark_and_light_contract() {
        let dark = Theme::from_mode(ThemeMode::Dark);
        assert!(!dark.palette.is_light);
        assert_eq!(dark.palette.bg, Color32::from_rgb(0x11, 0x15, 0x1B));
        assert_eq!(dark.palette.surface, Color32::from_rgb(0x18, 0x1F, 0x28));
        assert_eq!(dark.palette.accent, Color32::from_rgb(0x6C, 0x9E, 0xFF));
        assert_eq!(dark.palette.text, Color32::from_rgb(0xE6, 0xED, 0xF5));

        let light = Theme::from_mode(ThemeMode::Light);
        assert!(light.palette.is_light);
        assert_eq!(light.palette.bg, Color32::from_rgb(0xF5, 0xF7, 0xFA));
        assert_eq!(light.palette.surface, Color32::from_rgb(0xFF, 0xFF, 0xFF));
        assert_eq!(light.palette.accent, Color32::from_rgb(0x35, 0x6F, 0xE5));
        assert_eq!(light.palette.text, Color32::from_rgb(0x1B, 0x27, 0x35));

        for theme in [dark, light] {
            let p = theme.palette;
            assert_eq!(p.theme_mode(), theme.mode);
            assert_ne!(p.bg, p.surface);
            assert_eq!(p.status_color(Status::Confirmed), p.success);
            assert_eq!(p.status_color(Status::Detected), p.accent);
            assert_eq!(p.status_color(Status::Running), p.accent);
            assert_eq!(p.status_color(Status::Contradicted), p.danger);
            assert_eq!(p.status_color(Status::Failed), p.danger);
            assert_eq!(p.status_color(Status::Unknown), p.muted);
            assert_eq!(p.status_color(Status::Pending), p.warning);
        }
    }
}

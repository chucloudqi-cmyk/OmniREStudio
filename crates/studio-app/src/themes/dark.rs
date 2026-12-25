use egui::Color32;
use crate::design_system::colors::{mix, Palette};

/// Dark theme tokens from the OmniRE Studio visual specification.
pub fn palette() -> Palette {
    let bg = Color32::from_rgb(0x11, 0x15, 0x1B);
    let surface = Color32::from_rgb(0x18, 0x1F, 0x28);
    let elevated = Color32::from_rgb(0x20, 0x2A, 0x36);
    let border = Color32::from_rgb(0x30, 0x3D, 0x4C);
    let text = Color32::from_rgb(0xE6, 0xED, 0xF5);
    let muted = Color32::from_rgb(0x9A, 0xA9, 0xB9);
    let accent = Color32::from_rgb(0x6C, 0x9E, 0xFF);
    let success = Color32::from_rgb(0x42, 0xC9, 0x9A);
    let danger = Color32::from_rgb(0xEF, 0x6B, 0x6B);
    let warning = Color32::from_rgb(0xE3, 0xA6, 0x4F);
    Palette {
        is_light: false,
        bg,
        surface,
        elevated,
        border,
        text,
        muted,
        accent,
        success,
        danger,
        warning,
        hover: mix(surface, text, 0.06),
        selected: mix(surface, accent, 0.18),
        input_bg: Color32::from_rgb(0x0D, 0x12, 0x18),
        code_bg: Color32::from_rgb(0x0D, 0x12, 0x18),
        accent_soft: mix(surface, accent, 0.16),
        success_soft: mix(surface, success, 0.16),
        danger_soft: mix(surface, danger, 0.16),
        warning_soft: mix(surface, warning, 0.16),
        overlay: Color32::from_rgba_unmultiplied(5, 8, 12, 178),
    }
}

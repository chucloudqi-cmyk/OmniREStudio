use egui::Color32;
use crate::design_system::colors::{mix, Palette};

/// Light theme tokens from the OmniRE Studio visual specification.
pub fn palette() -> Palette {
    let bg = Color32::from_rgb(0xF5, 0xF7, 0xFA);
    let surface = Color32::from_rgb(0xFF, 0xFF, 0xFF);
    let elevated = Color32::from_rgb(0xED, 0xF1, 0xF5);
    let border = Color32::from_rgb(0xDC, 0xE3, 0xEB);
    let text = Color32::from_rgb(0x1B, 0x27, 0x35);
    let muted = Color32::from_rgb(0x68, 0x77, 0x89);
    let accent = Color32::from_rgb(0x35, 0x6F, 0xE5);
    let success = Color32::from_rgb(0x16, 0x8B, 0x65);
    let danger = Color32::from_rgb(0xC9, 0x3B, 0x3B);
    let warning = Color32::from_rgb(0xB8, 0x79, 0x16);
    Palette {
        is_light: true,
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
        hover: mix(surface, text, 0.04),
        selected: mix(surface, accent, 0.10),
        input_bg: surface,
        code_bg: Color32::from_rgb(0xF3, 0xF6, 0xF9),
        accent_soft: mix(surface, accent, 0.10),
        success_soft: mix(surface, success, 0.11),
        danger_soft: mix(surface, danger, 0.10),
        warning_soft: mix(surface, warning, 0.12),
        overlay: Color32::from_rgba_unmultiplied(20, 29, 39, 96),
    }
}

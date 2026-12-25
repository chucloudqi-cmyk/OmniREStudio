//! Compatibility exports for the modern UI. The old monolithic dark-neon UI was retired in the
//! M1–M4 refactor; design_system / themes / layout / pages / app now own the interface.

pub use crate::app::run_gui;
pub use crate::services::runtime_service::{default_data_dir, find_gguf_model, find_llama_server};

// Legacy dark palette constants retained only for the honest static UI-surface region mapper
// (ui_surface::paint_ui_surface) and its unit tests. New UI code uses themes::Theme tokens.
use egui::Color32;
pub const C_TEXT: Color32 = Color32::from_rgb(242, 247, 253);
pub const C_MUTED: Color32 = Color32::from_rgb(164, 179, 202);
pub const C_DIM: Color32 = Color32::from_rgb(120, 137, 162);
pub const C_BLUE: Color32 = Color32::from_rgb(59, 130, 246);
pub const C_CYAN: Color32 = Color32::from_rgb(34, 211, 238);
pub const C_GREEN: Color32 = Color32::from_rgb(52, 211, 153);
pub const C_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
pub const C_RED: Color32 = Color32::from_rgb(248, 113, 113);
pub const C_PURPLE: Color32 = Color32::from_rgb(167, 139, 250);
pub const C_TEAL: Color32 = Color32::from_rgb(45, 212, 191);
pub const C_BORDER: Color32 = Color32::from_rgb(46, 64, 94);

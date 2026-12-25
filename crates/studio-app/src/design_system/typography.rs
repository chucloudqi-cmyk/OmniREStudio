use std::fs;
use egui::{Context, FontData, FontDefinitions, FontFamily, FontId, TextStyle};
use crate::settings::ThemeDensity;
use super::spacing;
use super::tokens::{AUX_SIZE, BODY_SIZE, CODE_SIZE, MODULE_TITLE_SIZE, PAGE_TITLE_SIZE};

const CJK_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/msyh.ttc",
    "C:/Windows/Fonts/msyhbd.ttc",
    "C:/Windows/Fonts/NotoSansCJK-Regular.ttc",
    "C:/Windows/Fonts/simhei.ttf",
    "C:/Windows/Fonts/simsun.ttc",
    "C:/Windows/Fonts/msjh.ttc",
    "/System/Library/Fonts/PingFang.ttc",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
];

const LATIN_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/Inter-Regular.ttf",
    "C:/Windows/Fonts/InterVariable.ttf",
    "C:/Windows/Fonts/segoeui.ttf",
];

const MONO_CANDIDATES: &[&str] = &[
    "C:/Windows/Fonts/JetBrainsMono-Regular.ttf",
    "C:/Windows/Fonts/JetBrainsMono-Medium.ttf",
    "C:/Windows/Fonts/CascadiaCode.ttf",
    "C:/Windows/Fonts/CascadiaMono.ttf",
    "C:/Windows/Fonts/consola.ttf",
];

fn first_existing(candidates: &[&str]) -> Option<Vec<u8>> {
    candidates.iter().find_map(|path| fs::read(path).ok())
}

/// Install the font stack: latin (Inter / Segoe UI) → CJK (Microsoft YaHei / Noto Sans CJK),
/// and mono (JetBrains Mono / Cascadia Code) → CJK fallback.
pub fn install_fonts(ctx: &Context) {
    let mut fonts = FontDefinitions::default();
    if let Some(bytes) = first_existing(CJK_CANDIDATES) {
        fonts.font_data.insert("cjk".to_owned(), FontData::from_owned(bytes));
        if let Some(f) = fonts.families.get_mut(&FontFamily::Proportional) {
            f.push("cjk".to_owned());
        }
        if let Some(f) = fonts.families.get_mut(&FontFamily::Monospace) {
            f.push("cjk".to_owned());
        }
    }
    if let Some(bytes) = first_existing(LATIN_CANDIDATES) {
        fonts.font_data.insert("latin".to_owned(), FontData::from_owned(bytes));
        if let Some(f) = fonts.families.get_mut(&FontFamily::Proportional) {
            f.insert(0, "latin".to_owned());
        }
    }
    if let Some(bytes) = first_existing(MONO_CANDIDATES) {
        fonts.font_data.insert("mono".to_owned(), FontData::from_owned(bytes));
        if let Some(f) = fonts.families.get_mut(&FontFamily::Monospace) {
            f.insert(0, "mono".to_owned());
        }
    }
    ctx.set_fonts(fonts);
}

pub fn apply_text_styles(ctx: &Context, density: ThemeDensity) {
    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (TextStyle::Heading, FontId::new(PAGE_TITLE_SIZE, FontFamily::Proportional)),
        (TextStyle::Body, FontId::new(BODY_SIZE, FontFamily::Proportional)),
        (TextStyle::Button, FontId::new(BODY_SIZE, FontFamily::Proportional)),
        (TextStyle::Small, FontId::new(AUX_SIZE, FontFamily::Proportional)),
        (TextStyle::Monospace, FontId::new(CODE_SIZE, FontFamily::Monospace)),
    ]
    .into_iter()
    .collect();
    spacing::apply_density(&mut style, density);
    ctx.set_style(style);
}

pub fn page_title() -> FontId { FontId::new(PAGE_TITLE_SIZE, FontFamily::Proportional) }
pub fn module_title() -> FontId { FontId::new(MODULE_TITLE_SIZE, FontFamily::Proportional) }
pub fn body() -> FontId { FontId::new(BODY_SIZE, FontFamily::Proportional) }
pub fn aux() -> FontId { FontId::new(AUX_SIZE, FontFamily::Proportional) }
pub fn code() -> FontId { FontId::new(CODE_SIZE, FontFamily::Monospace) }

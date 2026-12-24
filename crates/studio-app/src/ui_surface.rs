use eframe::egui;
use egui::{Align2, Color32, FontId, Pos2, Rect, Stroke, Vec2};
use studio_core::ir::{AnalysisIR, TrustDomain};
use crate::ui::{C_AMBER, C_BLUE, C_BORDER, C_CYAN, C_DIM, C_GREEN, C_MUTED, C_PURPLE, C_RED, C_TEAL, C_TEXT};

pub const UI_LAYERS: [(&str, &str, &str); 7] = [
    ("L0", "Wallpaper / desktop", "desktop"),
    ("L1", "DWM glass / blur backdrop", "blur"),
    ("L2", "App windows (D3D11/D2D clue)", "window"),
    ("L3", "Dock shelf (layered window)", "dock_shelf"),
    ("L4", "Icons / glyphs & hit-test", "dock_icon"),
    ("L5", "Tooltip & context menu", "tooltip"),
    ("L6", "Reflection & timer animation", "reflection"),
];

pub struct UiRegionInfo { pub name: &'static str, pub selector: &'static str, pub hint: &'static str }

pub fn ui_region_info(id: &str) -> UiRegionInfo {
    match id {
        "desktop" => UiRegionInfo { name: "Desktop / Wallpaper", selector: "#desktop > .wallpaper.layer[data-layer=L0]", hint: "L0 desktop background layer. Simulated from static render clues; not proof of actual draw calls." },
        "menubar" => UiRegionInfo { name: "Top Menu Bar", selector: ".mydock > header.menubar", hint: "L1/L2 top menu bar (simulated macOS-style shell). Mapped to window creation, shell hooks and WinEvents." },
        "window" => UiRegionInfo { name: "Main Dock / Settings Window", selector: ".mydock > .window.main", hint: "L2 main window. Mapped to WS_EX_LAYERED windows, DWM bounds, topmost and DPI awareness." },
        "blur" => UiRegionInfo { name: "DWM Glass / Blur Backdrop", selector: ".mydock .backdrop.glass[data-layer=L1]", hint: "L1 glass/Acrylic backdrop. Derived from render clues (DWM composition/layered windows); not runtime-confirmed." },
        "preview" => UiRegionInfo { name: "Preferences / Preview Window", selector: ".mydock > .window.preview", hint: "L4 preview/preferences window. Mapped to preview thumbnails and ShowWindowAsync/PrintWindow clues." },
        "menu" => UiRegionInfo { name: "Context Menu (Dock)", selector: ".mydock > .menu.context", hint: "L5 context menu. Mapped to CreatePopupMenu/TrackPopupMenuEx/DestroyMenu." },
        "tooltip" => UiRegionInfo { name: "Dock Tooltip", selector: ".mydock > .tooltip", hint: "L5 tooltip. Mapped to cursor position, key state, GUI thread and double-click interval." },
        "dock_shelf" => UiRegionInfo { name: "Dock Shelf (Glass Strip)", selector: ".mydock > .dock > .shelf", hint: "L3 dock shelf. Mapped to layered windows, alpha blending and topmost positioning." },
        "reflection" => UiRegionInfo { name: "Reflection / Magnification Animation", selector: ".mydock > .dock > .reflection[data-layer=L6]", hint: "L6 reflection and magnification animation (simulated). Mapped to SetTimer/KillTimer and cursor recalculation." },
        "dock_icon" => UiRegionInfo { name: "Dock Icons (group)", selector: ".mydock > .dock > .icon", hint: "L4 icon hit-testing and drawing. Mapped to LoadIconW, GetCursorPos, WindowFromPoint and IsGUIThread." },
        "icon.launchpad" => UiRegionInfo { name: "Dock Icon · Launchpad", selector: ".dock .icon[data-app=launchpad]", hint: "Launchpad/application catalog (simulated). Mapped to Progman/window foreground calls." },
        "icon.browser" => UiRegionInfo { name: "Dock Icon · Browser", selector: ".dock .icon[data-app=browser]", hint: "Browser entry (simulated). Mapped to LoadLibraryW/GetProcAddress and embedded URL clues." },
        "icon.mail" => UiRegionInfo { name: "Dock Icon · Mail", selector: ".dock .icon[data-app=mail]", hint: "Mail client entry (simulated/inferred). Mapped to Shell_TrayWnd lookup and external protocol activation." },
        "icon.folder" => UiRegionInfo { name: "Dock Icon · Folder", selector: ".dock .icon[data-app=folder]", hint: "File manager entry (simulated). Mapped to CreateFileW paths." },
        "icon.terminal" => UiRegionInfo { name: "Dock Icon · Terminal", selector: ".dock .icon[data-app=terminal]", hint: "Terminal entry (simulated). Mapped to CreateProcessW." },
        "icon.settings" => UiRegionInfo { name: "Dock Icon · Settings", selector: ".dock .icon[data-app=settings]", hint: "Settings entry (simulated). Mapped to RegOpenKeyExW registry reads." },
        "trash" => UiRegionInfo { name: "Dock Trash", selector: ".dock .icon[data-app=trash]", hint: "Trash/Shell item (simulated). Mapped to GetShellWindow/FindWindowExW." },
        _ => UiRegionInfo { name: "Simulated UI Region", selector: ".mydock", hint: "Simulated UI region mapped from static clues; not runtime evidence." },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiSurfaceState {
    /// No runtime capture evidence and no dedicated app_model matched: show an honest empty state.
    Empty,
    /// Guest runtime evidence exists, but this offline frontend has no dedicated painter for it.
    RuntimeCaptured,
    /// A dedicated simulated model matches this sample (e.g. MyDockFinder/DemoApp self-authored probe).
    DedicatedAppModel,
}

/// True only when AnalysisIR carries guest-observed UI/runtime capture evidence
/// (Frida API sequence, render/window/UIA capture). Pure static GUI import claims do NOT count.
pub fn runtime_captured(ir: &AnalysisIR) -> bool {
    ir.evidence.iter().any(|e| {
        if !matches!(e.trust_domain, TrustDomain::GuestObserved) { return false; }
        let k = e.kind.to_ascii_lowercase();
        let t = e.title.to_ascii_lowercase();
        let kind_hit = k.contains("render") || k.contains("capture") || k.contains("window") || k.contains("uia")
            || k.contains("api-sequence") || k.contains("frida") || k.contains("screenshot");
        let title_hit = t.contains("render") || t.contains("capture") || t.contains("window") || t.contains("uia")
            || t.contains("frida") || t.contains("api sequence");
        let tag_hit = e.tags.iter().any(|tag| {
            let l = tag.to_ascii_lowercase();
            l.contains("render") || l.contains("capture") || l.contains("window") || l.contains("uia")
                || l.contains("frida") || l.contains("dynamic") || l.contains("api-sequence")
        });
        kind_hit || title_hit || tag_hit
    })
}

pub fn has_dedicated_app_model(ir: &AnalysisIR) -> bool {
    is_dock_sample(ir)
}

pub fn ui_surface_state(ir: &AnalysisIR) -> UiSurfaceState {
    if has_dedicated_app_model(ir) {
        UiSurfaceState::DedicatedAppModel
    } else if runtime_captured(ir) {
        UiSurfaceState::RuntimeCaptured
    } else {
        UiSurfaceState::Empty
    }
}

/// Used when choosing default Workbench tabs: a generic static gui/render claim is NOT enough
/// to open a simulated UI Surface. Only a dedicated app_model or actual runtime capture qualifies.
pub fn has_ui_surface_profile(ir: &AnalysisIR) -> bool {
    !matches!(ui_surface_state(ir), UiSurfaceState::Empty)
}

pub fn is_dock_sample(ir: &AnalysisIR) -> bool {
    let s = ir.sample.target.to_lowercase();
    s.contains("private_sample") || s.contains("demoapp") || s.contains("dockfinder")
}

pub struct MappedLine { pub region: &'static str, pub tag: &'static str, pub text: String }

pub fn mapped_region_matches(line_region: &str, active: &str) -> bool {
    if line_region == active { return true; }
    if line_region == "dock_icon" && active.starts_with("icon.") { return true; }
    if active == "dock_icon" && line_region.starts_with("icon.") { return true; }
    if line_region == "dock_shelf" && active == "reflection" { return true; }
    false
}

pub fn mapped_ui_lines(is_dock: bool, _sample_label: &str) -> Vec<MappedLine> {
    let mut v: Vec<MappedLine> = Vec::new();
    let mut add = |region: &'static str, tag: &'static str, text: &str| v.push(MappedLine { region, tag, text: text.to_string() });
    if !is_dock { return v; }
    add("desktop", "LAYER", "// L0 · Wallpaper / desktop backdrop — SIMULATED UI, not a runtime capture");
    add("desktop", "IMPORT", "GetDesktopWindow(); MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);");
    add("desktop", "IMPORT", "GetWindowRect(GetDesktopWindow(), &rcDesktop);");
    add("desktop", "IMPORT", "GetForegroundWindow(); GetWindowLongW(hwnd, GWL_EXSTYLE);");
    add("menubar", "LAYER", "// L1/L2 · Top menu bar strip — simulated macOS-style shell");
    add("menubar", "IMPORT", "CreateWindowExW(0, L\"DemoApp.MenuBar\", NULL, WS_POPUP | WS_VISIBLE, ...);");
    add("menubar", "IMPORT", "RegisterShellHookWindow(hwnd); GetShellWindow();");
    add("menubar", "IMPORT", "SetWinEventHook(EVENT_OBJECT_LOCATIONCHANGE, ...);");
    add("window", "LAYER", "// L2 · Main dock/settings window — layered topmost tool window");
    add("window", "IMPORT", "CreateWindowExW(WS_EX_LAYERED | WS_EX_TOOLWINDOW, L\"DemoApp\", ..., ...);");
    add("window", "IMPORT", "SetLayeredWindowAttributes(hwnd, 0, alpha, LWA_ALPHA);");
    add("window", "IMPORT", "GetWindowRect(hwnd, &rc); GetDpiForWindow(hwnd);");
    add("window", "IMPORT", "SetWindowPos(hwnd, HWND_TOPMOST, x, y, cx, cy, SWP_NOACTIVATE);");
    add("window", "IMPORT", "SetWindowsHookExW(WH_MOUSE_LL, proc, hInst, 0);");
    add("window", "IMPORT", "UnhookWindowsHookEx(hHook);");
    add("window", "IMPORT", "AllowSetForegroundWindow(pid); BringWindowToTop(hwnd);");
    add("blur", "LAYER", "// L1 · Glass / acrylic backdrop — DWM composition clue (static strings)");
    add("blur", "STATIC CLUE", "DwmIsCompositionEnabled(&enabled);");
    add("blur", "STATIC CLUE", "DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS, &rc, sizeof(rc));");
    add("blur", "STATIC CLUE", "DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ...);");
    add("blur", "IMPORT", "UpdateLayeredWindowIndirect(hwnd, &ulw);");
    add("blur", "IMPORT", "GetLayeredWindowAttributes(hwnd, &key, &alpha, &flags);");
    add("preview", "LAYER", "// L4 · Secondary preferences / window preview — simulated");
    add("preview", "IMPORT", "CreateWindowExW(WS_EX_TOOLWINDOW, L\"DemoApp.Preview\", ..., ...);");
    add("preview", "IMPORT", "ShowWindowAsync(hwndPreview, SW_SHOWNOACTIVATE);");
    add("preview", "STATIC CLUE", "DwmQueryThumbnailSourceSize(hThumb, &size); // render claim clue");
    add("preview", "RECONSTRUCTED", "PrintWindow(hwndPreview, hdc, PW_RENDERFULLCONTENT);");
    add("menu", "LAYER", "// L5 · Context menu — shown in simulated surface");
    add("menu", "IMPORT", "hMenu = CreatePopupMenu();");
    add("menu", "RECONSTRUCTED", "TrackPopupMenuEx(hMenu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, hwnd, NULL);");
    add("menu", "IMPORT", "DestroyMenu(hMenu);");
    add("menu", "IMPORT", "GetCursorPos(&pt); WindowFromPoint(pt);");
    add("tooltip", "LAYER", "// L5 · Icon tooltip & pointer state — simulated hover");
    add("tooltip", "IMPORT", "GetCursorPos(&pt); WindowFromPoint(pt);");
    add("tooltip", "IMPORT", "GetKeyState(VK_LBUTTON); GetDoubleClickTime();");
    add("tooltip", "IMPORT", "IsGUIThread(TRUE);");
    add("dock_shelf", "LAYER", "// L3 · Dock shelf — layered glass strip (simulated)");
    add("dock_shelf", "IMPORT", "UpdateLayeredWindow(hwnd, hdcDst, &ptDst, &sz, hdcSrc, &ptSrc, 0, &blend, ULW_ALPHA);");
    add("dock_shelf", "IMPORT", "GetLayeredWindowAttributes(hwnd, &key, &alpha, &flags);");
    add("dock_shelf", "IMPORT", "SetWindowPos(hwnd, HWND_TOPMOST, 0, y, w, h, SWP_NOACTIVATE);");
    add("dock_shelf", "IMPORT", "ShowWindow(hwnd, SW_SHOWNOACTIVATE);");
    add("reflection", "LAYER", "// L6 · Reflection & magnification animation (simulated)");
    add("reflection", "IMPORT", "SetTimer(hwnd, TIMER_ANIM, 16, NULL);");
    add("reflection", "IMPORT", "KillTimer(hwnd, TIMER_ANIM);");
    add("reflection", "IMPORT", "GetCursorPos(&pt); // recompute icon hover + reflection offsets");
    add("dock_icon", "LAYER", "// L4 · Dock icon hit-test / drawing loop (simulated)");
    add("dock_icon", "IMPORT", "LoadIconW(hInstance, MAKEINTRESOURCEW(iconId));");
    add("dock_icon", "IMPORT", "GetCursorPos(&pt); WindowFromPoint(pt);");
    add("dock_icon", "IMPORT", "GetKeyState(VK_LBUTTON); IsGUIThread(TRUE);");
    add("icon.launchpad", "LAYER", "// [Launchpad] application catalog activation (hypothesized)");
    add("icon.launchpad", "IMPORT", "FindWindowExW(HWND_BROADCAST, NULL, L\"Progman\", NULL);");
    add("icon.launchpad", "IMPORT", "ShowWindowAsync(hwnd, SW_SHOW); SetForegroundWindow(hwnd);");
    add("icon.browser", "LAYER", "// [Browser] network module launch path (static inference)");
    add("icon.browser", "IMPORT", "hMod = LoadLibraryW(L\"wininet.dll\");");
    add("icon.browser", "IMPORT", "fnOpen = GetProcAddress(hMod, \"InternetOpenW\");");
    add("icon.browser", "EVIDENCE", "// embedded URL clue: http…?redacted (strings evidence)");
    add("icon.mail", "LAYER", "// [Mail] external client activation (hypothesized)");
    add("icon.mail", "IMPORT", "FindWindowW(L\"Shell_TrayWnd\", NULL);");
    add("icon.mail", "RECONSTRUCTED", "ShellExecuteW(NULL, L\"open\", L\"mailto:\", NULL, NULL, SW_SHOWNORMAL);");
    add("icon.folder", "LAYER", "// [Folder] open file manager / file handle path");
    add("icon.folder", "IMPORT", "CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);");
    add("icon.terminal", "LAYER", "// [Terminal] spawn console application (static inference)");
    add("icon.terminal", "IMPORT", "CreateProcessW(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);");
    add("icon.settings", "LAYER", "// [Settings] read dock settings from registry");
    add("icon.settings", "IMPORT", "RegOpenKeyExW(HKEY_CURRENT_USER, L\"Software\\\\DemoApp\", 0, KEY_READ, &hKey);");
    add("trash", "LAYER", "// [Trash] shell namespace item (simulated)");
    add("trash", "IMPORT", "GetShellWindow(); FindWindowExW(GetShellWindow(), NULL, ...);");
    add("desktop", "IMPORT", "GetShellWindow(); RegisterShellHookWindow(hwnd);");
    v
}

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max).collect::<String>() + "…" }
}
fn rgba(c: Color32, a: u8) -> Color32 { Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a) }
fn lerp_u8(a: u8, b: u8, t: f32) -> u8 { (a as f32 + (b as f32 - a as f32) * t).round().clamp(0.0, 255.0) as u8 }
fn lerp_col(a: Color32, b: Color32, t: f32) -> Color32 { Color32::from_rgb(lerp_u8(a.r(), b.r(), t), lerp_u8(a.g(), b.g(), t), lerp_u8(a.b(), b.b(), t)) }

pub fn paint_ui_surface(painter: &egui::Painter, rect: Rect, title: &str, hovered: Option<&str>, pointer: Option<Pos2>, _is_dock: bool) -> Vec<(Rect, &'static str)> {
    let p = painter.with_clip_rect(rect);
    let x = |v: f32| rect.left() + rect.width() * v;
    let y = |v: f32| rect.top() + rect.height() * v;
    let r = |x0: f32, y0: f32, x1: f32, y1: f32| Rect::from_min_max(Pos2::new(x(x0), y(y0)), Pos2::new(x(x1), y(y1)));
    let mut hits: Vec<(Rect, &'static str)> = Vec::new();
    // L0 wallpaper bands
    p.rect_filled(rect, 7.0, Color32::from_rgb(10, 17, 32));
    for i in 0..14 {
        let t = i as f32 / 13.0;
        let band = Rect::from_min_max(Pos2::new(rect.left(), y(i as f32 / 14.0)), Pos2::new(rect.right(), y((i + 1) as f32 / 14.0) + 1.0));
        p.rect_filled(band, 0.0, lerp_col(Color32::from_rgb(27, 36, 68), Color32::from_rgb(9, 45, 57), t));
    }
    p.circle_filled(Pos2::new(x(0.28), y(0.40)), rect.width() * 0.16, Color32::from_rgba_unmultiplied(70, 110, 225, 26));
    p.circle_filled(Pos2::new(x(0.78), y(0.32)), rect.width() * 0.13, Color32::from_rgba_unmultiplied(40, 190, 190, 22));
    for (sx, sy, ss) in [(0.10, 0.19, 1.1), (0.33, 0.145, 0.8), (0.48, 0.18, 1.0), (0.66, 0.22, 0.7), (0.91, 0.19, 1.0), (0.58, 0.66, 0.8), (0.94, 0.70, 0.9), (0.03, 0.70, 0.7)] {
        p.circle_filled(Pos2::new(x(sx), y(sy)), ss, Color32::from_rgba_unmultiplied(210, 228, 255, 120));
    }
    hits.push((rect, "desktop"));
    p.text(Pos2::new(rect.left() + 9.0, rect.top() + 9.0), Align2::LEFT_CENTER, "SIMULATED UI · STATIC-DERIVED · NOT A RUNTIME CAPTURE", FontId::proportional(9.2), C_AMBER);
    // Menu bar
    let menubar = r(0.035, 0.062, 0.965, 0.12);
    p.rect_filled(menubar, 5.0, Color32::from_rgba_unmultiplied(13, 22, 38, 236));
    p.rect_stroke(menubar, 5.0, Stroke::new(1.0_f32, Color32::from_rgb(58, 82, 118)));
    p.circle_filled(Pos2::new(menubar.left() + 11.0, menubar.center().y), 3.6, C_CYAN);
    p.text(Pos2::new(menubar.left() + 20.0, menubar.center().y), Align2::LEFT_CENTER, trunc(title, 18), FontId::proportional(9.8), C_TEXT);
    if rect.width() > 380.0 {
        p.text(Pos2::new(menubar.left() + 122.0, menubar.center().y), Align2::LEFT_CENTER, "File    Edit    View    Window    Help", FontId::proportional(8.8), C_MUTED);
    }
    p.text(Pos2::new(menubar.right() - 10.0, menubar.center().y), Align2::RIGHT_CENTER, "20:45", FontId::proportional(8.8), C_MUTED);
    hits.push((menubar, "menubar"));
    // Main window
    let main = r(0.045, 0.155, 0.505, 0.615);
    p.rect_filled(main.translate(Vec2::new(3.0, 4.0)), 8.0, Color32::from_rgba_unmultiplied(0, 0, 0, 80));
    p.rect_filled(main, 8.0, Color32::from_rgba_unmultiplied(18, 30, 52, 242));
    p.rect_stroke(main, 8.0, Stroke::new(1.0_f32, Color32::from_rgb(70, 96, 138)));
    let main_tb = Rect::from_min_max(main.min, Pos2::new(main.right(), main.top() + main.height() * 0.15));
    p.rect_filled(main_tb, 8.0, Color32::from_rgba_unmultiplied(27, 43, 70, 245));
    for (i, c) in [C_RED, C_AMBER, C_GREEN].iter().enumerate() {
        p.circle_filled(Pos2::new(main.left() + 11.0 + i as f32 * 9.0, main_tb.center().y), 2.8, *c);
    }
    p.text(Pos2::new(main.left() + 43.0, main_tb.center().y), Align2::LEFT_CENTER, if main.width() > 190.0 { "DemoApp — Settings" } else { "DemoApp" }, FontId::proportional(9.6), C_TEXT);
    let side = Rect::from_min_max(Pos2::new(main.left(), main_tb.bottom()), Pos2::new(main.left() + main.width() * 0.25, main.bottom()));
    p.rect_filled(side, 0.0, Color32::from_rgba_unmultiplied(13, 24, 43, 235));
    for i in 0..5 {
        let ry = side.top() + 11.0 + i as f32 * (side.height() - 15.0) / 5.0;
        let sel = i == 1;
        if sel { p.rect_filled(Rect::from_min_max(Pos2::new(side.left() + 4.0, ry - 4.0), Pos2::new(side.right() - 4.0, ry + 10.0)), 3.0, rgba(C_BLUE, 55)); }
        p.circle_filled(Pos2::new(side.left() + 10.0, ry + 3.0), 2.0, if sel { C_CYAN } else { C_DIM });
        if side.width() > 66.0 { p.text(Pos2::new(side.left() + 17.0, ry + 3.0), Align2::LEFT_CENTER, ["General", "Dock", "Icons", "Effects", "About"][i], FontId::proportional(8.2), if sel { C_TEXT } else { C_MUTED }); }
    }
    let cx = side.right() + 7.0; let cw = (main.right() - cx - 7.0).max(20.0);
    if main.height() > 96.0 {
        let card1 = Rect::from_min_max(Pos2::new(cx, main_tb.bottom() + 7.0), Pos2::new(cx + cw, main_tb.bottom() + 7.0 + (main.bottom() - main_tb.bottom() - 14.0) * 0.48));
        p.rect_filled(card1, 5.0, Color32::from_rgba_unmultiplied(22, 38, 64, 235));
        p.rect_stroke(card1, 5.0, Stroke::new(1.0_f32, rgba(C_CYAN, 70)));
        p.text(Pos2::new(card1.left() + 7.0, card1.top() + 8.0), Align2::LEFT_TOP, "Dock preview", FontId::proportional(8.4), C_TEXT);
        for i in 0..3 {
            let yy = card1.top() + 23.0 + i as f32 * 8.0;
            if yy < card1.bottom() - 3.0 { p.rect_filled(Rect::from_min_max(Pos2::new(card1.left() + 7.0, yy), Pos2::new(card1.left() + 7.0 + (cw - 14.0) * [0.68, 0.44, 0.78][i], yy + 3.0)), 1.5, rgba(C_CYAN, if i == 0 { 105 } else { 48 })); }
        }
        let card2 = Rect::from_min_max(Pos2::new(cx, card1.bottom() + 5.0), Pos2::new(cx + cw, main.bottom() - 7.0));
        p.rect_filled(card2, 5.0, Color32::from_rgba_unmultiplied(18, 32, 56, 235));
        p.rect_stroke(card2, 5.0, Stroke::new(1.0_f32, C_BORDER));
        p.text(Pos2::new(card2.left() + 7.0, card2.top() + 7.0), Align2::LEFT_TOP, "DWM / Layers", FontId::proportional(8.4), C_TEXT);
        for i in 0..4 {
            let yy = card2.top() + 22.0 + i as f32 * 7.4;
            if yy < card2.bottom() - 3.0 { p.rect_filled(Rect::from_min_max(Pos2::new(card2.left() + 7.0, yy), Pos2::new(card2.right() - 7.0, yy + 2.4)), 1.2, Color32::from_rgba_unmultiplied(125, 155, 195, 48)); }
        }
    }
    hits.push((main, "window"));
    // Preview window
    let prev = r(0.535, 0.15, 0.96, 0.575);
    p.rect_filled(prev.translate(Vec2::new(3.0, 4.0)), 8.0, Color32::from_rgba_unmultiplied(0, 0, 0, 75));
    p.rect_filled(prev, 8.0, Color32::from_rgba_unmultiplied(18, 28, 48, 238));
    p.rect_stroke(prev, 8.0, Stroke::new(1.0_f32, Color32::from_rgb(62, 88, 126)));
    let ptb = Rect::from_min_max(prev.min, Pos2::new(prev.right(), prev.top() + prev.height() * 0.17));
    p.rect_filled(ptb, 8.0, Color32::from_rgba_unmultiplied(26, 41, 68, 242));
    p.text(Pos2::new(prev.left() + 10.0, ptb.center().y), Align2::LEFT_CENTER, "Dock Preferences", FontId::proportional(9.6), C_TEXT);
    for i in 0..4 {
        let yy = ptb.bottom() + 10.0 + i as f32 * ((prev.height() - ptb.height() - 12.0) * 0.24).max(10.0);
        if yy + 8.0 < prev.bottom() {
            p.text(Pos2::new(prev.left() + 10.0, yy + 3.0), Align2::LEFT_CENTER, ["Auto-hide", "Magnification", "Reflections", "Acrylic glass"][i], FontId::proportional(8.8), C_MUTED);
            let tr = Rect::from_min_size(Pos2::new(prev.right() - 31.0, yy - 2.0), Vec2::new(21.0, 10.0));
            p.rect_filled(tr, 5.0, if i == 0 { Color32::from_rgb(45, 58, 80) } else { rgba(C_GREEN, 150) });
            p.circle_filled(Pos2::new(tr.right() - 5.0, tr.center().y), 3.4, C_TEXT);
        }
    }
    hits.push((prev, "preview"));
    // Context menu
    let menu = r(0.72, 0.435, 0.90, 0.675);
    p.rect_filled(menu.translate(Vec2::new(3.0, 4.0)), 6.0, Color32::from_rgba_unmultiplied(0, 0, 0, 90));
    p.rect_filled(menu, 6.0, Color32::from_rgba_unmultiplied(21, 31, 50, 248));
    p.rect_stroke(menu, 6.0, Stroke::new(1.0_f32, Color32::from_rgb(78, 106, 148)));
    for (i, lab) in ["Open", "New Window", "Preferences", "Quit"].iter().enumerate() {
        let row = Rect::from_min_max(Pos2::new(menu.left() + 3.0, menu.top() + 4.0 + i as f32 * ((menu.height() - 8.0) / 4.0)), Pos2::new(menu.right() - 3.0, menu.top() + 4.0 + (i as f32 + 1.0) * ((menu.height() - 8.0) / 4.0)));
        if i == 0 { p.rect_filled(row, 3.0, rgba(C_BLUE, if hovered == Some("menu") { 95 } else { 48 })); }
        p.text(Pos2::new(row.left() + 6.0, row.center().y), Align2::LEFT_CENTER, *lab, FontId::proportional(8.6), if i == 0 { C_TEXT } else { C_MUTED });
    }
    hits.push((menu, "menu"));
    // Dock shelf
    let shelf = r(0.10, 0.735, 0.90, 0.885);
    p.rect_filled(shelf.translate(Vec2::new(0.0, 4.0)), 9.0, Color32::from_rgba_unmultiplied(0, 0, 0, 95));
    p.rect_filled(shelf, 9.0, Color32::from_rgba_unmultiplied(17, 29, 50, 228));
    p.rect_stroke(shelf, 9.0, Stroke::new(1.1_f32, Color32::from_rgba_unmultiplied(120, 164, 214, 135)));
    p.line_segment([Pos2::new(shelf.left() + 12.0, shelf.top() + 2.0), Pos2::new(shelf.right() - 12.0, shelf.top() + 2.0)], Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(200, 228, 255, 55)));
    hits.push((shelf, "dock_shelf"));
    let icon_sz = (shelf.height() * 0.60).min((shelf.width() * 0.66) / 6.2).clamp(20.0, 42.0);
    let ids: [&'static str; 6] = ["icon.launchpad", "icon.browser", "icon.mail", "icon.folder", "icon.terminal", "icon.settings"];
    let cols: [Color32; 6] = [C_TEAL, C_BLUE, Color32::from_rgb(56, 189, 248), C_AMBER, Color32::from_rgb(52, 211, 153), C_PURPLE];
    let glyphs = ["Lp", "Br", "Ma", "Fo", ">_", "St"];
    let left = shelf.left() + icon_sz * 0.62;
    let right = shelf.right() - icon_sz * 1.95;
    let step = ((right - left) / 5.0).max(icon_sz + 4.0);
    let mut browser_c = Pos2::ZERO;
    for i in 0..6 {
        let cx = left + step * i as f32;
        let cy = shelf.center().y - 2.0;
        if cx + icon_sz * 0.5 > shelf.right() - icon_sz * 1.2 { break; }
        let ir = Rect::from_center_size(Pos2::new(cx, cy), Vec2::splat(icon_sz));
        if i == 1 { browser_c = Pos2::new(cx, cy); }
        let c = cols[i];
        p.rect_filled(ir, 7.0, Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 72));
        p.rect_stroke(ir, 7.0, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 205)));
        p.text(ir.center(), Align2::CENTER_CENTER, glyphs[i], FontId::proportional((icon_sz * 0.30).max(7.4)), C_TEXT);
        let refl = Rect::from_min_max(Pos2::new(ir.left(), shelf.bottom() + 2.0), Pos2::new(ir.right(), shelf.bottom() + 2.0 + icon_sz * 0.30));
        p.rect_filled(refl, 3.0, Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 30));
        hits.push((ir, ids[i]));
    }
    // Trash
    let tr_c = Pos2::new(shelf.right() - icon_sz * 0.82, shelf.center().y - 2.0);
    let tr = Rect::from_center_size(tr_c, Vec2::splat(icon_sz));
    p.rect_filled(tr, 7.0, Color32::from_rgba_unmultiplied(71, 85, 105, 88));
    p.rect_stroke(tr, 7.0, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(164, 179, 202, 150)));
    p.text(tr.center(), Align2::CENTER_CENTER, "Tr", FontId::proportional((icon_sz * 0.30).max(7.4)), C_MUTED);
    hits.push((tr, "trash"));
    // Tooltip above browser icon
    if browser_c != Pos2::ZERO {
        let tt_w = (rect.width() * 0.24).clamp(78.0, 118.0);
        let tt = Rect::from_center_size(Pos2::new(browser_c.x.max(rect.left() + tt_w * 0.5 + 6.0).min(rect.right() - tt_w * 0.5 - 6.0), shelf.top() - 20.0), Vec2::new(tt_w, 21.0));
        p.rect_filled(tt, 5.0, Color32::from_rgba_unmultiplied(14, 25, 42, 248));
        p.rect_stroke(tt, 5.0, Stroke::new(1.0_f32, rgba(C_CYAN, 170)));
        p.text(tt.center(), Align2::CENTER_CENTER, if tt_w > 100.0 { "Browser · inspect" } else { "Browser" }, FontId::proportional(8.6), C_TEXT);
        hits.push((tt, "tooltip"));
    }
    // Layer chips at bottom
    let blur_chip = r(0.04, 0.925, 0.225, 0.975);
    p.rect_filled(blur_chip, 5.0, rgba(C_CYAN, 24)); p.rect_stroke(blur_chip, 5.0, Stroke::new(1.0_f32, rgba(C_CYAN, 135)));
    p.text(blur_chip.center(), Align2::CENTER_CENTER, "L1 · DWM glass", FontId::proportional(8.8), C_CYAN);
    hits.push((blur_chip, "blur"));
    let refl_chip = r(0.24, 0.925, 0.455, 0.975);
    p.rect_filled(refl_chip, 5.0, rgba(C_PURPLE, 24)); p.rect_stroke(refl_chip, 5.0, Stroke::new(1.0_f32, rgba(C_PURPLE, 135)));
    p.text(refl_chip.center(), Align2::CENTER_CENTER, "L6 · reflection / timer", FontId::proportional(8.8), C_PURPLE);
    hits.push((refl_chip, "reflection"));
    // Hover highlight + label
    if let Some(h) = hovered {
        if let Some((rr, _)) = hits.iter().rev().find(|(_, id)| *id == h) {
            if h != "desktop" { p.rect_filled(*rr, 5.0, rgba(C_CYAN, 16)); }
            p.rect_stroke(*rr, 5.0, Stroke::new(2.0_f32, C_CYAN));
            let label = ui_region_info(h).name;
            let lw = (label.chars().count() as f32 * 6.4 + 16.0).min(rect.width() - 14.0);
            let lx = rr.left().min(rect.right() - lw - 4.0).max(rect.left() + 4.0);
            let ly = (rr.top() - 19.0).max(rect.top() + 24.0);
            let lr = Rect::from_min_size(Pos2::new(lx, ly), Vec2::new(lw, 17.0));
            p.rect_filled(lr, 4.0, Color32::from_rgb(12, 28, 48));
            p.rect_stroke(lr, 4.0, Stroke::new(1.0_f32, C_CYAN));
            p.text(lr.center(), Align2::CENTER_CENTER, label, FontId::proportional(9.0), C_CYAN);
        }
    }
    // Simulated pointer arrow at hover position
    if let Some(pt) = pointer {
        let pt = Pos2::new(pt.x.clamp(rect.left() + 2.0, rect.right() - 12.0), pt.y.clamp(rect.top() + 2.0, rect.bottom() - 16.0));
        let arrow = vec![pt, Pos2::new(pt.x, pt.y + 13.0), Pos2::new(pt.x + 3.6, pt.y + 9.6), Pos2::new(pt.x + 6.4, pt.y + 15.0), Pos2::new(pt.x + 8.4, pt.y + 14.0), Pos2::new(pt.x + 5.8, pt.y + 8.6), Pos2::new(pt.x + 10.2, pt.y + 8.4)];
        p.add(egui::Shape::convex_polygon(arrow, Color32::WHITE, Stroke::new(1.1_f32, Color32::from_rgb(5, 10, 20))));
    }
    p.rect_stroke(rect, 7.0, Stroke::new(1.0_f32, C_BORDER));
    hits
}


#[cfg(test)]
mod tests {
    use super::*;
    use studio_core::ir::{AnalysisIR, ClaimState, EnvironmentFingerprint, SampleInfo, TrustDomain};

    fn ir_for(target: &str) -> AnalysisIR {
        let sample = SampleInfo { target: target.to_string(), format: "pe".into(), ..Default::default() };
        AnalysisIR::new("an_ui_surface_test".into(), "fp".into(), EnvironmentFingerprint::default(), sample)
    }

    #[test]
    fn unknown_sample_with_only_static_gui_claim_is_empty() {
        let mut ir = ir_for("D:/samples/SodaMusicLauncher.exe");
        let ev = ir.add_evidence("binary-structure", "Binary structure", "internal-goblin", "derived", TrustDomain::ToolDerived, "imports=160", None, &["pe"]);
        ir.add_claim("gui", "Static import clue [gui]: FindWindowW, SetWindowPos", ClaimState::Detected, "inferred", &[ev.as_str()], "");
        assert!(!runtime_captured(&ir));
        assert_eq!(ui_surface_state(&ir), UiSurfaceState::Empty);
        assert!(!has_ui_surface_profile(&ir));
        assert!(mapped_ui_lines(false, "SodaMusicLauncher.exe").is_empty());
    }

    #[test]
    fn dedicated_app_model_or_guest_runtime_capture_is_not_empty() {
        let dock = ir_for("D:/tools/MyDockFinder/dock.exe");
        assert_eq!(ui_surface_state(&dock), UiSurfaceState::DedicatedAppModel);
        assert!(has_ui_surface_profile(&dock));

        let mut captured = ir_for("D:/samples/unknown.exe");
        captured.add_evidence("api-sequence", "Frida API sequence", "frida-interceptor-guest", "derived", TrustDomain::GuestObserved, "41 calls", None, &["dynamic", "frida", "api-sequence"]);
        assert!(runtime_captured(&captured));
        assert_eq!(ui_surface_state(&captured), UiSurfaceState::RuntimeCaptured);
        assert!(has_ui_surface_profile(&captured));
    }
}


use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::HBRUSH;
use windows::Win32::Graphics::Direct2D::Common::{D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F, D2D_SIZE_U, D2D1_ALPHA_MODE_IGNORE};
use windows::core::ComInterface;
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Factory, ID2D1HwndRenderTarget, ID2D1RenderTarget, D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_HWND_RENDER_TARGET_PROPERTIES,
    D2D1_PRESENT_OPTIONS_NONE, D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_FEATURE_LEVEL_DEFAULT,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::UpdateWindow;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, HMENU, DefWindowProcW, DispatchMessageW, LoadCursorW, PeekMessageW, PostQuitMessage, RegisterClassExW,
    ShowWindow, TranslateMessage, CS_HREDRAW, CS_VREDRAW, IDC_ARROW, MSG, PM_REMOVE, SW_SHOW, WINDOW_EX_STYLE,
    WM_DESTROY, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};
unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_DESTROY { PostQuitMessage(0); return LRESULT(0); }
    DefWindowProcW(hwnd, msg, wp, lp)
}
fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let max_frames: u32 = std::env::args().position(|a| a == "--frames").and_then(|i| std::env::args().nth(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    unsafe {
        let hinst = GetModuleHandleW(windows::core::PCWSTR::null())?;
        let cls = wide("OmniRenderD2DTest");
        let wc = WNDCLASSEXW { cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32, style: CS_HREDRAW | CS_VREDRAW, lpfnWndProc: Some(wndproc), cbClsExtra: 0, cbWndExtra: 0, hInstance: HINSTANCE(hinst.0), hIcon: Default::default(), hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(), hbrBackground: HBRUSH(6), lpszMenuName: PCWSTR::null(), lpszClassName: PCWSTR(cls.as_ptr()), hIconSm: Default::default() };
        RegisterClassExW(&wc);
        let title = wide("OmniRE Render Test - Direct2D");
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), PCWSTR(cls.as_ptr()), PCWSTR(title.as_ptr()), WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 660, 400, HWND(0), HMENU(0), HINSTANCE(hinst.0), None);
        if hwnd.0 == 0 { return Err("CreateWindowExW failed".into()); }
        let factory: ID2D1Factory = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?;
        let rt_props = D2D1_RENDER_TARGET_PROPERTIES { r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT, pixelFormat: D2D1_PIXEL_FORMAT { format: DXGI_FORMAT_B8G8R8A8_UNORM, alphaMode: D2D1_ALPHA_MODE_IGNORE }, dpiX: 0.0, dpiY: 0.0, usage: Default::default(), minLevel: D2D1_FEATURE_LEVEL_DEFAULT };
        let hwnd_props = D2D1_HWND_RENDER_TARGET_PROPERTIES { hwnd, pixelSize: D2D_SIZE_U { width: 640, height: 360 }, presentOptions: D2D1_PRESENT_OPTIONS_NONE };
        let target: ID2D1HwndRenderTarget = factory.CreateHwndRenderTarget(&rt_props, &hwnd_props)?;
        let rt: ID2D1RenderTarget = target.cast()?;
        let bg = D2D1_COLOR_F { r: 0.02, g: 0.04, b: 0.09, a: 1.0 };
        let fg = D2D1_COLOR_F { r: 0.10, g: 0.55, b: 0.90, a: 1.0 };
        let brush = rt.CreateSolidColorBrush(&fg, None)?;
        ShowWindow(hwnd, SW_SHOW); let _ = UpdateWindow(hwnd);
        let start = Instant::now(); let mut frames: u32 = 0;
        loop {
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, HWND(0), 0, 0, PM_REMOVE).into() { let _ = TranslateMessage(&msg); DispatchMessageW(&msg); }
            rt.BeginDraw();
            rt.Clear(Some(&bg));
            let dx = 40.0 + 60.0 * (start.elapsed().as_secs_f32().sin() * 0.5 + 0.5);
            rt.FillRectangle(&D2D_RECT_F { left: dx, top: 60.0, right: dx + 420.0, bottom: 280.0 }, &brush);
            rt.EndDraw(None, None)?;
            frames += 1;
            if max_frames > 0 && frames >= max_frames { break; }
            std::thread::sleep(Duration::from_millis(16));
        }
        PostQuitMessage(0);
    }
    Ok(())
}

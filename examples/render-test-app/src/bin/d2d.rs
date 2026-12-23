#[path = "../common.rs"]
mod common;

use std::time::Duration;
use windows::core::{PCWSTR, ComInterface};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM, HANDLE};
use windows::Win32::Graphics::Direct2D::Common::{D2D1_COLOR_F, D2D1_PIXEL_FORMAT, D2D_RECT_F};
use windows::Win32::Graphics::Direct2D::{
    D2D1CreateFactory, ID2D1Factory, ID2D1DCRenderTarget, ID2D1RenderTarget, D2D1_FACTORY_TYPE_SINGLE_THREADED,
    D2D1_RENDER_TARGET_PROPERTIES, D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_FEATURE_LEVEL_DEFAULT,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBRUSH, SRCCOPY,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, CreateWindowExW, HMENU, DefWindowProcW, LoadCursorW, PostQuitMessage,
    RegisterClassExW, ShowWindow, CS_HREDRAW, CS_VREDRAW, IDC_ARROW, SW_SHOW,
    WINDOW_EX_STYLE, WM_DESTROY, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_DESTROY { PostQuitMessage(0); return LRESULT(0); }
    DefWindowProcW(hwnd, msg, wp, lp)
}

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let max_frames: u32 = std::env::args().position(|a| a == "--frames").and_then(|i| std::env::args().nth(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    unsafe {
        let hinst = GetModuleHandleW(PCWSTR::null())?;
        let cls = wide("OmniRenderD2DTest");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW, lpfnWndProc: Some(wndproc), cbClsExtra: 0, cbWndExtra: 0,
            hInstance: HINSTANCE(hinst.0), hIcon: Default::default(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(), hbrBackground: HBRUSH(0),
            lpszMenuName: PCWSTR::null(), lpszClassName: PCWSTR(cls.as_ptr()), hIconSm: Default::default(),
        };
        RegisterClassExW(&wc);
        let title = wide("OmniRE Render Test - Direct2D");
        let sw = 640u32; let sh = 360u32;
        let mut wr = RECT { left: 0, top: 0, right: sw as i32, bottom: sh as i32 };
        AdjustWindowRect(&mut wr, WS_OVERLAPPEDWINDOW, false)?;
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), PCWSTR(cls.as_ptr()), PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, wr.right - wr.left, wr.bottom - wr.top,
            HWND(0), HMENU(0), HINSTANCE(hinst.0), None);
        if hwnd.0 == 0 { return Err("CreateWindowExW failed".into()); }

        // Direct2D DC render target backed by an owned top-down 32-bit DIB section. The exact DIB
        // bytes are the presented pixels and are hashed after EndDraw; BitBlt presents them to the window.
        let screen_dc = GetDC(HWND(0));
        let mem_dc = CreateCompatibleDC(screen_dc);
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: sw as i32, biHeight: -(sh as i32), biPlanes: 1, biBitCount: 32,
                biCompression: BI_RGB.0, biSizeImage: sw * sh * 4, ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let bmp = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, HANDLE(0), 0)?;
        let old = SelectObject(mem_dc, bmp);
        if bits.is_null() { return Err("CreateDIBSection returned null bits".into()); }

        let factory: ID2D1Factory = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None)?;
        let rt_props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT { format: DXGI_FORMAT_B8G8R8A8_UNORM, alphaMode: windows::Win32::Graphics::Direct2D::Common::D2D1_ALPHA_MODE_IGNORE },
            dpiX: 0.0, dpiY: 0.0, usage: Default::default(), minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        let dc_target: ID2D1DCRenderTarget = factory.CreateDCRenderTarget(&rt_props)?;
        let rt: ID2D1RenderTarget = dc_target.cast()?;
        let bg = D2D1_COLOR_F { r: 0.02, g: 0.04, b: 0.09, a: 1.0 };
        let fg = D2D1_COLOR_F { r: 0.10, g: 0.55, b: 0.90, a: 1.0 };
        let brush = rt.CreateSolidColorBrush(&fg, None)?;
        let draw_rect = RECT { left: 0, top: 0, right: sw as i32, bottom: sh as i32 };
        ShowWindow(hwnd, SW_SHOW);
        let row_pitch = (sw as usize) * 4;
        let frame_count = if max_frames == 0 { 5 } else { max_frames };
        for idx in 0..frame_count {
            dc_target.BindDC(mem_dc, &draw_rect)?;
            rt.BeginDraw();
            rt.Clear(Some(&bg));
            let dx = 40.0 + (idx as f32 * 17.0) % 120.0;
            rt.FillRectangle(&D2D_RECT_F { left: dx, top: 60.0, right: dx + 420.0, bottom: 280.0 }, &brush);
            rt.EndDraw(None, None)?;

            // Read the exact DIB pixels rendered by Direct2D (tight 640x360 BGRA8).
            let raw = std::slice::from_raw_parts(bits as *const u8, row_pitch * sh as usize);
            let capture_tick = common::now_ticks();
            let (pixel_hash, canonical_bytes) = common::canonical_pixel_hash(raw, sw, sh, row_pitch, "B8G8R8A8_UNORM", "srgb")?;
            let frame_id = format!("d2d-frame-{:04}", idx + 1);

            let win_dc = GetDC(hwnd);
            let _ = BitBlt(win_dc, 0, 0, sw as i32, sh as i32, mem_dc, 0, 0, SRCCOPY);
            ReleaseDC(hwnd, win_dc);
            let present_tick = common::now_ticks();
            let qpc_freq_hz = common::frequency();
            let record = serde_json::json!({
                "frameId": frame_id.clone(),
                "captureQpcTicks": capture_tick,
                "presentQpcTicks": present_tick,
                "qpcFreqHz": qpc_freq_hz,
                "width": sw,
                "height": sh,
                "rowPitch": row_pitch,
                "sourceFormat": "B8G8R8A8_UNORM",
                "colorSpace": "srgb",
                "alphaMode": "straight",
                "pixelStatus": "available",
                "pixelHash": {
                    "algorithm": "sha256", "domain": "omni-render-pixel/v1", "value": pixel_hash,
                    "width": sw, "height": sh, "rowPitch": row_pitch,
                    "sourceFormat": "B8G8R8A8_UNORM", "colorSpace": "srgb", "alphaMode": "straight",
                    "canonicalBytes": canonical_bytes
                },
                "presenter": "ID2D1DCRenderTarget::EndDraw + GDI BitBlt present",
                "pipelineEvents": [
                    {"event": "BeginDraw", "frameId": frame_id.clone(), "guestQpcTicks": capture_tick},
                    {"event": "Clear", "frameId": frame_id.clone()},
                    {"event": "FillRectangle", "frameId": frame_id.clone()},
                    {"event": "EndDraw", "frameId": frame_id.clone(), "guestQpcTicks": capture_tick},
                    {"event": "Present", "frameId": frame_id.clone(), "guestQpcTicks": present_tick, "source": "self-authored-target"}
                ],
                "apiCoverage": {
                    "status": "partial",
                    "methodsObserved": ["ID2D1RenderTarget::BeginDraw", "ID2D1RenderTarget::Clear", "ID2D1RenderTarget::FillRectangle", "ID2D1RenderTarget::EndDraw", "GDI BitBlt present"],
                    "missing": ["full Direct2D effect/brush/geometry API coverage", "DXGI swapchain present"]
                }
            });
            println!("{}", serde_json::to_string(&record).unwrap_or_default());
            std::thread::sleep(Duration::from_millis(16));
        }
        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        ReleaseDC(HWND(0), screen_dc);
        let _ = hwnd;
        PostQuitMessage(0);
    }
    Ok(())
}

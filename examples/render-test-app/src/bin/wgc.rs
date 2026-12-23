#[path = "../common.rs"]
mod common;

use std::io::Write;
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM, HANDLE};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBRUSH, SRCCOPY, UpdateWindow,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    AdjustWindowRect, CreateWindowExW, DefWindowProcW, DispatchMessageW, LoadCursorW, PeekMessageW,
    RegisterClassExW, ShowWindow, TranslateMessage, CS_HREDRAW, CS_VREDRAW, IDC_ARROW, MSG,
    PM_REMOVE, SW_SHOW, WINDOW_EX_STYLE, WM_DESTROY, WM_ERASEBKGND, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_ERASEBKGND { return LRESULT(1); }
    if msg == WM_DESTROY { windows::Win32::UI::WindowsAndMessaging::PostQuitMessage(0); return LRESULT(0); }
    DefWindowProcW(hwnd, msg, wp, lp)
}

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
fn arg_value(args: &[String], key: &str) -> Option<String> { args.iter().position(|a| a == key).and_then(|i| args.get(i + 1)).cloned() }

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let frames: u32 = arg_value(&args, "--frames").and_then(|s| s.parse().ok()).unwrap_or(5).clamp(1, 32);
    let hold_ms: u64 = arg_value(&args, "--hold-ms").and_then(|s| s.parse().ok()).unwrap_or(250).clamp(50, 5000);
    let evidence_file = arg_value(&args, "--evidence-file").ok_or("--evidence-file <guest path> is required")?;
    let mut ev = std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(&evidence_file)?;

    unsafe {
        let hinst = GetModuleHandleW(PCWSTR::null())?;
        let cls = wide("OmniRenderWGCTest");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW, lpfnWndProc: Some(wndproc), cbClsExtra: 0, cbWndExtra: 0,
            hInstance: HINSTANCE(hinst.0), hIcon: Default::default(),
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(), hbrBackground: HBRUSH(0),
            lpszMenuName: PCWSTR::null(), lpszClassName: PCWSTR(cls.as_ptr()), hIconSm: Default::default(),
        };
        RegisterClassExW(&wc);
        let title = wide("OmniRE Render Test - WGC");
        let sw = 640u32; let sh = 360u32;
        let mut wr = RECT { left: 0, top: 0, right: sw as i32, bottom: sh as i32 };
        AdjustWindowRect(&mut wr, WS_OVERLAPPEDWINDOW, false)?;
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), PCWSTR(cls.as_ptr()), PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, wr.right - wr.left, wr.bottom - wr.top,
            HWND(0), windows::Win32::UI::WindowsAndMessaging::HMENU(0), HINSTANCE(hinst.0), None);
        if hwnd.0 == 0 { return Err("CreateWindowExW failed".into()); }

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

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        // Let DWM register the window before the first presented frame.
        std::thread::sleep(Duration::from_millis(180));

        let pixels = std::slice::from_raw_parts_mut(bits as *mut u8, (sw as usize) * (sh as usize) * 4);
        for frame_idx in 0..frames {
            let phase = frame_idx as f32 / frames.max(1) as f32;
            for y in 0..sh as usize {
                for x in 0..sw as usize {
                    let idx = (y * sw as usize + x) * 4;
                    let wave = (((x as f32) * 0.013 + (y as f32) * 0.017 + phase * std::f32::consts::TAU).sin() * 0.5 + 0.5).clamp(0.0, 1.0);
                    pixels[idx] = (40.0 + 150.0 * wave) as u8;
                    pixels[idx + 1] = (50.0 + 140.0 * (1.0 - wave)) as u8;
                    pixels[idx + 2] = (90.0 + 120.0 * phase) as u8;
                    pixels[idx + 3] = 255;
                }
            }
            let win_dc = GetDC(hwnd);
            let _ = BitBlt(win_dc, 0, 0, sw as i32, sh as i32, mem_dc, 0, 0, SRCCOPY);
            ReleaseDC(hwnd, win_dc);
            let present_tick = common::now_ticks();
            let frame_id = format!("wgc-frame-{:04}", frame_idx + 1);
            let record = serde_json::json!({
                "frameId": frame_id,
                "hwnd": hwnd.0 as i64,
                "presentQpcTicks": present_tick,
                "qpcFreqHz": common::frequency(),
                "width": sw,
                "height": sh,
                "presenter": "GDI BitBlt to window DC (WGC capture target)",
                "holdMs": hold_ms
            });
            writeln!(ev, "{}", serde_json::to_string(&record)?)?;
            ev.flush()?;

            let start = Instant::now();
            while start.elapsed() < Duration::from_millis(hold_ms) {
                let mut msg: MSG = std::mem::zeroed();
                while PeekMessageW(&mut msg, HWND(0), 0, 0, PM_REMOVE).into() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        ReleaseDC(HWND(0), screen_dc);
        let _ = hwnd;
    }
    Ok(())
}

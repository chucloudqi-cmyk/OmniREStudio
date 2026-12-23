#![cfg(windows)]
use serde_json::{json, Value};
use std::ffi::c_void;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, HWND, LPARAM, RECT};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW, MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetClassNameW, GetSystemMetrics, GetWindowRect, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible, SM_CXSCREEN, SM_CYSCREEN};
use windows_sys::Win32::Graphics::Gdi::{BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT, DIB_RGB_COLORS, SRCCOPY};

#[link(name = "user32")]
extern "system" { fn GetWindowDC(hwnd: HWND) -> isize; }

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }
fn from_wide(buf: &[u16]) -> String { let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len()); String::from_utf16_lossy(&buf[..end]) }

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(TABLE[((n >> 18) & 63) as usize] as char); out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char); out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = data.len() - i;
    if rem == 1 { let n = (data[i] as u32) << 16; out.push(TABLE[((n >> 18) & 63) as usize] as char); out.push(TABLE[((n >> 12) & 63) as usize] as char); out.push('='); out.push('='); }
    else if rem == 2 { let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8); out.push(TABLE[((n >> 18) & 63) as usize] as char); out.push(TABLE[((n >> 12) & 63) as usize] as char); out.push(TABLE[((n >> 6) & 63) as usize] as char); out.push('='); }
    out
}

fn proc_list(args: &Value) -> Result<Value, String> {
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(300).min(800) as usize;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == -1isize { return Err(format!("CreateToolhelp32Snapshot failed: {}", std::io::Error::last_os_error())); }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed(); pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut items = Vec::new();
        if Process32FirstW(snap, &mut pe) != 0 { loop { items.push(json!({"pid": pe.th32ProcessID, "ppid": pe.th32ParentProcessID, "threads": pe.cntThreads, "name": from_wide(&pe.szExeFile)})); if items.len() >= limit || Process32NextW(snap, &mut pe) == 0 { break; } } }
        CloseHandle(snap);
        Ok(json!({"count": items.len(), "processes": items}))
    }
}

fn module_list(args: &Value) -> Result<Value, String> {
    let pid = args.get("pid").and_then(|v| v.as_u64()).map(|v| v as u32).unwrap_or_else(|| unsafe { GetCurrentProcessId() });
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(200).min(1000) as usize;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == -1isize { return Err(format!("CreateToolhelp32Snapshot(module) failed: {}", std::io::Error::last_os_error())); }
        let mut me: MODULEENTRY32W = std::mem::zeroed(); me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as u32;
        let mut items = Vec::new();
        if Module32FirstW(snap, &mut me) != 0 { loop { items.push(json!({"name": from_wide(&me.szModule), "path": from_wide(&me.szExePath), "base": format!("0x{:x}", me.modBaseAddr as usize), "size": me.modBaseSize})); if items.len() >= limit || Module32NextW(snap, &mut me) == 0 { break; } } }
        CloseHandle(snap);
        Ok(json!({"pid": pid, "count": items.len(), "modules": items}))
    }
}

unsafe extern "system" fn enum_window_cb(hwnd: HWND, lparam: LPARAM) -> i32 {
    let out = &mut *(lparam as *mut Vec<Value>);
    if out.len() >= 300 { return 1; }
    let mut pid: u32 = 0; GetWindowThreadProcessId(hwnd, &mut pid);
    let visible = IsWindowVisible(hwnd) != 0;
    let tlen = GetWindowTextLengthW(hwnd);
    let mut tbuf = vec![0u16; (tlen.max(0) as usize + 1).min(512)];
    let mut got = 0; if tlen > 0 { got = GetWindowTextW(hwnd, tbuf.as_mut_ptr(), tbuf.len() as i32); }
    let title = from_wide(&tbuf[..got.max(0) as usize]);
    let mut cbuf = vec![0u16; 256]; let cgot = GetClassNameW(hwnd, cbuf.as_mut_ptr(), 255); let class = from_wide(&cbuf[..cgot.max(0) as usize]);
    let mut rect: RECT = std::mem::zeroed(); GetWindowRect(hwnd, &mut rect);
    if visible || !title.is_empty() {
        out.push(json!({"hwnd": hwnd as i64, "pid": pid, "title": title, "class": class, "visible": visible, "rect": [rect.left, rect.top, rect.right, rect.bottom]}));
    }
    1
}

fn window_list(_args: &Value) -> Result<Value, String> {
    let mut items: Vec<Value> = Vec::new();
    unsafe { EnumWindows(Some(enum_window_cb), &mut items as *mut Vec<Value> as LPARAM); }
    Ok(json!({"count": items.len(), "windows": items}))
}

#[repr(C)] struct GdiplusStartupInput { gdiplus_version: u32, debug_event_callback: *const c_void, suppress_background_thread: u8, suppress_external_codecs: u8 }
#[repr(C)] struct Guid { data1: u32, data2: u16, data3: u16, data4: [u8; 8] }
type FnStartup = unsafe extern "system" fn(*mut usize, *const GdiplusStartupInput, *mut c_void) -> i32;
type FnShutdown = unsafe extern "system" fn(usize);
type FnFromHbitmap = unsafe extern "system" fn(isize, isize, *mut *mut c_void) -> i32;
type FnSaveToFile = unsafe extern "system" fn(*mut c_void, *const u16, *const Guid, *const c_void) -> i32;
type FnDisposeImage = unsafe extern "system" fn(*mut c_void) -> i32;

fn save_hbitmap_png(hbm: isize, width: i32, height: i32) -> Result<Vec<u8>, String> {
    unsafe {
        let lib = LoadLibraryW(wide("gdiplus.dll").as_ptr());
        if lib == 0 { return Err("LoadLibrary(gdiplus.dll) failed".into()); }
        let get = |name: &[u8]| -> *const c_void { GetProcAddress(lib, name.as_ptr()).map(|f| f as *const c_void).unwrap_or(std::ptr::null()) };
        let p_start: FnStartup = std::mem::transmute(get(b"GdiplusStartup\0"));
        let p_shutdown: FnShutdown = std::mem::transmute(get(b"GdiplusShutdown\0"));
        let p_from: FnFromHbitmap = std::mem::transmute(get(b"GdipCreateBitmapFromHBITMAP\0"));
        let p_save: FnSaveToFile = std::mem::transmute(get(b"GdipSaveImageToFile\0"));
        let p_dispose: FnDisposeImage = std::mem::transmute(get(b"GdipDisposeImage\0"));
        if p_start as usize == 0 || p_from as usize == 0 || p_save as usize == 0 { return Err("GDI+ symbols unavailable".into()); }
        let input = GdiplusStartupInput { gdiplus_version: 1, debug_event_callback: std::ptr::null(), suppress_background_thread: 0, suppress_external_codecs: 0 };
        let mut token: usize = 0;
        if p_start(&mut token, &input, std::ptr::null_mut()) != 0 { return Err("GdiplusStartup failed".into()); }
        let mut bitmap: *mut c_void = std::ptr::null_mut();
        let st = p_from(hbm, 0, &mut bitmap);
        if st != 0 || bitmap.is_null() { if p_shutdown as usize != 0 { p_shutdown(token); } return Err(format!("GdipCreateBitmapFromHBITMAP failed: {}", st)); }
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!("omni_cap_{}_{}.png", std::process::id(), ts));
        let wpath = wide(&path.to_string_lossy());
        let png_clsid = Guid { data1: 0x557CF406, data2: 0x1A04, data3: 0x11D3, data4: [0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E] };
        let save = p_save(bitmap, wpath.as_ptr(), &png_clsid, std::ptr::null());
        p_dispose(bitmap);
        if p_shutdown as usize != 0 { p_shutdown(token); }
        if save != 0 { return Err(format!("GdipSaveImageToFile failed: {} ({}x{})", save, width, height)); }
        let bytes = std::fs::read(&path).map_err(|e| format!("read capture png: {}", e))?;
        let _ = std::fs::remove_file(&path);
        Ok(bytes)
    }
}

/// Encode a top-down BGRA8 pixel buffer as PNG using GDI+ (GdipCreateBitmapFromScan0).
pub(crate) fn save_bgra_png(pixels: &[u8], width: i32, height: i32) -> Result<Vec<u8>, String> {
    type FnFromScan0 = unsafe extern "system" fn(i32, i32, i32, u32, *const u8, *mut *mut c_void) -> i32;
    unsafe {
        if pixels.len() < (width as usize) * (height as usize) * 4 { return Err("bgra buffer too small".into()); }
        let lib = LoadLibraryW(wide("gdiplus.dll").as_ptr());
        if lib == 0 { return Err("LoadLibrary(gdiplus.dll) failed".into()); }
        let get = |name: &[u8]| -> *const c_void { GetProcAddress(lib, name.as_ptr()).map(|f| f as *const c_void).unwrap_or(std::ptr::null()) };
        let p_start: FnStartup = std::mem::transmute(get(b"GdiplusStartup\0"));
        let p_shutdown: FnShutdown = std::mem::transmute(get(b"GdiplusShutdown\0"));
        let p_from_scan0: FnFromScan0 = std::mem::transmute(get(b"GdipCreateBitmapFromScan0\0"));
        let p_save: FnSaveToFile = std::mem::transmute(get(b"GdipSaveImageToFile\0"));
        let p_dispose: FnDisposeImage = std::mem::transmute(get(b"GdipDisposeImage\0"));
        if p_start as usize == 0 || p_from_scan0 as usize == 0 || p_save as usize == 0 || p_dispose as usize == 0 { return Err("GDI+ scan0 symbols unavailable".into()); }
        let input = GdiplusStartupInput { gdiplus_version: 1, debug_event_callback: std::ptr::null(), suppress_background_thread: 0, suppress_external_codecs: 0 };
        let mut token: usize = 0;
        if p_start(&mut token, &input, std::ptr::null_mut()) != 0 { return Err("GdiplusStartup failed".into()); }
        let mut bitmap: *mut c_void = std::ptr::null_mut();
        let st = p_from_scan0(width, height, width * 4, 0x26200A, pixels.as_ptr(), &mut bitmap);
        if st != 0 || bitmap.is_null() { if p_shutdown as usize != 0 { p_shutdown(token); } return Err(format!("GdipCreateBitmapFromScan0 failed: {}", st)); }
        let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let path = std::env::temp_dir().join(format!("omni_dxgi_{}_{}.png", std::process::id(), ts));
        let wpath = wide(&path.to_string_lossy());
        let png_clsid = Guid { data1: 0x557CF406, data2: 0x1A04, data3: 0x11D3, data4: [0x9A, 0x73, 0x00, 0x00, 0xF8, 0x1E, 0xF3, 0x2E] };
        let save = p_save(bitmap, wpath.as_ptr(), &png_clsid, std::ptr::null());
        p_dispose(bitmap);
        if p_shutdown as usize != 0 { p_shutdown(token); }
        if save != 0 { return Err(format!("GdipSaveImageToFile failed: {}", save)); }
        let bytes = std::fs::read(&path).map_err(|e| format!("read capture png: {}", e))?;
        let _ = std::fs::remove_file(&path);
        Ok(bytes)
    }
}

fn screen_capture(args: &Value) -> Result<Value, String> {
    let hwnd = args.get("hwnd").and_then(|v| v.as_u64()).unwrap_or(0) as isize;
    unsafe {
        let (x, y, w, h) = if hwnd != 0 { let mut r: RECT = std::mem::zeroed(); if GetWindowRect(hwnd as HWND, &mut r) == 0 { return Err("GetWindowRect failed".into()); } (r.left, r.top, r.right - r.left, r.bottom - r.top) } else { (0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
        if w <= 0 || h <= 0 || w > 4096 || h > 4096 { return Err(format!("invalid capture size {}x{}", w, h)); }
        let src_dc = if hwnd != 0 { GetWindowDC(hwnd as HWND) } else { GetDC(0) };
        if src_dc == 0 { return Err("GetDC failed".into()); }
        let mem_dc = CreateCompatibleDC(src_dc);
        if mem_dc == 0 { ReleaseDC(if hwnd != 0 { hwnd as HWND } else { 0 }, src_dc); return Err("CreateCompatibleDC failed".into()); }
        let bmp = CreateCompatibleBitmap(src_dc, w, h);
        if bmp == 0 { DeleteDC(mem_dc); ReleaseDC(if hwnd != 0 { hwnd as HWND } else { 0 }, src_dc); return Err("CreateCompatibleBitmap failed".into()); }
        let old = SelectObject(mem_dc, bmp);
        let ok = BitBlt(mem_dc, 0, 0, w, h, src_dc, x, y, SRCCOPY | CAPTUREBLT);
        let _ = SelectObject(mem_dc, old);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER { biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32, biWidth: w, biHeight: -h, biPlanes: 1, biBitCount: 32, biCompression: BI_RGB, biSizeImage: (w * h * 4) as u32, biXPelsPerMeter: 0, biYPelsPerMeter: 0, biClrUsed: 0, biClrImportant: 0 };
        let mut pixels = vec![0u8; (w as usize) * (h as usize) * 4];
        let got = GetDIBits(mem_dc, bmp, 0, h as u32, pixels.as_mut_ptr() as *mut c_void, &mut bmi, DIB_RGB_COLORS);
        if ok == 0 { DeleteObject(bmp); DeleteDC(mem_dc); ReleaseDC(if hwnd != 0 { hwnd as HWND } else { 0 }, src_dc); return Err("BitBlt failed".into()); }
        if got == 0 { DeleteObject(bmp); DeleteDC(mem_dc); ReleaseDC(if hwnd != 0 { hwnd as HWND } else { 0 }, src_dc); return Err("GetDIBits failed".into()); }
        let png_res = save_hbitmap_png(bmp, w, h);
        DeleteObject(bmp); DeleteDC(mem_dc); ReleaseDC(if hwnd != 0 { hwnd as HWND } else { 0 }, src_dc);
        let png = png_res.or_else(|_| {
            // Fall back to BMP bytes (never fake): write a 24/32bpp BMP from pixels.
            let mut out = Vec::with_capacity(54 + pixels.len());
            out.extend_from_slice(b"BM"); out.extend_from_slice(&((54 + pixels.len()) as u32).to_le_bytes()); out.extend_from_slice(&0u32.to_le_bytes()); out.extend_from_slice(&54u32.to_le_bytes());
            out.extend_from_slice(&40u32.to_le_bytes()); out.extend_from_slice(&w.to_le_bytes()); out.extend_from_slice(&(-h).to_le_bytes()); out.extend_from_slice(&1u16.to_le_bytes()); out.extend_from_slice(&32u16.to_le_bytes()); out.extend_from_slice(&0u32.to_le_bytes()); out.extend_from_slice(&(pixels.len() as u32).to_le_bytes()); out.extend_from_slice(&0i32.to_le_bytes()); out.extend_from_slice(&0i32.to_le_bytes()); out.extend_from_slice(&0u32.to_le_bytes()); out.extend_from_slice(&0u32.to_le_bytes()); out.extend_from_slice(&pixels);
            Ok::<Vec<u8>, String>(out)
        })?;
        let is_png = png.starts_with(&[0x89, 0x50, 0x4e, 0x47]);
        let b64 = base64_encode(&png);
        Ok(json!({"format": if is_png { "png" } else { "bmp" }, "width": w, "height": h, "bytes": png.len(), "base64": b64, "hwnd": hwnd}))
    }
}

pub fn dispatch(op: &str, args: &Value) -> Option<Result<Value, String>> {
    match op {
        "proc_list" => Some(proc_list(args)),
        "module_list" => Some(module_list(args)),
        "window_list" => Some(window_list(args)),
        "screen_capture" => Some(screen_capture(args)),
        "uia_dump_tree" => Some(crate::uia::dump_tree(args)),
        "uia_invoke" => Some(crate::uia::invoke(args)),
        "dxgi_desktop_capture" => Some(crate::desktop_capture::dxgi_desktop_capture(args)),
        _ => None,
    }
}
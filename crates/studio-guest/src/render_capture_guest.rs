//! Guest-side window capture with the required fallback chain: WGC -> DXGI Desktop Duplication
//! (cropped to the target client rect) -> GDI BitBlt. Captured pixels retain their actual RowPitch
//! so the shared WS7 canonical hash strips padding identically on every path.

use serde_json::{json, Value};
use std::time::{Duration, Instant};
use windows::core::{ComInterface, IInspectable};
use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem};
use windows::Graphics::DirectX::Direct3D11::{IDirect3DDevice, IDirect3DSurface};
use windows::Graphics::DirectX::DirectXPixelFormat;
use windows::Win32::Foundation::{HMODULE, HWND, POINT, RECT, HANDLE};
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP, D3D_FEATURE_LEVEL};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_SDK_VERSION,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
use windows::Win32::Graphics::Dxgi::{IDXGIAdapter, IDXGIDevice};
use windows::Win32::Graphics::Gdi::{
    BitBlt, ClientToScreen, CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC, SelectObject,
    BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
};
use windows::Win32::System::WinRT::Direct3D11::{CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess};
use windows::Win32::System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED};
use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
use windows::Win32::UI::WindowsAndMessaging::GetClientRect;

#[derive(Debug, Clone)]
pub struct CapturedWindow {
    pub backend: String,
    pub requested_backend: String,
    pub fallback_used: bool,
    pub fallback_reason: Option<String>,
    pub attempts: Vec<Value>,
    pub width: u32,
    pub height: u32,
    pub row_pitch: usize,
    pub pixels: Vec<u8>,
    pub source_format: String,
    pub capture_qpc_ticks: u64,
}

struct WgcGuard;
impl Drop for WgcGuard {
    fn drop(&mut self) { unsafe { RoUninitialize(); } }
}

fn ro_initialize() -> Result<Option<WgcGuard>, String> {
    match unsafe { RoInitialize(RO_INIT_MULTITHREADED) } {
        Ok(()) => Ok(Some(WgcGuard)),
        Err(e) if e.code().0 as u32 == 0x8001_0106 => {
            // RPC_E_CHANGED_MODE: COM is already initialized on this thread with a different model.
            Ok(None)
        }
        Err(e) => Err(format!("RoInitialize failed: {:?}", e)),
    }
}

fn capture_tick() -> u64 { crate::qpc_guest::now_ticks().unwrap_or(0) }

fn capture_wgc(hwnd: isize, timeout_ms: u64) -> Result<CapturedWindow, String> {
    let _guard = ro_initialize()?;
    let mut device_opt: Option<ID3D11Device> = None;
    let mut ctx_opt: Option<ID3D11DeviceContext> = None;
    let mut fl = D3D_FEATURE_LEVEL::default();
    let mut last_err = String::new();
    for driver in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
        let res = unsafe {
            D3D11CreateDevice(
                None::<&IDXGIAdapter>, driver, HMODULE(0), D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None, D3D11_SDK_VERSION, Some(&mut device_opt), Some(&mut fl), Some(&mut ctx_opt),
            )
        };
        match res { Ok(()) if device_opt.is_some() && ctx_opt.is_some() => { last_err.clear(); break; }, Ok(()) => { last_err = "incomplete D3D11 device".into(); }, Err(e) => { last_err = format!("{:?}: {}", driver, e); } }
    }
    if !last_err.is_empty() { return Err(format!("WGC D3D11CreateDevice failed: {}", last_err)); }
    let device = device_opt.ok_or("WGC no D3D11 device")?;
    let context = ctx_opt.ok_or("WGC no D3D11 context")?;
    let dxgi_device: IDXGIDevice = device.cast().map_err(|e| format!("WGC IDXGIDevice cast: {}", e))?;
    let inspectable: IInspectable = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi_device).map_err(|e| format!("CreateDirect3D11DeviceFromDXGIDevice: {}", e))? };
    let direct3d: IDirect3DDevice = inspectable.cast().map_err(|e| format!("IDirect3DDevice cast: {}", e))?;
    let interop: IGraphicsCaptureItemInterop = windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
        .map_err(|e| format!("GraphicsCaptureItem interop factory: {}", e))?;
    let item: GraphicsCaptureItem = unsafe { interop.CreateForWindow(HWND(hwnd)).map_err(|e| format!("IGraphicsCaptureItemInterop::CreateForWindow: {}", e))? };
    let size = item.Size().map_err(|e| format!("GraphicsCaptureItem::Size: {}", e))?;
    if size.Width <= 0 || size.Height <= 0 { return Err(format!("WGC invalid item size {}x{}", size.Width, size.Height)); }
    let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(&direct3d, DirectXPixelFormat::B8G8R8A8UIntNormalized, 2, size)
        .map_err(|e| format!("Direct3D11CaptureFramePool::CreateFreeThreaded: {}", e))?;
    let session = pool.CreateCaptureSession(&item).map_err(|e| format!("CreateCaptureSession: {}", e))?;
    session.StartCapture().map_err(|e| format!("StartCapture: {}", e))?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut frame_opt = None;
    while Instant::now() < deadline {
        match pool.TryGetNextFrame() {
            Ok(frame) => { frame_opt = Some(frame); break; }
            Err(_) => std::thread::sleep(Duration::from_millis(4)),
        }
    }
    let frame = match frame_opt {
        Some(f) => f,
        None => { let _ = session.Close(); let _ = pool.Close(); return Err(format!("WGC no frame arrived within {} ms", timeout_ms)); }
    };
    let captured_at = capture_tick();
    let result = (|| -> Result<CapturedWindow, String> {
        let surface: IDirect3DSurface = frame.Surface().map_err(|e| format!("frame.Surface: {}", e))?;
        let access: IDirect3DDxgiInterfaceAccess = surface.cast().map_err(|e| format!("IDirect3DDxgiInterfaceAccess cast: {}", e))?;
        let texture: ID3D11Texture2D = unsafe { access.GetInterface().map_err(|e| format!("GetInterface<ID3D11Texture2D>: {}", e))? };
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { texture.GetDesc(&mut desc); }
        if desc.Width == 0 || desc.Height == 0 { return Err("WGC texture has zero size".into()); }
        let source_format = match desc.Format.0 {
            87 => "B8G8R8A8_UNORM".to_string(),
            28 => "R8G8B8A8_UNORM".to_string(),
            29 => "R8G8B8A8_UNORM_SRGB".to_string(),
            other => return Err(format!("WGC unsupported texture format {}", other)),
        };
        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: desc.Width, Height: desc.Height, MipLevels: 1, ArraySize: 1, Format: desc.Format,
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 }, Usage: D3D11_USAGE_STAGING, BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32, MiscFlags: 0,
        };
        let mut staging_opt: Option<ID3D11Texture2D> = None;
        unsafe { device.CreateTexture2D(&staging_desc, None, Some(&mut staging_opt)).map_err(|e| format!("WGC CreateTexture2D staging: {}", e))?; }
        let staging = staging_opt.ok_or("WGC no staging texture")?;
        unsafe { context.CopyResource(&staging, &texture); }
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe { context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped)).map_err(|e| format!("WGC Map staging: {}", e))?; }
        let row_pitch = mapped.RowPitch as usize;
        let mut pixels = vec![0u8; row_pitch * desc.Height as usize];
        unsafe {
            for y in 0..desc.Height as usize {
                let src = (mapped.pData as *const u8).add(y * row_pitch);
                std::ptr::copy_nonoverlapping(src, pixels.as_mut_ptr().add(y * row_pitch), row_pitch);
            }
            context.Unmap(&staging, 0);
        }
        Ok(CapturedWindow {
            backend: "wgc-frame".into(),
            requested_backend: "wgc-frame".into(),
            fallback_used: false,
            fallback_reason: None,
            attempts: Vec::new(),
            width: desc.Width,
            height: desc.Height,
            row_pitch,
            pixels,
            source_format,
            capture_qpc_ticks: captured_at,
        })
    })();
    let _ = session.Close();
    let _ = pool.Close();
    result
}

fn capture_dxgi_window(hwnd: isize) -> Result<CapturedWindow, String> {
    let raw = crate::desktop_capture::dxgi_capture_bgra(1200)?;
    let captured_at = capture_tick();
    let mut rect = RECT::default();
    unsafe { GetClientRect(HWND(hwnd), &mut rect).map_err(|e| format!("GetClientRect: {}", e))?; }
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w <= 0 || h <= 0 { return Err(format!("DXGI fallback invalid client rect {}x{}", w, h)); }
    let mut pt = POINT { x: 0, y: 0 };
    unsafe { let _ = ClientToScreen(HWND(hwnd), &mut pt); }
    let left = pt.x; let top = pt.y;
    let src_w = raw.width as i32; let src_h = raw.height as i32;
    if left < 0 || top < 0 || left + w > src_w || top + h > src_h {
        return Err(format!("DXGI fallback client rect ({},{}) {}x{} outside desktop {}x{}", left, top, w, h, src_w, src_h));
    }
    let mut pixels = vec![0u8; (w as usize) * (h as usize) * 4];
    for y in 0..h as usize {
        let src_off = ((top as usize + y) * raw.width as usize + left as usize) * 4;
        let dst_off = y * (w as usize) * 4;
        pixels[dst_off..dst_off + (w as usize) * 4].copy_from_slice(&raw.pixels[src_off..src_off + (w as usize) * 4]);
    }
    Ok(CapturedWindow {
        backend: "dxgi-duplication".into(),
        requested_backend: "wgc-frame".into(),
        fallback_used: false,
        fallback_reason: None,
        attempts: Vec::new(),
        width: w as u32,
        height: h as u32,
        row_pitch: (w as usize) * 4,
        pixels,
        source_format: raw.source_format,
        capture_qpc_ticks: captured_at,
    })
}

fn capture_gdi_window(hwnd: isize) -> Result<CapturedWindow, String> {
    let mut rect = RECT::default();
    unsafe { GetClientRect(HWND(hwnd), &mut rect).map_err(|e| format!("GetClientRect: {}", e))?; }
    let w = rect.right - rect.left;
    let h = rect.bottom - rect.top;
    if w <= 0 || h <= 0 { return Err(format!("GDI fallback invalid client rect {}x{}", w, h)); }
    unsafe {
        let win_dc = GetDC(HWND(hwnd));
        if win_dc.0 == 0 { return Err("GDI GetDC returned null".into()); }
        let mem_dc = CreateCompatibleDC(win_dc);
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w, biHeight: -h, biPlanes: 1, biBitCount: 32,
                biCompression: BI_RGB.0, biSizeImage: (w * h * 4) as u32, ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let bmp = match CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, HANDLE(0), 0) {
            Ok(b) => b,
            Err(e) => { let _ = DeleteDC(mem_dc); ReleaseDC(HWND(hwnd), win_dc); return Err(format!("GDI CreateDIBSection: {}", e)); }
        };
        let old = SelectObject(mem_dc, bmp);
        let blt = BitBlt(mem_dc, 0, 0, w, h, win_dc, 0, 0, SRCCOPY);
        let captured_at = capture_tick();
        let row_pitch = (w as usize) * 4;
        let mut pixels = vec![0u8; row_pitch * h as usize];
        if blt.is_ok() && !bits.is_null() {
            std::ptr::copy_nonoverlapping(bits as *const u8, pixels.as_mut_ptr(), pixels.len());
        }
        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        ReleaseDC(HWND(hwnd), win_dc);
        blt.map_err(|e| format!("GDI BitBlt: {}", e))?;
        if bits.is_null() { return Err("GDI DIBSection returned null bits".into()); }
        Ok(CapturedWindow {
            backend: "dwm-desktop-gdi".into(),
            requested_backend: "wgc-frame".into(),
            fallback_used: false,
            fallback_reason: None,
            attempts: Vec::new(),
            width: w as u32,
            height: h as u32,
            row_pitch,
            pixels,
            source_format: "B8G8R8A8_UNORM".into(),
            capture_qpc_ticks: captured_at,
        })
    }
}

/// Try WGC, then DXGI Desktop Duplication (client-rect crop), then GDI BitBlt. `requested_backend`
/// may be `wgc`/`auto` (full chain), `dxgi` (skip WGC and start at DXGI), or `gdi` (GDI only).
/// The normalized requested backend and fallback reason are retained on the returned evidence.
pub fn capture_window_with_chain(hwnd: isize, requested_backend: &str) -> Result<CapturedWindow, String> {
    let requested = requested_backend.to_lowercase();
    let requested_display = match requested.as_str() {
        "" | "auto" | "wgc" | "wgc-frame" => "wgc-frame",
        "dxgi" | "dxgi-duplication" => "dxgi-duplication",
        "gdi" | "dwm-desktop-gdi" => "dwm-desktop-gdi",
        other => other,
    }
    .to_string();
    let try_wgc = matches!(requested.as_str(), "wgc" | "auto" | "wgc-frame" | "");
    let try_dxgi = !matches!(requested.as_str(), "gdi" | "dwm-desktop-gdi");
    let mut attempts: Vec<Value> = Vec::new();
    if try_wgc {
        match capture_wgc(hwnd, 1500) {
            Ok(mut c) => {
                c.requested_backend = requested_display.clone();
                c.fallback_used = requested_display != "wgc-frame";
                c.fallback_reason = None;
                c.attempts = attempts;
                return Ok(c);
            }
            Err(e) => attempts.push(json!({"backend": "wgc-frame", "ok": false, "error": e})),
        }
    }
    if try_dxgi {
        match capture_dxgi_window(hwnd) {
            Ok(mut c) => {
                c.requested_backend = requested_display.clone();
                c.fallback_used = requested_display != "dxgi-duplication";
                c.fallback_reason = attempts.first().and_then(|v| v.get("error")).and_then(|v| v.as_str()).map(|s| s.to_string());
                c.attempts = attempts;
                return Ok(c);
            }
            Err(e) => attempts.push(json!({"backend": "dxgi-duplication", "ok": false, "error": e})),
        }
    }
    match capture_gdi_window(hwnd) {
        Ok(mut c) => {
            c.requested_backend = requested_display.clone();
            c.fallback_used = requested_display != "dwm-desktop-gdi";
            c.fallback_reason = attempts.first().and_then(|v| v.get("error")).and_then(|v| v.as_str()).map(|s| s.to_string());
            c.attempts = attempts;
            Ok(c)
        }
        Err(e) => {
            attempts.push(json!({"backend": "dwm-desktop-gdi", "ok": false, "error": e}));
            Err(format!("capture fallback chain exhausted: {}", serde_json::to_string(&attempts).unwrap_or_default()))
        }
    }
}

pub fn backend_method_label(backend: &str) -> &'static str {
    match backend {
        "wgc-frame" => "Windows.Graphics.Capture.Direct3D11CaptureFramePool.TryGetNextFrame",
        "dxgi-duplication" => "IDXGIOutput1::DuplicateOutput (client-rect cropped)",
        "dwm-desktop-gdi" => "GDI BitBlt window client capture",
        _ => "unknown capture backend",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chain_attempts_are_ordered_wgc_dxgi_gdi() {
        // Invalid hwnd forces all backends to fail; the error must list every attempted tier in order.
        let err = capture_window_with_chain(isize::MAX, "wgc").unwrap_err();
        assert!(err.contains("wgc-frame"), "{}", err);
        assert!(err.contains("dxgi-duplication"), "{}", err);
        assert!(err.contains("dwm-desktop-gdi"), "{}", err);
        let pos_wgc = err.find("wgc-frame").unwrap();
        let pos_dxgi = err.find("dxgi-duplication").unwrap();
        let pos_gdi = err.find("dwm-desktop-gdi").unwrap();
        assert!(pos_wgc < pos_dxgi && pos_dxgi < pos_gdi);
    }
}

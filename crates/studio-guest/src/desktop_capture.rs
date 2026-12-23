#![cfg(windows)]
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use windows::core::ComInterface;
use windows::Win32::Foundation::HMODULE;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_UNKNOWN, D3D_FEATURE_LEVEL};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D, D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING, D3D11_MAPPED_SUBRESOURCE,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIAdapter1, IDXGIFactory1, IDXGIOutput1, IDXGIResource, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO, DXGI_OUTPUT_DESC,
};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end]).trim().to_string()
}

fn bmp_from_bgra(pixels: &[u8], width: u32, height: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(54 + pixels.len());
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&((54 + pixels.len()) as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(-(height as i32)).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(pixels);
    out
}

pub struct DxgiRawCapture {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
    pub adapter: String,
    pub output: String,
    pub source_format: String,
}

fn dxgi_format_name(id: u32) -> String {
    match id {
        10 => "R16G16B16A16_FLOAT".into(),
        24 => "R10G10B10A2_UNORM".into(),
        28 => "R8G8B8A8_UNORM".into(),
        29 => "R8G8B8A8_UNORM_SRGB".into(),
        87 => "B8G8R8A8_UNORM".into(),
        other => format!("DXGI_FORMAT_{}", other),
    }
}

/// Raw desktop frame capture via DXGI Desktop Duplication and D3D11 staging readback. Returned
/// pixels are tightly packed top-down width*height*4 bytes (RowPitch padding stripped).
pub fn dxgi_capture_bgra(timeout_ms: u32) -> Result<DxgiRawCapture, String> {
    let timeout_ms = timeout_ms.clamp(100, 10_000);
    let init = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
    let res = dxgi_raw_inner(timeout_ms);
    if init.is_ok() { unsafe { CoUninitialize(); } }
    res
}

fn dxgi_raw_inner(timeout_ms: u32) -> Result<DxgiRawCapture, String> {
    let factory: IDXGIFactory1 = unsafe { CreateDXGIFactory1().map_err(|e| format!("CreateDXGIFactory1 failed: {}", e))? };
    let mut selected: Option<(IDXGIAdapter1, IDXGIOutput1, String, String)> = None;
    let mut adapter_names: Vec<String> = Vec::new();
    for ai in 0..8u32 {
        let adapter = match unsafe { factory.EnumAdapters1(ai) } { Ok(a) => a, Err(_) => break };
        let mut adesc = windows::Win32::Graphics::Dxgi::DXGI_ADAPTER_DESC::default();
        let _ = unsafe { adapter.GetDesc(&mut adesc) };
        let aname = wide_to_string(&adesc.Description);
        adapter_names.push(aname.clone());
        for oi in 0..4u32 {
            let output = match unsafe { adapter.EnumOutputs(oi) } { Ok(o) => o, Err(_) => break };
            let mut odesc = DXGI_OUTPUT_DESC::default();
            unsafe { output.GetDesc(&mut odesc).map_err(|e| format!("IDXGIOutput::GetDesc failed: {}", e))?; }
            if odesc.AttachedToDesktop.0 == 0 { continue; }
            let oname = wide_to_string(&odesc.DeviceName);
            let output1: IDXGIOutput1 = output.cast().map_err(|e| format!("IDXGIOutput -> IDXGIOutput1 cast failed: {}", e))?;
            selected = Some((adapter.clone(), output1, aname.clone(), oname));
            break;
        }
        if selected.is_some() { break; }
    }
    let (adapter, output1, adapter_name, output_name) = selected.ok_or_else(|| format!("no desktop-attached DXGI output found (adapters: {})", adapter_names.join(", ")))?;
    let mut device_opt: Option<ID3D11Device> = None;
    let mut ctx_opt: Option<ID3D11DeviceContext> = None;
    let mut feature_level = D3D_FEATURE_LEVEL::default();
    unsafe {
        D3D11CreateDevice(
            &adapter, D3D_DRIVER_TYPE_UNKNOWN, HMODULE(0), D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            None, D3D11_SDK_VERSION, Some(&mut device_opt), Some(&mut feature_level), Some(&mut ctx_opt),
        ).map_err(|e| format!("D3D11CreateDevice on DXGI adapter failed: {}", e))?;
    }
    let device = device_opt.ok_or_else(|| "D3D11CreateDevice returned no device".to_string())?;
    let context = ctx_opt.ok_or_else(|| "D3D11CreateDevice returned no immediate context".to_string())?;

    let mut dup_res = None; let mut last_err = String::new();
    for _ in 0..4 {
        match unsafe { output1.DuplicateOutput(&device) } {
            Ok(d) => { dup_res = Some(d); break; }
            Err(e) => { last_err = format!("{}", e); std::thread::sleep(Duration::from_millis(250)); }
        }
    }
    let dup = dup_res.ok_or_else(|| format!("IDXGIOutput1::DuplicateOutput failed: {}", last_err))?;
    let start = Instant::now();
    let mut acquired = None;
    while start.elapsed() < Duration::from_millis(timeout_ms as u64 + 1500) {
        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;
        match unsafe { dup.AcquireNextFrame(timeout_ms, &mut info, &mut resource) } {
            Ok(()) => { let res = resource.ok_or_else(|| "AcquireNextFrame returned no desktop resource".to_string())?; acquired = Some(res); break; }
            Err(e) if e.code() == DXGI_ERROR_WAIT_TIMEOUT => { continue; }
            Err(e) => { return Err(format!("IDXGIOutputDuplication::AcquireNextFrame failed: {}", e)); }
        }
    }
    let resource = acquired.ok_or_else(|| format!("DXGI AcquireNextFrame timed out after {} ms without a new frame", timeout_ms))?;
    let texture: ID3D11Texture2D = resource.cast().map_err(|e| format!("IDXGIResource -> ID3D11Texture2D cast failed: {}", e))?;
    let mut tdesc = D3D11_TEXTURE2D_DESC::default();
    unsafe { texture.GetDesc(&mut tdesc); }
    if tdesc.Width == 0 || tdesc.Height == 0 || tdesc.Width > 8192 || tdesc.Height > 8192 { let _ = unsafe { dup.ReleaseFrame() }; return Err(format!("invalid desktop texture size {}x{}", tdesc.Width, tdesc.Height)); }
    let sdesc = D3D11_TEXTURE2D_DESC {
        Width: tdesc.Width, Height: tdesc.Height, MipLevels: 1, ArraySize: 1, Format: tdesc.Format,
        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 }, Usage: D3D11_USAGE_STAGING, BindFlags: 0,
        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32, MiscFlags: 0,
    };
    let mut staging_opt: Option<ID3D11Texture2D> = None;
    unsafe { device.CreateTexture2D(&sdesc, None, Some(&mut staging_opt)).map_err(|e| format!("CreateTexture2D(staging) failed: {}", e))?; }
    let staging = staging_opt.ok_or_else(|| "CreateTexture2D returned no staging texture".to_string())?;
    let row_pitch = tdesc.Width as usize * 4;
    let mut pixels = vec![0u8; row_pitch * tdesc.Height as usize];
    unsafe {
        context.CopyResource(&staging, &texture);
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        let map_res = context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped));
        let _ = dup.ReleaseFrame();
        map_res.map_err(|e| format!("ID3D11DeviceContext::Map(staging) failed: {}", e))?;
        for y in 0..tdesc.Height as usize {
            let src = (mapped.pData as *const u8).add(y * mapped.RowPitch as usize);
            std::ptr::copy_nonoverlapping(src, pixels.as_mut_ptr().add(y * row_pitch), row_pitch);
        }
        context.Unmap(&staging, 0);
    }
    let source_format = dxgi_format_name(tdesc.Format.0 as u32);
    Ok(DxgiRawCapture { width: tdesc.Width, height: tdesc.Height, pixels, adapter: adapter_name, output: output_name, source_format })
}

/// L1 desktop frame capture via DXGI Desktop Duplication (IDXGIOutput1::DuplicateOutput + D3D11 staging readback).
/// Pixels only: no draw calls, shaders, resources or swapchain hooks are produced by this backend.
pub fn dxgi_desktop_capture(args: &Value) -> Result<Value, String> {
    let timeout_ms = args.get("timeoutMs").and_then(|v| v.as_u64()).unwrap_or(1500).clamp(100, 10_000) as u32;
    let raw = dxgi_capture_bgra(timeout_ms)?;
    let png = crate::winops::save_bgra_png(&raw.pixels, raw.width as i32, raw.height as i32).ok();
    let (format, bytes) = match png { Some(b) => ("png", b), None => ("bmp", bmp_from_bgra(&raw.pixels, raw.width, raw.height)) };
    let b64 = crate::winops::base64_encode(&bytes);
    Ok(json!({
        "backend": "dxgi-duplication",
        "coverage": "frame-only",
        "format": format,
        "width": raw.width,
        "height": raw.height,
        "bytes": bytes.len(),
        "base64": b64,
        "adapter": raw.adapter,
        "output": raw.output,
        "sourceFormat": raw.source_format,
        "pixelFormat": "BGRA8",
        "pipelineHooksUsed": false,
        "drawCallsIncluded": false,
        "source": "IDXGIOutput1::DuplicateOutput + D3D11 staging readback",
        "limitations": ["DXGI Desktop Duplication captures pixels only (no D3D11/D2D DrawCall, Shader, Resource or Swapchain trace)."]
    }))
}

#[path = "../common.rs"]
mod common;

use std::time::{Duration, Instant};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{HINSTANCE, HMODULE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::ID3DBlob;
use windows::Win32::Graphics::Direct3D::{
    D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP, D3D_FEATURE_LEVEL, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST,
};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDeviceAndSwapChain, ID3D11Buffer, ID3D11Device, ID3D11DeviceContext, ID3D11InputLayout,
    ID3D11PixelShader, ID3D11RenderTargetView, ID3D11Texture2D, ID3D11VertexShader,
    D3D11_BIND_INDEX_BUFFER, D3D11_BIND_VERTEX_BUFFER, D3D11_BUFFER_DESC, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_INPUT_ELEMENT_DESC, D3D11_INPUT_PER_VERTEX_DATA, D3D11_SDK_VERSION, D3D11_SUBRESOURCE_DATA,
    D3D11_USAGE_DEFAULT, D3D11_VIEWPORT, D3D11_CPU_ACCESS_READ, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE,
    D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT_R16_UINT, DXGI_FORMAT_R32G32B32_FLOAT, DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_MODE_DESC, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGISwapChain, DXGI_SWAP_CHAIN_DESC, DXGI_SWAP_EFFECT_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows::Win32::Graphics::Gdi::{HBRUSH, UpdateWindow};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, LoadCursorW, PeekMessageW, PostQuitMessage,
    HMENU, RegisterClassExW, ShowWindow, TranslateMessage, CS_HREDRAW, CS_VREDRAW, IDC_ARROW, MSG, PM_REMOVE, SW_SHOW,
    WINDOW_EX_STYLE, WM_DESTROY, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

static mut HWND_MAIN: HWND = HWND(0);

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_DESTROY { PostQuitMessage(0); return LRESULT(0); }
    DefWindowProcW(hwnd, msg, wp, lp)
}

fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

#[repr(C)]
struct Vertex { pos: [f32; 3] }

const VS_SRC: &[u8] = b"float4 main(float3 pos : POSITION) : SV_Position { return float4(pos, 1.0); }\0";
const PS_SRC: &[u8] = b"float4 main() : SV_Target { return float4(0.16, 0.55, 0.95, 1.0); }\0";
const ENTRY_MAIN: &[u8] = b"main\0";
const TARGET_VS: &[u8] = b"vs_4_0\0";
const TARGET_PS: &[u8] = b"ps_4_0\0";

unsafe fn compile_shader(src: &[u8], target: &[u8]) -> Result<ID3DBlob, Box<dyn std::error::Error>> {
    let mut code: Option<ID3DBlob> = None;
    let mut errors: Option<ID3DBlob> = None;
    let hr = D3DCompile(
        src.as_ptr() as *const core::ffi::c_void,
        src.len(),
        PCSTR::null(),
        None,
        None::<&windows::Win32::Graphics::Direct3D::ID3DInclude>,
        PCSTR(ENTRY_MAIN.as_ptr()),
        PCSTR(target.as_ptr()),
        0,
        0,
        &mut code as *mut _,
        Some(&mut errors as *mut _),
    );
    if let Err(e) = hr {
        let detail = errors.map(|b| {
            let ptr = b.GetBufferPointer() as *const u8;
            let len = b.GetBufferSize();
            String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).to_string()
        }).unwrap_or_default();
        return Err(format!("D3DCompile failed: {} {}", e, detail).into());
    }
    code.ok_or_else(|| "D3DCompile returned no bytecode".into())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let max_frames: u32 = std::env::args().position(|a| a == "--frames").and_then(|i| std::env::args().nth(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    unsafe {
        let hinst = GetModuleHandleW(PCWSTR::null())?;
        let cls = wide("OmniRenderD3D11Test");
        let wc = WNDCLASSEXW { cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32, style: CS_HREDRAW | CS_VREDRAW, lpfnWndProc: Some(wndproc), cbClsExtra: 0, cbWndExtra: 0, hInstance: HINSTANCE(hinst.0), hIcon: Default::default(), hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(), hbrBackground: HBRUSH(6), lpszMenuName: PCWSTR::null(), lpszClassName: PCWSTR(cls.as_ptr()), hIconSm: Default::default() };
        RegisterClassExW(&wc);
        let title = wide("OmniRE Render Test - D3D11");
        let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), PCWSTR(cls.as_ptr()), PCWSTR(title.as_ptr()), WS_OVERLAPPEDWINDOW | WS_VISIBLE, 80, 80, 660, 400, HWND(0), HMENU(0), HINSTANCE(hinst.0), None);
        if hwnd.0 == 0 { return Err("CreateWindowExW failed".into()); }
        HWND_MAIN = hwnd;
        let sw = 640u32; let sh = 360u32;
        let scdesc = DXGI_SWAP_CHAIN_DESC {
            BufferDesc: DXGI_MODE_DESC { Width: sw, Height: sh, RefreshRate: Default::default(), Format: DXGI_FORMAT_R8G8B8A8_UNORM, ScanlineOrdering: Default::default(), Scaling: Default::default() },
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 }, BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT, BufferCount: 2,
            OutputWindow: hwnd, Windowed: true.into(), SwapEffect: DXGI_SWAP_EFFECT_DISCARD, Flags: 0,
        };
        // Try hardware first, then WARP so the regression target also runs on GPU-less guests.
        let mut created: Option<(IDXGISwapChain, ID3D11Device, ID3D11DeviceContext)> = None;
        let mut last_err = String::new();
        for dt in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
            let mut swap_opt: Option<IDXGISwapChain> = None; let mut dev_opt: Option<ID3D11Device> = None; let mut ctx_opt: Option<ID3D11DeviceContext> = None; let mut fl = D3D_FEATURE_LEVEL::default();
            let res = D3D11CreateDeviceAndSwapChain(None::<&IDXGIAdapter>, dt, HMODULE(0), D3D11_CREATE_DEVICE_BGRA_SUPPORT, None, D3D11_SDK_VERSION, Some(&scdesc), Some(&mut swap_opt), Some(&mut dev_opt), Some(&mut fl), Some(&mut ctx_opt));
            match (res, swap_opt, dev_opt, ctx_opt) {
                (Ok(()), Some(s), Some(d), Some(c)) => { created = Some((s, d, c)); break; }
                (Err(e), _, _, _) => { last_err = format!("{:?}: {}", dt, e); }
                _ => { last_err = format!("{:?}: incomplete device objects", dt); }
            }
        }
        let (swap, device, ctx) = created.ok_or_else(|| format!("D3D11CreateDeviceAndSwapChain failed: {}", last_err))?;
        let back: ID3D11Texture2D = swap.GetBuffer(0)?;
        let mut rtv_opt: Option<ID3D11RenderTargetView> = None;
        device.CreateRenderTargetView(&back, None, Some(&mut rtv_opt))?;
        let rtv = rtv_opt.ok_or("no RTV")?;

        // Staging texture for per-frame backbuffer pixel readback (pixelHash).
        let mut back_desc = D3D11_TEXTURE2D_DESC::default();
        back.GetDesc(&mut back_desc);
        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: back_desc.Width, Height: back_desc.Height, MipLevels: 1, ArraySize: 1, Format: back_desc.Format,
            SampleDesc: back_desc.SampleDesc, Usage: D3D11_USAGE_STAGING, BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32, MiscFlags: 0,
        };
        let mut staging_opt: Option<ID3D11Texture2D> = None;
        device.CreateTexture2D(&staging_desc, None, Some(&mut staging_opt))?;
        let staging = staging_opt.ok_or("no staging texture")?;

        // Minimal real pipeline resources for present/clear/draw trace coverage.
        let vs_blob = compile_shader(VS_SRC, TARGET_VS)?;
        let ps_blob = compile_shader(PS_SRC, TARGET_PS)?;
        let vs_bytes = std::slice::from_raw_parts(vs_blob.GetBufferPointer() as *const u8, vs_blob.GetBufferSize());
        let ps_bytes = std::slice::from_raw_parts(ps_blob.GetBufferPointer() as *const u8, ps_blob.GetBufferSize());
        let mut vs_opt: Option<ID3D11VertexShader> = None;
        let mut ps_opt: Option<ID3D11PixelShader> = None;
        device.CreateVertexShader(vs_bytes, None, Some(&mut vs_opt))?;
        device.CreatePixelShader(ps_bytes, None, Some(&mut ps_opt))?;
        let vs = vs_opt.ok_or("no vertex shader")?;
        let ps = ps_opt.ok_or("no pixel shader")?;

        let sem = b"POSITION\0";
        let elem = D3D11_INPUT_ELEMENT_DESC { SemanticName: PCSTR(sem.as_ptr()), SemanticIndex: 0, Format: DXGI_FORMAT_R32G32B32_FLOAT, InputSlot: 0, AlignedByteOffset: 0, InputSlotClass: D3D11_INPUT_PER_VERTEX_DATA, InstanceDataStepRate: 0 };
        let mut il_opt: Option<ID3D11InputLayout> = None;
        device.CreateInputLayout(&[elem], vs_bytes, Some(&mut il_opt))?;
        let input_layout = il_opt.ok_or("no input layout")?;

        let vertices = [Vertex { pos: [0.0, 0.75, 0.0] }, Vertex { pos: [0.7, -0.7, 0.0] }, Vertex { pos: [-0.7, -0.7, 0.0] }];
        let vb_desc = D3D11_BUFFER_DESC { ByteWidth: std::mem::size_of_val(&vertices) as u32, Usage: D3D11_USAGE_DEFAULT, BindFlags: D3D11_BIND_VERTEX_BUFFER.0 as u32, CPUAccessFlags: 0, MiscFlags: 0, StructureByteStride: 0 };
        let vb_data = D3D11_SUBRESOURCE_DATA { pSysMem: vertices.as_ptr() as *const core::ffi::c_void, SysMemPitch: 0, SysMemSlicePitch: 0 };
        let mut vb_opt: Option<ID3D11Buffer> = None;
        device.CreateBuffer(&vb_desc, Some(&vb_data), Some(&mut vb_opt))?;
        let vb = vb_opt.ok_or("no vertex buffer")?;

        let indices: [u16; 3] = [0, 1, 2];
        let ib_desc = D3D11_BUFFER_DESC { ByteWidth: std::mem::size_of_val(&indices) as u32, Usage: D3D11_USAGE_DEFAULT, BindFlags: D3D11_BIND_INDEX_BUFFER.0 as u32, CPUAccessFlags: 0, MiscFlags: 0, StructureByteStride: 0 };
        let ib_data = D3D11_SUBRESOURCE_DATA { pSysMem: indices.as_ptr() as *const core::ffi::c_void, SysMemPitch: 0, SysMemSlicePitch: 0 };
        let mut ib_opt: Option<ID3D11Buffer> = None;
        device.CreateBuffer(&ib_desc, Some(&ib_data), Some(&mut ib_opt))?;
        let ib = ib_opt.ok_or("no index buffer")?;

        let viewport = D3D11_VIEWPORT { TopLeftX: 0.0, TopLeftY: 0.0, Width: sw as f32, Height: sh as f32, MinDepth: 0.0, MaxDepth: 1.0 };
        ctx.RSSetViewports(Some(&[viewport]));
        let vbs = [Some(vb)];
        let strides = [std::mem::size_of::<Vertex>() as u32];
        let offsets = [0u32];

        ShowWindow(hwnd, SW_SHOW); let _ = UpdateWindow(hwnd);
        let start = Instant::now(); let mut frames: u32 = 0;
        loop {
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, HWND(0), 0, 0, PM_REMOVE).into() { let _ = TranslateMessage(&msg); DispatchMessageW(&msg); }
            let t = start.elapsed().as_secs_f32();
            let color = [0.05 + 0.2 * (t.sin() * 0.5 + 0.5), 0.12, 0.35, 1.0f32];
            ctx.OMSetRenderTargets(Some(&[Some(rtv.clone())]), None);
            ctx.ClearRenderTargetView(&rtv, &color);
            ctx.VSSetShader(&vs, None);
            ctx.PSSetShader(&ps, None);
            ctx.IASetInputLayout(&input_layout);
            ctx.IASetVertexBuffers(0, 1, Some(vbs.as_ptr()), Some(strides.as_ptr()), Some(offsets.as_ptr()));
            ctx.IASetIndexBuffer(&ib, DXGI_FORMAT_R16_UINT, 0);
            ctx.IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            ctx.Draw(3, 0);
            ctx.DrawIndexed(3, 0, 0);
            ctx.DrawInstanced(3, 1, 0, 0);

            // Read back the actual rendered backbuffer before Present; RowPitch padding is stripped
            // by the shared WS7 canonical BGRA8 hash.
            ctx.CopyResource(&staging, &back);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            ctx.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped)).map_err(|e| format!("Map staging failed: {}", e))?;
            let row_pitch = mapped.RowPitch as usize;
            let mut raw = vec![0u8; row_pitch * sh as usize];
            for y in 0..sh as usize {
                let src = (mapped.pData as *const u8).add(y * row_pitch);
                std::ptr::copy_nonoverlapping(src, raw.as_mut_ptr().add(y * row_pitch), row_pitch);
            }
            ctx.Unmap(&staging, 0);
            let capture_tick = common::now_ticks();
            let (pixel_hash, canonical_bytes) = common::canonical_pixel_hash(&raw, sw, sh, row_pitch, "R8G8B8A8_UNORM", "srgb").map_err(|e| format!("pixel hash failed: {}", e))?;
            let frame_id = format!("d3d11-frame-{:04}", frames + 1);
            let present_tick = common::now_ticks();
            let _ = swap.Present(0, 0).ok();
            let qpc_freq_hz = common::frequency();
            let record = serde_json::json!({
                "frameId": frame_id.clone(),
                "captureQpcTicks": capture_tick,
                "presentQpcTicks": present_tick,
                "qpcFreqHz": qpc_freq_hz,
                "width": sw,
                "height": sh,
                "rowPitch": row_pitch,
                "sourceFormat": "R8G8B8A8_UNORM",
                "colorSpace": "srgb",
                "alphaMode": "straight",
                "pixelStatus": "available",
                "pixelHash": {
                    "algorithm": "sha256",
                    "domain": "omni-render-pixel/v1",
                    "value": pixel_hash,
                    "width": sw,
                    "height": sh,
                    "rowPitch": row_pitch,
                    "sourceFormat": "R8G8B8A8_UNORM",
                    "colorSpace": "srgb",
                    "alphaMode": "straight",
                    "canonicalBytes": canonical_bytes
                },
                "presenter": "IDXGISwapChain::Present",
                "pipelineEvents": [
                    {"event": "ClearRenderTargetView", "frameId": frame_id.clone(), "guestQpcTicks": capture_tick},
                    {"event": "Draw", "method": "Draw", "frameId": frame_id.clone(), "vertexCount": 3},
                    {"event": "DrawIndexed", "method": "DrawIndexed", "frameId": frame_id.clone(), "indexCount": 3},
                    {"event": "DrawInstanced", "method": "DrawInstanced", "frameId": frame_id.clone(), "vertexCountPerInstance": 3, "instanceCount": 1},
                    {"event": "Present", "frameId": frame_id.clone(), "guestQpcTicks": present_tick, "source": "self-authored-target"}
                ],
                "apiCoverage": {
                    "status": "partial",
                    "methodsObserved": [
                        "IDXGISwapChain::Present", "ID3D11DeviceContext::ClearRenderTargetView",
                        "ID3D11DeviceContext::Draw", "ID3D11DeviceContext::DrawIndexed", "ID3D11DeviceContext::DrawInstanced"
                    ],
                    "missing": ["full API/shader/resource state coverage", "command-list replay"]
                }
            });
            println!("{}", serde_json::to_string(&record).unwrap_or_default());
            frames += 1;
            if max_frames > 0 && frames >= max_frames { break; }
            std::thread::sleep(Duration::from_millis(16));
        }
        PostQuitMessage(0);
    }
    Ok(())
}

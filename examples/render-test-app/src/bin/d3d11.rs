
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::HBRUSH;
use windows::Win32::Graphics::Direct3D::{D3D_DRIVER_TYPE_HARDWARE, D3D_FEATURE_LEVEL};
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDeviceAndSwapChain, ID3D11Device, ID3D11DeviceContext, ID3D11RenderTargetView, ID3D11Texture2D,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_SDK_VERSION,
};
use windows::Win32::Graphics::Dxgi::Common::{DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_MODE_DESC, DXGI_SAMPLE_DESC};
use windows::Win32::Graphics::Dxgi::{IDXGISwapChain, DXGI_SWAP_CHAIN_DESC, DXGI_SWAP_EFFECT_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT};
use windows::Win32::Graphics::Gdi::UpdateWindow;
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
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let max_frames: u32 = std::env::args().position(|a| a == "--frames").and_then(|i| std::env::args().nth(i + 1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    unsafe {
        let hinst = GetModuleHandleW(windows::core::PCWSTR::null())?;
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
        let mut swap_opt: Option<IDXGISwapChain> = None; let mut dev_opt: Option<ID3D11Device> = None; let mut ctx_opt: Option<ID3D11DeviceContext> = None; let mut fl = D3D_FEATURE_LEVEL::default();
        D3D11CreateDeviceAndSwapChain(None::<&windows::Win32::Graphics::Dxgi::IDXGIAdapter>, D3D_DRIVER_TYPE_HARDWARE, windows::Win32::Foundation::HMODULE(0), D3D11_CREATE_DEVICE_BGRA_SUPPORT, None, D3D11_SDK_VERSION, Some(&scdesc), Some(&mut swap_opt), Some(&mut dev_opt), Some(&mut fl), Some(&mut ctx_opt))?;
        let swap = swap_opt.ok_or("no swapchain")?; let device = dev_opt.ok_or("no device")?; let ctx = ctx_opt.ok_or("no context")?;
        let back: ID3D11Texture2D = swap.GetBuffer(0)?;
        let mut rtv_opt: Option<ID3D11RenderTargetView> = None;
        device.CreateRenderTargetView(&back, None, Some(&mut rtv_opt))?;
        let rtv = rtv_opt.ok_or("no RTV")?;
        ShowWindow(hwnd, SW_SHOW); let _ = UpdateWindow(hwnd);
        let start = Instant::now(); let mut frames: u32 = 0;
        loop {
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, HWND(0), 0, 0, PM_REMOVE).into() { let _ = TranslateMessage(&msg); DispatchMessageW(&msg); }
            let t = start.elapsed().as_secs_f32();
            let color = [0.05 + 0.2 * (t.sin() * 0.5 + 0.5), 0.12, 0.35, 1.0f32];
            ctx.OMSetRenderTargets(Some(&[Some(rtv.clone())]), None);
            ctx.ClearRenderTargetView(&rtv, &color);
            swap.Present(1, 0).ok()?;
            frames += 1;
            if max_frames > 0 && frames >= max_frames { break; }
            std::thread::sleep(Duration::from_millis(16));
        }
        PostQuitMessage(0);
    }
    Ok(())
}

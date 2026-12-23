# OmniRE Render Test Apps

Self-authored minimal Windows render targets for WS2 regression tests (no third-party software):
- `render-test-app-d3d11`: Win32 window + D3D11 swapchain; compiles VS/PS with `D3DCompile`, creates a vertex buffer, index buffer and input layout, then per frame executes `ClearRenderTargetView`, `Draw(3,0)`, `DrawIndexed(3,0,0)`, `DrawInstanced(3,1,0,0)` and `Present(1,0)` (`--frames N` optional; hardware driver with WARP fallback).
- `render-test-app-d2d`: Win32 window + Direct2D `ID2D1HwndRenderTarget`; clears background and fills a moving rectangle each frame (`--frames N` optional).

These are the self-authored regression targets for WS2 L1/L2/L3:
- L1 DXGI Desktop Duplication captures desktop pixels only (`frame-only`).
- L2 D3D11 pipeline trace captures real `Present` / `ClearRenderTargetView` / `Draw*` events via Frida (`pipeline-partial`), see `scripts/frida/render_d3d11_trace.{py,js}` and `docs/17-ws2-l2-d3d11-pipeline-trace.md`.
- L3 D2D pipeline trace remains planned; D2D is never inferred from D3D data.

Build (Windows):
```powershell
cargo build --release -p render-test-app
target\release\render-test-app-d3d11.exe --frames 120
target\release\render-test-app-d2d.exe --frames 120
```

L2 trace against the D3D11 target (with bundled Frida runtime):
```powershell
OmniREStudio.exe --render-trace-d3d11 --target runtime\render-test-app-d3d11.exe --frames 5 --json
```

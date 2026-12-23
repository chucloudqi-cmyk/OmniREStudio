# OmniRE Render Test Apps

Self-authored minimal Windows render targets for WS2 regression tests (no third-party software):
- `render-test-app-d3d11`: Win32 window + D3D11 swapchain; clears a color-animated render target and calls `Present` each frame (`--frames N` optional).
- `render-test-app-d2d`: Win32 window + Direct2D `ID2D1HwndRenderTarget`; clears background and fills a moving rectangle each frame (`--frames N` optional).

These are for future L2/L3 pipeline-trace validation; L1 only captures desktop frames and does not claim draw-call/shaders/resources.

Build (Windows):
```powershell
cargo build --release -p render-test-app
target\release\render-test-app-d3d11.exe --frames 120
target\release\render-test-app-d2d.exe --frames 120
```


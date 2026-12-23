# Test Records

| Test | Result |
|---|---|
| `cargo test --workspace` | 52 passed / 0 failed (studio-core 42 incl. 10 `render_capture` tests, studio-guest 4, studio-installer 4, diff-verify 1, static-disasm 1) |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 warnings |
| `cargo audit` (v0.23.0) | exit 0; 0 vulnerabilities; 3 allowed unmaintained warnings without fixed upgrades (chrono, paste, ttf-parser) |
| `cargo deny check` (v0.22.3) | advisories ok, bans ok, licenses ok, sources ok |
| CycloneDX SBOM (`cargo-cyclonedx` 0.5.10) | exit 0; 7 workspace SBOM JSONs generated (5 crates + 2 examples) |
| Static analysis (`--analyze`) | exit 0; 8 claims, 5 evidence, 4 unknowns |
| Built-in knowledge seeds | 68 entries / 30 categories |
| Knowledge `--record-sample` | entries 69, runtime 1, verified-behavior 1 |
| Linux TCG guest selftest | 7/7; QMP snapshot rollback verified |
| Slim Windows guest probe | 6/6; 96 processes, 37 windows, GDI capture OK |
| Windows sample loop | captured; process/window inventory and desktop GDI frame |
| Frida manual diagnostic | 796 API calls, 9 distinct APIs with arguments/returns; categories mapped Detected -> Confirmed |
| Frida automated loop | 10/10 fresh-snapshot acceptance runs confirmed; 798-825 API calls, 9 distinct APIs and 5 confirmed categories per run; final rebuilt executable direct run exit 0 |
| UI Automation guest regression (`--guest-uia-test`) | full_uia: 12 nodes, truncated=false, button 0/2 + checkbox 0/3; unauthorized invoke refused; authorized invoke -> `status: invoked`; toggle -> `status: toggled` |
| UI Automation fallback (invalid hwnd 0xdeadbeef) | fallback_win32_window_list via win32-enum-windows-fallback; raw window list artifact recorded |
| UIA truncation bounds (host regression) | maxDepth=1 -> 7 nodes, truncated=true; maxNodes=2 -> 2 nodes, truncated=true |
| Render capture L1 (guest `dxgi-duplication`) | frame_captured: backend=dxgi-duplication, coverage=frame-only, 1024×768 PNG 331,075 bytes; fallbackUsed=false; pipelineHooksUsed=false |
| Render capture L2 D3D11 trace (Frida 17.32.1, `render-test-app-d3d11.exe`) | exit 0; backend=d3d11-pipeline-trace, coverage=pipeline-partial, pipelineHooksUsed=true, fallbackUsed=false; 5 frames; 64 events (5 Present, 5 ClearRenderTargetView, 15 Draw*, 2 DXBC shaders); 18 hooked APIs; evidence valid against `schemas/render-evidence.v2.schema.json` (jsonschema Draft202012Validator, 0 errors) |
| Render capture L3 D2D trace (Frida 17.32.1, `render-test-app-d2d.exe`) | exit 0; backend=d2d-pipeline-trace, coverage=pipeline-partial, pipelineHooksUsed=true, fallbackUsed=false; 5 frames; 23 events (5 BeginDraw, 5 Clear, 5 FillRectangle, 5 EndDraw, 1 D2D1CreateFactory, 1 CreateHwndRenderTarget, 1 CreateSolidColorBrush); 17 hooked APIs; 640×360 B8G8R8A8_UNORM; evidence valid (0 errors), shaders/swapchain omitted |
| D2D ID2D1DeviceContext vtable smoke check (temporary unshipped probe) | 2 frames; 13 events (D2D1CreateDevice, ID2D1Device::CreateDeviceContext, SetTarget, CreateSolidColorBrush, 2×BeginDraw/Clear/FillRectangle/EndDraw); 22 hooked APIs incl. DC-specific SetTarget/GetTarget/SetUnitMode/DrawImage; errors [] |
| Render capture L3 evidence + schema guard | L3 D2D, L2 D3D11 and existing L1 frame-only evidence all validate (0 errors); D2D evidence with trace.api=direct3d11 rejected by schema; `evidence_from_d2d_trace_report` rejects non-direct2d reports |
| Render capture L2 evidence + schema compatibility | existing L1 frame-only evidence also validates against updated render-evidence.v2 schema |
| Render capture fallback policy (unit) | L1 error -> L0 dwm-desktop-gdi pixels-only with fallbackUsed=true + fallbackReason + limitation; both-fail error surfaced |
| Frame-only evidence schema guard (unit) | serialized frame omits drawCalls/pipelineEvents/shaders/resources/swapchain; valid_shape rejects pipeline arrays in frame-only coverage |
| Pipeline coverage guards (unit) | pipeline-partial requires pipelineHooksUsed=true, non-empty limitations and captured drawCalls/pipelineEvents |
| D2D trace conversion (unit) | Direct2D report -> RenderFrameEvidence v2 with per-frame BeginDraw/Clear/FillRectangle/EndDraw, renderTarget + solidColorBrush resources, trace.api=direct2d, shaderCount=0, no shaders/swapchain |
| Trace report conversion (unit) | Frida D3D11 trace report -> RenderFrameEvidence v2 with per-frame draws/shaders/resources/swapchain/pipelineEvents/trace provenance |
| Render test apps | `render-test-app-d3d11.exe --frames 5` exit 0 (Clear + Draw + DrawIndexed + DrawInstanced + Present); `render-test-app-d2d.exe --frames 20` exit 0 (BeginDraw + Clear + FillRectangle + EndDraw) |
| Uninstaller self-delete fix (isolated fake installs) | no-space and `OmniRE Studio O'Brien` paths: exit 0; directory gone at first check (0.0 ms extra wait); no leftovers |
| Installer/uninstaller full package retest | final v2.0-beta package: 3,633 files / 11,735,392,742 bytes reported; installer exit 0 in 9.45 s; outside-target changes 0; installed hashes match dist (exe, d2d scripts, schema, render targets, qcow2); uninstaller exit 0 in 2.70 s with uninstallDirRemoved=true, dirRemovedAtFirstCheck=true, leftovers none |
| Huorong AV false-positive check | ADV:Trojan/SelfRemove.BA detections matched only temporary C:\Temp selftest probe binaries (5,060,7xx bytes), not the product uninstaller; no quarantine entries added by product tests; probes removed |

The private Windows GUI test sample used during development is not included in this repository.

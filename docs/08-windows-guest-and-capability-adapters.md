# Windows Guest and Capability Adapters

## Guest image
- Windows 10 Pro 22H2, built locally by the user, used for local testing only and never redistributed.
- WHPX runs with one vCPU and the default CPU model; `-snapshot` keeps the base image clean.
- Conservative cleanup disables non-essential services and clears caches without removing Appx, Edge, WebView2 or store runtimes.

## Guest agent operations
- `ping`, `sysinfo`, `proc_list`, `module_list`, `window_list`, `screen_capture`, `dxgi_desktop_capture`, `uia_dump_tree`, `uia_invoke`.
- `screen_capture` uses Win32 GDI BitBlt. The sample loop prefers the DWM-composited desktop DC because DirectX window DCs may return black frames.

## Adapter scope
- **render-capture**: unified `CaptureBackend` trait with L0 `dwm-desktop-gdi` (`pixels-only`), L1 `dxgi-duplication` (`frame-only`, guest op `dxgi_desktop_capture` using `IDXGIOutput1::DuplicateOutput` + D3D11 staging readback) and L2 `d3d11-pipeline-trace` (`pipeline-partial`, host-local Frida COM-vtable hooks on `IDXGISwapChain::Present`, `ID3D11DeviceContext::ClearRenderTargetView`/`Draw*` and selected state setters; `capture_local` path in `D3d11TraceBackend`). L1 failure/timeout falls back to L0 with `fallbackUsed=true`, `fallbackReason` and limitations. Output follows `schemas/render-evidence.v2.schema.json` (additive `frames[].pipelineEvents` and top-level `trace` for L2); frame-only frames omit drawCalls/pipelineEvents/shaders/resources/swapchain keys rather than emitting fake empty arrays. L2 evidence is always `pipeline-partial` with explicit limitations; `pipeline-complete` and L3 D2D are not implemented.
- **gui-uia**: COM `IUIAutomation` / `CUIAutomation8` worker (MTA, independent thread) traverses the Control View with maxDepth 12 / maxNodes 5000 and worker timeout; returns `uia-tree.v2` (`schemaVersion: 2`, `truncated`, `warnings`). `uia_invoke` performs `invoke/toggle/select/expand/collapse/setValue` only when `authorized=true` and `hwnd != 0` (`OMNI_UIA_DENY_ACTIONS=1` hard-disables actions). Failures or invalid schema fall back to Win32 `EnumWindows` window inventory (`fallback_win32_window_list`).
- **frida**: guest automation verified 10/10 fresh-snapshot runs with per-run token and pre-authorized firewall; host-local Frida is also used by the WS2 L2 D3D11 pipeline tracer (`scripts/frida/render_d3d11_trace.{js,py}`).

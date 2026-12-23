# Windows Guest and Capability Adapters

## Guest image
- Windows 10 Pro 22H2, built locally by the user, used for local testing only and never redistributed.
- WHPX runs with one vCPU and the default CPU model; `-snapshot` keeps the base image clean.
- Conservative cleanup disables non-essential services and clears caches without removing Appx, Edge, WebView2 or store runtimes.

## Guest agent operations
- `ping`, `sysinfo`, `proc_list`, `module_list`, `window_list`, `screen_capture`, `dxgi_desktop_capture`, `uia_dump_tree`, `uia_invoke`.
- `screen_capture` uses Win32 GDI BitBlt. The sample loop prefers the DWM-composited desktop DC because DirectX window DCs may return black frames.

## Adapter scope
- **render-capture**: unified `CaptureBackend` trait with:
  - L0 `dwm-desktop-gdi` (`pixels-only`);
  - L1 `dxgi-duplication` (`frame-only`, guest op `dxgi_desktop_capture` using `IDXGIOutput1::DuplicateOutput` + D3D11 staging readback);
  - L2 `d3d11-pipeline-trace` (`pipeline-partial`, host-local Frida COM-vtable hooks on `IDXGISwapChain::Present`, `ID3D11DeviceContext::ClearRenderTargetView`/`Draw*` and selected state setters);
  - L3 `d2d-pipeline-trace` (`pipeline-partial`, host-local Frida hooks on `d2d1.dll!D2D1CreateFactory`/`D2D1CreateDevice`/`D2D1CreateDeviceContext` and `ID2D1RenderTarget` / `ID2D1DeviceContext` vtables for `BeginDraw`, `Clear`, `FillRectangle`, `DrawRectangle`, `FillEllipse`, `DrawBitmap`, `CreateSolidColorBrush`, `SetTransform`, `Flush`, `EndDraw`, plus `SetTarget`/`GetTarget`/`SetUnitMode`/`DrawImage`).
  L1 failure/timeout falls back to L0 with `fallbackUsed=true`, `fallbackReason` and limitations. Output follows `schemas/render-evidence.v2.schema.json` (additive `frames[].pipelineEvents` and top-level `trace`; D2D conditional rule requires `trace.api="direct2d"`, `shaderCount=0`, cached `pipelineEvents` and no fake D3D shaders/swapchain). Frame-only frames omit drawCalls/pipelineEvents/shaders/resources/swapchain keys rather than emitting fake empty arrays. L2/L3 evidence is always `pipeline-partial` with explicit limitations; `pipeline-complete` is not implemented.
- **gui-uia**: COM `IUIAutomation` / `CUIAutomation8` worker (MTA, independent thread) traverses the Control View with maxDepth 12 / maxNodes 5000 and worker timeout; returns `uia-tree.v2` (`schemaVersion: 2`, `truncated`, `warnings`). `uia_invoke` performs `invoke/toggle/select/expand/collapse/setValue` only when `authorized=true` and `hwnd != 0` (`OMNI_UIA_DENY_ACTIONS=1` hard-disables actions). Failures or invalid schema fall back to Win32 `EnumWindows` window inventory (`fallback_win32_window_list`).
- **frida**: guest automation verified 10/10 fresh-snapshot runs with per-run token and pre-authorized firewall; host-local Frida is also used by the WS2 L2 D3D11 and L3 D2D pipeline tracers (`scripts/frida/render_{d3d11,d2d}_trace.{js,py}`).
- **ws4-behavior-diff**: host-local clean-room differential runner over the self-authored benign `examples/behavior-test-app` CLI. `--behavior-diff --target <exe>` captures real process/file evidence, builds `BehaviorSpecV2`, runs `clean-room-guard/1`, generates std-only Rust and Python skeletons, and emits `DifferentialReport` (`partial` when threshold unmet or any critical mismatch). Samples and third-party targets are still never executed on the host.
- **ws5-model-router**: `ModelProfileManifest` v1 accepts 1-2 user-supplied local models (path, SHA-256, quantization, license, purposes planner/code/reviewer, optional loopback endpoint) and produces deterministic 8-role routes; `--route-models` verifies file hashes by streaming SHA-256 and prints the route plan. `--model-pipeline --model-profiles <manifest.json>` routes roles through `run_model_pipeline_with_router`.
- **ghidra-headless**: official open-source adapter manifest `org.omnire.ghidra-headless` (`official-adapter`, Apache-2.0, no Ghidra binary bundled) + `GhidraHeadlessAdapter` in `tool_runner.rs`. Discovers user-installed `analyzeHeadless`, runs the embedded `ExportFunctions.java` script and returns unified `ToolRunResult`. When Ghidra is absent the result is still complete with `coverage=unavailable` and a concrete `unavailableReason`. IDA / Binary Ninja / BinDiff remain user-supplied manifests requiring license attestation; no commercial binaries are bundled or bypassed.

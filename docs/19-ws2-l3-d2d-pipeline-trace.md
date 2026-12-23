# WS2 L3 D2D Pipeline Trace Acceptance (v2.0-beta)

## Status
**PASS — L3 D2D pipeline trace (`pipeline-partial`) captured real `D2D1CreateFactory`, `BeginDraw`, `Clear`, `FillRectangle` and `EndDraw` events from the self-authored regression target using Frida 17.32.1 hooks on `d2d1.dll` / Direct2D COM vtables.**

Coverage remains deliberately `pipeline-partial`: these are real Direct2D calls observed at the COM vtable boundary, not a full D2D display-list/effect-graph reconstruction. No D3D11 events are used to construct D2D evidence; the converter rejects any trace report whose `api` is not `direct2d`.

## Architecture
- `crates/studio-core/src/render_capture.rs`
  - `CaptureBackend` trait reused from L1/L2; `D2dTraceBackend` (`id = d2d-pipeline-trace`, coverage `pipeline-partial`) implements `capture_local(target, req, work_dir)` by invoking the bundled Frida Python runtime and `scripts/frida/render_d2d_trace.py`.
  - `evidence_from_d2d_trace_report(...)` converts the raw Frida report into schema-valid `RenderFrameEvidence` v2: frames are grouped by `EndDraw` cycles, `pipelineEvents` keep the ordered D2D events, `drawCalls` contains real D2D primitives (`FillRectangle`, `DrawRectangle`, `FillEllipse`, `DrawBitmap`, `DrawImage`), `resources` lists the render target and solid-color brushes with their observed colors, and `shaders` / `swapchain` are omitted rather than borrowed from D3D11. It refuses reports with `api != "direct2d"`.
  - `RenderFrameEvidence::valid_shape()` + JSON Schema enforce `pipelineHooksUsed=true`, non-empty limitations, and captured drawCalls/pipelineEvents for pipeline coverage.
- `scripts/frida/render_d2d_trace.js`
  - Hooks exports `d2d1.dll!D2D1CreateFactory`, `D2D1CreateDevice`, `D2D1CreateDeviceContext`.
  - Walks COM vtables to discover render targets: `ID2D1Factory::CreateHwndRenderTarget` (slot 14), `CreateWicBitmapRenderTarget` (13), `CreateDxgiSurfaceRenderTarget` (15), `CreateDCRenderTarget` (16), and `ID2D1Device::CreateDeviceContext` (slot 4).
  - Hooks `ID2D1RenderTarget` vtable slots (verified against `windows 0.52` `ID2D1RenderTarget_Vtbl`): `CreateSolidColorBrush` (8), `DrawRectangle` (16), `FillRectangle` (17), `FillEllipse` (21), `DrawBitmap` (26), `SetTransform` (30), `Flush` (42), `Clear` (47), `BeginDraw` (48), `EndDraw` (49).
  - For `ID2D1DeviceContext` targets, additionally hooks `SetTarget` (74), `GetTarget` (75), `SetUnitMode` (80) and `DrawImage` (83); the inherited render-target slots 0..56 are hooked by the same render-target installer.
  - Captures ordered events with `sequence`, `frameIndex`, `threadId`, `elapsedMs`; `EndDraw` increments the frame counter so every `BeginDraw..EndDraw` cycle becomes one evidence frame.
- `scripts/frida/render_d2d_trace.py`: legacy host-local Frida client (spawn suspended, load hooks, resume, collect messages, write `ws2-l3-trace.json`). Implicit `frida.get_local_device()` was removed in v3.0-alpha.1: pass `--device-id`, `--remote`, or an explicit `--allow-local-device` (the Rust legacy host-local backend passes the latter only behind `--allow-unsafe-host-exec`). New render evidence defaults to the guest path (`--guest-render-m2`).
- `crates/studio-app/src/main.rs`: new CLI `--render-trace-d2d --target <exe> [--frames N] [--timeout-ms N] [--out <json>] [--frida-dir <dir>] [--json]`; writes `render-evidence-v2.json` and `ws2-l3-trace.json` in the output directory. UI text now distinguishes L2 D3D11 and L3 D2D host-local traces.
- `schemas/render-evidence.v2.schema.json`: additive D2D conditional rule: when `backend == "d2d-pipeline-trace"`, requires `pipelineHooksUsed=true`, limitations, `trace.api == "direct2d"`, `trace.shaderCount == 0`, `trace.swapchainObserved == false`, and every frame to carry non-empty `pipelineEvents` with no `shaders` (maxItems 0) and no non-null `swapchain`.

## Live capture (host Windows 10 Pro 22H2 build 19045, Frida 17.32.1)
Command (run from the packaged distribution):
```powershell
OmniREStudio.exe --render-trace-d2d --target runtime\render-test-app-d2d.exe --frames 5 --json
```
- Target: `runtime/render-test-app-d2d.exe`, 2,959,758 bytes, sha256 `ad6cb330674db8f027486438423c510a0bd2fb55d335cba45a341fa89e885a71`.
- Process: spawned suspended via local Frida (`pid=556` in the recorded run), instrumented before resume, ran 5 frames, exited normally; tracer errors `[]`.
- Render target: `ID2D1HwndRenderTarget` (pointer `0x28c9789fae0`), HWND `0x39073e`, pixel size **640×360**, pixelFormat 87 (`DXGI_FORMAT_B8G8R8A8_UNORM`), alphaMode 3 (`D2D1_ALPHA_MODE_IGNORE`), dpiX/dpiY 0 (factory default), presentOptions 0 (`D2D1_PRESENT_OPTIONS_NONE`).
- Factory: `D2D1CreateFactory` factoryType 0 (`D2D1_FACTORY_TYPE_SINGLE_THREADED`), hr=0, pointer `0x28c978624c0`.
- Solid-color brush: pointer `0x28c91d9a240`, color `[0.10, 0.55, 0.90, 1.0]` (matches the target's foreground brush).
- Frames: 5 requested / 5 observed (`EndDraw` count); **23 ordered D2D events**:
  - `D2D1CreateFactory` ×1, `ID2D1Factory::CreateHwndRenderTarget` ×1, `CreateSolidColorBrush` ×1 (frame 0 setup).
  - `BeginDraw` ×5, `Clear` ×5, `FillRectangle` ×5, `EndDraw` ×5.
  - `drawCallCount=5`, `clearCount=5`, `beginDrawCount=5`, `endDrawCount=5`, `brushCount=1`, `shaderCount=0`, `swapchainObserved=false`.
- 17 hooked functions reported in `trace.hookedFunctions`:
  `d2d1.dll!D2D1CreateFactory`, `d2d1.dll!D2D1CreateDevice`, `d2d1.dll!D2D1CreateDeviceContext`, `ID2D1Factory::CreateHwndRenderTarget`, `ID2D1Factory::CreateWicBitmapRenderTarget`, `ID2D1Factory::CreateDxgiSurfaceRenderTarget`, `ID2D1Factory::CreateDCRenderTarget`, `ID2D1RenderTarget::BeginDraw`, `ID2D1RenderTarget::EndDraw`, `ID2D1RenderTarget::Clear`, `ID2D1RenderTarget::FillRectangle`, `ID2D1RenderTarget::DrawRectangle`, `ID2D1RenderTarget::FillEllipse`, `ID2D1RenderTarget::DrawBitmap`, `ID2D1RenderTarget::CreateSolidColorBrush`, `ID2D1RenderTarget::SetTransform`, `ID2D1RenderTarget::Flush`.
- Observed values (real target data): `Clear` color `[0.02, 0.04, 0.09, 1.0]`; `FillRectangle` rect top=60, bottom=280, left/right ≈ 70.045→490.045, 70.837→490.837, 71.378→491.378, 71.911→491.911, 72.429→492.429 (the target animates a horizontal rectangle each frame); brush color `[0.10, 0.55, 0.90, 1.0]`; every `EndDraw` returned `hr=0`.
- Frame layout in evidence: frame 0 contains the 3 setup events + `BeginDraw/Clear/FillRectangle/EndDraw` (7 events); frames 1..4 contain 4 events each; each frame has 1 `drawCall`, and resources list the render target + solid-color brush.

### ID2D1DeviceContext vtable smoke check (additional, unshipped probe)
To verify the `ID2D1DeviceContext` hook path is not dead code, a temporary local probe (created for this check, not committed or shipped) ran:
`D2D1CreateFactory` → `D2D1CreateDevice` → `ID2D1Device::CreateDeviceContext` → `SetTarget` → `CreateSolidColorBrush` → 2×(`BeginDraw`, `Clear`, `FillRectangle`, `EndDraw`).
- Tracer result: `status=captured`, 2 frames, **13 events** (`D2D1CreateFactory`, `D2D1CreateDevice`, `ID2D1Device::CreateDeviceContext`, `SetTarget`, `CreateSolidColorBrush`, 2×`BeginDraw/Clear/FillRectangle/EndDraw`), **22 hooked functions** including `ID2D1Device::CreateDeviceContext` and the DC-specific `ID2D1DeviceContext::{SetTarget, GetTarget, SetUnitMode, DrawImage}`, errors `[]`.
- Raw trace kept at `docs/evidence/ws2-l3/d2d-dc-smoke-trace.json` for transparency; it is **not** the acceptance evidence and is not counted as a shipped target. The acceptance evidence below is the real capture of the shipped `render-test-app-d2d.exe`.

## Evidence artifacts
- `docs/evidence/ws2-l3/render-evidence-v2.json` — schema-conformant L3 evidence (22,229 B, sha256 `5a4dd9da2adb679678a07906f729785cb53c9c1a1efbc1da5cbd93b20e09705f`).
- `docs/evidence/ws2-l3/ws2-l3-trace.json` — raw Frida trace report (10,297 B, sha256 `639db2bfc2168d94a688bf55e1611f05e77bb3d4c94667eaa36d72fa7df48fb7`).
- `docs/evidence/ws2-l3/capture-cli.json` — CLI JSON output of the recorded run (22,230 B, sha256 `70e93c9a8c33a7e00bca3cde105bc4653d3ec3193a37b220e6cf2d125fa2c5dc`).
- `docs/evidence/ws2-l3/d2d-dc-smoke-trace.json` — raw DeviceContext smoke trace (6,335 B, sha256 `70d95ededac858d2ab1486b48a3ec7565baf8c6f9af11bef83e68c0cf682a9f4`).
- Schema: `schemas/render-evidence.v2.schema.json` (4,647 B, sha256 `00bb4fe5512c90fabc1970d7fdbbcdc7ad78799400e75ca34d3867f63c6d9835`).
- Validation with Python `jsonschema.Draft202012Validator`: L3 D2D evidence **0 errors**; L2 D3D11 evidence still 0 errors; existing L1 frame-only evidence still 0 errors; negative test (D2D backend with `trace.api="direct3d11"`) is rejected with 1 error.

## Honest limitations (also embedded in `limitations[]`)
1. `pipeline-partial`: hooks cover the listed Direct2D creation APIs and render-target/device-context vtable slots; not every Direct2D method, effect graph, geometry/tessellation, text layout or GPU rasterization stage is traced.
2. No render-target pixels are read back in L3 trace mode (`imageSha256`/`artifactPath` empty, `bytes=0`); an `ID2D1HwndRenderTarget` presents through DWM, so no DXGI swapchain is claimed.
3. Direct2D performs built-in rasterization and exposes no shader bytecode through these interfaces; `shaders` is omitted instead of borrowing D3D11 shader data (`shaderCount=0`).
4. Events are observed at the immediate Direct2D COM call boundary; deferred command lists, display-list replay and driver-internal work are not observed.
5. The acceptance run traces only the self-authored `examples/render-test-app` `render-test-app-d2d.exe`, which uses `ID2D1HwndRenderTarget`; `ID2D1DeviceContext` hooks were verified only with the additional unshipped smoke probe and arbitrary third-party D2D apps remain untested.

## Tests
- `cargo test --workspace`: **52 passed / 0 failed** (studio-core 42 including 10 `render_capture` tests, studio-guest 4, studio-installer 4, diff-verify 1, static-disasm 1).
- New unit tests: `d2d_trace_backend_declares_l3_partial_and_requires_target`, `d2d_trace_report_converts_to_pipeline_partial_evidence_v2`, `d2d_converter_rejects_non_direct2d_trace_reports`.
- Lint/security gates: clippy `-D warnings` 0 warnings; `cargo audit` 0 vulnerabilities; `cargo deny check` all ok; CycloneDX SBOM generation succeeded.

## Reproduce
```powershell
cargo build --release -p studio-app
# deploy scripts/frida/render_d2d_trace.{js,py} into <runtime>\frida (shipped in dist/runtime/frida)
.\target\release\OmniREStudio.exe --render-trace-d2d `
  --target .\dist\OmniREStudio_final\runtime\render-test-app-d2d.exe --frames 5 `
  --frida-dir .\dist\OmniREStudio_final\runtime\frida `
  --out .\docs\evidence\ws2-l3\render-evidence-v2.json --json
```

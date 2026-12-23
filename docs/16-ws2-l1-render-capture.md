# WS2 Render Capture L1 Acceptance (v2.0-beta)

## Architecture
- `crates/studio-core/src/render_capture.rs` defines `CaptureBackend` trait, `CaptureRequest`, `RenderFrame`, `RenderFrameEvidence`, fallback policy, and coverage labels.
- Layers: L0 `dwm-desktop-gdi` (`pixels-only`), L1 `dxgi-duplication` (`frame-only`), future L2 `d3d11-pipeline-trace` / L3 `d2d-pipeline-trace` (`pipeline-partial` / `pipeline-complete`).
- Output follows `schemas/render-evidence.v2.schema.json` (`schemaVersion: 2`, `backend`, `coverage`, `frames`, `limitations`, `requestedBackend`, `fallbackUsed`, `fallbackReason`, `pipelineHooksUsed`, `capturedAt`).
- A frame-only `RenderFrame` omits `drawCalls` / `shaders` / `resources` / `swapchain` (serialized keys absent) and `valid_shape()` rejects pipeline arrays in frame-only evidence; empty arrays are never emitted to imply a pipeline trace.
- `capture_with_fallback`: tries L1; on any L1 failure/unavailability calls L0, sets `fallbackUsed=true`, `fallbackReason`, and appends a limitation explaining the fallback.

## Guest backend
- Guest agent op `dxgi_desktop_capture` (`crates/studio-guest/src/desktop_capture.rs`) uses `CreateDXGIFactory1` → desktop-attached output → `IDXGIOutput1::DuplicateOutput` → `AcquireNextFrame` → `IDXGIResource → ID3D11Texture2D` → staging texture → `Map` readback → GDI+ PNG encode (BMP fallback only if PNG encoder fails).
- No graphics API hooks are used (`pipelineHooksUsed=false`); no draw-call parsing is attempted.

## Observed live guest result
- Command: `OmniREStudio --guest-action render-capture --json` in isolated Windows Guest with updated agent.
- Result: `exit 0`; report `adapter=dxgi-duplication`, `executedOp=dxgi_desktop_capture`, `status=frame_captured`; evidence `backend=dxgi-duplication`, `coverage=frame-only`, `frames=1`, `fallbackUsed=false`.
- Frame: 1024×768 PNG, 331,075 bytes, image sha256 `58cbcaa7...`; serialized frame keys are exactly artifactPath, bytes, capturedAt, format, height, imageSha256, pixelSource, width (no drawCalls/shaders/resources/swapchain).
- Adapter reported by guest: Microsoft Basic Render Driver.
- Evidence: `docs/evidence/ws2-l1/` (render-evidence-v2.json, render-frame PNG, capture-summary.json).

## Fallback and unit tests
- Unit tests cover: coverage labels (`GDI only`, `Frame only`, `Pipeline trace (partial/complete)`), frame-only evidence omitting pipeline arrays, L1-failure → L0 fallback preserving honest coverage/limitations, L1 success, and both-fail error propagation.
- Workspace tests: 42 passed / 0 failed (studio-core 36, studio-guest 4, diff-verify 1, static-disasm 1).

## UI
- Render Graph header and Render Evidence card read `data/guest-actions/render-evidence-v2.json` and display actual coverage: `GDI only`, `Frame only`, `Pipeline trace (partial)` or `Pipeline trace (complete)`, plus backend, frame count, fallback flag/reason and limitations.
- When no evidence exists it shows `NO FRAME CAPTURED` and the exact command to produce it.

## Self-authored regression targets
- `examples/render-test-app/` with two binaries:
  - `render-test-app-d3d11`: Win32 + D3D11 swapchain; ClearRenderTargetView + Present loop (`--frames 20` exit 0).
  - `render-test-app-d2d`: Win32 + `ID2D1HwndRenderTarget`; Clear + FillRectangle + EndDraw loop (`--frames 20` exit 0).
- These were built as regression targets for L2/L3 pipeline capture; L1 itself remains frame-only and does not claim their draw calls. L2 D3D11 and L3 D2D are separate host-local Frida passes (`pipeline-partial`; see `17-ws2-l2-d3d11-pipeline-trace.md` and `19-ws2-l3-d2d-pipeline-trace.md`).

## Remaining limits
- No WGC backend yet (L1 currently uses DXGI Desktop Duplication; WGC is an optional alternate).
- L2 D3D11 and L3 D2D pipeline traces are implemented separately as `pipeline-partial` host-local passes (docs/17 and docs/19); this L1 document does not claim pipeline coverage. `pipeline-complete` is not implemented.
- Frame-only evidence is composite desktop pixels, not application-side frames.


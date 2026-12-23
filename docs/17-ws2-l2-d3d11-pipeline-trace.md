# WS2 L2 D3D11 Pipeline Trace Acceptance (v2.0-beta)

## Status
**PASS — L2 D3D11 pipeline trace (`pipeline-partial`) captured real `Present` / `ClearRenderTargetView` / `Draw*` events from the self-authored regression target using Frida 17.32.1.**

Coverage remains deliberately `pipeline-partial`: it is a real COM-vtable trace of the immediate D3D11 context and DXGI swapchain, not a complete frame capture or full pipeline reconstruction.

## Architecture
- `crates/studio-core/src/render_capture.rs`
  - `CaptureBackend` trait now also exposes `capture_local(target, req, work_dir)` for host-local pipeline tracers; L0/L1 keep `capture(session, ...)`.
  - `D3d11TraceBackend` (`id = d3d11-pipeline-trace`, level 2, coverage `pipeline-partial`) invokes the bundled Frida Python runtime and converts the raw trace report through `evidence_from_trace_report(...)` into schema-valid `RenderFrameEvidence`.
  - `RenderFrame` gained optional `pipelineEvents`; `RenderFrameEvidence` gained optional `trace` provenance. Frame-only/pixels-only evidence must not contain pipeline arrays and `valid_shape()` enforces `pipelineHooksUsed=true`, non-empty `limitations` and captured events for `pipeline-*` coverage.
- `scripts/frida/render_d3d11_trace.js`
  - Hooks `d3d11.dll!D3D11CreateDeviceAndSwapChain` and `D3D11CreateDevice`.
  - Walks COM vtables (slots verified against `windows-rs` `ID3D11DeviceContext_Vtbl`) to hook `IDXGISwapChain::Present` and immediate-context `ClearRenderTargetView`, `Draw`, `DrawIndexed`, `DrawInstanced`, `DrawIndexedInstanced`, `VSSetShader`, `PSSetShader`, `IASetPrimitiveTopology`, `OMSetRenderTargets`, `IASetVertexBuffers`, `IASetIndexBuffer`, `IASetInputLayout`, `RSSetViewports`.
  - Hooks `ID3D11Device::CreateVertexShader` / `CreatePixelShader` to record DXBC bytecode size and FNV-1a 32-bit hash.
  - Captures ordered events with `sequence`, `frameIndex`, `threadId`, `elapsedMs` and per-draw pipeline state.
- `scripts/frida/render_d3d11_trace.py`: legacy host-local Frida client (spawn suspended, load hooks, resume, collect messages, write raw trace JSON). Implicit `frida.get_local_device()` was removed in v3.0-alpha.1: pass `--device-id`, `--remote`, or an explicit `--allow-local-device` (the Rust legacy host-local backend passes the latter only behind `--allow-unsafe-host-exec`). New render evidence defaults to the guest path (`--guest-render-m2`).
- `crates/studio-app/src/main.rs`: new CLI `--render-trace-d3d11 --target <exe> [--frames N] [--timeout-ms N] [--out <json>] [--frida-dir <dir>] [--json]`, which also writes `render-evidence-v2.json` and `ws2-l2-trace.json` to the output directory.
- `schemas/render-evidence.v2.schema.json`: additive `frames[].pipelineEvents` and top-level `trace`, plus a JSON Schema `allOf`/`if`/`then` rule requiring `pipelineHooksUsed=true` and at least one limitation for `pipeline-partial` / `pipeline-complete`.
- `examples/render-test-app/src/bin/d3d11.rs`: now compiles a minimal VS/PS with `D3DCompile`, creates a vertex buffer, index buffer and input layout, and per frame issues `ClearRenderTargetView`, `Draw(3,0)`, `DrawIndexed(3,0,0)`, `DrawInstanced(3,1,0,0)` and `Present(1,0)` (hardware driver with WARP fallback).

## Live capture (host Windows 10 Pro 22H2 build 19045, Frida 17.32.1)
Command (run from the packaged distribution):
```powershell
OmniREStudio.exe --render-trace-d3d11 --target runtime\render-test-app-d3d11.exe --frames 5 --json
```
- Target: `runtime/render-test-app-d3d11.exe`, 3,070,690 bytes, sha256 `e8ab6383da80e3cc55d8ab6a610c60dcc9face48905f069739b5d060076fe41c`.
- Process: spawned suspended via local Frida (`pid=21444` in the recorded run), instrumented before resume, exited normally after 5 frames.
- Device: `D3D11CreateDeviceAndSwapChain`, driverType=1 (HARDWARE), featureLevel=45056 (`0xB000` / D3D_FEATURE_LEVEL_11_0), flags=32 (BGRA support).
- Swapchain: 640×360, `DXGI_FORMAT_R8G8B8A8_UNORM` (28), sampleCount=1, bufferCount=2, windowed=true, swapEffect=0 (`DXGI_SWAP_EFFECT_DISCARD`).
- Frames: 5 requested / 5 observed; 64 ordered pipeline events total:
  - `Present`: 5; `ClearRenderTargetView`: 5; `Draw`: 5; `DrawIndexed`: 5; `DrawInstanced`: 5 (15 real draw events).
  - `OMSetRenderTargets`, `VSSetShader`, `PSSetShader`, `IASetVertexBuffers`, `IASetIndexBuffer`, `IASetInputLayout`, `IASetPrimitiveTopology`: 5 each; `RSSetViewports`: 1.
  - `D3D11CreateDeviceAndSwapChain`: 1; `CreateVertexShader`: 1; `CreatePixelShader`: 1.
- Shaders (real DXBC blobs compiled by the target):
  - `vs_1` (`vs`, DXBC, 444 bytes, FNV-1a32 `0xc32863f4`)
  - `ps_2` (`ps`, DXBC, 384 bytes, FNV-1a32 `0xd7373c4b`)
- 18 hooked APIs reported in `trace.hookedFunctions`:
  `d3d11.dll!D3D11CreateDeviceAndSwapChain`, `d3d11.dll!D3D11CreateDevice`, `IDXGISwapChain::Present`, `ID3D11Device::CreateVertexShader`, `ID3D11Device::CreatePixelShader`, `ID3D11DeviceContext::ClearRenderTargetView`, `Draw`, `DrawIndexed`, `DrawInstanced`, `DrawIndexedInstanced`, `VSSetShader`, `PSSetShader`, `IASetPrimitiveTopology`, `OMSetRenderTargets`, `IASetVertexBuffers`, `IASetIndexBuffer`, `IASetInputLayout`, `RSSetViewports`.
- Example captured event (`frameIndex=0`): `ClearRenderTargetView` with color `[0.1503, 0.1200, 0.3500, 1.0]`, RTV pointer, thread and sequence; `Draw` with vertexCount=3 and pipeline state (VS/PS hashes, topology=4 `TRIANGLELIST`, RTV, VB pointer/stride 12, IB pointer/format 57/offset 0, input layout, 640×360 viewport); `Present` with syncInterval=1, flags=0, hr=0.

## Evidence artifacts
- `docs/evidence/ws2-l2/render-evidence-v2.json` — schema-conformant evidence (sha256 `37daaf3a50cfb9e628574c029adc01148c59b3576bbcac5da2ca5bf31f4e964d`).
- `docs/evidence/ws2-l2/ws2-l2-trace.json` — raw Frida trace report (sha256 `1bf4d25e63509493ea7ba760bb1399bc27fa1dcc0feb5db38300882783e7011d`).
- `docs/evidence/ws2-l2/capture-cli.json` — CLI JSON output of the recorded run.
- Schema validation: Python `jsonschema.Draft202012Validator` against `schemas/render-evidence.v2.schema.json` → **0 errors** (schema sha256 `00bb4fe5512c90fabc1970d7fdbbcdc7ad78799400e75ca34d3867f63c6d9835`). The current schema also adds the L3 D2D conditional rule while remaining additive; L2, L3 D2D and existing L1 frame-only evidence all validate with 0 errors.

## Honest limitations (also embedded in `limitations[]`)
1. Coverage is `pipeline-partial`: hooks cover D3D11 device/swapchain creation, `Present`, `ClearRenderTargetView`, all immediate-context `Draw*` variants and selected state setters; not every D3D11 method, pipeline stage, resource upload or command-list replay is traced.
2. No frame pixels/backbuffer readback in L2 trace mode: `imageSha256`/`artifactPath` are empty and `bytes=0`.
3. Draw/Present events are observed at the immediate-context COM call boundary; driver-internal draws and deferred command lists are not observed.
4. Shader identity is limited to DXBC length + FNV-1a 32-bit hash (no disassembly/reflection/source correlation).
5. Only the self-authored `render-test-app-d3d11.exe` regression target was traced on the local host; other D3D11 applications and D3D12 remain untested. Direct2D is covered by the separate L3 tracer (`19-ws2-l3-d2d-pipeline-trace.md`) and is never inferred from D3D11 events.
6. `pipeline-complete` is not claimed; L3 D2D is implemented as a separate `pipeline-partial` tracer (`19-ws2-l3-d2d-pipeline-trace.md`).

## Tests
- `cargo test --workspace`: **49 passed / 0 failed** at L2 acceptance (studio-core 39 including 7 `render_capture` tests, studio-guest 4, studio-installer 4, diff-verify 1, static-disasm 1); the current suite is **52 passed** after adding the L3 D2D tests (see docs/19 and docs/10).
- New unit tests cover: pipeline coverage guards (requires hooks + limitation + events), `D3d11TraceBackend` id/level/coverage + missing-target error, and real-shaped trace report conversion to `RenderFrameEvidence` v2 with per-frame Draw events, shaders, resources, swapchain and provenance.
- `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
- `cargo audit` (v0.23.0): 0 vulnerabilities (3 allowed unmaintained warnings without fixed upgrades).
- `cargo deny check` (v0.22.3): advisories ok, bans ok, licenses ok, sources ok.
- `cargo-cyclonedx` (0.5.10): workspace CycloneDX JSON SBOMs generated successfully for all 5 crates + 2 examples.

## Reproduce
```powershell
cargo build --release -p render-test-app -p studio-app
# deploy scripts/frida/render_d3d11_trace.{js,py} into <runtime>\frida (shipped in dist/runtime/frida)
.\target\release\OmniREStudio.exe --render-trace-d3d11 `
  --target .\target\release\render-test-app-d3d11.exe --frames 5 `
  --frida-dir .\dist\OmniREStudio_final\runtime\frida `
  --out .\docs\evidence\ws2-l2\render-evidence-v2.json --json
```

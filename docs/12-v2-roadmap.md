# v2.0 Roadmap and Engineering Plan

v0.1.0 is an honest engineering prototype. v2.0 turns each partial capability into a tested, bounded and auditable module. A capability stays marked `PARTIAL` until its exit criteria pass.

## 1. Frida automation (P0)
**Status (v2.0-alpha):** implemented and verified — the guest image now ships pre-authorized firewall rules (`OmniRE Frida Server`, TCP 27042, plus program rules for `D:\frida-server.exe` and `C:\OmniRE\frida-server.exe`), runtime UAC/firewall keyboard automation was removed, frida-server requires a per-run `--token`, and `GetProcAddress` records ordinals/names. A 10-run fresh-snapshot acceptance passed **10/10** (798-825 API calls, 9 distinct APIs, 5 confirmed categories per run; see `13-frida-v2-acceptance.md`).

**Implementation:**
- Bake firewall rules and a token-protected frida-server launch path into the guest image build (see `scripts/guest/preconfigure-frida-firewall.ps1`); never rely on QMP keyboard automation for UAC.
- Long term: replace SLIRP host-forward with a virtio-serial or COM framed transport in `guest_transport.rs` so normal guests keep `-nic none`.
- Replace the embedded Python client with a small Rust `frida-core` bridge to cut size and timeout variables.
- Add `captureCompleteness` to reports and never create a KB entry unless calls were captured.

**Exit gate:** PASSED — 10/10 fresh-snapshot automated runs confirmed; each produced hook arguments/returns, `frida-hook-report.json`, confirmations and a KB entry. Remaining optional follow-up: virtio-serial/COM transport and a Rust frida-core bridge.

## 2. Render capture (P0/P1) — L1 + L2 PARTIAL + L3 PARTIAL IMPLEMENTED (v2.0-beta)
- L0: DWM desktop GDI (`pixels-only`) — explicit fallback.
- L1: **DXGI Desktop Duplication** (`frame-only`) implemented in guest agent (`dxgi_desktop_capture`) and host `render_capture.rs` via `CaptureBackend` trait; verified live in the isolated guest (1024×768 PNG, fallbackUsed=false). WGC remains optional future L1 alternate.
- L2: **D3D11 pipeline trace (`pipeline-partial`)** implemented as a host-local Frida COM-vtable tracer (`D3d11TraceBackend` + `scripts/frida/render_d3d11_trace.{js,py}` + `--render-trace-d3d11`). Live capture against `render-test-app-d3d11.exe` recorded 5 frames / 64 events (5 `Present`, 5 `ClearRenderTargetView`, 15 `Draw*`, 2 DXBC shaders, 18 hooked APIs) with schema-valid `render-evidence.v2`; limitations include no pixel readback, not every D3D11 method traced, shader hashes only and self-authored-target scope (see `17-ws2-l2-d3d11-pipeline-trace.md`).
- L3: **D2D pipeline trace (`pipeline-partial`)** implemented as a host-local Frida tracer (`D2dTraceBackend` + `scripts/frida/render_d2d_trace.{js,py}` + `--render-trace-d2d`) hooking `d2d1.dll!D2D1CreateFactory` / `D2D1CreateDevice` / `D2D1CreateDeviceContext` and `ID2D1RenderTarget` / `ID2D1DeviceContext` COM vtables (`BeginDraw`, `Clear`, `FillRectangle`, `DrawRectangle`, `FillEllipse`, `DrawBitmap`, `CreateSolidColorBrush`, `SetTransform`, `Flush`, `EndDraw`, plus `SetTarget`/`GetTarget`/`SetUnitMode`/`DrawImage`). Live capture against `render-test-app-d2d.exe` recorded 5 frames / 23 real D2D events with 17 hooked APIs and schema-valid evidence; D2D evidence never uses D3D11 events (the converter rejects `api != direct2d`). DeviceContext vtable hooks were verified with an unshipped smoke probe (see `19-ws2-l3-d2d-pipeline-trace.md`).
- Optional: RenderDoc frame export integration.
- Coverage model: `pixels-only` → UI `GDI only`; `frame-only` → UI `Frame only`; `pipeline-partial` / `pipeline-complete` → UI `Pipeline trace (partial/complete)`.
- Self-authored regression targets: `examples/render-test-app/` (`render-test-app-d3d11`, `render-test-app-d2d`).

**Exit gate status:** L1 PASSED live in guest (DXGI frame-only, honest L0 fallback policy unit-tested, frame-only evidence omits pipeline arrays). L2 `pipeline-partial` PASSED for the self-authored D3D11 regression target (real Present/Clear/Draw* events, shaders, resources and swapchain captured and schema-validated). L3 `pipeline-partial` PASSED for the self-authored D2D regression target (real BeginDraw/Clear/FillRectangle/EndDraw events captured through d2d1.dll / ID2D1RenderTarget / ID2D1DeviceContext vtables, schema-validated, no D3D11 substitution). `pipeline-complete` and arbitrary third-party D3D11/D2D apps remain open.

## 3. Real UI Automation (P1) — IMPLEMENTED (v2.0-beta first item)
- Guest COM worker (`crates/studio-guest/src/uia.rs`) uses `CUIAutomation8` / `IUIAutomation` Control View walker on an isolated MTA worker thread with timeout protection.
- Node fields: path, control type, name, automation id, class name, bounding rectangle, enabled, offscreen, supported patterns.
- Bounds: maxDepth 12, maxNodes 5000; cut descendants set `truncated=true` with warnings.
- Agent ops: `uia_dump_tree` and `uia_invoke` (requires `authorized=true`, `hwnd != 0`, allowlisted actions; `OMNI_UIA_DENY_ACTIONS=1` disables actions). Invalid/failed UIA falls back to `win32-window-list` (`fallback_win32_window_list`).
- Regression sample: `examples/uia-test-app/` (self-authored minimal Win32 window with edit, button, checkbox and status text).

**Exit gate status:** PASSED for the self-authored Win32 app in the isolated guest (`full_uia`, 12 nodes, unauthorized refusal, invoke/toggle state transitions, truncation tests, and live fallback verification). Broader Notepad/WPF runs remain follow-up validation.

## 4. Behavioral reconstruction (P1)
- Rename the existing static dossier explicitly as `static-dossier`.
- Add behavior-spec generation from guest evidence (call sequences, arguments, window events, IO).
- Generate a clean-room reimplementation scaffold plus differential verification harness and coverage report.
- Never claim behavioral reimplementation until differential cases pass; never paste decompiled bodies into generated code.

**Exit gate:** benign test application -> behavior spec -> reimplementation -> differential report with pass/fail coverage.

## 5. Models and commercial tools (P1)
- Support 1-2 user-supplied model profiles with manifest, hash, license and role routing; no model weights in the repository.
- First-class Ghidra headless adapter (open source). IDA/Binary Ninja/BinDiff remain user-supplied only, with offline license attestation.

## 6. Trust engineering (P0 for public release)
- CI: `cargo fmt --check`, clippy cleanup, `cargo test --workspace`, `cargo build --release -p studio-app`.
- Add `cargo audit` / `cargo deny`, CycloneDX SBOM, dependency pinning and reproducible builds.
- Authenticode signing for exe/installer/uninstaller; Sigstore/minisign checksum signatures.
- Third-party isolation/penetration audit, SECURITY.md disclosure flow, CVE response policy.
- Do not claim 100% coverage or authoritative certification; publish audit evidence only when actually obtained.


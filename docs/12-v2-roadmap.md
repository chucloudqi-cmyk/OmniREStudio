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

## 4. Behavioral reconstruction (P1) — WS4 IMPLEMENTED (v2.0-rc first item)
**Status (v2.0-rc):** implemented and verified (bounded) on the self-authored benign CLI `examples/behavior-test-app/`.

- `crates/studio-core/src/reconstruction.rs` was split into:
  - `dossier.rs`: preserves the legacy 8-stage reconstruction explicitly as **static-dossier** (`dossierKind: "static-dossier"`, `overall: "partial_static_dossier"`, stage 8 `Static Dossier & Verification Scaffold`; `run_reconstruction` alias retained; CLI/UI use the static-dossier entry).
  - `behavior_spec.rs`: `BehaviorSpecV2`, real evidence capture (`binary-identity`, `process-io`, `file-event`), evidence-binding verification, `clean-room-guard/1`, and clean-room std-only Rust / Python skeleton generators.
  - `diff_runner.rs`: isolated differential harness and `DifferentialReport { cases, passed, failed, mismatches }` with threshold + critical-mismatch gate.
- `schemas/behavior-spec.v2.schema.json`: strict Draft 2020-12 schema with clean-room constants and a conditional `verified` rule.
- CLI: `OmniREStudio --behavior-diff --target <exe> [--out <dir>] [--threshold <0..1>] [--json]`.
- Clean-room guard: rejects decompiler/pseudocode markers, verbatim decompiled-body fragments, binary embedding and invocation of the original target; requires every spec item to cite real evidence with matching payload SHA-256; schema pins `decompiledBodyPasted=false` and `generatedFromEvidenceOnly=true`.
- Recorded verification: `behavior-test-app.exe` 1,270,540 bytes sha256 `a677e10c6110f72b561d030a841006f1058e2ea516dad92310c00b637babba59`; 21 evidence records; `BehaviorSpecV2` `bspec_67c55e86725526e8` (3 states, 17 transitions, 8 I/O operations, 10 cases) schema-valid; clean-room checks 6/6; `DifferentialReport { cases: 10, passed: 10, failed: 0, mismatches: [] }`, Rust and Python skeletons 10/10, verdict `verified` at threshold 1.0. Evidence in `docs/evidence/ws4/`, details in `20-ws4-behavior-spec-differential.md`.
- Honest gaps: this run produces only process-io/file-event/binary-identity evidence; api-sequence/registry/window/render channels are accepted by schema/guard but not yet emitted by this runner; arbitrary third-party targets need authored specs/cases; the benign-target verification does not claim semantic equivalence beyond the declared probe suite.

**Exit gate:** PASSED for the self-authored benign target — benign test application -> evidence-bound behavior spec -> clean-room Rust/Python reimplementation skeletons -> differential report with pass/fail coverage; threshold/critical-mismatch failures stay `partial` (unit-tested and enforced by CLI exit code 2). General third-party behavioral reconstruction remains open.

## 5. Models and commercial tools (P1) — WS5 IMPLEMENTED (v2.0-rc final feature)
**Status (v2.0-rc):** implemented with bounded verification.

- `crates/studio-core/src/model_router.rs`: `ModelProfileManifest` v1 with 1-2 user-supplied local models; each profile declares `path`, lowercase SHA-256, `quantization`, `license`, `purposes` (`planner`/`code`/`reviewer`) and optional loopback `endpoint`. Validation rejects 0 or 3+ models, bad hashes, duplicate paths/purposes, remote endpoints. `ModelRouter::verify_files` stream-hashes model files; `route_role`/`route_plan` map the 8 pipeline roles and prefer an independent reviewer profile when two models are available. `pipeline.rs` adds `run_model_pipeline_with_router`; CLI `--route-models <manifest.json> [--role <role>] [--no-verify] [--json]` and `--model-pipeline <ir> --model-profiles <manifest.json>`.
- No multi-model weights bundled: repository has no `.gguf`; distribution still ships only the single default Qwen2.5-Coder-1.5B Q4_K_M GGUF (1,117,320,768 bytes, sha256 `cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046`).
- `crates/studio-core/src/tool_runner.rs`: unified `ToolRunResult { tool, version, license, input_hash, output_hash, coverage, unavailable_reason }` and official open-source Ghidra headless adapter (`org.omnire.ghidra-headless`, `official-adapter`, Apache-2.0). Discovers user-installed `analyzeHeadless` via explicit `--ghidra-home`, `OMNI_GHIDRA_ANALYZE_HEADLESS`, `OMNI_GHIDRA_HOME`, `GHIDRA_HOME` or PATH; runs embedded `scripts/ghidra/ExportFunctions.java`; hashes input/output; surfaces missing installs/timeouts/non-zero exits in `unavailableReason`. CLI `--ghidra-headless <input> [--out <dir>] [--mode inventory|decompile] [--ghidra-home <dir>] [--json]`.
- IDA / Binary Ninja / BinDiff remain user-local adapter manifests (`examples/tool-pack.*-user-supplied.json`) with `distributionClass=user-supplied`, `redistributionAllowed=false`, `acceptanceRequired=true` and mandatory `LicenseAttestation`; no vendor binaries or license bypass are bundled. Router fallback includes Ghidra after static-disasm and BinDiff for diff.
- Recorded verification: real single bundled GGUF hash verified by `--route-models` (13.55 s streaming SHA-256); dual-profile CLI smoke produced planner/code -> `worker`, reviewer -> `critic` (independent reviewer slot, placeholder files); Ghidra CLI returned a complete unavailable `ToolRunResult` on this host and a complete success result against a fake `analyzeHeadless` harness (version 11.3.2, input/output hashes). Evidence in `docs/evidence/ws5/`, details in `21-ws5-model-router-and-tools.md`.
- Honest gaps: no real Ghidra installation was available on the build host, so live Ghidra analysis is not claimed; ExportFunctions.java has not been run in a real Ghidra runtime. Two live llama-server processes were not orchestrated; multi-model routing/pipeline wiring is tested without live dual-server inference. Commercial adapters remain attestation-only.

**Exit gate:** PASSED (bounded) — user-supplied 1-2 model manifest + streaming hash verification + planner/code/reviewer routing; official Ghidra headless adapter with unified `ToolRunResult` on unavailable and fake-install paths; user-supplied commercial manifests with license attestation and no bundled binaries. Live Ghidra and dual llama-server orchestration remain environment-dependent follow-ups.

## 6. Trust engineering (P0 for public release)
- CI: `cargo fmt --check`, clippy cleanup, `cargo test --workspace`, `cargo build --release -p studio-app`.
- Add `cargo audit` / `cargo deny`, CycloneDX SBOM, dependency pinning and reproducible builds.
- Authenticode signing for exe/installer/uninstaller; Sigstore/minisign checksum signatures.
- Third-party isolation/penetration audit, SECURITY.md disclosure flow, CVE response policy.
- Do not claim 100% coverage or authoritative certification; publish audit evidence only when actually obtained.


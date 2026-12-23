# I got tired of risking my host PC for Windows app reversing, so I built an offline QEMU reverse-engineering workstation in Rust

![Workflow overview](docs/github/demo.gif)

*Animated workflow overview. This repository contains source code and documentation only - no third-party samples, model weights, VM images or runtime binaries.*

## Why I built this

1. **No manual VM setup.** One command boots an isolated QEMU Windows Guest, completes the agent handshake, injects a disposable copy of the sample, and collects process, window and screenshot evidence.
2. **Your host stays clean.** Targets only run inside a temporary guest snapshot. The host performs read-only static analysis and never executes samples.
3. **Your samples stay private.** Everything runs locally and offline by default. Evidence states (`Detected` / `Observed` / `Confirmed`) are kept separate from model suggestions (`ModelInferred`).

## Quick Start

```powershell
# Build from source (this repository has no binaries, model weights or Windows image)
cargo build --release -p studio-app
cargo build --release -p behavior-test-app   # self-authored benign differential target

# In a locally built distribution bundle (local-use Windows guest image required)
cd dist\OmniREStudio_final
.\OmniREStudio.exe --doctor --json
.\OmniREStudio.exe --analyze "<your-sample.exe>" --json
.\OmniREStudio.exe --guest-selftest --json
.\OmniREStudio.exe --render-trace-d3d11 --target runtime\render-test-app-d3d11.exe --frames 5 --json
.\OmniREStudio.exe --render-trace-d2d --target runtime\render-test-app-d2d.exe --frames 5 --json
.\OmniREStudio.exe --behavior-diff --target runtime\behavior-test-app.exe --out .\ws4-run --json
.\OmniREStudio.exe --route-models .\model-profiles.json --json
.\OmniREStudio.exe --ghidra-headless "<sample.exe>" --mode inventory --json
.\OmniREStudio.exe --guest-sample-loop notepad --json
```

## What works

- **Static analysis**: PE/ELF structure, imports, strings, URLs and registry clues; JS/TS analysis; Analysis IR, Evidence, Claims and Unknowns; read-only sample storage.
- **Local AI pipeline (7 stages / 8 roles)**: Planner, Static Analyst, Dynamic Analyst, GUI/Render Mapper, Independent Reviewer, Spec Writer, TestGen and Evidence Retriever. Every model output is advisory `ModelInferred` text.
- **Isolated Windows Guest**: QEMU 11.2.0 with WHPX; guest agent provides `ping`, `sysinfo`, `proc_list`, `module_list`, `window_list` and `screen_capture`. Conservative guest cleanup reduced processes from 132 to 96.
- **Sample loop**: injects a disposable FAT32 disk, launches a sample inside the guest, observes new processes and windows, captures a DWM-composited desktop GDI frame, and displays the result in Dashboard and Render Graph.
- **Knowledge base**: 68 built-in reverse-engineering seeds across 30 categories; real guest reports can be stored as `verified-behavior` entries with `--knowledge --record-sample`.
- **UI Automation tree (verified, WS3)**: COM `IUIAutomation` / `CUIAutomation8` worker inside the guest exposes `uia_dump_tree` (Control View, max depth 12, max 5000 nodes, 8 s worker timeout, `truncated` + warnings) and `uia_invoke` (authorized test targets only). Regression against the self-authored Win32 app in `examples/uia-test-app/` is `full_uia`; failures fall back to `win32-window-list`.
- **Render capture L1 (verified, WS2)**: unified `CaptureBackend` trait (`crates/studio-core/src/render_capture.rs`) with L0 `dwm-desktop-gdi` (pixels only) and L1 `dxgi-duplication` (DXGI Desktop Duplication + D3D11 staging readback, frame only). Live guest capture returned `backend=dxgi-duplication`, `coverage=frame-only`, 1024×768 PNG, `fallbackUsed=false`, with no fake draw-call arrays. L1 failure falls back honestly to L0 with `fallbackReason` and limitations. Self-authored test targets: `examples/render-test-app/` (`render-test-app-d3d11`, `render-test-app-d2d`).
- **Render capture L2 D3D11 pipeline trace (verified, WS2, `pipeline-partial`)**: `D3d11TraceBackend` (`capture_local`) runs the bundled Frida 17.32.1 runtime against a local target and hooks `IDXGISwapChain::Present`, `ID3D11DeviceContext::ClearRenderTargetView` / `Draw*` and pipeline state setters via COM vtables. Against the self-authored `render-test-app-d3d11.exe` it captured 5 frames / 64 events (5 Present, 5 ClearRenderTargetView, 15 Draw*, 2 DXBC shaders) as schema-valid `render-evidence.v2`. Limitations: no backbuffer pixel readback, partial method coverage, FNV-1a shader hashes only, self-authored D3D11 target only.
- **Render capture L3 D2D pipeline trace (verified, WS2, `pipeline-partial`)**: `D2dTraceBackend` runs `scripts/frida/render_d2d_trace.{js,py}` against a local target and hooks `d2d1.dll!D2D1CreateFactory` / `D2D1CreateDevice` plus `ID2D1RenderTarget` / `ID2D1DeviceContext` COM vtables (`BeginDraw`, `Clear`, `FillRectangle`, `DrawRectangle`, `FillEllipse`, `DrawBitmap`, `CreateSolidColorBrush`, `SetTransform`, `Flush`, `EndDraw`, and DC `SetTarget`/`GetTarget`/`SetUnitMode`/`DrawImage`). Against the self-authored `render-test-app-d2d.exe` it captured 5 frames / 23 real D2D events (5 BeginDraw, 5 Clear, 5 FillRectangle, 5 EndDraw + setup) with 17 hooked APIs as schema-valid `render-evidence.v2`; D2D evidence never substitutes D3D11 events. Limitations: no render-target pixel readback, no D2D shader bytecode, partial method coverage, ID2D1DeviceContext path smoke-tested only.
- **Model router + tool adapters (verified, WS5, bounded)**: `crates/studio-core/src/model_router.rs` defines `ModelProfileManifest` v1 for 1-2 user-supplied local models (path, SHA-256, quantization, license, purposes `planner`/`code`/`reviewer`, optional loopback endpoint), with streaming hash verification, independent reviewer preference and role routing wired into `run_model_pipeline_with_router` (`--route-models`, `--model-pipeline --model-profiles`). `crates/studio-core/src/tool_runner.rs` implements the official open-source Ghidra headless adapter (`org.omnire.ghidra-headless`, Apache-2.0) returning unified `ToolRunResult { tool, version, license, inputHash, outputHash, coverage, unavailableReason }`; it discovers user-installed `analyzeHeadless`, embeds `scripts/ghidra/ExportFunctions.java`, and returns a complete unavailable result when Ghidra is absent. IDA / Binary Ninja / BinDiff remain user-local manifests requiring license attestation, with no bundled binaries or license bypass. Real single-model SHA-256 verification, two-profile routing smoke, unavailable and fake-install Ghidra paths are recorded in `docs/evidence/ws5/`; see `docs/21-ws5-model-router-and-tools.md`. No multi-model weights are bundled.
- **Behavior spec V2 + clean-room differential (verified, WS4, bounded)**: the legacy 8-stage pipeline is now explicitly the `static-dossier` (`crates/studio-core/src/dossier.rs`). WS4 (`behavior_spec.rs`, `diff_runner.rs`, `schemas/behavior-spec.v2.schema.json`) captures real evidence from the self-authored benign CLI `examples/behavior-test-app/` (21 records: binary-identity + process-io + file-event), builds a `BehaviorSpecV2` where every state/transition/operation/case cites evidence with matching payload SHA-256, runs `clean-room-guard/1`, generates clean-room Rust/Python skeletons, and produces `DifferentialReport { cases, passed, failed, mismatches }`. Recorded run: 10/10 cases passed by both candidates, 0 mismatches, guard 6/6, verdict `verified` at threshold 1.0; evidence in `docs/evidence/ws4/` and `docs/20-ws4-behavior-spec-differential.md`.
- **Frida API-hook loop (verified)**: bundled frida-server and host client. The local guest image ships pre-authorized firewall rules; runtime launch uses a fixed path and per-run token auth. **10/10 fresh-snapshot automated acceptance runs confirmed**, capturing 798-825 API calls across 9 APIs with arguments/returns and mapping 5 observed categories from `Detected` to `Confirmed`.

## What is partial or not implemented

- **`render-capture` L2/L3 are `pipeline-partial`**: D3D11 Present/Clear/Draw* and D2D BeginDraw/Clear/FillRectangle/EndDraw events are captured via host-local Frida without pixel readback or complete pipeline coverage; `pipeline-complete` and arbitrary third-party D2D/D3D11 coverage remain future work. `gui-uia` is a Control View UIA tree (not Raw/Content views; no event subscription; authorized pattern actions only).
- WS5 verification is bounded: live Ghidra was not installed on the build host (adapter unavailable path and fake-install harness tested only), simultaneous two-model llama-server inference was not exercised, and IDA / Binary Ninja / BinDiff remain user-supplied attestation-only adapters.
- The legacy 8-stage reconstruction pipeline is explicitly the **static-dossier** (`dossierKind: "static-dossier"`), not a behavioral reimplementation. WS4 verification is bounded to the self-authored benign CLI and its 10 declared probe cases (process-io/file-event evidence); API-sequence/registry/window/render evidence channels are supported by schema/guard but not yet emitted by this runner, and general third-party behavioral reconstruction remains partial.
- Frida hooks cover a fixed Windows API allowlist, and the transport still uses SLIRP `restrict=on` + loopback hostfwd (a virtio-serial/COM transport is planned).
- Third-party samples are never executed on the host (only self-authored benign `examples/` regression targets are run locally for verified pipeline acceptance); commercial tools (IDA, Binary Ninja, BinDiff) are not bundled; the local distribution ships one 1.5B model and no multi-model bundle.
- **No 100% capability claim and no authoritative certification.** Code signing, third-party security audit, SBOM/CVE review and reproducible-release checks are future work.

## Architecture

```text
Rust egui native UI (9 views + UI Inspector)
  Host control plane: static analysis, Analysis IR, Evidence store, knowledge base, loopback llama.cpp gateway
  Tool packs: static-disasm (iced-x86), diff-verify (PE/IR diff), manifests and user-supplied adapters
  Guest execution plane: QEMU 11.2.0 (WHPX / TCG) + serial guest agent + QMP orchestration
    Linux guest: TCG selftest and QMP savevm/loadvm rollback
    Windows guest: WHPX, COM1 JSON agent, Win32 process/window/GDI operations
```

See [docs/01-system-architecture.md](docs/01-system-architecture.md).

## Safety and isolation boundaries

- Normal guest modes use `-nic none` and `-snapshot`. Missing guest support fails closed.
- Sample injection copies the payload into a disposable FAT32 scratch image. The host folder is never mounted in the guest and the scratch image is deleted after the run.
- Frida prototype mode uses QEMU SLIRP `restrict=on` with one loopback host-forward to guest TCP port 27042. The guest has no internet access.
- The local model gateway listens on loopback only with a cleared environment and sandboxed working directory. This is process-level isolation, not a kernel sandbox.
- Network policy: **offline by default + optional Baidu allowlist** (`www.baidu.com`, `baidu.com`, `baike.baidu.com`; HTTPS/443, no redirects, no API, no cookies, no login). It is used only after the local model emits `KNOWLEDGE_BOUNDARY`; `--no-web` disables it.

See [docs/09-security-boundaries.md](docs/09-security-boundaries.md).

## Knowledge base layout

- Built-in seeds (embedded by the app, 68 entries / 30 categories): [knowledge/re-seeds.json](knowledge/re-seeds.json).
- Coverage includes x86/x64, ARM/AArch64 and MIPS/RISC-V assembly; C/C++ memory layout; decompilation and Ghidra; PE/ELF/Mach-O/.NET/Android/iOS/firmware; JS AST deobfuscation, Source Maps, environment shims and WASM; protocol analysis; Frida/Xposed hooks and confirmation gates; Windows/Linux internals; crypto and encoding; anti-analysis; GUI capture; vulnerability research and malware behavior; forensics; and the **AI reverse-engineering refinement loop**: strip surface phenomena -> extract underlying logic -> build a mental model -> reusable thinking formula -> cross-sample transfer.
- Runtime knowledge layout follows common RE repositories: `01-targets/`, `02-algorithms/`, `03-hooks-patches/`, `04-tooling/`, `05-templates/`.
- Runtime entries are stored in `data/knowledge/knowledge.json`. `--knowledge --record-sample <report.json>` converts real guest evidence into a reusable `verified-behavior` entry.

## Third-party notices

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for QEMU 11.2.0, llama.cpp b13603, Qwen GGUF, Frida, Python and Windows image licensing. The repository excludes local-use Windows guest images, model weights, runtime binaries, build caches and third-party samples.

## v2.0 roadmap

See [docs/12-v2-roadmap.md](docs/12-v2-roadmap.md) for Frida automation, WS2 render capture (L1 + L2/L3 `pipeline-partial`), real UI Automation, WS4 behavior spec/clean-room differential, WS5 model router/Ghidra headless adapter and release trust engineering.

## Launch playbook

See [docs/github-launch-kit.md](docs/github-launch-kit.md) for community-specific hooks and the one-community-per-day iteration plan.

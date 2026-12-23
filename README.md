[![CI](https://github.com/chucloudqi-cmyk/OmniREStudio/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/chucloudqi-cmyk/OmniREStudio/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/chucloudqi-cmyk/OmniREStudio/badge)](https://scorecard.dev/viewer/?uri=github.com/chucloudqi-cmyk/OmniREStudio) [![Release v2.0.0](https://img.shields.io/badge/release-v2.0.0-blue.svg)](https://github.com/chucloudqi-cmyk/OmniREStudio/releases/tag/v2.0.0) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/chucloudqi-cmyk/OmniREStudio/blob/main/licenses/OmniRE-Studio-MIT.txt) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18623/badge)](https://www.bestpractices.dev/projects/18623)
<!-- Supply-chain badges: CI · OpenSSF Scorecard (api.scorecard.dev) · Release v2.0.0 · License MIT · OpenSSF Best Practices -->

# I got tired of risking my host PC for Windows app reversing, so I built an offline QEMU reverse-engineering workstation in Rust

![Workflow overview](docs/github/demo.gif)

*Animated workflow overview. This repository contains source code and documentation only - no third-party samples, model weights, VM images or runtime binaries.*

> **Release status — `v2.0.0` (formal release, source only):** a **verifiable local reverse-engineering workstation engineering build (可验证的本地逆向工作站工程版)**.
> Code baseline: [`26d1e43`](https://github.com/chucloudqi-cmyk/OmniREStudio/commit/26d1e43cca467b9343ec2b74f04e141cd9c64439) (WS1–WS5 + P1/P2 hardening + live broker CLI verification); release documentation, WS6 baseline and the OpenSSF Scorecard / SLSA provenance workflows are included in tag `v2.0.0`.
> This is **not** a 100% reverse-engineering solution and has **no authoritative certification**. See the honest gaps below and [docs/11-health-audit.md](docs/11-health-audit.md); release notes are in [docs/releases/v2.0.0.md](docs/releases/v2.0.0.md), hardening audit in [docs/22-hardening-audit-fixes.md](docs/22-hardening-audit-fixes.md).
>
> **v3.0-alpha.1 development on `main`:** the workspace version is `3.0.0-alpha.1`. The `v2.0.0` tag/release remains the immutable snapshot described in its release notes. OpenSSF Scorecard and SLSA provenance workflows are active; branch protection on `main` and Dependabot are enabled. See [docs/23-supply-chain-baseline.md](docs/23-supply-chain-baseline.md).

## Why I built this

1. **No manual VM setup.** One command boots an isolated QEMU Windows Guest, completes the agent handshake, injects a disposable copy of the sample, and collects process, window and screenshot evidence.
2. **Guest-only target execution by default.** Targets run inside a temporary guest snapshot; the host performs read-only static analysis and never executes samples through the default paths. Legacy host-local paths (`--behavior-diff`, `--render-trace-d3d11`, `--render-trace-d2d`) are refused unless you explicitly pass `--allow-unsafe-host-exec` (red warning); render tracing migrates to the WS8 guest agent in M2.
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
.\OmniREStudio.exe --guest-action render-capture --json
.\OmniREStudio.exe --guest-frida --sample "<sample.exe>" --json

# Legacy host-local paths are DISABLED by default; they spawn the target on YOUR host.
# Add --allow-unsafe-host-exec only for self-authored or fully trusted binaries:
# .\OmniREStudio.exe --render-trace-d3d11 --target runtime\render-test-app-d3d11.exe --frames 5 --allow-unsafe-host-exec --json
# .\OmniREStudio.exe --render-trace-d2d --target runtime\render-test-app-d2d.exe --frames 5 --allow-unsafe-host-exec --json
# .\OmniREStudio.exe --behavior-diff --target runtime\behavior-test-app.exe --out .\ws4-run --allow-unsafe-host-exec --json

.\OmniREStudio.exe --route-models .\model-profiles.json --json
.\OmniREStudio.exe --ghidra-headless "<sample.exe>" --mode inventory --json
.\OmniREStudio.exe --guest-sample-loop notepad --json
```

## Capability matrix (v2.0.0, code baseline `26d1e43`)

**Status legend:** *Verified* means reproduced by an automated test/CLI or real local component run within the stated scope; *Bounded/partial* means implemented but only validated on the self-authored regression target or with an explicit unverified boundary; *Not implemented* means no claim is made. The project is a **verifiable local reverse-engineering workstation engineering build** — not a complete product and not certified.

| Workstream | Capability | Status | Measured evidence | Honest limits |
|---|---|---|---|---|
| Core | Static analysis, Analysis IR/Evidence/Claims/Unknowns, local AI advisory pipeline (7 stages / 8 roles), isolated QEMU Windows guest, sample loop, 68 RE seeds / 30 categories | **Verified (engineering scope)** | `cargo test --workspace`: **158 passed / 0 failed** (studio-core 116, studio-guest 29, studio-installer 4, diff-verify 3, static-disasm 5, CLI guard 1); static analysis/self-test/record-sample covered; QEMU 11.2.0 + WHPX guest loop; local model output always `ModelInferred` | Target execution is guest-only by default; legacy host-local `--behavior-diff` / `--render-trace-*` require explicit `--allow-unsafe-host-exec` and are bounded by timeout + Windows Job Object; host static analysis never executes samples; model output is advisory only; process-level model isolation is not a kernel sandbox; guest images are local-use only and never redistributed |
| **WS1** | Automated Frida API-hook loop (`--guest-frida`) | **Verified** | **10/10 fresh-snapshot runs `confirmed`**: 798–825 API calls, 9 distinct APIs, 5 confirmed categories (`dynamic-load`, `file-system`, `gui`, `registry`, `steam-runtime`), 94.0–135.1 s; direct run of final exe exit 0 (798 calls / 9 APIs / 5 categories); hardening pass: OS-CSPRNG 128-bit token injected through QMP control channel (no `FRIDA.CMD` token file on disk); live qcow2 spot check on `26d1e43` `confirmed` (41 calls / 6 APIs / 4 categories, token auth OK, special characters intact) | Hooks cover a fixed Windows API allowlist; SLIRP `restrict=on` + loopback hostfwd TCP 27042 (virtio-serial/COM and Rust `frida-core` bridge pending); observed API calls are not proof of intent |
| **WS2 L1** | DXGI Desktop Duplication frame capture (`frame-only`) | **Verified (`frame-only`)** | `backend=dxgi-duplication`, `coverage=frame-only`, 1 frame **1024×768 PNG, 331,075 bytes**, image SHA-256 `58cbcaa7…`, `fallbackUsed=false`, `pipelineHooksUsed=false`; serialized frame has no draw-call/shader/resource/swapchain arrays; forced failure falls back to L0 with `fallbackReason` | Composite desktop pixels only, not application-side frames; no WGC backend; no pipeline claim |
| **WS2 L2** | D3D11 pipeline trace (`pipeline-partial`) | **Verified (self-authored target)** | Frida 17.32.1 against `render-test-app-d3d11.exe` (3,070,690 B, SHA-256 `e8ab6383…`): **5 frames, 64 events** = 5 `Present`, 5 `ClearRenderTargetView`, 15 real draw calls (`Draw` 5 / `DrawIndexed` 5 / `DrawInstanced` 5), 18 hooked APIs, 2 DXBC shaders (`vs_1` 444 B `0xc32863f4`, `ps_2` 384 B `0xd7373c4b`); schema-valid `render-evidence.v2` | `pipeline-partial`: no backbuffer pixel readback, partial API/method coverage, FNV-1a32 shader hashes only, verified only on the self-authored D3D11 target; `pipeline-complete` not implemented; tracer is legacy host-local Frida/Python and CLI-disabled unless `--allow-unsafe-host-exec`; M2 moves it to the WS8 guest agent |
| **WS2 L3** | Direct2D pipeline trace (`pipeline-partial`) | **Verified (self-authored target)** | Frida 17.32.1 against `render-test-app-d2d.exe` (2,959,758 B, SHA-256 `ad6cb330…`): **5 frames, 23 D2D events** = 5 `BeginDraw` / 5 `Clear` / 5 `FillRectangle` / 5 `EndDraw` + factory/render-target/brush setup; **17 hooked APIs**; 640×360 `B8G8R8A8_UNORM`; brush `[0.10, 0.55, 0.90, 1.0]`; no D3D11 events substituted; schema-valid `render-evidence.v2` | `pipeline-partial`: no render-target pixel readback, no D2D shader bytecode, partial method coverage; `ID2D1DeviceContext` path smoke-tested only with an unshipped probe; self-authored target only; tracer is legacy host-local Frida/Python and CLI-disabled unless `--allow-unsafe-host-exec`; M2 moves it to the WS8 guest agent |
| **WS7 (v3 alpha)** | Guest render evidence v3 (`--guest-render-m2`): D3D11/D2D self-authored pipeline targets + WGC window capture chain + QPC handshake | **Verified (bounded self-authored)** | Live fresh-snapshot acceptance **confirmed**: **15/15 frames** — D3D11 5/5 (`d3d11-pipeline-trace`, `pipeline-partial`, all `high`), D2D 5/5 (`d2d-pipeline-trace`, `pipeline-partial`, all `high`), WGC 5/5 (`wgc-frame`, `frame-only`, all `medium` by time-bound rule); explicit tier probes live-observed `dxgi-duplication` (1/1, `medium`) and `dwm-desktop-gdi` (1/1, `high`). QPC live: host 10 MHz / guest 100 MHz, raw T1..T4, RTT 125,667,500 ns, skewBound 63,833,750 ns, epoch `qpc-epoch-1798040562-100000000`, cross-epoch rejection true. Schema v3 evidence (`schemas/render-evidence.v3.schema.json`); residual QEMU/Frida 0/0; evidence in `docs/evidence/m2-render/` | Self-authored targets only (D3D11/D2D self-instrument + real backbuffer/DIB readback; WGC captures live window), not generic external API hooks/RenderDoc; WGC cross-process latency exceeds skewBound so correlation is rule-derived `medium` (frameId+pixel align, time bound not met); COM2 fallback throughput; virtio-serial blocked on guest driver; `pipeline-complete` and general third-party coverage not claimed |
| **WS3** | UI Automation Control View tree + authorized pattern actions (`gui-uia`) | **Verified (Control View)** | Self-authored Win32 app: `status=full_uia`, **12 nodes**, `truncated=false`, hwnd `0x5028e`, button path `0/2`, checkbox path `0/3`; unauthorized `uia_invoke` refused; authorized invoke → `status: invoked`, toggle → `status: toggled`; invalid hwnd → `win32-enum-windows-fallback`; truncation checks: maxDepth=1 → 7 nodes, maxNodes=2 → 2 nodes; worker defaults 8 s / depth 12 / 5000 nodes | Control View only (no Raw/Content views, no event subscription/caching); allowlisted actions require `authorized=true`; `rx.recv_timeout(timeout)` bounds the caller wait only — a hung provider can leave a detached background COM worker thread alive (bounded worker pool/termination is next-stage work); Notepad/WPF validation still follow-up |
| **WS4** | BehaviorSpecV2 + clean-room guard + Rust/Python differential runner (`--behavior-diff`) | **Verified (bounded)** | Self-authored `behavior-test-app.exe` (1,270,540 B, SHA-256 `a677e10c…`): **21 real evidence records** (1 binary-identity, 10 process-io, 10 file-event); `BehaviorSpecV2` `bspec_67c55e86725526e8` = 3 states / 17 transitions / 8 I/O operations / 10 cases / 21 evidence refs, schema-valid; `clean-room-guard/1` **6/6**; `DifferentialReport { cases: 10, passed: 10, failed: 0, mismatches: [] }`, critical mismatches 0, threshold 1.0; Rust 10/10, Python 10/10, verdict `verified` | Only the self-authored benign CLI and its 10 declared probe cases; **general third-party target behavioral equivalence is not proven**; runner emits binary-identity/process-io/file-event (API-sequence/registry/window/render channels accepted by schema/guard but not emitted yet); clean-room candidates are contract-level skeletons; `--reconstruct` remains `static-dossier` only; command is legacy host-local and CLI-disabled unless `--allow-unsafe-host-exec`; `execute_step` is guarded by timeout + Windows Job Object |
| **WS5** | `ModelProfileManifest` 1–2 user models + routing; official Ghidra headless adapter; user-supplied commercial tool manifests | **Verified (bounded)** | `ModelProfileManifest` v1 validation/routing: real single bundled GGUF 1,117,320,768 B SHA-256 `cc324af0…` stream-verified in **13.55 s**, 8 roles routed, `independentReviewerSlot=false`; two-profile smoke: planner/code→`worker`, reviewer→`critic`, `independentReviewerSlot=true` (placeholder files, not weights); 3-model manifest rejected exit 2. Ghidra official pack `org.omnire.ghidra-headless` (`official-adapter`, Apache-2.0, 6 built-in packs) returns unified `ToolRunResult`; host without Ghidra → `coverage=unavailable`, `version=not-installed`, `outputHash=null`, concrete `unavailableReason`; fake `analyzeHeadless` harness → `version=11.3.2`, `outputHash=cf6e18c7…`, `coverage=function-decompilation`. IDA / Binary Ninja / BinDiff manifests validate only with `user-supplied`, `redistributionAllowed=false`, `acceptanceRequired=true` and attestation | **Live Ghidra was not installed on the build host**: `ExportFunctions.java` was not run in a real Ghidra runtime; **two real `llama-server` processes were not run concurrently**; commercial adapters are attestation-only and unexecuted; `verify_files` reads full model files (`--no-verify` skips hashing); no multi-model weights bundled |
| **WS6** | Engineering, release & supply-chain baseline: CI gates, RustSec/deny, CycloneDX SBOM, local distribution installer/uninstaller, OpenSSF Scorecard, SLSA provenance | **Verified (local + CI)** | `cargo clippy --workspace --all-targets -- -D warnings` 0 warnings; `cargo test --workspace` **103 passed at v2.0.0 baseline**; `cargo audit` exit 0 (**349 deps, 0 vulnerabilities**, 3 allowed unmaintained warnings); `cargo deny check` exit 0; CycloneDX **8 SBOMs** (components 189/44/16/189/47/0/4/3); CI `ci` run `51305854292` **success** on `26d1e43`; local WS6 package **3,652 files / 11,763,937,172 B / 11,219.0 MiB**, `SHA256SUMS.txt` **126 entries / 0 mismatches**, installer exit 0 **7.20 s** (3,652 files / 11,737,667,028 B, outside-target writes 0), uninstaller exit 0 **1.22 s** (removed at first check, no leftovers); `.github/workflows/scorecard.yml` (OpenSSF Scorecard) and `.github/workflows/slsa-provenance.yml` (SLSA build provenance via `actions/attest-build-provenance@v4`, workflow artifact only) added | Local WS6 distribution package was built at baseline `38b1b5f` and not rebuilt after hardening; local `26d1e43` release build `OmniREStudio.exe` 32,888,763 B SHA-256 `98926A12…` is not attached; **no Authenticode**; **no third-party penetration/isolation audit**; no reproducible-build certification; branch protection/rulesets and remaining action SHA pinning are follow-ups; local 11.76 GB distribution, guest image and model weights are not attached to the repository or GitHub release |

## What is partial or not implemented (honest gaps)

The latest tagged release is the **`v2.0.0`** source-only engineering build; `main` is now `3.0.0-alpha.1` development. The following boundaries remain open. Nothing below is claimed as complete, certified or 100%:

- **Authenticode code signing:** not implemented. Shipped/local binaries are unsigned and have no established SmartScreen/reputation chain.
- **Third-party penetration / isolation audit:** not performed. Guest isolation is defense-in-depth (QEMU + WHPX/TCG, `-nic none`, snapshot/scratch disk) and model isolation is process-level, not a kernel sandbox; there is **no independent security audit or authoritative certification**.
- **Host-local execution boundary:** `--behavior-diff`, `--render-trace-d3d11` and `--render-trace-d2d` are legacy paths that spawn a target on the host. The CLI refuses them unless `--allow-unsafe-host-exec` is passed (with a red warning); `execute_step()` and the Frida tracer subprocesses are bounded by a wall-clock timeout and, on Windows, a Job Object with `KILL_ON_JOB_CLOSE`. The v3 render path defaults to the guest runtime (`--guest-render-m2` / guest render RPCs); the legacy Frida render scripts no longer select `frida.get_local_device()` implicitly and require `--device-id`, `--remote` or explicit `--allow-local-device`; the host-local flag is not a sandbox.
- **`max_disk_gb` is a static pre-flight check, not a runtime quota:** it currently checks the host-side file sizes of mounted/input images before launch; it is **not** a runtime qcow2 overlay write quota or guest filesystem quota. A guest can still consume host free space at runtime; hard disk-write quota enforcement is not implemented.
- **UIA worker timeout caveat:** `rx.recv_timeout(timeout)` bounds the caller's wait, but a hung UI Automation provider can leave the background COM worker thread alive/detached. A bounded worker pool with termination/recovery is not implemented and is scheduled for the next stage.
- **Live Ghidra runtime validation:** Ghidra was not installed on the build host. The official adapter's unavailable path, fake `analyzeHeadless` harness (including paths with spaces), timeout/non-zero-exit handling and embedded `ExportFunctions.java` packaging are tested, but `ExportFunctions.java` has **not** been executed inside a real Ghidra installation; real-version compatibility remains unverified.
- **Two real `llama-server` processes concurrently:** routing, independent-reviewer preference, streaming SHA-256 verification, loopback-only endpoints and pipeline wiring are tested; a CLI smoke used two placeholder files for two-profile routing. **No live concurrent dual-server inference was run.**
- **General third-party target behavioral equivalence:** not proven. WS4 is verified only on the self-authored benign CLI `examples/behavior-test-app` and its 10 declared probe cases. API-sequence/registry/window/render evidence channels are accepted by schema/guard but not emitted by this runner; generated clean-room Rust/Python projects are contract skeletons, not verified reimplementations of arbitrary software.
- **`pipeline-complete` and arbitrary third-party render coverage:** v3.0-alpha WS7 now produces schema-v3 `pipeline-partial` evidence for self-authored D3D11/D2D targets (with backbuffer/DIB pixel readback) and `frame-only` WGC window capture with live `wgc-frame`/`dxgi-duplication`/`dwm-desktop-gdi` tiers. `pipeline-complete`, generic external API hooks, RenderDoc integration and general third-party D3D11/D2D coverage remain not implemented; the legacy v2 Frida L2/L3 path is still `pipeline-partial` and CLI-gated.
- **UI Automation depth:** Control View only; Raw/Content views, event subscription/caching and broader Notepad/WPF regression validation remain follow-ups.
- **Frida scope:** fixed Windows API allowlist and SLIRP `restrict=on` + loopback hostfwd transport; virtio-serial/COM transport and a Rust `frida-core` bridge are pending. Observed calls do not establish malicious intent.
- **Commercial tools and localization:** IDA / Binary Ninja / BinDiff are user-supplied manifest + license attestation only — not bundled, not cracked, not executed in acceptance. The local distribution includes one 1.5B GGUF; no multi-model bundle is shipped.
- **Supply-chain/release certification:** CycloneDX SBOM generation and RustSec/deny gates pass, but CVE triage, reproducible-build verification and external certification are not complete.
- **Supply-chain trust (WS6):** OpenSSF Scorecard and SLSA build-provenance workflows are included in `.github/workflows/`; they are free GitHub Actions for public repositories. Branch protection/rulesets, SHA-pinning of all remaining CI actions, CVE triage SLA, reproducible builds and external certification remain follow-ups; provenance covers workflow-built binaries, not the local distribution, VM image or model weights.
- **Source-only release:** no VM image (`.qcow2`), model weights (`.gguf`), runtime binaries (`.exe`/`.dll`), or third-party samples are committed to this repository or attached to the GitHub release. The local Windows guest image is local-use only and must never be redistributed.
- **Hardening pass (P1/P2, included in `v2.0.0`):** child-process lifecycle, strict broker limits, single-file sample payload default, directory symlink/size limits, OS-CSPRNG Frida token with QMP injection, architecture-gated disassembly, 16 MiB frame cap, IR validation and split diff fields are covered by unit tests (`103` total) plus live qcow2 spot checks: QMP-typed Frida launch without `FRIDA.CMD` returned `confirmed` (41 calls / 6 APIs / 4 categories), and broker-limited `--guest-action` (`-m 2048 -smp 2`) succeeded with a 5 s early-timeout cleanup leaving no residual QEMU processes. The full 10-run WS1 matrix was not repeated. See [docs/22-hardening-audit-fixes.md](docs/22-hardening-audit-fixes.md).
- **No 100% capability claim and no authoritative certification.** This is a verifiable local reverse-engineering workstation engineering build; see [docs/11-health-audit.md](docs/11-health-audit.md) for the full audit.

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
- Legacy host-local commands (`--behavior-diff`, `--render-trace-d3d11`, `--render-trace-d2d`) are **disabled by default**. Passing `--allow-unsafe-host-exec` prints a red warning and allows a target to run on the host under a bounded timeout + Windows Job Object (`KILL_ON_JOB_CLOSE`); do not use it for untrusted samples.
- `max_disk_gb` is a static size check on mounted/input image files at launch, **not** a runtime disk-write quota for the qcow2 overlay or guest filesystem.
- Sample injection copies the payload into a disposable FAT32 scratch image. The host folder is never mounted in the guest and the scratch image is deleted after the run.
- Frida prototype mode uses QEMU SLIRP `restrict=on` with one loopback host-forward to guest TCP port 27042. The guest has no internet access.
- The local model gateway listens on loopback only with a cleared environment and sandboxed working directory. This is process-level isolation, not a kernel sandbox. `ModelProfileManifest` endpoints are restricted to loopback, and user-supplied model files are stream-hash verified and never bundled.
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

v3.0 direction (WS8 transport, WS7 render pixel/QPC evidence, WS10 lightweight case workbench, WS9 behavior evidence): see [docs/24-v3.0-roadmap.md](docs/24-v3.0-roadmap.md).

**v3.0-alpha progress (unreleased):** M1 WS8 **COM2 fallback** runtime transport is live-verified **10/10 fresh-snapshot `confirmed`** (chunked-ACK 64 KiB echo, 9/9 live fault matrix, token not on payload disk, zero residual QEMU/Frida processes; evidence in `docs/evidence/m1-runtime/`). The virtio-serial primary path is implemented but **blocked on guest `vioserial` driver/device-path provisioning** (`\\.\Global\omni-runtime` probe exited after launch). M2 WS7 **guest render evidence v3** is live-verified: **15/15 frames** across D3D11 (5/5 `high`), D2D (5/5 `high`) and WGC (5/5 `medium` by time-bound rule), plus live `dxgi-duplication` and `dwm-desktop-gdi` tier probes; four-timestamp QPC handshake over the runtime RPC channel produced offset/RTT/`skewBoundNs` with bidirectional cross-epoch `QPC_EPOCH_MISMATCH` rejection; formal schema v3 validation and evidence are in `schemas/render-evidence.v3.schema.json` and `docs/evidence/m2-render/`. Implicit `frida.get_local_device()` was removed from the render scripts; guest capture is the default path. Remaining gaps: WGC pipeline is `frame-only`, D3D11/D2D targets are self-authored self-instrumentation, `pipeline-complete`/general third-party render coverage are not claimed, and virtio-serial remains blocked on the guest driver/device path.

## Launch playbook

See [docs/github-launch-kit.md](docs/github-launch-kit.md) for community-specific hooks and the one-community-per-day iteration plan.

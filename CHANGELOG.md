# Changelog & Version Evolution

OmniRE Studio is a **source-only** local reverse-engineering workstation engineering build: static analysis, isolated QEMU guest execution and schema-checked evidence in one Rust desktop application. No VM images, model weights, runtime binaries or third-party samples are distributed.

**Release state:** the latest tagged release is **v3.1.0** (source-only, immutable); `v3.0.0` remains immutable and historic. Workspace version is **3.1.0**. Records below are engineering milestones, not a claim of complete or certified reverse-engineering capability.

## At a glance

| Version | Date | Status | Theme | Detailed notes |
|---|---|---|---|---|
| **v0.1.0** | 2026-12-23 | Initial open-source prototype (no git tag) | Base framework, offline static analysis, QEMU-isolated prototype, built-in RE knowledge | commit `18da44b` |
| **v2.0.0-alpha** | 2026-12-23 | Pre-release tag | Automated Frida loop, pre-authorized guest firewall, per-run token, 10/10 acceptance | [docs/releases/v2.0.0-alpha.md](docs/releases/v2.0.0-alpha.md) |
| **v2.0.0-rc** | 2026-12-23 | Pre-release tag | WS2–WS5 implementation, WS6 engineering baseline, P1/P2 hardening | [docs/releases/v2.0.0-rc.md](docs/releases/v2.0.0-rc.md) |
| **v2.0.0** | 2026-12-23 | Formal source-only release | Six workstreams WS1–WS6 + P1/P2 security hardening | [docs/releases/v2.0.0.md](docs/releases/v2.0.0.md) |
| **v3.0.0** | 2026-12-24 | Formal source-only release (immutable tag) | M1 COM2 runtime transport · M2 Render Evidence v3 + QPC · M3 workbench, dependency closeout and real smokes | [docs/releases/v3.0.0.md](docs/releases/v3.0.0.md) |
| **v3.1.0** | 2026-12-25 | **Formal source-only release (immutable tag)** | WS9 Frida API sequence → Evidence v3 · VirtIO-serial primary path (signed driver, unpaced stream, scheduled-task launch, 10/10) · real Ghidra 12.2 decompile · README slimming · regression matrix + real Guest dynamic validation | [docs/releases/v3.1.0.md](docs/releases/v3.1.0.md) |

## v3.1.0 — Engineering reliability & real-software validation (formal source-only release)

Completes the first post-v3.0.0 milestone and the two runtime follow-ups on the local Windows 10 guest image.

- **WS9 — Frida API sequence → Evidence v3.**
  - New Draft 2020-12 schema `schemas/api-sequence-evidence.v3.schema.json` (`schemaVersion = 3`, `kind = "api-sequence-evidence"`).
  - Ordered allowlist capture with provenance/completeness; links observed API categories to static `AnalysisIR`: upgrades matching static `Detected` claims to `Confirmed`, creates dynamic-only claims for observed categories without a static claim, and marks unobserved static claims `dynamicObservation = NotObserved` (not absence).
  - Live self-authored `uia-test-app.exe` acceptance: **41 calls / 6 distinct APIs / 4 categories**; 5 static claims evaluated → 3 upgraded, 1 dynamic-only `Confirmed` created (`registry`), 2 `NotObserved`; schema validation 0 errors; enriched IR evidence is `GuestObserved` with artifactRef `docs/evidence/ws9-frida/api-sequence-evidence.v3.json`.
  - CLI: `--guest-frida ... [--ir] [--out]` and offline `--frida-evidence`. No automatic probe generation and no `--reconstruct` expansion. See [docs/25-ws9-frida-evidence-v3.md](docs/25-ws9-frida-evidence-v3.md).
- **VirtIO-serial primary runtime path unlocked and hardened.**
  - Local Windows 10 qcow2 provisioned with official signed Red Hat `vioser` driver **100.103.104.30200** (`virtio-win-gt-x64.msi`, virtio-win 0.1.302-1); `VirtIO Serial Driver` status OK / `CM_PROB_NONE`; `\\.\Global\omni-runtime` opens elevated.
  - **COM2-only write pacing:** `runtime_write_pacing()` applies 512 B / 10 ms only to `Com2`; VirtIO-serial stream writes are unpaced. 64 KiB single-frame echo fell from a **1,367 ms** 10-run median (paced) to **2 ms** (range 1–44 ms over the 10-run acceptance; one 44 ms outlier, 9/10 ≤9 ms). Exploratory 1 MiB / 4 MiB single-frame echoes were intermittent (3/7 completed in 22–126 ms, 4/7 timed out at 90 s) and are not claimed verified; above-64-KiB single frames need flow-control or guest-side chunking.
  - **QMP Alt+Y UAC automation replaced:** guest image now contains scheduled task **`OmniREVirtioRuntime`** (SYSTEM / HighestAvailable / AtStartup) running a wrapper that waits for the disposable payload disk `D:\omni-virtio-agent.exe` and launches it elevated. The virtio host path only waits for the agent PID; no keyboard typing or UAC consent injection is used. Reprovision script: `scripts/guest/provision-virtio-runtime.ps1`.
  - **10/10 fresh-snapshot acceptance `confirmed`** with unpaced virtio + scheduled-task launch; zero residual host QEMU/Frida processes. COM2 fallback keeps its 16550 pacing, chunked-ACK large transfers and earlier v3.0.0 10/10 evidence. See [docs/26-virtio-serial-primary-acceptance.md](docs/26-virtio-serial-primary-acceptance.md) and `docs/evidence/m1-runtime/`.
- **Real Ghidra 12.2 decompile boundary closed.**
  - Official headless adapter + JDK 25, `--mode decompile`, self-authored `uia-test-app.exe`: **2,473 functions exported, 2,456 with decompiler text (99.31%) in 101.0 s**, input/output hashes matched `ToolRunResult`, zero residual `java.exe`. Evidence: `docs/evidence/m3-workbench/ghidra-real-install-decompile.json`.
- **README slimmed to a two-screen homepage.**
  - 29,991 B / 3,585 words → 8,716 B / 920 words (~71% smaller); 2-line release summary, GIF + 3 selling points, 6 quick-start commands (legacy host-local commands behind `<details>`), 4-column capability table (cells ≤10 words), 5 known limits, no-name category-level comparison with other open-source RE tool families, and 5 navigation bullets.
- **Supply-chain recheck (2026-12-24).** `paste 1.0.15` and `ttf-parser 0.25.1` remain the latest releases with no fixed upgrade; `chrono` stays absent via `fatfs` without default features. `cargo audit`: 343 dependencies, 0 vulnerabilities, 2 allowed unmaintained warnings; `cargo deny check`: exit 0. Recorded in [docs/23-supply-chain-baseline.md](docs/23-supply-chain-baseline.md).
- **Desktop UI: lightweight i18n, Settings and drag-drop local import.**
  - `crates/studio-app/src/i18n.rs` defines `Lang::{Zh, En}` + `tr(lang, key)` over a static bilingual table; first-run language follows the Windows system UI language (Chinese fallback, `OMNI_STUDIO_LANG` override), persists to `<dataDir>/config/ui.json`, and switching 中文 / English refreshes the egui shell without restart. CJK system fonts (`msyh.ttc`, `simhei.ttf`, etc.) are loaded through `ctx.set_fonts` as proportional/monospace fallbacks.
  - New SYSTEM → Settings page with four sections: **General** (language, Comfortable/Compact density, default report directory), **Guest & QEMU** (QEMU path, Windows qcow2 path, VirtIO-serial primary vs COM2 fallback, read-only WHPX/vioser/OmniREVirtioRuntime status), **Models & Tools** (`model-profiles.json`, Ghidra home, `--no-web` offline switch) and **Safety** (guest isolation default; host-local execution explicitly disabled unless `--allow-unsafe-host-exec`).
  - Drag any exe/dll/file/folder onto the window, or click **Browse local file…** on Dashboard: the path is auto-filled and the existing read-only static analysis starts immediately; in-memory drops are saved under `data/imports/`, and a full-window drop overlay appears while dragging. Implementation: `settings.rs`, `file_dialog.rs` (Win32 `GetOpenFileNameW`), `ui.rs`. See [docs/27-settings-and-i18n.md](docs/27-settings-and-i18n.md).
- **Workbench UI Surface honesty, live status sync and release console.**
  - `ui_surface.rs` now distinguishes `DedicatedAppModel` (existing simulated Dock model only for a matched self-authored/app model), `RuntimeCaptured` (real `GuestObserved` API/render/window/UIA evidence) and `Empty` (no runtime capture, no app model). Unknown binaries show “暂无真实运行时画面 / 请启动 Guest 动态捕获” with real static clue counts instead of a DemoApp/Dock mock; static `gui`/`render` claims alone no longer auto-open the UI tabs.
  - Settings gained **保存并应用 / Save & Apply** (write `ui.json`, apply env, immediately re-probe). Bottom status bar now shows live QEMU / Guest image / WHPX states; sidebar Dynamic execution shows `就绪` when QEMU+image+WHPX are ready, `需开启 WHPX` when only WHPX is missing, otherwise fail-closed. QEMU, image, plugin and runtime discovery now also searches `dist/OmniREStudio_final/runtime`.
  - Release builds use `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]` (no black console on double-click); `attach_parent_console_if_cli()` attaches to the parent console whenever arguments are present, keeping `--version`, `--doctor --json`, `--analyze` output visible in PowerShell/CMD. Debug builds keep console subsystem 3.
  - Verified SodaMusicLauncher.exe static run: 242 entities / 160 imports / 12 libraries / 60 string entities / 8 Claims / 5 Evidence, with no `DemoApp`, `Dock / launcher strip`, `dock_shelf` or `MyDockFinder` tokens. Details: [docs/28-ui-surface-status-and-console.md](docs/28-ui-surface-status-and-console.md).
- **Real-software regression matrix (static scope, 5 local authorized samples).**
  - Samples (not committed): SodaMusicLauncher.exe, MyDockFinder dock.exe, Windows built-in notepad.exe and mspaint.exe, plus a self-authored Win32 UDP probe. **25 pass / 0 fail / 10 skip / 5 not-applicable** across static analysis, Workbench provenance, UI Surface honesty, static report and case-report workflow. Guest dynamic execution and render/UIA/behavior were explicitly skipped/not-applicable for these static targets; no fake UI tokens were found in generated IR. Report: [docs/29-v31-regression-matrix.md](docs/29-v31-regression-matrix.md) · [JSON](docs/evidence/v31-regression-matrix/regression-report.json).
- **Real Guest dynamic validation — Frida API sequence → AnalysisIR → Evidence Explorer.**
  - Self-authored `uia-test-app.exe` under QEMU + Windows qcow2 + WHPX, Frida 17.32.1, fresh snapshot: **41 calls / 6 distinct APIs / 4 categories**, 0 dropped calls, status `confirmed`; API Sequence Evidence v3 linked into static IR (5 evidence → 6; 3 Claims upgraded to Confirmed, 1 dynamic-only registry Claim created, 2 NotObserved). Enriched IR installed as the session `analysis-ir.json`; Evidence Explorer verified to show the GuestObserved `api-sequence` evidence. Artifacts: `docs/evidence/v31-dynamic-validation/`; report: [docs/30-v31-dynamic-validation.md](docs/30-v31-dynamic-validation.md).
- **v3.1.0 release cut.** Workspace version bumped `3.0.0` → `3.1.0`; release binary `--version` prints `OmniRE Studio 3.1.0`; CI Version consistency gate passes; annotated tag `v3.1.0` and source-only GitHub Release published while `v3.0.0` remains immutable.
- **Quality gates:** `cargo test --workspace` **176 passed / 0 failed**; `cargo clippy --workspace --all-targets -- -D warnings` **0 warnings**.
- **Honest boundaries:** i18n covers the shell, navigation, page headings/primary controls and Settings; longer technical/evidence prose remains source-language. Guest vioser/task status rows read recorded provisioning evidence (not a live guest boot); WHPX is a live host probe. WS9 and Ghidra decompile were exercised on one self-authored probe each; VirtIO-serial was verified on the local Windows 10 image only; the guest qcow2, vioser driver and task wrapper are local provisioning and not committed; 64 KiB is the verified acceptance payload; exploratory 1 MiB / 4 MiB single-frame probes were intermittent and are not claimed; above-64-KiB single frames need flow-control or guest-side chunking; the v3.1 regression matrix is static-only for the five real samples and does not claim general third-party dynamic coverage.

## v3.0.0 — Three core pillars

Source-only formal release; tag `v3.0.0` and its release notes are immutable. Baseline: 165 workspace tests, 0 clippy warnings, `cargo audit` 343 dependencies / 0 vulnerabilities / 2 allowed warnings, `cargo deny` exit 0.

- **M1 — WS8 runtime transport (COM2 fallback).** Framed JSON-RPC runtime over QEMU chardev: **COM2 chunked-ACK runtime 10/10 fresh-snapshot `confirmed`** (64 KiB integrity, no token on payload disk) plus a **9/9 live fault-injection matrix** (reuse, 64 KiB echo integrity/backpressure, reconnect, partial frame, oversized header, host timeout/cancel, guest agent kill/relaunch, QEMU exit). VirtIO-serial primary was blocked on the missing guest vioser driver and deferred to v3.1.
- **M2 — WS7 Render Evidence v3 + QPC.** Schema-v3 render evidence for D3D11/D2D self-authored pipeline targets and WGC frame capture (**15/15 live frames**), explicit pixel-hash/API-coverage/capture-timestamp semantics, rule-derived correlation confidence, and a live **QPC 4-timestamp handshake** (T1..T4, frequency/epoch/drift/skew bound, cross-epoch rejection). Implicit host-local execution was eliminated from default paths: legacy `--behavior-diff` / `--render-trace-*` require explicit `--allow-unsafe-host-exec`.
- **M3 — Workbench, UI Automation pool, dependency and real-tool closeout.** Offline portable Case directory/report plus Run Diff; bounded UIA COM worker pool (default 2 / hard max 4, 8 pending); `chrono` removed at source via `fatfs` without default features; **real Ghidra 12.2 inventory smoke** (6,870 functions in 116.1 s, hashes matched, 0 residual Java); **dual `llama-server` concurrency smoke** (200/200 completions, 1,576.7 ms overlap, 0 residual). WS9 was explicitly deferred to v3.1.

## v2.0.0 — Six workstreams (WS1–WS6) + P1/P2 security hardening

Formal source-only release; code baseline WS1–WS5 + P1/P2 hardening + WS6 release baseline. See [docs/releases/v2.0.0.md](docs/releases/v2.0.0.md).

- **WS1 — Automated Frida API-hook loop.** `--guest-frida` with a fixed Win32 allowlist, frozen-snapshot guest, SLIRP `restrict=on` + loopback hostfwd, and 10/10 fresh-snapshot baseline acceptance (798–825 calls, 9 APIs, 5 categories).
- **WS2 — Render capture (L1/L2/L3).** DXGI Desktop Duplication `frame-only` capture; D3D11 and D2D pipeline traces (`pipeline-partial`) on self-authored render targets, with explicit honest limits and schema-valid v2 evidence.
- **WS3 — Real UI Automation.** Control View tree dump, fallback enumeration, bounded nodes/depth and authorized `uia_invoke` / toggle actions on a self-authored Win32 regression app; unauthorized invocations refused.
- **WS4 — BehaviorSpecV2 + clean-room differential runner.** Real evidence → BehaviorSpecV2 (3 states / 17 transitions / 8 I/O operations / 10 cases), clean-room guard, Rust/Python differential runner (21 evidence records, 10/10 cases) on the self-authored behavior CLI.
- **WS5 — Local model routing + official Ghidra headless adapter.** `ModelProfileManifest` validation/routing for 1–2 user models, advisory-only `ModelInferred` pipeline, unified `ToolRunResult` around official Ghidra headless, and attestation-only manifests for user-supplied commercial tools.
- **WS6 — Engineering & supply chain.** CI gates, zero-warning clippy, `cargo audit` / `cargo deny`, CycloneDX SBOMs, local distribution installer/uninstaller, OpenSSF Scorecard and SLSA build-provenance workflow (workflow artifact only).
- **P1/P2 security hardening.** `ChildGuard` with Win32 Job Object `KILL_ON_JOB_CLOSE` and fail-closed child lifecycle; `EffectiveVmBudget` as strict minimum of action/profile limits; per-run OS-CSPRNG Frida token injected via QMP (no token/launch file written to guest disk); single-file payload default plus directory payload symlink/size bounds; architecture dispatch and 16 MiB frame cap; `validate_ir` and split diff booleans; real UIA and BehaviorSpecV2 safety boundaries; CI/SBOM/SLSA gates.
- **Pre-releases:** `v2.0.0-alpha` (automated Frida loop, pre-authorized guest firewall, per-run token auth, 10/10 acceptance) and `v2.0.0-rc` (WS2–WS5 + WS6 baseline) are retained as historical tags; see [docs/releases/v2.0.0-alpha.md](docs/releases/v2.0.0-alpha.md) and [docs/releases/v2.0.0-rc.md](docs/releases/v2.0.0-rc.md).

## v0.1.0 — Early prototype (initial open-source snapshot)

Initial source-only snapshot (`18da44b`, 2026-12-23; no git tag; no v1.0 tag exists). It established the foundation later hardened into v2.0.0:

- Rust native workstation shell and local data/evidence layout.
- Offline static analysis pipeline and the first `AnalysisIR` model with Evidence / Claims / Unknowns separation and local-model advisory scaffolding.
- Early QEMU-isolated guest execution prototype and guest-agent loop.
- Built-in reverse-engineering knowledge points (the 68 seeds / 30 categories embedded in `knowledge/re-seeds.json`).

This early prototype was not a general-purpose reverse-engineering product and carried the same honest boundaries that remain today: no complete automation claim, no vendor certification, and no guest images or third-party samples in the repository.

## Roadmap ahead (v3.1 → v4.0)

See [ROADMAP.md](ROADMAP.md) for the full forward plan. In short:

- **v3.1 — Engineering reliability & real-software validation (current highest priority):** WS9 minimal loop, VirtIO-serial 10/10, real Ghidra decompile and README slimming are done; QMP Alt+Y UAC acceptance has been replaced by a pre-provisioned SYSTEM scheduled task and VirtIO-serial is unpaced (COM2-only pacing). The remaining wrap-up is a **real third-party authorized-software regression matrix** (authorized local software only; no samples committed) followed by the v3.1.0 release cut.
- **v3.2 — Deep behavior analysis (core differentiator):** unified **Behavior Graph** connecting functions/calls, windows/UI, files/resources and process events on one timeline with evidence references; **Multi-Run Intelligence**; **Evidence Explorer**.
- **v3.3 — AI-assisted reconstruction & automated verification:** evidence → specification → skeleton → tests → differential → localize/repair → regression; only test-backed behavior is upgraded to verified.
- **v4.0 — Complete reverse-engineering workstation:** visual analysis workspace, plugin/adapter system, multi-case management, backup/recovery and versioning.

# OmniRE Studio Roadmap — v3.1 to v4.0

This roadmap describes direction, not dated commitments. OmniRE Studio stays **source-only** (no guest images, model weights, runtime binaries or third-party samples in the repository) and keeps its evidence discipline: observed is not proof of intent, `NotObserved` is not absence, and model output is advisory (`ModelInferred`) until backed by evidence and tests.

Current state: the latest tagged release is **v3.1.0** (source-only, immutable); `v3.0.0` remains immutable and historic. Historical milestones are in [CHANGELOG.md](CHANGELOG.md); v3.1.0 scope is in [docs/releases/v3.1.0.md](docs/releases/v3.1.0.md).

## v3.1 — Engineering reliability & real-software validation (released)

**Goal:** prove the workstation on authorized real software end-to-end and remove fragile automation from the runtime path, without expanding claims beyond the evidence.

### Already completed on main

- **WS9 minimal loop:** Frida API sequence → schema-checked Evidence v3 linked into static `AnalysisIR` claims (`docs/25-ws9-frida-evidence-v3.md`).
- **VirtIO-serial primary path:** signed Red Hat `vioser` driver provisioned in the local Windows 10 guest image; unpaced stream writes (COM2-only pacing); **10/10 fresh-snapshot acceptance** with a pre-provisioned SYSTEM scheduled task instead of QMP Alt+Y UAC automation (`docs/26-virtio-serial-primary-acceptance.md`).
- **Real Ghidra 12.2 decompile:** official headless adapter on a self-authored probe — 2,456 / 2,473 functions with decompiler text (99.31%) in 101.0 s, hashes matched, 0 residual Java (`docs/evidence/m3-workbench/ghidra-real-install-decompile.json`).
- **README slimming:** two-screen homepage with 4-column capability table, 5 known limits and a no-names category comparison (`README.md`).

### Wrap-up for the v3.1 cut

- [x] **Replace QMP Alt+Y UAC acceptance.** Implemented on current main: the guest image contains scheduled task `OmniREVirtioRuntime` (SYSTEM / HighestAvailable / AtStartup) that launches `D:\omni-virtio-agent.exe --runtime-server --virtio` elevated when the disposable payload disk provides it; the virtio host path only waits for the agent PID — no QMP keyboard typing or UAC consent injection. Reprovision helper: `scripts/guest/provision-virtio-runtime.ps1`.
- [x] **Remove COM2 write pacing from the VirtIO channel only.** Implemented on current main: `runtime_write_pacing()` applies 512 B / 10 ms only to COM2; VirtIO stream writes are unpaced. 64 KiB single-frame echo dropped from a 1,367 ms median to **2 ms** (10-run range 1–44 ms; one 44 ms outlier, 9/10 ≤9 ms; final-binary spot check 2 ms). Exploratory 1 MiB / 4 MiB single-frame echoes were **intermittent** (3/7 completed in 22–126 ms, 4/7 timed out at 90 s) and are **not claimed as verified**; above-64-KiB single frames need flow-control or guest-side chunking. COM2 keeps its 16550 pacing and chunked-ACK path.
- [x] **Real third-party authorized software regression matrix (static scope).** 5 local authorized samples — SodaMusicLauncher.exe, MyDockFinder dock.exe, Windows built-in notepad.exe / mspaint.exe, and a self-authored Win32 UDP probe — 25 pass / 0 fail / 10 skip / 5 not-applicable across static analysis, Workbench provenance, UI Surface honesty, static report and case-report workflow. Samples not committed. Guest dynamic/render/UIA were explicitly skipped/not-applicable for these static targets. See [docs/29-v31-regression-matrix.md](docs/29-v31-regression-matrix.md). Dynamic validation is a separate self-authored probe record: [docs/30-v31-dynamic-validation.md](docs/30-v31-dynamic-validation.md).
- [x] **v3.1.0 release cut:** workspace version bumped to `3.1.0`; final gates passed; annotated tag `v3.1.0` and source-only GitHub Release published. `v3.0.0` remains immutable.

## Post-v3.1.0 main — Modern workstation UI foundation + second-pass QA (unreleased)

> This work sits on `main` after the immutable `v3.1.0` tag and will ship in the next release cut; workspace version stays `3.1.0` for now. It replaces the presentation/interaction layer only and does not change Evidence trust rules.

- [x] **M1 — Design system + workstation shell + dual themes:** reusable components/icons/typography, dark `#11151B` / light `#F5F7FA` palettes with unified status semantics, 52 px top bar, 220/56 px navigation, 300 px Inspector, resizable bottom panel and 24 px status bar; theme switch preserves state.
- [x] **M2 — Home overview + persistent layout:** import/case cards, layout preferences persisted in `config/ui.json`, bottom-panel hide/drag and reset; narrow-window auto-collapse.
- [x] **M3 — Workbench + Evidence Center + retrieval:** 11-tab IR viewer, entity tree, context menu, two-pane Evidence Center with Claims/Evidence/Unknowns and trust filters, cross-IR top-bar search, Ctrl+K command palette.
- [x] **M4 — Behavior Graph + Runtime Lab + Agent Workspace:** 5-column real-IR relationship canvas with static/dynamic/model distinctions and timeline; runtime probes, isolation preview and dangerous Guest-capture confirmation; 4-stage plan, 8-role panel, ModelInferred approval boundary (sign-off only) and local assistant panel; keyboard shortcuts.
- [x] **Verification (first pass + final second pass):** first pass 179 workspace tests; final second pass **184 workspace tests pass** (studio-app 15), workspace clippy `-D warnings` clean, release build and CLI/PE subsystem compatibility preserved (`--version` 3.1.0, `--doctor --json` exit 0, PE subsystem 2); `VISUAL_REGRESSION_PASS cases=8`. Interaction/visual QA documented in [docs/31-ui-redesign.md](docs/31-ui-redesign.md) and [docs/32-ui-e2e-and-visual-polish.md](docs/32-ui-e2e-and-visual-polish.md). Screenshots, Ghidra exports and model IR are local-only and not committed.
- [ ] **Next release cut:** bump workspace version and publish release notes including the UI refactor (do not rewrite the immutable v3.1.0 tag/release).
- [x] **Follow-up QA — real keyboard, Ghidra and ModelInferred approval (2026-12-25):** real Win32 Unicode input into top-bar search (7 hits on `window`, claim/entity click-through); Workbench Decompiler tab ran real Ghidra 12.2 headless on `uia-test-app.exe` and auto-switched after CLI exit to **2,473 functions / 2,456 with pseudocode (99.31%) / 5,150,548 chars / 108.7 s** (export 5,694,726 B SHA-256 `90b7df6e…ffe5b2`, local-only); real local llama.cpp pipeline IR approval click-through wrote `approvals/advisory-approvals.jsonl` with IR SHA-256 unchanged (`187fd348…96efef3`), 0 claims promoted and trust still ModelInferred. Evidence under `docs/evidence/ui-e2e/`.
- [x] **Follow-up QA — workflow linkage and visual regression (2026-12-25):** focus strip + `open_*_for_focus` verified entity `CreateWindowExW` → `ev_08b41bccf1971a81` → `cl_512eef8caa596c96` → Behavior `claim:2` → Workbench sample `en_0c1df6aa943f445d`, plus planner evidence → `evidence:5`; Runtime Lab dangerous-actions confirm launched real L1 `dxgi-duplication` capture (`coverage=frame-only`, 1024×768, 331,093 B, `pipelineHooksUsed=false`, 0 residual QEMU); six pages rechecked at 980×640@200%; added `scripts/ui/visual-regression.ps1` + `docs/evidence/ui-visual/baseline.json` (8 cases × 4 stable chrome regions, passing twice incl. final rebuild). Details: [docs/32-ui-e2e-and-visual-polish.md](docs/32-ui-e2e-and-visual-polish.md).


## v3.2 — Deep behavior analysis (core differentiator)

**Goal:** make behavior understandable as a connected graph instead of isolated artifacts.

- **Unified Behavior Graph:** connect functions and call relationships, windows and UI, files and resources, process events and runtime API observations into one timeline with evidence references and trust domains. Every edge must cite evidence and preserve unknowns/contradictions.
- **Multi-Run Intelligence:** compare N runs of a target to surface stable behavior vs one-off branches, new/dropped APIs, changed sequences/timing and diverging evidence; never infer absence from an unexercised or truncated run.
- **Evidence Explorer:** browse Evidence v3 records, claims and unknowns across static/dynamic/render/UIA channels, with schema validation, provenance, completeness and honest boundary surfaced alongside each artifact.

## v3.3 — AI-assisted reconstruction & automated verification

**Goal:** close the loop from evidence to verified behavior, with tests as the promotion gate.

- Workflow: **read evidence → build specification → generate skeleton → write tests → run differential → localize and repair → re-run regression**.
- **Verification rule:** only behavior backed by passing tests/evidence is upgraded to verified; generated code/specs remain proposals until then.
- Keep model roles advisory, local/offline by default, and preserve human review for third-party software authorization and scope boundaries.
- Automatic `--reconstruct` expansion stays gated by tests and explicit contracts; static dossier skeletons are not marketed as full reconstruction.

## v4.0 — Complete reverse-engineering workstation

**Goal:** a full local workstation for sustained analysis work.

- **Visual analysis workspace:** linked graph/timeline/evidence views, inspectable claims and unknowns, multi-pane navigation.
- **Plugin / adapter system:** versioned capability packs and user-supplied tool adapters with attestation, license and redistribution constraints.
- **Multi-case management:** many cases/targets with portable case reports, run diff, searchable evidence and knowledge capture.
- **Backup, recovery and versioning:** backup/restore and versioned workstation state/cases without breaking source-only and offline-first guarantees.

## Cross-version principles

- Source-only repository: no third-party samples, VM images, model weights or runtime binaries are committed.
- Guest-only target execution by default; any legacy host-local path requires explicit `--allow-unsafe-host-exec`.
- Evidence stays auditable: explicit schema versions, completeness/provenance, trust domains and honest limitations.
- Real-software validation uses only authorized local software and reports exactly what was tested, skipped or unknown.

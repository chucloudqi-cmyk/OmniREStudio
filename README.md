[![CI](https://github.com/chucloudqi-cmyk/OmniREStudio/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/chucloudqi-cmyk/OmniREStudio/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/chucloudqi-cmyk/OmniREStudio/badge)](https://scorecard.dev/viewer/?uri=github.com/chucloudqi-cmyk/OmniREStudio) [![Release v3.0.0](https://img.shields.io/badge/release-v3.1.0-blue.svg)](https://github.com/chucloudqi-cmyk/OmniREStudio/releases/tag/v3.1.0) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/chucloudqi-cmyk/OmniREStudio/blob/main/licenses/OmniRE-Studio-MIT.txt) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18623/badge)](https://www.bestpractices.dev/projects/18623)
<!-- Supply-chain badges: CI · OpenSSF Scorecard · Release v3.1.0 · License MIT · OpenSSF Best Practices -->

# I got tired of risking my host PC for Windows app reversing, so I built an offline QEMU reverse-engineering workstation in Rust

**Latest tagged release: v3.1.0 — a verifiable local reverse-engineering workstation (可验证的本地逆向工作站工程版), source-only.** Static analysis, isolated guest execution and schema-checked evidence live in one Rust desktop app; no VM images, model weights, binaries or third-party samples are shipped.
**Version evolution, release notes and audit evidence:** [CHANGELOG.md](CHANGELOG.md) · [v3.1.0 release notes](docs/releases/v3.1.0.md) · [v3.0.0 release notes](docs/releases/v3.0.0.md) · [v3.1–v4.0 roadmap](ROADMAP.md)
**Unreleased on main (post-v3.1.0, not in the tagged release):** modern workstation UI refactor M1–M4 plus second-pass real backend bindings and visual QA — design system, dark/light themes, six-page shell, real Ghidra decompile view, advisory approval audit, cross-view workflow linkage, command palette and persistent layout — see [docs/31-ui-redesign.md](docs/31-ui-redesign.md) · [docs/32-ui-e2e-and-visual-polish.md](docs/32-ui-e2e-and-visual-polish.md).

![Workflow overview](docs/github/demo.gif)

*Animated workflow overview. This repository contains source code, schemas and evidence JSON only.*

## Why I built this

- **Stop risking the host.** One command boots a disposable QEMU Windows guest, injects a copy of the sample and collects process, window, render or API evidence; default paths never execute the target on your machine.
- **Evidence you can inspect, not a black-box score.** Static clues stay `Detected` until guest behavior upgrades them to `Confirmed`; model output is always `ModelInferred`, and absence in a capture window is `NotObserved` — not proof of absence.
- **Local and source-only.** Everything runs offline on your machine; the repo holds source, schemas and evidence records, never guest images, model weights, runtime binaries or third-party samples.

## Quick Start

```powershell
cargo build --release -p studio-app          # source-only repo; bring your own local guest image/model
.\OmniREStudio.exe --doctor --json
.\OmniREStudio.exe --analyze "<sample.exe>" --json
.\OmniREStudio.exe --guest-action render-capture --json
.\OmniREStudio.exe --guest-frida --sample "<self-authored.exe>" --ir "<analysis-ir.json>" --out .\ws9 --json
.\OmniREStudio.exe --ghidra-headless "<sample.exe>" --mode inventory --json
```

<details>
<summary>Legacy host-local paths (disabled by default; require <code>--allow-unsafe-host-exec</code>)</summary>

These spawn the target on your host. Use only for self-authored or fully trusted binaries.

```powershell
.\OmniREStudio.exe --render-trace-d3d11 --target runtime\render-test-app-d3d11.exe --frames 5 --allow-unsafe-host-exec --json
.\OmniREStudio.exe --render-trace-d2d --target runtime\render-test-app-d2d.exe --frames 5 --allow-unsafe-host-exec --json
.\OmniREStudio.exe --behavior-diff --target runtime\behavior-test-app.exe --out .\ws4-run --allow-unsafe-host-exec --json
```
</details>

## Capability overview

| Workstream | What it does | Status | Details |
|---|---|---|---|
| **Core workstation** | Static IR, Evidence/Claims/Unknowns, local model advisory pipeline | Verified — core scope | [Architecture](docs/01-system-architecture.md) |
| **WS8 runtime** | Guest RPC over unpaced VirtIO-serial primary, COM2 fallback | VirtIO 10/10 unpaced · COM2 10/10 | [Runtime report](docs/evidence/m1-runtime/virtio-serial-acceptance-10x-report.json) · [COM2](docs/evidence/m1-runtime/com2-acceptance-10x-report.json) · [Driver notes](docs/26-virtio-serial-primary-acceptance.md) |
| **WS9 API sequence** | Frida allowlisted calls → schema-checked Evidence v3 + claim links | Verified — self-authored probe | [Acceptance record](docs/25-ws9-frida-evidence-v3.md) · [Evidence](docs/evidence/ws9-frida/api-sequence-evidence.v3.json) |
| **WS7 render evidence** | D3D11/D2D traces, WGC frames, QPC correlation | Bounded — self-authored targets | [Render evidence](docs/evidence/m2-render/m2-render-acceptance-report.json) |
| **WS3 UI Automation** | Bounded Control View tree + authorized pattern actions | Verified — Control View only | [UIA acceptance](docs/15-ws3-uia-acceptance.md) |
| **WS4 behavior diff** | BehaviorSpec v2, clean-room guard, differential runner | Bounded — self-authored CLI | [Behavior record](docs/20-ws4-behavior-spec-differential.md) |
| **WS5 models & Ghidra** | Local model routing, Ghidra headless adapter, tool manifests | Verified — inventory + decompile | [Ghidra evidence](docs/evidence/m3-workbench/ghidra-real-install-decompile.json) · [Inventory](docs/evidence/m3-workbench/ghidra-real-install-smoke.json) |
| **Desktop UI** | Bilingual zh/en shell, live Settings, drag-drop import | Verified — local GUI | [Settings + i18n](docs/27-settings-and-i18n.md) |
| **v3.1 validation** | Real-software static matrix + Guest Frida dynamic IR | 5 samples · 25 checks pass | [Matrix](docs/29-v31-regression-matrix.md) · [Dynamic](docs/30-v31-dynamic-validation.md) |
| **Engineering gates** | CI, audit/deny, SBOM, installer, Scorecard, SLSA | Verified — local + CI | [Supply chain](docs/23-supply-chain-baseline.md) · [Release gates](docs/evidence/v3.0.0-release-gates.json) |

## Known limits

- **Source-only by policy.** No VM images, model weights, runtime binaries or third-party samples are distributed.
- **Guest isolation is the default.** Legacy host-local paths need `--allow-unsafe-host-exec`; guest runs use `-snapshot` and `-nic none` unless a path explicitly documents its isolated hostfwd.
- **`max_disk_gb` is a static pre-flight file-size check**, not a runtime qcow2 or guest filesystem write quota.
- **Render and behavior-diff coverage is bounded:** verified on self-authored targets only, not as generic third-party coverage; `pipeline-complete` and general behavioral equivalence are not claimed.
- **No Authenticode signing and no third-party security audit.** The complete honest-gaps list, measurements and acceptance boundaries are in [docs/releases/v3.0.0.md](docs/releases/v3.0.0.md).

## How this differs from typical open-source RE projects

Open-source reverse engineering is a mature, complementary ecosystem. Without naming projects, here is where OmniRE Studio sits by common category:

- **Static disassembler/decompiler frameworks** excel at code navigation and decompiler depth. OmniRE Studio wraps Ghidra headless or uses built-in static disassembly and does not claim to replace them; its focus is the Evidence/Claim ledger around the analysis.
- **Frida script collections and dynamic-instrumentation toolkits** offer flexible hooking. OmniRE Studio constrains hooks to an allowlist and converts captures into versioned, schema-checked evidence linked back to static claims, instead of leaving raw logs.
- **Single-stage tools** (only static, only dynamic, or only reporting) solve one part of the workflow. OmniRE connects static IR → guest execution → portable case/report/run-diff in one local desktop.
- **Plugin ecosystems and IDE extensions** are extensible but often require assembling many components. OmniRE Studio is a source-only, auditable Rust workstation with explicit failure boundaries and reproducible JSON evidence; it is an early engineering build, not a replacement for mature tools.

## Architecture & documentation

- **Architecture:** Rust egui host (static IR, evidence, models) + QEMU guest execution plane — [docs/01-system-architecture.md](docs/01-system-architecture.md) · [docs/09-security-boundaries.md](docs/09-security-boundaries.md)
- **Knowledge base:** 68 embedded RE seeds across 30 categories in [knowledge/re-seeds.json](knowledge/re-seeds.json); convert recordings with `--knowledge --record-sample`.
- **Releases & roadmap:** [v3.1.0 release notes](docs/releases/v3.1.0.md) · [v3.0.0 release notes](docs/releases/v3.0.0.md) · [version evolution](CHANGELOG.md) · [v3.1–v4.0 roadmap](ROADMAP.md) · [test records](docs/10-test-records.md)
- **Supply chain & notices:** [docs/23-supply-chain-baseline.md](docs/23-supply-chain-baseline.md) · [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- **Launch playbook:** [docs/github-launch-kit.md](docs/github-launch-kit.md)

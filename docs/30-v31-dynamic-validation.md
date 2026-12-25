# v3.1.0 Real Guest Dynamic Validation — Frida API Sequence → AnalysisIR → Evidence Explorer

**Status:** confirmed · **product:** v3.1.0 · **generated:** 2026-12-25T08:43:21Z

This record closes the v3.1.0 dynamic validation request using the ready local stack (QEMU + Windows qcow2 + WHPX, auto-discovered from `dist/OmniREStudio_final/runtime`). It runs a real guest Frida session, converts it to schema-validated API Sequence Evidence v3, links it to a static AnalysisIR and installs the enriched IR into the session so the Evidence Explorer / Workbench Evidence tab load it.

## Run

- **Sample:** self-authored benign `uia-test-app.exe` (1,214,747 B, SHA-256 `0ec53762b7b13d51bf7437665c21f7801e5d6cb3e517f3e8bbec90bb4b111bf7`, binary not committed; built from `examples/uia-test-app`).
- **Guest:** local Windows qcow2 under QEMU with **WHPX** (`--accel whpx`), fresh `-snapshot` run, Frida 17.32.1 bundled runtime, per-run token loopback transport.
- **Command:** `OmniREStudio.exe --guest-frida --sample target/release/uia-test-app.exe --ir <static analysis-ir.json> --out target/v31-dynamic-validation/guest-frida-evidence --duration 5 --accel whpx --data-dir target/v31-dynamic-validation --json`
- **Result:** exit 0, elapsed **124 s**, status **confirmed**.

## Evidence v3 result

- **41 calls / 6 distinct APIs / 4 categories**; dropped calls **0**, unreadable args **2**, truncated **false**.
- Distinct APIs: `CreateFileW`, `CreateWindowExW`, `GetProcAddress`, `LoadLibraryExW`, `RegOpenKeyExW`, `RegQueryValueExW`.
- Categories: `dynamic-load (8)`, `file-system (2)`, `gui (10)`, `registry (21)`.
- Sequence order: Frida `onLeave` completion order; concurrent calls may interleave.

## AnalysisIR and Evidence Explorer integration

- **Static IR:** 5 evidence / 5 claims → **enriched IR:** 6 evidence / 6 claims.
- GuestObserved evidence appended to AnalysisIR: `api-sequence · Frida API sequence · uia-test-app.exe (ev_cb9e67b22f44f242)`.
- Claim link summary: evaluated **5**, upgraded **3** (dynamic-load, file-system, gui), dynamic-only created **1** (registry), not-observed **2** (network, process-control — not proof of absence).
- The enriched `analysis-ir.dynamic.json` was installed as the session `analysis-ir.json` (static copy preserved as `analysis-ir.static.json`) so GUI **Evidence Explorer** and **Workbench → Evidence** load the GuestObserved evidence and Confirmed claims directly from AnalysisIR. GUI screenshot verification (local only) showed the Evidence page with 6 Evidence and `api-sequence · Frida API Sequence · uia-test-app.exe` under the Evidence Graph.
- Evidence artifacts committed as JSON only under `docs/evidence/v31-dynamic-validation/`: `analysis-ir.static.json`, `analysis-ir.dynamic.json`, `api-sequence-evidence.v3.json`, `api-sequence-link.json`, `frida-hook-report.json`, `dynamic-validation-report.json`. No sample or runtime binaries are committed.

## Honest boundaries

- One self-authored benign probe only; this does not establish generic third-party dynamic coverage.
- Frida API sequence confirms observed allowlisted API calls/categories; `NotObserved` is not proof of absence.
- Frida transport uses QEMU SLIRP `restrict=on` + per-run token loopback hostfwd; the WS8 VirtIO-serial runtime channel is separate.
- Render/UIA capture on a real third-party GUI remains a follow-up beyond this single Frida dynamic validation.

# v3.1.0 Real-Software Regression Matrix (Static Scope)

**Status:** confirmed-static-matrix · **product:** v3.1.0 · **generated:** 2026-12-25T08:44:15Z

This is a local authorized-software regression run for v3.1.0. **No third-party sample binaries are committed or attached.** Only evidence summaries, counts and hashes are recorded. Guest dynamic execution for these five real samples is explicitly skipped/not-applicable; the real Guest dynamic validation is covered separately by the self-authored `uia-test-app.exe` record in [docs/30-v31-dynamic-validation.md](30-v31-dynamic-validation.md).

## Samples and static results

| Sample | Source class | SHA-256 (prefix) | Static extraction | Claims / Evidence / Unknowns | UI Surface policy |
|---|---|---|---|---|---|
| SodaMusicLauncher.exe | third_party_authorized_local | 91e7cfe5d24eeec1… | 242 total · 160 imports · 12 libraries · 60 strings | 8 / 5 / 3 | Empty |
| MyDockFinder dock.exe | third_party_authorized_local | 3659fbb6786abdce… | 325 total · 160 imports · 96 libraries · 60 strings | 9 / 5 / 4 | DedicatedAppModel |
| notepad.exe | windows_builtin_win32_gui | da5807bb0997cc6b… | 257 total · 160 imports · 28 libraries · 60 strings | 4 / 5 / 3 | Empty |
| mspaint.exe | windows_builtin_win32_gui | 378fbb861a835bf7… | 268 total · 160 imports · 39 libraries · 60 strings | 7 / 5 / 3 | Empty |
| 注册表 UDP 探针.exe | self_authored_probe | 393fc1d13ce15e31… | 54 total · 1 imports · 1 libraries · 47 strings | 0 / 5 / 1 | Empty |

**Check tally:** 25 pass · 0 fail · 10 skip · 5 not-applicable across 5 samples.

## What was actually verified

- **Static analysis (5/5 pass):** release `OmniREStudio.exe --analyze <sample> --data-dir <dir> --json` exited 0, produced PE AnalysisIR with real entities, Claims, Evidence and Unknowns, and `dynamicExecuted=false`.
- **Workbench provenance (5/5 pass):** real IR imports, libraries, string entities, claims and evidence are present; no `DemoApp`, `Dock / launcher strip` or `dock_shelf` tokens were found in any generated IR. The MyDockFinder target path itself contains `MyDockFinder` (expected), which is the only reason it matches the dedicated app-model rule.
- **UI Surface honesty (5/5 pass):** SodaMusicLauncher, notepad, mspaint and the registry UDP probe classify as `Empty` (no fake UI Surface); MyDockFinder classifies as `DedicatedAppModel` and may show the explicitly labelled simulated Dock surface. None has `RuntimeCaptured` evidence.
- **Static report (5/5 pass):** each `--analyze` produced its session `report.md` and `analysis-ir.json`.
- **Case/report workflow (5/5 pass):** each sample was added with `--case-add-run --ir … --run-id run-1 --json` and regenerated with `--case-report --json`, producing `reports/index.html` (15–25 KB).
- **Guest dynamic runtime (5 skip):** static-only matrix scope; dynamic path is covered by the self-authored probe record, not by running SodaMusic/MyDockFinder/Notepad/MSPaint in the guest.
- **Guest render/UIA/behavior (5 not-applicable):** no render/UIA/behavior experiment was in scope for these static targets; no coverage claim is made.
- **Local model 8-role pipeline (5 skip):** no local llama.cpp server/GGUF was configured; results are heuristic static analysis only.

## Per-sample check ledger

| Sample | Check | Status | Evidence / reason |
|---|---|---|---|
| soda-music-launcher | static-analysis | **pass** | --analyze exit 0; format=pe; 242 entities; 8 claims; 5 evidence; 3 unknowns; dynamicExecuted=false |
| soda-music-launcher | workbench-real-tabs-provenance | **pass** | IR-backed imports=160, libraries=12, stringEntities=60, claims=8, evidence=5; no hard-coded fake UI tokens: true |
| soda-music-launcher | ui-surface-policy | **pass** | state=Empty; dedicatedAppModel=false; runtimeCaptured=false. No simulated Dock rendered. |
| soda-music-launcher | static-report-generation | **pass** | reportPath exists=true |
| soda-music-launcher | case-report-workflow | **pass** | --case-add-run exit 0; --case-report exit 0; reports/index.html created (23573 bytes) |
| soda-music-launcher | guest-dynamic-runtime | **skip** | Static-only matrix target; the real Guest dynamic path is covered separately by the self-authored uia-test-app.exe Frida validation record (docs/30-v31-dynamic-validation.md). |
| soda-music-launcher | guest-render-uia-behavior | **not-applicable** | No render/UIA/behavior dynamic experiment was scoped for this target in the static regression matrix; these adapters remain separate and are not claimed for this sample. |
| soda-music-launcher | local-model-8-role-pipeline | **skip** | Optional local llama.cpp model server/GGUF was not configured for this matrix run; static heuristic pipeline only. |
| mydockfinder-dock | static-analysis | **pass** | --analyze exit 0; format=pe; 325 entities; 9 claims; 5 evidence; 4 unknowns; dynamicExecuted=false |
| mydockfinder-dock | workbench-real-tabs-provenance | **pass** | IR-backed imports=160, libraries=96, stringEntities=60, claims=9, evidence=5; no hard-coded fake UI tokens: true |
| mydockfinder-dock | ui-surface-policy | **pass** | state=DedicatedAppModel; dedicatedAppModel=true; runtimeCaptured=false. Dedicated MyDockFinder app model matched; simulated dock is explicitly allowed and labelled SIMULATED. |
| mydockfinder-dock | static-report-generation | **pass** | reportPath exists=true |
| mydockfinder-dock | case-report-workflow | **pass** | --case-add-run exit 0; --case-report exit 0; reports/index.html created (25201 bytes) |
| mydockfinder-dock | guest-dynamic-runtime | **skip** | Static-only matrix target; the real Guest dynamic path is covered separately by the self-authored uia-test-app.exe Frida validation record (docs/30-v31-dynamic-validation.md). |
| mydockfinder-dock | guest-render-uia-behavior | **not-applicable** | No render/UIA/behavior dynamic experiment was scoped for this target in the static regression matrix; these adapters remain separate and are not claimed for this sample. |
| mydockfinder-dock | local-model-8-role-pipeline | **skip** | Optional local llama.cpp model server/GGUF was not configured for this matrix run; static heuristic pipeline only. |
| notepad | static-analysis | **pass** | --analyze exit 0; format=pe; 257 entities; 4 claims; 5 evidence; 3 unknowns; dynamicExecuted=false |
| notepad | workbench-real-tabs-provenance | **pass** | IR-backed imports=160, libraries=28, stringEntities=60, claims=4, evidence=5; no hard-coded fake UI tokens: true |
| notepad | ui-surface-policy | **pass** | state=Empty; dedicatedAppModel=false; runtimeCaptured=false. No simulated Dock rendered. |
| notepad | static-report-generation | **pass** | reportPath exists=true |
| notepad | case-report-workflow | **pass** | --case-add-run exit 0; --case-report exit 0; reports/index.html created (19911 bytes) |
| notepad | guest-dynamic-runtime | **skip** | Static-only matrix target; the real Guest dynamic path is covered separately by the self-authored uia-test-app.exe Frida validation record (docs/30-v31-dynamic-validation.md). |
| notepad | guest-render-uia-behavior | **not-applicable** | No render/UIA/behavior dynamic experiment was scoped for this target in the static regression matrix; these adapters remain separate and are not claimed for this sample. |
| notepad | local-model-8-role-pipeline | **skip** | Optional local llama.cpp model server/GGUF was not configured for this matrix run; static heuristic pipeline only. |
| mspaint | static-analysis | **pass** | --analyze exit 0; format=pe; 268 entities; 7 claims; 5 evidence; 3 unknowns; dynamicExecuted=false |
| mspaint | workbench-real-tabs-provenance | **pass** | IR-backed imports=160, libraries=39, stringEntities=60, claims=7, evidence=5; no hard-coded fake UI tokens: true |
| mspaint | ui-surface-policy | **pass** | state=Empty; dedicatedAppModel=false; runtimeCaptured=false. No simulated Dock rendered. |
| mspaint | static-report-generation | **pass** | reportPath exists=true |
| mspaint | case-report-workflow | **pass** | --case-add-run exit 0; --case-report exit 0; reports/index.html created (22364 bytes) |
| mspaint | guest-dynamic-runtime | **skip** | Static-only matrix target; the real Guest dynamic path is covered separately by the self-authored uia-test-app.exe Frida validation record (docs/30-v31-dynamic-validation.md). |
| mspaint | guest-render-uia-behavior | **not-applicable** | No render/UIA/behavior dynamic experiment was scoped for this target in the static regression matrix; these adapters remain separate and are not claimed for this sample. |
| mspaint | local-model-8-role-pipeline | **skip** | Optional local llama.cpp model server/GGUF was not configured for this matrix run; static heuristic pipeline only. |
| registry-udp-probe | static-analysis | **pass** | --analyze exit 0; format=pe; 54 entities; 0 claims; 5 evidence; 1 unknowns; dynamicExecuted=false |
| registry-udp-probe | workbench-real-tabs-provenance | **pass** | IR-backed imports=1, libraries=1, stringEntities=47, claims=0, evidence=5; no hard-coded fake UI tokens: true |
| registry-udp-probe | ui-surface-policy | **pass** | state=Empty; dedicatedAppModel=false; runtimeCaptured=false. No simulated Dock rendered. |
| registry-udp-probe | static-report-generation | **pass** | reportPath exists=true |
| registry-udp-probe | case-report-workflow | **pass** | --case-add-run exit 0; --case-report exit 0; reports/index.html created (15064 bytes) |
| registry-udp-probe | guest-dynamic-runtime | **skip** | Static-only matrix target; the real Guest dynamic path is covered separately by the self-authored uia-test-app.exe Frida validation record (docs/30-v31-dynamic-validation.md). |
| registry-udp-probe | guest-render-uia-behavior | **not-applicable** | No render/UIA/behavior dynamic experiment was scoped for this target in the static regression matrix; these adapters remain separate and are not claimed for this sample. |
| registry-udp-probe | local-model-8-role-pipeline | **skip** | Optional local llama.cpp model server/GGUF was not configured for this matrix run; static heuristic pipeline only. |

## Reproduction commands

```powershell
# static analysis (samples are local only; not shipped)
.$exe = "target\release\OmniREStudio.exe"
& $exe --analyze "<local-authorized-sample.exe>" --data-dir "target\v31-regression\<slug>" --json
& $exe --case-add-run "target\v31-regression\<slug>-case" --ir "target\v31-regression\<slug>\sessions\<id>\analysis-ir.json" --run-id run-1 --run-label "v3.1.0 static regression" --json
& $exe --case-report "target\v31-regression\<slug>-case" --json
```

## Honest boundaries

- Two third-party applications (SodaMusicLauncher.exe, MyDockFinder dock.exe) were supplied/authorized locally by the operator; two Windows built-in GUI programs (notepad.exe, mspaint.exe) and one self-authored Win32 probe make up the remaining regular Win32/GUI coverage.
- The matrix verifies the static pipeline, evidence provenance, UI Surface honesty and report/case generation. It does **not** claim general third-party reverse-engineering accuracy or dynamic behavior coverage for these targets.
- Machine-readable ledger: [docs/evidence/v31-regression-matrix/regression-report.json](evidence/v31-regression-matrix/regression-report.json).

# WS4 Behavior Spec V2 + Clean-Room Differential Runner (v2.0-rc)

## Status
**PASS (bounded)** — the legacy static dossier is explicitly marked `static-dossier`, and WS4 now ships an evidence-bound `BehaviorSpecV2`, the `clean-room-guard/1` guard, clean-room Rust/Python reimplementation skeleton generators and a differential runner. Against the self-authored benign CLI target (`examples/behavior-test-app/`), the recorded run produced:

- target: `behavior-test-app.exe`, 1,270,540 bytes, sha256 `a677e10c6110f72b561d030a841006f1058e2ea516dad92310c00b637babba59`
- evidence: 21 real records (1 `binary-identity`, 10 `process-io`, 10 `file-event`) in `docs/evidence/ws4/behavior-evidence.json`
- `BehaviorSpecV2` `bspec_67c55e86725526e8` (`status: verified`): 3 states, 17 transitions, 8 I/O operations, 10 behavior cases, 21 evidence references, schema-valid against `schemas/behavior-spec.v2.schema.json`
- `clean-room-guard/1`: 6/6 checks passed
- `DifferentialReport { cases: 10, passed: 10, failed: 0, mismatches: [] }`, `criticalMismatches: 0`, `threshold: 1.0`, `passRate: 1.0`, Rust candidate 10/10 and Python candidate 10/10, verdict `verified`

Verification applies strictly to the declared probe suite and observed `ledger.txt` side channel. General third-party behavioral reconstruction and semantic equivalence beyond the suite remain partial.

## Module split (replaces `crates/studio-core/src/reconstruction.rs`)
| Module | Responsibility |
|---|---|
| `crates/studio-core/src/dossier.rs` | Legacy 8-stage reconstruction preserved as the **static dossier**. `ReconstructionReport` now includes `dossierKind: "static-dossier"` and keeps `overall: "partial_static_dossier"`. Stage 8 is labelled `Static Dossier & Verification Scaffold`; generated markdown is marked as the static-dossier view, not WS4 `behavior-spec.v2`. `run_static_dossier` is the primary entry; `run_reconstruction` remains a compatibility alias. CLI `--reconstruct` and UI call the static-dossier entry. |
| `crates/studio-core/src/behavior_spec.rs` | `BehaviorSpecV2` data model, real evidence capture, spec construction from observed evidence, cross-field evidence-binding verification, `clean-room-guard/1`, and template-only clean-room Rust/Python skeleton generators. |
| `crates/studio-core/src/diff_runner.rs` | Differential harness that runs original and candidate binaries over isolated work directories, compares exit code / stdout / stderr / file snapshots per step, applies the threshold + critical-mismatch gate, and writes `DifferentialReport { cases, passed, failed, mismatches }`. |

`crates/studio-core/src/reconstruction.rs` was removed; `crates/studio-core/src/lib.rs` exports `dossier`, `behavior_spec` and `diff_runner`. `--reconstruct` remains compatible, with `dossierKind` and static-only wording made explicit.

## Benign target and real evidence
`examples/behavior-test-app/` is a self-authored, dependency-free Windows CLI ledger with commands `init`, `put <key> <int>`, `add <key> <int>`, `get <key>`, `del <key>`, `sum`, `dump`. State lives only in `<work-dir>/ledger.txt` (sorted `key=value` lines; invalid usage exits 2 with `ERR ...` on stderr). It performs no network, registry, window or OS integration work.

The built-in probe suite has 10 cases covering uninitialized/empty/populated states, add/put/del semantics, sorted output, negative integers, read-only commands, and three error paths. For every case and every step the runner records:

- **process-io** evidence: argv, exit code, stdout, stderr
- **file-event** evidence: relative paths, byte sizes and SHA-256 of all work-directory files after the step
- **binary-identity** evidence: target SHA-256 and size

Each evidence record's `sha256` is the SHA-256 of the canonical JSON payload; `verify_evidence_bindings` recomputes it and rejects any mismatch. The schema and guard accept the channels `process-io`, `api-sequence`, `file-event`, `registry-event`, `window-event`, `render-event` and `binary-identity`. This benign CLI run produces `binary-identity` (1), `process-io` (10) and `file-event` (10); it does **not** invent API-sequence, registry, window or render records that were not observed.

## BehaviorSpecV2 and schema
`schemas/behavior-spec.v2.schema.json` is a strict JSON Schema Draft 2020-12 document (`additionalProperties: false`, required top-level fields, `sha256` patterns, channel enums, minimum evidence arrays, clean-room constants and a conditional rule requiring `cleanRoom.passed=true`, `differential.status="verified"`, `failed=0` and `criticalMismatches=0` whenever `status="verified"`).

Core invariants enforced both by the schema and by `validate_behavior_spec` / `verify_evidence_bindings`:

- `schemaVersion: 2`, `kind: "behavior-spec"`, `sampleSha256 == target.sha256`
- non-empty `evidenceRefs`; all runtime channels must be in the allowlist and at least one runtime channel is required
- every state, transition, I/O operation, file artifact and behavior case cites evidence IDs that resolve to `evidenceRefs`
- `cleanRoom.decompiledBodyPasted=false` and `cleanRoom.generatedFromEvidenceOnly=true`
- `status="verified"` requires `cleanRoom.passed=true`, `differential.status="verified"`, zero failed cases, zero critical mismatches and pass rate at or above `differential.threshold`

The generated spec for the benign target contains 3 states (`uninitialized`, `empty`, `populated`), 17 discovered transitions, 8 I/O operations (`init`, `put`, `add`, `get`, `del`, `sum`, `dump`, `error`) and all 10 probe cases with observed exit codes, stdout, stderr and file hashes.

## Clean-room guard (`clean-room-guard/1`)
`run_clean_room_guard` records six checks:

| Check | What it enforces |
|---|---|
| `evidence.bindings` | Every evidence ref resolves to a real evidence record, channel/source match, canonical payload SHA-256 matches record and spec, and every spec item cites resolvable evidence IDs. |
| `evidence.runtime-channels` | At least one runtime-observed channel is present. |
| `source.no-decompiler-markers` | Generated sources contain no decompiler/pseudocode markers (`decompiled by`, `hex-rays`, `ghidra`, `undefined4`, `undefined8`, `__int64`, `__fastcall`, `__thiscall`, `fun_`, `lab_`, `sub_`, `_dword`, `_qword`, `decompilation`, `pseudocode`). |
| `source.no-verbatim-decompiled-body` | Normalized generated source lines and 3-line windows are compared with optional decompiled-body references; verbatim fragments fail the guard. |
| `source.no-binary-embed-or-target-invocation` | Generated sources must not embed the target SHA-256, include long encoded literals, use `include_bytes!`/`include_str!`, contain `Command::new`, or reference the target filename. The reimplementation may not call the original target. |
| `source.template-provenance` | Every generated source carries the `BehaviorSpecV2` provenance header and spec ID. |

Generated Rust (std-only) and Python sources are produced from the spec's I/O contract operations; they contain no decompiled function bodies, no disassembly and no original target source. The schema constants pin `decompiledBodyPasted=false` and `generatedFromEvidenceOnly=true`. Unit tests verify rejection of pasted decompiler-style function bodies, verbatim copied decompiled lines/windows, target invocation and unresolved or tampered evidence.

The recorded benign run supplies zero decompiled-body references because the self-authored target has no decompilation output. The verbatim-overlap rejection path is therefore exercised by unit tests (`clean_room_guard_rejects_pasted_decompiled_body_and_markers`) rather than by this run.

## Differential runner and gate
`DifferentialReport` carries the required fields `cases`, `passed`, `failed`, `mismatches`, plus candidate summaries, `criticalMismatches`, `threshold`, `passRate`, `cleanRoomPassed`, `verdict` and honest limitations.

`decide_verdict(cases, passed, critical_mismatches, clean_room_passed, threshold)` returns `verified` only when `cases > 0`, `clean_room_passed` is true, `critical_mismatches == 0` and `passed / cases >= threshold`; otherwise it returns `partial`. Any exit-code mismatch is critical; stdout/stderr/file mismatches inherit the case's critical flag. CLI `--behavior-diff` exits 0 on `verified` and 2 on `partial`. Unit tests cover: 9/10 at threshold 1.0 → `partial`; 9/10 at threshold 0.9 → `verified`; any critical mismatch → `partial` even at threshold 0.5; clean-room failure → `partial`.

Recorded run command (from the repository, with `CARGO_TARGET_DIR` set to the build tree):

```powershell
cargo build --release -p behavior-test-app -p studio-app
.\target\release\OmniREStudio.exe --behavior-diff --target .\target\release\behavior-test-app.exe --out .\ws4-run --json
```

Result:

- `cases: 10`, `passed: 10`, `failed: 0`, `mismatches: []`, `criticalMismatches: 0`, `passRate: 1.0`, `threshold: 1.0`, `cleanRoomPassed: true`, `verdict: "verified"`
- candidate `rust`: build ok, 10/10 passed; candidate `python`: build ok (Python 3 available), 10/10 passed

## Evidence artifacts (`docs/evidence/ws4/`)
| File | Bytes | SHA-256 |
|---|---:|---|
| `behavior-evidence.json` | 53,524 | `61512547d070fc61cb38867bbe2b5325c3c74c80962ad2fc031b0ab118c06bfe` |
| `behavior-spec.v2.json` | 38,501 | `2ddddcc2e5b4a14c306afe16939a611596eb127f619e604eb0bef29c086a7901` |
| `behavior-spec.md` | 3,383 | `282fdcff347b5f2da4a8e60622635b9d177bbbe379b12e21600fb54b4c466bd1` |
| `clean-room-report.json` | 1,195 | `b0c4ee131fe9208eb545ffbaa5dcc1c0c3730552a3b4a5e748097e265bab78c4` |
| `cleanroom-rust/main.rs` | 6,481 | `9cfc8e5b601c5708f746a3c4f2ca7b5b76ce49fe130e8c7f0a7c8a5ab61c75ff` |
| `cleanroom-python/main.py` | 6,118 | `6a2be111f8aa4d14531c3926610f8bbfd6731ae0ef5ea61d15874371f9327605` |
| `differential-report.json` | 1,653 | `a8574c6dd12b9186617bb552f64974d5aaf56d19cda639c5ed87d405699c3742` |
| `differential-report.md` | 5,646 | `f5d42b02120aec1f62f4403f1fcaf11ae8c2ef4dd3641052df96d7aef78fc7e7` |
| `cli-behavior-diff.json` | 44,209 | `7eb0714c7553f4f193f7f8e91834b0bcd1e0403187cecbf11df438e35d804d74` |

`behavior-spec.v2.json` validates against `schemas/behavior-spec.v2.schema.json` with Python `jsonschema` (`Draft202012Validator`, 0 errors). The two clean-room skeletons compile/run as the differential candidates; the Rust candidate is compiled by `rustc --edition 2021 -O` into the run output directory and the Python candidate runs via the host Python interpreter.

## Tests and gates
- `cargo test --workspace`: **62 passed / 0 failed** — `studio-core` 52 (includes 6 `behavior_spec` tests, 3 `diff_runner` tests, 1 `dossier` test and 10 `render_capture` tests), `studio-guest` 4, `studio-installer` 4, `diff-verify` 1, `static-disasm` 1.
- `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
- `cargo audit` (0.23.0): exit 0; 349 dependencies, 0 vulnerabilities, 3 allowed unmaintained warnings without fixed upgrades.
- `cargo deny check` (0.22.3): exit 0 (advisories/bans/licenses/sources ok; two `advisory-not-detected` warnings for ignored IDs).
- CycloneDX (`cargo-cyclonedx` 0.5.10): exit 0; 8 workspace SBOM JSONs (5 crates + 3 examples; `behavior-test-app` has 0 external dependencies).

## Honest limitations
- Verification covers the 10 declared probe cases and observed `ledger.txt` files only; it does not prove behavioral equivalence for arbitrary inputs, concurrency, locale or hidden OS side channels.
- This run's real evidence channels are `process-io`, `file-event` and `binary-identity`. `api-sequence`, `registry-event`, `window-event` and `render-event` are supported by the schema/guard but are not produced by this benign CLI pipeline yet.
- Clean-room skeletons cover the observed ledger CLI contract; general third-party targets require authored behavior specs, probe cases and richer evidence collectors.
- No decompiled bodies are present in the benign run; the verbatim-copy rejection is unit-tested with synthetic decompiled references. The guard is a deterministic static check, not a proof of independent creation.
- `dossier.rs` remains a static-only 8-stage dossier; it does not claim behavioral reconstruction. WS4 is a separate evidence-driven flow.

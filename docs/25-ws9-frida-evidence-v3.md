# WS9 — Frida API Sequence → Evidence v3 (v3.1 mainline)

**Status: PASS on one self-authored probe.** This is the first v3.1 slice on `main` after the immutable `v3.0.0` release; it is **not** part of the v3.0.0 tag, and the workspace version remains `3.0.0` until the v3.1 release.

## Scope

- Turn captured Frida API calls into a formal, schema-validated **API sequence Evidence v3** artifact.
- Link observed call categories back into static `AnalysisIR`: upgrade matching static `Detected` claims to `Confirmed`, create dynamic-only claims when no static claim exists, and mark unobserved static claims `dynamicObservation = NotObserved`.
- Validation target: one self-authored benign probe (`uia-test-app.exe`).
- **Out of scope:** automatic probe generation, automatic `--reconstruct` expansion, generic third-party coverage guarantees, and intent/dataflow proof from hook calls.

## Contract and implementation

- Schema: `schemas/api-sequence-evidence.v3.schema.json` — Draft 2020-12, `schemaVersion = 3`, `kind = "api-sequence-evidence"`.
- Core module: `crates/studio-core/src/api_sequence.rs` — `ApiSequenceEvidenceV3`, `ApiCallV3`, provenance/completeness/summary/claim-link structs, `api_sequence_evidence_from_frida_report()`, `link_api_sequence_to_ir()`, `validate()`, `validate_api_sequence_evidence_value()`.
- Frida bridge enrichment: `crates/studio-core/src/frida_bridge.rs` records `hookedApis`, optional probe-reported `allowlistSize`, `transport`, `tokenProtected`, `freshSnapshot`, and `captureWindowSeconds` on the hook report.
- CLI:
  - `--guest-frida --sample <exe> --duration <sec> [--ir <analysis-ir.json>] [--out <dir>] [--json]` writes/prints the v3 evidence and, with `--ir`, the enriched IR plus link summary.
  - Offline conversion: `--frida-evidence <frida-hook-report.json> [--ir <analysis-ir.json>] [--out <dir>] [--json]`.
- Sequence record fields: 0-based `seq`, `api`, `module`, `category`, `args`, `ret`, `threadId`, `guestWallClockMs`.
- Completeness is explicit: `allowlistSize`, `allowlistSizeBasis`, `hookedCount`, `hookedApis`, `observedDistinctApis`, `totalCallsObserved`, `callsIncludedInSequence`, `droppedCalls`, `unreadableArgs`, `sequenceTruncated`, `sequenceOrdering`.

## Live capture — self-authored target

- Sample: `uia-test-app.exe`, **1,214,747 B**, SHA-256 `713ac72e58306a27f5a901a115aa84a9eb1687decdd560a6c4c4d4fffda57d63` (self-authored benign UI Automation probe; binary not committed).
- Static IR: analysis `an_20261224014153_92e41db373226d33`, canonical SHA-256 `4ab2c6c486dc39c72c7016585f46e486ee791a7186474b96f37a8286ec0ba203`, analyzed before dynamic capture; target hashes matched.
- Guest capture: Windows x86_64 under QEMU/WHPX with `-snapshot`; bundled Frida **17.32.1**, per-run token injected over QMP (not persisted), SLIRP `restrict=on` + single loopback hostfwd to guest TCP 27042; capture window **5 s**.
- Result: `status = confirmed`, **41 calls**, **6 distinct APIs**; hooked **12** of allowlist **15** (basis `bundled-probe-allowlist-v1` — the bundled probe does not report `allowlistSize`, so the documented 15-hook bundled allowlist size is used).
- Evidence v3: `status = confirmed`, `coverage = api-sequence-window`, ordering `onLeave-completion-order`, `droppedCalls = 0`, `unreadableArgs = 2`, `sequenceTruncated = false`.

| Category | Calls | Observed APIs | 0-based sequence indices |
|---|---:|---|---|
| `dynamic-load` | 8 | GetProcAddress, LoadLibraryExW | `[0, 1, 8, 15, 21, 23, 24, 31]` |
| `file-system` | 2 | CreateFileW | `[9, 37]` |
| `gui` | 10 | CreateWindowExW | `[3, 4, 5, 6, 7, 11, 13, 22, 30, 32]` |
| `registry` | 21 | RegOpenKeyExW, RegQueryValueExW | `[2, 10, 12, 14, 16, 17, 18, 19, 20, 25, 26, 27, 28, 29, 33, 34, 35, 36, 38, 39, 40]` |

## Static IR ↔ dynamic claim linkage

Totals: **claimsEvaluated = 5**, **claimsUpgraded = 3**, **claimsCreated = 1**, **claimsNotObserved = 2**. After linking the IR has 6 claims: Confirmed **4**, Detected **2**, `dynamicExecuted = true`.

| Category | Static state before | Observed calls (APIs) | Link kind | After (static state / dynamicObservation) |
|---|---|---|---|---|
| `dynamic-load` | Detected | 8 (GetProcAddress, LoadLibraryExW) | `static-claim-upgraded` | Confirmed / `Confirmed` |
| `file-system` | Detected | 2 (CreateFileW) | `static-claim-upgraded` | Confirmed / `Confirmed` |
| `gui` | Detected | 10 (CreateWindowExW) | `static-claim-upgraded` | Confirmed / `Confirmed` |
| `registry` | — | 21 (RegOpenKeyExW, RegQueryValueExW) | `dynamic-claim-created` | Confirmed / `Confirmed` |
| `network` | Detected | 0 | not observed | Detected / `NotObserved` |
| `process-control` | Detected | 0 | not observed | Detected / `NotObserved` |

- The dynamic evidence is appended as IR evidence `ev_4f4fc49e6cabf61b` with `kind = api-sequence`, trust domain **GuestObserved**, and `artifactRef = docs/evidence/ws9-frida/api-sequence-evidence.v3.json`.
- Dynamic-only category `registry` received a new `Confirmed` claim because runtime calls were observed with no matching static claim; the static claim count grew from 5 to 6.
- `network` and `process-control` remain static `Detected` with `dynamicObservation = NotObserved`. **NotObserved means only "not seen in this 5 s capture window"; it does not mean unimplemented or absent.** Likewise, `Confirmed` applies only to the observed allowlisted runtime API calls/category — it is not proof of intent, dataflow, or every static import clue.

## Validation and artifacts

- Schema validation: `jsonschema` 4.26.0 `Draft202012Validator` — **0 errors**; Rust `ApiSequenceEvidenceV3::validate()` and unit tests also pass.
- `cargo test -p studio-core api_sequence`: **4 passed / 0 failed**; `cargo test --workspace`: **170 passed / 0 failed**; `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**.
- Artifacts (all pure JSON; no executables, images or model weights):

- `docs/evidence/ws9-frida/frida-hook-report.json` — 17,736 B, SHA-256 `cc1d15b4346c1994969cafc21c0e31da20df8a5d71207373df9a5233218231a3`
- `docs/evidence/ws9-frida/api-sequence-evidence.v3.json` — 21,239 B, SHA-256 `b40654b01554527fb8cc2ab3e356e94e60357f6c21885cbe997a88e6aec808f4`
- `docs/evidence/ws9-frida/analysis-ir.static.json` — 117,653 B, SHA-256 `1f75b87e1a3c0903724b46083da1b5204730ada90dddfc7ee4061e9b52d2d448`
- `docs/evidence/ws9-frida/analysis-ir.dynamic.json` — 120,012 B, SHA-256 `641c728276aeddf6cd5d604ae4d48c332efab8707671955c95de6da45d04d3cc`
- `docs/evidence/ws9-frida/api-sequence-link.json` — 650 B, SHA-256 `ef5a48ffea792cb75c5c9d7156820913d9cafd53a2bfd6d44f02a06c94cc0745`

- Acceptance summary: `docs/evidence/ws9-frida/ws9-acceptance-report.json`.
- Reproduce offline conversion from the archived raw report:
  `OmniREStudio.exe --frida-evidence docs/evidence/ws9-frida/frida-hook-report.json --ir <analysis-ir.static.json> --out <dir> --json`

## Honest boundaries

- Hooks cover a fixed bundled Windows API allowlist; APIs outside the allowlist and internal functions are not intercepted.
- Sequence order is Frida Interceptor **`onLeave` completion order**, not `onEnter` entry order; concurrent threads may interleave.
- 2 captured calls had an unreadable argument representation (`<unreadable>`); return values are still recorded and raw call count is preserved.
- Frida transport here is still QEMU SLIRP `restrict=on` + loopback hostfwd to guest TCP 27042 (the separate WS8 runtime channel uses VirtIO-serial/COM2).
- Only one self-authored target was exercised; this is an acceptance record for the WS9 path, not a claim of general third-party behavioral coverage.

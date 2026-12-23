# WS5 Model Router + Ghidra Headless Official Adapter (v2.0-rc)

## Status
**IMPLEMENTED (bounded)** — WS5 adds user-supplied multi-model profiles and routing (`ModelProfileManifest` v1, 1-2 local models), an official open-source Ghidra headless adapter returning the unified `ToolRunResult`, and keeps IDA / Binary Ninja / BinDiff as user-local manifest + license-attestation adapters with no bundled binaries or license bypass.

This environment had **no Ghidra installation**. The adapter's unavailable path and its success path via a fake `analyzeHeadless` harness are verified; a live Ghidra run is explicitly **not** claimed. Two-model routing and pipeline wiring are tested, while simultaneous execution against two live `llama-server` processes was not performed here.

## 1. Model profiles and routing (`model_router.rs`)
`crates/studio-core/src/model_router.rs` defines `ModelProfileManifest` (schema version 1):

```json
{
  "schemaVersion": 1,
  "description": "User-supplied local models; weights are NOT bundled",
  "models": [
    {
      "id": "worker",
      "displayName": "Worker Q4_K_M",
      "path": "D:/models/worker-q4_k_m.gguf",
      "sha256": "<64 lowercase hex chars>",
      "quantization": "Q4_K_M",
      "license": "Apache-2.0",
      "purposes": ["planner", "code"],
      "endpoint": "http://127.0.0.1:18081"
    },
    {
      "id": "critic",
      "displayName": "Reviewer Q4_K_M",
      "path": "D:/models/critic-q4_k_m.gguf",
      "sha256": "<64 lowercase hex chars>",
      "quantization": "Q4_K_M",
      "license": "LicenseRef-Local-Review",
      "purposes": ["reviewer"],
      "endpoint": "http://127.0.0.1:18082"
    }
  ]
}
```

Rules enforced by `validate_manifest` / `ModelRouter::from_manifest`:
- exactly **1 or 2** models; 0 or 3+ models is rejected (`multi-model bundling beyond 2 is not supported`)
- required per profile: `id` (`[A-Za-z0-9][A-Za-z0-9._-]{0,63}`, unique), `path` (absolute or relative to the manifest directory, unique), `sha256` (64 lowercase hex), `quantization`, `license`, and a non-empty de-duplicated subset of `planner` / `code` / `reviewer`
- optional `endpoint` must be loopback (`127.0.0.1`, `localhost`, `[::1]`) with a port; remote endpoints are refused
- `ModelRouter::verify_files()` stream-hashes every declared file in 1 MiB chunks and returns per-profile `exists`, `actualSha256`, `sha256Matches`, `sizeBytes`, `error`
- `ModelRouter::route_role` maps the 8 pipeline roles:

| Pipeline role | Purpose |
|---|---|
| `planner` | `planner` |
| `reviewer` | `reviewer` |
| `static-analyst`, `dynamic-analyst`, `gui-render-mapper`, `spec-writer`, `testgen`, `retriever` | `code` |

With two profiles, the `reviewer` route prefers a different profile from the `planner` route when one is available and sets `independentReviewerSlot=true`; with one profile the reviewer uses the same weights and reports `independentReviewerSlot=false`. `route_plan()` returns all 8 role routes and fails if any of the three purposes is missing.

`crates/studio-core/src/pipeline.rs` adds `run_model_pipeline_with_router(...)`: when a router is supplied, each role uses its profile's loopback endpoint if declared (otherwise the default endpoint), reachability is checked before reading the IR, and `RoleOutput` / evidence records carry the routed profile id. `run_model_pipeline(...)` remains unchanged for callers without a router.

No multi-model weights are bundled: the repository contains no `.gguf`, and `dist/OmniREStudio_final/runtime/models/` still contains only the single default `qwen2.5-coder-1.5b-instruct-q4_k_m.gguf` (1,117,320,768 bytes, SHA-256 `cc324af070c2ecbfd324a30884d2f951a7ff756aba85cb811a6ec436933bb046`).

### CLI
```powershell
OmniREStudio.exe --route-models .\model-profiles.json [--role reviewer] [--no-verify] [--json]
```
By default the command verifies model file existence and streams SHA-256 for each profile (exit 2 on mismatch; `--no-verify` skips file hashing). It prints the 8-role route plan or one selected role, plus per-profile verification details.

Recorded CLI checks:
- **Real single bundled model** (`docs/evidence/ws5/model-router-real-single.json`): one profile pointing at the bundled Q4_K_M GGUF with the matching SHA-256. Streaming verification took 13.55 s, `verification.ok=true`, all 8 roles routed to `qwen2.5-coder-1.5b`, `independentReviewerSlot=false`.
- **Two-profile smoke** (`docs/evidence/ws5/model-router-two-profiles-smoke.json`): two tiny placeholder files (not real weights, not committed) in `target/ws5-cli-run/models/`; verification passed, planner/code roles routed to `worker`, `reviewer` routed to `critic` with `independentReviewerSlot=true`.
- A 3-model manifest exited 2 with `manifest must declare 1 or 2 local models (got 3)`.
- `--model-pipeline <ir> --model-profiles <manifest.json>` passes a loaded router into `run_model_pipeline_with_router`; `--doctor --json` exposes `modelRouter` metadata.

## 2. Official Ghidra headless adapter (`tool_runner.rs`)
`crates/studio-core/src/tool_runner.rs` defines the unified result:

```json
{
  "tool": "ghidra-headless",
  "version": "11.3.2 | not-installed | unknown",
  "license": "Apache-2.0",
  "inputHash": "<sha256 of input file>",
  "outputHash": "<sha256 of output JSON> | null",
  "coverage": "function-inventory | function-decompilation | unavailable",
  "unavailableReason": "<concrete reason> | null"
}
```

`ToolRunResult` always serializes all seven fields (`outputHash` / `unavailableReason` are `null` when not applicable). `GhidraHeadlessAdapter::discover(explicit_home)` resolves a user-installed Ghidra distribution, never a bundled one:
1. explicit `--ghidra-home` / library argument
2. `OMNI_GHIDRA_ANALYZE_HEADLESS` (direct path)
3. `OMNI_GHIDRA_HOME`, `GHIDRA_HOME` (directory containing `support/analyzeHeadless[.bat|.cmd]`)
4. `analyzeHeadless[.bat|.cmd]` on `PATH`

Ghidra version is read from `Ghidra/application.properties` (`application.version=`) or the distribution directory name; the adapter license is Apache-2.0. No Ghidra binaries are bundled.

Execution:
- The adapter embeds `scripts/ghidra/ExportFunctions.java` (`include_str!`), writes it into the run directory and invokes `analyzeHeadless <projectDir> OmniREHeadless -import <input> -overwrite -deleteProject -scriptPath <scriptDir> -postScript ExportFunctions.java <output.json> <inventory|decompile>`.
- `ExportFunctions.java` emits JSON with program/language, per-function entry/name/size and optional Ghidra decompiler text, plus `functionCount` and `mode`.
- `inputHash` is a streaming SHA-256 of the input; `outputHash` is the SHA-256 of the output JSON bytes (only when the output parses and contains a `functions` array). Child stdout/stderr are redirected to log files, a timeout kills the child, and non-zero exits/timeouts/missing output/invalid JSON are returned as `coverage="unavailable"` with a concrete `unavailableReason`.
- On Windows, batch launchers are invoked through `cmd.exe /D /S /C` with an extra outer quote pair so install paths containing spaces work (covered by the fake-install unit test).
- Official tool pack `resources/toolpacks/ghidra-headless.json` (`org.omnire.ghidra-headless`): `distributionClass: "official-adapter"`, `redistributionAllowed: true`, `license.spdx: "Apache-2.0"`, capabilities `decompile` / `disassemble` / `scan`, `requiresUserInstalledPath: "OMNI_GHIDRA_HOME"`. It is the 6th built-in pack; `find_plugin_executable` resolves it via `GhidraHeadlessAdapter::discover`.

### CLI
```powershell
OmniREStudio.exe --ghidra-headless <input> [--out <dir>] [--mode inventory|decompile] [--ghidra-home <dir>] [--timeout-ms <ms>] [--json]
```
The command prints the `ToolRunResult` (exit 0 when a result object is produced; invalid arguments/input path exit 2). Recorded checks:
- **Real host without Ghidra** (`docs/evidence/ws5/ghidra-headless-unavailable.json`): `tool=ghidra-headless`, `version=not-installed`, `license=Apache-2.0`, `inputHash=d21fb5885ea0439ae5c9fe06f008ee521a27edf519fb7811a05b4870b77d6b91`, `outputHash=null`, `coverage=unavailable`, `unavailableReason="ghidra headless not available (set OMNI_GHIDRA_HOME / GHIDRA_HOME or add analyzeHeadless to PATH)"`.
- **Fake harness** (`docs/evidence/ws5/ghidra-headless-fake-install.json`): temporary fake `support/analyzeHeadless.bat` + `Ghidra/application.properties` version `11.3.2` under a path containing spaces. `tool=ghidra-headless`, `version=11.3.2`, `license=Apache-2.0`, `coverage=function-decompilation`, `outputHash=cf6e18c7a1e090285f81f1a98e2208d59b4fb520697f5a4a38e2b3146e9c68d6`, `unavailableReason=null`. This exercises the adapter pipeline, not real Ghidra analysis.
- `--doctor --json` reports `ghidraHeadless.available=false` on this host, the `org.omnire.ghidra-headless` tool pack with `distributionClass: official-adapter`, `adapterFound: false`, and `implementationStatus.ghidraHeadlessAvailable=false`.

## 3. Tool routing changes
`crates/studio-core/src/router.rs` now includes the Ghidra pack and the BinDiff user pack in fallback chains:

- `decompile` / `disassemble` / `scan`: `org.omnire.static-disasm` → `org.omnire.ghidra-headless` → `user.hexrays.ida-adapter` → `user.vector35.binaryninja-adapter` → `internal:structure`
- `diff`: `org.omnire.diff-verify` → `user.zynamics.bindiff-adapter` → `user.vector35.binaryninja-adapter` → `internal:diff`

`static-disasm` remains the bundled default (its description now explicitly points to `org.omnire.ghidra-headless` for official Ghidra decompilation). Unit tests verify explicit selection of `org.omnire.ghidra-headless`, fallback to it when `org.omnire.static-disasm` is marked runtime-unavailable, and that BinDiff is selected only after an attested user install while explicit requests without install refuse silent fallback.

## 4. IDA / Binary Ninja / BinDiff (user-supplied only)
The existing `examples/tool-pack.ida-user-supplied.json` and `examples/tool-pack.binaryninja-user-supplied.json` are joined by `examples/tool-pack.bindiff-user-supplied.json` (`user.zynamics.bindiff-adapter`, capability `diff`). All three:

- declare `distributionClass: "user-supplied"`, `redistributionAllowed: false`, `acceptanceRequired: true`
- contain **no** vendor binaries and no license-bypass logic; execution/license validation stays in the user's local installation
- cannot be installed without a `LicenseAttestation { confirmedLegalLicense: true, attestedBy, licenseRef }`; missing/false attestation is rejected by `ToolCatalog::install`
- are never auto-discovered by `find_plugin_executable` (returns `None` for user-supplied packs) and are only selected when explicitly routed after an attested install (or as later fallbacks after bundled adapters).

## 5. Tests and gates
- `cargo test --workspace`: **77 passed / 0 failed** — `studio-core` 67 (previous 52 + 8 `model_router` tests + 5 `tool_runner` tests + 2 `router` tests), `studio-guest` 4, `studio-installer` 4, `diff-verify` 1, `static-disasm` 1.
- `cargo clippy --workspace --all-targets -- -D warnings`: 0 warnings.
- `cargo audit` (0.23.0): exit 0; 349 dependencies, 0 vulnerabilities, 3 allowed unmaintained warnings without fixed upgrades.
- `cargo deny check` (0.22.3): exit 0; advisories/bans/licenses/sources ok (two `advisory-not-detected` warnings for ignored IDs).
- CycloneDX (`cargo-cyclonedx` 0.5.10): exit 0; 8 workspace SBOM JSONs (5 crates + 3 examples; no new crates or dependencies were added for WS5).

### WS5 evidence (`docs/evidence/ws5/`)
| File | Bytes | SHA-256 |
|---|---:|---|
| `README.md` | 2,023 | `99f05f727c31f82d44ee542eb24e5a9cb0f9e8d3b57af5d6cffab3ee713eb302` |
| `model-router-real-single.json` | 4,761 | `b76464bd5465c039bf36da68f8f3c5f0d3bb65261fc5b62d3b19366ef5372fbc` |
| `model-router-two-profiles-smoke.json` | 5,316 | `6685b0a206f0e690b6bcf6377060d70a7a9210788ccb4517e5a14ea6681dc68c` |
| `ghidra-headless-unavailable.json` | 356 | `dd90112311daba84011e4c290f9145eaee5b8a36241edfa37cf4b364fac38dc6` |
| `ghidra-headless-fake-install.json` | 327 | `1aeb7e87b6f558f10e22f9f777bf595072ec891d27c576a4798591adfa3cfd45` |

Source files: `crates/studio-core/src/model_router.rs` (21,612 B, sha256 `7a35246a...`), `crates/studio-core/src/tool_runner.rs` (22,424 B, sha256 `854e635e...`), `scripts/ghidra/ExportFunctions.java` (3,628 B, sha256 `99a03003...`), `resources/toolpacks/ghidra-headless.json` (3,348 B, sha256 `726c5bf4...`), `examples/tool-pack.bindiff-user-supplied.json` (1,929 B, sha256 `355e1c84...`).

## 6. Honest limitations
- **Live Ghidra not verified on this host**: no Ghidra distribution was installed. The adapter is verified on the unavailable path, on a fake `analyzeHeadless` harness (including paths with spaces), and via unit tests; `ExportFunctions.java` has not been executed inside a real Ghidra runtime. Users must install Ghidra and confirm script compatibility with their Ghidra version.
- **Two live llama-server processes were not run**: routing rules, independent-reviewer preference, streaming SHA-256 verification, loopback endpoint validation and pipeline wiring are implemented/tested, and the CLI two-profile smoke used placeholder files rather than real weights. Actual concurrent multi-model inference remains environment-dependent.
- `verify_files` reads full model files; a 1.1 GB GGUF took ~13.6 s on the test host. `--no-verify` skips hashing for quick manifest inspection, but then hash correctness is unverified.
- IDA / Binary Ninja / BinDiff are manifest + attestation only; no commercial tools were run and no licensed binaries are distributed or bypassed.
- No multi-model weights are added to the repository or distribution; the distribution still ships only its single default GGUF.

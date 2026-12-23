# Hardening Audit Fixes (P1/P2)

## Scope
Post-`v2.0.0-rc` source hardening pass focused on technical-due-diligence P1/P2 findings. No new product features were added. Code baseline at the start of the pass: `38b1b5f16b6927ffe57fc408487dd05340b2ad7c` (WS5); prior docs refresh tag: `v2.0.0-rc` (`9d45eee`).

**Positioning unchanged:** verifiable local reverse-engineering workstation engineering build (可验证的本地逆向工作站工程版). No 100% capability claim; no authoritative certification.

## Fix matrix

| ID | Priority | Finding | Fix | Targeted tests |
|---|---|---|---|---|
| 1 | P1 | QEMU child could leak on QMP/serial connection failure or early `?` return; `GuestSession` had no `Drop` | `crates/studio-core/src/guest_runner.rs`: `ChildGuard` owns the spawned `Child` immediately after `spawn()` in both `start_linux` and `start_image_inner`; `Drop for ChildGuard` kills + waits. `Drop for GuestSession` calls idempotent `ChildGuard::terminate_and_wait()`. Explicit `shutdown(mut self)` sends QMP `quit`, polls `try_wait` (which clears the guard on exit), then calls `terminate_and_wait()`; the subsequent `Drop` is a no-op (no double kill/wait). | `child_guard_terminate_is_idempotent_and_reaps_child`, `child_guard_drop_on_early_return_kills_and_reaps_child`, `guest_session_drop_kills_child_process` (real sleeper processes, PID liveness checked) |
| 2 | P1 | Broker silently raised user memory/timeout via `clamp(4096, 8192)` / `clamp(30_000, 600_000)` and ignored `_profile`; `max_vcpu` / `max_disk_gb` never reached QEMU | `crates/studio-core/src/broker.rs`: removed both clamps and `_profile`; `SandboxProfile::validate()` enforces min/max for `max_vcpu` (1..=64), `max_memory_mb` (256..=65536), `max_runtime_sec` (1..=86400), `max_disk_gb` (1..=4096). New `EffectiveVmBudget` = strict `min(action request, profile max)`: memory/timeout from `ActionConstraints`, optional `args.vcpu` / `args.diskGb` capped by profile (defaulting to profile max), never raised. Values below runnable minimums return `RESOURCE_LIMIT_TOO_LOW` (profile violations `INVALID_RESOURCE_LIMIT`). `QemuBackend::execute` passes `GuestVmLimits` to new `run_guest_capability_with_limits`: QEMU gets `-m <memory_mb>` and `-smp <vcpu>`, boot timeout = runtime budget, `GuestSession::request` enforces a session runtime deadline, and attached guest/snapshot/scratch disk sizes are checked against `disk_gb * GiB`. | `effective_budget_uses_strict_min_and_caps_to_profile`, `resource_limits_below_minimum_are_rejected_not_silently_raised`, `dispatch_rejects_below_minimum_resources_before_probe`; `vm_limits_validate_and_resource_args_flow_to_qemu`, `host_reader_*` |
| 3 | P1 | Sample injection defaulted to copying the entire parent directory recursively; no symlink/size bounds | `crates/studio-core/src/sample_disk.rs` + `crates/studio-app/src/main.rs`: `--guest-sample-loop` and `--guest-frida` now copy **only the target file** by default (`create_sample_fat_disk_from_file` / `stage_single_file_payload`), never scanning the parent directory. Only explicit `--payload-dir <dir>` copies a directory (`create_sample_fat_disk`). Directory and extra-file scanning rejects symlinks and Windows reparse points, rejects non-regular entries, enforces `MAX_PAYLOAD_FILES = 4096` and `MAX_PAYLOAD_BYTES = 2 GiB` (including extra Frida server/text files), and rejects duplicate FAT paths. Guest-frida staging under `data/guest-frida/payload-single` is removed after the run. | `single_file_payload_copies_only_target_not_parent_directory`, `explicit_directory_payload_recurses_and_enforces_file_and_byte_limits`, `payload_symlink_entries_are_rejected`, `duplicate_extra_fat_paths_are_rejected` |
| 4 | P1 | Frida `session_token` derived from predictable sample hash + nanos + PID; per-run token written in plaintext to `D:\FRIDA.CMD` on the sample-readable payload disk; unused `next_tap` variable | `crates/studio-core/src/frida_bridge.rs`: `os_random_bytes` reads OS CSPRNG (`BCryptGenRandom` with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` on Windows, `/dev/urandom` on Unix); `generate_session_token` produces a 128-bit token (32 lowercase hex chars). The Frida launch command is now injected directly through the QMP keyboard control channel (`d:\frida-server.exe -l 0.0.0.0:27042 --token=<token>`); **`FRIDA.CMD` is no longer written** and no plaintext token is placed on the payload disk. Removed `next_tap`. | `session_token_uses_os_csprng_and_is_unique`, `frida_launch_command_has_no_disk_script_and_is_typeable`, `os_random_bytes_fills_buffer` |
| 5 | P2 | `static-disasm` could feed ARM/ARM64 or non-x86 PE bytes into the x86 `iced-x86` decoder; ELF entry lookup relied only on section headers (failed on stripped ELF) | `crates/studio-plugins/src/bin/static-disasm.rs`: explicit `CpuArchitecture { X86, X64, Arm, Arm64, Other }` with ELF `e_machine` and PE COFF machine mapping. `locate` returns `UnsupportedArchitecture` for ARM/ARM64/other ELF and non-x86/64 PE before any decoder call; `decode_x86` matches `CpuArchitecture::X86/X64` explicitly and refuses all others. ELF entry mapping now prefers `PT_LOAD` program headers (`p_vaddr`/`p_filesz`/`p_offset`) and falls back to section headers only when no program header maps the entry. | `architecture_enum_dispatch_is_explicit`, `stripped_elf64_entry_uses_pt_load_not_section_headers`, `arm32_and_arm64_elf_return_unsupported_architecture`, `non_x86_pe_is_rejected_before_decoder` |
| 6 | P2 | Unbounded JSON-line/frame reads on guest serial protocol could grow buffers without limit | `crates/studio-guest/src/lib.rs`: `MAX_FRAME_BYTES = 16 MiB`; `run_agent` uses a bounded line reader that retains at most `MAX_FRAME_BYTES`, clears/discards the oversized line to the next newline, replies `FRAME_TOO_LARGE`, and continues serving. `crates/studio-core/src/guest_runner.rs`: `GuestSession::request` uses `append_guest_frame_bytes`, which clears `acc` and returns an error when the accumulated frame exceeds `MAX_FRAME_BYTES` (same constant imported from `studio-guest`). | `bounded_reader_rejects_oversize_and_recovers_at_next_line`, `run_agent_rejects_frame_larger_than_max_and_keeps_serving`, `host_reader_rejects_oversized_frame_and_clears_buffer` |
| 7 | P2 | Analysis IR had no structural validation; `diff-verify` reported one broad `identical` flag that only compared claims/entities | `crates/studio-core/src/ir.rs`: `AnalysisIR::validate_ir()` checks non-empty unique Evidence IDs, every Claim evidence reference resolves, every Relation `from`/`to` resolves to an Entity and every Relation evidence reference resolves; returns all violations. `crates/studio-plugins/src/bin/diff-verify.rs`: IR diff summary now exposes `claimSetEqual`, `entitySetEqual`, `evidenceEqual`, `unknownsEqual`, `relationsEqual` and `overallStructuralEqual` (no broad `identical` for IR mode), includes added/removed evidence/unknowns/relations plus `originalValid`/`candidateValid` validation errors; raw/PE modes keep their mode-specific `identical`. | `validate_ir_accepts_consistent_ir`, `validate_ir_reports_duplicate_evidence_ids`, `validate_ir_reports_dangling_claim_and_relation_refs`, `structural_comparison_splits_all_dimensions`, `structural_comparison_reports_ir_validation_errors` |

## Verification results (this pass)

- `cargo test --workspace`: **103 passed / 0 failed**
  - `studio-core`: 85 (previous 67 + 3 `ir` + 4 `sample_disk` + 3 `frida_bridge` + 5 `guest_runner::hardening_tests` + 3 `broker`)
  - `studio-guest`: 6 (previous 4 + 2 frame-limit tests)
  - `studio-installer`: 4
  - `diff-verify`: 3 (previous 1 + 2 structural-split tests)
  - `static-disasm`: 5 (previous 1 + 4 architecture/ELF/PE tests)
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings** (exit 0).
- `cargo audit` 0.23.0: exit 0, **349 dependencies / 0 vulnerabilities**, 3 allowed unmaintained warnings (no fixed upgrade).
- `cargo deny check` 0.22.3: exit 0 (advisories/bans/licenses/sources ok; two `advisory-not-detected` warnings for ignored IDs).
- CycloneDX 0.5.10: exit 0, **8 SBOM JSONs** generated (studio-app 189, studio-core 44, studio-guest 16, studio-installer 189, studio-plugins 47, behavior-test-app 0, render-test-app 4, uia-test-app 3 components); generated files removed from the worktree.


## Live verification on real qcow2 (2026-12-23)

Host: Windows 10 Pro 22H2 build 19045; QEMU 11.2.0 (`runtime/qemu/qemu-system-x86_64.exe`, WHPX); local guest image `runtime/guest/windows/windows10-pro.qcow2` (8,976,990,208 B); release exe rebuilt from hardening tree (32,506,805 B, SHA-256 `DBB84C7403C72CF2...`; exact full hash in local build log). No VM image, model weight, or third-party sample was added to the repository.

### 1. Live `--guest-frida` with QMP direct command (no `FRIDA.CMD`)

Command: `OmniREStudio.exe --guest-frida --sample <dist>\runtime\uia-test-app.exe --duration 8 --accel whpx --data-dir <target\hardening-live\data-frida> --json`

- **Exit code 0**, elapsed **145.3 s**; report `status=confirmed`, **41** captured API calls, **6** distinct APIs (`CreateFileW`, `CreateWindowExW`, `GetProcAddress`, `LoadLibraryExW`, `RegOpenKeyExW`, `RegQueryValueExW`), **4** confirmed categories (`dynamic-load`, `file-system`, `gui`, `registry`), launched target PID `5676`, client errors `[]`.
- Frida server was detected in the guest **4 s after** the QMP-typed launch command log line; client authenticated with the per-run token and exited 0; no `D:\FRIDA.CMD` was created.
- Payload staging default worked: `payload-single/` contained only `uia-test-app.exe` (and `frida-server.exe` was added only as the extra adapter binary to the FAT disk). While the 202,375,168-byte FAT disk image existed, raw-byte inspection found **no `FRIDA.CMD`** and **no `--token=`** string. The generic substring `token=` exists inside `frida-server.exe` itself, not as a persisted command/token.
- QMP special characters in `d:\frida-server.exe -l 0.0.0.0:27042 --token=<32hex>` (`\`, `:`, `-`, `=`, space, lowercase hex) were all delivered correctly: the server launched with the expected `-l`/`--token` arguments and the host client authenticated successfully.
- After exit, `payload-single/` and `frida-sample-disk.img` were removed. Tasklist after the run: `INFO: No tasks are running which match the specified criteria.` (no residual `qemu-system-x86_64.exe`).
- Evidence capture: `docs/evidence/hardening-live/frida-qmp-live.json`.

### 2. Live resource-limited `--guest-action --broker`

Added CLI test plumbing in `crates/studio-app/src/main.rs`: `--guest-action <render-capture|gui-uia|frida> --broker [--memory-mb <mb>] [--timeout-ms <ms>] [--vcpu <n>] [--disk-gb <gb>]`. With `--broker` the CLI builds an `ActionEnvelope`/`SandboxProfile` and calls `ExecutionBroker::dispatch`, exercising the strict `min(action, profile)` budget and `run_guest_capability_with_limits`. Without `--broker`, the previous direct capability path is unchanged.

**2a. Success run with explicit limits** — `render.capture --broker --memory-mb 2048 --timeout-ms 240000 --vcpu 2 --disk-gb 32 --accel whpx`:
- **Exit code 0**, elapsed **88.4 s**; `status=frame_captured`, backend `qemu-qmp+serial-agent · dxgi-duplication`; artifact `render-evidence-v2.json` 1,220 B SHA-256 `b06b7aedf2df515efff375376ed945bca0966358023d637966e177d83b85fd86`.
- Observed live QEMU command line contained **`-m 2048 -smp 2`** (strict memory/vCPU budget actually reached QEMU; 2.2 GB working set at peak sample).
- After exit, 3 residual checks 1 s apart all reported **no `qemu-system-x86_64.exe`**; `GuestSession::shutdown()` + `Drop` completed cleanly (idempotent, no double kill/wait).
- Evidence: `docs/evidence/hardening-live/broker-limited-success.json`.

**2b. Early boot timeout cleanup** — same limits but `--timeout-ms 5000`:
- **Exit code 1**, elapsed **6.06 s** (no silent elevation to the old 30 s clamp): `VM_GUEST_AGENT_UNAVAILABLE: guest agent did not become ready within 5s`.
- QEMU PID `20528` was observed live with **`-m 2048 -smp 2`** and then terminated; after exit, **4** residual checks 1 s apart all reported **no `qemu-system-x86_64.exe`**. This exercises `ChildGuard`/early-return cleanup on a real qcow2 boot failure.
- Evidence: `docs/evidence/hardening-live/broker-limited-timeout-drop.json`.

**2c. Disk budget rejection** — same request with `--disk-gb 1`:
- **Exit code 1** in **0.08 s**, before QEMU spawn: `DISK_LIMIT_EXCEEDED: guest image ...windows10-pro.qcow2 is 8976990208 bytes > max_disk_gb budget 1073741824 bytes`; no qemu process.
- Evidence: `docs/evidence/hardening-live/broker-disk-limit.json`.

### Updated limitations after live pass
- One live Frida run and broker success/timeout/disk-budget spot checks now passed on the real qcow2; the full **10-run** fresh-snapshot WS1 acceptance matrix was not repeated in this hardening pass. Existing WS1–WS5 full matrices remain from code baseline `38b1b5f`.
- The release exe used for these live checks is a local build (`target/release/OmniREStudio.exe`); source-only GitHub publication policy is unchanged.

## Explicit limitations of this hardening pass

- **Live spot checks passed, full 10-run matrix not repeated.** One live `--guest-frida` run on the real qcow2 confirmed QMP-typed launch + token auth + `confirmed` status without `FRIDA.CMD`; broker success, 5 s early-timeout cleanup and disk-limit rejection spot checks passed with no residual QEMU. The 10-run WS1 acceptance matrix and WS2–WS5 matrices in `docs/11-health-audit.md` remain from code baseline `38b1b5f`.
- **Disk budget enforcement** is by rejecting attached guest image/snapshot/scratch-disk files whose byte length exceeds `max_disk_gb * GiB`; QEMU has no native per-disk quota flag for a `-snapshot` qcow2 overlay.
- **Frida token threat model:** the CSPRNG token is no longer written to a guest disk file; it is still transmitted as synthetic QMP keystrokes into the guest Run dialog. A malicious kernel-level keylogger inside a compromised guest could observe keystrokes, but a normal sample reading the payload disk cannot recover the token.
- **Symlink test skip:** `payload_symlink_entries_are_rejected` attempts to create a real symlink; on Windows without Developer Mode/`SeCreateSymbolicLinkPrivilege` creation may be rejected by the OS and the test logs a skip message. Symlink/reparse rejection runs on hosts where symlinks can be created (including Linux CI).
- **No new certification/100% claim.** These are engineering hardening fixes with bounded tests; Authenticode signing, independent penetration/isolation audit, live Ghidra validation, dual real llama-server inference and general third-party behavioral equivalence remain open as listed in `docs/11-health-audit.md`.

## Reproduce

```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit
cargo deny check
cargo cyclonedx --format json --manifest-path crates/studio-app/Cargo.toml --override-filename sbom
```

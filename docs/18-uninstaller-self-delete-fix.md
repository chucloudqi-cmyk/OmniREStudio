# Uninstaller Self-Deletion Regression Fix (v2.0-beta)

## Regression
The previous package acceptance recorded `verified.installerUninstaller.uninstallDirRemoved=false`:
- Installer exit 0 removed the payload files, but the install directory still contained `uninstall.exe` (1,247,610 bytes).
- A second uninstaller run correctly refused because the directory marker files (`OmniREStudio.exe`, `runtime/`, `uninstall.exe`) were already gone.
- The old uninstaller deleted every entry except itself, then spawned a detached hidden PowerShell after a fixed `Start-Sleep -Seconds 2` to `Remove-Item -LiteralPath '<dir>' -Recurse -Force -ErrorAction SilentlyContinue`, and exited immediately.

## Root cause
1. **Exit race**: the caller sees `uninstall.exe` exit long before the delayed PowerShell helper runs; any immediate directory check observes the leftover executable.
2. **Fragile helper startup**: hidden PowerShell startup is slow (cold start, .NET, AV/HIPS inspection) and can be delayed or terminated when the parent exits inside a job/console boundary. The fixed 2-second sleep had no handshake with the parent exit.
3. **Silent failure**: helper spawn errors and `Remove-Item` failures were discarded, so the uninstaller still exited 0.
4. **AV heuristic**: hidden-shell self-deletion is a behavior pattern that security products often inspect. (See the Huorong check below.)

## Fix (`crates/studio-installer/src/bin/omni-uninstaller.rs`)
- Removed the fixed 2-second hidden PowerShell self-delete.
- After deleting all non-self entries, the uninstaller spawns `cmd.exe /D /Q /S /C` with environment variables `OMNI_UNINSTALL_SELF_7F3A` and `OMNI_UNINSTALL_DIR_7F3A`. The script itself contains no interpolated path text, so spaces, apostrophes and other valid Windows path characters cannot break quoting or inject commands.
- The helper polls in a tight loop: `del /f /q "%SELF%"`; once the running image is unlocked by parent exit it runs `rd /s /q "%DIR%"` and exits when the directory no longer exists. There is no fixed sleep and cmd.exe starts far faster than PowerShell.
- The helper is launched with `CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB` (falls back to `CREATE_NO_WINDOW` if the caller job forbids breakaway) so it can survive a parent process/job teardown; stdio is redirected to NUL and its working directory is `%TEMP%`, so it never holds a handle on the install directory.
- Parent/helper handshake: the uninstaller sleeps 150 ms and checks `try_wait()`; if the helper exited prematurely (syntax/permission failure), it falls back to a PowerShell polling helper before returning.
- If both helpers fail to start, the uninstaller reports `UNINSTALL CLEANUP FAILED` and exits 1 instead of falsely reporting success. No files are written outside the install directory.
- Unit tests added: safe-directory marker checks, env-var-only helper script invariants (no fixed sleep, no PowerShell in the primary helper), self-path matching, absolute path handling.

## Verification
### Isolated fake-install test (`C:\Temp`) 
| Case | Exit | Removed at first check | Extra wait | Leftovers |
|---|---:|---|---:|---|
| `OmniREStudio-Installed` (no spaces) | 0 | true | 0.0 ms | none |
| `OmniRE Studio O'Brien` (spaces + apostrophe) | 0 | true | 0.0 ms | none |

Each fake install contained a 1 MiB model stub, nested runtime/data directory trees and ~50 log files; the directory disappeared before the test's first `Test-Path` after process exit.

### Final packaged installer/uninstaller retest (`dist/OmniREStudio_final`)
- Installer: exit 0, 6.99 s, 3,626 files / 11,735,610,465 bytes reported (3,626 files / 11,734,356,285 bytes on disk), selected model `qwen2.5-coder-1.5b-instruct-q4_k_m.gguf`, no danger signals, zero changes outside the target directory.
- Hash checks matched dist: `OmniREStudio.exe` sha256 `694a9238625b199b0c2da7eff80e15d183e5660d36cb2ade626d711d66b7c378`; `runtime/guest/windows/windows10-pro.qcow2` sha256 `80cff06b7e7e58d3d52106e75e26665c79e4cdcc9cf24c4b9996ca14271bc927`; both render-test-app binaries matched.
- Uninstaller: exit 0, 1.54 s, **`uninstallDirRemoved=true`**, `dirRemovedAtFirstCheck=true`, leftover list empty, 0.0 ms additional wait (first check after exit), parent directory no longer lists the install directory, zero changes in `%TEMP%` or the target parent.
- Final `uninstall.exe`: 1,254,751 bytes, sha256 `206046f301690776f2cb6846450b84892cd19655b5db681a7ba04d587223e3d2`.

## Huorong (火绒) alert check
During diagnosis, Huorong reported `ADV:Trojan/SelfRemove.BA` (Behavior-Based) and quarantined three temporary probe copies under `C:\Temp\selftest2-*\uninstall.exe` / `C:\Temp\selftest4-run\uninstall.exe` (about 5,060,7xx bytes each) — these were self-delete experiment binaries compiled only for this investigation, **not** the product uninstaller.
- Quarantine sizes/hashes match the probe binaries (`5,060,733` / `5,060,855` bytes), not `uninstall.exe` (1,247,610 bytes old, 1,254,751 bytes new).
- The real rebuilt `uninstall.exe` was not quarantined or flagged during the fake-install runs or the full 11.7 GB install/uninstall retest; Huorong quarantine entries did not increase after the tests.
- All diagnostic probe files under `C:\Temp` were removed after the investigation.
- The old hidden PowerShell self-delete was replaced by the standard `cmd.exe` delete/rmdir helper described above, which avoids hidden-shell self-removal behavior and writes no files outside the target directory.

## Update — final v2.0-beta package (after WS2 L3)
- Re-ran the full package test with the final `dist/OmniREStudio_final` (3,633 files, 11,761,662,886 bytes package on disk): installer exit 0 in 9.45 s, 3,633 files / 11,735,392,742 bytes reported, installed hashes matched dist (including the rebuilt `OmniREStudio.exe`, L3 D2D scripts and updated schema), zero outside-target changes; **uninstaller exit 0 in 2.70 s, `uninstallDirRemoved=true`, `dirRemovedAtFirstCheck=true`, leftovers none**. The same `uninstall.exe` binary (1,254,751 bytes, sha256 `206046f301690776f2cb6846450b84892cd19655b5db681a7ba04d587223e3d2`) was used.

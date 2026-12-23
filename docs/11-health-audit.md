# Health and Release Audit

## Verdict
This is a working v0.1.0 engineering prototype. It is **not** a 100% reverse-engineering solution and has **no authoritative certification**.

## Passed
- Installer/uninstaller on the final 11.76 GB package: 3,652 files, installed hashes matched dist, no writes outside target; uninstaller removed the directory completely (`uninstallDirRemoved=true`, no leftover); exact byte counts and timings in `BUILD-INFO.json`.
- Static analysis, self-test, 77 workspace tests, clippy `-D warnings`, `cargo audit`, `cargo deny check`, CycloneDX SBOM generation, 68-seed knowledge loading and `record-sample` ingestion.
- Frida guest automation verified 10/10 fresh-snapshot runs (pre-authorized firewall rules, fixed launch path, per-run token).
- WS2 L2 D3D11 pipeline trace (`pipeline-partial`): real Present/ClearRenderTargetView/Draw* events captured via Frida against `render-test-app-d3d11.exe`, evidence schema-validated, limitations documented.
- WS2 L3 D2D pipeline trace (`pipeline-partial`): real D2D1CreateFactory/BeginDraw/Clear/FillRectangle/EndDraw events captured via Frida `d2d1.dll` and `ID2D1RenderTarget`/`ID2D1DeviceContext` COM vtable hooks against `render-test-app-d2d.exe`; no D3D11 events substituted; evidence schema-validated; DeviceContext vtable hooks smoke-tested with an unshipped probe.
- WS4 BehaviorSpecV2 + clean-room guard + differential runner verified (bounded) on the self-authored benign CLI `examples/behavior-test-app`: 21 real evidence records, schema-valid `BehaviorSpecV2`, 6/6 clean-room checks, `DifferentialReport { cases: 10, passed: 10, failed: 0, mismatches: [] }`, Rust and Python skeletons both 10/10, verdict `verified` at threshold 1.0; `--reconstruct` remains the static-dossier only.
- WS5 model router + tools: `ModelProfileManifest` (1-2 user models, SHA-256 streaming verification, planner/code/reviewer routing, independent reviewer preference, loopback-only endpoints), official Ghidra headless tool pack + `GhidraHeadlessAdapter` returning unified `ToolRunResult`, and attested user-supplied IDA / Binary Ninja / BinDiff manifests; 6 built-in tool packs total and no multi-model weights bundled.
- Repository secrets scan and garbled-text scan: clean. No VM images, samples, model weights or binaries committed.

## Partial or open
- Render capture L0 GDI, L1 DXGI Desktop Duplication, L2 D3D11 and L3 D2D pipeline traces (`pipeline-partial`) are verified; `pipeline-complete` and tracing of arbitrary third-party D3D11/D2D applications remain open. L2/L3 do not capture pixels; D2D exposes no shader bytecode. UI Automation is verified for Control View + authorized pattern actions. WS4 behavioral verification covers only the self-authored benign CLI and its 10 declared probe cases; general third-party behavioral reimplementation remains partial. WS5: live Ghidra was not installed on the build host (unavailable path and fake-install harness verified only); simultaneous inference against two live llama-server processes was not exercised; commercial adapters remain attestation-only and unexecuted.
- Frida guest transport still uses SLIRP `restrict=on` + loopback hostfwd; virtio-serial/COM transport and a Rust `frida-core` bridge remain follow-ups.
- No code signing, external security audit or reproducible-build certification yet.
- Huorong `ADV:Trojan/SelfRemove.BA` alerts observed during diagnosis were traced to temporary self-delete probe binaries under `C:\Temp`, not the shipped uninstaller; probes were removed and the product uninstaller was not flagged in product tests.

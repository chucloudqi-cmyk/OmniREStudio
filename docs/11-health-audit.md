# Health and Release Audit

## Verdict
This is a working v0.1.0 engineering prototype. It is **not** a 100% reverse-engineering solution and has **no authoritative certification**.

## Passed
- Installer/uninstaller on the final 11.7 GB package: 3,626 files, installed hashes matched dist, no writes outside target; uninstaller removed the directory completely (`uninstallDirRemoved=true`, no leftover).
- Static analysis, self-test, 49 workspace tests, clippy `-D warnings`, `cargo audit`, `cargo deny check`, CycloneDX SBOM generation, 68-seed knowledge loading and `record-sample` ingestion.
- Frida guest automation verified 10/10 fresh-snapshot runs (pre-authorized firewall rules, fixed launch path, per-run token).
- WS2 L2 D3D11 pipeline trace (`pipeline-partial`): real Present/ClearRenderTargetView/Draw* events captured via Frida against `render-test-app-d3d11.exe`, evidence schema-validated, limitations documented.
- Repository secrets scan and garbled-text scan: clean. No VM images, samples, model weights or binaries committed.

## Partial or open
- Render capture L0 GDI, L1 DXGI Desktop Duplication and L2 D3D11 pipeline trace (`pipeline-partial`) are verified; `pipeline-complete`, L3 D2D and tracing of arbitrary third-party D3D11 applications remain open. L2 does not capture pixels or shader disassembly. UI Automation is verified for Control View + authorized pattern actions; no behavioral reimplementation.
- Frida guest transport still uses SLIRP `restrict=on` + loopback hostfwd; virtio-serial/COM transport and a Rust `frida-core` bridge remain follow-ups.
- No code signing, external security audit or reproducible-build certification yet.
- Huorong `ADV:Trojan/SelfRemove.BA` alerts observed during diagnosis were traced to temporary self-delete probe binaries under `C:\Temp`, not the shipped uninstaller; probes were removed and the product uninstaller was not flagged in product tests.

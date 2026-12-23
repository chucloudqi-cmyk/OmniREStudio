# Implementation Status (v0.1.0)

## Verified
- Static analysis for PE/ELF and JS/TS with Analysis IR, evidence and claims.
- Local model pipeline: 7 stages / 8 roles; **49 workspace tests pass / 0 failed** (studio-core 39, studio-guest 4, studio-installer 4, diff-verify 1, static-disasm 1).
- Linux TCG guest selftest: 7/7, including QMP savevm/loadvm rollback.
- Windows guest agent: ping, sysinfo, process/module/window inventory and GDI capture; slimmed guest runs 96 processes.
- Sample loop, Dashboard/Render display and `verified-behavior` knowledge ingestion.
- COM UI Automation Control View tree (`uia_dump_tree`) and authorized pattern actions (`uia_invoke`), verified end-to-end in the guest against the self-authored Win32 regression app (`full_uia`); invalid/failed UIA falls back to `win32-window-list`.
- Frida automation: pre-authorized guest firewall rules, per-run token and 10/10 fresh-snapshot automated acceptance runs (798-825 API calls, 9 distinct APIs, 5 confirmed categories per run).
- Installer/uninstaller retested on the local 11.7 GB package: **3,626 files / 11,735,610,465 bytes**, outside-target changes 0, installed hashes match dist; **uninstaller exit 0, uninstallDirRemoved=true, directory completely removed with no leftover** (see `18-uninstaller-self-delete-fix.md`).
- WS2 L2 D3D11 pipeline trace (`pipeline-partial`): Frida 17.32.1 captured real `Present` / `ClearRenderTargetView` / `Draw*` events from `examples/render-test-app` (`render-test-app-d3d11.exe`): 5 frames, 64 events (5 Present, 5 ClearRenderTargetView, 15 Draw*, 2 DXBC shaders, 18 hooked APIs), schema-valid `render-evidence.v2` (see `17-ws2-l2-d3d11-pipeline-trace.md`).

## Partial
- `render-capture` supports L0 GDI (`pixels-only`), L1 DXGI Desktop Duplication (`frame-only`) and L2 D3D11 pipeline trace (`pipeline-partial`, host-local Frida COM-vtable hooks). L2 has no pixel readback, does not trace every D3D11 method/command list, identifies shaders by DXBC length + FNV-1a hash only, and is verified only on the self-authored D3D11 regression target. `pipeline-complete` and L3 D2D are not implemented. `gui-uia` covers Control View only (no Raw/Content views or event subscription).
- Frida guest transport still uses SLIRP `restrict=on` + loopback hostfwd; virtio-serial/COM transport and a Rust `frida-core` bridge remain follow-ups.

## Not implemented
- `pipeline-complete`, L3 D2D pipeline trace, full UI Automation, behavioral reimplementation, 100% coverage or external certification.

# Implementation Status (v0.1.0)

## Verified
- Static analysis for PE/ELF and JS/TS with Analysis IR, evidence and claims.
- Local model pipeline: 7 stages / 8 roles; 35 release tests pass.
- Linux TCG guest selftest: 7/7, including QMP savevm/loadvm rollback.
- Windows guest agent: ping, sysinfo, process/module/window inventory and GDI capture; slimmed guest runs 96 processes.
- Sample loop, Dashboard/Render display and `verified-behavior` knowledge ingestion.
- Installer/uninstaller tested on the local 11.25 GB package: 3,592 files, 11,770,684,873 bytes, no writes outside target; uninstall removed the directory.

## Partial
- Frida API hooks work in a manual diagnostic (796 calls / 9 APIs with arguments), but automated guest firewall/UAC acceptance is not reliable.
- `render-capture` is DWM desktop GDI capture only; `gui-uia` is an `EnumWindows` inventory.

## Not implemented
- D3D11/D2D pipeline capture, full UI Automation, behavioral reimplementation, automated Frida confirmation, 100% coverage or external certification.


# Frida Automation v2.0-alpha Acceptance Record

**Status: PASS — automated `--guest-frida` is verified in the local guest image.**

## Changes verified
- Firewall rules were baked into the Windows guest base image by running the provisioning script elevated once and shutting down cleanly:
  - `OmniRE Frida Server` — inbound TCP 27042, any profile;
  - program rules for `D:\frida-server.exe` and `C:\OmniRE\frida-server.exe`;
  - the provisioning log is kept in the local acceptance artifacts.
- Runtime UAC/firewall keyboard automation was removed from `frida_bridge.rs`.
- frida-server is launched from the fixed path `D:\frida-server.exe` and requires a per-run random `--token`; the host client passes the token through `RemoteDeviceOptions.token`.
- **Hardening update (post-`v2.0.0-rc`, see `docs/22-hardening-audit-fixes.md`):** the token is now generated from the OS CSPRNG (128-bit, 32 hex chars) and the launch command is injected directly through the QMP keyboard control channel (`d:\frida-server.exe -l 0.0.0.0:27042 --token=<token>`); `D:\FRIDA.CMD` is no longer written, so the token is not persisted on the payload disk. The 10-run table below is the original acceptance from code baseline `38b1b5f`; a live guest re-run after this hardening change is pending.
- `GetProcAddress` argument capture now reports ordinals as `#<ordinal>` and names as strings.

## 10-run fresh-snapshot acceptance
Each run used a fresh QEMU snapshot, the updated guest image, a new data directory and a private Windows GUI test sample (not included in this repository).

| Run | Status | API calls | Distinct APIs | Confirmed categories | Seconds |
|---|---|---:|---:|---:|---:|
| 1 | confirmed | 798 | 9 | 5 | 111.6 |
| 2 | confirmed | 798 | 9 | 5 | 109.4 |
| 3 | confirmed | 807 | 9 | 5 | 118.3 |
| 4 | confirmed | 798 | 9 | 5 | 97.5 |
| 5 | confirmed | 798 | 9 | 5 | 96.1 |
| 6 | confirmed | 798 | 9 | 5 | 94 |
| 7 | confirmed | 825 | 9 | 5 | 96.1 |
| 8 | confirmed | 807 | 9 | 5 | 94 |
| 9 | confirmed | 798 | 9 | 5 | 115.9 |
| 10 | confirmed | 798 | 9 | 5 | 135.1 |

**Result: 10/10 confirmed**; API calls 798-825; 9 distinct APIs in every run; 5 confirmed categories (dynamic-load, file-system, gui, registry, steam-runtime) in every run; duration 94-135.1 s.

A direct run of the final rebuilt executable returned process exit code 0 with 798 calls / 9 APIs / 5 confirmed categories.

## Notes and remaining limits
- The PowerShell acceptance harness recorded process exit codes as null (`Start-Process` handle behavior); every run produced a confirmed report and the client log reports `exit=0`.
- Frida transport still uses QEMU SLIRP `restrict=on` + loopback hostfwd to TCP 27042. Replacing it with a virtio-serial/COM transport remains a v2.0 follow-up.
- Hooks cover the fixed Windows API allowlist; this is observed API behavior, not proof of intent.
- The guest image is local-use-only and is not in the repository.


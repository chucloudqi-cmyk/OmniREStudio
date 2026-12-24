# VirtIO-serial Runtime Primary Path — Driver Provisioning & 10/10 Acceptance (v3.1 mainline)

**Status: PASS — 10/10 fresh-snapshot runs confirmed.** Post-v3.0.0 v3.1 mainline work on a local Windows 10 guest image. The immutable v3.0.0 tag/release notes and the historical blocked probe `docs/evidence/m1-runtime/virtio-serial-probe.json` remain unchanged.

## What was blocking

QEMU already exposed `-device virtio-serial-pci -device virtserialport,chardev=omni_rt,name=omni-runtime`, and the guest agent already supported `--runtime-server --virtio` opening `\\.\Global\omni-runtime`. The local Windows 10 qcow2 had no vioser driver, so the guest agent exited shortly after launch. That is the state recorded by `docs/evidence/m1-runtime/virtio-serial-probe.json` for v3.0.0.

## Driver provisioning (local guest only; no binaries committed)

- **Source:** official Fedora virtio-win stable package `virtio-win-gt-x64.msi` (virtio-win 0.1.302-1) — 4,887,552 B, SHA-256 `4f4388468a7ac5286bd1f1924ef02e7281a60a600390a7cfcfd55809efc0889f`; extracted into a local working directory only.
- **Driver package:** Red Hat `vioser_w10_amd64.inf`, driver version **100.103.104.30200** (07/22/2026).
  - `vioser.inf` — 2,607 B, SHA-256 `0fd13dfa960255f37f143ed6bada40a50f61959f06b3d4f5cbc45ff16b7afd3b` (INF itself has no Authenticode; covered by catalog).
  - `vioser.sys` — 93,848 B, SHA-256 `1c441f4de038ec9258ef2deb62968f49b7db5d89f0b8f5aec50f83b8112c5410`; Get-AuthenticodeSignature: **Valid**.
  - `vioser.cat` — 12,262 B, SHA-256 `938dc756bb079a509f9761d49ac44a5abf1fa57e06c7e05985d60785811727ec`; Get-AuthenticodeSignature: **Valid**, signer **Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation**.
- **Install:** booted a qcow2 overlay with the virtio-serial device attached and ran elevated `pnputil /add-driver vioser.inf /install` inside the guest (exit 0, published name `oem2.inf`); committed the overlay into the base qcow2 with `qemu-img commit` (and verified base/overlay equality with `qemu-img compare`).
- **Persisted device:** `VirtIO Serial Driver`, class System, status **OK**, problem `CM_PROB_NONE`; service `VirtioSerial` Start=3, image `\SystemRoot\System32\drivers\vioser.sys`; instance `PCI\VEN_1AF4&DEV_1003&SUBSYS_00031AF4&REV_00\...`.
- **Device path test:** elevated Win32 `CreateFileW` on `\\.\Global\omni-runtime` (GENERIC_READ|GENERIC_WRITE) succeeded with both share-mode 0 and 3. A non-elevated launch returned Windows **error 5 (access denied)**.

## Elevation finding and code change

Upstream vioser creates its child ports with the admin-only SDDL `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`; the auto-login administrator's filtered token cannot open the port. The original selftest typed `omni-guest-agent.exe --runtime-server --virtio` directly into Win+R, so the agent exited with OS error 5.

- For `RuntimeChannelMode::VirtioSerial`, the selftest now writes a tiny launcher `OMNI-RT.CMD` into the disposable FAT32 payload disk and types `d:\omni-rt.cmd`. The launcher starts the agent with `Start-Process ... -Verb RunAs`.
- `launch_runtime_agent(..., accept_uac)` polls for the new agent PID and injects QMP **Alt+Y** every ~1.1 s (max 14 presses) to accept the UAC consent prompt; it stops as soon as the elevated agent appears. The COM2 fallback path is unchanged and needs no elevation.
- `payloadDiskEntries` for virtio runs: ['OMNI-GUEST-AGENT.EXE', 'OMNI-RT.CMD'].

## Acceptance results — VirtIO-serial primary 10/10

Command driver: `scripts/guest_runtime_acceptance.py --transport virtio --runs 10`, driving the release CLI `OmniREStudio.exe --guest-runtime-selftest <local qcow2> --agent-exe <omni-guest-agent.exe> --virtio --json`.

- Final status: **confirmed** — **10/10** runs passed.
- Every run: QEMU `-snapshot`, disposable FAT disk containing only `OMNI-GUEST-AGENT.EXE` + `OMNI-RT.CMD`, `hello` protocol 1, ping, 65,536-byte echo (single-frame), QPC handshake, heartbeat, shutdown, zero residual host QEMU/Frida processes.
- Echo: min **1334 ms**, median **1367 ms**, max **1381 ms** (host-side pacing is still applied on this path; see limits).
- Run duration: min **80,267 ms**, median **88,110 ms**, max **101,118 ms**; total **900.8 s**.
- Guest image SHA-256: `a3ce4f9e0112396bb0c18b5984427379ae6bdd67a8782e10a57b9fda341f7a52`; guest agent SHA-256: `daa34d1004d765a42b14253e4fdf4af2dd360f39433b5bac1db007077f9a7dc3`.
- Evidence: `docs/evidence/m1-runtime/virtio-serial-acceptance-10x-report.json` (aggregate plus all 10 embedded run reports); provisioning metadata `docs/evidence/m1-runtime/virtio-serial-driver-install.json`.

| Run | Exit | Duration ms | Echo ms | Fresh snapshot | Token persisted | Residual QEMU/Frida | Result |
|---:|---:|---:|---:|---|---|---|---|
| 1 | 0 | 91,449 | 1334 | True | False | 0/0 | PASS |
| 2 | 0 | 87,068 | 1377 | True | False | 0/0 | PASS |
| 3 | 0 | 87,916 | 1354 | True | False | 0/0 | PASS |
| 4 | 0 | 86,303 | 1367 | True | False | 0/0 | PASS |
| 5 | 0 | 80,267 | 1364 | True | False | 0/0 | PASS |
| 6 | 0 | 101,118 | 1363 | True | False | 0/0 | PASS |
| 7 | 0 | 95,164 | 1375 | True | False | 0/0 | PASS |
| 8 | 0 | 91,383 | 1381 | True | False | 0/0 | PASS |
| 9 | 0 | 88,304 | 1368 | True | False | 0/0 | PASS |
| 10 | 0 | 81,802 | 1370 | True | False | 0/0 | PASS |

## Honest boundaries

- Provisioned in this local Windows 10 guest image only; other Windows guests need a compatible signed vioser driver provisioned separately.
- The vioser port is admin-only; the virtio runtime path relies on UAC acceptance through QMP keyboard injection. That is more fragile than a non-interactive elevated service and should be replaced before broader production use.
- COM2 write pacing (512 B chunks / 10 ms) is still applied to both transports in `accept_runtime_client`; virtio correctness is verified, but the ~1.3 s echo timing is pacing-bound, not a raw virtio throughput measurement.
- A full 16 MiB single-frame virtio transfer is not part of this 10-run acceptance. COM2 fallback and its v3.0.0 10/10 evidence are unchanged.

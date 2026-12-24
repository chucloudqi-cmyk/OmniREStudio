# VirtIO-serial Runtime Primary Path — Signed Driver, Unpaced Stream & Scheduled-Task Launch (v3.1 mainline)

**Status: PASS — 10/10 fresh-snapshot runs confirmed, with COM2-only write pacing and a pre-provisioned SYSTEM scheduled task replacing QMP Alt+Y UAC automation.** Post-v3.0.0 v3.1 mainline work on a local Windows 10 guest image. The immutable v3.0.0 tag/release notes and the historical blocked probe `docs/evidence/m1-runtime/virtio-serial-probe.json` remain unchanged.

## What changed in this follow-up

### 1. VirtIO-serial is unpaced; COM2 keeps its UART pacing
- `runtime_write_pacing(mode)` returns `Some((512 B, 10 ms))` only for `RuntimeChannelMode::Com2`; `VirtioSerial` returns `None`.
- `accept_runtime_client_for()` applies pacing only to COM2. The COM2 fallback still uses the 16550 profile and chunked-ACK large transfers; VirtIO-serial stream writes are no longer throttled.
- **64 KiB single-frame echo: 1,367 ms median (paced) → 2 ms median unpaced** (10-run acceptance range **1–44 ms**; final-binary spot check **2 ms**).
- **Large-frame reliability boundary:** exploratory unpaced 1 MiB and 4 MiB single-frame echoes were **intermittent** — 3/7 exploratory runs completed (22–126 ms) while 4/7 timed out at 90 s. They are **not** part of acceptance and **not claimed as verified**; single frames above 64 KiB need guest-side write chunking / fuller flow control (see `virtio-serial-large-frame-probe.json`).

### 2. Scheduled task replaces QMP Alt+Y UAC acceptance
- The guest image now contains scheduled task **`OmniREVirtioRuntime`**: principal **NT AUTHORITY\SYSTEM (S-1-5-18)**, RunLevel **HighestAvailable**, trigger **AtStartup (BootTrigger)**, action `cmd.exe /c "C:\ProgramData\OmniRE\virtio-runtime.cmd"`.
- The wrapper waits up to ~180 s for `D:\omni-virtio-agent.exe` on the disposable payload disk, then runs `D:\omni-virtio-agent.exe --runtime-server --virtio` elevated and retries after nonzero exit (for example while the driver is still initializing). If the payload disk has no `omni-virtio-agent.exe`, it exits silently, so COM2/Frida/render payloads are unaffected.
- The host VirtIO path now simply waits for the `omni-virtio-agent.exe` PID via the COM1 guest agent's `proc_list` and accepts the runtime chardev connection. **No QMP keyboard input, no UAC consent prompt, and no Alt+Y are used on the virtio path.** The `qmp_send_qcodes` helper and `accept_uac` loop were removed.
- Reprovision script for another guest image (text only; no binaries): `scripts/guest/provision-virtio-runtime.ps1`.

## Driver provisioning (local guest only; no binaries committed)

- **Source:** official Fedora virtio-win stable package `virtio-win-gt-x64.msi` (virtio-win 0.1.302-1) — 4,887,552 B, SHA-256 `4f4388468a7ac5286bd1f1924ef02e7281a60a600390a7cfcfd55809efc0889f`.
- **Driver package:** Red Hat `vioser_w10_amd64.inf`, version **100.103.104.30200** (07/22/2026).
  - `vioser.inf` — 2,607 B, SHA-256 `0fd13dfa960255f37f143ed6bada40a50f61959f06b3d4f5cbc45ff16b7afd3b` (INF itself is unsigned; covered by catalog).
  - `vioser.sys` — 93,848 B, SHA-256 `1c441f4de038ec9258ef2deb62968f49b7db5d89f0b8f5aec50f83b8112c5410`; Get-AuthenticodeSignature: **Valid**.
  - `vioser.cat` — 12,262 B, SHA-256 `938dc756bb079a509f9761d49ac44a5abf1fa57e06c7e05985d60785811727ec`; Get-AuthenticodeSignature: **Valid**, signer **Microsoft Windows Hardware Compatibility Publisher, O=Microsoft Corporation**.
- **Guest result:** `VirtIO Serial Driver` status **OK**, problem `CM_PROB_NONE`; service `VirtioSerial` Start=3, image `\SystemRoot\System32\drivers\vioser.sys`; elevated `CreateFileW` on `\\.\Global\omni-runtime` succeeds (share 0 and 3). Non-elevated opens return Windows error 5 because vioser child ports use admin-only SDDL; the SYSTEM scheduled task supplies the required elevated context.
- **Guest image SHA-256 (driver + task provisioned):** `60af0ea6d48db244a9980806684368f55c12857865e8e4cc8f219ab638d12968`; guest agent SHA-256: `daa34d1004d765a42b14253e4fdf4af2dd360f39433b5bac1db007077f9a7dc3`. The qcow2 and driver files are local-use-only and not committed.

## Acceptance results — unpaced VirtIO-serial + scheduled task, 10/10

Command driver: `scripts/guest_runtime_acceptance.py --transport virtio --runs 10`, driving `OmniREStudio.exe --guest-runtime-selftest <local qcow2> --agent-exe <omni-guest-agent.exe> --virtio --json`.

- Final status: **confirmed** — **10/10** runs passed.
- Every run: QEMU `-snapshot`, disposable payload disk containing only `OMNI-VIRTIO-AGENT.EXE`, SYSTEM scheduled-task launch (events explicitly record no QMP keyboard/UAC injection), `hello` protocol 1, ping, 65,536-byte single-frame echo, QPC handshake, heartbeat, shutdown, zero residual host QEMU/Frida processes.
- Echo: min **1 ms**, median **2 ms**, max **44 ms** (was 1,334 / 1,367 / 1,381 ms with COM2 pacing applied to virtio).
- Run duration: min **72,342 ms**, median **81,220 ms**, max **96,719 ms**; total **821.5 s**.
- Evidence: `docs/evidence/m1-runtime/virtio-serial-acceptance-10x-report.json` (aggregate plus all 10 embedded run reports); provisioning metadata `docs/evidence/m1-runtime/virtio-serial-driver-install.json`; final-binary 64 KiB spot check `docs/evidence/m1-runtime/virtio-serial-selftest-64kib-unpaced.json`; exploratory large-frame probe `docs/evidence/m1-runtime/virtio-serial-large-frame-probe.json`.

| Run | Exit | Duration ms | Echo ms | Fresh snapshot | Token persisted | Residual QEMU/Frida | Result |
|---:|---:|---:|---:|---|---|---|---|
| 1 | 0 | 85,779 | 2 | True | False | 0/0 | PASS |
| 2 | 0 | 81,429 | 2 | True | False | 0/0 | PASS |
| 3 | 0 | 81,011 | 3 | True | False | 0/0 | PASS |
| 4 | 0 | 96,719 | 9 | True | False | 0/0 | PASS |
| 5 | 0 | 85,673 | 2 | True | False | 0/0 | PASS |
| 6 | 0 | 84,235 | 44 | True | False | 0/0 | PASS |
| 7 | 0 | 72,998 | 1 | True | False | 0/0 | PASS |
| 8 | 0 | 72,342 | 1 | True | False | 0/0 | PASS |
| 9 | 0 | 77,050 | 2 | True | False | 0/0 | PASS |
| 10 | 0 | 73,978 | 1 | True | False | 0/0 | PASS |

### Single-frame echo comparison

| Payload | Mode | Pacing | Duration | Notes |
|---:|---|---|---:|---|
| 64 KiB (65,536 B) | single-frame | COM2 pacing applied on virtio (previous) | 1,367 ms median (10-run) | previous v3.1 acceptance; superseded |
| 64 KiB (65,536 B) | single-frame | unpaced virtio | **2 ms median** (1–44 ms, 10-run) | current verified acceptance scope |
| 1 MiB / 4 MiB (exploratory) | single-frame | unpaced virtio | 3/7 completed (22–126 ms); 4/7 timed out at 90 s | **not reliable / not claimed**; needs flow-control or guest-side chunked writes |

## COM2 fallback regression spot check

After the pacing/launch refactor, one fresh-snapshot COM2 run passed: `status = confirmed`, 65,536-byte chunked-ack echo in 3812 ms, residual QEMU/Frida 0/0 (`docs/evidence/m1-runtime/com2-selftest-post-v31-refactor.json`). The v3.0.0 COM2 10/10 and 9/9 fault-matrix evidence remain historical baselines.

## Honest boundaries

- Provisioned in this local Windows 10 guest image only; other Windows guests need the signed vioser driver and an equivalent elevated launcher (`scripts/guest/provision-virtio-runtime.ps1`).
- The scheduled task is pre-provisioned guest configuration, not code shipped in the repository; it runs as SYSTEM at startup and silently exits when `D:\omni-virtio-agent.exe` is absent.
- COM2 still uses 512 B / 10 ms host write pacing and chunked-ACK large transfers; the unpaced VirtIO-serial results apply to VirtIO-serial only.
- 64 KiB is the verified acceptance payload. Exploratory 1 MiB / 4 MiB single-frame runs were intermittent (timeouts) and are explicitly not claimed; a host concurrent-write experiment did not eliminate the boundary and was reverted.
- VirtIO live fault-injection matrix, longer soak runs, and non-interactive orchestration across other Windows versions remain follow-up work.

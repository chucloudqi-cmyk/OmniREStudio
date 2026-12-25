# Workbench UI Surface Empty State, Status Sync and Release Console (v3.1 mainline)

**Scope:** `crates/studio-app/src/ui_surface.rs`, `ui.rs`, `main.rs`, plus runtime auto-discovery candidates in `studio-core` (`guest_runner.rs`, `broker.rs`, `toolpack.rs`).

## 1. UI Surface is no longer a generic fake Dock

Previously any binary with a static `gui` or `render` claim auto-opened the `UI Code` / `UI Surface` tabs and rendered the hard-coded DemoApp / Dock simulation. That was misleading for unrelated software (for example `SodaMusicLauncher.exe`).

New state model in `ui_surface.rs`:

| State | Condition | UI behaviour |
|---|---|---|
| `DedicatedAppModel` | `is_dock_sample(ir)` matches a dedicated self-authored/app model (`private_sample`, `demoapp`, `dockfinder`) | Existing simulated Dock surface is allowed and explicitly badge-labelled `SIMULATED` / `STATIC-DERIVED` / `NOT RUNTIME`. |
| `RuntimeCaptured` | `runtime_captured(ir) == true`: AnalysisIR has `GuestObserved` evidence whose kind/title/tags indicate API sequence, Frida, render, window, UIA or capture | No generic fake Dock painter; shows an honest “Guest runtime evidence detected” panel and points to Render Graph / Evidence. |
| `Empty` | No runtime capture and no dedicated app_model | Shows **“暂无真实运行时画面 / 请启动 Guest 动态捕获”** placeholder with only real static clue counts (GUI claims / imports / strings) and buttons to Runtime or Settings. No DemoApp / Dock / launcher strip is rendered. |

- `has_ui_surface_profile(ir)` now returns true only for `DedicatedAppModel` or `RuntimeCaptured`. Static `gui`/`render` claims alone no longer auto-select the UI tabs: unknown PE binaries open on **Hex / Graph** (or **Strings / Disassembly / Imports / Evidence** when selected by the user).
- The top “UI Inspector · simulated” button is hidden in the `Empty` state; the right `UI Surface` tab still shows the honest empty placeholder if clicked.
- `mapped_ui_lines(false, ...)` returns an empty list; generic fake mapping lines (including “Dock / launcher strip”) are removed. The dock-specific demo mapping only renders for `DedicatedAppModel`.
- Unit tests in `ui_surface.rs` assert: a sample with only a static `gui` claim is `Empty`; `mapped_ui_lines(false, ...)` is empty; a MyDockFinder target is `DedicatedAppModel`; a `GuestObserved` `api-sequence` evidence record switches to `RuntimeCaptured`.

### SodaMusicLauncher.exe static verification (no VM)

Fresh `--analyze` run on the local sample `D:/Users/RedMi/AppData/Local/Programs/Soda Music/SodaMusicLauncher.exe` (not committed):

- Format `pe`, 1,198,456 bytes, SHA-256 `91e7cfe5d24eeec1a3dbe8219e57b37fabbb9b024cef5f3474a8c968cce0954e`.
- **242 entities**: 160 imports, 12 libraries, 60 extracted string entities; **8 Claims** and **5 Evidence** records; `dynamicExecuted=false`.
- Real libraries include `ADVAPI32.dll`, `IPHLPAPI.DLL`, `KERNEL32.dll`, `NETAPI32.dll`, `OLEAUT32.dll`, `SHELL32.dll`, `SHLWAPI.dll`, `USER32.dll`, `USERENV.dll`, `WINHTTP.dll`, `WINMM.dll`, `ole32.dll`; imports include `CreateProcessAsUserW`, `OpenProcessToken`, `RegOpenKeyExW`, `FindWindowExW`, `WinHttpOpen`, `SetWindowsHookExW`, etc.
- Claims are real static import clues for `dynamic-load`, `file-system`, `gui`, `network`, `potential-hooking`, `process-control`, `process-memory`, `registry`.
- Grep of the generated IR/report found **no** `DemoApp`, `Dock / launcher strip`, `dock_shelf` or `MyDockFinder` tokens. Workbench now opens on Hex + Graph and shows the real PE bytes, libraries and evidence.
- Note: the string entity list is the bounded static extraction (60 string entities; evidence summary reports the 400-string scan cap); it may include compiler/crypto constants and is not a semantic string deobfuscation.

## 2. Settings Save & Apply and live status synchronization

- Settings now has an explicit **保存并应用 / Save & Apply** button. It writes `data/config/ui.json`, pushes paths to the process environment and immediately re-runs `probe_qemu()` + guest evidence probes. Text edits still auto-save, and the periodic 2-second probe refreshes status automatically.
- **Bottom status bar:** `OFFLINE/ONLINE · profile · QEMU 就绪/缺失 · Guest 镜像 就绪/缺失 · WHPX 就绪/不可用`. QEMU and Guest image values are derived from the live `VmProbe`; WHPX uses the actual `whpx_acceleration` state (previously it incorrectly reused `vm_probe.ready`).
- **Left sidebar:** Guest image uses `guest_image_ready`; Dynamic execution now follows real state: `就绪` (green) when QEMU + guest image + WHPX are ready, `需开启 WHPX` (amber) when QEMU + image are ready but WHPX is unavailable, otherwise `故障关闭` (fail-closed).
- **Runtime page:** the hard-coded “WHPX unavailable on this host” row now displays the real probe value; QEMU badge no longer hard-codes a version string.
- **Auto-discovery:** `dist/OmniREStudio_final/runtime` is now also searched (relative to the executable and working directory) for QEMU, the Windows qcow2 image, plugin executables and runtime roots, alongside explicit Settings paths (`OMNI_QEMU_PATH`, `OMNI_QEMU_IMAGE`).

### Host probe verification

```text
OmniREStudio.exe --doctor --json   (no QEMU/image env override; repo cwd)
  qemuAvailable      = true
  qemuPath           = .../dist/OmniREStudio_final/runtime/qemu/qemu-system-x86_64.exe
  guestImageReady    = true
  guestImageSource   = .../dist/OmniREStudio_final/runtime/guest/windows/windows10-pro.qcow2
  whpxAcceleration   = "available (whpx)"
  ready              = true
```

## 3. Release GUI subsystem and CLI console output

- `main.rs` starts with `#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]`: release builds use the Windows GUI subsystem (no black console window on double-click); debug builds remain console-subsystem for local logs.
- `attach_parent_console_if_cli()` runs first in `main()`. When any argument is present on Windows it calls `AttachConsole(ATTACH_PARENT_PROCESS = 0xFFFF_FFFF)` so `--version`, `--doctor --json`, `--analyze`, etc. keep writing to PowerShell/CMD stdout. Double-click GUI (no args) does not attach a console.
- Verified PE Optional Header `Subsystem`: release `2` (Windows GUI), debug `3` (Windows Console).
- Verified release CLI: `OmniREStudio.exe --version` prints `OmniRE Studio 3.1.0`; `--doctor --json` emits parseable JSON and exits 0.

## 4. Quality gates and honest limits

- `cargo test --workspace`: **176 passed / 0 failed** (studio-app 7: CLI guard 1, i18n 2, settings/evidence 2, UI Surface state 2).
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**.
- `cargo build --release -p studio-app --bin OmniREStudio`: success.
- SodaMusicLauncher.exe is one local real third-party sample used for a static regression smoke; this does not complete the v3.1 real-software regression matrix and no sample is committed.
- The UI Surface empty state deliberately does not synthesize a window layout from GUI imports. If a future generic runtime-capture renderer is added, it must consume real guest render/window evidence rather than reintroduce the hard-coded Dock demo.
- WHPX availability is host-specific and was verified by the QEMU probe on this machine. On another machine, enabling Windows Hypervisor Platform requires administrator action and a reboot.

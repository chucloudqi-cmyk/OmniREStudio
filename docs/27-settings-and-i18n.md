# Desktop UI: Lightweight i18n, Settings and Local Import (v3.1 mainline)

**Scope:** `crates/studio-app/src/i18n.rs`, `settings.rs`, `file_dialog.rs` and the shell/settings wiring in `ui.rs`. No heavy localization framework and no new crate dependency.

## 1. Lightweight i18n (中 / English)

- `i18n.rs` defines `pub enum Lang { Zh, En }` and a static `(key, 中文, English)` table read through `tr(lang, key) -> &str`. Missing keys fall back to the key string.
- **Default language:** first run honours `OMNI_STUDIO_LANG=zh|en`; otherwise Windows calls `GetUserDefaultUILanguage` (`kernel32`) and maps primary language `0x04` to Chinese, other UI languages to English. On non-Windows platforms `LANG` / `LC_ALL` are parsed; unsupported/unknown languages fall back to Chinese. The detected language is persisted in `ui.json`, so later launches follow the saved preference.
- **Instant switch:** choosing 中文 / English in Settings updates `StudioApp.lang`, writes `ui.json`, calls `apply_to_env()` and requests an egui repaint. Navigation, top bar, page titles, major actions/tabs and the whole Settings page read `tr(lang, ...)` each frame, so the interface switches without restarting.
- **CJK glyphs:** `install_fonts_and_style()` loads a system CJK font via `ctx.set_fonts(...)` and appends it as a fallback to both Proportional and Monospace families. Candidate order: `msyh.ttc` (Microsoft YaHei), `msyhbd.ttc`, `simhei.ttf`, `simsun.ttc`, `msjh.ttc`, plus PingFang / Noto CJK / WenQuanYi on other platforms. Segoe UI and Consolas remain primary Latin fonts.
- **Coverage boundary:** shell, navigation, page titles/descriptions, primary buttons/tabs, drag-drop/import UI and every Settings control are bilingual. Longer technical/evidence prose (document bodies, IR values, logs) is intentionally left as source text rather than machine-translated.

## 2. Preferences file

Path: `<dataDir>/config/ui.json` (default `<exeDir>/data/config/ui.json`; `--data-dir` / `OMNI_STUDIO_DATA_DIR` override the data root). Written on startup if missing and after every Settings change.

```json
{
  "schemaVersion": 1,
  "language": "zh",
  "density": "comfortable",
  "reportDir": "",
  "qemuPath": "",
  "guestImagePath": "",
  "guestTransport": "virtio-serial",
  "modelProfilesPath": "",
  "ghidraHome": "",
  "noWeb": true
}
```

Loading overlays present fields on environment-seeded defaults, so partial/older config files keep working. `UiPreferences::apply_to_env()` maps saved values back to the process environment consumed by studio-core probes and runners; an empty path clears that variable to restore auto-detection.

| Settings item | Persisted field | CLI / environment mapping |
|---|---|---|
| Interface language | `language` (`zh` / `en`) | `OMNI_STUDIO_LANG` on first run; system UI language fallback |
| Theme density | `density` (`comfortable` / `compact`) | UI-only spacing (`item_spacing`, `button_padding`), applied immediately |
| Default report directory | `reportDir` | `OMNI_STUDIO_REPORT_DIR`; empty = `data/reports`. When set, a completed static analysis copies `report.md` + `analysis-ir.json` to `<dir>/<analysis-id>/` |
| QEMU path | `qemuPath` | `OMNI_QEMU_PATH`; empty = auto-detect bundled runtime |
| Windows qcow2 image | `guestImagePath` | `OMNI_QEMU_IMAGE` / `OMNI_WINDOWS_GUEST_IMAGE`; empty = auto-detect |
| Guest transport | `guestTransport` (`virtio-serial` / `com2`) | Host-side preference matching CLI `--virtio` (primary) vs COM2 fallback; exported as `OMNI_STUDIO_GUEST_TRANSPORT` |
| model-profiles.json path | `modelProfilesPath` | CLI `--model-profiles` / `OMNI_MODEL_PROFILES`; empty = `data/model-profiles.json` |
| Ghidra installation path | `ghidraHome` | CLI `--ghidra-home` / `OMNI_GHIDRA_HOME` (also seeded from `GHIDRA_HOME`) |
| Force offline assistant | `noWeb` | CLI `--no-web`; GUI passes `allow_web = !noWeb` to `ask_workstation_assistant`; exported as `OMNI_STUDIO_NO_WEB` |

## 3. Settings page (SYSTEM → Settings)

Four required sections:

1. **General:** language selector, Comfortable/Compact density, default report directory with effective path.
2. **Guest & QEMU:** QEMU path, Windows qcow2 path, VirtIO-serial (primary) / COM2 (fallback) selector, and read-only status detection.
3. **Models & Tools:** `model-profiles.json` path, Ghidra installation path, and the `--no-web` offline switch.
4. **Safety:** explicitly states that guest-isolated execution is the default and that legacy host-local execution stays disabled unless the CLI passes `--allow-unsafe-host-exec`. The page cannot enable host-local execution and does not present QEMU as a formal sandbox certification.

### Read-only status semantics

- **WHPX acceleration:** live host probe (`probe_qemu()`), refreshed periodically and on “Refresh status”.
- **VirtIO-serial driver / OmniREVirtioRuntime task:** read from the local provisioning evidence `docs/evidence/m1-runtime/virtio-serial-driver-install.json` (repo, exe-relative or data-dir candidates) without booting the guest. Rows show driver version, PnP status/problem, service name, task principal/run level/trigger, evidence path, image SHA-256 and evidence timestamp. If no evidence file exists the state is **Unknown**, not a guessed OK.
- Evidence-backed rows are explicitly labelled “read-only guest-image evidence (not a live guest boot)”. They verify recorded provisioning, not the live state of an arbitrary loaded image.

## 4. Local import: drag-and-drop and native file picker

- **Drag-and-drop anywhere in the window:** `update()` consumes egui `raw.dropped_files`. A native dropped path (file or directory) is written to the analysis path field, the view switches to Dashboard, and the existing read-only static `analyze_path` pipeline starts automatically. A full-window overlay (“Drop to import & analyze”) appears while files hover over the app.
- **Bytes fallback:** dropped in-memory bytes are saved to `<dataDir>/imports/<sanitized-name>` before analysis. Multiple dropped items analyze the first readable target and log up to three additional names.
- **Browse local file…:** Dashboard button invokes `file_dialog::pick_local_file`, implemented with Win32 `GetOpenFileNameW` (filter: exe/dll/sys/bin/so/elf/com or all files) without adding a crate; non-Windows fallbacks use `zenity` or `osascript`. The chosen path is placed in the path field and analyzed immediately.
- **Discovery:** the Dashboard analyze card now shows the drag-and-drop hint and “Browse local file…” next to Run Static Analysis. Folder import works by drag-and-drop or by typing/pasting the folder path.

## 5. Verification and honest limits

- `cargo test --workspace`: **176 passed / 0 failed** (studio-app 7, including 2 i18n tests, 2 settings/config/evidence tests and 2 UI Surface state tests).
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 warnings**.
- Local Windows GUI smoke (debug build): Chinese and English sessions rendered with system CJK fonts, Settings opened under SYSTEM, `config/ui.json` created under the selected data dir with expected fields, and Dashboard showed “浏览本地文件…” + drag-and-drop hint. Screenshots remain local and are not committed.
- Guest transport selection is a host-side preference only; the guest image must already contain the signed vioser driver and `OmniREVirtioRuntime` task.
- The read-only guest checks use recorded evidence, not a live guest boot; WHPX is a live host probe.
- The file picker selects one file at a time; directories are supported via drag-and-drop or path entry.

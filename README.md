# I got tired of risking my host PC for Windows app reversing, so I built an offline QEMU reverse-engineering workstation in Rust

**中文副标题：** 受够了每次分析 Windows 软件都要冒着弄脏宿主机的风险，我用 Rust 搓了个默认断网的本地逆向工作站。

![Demo](docs/github/demo.gif)

*Real, unedited captures from the isolated Windows Guest in this project: DWM desktop GDI frame → minimal Notepad sample window → slim-guest probe (96 processes). The third-party Dock_64.exe / MyDockFinder sample and the Windows guest image are **not** included in this repository.*

## Why I built this（3 句话 Use Case）
1. **不用手动配虚拟机**：一条命令启动物理隔离的 QEMU Windows Guest，自动完成 agent 握手、样本注入、窗口/进程采集与证据落盘。
2. **不怕样本弄脏宿主机**：目标只在默认 `-nic none`（Frida 模式用 `restrict=on` + 仅 loopback hostfwd）的临时快照里运行；宿主只做只读静态分析，永不执行样本。
3. **不把隐私样本传上云端**：完全本地运行，默认离线；证据优先的 Analysis IR 区分 Detected / Observed / Confirmed，模型输出只作 `ModelInferred` 建议，不能伪造动态证据。

## Quick Start

```powershell
# 从源码构建（仓库不含 exe/模型/Windows 镜像；需要 Rust stable 与 Windows 10/11 x64）
cargo build --release -p studio-app

# 本地发行包（需自行构建本地自用的 Windows Guest 镜像；不随仓库或 Release 分发）
cd dist\OmniREStudio_final
.\OmniREStudio.exe --doctor --json
.\OmniREStudio.exe --analyze "<your-sample.exe>" --json
.\OmniREStudio.exe --guest-selftest --json          # Linux TCG + QMP savevm/loadvm 回滚
.\OmniREStudio.exe --guest-sample-loop notepad --json # 隔离 Guest 内最小样本动态闭环
```

## What actually works (honest status)
- **Static analysis**: PE/ELF (goblin), JS/TS AST, imports/strings/URL/registry clues, Analysis IR / Evidence / Claims / Unknowns, read-only sample CAS.
- **Local AI pipeline (7 stages / 8 roles)**: Planner → Static Analyst → Dynamic Analyst → GUI/Render Mapper → Independent Reviewer → Spec Writer → TestGen → Evidence Retriever; JSON-constrained llama.cpp output is advisory `ModelInferred` only.
- **Verification artifacts**: deterministic static TestGen (10/10 on the private sample), local KB (68 built-in RE seeds + runtime entries), 8-stage **static** reconstruction dossier with `repro/verify.mjs` scaffold (not behavioral reimplementation).
- **Windows Guest**: WHPX + single vCPU + default CPU, unattended Win10 Pro 22H2 image; guest agent `ping/sysinfo/proc_list/module_list/window_list/screen_capture`; slimmed conservatively (processes 132 → 96); GDI captures verified.
- **Guest sample loop**: disposable MBR+FAT32 disk injection (read-only host copy; guest sees only the scratch copy), QMP Win+R launch, process/window observation, desktop GDI screenshot, Dashboard + Render Graph display. Verified on Notepad and on a private Dock_64.exe (that run showed a real Steam purchase-verification modal; no bypass attempted, evidence not shipped in this repo).
- **Verified Behavior knowledge loop**: `--knowledge --record-sample <sample-loop-report.json>` turns real guest evidence into a reusable `verified-behavior` KB entry with artifact hashes and `guest-observed` trust; `--knowledge` loads 68 built-in RE seeds across 30 categories.
- **Frida API-hook prototype**: bundled frida-server 17.32.1 + embedded Python/Frida client; manual diagnostic against the private sample captured **796 API calls / 9 APIs with arguments and return values** (e.g. `SteamAPI_Init → 0x0`, `RegOpenKeyExW Software\Valve\Steam\ActiveProcess`, `CreateFileW`, `LoadLibraryExW`, `CreateWindowExW`) and mapped observed categories `Detected → Confirmed`.

### Partial / not yet done (do not claim otherwise)
- **Automated `--guest-frida` remains partial**: the manual diagnostic proved hooking works, but unattended Windows Firewall/UAC acceptance inside a fresh snapshot is not yet reliable. `frida` adapter remains `partial`; automated evidence capture must be fixed before calling it one-click.
- **render-capture = DWM desktop GDI capture only** (`DWM 桌面 GDI 截屏，不含 D3D11/D2D 管线抓帧`); no DrawCall/Shader/Resource/Swapchain hook. `gui-uia` = Win32 `EnumWindows` inventory, not a full UI Automation tree.
- No behavioral reimplementation; no host sample execution (by design); no bundled commercial tools (IDA / Binary Ninja / BinDiff); model is a 1.5B local model and never a source of Confirmed evidence.
- **No 100% capability or authoritative certification claim.** This is an early v0.1.0 engineering build; third-party security audit, code signing, SBOM/CVE review and reproducible-release verification are future work.

## Architecture (hardcore details below)
```text
Rust egui native UI (9 views + UI Inspector)
  ├─ Host control plane: static analysis, Analysis IR, Evidence CAS, local KB, model gateway (loopback llama.cpp)
  ├─ Tool packs: static-disasm (iced-x86), diff-verify (PE/IR diff), official manifests + user-supplied adapters
  └─ Guest execution plane: QEMU 11.2.0 (WHPX / TCG) + serial Guest Agent + QMP orchestration
       ├─ Linux guest: TCG selftest + QMP savevm/loadvm snapshot rollback
       └─ Windows 10 Pro guest: WHPX, COM1 JSON agent, Win32 proc/module/window/GDI ops; optional Frida hostfwd channel
```
- Evidence states: `Detected` / `Observed` / `Confirmed` / `Contradicted` / `Unverified` / `NotObserved`; `NotObserved ≠ unimplemented`; model output = `ModelInferred` advisory only.
- Local AI pipeline: **7 stages / 8 roles**; static reconstruction dossier: **8 stages**.
- More: [`docs/01-system-architecture.md`](docs/01-system-architecture.md), [`docs/08-windows-guest-and-capability-adapters.md`](docs/08-windows-guest-and-capability-adapters.md), [`docs/09-security-boundaries.md`](docs/09-security-boundaries.md), [`docs/10-test-records.md`](docs/10-test-records.md).

## Security & isolation boundaries
- Host never executes target samples; static analysis is read-only; missing guest fails closed.
- Normal guest modes use `-nic none`; snapshot overlay (`-snapshot`) discards writes. Frida mode uses SLIRP `restrict=on` + loopback hostfwd only to guest TCP 27042; no guest internet.
- Sample injection is a **copy** into a disposable MBR+FAT32 scratch image; host payload directory is never mounted into the guest; scratch image deleted after the run.
- Local model gateway is loopback-only (`env_clear`, sandbox cwd/tmp, `--no-webui -np 1`); process-level isolation, not a kernel AppContainer.
- Networking: **offline by default + optional Baidu allowlist** (`www.baidu.com` / `baidu.com` / `baike.baidu.com`, HTTPS 443, `--max-redirs 0`, no API/cookies/login/telemetry) only after local model emits `KNOWLEDGE_BOUNDARY`; `--no-web` disables it.
- Full policy: [`docs/09-security-boundaries.md`](docs/09-security-boundaries.md).

## Knowledge base structure (lightweight JSON, no binaries)
- Built-in seeds (embedded by the app, 68 entries / 30 categories): [`knowledge/re-seeds.json`](knowledge/re-seeds.json) — assembly/ABI (x86/x64, ARM/AArch64, MIPS/RISC-V), C/C++ memory layout, decompilation/symbols/Ghidra, PE/ELF/Mach-O/.NET/Android/iOS/firmware, JS AST/Source Map/补环境/WASM, protocols/pcap, Frida/Xposed hooks and confirmation thresholds, Windows/Linux internals, crypto/encoding, anti-analysis, GUI/GDI/DWM capture, vulnerability/fuzzing/malware, forensics, and the **AI 逆向提炼过程** (strip surface phenomena → extract underlying logic → build a mental model → reusable thinking formula → cross-sample transfer).
- Runtime layout for accumulated knowledge (mirrors common RE knowledge repos): `01-targets/` target profiles & fingerprints, `02-algorithms/` crypto/serialization notes, `03-hooks-patches/` Frida/Ghidra scripts & patch records, `04-tooling/` scripts & environment pitfalls, `05-templates/` reports & protocol/vuln tables.
- Runtime KB file: `data/knowledge/knowledge.json`; `--knowledge --record-sample` ingests real Guest evidence as `verified-behavior` with `guest-observed` trust; `--knowledge --search <terms>` searches seeds + runtime entries.

## Third-party notices & red lines
- See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md): QEMU 11.2.0 (GPLv2/LGPLv2.1), llama.cpp b13603 (MIT), Qwen2.5-Coder-1.5B-Instruct GGUF (Apache-2.0), Frida runtime (with embedded Python), and Windows image licensing.
- **Not redistributed in this repo**: Windows 10 guest image (`windows10-pro.qcow2`, local-use only, no redistribution), target samples (`Dock_64.exe` / MyDockFinder), QEMU/llama/Frida binaries, model weights (`.gguf`), build caches, VM images, third-party screenshots. `.gitignore` enforces these red lines.
- Demo GIF uses only this project's own isolated Windows Guest captures (desktop + built-in Notepad + probe); no third-party sample or Steam modal.

## Community launch playbook
See [`docs/github-launch-kit.md`](docs/github-launch-kit.md) for first-person titles, per-community hooks (GitHub/HN, Reddit r/ReverseEngineering & r/netsec, V2EX/吾爱破解/掘金/X), the one-community-per-day cadence, feedback iteration loop, and honesty guardrails.


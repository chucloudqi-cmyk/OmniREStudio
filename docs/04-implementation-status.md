> **文档状态说明（最终口径）**：本文是实施过程日志，保留早期未完成陈述作为历史记录。第 1–7 节中“Guest 未实现 / adapters 未实现 / TestGen 仅计划 / 知识库与复刻未实现”等条目，已在第 7–10 节增补与最终封版中完成或更新。最终能力与合规口径以 [`../README.md`](../README.md)「本版本状态」、[`09-security-boundaries.md`](./09-security-boundaries.md) 与 [`10-test-records.md`](./10-test-records.md) 为准。

# OmniRE Studio 实施状态与验证记录 (v0.1.0 · 2026-12-22)

> 记录**实测完成**与**明确未完成**的内容。未完成能力不会在 UI/报告/CLI 标记为已完成；动态/渲染采集在缺少可验证 Guest 时一律 fail-closed；UI Inspector 为**静态推演模拟画面**，不是原始源码、也不是运行时采集。

## 1. 交付物

- 发行目录：`dist/OmniREStudio/`
  - `OmniREStudio.exe`（原生 Rust / egui，glow OpenGL；无 WebView2/Electron）
  - `runtime/plugins/static-disasm.exe`（iced-x86，PE/ELF 入口窗口反汇编）
  - `runtime/plugins/diff-verify.exe`（PE 结构 / Analysis IR 差分）
  - `runtime/qemu/` QEMU 11.2.0（x64，编译含 whpx/tcg）
  - `runtime/llama/` llama.cpp b13603（x64 CPU）
  - `runtime/models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf`（1,117,320,768 bytes）
  - `docs/`（含本文件、参考图对齐记录、实测 UI 截图、Dock_64 最终报告）
  - `schemas/`、`examples/`、`resources/`、`licenses/`、`SHA256SUMS.txt`、`BUILD-INFO.json`
- 工程：`crates/studio-core`、`crates/studio-app`、`crates/studio-plugins`
- 参考图（内部设计用途，不随发行包再分发）：`refs/ref01.png … ref10.png`

## 2. 已实测完成（本机 Windows 10 19045 / x64 / rustc 1.100.1）

| 模块 | 验证内容 | 结果 |
|---|---|---|
| 单元/集成测试 | `cargo test --workspace` | **26 passed / 0 failed**（studio-core 24 + diff-verify 1 + static-disasm 1） |
| 原生 UI | 9 个视图：Dashboard、Workbench、Behavior Graph、Agent Pipeline、Render Graph、Evidence/ER、Tool Packs、Runtime/Broker、Docs & Reports | 实机 PrintWindow 截图见 `docs/evidence/ui/`（10 张） |
| 字体与窗口 | Segoe UI 主字体 + SimHei 中文回退 + Consolas 等宽；全站字号提升；Win32 DPI 感知计算窗口 | 3072×1920 @200% 屏幕上窗口实测 2852×1722（约 93%×90%），字体清晰；1536×960 虚拟桌面下降级适配 |
| 二进制预览防乱码 | 二进制样本强制 Hex / UI Code / Disassembly；Preview 对二进制显示说明，不对原始字节做 lossy UTF-8 解码 | Workbench 实测无乱码；`read_preview_lines` 检测 NUL/控制字节/非法 UTF-8 |
| **UI Inspector（模拟运行画面）** | 右侧 UI Surface 绘制 MyDockFinder 模拟桌面（菜单栏、主窗口、偏好窗、右键菜单、Dock 底板、筛选/图标、Tooltip、毛玻璃与反射层）；左侧 UI Code 显示静态映射伪代码；悬停区域→高亮并滚动到对应代码；点击固定；层列表 `L0–L6` | **实测通过**：鼠标移至 Browser 图标，右侧显示 `INSPECTING Dock Icon · Browser` / `.dock .icon[data-app=browser]` / `mapped code lines: 8 · pinned=false`；左侧自动滚动并高亮 8 行（dock_icon 公共 4 行 + icon.browser 4 行）；截图 `10-ui-inspector-hover.png`。UI 明确标注 `STATIC MAPPING / RECONSTRUCTED · NOT ORIGINAL SOURCE / SIMULATED UI · NOT RUNTIME CAPTURE` |
| 8 角色本地模型流水线 | Planner → Static Analyst → Dynamic Analyst → GUI/Render Mapper → Independent Reviewer → Spec Writer → TestGen → Evidence Retriever；llama.cpp `response_format=json_object` | dist 最终端到端 `--analyze Dock_64.exe --pipeline`：exit 0；**8/8 validJson=true**；输出为 `ModelInferred` advisory evidence（Dock_64 共 13 Evidence、8 Claims、5 Unknowns，全部 Claim 维持 Detected，无虚假 Confirmed） |
| 静态分析竖井 | PE/ELF（goblin）、字符串提取（60 条带 offset）、嵌入 URL（query 脱敏）、注册表线索、JS/TS 路由/IPC/eval/atob、CapabilityStates、Markdown/JSON 报告 | dist `--analyze` exit 0：Dock_64 = 8 Claims / 5 Evidence / 4 Unknowns；entities sample 1、module 1、section 10、library 42、import 160、string 60 |
| 真实内置适配器 | `static-disasm.exe` 对 Dock_64 入口 0x1405B86B0 反汇编 12 条真实指令；`diff-verify.exe` 对 Dock_64 自身 PE 结构 diff 返回 `identical=true` | 单元测试 + CLI 实测通过；dist `--self-test` 发现 2 个适配器，路由 decompile/disassemble/scan→static-disasm、diff→diff-verify；缺失的 gui-uia/render-capture 回退 internal 并记录 unavailable |
| Runtime 探针 | dist `--doctor --json` | `qemuAvailable=true`、`whpxAcceleration="unavailable (no accelerator found)"`（真实启动 QEMU 缓存探测）、`guestImageReady=false`、`ready=false`、adapterFound 2/5、runtime 路径全部指向 dist |
| 自检 / Fail-closed | dist `--self-test`；Broker 派发 render.capture | `SELF-TEST PASS`；无镜像返回 `VM_IMAGE_UNAVAILABLE`，不动宿主目标 |
| 模型自动拉起/清理 | dist GUI 与 llama-server 同生命周期（127.0.0.1:8080，`--no-webui -ngl 0 -np 1`） | 实测 GUI 运行期 `/health=200 {"status":"ok"}`，退出后端口关闭、无残留进程 |
| 离线/许可 | 单 Tool Pack 校验、用户包许可 attestation、商业工具仅 manifest；llama 回环限制 | 单元测试 + 自检通过；IDA/Binary Ninja/BinDiff 不捆绑不破解 |

### 2.1 关键二进制 SHA-256（最终 dist）

| 文件 | Bytes | SHA-256 |
|---|---|---|
| `OmniREStudio.exe` | 28,081,104 | `41F1417559F4078786E835D9EC7E2761D987AF9236301A882C8A2EDAFBBFEDA8` |
| `runtime/plugins/static-disasm.exe` | 7,906,664 | `32C194C78094A789BB02C3198C7C99F96E1B5DB9CC46534A63308CA176D09413` |
| `runtime/plugins/diff-verify.exe` | 6,238,665 | `1F0E69CFC744CAA93FE42712F0B9AFA82AD5900A792B21F94505388AC4D79290` |
| `runtime/qemu/qemu-system-x86_64.exe` | 25,389,464 | `C685BE563D0E139596A8AA9DDB6BE7236E205AB104B89A69A7798D1B319D11BC` |
| `runtime/llama/llama-server.exe` | 10,240 | `8A21F5642B792A44A403BB87C4FB93FB9F159B2B96B93F1D38A0BC6F3C439C60` |
| `runtime/models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf` | 1,117,320,768 | `CC324AF070C2ECBFD324A30884D2F951A7FF756ABA85CB811A6EC436933BB046` |

## 3. 明确未完成（不得视为已交付）

| 能力 | 当前实际状态 | 原因 / 下一步 |
|---|---|---|
| QEMU Guest 运行器 + Guest Agent + 快照/回滚 | **未实现**；Broker 探测 QEMU/镜像并在缺失时返回 `VM_BACKEND_UNAVAILABLE` / `VM_IMAGE_UNAVAILABLE` / `VM_RUNNER_NOT_IMPLEMENTED`；绝不宿主执行 | 本机非管理员，WHPX 实测不可用（`No accelerator found`）；需管理员启用 Windows Hypervisor Platform 并重启 |
| Windows 10 Guest 镜像 | **未构建**；仅检测到 ISO `D:\zh-cn_windows_10_business_editions_version_22h2_updated_oct_2025_x64_dvd_d4e92df7.iso` 并记录 `isoSource` | 依赖可用加速器与无人值守安装/授权配置；未生成 `windows10.qcow2` |
| frida-bridge / gui-uia / render-capture 适配器 | **未实现**（3/5 缺失）；UI 显示 MANIFEST ONLY，router 记录 unavailable 并回退 internal:structure | 依赖隔离 Guest 与 Guest Agent；当前严格 fail-closed |
| RenderFrame 实际采集 | **仅规划 + 空态**；无 D3D11/D2D/DXGI/WARP hook、无 shader 字节码、无帧读回、无 RenderFrame IR 数据 | 依赖 Guest 内 render-capture 适配器；UI 明确显示 NO RENDER FRAME CAPTURED |
| 动态插桩 / UI 自动化 | **未运行**；Broker 无 Guest 路径 | 同 Guest 阻塞 |
| 8 阶段复刻管线 / TestGen 执行 / 多维差分流水线 / 知识库 / 离线加密更新 / 用户 Tool Pack 导入 UI | **未实现**；TestGen 当前仅生成计划型 JSON（ModelInferred），不执行测试 | 后续里程碑；没有把清单当功能 |
| 模型能力边界 | llama.cpp + Qwen2.5-Coder-1.5B-Instruct；JSON mode 保证语法，但语义质量有限，输出只作 advisory | 不得作为 Confirmed 证据；Dynamic/GUI 角色明确输出 no dynamic trace / no capture |
| 参考图逐像素一致 | 未做像素级复刻：10 张参考图来自不同产品；已对齐其信息架构与视觉语汇（9 视图 + UI Inspector） | ref09 路线图未单独成页；Ref 对齐为风格/结构层 |
| wgpu 可选后端 | 编译保留 `OMNI_STUDIO_RENDERER=wgpu`；此前本机冒烟崩溃 `0xC0000005`，默认使用 glow OpenGL | 需在目标机排查 D3D12/驱动兼容；不影响纯 Rust 原生 UI 约束 |
| QEMU 安装器注册表残留 | 安装器已删、开始菜单已清；`HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\QEMU` 仍存在（指向已删目录） | 当前会话非管理员无法写 HKLM；管理员执行：`reg delete "HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\QEMU" /f` |

## 4. 运行时打包与离线约束

```
dist/OmniREStudio/
  OmniREStudio.exe
  runtime/plugins/static-disasm.exe, diff-verify.exe
  runtime/qemu/        QEMU 11.2.0 (x64)
  runtime/llama/       llama.cpp b13603 (x64 CPU)
  runtime/models/      qwen2.5-coder-1.5b-instruct-q4_k_m.gguf
  licenses/ docs/ schemas/ examples/ resources/
  BUILD-INFO.json SHA256SUMS.txt README.md THIRD_PARTY_NOTICES.md
  data/logs/ data/sessions/   （运行后生成；交付时清空）
```

- 模型只连 `127.0.0.1`；GUI 自动拉起 `llama-server.exe`，退出终止进程树；CLI 模式可用 `OMNI_LLAMA_ENDPOINT` 指向本机已运行服务。
- QEMU 默认 `network=none`、`hostMounts=none`；Guest 不可用则 fail-closed，不静默宿主执行。
- Tool Pack 内置 5 份官方 manifest；商业工具 IDA / Binary Ninja / BinDiff **不捆绑、不破解、不隐藏**，仅 `user-supplied` manifest + 许可 attestation。
- UI Inspector 的 "重构代码" 是依据静态 imports/claims 生成的**映射说明**，不是 Dock_64 原始源码；"模拟运行画面" 用于交互演示，不产生 Confirmed/Observed 证据。

## 5. 可复现验证

```powershell
cd "D:\AI WORK\omni-studio"
cargo test --workspace
cargo build --release -p studio-app
cargo build --release -p studio-plugins

cd dist\OmniREStudio
.\OmniREStudio.exe --version
.\OmniREStudio.exe --doctor --json
.\OmniREStudio.exe --self-test
.\OmniREStudio.exe --analyze "D:\AI WORK\MyDockFinder\Dock_64.exe" --json

# 启动本机 llama-server 后（或直接启动 GUI 自动拉起）
.\OmniREStudio.exe --analyze "D:\AI WORK\MyDockFinder\Dock_64.exe" --pipeline --json

# GUI 冒烟（自动关闭）
$env:OMNI_STUDIO_SMOKE_MS="8000"; .\OmniREStudio.exe; Remove-Item Env:OMNI_STUDIO_SMOKE_MS
```

## 6. 清理记录

- 已删除工程 `vendor/`（QEMU/llama 下载目录）；运行时唯一副本保留在 `dist/OmniREStudio/runtime/`。
- 交付前清理 `dist/OmniREStudio/data/`（只保留空 `logs/`、`sessions/`）以及工程测试数据目录、Cargo 日志、临时会话解压文件。
- 临时提取的 `D:\AI WORK\.session-probe.jsonl` 已删除；参考图保留在工程 `refs/`（不随发行包）。
- 结束前确认无 `llama-server.exe` / `llama.exe` / `OmniREStudio.exe` 后台进程，8080 端口已关闭。
- 仅剩无法在非管理员会话清除的 HKLM QEMU 卸载键（见 §3 管理员命令）。

---

## 7. 后续交付增补（2026-12-22，见 docs/07-guest-ai-installer.md）

- **测试**：`cargo test --workspace` 现为 **33 passed / 0 failed**（studio-core 29 + studio-guest 2 + diff-verify 1 + static-disasm 1）。
- **Guest Runner/Agent/快照**：Linux TCG 端到端实测通过（`--guest-selftest`，7/7 steps，savevm/loadvm 内存回滚 verified）；Windows 镜像路径代码已接，镜像/WHPX 仍缺，未执行。
- **TestGen 实际执行**：确定性静态套件 10/10 passed（`--testgen-run`）；模型计划的 guest 测试仍为 planned_not_executed。
- **知识库**：本地 JSON 知识库 + 自动归档 + CLI/Runtime 卡片；**8 阶段复刻**：静态 dossier 8 阶段 + `repro/verify.mjs` 8/8 验证通过，dynamic/render 阶段标记 blocked。
- **助手/联网**：本地模型聊天；默认离线；仅 `KNOWLEDGE_BOUNDARY` 可访问 Baidu 白名单（无 API/Cookie/登录，站外重定向拒绝）；当前网络 Baidu 对非浏览器返回验证码时自动回退离线。
- **模型部署与隔离**：首次门禁选择 1–2 模型、删除未选、临时硬件探测不落盘并清零；llama 进程 `env_clear` + 沙箱 cwd/tmp + 仅回环。进程级隔离，非内核 AppContainer。
- **安装/卸载**：`installer.exe` 自定义路径 + 模型适配选择/危险信号/推荐，所有文件仅写入目标目录；`uninstall.exe` 实测删除整个安装目录。仅随包 1 个 GGUF。
- 仍未完成：Windows Guest 镜像/WHPX、frida/uia/render 适配器与真实 RenderFrame、目标行为级复刻、内核级模型沙箱。

### 8. Windows Guest 镜像与 Capability Adapters 实测增补（2026-12-22 晚）

- **Windows Guest 镜像已构建**：Windows 10 Pro 22H2（ISO install.wim 索引 3）无人值守安装到 48GB qcow2，两分区 BIOS/MBR，OOBE 本地管理员 omni，AutoLogon 持久化，Startup 目录 VBS 以交互会话启动 `C:\OmniRE\omni-guest-agent.exe`。镜像位于发行版 `runtime/guest/windows/windows10-pro.qcow2`（约 11.97 GiB / 12,846,170,112 bytes）。
- **WHPX 经验**：多 vCPU 冻结；`-cpu max` 在 Setup ~57% 导致 BSOD IRQL_NOT_LESS_OR_EQUAL；默认 CPU(qemu64)+单 vCPU+`whpx,kernel-irqchip=off` 可完成安装与运行。镜像运行/探针使用 `-snapshot` 不污染黄金镜像。
- **Guest Agent Windows 修复**：COM1 改为 Win32 CreateFileW + DCB 115200 8N1 + 阻塞 1-byte ReadFile；修复“只发 ready 后 EOF 退出导致 ping 超时”。新增真实 Win32 guest ops：proc_list / module_list / window_list / screen_capture（GDI BitBlt，PNG 失败时回退 BMP）。
- **宿主串口大响应修复**：`GuestSession::request` 跨读超时累积字节（原实现在 250ms 超时时丢弃半行，大截图 base64 永远收不完）。
- **实测**：`--guest-image-probe` PASS：ping、sysinfo(os=windows x86_64 protocol=1)、proc_list=132、module_list=17、window_list=36、screen_capture 1024x768 3,145,782 bytes；截图证据 `docs/evidence/windows-guest/guest-desktop-gdi-capture.png`（guest 内 GDI 捕获后转 PNG）。
- **Adapter 诚实范围**：render-capture 为 guest Win32 GDI 截屏（非 DWM/D3D11 swapchain）；gui-uia 为 Win32 EnumWindows 清单（非完整 UIA 控件树/动作）；frida 为 partial_not_frida（仅 Toolhelp 进程/模块枚举，未安装 frida-server，未执行 hooking）。
- Linux TCG `--guest-selftest` 在重建 musl agent/initramfs 后回归 7/7 passed；`cargo test --workspace` 33 passed。

### 9. 最小样本动态采集闭环（最终）

- `--guest-sample-loop notepad --json` 使用完整默认 QEMU 与发行版 Windows 镜像实测 PASS：Win+R 启动 notepad → agent 检出 notepad.exe PID 1600、3 个样本窗口、GDI 回传 768x525 BMP 1,612,854 bytes（sha256 1c32162a…），status=captured；报告/截图在 `docs/evidence/windows-guest/sample-loop/`。
- QEMU 未做任何裁剪或文件删除；联网保留：默认离线，仅模型声明 KNOWLEDGE_BOUNDARY 时访问 Baidu 白名单（无 API/Cookie/登录）。

### 10. Windows Guest 保守精简 + Dock_64 实样本 + UI 接入（最终）

- 在既有可启动镜像内以提权 PowerShell（QMP Win+R + UAC 接受）执行 `SLIM.PS1`：仅禁用非核心服务与清理磁盘，不删除 Appx/Edge/WebView2/Store 运行时；步骤日志 `docs/evidence/windows-guest/slim-cleanup/PROGRESS.TXT`。
- 精简后进程数 132 → 96；`--guest-image-probe` 全 6 步通过；压缩镜像（`qemu-img convert -c`）8,604.3 MB (9,022,210,048 bytes) 重新通过 probe 与 Dock_64 闭环。
- `--guest-sample-loop --sample Dock_64.exe --payload-dir <MyDockFinder>`：status=captured，launched=Dock_64.exe，新增进程 1，样本窗口 5，桌面 GDI 1024×768 BMP 3,145,782 bytes；真实观察为该样本弹出 “Please run Steam to verify your purchase!”（未绕过）。
- Dashboard / Render Graph 已加载真实样本报告、窗口清单与 guest 截图；实测截图 `docs/evidence/windows-guest/slim-cleanup/ui-dashboard-dock64.png`、`ui-render-dock64.png`。
- 联网保留：默认离线，仅知识边界时 Baidu 白名单；QEMU 文件未裁剪未修改。

### 11. 最终增补：知识库种子 + Verified Behavior + Frida 原型 + 最终包复测
- 内置 68 条 RE 知识种子 / 30 类别；Verified Behavior 录入闭环验证（69 entries, 1 verified）；release 单测 35 passed。
- Frida 手动诊断真实捕获 796 calls / 9 APIs（含 SteamAPI_Init→0x0、注册表 Software\Valve\Steam\ActiveProcess、CreateFileW 等参数）；自动化 --guest-frida 防火墙/UAC 握手仍 partial，不宣称一键完成。
- 最终含 Frida 运行时包（约 11.25 GB）安装/卸载复测通过：3592 files / 11,770,684,873 bytes，outsideTargetWrites=0，卸载后目录完全移除。

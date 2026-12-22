# 10. 测试记录归档（v0.1.0 封版）

> 本文件汇总各主题的真实验证记录与证据路径；结论严格区分“已实测 / 部分实现 / 未实现”。发行包状态：`dist\OmniREStudio_final\`，**10.97 GB**，`OmniREStudio.exe` SHA-256 `CEE1AD70A145221D571DCA026B851B11FCE727DABB21CC87353D1659ECCF115B`。

## 1. 测试环境
- 宿主：Windows 10 19045 x64，32 GB RAM；构建工具链 rustc 1.100.1；WHPX 可用（`HypervisorPresent=True`）。
- 运行时：QEMU 11.2.0（完整未裁剪）；llama.cpp b13603（`1.2.0-dev build 13603 commit a46f1ce76`）；Qwen2.5-Coder-1.5B-Instruct Q4_K_M（SHA-256 `CC324AF0…`）。
- 实样本：`Dock_64.exe` SHA-256 `B6DD10299FE26E61661BA2AF1ABE165245F358BD52643B1F9EE815651FA14CA4`。

## 2. 单元与集成测试
| 主题 | 命令/范围 | 结果 | 证据/口径 |
|---|---|---|---|
| 工作区单测 | `cargo test --workspace` | **33 passed / 0 failed**（studio-core 29 + studio-guest 2 + diff-verify 1 + static-disasm 1） | 最终封版前回归通过 |
| 确定性静态 TestGen | `--testgen-run`（Dock_64 IR） | **10/10 passed** | 静态断言；模型 guest 测试计划标 `planned_not_executed` |
| 本地知识库 | `--knowledge` | Dock_64 14 条 | `data/knowledge` |
| 8 阶段静态复刻 dossier | `--reconstruct` | 8 阶段：6 完成 / 2 blocked（dynamic/render），`partial_static_dossier`；`repro/verify.mjs` 8/8 | **静态验证脚手架，不是行为复刻** |
| 模型部署门禁 | `--deploy-models` | 保留 1–2、删除未选、宿主探测内存清零、`hostProfilePersisted=false` | 单 GGUF 随包 |
| 自修复 | `--self-repair` / `--apply` | 10 诊断 / 6 修复动作；仅 data_dir；模型 advisory | 不越界改宿主 |

## 3. 本地 AI 与助手
- 本地 llama.cpp 流水线：**7 阶段 / 8 角色**（Planner、Static Analyst、Dynamic Analyst、GUI/Render Mapper、Independent Reviewer、Spec Writer、TestGen、Evidence Retriever）；实测 8/8 JSON 合法，输出均 `ModelInferred` advisory。
- 模型隔离：仅 loopback `127.0.0.1`；`env_clear()`、沙箱 cwd/tmp、`--no-webui -np 1`；进程级隔离（非内核 AppContainer）；退出清理进程树。
- 助手联网策略：默认离线 + 可选 Baidu 白名单（`www.baidu.com` / `baidu.com` / `baike.baidu.com`）；单测覆盖 allowlist（拒绝非 HTTPS、非白名单域、userinfo、非 443 端口）与 HTML 清洗/边界标记。
- 实测说明：Baidu 对非浏览器返回验证码时模块自动回退离线，未绕过验证；`--no-web` 可禁用回退。

## 4. Guest 基础设施
### 4.1 Linux TCG Guest
- `--guest-selftest --json`：**7/7 passed**；kernel `6.6.134-0-virt`；QMP `savevm/loadvm` 快照回滚真实；musl agent 与 initramfs 重建后回归通过。

### 4.2 Windows 10 Pro Guest 镜像
- 构建：用户自备 Windows 10 Business Editions 22H2 ISO（install.wim 索引 3 = Pro），QEMU 11.2.0 WHPX，无人值守 BIOS/MBR 两分区安装，AutoLogon + Startup VBS 交互会话启动 Guest Agent。
- 关键稳定性记录：`-accel whpx,kernel-irqchip=off` + `-smp 1` + **默认 CPU（不传 `-cpu`）** 可稳定安装运行；多 vCPU 会冻结；`-cpu max` 在 Setup ~57% 出现 BSOD `IRQL_NOT_LESS_OR_EQUAL`。
- 保守精简（仅禁用服务 + 清理磁盘，未删 Appx/Edge/WebView2/Store 运行时）：日志见 `docs/evidence/windows-guest/slim-cleanup/PROGRESS.TXT` / `SLIM_DONE.TXT` / `SLIM.PS1`；进程数 **132 → 96**。
- 压缩镜像：`qemu-img convert -c -O qcow2` → **9,022,210,048 bytes**，SHA-256 `CCE0227D3CD984E0A5CBC775ADC883F5006FD13E1C0EA272AE1249879F132977`。

## 5. Windows Guest 探针与适配器
| 测试 | 结果 | 证据与诚实口径 |
|---|---|---|
| 压缩精简镜像 `--guest-image-probe --json` | **6/6 PASS**：ping / sysinfo(win x64 protocol 1) / proc_list=96 / module_list=16 / window_list=37 / screen_capture 1024×768（PNG 315,763 bytes） | `docs/evidence/windows-guest/slim-cleanup/slim-probe-report.json`、`slim-probe-screen.png` |
| `--guest-action render-capture --json`（精简前全量镜像） | exit 0；`guest_captured`；`win32-gdi-screen-capture`；PNG 331,050 bytes | `docs/evidence/windows-guest/guest-action-render-capture.json`；**DWM 桌面 GDI 截屏，不含 D3D11/D2D 管线抓帧** |
| `--guest-action gui-uia --json` | exit 0；`guest_observed`；`win32-enum-windows`；36 窗口；JSON 7,570 bytes | `docs/evidence/windows-guest/guest-action-gui-uia.json`；仅窗口清单，非 UIA 控件树 |
| `--guest-action frida --json` | exit 0；**`partial_not_frida`**；`win32-toolhelp-proc-module`；JSON 17,263 bytes；warnings 明确未装 frida-server、未 hooking | `docs/evidence/windows-guest/guest-action-frida.json`；不得升级为 Confirmed |

## 6. 最小样本动态闭环
| 样本 | 结果 | 关键数据 |
|---|---|---|
| Notepad（早期全量镜像） | `captured` | 基线 127 进程；新增 13；notepad.exe PID 1600；3 个窗口（Notepad 768×525）；BMP 768×525 **1,612,854 bytes**，SHA-256 `1c32162acee3c40859314bc9edf52a15d858013ca0a7e09f85d6e9db6d009fbd`；证据 `docs/evidence/windows-guest/sample-loop/sample-loop-report.json` |
| Dock_64.exe（最终精简压缩镜像） | `captured` | 基线 94；新增 3；`Dock_64.exe` PID 5328；5 个样本窗口；桌面 GDI **1024×768 BMP 3,145,782 bytes**，SHA-256 `32786891d21a1b8303cd23f91a69eeb9c027650031744bb176709f3f376aec70`；证据 `docs/evidence/windows-guest/sample-loop/dock64-slim-report.json` / `dock64-slim-capture.bmp/.png` |
- 注入方式：宿主 payload 目录（MyDockFinder 255 文件 / 167 MB）复制进 289 MB 一次性 MBR+FAT32 镜像（Guest 内 `D:`），运行后宿主删除镜像；不暴露宿主目录。
- **诚实观察**：`Dock_64.exe` 在 Guest 内显示 *Please run Steam to verify your purchase!* 模态框；未绕过保护。真实采集到的是该校验弹窗、进程/窗口清单与桌面 GDI 帧。窗口 DC 对 DX 窗口为黑屏，因此样本循环已改为优先采集 DWM 合成后的桌面 GDI 帧。
- 启动编排：WHPX 冷启动约 70–90 s 到 Agent ready；通过 Guest Agent + QMP Win+R 输入启动命令；Agent 轮询 proc_list 发现目标进程，window_list 取得窗口，screen_capture 回传 GDI 帧。

## 7. UI 接入验证
- Dashboard 与 Render Graph 从 `data_dir/guest-sample-loop/sample-loop-report.json` 加载真实报告，用 `image` crate 解码 BMP/PNG 为 egui 纹理并显示进程、窗口清单、截屏 SHA-256 与工件路径。
- 实测（`OMNI_STUDIO_DATA_DIR` 指向测试数据目录）：`ui-dashboard-dock64.png`、`ui-render-dock64.png` 均显示真实 Dock_64 截屏（Steam 校验弹窗）与 PID 5328 / 5 窗口信息。
- 证据：`docs/evidence/windows-guest/slim-cleanup/ui-dashboard-dock64.png`、`ui-render-dock64.png`。

## 8. 安装器 / 卸载器（最终含 Frida 运行时包已复测）
- 早期包（未含 Windows Guest 大镜像）静默安装测试：3510 files / 2331.6 MiB，卸载后安装目录完全消失；安装器/卸载器二进制与逻辑后续未改动。
- **最终包复测（已执行）**：发行包约 11.25 GB（含 Frida 运行时）；`installer.exe --silent --target <dir> --json` 退出码 0（7.4 s），安装 **3592 files / 11,770,684,873 bytes**，`outsideTargetWrites=0`，安装后 `OmniREStudio.exe --version` 正常，安装后的 exe 与 Windows 镜像 SHA-256 均与源一致，`runtime/frida/frida-server.exe` 存在；`uninstall.exe --silent --dir <dir>` 退出码 0（11.8 s），安装目录**完全移除**。

## 9. 运行时完整性与清理
- QEMU 运行时完整保留（顶层 185 项），`qemu-system-x86_64.exe` SHA-256 `C685BE563D0E139596A8AA9DDB6BE7236E205AB104B89A69A7798D1B319D11BC` 与原始一致；未执行 QEMU 体积分析/裁剪/DLL 删除。
- 最终发行目录：3,540+ 文档前后文件、约 **10.97 GB**；`data\logs`、`data\sessions` 为空；无残留 QEMU/OmniREStudio/Python 进程。
- 历史残留：QEMU 卸载注册表项 `HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\QEMU` 需管理员删除。

## 10. 未实现 / 未验证事项（不得宣称）
- 真实 Frida 注入、API 参数抓取与 `Detected → Confirmed` 自动升级。
- D3D11 / D2D / WARP 管线级抓帧（DrawCall/Shader/Resource/Swapchain）。
- 完整 UI Automation 控件树/动作；行为级复刻。
- 最终 10.97 GB 包的安装/卸载复测；真实目标样本完成 API 级动态证据链。

## 11. 证据索引
- `docs/evidence/windows-guest/slim-cleanup/`：精简 PROGRESS/DONE/脚本、精简镜像 probe 报告与截图、UI 实测截图。
- `docs/evidence/windows-guest/sample-loop/`：Notepad 样本闭环、Dock_64 精简闭环报告/日志/BMP/PNG。
- `docs/evidence/windows-guest/`：早期全量镜像 probe、render-capture、gui-uia、frida 等动作证据。
- `docs/evidence/Dock_64-static-report.md`：静态分析证据。


## 12. 最终增补（KB 种子 / Verified Behavior / Frida 原型 / 最终包复测）
- **知识库种子**：内置 68 条、30 个类别（`crates/studio-core/resources/knowledge/re-seeds.json`），含 x86/ARM/MIPS/RISC-V 汇编、C/C++ 内存布局、反编译/Ghidra、Web/JS AST/SourceMap/补环境/WASM、Android/iOS Hook、源码架构建模、AI 逆向提炼过程（剥离现象→底层逻辑→心智模型→可复用公式）、01-targets..05-templates 布局与 Verified Behavior 种子；`--knowledge --json` 全新数据目录返回 68 seeds。
- **Verified Behavior 闭环**：`--knowledge --record-sample <sample-loop-report.json>` 将真实 Dock_64 Guest 证据（进程/5 窗口/桌面 GDI 1024×768 sha256 32786891…）写入运行时 KB：entries 69、runtimeEntries 1、verifiedBehaviors 1；`cargo test --release --workspace` **35 passed / 0 failed**。
- **Frida API Hook 抓参**：手动诊断（隔离 Guest 内 frida-server 17.32.1 + 主机嵌入式 Python/Frida 17.32.1）spawn Dock_64.exe，捕获 **796 次 API 调用 / 9 个不同 API**（LoadLibraryExW、GetProcAddress、CreateFileW/A、RegOpenKeyExW、RegQueryValueExW、SteamAPI_Init→0x0、CreateWindowExW、LoadLibraryW），含真实参数/返回值；证据 `docs/evidence/windows-guest/frida-manual/`。
- **Frida 诚实限制**：自动化 `--guest-frida` 在全新快照中的 Windows 防火墙/UAC 自动接受仍不稳定（多次自动运行客户端超时，未产生报告）；自动化闭环标 **partial**，不宣称已一键完成；手动诊断证明 Hook 抓参与 `Detected→Confirmed` 映射逻辑可行。
- **最终包安装/卸载复测**：见第 8 节（3592 files / 11,770,684,873 bytes，卸载后目录消失）。

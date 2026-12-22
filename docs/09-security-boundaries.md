# 09. 安全边界、信任域与合规口径（v0.1.0 封版）

> 本文是最终安全与合规口径。若旧文档存在早期“未实现/fail-closed 占位”表述，以本文、`docs/10-test-records.md` 与 README「本版本状态」为准。

## 1. 信任域与数据流
| 域 | 职责 | 硬边界 |
|---|---|---|
| Host 控制面 | GUI、静态分析、策略、证据/知识库、模型调用 | **永不执行目标样本**；只读访问样本并写入只读 CAS；无目标进程创建/注入 API |
| Guest 执行面 | QEMU（WHPX/TCG）+ Guest Agent | Guest `-nic none`；无宿主目录挂载；样本经一次性 FAT32 镜像复制注入；运行使用 `-snapshot` 临时叠加 |
| Evidence / CAS 面 | Analysis IR、Evidence、Claims、Unknowns、工件 | 样本 CAS 只读（SHA-256 去重）；每条结论必须可追溯到证据与信任域 |
| 知识与模型面 | 本地 llama.cpp、本地知识库、助手 | 模型仅 loopback；输出为 `ModelInferred` advisory；不写宿主配置 |

## 2. 证据与状态语义
- 状态：`Detected`（静态线索/结构检出）、`Observed`（Guest 内真实观测并回传）、`Confirmed`（有权威观测/验证证据闭环）、`Contradicted`、`Unverified`、`NotObserved`。
- **`NotObserved ≠ 未实现`**：仅表示本次采集未观测到；不得把未观测当作不存在。
- **模型输出永远不是 Confirmed 证据**：只作 `ModelInferred` advice；`frida` 当前为 `partial_not_frida`（仅进程/模块枚举，无 API 参数/hooking），不得据此把 `Detected` 升为 `Confirmed`。
- 所有 Guest 结论必须带 Guest 信任域（`guest_observed`）与原始工件/报告路径；UI Inspector 为 `STATIC-DERIVED` 模拟，不产生 Observed/Confirmed 证据。

## 3. 宿主 / 目标执行边界
- 静态分析只读：PE/ELF（goblin）、JS/TS AST、字符串/URL/注册表线索；文本预览拒绝二进制；URL query 自动脱敏。
- 目标执行只允许在隔离 Guest 内：缺 Guest/镜像/加速时明确 fail-closed（`VM_BACKEND_UNAVAILABLE` / `VM_IMAGE_UNAVAILABLE` 等），绝不回退到宿主执行。
- QEMU 11.2.0 **完整未裁剪、未修改**；WHPX 使用单 vCPU + `whpx,kernel-irqchip=off` + 默认 qemu64 CPU（`-cpu max` 曾导致 Setup BSOD，已记录于测试档案）；`-nic none`、`-rtc base=localtime`、`-snapshot` 临时叠加避免污染黄金镜像。
- 样本注入：`--guest-sample-loop --sample` 将宿主 payload 目录**复制**进一次性 MBR+FAT32 镜像作为 Guest 第二 IDE 盘（Guest 内 `D:`），运行后宿主删除该镜像；不向 Guest 暴露宿主目录。`Dock_64.exe` 的真实观测为其 Steam 购买校验弹窗；不绕过任何保护。

## 4. Guest Agent 与采集范围
- 通道：COM1 JSON 行协议（ping / sysinfo / proc_list / module_list / window_list / screen_capture）；无通用 `exec`、无网络服务、无宿主文件访问。
- `screen_capture`：Guest 内 Win32 GDI `BitBlt`（`GetDC(0)` 桌面或窗口 DC，BMP；GDI+ PNG 可用时输出 PNG）。DX 窗口的窗口 DC 可能全黑，因此样本循环**优先桌面 GDI**（DWM 合成帧）。
- **渲染采集准确口径**：`DWM 桌面 GDI 截屏，不含 D3D11/D2D 管线抓帧`；不采集 DrawCall / PipelineState / Shader / RenderTarget / Resource / Swapchain。
- `gui-uia`：Win32 `EnumWindows` 窗口清单（hwnd/pid/class/title/rect/visible）；**不是** UI Automation 控件树，不执行控件动作。
- `frida`：`partial_not_frida`；镜像未安装 frida-server，未执行 hooking / API 参数拦截；仅 Toolhelp 进程/模块枚举。
- 维护/样本启动：QMP 键盘注入（Win+R / UAC 接受）仅用于本地 Guest 编排；维护脚本在 Guest 内运行并以 `D:\PROGRESS.TXT` 记录。

## 5. Windows Guest 精简与快照边界
- 保守精简：**只禁用非核心服务 + 清理磁盘**；不删除 Appx/Edge/WebView2/Store 运行时等系统依赖，以免破坏 DWM/UIA/Agent。
- 已禁用：Windows Update、Defender 实时保护（仅配置与服务，不删文件）、Store InstallService（仅策略/安装服务）、打印/蓝牙/音频/搜索/遥测/系统还原等服务；关闭休眠/快速启动/pagefile；清缓存/日志/WinRE；CompactOS + DISM 组件清理。
- 镜像压缩：`qemu-img convert -c -O qcow2`，最终 9,022,210,048 bytes；压缩镜像重新通过 probe 与 Dock_64 闭环；运行仍通过 `-snapshot` 创建临时叠加层，回滚即丢弃叠加层。
- 精简后 Guest 进程 132 → 96，窗口枚举/GDI 截屏/样本闭环正常。

## 6. 本地模型、助手与联网策略（默认离线 + 可选 Baidu 白名单）
- 默认完全离线：无外部模型 API、无登录、无 Cookie、无遥测；`OMNI_STUDIO_NO_AUTOSTART=1` 可禁止自动拉起 llama。
- llama-server 仅绑定 `127.0.0.1`，以 `env_clear()`、沙箱 cwd/tmp、`--no-webui -np 1` 启动，退出时清理进程树；远程 endpoint 一律拒绝。**这是进程级隔离，不是内核 AppContainer。**
- 联网仅作为显式可选的知识边界回退：本地模型输出 `KNOWLEDGE_BOUNDARY` 且策略启用时，才访问 `www.baidu.com` / `baidu.com` / `baike.baidu.com`；HTTPS/443、`--max-redirs 0`、拒绝站外重定向、无 API/Cookie/登录；可用 `--no-web` 或 `data/network-policy.json` 关闭；验证码/非 200 自动离线回退。
- 本地模型（Qwen2.5-Coder-1.5B-Instruct Q4_K_M）仅用于建议/摘要/计划/测试草案，不替代真实观测。

## 7. 合规、安装与供应链
- Tool Packs：5 个官方 manifest；商业工具（IDA / Binary Ninja / BinDiff）不捆绑、不破解；用户自有工具仅通过本地 manifest 与离线许可 attestation 接入。
- 安装器：文件、模型、日志、沙箱与部署配置全部在用户选择的安装目录内；不写 `C:\Users` 缓存；提供 `uninstall.exe`；模型部署保留 1–2 个 GGUF 并删除未选，宿主探测仅内存临时使用并清零，`hostProfilePersisted=false`。
- 自修复：仅可修改工作站自有 `data_dir`；模型只提供 advisory。
- Windows Guest 镜像 `windows10-pro.qcow2`：用户本地自用构建，**禁止再分发**；Windows 许可与合规责任归用户；详见 `THIRD_PARTY_NOTICES.md`。
- QEMU 11.2.0 / llama.cpp b13603 / Qwen GGUF 的精确版本、许可与 SHA-256 见 `THIRD_PARTY_NOTICES.md` 与 `SHA256SUMS.txt`；QEMU 运行时保持完整未裁剪。
- 历史残留：QEMU 卸载注册表项需管理员清理（非管理员无法删除）；不影响本版本运行。

## 8. 发布前合规检查清单
- [ ] `OmniREStudio.exe`、QEMU、llama、Qwen GGUF、`windows10-pro.qcow2` 的 SHA-256 与 `THIRD_PARTY_NOTICES.md` / `SHA256SUMS.txt` 一致。
- [ ] 未宣称 Frida 完整、未宣称 D3D11/D2D 管线抓帧、未宣称行为级复刻。
- [ ] 未捆绑商业工具；未破解/绕过 `Dock_64.exe` 的 Steam 校验。
- [ ] 不公开再分发 `windows10-pro.qcow2`；Windows 许可由用户承担。


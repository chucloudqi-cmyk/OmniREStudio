# 后续能力交付 — Guest/TestGen/知识库/助手/安装器 (2026-12-22)

## 1. QEMU Guest Runner + Guest Agent + 快照回滚
- 新增 `studio-guest`：共享协议（newline JSON，op: ping/sysinfo/cap_list/kv_set/kv_get/echo），Linux musl 静态版（PID1 initramfs /init）与 Windows 版 `runtime/guest/windows/omni-guest-agent.exe`（COM1，掉线回退 stdio）。
- `studio-core::guest_runner`：QEMU 进程管理、串口 agent 客户端、QMP 客户端（savevm/loadvm/info snapshots）、initramfs newc 构建、Linux TCG 自检、Windows 镜像探测路径。
- **实测命令**：`OmniREStudio.exe --guest-selftest`
  - QEMU TCG（无管理员 / 无 WHPX）启动 Alpine v3.20 `vmlinuz-virt` 内核 6.6.134 + 自建 initramfs（781,312 bytes）。
  - 7 步全部 passed：agent ready/ping、sysinfo（linux/x86_64/6.6.134-0-virt/protocol 1）、KV round-trip、QMP savevm、info snapshots（omni_snap_1 73.2 MiB）、修改 guest 内存状态、QMP loadvm 后 marker 回滚为 before-snapshot。
- **Windows 路径**：`QemuBackend` 在提供 qcow2 镜像时会启动 WHPX（可用时）/TCG 并通过串口 agent 探测；当前无镜像且 WHPX 不可用，未执行。真实 target 的 frida-bridge / gui-uia / render-capture 适配器仍未实现，Broker 返回 guest-agent-ready 并明确警告“请求能力未执行”。

## 2. TestGen 实际执行（确定性静态测试套件）
- `studio-core::testrun`：10 条真实断言（IR identity、CAS SHA-256 校验、Claim→Evidence 链接、Confirmed 必须有 guest-observed 证据、模型证据仅 ModelInferred、URL query 脱敏、关系完整性、Unknown 链接、报告章节、5 Tool Pack 校验）。
- `--analyze ... --testgen` 或 `--testgen-run <ir.json> [--json]`；结果落盘 `sessions/<id>/tests/static-test-run.json`，追加 ToolDerived Evidence 并刷新报告。
- **实测**：Dock_64 10/10 passed；模型 TestGen 生成的 guest 测试保持 planned_not_executed，不伪装通过。

## 3. 本地知识库
- `studio-core::knowledge`：`data/knowledge/knowledge.json`；分析/测试/重建自动归纳 sample-profile、static-clue、library 及 study/web-study 笔记。
- CLI：`--knowledge [--search <q>] [--record <ir.json>] [--json]`。Runtime 页新增 Local Knowledge Base 卡片。
- **实测**：Dock_64 生成 14 条（1 sample-profile、8 static-clue、5 library）。

## 4. 8 阶段复刻 Dossier（静态，带诚实缺口）
- `studio-core::reconstruction` + `--reconstruct <ir.json> [--out <dir>]`：输出 behavior-spec.md、architecture.md、traceability.json、test-vectors.json、reconstruction-report.md 及可运行 `repro/verify.mjs`。
- 8 阶段：intake/static_ir/static_claims/evidence_trace/unknowns 完成；dynamic_plan 与 render_plan 为 **blocked**（无 Windows 镜像、无 render 适配器）；dossier 为 complete_with_gaps；overall=partial_static_dossier。
- **实测**：Dock_64 生成 10 个产物；`node repro/verify.mjs` 8/8 检查通过（仅静态不变量，不是目标行为复刻）。

## 5. 内置模型助手 + 边界联网（仅 Baidu）
- `studio-core::assistant`：内置 WORKSTATION_GUIDE（产品身份/能力/安全边界）；`--assistant <prompt> [--json] [--no-web] [--study]`；Pipeline 页新增 Workstation Assistant 聊天卡。
- **离线优先**：默认不联网；仅当本地模型输出 `KNOWLEDGE_BOUNDARY: <query>` 才尝试 Baidu。
- **严格白名单**：仅 `https://www.baidu.com`、`https://baidu.com`、`https://baike.baidu.com`（HTTPS、禁止 userinfo/非 443 端口、不跟随重定向到站外）；无 API、无 Cookie、无登录。
- **实测**：本地模型聊天可用（llama.cpp 127.0.0.1）；边界触发返回 boundary=true 且 `--no-web` 时 usedNetwork=false。当前网络环境 Baidu 搜索/百科对非浏览器请求返回验证码/挑战页；模块按设计拒绝并回退离线，不伪造检索结果。

## 6. 模型部署门禁与运行隔离
- `studio-core::model_deploy`：扫描托管 models 目录 GGUF；**临时**探测 CPU/RAM/磁盘评估兼容性（数值仅在内存中，评估后 write_volatile 清零；不写配置/缓存，不保存硬件信息）；推荐 1–2 个模型。
- CLI `--deploy-models [--models-dir <d>] [--keep a,b] [--json]`；GUI 首次启动进入 **Model Selection & Isolation** 门禁：选择 1–2 个模型→确认→删除未选模型→写脱敏 `data/model-deployment.json`（hostProfilePersisted=false）→进入工作站。
- `maybe_autostart_llama`：`env_clear()` 后仅注入 SystemRoot/PATH/TEMP/HOME 最小变量，独立 cwd `data/model-sandbox`，TEMP 在沙箱内，仅 127.0.0.1、`--no-webui -np 1`，无工具/无外部 API/无登录。
- **边界**：这是进程级隔离（环境清空、沙箱目录、仅回环、退出清理），不是内核级 AppContainer/VM 安全边界。Rust/OS 不保证物理内存取证级擦除；我们保证不序列化/不落盘硬件探测值并覆写自有内存。
- **实测**：3 个 dummy GGUF 中保留 1 个并删除 2 个；host-probe 残留文件清除；配置无主机参数。

## 7. 工作站自我诊断与安全自修复
- `studio-core::selfrepair` + `--self-repair [--apply] [--no-model] [--json]`；Runtime 页“Diagnose & Self-Repair”按钮（后台线程）。
- 诊断 10 项：目录、toolpacks、适配器、guest 资产、知识库完整性、模型部署、会话/报告、临时残留、host 探测残留、本地模型。
- 修复仅限 data_dir：补目录、清 tmp、从 session IR 重建知识库/报告、校验/重建 initramfs、清除 host-probe 残留；模型只输出 advisory JSON，不能直接执行修改。
- **实测**：`repaired_with_notes`，diagnostics=10，repairs=6；本地模型在线时 modelAvailable=true 且产生 advisory。

## 8. 安装器与卸载器
- `installer.exe`（原生 egui GUI + `--silent` CLI）：扫描载荷 `runtime/models/*.gguf`，临时适配检测并推荐；列出模型大小/量化/预计 RAM；支持自定义安装目录；选择不兼容模型时显示红色危险信号（提示检测误差可能并要求勾选确认）；仅复制所选 1–2 模型；生成 `data/model-deployment.json`；复制 `uninstall.exe`。**所有安装文件、data、缓存、模型沙箱均在用户指定目录内，不写 AppData/用户目录缓存**。
- `uninstall.exe`：确认框（或 `--silent`），校验安装标记后终止相关进程、删除安装目录内所有文件，随后通过独立延迟进程删除自身与空目录；不触碰安装目录外文件。
- **实测**：`installer.exe --silent --target target/install-test/OmniREStudio` → exit 0，3,510 files / 2,331.6 MiB；`OmniREStudio.exe --version` 正常；`uninstall.exe --silent --dir ...` → exit 0，等待后安装目录完全消失。
- 本次交付仅随包 **1 个**开源 GGUF 模型（Qwen2.5-Coder-1.5B-Instruct Q4_K_M）；安装器支持多模型候选/选择/删除逻辑（单元测试覆盖 3 选 2 删除其余），更多模型只需放入载荷 runtime/models。

## 9. 仍未完成 / 诚实限制
- Windows Guest 镜像未构建；WHPX 需管理员启用并重启（本链路用 TCG Linux 验证了 runner/agent/快照，Windows 镜像路径代码已接但未执行）。
- frida-bridge / gui-uia / render-capture 适配器仍未实现；Render Graph 仍是规划/空态，不伪造帧。
- 8 阶段复刻仅静态 dossier + 可运行静态验证脚手架，不是目标二进制行为复刻或反编译源码。
- 模型运行隔离为进程级，不是内核沙箱；Baidu 联网在真实网络可能遇到验证码而自动回退离线。
- 安装器未注册 Windows “应用和功能”注册表项（避免额外写入用户/系统区域）；卸载入口为安装目录内 `uninstall.exe`。

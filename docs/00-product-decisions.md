# 00. 产品决策与边界（v0.1）

## 1. 产品定位

**OmniRE Studio** 是一个完全本地运行的软件逆向工程工作站：

- 面向 Windows PE/GUI 桌面程序首发，后续扩展 Linux ELF / Android / Electron。
- 以 **证据 → 假设 → 实验 → 验证** 为工作闭环，不以聊天框为中心。
- 用户可见的主界面是：样本总览、代码/反汇编工作区、行为图、Render Graph、运行/实验时间线、证据与知识库、复刻与差分验证。
- 内置轻量专一的本地模型团队，负责规划、归纳、映射、规格与审查；模型不是事实来源。

## 2. 已拍板决策

| # | 决策项 | 结论 | 核心理由 |
|---|---|---|---|
| 1 | 首发平台 | **Windows PE / GUI 优先**；Linux 分析镜像作为静态工具链宿主同步支持 | 最契合 Render Graph 竖井与桌面程序逆向；现有 Ghidra/PE 工具链成熟 |
| 2 | VM 后端 | **QEMU + WHPX**，支持 VDI/VMDK → qcow2 导入；WHPX 不可用回退 TCG 并提示降级 | 对 Windows 10/11 兼容性好；快照、断网、QMP 控制成熟 |
| 3 | UI 技术栈 | **纯 Rust 原生**：egui/eframe 外壳 + 自定义 wgpu 画布；不使用 Tauri/WebView2/Electron 作为核心 | 零 WebView 依赖、自包含、轻量、高帧率节点图与时间线 |
| 4 | 模型起点 | **单一本地 llama.cpp server 端点** + 多 Role Prompt + grammar JSON Schema；稳定后再按角色拆模型 | 单机显存有限，避免多模型换页；先跑通状态机与 Reviewer |
| 5 | 插件边界 | 先做 **5 个内置官方插件**，内部协议按未来对外开放设计；稳定后再开放第三方 SDK | 先跑稳 Analysis IR 与 Broker 动作信封，避免过早设计返工 |
| 6 | 执行权限 | 沙箱内最高权限、全自动；沙箱外零权限、全审计；“事前 profile 授权、事中零确认” | 虚拟环境内可自由做高危操作；真正风险在跨边界 |
| 7 | 网络 | **全程离线**：QEMU 默认 `-nic none`；模型服务只走本地 Socket；无遥测、无自动更新 | 本地、隐私、可复现、可控 |
| 8 | 工具合规 | 内置开源核心；商业/受限工具通过用户离线 Tool Pack + 合法 license 接入；不破解、不篡改、不隐藏分发 | 法律、供应链安全、产品可信度 |
| 9 | 证据模型 | 每条 Claim 绑定 Evidence；状态：Detected/Observed/Confirmed/Contradicted/Unverified/NotObserved；Guest 数据按不可信输入处理 | 可追溯、可重放、可审计 |
| 10 | 交付物 | 每个任务有 Analysis ID / 环境指纹；输出行为规格、Render/Behavior Graph、测试向量、复刻与差分报告 | 可复现归因与验证闭环 |

## 3. 五个内置官方插件（v1）

1. `static-disasm`：Ghidra / Rizin / LLVM objdump / 内置解析器，统一静态 IR。
2. `dynamic-frida`：Frida Hook、Stalker、内存扫描、参数/返回追踪。
3. `gui-uia`：Windows UI Automation 窗口树、控件识别、截图、输入回放、界面状态时间线。
4. `render-capture`：WARP 引导、D3D11/D2D/DXGI API Hook、Shader 字节码、管线状态、帧读回。
5. `diff-verify`：二进制/行为/API/GUI 差分与测试执行；可选接入用户自备的 BinDiff/Diaphora 等。

## 4. 非目标与明确拒绝

- 不构建在线云服务、账号体系、遥测或自动联网更新。
- 不将 IDA、Binary Ninja、BinDiff 等商业软件逆向、破解、去授权后内置或隐藏分发。
- 不把“未观察到”表述为“未实现”；不伪造精度达标或复刻认证。
- 不承诺“AI 自动完全理解任意软件”；理解范围由覆盖度指标、证据与未决未知项共同界定。
- 不在核心路径依赖 WebView、Electron、VS Code 或外部浏览器。

## 5. 阅读顺序

1. 本文：决策与边界。
2. `01-system-architecture.md`：总体运行模型与安全边界。
3. `02-tool-pack-spec.md`：工具如何离线接入、许可如何记录、如何回退。
4. `03-rust-ui-render-stack.md`：UI/Render Graph/编辑器如何用 Rust 原生实现。
5. `schemas/` 与 `examples/`：可机器校验的契约初稿。

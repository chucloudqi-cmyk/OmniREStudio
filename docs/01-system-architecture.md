# 01. OmniRE Studio 系统架构（v0.1）

## 1. 目标与不可违背的约束

1. **本地离线**：模型、工具、知识库、VM 镜像全部在本机；运行期无外网、无遥测。
2. **主机与目标隔离**：目标样本与逆向工具只在一次性 Guest VM 中运行；主机只做控制面与证据面。
3. **证据优先**：任何 Claim 必须关联 Evidence ID 与证据锚点；模型不能直接制造事实。
4. **沙箱内最高权限、全自动**：Guest 内动作不逐条人工确认；以快照回滚与资源上限兜底。
5. **边界零信任**：Guest 回传的一切字节都按不可信输入处理；Host 先校验、净化、哈希后才能进 IR/CAS。
6. **工具合规**：内置开源核心；商业/受限工具由用户自备许可后离线导入适配器。
7. **可复现**：每个任务生成 Analysis ID / 环境指纹，记录样本哈希、工具版本、VM 镜像摘要、模型与规则版本。

## 2. 四平面架构

~~~text
┌────────────────────────────── Host / Control Plane ──────────────────────────────┐
│ Studio UI (Rust native)                                                           │
│   ├─ Mission Control / Analysis Lab / Behavior Graph / Render Graph               │
│   └─ Runs / Timeline / Reconstruction / Knowledge / Plugins / Broker Console      │
│                                                                                   │
│ Agent Runtime (state machine, DAG, budgets, checkpoints, replay journal)          │
│ Model Gateway (local llama.cpp; role prompts; grammar JSON; reviewer context)      │
│ Policy + Execution Broker (ActionEnvelope; profile; audit; quotas; kill switch)    │
│ Knowledge Engine (Verified / Pattern / Domain Packs / Code Index)                  │
│ Evidence Plane (Analysis IR; SQLite + FTS5; CAS; schema validator; sanitizer)      │
└───────────────────────────────────┬───────────────────────────────────────────────┘
                                     │ bounded RPC (vsock / virtio-serial)
                                     │ only ActionEnvelope → Guest; framed artifacts ← Guest
┌───────────────────────────────────▼───────────────────────────────────────────────┐
│ Guest / Execution Plane (ephemeral QEMU VM, WHPX, default no NIC)                  │
│   Omni Agent (minimal, read-only rootfs, host-verified digest)                     │
│   Tool Runtime + installed Tool Packs + 5 official plugins                         │
│   Target sample (read-only input) → WARP / API hooks / GUI / Frida / debugger      │
│   Guest capture: process/module/fs/registry/network-loopback/UI/render frames     │
└───────────────────────────────────────────────────────────────────────────────────┘
~~~

### 2.1 Host 控制面组件

| 组件 | 职责 | 关键约束 |
|---|---|---|
| `studio-ui` | 原生桌面 UI、图/时间线/代码视图、审批与回放展示 | 无 WebView；不直接执行目标 |
| `agent-runtime` | 有限状态机、任务 DAG、预算、检查点、重试、journal | 只通过 Broker 发动作；状态转换有 guard |
| `model-gateway` | 调本地 llama.cpp、role prompt、grammar、上下文检索 | 仅本地 Socket；只读 IR；无工具执行权 |
| `broker-host` | ActionEnvelope 构造、策略、配额、超时、审计、VM 生命周期 | 边界动作硬阻断；kill switch |
| `evidence-store` | schema 校验、媒体净化、CAS、SQLite/FTS5、Analysis ID | Guest 数据不可信；哈希由 Host 重算 |
| `knowledge` | Verified/Pattern 知识库、离线知识包、检索 | 模型不能直接写 Verified |
| `tool-registry` | Tool Pack 元数据、能力路由、健康检查、回退链 | 不按工具名硬编码；按 capability 选工具 |

### 2.2 Guest 执行面组件

- **Omni Agent**：最小权限的常驻服务（可提权执行 guest 内动作），只接受 Broker 的带签名/带 actionId 的 ActionEnvelope；不向 Host 发命令。
- **Tool Runtime**：只读工具镜像 + 已安装 Tool Packs；每个工具在独立进程运行；统一输出 ResultEnvelope。
- **Capture 插件**：`render-capture`（WARP/D3D11/D2D/DXGI Hook/帧读回）、`gui-uia`、`dynamic-frida` 等。
- **输入/输出通道**：样本只读挂载；工具与日志写入 guest 临时盘；Host 只通过受控 RPC 接收帧消息与导出产物。
- **网络**：默认 `-nic none`；无物理网卡桥接；实验性回环服务仅 guest 内部。

### 2.3 高危样本：双 VM / 两阶段模式（可选但推荐）

1. **Detonation VM**：只装最小 Omni Agent + 动态采集插件，运行样本，导出 dump/trace/screenshot/frames。
2. **Analysis VM**：只读接收导出产物，运行 Ghidra/Rizin/模型辅助分析/差分；不运行目标样本。
3. **Host 侧观察**：QEMU 虚拟网卡 PCAP（如有）、qcow2 快照 diff、QMP 内存转储、资源统计，作为 `host_observed` 证据。

这样即使样本在 Detonation VM 内获得 SYSTEM 并尝试污染工具/采集器，也污染不到 Analysis VM 与知识库。

## 3. 权限模型：事前 profile 授权、事中零确认

### 3.1 Sandbox Profile（运行前由管理员/用户一次性选定）

~~~json
{
  "profileId": "windows-pe-offline-v1",
  "vmImageDigest": "sha256:...",
  "guestOs": "windows-10-x64",
  "acceleration": "whpx",
  "network": "none",
  "hostMounts": "none",
  "gpuPassthrough": false,
  "clipboard": "disabled",
  "usb": "disabled",
  "maxVcpu": 6,
  "maxMemoryMb": 8192,
  "maxRuntimeSec": 1800,
  "maxDiskGb": 64,
  "allowedToolPacks": ["render-capture", "gui-uia", "dynamic-frida", "static-disasm", "diff-verify"],
  "exportPolicy": { "maxArtifactMb": 512, "maxPixels": 64000000, "allowBinaryCas": true },
  "audit": "full"
}
~~~

### 3.2 Guest 内自动放行（不弹窗、不确认）

- 运行目标、提权至 SYSTEM/root、加载驱动/服务（Guest 支持范围内）
- 进程/内存读写、补丁、API Hook、反调试绕过、代码注入、Frida/Stalker
- 文件/注册表任意修改、计划任务、本地服务、本地回环网络
- GUI 自动化、键鼠回放、截图、窗口/控件树采集
- 运行已安装的所有分析工具与 Fuzz/仿真

### 3.3 Host 边界动作（不经逐条审批，但由策略硬约束或事前配置）

| 动作 | 策略 |
|---|---|
| 出网（任何外网/DNS/代理） | **永久禁止**；QEMU `-nic none` + Host 出口防火墙自检 |
| 挂载宿主目录 | 默认禁止；只读导入需 profile 显式配置 |
| Guest → Host 导出 | 必须经过零信任导入管线；不允许 guest 指定宿主路径 |
| 执行导出二进制 | 禁止；CAS 只读不可执行，查看器只解析不执行 |
| USB/剪贴板/串口/物理 GPU | 默认关闭；仅管理员在 profile 中显式启用并重启 VM |
| 安装 Tool Pack / 模型 / 知识包 | 离线签名/哈希校验后安装；记录 license 与来源 |

### 3.4 与 L0–L3 的关系

- 开发/静态分析：可在 Host 上以 L0 只读运行解析器；不执行目标。
- 工作站默认动态执行：**L2 = QEMU VM + 无网络 + 快照**；由于没有跨边界人工动作，Guest 内无需审批。
- L3 = 更高危样本的可选强化 profile：断网 + 更少设备 + 更短预算 + 双 VM；仍是事前 profile 选择，不是逐动作弹窗。
- L1（宿主本机受限执行）只保留给开发/调试，不作为工作站产品默认。

## 4. Analysis IR 与 Claim/Trust 模型

### 4.1 核心对象

| 对象 | 说明 | 示例键 |
|---|---|---|
| `Sample` | 样本身份、哈希、格式、版本 | sha256, size, format |
| `Entity` | 函数/类/模块/窗口/控件/配置/服务/资源 | entityId, kind, addr/rva |
| `Relation` | 调用、引用、加载、IPC、UI 事件、因果边 | from, to, relationKind, evidenceId |
| `Experiment` | 一次可重放运行：profile、输入、随机种子、时间 | experimentId, inputVec, seed |
| `ToolRun` | 工具调用记录：工具、版本、摘要、耗时、回退链 | toolPackId, digest, attempts |
| `Evidence` | 原始证据锚点 + 采集后端 + 信任域 | evidenceId, anchor, trustDomain |
| `Claim` | 能力/行为主张与状态 | claimId, state, evidenceIds |
| `Unknown` | 未决问题与建议探针 | unknownId, question, priority |
| `Artifact` | CAS 中的不可变产物 | artifactId, sha256, mime, schemaRef |
| `RenderFrame` | 帧、DrawCall、Shader、PipelineState、资源引用 | frameId, backend, screenshotRef |

### 4.2 Claim 状态

- `Detected`：静态线索存在，不代表运行时行为。
- `Observed`：运行时观测到相关现象，尚未建立语义确认。
- `Confirmed`：静态与动态/差分证据相互印证。
- `Contradicted`：证据冲突，必须保留冲突并复核。
- `Unverified`：有主张但未执行对应验证。
- `NotObserved`：动态阶段已执行但窗口内未观察到；**不等于未实现**。

### 4.3 Evidence 信任域

| trustDomain | 来源 | 权重/用途 |
|---|---|---|
| `host_observed` | QEMU 网络 PCAP、qcow2 快照 diff、QMP 内存转储、Host 资源统计 | 高；可交叉验证 guest 报告 |
| `guest_observed` | Omni Agent / 插件上报的 API trace、模块、UI、渲染帧 | 中；需注意被样本 tamper 的可能 |
| `model_inferred` | 模型归纳、假设、命名建议 | 仅线索，不得单独支撑 Confirmed |
| `tool_derived` | 反编译/符号分析等确定性工具输出 | 取决于工具与输入哈希，仍需锚点 |

## 5. 零信任产物导入管线

~~~text
Guest result frame (bounded bytes)
  → Host frame reader: max message/frame/time, streaming hash
  → Schema parse (prost/JSON Schema; unknown fields reject; depth/count limits)
  → Quota check (size, pixels, decompression ratio, object count)
  → Media sanitizer worker: decode → RGBA8 → max pixels → re-encode PNG (strip metadata)
  → Artifact store: Host-computed sha256 → immutable CAS blob (read-only, non-executable)
  → Trust tagging (trustDomain, captureBackend, tool digests, guest image digest)
  → Analysis IR / SQLite write (transactional, schemaVersion)
~~~

规则：

1. Guest 不能指定 Host 路径；Host 根据 artifactKey/schema 生成路径。
2. 图片只在无网络、无宿主权限的独立 worker 中解码；限制最大像素/边长；PNG 纯 Rust 重编码；JPEG/WebP 等 C 依赖 codec 必须在隔离 worker 中。
3. 二进制产物不解析、不执行；以 `blobs/sha256/xx/<hash>` 存储；Linux 挂载 `noexec`；Windows 设置拒绝执行 ACL、统一 `.bin`、永不自动启动。
4. 所有 artifact 记录生产它的 plugin ID/version、guest image digest、schemaVersion、capture time、hash。

## 6. Agent Runtime 与模型团队

### 6.1 显式状态机

~~~text
Intake → Plan → Act → Validate → Done
                   ↘ Failed → Recover → Plan
(AwaitBoundaryApproval 仅用于事前 profile/导入等边界配置，不在 Guest 运行中介入)
~~~

- 每次任务有 token/time/tool-call/disk 预算与停止条件。
- 每次转换写 journal；可从任意 checkpoint 分支重放。
- 模型只能产 Proposal/Claim/Hypothesis；`Confirmed` 只能由 Host 校验器结合证据状态机写入。

### 6.2 模型角色（v1 单一 llama.cpp 端点 + Role Prompt）

| 角色 | 输入 | 输出 | 约束 |
|---|---|---|---|
| Router/Planner | 样本元数据、IR 摘要、未知项 | 任务 DAG、下一步实验 | 引用 IR 节点 ID；不写事实 |
| Static Analyst | 反编译/汇编片段、符号、字符串 | FunctionSemantics、候选调用链 | JSON Schema；必须带证据锚点 |
| Dynamic Analyst | trace、模块、网络、文件/注册表事件 | 行为归因、静动态对照 | 区分 NotObserved 与未实现 |
| GUI/Render Mapper | 截图、UI 树、DrawCall、Shader、资源 | Render Graph 边、UI→代码映射 | 每条边带 Frame/Experiment ID |
| Spec Writer | Confirmed/Observed 行为、接口 | 行为规格、契约 | 只能引用已确认证据 |
| TestGen | 规格、输入域、副作用 | 测试向量、断言、GUI 场景 | 排除时间/随机数干扰 |
| Reviewer | Claim + Evidence（独立上下文） | 通过/打回/缺失证据 | 不看作者思维链 |
| Retriever | 查询 | 证据/代码/知识片段 | 本地 FTS5/向量；返回 ID |

模型调用采用 grammar/JSON Schema 约束输出；单模型并发 1，共享 prompt cache；稳定后再按角色拆分权重。

## 7. 工具运行时与五个内置插件

- Host Tool Registry 按 **capability** 选工具，不按名称硬编码。
- 5 个内置官方插件：`static-disasm`、`dynamic-frida`、`gui-uia`、`render-capture`、`diff-verify`。
- 详细 Tool Pack manifest、许可元数据、Adapter 协议、回退链见 `02-tool-pack-spec.md`。
- 每个工具在 Guest 内独立进程运行；工具崩溃/超时/输出不合 schema 都记录 `captureLimitations` 并触发回退。

## 8. 知识引擎

| 层 | 内容 | 写入规则 |
|---|---|---|
| Verified Behavior | 实测/差分确认的行为、接口、副作用 | Host 校验 + Reviewer + sample/tool/evidence 元数据 |
| Reusable Pattern | 跨样本线索、API 组合、常见渲染/持久化模式 | 模型可提议；仅作线索，不作复刻依据 |
| Domain Packs | Windows API、D3D/D2D/DWM、PE/ELF/.NET/Android、Shader 规范 | 离线签名包导入；保留来源与许可 |
| Code Index | 函数摘要、伪代码、证据片段索引 | FTS5；可选本地向量索引；带证据 ID |

冲突写入 `Contradicted` 而不是覆盖；所有条目带 sample hash、版本、置信度、环境指纹；支持离线快照导出。

## 9. Render Capture 架构摘要

详见 `03-rust-ui-render-stack.md` 的 UI 部分；采集侧要点：

- 区分“应用渲染帧”与“DWM 合成桌面帧”；DWM 在独立进程，不声称应用内 Hook 可捕获 DWM。
- 采集后端 R1–R4：
  - R1 WARP 引导：Hook `D3D11CreateDevice` / DXGI 适配器枚举，导向 WARP 软件适配器；
  - R2 API Hook：DXGI Present、D3D11 Draw*/Clear/SetShader/Create*Shader/CreateTexture2D、D2D Draw*/Fill*、DirectComposition/DWM 应用侧调用；
  - R3 帧读回：Present 前 RTV `CopyResource` + `Map`；应用窗口截图；可用的最终桌面采集；
  - R4 可选硬件直通：仅用于 WARP 无法覆盖的 D3D12/视频/硬件特性，默认关闭。
- 采集内容：DrawCall、RenderTarget、PipelineState、Shader 字节码（DXBC/DXIL）、纹理/资源、帧序号、帧哈希。
- 确定性：虚拟时钟、RNG 种子、固定分辨率/DPI/主题、输入回放；记录 `renderBackend=warp|native|passthrough` 与限制。

## 10. 完全离线保障

- Host 应用启动自检：无外网规则启用；模型服务仅绑定本地 Socket/127.0.0.1 随机端口。
- QEMU 默认 `-nic none`；无桥接网卡；网络实验必须显式 profile 且仍不接物理网卡。
- 无遥测、无自动更新、无账号、无在线 license 检查。
- 更新只通过离线签名的 `.omnipack`：另一台设备下载 → 验签 → 导入；应用自身永不发起下载。
- 模型权重、工具包、知识包、VM 镜像全部 CAS 存储并校验摘要。
- 可导出完整 Analysis Bundle 到另一台离线机器复现。

## 11. 威胁模型与缓解

| 风险 | 缓解 |
|---|---|
| Guest 被样本控制/篡改 Agent 输出 | 零信任导入、Schema/配额、trustDomain、host_observed 交叉验证、双 VM |
| QEMU/设备逃逸 | 最小设备集、禁用 USB/剪贴板/GPU 直通、及时更新 QEMU/WHPX、Host 进程沙箱化 |
| 工具/解析器漏洞 | 每个工具独立进程、Guest 一次性、超时/内存上限、输出 schema 化、CAS 不可执行 |
| 恶意图片/压缩包 | 独立 worker 解码、像素/大小/解压比上限、重编码剥元数据、拒绝未知字段 |
| 模型幻觉/错误自信 | 证据锚点校验、JSON Schema、Reviewer 独立上下文、Confirmed 仅 Host 写入、Unknown 台账 |
| 工具供应链 | 离线签名、SHA-256、发行者信任、无安装后脚本、镜像摘要进 Analysis ID |
| 商业工具许可 | 不内置/不破解；用户离线 Tool Pack 自备 license；适配器只用官方 API |
| 资源耗尽 | VFAT/磁盘上限、VM 配额、消息限速、队列背压、Host kill switch |

## 12. MVP 里程碑与验收

### M0（2–3 周）协议与 UI 性能骨架

- 冻结 5 份 schema：Analysis IR、Render IR、ActionEnvelope、Tool Pack、EvidenceExport。
- Rust UI 骨架：Mission Control + Analysis Lab + Graph 画布；合成数据 10k 节点 / 100k 时间线事件验证 60fps 目标。
- 验收：无 WebView 进程；图交互 p95 < 16ms；schema round-trip 测试通过。

### M1（3–4 周）VM + 5 个内置插件竖井

- QEMU + WHPX 启动、qcow2 快照、`-nic none`、QMP、vsock/virtio-serial、Omni Agent。
- 5 个插件 + 自编 D3D11/D2D 测试程序跑通：WARP 引导 → API Hook → DrawCall/Shader 采集 → 帧读回 → Render Graph。
- 验收：Guest 内高危动作全自动；主机零写入；快照可回滚；导出经过净化管线；WARP 帧哈希可复现。

### M2（3–4 周）模型 Agent + 证据闭环

- 单一 llama.cpp 端点、Role Prompt + grammar JSON、状态机 + journal + Reviewer。
- 对一个 PE/Electron 样本生成带证据的 Behavior/Render 规格与测试向量。
- 验收：所有 Claim 均有 evidenceIds；Reviewer 能打回无证据主张；Unknown 清单可追踪。

### M3（持续）复刻与差分、知识沉淀、盲测

- 8 阶段 Reconstruction Studio、多维差分、Verified/Pattern 知识库、盲测基准与 Failure Analysis Report。

## 13. 关联文档

- `02-tool-pack-spec.md`：工具包与商业工具合规接入。
- `03-rust-ui-render-stack.md`：Rust 原生 UI / 图形 / 编辑器方案。
- `schemas/tool-pack.schema.json`。

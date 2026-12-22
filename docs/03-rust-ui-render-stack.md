# 03. Rust 原生工作台 UI 与 Render Graph 技术方案（v0.1）

## 1. 结论

- **不使用 Tauri 2、WebView2、Electron、VS Code/Code-OSS 作为核心壳。**
- 采用 **winit + egui/eframe（wgpu 后端）作为外壳**；节点图、时间线、Hex/代码高性能视口使用 **自定义 wgpu 管线**，不使用 egui 逐节点 widget。
- 目标是 Windows 10/11 上无 WebView 依赖、单安装包、离线原生工作站；CPU/GPU 后端优先 DX12/Vulkan（wgpu 支持），若必须在 D3D11 上运行，则提供基于 `windows-rs` 的可选 D3D11 画布后端实现同一 `CanvasBackend` trait。
- UI 定位：**工作台 + 图 + 代码 + 证据**，不是聊天框；自然语言只作为命令面板/任务输入的一种方式。

## 2. 技术栈选型

| 层 | 选择 | 说明 |
|---|---|---|
| 窗口与输入 | `winit` + `windows-rs`（Windows 原生扩展） | 原生窗口、DPI、拖放、文件对话框、托盘 |
| UI 外壳 | `egui` / `eframe`（`wgpu` renderer） | 快速搭建面板、表单、状态芯片、Dock |
| 停靠布局 | `egui_dock` 或自研 Dock | Lab/图/时间线/侧栏可拖动保存 |
| GPU 画布 | 自研 `studio-render`（`wgpu`） | 图、时间线、Hex、文本、截图 |
| 文本缓冲 | `ropey` | 大文件增量编辑/只读查看 |
| 语法解析 | `tree-sitter`（C/C++/Rust/JS 等） | 后台增量高亮与结构折叠 |
| 字体/排版 | `cosmic-text` / `glyphon` + 自建 glyph atlas | 中文与等宽字体、虚拟化文本 |
| 图数据 | `slotmap` / arena + CSR 邻接表 | 避免对象图与 GC 开销 |
| 时间线 | 列式 `Vec` + 二分定位 | 百万级事件虚拟化 |
| 持久化 | SQLite（`rusqlite`）+ FTS5 + CAS 文件 | 本地证据库 |
| 序列化 | `serde` + `prost`（Protobuf）+ `jsonschema` | 严格 Schema 契约 |
| 哈希/签名 | `sha2` + `ed25519-dalek` | 离线包验签、CAS |
| 图片处理 | `image` + `png`（独立净化 worker） | 解码重编码、去元数据 |
| 后台并发 | `tokio`（服务）+ `rayon`（CPU 解析）+ 有界 channel | UI 永不阻塞 |

### 2.1 方案对比

| 方案 | 结论 | 理由 |
|---|---|---|
| Tauri 2 / WebView2 | 否决 | Windows 依赖系统级 EdgeWebView2；与自包含轻量定位冲突 |
| Electron | 否决 | 自带 Chromium 但内存/体积大，高密度图与长时间分析不经济 |
| iced retained GUI | 暂不选 | 结构好，但 Dock、节点图、Hex/文本编辑器等自定义组件工作量大 |
| 纯 D3D11/D2D 自绘全 UI | 不推荐 | Windows 锁定、控件/文本/国际化成本极高；仅作为可选画布后端 |
| egui 外壳 + 自定义 wgpu 画布 | **推荐** | 开发速度与性能折中最佳；核心画布完全可控 |

### 2.2 关于 VS Code

VS Code 是代码编辑器，不是 IDA，也不是反汇编器；且基于 Electron/Chromium。产品核心不内置 VS Code/Code-OSS。可选的“外部编辑器联动”只是通过 `vscode://file/<path>:<line>` 或本地 LSP/JSON-RPC 把当前文件/位置交给用户已安装的 VS Code，不成为依赖。

## 3. Cargo Workspace 规划

~~~text
omni-studio/
├─ Cargo.toml
├─ crates/
│  ├─ studio-app/          应用启动、winit/eframe、主题、快捷键、命令面板、窗口状态
│  ├─ studio-ui/           egui 组件：Dock、Claim 芯片、证据侧栏、属性表、时间线控制条
│  ├─ studio-render/       wgpu 画布：GraphScene、TimelineScene、TextView、HexView、HitTest
│  ├─ core-ir/             Sample/Entity/Relation/Evidence/Claim/Unknown/RenderFrame 类型
│  ├─ evidence-store/      SQLite、FTS5、CAS、Analysis ID、导入净化、Schema 校验
│  ├─ broker-host/         ActionEnvelope、Profile 策略、配额、审计、Kill Switch
│  ├─ agent-runtime/       状态机、任务 DAG、预算、checkpoint、journal、Reviewer 接口
│  ├─ model-gateway/       llama.cpp 本地端点、Role Prompt、grammar JSON、上下文检索
│  ├─ toolpack/            manifest 解析、验签、安装记录、Capability Router
│  ├─ knowledge/           Verified/Pattern/Domain Packs/Code Index 检索
│  ├─ vm-qemu/             QEMU/WHPX、qcow2、QMP、vsock、快照、断网策略
│  ├─ plugin-protocol/     Host↔Guest 帧协议、版本、错误码
│  └─ bench/               合成图/时间线基准、盲测与回归
├─ guest/
│  ├─ omni-agent/          Guest Agent（独立 workspace）
│  └─ plugins/             5 个内置插件（见 02 文档）
├─ schemas/
└─ docs/
~~~

Host 侧不依赖 Guest 侧代码；二者只通过 `plugin-protocol` 序列化消息。

## 4. 信息架构与页面布局

### 4.1 全局外壳

- **左侧导航**：Mission Control、Samples、Analysis Lab、Behavior Graph、Render Graph、Runs、Timeline、State & Config、Diff、Reconstruction、Test Lab、Evidence、Knowledge、Agents、Plugins、Broker Console、Settings。
- **顶部栏**：当前样本/分析 ID、执行级别（L0/L2/L3）、VM 状态（WHPX/快照/断网）、模型状态、资源占用、紧急停止、回滚。
- **底部状态栏**：后台任务、索引、证据数量、选中实体/地址、通知。
- **命令面板**：Ctrl/Cmd+K，支持自然语言 → 结构化任务，但任务必须经 Planner/状态机执行，不直接跑工具。

### 4.2 核心视图

| 视图 | 主要内容 | Rust 实现要点 |
|---|---|---|
| Mission Control | 样本卡、覆盖度四象限、Claim 列表、下一步实验、最近运行 | egui 卡片 + 数据来自 IR 查询 |
| Analysis Lab | 实体树 / 反汇编+伪代码+Hex / Graph / Evidence&Trace 四栏联动 | 自定义 Text/Hex/Graph 画布 + SelectionBus |
| Behavior Graph | UI 动作→Handler→IPC→系统 API→Render/File/Registry/Network 因果图 | 自定义 wgpu 节点图 + 分层过滤 |
| Render Graph | 帧时间线、DrawCall、PipelineState、Shader、资源、截图、函数关联 | 图/时间线/缩略图/代码四联动 |
| Runs & Experiments | 实验分支、检查点、回放、预算/耗时 | 树/时间线 + 运行日志 |
| Timeline | 进程/模块/文件/注册表/网络/UI/帧事件统一时间轴 | 列式事件 + GPU 虚拟化 |
| Reconstruction | 8 阶段看板、产物、覆盖度、差分结果 | egui 看板 + Diff 视图 |
| Evidence Explorer | Claim/Evidence/Unknown/ER 关系图 | 小规模 ER 图 + 表格 |
| Knowledge | Verified/Pattern/Domain/Code Index | 搜索 + 详情 + 来源溯源 |
| Plugins & Broker | Tool Pack 安装/许可/能力；Action 允许/阻断/日志 | 表 + 状态灯 + 审计流 |

### 4.3 Analysis Lab 四栏联动

~~~text
┌ Entity Navigator ┬ Code / Asm / Hex ┬ Graph View ┬ Evidence & Trace ┐
│ modules          │ pseudocode       │ call/render│ evidence list    │
│ functions        │ assembly         │ behavior   │ dynamic hits     │
│ strings/imports  │ hex              │ layers     │ xrefs / trace    │
└──────────────────┴──────────────────┴────────────┴──────────────────┘
~~~

中央 `SelectionBus` 维护当前选择：`entityId`、`address`（VA/RVA/FileOffset）、`evidenceId`、`frameId`。任一视图发出选择事件，其余视图订阅并定位，不互相直接调用。

### 4.4 Render Graph 产品视图（重点）

目标：从“像素”追到“指令”。

1. **Render Pipeline 条带**：UI 控件/场景 → 布局/合成 → DrawCall → GPU API（D3D11/D2D/DXGI/DWM 应用侧）→ Shader → RenderTarget/Texture → 绑定函数/资源。
2. **帧时间线**：按帧 scrub，显示 Present 边界、DrawCall 密度、纹理上传、帧哈希；支持逐帧步进。
3. **DrawCall 列表**：序号、类型、图元数、RT、Shader、资源、时间戳、链接到反汇编/伪代码。
4. **Shader / 状态面板**：DXBC/DXIL 字节码摘要、反汇编、常量缓冲、输入布局、混合/深度/光栅状态。
5. **资源缩略图**：RenderTarget/Texture 缩略图与哈希；点击回到产生它的 DrawCall 与代码。
6. **限制横幅**：显式显示 `captureBackend=warp|d3d11|native|passthrough`、WARP/驱动版本、`dwm_final_frame_unavailable` 等限制；绝不让软件采集看起来像完整硬件结果。

### 4.5 主题与视觉语言

- **Workbench 暗色**：代码、图、时间线、Trace、仪表盘。
- **Docs 亮色**：白底、深色正文、蓝绿色标题；用于规格、报告、知识库阅读。
- **Claim 状态色**：Confirmed 绿、Detected 蓝、Observed 青、Contradicted 红、Unverified 灰、NotObserved 琥珀/紫，并附文字标签（不仅靠颜色）。
- 等宽字体用于代码/Hex/地址；所有代码块显示完整文件路径与地址。

## 5. `studio-render`：高性能画布

### 5.1 与 egui 的集成方式

- 用 `egui_wgpu` 的 paint callback / 独立 `wgpu::RenderPass` 在指定矩形中绘制自定义场景；或创建独立 `wgpu::Texture` 离屏渲染，再作为纹理贴入 egui。
- 节点/边/文字/时间线全部走自定义管线；egui 只负责外壳控件与文字排版不在关键路径上的标签。
- 输入（命中测试、拖拽、框选、缩放）由 `studio-render` 的相机与空间索引处理，再回传选择事件。

### 5.2 图渲染

数据：`NodeStore`（`slotmap`）+ `EdgeStore` + CSR 邻接索引；场景数据驻留 GPU 缓冲；增量更新上传 dirty range。

渲染：

- 节点：实例化圆角矩形/图标四边面；按状态着色；选中/悬停高亮；LOD（远缩放只画点/轮廓）。
- 边：线段扩展为屏幕空间四边形或 SDF；支持曲线/Bézier 三次细分；按关系类型着色/虚线/箭头。
- 标签：glyph atlas（cosmic-text 栅格化）+ 实例化文本 quad；超过 LOD 阈值时只显示聚合标签。
- 裁剪：视口空间索引（grid/quadtree）剔除不可见节点/边。
- 布局：后台线程运行分层（Sugiyama）或增量力导向；UI 只插值显示，避免卡顿。
- 拾取：空间哈希命中测试；框选/多选/展开邻居/隐藏层。

### 5.3 时间线渲染

- 列式存储：`timestamp: Vec<u64>`、`lane: Vec<u16>`、`kind: Vec<u8>`、`entityId: Vec<u32>`；按时间二分定位可视范围。
- GPU：事件用实例化矩形/线段绘制；支持聚合（缩放到宏观时按桶合并）、标记帧边界、暂停/回放游标。
- 选中事件联动代码/图/证据；支持区间选择与差分叠加。

### 5.4 代码 / Hex 视图

- 文本：`ropey` 存储；后台 `tree-sitter` 解析并生成高亮 spans；`cosmic-text`/glyphon 排版可视行；只栅格化视口附近行。
- 伪代码/反编译文本：C-like 词法高亮；地址/函数名/证据锚点可点击。
- Hex：`memmap2` 分块读取；可视窗口缓存；结构/字符串/重定位/证据用彩色覆盖层；VA/RVA/FileOffset 三向映射。
- 同步：代码视图点击指令/地址 → Graph/Hex/Trace 同步高亮；图节点点击 → 代码跳转并滚动到地址。

### 5.5 线程与更新模型

- UI 主线程只做事件循环与绘制；解析/SQL/图布局/模型调用全部在后台任务。
- 有界 channel + 每视图 `Revision` 版本号；后台推送 `ScenePatch`，UI 合并到下一帧。
- 所有长任务可取消；切换样本/视图不阻塞、不丢证据。

## 6. Render Graph 数据模型（与 01 文档 IR 对齐）

~~~text
RenderFrame {
  frameId, frameSeq, captureTime, backend, gpuAdapter, driverVersion, warpVersion,
  width, height, frameHash, screenshotArtifactId, captureLimitations[],
  drawCalls: [DrawCall], pipelineStates: [PipelineStateRef], resources: [ResourceRef],
  shaders: [ShaderRef], correlatedFunctions: [EntityId], evidenceIds: [EvidenceId]
}
DrawCall { seq, kind, primitiveCount, renderTargets[], shaders[], inputLayoutRef, blendRef, depthStencilRef, rasterizerRef, timestampNs, evidenceId }
ShaderRef { stage, hash, format (DXBC|DXIL|SPIRV), bytecodeArtifactId, disassemblyArtifactId, constants[] }
ResourceRef { resourceId, kind (texture|rt|buffer|sampler), format, size, hash, thumbnailArtifactId }
~~~

UI 读取此模型时可从任一 `DrawCall` → `ShaderRef` → `correlatedFunctions` → 伪代码/汇编，形成“像素/帧 → 绘制调用 → 管线状态 → 函数”的可视化证据链。

## 7. 性能预算与 M0 基准

| 指标 | v1 目标 | 测试方法 |
|---|---|---|
| 冷启动到可交互 | < 2 s（不含模型加载/VM 启动） | 记录启动时间 |
| 10k 节点 / 50k 边平移缩放 | 60fps 目标（p95 frame < 16.7ms） | 合成图基准，记录 GPU 时间 |
| 100 万时间线事件缩放/滚动 | p95 < 16.7ms | 合成事件列 |
| 50MB 文本滚动 | 首屏 < 500ms，滚动无卡顿 | ropey + 虚拟化 |
| 1GB Hex 文件定位 | 随机跳转 < 100ms | mmap + 分块缓存 |
| UI 内存（不含模型/VM） | < 1.5 GB | 长期运行监测 |
| WebView/Chromium 进程 | 0 | 进程清单检查 |

M0 用 `bench` crate 生成合成图/事件流，先在无真实后端数据下验证渲染与交互达标，再接 IR/证据库。

## 8. 实施里程碑（UI 侧）

- **M0**：Rust workspace + egui/wgpu 外壳 + Mission Control 骨架 + 10k 节点图 demo + 100k 事件时间线 demo；无 WebView 进程。
- **M1**：Analysis Lab 四栏联动 + Text/Hex 视图 + SelectionBus + IR 查询；接入静态分析与证据库。
- **M2**：Render Graph 视图 + 帧 scrub + DrawCall/Shader/Resource 面板；接入 `render-capture` 产物。
- **M3**：Reconstruction Studio + Diff 视图 + Knowledge/Plugins/Broker Console + 文档亮色主题与导出。

## 9. 风险与对策

| 风险 | 对策 |
|---|---|
| egui 大图性能不足 | 图/时间线不用 egui widget；自定义 wgpu 管线 + retained scene + LOD |
| wgpu 在 Windows 使用 DX12/Vulkan，不是 D3D11 | 优先 DX12/Vulkan；旧机或 D3D11 需求用 `windows-rs` 实现可选 `D3D11Canvas`，不阻塞核心 |
| 文本排版/中文/等宽字体复杂 | `cosmic-text` + 自建 glyph atlas；先只支持内置字体与系统 font fallback |
| 多面板联动导致状态耦合 | 单一 `SelectionBus` + IR 查询，不跨组件直接引用 |
| 开发者偏好 VS Code | 提供外部 `vscode://` / LSP 联动，不内嵌、不依赖 |
| Windows 高 DPI/多屏 | winit 原生 DPI 事件 + 每 monitor 缩放；截图标定 |
| 大文件/大图内存 | mmap、分页、LOD、可视区裁剪、GPU 缓冲复用、有界队列 |

## 10. 关联文档

- `01-system-architecture.md`：四平面、权限、IR、零信任导入、离线保障。
- `02-tool-pack-spec.md`：Tool Pack / Adapter / 回退链。
- `schemas/tool-pack.schema.json` 与 `examples/`。

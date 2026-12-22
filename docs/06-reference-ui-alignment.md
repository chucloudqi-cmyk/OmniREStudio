# 参考图 → OmniRE Studio UI 对齐记录

## 1. 参考图来源与读取

用户提供的 10 张参考图已从 DSH 附件对象中找回并保存到 `refs/ref01.png … ref10.png`（仅作内部设计参考，不随发行包再分发；原图带第三方水印）。已逐张读取并提取产品语言：

| 参考 | 内容 | 提取的设计语言 | OmniRE Studio 对应视图 |
|---|---|---|---|
| ref01 | Smart Contract Auditor 深色控制台 | 顶栏产品名+版本+5 个 KPI；左侧 MAIN/ANALYSIS/TOOLS/SYSTEM 导航；样本头部 + 评分环 + 风险/概览/状态；左代码/发现、中漏洞卡片、右雷达与运行数据；底部洞察/建议/时间线 | **Dashboard（Mission Control）**：顶栏 KPI（Analyses/Claims/Evidence/Detected·Confirmed/Unknowns）、评分环、Findings Summary、Sample Overview、静态告警列表、Capability Radar、Runtime & Local Model、底部 AI Insight / Recommendations / Timeline |
| ref02 | IDA 风格多栏工作台 | 最左函数/实体树；中间代码视图（含标签页/行号）；右侧图/导入/字符串；底部输出 | **Workbench（Analysis Lab）**：实体树、Preview/Hex/Strings/Disassembly 标签页、Inspector（Graph/Imports/Evidence）、底部 Output 状态条 |
| ref03 | zeriQ 自主流水线 | 左导航 + 主区域阶段列表（编号、描述、绿勾/当前态）+ 右侧 Activity 角色卡 + 底部 Output | **Agent Pipeline**：7 阶段流水线（Intake→Plan→Static Analysis→Validate→Independent Review→Spec Draft→Report）、8 角色 Activity 卡（DONE/JSON、READY、INDEPENDENT）、角色输出与实时日志分栏 |
| ref04 | Causal Graph | 左侧 STATS + HOT FILES；中央节点图（热节点/选中）；右侧 Nothing selected 详情 + 说明；图例 | **Behavior Graph**：STATS、Hot Entities、五列分层实体关系图（sample→module→library/clue→string→import）、点击选中详情/邻居、Next Best Evidence |
| ref05 | AI Agent 状态机 | 显式 Intake→Plan→Act→Validate→await_human→Done 状态与失败恢复；受控转移 | **Agent Pipeline 顶部状态机条** + Runtime 页状态机说明；代码中 `AgentRuntime` 状态机（单元测试覆盖） |
| ref06 | 插件系统总体架构 | Host Plugin Manager → IPC → 隔离插件进程 → 独立运行时 | **Tool Packs**：Host Plugin Manager/Execution Broker → IPC → 5 个插件进程卡（ADAPTER EXE FOUND / MANIFEST ONLY）→ Guest Execution Plane |
| ref07 | SQLite ER 图 | 深色数据库表框 + 字段列表 + 关系连线 | **Evidence / ER**：samples / claims / entities / evidence / unknowns 表框与连线（由 Analysis IR 实时投影），右侧 Evidence Drawer + Claims Audit |
| ref08 | Execution Broker 架构 | Control Plane → Execution Surfaces → Isolation Layer → Shared Guardrails → Outcomes；旁路 Sandbox Escape 拦截 | **Runtime / Broker**：分层架构（含 QEMU/WHPX/Guest 状态徽标）、Guardrails 六卡、Outcomes 三卡；下方 Runtime Probe、8 角色状态、Implementation Status |
| ref09 | 路线图/甘特 | 深色路线图层级与时间轴 | 未单独做路线图页；路线与缺口记录在 Docs/Status 与 Implementation Status 卡 |
| ref10 | 双主题文档（白底正文 + 深色代码块） | 左侧白底文档正文、右侧深色语法高亮代码；完整路径/状态 | **Docs & Reports**：左侧白底 Overview/Status 文档，右侧深色 Report / IR JSON / Build Info（带行号、语法着色） |
| 追加参考（IDA 专业版风格，symgraph.ai） | IDA 多栏：函数/反汇编/伪代码/图/摘要；用户要求右侧模拟目标软件运行图、悬停区域联动左侧代码高亮（浏览器检查器体验） | **Workbench → UI Code + UI Surface（UI Inspector）**：左侧实体树 + 重构映射代码（自动滚动/高亮）；右侧模拟 MyDockFinder 运行画面（菜单栏、主窗口、偏好窗、右键菜单、Dock 底板、图标、Tooltip、L0–L6 渲染层）；悬停/点击区域联动左侧代码；明确标注 SIMULATED / STATIC-DERIVED / NOT ORIGINAL SOURCE |

## 2. 实际截图验证

以下截图由最终原生程序在 1536×960 屏幕（200% DPI）上实际运行并截图（自适应逻辑补偿 DPI，窗口完整落在屏幕内），见 `docs/evidence/ui/`：

- `01-dashboard.png`（对应 ref01）
- `02-workbench.png`（对应 ref02）
- `03-behavior-graph.png`（对应 ref04）
- `04-agent-pipeline.png`（对应 ref03/ref05）
- `05-render-graph.png`（Render 管线规划）
- `06-evidence-er.png`（对应 ref07）
- `07-toolpacks.png`（对应 ref06）
- `08-runtime-broker.png`（对应 ref08）
- `09-docs-reports.png`（对应 ref10）
- `10-ui-inspector-hover.png`（Workbench UI Code + UI Surface：悬停 Browser 图标联动高亮 8 行映射代码；静态推演，非真实采集）

## 3. 对齐结论

- **已对齐**：深色控制台产品语言、左侧分组导航、顶栏 KPI 与状态徽标、样本评分环、多栏 IDE 工作台、流水线+Activity、Causal Graph、ER 表框、Plugin/Execution Broker 分层架构图、双主题文档。中文采用系统黑体加载，字体与图形均原生 egui 绘制（无 WebView2/Electron）。
- **非像素级复刻**：参考图来自 10 个不同的真实产品（含水印），并非同一套可像素照搬的设计稿；本实现按上述信息架构与视觉语汇统一为 OmniRE Studio 自身风格。
- **UI Inspector 边界**：右侧模拟运行画面与左侧映射伪代码由静态 Claims/Imports 推演，用于展示“浏览器检查器式”的悬停联动体验；不是原始源码，也不是运行时采集或 Confirmed 证据。
- **仍未完成的视觉部分**：ref09 路线图页未单独实现；Render Graph 因 Guest 未就绪只显示空态与规划，不伪造采集帧。

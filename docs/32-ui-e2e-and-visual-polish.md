# 32 · UI 端到端验证与视觉收口（第二轮）

> **状态：post-v3.1.0 main 后续工作。** 本记录接续 [31-ui-redesign.md](31-ui-redesign.md)，同样**不属于**不可变的 `v3.1.0` tag 或已发布 Release；workspace 版本在下一版发布切割前仍为 `3.1.0`。

第一轮完成了现代工作站壳与 M1–M4 的界面主体，但留下三类未闭环项：真实后端到 UI 的绑定、跨视图工作流联动、以及窄窗/像素级视觉回归。第二轮在不改变 CLI、AnalysisIR 与 Evidence 信任语义的前提下补齐这些缺口，并把所有结论落到可复查的本地证据与该仓库中的 JSON 记录。

## 1. 范围与代码改动

| 方向 | 实现 | 主要文件 |
|---|---|---|
| Workbench → 真实 Ghidra 反编译 | 新增 Ghidra 服务：发现安装、构造 `--ghidra-headless ... --mode decompile --out ... --json`、后台线程等待 CLI、解析真实导出为函数列表与伪代码；新增 `GHIDRA_INSTALL_DIR` 发现路径；启动新运行时清除旧导出，完成后由 `poll_ghidra_job()` 切到结果视图 | `services/ghidra_service.rs`（新）、`app/app.rs`、`app/app_state.rs`、`pages/analysis.rs`、`studio-core/src/tool_runner.rs` |
| Agent 审批签核审计 | 审批写入 IR 之外的 `approvals/advisory-approvals.jsonl`，记录 `advisory-approved` / `claimStateMutated=false` / `verifiedPromoted=false`；重启后恢复已审批集合；确认弹窗增加 180 ms 出生防抖，避免打开同帧误触按钮 | `services/evidence_service.rs`、`app/app.rs`、`layout/app_shell.rs`、`pages/agent.rs`、`pages/runtime.rs` |
| 跨视图焦点联动 | 共享 `focus_strip`（Workbench / Evidence / Behavior）；实体→证据、证据→断言、断言→证据→实体、证据→行为图节点、实体→行为图节点映射；Inspector 增加跳转按钮；全局搜索与 Behavior 时间线同步节点选择 | `pages/mod.rs`、`app/app.rs`、`layout/inspector.rs`、`pages/{analysis,evidence,behavior_graph}.rs` |
| Runtime Lab 捕获结果呈现 | 确认后真实启动后台 CLI 的 `render-capture`；UI 显示进度/耗时/退出码；新增最近捕获结果卡片（后端、coverage、fallback、pipelineHooks、帧尺寸/字节/SHA-256、真实帧预览），启动时从 `guest-actions/render-evidence-v2.json` 恢复 | `services/runtime_service.rs`、`app/app.rs`、`pages/runtime.rs` |
| 980×640 @ 200% DPI 收口 | 工作台标签自动换行；Behavior Graph 在 All 过滤下始终 5 列；Runtime 环境卡在窄宽改 2×2；Home 5 张 KPI 单行；短窗底栏默认 96 px 紧凑高度；实体树标签与详情留白；自动折叠时禁用 Inspector 误高亮；小字字号提升 | `design_system/components.rs`、`pages/{home,behavior_graph,runtime,analysis}.rs`、`layout/app_shell.rs`、`pages/mod.rs` |
| 稳定区域像素摘要回归 | 新增 `scripts/ui/visual-regression.ps1`：启动 release、切页/主题、截 client 区，对 topbar / 上半左导航图标栏 / 页面 header / statusbar 四个稳定 chrome 区域计算像素 SHA-256 与 mean RGB；基线为仓库内 JSON 清单，截图不入库 | `scripts/ui/visual-regression.ps1`（新）、`docs/evidence/ui-visual/baseline.json`（新） |

## 2. 真实键盘：全局搜索与导航

- 通过 Win32 `SendInput KEYEVENTF_UNICODE` 向获得焦点的 egui `TextEdit` 输入真实键盘事件；未使用 `OMNI_STUDIO_SEARCH` 预填，也未直接改文本。
- 输入 `w` 显示宽匹配列表；继续输入 `indow`（查询成为 `window`）实时收敛为 7 条：6 个 import 实体（`GetWindowsDirectoryW`、`CreateWindowExW`、`DefWindowProcW`、`SetWindowTextW`、`ShowWindow`、`UpdateWindow`）与 Claim `Static import clue [gui] ...`。
- 点击 Claim 行：清空查询，跳到 Evidence Center → Claims，并选中 `cl_512eef8caa596c96`，详情显示支撑证据 `ev_08b41bccf1971a81`。
- 另一轮点击实体 `CreateWindowExW`：跳到 Workbench 并在实体树/Inspector 中选中 `en_c9f14a07a453a022`。
- 证据：`evidence/ui-e2e/global-search-keyboard.json`；本地截图 `target/ui-qa/out/search-1-w.png`、`search-2-window.png`、`search-5-entity-click.png`、`search-6-claim-jump2.png`。

## 3. Runtime Lab：真实 Guest 捕获链路

- 从新 UI 点击危险按钮 → 弹出二次确认 → 自动化点击「确认启动」→ 后台 CLI 子进程以 `--guest-action render-capture --accel whpx` 运行。
- 结果：`exit=Some(0)`，UI toast/日志显示 `elapsed=67487 ms`；后端 `dxgi-duplication`，`coverage=frame-only`，`fallbackUsed=false`，`pipelineHooksUsed=false`。
- 真实帧：`1024×768`、331,093 B、SHA-256 `0fc3f27ecd603d39f890c461173bca4d9d01c34c0c842ebe6e8d11a7da71898c`；无残留 QEMU。
- 结果卡片从 `guest-actions/render-evidence-v2.json` 恢复，显示后端、coverage、fallback、pipelineHooks、帧尺寸/字节/SHA 与真实帧预览。
- **诚实边界：** 这是 L1 像素捕获（DXGI Desktop Duplication），不是 D3D11/D2D DrawCall、Shader、Resource 或 Swapchain 的 pipeline trace；`pipelineHooksUsed=false`。
- 证据：`evidence/ui-e2e/runtime-guest-capture-ui.json`；本地截图 `target/ui-qa/out/runtime-2-confirm.png` … `runtime-6-resultcard.png`。

## 4. Workbench → Ghidra 真实反编译

### 4.1 交互与实时轮询

- 入口：Workbench → `反编译` 标签 → 点击运行按钮（全窗口外框坐标 `807,570`）。
- 触发后页面立刻清掉旧结果并显示运行中；后台线程经共享 CLI 适配器启动 `OmniREStudio.exe --ghidra-headless ... --mode decompile --out ... --json --data-dir ... --ghidra-home ...`。
- 实测进程链：`OmniREStudio.exe --ghidra-headless` → `cmd.exe analyzeHeadless.bat` → `java.exe`。
- 本轮最终实时运行（`agent-data`，dark）：导出文件在约 **66.7 s** 时首次出现（仅检查存在性）；`analyzeHeadless` 随后继续项目保存/JVM 清理约 **39.76 s** 才退出；UI 由 `poll_ghidra_job()` 在 CLI 退出后约 **3.5 s** 内自动切换为结果视图，**未重开应用**。
- CLI 退出后无残留 `java.exe` / `analyzeHeadless` / `--ghidra-headless` 子进程。

### 4.2 真实导出数据

| 指标 | 值 |
|---|---|
| 样本 | 自编探针 `uia-test-app.exe`，1,214,747 B，SHA-256 `0ec53762b7b13d51bf7437665c21f7801e5d6cb3e517f3e8bbec90bb4b111bf7` |
| 工具 | Ghidra 12.2（`GHIDRA_INSTALL_DIR` 发现），JDK 25 |
| 模式 / 语言 | `mode=decompile`；`x86:LE:64:default` |
| 函数总数 / 含伪代码 | **2473 / 2456（99.31%）** |
| 伪代码字符数 | **5,150,548** |
| 导出文件 | 5,694,726 B；SHA-256 `90b7df6e75c1763853502c2bac18f25063958106434b2a93dcda1baf42ffe5b2` |
| UI 耗时与结果 | `最近一次运行 · 108.7 s`；`ToolRunResult · Ghidra 12.2 · coverage=function-decompilation · outputHash=90b7df6e75c17638…`；4 张统计卡、可过滤函数列表、真实伪代码查看器；底栏日志与状态栏同步 complete |

- 首个函数：`FUN_140001000`，伪代码 `void FUN_140001000(void) { return; }`。
- **诚实边界：** 5.69 MB 导出、`analyzeHeadless.stdout.log` 与截图都是本地 QA 产物（`target/ui-qa/agent-data/.../ghidra-decompile/`、`target/ui-qa/out/wb-13-*.png`），不入库；结果来自自编探针在本机真实 Ghidra 安装上的运行，不代表任何第三方样本。
- 证据：`evidence/ui-e2e/ghidra-decompile-ui.json`。

## 5. Agent 审批端到端与签核审计

- 测试数据：用本机 `llama-server` 的 8 角色流水线对 `uia-test-app.exe` 静态 IR 生成（本地 `target/ui-qa/agent-data`）：13 条 evidence（8 `model_inferred`、4 `tool_derived`、1 `host_observed`）、5 条 Claims（全部 Detected）、4 条 Unknowns。
- 真实 UI：点击第一条 `ev_8682aed29ab089ad` 的审批 → 确认弹窗 → 「记录审批」→ 页面显示 `已审批（建议）`、信任标签仍为 `模型推断`、阶段 `1/8 ModelInferred approved`；toast 与日志明确 `trust domain remains ModelInferred (not Verified)`；重启后从审计日志恢复 `1/8`。
- 签核落盘：`<dataDir>/approvals/advisory-approvals.jsonl`，不进入 AnalysisIR：

```json
{"analysisId":"an_20261225101306_920eeb173276c951","claimStateMutated":false,"decision":"advisory-approved","evidenceId":"ev_8682aed29ab089ad","recordedAt":"2026-12-25T10:44:19Z","schemaVersion":1,"trustDomain":"model_inferred","verifiedPromoted":false}
```

- IR SHA-256 审批前后均为 `187fd34848ba63950abf24f7d66d6ec90fd682635e1979b7df08c637296efef3`；0 条 Claim 被提升为 Confirmed。
- 回归保护：新增 `crates/studio-app/tests/fixtures/model-inferred-ir.json`（4,019 B，真实 planner `model_inferred` 证据、anchor/artifactRef 置空）与 `repository_fixture_model_inferred_ir_approval_never_mutates_trust_or_claims` 测试；验证 IR 反序列化/校验、签核后 IR JSON 字节一致、日志 flags 为 false。
- 证据：`evidence/ui-e2e/agent-approval-e2e.json`；本地截图 `target/ui-qa/out/agent-4-confirm.png`、`agent-5-approved.png`、`qa2-agent-980x640-200.png`。

## 6. 跨视图工作流联动

| 步骤 | 操作 | 实际结果 |
|---|---|---|
| 1 | 顶栏搜索输入 `window`，点击 `CreateWindowExW` | Workbench 选中实体 `en_c9f14a07a453a022`；focus strip 显示 `实体 CreateWindowExW · import · en_c9f14a07a453a022` |
| 2 | 点击 focus strip「证据中心」 | Evidence Center 选中 `ev_08b41bccf1971a81`（Binary structure，工具推导）；详情列出 5 条关联断言 |
| 3 | 在 Evidence 详情点击 gui 关联断言 `cl_512eef8caa596c96` | 切到 Claims 标签并选中该断言；focus strip 显示 `断言 Static import clue [gui]… · gui · cl_512eef8caa596c96`；Inspector 显示支撑证据 `ev_08b41bccf1971a81` |
| 4 | 点击 focus strip「行为图」 | Behavior Graph 的 Claims 列高亮 `gui · 已发现`（`claim:2`）节点；focus strip 保持该断言 |
| 5 | 点击 focus strip「工作台」 | Workbench 打开 Evidence 标签，断言→证据→实体映射选中 sample `uia-test-app.exe`（`en_0c1df6aa943f445d`）；Inspector 显示 sample 元数据与静态关系 |
| 6 | 在 Evidence Center 选择模型推断证据 `ev_8682aed29ab089ad`（Planner），再点「行为图」 | Behavior Graph 证据列高亮 `Model role · Planner / Router (Plan)`（`evidence:5`）；focus strip 与 Inspector 同步该证据 |

- 说明：第 2 步把「实体焦点」解析为对应证据并清除实体选择；第 3 步在证据详情里点击关联断言会清除原证据选择并切换 Claims 标签；第 5 步从断言回到工作台时通过证据关系反查首个可映射实体。这些映射由 `services/evidence_service.rs` 纯函数与 `app.rs::open_*_for_focus` 完成，并由 `cross_view_lookup_maps_entity_claim_and_evidence` 单测保护。
- 证据：`evidence/ui-e2e/workflow-linkage.json`；本地截图 `target/ui-qa/out/link-3-entity.png`、`link-4-evidence.png`、`link-5-claim.png`、`link-6-behavior.png`、`link-7-workbench-evidence.png`、`link-8-model-evidence.png`、`link-9-model-behavior.png`。

## 7. 980×640 @ 200% DPI 六页检查

- 视口：QA hook `OMNI_STUDIO_QA_VIEWPORT=980x640@2.0`；实测物理 client `1960×1280`，逻辑 `980×640`，egui `ppp=2.0`，`viewport.log` 记录 `inner=[980,640] zoom=1`。
- 在 dark / zh / `agent-data` 下逐页截图并复测 Home、Workbench、Behavior、Evidence、Runtime、Agent。
- 本轮修复：
  1. Workbench 11 个标签在窄宽下隐藏「UI 表面」→ `tab_bar` 改 `horizontal_wrapped`，两行全部可见。
  2. Behavior Graph 窄宽把 5 列压成 4 列、证据节点并入断言列 → All 始终 5 列（节点宽 82–210 自适应），StaticClues/Dynamic/Claims 使用语义正确的 3 列。
  3. Runtime 4 张环境卡一行挤压长路径 → 内容宽 <920 逻辑时 2×2，路径单行，提示字号 11.0。
  4. Home 第 5 张 KPI 在 980 换行 → gap 8 + floor 宽度计算，5 张单行。
  5. 980×640 下 180 px 底栏挤占内容 → 视口高度 <720 时底栏初始 96 px 紧凑高度（不改写桌面偏好）；超长内容正常纵向滚动。
  6. Workbench 实体树 label 与右侧 detail 粘连 → `tree_leaf` 实测 detail 宽度并预留 10 px gutter。
  7. 顶栏 Inspector 图标自动隐藏时仍高亮 → active 状态同时要求屏宽 ≥1120。
  8. focus strip / runtime hint 的 10.2–10.5 px 小字提升到 10.8–11.0。
- 复测结论：字体在 200% 下清晰，无重叠；长页可滚动；证据列恢复独立列。
- 证据：`evidence/ui-e2e/narrow-200pct-audit.json`；本地截图 `target/ui-qa/out/qa2-{home,workbench,behavior,evidence,runtime,agent}-980x640-200.png`。

## 8. 像素摘要视觉回归

### 8.1 脚本与基线

- 脚本：`scripts/ui/visual-regression.ps1`（Windows PowerShell + `System.Drawing` + SHA-256；C# `UiVisualCapture` 负责查找窗口和截 client 区）。
- 用例：8 个 —— `home-dark`、`workbench-dark`、`behavior-dark`、`evidence-dark`、`runtime-dark`、`agent-dark`、`home-light`、`workbench-light`，视口 `980x640@2.0`，等待 2.6 s 并把鼠标移出窗口后截 client 区。
- 门禁区域：`topbar`（logical `0,0,W,52`）、`nav`（`0,52,56,448`，上半图标栏）、`header`（`56,52,W-56,96`）、`statusbar`（`0,H-24,W,24`）；每区域记录像素 SHA-256、mean RGB、像素尺寸与 logicalRect。
- 基线：`docs/evidence/ui-visual/baseline.json`，**只存摘要，不提交 PNG 截图**；本地截图写 `target/ui-visual/current/`。

### 8.2 发现与修正

- 初版 `nav` 区域高度为 `H-76`，在 980×640 紧凑布局下延伸进全宽底部停靠栏，包含了日志时间戳（两次运行时间不同），导致 8 个用例仅 `nav` 摘要不稳定；像素差异定位到物理坐标 `x=85..132, y=1098..1178` 的日志文本。
- 将 `nav` 门禁区域收窄到纯静态上半图标栏（logical `y=52..500`，高 448），保留 topbar/header/statusbar；重新生成基线。
- 修正后验证：`PASS` 8 个用例，`VISUAL_REGRESSION_PASS cases=8`，exit 0；最终 release 重建后再次运行仍 `VISUAL_REGRESSION_PASS cases=8`。
- **诚实边界：** 这是对稳定 chrome 区域的像素摘要门禁，不是全页像素级黄金图；正文内容区（表格、日志、图形）仍以人工截图检查与功能/单测为主。基线生成于本地测试会话数据，换字体/DPI/主题或修改 chrome 后需按流程更新基线。

## 9. 最终质量门禁（2026-12-25）

| 门禁 | 结果 |
|---|---|
| `cargo test --workspace` | **184 passed / 0 failed**：studio-app **15**、studio-core 125、studio-guest 32、studio-installer 4、diff-verify 3、static-disasm 5 |
| studio-app 15 项覆盖 | 基础 10 项（导航、CLI guard、i18n 2、设置 3、主题、UI Surface 2）；证据服务 3（跨视图查找 1、审批审计 2，其中 1 项使用仓库 ModelInferred fixture）；Ghidra 服务 2 |
| `cargo clippy --workspace --all-targets -- -D warnings` | **0 warnings**，exit 0 |
| `cargo build --release -p studio-app` | 通过；最终 `OmniREStudio.exe` 36,595,178 B，SHA-256 `5c7b37464fc8764f21ae0d7275aa9bf402a2f63d39f680fd39cf9fcd972e37e5` |
| CLI 兼容性 | `--version` → `OmniRE Studio 3.1.0`，exit 0；`--doctor --json` exit 0，可解析 JSON，`version=3.1.0`、6 个 tool packs、`ghidraHeadless.available=true`（Ghidra 12.2） |
| PE subsystem | **2（Windows GUI）** |
| 像素摘要回归 | `VISUAL_REGRESSION_PASS cases=8`，exit 0（8 用例 × 4 稳定区域） |

## 10. 诚实边界与后续

- **不改变既有发布物：** `v3.1.0` tag / GitHub Release 与 `v3.0.0` 保持不可变；下一版发布切割（版本号提升、release notes、tag）尚未执行。
- **Runtime 捕获层级：** 本轮 UI 端到端只验证 L1 frame-only（`dxgi-duplication`）；L2 D3D11 / L3 D2D pipeline trace 仍由独立 CLI 验收记录覆盖，不把 L1 描述成 DrawCall 追踪。
- **Ghidra：** 真实导出依赖本机 Ghidra 12.2 + JDK 25；输出 5.69 MB 留在本地 QA 目录不入库；UI 只展示真实 CLI 导出，不伪造伪代码，也不替代成熟反编译器。
- **Agent 签核：** 人工「记录审批」只是外部审计记录（`claimStateMutated=false`、`verifiedPromoted=false`），不会把 `ModelInferred` 提升为 `Verified`，也不改 Claim 状态；真实模型流水线数据由本地 `llama-server` 生成，样本与 IR 不入库。
- **视觉回归：** 稳定区域像素摘要门禁不等于全页视觉等价；截图和模型/样本/导出均本地保留，仓库仅含 JSON 证据与基线清单。
- **下一步：** 在下一版发布切割时统一提升 workspace 版本并发布 release notes；视需要在 v3.2 将 Behavior Graph 扩展为跨静态/动态/UI 的统一证据图。

## 11. 证据与脚本索引

- `docs/evidence/ui-e2e/global-search-keyboard.json`
- `docs/evidence/ui-e2e/runtime-guest-capture-ui.json`
- `docs/evidence/ui-e2e/ghidra-decompile-ui.json`
- `docs/evidence/ui-e2e/agent-approval-e2e.json`
- `docs/evidence/ui-e2e/narrow-200pct-audit.json`
- `docs/evidence/ui-e2e/workflow-linkage.json`
- `docs/evidence/ui-visual/baseline.json`
- `scripts/ui/visual-regression.ps1`
- 本地截图根目录（未入库）：`target/ui-qa/out/`、`target/ui-visual/current/`

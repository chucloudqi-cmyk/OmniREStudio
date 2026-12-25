# 31 · 现代逆向工作站 UI 重构（M1–M4）

> **状态：post-v3.1.0 main 后续工作。** 本次重构提交在 `main` 上，**不属于**不可变的 `v3.1.0` annotated tag 或已发布的 source-only GitHub Release；工作区版本在下一版发布切割前仍保持 `3.1.0`。历史 v3.1.0 能力与证据记录保持不变。
>
> **第二轮补记（2026-12-25）：** 本文记录首轮 M1–M4 实现与当时的诚实缺口；随后第二轮已完成真实 Ghidra UI 反编译、Agent 审批端到端、真实键盘搜索、跨视图联动、Runtime L1 UI 捕获、980×640@200% 收口与像素摘要基线，详见 [32-ui-e2e-and-visual-polish.md](32-ui-e2e-and-visual-polish.md)。首轮“未做/未运行”的表述仅代表首轮状态，以第二轮记录为准。

本文记录 OmniRE Studio 桌面端从单页调试工具向现代多页面逆向工作站演进的 M1–M4 实现范围、设计系统、交互与真实验证结果，以及明确未覆盖的边界。原则是**渐进式重构**：保留全部 CLI、AnalysisIR、Evidence/Claim/Unknown 信任语义与后端适配器，只替换呈现层与交互壳。

## 1. 目标与硬约束

1. **信息架构优先**：从长滚动仪表盘升级为「顶栏 + 左侧导航 + 主工作区 + 右侧 Inspector + 底部面板 + 状态栏」的工作站壳。
2. **双主题与语义颜色统一**：深色/浅色主题使用同一套语义角色；状态色不是装饰，必须对应 `Confirmed / Detected / Unknown / Contradicted / Pending / Running / Failed`。
3. **可验证、不夸大**：静态关系不写成运行时因果；模型建议不自动升级为 Verified；Decompiler 不伪造伪代码；UI Surface 保持 `Empty / RuntimeCaptured / DedicatedAppModel` 诚实策略。
4. **保留兼容边界**：`OmniREStudio.exe --version`、`--doctor --json`、`--analyze`、Guest 捕获等 CLI 行为与 release PE subsystem（GUI=2）不变；`ui.rs` 作为薄兼容层保留旧导出与 `ui_surface.rs` 使用的颜色常量。
5. **source-only**：仓库不提交截图、样本、qcow2、模型权重、Frida 运行时或第三方驱动；验证截图仅保存在本地未跟踪的 `target/`。

## 2. 代码结构

全部 UI 代码位于 `crates/studio-app/src/`：

| 模块 | 职责 |
|---|---|
| `design_system/` | `tokens.rs` 尺寸常量、`colors.rs` `Palette`/`Status`/信任域配色、`typography.rs` 字体回退、`spacing.rs` 密度、`icons.rs` 矢量图标、`components.rs` 组件库（按钮/徽章/标签/表格行/树/Inspector 键值/TabBar/时间线/图节点/Modal/Toast/搜索框/输入框/代码块/空状态） |
| `themes/` | `dark.rs`、`light.rs` 严格主题 token；`theme_manager.rs` 将主题与密度应用到 egui `Visuals` 与字体样式 |
| `layout/` | `app_shell.rs` 顶栏、左导航、状态栏、命令面板（Ctrl+K）、全局搜索结果、Toast、确认弹窗、拖拽覆盖层；`inspector.rs` 右侧 Inspector；`bottom_panel.rs` 日志/调用/任务；`workspace.rs`、`split_view.rs` |
| `pages/` | 六个主页面（Home、Workbench、Behavior、Evidence、Runtime、Agent）与辅助页面（ToolPacks、Docs、Settings）；`mod.rs` 页面分发与受控宽度输入控件 |
| `services/` | `runtime_service.rs` 运行时探测、llama 启动与 Guest 捕获 CLI 子进程；`analysis_service.rs` 会话加载、静态分析/测试/Dossier/反汇编/预览/Hex；`evidence_service.rs` Claim↔Evidence 查找、信任域统计、IR 跨对象搜索 |
| `app/` | `navigation.rs` 页面/标签/滤镜枚举；`app_state.rs` `StudioApp` 状态、Toast/Confirm/GuestJob；`app.rs` 初始化、全部后端动作、快捷键与 eframe `update`；`ui.rs` 兼容导出 |
| `settings.rs` | 既有设置 + `ThemeMode` + `LayoutPreferences`，持久化到 `<dataDir>/config/ui.json` |
| `i18n.rs` | 中文/英文双语表，新增 UI 文案与缺键检查 |

## 3. 设计系统与主题

### 3.1 布局 token（1440×900 参考工作台）

| 元素 | 数值 |
|---|---|
| 顶栏 | `52 px` |
| 左侧导航 | `220 px`（折叠/窄屏 `56 px` 图标栏） |
| 右侧 Inspector | `300 px` 默认；可拖拽范围 `260–420 px`，可折叠 |
| 底部面板 | `180 px` 默认；可拖拽范围 `96–360 px`，可隐藏（Ctrl+J） |
| 状态栏 | `24 px` |
| 导航自动折叠断点 | 窗口宽度 `< 1280 px` 时自动使用 56 px 图标栏 |
| 圆角 / 字号 | `4 / 6 / 8 px`；页面标题 24、模块标题 16、正文 13.5、辅助 12、代码 13 px |

字体回退：中文优先 微软雅黑 / Noto CJK；拉丁与界面优先 Inter / Segoe UI；代码/Hex/JSON 使用 JetBrains Mono / Cascadia / Consolas。`Comfortable` 与 `Compact` 两种密度通过 `spacing::apply_density` 调整间距、按钮内边距与交互尺寸。

### 3.2 双主题 token

| 语义角色 | 深色 | 浅色 |
|---|---|---|
| 背景 `bg` | `#11151B` | `#F5F7FA` |
| 表面 `surface` | `#181F28` | `#FFFFFF` |
| 抬升 `elevated` | `#202A36` | `#EDF1F5` |
| 边框 `border` | `#303D4C` | `#DCE3EB` |
| 主文本 `text` | `#E6EDF5` | `#1B2735` |
| 次文本 `muted` | `#9AA9B9` | `#687789` |
| 强调 `accent` | `#6C9EFF` | `#356FE5` |
| 成功 `success` | `#42C99A` | `#168B65` |
| 危险 `danger` | `#EF6B6B` | `#C93B3B` |
| 警告 `warning` | `#E3A64F` | `#B87916` |
| 输入 / 代码底 | `#0D1218` | `#FFFFFF` / `#F3F6F9` |

悬停、选中、soft 底色由 `mix()` 按主题比例派生；覆盖层使用半透明遮罩。切换主题只更新 egui 视觉与字体呈现，不重建 `StudioApp`、不丢失当前案件、选中项、标签页、搜索或 Inspector 状态。

### 3.3 状态与信任语义

- `Confirmed` → success；`Detected` / `Running` → accent；`Unknown` → muted；`Contradicted` / `Failed` → danger；`Pending` → warning。
- 信任域在 Inspector 与 Evidence Center 中使用同一套颜色：`HostObserved` 成功色、`GuestObserved` 强调色、`ToolDerived` 次文本色、`ModelInferred` 警告色。
- 静态关系、动态观测、模型推断在图例与边的样式上区分，不用视觉混淆信任级别。

## 4. 页面与里程碑范围

### M1 — Design System + App Shell + 双主题

- 建立完整设计系统与组件库；6 个主页面 + ToolPacks / Docs / Settings 二级入口；顶栏包含 workspace 标识、案件/样本上下文、全局搜索、分析/导入入口、主题切换与布局控制；状态栏展示实时 QEMU / Guest 镜像 / WHPX 状态与案件统计。
- 响应式：窄窗口自动折叠左导航为 56 px 图标栏并收起 Inspector；窗口最小尺寸 `[980, 640]`；主要面板使用滚动与受控宽度，避免横向溢出与重叠。
- 主题切换与密度切换即时生效并写入 `ui.json`。

### M2 — 概览、案件切换与可持久化布局

- **Home**：概览卡片、本地样本导入与拖拽入口、案件切换、最近案件、下一步建议、环境状态、最近证据、Guest 捕获入口。
- **布局持久化**：`leftNavCollapsed`、`rightInspectorCollapsed`、`bottomPanelVisible`、`bottomPanelHeight`、`inspectorWidth` 保存至 `config/ui.json`；底部面板拖拽后立即保存并应用上下限；支持重置布局；旧版/缺字段配置以默认值兼容加载。
- 主题模式 `theme: "dark" | "light"` 与其他 UI 偏好同文件持久化。

### M3 — Analysis Workbench + Evidence Center + 全局检索

- **Analysis Workbench**：实体树（按 kind 分组）+ 多标签查看器（11 个标签：Preview、Hex、Disassembly、Decompiler、Strings、Imports、Exports、Resources、XRefs、Evidence、UI Surface）；右键菜单、复制 ID、选中实体同步到右侧 Inspector 与底部面板。
- **Evidence Center**：列表 + 详情双栏；`Claims / Evidence / Unknowns` 标签；信任域筛选；Claim 与 Evidence 的引用/双向跳转；证据详情显示 trust domain、来源与摘要。
- **跨对象搜索**：顶栏全局搜索对当前 AnalysisIR 的实体/字符串/导入/证据/断言做匹配并以浮层列出结果（受控宽度输入框，避免挤占顶栏）；点击结果跳转相关页面/对象。
- **命令面板（Ctrl+K）**：9 个页面跳转 + 导入文件、分析当前路径、切换主题、折叠/展开左导航、Inspector、底部面板、刷新运行时探测、测试 Broker fail-closed；支持上下选择与 Enter 执行，点击也可执行。

### M4 — Behavior Graph + Runtime Lab + Agent Workspace + 快捷键

- **Behavior Graph**：4 类滤镜（全部、静态线索、动态观测、断言与证据）；默认 5 列关系画布「样本/模块 → 静态线索 → 导入/API → 断言 → 证据」（动态/断言滤镜下收敛为相关列）；边只来自真实 IR 关系并区分静态关系、动态观测、模型推断；右侧 Inspector 展示选中节点详情；下方证据时间线按 IR 记录顺序展示并区分静态推导与 Guest 真实观测。
- **Runtime Lab**：实时环境状态卡片（QEMU / Guest 镜像 / WHPX / Guest 通道）、隔离配置摘要、只读 Guest 预置检查、捕获模式选择（渲染 / GUI UIA / Frida API 序列）、将执行的 CLI 命令预览、模型状态；危险 Guest 捕获需经二次确认弹窗（明确 `network=none`、`hostMounts=none`、快照策略），确认后通过 `runtime_service` 以子进程后台运行并显示日志/任务/最近输出；`测试 Broker 故障关闭` 为只读自检。
- **Agent Workspace**：当前目标与 4 阶段计划（静态解析、证据验证、本地模型流水线、人工审批边界）、8 角色执行面板（角色 Schema/输出在 Inspector 查看）、审批面板（ModelInferred 证据必须显式审批；审批仅记录签核，不改变信任域，不自动升级 Verified；矛盾断言提示人工复核）、本地助手聊天（离线默认、仅本地模型、权限边界说明）。
- **快捷键**：`Ctrl+K` 命令面板、`Ctrl+B` 左导航、`Ctrl+J` 底部面板、`Ctrl+I` Inspector、`Ctrl+Shift+L` 切换主题、`Ctrl+O` 导入本地文件、`Esc` 关闭面板/清除搜索。

### 辅助页面

- **Settings**：保留原四分区（通用、Guest 与 QEMU、模型与工具、安全），新增主题模式、布局重置与首次运行 Model Deployment Gate 展示。
- **Docs**：离线查看 README、v3.1.0 release notes、CHANGELOG、测试记录、本文档、当前案件 `report.md` 与 `analysis-ir.json`（只读）。
- **ToolPacks**：工具包、许可与适配器边界说明。

## 5. 持久化、响应式与快捷键验收

`<dataDir>/config/ui.json` 示例：

```json
{
  "schemaVersion": 1,
  "language": "zh",
  "density": "comfortable",
  "theme": "dark",
  "layout": {
    "leftNavCollapsed": false,
    "rightInspectorCollapsed": false,
    "bottomPanelVisible": true,
    "bottomPanelHeight": 180.0,
    "inspectorWidth": 300.0
  }
}
```

实测（Windows 10，release 构建，本地测试数据目录，截图保存在未跟踪的 `target/`）：

| 验收点 | 方法 | 结果 |
|---|---|---|
| 深/浅主题与中/英渲染 | 逐页截图 Home、Workbench、Evidence、Behavior、Runtime、Agent、Settings、Docs 等 | 布局、字体回退、语义色一致，无 tofu/重叠 |
| 主题切换保留状态 | 在 Evidence Center 选中一条证据 → 点击顶栏主题切换 | 详情选择与当前标签保持；`ui.json` 写入 `"theme": "light"`，右下角 Toast + 日志记录主题变更 |
| 窄窗响应式 | `MoveWindow` 缩至 `1400×1050` | 左导航自动折叠为 56 px 图标栏，Inspector 自动收起，无内容重叠 |
| 底部面板隐藏 | `Ctrl+J` | 面板隐藏并持久化 `"bottomPanelVisible": false` |
| 底部面板拖拽 | 拖动底部分隔条并释放 | 高度变更并写入 `"bottomPanelHeight": 329.0769`（范围 96–360）；重新打开布局保持 |
| 危险操作确认 | Runtime Lab 点击「启动隔离 Guest 捕获…」 | 弹出二次确认弹窗，含命令、隔离策略、取消/确认；未确认时不会启动 QEMU |
| 命令面板 | `Ctrl+K` 打开，点击列表项 | 关闭面板并导航到 Evidence Center |
| 全局搜索渲染 | 测试钩子 `OMNI_STUDIO_SEARCH=registry` 注入查询 | 顶栏下方结果浮层正确列出匹配 IR 对象 |
| Evidence 交互 | 点击列表证据项、切换 Claims 标签并选择断言 | 选中态、右侧详情与标签切换正常 |
| 空数据状态 | 清空测试数据目录启动 Home | 展示诚实空状态与导入引导，不崩溃、无假数据 |

> 自动化限制说明：本机 Windows 会话启用了中文 IME 且非标准键盘焦点，自动化脚本向 egui `TextEdit` 注入文字未生效；这只影响**自动化文本注入**，不影响标准 egui 输入框实现。因此全局搜索的输入路径通过环境变量测试钩子验证渲染，命令面板通过 `Ctrl+K` + 点击条目验证执行；未把该限制误报为产品 bug。

## 6. 质量门禁与诚实边界

### 6.1 质量门禁

- `cargo check -p studio-app`：通过。
- `cargo test --workspace`：**179 passed / 0 failed**（studio-app 10、studio-core 125、studio-guest 32、studio-installer 4、diff-verify 3、static-disasm 5；含新增主题 token、六主页面/工作台标签、主题解析与布局边界单测）。
- `cargo clippy --workspace --all-targets -- -D warnings`：0 warnings（exit 0）。
- `cargo build --release -p studio-app`：通过；`target/release/OmniREStudio.exe` CLI 兼容性复验：
  - `--version` → `OmniRE Studio 3.1.0`（exit 0）
  - `--doctor --json` → exit 0，可解析 JSON（`qemuAvailable=true`、`guestImageReady=true`、`whpxAcceleration="available (whpx)"`、`ready=true`）
  - `--analyze <self-authored uia-test-app.exe> --json` → exit 0，`format="pe"`、`claims=5`、`evidence=5`、`dynamicExecuted=false`，未执行主机目标。
  - PE Optional Header Subsystem = **2 (Windows GUI)**；带参数时 `attach_parent_console_if_cli()` 仍输出到父控制台。
- 不涉及依赖变更；无样本/截图/运行时入库。

### 6.2 诚实边界（未声称完成的部分）

- **Decompiler 标签**只展示真实 Ghidra CLI 适配器边界与 tool routing 状态，不在 UI 内伪造或模拟伪代码；本轮未通过新 UI 触发一次真实 Ghidra 反编译（v3.1.0 的真实 Ghidra 12.2 反编译边界仍由既有 CLI 证据记录）。
- **Workbench 的 Exports / Resources** 仅展示当前 AnalysisIR 中真实存在的实体；无数据时为空状态，不用占位假数据填充。
- **UI Surface** 保持 `Empty / RuntimeCaptured / DedicatedAppModel` 策略；静态 `gui`/`render` 线索不会自动产生运行时 UI 画面。
- **Agent 审批**：人工批准仅记录签核，信任域仍为 `ModelInferred`，不自动升级为 `Verified`，不覆盖矛盾断言；本轮测试数据没有实际 ModelInferred 证据，因此审批确认路径只做了代码级检查，未做端到端模型证据点击验证。
- **Runtime 危险捕获**：确认弹窗已验证；为避免真实启动 QEMU/占用 Guest 镜像，未在 UI 自动化中点击最终「确认启动」，后台 CLI job 执行路径沿用既有 v3.1.0 已验收的 CLI 能力。
- **未做像素级视觉回归/黄金图测试**；响应式验收覆盖参考大窗与 `1400×1050`，最小尺寸 `980×640` 为窗口约束与布局下限，不宣称所有 980px 场景已逐页截图验收。
- 本重构只改变呈现/交互层，不新增逆向能力、不改变 Evidence 信任规则，也未修改 `v3.1.0` tag、GitHub Release 或 `v3.0.0` tag。

## 7. 后续事项

1. 下一版发布切割时统一提升 workspace 版本并生成对应 release notes；在真实键盘输入环境完成全局搜索/命令面板筛选的端到端手测。
2. 用真实模型证据走通 Agent 审批确认流程，并在新 Workbench 中触发一次真实 Ghidra decompile 展示。
3. 可补充 980×640、200% DPI 与高对比度主题的截图验收和像素/可访问性检查。
4. 视需要在 v3.2 将 Behavior Graph 扩展为跨静态/动态/UI 的统一证据图，同时保持每条边引用证据与信任域。
## 8. 第二轮补记（2026-12-25）

首轮文档第 6.2 节列出的主要缺口已在第二轮闭环，完整步骤、命令、真实数字与诚实边界见 [32-ui-e2e-and-visual-polish.md](32-ui-e2e-and-visual-polish.md)。摘要：

- **真实后端绑定：** Workbench Decompiler 标签触发真实 Ghidra 12.2 headless，并在 CLI 退出后由后台线程轮询自动切换为结果视图（2,473 函数 / 2,456 含伪代码 / 99.31% / 5,150,548 字符 / 108.7 s）；Agent 审批写入 IR 外审计日志（`claimStateMutated=false`、`verifiedPromoted=false`），IR SHA-256 不变、信任域仍为 ModelInferred；Runtime Lab 危险操作确认后真实启动 L1 `dxgi-duplication` 捕获并显示结果卡（`coverage=frame-only`、`pipelineHooksUsed=false`）。
- **交互与联动：** 真实 Win32 Unicode 键盘输入验证顶栏全局搜索；`focus_strip` 与 `open_*_for_focus` 打通 Workbench / Evidence Center / Behavior Graph 的实体↔证据↔断言↔图节点映射。
- **窄窗与视觉回归：** 980×640@200% 六页复测并修复标签换行、Behavior 5 列、Runtime 2×2、KPI 单行、紧凑底栏、树间距等；新增 `scripts/ui/visual-regression.ps1` 与 `docs/evidence/ui-visual/baseline.json`，8 用例 × 4 稳定 chrome 区域摘要验证 `VISUAL_REGRESSION_PASS cases=8`（最终 release 重建后再次通过）。
- **最终门禁：** `cargo test --workspace` **184 passed / 0 failed**（studio-app 15）；`cargo clippy --workspace --all-targets -- -D warnings` 0 warnings；release CLI/PE subsystem 2 兼容；`v3.1.0` 与 `v3.0.0` 发布物未改动，下一版 release cut 仍未执行。

首轮第 7 节列出的后续事项（真实键盘手测、Agent 审批实跑、Ghidra UI 真运行、980×640@200% 截图验收）已由第二轮完成；剩余的下一版版本提升与发布说明仍待 release cut。

//! Lightweight in-app i18n for OmniRE Studio (Chinese / English).
//! No external localization framework: a static key table + instant repaint.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Zh,
    En,
}

impl Default for Lang {
    fn default() -> Self {
        default_language()
    }
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::Zh => "zh",
            Lang::En => "en",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Lang::Zh => "中文",
            Lang::En => "English",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let v = raw.trim().to_ascii_lowercase().replace('_', "-");
        if v == "zh" || v.starts_with("zh-") || v == "chinese" || raw.trim() == "中文" {
            Some(Lang::Zh)
        } else if v == "en" || v.starts_with("en-") || v == "english" {
            Some(Lang::En)
        } else {
            None
        }
    }
}

/// Detect the system UI language without pulling in a heavy crate.
/// Windows uses GetUserDefaultUILanguage (kernel32); other platforms read LANG/LC_ALL.
/// Unsupported system languages fall back to Chinese, as documented in Settings.
pub fn detect_system_lang() -> Lang {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetUserDefaultUILanguage() -> u16;
        }
        let lang_id = unsafe { GetUserDefaultUILanguage() };
        if lang_id != 0 {
            // Primary language id is the lower 10 bits; 0x04 = Chinese (zh).
            let primary = lang_id & 0x03ff;
            return if primary == 0x04 { Lang::Zh } else { Lang::En };
        }
    }
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(v) = std::env::var(var) {
            if let Some(lang) = Lang::parse(v.split('.').next().unwrap_or(&v)) {
                return lang;
            }
        }
    }
    Lang::Zh
}

/// Initial language for a fresh profile: explicit env override, then system UI language.
pub fn default_language() -> Lang {
    if let Ok(v) = std::env::var("OMNI_STUDIO_LANG") {
        if let Some(lang) = Lang::parse(&v) {
            return lang;
        }
    }
    detect_system_lang()
}

/// Translate a semantic key. Missing keys fall back to the key itself so the UI never panics.
pub fn tr(lang: Lang, key: &str) -> &str {
    if let Some((_, zh, en)) = STRINGS.iter().find(|(k, _, _)| *k == key) {
        return match lang {
            Lang::Zh => zh,
            Lang::En => en,
        };
    }
    key
}

/// (key, Chinese, English)
pub const STRINGS: &[(&str, &str, &str)] = &[
    // Shell / navigation
    ("nav.workspace", "工作区", "WORKSPACE"),
    ("nav.analysis", "分析", "ANALYSIS"),
    ("nav.system", "系统", "SYSTEM"),
    ("nav.dashboard", "仪表盘", "Dashboard"),
    ("nav.workbench", "分析工作台", "Workbench"),
    ("nav.behavior", "行为图", "Behavior Graph"),
    ("nav.pipeline", "Agent 流水线", "Agent Pipeline"),
    ("nav.pipeline_hint", "8 个角色", "8 roles"),
    ("nav.render", "渲染图", "Render Graph"),
    ("nav.evidence", "证据 / ER", "Evidence / ER"),
    ("nav.toolpacks", "工具包", "Tool Packs"),
    ("nav.runtime", "运行时 / Broker", "Runtime / Broker"),
    ("nav.docs", "文档与报告", "Docs & Reports"),
    ("nav.settings", "设置", "Settings"),
    ("top.subtitle", "本地逆向工程工作站 · 证据优先", "LOCAL REVERSE-ENGINEERING WORKSTATION · EVIDENCE FIRST"),
    ("top.docs", "文档", "Docs"),
    ("top.analyze", "+ 分析", "+ Analyze"),
    ("top.kpi.analyses", "分析数", "ANALYSES"),
    ("top.kpi.claims", "断言", "CLAIMS"),
    ("top.kpi.evidence", "证据", "EVIDENCE"),
    ("top.kpi.detected", "已检测 / 已确认", "DETECTED / CONFIRMED"),
    ("top.kpi.unknowns", "未知项", "UNKNOWNS"),
    ("top.model_online", "● 模型在线", "● MODEL ONLINE"),
    ("top.model_offline", "● 模型离线", "● MODEL OFFLINE"),
    ("top.qemu_ready", "QEMU 就绪", "QEMU READY"),
    ("top.vm_fail_closed", "VM 故障关闭", "VM FAIL-CLOSED"),
    ("sidebar.offline_guarantee", "离线保证", "OFFLINE GUARANTEE"),
    ("sidebar.network", "网络", "Network"),
    ("sidebar.host_mounts", "主机挂载", "Host mounts"),
    ("sidebar.model", "模型", "Model"),
    ("sidebar.model_local", "本地在线", "local online"),
    ("sidebar.model_offline", "离线", "offline"),
    ("sidebar.guest_image", "Guest 镜像", "Guest image"),
    ("sidebar.guest_ready", "就绪", "ready"),
    ("sidebar.guest_not_built", "未就绪", "not built"),
    ("sidebar.dynamic", "动态执行", "Dynamic"),
    ("sidebar.dynamic_fail_closed", "故障关闭", "fail-closed"),
    ("sidebar.dynamic_ready", "就绪", "ready"),
    ("sidebar.dynamic_needs_whpx", "需开启 WHPX", "needs WHPX"),
    ("sidebar.current_sample", "当前样本", "CURRENT SAMPLE"),
    ("status.offline", "离线", "OFFLINE"),
    ("status.online", "在线", "ONLINE"),
    ("status.bundled", "内置", "bundled"),
    ("status.missing", "缺失", "missing"),
    ("status.ready", "就绪", "ready"),
    ("status.unavailable", "不可用", "unavailable"),
    ("status.qemu", "QEMU", "QEMU"),
    ("status.whpx", "WHPX", "WHPX"),
    ("status.ready_line", "就绪 · 证据优先本地工作站 · 静态流水线就绪 · 动态 guest 故障关闭", "Ready · evidence-first local workstation · static pipeline ready · dynamic guest fail-closed"),

    // Dashboard
    ("dash.caption", "任务控制", "MISSION CONTROL"),
    ("dash.title", "安全工作台总览", "Security workbench overview"),
    ("dash.badge.offline", "离线 · 无网络", "OFFLINE · NETWORK NONE"),
    ("dash.badge.no_host", "无主机执行", "NO HOST EXECUTION"),
    ("dash.badge.evidence", "证据优先", "EVIDENCE FIRST"),
    ("dash.analyze_label", "分析样本", "Analyze sample"),
    ("dash.path_hint", "样本文件或目录路径，例如 D:/work/sample.exe 或 JS/TS 项目目录", "Sample file or directory path, e.g. D:/work/sample.exe or JS/TS project directory"),
    ("dash.run_static", "运行静态分析", "Run Static Analysis"),
    ("dash.reload_ir", "重新加载 IR", "Reload IR"),
    ("dash.sessions", "个会话", "sessions"),
    ("dash.toolpacks", "个工具包", "tool packs"),
    ("dash.no_sample", "尚未分析样本", "No sample analyzed yet"),
    ("dash.no_sample_desc", "在上方输入文件或目录路径并运行只读静态流水线。动态操作在隔离 guest 就绪前保持故障关闭。", "Enter a file or directory path above and run the read-only static pipeline. Dynamic actions remain fail-closed until an isolated guest is ready."),
    ("dash.browse_local", "浏览本地文件…", "Browse local file…"),
    ("dash.browse_title", "选择要分析的本地文件", "Select a local file to analyze"),
    ("drop.badge", "拖拽导入", "DRAG & DROP"),
    ("drop.hint", "将 exe / dll / 文件或目录拖入窗口：自动识别路径并开始只读静态分析。", "Drag an exe / dll / file or folder into the window: the path is recognized and read-only static analysis starts automatically."),
    ("drop.title", "松开以导入并分析", "Drop to import & analyze"),
    ("drop.subtitle", "自动识别本地路径 · 只读静态分析 · 动态执行保持 Guest 隔离", "Local path auto-detected · read-only static analysis · dynamic execution stays guest-isolated"),
    ("drop.invalid", "拖入的条目没有可读取的本地路径。", "Dropped item had no readable local path."),
    ("dash.guest_sample", "GUEST 动态样本 · 真实 GUEST 观测数据", "GUEST DYNAMIC SAMPLE · REAL GUEST-OBSERVED DATA"),
    ("dash.capture_frame", "捕获帧 · 真实 GUEST 观测 · Win32 GDI BitBlt", "CAPTURE FRAME · REAL GUEST-OBSERVED · Win32 GDI BitBlt"),
    ("dash.open_render", "打开渲染图 →", "Open Render Graph →"),
    ("dash.findings", "发现摘要", "FINDINGS SUMMARY"),
    ("dash.sample_overview", "样本概览", "SAMPLE OVERVIEW"),
    ("dash.run_pipeline", "运行本地模型流水线", "Run Local Model Pipeline"),
    ("dash.source_evidence", "来源与证据", "SOURCE & EVIDENCE"),
    ("dash.tab.preview", "预览", "Preview"),
    ("dash.tab.entities", "实体", "Entities"),
    ("dash.tab.claims", "断言", "Claims"),
    ("dash.open_workbench", "打开分析工作台 →", "Open Workbench →"),
    ("dash.evidence_arrow", "证据 →", "Evidence →"),
    ("dash.runtime_model", "运行时与本地模型", "RUNTIME & LOCAL MODEL"),
    ("dash.run_8role", "运行 8 角色流水线", "Run 8-Role Pipeline"),
    ("dash.runtime_arrow", "运行时 →", "Runtime →"),

    // Workbench
    ("wb.caption", "分析工作台", "ANALYSIS WORKBENCH"),
    ("wb.no_sample", "未加载样本", "No sample loaded"),
    ("wb.no_sample_desc", "请先在仪表盘运行静态分析。", "Run a static analysis from Dashboard first."),
    ("wb.behavior_arrow", "行为图 →", "Behavior Graph →"),
    ("wb.ui_inspector", "UI 画面", "UI Surface"),
    ("wb.entities_tree", "实体 / 树", "ENTITIES / TREE"),
    ("wb.code_viewer", "代码 / 数据查看器", "CODE / DATA VIEWER"),
    ("wb.inspector", "检查器", "INSPECTOR"),
    ("wb.tab.ui_code", "UI 代码", "UI Code"),
    ("wb.tab.disassembly", "反汇编", "Disassembly"),
    ("wb.tab.strings", "字符串", "Strings"),
    ("wb.tab.hex", "十六进制", "Hex"),
    ("wb.tab.graph", "关系图", "Graph"),
    ("wb.tab.imports", "导入表", "Imports"),
    ("wb.tab.evidence", "证据", "Evidence"),
    ("wb.tab.ui_surface", "UI 表面", "UI Surface"),
    ("wb.disassemble", "反汇编入口（只读静态）", "Disassemble entry (read-only static)"),
    ("wb.simulated_ui", "模拟 UI · 检查器", "SIMULATED UI · INSPECTOR"),
    ("wb.ui_surface.caption", "UI 画面", "UI SURFACE"),
    ("wb.ui_surface.empty.badge", "无真实运行时画面", "NO RUNTIME CAPTURE"),
    ("wb.ui_surface.empty.title", "暂无真实运行时画面", "No real runtime surface yet"),
    ("wb.ui_surface.empty.desc", "请启动 Guest 动态捕获。纯静态分析只有导入表、字符串和 Claims 线索，不能据此绘制真实窗口或界面。", "Start Guest dynamic capture first. Static analysis only yields import, string and claim clues; it cannot draw the real window or UI."),
    ("wb.ui_surface.empty.static_facts", "真实静态线索：{gui} 条 GUI Claims · {imports} 个导入 · {strings} 个字符串（非运行时画面）", "Real static clues: {gui} GUI claims · {imports} imports · {strings} strings (not a runtime surface)"),
    ("wb.ui_surface.empty.runtime_btn", "打开运行时 / 启动 Guest 捕获", "Open Runtime / start guest capture"),
    ("wb.ui_surface.empty.settings_btn", "检查 QEMU / Guest 设置", "Check QEMU / guest settings"),
    ("wb.ui_surface.runtime_badge", "已检测到运行时证据", "RUNTIME CAPTURED"),
    ("wb.ui_surface.runtime_only.title", "已检测到 Guest 运行时证据", "Guest runtime evidence detected"),
    ("wb.ui_surface.runtime_only.desc", "当前前端没有匹配的专属 app_model，因此不渲染模拟界面；请到 Render Graph / Evidence 查看真实运行时证据。", "No dedicated app_model is matched in this frontend, so no simulated surface is drawn; inspect the real runtime evidence in Render Graph / Evidence."),
    ("wb.ui_surface.not_runtime", "非运行时捕获", "NOT A RUNTIME CAPTURE"),
    ("wb.output", "输出", "OUTPUT"),
    ("wb.open_pipeline", "打开流水线", "Open Pipeline"),

    // Behavior / Pipeline / Render / Evidence
    ("behavior.caption", "因果关系图", "CARTOGRAPHER"),
    ("behavior.title", "行为图", "Behavior Graph"),
    ("behavior.desc", "每个文件、库、导入与线索都是节点。点击节点查看邻居。边表示静态关系，不是运行时因果。", "Every file, library, import and clue is a node. Click a node to inspect its neighbors. Edges are static relations, not runtime causality."),
    ("behavior.no_sample", "未加载样本。请先运行静态分析。", "No sample loaded. Run a static analysis first."),
    ("behavior.open_workbench", "打开分析工作台", "Open Workbench"),
    ("pipeline.caption", "自主逆向平台", "AUTONOMOUS RE PLATFORM"),
    ("pipeline.title", "Agent 流水线", "Agent Pipeline"),
    ("pipeline.desc", "规划 → 静态分析 → 复核 → 规范草稿。所有模型输出都作为 ModelInferred 建议证据保存；动态确认保持独立。", "Plan → Static Analysis → Review → Spec Draft. Every model output is stored as ModelInferred advisory evidence; dynamic confirmation stays separate."),
    ("pipeline.run_local", "运行本地角色流水线", "Run Local Role Pipeline"),
    ("pipeline.run_8role", "运行 8 角色本地流水线", "Run 8-Role Local Pipeline"),
    ("pipeline.state_machine", "AGENT 状态机", "AGENT STATE MACHINE"),
    ("pipeline.assistant", "工作站助手", "WORKSTATION ASSISTANT"),
    ("pipeline.static_tests", "运行静态测试", "Run Static Tests"),
    ("pipeline.build_dossier", "构建静态档案", "Build Dossier"),
    ("render.caption", "渲染图", "RENDER GRAPH"),
    ("render.title", "从像素到代码", "From pixels to code"),
    ("render.desc", "将渲染帧沿 DrawCall、管线状态、着色器与资源追踪回生成它的代码。捕获需要隔离的 Windows guest + render-capture 适配器。", "Trace a rendered frame back through DrawCalls, pipeline state, shaders and resources to the code that produced it. Capture requires the isolated Windows guest + render-capture adapter."),
    ("render.broker_arrow", "Broker 运行时 →", "Broker Runtime →"),
    ("render.pipeline", "捕获管线 · 规划架构", "CAPTURE PIPELINE · PLANNED ARCHITECTURE"),
    ("render.evidence", "渲染证据 · 实际覆盖", "RENDER EVIDENCE · ACTUAL COVERAGE"),
    ("evidence.caption", "证据优先 IR", "EVIDENCE-FIRST IR"),
    ("evidence.title", "证据与 ER 视图", "Evidence & ER View"),
    ("evidence.desc", "样本、断言、证据、实体与未知项通过稳定 ID 关联。信任域保持分离：host-observed ≠ guest-observed ≠ model-inferred。", "Sample, claims, evidence, entities and unknowns are linked by stable IDs. Trust domains stay separate: host-observed ≠ guest-observed ≠ model-inferred."),
    ("evidence.no_sample", "未加载样本。请先运行静态分析。", "No sample loaded. Run a static analysis first."),
    ("evidence.analysis_lab", "分析实验室 →", "Analysis Lab →"),

    // Tool packs / Runtime / Docs
    ("toolpacks.caption", "插件架构", "PLUGIN ARCHITECTURE"),
    ("toolpacks.title", "工具包与隔离适配器", "Tool Packs & Isolated Adapters"),
    ("toolpacks.desc", "工作站内置五份官方清单。每个适配器作为隔离进程运行；host 只通过 Execution Broker 接收 ActionEnvelope/ResultEnvelope。", "Five official manifests ship with the workstation. Each adapter runs as an isolated process; host receives only ActionEnvelope/ResultEnvelope via the Execution Broker."),
    ("toolpacks.system", "插件系统架构", "PLUGIN SYSTEM ARCHITECTURE"),
    ("runtime.caption", "执行 BROKER", "EXECUTION BROKER"),
    ("runtime.title", "运行时、VM 与本地模型", "Runtime, VM & Local Model"),
    ("runtime.desc", "控制面负责编排；guest 执行面隔离目标；guest 路径不可用时 broker 故障关闭。任何目标都不在主机上执行。", "Control plane orchestrates; guest execution plane isolates targets; broker fails closed when the guest path is unavailable. No target ever runs on the host."),
    ("runtime.refresh", "刷新探测", "Refresh Probe"),
    ("runtime.test_broker", "测试 Broker 故障关闭", "Test Broker Fail-Closed"),
    ("runtime.self_repair", "诊断与自修复", "Diagnose & Self-Repair"),
    ("runtime.architecture", "执行 BROKER 架构 · 实时状态", "EXECUTION BROKER ARCHITECTURE · LIVE STATUS"),
    ("runtime.probe", "运行时探测", "Runtime Probe"),
    ("runtime.status", "实现状态", "Implementation Status"),
    ("runtime.kb", "本地知识库", "Local Knowledge Base"),
    ("runtime.refreshed", "运行时探测已刷新。", "Runtime probes refreshed."),
    ("docs.caption", "文档", "DOCUMENTATION"),
    ("docs.title", "文档与报告", "Docs & Reports"),
    ("docs.desc", "左侧白皮书文档，右侧深色代码/报告查看器。", "White-paper docs on the left, dark code/report viewer on the right — mirroring the reference documentation style."),
    ("docs.offline", "离线文档", "OFFLINE DOCS"),
    ("docs.tab.overview", "概览", "Overview"),
    ("docs.tab.status", "状态", "Status"),
    ("docs.tab.report", "报告", "Report"),
    ("docs.tab.ir", "IR JSON", "IR JSON"),
    ("docs.tab.build", "构建信息", "Build Info"),
    ("docs.readonly", "只读视图", "read-only view"),
    ("docs.dark_view", "深色代码视图", "DARK CODE VIEW"),

    // Settings page
    ("settings.caption", "系统设置", "SYSTEM SETTINGS"),
    ("settings.title", "设置", "Settings"),
    ("settings.desc", "轻量本地偏好，持久化到 data/config/ui.json。更改立即生效；路径留空时回退到自动探测或环境变量。", "Lightweight local preferences persisted to data/config/ui.json. Changes apply immediately; empty paths fall back to auto-detection or environment variables."),
    ("settings.saved", "已保存到 data/config/ui.json", "Saved to data/config/ui.json"),
    ("settings.save_apply", "保存并应用", "Save & Apply"),
    ("settings.badge.config", "UI 配置", "UI CONFIG"),
    ("settings.badge.readonly", "只读探测", "READ-ONLY PROBES"),
    ("settings.general.title", "常规", "General"),
    ("settings.general.desc", "界面语言、主题密度与报告输出位置。", "Interface language, theme density and report output location."),
    ("settings.language.label", "界面语言", "Interface language"),
    ("settings.language.hint", "首次启动跟随系统语言（无法识别时回退中文）；切换后整个界面立即刷新，无需重启。", "Follows the system language on first launch (Chinese fallback); switching refreshes the whole UI immediately without restart."),
    ("settings.density.label", "主题密度", "Theme density"),
    ("settings.density.comfortable", "舒适", "Comfortable"),
    ("settings.density.compact", "紧凑", "Compact"),
    ("settings.density.hint", "仅影响 egui 间距与控件内边距，立即生效并持久化。", "Adjusts egui spacing and widget padding; applies immediately and persists."),
    ("settings.report_dir.label", "默认报告目录", "Default report directory"),
    ("settings.report_dir.hint", "留空 = data/reports。对应环境变量 OMNI_STUDIO_REPORT_DIR；设置后静态报告与 IR 会复制到 <目录>/<analysis-id>/。", "Empty = data/reports. Maps to OMNI_STUDIO_REPORT_DIR; when set, static reports and IR are copied to <dir>/<analysis-id>/."),
    ("settings.effective", "生效值", "Effective"),
    ("settings.guest.title", "隔离环境（Guest & QEMU）", "Guest & QEMU"),
    ("settings.guest.desc", "QEMU 与镜像路径、运行时主备通道，以及只读状态探测。", "QEMU and image paths, primary/fallback runtime transport, and read-only status probes."),
    ("settings.qemu.label", "QEMU 路径", "QEMU path"),
    ("settings.qemu.hint", "对应环境变量 OMNI_QEMU_PATH；留空 = 自动探测内置 runtime。", "Maps to OMNI_QEMU_PATH; empty = auto-detect bundled runtime."),
    ("settings.image.label", "Windows qcow2 镜像路径", "Windows qcow2 image path"),
    ("settings.image.hint", "对应环境变量 OMNI_QEMU_IMAGE；留空 = 自动探测 runtime/guest/windows/windows10-pro.qcow2。", "Maps to OMNI_QEMU_IMAGE; empty = auto-detect runtime/guest/windows/windows10-pro.qcow2."),
    ("settings.transport.label", "Guest 通信通道", "Runtime transport"),
    ("settings.transport.virtio", "VirtIO-serial（主通道）", "VirtIO-serial (primary)"),
    ("settings.transport.com2", "COM2（备用回退）", "COM2 (fallback)"),
    ("settings.transport.hint", "对应 CLI：VirtIO-serial 使用 --virtio；COM2 为默认回退。此选择只改变主机侧偏好，guest 镜像仍需已安装 vioser 驱动与预置任务。", "Maps to CLI: VirtIO-serial uses --virtio; COM2 is the default fallback. Host-side preference only; the guest image still needs the vioser driver and pre-provisioned task."),
    ("settings.probe.title", "只读状态检测", "Read-only status detection"),
    ("settings.probe.refresh", "刷新探测", "Refresh status"),
    ("settings.probe.whpx", "WHPX 加速", "WHPX acceleration"),
    ("settings.probe.vioserial", "VirtIO-serial 驱动", "VirtIO-serial driver"),
    ("settings.probe.task", "OmniREVirtioRuntime 任务", "OmniREVirtioRuntime task"),
    ("settings.probe.live", "主机实时探测", "Live host probe"),
    ("settings.probe.guest_evidence", "只读 guest 镜像证据（非实时启动 guest）", "Read-only guest-image evidence (not a live guest boot)"),
    ("settings.probe.evidence_source", "证据来源", "Evidence source"),
    ("settings.probe.unknown", "未知 — 未找到只读证据；启动 guest 后可验证。", "Unknown — no read-only evidence found; boot the guest to verify."),
    ("settings.status.ok", "正常", "OK"),
    ("settings.status.unavailable", "不可用", "Unavailable"),
    ("settings.status.exists", "存在", "Exists"),
    ("settings.status.not_found", "未找到", "Not found"),
    ("settings.status.configured", "已配置", "Configured"),
    ("settings.status.unknown", "未知", "Unknown"),
    ("settings.models.title", "AI 与工具（Models & Tools）", "Models & Tools"),
    ("settings.models.desc", "本地模型配置、Ghidra 安装与助手离线开关。", "Local model profiles, Ghidra installation and assistant offline switch."),
    ("settings.model_profiles.label", "model-profiles.json 路径", "model-profiles.json path"),
    ("settings.model_profiles.hint", "对应 CLI --model-profiles；留空 = data/model-profiles.json。", "Maps to CLI --model-profiles; empty = data/model-profiles.json."),
    ("settings.ghidra.label", "Ghidra 安装路径", "Ghidra installation path"),
    ("settings.ghidra.hint", "对应 CLI --ghidra-home / 环境变量 OMNI_GHIDRA_HOME。", "Maps to CLI --ghidra-home / env OMNI_GHIDRA_HOME."),
    ("settings.no_web.label", "强制离线助手（--no-web）", "Force offline assistant (--no-web)"),
    ("settings.no_web.hint", "开启时助手边界回退禁用网络（allow_web=false），对应 CLI --no-web；关闭后仅按既有边界策略允许显式回退。", "When on, assistant boundary fallback disables network (allow_web=false), matching CLI --no-web; when off, explicit fallback follows the existing boundary policy."),
    ("settings.safety.title", "安全边界", "Safety"),
    ("settings.safety.guest_title", "默认：Guest 隔离执行", "Default: guest-isolated execution"),
    ("settings.safety.guest_desc", "目标只在一次性 QEMU guest 中运行。默认配置：network=none、host mounts=none、guest 内无凭据。Guest 隔离降低风险，但不构成正式沙箱认证或对恶意软件的绝对保证。", "Targets run only inside a disposable QEMU guest. Default profile: network=none, host mounts=none, no credentials in guest. Guest isolation reduces risk but is not a formal sandbox certification or a guarantee against malicious software."),
    ("settings.safety.legacy_title", "Legacy host-local：默认禁用", "Legacy host-local execution: disabled by default"),
    ("settings.safety.legacy_desc", "本设置页不能开启 host-local 执行，也不会把 QEMU 变成沙箱保证。Legacy host-local 路径保持禁用，除非 CLI 显式传入 --allow-unsafe-host-exec。", "This Settings page cannot enable host-local execution and does not turn QEMU into a sandbox guarantee. Legacy host-local paths stay off unless the CLI explicitly passes --allow-unsafe-host-exec."),
    ("settings.safety.badge.guest_default", "默认 GUEST 隔离", "GUEST ISOLATION DEFAULT"),
    ("settings.safety.badge.host_disabled", "HOST-LOCAL 已禁用", "HOST-LOCAL DISABLED"),
    ("settings.safety.fact.network", "Guest 网络", "Guest network"),
    ("settings.safety.fact.mounts", "主机挂载", "Host mounts"),
    ("settings.safety.fact.hostlocal", "主机本地执行", "Host-local execution"),
    ("settings.safety.fact.hostlocal_value", "已禁用（需显式 --allow-unsafe-host-exec）", "Disabled (requires explicit --allow-unsafe-host-exec)"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tr_returns_bilingual_text_for_known_and_falls_back_to_key() {
        assert_eq!(tr(Lang::Zh, "nav.settings"), "设置");
        assert_eq!(tr(Lang::En, "nav.settings"), "Settings");
        assert_ne!(tr(Lang::Zh, "settings.safety.legacy_desc"), tr(Lang::En, "settings.safety.legacy_desc"));
        assert_eq!(tr(Lang::Zh, "unknown.key"), "unknown.key");
    }

    #[test]
    fn lang_parses_common_locale_spellings() {
        assert_eq!(Lang::parse("zh-CN"), Some(Lang::Zh));
        assert_eq!(Lang::parse("zh_CN"), Some(Lang::Zh));
        assert_eq!(Lang::parse("中文"), Some(Lang::Zh));
        assert_eq!(Lang::parse("en-US"), Some(Lang::En));
        assert_eq!(Lang::parse("English"), Some(Lang::En));
        assert_eq!(Lang::parse("fr-FR"), None);
        assert_eq!(Lang::Zh.code(), "zh");
        assert_eq!(Lang::En.code(), "en");
    }
}

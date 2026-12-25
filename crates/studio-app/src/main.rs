#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![recursion_limit = "512"]
mod app;
mod design_system;
mod file_dialog;
mod i18n;
mod layout;
mod pages;
mod services;
mod settings;
mod themes;
mod ui;
#[allow(dead_code)]
mod ui_surface;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use studio_core::analysis::{add_model_review, analyze_target, AnalysisRequest, AnalysisSummary};
use studio_core::broker::{probe_qemu, ActionConstraints, ActionEnvelope, ExecutionBroker, SandboxProfile, TargetRef};
use studio_core::ir::AnalysisIR;
use studio_core::guest_runner::{find_linux_guest_assets, find_qemu_binary, find_windows_guest_image, run_guest_capability, run_guest_image_probe, run_linux_guest_selftest, run_minimal_sample_loop, RuntimeChannelMode, SampleLoopReport};
use studio_core::runtime_bridge::{run_guest_render_m2_acceptance, run_guest_runtime_fault_matrix, run_guest_runtime_selftest, RenderM2TargetExes};
use studio_core::model::LlamaCppGateway;
use studio_core::testrun::run_static_test_suite;
use studio_core::dossier::run_static_dossier;
use studio_core::diff_runner::run_behavior_diff;
use studio_core::assistant::{ask_workstation_assistant, load_baidu_policy, save_study_note, WORKSTATION_GUIDE};
use studio_core::model_deploy::{deploy_models, find_models_dir, load_deployment, scan_model_candidates};
use studio_core::model_router::ModelRouter;
use studio_core::tool_runner::{run_ghidra_headless, GhidraHeadlessAdapter, GhidraHeadlessMode};
use studio_core::workbench::{
    add_analysis_run_to_case, clamp_single_file_budget_mb, render_case_reports, run_diff_case,
    CaseReportOptions, CaseRunOptions, CaseRunResult, SINGLE_FILE_DEFAULT_BUDGET_BYTES,
};
use studio_core::selfrepair::run_self_repair;
use studio_core::sample_disk::{create_sample_fat_disk, create_sample_fat_disk_from_file, stage_single_file_payload};
use studio_core::util::sha256_hex;
use studio_core::knowledge::{kb_stats, load_kb, record_frida_behavior, record_ir, record_verified_behavior, search_kb};
use studio_core::frida_bridge::{run_guest_frida_loop, FridaHookReport};
use studio_core::api_sequence::{api_sequence_evidence_from_frida_report, canonical_ir_sha256, link_api_sequence_to_ir, ApiSequenceEvidenceV3, ApiSequenceLinkSummary};
use studio_core::guest_runner::run_guest_uia_test;
use studio_core::pipeline::{run_model_pipeline, run_model_pipeline_with_router};
use studio_core::render_capture::{CaptureBackend, CaptureRequest, D2dTraceBackend, D3d11TraceBackend, BACKEND_D2D_TRACE, BACKEND_D3D11_TRACE};
use studio_core::router::CapabilityRouter;
use studio_core::toolpack::{find_plugin_executable, validate_tool_pack, ToolCatalog};
use studio_core::{PRODUCT, RULES_VERSION, VERSION};
use ui::{default_data_dir, find_gguf_model, find_llama_server, run_gui};

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter().position(|a| a == key).and_then(|i| args.get(i + 1)).cloned()
}

fn arg_values(args: &[String], key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for i in 0..args.len() {
        if args[i] == key {
            if let Some(v) = args.get(i + 1) {
                if !v.starts_with("--") { out.push(v.clone()); }
            }
        }
    }
    out
}

fn single_file_budget_bytes_from_args(args: &[String]) -> usize {
    arg_value(args, "--single-file-budget-mb")
        .and_then(|v| v.parse::<u64>().ok())
        .map(clamp_single_file_budget_mb)
        .unwrap_or(SINGLE_FILE_DEFAULT_BUDGET_BYTES)
}

fn case_run_options_from_args(args: &[String]) -> CaseRunOptions {
    CaseRunOptions {
        run_id: arg_value(args, "--run-id"),
        label: arg_value(args, "--run-label"),
        run_config: arg_value(args, "--run-config"),
        snapshot: arg_value(args, "--run-snapshot"),
        run_version: arg_value(args, "--run-version"),
        artifacts: arg_values(args, "--artifact").into_iter().map(PathBuf::from).collect(),
        copy_target: !args.iter().any(|a| a == "--no-copy-target"),
        single_file: args.iter().any(|a| a == "--single-file"),
        single_file_budget_bytes: single_file_budget_bytes_from_args(args),
    }
}

fn unsafe_host_exec_requested(args: &[String]) -> bool {
    args.iter().any(|a| a == "--allow-unsafe-host-exec")
}

/// Legacy host-local commands (`--behavior-diff`, `--render-trace-d3d11`, `--render-trace-d2d`)
/// spawn the target on the host. They are refused unless the user explicitly opts in.
fn require_unsafe_host_exec_opt_in(args: &[String], command: &str) {
    if !unsafe_host_exec_requested(args) {
        eprintln!("REFUSED: {} executes a target on the HOST and is disabled by default.", command);
        eprintln!("This legacy host-local path conflicts with OmniRE Studio's guest-only target execution boundary.");
        eprintln!("Use a --guest-* capability instead (for example --guest-action render-capture / --guest-frida), or re-run with --allow-unsafe-host-exec only if you explicitly accept host execution risk.");
        std::process::exit(2);
    }
    eprintln!("\x1b[31m[UNSAFE HOST EXECUTION] {} enabled by --allow-unsafe-host-exec: the target will run directly on the host. Use only with self-authored or fully trusted binaries.\x1b[0m", command);
}

fn write_ws9_evidence_outputs(
    report: &FridaHookReport,
    ir_path: Option<&Path>,
    out_dir: &Path,
) -> Result<(ApiSequenceEvidenceV3, Option<ApiSequenceLinkSummary>, PathBuf, Option<PathBuf>), String> {
    fs::create_dir_all(out_dir).map_err(|e| format!("create output dir {}: {}", out_dir.display(), e))?;
    let evidence_path = out_dir.join("api-sequence-evidence.v3.json");
    let mut evidence = api_sequence_evidence_from_frida_report(report)?;
    let mut enriched_ir_path: Option<PathBuf> = None;
    let mut link_summary: Option<ApiSequenceLinkSummary> = None;
    if let Some(ip) = ir_path {
        let txt = fs::read_to_string(ip).map_err(|e| format!("read static IR {}: {}", ip.display(), e))?;
        let mut ir: AnalysisIR = serde_json::from_str(&txt).map_err(|e| format!("parse static IR {}: {}", ip.display(), e))?;
        ir.validate_ir().map_err(|errs| format!("static IR validation failed: {}", errs.join("; ")))?;
        let canonical_sha = canonical_ir_sha256(&ir);
        let artifact_ref = evidence_path.to_string_lossy().replace('\\', "/");
        let summary = link_api_sequence_to_ir(&mut ir, &mut evidence, Some(&artifact_ref), &canonical_sha)?;
        let ir_out = out_dir.join("analysis-ir.dynamic.json");
        let ir_json = serde_json::to_string_pretty(&ir).map_err(|e| format!("serialize enriched IR: {}", e))?;
        fs::write(&ir_out, format!("{}\n", ir_json)).map_err(|e| format!("write enriched IR {}: {}", ir_out.display(), e))?;
        let link_json = serde_json::to_string_pretty(&summary).map_err(|e| format!("serialize link summary: {}", e))?;
        fs::write(out_dir.join("api-sequence-link.json"), format!("{}\n", link_json)).map_err(|e| format!("write link summary: {}", e))?;
        enriched_ir_path = Some(ir_out);
        link_summary = Some(summary);
    }
    let ev_json = serde_json::to_string_pretty(&evidence).map_err(|e| format!("serialize API sequence evidence v3: {}", e))?;
    fs::write(&evidence_path, format!("{}\n", ev_json)).map_err(|e| format!("write evidence v3 {}: {}", evidence_path.display(), e))?;
    Ok((evidence, link_summary, evidence_path, enriched_ir_path))
}

fn usage() -> String {
    format!(
        "{} {}\n\nUsage:\n  OmniREStudio                         Launch native GUI (egui; glow default, OMNI_STUDIO_RENDERER=wgpu optional)\n  OmniREStudio --doctor [--json]       Probe runtime, tool packs, QEMU/WHPX, local model\n  OmniREStudio --analyze <path> [--json] [--review] [--pipeline] [--data-dir <dir>] [--case-dir <case>] [--run-id <id>] [--run-label <label>] [--run-config <cfg>] [--run-snapshot <snap>] [--run-version <ver>] [--artifact <file>]... [--single-file] [--single-file-budget-mb 4..8]\n  OmniREStudio --case-add-run <case-dir> --ir <analysis-ir.json> [--run-id <id>] [--run-label <label>] [--run-config <cfg>] [--run-snapshot <snap>] [--run-version <ver>] [--artifact <file>]... [--single-file] [--single-file-budget-mb 4..8] [--json]  Add an existing analysis IR as a run in a Case session and regenerate the portable offline report\n  OmniREStudio --case-report <case-dir> [--single-file] [--single-file-budget-mb 4..8] [--json]  Regenerate reports/index.html (and optional bounded reports/single-file.html)\n  OmniREStudio --run-diff <case-dir> --from-run <id> --to-run <id> [--out <dir>] [--json]  Compare two runs of the same target via shared diff-verify structural IR diff; emits run-diff.json + run-diff.html\n  OmniREStudio --model-pipeline <analysis-ir.json> [--model-profiles <manifest.json>] [--json]\n  OmniREStudio --route-models <manifest.json> [--role <role>] [--no-verify] [--json]  Validate 1-2 user-supplied local model profiles, verify SHA-256 and route planner/code/reviewer roles\n  OmniREStudio --ghidra-headless <input> [--out <dir>] [--mode inventory|decompile] [--ghidra-home <dir>] [--timeout-ms <ms>] [--json]  Official Ghidra headless adapter -> unified ToolRunResult (unavailableReason when Ghidra is absent)\n  OmniREStudio --ask <prompt>          Prompt the local loopback llama.cpp Reviewer\n  OmniREStudio --testgen-run <analysis-ir.json> [--json]  Execute deterministic static test suite (no host target execution)\n  OmniREStudio --reconstruct <analysis-ir.json> [--out <dir>] [--json]  Build 8-stage static-dossier (static-dossier) + static verification scaffold\n  OmniREStudio --behavior-diff --target <exe> --allow-unsafe-host-exec [--out <dir>] [--threshold <0..1>] [--json]  WS4 legacy HOST-LOCAL path (disabled by default; timeout + Job Object guarded): evidence capture -> BehaviorSpecV2 -> clean-room skeletons -> differential report\n  OmniREStudio --knowledge [--search <q>] [--record <ir.json>] [--record-sample <sample-loop-report.json>] [--record-frida <frida-hook-report.json>] [--json]  Local RE knowledge base (68 built-in seeds + runtime entries)\n  OmniREStudio --guest-action <render-capture|gui-uia|frida> [--broker] [--memory-mb <mb>] [--timeout-ms <ms>] [--vcpu <n>] [--disk-gb <gb>] [--accel whpx|tcg] [--json]  Isolated guest capability; --broker enforces strict min(action, profile) VM limits\n  OmniREStudio --guest-frida --sample <exe> [--payload-dir <dir>] [--duration <sec>] [--ir <analysis-ir.json>] [--out <dir>] [--json]  Spawn sample under Frida in isolated Guest; emits api-sequence-evidence.v3.json and optionally links/enriches static IR\n  OmniREStudio --frida-evidence <frida-hook-report.json> [--ir <analysis-ir.json>] [--out <dir>] [--json]  Convert a captured Frida hook report to api-sequence-evidence.v3.json; with --ir links/upgrades claims and writes analysis-ir.dynamic.json\n  OmniREStudio --render-trace-d3d11 --target <exe> --allow-unsafe-host-exec [--frames <n>] [--timeout-ms <ms>] [--out <json>] [--frida-dir <dir>] [--json]  L2 legacy HOST-LOCAL Frida trace (disabled by default; M2 migrates to WS8 guest agent)\n  OmniREStudio --render-trace-d2d --target <exe> --allow-unsafe-host-exec [--frames <n>] [--timeout-ms <ms>] [--out <json>] [--frida-dir <dir>] [--json]  L3 legacy HOST-LOCAL Frida trace (disabled by default; M2 migrates to WS8 guest agent)\n  OmniREStudio --assistant <prompt> [--json] [--no-web] [--study]  Workstation assistant (local model; Baidu only on knowledge boundary)\n  OmniREStudio --deploy-models [--keep <a,b>] [--models-dir <dir>] [--json]  Choose 1-2 GGUF models, delete others, transient host probe zeroized\n  OmniREStudio --self-repair [--apply] [--no-model] [--json]  Diagnose/repair workstation-owned state (data dir only)\n  OmniREStudio --self-test [--data-dir <dir>]\n  OmniREStudio --guest-selftest [--json] [--data-dir <dir>]  Boot QEMU TCG Linux guest + agent + snapshot rollback test\n  OmniREStudio --guest-runtime-selftest [image.qcow2] --agent-exe <omni-guest-agent.exe> [--virtio] [--accel whpx|tcg] [--memory-mb 4096] [--echo-bytes 65536] [--json]  M1 WS8 runtime transport live selftest (COM2 fallback default; --virtio waits for the guest image pre-provisioned OmniREVirtioRuntime scheduled task)
  OmniREStudio --guest-runtime-faults [image.qcow2] --agent-exe <omni-guest-agent.exe> [--accel whpx|tcg] [--memory-mb 4096] [--json]  M1 WS8 COM2 live fault-injection matrix (reuse/reconnect/half-frame/oversize/timeout/agent-kill/QEMU-exit)\n  OmniREStudio --guest-render-m2 [image.qcow2] --agent-exe <omni-guest-agent.exe> [--d3d11-exe <exe>] [--d2d-exe <exe>] [--wgc-exe <exe>] [--accel whpx|tcg] [--memory-mb 4096] [--boot-timeout 180] [--json]  M2 WS7 guest-render acceptance: QPC handshake + D3D11/D2D/WGC 5/5 frames -> RenderEvidence v3\n  OmniREStudio --version\n\nEnvironment:\n  OMNI_STUDIO_DATA_DIR, OMNI_STUDIO_SMOKE_MS, OMNI_QEMU_PATH, OMNI_QEMU_IMAGE, OMNI_WINDOWS_ISO,\n  OMNI_LLAMA_ENDPOINT (loopback only), OMNI_MODEL_PROFILES, OMNI_GHIDRA_HOME, GHIDRA_HOME, OMNI_GHIDRA_ANALYZE_HEADLESS, OMNI_STUDIO_NO_AUTOSTART=1, OMNI_STUDIO_RUNTIME_DIR\n",
        PRODUCT, VERSION
    )
}

fn run_self_test(data_dir: &Path) -> Result<String, String> {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "OmniRE Studio self-test (v{})", VERSION);
    let catalog = ToolCatalog::builtin().map_err(|e| format!("catalog: {}", e))?;
    for p in &catalog.packs {
        let errs = validate_tool_pack(p);
        if !errs.is_empty() { return Err(format!("toolpack {} invalid: {}", p.tool_pack_id, errs.join("; "))); }
    }
    let _ = writeln!(out, "[ok] {} builtin tool packs validated (schema + license policy + guest-only permissions)", catalog.packs.len());
    let built: Vec<String> = catalog.packs.iter().filter_map(|p| find_plugin_executable(p, &[]).map(|path| format!("{} -> {}", p.tool_pack_id, path.file_name().unwrap_or_default().to_string_lossy()))).collect();
    let _ = writeln!(out, "[info] bundled adapter executables found: {}{}", built.len(), if built.is_empty() { " (manifest-only routing)".into() } else { format!(" ({})", built.join(", ")) });
    let mut router = CapabilityRouter::from_catalog(&catalog);
    for p in catalog.installed_packs() { if find_plugin_executable(p, &[]).is_none() { router.mark_unavailable(&p.tool_pack_id, "adapter executable missing"); } }
    let route = router.route("decompile", None);
    if route.selected.is_none() { return Err("capability router returned no selection for decompile".into()); }
    let _ = writeln!(out, "[ok] capability router: decompile -> {}", route.selected.unwrap_or_default());
    let bad = router.route("decompile", Some("user.hexrays.ida-adapter"));
    if bad.selected.is_some() { return Err("explicit missing commercial adapter must not silently fallback".into()); }
    let _ = writeln!(out, "[ok] explicit missing user-supplied adapter refuses silent fallback");
    let profile = SandboxProfile::offline_default();
    profile.validate().map_err(|e| format!("sandbox profile: {}", e))?;
    let mut broker = ExecutionBroker::new(profile.clone());
    let action = ActionEnvelope {
        schema_version: 1, action_id: "selftest".into(), analysis_id: "an_selftest".into(), experiment_id: "exp_selftest".into(),
        capability: "render.capture".into(), tool_pack_id: None,
        target_ref: TargetRef { kind: "sample".into(), artifact_key: "selftest".into() }, args: serde_json::json!({"backend": "warp"}),
        constraints: ActionConstraints { timeout_ms: 1000, max_memory_mb: 256, max_output_bytes: 65536, network: "none".into() }, evidence_requirements: vec![],
    };
    let err = broker.dispatch(&action).err().ok_or("dynamic action should fail closed without guest")?;
    if !err.code.starts_with("VM_") { return Err(format!("unexpected fail-closed code: {}", err.code)); }
    let _ = writeln!(out, "[ok] dynamic execution fail-closed: {} ({})", err.code, err.message);
    let probe = probe_qemu();
    let _ = writeln!(out, "[probe] qemu_available={} guest_image_ready={} ready={} whpx={}", probe.qemu_available, probe.guest_image_ready, probe.ready, probe.whpx_acceleration);
    let model = LlamaCppGateway::default_local().status();
    let _ = writeln!(out, "[probe] model reachable={} mode={} endpoint={}", model.reachable, model.mode, model.endpoint);

    let tmp = env::temp_dir().join(format!("omni-studio-selftest-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    fs::write(tmp.join("package.json"), "{\"name\":\"selftest\",\"main\":\"index.js\"}").map_err(|e| e.to_string())?;
    fs::write(tmp.join("index.js"), "app.get('/api/ping', handler); fetch('https://example.com/x?token=secret');\n").map_err(|e| e.to_string())?;
    let req = AnalysisRequest { target: tmp.clone(), data_dir: data_dir.to_path_buf(), catalog, profile };
    let summary = analyze_target(&req)?;
    if !Path::new(&summary.report_path).exists() || !Path::new(&summary.ir_path).exists() { return Err("analysis artifacts missing".into()); }
    let ir: AnalysisIR = serde_json::from_str(&fs::read_to_string(&summary.ir_path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    if ir.claims.is_empty() || !ir.unknowns.iter().any(|u| u.question.contains("Dynamic behavior not observed")) { return Err("expected static claims and dynamic-unobserved unknown".into()); }
    if serde_json::to_string(&ir).unwrap_or_default().contains("secret") { return Err("raw query token leaked into IR".into()); }
    let _ = writeln!(out, "[ok] static analysis: id={} claims={} evidence={} unknowns={}", summary.analysis_id, summary.claims, summary.evidence, summary.unknowns);
    let _ = writeln!(out, "[ok] report={}", summary.report_path);
    let _ = fs::remove_dir_all(&tmp);
    let _ = writeln!(out, "SELF-TEST PASS");
    Ok(out)
}

fn doctor_json(data_dir: &Path) -> serde_json::Value {
    let catalog = ToolCatalog::builtin().unwrap_or_else(|_| ToolCatalog::default());
    let probe = probe_qemu();
    let model = LlamaCppGateway::default_local().status();
    let ghidra = GhidraHeadlessAdapter::discover(None).ok();
    let default_profiles_path = ModelRouter::default_manifest_path(data_dir);
    serde_json::json!({
        "product": PRODUCT, "version": VERSION, "rulesVersion": RULES_VERSION,
        "platform": std::env::consts::OS, "arch": std::env::consts::ARCH,
        "dataDir": data_dir.to_string_lossy(),
        "offline": true, "networkPolicy": "none",
        "assistant": { "localModelOnly": true, "defaultNetwork": false, "noExternalApi": true, "noModelLogin": true, "noTelemetry": true, "boundaryFallback": load_baidu_policy(data_dir), "workstationGuideChars": WORKSTATION_GUIDE.len() },
        "modelDeployment": { "configured": load_deployment(data_dir).is_some(), "modelsDir": find_models_dir().map(|p| p.to_string_lossy().to_string()), "retainModels": "1..2", "hostProfilePersisted": false },
        "modelRouter": {
            "manifestFormat": "ModelProfileManifest v1", "supportedProfiles": "1..2", "purposes": ["planner", "code", "reviewer"],
            "defaultManifestPath": default_profiles_path.to_string_lossy(), "defaultManifestPresent": default_profiles_path.is_file(),
            "bundledModelWeights": "no multi-model bundle; runtime/models carries at most the single default GGUF",
            "cli": "--route-models <manifest.json> [--role <role>] [--no-verify] [--json]"
        },
        "ghidraHeadless": {
            "toolPackId": "org.omnire.ghidra-headless", "distributionClass": "official-adapter", "license": "Apache-2.0",
            "available": ghidra.is_some(), "analyzeHeadless": ghidra.as_ref().map(|a| a.analyze_headless.to_string_lossy().to_string()),
            "version": ghidra.as_ref().map(|a| a.version.clone()),
            "cli": "--ghidra-headless <input> [--out <dir>] [--mode inventory|decompile] [--ghidra-home <dir>] [--json]"
        },
        "selfRepair": { "scope": "workstation-data-dir-only", "modelAdvisoryOnly": true, "command": "--self-repair [--apply]" },
        "guestRuntime": { "runnerImplemented": true, "linuxGuestVerifiedScope": "QEMU TCG + Linux initramfs + omni-guest-agent + QMP snapshot rollback (--guest-selftest)", "linuxGuestAssets": find_linux_guest_assets().is_ok(), "qemuBinary": find_qemu_binary().map(|p| p.to_string_lossy().to_string()), "whpxAcceleration": probe.whpx_acceleration, "windowsImageReady": find_windows_guest_image().is_some(), "windowsImagePath": find_windows_guest_image().map(|p| p.to_string_lossy().to_string()).unwrap_or_else(|| "not found; build or set OMNI_QEMU_IMAGE".into()), "windowsCapabilityOps": ["proc_list", "module_list", "window_list", "screen_capture"] }, "telemetry": "none",
        "executionLevel": "L0 static default; L2 guest auto-allow when backend ready",
        "gui": "native egui; glow OpenGL default; wgpu optional; zero WebView2/Electron",
        "toolPacks": catalog.packs.iter().map(|p| {
            let exe = find_plugin_executable(p, &[]);
            serde_json::json!({
                "id": p.tool_pack_id, "version": p.version, "distributionClass": p.distribution_class,
                "license": p.license.spdx, "adapterExecutable": exe.as_ref().map(|x| x.to_string_lossy().to_string()),
                "adapterFound": exe.is_some(),
                "capabilities": p.capabilities.iter().map(|c| c.id.clone()).collect::<Vec<_>>()
            })
        }).collect::<Vec<_>>(),
        "vm": probe,
        "model": model,
        "runtime": {
            "llamaServer": find_llama_server().map(|p| p.to_string_lossy().to_string()),
            "model": find_gguf_model().map(|p| p.to_string_lossy().to_string()),
            "qemu": probe.qemu_path.clone()
        },
        "implementationStatus": {
            "coreIr": true, "toolPackSchemaAndValidation": true, "capabilityRouter": true,
            "evidenceCas": true, "brokerFailClosed": true, "agentStateMachine": true,
            "staticAnalysisPipeline": true, "binaryStringsExtraction": true, "nativeGuiShell": true,
            "staticDisasmAdapter": find_plugin_executable(catalog.packs.iter().find(|p| p.tool_pack_id == "org.omnire.static-disasm").unwrap_or(&catalog.packs[0]), &[]).is_some(),
            "diffVerifyAdapter": catalog.packs.iter().any(|p| p.tool_pack_id == "org.omnire.diff-verify" && find_plugin_executable(p, &[]).is_some()),
            "localModelEightRolePipeline": true,
            "qemuGuestRunner": true, "qemuGuestRunnerScope": "linux-tcg-verified + windows-whpx image boot verified via --guest-image-probe (agent, proc/module/window inventory, GDI screenshot)", "guestAgent": true, "guestSnapshotRollback": true, "linuxTcgGuestVerified": true, "windowsGuestImage": find_windows_guest_image().is_some(), "windowsGuestImageBootVerified": true, "windowsGuestCapabilityOps": true,
            "fridaAdapter": "verified (v2.0-alpha): firewall rules pre-authorized in guest image; fixed D:\\frida.cmd launch with per-run --token; 10/10 fresh-snapshot automated runs confirmed (798-825 API calls, 9 APIs, 5 confirmed categories)", "fridaServerBundled": true, "fridaManualHookVerified": true, "fridaAutomatedLoopVerified": true, "fridaAcceptance": {"confirmed": 10, "total": 10}, "fridaPartialNativeProbe": true, "guiUiaAdapter": "verified (v2.0-beta): COM UI Automation Control View tree (bounded depth 12/nodes 5000, worker timeout) + authorized pattern actions; fallback win32-window-list", "renderCaptureAdapter": "partial: guest Win32 GDI BitBlt capture (no DWM/D3D11 swapchain)",
            "allEightRolesOrchestrated": true, "reconstructionPipeline": true, "reconstructionScope": "static-dossier only (8 static stages; dynamic/render stages blocked)", "behaviorSpecV2": true, "cleanRoomGuard": "clean-room-guard/1", "differentialRunner": true, "behaviorDiffScope": "partial: verified for self-authored examples/behavior-test-app probe suite; general targets require authored specs/cases", "modelProfileRouter": true, "modelRouterScope": "user-supplied 1-2 local models; planner/code/reviewer routing; optional per-profile loopback endpoints; no bundled multi-model weights", "ghidraHeadlessAdapter": "official-adapter manifest + unified ToolRunResult; requires user-installed Ghidra at runtime", "ghidraHeadlessAvailable": ghidra.is_some(), "userSuppliedToolPolicy": "IDA / Binary Ninja / BinDiff manifests require local license attestation; no binaries bundled or cracked", "testExecution": true, "knowledgeBase": true, "modelDeploymentGate": true, "selfRepair": true, "modelProcessIsolation": "process-level: env_clear + sandbox cwd + loopback only (not kernel AppContainer)", "assistant": true,
            "referenceUiAligned": "partial: 9 native views mapped to the 10 reference images"
        }
    })
}

fn print_doctor(data_dir: &Path, json: bool) -> String {
    let v = doctor_json(data_dir);
    if json { return serde_json::to_string_pretty(&v).unwrap_or_else(|_| "{}".into()); }
    let packs = v["toolPacks"].as_array().cloned().unwrap_or_default();
    let adapters = packs.iter().filter(|p| p["adapterFound"].as_bool().unwrap_or(false)).count();
    format!(
        "OmniRE Studio {}\n  platform: {} / {}\n  data dir: {}\n  offline: yes (network=none, no telemetry)\n  tool packs: {} bundled · {} adapter executables found\n  VM: qemu={} guest_image={} ready={} whpx={}\n  model: {} (roles={}; {})\n  GUI: native egui/wgpu-capable, glow default, zero WebView\n  status: static pipeline + 8-role local model pipeline + native GUI + 2 adapter exes; guest runner/render capture/full orchestration pending",
        VERSION, std::env::consts::OS, std::env::consts::ARCH, data_dir.display(), packs.len(), adapters,
        v["vm"]["qemuAvailable"], v["vm"]["guestImageReady"], v["vm"]["ready"], v["vm"]["whpxAcceleration"],
        v["model"]["mode"].as_str().unwrap_or("?"), v["model"]["roles"], v["model"]["note"].as_str().unwrap_or("")
    )
}

fn refresh_summary_from_ir(mut summary: AnalysisSummary) -> AnalysisSummary {
    if let Ok(text) = fs::read_to_string(&summary.ir_path) {
        if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&text) {
            summary.claims = ir.claims.len(); summary.evidence = ir.evidence.len(); summary.unknowns = ir.unknowns.len();
            summary.capability_counts = ir.capability_states.counts.clone();
        }
    }
    summary
}

/// Release builds use the Windows GUI subsystem so double-clicking shows no console window.
/// CLI invocations (any argument present) attach to the parent PowerShell/CMD console to keep
/// --version, --doctor, --analyze and other stdout/stderr output visible.
fn attach_parent_console_if_cli() {
    #[cfg(windows)]
    {
        let has_args = std::env::args().nth(1).is_some();
        if has_args {
            // ATTACH_PARENT_PROCESS = u32::MAX (0xFFFF_FFFF)
            extern "system" {
                fn AttachConsole(dw_process_id: u32) -> i32;
            }
            unsafe {
                let _ = AttachConsole(u32::MAX);
            }
        }
    }
}

fn main() {
    attach_parent_console_if_cli();
    let args: Vec<String> = env::args().skip(1).collect();
    let data_dir = arg_value(&args, "--data-dir").map(PathBuf::from).unwrap_or_else(default_data_dir);
    if args.iter().any(|a| a == "--help" || a == "-h") { print!("{}", usage()); return; }
    if args.iter().any(|a| a == "--version") { println!("{} {}", PRODUCT, VERSION); return; }
    if args.iter().any(|a| a == "--render-trace-d3d11") {
        require_unsafe_host_exec_opt_in(&args, "--render-trace-d3d11");
        let json = args.iter().any(|a| a == "--json");
        let Some(target_arg) = arg_value(&args, "--target") else { eprintln!("--render-trace-d3d11 requires --target <exe>"); std::process::exit(2); };
        let target = PathBuf::from(&target_arg);
        if !target.is_file() { eprintln!("--target file not found: {}", target.display()); std::process::exit(2); }
        let frames = arg_value(&args, "--frames").and_then(|s| s.parse::<u32>().ok()).unwrap_or(5).clamp(1, 120);
        let timeout_ms = arg_value(&args, "--timeout-ms").and_then(|s| s.parse::<u64>().ok()).unwrap_or(30_000).max(20_000);
        let frida_dir = arg_value(&args, "--frida-dir").map(PathBuf::from).or_else(|| env::var("OMNI_FRIDA_DIR").ok().map(PathBuf::from)).or_else(|| {
            let exe = env::current_exe().ok()?;
            let d = exe.parent()?.join("runtime").join("frida");
            if d.join("python").is_dir() || d.join("pylibs").is_dir() { Some(d) } else { None }
        }).or_else(|| { let d = PathBuf::from("runtime").join("frida"); if d.join("python").is_dir() || d.join("pylibs").is_dir() { Some(d) } else { None } });
        let backend = match frida_dir { Some(d) => D3d11TraceBackend::with_frida_dir(d), None => D3d11TraceBackend::new() };
        let default_out = data_dir.join("guest-actions").join("render-evidence-v2.json");
        let out_path = arg_value(&args, "--out").map(PathBuf::from).unwrap_or_else(|| default_out.clone());
        let work_dir = out_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| data_dir.clone());
        if let Err(e) = fs::create_dir_all(&work_dir) { eprintln!("create output directory failed: {}", e); std::process::exit(1); }
        let req = CaptureRequest { hwnd: None, backend_preference: Some(BACKEND_D3D11_TRACE.into()), timeout_ms, max_frames: frames };
        match backend.capture_local(&target, &req, &work_dir) {
            Ok(ev) => {
                let canonical_ev = work_dir.join("render-evidence-v2.json");
                if out_path != canonical_ev {
                    if let Err(e) = fs::write(&out_path, serde_json::to_string_pretty(&ev).unwrap_or_default()) { eprintln!("write render evidence failed: {}", e); std::process::exit(1); }
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&ev).unwrap_or_else(|_| "{}".into()));
                } else {
                    let draws: usize = ev.frames.iter().map(|f| f.draw_calls.len()).sum();
                    let events: usize = ev.frames.iter().map(|f| f.pipeline_events.len()).sum();
                    let shaders: usize = ev.frames.first().map(|f| f.shaders.len()).unwrap_or(0);
                    let presents = ev.trace.as_ref().and_then(|t| t.get("presentCount")).and_then(|v| v.as_u64()).unwrap_or(0);
                    let clears = ev.trace.as_ref().and_then(|t| t.get("clearCount")).and_then(|v| v.as_u64()).unwrap_or(0);
                    let frida = ev.trace.as_ref().and_then(|t| t.get("fridaVersion")).and_then(|v| v.as_str()).unwrap_or("?");
                    println!("OmniRE Studio L2 D3D11 pipeline trace (Frida {})", frida);
                    println!("  target: {} (sha256 {})", target.display(), ev.trace.as_ref().and_then(|t| t.get("targetSha256")).and_then(|v| v.as_str()).unwrap_or("?"));
                    println!("  backend={} · coverage={} · pipelineHooksUsed={} · frames={} · events={} · draws={} · clears={} · presents={} · shaders={}", ev.backend, ev.coverage, ev.pipeline_hooks_used, ev.frames.len(), events, draws, clears, presents, shaders);
                    println!("  artifact: {}", out_path.display());
                    for l in ev.limitations.iter().take(3) { println!("  limitation: {}", l); }
                }
                if ev.coverage != studio_core::render_capture::COVERAGE_PIPELINE_PARTIAL && ev.coverage != studio_core::render_capture::COVERAGE_PIPELINE_COMPLETE { eprintln!("unexpected coverage {}", ev.coverage); std::process::exit(1); }
            }
            Err(e) => { eprintln!("D3D11 pipeline trace failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--render-trace-d2d") {
        require_unsafe_host_exec_opt_in(&args, "--render-trace-d2d");
        let json = args.iter().any(|a| a == "--json");
        let Some(target_arg) = arg_value(&args, "--target") else { eprintln!("--render-trace-d2d requires --target <exe>"); std::process::exit(2); };
        let target = PathBuf::from(&target_arg);
        if !target.is_file() { eprintln!("--target file not found: {}", target.display()); std::process::exit(2); }
        let frames = arg_value(&args, "--frames").and_then(|s| s.parse::<u32>().ok()).unwrap_or(5).clamp(1, 120);
        let timeout_ms = arg_value(&args, "--timeout-ms").and_then(|s| s.parse::<u64>().ok()).unwrap_or(30_000).max(20_000);
        let frida_dir = arg_value(&args, "--frida-dir").map(PathBuf::from).or_else(|| env::var("OMNI_FRIDA_DIR").ok().map(PathBuf::from)).or_else(|| {
            let exe = env::current_exe().ok()?;
            let d = exe.parent()?.join("runtime").join("frida");
            if d.join("python").is_dir() || d.join("pylibs").is_dir() { Some(d) } else { None }
        }).or_else(|| { let d = PathBuf::from("runtime").join("frida"); if d.join("python").is_dir() || d.join("pylibs").is_dir() { Some(d) } else { None } });
        let backend = match frida_dir { Some(d) => D2dTraceBackend::with_frida_dir(d), None => D2dTraceBackend::new() };
        let default_out = data_dir.join("guest-actions").join("render-evidence-v2.json");
        let out_path = arg_value(&args, "--out").map(PathBuf::from).unwrap_or_else(|| default_out.clone());
        let work_dir = out_path.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| data_dir.clone());
        if let Err(e) = fs::create_dir_all(&work_dir) { eprintln!("create output directory failed: {}", e); std::process::exit(1); }
        let req = CaptureRequest { hwnd: None, backend_preference: Some(BACKEND_D2D_TRACE.into()), timeout_ms, max_frames: frames };
        match backend.capture_local(&target, &req, &work_dir) {
            Ok(ev) => {
                let canonical_ev = work_dir.join("render-evidence-v2.json");
                if out_path != canonical_ev {
                    if let Err(e) = fs::write(&out_path, serde_json::to_string_pretty(&ev).unwrap_or_default()) { eprintln!("write render evidence failed: {}", e); std::process::exit(1); }
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&ev).unwrap_or_else(|_| "{}".into()));
                } else {
                    let draws: usize = ev.frames.iter().map(|f| f.draw_calls.len()).sum();
                    let events: usize = ev.frames.iter().map(|f| f.pipeline_events.len()).sum();
                    let begins = ev.trace.as_ref().and_then(|t| t.get("beginDrawCount")).and_then(|v| v.as_u64()).unwrap_or(0);
                    let ends = ev.trace.as_ref().and_then(|t| t.get("endDrawCount")).and_then(|v| v.as_u64()).unwrap_or(0);
                    let clears = ev.trace.as_ref().and_then(|t| t.get("clearCount")).and_then(|v| v.as_u64()).unwrap_or(0);
                    let frida = ev.trace.as_ref().and_then(|t| t.get("fridaVersion")).and_then(|v| v.as_str()).unwrap_or("?");
                    println!("OmniRE Studio L3 D2D pipeline trace (Frida {})", frida);
                    println!("  target: {} (sha256 {})", target.display(), ev.trace.as_ref().and_then(|t| t.get("targetSha256")).and_then(|v| v.as_str()).unwrap_or("?"));
                    println!("  backend={} · coverage={} · pipelineHooksUsed={} · frames={} · events={} · draws={} · clears={} · beginDraw={} · endDraw={} · shaders={}", ev.backend, ev.coverage, ev.pipeline_hooks_used, ev.frames.len(), events, draws, clears, begins, ends, 0);
                    println!("  artifact: {}", out_path.display());
                    for l in ev.limitations.iter().take(3) { println!("  limitation: {}", l); }
                }
                if ev.coverage != studio_core::render_capture::COVERAGE_PIPELINE_PARTIAL && ev.coverage != studio_core::render_capture::COVERAGE_PIPELINE_COMPLETE { eprintln!("unexpected coverage {}", ev.coverage); std::process::exit(1); }
            }
            Err(e) => { eprintln!("D2D pipeline trace failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--case-add-run") {
        let json = args.iter().any(|a| a == "--json");
        let Some(case_arg) = args.get(i + 1).filter(|a| !a.starts_with("--")) else { eprintln!("--case-add-run requires <case-dir>"); std::process::exit(2); };
        let Some(ir_arg) = arg_value(&args, "--ir") else { eprintln!("--case-add-run requires --ir <analysis-ir.json>"); std::process::exit(2); };
        let opts = case_run_options_from_args(&args);
        match add_analysis_run_to_case(Path::new(case_arg), Path::new(&ir_arg), &opts) {
            Ok(res) => {
                if json { println!("{}", serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("Case run added: {} (case {})", res.run_id, res.case_id);
                    println!("  manifest: {}", res.manifest_path);
                    println!("  artifacts: {} · claims: {} · evidence: {} · timeline entries: {}", res.artifact_count, res.claim_count, res.evidence_count, res.timeline_entries);
                    println!("  portable report: {}", res.portable_report_path);
                    if let Some(sf) = &res.single_file_report_path {
                        println!("  single-file report: {} ({} bytes / budget {} bytes, degraded thumbnails {})", sf, res.single_file_bytes.unwrap_or(0), res.single_file_budget_bytes.unwrap_or(0), res.single_file_degraded_thumbnails.unwrap_or(0));
                    }
                }
            }
            Err(e) => { eprintln!("CASE ADD RUN FAIL: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--case-report") {
        let json = args.iter().any(|a| a == "--json");
        let Some(case_arg) = args.get(i + 1).filter(|a| !a.starts_with("--")) else { eprintln!("--case-report requires <case-dir>"); std::process::exit(2); };
        let opts = CaseReportOptions {
            single_file: args.iter().any(|a| a == "--single-file"),
            single_file_budget_bytes: single_file_budget_bytes_from_args(&args),
        };
        match render_case_reports(Path::new(case_arg), &opts) {
            Ok(res) => {
                if json { println!("{}", serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("Case report regenerated for {}", res.case_id);
                    println!("  portable report: {} ({} bytes)", res.portable_report_path, res.portable_bytes);
                    if let Some(sf) = &res.single_file_report_path {
                        println!("  single-file report: {} ({} bytes / budget {} bytes, embedded thumbnails {}, degraded {})", sf, res.single_file_bytes.unwrap_or(0), res.single_file_budget_bytes.unwrap_or(0), res.embedded_thumbnails, res.degraded_thumbnails);
                    }
                    println!("  runs={} artifacts={} claims={} evidence={} unknowns={} timelineEntries={}", res.runs, res.artifacts, res.claims, res.evidence, res.unknowns, res.timeline_entries);
                }
            }
            Err(e) => { eprintln!("CASE REPORT FAIL: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--run-diff") {
        let json = args.iter().any(|a| a == "--json");
        let Some(case_arg) = args.get(i + 1).filter(|a| !a.starts_with("--")) else { eprintln!("--run-diff requires <case-dir>"); std::process::exit(2); };
        let Some(from_run) = arg_value(&args, "--from-run") else { eprintln!("--run-diff requires --from-run <run-id>"); std::process::exit(2); };
        let Some(to_run) = arg_value(&args, "--to-run") else { eprintln!("--run-diff requires --to-run <run-id>"); std::process::exit(2); };
        let out_dir = arg_value(&args, "--out").map(PathBuf::from);
        match run_diff_case(Path::new(case_arg), &from_run, &to_run, out_dir.as_deref()) {
            Ok(res) => {
                if json {
                    match fs::read_to_string(&res.json_path) {
                        Ok(text) => println!("{}", text),
                        Err(e) => { eprintln!("read diff json failed: {}", e); std::process::exit(1); }
                    }
                } else {
                    println!("Run Diff: {} -> {}", res.from_run, res.to_run);
                    println!("  overallStructuralEqual={} metadataChanges={} claims +{}/-{} evidence +{}/-{} artifacts +{}/-{}", res.summary.overall_structural_equal, res.summary.metadata_change_count, res.summary.claims_added, res.summary.claims_removed, res.summary.evidence_added, res.summary.evidence_removed, res.summary.artifacts_added, res.summary.artifacts_removed);
                    println!("  json: {}", res.json_path);
                    println!("  html: {}", res.html_path);
                }
            }
            Err(e) => { eprintln!("RUN DIFF FAIL: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--doctor") { println!("{}", print_doctor(&data_dir, args.iter().any(|a| a == "--json"))); return; }
    if args.iter().any(|a| a == "--self-test") {
        match run_self_test(&data_dir) { Ok(r) => println!("{}", r), Err(e) => { eprintln!("SELF-TEST FAIL: {}", e); std::process::exit(1); } }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--reconstruct") {
        let Some(ir_path) = args.get(i + 1) else { eprintln!("--reconstruct requires <analysis-ir.json>"); std::process::exit(2); };
        let out_dir = arg_value(&args, "--out").map(PathBuf::from);
        let json = args.iter().any(|a| a == "--json");
        match run_static_dossier(&data_dir, Path::new(ir_path), out_dir.as_deref()) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio 8-stage static dossier (static-dossier)");
                    for st in &rep.stages { println!("[{:02}] {} — {} :: {}", st.index, st.name, st.status, st.detail); }
                    println!("overall={} claims={} confirmed={} unknowns={} planned_guest_experiments={}", rep.overall, rep.claims, rep.confirmed, rep.unknowns, rep.planned_guest_experiments);
                    println!("output: {}", rep.output_dir);
                    println!("NOTE: static dossier only; not original source and not a behavioral reimplementation. Dynamic/render stages are blocked.");
                }
            }
            Err(e) => { eprintln!("reconstruction failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--behavior-diff") {
        require_unsafe_host_exec_opt_in(&args, "--behavior-diff");
        let json = args.iter().any(|a| a == "--json");
        let Some(target_arg) = arg_value(&args, "--target") else { eprintln!("--behavior-diff requires --target <exe>"); std::process::exit(2); };
        let target = PathBuf::from(&target_arg);
        if !target.is_file() { eprintln!("--target file not found: {}", target.display()); std::process::exit(2); }
        let out_dir = arg_value(&args, "--out").map(PathBuf::from);
        let threshold = match arg_value(&args, "--threshold") {
            Some(s) => match s.parse::<f64>() { Ok(v) if (0.0..=1.0).contains(&v) => Some(v), _ => { eprintln!("--threshold must be a number in [0,1]"); std::process::exit(2); } },
            None => None,
        };
        match run_behavior_diff(&data_dir, &target, out_dir.as_deref(), threshold) {
            Ok(run) => {
                let verdict = run.differential.verdict.clone();
                if json {
                    let combined = serde_json::json!({
                        "differential": run.differential,
                        "behaviorSpec": run.spec,
                        "cleanRoom": run.clean_room,
                        "outDir": run.out_dir,
                    });
                    println!("{}", serde_json::to_string_pretty(&combined).unwrap_or_else(|_| "{}".into()));
                } else {
                    println!("OmniRE Studio WS4 BehaviorSpecV2 + clean-room differential run");
                    println!("target: {} (sha256={})", run.differential.target, run.differential.target_sha256);
                    println!("behavior spec: {} (status={}) states={} transitions={} ops={} evidenceRefs={}", run.spec.spec_id, run.spec.status, run.spec.states.len(), run.spec.transitions.len(), run.spec.io_contract.operations.len(), run.spec.evidence_refs.len());
                    println!("clean-room guard: {} ({})", if run.clean_room.passed { "passed" } else { "failed" }, run.clean_room.guard_version);
                    println!("differential: cases={} passed={} failed={} mismatches={} critical={} threshold={:.2} passRate={:.3} verdict={}", run.differential.cases, run.differential.passed, run.differential.failed, run.differential.mismatches.len(), run.differential.critical_mismatches, run.differential.threshold, run.differential.pass_rate, run.differential.verdict);
                    for c in &run.differential.candidates { println!("  candidate {}: buildOk={} passed={}/{} artifact={}", c.kind, c.build_ok, c.passed, c.cases, c.artifact); }
                    println!("output: {}", run.out_dir);
                    println!("NOTE: verdict applies only to the declared probe case suite; no general behavioral-equivalence claim is made.");
                }
                if verdict != "verified" { std::process::exit(2); }
            }
            Err(e) => { eprintln!("behavior-diff failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--testgen-run") {
        let Some(ir_path) = args.get(i + 1) else { eprintln!("--testgen-run requires <analysis-ir.json>"); std::process::exit(2); };
        let json = args.iter().any(|a| a == "--json");
        match run_static_test_suite(&data_dir, Path::new(ir_path)) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio TestGen execution (static deterministic suite)");
                    for r in &rep.results { println!("[{}] {} — {} ({} ms)", r.status, r.name, r.detail, r.duration_ms); }
                    println!("overall={} passed={} failed={} skipped={} model_planned_guest_tests={} (planned_not_executed)", rep.overall, rep.passed, rep.failed, rep.skipped, rep.model_plan.len());
                    println!("artifact: {}", rep.run_artifact);
                }
                if rep.failed > 0 { std::process::exit(1); }
            }
            Err(e) => { eprintln!("testgen run failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--knowledge") {
        let json = args.iter().any(|a| a == "--json");
        if let Some(i) = args.iter().position(|a| a == "--record") {
            let Some(ir_path) = args.get(i + 1) else { eprintln!("--knowledge --record requires <analysis-ir.json>"); std::process::exit(2); };
            let txt = match fs::read_to_string(ir_path) { Ok(t) => t, Err(e) => { eprintln!("read IR: {}", e); std::process::exit(2); } };
            let ir: AnalysisIR = match serde_json::from_str(&txt) { Ok(ir) => ir, Err(e) => { eprintln!("parse IR: {}", e); std::process::exit(2); } };
            if let Err(e) = record_ir(&data_dir, &ir) { eprintln!("knowledge record failed: {}", e); std::process::exit(1); }
        }
        if let Some(i) = args.iter().position(|a| a == "--record-sample") {
            let Some(p) = args.get(i + 1) else { eprintln!("--knowledge --record-sample requires <sample-loop-report.json>"); std::process::exit(2); };
            let txt = match fs::read_to_string(p) { Ok(t) => t, Err(e) => { eprintln!("read sample report: {}", e); std::process::exit(2); } };
            let rep: SampleLoopReport = match serde_json::from_str(&txt) { Ok(r) => r, Err(e) => { eprintln!("parse sample report: {}", e); std::process::exit(2); } };
            if let Err(e) = record_verified_behavior(&data_dir, &rep) { eprintln!("verified behavior record failed: {}", e); std::process::exit(1); }
        }
        if let Some(i) = args.iter().position(|a| a == "--record-frida") {
            let Some(p) = args.get(i + 1) else { eprintln!("--knowledge --record-frida requires <frida-hook-report.json>"); std::process::exit(2); };
            let txt = match fs::read_to_string(p) { Ok(t) => t, Err(e) => { eprintln!("read frida report: {}", e); std::process::exit(2); } };
            let rep: FridaHookReport = match serde_json::from_str(&txt) { Ok(r) => r, Err(e) => { eprintln!("parse frida report: {}", e); std::process::exit(2); } };
            if let Err(e) = record_frida_behavior(&data_dir, &rep) { eprintln!("frida behavior record failed: {}", e); std::process::exit(1); }
        }
        let kb = load_kb(&data_dir);
        let query = arg_value(&args, "--search").unwrap_or_default();
        let hits = search_kb(&kb, &query);
        if json {
            let out = serde_json::json!({ "stats": kb_stats(&kb), "query": query, "matches": hits });
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into()));
        } else {
            let st = kb_stats(&kb);
            println!("OmniRE Studio local knowledge base");
            println!("  entries: {} · patterns: {} · samples: {} · updated: {}", st["entries"], st["patterns"], st["samples"], st["updatedAt"]);
            for e in hits.iter().take(40) { println!("  [{}] {} (obs={}, samples={})", e.category, e.title, e.observations, e.samples.len()); }
            if hits.is_empty() { println!("  (no matching entries)"); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--route-models") {
        let Some(manifest_arg) = args.get(i + 1) else { eprintln!("--route-models requires <manifest.json>"); std::process::exit(2); };
        let manifest_path = PathBuf::from(manifest_arg);
        let json = args.iter().any(|a| a == "--json");
        let verify = !args.iter().any(|a| a == "--no-verify");
        let role = arg_value(&args, "--role");
        match ModelRouter::load(&manifest_path) {
            Ok(router) => {
                let checks = if verify { router.verify_files() } else { Vec::new() };
                let verification_ok = checks.iter().all(|v| v.exists && v.sha256_matches);
                let routes = match role.as_deref() {
                    Some(r) => router.route_role(r).map(|x| vec![x]),
                    None => router.route_plan(),
                };
                let routes = match routes { Ok(r) => r, Err(e) => { eprintln!("model routing failed: {}", e); std::process::exit(2); } };
                if json {
                    let report = serde_json::json!({
                        "manifestPath": manifest_path.to_string_lossy(),
                        "schemaVersion": router.manifest.schema_version,
                        "modelCount": router.manifest.models.len(),
                        "purposes": ["planner", "code", "reviewer"],
                        "profiles": router.manifest.models.iter().map(|m| serde_json::json!({
                            "id": m.id,
                            "displayName": m.display_name.clone().unwrap_or_else(|| m.id.clone()),
                            "path": router.resolve_profile_path(m).to_string_lossy(),
                            "sha256": m.sha256,
                            "quantization": m.quantization,
                            "license": m.license,
                            "purposes": m.purposes.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
                            "endpoint": m.endpoint,
                        })).collect::<Vec<_>>(),
                        "routes": routes,
                        "verification": { "requested": verify, "ok": verification_ok, "files": checks },
                        "policy": "user-supplied 1-2 local models declared by path/SHA-256/quantization/license/purpose; no weights bundled in repository or distribution",
                    });
                    println!("{}", serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into()));
                } else {
                    println!("OmniRE Studio WS5 model profile router");
                    println!("manifest: {} · models={}/2 · purposes=planner/code/reviewer", manifest_path.display(), router.manifest.models.len());
                    for m in &router.manifest.models {
                        println!("  profile {} · quant={} · license={} · purposes={} · path={}", m.id, m.quantization, m.license, m.purposes.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(","), router.resolve_profile_path(m).display());
                    }
                    if verify {
                        for c in &checks { println!("  verify {}: exists={} sha256Matches={} path={}", c.profile_id, c.exists, c.sha256_matches, c.resolved_path); }
                    }
                    for r in &routes {
                        println!("  route {:<20} -> profile={} purpose={} independentReviewerSlot={} endpoint={}", r.role, r.profile_id, r.purpose.as_str(), r.independent_reviewer_slot, r.endpoint.as_deref().unwrap_or("(default local endpoint)"));
                    }
                }
                if verify && !verification_ok { eprintln!("model file verification failed (use --no-verify to skip hashing)"); std::process::exit(2); }
            }
            Err(e) => { eprintln!("invalid model profile manifest: {}", e); std::process::exit(2); }
        }
        return;
    }
    if let Some(_i) = args.iter().position(|a| a == "--deploy-models") {
        let models_dir = arg_value(&args, "--models-dir").map(PathBuf::from).or_else(find_models_dir).ok_or_else(|| "models directory not found (set OMNI_MODELS_DIR)".to_string());
        let models_dir = match models_dir { Ok(d) => d, Err(e) => { eprintln!("{}", e); std::process::exit(2); } };
        let cands = scan_model_candidates(&models_dir);
        let keep: Vec<String> = if let Some(k) = arg_value(&args, "--keep") { k.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect() }
            else { cands.iter().filter(|c| c.recommended).map(|c| c.file_name.clone()).take(2).collect() };
        let json = args.iter().any(|a| a == "--json");
        if keep.is_empty() { eprintln!("no GGUF model candidates found in {}", models_dir.display()); std::process::exit(2); }
        match deploy_models(&data_dir, &models_dir, &keep) {
            Ok(dep) => {
                if json { println!("{}", serde_json::to_string_pretty(&serde_json::json!({ "deployment": dep, "candidates": cands.iter().map(|c| serde_json::json!({"fileName": c.file_name, "sizeMb": c.size_mb, "quantHint": c.quant_hint, "recommended": c.recommended})).collect::<Vec<_>>() })).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio model deployment complete");
                    println!("  selected (kept): {}", dep.selected.iter().map(|s| format!("{} ({})", s.file_name, s.quant_hint)).collect::<Vec<_>>().join(", "));
                    println!("  compatibilityClass: {} · hostProfilePersisted: {}", dep.compatibility_class, dep.host_profile_persisted);
                    println!("  unselected models removed; transient host probe zeroized; no host configuration cached");
                }
            }
            Err(e) => { eprintln!("model deployment failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--self-repair") {
        let apply = args.iter().any(|a| a == "--apply");
        let include_model = !args.iter().any(|a| a == "--no-model");
        let json = args.iter().any(|a| a == "--json");
        let gateway = LlamaCppGateway::default_local();
        match run_self_repair(&data_dir, apply, include_model, &gateway) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio self-repair (apply={} · overall={})", rep.apply, rep.overall);
                    for d in &rep.diagnostics { println!("  [{}] {} — {} ({})", if d.ok { "ok" } else { "issue" }, d.id, d.detail, d.severity); }
                    for r in &rep.repairs { println!("  [{}] {} — {}", if r.applied { "applied" } else { "skipped" }, r.description, r.detail); }
                    if let Some(a) = &rep.model_advisory { println!("  model advisory (non-executing): {}", a); }
                    println!("  NOTE: repairs are limited to the workstation data directory; model advice is advisory only.");
                }
            }
            Err(e) => { eprintln!("self-repair failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--assistant") {
        let prompt_parts: Vec<String> = args[i + 1..].iter().filter(|a| !a.starts_with("--")).cloned().collect();
        let prompt = prompt_parts.join(" ");
        if prompt.trim().is_empty() { eprintln!("--assistant requires a prompt"); std::process::exit(2); }
        let json = args.iter().any(|a| a == "--json");
        let allow_web = !args.iter().any(|a| a == "--no-web");
        let gateway = LlamaCppGateway::default_local();
        match ask_workstation_assistant(&data_dir, &gateway, &prompt, allow_web) {
            Ok(mut rep) => {
                if args.iter().any(|a| a == "--study") {
                    if let Ok(id) = save_study_note(&data_dir, &prompt.chars().take(60).collect::<String>(), &rep.answer) { rep.saved_note = Some(id); }
                }
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("{}", rep.answer);
                    println!("--- model={} usedNetwork={} boundary={} policy={} ---", rep.model, rep.used_network, rep.boundary_detected, rep.policy_note);
                    for s in &rep.sources { println!("source: {}", s); }
                    if let Some(n) = &rep.saved_note { println!("saved study note: {}", n); }
                }
            }
            Err(e) => { eprintln!("assistant failed: {}", e); std::process::exit(3); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--ask") {
        let prompt = args[i + 1..].join(" ");
        if prompt.trim().is_empty() { eprintln!("--ask requires a prompt"); std::process::exit(2); }
        let system = format!("{}\n\nYou are the built-in local assistant of OmniRE Studio. Only use provided evidence for claims about samples; state uncertainty explicitly. No external API, no login.", WORKSTATION_GUIDE);
        match LlamaCppGateway::default_local().chat_once(&system, &prompt, 400) {
            Ok(text) => println!("{}", text),
            Err(e) => { eprintln!("local model call failed: {}", e); std::process::exit(3); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--model-pipeline") {
        let Some(ir_path) = args.get(i + 1) else { eprintln!("--model-pipeline requires <analysis-ir.json>"); std::process::exit(2); };
        let json = args.iter().any(|a| a == "--json");
        let router = arg_value(&args, "--model-profiles").map(|p| match ModelRouter::load(Path::new(&p)) {
            Ok(r) => r,
            Err(e) => { eprintln!("model profile manifest error: {}", e); std::process::exit(2); }
        });
        let progress = |role: &str, status: &str, detail: &str| { eprintln!("[{}] role={} {}", status, role, detail); };
        let result = match &router {
            Some(r) => run_model_pipeline_with_router(&data_dir, Path::new(ir_path), None, Some(r), progress),
            None => run_model_pipeline(&data_dir, Path::new(ir_path), None, progress),
        };
        match result {
            Ok(outputs) => {
                if json { println!("{}", serde_json::to_string_pretty(&outputs).unwrap_or_else(|_| "[]".into())); }
                else {
                    for o in &outputs {
                        println!("=== {} ({}) · schema={} · validJson={} ===", o.title, o.role_id, o.schema, o.valid_json);
                        println!("{}", o.parsed.as_ref().map(|v| serde_json::to_string_pretty(v).unwrap_or_else(|_| o.raw.clone())).unwrap_or_else(|| o.raw.clone()));
                    }
                    println!("Pipeline stored {} role outputs as ModelInferred evidence; report refreshed.", outputs.len());
                }
            }
            Err(e) => { eprintln!("model pipeline failed: {}", e); std::process::exit(3); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--ghidra-headless") {
        let Some(input_arg) = args.get(i + 1) else { eprintln!("--ghidra-headless requires <input>"); std::process::exit(2); };
        let input = PathBuf::from(input_arg);
        if !input.is_file() { eprintln!("--ghidra-headless input file not found: {}", input.display()); std::process::exit(2); }
        let json = args.iter().any(|a| a == "--json");
        let mode = match arg_value(&args, "--mode") {
            None => GhidraHeadlessMode::Decompile,
            Some(v) => match GhidraHeadlessMode::parse(&v) { Some(m) => m, None => { eprintln!("--mode must be inventory or decompile"); std::process::exit(2); } },
        };
        let out_dir = arg_value(&args, "--out").map(PathBuf::from).unwrap_or_else(|| {
            let stem = input.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "input".into());
            data_dir.join("ghidra-headless").join(stem)
        });
        let home = arg_value(&args, "--ghidra-home").map(PathBuf::from);
        let timeout_ms = arg_value(&args, "--timeout-ms").and_then(|s| s.parse::<u64>().ok()).unwrap_or(600_000);
        let result = run_ghidra_headless(&input, &out_dir, mode, home.as_deref(), timeout_ms);
        if json { println!("{}", serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".into())); }
        else {
            println!("OmniRE Studio WS5 Ghidra headless official adapter");
            println!("  tool={} version={} license={}", result.tool, result.version, result.license);
            println!("  inputHash={}", result.input_hash);
            println!("  outputHash={}", result.output_hash.as_deref().unwrap_or("(none)"));
            println!("  coverage={}", result.coverage);
            if let Some(reason) = &result.unavailable_reason { println!("  unavailableReason={}", reason); }
            println!("  outputDir={}", out_dir.display());
        }
        return;
    }
    if args.iter().any(|a| a == "--guest-uia-test") {
        let json = args.iter().any(|a| a == "--json");
        let Some(image) = find_windows_guest_image() else { eprintln!("guest image not found (set OMNI_QEMU_IMAGE)"); std::process::exit(2); };
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let app = arg_value(&args, "--app").map(PathBuf::from).or_else(|| {
            ["target/release/uia-test-app.exe", "examples/uia-test-app/target/release/uia-test-app.exe", "runtime/uia-test-app.exe"].iter().map(PathBuf::from).find(|p| p.is_file())
        });
        let Some(app) = app else { eprintln!("--guest-uia-test requires --app <uia-test-app.exe> (or build: cargo build --release -p uia-test-app)"); std::process::exit(2); };
        let work = data_dir.join("guest-uia-test");
        match run_guest_uia_test(&image, &accel, 4096, &work, Duration::from_secs(180), &app) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio WS3 UI Automation regression (guest {} / {} / {})", rep.guest_os, rep.guest_arch, rep.accelerator);
                    println!("  status={} nodes={} truncated={} hwnd={:?}", rep.status, rep.node_count, rep.truncated, rep.window_hwnd);
                    println!("  button={:?} checkbox={:?} unauthorizedRefused={} invokeOk={} toggleOk={}", rep.button_path, rep.checkbox_path, rep.unauthorized_refused, rep.invoke_ok, rep.toggle_ok);
                    println!("  statusAfterInvoke='{}' statusAfterToggle='{}'", rep.status_after_invoke, rep.status_after_toggle);
                    for w in &rep.warnings { println!("  warning: {}", w); }
                    println!("  report: {}", rep.report_path);
                }
                if rep.status != "full_uia" { std::process::exit(1); }
            }
            Err(e) => { eprintln!("guest UIA regression failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--frida-evidence") {
        let json = args.iter().any(|a| a == "--json");
        let Some(report_arg) = args.get(i + 1).filter(|a| !a.starts_with("--")) else { eprintln!("--frida-evidence requires <frida-hook-report.json>"); std::process::exit(2); };
        let report_path = PathBuf::from(report_arg);
        let txt = match fs::read_to_string(&report_path) { Ok(t) => t, Err(e) => { eprintln!("read frida report: {}", e); std::process::exit(2); } };
        let report: FridaHookReport = match serde_json::from_str(&txt) { Ok(r) => r, Err(e) => { eprintln!("parse frida report: {}", e); std::process::exit(2); } };
        let ir_path = arg_value(&args, "--ir").map(PathBuf::from);
        if let Some(ip) = &ir_path { if !ip.is_file() { eprintln!("--ir file not found: {}", ip.display()); std::process::exit(2); } }
        let out_dir = arg_value(&args, "--out").map(PathBuf::from).unwrap_or_else(|| data_dir.join("frida-evidence"));
        match write_ws9_evidence_outputs(&report, ir_path.as_deref(), &out_dir) {
            Ok((ev, link, ev_path, ir_out)) => {
                if json {
                    let out = serde_json::json!({"evidencePath": ev_path, "enrichedIrPath": ir_out, "apiSequenceEvidence": &ev, "irLink": &link});
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_else(|_| "{}".into()));
                } else {
                    println!("OmniRE Studio WS9 Frida API sequence -> Evidence v3");
                    println!("  status={} sequenceCalls={} distinctApis={} observedCategories={} droppedCalls={} unreadableArgs={}", ev.status, ev.summary.total_calls, ev.summary.distinct_api_count, ev.summary.categories.len(), ev.completeness.dropped_calls, ev.completeness.unreadable_args);
                    println!("  evidence: {}", ev_path.display());
                    if let Some(l) = &link { println!("  static IR link: evidence={} evaluated={} upgraded={} created={} notObserved={} -> {}", l.ir_evidence_id, l.claims_evaluated, l.claims_upgraded, l.claims_created, l.claims_not_observed, ir_out.as_ref().map(|p| p.display().to_string()).unwrap_or_default()); }
                }
            }
            Err(e) => { eprintln!("frida evidence conversion failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--guest-frida") {
        let json = args.iter().any(|a| a == "--json");
        let Some(sample_arg) = arg_value(&args, "--sample") else { eprintln!("--guest-frida requires --sample <exe> [--payload-dir <dir>]"); std::process::exit(2); };
        let sample_path = PathBuf::from(&sample_arg);
        if !sample_path.is_file() { eprintln!("--sample file not found: {}", sample_path.display()); std::process::exit(2); }
        let work = data_dir.join("guest-frida");
        let ws9_ir = arg_value(&args, "--ir").map(PathBuf::from);
        if let Some(ip) = &ws9_ir { if !ip.is_file() { eprintln!("--ir file not found: {}", ip.display()); std::process::exit(2); } }
        let ws9_out = arg_value(&args, "--out").map(PathBuf::from).unwrap_or_else(|| work.clone());
        let explicit_payload = arg_value(&args, "--payload-dir").map(PathBuf::from);
        let (payload_dir, staged_payload) = match explicit_payload {
            Some(dir) => {
                if !dir.is_dir() { eprintln!("--payload-dir not found: {}", dir.display()); std::process::exit(2); }
                (dir, None)
            }
            None => {
                let staging = work.join("payload-single");
                match stage_single_file_payload(&sample_path, &staging) {
                    Ok(p) => (p.clone(), Some(p)),
                    Err(e) => { eprintln!("failed to stage single sample payload: {}", e); std::process::exit(2); }
                }
            }
        };
        let duration = arg_value(&args, "--duration").and_then(|s| s.parse::<u64>().ok()).unwrap_or(5);
        let Some(image) = find_windows_guest_image() else { eprintln!("guest image not found (set OMNI_QEMU_IMAGE)"); std::process::exit(2); };
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let frida_dir = env::var("OMNI_FRIDA_DIR").ok().map(PathBuf::from).or_else(|| { let exe = env::current_exe().ok()?; let d = exe.parent()?.join("runtime").join("frida"); if d.join("frida-server.exe").is_file() { Some(d) } else { None } }).or_else(|| { let d = PathBuf::from("runtime").join("frida"); if d.join("frida-server.exe").is_file() { Some(d) } else { None } });
        let Some(frida_dir) = frida_dir else { eprintln!("bundled Frida runtime not found (set OMNI_FRIDA_DIR or runtime/frida)"); std::process::exit(2); };
        let run_result = run_guest_frida_loop(&image, &accel, 4096, &work, Duration::from_secs(180), &sample_path, &payload_dir, &frida_dir, duration);
        if let Some(staged) = &staged_payload { let _ = fs::remove_dir_all(staged); }
        match run_result {
            Ok(rep) => {
                let kb = if rep.status == "confirmed" { match record_frida_behavior(&data_dir, &rep) { Ok(e) => { eprintln!("[knowledge] Frida confirmed behavior recorded: {} ({} entries total)", e.key, load_kb(&data_dir).entries.len()); Some(e) } Err(e) => { eprintln!("[knowledge] frida behavior record failed: {}", e); None } } } else { None };
                let confirm_path = data_dir.join("confirmed-claims.json");
                let _ = fs::write(&confirm_path, serde_json::to_string_pretty(&rep.confirmed_claims).unwrap_or_default());
                let (ws9_ev, ws9_link, ws9_ev_path, ws9_ir_out) = match write_ws9_evidence_outputs(&rep, ws9_ir.as_deref(), &ws9_out) { Ok(v) => v, Err(e) => { eprintln!("WS9 evidence v3 output failed: {}", e); std::process::exit(1); } };
                if json { println!("{}", serde_json::to_string_pretty(&serde_json::json!({"knowledgeEntry": kb, "confirmationsPath": confirm_path, "report": &rep, "apiSequenceEvidence": &ws9_ev, "irLink": &ws9_link, "evidencePath": &ws9_ev_path, "enrichedIrPath": &ws9_ir_out})).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio Frida API-hook confirmation loop (guest {} / {} · {})", rep.guest_os, rep.guest_arch, rep.accelerator);
                    println!("  sample: {} sha256={}", rep.sample_file, rep.sample_sha256);
                    println!("  frida client={} server={} · launched pid={:?} · total hook calls={} · distinct APIs={} [{}]", rep.frida_client_version, rep.frida_server, rep.launched_pid, rep.total_hook_calls, rep.distinct_apis.len(), rep.distinct_apis.join(", "));
                    for c in &rep.confirmed_claims { println!("  DETECTED -> CONFIRMED [{}] via {}", c.claim_category, c.evidence_apis.join(", ")); }
                    if let Some(k) = &kb { println!("  knowledge entry: {}", k.key); }
                    println!("  confirmations: {}", confirm_path.display());
                    println!("  report: {} · status: {}", rep.report_path, rep.status);
                    println!("  evidence v3: {} · calls={} categories={} dropped={} unreadableArgs={}", ws9_ev_path.display(), ws9_ev.summary.total_calls, ws9_ev.summary.categories.len(), ws9_ev.completeness.dropped_calls, ws9_ev.completeness.unreadable_args);
                    if let Some(l) = &ws9_link { println!("  static IR link: evidence={} evaluated={} upgraded={} created={} notObserved={}", l.ir_evidence_id, l.claims_evaluated, l.claims_upgraded, l.claims_created, l.claims_not_observed); }
                    if let Some(p) = &ws9_ir_out { println!("  enriched IR: {}", p.display()); }
                }
                if rep.status != "confirmed" { std::process::exit(1); }
            }
            Err(e) => { eprintln!("guest frida loop failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--guest-sample-loop") {
        let json = args.iter().any(|a| a == "--json");
        let Some(image) = find_windows_guest_image() else { eprintln!("guest image not found (set OMNI_QEMU_IMAGE)"); std::process::exit(2); };
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let work = data_dir.join("guest-sample-loop");
        let _ = fs::create_dir_all(&work);
        let launch_commands: Vec<String>;
        let target_stem: String;
        let mut sample_info: Option<(String, String)> = None;
        let mut sample_disk: Option<PathBuf> = None;
        if let Some(sample_arg) = arg_value(&args, "--sample") {
            let sample_path = PathBuf::from(&sample_arg);
            if !sample_path.is_file() { eprintln!("--sample file not found: {}", sample_path.display()); std::process::exit(2); }
            let explicit_payload = arg_value(&args, "--payload-dir").map(PathBuf::from);
            let disk = work.join("sample-disk.img");
            let (disk_result, payload_note) = match explicit_payload {
                Some(payload_dir) => {
                    if !payload_dir.is_dir() { eprintln!("--payload-dir not found: {}", payload_dir.display()); std::process::exit(2); }
                    (create_sample_fat_disk(&payload_dir, &disk), "explicit --payload-dir directory (validated, links rejected, bounded)")
                }
                None => (create_sample_fat_disk_from_file(&sample_path, &disk), "single target file only; parent directory was NOT scanned or copied"),
            };
            match disk_result {
                Ok((size, files, content)) => eprintln!("[sample-loop] scratch FAT32 image {} MB ({} payload files, {} MB payload; {})", size / 1048576, files, content / 1048576, payload_note),
                Err(e) => { eprintln!("failed to build scratch FAT32 sample disk: {}", e); std::process::exit(1); }
            }
            let fname = sample_path.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_else(|| sample_path.to_string_lossy().to_string());
            let sha = match fs::read(&sample_path) { Ok(b) => sha256_hex(&b), Err(e) => { eprintln!("read sample: {}", e); std::process::exit(1); } };
            target_stem = Path::new(&fname).file_stem().and_then(|x| x.to_str()).unwrap_or(&fname).to_lowercase();
            let low = fname.to_lowercase();
            launch_commands = vec![format!("d:\\{}", low), format!("e:\\{}", low)];
            sample_info = Some((fname, sha));
            sample_disk = Some(disk);
        } else {
            let sample_cmd = args.get(i + 1).filter(|a| !a.starts_with("--")).cloned().unwrap_or_else(|| "notepad".to_string());
            let first_tok = sample_cmd.split_whitespace().next().unwrap_or(&sample_cmd);
            target_stem = Path::new(first_tok).file_stem().and_then(|x| x.to_str()).unwrap_or(first_tok).to_lowercase();
            launch_commands = vec![sample_cmd];
        }
        let info_ref = sample_info.as_ref().map(|(a, b)| (a.as_str(), b.as_str()));
        let result = run_minimal_sample_loop(&image, &accel, 4096, &work, Duration::from_secs(180), &launch_commands, &target_stem, info_ref, sample_disk.as_deref());
        if let Some(d) = &sample_disk { if env::var("OMNI_KEEP_SAMPLE_DISK").ok().as_deref() != Some("1") { let _ = fs::remove_file(d); } }
        match result {
            Ok(rep) => {
                let kb_note = match record_verified_behavior(&data_dir, &rep) { Ok(e) => { eprintln!("[knowledge] Verified Behavior recorded: {} ({} entries total)", e.key, load_kb(&data_dir).entries.len()); Some(e.key) } Err(e) => { eprintln!("[knowledge] verified behavior record failed: {}", e); None } };
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio minimal sample dynamic loop (guest {} / {} · {})", rep.guest_os, rep.guest_arch, rep.accelerator);
                    println!("  target: {} (sha256 {}) · injection: {}", if rep.sample_file.is_empty() { &rep.sample_command } else { &rep.sample_file }, if rep.sample_sha256.is_empty() { "n/a" } else { &rep.sample_sha256 }, rep.injection);
                    println!("  typed command: {}", rep.sample_command);
                    println!("  launched pid: {:?} ({}) · new processes: {} · sample windows: {}", rep.launched_pid, rep.launched_name, rep.new_processes.len(), rep.sample_windows.len());
                    if let Some(c) = &rep.capture { println!("  capture: {} {}x{} {} bytes sha256={} path={}", c.format, c.width, c.height, c.bytes, c.sha256, c.path); }
                    for e in &rep.events { println!("  [event] {}", e); }
                    if let Some(k) = &kb_note { println!("  knowledge entry: {}", k); }
                    println!("  status: {} · report: {}", rep.status, rep.report_path);
                }
                if rep.status != "captured" { std::process::exit(1); }
            }
            Err(e) => { eprintln!("guest sample loop failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--guest-action") {
        let Some(cap) = args.get(i + 1).filter(|a| !a.starts_with("--")).cloned() else { eprintln!("--guest-action requires <capability> (frida | gui-uia | render-capture)"); std::process::exit(2); };
        let json = args.iter().any(|a| a == "--json");
        let use_broker = args.iter().any(|a| a == "--broker");
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let work = data_dir.join("guest-actions");
        let mut cap_args = serde_json::Map::new();
        if let Some(v) = arg_value(&args, "--hwnd") {
            let n = if let Some(h) = v.trim().strip_prefix("0x").or_else(|| v.trim().strip_prefix("0X")) { u64::from_str_radix(h, 16).unwrap_or(0) } else { v.trim().parse::<u64>().unwrap_or(0) };
            cap_args.insert("hwnd".into(), serde_json::json!(n));
        }
        if use_broker {
            // Exercise the hardened ExecutionBroker path: strict min(action request, profile max) budget,
            // no silent clamp raising, QEMU resource args and disk limit enforcement.
            let memory_mb = arg_value(&args, "--memory-mb").and_then(|s| s.parse::<u64>().ok()).unwrap_or(4096);
            let timeout_ms = arg_value(&args, "--timeout-ms").and_then(|s| s.parse::<u64>().ok()).unwrap_or(180_000);
            let mut broker_args = cap_args.clone();
            if let Some(v) = arg_value(&args, "--vcpu").and_then(|s| s.parse::<u64>().ok()) { broker_args.insert("vcpu".into(), serde_json::json!(v)); }
            if let Some(v) = arg_value(&args, "--disk-gb").and_then(|s| s.parse::<u64>().ok()) { broker_args.insert("diskGb".into(), serde_json::json!(v)); }
            let broker_cap = match cap.as_str() {
                "render-capture" | "render.capture" | "render" => "render.capture",
                "gui-uia" | "gui.snapshot" | "uia" => "gui.snapshot",
                "frida" | "instrument" => "instrument",
                other => other,
            };
            let profile = SandboxProfile::offline_default();
            let action = ActionEnvelope {
                schema_version: 1,
                action_id: format!("cli-guest-action-{}", broker_cap),
                analysis_id: "cli-guest-action".into(),
                experiment_id: "cli".into(),
                capability: broker_cap.into(),
                tool_pack_id: None,
                target_ref: TargetRef { kind: "sample".into(), artifact_key: "cli-guest-action".into() },
                args: serde_json::Value::Object(broker_args),
                constraints: ActionConstraints { timeout_ms, max_memory_mb: memory_mb, max_output_bytes: 16 * 1024 * 1024, network: "none".into() },
                evidence_requirements: vec![],
            };
            let mut broker = ExecutionBroker::with_probe(profile, probe);
            match broker.dispatch(&action) {
                Ok(rep) => {
                    if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                    else {
                        println!("OmniRE Studio guest action via broker (strict min(action, profile)): status={} exitCode={:?} backend={:?}", rep.status, rep.exit_code, rep.capture_backend);
                        for a in &rep.artifacts { println!("  artifact: {} ({} bytes, schema {})", a.artifact_key, a.size, a.schema_ref); }
                        for w in &rep.warnings { println!("  warning: {}", w); }
                        for l in &rep.capture_limitations { println!("  limitation: {}", l); }
                    }
                }
                Err(e) => { eprintln!("guest action broker rejected/failed: {}: {}", e.code, e.message); std::process::exit(1); }
            }
            return;
        }
        let Some(image) = find_windows_guest_image() else { eprintln!("guest image not found"); std::process::exit(2); };
        match run_guest_capability(&image, &accel, 4096, &work, Duration::from_secs(180), &cap, &serde_json::Value::Object(cap_args)) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio guest action: requested={} adapter={} op={} status={}", rep.requested_capability, rep.adapter, rep.executed_op, rep.status);
                    if let Some(a) = &rep.artifact { println!("  artifact: {} ({} bytes, sha256 {})", a.path, a.size, a.sha256); }
                    for w in &rep.warnings { println!("  warning: {}", w); }
                    for l in &rep.limitations { println!("  limitation: {}", l); }
                }
            }
            Err(e) => { eprintln!("guest action failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--guest-image-probe") {
        let json = args.iter().any(|a| a == "--json");
        let explicit = args.iter().position(|a| a == "--guest-image-probe").and_then(|i| args.get(i + 1)).filter(|a| !a.starts_with("--")).map(PathBuf::from);
        let image = explicit.or_else(find_windows_guest_image);
        let Some(image) = image else { eprintln!("guest image not found (set OMNI_QEMU_IMAGE or place runtime/guest/windows/windows10-pro.qcow2)"); std::process::exit(2); };
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let work_dir = data_dir.join("guest-image-probe");
        match run_guest_image_probe(&image, &accel, 4096, &work_dir, Duration::from_secs(180)) {
            Ok(rep) => {
                let _ = fs::create_dir_all(&work_dir);
                let _ = fs::write(work_dir.join("report.json"), serde_json::to_string_pretty(&rep).unwrap_or_default());
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio Windows guest image probe (QEMU {} / guest {})", rep.accelerator, rep.guest_os);
                    for st in &rep.steps { println!("[{}] {} — {} ({} ms)", st.status, st.name, st.detail, st.duration_ms); }
                    println!("overall={} protocol={} kernel={} image={}", rep.overall, rep.protocol, rep.kernel, image.display());
                }
            }
            Err(e) => { eprintln!("GUEST IMAGE PROBE FAIL: {}", e); let rp = data_dir.join("guest-image-probe").join("report.json"); if let Ok(txt) = fs::read_to_string(&rp) { eprintln!("{}", txt); } std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--guest-runtime-faults") {
        let json = args.iter().any(|a| a == "--json");
        let explicit = args.iter().position(|a| a == "--guest-runtime-faults").and_then(|i| args.get(i + 1)).filter(|a| !a.starts_with("--")).map(PathBuf::from);
        let image = explicit.or_else(find_windows_guest_image);
        let Some(image) = image else { eprintln!("guest image not found (set OMNI_QEMU_IMAGE or pass image.qcow2)"); std::process::exit(2); };
        let agent_exe = arg_value(&args, "--agent-exe").map(PathBuf::from).or_else(|| env::var("OMNI_GUEST_AGENT_EXE").ok().map(PathBuf::from));
        let Some(agent_exe) = agent_exe else { eprintln!("--guest-runtime-faults requires --agent-exe <omni-guest-agent.exe> or OMNI_GUEST_AGENT_EXE"); std::process::exit(2); };
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let memory_mb = arg_value(&args, "--memory-mb").and_then(|s| s.parse::<u64>().ok()).unwrap_or(4096);
        let boot_timeout_s = arg_value(&args, "--boot-timeout").and_then(|s| s.parse::<u64>().ok()).unwrap_or(180);
        let work_dir = data_dir.join("guest-runtime-faults");
        match run_guest_runtime_fault_matrix(&image, &agent_exe, &work_dir, &accel, memory_mb, Duration::from_secs(boot_timeout_s)) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio WS8 COM2 fault matrix: status={} fresh_snapshot={} token_persisted={} residual_qemu={} residual_frida={}", rep.status, rep.fresh_snapshot, rep.token_persisted, rep.residual_qemu_processes, rep.residual_frida_processes);
                    for c in &rep.cases { println!("  [{}] {} ({} ms) — {}", c.status, c.name, c.duration_ms, c.detail); }
                    println!("report={}", work_dir.join("runtime-fault-matrix-report.json").display());
                }
                if rep.status != "confirmed" { std::process::exit(1); }
            }
            Err(e) => { eprintln!("GUEST RUNTIME FAULT MATRIX FAIL: {}", e); std::process::exit(1); }
        }
        return;
    }
    if args.iter().any(|a| a == "--guest-render-m2") {
        let json = args.iter().any(|a| a == "--json");
        let explicit = args.iter().position(|a| a == "--guest-render-m2").and_then(|i| args.get(i + 1)).filter(|a| !a.starts_with("--")).map(PathBuf::from);
        let image = explicit.or_else(find_windows_guest_image);
        let Some(image) = image else { eprintln!("guest image not found (set OMNI_QEMU_IMAGE or pass image.qcow2)"); std::process::exit(2); };
        let exe_dir = env::current_exe().ok().and_then(|p| p.parent().map(|d| d.to_path_buf()));
        let find_exe = |flag: &str, env_key: &str, default_name: &str| -> Option<PathBuf> {
            arg_value(&args, flag)
                .map(PathBuf::from)
                .or_else(|| env::var(env_key).ok().filter(|s| !s.trim().is_empty()).map(PathBuf::from))
                .or_else(|| exe_dir.as_ref().map(|d| d.join(default_name)))
        };
        let Some(agent_exe) = find_exe("--agent-exe", "OMNI_GUEST_AGENT_EXE", "omni-guest-agent.exe") else {
            eprintln!("--guest-render-m2 requires --agent-exe <omni-guest-agent.exe> (or OMNI_GUEST_AGENT_EXE / sibling binary)"); std::process::exit(2);
        };
        let Some(d3d11_exe) = find_exe("--d3d11-exe", "OMNI_RENDER_TEST_D3D11_EXE", "render-test-app-d3d11.exe") else {
            eprintln!("--guest-render-m2 requires --d3d11-exe <render-test-app-d3d11.exe>"); std::process::exit(2);
        };
        let Some(d2d_exe) = find_exe("--d2d-exe", "OMNI_RENDER_TEST_D2D_EXE", "render-test-app-d2d.exe") else {
            eprintln!("--guest-render-m2 requires --d2d-exe <render-test-app-d2d.exe>"); std::process::exit(2);
        };
        let Some(wgc_exe) = find_exe("--wgc-exe", "OMNI_RENDER_TEST_WGC_EXE", "render-test-app-wgc.exe") else {
            eprintln!("--guest-render-m2 requires --wgc-exe <render-test-app-wgc.exe>"); std::process::exit(2);
        };
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let memory_mb = arg_value(&args, "--memory-mb").and_then(|s| s.parse::<u64>().ok()).unwrap_or(4096);
        let boot_timeout_s = arg_value(&args, "--boot-timeout").and_then(|s| s.parse::<u64>().ok()).unwrap_or(180);
        let work_dir = data_dir.join("guest-render-m2");
        let targets = RenderM2TargetExes { d3d11: d3d11_exe, d2d: d2d_exe, wgc: wgc_exe };
        match run_guest_render_m2_acceptance(&image, &agent_exe, &targets, &work_dir, &accel, memory_mb, Duration::from_secs(boot_timeout_s)) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio M2 render acceptance (WS7 v3): status={} transport={} frames={}/{} residual_qemu={} residual_frida={}", rep.status, rep.transport, rep.total_frames_aligned, rep.total_frames_requested, rep.residual_qemu_processes, rep.residual_frida_processes);
                    println!("qpc: offsetNs={} rttNs={} skewBoundNs={} epoch={} crossEpochRejected={}", rep.qpc_handshake.mapping.guest_minus_host_offset_ns, rep.qpc_handshake.mapping.round_trip_ns, rep.qpc_handshake.mapping.skew_bound_ns, rep.qpc_handshake.mapping.guest_qpc_epoch, rep.qpc_cross_epoch_rejected);
                    for t in &rep.targets {
                        println!("  [{}] {} aligned {}/{} backend={} fallbackUsed={} levels={:?} evidence={}", t.status, t.target, t.frames_aligned, t.frames_requested, t.backend, t.fallback_used, t.correlation_levels, t.evidence_file.clone().unwrap_or_default());
                        if let Some(e) = &t.error { println!("      error: {}", e); }
                    }
                    println!("report={}", work_dir.join("m2-render-acceptance-report.json").display());
                }
                if rep.status != "confirmed" { std::process::exit(1); }
            }
            Err(e) => {
                eprintln!("GUEST RENDER M2 ACCEPTANCE FAIL: {}", e);
                let qlog = work_dir.join("qemu-render-m2.log");
                if let Ok(txt) = fs::read_to_string(&qlog) {
                    let tail: Vec<&str> = txt.lines().rev().take(8).collect();
                    if !tail.is_empty() { eprintln!("qemu log tail: {}", tail.into_iter().rev().collect::<Vec<_>>().join(" | ")); }
                }
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|a| a == "--guest-runtime-selftest") {
        let json = args.iter().any(|a| a == "--json");
        let explicit = args.iter().position(|a| a == "--guest-runtime-selftest").and_then(|i| args.get(i + 1)).filter(|a| !a.starts_with("--")).map(PathBuf::from);
        let image = explicit.or_else(find_windows_guest_image);
        let Some(image) = image else { eprintln!("guest image not found (set OMNI_QEMU_IMAGE or pass image.qcow2)"); std::process::exit(2); };
        let agent_exe = arg_value(&args, "--agent-exe").map(PathBuf::from).or_else(|| env::var("OMNI_GUEST_AGENT_EXE").ok().map(PathBuf::from));
        let Some(agent_exe) = agent_exe else { eprintln!("--guest-runtime-selftest requires --agent-exe <omni-guest-agent.exe> or OMNI_GUEST_AGENT_EXE"); std::process::exit(2); };
        let probe = probe_qemu();
        let accel = arg_value(&args, "--accel").unwrap_or_else(|| env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| if probe.whpx_acceleration.starts_with("available") || probe.whpx_acceleration == "whpx" { "whpx".into() } else { "tcg".into() }));
        let memory_mb = arg_value(&args, "--memory-mb").and_then(|s| s.parse::<u64>().ok()).unwrap_or(4096);
        let echo_bytes = arg_value(&args, "--echo-bytes").and_then(|s| s.parse::<usize>().ok()).unwrap_or(65536);
        let boot_timeout_s = arg_value(&args, "--boot-timeout").and_then(|s| s.parse::<u64>().ok()).unwrap_or(180);
        let mode = if args.iter().any(|a| a == "--virtio") { RuntimeChannelMode::VirtioSerial } else { RuntimeChannelMode::Com2 };
        let work_dir = data_dir.join("guest-runtime-selftest");
        match run_guest_runtime_selftest(&image, &agent_exe, mode, &work_dir, &accel, memory_mb, Duration::from_secs(boot_timeout_s), echo_bytes) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio WS8 runtime selftest: transport={} status={}", rep.transport, rep.status);
                    for ev in &rep.events { println!("  - {}", ev); }
                    println!("hello_protocol={} ping={} echo_bytes={} echo_mode={} echo_ok={} ({} ms) heartbeat={} shutdown={}", rep.hello_protocol_version, rep.ping_ok, rep.echo_bytes, rep.echo_mode, rep.echo_ok, rep.echo_duration_ms, rep.heartbeat_ok, rep.shutdown_ok);
                    println!("fresh_snapshot={} token_persisted={} payload_disk_entries={:?} residual_qemu={} residual_frida={}", rep.fresh_snapshot, rep.token_persisted, rep.payload_disk_entries, rep.residual_qemu_processes, rep.residual_frida_processes);
                    println!("report={}", work_dir.join("runtime-selftest-report.json").display());
                }
            }
            Err(e) => {
                eprintln!("GUEST RUNTIME SELFTEST FAIL: {}", e);
                let qlog = work_dir.join("qemu-runtime-selftest.log");
                if let Ok(txt) = fs::read_to_string(&qlog) {
                    let tail: Vec<&str> = txt.lines().rev().take(8).collect();
                    if !tail.is_empty() { eprintln!("qemu log tail: {}", tail.into_iter().rev().collect::<Vec<_>>().join(" | ")); }
                }
                std::process::exit(1);
            }
        }
        return;
    }
    if args.iter().any(|a| a == "--guest-selftest") {
        let json = args.iter().any(|a| a == "--json");
        let accel = env::var("OMNI_QEMU_ACCEL").unwrap_or_else(|_| "tcg".to_string());
        match run_linux_guest_selftest(&data_dir, &accel) {
            Ok(rep) => {
                if json { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())); }
                else {
                    println!("OmniRE Studio guest self-test (QEMU {} / guest {})", rep.accelerator, rep.guest_os);
                    for st in &rep.steps { println!("[{}] {} — {} ({} ms)", st.status, st.name, st.detail, st.duration_ms); }
                    println!("snapshot_rollback_verified={} protocol={} kernel={}", rep.snapshot_rollback_verified, rep.protocol, rep.kernel);
                    println!("GUEST SELF-TEST PASS");
                }
            }
            Err(e) => {
                eprintln!("GUEST SELF-TEST FAIL: {}", e);
                let rp = data_dir.join("guest-selftest").join("guest-selftest-report.json");
                if let Ok(txt) = fs::read_to_string(&rp) { eprintln!("{}", txt); }
                std::process::exit(1);
            }
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--analyze") {
        let Some(path) = args.get(i + 1) else { eprintln!("--analyze requires <path>"); std::process::exit(2); };
        let json = args.iter().any(|a| a == "--json");
        let catalog = match ToolCatalog::builtin() { Ok(c) => c, Err(e) => { eprintln!("tool catalog error: {}", e); std::process::exit(2); } };
        let req = AnalysisRequest { target: PathBuf::from(path), data_dir: data_dir.clone(), catalog, profile: SandboxProfile::offline_default() };
        match analyze_target(&req) {
            Ok(mut summary) => {
                if args.iter().any(|a| a == "--review") {
                    match add_model_review(&data_dir, Path::new(&summary.ir_path), None) {
                        Ok(text) => { if json { eprintln!("local model reviewer (ModelInferred): {}", text); } else { println!("local model reviewer (ModelInferred): {}", text); } }
                        Err(e) => { eprintln!("model review skipped: {}", e); std::process::exit(3); }
                    }
                    summary = refresh_summary_from_ir(summary);
                }
                if args.iter().any(|a| a == "--pipeline") {
                    match run_model_pipeline(&data_dir, Path::new(&summary.ir_path), None, |role, status, detail| { eprintln!("[{}] role={} {}", status, role, detail); }) {
                        Ok(outputs) => {
                            if json { eprintln!("role pipeline completed: {} roles, json_valid={}/{}", outputs.len(), outputs.iter().filter(|o| o.valid_json).count(), outputs.len()); }
                            else {
                                for o in &outputs { println!("=== {} ({}) validJson={} ===\n{}", o.title, o.role_id, o.valid_json, o.parsed.as_ref().map(|v| serde_json::to_string_pretty(v).unwrap_or_else(|_| o.raw.clone())).unwrap_or_else(|| o.raw.clone())); }
                            }
                        }
                        Err(e) => { eprintln!("model pipeline skipped: {}", e); std::process::exit(3); }
                    }
                    summary = refresh_summary_from_ir(summary);
                }
                if args.iter().any(|a| a == "--testgen") {
                    match run_static_test_suite(&data_dir, Path::new(&summary.ir_path)) {
                        Ok(rep) => { if json { eprintln!("static test suite: overall={} passed={} failed={} skipped={} artifact={}", rep.overall, rep.passed, rep.failed, rep.skipped, rep.run_artifact); } else { println!("static test suite: overall={} passed={} failed={} skipped={}", rep.overall, rep.passed, rep.failed, rep.skipped); } }
                        Err(e) => { eprintln!("static test suite failed: {}", e); std::process::exit(1); }
                    }
                    summary = refresh_summary_from_ir(summary);
                }
                if let Ok(txt) = fs::read_to_string(&summary.ir_path) { if let Ok(ir) = serde_json::from_str::<AnalysisIR>(&txt) { let _ = record_ir(&data_dir, &ir); } }
                let mut case_run: Option<CaseRunResult> = None;
                if let Some(case_arg) = arg_value(&args, "--case-dir") {
                    let opts = case_run_options_from_args(&args);
                    match add_analysis_run_to_case(Path::new(&case_arg), Path::new(&summary.ir_path), &opts) {
                        Ok(res) => case_run = Some(res),
                        Err(e) => { eprintln!("CASE RUN FAIL: {}", e); std::process::exit(1); }
                    }
                }
                if json {
                    let mut value = serde_json::to_value(&summary).unwrap_or_else(|_| serde_json::json!({}));
                    if let Some(cr) = &case_run {
                        if let Some(obj) = value.as_object_mut() {
                            obj.insert("caseRun".into(), serde_json::to_value(cr).unwrap_or(serde_json::Value::Null));
                        }
                    }
                    println!("{}", serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into()));
                } else {
                    println!("OmniRE Studio static analysis complete");
                    println!("  analysisId: {}", summary.analysis_id);
                    println!("  target: {}", summary.target);
                    println!("  format: {} size: {} files: {}", summary.format, summary.size, summary.files);
                    println!("  claims: {} evidence: {} unknowns: {}", summary.claims, summary.evidence, summary.unknowns);
                    println!("  dynamic_executed: {} (execution level {})", summary.dynamic_executed, summary.execution_level);
                    println!("  IR: {}", summary.ir_path);
                    println!("  report: {}", summary.report_path);
                    if let Some(cr) = &case_run {
                        println!("  case run: {} (case {})", cr.run_id, cr.case_id);
                        println!("  case manifest: {}", cr.manifest_path);
                        println!("  portable report: {}", cr.portable_report_path);
                        if let Some(sf) = &cr.single_file_report_path {
                            println!("  single-file report: {} ({} bytes / budget {} bytes, degraded thumbnails {})", sf, cr.single_file_bytes.unwrap_or(0), cr.single_file_budget_bytes.unwrap_or(0), cr.single_file_degraded_thumbnails.unwrap_or(0));
                        }
                    }
                }
            }
            Err(e) => { eprintln!("analysis failed: {}", e); std::process::exit(1); }
        }
        return;
    }
    let _ = Duration::from_secs(0);
    if let Err(e) = run_gui(data_dir) { eprintln!("GUI failed to start: {}", e); std::process::exit(1); }
}

#[cfg(test)]
mod host_exec_cli_guard_tests {
    use super::unsafe_host_exec_requested;

    #[test]
    fn host_local_commands_require_explicit_opt_in_flag() {
        let plain = vec!["--behavior-diff".to_string(), "--target".to_string(), "x.exe".to_string()];
        assert!(!unsafe_host_exec_requested(&plain));
        let opt_in = vec!["--behavior-diff".to_string(), "--allow-unsafe-host-exec".to_string()];
        assert!(unsafe_host_exec_requested(&opt_in));
    }
}

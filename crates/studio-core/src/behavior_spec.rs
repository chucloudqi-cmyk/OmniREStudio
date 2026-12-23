//! WS4 behavior specification: evidence-bound BehaviorSpecV2, clean-room guard and
//! clean-room Rust/Python reimplementation skeleton generators.
//!
//! The behavior spec is derived only from observed runtime evidence (process I/O, file
//! snapshots, and the same schema supports API/registry/window/render evidence channels).
//! It never contains decompiled function bodies, and generated code is checked by
//! `clean-room-guard/1` before any differential run may claim a verified verdict.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use crate::util::{make_id, now_iso, sha256_hex};

pub const BEHAVIOR_SPEC_SCHEMA_VERSION: u32 = 2;
pub const BEHAVIOR_SPEC_KIND: &str = "behavior-spec";
pub const BEHAVIOR_EVIDENCE_SCHEMA_VERSION: u32 = 1;
pub const BEHAVIOR_EVIDENCE_KIND: &str = "behavior-evidence";
pub const CLEAN_ROOM_GUARD_VERSION: &str = "clean-room-guard/1";
pub const CLEAN_ROOM_SOURCE_POLICY: &str = "observed-behavior-only";
pub const DEFAULT_DIFF_THRESHOLD: f64 = 1.0;

pub const ALLOWED_EVIDENCE_CHANNELS: [&str; 7] = [
    "process-io", "api-sequence", "file-event", "registry-event", "window-event", "render-event", "binary-identity",
];
pub const RUNTIME_EVIDENCE_CHANNELS: [&str; 6] = [
    "process-io", "api-sequence", "file-event", "registry-event", "window-event", "render-event",
];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TargetInfo {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ObservedFile {
    pub path: String,
    pub exists: bool,
    pub bytes: usize,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ObservedStep {
    pub argv: Vec<String>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub files: Vec<ObservedFile>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ObservedCase {
    pub id: String,
    pub description: String,
    pub critical: bool,
    pub steps: Vec<ObservedStep>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorEvidenceRecord {
    pub id: String,
    pub channel: String,
    pub source: String,
    pub sha256: String,
    pub captured_at: String,
    pub trust_domain: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    pub payload: serde_json::Value,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorEvidenceDoc {
    pub schema_version: u32,
    pub kind: String,
    pub generated_at: String,
    pub target: TargetInfo,
    pub cases: Vec<ObservedCase>,
    pub evidence_records: Vec<BehaviorEvidenceRecord>,
}

/// One benign differential probe case: a fresh work directory and an ordered list of argv steps.
#[derive(Clone, Debug)]
pub struct ProbeCase {
    pub id: String,
    pub description: String,
    pub critical: bool,
    pub steps: Vec<Vec<String>>,
}

fn step(args: &[&str]) -> Vec<String> { args.iter().map(|s| s.to_string()).collect() }

/// Built-in probe cases for `examples/behavior-test-app` (self-authored benign ledger CLI).
pub fn default_probe_cases() -> Vec<ProbeCase> {
    let case = |id: &str, description: &str, critical: bool, steps: Vec<Vec<String>>| ProbeCase {
        id: id.into(), description: description.into(), critical, steps,
    };
    vec![
        case("empty_dump", "Empty work directory: dump/sum/get must not create ledger.txt", true, vec![
            step(&["dump"]), step(&["sum"]), step(&["get", "missing"]),
        ]),
        case("init_and_put", "init creates an empty ledger, put/get/dump/sum observe it", true, vec![
            step(&["init"]), step(&["put", "alpha", "5"]), step(&["get", "alpha"]), step(&["dump"]), step(&["sum"]),
        ]),
        case("add_existing_and_new", "add updates an existing key and creates a new key with old=0", true, vec![
            step(&["put", "alpha", "5"]), step(&["add", "alpha", "3"]), step(&["add", "beta", "-2"]), step(&["dump"]), step(&["sum"]), step(&["get", "beta"]),
        ]),
        case("put_overwrite_and_del", "put overwrites a key and del reports 1 only when a key was removed", true, vec![
            step(&["put", "x", "10"]), step(&["put", "y", "20"]), step(&["put", "x", "7"]), step(&["del", "y"]), step(&["del", "y"]), step(&["del", "missing"]), step(&["dump"]), step(&["sum"]),
        ]),
        case("negative_and_sorted_keys", "Negative values and lexicographically sorted dump lines", true, vec![
            step(&["put", "zeta", "-4"]), step(&["put", "alpha", "9"]), step(&["put", "mid", "0"]), step(&["dump"]),
        ]),
        case("get_missing_then_add", "get reports MISSING before add; del of the last key leaves an empty ledger file", true, vec![
            step(&["get", "k"]), step(&["add", "k", "4"]), step(&["get", "k"]), step(&["del", "k"]), step(&["get", "k"]),
        ]),
        case("invalid_unknown_command", "Unknown command exits 2 with an ERR line on stderr and does not create files", true, vec![
            step(&["bogus"]),
        ]),
        case("invalid_put_args", "put with too few arguments exits 2 without creating files", true, vec![
            step(&["put", "onlykey"]),
        ]),
        case("invalid_add_value", "add with a non-integer delta exits 2 without creating files", true, vec![
            step(&["add", "k", "abc"]),
        ]),
        case("complex_sequence", "Mixed init/add/put/del sequence preserves sorted ledger and sum", true, vec![
            step(&["init"]), step(&["add", "a", "2"]), step(&["add", "b", "5"]), step(&["put", "a", "10"]), step(&["del", "b"]), step(&["add", "c", "-3"]), step(&["dump"]), step(&["sum"]),
        ]),
    ]
}

#[derive(Clone, Debug)]
pub struct StepRun {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub files: Vec<ObservedFile>,
}

fn snapshot_dir(root: &Path) -> Result<Vec<ObservedFile>, String> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) { Ok(e) => e, Err(_) => continue };
        for ent in entries.flatten() {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_dir() { stack.push(p); continue; }
            if !ft.is_file() { continue; }
            let rel = p.strip_prefix(root).map_err(|e| e.to_string())?.to_string_lossy().replace('\\', "/");
            let bytes = fs::read(&p).map_err(|e| format!("read snapshot {}: {}", rel, e))?;
            let text = if bytes.len() <= 8192 { String::from_utf8(bytes.clone()).ok() } else { None };
            out.push(ObservedFile { path: rel, exists: true, bytes: bytes.len(), sha256: sha256_hex(&bytes), text });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Execute one target/candidate step against an isolated work directory and snapshot files.
/// Uses the default bounded host-exec timeout (15 s, override via `OMNI_HOST_EXEC_TIMEOUT_MS`).
pub fn execute_step(program: &Path, prefix_args: &[String], work_dir: &Path, argv: &[String]) -> Result<StepRun, String> {
    execute_step_with_timeout(program, prefix_args, work_dir, argv, crate::host_exec::default_host_exec_timeout())
}

/// Execute one host-local step with a hard timeout + Windows Job Object (`KILL_ON_JOB_CLOSE`).
/// `cmd.output()` is never called directly: a hung/timeout child is killed and reaped.
pub fn execute_step_with_timeout(program: &Path, prefix_args: &[String], work_dir: &Path, argv: &[String], timeout: Duration) -> Result<StepRun, String> {
    fs::create_dir_all(work_dir).map_err(|e| format!("create work dir {}: {}", work_dir.display(), e))?;
    let mut cmd = Command::new(program);
    cmd.args(prefix_args).arg("--work-dir").arg(work_dir).args(argv).current_dir(work_dir);
    let out = crate::host_exec::run_command_with_timeout(cmd, timeout)
        .map_err(|e| format!("execute {}: {}", program.display(), e))?;
    let files = snapshot_dir(work_dir)?;
    Ok(StepRun {
        exit_code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        files,
    })
}

/// Canonical display path without the Windows `\\?\` extended-length prefix.
pub fn canonical_display(path: &Path) -> String {
    let p = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn evidence_record(id: &str, channel: &str, source: &str, payload: &serde_json::Value, captured_at: &str, summary: &str) -> BehaviorEvidenceRecord {
    let canonical = serde_json::to_string(payload).unwrap_or_default();
    BehaviorEvidenceRecord {
        id: id.to_string(), channel: channel.to_string(), source: source.to_string(),
        sha256: sha256_hex(canonical.as_bytes()), captured_at: captured_at.to_string(),
        trust_domain: "host-observed".into(), summary: summary.to_string(), anchor: None,
        payload: payload.clone(),
    }
}

/// Execute the benign target over all probe cases in isolated directories and capture real
/// process-io + file-event evidence records with content hashes.
pub fn capture_behavior_evidence(target: &Path, cases: &[ProbeCase], work_root: &Path) -> Result<BehaviorEvidenceDoc, String> {
    if !target.is_file() { return Err(format!("behavior target not found: {}", target.display())); }
    let bytes = fs::read(target).map_err(|e| format!("read target {}: {}", target.display(), e))?;
    let target_info = TargetInfo {
        path: canonical_display(target),
        sha256: sha256_hex(&bytes), size: bytes.len() as u64,
    };
    let now = now_iso();
    let mut records: Vec<BehaviorEvidenceRecord> = Vec::new();
    let binary_payload = serde_json::json!({"path": target_info.path, "sha256": target_info.sha256, "size": target_info.size});
    records.push(evidence_record(&make_id("ev", &format!("ws4|{}|binary-identity", target_info.sha256)), "binary-identity", "behavior-evidence.json#binary-identity", &binary_payload, &now, "Benign target binary identity (SHA-256, size)"));
    let mut captured_cases: Vec<ObservedCase> = Vec::new();
    for case in cases {
        let case_dir = work_root.join("evidence").join(&case.id);
        let _ = fs::remove_dir_all(&case_dir);
        fs::create_dir_all(&case_dir).map_err(|e| format!("create evidence work dir: {}", e))?;
        let mut steps: Vec<ObservedStep> = Vec::new();
        let mut proc_steps: Vec<serde_json::Value> = Vec::new();
        let mut file_steps: Vec<serde_json::Value> = Vec::new();
        for argv in &case.steps {
            let r = execute_step(target, &[], &case_dir, argv)?;
            proc_steps.push(serde_json::json!({"argv": argv, "exitCode": r.exit_code, "stdout": r.stdout, "stderr": r.stderr}));
            file_steps.push(serde_json::json!({"argv": argv, "files": r.files}));
            steps.push(ObservedStep { argv: argv.clone(), exit_code: r.exit_code, stdout: r.stdout, stderr: r.stderr, files: r.files });
        }
        let proc_payload = serde_json::json!({"caseId": case.id, "steps": proc_steps});
        let file_payload = serde_json::json!({"caseId": case.id, "steps": file_steps});
        let proc_id = make_id("ev", &format!("ws4|{}|{}|process-io", target_info.sha256, case.id));
        let file_id = make_id("ev", &format!("ws4|{}|{}|file-event", target_info.sha256, case.id));
        records.push(evidence_record(&proc_id, "process-io", &format!("behavior-evidence.json#cases/{}/process-io", case.id), &proc_payload, &now, &format!("Observed stdout/stderr/exit codes for case '{}' ({} steps)", case.id, case.steps.len())));
        records.push(evidence_record(&file_id, "file-event", &format!("behavior-evidence.json#cases/{}/file-event", case.id), &file_payload, &now, &format!("Observed work-directory file snapshots for case '{}'", case.id)));
        captured_cases.push(ObservedCase { id: case.id.clone(), description: case.description.clone(), critical: case.critical, steps });
    }
    Ok(BehaviorEvidenceDoc { schema_version: BEHAVIOR_EVIDENCE_SCHEMA_VERSION, kind: BEHAVIOR_EVIDENCE_KIND.into(), generated_at: now, target: target_info, cases: captured_cases, evidence_records: records })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorEvidenceRef {
    pub id: String,
    pub channel: String,
    pub source: String,
    pub sha256: String,
    pub captured_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_domain: Option<String>,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorState {
    pub id: String,
    pub name: String,
    pub description: String,
    pub evidence_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorTransition {
    pub id: String,
    pub from: String,
    pub to: String,
    pub trigger: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<String>,
    pub evidence_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IoOperation {
    pub name: String,
    pub argv_pattern: Vec<String>,
    pub exit_code: i32,
    pub stdout_template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr_template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_effect: Option<String>,
    #[serde(default)]
    pub critical: bool,
    pub evidence_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FileArtifactSpec {
    pub path: String,
    pub format: String,
    pub observed_behaviors: Vec<String>,
    pub evidence_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct IoContract {
    pub operations: Vec<IoOperation>,
    pub file_artifacts: Vec<FileArtifactSpec>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SpecStepCase {
    pub argv: Vec<String>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expected_files: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorCaseSpec {
    pub id: String,
    pub description: String,
    pub critical: bool,
    pub evidence_id: String,
    pub file_evidence_id: String,
    pub steps: Vec<SpecStepCase>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CleanRoomCheck {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CleanRoomSpec {
    pub guard_version: String,
    pub source_policy: String,
    pub decompiled_body_pasted: bool,
    pub generated_from_evidence_only: bool,
    pub checks: Vec<CleanRoomCheck>,
    pub passed: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CleanRoomReport {
    pub guard_version: String,
    pub passed: bool,
    pub checks: Vec<CleanRoomCheck>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DifferentialSummary {
    pub cases: usize,
    pub passed: usize,
    pub failed: usize,
    pub threshold: f64,
    pub critical_mismatches: usize,
    pub candidate_kinds: Vec<String>,
    pub status: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorSpecV2 {
    pub schema_version: u32,
    pub spec_id: String,
    pub kind: String,
    pub status: String,
    pub generated_at: String,
    pub target: TargetInfo,
    pub sample_sha256: String,
    pub evidence_refs: Vec<BehaviorEvidenceRef>,
    pub states: Vec<BehaviorState>,
    pub transitions: Vec<BehaviorTransition>,
    pub io_contract: IoContract,
    pub behavior_cases: Vec<BehaviorCaseSpec>,
    pub clean_room: CleanRoomSpec,
    pub differential: DifferentialSummary,
    pub limitations: Vec<String>,
}

fn proc_evidence_id(target_sha: &str, case_id: &str) -> String {
    make_id("ev", &format!("ws4|{}|{}|process-io", target_sha, case_id))
}

fn file_evidence_id(target_sha: &str, case_id: &str) -> String {
    make_id("ev", &format!("ws4|{}|{}|file-event", target_sha, case_id))
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn valid_key_local(k: &str) -> bool {
    !k.is_empty() && k.len() <= 32 && k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn parse_int_local(s: &str) -> Option<i64> {
    s.parse::<i64>().ok().filter(|v| (-9999..=9999).contains(v))
}

fn push_unique(list: &mut Vec<String>, id: &str) {
    if !list.iter().any(|x| x == id) { list.push(id.to_string()); }
}

fn state_from_files(files: &[ObservedFile]) -> &'static str {
    match files.iter().find(|f| f.path == "ledger.txt") {
        None => "uninitialized",
        Some(f) => {
            let entries = match f.text.as_deref() {
                Some(t) => t.lines().filter(|l| !l.trim().is_empty()).count(),
                None => if f.bytes == 0 { 0 } else { 1 },
            };
            if entries == 0 { "empty" } else { "populated" }
        }
    }
}

fn trigger_from_step(argv: &[String], exit_code: i32) -> String {
    if exit_code != 0 { return "error".into(); }
    match argv.first().map(|s| s.as_str()).unwrap_or("") {
        "init" | "put" | "add" | "get" | "del" | "sum" | "dump" => argv[0].clone(),
        _ => "error".into(),
    }
}

fn validate_success_step(op: &str, argv: &[String], step: &ObservedStep) -> Result<(), String> {
    if !step.stderr.is_empty() { return Err(format!("unexpected stderr on successful step {:?}: {:?}", argv, step.stderr)); }
    match op {
        "init" => {
            if argv.len() != 1 || step.stdout != "OK init\n" { return Err(format!("init contract mismatch for {:?}: {:?}", argv, step.stdout)); }
        }
        "put" => {
            if argv.len() != 3 || !valid_key_local(&argv[1]) || parse_int_local(&argv[2]).is_none() { return Err(format!("put argv contract mismatch: {:?}", argv)); }
            let expected = format!("OK put {} {}\n", argv[1], argv[2]);
            if step.stdout != expected { return Err(format!("put stdout mismatch: expected {:?}, got {:?}", expected, step.stdout)); }
        }
        "add" => {
            if argv.len() != 3 || !valid_key_local(&argv[1]) { return Err(format!("add argv contract mismatch: {:?}", argv)); }
            let Some(delta) = parse_int_local(&argv[2]) else { return Err(format!("add delta not an integer: {:?}", argv)); };
            let line = step.stdout.strip_suffix('\n').unwrap_or(&step.stdout);
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() != 5 || toks[0] != "OK" || toks[1] != "add" || toks[2] != argv[1] { return Err(format!("add stdout template mismatch: {:?}", step.stdout)); }
            let (Some(old), Some(new)) = (toks[3].parse::<i64>().ok(), toks[4].parse::<i64>().ok()) else { return Err(format!("add stdout numbers unparseable: {:?}", step.stdout)); };
            if new != old + delta { return Err(format!("add arithmetic mismatch: old={} delta={} new={}", old, delta, new)); }
        }
        "get" => {
            if argv.len() != 2 || !valid_key_local(&argv[1]) { return Err(format!("get argv contract mismatch: {:?}", argv)); }
            let prefix_value = format!("VALUE {} ", argv[1]);
            let prefix_missing = format!("MISSING {}\n", argv[1]);
            let ok = step.stdout == prefix_missing || (step.stdout.starts_with(&prefix_value) && step.stdout.ends_with('\n') && step.stdout[prefix_value.len()..step.stdout.len() - 1].parse::<i64>().is_ok());
            if !ok { return Err(format!("get stdout template mismatch for {:?}: {:?}", argv, step.stdout)); }
        }
        "del" => {
            if argv.len() != 2 || !valid_key_local(&argv[1]) { return Err(format!("del argv contract mismatch: {:?}", argv)); }
            let ok = step.stdout == format!("OK del {} 0\n", argv[1]) || step.stdout == format!("OK del {} 1\n", argv[1]);
            if !ok { return Err(format!("del stdout template mismatch: {:?}", step.stdout)); }
        }
        "sum" => {
            if argv.len() != 1 { return Err(format!("sum argv contract mismatch: {:?}", argv)); }
            let line = step.stdout.strip_suffix('\n').unwrap_or(&step.stdout);
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() != 2 || toks[0] != "SUM" || toks[1].parse::<i64>().is_err() { return Err(format!("sum stdout template mismatch: {:?}", step.stdout)); }
        }
        "dump" => {
            if argv.len() != 1 { return Err(format!("dump argv contract mismatch: {:?}", argv)); }
            if step.stdout == "EMPTY\n" { return Ok(()); }
            if !step.stdout.ends_with('\n') { return Err(format!("dump stdout must end with newline: {:?}", step.stdout)); }
            let mut prev: Option<String> = None;
            for line in step.stdout.lines() {
                let Some((k, v)) = line.split_once('=') else { return Err(format!("dump line missing '=': {:?}", line)); };
                if !valid_key_local(k) || v.parse::<i64>().is_err() { return Err(format!("dump line invalid key/value: {:?}", line)); }
                if let Some(pr) = &prev { if k <= pr.as_str() { return Err(format!("dump lines not strictly sorted: {:?} after {:?}", k, pr)); } }
                prev = Some(k.to_string());
            }
        }
        other => return Err(format!("unsupported observed command '{}'", other)),
    }
    Ok(())
}

fn evidence_ref_from_record(rec: &BehaviorEvidenceRecord) -> BehaviorEvidenceRef {
    BehaviorEvidenceRef {
        id: rec.id.clone(), channel: rec.channel.clone(), source: rec.source.clone(), sha256: rec.sha256.clone(),
        captured_at: rec.captured_at.clone(), trust_domain: Some(rec.trust_domain.clone()), summary: rec.summary.clone(), anchor: rec.anchor.clone(),
    }
}

/// Build a BehaviorSpecV2 deterministically from captured runtime evidence. Every state,
/// transition, operation and case is bound to existing evidence record IDs.
pub fn build_behavior_spec(evidence: &BehaviorEvidenceDoc, threshold: f64) -> Result<BehaviorSpecV2, String> {
    if evidence.schema_version != BEHAVIOR_EVIDENCE_SCHEMA_VERSION || evidence.kind != BEHAVIOR_EVIDENCE_KIND {
        return Err("unsupported behavior evidence document (expected schemaVersion=1, kind=behavior-evidence)".into());
    }
    if evidence.cases.is_empty() { return Err("behavior evidence has no cases".into()); }
    if !is_sha256_hex(&evidence.target.sha256) { return Err(format!("invalid target sha256 '{}'", evidence.target.sha256)); }
    if !(0.0..=1.0).contains(&threshold) { return Err(format!("threshold {} outside [0,1]", threshold)); }
    if evidence.evidence_records.is_empty() { return Err("behavior evidence has no evidenceRecords".into()); }

    let mut evidence_refs: Vec<BehaviorEvidenceRef> = Vec::new();
    for rec in &evidence.evidence_records {
        if !ALLOWED_EVIDENCE_CHANNELS.contains(&rec.channel.as_str()) { return Err(format!("unsupported evidence channel '{}'", rec.channel)); }
        if !is_sha256_hex(&rec.sha256) { return Err(format!("evidence record {} has invalid sha256", rec.id)); }
        evidence_refs.push(evidence_ref_from_record(rec));
    }

    let target_sha = evidence.target.sha256.clone();
    let mut state_evidence: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut transition_map: BTreeMap<String, (String, String, String, Vec<String>)> = BTreeMap::new();
    let mut op_evidence: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut error_evidence: Vec<String> = Vec::new();
    let mut behavior_cases: Vec<BehaviorCaseSpec> = Vec::new();
    let mut all_file_evidence: Vec<String> = Vec::new();

    for case in &evidence.cases {
        let pid = proc_evidence_id(&target_sha, &case.id);
        let fid = file_evidence_id(&target_sha, &case.id);
        push_unique(&mut all_file_evidence, &fid);
        let mut prev_state = "uninitialized".to_string();
        let mut spec_steps: Vec<SpecStepCase> = Vec::new();
        for step in &case.steps {
            let after = state_from_files(&step.files);
            let st_ev = state_evidence.entry(after.to_string()).or_default();
            push_unique(st_ev, &pid);
            push_unique(st_ev, &fid);
            let trigger = trigger_from_step(&step.argv, step.exit_code);
            let key = format!("{}|{}|{}", prev_state, after, trigger);
            let entry = transition_map.entry(key).or_insert_with(|| (prev_state.clone(), after.to_string(), trigger.clone(), Vec::new()));
            push_unique(&mut entry.3, &pid);
            push_unique(&mut entry.3, &fid);
            if step.exit_code == 0 {
                let op = step.argv.first().map(|s| s.as_str()).unwrap_or("");
                validate_success_step(op, &step.argv, step)?;
                let oe = op_evidence.entry(op.to_string()).or_default();
                push_unique(oe, &pid);
                push_unique(oe, &fid);
            } else {
                if step.exit_code != 2 || !step.stdout.is_empty() || !step.stderr.starts_with("ERR ") || !step.stderr.ends_with('\n') {
                    return Err(format!("unexpected error contract in case {} step {:?}: exit={} stdout={:?} stderr={:?}", case.id, step.argv, step.exit_code, step.stdout, step.stderr));
                }
                push_unique(&mut error_evidence, &pid);
                push_unique(&mut error_evidence, &fid);
            }
            let mut expected_files: BTreeMap<String, String> = BTreeMap::new();
            for f in &step.files { expected_files.insert(f.path.clone(), f.sha256.clone()); }
            spec_steps.push(SpecStepCase { argv: step.argv.clone(), exit_code: step.exit_code, stdout: step.stdout.clone(), stderr: step.stderr.clone(), expected_files });
            prev_state = after.to_string();
        }
        behavior_cases.push(BehaviorCaseSpec { id: case.id.clone(), description: case.description.clone(), critical: case.critical, evidence_id: pid, file_evidence_id: fid, steps: spec_steps });
    }

    let state_defs: [(&str, &str, &str); 3] = [
        ("uninitialized", "Uninitialized", "No ledger.txt exists in the work directory; read commands treat the ledger as empty and do not create the file."),
        ("empty", "Initialized empty", "ledger.txt exists with zero key=value entries (after init or after deleting the last key)."),
        ("populated", "Populated", "ledger.txt exists with one or more key=value entries sorted ascending by key."),
    ];
    let mut states: Vec<BehaviorState> = Vec::new();
    for (id, name, desc) in state_defs {
        if let Some(ev) = state_evidence.get(id) {
            states.push(BehaviorState { id: id.into(), name: name.into(), description: desc.into(), evidence_ids: ev.clone() });
        }
    }
    if states.is_empty() { return Err("no ledger states observed in evidence".into()); }

    // Guarantee every transition endpoint has a state entry bound to the same real evidence.
    for (from, to, _, ev_ids) in transition_map.values() {
        for st in [from.as_str(), to.as_str()] {
            if !state_evidence.contains_key(st) {
                let entry = state_evidence.entry(st.to_string()).or_default();
                for id in ev_ids { push_unique(entry, id); }
            }
        }
    }
    let mut transitions: Vec<BehaviorTransition> = Vec::new();
    for (key, (from, to, trigger, evidence_ids)) in transition_map {
        transitions.push(BehaviorTransition {
            id: format!("tr_{}_{}_{}", from, to, trigger), from, to, trigger: trigger.clone(),
            guard: if trigger == "error" { Some("exitCode != 0; ledger unchanged".into()) } else { None },
            evidence_ids,
        });
        let _ = key;
    }

    let mut operations: Vec<IoOperation> = Vec::new();
    struct OpDef { name: &'static str, pattern: &'static [&'static str], stdout: &'static str, effect: &'static str }
    let op_defs: [OpDef; 7] = [
        OpDef { name: "init", pattern: &["init"], stdout: "OK init", effect: "create-or-truncate ledger.txt to empty" },
        OpDef { name: "put", pattern: &["put", "<key>", "<int>"], stdout: "OK put <key> <value>", effect: "set key=value and rewrite ledger.txt sorted ascending" },
        OpDef { name: "add", pattern: &["add", "<key>", "<int>"], stdout: "OK add <key> <old> <new>", effect: "set key=old+delta (default old=0) and rewrite ledger.txt sorted ascending" },
        OpDef { name: "get", pattern: &["get", "<key>"], stdout: "VALUE <key> <value> | MISSING <key>", effect: "read-only" },
        OpDef { name: "del", pattern: &["del", "<key>"], stdout: "OK del <key> <removed 0|1>", effect: "remove key and rewrite sorted ledger.txt if removed; otherwise no file mutation" },
        OpDef { name: "sum", pattern: &["sum"], stdout: "SUM <total>", effect: "read-only" },
        OpDef { name: "dump", pattern: &["dump"], stdout: "<key>=<value> lines sorted ascending | EMPTY", effect: "read-only" },
    ];
    for def in op_defs {
        if let Some(ev) = op_evidence.get(def.name) {
            operations.push(IoOperation {
                name: def.name.into(), argv_pattern: def.pattern.iter().map(|s| s.to_string()).collect(), exit_code: 0,
                stdout_template: def.stdout.into(), stderr_template: None,
                file_effect: Some(def.effect.into()), critical: true, evidence_ids: ev.clone(),
            });
        }
    }
    if !error_evidence.is_empty() {
        operations.push(IoOperation {
            name: "error".into(), argv_pattern: vec!["<unknown|invalid>".into()], exit_code: 2,
            stdout_template: String::new(), stderr_template: Some("ERR <reason>".into()),
            file_effect: Some("none (no ledger mutation on error)".into()), critical: true, evidence_ids: error_evidence,
        });
    }
    if operations.is_empty() { return Err("no operations observed in evidence".into()); }

    let file_artifacts = vec![FileArtifactSpec {
        path: "ledger.txt".into(),
        format: "UTF-8 lines of key=value, sorted ascending by key; empty file for an empty initialized ledger; absent file means uninitialized".into(),
        observed_behaviors: vec![
            "create-or-truncate-empty on init".into(),
            "rewrite-sorted on put/add/del".into(),
            "absent file is treated as empty by get/sum/dump and is not created by read-only commands".into(),
            "deleting the last key rewrites ledger.txt as an empty file".into(),
        ],
        evidence_ids: all_file_evidence,
    }];

    let spec_id = make_id("bspec", &format!("{}|v2|{}", target_sha, behavior_cases.len()));
    let initial_clean = CleanRoomSpec {
        guard_version: CLEAN_ROOM_GUARD_VERSION.into(), source_policy: CLEAN_ROOM_SOURCE_POLICY.into(),
        decompiled_body_pasted: false, generated_from_evidence_only: true,
        checks: vec![CleanRoomCheck { name: "evidence.bindings".into(), passed: true, detail: "pending full clean-room guard pass".into() }], passed: false,
    };
    let mut spec = BehaviorSpecV2 {
        schema_version: BEHAVIOR_SPEC_SCHEMA_VERSION, spec_id, kind: BEHAVIOR_SPEC_KIND.into(), status: "partial".into(),
        generated_at: now_iso(), target: evidence.target.clone(), sample_sha256: target_sha,
        evidence_refs, states, transitions,
        io_contract: IoContract { operations, file_artifacts },
        behavior_cases, clean_room: initial_clean,
        differential: DifferentialSummary {
            cases: evidence.cases.len(), passed: 0, failed: 0, threshold, critical_mismatches: 0,
            candidate_kinds: vec!["rust".into(), "python".into()], status: "partial".into(),
        },
        limitations: vec![
            "BehaviorSpecV2 is derived exclusively from observed runtime evidence records (process I/O and file snapshots); no decompiled function bodies or original target source are used.".into(),
            "Differential verification compares only the declared probe case suite; it does not prove behavioral equivalence for arbitrary inputs or hidden OS side channels.".into(),
            "Clean-room Rust/Python skeletons cover the observed ledger CLI contract; general third-party targets require manually authored behavior specs and probe cases.".into(),
            "The schema and binding validator support api-sequence/registry-event/window-event/render-event evidence channels, but this benign CLI run only produces process-io, file-event and binary-identity records.".into(),
        ],
    };
    let guard = run_clean_room_guard(&spec, evidence, &[], &[]);
    apply_clean_room_report(&mut spec, &guard);
    if !guard.passed {
        let failed: Vec<String> = guard.checks.iter().filter(|c| !c.passed).map(|c| format!("{}: {}", c.name, c.detail)).collect();
        return Err(format!("clean-room guard failed while building behavior spec: {}", failed.join("; ")));
    }
    validate_behavior_spec(&spec, Some(evidence))?;
    Ok(spec)
}

pub fn apply_clean_room_report(spec: &mut BehaviorSpecV2, report: &CleanRoomReport) {
    spec.clean_room = CleanRoomSpec {
        guard_version: report.guard_version.clone(), source_policy: CLEAN_ROOM_SOURCE_POLICY.into(),
        decompiled_body_pasted: false, generated_from_evidence_only: true,
        checks: report.checks.clone(), passed: report.passed,
    };
}

/// Verify that every evidence reference resolves to a real evidence record and that its
/// canonical payload hash matches. Returns the number of verified references.
pub fn verify_evidence_bindings(spec: &BehaviorSpecV2, evidence: &BehaviorEvidenceDoc) -> Result<usize, String> {
    let mut verified = 0usize;
    let mut ref_ids: BTreeSet<&str> = BTreeSet::new();
    for r in &spec.evidence_refs {
        if !ref_ids.insert(r.id.as_str()) { return Err(format!("duplicate evidence ref id {}", r.id)); }
        let Some(rec) = evidence.evidence_records.iter().find(|x| x.id == r.id) else { return Err(format!("evidence ref {} has no backing evidence record", r.id)); };
        if rec.channel != r.channel { return Err(format!("evidence ref {} channel mismatch (spec={}, record={})", r.id, r.channel, rec.channel)); }
        if rec.source != r.source { return Err(format!("evidence ref {} source mismatch", r.id)); }
        let canonical = serde_json::to_string(&rec.payload).map_err(|e| e.to_string())?;
        let actual = sha256_hex(canonical.as_bytes());
        if actual != rec.sha256 || actual != r.sha256 { return Err(format!("evidence ref {} payload hash mismatch (expected {}, actual {})", r.id, r.sha256, actual)); }
        verified += 1;
    }
    let ids: BTreeSet<&str> = ref_ids;
    let check_ids = |label: &str, list: &[String]| -> Result<(), String> {
        if list.is_empty() { return Err(format!("{} has no evidenceIds", label)); }
        for id in list { if !ids.contains(id.as_str()) { return Err(format!("{} cites unresolved evidence id {}", label, id)); } }
        Ok(())
    };
    for s in &spec.states { check_ids(&format!("state {}", s.id), &s.evidence_ids)?; }
    for t in &spec.transitions { check_ids(&format!("transition {}", t.id), &t.evidence_ids)?; }
    for o in &spec.io_contract.operations { check_ids(&format!("operation {}", o.name), &o.evidence_ids)?; }
    for f in &spec.io_contract.file_artifacts { check_ids(&format!("file artifact {}", f.path), &f.evidence_ids)?; }
    for c in &spec.behavior_cases {
        if !ids.contains(c.evidence_id.as_str()) { return Err(format!("behavior case {} has unresolved evidenceId", c.id)); }
        if !ids.contains(c.file_evidence_id.as_str()) { return Err(format!("behavior case {} has unresolved fileEvidenceId", c.id)); }
    }
    Ok(verified)
}

/// Structural and evidence-binding validator for BehaviorSpecV2 (mirrors the JSON Schema
/// invariants that require cross-field resolution).
pub fn validate_behavior_spec(spec: &BehaviorSpecV2, evidence: Option<&BehaviorEvidenceDoc>) -> Result<(), String> {
    if spec.schema_version != BEHAVIOR_SPEC_SCHEMA_VERSION { return Err(format!("behavior spec schemaVersion must be 2 (got {})", spec.schema_version)); }
    if spec.kind != BEHAVIOR_SPEC_KIND { return Err(format!("behavior spec kind must be '{}'", BEHAVIOR_SPEC_KIND)); }
    if spec.status != "partial" && spec.status != "verified" { return Err(format!("invalid behavior spec status '{}'", spec.status)); }
    if spec.spec_id.trim().is_empty() { return Err("behavior spec id is empty".into()); }
    if !is_sha256_hex(&spec.sample_sha256) || spec.sample_sha256 != spec.target.sha256 { return Err("sampleSha256 must match target.sha256 and be lowercase hex".into()); }
    if spec.evidence_refs.is_empty() { return Err("behavior spec must reference real evidence (evidenceRefs is empty)".into()); }
    for r in &spec.evidence_refs {
        if !ALLOWED_EVIDENCE_CHANNELS.contains(&r.channel.as_str()) { return Err(format!("evidence ref {} has unsupported channel '{}'", r.id, r.channel)); }
        if !is_sha256_hex(&r.sha256) { return Err(format!("evidence ref {} has invalid sha256", r.id)); }
        if r.source.trim().is_empty() || r.summary.trim().is_empty() { return Err(format!("evidence ref {} missing source/summary", r.id)); }
    }
    if !spec.evidence_refs.iter().any(|r| RUNTIME_EVIDENCE_CHANNELS.contains(&r.channel.as_str())) {
        return Err("behavior spec must include at least one runtime-observed evidence channel".into());
    }
    let ref_ids: BTreeSet<&str> = spec.evidence_refs.iter().map(|r| r.id.as_str()).collect();
    if spec.states.is_empty() { return Err("behavior spec has no states".into()); }
    let state_ids: BTreeSet<&str> = spec.states.iter().map(|s| s.id.as_str()).collect();
    if state_ids.len() != spec.states.len() { return Err("duplicate state ids".into()); }
    for s in &spec.states {
        if s.evidence_ids.is_empty() { return Err(format!("state {} has no evidenceIds", s.id)); }
        for id in &s.evidence_ids { if !ref_ids.contains(id.as_str()) { return Err(format!("state {} cites unknown evidence {}", s.id, id)); } }
    }
    if spec.transitions.is_empty() { return Err("behavior spec has no transitions".into()); }
    for t in &spec.transitions {
        if !state_ids.contains(t.from.as_str()) || !state_ids.contains(t.to.as_str()) { return Err(format!("transition {} references unknown state", t.id)); }
        if t.evidence_ids.is_empty() { return Err(format!("transition {} has no evidenceIds", t.id)); }
        for id in &t.evidence_ids { if !ref_ids.contains(id.as_str()) { return Err(format!("transition {} cites unknown evidence {}", t.id, id)); } }
    }
    if spec.io_contract.operations.is_empty() { return Err("ioContract.operations is empty".into()); }
    for o in &spec.io_contract.operations {
        if o.name.trim().is_empty() || o.argv_pattern.is_empty() { return Err("operation missing name/argvPattern".into()); }
        if o.evidence_ids.is_empty() { return Err(format!("operation {} has no evidenceIds", o.name)); }
        for id in &o.evidence_ids { if !ref_ids.contains(id.as_str()) { return Err(format!("operation {} cites unknown evidence {}", o.name, id)); } }
    }
    for f in &spec.io_contract.file_artifacts {
        if f.path.trim().is_empty() || f.evidence_ids.is_empty() { return Err("fileArtifact missing path/evidenceIds".into()); }
        for id in &f.evidence_ids { if !ref_ids.contains(id.as_str()) { return Err(format!("file artifact {} cites unknown evidence {}", f.path, id)); } }
    }
    if spec.behavior_cases.is_empty() { return Err("behaviorCases is empty".into()); }
    for c in &spec.behavior_cases {
        if c.steps.is_empty() { return Err(format!("behavior case {} has no steps", c.id)); }
        if !ref_ids.contains(c.evidence_id.as_str()) || !ref_ids.contains(c.file_evidence_id.as_str()) { return Err(format!("behavior case {} cites unknown evidence", c.id)); }
        for s in &c.steps {
            if s.argv.is_empty() { return Err(format!("behavior case {} has a step with empty argv", c.id)); }
            for (p, h) in &s.expected_files { if p.is_empty() || !is_sha256_hex(h) { return Err(format!("behavior case {} has invalid expectedFiles entry", c.id)); } }
        }
    }
    if spec.clean_room.guard_version != CLEAN_ROOM_GUARD_VERSION || spec.clean_room.source_policy != CLEAN_ROOM_SOURCE_POLICY { return Err("cleanRoom guard metadata mismatch".into()); }
    if spec.clean_room.decompiled_body_pasted || !spec.clean_room.generated_from_evidence_only { return Err("cleanRoom policy violation: decompiled bodies are forbidden and generation must be evidence-only".into()); }
    if spec.clean_room.checks.is_empty() { return Err("cleanRoom.checks is empty".into()); }
    if !(0.0..=1.0).contains(&spec.differential.threshold) { return Err("differential threshold outside [0,1]".into()); }
    if spec.differential.candidate_kinds.len() < 2 || !spec.differential.candidate_kinds.iter().any(|k| k == "rust") || !spec.differential.candidate_kinds.iter().any(|k| k == "python") {
        return Err("differential.candidateKinds must include rust and python".into());
    }
    if spec.differential.status != "verified" && spec.differential.status != "partial" { return Err("differential.status must be verified or partial".into()); }
    if spec.differential.cases == 0 { return Err("differential.cases must be > 0".into()); }
    if spec.status == "verified" {
        if !spec.clean_room.passed { return Err("verified behavior spec requires cleanRoom.passed=true".into()); }
        if spec.differential.status != "verified" || spec.differential.failed > 0 || spec.differential.critical_mismatches > 0 { return Err("verified behavior spec requires a clean differential verdict".into()); }
        let rate = spec.differential.passed as f64 / spec.differential.cases as f64;
        if rate + 1e-9 < spec.differential.threshold { return Err(format!("verified behavior spec pass rate {:.3} below threshold {:.3}", rate, spec.differential.threshold)); }
    }
    if let Some(ev) = evidence {
        verify_evidence_bindings(spec, ev)?;
    }
    Ok(())
}

const FORBIDDEN_DECOMP_MARKERS: [&str; 15] = [
    "decompiled by", "hex-rays", "ghidra", "undefined4", "undefined8", "__int64", "__fastcall", "__thiscall",
    "fun_", "lab_", "sub_", "_dword", "_qword", "decompilation", "pseudocode",
];

fn normalized_nonempty_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| l.len() >= 24)
        .collect()
}

fn has_long_encoded_blob(source: &str) -> bool {
    let mut run = 0usize;
    for b in source.bytes() {
        if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=' { run += 1; if run >= 256 { return true; } } else { run = 0; }
    }
    false
}

/// Clean-room guard (`clean-room-guard/1`): verifies evidence bindings, forbids decompiled
/// function-body markers and verbatim decompiled-body copies, rejects embedded target
/// binaries/hashes and rejects generated code that invokes the original target.
pub fn run_clean_room_guard(spec: &BehaviorSpecV2, evidence: &BehaviorEvidenceDoc, generated_sources: &[(String, String)], decompiled_bodies: &[String]) -> CleanRoomReport {
    let mut checks: Vec<CleanRoomCheck> = Vec::new();

    let bindings = verify_evidence_bindings(spec, evidence);
    checks.push(CleanRoomCheck {
        name: "evidence.bindings".into(), passed: bindings.is_ok(),
        detail: match &bindings { Ok(n) => format!("{} evidence refs resolved with matching payload sha256; states/transitions/operations/cases all bound", n), Err(e) => e.clone() },
    });

    let runtime_channels: Vec<&str> = {
        let mut v: Vec<&str> = spec.evidence_refs.iter().map(|r| r.channel.as_str()).filter(|c| RUNTIME_EVIDENCE_CHANNELS.contains(c)).collect();
        v.sort_unstable(); v.dedup(); v
    };
    checks.push(CleanRoomCheck {
        name: "evidence.runtime-channels".into(), passed: !runtime_channels.is_empty(),
        detail: format!("runtime evidence channels present: {}", if runtime_channels.is_empty() { "(none)".to_string() } else { runtime_channels.join(", ") }),
    });

    let mut bad_markers: Vec<String> = Vec::new();
    for (name, src) in generated_sources {
        let lower = src.to_lowercase();
        for m in FORBIDDEN_DECOMP_MARKERS {
            if lower.contains(m) { bad_markers.push(format!("{}: '{}'", name, m)); }
        }
    }
    checks.push(CleanRoomCheck {
        name: "source.no-decompiler-markers".into(), passed: bad_markers.is_empty(),
        detail: if bad_markers.is_empty() { format!("{} generated source file(s) scanned; no decompiler/pseudocode markers", generated_sources.len()) } else { format!("forbidden decompiler markers found: {}", bad_markers.join(", ")) },
    });

    let mut copied: Vec<String> = Vec::new();
    if !generated_sources.is_empty() {
        let source_lines: BTreeSet<String> = generated_sources.iter().flat_map(|(_, s)| normalized_nonempty_lines(s)).collect();
        let source_joined: String = generated_sources.iter().map(|(_, s)| normalized_nonempty_lines(s).join("\n")).collect::<Vec<_>>().join("\n");
        for (bi, body) in decompiled_bodies.iter().enumerate() {
            let blines = normalized_nonempty_lines(body);
            for bl in &blines {
                if bl.len() >= 40 && source_lines.contains(bl) { copied.push(format!("body#{} verbatim line", bi + 1)); }
            }
            for w in blines.windows(3) {
                if !w.is_empty() {
                    let needle = w.join("\n");
                    if needle.len() >= 80 && source_joined.contains(&needle) { copied.push(format!("body#{} 3-line window", bi + 1)); }
                }
            }
        }
    }
    checks.push(CleanRoomCheck {
        name: "source.no-verbatim-decompiled-body".into(), passed: copied.is_empty(),
        detail: if copied.is_empty() { format!("{} generated source file(s) checked against {} decompiled reference bodies; no verbatim copy detected", generated_sources.len(), decompiled_bodies.len()) } else { format!("verbatim decompiled body fragments detected: {}", copied.join(", ")) },
    });

    let target_name = Path::new(&spec.target.path).file_name().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    let mut target_refs: Vec<String> = Vec::new();
    for (name, src) in generated_sources {
        let lower = src.to_lowercase();
        if lower.contains("include_bytes!") || lower.contains("include_str!") || lower.contains("command::new") || lower.contains("subprocess") || lower.contains("os.system") || lower.contains("createprocess") {
            target_refs.push(format!("{}: forbidden binary-embed/target-invocation token", name));
        }
        if lower.contains(&spec.target.sha256) { target_refs.push(format!("{}: embedded target sha256", name)); }
        if target_name.len() >= 4 && lower.contains(&target_name) { target_refs.push(format!("{}: references original target filename '{}'", name, target_name)); }
        if has_long_encoded_blob(src) { target_refs.push(format!("{}: long encoded literal (>=256 chars)", name)); }
    }
    checks.push(CleanRoomCheck {
        name: "source.no-binary-embed-or-target-invocation".into(), passed: target_refs.is_empty(),
        detail: if target_refs.is_empty() { "generated sources contain no embedded binary/hash and do not invoke or read the original target".into() } else { target_refs.join("; ") },
    });

    let mut provenance_bad: Vec<String> = Vec::new();
    for (name, src) in generated_sources {
        if !src.contains("BehaviorSpecV2") { provenance_bad.push(format!("{}: missing BehaviorSpecV2 provenance header", name)); }
        if !src.contains(&spec.spec_id) { provenance_bad.push(format!("{}: missing spec id {}", name, spec.spec_id)); }
    }
    checks.push(CleanRoomCheck {
        name: "source.template-provenance".into(), passed: provenance_bad.is_empty(),
        detail: if provenance_bad.is_empty() { format!("{} generated source file(s) carry BehaviorSpecV2 provenance (spec id {})", generated_sources.len(), spec.spec_id) } else { provenance_bad.join("; ") },
    });

    let passed = checks.iter().all(|c| c.passed);
    CleanRoomReport { guard_version: CLEAN_ROOM_GUARD_VERSION.into(), passed, checks }
}

fn spec_evidence_list(spec: &BehaviorSpecV2) -> String {
    let mut ids: Vec<String> = spec.evidence_refs.iter().map(|r| r.id.clone()).collect();
    ids.sort(); ids.dedup();
    ids.iter().take(4).map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(", ")
}

fn generated_rust_header(spec: &BehaviorSpecV2) -> String {
    format!("// CLEAN-ROOM REIMPLEMENTATION SKELETON (Rust, std-only) generated by OmniRE Studio WS4.\n// Source policy: {} | Generated from BehaviorSpecV2 {}.\n// Evidence refs: {}\n// No binary-derived code, original target source, or function-body text is included.\n", CLEAN_ROOM_SOURCE_POLICY, spec.spec_id, spec_evidence_list(spec))
}

fn generated_python_header(spec: &BehaviorSpecV2) -> String {
    format!("# CLEAN-ROOM REIMPLEMENTATION SKELETON (Python) generated by OmniRE Studio WS4.\n# Source policy: {} | Generated from BehaviorSpecV2 {}.\n# Evidence refs: {}\n# No binary-derived code, original target source, or function-body text is included.\n", CLEAN_ROOM_SOURCE_POLICY, spec.spec_id, spec_evidence_list(spec))
}

/// Generate a clean-room Rust skeleton (std-only) from the ioContract operations present in the spec.
pub fn generate_cleanroom_rust(spec: &BehaviorSpecV2) -> Result<String, String> {
    let ops: BTreeSet<&str> = spec.io_contract.operations.iter().map(|o| o.name.as_str()).collect();
    if ops.is_empty() { return Err("cannot generate Rust skeleton: empty ioContract.operations".into()); }
    let mut arms = String::new();
    for op in &spec.io_contract.operations {
        match op.name.as_str() {
            "init" => arms.push_str(r#"        "init" => {
            if rest.len() != 1 { fail("usage init") } else {
                match save_ledger(&dir, &[]) { Ok(()) => { println!("OK init"); 0 } Err(e) => { eprintln!("ERR io {}", e); 1 } }
            }
        }
"#),
            "put" => arms.push_str(r#"        "put" => {
            if rest.len() != 3 { fail("usage put <key> <int>") } else {
                let key = &rest[1];
                match parse_int(&rest[2]) {
                    None => fail(&format!("invalid-integer {}", rest[2])),
                    Some(val) => {
                        if !valid_key(key) { fail(&format!("invalid-key {}", key)) } else {
                            let mut entries = load_ledger(&dir);
                            if let Some(e) = entries.iter_mut().find(|(k, _)| k == key) { e.1 = val; } else { entries.push((key.clone(), val)); }
                            entries.sort_by(|a, b| a.0.cmp(&b.0));
                            match save_ledger(&dir, &entries) { Ok(()) => { println!("OK put {} {}", key, val); 0 } Err(e) => { eprintln!("ERR io {}", e); 1 } }
                        }
                    }
                }
            }
        }
"#),
            "add" => arms.push_str(r#"        "add" => {
            if rest.len() != 3 { fail("usage add <key> <int>") } else {
                let key = &rest[1];
                match parse_int(&rest[2]) {
                    None => fail(&format!("invalid-integer {}", rest[2])),
                    Some(delta) => {
                        if !valid_key(key) { fail(&format!("invalid-key {}", key)) } else {
                            let mut entries = load_ledger(&dir);
                            let old = entries.iter().find(|(k, _)| k == key).map(|(_, v)| *v).unwrap_or(0);
                            let newv = old + delta;
                            if let Some(e) = entries.iter_mut().find(|(k, _)| k == key) { e.1 = newv; } else { entries.push((key.clone(), newv)); }
                            entries.sort_by(|a, b| a.0.cmp(&b.0));
                            match save_ledger(&dir, &entries) { Ok(()) => { println!("OK add {} {} {}", key, old, newv); 0 } Err(e) => { eprintln!("ERR io {}", e); 1 } }
                        }
                    }
                }
            }
        }
"#),
            "get" => arms.push_str(r#"        "get" => {
            if rest.len() != 2 { fail("usage get <key>") } else {
                let key = &rest[1];
                if !valid_key(key) { fail(&format!("invalid-key {}", key)) } else {
                    let entries = load_ledger(&dir);
                    if let Some((_, v)) = entries.iter().find(|(k, _)| k == key) { println!("VALUE {} {}", key, v); } else { println!("MISSING {}", key); }
                    0
                }
            }
        }
"#),
            "del" => arms.push_str(r#"        "del" => {
            if rest.len() != 2 { fail("usage del <key>") } else {
                let key = &rest[1];
                if !valid_key(key) { fail(&format!("invalid-key {}", key)) } else {
                    let mut entries = load_ledger(&dir);
                    let before = entries.len();
                    entries.retain(|(k, _)| k != key);
                    let removed = if entries.len() != before { 1 } else { 0 };
                    if removed == 1 {
                        match save_ledger(&dir, &entries) { Ok(()) => { println!("OK del {} {}", key, removed); 0 } Err(e) => { eprintln!("ERR io {}", e); 1 } }
                    } else { println!("OK del {} {}", key, removed); 0 }
                }
            }
        }
"#),
            "sum" => arms.push_str(r#"        "sum" => {
            if rest.len() != 1 { fail("usage sum") } else {
                let total: i64 = load_ledger(&dir).iter().map(|(_, v)| *v).sum();
                println!("SUM {}", total);
                0
            }
        }
"#),
            "dump" => arms.push_str(r#"        "dump" => {
            if rest.len() != 1 { fail("usage dump") } else {
                let entries = load_ledger(&dir);
                if entries.is_empty() { println!("EMPTY"); } else { for (k, v) in entries { println!("{}={}", k, v); } }
                0
            }
        }
"#),
            "error" => {}
            other => return Err(format!("cannot generate Rust skeleton: unsupported operation '{}'", other)),
        }
    }
    let template = r#"__HEADER__
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const SPEC_ID: &str = "__SPEC_ID__";

fn ledger_path(dir: &Path) -> PathBuf { dir.join("ledger.txt") }

fn load_ledger(dir: &Path) -> Vec<(String, i64)> {
    let Ok(text) = fs::read_to_string(ledger_path(dir)) else { return Vec::new(); };
    let mut out: Vec<(String, i64)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() { continue; }
        if let Some((k, v)) = line.split_once('=') {
            if let Ok(n) = v.parse::<i64>() { out.push((k.to_string(), n)); }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn save_ledger(dir: &Path, entries: &[(String, i64)]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut text = String::new();
    for (k, v) in entries { text.push_str(&format!("{}={}\n", k, v)); }
    fs::write(ledger_path(dir), text).map_err(|e| e.to_string())
}

fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 32 && k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn parse_int(s: &str) -> Option<i64> { s.parse::<i64>().ok().filter(|v| (-9999..=9999).contains(v)) }

fn fail(msg: &str) -> i32 { eprintln!("ERR {}", msg); 2 }

fn main() {
    let _ = SPEC_ID;
    let args: Vec<String> = env::args().skip(1).collect();
    let mut work_dir: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--work-dir" {
            if i + 1 >= args.len() { std::process::exit(fail("missing-work-dir")); }
            work_dir = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        rest.push(args[i].clone());
        i += 1;
    }
    let Some(dir) = work_dir else { std::process::exit(fail("missing-work-dir")); };
    let Some(cmd) = rest.first().map(|s| s.as_str()) else { std::process::exit(fail("missing-command")); };
    let code = match cmd {
__ARMS__        other => fail(&format!("unknown-command {}", other)),
    };
    std::process::exit(code);
}
"#;
    let src = template.replace("__HEADER__", &generated_rust_header(spec)).replace("__SPEC_ID__", &spec.spec_id).replace("__ARMS__", &arms);
    Ok(src)
}

/// Generate a clean-room Python skeleton from the ioContract operations present in the spec.
pub fn generate_cleanroom_python(spec: &BehaviorSpecV2) -> Result<String, String> {
    let mut blocks = String::new();
    let mut first = true;
    for op in &spec.io_contract.operations {
        let kw = if first { "if" } else { "elif" };
        match op.name.as_str() {
            "init" => {
                blocks.push_str(&format!("    {} cmd == \"init\":\n        if len(rest) != 1:\n            return fail(\"usage init\")\n        try:\n            save_ledger(work_dir, [])\n        except OSError as e:\n            print(\"ERR io \" + str(e), file=sys.stderr)\n            return 1\n        print(\"OK init\")\n        return 0\n", kw));
                first = false;
            }
            "put" => {
                blocks.push_str(&format!("    {} cmd == \"put\":\n        if len(rest) != 3:\n            return fail(\"usage put <key> <int>\")\n        key = rest[1]\n        val = parse_int(rest[2])\n        if val is None:\n            return fail(\"invalid-integer \" + rest[2])\n        if not valid_key(key):\n            return fail(\"invalid-key \" + key)\n        entries = load_ledger(work_dir)\n        replaced = False\n        for i, (k, _) in enumerate(entries):\n            if k == key:\n                entries[i] = (key, val)\n                replaced = True\n                break\n        if not replaced:\n            entries.append((key, val))\n        entries.sort(key=lambda x: x[0])\n        try:\n            save_ledger(work_dir, entries)\n        except OSError as e:\n            print(\"ERR io \" + str(e), file=sys.stderr)\n            return 1\n        print(\"OK put %s %d\" % (key, val))\n        return 0\n", kw));
                first = false;
            }
            "add" => {
                blocks.push_str(&format!("    {} cmd == \"add\":\n        if len(rest) != 3:\n            return fail(\"usage add <key> <int>\")\n        key = rest[1]\n        delta = parse_int(rest[2])\n        if delta is None:\n            return fail(\"invalid-integer \" + rest[2])\n        if not valid_key(key):\n            return fail(\"invalid-key \" + key)\n        entries = load_ledger(work_dir)\n        old = 0\n        found = False\n        for i, (k, v) in enumerate(entries):\n            if k == key:\n                old = v\n                found = True\n                break\n        newv = old + delta\n        if found:\n            for i, (k, _) in enumerate(entries):\n                if k == key:\n                    entries[i] = (key, newv)\n                    break\n        else:\n            entries.append((key, newv))\n        entries.sort(key=lambda x: x[0])\n        try:\n            save_ledger(work_dir, entries)\n        except OSError as e:\n            print(\"ERR io \" + str(e), file=sys.stderr)\n            return 1\n        print(\"OK add %s %d %d\" % (key, old, newv))\n        return 0\n", kw));
                first = false;
            }
            "get" => {
                blocks.push_str(&format!("    {} cmd == \"get\":\n        if len(rest) != 2:\n            return fail(\"usage get <key>\")\n        key = rest[1]\n        if not valid_key(key):\n            return fail(\"invalid-key \" + key)\n        entries = load_ledger(work_dir)\n        for k, v in entries:\n            if k == key:\n                print(\"VALUE %s %d\" % (key, v))\n                return 0\n        print(\"MISSING \" + key)\n        return 0\n", kw));
                first = false;
            }
            "del" => {
                blocks.push_str(&format!("    {} cmd == \"del\":\n        if len(rest) != 2:\n            return fail(\"usage del <key>\")\n        key = rest[1]\n        if not valid_key(key):\n            return fail(\"invalid-key \" + key)\n        entries = load_ledger(work_dir)\n        before = len(entries)\n        entries = [(k, v) for (k, v) in entries if k != key]\n        removed = 1 if len(entries) != before else 0\n        if removed == 1:\n            try:\n                save_ledger(work_dir, entries)\n            except OSError as e:\n                print(\"ERR io \" + str(e), file=sys.stderr)\n                return 1\n        print(\"OK del %s %d\" % (key, removed))\n        return 0\n", kw));
                first = false;
            }
            "sum" => {
                blocks.push_str(&format!("    {} cmd == \"sum\":\n        if len(rest) != 1:\n            return fail(\"usage sum\")\n        total = sum(v for _, v in load_ledger(work_dir))\n        print(\"SUM %d\" % total)\n        return 0\n", kw));
                first = false;
            }
            "dump" => {
                blocks.push_str(&format!("    {} cmd == \"dump\":\n        if len(rest) != 1:\n            return fail(\"usage dump\")\n        entries = load_ledger(work_dir)\n        if not entries:\n            print(\"EMPTY\")\n        else:\n            for k, v in entries:\n                print(\"%s=%d\" % (k, v))\n        return 0\n", kw));
                first = false;
            }
            "error" => {}
            other => return Err(format!("cannot generate Python skeleton: unsupported operation '{}'", other)),
        }
    }
    if first { return Err("cannot generate Python skeleton: no executable operations in spec".into()); }
    let template = r#"__HEADER__
import os
import sys

SPEC_ID = "__SPEC_ID__"
LEDGER = "ledger.txt"


def ledger_path(work_dir):
    return os.path.join(work_dir, LEDGER)


def load_ledger(work_dir):
    try:
        with open(ledger_path(work_dir), "r", encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return []
    entries = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            try:
                entries.append((k, int(v, 10)))
            except ValueError:
                pass
    entries.sort(key=lambda x: x[0])
    return entries


def save_ledger(work_dir, entries):
    os.makedirs(work_dir, exist_ok=True)
    text = "".join("%s=%d\n" % (k, v) for k, v in entries)
    with open(ledger_path(work_dir), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def valid_key(k):
    return 0 < len(k) <= 32 and all(("a" <= c <= "z") or ("0" <= c <= "9") or c in "_-" for c in k)


def parse_int(s):
    try:
        v = int(s, 10)
    except ValueError:
        return None
    return v if -9999 <= v <= 9999 else None


def fail(msg):
    print("ERR " + msg, file=sys.stderr)
    return 2


def main():
    _ = (SPEC_ID, len("__EVIDENCE_COUNT__"))
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(newline="\n")
    args = sys.argv[1:]
    work_dir = None
    rest = []
    i = 0
    while i < len(args):
        if args[i] == "--work-dir":
            if i + 1 >= len(args):
                return fail("missing-work-dir")
            work_dir = args[i + 1]
            i += 2
            continue
        rest.append(args[i])
        i += 1
    if work_dir is None:
        return fail("missing-work-dir")
    if not rest:
        return fail("missing-command")
    cmd = rest[0]
__BLOCKS__    return fail("unknown-command " + cmd)


if __name__ == "__main__":
    sys.exit(main())
"#;
    let evidence_count = spec.evidence_refs.len().to_string();
    let src = template.replace("__HEADER__", &generated_python_header(spec)).replace("__SPEC_ID__", &spec.spec_id).replace("__BLOCKS__", &blocks).replace("__EVIDENCE_COUNT__", &evidence_count);
    Ok(src)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_evidence() -> BehaviorEvidenceDoc {
        let cases = default_probe_cases();
        // Pure synthetic evidence keeps unit tests independent of an external binary.
        let target = TargetInfo { path: "behavior-test-app.exe".into(), sha256: "a".repeat(64), size: 1234 };
        let now = "2026-01-01T00:00:00Z".to_string();
        let mut records = Vec::new();
        let bin_payload = serde_json::json!({"path": target.path, "sha256": target.sha256, "size": target.size});
        records.push(evidence_record(&make_id("ev", &format!("ws4|{}|binary-identity", target.sha256)), "binary-identity", "behavior-evidence.json#binary-identity", &bin_payload, &now, "binary identity"));
        let mut observed = Vec::new();
        for c in &cases {
            let mut steps = Vec::new();
            let mut state: BTreeMap<String, i64> = BTreeMap::new();
            let mut file_exists = false;
            for argv in &c.steps {
                let (exit_code, stdout, stderr, mutated) = simulated_step(&mut state, argv);
                if mutated { file_exists = true; }
                let files = if file_exists {
                    let text = state.iter().map(|(k, v)| format!("{}={}\n", k, v)).collect::<String>();
                    vec![ObservedFile { path: "ledger.txt".into(), exists: true, bytes: text.len(), sha256: sha256_hex(text.as_bytes()), text: Some(text) }]
                } else { Vec::new() };
                steps.push(ObservedStep { argv: argv.clone(), exit_code, stdout, stderr, files });
            }
            observed.push(ObservedCase { id: c.id.clone(), description: c.description.clone(), critical: c.critical, steps });
        }
        // Build evidence records from observed cases; this helper is only used to exercise spec construction.
        for c in &observed {
            let pid = proc_evidence_id(&target.sha256, &c.id);
            let fid = file_evidence_id(&target.sha256, &c.id);
            let proc_payload = serde_json::json!({"caseId": c.id, "steps": c.steps.iter().map(|s| serde_json::json!({"argv": s.argv, "exitCode": s.exit_code, "stdout": s.stdout, "stderr": s.stderr})).collect::<Vec<_>>()});
            let file_payload = serde_json::json!({"caseId": c.id, "steps": c.steps.iter().map(|s| serde_json::json!({"argv": s.argv, "files": s.files})).collect::<Vec<_>>()});
            records.push(evidence_record(&pid, "process-io", &format!("behavior-evidence.json#cases/{}/process-io", c.id), &proc_payload, &now, "process io"));
            records.push(evidence_record(&fid, "file-event", &format!("behavior-evidence.json#cases/{}/file-event", c.id), &file_payload, &now, "file events"));
        }
        BehaviorEvidenceDoc { schema_version: 1, kind: BEHAVIOR_EVIDENCE_KIND.into(), generated_at: now, target, cases: observed, evidence_records: records }
    }

    fn simulated_step(state: &mut BTreeMap<String, i64>, argv: &[String]) -> (i32, String, String, bool) {
        match argv.first().map(|s| s.as_str()).unwrap_or("") {
            "init" if argv.len() == 1 => { state.clear(); (0, "OK init\n".into(), String::new(), true) }
            "put" if argv.len() == 3 => {
                if let Some(v) = parse_int_local(&argv[2]) { state.insert(argv[1].clone(), v); (0, format!("OK put {} {}\n", argv[1], v), String::new(), true) } else { (2, String::new(), format!("ERR invalid-integer {}\n", argv[2]), false) }
            }
            "put" => (2, String::new(), "ERR usage put <key> <int>\n".into(), false),
            "add" if argv.len() == 3 => {
                if let Some(d) = parse_int_local(&argv[2]) { let old = *state.get(&argv[1]).unwrap_or(&0); let newv = old + d; state.insert(argv[1].clone(), newv); (0, format!("OK add {} {} {}\n", argv[1], old, newv), String::new(), true) } else { (2, String::new(), format!("ERR invalid-integer {}\n", argv[2]), false) }
            }
            "get" if argv.len() == 2 => {
                if let Some(v) = state.get(&argv[1]) { (0, format!("VALUE {} {}\n", argv[1], v), String::new(), false) } else { (0, format!("MISSING {}\n", argv[1]), String::new(), false) }
            }
            "del" if argv.len() == 2 => { let removed = if state.remove(&argv[1]).is_some() { 1 } else { 0 }; (0, format!("OK del {} {}\n", argv[1], removed), String::new(), removed == 1) }
            "sum" if argv.len() == 1 => (0, format!("SUM {}\n", state.values().sum::<i64>()), String::new(), false),
            "dump" if argv.len() == 1 => {
                if state.is_empty() { (0, "EMPTY\n".into(), String::new(), false) } else { (0, state.iter().map(|(k, v)| format!("{}={}\n", k, v)).collect::<String>(), String::new(), false) }
            }
            other => (2, String::new(), format!("ERR unknown-command {}\n", other), false),
        }
    }

    #[test]
    fn behavior_spec_binds_every_element_to_real_evidence() {
        let ev = sample_evidence();
        let spec = build_behavior_spec(&ev, 1.0).unwrap();
        assert_eq!(spec.schema_version, 2);
        assert_eq!(spec.kind, "behavior-spec");
        assert_eq!(spec.status, "partial");
        assert!(!spec.evidence_refs.is_empty());
        assert!(!spec.states.is_empty());
        assert!(!spec.transitions.is_empty());
        assert!(spec.io_contract.operations.iter().any(|o| o.name == "put"));
        assert!(spec.io_contract.operations.iter().any(|o| o.name == "error"));
        assert_eq!(spec.behavior_cases.len(), default_probe_cases().len());
        validate_behavior_spec(&spec, Some(&ev)).unwrap();
        let verified = verify_evidence_bindings(&spec, &ev).unwrap();
        assert_eq!(verified, spec.evidence_refs.len());
    }

    #[test]
    fn behavior_spec_rejects_dangling_evidence_refs() {
        let ev = sample_evidence();
        let mut spec = build_behavior_spec(&ev, 1.0).unwrap();
        spec.states[0].evidence_ids.push("ev_missing".into());
        let err = validate_behavior_spec(&spec, Some(&ev)).unwrap_err();
        assert!(err.contains("unknown evidence"));
        let mut spec2 = build_behavior_spec(&ev, 1.0).unwrap();
        spec2.evidence_refs[0].sha256 = "0".repeat(64);
        let err2 = verify_evidence_bindings(&spec2, &ev).unwrap_err();
        assert!(err2.contains("payload hash mismatch"));
    }

    #[test]
    fn clean_room_guard_passes_generated_skeletons() {
        let ev = sample_evidence();
        let spec = build_behavior_spec(&ev, 1.0).unwrap();
        let rust = generate_cleanroom_rust(&spec).unwrap();
        let py = generate_cleanroom_python(&spec).unwrap();
        let report = run_clean_room_guard(&spec, &ev, &[("cleanroom-rust/main.rs".into(), rust), ("cleanroom-python/main.py".into(), py)], &[]);
        assert!(report.passed, "guard failed: {:?}", report.checks.iter().filter(|c| !c.passed).collect::<Vec<_>>());
        assert!(report.checks.iter().any(|c| c.name == "evidence.bindings" && c.passed));
        assert!(report.checks.iter().any(|c| c.name == "source.no-decompiler-markers" && c.passed));
    }

    #[test]
    fn clean_room_guard_rejects_pasted_decompiled_body_and_markers() {
        let ev = sample_evidence();
        let spec = build_behavior_spec(&ev, 1.0).unwrap();
        let bad = "undefined4 FUN_00401000(int a) { __int64 x = a; return x; }\n".to_string();
        let report = run_clean_room_guard(&spec, &ev, &[("bad.rs".into(), bad)], &[]);
        assert!(!report.passed);
        assert!(report.checks.iter().any(|c| c.name == "source.no-decompiler-markers" && !c.passed));
        let decompiled = "int compute_total(struct ledger *self) {\n    int total = 0;\n    for (int i = 0; i < self->count; i++) {\n        total += self->items[i].value;\n    }\n    return total;\n}".to_string();
        let copied = format!("// clean helper\n{}\n", decompiled);
        let report2 = run_clean_room_guard(&spec, &ev, &[("copied.rs".into(), copied)], &[decompiled]);
        assert!(!report2.passed);
        assert!(report2.checks.iter().any(|c| c.name == "source.no-verbatim-decompiled-body" && !c.passed));
    }

    #[test]
    fn clean_room_guard_rejects_target_invocation_and_binary_embed() {
        let ev = sample_evidence();
        let spec = build_behavior_spec(&ev, 1.0).unwrap();
        let bad = format!("// BehaviorSpecV2 {}\nfn main() {{ let _ = std::process::Command::new(\"{}\"); }}\n", spec.spec_id, spec.target.path);
        let report = run_clean_room_guard(&spec, &ev, &[("bad.rs".into(), bad)], &[]);
        assert!(!report.passed);
        assert!(report.checks.iter().any(|c| c.name == "source.no-binary-embed-or-target-invocation" && !c.passed));
    }
    #[test]
    fn verified_status_requires_clean_differential_verdict() {
        let ev = sample_evidence();
        let mut spec = build_behavior_spec(&ev, 1.0).unwrap();
        spec.status = "verified".into();
        assert!(validate_behavior_spec(&spec, Some(&ev)).is_err(), "initial partial differential cannot be verified");
        spec.clean_room.passed = true;
        spec.differential.status = "verified".into();
        spec.differential.cases = spec.behavior_cases.len();
        spec.differential.passed = spec.differential.cases;
        spec.differential.failed = 0;
        spec.differential.critical_mismatches = 0;
        spec.differential.threshold = 1.0;
        validate_behavior_spec(&spec, Some(&ev)).unwrap();
        spec.differential.critical_mismatches = 1;
        spec.differential.status = "partial".into();
        assert!(validate_behavior_spec(&spec, Some(&ev)).is_err(), "critical mismatch must keep spec partial");
        spec.differential.critical_mismatches = 0;
        spec.differential.status = "verified".into();
        spec.differential.passed = spec.differential.cases - 1;
        spec.differential.failed = 1;
        assert!(validate_behavior_spec(&spec, Some(&ev)).is_err(), "unmet threshold/failed case must keep spec partial");
    }

}

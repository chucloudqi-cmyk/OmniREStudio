//! WS4 differential runner: executes the original benign target and clean-room Rust/Python
//! reimplementation skeletons over the declared probe case suite and emits a
//! DifferentialReport { cases, passed, failed, mismatches } with an explicit threshold and
//! critical-mismatch gate. Any unmet threshold or critical mismatch keeps the run `partial`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use crate::behavior_spec::{
    apply_clean_room_report, build_behavior_spec, canonical_display, capture_behavior_evidence, default_probe_cases, execute_step,
    generate_cleanroom_python, generate_cleanroom_rust, run_clean_room_guard, validate_behavior_spec, BehaviorEvidenceDoc,
    BehaviorSpecV2, CleanRoomReport, ObservedFile, ProbeCase, StepRun, CLEAN_ROOM_GUARD_VERSION,
    DEFAULT_DIFF_THRESHOLD,
};
use crate::util::{now_iso, sha256_hex};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DiffMismatch {
    pub case_id: String,
    pub candidate: String,
    pub step: usize,
    pub argv: Vec<String>,
    pub field: String,
    pub expected: String,
    pub actual: String,
    pub critical: bool,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CandidateSummary {
    pub kind: String,
    pub artifact: String,
    pub executable: String,
    pub build_ok: bool,
    pub cases: usize,
    pub passed: usize,
    pub failed: usize,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DifferentialReport {
    pub schema_version: u32,
    pub generated_at: String,
    pub target: String,
    pub target_sha256: String,
    pub spec_id: String,
    pub threshold: f64,
    pub cases: usize,
    pub passed: usize,
    pub failed: usize,
    pub mismatches: Vec<DiffMismatch>,
    pub candidates: Vec<CandidateSummary>,
    pub clean_room_passed: bool,
    pub critical_mismatches: usize,
    pub pass_rate: f64,
    pub verdict: String,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorDiffRun {
    pub out_dir: String,
    pub evidence: BehaviorEvidenceDoc,
    pub spec: BehaviorSpecV2,
    pub clean_room: CleanRoomReport,
    pub differential: DifferentialReport,
    pub artifacts: Vec<String>,
}

/// Verdict gate: verified only when the clean-room guard passed, no critical mismatch exists
/// and the case pass rate reaches the declared threshold; otherwise the run stays partial.
pub fn decide_verdict(cases: usize, passed: usize, critical_mismatches: usize, clean_room_passed: bool, threshold: f64) -> String {
    if cases == 0 || !clean_room_passed || critical_mismatches > 0 { return "partial".into(); }
    let rate = passed as f64 / cases as f64;
    if rate + 1e-9 >= threshold { "verified".into() } else { "partial".into() }
}

pub fn file_state_map(files: &[ObservedFile]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for f in files { map.insert(f.path.clone(), format!("bytes={};sha256={}", f.bytes, f.sha256)); }
    map
}

#[allow(clippy::too_many_arguments)]
fn make_mismatch(case_id: &str, candidate: &str, step: usize, argv: &[String], field: &str, expected: String, actual: String, critical: bool, detail: String) -> DiffMismatch {
    DiffMismatch { case_id: case_id.to_string(), candidate: candidate.to_string(), step, argv: argv.to_vec(), field: field.to_string(), expected, actual, critical, detail }
}

/// Compare one observed step of the original target with a candidate. Exit-code mismatches
/// are always critical; stdout/stderr/file mismatches inherit the case criticality.
pub fn compare_step(case_id: &str, candidate: &str, step_index: usize, argv: &[String], expected: &StepRun, actual: &StepRun, case_critical: bool) -> Vec<DiffMismatch> {
    let mut out: Vec<DiffMismatch> = Vec::new();
    if expected.exit_code != actual.exit_code {
        out.push(make_mismatch(case_id, candidate, step_index, argv, "exitCode", expected.exit_code.to_string(), actual.exit_code.to_string(), true, "exit code differs from original target".into()));
    }
    if expected.stdout != actual.stdout {
        out.push(make_mismatch(case_id, candidate, step_index, argv, "stdout", expected.stdout.clone(), actual.stdout.clone(), case_critical, "stdout differs from original target".into()));
    }
    if expected.stderr != actual.stderr {
        out.push(make_mismatch(case_id, candidate, step_index, argv, "stderr", expected.stderr.clone(), actual.stderr.clone(), case_critical, "stderr differs from original target".into()));
    }
    let ef = file_state_map(&expected.files);
    let af = file_state_map(&actual.files);
    let mut keys: BTreeSet<String> = ef.keys().cloned().collect();
    keys.extend(af.keys().cloned());
    for k in keys {
        let ev = ef.get(&k).cloned().unwrap_or_else(|| "absent".into());
        let av = af.get(&k).cloned().unwrap_or_else(|| "absent".into());
        if ev != av {
            out.push(make_mismatch(case_id, candidate, step_index, argv, &format!("file:{}", k), ev, av, case_critical, "work-directory file snapshot differs from original target".into()));
        }
    }
    out
}

struct CandidateCmd {
    kind: &'static str,
    artifact: String,
    executable: String,
    program: Option<PathBuf>,
    prefix_args: Vec<String>,
    build_ok: bool,
    build_error: Option<String>,
}

fn find_tool(env_key: &str, default_win: &str, default_unix: &str) -> String {
    std::env::var(env_key).unwrap_or_else(|_| if cfg!(windows) { default_win.to_string() } else { default_unix.to_string() })
}

fn tail(s: &str, max: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    let start = chars.len().saturating_sub(max);
    chars[start..].iter().collect()
}

fn build_rust_candidate(out_dir: &Path, rust_src: &str) -> CandidateCmd {
    let dir = out_dir.join("cleanroom-rust");
    let _ = fs::create_dir_all(&dir);
    let src_path = dir.join("main.rs");
    let exe_path = dir.join(if cfg!(windows) { "cleanroom-rust.exe" } else { "cleanroom-rust" });
    let artifact = "cleanroom-rust/main.rs".to_string();
    let executable = format!("cleanroom-rust/{}", if cfg!(windows) { "cleanroom-rust.exe" } else { "cleanroom-rust" });
    if let Err(e) = fs::write(&src_path, rust_src) {
        return CandidateCmd { kind: "rust", artifact, executable, program: None, prefix_args: Vec::new(), build_ok: false, build_error: Some(format!("write Rust skeleton: {}", e)) };
    }
    let rustc = find_tool("RUSTC", "rustc.exe", "rustc");
    let output = Command::new(&rustc).arg("--edition").arg("2021").arg("-O").arg(&src_path).arg("-o").arg(&exe_path).output();
    match output {
        Ok(o) if o.status.success() && exe_path.is_file() => CandidateCmd { kind: "rust", artifact, executable, program: Some(exe_path.clone()), prefix_args: Vec::new(), build_ok: true, build_error: None },
        Ok(o) => CandidateCmd { kind: "rust", artifact, executable, program: None, prefix_args: Vec::new(), build_ok: false, build_error: Some(format!("rustc failed: {}", tail(&String::from_utf8_lossy(&o.stderr), 600))) },
        Err(e) => CandidateCmd { kind: "rust", artifact, executable, program: None, prefix_args: Vec::new(), build_ok: false, build_error: Some(format!("spawn {}: {}", rustc, e)) },
    }
}

fn build_python_candidate(out_dir: &Path, py_src: &str) -> CandidateCmd {
    let dir = out_dir.join("cleanroom-python");
    let _ = fs::create_dir_all(&dir);
    let src_path = dir.join("main.py");
    let artifact = "cleanroom-python/main.py".to_string();
    if let Err(e) = fs::write(&src_path, py_src) {
        return CandidateCmd { kind: "python", artifact, executable: String::new(), program: None, prefix_args: Vec::new(), build_ok: false, build_error: Some(format!("write Python skeleton: {}", e)) };
    }
    let python = find_tool("PYTHON", "python", "python3");
    let probe = Command::new(&python).arg("--version").output();
    match probe {
        Ok(o) if o.status.success() => CandidateCmd { kind: "python", artifact, executable: python.clone(), program: Some(PathBuf::from(&python)), prefix_args: vec![src_path.to_string_lossy().to_string()], build_ok: true, build_error: None },
        Ok(o) => CandidateCmd { kind: "python", artifact, executable: python.clone(), program: None, prefix_args: Vec::new(), build_ok: false, build_error: Some(format!("{} --version failed: {}", python, tail(&String::from_utf8_lossy(&o.stderr), 300))) },
        Err(e) => CandidateCmd { kind: "python", artifact, executable: python.clone(), program: None, prefix_args: Vec::new(), build_ok: false, build_error: Some(format!("spawn {}: {}", python, e)) },
    }
}

fn run_original_baseline(target: &Path, cases: &[ProbeCase], work_root: &Path) -> Result<BTreeMap<String, Vec<StepRun>>, String> {
    let mut baselines: BTreeMap<String, Vec<StepRun>> = BTreeMap::new();
    for case in cases {
        let dir = work_root.join("diff").join(&case.id).join("original");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| format!("create original work dir: {}", e))?;
        let mut steps = Vec::new();
        for argv in &case.steps {
            steps.push(execute_step(target, &[], &dir, argv).map_err(|e| format!("original target failed on case {} {:?}: {}", case.id, argv, e))?);
        }
        baselines.insert(case.id.clone(), steps);
    }
    Ok(baselines)
}

fn run_candidate(candidate: &CandidateCmd, cases: &[ProbeCase], baselines: &BTreeMap<String, Vec<StepRun>>, work_root: &Path) -> (CandidateSummary, Vec<DiffMismatch>, BTreeSet<String>) {
    let mut mismatches: Vec<DiffMismatch> = Vec::new();
    let mut failed_case_ids: BTreeSet<String> = BTreeSet::new();
    if !candidate.build_ok {
        let err = candidate.build_error.clone().unwrap_or_else(|| "candidate build failed".into());
        for case in cases {
            failed_case_ids.insert(case.id.clone());
            mismatches.push(make_mismatch(&case.id, candidate.kind, 0, &case.steps.first().cloned().unwrap_or_default(), "build", "candidate builds and runs".into(), err.clone(), true, "candidate build unavailable; case cannot pass".into()));
        }
        let summary = CandidateSummary { kind: candidate.kind.into(), artifact: candidate.artifact.clone(), executable: candidate.executable.clone(), build_ok: false, cases: cases.len(), passed: 0, failed: cases.len(), error: candidate.build_error.clone() };
        return (summary, mismatches, failed_case_ids);
    }
    let Some(program) = &candidate.program else {
        let summary = CandidateSummary { kind: candidate.kind.into(), artifact: candidate.artifact.clone(), executable: candidate.executable.clone(), build_ok: false, cases: cases.len(), passed: 0, failed: cases.len(), error: Some("candidate program missing".into()) };
        return (summary, mismatches, cases.iter().map(|c| c.id.clone()).collect());
    };
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut run_error: Option<String> = None;
    for case in cases {
        let dir = work_root.join("diff").join(&case.id).join(candidate.kind);
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) { failed += 1; failed_case_ids.insert(case.id.clone()); mismatches.push(make_mismatch(&case.id, candidate.kind, 0, &[], "workspace", "writable work dir".into(), e.to_string(), true, "failed to create candidate work dir".into())); continue; }
        let baseline = baselines.get(&case.id).cloned().unwrap_or_default();
        let mut case_bad = false;
        for (si, argv) in case.steps.iter().enumerate() {
            match execute_step(program, &candidate.prefix_args, &dir, argv) {
                Ok(actual) => {
                    if let Some(expected) = baseline.get(si) {
                        let mm = compare_step(&case.id, candidate.kind, si, argv, expected, &actual, case.critical);
                        if !mm.is_empty() { case_bad = true; mismatches.extend(mm); }
                    }
                }
                Err(e) => {
                    case_bad = true;
                    run_error = Some(e.clone());
                    mismatches.push(make_mismatch(&case.id, candidate.kind, si, argv, "spawn", "candidate executes step".into(), e, true, "candidate failed to execute".into()));
                    break;
                }
            }
        }
        if case_bad { failed += 1; failed_case_ids.insert(case.id.clone()); } else { passed += 1; }
    }
    let summary = CandidateSummary { kind: candidate.kind.into(), artifact: candidate.artifact.clone(), executable: candidate.executable.clone(), build_ok: true, cases: cases.len(), passed, failed, error: run_error };
    (summary, mismatches, failed_case_ids)
}

fn render_report_md(report: &DifferentialReport, clean_room: &CleanRoomReport, spec: &BehaviorSpecV2) -> String {
    let mut md = String::new();
    md.push_str("# WS4 Differential Report\n\n");
    md.push_str(&format!("- Target: `{}`\n- Target SHA-256: `{}`\n- Behavior spec: `{}` (status `{}`)\n- Generated: {}\n", report.target, report.target_sha256, report.spec_id, spec.status, report.generated_at));
    md.push_str(&format!("- Threshold: `{:.2}` · Cases: **{}** · Passed: **{}** · Failed: **{}** · Critical mismatches: **{}**\n", report.threshold, report.cases, report.passed, report.failed, report.critical_mismatches));
    md.push_str(&format!("- Pass rate: `{:.3}` · Verdict: **{}**\n", report.pass_rate, report.verdict));
    md.push_str(&format!("- Clean-room guard (`{}`): **{}**\n\n", CLEAN_ROOM_GUARD_VERSION, if clean_room.passed { "passed" } else { "failed" }));
    md.push_str("## Candidates\n\n| Kind | Artifact | Build | Cases | Passed | Failed |\n|---|---|---|---:|---:|---:|\n");
    for c in &report.candidates {
        md.push_str(&format!("| {} | `{}` | {} | {} | {} | {} |\n", c.kind, c.artifact, if c.build_ok { "ok" } else { "failed" }, c.cases, c.passed, c.failed));
    }
    md.push_str("\n## Clean-room checks\n\n| Check | Result | Detail |\n|---|---|---|\n");
    for ch in &clean_room.checks {
        md.push_str(&format!("| {} | {} | {} |\n", ch.name, if ch.passed { "PASS" } else { "FAIL" }, ch.detail.replace('|', "/")));
    }
    md.push_str("\n## Mismatches\n\n");
    if report.mismatches.is_empty() { md.push_str("- none\n"); }
    else {
        for m in &report.mismatches {
            md.push_str(&format!("- `{}` / `{}` step {} field `{}` (critical={}): expected `{}` actual `{}` — {}\n", m.case_id, m.candidate, m.step, m.field, m.critical, m.expected.replace('\n', "\\n").replace('`', "'"), m.actual.replace('\n', "\\n").replace('`', "'"), m.detail));
        }
    }
    md.push_str("\n## Limitations\n\n");
    for l in &report.limitations { md.push_str(&format!("- {}\n", l)); }
    md
}

fn render_spec_md(spec: &BehaviorSpecV2, report: &DifferentialReport) -> String {
    let mut md = String::new();
    md.push_str(&format!("# Behavior Specification V2 — {}\n\n", spec.target.path));
    md.push_str(&format!("- Spec: `{}` · Kind: `{}` · Status: **{}**\n- Generated: {}\n- Target SHA-256: `{}`\n- Evidence records: {}\n\n", spec.spec_id, spec.kind, spec.status, spec.generated_at, spec.sample_sha256, spec.evidence_refs.len()));
    md.push_str("## States\n\n| State | Description | Evidence |\n|---|---|---|\n");
    for s in &spec.states { md.push_str(&format!("| `{}` {} | {} | {} |\n", s.id, s.name, s.description.replace('|', "/"), s.evidence_ids.len())); }
    md.push_str("\n## Transitions\n\n| From | To | Trigger | Evidence |\n|---|---|---|---|\n");
    for t in &spec.transitions { md.push_str(&format!("| `{}` | `{}` | `{}` | {} |\n", t.from, t.to, t.trigger, t.evidence_ids.len())); }
    md.push_str("\n## I/O Contract Operations\n\n| Operation | Argv pattern | Exit | Stdout template | File effect | Evidence |\n|---|---|---:|---|---|---|\n");
    for o in &spec.io_contract.operations {
        md.push_str(&format!("| `{}` | `{}` | {} | `{}` | {} | {} |\n", o.name, o.argv_pattern.join(" "), o.exit_code, o.stdout_template.replace('|', "/").replace('`', "'"), o.file_effect.clone().unwrap_or_else(|| "-".into()).replace('|', "/"), o.evidence_ids.len()));
    }
    md.push_str("\n## Differential Summary\n\n");
    md.push_str(&format!("- Cases: {} · Passed: {} · Failed: {} · Mismatches: {} · Critical: {} · Threshold: {:.2} · Verdict: **{}**\n", report.cases, report.passed, report.failed, report.mismatches.len(), report.critical_mismatches, report.threshold, report.verdict));
    md.push_str("\n## Limitations\n\n");
    for l in &spec.limitations { md.push_str(&format!("- {}\n", l)); }
    md
}

fn relative(out_dir: &Path, p: &Path) -> String {
    p.strip_prefix(out_dir).map(|x| x.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| p.to_string_lossy().to_string())
}

/// Run the complete WS4 pipeline: capture evidence -> build BehaviorSpecV2 -> clean-room guard ->
/// generate Rust/Python skeletons -> build candidates -> differential run -> report + spec.
pub fn run_behavior_diff(data_dir: &Path, target: &Path, out_dir: Option<&Path>, threshold: Option<f64>) -> Result<BehaviorDiffRun, String> {
    let threshold = threshold.unwrap_or(DEFAULT_DIFF_THRESHOLD);
    if !(0.0..=1.0).contains(&threshold) { return Err(format!("threshold {} outside [0,1]", threshold)); }
    if !target.is_file() { return Err(format!("behavior target not found: {}", target.display())); }
    let stem = target.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "target".into());
    let out = match out_dir { Some(p) => p.to_path_buf(), None => data_dir.join("behavior-diff").join(&stem) };
    fs::create_dir_all(&out).map_err(|e| format!("create output dir {}: {}", out.display(), e))?;
    let work_root = out.join("work");
    let _ = fs::remove_dir_all(&work_root);
    fs::create_dir_all(&work_root).map_err(|e| format!("create work root: {}", e))?;

    let cases = default_probe_cases();
    let evidence = capture_behavior_evidence(target, &cases, &work_root)?;
    let evidence_path = out.join("behavior-evidence.json");
    fs::write(&evidence_path, serde_json::to_string_pretty(&evidence).map_err(|e| e.to_string())? + "\n").map_err(|e| format!("write behavior evidence: {}", e))?;

    let mut spec = build_behavior_spec(&evidence, threshold)?;
    let rust_src = generate_cleanroom_rust(&spec)?;
    let py_src = generate_cleanroom_python(&spec)?;
    let guard = run_clean_room_guard(&spec, &evidence, &[("cleanroom-rust/main.rs".into(), rust_src.clone()), ("cleanroom-python/main.py".into(), py_src.clone())], &[]);
    apply_clean_room_report(&mut spec, &guard);
    let guard_path = out.join("clean-room-report.json");
    fs::write(&guard_path, serde_json::to_string_pretty(&guard).map_err(|e| e.to_string())? + "\n").map_err(|e| format!("write clean-room report: {}", e))?;

    let rust_candidate = build_rust_candidate(&out, &rust_src);
    let python_candidate = build_python_candidate(&out, &py_src);
    let baselines = run_original_baseline(target, &cases, &work_root)?;
    let mut summaries: Vec<CandidateSummary> = Vec::new();
    let mut mismatches: Vec<DiffMismatch> = Vec::new();
    let mut failed_cases: BTreeSet<String> = BTreeSet::new();
    for cand in [&rust_candidate, &python_candidate] {
        let (summary, mm, failed_ids) = run_candidate(cand, &cases, &baselines, &work_root);
        summaries.push(summary);
        mismatches.extend(mm);
        failed_cases.extend(failed_ids);
    }
    mismatches.sort_by(|a, b| (a.case_id.as_str(), a.candidate.as_str(), a.step, a.field.as_str()).cmp(&(b.case_id.as_str(), b.candidate.as_str(), b.step, b.field.as_str())));
    let total_cases = cases.len();
    let failed = failed_cases.len().min(total_cases);
    let passed = total_cases.saturating_sub(failed);
    let critical_mismatches = mismatches.iter().filter(|m| m.critical).count();
    let pass_rate = if total_cases == 0 { 0.0 } else { passed as f64 / total_cases as f64 };
    let verdict = decide_verdict(total_cases, passed, critical_mismatches, guard.passed, threshold);
    let limitations = vec![
        "Differential verification compares the declared probe case suite only (stdout, stderr, exit codes and work-directory file snapshots); it does not prove behavioral equivalence for arbitrary inputs.".to_string(),
        "Clean-room Rust/Python skeletons are generated from the observed BehaviorSpecV2 I/O contract; no decompiled function bodies, disassembly or original target source are copied (clean-room-guard/1).".to_string(),
        "The target is the self-authored benign examples/behavior-test-app; arbitrary third-party targets require manually authored behavior specs and probe cases.".to_string(),
        "Only the work-directory ledger.txt file is observed; filesystem or OS side channels outside the work directory are not traced.".to_string(),
    ];
    let report = DifferentialReport {
        schema_version: 1, generated_at: now_iso(), target: canonical_display(target),
        target_sha256: evidence.target.sha256.clone(), spec_id: spec.spec_id.clone(), threshold, cases: total_cases, passed, failed, mismatches,
        candidates: summaries.clone(), clean_room_passed: guard.passed, critical_mismatches, pass_rate, verdict: verdict.clone(), limitations: limitations.clone(),
    };

    spec.differential = crate::behavior_spec::DifferentialSummary {
        cases: total_cases, passed, failed, threshold, critical_mismatches,
        candidate_kinds: summaries.iter().map(|c| c.kind.clone()).collect(), status: verdict.clone(),
    };
    apply_clean_room_report(&mut spec, &guard);
    spec.status = if verdict == "verified" { "verified".into() } else { "partial".into() };
    validate_behavior_spec(&spec, Some(&evidence))?;

    let spec_json_path = out.join("behavior-spec.v2.json");
    fs::write(&spec_json_path, serde_json::to_string_pretty(&spec).map_err(|e| e.to_string())? + "\n").map_err(|e| format!("write behavior spec: {}", e))?;
    let diff_json_path = out.join("differential-report.json");
    fs::write(&diff_json_path, serde_json::to_string_pretty(&report).map_err(|e| e.to_string())? + "\n").map_err(|e| format!("write differential report: {}", e))?;
    let diff_md_path = out.join("differential-report.md");
    fs::write(&diff_md_path, render_report_md(&report, &guard, &spec) + &format!("\n---\n\n{}", render_spec_md(&spec, &report))).map_err(|e| format!("write differential report markdown: {}", e))?;
    let spec_md_path = out.join("behavior-spec.md");
    fs::write(&spec_md_path, render_spec_md(&spec, &report)).map_err(|e| format!("write behavior spec markdown: {}", e))?;

    let artifacts: Vec<String> = [&evidence_path, &spec_json_path, &guard_path, &diff_json_path, &diff_md_path, &spec_md_path]
        .iter().map(|p| relative(&out, p)).collect();
    let _ = fs::remove_dir_all(&work_root);
    let _ = sha256_hex; // artifacts are content-addressed by callers when needed
    Ok(BehaviorDiffRun { out_dir: out.to_string_lossy().to_string(), evidence, spec, clean_room: guard, differential: report, artifacts })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step_run(exit_code: i32, stdout: &str, stderr: &str, files: &[(&str, &str)]) -> StepRun {
        StepRun {
            exit_code, stdout: stdout.into(), stderr: stderr.into(),
            files: files.iter().map(|(p, c)| ObservedFile { path: (*p).into(), exists: true, bytes: c.len(), sha256: sha256_hex(c.as_bytes()), text: Some((*c).into()) }).collect(),
        }
    }

    #[test]
    fn verdict_gate_requires_threshold_and_no_critical_mismatch() {
        assert_eq!(decide_verdict(10, 10, 0, true, 1.0), "verified");
        assert_eq!(decide_verdict(10, 9, 0, true, 1.0), "partial");
        assert_eq!(decide_verdict(10, 9, 0, true, 0.9), "verified");
        assert_eq!(decide_verdict(10, 10, 1, true, 0.5), "partial");
        assert_eq!(decide_verdict(10, 10, 0, false, 1.0), "partial");
        assert_eq!(decide_verdict(0, 0, 0, true, 1.0), "partial");
    }

    #[test]
    fn compare_step_reports_exit_stdout_stderr_and_file_mismatches() {
        let argv = vec!["put".to_string(), "a".to_string(), "1".to_string()];
        let expected = step_run(0, "OK put a 1\n", "", &[("ledger.txt", "a=1\n")]);
        let actual = step_run(2, "OK put a 2\n", "ERR bad\n", &[("ledger.txt", "a=2\n")]);
        let mm = compare_step("case1", "rust", 1, &argv, &expected, &actual, true);
        let fields: BTreeSet<&str> = mm.iter().map(|m| m.field.as_str()).collect();
        assert!(fields.contains("exitCode"));
        assert!(fields.contains("stdout"));
        assert!(fields.contains("stderr"));
        assert!(fields.contains("file:ledger.txt"));
        assert!(mm.iter().all(|m| m.critical));
        let missing = step_run(0, "OK put a 1\n", "", &[]);
        let mm2 = compare_step("case1", "python", 1, &argv, &expected, &missing, false);
        assert!(mm2.iter().any(|m| m.field == "file:ledger.txt" && m.expected.starts_with("bytes=") && m.actual == "absent"));
        assert!(mm2.iter().all(|m| !m.critical));
        let clean = compare_step("case1", "rust", 1, &argv, &expected, &expected, true);
        assert!(clean.is_empty());
    }

    #[test]
    fn differential_report_exposes_required_fields_and_verdict() {
        let report = DifferentialReport {
            schema_version: 1, generated_at: "2026-01-01T00:00:00Z".into(), target: "behavior-test-app.exe".into(),
            target_sha256: "a".repeat(64), spec_id: "bspec_test".into(), threshold: 1.0, cases: 10, passed: 10, failed: 0,
            mismatches: vec![], candidates: vec![], clean_room_passed: true, critical_mismatches: 0, pass_rate: 1.0,
            verdict: "verified".into(), limitations: vec!["declared cases only".into()],
        };
        let v = serde_json::to_value(&report).unwrap();
        assert_eq!(v["cases"], 10);
        assert_eq!(v["passed"], 10);
        assert_eq!(v["failed"], 0);
        assert_eq!(v["mismatches"], serde_json::json!([]));
        assert_eq!(v["verdict"], "verified");
        assert_eq!(v["cleanRoomPassed"], true);
        let txt = serde_json::to_string(&report).unwrap();
        for key in ["\"cases\"", "\"passed\"", "\"failed\"", "\"mismatches\""] { assert!(txt.contains(key)); }
        assert!(crate::behavior_spec::CleanRoomSpec { guard_version: CLEAN_ROOM_GUARD_VERSION.into(), source_policy: "observed-behavior-only".into(), decompiled_body_pasted: false, generated_from_evidence_only: true, checks: vec![], passed: true }.passed);
    }
}

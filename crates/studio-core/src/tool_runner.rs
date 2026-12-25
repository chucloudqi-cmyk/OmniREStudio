//! WS5 unified tool-run result and the official open-source Ghidra headless adapter.
//!
//! Ghidra is not bundled: the adapter discovers a user-installed Ghidra distribution
//! (`OMNI_GHIDRA_HOME`, `GHIDRA_HOME`, `OMNI_GHIDRA_ANALYZE_HEADLESS` or `analyzeHeadless` on
//! PATH), runs `analyzeHeadless` with the embedded `ExportFunctions.java` script and returns a
//! uniform `ToolRunResult`. When Ghidra is unavailable, all seven fields are still present and
//! `coverage="unavailable"` with a concrete `unavailableReason`.

use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use crate::util::{sha256_file, sha256_hex};

pub const GHIDRA_TOOL_NAME: &str = "ghidra-headless";
pub const GHIDRA_LICENSE: &str = "Apache-2.0";
pub const GHIDRA_TOOL_PACK_ID: &str = "org.omnire.ghidra-headless";
pub const GHIDRA_EXPORT_SCRIPT: &str = include_str!("../../../scripts/ghidra/ExportFunctions.java");

pub const COVERAGE_UNAVAILABLE: &str = "unavailable";
pub const COVERAGE_INVENTORY: &str = "function-inventory";
pub const COVERAGE_DECOMPILE: &str = "function-decompilation";

/// Uniform result returned by official tool adapters (currently the Ghidra headless adapter).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolRunResult {
    pub tool: String,
    pub version: String,
    pub license: String,
    pub input_hash: String,
    pub output_hash: Option<String>,
    pub coverage: String,
    pub unavailable_reason: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GhidraHeadlessMode { Inventory, Decompile }

impl GhidraHeadlessMode {
    pub fn script_arg(self) -> &'static str {
        match self { GhidraHeadlessMode::Inventory => "inventory", GhidraHeadlessMode::Decompile => "decompile" }
    }
    pub fn coverage(self) -> &'static str {
        match self { GhidraHeadlessMode::Inventory => COVERAGE_INVENTORY, GhidraHeadlessMode::Decompile => COVERAGE_DECOMPILE }
    }
    pub fn output_file_name(self) -> &'static str {
        match self { GhidraHeadlessMode::Inventory => "ghidra-inventory.json", GhidraHeadlessMode::Decompile => "ghidra-decompile.json" }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "inventory" => Some(GhidraHeadlessMode::Inventory),
            "decompile" => Some(GhidraHeadlessMode::Decompile),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct GhidraHeadlessRequest {
    pub input: PathBuf,
    pub work_dir: PathBuf,
    pub mode: GhidraHeadlessMode,
    pub timeout_ms: u64,
}

#[derive(Clone, Debug)]
pub struct GhidraHeadlessAdapter {
    pub home: PathBuf,
    pub analyze_headless: PathBuf,
    pub version: String,
    pub license: &'static str,
}

fn ghidra_version(home: &Path) -> String {
    for rel in ["Ghidra/application.properties", "application.properties"] {
        if let Ok(text) = fs::read_to_string(home.join(rel)) {
            for line in text.lines() {
                let line = line.trim();
                if let Some(v) = line.strip_prefix("application.version=") {
                    let v = v.trim();
                    if !v.is_empty() { return v.to_string(); }
                }
            }
        }
    }
    if let Some(name) = home.file_name().and_then(|s| s.to_str()) {
        if let Some(rest) = name.strip_prefix("ghidra_") {
            let v: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
            if !v.is_empty() { return v; }
        }
    }
    "unknown".into()
}

fn home_from_exe(exe: &Path) -> PathBuf {
    let parent = exe.parent().unwrap_or_else(|| Path::new("."));
    if parent.file_name().map(|n| n.to_string_lossy().eq_ignore_ascii_case("support")).unwrap_or(false) {
        parent.parent().unwrap_or(parent).to_path_buf()
    } else {
        parent.to_path_buf()
    }
}

fn analyze_headless_under(home: &Path) -> Option<PathBuf> {
    for rel in ["support/analyzeHeadless.bat", "support/analyzeHeadless.cmd", "support/analyzeHeadless", "support/analyzeHeadless.sh", "analyzeHeadless.bat", "analyzeHeadless.cmd", "analyzeHeadless"] {
        let p = home.join(rel);
        if p.is_file() { return Some(p); }
    }
    None
}

impl GhidraHeadlessAdapter {
    /// Discover a user-installed Ghidra headless distribution. No Ghidra binaries are bundled.
    pub fn discover(explicit_home: Option<&Path>) -> Result<Self, String> {
        if let Some(home) = explicit_home {
            if let Some(exe) = analyze_headless_under(home) {
                let version = ghidra_version(home);
                return Ok(Self { home: home.to_path_buf(), analyze_headless: exe, version, license: GHIDRA_LICENSE });
            }
            return Err(format!("ghidra analyzeHeadless not found under {}", home.display()));
        }
        if let Some(v) = env::var_os("OMNI_GHIDRA_ANALYZE_HEADLESS") {
            let exe = PathBuf::from(v);
            if exe.is_file() {
                let home = home_from_exe(&exe);
                let version = ghidra_version(&home);
                return Ok(Self { home, analyze_headless: exe, version, license: GHIDRA_LICENSE });
            }
        }
        for key in ["OMNI_GHIDRA_HOME", "GHIDRA_HOME", "GHIDRA_INSTALL_DIR"] {
            if let Ok(v) = env::var(key) {
                let home = PathBuf::from(v.trim());
                if !v.trim().is_empty() {
                    if let Some(exe) = analyze_headless_under(&home) {
                        let version = ghidra_version(&home);
                        return Ok(Self { home, analyze_headless: exe, version, license: GHIDRA_LICENSE });
                    }
                }
            }
        }
        if let Some(paths) = env::var_os("PATH") {
            for dir in env::split_paths(&paths) {
                for name in ["analyzeHeadless.bat", "analyzeHeadless.cmd", "analyzeHeadless"] {
                    let exe = dir.join(name);
                    if exe.is_file() {
                        let home = home_from_exe(&exe);
                        let version = ghidra_version(&home);
                        return Ok(Self { home, analyze_headless: exe, version, license: GHIDRA_LICENSE });
                    }
                }
            }
        }
        Err("ghidra headless not available (set OMNI_GHIDRA_HOME / GHIDRA_HOME or add analyzeHeadless to PATH)".into())
    }

    fn command(&self, args: &[OsString]) -> Command {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let is_batch = self.analyze_headless.extension()
                .map(|e| { let s = e.to_string_lossy().to_ascii_lowercase(); s == "bat" || s == "cmd" })
                .unwrap_or(false);
            if is_batch {
                // cmd.exe /D /S /C "<whole command line>" requires an extra outer quote pair
                // so paths containing spaces are preserved after cmd strips the outer quotes.
                let mut line = format!("\"{}\"", self.analyze_headless.display());
                for a in args {
                    line.push(' ');
                    line.push('"');
                    line.push_str(&a.to_string_lossy().replace('"', "\\\""));
                    line.push('"');
                }
                let mut c = Command::new("cmd.exe");
                c.arg("/D").arg("/S").arg("/C");
                c.raw_arg(format!("\"{}\"", line));
                return c;
            }
        }
        let mut c = Command::new(&self.analyze_headless);
        c.args(args);
        c
    }

    fn unavailable(&self, input_hash: String, reason: String) -> ToolRunResult {
        ToolRunResult {
            tool: GHIDRA_TOOL_NAME.into(), version: self.version.clone(), license: self.license.into(),
            input_hash, output_hash: None, coverage: COVERAGE_UNAVAILABLE.into(), unavailable_reason: Some(reason),
        }
    }

    /// Execute the requested headless mode with a precomputed input hash.
    pub fn run_with_hash(&self, request: &GhidraHeadlessRequest, input_hash: String) -> ToolRunResult {
        if !request.input.is_file() {
            return self.unavailable(input_hash, format!("input file not found: {}", request.input.display()));
        }
        let work = &request.work_dir;
        let project_dir = work.join("project");
        let script_dir = work.join("scripts");
        let out_file = work.join(request.mode.output_file_name());
        let stdout_log = work.join("analyzeHeadless.stdout.log");
        let stderr_log = work.join("analyzeHeadless.stderr.log");
        if let Err(e) = fs::create_dir_all(work) {
            return self.unavailable(input_hash, format!("create work dir {}: {}", work.display(), e));
        }
        let _ = fs::remove_dir_all(&project_dir);
        let _ = fs::remove_file(&out_file);
        if let Err(e) = fs::create_dir_all(&project_dir).and_then(|_| fs::create_dir_all(&script_dir)) {
            return self.unavailable(input_hash, format!("prepare work dirs: {}", e));
        }
        if let Err(e) = fs::write(script_dir.join("ExportFunctions.java"), GHIDRA_EXPORT_SCRIPT) {
            return self.unavailable(input_hash, format!("write ExportFunctions.java: {}", e));
        }
        let stdout_file = match fs::File::create(&stdout_log) { Ok(f) => f, Err(e) => return self.unavailable(input_hash, format!("create stdout log: {}", e)) };
        let stderr_file = match fs::File::create(&stderr_log) { Ok(f) => f, Err(e) => return self.unavailable(input_hash, format!("create stderr log: {}", e)) };
        let args: Vec<OsString> = vec![
            project_dir.clone().into_os_string(), OsString::from("OmniREHeadless"),
            OsString::from("-import"), request.input.clone().into_os_string(),
            OsString::from("-overwrite"), OsString::from("-deleteProject"),
            OsString::from("-scriptPath"), script_dir.clone().into_os_string(),
            OsString::from("-postScript"), OsString::from("ExportFunctions.java"),
            out_file.clone().into_os_string(), OsString::from(request.mode.script_arg()),
        ];
        let mut cmd = self.command(&args);
        cmd.stdout(Stdio::from(stdout_file)).stderr(Stdio::from(stderr_file));
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return self.unavailable(input_hash, format!("spawn {}: {}", self.analyze_headless.display(), e)),
        };
        let timeout_ms = request.timeout_ms.max(1_000);
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return self.unavailable(input_hash, format!("ghidra-headless timed out after {} ms", timeout_ms));
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return self.unavailable(input_hash, format!("wait for analyzeHeadless: {}", e));
                }
            }
        };
        if !status.success() {
            let tail = read_log_tail(&stderr_log, 500);
            let out_tail = read_log_tail(&stdout_log, 250);
            let mut reason = format!("ghidra-headless exited with code {:?}", status.code());
            if !tail.is_empty() { reason.push_str(&format!("; stderr: {}", tail)); }
            if !out_tail.is_empty() { reason.push_str(&format!("; stdout: {}", out_tail)); }
            return self.unavailable(input_hash, reason);
        }
        let bytes = match fs::read(&out_file) {
            Ok(b) => b,
            Err(e) => return self.unavailable(input_hash, format!("ghidra-headless produced no output {}: {}", out_file.display(), e)),
        };
        let parsed = serde_json::from_slice::<serde_json::Value>(&bytes);
        match parsed {
            Ok(v) if v.get("functions").and_then(|f| f.as_array()).is_some() => {
                ToolRunResult {
                    tool: GHIDRA_TOOL_NAME.into(), version: self.version.clone(), license: self.license.into(),
                    input_hash, output_hash: Some(sha256_hex(&bytes)), coverage: request.mode.coverage().into(),
                    unavailable_reason: None,
                }
            }
            _ => self.unavailable(input_hash, format!("ghidra script output {} is missing a valid functions array", out_file.display())),
        }
    }

    pub fn run(&self, request: &GhidraHeadlessRequest) -> ToolRunResult {
        match sha256_file(&request.input) {
            Ok(h) => self.run_with_hash(request, h),
            Err(e) => self.unavailable(String::new(), format!("cannot hash input: {}", e)),
        }
    }
}

fn read_log_tail(path: &Path, max_chars: usize) -> String {
    let text = fs::read_to_string(path).unwrap_or_default();
    let cleaned: String = text.chars().rev().take(max_chars).collect::<String>().chars().rev().collect();
    cleaned.trim().replace('\n', " | ")
}

/// Convenience entry: always returns a complete `ToolRunResult`; failures are represented in
/// `unavailableReason` instead of panicking or inventing coverage.
pub fn run_ghidra_headless(input: &Path, work_dir: &Path, mode: GhidraHeadlessMode, ghidra_home: Option<&Path>, timeout_ms: u64) -> ToolRunResult {
    if !input.is_file() {
        return ToolRunResult {
            tool: GHIDRA_TOOL_NAME.into(), version: "unavailable".into(), license: GHIDRA_LICENSE.into(),
            input_hash: String::new(), output_hash: None, coverage: COVERAGE_UNAVAILABLE.into(),
            unavailable_reason: Some(format!("input file not found: {}", input.display())),
        };
    }
    let input_hash = match sha256_file(input) {
        Ok(h) => h,
        Err(e) => return ToolRunResult {
            tool: GHIDRA_TOOL_NAME.into(), version: "unavailable".into(), license: GHIDRA_LICENSE.into(),
            input_hash: String::new(), output_hash: None, coverage: COVERAGE_UNAVAILABLE.into(),
            unavailable_reason: Some(format!("cannot hash input: {}", e)),
        },
    };
    let adapter = match GhidraHeadlessAdapter::discover(ghidra_home) {
        Ok(a) => a,
        Err(e) => return ToolRunResult {
            tool: GHIDRA_TOOL_NAME.into(), version: "not-installed".into(), license: GHIDRA_LICENSE.into(),
            input_hash, output_hash: None, coverage: COVERAGE_UNAVAILABLE.into(), unavailable_reason: Some(e),
        },
    };
    adapter.run_with_hash(&GhidraHeadlessRequest { input: input.to_path_buf(), work_dir: work_dir.to_path_buf(), mode, timeout_ms }, input_hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("omni-ghidra-test-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p); fs::create_dir_all(&p).unwrap(); p
    }

    fn write_fake_home(home: &Path, version: &str, fail_code: i32) {
        fs::create_dir_all(home.join("Ghidra")).unwrap();
        fs::write(home.join("Ghidra/application.properties"), format!("application.version={}\n", version)).unwrap();
        fs::create_dir_all(home.join("support")).unwrap();
        #[cfg(windows)]
        {
            let mut bat = String::new();
            bat.push_str("@echo off\r\nsetlocal\r\nset \"OUT=\"\r\nset \"MODE=\"\r\n");
            bat.push_str(":loop\r\nif \"%~1\"==\"\" goto done\r\nif \"%~1\"==\"-postScript\" goto post\r\nshift\r\ngoto loop\r\n");
            bat.push_str(":post\r\nshift\r\nshift\r\nset \"OUT=%~1\"\r\nshift\r\nset \"MODE=%~1\"\r\n");
            bat.push_str(":done\r\n");
            if fail_code == 0 {
                bat.push_str("if \"%OUT%\"==\"\" exit /b 3\r\n");
                bat.push_str("echo {\"functions\":[{\"entry\":\"0x401000\",\"name\":\"main\",\"size\":42}],\"mode\":\"%MODE%\",\"fake\":true}>\"%OUT%\"\r\n");
                bat.push_str("exit /b 0\r\n");
            } else {
                bat.push_str("echo fake ghidra failure >&2\r\n");
                bat.push_str(&format!("exit /b {}\r\n", fail_code));
            }
            fs::write(home.join("support/analyzeHeadless.bat"), bat).unwrap();
        }
        #[cfg(not(windows))]
        {
            let mut sh = String::from("#!/bin/sh\nOUT=\"\"\nMODE=\"\"\n");
            sh.push_str("while [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-postScript\" ]; then OUT=\"$3\"; MODE=\"$4\"; break; fi\n  shift\ndone\n");
            if fail_code == 0 {
                sh.push_str("if [ -z \"$OUT\" ]; then exit 3; fi\n");
                sh.push_str("printf '{\"functions\":[{\"entry\":\"0x401000\",\"name\":\"main\",\"size\":42}],\"mode\":\"%s\",\"fake\":true}\\n' \"$MODE\" > \"$OUT\"\n");
                sh.push_str("exit 0\n");
            } else {
                sh.push_str(&format!("echo fake ghidra failure >&2\nexit {}\n", fail_code));
            }
            let path = home.join("support/analyzeHeadless");
            fs::write(&path, sh).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perm = fs::metadata(&path).unwrap().permissions();
                perm.set_mode(0o755);
                fs::set_permissions(&path, perm).unwrap();
            }
        }
    }

    #[test]
    fn tool_run_result_serializes_all_required_fields() {
        let r = ToolRunResult {
            tool: GHIDRA_TOOL_NAME.into(), version: "11.3.2".into(), license: GHIDRA_LICENSE.into(),
            input_hash: "a".repeat(64), output_hash: Some("b".repeat(64)),
            coverage: COVERAGE_DECOMPILE.into(), unavailable_reason: None,
        };
        let v = serde_json::to_value(&r).unwrap();
        for key in ["tool", "version", "license", "inputHash", "outputHash", "coverage", "unavailableReason"] {
            assert!(v.get(key).is_some(), "missing field {}", key);
        }
        assert_eq!(v["tool"], "ghidra-headless");
        assert_eq!(v["license"], "Apache-2.0");
        assert_eq!(v["coverage"], "function-decompilation");
        let unavailable = ToolRunResult { output_hash: None, unavailable_reason: Some("missing".into()), ..r };
        let uv = serde_json::to_value(&unavailable).unwrap();
        assert!(uv["outputHash"].is_null());
        assert_eq!(uv["unavailableReason"], "missing");
    }

    #[test]
    fn missing_ghidra_install_is_reported_not_invented() {
        let base = tmp_dir("missing");
        let input = base.join("sample.bin");
        fs::write(&input, b"benign input bytes").unwrap();
        let missing_home = base.join("no-ghidra-here");
        assert!(GhidraHeadlessAdapter::discover(Some(&missing_home)).is_err());
        let res = run_ghidra_headless(&input, &base.join("work"), GhidraHeadlessMode::Decompile, Some(&missing_home), 5_000);
        assert_eq!(res.tool, "ghidra-headless");
        assert_eq!(res.license, "Apache-2.0");
        assert_eq!(res.input_hash, sha256_hex(b"benign input bytes"));
        assert!(res.output_hash.is_none());
        assert_eq!(res.coverage, "unavailable");
        let reason = res.unavailable_reason.unwrap_or_default();
        assert!(reason.contains("analyzeHeadless"), "reason: {}", reason);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fake_ghidra_install_runs_headless_and_returns_unified_result() {
        let base = tmp_dir("fake");
        let home = base.join("ghidra 11.3.2 PUBLIC");
        write_fake_home(&home, "11.3.2", 0);
        let input = base.join("target.bin");
        fs::write(&input, b"fake target for ghidra adapter").unwrap();
        let work = base.join("work");
        let res = run_ghidra_headless(&input, &work, GhidraHeadlessMode::Decompile, Some(&home), 30_000);
        assert!(res.unavailable_reason.is_none(), "unexpected unavailable: {:?}", res.unavailable_reason);
        assert_eq!(res.tool, "ghidra-headless");
        assert_eq!(res.version, "11.3.2");
        assert_eq!(res.license, "Apache-2.0");
        assert_eq!(res.input_hash, sha256_hex(b"fake target for ghidra adapter"));
        assert_eq!(res.coverage, "function-decompilation");
        let out_path = work.join("ghidra-decompile.json");
        let bytes = fs::read(&out_path).unwrap();
        assert_eq!(res.output_hash.as_deref(), Some(sha256_hex(&bytes).as_str()));
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["functions"].as_array().unwrap().len(), 1);
        assert_eq!(v["mode"], "decompile");
        assert!(work.join("scripts/ExportFunctions.java").is_file());
        let inventory = run_ghidra_headless(&input, &base.join("work-inv"), GhidraHeadlessMode::Inventory, Some(&home), 30_000);
        assert_eq!(inventory.coverage, "function-inventory");
        assert!(inventory.unavailable_reason.is_none());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn fake_ghidra_nonzero_exit_is_unavailable_with_reason() {
        let base = tmp_dir("fail");
        let home = base.join("ghidra-fail");
        write_fake_home(&home, "11.9.9", 7);
        let input = base.join("target.bin");
        fs::write(&input, b"data").unwrap();
        let res = run_ghidra_headless(&input, &base.join("work"), GhidraHeadlessMode::Inventory, Some(&home), 30_000);
        assert_eq!(res.coverage, "unavailable");
        assert!(res.output_hash.is_none());
        let reason = res.unavailable_reason.unwrap_or_default();
        assert!(reason.contains("exited with code") && reason.contains("7"), "reason: {}", reason);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_input_is_unavailable() {
        let base = tmp_dir("noinput");
        let res = run_ghidra_headless(&base.join("absent.bin"), &base.join("work"), GhidraHeadlessMode::Inventory, None, 1_000);
        assert_eq!(res.coverage, "unavailable");
        assert!(res.unavailable_reason.unwrap_or_default().contains("input file not found"));
        let _ = fs::remove_dir_all(&base);
    }
}

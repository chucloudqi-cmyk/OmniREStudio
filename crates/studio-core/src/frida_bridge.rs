use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use crate::guest_runner::GuestSession;
use crate::sample_disk::create_sample_fat_disk_with_extras;
use crate::util::{now_iso, sha256_hex};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmedClaim {
    pub claim_category: String, pub from_status: String, pub to_status: String,
    pub evidence_apis: Vec<String>, pub representative_calls: Vec<serde_json::Value>,
    pub sample_sha256: String, pub reason: String, pub trust: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct FridaHookReport {
    pub schema_version: u32, pub status: String,
    pub sample_file: String, pub sample_sha256: String, pub payload_dir: String,
    pub guest_os: String, pub guest_arch: String, pub accelerator: String,
    pub host_port: u16, pub frida_client_version: String, pub frida_server: String,
    pub launched_pid: Option<u32>, pub total_hook_calls: usize,
    pub distinct_apis: Vec<String>, pub api_counts: BTreeMap<String, usize>,
    pub hook_calls: Vec<serde_json::Value>, pub confirmed_claims: Vec<ConfirmedClaim>,
    pub client_report_path: String, pub report_path: String, pub log_path: String,
    pub events: Vec<String>, pub limitations: Vec<String>, pub finished_at: String,
}

fn pick_port() -> Result<u16, String> {
    let l = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind free port: {}", e))?;
    let p = l.local_addr().map_err(|e| e.to_string())?.port(); drop(l); Ok(p)
}

fn category_for_api(api: &str) -> Option<&'static str> {
    match api {
        "CreateFileW" | "CreateFileA" | "CreateFile2" | "FindFirstFileW" => Some("file-system"),
        "LoadLibraryW" | "LoadLibraryExW" | "GetProcAddress" => Some("dynamic-load"),
        "RegOpenKeyExW" | "RegQueryValueExW" | "RegCreateKeyExW" | "RegSetValueExW" => Some("registry"),
        "CreateProcessW" | "ShellExecuteExW" | "ShellExecuteW" => Some("process-control"),
        "MessageBoxW" | "CreateWindowExW" => Some("gui"),
        "SteamAPI_Init" | "SteamAPI_RestartAppIfNecessary" | "SteamAPI_Shutdown" => Some("steam-runtime"),
        _ => None,
    }
}

fn fw_log(path: &Path, events: &mut Vec<String>, msg: impl Into<String>) {
    let m = msg.into(); events.push(m.clone());
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) { let _ = writeln!(f, "[{}] {}", now_iso(), m); }
}

/// Boot an isolated Windows guest, launch a bundled frida-server inside it over a restricted hostfwd channel,
/// spawn the target under Frida, and capture real Win32 API calls with arguments.
pub fn run_guest_frida_loop(
    image: &Path, accel: &str, memory_mb: u64, work_dir: &Path, boot_timeout: Duration,
    sample_path: &Path, payload_dir: &Path, frida_dir: &Path, duration_secs: u64,
) -> Result<FridaHookReport, String> {
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    if !sample_path.is_file() { return Err(format!("sample file not found: {}", sample_path.display())); }
    if !payload_dir.is_dir() { return Err(format!("payload dir not found: {}", payload_dir.display())); }
    let server = frida_dir.join("frida-server.exe");
    let probe_py = frida_dir.join("frida_probe.py");
    let python = frida_dir.join("python").join("python.exe");
    let pylibs = frida_dir.join("pylibs");
    for req in [&server, &probe_py, &python, &pylibs] { if !req.exists() { return Err(format!("bundled Frida runtime component missing: {}", req.display())); } }
    fs::create_dir_all(work_dir).map_err(|e| e.to_string())?;
    let log_path = work_dir.join("frida-loop.log"); let _ = fs::remove_file(&log_path);
    let report_path = work_dir.join("frida-hook-report.json");
    let client_report_path = work_dir.join("frida-client.json");
    let qemu_log = work_dir.join("qemu-frida-loop.log");
    let disk_path = work_dir.join("frida-sample-disk.img");
    let mut events: Vec<String> = Vec::new();
    let sample_file = sample_path.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_else(|| "sample.exe".into());
    let sample_sha = sha256_hex(&fs::read(sample_path).map_err(|e| format!("read sample: {}", e))?);
    let sample_low = sample_file.to_lowercase();
    fw_log(&log_path, &mut events, format!("frida loop start: sample={} sha256={} payload={} frida_dir={}", sample_file, sample_sha, payload_dir.display(), frida_dir.display()));
    // Build disposable FAT32 scratch disk with payload + frida-server + launch script.
    let cmd_text = "@echo off\r\nstart \"\" \"D:\\frida-server.exe\" -l 0.0.0.0:27042\r\nexit /b 0\r\n".to_string();
    let fw_cmd = "@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -Command \"Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','D:\\FW.PS1'\"\r\nexit /b 0\r\n".to_string();
    let fw_ps = "New-NetFirewallRule -DisplayName 'OmniFrida' -Direction Inbound -Program 'D:\\frida-server.exe' -Action Allow -Profile Any -Protocol TCP -LocalPort 27042 | Out-Null\r\nStart-Sleep -Seconds 2\r\n".to_string();
    let (disk_size, files, _) = create_sample_fat_disk_with_extras(payload_dir, &[(server.clone(), "frida-server.exe".into())], &[("FRIDA.CMD", cmd_text), ("FW.CMD", fw_cmd), ("FW.PS1", fw_ps)], &disk_path)?;
    fw_log(&log_path, &mut events, format!("scratch FAT32 disk {} MB, {} files (payload + frida-server + FRIDA.CMD)", disk_size / 1048576, files));
    let host_port = pick_port()?;
    let mut session = match GuestSession::start_image_with_disk_frida(image, &disk_path, host_port, &qemu_log, accel, memory_mb, boot_timeout) {
        Ok(s) => s,
        Err(e) => { let _ = fs::remove_file(&disk_path); fw_log(&log_path, &mut events, format!("start_image failed: {}", e)); return Err(e); }
    };
    fw_log(&log_path, &mut events, format!("guest agent ready · hostfwd 127.0.0.1:{} -> guest 27042", host_port));
    let _ = session.ping().map_err(|e| format!("ping: {}", e))?;
    let sys = session.request("sysinfo", serde_json::json!({})).unwrap_or(serde_json::Value::Null);
    let guest_os = sys.get("os").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let guest_arch = sys.get("arch").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let base = session.request("proc_list", serde_json::json!({"limit": 500})).unwrap_or(serde_json::Value::Null);
    let base_count = base.get("processes").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0);
    fw_log(&log_path, &mut events, format!("baseline guest processes={}", base_count));
    std::thread::sleep(Duration::from_millis(1500));
    // Pre-authorize frida-server in Windows Firewall via an elevated helper (UAC accepted with Shift+Tab + Enter; default focus is No).
    session.qmp_type_command("d:\\fw.cmd")?;
    fw_log(&log_path, &mut events, "typed elevated firewall-rule command: d:\\fw.cmd");
    std::thread::sleep(Duration::from_millis(2500));
    session.qmp_shift_tab(); std::thread::sleep(Duration::from_millis(280)); session.qmp_tap_enter();
    std::thread::sleep(Duration::from_millis(1200));
    session.qmp_shift_tab(); std::thread::sleep(Duration::from_millis(250)); session.qmp_tap_enter();
    std::thread::sleep(Duration::from_millis(2400));
    session.qmp_type_command("d:\\frida.cmd")?;
    fw_log(&log_path, &mut events, "typed Run dialog command: d:\\frida.cmd");
    std::thread::sleep(Duration::from_millis(2600));
    let t0 = Instant::now(); let mut frida_seen = false;
    while t0.elapsed() < Duration::from_secs(18) {
        std::thread::sleep(Duration::from_millis(1400));
        let pl = session.request("proc_list", serde_json::json!({"limit": 500})).unwrap_or(serde_json::Value::Null);
        let names: Vec<String> = pl.get("processes").and_then(|v| v.as_array()).map(|a| a.iter().filter_map(|p| p.get("name").and_then(|v| v.as_str()).map(|s| s.to_lowercase())).collect()).unwrap_or_default();
        if names.iter().any(|n| n.contains("frida-server")) { frida_seen = true; break; }
    }
    fw_log(&log_path, &mut events, format!("frida-server.exe detected in guest: {}", frida_seen));
    // Repeatedly tap Enter over ~10s: accepts the Windows Defender Firewall prompt (default button = Allow) when it appears; harmless otherwise.
    std::thread::sleep(Duration::from_millis(1500));
    // Run bundled Frida Python client on host against restricted hostfwd.
    let target_arg = format!("D:\\{}", sample_low);
    let client_out_path = work_dir.join("frida-client.out"); let client_err_path = work_dir.join("frida-client.err");
    let out_file = fs::File::create(&client_out_path).map_err(|e| e.to_string())?; let err_file = fs::File::create(&client_err_path).map_err(|e| e.to_string())?;
    let mut child = Command::new(&python).arg(&probe_py).arg("--host").arg("127.0.0.1").arg("--port").arg(host_port.to_string())
        .arg("--target").arg(&target_arg).arg("--cwd").arg("D:\\").arg("--duration").arg(duration_secs.to_string()).arg("--out").arg(&client_report_path)
        .stdout(Stdio::from(out_file)).stderr(Stdio::from(err_file)).spawn().map_err(|e| format!("spawn bundled frida client: {}", e))?;
    let ct0 = Instant::now(); let mut exit_code = -1i32; let mut next_tap = Instant::now() + Duration::from_millis(700);
    loop {
        match child.try_wait() { Ok(Some(st)) => { exit_code = st.code().unwrap_or(-1); break; } Ok(None) => {}, Err(_) => break }
        if ct0.elapsed() > Duration::from_secs(55) { let _ = child.kill(); let _ = child.wait(); exit_code = -9; break; }
        let _ = next_tap;
        std::thread::sleep(Duration::from_millis(150));
    }
    let client_stdout = fs::read_to_string(&client_out_path).unwrap_or_default(); let client_stderr = fs::read_to_string(&client_err_path).unwrap_or_default();
    fw_log(&log_path, &mut events, format!("frida client exit={} stdout={} stderr={}", exit_code, client_stdout.chars().take(320).collect::<String>(), client_stderr.chars().take(240).collect::<String>()));
    let client_json: serde_json::Value = fs::read_to_string(&client_report_path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or(serde_json::Value::Null);
    let frida_client_version = client_json.get("fridaVersion").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let raw_messages = client_json.get("messages").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let mut calls: Vec<serde_json::Value> = Vec::new(); let mut api_counts: BTreeMap<String, usize> = BTreeMap::new();
    for m in &raw_messages {
        if m.get("type").and_then(|v| v.as_str()) != Some("send") { continue; }
        let p = m.get("payload").cloned().unwrap_or(serde_json::Value::Null);
        if p.get("type").and_then(|v| v.as_str()) != Some("api-call") { continue; }
        let api = p.get("api").and_then(|v| v.as_str()).unwrap_or("").to_string(); if api.is_empty() { continue; }
        *api_counts.entry(api.clone()).or_insert(0) += 1;
        if calls.len() < 240 {
            calls.push(serde_json::json!({"api": api, "module": p.get("module").cloned().unwrap_or(serde_json::Value::Null), "args": p.get("args").cloned().unwrap_or(serde_json::Value::Null), "ret": p.get("ret").cloned().unwrap_or(serde_json::Value::Null), "threadId": p.get("threadId").cloned().unwrap_or(serde_json::Value::Null), "ts": p.get("ts").cloned().unwrap_or(serde_json::Value::Null)}));
        }
    }
    let distinct_apis: Vec<String> = api_counts.keys().cloned().collect();
    let launched_pid = client_json.get("pid").and_then(|v| v.as_u64()).map(|v| v as u32);
    let mut by_cat: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for api in &distinct_apis { if let Some(c) = category_for_api(api) { by_cat.entry(c).or_default().push(api.clone()); } }
    let mut confirmed_claims: Vec<ConfirmedClaim> = Vec::new();
    for (cat, apis) in by_cat {
        let mut repcalls: Vec<serde_json::Value> = Vec::new();
        for api in &apis { if let Some(c) = calls.iter().find(|c| c.get("api").and_then(|v| v.as_str()) == Some(api.as_str())) { repcalls.push(c.clone()); } }
        confirmed_claims.push(ConfirmedClaim {
            claim_category: cat.to_string(), from_status: "Detected".into(), to_status: "Confirmed".into(), evidence_apis: apis.clone(), representative_calls: repcalls,
            sample_sha256: sample_sha.clone(), trust: "guest-observed-frida".into(),
            reason: format!("Runtime API call(s) [{}] observed with arguments via Frida Interceptor inside isolated Windows Guest; upgrades static 'Detected' category '{}' to 'Confirmed'. Confirmation applies to the observed runtime API behavior/category, not to every static clue statement.", apis.join(", "), cat),
        });
    }
    let status = if !calls.is_empty() && !distinct_apis.is_empty() { "confirmed" } else { "no_hooks" };
    if calls.is_empty() { fw_log(&log_path, &mut events, format!("frida client returned no API calls; errors={:?}", client_json.get("errors"))); }
    fw_log(&log_path, &mut events, format!("captured totalCalls={} storedCalls={} distinctApis={}", api_counts.values().sum::<usize>(), calls.len(), distinct_apis.len()));
    for c in &confirmed_claims { fw_log(&log_path, &mut events, format!("DETECTED -> CONFIRMED: {} via [{}]", c.claim_category, c.evidence_apis.join(", "))); }
    session.shutdown();
    let _ = fs::remove_file(&disk_path);
    let report = FridaHookReport {
        schema_version: 1, status: status.into(), sample_file, sample_sha256: sample_sha, payload_dir: payload_dir.to_string_lossy().to_string(),
        guest_os, guest_arch, accelerator: accel.into(), host_port, frida_client_version,
        frida_server: "bundled frida-server.exe (17.32.1)".into(), launched_pid, total_hook_calls: api_counts.values().sum(),
        distinct_apis, api_counts, hook_calls: calls, confirmed_claims, client_report_path: client_report_path.to_string_lossy().to_string(),
        report_path: report_path.to_string_lossy().to_string(), log_path: log_path.to_string_lossy().to_string(), events,
        limitations: vec![
            "Frida hooks cover a fixed Windows API allowlist (kernel32/advapi32/user32/shell32/steam_api64); not every API or internal function is intercepted.".into(),
            "Confirmed claims link runtime-observed API categories with arguments to static Detected categories; they do not prove intent or every static import clue.".into(),
            "Guest transport uses QEMU user-mode SLIRP with restrict=on and a single loopback hostfwd to guest frida-server TCP 27042; normal guest modes remain -nic none.".into(),
            "Frida server/client traffic is local-only and unauthenticated inside the disposable snapshot; no host network/internet is exposed to the guest.".into(),
        ],
        finished_at: now_iso(),
    };
    let _ = fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default());
    Ok(report)
}

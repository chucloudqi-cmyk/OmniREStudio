//! Guest-side self-authored render-target runner and evidence collector for M2/WS7.

use serde_json::{json, Value};
use std::fs;
use std::time::{Duration, Instant};

#[derive(Default, Debug)]
pub struct RenderRunState {
    pub frames: Vec<Value>,
    pub summary: Value,
    pub target: Option<String>,
}

impl RenderRunState {
    pub fn clear(&mut self) {
        self.frames.clear();
        self.summary = Value::Null;
        self.target = None;
    }
}

pub fn get_frame(state: &RenderRunState, index: usize) -> Result<Value, String> {
    state.frames.get(index).cloned().ok_or_else(|| format!("render frame index {} out of range (have {})", index, state.frames.len()))
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::io::Read;
    use std::process::{Command, Stdio};

    fn payload_str<'a>(payload: &'a Value, key: &str) -> Result<&'a str, String> {
        payload.get(key).and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or_else(|| format!("render payload missing string '{}'", key))
    }

    fn validate_exe_path(exe: &str) -> Result<(), String> {
        let low = exe.to_ascii_lowercase();
        if !low.ends_with(".exe") || exe.contains("..") || !low.starts_with("d:\\") {
            return Err(format!("render target exe path must be a d:\\*.exe path on the disposable payload disk, got '{}'", exe));
        }
        Ok(())
    }

    fn require_u64(rec: &Value, key: &str) -> Result<u64, String> {
        rec.get(key).and_then(|v| v.as_u64()).ok_or_else(|| format!("target record missing unsigned integer '{}': {}", key, rec))
    }

    fn enrich_target_frame(mut rec: Value, target: &str, epoch: &str) -> Result<Value, String> {
        let frame_id = rec.get("frameId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or_else(|| format!("{} target frame missing frameId", target))?.to_string();
        let _ = require_u64(&rec, "captureQpcTicks")?;
        let _ = require_u64(&rec, "presentQpcTicks")?;
        let _ = require_u64(&rec, "qpcFreqHz")?;
        let ph = rec.get("pixelHash").ok_or_else(|| format!("{} frame {} missing pixelHash", target, frame_id))?;
        let val = ph.get("value").and_then(|v| v.as_str()).unwrap_or("");
        if val.len() != 64 { return Err(format!("{} frame {} invalid pixelHash", target, frame_id)); }
        let qpc_freq = require_u64(&rec, "qpcFreqHz")?;
        let obj = rec.as_object_mut().ok_or("target frame record is not a JSON object")?;
        obj.insert("target".into(), json!(target));
        obj.insert("captureSource".into(), json!("guest-runtime"));
        obj.insert("guestQpcEpoch".into(), json!(epoch));
        obj.insert("guestQpcFreqHz".into(), json!(qpc_freq));
        // Ensure a Present event exists inside pipelineEvents and references the same frameId.
        let has_present = rec.get("pipelineEvents").and_then(|v| v.as_array()).map(|a| a.iter().any(|e| e.get("event").and_then(|v| v.as_str()) == Some("Present") && e.get("frameId").and_then(|v| v.as_str()) == Some(frame_id.as_str()))).unwrap_or(false);
        if !has_present { return Err(format!("{} frame {} has no matching Present pipelineEvent", target, frame_id)); }
        Ok(rec)
    }

    fn run_direct_target(exe: &str, target: &str, frames: u32, epoch: &str, state: &mut RenderRunState) -> Result<Value, String> {
        let output = Command::new(exe)
            .arg("--frames").arg(frames.to_string())
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("spawn {} target '{}': {}", target, exe, e))?;
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        if !output.status.success() {
            return Err(format!("{} target exited {:?}; stderr={}", target, output.status.code(), stderr.chars().take(500).collect::<String>()));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut records = Vec::new();
        for line in stdout.lines() {
            let line = line.trim();
            if line.starts_with('{') {
                let rec: Value = serde_json::from_str(line).map_err(|e| format!("{} target emitted invalid JSON line: {}", target, e))?;
                records.push(enrich_target_frame(rec, target, epoch)?);
            }
        }
        if records.len() != frames as usize {
            return Err(format!("{} target produced {} frames, expected {}", target, records.len(), frames));
        }
        let meta: Vec<Value> = records.iter().map(|r| json!({
            "frameId": r.get("frameId").cloned().unwrap_or(Value::Null),
            "captureQpcTicks": r.get("captureQpcTicks").cloned().unwrap_or(Value::Null),
            "presentQpcTicks": r.get("presentQpcTicks").cloned().unwrap_or(Value::Null),
            "pixelHash": r.get("pixelHash").and_then(|p| p.get("value")).cloned().unwrap_or(Value::Null),
        })).collect();
        state.frames = records;
        state.target = Some(target.to_string());
        let summary = json!({
            "target": target,
            "frameCount": state.frames.len(),
            "exitCode": output.status.code(),
            "captureBackend": if target == "d3d11" { "d3d11-pipeline-trace" } else { "d2d-pipeline-trace" },
            "fallbackUsed": false,
            "frames": meta,
        });
        state.summary = summary.clone();
        Ok(summary)
    }

    fn run_wgc_target(exe: &str, frames: u32, hold_ms: u64, backend_preference: &str, epoch: &str, state: &mut RenderRunState) -> Result<Value, String> {
        let parent = exe.rfind('\\').map(|i| &exe[..=i]).unwrap_or("d:\\");
        let evidence_path = format!("{}omni-wgc-evidence-{}.jsonl", parent, std::process::id());
        let _ = fs::remove_file(&evidence_path);
        let mut child = Command::new(exe)
            .arg("--frames").arg(frames.to_string())
            .arg("--hold-ms").arg(hold_ms.to_string())
            .arg("--evidence-file").arg(&evidence_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn wgc target '{}': {}", exe, e))?;
        let mut parsed_lines = 0usize;
        let mut exit_status: Option<std::process::ExitStatus> = None;
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut frames_collected: Vec<Value> = Vec::new();
        let mut capture_failure: Option<String> = None;
        while frames_collected.len() < frames as usize && Instant::now() < deadline {
            if let Ok(txt) = fs::read_to_string(&evidence_path) {
                let lines: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
                for (idx, line) in lines.iter().enumerate() {
                    if idx < parsed_lines { continue; }
                    let rec: Value = match serde_json::from_str(line) {
                        Ok(v) => v,
                        Err(_) => break, // partial final line; retry next poll
                    };
                    parsed_lines = idx + 1;
                    let frame_id = rec.get("frameId").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let hwnd = rec.get("hwnd").and_then(|v| v.as_i64()).ok_or_else(|| format!("wgc evidence frame {} missing hwnd", frame_id))?;
                    let present_tick = require_u64(&rec, "presentQpcTicks")?;
                    let captured = match crate::render_capture_guest::capture_window_with_chain(hwnd as isize, backend_preference) {
                        Ok(c) => c,
                        Err(e) => { capture_failure = Some(format!("frame {} capture failed: {}", frame_id, e)); break; }
                    };
                    let (pixel_hash, canonical_bytes) = crate::ws7_hash::compute_pixel_hash_bgra8(
                        &captured.pixels, captured.width, captured.height, captured.row_pitch, &captured.source_format, "srgb",
                    )?;
                    let freq = crate::qpc_guest::frequency()?;
                    let method = crate::render_capture_guest::backend_method_label(&captured.backend);
                    let frame = json!({
                        "frameId": frame_id.clone(),
                        "target": "wgc",
                        "captureSource": "guest-runtime",
                        "guestQpcEpoch": epoch,
                        "guestQpcFreqHz": freq,
                        "qpcFreqHz": freq,
                        "captureQpcTicks": captured.capture_qpc_ticks,
                        "presentQpcTicks": present_tick,
                        "width": captured.width,
                        "height": captured.height,
                        "rowPitch": captured.row_pitch,
                        "sourceFormat": captured.source_format,
                        "colorSpace": "srgb",
                        "alphaMode": "straight",
                        "pixelStatus": "available",
                        "pixelHash": {
                            "algorithm": "sha256",
                            "domain": "omni-render-pixel/v1",
                            "value": pixel_hash,
                            "width": captured.width,
                            "height": captured.height,
                            "rowPitch": captured.row_pitch,
                            "sourceFormat": captured.source_format,
                            "colorSpace": "srgb",
                            "alphaMode": "straight",
                            "canonicalBytes": canonical_bytes
                        },
                        "presentEvent": {
                            "event": "Present",
                            "frameId": frame_id.clone(),
                            "guestQpcTicks": present_tick,
                            "presenter": rec.get("presenter").cloned().unwrap_or(Value::Null),
                            "source": "wgc-target-evidence"
                        },
                        "captureBackend": captured.backend,
                        "requestedBackend": captured.requested_backend.clone(),
                        "fallbackUsed": captured.fallback_used,
                        "fallbackReason": captured.fallback_reason,
                        "backendAttempts": captured.attempts,
                        "pipelineEvents": [],
                        "apiCoverage": {
                            "status": "partial",
                            "methodsObserved": [method, "self-authored target Present tick"],
                            "missing": ["full Windows.Graphics.Capture API coverage", "D3D11/D2D draw-call pipeline hooks"]
                        }
                    });
                    frames_collected.push(frame);
                }
            }
            if capture_failure.is_some() { break; }
            if frames_collected.len() >= frames as usize { break; }
            if exit_status.is_none() {
                if let Ok(Some(st)) = child.try_wait() { exit_status = Some(st); }
            }
            if exit_status.is_some() && parsed_lines >= frames as usize { break; }
            std::thread::sleep(Duration::from_millis(8));
        }
        let mut stderr = String::new();
        if let Some(mut e) = child.stderr.take() { let _ = e.read_to_string(&mut stderr); }
        if frames_collected.len() < frames as usize {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&evidence_path);
            let why = capture_failure.unwrap_or_else(|| format!("wgc target produced {}/{} frames; stderr={}", frames_collected.len(), frames, stderr.chars().take(500).collect::<String>()));
            return Err(why);
        }
        // Give the target time to exit cleanly after its final hold; kill if it overruns.
        let wait_deadline = Instant::now() + Duration::from_secs(8);
        while exit_status.is_none() && Instant::now() < wait_deadline {
            if let Ok(Some(st)) = child.try_wait() { exit_status = Some(st); break; }
            std::thread::sleep(Duration::from_millis(15));
        }
        if exit_status.is_none() {
            let _ = child.kill();
            exit_status = child.wait().ok();
        }
        let _ = fs::remove_file(&evidence_path);
        let backend = frames_collected.first().and_then(|f| f.get("captureBackend")).and_then(|v| v.as_str()).unwrap_or("unknown").to_string();
        let fallback_used = frames_collected.iter().any(|f| f.get("fallbackUsed").and_then(|v| v.as_bool()) == Some(true));
        let fallback_reason = frames_collected.first().and_then(|f| f.get("fallbackReason")).and_then(|v| v.as_str()).map(|s| s.to_string());
        let meta: Vec<Value> = frames_collected.iter().map(|r| json!({
            "frameId": r.get("frameId").cloned().unwrap_or(Value::Null),
            "captureQpcTicks": r.get("captureQpcTicks").cloned().unwrap_or(Value::Null),
            "presentQpcTicks": r.get("presentQpcTicks").cloned().unwrap_or(Value::Null),
            "pixelHash": r.get("pixelHash").and_then(|p| p.get("value")).cloned().unwrap_or(Value::Null),
            "captureBackend": r.get("captureBackend").cloned().unwrap_or(Value::Null),
            "fallbackUsed": r.get("fallbackUsed").cloned().unwrap_or(Value::Null),
            "backendAttempts": r.get("backendAttempts").cloned().unwrap_or(Value::Null),
        })).collect();
        state.frames = frames_collected;
        state.target = Some("wgc".into());
        let summary = json!({
            "target": "wgc",
            "frameCount": state.frames.len(),
            "exitCode": exit_status.and_then(|s| s.code()),
            "captureBackend": backend,
            "fallbackUsed": fallback_used,
            "fallbackReason": fallback_reason,
            "frames": meta,
        });
        state.summary = summary.clone();
        Ok(summary)
    }

    pub fn run_target(state: &mut RenderRunState, payload: &Value) -> Result<Value, String> {
        state.clear();
        let target = payload_str(payload, "target")?.to_lowercase();
        let exe = payload_str(payload, "exePath")?;
        validate_exe_path(exe)?;
        let frames = payload.get("frames").and_then(|v| v.as_u64()).unwrap_or(5).clamp(1, 32) as u32;
        let hold_ms = payload.get("holdMs").and_then(|v| v.as_u64()).unwrap_or(350).clamp(50, 5000);
        let backend_preference = payload.get("backendPreference").and_then(|v| v.as_str()).unwrap_or("wgc");
        let (epoch, _boot) = crate::qpc_guest::epoch_and_boot_id()?;
        match target.as_str() {
            "d3d11" | "d2d" => run_direct_target(exe, &target, frames, &epoch, state),
            "wgc" => run_wgc_target(exe, frames, hold_ms, backend_preference, &epoch, state),
            other => Err(format!("unsupported render target '{}' (expected d3d11|d2d|wgc)", other)),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn run_target(_state: &mut RenderRunState, _payload: &Value) -> Result<Value, String> {
        Err("guest render targets require a Windows guest".into())
    }
}

pub fn run_target(state: &mut RenderRunState, payload: &Value) -> Result<Value, String> {
    imp::run_target(state, payload)
}

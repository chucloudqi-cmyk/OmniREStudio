use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::path::Path;

use crate::guest_runner::GuestSession;
use crate::util::{now_iso, sha256_hex};

pub const BACKEND_GDI: &str = "dwm-desktop-gdi";
pub const BACKEND_WGC: &str = "wgc-frame";
pub const BACKEND_DXGI: &str = "dxgi-duplication";
pub const BACKEND_D3D11_TRACE: &str = "d3d11-pipeline-trace";
pub const BACKEND_D2D_TRACE: &str = "d2d-pipeline-trace";
pub const BACKEND_RENDERDOC: &str = "renderdoc-trace";

pub const COVERAGE_PIXELS_ONLY: &str = "pixels-only";
pub const COVERAGE_FRAME_ONLY: &str = "frame-only";
pub const COVERAGE_PIPELINE_PARTIAL: &str = "pipeline-partial";
pub const COVERAGE_PIPELINE_COMPLETE: &str = "pipeline-complete";

/// UI-friendly label for a render evidence coverage value.
pub fn coverage_label(coverage: &str) -> &'static str {
    match coverage {
        COVERAGE_PIXELS_ONLY => "GDI only",
        COVERAGE_FRAME_ONLY => "Frame only",
        COVERAGE_PIPELINE_PARTIAL => "Pipeline trace (partial)",
        COVERAGE_PIPELINE_COMPLETE => "Pipeline trace (complete)",
        _ => "Unknown coverage",
    }
}

/// Capture level: 0 = DWM GDI pixels, 1 = WGC/DXGI frame, 2/3 = pipeline traces (future).
pub fn backend_level(backend: &str) -> u8 {
    match backend {
        BACKEND_GDI => 0,
        BACKEND_WGC | BACKEND_DXGI => 1,
        BACKEND_D3D11_TRACE | BACKEND_D2D_TRACE | BACKEND_RENDERDOC => 2,
        _ => 255,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureRequest {
    #[serde(default)]
    pub hwnd: Option<i64>,
    #[serde(default)]
    pub backend_preference: Option<String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_max_frames")]
    pub max_frames: u32,
}

fn default_timeout_ms() -> u64 { 1500 }
fn default_max_frames() -> u32 { 1 }

impl Default for CaptureRequest {
    fn default() -> Self { Self { hwnd: None, backend_preference: None, timeout_ms: default_timeout_ms(), max_frames: default_max_frames() } }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RenderFrame {
    pub image_sha256: String,
    pub width: u32,
    pub height: u32,
    pub format: String,
    pub bytes: usize,
    pub artifact_path: String,
    pub captured_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pixel_source: String,
    /// Pipeline fields are omitted for L0/L1 frame-only evidence: an empty array must never imply a pipeline trace.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub draw_calls: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shaders: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resources: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swapchain: Option<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderFrameEvidence {
    pub schema_version: u32,
    pub backend: String,
    pub coverage: String,
    pub frames: Vec<RenderFrame>,
    #[serde(default)]
    pub limitations: Vec<String>,
    #[serde(default)]
    pub requested_backend: String,
    #[serde(default)]
    pub fallback_used: bool,
    #[serde(default)]
    pub fallback_reason: Option<String>,
    #[serde(default)]
    pub pipeline_hooks_used: bool,
    #[serde(default)]
    pub captured_at: String,
}

impl RenderFrameEvidence {
    pub fn valid_shape(&self) -> Result<(), String> {
        if self.schema_version != 2 { return Err("render evidence schemaVersion must be 2".into()); }
        let allowed_backends = [BACKEND_GDI, BACKEND_WGC, BACKEND_DXGI, BACKEND_D3D11_TRACE, BACKEND_D2D_TRACE, BACKEND_RENDERDOC];
        if !allowed_backends.contains(&self.backend.as_str()) { return Err(format!("unsupported render backend '{}'", self.backend)); }
        let allowed_cov = [COVERAGE_PIXELS_ONLY, COVERAGE_FRAME_ONLY, COVERAGE_PIPELINE_PARTIAL, COVERAGE_PIPELINE_COMPLETE];
        if !allowed_cov.contains(&self.coverage.as_str()) { return Err(format!("unsupported render coverage '{}'", self.coverage)); }
        if self.frames.is_empty() { return Err("render evidence has no frames".into()); }
        if self.coverage == COVERAGE_FRAME_ONLY && self.frames.iter().any(|f| !f.draw_calls.is_empty() || !f.shaders.is_empty() || !f.resources.is_empty() || f.swapchain.is_some()) {
            return Err("frame-only evidence must not include pipeline arrays (drawCalls/shaders/resources/swapchain)".into());
        }
        if !self.pipeline_hooks_used && self.coverage.starts_with("pipeline-") { return Err("pipeline coverage requires pipelineHooksUsed=true".into()); }
        Ok(())
    }
}

/// Unified capture backend trait. L0 = DWM GDI, L1 = WGC/DXGI frame; pipeline trace backends are future L2/L3.
pub trait CaptureBackend {
    fn id(&self) -> &'static str;
    fn level(&self) -> u8 { backend_level(self.id()) }
    fn coverage(&self) -> &'static str;
    fn capture(&self, session: &mut GuestSession, req: &CaptureRequest, work_dir: &Path) -> Result<RenderFrameEvidence, String>;
}

fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !bytes.len().is_multiple_of(4) { return Err("invalid base64 length".into()); }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, &b) in chunk.iter().enumerate() {
            vals[i] = match b { b'A'..=b'Z' => b - b'A', b'a'..=b'z' => b - b'a' + 26, b'0'..=b'9' => b - b'0' + 52, b'+' => 62, b'/' => 63, b'=' => 0, _ => return Err("invalid base64 character".into()) };
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if chunk[2] != b'=' { out.push((vals[1] << 4) | (vals[2] >> 2)); }
        if chunk[3] != b'=' { out.push((vals[2] << 6) | vals[3]); }
    }
    Ok(out)
}

#[allow(clippy::type_complexity)]
fn decode_frame_response(v: &Value, work_dir: &Path, tag: &str) -> Result<(String, u32, u32, String, Vec<u8>, String), String> {
    let fmt = v.get("format").and_then(|x| x.as_str()).unwrap_or("png").to_string();
    let width = v.get("width").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let height = v.get("height").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let b64 = v.get("base64").and_then(|x| x.as_str()).unwrap_or("");
    let bytes = b64_decode(b64)?;
    if width == 0 || height == 0 { return Err("capture returned zero dimensions".into()); }
    if bytes.len() < 64 { return Err(format!("capture returned too few bytes ({})", bytes.len())); }
    let ext = if fmt == "png" { "png" } else { "bmp" };
    let path = work_dir.join(format!("render-frame-{}.{}", tag, ext));
    fs::write(&path, &bytes).map_err(|e| format!("write frame artifact: {}", e))?;
    let source = v.get("source").and_then(|x| x.as_str()).unwrap_or("").to_string();
    Ok((fmt, width, height, path.to_string_lossy().to_string(), bytes, source))
}

/// L0: DWM-composited desktop/window frame via Win32 GDI BitBlt (pixels only).
pub struct DwmGdiBackend;
impl CaptureBackend for DwmGdiBackend {
    fn id(&self) -> &'static str { BACKEND_GDI }
    fn coverage(&self) -> &'static str { COVERAGE_PIXELS_ONLY }
    fn capture(&self, session: &mut GuestSession, req: &CaptureRequest, work_dir: &Path) -> Result<RenderFrameEvidence, String> {
        let v = session.request("screen_capture", serde_json::json!({ "hwnd": req.hwnd.unwrap_or(0) })).map_err(|e| format!("screen_capture: {}", e))?;
        let (fmt, width, height, path, bytes, _) = decode_frame_response(&v, work_dir, "l0-gdi")?;
        let mut limitations = vec!["L0: DWM-composited desktop/window pixels from Win32 GDI BitBlt only; no draw calls, shaders, resources or swapchain pipeline trace.".to_string()];
        if req.hwnd.unwrap_or(0) != 0 { limitations.push("Window-DC BitBlt may be black for DirectX-rendered windows; desktop GDI is preferred for composited content.".into()); }
        let frame = RenderFrame { image_sha256: sha256_hex(&bytes), width, height, format: fmt, bytes: bytes.len(), artifact_path: path, captured_at: now_iso(), pixel_source: "Win32 GDI BitBlt (DWM-composited desktop/window frame)".into(), ..Default::default() };
        let ev = RenderFrameEvidence { schema_version: 2, backend: BACKEND_GDI.into(), coverage: COVERAGE_PIXELS_ONLY.into(), frames: vec![frame], limitations, requested_backend: req.backend_preference.clone().unwrap_or_else(|| BACKEND_GDI.into()), fallback_used: false, fallback_reason: None, pipeline_hooks_used: false, captured_at: now_iso() };
        ev.valid_shape()?;
        Ok(ev)
    }
}

/// L1: desktop frame via DXGI Desktop Duplication (IDXGIOutput1::DuplicateOutput + D3D11 staging readback).
pub struct DxgiDuplicationBackend;
impl CaptureBackend for DxgiDuplicationBackend {
    fn id(&self) -> &'static str { BACKEND_DXGI }
    fn coverage(&self) -> &'static str { COVERAGE_FRAME_ONLY }
    fn capture(&self, session: &mut GuestSession, req: &CaptureRequest, work_dir: &Path) -> Result<RenderFrameEvidence, String> {
        let v = session.request("dxgi_desktop_capture", serde_json::json!({ "timeoutMs": req.timeout_ms })).map_err(|e| format!("dxgi_desktop_capture: {}", e))?;
        if v.get("backend").and_then(|x| x.as_str()) != Some(BACKEND_DXGI) {
            return Err(format!("guest returned unexpected backend '{}'", v.get("backend").and_then(|x| x.as_str()).unwrap_or("(none)")));
        }
        let (fmt, width, height, path, bytes, source) = decode_frame_response(&v, work_dir, "l1-dxgi")?;
        let mut limitations = vec![
            "L1: DXGI Desktop Duplication provides composited desktop frame pixels only; no D3D11/D2D DrawCall, Shader, Resource or Swapchain trace was captured (L2/L3 not implemented).".to_string(),
            "L1 uses no graphics API hooks (pipelineHooksUsed=false).".to_string(),
        ];
        if let Some(arr) = v.get("limitations").and_then(|x| x.as_array()) { for s in arr.iter().filter_map(|x| x.as_str()) { let s = s.to_string(); if !limitations.contains(&s) { limitations.push(s); } } }
        if let Some(ad) = v.get("adapter").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) { limitations.push(format!("DXGI adapter: {}", ad)); }
        if let Some(o) = v.get("output").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) { limitations.push(format!("DXGI output: {}", o)); }
        let frame = RenderFrame { image_sha256: sha256_hex(&bytes), width, height, format: fmt, bytes: bytes.len(), artifact_path: path, captured_at: now_iso(), pixel_source: if source.is_empty() { "DXGI Desktop Duplication (D3D11 staging readback)".into() } else { source }, ..Default::default() };
        let ev = RenderFrameEvidence { schema_version: 2, backend: BACKEND_DXGI.into(), coverage: COVERAGE_FRAME_ONLY.into(), frames: vec![frame], limitations, requested_backend: req.backend_preference.clone().unwrap_or_else(|| BACKEND_DXGI.into()), fallback_used: false, fallback_reason: None, pipeline_hooks_used: false, captured_at: now_iso() };
        ev.valid_shape()?;
        Ok(ev)
    }
}

/// Pure fallback policy: prefer L1; on any L1 error fall back to L0 and record the reason honestly.
pub fn select_with_fallback<F>(l1: Result<RenderFrameEvidence, String>, l0: F, requested_backend: &str) -> Result<RenderFrameEvidence, String>
where F: FnOnce() -> Result<RenderFrameEvidence, String> {
    match l1 {
        Ok(ev) => Ok(ev),
        Err(e1) => match l0() {
            Ok(mut ev) => {
                ev.requested_backend = requested_backend.to_string();
                ev.fallback_used = true;
                ev.fallback_reason = Some(e1.clone());
                ev.limitations.push(format!("L1 backend failed or is unsupported in this guest; fell back to L0 dwm-desktop-gdi: {}", e1));
                Ok(ev)
            }
            Err(e0) => Err(format!("L1 failed: {}; L0 fallback also failed: {}", e1, e0)),
        },
    }
}

/// Try L1 (DXGI Desktop Duplication) and fall back to L0 (DWM GDI) on failure. Future L2/L3 backends plug into the same trait.
pub fn capture_with_fallback(session: &mut GuestSession, req: &CaptureRequest, work_dir: &Path) -> Result<RenderFrameEvidence, String> {
    let pref = req.backend_preference.clone().unwrap_or_else(|| BACKEND_DXGI.to_string());
    if pref == BACKEND_GDI || pref.eq_ignore_ascii_case("gdi") || pref == "l0" {
        let mut ev = DwmGdiBackend.capture(session, req, work_dir)?;
        ev.requested_backend = pref;
        return Ok(ev);
    }
    let l1 = DxgiDuplicationBackend.capture(session, req, work_dir);
    select_with_fallback(l1, || DwmGdiBackend.capture(session, req, work_dir), &pref)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_only_evidence() -> RenderFrameEvidence {
        RenderFrameEvidence { schema_version: 2, backend: BACKEND_DXGI.into(), coverage: COVERAGE_FRAME_ONLY.into(), frames: vec![RenderFrame { image_sha256: "a".repeat(64), width: 1024, height: 768, format: "png".into(), bytes: 1000, artifact_path: "frame.png".into(), captured_at: "2026-01-01T00:00:00Z".into(), pixel_source: "DXGI".into(), ..Default::default() }], limitations: vec!["frame only".into()], requested_backend: BACKEND_DXGI.into(), fallback_used: false, fallback_reason: None, pipeline_hooks_used: false, captured_at: "2026-01-01T00:00:00Z".into() }
    }

    #[test]
    fn coverage_labels_match_layers() {
        assert_eq!(coverage_label(COVERAGE_PIXELS_ONLY), "GDI only");
        assert_eq!(coverage_label(COVERAGE_FRAME_ONLY), "Frame only");
        assert_eq!(coverage_label(COVERAGE_PIPELINE_PARTIAL), "Pipeline trace (partial)");
        assert_eq!(coverage_label(COVERAGE_PIPELINE_COMPLETE), "Pipeline trace (complete)");
        assert_eq!(backend_level(BACKEND_GDI), 0);
        assert_eq!(backend_level(BACKEND_DXGI), 1);
        assert_eq!(backend_level(BACKEND_D3D11_TRACE), 2);
    }

    #[test]
    fn frame_only_evidence_never_emits_empty_pipeline_arrays() {
        let ev = frame_only_evidence();
        ev.valid_shape().unwrap();
        let txt = serde_json::to_string(&ev).unwrap();
        assert!(!txt.contains("drawCalls"));
        assert!(!txt.contains("shaders"));
        assert!(!txt.contains("resources"));
        assert!(!txt.contains("swapchain"));
        assert!(txt.contains("\"coverage\":\"frame-only\""));
    }

    #[test]
    fn fallback_policy_records_reason_and_keeps_honest_coverage() {
        let l0_ev = RenderFrameEvidence { backend: BACKEND_GDI.into(), coverage: COVERAGE_PIXELS_ONLY.into(), ..frame_only_evidence() };
        let ev = select_with_fallback(Err("DuplicateOutput unsupported".into()), || Ok(l0_ev), BACKEND_DXGI).unwrap();
        assert_eq!(ev.backend, BACKEND_GDI);
        assert_eq!(ev.coverage, COVERAGE_PIXELS_ONLY);
        assert!(ev.fallback_used);
        assert_eq!(ev.requested_backend, BACKEND_DXGI);
        assert!(ev.fallback_reason.as_deref().unwrap_or("").contains("DuplicateOutput"));
        assert!(ev.limitations.iter().any(|s| s.contains("fell back to L0")));
        ev.valid_shape().unwrap();
    }

    #[test]
    fn fallback_policy_keeps_l1_when_available_and_reports_both_failures() {
        let ev = select_with_fallback(Ok(frame_only_evidence()), || Err("should not run".into()), BACKEND_DXGI).unwrap();
        assert_eq!(ev.backend, BACKEND_DXGI);
        assert!(!ev.fallback_used);
        let err = select_with_fallback(Err("l1 down".into()), || Err("l0 down".into()), BACKEND_DXGI).unwrap_err();
        assert!(err.contains("l1 down") && err.contains("l0 down"));
    }
}

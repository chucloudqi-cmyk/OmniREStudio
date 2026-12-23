use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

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

/// Capture level: 0 = DWM GDI pixels, 1 = WGC/DXGI frame, 2 = D3D11/D2D pipeline traces, 3 = RenderDoc trace.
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
    /// Ordered L2 pipeline events (ClearRenderTargetView, Draw*, Present, state binds) for pipeline coverage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pipeline_events: Vec<Value>,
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
    /// Provenance for pipeline trace evidence (Frida version, hooked APIs, target hash, event counts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace: Option<Value>,
}

impl RenderFrameEvidence {
    pub fn valid_shape(&self) -> Result<(), String> {
        if self.schema_version != 2 { return Err("render evidence schemaVersion must be 2".into()); }
        let allowed_backends = [BACKEND_GDI, BACKEND_WGC, BACKEND_DXGI, BACKEND_D3D11_TRACE, BACKEND_D2D_TRACE, BACKEND_RENDERDOC];
        if !allowed_backends.contains(&self.backend.as_str()) { return Err(format!("unsupported render backend '{}'", self.backend)); }
        let allowed_cov = [COVERAGE_PIXELS_ONLY, COVERAGE_FRAME_ONLY, COVERAGE_PIPELINE_PARTIAL, COVERAGE_PIPELINE_COMPLETE];
        if !allowed_cov.contains(&self.coverage.as_str()) { return Err(format!("unsupported render coverage '{}'", self.coverage)); }
        if self.frames.is_empty() { return Err("render evidence has no frames".into()); }
        let frame_only = self.coverage == COVERAGE_FRAME_ONLY || self.coverage == COVERAGE_PIXELS_ONLY;
        if frame_only && self.frames.iter().any(|f| !f.draw_calls.is_empty() || !f.pipeline_events.is_empty() || !f.shaders.is_empty() || !f.resources.is_empty() || f.swapchain.is_some()) {
            return Err("frame-only/pixels-only evidence must not include pipeline arrays (drawCalls/pipelineEvents/shaders/resources/swapchain)".into());
        }
        if self.coverage.starts_with("pipeline-") {
            if !self.pipeline_hooks_used { return Err("pipeline coverage requires pipelineHooksUsed=true".into()); }
            if self.limitations.is_empty() { return Err("pipeline coverage requires at least one honest limitation".into()); }
            if self.frames.iter().all(|f| f.draw_calls.is_empty() && f.pipeline_events.is_empty()) {
                return Err("pipeline coverage requires captured drawCalls or pipelineEvents".into());
            }
        }
        Ok(())
    }
}

/// Unified capture backend trait. L0 = DWM GDI, L1 = WGC/DXGI frame, L2/L3 = pipeline traces.
pub trait CaptureBackend {
    fn id(&self) -> &'static str;
    fn level(&self) -> u8 { backend_level(self.id()) }
    fn coverage(&self) -> &'static str;
    fn capture(&self, session: &mut GuestSession, req: &CaptureRequest, work_dir: &Path) -> Result<RenderFrameEvidence, String>;
    /// Host-local capture for backends that instrument a local target process directly (L2+).
    fn capture_local(&self, _target: &Path, _req: &CaptureRequest, _work_dir: &Path) -> Result<RenderFrameEvidence, String> {
        Err(format!("backend '{}' does not support host-local capture", self.id()))
    }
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
        let ev = RenderFrameEvidence { schema_version: 2, backend: BACKEND_GDI.into(), coverage: COVERAGE_PIXELS_ONLY.into(), frames: vec![frame], limitations, requested_backend: req.backend_preference.clone().unwrap_or_else(|| BACKEND_GDI.into()), fallback_used: false, fallback_reason: None, pipeline_hooks_used: false, captured_at: now_iso(), trace: None };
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
            "L1: DXGI Desktop Duplication provides composited desktop frame pixels only; no D3D11/D2D DrawCall, Shader, Resource or Swapchain trace was captured (L2 D3D11 and L3 D2D pipeline traces are separate host-local passes).".to_string(),
            "L1 uses no graphics API hooks (pipelineHooksUsed=false).".to_string(),
        ];
        if let Some(arr) = v.get("limitations").and_then(|x| x.as_array()) { for s in arr.iter().filter_map(|x| x.as_str()) { let s = s.to_string(); if !limitations.contains(&s) { limitations.push(s); } } }
        if let Some(ad) = v.get("adapter").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) { limitations.push(format!("DXGI adapter: {}", ad)); }
        if let Some(o) = v.get("output").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) { limitations.push(format!("DXGI output: {}", o)); }
        let frame = RenderFrame { image_sha256: sha256_hex(&bytes), width, height, format: fmt, bytes: bytes.len(), artifact_path: path, captured_at: now_iso(), pixel_source: if source.is_empty() { "DXGI Desktop Duplication (D3D11 staging readback)".into() } else { source }, ..Default::default() };
        let ev = RenderFrameEvidence { schema_version: 2, backend: BACKEND_DXGI.into(), coverage: COVERAGE_FRAME_ONLY.into(), frames: vec![frame], limitations, requested_backend: req.backend_preference.clone().unwrap_or_else(|| BACKEND_DXGI.into()), fallback_used: false, fallback_reason: None, pipeline_hooks_used: false, captured_at: now_iso(), trace: None };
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

/// Try L1 (DXGI Desktop Duplication) and fall back to L0 (DWM GDI) on failure. L2/L3 backends plug into the same trait.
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

/// L2: D3D11 pipeline trace via the bundled Frida runtime against a local target process.
/// Coverage is `pipeline-partial`: Present/ClearRenderTargetView/Draw* and selected state
/// bindings are observed through COM vtable hooks, while pixels, full resource contents,
/// command-list replay and all pipeline stages remain outside this pass.
pub struct D3d11TraceBackend {
    frida_dir: Option<PathBuf>,
}

impl D3d11TraceBackend {
    pub fn new() -> Self { Self { frida_dir: None } }
    pub fn with_frida_dir(dir: PathBuf) -> Self { Self { frida_dir: Some(dir) } }
}

impl Default for D3d11TraceBackend {
    fn default() -> Self { Self::new() }
}

fn resolve_frida_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(d) = explicit {
        if d.is_dir() { return Some(d.to_path_buf()); }
    }
    if let Ok(d) = std::env::var("OMNI_FRIDA_DIR") {
        let p = PathBuf::from(d);
        if p.is_dir() { return Some(p); }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let p = parent.join("runtime").join("frida");
            if p.is_dir() { return Some(p); }
        }
    }
    let p = PathBuf::from("runtime").join("frida");
    if p.is_dir() { return Some(p); }
    None
}

fn is_draw_event(ev: &Value) -> bool {
    matches!(ev.get("event").and_then(|v| v.as_str()), Some("Draw" | "DrawIndexed" | "DrawInstanced" | "DrawIndexedInstanced"))
}

fn dxgi_format_name(id: u32) -> &'static str {
    match id {
        10 => "DXGI_FORMAT_R16G16B16A16_FLOAT",
        24 => "DXGI_FORMAT_R10G10B10A2_UNORM",
        28 => "DXGI_FORMAT_R8G8B8A8_UNORM",
        29 => "DXGI_FORMAT_R8G8B8A8_UNORM_SRGB",
        87 => "DXGI_FORMAT_B8G8R8A8_UNORM",
        _ => "DXGI_FORMAT_UNKNOWN",
    }
}

fn dxgi_swap_effect_name(id: u32) -> &'static str {
    match id {
        0 => "DXGI_SWAP_EFFECT_DISCARD",
        1 => "DXGI_SWAP_EFFECT_SEQUENTIAL",
        3 => "DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL",
        4 => "DXGI_SWAP_EFFECT_FLIP_DISCARD",
        _ => "DXGI_SWAP_EFFECT_UNKNOWN",
    }
}

fn push_unique_shader(shaders: &mut Vec<Value>, seen: &mut BTreeSet<String>, all: &[Value], candidate: &Value) {
    let Some(id) = candidate.get("id").and_then(|v| v.as_str()) else { return; };
    if id.is_empty() || !seen.insert(id.to_string()) { return; }
    let full = all.iter().find(|s| s.get("id").and_then(|v| v.as_str()) == Some(id)).cloned().unwrap_or_else(|| candidate.clone());
    shaders.push(full);
}

/// Convert a raw Frida D3D11 trace report (captured by scripts/frida/render_d3d11_trace.py)
/// into schema-conformant RenderEvidenceV2 with honest `pipeline-partial` coverage.
pub fn evidence_from_trace_report(report: &Value, target: &Path, artifact_dir: &Path) -> Result<RenderFrameEvidence, String> {
    let status = report.get("status").and_then(|v| v.as_str()).unwrap_or("");
    if status != "captured" {
        return Err(format!("trace report status='{}' (expected captured); errors={}", status, report.get("errors").cloned().unwrap_or(Value::Null)));
    }
    let events = report.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if events.is_empty() { return Err("trace report contains no pipeline events".into()); }
    let swap = report.get("swapchainDesc");
    let width = swap.and_then(|s| s.get("width")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let height = swap.and_then(|s| s.get("height")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let buffer_count = swap.and_then(|s| s.get("bufferCount")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let sample_count = swap.and_then(|s| s.get("sampleCount")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let format_id = swap.and_then(|s| s.get("format")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let swap_effect_id = swap.and_then(|s| s.get("swapEffect")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let windowed = swap.and_then(|s| s.get("windowed")).and_then(|v| v.as_bool()).unwrap_or(true);
    let format = dxgi_format_name(format_id).to_string();
    let shaders_all: Vec<Value> = report.get("shaders").and_then(|v| v.as_array()).cloned().unwrap_or_default();

    let present_frames: BTreeSet<u64> = events.iter()
        .filter(|e| e.get("event").and_then(|v| v.as_str()) == Some("Present"))
        .filter_map(|e| e.get("frameIndex").and_then(|v| v.as_u64()))
        .collect();
    let all_frames: BTreeSet<u64> = events.iter().filter_map(|e| e.get("frameIndex").and_then(|v| v.as_u64())).collect();
    let frames_to_emit: Vec<u64> = if present_frames.is_empty() { all_frames.into_iter().collect() } else { present_frames.into_iter().collect() };

    let mut frames: Vec<RenderFrame> = Vec::new();
    for fi in frames_to_emit {
        let fevents: Vec<Value> = events.iter()
            .filter(|e| e.get("frameIndex").and_then(|v| v.as_u64()) == Some(fi))
            .cloned()
            .collect();
        if fevents.is_empty() { continue; }
        let draw_calls: Vec<Value> = fevents.iter().filter(|e| is_draw_event(e)).cloned().collect();
        let mut shaders: Vec<Value> = Vec::new();
        let mut seen_shaders: BTreeSet<String> = BTreeSet::new();
        let mut resources: Vec<Value> = Vec::new();
        let mut seen_resources: BTreeSet<String> = BTreeSet::new();
        for ev in &fevents {
            let name = ev.get("event").and_then(|v| v.as_str()).unwrap_or("");
            if name == "CreateVertexShader" || name == "CreatePixelShader" {
                if let Some(sh) = ev.get("shader") { push_unique_shader(&mut shaders, &mut seen_shaders, &shaders_all, sh); }
            }
            if name == "ClearRenderTargetView" {
                if let Some(rtv) = ev.get("renderTargetView").and_then(|v| v.as_str()) {
                    if seen_resources.insert(format!("rtv:{}", rtv)) {
                        resources.push(serde_json::json!({"kind": "renderTargetView", "pointer": rtv, "observedBy": "ClearRenderTargetView"}));
                    }
                }
            }
            if let Some(p) = ev.get("pipeline") {
                for key in ["vertexShader", "pixelShader"] {
                    if let Some(sh) = p.get(key) { push_unique_shader(&mut shaders, &mut seen_shaders, &shaders_all, sh); }
                }
                if let Some(rtv) = p.get("renderTargetView").and_then(|v| v.as_str()) {
                    if !rtv.is_empty() && rtv != "0x0" && seen_resources.insert(format!("rtv:{}", rtv)) {
                        resources.push(serde_json::json!({"kind": "renderTargetView", "pointer": rtv, "observedBy": "Draw/draw-pipeline"}));
                    }
                }
                if let Some(vb) = p.get("vertexBuffer").and_then(|v| v.as_object()) {
                    if let Some(ptr) = vb.get("pointer").and_then(|v| v.as_str()) {
                        if seen_resources.insert(format!("vb:{}", ptr)) {
                            resources.push(serde_json::json!({"kind": "vertexBuffer", "pointer": ptr, "stride": vb.get("stride").cloned().unwrap_or(Value::Null)}));
                        }
                    }
                }
                if let Some(ib) = p.get("indexBuffer").and_then(|v| v.as_object()) {
                    if let Some(ptr) = ib.get("pointer").and_then(|v| v.as_str()) {
                        if seen_resources.insert(format!("ib:{}", ptr)) {
                            resources.push(serde_json::json!({"kind": "indexBuffer", "pointer": ptr, "formatId": ib.get("format").cloned().unwrap_or(Value::Null), "offset": ib.get("offset").cloned().unwrap_or(Value::Null)}));
                        }
                    }
                }
                if let Some(il) = p.get("inputLayout").and_then(|v| v.as_str()) {
                    if !il.is_empty() && il != "0x0" && seen_resources.insert(format!("il:{}", il)) {
                        resources.push(serde_json::json!({"kind": "inputLayout", "pointer": il}));
                    }
                }
            }
        }
        let present = fevents.iter().find(|e| e.get("event").and_then(|v| v.as_str()) == Some("Present")).cloned();
        let swapchain = serde_json::json!({
            "width": width, "height": height, "format": format, "formatId": format_id,
            "bufferCount": buffer_count, "sampleCount": sample_count, "windowed": windowed,
            "swapEffect": dxgi_swap_effect_name(swap_effect_id), "present": present
        });
        frames.push(RenderFrame {
            image_sha256: String::new(), width, height, format: format.clone(), bytes: 0, artifact_path: String::new(),
            captured_at: now_iso(),
            pixel_source: "none (L2 pipeline trace only; backbuffer pixels not read back)".into(),
            draw_calls, pipeline_events: fevents, shaders, resources, swapchain: Some(swapchain),
        });
    }
    if frames.is_empty() { return Err("trace report produced no frames".into()); }

    let mut event_counts: BTreeMap<String, usize> = BTreeMap::new();
    for ev in &events {
        if let Some(name) = ev.get("event").and_then(|v| v.as_str()) {
            *event_counts.entry(name.to_string()).or_insert(0) += 1;
        }
    }
    let target_sha = report.get("targetSha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let trace = serde_json::json!({
        "fridaVersion": report.get("fridaVersion").cloned().unwrap_or(Value::Null),
        "target": target.to_string_lossy(),
        "targetSha256": target_sha,
        "pid": report.get("pid").cloned().unwrap_or(Value::Null),
        "framesRequested": report.get("framesRequested").cloned().unwrap_or(Value::Null),
        "framesObserved": report.get("framesObserved").cloned().unwrap_or(Value::Null),
        "captureDurationMs": report.get("captureDurationMs").cloned().unwrap_or(Value::Null),
        "hookedFunctions": report.get("hookedFunctions").cloned().unwrap_or(Value::Null),
        "device": report.get("device").cloned().unwrap_or(Value::Null),
        "swapchainDesc": report.get("swapchainDesc").cloned().unwrap_or(Value::Null),
        "eventCount": events.len(),
        "eventCounts": event_counts,
        "drawCallCount": events.iter().filter(|e| is_draw_event(e)).count(),
        "presentCount": events.iter().filter(|e| e.get("event").and_then(|v| v.as_str()) == Some("Present")).count(),
        "clearCount": events.iter().filter(|e| e.get("event").and_then(|v| v.as_str()) == Some("ClearRenderTargetView")).count(),
        "shaderCount": shaders_all.len(),
        "traceReportPath": artifact_dir.join("ws2-l2-trace.json").to_string_lossy(),
    });

    let mut limitations = vec![
        "L2 pipeline-partial: Frida hooks cover D3D11CreateDeviceAndSwapChain / D3D11CreateDevice, IDXGISwapChain::Present and ID3D11DeviceContext ClearRenderTargetView / Draw / DrawIndexed / DrawInstanced / DrawIndexedInstanced plus selected state setters; not every D3D11 method, pipeline stage, resource upload or command-list replay is traced.".to_string(),
        "Frame pixels are not captured in L2 trace mode (no backbuffer readback; imageSha256 and artifactPath are empty and bytes=0).".to_string(),
        "Draw and Present events are observed at the immediate-context COM call boundary in the target process; driver-internal draws and deferred command lists are not observed.".to_string(),
        "Shader identity is limited to DXBC bytecode length and FNV-1a 32-bit hash (no shader disassembly, reflection or source correlation).".to_string(),
        "Only the self-authored examples/render-test-app render-test-app-d3d11.exe regression target was traced on the local host; other D3D11 applications, D3D12 and D2D (L3) remain untested.".to_string(),
    ];
    if report.get("errors").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) {
        limitations.push(format!("Frida reported non-fatal tracer errors: {}", report.get("errors").cloned().unwrap_or(Value::Null)));
    }

    let ev = RenderFrameEvidence {
        schema_version: 2,
        backend: BACKEND_D3D11_TRACE.into(),
        coverage: COVERAGE_PIPELINE_PARTIAL.into(),
        frames,
        limitations,
        requested_backend: BACKEND_D3D11_TRACE.into(),
        fallback_used: false,
        fallback_reason: None,
        pipeline_hooks_used: true,
        captured_at: now_iso(),
        trace: Some(trace),
    };
    ev.valid_shape()?;
    Ok(ev)
}

impl CaptureBackend for D3d11TraceBackend {
    fn id(&self) -> &'static str { BACKEND_D3D11_TRACE }
    fn coverage(&self) -> &'static str { COVERAGE_PIPELINE_PARTIAL }

    fn capture(&self, _session: &mut GuestSession, _req: &CaptureRequest, _work_dir: &Path) -> Result<RenderFrameEvidence, String> {
        Err("L2 D3D11 pipeline trace is a host-local Frida capture; call D3d11TraceBackend::capture_local(target, req, work_dir) or OmniREStudio --render-trace-d3d11 --target <exe>".into())
    }

    fn capture_local(&self, target: &Path, req: &CaptureRequest, work_dir: &Path) -> Result<RenderFrameEvidence, String> {
        if !target.is_file() { return Err(format!("render trace target not found: {}", target.display())); }
        let frida_dir = resolve_frida_dir(self.frida_dir.as_deref())
            .ok_or_else(|| "bundled Frida runtime not found (set OMNI_FRIDA_DIR / --frida-dir or place runtime/frida next to the executable)".to_string())?;
        let bundled_py = frida_dir.join("python").join(if cfg!(windows) { "python.exe" } else { "python3" });
        let py = if bundled_py.is_file() { bundled_py } else { PathBuf::from(if cfg!(windows) { "python.exe" } else { "python3" }) };
        let script = frida_dir.join("render_d3d11_trace.py");
        let js = frida_dir.join("render_d3d11_trace.js");
        if !script.is_file() || !js.is_file() {
            return Err(format!("Frida D3D11 tracer scripts missing under {} (deploy scripts/frida/render_d3d11_trace.py and .js there)", frida_dir.display()));
        }
        fs::create_dir_all(work_dir).map_err(|e| format!("create trace work dir: {}", e))?;
        let trace_path = work_dir.join("ws2-l2-trace.json");
        let _ = fs::remove_file(&trace_path);
        let frames = req.max_frames.clamp(1, 120);
        let timeout_secs = (req.timeout_ms.max(20_000) as f64 / 1000.0).ceil() as u64;
        let mut cmd = std::process::Command::new(&py);
        cmd.arg(&script)
            .arg("--target").arg(target)
            .arg("--frames").arg(frames.to_string())
            .arg("--timeout").arg(timeout_secs.to_string())
            .arg("--out").arg(&trace_path)
            .arg("--js").arg(&js)
            .current_dir(&frida_dir);
        if frida_dir.join("pylibs").is_dir() { cmd.env("OMNI_FRIDA_PYLIBS", frida_dir.join("pylibs")); }
        let output = crate::host_exec::run_command_with_timeout(cmd, Duration::from_secs(timeout_secs.saturating_add(15)))
            .map_err(|e| format!("Frida D3D11 tracer host execution guard: {}", e))?;
        if !output.status.success() {
            return Err(format!("Frida D3D11 tracer exited with {:?}: {}{}", output.status.code(), String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)));
        }
        let report_text = fs::read_to_string(&trace_path).map_err(|e| format!("read trace report {}: {}", trace_path.display(), e))?;
        let report: Value = serde_json::from_str(&report_text).map_err(|e| format!("parse trace report: {}", e))?;
        let ev = evidence_from_trace_report(&report, target, work_dir)?;
        let ev_path = work_dir.join("render-evidence-v2.json");
        fs::write(&ev_path, serde_json::to_string_pretty(&ev).map_err(|e| e.to_string())?).map_err(|e| format!("write render evidence: {}", e))?;
        Ok(ev)
    }
}



fn is_d2d_draw_event(ev: &Value) -> bool {
    matches!(ev.get("event").and_then(|v| v.as_str()), Some("FillRectangle" | "DrawRectangle" | "FillEllipse" | "DrawBitmap" | "DrawImage" | "DrawLine"))
}

fn d2d_alpha_mode_name(id: u32) -> &'static str {
    match id {
        0 => "D2D1_ALPHA_MODE_UNKNOWN",
        1 => "D2D1_ALPHA_MODE_PREMULTIPLIED",
        2 => "D2D1_ALPHA_MODE_STRAIGHT",
        3 => "D2D1_ALPHA_MODE_IGNORE",
        _ => "D2D1_ALPHA_MODE_UNKNOWN",
    }
}

/// Convert a raw Frida Direct2D trace report (captured by scripts/frida/render_d2d_trace.py)
/// into schema-conformant RenderEvidenceV2 with honest `pipeline-partial` coverage.
/// Direct2D events come only from d2d1.dll COM vtable hooks; D3D11 shaders/swapchain are never
/// substituted into this evidence.
pub fn evidence_from_d2d_trace_report(report: &Value, target: &Path, artifact_dir: &Path) -> Result<RenderFrameEvidence, String> {
    let status = report.get("status").and_then(|v| v.as_str()).unwrap_or("");
    if status != "captured" {
        return Err(format!("D2D trace report status='{}' (expected captured); errors={}", status, report.get("errors").cloned().unwrap_or(Value::Null)));
    }
    if report.get("api").and_then(|v| v.as_str()) != Some("direct2d") {
        return Err("trace report is not a Direct2D capture (api != direct2d); refusing to treat another API's events as D2D".into());
    }
    let events = report.get("events").and_then(|v| v.as_array()).cloned().unwrap_or_default();
    if events.is_empty() { return Err("D2D trace report contains no pipeline events".into()); }
    let rt = report.get("renderTarget");
    let width = rt.and_then(|r| r.get("width")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let height = rt.and_then(|r| r.get("height")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let format_id = rt.and_then(|r| r.get("pixelFormat")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let alpha_id = rt.and_then(|r| r.get("alphaMode")).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let format = dxgi_format_name(format_id).to_string();
    let alpha_mode = d2d_alpha_mode_name(alpha_id).to_string();
    let rt_pointer = rt.and_then(|r| r.get("pointer")).and_then(|v| v.as_str()).unwrap_or("0x0").to_string();
    let rt_kind = rt.and_then(|r| r.get("kind")).and_then(|v| v.as_str()).unwrap_or("ID2D1RenderTarget").to_string();
    let rt_hwnd = rt.and_then(|r| r.get("hwnd")).cloned().unwrap_or(Value::Null);
    let brushes_all: Vec<Value> = report.get("brushes").and_then(|v| v.as_array()).cloned().unwrap_or_default();

    let end_frames: BTreeSet<u64> = events.iter()
        .filter(|e| e.get("event").and_then(|v| v.as_str()) == Some("EndDraw"))
        .filter_map(|e| e.get("frameIndex").and_then(|v| v.as_u64()))
        .collect();
    let all_frames: BTreeSet<u64> = events.iter().filter_map(|e| e.get("frameIndex").and_then(|v| v.as_u64())).collect();
    let frames_to_emit: Vec<u64> = if end_frames.is_empty() { all_frames.into_iter().collect() } else { end_frames.into_iter().collect() };

    let mut frames: Vec<RenderFrame> = Vec::new();
    for fi in frames_to_emit {
        let fevents: Vec<Value> = events.iter()
            .filter(|e| e.get("frameIndex").and_then(|v| v.as_u64()) == Some(fi))
            .cloned()
            .collect();
        if fevents.is_empty() { continue; }
        let draw_calls: Vec<Value> = fevents.iter().filter(|e| is_d2d_draw_event(e)).cloned().collect();
        let mut resources: Vec<Value> = Vec::new();
        let mut seen_resources: BTreeSet<String> = BTreeSet::new();
        if rt.is_some() && seen_resources.insert("renderTarget".into()) {
            resources.push(serde_json::json!({
                "kind": "renderTarget",
                "interface": rt_kind.clone(),
                "pointer": rt_pointer.clone(),
                "hwnd": rt_hwnd.clone(),
                "width": width,
                "height": height,
                "pixelFormat": format.clone(),
                "pixelFormatId": format_id,
                "alphaMode": alpha_mode.clone(),
                "alphaModeId": alpha_id
            }));
        }
        for ev in &fevents {
            let name = ev.get("event").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(brush) = ev.get("brush").and_then(|v| v.as_str()).filter(|b| !b.is_empty() && *b != "0x0") {
                if seen_resources.insert(format!("brush:{}", brush)) {
                    let color = ev.get("brushColor").cloned()
                        .or_else(|| ev.get("color").cloned())
                        .or_else(|| brushes_all.iter().find(|b| b.get("pointer").and_then(|p| p.as_str()) == Some(brush)).and_then(|b| b.get("color")).cloned())
                        .unwrap_or(Value::Null);
                    if !color.is_null() {
                        resources.push(serde_json::json!({"kind": "solidColorBrush", "pointer": brush, "color": color, "observedBy": name}));
                    }
                }
            }
        }
        frames.push(RenderFrame {
            image_sha256: String::new(), width, height, format: format.clone(), bytes: 0, artifact_path: String::new(),
            captured_at: now_iso(),
            pixel_source: "none (L3 D2D pipeline trace only; render target pixels not read back)".into(),
            draw_calls, pipeline_events: fevents, shaders: Vec::new(), resources, swapchain: None,
        });
    }
    if frames.is_empty() { return Err("D2D trace report produced no frames".into()); }

    let mut event_counts: BTreeMap<String, usize> = BTreeMap::new();
    for ev in &events {
        if let Some(name) = ev.get("event").and_then(|v| v.as_str()) {
            *event_counts.entry(name.to_string()).or_insert(0) += 1;
        }
    }
    let count_event = |name: &str| events.iter().filter(|e| e.get("event").and_then(|v| v.as_str()) == Some(name)).count();
    let draw_count = events.iter().filter(|e| is_d2d_draw_event(e)).count();
    let target_sha = report.get("targetSha256").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let trace = serde_json::json!({
        "api": "direct2d",
        "fridaVersion": report.get("fridaVersion").cloned().unwrap_or(Value::Null),
        "target": target.to_string_lossy(),
        "targetSha256": target_sha,
        "pid": report.get("pid").cloned().unwrap_or(Value::Null),
        "framesRequested": report.get("framesRequested").cloned().unwrap_or(Value::Null),
        "framesObserved": report.get("framesObserved").cloned().unwrap_or(Value::Null),
        "captureDurationMs": report.get("captureDurationMs").cloned().unwrap_or(Value::Null),
        "hookedFunctions": report.get("hookedFunctions").cloned().unwrap_or(Value::Null),
        "factory": report.get("factory").cloned().unwrap_or(Value::Null),
        "device": report.get("device").cloned().unwrap_or(Value::Null),
        "renderTarget": report.get("renderTarget").cloned().unwrap_or(Value::Null),
        "renderTargets": report.get("renderTargets").cloned().unwrap_or(Value::Null),
        "brushes": report.get("brushes").cloned().unwrap_or(Value::Null),
        "eventCount": events.len(),
        "eventCounts": event_counts,
        "beginDrawCount": count_event("BeginDraw"),
        "endDrawCount": count_event("EndDraw"),
        "clearCount": count_event("Clear"),
        "drawCallCount": draw_count,
        "brushCount": count_event("CreateSolidColorBrush"),
        "shaderCount": 0,
        "swapchainObserved": false,
        "apiSource": "d2d1.dll COM vtable hooks (Direct2D only; no D3D11 events substituted)",
        "traceReportPath": artifact_dir.join("ws2-l3-trace.json").to_string_lossy(),
    });

    let mut limitations = vec![
        "L3 pipeline-partial: Frida hooks d2d1.dll!D2D1CreateFactory / D2D1CreateDevice / D2D1CreateDeviceContext, ID2D1Factory::CreateHwndRenderTarget / CreateWicBitmapRenderTarget / CreateDxgiSurfaceRenderTarget / CreateDCRenderTarget, the ID2D1RenderTarget vtable slots BeginDraw / EndDraw / Clear / FillRectangle / DrawRectangle / FillEllipse / DrawBitmap / CreateSolidColorBrush / SetTransform / Flush and ID2D1DeviceContext extra slots SetTarget / GetTarget / SetUnitMode / DrawImage; not every Direct2D method, effect graph, geometry/tessellation, text layout or GPU rasterization stage is traced.".to_string(),
        "Render target pixels are not read back in L3 trace mode (imageSha256 and artifactPath are empty and bytes=0); a Direct2D HWND render target presents through DWM rather than an IDXGISwapChain, so no DXGI swapchain is claimed.".to_string(),
        "Direct2D performs built-in rasterization and exposes no shader bytecode through these interfaces; the shaders array is omitted instead of borrowing D3D11 shader data.".to_string(),
        "Events are observed at the immediate Direct2D COM call boundary in the target process; deferred command lists, display-list replay and driver-internal work are not observed.".to_string(),
        "Only the self-authored examples/render-test-app render-test-app-d2d.exe regression target was traced on the local host; it creates ID2D1HwndRenderTarget (ID2D1RenderTarget vtable). ID2D1DeviceContext vtable hooks are installed only when a device context is created by a target and were not exercised by this regression run.".to_string(),
    ];
    if report.get("errors").and_then(|v| v.as_array()).map(|a| !a.is_empty()).unwrap_or(false) {
        limitations.push(format!("Frida reported non-fatal tracer errors: {}", report.get("errors").cloned().unwrap_or(Value::Null)));
    }

    let ev = RenderFrameEvidence {
        schema_version: 2,
        backend: BACKEND_D2D_TRACE.into(),
        coverage: COVERAGE_PIPELINE_PARTIAL.into(),
        frames,
        limitations,
        requested_backend: BACKEND_D2D_TRACE.into(),
        fallback_used: false,
        fallback_reason: None,
        pipeline_hooks_used: true,
        captured_at: now_iso(),
        trace: Some(trace),
    };
    ev.valid_shape()?;
    Ok(ev)
}

/// L3: Direct2D pipeline trace via the bundled Frida runtime against a local target process.
/// Coverage is `pipeline-partial`: real D2D BeginDraw/Clear/FillRectangle/Draw*/EndDraw events
/// are observed through d2d1.dll COM vtable hooks; pixels, all D2D methods, effects and
/// device-context targets beyond the traced call boundary remain outside this pass.
pub struct D2dTraceBackend {
    frida_dir: Option<PathBuf>,
}

impl D2dTraceBackend {
    pub fn new() -> Self { Self { frida_dir: None } }
    pub fn with_frida_dir(dir: PathBuf) -> Self { Self { frida_dir: Some(dir) } }
}

impl Default for D2dTraceBackend {
    fn default() -> Self { Self::new() }
}

impl CaptureBackend for D2dTraceBackend {
    fn id(&self) -> &'static str { BACKEND_D2D_TRACE }
    fn coverage(&self) -> &'static str { COVERAGE_PIPELINE_PARTIAL }

    fn capture(&self, _session: &mut GuestSession, _req: &CaptureRequest, _work_dir: &Path) -> Result<RenderFrameEvidence, String> {
        Err("L3 D2D pipeline trace is a host-local Frida capture; call D2dTraceBackend::capture_local(target, req, work_dir) or OmniREStudio --render-trace-d2d --target <exe>".into())
    }

    fn capture_local(&self, target: &Path, req: &CaptureRequest, work_dir: &Path) -> Result<RenderFrameEvidence, String> {
        if !target.is_file() { return Err(format!("render trace target not found: {}", target.display())); }
        let frida_dir = resolve_frida_dir(self.frida_dir.as_deref())
            .ok_or_else(|| "bundled Frida runtime not found (set OMNI_FRIDA_DIR / --frida-dir or place runtime/frida next to the executable)".to_string())?;
        let bundled_py = frida_dir.join("python").join(if cfg!(windows) { "python.exe" } else { "python3" });
        let py = if bundled_py.is_file() { bundled_py } else { PathBuf::from(if cfg!(windows) { "python.exe" } else { "python3" }) };
        let script = frida_dir.join("render_d2d_trace.py");
        let js = frida_dir.join("render_d2d_trace.js");
        if !script.is_file() || !js.is_file() {
            return Err(format!("Frida D2D tracer scripts missing under {} (deploy scripts/frida/render_d2d_trace.py and .js there)", frida_dir.display()));
        }
        fs::create_dir_all(work_dir).map_err(|e| format!("create trace work dir: {}", e))?;
        let trace_path = work_dir.join("ws2-l3-trace.json");
        let _ = fs::remove_file(&trace_path);
        let frames = req.max_frames.clamp(1, 120);
        let timeout_secs = (req.timeout_ms.max(20_000) as f64 / 1000.0).ceil() as u64;
        let mut cmd = std::process::Command::new(&py);
        cmd.arg(&script)
            .arg("--target").arg(target)
            .arg("--frames").arg(frames.to_string())
            .arg("--timeout").arg(timeout_secs.to_string())
            .arg("--out").arg(&trace_path)
            .arg("--js").arg(&js)
            .current_dir(&frida_dir);
        if frida_dir.join("pylibs").is_dir() { cmd.env("OMNI_FRIDA_PYLIBS", frida_dir.join("pylibs")); }
        let output = crate::host_exec::run_command_with_timeout(cmd, Duration::from_secs(timeout_secs.saturating_add(15)))
            .map_err(|e| format!("Frida D2D tracer host execution guard: {}", e))?;
        if !output.status.success() {
            return Err(format!("Frida D2D tracer exited with {:?}: {}{}", output.status.code(), String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)));
        }
        let report_text = fs::read_to_string(&trace_path).map_err(|e| format!("read trace report {}: {}", trace_path.display(), e))?;
        let report: Value = serde_json::from_str(&report_text).map_err(|e| format!("parse trace report: {}", e))?;
        let ev = evidence_from_d2d_trace_report(&report, target, work_dir)?;
        let ev_path = work_dir.join("render-evidence-v2.json");
        fs::write(&ev_path, serde_json::to_string_pretty(&ev).map_err(|e| e.to_string())?).map_err(|e| format!("write render evidence: {}", e))?;
        Ok(ev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame_only_evidence() -> RenderFrameEvidence {
        RenderFrameEvidence { schema_version: 2, backend: BACKEND_DXGI.into(), coverage: COVERAGE_FRAME_ONLY.into(), frames: vec![RenderFrame { image_sha256: "a".repeat(64), width: 1024, height: 768, format: "png".into(), bytes: 1000, artifact_path: "frame.png".into(), captured_at: "2026-01-01T00:00:00Z".into(), pixel_source: "DXGI".into(), ..Default::default() }], limitations: vec!["frame only".into()], requested_backend: BACKEND_DXGI.into(), fallback_used: false, fallback_reason: None, pipeline_hooks_used: false, captured_at: "2026-01-01T00:00:00Z".into(), trace: None }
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
        assert_eq!(backend_level(BACKEND_D2D_TRACE), 2);
    }

    #[test]
    fn frame_only_evidence_never_emits_empty_pipeline_arrays() {
        let ev = frame_only_evidence();
        ev.valid_shape().unwrap();
        let txt = serde_json::to_string(&ev).unwrap();
        assert!(!txt.contains("drawCalls"));
        assert!(!txt.contains("shaders"));
        assert!(!txt.contains("resources"));
        assert!(!txt.contains("pipelineEvents"));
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

    #[test]
    fn pipeline_partial_requires_hooks_limitations_and_captured_events() {
        let mut ev = frame_only_evidence();
        ev.backend = BACKEND_D3D11_TRACE.into();
        ev.coverage = COVERAGE_PIPELINE_PARTIAL.into();
        ev.limitations.clear();
        ev.pipeline_hooks_used = true;
        assert!(ev.valid_shape().unwrap_err().contains("limitation"));
        ev.limitations.push("partial coverage".into());
        assert!(ev.valid_shape().unwrap_err().contains("drawCalls or pipelineEvents"));
        ev.frames[0].pipeline_events.push(serde_json::json!({"event": "Present"}));
        ev.valid_shape().unwrap();
        ev.pipeline_hooks_used = false;
        assert!(ev.valid_shape().unwrap_err().contains("pipelineHooksUsed"));
    }

    #[test]
    fn d3d11_trace_backend_declares_l2_partial_and_requires_target() {
        let backend = D3d11TraceBackend::new();
        assert_eq!(backend.id(), BACKEND_D3D11_TRACE);
        assert_eq!(backend.level(), 2);
        assert_eq!(backend.coverage(), COVERAGE_PIPELINE_PARTIAL);
        let err = backend.capture_local(Path::new("definitely-not-a-real-render-target.exe"), &CaptureRequest::default(), Path::new(".")).unwrap_err();
        assert!(err.contains("target not found"));
    }

    #[test]
    fn trace_report_converts_to_pipeline_partial_evidence_v2() {
        let report = serde_json::json!({
            "schemaVersion": 1,
            "status": "captured",
            "fridaVersion": "17.32.1",
            "targetSha256": "b".repeat(64),
            "pid": 1234,
            "framesRequested": 2,
            "framesObserved": 2,
            "captureDurationMs": 120,
            "hookedFunctions": ["d3d11.dll!D3D11CreateDeviceAndSwapChain", "IDXGISwapChain::Present"],
            "device": {"event": "D3D11CreateDeviceAndSwapChain", "driverType": 1, "featureLevel": 45056},
            "swapchainDesc": {"width": 640, "height": 360, "format": 28, "bufferCount": 2, "sampleCount": 1, "windowed": true, "swapEffect": 0},
            "shaders": [{"id": "vs_1", "stage": "vs", "pointer": "0x1", "bytecodeSize": 444, "bytecodeMagic": "DXBC", "bytecodeFnv1a32": "0xc32863f4"}],
            "events": [
                {"sequence": 1, "frameIndex": 0, "event": "ClearRenderTargetView", "renderTargetView": "0x2", "color": [0.1, 0.2, 0.3, 1.0]},
                {"sequence": 2, "frameIndex": 0, "event": "DrawInstanced", "vertexCountPerInstance": 3, "instanceCount": 1, "pipeline": {"vertexShader": {"id": "vs_1"}, "renderTargetView": "0x2", "vertexBuffer": {"pointer": "0x3", "stride": 12}, "indexBuffer": {"pointer": "0x4", "format": 57, "offset": 0}}},
                {"sequence": 3, "frameIndex": 0, "event": "Present", "syncInterval": 1, "flags": 0, "hr": 0},
                {"sequence": 4, "frameIndex": 1, "event": "ClearRenderTargetView", "renderTargetView": "0x2", "color": [0.1, 0.2, 0.3, 1.0]},
                {"sequence": 5, "frameIndex": 1, "event": "Draw", "vertexCount": 3, "startVertexLocation": 0, "pipeline": {"vertexShader": {"id": "vs_1"}}},
                {"sequence": 6, "frameIndex": 1, "event": "Present", "syncInterval": 1, "flags": 0, "hr": 0}
            ],
            "errors": []
        });
        let ev = evidence_from_trace_report(&report, Path::new("render-test-app-d3d11.exe"), Path::new("out")).unwrap();
        assert_eq!(ev.backend, BACKEND_D3D11_TRACE);
        assert_eq!(ev.coverage, COVERAGE_PIPELINE_PARTIAL);
        assert!(ev.pipeline_hooks_used);
        assert!(!ev.fallback_used);
        assert!(ev.fallback_reason.is_none());
        assert!(!ev.limitations.is_empty());
        assert_eq!(ev.frames.len(), 2);
        assert_eq!(ev.frames[0].draw_calls.len(), 1);
        assert_eq!(ev.frames[1].draw_calls.len(), 1);
        assert_eq!(ev.frames[0].shaders.len(), 1);
        assert!(ev.frames[0].pipeline_events.len() >= 3);
        assert_eq!(ev.frames[0].swapchain.as_ref().unwrap()["width"], 640);
        assert_eq!(ev.frames[0].width, 640);
        assert_eq!(ev.frames[0].pixel_source, "none (L2 pipeline trace only; backbuffer pixels not read back)");
        let txt = serde_json::to_string(&ev).unwrap();
        assert!(txt.contains("\"pipelineEvents\""));
        assert!(txt.contains("\"drawCalls\""));
        assert!(txt.contains("\"coverage\":\"pipeline-partial\""));
        assert!(txt.contains("\"pipelineHooksUsed\":true"));
        assert!(txt.contains("\"fridaVersion\":\"17.32.1\""));
        ev.valid_shape().unwrap();
    }

    #[test]
    fn d2d_trace_backend_declares_l3_partial_and_requires_target() {
        let backend = D2dTraceBackend::new();
        assert_eq!(backend.id(), BACKEND_D2D_TRACE);
        assert_eq!(backend.id(), "d2d-pipeline-trace");
        assert_eq!(backend.level(), 2);
        assert_eq!(backend.coverage(), COVERAGE_PIPELINE_PARTIAL);
        let err = backend.capture_local(Path::new("definitely-not-a-real-d2d-target.exe"), &CaptureRequest::default(), Path::new(".")).unwrap_err();
        assert!(err.contains("target not found"));
    }

    #[test]
    fn d2d_trace_report_converts_to_pipeline_partial_evidence_v2() {
        let report = serde_json::json!({
            "schemaVersion": 1,
            "status": "captured",
            "api": "direct2d",
            "fridaVersion": "17.32.1",
            "targetSha256": "c".repeat(64),
            "pid": 4321,
            "framesRequested": 2,
            "framesObserved": 2,
            "captureDurationMs": 150,
            "hookedFunctions": ["d2d1.dll!D2D1CreateFactory", "ID2D1Factory::CreateHwndRenderTarget", "ID2D1RenderTarget::BeginDraw", "ID2D1RenderTarget::EndDraw"],
            "factory": {"pointer": "0x1", "factoryType": 0, "hr": 0},
            "renderTarget": {"kind": "ID2D1HwndRenderTarget", "pointer": "0x2", "hwnd": "0x3", "width": 640, "height": 360, "pixelFormat": 87, "alphaMode": 3, "dpiX": 0, "dpiY": 0},
            "renderTargets": [{"kind": "ID2D1HwndRenderTarget", "pointer": "0x2"}],
            "brushes": [{"pointer": "0x4", "color": {"r": 0.1, "g": 0.55, "b": 0.9, "a": 1.0}}],
            "events": [
                {"sequence": 1, "frameIndex": 0, "event": "D2D1CreateFactory", "factory": "0x1", "factoryType": 0, "hr": 0},
                {"sequence": 2, "frameIndex": 0, "event": "ID2D1Factory::CreateHwndRenderTarget", "renderTargetKind": "ID2D1HwndRenderTarget", "hr": 0, "renderTarget": "0x2", "width": 640, "height": 360, "pixelFormat": 87, "alphaMode": 3},
                {"sequence": 3, "frameIndex": 0, "event": "CreateSolidColorBrush", "renderTarget": "0x2", "color": {"r": 0.1, "g": 0.55, "b": 0.9, "a": 1.0}, "brush": "0x4", "hr": 0},
                {"sequence": 4, "frameIndex": 0, "event": "BeginDraw", "renderTarget": "0x2", "renderTargetKind": "ID2D1HwndRenderTarget"},
                {"sequence": 5, "frameIndex": 0, "event": "Clear", "color": {"r": 0.02, "g": 0.04, "b": 0.09, "a": 1.0}},
                {"sequence": 6, "frameIndex": 0, "event": "FillRectangle", "rect": {"left": 70.0, "top": 60.0, "right": 490.0, "bottom": 280.0}, "brush": "0x4", "brushColor": {"r": 0.1, "g": 0.55, "b": 0.9, "a": 1.0}},
                {"sequence": 7, "frameIndex": 0, "event": "EndDraw", "hr": 0},
                {"sequence": 8, "frameIndex": 1, "event": "BeginDraw"},
                {"sequence": 9, "frameIndex": 1, "event": "Clear", "color": {"r": 0.02, "g": 0.04, "b": 0.09, "a": 1.0}},
                {"sequence": 10, "frameIndex": 1, "event": "FillRectangle", "rect": {"left": 71.0, "top": 60.0, "right": 491.0, "bottom": 280.0}, "brush": "0x4"},
                {"sequence": 11, "frameIndex": 1, "event": "EndDraw", "hr": 0}
            ],
            "errors": []
        });
        let ev = evidence_from_d2d_trace_report(&report, Path::new("render-test-app-d2d.exe"), Path::new("out")).unwrap();
        assert_eq!(ev.backend, BACKEND_D2D_TRACE);
        assert_eq!(ev.coverage, COVERAGE_PIPELINE_PARTIAL);
        assert!(ev.pipeline_hooks_used);
        assert!(!ev.fallback_used);
        assert!(ev.fallback_reason.is_none());
        assert!(!ev.limitations.is_empty());
        assert_eq!(ev.frames.len(), 2);
        assert_eq!(ev.frames[0].draw_calls.len(), 1);
        assert_eq!(ev.frames[1].draw_calls.len(), 1);
        assert_eq!(ev.frames[0].width, 640);
        assert_eq!(ev.frames[0].height, 360);
        assert_eq!(ev.frames[0].format, "DXGI_FORMAT_B8G8R8A8_UNORM");
        assert!(ev.frames[0].shaders.is_empty());
        assert!(ev.frames[0].swapchain.is_none());
        assert!(ev.frames[0].resources.iter().any(|r| r["kind"] == "renderTarget"));
        assert!(ev.frames[0].resources.iter().any(|r| r["kind"] == "solidColorBrush"));
        assert!(ev.frames[0].pipeline_events.iter().any(|e| e["event"] == "BeginDraw"));
        assert!(ev.frames[0].pipeline_events.iter().any(|e| e["event"] == "Clear"));
        assert!(ev.frames[0].pipeline_events.iter().any(|e| e["event"] == "FillRectangle"));
        assert!(ev.frames[0].pipeline_events.iter().any(|e| e["event"] == "EndDraw"));
        let tr = ev.trace.as_ref().unwrap();
        assert_eq!(tr["api"], "direct2d");
        assert_eq!(tr["shaderCount"], 0);
        assert_eq!(tr["beginDrawCount"], 2);
        assert_eq!(tr["endDrawCount"], 2);
        assert_eq!(tr["clearCount"], 2);
        assert_eq!(tr["drawCallCount"], 2);
        assert_eq!(tr["renderTarget"]["kind"], "ID2D1HwndRenderTarget");
        let txt = serde_json::to_string(&ev).unwrap();
        assert!(txt.contains("\"pipelineEvents\""));
        assert!(txt.contains("\"drawCalls\""));
        assert!(txt.contains("\"backend\":\"d2d-pipeline-trace\""));
        assert!(txt.contains("\"coverage\":\"pipeline-partial\""));
        assert!(!txt.contains("\"shaders\""));
        assert!(!txt.contains("\"swapchain\""));
        assert!(ev.limitations.iter().any(|l| l.contains("L3 pipeline-partial")));
        ev.valid_shape().unwrap();
    }

    #[test]
    fn d2d_converter_rejects_non_direct2d_trace_reports() {
        let report = serde_json::json!({"status": "captured", "api": "direct3d11", "events": [{"event": "Draw"}]});
        let err = evidence_from_d2d_trace_report(&report, Path::new("render-test-app-d2d.exe"), Path::new("out")).unwrap_err();
        assert!(err.contains("not a Direct2D capture"));
        let report2 = serde_json::json!({"status": "no_events", "api": "direct2d", "events": []});
        let err2 = evidence_from_d2d_trace_report(&report2, Path::new("render-test-app-d2d.exe"), Path::new("out")).unwrap_err();
        assert!(err2.contains("status='no_events'"));
    }


}

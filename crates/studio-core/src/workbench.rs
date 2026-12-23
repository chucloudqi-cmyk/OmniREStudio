//! M3 lightweight workbench: Case session directories, portable offline report generation,
//! bounded single-file export and Run Diff (JSON + HTML) built on the shared structural IR diff.

use crate::ir::AnalysisIR;
use crate::ir_diff::StructuralDiff;
use crate::util::{compact_timestamp, now_iso, sha256_file, sha256_hex};
use crate::VERSION;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const CASE_SCHEMA_VERSION: u32 = 1;
pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const THUMBNAIL_MAX_EDGE: u32 = 480;
pub const THUMBNAIL_JPEG_QUALITY: u8 = 78;
/// Single-file HTML hard budget bounds (4–8 MiB). Default is 6 MiB.
pub const SINGLE_FILE_MIN_BUDGET_BYTES: usize = 4 * 1024 * 1024;
pub const SINGLE_FILE_MAX_BUDGET_BYTES: usize = 8 * 1024 * 1024;
pub const SINGLE_FILE_DEFAULT_BUDGET_BYTES: usize = 6 * 1024 * 1024;
pub const TIMELINE_PAGE_SIZE: usize = 20;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CaseRunRef {
    pub run_id: String,
    pub created_at: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub run_config: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub run_version: Option<String>,
    pub manifest_path: String,
    pub analysis_id: String,
    pub artifact_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseFile {
    pub schema_version: u32,
    pub case_id: String,
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
    pub target: String,
    #[serde(default)]
    pub target_sha256: Option<String>,
    pub runs: Vec<CaseRunRef>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseThumbnail {
    /// Case-root relative path, e.g. `reports/assets/thumbnails/<sha>.thumb.jpg`.
    pub path: String,
    pub format: String,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseArtifact {
    pub sha256: String,
    pub name: String,
    /// Case-root relative path, e.g. `evidence/<sha>.png`.
    pub stored_path: String,
    pub bytes: u64,
    pub mime: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail: Option<CaseThumbnail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbnail_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CaseRunCounts {
    pub claims: usize,
    pub evidence: usize,
    pub unknowns: usize,
    pub entities: usize,
    pub relations: usize,
    pub artifacts: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseRunManifest {
    pub schema_version: u32,
    pub case_id: String,
    pub run_id: String,
    pub created_at: String,
    #[serde(default)]
    pub label: Option<String>,
    pub target: String,
    #[serde(default)]
    pub target_sha256: Option<String>,
    pub target_size: u64,
    pub target_kind: String,
    pub format: String,
    pub omni_version: String,
    pub config_fingerprint: String,
    #[serde(default)]
    pub run_config: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    #[serde(default)]
    pub run_version: Option<String>,
    pub analysis_id: String,
    pub analysis_environment_fingerprint: String,
    pub ir_path: String,
    pub ir_sha256: String,
    #[serde(default)]
    pub report_md_path: Option<String>,
    pub counts: CaseRunCounts,
    pub artifacts: Vec<CaseArtifact>,
    #[serde(default)]
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CaseRunOptions {
    pub run_id: Option<String>,
    pub label: Option<String>,
    pub run_config: Option<String>,
    pub snapshot: Option<String>,
    pub run_version: Option<String>,
    pub artifacts: Vec<PathBuf>,
    pub copy_target: bool,
    pub single_file: bool,
    pub single_file_budget_bytes: usize,
}

impl Default for CaseRunOptions {
    fn default() -> Self {
        Self {
            run_id: None,
            label: None,
            run_config: None,
            snapshot: None,
            run_version: None,
            artifacts: Vec::new(),
            copy_target: true,
            single_file: false,
            single_file_budget_bytes: SINGLE_FILE_DEFAULT_BUDGET_BYTES,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseRunResult {
    pub case_id: String,
    pub run_id: String,
    pub run_dir: String,
    pub manifest_path: String,
    pub portable_report_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_file_report_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_file_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_file_budget_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_file_degraded_thumbnails: Option<usize>,
    pub artifact_count: usize,
    pub claim_count: usize,
    pub evidence_count: usize,
    pub timeline_entries: usize,
    pub report_embedded_thumbnails: usize,
    pub report_degraded_thumbnails: usize,
}

#[derive(Clone, Debug)]
pub struct CaseReportOptions {
    pub single_file: bool,
    pub single_file_budget_bytes: usize,
}

impl Default for CaseReportOptions {
    fn default() -> Self {
        Self { single_file: false, single_file_budget_bytes: SINGLE_FILE_DEFAULT_BUDGET_BYTES }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaseReportResult {
    pub schema_version: u32,
    pub case_id: String,
    pub portable_report_path: String,
    pub portable_bytes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_file_report_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_file_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_file_budget_bytes: Option<usize>,
    pub embedded_thumbnails: usize,
    pub degraded_thumbnails: usize,
    pub timeline_entries: usize,
    pub runs: usize,
    pub artifacts: usize,
    pub claims: usize,
    pub evidence: usize,
    pub unknowns: usize,
}

pub fn clamp_single_file_budget_mb(mb: u64) -> usize {
    let bytes = (mb as usize).saturating_mul(1024 * 1024);
    clamp_single_file_budget_bytes(bytes)
}

pub fn clamp_single_file_budget_bytes(bytes: usize) -> usize {
    if bytes == 0 { return SINGLE_FILE_DEFAULT_BUDGET_BYTES; }
    bytes.clamp(SINGLE_FILE_MIN_BUDGET_BYTES, SINGLE_FILE_MAX_BUDGET_BYTES)
}

fn validate_component(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 96 || value == "." || value == ".."
        || !value.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("invalid {} '{}': use 1-96 chars [A-Za-z0-9._-], no path separators", label, value));
    }
    Ok(())
}

fn clean_opt(v: Option<String>) -> Option<String> {
    v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn safe_ext(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s.len() <= 8 && s.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or_else(|| "bin".to_string())
}

fn artifact_mime_kind(path: &Path) -> (String, String) {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" => ("image/png".into(), "image".into()),
        "jpg" | "jpeg" => ("image/jpeg".into(), "image".into()),
        "bmp" => ("image/bmp".into(), "image".into()),
        "gif" => ("image/gif".into(), "image".into()),
        "webp" => ("image/webp".into(), "image".into()),
        "json" => ("application/json".into(), "json".into()),
        "md" | "txt" | "log" | "csv" => ("text/plain".into(), "text".into()),
        "exe" | "dll" | "sys" => ("application/vnd.microsoft.portable-executable".into(), "binary".into()),
        "zip" | "gz" | "7z" | "tar" => ("application/octet-stream".into(), "archive".into()),
        _ => ("application/octet-stream".into(), "binary".into()),
    }
}

fn thumbnail_dimensions(width: u32, height: u32) -> Result<(u32, u32), String> {
    if width == 0 || height == 0 { return Err("image has zero dimensions".into()); }
    let longest = width.max(height);
    if longest <= THUMBNAIL_MAX_EDGE { return Ok((width, height)); }
    let scale = THUMBNAIL_MAX_EDGE as f64 / longest as f64;
    let nw = ((width as f64 * scale).round() as u32).clamp(1, THUMBNAIL_MAX_EDGE);
    let nh = ((height as f64 * scale).round() as u32).clamp(1, THUMBNAIL_MAX_EDGE);
    Ok((nw, nh))
}

pub fn create_thumbnail(source: &Path, thumbnails_dir: &Path, sha256: &str) -> Result<CaseThumbnail, String> {
    use image::codecs::jpeg::JpegEncoder;
    use image::imageops::FilterType;
    use image::{DynamicImage, ImageFormat};
    fs::create_dir_all(thumbnails_dir).map_err(|e| format!("create thumbnails dir: {}", e))?;
    let img = image::open(source).map_err(|e| format!("decode image {}: {}", source.display(), e))?;
    let (w, h) = (img.width(), img.height());
    let (nw, nh) = thumbnail_dimensions(w, h)?;
    let has_alpha = img.color().has_alpha();
    if has_alpha {
        let resized = image::imageops::resize(&img.to_rgba8(), nw, nh, FilterType::Triangle);
        let path = thumbnails_dir.join(format!("{}.thumb.png", sha256));
        DynamicImage::ImageRgba8(resized).save_with_format(&path, ImageFormat::Png)
            .map_err(|e| format!("encode PNG thumbnail: {}", e))?;
        let bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok(CaseThumbnail {
            path: format!("reports/assets/thumbnails/{}.thumb.png", sha256),
            format: "png".into(),
            width: nw,
            height: nh,
            bytes,
        })
    } else {
        let resized = image::imageops::resize(&img.to_rgb8(), nw, nh, FilterType::Triangle);
        let path = thumbnails_dir.join(format!("{}.thumb.jpg", sha256));
        let mut file = fs::File::create(&path).map_err(|e| format!("create JPEG thumbnail: {}", e))?;
        let mut encoder = JpegEncoder::new_with_quality(&mut file, THUMBNAIL_JPEG_QUALITY);
        encoder.encode_image(&resized).map_err(|e| format!("encode JPEG thumbnail: {}", e))?;
        let bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok(CaseThumbnail {
            path: format!("reports/assets/thumbnails/{}.thumb.jpg", sha256),
            format: "jpeg".into(),
            width: nw,
            height: nh,
            bytes,
        })
    }
}

fn ingest_artifact(source: &Path, case_dir: &Path, evidence_dir: &Path, thumbnails_dir: &Path) -> Result<CaseArtifact, String> {
    if !source.is_file() { return Err(format!("artifact is not a file: {}", source.display())); }
    let sha256 = sha256_file(source)?;
    let bytes = fs::metadata(source).map_err(|e| format!("stat artifact {}: {}", source.display(), e))?.len();
    let ext = safe_ext(source);
    let stored_name = format!("{}.{}", sha256, ext);
    let stored_abs = evidence_dir.join(&stored_name);
    if !stored_abs.exists() {
        fs::copy(source, &stored_abs).map_err(|e| format!("copy artifact {} -> {}: {}", source.display(), stored_abs.display(), e))?;
    }
    let (mime, kind) = artifact_mime_kind(source);
    let (thumbnail, thumbnail_error) = if kind == "image" {
        match create_thumbnail(&stored_abs, thumbnails_dir, &sha256) {
            Ok(t) => (Some(t), None),
            Err(e) => (None, Some(e)),
        }
    } else {
        (None, None)
    };
    let name = source.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| stored_name.clone());
    let _ = case_dir;
    Ok(CaseArtifact {
        sha256,
        name,
        stored_path: format!("evidence/{}", stored_name),
        bytes,
        mime,
        kind,
        source_path: Some(source.to_string_lossy().to_string()),
        thumbnail,
        thumbnail_error,
    })
}

fn load_or_create_case(case_dir: &Path, ir: &AnalysisIR) -> Result<CaseFile, String> {
    let path = case_dir.join("case.json");
    if path.is_file() {
        let text = fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path.display(), e))?;
        return serde_json::from_str(&text).map_err(|e| format!("parse {}: {}", path.display(), e));
    }
    let now = now_iso();
    let target_tag = ir.sample.sha256.as_deref().map(|s| &s[..s.len().min(8)])
        .unwrap_or_else(|| "target");
    let case_id = format!("case_{}_{}", compact_timestamp(), target_tag);
    let name = case_dir.file_name().and_then(|s| s.to_str()).filter(|s| !s.is_empty()).unwrap_or("case").to_string();
    Ok(CaseFile {
        schema_version: CASE_SCHEMA_VERSION,
        case_id,
        name,
        created_at: now.clone(),
        updated_at: now,
        target: ir.sample.target.clone(),
        target_sha256: ir.sample.sha256.clone(),
        runs: Vec::new(),
        notes: Vec::new(),
    })
}

pub fn add_analysis_run_to_case(case_dir: &Path, ir_path: &Path, opts: &CaseRunOptions) -> Result<CaseRunResult, String> {
    let ir_bytes = fs::read(ir_path).map_err(|e| format!("read analysis IR {}: {}", ir_path.display(), e))?;
    let ir: AnalysisIR = serde_json::from_slice(&ir_bytes).map_err(|e| format!("parse analysis IR {}: {}", ir_path.display(), e))?;
    ir.validate_ir().map_err(|errs| format!("analysis IR validation failed: {}", errs.join("; ")))?;
    fs::create_dir_all(case_dir).map_err(|e| format!("create case dir {}: {}", case_dir.display(), e))?;
    let evidence_dir = case_dir.join("evidence");
    let runs_dir = case_dir.join("runs");
    let reports_dir = case_dir.join("reports");
    let thumbnails_dir = reports_dir.join("assets").join("thumbnails");
    for d in [&evidence_dir, &runs_dir, &reports_dir, &thumbnails_dir] {
        fs::create_dir_all(d).map_err(|e| format!("create {}: {}", d.display(), e))?;
    }
    let mut case = load_or_create_case(case_dir, &ir)?;
    let run_id = match &opts.run_id {
        Some(v) => { validate_component("run id", v)?; v.clone() }
        None => format!("run-{}", compact_timestamp()),
    };
    if case.runs.iter().any(|r| r.run_id == run_id) {
        return Err(format!("run id '{}' already exists in case {}; choose a new --run-id", run_id, case.case_id));
    }
    let run_dir = runs_dir.join(&run_id);
    if run_dir.exists() {
        return Err(format!("run directory already exists: {}", run_dir.display()));
    }

    let target_path = PathBuf::from(&ir.sample.target);
    let target_sha = ir.sample.sha256.clone().or_else(|| if target_path.is_file() { sha256_file(&target_path).ok() } else { None });
    if let Some(existing) = &case.target_sha256 {
        if let Some(new_sha) = &target_sha {
            if existing != new_sha {
                return Err(format!("case target mismatch: case {} tracks sha256 {}, new run target is {}; Run Diff only compares runs of the same target", case.case_id, existing, new_sha));
            }
        } else if case.target != ir.sample.target {
            return Err(format!("case target mismatch: case {} tracks '{}', new run target is '{}'", case.case_id, case.target, ir.sample.target));
        }
    }
    if case.target_sha256.is_none() { case.target_sha256 = target_sha.clone(); }

    fs::create_dir_all(&run_dir).map_err(|e| format!("create {}: {}", run_dir.display(), e))?;
    let run_ir_path = run_dir.join("analysis-ir.json");
    fs::write(&run_ir_path, &ir_bytes).map_err(|e| format!("write {}: {}", run_ir_path.display(), e))?;
    let ir_sha256 = sha256_hex(&ir_bytes);
    let mut report_md_path = None;
    if let Some(parent) = ir_path.parent() {
        let src_report = parent.join("report.md");
        if src_report.is_file() {
            let dst = run_dir.join("report.md");
            fs::copy(&src_report, &dst).map_err(|e| format!("copy run report.md: {}", e))?;
            report_md_path = Some(format!("runs/{}/report.md", run_id));
        }
        let src_env = parent.join("environment.json");
        if src_env.is_file() {
            let _ = fs::copy(src_env, run_dir.join("environment.json"));
        }
    }

    let mut artifact_candidates: Vec<PathBuf> = Vec::new();
    if opts.copy_target && target_path.is_file() { artifact_candidates.push(target_path.clone()); }
    for a in &opts.artifacts {
        if !a.is_file() { return Err(format!("artifact not found or not a file: {}", a.display())); }
        artifact_candidates.push(a.clone());
    }
    for ev in &ir.evidence {
        if let Some(reference) = &ev.artifact_ref {
            let p = PathBuf::from(reference);
            if p.is_file() { artifact_candidates.push(p); }
        }
    }
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut seen_sha: BTreeSet<String> = BTreeSet::new();
    let mut artifacts: Vec<CaseArtifact> = Vec::new();
    for candidate in artifact_candidates {
        let key = candidate.to_string_lossy().to_string();
        if !seen_paths.insert(key) { continue; }
        let art = ingest_artifact(&candidate, case_dir, &evidence_dir, &thumbnails_dir)?;
        if seen_sha.insert(art.sha256.clone()) { artifacts.push(art); }
    }
    artifacts.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then_with(|| a.sha256.cmp(&b.sha256)));

    let counts = CaseRunCounts {
        claims: ir.claims.len(),
        evidence: ir.evidence.len(),
        unknowns: ir.unknowns.len(),
        entities: ir.entities.len(),
        relations: ir.relations.len(),
        artifacts: artifacts.len(),
    };
    let created_at = now_iso();
    let manifest = CaseRunManifest {
        schema_version: CASE_SCHEMA_VERSION,
        case_id: case.case_id.clone(),
        run_id: run_id.clone(),
        created_at: created_at.clone(),
        label: clean_opt(opts.label.clone()),
        target: ir.sample.target.clone(),
        target_sha256: target_sha.clone(),
        target_size: ir.sample.size,
        target_kind: ir.sample.kind.clone(),
        format: ir.sample.format.clone(),
        omni_version: if ir.environment.omni_version.trim().is_empty() { VERSION.to_string() } else { ir.environment.omni_version.clone() },
        config_fingerprint: ir.environment.analysis_profile_hash.clone(),
        run_config: clean_opt(opts.run_config.clone()),
        snapshot: clean_opt(opts.snapshot.clone()),
        run_version: clean_opt(opts.run_version.clone()),
        analysis_id: ir.analysis_id.clone(),
        analysis_environment_fingerprint: ir.environment_fingerprint.clone(),
        ir_path: format!("runs/{}/analysis-ir.json", run_id),
        ir_sha256,
        report_md_path,
        counts: counts.clone(),
        artifacts: artifacts.clone(),
        limitations: vec![
            "Static analysis only: claims are evidence-linked static clues, not runtime confirmation.".to_string(),
            "Portable report embeds metadata, bounded thumbnails and relative links only; raw artifacts remain in evidence/.".to_string(),
        ],
    };
    let manifest_path = run_dir.join("manifest.json");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?).map_err(|e| format!("write {}: {}", manifest_path.display(), e))?;

    case.runs.push(CaseRunRef {
        run_id: run_id.clone(),
        created_at,
        label: clean_opt(opts.label.clone()),
        run_config: clean_opt(opts.run_config.clone()),
        snapshot: clean_opt(opts.snapshot.clone()),
        run_version: clean_opt(opts.run_version.clone()),
        manifest_path: format!("runs/{}/manifest.json", run_id),
        analysis_id: ir.analysis_id.clone(),
        artifact_count: artifacts.len(),
    });
    case.updated_at = now_iso();
    let case_path = case_dir.join("case.json");
    fs::write(&case_path, serde_json::to_vec_pretty(&case).map_err(|e| e.to_string())?).map_err(|e| format!("write {}: {}", case_path.display(), e))?;

    let report_opts = CaseReportOptions {
        single_file: opts.single_file,
        single_file_budget_bytes: clamp_single_file_budget_bytes(opts.single_file_budget_bytes),
    };
    let report = render_case_reports(case_dir, &report_opts)?;
    Ok(CaseRunResult {
        case_id: case.case_id,
        run_id,
        run_dir: run_dir.to_string_lossy().to_string(),
        manifest_path: manifest_path.to_string_lossy().to_string(),
        portable_report_path: report.portable_report_path,
        single_file_report_path: report.single_file_report_path,
        single_file_bytes: report.single_file_bytes,
        single_file_budget_bytes: report.single_file_budget_bytes,
        single_file_degraded_thumbnails: if report.single_file_bytes.is_some() { Some(report.degraded_thumbnails) } else { None },
        artifact_count: artifacts.len(),
        claim_count: counts.claims,
        evidence_count: counts.evidence,
        timeline_entries: report.timeline_entries,
        report_embedded_thumbnails: report.embedded_thumbnails,
        report_degraded_thumbnails: report.degraded_thumbnails,
    })
}

#[derive(Clone, Debug)]
struct LoadedRun {
    manifest: CaseRunManifest,
    ir: AnalysisIR,
}

fn load_case_and_runs(case_dir: &Path) -> Result<(CaseFile, Vec<LoadedRun>), String> {
    let case_path = case_dir.join("case.json");
    let case_text = fs::read_to_string(&case_path).map_err(|e| format!("read {}: {}", case_path.display(), e))?;
    let case: CaseFile = serde_json::from_str(&case_text).map_err(|e| format!("parse {}: {}", case_path.display(), e))?;
    let mut runs = Vec::new();
    for rr in &case.runs {
        let run_dir = case_dir.join("runs").join(&rr.run_id);
        let manifest_path = run_dir.join("manifest.json");
        let manifest_text = fs::read_to_string(&manifest_path).map_err(|e| format!("read {}: {}", manifest_path.display(), e))?;
        let manifest: CaseRunManifest = serde_json::from_str(&manifest_text).map_err(|e| format!("parse {}: {}", manifest_path.display(), e))?;
        let ir_path = case_dir.join(&manifest.ir_path);
        let ir_text = fs::read_to_string(&ir_path).map_err(|e| format!("read {}: {}", ir_path.display(), e))?;
        let ir: AnalysisIR = serde_json::from_str(&ir_text).map_err(|e| format!("parse {}: {}", ir_path.display(), e))?;
        runs.push(LoadedRun { manifest, ir });
    }
    Ok((case, runs))
}

pub fn load_case(case_dir: &Path) -> Result<CaseFile, String> {
    let p = case_dir.join("case.json");
    let text = fs::read_to_string(&p).map_err(|e| format!("read {}: {}", p.display(), e))?;
    serde_json::from_str(&text).map_err(|e| format!("parse {}: {}", p.display(), e))
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn dom_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    if out.is_empty() { "x".to_string() } else { out }
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn artifact_raw_href(a: &CaseArtifact) -> String {
    format!("../{}", a.stored_path.replace('\\', "/"))
}

fn report_thumb_src(t: &CaseThumbnail) -> String {
    t.path.strip_prefix("reports/").unwrap_or(&t.path).replace('\\', "/")
}

fn artifact_dom_id(run_id: &str, sha256: &str) -> String {
    format!("art-{}-{}", dom_token(run_id), &sha256[..sha256.len().min(16)])
}

fn evidence_record_sha256(ev: &crate::ir::Evidence) -> String {
    sha256_hex(&serde_json::to_vec(ev).unwrap_or_default())
}

fn extract_summary_sha256(summary: &str) -> Option<String> {
    let idx = summary.find("sha256=")?;
    let rest = &summary[idx + 7..];
    let candidate: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if candidate.len() == 64 { Some(candidate.to_ascii_lowercase()) } else { None }
}

fn find_artifact_for_evidence(ev: &crate::ir::Evidence, artifacts: &[CaseArtifact]) -> Option<usize> {
    if let Some(reference) = &ev.artifact_ref {
        let norm = reference.replace('\\', "/").to_ascii_lowercase();
        let base = Path::new(reference).file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
        for (i, a) in artifacts.iter().enumerate() {
            let sp = a.source_path.as_deref().unwrap_or("").replace('\\', "/").to_ascii_lowercase();
            let stored = a.stored_path.replace('\\', "/").to_ascii_lowercase();
            if sp == norm || stored == norm || (!base.is_empty() && a.name.to_ascii_lowercase() == base) {
                return Some(i);
            }
        }
    }
    if let Some(sha) = extract_summary_sha256(&ev.summary) {
        if let Some(i) = artifacts.iter().position(|a| a.sha256 == sha) {
            return Some(i);
        }
    }
    None
}

enum ThumbRendering<'a> {
    Portable,
    Single { data_uris: &'a BTreeMap<String, String>, degraded: &'a BTreeSet<String> },
}

fn thumb_placeholder(art: &CaseArtifact, note: &str) -> String {
    let href = artifact_raw_href(art);
    format!(
        "<div class=\"thumb-placeholder\"><strong>{}</strong><br><code>sha256={}</code><br><code>path={}</code></div>",
        esc(note), esc(&art.sha256), esc(&href)
    )
}

fn render_artifact_thumb(case_dir: &Path, art: &CaseArtifact, mode: &ThumbRendering<'_>) -> String {
    let href = artifact_raw_href(art);
    match mode {
        ThumbRendering::Portable => {
            if let Some(t) = &art.thumbnail {
                if case_dir.join(&t.path).is_file() {
                    let src = report_thumb_src(t);
                    format!(
                        "<a href=\"{}\"><img src=\"{}\" alt=\"thumbnail: {}\" width=\"{}\" height=\"{}\" loading=\"lazy\"></a>",
                        esc(&href), esc(&src), esc(&art.name), t.width, t.height
                    )
                } else {
                    thumb_placeholder(art, "thumbnail file missing")
                }
            } else if let Some(err) = &art.thumbnail_error {
                thumb_placeholder(art, &format!("thumbnail unavailable: {}", err))
            } else {
                "<span class=\"muted\">no thumbnail</span>".to_string()
            }
        }
        ThumbRendering::Single { data_uris, degraded } => {
            if degraded.contains(&art.sha256) {
                thumb_placeholder(art, "thumbnail omitted by single-file budget (hash + path placeholder)")
            } else if let Some(uri) = data_uris.get(&art.sha256) {
                format!("<img src=\"{}\" alt=\"thumbnail: {}\" loading=\"lazy\">", esc(uri), esc(&art.name))
            } else if let Some(err) = &art.thumbnail_error {
                thumb_placeholder(art, &format!("thumbnail unavailable: {}", err))
            } else {
                thumb_placeholder(art, "thumbnail unavailable")
            }
        }
    }
}

#[derive(Clone)]
struct TimelineEntry {
    timestamp: String,
    run_id: String,
    kind: String,
    title: String,
    detail: String,
    anchor: Option<String>,
}

const REPORT_CSS: &str = r#"<style>
:root{color-scheme:light dark}body{margin:0;font:14px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:#0f1419;color:#e6edf3}
header{padding:24px 28px;background:#161b22;border-bottom:1px solid #30363d}h1{margin:0 0 6px;font-size:22px}h2{font-size:16px;margin:0 0 10px}h3{font-size:14px;margin:16px 0 6px}
main{padding:20px 28px 48px;max-width:1500px;margin:0 auto}section{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px 18px;margin:16px 0}
.muted{color:#8b949e}.mono,code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;word-break:break-all}code{background:#0d1117;padding:1px 4px;border-radius:4px;border:1px solid #21262d}
.meta-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px 18px}.meta-grid div{overflow-wrap:anywhere}.label{color:#8b949e;font-size:12px;display:block}
table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{border-bottom:1px solid #30363d;padding:6px 8px;text-align:left;vertical-align:top}th{color:#8b949e;font-weight:600;position:sticky;top:0;background:#161b22}
.table-wrap{overflow-x:auto}a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}
.badge{display:inline-block;border:1px solid #30363d;border-radius:999px;padding:1px 7px;font-size:11px;margin-right:6px;background:#0d1117}.kind-evidence{border-color:#1f6feb}.kind-claim{border-color:#238636}.kind-unknown{border-color:#9e6a03}.kind-artifact{border-color:#6e40c9}.kind-run{border-color:#8b949e}
#timeline-list{list-style:none;margin:0;padding:0}.timeline-item{padding:8px 0;border-bottom:1px solid #21262d}.timeline-item .ts{color:#8b949e;font-family:ui-monospace,Consolas,monospace;font-size:11.5px;margin-right:8px}.timeline-item .detail{color:#c9d1d9;margin-top:3px;overflow-wrap:anywhere}
.pager{display:flex;gap:10px;align-items:center;margin-top:12px}.pager button{background:#21262d;color:#e6edf3;border:1px solid #30363d;border-radius:6px;padding:5px 12px;cursor:pointer}.pager button:disabled{opacity:.4;cursor:default}
.artifact-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:14px}.artifact-card{margin:0;background:#0d1117;border:1px solid #30363d;border-radius:8px;padding:10px;overflow:hidden}.artifact-card img{max-width:100%;max-height:480px;height:auto;display:block;border-radius:4px;border:1px solid #30363d;background:#000}.artifact-card figcaption{margin-top:8px;font-size:12px;overflow-wrap:anywhere}
.thumb-placeholder{min-height:90px;border:1px dashed #30363d;border-radius:4px;padding:10px;font-size:12px;display:flex;flex-direction:column;justify-content:center;gap:3px;overflow-wrap:anywhere}
footer{color:#8b949e;font-size:12px;margin-top:24px}.summary-cards{display:flex;flex-wrap:wrap;gap:10px}.card{border:1px solid #30363d;border-radius:6px;padding:8px 12px;background:#0d1117}.card b{font-size:16px;display:block}
</style>"#;

fn build_report_html(case_dir: &Path, case: &CaseFile, runs: &[LoadedRun], thumb_mode: &ThumbRendering<'_>) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let generated = now_iso();
    let total_claims: usize = runs.iter().map(|r| r.ir.claims.len()).sum();
    let total_evidence: usize = runs.iter().map(|r| r.ir.evidence.len()).sum();
    let total_unknowns: usize = runs.iter().map(|r| r.ir.unknowns.len()).sum();
    let total_artifacts: usize = runs.iter().map(|r| r.manifest.artifacts.len()).sum();
    let mut embedded_thumbs = 0usize;
    let mut degraded_thumbs = 0usize;
    for run in runs {
        for art in &run.manifest.artifacts {
            if art.thumbnail.is_some() {
                match thumb_mode {
                    ThumbRendering::Portable => { embedded_thumbs += 1; }
                    ThumbRendering::Single { data_uris, degraded } => {
                        if degraded.contains(&art.sha256) { degraded_thumbs += 1; }
                        else if data_uris.contains_key(&art.sha256) { embedded_thumbs += 1; }
                    }
                }
            }
        }
    }
    s.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    let _ = write!(s, "<meta name=\"omni-report-schema\" content=\"{}\"><meta name=\"omni-case-id\" content=\"{}\">", REPORT_SCHEMA_VERSION, esc(&case.case_id));
    let _ = write!(s, "<title>OmniRE Case Report · {}</title>", esc(&case.name));
    s.push_str(REPORT_CSS);
    s.push_str("</head><body><header>");
    let _ = writeln!(s, "<h1>OmniRE Studio Case Report · {}</h1>", esc(&case.name));
    let _ = writeln!(s, "<div class=\"muted\">Offline portable report · schema v{} · generated {} · OmniRE Studio {}</div>", REPORT_SCHEMA_VERSION, esc(&generated), esc(VERSION));
    s.push_str("</header><main>");

    // Case metadata.
    s.push_str("<section id=\"case-metadata\"><h2>Case metadata</h2><div class=\"meta-grid\">");
    let meta = [
        ("Case ID", case.case_id.clone()),
        ("Target", case.target.clone()),
        ("Target SHA-256", case.target_sha256.clone().unwrap_or_else(|| "(directory fingerprint; see run manifests)".into())),
        ("Created", case.created_at.clone()),
        ("Updated", case.updated_at.clone()),
        ("Runs", runs.len().to_string()),
        ("Claims / Evidence", format!("{} / {}", total_claims, total_evidence)),
        ("Artifacts", format!("{} (raw kept under evidence/)", total_artifacts)),
        ("Thumbnails", format!("{} embedded/copied · {} degraded placeholders", embedded_thumbs, degraded_thumbs)),
    ];
    for (label, value) in meta {
        let _ = writeln!(s, "<div><span class=\"label\">{}</span><span class=\"mono\">{}</span></div>", esc(label), esc(&value));
    }
    s.push_str("</div></section>");

    // Per-run metadata.
    s.push_str("<section id=\"runs\"><h2>Runs</h2><div class=\"table-wrap\"><table><thead><tr><th>Run</th><th>Label / Config / Snapshot / Version</th><th>Analysis</th><th>Counts</th><th>Manifest</th></tr></thead><tbody>");
    for run in runs {
        let m = &run.manifest;
        let _ = write!(s, "<tr id=\"run-{}\"><td><code>{}</code><br><span class=\"muted\">{}</span></td><td>label: {}<br>config: {}<br>snapshot: {}<br>version: {}</td>",
            dom_token(&m.run_id), esc(&m.run_id), esc(&m.created_at),
            esc(m.label.as_deref().unwrap_or("—")), esc(m.run_config.as_deref().unwrap_or("—")),
            esc(m.snapshot.as_deref().unwrap_or("—")), esc(m.run_version.as_deref().unwrap_or("—")));
        let _ = write!(s, "<td><code>{}</code><br><span class=\"muted\">IR sha256 </span><code>{}</code><br><span class=\"muted\">configFingerprint </span><code>{}</code></td>",
            esc(&m.analysis_id), esc(&m.ir_sha256), esc(&m.config_fingerprint));
        let _ = write!(s, "<td>claims {} · evidence {} · unknowns {} · entities {} · relations {} · artifacts {}</td><td><a href=\"../{}\">manifest.json</a>{}</td></tr>",
            m.counts.claims, m.counts.evidence, m.counts.unknowns, m.counts.entities, m.counts.relations, m.counts.artifacts, esc(&format!("runs/{}/manifest.json", m.run_id)),
            m.report_md_path.as_ref().map(|p| format!(" · <a href=\"../{}\">report.md</a>", esc(p))).unwrap_or_default());
    }
    s.push_str("</tbody></table></div></section>");

    // Build and sort timeline entries.
    let mut timeline: Vec<TimelineEntry> = Vec::new();
    for run in runs {
        let m = &run.manifest;
        timeline.push(TimelineEntry {
            timestamp: m.created_at.clone(),
            run_id: m.run_id.clone(),
            kind: "run".into(),
            title: format!("Run {} ({})", m.run_id, m.run_config.as_deref().or(m.label.as_deref()).unwrap_or("default config")),
            detail: format!("analysis {} · target sha256 {} · snapshot {} · version {}", m.analysis_id, m.target_sha256.as_deref().unwrap_or("(dir)"), m.snapshot.as_deref().unwrap_or("—"), m.run_version.as_deref().unwrap_or(&m.omni_version)),
            anchor: Some(format!("run-{}", dom_token(&m.run_id))),
        });
        for art in &m.artifacts {
            timeline.push(TimelineEntry {
                timestamp: m.created_at.clone(),
                run_id: m.run_id.clone(),
                kind: "artifact".into(),
                title: format!("Artifact {}", art.name),
                detail: format!("{} bytes · {} · sha256 {}", art.bytes, art.mime, art.sha256),
                anchor: Some(artifact_dom_id(&m.run_id, &art.sha256)),
            });
        }
        for ev in &run.ir.evidence {
            let rec_sha = evidence_record_sha256(ev);
            timeline.push(TimelineEntry {
                timestamp: if ev.created_at.trim().is_empty() { m.created_at.clone() } else { ev.created_at.clone() },
                run_id: m.run_id.clone(),
                kind: "evidence".into(),
                title: format!("Evidence: {}", ev.title),
                detail: format!("{} · {:?} · record sha256 {}", ev.kind, ev.trust_domain, rec_sha),
                anchor: Some(format!("ev-{}-{}", dom_token(&m.run_id), dom_token(&ev.id))),
            });
        }
        for c in &run.ir.claims {
            timeline.push(TimelineEntry {
                timestamp: m.created_at.clone(),
                run_id: m.run_id.clone(),
                kind: "claim".into(),
                title: format!("{} · {}", c.category, c.state.as_str()),
                detail: c.statement.clone(),
                anchor: Some(format!("cl-{}-{}", dom_token(&m.run_id), dom_token(&c.id))),
            });
        }
        for u in &run.ir.unknowns {
            timeline.push(TimelineEntry {
                timestamp: m.created_at.clone(),
                run_id: m.run_id.clone(),
                kind: "unknown".into(),
                title: "Unknown".into(),
                detail: format!("{} [{}] {}", u.question, u.priority, u.impact),
                anchor: Some(format!("unk-{}-{}", dom_token(&m.run_id), dom_token(&u.id))),
            });
        }
    }
    timeline.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));

    // Paginated timeline.
    let _ = writeln!(s, "<section id=\"timeline\" data-page-size=\"{}\" data-total=\"{}\"><h2>Timeline <span class=\"muted\">({} entries · {} per page)</span></h2>", TIMELINE_PAGE_SIZE, timeline.len(), timeline.len(), TIMELINE_PAGE_SIZE);
    if timeline.is_empty() {
        s.push_str("<p class=\"muted\">No timeline entries.</p>");
    } else {
        s.push_str("<ol id=\"timeline-list\">");
        for e in &timeline {
            let _ = write!(s, "<li class=\"timeline-item\" data-kind=\"{}\"><span class=\"ts\">{}</span><span class=\"badge kind-{}\">{}</span>", esc(&e.kind), esc(&e.timestamp), esc(&e.kind), esc(&e.kind));
            match &e.anchor {
                Some(a) => { let _ = write!(s, "<a href=\"#{}\">{} </a>", esc(a), esc(&e.title)); }
                None => { let _ = write!(s, "<strong>{}</strong>", esc(&e.title)); }
            }
            let _ = write!(s, "<span class=\"muted\">· run {}</span><div class=\"detail\">{}</div></li>", esc(&e.run_id), esc(&e.detail));
        }
        s.push_str("</ol><div class=\"pager\"><button id=\"timeline-prev\" type=\"button\">Prev</button><span id=\"timeline-page-info\" class=\"muted\"></span><button id=\"timeline-next\" type=\"button\">Next</button></div>");
    }
    s.push_str("</section>");

    // Claims index.
    s.push_str("<section id=\"claims\"><h2>Claim index</h2>");
    if total_claims == 0 { s.push_str("<p class=\"muted\">No claims recorded.</p>"); }
    else {
        s.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Run</th><th>Claim ID</th><th>Category</th><th>State</th><th>Confidence</th><th>Statement</th><th>Evidence links</th><th>Note</th></tr></thead><tbody>");
        for run in runs {
            let ev_dom: BTreeMap<String, String> = run.ir.evidence.iter().map(|ev| (ev.id.clone(), format!("ev-{}-{}", dom_token(&run.manifest.run_id), dom_token(&ev.id)))).collect();
            for c in &run.ir.claims {
                let links = if c.evidence_ids.is_empty() { "<span class=\"muted\">none</span>".to_string() } else {
                    c.evidence_ids.iter().map(|id| match ev_dom.get(id) {
                        Some(dom) => format!("<a href=\"#{}\"><code>{}</code></a>", esc(dom), esc(id)),
                        None => format!("<code>{}</code>", esc(id)),
                    }).collect::<Vec<_>>().join(" ")
                };
                let _ = write!(s, "<tr id=\"cl-{}-{}\"><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    dom_token(&run.manifest.run_id), dom_token(&c.id), esc(&run.manifest.run_id), esc(&c.id), esc(&c.category), esc(c.state.as_str()), esc(&c.confidence), esc(&c.statement), links, esc(c.note.as_deref().unwrap_or("")));
            }
        }
        s.push_str("</tbody></table></div>");
    }
    s.push_str("</section>");

    // Evidence index.
    s.push_str("<section id=\"evidence\"><h2>Evidence index <span class=\"muted\">(canonical record SHA-256 + linked artifact SHA-256)</span></h2>");
    if total_evidence == 0 { s.push_str("<p class=\"muted\">No evidence records.</p>"); }
    else {
        s.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Run</th><th>Evidence ID</th><th>Kind</th><th>Title</th><th>Trust</th><th>Confidence</th><th>Record SHA-256</th><th>Artifact SHA-256</th><th>Artifact</th><th>Summary</th></tr></thead><tbody>");
        for run in runs {
            for ev in &run.ir.evidence {
                let rec_sha = evidence_record_sha256(ev);
                let linked = find_artifact_for_evidence(ev, &run.manifest.artifacts);
                let (art_sha, art_link) = match linked {
                    Some(i) => {
                        let a = &run.manifest.artifacts[i];
                        (format!("<code>{}</code>", esc(&a.sha256)), format!("<a href=\"{}\">{}</a>", esc(&artifact_raw_href(a)), esc(&a.name)))
                    }
                    None => ("<span class=\"muted\">—</span>".to_string(), "<span class=\"muted\">—</span>".to_string()),
                };
                let _ = write!(s, "<tr id=\"ev-{}-{}\"><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    dom_token(&run.manifest.run_id), dom_token(&ev.id), esc(&run.manifest.run_id), esc(&ev.id), esc(&ev.kind), esc(&ev.title), esc(&format!("{:?}", ev.trust_domain)), esc(&ev.confidence), esc(&rec_sha), art_sha, art_link, esc(&ev.summary));
            }
        }
        s.push_str("</tbody></table></div>");
    }
    s.push_str("</section>");

    // Artifacts + bounded thumbnails.
    s.push_str("<section id=\"artifacts\"><h2>Artifacts &amp; thumbnails <span class=\"muted\">(thumbnails max edge 480 px; raw files stay in evidence/)</span></h2>");
    if total_artifacts == 0 { s.push_str("<p class=\"muted\">No artifacts imported. Raw evidence files can be added with --artifact &lt;file&gt; when adding a run.</p>"); }
    else {
        s.push_str("<div class=\"artifact-grid\">");
        for run in runs {
            for art in &run.manifest.artifacts {
                let dom = artifact_dom_id(&run.manifest.run_id, &art.sha256);
                let thumb = render_artifact_thumb(case_dir, art, thumb_mode);
                let _ = writeln!(s, "<figure class=\"artifact-card\" id=\"{}\">{}<figcaption><strong>{}</strong><br><span class=\"muted\">run {} · {} · {} · {} bytes</span><br><code>sha256={}</code><br><a href=\"{}\">open raw artifact</a></figcaption></figure>",
                    esc(&dom), thumb, esc(&art.name), esc(&run.manifest.run_id), esc(&art.kind), esc(&art.mime), art.bytes, esc(&art.sha256), esc(&artifact_raw_href(art)));
            }
        }
        s.push_str("</div>");
    }
    s.push_str("</section>");

    // Unknowns.
    s.push_str("<section id=\"unknowns\"><h2>Unknowns</h2>");
    if total_unknowns == 0 { s.push_str("<p class=\"muted\">No unknowns recorded.</p>"); }
    else {
        s.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Run</th><th>ID</th><th>Priority</th><th>Question</th><th>Impact</th></tr></thead><tbody>");
        for run in runs {
            for u in &run.ir.unknowns {
                let _ = writeln!(s, "<tr id=\"unk-{}-{}\"><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    dom_token(&run.manifest.run_id), dom_token(&u.id), esc(&run.manifest.run_id), esc(&u.id), esc(&u.priority), esc(&u.question), esc(&u.impact));
            }
        }
        s.push_str("</tbody></table></div>");
    }
    s.push_str("</section>");

    s.push_str("<footer>Generated offline by OmniRE Studio. This report embeds metadata, the paginated timeline, Claim/Evidence indexes with SHA-256, and compressed thumbnails (longest edge ≤ 480 px) only. Raw artifacts remain under <code>evidence/</code> and are linked relatively; no CDN, web fonts or external resources are used. Claim states are evidence-linked static/observed records and do not by themselves prove general runtime equivalence.</footer>");
    s.push_str("</main>");
    // Inline pagination script: no external dependencies.
    s.push_str(r#"<script>
(function(){
  var pageSize = 20;
  var items = Array.prototype.slice.call(document.querySelectorAll('#timeline-list .timeline-item'));
  var page = 0;
  var pages = Math.max(1, Math.ceil(items.length / pageSize));
  var info = document.getElementById('timeline-page-info');
  var prev = document.getElementById('timeline-prev');
  var next = document.getElementById('timeline-next');
  function render(){
    var start = page * pageSize;
    var end = start + pageSize;
    for (var i = 0; i < items.length; i++) { items[i].hidden = (i < start || i >= end); }
    if (info) info.textContent = 'Page ' + (page + 1) + ' / ' + pages + ' (' + items.length + ' entries)';
    if (prev) prev.disabled = (page === 0);
    if (next) next.disabled = (page >= pages - 1);
    var list = document.getElementById('timeline-list');
    if (list) list.setAttribute('data-page', String(page + 1));
  }
  if (prev) prev.addEventListener('click', function(){ if (page > 0) { page--; render(); } });
  if (next) next.addEventListener('click', function(){ if (page < pages - 1) { page++; render(); } });
  render();
})();
</script>"#);
    s.push_str("</body></html>\n");
    s
}

fn read_thumbnails_as_data_uris(case_dir: &Path, runs: &[LoadedRun]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for run in runs {
        for art in &run.manifest.artifacts {
            if out.contains_key(&art.sha256) { continue; }
            if let Some(t) = &art.thumbnail {
                let abs = case_dir.join(&t.path);
                if let Ok(bytes) = fs::read(&abs) {
                    let mime = if t.path.to_ascii_lowercase().ends_with(".png") { "image/png" } else { "image/jpeg" };
                    out.insert(art.sha256.clone(), format!("data:{};base64,{}", mime, base64_encode(&bytes)));
                }
            }
        }
    }
    out
}

fn build_single_file_html(case_dir: &Path, case: &CaseFile, runs: &[LoadedRun], budget_bytes: usize) -> Result<(String, usize, usize), String> {
    let data_uris = read_thumbnails_as_data_uris(case_dir, runs);
    let mut degraded: BTreeSet<String> = BTreeSet::new();
    let mut html = build_report_html(case_dir, case, runs, &ThumbRendering::Single { data_uris: &data_uris, degraded: &degraded });
    if html.len() > budget_bytes {
        let mut order: Vec<(String, usize)> = data_uris.iter().map(|(k, v)| (k.clone(), v.len())).collect();
        order.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (sha, _) in order {
            degraded.insert(sha);
            html = build_report_html(case_dir, case, runs, &ThumbRendering::Single { data_uris: &data_uris, degraded: &degraded });
            if html.len() <= budget_bytes { break; }
        }
    }
    if html.len() > budget_bytes {
        return Err(format!(
            "single-file budget exceeded: metadata report is {} bytes > {} byte hard budget even after degrading all {} thumbnails",
            html.len(), budget_bytes, degraded.len()
        ));
    }
    let embedded = data_uris.keys().filter(|sha| !degraded.contains(*sha)).count();
    Ok((html, embedded, degraded.len()))
}

pub fn render_case_reports(case_dir: &Path, opts: &CaseReportOptions) -> Result<CaseReportResult, String> {
    let (case, runs) = load_case_and_runs(case_dir)?;
    let reports_dir = case_dir.join("reports");
    let thumbnails_dir = reports_dir.join("assets").join("thumbnails");
    fs::create_dir_all(&thumbnails_dir).map_err(|e| format!("create {}: {}", thumbnails_dir.display(), e))?;
    let portable = build_report_html(case_dir, &case, &runs, &ThumbRendering::Portable);
    let portable_path = reports_dir.join("index.html");
    fs::write(&portable_path, &portable).map_err(|e| format!("write {}: {}", portable_path.display(), e))?;
    let portable_bytes = portable.len();

    let budget = clamp_single_file_budget_bytes(opts.single_file_budget_bytes);
    let (single_path, single_bytes, embedded, degraded) = if opts.single_file {
        let (html, embedded, degraded) = build_single_file_html(case_dir, &case, &runs, budget)?;
        if html.len() > budget {
            return Err(format!("single-file hard budget guard failed: {} > {}", html.len(), budget));
        }
        let p = reports_dir.join("single-file.html");
        fs::write(&p, &html).map_err(|e| format!("write {}: {}", p.display(), e))?;
        (Some(p), Some(html.len()), embedded, degraded)
    } else {
        let mut embedded = 0usize;
        let mut degraded = 0usize;
        for run in &runs {
            for art in &run.manifest.artifacts {
                if let Some(t) = &art.thumbnail {
                    if case_dir.join(&t.path).is_file() { embedded += 1; } else { degraded += 1; }
                } else if art.thumbnail_error.is_some() {
                    degraded += 1;
                }
            }
        }
        (None, None, embedded, degraded)
    };

    let timeline_entries = runs.iter().map(|r| 1 + r.manifest.artifacts.len() + r.ir.evidence.len() + r.ir.claims.len() + r.ir.unknowns.len()).sum();
    let artifacts = runs.iter().map(|r| r.manifest.artifacts.len()).sum();
    let claims = runs.iter().map(|r| r.ir.claims.len()).sum();
    let evidence = runs.iter().map(|r| r.ir.evidence.len()).sum();
    let unknowns = runs.iter().map(|r| r.ir.unknowns.len()).sum();
    Ok(CaseReportResult {
        schema_version: REPORT_SCHEMA_VERSION,
        case_id: case.case_id.clone(),
        portable_report_path: portable_path.to_string_lossy().to_string(),
        portable_bytes,
        single_file_report_path: single_path.map(|p| p.to_string_lossy().to_string()),
        single_file_bytes: single_bytes,
        single_file_budget_bytes: if opts.single_file { Some(budget) } else { None },
        embedded_thumbnails: embedded,
        degraded_thumbnails: degraded,
        timeline_entries,
        runs: runs.len(),
        artifacts,
        claims,
        evidence,
        unknowns,
    })
}

// ---------------------------------------------------------------------------
// Run Diff (shared structural IR diff + run manifest metadata, JSON + HTML)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDiffTarget {
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDiffRunHeader {
    pub run_id: String,
    #[serde(default)]
    pub label: Option<String>,
    pub created_at: String,
    pub analysis_id: String,
    #[serde(default)]
    pub target_sha256: Option<String>,
    pub omni_version: String,
    #[serde(default)]
    pub run_version: Option<String>,
    #[serde(default)]
    pub run_config: Option<String>,
    #[serde(default)]
    pub snapshot: Option<String>,
    pub config_fingerprint: String,
    pub ir_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RunDiffMetadataChange {
    pub field: String,
    pub from: Value,
    pub to: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RunDiffSummary {
    pub same_target: bool,
    pub metadata_change_count: usize,
    pub overall_structural_equal: bool,
    pub claim_set_equal: bool,
    pub entity_set_equal: bool,
    pub evidence_equal: bool,
    pub unknowns_equal: bool,
    pub relations_equal: bool,
    pub claims_added: usize,
    pub claims_removed: usize,
    pub entities_added: usize,
    pub entities_removed: usize,
    pub evidence_added: usize,
    pub evidence_removed: usize,
    pub unknowns_added: usize,
    pub unknowns_removed: usize,
    pub relations_added: usize,
    pub relations_removed: usize,
    pub artifacts_added: usize,
    pub artifacts_removed: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDiffReport {
    pub schema: String,
    pub generated_at: String,
    pub case_id: String,
    pub target: RunDiffTarget,
    pub from_run: RunDiffRunHeader,
    pub to_run: RunDiffRunHeader,
    pub metadata_changes: Vec<RunDiffMetadataChange>,
    pub summary: RunDiffSummary,
    pub structural: StructuralDiff,
    pub artifacts_added: Vec<CaseArtifact>,
    pub artifacts_removed: Vec<CaseArtifact>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDiffOutput {
    pub case_id: String,
    pub from_run: String,
    pub to_run: String,
    pub out_dir: String,
    pub json_path: String,
    pub html_path: String,
    pub summary: RunDiffSummary,
}

fn opt_json(v: &Option<String>) -> Value {
    v.as_ref().map(|s| Value::String(s.clone())).unwrap_or(Value::Null)
}

fn push_opt_change(changes: &mut Vec<RunDiffMetadataChange>, field: &str, from: &Option<String>, to: &Option<String>) {
    let a = opt_json(from);
    let b = opt_json(to);
    if a != b { changes.push(RunDiffMetadataChange { field: field.to_string(), from: a, to: b }); }
}

fn push_str_change(changes: &mut Vec<RunDiffMetadataChange>, field: &str, from: &str, to: &str) {
    if from != to {
        changes.push(RunDiffMetadataChange { field: field.to_string(), from: Value::String(from.to_string()), to: Value::String(to.to_string()) });
    }
}

fn push_usize_change(changes: &mut Vec<RunDiffMetadataChange>, field: &str, from: usize, to: usize) {
    if from != to {
        changes.push(RunDiffMetadataChange { field: field.to_string(), from: Value::from(from as u64), to: Value::from(to as u64) });
    }
}

fn run_header(m: &CaseRunManifest) -> RunDiffRunHeader {
    RunDiffRunHeader {
        run_id: m.run_id.clone(),
        label: m.label.clone(),
        created_at: m.created_at.clone(),
        analysis_id: m.analysis_id.clone(),
        target_sha256: m.target_sha256.clone(),
        omni_version: m.omni_version.clone(),
        run_version: m.run_version.clone(),
        run_config: m.run_config.clone(),
        snapshot: m.snapshot.clone(),
        config_fingerprint: m.config_fingerprint.clone(),
        ir_sha256: m.ir_sha256.clone(),
    }
}

fn artifact_set_diff(from: &[CaseArtifact], to: &[CaseArtifact]) -> (Vec<CaseArtifact>, Vec<CaseArtifact>) {
    let from_shas: BTreeSet<&str> = from.iter().map(|a| a.sha256.as_str()).collect();
    let to_shas: BTreeSet<&str> = to.iter().map(|a| a.sha256.as_str()).collect();
    let mut added: Vec<CaseArtifact> = to.iter().filter(|a| !from_shas.contains(a.sha256.as_str())).cloned().collect();
    let mut removed: Vec<CaseArtifact> = from.iter().filter(|a| !to_shas.contains(a.sha256.as_str())).cloned().collect();
    added.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then_with(|| a.sha256.cmp(&b.sha256)));
    removed.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then_with(|| a.sha256.cmp(&b.sha256)));
    (added, removed)
}

pub fn run_diff_case(case_dir: &Path, from_run: &str, to_run: &str, out_dir: Option<&Path>) -> Result<RunDiffOutput, String> {
    validate_component("from run", from_run)?;
    validate_component("to run", to_run)?;
    if from_run == to_run { return Err("run diff requires two different run ids".into()); }
    let (case, runs) = load_case_and_runs(case_dir)?;
    let from = runs.iter().find(|r| r.manifest.run_id == from_run)
        .ok_or_else(|| format!("run '{}' not found in case {} (available: {})", from_run, case.case_id, runs.iter().map(|r| r.manifest.run_id.as_str()).collect::<Vec<_>>().join(", ")))?;
    let to = runs.iter().find(|r| r.manifest.run_id == to_run)
        .ok_or_else(|| format!("run '{}' not found in case {} (available: {})", to_run, case.case_id, runs.iter().map(|r| r.manifest.run_id.as_str()).collect::<Vec<_>>().join(", ")))?;
    let same_target = match (&from.manifest.target_sha256, &to.manifest.target_sha256) {
        (Some(a), Some(b)) => a == b,
        _ => from.manifest.target == to.manifest.target,
    };
    if !same_target {
        return Err(format!(
            "run diff requires the same target: '{}' sha256 {} vs '{}' sha256 {}",
            from.manifest.run_id, from.manifest.target_sha256.as_deref().unwrap_or("(none)"),
            to.manifest.run_id, to.manifest.target_sha256.as_deref().unwrap_or("(none)")
        ));
    }

    let structural = crate::ir_diff::compare_ir_structural(&from.ir, &to.ir);
    let (artifacts_added, artifacts_removed) = artifact_set_diff(&from.manifest.artifacts, &to.manifest.artifacts);

    let mut metadata_changes: Vec<RunDiffMetadataChange> = Vec::new();
    push_opt_change(&mut metadata_changes, "label", &from.manifest.label, &to.manifest.label);
    push_opt_change(&mut metadata_changes, "runConfig", &from.manifest.run_config, &to.manifest.run_config);
    push_opt_change(&mut metadata_changes, "snapshot", &from.manifest.snapshot, &to.manifest.snapshot);
    push_opt_change(&mut metadata_changes, "runVersion", &from.manifest.run_version, &to.manifest.run_version);
    push_str_change(&mut metadata_changes, "omniVersion", &from.manifest.omni_version, &to.manifest.omni_version);
    push_str_change(&mut metadata_changes, "configFingerprint", &from.manifest.config_fingerprint, &to.manifest.config_fingerprint);
    push_str_change(&mut metadata_changes, "analysisId", &from.manifest.analysis_id, &to.manifest.analysis_id);
    push_str_change(&mut metadata_changes, "irSha256", &from.manifest.ir_sha256, &to.manifest.ir_sha256);
    push_usize_change(&mut metadata_changes, "counts.claims", from.manifest.counts.claims, to.manifest.counts.claims);
    push_usize_change(&mut metadata_changes, "counts.evidence", from.manifest.counts.evidence, to.manifest.counts.evidence);
    push_usize_change(&mut metadata_changes, "counts.unknowns", from.manifest.counts.unknowns, to.manifest.counts.unknowns);
    push_usize_change(&mut metadata_changes, "counts.entities", from.manifest.counts.entities, to.manifest.counts.entities);
    push_usize_change(&mut metadata_changes, "counts.relations", from.manifest.counts.relations, to.manifest.counts.relations);
    push_usize_change(&mut metadata_changes, "counts.artifacts", from.manifest.counts.artifacts, to.manifest.counts.artifacts);

    let summary = RunDiffSummary {
        same_target: true,
        metadata_change_count: metadata_changes.len(),
        overall_structural_equal: structural.overall_structural_equal,
        claim_set_equal: structural.claim_set_equal,
        entity_set_equal: structural.entity_set_equal,
        evidence_equal: structural.evidence_equal,
        unknowns_equal: structural.unknowns_equal,
        relations_equal: structural.relations_equal,
        claims_added: structural.claims_added.len(),
        claims_removed: structural.claims_removed.len(),
        entities_added: structural.entities_added.len(),
        entities_removed: structural.entities_removed.len(),
        evidence_added: structural.evidence_added.len(),
        evidence_removed: structural.evidence_removed.len(),
        unknowns_added: structural.unknowns_added.len(),
        unknowns_removed: structural.unknowns_removed.len(),
        relations_added: structural.relations_added.len(),
        relations_removed: structural.relations_removed.len(),
        artifacts_added: artifacts_added.len(),
        artifacts_removed: artifacts_removed.len(),
    };
    let report = RunDiffReport {
        schema: "run-diff/v1".to_string(),
        generated_at: now_iso(),
        case_id: case.case_id.clone(),
        target: RunDiffTarget { path: case.target.clone(), sha256: case.target_sha256.clone() },
        from_run: run_header(&from.manifest),
        to_run: run_header(&to.manifest),
        metadata_changes,
        summary: summary.clone(),
        structural,
        artifacts_added,
        artifacts_removed,
        limitations: vec![
            "Reuses the diff-verify structural Analysis IR comparison and adds run manifest metadata changes; this is not behavioral equivalence proof.".to_string(),
            "List entries are compact semantic signatures. Runtime behavior, GUI visuals and shader output require captured dynamic evidence.".to_string(),
            "Raw artifact lists compare content SHA-256 only; paths are intentionally not used as identity.".to_string(),
        ],
    };
    let dir = out_dir.map(|p| p.to_path_buf()).unwrap_or_else(|| case_dir.join("reports").join("diffs").join(format!("{}__{}", from_run, to_run)));
    fs::create_dir_all(&dir).map_err(|e| format!("create diff out dir {}: {}", dir.display(), e))?;
    let json_path = dir.join("run-diff.json");
    fs::write(&json_path, serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?).map_err(|e| format!("write {}: {}", json_path.display(), e))?;
    let html_path = dir.join("run-diff.html");
    fs::write(&html_path, build_run_diff_html(&report)).map_err(|e| format!("write {}: {}", html_path.display(), e))?;
    Ok(RunDiffOutput {
        case_id: case.case_id,
        from_run: from_run.to_string(),
        to_run: to_run.to_string(),
        out_dir: dir.to_string_lossy().to_string(),
        json_path: json_path.to_string_lossy().to_string(),
        html_path: html_path.to_string_lossy().to_string(),
        summary,
    })
}

fn value_label(v: &Value) -> String {
    match v {
        Value::Null => "—".to_string(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn render_diff_list(out: &mut String, title: &str, items: &[String], limit: usize) {
    use std::fmt::Write as _;
    let _ = writeln!(out, "<details open><summary><strong>{}</strong> <span class=\"muted\">({})</span></summary>", esc(title), items.len());
    if items.is_empty() {
        out.push_str("<p class=\"muted\">none</p>");
    } else {
        out.push_str("<ul>");
        for item in items.iter().take(limit) {
            let _ = writeln!(out, "<li><code>{}</code></li>", esc(item));
        }
        out.push_str("</ul>");
        if items.len() > limit {
            let _ = writeln!(out, "<p class=\"muted\">{} more item(s) omitted from HTML; see run-diff.json.</p>", items.len() - limit);
        }
    }
    out.push_str("</details>");
}

fn build_run_diff_html(report: &RunDiffReport) -> String {
    use std::fmt::Write as _;
    const CSS: &str = r#"<style>body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#0f1419;color:#e6edf3}header{padding:22px 28px;background:#161b22;border-bottom:1px solid #30363d}main{max-width:1400px;margin:0 auto;padding:20px 28px 48px}section{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:16px 18px;margin:16px 0}h1{margin:0 0 6px;font-size:21px}h2{font-size:16px;margin:0 0 10px}.muted{color:#8b949e}code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px;background:#0d1117;border:1px solid #21262d;border-radius:4px;padding:1px 4px;word-break:break-all}table{width:100%;border-collapse:collapse;font-size:12.5px}th,td{border-bottom:1px solid #30363d;padding:6px 8px;text-align:left;vertical-align:top}th{color:#8b949e}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px}.card{background:#0d1117;border:1px solid #30363d;border-radius:6px;padding:8px 12px}.card b{display:block;font-size:17px}ul{margin:6px 0 0;padding-left:20px}li{margin:4px 0}details{margin:10px 0}.ok{color:#3fb950}.bad{color:#f85149}.table-wrap{overflow-x:auto}</style>"#;
    let mut s = String::new();
    s.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    let _ = write!(s, "<title>Run Diff · {} → {}</title>", esc(&report.from_run.run_id), esc(&report.to_run.run_id));
    s.push_str(CSS);
    s.push_str("</head><body><header>");
    let _ = writeln!(s, "<h1>OmniRE Run Diff · <code>{}</code> → <code>{}</code></h1>", esc(&report.from_run.run_id), esc(&report.to_run.run_id));
    let _ = writeln!(s, "<div class=\"muted\">schema {} · case {} · generated {} · same target</div>", esc(&report.schema), esc(&report.case_id), esc(&report.generated_at));
    s.push_str("</header><main>");

    s.push_str("<section><h2>Target & runs</h2><div class=\"grid\">");
    let _ = writeln!(s, "<div class=\"card\"><b>Target</b>{}<br><code>{}</code></div>", esc(&report.target.path), esc(report.target.sha256.as_deref().unwrap_or("(directory fingerprint)")));
    for (side, h) in [("From", &report.from_run), ("To", &report.to_run)] {
        let _ = writeln!(s, "<div class=\"card\"><b>{} run {}</b>label: {}<br>config: {}<br>snapshot: {}<br>version: {}<br>analysis: <code>{}</code><br>IR sha256: <code>{}</code></div>",
            side, esc(&h.run_id), esc(h.label.as_deref().unwrap_or("—")), esc(h.run_config.as_deref().unwrap_or("—")), esc(h.snapshot.as_deref().unwrap_or("—")),
            esc(h.run_version.as_deref().unwrap_or(&h.omni_version)), esc(&h.analysis_id), esc(&h.ir_sha256));
    }
    s.push_str("</div></section>");

    s.push_str("<section><h2>Summary</h2><div class=\"grid\">");
    let _ = writeln!(s, "<div class=\"card\"><b>{}</b><span class=\"muted\">overallStructuralEqual</span></div>", if report.summary.overall_structural_equal { "<span class=\"ok\">true</span>" } else { "<span class=\"bad\">false</span>" });
    let _ = writeln!(s, "<div class=\"card\"><b>{}</b><span class=\"muted\">metadata changes</span></div>", report.summary.metadata_change_count);
    let _ = writeln!(s, "<div class=\"card\"><b>{}/{}</b><span class=\"muted\">claims added/removed</span></div>", report.summary.claims_added, report.summary.claims_removed);
    let _ = writeln!(s, "<div class=\"card\"><b>{}/{}</b><span class=\"muted\">evidence added/removed</span></div>", report.summary.evidence_added, report.summary.evidence_removed);
    let _ = writeln!(s, "<div class=\"card\"><b>{}/{}</b><span class=\"muted\">unknowns added/removed</span></div>", report.summary.unknowns_added, report.summary.unknowns_removed);
    let _ = writeln!(s, "<div class=\"card\"><b>{}/{}</b><span class=\"muted\">artifacts added/removed</span></div>", report.summary.artifacts_added, report.summary.artifacts_removed);
    s.push_str("</div></section>");

    s.push_str("<section><h2>Metadata changes</h2>");
    if report.metadata_changes.is_empty() {
        s.push_str("<p class=\"muted\">No metadata differences recorded.</p>");
    } else {
        s.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Field</th><th>From</th><th>To</th></tr></thead><tbody>");
        for c in &report.metadata_changes {
            let _ = writeln!(s, "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td></tr>", esc(&c.field), esc(&value_label(&c.from)), esc(&value_label(&c.to)));
        }
        s.push_str("</tbody></table></div>");
    }
    s.push_str("</section>");

    s.push_str("<section><h2>Structural Analysis IR diff <span class=\"muted\">(shared with diff-verify)</span></h2>");
    let eq = [
        ("claims", report.summary.claim_set_equal, report.summary.claims_added, report.summary.claims_removed),
        ("entities", report.summary.entity_set_equal, report.summary.entities_added, report.summary.entities_removed),
        ("evidence", report.summary.evidence_equal, report.summary.evidence_added, report.summary.evidence_removed),
        ("unknowns", report.summary.unknowns_equal, report.summary.unknowns_added, report.summary.unknowns_removed),
        ("relations", report.summary.relations_equal, report.summary.relations_added, report.summary.relations_removed),
    ];
    s.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Dimension</th><th>Set equal</th><th>Added</th><th>Removed</th></tr></thead><tbody>");
    for (name, equal, add, rem) in eq {
        let _ = writeln!(s, "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>", name, if equal { "<span class=\"ok\">true</span>" } else { "<span class=\"bad\">false</span>" }, add, rem);
    }
    s.push_str("</tbody></table></div>");
    render_diff_list(&mut s, "Claims added", &report.structural.claims_added, 200);
    render_diff_list(&mut s, "Claims removed", &report.structural.claims_removed, 200);
    render_diff_list(&mut s, "Entities added", &report.structural.entities_added, 200);
    render_diff_list(&mut s, "Entities removed", &report.structural.entities_removed, 200);
    render_diff_list(&mut s, "Evidence added", &report.structural.evidence_added, 200);
    render_diff_list(&mut s, "Evidence removed", &report.structural.evidence_removed, 200);
    render_diff_list(&mut s, "Unknowns added", &report.structural.unknowns_added, 200);
    render_diff_list(&mut s, "Unknowns removed", &report.structural.unknowns_removed, 200);
    render_diff_list(&mut s, "Relations added", &report.structural.relations_added, 200);
    render_diff_list(&mut s, "Relations removed", &report.structural.relations_removed, 200);
    if !report.structural.original_validation_errors.is_empty() {
        render_diff_list(&mut s, "From-run IR validation errors", &report.structural.original_validation_errors, 200);
    }
    if !report.structural.candidate_validation_errors.is_empty() {
        render_diff_list(&mut s, "To-run IR validation errors", &report.structural.candidate_validation_errors, 200);
    }
    s.push_str("</section>");

    s.push_str("<section><h2>Artifact changes <span class=\"muted\">(by content SHA-256)</span></h2>");
    for (title, items) in [("Artifacts added", &report.artifacts_added), ("Artifacts removed", &report.artifacts_removed)] {
        let _ = writeln!(s, "<h3>{} <span class=\"muted\">({})</span></h3>", esc(title), items.len());
        if items.is_empty() {
            s.push_str("<p class=\"muted\">none</p>");
        } else {
            s.push_str("<div class=\"table-wrap\"><table><thead><tr><th>Name</th><th>Kind</th><th>Bytes</th><th>SHA-256</th></tr></thead><tbody>");
            for a in items.iter().take(200) {
                let _ = writeln!(s, "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>", esc(&a.name), esc(&a.kind), a.bytes, esc(&a.sha256));
            }
            s.push_str("</tbody></table></div>");
        }
    }
    s.push_str("</section>");

    s.push_str("<section><h2>Limitations</h2><ul>");
    for l in &report.limitations { let _ = writeln!(s, "<li>{}</li>", esc(l)); }
    s.push_str("</ul></section><footer class=\"muted\">Offline Run Diff HTML generated by OmniRE Studio; no CDN or external resources.</footer></main></body></html>\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ClaimState, EnvironmentFingerprint, SampleInfo, TrustDomain};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn tmp(tag: &str) -> PathBuf {
        let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let p = std::env::temp_dir().join(format!("omni-m3-{}-{}-{}", tag, std::process::id(), n));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn sample_ir(target: &Path, variant: &str, many_evidence: bool) -> AnalysisIR {
        let sha = sha256_file(target).unwrap();
        let size = fs::metadata(target).unwrap().len();
        let target_str = target.to_string_lossy().to_string();
        let env = EnvironmentFingerprint {
            omni_version: VERSION.to_string(),
            analysis_profile_hash: format!("profile-{}", variant),
            created_at: now_iso(),
            sample_fingerprint: Some(sha.clone()),
            ..Default::default()
        };
        let sample = SampleInfo {
            target: target_str.clone(),
            kind: "file".into(),
            format: "binary".into(),
            sha256: Some(sha.clone()),
            size,
            files: 1,
            entropy: None,
            primary_candidate: Some(target_str.clone()),
        };
        let mut ir = AnalysisIR::new(format!("an_m3_{}", variant), format!("envfp-{}", variant), env, sample);
        let ev_identity = ir.add_evidence(
            "binary-identity", "Binary identity", "m3-test", "observed", TrustDomain::HostObserved,
            &format!("sha256={} size={} readonly", sha, size), Some(&target_str), &["sample"],
        );
        let mut ev_ids = vec![ev_identity];
        let extra = if many_evidence { 26 } else { 2 };
        for i in 0..extra {
            let id = ir.add_evidence(
                "static", &format!("Evidence {}-{}", variant, i), "m3-test", "derived", TrustDomain::ToolDerived,
                &format!("metadata record {}-{}", variant, i), None, &["m3"],
            );
            ev_ids.push(id);
        }
        let e1 = ir.add_entity("module", &format!("module-{}", variant), None, Some(&target_str), &["m3"]);
        let e2 = ir.add_entity("section", ".text", None, Some(&target_str), &["m3"]);
        let first = ev_ids[0].clone();
        ir.add_claim("static", &format!("Alpha claim ({})", variant), ClaimState::Detected, "high", &[first.as_str()], "test note");
        if variant != "alpha" {
            ir.add_claim("static", &format!("Beta-only claim ({})", variant), ClaimState::Unverified, "low", &[ev_ids[1].as_str()], "");
        }
        ir.add_relation(&e1, &e2, "contains-section", &[ev_ids[0].as_str()]);
        ir.add_unknown("What is the runtime behavior?", "Needs dynamic validation", "medium", &[ev_ids[0].as_str()]);
        ir.finalize_capability_states(false);
        ir.validate_ir().unwrap();
        ir
    }

    fn write_ir(dir: &Path, name: &str, ir: &AnalysisIR) -> PathBuf {
        let d = dir.join(name);
        fs::create_dir_all(&d).unwrap();
        let p = d.join("analysis-ir.json");
        fs::write(&p, serde_json::to_vec_pretty(ir).unwrap()).unwrap();
        fs::write(d.join("report.md"), "# test run report\n").unwrap();
        p
    }

    fn write_noise_png(path: &Path, w: u32, h: u32) {
        let mut img = image::RgbImage::new(w, h);
        let mut state: u32 = 0x1234_5678;
        for y in 0..h {
            for x in 0..w {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let v = (state >> 24) as u8;
                img.put_pixel(x, y, image::Rgb([v, v.wrapping_mul(3), v.wrapping_add((x ^ y) as u8)]));
            }
        }
        image::DynamicImage::ImageRgb8(img).save_with_format(path, image::ImageFormat::Png).unwrap();
    }

    #[test]
    fn single_file_budget_is_hard_clamped_4_to_8_mib() {
        assert_eq!(clamp_single_file_budget_mb(0), SINGLE_FILE_DEFAULT_BUDGET_BYTES);
        assert_eq!(clamp_single_file_budget_mb(1), SINGLE_FILE_MIN_BUDGET_BYTES);
        assert_eq!(clamp_single_file_budget_mb(6), 6 * 1024 * 1024);
        assert_eq!(clamp_single_file_budget_mb(99), SINGLE_FILE_MAX_BUDGET_BYTES);
    }

    #[test]
    fn case_layout_report_thumbnails_single_file_and_run_diff() {
        let root = tmp("case");
        // Synthetic sample target (never committed; this test stays entirely in temp dirs).
        let target = root.join("sample-target.bin");
        fs::write(&target, b"M3-SAMPLE-TARGET-CONTENT-V1").unwrap();
        let image_path = root.join("screen.png");
        write_noise_png(&image_path, 800, 600);
        let blob_marker = "RAW_BLOB_MARKER_DO_NOT_EMBED_7f3a";
        let blob_path = root.join("large-note.txt");
        fs::write(&blob_path, format!("{} {}", blob_marker, "x".repeat(4096))).unwrap();
        let blob2_path = root.join("extra-table.txt");
        fs::write(&blob2_path, "second artifact added in beta run").unwrap();

        let ir_alpha = sample_ir(&target, "alpha", true);
        let ir_alpha_path = write_ir(&root, "ir-alpha", &ir_alpha);
        let case_dir = root.join("case-demo");
        let opts_a = CaseRunOptions {
            run_id: Some("run-alpha".into()),
            label: Some("Baseline".into()),
            run_config: Some("offline-default".into()),
            snapshot: Some("snap-a".into()),
            run_version: Some("1.0.0".into()),
            artifacts: vec![image_path.clone(), blob_path.clone()],
            copy_target: true,
            single_file: true,
            single_file_budget_bytes: SINGLE_FILE_DEFAULT_BUDGET_BYTES,
        };
        let res_a = add_analysis_run_to_case(&case_dir, &ir_alpha_path, &opts_a).unwrap();
        assert_eq!(res_a.artifact_count, 3, "target + image + blob should be imported");
        assert!(case_dir.join("case.json").is_file());
        assert!(case_dir.join("runs/run-alpha/manifest.json").is_file());
        assert!(case_dir.join("evidence").is_dir());
        assert!(case_dir.join("reports/index.html").is_file());
        assert!(case_dir.join("reports/assets/thumbnails").is_dir());
        assert!(res_a.portable_report_path.ends_with("index.html"));
        assert!(res_a.single_file_report_path.as_deref().unwrap_or("").ends_with("single-file.html"));
        assert!(res_a.single_file_bytes.unwrap() <= SINGLE_FILE_DEFAULT_BUDGET_BYTES);

        let manifest: CaseRunManifest = serde_json::from_str(&fs::read_to_string(case_dir.join("runs/run-alpha/manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest.run_id, "run-alpha");
        assert_eq!(manifest.label.as_deref(), Some("Baseline"));
        assert_eq!(manifest.artifacts.len(), 3);
        let png_art = manifest.artifacts.iter().find(|a| a.name == "screen.png").expect("png artifact");
        assert_eq!(png_art.kind, "image");
        let thumb = png_art.thumbnail.as_ref().expect("thumbnail");
        assert!(thumb.width <= THUMBNAIL_MAX_EDGE && thumb.height <= THUMBNAIL_MAX_EDGE);
        assert_eq!(thumb.width.max(thumb.height), THUMBNAIL_MAX_EDGE);
        assert!(thumb.path.starts_with("reports/assets/thumbnails/"));
        let thumb_abs = case_dir.join(&thumb.path);
        assert!(thumb_abs.is_file());
        let decoded = image::open(&thumb_abs).unwrap();
        assert!(decoded.width() <= 480 && decoded.height() <= 480);
        assert_eq!(decoded.width().max(decoded.height()), 480);
        let raw_png = case_dir.join(&png_art.stored_path);
        assert!(raw_png.is_file());
        assert!(fs::read(&raw_png).unwrap().starts_with(&[0x89, b'P', b'N', b'G']));
        let blob_art = manifest.artifacts.iter().find(|a| a.name == "large-note.txt").expect("blob artifact");
        assert!(fs::read_to_string(case_dir.join(&blob_art.stored_path)).unwrap().contains(blob_marker));
        let target_art = manifest.artifacts.iter().find(|a| a.name == "sample-target.bin").expect("target copied as artifact");
        assert_eq!(target_art.sha256, ir_alpha.sample.sha256.clone().unwrap());

        let portable = fs::read_to_string(case_dir.join("reports/index.html")).unwrap();
        assert!(portable.contains("OmniRE Studio Case Report"));
        assert!(portable.contains("Alpha claim (alpha)"));
        assert!(portable.contains("assets/thumbnails/"));
        assert!(portable.contains("../evidence/"));
        assert!(portable.contains(&png_art.sha256));
        assert!(portable.contains(&evidence_record_sha256(&ir_alpha.evidence[0])));
        assert!(!portable.contains("https://") && !portable.contains("http://"));
        assert!(!portable.contains("<script src"));
        assert!(!portable.contains("<link"));
        assert!(!portable.contains("data:image/"));
        assert!(!portable.contains(blob_marker), "raw artifact contents must not be embedded in portable HTML");
        assert!(portable.contains("timeline-page-info"));
        assert!(portable.contains("data-page-size=\"20\""));
        let timeline_items = portable.matches("class=\"timeline-item\"").count();
        assert!(timeline_items >= 26, "timeline should contain evidence/claim/unknown/artifact entries, got {}", timeline_items);

        let single = fs::read_to_string(case_dir.join("reports/single-file.html")).unwrap();
        assert!(single.len() <= SINGLE_FILE_DEFAULT_BUDGET_BYTES);
        assert!(single.contains("data:image/jpeg;base64,"));
        assert!(!single.contains(blob_marker));
        assert!(!single.contains("<script src"));

        // Single-file degradation: with a budget between "all thumbnails degraded" and "all embedded",
        // the builder must drop thumbnail payloads and keep hash + path placeholders within the hard cap.
        let (case, runs) = load_case_and_runs(&case_dir).unwrap();
        let data_uris = read_thumbnails_as_data_uris(&case_dir, &runs);
        assert!(!data_uris.is_empty());
        let all_degraded: BTreeSet<String> = data_uris.keys().cloned().collect();
        let base_len = build_report_html(&case_dir, &case, &runs, &ThumbRendering::Single { data_uris: &data_uris, degraded: &all_degraded }).len();
        let full_len = build_report_html(&case_dir, &case, &runs, &ThumbRendering::Single { data_uris: &data_uris, degraded: &BTreeSet::new() }).len();
        assert!(full_len > base_len + 1000, "noise thumbnail should materially exceed placeholder size: base={} full={}", base_len, full_len);
        let tight_budget = base_len + (full_len - base_len) / 2;
        let (degraded_html, embedded, degraded) = build_single_file_html(&case_dir, &case, &runs, tight_budget).unwrap();
        assert!(degraded_html.len() <= tight_budget);
        assert!(degraded >= 1);
        assert!(embedded < data_uris.len());
        assert!(degraded_html.contains("thumbnail omitted by single-file budget"));
        assert!(degraded_html.contains("sha256="));
        assert!(degraded_html.contains("path=../evidence/"));

        // Second run: different config/snapshot/version and IR deltas.
        let ir_beta = sample_ir(&target, "beta", false);
        let ir_beta_path = write_ir(&root, "ir-beta", &ir_beta);
        let opts_b = CaseRunOptions {
            run_id: Some("run-beta".into()),
            label: Some("Variant B".into()),
            run_config: Some("aggressive".into()),
            snapshot: Some("snap-b".into()),
            run_version: Some("2.0.0".into()),
            artifacts: vec![image_path.clone(), blob2_path.clone()],
            copy_target: true,
            single_file: false,
            single_file_budget_bytes: SINGLE_FILE_DEFAULT_BUDGET_BYTES,
        };
        add_analysis_run_to_case(&case_dir, &ir_beta_path, &opts_b).unwrap();
        let case_after = load_case(&case_dir).unwrap();
        assert_eq!(case_after.runs.len(), 2);

        let diff = run_diff_case(&case_dir, "run-alpha", "run-beta", None).unwrap();
        assert!(Path::new(&diff.json_path).is_file());
        assert!(Path::new(&diff.html_path).is_file());
        let diff_json: Value = serde_json::from_str(&fs::read_to_string(&diff.json_path).unwrap()).unwrap();
        assert_eq!(diff_json["schema"], "run-diff/v1");
        assert_eq!(diff_json["summary"]["sameTarget"], true);
        assert_eq!(diff_json["summary"]["overallStructuralEqual"], false);
        let changes = diff_json["metadataChanges"].as_array().unwrap();
        for field in ["runConfig", "snapshot", "runVersion", "irSha256"] {
            assert!(changes.iter().any(|c| c["field"] == field), "metadata change missing {}", field);
        }
        assert!(!diff_json["structural"]["claimsAdded"].as_array().unwrap().is_empty());
        assert!(!diff_json["structural"]["claimsRemoved"].as_array().unwrap().is_empty());
        assert!(diff_json["summary"]["artifactsAdded"].as_u64().unwrap() >= 1 || diff_json["summary"]["artifactsRemoved"].as_u64().unwrap() >= 1);
        let diff_html = fs::read_to_string(&diff.html_path).unwrap();
        assert!(diff_html.contains("OmniRE Run Diff"));
        assert!(diff_html.contains("Metadata changes"));
        assert!(diff_html.contains("offline-default") && diff_html.contains("aggressive"));
        assert!(diff_html.contains("snap-a") && diff_html.contains("snap-b"));
        assert!(diff_html.contains("Claims added"));
        assert!(!diff_html.contains("<script src"));
        assert!(!diff_html.contains("https://") && !diff_html.contains("http://"));

        // Different target must be refused inside one case.
        let other_target = root.join("other-target.bin");
        fs::write(&other_target, b"DIFFERENT-TARGET-CONTENT").unwrap();
        let ir_other = sample_ir(&other_target, "other", false);
        let ir_other_path = write_ir(&root, "ir-other", &ir_other);
        let opts_other = CaseRunOptions { run_id: Some("run-other".into()), artifacts: Vec::new(), ..Default::default() };
        let err = add_analysis_run_to_case(&case_dir, &ir_other_path, &opts_other).unwrap_err();
        assert!(err.contains("case target mismatch"), "{}", err);
    }
}

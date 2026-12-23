use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use crate::frida_bridge::FridaHookReport;
use crate::guest_runner::SampleLoopReport;
use crate::ir::AnalysisIR;
use crate::util::{make_id, now_iso};

pub const BUILTIN_SEED_JSON: &str = include_str!("../resources/knowledge/re-seeds.json");

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct KnowledgeEntry {
    pub id: String, pub key: String, pub title: String, pub category: String, pub kind: String,
    pub summary: String, pub samples: Vec<String>, pub evidence_ids: Vec<String>,
    pub observations: u32, pub created_at: String, pub updated_at: String,
    #[serde(default)] pub trust: String, #[serde(default)] pub source: String,
    #[serde(default)] pub details: String, #[serde(default)] pub tags: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct KnowledgeBase { pub schema_version: u32, pub updated_at: String, pub entries: Vec<KnowledgeEntry> }

impl Default for KnowledgeBase {
    fn default() -> Self { Self { schema_version: 1, updated_at: now_iso(), entries: Vec::new() } }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeedEntry { key: String, title: String, category: String, kind: String, summary: String, #[serde(default)] details: String, #[serde(default)] trust: String, #[serde(default)] source: String, #[serde(default)] tags: Vec<String> }
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SeedFile { schema_version: u32, updated_at: String, entries: Vec<SeedEntry> }

fn builtin_kb() -> KnowledgeBase {
    let parsed: SeedFile = serde_json::from_str(BUILTIN_SEED_JSON).unwrap_or(SeedFile { schema_version: 1, updated_at: "2026-12-23T00:00:00Z".into(), entries: Vec::new() });
    let entries = parsed.entries.into_iter().map(|s| KnowledgeEntry {
        id: make_id("kb", &s.key), key: s.key, title: s.title, category: s.category, kind: s.kind, summary: s.summary,
        samples: Vec::new(), evidence_ids: Vec::new(), observations: 1, created_at: parsed.updated_at.clone(), updated_at: parsed.updated_at.clone(),
        trust: if s.trust.is_empty() { "builtin-seed".into() } else { s.trust }, source: s.source, details: s.details, tags: s.tags,
    }).collect();
    KnowledgeBase { schema_version: parsed.schema_version, updated_at: parsed.updated_at, entries }
}

pub fn kb_path(data_dir: &Path) -> PathBuf { data_dir.join("knowledge").join("knowledge.json") }

fn load_runtime_kb(data_dir: &Path) -> KnowledgeBase {
    fs::read_to_string(kb_path(data_dir)).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

/// Returns the merged view: built-in RE seed corpus (68 entries) + runtime-accumulated entries (static / verified / notes).
pub fn load_kb(data_dir: &Path) -> KnowledgeBase {
    let mut kb = builtin_kb();
    let runtime = load_runtime_kb(data_dir);
    for e in runtime.entries {
        if e.kind == "seed" { continue; }
        if let Some(pos) = kb.entries.iter().position(|x| x.key == e.key) { kb.entries[pos] = e; } else { kb.entries.push(e); }
    }
    kb.updated_at = now_iso();
    kb
}

/// Persists only runtime entries; built-in seeds are always loaded from the embedded corpus.
pub fn save_kb(data_dir: &Path, kb: &KnowledgeBase) -> Result<(), String> {
    let p = kb_path(data_dir);
    if let Some(par) = p.parent() { fs::create_dir_all(par).map_err(|e| format!("create knowledge dir: {}", e))?; }
    let runtime = KnowledgeBase { schema_version: kb.schema_version, updated_at: kb.updated_at.clone(), entries: kb.entries.iter().filter(|e| e.kind != "seed").cloned().collect() };
    fs::write(&p, serde_json::to_string_pretty(&runtime).map_err(|e| e.to_string())? + "\n").map_err(|e| format!("write knowledge: {}", e))
}

#[allow(clippy::too_many_arguments)]
fn upsert(kb: &mut KnowledgeBase, key: &str, title: &str, category: &str, kind: &str, summary: &str, sample: &str, evidence_ids: &[String], now: &str) {
    if let Some(e) = kb.entries.iter_mut().find(|e| e.key == key) {
        e.title = title.to_string(); e.category = category.to_string(); e.summary = summary.to_string();
        e.observations = e.observations.saturating_add(1); e.updated_at = now.to_string();
        if !e.samples.iter().any(|s| s == sample) { e.samples.push(sample.to_string()); }
        for id in evidence_ids { if !e.evidence_ids.contains(id) { e.evidence_ids.push(id.clone()); } }
    } else {
        kb.entries.push(KnowledgeEntry {
            id: make_id("kb", key), key: key.to_string(), title: title.to_string(), category: category.to_string(), kind: kind.to_string(),
            summary: summary.to_string(), samples: vec![sample.to_string()], evidence_ids: evidence_ids.to_vec(),
            observations: 1, created_at: now.to_string(), updated_at: now.to_string(),
            trust: "static-derived".into(), source: "static-analysis".into(), details: String::new(), tags: Vec::new(),
        });
    }
}

pub fn record_ir(data_dir: &Path, ir: &AnalysisIR) -> Result<KnowledgeBase, String> {
    let mut kb = load_runtime_kb(data_dir);
    let now = now_iso();
    let sample_label = Path::new(&ir.sample.target).file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| ir.analysis_id.clone());
    let sample_ref = ir.sample.sha256.clone().unwrap_or_else(|| sample_label.clone());
    let cats: Vec<String> = ir.claims.iter().map(|c| c.category.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let ev_ids: Vec<String> = ir.evidence.iter().filter(|e| !e.kind.starts_with("model-role:")).take(6).map(|e| e.id.clone()).collect();
    upsert(&mut kb, &format!("sample:{}", ir.sample.sha256.clone().unwrap_or_else(|| ir.analysis_id.clone())), &format!("Sample profile · {}", sample_label), "sample-profile", "sample", &format!("format={} size={} claims={} evidence={} unknowns={} categories={}", ir.sample.format, ir.sample.size, ir.claims.len(), ir.evidence.len(), ir.unknowns.len(), if cats.is_empty() { "none".into() } else { cats.join(",") }), &sample_ref, &ev_ids, &now);
    for cat in &cats {
        upsert(&mut kb, &format!("static-clue:{}", cat), &format!("Static clue pattern · {}", cat), "static-clue", "pattern", "Detected by static analysis only (not runtime-confirmed). Re-check inside an isolated guest before treating as behavior.", &sample_ref, &[], &now);
    }
    let mut libs: Vec<String> = ir.entities.iter().filter(|e| e.kind == "library").map(|e| e.name.clone()).collect();
    libs.sort(); libs.dedup();
    for lib in libs.into_iter().take(5) { upsert(&mut kb, &format!("library:{}", lib.to_lowercase()), &format!("Imported library · {}", lib), "library", "pattern", "Library observed in the static import table. Not proof of runtime invocation.", &sample_ref, &[], &now); }
    kb.updated_at = now;
    save_kb(data_dir, &kb)?;
    Ok(load_kb(data_dir))
}

pub fn remember_note(data_dir: &Path, key: &str, title: &str, category: &str, summary: &str) -> Result<KnowledgeEntry, String> {
    let mut kb = load_runtime_kb(data_dir);
    let now = now_iso();
    let entry = if let Some(e) = kb.entries.iter_mut().find(|e| e.key == key) {
        e.title = title.to_string(); e.category = category.to_string(); e.summary = summary.to_string();
        e.observations = e.observations.saturating_add(1); e.updated_at = now.clone(); e.clone()
    } else {
        let e = KnowledgeEntry { id: make_id("kb", key), key: key.to_string(), title: title.to_string(), category: category.to_string(), kind: "note".into(), summary: summary.to_string(), samples: Vec::new(), evidence_ids: Vec::new(), observations: 1, created_at: now.clone(), updated_at: now.clone(), trust: "note".into(), source: "assistant/study".into(), details: String::new(), tags: Vec::new() };
        kb.entries.push(e.clone()); e
    };
    kb.updated_at = now;
    save_kb(data_dir, &kb)?;
    Ok(entry)
}

fn upsert_runtime_entry(data_dir: &Path, entry: KnowledgeEntry) -> Result<KnowledgeEntry, String> {
    let mut kb = load_runtime_kb(data_dir);
    let now = now_iso();
    let out = if let Some(e) = kb.entries.iter_mut().find(|e| e.key == entry.key) {
        e.title = entry.title; e.category = entry.category; e.kind = entry.kind; e.summary = entry.summary;
        e.details = entry.details; e.trust = entry.trust; e.source = entry.source;
        for t in &entry.tags { if !e.tags.contains(t) { e.tags.push(t.clone()); } }
        for s in entry.samples { if !e.samples.contains(&s) { e.samples.push(s); } }
        for id in entry.evidence_ids { if !e.evidence_ids.contains(&id) { e.evidence_ids.push(id); } }
        e.observations = e.observations.saturating_add(1); e.updated_at = now.clone(); e.clone()
    } else { kb.entries.push(entry.clone()); entry };
    kb.updated_at = now;
    save_kb(data_dir, &kb)?;
    Ok(out)
}

/// Verified Behavior loop: converts a real Guest sample-loop report (process/window/GDI evidence) into a reusable KB entry.
pub fn record_verified_behavior(data_dir: &Path, report: &SampleLoopReport) -> Result<KnowledgeEntry, String> {
    let now = now_iso();
    let sample_ref = if !report.sample_sha256.is_empty() { report.sample_sha256.clone() } else if !report.sample_file.is_empty() { report.sample_file.clone() } else { report.launched_name.clone() };
    let cap_sha = report.capture.as_ref().map(|c| c.sha256.clone()).unwrap_or_else(|| "no-capture".into());
    let key = format!("verified-behavior:{}:{}", sample_ref.chars().take(16).collect::<String>(), cap_sha.chars().take(12).collect::<String>());
    let label = if !report.sample_file.is_empty() { report.sample_file.clone() } else if !report.launched_name.is_empty() { report.launched_name.clone() } else { report.sample_command.clone() };
    let win_summary: Vec<String> = report.sample_windows.iter().take(6).map(|w| format!("{} visible={} rect={} title={}", w.get("class").and_then(|v| v.as_str()).unwrap_or(""), w.get("visible").and_then(|v| v.as_bool()).unwrap_or(false), w.get("rect").cloned().unwrap_or(serde_json::Value::Null), w.get("title").and_then(|v| v.as_str()).unwrap_or(""))).collect();
    let cap_txt = report.capture.as_ref().map(|c| format!("{} {}x{} {} bytes sha256={} path={}", c.format, c.width, c.height, c.bytes, c.sha256, c.path)).unwrap_or_else(|| "none".into());
    let summary = format!("Guest-observed behavior: launched={} pid={:?}; newProcesses={}; sampleWindows={} [{}]; capture={}; status={}", report.launched_name, report.launched_pid, report.new_processes.len(), report.sample_windows.len(), win_summary.join(" | "), cap_txt, report.status);
    let details = format!("sampleFile={} sampleSha256={} injection={} guest={}/{} accel={} status={}\nWindows: {}\nEvents:\n{}\nCaveat: guest-observed process/window/GDI evidence only. Does not by itself confirm API-level behavior or intent; use Frida API hook evidence for Detected -> Confirmed upgrades.", report.sample_file, report.sample_sha256, report.injection, report.guest_os, report.guest_arch, report.accelerator, report.status, win_summary.join("\n"), report.events.join("\n"));
    let mut evidence_ids = vec![format!("guest-report:{}", report.report_path), format!("capture-sha256:{}", cap_sha)];
    if let Some(pid) = report.launched_pid { evidence_ids.push(format!("guest-process:{}:{}", report.launched_name, pid)); }
    let entry = KnowledgeEntry { id: make_id("kb", &key), key, title: format!("Verified Behavior · {} (Guest sample loop)", label), category: "verified-behavior".into(), kind: "verified-behavior".into(), summary, samples: vec![sample_ref], evidence_ids, observations: 1, created_at: now.clone(), updated_at: now, trust: "guest-observed".into(), source: report.report_path.clone(), details, tags: vec!["verified-behavior".into(), "guest-observed".into(), report.launched_name.to_lowercase(), label.to_lowercase()] };
    upsert_runtime_entry(data_dir, entry)
}

/// Confirmed Behavior loop: persists Frida API-hook evidence (arguments/returns) and Detected -> Confirmed mappings into the KB.
pub fn record_frida_behavior(data_dir: &Path, report: &FridaHookReport) -> Result<KnowledgeEntry, String> {
    let now = now_iso();
    let key = format!("verified-behavior:frida:{}", report.sample_sha256.chars().take(16).collect::<String>());
    let claims_txt: Vec<String> = report.confirmed_claims.iter().map(|c| format!("{} [Detected -> Confirmed via {}]", c.claim_category, c.evidence_apis.join(", "))).collect();
    let summary = format!("Frida runtime API hook evidence: status={} calls={} distinctApis={} [{}]; confirmedCategories=[{}]; sampleSha256={}", report.status, report.total_hook_calls, report.distinct_apis.len(), report.distinct_apis.join(", "), claims_txt.join(" | "), report.sample_sha256);
    let mut details = String::new();
    for c in &report.confirmed_claims { details.push_str(&format!("[{}] {} -> {}: {}\n", c.claim_category, c.from_status, c.to_status, c.reason)); if let Some(first) = c.representative_calls.first() { details.push_str(&format!("  representative: {}\n", first.to_string().chars().take(500).collect::<String>())); } }
    details.push_str(&format!("Limitations: {}\nEvents:\n{}", report.limitations.join(" | "), report.events.join("\n")));
    let mut evidence_ids = vec![format!("frida-report:{}", report.report_path), format!("frida-client:{}", report.client_report_path)];
    for api in &report.distinct_apis { evidence_ids.push(format!("frida-api:{}", api)); }
    let entry = KnowledgeEntry { id: make_id("kb", &key), key, title: format!("Verified Behavior · Frida API Hooks · {}", report.sample_file), category: "verified-behavior".into(), kind: "verified-behavior".into(), summary, samples: vec![report.sample_sha256.clone()], evidence_ids, observations: 1, created_at: now.clone(), updated_at: now, trust: "guest-observed-frida-confirmed".into(), source: report.report_path.clone(), details, tags: vec!["verified-behavior".into(), "frida".into(), "confirmed".into(), report.sample_file.to_lowercase()] };
    upsert_runtime_entry(data_dir, entry)
}

pub fn search_kb<'a>(kb: &'a KnowledgeBase, query: &str) -> Vec<&'a KnowledgeEntry> {
    let q = query.to_lowercase();
    if q.trim().is_empty() { return kb.entries.iter().collect(); }
    let terms: Vec<&str> = q.split_whitespace().collect();
    kb.entries.iter().filter(|e| {
        let hay = format!("{} {} {} {} {} {} {} {} {}", e.key, e.title, e.category, e.kind, e.summary, e.details, e.trust, e.source, e.tags.join(" ")).to_lowercase();
        terms.iter().all(|t| hay.contains(t))
    }).collect()
}

pub fn kb_stats(kb: &KnowledgeBase) -> serde_json::Value {
    let samples: BTreeSet<String> = kb.entries.iter().flat_map(|e| e.samples.iter().cloned()).collect();
    let patterns: usize = kb.entries.iter().filter(|e| e.kind == "pattern").count();
    let seeds: usize = kb.entries.iter().filter(|e| e.kind == "seed").count();
    let verified: usize = kb.entries.iter().filter(|e| e.kind == "verified-behavior").count();
    let runtime_entries = kb.entries.len().saturating_sub(seeds);
    let mut by_cat: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for e in &kb.entries { *by_cat.entry(e.category.clone()).or_insert(0) += 1; }
    serde_json::json!({ "entries": kb.entries.len(), "builtinSeeds": seeds, "runtimeEntries": runtime_entries, "verifiedBehaviors": verified, "patterns": patterns, "samples": samples.len(), "byCategory": by_cat, "updatedAt": kb.updated_at })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_runner::{SampleCapture, SampleLoopReport};
    #[test]
    fn builtin_corpus_has_core_domains_and_ai_method() {
        let kb = builtin_kb();
        assert!(kb.entries.len() >= 60, "expected comprehensive seed corpus, got {}", kb.entries.len());
        assert!(!search_kb(&kb, "AI RE Refinement").is_empty());
        assert!(!search_kb(&kb, "x86/x64 Assembly").is_empty());
        assert!(!search_kb(&kb, "Frida API Hook").is_empty());
        assert!(!search_kb(&kb, "PrivateSample Steam").is_empty());
        assert!(!search_kb(&kb, "01-targets").is_empty());
    }
    #[test]
    fn verified_behavior_ingestion_creates_reusable_entry() {
        let dir = std::env::temp_dir().join(format!("omnire_kb_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rep = SampleLoopReport { schema_version: 1, sample_command: "d:\\private_sample.exe".into(), sample_file: "private-sample.exe".into(), sample_sha256: "b6dd1029".into(), injection: "scratch FAT32".into(), guest_os: "windows".into(), guest_arch: "x86_64".into(), accelerator: "whpx".into(), status: "captured".into(), launched_pid: Some(5328), launched_name: "private-sample.exe".into(), new_processes: vec![], sample_windows: vec![serde_json::json!({"class":"DXWindows","visible":true,"rect":[342,244,682,524],"title":""})], capture: Some(SampleCapture { format: "bmp".into(), width: 1024, height: 768, bytes: 3145782, sha256: "32786891".into(), path: "capture.bmp".into() }), events: vec!["guest agent ready".into()], report_path: "sample-loop-report.json".into(), log_path: "sample-loop.log".into(), finished_at: "now".into() };
        let e = record_verified_behavior(&dir, &rep).expect("record verified behavior");
        assert_eq!(e.kind, "verified-behavior");
        assert_eq!(e.trust, "guest-observed");
        assert!(e.summary.contains("private-sample.exe"));
        let kb = load_kb(&dir);
        assert!(kb.entries.iter().any(|x| x.key == e.key));
        let _ = fs::remove_dir_all(&dir);
    }
}

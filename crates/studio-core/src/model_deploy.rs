use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use crate::util::now_iso;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ModelCandidate {
    pub file_name: String, pub path: String, pub size_bytes: u64, pub size_mb: f64,
    pub quant_hint: String, pub gguf_magic: bool, pub compatible: bool, pub recommended: bool,
    pub ram_estimate_mb: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SelectedModel { pub file_name: String, pub size_bytes: u64, pub quant_hint: String }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ModelDeployment {
    pub schema_version: u32, pub selected: Vec<SelectedModel>, pub deployed_at: String,
    pub compatibility_class: String, pub policy_note: String, pub host_profile_persisted: bool,
}

#[derive(Clone, Copy, Default)]
#[allow(dead_code)]
struct HostProbe { cpu_threads: u32, ram_mb: u64, free_disk_mb: u64 }

#[cfg(windows)]
fn probe_host_transient() -> HostProbe {
    #[repr(C)]
    struct MemoryStatusEx { dw_length: u32, dw_memory_load: u32, ull_total_phys: u64, ull_avail_phys: u64, ull_total_page_file: u64, ull_avail_page_file: u64, ull_total_virtual: u64, ull_avail_virtual: u64, ull_avail_extended_virtual: u64 }
    #[link(name = "kernel32")]
    unsafe extern "system" { fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32; fn GetDiskFreeSpaceExW(lp_directory_name: *const u16, lp_free_bytes_available: *mut u64, lp_total_bytes: *mut u64, lp_total_free_bytes: *mut u64) -> i32; }
    let cpu = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(4);
    let mut ms = MemoryStatusEx { dw_length: std::mem::size_of::<MemoryStatusEx>() as u32, dw_memory_load: 0, ull_total_phys: 0, ull_avail_phys: 0, ull_total_page_file: 0, ull_avail_page_file: 0, ull_total_virtual: 0, ull_avail_virtual: 0, ull_avail_extended_virtual: 0 };
    unsafe { let _ = GlobalMemoryStatusEx(&mut ms as *mut MemoryStatusEx); }
    let drive: String = std::env::temp_dir().to_string_lossy().chars().take(3).collect();
    let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
    let mut free = 0u64; let mut total = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) };
    let free_disk = if ok != 0 { free / 1_048_576 } else { 0 };
    HostProbe { cpu_threads: cpu, ram_mb: ms.ull_total_phys / 1_048_576, free_disk_mb: free_disk }
}
#[cfg(not(windows))]
fn probe_host_transient() -> HostProbe {
    let cpu = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(4);
    HostProbe { cpu_threads: cpu, ram_mb: 0, free_disk_mb: 0 }
}

/// Overwrite transient host probe in memory before dropping. Host specs are never serialized or written to disk.
fn zeroize_probe(p: &mut HostProbe) {
    unsafe { std::ptr::write_volatile(p, HostProbe::default()); }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub fn find_models_dir() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("OMNI_MODELS_DIR") { let pb = PathBuf::from(d); if pb.is_dir() { return Some(pb); } }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.join("runtime/models"));
            dirs.push(d.join("../runtime/models"));
            dirs.push(d.join("../../dist/OmniREStudio/runtime/models"));
            dirs.push(d.join("../../../dist/OmniREStudio/runtime/models"));
        }
    }
    dirs.push(PathBuf::from("dist/OmniREStudio/runtime/models"));
    dirs.push(PathBuf::from("runtime/models"));
    dirs.push(PathBuf::from("../dist/OmniREStudio/runtime/models"));
    dirs.into_iter().find(|d| d.is_dir())
}

fn detect_quant(name: &str) -> String {
    let up = name.to_uppercase();
    for q in ["Q2_K", "Q3_K_M", "Q3_K_S", "Q4_K_M", "Q4_K_S", "Q5_K_M", "Q5_K_S", "Q6_K", "Q8_0", "IQ4_XS", "IQ3_XXS", "F16", "BF16"] {
        if up.contains(q) { return q.to_string(); }
    }
    "unknown".into()
}

pub fn scan_model_candidates(models_dir: &Path) -> Vec<ModelCandidate> {
    let mut probe = probe_host_transient();
    let mut list: Vec<ModelCandidate> = Vec::new();
    if let Ok(rd) = fs::read_dir(models_dir) {
        for ent in rd.flatten() {
            let path = ent.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
            if ext != "gguf" { continue; }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let magic = fs::read(&path).map(|b| b.len() >= 4 && &b[..4] == b"GGUF").unwrap_or(false);
            let size_mb = (size as f64 / 1_048_576.0 * 10.0).round() / 10.0;
            let ram_estimate_mb = ((size as f64 / 1_048_576.0) * 1.18).ceil() as u64 + 256;
            let compatible = magic && (probe.ram_mb == 0 || ram_estimate_mb + 512 <= probe.ram_mb) && (probe.free_disk_mb == 0 || (size / 1_048_576) <= probe.free_disk_mb);
            list.push(ModelCandidate { file_name: name.clone(), path: path.to_string_lossy().to_string(), size_bytes: size, size_mb, quant_hint: detect_quant(&name), gguf_magic: magic, compatible, recommended: false, ram_estimate_mb });
        }
    }
    zeroize_probe(&mut probe);
    list.sort_by(|a, b| b.compatible.cmp(&a.compatible).then(a.size_bytes.cmp(&b.size_bytes)).then(a.file_name.cmp(&b.file_name)));
    for (i, c) in list.iter_mut().enumerate() { c.recommended = i < 2; }
    list
}

fn clean_host_probe_residue(data_dir: &Path) -> Vec<String> {
    let mut removed = Vec::new();
    for sub in ["", "cache"] {
        let dir = if sub.is_empty() { data_dir.to_path_buf() } else { data_dir.join(sub) };
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() { continue; }
                let n = p.file_name().and_then(|x| x.to_str()).unwrap_or("").to_lowercase();
                if ["host-probe", "hostprofile", "host-profile", "host_config", "host-config", "sysprobe", "hardware-probe", "system-info"].iter().any(|pat| n.contains(pat)) {
                    let len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    if len <= 8 * 1024 * 1024 { if let Ok(bytes) = fs::read(&p) { let zeros = vec![0u8; bytes.len()]; let _ = fs::write(&p, zeros); } }
                    if fs::remove_file(&p).is_ok() { removed.push(p.to_string_lossy().to_string()); }
                }
            }
        }
    }
    removed
}

pub fn purge_host_probe_residue(data_dir: &Path) -> Vec<String> { clean_host_probe_residue(data_dir) }

pub fn load_deployment(data_dir: &Path) -> Option<ModelDeployment> {
    fs::read_to_string(data_dir.join("model-deployment.json")).ok().and_then(|s| serde_json::from_str(&s).ok())
}

pub fn selected_model_path(data_dir: &Path, models_dir: &Path) -> Option<PathBuf> {
    if let Some(dep) = load_deployment(data_dir) {
        for s in &dep.selected { let p = models_dir.join(&s.file_name); if p.is_file() { return Some(p); } }
    }
    let mut ggs: Vec<PathBuf> = fs::read_dir(models_dir).ok().into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("gguf")).unwrap_or(false)).collect();
    ggs.sort(); ggs.into_iter().next()
}

/// Finalize model deployment before entering the workstation: keep 1..=2 selected models,
/// delete unselected model files in the managed models directory, write sanitized config,
/// and purge any host-probe residue. Host hardware specs are never persisted.
pub fn deploy_models(data_dir: &Path, models_dir: &Path, keep: &[String]) -> Result<ModelDeployment, String> {
    if keep.is_empty() || keep.len() > 2 { return Err("select 1 or 2 models to keep".into()); }
    fs::create_dir_all(data_dir).map_err(|e| format!("create data dir: {}", e))?;
    let candidates = scan_model_candidates(models_dir);
    let mut selected: Vec<SelectedModel> = Vec::new();
    for name in keep {
        if selected.iter().any(|s| &s.file_name == name) { continue; }
        let Some(c) = candidates.iter().find(|c| &c.file_name == name) else { return Err(format!("model not found: {}", name)); };
        if !c.gguf_magic { return Err(format!("not a GGUF file: {}", name)); }
        selected.push(SelectedModel { file_name: c.file_name.clone(), size_bytes: c.size_bytes, quant_hint: c.quant_hint.clone() });
    }
    if selected.is_empty() || selected.len() > 2 { return Err("keep 1 or 2 valid models".into()); }
    let mut deleted: Vec<String> = Vec::new();
    for c in &candidates {
        if !selected.iter().any(|s| s.file_name == c.file_name)
            && fs::remove_file(&c.path).is_ok() { deleted.push(c.file_name.clone()); }
    }
    let max_ram_est = candidates.iter().filter(|c| selected.iter().any(|s| s.file_name == c.file_name)).map(|c| c.ram_estimate_mb).max().unwrap_or(0);
    let class = if max_ram_est <= 4096 { "low-ram-compatible" } else if max_ram_est <= 12288 { "standard" } else { "high-memory" };
    let dep = ModelDeployment {
        schema_version: 1, selected, deployed_at: now_iso(), compatibility_class: class.into(),
        policy_note: "Selected 1-2 local GGUF models for llama.cpp. Unselected models in the managed models directory were removed. Host hardware probe was evaluated transiently in memory and zeroized; no host configuration or cache is retained.".into(),
        host_profile_persisted: false,
    };
    let residue = clean_host_probe_residue(data_dir);
    let mut dep = dep; dep.policy_note = format!("{} Probe residue files purged: {}.", dep.policy_note, residue.len());
    fs::write(data_dir.join("model-deployment.json"), serde_json::to_string_pretty(&dep).map_err(|e| e.to_string())? + "\n").map_err(|e| format!("write deployment: {}", e))?;
    Ok(dep)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("omni-deploy-test-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p); fs::create_dir_all(&p).unwrap(); p
    }
    #[test]
    fn deploy_keeps_selected_and_removes_others_without_host_specs() {
        let base = tmp_dir("a"); let models = base.join("models"); fs::create_dir_all(&models).unwrap();
        for n in ["a-q4_k_m.gguf", "b-q4_k_m.gguf", "c-q4_k_m.gguf"] { let mut b = b"GGUF".to_vec(); b.extend_from_slice(&vec![0u8; 2048]); fs::write(models.join(n), b).unwrap(); }
        fs::write(base.join("host-probe.tmp"), b"sensitive host config").unwrap();
        let dep = deploy_models(&base, &models, &["a-q4_k_m.gguf".to_string(), "b-q4_k_m.gguf".to_string()]).unwrap();
        assert_eq!(dep.selected.len(), 2); assert!(!dep.host_profile_persisted);
        assert!(models.join("a-q4_k_m.gguf").is_file()); assert!(models.join("b-q4_k_m.gguf").is_file()); assert!(!models.join("c-q4_k_m.gguf").exists());
        assert!(!base.join("host-probe.tmp").exists());
        let cfg = fs::read_to_string(base.join("model-deployment.json")).unwrap();
        assert!(!cfg.to_lowercase().contains("totalphys")); assert!(!cfg.contains("hostConfig"));
        let _ = fs::remove_dir_all(&base);
    }
    #[test]
    fn deployment_rejects_zero_or_three_models() {
        let base = tmp_dir("b"); let models = base.join("models"); fs::create_dir_all(&models).unwrap();
        assert!(deploy_models(&base, &models, &[]).is_err());
        assert!(deploy_models(&base, &models, &["x".into(), "y".into(), "z".into()]).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}
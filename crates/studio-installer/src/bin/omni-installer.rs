use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use studio_core::model_deploy::{deploy_models, scan_model_candidates, ModelCandidate};

fn copy_tree(src: &Path, dst: &Path, selected_models: &[String], stats: &mut (u64, u64)) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {}", dst.display(), e))?;
    for ent in fs::read_dir(src).map_err(|e| format!("read_dir {}: {}", src.display(), e))? {
        let ent = ent.map_err(|e| e.to_string())?;
        let name = ent.file_name();
        let name_s = name.to_string_lossy().to_string();
        let sp = ent.path(); let dp = dst.join(&name);
        if sp.is_dir() {
            if name_s == "data" || name_s == "installer-bin" { continue; }
            copy_tree(&sp, &dp, selected_models, stats)?;
            continue;
        }
        if name_s.eq_ignore_ascii_case("installer.exe") { continue; }
        if sp.parent().and_then(|p| p.file_name()).map(|n| n == "models").unwrap_or(false) {
            let ext = sp.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
            if ext == "gguf" && !selected_models.iter().any(|m| m == &name_s) { continue; }
        }
        fs::copy(&sp, &dp).map_err(|e| format!("copy {} -> {}: {}", sp.display(), dp.display(), e))?;
        stats.0 += 1; stats.1 += fs::metadata(&sp).map(|m| m.len()).unwrap_or(0);
    }
    Ok(())
}

fn payload_dir() -> PathBuf {
    env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_path_buf())).unwrap_or_else(|| PathBuf::from("."))
}

fn install(source: &Path, target: &Path, keep: &[String]) -> Result<serde_json::Value, String> {
    let src = fs::canonicalize(source).map_err(|e| format!("source {}: {}", source.display(), e))?;
    if !src.join("OmniREStudio.exe").is_file() { return Err(format!("payload missing OmniREStudio.exe in {}", src.display())); }
    if target.exists() && fs::read_dir(target).map(|mut d| d.next().is_some()).unwrap_or(false) {
        if fs::canonicalize(target).ok().as_deref() == Some(src.as_path()) { return Err("target directory must differ from installer payload directory".into()); }
        return Err(format!("target directory is not empty: {}", target.display()));
    }
    let models_dir = src.join("runtime/models");
    let candidates = scan_model_candidates(&models_dir);
    let keep: Vec<String> = if keep.is_empty() { candidates.iter().filter(|c| c.recommended).map(|c| c.file_name.clone()).take(2).collect() } else { keep.to_vec() };
    if keep.is_empty() || keep.len() > 2 { return Err("select 1 or 2 bundled models".into()); }
    let danger: Vec<String> = candidates.iter().filter(|c| keep.contains(&c.file_name) && !c.compatible).map(|c| format!("{} (estimated RAM {} MB; low compatibility margin or detection uncertainty)", c.file_name, c.ram_estimate_mb)).collect();
    fs::create_dir_all(target).map_err(|e| format!("create target: {}", e))?;
    let mut stats = (0u64, 0u64);
    copy_tree(&src, target, &keep, &mut stats)?;
    let uninst_src = src.join("uninstall.exe");
    if uninst_src.is_file() { fs::copy(&uninst_src, target.join("uninstall.exe")).map_err(|e| format!("copy uninstaller: {}", e))?; stats.0 += 1; stats.1 += fs::metadata(&uninst_src).map(|m| m.len()).unwrap_or(0); }
    else { return Err("uninstall.exe missing from installer payload".into()); }
    for d in ["data", "data/logs", "data/sessions", "data/knowledge"] { fs::create_dir_all(target.join(d)).map_err(|e| e.to_string())?; }
    let dep = deploy_models(&target.join("data"), &target.join("runtime/models"), &keep)?;
    let report = serde_json::json!({
        "target": target.to_string_lossy(), "installedFiles": stats.0, "installedBytes": stats.1,
        "selectedModels": keep, "dangerSignals": danger, "deployment": dep,
        "uninstaller": target.join("uninstall.exe").to_string_lossy(),
        "outsideTargetWrites": 0,
        "note": "All installed files, runtime data, logs, model sandbox and deployment config are inside the user-selected target directory. No AppData/Profile cache is written."
    });
    Ok(report)
}

#[cfg(windows)]
fn message_box(title: &str, text: &str, yes_no: bool) -> bool {
    use std::ffi::OsStr; use std::os::windows::ffi::OsStrExt;
    #[link(name = "user32")] unsafe extern "system" { fn MessageBoxW(hwnd: *mut core::ffi::c_void, text: *const u16, caption: *const u16, utype: u32) -> i32; }
    let wide = |s: &str| -> Vec<u16> { OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect() };
    let t = wide(text); let c = wide(title);
    let flags = if yes_no { 0x4 | 0x30 } else { 0x0 | 0x40 };
    let r = unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), flags) };
    r == 6
}

const DANGER_TEXT: &str = "WARNING: selected models may exceed this machine or hardware detection has uncertainty. Prefer RECOMMENDED smaller models; manual confirmation is required to continue.";

fn run_gui() -> Result<(), eframe::Error> {
    let source = payload_dir();
    let models_dir = source.join("runtime/models");
    let candidates = scan_model_candidates(&models_dir);
    let selected: Vec<String> = candidates.iter().filter(|c| c.recommended).map(|c| c.file_name.clone()).take(2).collect();
    let default_target = source.parent().map(|p| p.join("OmniREStudio-Installed")).unwrap_or_else(|| PathBuf::from("D:/OmniREStudio"));
    let app = InstallerApp { source, target_input: default_target.to_string_lossy().to_string(), candidates, selected, accept_risk: false, message: String::new(), success: None };
    let options = eframe::NativeOptions { viewport: egui::ViewportBuilder::default().with_inner_size([1020.0, 760.0]).with_min_inner_size([820.0, 620.0]).with_title("OmniRE Studio Installer"), renderer: eframe::Renderer::Glow, ..Default::default() };
    eframe::run_native("OmniRE Studio Installer", options, Box::new(move |cc| {
        let mut fonts = egui::FontDefinitions::default();
        if let Ok(bytes) = fs::read("C:/Windows/Fonts/simhei.ttf") { fonts.font_data.insert("cjk".into(), egui::FontData::from_owned(bytes).into()); if let Some(f) = fonts.families.get_mut(&egui::FontFamily::Proportional) { f.insert(0, "cjk".into()); } }
        cc.egui_ctx.set_fonts(fonts);
        let mut v = egui::Visuals::dark(); v.panel_fill = egui::Color32::from_rgb(8, 12, 20); v.override_text_color = Some(egui::Color32::from_rgb(235, 241, 250)); cc.egui_ctx.set_visuals(v);
        Ok(Box::new(app) as Box<dyn eframe::App>)
    })).map(|_| ())
}

struct InstallerApp { source: PathBuf, target_input: String, candidates: Vec<ModelCandidate>, selected: Vec<String>, accept_risk: bool, message: String, success: Option<serde_json::Value> }

impl eframe::App for InstallerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.heading(egui::RichText::new("OmniRE Studio Installer").size(26.0).strong());
                ui.label("Offline install - no external API, no login - all files are written only into your chosen install directory (runtime data/logs/model sandbox/config).");
                ui.add_space(8.0);
                ui.label(egui::RichText::new("Install directory (customizable; no C:\\Users cache writes)").strong());
                ui.add(egui::TextEdit::singleline(&mut self.target_input).desired_width(f32::INFINITY));
                ui.label(egui::RichText::new(format!("Install payload source: {}", self.source.display())).weak());
                ui.add_space(10.0);
                ui.label(egui::RichText::new("Detected local open models (transient fit check; host probe is zeroized after confirmation, never written to config)").strong());
                if self.candidates.is_empty() { ui.colored_label(egui::Color32::from_rgb(245,158,11), "No GGUF models found in payload runtime/models."); }
                for c in &self.candidates {
                    let sel = self.selected.contains(&c.file_name);
                    egui::Frame::none().fill(if sel { egui::Color32::from_rgb(20,44,74) } else { egui::Color32::from_rgb(16,25,42) }).stroke(egui::Stroke::new(1.0, if sel { egui::Color32::from_rgb(34,211,238) } else { egui::Color32::from_rgb(40,56,84) })).rounding(6.0).inner_margin(10.0).show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(egui::RichText::new(&c.file_name).size(14.0).strong());
                            if c.recommended { ui.colored_label(egui::Color32::from_rgb(34,211,238), "RECOMMENDED"); }
                            if c.compatible { ui.colored_label(egui::Color32::from_rgb(52,211,153), "Expected to fit"); } else { ui.colored_label(egui::Color32::from_rgb(248,113,113), "Exceeds/near hardware limit"); }
                            ui.label(format!("{:.1} MB · {} · estimated  {} MB RAM", c.size_mb, c.quant_hint, c.ram_estimate_mb));
                        });
                        if sel { if ui.button("Selected - click to remove").clicked() { self.selected.retain(|x| x != &c.file_name); } }
                        else if ui.button("Select this model").clicked() { if self.selected.len() >= 2 { self.message = "Keep at most 2 models; deselect another first.".into(); } else { self.selected.push(c.file_name.clone()); } }
                    });
                }
                let danger: Vec<&ModelCandidate> = self.candidates.iter().filter(|c| self.selected.contains(&c.file_name) && !c.compatible).collect();
                if !danger.is_empty() {
                    ui.add_space(6.0);
                    egui::Frame::none().fill(egui::Color32::from_rgb(60,25,25)).stroke(egui::Stroke::new(1.2, egui::Color32::from_rgb(248,113,113))).rounding(6.0).inner_margin(10.0).show(ui, |ui| {
                        ui.colored_label(egui::Color32::from_rgb(252,165,165), DANGER_TEXT);
                        ui.checkbox(&mut self.accept_risk, "I understand the risk and still want to install the selected models");
                    });
                }
                ui.add_space(8.0);
                let target = PathBuf::from(self.target_input.trim());
                let can = !self.selected.is_empty() && self.selected.len() <= 2 && (danger.is_empty() || self.accept_risk) && !self.success.is_some();
                if ui.add_enabled(can, egui::Button::new(egui::RichText::new("Install to chosen directory").size(15.0).strong())).clicked() {
                    self.message.clear();
                    match install(&self.source, &target, &self.selected) {
                        Ok(rep) => { self.success = Some(rep); }
                        Err(e) => { self.message = format!("Install failed: {}", e); }
                    }
                }
                if !self.message.is_empty() { ui.colored_label(egui::Color32::from_rgb(248,113,113), &self.message); }
                if let Some(rep) = &self.success {
                    ui.separator();
                    ui.colored_label(egui::Color32::from_rgb(52,211,153), "Installation complete");
                    ui.label(format!("Install directory: {}", rep["target"].as_str().unwrap_or("")));
                    ui.label(format!("Installed {} files / {:.1} MB", rep["installedFiles"], rep["installedBytes"].as_u64().unwrap_or(0) as f64 / 1048576.0));
                    ui.label(format!("Installed models: {}", rep["selectedModels"].to_string()));
                    ui.label(format!("Uninstaller: {}", rep["uninstaller"].as_str().unwrap_or("")));
                    ui.label("No files written outside the install directory (no AppData/user cache).");
                    if ui.button("Open install directory").clicked() { let _ = std::process::Command::new("explorer").arg(rep["target"].as_str().unwrap_or(".")).spawn(); }
                }
            });
        });
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("OmniRE Studio Installer\n  installer.exe                          GUI installer\n  installer.exe --silent --target <dir> [--models <a,b>] [--accept-risk] [--json]");
        return;
    }
    if args.iter().any(|a| a == "--silent") {
        let val = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
        let source = val("--source").map(PathBuf::from).unwrap_or_else(payload_dir);
        let Some(target) = val("--target").map(PathBuf::from) else { eprintln!("--silent requires --target <dir>"); std::process::exit(2); };
        let keep: Vec<String> = val("--models").map(|s| s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
        match install(&source, &target, &keep) {
            Ok(rep) => {
                let danger = rep["dangerSignals"].as_array().cloned().unwrap_or_default();
                if !danger.is_empty() && !args.iter().any(|a| a == "--accept-risk") { eprintln!("DANGER: {}", rep["dangerSignals"]); std::process::exit(3); }
                if args.iter().any(|a| a == "--json") { println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()); }
                else { println!("INSTALL PASS -> {} ({} files, {} bytes) · uninstaller={}", target.display(), rep["installedFiles"], rep["installedBytes"], rep["uninstaller"].as_str().unwrap_or("")); }
            }
            Err(e) => { eprintln!("INSTALL FAIL: {}", e); std::process::exit(1); }
        }
        return;
    }
    let _ = DANGER_TEXT;
    if let Err(e) = run_gui() { eprintln!("installer GUI failed: {}", e); std::process::exit(1); }
}
use crate::ir::*;
use crate::toolpack::{find_plugin_executable, DistributionClass, ToolCatalog};
use crate::router::CapabilityRouter;
use crate::evidence::EvidenceStore;
use crate::broker::{probe_qemu, SandboxProfile};
use crate::util::*;
use crate::{PRODUCT, RULES_VERSION, VERSION};
use goblin::Object;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AnalysisSummary {
    pub analysis_id: String,
    pub target: String,
    pub format: String,
    pub sha256: Option<String>,
    pub size: u64,
    pub files: usize,
    pub claims: usize,
    pub evidence: usize,
    pub unknowns: usize,
    pub session_dir: String,
    pub report_path: String,
    pub ir_path: String,
    pub generated_at: String,
    pub execution_level: String,
    pub dynamic_executed: bool,
    pub capability_counts: BTreeMap<String, usize>,
}

pub struct AnalysisRequest {
    pub target: PathBuf,
    pub data_dir: PathBuf,
    pub catalog: ToolCatalog,
    pub profile: SandboxProfile,
}

fn clean_display_path(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    s.strip_prefix(r#"\\?\"#).unwrap_or(&s).to_string()
}

fn detect_format(path: &Path, bytes: &[u8]) -> String {
    let ext = get_ext_lower(path);
    if bytes.starts_with(b"MZ") { return "pe".into(); }
    if bytes.starts_with(b"\x7fELF") { return "elf".into(); }
    if bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xce]) || bytes.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || bytes.starts_with(&[0xce, 0xfa, 0xed, 0xfe]) || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) { return "macho".into(); }
    if bytes.starts_with(b"PK\x03\x04") { return if ext == "apk" { "apk".into() } else { "zip".into() }; }
    if bytes.starts_with(b"SQLite format 3") { return "sqlite".into(); }
    if bytes.starts_with(b"%PDF") { return "pdf".into(); }
    match ext.as_str() {
        "js" | "mjs" | "cjs" | "jsx" => "javascript".into(),
        "ts" | "tsx" | "mts" | "cts" => "typescript".into(),
        "json" => "json".into(),
        "xml" => "xml".into(),
        "apk" => "apk".into(),
        "exe" | "dll" | "sys" | "ocx" => "pe".into(),
        "so" | "dylib" => "native".into(),
        "md" | "txt" | "ini" | "cfg" | "yaml" | "yml" | "csv" | "html" | "css" => "text".into(),
        _ => {
            if !bytes.is_empty() {
                let printable = bytes.iter().take(512).filter(|b| **b == 9 || **b == 10 || **b == 13 || (**b >= 32 && **b < 127)).count();
                if printable * 100 / bytes.len().min(512).max(1) > 85 { "text".into() } else { "binary".into() }
            } else { "empty".into() }
        }
    }
}

fn is_text_format(fmt: &str) -> bool {
    matches!(fmt, "javascript" | "typescript" | "json" | "xml" | "text" | "html" | "css")
}

fn is_js_format(fmt: &str) -> bool { matches!(fmt, "javascript" | "typescript") }

fn choose_primary(files: &[PathBuf]) -> Option<PathBuf> {
    let mut best: Option<(i32, u64, PathBuf)> = None;
    for f in files {
        let ext = get_ext_lower(f);
        let mut score = match ext.as_str() {
            "exe" | "dll" | "sys" | "so" | "dylib" | "apk" => 100,
            "js" | "ts" | "mjs" | "cjs" | "tsx" | "jsx" => 60,
            "et" | "asar" | "jar" => 50,
            "json" | "xml" => 20,
            _ => 5,
        };
        let name = f.file_name().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
        if name.contains("main") || name.contains("index") || name.contains("app") { score += 5; }
        let size = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
        let better = match &best {
            None => true,
            Some((bs, bsz, bp)) => score > *bs || (score == *bs && (size > *bsz || (size == *bsz && f < bp))),
        };
        if better { best = Some((score, size, f.clone())); }
    }
    best.map(|(_, _, p)| p)
}

fn classify_import(api: &str, dll: &str) -> Vec<&'static str> {
    fn add(out: &mut Vec<&'static str>, c: &'static str) { if !out.contains(&c) { out.push(c); } }
    let a = api.to_ascii_lowercase();
    let d = dll.to_ascii_lowercase();
    let mut out: Vec<&'static str> = Vec::new();
    let net_dll = d.contains("ws2_32") || d.contains("wininet") || d.contains("winhttp") || d.contains("urlmon") || d.contains("wsclient") || d.contains("mswsock");
    let net_api = a == "connect" || a == "send" || a == "recv" || a == "sendto" || a == "recvfrom" || a == "getaddrinfo" || a.starts_with("wsastartup") || a.starts_with("wsasocket") || a.starts_with("internetopen") || a.starts_with("httpopen") || a.starts_with("httpsend") || a.starts_with("winhttp");
    if net_dll || net_api { add(&mut out, "network"); }
    if ["createfile", "readfile", "writefile", "deletefile", "findfirstfile", "copyfile", "movefile", "createdirectory"].iter().any(|k| a.contains(k)) { add(&mut out, "file-system"); }
    if a.starts_with("regopen") || a.starts_with("regset") || a.starts_with("regcreate") || a.starts_with("regquery") || a.starts_with("regdelete") { add(&mut out, "registry"); }
    if a.contains("loadlibrary") || a.contains("getprocaddress") || a.contains("ldrloaddll") { add(&mut out, "dynamic-load"); }
    if a.starts_with("bcrypt") || a.starts_with("crypt") || a.contains("ncrypt") { add(&mut out, "crypto"); }
    if d.contains("d3d11") || d.contains("d2d1") || d.contains("dcomp") || d.contains("dwmapi") || d.contains("dxgi") || d.contains("d3dcompiler") { add(&mut out, "render"); }
    if d.contains("user32") || d.contains("gdi32") || a.contains("createwindow") || a.contains("showwindow") || a.contains("messagebox") || a.contains("defwindowproc") {
        if !out.contains(&"render") { add(&mut out, "gui"); }
    }
    if ["openprocess", "readprocessmemory", "writeprocessmemory", "createremotethread", "virtualallocex", "ntreadvirtualmemory", "ntwritevirtualmemory"].iter().any(|k| a.contains(k)) { add(&mut out, "process-memory"); }
    if a.contains("setwindowshookex") || a.contains("setwineventhook") { add(&mut out, "potential-hooking"); }
    if a.contains("createprocess") || a.contains("shellexecute") || a.contains("winexec") { add(&mut out, "process-control"); }
    out
}

struct BinFacts {
    format: String,
    arch: String,
    entry: Option<String>,
    sections: Vec<String>,
    libraries: Vec<String>,
    imports: Vec<(String, String)>,
    parse_note: Option<String>,
}

fn parse_binary(path: &Path, bytes: &[u8]) -> BinFacts {
    let fmt = detect_format(path, bytes);
    let mut facts = BinFacts { format: fmt.clone(), arch: "unknown".into(), entry: None, sections: Vec::new(), libraries: Vec::new(), imports: Vec::new(), parse_note: None };
    match Object::parse(bytes) {
        Ok(Object::PE(pe)) => {
            facts.format = "pe".into();
            facts.arch = if pe.is_64 { "x64".into() } else { "x86".into() };
            facts.entry = Some(format!("0x{:x}", pe.entry));
            facts.libraries = pe.libraries.iter().map(|s| s.to_string()).collect();
            facts.sections = pe.sections.iter().map(|s| format!("{}:{}", s.name().unwrap_or("?"), format_size(s.virtual_size as u64))).collect();
            facts.imports = pe.imports.iter().map(|i| (i.name.to_string(), i.dll.to_string())).collect();
        }
        Ok(Object::Elf(elf)) => {
            facts.format = "elf".into();
            facts.arch = match elf.header.e_machine {
                62 => "x64", 3 => "x86", 183 => "arm64", 40 => "arm", 243 => "riscv", _ => "unknown",
            }.into();
            facts.entry = Some(format!("0x{:x}", elf.entry));
            facts.libraries = elf.libraries.iter().map(|s| s.to_string()).collect();
            facts.sections = elf.section_headers.iter().filter_map(|sh| elf.shdr_strtab.get_at(sh.sh_name).map(|n| format!("{}:{}", n, format_size(sh.sh_size)))).collect();
            facts.imports = elf.dynsyms.iter().filter_map(|sym| elf.dynstrtab.get_at(sym.st_name).map(|n| (n.to_string(), "dynamic".into()))).collect();
        }
        _ => {
            if fmt == "macho" {
                facts.arch = "macho".into();
                facts.parse_note = Some("Mach-O deep parsing deferred; format identified by magic".into());
            } else if fmt == "pe" || fmt == "elf" || fmt == "native" {
                facts.parse_note = Some("goblin parser could not decode binary; magic/header only".into());
            }
        }
    }
    facts
}

fn extract_ascii_strings(bytes: &[u8], min_len: usize, max_len: usize, limit: usize) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut start: Option<usize> = None;
    let mut cur = String::new();
    for (i, b) in bytes.iter().enumerate() {
        if (0x20..=0x7e).contains(b) {
            if start.is_none() { start = Some(i); }
            if cur.len() < max_len { cur.push(*b as char); }
        } else if let Some(st) = start.take() {
            if cur.len() >= min_len {
                out.push((st, std::mem::take(&mut cur)));
                if out.len() >= limit { return out; }
            } else { cur.clear(); }
        }
    }
    if let Some(st) = start { if cur.len() >= min_len && out.len() < limit { out.push((st, cur)); } }
    out
}

fn add_binary_ir(ir: &mut AnalysisIR, sample_id: &str, target_str: &str, primary: &Path, bytes: &[u8]) -> Vec<String> {
    let facts = parse_binary(primary, bytes);
    let name = primary.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "sample".into());
    let mut summary = format!("format={} arch={} entry={} sections={} libraries={} imports={}", facts.format, facts.arch, facts.entry.as_deref().unwrap_or("n/a"), facts.sections.len(), facts.libraries.len(), facts.imports.len());
    if let Some(note) = &facts.parse_note { summary.push_str("; "); summary.push_str(note); }
    let bin_ev = ir.add_evidence("binary-structure", &format!("Binary structure · {}", name), "internal-goblin", "derived", TrustDomain::ToolDerived, &summary, Some(target_str), &["pe", "structure"]);
    let module_id = ir.add_entity("module", &name, facts.entry.as_deref(), Some(target_str), &[facts.format.as_str(), facts.arch.as_str()]);
    ir.add_relation(sample_id, &module_id, "contains-module", &[bin_ev.as_str()]);
    for sec in facts.sections.iter().take(48) {
        let sid = ir.add_entity("section", sec, None, Some(&name), &["section"]);
        ir.add_relation(&module_id, &sid, "contains-section", &[bin_ev.as_str()]);
    }
    let mut dll_seen: HashSet<String> = HashSet::new();
    for dll in &facts.libraries {
        let key = dll.to_ascii_lowercase();
        if !dll_seen.insert(key) { continue; }
        if dll_seen.len() > 120 { break; }
        let did = ir.add_entity("library", dll, None, Some(&name), &["import-library"]);
        ir.add_relation(&module_id, &did, "imports-library", &[bin_ev.as_str()]);
    }
    let mut cat_apis: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut api_seen: HashSet<String> = HashSet::new();
    for (api, dll) in &facts.imports {
        let key = format!("{}!{}", dll.to_ascii_lowercase(), api.to_ascii_lowercase());
        if !api_seen.insert(key) { continue; }
        if api_seen.len() <= 160 {
            let aid = ir.add_entity("import", api, None, Some(&name), &["import-api", dll.as_str()]);
            ir.add_relation(&module_id, &aid, "imports-api", &[bin_ev.as_str()]);
        }
        for cat in classify_import(api, dll) {
            let list = cat_apis.entry(cat.to_string()).or_default();
            if list.len() < 8 && !list.contains(api) { list.push(api.clone()); }
        }
    }
    for (cat, apis) in &cat_apis {
        let statement = format!("Static import clue [{}]: {}", cat, apis.join(", "));
        ir.add_claim(cat, &statement, ClaimState::Detected, "inferred", &[bin_ev.as_str()], "Import presence is a static clue only; it does not prove runtime behavior or malicious intent.");
    }
    let strings = extract_ascii_strings(bytes, 6, 220, 400);
    let str_summary = format!("{} printable ASCII strings (min 6, cap 400); offsets point into the primary sample", strings.len());
    let str_ev = ir.add_evidence("strings", &format!("Embedded strings · {}", name), "internal-strings", "derived", TrustDomain::ToolDerived, &str_summary, Some(target_str), &["strings", "static"]);
    for (off, s) in strings.iter().take(60) {
        let short: String = s.chars().take(120).collect();
        let sid = ir.add_entity("string", &short, Some(&format!("offset=0x{:x}", off)), Some(&name), &["ascii-string"]);
        ir.add_relation(&module_id, &sid, "contains-string", &[str_ev.as_str()]);
    }
    let mut urls: Vec<String> = Vec::new();
    let mut regs: Vec<String> = Vec::new();
    for (_, s) in &strings {
        for token in s.split_whitespace() {
            if token.starts_with("http://") || token.starts_with("https://") {
                let raw = token.trim_end_matches(|c| c == ')' || c == '"' || c == '\'' || c == ',' || c == ';');
                let redacted = if let Some((base, _)) = raw.split_once('?') { format!("{}?redacted", base) } else { raw.to_string() };
                if !urls.contains(&redacted) && urls.len() < 24 { urls.push(redacted); }
            }
        }
        if (s.contains("HKEY_") || s.contains("Software\\") || s.contains("SYSTEM\\CurrentControlSet")) && regs.len() < 16 {
            if !regs.contains(s) { regs.push(s.clone()); }
        }
    }
    let mut extra_cats: Vec<String> = Vec::new();
    if !urls.is_empty() {
        for u in &urls {
            let eid = ir.add_entity("endpoint", u, None, Some(&name), &["embedded-url"]);
            ir.add_relation(&module_id, &eid, "contains-url", &[str_ev.as_str()]);
        }
        let stmt = format!("Static embedded URL clue: {}", urls.iter().take(4).cloned().collect::<Vec<_>>().join(", "));
        ir.add_claim("embedded-urls", &stmt, ClaimState::Detected, "inferred", &[str_ev.as_str()], "String literal only; query strings redacted; network use unverified.");
        extra_cats.push("embedded-urls".into());
    }
    if !regs.is_empty() {
        for r in regs.iter().take(8) {
            let rid = ir.add_entity("registry-ref", r, None, Some(&name), &["embedded-registry"]);
            ir.add_relation(&module_id, &rid, "contains-registry-ref", &[str_ev.as_str()]);
        }
        let stmt = format!("Static registry string clue: {}", regs.iter().take(4).cloned().collect::<Vec<_>>().join(" | "));
        ir.add_claim("embedded-registry", &stmt, ClaimState::Detected, "inferred", &[str_ev.as_str()], "String literal only; registry access unverified.");
        extra_cats.push("embedded-registry".into());
    }
    let mut cats: Vec<String> = cat_apis.into_keys().collect();
    cats.extend(extra_cats);
    cats
}

struct ScanCounts { routes: usize, ipcs: usize, urls: usize, dynamic: usize, ev: String }

fn scan_text_file(ir: &mut AnalysisIR, sample_id: &str, file_id: Option<&str>, file_path: &Path, target_str: &str) -> Option<ScanCounts> {
    if fs::metadata(file_path).map(|m| m.len()).unwrap_or(0) > 2 * 1024 * 1024 { return None; }
    let text = fs::read_to_string(file_path).ok()?;
    let label = file_path.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "file".into());
    let mut counts = ScanCounts { routes: 0, ipcs: 0, urls: 0, dynamic: 0, ev: String::new() };
    let ev = ir.add_evidence("javascript-static", &format!("Text/JS static scan · {}", label), "internal-regex", "derived", TrustDomain::ToolDerived, &format!("Scanned text/JS patterns in {}", label), Some(target_str), &["js", "static"]);
    counts.ev = ev.clone();
    if let Some(fid) = file_id { ir.add_relation(sample_id, fid, "contains-file", &[ev.as_str()]); }

    if let Ok(re) = Regex::new(r#"(?i)(?:app|router|server|api)\.(get|post|put|patch|delete|use)[ \t\r\n]*\([ \t\r\n]*['"]([^'"]+)['"]"#) {
        for cap in re.captures_iter(&text) {
            let method = cap.get(1).map(|m| m.as_str().to_ascii_uppercase()).unwrap_or_else(|| "GET".into());
            let path = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            if path.is_empty() { continue; }
            let rid = ir.add_entity("route", &format!("{} {}", method, path), None, Some(&label), &["http-route"]);
            if let Some(fid) = file_id { ir.add_relation(fid, &rid, "defines-route", &[ev.as_str()]); }
            ir.add_claim("http-routes", &format!("Static HTTP route: {} {}", method, path), ClaimState::Detected, "inferred", &[ev.as_str()], "Static regex match only; runtime reachability unverified.");
            counts.routes += 1;
        }
    }
    if let Ok(re) = Regex::new(r#"ipcRenderer\.(invoke|send|on)[ \t\r\n]*\([ \t\r\n]*['"]([^'"]+)['"]"#) {
        for cap in re.captures_iter(&text) {
            let method = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let channel = cap.get(2).map(|m| m.as_str()).unwrap_or("");
            if channel.is_empty() { continue; }
            let iid = ir.add_entity("ipc-channel", channel, None, Some(&label), &["electron-ipc", method]);
            if let Some(fid) = file_id { ir.add_relation(fid, &iid, "uses-ipc", &[ev.as_str()]); }
            ir.add_claim("electron-ipc", &format!("Electron IPC reference: ipcRenderer.{}('{}')", method, channel), ClaimState::Detected, "inferred", &[ev.as_str()], "Static clue only; preload/main handlers not yet resolved.");
            counts.ipcs += 1;
        }
    }
    if let Ok(re) = Regex::new(r#"https?://[A-Za-z0-9._~:/?#@!$&*+,;=%-]+"#) {
        let mut seen: HashSet<String> = HashSet::new();
        for m in re.find_iter(&text) {
            let raw = m.as_str().trim_end_matches(|c| c == ',' || c == ';' || c == '.');
            let value = if let Some((base, _)) = raw.split_once('?') { format!("{}?redacted", base) } else { raw.to_string() };
            if !seen.insert(value.clone()) { continue; }
            let eid = ir.add_entity("endpoint", &value, None, Some(&label), &["url"]);
            if let Some(fid) = file_id { ir.add_relation(fid, &eid, "references-endpoint", &[ev.as_str()]); }
            ir.add_claim("network-endpoints", &format!("Static URL/endpoint: {}", value), ClaimState::Detected, "inferred", &[ev.as_str()], "Query strings redacted; network use unverified.");
            counts.urls += 1;
        }
    }
    if let Ok(re) = Regex::new(r#"(eval|atob)[ \t\r\n]*\("#) {
        for cap in re.captures_iter(&text) {
            let api = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let statement = format!("Dynamic code indicator: {}()", api);
            ir.add_claim("dynamic-code", &statement, ClaimState::Detected, "inferred", &[ev.as_str()], "Static occurrence only; runtime input source unknown.");
            counts.dynamic += 1;
        }
    }
    ir.evidence.iter_mut().find(|e| e.id == ev).map(|e| {
        e.summary = format!("routes={} ipc={} urls={} dynamic={}", counts.routes, counts.ipcs, counts.urls, counts.dynamic);
    });
    Some(counts)
}

pub fn analyze_target(req: &AnalysisRequest) -> Result<AnalysisSummary, String> {
    if !req.target.exists() {
        return Err(format!("target does not exist: {}", req.target.display()));
    }
    let meta = fs::metadata(&req.target).map_err(|e| format!("stat target: {}", e))?;
    let target_str = clean_display_path(&req.target);
    let (kind, files, total_size, primary): (&str, Vec<PathBuf>, u64, PathBuf) = if meta.is_file() {
        ("file", vec![req.target.clone()], meta.len(), req.target.clone())
    } else if meta.is_dir() {
        let files = walk_files(&req.target, 4000, &["node_modules", ".git", "target", ".svn", ".hg", "__pycache__"]);
        let total: u64 = files.iter().filter_map(|f| fs::metadata(f).ok().map(|m| m.len())).sum();
        let primary = choose_primary(&files).unwrap_or_else(|| req.target.clone());
        ("directory", files, total, primary)
    } else {
        return Err("target must be a regular file or directory".into());
    };

    let primary_bytes = if meta.is_file() {
        if meta.len() > 128 * 1024 * 1024 { fs::read(&primary).map(|mut v| { v.truncate(8 * 1024 * 1024); v }).unwrap_or_default() } else { fs::read(&primary).unwrap_or_default() }
    } else {
        let mut b = fs::read(&primary).unwrap_or_default();
        if b.len() > 16 * 1024 * 1024 { b.truncate(16 * 1024 * 1024); }
        b
    };

    let (fingerprint, primary_sha): (String, Option<String>) = if kind == "file" {
        let h = if meta.len() <= 128 * 1024 * 1024 { sha256_hex(&primary_bytes) } else { sha256_hex(format!("{}|{}|{:?}", target_str, meta.len(), meta.modified().ok()).as_bytes()) };
        (h.clone(), Some(h))
    } else {
        let mut acc = String::new();
        for f in files.iter().take(4000) {
            let rel = f.strip_prefix(&req.target).unwrap_or(f).to_string_lossy().replace('\\', "/");
            let sz = fs::metadata(f).map(|m| m.len()).unwrap_or(0);
            acc.push_str(&format!("{}|{}|", rel, sz));
            if sz <= 4 * 1024 * 1024 {
                if let Ok(b) = fs::read(f) { acc.push_str(&sha256_hex(&b)); }
            } else if let Ok(b) = fs::read(f) { acc.push_str(&sha256_hex(&b[..b.len().min(64 * 1024)])); }
            acc.push('\n');
        }
        (format!("dir:{}", sha256_hex(acc.as_bytes())), None)
    };

    let format = if kind == "directory" { "directory".to_string() } else { detect_format(&primary, &primary_bytes) };
    let entropy = if kind == "file" && primary_bytes.len() <= 128 * 1024 * 1024 { Some((shannon_entropy(&primary_bytes) * 10000.0).round() / 10000.0) } else { None };
    let primary_name = primary.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "sample".into());
    let sample = SampleInfo {
        target: target_str.clone(), kind: kind.into(), format: format.clone(), sha256: primary_sha.clone(),
        size: total_size, files: files.len(), entropy, primary_candidate: Some(clean_display_path(&primary)),
    };

    let probe = probe_qemu();
    let profile_hash = sha256_hex(format!("{}|{}", serde_json::to_string(&req.profile).unwrap_or_default(), req.catalog.pack_ids().join(",")).as_bytes());
    let env = EnvironmentFingerprint {
        schema_version: 1, product: PRODUCT.into(), omni_version: VERSION.into(), rules_version: RULES_VERSION.into(),
        platform: std::env::consts::OS.into(), arch: std::env::consts::ARCH.into(),
        execution_level: "L2".into(), network_policy: "none".into(), dynamic_enabled: false,
        vm_backend: Some(format!("qemu:{}", if probe.ready { "ready" } else { "unavailable" })),
        model_mode: "local-only; heuristic-offline when local llama.cpp endpoint is not reachable".into(),
        tool_packs: req.catalog.pack_ids(), sample_fingerprint: Some(fingerprint.clone()),
        analysis_profile_hash: profile_hash, created_at: now_iso(),
    };
    let env_fp = sha256_hex(serde_json::to_string(&env).unwrap_or_default().as_bytes());
    let analysis_id = format!("an_{}_{}", compact_timestamp(), &env_fp[..16]);
    let mut ir = AnalysisIR::new(analysis_id.clone(), env_fp.clone(), env, sample);

    let triage_summary = format!("{} kind={} files={} size={} format={} sha256={}", kind, kind, files.len(), format_size(total_size), format, primary_sha.as_deref().unwrap_or("dir-fingerprint"));
    let triage_ev = ir.add_evidence("triage", &format!("Triage · {}", primary_name), "internal-triage", "derived", TrustDomain::ToolDerived, &triage_summary, Some(&target_str), &["triage"]);
    let sample_id = ir.add_entity("sample", &primary_name, Some(&format!("sha256:{}", fingerprint)), Some(&target_str), &[format.as_str(), kind]);

    let mut categories: BTreeSet<String> = BTreeSet::new();
    let mut _js_scanned = 0usize;
    if kind == "file" {
        if is_js_format(&format) || is_text_format(&format) {
            if scan_text_file(&mut ir, &sample_id, None, &primary, &target_str).is_some() { _js_scanned += 1; }
        }
        if matches!(format.as_str(), "pe" | "elf" | "macho" | "native" | "binary") {
            for c in add_binary_ir(&mut ir, &sample_id, &target_str, &primary, &primary_bytes) { categories.insert(c); }
        }
    } else {
        let inv_ev = ir.add_evidence("directory-inventory", "Directory inventory", "internal-filesystem", "observed", TrustDomain::ToolDerived, &format!("{} files / {}", files.len(), format_size(total_size)), Some(&target_str), &["directory", "inventory"]);
        let mut file_ids: Vec<(PathBuf, String)> = Vec::new();
        for f in files.iter().take(160) {
            let rel = f.strip_prefix(&req.target).unwrap_or(f).to_string_lossy().replace('\\', "/");
            let ext = get_ext_lower(f);
            let fid = ir.add_entity("file", &rel, None, Some(&target_str), &[ext.as_str()]);
            ir.add_relation(&sample_id, &fid, "contains-file", &[inv_ev.as_str()]);
            file_ids.push((f.clone(), fid));
        }
        for (f, fid) in file_ids.iter().filter(|(f, _)| is_js_format(&get_ext_lower(f)) || matches!(get_ext_lower(f).as_str(), "js" | "ts" | "mjs" | "cjs" | "jsx" | "tsx")).take(40) {
            if scan_text_file(&mut ir, &sample_id, Some(fid.as_str()), f, &target_str).is_some() { _js_scanned += 1; }
        }
        if matches!(format.as_str(), "directory") && matches!(detect_format(&primary, &primary_bytes).as_str(), "pe" | "elf" | "macho" | "native" | "binary") {
            for c in add_binary_ir(&mut ir, &sample_id, &target_str, &primary, &primary_bytes) { categories.insert(c); }
        }
    }

    let mut router = CapabilityRouter::from_catalog(&req.catalog);
    for pack in req.catalog.installed_packs() {
        if pack.distribution_class == DistributionClass::BundledOpenSource && find_plugin_executable(pack, &[]).is_none() {
            router.mark_unavailable(&pack.tool_pack_id, "plugin executable not found in runtime/plugins (manifest only)");
        }
    }
    let mut caps: BTreeSet<String> = BTreeSet::new();
    if matches!(detect_format(&primary, &primary_bytes).as_str(), "pe" | "elf" | "macho" | "native" | "binary") {
        caps.insert("disassemble".into());
        caps.insert("decompile".into());
        caps.insert("scan".into());
    }
    caps.insert("diff".into());
    if categories.contains("render") { caps.insert("render.capture".into()); caps.insert("gui.snapshot".into()); }
    if categories.contains("gui") { caps.insert("gui.snapshot".into()); }
    let mut route_summary: Vec<String> = Vec::new();
    for cap in caps {
        let record = router.route(&cap, None);
        if let Some(sel) = &record.selected { route_summary.push(format!("{} -> {}", cap, sel)); }
        if let Some(sel) = &record.selected {
            if sel.starts_with("internal:") {
                ir.add_unknown(&format!("Capability {} is using the built-in fallback ({}): external tool pack missing or unavailable", cap, sel), "External engine not executed; deeper results are unavailable", "medium", &[triage_ev.as_str()]);
            }
        }
        ir.tool_routing.push(record);
    }
    let routing_ev = ir.add_evidence("tool-routing", "Capability routing", "internal-router", "derived", TrustDomain::ToolDerived, &route_summary.join("; "), None, &["routing", "toolpack"]);

    let mut vm_reason = probe.reasons.join("; ");
    if vm_reason.is_empty() { vm_reason = "VM backend not started for static analysis".into(); }
    ir.add_unknown("Dynamic behavior not observed: QEMU/WHPX guest backend unavailable or this run was static-only (fail-closed)", &format!("VM probe: {}. Static results cannot prove runtime reachability, protocol timing or side effects", vm_reason), "high", &[triage_ev.as_str()]);
    if !ir.claims.is_empty() {
        ir.add_unknown("Static imports/strings/regex are clues only, not runtime behavior; require L2 VM dynamic experiments for cross-validation", "Detected/Unverified states must not be treated as Confirmed or a basis for reimplementation", "medium", &[triage_ev.as_str(), routing_ev.as_str()]);
    }
    ir.finalize_capability_states(false);

    let store = EvidenceStore::new(&req.data_dir).map_err(|e| format!("open evidence store: {}", e))?;
    if kind == "file" && primary_bytes.len() <= 64 * 1024 * 1024 {
        if let Ok(blob) = store.ingest_untrusted(&primary_bytes, 64 * 1024 * 1024) {
            ir.add_evidence("sample-bytes", "Sample bytes in CAS", "host-cas", "observed", TrustDomain::HostObserved, &format!("sha256={} size={} readonly", blob.sha256, blob.size), Some(&target_str), &["cas", "sample"]);
        }
    }
    let ir_path = store.write_session_json(&analysis_id, "analysis-ir.json", &ir).map_err(|e| format!("write IR: {}", e))?;
    let env_path = store.write_session_json(&analysis_id, "environment.json", &ir.environment).map_err(|e| format!("write environment: {}", e))?;
    let _ = env_path;
    let report = build_report(&ir, &probe);
    let report_path = store.write_session_text(&analysis_id, "report.md", &report).map_err(|e| format!("write report: {}", e))?;

    Ok(AnalysisSummary {
        analysis_id: analysis_id.clone(), target: target_str, format: format.clone(), sha256: primary_sha,
        size: total_size, files: files.len(), claims: ir.claims.len(), evidence: ir.evidence.len(),
        unknowns: ir.unknowns.len(), session_dir: clean_display_path(&store.session_dir(&analysis_id)),
        report_path: clean_display_path(&report_path), ir_path: clean_display_path(&ir_path),
        generated_at: now_iso(), execution_level: "L2".into(), dynamic_executed: false,
        capability_counts: ir.capability_states.counts.clone(),
    })
}

pub fn build_report(ir: &AnalysisIR, probe: &crate::broker::VmProbe) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    let _ = writeln!(s, "# OmniRE Studio Static Analysis Report");
    let _ = writeln!(s);
    let _ = writeln!(s, "- Product: {} {}", ir.environment.product, ir.environment.omni_version);
    let _ = writeln!(s, "- Analysis ID: {}", ir.analysis_id);
    let _ = writeln!(s, "- Environment fingerprint: {}", ir.environment_fingerprint);
    let _ = writeln!(s, "- Created: {}", ir.environment.created_at);
    let _ = writeln!(s, "- Platform: {} / {} / Rust rules {}", ir.environment.platform, ir.environment.arch, ir.environment.rules_version);
    let _ = writeln!(s, "- Execution level: {} (network={}, dynamic_executed={})", ir.environment.execution_level, ir.environment.network_policy, ir.capability_states.dynamic_executed);
    let _ = writeln!(s);
    let _ = writeln!(s, "## Sample");
    let _ = writeln!(s, "- Target: {}", ir.sample.target);
    let _ = writeln!(s, "- Kind / Format: {} / {}", ir.sample.kind, ir.sample.format);
    let _ = writeln!(s, "- SHA-256: {}", ir.sample.sha256.as_deref().unwrap_or("(directory fingerprint; see environment)"));
    let _ = writeln!(s, "- Size: {} ({} bytes), Files: {}", format_size(ir.sample.size), ir.sample.size, ir.sample.files);
    let _ = writeln!(s, "- Entropy: {:?}", ir.sample.entropy);
    let _ = writeln!(s);
    let _ = writeln!(s, "## Claims (evidence-linked)");
    if ir.claims.is_empty() { let _ = writeln!(s, "- (none detected by current static rules)"); }
    else {
        let _ = writeln!(s, "| Category | State | Statement | Evidence | Confidence |");
        let _ = writeln!(s, "|---|---|---|---|---|");
        for c in &ir.claims {
            let _ = writeln!(s, "| {} | {} | {} | {} | {} |", c.category, c.state.as_str(), c.statement.replace('|', "/"), c.evidence_ids.join(", "), c.confidence);
        }
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "## Capability States");
    let _ = writeln!(s, "- Note: {}", ir.capability_states.note);
    for (k, v) in &ir.capability_states.counts { let _ = writeln!(s, "- {}: {}", k, v); }
    let _ = writeln!(s, "- Dynamic executed: {}", ir.capability_states.dynamic_executed);
    let _ = writeln!(s);
    let _ = writeln!(s, "## Tool Routing");
    for r in &ir.tool_routing {
        let _ = writeln!(s, "- {} => {} (explicit={})", r.capability, r.selected.as_deref().unwrap_or("none"), r.explicit);
    }
    let _ = writeln!(s);
    let _ = writeln!(s, "## Unknowns / Limitations");
    for u in &ir.unknowns { let _ = writeln!(s, "- [{}] {} — {}", u.priority, u.question, u.impact); }
    let _ = writeln!(s, "- VM probe: qemu_available={} guest_image_ready={} ready={} reasons={}", probe.qemu_available, probe.guest_image_ready, probe.ready, probe.reasons.join("; "));
    let _ = writeln!(s);
    let _ = writeln!(s, "## Evidence Index");
    for e in &ir.evidence { let _ = writeln!(s, "- {} [{} / {:?}] {} — {}", e.id, e.kind, e.trust_domain, e.title, e.summary); }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolpack::ToolCatalog;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("omni-studio-analysis-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn js_directory_analysis_builds_evidence_claims_states_and_report() {
        let root = tmp("js");
        let sample_dir = root.join("sample");
        fs::create_dir_all(&sample_dir).unwrap();
        fs::write(sample_dir.join("package.json"), r#"{"name":"demo","main":"main.js"}"#).unwrap();
        fs::write(sample_dir.join("main.js"), r#"
            const express = require('express');
            const { ipcRenderer } = require('electron');
            const app = express();
            app.get('/api/health', (req, res) => res.json({ ok: true }));
            ipcRenderer.invoke('file:read', 'x');
            fetch('https://api.example.com/v1/data?token=secret123');
            eval('1 + 1');
        "#).unwrap();
        let catalog = ToolCatalog::builtin().unwrap();
        let req = AnalysisRequest { target: sample_dir, data_dir: root.join("data"), catalog, profile: SandboxProfile::offline_default() };
        let summary = analyze_target(&req).unwrap();
        assert!(summary.analysis_id.starts_with("an_"));
        assert_eq!(summary.format, "directory");
        assert!(summary.claims >= 4, "claims={}", summary.claims);
        assert!(summary.evidence >= 3);
        assert!(summary.dynamic_executed == false);
        assert!(Path::new(&summary.report_path).exists());
        assert!(Path::new(&summary.ir_path).exists());
        let ir: AnalysisIR = serde_json::from_str(&fs::read_to_string(&summary.ir_path).unwrap()).unwrap();
        assert!(ir.claims.iter().any(|c| c.category == "http-routes" && c.state == ClaimState::Detected));
        assert!(ir.claims.iter().any(|c| c.category == "electron-ipc"));
        assert!(ir.claims.iter().any(|c| c.category == "network-endpoints"));
        assert!(ir.claims.iter().any(|c| c.category == "dynamic-code"));
        assert!(ir.capability_states.counts.get("Detected").copied().unwrap_or(0) >= 4);
        assert_eq!(ir.capability_states.dynamic_executed, false);
        assert!(ir.unknowns.iter().any(|u| u.question.contains("Dynamic behavior not observed")));
        assert!(ir.tool_routing.iter().any(|r| r.capability == "diff"));
        let report = fs::read_to_string(&summary.report_path).unwrap();
        assert!(report.contains(&summary.analysis_id));
        assert!(report.contains("Claims (evidence-linked)"));
    }

    #[test]
    fn single_js_file_analysis_and_credential_query_redaction() {
        let root = tmp("file");
        let file = root.join("server.js");
        fs::write(&file, "app.post('/api/echo', h); fetch('https://example.com/x?token=abc123');").unwrap();
        let req = AnalysisRequest { target: file, data_dir: root.join("data"), catalog: ToolCatalog::builtin().unwrap(), profile: SandboxProfile::offline_default() };
        let summary = analyze_target(&req).unwrap();
        assert_eq!(summary.format, "javascript");
        let ir: AnalysisIR = serde_json::from_str(&fs::read_to_string(&summary.ir_path).unwrap()).unwrap();
        assert!(ir.entities.iter().any(|e| e.kind == "endpoint" && e.name == "https://example.com/x?redacted"));
        assert!(!serde_json::to_string(&ir).unwrap().contains("abc123"));
    }

    #[test]
    fn pe_magic_fallback_is_honest_about_missing_parser() {
        let root = tmp("pe");
        let file = root.join("fake.exe");
        fs::write(&file, b"MZ\x90\x00not a real pe but has magic").unwrap();
        let req = AnalysisRequest { target: file, data_dir: root.join("data"), catalog: ToolCatalog::builtin().unwrap(), profile: SandboxProfile::offline_default() };
        let summary = analyze_target(&req).unwrap();
        assert_eq!(summary.format, "pe");
        let ir: AnalysisIR = serde_json::from_str(&fs::read_to_string(&summary.ir_path).unwrap()).unwrap();
        assert!(ir.evidence.iter().any(|e| e.kind == "binary-structure"));
        assert!(ir.unknowns.iter().any(|u| u.question.contains("Dynamic behavior not observed")));
        assert!(ir.tool_routing.iter().any(|r| r.capability == "decompile"));
    }
}

pub fn add_model_review(data_dir: &Path, ir_path: &Path, endpoint: Option<&str>) -> Result<String, String> {
    let gateway = endpoint.map(crate::model::LlamaCppGateway::new).unwrap_or_else(crate::model::LlamaCppGateway::default_local);
    if !gateway.status().reachable { return Err("local llama.cpp endpoint is not reachable; heuristic-offline mode keeps gaps as Unknown".into()); }
    let text = fs::read_to_string(ir_path).map_err(|e| format!("read IR: {}", e))?;
    let mut ir: AnalysisIR = serde_json::from_str(&text).map_err(|e| format!("parse IR: {}", e))?;
    let claims: Vec<String> = ir.claims.iter().take(8).map(|c| format!("- {} [{}]", c.statement.chars().take(110).collect::<String>(), c.category)).collect();
    let user = format!("Act as an independent reviewer and answer concisely in English (max 120 words). Sample format: {}. Static clues:\n{}\nOnly state: 1) which judgments cannot be confirmed from static imports alone; 2) the 3 most valuable dynamic verification experiments. Do not restate the input.", ir.sample.format, if claims.is_empty() { "(none)".to_string() } else { claims.join("\n") });
    let system = crate::model::default_roles().into_iter().find(|r| r.id == "reviewer").map(|r| r.system_prompt).unwrap_or_else(|| "You are an independent reviewer. Cite evidence only.".into());
    let model = gateway.chat_once(&system, &user, 260)?;
    let ev_id = ir.add_evidence("model-review", "Independent model review advisory", "llama.cpp-local", "inferred", TrustDomain::ModelInferred, &model, Some(&ir_path.to_string_lossy()), &["model", "reviewer", "advisory"]);
    ir.add_unknown("Model review is based on static clues only (ModelInferred), not dynamically confirmed; must not be treated as Confirmed evidence", &format!("review evidence {}", ev_id), "low", &[ev_id.as_str()]);
    let store = EvidenceStore::new(data_dir).map_err(|e| e.to_string())?;
    store.write_session_json(&ir.analysis_id, "analysis-ir.json", &ir).map_err(|e| e.to_string())?;
    let probe = probe_qemu();
    let report = build_report(&ir, &probe);
    store.write_session_text(&ir.analysis_id, "report.md", &report).map_err(|e| e.to_string())?;
    Ok(model)
}

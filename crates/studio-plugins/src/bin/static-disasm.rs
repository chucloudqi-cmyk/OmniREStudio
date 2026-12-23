use goblin::Object;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use serde_json::json;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use studio_core::util::{now_iso, sha256_hex};

const VERSION: &str = "1.0.0";
const TOOL_PACK_ID: &str = "org.omnire.static-disasm";

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter().position(|a| a == key).and_then(|i| args.get(i + 1)).cloned()
}

struct DisResult {
    format: String,
    arch: String,
    bitness: u32,
    image_base: u64,
    entry: u64,
    file_offset: Option<usize>,
    code: Vec<u8>,
    note: Option<String>,
}

fn locate(bytes: &[u8]) -> Result<DisResult, String> {
    match Object::parse(bytes).map_err(|e| e.to_string())? {
        Object::PE(pe) => {
            let entry = pe.entry as u64;
            let image_base = pe.image_base as u64;
            let mut file_offset = None;
            let mut avail = 0usize;
            for s in &pe.sections {
                let va = s.virtual_address as u64;
                let vsz = s.virtual_size.max(s.size_of_raw_data) as u64;
                if entry >= va && entry < va + vsz {
                    let delta = (entry - va) as usize;
                    let raw_off = s.pointer_to_raw_data as usize;
                    let raw_size = s.size_of_raw_data as usize;
                    if delta < raw_size {
                        file_offset = Some(raw_off + delta);
                        avail = raw_size - delta;
                    }
                    break;
                }
            }
            let code = file_offset.map(|o| bytes[o..(o + avail.min(4096)).min(bytes.len())].to_vec()).unwrap_or_default();
            Ok(DisResult {
                format: "pe".into(),
                arch: if pe.is_64 { "x64".into() } else { "x86".into() },
                bitness: if pe.is_64 { 64 } else { 32 },
                image_base, entry, file_offset, code,
                note: if file_offset.is_none() { Some("entry RVA not mapped to a raw section".into()) } else { None },
            })
        }
        Object::Elf(elf) => {
            let bitness = if elf.is_64 { 64 } else { 32 };
            let arch = match elf.header.e_machine { 62 => "x64", 3 => "x86", 183 => "arm64", 40 => "arm", _ => "other" }.to_string();
            let entry = elf.entry;
            let mut file_offset = None;
            let mut avail = 0usize;
            for sh in &elf.section_headers {
                let va = sh.sh_addr;
                if entry >= va && entry < va + sh.sh_size && sh.sh_size > 0 {
                    let delta = (entry - va) as usize;
                    let off = sh.sh_offset as usize + delta;
                    if off < bytes.len() {
                        file_offset = Some(off);
                        avail = (sh.sh_size as usize).saturating_sub(delta);
                    }
                    break;
                }
            }
            let code = file_offset.map(|o| bytes[o..(o + avail.min(4096)).min(bytes.len())].to_vec()).unwrap_or_default();
            Ok(DisResult {
                format: "elf".into(), arch: arch.clone(), bitness, image_base: 0, entry, file_offset, code,
                note: if matches!(arch.as_str(), "arm64" | "arm") { Some("iced-x86 only supports x86/x64; ARM not disassembled".into()) } else { None },
            })
        }
        other => Err(format!("unsupported object for static-disasm: {:?}", std::mem::discriminant(&other))),
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--version" || a == "-V") { println!("static-disasm {}", VERSION); return; }
    let Some(sample) = arg_value(&args, "--sample") else { eprintln!("usage: static-disasm --sample <file> --out <dir> [--max-insns N]"); std::process::exit(2); };
    let out_dir = arg_value(&args, "--out").unwrap_or_else(|| ".".into());
    let max_insns: usize = arg_value(&args, "--max-insns").and_then(|v| v.parse().ok()).unwrap_or(200).min(2000);
    let path = PathBuf::from(&sample);
    let bytes = match fs::read(&path) { Ok(b) => b, Err(e) => { eprintln!("read sample failed: {}", e); std::process::exit(1); } };
    let sha = sha256_hex(&bytes);
    let res = match locate(&bytes) { Ok(r) => r, Err(e) => { eprintln!("locate entry failed: {}", e); std::process::exit(1); } };
    let mut instructions: Vec<serde_json::Value> = Vec::new();
    let mut decode_note = res.note.clone();
    if !res.code.is_empty() && matches!(res.bitness, 32 | 64) {
        let start_va = res.image_base.wrapping_add(res.entry);
        let mut decoder = Decoder::with_ip(res.bitness, &res.code, start_va, DecoderOptions::NONE);
        let mut formatter = IntelFormatter::new();
        let mut text = String::new();
        while decoder.can_decode() && instructions.len() < max_insns {
            let instr = decoder.decode();
            if instr.is_invalid() { decode_note = Some(format!("stopped at invalid instruction after {} insns", instructions.len())); break; }
            let ip = instr.ip();
            let len = instr.len();
            let rel = ip.wrapping_sub(start_va) as usize;
            let raw = if rel + len <= res.code.len() { hex::encode(&res.code[rel..rel + len]) } else { String::new() };
            text.clear();
            formatter.format(&instr, &mut text);
            instructions.push(json!({"address": format!("0x{:x}", ip), "bytes": raw, "length": len, "text": text.clone()}));
        }
    } else if res.note.is_none() {
        decode_note = Some("no decodable code bytes at entry".into());
    }
    let out = json!({
        "schema": "disassembly/v1",
        "toolPackId": TOOL_PACK_ID,
        "version": VERSION,
        "generatedAt": now_iso(),
        "trustDomain": "tool_derived",
        "sample": {
            "path": path.to_string_lossy(),
            "sha256": sha,
            "format": res.format,
            "arch": res.arch,
            "bitness": res.bitness,
            "imageBase": format!("0x{:x}", res.image_base),
            "entry": format!("0x{:x}", res.entry),
            "entryFileOffset": res.file_offset.map(|o| format!("0x{:x}", o)),
            "codeBytesAtEntry": res.code.len()
        },
        "instructions": instructions,
        "limitations": [
            decode_note.unwrap_or_default(),
            "Only the entry-point code window is disassembled in this MVP; full function recovery is not claimed.".to_string(),
            "Disassembly is derived output, not original source.".to_string()
        ]
    });
    let dir = Path::new(&out_dir);
    if let Err(e) = fs::create_dir_all(dir) { eprintln!("create out dir failed: {}", e); std::process::exit(1); }
    let out_path = dir.join("disassembly.json");
    if let Err(e) = fs::write(&out_path, serde_json::to_vec_pretty(&out).unwrap_or_default()) { eprintln!("write output failed: {}", e); std::process::exit(1); }
    println!("static-disasm: {} instructions -> {}", instructions.len(), out_path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arg_parsing() {
        let a = vec!["--sample".to_string(), "x.exe".into(), "--out".into(), "o".into()];
        assert_eq!(arg_value(&a, "--sample").as_deref(), Some("x.exe"));
        assert_eq!(arg_value(&a, "--out").as_deref(), Some("o"));
    }
}

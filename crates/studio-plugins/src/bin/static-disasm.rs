use goblin::elf::program_header::PT_LOAD;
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

/// Explicit CPU architecture used to choose a decoder. Only X86/X64 map to iced-x86;
/// ARM/ARM64 and every other architecture are rejected before any bytes reach the decoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuArchitecture { X86, X64, Arm, Arm64, Other }

impl CpuArchitecture {
    pub fn as_str(self) -> &'static str {
        match self { CpuArchitecture::X86 => "x86", CpuArchitecture::X64 => "x64", CpuArchitecture::Arm => "arm", CpuArchitecture::Arm64 => "arm64", CpuArchitecture::Other => "other" }
    }
    pub fn bitness(self) -> Option<u32> {
        match self { CpuArchitecture::X86 => Some(32), CpuArchitecture::X64 => Some(64), _ => None }
    }
    pub fn from_elf_machine(machine: u16) -> Self {
        match machine {
            3 => CpuArchitecture::X86,
            62 => CpuArchitecture::X64,
            40 => CpuArchitecture::Arm,
            183 => CpuArchitecture::Arm64,
            _ => CpuArchitecture::Other,
        }
    }
    pub fn from_pe_machine(machine: u16) -> Self {
        match machine {
            0x014c => CpuArchitecture::X86,
            0x8664 => CpuArchitecture::X64,
            0x01c0 | 0x01c2 | 0x01c4 => CpuArchitecture::Arm,
            0xaa64 => CpuArchitecture::Arm64,
            _ => CpuArchitecture::Other,
        }
    }
}

#[derive(Debug)]
struct DisResult {
    format: String,
    arch: CpuArchitecture,
    bitness: u32,
    image_base: u64,
    entry: u64,
    file_offset: Option<usize>,
    code: Vec<u8>,
    note: Option<String>,
}

fn unsupported_architecture(kind: &str, detail: &str, arch: CpuArchitecture) -> String {
    format!("UnsupportedArchitecture: {} {} ({}) cannot be decoded by iced-x86; x86/x64 only", kind, detail, arch.as_str())
}

fn locate(bytes: &[u8]) -> Result<DisResult, String> {
    match Object::parse(bytes).map_err(|e| e.to_string())? {
        Object::PE(pe) => {
            let machine = pe.header.coff_header.machine;
            let arch = CpuArchitecture::from_pe_machine(machine);
            let Some(bitness) = arch.bitness() else {
                return Err(unsupported_architecture("PE", &format!("machine=0x{:04x}", machine), arch));
            };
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
                        let off = raw_off + delta;
                        if off < bytes.len() {
                            file_offset = Some(off);
                            avail = raw_size.saturating_sub(delta);
                        }
                    }
                    break;
                }
            }
            let code = file_offset.map(|o| bytes[o..(o + avail.min(4096)).min(bytes.len())].to_vec()).unwrap_or_default();
            Ok(DisResult {
                format: "pe".into(), arch, bitness, image_base, entry, file_offset, code,
                note: if file_offset.is_none() { Some("entry RVA not mapped to a raw section".into()) } else { None },
            })
        }
        Object::Elf(elf) => {
            let machine = elf.header.e_machine;
            let arch = CpuArchitecture::from_elf_machine(machine);
            let Some(bitness) = arch.bitness() else {
                return Err(unsupported_architecture("ELF", &format!("e_machine={}", machine), arch));
            };
            let entry = elf.entry;
            let mut file_offset = None;
            let mut avail = 0usize;
            // Prefer PT_LOAD program headers: stripped ELF files often have no section headers.
            for ph in &elf.program_headers {
                if ph.p_type == PT_LOAD && ph.p_filesz > 0 {
                    let end = ph.p_vaddr.saturating_add(ph.p_filesz);
                    if entry >= ph.p_vaddr && entry < end {
                        let delta = (entry - ph.p_vaddr) as usize;
                        let off = (ph.p_offset as usize).saturating_add(delta);
                        if off < bytes.len() {
                            file_offset = Some(off);
                            avail = (ph.p_filesz as usize).saturating_sub(delta);
                        }
                        break;
                    }
                }
            }
            // Fallback for synthetic/object files without program headers.
            if file_offset.is_none() {
                for sh in &elf.section_headers {
                    if sh.sh_size > 0 {
                        let end = sh.sh_addr.saturating_add(sh.sh_size);
                        if entry >= sh.sh_addr && entry < end {
                            let delta = (entry - sh.sh_addr) as usize;
                            let off = (sh.sh_offset as usize).saturating_add(delta);
                            if off < bytes.len() {
                                file_offset = Some(off);
                                avail = (sh.sh_size as usize).saturating_sub(delta);
                            }
                            break;
                        }
                    }
                }
            }
            let code = file_offset.map(|o| bytes[o..(o + avail.min(4096)).min(bytes.len())].to_vec()).unwrap_or_default();
            Ok(DisResult {
                format: "elf".into(), arch, bitness, image_base: 0, entry, file_offset, code,
                note: if file_offset.is_none() { Some("entry virtual address not mapped to PT_LOAD or a raw section".into()) } else { None },
            })
        }
        other => Err(format!("unsupported object for static-disasm: {:?}", std::mem::discriminant(&other))),
    }
}

fn decode_x86(arch: CpuArchitecture, code: &[u8], start_va: u64, max_insns: usize) -> Result<(Vec<serde_json::Value>, Option<String>), String> {
    let bitness = match arch {
        CpuArchitecture::X86 => 32u32,
        CpuArchitecture::X64 => 64u32,
        other => return Err(format!("UnsupportedArchitecture: no decoder dispatch for {}", other.as_str())),
    };
    let mut decoder = Decoder::with_ip(bitness, code, start_va, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut text = String::new();
    let mut instructions: Vec<serde_json::Value> = Vec::new();
    let mut stop_note: Option<String> = None;
    while decoder.can_decode() && instructions.len() < max_insns {
        let instr = decoder.decode();
        if instr.is_invalid() {
            stop_note = Some(format!("stopped at invalid instruction after {} insns", instructions.len()));
            break;
        }
        let ip = instr.ip();
        let len = instr.len();
        let rel = ip.wrapping_sub(start_va) as usize;
        let raw = if rel + len <= code.len() { hex::encode(&code[rel..rel + len]) } else { String::new() };
        text.clear();
        formatter.format(&instr, &mut text);
        instructions.push(json!({"address": format!("0x{:x}", ip), "bytes": raw, "length": len, "text": text.clone()}));
    }
    Ok((instructions, stop_note))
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
    if !res.code.is_empty() {
        let start_va = res.image_base.wrapping_add(res.entry);
        match decode_x86(res.arch, &res.code, start_va, max_insns) {
            Ok((insns, stop)) => { instructions = insns; if stop.is_some() { decode_note = stop; } }
            Err(e) => { decode_note = Some(e); }
        }
    } else if decode_note.is_none() {
        decode_note = Some("no decodable code bytes at entry".into());
    }
    let mut limitations: Vec<String> = Vec::new();
    if let Some(n) = decode_note { if !n.is_empty() { limitations.push(n); } }
    limitations.push("Only the entry-point code window is disassembled in this MVP; full function recovery is not claimed.".to_string());
    limitations.push("Disassembly is derived output, not original source.".to_string());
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
            "arch": res.arch.as_str(),
            "bitness": res.bitness,
            "imageBase": format!("0x{:x}", res.image_base),
            "entry": format!("0x{:x}", res.entry),
            "entryFileOffset": res.file_offset.map(|o| format!("0x{:x}", o)),
            "codeBytesAtEntry": res.code.len()
        },
        "instructions": instructions,
        "limitations": limitations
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

    #[test]
    fn architecture_enum_dispatch_is_explicit() {
        assert_eq!(CpuArchitecture::from_elf_machine(3), CpuArchitecture::X86);
        assert_eq!(CpuArchitecture::from_elf_machine(62), CpuArchitecture::X64);
        assert_eq!(CpuArchitecture::from_elf_machine(40), CpuArchitecture::Arm);
        assert_eq!(CpuArchitecture::from_elf_machine(183), CpuArchitecture::Arm64);
        assert_eq!(CpuArchitecture::from_pe_machine(0x014c), CpuArchitecture::X86);
        assert_eq!(CpuArchitecture::from_pe_machine(0x8664), CpuArchitecture::X64);
        assert_eq!(CpuArchitecture::from_pe_machine(0x01c4), CpuArchitecture::Arm);
        assert_eq!(CpuArchitecture::from_pe_machine(0xaa64), CpuArchitecture::Arm64);
        assert_eq!(CpuArchitecture::X86.bitness(), Some(32));
        assert_eq!(CpuArchitecture::X64.bitness(), Some(64));
        assert_eq!(CpuArchitecture::Arm.bitness(), None);
        assert_eq!(CpuArchitecture::Arm64.bitness(), None);
        assert!(decode_x86(CpuArchitecture::Arm64, &[0x90], 0x1000, 10).unwrap_err().contains("UnsupportedArchitecture"));
        assert!(decode_x86(CpuArchitecture::Arm, &[0x90], 0x1000, 10).unwrap_err().contains("UnsupportedArchitecture"));
    }

    fn elf64(machine: u16, entry_vaddr: u64) -> Vec<u8> {
        let mut b = vec![0u8; 0x300];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; b[5] = 1; b[6] = 1;
        b[16..18].copy_from_slice(&2u16.to_le_bytes());
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[24..32].copy_from_slice(&entry_vaddr.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes());
        b[40..48].copy_from_slice(&0u64.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b[54..56].copy_from_slice(&56u16.to_le_bytes());
        b[56..58].copy_from_slice(&1u16.to_le_bytes());
        b[58..60].copy_from_slice(&64u16.to_le_bytes());
        b[60..62].copy_from_slice(&0u16.to_le_bytes());
        let ph = 64usize;
        b[ph..ph+4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[ph+4..ph+8].copy_from_slice(&5u32.to_le_bytes());
        b[ph+8..ph+16].copy_from_slice(&0u64.to_le_bytes());
        b[ph+16..ph+24].copy_from_slice(&0x400000u64.to_le_bytes());
        b[ph+24..ph+32].copy_from_slice(&0x400000u64.to_le_bytes());
        b[ph+32..ph+40].copy_from_slice(&0x300u64.to_le_bytes());
        b[ph+40..ph+48].copy_from_slice(&0x300u64.to_le_bytes());
        b[ph+48..ph+56].copy_from_slice(&0x1000u64.to_le_bytes());
        if (0x400000..0x400300).contains(&entry_vaddr) {
            let off = (entry_vaddr - 0x400000) as usize;
            b[off] = 0x90; b[off + 1] = 0xC3;
        }
        b
    }

    fn elf32_arm() -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 1; b[5] = 1; b[6] = 1;
        b[16..18].copy_from_slice(&2u16.to_le_bytes());
        b[18..20].copy_from_slice(&40u16.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[24..28].copy_from_slice(&0x10080u32.to_le_bytes());
        b[28..32].copy_from_slice(&52u32.to_le_bytes());
        b[32..36].copy_from_slice(&0u32.to_le_bytes());
        b[40..42].copy_from_slice(&52u16.to_le_bytes());
        b[42..44].copy_from_slice(&32u16.to_le_bytes());
        b[44..46].copy_from_slice(&1u16.to_le_bytes());
        let ph = 52usize;
        b[ph..ph+4].copy_from_slice(&PT_LOAD.to_le_bytes());
        b[ph+4..ph+8].copy_from_slice(&0u32.to_le_bytes());
        b[ph+8..ph+12].copy_from_slice(&0x10000u32.to_le_bytes());
        b[ph+12..ph+16].copy_from_slice(&0x10000u32.to_le_bytes());
        b[ph+16..ph+20].copy_from_slice(&0x200u32.to_le_bytes());
        b[ph+20..ph+24].copy_from_slice(&0x200u32.to_le_bytes());
        b[ph+24..ph+28].copy_from_slice(&5u32.to_le_bytes());
        b[ph+28..ph+32].copy_from_slice(&0x1000u32.to_le_bytes());
        b[0x80] = 0x90; b[0x81] = 0xC3;
        b
    }

    #[test]
    fn stripped_elf64_entry_uses_pt_load_not_section_headers() {
        let bytes = elf64(62, 0x400080);
        let res = locate(&bytes).expect("x64 stripped ELF should locate entry via PT_LOAD");
        assert_eq!(res.arch, CpuArchitecture::X64);
        assert_eq!(res.bitness, 64);
        assert_eq!(res.entry, 0x400080);
        assert_eq!(res.file_offset, Some(0x80), "entry file offset should come from PT_LOAD when e_shnum=0");
        assert_eq!(res.code[0], 0x90);
        let (insns, _) = decode_x86(res.arch, &res.code, 0x400080, 4).unwrap();
        assert_eq!(insns[0]["address"], "0x400080");
        assert_eq!(insns[0]["text"], "nop");
    }

    #[test]
    fn arm32_and_arm64_elf_return_unsupported_architecture() {
        let arm64 = locate(&elf64(183, 0x400080)).unwrap_err();
        assert!(arm64.contains("UnsupportedArchitecture") && arm64.contains("arm64"), "{}", arm64);
        let arm = locate(&elf32_arm()).unwrap_err();
        assert!(arm.contains("UnsupportedArchitecture") && arm.contains("arm"), "{}", arm);
    }

    fn minimal_pe(machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[0] = b'M'; b[1] = b'Z';
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        b[0x86..0x88].copy_from_slice(&0u16.to_le_bytes());
        b[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        b[0x96..0x98].copy_from_slice(&0x0022u16.to_le_bytes());
        b[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        b
    }

    #[test]
    fn non_x86_pe_is_rejected_before_decoder() {
        let pe = minimal_pe(0xaa64);
        let err = locate(&pe).unwrap_err();
        assert!(err.contains("UnsupportedArchitecture") && err.contains("PE"), "{}", err);
    }
}

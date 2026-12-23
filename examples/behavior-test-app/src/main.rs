use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn ledger_path(dir: &Path) -> PathBuf { dir.join("ledger.txt") }

fn load_ledger(dir: &Path) -> Vec<(String, i64)> {
    let Ok(text) = fs::read_to_string(ledger_path(dir)) else { return Vec::new(); };
    let mut out: Vec<(String, i64)> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() { continue; }
        if let Some((k, v)) = line.split_once('=') {
            if let Ok(n) = v.parse::<i64>() { out.push((k.to_string(), n)); }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn save_ledger(dir: &Path, entries: &[(String, i64)]) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut text = String::new();
    for (k, v) in entries { text.push_str(&format!("{}={}\n", k, v)); }
    fs::write(ledger_path(dir), text).map_err(|e| e.to_string())
}

fn valid_key(k: &str) -> bool {
    !k.is_empty() && k.len() <= 32 && k.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn parse_i64(s: &str) -> Option<i64> {
    s.parse::<i64>().ok().filter(|v| (-9999..=9999).contains(v))
}

fn fail(msg: &str) -> ExitCode { eprintln!("ERR {}", msg); ExitCode::from(2) }

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut work_dir: Option<PathBuf> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--work-dir" {
            if i + 1 >= args.len() { return fail("missing-work-dir"); }
            work_dir = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        rest.push(args[i].clone());
        i += 1;
    }
    let Some(dir) = work_dir else { return fail("missing-work-dir"); };
    let Some(cmd) = rest.first().map(|s| s.as_str()) else { return fail("missing-command"); };
    match cmd {
        "init" => {
            if rest.len() != 1 { return fail("usage init"); }
            if let Err(e) = save_ledger(&dir, &[]) { eprintln!("ERR io {}", e); return ExitCode::from(1); }
            println!("OK init");
            ExitCode::SUCCESS
        }
        "put" => {
            if rest.len() != 3 { return fail("usage put <key> <int>"); }
            let key = &rest[1];
            let Some(val) = parse_i64(&rest[2]) else { return fail(&format!("invalid-integer {}", rest[2])); };
            if !valid_key(key) { return fail(&format!("invalid-key {}", key)); }
            let mut entries = load_ledger(&dir);
            if let Some(e) = entries.iter_mut().find(|(k, _)| k == key) { e.1 = val; } else { entries.push((key.clone(), val)); }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            if let Err(e) = save_ledger(&dir, &entries) { eprintln!("ERR io {}", e); return ExitCode::from(1); }
            println!("OK put {} {}", key, val);
            ExitCode::SUCCESS
        }
        "add" => {
            if rest.len() != 3 { return fail("usage add <key> <int>"); }
            let key = &rest[1];
            let Some(delta) = parse_i64(&rest[2]) else { return fail(&format!("invalid-integer {}", rest[2])); };
            if !valid_key(key) { return fail(&format!("invalid-key {}", key)); }
            let mut entries = load_ledger(&dir);
            let old = entries.iter().find(|(k, _)| k == key).map(|(_, v)| *v).unwrap_or(0);
            let newv = old + delta;
            if let Some(e) = entries.iter_mut().find(|(k, _)| k == key) { e.1 = newv; } else { entries.push((key.clone(), newv)); }
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            if let Err(e) = save_ledger(&dir, &entries) { eprintln!("ERR io {}", e); return ExitCode::from(1); }
            println!("OK add {} {} {}", key, old, newv);
            ExitCode::SUCCESS
        }
        "get" => {
            if rest.len() != 2 { return fail("usage get <key>"); }
            let key = &rest[1];
            if !valid_key(key) { return fail(&format!("invalid-key {}", key)); }
            let entries = load_ledger(&dir);
            if let Some((_, v)) = entries.iter().find(|(k, _)| k == key) { println!("VALUE {} {}", key, v); } else { println!("MISSING {}", key); }
            ExitCode::SUCCESS
        }
        "del" => {
            if rest.len() != 2 { return fail("usage del <key>"); }
            let key = &rest[1];
            if !valid_key(key) { return fail(&format!("invalid-key {}", key)); }
            let mut entries = load_ledger(&dir);
            let before = entries.len();
            entries.retain(|(k, _)| k != key);
            let removed = if entries.len() != before { 1 } else { 0 };
            if removed == 1 {
                if let Err(e) = save_ledger(&dir, &entries) { eprintln!("ERR io {}", e); return ExitCode::from(1); }
            }
            println!("OK del {} {}", key, removed);
            ExitCode::SUCCESS
        }
        "sum" => {
            if rest.len() != 1 { return fail("usage sum"); }
            let total: i64 = load_ledger(&dir).iter().map(|(_, v)| *v).sum();
            println!("SUM {}", total);
            ExitCode::SUCCESS
        }
        "dump" => {
            if rest.len() != 1 { return fail("usage dump"); }
            let entries = load_ledger(&dir);
            if entries.is_empty() { println!("EMPTY"); } else { for (k, v) in entries { println!("{}={}", k, v); } }
            ExitCode::SUCCESS
        }
        other => fail(&format!("unknown-command {}", other)),
    }
}

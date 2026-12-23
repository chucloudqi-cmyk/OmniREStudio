#[cfg(windows)]
#[path = "winops.rs"]
mod winops;
#[cfg(windows)]
#[path = "uia.rs"]
mod uia;
#[cfg(windows)]
#[path = "desktop_capture.rs"]
mod desktop_capture;
pub mod runtime_server;
pub mod render_probe;
#[cfg(windows)]
pub mod render_capture_guest;
pub mod ws7_hash;
pub mod qpc_guest;
pub mod runtime_wire;
pub mod serial_com2;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const GUEST_PROTOCOL_VERSION: u32 = 1;
pub const READY_EVENT: &str = "guest-agent-ready";
pub const MAX_VALUE_BYTES: usize = 16_384;
/// Maximum accepted JSON frame size (request or response line) on the guest serial protocol.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GuestRequest {
    pub id: u64,
    pub op: String,
    #[serde(default)]
    pub args: serde_json::Value,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GuestResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(default)]
    pub data: serde_json::Value,
    #[serde(default)]
    pub error: Option<String>,
}

impl GuestResponse {
    pub fn ok(id: u64, data: serde_json::Value) -> Self { Self { id, ok: true, data, error: None } }
    pub fn err(id: u64, message: impl Into<String>) -> Self { Self { id, ok: false, data: serde_json::Value::Null, error: Some(message.into()) } }
}

pub fn ready_line() -> String {
    serde_json::json!({"event": READY_EVENT, "protocol": GUEST_PROTOCOL_VERSION, "os": std::env::consts::OS, "arch": std::env::consts::ARCH}).to_string()
}

fn read_trim(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

#[cfg(unix)]
fn uname_info() -> (Option<String>, Option<String>) {
    #[repr(C)]
    struct UtsName { sysname: [u8; 65], nodename: [u8; 65], release: [u8; 65], version: [u8; 65], machine: [u8; 65], domainname: [u8; 65] }
    extern "C" { fn uname(buf: *mut UtsName) -> i32; }
    let mut u = UtsName { sysname: [0; 65], nodename: [0; 65], release: [0; 65], version: [0; 65], machine: [0; 65], domainname: [0; 65] };
    let ok = unsafe { uname(&mut u as *mut UtsName) == 0 };
    if !ok { return (None, None); }
    let take = |b: &[u8; 65]| { let end = b.iter().position(|&x| x == 0).unwrap_or(65); String::from_utf8_lossy(&b[..end]).to_string() };
    (Some(take(&u.release)), Some(take(&u.nodename)))
}
#[cfg(not(unix))]
fn uname_info() -> (Option<String>, Option<String>) { (None, None) }

fn mem_total_kb() -> Option<u64> {
    let txt = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in txt.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

pub fn handle_request(req: &GuestRequest, kv: &mut BTreeMap<String, String>) -> GuestResponse {
    #[cfg(windows)]
    if let Some(res) = winops::dispatch(&req.op, &req.args) {
        return match res { Ok(v) => GuestResponse::ok(req.id, v), Err(e) => GuestResponse::err(req.id, e) };
    }
    match req.op.as_str() {
        "ping" => GuestResponse::ok(req.id, serde_json::json!({"pong": true, "protocol": GUEST_PROTOCOL_VERSION})),
        "cap_list" => { let mut ops = vec!["ping", "sysinfo", "cap_list", "kv_set", "kv_get", "echo"]; #[cfg(windows)] ops.extend_from_slice(&["proc_list", "module_list", "window_list", "screen_capture", "uia_dump_tree", "uia_invoke", "dxgi_desktop_capture"]); GuestResponse::ok(req.id, serde_json::json!({"ops": ops})) },
        "sysinfo" => GuestResponse::ok(req.id, serde_json::json!({
            "os": std::env::consts::OS, "arch": std::env::consts::ARCH, "pid": std::process::id(),
            "kernel": read_trim("/proc/sys/kernel/osrelease").or_else(|| uname_info().0), "hostname": read_trim("/proc/sys/kernel/hostname").or_else(|| uname_info().1),
            "memTotalKb": mem_total_kb(), "protocol": GUEST_PROTOCOL_VERSION, "network": "none"
        })),
        "echo" => {
            let text = req.args.get("text").and_then(|v| v.as_str()).unwrap_or("");
            GuestResponse::ok(req.id, serde_json::json!({"text": text.chars().take(4096).collect::<String>()}))
        }
        "kv_set" => {
            let key = req.args.get("key").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let value = req.args.get("value").and_then(|v| v.as_str()).unwrap_or("").to_string();
            if key.is_empty() || key.len() > 128 { return GuestResponse::err(req.id, "invalid key (1..128 bytes)"); }
            if value.len() > MAX_VALUE_BYTES { return GuestResponse::err(req.id, "value too large"); }
            kv.insert(key.clone(), value);
            GuestResponse::ok(req.id, serde_json::json!({"stored": true, "key": key, "entries": kv.len()}))
        }
        "kv_get" => {
            let key = req.args.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let value = kv.get(key).cloned();
            GuestResponse::ok(req.id, serde_json::json!({"key": key, "value": value, "present": value.is_some()}))
        }
        other => GuestResponse::err(req.id, format!("UNSUPPORTED_OP: {}", other)),
    }
}

enum BoundedLine {
    Eof,
    Line,
    TooLarge,
}

/// Read one newline-delimited frame while never retaining more than `max_bytes` in `out`.
/// On overflow the accumulated buffer is cleared and the remainder of the oversized line is
/// discarded up to the next newline so the next frame starts clean.
fn read_bounded_line<R: std::io::BufRead>(reader: &mut R, out: &mut Vec<u8>, max_bytes: usize) -> std::io::Result<BoundedLine> {
    out.clear();
    let mut total = 0usize;
    let mut oversized = false;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if oversized { return Ok(BoundedLine::TooLarge); }
            return Ok(if total == 0 { BoundedLine::Eof } else { BoundedLine::Line });
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.map(|i| i + 1).unwrap_or(available.len());
        total = total.saturating_add(take);
        if !oversized {
            if out.len().saturating_add(take) > max_bytes {
                oversized = true;
                out.clear();
            } else {
                out.extend_from_slice(&available[..take]);
            }
        }
        reader.consume(take);
        if newline.is_some() {
            return Ok(if oversized { BoundedLine::TooLarge } else { BoundedLine::Line });
        }
    }
}

pub fn run_agent<R: std::io::BufRead, W: std::io::Write>(mut reader: R, mut writer: W) -> std::io::Result<()> {
    let mut kv: BTreeMap<String, String> = BTreeMap::new();
    writer.write_all(ready_line().as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let response = match read_bounded_line(&mut reader, &mut buf, MAX_FRAME_BYTES)? {
            BoundedLine::Eof => break,
            BoundedLine::TooLarge => Some(GuestResponse::err(0, format!("FRAME_TOO_LARGE: exceeds MAX_FRAME_BYTES ({})", MAX_FRAME_BYTES))),
            BoundedLine::Line => {
                let text = String::from_utf8_lossy(&buf);
                let trimmed = text.trim();
                if trimmed.is_empty() { None } else {
                    Some(match serde_json::from_str::<GuestRequest>(trimmed) {
                        Ok(req) => handle_request(&req, &mut kv),
                        Err(e) => GuestResponse::err(0, format!("BAD_REQUEST: {}", e)),
                    })
                }
            }
        };
        if let Some(resp) = response {
            let out = serde_json::to_string(&resp).unwrap_or_else(|_| "{\"id\":0,\"ok\":false,\"error\":\"serialize failed\"}".into());
            writer.write_all(out.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
        buf.clear();
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn agent_kv_and_ping_roundtrip() {
        let mut kv = BTreeMap::new();
        let r = handle_request(&GuestRequest { id: 7, op: "kv_set".into(), args: serde_json::json!({"key":"a","value":"b"}) }, &mut kv);
        assert!(r.ok);
        let g = handle_request(&GuestRequest { id: 8, op: "kv_get".into(), args: serde_json::json!({"key":"a"}) }, &mut kv);
        assert_eq!(g.data["value"], "b");
        let p = handle_request(&GuestRequest { id: 9, op: "ping".into(), args: serde_json::json!({}) }, &mut kv);
        assert_eq!(p.data["pong"], true);
        let bad = handle_request(&GuestRequest { id: 10, op: "exec".into(), args: serde_json::json!({}) }, &mut kv);
        assert!(!bad.ok);
    }

    #[test]
    fn run_agent_emits_ready_and_handles_request() {
        let input = "{\"id\":1,\"op\":\"ping\"}\n";
        let mut out: Vec<u8> = Vec::new();
        run_agent(Cursor::new(input.as_bytes()), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(READY_EVENT));
        assert!(text.contains(r#""pong":true"#));
    }

    #[test]
    fn bounded_reader_rejects_oversize_and_recovers_at_next_line() {
        let input = b"0123456789ABC\nok\n";
        let mut cursor = Cursor::new(&input[..]);
        let mut buf = Vec::new();
        match read_bounded_line(&mut cursor, &mut buf, 10).unwrap() {
            BoundedLine::TooLarge => assert!(buf.is_empty(), "oversized frame must leave buffer empty"),
            _ => panic!("expected TooLarge"),
        }
        match read_bounded_line(&mut cursor, &mut buf, 10).unwrap() {
            BoundedLine::Line => { assert_eq!(&buf, b"ok\n"); }
            _ => panic!("expected recovered next line"),
        }
        assert!(matches!(read_bounded_line(&mut cursor, &mut buf, 10).unwrap(), BoundedLine::Eof));
    }

    #[test]
    fn run_agent_rejects_frame_larger_than_max_and_keeps_serving() {
        let mut input = vec![b'a'; MAX_FRAME_BYTES + 32];
        input.push(b'\n');
        input.extend_from_slice(b"{\"id\":1,\"op\":\"ping\"}\n");
        let mut out: Vec<u8> = Vec::new();
        run_agent(Cursor::new(input), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("FRAME_TOO_LARGE"), "missing rejection response");
        assert!(text.contains(r#""pong":true"#), "agent did not recover for following frame");
    }
}

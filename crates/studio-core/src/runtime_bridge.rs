//! Host-side WS8 runtime transport client (v3.0 M1).
//!
//! Speaks the framed `studio_guest::runtime_wire` protocol over a QEMU chardev TCP endpoint
//! (virtio-serial primary or COM2 fallback). Request/response correlation, event buffering,
//! bounded read/write timeouts and fail-closed cleanup are implemented here.

use crate::guest_runner::{GuestSession, RuntimeChannelMode};
use crate::sample_disk::create_sample_fat_disk_with_extras;
use crate::util::{now_iso, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use studio_guest::runtime_server::PARTIAL_FRAME_IDLE_TIMEOUT;
use studio_guest::runtime_wire::{
    encode_runtime_message, FrameDecoder, RuntimeMessage, RuntimeMessageKind,
    RUNTIME_MAX_FRAME_BYTES, RUNTIME_WIRE_VERSION, MAX_RUNTIME_TIMEOUT_MS,
};

/// Split a string into UTF-8-boundary-safe chunks no larger than `max_bytes` (unless a single
/// code point exceeds it, in which case that code point is emitted whole).
fn split_utf8_chunks(input: &str, max_bytes: usize) -> Vec<&str> {
    let max_bytes = max_bytes.max(1);
    let mut out = Vec::new();
    let mut start = 0usize;
    let len = input.len();
    while start < len {
        let mut end = (start + max_bytes).min(len);
        while end > start && !input.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            end = start + input[start..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
        }
        out.push(&input[start..end]);
        start = end;
    }
    out
}

pub struct RuntimeClient {
    stream: Option<TcpStream>,
    decoder: FrameDecoder,
    next_request_id: u64,
    events: Vec<RuntimeMessage>,
    closed_reason: Option<String>,
    /// Optional host->guest write pacing for the emulated COM2 UART. QEMU's 16550 FIFO can drop
    /// bytes when a large TCP burst is pushed without hardware/software flow control.
    write_pacing: Option<(usize, Duration)>,
}

impl RuntimeClient {
    pub fn connect(addr: impl ToSocketAddrs, connect_timeout: Duration) -> Result<Self, String> {
        let mut last_err: Option<String> = None;
        let mut stream: Option<TcpStream> = None;
        let addrs = addr.to_socket_addrs().map_err(|e| format!("resolve runtime endpoint: {}", e))?;
        for sock in addrs {
            match TcpStream::connect_timeout(&sock, connect_timeout) {
                Ok(s) => { stream = Some(s); break; }
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        let stream = stream.ok_or_else(|| format!("connect runtime endpoint: {}", last_err.unwrap_or_else(|| "no address".into())))?;
        let _ = stream.set_nodelay(true);
        Ok(Self::from_stream(stream))
    }

    pub fn from_stream(stream: TcpStream) -> Self {
        Self {
            stream: Some(stream),
            decoder: FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES),
            next_request_id: 1,
            events: Vec::new(),
            closed_reason: None,
            write_pacing: None,
        }
    }

    /// Pace host-to-guest writes in small chunks. Used for the COM2 fallback where flow control is
    /// disabled and QEMU's emulated 16550 FIFO can overrun on a single large TCP write burst.
    pub fn set_write_pacing(&mut self, chunk_bytes: usize, inter_chunk_delay: Duration) {
        if chunk_bytes == 0 {
            self.write_pacing = None;
        } else {
            self.write_pacing = Some((chunk_bytes, inter_chunk_delay));
        }
    }

    pub fn is_closed(&self) -> bool { self.stream.is_none() }
    pub fn closed_reason(&self) -> Option<&str> { self.closed_reason.as_deref() }
    pub fn pending_events(&self) -> &[RuntimeMessage] { &self.events }
    pub fn take_events(&mut self) -> Vec<RuntimeMessage> { std::mem::take(&mut self.events) }

    pub fn close(&mut self, reason: impl Into<String>) {
        self.stream.take();
        self.decoder.reset();
        self.closed_reason = Some(reason.into());
    }

    fn fail(&mut self, message: impl Into<String>) -> String {
        let message = message.into();
        self.close(message.clone());
        message
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        if self.next_request_id == 0 { self.next_request_id = 1; }
        id
    }

    fn write_message(&mut self, message: &RuntimeMessage) -> Result<(), String> {
        let wire = encode_runtime_message(message, RUNTIME_MAX_FRAME_BYTES).map_err(|e| e.to_string())?;
        let Some(stream) = self.stream.as_mut() else {
            return Err(format!("runtime connection closed: {}", self.closed_reason.as_deref().unwrap_or("closed")));
        };
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let write_result = if let Some((chunk_bytes, delay)) = self.write_pacing {
            let mut result: std::io::Result<()> = Ok(());
            for (index, part) in wire.chunks(chunk_bytes).enumerate() {
                if let Err(e) = stream.write_all(part) {
                    result = Err(e);
                    break;
                }
                // Only sleep between chunks, and only when more frame bytes remain.
                if (index + 1).saturating_mul(chunk_bytes) < wire.len() && !delay.is_zero() {
                    std::thread::sleep(delay);
                }
            }
            result.and_then(|_| stream.flush())
        } else {
            stream.write_all(&wire).and_then(|_| stream.flush())
        };
        if let Err(e) = write_result {
            return Err(self.fail(format!("runtime write error: {}", e)));
        }
        Ok(())
    }

    pub fn request(&mut self, method: &str, payload: Option<Value>, timeout: Duration) -> Result<RuntimeMessage, String> {
        if method.trim().is_empty() { return Err("runtime method must not be empty".into()); }
        if timeout.is_zero() { return Err("runtime timeout must be > 0".into()); }
        let timeout_ms = timeout.as_millis().clamp(1, MAX_RUNTIME_TIMEOUT_MS as u128) as u64;
        let id = self.next_id();
        let message = RuntimeMessage::request(id, method, Some(timeout_ms), payload);
        self.write_message(&message)?;
        self.wait_for_response(id, method, timeout)
    }

    /// Transfer a string through the application-level chunked echo protocol
    /// (`runtime.echo.begin/chunk/finish/read`). Every chunk is acknowledged by a small response
    /// before the next is sent, providing backpressure for the flow-control-disabled COM2 path.
    pub fn echo_chunked(&mut self, blob: &str, expected_sha256: &str, timeout_per_rpc: Duration) -> Result<String, String> {
        let transfer_id = format!("echo-{}-{}", std::process::id(), self.next_request_id);
        let begin = self.request(
            "runtime.echo.begin",
            Some(serde_json::json!({
                "transferId": transfer_id,
                "totalBytes": blob.len(),
                "sha256": expected_sha256,
            })),
            timeout_per_rpc,
        )?;
        let chunk_bytes = begin
            .payload
            .as_ref()
            .and_then(|p| p.get("chunkBytes"))
            .and_then(|v| v.as_u64())
            .unwrap_or(2048)
            .clamp(256, 2048) as usize;
        let chunks = split_utf8_chunks(blob, chunk_bytes);
        let mut received = 0usize;
        for (seq, part) in chunks.iter().enumerate() {
            let response = self.request(
                "runtime.echo.chunk",
                Some(serde_json::json!({"transferId": transfer_id, "seq": seq, "data": part})),
                timeout_per_rpc,
            )?;
            received += part.len();
            let acknowledged = response
                .payload
                .as_ref()
                .and_then(|p| p.get("receivedBytes"))
                .and_then(|v| v.as_u64())
                .unwrap_or(u64::MAX);
            if acknowledged != received as u64 {
                return Err(self.fail(format!(
                    "chunked echo ack mismatch at seq {}: got {} expected {} bytes",
                    seq, acknowledged, received
                )));
            }
        }
        let finish = self.request(
            "runtime.echo.finish",
            Some(serde_json::json!({"transferId": transfer_id, "sha256": expected_sha256})),
            timeout_per_rpc,
        )?;
        if finish.payload.as_ref().and_then(|p| p.get("accepted")).and_then(|v| v.as_bool()) != Some(true) {
            return Err(self.fail(format!("chunked echo finish rejected: {:?}", finish.payload)));
        }
        let mut out = String::with_capacity(blob.len());
        let mut offset = 0usize;
        let mut iterations = 0usize;
        loop {
            iterations += 1;
            if iterations > chunks.len() + 4 {
                return Err(self.fail("chunked echo read loop exceeded bound".to_string()));
            }
            let response = self.request(
                "runtime.echo.read",
                Some(serde_json::json!({
                    "transferId": transfer_id,
                    "offset": offset,
                    "maxBytes": chunk_bytes,
                })),
                timeout_per_rpc,
            )?;
            let (data, done) = {
                let p = response.payload.as_ref().ok_or_else(|| "chunked echo read missing payload".to_string())?;
                let data = p.get("data").and_then(|v| v.as_str()).ok_or_else(|| "chunked echo read missing data".to_string())?;
                let done = p.get("done").and_then(|v| v.as_bool()).unwrap_or(false);
                if data.is_empty() && !done {
                    return Err(self.fail("chunked echo read returned empty data before done".to_string()));
                }
                (data.to_string(), done)
            };
            out.push_str(&data);
            offset += data.len();
            if offset > blob.len() {
                return Err(self.fail(format!("chunked echo read overflow: {} > {}", offset, blob.len())));
            }
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn heartbeat(&mut self, timeout: Duration) -> Result<(), String> {
        if timeout.is_zero() { return Err("runtime timeout must be > 0".into()); }
        let id = self.next_id();
        let message = RuntimeMessage::heartbeat(id);
        self.write_message(&message)?;
        self.wait_for_response(id, "heartbeat", timeout).map(|_| ())
    }

    pub fn shutdown(&mut self, timeout: Duration) -> Result<(), String> {
        let _ = self.request("runtime.shutdown", None, timeout)?;
        self.close("client requested shutdown");
        Ok(())
    }

    fn wait_for_response(&mut self, id: u64, label: &str, timeout: Duration) -> Result<RuntimeMessage, String> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.stream.is_none() {
                return Err(format!("runtime connection closed: {}", self.closed_reason.as_deref().unwrap_or("closed")));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let msg = format!("runtime request '{}' timed out after {} ms", label, timeout.as_millis());
                return Err(self.fail(msg));
            }
            let step = remaining.min(Duration::from_millis(100));
            let read_result: Result<Option<Vec<RuntimeMessage>>, String> = {
                let Some(stream) = self.stream.as_mut() else { unreachable!() };
                let _ = stream.set_read_timeout(Some(step));
                let mut buf = [0u8; 8192];
                match stream.read(&mut buf) {
                    Ok(0) => Err(match self.decoder.finish() {
                        Ok(()) => "runtime peer closed connection".to_string(),
                        Err(e) => format!("runtime peer closed mid-frame: {}", e),
                    }),
                    Ok(n) => match self.decoder.push(&buf[..n]) {
                        Ok(frames) => Ok(Some(frames)),
                        Err(e) => Err(format!("runtime wire error: {}", e)),
                    },
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Ok(None),
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::UnexpectedEof)
                        || matches!(e.raw_os_error(), Some(10053) | Some(10054)) => {
                        Err(match self.decoder.finish() {
                            Ok(()) => format!("runtime peer closed connection: {}", e),
                            Err(trunc) => format!("runtime peer closed mid-frame: {}", trunc),
                        })
                    }
                    Err(e) => Err(format!("runtime read error: {}", e)),
                }
            };
            match read_result {
                Ok(None) => continue,
                Err(e) => return Err(self.fail(e)),
                Ok(Some(frames)) => {
                    for message in frames {
                        if message.request_id == id && matches!(message.kind, RuntimeMessageKind::Response | RuntimeMessageKind::Error) {
                            if message.kind == RuntimeMessageKind::Error {
                                let detail = message.payload.as_ref()
                                    .and_then(|p| p.get("message"))
                                    .and_then(|v| v.as_str())
                                    .map(|s| s.to_string())
                                    .unwrap_or_else(|| message.payload.as_ref().map(|p| p.to_string()).unwrap_or_else(|| "runtime error".into()));
                                return Err(format!("runtime error: {}", detail));
                            }
                            return Ok(message);
                        }
                        self.events.push(message);
                    }
                }
            }
        }
    }
}

/// Verify the host/guest wire protocol revision matches before using a runtime connection.
pub fn runtime_protocol_version() -> u32 { RUNTIME_WIRE_VERSION }

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeSelftestReport {
    pub schema_version: u32,
    pub transport: String,
    pub status: String,
    pub guest_image_sha256: String,
    pub agent_exe_sha256: String,
    pub runtime_port: u16,
    pub boot_ready: bool,
    pub hello_protocol_version: u32,
    pub ping_ok: bool,
    pub echo_bytes: usize,
    pub echo_mode: String,
    pub echo_ok: bool,
    pub echo_duration_ms: u64,
    pub heartbeat_ok: bool,
    pub shutdown_ok: bool,
    pub fresh_snapshot: bool,
    pub snapshot_mode: String,
    pub runtime_agent_pid: Option<u32>,
    pub token_persisted: bool,
    pub payload_disk_entries: Vec<String>,
    pub residual_qemu_processes: usize,
    pub residual_frida_processes: usize,
    pub duration_ms: u64,
    pub events: Vec<String>,
    pub limitations: Vec<String>,
    pub finished_at: String,
}

fn guest_processes(session: &mut GuestSession) -> Vec<(u32, String)> {
    let Ok(pl) = session.request("proc_list", serde_json::json!({"limit": 500})) else { return Vec::new(); };
    pl.get("processes")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|p| {
                    let pid = p.get("pid").and_then(|v| v.as_u64())? as u32;
                    let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    Some((pid, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn guest_agent_pids(session: &mut GuestSession) -> Vec<u32> {
    guest_processes(session)
        .into_iter()
        .filter(|(_, name)| name.to_lowercase().contains("omni-guest-agent"))
        .map(|(pid, _)| pid)
        .collect()
}

/// Host-side Tasklist lookup used only for leak checks in live acceptance runs.
fn host_pids_matching(needle: &str) -> Vec<u32> {
    #[cfg(windows)]
    {
        let Ok(out) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() else { return Vec::new(); };
        let needle = needle.to_lowercase();
        let text = String::from_utf8_lossy(&out.stdout);
        let mut pids = Vec::new();
        for line in text.lines() {
            let mut cols = line.split("\",\"");
            let name = cols.next().unwrap_or("").trim_matches('"').to_lowercase();
            let pid = cols.next().unwrap_or("").trim_matches('"').trim().to_string();
            if name.contains(&needle) {
                if let Ok(v) = pid.parse::<u32>() { pids.push(v); }
            }
        }
        pids
    }
    #[cfg(not(windows))]
    {
        let _ = needle;
        Vec::new()
    }
}

fn host_pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let Ok(out) = Command::new("tasklist").args(["/FI", &format!("PID eq {}", pid), "/FO", "CSV", "/NH"]).output() else { return false; };
        String::from_utf8_lossy(&out.stdout).lines().any(|line| {
            line.split(',').nth(1).map(|s| s.trim().trim_matches('"') == pid.to_string()).unwrap_or(false)
        })
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        false
    }
}

fn residual_process_counts() -> (usize, usize) {
    (
        host_pids_matching("qemu-system-x86_64").len(),
        host_pids_matching("frida-server").len(),
    )
}

fn launch_runtime_agent(session: &mut GuestSession, command: &str, baseline_agent_pids: &[u32]) -> Result<u32, String> {
    session.qmp_type_command(command).map_err(|e| format!("type runtime agent launch command '{}': {}", command, e))?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut found_pid: Option<u32> = None;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(500));
        if let Some(pid) = guest_agent_pids(session).into_iter().find(|pid| !baseline_agent_pids.contains(pid)) {
            found_pid = Some(pid);
            break;
        }
    }
    let pid = found_pid.ok_or_else(|| format!("runtime agent process did not appear after launch: {}", command))?;
    // Confirm the process did not exit immediately (e.g. virtio-serial device/driver unavailable).
    std::thread::sleep(Duration::from_millis(1000));
    if !guest_agent_pids(session).contains(&pid) {
        return Err(format!("runtime agent pid {} exited shortly after launch (device/driver unavailable or startup failure)", pid));
    }
    Ok(pid)
}

fn accept_runtime_client(session: &GuestSession, timeout: Duration) -> Result<RuntimeClient, String> {
    let stream = session.accept_runtime_connection(timeout)?;
    let mut client = RuntimeClient::from_stream(stream);
    // Conservative COM2 fallback pacing (~51 KB/s): enough to keep the 16550 FIFO/driver from
    // dropping bytes during a large write while preserving observed guest UART throughput.
    client.set_write_pacing(512, Duration::from_millis(10));
    Ok(client)
}

fn runtime_launch_command(mode: RuntimeChannelMode) -> &'static str {
    match mode {
        RuntimeChannelMode::Com2 => "d:\\omni-guest-agent.exe --runtime-server",
        RuntimeChannelMode::VirtioSerial => "d:\\omni-guest-agent.exe --runtime-server --virtio",
    }
}

fn transport_label(mode: RuntimeChannelMode) -> &'static str {
    match mode {
        RuntimeChannelMode::Com2 => "com2-fallback",
        RuntimeChannelMode::VirtioSerial => "virtio-serial",
    }
}

/// End-to-end M1 live selftest: boot the Windows guest with a runtime chardev, deliver the new
/// `omni-guest-agent.exe` on the disposable payload disk, launch it in `--runtime-server` mode on
/// COM2 fallback or virtio-serial primary, then exercise hello/ping/echo/heartbeat/shutdown through
/// `RuntimeClient`. No SLIRP/hostfwd network device is attached. Each invocation uses QEMU
/// `-snapshot` (fresh base image) and a disposable disk containing only the agent binary.
#[allow(clippy::too_many_arguments)]
pub fn run_guest_runtime_selftest(
    image: &Path,
    agent_exe: &Path,
    mode: RuntimeChannelMode,
    work_dir: &Path,
    accel: &str,
    memory_mb: u64,
    boot_timeout: Duration,
    echo_bytes: usize,
) -> Result<RuntimeSelftestReport, String> {
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    if !agent_exe.is_file() { return Err(format!("runtime guest agent binary not found: {}", agent_exe.display())); }
    if echo_bytes > 4 * 1024 * 1024 { return Err("echo_bytes must be <= 4 MiB".to_string()); }
    fs::create_dir_all(work_dir).map_err(|e| format!("create work dir: {}", e))?;
    let started = Instant::now();
    let qemu_log = work_dir.join("qemu-runtime-selftest.log");
    let report_path = work_dir.join("runtime-selftest-report.json");
    let disk_path = work_dir.join("runtime-agent-disk.img");
    let empty_payload = work_dir.join("runtime-agent-empty-payload");
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(&empty_payload);
    fs::create_dir_all(&empty_payload).map_err(|e| format!("create empty payload dir: {}", e))?;
    let image_sha = sha256_hex(&fs::read(image).map_err(|e| format!("read guest image: {}", e))?);
    let agent_sha = sha256_hex(&fs::read(agent_exe).map_err(|e| format!("read guest agent: {}", e))?);
    let payload_disk_entries = vec!["OMNI-GUEST-AGENT.EXE".to_string()];
    let token_persisted = payload_disk_entries.iter().any(|e| {
        let l = e.to_lowercase();
        l.contains("token") || l.contains("frida.cmd") || l.contains("frida-server")
    });
    let mut events: Vec<String> = Vec::new();
    events.push(format!("selftest start: transport={} image_sha256={} agent_sha256={}", transport_label(mode), image_sha, agent_sha));
    events.push(format!("fresh snapshot requested (QEMU -snapshot); payload disk entries={:?}; token/frida launch file present={}", payload_disk_entries, token_persisted));
    let disk_result = create_sample_fat_disk_with_extras(
        &empty_payload,
        &[(agent_exe.to_path_buf(), "omni-guest-agent.exe".to_string())],
        &[],
        &disk_path,
    );
    if let Err(e) = disk_result {
        let _ = fs::remove_dir_all(&empty_payload);
        return Err(format!("build runtime agent payload disk: {}", e));
    }
    let result = (|| -> Result<RuntimeSelftestReport, String> {
        let mut session = GuestSession::start_image_with_runtime_channel(
            image, &disk_path, mode, &qemu_log, accel, memory_mb, boot_timeout,
        )?;
        let runtime_port = session.runtime_port.ok_or_else(|| "runtime chardev port was not assigned".to_string())?;
        events.push(format!("guest agent ready (COM1); runtime chardev port={} transport={}", runtime_port, transport_label(mode)));
        session.ping().map_err(|e| format!("COM1 guest agent ping before runtime launch: {}", e))?;
        let baseline_pids = guest_agent_pids(&mut session);
        let launch_cmd = runtime_launch_command(mode);
        let runtime_agent_pid = launch_runtime_agent(&mut session, launch_cmd, &baseline_pids)
            .map_err(|e| format!("launch runtime agent on {}: {}", transport_label(mode), e))?;
        events.push(format!("runtime agent running pid={} (baseline agent pids={:?}, launch='{}')", runtime_agent_pid, baseline_pids, launch_cmd));
        // Give the agent a moment to open the device after process creation.
        std::thread::sleep(Duration::from_millis(500));
        let mut client = accept_runtime_client(&session, Duration::from_secs(10))?;
        events.push(format!("accepted QEMU runtime chardev connection on 127.0.0.1:{}", runtime_port));
        let hello = client.request("runtime.hello", None, Duration::from_secs(15))?;
        let hello_payload = hello.payload.clone().unwrap_or(Value::Null);
        let hello_protocol_version = hello_payload.get("protocolVersion").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        if hello_protocol_version != RUNTIME_WIRE_VERSION {
            return Err(format!("runtime hello protocol mismatch: got {} expected {}", hello_protocol_version, RUNTIME_WIRE_VERSION));
        }
        events.push(format!("runtime.hello ok: protocolVersion={} server={}", hello_protocol_version, hello_payload["server"]));
        let ping = client.request("runtime.ping", Some(serde_json::json!({"selftest": true, "transport": transport_label(mode)})), Duration::from_secs(10))?;
        let ping_ok = ping.payload.as_ref().and_then(|p| p.get("echo")).and_then(|e| e.get("selftest")).and_then(|v| v.as_bool()) == Some(true);
        if !ping_ok { return Err(format!("runtime.ping echo mismatch: {:?}", ping.payload)); }
        events.push("runtime.ping ok".to_string());
        let unit = "OMNIRE-RUNTIME-ECHO-";
        let mut blob = String::with_capacity(echo_bytes);
        while blob.len() < echo_bytes { blob.push_str(unit); }
        blob.truncate(echo_bytes);
        let blob_sha = sha256_hex(blob.as_bytes());
        let use_chunked = mode == RuntimeChannelMode::Com2 && echo_bytes > 4096;
        let echo_mode = if use_chunked { "chunked-ack".to_string() } else { "single-frame".to_string() };
        let echo_t0 = Instant::now();
        let returned = if use_chunked {
            client.echo_chunked(&blob, &blob_sha, Duration::from_secs(20))?
        } else {
            let echo = client.request("runtime.echo", Some(serde_json::json!({"blob": blob, "sha256": blob_sha})), Duration::from_secs(90))?;
            echo.payload.as_ref().and_then(|p| p.get("blob")).and_then(|v| v.as_str()).unwrap_or("").to_string()
        };
        let echo_duration_ms = echo_t0.elapsed().as_millis() as u64;
        let echo_ok = returned.len() == echo_bytes && sha256_hex(returned.as_bytes()) == blob_sha;
        if !echo_ok { return Err(format!("runtime.echo mismatch: returned {} bytes expected {} (mode {})", returned.len(), echo_bytes, echo_mode)); }
        events.push(format!("runtime.echo ok ({}): {} bytes in {} ms", echo_mode, echo_bytes, echo_duration_ms));
        client.heartbeat(Duration::from_secs(10))?;
        events.push("heartbeat ok".to_string());
        client.shutdown(Duration::from_secs(10))?;
        events.push("runtime.shutdown ok; closing session".to_string());
        drop(client);
        drop(session);
        let _ = fs::remove_file(&disk_path);
        let _ = fs::remove_dir_all(&empty_payload);
        std::thread::sleep(Duration::from_millis(700));
        let (residual_qemu_processes, residual_frida_processes) = residual_process_counts();
        events.push(format!("post-run residual processes: qemu-system-x86_64={} frida-server={}", residual_qemu_processes, residual_frida_processes));
        let status = if residual_qemu_processes == 0 && residual_frida_processes == 0 { "confirmed" } else { "failed_residual_processes" };
        let duration_ms = started.elapsed().as_millis() as u64;
        let mut limitations = vec![
            "Runtime server currently exposes hello/ping/echo/heartbeat/shutdown only; Frida tunnel/spawn/attach is not yet wired over this channel".to_string(),
        ];
        match mode {
            RuntimeChannelMode::Com2 => {
                limitations.push("COM2 fallback uses synchronous bounded I/O (100 ms read timeout); overlapped I/O + CancelIoEx hardening remains follow-up".to_string());
                limitations.push("COM2 16550 throughput measured live is low relative to virtio-serial; large frame transfers should use the primary virtio-serial path once guest driver is provisioned".to_string());
            }
            RuntimeChannelMode::VirtioSerial => {
                limitations.push("virtio-serial requires the guest vioserial driver and Windows device path \\\\.\\Global\\omni-runtime".to_string());
            }
        }
        let report = RuntimeSelftestReport {
            schema_version: 2,
            transport: transport_label(mode).to_string(),
            status: status.to_string(),
            guest_image_sha256: image_sha.clone(),
            agent_exe_sha256: agent_sha.clone(),
            runtime_port,
            boot_ready: true,
            hello_protocol_version,
            ping_ok,
            echo_bytes,
            echo_mode: echo_mode.clone(),
            echo_ok,
            echo_duration_ms,
            heartbeat_ok: true,
            shutdown_ok: true,
            fresh_snapshot: true,
            snapshot_mode: "qemu -snapshot (disposable copy; base image unchanged)".to_string(),
            runtime_agent_pid: Some(runtime_agent_pid),
            token_persisted,
            payload_disk_entries: payload_disk_entries.clone(),
            residual_qemu_processes,
            residual_frida_processes,
            duration_ms,
            events: events.clone(),
            limitations,
            finished_at: now_iso(),
        };
        fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default()).map_err(|e| format!("write selftest report: {}", e))?;
        if status != "confirmed" {
            return Err(format!("selftest failed: residual qemu={} frida={}", residual_qemu_processes, residual_frida_processes));
        }
        Ok(report)
    })();
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(&empty_payload);
    result
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeFaultCaseResult {
    pub name: String,
    pub status: String,
    pub detail: String,
    pub duration_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeFaultMatrixReport {
    pub schema_version: u32,
    pub transport: String,
    pub status: String,
    pub fresh_snapshot: bool,
    pub token_persisted: bool,
    pub payload_disk_entries: Vec<String>,
    pub cases: Vec<RuntimeFaultCaseResult>,
    pub residual_qemu_processes: usize,
    pub residual_frida_processes: usize,
    pub duration_ms: u64,
    pub events: Vec<String>,
    pub limitations: Vec<String>,
    pub finished_at: String,
}

fn record_fault_case<F>(cases: &mut Vec<RuntimeFaultCaseResult>, name: &str, f: F) -> bool
where
    F: FnOnce() -> Result<String, String>,
{
    let started = Instant::now();
    let result = f();
    let duration_ms = started.elapsed().as_millis() as u64;
    match result {
        Ok(detail) => {
            cases.push(RuntimeFaultCaseResult { name: name.to_string(), status: "passed".to_string(), detail, duration_ms });
            true
        }
        Err(detail) => {
            cases.push(RuntimeFaultCaseResult { name: name.to_string(), status: "failed".to_string(), detail, duration_ms });
            false
        }
    }
}

/// Live COM2 fault-injection matrix. Boots one fresh-snapshot guest, launches the runtime agent on
/// COM2, then exercises continuous reuse, disconnect/reconnect, stale half-frame reset, 16 MiB
/// oversized-frame rejection, client timeout/cancel recovery, guest-agent kill + relaunch and an
/// external QEMU termination. Residual host processes are checked after cleanup.
#[allow(clippy::too_many_arguments)]
pub fn run_guest_runtime_fault_matrix(
    image: &Path,
    agent_exe: &Path,
    work_dir: &Path,
    accel: &str,
    memory_mb: u64,
    boot_timeout: Duration,
) -> Result<RuntimeFaultMatrixReport, String> {
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    if !agent_exe.is_file() { return Err(format!("runtime guest agent binary not found: {}", agent_exe.display())); }
    fs::create_dir_all(work_dir).map_err(|e| format!("create work dir: {}", e))?;
    let started = Instant::now();
    let qemu_log = work_dir.join("qemu-runtime-faults.log");
    let report_path = work_dir.join("runtime-fault-matrix-report.json");
    let disk_path = work_dir.join("runtime-faults-disk.img");
    let empty_payload = work_dir.join("runtime-faults-empty-payload");
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(&empty_payload);
    fs::create_dir_all(&empty_payload).map_err(|e| format!("create empty payload dir: {}", e))?;
    let payload_disk_entries = vec!["OMNI-GUEST-AGENT.EXE".to_string()];
    let token_persisted = payload_disk_entries.iter().any(|e| {
        let l = e.to_lowercase();
        l.contains("token") || l.contains("frida.cmd") || l.contains("frida-server")
    });
    let disk_result = create_sample_fat_disk_with_extras(
        &empty_payload,
        &[(agent_exe.to_path_buf(), "omni-guest-agent.exe".to_string())],
        &[],
        &disk_path,
    );
    if let Err(e) = disk_result {
        let _ = fs::remove_dir_all(&empty_payload);
        return Err(format!("build runtime agent payload disk: {}", e));
    }
    let launch_cmd = runtime_launch_command(RuntimeChannelMode::Com2);
    let mut events: Vec<String> = Vec::new();
    events.push("fault matrix start: transport=com2 fresh-snapshot; payload disk only contains omni-guest-agent.exe".to_string());
    let mut cases: Vec<RuntimeFaultCaseResult> = Vec::new();
    let setup_result = (|| -> Result<(GuestSession, u32, Vec<u32>), String> {
        let mut session = GuestSession::start_image_with_runtime_channel(
            image, &disk_path, RuntimeChannelMode::Com2, &qemu_log, accel, memory_mb, boot_timeout,
        )?;
        let runtime_port = session.runtime_port.ok_or_else(|| "runtime chardev port was not assigned".to_string())?;
        session.ping().map_err(|e| format!("COM1 guest agent ping before runtime launch: {}", e))?;
        events.push(format!("guest boot ready; host runtime chardev listener 127.0.0.1:{}", runtime_port));
        let baseline_pids = guest_agent_pids(&mut session);
        let runtime_pid = launch_runtime_agent(&mut session, launch_cmd, &baseline_pids)
            .map_err(|e| format!("initial runtime agent launch on COM2: {}", e))?;
        events.push(format!("initial runtime agent pid={} (COM1 baseline pids={:?})", runtime_pid, baseline_pids));
        Ok((session, runtime_pid, baseline_pids))
    })();
    let (mut session, mut runtime_pid, mut baseline_pids) = match setup_result {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&disk_path);
            let _ = fs::remove_dir_all(&empty_payload);
            return Err(e);
        }
    };
    events.push(format!("fault matrix runtime agent pid={}", runtime_pid));

    // 1. Continuous session reuse: many sequential RPCs on one connection, then abrupt host close.
    let _ = record_fault_case(&mut cases, "continuous_session_reuse", || {
        let mut max_ms = 0u128;
        let mut client = accept_runtime_client(&session, Duration::from_secs(10))?;
        let hello = client.request("runtime.hello", None, Duration::from_secs(8))?;
        if hello.payload.as_ref().and_then(|p| p.get("protocolVersion")).and_then(|v| v.as_u64()) != Some(RUNTIME_WIRE_VERSION as u64) {
            return Err(format!("hello protocol mismatch: {:?}", hello.payload));
        }
        for i in 0..24u32 {
            let t0 = Instant::now();
            if i % 4 == 0 {
                let blob = "reuse-payload-".repeat(128);
                let resp = client.request("runtime.echo", Some(serde_json::json!({"blob": blob, "seq": i})), Duration::from_secs(10))?;
                if resp.payload.as_ref().and_then(|p| p.get("seq")).and_then(|v| v.as_u64()) != Some(i as u64) {
                    return Err(format!("echo response seq mismatch at {}", i));
                }
            } else {
                let resp = client.request("runtime.ping", Some(serde_json::json!({"seq": i})), Duration::from_secs(8))?;
                if resp.payload.as_ref().and_then(|p| p.get("echo")).and_then(|e| e.get("seq")).and_then(|v| v.as_u64()) != Some(i as u64) {
                    return Err(format!("ping echo seq mismatch at {}", i));
                }
            }
            max_ms = max_ms.max(t0.elapsed().as_millis());
        }
        drop(client);
        Ok(format!("24 sequential hello/ping/echo requests on one connection; max latency {} ms; abrupt host close without runtime.shutdown", max_ms))
    });

    // 1b. Chunked echo integrity + ACK backpressure over COM2 (64 KiB).
    let _ = record_fault_case(&mut cases, "chunked_echo_64k_integrity", || {
        std::thread::sleep(Duration::from_millis(700));
        let mut c = accept_runtime_client(&session, Duration::from_secs(8))?;
        c.request("runtime.hello", None, Duration::from_secs(8))?;
        let mut blob = String::with_capacity(65_536);
        while blob.len() < 65_536 { blob.push_str("OMNIRE-CHUNKED-ECHO-"); }
        blob.truncate(65_536);
        let sha = sha256_hex(blob.as_bytes());
        let t0 = Instant::now();
        let returned = c.echo_chunked(&blob, &sha, Duration::from_secs(20))?;
        let ms = t0.elapsed().as_millis() as u64;
        if returned.len() != blob.len() || sha256_hex(returned.as_bytes()) != sha {
            return Err(format!("chunked echo integrity mismatch: returned {} bytes", returned.len()));
        }
        drop(c);
        Ok(format!("64 KiB chunked echo (per-chunk ACK backpressure) integrity sha256 matched in {} ms", ms))
    });

    // 2. Disconnect/reconnect without graceful shutdown.
    let _ = record_fault_case(&mut cases, "disconnect_reconnect_without_shutdown", || {
        std::thread::sleep(Duration::from_millis(800));
        let mut c = accept_runtime_client(&session, Duration::from_secs(8))?;
        c.request("runtime.hello", None, Duration::from_secs(8))?;
        let pong = c.request("runtime.ping", Some(serde_json::json!({"reconnected": true})), Duration::from_secs(8))?;
        if pong.payload.as_ref().and_then(|p| p.get("echo")).and_then(|e| e.get("reconnected")).and_then(|v| v.as_bool()) != Some(true) {
            return Err("ping echo mismatch after reconnect".to_string());
        }
        drop(c);
        std::thread::sleep(Duration::from_millis(400));
        if !guest_agent_pids(&mut session).contains(&runtime_pid) {
            return Err(format!("runtime agent pid {} died during disconnect/reconnect", runtime_pid));
        }
        Ok("fresh host chardev connection after abrupt close: hello + ping OK; runtime agent alive".to_string())
    });

    // 3. Half frame then host disconnect; guest idle-reset must let the next connection start clean.
    let _ = record_fault_case(&mut cases, "half_frame_timeout_reconnect", || {
        {
            std::thread::sleep(Duration::from_millis(700));
            let mut raw = session.accept_runtime_connection(Duration::from_secs(8))?;
            raw.set_write_timeout(Some(Duration::from_secs(5))).map_err(|e| e.to_string())?;
            let mut partial = 200u32.to_be_bytes().to_vec();
            partial.extend_from_slice(b"{\"protocolVersion\":");
            raw.write_all(&partial).map_err(|e| format!("write partial frame: {}", e))?;
            raw.flush().map_err(|e| e.to_string())?;
            let _ = raw.shutdown(Shutdown::Both);
        }
        std::thread::sleep(PARTIAL_FRAME_IDLE_TIMEOUT + Duration::from_millis(1000));
        let mut c = accept_runtime_client(&session, Duration::from_secs(8))?;
        let hello = c.request("runtime.hello", None, Duration::from_secs(10))?;
        if hello.payload.as_ref().and_then(|p| p.get("protocolVersion")).and_then(|v| v.as_u64()) != Some(RUNTIME_WIRE_VERSION as u64) {
            return Err(format!("hello after half-frame mismatch: {:?}", hello.payload));
        }
        let ping = c.request("runtime.ping", Some(serde_json::json!({"afterHalfFrame": true})), Duration::from_secs(8))?;
        if ping.payload.as_ref().and_then(|p| p.get("echo")).and_then(|e| e.get("afterHalfFrame")).and_then(|v| v.as_bool()) != Some(true) {
            return Err("ping after half-frame mismatch".to_string());
        }
        drop(c);
        if !guest_agent_pids(&mut session).contains(&runtime_pid) {
            return Err("runtime agent died after half-frame reset".to_string());
        }
        Ok(format!("partial frame (8 bytes of declared 200) dropped by host; after {} ms idle reset a new session hello/ping succeeded", PARTIAL_FRAME_IDLE_TIMEOUT.as_millis() + 900))
    });

    // 4. Oversized 16 MiB+ frame header must be rejected from the 4-byte prefix alone and close session.
    let _ = record_fault_case(&mut cases, "oversized_16mib_frame_rejected", || {
        let oversized = (RUNTIME_MAX_FRAME_BYTES as u32) + 1;
        std::thread::sleep(Duration::from_millis(700));
        let mut raw = session.accept_runtime_connection(Duration::from_secs(8))?;
        raw.write_all(&oversized.to_be_bytes()).map_err(|e| format!("write oversized length prefix: {}", e))?;
        raw.flush().map_err(|e| e.to_string())?;
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut exited = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(400));
            if !guest_agent_pids(&mut session).contains(&runtime_pid) { exited = true; break; }
        }
        let _ = raw.shutdown(Shutdown::Both);
        drop(raw);
        if !exited {
            return Err(format!("runtime agent pid {} survived oversized length prefix {} (> MAX_FRAME_BYTES={})", runtime_pid, oversized, RUNTIME_MAX_FRAME_BYTES));
        }
        std::thread::sleep(Duration::from_millis(500));
        baseline_pids = guest_agent_pids(&mut session);
        runtime_pid = launch_runtime_agent(&mut session, launch_cmd, &baseline_pids)
            .map_err(|e| format!("relaunch runtime agent after oversized-frame close: {}", e))?;
        std::thread::sleep(Duration::from_millis(1400));
        let mut c = accept_runtime_client(&session, Duration::from_secs(8))?;
        c.request("runtime.hello", None, Duration::from_secs(10))?;
        c.request("runtime.ping", Some(serde_json::json!({"afterOversize": true})), Duration::from_secs(8))?;
        drop(c);
        Ok(format!("length prefix {} rejected from 4 header bytes alone (MAX_FRAME_BYTES={}); agent exited; relaunched pid {} and hello/ping succeeded", oversized, RUNTIME_MAX_FRAME_BYTES, runtime_pid))
    });

    // 5. Host timeout/cancel: 1 ms client timeout closes the host side; guest must recover.
    let _ = record_fault_case(&mut cases, "timeout_cancel_and_reconnect", || {
        std::thread::sleep(Duration::from_millis(700));
        let mut c = accept_runtime_client(&session, Duration::from_secs(8))?;
        c.request("runtime.hello", None, Duration::from_secs(8))?;
        let blob = "timeout-cancel-payload-".repeat(512);
        let t0 = Instant::now();
        let err = c.request("runtime.echo", Some(serde_json::json!({"blob": blob})), Duration::from_millis(1)).expect_err("request must time out");
        let elapsed = t0.elapsed();
        if !err.contains("timed out") {
            return Err(format!("expected timeout error, got: {}", err));
        }
        if elapsed > Duration::from_secs(3) {
            return Err(format!("timeout cleanup took too long: {:?}", elapsed));
        }
        if !c.is_closed() {
            return Err("RuntimeClient was not closed after timeout".to_string());
        }
        drop(c);
        std::thread::sleep(Duration::from_millis(2200));
        let mut relaunched = false;
        if !guest_agent_pids(&mut session).contains(&runtime_pid) {
            baseline_pids = guest_agent_pids(&mut session);
            runtime_pid = launch_runtime_agent(&mut session, launch_cmd, &baseline_pids)
                .map_err(|e| format!("relaunch runtime agent after timeout test: {}", e))?;
            std::thread::sleep(Duration::from_millis(1200));
            relaunched = true;
        }
        let mut c2 = accept_runtime_client(&session, Duration::from_secs(8))?;
        c2.request("runtime.hello", None, Duration::from_secs(10))?;
        let ping = c2.request("runtime.ping", Some(serde_json::json!({"afterCancel": true})), Duration::from_secs(8))?;
        if ping.payload.as_ref().and_then(|p| p.get("echo")).and_then(|e| e.get("afterCancel")).and_then(|v| v.as_bool()) != Some(true) {
            return Err("ping after timeout/cancel mismatch".to_string());
        }
        drop(c2);
        Ok(format!("1 ms timeout observed in {} ms; host client closed; new session hello/ping succeeded (guest_relaunched={})", elapsed.as_millis(), relaunched))
    });

    // 6. Kill the guest runtime agent from inside the guest, verify bounded host failure + relaunch.
    let _ = record_fault_case(&mut cases, "guest_agent_killed_and_relaunched", || {
        std::thread::sleep(Duration::from_millis(700));
        let mut live_client = accept_runtime_client(&session, Duration::from_secs(8))?;
        live_client.request("runtime.hello", None, Duration::from_secs(8))?;
        let killed_pid = runtime_pid;
        let kill_cmd = format!("taskkill /pid {} /f", killed_pid);
        session.qmp_type_command(&kill_cmd).map_err(|e| format!("type taskkill command: {}", e))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut gone = false;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(400));
            if !guest_agent_pids(&mut session).contains(&killed_pid) { gone = true; break; }
        }
        if !gone {
            return Err(format!("guest runtime agent pid {} survived taskkill", killed_pid));
        }
        let t0 = Instant::now();
        let failure_observed = live_client.request("runtime.hello", None, Duration::from_millis(1500)).is_err();
        let fail_ms = t0.elapsed().as_millis();
        if !failure_observed {
            return Err("host runtime request unexpectedly succeeded after guest agent was killed".to_string());
        }
        if fail_ms > 5000 {
            return Err(format!("host took too long to observe guest-agent death: {} ms", fail_ms));
        }
        drop(live_client);
        std::thread::sleep(Duration::from_millis(700));
        baseline_pids = guest_agent_pids(&mut session);
        runtime_pid = launch_runtime_agent(&mut session, launch_cmd, &baseline_pids)
            .map_err(|e| format!("relaunch runtime agent after taskkill: {}", e))?;
        std::thread::sleep(Duration::from_millis(1400));
        let mut c = accept_runtime_client(&session, Duration::from_secs(8))?;
        c.request("runtime.hello", None, Duration::from_secs(10))?;
        c.request("runtime.ping", Some(serde_json::json!({"afterAgentKill": true})), Duration::from_secs(8))?;
        drop(c);
        Ok(format!("killed guest runtime agent pid {}; host failure observed in {} ms; relaunched pid {}; hello/ping succeeded", killed_pid, fail_ms, runtime_pid))
    });

    // 7. External QEMU termination (simulated unexpected exit); host client must notice promptly.
    let _ = record_fault_case(&mut cases, "qemu_unexpected_exit", || {
        let qemu_pid = session.qemu_pid().ok_or_else(|| "QEMU pid unavailable".to_string())?;
        std::thread::sleep(Duration::from_millis(700));
        let mut c = accept_runtime_client(&session, Duration::from_secs(8))?;
        c.request("runtime.hello", None, Duration::from_secs(8))?;
        let out = Command::new("taskkill").args(["/PID", &qemu_pid.to_string(), "/F"]).output().map_err(|e| format!("taskkill QEMU: {}", e))?;
        if !out.status.success() {
            return Err(format!("taskkill QEMU failed: {}", String::from_utf8_lossy(&out.stderr)));
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        while host_pid_alive(qemu_pid) && Instant::now() < deadline { std::thread::sleep(Duration::from_millis(100)); }
        if host_pid_alive(qemu_pid) {
            return Err(format!("QEMU pid {} still alive after taskkill /F", qemu_pid));
        }
        let t0 = Instant::now();
        let err = c.request("runtime.ping", None, Duration::from_secs(3)).expect_err("request must fail after QEMU exit");
        let elapsed = t0.elapsed();
        if elapsed > Duration::from_secs(5) {
            return Err(format!("host client took too long to observe QEMU exit: {:?}", elapsed));
        }
        drop(c);
        Ok(format!("QEMU pid {} terminated externally; host client observed error in {} ms ({})", qemu_pid, elapsed.as_millis(), err))
    });

    drop(session);
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(&empty_payload);
    std::thread::sleep(Duration::from_millis(800));
    let (residual_qemu_processes, residual_frida_processes) = residual_process_counts();
    let residual_ok = residual_qemu_processes == 0 && residual_frida_processes == 0;
    cases.push(RuntimeFaultCaseResult {
        name: "residual_process_cleanup".to_string(),
        status: if residual_ok { "passed".to_string() } else { "failed".to_string() },
        detail: format!("qemu-system-x86_64.exe={}, frida-server.exe={}", residual_qemu_processes, residual_frida_processes),
        duration_ms: 0,
    });
    let all_passed = cases.iter().all(|c| c.status == "passed");
    let status = if all_passed { "confirmed" } else { "failed" };
    let report = RuntimeFaultMatrixReport {
        schema_version: 1,
        transport: "com2-fallback".to_string(),
        status: status.to_string(),
        fresh_snapshot: true,
        token_persisted,
        payload_disk_entries,
        cases,
        residual_qemu_processes,
        residual_frida_processes,
        duration_ms: started.elapsed().as_millis() as u64,
        events,
        limitations: vec![
            "Oversized-frame case sends only the 4-byte length prefix >16 MiB; the server rejects from the prefix and never allocates payload".to_string(),
            "Full 16 MiB payload transfer is not exercised over COM2 due to emulated 16550 throughput; use virtio-serial primary for large payloads".to_string(),
            "COM2 host/guest streams use bounded synchronous I/O in this slice; overlapped CancelIoEx remains follow-up".to_string(),
            "Runtime channel exposes only hello/ping/echo/heartbeat/shutdown; Frida tunnel/spawn/attach is not yet wired".to_string(),
        ],
        finished_at: now_iso(),
    };
    fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default()).map_err(|e| format!("write fault matrix report: {}", e))?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::{SocketAddr, TcpListener, Shutdown};
    use std::thread;
    use studio_guest::runtime_server::serve_runtime_connection;
    use studio_guest::runtime_wire::encode_runtime_message_default;

    fn spawn_valid_server() -> (SocketAddr, thread::JoinHandle<Result<(), studio_guest::runtime_server::RuntimeServerError>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
            serve_runtime_connection(stream)
        });
        (addr, handle)
    }

    fn read_request(stream: &mut TcpStream, decoder: &mut FrameDecoder) -> RuntimeMessage {
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).expect("read request");
            assert!(n > 0, "unexpected client EOF");
            let mut frames = decoder.push(&buf[..n]).expect("decode request");
            if !frames.is_empty() { return frames.remove(0); }
        }
    }

    #[test]
    fn client_roundtrips_hello_ping_echo_heartbeat_unknown_and_shutdown() {
        let (addr, server) = spawn_valid_server();
        let mut client = RuntimeClient::connect(addr, Duration::from_secs(2)).unwrap();
        let hello = client.request("runtime.hello", None, Duration::from_secs(2)).unwrap();
        assert_eq!(hello.payload.unwrap()["protocolVersion"], RUNTIME_WIRE_VERSION);

        let ping = client.request("runtime.ping", Some(json!({"nonce":"n1"})), Duration::from_secs(2)).unwrap();
        assert_eq!(ping.payload.unwrap()["echo"]["nonce"], "n1");

        let blob = "z".repeat(192 * 1024);
        let echo = client.request("runtime.echo", Some(json!({"blob": blob})), Duration::from_secs(3)).unwrap();
        assert_eq!(echo.payload.unwrap()["blob"].as_str().unwrap().len(), 192 * 1024);

        client.heartbeat(Duration::from_secs(2)).unwrap();

        // Unknown method returns a protocol error but must not tear down the connection.
        let err = client.request("does.not.exist", None, Duration::from_secs(2)).unwrap_err();
        assert!(err.contains("UNKNOWN_METHOD"), "{}", err);
        assert!(!client.is_closed());
        client.request("runtime.ping", None, Duration::from_secs(2)).unwrap();

        client.shutdown(Duration::from_secs(2)).unwrap();
        assert!(client.is_closed());
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn half_frame_timeout_closes_client_and_clears_decoder() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut dec = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
            let _request = read_request(&mut stream, &mut dec);
            // Only 2 bytes of the 4-byte length prefix, then stall past the client deadline.
            stream.write_all(&[0u8, 0u8]).unwrap();
            stream.flush().unwrap();
            thread::sleep(Duration::from_millis(450));
        });
        let mut client = RuntimeClient::connect(addr, Duration::from_secs(2)).unwrap();
        let err = client.request("runtime.ping", None, Duration::from_millis(120)).unwrap_err();
        assert!(err.contains("timed out"), "expected timeout, got: {}", err);
        assert!(client.is_closed());
        assert!(client.closed_reason().unwrap().contains("timed out"));
        assert!(client.decoder.is_idle(), "decoder must be cleared on timeout");
        assert!(client.request("runtime.ping", None, Duration::from_millis(50)).is_err());
        server.join().unwrap();
    }

    #[test]
    fn eof_mid_payload_closes_client_with_mid_frame_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut dec = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
            let _request = read_request(&mut stream, &mut dec);
            let mut partial = (128u32).to_be_bytes().to_vec();
            partial.extend_from_slice(b"{\"protocolVersion\":");
            stream.write_all(&partial).unwrap();
            stream.flush().unwrap();
            let _ = stream.shutdown(Shutdown::Both);
        });
        let mut client = RuntimeClient::connect(addr, Duration::from_secs(2)).unwrap();
        let err = client.request("runtime.ping", None, Duration::from_secs(2)).unwrap_err();
        assert!(err.contains("mid-frame") || err.contains("truncated") || err.contains("closed"), "got: {}", err);
        assert!(client.is_closed());
        assert!(client.decoder.is_idle());
        server.join().unwrap();
    }

    #[test]
    fn oversized_frame_and_bad_json_fail_closed_and_new_connection_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            // Connection 1: oversized length prefix after reading the client request.
            let (mut first, _) = listener.accept().unwrap();
            let mut dec1 = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
            let _request1 = read_request(&mut first, &mut dec1);
            let bad_len = (RUNTIME_MAX_FRAME_BYTES as u32) + 1;
            first.write_all(&bad_len.to_be_bytes()).unwrap();
            first.flush().unwrap();
            let _ = first.shutdown(Shutdown::Write);
            drop(first);
            // Connection 2: invalid JSON payload after reading the client request.
            let (mut second, _) = listener.accept().unwrap();
            let mut dec2 = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
            let _request2 = read_request(&mut second, &mut dec2);
            let bad = b"not-json";
            second.write_all(&(bad.len() as u32).to_be_bytes()).unwrap();
            second.write_all(bad).unwrap();
            second.flush().unwrap();
            let _ = second.shutdown(Shutdown::Write);
            drop(second);
            // Connection 3: real runtime server for recovery.
            let (third, _) = listener.accept().unwrap();
            let _ = third.set_read_timeout(Some(Duration::from_secs(4)));
            serve_runtime_connection(third)
        });

        let mut c1 = RuntimeClient::connect(addr, Duration::from_secs(2)).unwrap();
        let e1 = c1.request("runtime.ping", None, Duration::from_secs(1)).unwrap_err();
        assert!(e1.contains("MAX_FRAME_BYTES") || e1.contains("exceeds"), "{}", e1);
        assert!(c1.is_closed());

        let mut c2 = RuntimeClient::connect(addr, Duration::from_secs(2)).unwrap();
        let e2 = c2.request("runtime.ping", None, Duration::from_secs(1)).unwrap_err();
        assert!(e2.contains("invalid JSON"), "{}", e2);
        assert!(c2.is_closed());

        let mut c3 = RuntimeClient::connect(addr, Duration::from_secs(2)).unwrap();
        assert_eq!(c3.request("runtime.ping", None, Duration::from_secs(2)).unwrap().kind, RuntimeMessageKind::Response);
        c3.shutdown(Duration::from_secs(2)).unwrap();
        assert!(server.join().unwrap().is_ok());
    }

    #[test]
    fn unsolicited_events_are_buffered_before_response() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut decoder = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
            let request = read_request(&mut stream, &mut decoder);
            let event = RuntimeMessage::event("sample.event", Some(json!({"seq": 1})));
            let response = RuntimeMessage::response(request.request_id, Some(json!({"ok": true})));
            stream.write_all(&encode_runtime_message_default(&event).unwrap()).unwrap();
            stream.write_all(&encode_runtime_message_default(&response).unwrap()).unwrap();
            stream.flush().unwrap();
        });
        let mut client = RuntimeClient::connect(addr, Duration::from_secs(2)).unwrap();
        let resp = client.request("runtime.ping", None, Duration::from_secs(2)).unwrap();
        assert_eq!(resp.kind, RuntimeMessageKind::Response);
        assert_eq!(client.pending_events().len(), 1);
        assert_eq!(client.pending_events()[0].method.as_deref(), Some("sample.event"));
        let ev = client.take_events();
        assert_eq!(ev[0].payload.as_ref().unwrap()["seq"], 1);
        assert!(client.pending_events().is_empty());
        server.join().unwrap();
    }

    #[test]
    fn utf8_chunk_helper_respects_char_boundaries() {
        let text = "aé中🙂b";
        let chunks = split_utf8_chunks(text, 3);
        assert_eq!(chunks.concat(), text);
        assert!(chunks.iter().all(|c| !c.is_empty()));
        assert!(chunks.iter().all(|c| c.len() <= 4));
        assert_eq!(split_utf8_chunks("", 8).len(), 0);
    }

}

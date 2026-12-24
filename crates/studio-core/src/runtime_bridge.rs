//! Host-side WS8 runtime transport client (v3.0 M1).
//!
//! Speaks the framed `studio_guest::runtime_wire` protocol over a QEMU chardev TCP endpoint
//! (virtio-serial primary or COM2 fallback). Request/response correlation, event buffering,
//! bounded read/write timeouts and fail-closed cleanup are implemented here.

use crate::guest_runner::{GuestSession, RuntimeChannelMode};
use crate::render_capture::{
    correlation_level_name, validate_render_evidence_value, ApiCoverageV3, CaptureTimestampV3,
    CorrelationConfidenceV3, PixelHashEvidenceV3, PresentEventV3, RenderEvidenceV3, RenderFrameV3,
    BACKEND_D2D_TRACE, BACKEND_D3D11_TRACE, COVERAGE_FRAME_ONLY, COVERAGE_PIPELINE_PARTIAL,
};
use crate::sample_disk::create_sample_fat_disk_with_extras;
use crate::util::{now_iso, sha256_hex};
use crate::ws7_evidence::{
    classify_correlation, finalize_qpc_handshake, guest_tick_to_host_ns, host_qpc_now,
    LiveQpcHandshakeEvidence, QpcHandshakeSample, DEFAULT_QPC_DRIFT_MARGIN_NS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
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

    /// Four-timestamp guest/host QPC handshake over the runtime RPC channel.
    /// T1 is captured before sending, T2/T3 are captured by the guest handler around its response,
    /// and T4 is captured immediately after the response is received. The resulting mapping is
    /// finalized with `ws7_evidence::finalize_qpc_handshake`, including stale-epoch rejection probes.
    pub fn qpc_handshake(&mut self, timeout: Duration) -> Result<LiveQpcHandshakeEvidence, String> {
        let (t1_host_ticks, host_freq_hz) = host_qpc_now()?;
        let host_epoch = format!("host-qpc{}", host_freq_hz);
        let response = self.request(
            "runtime.qpc.handshake",
            Some(serde_json::json!({
                "t1HostTicks": t1_host_ticks,
                "hostQpcFreqHz": host_freq_hz,
                "hostQpcEpoch": host_epoch,
            })),
            timeout,
        )?;
        let (t4_host_ticks, host_freq_after) = host_qpc_now()?;
        if host_freq_after != host_freq_hz {
            return Err(format!("host QPC frequency changed during handshake: {} -> {}", host_freq_hz, host_freq_after));
        }
        let p = response.payload.as_ref().ok_or_else(|| "qpc handshake response missing payload".to_string())?;
        let guest_qpc_freq_hz = p.get("guestQpcFreqHz").and_then(|v| v.as_u64()).ok_or_else(|| "qpc handshake missing guestQpcFreqHz".to_string())?;
        let t2_guest_ticks = p.get("t2GuestTicks").and_then(|v| v.as_u64()).ok_or_else(|| "qpc handshake missing t2GuestTicks".to_string())?;
        let t3_guest_ticks = p.get("t3GuestTicks").and_then(|v| v.as_u64()).ok_or_else(|| "qpc handshake missing t3GuestTicks".to_string())?;
        let guest_qpc_epoch = p.get("guestQpcEpoch").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or_else(|| "qpc handshake missing guestQpcEpoch".to_string())?.to_string();
        let guest_boot_id = p.get("guestBootId").and_then(|v| v.as_str()).filter(|s| !s.is_empty()).ok_or_else(|| "qpc handshake missing guestBootId".to_string())?.to_string();
        let sample = QpcHandshakeSample {
            guest_qpc_freq_hz,
            host_qpc_freq_hz: host_freq_hz,
            t1_host_ticks,
            t2_guest_ticks,
            t3_guest_ticks,
            t4_host_ticks,
            guest_qpc_epoch,
            guest_boot_id,
        };
        finalize_qpc_handshake(sample, DEFAULT_QPC_DRIFT_MARGIN_NS)
    }

    /// Run one of the guest-side self-authored render targets (d3d11 | d2d | wgc) over the
    /// runtime RPC channel. The guest process executes the target inside the disposable VM,
    /// collects frame evidence, and returns a compact run summary. Per-frame records are then
    /// fetched with `render_get_frame` from the guest's retained `RenderRunState`.
    pub fn render_run_target(
        &mut self,
        target: &str,
        exe_path: &str,
        frames: u32,
        hold_ms: u64,
        backend_preference: &str,
        timeout: Duration,
    ) -> Result<Value, String> {
        let response = self.request(
            "runtime.render.run_target",
            Some(json!({
                "target": target,
                "exePath": exe_path,
                "frames": frames,
                "holdMs": hold_ms,
                "backendPreference": backend_preference,
            })),
            timeout,
        )?;
        response.payload.ok_or_else(|| format!("runtime.render.run_target({}) response missing payload", target))
    }

    /// Fetch one retained frame record from the most recent guest render run.
    pub fn render_get_frame(&mut self, index: usize, timeout: Duration) -> Result<Value, String> {
        let response = self.request(
            "runtime.render.get_frame",
            Some(json!({ "index": index })),
            timeout,
        )?;
        response.payload.ok_or_else(|| format!("runtime.render.get_frame({}) response missing payload", index))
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qpc_handshake: Option<LiveQpcHandshakeEvidence>,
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
    // Confirm the process did not exit immediately (e.g. serial device/driver unavailable).
    std::thread::sleep(Duration::from_millis(1000));
    if !guest_agent_pids(session).contains(&pid) {
        return Err(format!("runtime agent pid {} exited shortly after launch (device/driver unavailable or startup failure)", pid));
    }
    Ok(pid)
}

/// The VirtIO-serial runtime agent is started elevated by the guest image's pre-provisioned
/// OmniREVirtioRuntime scheduled task (SYSTEM, at startup) when the disposable payload disk
/// contains D:\omni-virtio-agent.exe. The host only waits for that process to appear:
/// this path performs no QMP keyboard typing and no UAC Alt+Y consent injection.
fn wait_for_virtio_task_agent(session: &mut GuestSession, timeout: Duration) -> Result<u32, String> {
    let deadline = Instant::now() + timeout;
    let mut observed_omni: Vec<String> = Vec::new();
    while Instant::now() < deadline {
        let procs = guest_processes(session);
        observed_omni = procs.iter().filter(|(_, n)| n.to_lowercase().contains("omni-")).map(|(_, n)| n.clone()).collect();
        if let Some((pid, _)) = procs.iter().find(|(_, n)| n.to_lowercase().contains("omni-virtio-agent")) {
            let pid = *pid;
            std::thread::sleep(Duration::from_millis(700));
            if guest_processes(session).iter().any(|(p, n)| *p == pid && n.to_lowercase().contains("omni-virtio-agent")) {
                return Ok(pid);
            }
        }
        std::thread::sleep(Duration::from_millis(350));
    }
    Err(format!(
        "pre-provisioned OmniREVirtioRuntime scheduled task did not start {} within {}s (observed omni-* processes: {:?}); ensure the local guest image has the scheduled task and vioser driver",
        RUNTIME_VIRTIO_AGENT_FILE, timeout.as_secs(), observed_omni
    ))
}

/// Host-to-guest write pacing policy by transport. COM2 uses the conservative 16550 UART profile;
/// VirtIO-serial is a packet stream and intentionally uses no artificial pacing.
fn runtime_write_pacing(mode: RuntimeChannelMode) -> Option<(usize, Duration)> {
    match mode {
        RuntimeChannelMode::Com2 => Some((512, Duration::from_millis(10))),
        RuntimeChannelMode::VirtioSerial => None,
    }
}

fn accept_runtime_client_for(session: &GuestSession, timeout: Duration, mode: RuntimeChannelMode) -> Result<RuntimeClient, String> {
    let stream = session.accept_runtime_connection(timeout)?;
    let mut client = RuntimeClient::from_stream(stream);
    if let Some((chunk_bytes, delay)) = runtime_write_pacing(mode) {
        client.set_write_pacing(chunk_bytes, delay);
    }
    Ok(client)
}

fn accept_runtime_client(session: &GuestSession, timeout: Duration) -> Result<RuntimeClient, String> {
    accept_runtime_client_for(session, timeout, RuntimeChannelMode::Com2)
}

const RUNTIME_VIRTIO_AGENT_FILE: &str = "omni-virtio-agent.exe";

fn runtime_launch_command() -> &'static str {
    "d:\\omni-guest-agent.exe --runtime-server"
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
    let virtio_serial = mode == RuntimeChannelMode::VirtioSerial;
    let agent_disk_name = if virtio_serial { RUNTIME_VIRTIO_AGENT_FILE } else { "omni-guest-agent.exe" };
    let payload_disk_entries = vec![if virtio_serial { "OMNI-VIRTIO-AGENT.EXE".to_string() } else { "OMNI-GUEST-AGENT.EXE".to_string() }];
    let token_persisted = payload_disk_entries.iter().any(|e| {
        let l = e.to_lowercase();
        l.contains("token") || l.contains("frida.cmd") || l.contains("frida-server")
    });
    let mut events: Vec<String> = Vec::new();
    events.push(format!("selftest start: transport={} image_sha256={} agent_sha256={}", transport_label(mode), image_sha, agent_sha));
    events.push(format!("fresh snapshot requested (QEMU -snapshot); payload disk entries={:?}; token/frida launch file present={}", payload_disk_entries, token_persisted));
    let disk_result = create_sample_fat_disk_with_extras(
        &empty_payload,
        &[(agent_exe.to_path_buf(), agent_disk_name.to_string())],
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
        let (runtime_agent_pid, launch_note) = if mode == RuntimeChannelMode::VirtioSerial {
            events.push(format!("waiting for pre-provisioned OmniREVirtioRuntime scheduled task to auto-start {} (no QMP keyboard/UAC injection)", RUNTIME_VIRTIO_AGENT_FILE));
            let pid = wait_for_virtio_task_agent(&mut session, Duration::from_secs(30))
                .map_err(|e| format!("wait for scheduled-task runtime agent on {}: {}", transport_label(mode), e))?;
            (pid, "pre-provisioned OmniREVirtioRuntime scheduled task; no QMP keyboard/UAC injection".to_string())
        } else {
            let baseline_pids = guest_agent_pids(&mut session);
            let launch_cmd = runtime_launch_command();
            let pid = launch_runtime_agent(&mut session, launch_cmd, &baseline_pids)
                .map_err(|e| format!("launch runtime agent on {}: {}", transport_label(mode), e))?;
            (pid, format!("baseline agent pids={:?}, launch='{}'", baseline_pids, launch_cmd))
        };
        events.push(format!("runtime agent running pid={} transport={} ({})", runtime_agent_pid, transport_label(mode), launch_note));
        // Give the agent a moment to open the device after process creation.
        std::thread::sleep(Duration::from_millis(500));
        let mut client = accept_runtime_client_for(&session, Duration::from_secs(10), mode)?;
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
        let qpc_handshake = client.qpc_handshake(Duration::from_secs(10))?;
        events.push(format!(
            "runtime.qpc.handshake ok: offset={}ns rtt={}ns skewBound={}ns guestEpoch={} guestBoot={} crossEpochRejected={} mappedT3HostNs={}",
            qpc_handshake.mapping.guest_minus_host_offset_ns,
            qpc_handshake.mapping.round_trip_ns,
            qpc_handshake.mapping.skew_bound_ns,
            qpc_handshake.mapping.guest_qpc_epoch,
            qpc_handshake.mapping.guest_boot_id,
            qpc_handshake.cross_epoch_rejected,
            qpc_handshake.mapped_host_ns_at_t3,
        ));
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
            "Runtime server exposes hello/ping/echo/qpc.handshake/render RPCs/heartbeat/shutdown; Frida tunnel/spawn/attach is not yet wired over this channel".to_string(),
        ];
        match mode {
            RuntimeChannelMode::Com2 => {
                limitations.push("COM2 fallback uses synchronous bounded I/O (100 ms read timeout); overlapped I/O + CancelIoEx hardening remains follow-up".to_string());
                limitations.push("COM2 16550 throughput measured live is low relative to virtio-serial; large frame transfers should use the primary virtio-serial path once guest driver is provisioned".to_string());
            }
            RuntimeChannelMode::VirtioSerial => {
                limitations.push("virtio-serial requires the guest vioserial driver and Windows device path \\\\.\\Global\\omni-runtime".to_string());
                limitations.push("virtio-serial runtime agent is auto-started elevated by the pre-provisioned OmniREVirtioRuntime scheduled task from D:\\omni-virtio-agent.exe; the host performs no QMP keyboard or UAC consent injection for this transport".to_string());
                limitations.push("COM2 write pacing (512 B chunks / 10 ms) is applied only to the COM2 fallback; virtio-serial stream writes are unpaced".to_string());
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
            qpc_handshake: Some(qpc_handshake.clone()),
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
    let launch_cmd = runtime_launch_command();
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
            "Runtime channel exposes hello/ping/echo/qpc.handshake/render RPCs/heartbeat/shutdown; Frida tunnel/spawn/attach is not yet wired".to_string(),
        ],
        finished_at: now_iso(),
    };
    fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default()).map_err(|e| format!("write fault matrix report: {}", e))?;
    Ok(report)
}

// ===========================================================================
// M2 / WS7 render evidence v3 live acceptance (guest runtime path)
// ===========================================================================

#[derive(Clone, Debug)]
pub struct RenderM2TargetExes {
    pub d3d11: PathBuf,
    pub d2d: PathBuf,
    pub wgc: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QpcHandshakeLiveFile {
    pub schema_version: u32,
    pub kind: String,
    pub status: String,
    pub captured_at: String,
    pub guest_image_sha256: String,
    pub agent_exe_sha256: String,
    pub transport: String,
    pub fresh_snapshot: bool,
    pub handshake: LiveQpcHandshakeEvidence,
    pub boundary_notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderM2TargetReport {
    pub target: String,
    pub status: String,
    pub error: Option<String>,
    pub evidence_file: Option<String>,
    pub backend: String,
    pub coverage: String,
    pub requested_backend: String,
    pub fallback_used: bool,
    pub fallback_reason: Option<String>,
    pub capture_backends: Vec<String>,
    pub frames_requested: usize,
    pub frames_received: usize,
    pub frames_aligned: usize,
    pub frame_ids: Vec<String>,
    pub correlation_levels: BTreeMap<String, usize>,
    pub correlation_details: Vec<Value>,
    pub pixel_hashes: Vec<String>,
    pub backend_attempts: Vec<Value>,
    pub validation: String,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderM2AcceptanceReport {
    pub schema_version: u32,
    pub kind: String,
    pub status: String,
    pub runtime_agent_pid: Option<u32>,
    pub guest_image_sha256: String,
    pub agent_exe_sha256: String,
    pub target_exes_sha256: BTreeMap<String, String>,
    pub transport: String,
    pub runtime_port: u16,
    pub fresh_snapshot: bool,
    pub snapshot_mode: String,
    pub payload_disk_entries: Vec<String>,
    pub token_persisted: bool,
    pub qpc_handshake: LiveQpcHandshakeEvidence,
    pub qpc_cross_epoch_rejected: bool,
    pub targets: Vec<RenderM2TargetReport>,
    pub wgc_fallback_probes: Vec<Value>,
    pub wgc_live_backends: Vec<String>,
    pub wgc_fallback_tiers_verified: bool,
    pub total_frames_requested: usize,
    pub total_frames_aligned: usize,
    pub all_targets_aligned: bool,
    pub hello_protocol_version: u32,
    pub hello_capabilities: Vec<String>,
    pub heartbeat_ok: bool,
    pub shutdown_ok: bool,
    pub residual_qemu_processes: usize,
    pub residual_frida_processes: usize,
    pub duration_ms: u64,
    pub events: Vec<String>,
    pub limitations: Vec<String>,
    pub finished_at: String,
}

#[derive(Debug)]
struct BuiltTargetEvidence {
    evidence: RenderEvidenceV3,
    backend: String,
    coverage: String,
    requested_backend: String,
    fallback_used: bool,
    fallback_reason: Option<String>,
    capture_backends: Vec<String>,
    backend_attempts: Vec<Value>,
    frame_ids: Vec<String>,
    correlation_levels: BTreeMap<String, usize>,
    correlation_details: Vec<Value>,
    pixel_hashes: Vec<String>,
    limitations: Vec<String>,
}

const CORRELATION_RULE_V3: &str = "ws7_evidence::classify_correlation: high iff frameIdMatch && pixelPresent && sameQpcEpoch && timeDeltaMs <= skewBoundMs; medium iff frameIdMatch && pixelPresent; partial iff sameQpcEpoch && timeBound; else unavailable";

fn rb_json_u64(v: &Value, key: &str) -> Result<u64, String> {
    v.get(key)
        .and_then(|x| x.as_u64())
        .ok_or_else(|| format!("guest frame missing unsigned integer '{}'", key))
}

fn rb_json_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("guest frame missing non-empty string '{}'", key))
}

/// Schema v3 `qpcMapping` requires an explicit `status` plus the mapping fields.
fn rb_qpc_mapping_value(handshake: &LiveQpcHandshakeEvidence) -> Result<Value, String> {
    let mut mapping = serde_json::to_value(&handshake.mapping)
        .map_err(|e| format!("serialize qpc mapping: {}", e))?;
    if let Some(obj) = mapping.as_object_mut() {
        obj.insert("status".to_string(), json!("synchronized"));
    }
    Ok(mapping)
}

/// Convert one guest-captured frame record into formal Schema v3 evidence. Every frame must have
/// an available canonical pixelHash, a Present event with the same frameId, a synchronized QPC
/// captureTimestamp in the handshake epoch, and a rule-derived correlationConfidence.
fn build_v3_frame(guest: &Value, handshake: &LiveQpcHandshakeEvidence) -> Result<(RenderFrameV3, Value), String> {
    let frame_id = rb_json_str(guest, "frameId")?.to_string();
    let capture_ticks = rb_json_u64(guest, "captureQpcTicks")?;
    let present_ticks = rb_json_u64(guest, "presentQpcTicks")?;
    let guest_qpc_freq = rb_json_u64(guest, "qpcFreqHz")?;
    let guest_epoch = guest
        .get("guestQpcEpoch")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("frame {} missing guestQpcEpoch from guest runtime", frame_id))?;
    if guest_qpc_freq != handshake.mapping.guest_qpc_freq_hz {
        return Err(format!(
            "frame {} guest QPC frequency {} != handshake mapping frequency {}",
            frame_id, guest_qpc_freq, handshake.mapping.guest_qpc_freq_hz
        ));
    }
    if let Some(enriched_freq) = guest.get("guestQpcFreqHz").and_then(|v| v.as_u64()) {
        if enriched_freq != guest_qpc_freq {
            return Err(format!("frame {} guestQpcFreqHz {} != qpcFreqHz {}", frame_id, enriched_freq, guest_qpc_freq));
        }
    }
    if guest_epoch != handshake.mapping.guest_qpc_epoch {
        return Err(format!(
            "QPC_EPOCH_MISMATCH: frame {} epoch '{}' != handshake mapping epoch '{}'",
            frame_id, guest_epoch, handshake.mapping.guest_qpc_epoch
        ));
    }

    let pixel_status = rb_json_str(guest, "pixelStatus")?;
    if pixel_status != "available" {
        return Err(format!(
            "frame {} pixelStatus='{}' (M2 alignment requires available pixels from the guest target)",
            frame_id, pixel_status
        ));
    }
    let pixel_value = guest
        .get("pixelHash")
        .cloned()
        .ok_or_else(|| format!("frame {} missing pixelHash", frame_id))?;
    let pixel_hash: PixelHashEvidenceV3 = serde_json::from_value(pixel_value)
        .map_err(|e| format!("frame {} pixelHash decode: {}", frame_id, e))?;

    let width_u64 = rb_json_u64(guest, "width")?;
    let height_u64 = rb_json_u64(guest, "height")?;
    if width_u64 == 0 || height_u64 == 0 || width_u64 > u32::MAX as u64 || height_u64 > u32::MAX as u64 {
        return Err(format!("frame {} invalid width/height {}x{}", frame_id, width_u64, height_u64));
    }
    let width = width_u64 as u32;
    let height = height_u64 as u32;
    if pixel_hash.width != width || pixel_hash.height != height {
        return Err(format!(
            "frame {} pixelHash dimensions {}x{} != frame {}x{}",
            frame_id, pixel_hash.width, pixel_hash.height, width, height
        ));
    }

    let pipeline_events: Vec<Value> = guest
        .get("pipelineEvents")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if !pipeline_events.is_empty() {
        let present_in_pipeline = pipeline_events
            .iter()
            .find(|e| e.get("event").and_then(|v| v.as_str()) == Some("Present") && e.get("frameId").and_then(|v| v.as_str()) == Some(frame_id.as_str()))
            .ok_or_else(|| format!("frame {} has pipelineEvents but no Present event with matching frameId", frame_id))?;
        if let Some(ticks) = present_in_pipeline.get("guestQpcTicks").and_then(|v| v.as_u64()) {
            if ticks != present_ticks {
                return Err(format!("frame {} pipeline Present tick {} != presentQpcTicks {}", frame_id, ticks, present_ticks));
            }
        }
    }

    let present_event: PresentEventV3 = if let Some(pe) = guest.get("presentEvent") {
        serde_json::from_value(pe.clone()).map_err(|e| format!("frame {} presentEvent decode: {}", frame_id, e))?
    } else {
        let pipeline_present = pipeline_events
            .iter()
            .find(|e| e.get("event").and_then(|v| v.as_str()) == Some("Present") && e.get("frameId").and_then(|v| v.as_str()) == Some(frame_id.as_str()))
            .ok_or_else(|| format!("frame {} has no presentEvent and no matching pipelineEvents Present entry", frame_id))?;
        let ticks = pipeline_present
            .get("guestQpcTicks")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("frame {} pipeline Present event missing guestQpcTicks", frame_id))?;
        PresentEventV3 {
            event: "Present".to_string(),
            frame_id: frame_id.clone(),
            guest_qpc_ticks: ticks,
            presenter: guest.get("presenter").and_then(|v| v.as_str()).map(|s| s.to_string()),
            source: pipeline_present.get("source").and_then(|v| v.as_str()).map(|s| s.to_string()),
        }
    };
    if present_event.event != "Present" {
        return Err(format!("frame {} presentEvent.event must be 'Present', got '{}'", frame_id, present_event.event));
    }
    if present_event.frame_id != frame_id {
        return Err(format!(
            "frameId mismatch: frame '{}' vs Present event frameId '{}'",
            frame_id, present_event.frame_id
        ));
    }
    if present_event.guest_qpc_ticks != present_ticks {
        return Err(format!(
            "frame {} Present guestQpcTicks {} != presentQpcTicks {}",
            frame_id, present_event.guest_qpc_ticks, present_ticks
        ));
    }

    let api_coverage_value = guest
        .get("apiCoverage")
        .cloned()
        .ok_or_else(|| format!("frame {} missing apiCoverage", frame_id))?;
    let api_coverage: ApiCoverageV3 = serde_json::from_value(api_coverage_value)
        .map_err(|e| format!("frame {} apiCoverage decode: {}", frame_id, e))?;

    let delta_ticks = present_ticks.abs_diff(capture_ticks);
    let time_delta_ms = delta_ticks as f64 * 1000.0 / guest_qpc_freq as f64;
    let skew_bound_ns = handshake.mapping.skew_bound_ns;
    let skew_bound_ms = skew_bound_ns as f64 / 1_000_000.0;
    let mapped_host_ns = guest_tick_to_host_ns(&handshake.mapping, guest_epoch, capture_ticks)?;
    let level = correlation_level_name(classify_correlation(true, true, true, time_delta_ms, skew_bound_ms)).to_string();
    let ph_prefix: String = pixel_hash.value.chars().take(12).collect();
    let mut reasons = vec![
        format!("frameId '{}' exactly matches the Present event", frame_id),
        format!("canonical pixelHash {}... present ({}x{}, rowPitch={})", ph_prefix, width, height, pixel_hash.row_pitch),
        format!("guestQpcEpoch '{}' matches the live QPC handshake mapping", guest_epoch),
        format!("|present-capture|={:.6} ms vs skewBound={:.6} ms => {}", time_delta_ms, skew_bound_ms, level),
    ];
    if time_delta_ms > skew_bound_ms {
        reasons.push("timeDeltaMs exceeds skewBoundMs; rule yields medium despite frameId+pixel alignment".to_string());
    }
    let capture_source = guest
        .get("captureSource")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("guest-runtime")
        .to_string();
    let format = pixel_hash.source_format.clone();
    let canonical_bytes = pixel_hash.canonical_bytes;
    let frame = RenderFrameV3 {
        frame_id: frame_id.clone(),
        capture_source,
        capture_timestamp: CaptureTimestampV3 {
            status: "synchronized".to_string(),
            host_qpc_freq_hz: Some(handshake.mapping.host_qpc_freq_hz),
            // Raw host T1 anchor of the four-timestamp mapping that estimates mappedHostNs.
            host_qpc_tick: Some(handshake.sample.t1_host_ticks),
            guest_qpc_freq_hz: Some(guest_qpc_freq),
            guest_qpc_tick: Some(capture_ticks),
            guest_qpc_epoch: Some(guest_epoch.to_string()),
            mapped_host_ns: Some(mapped_host_ns),
            skew_bound_ns: Some(skew_bound_ns),
            guest_minus_host_offset_ns: Some(handshake.mapping.guest_minus_host_offset_ns),
            round_trip_ns: Some(handshake.mapping.round_trip_ns),
            present_guest_qpc_tick: Some(present_ticks),
            time_delta_ms: Some(time_delta_ms),
            reason: None,
        },
        present_event,
        pixel_status: "available".to_string(),
        pixel_hash: Some(pixel_hash.clone()),
        pixel_partial_reason: None,
        correlation_confidence: CorrelationConfidenceV3 {
            level: level.clone(),
            rule: CORRELATION_RULE_V3.to_string(),
            frame_id_match: true,
            pixel_present: true,
            same_qpc_epoch: true,
            time_delta_ms,
            skew_bound_ms,
            reasons,
        },
        api_coverage,
        width,
        height,
        format,
        bytes: Some(canonical_bytes),
        artifact_path: None,
        image_sha256: None,
        draw_calls: Vec::new(),
        pipeline_events,
        shaders: Vec::new(),
        resources: Vec::new(),
        swapchain: None,
    };
    let detail = json!({
        "frameId": frame_id,
        "correlationLevel": level,
        "timeDeltaMs": time_delta_ms,
        "skewBoundMs": skew_bound_ms,
        "captureQpcTicks": capture_ticks,
        "presentQpcTicks": present_ticks,
        "mappedHostNs": mapped_host_ns,
        "pixelHash": pixel_hash.value,
        "captureBackend": guest.get("captureBackend").cloned().unwrap_or(Value::Null),
        "requestedBackend": guest.get("requestedBackend").cloned().unwrap_or(Value::Null),
        "fallbackUsed": guest.get("fallbackUsed").cloned().unwrap_or(json!(false)),
        "fallbackReason": guest.get("fallbackReason").cloned().unwrap_or(Value::Null),
    });
    Ok((frame, detail))
}

fn build_direct_target_evidence(
    target: &str,
    guest_frames: &[Value],
    handshake: &LiveQpcHandshakeEvidence,
) -> Result<BuiltTargetEvidence, String> {
    let (backend, mut limitations) = match target {
        "d3d11" => (
            BACKEND_D3D11_TRACE,
            vec![
                "Self-authored D3D11 target emits its own Clear/Draw/DrawIndexed/DrawInstanced/Present events and reads back the actual swapchain backbuffer; this is self-instrumentation, not a generic external API hook, shader hook or command-list replay.".to_string(),
                "Pipeline coverage is partial: shader bytecode, resource bindings and the full D3D11 API surface are not captured.".to_string(),
            ],
        ),
        "d2d" => (
            BACKEND_D2D_TRACE,
            vec![
                "Self-authored Direct2D target renders into an own ID2D1DCRenderTarget DIB, emits its own BeginDraw/Clear/FillRectangle/EndDraw/Present events, and presents via GDI BitBlt; this is self-instrumentation, not a generic external API hook or DXGI swapchain capture.".to_string(),
                "Pipeline coverage is partial: Direct2D effects/brush/geometry internals and DXGI swapchain state are not captured.".to_string(),
            ],
        ),
        other => return Err(format!("unsupported direct render target '{}'", other)),
    };
    limitations.push("QPC mapping is a four-timestamp NTP-style estimate bounded by skewBoundNs; per-frame correlation is rule-derived (High only when |present-capture| <= skewBound).".to_string());
    let mut frames = Vec::new();
    let mut details = Vec::new();
    for guest in guest_frames {
        let (frame, detail) = build_v3_frame(guest, handshake)?;
        frames.push(frame);
        details.push(detail);
    }
    let qpc_mapping = Some(rb_qpc_mapping_value(handshake)?);
    let coverage = COVERAGE_PIPELINE_PARTIAL;
    let trace = json!({
        "instrumentation": "self-authored-target",
        "target": target,
        "frameCount": frames.len(),
        "note": "Target emits its own pipeline events and canonical pixelHash from real rendered pixels; no external API hooking.",
    });
    let ev = RenderEvidenceV3 {
        schema_version: 3,
        backend: backend.to_string(),
        coverage: coverage.to_string(),
        capture_source: "guest-runtime".to_string(),
        instrumentation_source: "self-authored-target".to_string(),
        frames,
        limitations: limitations.clone(),
        requested_backend: backend.to_string(),
        fallback_used: false,
        fallback_reason: None,
        pipeline_hooks_used: false,
        captured_at: now_iso(),
        qpc_mapping,
        trace: Some(trace),
    };
    ev.validate().map_err(|e| format!("{} render evidence v3 validation failed: {}", target, e))?;
    let frame_ids = ev.frames.iter().map(|f| f.frame_id.clone()).collect::<Vec<_>>();
    let mut correlation_levels = BTreeMap::new();
    for f in &ev.frames {
        *correlation_levels.entry(f.correlation_confidence.level.clone()).or_insert(0usize) += 1;
    }
    let pixel_hashes = ev.frames.iter().map(|f| f.pixel_hash.as_ref().map(|p| p.value.clone()).unwrap_or_default()).collect::<Vec<_>>();
    Ok(BuiltTargetEvidence {
        backend: backend.to_string(),
        coverage: coverage.to_string(),
        requested_backend: backend.to_string(),
        fallback_used: false,
        fallback_reason: None,
        capture_backends: vec![backend.to_string()],
        backend_attempts: Vec::new(),
        frame_ids,
        correlation_levels,
        correlation_details: details,
        pixel_hashes,
        limitations: ev.limitations.clone(),
        evidence: ev,
    })
}

fn build_wgc_target_evidence(
    guest_frames: &[Value],
    handshake: &LiveQpcHandshakeEvidence,
) -> Result<BuiltTargetEvidence, String> {
    if guest_frames.is_empty() {
        return Err("WGC target produced no frames".to_string());
    }
    let mut frames = Vec::new();
    let mut details = Vec::new();
    let mut capture_backends_all: Vec<String> = Vec::new();
    let mut per_frame_trace: Vec<Value> = Vec::new();
    let mut fallback_used_any = false;
    let mut fallback_reason_first: Option<String> = None;
    let mut requested_backend_first = String::new();
    let mut backend_attempts_first: Vec<Value> = Vec::new();
    for (idx, guest) in guest_frames.iter().enumerate() {
        let (frame, detail) = build_v3_frame(guest, handshake)?;
        let backend = guest
            .get("captureBackend")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("wgc frame {} missing captureBackend from guest", idx))?
            .to_string();
        if !matches!(backend.as_str(), "wgc-frame" | "dxgi-duplication" | "dwm-desktop-gdi") {
            return Err(format!("wgc frame {} reports unsupported captureBackend '{}'", idx, backend));
        }
        let requested = guest
            .get("requestedBackend")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("wgc-frame")
            .to_string();
        if idx == 0 {
            requested_backend_first = requested.clone();
        }
        let fallback_used = guest.get("fallbackUsed").and_then(|v| v.as_bool()).unwrap_or(false);
        fallback_used_any |= fallback_used;
        let fallback_reason = guest
            .get("fallbackReason")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        if fallback_reason_first.is_none() && fallback_reason.is_some() {
            fallback_reason_first = fallback_reason.clone();
        }
        let attempts = guest
            .get("backendAttempts")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if backend_attempts_first.is_empty() && !attempts.is_empty() {
            backend_attempts_first = attempts.clone();
        }
        capture_backends_all.push(backend.clone());
        per_frame_trace.push(json!({
            "frameId": frame.frame_id.clone(),
            "captureBackend": backend,
            "requestedBackend": requested,
            "fallbackUsed": fallback_used,
            "fallbackReason": fallback_reason,
            "backendAttempts": attempts,
        }));
        frames.push(frame);
        details.push(detail);
    }
    let first_backend = capture_backends_all[0].clone();
    let mut unique_backends: BTreeSet<String> = BTreeSet::new();
    for b in &capture_backends_all {
        unique_backends.insert(b.clone());
    }
    let capture_backends: Vec<String> = unique_backends.into_iter().collect();
    let mut limitations = vec![
        "Window pixels are captured via the guest-side fallback chain WGC frame pool -> DXGI Desktop Duplication (client-rect cropped) -> GDI BitBlt; the actual per-frame backend and failed attempts are retained in trace.perFrame.".to_string(),
        "Frame-only capture: no D3D11/D2D draw calls, shader or resource state is intercepted for this window target.".to_string(),
        "Pixel hash identifies the canonical window pixels captured at captureTimestamp; frameId <-> Present association comes from the self-authored target evidence and the QPC time bound, not from re-rendering the hash inside the target.".to_string(),
    ];
    if fallback_used_any {
        limitations.push(format!(
            "WGC fallback was used for at least one frame (actual backend(s): {}); reason: {}",
            capture_backends.join(", "),
            fallback_reason_first.clone().unwrap_or_else(|| "see trace.perFrame backendAttempts".to_string())
        ));
    }
    if capture_backends.len() > 1 {
        limitations.push(format!(
            "Capture backend varied across frames: {:?}; root backend records the first frame's backend and trace.perFrame retains every frame's backend.",
            capture_backends_all
        ));
    }
    limitations.push("QPC mapping is a four-timestamp NTP-style estimate bounded by skewBoundNs; per-frame correlation is rule-derived (High only when |present-capture| <= skewBound; otherwise Medium when frameId+pixel remain aligned).".to_string());
    let root_fallback_reason = fallback_reason_first.or_else(|| {
        if fallback_used_any && requested_backend_first != first_backend {
            Some(format!("requested backend {} but capture succeeded via {}", requested_backend_first, first_backend))
        } else {
            None
        }
    });
    let trace = json!({
        "instrumentation": "guest-window-capture",
        "requestedBackend": requested_backend_first,
        "captureBackends": capture_backends_all,
        "perFrame": per_frame_trace,
    });
    let qpc_mapping = Some(rb_qpc_mapping_value(handshake)?);
    let ev = RenderEvidenceV3 {
        schema_version: 3,
        backend: first_backend.clone(),
        coverage: COVERAGE_FRAME_ONLY.to_string(),
        capture_source: "guest-runtime".to_string(),
        instrumentation_source: "guest-window-capture".to_string(),
        frames,
        limitations: limitations.clone(),
        requested_backend: if requested_backend_first.is_empty() { "wgc-frame".to_string() } else { requested_backend_first.clone() },
        fallback_used: fallback_used_any,
        fallback_reason: root_fallback_reason.clone(),
        pipeline_hooks_used: false,
        captured_at: now_iso(),
        qpc_mapping,
        trace: Some(trace),
    };
    ev.validate().map_err(|e| format!("wgc render evidence v3 validation failed: {}", e))?;
    let frame_ids = ev.frames.iter().map(|f| f.frame_id.clone()).collect::<Vec<_>>();
    let mut correlation_levels = BTreeMap::new();
    for f in &ev.frames {
        *correlation_levels.entry(f.correlation_confidence.level.clone()).or_insert(0usize) += 1;
    }
    let pixel_hashes = ev.frames.iter().map(|f| f.pixel_hash.as_ref().map(|p| p.value.clone()).unwrap_or_default()).collect::<Vec<_>>();
    let requested_backend = ev.requested_backend.clone();
    Ok(BuiltTargetEvidence {
        backend: first_backend,
        coverage: COVERAGE_FRAME_ONLY.to_string(),
        requested_backend,
        fallback_used: fallback_used_any,
        fallback_reason: root_fallback_reason,
        capture_backends,
        backend_attempts: backend_attempts_first,
        frame_ids,
        correlation_levels,
        correlation_details: details,
        pixel_hashes,
        limitations: ev.limitations.clone(),
        evidence: ev,
    })
}

#[allow(clippy::too_many_arguments)]
fn run_render_target_and_collect(
    client: &mut RuntimeClient,
    target: &str,
    guest_exe: &str,
    frames_requested: usize,
    hold_ms: u64,
    backend_preference: &str,
    handshake: &LiveQpcHandshakeEvidence,
    work_dir: &Path,
) -> RenderM2TargetReport {
    let default_requested = if target == "wgc" { "wgc-frame".to_string() } else { target.to_string() };
    let mut rep = RenderM2TargetReport {
        target: target.to_string(),
        status: "failed".to_string(),
        error: None,
        evidence_file: None,
        backend: String::new(),
        coverage: String::new(),
        requested_backend: default_requested,
        fallback_used: false,
        fallback_reason: None,
        capture_backends: Vec::new(),
        frames_requested,
        frames_received: 0,
        frames_aligned: 0,
        frame_ids: Vec::new(),
        correlation_levels: BTreeMap::new(),
        correlation_details: Vec::new(),
        pixel_hashes: Vec::new(),
        backend_attempts: Vec::new(),
        validation: "not-run".to_string(),
        limitations: Vec::new(),
    };
    if let Err(e) = client.render_run_target(target, guest_exe, frames_requested as u32, hold_ms, backend_preference, Duration::from_secs(90)) {
        rep.error = Some(format!("runtime.render.run_target failed: {}", e));
        return rep;
    }
    let mut guest_frames = Vec::new();
    for idx in 0..frames_requested {
        match client.render_get_frame(idx, Duration::from_secs(15)) {
            Ok(frame) => guest_frames.push(frame),
            Err(e) => {
                rep.frames_received = guest_frames.len();
                rep.error = Some(format!("runtime.render.get_frame({}) failed: {}", idx, e));
                return rep;
            }
        }
    }
    rep.frames_received = guest_frames.len();
    if guest_frames.len() != frames_requested {
        rep.error = Some(format!("guest returned {} frames, expected {}", guest_frames.len(), frames_requested));
        return rep;
    }
    let built = if target == "wgc" {
        build_wgc_target_evidence(&guest_frames, handshake)
    } else {
        build_direct_target_evidence(target, &guest_frames, handshake)
    };
    let built = match built {
        Ok(b) => b,
        Err(e) => {
            rep.error = Some(e);
            return rep;
        }
    };
    let raw_value = match serde_json::to_value(&built.evidence) {
        Ok(v) => v,
        Err(e) => {
            rep.error = Some(format!("serialize render evidence v3: {}", e));
            return rep;
        }
    };
    if let Err(e) = validate_render_evidence_value(&raw_value) {
        rep.error = Some(format!("raw render evidence v3 JSON validation failed: {}", e));
        return rep;
    }
    let file_name = format!("render-evidence-v3-{}.json", target);
    let path = work_dir.join(&file_name);
    if let Err(e) = fs::write(&path, serde_json::to_string_pretty(&built.evidence).unwrap_or_default()) {
        rep.error = Some(format!("write {}: {}", path.display(), e));
        return rep;
    }
    rep.frames_aligned = built.evidence.frames.len();
    rep.evidence_file = Some(file_name);
    rep.backend = built.backend;
    rep.coverage = built.coverage;
    rep.requested_backend = built.requested_backend;
    rep.fallback_used = built.fallback_used;
    rep.fallback_reason = built.fallback_reason;
    rep.capture_backends = built.capture_backends;
    rep.backend_attempts = built.backend_attempts;
    rep.frame_ids = built.frame_ids;
    rep.correlation_levels = built.correlation_levels;
    rep.correlation_details = built.correlation_details;
    rep.pixel_hashes = built.pixel_hashes;
    rep.limitations = built.limitations;
    rep.validation = "passed: RenderEvidenceV3::validate + validate_render_evidence_value(raw JSON)".to_string();
    let levels_ok = rep.correlation_levels.keys().all(|l| matches!(l.as_str(), "high" | "medium"));
    if rep.frames_aligned == frames_requested && frames_requested == 5 && levels_ok {
        rep.status = "confirmed".to_string();
    } else {
        rep.error = Some(format!(
            "M2 target alignment requires 5/5 frames with high|medium correlation; aligned={}/{} levels={:?}",
            rep.frames_aligned, frames_requested, rep.correlation_levels
        ));
    }
    rep
}

#[allow(clippy::too_many_arguments)]
fn run_wgc_backend_probe(
    client: &mut RuntimeClient,
    guest_exe: &str,
    preference: &str,
    expected_backend: &str,
    handshake: &LiveQpcHandshakeEvidence,
    work_dir: &Path,
) -> Value {
    let started = Instant::now();
    if let Err(e) = client.render_run_target("wgc", guest_exe, 1, 1500, preference, Duration::from_secs(90)) {
        return json!({
            "preference": preference,
            "expectedBackend": expected_backend,
            "status": "failed",
            "error": format!("runtime.render.run_target failed: {}", e),
        });
    }
    let frame = match client.render_get_frame(0, Duration::from_secs(15)) {
        Ok(f) => f,
        Err(e) => {
            return json!({
                "preference": preference,
                "expectedBackend": expected_backend,
                "status": "failed",
                "error": format!("runtime.render.get_frame failed: {}", e),
            });
        }
    };
    let built = match build_wgc_target_evidence(std::slice::from_ref(&frame), handshake) {
        Ok(b) => b,
        Err(e) => {
            return json!({
                "preference": preference,
                "expectedBackend": expected_backend,
                "status": "failed",
                "error": format!("evidence v3 build/validate failed: {}", e),
            });
        }
    };
    let raw_value = match serde_json::to_value(&built.evidence) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "preference": preference,
                "expectedBackend": expected_backend,
                "status": "failed",
                "error": format!("serialize evidence v3: {}", e),
            });
        }
    };
    if let Err(e) = validate_render_evidence_value(&raw_value) {
        return json!({
            "preference": preference,
            "expectedBackend": expected_backend,
            "status": "failed",
            "error": format!("raw evidence v3 JSON validation failed: {}", e),
        });
    }
    let file_name = format!("render-evidence-v3-wgc-fallback-{}.json", preference);
    let path = work_dir.join(&file_name);
    if let Err(e) = fs::write(&path, serde_json::to_string_pretty(&built.evidence).unwrap_or_default()) {
        return json!({
            "preference": preference,
            "expectedBackend": expected_backend,
            "status": "failed",
            "error": format!("write {}: {}", path.display(), e),
        });
    }
    let f = &built.evidence.frames[0];
    let capture_backend = built.evidence.backend.clone();
    let tier_matched = capture_backend == expected_backend;
    json!({
        "preference": preference,
        "expectedBackend": expected_backend,
        "status": "confirmed",
        "tierMatched": tier_matched,
        "evidenceFile": file_name,
        "frameId": f.frame_id.clone(),
        "captureBackend": capture_backend,
        "requestedBackend": built.evidence.requested_backend.clone(),
        "fallbackUsed": built.evidence.fallback_used,
        "fallbackReason": built.evidence.fallback_reason.clone(),
        "backendAttempts": built.backend_attempts,
        "correlationLevel": f.correlation_confidence.level.clone(),
        "timeDeltaMs": f.correlation_confidence.time_delta_ms,
        "skewBoundMs": f.correlation_confidence.skew_bound_ms,
        "pixelHash": f.pixel_hash.as_ref().map(|p| p.value.clone()).unwrap_or_default(),
        "validation": "passed: RenderEvidenceV3::validate + validate_render_evidence_value(raw JSON)",
        "durationMs": started.elapsed().as_millis() as u64,
    })
}

/// M2 / WS7 live acceptance: boot the Windows guest with a disposable payload disk containing only
/// the guest runtime agent and the three self-authored render targets, launch the runtime agent on
/// COM2 fallback, perform the four-timestamp QPC handshake, run D3D11/D2D/WGC targets for 5 frames
/// each over the guest runtime RPC, translate every frame into formal RenderEvidenceV3, validate
/// it, and write the evidence + acceptance report into `work_dir`.
#[allow(clippy::too_many_arguments)]
pub fn run_guest_render_m2_acceptance(
    image: &Path,
    agent_exe: &Path,
    targets: &RenderM2TargetExes,
    work_dir: &Path,
    accel: &str,
    memory_mb: u64,
    boot_timeout: Duration,
) -> Result<RenderM2AcceptanceReport, String> {
    for (label, path) in [
        ("guest image", image),
        ("runtime guest agent", agent_exe),
        ("render target d3d11", targets.d3d11.as_path()),
        ("render target d2d", targets.d2d.as_path()),
        ("render target wgc", targets.wgc.as_path()),
    ] {
        if !path.is_file() {
            return Err(format!("{} not found: {}", label, path.display()));
        }
    }
    fs::create_dir_all(work_dir).map_err(|e| format!("create render M2 work dir: {}", e))?;
    let started = Instant::now();
    let qemu_log = work_dir.join("qemu-render-m2.log");
    let report_path = work_dir.join("m2-render-acceptance-report.json");
    let qpc_path = work_dir.join("qpc-handshake-live.json");
    let disk_path = work_dir.join("render-m2-payload-disk.img");
    let empty_payload = work_dir.join("render-m2-empty-payload");
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(&empty_payload);
    fs::create_dir_all(&empty_payload).map_err(|e| format!("create render M2 empty payload dir: {}", e))?;
    let image_sha = sha256_hex(&fs::read(image).map_err(|e| format!("read guest image: {}", e))?);
    let agent_sha = sha256_hex(&fs::read(agent_exe).map_err(|e| format!("read guest agent: {}", e))?);
    let mut target_exes_sha256 = BTreeMap::new();
    for (label, path) in [("d3d11", targets.d3d11.as_path()), ("d2d", targets.d2d.as_path()), ("wgc", targets.wgc.as_path())] {
        let sha = sha256_hex(&fs::read(path).map_err(|e| format!("read {} target: {}", label, e))?);
        target_exes_sha256.insert(label.to_string(), sha);
    }
    let payload_disk_entries = vec![
        "OMNI-GUEST-AGENT.EXE".to_string(),
        "RENDER-TEST-APP-D3D11.EXE".to_string(),
        "RENDER-TEST-APP-D2D.EXE".to_string(),
        "RENDER-TEST-APP-WGC.EXE".to_string(),
    ];
    let token_persisted = payload_disk_entries.iter().any(|e| {
        let l = e.to_lowercase();
        l.contains("token") || l.contains("frida.cmd") || l.contains("frida-server")
    });
    let mut events: Vec<String> = Vec::new();
    events.push(format!(
        "M2 render acceptance start: transport=com2-fallback image_sha256={} agent_sha256={} targets={:?}",
        image_sha, agent_sha, target_exes_sha256
    ));
    events.push(format!(
        "fresh snapshot requested (QEMU -snapshot); payload disk entries={:?}; token/frida launch file present={}",
        payload_disk_entries, token_persisted
    ));
    let extra_files = vec![
        (agent_exe.to_path_buf(), "omni-guest-agent.exe".to_string()),
        (targets.d3d11.clone(), "render-test-app-d3d11.exe".to_string()),
        (targets.d2d.clone(), "render-test-app-d2d.exe".to_string()),
        (targets.wgc.clone(), "render-test-app-wgc.exe".to_string()),
    ];
    if let Err(e) = create_sample_fat_disk_with_extras(&empty_payload, &extra_files, &[], &disk_path) {
        let _ = fs::remove_dir_all(&empty_payload);
        return Err(format!("build render M2 payload disk: {}", e));
    }
    let result = (|| -> Result<RenderM2AcceptanceReport, String> {
        let mut session = GuestSession::start_image_with_runtime_channel(
            image, &disk_path, RuntimeChannelMode::Com2, &qemu_log, accel, memory_mb, boot_timeout,
        )?;
        let runtime_port = session.runtime_port.ok_or_else(|| "runtime chardev port was not assigned".to_string())?;
        events.push(format!("guest agent ready (COM1); runtime chardev port={} transport=com2-fallback", runtime_port));
        session.ping().map_err(|e| format!("COM1 guest agent ping before runtime launch: {}", e))?;
        let baseline_pids = guest_agent_pids(&mut session);
        let launch_cmd = "d:\\omni-guest-agent.exe --runtime-server";
        let runtime_agent_pid = launch_runtime_agent(&mut session, launch_cmd, &baseline_pids)
            .map_err(|e| format!("launch runtime agent on com2-fallback: {}", e))?;
        events.push(format!("runtime agent running pid={} launch='{}'", runtime_agent_pid, launch_cmd));
        std::thread::sleep(Duration::from_millis(500));
        let mut client = accept_runtime_client(&session, Duration::from_secs(10))?;
        events.push(format!("accepted QEMU runtime chardev connection on 127.0.0.1:{}", runtime_port));
        let hello = client.request("runtime.hello", None, Duration::from_secs(15))?;
        let hello_payload = hello.payload.clone().unwrap_or(Value::Null);
        let hello_protocol_version = hello_payload.get("protocolVersion").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        if hello_protocol_version != RUNTIME_WIRE_VERSION {
            return Err(format!("runtime hello protocol mismatch: got {} expected {}", hello_protocol_version, RUNTIME_WIRE_VERSION));
        }
        let hello_capabilities: Vec<String> = hello_payload
            .get("capabilities")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default();
        for required in ["runtime.qpc.handshake", "runtime.render.run_target", "runtime.render.get_frame"] {
            if !hello_capabilities.iter().any(|c| c == required) {
                return Err(format!("guest runtime missing required capability '{}' (have {:?})", required, hello_capabilities));
            }
        }
        events.push(format!("runtime.hello ok: protocolVersion={} capabilityCount={}", hello_protocol_version, hello_capabilities.len()));
        let ping = client.request("runtime.ping", Some(json!({"m2": true})), Duration::from_secs(10))?;
        let ping_ok = ping.payload.as_ref().and_then(|p| p.get("echo")).and_then(|e| e.get("m2")).and_then(|v| v.as_bool()) == Some(true);
        if !ping_ok {
            return Err(format!("runtime.ping echo mismatch: {:?}", ping.payload));
        }
        events.push("runtime.ping ok".to_string());
        let handshake = client.qpc_handshake(Duration::from_secs(10))?;
        events.push(format!(
            "runtime.qpc.handshake ok: T1={} T2={} T3={} T4={} guestFreq={} hostFreq={} epoch={} boot={} offsetNs={} rttNs={} skewBoundNs={} mappedT3HostNs={} mappedT4GuestNs={} crossEpochRejected={}",
            handshake.sample.t1_host_ticks,
            handshake.sample.t2_guest_ticks,
            handshake.sample.t3_guest_ticks,
            handshake.sample.t4_host_ticks,
            handshake.sample.guest_qpc_freq_hz,
            handshake.sample.host_qpc_freq_hz,
            handshake.sample.guest_qpc_epoch,
            handshake.sample.guest_boot_id,
            handshake.mapping.guest_minus_host_offset_ns,
            handshake.mapping.round_trip_ns,
            handshake.mapping.skew_bound_ns,
            handshake.mapped_host_ns_at_t3,
            handshake.mapped_guest_ns_at_t4,
            handshake.cross_epoch_rejected,
        ));
        let qpc_file = QpcHandshakeLiveFile {
            schema_version: 1,
            kind: "qpc-handshake-live".to_string(),
            status: if handshake.cross_epoch_rejected { "confirmed".to_string() } else { "failed".to_string() },
            captured_at: now_iso(),
            guest_image_sha256: image_sha.clone(),
            agent_exe_sha256: agent_sha.clone(),
            transport: "com2-fallback".to_string(),
            fresh_snapshot: true,
            handshake: handshake.clone(),
            boundary_notes: vec![
                "Four-timestamp NTP-style exchange over the COM2 runtime RPC channel (runtime.qpc.handshake).".to_string(),
                "T1/T4 are host QPC ticks; T2/T3 are guest QPC ticks. offset = ((T2-T1)+(T3-T4))/2; rtt = (T4-T1)-(T3-T2).".to_string(),
                "skewBoundNs = rtt/2 + 1 ms drift margin. Cross-epoch conversions are rejected in both directions with QPC_EPOCH_MISMATCH.".to_string(),
                "Host and guest QPC frequencies and guestQpcEpoch/guestBootId are retained raw; no wall-clock substitution is used.".to_string(),
            ],
        };
        fs::write(&qpc_path, serde_json::to_string_pretty(&qpc_file).unwrap_or_default())
            .map_err(|e| format!("write {}: {}", qpc_path.display(), e))?;
        events.push(format!("wrote {}", qpc_path.display()));
        let target_specs = [
            ("d3d11", "d:\\render-test-app-d3d11.exe", "d3d11"),
            ("d2d", "d:\\render-test-app-d2d.exe", "d2d"),
            ("wgc", "d:\\render-test-app-wgc.exe", "wgc"),
        ];
        let mut target_reports: Vec<RenderM2TargetReport> = Vec::new();
        for (target, guest_exe, backend_pref) in target_specs.iter().copied() {
            events.push(format!(
                "target {} start: guestExe={} frames=5 holdMs=500 backendPreference={}",
                target, guest_exe, backend_pref
            ));
            let rep = run_render_target_and_collect(
                &mut client, target, guest_exe, 5, 500, backend_pref, &handshake, work_dir,
            );
            events.push(format!(
                "target {} result: status={} aligned={}/{} backend={} fallbackUsed={} levels={:?} evidence={:?} error={:?}",
                target, rep.status, rep.frames_aligned, rep.frames_requested, rep.backend,
                rep.fallback_used, rep.correlation_levels, rep.evidence_file, rep.error
            ));
            target_reports.push(rep);
        }
        // Explicit tier probes for the WGC fallback chain: after the primary 5/5 WGC acceptance
        // (which prefers the full wgc -> dxgi-duplication -> gdi chain), force DXGI and GDI
        // preferences so each capture tier is live-observed and written as schema-valid v3 evidence.
        let wgc_fallback_probes = vec![
            run_wgc_backend_probe(&mut client, "d:\\render-test-app-wgc.exe", "dxgi", "dxgi-duplication", &handshake, work_dir),
            run_wgc_backend_probe(&mut client, "d:\\render-test-app-wgc.exe", "gdi", "dwm-desktop-gdi", &handshake, work_dir),
        ];
        for probe in &wgc_fallback_probes {
            events.push(format!("wgc backend probe: {}", probe));
        }
        let heartbeat_ok = match client.heartbeat(Duration::from_secs(10)) {
            Ok(()) => true,
            Err(e) => { events.push(format!("heartbeat failed: {}", e)); false }
        };
        if heartbeat_ok { events.push("runtime.heartbeat ok".to_string()); }
        let shutdown_ok = match client.shutdown(Duration::from_secs(10)) {
            Ok(()) => true,
            Err(e) => { events.push(format!("runtime.shutdown failed: {}", e)); false }
        };
        if shutdown_ok { events.push("runtime.shutdown ok; closing session".to_string()); }
        drop(client);
        drop(session);
        let _ = fs::remove_file(&disk_path);
        let _ = fs::remove_dir_all(&empty_payload);
        std::thread::sleep(Duration::from_millis(700));
        let (residual_qemu_processes, residual_frida_processes) = residual_process_counts();
        events.push(format!(
            "post-run residual processes: qemu-system-x86_64={} frida-server={}",
            residual_qemu_processes, residual_frida_processes
        ));
        let mut live_backend_set: BTreeSet<String> = BTreeSet::new();
        if let Some(wgc_rep) = target_reports.iter().find(|r| r.target == "wgc") {
            for b in &wgc_rep.capture_backends {
                live_backend_set.insert(b.clone());
            }
        }
        for probe in &wgc_fallback_probes {
            if probe.get("status").and_then(|v| v.as_str()) == Some("confirmed") {
                if let Some(b) = probe.get("captureBackend").and_then(|v| v.as_str()) {
                    live_backend_set.insert(b.to_string());
                }
            }
        }
        let wgc_live_backends: Vec<String> = live_backend_set.into_iter().collect();
        let wgc_fallback_tiers_verified = ["wgc-frame", "dxgi-duplication", "dwm-desktop-gdi"]
            .iter()
            .all(|tier| wgc_live_backends.iter().any(|b| b == tier));
        events.push(format!(
            "WGC live capture backends: {:?}; all three fallback tiers live-observed={}",
            wgc_live_backends, wgc_fallback_tiers_verified
        ));
        let total_frames_requested: usize = target_reports.iter().map(|r| r.frames_requested).sum();
        let total_frames_aligned: usize = target_reports.iter().map(|r| r.frames_aligned).sum();
        let all_targets_aligned = target_reports.len() == 3
            && target_reports.iter().all(|r| r.status == "confirmed" && r.frames_requested == 5 && r.frames_aligned == r.frames_requested)
            && total_frames_aligned == 15;
        let status = if all_targets_aligned
            && wgc_fallback_tiers_verified
            && residual_qemu_processes == 0
            && residual_frida_processes == 0
            && handshake.cross_epoch_rejected
        {
            "confirmed"
        } else if residual_qemu_processes != 0 || residual_frida_processes != 0 {
            "failed_residual_processes"
        } else {
            "failed"
        };
        let limitations = vec![
            "M2 self-authored targets are instrumented at the application level: D3D11/D2D emit their own pipeline events and read back real pixels; the WGC target is captured through the guest window fallback chain. They are not generic external API hooks or RenderDoc replacements.".to_string(),
            "WGC fallback tiers were additionally probed with explicit backendPreference dxgi and gdi (1 frame each, render-evidence-v3-wgc-fallback-*.json); these tier probes are reported separately and are not counted in the 15-frame 5/5 target acceptance.".to_string(),
            "WGC frame correlation is rule-derived: cross-process capture latency can exceed the measured skewBound, in which case correlationConfidence is Medium (frameId+pixel align, time bound not met) rather than High.".to_string(),
            "COM2 fallback pacing limits throughput; virtio-serial remains blocked on guest vserport driver/device provisioning.".to_string(),
        ];
        let report = RenderM2AcceptanceReport {
            schema_version: 1,
            kind: "m2-render-acceptance".to_string(),
            status: status.to_string(),
            runtime_agent_pid: Some(runtime_agent_pid),
            guest_image_sha256: image_sha.clone(),
            agent_exe_sha256: agent_sha.clone(),
            target_exes_sha256: target_exes_sha256.clone(),
            transport: transport_label(RuntimeChannelMode::Com2).to_string(),
            runtime_port,
            fresh_snapshot: true,
            snapshot_mode: "qemu -snapshot (disposable copy; base image unchanged)".to_string(),
            payload_disk_entries: payload_disk_entries.clone(),
            token_persisted,
            qpc_handshake: handshake.clone(),
            qpc_cross_epoch_rejected: handshake.cross_epoch_rejected,
            targets: target_reports,
            wgc_fallback_probes,
            wgc_live_backends,
            wgc_fallback_tiers_verified,
            total_frames_requested,
            total_frames_aligned,
            all_targets_aligned,
            hello_protocol_version,
            hello_capabilities,
            heartbeat_ok,
            shutdown_ok,
            residual_qemu_processes,
            residual_frida_processes,
            duration_ms: started.elapsed().as_millis() as u64,
            events: events.clone(),
            limitations,
            finished_at: now_iso(),
        };
        fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default())
            .map_err(|e| format!("write {}: {}", report_path.display(), e))?;
        Ok(report)
    })();
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(&empty_payload);
    result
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


    fn sample_m2_handshake() -> LiveQpcHandshakeEvidence {
        let sample = QpcHandshakeSample {
            guest_qpc_freq_hz: 10_000_000,
            host_qpc_freq_hz: 10_000_000,
            t1_host_ticks: 100_000,
            t2_guest_ticks: 160_000,
            t3_guest_ticks: 180_000,
            t4_host_ticks: 140_000,
            guest_qpc_epoch: "epoch-test".to_string(),
            guest_boot_id: "boot-test".to_string(),
        };
        finalize_qpc_handshake(sample, DEFAULT_QPC_DRIFT_MARGIN_NS).unwrap()
    }

    fn sample_m2_guest_frame(frame_id: &str, with_present_event: bool) -> Value {
        let pixels = vec![0u8; 2 * 2 * 4];
        let ph = crate::ws7_evidence::compute_pixel_hash_bgra8(&pixels, 2, 2, 8, "B8G8R8A8_UNORM", "srgb", "straight").unwrap();
        let mut frame = json!({
            "frameId": frame_id,
            "captureSource": "guest-runtime",
            "guestQpcEpoch": "epoch-test",
            "guestQpcFreqHz": 10_000_000u64,
            "qpcFreqHz": 10_000_000u64,
            "captureQpcTicks": 165_000u64,
            "presentQpcTicks": 166_000u64,
            "width": 2,
            "height": 2,
            "rowPitch": 8,
            "sourceFormat": "B8G8R8A8_UNORM",
            "colorSpace": "srgb",
            "alphaMode": "straight",
            "pixelStatus": "available",
            "pixelHash": {
                "algorithm": "sha256",
                "domain": "omni-render-pixel/v1",
                "value": ph.pixel_hash,
                "width": 2,
                "height": 2,
                "rowPitch": 8,
                "sourceFormat": "B8G8R8A8_UNORM",
                "colorSpace": "srgb",
                "alphaMode": "straight",
                "canonicalBytes": ph.canonical_bytes
            },
            "presenter": "IDXGISwapChain::Present",
            "pipelineEvents": [
                {"event": "ClearRenderTargetView", "frameId": frame_id, "guestQpcTicks": 165_000u64},
                {"event": "Present", "frameId": frame_id, "guestQpcTicks": 166_000u64, "source": "self-authored-target"}
            ],
            "apiCoverage": {
                "status": "partial",
                "methodsObserved": ["IDXGISwapChain::Present"],
                "missing": ["full API surface"]
            }
        });
        if with_present_event {
            frame["presentEvent"] = json!({
                "event": "Present",
                "frameId": frame_id,
                "guestQpcTicks": 166_000u64,
                "presenter": "GDI BitBlt present",
                "source": "wgc-target-evidence"
            });
            frame["pipelineEvents"] = json!([]);
            frame["captureBackend"] = json!("dxgi-duplication");
            frame["requestedBackend"] = json!("wgc-frame");
            frame["fallbackUsed"] = json!(true);
            frame["fallbackReason"] = json!("WGC frame capture unavailable");
            frame["backendAttempts"] = json!([{"backend": "wgc-frame", "ok": false, "error": "WGC frame capture unavailable"}]);
        }
        frame
    }

    #[test]
    fn m2_builds_validated_v3_evidence_with_rule_derived_high_correlation() {
        let hs = sample_m2_handshake();
        let guest = sample_m2_guest_frame("d3d11-frame-0001", false);
        let built = build_direct_target_evidence("d3d11", &[guest], &hs).unwrap();
        let ev = &built.evidence;
        ev.validate().unwrap();
        assert_eq!(ev.schema_version, 3);
        assert_eq!(ev.backend, BACKEND_D3D11_TRACE);
        assert_eq!(ev.coverage, COVERAGE_PIPELINE_PARTIAL);
        assert_eq!(ev.frames.len(), 1);
        let f = &ev.frames[0];
        assert_eq!(f.frame_id, "d3d11-frame-0001");
        assert_eq!(f.present_event.frame_id, f.frame_id);
        assert_eq!(f.present_event.guest_qpc_ticks, 166_000);
        assert_eq!(f.capture_timestamp.host_qpc_freq_hz, Some(10_000_000));
        assert_eq!(f.capture_timestamp.guest_qpc_freq_hz, Some(10_000_000));
        assert_eq!(f.capture_timestamp.guest_qpc_epoch.as_deref(), Some("epoch-test"));
        assert!(f.capture_timestamp.mapped_host_ns.is_some());
        assert_eq!(f.correlation_confidence.level, "high");
        assert!(f.correlation_confidence.frame_id_match && f.correlation_confidence.pixel_present && f.correlation_confidence.same_qpc_epoch);
        assert!(f.correlation_confidence.time_delta_ms <= f.correlation_confidence.skew_bound_ms);
        let raw = serde_json::to_value(ev).unwrap();
        validate_render_evidence_value(&raw).unwrap();
    }

    #[test]
    fn m2_wgc_fallback_preserves_actual_backend_and_attempts() {
        let hs = sample_m2_handshake();
        let guest = sample_m2_guest_frame("wgc-frame-0001", true);
        let built = build_wgc_target_evidence(&[guest], &hs).unwrap();
        let ev = &built.evidence;
        ev.validate().unwrap();
        assert_eq!(ev.backend, "dxgi-duplication");
        assert_eq!(ev.coverage, COVERAGE_FRAME_ONLY);
        assert_eq!(ev.instrumentation_source, "guest-window-capture");
        assert!(ev.fallback_used);
        assert!(ev.fallback_reason.as_deref().unwrap_or("").contains("WGC frame capture unavailable"));
        assert_eq!(built.capture_backends, vec!["dxgi-duplication".to_string()]);
        assert_eq!(built.backend_attempts.len(), 1);
        let trace = ev.trace.as_ref().unwrap();
        assert_eq!(trace["perFrame"][0]["captureBackend"], "dxgi-duplication");
        assert_eq!(trace["perFrame"][0]["requestedBackend"], "wgc-frame");
        assert_eq!(trace["perFrame"][0]["fallbackUsed"], true);
        assert_eq!(ev.frames[0].correlation_confidence.level, "high");
    }

    #[test]
    fn m2_wgc_explicit_tier_selection_is_not_mislabeled_as_fallback() {
        let hs = sample_m2_handshake();
        let mut guest = sample_m2_guest_frame("wgc-frame-0001", true);
        guest["captureBackend"] = json!("dxgi-duplication");
        guest["requestedBackend"] = json!("dxgi-duplication");
        guest["fallbackUsed"] = json!(false);
        guest["fallbackReason"] = Value::Null;
        guest["backendAttempts"] = json!([]);
        let built = build_wgc_target_evidence(&[guest], &hs).unwrap();
        let ev = &built.evidence;
        ev.validate().unwrap();
        assert_eq!(ev.backend, "dxgi-duplication");
        assert_eq!(ev.requested_backend, "dxgi-duplication");
        assert!(!ev.fallback_used);
        assert!(ev.fallback_reason.is_none());
    }

    #[test]
    fn m2_rejects_present_frameid_mismatch_and_stale_qpc_epoch() {
        let hs = sample_m2_handshake();
        let mut guest = sample_m2_guest_frame("d3d11-frame-0001", false);
        guest["pipelineEvents"][1]["frameId"] = json!("d3d11-frame-9999");
        let err = build_direct_target_evidence("d3d11", &[guest], &hs).unwrap_err();
        assert!(err.contains("Present") || err.contains("frameId"), "{}", err);

        let mut guest2 = sample_m2_guest_frame("d3d11-frame-0001", false);
        guest2["guestQpcEpoch"] = json!("stale-epoch");
        let err2 = build_direct_target_evidence("d3d11", &[guest2], &hs).unwrap_err();
        assert!(err2.contains("QPC_EPOCH_MISMATCH"), "{}", err2);
    }

    #[test]
    fn runtime_write_pacing_is_com2_only_and_virtio_payload_uses_virtio_filename() {
        assert_eq!(runtime_write_pacing(RuntimeChannelMode::Com2), Some((512, Duration::from_millis(10))));
        assert_eq!(runtime_write_pacing(RuntimeChannelMode::VirtioSerial), None);
        assert_eq!(RUNTIME_VIRTIO_AGENT_FILE, "omni-virtio-agent.exe");
    }


}

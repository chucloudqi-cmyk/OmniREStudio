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
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use studio_guest::runtime_wire::{
    encode_runtime_message, FrameDecoder, RuntimeMessage, RuntimeMessageKind,
    RUNTIME_MAX_FRAME_BYTES, RUNTIME_WIRE_VERSION, MAX_RUNTIME_TIMEOUT_MS,
};

pub struct RuntimeClient {
    stream: Option<TcpStream>,
    decoder: FrameDecoder,
    next_request_id: u64,
    events: Vec<RuntimeMessage>,
    closed_reason: Option<String>,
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
        if let Err(e) = stream.write_all(&wire).and_then(|_| stream.flush()) {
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
    pub echo_ok: bool,
    pub echo_duration_ms: u64,
    pub heartbeat_ok: bool,
    pub shutdown_ok: bool,
    pub duration_ms: u64,
    pub events: Vec<String>,
    pub limitations: Vec<String>,
    pub finished_at: String,
}

fn guest_agent_process_count(session: &mut GuestSession) -> usize {
    let Ok(pl) = session.request("proc_list", serde_json::json!({"limit": 500})) else { return 0; };
    pl.get("processes")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|p| p.get("name").and_then(|v| v.as_str()))
                .filter(|n| n.to_lowercase().contains("omni-guest-agent"))
                .count()
        })
        .unwrap_or(0)
}

/// End-to-end M1 live selftest: boot the Windows guest with a runtime chardev, deliver the new
/// `omni-guest-agent.exe` on the disposable payload disk, launch it in `--runtime-server` mode on
/// COM2 (fallback transport), then exercise hello/ping/echo/heartbeat/shutdown through `RuntimeClient`.
/// No SLIRP/hostfwd network device is attached. Virtio-serial live path stays explicitly unsupported
/// until the guest vioserial driver/device naming is provisioned in the local image.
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
    if mode != RuntimeChannelMode::Com2 {
        return Err("M1 live selftest currently supports the COM2 fallback only: virtio-serial guest driver/device path is not provisioned in the local image yet".to_string());
    }
    if !image.is_file() { return Err(format!("guest image not found: {}", image.display())); }
    if !agent_exe.is_file() { return Err(format!("runtime guest agent binary not found: {}", agent_exe.display())); }
    if echo_bytes > 4 * 1024 * 1024 { return Err("echo_bytes must be <= 4 MiB".to_string()); }
    fs::create_dir_all(work_dir).map_err(|e| format!("create work dir: {}", e))?;
    let started = Instant::now();
    let started_unix = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let qemu_log = work_dir.join("qemu-runtime-selftest.log");
    let report_path = work_dir.join("runtime-selftest-report.json");
    let disk_path = work_dir.join("runtime-agent-disk.img");
    let empty_payload = work_dir.join("runtime-agent-empty-payload");
    let _ = fs::remove_file(&disk_path);
    let _ = fs::remove_dir_all(&empty_payload);
    fs::create_dir_all(&empty_payload).map_err(|e| format!("create empty payload dir: {}", e))?;
    let image_sha = sha256_hex(&fs::read(image).map_err(|e| format!("read guest image: {}", e))?);
    let agent_sha = sha256_hex(&fs::read(agent_exe).map_err(|e| format!("read guest agent: {}", e))?);
    let mut events: Vec<String> = Vec::new();
    events.push(format!("selftest start: transport=com2 image_sha256={} agent_sha256={}", image_sha, agent_sha));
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
        events.push(format!("guest agent ready (COM1); runtime chardev port={}", runtime_port));
        session.ping().map_err(|e| format!("COM1 guest agent ping before runtime launch: {}", e))?;
        let baseline_agents = guest_agent_process_count(&mut session);
        let launch_cmd = "d:\\omni-guest-agent.exe --runtime-server";
        session.qmp_type_command(launch_cmd).map_err(|e| format!("type runtime agent launch command: {}", e))?;
        events.push(format!("launched runtime agent via QMP: {} (baseline agent processes={})", launch_cmd, baseline_agents));
        let proc_deadline = Instant::now() + Duration::from_secs(12);
        let mut seen_agents = baseline_agents;
        while Instant::now() < proc_deadline {
            std::thread::sleep(Duration::from_millis(600));
            seen_agents = guest_agent_process_count(&mut session);
            if seen_agents > baseline_agents { break; }
        }
        events.push(format!("runtime agent process observation: count={} (baseline={})", seen_agents, baseline_agents));
        // Give the agent a moment to open COM2 after process creation; the chardev socket already
        // exists host-side, but bytes written before the guest opens the UART can overrun the 16550 FIFO.
        std::thread::sleep(Duration::from_millis(1200));
        let mut client = RuntimeClient::connect(("127.0.0.1", runtime_port), Duration::from_secs(3))
            .map_err(|e| format!("connect runtime chardev 127.0.0.1:{}: {}", runtime_port, e))?;
        events.push(format!("connected runtime chardev 127.0.0.1:{}", runtime_port));
        let hello = client.request("runtime.hello", None, Duration::from_secs(15))?;
        let hello_payload = hello.payload.clone().unwrap_or(Value::Null);
        let hello_protocol_version = hello_payload.get("protocolVersion").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
        if hello_protocol_version != RUNTIME_WIRE_VERSION {
            return Err(format!("runtime hello protocol mismatch: got {} expected {}", hello_protocol_version, RUNTIME_WIRE_VERSION));
        }
        events.push(format!("runtime.hello ok: protocolVersion={} server={}", hello_protocol_version, hello_payload["server"]));
        let ping = client.request("runtime.ping", Some(serde_json::json!({"selftest": true, "transport": "com2"})), Duration::from_secs(10))?;
        let ping_ok = ping.payload.as_ref().and_then(|p| p.get("echo")).and_then(|e| e.get("selftest")).and_then(|v| v.as_bool()) == Some(true);
        if !ping_ok { return Err(format!("runtime.ping echo mismatch: {:?}", ping.payload)); }
        events.push("runtime.ping ok".to_string());
        let unit = "OMNIRE-RUNTIME-ECHO-";
        let mut blob = String::with_capacity(echo_bytes);
        while blob.len() < echo_bytes { blob.push_str(unit); }
        blob.truncate(echo_bytes);
        let blob_sha = sha256_hex(blob.as_bytes());
        let echo_t0 = Instant::now();
        let echo = client.request("runtime.echo", Some(serde_json::json!({"blob": blob, "sha256": blob_sha})), Duration::from_secs(45))?;
        let echo_duration_ms = echo_t0.elapsed().as_millis() as u64;
        let returned = echo.payload.as_ref().and_then(|p| p.get("blob")).and_then(|v| v.as_str()).unwrap_or("");
        let echo_ok = returned.len() == echo_bytes && sha256_hex(returned.as_bytes()) == blob_sha;
        if !echo_ok { return Err(format!("runtime.echo mismatch: returned {} bytes expected {}", returned.len(), echo_bytes)); }
        events.push(format!("runtime.echo ok: {} bytes in {} ms", echo_bytes, echo_duration_ms));
        client.heartbeat(Duration::from_secs(10))?;
        events.push("heartbeat ok".to_string());
        client.shutdown(Duration::from_secs(10))?;
        events.push("runtime.shutdown ok; closing session".to_string());
        drop(client);
        drop(session);
        events.push("QEMU session dropped (ChildGuard kill+wait / Job Object)".to_string());
        let duration_ms = started.elapsed().as_millis() as u64;
        let report = RuntimeSelftestReport {
            schema_version: 1,
            transport: "com2-fallback".to_string(),
            status: "confirmed".to_string(),
            guest_image_sha256: image_sha.clone(),
            agent_exe_sha256: agent_sha.clone(),
            runtime_port,
            boot_ready: true,
            hello_protocol_version,
            ping_ok,
            echo_bytes,
            echo_ok,
            echo_duration_ms,
            heartbeat_ok: true,
            shutdown_ok: true,
            duration_ms,
            events: events.clone(),
            limitations: vec![
                "M1 alpha live selftest uses COM2 fallback over QEMU 16550 UART; virtio-serial primary requires guest vioserial driver/device path provisioning".to_string(),
                "Runtime server currently exposes hello/ping/echo/heartbeat/shutdown only; Frida tunnel/spawn/attach is not yet wired over this channel".to_string(),
                "COM2 transport in this slice uses bounded synchronous I/O (100 ms read timeout); overlapped I/O + CancelIoEx hardening remains follow-up".to_string(),
            ],
            finished_at: now_iso(),
        };
        fs::write(&report_path, serde_json::to_string_pretty(&report).unwrap_or_default()).map_err(|e| format!("write selftest report: {}", e))?;
        let _ = started_unix;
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
}

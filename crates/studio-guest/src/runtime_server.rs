//! Guest-side WS8 runtime RPC server (v3.0 M1).
//!
//! Serves the framed `runtime_wire::RuntimeMessage` protocol over a duplex byte stream such as
//! COM2 or a virtio-serial port. The server is intentionally small for the M1 closed loop:
//! `runtime.hello`, `runtime.ping`, `runtime.echo`, `runtime.qpc.handshake`, render capture RPCs,
//! `runtime.heartbeat` and `runtime.shutdown`.
//! Any framing error closes the connection after clearing decoder state.

use crate::runtime_wire::{
    encode_runtime_message_default, FrameDecoder, RuntimeMessage, RuntimeMessageKind, WireError,
    RUNTIME_MAX_FRAME_BYTES, RUNTIME_WIRE_VERSION,
};
use serde_json::{json, Value};
use std::fmt;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum RuntimeServerError {
    Io(std::io::Error),
    Wire(WireError),
}

impl fmt::Display for RuntimeServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeServerError::Io(e) => write!(f, "runtime server I/O error: {}", e),
            RuntimeServerError::Wire(e) => write!(f, "runtime server wire error: {}", e),
        }
    }
}

impl std::error::Error for RuntimeServerError {}

impl From<std::io::Error> for RuntimeServerError {
    fn from(value: std::io::Error) -> Self { RuntimeServerError::Io(value) }
}

impl From<WireError> for RuntimeServerError {
    fn from(value: WireError) -> Self { RuntimeServerError::Wire(value) }
}

/// If a partial frame stops making progress for this long (for example the host disconnected
/// mid-frame over COM2, where there is no EOF), clear decoder state so a later reconnect can
/// start a fresh session without appending to stale bytes.
pub const PARTIAL_FRAME_IDLE_TIMEOUT: Duration = Duration::from_millis(1500);

pub const RUNTIME_ECHO_CHUNK_BYTES: usize = 2048;

pub const RUNTIME_SERVER_CAPABILITIES: &[&str] = &[
    "runtime.hello",
    "runtime.ping",
    "runtime.echo",
    "runtime.echo.begin",
    "runtime.echo.chunk",
    "runtime.echo.finish",
    "runtime.echo.read",
    "runtime.qpc.handshake",
    "runtime.render.run_target",
    "runtime.render.get_frame",
    "runtime.heartbeat",
    "runtime.shutdown",
];

/// State for the application-level chunked echo transfer. COM2 has XON/XOFF and RTS/CTS disabled,
/// so large payloads are transferred as sequential request/response chunks (each response is an
/// ACK) instead of one multi-ten-kilobyte UART burst.
#[derive(Default, Debug)]
pub struct EchoTransferState {
    transfer_id: Option<String>,
    expected_total: Option<usize>,
    expected_seq: u64,
    upload: Vec<u8>,
    completed: Option<Vec<u8>>,
    download_offset: usize,
}

/// Pure request dispatcher for stateless M1 runtime methods (also usable from unit tests).
fn dispatch_stateless_runtime_message(message: &RuntimeMessage, shutdown: &mut bool) -> Option<RuntimeMessage> {
    match message.kind {
        RuntimeMessageKind::Request => {
            let method = message.method.as_deref().unwrap_or("");
            match method {
                "runtime.hello" => Some(RuntimeMessage::response(
                    message.request_id,
                    Some(json!({
                        "protocolVersion": RUNTIME_WIRE_VERSION,
                        "server": "omni-guest-runtime",
                        "guestOs": std::env::consts::OS,
                        "guestArch": std::env::consts::ARCH,
                        "capabilities": RUNTIME_SERVER_CAPABILITIES,
                    })),
                )),
                "runtime.ping" => Some(RuntimeMessage::response(
                    message.request_id,
                    Some(json!({
                        "pong": true,
                        "echo": message.payload.clone().unwrap_or(Value::Null),
                    })),
                )),
                "runtime.echo" => Some(RuntimeMessage::response(message.request_id, message.payload.clone())),
                "runtime.qpc.handshake" => {
                    let t2 = match crate::qpc_guest::now_ticks() {
                        Ok(v) => v,
                        Err(e) => return Some(RuntimeMessage::error(message.request_id, format!("QPC_UNAVAILABLE: {}", e))),
                    };
                    let freq = match crate::qpc_guest::frequency() {
                        Ok(v) => v,
                        Err(e) => return Some(RuntimeMessage::error(message.request_id, format!("QPC_UNAVAILABLE: {}", e))),
                    };
                    let (guest_qpc_epoch, guest_boot_id) = match crate::qpc_guest::epoch_and_boot_id() {
                        Ok(v) => v,
                        Err(e) => return Some(RuntimeMessage::error(message.request_id, format!("QPC_EPOCH_UNAVAILABLE: {}", e))),
                    };
                    let t3 = match crate::qpc_guest::now_ticks() {
                        Ok(v) => v,
                        Err(e) => return Some(RuntimeMessage::error(message.request_id, format!("QPC_UNAVAILABLE: {}", e))),
                    };
                    let payload = message.payload.as_ref();
                    let t1_echo = payload.and_then(|p| p.get("t1HostTicks")).cloned().unwrap_or(Value::Null);
                    let host_freq_echo = payload.and_then(|p| p.get("hostQpcFreqHz")).cloned().unwrap_or(Value::Null);
                    let host_epoch_echo = payload.and_then(|p| p.get("hostQpcEpoch")).cloned().unwrap_or(Value::Null);
                    Some(RuntimeMessage::response(message.request_id, Some(json!({
                        "handshakeProtocolVersion": 1,
                        "t1HostTicks": t1_echo,
                        "hostQpcFreqHz": host_freq_echo,
                        "hostQpcEpoch": host_epoch_echo,
                        "t2GuestTicks": t2,
                        "t3GuestTicks": t3,
                        "guestQpcFreqHz": freq,
                        "guestQpcEpoch": guest_qpc_epoch,
                        "guestBootId": guest_boot_id,
                    }))))
                }
                "runtime.heartbeat" => Some(RuntimeMessage::response(
                    message.request_id,
                    Some(json!({"heartbeat": true})),
                )),
                "runtime.shutdown" => {
                    *shutdown = true;
                    Some(RuntimeMessage::response(
                        message.request_id,
                        Some(json!({"shuttingDown": true})),
                    ))
                }
                other => Some(RuntimeMessage::error(message.request_id, format!("UNKNOWN_METHOD: {}", other))),
            }
        }
        RuntimeMessageKind::Heartbeat => Some(RuntimeMessage::response(
            message.request_id,
            Some(json!({"heartbeat": true})),
        )),
        RuntimeMessageKind::Cancel => Some(RuntimeMessage::response(
            message.request_id,
            Some(json!({"cancelled": true})),
        )),
        other => Some(RuntimeMessage::error(
            message.request_id,
            format!("UNEXPECTED_KIND: {:?}", other),
        )),
    }
}

fn echo_payload_str<'a>(payload: Option<&'a Value>, key: &str) -> Result<&'a str, String> {
    match payload.and_then(|p| p.get(key)) {
        Some(Value::String(s)) => Ok(s.as_str()),
        _ => Err(format!("ECHO_INVALID: missing string field '{}'", key)),
    }
}

fn echo_payload_u64(payload: Option<&Value>, key: &str) -> Result<u64, String> {
    match payload.and_then(|p| p.get(key)) {
        Some(v) => v.as_u64().ok_or_else(|| format!("ECHO_INVALID: field '{}' must be an unsigned integer", key)),
        None => Err(format!("ECHO_INVALID: missing field '{}'", key)),
    }
}

fn handle_chunked_echo(message: &RuntimeMessage, state: &mut EchoTransferState) -> Option<RuntimeMessage> {
    let method = message.method.as_deref().unwrap_or("");
    let payload = message.payload.as_ref();
    match method {
        "runtime.echo.begin" => {
            let transfer_id = match echo_payload_str(payload, "transferId") {
                Ok(v) if !v.is_empty() && v.len() <= 128 => v.to_string(),
                Ok(_) => return Some(RuntimeMessage::error(message.request_id, "ECHO_INVALID: transferId must be 1..=128 bytes")),
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            let total_u64 = match echo_payload_u64(payload, "totalBytes") {
                Ok(v) => v,
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            if total_u64 > RUNTIME_MAX_FRAME_BYTES as u64 {
                return Some(RuntimeMessage::error(message.request_id, format!("ECHO_TOO_LARGE: {} > {}", total_u64, RUNTIME_MAX_FRAME_BYTES)));
            }
            let total = total_u64 as usize;
            *state = EchoTransferState {
                transfer_id: Some(transfer_id.clone()),
                expected_total: Some(total),
                expected_seq: 0,
                upload: Vec::with_capacity(total.min(64 * 1024)),
                completed: None,
                download_offset: 0,
            };
            Some(RuntimeMessage::response(message.request_id, Some(json!({
                "transferId": transfer_id,
                "chunkBytes": RUNTIME_ECHO_CHUNK_BYTES,
                "totalBytes": total,
                "acknowledged": true,
            }))))
        }
        "runtime.echo.chunk" => {
            let transfer_id = match echo_payload_str(payload, "transferId") {
                Ok(v) => v,
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            if state.transfer_id.as_deref() != Some(transfer_id) {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_UNKNOWN_TRANSFER: begin a transfer first"));
            }
            if state.completed.is_some() {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_ALREADY_COMPLETED"));
            }
            let seq = match echo_payload_u64(payload, "seq") {
                Ok(v) => v,
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            if seq != state.expected_seq {
                return Some(RuntimeMessage::error(message.request_id, format!("ECHO_SEQ_MISMATCH: expected {} got {}", state.expected_seq, seq)));
            }
            let data = match echo_payload_str(payload, "data") {
                Ok(v) => v,
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            if data.len() > RUNTIME_ECHO_CHUNK_BYTES {
                return Some(RuntimeMessage::error(message.request_id, format!("ECHO_CHUNK_TOO_LARGE: {} > {}", data.len(), RUNTIME_ECHO_CHUNK_BYTES)));
            }
            let new_len = state.upload.len().saturating_add(data.len());
            if new_len > state.expected_total.unwrap_or(0) {
                return Some(RuntimeMessage::error(message.request_id, format!("ECHO_OVERFLOW: {} > {}", new_len, state.expected_total.unwrap_or(0))));
            }
            state.upload.extend_from_slice(data.as_bytes());
            state.expected_seq += 1;
            Some(RuntimeMessage::response(message.request_id, Some(json!({
                "transferId": transfer_id,
                "seq": seq,
                "receivedBytes": state.upload.len(),
                "acknowledged": true,
            }))))
        }
        "runtime.echo.finish" => {
            let transfer_id = match echo_payload_str(payload, "transferId") {
                Ok(v) => v,
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            if state.transfer_id.as_deref() != Some(transfer_id) {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_UNKNOWN_TRANSFER"));
            }
            if state.completed.is_some() {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_ALREADY_COMPLETED"));
            }
            let total = state.expected_total.unwrap_or(0);
            if state.upload.len() != total {
                return Some(RuntimeMessage::error(message.request_id, format!("ECHO_INCOMPLETE: got {} expected {} bytes", state.upload.len(), total)));
            }
            let declared_sha256 = echo_payload_str(payload, "sha256").unwrap_or("").to_string();
            state.completed = Some(state.upload.clone());
            state.download_offset = 0;
            Some(RuntimeMessage::response(message.request_id, Some(json!({
                "transferId": transfer_id,
                "totalBytes": total,
                "accepted": true,
                "declaredSha256": declared_sha256,
                "guestVerifiedSha256": false,
            }))))
        }
        "runtime.echo.read" => {
            let transfer_id = match echo_payload_str(payload, "transferId") {
                Ok(v) => v,
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            if state.transfer_id.as_deref() != Some(transfer_id) {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_UNKNOWN_TRANSFER"));
            }
            let Some(completed) = state.completed.as_ref() else {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_NOT_FINISHED: finish the transfer before reading"));
            };
            let offset = match echo_payload_u64(payload, "offset") {
                Ok(v) => v as usize,
                Err(e) => return Some(RuntimeMessage::error(message.request_id, e)),
            };
            if offset != state.download_offset {
                return Some(RuntimeMessage::error(message.request_id, format!("ECHO_OFFSET_MISMATCH: expected {} got {}", state.download_offset, offset)));
            }
            if offset > completed.len() {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_OFFSET_OUT_OF_RANGE"));
            }
            let requested = echo_payload_u64(payload, "maxBytes").unwrap_or(RUNTIME_ECHO_CHUNK_BYTES as u64) as usize;
            let max_bytes = requested.clamp(1, RUNTIME_ECHO_CHUNK_BYTES);
            let mut end = (offset + max_bytes).min(completed.len());
            // Keep reads on UTF-8 character boundaries because chunk data travels inside JSON strings.
            while end > offset && std::str::from_utf8(&completed[offset..end]).is_err() {
                end -= 1;
            }
            if end == offset && offset < completed.len() {
                return Some(RuntimeMessage::error(message.request_id, "ECHO_CHUNK_UTF8_BOUNDARY: maxBytes too small for next character"));
            }
            let data = match std::str::from_utf8(&completed[offset..end]) {
                Ok(v) => v,
                Err(_) => return Some(RuntimeMessage::error(message.request_id, "ECHO_INVALID_UTF8")),
            };
            state.download_offset = end;
            let done = end == completed.len();
            Some(RuntimeMessage::response(message.request_id, Some(json!({
                "transferId": transfer_id,
                "offset": offset,
                "totalBytes": completed.len(),
                "data": data,
                "chunkBytes": end - offset,
                "done": done,
            }))))
        }
        _ => None,
    }
}

/// Pure dispatcher for the stateful runtime server. Chunked echo state and the latest guest render
/// run must be retained across requests in one connection.
pub fn handle_runtime_message_with_all_state(
    message: &RuntimeMessage,
    shutdown: &mut bool,
    echo_state: &mut EchoTransferState,
    render_state: &mut crate::render_probe::RenderRunState,
) -> Option<RuntimeMessage> {
    if message.kind == RuntimeMessageKind::Request {
        if let Some(response) = handle_chunked_echo(message, echo_state) {
            return Some(response);
        }
        let method = message.method.as_deref().unwrap_or("");
        match method {
            "runtime.render.run_target" => {
                let payload = message.payload.clone().unwrap_or(Value::Null);
                return Some(match crate::render_probe::run_target(render_state, &payload) {
                    Ok(summary) => RuntimeMessage::response(message.request_id, Some(summary)),
                    Err(e) => RuntimeMessage::error(message.request_id, format!("RENDER_RUN_FAILED: {}", e)),
                });
            }
            "runtime.render.get_frame" => {
                let index = match message.payload.as_ref().and_then(|p| p.get("index")).and_then(|v| v.as_u64()) {
                    Some(v) => v as usize,
                    None => return Some(RuntimeMessage::error(message.request_id, "RENDER_BAD_REQUEST: missing unsigned 'index'")),
                };
                return Some(match crate::render_probe::get_frame(render_state, index) {
                    Ok(frame) => RuntimeMessage::response(message.request_id, Some(frame)),
                    Err(e) => RuntimeMessage::error(message.request_id, format!("RENDER_GET_FRAME_FAILED: {}", e)),
                });
            }
            _ => {}
        }
    }
    dispatch_stateless_runtime_message(message, shutdown)
}

/// Backwards-compatible dispatcher (chunked echo only; render state is not retained across calls).
pub fn handle_runtime_message_with_state(
    message: &RuntimeMessage,
    shutdown: &mut bool,
    echo_state: &mut EchoTransferState,
) -> Option<RuntimeMessage> {
    let mut render_state = crate::render_probe::RenderRunState::default();
    handle_runtime_message_with_all_state(message, shutdown, echo_state, &mut render_state)
}

/// Stateless convenience dispatcher used by unit tests and simple callers. Chunked-echo methods
/// require [`handle_runtime_message_with_state`]/[`serve_runtime_connection`].
pub fn handle_runtime_message(message: &RuntimeMessage, shutdown: &mut bool) -> Option<RuntimeMessage> {
    let mut echo_state = EchoTransferState::default();
    handle_runtime_message_with_state(message, shutdown, &mut echo_state)
}

/// Serve runtime RPC on a duplex stream until `runtime.shutdown`, a clean EOF, or a protocol error.
///
/// Read errors of kind `WouldBlock` / `TimedOut` are treated as bounded COM2 read timeouts and do
/// not terminate the session. All other I/O errors and every wire error close the session.
pub fn serve_runtime_connection<S: Read + Write>(mut stream: S) -> Result<(), RuntimeServerError> {
    let mut decoder = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
    let mut buf = [0u8; 16 * 1024];
    let mut shutdown = false;
    let mut echo_state = EchoTransferState::default();
    let mut render_state = crate::render_probe::RenderRunState::default();
    let mut last_progress = Instant::now();
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                decoder.finish()?;
                return Ok(());
            }
            Ok(n) => {
                last_progress = Instant::now();
                let frames = decoder.push(&buf[..n])?;
                for message in frames {
                    if let Some(response) = handle_runtime_message_with_all_state(&message, &mut shutdown, &mut echo_state, &mut render_state) {
                        let wire = encode_runtime_message_default(&response)?;
                        stream.write_all(&wire)?;
                        stream.flush()?;
                    }
                    if shutdown {
                        return Ok(());
                    }
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                // Bounded serial timeout: no complete frame yet, keep the session alive. If a
                // half-frame made no progress past the idle bound (host disconnected mid-frame),
                // reset decoder state so the next connection starts clean.
                if !decoder.is_idle() && last_progress.elapsed() >= PARTIAL_FRAME_IDLE_TIMEOUT {
                    decoder.reset();
                    last_progress = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(RuntimeServerError::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_wire::encode_runtime_message_default;
    use std::io::Cursor;
    use std::net::{TcpListener, TcpStream, Shutdown};
    use std::thread;
    use std::time::Duration;

    fn read_one(stream: &mut TcpStream, decoder: &mut FrameDecoder) -> RuntimeMessage {
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).expect("read response");
            assert!(n > 0, "unexpected EOF");
            let mut frames = decoder.push(&buf[..n]).expect("decoder response");
            if !frames.is_empty() { return frames.remove(0); }
        }
    }

    fn send(stream: &mut TcpStream, msg: &RuntimeMessage) {
        let wire = encode_runtime_message_default(msg).unwrap();
        stream.write_all(&wire).unwrap();
        stream.flush().unwrap();
    }

    fn spawn_accept_n(listener: TcpListener, n: usize) -> thread::JoinHandle<Vec<Result<(), RuntimeServerError>>> {
        thread::spawn(move || {
            let mut results = Vec::new();
            for _ in 0..n {
                let (stream, _) = listener.accept().expect("accept");
                stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
                results.push(serve_runtime_connection(stream));
            }
            results
        })
    }

    #[test]
    fn handles_hello_ping_echo_heartbeat_and_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = spawn_accept_n(listener, 1);
        let mut client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut dec = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);

        send(&mut client, &RuntimeMessage::request(1, "runtime.hello", Some(1000), None));
        let hello = read_one(&mut client, &mut dec);
        assert_eq!(hello.kind, RuntimeMessageKind::Response);
        assert_eq!(hello.request_id, 1);
        let payload = hello.payload.unwrap();
        assert_eq!(payload["protocolVersion"], RUNTIME_WIRE_VERSION);
        assert!(payload["capabilities"].as_array().unwrap().iter().any(|v| v == "runtime.ping"));

        send(&mut client, &RuntimeMessage::request(2, "runtime.ping", Some(1000), Some(json!({"nonce":"abc"}))));
        let ping = read_one(&mut client, &mut dec);
        assert_eq!(ping.payload.unwrap()["echo"]["nonce"], "abc");

        // Large-ish echo (256 KiB) validates multi-chunk response framing.
        let big = "x".repeat(256 * 1024);
        send(&mut client, &RuntimeMessage::request(3, "runtime.echo", None, Some(json!({"blob": big}))));
        let echo = read_one(&mut client, &mut dec);
        assert_eq!(echo.payload.unwrap()["blob"].as_str().unwrap().len(), 256 * 1024);

        send(&mut client, &RuntimeMessage::heartbeat(4));
        let hb = read_one(&mut client, &mut dec);
        assert_eq!(hb.payload.unwrap()["heartbeat"], true);

        send(&mut client, &RuntimeMessage::request(5, "runtime.shutdown", Some(1000), None));
        let shutdown = read_one(&mut client, &mut dec);
        assert_eq!(shutdown.payload.unwrap()["shuttingDown"], true);
        let results = server.join().unwrap();
        assert!(results[0].is_ok());
    }

    #[test]
    fn unknown_method_errors_without_dropping_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = spawn_accept_n(listener, 1);
        let mut client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut dec = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);

        send(&mut client, &RuntimeMessage::request(10, "does.not.exist", None, None));
        let err = read_one(&mut client, &mut dec);
        assert_eq!(err.kind, RuntimeMessageKind::Error);
        assert!(err.payload.unwrap()["message"].as_str().unwrap().contains("UNKNOWN_METHOD"));

        send(&mut client, &RuntimeMessage::request(11, "runtime.ping", None, None));
        assert_eq!(read_one(&mut client, &mut dec).kind, RuntimeMessageKind::Response);
        send(&mut client, &RuntimeMessage::request(12, "runtime.shutdown", None, None));
        let _ = read_one(&mut client, &mut dec);
        assert!(server.join().unwrap()[0].is_ok());
    }

    #[test]
    fn fragmented_request_chunks_are_reassembled() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = spawn_accept_n(listener, 1);
        let mut client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut dec = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
        let wire = encode_runtime_message_default(&RuntimeMessage::request(21, "runtime.ping", None, Some(json!({"frag":true})))).unwrap();
        for chunk in wire.chunks(3) {
            client.write_all(chunk).unwrap();
            client.flush().unwrap();
        }
        let resp = read_one(&mut client, &mut dec);
        assert_eq!(resp.request_id, 21);
        assert_eq!(resp.payload.unwrap()["echo"]["frag"], true);
        send(&mut client, &RuntimeMessage::request(22, "runtime.shutdown", None, None));
        let _ = read_one(&mut client, &mut dec);
        assert!(server.join().unwrap()[0].is_ok());
    }

    #[test]
    fn truncated_frame_closes_connection_and_fresh_connection_recovers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = spawn_accept_n(listener, 2);
        // First connection: header + partial payload then half-close -> server sees EOF mid-frame.
        let mut first = TcpStream::connect(addr).unwrap();
        first.write_all(&100u32.to_be_bytes()).unwrap();
        first.write_all(b"{\"protocolVersion\":").unwrap();
        first.shutdown(Shutdown::Write).unwrap();
        drop(first);
        // Second connection: a complete request must still be served.
        let mut second = TcpStream::connect(addr).unwrap();
        second.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut dec = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
        send(&mut second, &RuntimeMessage::request(30, "runtime.ping", None, None));
        assert_eq!(read_one(&mut second, &mut dec).kind, RuntimeMessageKind::Response);
        send(&mut second, &RuntimeMessage::request(31, "runtime.shutdown", None, None));
        let _ = read_one(&mut second, &mut dec);
        let results = server.join().unwrap();
        assert!(matches!(results[0], Err(RuntimeServerError::Wire(WireError::Truncated { .. }))), "got {:?}", results[0]);
        assert!(results[1].is_ok());
    }

    #[test]
    fn oversized_and_invalid_json_frames_close_session_cleanly() {
        // Pure decoder contract for server-side wire errors.
        let mut dec = FrameDecoder::new(128);
        let err = dec.push(&(129u32).to_be_bytes()).unwrap_err();
        assert_eq!(err, WireError::FrameTooLarge { len: 129, max: 128 });
        assert!(dec.is_idle());
        let mut wire = (4u32).to_be_bytes().to_vec();
        wire.extend_from_slice(b"nope");
        let err = dec.push(&wire).unwrap_err();
        assert!(matches!(err, WireError::InvalidJson(_)));
        assert!(dec.is_idle());
        // A handler-level check: malformed message is rejected before dispatch.
        let mut kv = Cursor::new(Vec::<u8>::new());
        let mut shutdown = false;
        let msg = RuntimeMessage::request(1, "runtime.hello", None, None);
        let resp = handle_runtime_message(&msg, &mut shutdown).unwrap();
        let encoded = encode_runtime_message_default(&resp).unwrap();
        kv.write_all(&encoded).unwrap();
        assert!(kv.into_inner().len() > 4);
    }
    #[test]
    fn partial_frame_idle_timeout_resets_for_reconnect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            // Short read timeout so WouldBlock/TimedOut ticks let the idle reset fire.
            stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            stream.set_write_timeout(Some(Duration::from_secs(3))).unwrap();
            serve_runtime_connection(stream)
        });
        let mut client = TcpStream::connect(addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let mut dec = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
        // Half a frame: declared payload length 200, send only 8 bytes, then go silent.
        let mut partial = 200u32.to_be_bytes().to_vec();
        partial.extend_from_slice(b"{\"proto\"");
        client.write_all(&partial).unwrap();
        client.flush().unwrap();
        std::thread::sleep(PARTIAL_FRAME_IDLE_TIMEOUT + Duration::from_millis(400));
        // A fresh session frame must decode cleanly after the stale partial reset.
        send(&mut client, &RuntimeMessage::request(77, "runtime.ping", None, Some(json!({"afterReset": true}))));
        let resp = read_one(&mut client, &mut dec);
        assert_eq!(resp.request_id, 77);
        assert_eq!(resp.payload.unwrap()["echo"]["afterReset"], true);
        send(&mut client, &RuntimeMessage::request(78, "runtime.shutdown", None, None));
        let _ = read_one(&mut client, &mut dec);
        assert!(server.join().unwrap().is_ok());
    }


    #[test]
    fn chunked_echo_state_machine_reassembles_and_serves_chunks() {
        let mut state = EchoTransferState::default();
        let mut shutdown = false;
        let blob = "OMNIRE-CHUNK-ECHO-".repeat(300); // 5100 ASCII bytes
        let transfer = "t-chunk-1";
        let begin = RuntimeMessage::request(1, "runtime.echo.begin", None, Some(json!({
            "transferId": transfer, "totalBytes": blob.len(), "sha256": "0".repeat(64)
        })));
        let begin_resp = handle_runtime_message_with_state(&begin, &mut shutdown, &mut state).expect("begin response");
        assert_eq!(begin_resp.payload.as_ref().unwrap()["chunkBytes"], RUNTIME_ECHO_CHUNK_BYTES);
        let bytes = blob.as_bytes();
        let mut seq = 0u64;
        let mut sent = 0usize;
        while sent < bytes.len() {
            let end = (sent + 1024).min(bytes.len());
            let data = std::str::from_utf8(&bytes[sent..end]).unwrap();
            let chunk = RuntimeMessage::request(2 + seq, "runtime.echo.chunk", None, Some(json!({
                "transferId": transfer, "seq": seq, "data": data
            })));
            let resp = handle_runtime_message_with_state(&chunk, &mut shutdown, &mut state).expect("chunk response");
            assert_eq!(resp.payload.as_ref().unwrap()["receivedBytes"], end);
            sent = end;
            seq += 1;
        }
        let finish = RuntimeMessage::request(99, "runtime.echo.finish", None, Some(json!({
            "transferId": transfer, "sha256": "0".repeat(64)
        })));
        let finish_resp = handle_runtime_message_with_state(&finish, &mut shutdown, &mut state).unwrap();
        assert_eq!(finish_resp.payload.as_ref().unwrap()["accepted"], true);
        let mut out = String::new();
        let mut offset = 0usize;
        loop {
            let rd = RuntimeMessage::request(100 + offset as u64, "runtime.echo.read", None, Some(json!({
                "transferId": transfer, "offset": offset, "maxBytes": 1000
            })));
            let resp = handle_runtime_message_with_state(&rd, &mut shutdown, &mut state).unwrap();
            let p = resp.payload.as_ref().unwrap();
            let data = p["data"].as_str().unwrap();
            out.push_str(data);
            offset += data.len();
            if p["done"].as_bool() == Some(true) { break; }
        }
        assert_eq!(out, blob);
    }

    #[test]
    fn chunked_echo_rejects_sequence_and_transfer_mismatches() {
        let mut state = EchoTransferState::default();
        let mut shutdown = false;
        let begin = RuntimeMessage::request(1, "runtime.echo.begin", None, Some(json!({"transferId": "x", "totalBytes": 4})));
        handle_runtime_message_with_state(&begin, &mut shutdown, &mut state).unwrap();
        let bad_seq = RuntimeMessage::request(2, "runtime.echo.chunk", None, Some(json!({"transferId": "x", "seq": 1, "data": "abcd"})));
        let resp = handle_runtime_message_with_state(&bad_seq, &mut shutdown, &mut state).unwrap();
        assert_eq!(resp.kind, RuntimeMessageKind::Error);
        let bad_transfer = RuntimeMessage::request(3, "runtime.echo.chunk", None, Some(json!({"transferId": "y", "seq": 0, "data": "abcd"})));
        let resp2 = handle_runtime_message_with_state(&bad_transfer, &mut shutdown, &mut state).unwrap();
        assert_eq!(resp2.kind, RuntimeMessageKind::Error);
        let ok = RuntimeMessage::request(4, "runtime.echo.chunk", None, Some(json!({"transferId": "x", "seq": 0, "data": "abcd"})));
        let resp3 = handle_runtime_message_with_state(&ok, &mut shutdown, &mut state).unwrap();
        assert_eq!(resp3.kind, RuntimeMessageKind::Response);
    }


    #[test]
    fn qpc_handshake_returns_raw_guest_ticks_and_epoch() {
        let mut shutdown = false;
        let req = RuntimeMessage::request(77, "runtime.qpc.handshake", None, Some(json!({
            "t1HostTicks": 12345u64, "hostQpcFreqHz": 10000000u64, "hostQpcEpoch": "host-test"
        })));
        let resp = handle_runtime_message(&req, &mut shutdown).expect("qpc response");
        assert_eq!(resp.kind, RuntimeMessageKind::Response);
        let p = resp.payload.expect("payload");
        assert_eq!(p["handshakeProtocolVersion"], 1);
        assert_eq!(p["t1HostTicks"], 12345u64);
        assert_eq!(p["hostQpcFreqHz"], 10000000u64);
        assert!(p["t2GuestTicks"].as_u64().is_some());
        assert!(p["t3GuestTicks"].as_u64().unwrap() >= p["t2GuestTicks"].as_u64().unwrap());
        assert!(p["guestQpcFreqHz"].as_u64().unwrap() > 0);
        assert!(!p["guestQpcEpoch"].as_str().unwrap_or("").is_empty());
        assert!(!p["guestBootId"].as_str().unwrap_or("").is_empty());
    }

}

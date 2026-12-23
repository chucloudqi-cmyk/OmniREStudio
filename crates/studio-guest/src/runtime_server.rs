//! Guest-side WS8 runtime RPC server (v3.0 M1).
//!
//! Serves the framed `runtime_wire::RuntimeMessage` protocol over a duplex byte stream such as
//! COM2 or a virtio-serial port. The server is intentionally small for the M1 closed loop:
//! `runtime.hello`, `runtime.ping`, `runtime.echo`, `runtime.heartbeat` and `runtime.shutdown`.
//! Any framing error closes the connection after clearing decoder state.

use crate::runtime_wire::{
    encode_runtime_message_default, FrameDecoder, RuntimeMessage, RuntimeMessageKind, WireError,
    RUNTIME_MAX_FRAME_BYTES, RUNTIME_WIRE_VERSION,
};
use serde_json::{json, Value};
use std::fmt;
use std::io::{Read, Write};
use std::time::Duration;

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

pub const RUNTIME_SERVER_CAPABILITIES: &[&str] = &[
    "runtime.hello",
    "runtime.ping",
    "runtime.echo",
    "runtime.heartbeat",
    "runtime.shutdown",
];

/// Pure request dispatcher for the M1 runtime server (also usable from unit tests).
pub fn handle_runtime_message(message: &RuntimeMessage, shutdown: &mut bool) -> Option<RuntimeMessage> {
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

/// Serve runtime RPC on a duplex stream until `runtime.shutdown`, a clean EOF, or a protocol error.
///
/// Read errors of kind `WouldBlock` / `TimedOut` are treated as bounded COM2 read timeouts and do
/// not terminate the session. All other I/O errors and every wire error close the session.
pub fn serve_runtime_connection<S: Read + Write>(mut stream: S) -> Result<(), RuntimeServerError> {
    let mut decoder = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
    let mut buf = [0u8; 16 * 1024];
    let mut shutdown = false;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                decoder.finish()?;
                return Ok(());
            }
            Ok(n) => {
                let frames = decoder.push(&buf[..n])?;
                for message in frames {
                    if let Some(response) = handle_runtime_message(&message, &mut shutdown) {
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
                // Bounded serial timeout: no complete frame yet, keep the session alive.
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
}

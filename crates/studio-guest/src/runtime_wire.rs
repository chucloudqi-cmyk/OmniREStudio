//! WS8 runtime wire protocol skeleton (v3.0 M1).
//!
//! Wire framing is intentionally minimal and deterministic: a 4-byte big-endian payload length
//! followed by a UTF-8 JSON `RuntimeMessage`. Payloads are capped by `MAX_FRAME_BYTES` (16 MiB).
//! Any framing/protocol/JSON error clears decoder state immediately so the caller can close the
//! transport and reconnect without leaking partial-frame bytes.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Wire protocol revision for the WS8 runtime transport. Evidence schemas are versioned separately.
pub const RUNTIME_WIRE_VERSION: u32 = 1;
pub const FRAME_HEADER_BYTES: usize = 4;
pub const RUNTIME_MAX_FRAME_BYTES: usize = crate::MAX_FRAME_BYTES;
pub const MAX_RUNTIME_TIMEOUT_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMessageKind {
    Request,
    Response,
    Event,
    Heartbeat,
    Cancel,
    Error,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeMessage {
    pub protocol_version: u32,
    pub request_id: u64,
    pub kind: RuntimeMessageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

impl RuntimeMessage {
    pub fn request(request_id: u64, method: impl Into<String>, timeout_ms: Option<u64>, payload: Option<Value>) -> Self {
        Self { protocol_version: RUNTIME_WIRE_VERSION, request_id, kind: RuntimeMessageKind::Request, method: Some(method.into()), timeout_ms, payload }
    }

    pub fn response(request_id: u64, payload: Option<Value>) -> Self {
        Self { protocol_version: RUNTIME_WIRE_VERSION, request_id, kind: RuntimeMessageKind::Response, method: None, timeout_ms: None, payload }
    }

    pub fn event(method: impl Into<String>, payload: Option<Value>) -> Self {
        Self { protocol_version: RUNTIME_WIRE_VERSION, request_id: 0, kind: RuntimeMessageKind::Event, method: Some(method.into()), timeout_ms: None, payload }
    }

    pub fn heartbeat(request_id: u64) -> Self {
        Self { protocol_version: RUNTIME_WIRE_VERSION, request_id, kind: RuntimeMessageKind::Heartbeat, method: None, timeout_ms: None, payload: None }
    }

    pub fn cancel(request_id: u64) -> Self {
        Self { protocol_version: RUNTIME_WIRE_VERSION, request_id, kind: RuntimeMessageKind::Cancel, method: None, timeout_ms: None, payload: None }
    }

    pub fn error(request_id: u64, message: impl Into<String>) -> Self {
        Self { protocol_version: RUNTIME_WIRE_VERSION, request_id, kind: RuntimeMessageKind::Error, method: None, timeout_ms: None, payload: Some(serde_json::json!({"message": message.into()})) }
    }

    pub fn validate(&self) -> Result<(), WireError> {
        if self.protocol_version != RUNTIME_WIRE_VERSION {
            return Err(WireError::UnsupportedProtocol(self.protocol_version));
        }
        if self.kind == RuntimeMessageKind::Request {
            if self.request_id == 0 {
                return Err(WireError::InvalidMessage("request requires non-zero requestId".into()));
            }
            if self.method.as_deref().map(|m| m.trim().is_empty()).unwrap_or(true) {
                return Err(WireError::InvalidMessage("request requires non-empty method".into()));
            }
        }
        if self.kind == RuntimeMessageKind::Cancel && self.request_id == 0 {
            return Err(WireError::InvalidMessage("cancel requires non-zero requestId".into()));
        }
        if let Some(timeout_ms) = self.timeout_ms {
            if timeout_ms == 0 || timeout_ms > MAX_RUNTIME_TIMEOUT_MS {
                return Err(WireError::InvalidMessage(format!("timeoutMs {} outside 1..={}", timeout_ms, MAX_RUNTIME_TIMEOUT_MS)));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    InvalidLength(usize),
    FrameTooLarge { len: usize, max: usize },
    Truncated { needed: usize, got: usize, stage: &'static str },
    InvalidUtf8(String),
    InvalidJson(String),
    UnsupportedProtocol(u32),
    InvalidMessage(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::InvalidLength(len) => write!(f, "invalid wire frame length {} (must be > 0)", len),
            WireError::FrameTooLarge { len, max } => write!(f, "wire frame {} bytes exceeds MAX_FRAME_BYTES ({})", len, max),
            WireError::Truncated { needed, got, stage } => write!(f, "truncated wire frame: stage={} got={} needed={}", stage, got, needed),
            WireError::InvalidUtf8(e) => write!(f, "invalid UTF-8 in wire frame: {}", e),
            WireError::InvalidJson(e) => write!(f, "invalid JSON wire message: {}", e),
            WireError::UnsupportedProtocol(v) => write!(f, "unsupported runtime wire protocol version {} (expected {})", v, RUNTIME_WIRE_VERSION),
            WireError::InvalidMessage(e) => write!(f, "invalid wire message: {}", e),
        }
    }
}

impl std::error::Error for WireError {}

pub fn encode_runtime_message(message: &RuntimeMessage, max_frame_bytes: usize) -> Result<Vec<u8>, WireError> {
    message.validate()?;
    let payload = serde_json::to_vec(message).map_err(|e| WireError::InvalidJson(e.to_string()))?;
    if payload.is_empty() {
        return Err(WireError::InvalidLength(0));
    }
    if payload.len() > max_frame_bytes || payload.len() > u32::MAX as usize {
        return Err(WireError::FrameTooLarge { len: payload.len(), max: max_frame_bytes });
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_BYTES + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

pub fn encode_runtime_message_default(message: &RuntimeMessage) -> Result<Vec<u8>, WireError> {
    encode_runtime_message(message, RUNTIME_MAX_FRAME_BYTES)
}

pub fn decode_runtime_payload(payload: &[u8], max_frame_bytes: usize) -> Result<RuntimeMessage, WireError> {
    if payload.is_empty() {
        return Err(WireError::InvalidLength(0));
    }
    if payload.len() > max_frame_bytes {
        return Err(WireError::FrameTooLarge { len: payload.len(), max: max_frame_bytes });
    }
    let text = std::str::from_utf8(payload).map_err(|e| WireError::InvalidUtf8(e.to_string()))?;
    let message: RuntimeMessage = serde_json::from_str(text).map_err(|e| WireError::InvalidJson(e.to_string()))?;
    message.validate()?;
    Ok(message)
}

/// Incremental length-prefixed frame decoder.
///
/// The decoder never buffers more than `4 + max_frame_bytes`. On every error, all partial state
/// is cleared before returning, and `finish()` clears state after reporting a truncated frame.
#[derive(Debug, Clone)]
pub struct FrameDecoder {
    max_frame_bytes: usize,
    header: [u8; FRAME_HEADER_BYTES],
    header_len: usize,
    expected_len: Option<usize>,
    payload: Vec<u8>,
}

impl FrameDecoder {
    pub fn new(max_frame_bytes: usize) -> Self {
        Self { max_frame_bytes, header: [0u8; FRAME_HEADER_BYTES], header_len: 0, expected_len: None, payload: Vec::new() }
    }

    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    pub fn pending_bytes(&self) -> usize {
        self.header_len + self.payload.len()
    }

    pub fn is_idle(&self) -> bool {
        self.header_len == 0 && self.expected_len.is_none() && self.payload.is_empty()
    }

    pub fn reset(&mut self) {
        self.header_len = 0;
        self.expected_len = None;
        self.payload.clear();
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<RuntimeMessage>, WireError> {
        let mut frames = Vec::new();
        let mut index = 0usize;
        while index < chunk.len() {
            match self.expected_len {
                None => {
                    let need = FRAME_HEADER_BYTES - self.header_len;
                    let take = need.min(chunk.len() - index);
                    self.header[self.header_len..self.header_len + take].copy_from_slice(&chunk[index..index + take]);
                    self.header_len += take;
                    index += take;
                    if self.header_len == FRAME_HEADER_BYTES {
                        let len = u32::from_be_bytes(self.header) as usize;
                        if len == 0 {
                            self.reset();
                            return Err(WireError::InvalidLength(0));
                        }
                        if len > self.max_frame_bytes {
                            self.reset();
                            return Err(WireError::FrameTooLarge { len, max: self.max_frame_bytes });
                        }
                        self.expected_len = Some(len);
                        self.payload.clear();
                        self.payload.reserve(len.min(64 * 1024));
                    }
                }
                Some(len) => {
                    let remaining = len - self.payload.len();
                    let take = remaining.min(chunk.len() - index);
                    self.payload.extend_from_slice(&chunk[index..index + take]);
                    index += take;
                    if self.payload.len() == len {
                        let payload = std::mem::take(&mut self.payload);
                        let decoded = decode_runtime_payload(&payload, self.max_frame_bytes);
                        self.reset();
                        frames.push(decoded?);
                    }
                }
            }
        }
        Ok(frames)
    }

    /// Signal EOF / timeout / transport close. A clean idle decoder returns `Ok(())`; any partial
    /// header or payload is cleared and reported as `Truncated`.
    pub fn finish(&mut self) -> Result<(), WireError> {
        if self.is_idle() {
            return Ok(());
        }
        let got = self.header_len + self.payload.len();
        let needed = match self.expected_len {
            Some(len) => FRAME_HEADER_BYTES + len,
            None => FRAME_HEADER_BYTES,
        };
        let stage = if self.header_len < FRAME_HEADER_BYTES { "header" } else { "payload" };
        self.reset();
        Err(WireError::Truncated { needed, got, stage })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Scripted transport events for fault-injection at the framing boundary.
    #[derive(Debug, Clone)]
    enum FaultEvent {
        Data(Vec<u8>),
        Timeout,
        Reset,
    }

    fn drive_script(max_frame_bytes: usize, events: Vec<FaultEvent>) -> (Vec<RuntimeMessage>, Option<WireError>, bool) {
        let mut decoder = FrameDecoder::new(max_frame_bytes);
        let mut frames = Vec::new();
        for event in events {
            match event {
                FaultEvent::Data(bytes) => match decoder.push(&bytes) {
                    Ok(mut next) => frames.append(&mut next),
                    Err(err) => {
                        let idle = decoder.is_idle();
                        return (frames, Some(err), idle);
                    }
                },
                FaultEvent::Timeout | FaultEvent::Reset => {
                    let err = decoder.finish().err();
                    let idle = decoder.is_idle();
                    return (frames, err, idle);
                }
            }
        }
        let idle = decoder.is_idle();
        (frames, None, idle)
    }

    fn request_bytes(id: u64) -> Vec<u8> {
        let msg = RuntimeMessage::request(id, "runtime.hello", Some(5_000), Some(serde_json::json!({"transport":"virtio-serial-or-com2"})));
        encode_runtime_message(&msg, RUNTIME_MAX_FRAME_BYTES).unwrap()
    }

    #[test]
    fn runtime_message_roundtrip_byte_by_byte() {
        let msg = RuntimeMessage::request(42, "session.spawn", Some(30_000), Some(serde_json::json!({"target":"self"})));
        let wire = encode_runtime_message(&msg, RUNTIME_MAX_FRAME_BYTES).unwrap();
        let mut decoder = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
        let mut frames = Vec::new();
        for byte in &wire {
            frames.extend(decoder.push(std::slice::from_ref(byte)).unwrap());
        }
        assert_eq!(frames, vec![msg]);
        assert!(decoder.is_idle());
        decoder.finish().unwrap();
    }

    #[test]
    fn message_validation_rejects_bad_requests_and_timeouts() {
        let mut msg = RuntimeMessage::request(1, "ping", Some(100), None);
        assert!(msg.validate().is_ok());
        msg.method = Some("  ".into());
        assert!(matches!(msg.validate(), Err(WireError::InvalidMessage(_))));
        let mut bad_timeout = RuntimeMessage::heartbeat(0);
        bad_timeout.timeout_ms = Some(0);
        assert!(matches!(bad_timeout.validate(), Err(WireError::InvalidMessage(_))));
        assert!(matches!(RuntimeMessage::cancel(0).validate(), Err(WireError::InvalidMessage(_))));
    }

    #[test]
    fn exact_max_frame_is_accepted_and_one_byte_over_is_rejected() {
        let msg = RuntimeMessage::request(7, "echo", None, Some(serde_json::json!({"text":"x".repeat(128)})));
        let payload_len = serde_json::to_vec(&msg).unwrap().len();
        let wire = encode_runtime_message(&msg, payload_len).unwrap();
        assert!(encode_runtime_message(&msg, payload_len - 1).is_err());
        let mut decoder = FrameDecoder::new(payload_len);
        let frames = decoder.push(&wire).unwrap();
        assert_eq!(frames, vec![msg]);
        assert!(decoder.is_idle());
    }

    #[test]
    fn oversized_length_prefix_rejected_without_allocating_payload() {
        let mut wire = (1024u32 + 1).to_be_bytes().to_vec();
        wire.extend_from_slice(&[0u8; 8]);
        let mut decoder = FrameDecoder::new(1024);
        let err = decoder.push(&wire).unwrap_err();
        assert_eq!(err, WireError::FrameTooLarge { len: 1025, max: 1024 });
        assert!(decoder.is_idle(), "oversized frame must clear decoder state");
        assert_eq!(decoder.pending_bytes(), 0);
        // A fresh frame on the same decoder after reset/reconnect works.
        let msg = RuntimeMessage::heartbeat(9);
        let good = encode_runtime_message(&msg, 1024).unwrap();
        assert_eq!(decoder.push(&good).unwrap(), vec![msg]);
    }

    #[test]
    fn half_header_timeout_clears_state_and_new_decoder_recovers() {
        let wire = request_bytes(11);
        let (frames, err, idle) = drive_script(RUNTIME_MAX_FRAME_BYTES, vec![FaultEvent::Data(wire[..2].to_vec()), FaultEvent::Timeout]);
        assert!(frames.is_empty());
        assert!(matches!(err, Some(WireError::Truncated { stage: "header", .. })), "got {:?}", err);
        assert!(idle, "timeout must clear partial header");
        // Reconnect uses a fresh decoder and receives a complete frame.
        let mut fresh = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
        assert_eq!(fresh.push(&wire).unwrap().len(), 1);
    }

    #[test]
    fn half_payload_reset_clears_state_and_new_decoder_recovers() {
        let wire = request_bytes(12);
        let split = FRAME_HEADER_BYTES + (wire.len() - FRAME_HEADER_BYTES) / 2;
        let (frames, err, idle) = drive_script(RUNTIME_MAX_FRAME_BYTES, vec![FaultEvent::Data(wire[..split].to_vec()), FaultEvent::Reset]);
        assert!(frames.is_empty());
        assert!(matches!(err, Some(WireError::Truncated { stage: "payload", .. })), "got {:?}", err);
        assert!(idle, "transport reset must clear partial payload");
        let mut fresh = FrameDecoder::new(RUNTIME_MAX_FRAME_BYTES);
        assert_eq!(fresh.push(&wire).unwrap().len(), 1);
    }

    #[test]
    fn invalid_json_utf8_and_protocol_errors_clear_partial_state() {
        let mut decoder = FrameDecoder::new(256);
        // Invalid JSON
        let bad_json = b"not-json";
        let mut wire = (bad_json.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(bad_json);
        assert!(matches!(decoder.push(&wire), Err(WireError::InvalidJson(_))));
        assert!(decoder.is_idle());
        // Invalid UTF-8
        let bad_utf8 = [0xffu8, 0xfe];
        let mut wire = (bad_utf8.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&bad_utf8);
        assert!(matches!(decoder.push(&wire), Err(WireError::InvalidUtf8(_))));
        assert!(decoder.is_idle());
        // Wrong protocol version
        let wrong = RuntimeMessage { protocol_version: 999, ..RuntimeMessage::heartbeat(1) };
        let payload = serde_json::to_vec(&wrong).unwrap();
        let mut wire = (payload.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&payload);
        assert_eq!(decoder.push(&wire).unwrap_err(), WireError::UnsupportedProtocol(999));
        assert!(decoder.is_idle());
        // Zero length
        assert_eq!(decoder.push(&0u32.to_be_bytes()).unwrap_err(), WireError::InvalidLength(0));
        assert!(decoder.is_idle());
    }

    #[test]
    fn scripted_fault_matrix_closes_session_and_fresh_decoder_stays_clean() {
        let good = encode_runtime_message(&RuntimeMessage::heartbeat(77), 512).unwrap();
        let bad_json = b"{\"broken\"";
        let mut bad_json_frame = (bad_json.len() as u32).to_be_bytes().to_vec();
        bad_json_frame.extend_from_slice(bad_json);
        let mut over = (513u32).to_be_bytes().to_vec();
        over.extend_from_slice(&[0u8; 16]);
        let cases: Vec<(&str, Vec<FaultEvent>)> = vec![
            ("partial-header-timeout", vec![FaultEvent::Data(good[..1].to_vec()), FaultEvent::Timeout]),
            ("partial-payload-timeout", vec![FaultEvent::Data(good[..good.len() - 3].to_vec()), FaultEvent::Timeout]),
            ("partial-payload-reset", vec![FaultEvent::Data(good[..FRAME_HEADER_BYTES + 1].to_vec()), FaultEvent::Reset]),
            ("oversize-frame", vec![FaultEvent::Data(over)]),
            ("invalid-json", vec![FaultEvent::Data(bad_json_frame)]),
        ];
        for (name, events) in cases {
            let (_, err, idle) = drive_script(512, events);
            assert!(err.is_some(), "{} should surface a wire error", name);
            assert!(idle, "{} should clear decoder state", name);
            let mut fresh = FrameDecoder::new(512);
            assert_eq!(fresh.push(&good).unwrap(), vec![RuntimeMessage::heartbeat(77)], "{} fresh decoder failed", name);
        }
    }
}

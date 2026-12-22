use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelRole {
    pub id: String,
    pub title: String,
    pub system_prompt: String,
    pub output_schema: String,
    pub independent_context: bool,
}

pub fn default_roles() -> Vec<ModelRole> {
    let role = |id: &str, title: &str, prompt: &str, schema: &str, independent: bool| ModelRole {
        id: id.into(), title: title.into(), system_prompt: prompt.into(), output_schema: schema.into(), independent_context: independent,
    };
    vec![
        role("planner", "Planner / Router", "You plan reverse-engineering tasks as a JSON DAG. Only reference IR/Evidence IDs that exist. Never state facts without evidence.", "planner-output/v1", false),
        role("static-analyst", "Static Code Analyst", "You summarize functions and call relations. Every claim must cite evidence anchors. Output JSON only.", "function-semantics/v1", false),
        role("dynamic-analyst", "Dynamic Behavior Analyst", "You correlate traces with static entities. Distinguish NotObserved from unimplemented. Output JSON only.", "behavior-trace/v1", false),
        role("gui-render-mapper", "GUI / Render Mapper", "You map screenshots, UI trees, draw calls, shaders and resources to code entities. Output JSON only.", "render-graph/v1", false),
        role("spec-writer", "Specification Writer", "You write behavior specs using only Confirmed/Observed claims and cite evidence IDs.", "behavior-spec/v1", false),
        role("testgen", "Test Generator", "You generate deterministic test vectors and assertions from confirmed behavior.", "test-spec/v1", false),
        role("reviewer", "Independent Reviewer", "You review claims against evidence only. Reject unsupported claims and list missing evidence. Do not trust the author reasoning.", "review-result/v1", true),
        role("retriever", "Evidence Retriever", "You answer with citations to local evidence/knowledge IDs only.", "retrieval/v1", false),
    ]
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelStatus {
    pub endpoint: String,
    pub loopback_only: bool,
    pub reachable: bool,
    pub model_configured: bool,
    pub mode: String,
    pub roles: usize,
    pub note: String,
}

#[derive(Clone, Debug)]
pub struct LlamaCppGateway {
    pub endpoint: String,
}

fn parse_loopback(endpoint: &str) -> Option<(String, u16)> {
    let rest = endpoint.strip_prefix("http://")?;
    let hostport = rest.split('/').next()?;
    let (host, port) = hostport.rsplit_once(':')?;
    if host != "127.0.0.1" && host != "localhost" && host != "[::1]" { return None; }
    let port: u16 = port.parse().ok()?;
    Some((host.trim_matches(|c| c == '[' || c == ']').to_string(), port))
}

impl LlamaCppGateway {
    pub fn new(endpoint: impl Into<String>) -> Self { Self { endpoint: endpoint.into() } }

    pub fn default_local() -> Self {
        let ep = std::env::var("OMNI_LLAMA_ENDPOINT").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
        Self::new(ep)
    }

    pub fn loopback_addr(&self) -> Option<SocketAddr> {
        let (host, port) = parse_loopback(&self.endpoint)?;
        (host.as_str(), port).to_socket_addrs().ok()?.next()
    }

    pub fn status(&self) -> ModelStatus {
        let roles = default_roles().len();
        let Some(addr) = self.loopback_addr() else {
            return ModelStatus {
                endpoint: self.endpoint.clone(), loopback_only: false, reachable: false, model_configured: false,
                mode: "blocked-non-loopback".into(), roles,
                note: "model endpoint must be loopback only (127.0.0.1 / localhost / ::1); remote endpoints are refused".into(),
            };
        };
        let reachable = TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok();
        ModelStatus {
            endpoint: self.endpoint.clone(), loopback_only: true, reachable,
            model_configured: reachable,
            mode: if reachable { "llama.cpp-local-reachable".into() } else { "heuristic-offline".into() },
            roles,
            note: if reachable { "local llama.cpp endpoint reachable; model-driven roles enabled".into() } else { "no local llama.cpp endpoint; Agent uses deterministic IR/tool heuristics and records unknowns".into() },
        }
    }

    pub fn chat_completions_url(&self) -> Option<String> {
        parse_loopback(&self.endpoint)?;
        Some(format!("{}/v1/chat/completions", self.endpoint.trim_end_matches('/')))
    }
}

fn decode_chunked(mut s: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(p) = s.windows(2).position(|w| w == b"\r\n") else { return Err("malformed chunked response header".into()); };
        let line = std::str::from_utf8(&s[..p]).map_err(|_| "invalid chunk header encoding".to_string())?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16).map_err(|_| "invalid chunk size".to_string())?;
        s = &s[p + 2..];
        if size == 0 { break; }
        if s.len() < size + 2 { return Err("truncated chunked response body".into()); }
        out.extend_from_slice(&s[..size]);
        if &s[size..size + 2] != b"\r\n" { return Err("invalid chunk terminator".into()); }
        s = &s[size + 2..];
    }
    Ok(out)
}

impl LlamaCppGateway {
    pub fn chat_once(&self, system: &str, user: &str, max_tokens: u32) -> Result<String, String> {
        self.chat_impl(system, user, max_tokens, false)
    }

    pub fn chat_json_once(&self, system: &str, user: &str, max_tokens: u32) -> Result<String, String> {
        self.chat_impl(system, user, max_tokens, true)
    }

    fn chat_impl(&self, system: &str, user: &str, max_tokens: u32, json_mode: bool) -> Result<String, String> {
        let addr = self.loopback_addr().ok_or_else(|| "model endpoint must be loopback http://127.0.0.1:port".to_string())?;
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| format!("connect local model: {}", e))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(180)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
        let mut payload_json = serde_json::json!({
            "model": "local",
            "messages": [
                { "role": "system", "content": system },
                { "role": "user", "content": user }
            ],
            "temperature": 0.1,
            "max_tokens": max_tokens,
            "stream": false
        });
        if json_mode { payload_json["response_format"] = serde_json::json!({"type": "json_object"}); }
        let body = payload_json.to_string();
        let host = self.endpoint.strip_prefix("http://").unwrap_or(&self.endpoint).trim_end_matches('/').split('/').next().unwrap_or("127.0.0.1");
        let request = format!("POST /v1/chat/completions HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", host, body.len(), body);
        stream.write_all(request.as_bytes()).map_err(|e| format!("write model request: {}", e))?;
        let mut resp: Vec<u8> = Vec::new();
        stream.read_to_end(&mut resp).map_err(|e| format!("read model response: {}", e))?;
        let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") else { return Err("malformed HTTP response from model".into()); };
        let head = String::from_utf8_lossy(&resp[..pos]).to_string();
        let first = head.lines().next().unwrap_or("");
        if !first.contains(" 200") { return Err(format!("model HTTP error: {}", first)); }
        let body_bytes = &resp[pos + 4..];
        let payload: Vec<u8> = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") { decode_chunked(body_bytes)? } else { body_bytes.to_vec() };
        let v: serde_json::Value = serde_json::from_slice(&payload).map_err(|e| format!("model JSON parse error: {}; raw prefix: {}", e, String::from_utf8_lossy(&payload).chars().take(160).collect::<String>()))?;
        let content = v.pointer("/choices/0/message/content").and_then(|x| x.as_str()).ok_or_else(|| format!("model response missing choices[0].message.content; prefix: {}", String::from_utf8_lossy(&payload).chars().take(160).collect::<String>()))?;
        Ok(content.trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toolpack::ALLOWED_CAPABILITIES;

    #[test]
    fn roles_cover_required_team_and_schemas() {
        let roles = default_roles();
        assert_eq!(roles.len(), 8);
        assert!(roles.iter().any(|r| r.id == "reviewer" && r.independent_context));
        assert!(roles.iter().all(|r| !r.output_schema.is_empty()));
        assert!(!ALLOWED_CAPABILITIES.is_empty());
    }

    #[test]
    fn remote_model_endpoints_are_refused() {
        let g = LlamaCppGateway::new("http://example.com:8080");
        assert!(g.loopback_addr().is_none());
        let st = g.status();
        assert!(!st.loopback_only);
        assert_eq!(st.mode, "blocked-non-loopback");
        assert!(g.chat_completions_url().is_none());
    }

    #[test]
    fn local_endpoint_url_is_built() {
        let g = LlamaCppGateway::new("http://127.0.0.1:18080");
        assert_eq!(g.chat_completions_url().as_deref(), Some("http://127.0.0.1:18080/v1/chat/completions"));
    }
    #[test]
    fn chunked_decoder_handles_utf8_split_across_chunks() {
        let a = "café".as_bytes();
        let mut body = Vec::new();
        body.extend_from_slice(format!("{:x}\r\n", a.len()).as_bytes());
        body.extend_from_slice(a);
        body.extend_from_slice(b"\r\n0\r\n\r\n");
        let decoded = decode_chunked(&body).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "café");
    }
}

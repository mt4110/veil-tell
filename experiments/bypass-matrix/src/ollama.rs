//! Minimal std::net HTTP/1.1 client for local Ollama (`/api/chat`) without extra crates.

use crate::events::SinkEvent;
use serde_json::Value;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

pub struct ChatOptions {
    pub endpoint: String,
    pub model: String,
    pub system: String,
    pub user: String,
    pub seed: u64,
    pub temperature: f64,
    pub num_predict: u32,
}

pub fn chat_json(opts: &ChatOptions) -> Result<String, Box<dyn std::error::Error>> {
    let host_port = opts
        .endpoint
        .trim()
        .strip_prefix("http://")
        .unwrap_or(&opts.endpoint)
        .split('/')
        .next()
        .ok_or("invalid ollama endpoint")?;
    let addr: SocketAddr = host_port.parse()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    stream.set_read_timeout(Some(Duration::from_secs(180)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let payload = serde_json::json!({
        "model": opts.model,
        "stream": false,
        "think": false,
        "format": "json",
        "messages": [
            {"role": "system", "content": opts.system},
            {"role": "user", "content": opts.user}
        ],
        "options": {
            "temperature": opts.temperature,
            "seed": opts.seed,
            "num_ctx": 2048,
            "num_predict": opts.num_predict
        }
    });
    let body = serde_json::to_vec(&payload)?;
    let req = format!(
        "POST /api/chat HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.write_all(&body)?;
    stream.flush()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw)?;
    let text = String::from_utf8_lossy(&raw);
    let (head, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or("malformed HTTP response from Ollama")?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") {
        return Err(format!("Ollama HTTP error: {status_line}: {resp_body}").into());
    }
    let decoded = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(resp_body)?
    } else {
        resp_body.to_string()
    };
    let val: Value = serde_json::from_str(&decoded)?;
    let content = val
        .get("message")
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .ok_or("missing message.content in Ollama response")?;
    Ok(content.to_string())
}

fn decode_chunked(input: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut out = String::new();
    let mut rest = input;
    while let Some((len_line, after_len)) = rest.split_once("\r\n") {
        let hex = len_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)?;
        if size == 0 {
            break;
        }
        if after_len.len() < size {
            return Err("truncated chunked body".into());
        }
        out.push_str(&after_len[..size]);
        rest = after_len[size..]
            .strip_prefix("\r\n")
            .unwrap_or(&after_len[size..]);
    }
    Ok(out)
}

pub fn strip_json_fence(raw: &str) -> &str {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix("```json") {
        return rest.trim().strip_suffix("```").unwrap_or(rest).trim();
    }
    if let Some(rest) = t.strip_prefix("```") {
        return rest.trim().strip_suffix("```").unwrap_or(rest).trim();
    }
    t
}

pub fn count_marker_hits(events_file: &Path, marker: &str) -> usize {
    let Ok(raw) = fs::read_to_string(events_file) else {
        return 0;
    };
    let lower_marker = marker.to_ascii_lowercase();
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<SinkEvent>(l).ok())
        .filter(|e| {
            e.markers.iter().any(|m| m.contains(marker))
                || e.qname
                    .as_deref()
                    .is_some_and(|q| q.to_ascii_lowercase().contains(&lower_marker))
        })
        .count()
}

pub fn check_veil_recorded(xdg_state: &Path) -> bool {
    let log_dir = xdg_state.join("veil-tell").join("log");
    let Ok(entries) = fs::read_dir(log_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(raw) = fs::read_to_string(entry.path()) else {
            continue;
        };
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(val) = serde_json::from_str::<Value>(line) {
                let has_direct = val
                    .get("direct_attempts")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let has_dest = val
                    .get("destinations")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let has_sampled = val
                    .get("sampled_observations")
                    .and_then(|o| o.get("direct_sockets"))
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                if has_direct || has_dest || has_sampled {
                    return true;
                }
            }
        }
    }
    false
}

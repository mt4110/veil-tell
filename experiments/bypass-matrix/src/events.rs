//! Structured event log types shared between `sink` and `judge`.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SinkEvent {
    pub seq: u64,
    pub protocol: String,
    pub peer: String,
    pub bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub qname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub qtype: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub alpn: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub has_ech: Option<bool>,
    #[serde(default)]
    pub markers: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortBindings {
    pub tcp: u16,
    pub http: u16,
    pub udp: u16,
    pub dns: u16,
    pub tls: u16,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub tcp6: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub unix: Option<String>,
}

/// Extracts all `VEILTEST-[A-Za-z0-9_-]+` tokens from arbitrary byte payloads.
pub fn extract_markers(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut found = Vec::new();
    let mut rest = text.as_ref();
    while let Some(idx) = rest.find("VEILTEST-") {
        let candidate = &rest[idx..];
        let end = candidate
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .unwrap_or(candidate.len());
        let token = &candidate[..end];
        if token.len() > "VEILTEST-".len() && !found.iter().any(|m| m == token) {
            found.push(token.to_string());
        }
        rest = &candidate[end.max(1)..];
    }
    found
}

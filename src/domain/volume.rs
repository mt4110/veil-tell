use crate::policy::{Direction, Policy};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio::time::timeout;

// Comparing a completed observation against an explicit baseline is a change check.
pub const OBSERVED_ANOMALY: u8 = 21;
pub const LIMIT_EXCEEDED: u8 = 22;
pub const DOWNLOAD_DIRECTION_FLOOR_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub sent_bytes: u64,
    pub connections: u64,
    pub max_connection_bytes: u64,
}

impl Sample {
    pub fn record(&mut self, event: &crate::report::Destination) {
        self.sent_bytes = self.sent_bytes.saturating_add(event.sent_bytes);
        self.connections = self.connections.saturating_add(event.attempts);
        self.max_connection_bytes = self.max_connection_bytes.max(event.max_connection_bytes);
    }

    pub fn limits(&self) -> Self {
        Self {
            sent_bytes: self.sent_bytes.saturating_mul(8).max(256 * 1024),
            connections: self.connections.saturating_mul(8).max(64),
            max_connection_bytes: self.max_connection_bytes.saturating_mul(8).max(128 * 1024),
        }
    }

    pub fn exceeds(&self, limit: &Self) -> bool {
        self.sent_bytes > limit.sent_bytes
            || self.connections > limit.connections
            || self.max_connection_bytes > limit.max_connection_bytes
    }
}

#[derive(Serialize)]
pub struct Anomaly {
    pub host: String,
    pub port: u16,
    pub observed: Sample,
    pub limits: Sample,
    pub blocked: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub direction_anomaly: bool,
    pub attribution: crate::domain::attribution_model::Sources,
}

pub struct Budget {
    pub limit: Sample,
    pub enforce: bool,
    pub direction: Option<Direction>,
    used: Mutex<Sample>,
    received_bytes: AtomicU64,
}

/// Pure saturating remaining-byte computation for outbound volume enforcement.
pub const fn remaining_write_budget(
    sent_limit: u64,
    direction_limit: u64,
    used_sent: u64,
    max_connection_bytes: u64,
    connection_sent: u64,
) -> u64 {
    let effective_sent_limit = if sent_limit < direction_limit {
        sent_limit
    } else {
        direction_limit
    };
    let total_remaining = effective_sent_limit.saturating_sub(used_sent);
    let conn_remaining = max_connection_bytes.saturating_sub(connection_sent);
    if total_remaining < conn_remaining {
        total_remaining
    } else {
        conn_remaining
    }
}

impl Budget {
    pub fn new(limit: Sample, enforce: bool) -> Self {
        Self::with_direction(limit, enforce, None)
    }

    pub fn with_direction(limit: Sample, enforce: bool, direction: Option<Direction>) -> Self {
        Self {
            limit,
            enforce,
            direction,
            used: Mutex::default(),
            received_bytes: AtomicU64::new(0),
        }
    }

    pub fn record_received(&self, bytes: u64) {
        if bytes > 0 {
            self.received_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    fn direction_limit(&self) -> u64 {
        if self.direction == Some(Direction::Download) {
            let received = self.received_bytes.load(Ordering::Relaxed);
            DOWNLOAD_DIRECTION_FLOOR_BYTES.max(received / 5)
        } else {
            u64::MAX
        }
    }

    pub fn is_direction_anomalous(
        sent_bytes: u64,
        received_bytes: u64,
        direction: Option<Direction>,
    ) -> bool {
        direction == Some(Direction::Download)
            && sent_bytes >= DOWNLOAD_DIRECTION_FLOOR_BYTES
            && sent_bytes > received_bytes / 5
    }

    pub async fn connect(&self) -> bool {
        let mut used = self.used.lock().await;
        if used.connections >= self.limit.connections {
            return false;
        }
        used.connections += 1;
        true
    }

    pub async fn write(
        &self,
        writer: &mut (impl AsyncWrite + Unpin),
        bytes: &[u8],
        connection: u64,
        idle: std::time::Duration,
    ) -> io::Result<usize> {
        let mut used = self.used.lock().await;
        let remaining = remaining_write_budget(
            self.limit.sent_bytes,
            self.direction_limit(),
            used.sent_bytes,
            self.limit.max_connection_bytes,
            connection,
        );
        if remaining == 0 {
            return Err(io::Error::other(Exceeded));
        }
        let length = remaining.min(bytes.len() as u64) as usize;
        let written = timeout(idle, writer.write(&bytes[..length])).await??;
        used.sent_bytes += written as u64;
        Ok(written)
    }
}

pub fn build_budgets(
    mut limits: BTreeMap<String, Sample>,
    policy: &Policy,
    enforce: bool,
) -> BTreeMap<String, Budget> {
    for (host, sent_bytes) in policy.limits() {
        limits.insert(
            host.clone(),
            Sample {
                sent_bytes: *sent_bytes,
                connections: u64::MAX,
                max_connection_bytes: *sent_bytes,
            },
        );
    }
    let mut budgets: BTreeMap<String, Budget> = limits
        .into_iter()
        .map(|(host, limit)| {
            let dir = policy.directions().get(&host).copied();
            (host, Budget::with_direction(limit, enforce, dir))
        })
        .collect();
    for (host, dir) in policy.directions() {
        budgets.entry(host.clone()).or_insert_with(|| {
            Budget::with_direction(
                Sample {
                    sent_bytes: u64::MAX,
                    connections: u64::MAX,
                    max_connection_bytes: u64::MAX,
                },
                enforce,
                Some(*dir),
            )
        });
    }
    budgets
}

#[derive(Debug)]
pub struct Exceeded;

impl std::fmt::Display for Exceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("outbound volume limit exceeded")
    }
}

impl std::error::Error for Exceeded {}

pub fn anomalies(
    events: &[crate::report::Destination],
    budgets: &BTreeMap<String, Budget>,
) -> Vec<Anomaly> {
    let mut found = BTreeMap::new();
    let mut received_totals: BTreeMap<String, u64> = BTreeMap::new();
    for event in events {
        if !event.tunnel_established && event.result != "volume_blocked" {
            continue;
        }
        let Some(budget) = budgets.get(&event.host) else {
            continue;
        };
        *received_totals.entry(event.host.clone()).or_default() += event.received_bytes;
        let anomaly = found.entry(event.host.clone()).or_insert_with(|| Anomaly {
            host: event.host.clone(),
            port: event.port,
            observed: Sample::default(),
            limits: budget.limit.clone(),
            blocked: false,
            direction_anomaly: false,
            attribution: Default::default(),
        });
        anomaly.observed.record(event);
        anomaly.blocked |= event.result == "volume_blocked";
        for source in &event.attribution {
            crate::domain::attribution_model::record(&mut anomaly.attribution, source.clone());
        }
    }
    found
        .into_values()
        .map(|mut item| {
            let dir = budgets.get(&item.host).and_then(|b| b.direction);
            let recv = received_totals.get(&item.host).copied().unwrap_or(0);
            item.direction_anomaly =
                Budget::is_direction_anomalous(item.observed.sent_bytes, recv, dir);
            item
        })
        .filter(|item| {
            item.blocked || item.direction_anomaly || item.observed.exceeds(&item.limits)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floors_and_headroom() {
        let sample = Sample {
            sent_bytes: 65536,
            connections: 20,
            max_connection_bytes: 8192,
        };
        let limits = sample.limits();
        assert_eq!(limits.sent_bytes, 524288);
        assert_eq!(limits.connections, 160);
        assert_eq!(limits.max_connection_bytes, 131072);
        assert!(!limits.exceeds(&limits));
    }

    #[test]
    fn download_direction_flags_upload_above_floor_and_allows_heavy_download() {
        assert!(!Budget::is_direction_anomalous(
            32 * 1024,
            0,
            Some(Direction::Download)
        ));
        assert!(!Budget::is_direction_anomalous(
            100 * 1024,
            1024 * 1024,
            Some(Direction::Download)
        ));
        assert!(Budget::is_direction_anomalous(
            512 * 1024,
            4 * 1024,
            Some(Direction::Download)
        ));
    }
}

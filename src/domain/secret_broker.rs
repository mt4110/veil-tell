//! Secret Broker FD Protocol v1 (`veil-secret-broker-req-v1` / `veil-secret-broker-res-v1`).
//!
//! Pure domain types and fail-closed validation for short-lived secret leases
//! injected into `veil-tell env-run` without writing plaintext `.env` files to disk.

use crate::{Result, error};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const BROKER_REQ_SCHEMA_V1: &str = "veil-secret-broker-req-v1";
pub const BROKER_RES_SCHEMA_V1: &str = "veil-secret-broker-res-v1";
pub const DEFAULT_BROKER_TIMEOUT_MS: u64 = 5_000;
pub const MIN_BROKER_TIMEOUT_MS: u64 = 100;
pub const MAX_BROKER_TIMEOUT_MS: u64 = 60_000;
pub const DEFAULT_MAX_TTL_SECS: u64 = 300;
pub const MIN_MAX_TTL_SECS: u64 = 1;
pub const MAX_MAX_TTL_SECS: u64 = 86_400;
pub const MAX_CLOCK_SKEW_SECS: u64 = 60;
pub const MAX_BROKER_PAYLOAD_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretProviderTier {
    HwKeychain,
    HwTpm2,
    CloudKms,
    SwEphemeral,
}

impl SecretProviderTier {
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::HwKeychain | Self::HwTpm2)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HwKeychain => "hw_keychain",
            Self::HwTpm2 => "hw_tpm2",
            Self::CloudKms => "cloud_kms",
            Self::SwEphemeral => "sw_ephemeral",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretBrokerRequest {
    pub schema: String,
    pub scope: String,
    pub max_ttl_secs: u64,
    pub requested_at_unix: u64,
}

impl SecretBrokerRequest {
    pub fn new(scope: &str, max_ttl_secs: u64, requested_at_unix: u64) -> Result<Self> {
        validate_scope(scope)?;
        validate_max_ttl_secs(max_ttl_secs)?;
        Ok(Self {
            schema: BROKER_REQ_SCHEMA_V1.to_string(),
            scope: scope.to_string(),
            max_ttl_secs,
            requested_at_unix,
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SecretBrokerResponse {
    pub schema: String,
    pub scope: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub ttl_secs: u64,
    pub provider_tier: SecretProviderTier,
    pub secrets: BTreeMap<String, String>,
}

/// Validated secret lease whose secret byte buffers are zeroized on drop.
pub struct ValidatedBrokerLease {
    pub scope: String,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub ttl_secs: u64,
    pub provider_tier: SecretProviderTier,
    secrets: BTreeMap<String, Vec<u8>>,
}

impl ValidatedBrokerLease {
    pub fn secrets(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.secrets
    }

    /// Moves the secret map out so the caller can store it in another
    /// `Drop`-zeroizing container without duplicating secret bytes.
    pub fn take_secrets(&mut self) -> BTreeMap<String, Vec<u8>> {
        std::mem::take(&mut self.secrets)
    }
}

impl Drop for ValidatedBrokerLease {
    fn drop(&mut self) {
        wipe_byte_map(&mut self.secrets);
    }
}

pub fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

pub fn wipe_byte_map(map: &mut BTreeMap<String, Vec<u8>>) {
    for buf in map.values_mut() {
        wipe_bytes(buf);
    }
    map.clear();
}

fn wipe_string_map(map: &mut BTreeMap<String, String>) {
    let entries = std::mem::take(map);
    for (_, val) in entries {
        let mut bytes = val.into_bytes();
        wipe_bytes(&mut bytes);
    }
}

/// Pure byte-level scope validation (1..=128 bytes of `[A-Za-z0-9._:/-]`).
pub fn validate_scope_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')) {
            return false;
        }
        i += 1;
    }
    true
}

pub fn validate_scope(scope: &str) -> Result<()> {
    if !validate_scope_bytes(scope.as_bytes()) {
        return Err(error(format!("invalid secret broker scope: {scope}")));
    }
    Ok(())
}

/// Pure byte-level environment key validation (1..=128 bytes of `[A-Za-z_][A-Za-z0-9_]*`).
pub fn validate_env_key_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit());
        if !ok {
            return false;
        }
        i += 1;
    }
    true
}

pub fn validate_env_key(key: &str) -> Result<()> {
    if !validate_env_key_bytes(key.as_bytes()) {
        return Err(error(format!("env-run invalid environment key: {key}")));
    }
    Ok(())
}

pub fn validate_broker_timeout_ms(timeout_ms: u64) -> Result<u64> {
    if !(MIN_BROKER_TIMEOUT_MS..=MAX_BROKER_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(error(format!(
            "--broker-timeout-ms must be between {MIN_BROKER_TIMEOUT_MS} and {MAX_BROKER_TIMEOUT_MS}, got {timeout_ms}"
        )));
    }
    Ok(timeout_ms)
}

pub fn validate_max_ttl_secs(max_ttl_secs: u64) -> Result<u64> {
    if !(MIN_MAX_TTL_SECS..=MAX_MAX_TTL_SECS).contains(&max_ttl_secs) {
        return Err(error(format!(
            "--max-ttl-secs must be between {MIN_MAX_TTL_SECS} and {MAX_MAX_TTL_SECS}, got {max_ttl_secs}"
        )));
    }
    Ok(max_ttl_secs)
}

/// Returns true if `raw` parses as a JSON object whose `"schema"` field equals
/// [`BROKER_RES_SCHEMA_V1`].
pub fn looks_like_broker_response(raw: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        return false;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return false;
    };
    val.get("schema").and_then(|s| s.as_str()) == Some(BROKER_RES_SCHEMA_V1)
}

pub fn parse_and_validate_broker_response(
    raw: &[u8],
    expected_scope: &str,
    max_ttl_secs: u64,
    now_unix: u64,
    require_hw_provider: bool,
) -> Result<ValidatedBrokerLease> {
    validate_scope(expected_scope)?;
    parse_and_validate_inner(
        raw,
        Some(expected_scope),
        max_ttl_secs,
        now_unix,
        require_hw_provider,
    )
}

pub fn parse_and_validate_broker_response_any_scope(
    raw: &[u8],
    max_ttl_secs: u64,
    now_unix: u64,
    require_hw_provider: bool,
) -> Result<ValidatedBrokerLease> {
    parse_and_validate_inner(raw, None, max_ttl_secs, now_unix, require_hw_provider)
}

fn parse_and_validate_inner(
    raw: &[u8],
    expected_scope: Option<&str>,
    max_ttl_secs: u64,
    now_unix: u64,
    require_hw_provider: bool,
) -> Result<ValidatedBrokerLease> {
    validate_max_ttl_secs(max_ttl_secs)?;
    if raw.len() > MAX_BROKER_PAYLOAD_BYTES {
        return Err(error("secret broker response exceeds 256 KiB limit"));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| error("secret broker response must be valid UTF-8"))?;
    let mut resp: SecretBrokerResponse = serde_json::from_str(text.trim())
        .map_err(|e| error(format!("secret broker response JSON parse failed: {e}")))?;

    let validation = validate_response_fields(
        &resp,
        expected_scope,
        max_ttl_secs,
        now_unix,
        require_hw_provider,
    );
    if let Err(err) = validation {
        wipe_string_map(&mut resp.secrets);
        return Err(err);
    }

    let raw_secrets = std::mem::take(&mut resp.secrets);
    let mut owned_secrets = BTreeMap::new();
    for (k, v) in raw_secrets {
        if let Err(err) = validate_env_key(&k) {
            let mut bytes = v.into_bytes();
            wipe_bytes(&mut bytes);
            wipe_byte_map(&mut owned_secrets);
            return Err(err);
        }
        owned_secrets.insert(k, v.into_bytes());
    }

    Ok(ValidatedBrokerLease {
        scope: resp.scope,
        issued_at_unix: resp.issued_at_unix,
        expires_at_unix: resp.expires_at_unix,
        ttl_secs: resp.ttl_secs,
        provider_tier: resp.provider_tier,
        secrets: owned_secrets,
    })
}

/// Pure fail-closed lease-window validation checking TTL bounds, timestamp
/// consistency, expiry, and maximum forward clock skew without overflow.
pub fn validate_lease_window(
    issued_at_unix: u64,
    expires_at_unix: u64,
    ttl_secs: u64,
    max_ttl_secs: u64,
    now_unix: u64,
) -> std::result::Result<(), &'static str> {
    if ttl_secs < 1 || ttl_secs > max_ttl_secs {
        return Err("secret broker ttl_secs out of allowed range");
    }
    if expires_at_unix <= issued_at_unix
        || expires_at_unix.saturating_sub(issued_at_unix) != ttl_secs
    {
        return Err("secret broker lease timestamps inconsistent with ttl_secs");
    }
    if now_unix >= expires_at_unix {
        return Err("secret broker lease has expired");
    }
    if issued_at_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) {
        return Err("secret broker lease issued_at_unix exceeds allowed clock skew");
    }
    Ok(())
}

fn validate_response_fields(
    resp: &SecretBrokerResponse,
    expected_scope: Option<&str>,
    max_ttl_secs: u64,
    now_unix: u64,
    require_hw_provider: bool,
) -> Result<()> {
    if resp.schema != BROKER_RES_SCHEMA_V1 {
        return Err(error(format!(
            "unexpected secret broker response schema: {}",
            resp.schema
        )));
    }
    validate_scope(&resp.scope)?;
    if let Some(expected) = expected_scope
        && resp.scope != expected
    {
        return Err(error(format!(
            "secret broker scope mismatch: expected `{expected}`, got `{}`",
            resp.scope
        )));
    }
    validate_lease_window(
        resp.issued_at_unix,
        resp.expires_at_unix,
        resp.ttl_secs,
        max_ttl_secs,
        now_unix,
    )
    .map_err(error)?;
    if require_hw_provider && !resp.provider_tier.is_hardware() {
        return Err(error(format!(
            "hardware secret provider required, but broker reported `{}`",
            resp.provider_tier.as_str()
        )));
    }
    if resp.secrets.is_empty() {
        return Err(error("secret broker response contains no secrets"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_response_json(
        scope: &str,
        issued: u64,
        expires: u64,
        ttl: u64,
        tier: &str,
    ) -> Vec<u8> {
        serde_json::json!({
            "schema": BROKER_RES_SCHEMA_V1,
            "scope": scope,
            "issued_at_unix": issued,
            "expires_at_unix": expires,
            "ttl_secs": ttl,
            "provider_tier": tier,
            "secrets": {
                "API_KEY": "synth_broker_secret_12345"
            }
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn accepts_valid_hw_broker_lease() {
        let raw = valid_response_json(
            "ci/prod:deploy",
            1_700_000_000,
            1_700_000_120,
            120,
            "hw_keychain",
        );
        let lease =
            parse_and_validate_broker_response(&raw, "ci/prod:deploy", 300, 1_700_000_010, true)
                .expect("valid lease should pass");
        assert_eq!(lease.scope, "ci/prod:deploy");
        assert_eq!(lease.provider_tier, SecretProviderTier::HwKeychain);
        assert!(lease.provider_tier.is_hardware());
        assert_eq!(lease.ttl_secs, 120);
        assert_eq!(
            lease.secrets().get("API_KEY").map(Vec::as_slice),
            Some(b"synth_broker_secret_12345".as_slice())
        );
    }

    #[test]
    fn nc_c2_1_rejects_expired_broker_lease() {
        let raw = valid_response_json("app/dev", 1_700_000_000, 1_700_000_060, 60, "hw_tpm2");
        let err = parse_and_validate_broker_response(&raw, "app/dev", 300, 1_700_000_060, false)
            .err()
            .expect("expired lease must be rejected");
        assert!(err.to_string().contains("expired"), "{err}");
    }

    #[test]
    fn nc_c2_2_rejects_scope_mismatch() {
        let raw = valid_response_json("app/staging", 1_700_000_000, 1_700_000_060, 60, "hw_tpm2");
        let err = parse_and_validate_broker_response(&raw, "app/prod", 300, 1_700_000_010, false)
            .err()
            .expect("scope mismatch must be rejected");
        assert!(err.to_string().contains("scope mismatch"), "{err}");
    }

    #[test]
    fn nc_c2_3_rejects_invalid_ttl_and_timestamp_mismatch() {
        let too_long =
            valid_response_json("app/dev", 1_700_000_000, 1_700_000_600, 600, "cloud_kms");
        assert!(
            parse_and_validate_broker_response(&too_long, "app/dev", 300, 1_700_000_010, false)
                .is_err()
        );

        let zero_ttl = valid_response_json("app/dev", 1_700_000_000, 1_700_000_000, 0, "cloud_kms");
        assert!(
            parse_and_validate_broker_response(&zero_ttl, "app/dev", 300, 1_700_000_000, false)
                .is_err()
        );

        let mismatch =
            valid_response_json("app/dev", 1_700_000_000, 1_700_000_120, 60, "cloud_kms");
        assert!(
            parse_and_validate_broker_response(&mismatch, "app/dev", 300, 1_700_000_010, false)
                .is_err()
        );
    }

    #[test]
    fn nc_c2_6_rejects_sw_ephemeral_when_hw_required() {
        let raw = valid_response_json("app/dev", 1_700_000_000, 1_700_000_120, 120, "sw_ephemeral");
        let err = parse_and_validate_broker_response(&raw, "app/dev", 300, 1_700_000_010, true)
            .err()
            .expect("sw_ephemeral must be rejected when require_hw_provider is true");
        assert!(err.to_string().contains("hardware"), "{err}");
    }

    #[test]
    fn rejects_far_future_issued_at_and_unknown_fields() {
        let future = valid_response_json("app/dev", 1_700_000_100, 1_700_000_200, 100, "hw_tpm2");
        assert!(
            parse_and_validate_broker_response(&future, "app/dev", 300, 1_700_000_000, false)
                .is_err()
        );

        let unknown = serde_json::json!({
            "schema": BROKER_RES_SCHEMA_V1,
            "scope": "app/dev",
            "issued_at_unix": 1_700_000_000u64,
            "expires_at_unix": 1_700_000_060u64,
            "ttl_secs": 60u64,
            "provider_tier": "hw_keychain",
            "secrets": { "TOKEN": "abc" },
            "unexpected": true
        })
        .to_string()
        .into_bytes();
        assert!(
            parse_and_validate_broker_response(&unknown, "app/dev", 300, 1_700_000_010, false)
                .is_err()
        );
    }
}

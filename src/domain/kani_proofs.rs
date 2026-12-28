//! Production-direct Kani formal verification harnesses for `veil-tell` domain invariants.

use super::policy::{Action, decide_rule_action, is_valid_hostname_bytes};
use super::secret_broker::{
    MAX_CLOCK_SKEW_SECS, validate_env_key_bytes, validate_lease_window, validate_scope_bytes,
};
use super::volume::{Sample, remaining_write_budget};

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_validate_env_key_soundness() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut expected_valid = len > 0;
    let mut i = 0;
    while i < len {
        let b = raw[i];
        kani::assume(b.is_ascii());
        let ok_byte = b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit());
        if !ok_byte {
            expected_valid = false;
        }
        i += 1;
    }
    let ok = validate_env_key_bytes(&raw[..len]);
    assert!(ok == expected_valid);

    // Explicit edge-case assertions: empty, leading digit, NUL, `=`, space.
    assert!(!validate_env_key_bytes(b""));
    assert!(!validate_env_key_bytes(b"1KEY"));
    assert!(!validate_env_key_bytes(b"A\0B"));
    assert!(!validate_env_key_bytes(b"A=B"));
    assert!(!validate_env_key_bytes(b"A B"));
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_validate_scope_soundness() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut expected_valid = len > 0;
    let mut i = 0;
    while i < len {
        let b = raw[i];
        kani::assume(b.is_ascii());
        let ok_byte = b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-');
        if !ok_byte {
            expected_valid = false;
        }
        i += 1;
    }
    let ok = validate_scope_bytes(&raw[..len]);
    assert!(ok == expected_valid);

    // Explicit edge-case assertions: empty, whitespace, NUL, control chars.
    assert!(!validate_scope_bytes(b""));
    assert!(!validate_scope_bytes(b"app prod"));
    assert!(!validate_scope_bytes(b"app\0prod"));
    assert!(!validate_scope_bytes(b"app\nprod"));
}

#[kani::proof]
fn kani_broker_ttl_and_expiry_invariants() {
    let issued: u64 = kani::any();
    let expires: u64 = kani::any();
    let ttl: u64 = kani::any();
    let max_ttl: u64 = kani::any();
    let now: u64 = kani::any();

    let res = validate_lease_window(issued, expires, ttl, max_ttl, now);

    let should_accept = ttl >= 1
        && ttl <= max_ttl
        && expires > issued
        && expires.saturating_sub(issued) == ttl
        && now < expires
        && issued <= now.saturating_add(MAX_CLOCK_SKEW_SECS);

    if should_accept {
        assert!(res.is_ok());
        assert!(ttl > 0);
        assert!(expires > now);
    } else {
        assert!(res.is_err());
    }
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_hostname_guard_rejects_control_and_ip_confusion() {
    let raw: [u8; 8] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 8);
    let mut has_control_or_space = false;
    let mut has_dot = false;
    let mut has_colon_or_bracket = false;
    let mut i = 0;
    while i < len {
        let b = raw[i];
        kani::assume(b.is_ascii());
        if b <= 0x20 || b == 0x7f {
            has_control_or_space = true;
        }
        if b == b'.' {
            has_dot = true;
        }
        if b == b':' || b == b'[' || b == b']' {
            has_colon_or_bracket = true;
        }
        i += 1;
    }

    let ok = is_valid_hostname_bytes(&raw[..len]);
    if len == 0 || has_control_or_space || !has_dot || has_colon_or_bracket {
        assert!(!ok);
    }

    // Explicit IP confusion and syntax rejections.
    assert!(!is_valid_hostname_bytes(b"127.0.0.1"));
    assert!(!is_valid_hostname_bytes(b"127.1"));
    assert!(!is_valid_hostname_bytes(b"[::1]"));
    assert!(!is_valid_hostname_bytes(b"-a.test"));
    assert!(!is_valid_hostname_bytes(b"a-.test"));
    assert!(!is_valid_hostname_bytes(b"a..test"));
    assert!(is_valid_hostname_bytes(b"a.test"));
}

#[kani::proof]
fn kani_volume_limit_overflow_and_cut_soundness() {
    let sent_limit: u64 = kani::any();
    let direction_limit: u64 = kani::any();
    let used_sent: u64 = kani::any();
    let max_connection_bytes: u64 = kani::any();
    let connection_sent: u64 = kani::any();

    let rem = remaining_write_budget(
        sent_limit,
        direction_limit,
        used_sent,
        max_connection_bytes,
        connection_sent,
    );

    if used_sent >= sent_limit
        || used_sent >= direction_limit
        || connection_sent >= max_connection_bytes
    {
        assert!(rem == 0);
    } else {
        assert!(rem <= sent_limit - used_sent);
        assert!(rem <= direction_limit - used_sent);
        assert!(rem <= max_connection_bytes - connection_sent);
        assert!(used_sent.checked_add(rem).is_some());
        assert!(used_sent + rem <= sent_limit);
        assert!(used_sent + rem <= direction_limit);
    }

    // Sample::limits() saturates safely and never flags itself as exceeded.
    let sample = Sample {
        sent_bytes: kani::any(),
        connections: kani::any(),
        max_connection_bytes: kani::any(),
    };
    let limits = sample.limits();
    assert!(limits.sent_bytes >= 256 * 1024);
    assert!(limits.connections >= 64);
    assert!(limits.max_connection_bytes >= 128 * 1024);
    assert!(!limits.exceeds(&limits));
}

#[kani::proof]
#[kani::unwind(24)]
fn kani_policy_mode_decision_fail_closed() {
    let observe: bool = kani::any();
    let rule_kind: u8 = kani::any();
    kani::assume(rule_kind <= 2);
    let rule = match rule_kind {
        0 => None,
        1 => Some(Action::Allow),
        _ => Some(Action::Deny),
    };

    let (allowed, reason) = decide_rule_action(observe, rule);
    if observe {
        assert!(allowed);
        assert!(bytes_eq(reason.as_bytes(), b"observe"));
    } else {
        match rule {
            Some(Action::Allow) => {
                assert!(allowed);
                assert!(bytes_eq(reason.as_bytes(), b"allow_rule"));
            }
            Some(Action::Deny) => {
                assert!(!allowed);
                assert!(bytes_eq(reason.as_bytes(), b"explicit_deny"));
            }
            None => {
                assert!(!allowed);
                assert!(bytes_eq(reason.as_bytes(), b"unknown_destination"));
            }
        }
    }
}

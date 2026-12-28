use std::io::Write;
use tempfile::NamedTempFile;
use veil_tell::domain::hostname_guard::HostnameGuard;
use veil_tell::domain::policy::{Policy, is_valid_hostname_bytes, normalize_host};
use veil_tell::domain::policy_bundle::OsDefensePolicyBundle;
use veil_tell::domain::secret_broker::{
    parse_and_validate_broker_response, validate_env_key, validate_scope,
};

const FUZZ_SEED: u64 = 0x5EED_F022_1919_0001;
const DEFAULT_FUZZ_ITERS: usize = 2500;
const MAX_FUZZ_ITERS: usize = 100_000;

fn fuzz_iters() -> usize {
    std::env::var("VEIL_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|n| n.clamp(1, MAX_FUZZ_ITERS))
        .unwrap_or(DEFAULT_FUZZ_ITERS)
}

struct Xorshift64Star {
    state: u64,
}

impl Xorshift64Star {
    const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 1 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn mutate_bytes(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mut buf = seed.to_vec();
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(6) {
                0 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] ^= 1u8 << self.next_usize(8);
                }
                1 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf[idx] = self.next_u64() as u8;
                }
                2 if buf.len() < max_len => {
                    let idx = self.next_usize(buf.len() + 1);
                    buf.insert(idx, self.next_u64() as u8);
                }
                3 if !buf.is_empty() => {
                    let idx = self.next_usize(buf.len());
                    buf.remove(idx);
                }
                4 if buf.len() > 1 => {
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                _ => {
                    let token: &[u8] = match self.next_usize(6) {
                        0 => b"\0",
                        1 => b"\r\n",
                        2 => b"999999999999999999999999999999",
                        3 => "\u{200B}\u{202E}".as_bytes(),
                        4 => &[0xff, 0xfe, 0x80],
                        _ => b"[[[[[[[[",
                    };
                    if buf.len() + token.len() <= max_len {
                        let idx = self.next_usize(buf.len() + 1);
                        buf.splice(idx..idx, token.iter().copied());
                    }
                }
            }
        }
        buf
    }
}

#[test]
fn fuzz_policy_read_and_hostname_parsers() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED);

    let curated_bad_policies: Vec<&[u8]> = vec![
        b"\0\0\0",
        b"\xff\xfe\x80",
        b"allow = [\"bad\r\nhost\"]\n",
        b"allow = [\"bad\0host\"]\n",
        b"[[allow]]\nhost = \"evil..example.com\"\n",
        b"[[allow]]\nhost = \"example.com\"\nmax_bytes = 9999999999999999999999999999\n",
        b"unknown_section = [1, 2, 3]\n",
    ];
    for raw in &curated_bad_policies {
        let mut tmp = NamedTempFile::new().expect("temp file");
        tmp.write_all(raw).expect("write policy");
        assert!(
            Policy::read(tmp.path()).is_err(),
            "malformed policy accepted: {:?}",
            String::from_utf8_lossy(raw)
        );
    }

    let valid_policy = b"version = 1\nprofile = \"fuzz\"\n[[rule]]\naction = \"allow\"\nhost = \"api.github.com\"\nport = 443\n";
    {
        let mut tmp = NamedTempFile::new().expect("temp file");
        tmp.write_all(valid_policy).expect("write valid policy");
        assert!(
            Policy::read(tmp.path()).is_ok(),
            "baseline valid policy must parse before mutation"
        );
    }
    for i in 0..iters {
        let mutated = rng.mutate_bytes(valid_policy, 1024);
        if i % 5 == 0 {
            let mut tmp = NamedTempFile::new().expect("temp file");
            tmp.write_all(&mutated).expect("write mutated policy");
            let _ = Policy::read(tmp.path());
        }
        let host_str = String::from_utf8_lossy(&mutated);
        let _ = normalize_host(&host_str);
        let _ = is_valid_hostname_bytes(&mutated);
    }
}

#[test]
fn fuzz_os_defense_policy_bundle_and_broker_response() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED ^ 0xA1B2_C3D4);

    let valid_bundle = br#"{"schema":"veil-os-defense-policy-v1","schema_version":1,"bundle_id":"bundle-1","monotonic_epoch":1,"target_os":"any","enforce":true,"deny_rules":[],"tell_egress_allow":[{"host":"api.github.com","port":443}],"lsm_hooks":[]}"#;
    assert!(
        OsDefensePolicyBundle::parse_bytes(valid_bundle)
            .and_then(|b| b.parse_and_compile())
            .is_ok(),
        "baseline valid policy bundle must compile before mutation"
    );

    let deep_json = format!("{}{}", "{".repeat(128), "}".repeat(128));
    let oversized = vec![b' '; 65 * 1024];
    let curated_bad_bundles: Vec<&[u8]> = vec![
        b"",
        b"\0",
        b"\xff\xfe\x80",
        b"{}",
        deep_json.as_bytes(),
        &oversized,
        br#"{"schema":"wrong","schema_version":1,"bundle_id":"b1","monotonic_epoch":1,"target_os":"any","enforce":true}"#,
        br#"{"schema":"veil-os-defense-policy-v1","schema_version":99,"bundle_id":"b1","monotonic_epoch":1,"target_os":"any","enforce":true}"#,
        br#"{"schema":"veil-os-defense-policy-v1","schema_version":1,"bundle_id":"b1","monotonic_epoch":0,"target_os":"any","enforce":true}"#,
        br#"{"schema":"veil-os-defense-policy-v1","schema_version":1,"bundle_id":"../escape","monotonic_epoch":1,"target_os":"any","enforce":true}"#,
        br#"{"schema":"veil-os-defense-policy-v1","schema_version":1,"bundle_id":"b1","monotonic_epoch":1,"target_os":"plan9","enforce":true}"#,
    ];
    for raw in &curated_bad_bundles {
        let compiled = OsDefensePolicyBundle::parse_bytes(raw).and_then(|b| b.parse_and_compile());
        assert!(compiled.is_err(), "malformed policy bundle accepted");
    }

    let now_unix = 1_700_000_050;
    let valid_broker_str = r#"{"schema":"veil-secret-broker-res-v1","scope":"ci/deploy","issued_at_unix":1700000000,"expires_at_unix":1700000120,"ttl_secs":120,"provider_tier":"sw_ephemeral","secrets":{"API_TOKEN":"secret"}}"#;
    assert!(
        parse_and_validate_broker_response(
            valid_broker_str.as_bytes(),
            "ci/deploy",
            300,
            now_unix,
            false
        )
        .is_ok(),
        "baseline valid broker response must validate before mutation"
    );
    assert!(
        parse_and_validate_broker_response(
            valid_broker_str.as_bytes(),
            "ci/deploy",
            300,
            now_unix,
            true
        )
        .is_err(),
        "sw_ephemeral must fail when require_hw_provider is true"
    );

    let bad_schema = valid_broker_str.replace("veil-secret-broker-res-v1", "wrong-schema");
    let bad_expired = valid_broker_str.replace("1700000120", "1699999999");
    let bad_scope = valid_broker_str.replace("ci/deploy", "other/scope");
    let bad_env_key = valid_broker_str.replace("API_TOKEN", "BAD=KEY");
    let bad_ttl = valid_broker_str.replace("\"ttl_secs\":120", "\"ttl_secs\":999999");
    let curated_bad_broker: Vec<&[u8]> = vec![
        b"",
        b"\0",
        b"\xff\xfe\x80",
        b"{}",
        deep_json.as_bytes(),
        &oversized,
        bad_schema.as_bytes(),
        bad_expired.as_bytes(),
        bad_scope.as_bytes(),
        bad_env_key.as_bytes(),
        bad_ttl.as_bytes(),
    ];
    for raw in &curated_bad_broker {
        assert!(
            parse_and_validate_broker_response(raw, "ci/deploy", 300, now_unix, false).is_err(),
            "malformed broker response accepted"
        );
    }

    for i in 0..iters {
        let b_mut = rng.mutate_bytes(valid_bundle, 4096);
        if let Ok(bundle) = OsDefensePolicyBundle::parse_bytes(&b_mut) {
            let _ = bundle.parse_and_compile();
        }
        let br_mut = rng.mutate_bytes(valid_broker_str.as_bytes(), 4096);
        let _ = parse_and_validate_broker_response(&br_mut, "ci/deploy", 300, now_unix, i % 2 == 0);
    }
}

#[test]
fn fuzz_env_key_scope_and_hostname_guard() {
    let iters = fuzz_iters();
    let mut rng = Xorshift64Star::new(FUZZ_SEED ^ 0xDEAD_BEEF);

    let overlong = "A".repeat(129);
    let bad_env_keys: Vec<&str> = vec![
        "",
        &overlong,
        "1LEADING_DIGIT",
        "BAD=KEY",
        "BAD KEY",
        "BAD\0KEY",
        "BAD\nKEY",
        "BAD-KEY",
        "BAD\u{200B}KEY",
        "BAD\u{202E}KEY",
    ];
    for k in &bad_env_keys {
        assert!(
            validate_env_key(k).is_err(),
            "malformed env key accepted: {k:?}"
        );
    }

    let bad_scopes: Vec<&str> = vec![
        "",
        &overlong,
        "scope with space",
        "scope\0null",
        "scope\r\ninject",
        "scope;rm -rf",
        "scope\u{200B}zw",
        "scope\u{202E}bidi",
    ];
    for s in &bad_scopes {
        assert!(
            validate_scope(s).is_err(),
            "malformed scope accepted: {s:?}"
        );
    }

    let mut guard = HostnameGuard::default();
    let curated_hosts = [
        "",
        "host\0null.example.com",
        "host\r\n.example.com",
        "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8.tunnel.example.com",
        "sub\u{202E}domain.example.com",
    ];
    for h in curated_hosts {
        let _ = guard.inspect(h);
    }

    for _ in 0..iters {
        let k_mut = rng.mutate_bytes(b"VALID_ENV_KEY_1", 160);
        let k_str = String::from_utf8_lossy(&k_mut);
        let res_k = validate_env_key(&k_str);
        if k_str.is_empty() || k_str.len() > 128 || k_str.contains('=') || k_str.contains('\0') {
            assert!(res_k.is_err());
        }

        let s_mut = rng.mutate_bytes(b"prod/service:v1.0", 160);
        let s_str = String::from_utf8_lossy(&s_mut);
        let res_s = validate_scope(&s_str);
        if s_str.is_empty() || s_str.len() > 128 || s_str.contains('\0') || s_str.contains(' ') {
            assert!(res_s.is_err());
        }

        let h_mut = rng.mutate_bytes(b"api.github.com", 300);
        let h_str = String::from_utf8_lossy(&h_mut);
        let _ = guard.inspect(&h_str);
    }
}

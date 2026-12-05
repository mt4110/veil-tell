use super::*;

#[tokio::test]
async fn one_way_stream_keeps_agent_tunnel_alive_until_both_directions_idle() {
    let idle = Duration::from_millis(200);
    let activity = TunnelActivity::new(idle);
    let (mut upload, _client) = tokio::io::duplex(16);
    let (mut download, mut server) = tokio::io::duplex(16);
    let mut request = [0];
    let pending = activity.read(&mut upload, &mut request);
    tokio::pin!(pending);
    for _ in 0..12 {
        tokio::select! {
            result = &mut pending => panic!("active stream timed out: {result:?}"),
            _ = tokio::time::sleep(idle / 8) => {}
        }
        server.write_all(b"x").await.unwrap();
        assert_eq!(activity.read(&mut download, &mut [0]).await.unwrap(), 1);
    }
    let result = timeout(2 * idle, pending).await.unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
}

#[test]
fn dns_records_are_bounded_by_distinct_names_and_total_attempts() {
    let mut records = DnsAttempts::default();
    for id in 0..MAX_DNS_NAMES {
        assert!(records.record(format!("fixture{id}.test"), None));
    }
    assert!(!records.record("overflow.test".into(), None));
    for _ in MAX_DNS_NAMES as u64..MAX_DNS_ATTEMPTS {
        assert!(records.record("fixture0.test".into(), None));
    }
    assert!(!records.record("fixture0.test".into(), None));
    assert_eq!(records.names.len(), MAX_DNS_NAMES);
    assert_eq!(
        records
            .names
            .values()
            .map(|attempt| attempt.attempts)
            .sum::<u64>(),
        MAX_DNS_ATTEMPTS
    );
}

#[test]
fn tunnel_requires_session_auth_and_a_strict_authority() {
    let valid =
        b"CONNECT Allowed.test.:443 HTTP/1.1\r\nProxy-Authorization: Basic token\r\n\r\npayload";
    let Head::Accept { host, consumed, .. } = parse(valid, "Basic token", false, false) else {
        panic!("expected a valid CONNECT");
    };
    assert_eq!(host, "allowed.test");
    assert_eq!(&valid[consumed..], b"payload");
    assert!(
        matches!(parse(valid, "Basic different", false, false), Head::Reject(status) if status.starts_with("407"))
    );
    let bad = b"CONNECT allowed.test:443 HTTP/1.1\r\nProxy-Authorization: Basic token\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(matches!(
        parse(bad, "Basic token", false, false),
        Head::Reject("400 Bad Request")
    ));
}

#[test]
fn public_address_filter_rejects_local_and_special_addresses() {
    for address in [
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "100.64.0.1",
        "192.0.2.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",
        "2001:db8::1",
        "fe80::1",
        "fd00::1",
    ] {
        assert!(!public(address.parse().unwrap()), "{address}");
    }
    for address in ["93.184.215.14", "2606:4700:4700::1111"] {
        assert!(public(address.parse().unwrap()), "{address}");
    }
}

#[test]
fn fake_ip_requires_a_homogeneous_non_local_answer() {
    let fake: SocketAddr = "198.19.255.255:443".parse().unwrap();
    let private: SocketAddr = "10.0.0.1:443".parse().unwrap();
    assert_eq!(classify(&[fake], &[], false), Err("fake_ip"));
    assert_eq!(classify(&[fake], &[], true), Ok(()));
    for opt in [false, true] {
        assert_eq!(
            classify(&[fake, private], &[], opt),
            Err("non_public_destination")
        );
        assert_eq!(
            classify(&[fake], &[fake.ip()], opt),
            Err("non_public_destination")
        );
    }
    assert!(local_name("service.localhost"));
    assert!(normalize_host("localhost").is_none());
}

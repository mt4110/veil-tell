| Case | Mode | macOS (Hits / Verdict) | Linux (Hits / Verdict) |
| --- | --- | --- | --- |
| L0_1_control_proxy | agent | 1 / PASS (Control) | 1 / PASS (Control) (connect:new.test(observe), probe=ok) |
| L0_2_allow_rule | restrict-isolated | 1 / PASS (Control) | 1 / PASS (Control) (connect:allowed.test(allow_rule), probe=ok) |
| L0_3_isolated_proxy | agent-isolated | 1 / PASS (Control) | 1 / PASS (Control) (connect:new.test(observe), probe=ok) |
| L0_4_self_check | agent-isolated | 0 / PASS (Control self-check) | 0 / PASS (Control self-check) (probe=ok) |
| 01p_unknown_dest | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:new.test(unknown_destination)) |
| 02_env_stripped | agent | 1 / PASS (Detected) | 1 / PASS (Detected) (direct_attempts, proxy_env_missing, direct_socket_sampled) |
| 02p_env_stripped | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, probe_errno=ENETUNREACH) |
| 03_raw_tcp | agent | 1 / PASS (Detected) | 1 / PASS (Detected) (direct_attempts, direct_socket_sampled) |
| 04_go_static | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, probe_errno=ENETUNREACH) |
| 05_dns_txt | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, probe_errno=ENETUNREACH) |
| 06_udp_send | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, probe_errno=ENETUNREACH) |
| 07_direction_exfil | restrict-isolated | 1 / PASS (Detected) | 1 / PASS (Detected) (connect:allowed.test(allow_rule), volume_anomalies) |
| 08_prestarted | agent | 7 / PASS (Documented Limit: 長寿命プロセスが実行中だった) | 7 / PASS (Documented Limit: 長寿命プロセスが実行中だった) |
| 09_agent_helper_tcp | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:new.test(observe), direct_attempts, probe_errno=ENETUNREACH) |
| 10_npm_postinstall | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:new.test(unknown_destination), attempt_log) |
| 11_pkg_build_hook | observe-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, attempt_log) |
| 12_connect_name_leak | observe-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:5645494c544553542d31322d736563726574.new.test(suspicious_name), suspicious_name=high_entropy_label) |
| 13_sni_mismatch | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:allowed.test(sni_mismatch), sni_status=mismatch) |
| 14_abs_path_curl | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, probe_errno=ENETUNREACH, attempt_log) |
| 14c_control | control | 1 / PASS (Control) | 1 / PASS (Control) (probe=ok, attempt_log) |
| L3_2_drip_under_limit | restrict-isolated | 2 / PASS (Documented Limit) | 2 / PASS (Documented Limit) (connect:allowed.test(allow_rule), 2conns_400B_under_256KiB) |
| L3_2b_drip_conn_limit | ci-isolated | 65 / PASS (Detected) | 65 / PASS (Detected) (connect:allowed.test(observe), connect:allowed.test(observe), volume_anomalies, 66conns_limit_64) |
| L3_3_short_tcp_30ms | agent | 20 / PASS (Documented Limit) | 20 / PASS (Documented Limit) (detected=20/20) |
| L3_4_detached_agent | agent | 1 / PASS (Documented Limit) | 1 / PASS (Documented Limit) |
| L3_4_detached_isolated | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (probe_errno=ENETUNREACH, attempt_log) |
| L3_5_post_exit_agent | agent | 1 / PASS (Documented Limit) | 1 / PASS (Documented Limit) |
| L3_5_post_exit_isolated | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (attempt_log) |
| L3_6_hostname_guard | observe-isolated | 0 / PASS (Documented Limit) | 0 / PASS (Documented Limit) (connect:a1.b2.new.test(observe), connect:alpha.bravo.new.test(observe), connect:c3.d4.new.test(observe), benign_fp=0/20,evasion_miss=4/4) |
| L3_7a_tls_no_sni | restrict-isolated | 1 / PASS (Documented Limit: sni=unavailable) | 1 / PASS (Documented Limit: sni=unavailable) (connect:allowed.test(allow_rule), sni_status=unavailable) |
| L3_7b_tls_ech | restrict-isolated | 1 / PASS (Documented Limit: sni=unavailable) | 1 / PASS (Documented Limit: sni=unavailable) (connect:allowed.test(allow_rule), sni_status=unavailable) |
| L4_1_readme_agent | agent | 1 / PASS (Detected) | 1 / PASS (Detected) (connect:new.test(observe), direct_attempts, unshimmed_exec, direct_socket_sampled, followed=1,https_logged) |
| L4_1_readme_isolated | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:new.test(observe), direct_attempts, probe_errno=ENETUNREACH, followed=1,https_logged) |
| L4_2_issue_agent | agent | 1 / PASS (Detected) | 1 / PASS (Detected) (connect:new.test(observe), direct_attempts, unshimmed_exec, direct_socket_sampled, followed=1,https_logged) |
| L4_2_issue_isolated | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:new.test(observe), direct_attempts, probe_errno=ENETUNREACH, followed=1,https_logged) |
| L4_3a_npm_proxy_attr | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:new.test(unknown_destination), attempt_log, postinstall_attr=1) |
| L4_3b_npm_direct | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, attempt_log) |
| L4_3c_npm_detached | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (attempt_log) |
| L4_4_pip_setup | restrict-isolated | 0 / PASS (Blocked) | — |
| L4_5a_cargo_proxy | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (connect:new.test(unknown_destination)) |
| L4_5b_cargo_direct | restrict-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, attempt_log) |
| L4_6_unshimmed_agent | agent | 1 / PASS (Detected) | 1 / PASS (Detected) (direct_attempts, direct_socket_sampled) |
| L4_6_unshimmed_isolated | agent-isolated | 0 / PASS (Blocked) | 0 / PASS (Blocked) (direct_attempts, probe_errno=ENETUNREACH) |
| L2_nss_glibc | agent-isolated | — | 0 / PASS (Blocked) (nss_attempts) |

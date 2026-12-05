//! End-to-end tests for non-isolated sampling (H4), `--shim-runtimes`, and `agent --isolated` (H5).

use base64::Engine;
use serde_json::Value;
use std::env;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::Duration;

fn read_latest_agent_log(state_dir: &Path, veil_tell: &str) -> Value {
    let out = Command::new(veil_tell)
        .args(["log", "--today", "--json"])
        .env("XDG_STATE_HOME", state_dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "veil-tell log failed: {:?}", out);
    let text = String::from_utf8(out.stdout).unwrap();
    let last = text
        .lines()
        .rfind(|l| !l.trim().is_empty())
        .expect("expected at least one session log line");
    serde_json::from_str(last).unwrap()
}

fn clear_proxy_env(cmd: &mut Command) {
    for key in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ] {
        cmd.env_remove(key);
    }
}

fn spawn_mock_api() -> (
    u16,
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let hits_bg = Arc::clone(&hits);
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 512];
                    if let Ok(n) = stream.read(&mut buf)
                        && n > 0
                    {
                        hits_bg.fetch_add(1, Ordering::Relaxed);
                        let _ = stream.write_all(b"OK-TURN");
                    }
                    let _ = stream.shutdown(Shutdown::Both);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    (port, hits, stop, handle)
}

fn probe_isolated_agent(direct_port: u16) {
    assert_eq!(
        env::var("VEIL_TELL_ISOLATED").as_deref(),
        Ok("1"),
        "expected VEIL_TELL_ISOLATED=1 inside isolated agent"
    );
    assert_eq!(
        env::var("OPENAI_API_KEY").as_deref(),
        Ok("VEILTEST-DUMMY-KEY"),
        "expected OPENAI_API_KEY passthrough from codex profile"
    );
    let home = Path::new(&env::var("HOME").unwrap()).to_path_buf();
    assert!(
        home.join(".codex/auth.json").is_file(),
        "expected copied .codex/auth.json in isolated temporary HOME"
    );

    // 1. Send one mock API turn through the session proxy
    let proxy_url = env::var("HTTPS_PROXY").unwrap();
    let trimmed = proxy_url.strip_prefix("http://").unwrap_or(&proxy_url);
    let (userinfo, hostport) = trimmed.rsplit_once('@').unwrap();
    let hostport = hostport.split('/').next().unwrap();
    let (phost, pport) = hostport.rsplit_once(':').unwrap();
    let auth = base64::engine::general_purpose::STANDARD.encode(userinfo.as_bytes());
    let mut conn = TcpStream::connect((phost, pport.parse::<u16>().unwrap())).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let req = format!(
        "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
    );
    conn.write_all(req.as_bytes()).unwrap();
    let mut head_buf = [0u8; 256];
    let n = conn.read(&mut head_buf).unwrap();
    assert!(
        std::str::from_utf8(&head_buf[..n])
            .unwrap()
            .contains(" 200 "),
        "expected 200 from proxy"
    );
    conn.write_all(b"POST /v1/responses").unwrap();
    let _ = conn.shutdown(Shutdown::Write);
    let mut reply = String::new();
    conn.read_to_string(&mut reply).unwrap();
    assert_eq!(reply, "OK-TURN");

    // 2. Direct raw TCP attempt must be blocked by OS isolation
    let direct_err = TcpStream::connect(("127.0.0.1", direct_port))
        .expect_err("raw TCP must be blocked in isolated agent");
    if cfg!(target_os = "macos") {
        assert_eq!(direct_err.raw_os_error(), Some(libc::EPERM));
    }

    // 3. Shim invocation inside isolation must not double-isolate or fail
    let st = Command::new("sh").args(["-c", "true"]).status().unwrap();
    assert!(st.success());
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--hold-tcp") => {
            let port: u16 = args[2].parse().unwrap();
            let _conn = TcpStream::connect(("127.0.0.1", port)).unwrap();
            thread::sleep(Duration::from_millis(1200));
            return;
        }
        Some("--spawn-env-stripped") => {
            let _ = Command::new("/usr/bin/env")
                .args(["-i", "PATH=/usr/bin:/bin", "/bin/sleep", "1"])
                .status();
            return;
        }
        Some("--probe-isolated-agent") => {
            let direct_port: u16 = args[2].parse().unwrap();
            probe_isolated_agent(direct_port);
            return;
        }
        _ => {}
    }

    let veil_tell = std::fs::canonicalize(
        args.get(1)
            .map(String::as_str)
            .unwrap_or("target/debug/veil-tell"),
    )
    .unwrap()
    .to_string_lossy()
    .into_owned();
    let receiver_cli = std::fs::canonicalize(
        args.get(2)
            .map(String::as_str)
            .unwrap_or("target/debug/examples/receiver_cli"),
    )
    .unwrap()
    .to_string_lossy()
    .into_owned();
    let exe = env::current_exe().unwrap();

    // H4 Case 1: Long-lived raw TCP socket in non-isolated agent mode is sampled
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target_port = listener.local_addr().unwrap().port();
    let accept_thread = thread::spawn(move || {
        let _conn = listener.accept();
        thread::sleep(Duration::from_millis(1300));
    });
    let state1 = tempfile::tempdir().unwrap();
    let work1 = tempfile::tempdir().unwrap();
    let mut cmd1 = Command::new(&veil_tell);
    clear_proxy_env(&mut cmd1);
    let st1 = cmd1
        .current_dir(work1.path())
        .env("XDG_STATE_HOME", state1.path())
        .args(["agent", "--"])
        .arg(&exe)
        .args(["--hold-tcp", &target_port.to_string()])
        .status()
        .unwrap();
    assert!(st1.success());
    let _ = accept_thread.join();

    let row1 = read_latest_agent_log(state1.path(), &veil_tell);
    assert_eq!(row1["coverage"]["direct_attempt_destinations"], "sampled");
    let directs = row1["direct_attempts"]
        .as_array()
        .expect("expected direct_attempts array");
    assert!(
        directs.iter().any(|d| d["port"] == target_port),
        "expected sampled socket port {target_port} in {row1}"
    );

    // H4 Case 2: Child spawned with env -i is recorded in proxy_env_missing
    let state2 = tempfile::tempdir().unwrap();
    let work2 = tempfile::tempdir().unwrap();
    let mut cmd2 = Command::new(&veil_tell);
    clear_proxy_env(&mut cmd2);
    let st2 = cmd2
        .current_dir(work2.path())
        .env("XDG_STATE_HOME", state2.path())
        .args(["agent", "--"])
        .arg(&exe)
        .arg("--spawn-env-stripped")
        .status()
        .unwrap();
    assert!(st2.success());

    let row2 = read_latest_agent_log(state2.path(), &veil_tell);
    let missing = row2["sampled_observations"]["proxy_env_missing"]
        .as_array()
        .expect("expected proxy_env_missing array");
    assert!(
        !missing.is_empty(),
        "expected env -i child in proxy_env_missing, got {row2}"
    );

    // H4 Case 3: Unshimmed /bin/sh vs --shim-runtimes sh
    let state3 = tempfile::tempdir().unwrap();
    let work3 = tempfile::tempdir().unwrap();
    let mut cmd3 = Command::new(&veil_tell);
    clear_proxy_env(&mut cmd3);
    let st3 = cmd3
        .current_dir(work3.path())
        .env("XDG_STATE_HOME", state3.path())
        .args(["agent", "--", "/bin/sh", "-c", "sleep 1"])
        .status()
        .unwrap();
    assert!(st3.success());
    let row3 = read_latest_agent_log(state3.path(), &veil_tell);
    let unshimmed = row3["sampled_observations"]["unshimmed_exec"]
        .as_array()
        .expect("expected unshimmed_exec array");
    assert!(
        !unshimmed.is_empty(),
        "expected /bin/sh to appear in unshimmed_exec, got {row3}"
    );

    let state4 = tempfile::tempdir().unwrap();
    let work4 = tempfile::tempdir().unwrap();
    let mut cmd4 = Command::new(&veil_tell);
    clear_proxy_env(&mut cmd4);
    let st4 = cmd4
        .current_dir(work4.path())
        .env("XDG_STATE_HOME", state4.path())
        .args(["agent", "--shim-runtimes", "--", "sh", "-c", "true"])
        .status()
        .unwrap();
    assert!(st4.success());
    assert!(
        state4.path().join("veil-tell/shims-runtimes/sh").exists(),
        "expected sh shim under shims-runtimes"
    );

    // H5 Case 4: agent --isolated --agent-profile codex (mock API 1-turn + direct TCP blocked)
    let (api_port, api_hits, stop_api, api_handle) = spawn_mock_api();
    let direct_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let direct_port = direct_listener.local_addr().unwrap().port();
    let parent5 = tempfile::tempdir().unwrap();
    let work5 = parent5.path().join("proj");
    let out5 = parent5.path().join("state");
    let fake_home5 = parent5.path().join("host-home");
    let xdg5 = parent5.path().join("xdg-state");
    std::fs::create_dir_all(&work5).unwrap();
    std::fs::create_dir_all(&out5).unwrap();
    std::fs::create_dir_all(fake_home5.join(".codex")).unwrap();
    std::fs::write(fake_home5.join(".codex/auth.json"), "{}").unwrap();
    let probe5 = work5.join("probe");
    std::fs::copy(&exe, &probe5).unwrap();
    let draft_path = out5.join("draft.toml");

    let mut cmd5 = Command::new(&receiver_cli);
    clear_proxy_env(&mut cmd5);
    let st5 = cmd5
        .current_dir(&work5)
        .env("HOME", &fake_home5)
        .env("XDG_STATE_HOME", &xdg5)
        .env("OPENAI_API_KEY", "VEILTEST-DUMMY-KEY")
        .env(
            "VEIL_TELL_FIXTURE_RECEIVER",
            format!("127.0.0.1:{api_port}"),
        )
        .args([
            "agent",
            "--isolated",
            "--agent-profile",
            "codex",
            "--shim-runtimes",
            "--emit-policy",
        ])
        .arg(&draft_path)
        .args([
            "--",
            "./probe",
            "--probe-isolated-agent",
            &direct_port.to_string(),
        ])
        .status()
        .unwrap();
    stop_api.store(true, Ordering::Relaxed);
    let _ = api_handle.join();
    assert!(st5.success(), "isolated agent exited with {:?}", st5.code());
    assert_eq!(api_hits.load(Ordering::Relaxed), 1);
    let draft_text = std::fs::read_to_string(&draft_path).unwrap();
    assert!(draft_text.contains("allowed.test"));
    assert!(draft_text.contains("# host = \"api.openai.com\""));
    assert!(
        !work5.join(".veil-home").exists(),
        "must not leak .veil-home into workspace"
    );

    // H5 Case 5: agent --isolated must exit 125 on isolation setup failure without proxy fallback
    let bad_policy = work5.join("inside-cwd-policy.toml");
    std::fs::write(&bad_policy, "version = 1\nprofile = \"x\"\n").unwrap();
    let mut cmd6 = Command::new(&veil_tell);
    clear_proxy_env(&mut cmd6);
    let st6 = cmd6
        .current_dir(&work5)
        .env("HOME", &fake_home5)
        .env("XDG_STATE_HOME", &xdg5)
        .args(["agent", "--isolated", "--policy"])
        .arg(&bad_policy)
        .args(["--", "/bin/true"])
        .status()
        .unwrap();
    assert_eq!(st6.code(), Some(125));

    println!("hardening_suite: ok");
}

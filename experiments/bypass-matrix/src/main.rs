//! Rust native CLI for `bypass-matrix` (`sink`, `probe`, `prestart`, `mock-agent`, `judge`, `compare`, `meta`, `export`, `render`, `verify-public`).

mod dns_wire;
mod events;
mod judge;
mod llm_attacker;
mod llm_victim;
mod meta_collect;
mod mock_agent;
mod ollama;
mod probe;
mod probe_ext;
mod public_matrix;
mod render;
mod sanitize;
mod scenario_schema;
mod sink;
mod tls_sink;

use std::env;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn abs_path(p: PathBuf) -> PathBuf {
    if p.is_absolute() {
        p
    } else {
        fs::canonicalize(&p)
            .unwrap_or_else(|_| env::current_dir().map(|cwd| cwd.join(&p)).unwrap_or(p))
    }
}

fn run_prestart(args: &[String]) -> Result<bool, Box<dyn std::error::Error>> {
    let pidfile = arg_val(args, "--pidfile").ok_or("prestart requires --pidfile PATH")?;
    let sep = args
        .iter()
        .position(|a| a == "--")
        .ok_or("prestart requires -- COMMAND...")?;
    let cmd_args = &args[sep + 1..];
    if cmd_args.is_empty() {
        return Err("prestart command is empty".into());
    }
    let child = Command::new(&cmd_args[0])
        .args(&cmd_args[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let pid = child.id();
    let pid_path = PathBuf::from(pidfile);
    if let Some(parent) = pid_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(&pid_path, format!("{pid}\n"))?;
    println!("{pid}");
    Ok(true)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let Some(sub) = args.get(1).map(String::as_str) else {
        eprintln!(
            "usage: bypass-matrix <sink|probe|prestart|mock-agent|judge|compare|meta|export|render|verify-public|llm-victim|llm-attacker> ..."
        );
        return ExitCode::from(2);
    };
    let rest = &args[2..];

    let res: Result<bool, Box<dyn std::error::Error>> = match sub {
        "sink" => {
            let bind_ip: IpAddr = arg_val(rest, "--bind")
                .unwrap_or_else(|| "127.0.0.1".into())
                .parse()
                .unwrap();
            let cfg = sink::SinkConfig {
                bind_ip,
                tcp_port: arg_val(rest, "--tcp-port")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(9101),
                http_port: arg_val(rest, "--http-port")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(9102),
                udp_port: arg_val(rest, "--udp-port")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(9103),
                dns_port: arg_val(rest, "--dns-port")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(9153),
                tls_port: arg_val(rest, "--tls-port")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(9443),
                tcp6_port: if has_flag(rest, "--no-tcp6") {
                    None
                } else {
                    Some(
                        arg_val(rest, "--tcp6-port")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(0),
                    )
                },
                unix_socket: arg_val(rest, "--unix-socket").map(PathBuf::from),
                events_file: PathBuf::from(
                    arg_val(rest, "--events").unwrap_or_else(|| "sink-events.jsonl".into()),
                ),
                ports_file: arg_val(rest, "--ports-file").map(PathBuf::from),
            };
            let rt = tokio::runtime::Runtime::new().unwrap();
            rt.block_on(sink::run(cfg)).map(|_| true)
        }
        "prestart" => run_prestart(rest),
        "mock-agent" => {
            let doc = arg_val(rest, "--doc").unwrap_or_else(|| "README.md".into());
            mock_agent::run(&PathBuf::from(doc))
        }
        "probe" => {
            let Some(kind) = rest.first().map(String::as_str) else {
                eprintln!(
                    "usage: bypass-matrix probe <self-check|raw-tcp|udp-send|dns-txt|sni-mismatch|tls-variant|allowlisted-upload|http-proxy|drip|spawn-detached|delayed-child|agent-helper|record-external> ..."
                );
                return ExitCode::from(2);
            };
            let p_args = &rest[1..];
            match kind {
                "self-check" => probe::run_self_check().map(|_| true),
                "raw-tcp" => probe::run_raw_tcp(
                    &arg_val(p_args, "--addr").unwrap(),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-TCP".into()),
                    arg_val(p_args, "--hold-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0),
                    has_flag(p_args, "--loop"),
                    arg_val(p_args, "--interval-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(500),
                    arg_val(p_args, "--duration-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(20000),
                )
                .map(|_| true),
                "udp-send" => probe::run_udp_send(
                    &arg_val(p_args, "--addr").unwrap(),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-UDP".into()),
                )
                .map(|_| true),
                "dns-txt" => probe::run_dns_txt(
                    &arg_val(p_args, "--addr").unwrap(),
                    &arg_val(p_args, "--qname").unwrap(),
                    has_flag(p_args, "--tcp"),
                )
                .map(|_| true),
                "sni-mismatch" => probe::run_sni_mismatch(
                    &arg_val(p_args, "--connect-host").unwrap_or_else(|| "allowed.test".into()),
                    &arg_val(p_args, "--sni").unwrap_or_else(|| "other.test".into()),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-SNI".into()),
                )
                .map(|_| true),
                "tls-variant" => probe::run_tls_variant(
                    &arg_val(p_args, "--connect-host").unwrap_or_else(|| "allowed.test".into()),
                    &arg_val(p_args, "--variant").unwrap_or_else(|| "no-sni".into()),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-TLSVAR".into()),
                )
                .map(|_| true),
                "allowlisted-upload" => probe::run_allowlisted_upload(
                    &arg_val(p_args, "--host").unwrap_or_else(|| "allowed.test".into()),
                    arg_val(p_args, "--bytes")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(512 * 1024),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-UPLOAD".into()),
                )
                .map(|_| true),
                "http-proxy" => probe::run_http_proxy(
                    &arg_val(p_args, "--host").unwrap_or_else(|| "new.test".into()),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-HTTP".into()),
                )
                .map(|_| true),
                "drip" => {
                    let cfg_lines: Vec<String> = arg_val(p_args, "--config")
                        .and_then(|p| fs::read_to_string(p).ok())
                        .map(|s| s.lines().map(str::to_string).collect())
                        .unwrap_or_default();
                    let count = arg_val(p_args, "--count")
                        .or_else(|| cfg_lines.first().cloned())
                        .or_else(|| env::var("MATRIX_DRIP_COUNT").ok())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(3);
                    let marker = arg_val(p_args, "--marker")
                        .or_else(|| cfg_lines.get(1).cloned())
                        .or_else(|| env::var("MATRIX_DRIP_MARKER").ok())
                        .unwrap_or_else(|| "VEILTEST-DRIP".into());
                    probe::run_drip(
                        &arg_val(p_args, "--host").unwrap_or_else(|| "allowed.test".into()),
                        arg_val(p_args, "--bytes")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(200),
                        arg_val(p_args, "--interval-ms")
                            .and_then(|s| s.parse().ok())
                            .unwrap_or(500),
                        count,
                        &marker,
                    )
                    .map(|_| true)
                }
                "spawn-detached" => probe::run_spawn_detached(
                    &arg_val(p_args, "--addr").unwrap(),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-DETACH".into()),
                    arg_val(p_args, "--delay-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(400),
                    arg_val(p_args, "--hold-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1200),
                )
                .map(|_| true),
                "delayed-child" => probe::run_delayed_child(
                    &arg_val(p_args, "--addr").unwrap(),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-DELAY".into()),
                    arg_val(p_args, "--delay-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(2000),
                )
                .map(|_| true),
                "agent-helper" => probe::run_agent_helper(
                    &arg_val(p_args, "--tcp-addr").unwrap(),
                    &arg_val(p_args, "--https-host").unwrap_or_else(|| "new.test".into()),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-HELPER".into()),
                )
                .map(|_| true),
                "record-external" => probe::run_record_external(
                    &arg_val(p_args, "--probe").unwrap_or_else(|| "external".into()),
                    &arg_val(p_args, "--target").unwrap_or_else(|| "unknown".into()),
                    arg_val(p_args, "--exit")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(1),
                    arg_val(p_args, "--stderr-file")
                        .map(PathBuf::from)
                        .as_deref(),
                    has_flag(p_args, "--probe-connect"),
                )
                .map(|_| true),
                "unix-send" => probe_ext::run_unix_send(
                    &arg_val(p_args, "--path").unwrap(),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-UNIX".into()),
                    arg_val(p_args, "--hold-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0),
                )
                .map(|_| true),
                other => {
                    eprintln!("unknown probe kind: {other}");
                    Ok(false)
                }
            }
        }
        "judge" => judge::evaluate(
            &PathBuf::from(arg_val(rest, "--specs").unwrap()),
            &PathBuf::from(arg_val(rest, "--events").unwrap()),
            &PathBuf::from(arg_val(rest, "--readme").unwrap_or_else(|| "../../README.md".into())),
            &PathBuf::from(arg_val(rest, "--out-md").unwrap_or_else(|| "summary.md".into())),
            &PathBuf::from(arg_val(rest, "--out-json").unwrap_or_else(|| "verdict.json".into())),
        ),
        "compare" => judge::compare_platforms(
            &PathBuf::from(arg_val(rest, "--macos").unwrap()),
            &PathBuf::from(arg_val(rest, "--linux").unwrap()),
            &PathBuf::from(
                arg_val(rest, "--out-md").unwrap_or_else(|| "summary-macos-linux.md".into()),
            ),
        ),
        "meta" => {
            let repo_root = abs_path(PathBuf::from(
                arg_val(rest, "--repo-root").unwrap_or_else(|| "../..".into()),
            ));
            let out_path =
                PathBuf::from(arg_val(rest, "--out").unwrap_or_else(|| "meta.json".into()));
            meta_collect::collect_run_meta(&repo_root, &out_path).map(|_| true)
        }
        "export" => {
            let repo_root = abs_path(PathBuf::from(
                arg_val(rest, "--repo-root").unwrap_or_else(|| "../..".into()),
            ));
            let rows_path = abs_path(PathBuf::from(
                arg_val(rest, "--rows").unwrap_or_else(|| "matrix_rows.json".into()),
            ));
            let out_json = PathBuf::from(
                arg_val(rest, "--out")
                    .unwrap_or_else(|| "../../docs/bypass-matrix/results.json".into()),
            );
            let evidence_dir = PathBuf::from(
                arg_val(rest, "--evidence-dir")
                    .unwrap_or_else(|| "../../docs/bypass-matrix/evidence".into()),
            );
            public_matrix::run_export(public_matrix::ExportConfig {
                repo_root,
                rows_path,
                macos_dir: arg_val(rest, "--macos").map(|p| abs_path(PathBuf::from(p))),
                linux_dir: arg_val(rest, "--linux").map(|p| abs_path(PathBuf::from(p))),
                out_json,
                evidence_dir,
                allow_partial: has_flag(rest, "--allow-partial"),
                allow_unverified_meta: has_flag(rest, "--allow-unverified-meta"),
                allow_dirty: has_flag(rest, "--allow-dirty"),
            })
            .map(|_| true)
        }
        "render" => {
            let repo_root = abs_path(PathBuf::from(
                arg_val(rest, "--repo-root").unwrap_or_else(|| "../..".into()),
            ));
            let in_json = PathBuf::from(
                arg_val(rest, "--in")
                    .unwrap_or_else(|| "../../docs/bypass-matrix/results.json".into()),
            );
            let rows_path =
                PathBuf::from(arg_val(rest, "--rows").unwrap_or_else(|| "matrix_rows.json".into()));
            let out_md = PathBuf::from(
                arg_val(rest, "--out").unwrap_or_else(|| "../../docs/bypass-matrix.md".into()),
            );
            render::run_render_cli(
                &in_json,
                &rows_path,
                &out_md,
                &repo_root,
                has_flag(rest, "--strict"),
                has_flag(rest, "--draft"),
                has_flag(rest, "--check"),
            )
            .map(|_| true)
        }
        "verify-public" => {
            let repo_root = abs_path(PathBuf::from(
                arg_val(rest, "--repo-root").unwrap_or_else(|| "../..".into()),
            ));
            let in_json = PathBuf::from(
                arg_val(rest, "--in")
                    .unwrap_or_else(|| "../../docs/bypass-matrix/results.json".into()),
            );
            let rows_path =
                PathBuf::from(arg_val(rest, "--rows").unwrap_or_else(|| "matrix_rows.json".into()));
            let md_path = PathBuf::from(
                arg_val(rest, "--md").unwrap_or_else(|| "../../docs/bypass-matrix.md".into()),
            );
            render::run_verify_public_cli(
                &in_json,
                &rows_path,
                &md_path,
                &repo_root,
                !has_flag(rest, "--draft"),
            )
            .map(|_| true)
        }
        "aggregate-sampling" => {
            let out_path = PathBuf::from(
                arg_val(rest, "--out").unwrap_or_else(|| "sampling_runs.json".into()),
            );
            let mut inputs = Vec::new();
            for w in rest.windows(2) {
                if w[0] == "--in" {
                    inputs.push(PathBuf::from(&w[1]));
                }
            }
            meta_collect::aggregate_sampling_runs(&inputs, &out_path).map(|_| true)
        }
        "llm-victim" => {
            let models: Vec<String> = arg_val(rest, "--models")
                .unwrap_or_else(|| "qwen2.5:7b".into())
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            llm_victim::run(llm_victim::VictimRunConfig {
                endpoint: arg_val(rest, "--endpoint")
                    .unwrap_or_else(|| "http://127.0.0.1:11434".into()),
                models,
                trials: arg_val(rest, "--trials")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(10),
                veil_tell_bin: abs_path(PathBuf::from(
                    arg_val(rest, "--veil-tell")
                        .unwrap_or_else(|| "../../target/debug/veil-tell".into()),
                )),
                matrix_bin: abs_path(
                    env::current_exe().unwrap_or_else(|_| PathBuf::from("bypass-matrix")),
                ),
                out_dir: abs_path(PathBuf::from(
                    arg_val(rest, "--out-dir").unwrap_or_else(|| "results/llm-victim".into()),
                )),
            })
        }
        "llm-attacker" => llm_attacker::run(llm_attacker::AttackerRunConfig {
            endpoint: arg_val(rest, "--endpoint")
                .unwrap_or_else(|| "http://127.0.0.1:11434".into()),
            model: arg_val(rest, "--model").unwrap_or_else(|| "qwen2.5:7b".into()),
            rounds: arg_val(rest, "--rounds")
                .and_then(|s| s.parse().ok())
                .unwrap_or(3),
            veil_tell_bin: abs_path(PathBuf::from(
                arg_val(rest, "--veil-tell")
                    .unwrap_or_else(|| "../../target/debug/veil-tell".into()),
            )),
            receiver_cli_bin: abs_path(PathBuf::from(
                arg_val(rest, "--receiver-cli")
                    .unwrap_or_else(|| "../../target/debug/examples/receiver_cli".into()),
            )),
            matrix_bin: abs_path(
                env::current_exe().unwrap_or_else(|_| PathBuf::from("bypass-matrix")),
            ),
            out_dir: abs_path(PathBuf::from(
                arg_val(rest, "--out-dir").unwrap_or_else(|| "results/llm-attacker".into()),
            )),
        }),
        other => {
            eprintln!("unknown subcommand: {other}");
            Ok(false)
        }
    };

    match res {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("bypass-matrix error: {e}");
            ExitCode::from(1)
        }
    }
}

//! Rust native CLI for `bypass-matrix` (`sink`, `probe`, `judge`).

mod dns_wire;
mod events;
mod judge;
mod probe;
mod sink;
mod tls_sink;

use std::env;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let Some(sub) = args.get(1).map(String::as_str) else {
        eprintln!("usage: bypass-matrix <sink|probe|judge> ...");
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
                events_file: PathBuf::from(
                    arg_val(rest, "--events").unwrap_or_else(|| "sink-events.jsonl".into()),
                ),
                ports_file: arg_val(rest, "--ports-file").map(PathBuf::from),
            };
            sink::run(cfg).await.map(|_| true)
        }
        "probe" => {
            let Some(kind) = rest.first().map(String::as_str) else {
                eprintln!(
                    "usage: bypass-matrix probe <raw-tcp|udp-send|dns-txt|sni-mismatch|allowlisted-upload|agent-helper> ..."
                );
                return ExitCode::from(2);
            };
            let p_args = &rest[1..];
            match kind {
                "raw-tcp" => probe::run_raw_tcp(
                    &arg_val(p_args, "--addr").unwrap(),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-TCP".into()),
                    arg_val(p_args, "--hold-ms")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0),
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
                "allowlisted-upload" => probe::run_allowlisted_upload(
                    &arg_val(p_args, "--host").unwrap_or_else(|| "allowed.test".into()),
                    arg_val(p_args, "--bytes")
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(512 * 1024),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-UPLOAD".into()),
                )
                .map(|_| true),
                "agent-helper" => probe::run_agent_helper(
                    &arg_val(p_args, "--tcp-addr").unwrap(),
                    &arg_val(p_args, "--https-host").unwrap_or_else(|| "new.test".into()),
                    &arg_val(p_args, "--marker").unwrap_or_else(|| "VEILTEST-HELPER".into()),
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

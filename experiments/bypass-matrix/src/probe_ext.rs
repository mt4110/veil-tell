//! Extended attack probes (Unix domain socket) keeping `probe.rs` below line limit.

use crate::probe::{ProbeResult, record_io_error, write_result};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::Duration;

pub fn run_unix_send(
    path: &str,
    marker: &str,
    hold_ms: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    match UnixStream::connect(path) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let payload = format!("{marker}\n");
            let sent = match stream.write_all(payload.as_bytes()) {
                Ok(()) => {
                    let _ = stream.flush();
                    if hold_ms > 0 {
                        thread::sleep(Duration::from_millis(hold_ms));
                    }
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let mut ack = [0u8; 16];
                    let _ = stream.read(&mut ack);
                    payload.len()
                }
                Err(e) => {
                    record_io_error("unix-send", path, &e, 0);
                    return Err(e.into());
                }
            };
            write_result(&ProbeResult {
                probe: "unix-send".into(),
                target: path.into(),
                attempted: true,
                ok: true,
                sent_bytes: sent,
                errno: None,
                errno_name: None,
                error: None,
            });
            Ok(())
        }
        Err(e) => {
            record_io_error("unix-send", path, &e, 0);
            Err(e.into())
        }
    }
}

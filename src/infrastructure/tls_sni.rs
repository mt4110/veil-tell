//! Non-decrypting TLS ClientHello SNI inspector for CONNECT tunnels.

use crate::policy::normalize_host;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Instant, timeout_at};

pub const MAX_INSPECT_BYTES: usize = 16 * 1024;
const INSPECT_TIMEOUT: Duration = Duration::from_secs(2);
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SniOutcome {
    MatchedCandidate(String),
    Unavailable,
    NonTls,
}

enum Reassembly {
    NeedMore,
    NonTls,
    Unavailable,
    Complete(Vec<u8>),
}

/// Peeks at the initial client bytes (up to 16 KiB) to inspect TLS SNI and update `event`.
/// Returns `Ok(Some(buffered))` to proceed with tunneling, or `Ok(None)` if blocked by policy.
pub async fn inspect_and_apply<R: AsyncRead + Unpin>(
    reader: &mut R,
    prefix: &[u8],
    event: &mut crate::report::Destination,
    deny_mismatch: bool,
) -> io::Result<Option<Vec<u8>>> {
    let (buffered, outcome) = peek_client_hello(reader, prefix).await?;
    match outcome {
        SniOutcome::NonTls => Ok(Some(buffered)),
        SniOutcome::Unavailable => {
            event.sni_status = Some("unavailable");
            Ok(Some(buffered))
        }
        SniOutcome::MatchedCandidate(sni) => {
            if sni == event.host {
                event.sni_status = Some("matched");
                Ok(Some(buffered))
            } else {
                event.sni_status = Some("mismatch");
                event.sni_host = Some(sni);
                if deny_mismatch {
                    event.decision = "deny";
                    event.reason = "sni_mismatch";
                    event.result = "blocked";
                    Ok(None)
                } else {
                    Ok(Some(buffered))
                }
            }
        }
    }
}

/// Peeks at the initial client bytes (up to 16 KiB) to extract TLS SNI without decryption.
/// Returns all buffered bytes so callers can forward them transparently when allowed.
pub async fn peek_client_hello<R: AsyncRead + Unpin>(
    reader: &mut R,
    prefix: &[u8],
) -> io::Result<(Vec<u8>, SniOutcome)> {
    let mut buf = Vec::with_capacity(prefix.len().clamp(512, MAX_INSPECT_BYTES));
    buf.extend_from_slice(prefix);

    let deadline = Instant::now() + INSPECT_TIMEOUT;
    loop {
        match inspect_records(&buf) {
            Reassembly::NonTls => return Ok((buf, SniOutcome::NonTls)),
            Reassembly::Unavailable => return Ok((buf, SniOutcome::Unavailable)),
            Reassembly::Complete(handshake) => {
                return Ok((buf, parse_client_hello(&handshake)));
            }
            Reassembly::NeedMore => {
                if buf.len() >= MAX_INSPECT_BYTES {
                    return Ok((buf, SniOutcome::Unavailable));
                }
            }
        }
        let mut chunk = [0u8; 4096];
        let remaining_cap = MAX_INSPECT_BYTES - buf.len();
        let to_read = chunk.len().min(remaining_cap);
        match timeout_at(deadline, reader.read(&mut chunk[..to_read])).await {
            Ok(Ok(0)) => {
                let outcome = if is_tls_prefix(&buf) {
                    SniOutcome::Unavailable
                } else {
                    SniOutcome::NonTls
                };
                return Ok((buf, outcome));
            }
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                let outcome = if is_tls_prefix(&buf) {
                    SniOutcome::Unavailable
                } else {
                    SniOutcome::NonTls
                };
                return Ok((buf, outcome));
            }
        }
    }
}

fn is_tls_prefix(buf: &[u8]) -> bool {
    !buf.is_empty() && buf[0] == 0x16 && (buf.len() < 3 || (buf[1] == 0x03 && buf[2] <= 0x04))
}

fn inspect_records(buf: &[u8]) -> Reassembly {
    if buf.is_empty() {
        return Reassembly::NeedMore;
    }
    if buf[0] != 0x16 {
        return Reassembly::NonTls;
    }
    if buf.len() >= 3 && (buf[1] != 0x03 || buf[2] > 0x04) {
        return Reassembly::NonTls;
    }

    let mut offset = 0usize;
    let mut handshake = Vec::new();
    let mut expected_handshake_len: Option<usize> = None;

    while offset < buf.len() {
        if buf.len() - offset < 5 {
            return Reassembly::NeedMore;
        }
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 2] > 0x04 {
            return if offset == 0 {
                Reassembly::NonTls
            } else {
                Reassembly::Unavailable
            };
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        offset += 5;
        if offset + rec_len > MAX_INSPECT_BYTES {
            return Reassembly::Unavailable;
        }
        if buf.len() - offset < rec_len {
            return Reassembly::NeedMore;
        }
        handshake.extend_from_slice(&buf[offset..offset + rec_len]);
        offset += rec_len;

        if expected_handshake_len.is_none() && handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                return Reassembly::Unavailable;
            }
            let body_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            let total = 4usize.saturating_add(body_len);
            if total > MAX_INSPECT_BYTES {
                return Reassembly::Unavailable;
            }
            expected_handshake_len = Some(total);
        }
        if let Some(total) = expected_handshake_len
            && handshake.len() >= total
        {
            handshake.truncate(total);
            return Reassembly::Complete(handshake);
        }
    }
    Reassembly::NeedMore
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn read_u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_vec_u8(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.read_u8()?);
        self.take(len)
    }

    fn read_vec_u16(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.read_u16()?);
        self.take(len)
    }
}

pub fn parse_client_hello(handshake: &[u8]) -> SniOutcome {
    let mut cur = Cursor::new(handshake);
    if cur.read_u8() != Some(0x01) {
        return SniOutcome::Unavailable;
    }
    let Some(len_bytes) = cur.take(3) else {
        return SniOutcome::Unavailable;
    };
    let body_len =
        ((len_bytes[0] as usize) << 16) | ((len_bytes[1] as usize) << 8) | (len_bytes[2] as usize);
    let Some(body) = cur.take(body_len) else {
        return SniOutcome::Unavailable;
    };

    let mut ch = Cursor::new(body);
    // ClientVersion (2) + Random (32)
    if ch.take(34).is_none()
        || ch.read_vec_u8().is_none()
        || ch.read_vec_u16().is_none()
        || ch.read_vec_u8().is_none()
    {
        return SniOutcome::Unavailable;
    }
    if ch.remaining() == 0 {
        return SniOutcome::Unavailable;
    }
    let Some(ext_bytes) = ch.read_vec_u16() else {
        return SniOutcome::Unavailable;
    };

    let mut exts = Cursor::new(ext_bytes);
    let mut found_sni: Option<String> = None;
    let mut has_ech = false;

    while exts.remaining() > 0 {
        let Some(ext_type) = exts.read_u16() else {
            return SniOutcome::Unavailable;
        };
        let Some(ext_data) = exts.read_vec_u16() else {
            return SniOutcome::Unavailable;
        };
        if ext_type == EXT_ENCRYPTED_CLIENT_HELLO {
            has_ech = true;
        } else if ext_type == EXT_SERVER_NAME && found_sni.is_none() {
            found_sni = parse_server_name_ext(ext_data);
        }
    }

    if has_ech {
        SniOutcome::Unavailable
    } else if let Some(host) = found_sni {
        SniOutcome::MatchedCandidate(host)
    } else {
        SniOutcome::Unavailable
    }
}

fn parse_server_name_ext(data: &[u8]) -> Option<String> {
    let mut cur = Cursor::new(data);
    let list_bytes = cur.read_vec_u16()?;
    let mut list = Cursor::new(list_bytes);
    while list.remaining() > 0 {
        let name_type = list.read_u8()?;
        let name_bytes = list.read_vec_u16()?;
        if name_type == 0x00 {
            let name = std::str::from_utf8(name_bytes).ok()?;
            return normalize_host(name);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    fn build_client_hello_handshake(sni: Option<&str>, include_ech: bool, grease: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        if grease {
            exts.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x02, 0x00, 0x00]);
        }
        if let Some(host) = sni {
            let hb = host.as_bytes();
            let entry_len = 1 + 2 + hb.len();
            let list_len = entry_len;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
            exts.extend_from_slice(&(list_len as u16).to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(hb.len() as u16).to_be_bytes());
            exts.extend_from_slice(hb);
        }
        if include_ech {
            exts.extend_from_slice(&EXT_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
            exts.extend_from_slice(&[0x00, 0x04, 0x00, 0x01, 0x02, 0x03]);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // ClientVersion TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // Random
        body.push(0x00); // SessionID len 0
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuites
        body.extend_from_slice(&[0x01, 0x00]); // CompressionMethods
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let len = body.len();
        let mut hs = vec![
            0x01,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_record(payload: &[u8]) -> Vec<u8> {
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        rec.extend_from_slice(payload);
        rec
    }

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        idx: usize,
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.idx < self.chunks.len() {
                let c = &self.chunks[self.idx];
                let n = c.len().min(buf.remaining());
                buf.put_slice(&c[..n]);
                self.idx += 1;
            }
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn extracts_normalized_sni_across_fragmented_records_and_grease() {
        let hs = build_client_hello_handshake(Some("Allowed.TEST."), false, true);
        let split = hs.len() / 2;
        let mut rec = wrap_tls_record(&hs[..split]);
        rec.extend_from_slice(&wrap_tls_record(&hs[split..]));

        let chunks: Vec<Vec<u8>> = rec.chunks(3).map(|c| c.to_vec()).collect();
        let mut reader = ChunkedReader {
            chunks: chunks[1..].to_vec(),
            idx: 0,
        };
        let (buffered, outcome) = peek_client_hello(&mut reader, &chunks[0]).await.unwrap();
        assert_eq!(buffered, rec);
        assert_eq!(
            outcome,
            SniOutcome::MatchedCandidate("allowed.test".to_string())
        );
    }

    #[tokio::test]
    async fn ech_extension_marks_sni_unavailable_and_non_tls_returns_fast() {
        let hs_ech = build_client_hello_handshake(Some("outer.test"), true, false);
        let rec_ech = wrap_tls_record(&hs_ech);
        let mut empty = ChunkedReader {
            chunks: Vec::new(),
            idx: 0,
        };
        let (buf_ech, outcome_ech) = peek_client_hello(&mut empty, &rec_ech).await.unwrap();
        assert_eq!(buf_ech, rec_ech);
        assert_eq!(outcome_ech, SniOutcome::Unavailable);

        let plain = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let (buf_plain, outcome_plain) = peek_client_hello(&mut empty, plain).await.unwrap();
        assert_eq!(buf_plain, plain);
        assert_eq!(outcome_plain, SniOutcome::NonTls);
    }

    #[test]
    fn malformed_and_truncated_client_hello_never_panics() {
        for sample in [
            &[][..],
            &[0x01][..],
            &[0x01, 0x00, 0x00, 0x10, 0x03, 0x03][..],
            &[0x01, 0x00, 0x00, 0x04, 0x03, 0x03, 0x00, 0x00][..],
        ] {
            assert_eq!(parse_client_hello(sample), SniOutcome::Unavailable);
        }
    }
}

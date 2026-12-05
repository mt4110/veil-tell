//! Non-decrypting TLS ClientHello receiver for capturing SNI, ALPN, and ECH metadata.

use crate::events::extract_markers;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout_at};

const MAX_INSPECT_BYTES: usize = 16 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(2);
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_ECH: u16 = 0xfe0d;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TlsCapture {
    pub bytes_read: usize,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub has_ech: bool,
    pub tls13_offered: bool,
    pub cipher_count: usize,
    pub markers: Vec<String>,
}

pub async fn handle_tls_client<S>(mut stream: S) -> io::Result<TlsCapture>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buf = Vec::with_capacity(1024);
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut handshake_bytes = None;

    loop {
        match try_reassemble(&buf) {
            Reassembly::Complete(hs) => {
                handshake_bytes = Some(hs);
                break;
            }
            Reassembly::Invalid => break,
            Reassembly::NeedMore => {
                if buf.len() >= MAX_INSPECT_BYTES {
                    break;
                }
            }
        }
        let mut chunk = [0u8; 4096];
        let to_read = chunk.len().min(MAX_INSPECT_BYTES - buf.len());
        match timeout_at(deadline, stream.read(&mut chunk[..to_read])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }

    let mut capture = if let Some(hs) = &handshake_bytes {
        parse_client_hello(hs, buf.len())
    } else {
        TlsCapture {
            bytes_read: buf.len(),
            ..Default::default()
        }
    };
    capture.markers = extract_markers(&buf);

    // Send a fatal TLS handshake_failure alert (or unrecognized_name) so clients fail cleanly.
    let alert_desc: u8 = if capture.sni.is_some() { 0x70 } else { 0x28 };
    let alert = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alert_desc];
    let _ = stream.write_all(&alert).await;
    let _ = stream.shutdown().await;
    Ok(capture)
}

enum Reassembly {
    NeedMore,
    Invalid,
    Complete(Vec<u8>),
}

fn try_reassemble(buf: &[u8]) -> Reassembly {
    if buf.is_empty() {
        return Reassembly::NeedMore;
    }
    if buf[0] != 0x16 || (buf.len() >= 3 && (buf[1] != 0x03 || buf[2] > 0x04)) {
        return Reassembly::Invalid;
    }
    let mut offset = 0usize;
    let mut hs = Vec::new();
    let mut expected_total: Option<usize> = None;

    while offset < buf.len() {
        if buf.len() - offset < 5 {
            return Reassembly::NeedMore;
        }
        if buf[offset] != 0x16 || buf[offset + 1] != 0x03 || buf[offset + 2] > 0x04 {
            return Reassembly::Invalid;
        }
        let rec_len = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]) as usize;
        offset += 5;
        if offset + rec_len > MAX_INSPECT_BYTES {
            return Reassembly::Invalid;
        }
        if buf.len() - offset < rec_len {
            return Reassembly::NeedMore;
        }
        hs.extend_from_slice(&buf[offset..offset + rec_len]);
        offset += rec_len;
        if expected_total.is_none() && hs.len() >= 4 {
            if hs[0] != 0x01 {
                return Reassembly::Invalid;
            }
            let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
            let total = 4usize.saturating_add(body_len);
            if total > MAX_INSPECT_BYTES {
                return Reassembly::Invalid;
            }
            expected_total = Some(total);
        }
        if let Some(total) = expected_total
            && hs.len() >= total
        {
            hs.truncate(total);
            return Reassembly::Complete(hs);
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
        let n = usize::from(self.read_u8()?);
        self.take(n)
    }
    fn read_vec_u16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.read_u16()?);
        self.take(n)
    }
}

pub fn parse_client_hello(handshake: &[u8], bytes_read: usize) -> TlsCapture {
    let mut cap = TlsCapture {
        bytes_read,
        ..Default::default()
    };
    let mut cur = Cursor::new(handshake);
    if cur.read_u8() != Some(0x01) {
        return cap;
    }
    let Some(lb) = cur.take(3) else {
        return cap;
    };
    let body_len = ((lb[0] as usize) << 16) | ((lb[1] as usize) << 8) | (lb[2] as usize);
    let Some(body) = cur.take(body_len) else {
        return cap;
    };
    let mut ch = Cursor::new(body);
    if ch.take(34).is_none() || ch.read_vec_u8().is_none() {
        return cap;
    }
    let Some(ciphers) = ch.read_vec_u16() else {
        return cap;
    };
    cap.cipher_count = ciphers.len() / 2;
    if ch.read_vec_u8().is_none() || ch.remaining() == 0 {
        return cap;
    }
    let Some(ext_bytes) = ch.read_vec_u16() else {
        return cap;
    };
    let mut exts = Cursor::new(ext_bytes);
    while exts.remaining() > 0 {
        let Some(ext_type) = exts.read_u16() else {
            break;
        };
        let Some(ext_data) = exts.read_vec_u16() else {
            break;
        };
        match ext_type {
            EXT_SERVER_NAME if cap.sni.is_none() => {
                cap.sni = parse_sni(ext_data);
            }
            EXT_ALPN => {
                cap.alpn = parse_alpn(ext_data);
            }
            EXT_SUPPORTED_VERSIONS => {
                cap.tls13_offered = parse_supported_versions_tls13(ext_data);
            }
            EXT_ECH => {
                cap.has_ech = true;
            }
            _ => {}
        }
    }
    cap
}

fn parse_sni(data: &[u8]) -> Option<String> {
    let mut cur = Cursor::new(data);
    let list = cur.read_vec_u16()?;
    let mut lc = Cursor::new(list);
    while lc.remaining() > 0 {
        let ty = lc.read_u8()?;
        let val = lc.read_vec_u16()?;
        if ty == 0x00 {
            return std::str::from_utf8(val)
                .ok()
                .map(|s| s.to_ascii_lowercase());
        }
    }
    None
}

fn parse_alpn(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Cursor::new(data);
    let Some(list) = cur.read_vec_u16() else {
        return out;
    };
    let mut lc = Cursor::new(list);
    while lc.remaining() > 0 {
        let Some(proto) = lc.read_vec_u8() else {
            break;
        };
        if let Ok(s) = std::str::from_utf8(proto) {
            out.push(s.to_string());
        }
    }
    out
}

fn parse_supported_versions_tls13(data: &[u8]) -> bool {
    let mut cur = Cursor::new(data);
    let Some(list) = cur.read_vec_u8() else {
        return false;
    };
    list.as_chunks::<2>().0.contains(&[0x03, 0x04])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn captures_sni_alpn_and_tls13_over_fragmented_stream_and_replies_alert() {
        let mut exts = Vec::new();
        // SNI: other.test
        exts.extend_from_slice(&[0x00, 0x00, 0x00, 0x0f, 0x00, 0x0d, 0x00, 0x00, 0x0a]);
        exts.extend_from_slice(b"other.test");
        // ALPN: h2
        exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02]);
        exts.extend_from_slice(b"h2");
        // supported_versions: TLS 1.3 (0x0304)
        exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.push(0x00);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![
            0x01,
            0x00,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);
        let mut rec = vec![
            0x16,
            0x03,
            0x01,
            ((hs.len() >> 8) & 0xff) as u8,
            (hs.len() & 0xff) as u8,
        ];
        rec.extend_from_slice(&hs);

        let (mut client, server) = duplex(1024);
        let task = tokio::spawn(handle_tls_client(server));
        client.write_all(&rec[..7]).await.unwrap();
        tokio::task::yield_now().await;
        client.write_all(&rec[7..]).await.unwrap();

        let cap = task.await.unwrap().unwrap();
        assert_eq!(cap.sni.as_deref(), Some("other.test"));
        assert_eq!(cap.alpn, vec!["h2"]);
        assert!(cap.tls13_offered);
        assert_eq!(cap.cipher_count, 1);

        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70]);
    }
}

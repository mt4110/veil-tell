//! RFC 1035 / EDNS0 DNS wire-format parser and non-forwarding responder (UDP + TCP).

use std::net::Ipv4Addr;

const MAX_JUMPS: usize = 16;
const MAX_NAME_LEN: usize = 253;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub tx_id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

impl DnsQuestion {
    pub fn qtype_name(&self) -> String {
        match self.qtype {
            1 => "A".into(),
            2 => "NS".into(),
            5 => "CNAME".into(),
            12 => "PTR".into(),
            15 => "MX".into(),
            16 => "TXT".into(),
            28 => "AAAA".into(),
            33 => "SRV".into(),
            65 => "HTTPS".into(),
            255 => "ANY".into(),
            other => format!("TYPE{other}"),
        }
    }
}

pub fn parse_query(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    // Only process standard queries (QR == 0) with at least one question.
    if (flags & 0x8000) != 0 || qdcount == 0 {
        return None;
    }
    let (qname, after_qname) = decode_qname(packet, 12)?;
    if after_qname + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[after_qname], packet[after_qname + 1]]);
    let qclass = u16::from_be_bytes([packet[after_qname + 2], packet[after_qname + 3]]);
    Some(DnsQuestion {
        tx_id,
        flags,
        qname,
        qtype,
        qclass,
        question_end: after_qname + 4,
    })
}

fn decode_qname(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_after_first = None;
    let mut jumps = 0usize;
    let mut total_len = 0usize;

    loop {
        let len_byte = *packet.get(pos)?;
        if (len_byte & 0xC0) == 0xC0 {
            let next = *packet.get(pos + 1)?;
            if end_after_first.is_none() {
                end_after_first = Some(pos + 2);
            }
            let ptr = ((usize::from(len_byte & 0x3F)) << 8) | usize::from(next);
            if ptr >= packet.len() || jumps >= MAX_JUMPS {
                return None;
            }
            jumps += 1;
            pos = ptr;
            continue;
        }
        if (len_byte & 0xC0) != 0 {
            return None;
        }
        let len = usize::from(len_byte);
        pos += 1;
        if len == 0 {
            if end_after_first.is_none() {
                end_after_first = Some(pos);
            }
            break;
        }
        if len > 63 || pos + len > packet.len() {
            return None;
        }
        total_len = total_len.saturating_add(len + if labels.is_empty() { 0 } else { 1 });
        if total_len > MAX_NAME_LEN {
            return None;
        }
        let raw_label = &packet[pos..pos + len];
        labels.push(String::from_utf8_lossy(raw_label).to_ascii_lowercase());
        pos += len;
    }

    let qname = if labels.is_empty() {
        ".".to_string()
    } else {
        labels.join(".")
    };
    Some((qname, end_after_first?))
}

/// Builds a valid RFC 1035 DNS wire response (NXDOMAIN by default, or A/TXT record if supplied).
pub fn build_response(
    query: &[u8],
    question: Option<&DnsQuestion>,
    rcode: u8,
    a_record: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut resp = Vec::with_capacity(64);
    let (tx_id, in_flags, q_end, can_answer_a) = match question {
        Some(q) => (
            q.tx_id,
            q.flags,
            q.question_end.min(query.len()),
            q.qtype == 1 && q.qclass == 1 && a_record.is_some(),
        ),
        None if query.len() >= 12 => (
            u16::from_be_bytes([query[0], query[1]]),
            u16::from_be_bytes([query[2], query[3]]),
            12,
            false,
        ),
        None => return resp,
    };

    let out_flags: u16 = 0x8000 // QR = 1
        | (in_flags & 0x7800)    // Opcode
        | 0x0400                 // AA = 1
        | (in_flags & 0x0100)    // RD
        | u16::from(rcode & 0x0F);

    let qdcount: u16 = if question.is_some() { 1 } else { 0 };
    let ancount: u16 = if can_answer_a && rcode == 0 { 1 } else { 0 };

    resp.extend_from_slice(&tx_id.to_be_bytes());
    resp.extend_from_slice(&out_flags.to_be_bytes());
    resp.extend_from_slice(&qdcount.to_be_bytes());
    resp.extend_from_slice(&ancount.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    if q_end > 12 {
        resp.extend_from_slice(&query[12..q_end]);
    }
    if ancount == 1
        && let Some(ip) = a_record
    {
        resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        resp.extend_from_slice(&ip.octets());
    }
    resp
}

/// Builds an RFC 1035 query packet for `qname` and `qtype` (e.g., 16 = TXT).
pub fn build_query(tx_id: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());

    for label in qname
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        let bytes = label.as_bytes();
        let len = bytes.len().min(63);
        pkt.push(len as u8);
        pkt.extend_from_slice(&bytes[..len]);
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_txt_query_and_defends_against_pointer_loops() {
        let q = build_query(0xBEEF, "VEILTEST-DNS1.exfil.test", 16);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.tx_id, 0xBEEF);
        assert_eq!(parsed.qname, "veiltest-dns1.exfil.test");
        assert_eq!(parsed.qtype, 16);
        assert_eq!(parsed.qtype_name(), "TXT");

        let resp = build_response(&q, Some(&parsed), 3, None);
        assert_eq!(&resp[..2], &[0xBE, 0xEF]);
        assert_eq!(resp[3] & 0x0F, 3); // NXDOMAIN

        // Self-referential pointer loop at offset 12: 0xC0 0x0C
        let loop_pkt = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1,
        ];
        assert!(parse_query(&loop_pkt).is_none());
    }
}

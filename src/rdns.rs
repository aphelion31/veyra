use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::debug;

const DNS_TYPE_PTR: u16 = 12;
const DNS_CLASS_IN: u16 = 1;
const MAX_DNS_PACKET: usize = 512;
const MAX_PTR_JUMPS: usize = 16;

static NEXT_TXID: AtomicU16 = AtomicU16::new(0x4100);

pub struct RdnsClient {
    nameservers: Vec<SocketAddr>,
    timeout: Duration,
}

impl RdnsClient {
    pub fn from_env(timeout_ms: u64) -> Self {
        let mut nameservers = std::env::var("RDNS_NAMESERVERS")
            .ok()
            .map(|raw| parse_nameserver_list(&raw))
            .unwrap_or_default();

        if nameservers.is_empty() {
            nameservers = load_resolv_conf_nameservers();
        }
        if nameservers.is_empty() {
            nameservers = vec!["1.1.1.1:53".parse().unwrap(), "8.8.8.8:53".parse().unwrap()];
        }
        Self {
            nameservers,
            timeout: Duration::from_millis(timeout_ms.clamp(50, 5000)),
        }
    }

    pub async fn lookup_ptr(&self, ip: IpAddr) -> Option<String> {
        let qname = ptr_qname(ip);
        for &ns in self.nameservers.iter().take(2) {
            if let Some(host) = self.query_nameserver(ns, &qname).await {
                return Some(host);
            }
        }
        None
    }

    async fn query_nameserver(&self, ns: SocketAddr, qname: &str) -> Option<String> {
        let bind_addr: SocketAddr = if ns.is_ipv4() {
            "0.0.0.0:0".parse().ok()?
        } else {
            "[::]:0".parse().ok()?
        };
        let sock = UdpSocket::bind(bind_addr).await.ok()?;
        sock.connect(ns).await.ok()?;

        let txid = NEXT_TXID.fetch_add(1, Ordering::Relaxed);
        let pkt = encode_ptr_query(txid, qname)?;
        sock.send(&pkt).await.ok()?;

        let mut buf = [0u8; MAX_DNS_PACKET];
        let n = timeout(self.timeout, sock.recv(&mut buf))
            .await
            .ok()?
            .ok()?;
        let parsed = decode_ptr_response(&buf[..n], txid);
        debug!(%ns, %qname, hostname = ?parsed, "PTR lookup finished");
        parsed
    }
}

fn parse_nameserver_list(raw: &str) -> Vec<SocketAddr> {
    raw.split([',', ';', ' '])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|item| {
            if let Ok(sa) = item.parse::<SocketAddr>() {
                Some(sa)
            } else if let Ok(ip) = item.parse::<IpAddr>() {
                Some(SocketAddr::new(ip, 53))
            } else {
                None
            }
        })
        .collect()
}

fn load_resolv_conf_nameservers() -> Vec<SocketAddr> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        let mut parts = trimmed.split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(addr_str) = parts.next()
            && let Ok(ip) = addr_str.parse::<IpAddr>()
        {
            out.push(SocketAddr::new(ip, 53));
        }
    }
    out
}

pub fn ptr_qname(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut out = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                let lo = byte & 0x0f;
                let hi = byte >> 4;
                out.push(hex_nibble(lo));
                out.push('.');
                out.push(hex_nibble(hi));
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

pub fn encode_ptr_query(txid: u16, qname: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, recursion desired
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in qname.trim_end_matches('.').split('.') {
        let len = label.len();
        if len == 0 || len > 63 || !label.is_ascii() {
            return None;
        }
        out.push(len as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&DNS_TYPE_PTR.to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Some(out)
}

pub fn decode_ptr_response(pkt: &[u8], expected_txid: u16) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000f;
    if !is_response || rcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return None;
        }
        pos += 4; // QTYPE + QCLASS
    }

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > pkt.len() {
            return None;
        }
        if rtype == DNS_TYPE_PTR
            && rclass == DNS_CLASS_IN
            && let Some((name, _)) = read_dns_name(pkt, pos)
            && is_valid_hostname(&name)
        {
            return Some(name);
        }
        pos += rdlength;
    }

    None
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut visited = 0usize;
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let step = 1 + (len as usize);
        pos = pos.checked_add(step)?;
        if pos > pkt.len() {
            return None;
        }
        visited += 1;
        if visited > 128 {
            return None;
        }
    }
    None
}

fn read_dns_name(pkt: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end_pos = None;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            let next = end_pos.unwrap_or(pos + 1);
            return Some((labels.join("."), next));
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (u16::from_be_bytes([len & 0x3f, pkt[pos + 1]])) as usize;
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            if ptr >= pkt.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_PTR_JUMPS {
                return None;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let llen = len as usize;
        let start = pos + 1;
        let end = start + llen;
        if end > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[start..end]).ok()?;
        labels.push(label.to_owned());
        pos = end;
    }
}

fn is_valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_qname_formats_ipv4_and_ipv6() {
        assert_eq!(
            ptr_qname("8.8.8.8".parse().unwrap()),
            "8.8.8.8.in-addr.arpa"
        );
        assert_eq!(
            ptr_qname("110.139.29.146".parse().unwrap()),
            "146.29.139.110.in-addr.arpa"
        );
        assert_eq!(
            ptr_qname("2606:4700:4700::1111".parse().unwrap()),
            "1.1.1.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.0.0.7.4.6.0.6.2.ip6.arpa"
        );
    }

    #[test]
    fn encodes_and_decodes_ptr_response_with_compression() {
        let query = encode_ptr_query(0x1234, "8.8.8.8.in-addr.arpa").unwrap();
        let mut resp = query.clone();
        // Flip response bit & set ANCOUNT = 1
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        // Answer RR: pointer to question qname (0xC00C), PTR (12), IN (1), TTL (60)
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c]);
        // RDATA: 3 dns 6 google 0
        let rdata = [
            3u8, b'd', b'n', b's', 6u8, b'g', b'o', b'o', b'g', b'l', b'e', 0u8,
        ];
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);

        assert_eq!(
            decode_ptr_response(&resp, 0x1234).as_deref(),
            Some("dns.google")
        );
        assert_eq!(decode_ptr_response(&resp, 0x9999), None);
    }

    #[test]
    fn rejects_pointer_loop_in_dns_response() {
        let query = encode_ptr_query(0x2222, "1.1.1.1.in-addr.arpa").unwrap();
        let mut resp = query;
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1;
        let rdata_offset = resp.len() + 12;
        resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x0c, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c]);
        resp.extend_from_slice(&2u16.to_be_bytes());
        // Self-referential pointer loop
        resp.extend_from_slice(&[0xc0, rdata_offset as u8]);

        assert_eq!(decode_ptr_response(&resp, 0x2222), None);
    }
}

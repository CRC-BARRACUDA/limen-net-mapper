use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::model::Node;
use crate::services::PROBE_PORTS;

const NETBIOS_PORT: u16 = 137;
const MDNS_PORT: u16 = 5353;
const LLMNR_PORT: u16 = 5355;

const UDP_TIMEOUT: Duration = Duration::from_millis(320);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(350);
const MAX_WORKERS: usize = 8;

#[derive(Debug, Clone, Default)]
pub struct ActiveResolveResult {

    pub resolved: Vec<(String, String)>,

    pub queried: usize,
}

pub fn run_active_resolve(nodes: &[Node]) -> ActiveResolveResult {
    let targets: Vec<(String, String)> = nodes
        .iter()
        .filter(|n| !n.is_localhost && !n.hidden)
        .filter(|n| n.ip.parse::<Ipv4Addr>().is_ok())
        .map(|n| (n.mac.clone(), n.ip.clone()))
        .collect();

    let queried = targets.len();
    if targets.is_empty() {
        return ActiveResolveResult::default();
    }

    let queue = Arc::new(Mutex::new(targets));
    let found = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let worker_count = queried.min(MAX_WORKERS);

    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let q = Arc::clone(&queue);
        let out = Arc::clone(&found);
        handles.push(thread::spawn(move || loop {
            let item = {
                let mut guard = q.lock().unwrap_or_else(|e| e.into_inner());
                guard.pop()
            };
            let Some((mac, ip)) = item else { break };
            if let Some(name) = resolve_host(&ip) {
                let mut guard = out.lock().unwrap_or_else(|e| e.into_inner());
                guard.push((mac, name));
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let resolved = found.lock().map(|g| g.clone()).unwrap_or_default();
    ActiveResolveResult { resolved, queried }
}

pub fn probe_host_ports(ip: &str) -> Vec<u16> {
    let Ok(addr) = ip.parse::<Ipv4Addr>() else {
        return Vec::new();
    };
    let open = Arc::new(Mutex::new(Vec::<u16>::new()));
    let mut handles = Vec::with_capacity(PROBE_PORTS.len());

    for &port in PROBE_PORTS {
        let out = Arc::clone(&open);
        handles.push(thread::spawn(move || {
            let sock = SocketAddr::V4(SocketAddrV4::new(addr, port));
            if TcpStream::connect_timeout(&sock, TCP_PROBE_TIMEOUT).is_ok() {
                let mut guard = out.lock().unwrap_or_else(|e| e.into_inner());
                guard.push(port);
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let mut ports = open.lock().map(|g| g.clone()).unwrap_or_default();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn resolve_host(ip: &str) -> Option<String> {
    if let Ok(addr) = ip.parse::<Ipv4Addr>() {
        if let Some(nb) = query_netbios_name(addr) {
            return Some(nb);
        }
        if let Some(mdns) = query_ptr_udp(addr, MDNS_PORT, true) {
            return Some(mdns);
        }
        if let Some(llmnr) = query_ptr_udp(addr, LLMNR_PORT, false) {
            return Some(llmnr);
        }
    }
    reverse_dns_lookup(ip)
}

fn query_netbios_name(target: Ipv4Addr) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(UDP_TIMEOUT)).ok()?;
    socket.set_write_timeout(Some(UDP_TIMEOUT)).ok()?;

    let tx_id: u16 = ((target.octets()[2] as u16) << 8) | (target.octets()[3] as u16);
    let packet = build_nbstat_query(tx_id);
    socket
        .send_to(&packet, SocketAddrV4::new(target, NETBIOS_PORT))
        .ok()?;

    let mut buf = [0u8; 1024];
    let (len, _) = socket.recv_from(&mut buf).ok()?;
    parse_nbstat_response(&buf[..len], tx_id)
}

pub(crate) fn build_nbstat_query(tx_id: u16) -> [u8; 50] {
    let mut pkt = [0u8; 50];
    pkt[0..2].copy_from_slice(&tx_id.to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[12] = 32;
    pkt[13] = b'C';
    pkt[14] = b'K';
    for b in &mut pkt[15..45] {
        *b = b'A';
    }
    pkt[45] = 0x00;
    pkt[46..48].copy_from_slice(&0x0021u16.to_be_bytes());
    pkt[48..50].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt
}

pub(crate) fn parse_nbstat_response(buf: &[u8], expected_tx_id: u16) -> Option<String> {
    if buf.len() < 57 {
        return None;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if tx_id != expected_tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if (flags & 0x8000) == 0 || ancount == 0 {
        return None;
    }

    let mut pos = 12usize;
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len as usize;
    }
    if pos + 11 > buf.len() {
        return None;
    }
    let rr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    if rr_type != 0x0021 {
        return None;
    }
    let num_names = buf[pos + 10] as usize;
    let mut cursor = pos + 11;

    let mut fallback: Option<String> = None;
    for _ in 0..num_names {
        if cursor + 18 > buf.len() {
            break;
        }
        let raw_name = &buf[cursor..cursor + 15];
        let suffix = buf[cursor + 15];
        let name_flags = u16::from_be_bytes([buf[cursor + 16], buf[cursor + 17]]);
        cursor += 18;

        if (name_flags & 0x8000) != 0 {
            continue;
        }
        let cleaned: String = raw_name
            .iter()
            .copied()
            .filter(|&b| (0x20..=0x7E).contains(&b))
            .map(|b| b as char)
            .collect::<String>()
            .trim()
            .to_string();

        if cleaned.is_empty() || cleaned.starts_with("__") {
            continue;
        }
        if suffix == 0x00 {
            return Some(cleaned);
        }
        if suffix == 0x20 && fallback.is_none() {
            fallback = Some(cleaned);
        }
    }
    fallback
}

fn query_ptr_udp(target: Ipv4Addr, port: u16, unicast_response_bit: bool) -> Option<String> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.set_read_timeout(Some(UDP_TIMEOUT)).ok()?;
    socket.set_write_timeout(Some(UDP_TIMEOUT)).ok()?;

    let tx_id: u16 = if unicast_response_bit {
        0
    } else {
        ((target.octets()[2] as u16) << 8) ^ ((target.octets()[3] as u16) | 0x4200)
    };
    let pkt = build_ptr_query(target, tx_id, unicast_response_bit);
    socket.send_to(&pkt, SocketAddrV4::new(target, port)).ok()?;

    let mut buf = [0u8; 1024];
    let (len, _) = socket.recv_from(&mut buf).ok()?;
    parse_ptr_response(&buf[..len])
}

pub(crate) fn build_ptr_query(target: Ipv4Addr, tx_id: u16, qu_bit: bool) -> Vec<u8> {
    let [a, b, c, d] = target.octets();
    let qname = format!("{d}.{c}.{b}.{a}.in-addr.arpa");
    let mut pkt = Vec::with_capacity(64);

    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in qname.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);

    pkt.extend_from_slice(&12u16.to_be_bytes());

    let qclass: u16 = if qu_bit { 0x8001 } else { 0x0001 };
    pkt.extend_from_slice(&qclass.to_be_bytes());
    pkt
}

pub(crate) fn parse_ptr_response(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if (flags & 0x8000) == 0 || ancount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        pos = pos.checked_add(4)?;
        if pos > buf.len() {
            return None;
        }
    }

    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        let rdata_start = pos + 10;
        let rdata_end = rdata_start.checked_add(rdlength)?;
        if rdata_end > buf.len() {
            return None;
        }
        if rr_type == 12 {

            if let Some(fqdn) = read_dns_name(buf, rdata_start) {
                let short = fqdn
                    .trim_end_matches('.')
                    .trim_end_matches(".local")
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .trim();
                if !short.is_empty() {
                    return Some(short.to_string());
                }
            }
        }
        pos = rdata_end;
    }
    None
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut jumps = 0;
    while pos < buf.len() && jumps < 64 {
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (pos + 2 <= buf.len()).then_some(pos + 2);
        }
        pos += 1 + len as usize;
        jumps += 1;
    }
    None
}

fn read_dns_name(buf: &[u8], start: usize) -> Option<String> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumps = 0;

    while pos < buf.len() && jumps < 64 {
        let len = buf[pos];
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            pos = ptr;
            jumps += 1;
            continue;
        }
        let end = pos + 1 + len as usize;
        if end > buf.len() {
            return None;
        }
        let label = std::str::from_utf8(&buf[pos + 1..end]).ok()?;
        labels.push(label.to_string());
        pos = end;
        jumps += 1;
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

#[cfg(target_os = "windows")]
fn reverse_dns_lookup(ip: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let addr: Ipv4Addr = ip.parse().ok()?;
    let script = format!(
        "try {{ $h = [System.Net.Dns]::GetHostEntry('{addr}').HostName; if ($h -and $h -ne '{addr}') {{ Write-Output $h }} }} catch {{}}"
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if name.is_empty() || name == ip {
        return None;
    }
    Some(name.split('.').next().unwrap_or(&name).to_string())
}

#[cfg(target_os = "linux")]
fn reverse_dns_lookup(ip: &str) -> Option<String> {
    use std::process::Command;

    let addr: Ipv4Addr = ip.parse().ok()?;
    let out = Command::new("getent")
        .args(["hosts", &addr.to_string()])
        .output()
        .ok()?;
    let line = String::from_utf8_lossy(&out.stdout);
    let name = line.split_whitespace().nth(1)?;
    if name.is_empty() || name == ip {
        return None;
    }
    Some(name.split('.').next().unwrap_or(name).to_string())
}

#[cfg(target_os = "macos")]
fn reverse_dns_lookup(ip: &str) -> Option<String> {
    use std::process::Command;

    let addr: Ipv4Addr = ip.parse().ok()?;
    let out = Command::new("/usr/bin/dscacheutil")
        .args(["-q", "host", "-a", "ip_address", &addr.to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("name:") {
            let trimmed = name.trim();
            if !trimmed.is_empty() && trimmed != ip {
                return Some(trimmed.split('.').next().unwrap_or(trimmed).to_string());
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
fn reverse_dns_lookup(_ip: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_nbstat_wildcard_query() {
        let pkt = build_nbstat_query(0x1234);
        assert_eq!(pkt.len(), 50);
        assert_eq!(&pkt[0..2], &[0x12, 0x34]);
        assert_eq!(&pkt[4..6], &[0x00, 0x01]);
        assert_eq!(pkt[12], 32);
        assert_eq!(&pkt[13..15], b"CK");
        assert_eq!(&pkt[46..50], &[0x00, 0x21, 0x00, 0x01]);
    }

    #[test]
    fn parses_nbstat_workstation_hostname_and_skips_group_names() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&[0xAB, 0xCD, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);
        resp.push(32);
        resp.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        resp.push(0);
        resp.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0, 37]);
        resp.push(2);
        resp.extend_from_slice(b"WORKGROUP      ");
        resp.push(0x00);
        resp.extend_from_slice(&[0x84, 0x00]);
        resp.extend_from_slice(b"OFFICE-PC      ");
        resp.push(0x00);
        resp.extend_from_slice(&[0x04, 0x00]);

        assert_eq!(parse_nbstat_response(&resp, 0xABCD).as_deref(), Some("OFFICE-PC"));
        assert_eq!(parse_nbstat_response(&resp, 0x9999), None);
    }

    #[test]
    fn builds_and_parses_mdns_ptr_packets() {
        let q = build_ptr_query(Ipv4Addr::new(192, 168, 50, 10), 0, true);

        assert_eq!(&q[q.len() - 4..], &[0x00, 0x0C, 0x80, 0x01]);

        let mut resp = Vec::new();
        resp.extend_from_slice(&[0x00, 0x00, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0]);

        for l in ["10", "50", "168", "192", "in-addr", "arpa"] {
            resp.push(l.len() as u8);
            resp.extend_from_slice(l.as_bytes());
        }
        resp.push(0);

        let mut rdata = Vec::new();
        for l in ["macbook-pro", "local"] {
            rdata.push(l.len() as u8);
            rdata.extend_from_slice(l.as_bytes());
        }
        rdata.push(0);
        resp.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01, 0, 0, 0, 120]);
        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        resp.extend_from_slice(&rdata);

        assert_eq!(parse_ptr_response(&resp).as_deref(), Some("macbook-pro"));
    }
}

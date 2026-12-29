use std::collections::{HashMap, HashSet};
use std::path::Path;

use crate::model::{ipv4_subnet, DeviceType, Node, ScanData, TcpConnection};

pub fn run_deep_scan() -> Result<ScanData, String> {
    let gateways = default_gateways();
    let hosts = etc_hosts();
    let mut by_mac: HashMap<String, Node> = HashMap::new();

    for local in local_interfaces() {
        by_mac.insert(local.mac.clone(), local);
    }

    let arp = std::fs::read_to_string("/proc/net/arp")
        .map_err(|e| format!("Failed to read /proc/net/arp: {e}"))?;

    for line in arp.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let (ip, flags, mac, iface) = (cols[0], cols[2], cols[3].to_uppercase(), cols[5]);
        if flags == "0x0"
            || matches!(mac.as_str(), "00:00:00:00:00:00" | "FF:FF:FF:FF:FF:FF")
            || is_multicast(ip)
            || ip == "255.255.255.255"
        {
            continue;
        }
        let device_type = if gateways.iter().any(|g| g == ip) {
            DeviceType::Router
        } else {
            DeviceType::PC
        };
        by_mac.entry(mac.clone()).or_insert(Node {
            mac,
            ip: ip.to_string(),
            hostname: hosts.get(ip).cloned(),
            custom_name: None,
            device_type,
            custom_device_type: None,
            parent_mac: None,
            is_localhost: false,
            connection_type: None,
            interface_name: Some(iface.to_string()),
            subnet: ipv4_subnet(ip, 24),
            hidden: false,
            notes: None,
            first_seen: 0,
            last_seen: 0,
            seen_in_last_scan: true,
            is_new: false,
            open_ports: Vec::new(),
        });
    }

    let mut nodes: Vec<Node> = by_mac.into_values().collect();
    nodes.sort_by_key(|n| sortable(&n.ip));

    let connections = std::fs::read_to_string("/proc/net/tcp")
        .map(|s| parse_proc_tcp(&s))
        .unwrap_or_default();

    Ok(ScanData { nodes, connections })
}

fn parse_proc_tcp(text: &str) -> Vec<TcpConnection> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "01" {
            continue;
        }
        let (Some((lip, lport)), Some((rip, rport))) =
            (parse_hex_endpoint(cols[1]), parse_hex_endpoint(cols[2]))
        else {
            continue;
        };
        if lip.starts_with("127.") || rip.starts_with("127.") || lip == "0.0.0.0" || rip == "0.0.0.0"
        {
            continue;
        }
        let key = (lip.clone(), lport, rip.clone(), rport);
        if seen.insert(key) {
            out.push(TcpConnection {
                local_ip: lip,
                local_port: lport,
                remote_ip: rip,
                remote_port: rport,
            });
        }
    }
    out
}

fn parse_hex_endpoint(s: &str) -> Option<(String, u16)> {
    let (ip_hex, port_hex) = s.split_once(':')?;
    let raw = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    let b = raw.swap_bytes().to_be_bytes();
    Some((format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), port))
}

fn local_interfaces() -> Vec<Node> {
    let local_ips = local_ipv4s_from_fib_trie();
    let hostname = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        return Vec::new();
    };
    let mut active_ifaces: Vec<(String, String, String)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo" {
            continue;
        }
        let dir = entry.path();
        let state = std::fs::read_to_string(dir.join("operstate"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if state != "up" {
            continue;
        }
        let mac = std::fs::read_to_string(dir.join("address"))
            .unwrap_or_default()
            .trim()
            .to_uppercase();
        if mac.len() != 17 || mac == "00:00:00:00:00:00" {
            continue;
        }
        let conn_type = if Path::new(&dir).join("wireless").exists() || name.starts_with("wl") {
            "Wi-Fi"
        } else if name.starts_with("wg") || name.starts_with("tun") || name.starts_with("tap") {
            "VPN"
        } else if name.starts_with("docker") || name.starts_with("virbr") || name.starts_with("veth")
        {
            "Virtual"
        } else {
            "Ethernet"
        };
        active_ifaces.push((name, mac, conn_type.to_string()));
    }

    let mut out = Vec::new();
    if let (Some((ifname, mac, conn_type)), Some(ip)) = (active_ifaces.first(), local_ips.first()) {
        out.push(Node {
            mac: mac.clone(),
            ip: ip.clone(),
            hostname,
            custom_name: None,
            device_type: DeviceType::PC,
            custom_device_type: None,
            parent_mac: None,
            is_localhost: true,
            connection_type: Some(conn_type.clone()),
            interface_name: Some(ifname.clone()),
            subnet: ipv4_subnet(ip, 24),
            hidden: false,
            notes: None,
            first_seen: 0,
            last_seen: 0,
            seen_in_last_scan: true,
            is_new: false,
            open_ports: Vec::new(),
        });
    }
    out
}

fn local_ipv4s_from_fib_trie() -> Vec<String> {
    let Ok(text) = std::fs::read_to_string("/proc/net/fib_trie") else {
        return Vec::new();
    };
    let mut ips = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    for i in 0..lines.len() {
        if lines[i].contains("/32 host LOCAL") && i > 0 {
            if let Some(ip) = lines[i - 1].split_whitespace().last() {
                if !ip.starts_with("127.")
                    && ip.split('.').filter(|o| o.parse::<u8>().is_ok()).count() == 4
                    && !ips.iter().any(|x| x == ip)
                {
                    ips.push(ip.to_string());
                }
            }
        }
    }
    ips
}

fn default_gateways() -> Vec<String> {
    let Ok(routes) = std::fs::read_to_string("/proc/net/route") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in routes.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        let Ok(raw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        if raw == 0 {
            continue;
        }
        let b = raw.swap_bytes().to_be_bytes();
        let ip = format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

fn etc_hosts() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::fs::read_to_string("/etc/hosts") else {
        return map;
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut cols = line.split_whitespace();
        let (Some(ip), Some(name)) = (cols.next(), cols.next()) else {
            continue;
        };
        map.entry(ip.to_string()).or_insert_with(|| name.to_string());
    }
    map
}

fn is_multicast(ip: &str) -> bool {
    ip.split('.')
        .next()
        .and_then(|o| o.parse::<u8>().ok())
        .is_some_and(|first| (224..=239).contains(&first))
}

fn sortable(ip: &str) -> Vec<u8> {
    ip.split('.').filter_map(|o| o.parse().ok()).collect()
}

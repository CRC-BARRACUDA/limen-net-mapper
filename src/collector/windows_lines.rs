use std::collections::{HashMap, HashSet};

use crate::model::{ip_in_subnet, ipv4_subnet, DeviceType, Node, ScanData, TcpConnection};

pub(crate) fn normalise_mac(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        bytes[i] = u8::from_str_radix(part, 16).ok()?;
    }
    if bytes == [0, 0, 0, 0, 0, 0]
        || bytes == [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
        || (bytes[0] & 0x01) != 0
    {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

pub(crate) fn parse_scan(stdout: &str, gateways: &[String]) -> ScanData {
    let mut by_mac: HashMap<String, Node> = HashMap::new();
    let mut connections: Vec<TcpConnection> = Vec::new();
    let mut seen_conns: HashSet<(String, u16, String, u16)> = HashSet::new();
    let mut local_subnets: Vec<(String, Option<String>)> = Vec::new();

    for line in stdout.lines() {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.is_empty() {
            continue;
        }

        match parts[0] {
            "node" | "local" => {
                if parts.len() < 4 {
                    continue;
                }
                let kind = parts[0];
                let ip = parts[1].trim();
                let Some(mac) = normalise_mac(parts[2]) else {
                    continue;
                };
                if ip.is_empty() || !is_valid_ipv4(ip) || is_multicast_or_broadcast_ip(ip) {
                    continue;
                }

                let raw_name = parts[3].trim();
                let hostname = (!raw_name.is_empty() && !raw_name.eq_ignore_ascii_case("unknown"))
                    .then(|| raw_name.to_string());
                let is_localhost = kind == "local";
                let connection_type = if is_localhost && parts.len() >= 5 {
                    let ct = parts[4].trim();
                    (!ct.is_empty()).then(|| ct.to_string())
                } else {
                    None
                };
                let subnet = if is_localhost && parts.len() >= 6 {
                    parts[5]
                        .trim()
                        .parse::<u8>()
                        .ok()
                        .and_then(|plen| ipv4_subnet(ip, plen))
                } else {
                    None
                };
                let interface_name = if is_localhost && parts.len() >= 7 {
                    let ifn = parts[6].trim();
                    (!ifn.is_empty()).then(|| ifn.to_string())
                } else {
                    None
                };

                if let Some(ref s) = subnet {
                    local_subnets.push((s.clone(), interface_name.clone()));
                }

                let device_type = if gateways.iter().any(|g| g == ip) {
                    DeviceType::Router
                } else {
                    DeviceType::PC
                };

                if let Some(existing) = by_mac.get_mut(&mac) {
                    if is_localhost {
                        existing.is_localhost = true;
                        existing.ip = ip.to_string();
                        if connection_type.is_some() {
                            existing.connection_type = connection_type;
                        }
                        if subnet.is_some() {
                            existing.subnet = subnet;
                        }
                        if interface_name.is_some() {
                            existing.interface_name = interface_name;
                        }
                    }
                    if existing.hostname.is_none() && hostname.is_some() {
                        existing.hostname = hostname;
                    }
                    if matches!(device_type, DeviceType::Router) {
                        existing.device_type = DeviceType::Router;
                    }
                } else {
                    by_mac.insert(
                        mac.clone(),
                        Node {
                            mac,
                            ip: ip.to_string(),
                            hostname,
                            custom_name: None,
                            device_type,
                            custom_device_type: None,
                            parent_mac: None,
                            is_localhost,
                            connection_type,
                            interface_name,
                            subnet,
                            hidden: false,
                            notes: None,
                            first_seen: 0,
                            last_seen: 0,
                            seen_in_last_scan: true,
                            is_new: false,
                            open_ports: Vec::new(),
                        },
                    );
                }
            }
            "conn" => {
                if parts.len() < 5 {
                    continue;
                }
                let lip = parts[1].trim();
                let Ok(lport) = parts[2].trim().parse::<u16>() else {
                    continue;
                };
                let rip = parts[3].trim();
                let Ok(rport) = parts[4].trim().parse::<u16>() else {
                    continue;
                };
                if !is_valid_ipv4(lip)
                    || !is_valid_ipv4(rip)
                    || lip.starts_with("127.")
                    || rip.starts_with("127.")
                    || lip == "0.0.0.0"
                    || rip == "0.0.0.0"
                {
                    continue;
                }
                let key = (lip.to_string(), lport, rip.to_string(), rport);
                if seen_conns.insert(key.clone()) {
                    connections.push(TcpConnection {
                        local_ip: key.0,
                        local_port: key.1,
                        remote_ip: key.2,
                        remote_port: key.3,
                    });
                }
            }
            _ => {}
        }
    }

    let mut nodes: Vec<Node> = by_mac.into_values().collect();
    for n in &mut nodes {
        if n.subnet.is_none() {
            if let Some((sub, ifn)) = local_subnets
                .iter()
                .find(|(sub, _)| ip_in_subnet(&n.ip, sub))
            {
                n.subnet = Some(sub.clone());
                if n.interface_name.is_none() {
                    n.interface_name = ifn.clone();
                }
            }
        }
    }

    nodes.sort_by_key(|n| sortable(&n.ip));
    ScanData { nodes, connections }
}

pub(crate) fn parse_gateways(stdout: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
            let gw = cols[2];
            if is_valid_ipv4(gw) && gw != "0.0.0.0" && !out.iter().any(|g| g == gw) {
                out.push(gw.to_string());
            }
        }
    }
    out
}

fn is_valid_ipv4(ip: &str) -> bool {
    let mut count = 0;
    for octet in ip.split('.') {
        if octet.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn is_multicast_or_broadcast_ip(ip: &str) -> bool {
    if ip == "255.255.255.255" {
        return true;
    }
    ip.split('.')
        .next()
        .and_then(|o| o.parse::<u8>().ok())
        .is_some_and(|first| (224..=239).contains(&first))
}

fn sortable(ip: &str) -> Vec<u8> {
    ip.split('.').filter_map(|o| o.parse().ok()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINES: &str = "\
node|10.0.1.1|00-11-22-33-44-55|gateway
node|10.0.1.15|A4:83:E7:1B:0C:9D|Unknown
node|10.0.1.20|00:00:00:00:00:00|dead
node|224.0.0.251|01:00:5E:00:00:FB|mdns
local|10.0.1.50|AA-BB-CC-DD-EE-00|MY-PC|Wi-Fi|24|Wi-Fi 2
node|10.0.1.50|aa:bb:cc:dd:ee:00|
conn|10.0.1.50|51234|10.0.1.15|445
conn|127.0.0.1|8080|127.0.0.1|51000
rubbish
node|10.0.1.9|aa:bb:cc:dd:ee:ff|";

    const ROUTES: &str = "\
IPv4 Route Table
===========================================================================
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0       10.0.1.1      10.0.1.15     35
        127.0.0.0        255.0.0.0         On-link       127.0.0.1    331";

    #[test]
    fn the_scripts_lines_read_as_neighbours_and_connections() {
        let scan = parse_scan(LINES, &parse_gateways(ROUTES));
        let ips: Vec<&str> = scan.nodes.iter().map(|n| n.ip.as_str()).collect();
        assert_eq!(ips, vec!["10.0.1.1", "10.0.1.9", "10.0.1.15", "10.0.1.50"], "{ips:?}");

        assert_eq!(scan.nodes[0].mac, "00:11:22:33:44:55");
        assert_eq!(scan.nodes[0].subnet.as_deref(), Some("10.0.1.0/24"));
        assert_eq!(scan.nodes[0].interface_name.as_deref(), Some("Wi-Fi 2"));
        assert_eq!(scan.nodes[3].mac, "AA:BB:CC:DD:EE:00");
        assert!(scan.nodes[3].is_localhost);
        assert_eq!(scan.nodes[3].connection_type.as_deref(), Some("Wi-Fi"));
        assert_eq!(scan.nodes[3].subnet.as_deref(), Some("10.0.1.0/24"));

        assert_eq!(scan.connections.len(), 1);
        assert_eq!(scan.connections[0].remote_port, 445);
    }

    #[test]
    fn the_default_route_names_the_gateway() {
        assert_eq!(parse_gateways(ROUTES), vec!["10.0.1.1".to_string()]);
        assert!(!parse_gateways(ROUTES).iter().any(|g| g.contains("On-link")));
        assert!(parse_gateways("").is_empty());
    }

    #[test]
    fn nothing_at_all_is_no_neighbours_rather_than_a_panic() {
        assert!(parse_scan("", &[]).nodes.is_empty());
        assert!(parse_scan("node|", &[]).nodes.is_empty());
        assert!(parse_scan("node|1.2.3.4", &[]).nodes.is_empty());
        assert!(parse_scan("conn|1.2.3.4|bad|1.2.3.5|80", &[]).connections.is_empty());
    }
}

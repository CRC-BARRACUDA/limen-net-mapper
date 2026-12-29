use std::collections::HashSet;

use crate::model::{ipv4_subnet, DeviceType, Node, TcpConnection};

pub(crate) fn parse(arp: &str, gateways: &[String]) -> Vec<Node> {
    let mut nodes = Vec::new();
    for line in arp.lines() {
        let Some(open) = line.find('(') else { continue };
        let Some(close) = line[open..].find(')').map(|i| i + open) else {
            continue;
        };
        let ip = &line[open + 1..close];
        let Some(at) = line.find(" at ") else { continue };
        let mac_raw = line[at + 4..].split_whitespace().next().unwrap_or("");
        if mac_raw.starts_with('(') || mac_raw.is_empty() {
            continue;
        }
        let Some(mac) = normalise_mac(mac_raw) else { continue };
        if is_multicast(ip) || ip == "255.255.255.255" {
            continue;
        }
        let iface = line
            .split(" on ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .map(String::from);

        nodes.push(Node {
            mac,
            ip: ip.to_string(),
            hostname: name_in_line(line),
            custom_name: None,
            device_type: if gateways.iter().any(|g| g == ip) {
                DeviceType::Router
            } else {
                DeviceType::PC
            },
            custom_device_type: None,
            parent_mac: None,
            is_localhost: false,
            connection_type: None,
            interface_name: iface,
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
    nodes.sort_by_key(|n| sortable(&n.ip));
    nodes.dedup_by(|a, b| a.mac == b.mac && a.ip == b.ip);
    nodes
}

pub(crate) fn parse_tcp_connections(stdout: &str) -> Vec<TcpConnection> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || !cols[0].starts_with("tcp4") || cols[5] != "ESTABLISHED" {
            continue;
        }
        let (Some((lip, lport)), Some((rip, rport))) =
            (parse_bsd_endpoint(cols[3]), parse_bsd_endpoint(cols[4]))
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

pub(crate) fn parse_ifconfig_locals(stdout: &str, hostname: Option<&str>) -> Vec<Node> {
    let mut out = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_mac: Option<String> = None;
    let mut cur_ip: Option<String> = None;
    let mut cur_active = false;
    let mut cur_wifi = false;

    let flush = |out: &mut Vec<Node>,
                 name: &Option<String>,
                 mac: &Option<String>,
                 ip: &Option<String>,
                 active: bool,
                 wifi: bool| {
        if !active {
            return;
        }
        let (Some(ifname), Some(mac), Some(ip)) = (name, mac, ip) else {
            return;
        };
        if ifname.starts_with("lo") || ip.starts_with("127.") {
            return;
        }
        let conn_type = if wifi {
            "Wi-Fi"
        } else if ifname.starts_with("utun") || ifname.starts_with("ipsec") {
            "VPN"
        } else {
            "Ethernet"
        };
        out.push(Node {
            mac: mac.clone(),
            ip: ip.clone(),
            hostname: hostname.map(String::from),
            custom_name: None,
            device_type: DeviceType::PC,
            custom_device_type: None,
            parent_mac: None,
            is_localhost: true,
            connection_type: Some(conn_type.to_string()),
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
    };

    for line in stdout.lines() {
        if !line.starts_with('\t') && !line.starts_with(' ') && line.contains(':') {
            flush(&mut out, &cur_name, &cur_mac, &cur_ip, cur_active, cur_wifi);
            cur_name = line.split(':').next().map(|s| s.trim().to_string());
            cur_mac = None;
            cur_ip = None;
            cur_active = false;
            cur_wifi = false;
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ether ") {
            if let Some(raw) = rest.split_whitespace().next() {
                cur_mac = normalise_mac(raw);
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(ip) = rest.split_whitespace().next() {
                if !ip.starts_with("127.") && cur_ip.is_none() {
                    cur_ip = Some(ip.to_string());
                }
            }
        } else if trimmed == "status: active" {
            cur_active = true;
        } else if trimmed.contains("IEEE 802.11") || trimmed.contains("Wi-Fi") {
            cur_wifi = true;
        }
    }
    flush(&mut out, &cur_name, &cur_mac, &cur_ip, cur_active, cur_wifi);
    out
}

fn parse_bsd_endpoint(s: &str) -> Option<(String, u16)> {
    let (ip, port_str) = s.rsplit_once('.')?;
    if ip.split('.').filter(|o| o.parse::<u8>().is_ok()).count() != 4 {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    Some((ip.to_string(), port))
}

fn name_in_line(line: &str) -> Option<String> {
    let name = line.split_whitespace().next()?;
    (name != "?" && !name.is_empty()).then(|| name.to_string())
}

fn normalise_mac(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        bytes[i] = u8::from_str_radix(p, 16).ok()?;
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

pub(crate) fn parse_gateways(routes: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in routes.lines() {
        let mut cols = line.split_whitespace();
        if cols.next() != Some("default") {
            continue;
        }
        if let Some(gw) = cols.next() {
            if gw.split('.').filter(|o| o.parse::<u8>().is_ok()).count() == 4
                && !out.iter().any(|g| g == gw)
            {
                out.push(gw.to_string());
            }
        }
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;

    const ARP: &str = "\
gateway.home (10.0.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]
? (10.0.1.15) at a4:83:e7:1b:0c:9d on en0 ifscope [ethernet]
? (10.0.1.9) at (incomplete) on en0 [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
? (10.0.1.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]";

    const ROUTES: &str = "\
Routing tables

Internet:
Destination        Gateway            Flags        Netif Expire
default            10.0.1.1           UGScg          en0
default            link#14            UCSI         utun3
127                127.0.0.1          UCS            lo0";

    const TCP: &str = "\
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  10.0.1.50.54321        10.0.1.15.22           ESTABLISHED
tcp4       0      0  127.0.0.1.8080         127.0.0.1.51111        ESTABLISHED
tcp4       0      0  *.80                   *.*                    LISTEN";

    const IFCONFIG: &str = "\
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether a4:83:e7:00:11:22
\tinet 10.0.1.50 netmask 0xffffff00 broadcast 10.0.1.255
\tmedia: autoselect (IEEE 802.11)
\tstatus: active";

    #[test]
    fn the_gateway_comes_from_the_routing_table() {
        assert_eq!(parse_gateways(ROUTES), vec!["10.0.1.1".to_string()]);
        assert!(!parse_gateways(ROUTES).iter().any(|g| g.contains('#')));
    }

    #[test]
    fn arp_output_reads_as_neighbours() {
        let nodes = parse(ARP, &parse_gateways(ROUTES));
        let ips: Vec<&str> = nodes.iter().map(|n| n.ip.as_str()).collect();
        assert_eq!(ips, vec!["10.0.1.1", "10.0.1.15"], "{ips:?}");
        assert_eq!(nodes[0].mac, "00:11:22:33:44:55");
        assert_eq!(nodes[0].interface_name.as_deref(), Some("en0"));
        assert_eq!(nodes[1].mac, "A4:83:E7:1B:0C:9D");
        assert_eq!(nodes[0].hostname.as_deref(), Some("gateway.home"));
        assert_eq!(nodes[1].hostname, None);
        assert_eq!(nodes[0].device_type, DeviceType::Router);
        assert_eq!(nodes[1].device_type, DeviceType::PC);
    }

    #[test]
    fn tcp_and_ifconfig_parsers_work() {
        let conns = parse_tcp_connections(TCP);
        assert_eq!(conns.len(), 1);
        assert_eq!(conns[0].remote_port, 22);

        let locals = parse_ifconfig_locals(IFCONFIG, Some("macbook"));
        assert_eq!(locals.len(), 1);
        assert!(locals[0].is_localhost);
        assert_eq!(locals[0].connection_type.as_deref(), Some("Wi-Fi"));
        assert_eq!(locals[0].interface_name.as_deref(), Some("en0"));
    }

    #[test]
    fn nothing_at_all_is_no_neighbours_rather_than_a_panic() {
        assert!(parse("", &[]).is_empty());
        assert!(parse("not arp output", &[]).is_empty());
        assert!(parse_gateways("").is_empty());
        assert!(parse_tcp_connections("").is_empty());
        assert!(parse_ifconfig_locals("", None).is_empty());
    }
}

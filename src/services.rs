pub const PROBE_PORTS: &[u16] = &[
    22, 53, 80, 135, 139, 443, 445, 3306, 3389, 5432, 5900, 8080, 8443, 9100,
];

pub fn service_name(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("FTP"),
        22 => Some("SSH"),
        23 => Some("Telnet"),
        25 => Some("SMTP"),
        53 => Some("DNS"),
        67 | 68 => Some("DHCP"),
        80 => Some("HTTP"),
        88 => Some("Kerberos"),
        110 => Some("POP3"),
        123 => Some("NTP"),
        135 => Some("MSRPC"),
        137..=139 => Some("NetBIOS"),
        143 => Some("IMAP"),
        161 | 162 => Some("SNMP"),
        389 => Some("LDAP"),
        443 => Some("HTTPS"),
        445 => Some("SMB"),
        465 | 587 => Some("SMTPS"),
        514 => Some("Syslog"),
        548 => Some("AFP"),
        631 => Some("IPP"),
        636 => Some("LDAPS"),
        993 => Some("IMAPS"),
        995 => Some("POP3S"),
        1433 => Some("MSSQL"),
        1521 => Some("Oracle"),
        1883 => Some("MQTT"),
        2049 => Some("NFS"),
        3128 => Some("Proxy"),
        3306 => Some("MySQL"),
        3389 => Some("RDP"),
        5000 => Some("UPnP/HTTP"),
        5432 => Some("PostgreSQL"),
        5900 => Some("VNC"),
        5985 => Some("WinRM"),
        5986 => Some("WinRM-HTTPS"),
        6379 => Some("Redis"),
        8000 | 8080 => Some("HTTP-Alt"),
        8443 => Some("HTTPS-Alt"),
        9090 => Some("Prometheus/Web"),
        9100 => Some("Printer"),
        27017 => Some("MongoDB"),
        _ => None,
    }
}

pub fn format_port(port: u16) -> String {
    match service_name(port) {
        Some(name) => format!("{port} ({name})"),
        None => port.to_string(),
    }
}

pub fn is_server_port(port: u16) -> bool {
    matches!(
        port,
        22 | 53
            | 80
            | 88
            | 389
            | 443
            | 445
            | 636
            | 1433
            | 1521
            | 2049
            | 3306
            | 5432
            | 5985
            | 5986
            | 6379
            | 8080
            | 8443
            | 27017
    )
}

pub fn web_url(ip: &str, ports: &[u16]) -> Option<String> {
    if ports.contains(&443) {
        return Some(format!("https://{ip}"));
    }
    if ports.contains(&8443) {
        return Some(format!("https://{ip}:8443"));
    }
    if ports.contains(&80) {
        return Some(format!("http://{ip}"));
    }
    if ports.contains(&8080) {
        return Some(format!("http://{ip}:8080"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_ports_and_web_urls() {
        assert_eq!(service_name(22), Some("SSH"));
        assert_eq!(service_name(445), Some("SMB"));
        assert_eq!(format_port(3389), "3389 (RDP)");
        assert_eq!(format_port(55555), "55555");
        assert!(is_server_port(5432));
        assert!(!is_server_port(54321));
        assert_eq!(web_url("10.0.0.1", &[80, 443]).as_deref(), Some("https://10.0.0.1"));
        assert_eq!(web_url("10.0.0.1", &[8080]).as_deref(), Some("http://10.0.0.1:8080"));
        assert_eq!(web_url("10.0.0.1", &[22, 445]), None);
    }
}

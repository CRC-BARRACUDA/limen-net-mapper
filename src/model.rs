use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceType {
    PC,
    Server,
    Router,
    Switch,
    Unknown,
}

impl DeviceType {
    pub const ALL: &'static [DeviceType] = &[
        DeviceType::Router,
        DeviceType::Server,
        DeviceType::Switch,
        DeviceType::PC,
        DeviceType::Unknown,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceType::PC => "pc",
            DeviceType::Server => "server",
            DeviceType::Router => "router",
            DeviceType::Switch => "switch",
            DeviceType::Unknown => "unknown",
        }
    }

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "server" => DeviceType::Server,
            "router" => DeviceType::Router,
            "switch" => DeviceType::Switch,
            "pc" => DeviceType::PC,
            _ => DeviceType::Unknown,
        }
    }

    pub fn from_optional_db_str(s: Option<&str>) -> Option<Self> {
        let raw = s?.trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("auto") {
            return None;
        }
        Some(Self::from_db_str(raw))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
    #[serde(default)]
    pub custom_name: Option<String>,
    pub device_type: DeviceType,
    #[serde(default)]
    pub custom_device_type: Option<DeviceType>,
    #[serde(default)]
    pub parent_mac: Option<String>,
    #[serde(default)]
    pub is_localhost: bool,
    #[serde(default)]
    pub connection_type: Option<String>,
    #[serde(default)]
    pub interface_name: Option<String>,
    #[serde(default)]
    pub subnet: Option<String>,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub first_seen: i64,
    #[serde(default)]
    pub last_seen: i64,
    #[serde(default = "default_true")]
    pub seen_in_last_scan: bool,
    #[serde(default)]
    pub is_new: bool,
    #[serde(default)]
    pub open_ports: Vec<u16>,
}

fn default_true() -> bool {
    true
}

impl Node {

    pub fn vendor(&self) -> Option<&'static str> {
        crate::oui::lookup_vendor(&self.mac)
    }

    pub fn is_vm(&self) -> bool {
        self.vendor().is_some_and(crate::oui::is_virtual_vendor)
    }

    pub fn effective_device_type(&self) -> DeviceType {
        self.custom_device_type.unwrap_or(self.device_type)
    }

    pub fn display_name(&self) -> String {
        if let Some(custom) = self.custom_name.as_deref().filter(|s| !s.trim().is_empty()) {
            return custom.to_string();
        }
        if let Some(host) = self.hostname.as_deref().filter(|s| !s.trim().is_empty()) {
            return host.to_string();
        }
        if let Some(vendor) = self.vendor() {
            return vendor.to_string();
        }
        self.ip.clone()
    }

    pub fn known_ports(&self, connections: &[TcpConnection]) -> Vec<u16> {
        let mut ports = self.open_ports.clone();
        for c in connections {
            if c.remote_ip == self.ip && !ports.contains(&c.remote_port) {
                ports.push(c.remote_port);
            }
        }
        ports.sort_unstable();
        ports
    }

    pub fn web_url(&self, connections: &[TcpConnection]) -> Option<String> {
        let ports = self.known_ports(connections);
        crate::services::web_url(&self.ip, &ports)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpConnection {
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Default)]
pub struct ScanData {
    pub nodes: Vec<Node>,
    pub connections: Vec<TcpConnection>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub profile_id: String,
    pub profile_name: String,
    pub nodes_count: usize,
    pub connections_count: usize,
    pub new_nodes: usize,
    pub mac_change_alerts: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub id: String,
    pub name: String,
    pub last_scan: i64,
    pub node_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: i64,
    pub profile_id: String,

    pub kind: String,
    pub ip: String,
    pub old_mac: Option<String>,
    pub new_mac: String,
    pub detected_at: i64,
    pub acknowledged: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub version: u32,
    pub profile_id: String,
    pub profile_name: String,
    pub exported_at: i64,
    pub nodes: Vec<Node>,
    pub connections: Vec<TcpConnection>,
}

#[derive(Debug, Clone, Default)]
pub struct Stats {
    pub total: usize,
    pub online: usize,
    pub stale: usize,
    pub new_count: usize,
    pub hidden: usize,
    pub routers: usize,
    pub servers: usize,
    pub vms: usize,
    pub connections: usize,
    pub alerts: usize,
}

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn format_timestamp(ts: i64) -> String {
    if ts <= 0 {
        return "—".to_string();
    }
    let days = ts.div_euclid(86_400);
    let secs_of_day = ts.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{min:02} UTC")
}

pub fn ipv4_subnet(ip: &str, prefix_len: u8) -> Option<String> {
    let addr: std::net::Ipv4Addr = ip.parse().ok()?;
    if prefix_len > 32 {
        return None;
    }
    let mask: u32 = if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    };
    let net = std::net::Ipv4Addr::from(u32::from(addr) & mask);
    Some(format!("{net}/{prefix_len}"))
}

pub fn ip_in_subnet(ip: &str, cidr: &str) -> bool {
    let (Some(ip_addr), Some((net_str, len_str))) =
        (ip.parse::<std::net::Ipv4Addr>().ok(), cidr.split_once('/'))
    else {
        return false;
    };
    let (Ok(net_addr), Ok(prefix_len)) = (net_str.parse::<std::net::Ipv4Addr>(), len_str.parse::<u8>())
    else {
        return false;
    };
    if prefix_len > 32 {
        return false;
    }
    let mask: u32 = if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    };
    (u32::from(ip_addr) & mask) == (u32::from(net_addr) & mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_timestamps_and_subnets() {
        assert_eq!(format_timestamp(0), "—");
        assert_eq!(format_timestamp(1_700_000_000), "2023-11-14 22:13 UTC");
        assert_eq!(ipv4_subnet("192.168.50.89", 24).as_deref(), Some("192.168.50.0/24"));
        assert!(ip_in_subnet("192.168.50.1", "192.168.50.0/24"));
        assert!(!ip_in_subnet("10.0.0.1", "192.168.50.0/24"));
    }
}

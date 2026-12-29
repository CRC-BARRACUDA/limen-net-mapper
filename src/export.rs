use crate::model::{
    format_timestamp, now_unix, DeviceType, Node, SecurityAlert, Snapshot, Stats, TcpConnection,
};
use crate::services;
use crate::*;

pub fn export_csv(nodes: &[Node], connections: &[TcpConnection]) -> String {
    let mut out = String::from("\u{FEFF}");
    out.push_str("Name,CustomName,Hostname,IP,MAC,Vendor,VM,Type,Status,Interface,Subnet,OpenPorts,ActiveTCP,FirstSeen,LastSeen,Hidden,Notes\r\n");

    for n in nodes {
        let tcp_cnt = connections
            .iter()
            .filter(|c| c.local_ip == n.ip || c.remote_ip == n.ip)
            .count();
        let ports = n
            .open_ports
            .iter()
            .map(|&p| services::format_port(p))
            .collect::<Vec<_>>()
            .join("; ");
        let status = if n.is_new {
            "NEW"
        } else if n.seen_in_last_scan {
            "ONLINE"
        } else {
            "STALE"
        };
        let fields = [
            n.display_name(),
            n.custom_name.clone().unwrap_or_default(),
            n.hostname.clone().unwrap_or_default(),
            n.ip.clone(),
            n.mac.clone(),
            n.vendor().unwrap_or("").to_string(),
            if n.is_vm() { "yes" } else { "no" }.to_string(),
            n.effective_device_type().as_str().to_string(),
            status.to_string(),
            n.connection_type
                .clone()
                .or_else(|| n.interface_name.clone())
                .unwrap_or_default(),
            n.subnet.clone().unwrap_or_default(),
            ports,
            tcp_cnt.to_string(),
            format_timestamp(n.first_seen),
            format_timestamp(n.last_seen),
            if n.hidden { "yes" } else { "no" }.to_string(),
            n.notes.clone().unwrap_or_default(),
        ];
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(f));
        }
        out.push_str("\r\n");
    }
    out
}

fn csv_escape(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn export_json(
    profile_id: &str,
    profile_name: &str,
    nodes: &[Node],
    connections: &[TcpConnection],
) -> Result<String, String> {
    let snap = Snapshot {
        version: 1,
        profile_id: profile_id.to_string(),
        profile_name: profile_name.to_string(),
        exported_at: now_unix(),
        nodes: nodes.to_vec(),
        connections: connections.to_vec(),
    };
    serde_json::to_string_pretty(&snap).map_err(|e| format!("JSON encode error: {e}"))
}

pub fn parse_snapshot(raw: &str) -> Result<Snapshot, String> {
    serde_json::from_str(raw).map_err(|e| format!("Invalid snapshot JSON: {e}"))
}

pub fn build_report_spec(
    lang: &str,
    profile_name: &str,
    stats: &Stats,
    nodes: &[Node],
    connections: &[TcpConnection],
    alerts: &[SecurityAlert],
) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let visible: Vec<&Node> = nodes.iter().filter(|n| !n.hidden).collect();

    let mut type_counts: Vec<(&str, f64)> = Vec::new();
    for &dt in DeviceType::ALL {
        let count = visible
            .iter()
            .filter(|n| n.effective_device_type() == dt)
            .count();
        if count > 0 {
            type_counts.push((dt.as_str(), count as f64));
        }
    }

    let chart_bars: Vec<Value> = type_counts
        .into_iter()
        .map(|(k, v)| {
            json!({
                "label": t(&format!("field.key_{k}")),
                "value": v
            })
        })
        .collect();

    let host_rows: Vec<Value> = visible
        .iter()
        .map(|n| {
            let status = if n.is_new {
                t("status.new")
            } else if n.seen_in_last_scan {
                t("status.online")
            } else {
                t("status.stale")
            };
            let vendor = match (n.vendor(), n.is_vm()) {
                (Some(v), true) => format!("{v} [VM]"),
                (Some(v), false) => v.to_string(),
                (None, _) => "—".to_string(),
            };
            let ports = n
                .known_ports(connections)
                .into_iter()
                .take(6)
                .map(services::format_port)
                .collect::<Vec<_>>()
                .join(", ");
            json!([
                n.display_name(),
                n.ip,
                n.mac,
                vendor,
                t(&format!("field.key_{}", n.effective_device_type().as_str())),
                status,
                if ports.is_empty() { "—".to_string() } else { ports },
                n.notes.clone().unwrap_or_else(|| "—".to_string())
            ])
        })
        .collect();

    let mut sections = vec![json!({
        "heading": t("report.hosts_heading"),
        "columns": [
            t("field.th_host"),
            t("field.th_ip"),
            t("field.th_mac"),
            t("field.th_vendor"),
            t("field.th_kind"),
            t("field.th_presence"),
            t("field.th_ports"),
            t("field.th_notes")
        ],
        "rows": host_rows
    })];

    if !connections.is_empty() {
        let tcp_rows: Vec<Value> = connections
            .iter()
            .map(|c| {
                json!([
                    format!("{}:{}", c.local_ip, c.local_port),
                    format!("{}:{}", c.remote_ip, services::format_port(c.remote_port))
                ])
            })
            .collect();
        sections.push(json!({
            "heading": t("host.tcp_title"),
            "columns": [t("host.tcp_local"), t("host.tcp_remote")],
            "rows": tcp_rows
        }));
    }

    if !alerts.is_empty() {
        let alert_rows: Vec<Value> = alerts
            .iter()
            .map(|a| {
                json!([
                    t(&format!("alert.kind_{}", a.kind)),
                    a.ip,
                    a.old_mac.clone().unwrap_or_else(|| "—".into()),
                    a.new_mac,
                    format_timestamp(a.detected_at)
                ])
            })
            .collect();
        sections.push(json!({
            "heading": t("alert.title"),
            "columns": [
                t("alert.col_kind"),
                t("field.th_ip"),
                t("alert.col_old_mac"),
                t("alert.col_new_mac"),
                t("alert.col_when")
            ],
            "rows": alert_rows
        }));
    }

    let summary = vec![
        t("ui.stats_total")
            .replace("{n}", &stats.total.to_string())
            .replace("{on}", &stats.online.to_string())
            .replace("{st}", &stats.stale.to_string()),
        t("ui.stats_details")
            .replace("{r}", &stats.routers.to_string())
            .replace("{s}", &stats.servers.to_string())
            .replace("{v}", &stats.vms.to_string())
            .replace("{c}", &stats.connections.to_string()),
    ];

    json!({
        "title": format!("{} — {}", t("ui.title"), profile_name),
        "subtitle": t("ui.subtitle"),
        "summary": summary,
        "charts": if chart_bars.is_empty() {
            json!([])
        } else {
            json!([{ "title": t("report.chart_types"), "data": chart_bars }])
        },
        "sections": sections
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node() -> Node {
        Node {
            mac: "00:50:56:AA:BB:CC".into(),
            ip: "10.0.0.20".into(),
            hostname: Some("app01".into()),
            custom_name: Some("Prod, \"Web\"".into()),
            device_type: DeviceType::Server,
            custom_device_type: None,
            parent_mac: None,
            is_localhost: false,
            connection_type: None,
            interface_name: Some("eth0".into()),
            subnet: Some("10.0.0.0/24".into()),
            hidden: false,
            notes: Some("Line 1\nLine 2".into()),
            first_seen: 1_700_000_000,
            last_seen: 1_700_000_100,
            seen_in_last_scan: true,
            is_new: true,
            open_ports: vec![22, 443],
        }
    }

    #[test]
    fn csv_escapes_quotes_commas_and_newlines() {
        let csv = export_csv(&[mk_node()], &[]);
        assert!(csv.starts_with('\u{FEFF}'));
        assert!(csv.contains("\"Prod, \"\"Web\"\"\""));
        assert!(csv.contains("\"Line 1\nLine 2\""));
        assert!(csv.contains("22 (SSH); 443 (HTTPS)"));
    }

    #[test]
    fn json_snapshot_roundtrips() {
        let raw = export_json("gw:1", "Office", &[mk_node()], &[]).unwrap();
        let snap = parse_snapshot(&raw).unwrap();
        assert_eq!(snap.profile_id, "gw:1");
        assert_eq!(snap.nodes.len(), 1);
        assert_eq!(snap.nodes[0].open_ports, vec![22, 443]);
    }

    #[test]
    fn report_spec_has_expected_structure() {
        let spec = build_report_spec("en", "Office", &Stats::default(), &[mk_node()], &[], &[]);
        assert!(spec["title"].as_str().unwrap().contains("Office"));
        assert_eq!(spec["sections"].as_array().unwrap().len(), 1);
        assert_eq!(spec["charts"].as_array().unwrap().len(), 1);
    }
}

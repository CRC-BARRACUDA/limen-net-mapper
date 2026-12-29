use std::collections::{HashMap, HashSet};

use crate::model::{
    format_timestamp, DeviceType, NetworkProfile, Node, SecurityAlert, Stats, TcpConnection,
};
use crate::services;
use crate::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn main_view(
    lang: &str,
    stats: &Stats,
    profiles: &[NetworkProfile],
    active_profile_id: &str,
    alerts: &[SecurityAlert],
    has_report: bool,
) -> Value {
    let t = |k: &str| catalog().tr(lang, k);

    let total_str = t("ui.stats_total")
        .replace("{n}", &stats.total.to_string())
        .replace("{on}", &stats.online.to_string())
        .replace("{st}", &stats.stale.to_string());
    let detail_str = t("ui.stats_details")
        .replace("{r}", &stats.routers.to_string())
        .replace("{s}", &stats.servers.to_string())
        .replace("{v}", &stats.vms.to_string())
        .replace("{c}", &stats.connections.to_string());

    let mut widgets = vec![label(t("ui.subtitle")).weak()];

    if !profiles.is_empty() {
        let options: Vec<String> = profiles.iter().map(profile_option_label).collect();
        let current = profiles
            .iter()
            .find(|p| p.id == active_profile_id)
            .map(profile_option_label)
            .unwrap_or_else(|| options[0].clone());
        widgets.push(
            select("profile", options)
                .label(t("ui.profile_label"))
                .default(current)
                .on_change(CAP, "switch_profile"),
        );
    }

    widgets.push(separator());
    widgets.push(label(total_str).strong());
    widgets.push(label(detail_str));

    if stats.new_count > 0 {
        widgets.push(
            label(t("ui.stats_new").replace("{n}", &stats.new_count.to_string())).strong(),
        );
    }
    if stats.hidden > 0 {
        widgets.push(
            label(t("ui.stats_hidden").replace("{h}", &stats.hidden.to_string())).weak(),
        );
    }

    if !alerts.is_empty() {
        widgets.push(separator());
        widgets.push(label(t("alert.title")).strong());
        let alert_rows: Vec<Vec<String>> = alerts
            .iter()
            .take(10)
            .map(|a| {
                vec![
                    t(&format!("alert.kind_{}", a.kind)),
                    a.ip.clone(),
                    a.old_mac.clone().unwrap_or_else(|| "—".into()),
                    a.new_mac.clone(),
                    format_timestamp(a.detected_at),
                ]
            })
            .collect();
        widgets.push(table(
            vec![
                t("alert.col_kind"),
                t("field.th_ip"),
                t("alert.col_old_mac"),
                t("alert.col_new_mac"),
                t("alert.col_when"),
            ],
            alert_rows,
        ));
        widgets.push(button(t("alert.ack"), CAP, "ack_alerts"));
    }

    widgets.push(separator());

    widgets.push(row(vec![
        button(t("ui.scan"), CAP, "scan").primary(),
        button(t("ui.map"), CAP, "topology"),
        button(t("ui.inventory"), CAP, "inventory"),
        active_scan_button(lang, stats.total > 0, "main"),
    ]));

    let mut tools = Vec::new();
    if has_report {
        tools.push(
            button(t("ui.make_report"), CAP, "make_report").enabled(stats.total > 0),
        );
    }
    tools.push(button(t("ui.export_json"), CAP, "export_json").enabled(stats.total + stats.hidden > 0));
    tools.push(button(t("ui.export_csv"), CAP, "export_csv").enabled(stats.total + stats.hidden > 0));
    tools.push(button(t("ui.import_json"), CAP, "import_json"));
    widgets.push(row(tools));

    let mut maint = Vec::new();
    if stats.hidden > 0 {
        maint.push(button(
            t("ui.hidden_btn").replace("{h}", &stats.hidden.to_string()),
            CAP,
            "hidden_list",
        ));
    }
    if stats.stale > 0 {
        maint.push(
            button(
                t("ui.prune_stale").replace("{n}", &stats.stale.to_string()),
                CAP,
                "prune_stale",
            )
            .confirm_labelled(
                &t("ui.prune_confirm_title"),
                &t("ui.prune_confirm_subject"),
                &t("ui.prune_confirm_yes"),
                &t("ui.prune_confirm_no"),
            ),
        );
    }
    if stats.total + stats.hidden > 0 {
        maint.push(
            button(t("ui.clear_db"), CAP, "clear_profile")
                .danger()
                .confirm_labelled(
                    &t("ui.clear_confirm_title"),
                    &t("ui.clear_confirm_subject"),
                    &t("ui.clear_confirm_yes"),
                    &t("ui.clear_confirm_no"),
                ),
        );
    }
    if !maint.is_empty() {
        widgets.push(row(maint));
    }

    window(t("ui.title"), widgets)
}

pub(crate) fn profile_option_label(p: &NetworkProfile) -> String {
    format!("{} ({})", p.name, p.node_count)
}

fn active_scan_button(lang: &str, enabled: bool, return_to: &str) -> limen_sdk_rust::ui::Widget {
    let t = |k: &str| catalog().tr(lang, k);
    button(t("ui.active_scan"), CAP, "active_scan")
        .enabled(enabled)
        .args(json!({ "return_to": return_to }))
        .confirm_labelled(
            &t("active.confirm_title"),
            &t("active.confirm_subject"),
            &t("active.confirm_yes"),
            &t("active.confirm_no"),
        )
}

pub(crate) fn scanning_view(lang: &str) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let mut v = window_modal_sized(
        t("scan.title"),
        "net-mapper.scanning",
        520.0,
        vec![
            step(t("scan.in_progress"), "loading"),
            label(t("scan.hint")).weak(),
        ],
    );
    if let Value::Object(m) = &mut v {
        m.insert(
            "auto".into(),
            json!({ "capability": CAP, "method": "scan_poll", "args": {} }),
        );
    }
    v
}

pub(crate) fn active_scanning_view(lang: &str, return_to: &str) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let mut v = window_modal_sized(
        t("active.title"),
        "net-mapper.active_scanning",
        520.0,
        vec![
            step(t("active.in_progress"), "loading"),
            label(t("active.hint")).weak(),
        ],
    );
    if let Value::Object(m) = &mut v {
        m.insert(
            "auto".into(),
            json!({
                "capability": CAP,
                "method": "active_scan_poll",
                "args": { "return_to": return_to }
            }),
        );
    }
    v
}

pub(crate) fn probing_view(lang: &str, ip: &str, mac: &str) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let mut v = window_modal_sized(
        t("probe.title"),
        "net-mapper.probing",
        520.0,
        vec![
            step(t("probe.in_progress").replace("{ip}", ip), "loading"),
            label(t("probe.hint")).weak(),
        ],
    );
    if let Value::Object(m) = &mut v {
        m.insert(
            "auto".into(),
            json!({
                "capability": CAP,
                "method": "probe_ports_poll",
                "args": { "id": mac, "ip": ip }
            }),
        );
    }
    v
}

pub(crate) fn topology_view(
    lang: &str,
    profile_name: &str,
    nodes: &[Node],
    connections: &[TcpConnection],
    has_report: bool,
) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let title = if profile_name.is_empty() {
        t("map.title")
    } else {
        format!("{} — {}", t("map.title"), profile_name)
    };
    let visible: Vec<&Node> = nodes.iter().filter(|n| !n.hidden).collect();

    if visible.is_empty() {
        let msg = if nodes.is_empty() {
            t("map.empty")
        } else {
            t("map.all_hidden")
        };
        let mut btns = vec![button(t("ui.scan"), CAP, "scan").primary()];
        if !nodes.is_empty() {
            btns.push(button(
                t("ui.hidden_btn").replace("{h}", &nodes.len().to_string()),
                CAP,
                "hidden_list",
            ));
        }
        btns.push(button(t("ui.back"), CAP, "ui"));
        return window(title, vec![label(msg).weak(), separator(), row(btns)]);
    }

    let gateway = visible
        .iter()
        .find(|n| n.effective_device_type() == DeviceType::Router)
        .map(|n| n.mac.clone());

    let ip_to_mac: HashMap<&str, &str> = visible
        .iter()
        .map(|n| (n.ip.as_str(), n.mac.as_str()))
        .collect();

    let mut tcp_count_by_ip: HashMap<&str, usize> = HashMap::new();
    for c in connections {
        if ip_to_mac.contains_key(c.local_ip.as_str()) {
            *tcp_count_by_ip.entry(c.local_ip.as_str()).or_insert(0) += 1;
        }
        if c.remote_ip != c.local_ip && ip_to_mac.contains_key(c.remote_ip.as_str()) {
            *tcp_count_by_ip.entry(c.remote_ip.as_str()).or_insert(0) += 1;
        }
    }

    let circles: Vec<limen_sdk_rust::ui::DiagramNode> = visible
        .iter()
        .map(|n| {
            let eff_type = n.effective_device_type();
            let mut name = n.display_name();
            if n.is_new {
                name = format!("[{}] {}", t("status.new"), name);
            }

            let detail_text = if n.is_localhost {
                match &n.connection_type {
                    Some(ct) => format!("{} ({}) · {}", t("field.this_pc"), ct, n.ip),
                    None => format!("{} · {}", t("field.this_pc"), n.ip),
                }
            } else {
                let mut tags = Vec::new();
                if n.is_vm() {
                    tags.push("VM".to_string());
                }
                if !n.seen_in_last_scan {
                    tags.push(t("status.stale"));
                }
                let base = if name != n.ip { &n.ip } else { &n.mac };
                if tags.is_empty() {
                    base.to_string()
                } else {
                    format!("{} · {}", base, tags.join(", "))
                }
            };

            let kind = if n.is_localhost {
                "self"
            } else {
                eff_type.as_str()
            };

            let mut node = limen_sdk_rust::ui::node(n.mac.clone(), name)
                .kind(kind)
                .detail(detail_text)
                .info(t("field.th_ip"), n.ip.clone())
                .info(t("field.th_mac"), n.mac.clone());

            if let Some(vendor) = n.vendor() {
                let v = if n.is_vm() {
                    format!("{vendor} (VM)")
                } else {
                    vendor.to_string()
                };
                node = node.info(t("field.th_vendor"), v);
            }

            node = node
                .info(
                    t("field.th_kind"),
                    t(&format!("field.key_{}", eff_type.as_str())),
                )
                .info(t("field.th_presence"), presence_label(lang, n));

            if let Some(custom) = &n.custom_name {
                node = node.info(t("field.th_name"), custom.clone());
            }
            if let Some(host) = &n.hostname {
                node = node.info(t("field.th_host"), host.clone());
            }
            if let Some(ctype) = &n.connection_type {
                let val = if n.is_localhost {
                    format!("{} ({})", ctype, t("field.this_pc"))
                } else {
                    ctype.clone()
                };
                node = node.info(t("field.th_iface"), val);
            } else if let Some(ifn) = &n.interface_name {
                node = node.info(t("field.th_iface"), ifn.clone());
            }
            if let Some(sub) = &n.subnet {
                node = node.info(t("field.th_subnet"), sub.clone());
            }
            let ports = n.known_ports(connections);
            if !ports.is_empty() {
                let p_str = ports
                    .into_iter()
                    .take(6)
                    .map(services::format_port)
                    .collect::<Vec<_>>()
                    .join(", ");
                node = node.info(t("field.th_ports"), p_str);
            }
            if let Some(&cnt) = tcp_count_by_ip.get(n.ip.as_str()) {
                if cnt > 0 {
                    node = node.info(t("field.th_tcp_links"), cnt.to_string());
                }
            }
            if let Some(notes) = &n.notes {
                let snippet: String = notes.chars().take(80).collect();
                node = node.info(t("field.th_notes"), snippet);
            }
            if let Some(parent) = &n.parent_mac {
                node = node.info(t("field.behind"), parent.clone());
            }
            node
        })
        .collect();

    let mut lines: Vec<(String, String, bool)> = Vec::new();
    let mut seen_edges: HashSet<(String, String)> = HashSet::new();
    let visible_macs: HashSet<&str> = visible.iter().map(|n| n.mac.as_str()).collect();

    let mut add_edge = |a: &str, b: &str, dashed: bool| {
        if a == b || !visible_macs.contains(a) || !visible_macs.contains(b) {
            return;
        }
        let key = if a < b {
            (a.to_string(), b.to_string())
        } else {
            (b.to_string(), a.to_string())
        };
        if seen_edges.insert(key) {
            lines.push((a.to_string(), b.to_string(), dashed));
        }
    };

    for n in &visible {
        if let Some(parent) = &n.parent_mac {
            add_edge(&n.mac, parent, true);
        } else if let Some(gw) = gateway.as_ref().filter(|gw| gw.as_str() != n.mac) {
            add_edge(&n.mac, gw, false);
        }
    }

    for c in connections {
        if let (Some(&mac_a), Some(&mac_b)) = (
            ip_to_mac.get(c.local_ip.as_str()),
            ip_to_mac.get(c.remote_ip.as_str()),
        ) {
            add_edge(mac_a, mac_b, true);
        }
    }

    let mut bar = vec![
        button(t("ui.back"), CAP, "ui"),
        button(t("ui.inventory"), CAP, "inventory"),
        button(t("ui.scan"), CAP, "scan"),
        active_scan_button(lang, true, "topology"),
    ];
    if has_report {
        bar.push(button(t("ui.make_report"), CAP, "make_report"));
    }

    window(
        title,
        vec![
            limen_sdk_rust::ui::diagram("", circles, lines)
                .fills()
                .on_activate(CAP, "host"),
            separator(),
            row(bar),
        ],
    )
}

pub(crate) fn inventory_view(
    lang: &str,
    profile_name: &str,
    nodes: &[Node],
    connections: &[TcpConnection],
    query: &str,
    filter_key: &str,
) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let title = if profile_name.is_empty() {
        t("inventory.title")
    } else {
        format!("{} — {}", t("inventory.title"), profile_name)
    };

    let filter_opts = inventory_filter_options(lang);
    let selected_filter = inventory_filter_label(lang, filter_key);
    let q = query.trim().to_ascii_lowercase();

    let mut filtered: Vec<&Node> = nodes
        .iter()
        .filter(|n| !n.hidden)
        .filter(|n| match filter_key {
            "online" => n.seen_in_last_scan,
            "stale" => !n.seen_in_last_scan,
            "new" => n.is_new,
            "router" => n.effective_device_type() == DeviceType::Router,
            "server" => n.effective_device_type() == DeviceType::Server,
            "vm" => n.is_vm(),
            "tcp" => connections
                .iter()
                .any(|c| c.local_ip == n.ip || c.remote_ip == n.ip),
            _ => true,
        })
        .filter(|n| {
            if q.is_empty() {
                return true;
            }
            let hay = format!(
                "{} {} {} {} {} {} {} {}",
                n.display_name(),
                n.hostname.as_deref().unwrap_or(""),
                n.ip,
                n.mac,
                n.vendor().unwrap_or(""),
                n.subnet.as_deref().unwrap_or(""),
                n.interface_name.as_deref().unwrap_or(""),
                n.notes.as_deref().unwrap_or("")
            )
            .to_ascii_lowercase();
            hay.contains(&q)
        })
        .collect();

    filtered.sort_by_key(|n| {
        n.ip.split('.')
            .filter_map(|o| o.parse::<u8>().ok())
            .collect::<Vec<u8>>()
    });

    let mut widgets = vec![
        row(vec![
            text("query")
                .label(t("inventory.search_label"))
                .placeholder(t("inventory.search_ph"))
                .default(query),
            select("filter", filter_opts)
                .label(t("inventory.filter_label"))
                .default(selected_filter),
            button(t("inventory.apply"), CAP, "inventory").primary(),
        ]),
        separator(),
    ];

    if filtered.is_empty() {
        widgets.push(label(t("inventory.empty")).weak());
    } else {
        widgets.push(label(t("inventory.hint")).weak());
        let row_ids: Vec<String> = filtered.iter().map(|n| n.mac.clone()).collect();
        let rows: Vec<Vec<String>> = filtered
            .iter()
            .map(|n| {
                let tcp_cnt = connections
                    .iter()
                    .filter(|c| c.local_ip == n.ip || c.remote_ip == n.ip)
                    .count();
                let vendor = match (n.vendor(), n.is_vm()) {
                    (Some(v), true) => format!("{v} [VM]"),
                    (Some(v), false) => v.to_string(),
                    (None, _) => "—".to_string(),
                };
                let iface_sub = match (&n.connection_type, &n.subnet) {
                    (Some(ct), Some(sub)) => format!("{ct} · {sub}"),
                    (Some(ct), None) => ct.clone(),
                    (None, Some(sub)) => sub.clone(),
                    (None, None) => n.interface_name.clone().unwrap_or_else(|| "—".into()),
                };
                let name = if n.is_localhost {
                    format!("{} ({})", n.display_name(), t("field.this_pc"))
                } else {
                    n.display_name()
                };
                vec![
                    presence_label(lang, n),
                    name,
                    n.ip.clone(),
                    n.mac.clone(),
                    vendor,
                    t(&format!("field.key_{}", n.effective_device_type().as_str())),
                    iface_sub,
                    if tcp_cnt > 0 {
                        tcp_cnt.to_string()
                    } else {
                        "—".into()
                    },
                ]
            })
            .collect();

        let menu = inventory_row_menu(lang);
        widgets.push(
            table(
                vec![
                    t("field.th_presence"),
                    t("field.th_host"),
                    t("field.th_ip"),
                    t("field.th_mac"),
                    t("field.th_vendor"),
                    t("field.th_kind"),
                    t("field.th_subnet"),
                    t("field.th_tcp_links"),
                ],
                rows,
            )
            .row_ids(row_ids)
            .on_activate(CAP, "host")
            .row_menu(menu),
        );
    }

    widgets.push(separator());
    widgets.push(row(vec![
        button(t("ui.back"), CAP, "ui"),
        button(t("ui.map"), CAP, "topology"),
        button(t("ui.scan"), CAP, "scan"),
    ]));

    window(title, widgets)
}

fn inventory_row_menu(lang: &str) -> Vec<MenuItem> {
    let t = |k: &str| catalog().tr(lang, k);
    vec![
        menu_item(t("inventory.menu_open"), CAP, "host").open_in_tab(),
        submenu(
            t("inventory.menu_type"),
            vec![
                menu_item(t("field.key_router"), CAP, "quick_type")
                    .args(json!({ "device_type": "router" })),
                menu_item(t("field.key_server"), CAP, "quick_type")
                    .args(json!({ "device_type": "server" })),
                menu_item(t("field.key_switch"), CAP, "quick_type")
                    .args(json!({ "device_type": "switch" })),
                menu_item(t("field.key_pc"), CAP, "quick_type")
                    .args(json!({ "device_type": "pc" })),
            ],
        ),
        menu_item(t("inventory.menu_web"), CAP, "open_web"),
        menu_item(t("inventory.menu_hide"), CAP, "quick_hide"),
    ]
}

const FILTER_KEYS: &[&str] = &["all", "online", "stale", "new", "router", "server", "vm", "tcp"];

pub(crate) fn inventory_filter_options(lang: &str) -> Vec<String> {
    FILTER_KEYS
        .iter()
        .map(|k| inventory_filter_label(lang, k))
        .collect()
}

pub(crate) fn inventory_filter_label(lang: &str, key: &str) -> String {
    catalog().tr(lang, &format!("inventory.f_{key}"))
}

pub(crate) fn parse_inventory_filter(lang: &str, label_or_key: &str) -> String {
    let trimmed = label_or_key.trim();
    for &k in FILTER_KEYS {
        if trimmed == k || trimmed == inventory_filter_label(lang, k) {
            return k.to_string();
        }
    }
    "all".to_string()
}

fn presence_label(lang: &str, n: &Node) -> String {
    let t = |k: &str| catalog().tr(lang, k);
    if n.is_new {
        t("status.new")
    } else if n.seen_in_last_scan {
        t("status.online")
    } else {
        t("status.stale")
    }
}

pub(crate) fn host_view(
    lang: &str,
    node: Option<&Node>,
    all_nodes: &[Node],
    connections: &[TcpConnection],
) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let Some(n) = node else {
        return window(
            t("host.unknown_title"),
            vec![label(t("host.unknown")).weak()],
        );
    };

    let eff_type = n.effective_device_type();
    let title = n.display_name();

    let vendor_str = match (n.vendor(), n.is_vm()) {
        (Some(v), true) => format!("{v} [VM]"),
        (Some(v), false) => v.to_string(),
        (None, _) => "—".to_string(),
    };

    let mut rows = Vec::new();
    if let Some(custom) = &n.custom_name {
        rows.push(vec![t("field.th_name"), custom.clone()]);
    }
    if let Some(host) = &n.hostname {
        rows.push(vec![t("field.th_host"), host.clone()]);
    }
    rows.push(vec![t("field.th_ip"), n.ip.clone()]);
    rows.push(vec![t("field.th_mac"), n.mac.clone()]);
    rows.push(vec![t("field.th_vendor"), vendor_str]);
    rows.push(vec![
        t("field.th_kind"),
        t(&format!("field.key_{}", eff_type.as_str())),
    ]);
    rows.push(vec![t("field.th_presence"), presence_label(lang, n)]);
    rows.push(vec![
        t("field.th_first_seen"),
        format_timestamp(n.first_seen),
    ]);
    rows.push(vec![
        t("field.th_last_seen"),
        format_timestamp(n.last_seen),
    ]);
    if let Some(ctype) = &n.connection_type {
        let iface_val = match (&n.interface_name, n.is_localhost) {
            (Some(ifn), true) => format!("{ctype} / {ifn} ({})", t("field.this_pc")),
            (None, true) => format!("{ctype} ({})", t("field.this_pc")),
            (Some(ifn), false) => format!("{ctype} / {ifn}"),
            (None, false) => ctype.clone(),
        };
        rows.push(vec![t("field.th_iface"), iface_val]);
    } else if let Some(ifn) = &n.interface_name {
        rows.push(vec![t("field.th_iface"), ifn.clone()]);
    } else if n.is_localhost {
        rows.push(vec![t("field.th_iface"), t("field.this_pc")]);
    }
    if let Some(sub) = &n.subnet {
        rows.push(vec![t("field.th_subnet"), sub.clone()]);
    }
    let known_ports = n.known_ports(connections);
    if !known_ports.is_empty() {
        let ports_str = known_ports
            .iter()
            .map(|&p| services::format_port(p))
            .collect::<Vec<_>>()
            .join(", ");
        rows.push(vec![t("field.th_ports"), ports_str]);
    }
    rows.push(vec![
        t("field.th_status"),
        if n.hidden {
            t("field.status_hidden")
        } else {
            t("field.status_visible")
        },
    ]);
    if let Some(parent) = &n.parent_mac {
        rows.push(vec![t("field.behind"), parent.clone()]);
    }

    let mut widgets = vec![
        table(vec![t("host.field"), t("host.value")], rows),
        label(t("host.what")).weak(),
    ];

    let mut host_actions = vec![button(t("probe.btn"), CAP, "probe_ports")
        .args(json!({ "id": n.mac }))
        .confirm_labelled(
            &t("probe.confirm_title").replace("{ip}", &n.ip),
            &t("probe.confirm_subject").replace("{ip}", &n.ip),
            &t("probe.confirm_yes"),
            &t("probe.confirm_no"),
        )];
    if n.web_url(connections).is_some() {
        host_actions.push(
            button(t("host.open_web"), CAP, "open_web").args(json!({ "id": n.mac })),
        );
    }
    widgets.push(row(host_actions));

    let ip_names: HashMap<&str, String> = all_nodes
        .iter()
        .map(|node| (node.ip.as_str(), node.display_name()))
        .collect();

    let host_conns: Vec<Vec<String>> = connections
        .iter()
        .filter(|c| c.local_ip == n.ip || c.remote_ip == n.ip)
        .map(|c| {
            let peer_ip = if c.local_ip == n.ip {
                c.remote_ip.as_str()
            } else {
                c.local_ip.as_str()
            };
            let peer_label = ip_names
                .get(peer_ip)
                .cloned()
                .unwrap_or_else(|| "—".to_string());
            vec![
                format!("{}:{}", c.local_ip, services::format_port(c.local_port)),
                format!("{}:{}", c.remote_ip, services::format_port(c.remote_port)),
                peer_label,
            ]
        })
        .collect();

    if !host_conns.is_empty() {
        widgets.push(separator());
        widgets.push(label(t("host.tcp_title")).strong());
        widgets.push(table(
            vec![t("host.tcp_local"), t("host.tcp_remote"), t("host.tcp_peer")],
            host_conns,
        ));
    }

    let options = device_type_options(lang);
    let current_opt = device_type_option_label(lang, n.custom_device_type);

    let mut hide_cb = checkbox("hidden", t("host.edit_hidden"));
    if n.hidden {
        hide_cb = hide_cb.checked();
    }

    widgets.push(separator());
    widgets.push(label(t("host.edit_title")).strong());
    widgets.push(
        text("custom_name")
            .label(t("host.edit_name"))
            .placeholder(t("host.edit_name_ph"))
            .default(n.custom_name.clone().unwrap_or_default()),
    );
    widgets.push(
        select("device_type", options)
            .label(t("host.edit_type"))
            .default(current_opt),
    );
    widgets.push(
        text("notes")
            .label(t("host.edit_notes"))
            .placeholder(t("host.edit_notes_ph"))
            .multiline()
            .default(n.notes.clone().unwrap_or_default()),
    );
    widgets.push(hide_cb);
    widgets.push(row(vec![button(t("host.save"), CAP, "host_update")
        .primary()
        .args(json!({ "id": n.mac }))]));

    window(title, widgets)
}

pub(crate) fn hidden_list_view(lang: &str, nodes: &[Node]) -> Value {
    let t = |k: &str| catalog().tr(lang, k);
    let hidden: Vec<&Node> = nodes.iter().filter(|n| n.hidden).collect();

    if hidden.is_empty() {
        return window(
            t("hidden.title"),
            vec![
                label(t("hidden.empty")).weak(),
                separator(),
                button(t("ui.back"), CAP, "ui"),
            ],
        );
    }

    let row_ids: Vec<String> = hidden.iter().map(|n| n.mac.clone()).collect();
    let rows: Vec<Vec<String>> = hidden
        .iter()
        .map(|n| {
            vec![
                n.display_name(),
                n.ip.clone(),
                n.mac.clone(),
                t(&format!("field.key_{}", n.effective_device_type().as_str())),
            ]
        })
        .collect();

    window(
        t("hidden.title"),
        vec![
            label(t("hidden.hint")).weak(),
            table(
                vec![
                    t("field.th_host"),
                    t("field.th_ip"),
                    t("field.th_mac"),
                    t("field.th_kind"),
                ],
                rows,
            )
            .row_ids(row_ids)
            .on_activate(CAP, "host"),
            separator(),
            row(vec![
                button(t("ui.back"), CAP, "ui"),
                button(t("hidden.unhide_all"), CAP, "unhide_all").primary(),
            ]),
        ],
    )
}

pub(crate) fn device_type_options(lang: &str) -> Vec<String> {
    let mut opts = vec![device_type_option_label(lang, None)];
    for &dt in DeviceType::ALL {
        opts.push(device_type_option_label(lang, Some(dt)));
    }
    opts
}

pub(crate) fn device_type_option_label(lang: &str, dtype: Option<DeviceType>) -> String {
    let key = match dtype {
        None => "field.key_auto".to_string(),
        Some(dt) => format!("field.key_{}", dt.as_str()),
    };
    catalog().tr(lang, &key)
}

pub(crate) fn parse_device_type_option(lang: &str, selected: &str) -> Option<DeviceType> {
    let trimmed = selected.trim();
    if trimmed.is_empty() || trimmed == device_type_option_label(lang, None) {
        return None;
    }
    for &dt in DeviceType::ALL {
        if trimmed == device_type_option_label(lang, Some(dt)) {
            return Some(dt);
        }
    }
    DeviceType::from_optional_db_str(Some(trimmed))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(mac: &str, ip: &str, dtype: DeviceType, localhost: bool, hidden: bool) -> Node {
        Node {
            mac: mac.into(),
            ip: ip.into(),
            hostname: None,
            custom_name: None,
            device_type: dtype,
            custom_device_type: None,
            parent_mac: None,
            is_localhost: localhost,
            connection_type: localhost.then(|| "Wi-Fi".into()),
            interface_name: localhost.then(|| "Wi-Fi".into()),
            subnet: Some("10.0.0.0/24".into()),
            hidden,
            notes: None,
            first_seen: 1_700_000_000,
            last_seen: 1_700_000_000,
            seen_in_last_scan: true,
            is_new: false,
            open_ports: vec![],
        }
    }

    #[test]
    fn device_type_and_filter_options_roundtrip_in_en_and_uk() {
        for lang in ["en", "uk"] {
            assert_eq!(
                parse_device_type_option(lang, &device_type_option_label(lang, None)),
                None
            );
            for &dt in DeviceType::ALL {
                let lbl = device_type_option_label(lang, Some(dt));
                assert_eq!(parse_device_type_option(lang, &lbl), Some(dt));
            }
            for &fk in FILTER_KEYS {
                let lbl = inventory_filter_label(lang, fk);
                assert_eq!(parse_inventory_filter(lang, &lbl), fk);
            }
        }
    }

    #[test]
    fn topology_highlights_self_hides_hidden_and_adds_tcp_edges() {
        let nodes = vec![
            mk_node("D4:CA:6D:00:00:01", "10.0.0.1", DeviceType::Router, false, false),
            mk_node("AA:BB:CC:00:00:02", "10.0.0.2", DeviceType::PC, true, false),
            mk_node("00:50:56:00:00:03", "10.0.0.3", DeviceType::Server, false, false),
            mk_node("00:11:22:00:00:04", "10.0.0.4", DeviceType::PC, false, true),
        ];
        let conns = vec![TcpConnection {
            local_ip: "10.0.0.2".into(),
            local_port: 54000,
            remote_ip: "10.0.0.3".into(),
            remote_port: 22,
        }];
        let view = topology_view("en", "Lab", &nodes, &conns, true);
        let diagram = &view["widgets"][0];
        assert_eq!(diagram["kind"], "diagram");

        let dnodes = diagram["nodes"].as_array().unwrap();
        assert_eq!(dnodes.len(), 3, "hidden node must be omitted");

        let self_node = dnodes.iter().find(|n| n["id"] == "AA:BB:CC:00:00:02").unwrap();
        assert_eq!(self_node["kind"], "self");
        assert!(self_node["detail"].as_str().unwrap().contains("Wi-Fi"));

        let vm_node = dnodes.iter().find(|n| n["id"] == "00:50:56:00:00:03").unwrap();
        assert!(vm_node["detail"].as_str().unwrap().contains("VM"));

        let edges = diagram["edges"].as_array().unwrap();
        assert_eq!(edges.len(), 3, "edges: {edges:?}");
        assert!(edges.iter().any(|e| {
            e["from"] == "AA:BB:CC:00:00:02"
                && e["to"] == "00:50:56:00:00:03"
                && e["dashed"] == true
        }));
    }
}

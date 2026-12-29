use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::thread;

use crate::collector;
use crate::db;
use crate::export;
use crate::model::{DeviceType, NetworkProfile, Node, SecurityAlert, Stats, TcpConnection};
use crate::services;
use crate::*;

enum PendingJob {
    Passive(Receiver<Result<model::ScanData, String>>),
    Active {
        rx: Receiver<collector::ActiveResolveResult>,
        return_to: String,
    },
    Probe {
        rx: Receiver<Vec<u16>>,
        mac: String,
        ip: String,
    },
}

#[derive(Default)]
pub struct NetMapper {
    pending: Option<PendingJob>,
    active_profile: Option<String>,
    last_query: String,
    last_filter: String,
}

impl Handler for NetMapper {
    fn capabilities(&self) -> Vec<String> {
        vec![CAP.into()]
    }

    fn invoke(
        &mut self,
        _capability: &str,
        method: &str,
        params: Value,
        host: &Host,
    ) -> Result<Value, RpcError> {
        let lang = host.locale();
        let lang = lang.as_str();
        let t = |k: &str| catalog().tr(lang, k);

        match method {
            "ui" => Ok(self.render_main(lang, host)),

            "switch_profile" => {
                if let Some(chosen) = params.get("profile").and_then(Value::as_str) {
                    let profiles = load_profiles(host);
                    if let Some(p) = profiles
                        .iter()
                        .find(|p| p.id == chosen || view::profile_option_label(p) == chosen)
                    {
                        self.active_profile = Some(p.id.clone());
                    }
                }
                Ok(self.render_main(lang, host))
            }

            "scan" => {
                let (tx, rx) = channel();
                self.pending = Some(PendingJob::Passive(rx));
                thread::spawn(move || {
                    let result = collector::run_deep_scan();
                    let _ = tx.send(result);
                });
                Ok(view::scanning_view(lang))
            }

            "scan_poll" => {
                let Some(PendingJob::Passive(rx)) = &self.pending else {
                    return Ok(self.render_main(lang, host));
                };
                match rx.try_recv() {
                    Ok(Ok(data)) => {
                        self.pending = None;
                        if data.nodes.is_empty() {
                            host.log("net-mapper: passive scan returned 0 nodes");
                            return Ok(notice(
                                self.render_main(lang, host),
                                "warning",
                                t("notice.scan_empty"),
                            ));
                        }
                        if let Some(dir) = host.module_dir() {
                            match db::upsert_scan(&dir, &data) {
                                Ok(sum) => {
                                    self.active_profile = Some(sum.profile_id.clone());
                                    host.log(&format!(
                                        "net-mapper: scan saved to profile '{}' ({} nodes, {} TCP, {} new, {} MAC alerts)",
                                        sum.profile_name,
                                        sum.nodes_count,
                                        sum.connections_count,
                                        sum.new_nodes,
                                        sum.mac_change_alerts
                                    ));
                                    let (level, msg) = if sum.mac_change_alerts > 0 {
                                        (
                                            "warning",
                                            t("notice.scan_ok_changes")
                                                .replace("{profile}", &sum.profile_name)
                                                .replace("{n}", &sum.nodes_count.to_string())
                                                .replace("{new}", &sum.new_nodes.to_string())
                                                .replace("{alerts}", &sum.mac_change_alerts.to_string()),
                                        )
                                    } else {
                                        (
                                            "ok",
                                            t("notice.scan_ok")
                                                .replace("{profile}", &sum.profile_name)
                                                .replace("{n}", &sum.nodes_count.to_string())
                                                .replace("{c}", &sum.connections_count.to_string()),
                                        )
                                    };
                                    return Ok(notice(self.render_main(lang, host), level, msg));
                                }
                                Err(e) => {
                                    host.log(&format!("net-mapper: DB write failed: {e}"));
                                    let msg = t("notice.db_err").replace("{e}", &e.to_string());
                                    return Ok(notice(self.render_main(lang, host), "error", msg));
                                }
                            }
                        }
                        Ok(self.render_main(lang, host))
                    }
                    Ok(Err(err)) => {
                        self.pending = None;
                        host.log(&format!("net-mapper: passive scan error: {err}"));
                        let msg = t("notice.scan_err").replace("{e}", &err);
                        Ok(notice(self.render_main(lang, host), "error", msg))
                    }
                    Err(TryRecvError::Empty) => Ok(view::scanning_view(lang)),
                    Err(TryRecvError::Disconnected) => {
                        self.pending = None;
                        host.log("net-mapper: scan worker thread terminated unexpectedly");
                        let msg = t("notice.scan_err").replace("{e}", "worker thread interrupted");
                        Ok(notice(self.render_main(lang, host), "error", msg))
                    }
                }
            }

            "active_scan" => {
                let return_to = params
                    .get("return_to")
                    .and_then(Value::as_str)
                    .unwrap_or("main")
                    .to_string();
                let pid = self.current_profile_id(host);
                let nodes = load_nodes(host, &pid);
                let (tx, rx) = channel();
                self.pending = Some(PendingJob::Active {
                    rx,
                    return_to: return_to.clone(),
                });
                thread::spawn(move || {
                    let result = collector::run_active_resolve(&nodes);
                    let _ = tx.send(result);
                });
                Ok(view::active_scanning_view(lang, &return_to))
            }

            "active_scan_poll" => {
                let return_to_param = params
                    .get("return_to")
                    .and_then(Value::as_str)
                    .unwrap_or("main")
                    .to_string();
                let Some(PendingJob::Active { rx, return_to }) = &self.pending else {
                    return Ok(self.render_return_view(lang, host, &return_to_param));
                };
                let dest = return_to.clone();
                match rx.try_recv() {
                    Ok(res) => {
                        self.pending = None;
                        let pid = self.current_profile_id(host);
                        let found_count = res.resolved.len();
                        if !res.resolved.is_empty() {
                            if let Some(dir) = host.module_dir() {
                                if let Err(e) = db::update_hostnames(&dir, &pid, &res.resolved) {
                                    host.log(&format!("net-mapper: active DB update failed: {e}"));
                                    let msg = t("notice.db_err").replace("{e}", &e.to_string());
                                    return Ok(notice(
                                        self.render_return_view(lang, host, &dest),
                                        "error",
                                        msg,
                                    ));
                                }
                            }
                        }
                        host.log(&format!(
                            "net-mapper: active resolve named {found_count} of {} hosts",
                            res.queried
                        ));
                        let msg = t("notice.active_ok")
                            .replace("{found}", &found_count.to_string())
                            .replace("{total}", &res.queried.to_string());
                        let level = if found_count > 0 { "ok" } else { "info" };
                        Ok(notice(
                            self.render_return_view(lang, host, &dest),
                            level,
                            msg,
                        ))
                    }
                    Err(TryRecvError::Empty) => Ok(view::active_scanning_view(lang, &dest)),
                    Err(TryRecvError::Disconnected) => {
                        self.pending = None;
                        host.log("net-mapper: active resolve worker terminated unexpectedly");
                        let msg = t("notice.scan_err").replace("{e}", "worker thread interrupted");
                        Ok(notice(
                            self.render_return_view(lang, host, &dest),
                            "error",
                            msg,
                        ))
                    }
                }
            }

            "probe_ports" => {
                let mac = params
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let pid = self.current_profile_id(host);
                let nodes = load_nodes(host, &pid);
                let Some(target) = nodes.iter().find(|n| n.mac == mac) else {
                    return Ok(view::host_view(lang, None, &nodes, &[]));
                };
                let ip = target.ip.clone();
                let ip_for_thread = ip.clone();
                let (tx, rx) = channel();
                self.pending = Some(PendingJob::Probe {
                    rx,
                    mac: mac.clone(),
                    ip: ip.clone(),
                });
                thread::spawn(move || {
                    let ports = collector::probe_host_ports(&ip_for_thread);
                    let _ = tx.send(ports);
                });
                Ok(view::probing_view(lang, &ip, &mac))
            }

            "probe_ports_poll" => {
                let mac_param = params
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let Some(PendingJob::Probe { rx, mac, ip }) = &self.pending else {
                    return Ok(self.render_host(lang, host, &mac_param));
                };
                let target_mac = mac.clone();
                let target_ip = ip.clone();
                match rx.try_recv() {
                    Ok(ports) => {
                        self.pending = None;
                        let pid = self.current_profile_id(host);
                        if let Some(dir) = host.module_dir() {
                            if let Err(e) = db::update_open_ports(&dir, &pid, &target_mac, &ports) {
                                host.log(&format!("net-mapper: probe DB update failed: {e}"));
                                let msg = t("notice.db_err").replace("{e}", &e.to_string());
                                return Ok(notice(
                                    self.render_host(lang, host, &target_mac),
                                    "error",
                                    msg,
                                ));
                            }
                        }
                        let (level, msg) = if ports.is_empty() {
                            ("info", t("notice.probe_none").replace("{ip}", &target_ip))
                        } else {
                            let list = ports
                                .iter()
                                .map(|&p| services::format_port(p))
                                .collect::<Vec<_>>()
                                .join(", ");
                            (
                                "ok",
                                t("notice.probe_ok")
                                    .replace("{ip}", &target_ip)
                                    .replace("{ports}", &list),
                            )
                        };
                        Ok(notice(self.render_host(lang, host, &target_mac), level, msg))
                    }
                    Err(TryRecvError::Empty) => Ok(view::probing_view(lang, &target_ip, &target_mac)),
                    Err(TryRecvError::Disconnected) => {
                        self.pending = None;
                        let msg = t("notice.scan_err").replace("{e}", "worker thread interrupted");
                        Ok(notice(
                            self.render_host(lang, host, &target_mac),
                            "error",
                            msg,
                        ))
                    }
                }
            }

            "topology" => Ok(self.render_topology(lang, host)),

            "inventory" => {
                if let Some(q) = params.get("query").and_then(Value::as_str) {
                    self.last_query = q.to_string();
                }
                if let Some(f) = params.get("filter").and_then(Value::as_str) {
                    self.last_filter = view::parse_inventory_filter(lang, f);
                }
                Ok(self.render_inventory(lang, host))
            }

            "quick_type" => {
                let mac = params.get("id").and_then(Value::as_str).unwrap_or_default();
                let dtype = params
                    .get("device_type")
                    .and_then(Value::as_str)
                    .map(DeviceType::from_db_str);
                let pid = self.current_profile_id(host);
                if let (Some(dir), Some(dt)) = (host.module_dir(), dtype) {
                    let _ = db::set_node_device_type(&dir, &pid, mac, dt);
                }
                Ok(notice(
                    self.render_inventory(lang, host),
                    "ok",
                    t("notice.saved"),
                ))
            }

            "quick_hide" => {
                let mac = params.get("id").and_then(Value::as_str).unwrap_or_default();
                let pid = self.current_profile_id(host);
                if let Some(dir) = host.module_dir() {
                    let _ = db::set_node_hidden(&dir, &pid, mac, true);
                }
                Ok(notice(
                    self.render_inventory(lang, host),
                    "ok",
                    t("notice.saved"),
                ))
            }

            "open_web" => {
                let mac = params.get("id").and_then(Value::as_str).unwrap_or_default();
                let pid = self.current_profile_id(host);
                let nodes = load_nodes(host, &pid);
                let conns = load_connections(host, &pid);
                if let Some(url) = nodes
                    .iter()
                    .find(|n| n.mac == mac)
                    .and_then(|n| n.web_url(&conns))
                {
                    host.open("url", &url);
                    return Ok(self.render_host(lang, host, mac));
                }
                Ok(notice(
                    self.render_host(lang, host, mac),
                    "info",
                    t("notice.no_web"),
                ))
            }

            "host" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or_default();
                Ok(self.render_host(lang, host, id))
            }

            "host_update" => {
                let id = params.get("id").and_then(Value::as_str).unwrap_or_default();
                let custom_name = params
                    .get("custom_name")
                    .and_then(Value::as_str)
                    .map(String::from);
                let custom_device_type = params
                    .get("device_type")
                    .and_then(Value::as_str)
                    .and_then(|s| view::parse_device_type_option(lang, s));
                let notes = params
                    .get("notes")
                    .and_then(Value::as_str)
                    .map(String::from);
                let hidden = parse_bool_param(params.get("hidden"));
                let pid = self.current_profile_id(host);

                if let Some(dir) = host.module_dir() {
                    if let Err(e) = db::update_node_metadata(
                        &dir,
                        &pid,
                        id,
                        custom_name,
                        custom_device_type,
                        hidden,
                        notes,
                    ) {
                        host.log(&format!("net-mapper: host_update failed: {e}"));
                        let msg = t("notice.db_err").replace("{e}", &e.to_string());
                        return Ok(notice(self.render_host(lang, host, id), "error", msg));
                    }
                }
                Ok(notice(
                    self.render_host(lang, host, id),
                    "ok",
                    t("notice.saved"),
                ))
            }

            "hidden_list" => {
                let pid = self.current_profile_id(host);
                let nodes = load_nodes(host, &pid);
                Ok(view::hidden_list_view(lang, &nodes))
            }

            "unhide_all" => {
                let pid = self.current_profile_id(host);
                let restored = host
                    .module_dir()
                    .and_then(|dir| db::unhide_all_nodes(&dir, &pid).ok())
                    .unwrap_or(0);
                let msg = t("notice.unhidden").replace("{n}", &restored.to_string());
                Ok(notice(self.render_main(lang, host), "ok", msg))
            }

            "prune_stale" => {
                let pid = self.current_profile_id(host);
                let pruned = host
                    .module_dir()
                    .and_then(|dir| db::prune_stale_nodes(&dir, &pid).ok())
                    .unwrap_or(0);
                let msg = t("notice.pruned").replace("{n}", &pruned.to_string());
                Ok(notice(self.render_main(lang, host), "ok", msg))
            }

            "clear_profile" => {
                let pid = self.current_profile_id(host);
                if let Some(dir) = host.module_dir() {
                    if let Err(e) = db::clear_profile(&dir, &pid) {
                        let msg = t("notice.db_err").replace("{e}", &e.to_string());
                        return Ok(notice(self.render_main(lang, host), "error", msg));
                    }
                }
                self.active_profile = None;
                Ok(notice(self.render_main(lang, host), "ok", t("notice.cleared")))
            }

            "ack_alerts" => {
                let pid = self.current_profile_id(host);
                let count = host
                    .module_dir()
                    .and_then(|dir| db::acknowledge_alerts(&dir, &pid).ok())
                    .unwrap_or(0);
                let msg = t("notice.alerts_acked").replace("{n}", &count.to_string());
                Ok(notice(self.render_main(lang, host), "ok", msg))
            }

            "export_csv" => {
                let pid = self.current_profile_id(host);
                let nodes = load_nodes(host, &pid);
                let conns = load_connections(host, &pid);
                let Some(path) = host.save_file("topology.csv") else {
                    return Ok(self.render_main(lang, host));
                };
                let csv = export::export_csv(&nodes, &conns);
                match std::fs::write(&path, csv) {
                    Ok(()) => Ok(notice(
                        self.render_main(lang, host),
                        "ok",
                        t("notice.exported").replace("{path}", &path),
                    )),
                    Err(e) => Ok(notice(
                        self.render_main(lang, host),
                        "error",
                        t("notice.io_err").replace("{e}", &e.to_string()),
                    )),
                }
            }

            "export_json" => {
                let pid = self.current_profile_id(host);
                let pname = self.current_profile_name(host, &pid);
                let nodes = load_nodes(host, &pid);
                let conns = load_connections(host, &pid);
                let Some(path) = host.save_file("topology.json") else {
                    return Ok(self.render_main(lang, host));
                };
                match export::export_json(&pid, &pname, &nodes, &conns)
                    .and_then(|body| std::fs::write(&path, body).map_err(|e| e.to_string()))
                {
                    Ok(()) => Ok(notice(
                        self.render_main(lang, host),
                        "ok",
                        t("notice.exported").replace("{path}", &path),
                    )),
                    Err(e) => Ok(notice(
                        self.render_main(lang, host),
                        "error",
                        t("notice.io_err").replace("{e}", &e),
                    )),
                }
            }

            "import_json" => {
                let Some(path) = host.pick_file() else {
                    return Ok(self.render_main(lang, host));
                };
                let raw = match std::fs::read_to_string(&path) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(notice(
                            self.render_main(lang, host),
                            "error",
                            t("notice.io_err").replace("{e}", &e.to_string()),
                        ));
                    }
                };
                let snap = match export::parse_snapshot(&raw) {
                    Ok(s) => s,
                    Err(e) => {
                        return Ok(notice(
                            self.render_main(lang, host),
                            "error",
                            t("notice.io_err").replace("{e}", &e),
                        ));
                    }
                };
                let target_pid = self
                    .active_profile
                    .clone()
                    .filter(|p| !p.is_empty())
                    .unwrap_or_else(|| {
                        if snap.profile_id.is_empty() {
                            db::DEFAULT_PROFILE.to_string()
                        } else {
                            snap.profile_id.clone()
                        }
                    });
                if let Some(dir) = host.module_dir() {
                    match db::merge_snapshot(&dir, &target_pid, &snap) {
                        Ok((n_cnt, c_cnt)) => {
                            self.active_profile = Some(target_pid);
                            let msg = t("notice.imported")
                                .replace("{n}", &n_cnt.to_string())
                                .replace("{c}", &c_cnt.to_string());
                            return Ok(notice(self.render_main(lang, host), "ok", msg));
                        }
                        Err(e) => {
                            let msg = t("notice.db_err").replace("{e}", &e.to_string());
                            return Ok(notice(self.render_main(lang, host), "error", msg));
                        }
                    }
                }
                Ok(self.render_main(lang, host))
            }

            "make_report" => {
                let pid = self.current_profile_id(host);
                let pname = self.current_profile_name(host, &pid);
                let st = load_stats(host, &pid);
                let nodes = load_nodes(host, &pid);
                let conns = load_connections(host, &pid);
                let alerts = load_alerts(host, &pid);
                let spec = export::build_report_spec(lang, &pname, &st, &nodes, &conns, &alerts);
                match host.call("report.build", "build", spec) {
                    Ok(view) => Ok(view),
                    Err(e) => {
                        host.log(&format!("net-mapper: report.build failed: {e}"));
                        let msg = t("notice.report_err").replace("{e}", &e.to_string());
                        Ok(notice(self.render_main(lang, host), "error", msg))
                    }
                }
            }

            other => Err(RpcError::new(
                rpc::METHOD_NOT_FOUND,
                format!("No method {other}"),
            )),
        }
    }
}

impl NetMapper {
    fn current_profile_id(&mut self, host: &Host) -> String {
        let profiles = load_profiles(host);
        if let Some(ref cur) = self.active_profile {
            if profiles.iter().any(|p| p.id == *cur) {
                return cur.clone();
            }
        }
        if let Some(first) = profiles.first() {
            self.active_profile = Some(first.id.clone());
            return first.id.clone();
        }
        db::DEFAULT_PROFILE.to_string()
    }

    fn current_profile_name(&self, host: &Host, profile_id: &str) -> String {
        load_profiles(host)
            .into_iter()
            .find(|p| p.id == profile_id)
            .map(|p| p.name)
            .unwrap_or_else(|| profile_id.to_string())
    }

    fn render_main(&mut self, lang: &str, host: &Host) -> Value {
        let pid = self.current_profile_id(host);
        let profiles = load_profiles(host);
        let st = load_stats(host, &pid);
        let alerts = load_alerts(host, &pid);
        let has_report = host.has_capability("report.build");
        view::main_view(lang, &st, &profiles, &pid, &alerts, has_report)
    }

    fn render_topology(&mut self, lang: &str, host: &Host) -> Value {
        let pid = self.current_profile_id(host);
        let pname = self.current_profile_name(host, &pid);
        let nodes = load_nodes(host, &pid);
        let conns = load_connections(host, &pid);
        let has_report = host.has_capability("report.build");
        view::topology_view(lang, &pname, &nodes, &conns, has_report)
    }

    fn render_inventory(&mut self, lang: &str, host: &Host) -> Value {
        let pid = self.current_profile_id(host);
        let pname = self.current_profile_name(host, &pid);
        let nodes = load_nodes(host, &pid);
        let conns = load_connections(host, &pid);
        let filter = if self.last_filter.is_empty() {
            "all"
        } else {
            self.last_filter.as_str()
        };
        view::inventory_view(lang, &pname, &nodes, &conns, &self.last_query, filter)
    }

    fn render_host(&mut self, lang: &str, host: &Host, mac: &str) -> Value {
        let pid = self.current_profile_id(host);
        let nodes = load_nodes(host, &pid);
        let conns = load_connections(host, &pid);
        let target = nodes.iter().find(|n| n.mac == mac);
        view::host_view(lang, target, &nodes, &conns)
    }

    fn render_return_view(&mut self, lang: &str, host: &Host, dest: &str) -> Value {
        match dest {
            "topology" => self.render_topology(lang, host),
            "inventory" => self.render_inventory(lang, host),
            _ => self.render_main(lang, host),
        }
    }
}

fn parse_bool_param(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true") || s == "1",
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0) != 0,
        _ => false,
    }
}

fn load_profiles(host: &Host) -> Vec<NetworkProfile> {
    host.module_dir()
        .and_then(|dir| db::list_profiles(&dir).ok())
        .unwrap_or_default()
}

fn load_nodes(host: &Host, profile_id: &str) -> Vec<Node> {
    host.module_dir()
        .and_then(|dir| match db::get_all_nodes(&dir, profile_id) {
            Ok(n) => Some(n),
            Err(e) => {
                host.log(&format!("net-mapper: failed to read nodes: {e}"));
                None
            }
        })
        .unwrap_or_default()
}

fn load_connections(host: &Host, profile_id: &str) -> Vec<TcpConnection> {
    host.module_dir()
        .and_then(|dir| match db::get_connections(&dir, profile_id) {
            Ok(c) => Some(c),
            Err(e) => {
                host.log(&format!("net-mapper: failed to read connections: {e}"));
                None
            }
        })
        .unwrap_or_default()
}

fn load_alerts(host: &Host, profile_id: &str) -> Vec<SecurityAlert> {
    host.module_dir()
        .and_then(|dir| db::get_alerts(&dir, profile_id).ok())
        .unwrap_or_default()
}

fn load_stats(host: &Host, profile_id: &str) -> Stats {
    host.module_dir()
        .and_then(|dir| match db::get_stats_from(&dir, profile_id) {
            Ok(s) => Some(s),
            Err(e) => {
                host.log(&format!("net-mapper: failed to read stats: {e}"));
                None
            }
        })
        .unwrap_or_default()
}

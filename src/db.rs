use std::collections::{HashMap, HashSet};
use std::path::Path;

use rusqlite::{params, Connection, Result};

use crate::model::{
    now_unix, DeviceType, NetworkProfile, Node, ScanData, ScanSummary, SecurityAlert, Snapshot,
    Stats, TcpConnection,
};
use crate::services;

pub const DEFAULT_PROFILE: &str = "default";
const SCHEMA_VERSION: i64 = 4;

fn get_db_path(module_dir: &str) -> std::path::PathBuf {
    Path::new(module_dir).join("topology.db")
}

fn open_db(module_dir: &str) -> Result<Connection> {
    let conn = Connection::open(get_db_path(module_dir))?;
    init_db(&conn)?;
    Ok(conn)
}

pub(crate) fn init_db(conn: &Connection) -> Result<()> {
    let current_ver: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let has_nodes: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='nodes'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0;

    if !has_nodes {
        create_v4_schema(conn)?;
        conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
        return Ok(());
    }

    if current_ver < SCHEMA_VERSION {
        migrate_to_v4(conn)?;
        conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION};"))?;
    } else {

        create_v4_schema(conn)?;
    }

    Ok(())
}

fn create_v4_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS profiles (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            last_scan INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS nodes (
            profile_id TEXT NOT NULL DEFAULT 'default',
            mac TEXT NOT NULL,
            ip TEXT NOT NULL,
            hostname TEXT,
            device_type TEXT NOT NULL,
            parent_mac TEXT,
            is_localhost INTEGER NOT NULL DEFAULT 0,
            connection_type TEXT,
            interface_name TEXT,
            subnet TEXT,
            custom_name TEXT,
            custom_device_type TEXT,
            hidden INTEGER NOT NULL DEFAULT 0,
            notes TEXT,
            first_seen INTEGER NOT NULL DEFAULT 0,
            last_seen INTEGER NOT NULL DEFAULT 0,
            seen_in_last_scan INTEGER NOT NULL DEFAULT 1,
            is_new INTEGER NOT NULL DEFAULT 0,
            open_ports TEXT,
            PRIMARY KEY (profile_id, mac)
        );
        CREATE TABLE IF NOT EXISTS connections (
            profile_id TEXT NOT NULL DEFAULT 'default',
            local_ip TEXT NOT NULL,
            local_port INTEGER NOT NULL,
            remote_ip TEXT NOT NULL,
            remote_port INTEGER NOT NULL,
            PRIMARY KEY (profile_id, local_ip, local_port, remote_ip, remote_port)
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profile_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            ip TEXT NOT NULL,
            old_mac TEXT,
            new_mac TEXT NOT NULL,
            detected_at INTEGER NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0
        );",
    )?;
    Ok(())
}

fn migrate_to_v4(conn: &Connection) -> Result<()> {
    let existing = table_columns(conn, "nodes")?;
    let now = now_unix();

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS profiles (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            last_scan INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profile_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            ip TEXT NOT NULL,
            old_mac TEXT,
            new_mac TEXT NOT NULL,
            detected_at INTEGER NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0
        );",
    )?;

    if !existing.contains("profile_id") {
        let sel = |col: &str, fallback: &str| {
            if existing.contains(col) {
                col.to_string()
            } else {
                fallback.to_string()
            }
        };

        let sql = format!(
            "BEGIN IMMEDIATE;
            CREATE TABLE nodes_v4 (
                profile_id TEXT NOT NULL DEFAULT 'default',
                mac TEXT NOT NULL,
                ip TEXT NOT NULL,
                hostname TEXT,
                device_type TEXT NOT NULL,
                parent_mac TEXT,
                is_localhost INTEGER NOT NULL DEFAULT 0,
                connection_type TEXT,
                interface_name TEXT,
                subnet TEXT,
                custom_name TEXT,
                custom_device_type TEXT,
                hidden INTEGER NOT NULL DEFAULT 0,
                notes TEXT,
                first_seen INTEGER NOT NULL DEFAULT 0,
                last_seen INTEGER NOT NULL DEFAULT 0,
                seen_in_last_scan INTEGER NOT NULL DEFAULT 1,
                is_new INTEGER NOT NULL DEFAULT 0,
                open_ports TEXT,
                PRIMARY KEY (profile_id, mac)
            );
            INSERT INTO nodes_v4 (
                profile_id, mac, ip, hostname, device_type, parent_mac,
                is_localhost, connection_type, interface_name, subnet,
                custom_name, custom_device_type, hidden, notes,
                first_seen, last_seen, seen_in_last_scan, is_new, open_ports
            )
            SELECT
                'default', mac, ip, hostname, device_type, {parent},
                {is_loc}, {conn_type}, NULL, NULL,
                {cname}, {cdtype}, {hid}, NULL,
                {now}, {now}, 1, 0, NULL
            FROM nodes;
            DROP TABLE nodes;
            ALTER TABLE nodes_v4 RENAME TO nodes;
            COMMIT;",
            parent = sel("parent_mac", "NULL"),
            is_loc = sel("is_localhost", "0"),
            conn_type = sel("connection_type", "NULL"),
            cname = sel("custom_name", "NULL"),
            cdtype = sel("custom_device_type", "NULL"),
            hid = sel("hidden", "0"),
        );
        conn.execute_batch(&sql)?;

        let count: i64 = conn.query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))?;
        if count > 0 {
            conn.execute(
                "INSERT OR IGNORE INTO profiles (id, name, last_scan) VALUES (?1, ?2, ?3)",
                params![DEFAULT_PROFILE, "Default", now],
            )?;
        }
    }

    let has_conns: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='connections'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0;
    if has_conns {
        let conn_cols = table_columns(conn, "connections")?;
        if !conn_cols.contains("profile_id") {
            conn.execute_batch(
                "BEGIN IMMEDIATE;
                CREATE TABLE connections_v4 (
                    profile_id TEXT NOT NULL DEFAULT 'default',
                    local_ip TEXT NOT NULL,
                    local_port INTEGER NOT NULL,
                    remote_ip TEXT NOT NULL,
                    remote_port INTEGER NOT NULL,
                    PRIMARY KEY (profile_id, local_ip, local_port, remote_ip, remote_port)
                );
                INSERT OR IGNORE INTO connections_v4 (profile_id, local_ip, local_port, remote_ip, remote_port)
                SELECT 'default', local_ip, local_port, remote_ip, remote_port FROM connections;
                DROP TABLE connections;
                ALTER TABLE connections_v4 RENAME TO connections;
                COMMIT;",
            )?;
        }
    } else {
        create_v4_schema(conn)?;
    }

    Ok(())
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<HashSet<String>>>()?;
    Ok(cols)
}

pub fn derive_profile(data: &ScanData) -> (String, String) {
    if let Some(router) = data
        .nodes
        .iter()
        .find(|n| matches!(n.device_type, DeviceType::Router))
    {
        let id = format!("gw:{}", router.mac);
        let scope = router
            .subnet
            .as_deref()
            .or_else(|| {
                data.nodes
                    .iter()
                    .find(|n| n.is_localhost)
                    .and_then(|n| n.subnet.as_deref())
            })
            .unwrap_or(&router.ip);
        let tag = router
            .hostname
            .as_deref()
            .or_else(|| router.vendor())
            .unwrap_or(&router.mac);
        return (id, format!("{scope} ({tag})"));
    }

    if let Some(local) = data.nodes.iter().find(|n| n.is_localhost) {
        let scope = local.subnet.as_deref().unwrap_or(&local.ip);
        return (format!("net:{scope}"), scope.to_string());
    }

    (DEFAULT_PROFILE.to_string(), "Default".to_string())
}

pub fn list_profiles(module_dir: &str) -> Result<Vec<NetworkProfile>> {
    let conn = open_db(module_dir)?;
    list_profiles_conn(&conn)
}

fn list_profiles_conn(conn: &Connection) -> Result<Vec<NetworkProfile>> {
    let mut stmt = conn.prepare(
        "SELECT p.id, p.name, p.last_scan,
                (SELECT COUNT(*) FROM nodes n WHERE n.profile_id = p.id AND n.hidden = 0)
         FROM profiles p
         ORDER BY p.last_scan DESC, p.name ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok(NetworkProfile {
            id: row.get(0)?,
            name: row.get(1)?,
            last_scan: row.get(2)?,
            node_count: row.get::<_, i64>(3)? as usize,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn upsert_scan(module_dir: &str, data: &ScanData) -> Result<ScanSummary> {
    let mut conn = open_db(module_dir)?;
    upsert_scan_conn(&mut conn, data, now_unix())
}

fn upsert_scan_conn(conn: &mut Connection, data: &ScanData, now: i64) -> Result<ScanSummary> {
    let (profile_id, profile_name) = derive_profile(data);

    let server_ips: HashSet<&str> = data
        .connections
        .iter()
        .filter(|c| services::is_server_port(c.remote_port))
        .map(|c| c.remote_ip.as_str())
        .collect();

    let tx = conn.transaction()?;

    tx.execute(
        "INSERT INTO profiles (id, name, last_scan) VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET last_scan = excluded.last_scan",
        params![profile_id, profile_name, now],
    )?;

    let mut existing_macs: HashSet<String> = HashSet::new();
    let mut ip_to_prev: HashMap<String, (String, String)> = HashMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT mac, ip, COALESCE(custom_device_type, device_type)
             FROM nodes WHERE profile_id = ?1",
        )?;
        let rows = stmt.query_map(params![profile_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?;
        for r in rows {
            let (mac, ip, dtype) = r?;
            existing_macs.insert(mac.clone());
            ip_to_prev.insert(ip, (mac, dtype));
        }
    }
    let had_prior_nodes = !existing_macs.is_empty();

    tx.execute(
        "UPDATE nodes SET seen_in_last_scan = 0, is_new = 0 WHERE profile_id = ?1",
        params![profile_id],
    )?;

    if data.nodes.iter().any(|n| n.is_localhost) {
        tx.execute(
            "UPDATE nodes SET is_localhost = 0 WHERE profile_id = ?1",
            params![profile_id],
        )?;
    }

    let mut new_nodes = 0usize;
    let mut mac_change_alerts = 0usize;

    {
        let mut upsert_stmt = tx.prepare(
            "INSERT INTO nodes (
                profile_id, mac, ip, hostname, device_type, parent_mac,
                is_localhost, connection_type, interface_name, subnet,
                custom_name, custom_device_type, hidden, notes,
                first_seen, last_seen, seen_in_last_scan, is_new, open_ports
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, 1, ?17, ?18)
             ON CONFLICT(profile_id, mac) DO UPDATE SET
                ip = excluded.ip,
                hostname = COALESCE(excluded.hostname, nodes.hostname),
                device_type = excluded.device_type,
                parent_mac = COALESCE(excluded.parent_mac, nodes.parent_mac),
                is_localhost = excluded.is_localhost,
                connection_type = COALESCE(excluded.connection_type, nodes.connection_type),
                interface_name = COALESCE(excluded.interface_name, nodes.interface_name),
                subnet = COALESCE(excluded.subnet, nodes.subnet),
                last_seen = excluded.last_seen,
                seen_in_last_scan = 1,
                is_new = excluded.is_new",
        )?;

        let mut alert_stmt = tx.prepare(
            "INSERT INTO alerts (profile_id, kind, ip, old_mac, new_mac, detected_at, acknowledged)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
        )?;

        for node in &data.nodes {
            let inferred_type = if matches!(node.device_type, DeviceType::PC | DeviceType::Unknown)
                && !node.is_localhost
                && server_ips.contains(node.ip.as_str())
            {
                DeviceType::Server
            } else {
                node.device_type
            };

            let is_new = had_prior_nodes && !existing_macs.contains(&node.mac);
            if is_new {
                new_nodes += 1;
                alert_stmt.execute(params![
                    profile_id,
                    "new_host",
                    node.ip,
                    Option::<String>::None,
                    node.mac,
                    now
                ])?;
            }

            if let Some((prev_mac, prev_dtype)) = ip_to_prev.get(&node.ip) {
                if prev_mac != &node.mac {
                    let kind = if prev_dtype == "router" || inferred_type == DeviceType::Router {
                        "gateway_mac_change"
                    } else {
                        "ip_mac_change"
                    };
                    mac_change_alerts += 1;
                    alert_stmt.execute(params![
                        profile_id,
                        kind,
                        node.ip,
                        Some(prev_mac.clone()),
                        node.mac,
                        now
                    ])?;
                }
            }

            let ports_str = encode_ports(&node.open_ports);
            upsert_stmt.execute(params![
                profile_id,
                node.mac,
                node.ip,
                node.hostname,
                inferred_type.as_str(),
                node.parent_mac,
                node.is_localhost as i64,
                node.connection_type,
                node.interface_name,
                node.subnet,
                node.custom_name,
                node.custom_device_type.map(|d| d.as_str()),
                node.hidden as i64,
                node.notes,
                if node.first_seen > 0 { node.first_seen } else { now },
                now,
                is_new as i64,
                ports_str,
            ])?;
        }
    }

    tx.execute(
        "DELETE FROM connections WHERE profile_id = ?1",
        params![profile_id],
    )?;
    {
        let mut stmt = tx.prepare(
            "INSERT OR IGNORE INTO connections (profile_id, local_ip, local_port, remote_ip, remote_port)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for c in &data.connections {
            stmt.execute(params![
                profile_id,
                c.local_ip,
                c.local_port as i64,
                c.remote_ip,
                c.remote_port as i64
            ])?;
        }
    }

    tx.commit()?;

    Ok(ScanSummary {
        profile_id,
        profile_name,
        nodes_count: data.nodes.len(),
        connections_count: data.connections.len(),
        new_nodes,
        mac_change_alerts,
    })
}

pub fn merge_snapshot(
    module_dir: &str,
    target_profile_id: &str,
    snapshot: &Snapshot,
) -> Result<(usize, usize)> {
    let mut conn = open_db(module_dir)?;
    merge_snapshot_conn(&mut conn, target_profile_id, snapshot, now_unix())
}

fn merge_snapshot_conn(
    conn: &mut Connection,
    target_profile_id: &str,
    snapshot: &Snapshot,
    now: i64,
) -> Result<(usize, usize)> {
    let profile_id = if target_profile_id.is_empty() {
        if snapshot.profile_id.is_empty() {
            DEFAULT_PROFILE
        } else {
            &snapshot.profile_id
        }
    } else {
        target_profile_id
    };
    let profile_name = if snapshot.profile_name.is_empty() {
        profile_id
    } else {
        &snapshot.profile_name
    };

    let tx = conn.transaction()?;
    tx.execute(
        "INSERT OR IGNORE INTO profiles (id, name, last_scan) VALUES (?1, ?2, ?3)",
        params![profile_id, profile_name, now],
    )?;

    let mut nodes_merged = 0usize;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO nodes (
                profile_id, mac, ip, hostname, device_type, parent_mac,
                is_localhost, connection_type, interface_name, subnet,
                custom_name, custom_device_type, hidden, notes,
                first_seen, last_seen, seen_in_last_scan, is_new, open_ports
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 1, 0, ?16)
             ON CONFLICT(profile_id, mac) DO UPDATE SET
                hostname = COALESCE(nodes.hostname, excluded.hostname),
                custom_name = COALESCE(nodes.custom_name, excluded.custom_name),
                custom_device_type = COALESCE(nodes.custom_device_type, excluded.custom_device_type),
                notes = COALESCE(nodes.notes, excluded.notes),
                subnet = COALESCE(nodes.subnet, excluded.subnet),
                open_ports = COALESCE(nodes.open_ports, excluded.open_ports),
                last_seen = MAX(nodes.last_seen, excluded.last_seen)",
        )?;
        for n in &snapshot.nodes {
            let ports = encode_ports(&n.open_ports);
            stmt.execute(params![
                profile_id,
                n.mac,
                n.ip,
                n.hostname,
                n.device_type.as_str(),
                n.parent_mac,
                n.connection_type,
                n.interface_name,
                n.subnet,
                n.custom_name,
                n.custom_device_type.map(|d| d.as_str()),
                n.hidden as i64,
                n.notes,
                if n.first_seen > 0 { n.first_seen } else { now },
                if n.last_seen > 0 { n.last_seen } else { now },
                ports,
            ])?;
            nodes_merged += 1;
        }
    }

    let mut conns_merged = 0usize;
    {
        let mut stmt = tx.prepare(
            "INSERT OR IGNORE INTO connections (profile_id, local_ip, local_port, remote_ip, remote_port)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        for c in &snapshot.connections {
            conns_merged += stmt.execute(params![
                profile_id,
                c.local_ip,
                c.local_port as i64,
                c.remote_ip,
                c.remote_port as i64
            ])?;
        }
    }

    tx.commit()?;
    Ok((nodes_merged, conns_merged))
}

pub fn update_hostnames(
    module_dir: &str,
    profile_id: &str,
    resolved: &[(String, String)],
) -> Result<usize> {
    let mut conn = open_db(module_dir)?;
    let tx = conn.transaction()?;
    let mut updated = 0usize;
    {
        let mut stmt = tx.prepare(
            "UPDATE nodes SET hostname = ?1 WHERE profile_id = ?2 AND mac = ?3",
        )?;
        for (mac, hostname) in resolved {
            updated += stmt.execute(params![hostname, profile_id, mac])?;
        }
    }
    tx.commit()?;
    Ok(updated)
}

pub fn update_open_ports(
    module_dir: &str,
    profile_id: &str,
    mac: &str,
    ports: &[u16],
) -> Result<()> {
    let conn = open_db(module_dir)?;
    let encoded = encode_ports(ports);
    conn.execute(
        "UPDATE nodes SET open_ports = ?1 WHERE profile_id = ?2 AND mac = ?3",
        params![encoded, profile_id, mac],
    )?;

    if ports.iter().any(|&p| services::is_server_port(p)) {
        conn.execute(
            "UPDATE nodes SET device_type = 'server'
             WHERE profile_id = ?1 AND mac = ?2 AND is_localhost = 0 AND device_type IN ('pc', 'unknown')",
            params![profile_id, mac],
        )?;
    }
    Ok(())
}

pub fn update_node_metadata(
    module_dir: &str,
    profile_id: &str,
    mac: &str,
    custom_name: Option<String>,
    custom_device_type: Option<DeviceType>,
    hidden: bool,
    notes: Option<String>,
) -> Result<()> {
    let conn = open_db(module_dir)?;
    let clean_name = custom_name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let clean_notes = notes
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let clean_type = custom_device_type.map(|d| d.as_str().to_string());
    conn.execute(
        "UPDATE nodes
         SET custom_name = ?1, custom_device_type = ?2, hidden = ?3, notes = ?4
         WHERE profile_id = ?5 AND mac = ?6",
        params![clean_name, clean_type, hidden as i64, clean_notes, profile_id, mac],
    )?;
    Ok(())
}

pub fn set_node_device_type(
    module_dir: &str,
    profile_id: &str,
    mac: &str,
    dtype: DeviceType,
) -> Result<()> {
    let conn = open_db(module_dir)?;
    conn.execute(
        "UPDATE nodes SET custom_device_type = ?1 WHERE profile_id = ?2 AND mac = ?3",
        params![dtype.as_str(), profile_id, mac],
    )?;
    Ok(())
}

pub fn set_node_hidden(module_dir: &str, profile_id: &str, mac: &str, hidden: bool) -> Result<()> {
    let conn = open_db(module_dir)?;
    conn.execute(
        "UPDATE nodes SET hidden = ?1 WHERE profile_id = ?2 AND mac = ?3",
        params![hidden as i64, profile_id, mac],
    )?;
    Ok(())
}

pub fn unhide_all_nodes(module_dir: &str, profile_id: &str) -> Result<usize> {
    let conn = open_db(module_dir)?;
    let count = conn.execute(
        "UPDATE nodes SET hidden = 0 WHERE profile_id = ?1 AND hidden != 0",
        params![profile_id],
    )?;
    Ok(count)
}

pub fn prune_stale_nodes(module_dir: &str, profile_id: &str) -> Result<usize> {
    let conn = open_db(module_dir)?;
    let count = conn.execute(
        "DELETE FROM nodes WHERE profile_id = ?1 AND seen_in_last_scan = 0",
        params![profile_id],
    )?;
    Ok(count)
}

pub fn clear_profile(module_dir: &str, profile_id: &str) -> Result<()> {
    let mut conn = open_db(module_dir)?;
    let tx = conn.transaction()?;
    tx.execute("DELETE FROM nodes WHERE profile_id = ?1", params![profile_id])?;
    tx.execute("DELETE FROM connections WHERE profile_id = ?1", params![profile_id])?;
    tx.execute("DELETE FROM alerts WHERE profile_id = ?1", params![profile_id])?;
    tx.execute("DELETE FROM profiles WHERE id = ?1", params![profile_id])?;
    tx.commit()?;
    Ok(())
}

pub fn acknowledge_alerts(module_dir: &str, profile_id: &str) -> Result<usize> {
    let conn = open_db(module_dir)?;
    let count = conn.execute(
        "UPDATE alerts SET acknowledged = 1 WHERE profile_id = ?1 AND acknowledged = 0",
        params![profile_id],
    )?;
    Ok(count)
}

pub fn get_alerts(module_dir: &str, profile_id: &str) -> Result<Vec<SecurityAlert>> {
    let conn = open_db(module_dir)?;
    let mut stmt = conn.prepare(
        "SELECT id, profile_id, kind, ip, old_mac, new_mac, detected_at, acknowledged
         FROM alerts
         WHERE profile_id = ?1 AND acknowledged = 0
         ORDER BY detected_at DESC, id DESC
         LIMIT 50",
    )?;
    let rows = stmt.query_map(params![profile_id], |r| {
        Ok(SecurityAlert {
            id: r.get(0)?,
            profile_id: r.get(1)?,
            kind: r.get(2)?,
            ip: r.get(3)?,
            old_mac: r.get(4)?,
            new_mac: r.get(5)?,
            detected_at: r.get(6)?,
            acknowledged: r.get::<_, i64>(7)? != 0,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

pub fn get_stats_from(module_dir: &str, profile_id: &str) -> Result<Stats> {
    let conn = open_db(module_dir)?;
    get_stats_conn(&conn, profile_id)
}

fn get_stats_conn(conn: &Connection, profile_id: &str) -> Result<Stats> {
    let nodes = get_all_nodes_conn(conn, profile_id)?;
    let mut stats = Stats::default();
    for n in &nodes {
        if n.hidden {
            stats.hidden += 1;
            continue;
        }
        stats.total += 1;
        if n.seen_in_last_scan {
            stats.online += 1;
        } else {
            stats.stale += 1;
        }
        if n.is_new {
            stats.new_count += 1;
        }
        if n.is_vm() {
            stats.vms += 1;
        }
        match n.effective_device_type() {
            DeviceType::Router => stats.routers += 1,
            DeviceType::Server => stats.servers += 1,
            _ => {}
        }
    }

    stats.connections = conn.query_row(
        "SELECT COUNT(*) FROM connections WHERE profile_id = ?1",
        params![profile_id],
        |r| r.get::<_, i64>(0),
    )? as usize;

    stats.alerts = conn.query_row(
        "SELECT COUNT(*) FROM alerts WHERE profile_id = ?1 AND acknowledged = 0",
        params![profile_id],
        |r| r.get::<_, i64>(0),
    )? as usize;

    Ok(stats)
}

pub fn get_all_nodes(module_dir: &str, profile_id: &str) -> Result<Vec<Node>> {
    let conn = open_db(module_dir)?;
    get_all_nodes_conn(&conn, profile_id)
}

fn get_all_nodes_conn(conn: &Connection, profile_id: &str) -> Result<Vec<Node>> {
    let mut stmt = conn.prepare(
        "SELECT mac, ip, hostname, device_type, parent_mac,
                is_localhost, connection_type, interface_name, subnet,
                custom_name, custom_device_type, hidden, notes,
                first_seen, last_seen, seen_in_last_scan, is_new, open_ports
         FROM nodes
         WHERE profile_id = ?1",
    )?;

    let rows = stmt.query_map(params![profile_id], |row| {
        let dtype_str: String = row.get(3)?;
        let custom_dtype_str: Option<String> = row.get(10)?;
        let ports_raw: Option<String> = row.get(17)?;

        Ok(Node {
            mac: row.get(0)?,
            ip: row.get(1)?,
            hostname: row.get(2)?,
            device_type: DeviceType::from_db_str(&dtype_str),
            parent_mac: row.get(4)?,
            is_localhost: row.get::<_, i64>(5)? != 0,
            connection_type: row.get(6)?,
            interface_name: row.get(7)?,
            subnet: row.get(8)?,
            custom_name: row.get(9)?,
            custom_device_type: DeviceType::from_optional_db_str(custom_dtype_str.as_deref()),
            hidden: row.get::<_, i64>(11)? != 0,
            notes: row.get(12)?,
            first_seen: row.get(13)?,
            last_seen: row.get(14)?,
            seen_in_last_scan: row.get::<_, i64>(15)? != 0,
            is_new: row.get::<_, i64>(16)? != 0,
            open_ports: decode_ports(ports_raw.as_deref()),
        })
    })?;

    let mut nodes = Vec::new();
    for r in rows {
        nodes.push(r?);
    }
    Ok(nodes)
}

pub fn get_connections(module_dir: &str, profile_id: &str) -> Result<Vec<TcpConnection>> {
    let conn = open_db(module_dir)?;
    let mut stmt = conn.prepare(
        "SELECT local_ip, local_port, remote_ip, remote_port
         FROM connections
         WHERE profile_id = ?1",
    )?;
    let rows = stmt.query_map(params![profile_id], |row| {
        Ok(TcpConnection {
            local_ip: row.get(0)?,
            local_port: row.get::<_, i64>(1)? as u16,
            remote_ip: row.get(2)?,
            remote_port: row.get::<_, i64>(3)? as u16,
        })
    })?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(out)
}

fn encode_ports(ports: &[u16]) -> Option<String> {
    if ports.is_empty() {
        return None;
    }
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    Some(
        sorted
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
    )
}

fn decode_ports(raw: Option<&str>) -> Vec<u16> {
    let Some(s) = raw else { return Vec::new() };
    s.split(',')
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(mac: &str, ip: &str, dtype: DeviceType, is_localhost: bool) -> Node {
        Node {
            mac: mac.into(),
            ip: ip.into(),
            hostname: None,
            custom_name: None,
            device_type: dtype,
            custom_device_type: None,
            parent_mac: None,
            is_localhost,
            connection_type: is_localhost.then(|| "Wi-Fi".to_string()),
            interface_name: is_localhost.then(|| "Wi-Fi".to_string()),
            subnet: Some("192.168.1.0/24".into()),
            hidden: false,
            notes: None,
            first_seen: 0,
            last_seen: 0,
            seen_in_last_scan: true,
            is_new: false,
            open_ports: Vec::new(),
        }
    }

    #[test]
    fn migrates_legacy_five_column_schema_to_v4() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(
            "CREATE TABLE nodes (
                mac TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                hostname TEXT,
                device_type TEXT NOT NULL,
                parent_mac TEXT
            )",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO nodes (mac, ip, hostname, device_type, parent_mac)
             VALUES ('AA:BB:CC:DD:EE:01', '192.168.1.1', 'gw', 'router', NULL)",
            [],
        )
        .unwrap();

        init_db(&conn).unwrap();

        let profiles = list_profiles_conn(&conn).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, DEFAULT_PROFILE);

        let nodes = get_all_nodes_conn(&conn, DEFAULT_PROFILE).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].mac, "AA:BB:CC:DD:EE:01");
        assert!(nodes[0].seen_in_last_scan);
    }

    #[test]
    fn detects_new_hosts_mac_changes_and_infers_servers_passively() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();

        let scan1 = ScanData {
            nodes: vec![
                sample_node("D4:CA:6D:00:00:01", "192.168.1.1", DeviceType::Router, false),
                sample_node("1C:CE:51:00:00:02", "192.168.1.10", DeviceType::PC, true),
                sample_node("00:50:56:00:00:20", "192.168.1.20", DeviceType::PC, false),
            ],
            connections: vec![TcpConnection {
                local_ip: "192.168.1.10".into(),
                local_port: 54000,
                remote_ip: "192.168.1.20".into(),
                remote_port: 22,
            }],
        };
        let sum1 = upsert_scan_conn(&mut conn, &scan1, 1000).unwrap();
        assert_eq!(sum1.profile_id, "gw:D4:CA:6D:00:00:01");
        assert_eq!(sum1.new_nodes, 0, "first scan does not spam new_host alerts");

        let nodes1 = get_all_nodes_conn(&conn, &sum1.profile_id).unwrap();
        let vm_server = nodes1.iter().find(|n| n.ip == "192.168.1.20").unwrap();
        assert_eq!(vm_server.device_type, DeviceType::Server);
        assert!(vm_server.is_vm());

        let scan2 = ScanData {
            nodes: vec![
                sample_node("D4:CA:6D:00:00:01", "192.168.1.1", DeviceType::Router, false),
                sample_node("1C:CE:51:00:00:02", "192.168.1.10", DeviceType::PC, true),
                sample_node("AA:BB:CC:00:00:99", "192.168.1.20", DeviceType::PC, false),
                sample_node("B8:27:EB:00:00:30", "192.168.1.30", DeviceType::PC, false),
            ],
            connections: vec![],
        };
        let sum2 = upsert_scan_conn(&mut conn, &scan2, 2000).unwrap();
        assert_eq!(sum2.new_nodes, 2);
        assert_eq!(sum2.mac_change_alerts, 1);

        let stats = get_stats_conn(&conn, &sum2.profile_id).unwrap();
        assert_eq!(stats.stale, 1);
        assert_eq!(stats.new_count, 2);
        assert_eq!(stats.alerts, 3);
    }

    #[test]
    fn merges_airgap_snapshot_preserving_local_edits() {
        let mut conn = Connection::open_in_memory().unwrap();
        init_db(&conn).unwrap();

        let mut base = sample_node("D4:CA:6D:00:00:01", "10.0.0.1", DeviceType::Router, false);
        base.custom_name = Some("Core GW".into());
        let sum = upsert_scan_conn(
            &mut conn,
            &ScanData {
                nodes: vec![base],
                connections: vec![],
            },
            1000,
        )
        .unwrap();

        let mut remote_gw = sample_node("D4:CA:6D:00:00:01", "10.0.0.1", DeviceType::Router, false);
        remote_gw.custom_name = Some("Other Name".into());
        let remote_pc = sample_node("AA:BB:CC:11:22:33", "10.0.0.55", DeviceType::PC, true);

        let snap = Snapshot {
            version: 1,
            profile_id: sum.profile_id.clone(),
            profile_name: sum.profile_name.clone(),
            exported_at: 1500,
            nodes: vec![remote_gw, remote_pc],
            connections: vec![TcpConnection {
                local_ip: "10.0.0.55".into(),
                local_port: 50000,
                remote_ip: "10.0.0.1".into(),
                remote_port: 443,
            }],
        };
        let (n_merged, c_merged) = merge_snapshot_conn(&mut conn, &sum.profile_id, &snap, 2000).unwrap();
        assert_eq!(n_merged, 2);
        assert_eq!(c_merged, 1);

        let nodes = get_all_nodes_conn(&conn, &sum.profile_id).unwrap();
        assert_eq!(nodes.len(), 2);
        let gw = nodes.iter().find(|n| n.mac == "D4:CA:6D:00:00:01").unwrap();
        assert_eq!(gw.custom_name.as_deref(), Some("Core GW"));
        let imported = nodes.iter().find(|n| n.mac == "AA:BB:CC:11:22:33").unwrap();
        assert!(!imported.is_localhost, "imported node must not hijack localhost flag");
    }
}

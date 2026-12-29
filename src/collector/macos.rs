use std::process::Command;

use crate::model::ScanData;

pub fn run_deep_scan() -> Result<ScanData, String> {
    let arp = run("/usr/sbin/arp", &["-an"])?;
    let routes = run("/usr/sbin/netstat", &["-rn", "-f", "inet"]).unwrap_or_default();
    let tcp = run("/usr/sbin/netstat", &["-an", "-p", "tcp", "-f", "inet"]).unwrap_or_default();
    let ifcfg = run("/sbin/ifconfig", &[]).unwrap_or_default();
    let hostname = run("/bin/hostname", &["-s"])
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let gateways = super::bsd::parse_gateways(&routes);
    let mut nodes = super::bsd::parse(&arp, &gateways);
    for local in super::bsd::parse_ifconfig_locals(&ifcfg, hostname.as_deref()) {
        if let Some(existing) = nodes.iter_mut().find(|n| n.mac == local.mac) {
            existing.is_localhost = true;
            existing.connection_type = local.connection_type;
            if existing.hostname.is_none() {
                existing.hostname = local.hostname;
            }
        } else {
            nodes.push(local);
        }
    }
    let connections = super::bsd::parse_tcp_connections(&tcp);

    Ok(ScanData { nodes, connections })
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("Failed to run {program}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("{program} exited with {}: {}", output.status, stderr.trim()));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

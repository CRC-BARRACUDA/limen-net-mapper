use std::os::windows::process::CommandExt;
use std::process::Command;

use crate::model::ScanData;

const CREATE_NO_WINDOW: u32 = 0x08000000;

const SCRIPT: &str = r#"
$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$dnsMap = @{}
try {
    $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path $hostsPath) {
        foreach ($line in (Get-Content -Path $hostsPath -ErrorAction SilentlyContinue)) {
            $clean = ($line -split '#', 2)[0].Trim()
            if (-not $clean) { continue }
            $parts = $clean -split '\s+'
            if ($parts.Length -ge 2 -and $parts[0] -match '^\d+\.\d+\.\d+\.\d+$') {
                if (-not $dnsMap.ContainsKey($parts[0])) {
                    $dnsMap[$parts[0]] = $parts[1]
                }
            }
        }
    }
} catch {}

try {
    $cache = Get-DnsClientCache -ErrorAction SilentlyContinue
    foreach ($rec in $cache) {
        if ($rec.Data -and $rec.Entry -and $rec.Data -match '^\d+\.\d+\.\d+\.\d+$') {
            if ($rec.Entry -notlike '*.in-addr.arpa' -and -not $dnsMap.ContainsKey($rec.Data)) {
                $dnsMap[$rec.Data] = $rec.Entry
            }
        }
    }
} catch {}

$localName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { 'My-PC' }
try {
    $ifaces = [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.OperationalStatus -eq 'Up' -and $_.NetworkInterfaceType -ne 'Loopback' }
    foreach ($iface in $ifaces) {
        $bytes = $iface.GetPhysicalAddress().GetAddressBytes()
        if (-not $bytes -or $bytes.Length -ne 6) { continue }
        $mac = ($bytes | ForEach-Object { $_.ToString('X2') }) -join ':'

        $uaddrs = $iface.GetIPProperties().UnicastAddresses |
            Where-Object { $_.Address.AddressFamily -eq 'InterNetwork' -and $_.Address.IPAddressToString -notlike '127.*' }
        $uaddr = $uaddrs | Where-Object { $_.Address.IPAddressToString -notlike '169.254.*' } | Select-Object -First 1
        if (-not $uaddr) { $uaddr = $uaddrs | Select-Object -First 1 }
        if (-not $uaddr) { continue }

        $ip = $uaddr.Address.IPAddressToString
        $prefix = [string]$uaddr.PrefixLength
        $ifType = [string]$iface.NetworkInterfaceType
        $desc = [string]$iface.Description
        $ifName = ([string]$iface.Name).Replace('|', ' ')

        $connType = 'Ethernet'
        if ($ifType -eq 'Wireless80211' -or $desc -match 'Wi-?Fi|Wireless|WLAN|802\.11' -or $ifName -match 'Wi-?Fi|WLAN') {
            $connType = 'Wi-Fi'
        } elseif ($ifType -eq 'Tunnel' -or $desc -match 'VPN|WireGuard|OpenVPN|TAP|TUN|Tailscale|ZeroTier' -or $ifName -match 'VPN|WireGuard|Tailscale') {
            $connType = 'VPN'
        } elseif ($desc -match 'Virtual|Hyper-V|VMware|VirtualBox|vEthernet|Loopback') {
            $connType = 'Virtual'
        }

        Write-Output ('local|' + $ip + '|' + $mac + '|' + $localName + '|' + $connType + '|' + $prefix + '|' + $ifName)
    }
} catch {}

$foundNeighbors = 0
try {
    $arp = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.State -ne 'Unreachable' -and $_.State -ne 'Incomplete' }

    foreach ($entry in $arp) {
        $ip = [string]$entry.IPAddress
        if (-not $ip) { continue }
        if ($ip -match '^(?:22[4-9]|23[0-9])\.' -or $ip -eq '255.255.255.255') { continue }
        if (-not $entry.LinkLayerAddress) { continue }
        $mac = $entry.LinkLayerAddress.Replace('-', ':').ToUpper()
        $hostname = if ($dnsMap.ContainsKey($ip)) { $dnsMap[$ip] } else { '' }
        Write-Output ('node|' + $ip + '|' + $mac + '|' + $hostname)
        $foundNeighbors++
    }
} catch {}

if ($foundNeighbors -eq 0) {
    try {
        foreach ($line in (& arp -a 2>$null)) {
            if ($line -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+') {
                $ip = $Matches[1]
                $mac = $Matches[2].Replace('-', ':').ToUpper()
                if ($ip -match '^(?:22[4-9]|23[0-9])\.' -or $ip -eq '255.255.255.255') { continue }
                $hostname = if ($dnsMap.ContainsKey($ip)) { $dnsMap[$ip] } else { '' }
                Write-Output ('node|' + $ip + '|' + $mac + '|' + $hostname)
            }
        }
    } catch {}
}

$foundConns = 0
try {
    $conns = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpConnections()
    foreach ($c in $conns) {
        if ($c.State -ne 'Established') { continue }
        if ($c.LocalEndPoint.AddressFamily -ne 'InterNetwork' -or $c.RemoteEndPoint.AddressFamily -ne 'InterNetwork') { continue }
        $lip = $c.LocalEndPoint.Address.IPAddressToString
        $rip = $c.RemoteEndPoint.Address.IPAddressToString
        if ($lip -like '127.*' -or $rip -like '127.*' -or $lip -eq '0.0.0.0' -or $rip -eq '0.0.0.0') { continue }
        Write-Output ('conn|' + $lip + '|' + $c.LocalEndPoint.Port + '|' + $rip + '|' + $c.RemoteEndPoint.Port)
        $foundConns++
    }
} catch {}

if ($foundConns -eq 0) {
    try {
        $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue
        foreach ($c in $conns) {
            $lip = [string]$c.LocalAddress
            $rip = [string]$c.RemoteAddress
            if ($lip -notmatch '^\d+\.\d+\.\d+\.\d+$' -or $rip -notmatch '^\d+\.\d+\.\d+\.\d+$') { continue }
            if ($lip -like '127.*' -or $rip -like '127.*' -or $lip -eq '0.0.0.0' -or $rip -eq '0.0.0.0') { continue }
            Write-Output ('conn|' + $lip + '|' + $c.LocalPort + '|' + $rip + '|' + $c.RemotePort)
        }
    } catch {}
}

exit 0
"#;

pub fn run_deep_scan() -> Result<ScanData, String> {
    let stdout = run_powershell(&["-NoProfile", "-NonInteractive", "-Command", SCRIPT])?;
    let routes = route_print().unwrap_or_default();
    let gateways = super::windows_lines::parse_gateways(&routes);
    Ok(super::windows_lines::parse_scan(&stdout, &gateways))
}

fn run_powershell(args: &[&str]) -> Result<String, String> {
    let output = Command::new("powershell")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to start PowerShell: {e}"))?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = stderr.trim();
        let snippet: String = detail.chars().take(240).collect();
        return Err(format!(
            "PowerShell failed (exit {}): {}",
            output.status.code().unwrap_or(-1),
            if snippet.is_empty() {
                "no error output"
            } else {
                &snippet
            }
        ));
    }
    Ok(stdout)
}

fn route_print() -> Result<String, String> {
    let output = Command::new("route")
        .args(["print", "-4"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to start route: {e}"))?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

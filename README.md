# limen-net-mapper

**Passive-first network topology mapper and host inventory module for [Limen](https://github.com/CRC-BARRACUDA/Limen).**

Provides the `network.map` capability (`abi = "native"`, written in Rust) with optional integration into `report.build` for branded PDF reports.

> [!IMPORTANT]
> **Passive by default (OPSEC / Air-Gap safe).**
> A standard scan sends **zero packets** over the network — it only reads tables the OS kernel already maintains (ARP/neighbour cache, routing table, local DNS cache & `hosts`, active interfaces, and `ESTABLISHED` TCP sessions). Active probing (hostname resolution or single-host port checks) is strictly **opt-in** and gated behind explicit confirmation dialogs.

---

## Key Capabilities

- **Strictly Passive Discovery:** Maps neighbours, gateways, local machine interfaces (`Wi-Fi` / `Ethernet` / `VPN` / `Virtual`), subnets, and established TCP sessions without generating network noise.
- **Automatic Network Profiles:** Separates scans by gateway MAC or subnet (`gw:<mac>` / `net:<cidr>`) so carrying Limen across different networks never mixes hosts together.
- **Change & Anomaly Detection:** Tracks `first_seen`, `last_seen`, `Online / Stale / NEW` status, and raises alerts on new hosts, IP/MAC mismatches, and **gateway MAC changes** (potential ARP spoofing).
- **Offline Analytics (100% Air-Gap):**
  - Built-in IEEE OUI vendor lookup with randomized/locally-administered MAC detection and automatic `[VM]` tagging (`VMware`, `Hyper-V`, `QEMU/KVM`, `VirtualBox`, `Xen`, `Parallels`).
  - Built-in TCP port-to-service dictionary (`SSH`, `SMB`, `RDP`, `HTTP/S`, `PostgreSQL`, `MySQL`, etc.) and passive `Server` role inference from established sessions.
- **Native Map & Filterable Inventory:**
  - Deterministic interactive `diagram` widget with `self` highlighting, gateway hub, dashed peer-to-peer TCP links, hover cards, pan/zoom, and double-click drill-down.
  - Searchable, filterable `Inventory` table with right-click quick actions (set type, hide, open host card, open detected Web UI).
- **Host Card & Persistent Metadata Editor:** Custom display names, device type overrides, visibility toggles, and multiline analyst notes preserved across rescans.
- **Opt-In Active Tools (Explicit Confirmation Required):**
  - Multi-protocol hostname resolution: NetBIOS NBSTAT (`UDP/137`), mDNS PTR (`UDP/5353`), LLMNR PTR (`UDP/5355`), and OS Reverse DNS.
  - Targeted single-host probe of 14 common TCP ports directly from a host's card.
- **Export, Air-Gap Merge & PDF Reports:**
  - UTF-8 CSV (Excel-ready) and portable JSON snapshots via native file pickers.
  - **Air-Gap Merge:** passively scan multiple machines in isolated segments and merge their JSON snapshots into one unified topology.
  - Branded PDF reports via Limen's optional `report.build` module.

---

## Architecture & Data Flow

```mermaid
flowchart LR
    subgraph OS["OS Kernel Tables (Passive · 0 Packets)"]
        WIN["Windows\nPowerShell + .NET IP Helper\nGet-NetNeighbor / arp -a\nGet-DnsClientCache + hosts\nroute print -4"]
        LIN["Linux\n/proc/net/arp\n/proc/net/route\n/proc/net/tcp\n/sys/class/net + /etc/hosts"]
        MAC["macOS / BSD\n/usr/sbin/arp -an\n/usr/sbin/netstat -rn\nnetstat -an -p tcp\n/sbin/ifconfig"]
    end

    subgraph CORE["net-mapper Core"]
        PARSE["Cross-Platform Parsers\nwindows_lines.rs · bsd.rs\n(tested on all OSes)"]
        ENRICH["Offline Enrichment\nOUI Vendor · VM Tag\nPort -> Service · Subnets\nServer Role Inference"]
        DIFF["Profile & Diff Engine\nGateway Profiles\nOnline/Stale/NEW\nARP / MAC Alerts"]
    end

    DB[("SQLite\ntopology.db (v4)")]

    subgraph UI["Limen Native UI & Outputs"]
        MAP["Network Map\n(ui::diagram)"]
        INV["Host Inventory\n(ui::table + row_menu)"]
        CARD["Host Card & Editor\n(notes · type · ports)"]
        EXP["CSV / JSON Export\n& Air-Gap Merge"]
        PDF["Branded PDF Report\n(optional report.build)"]
    end

    WIN --> PARSE
    LIN --> ENRICH
    MAC --> PARSE
    PARSE --> ENRICH --> DIFF --> DB
    DB --> MAP
    DB --> INV
    DB --> CARD
    DB --> EXP
    EXP -.->|Merge JSON| DB
    DB --> PDF
```

---

## Passive vs. Opt-In Active Modes

```mermaid
flowchart TD
    START(["User opens Network Topology"]) --> PASSIVE["Passive Scan (Default)\nReads OS kernel tables only\n0 packets transmitted"]
    PASSIVE --> DB["Save to Profile in topology.db\nDetect NEW hosts & MAC changes"]

    DB --> ACTIVE_BTN{"User clicks\nActive Name Scan?"}
    ACTIVE_BTN -->|Confirmed| ACTIVE_RES["Parallel Hostname Resolution\n1. NetBIOS NBSTAT (UDP/137)\n2. mDNS PTR (UDP/5353)\n3. LLMNR PTR (UDP/5355)\n4. OS Reverse DNS"]
    ACTIVE_RES --> DB

    DB --> HOST_OPEN["Open Single Host Card"]
    HOST_OPEN --> PROBE_BTN{"User clicks\nProbe Top Ports (14)?"}
    PROBE_BTN -->|Confirmed| PROBE["Targeted TCP Connect Probe\nSingle IP · 350ms timeout\n22, 53, 80, 135, 139, 443, 445,\n3306, 3389, 5432, 5900, 8080, 8443, 9100"]
    PROBE --> DB
```

---

## Per-Platform Data Sources

| Platform | Neighbours & Local Interfaces | Routes & Established TCP | Subprocesses Spawned |
|---|---|---|---|
| **Linux** | `/proc/net/arp`, `/etc/hosts`, `/sys/class/net/*`, `/proc/net/fib_trie` | `/proc/net/route`, `/proc/net/tcp` | **None** (pure file reads) |
| **macOS / BSD** | `/usr/sbin/arp -an`, `/sbin/ifconfig`, `/bin/hostname -s` | `/usr/sbin/netstat -rn -f inet`, `/usr/sbin/netstat -an -p tcp -f inet` | System tools by absolute path |
| **Windows** | `.NET NetworkInterface`, `Get-NetNeighbor` (`arp -a` fallback), `Get-DnsClientCache`, `hosts` | `route print -4`, `.NET IPGlobalProperties` (`Get-NetTCPConnection` fallback) | `powershell.exe` (`CREATE_NO_WINDOW`), `route.exe` |

Invalid, incomplete, loopback (`127.0.0.0/8`), multicast (`224.0.0.0/4`, `01:00:5E:*`), zero (`00:00:00:00:00:00`), and broadcast (`FF:FF:FF:FF:FF:FF`, `255.255.255.255`) entries are automatically filtered out.

---

## Local Storage Schema (`topology.db`)

All state is stored locally in `topology.db` alongside the module (bundled SQLite via `rusqlite`, automatic in-place migrations from older schemas).

```mermaid
erDiagram
    profiles ||--o{ nodes : contains
    profiles ||--o{ connections : tracks
    profiles ||--o{ alerts : records

    profiles {
        TEXT id PK "gw:<mac> or net:<cidr>"
        TEXT name
        INTEGER last_scan
    }

    nodes {
        TEXT profile_id PK
        TEXT mac PK
        TEXT ip
        TEXT hostname
        TEXT device_type
        TEXT custom_name
        TEXT custom_device_type
        INTEGER is_localhost
        TEXT connection_type
        TEXT interface_name
        TEXT subnet
        INTEGER hidden
        TEXT notes
        INTEGER first_seen
        INTEGER last_seen
        INTEGER seen_in_last_scan
        INTEGER is_new
        TEXT open_ports
    }

    connections {
        TEXT profile_id PK
        TEXT local_ip PK
        INTEGER local_port PK
        TEXT remote_ip PK
        INTEGER remote_port PK
    }

    alerts {
        INTEGER id PK
        TEXT profile_id
        TEXT kind "gateway_mac_change | ip_mac_change | new_host"
        TEXT ip
        TEXT old_mac
        TEXT new_mac
        INTEGER detected_at
        INTEGER acknowledged
    }
```

---

## Permissions & Security Model

Declared in [`limen.toml`](limen.toml):

| Permission | Value | Why It Is Requested |
|---|---|---|
| `subprocess` | `true` | Needed on Windows (`powershell`, `route`) and macOS (`/usr/sbin/arp`, `netstat`, `ifconfig`). Linux spawns nothing. |
| `network` | `["local-subnet"]` | Used **exclusively** for user-confirmed Active Name Resolution and Single-Host Port Probe. Never used by passive scans. |
| `filesystem` | `["<user-selected>"]` | Used **exclusively** for user-picked CSV/JSON export (`host.save_file`) and Air-Gap JSON import (`host.pick_file`). |
| `elevate` | *Not requested* | All kernel neighbour, route, interface, and TCP tables are readable by an unprivileged user on all three platforms. |

Optional capability integration:
- `report.build >= 0.1` — when installed, enables the **Make Report** button for branded PDF generation.

---

## RPC Methods (`network.map`)

| Method | Description |
|---|---|
| `ui` | Main dashboard: profile switcher, network stats, active alerts, and toolbar |
| `scan` / `scan_poll` | Background passive scan with auto-polling modal |
| `active_scan` / `active_scan_poll` | Confirmed background active hostname resolution (NetBIOS / mDNS / LLMNR / rDNS) |
| `probe_ports` / `probe_ports_poll` | Confirmed background 14-port TCP check on a single host |
| `topology` | Deterministic interactive network diagram (`ui::diagram`) |
| `inventory` | Searchable & filterable host table with right-click context menu |
| `host` / `host_update` | Host detail card, active TCP sessions, and persistent metadata editor |
| `switch_profile` | Switch active network profile |
| `quick_type` / `quick_hide` / `open_web` | Quick context-menu actions from inventory / host card |
| `hidden_list` / `unhide_all` | Inspect and restore hidden hosts |
| `prune_stale` / `clear_profile` / `ack_alerts` | Profile maintenance and alert acknowledgement |
| `export_csv` / `export_json` / `import_json` | Offline export and air-gap snapshot merging |
| `make_report` | Generates a report spec and delegates rendering to `report.build` |

---

## Project Structure

```text
net-mapper/
├── limen.toml                 # Module manifest, capabilities & permissions
├── Cargo.toml                 # Standalone Rust cdylib + rlib crate
├── locales/
│   ├── en.toml                # English UI catalog
│   └── uk.toml                # Ukrainian UI catalog + localized module card
├── scripts/
│   └── package.sh             # Release build + sha256 asset packager
└── src/
    ├── lib.rs                 # Module entry point & catalog loader
    ├── handler.rs             # RPC router & async worker job management
    ├── view.rs                # Native Limen UI views (dashboard, map, inventory, host card)
    ├── model.rs               # Domain types, timestamps, CIDR subnet helpers
    ├── db.rs                  # Bundled SQLite storage, v4 migrations, diff & alert engine
    ├── oui.rs                 # Offline IEEE OUI database & VM vendor detection
    ├── services.rs            # Offline TCP port -> service map & server heuristics
    ├── export.rs              # CSV/JSON export, air-gap snapshot parser & report.build spec
    └── collector/
        ├── mod.rs             # Platform collector dispatch
        ├── windows.rs         # Windows PowerShell + .NET IP Helper passive collector
        ├── windows_lines.rs   # Windows output parser (compiled & tested on all OSes)
        ├── linux.rs           # Linux zero-subprocess /proc & /sys collector
        ├── macos.rs           # macOS /usr/sbin/arp + netstat + ifconfig collector
        ├── bsd.rs             # BSD/macOS output parsers (compiled & tested on all OSes)
        └── active.rs          # Opt-in NetBIOS, mDNS, LLMNR, rDNS & single-host port probe
```

---

## Building & Testing

Text parsers (`windows_lines.rs`, `bsd.rs`), protocol codecs (`active.rs`), OUI lookup (`oui.rs`), SQLite migrations/diffing (`db.rs`), exports (`export.rs`), and views (`view.rs`) are all unit-tested on every OS without sending any network packets.

### Linux / macOS

```sh
cargo test
cargo build --release          # produces target/release/libnet_mapper.{so,dylib}
scripts/package.sh             # refreshes local loadable + builds dist/ bundle with .sha256
```

### Windows (MSVC Build Tools)

Run from a **Developer Command Prompt / Developer PowerShell for VS** (or after calling `vcvars64.bat`):

```powershell
cargo test
cargo build --release
Copy-Item -Force target\release\net_mapper.dll .\net_mapper.dll
```

### Building Against a Local Limen SDK Checkout

```sh
cargo build --release --config \
  "patch.\"https://github.com/CRC-BARRACUDA/Limen.git\".limen-sdk-rust.path=\"$LIMEN_SDK_PATH\""
```

### Verifying with `limen-cli`

```powershell
limen-cli modules
limen-cli permissions
limen-cli --allow-untrusted run network.map ui
```

---

## Licence

GPL-3.0-or-later. See [LICENSE](LICENSE).

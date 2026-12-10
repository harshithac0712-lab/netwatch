# NetWatch — Phase 2 (inventory + authorized discovery)

## Purpose of this file

Project documentation, not Java source. It records the Phase 2 additions and
their limits. All implementation remains in `src/netwatch/Server.java` and
`src/netwatch/Client.java`; no new Java source files were added.

## Device inventory

### What the client now reports over TCP

The registration protocol carries seven UTF-8 lines:

1. device name
2. hostname (from `InetAddress.getLocalHost()`, with COMPUTERNAME/HOSTNAME fallback)
3. operating system name and version
4. OS architecture
5. available processor count
6. MAC address, read only from an active, non-loopback, non-virtual adapter
   that has a real IPv4 address; otherwise `Unavailable`
7. device type — `Computer` or `Mobile device`, classified from the OS name

Java cannot reliably detect laptop/desktop/server chassis type, so no chassis
claim is made. Unavailable values are shown as `Unavailable`, never invented.

Older five-line clients still register successfully; their extra fields are
shown as `Unknown`.

### Inventory UI

New **DEVICE INVENTORY** tab with:

- ID, device, hostname, IP, MAC, type, OS, architecture, CPU cores, status,
  full last-heartbeat timestamp, health, packet loss and jitter;
- live text search across all inventory fields;
- status filter (All / ONLINE / OFFLINE);
- device-type filter;
- sorting by clicking a column header;
- `REFRESH` and `VIEW DETAILS` buttons.

The Overview tab keeps its original compact device table.

## Authorized local network discovery

New **NETWORK DISCOVERY** tab.

A scan cannot start until the checkbox **"I am authorized to scan this local
network"** is selected. This is deliberate: only scan networks you own or are
explicitly permitted to test.

What it does:

- enumerates active, non-virtual network interfaces;
- derives IPv4 subnets from each interface's prefix length;
- skips subnets larger than /24 and reports them in the summary;
- reads the default gateway with Windows `ipconfig` (empty on other OSes);
- reads the local ARP cache with Windows `arp -a` (empty on other OSes);
- checks ICMP reachability with `InetAddress.isReachable(600 ms)`;
- probes TCP ports 22, 80, 443, 445 and 5000 with a 220 ms connect timeout;
- resolves hostnames where possible, otherwise shows `Not resolved`;
- marks rows matching registered clients as
  `Registered client #id (name)`;
- marks gateways found by `ipconfig` as `Gateway`;
- labels other relationships as `Same local subnet (inferred)`.

A device is listed only when there is an actual observation: ICMP reply, open
TCP port, gateway evidence or an ARP-cache entry. A host with no reply is not
listed and is never declared offline — ICMP and ports are often filtered.

Discovery runs in a `SwingWorker` with a 12-thread probe pool, progress bar and
Cancel button. No network operation runs on the Swing Event Dispatch Thread.

## Phase 2 verification

- Final `javac` build including `module-info.java`: exit code 0.
- Two clients registered with real hostname, Windows 11 10.0, amd64, 8 cores,
  device type `Computer` and a real hardware MAC address.
- UDP heartbeat ACK/RTT/jitter behaviour from Phase 1 still works.
- Reflection probe of discovery helpers on this Windows machine found:
  - 3 local IPv4 subnets (`192.168.56.0/24`, `172.23.32.0/20`,
    `192.168.31.0/24`); the /20 is excluded from automatic scanning;
  - gateway `192.168.31.1` from `ipconfig`;
  - 4 usable ARP entries after multicast/broadcast filtering.

A full network sweep was **not** launched during development because that
requires your explicit authorization for the target networks. Select the
checkbox in the UI to run it on a network you control.

## Still planned for later phases

Topology map, connectivity/DNS/port/HTTP/gateway diagnostic modules, bandwidth
measurement, fault detection, root-cause engine, Network Doctor, alerts,
incidents, historical analytics, CSV/PDF reports and MySQL persistence.

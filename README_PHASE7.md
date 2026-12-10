# NetWatch Phase 7 - Desktop Diagnostics Client and Report Upload

Phase 7 turns NetWatch into a complete JDK 21 Swing desktop application:

- **`Client.java`** is now a desktop diagnostics client with real checks, a
  rule-based analysis, local report files and TCP report upload.
- **`Server.java`** keeps its existing monitoring, discovery, fault, incident,
  diagnostics and optional MySQL features, but its navigation is reduced to
  five sections: **Overview, Diagnostics, Devices, Reports, Settings**.
- Uploaded client reports are validated, SHA-256 checked, stored on the
  engineer computer and shown in the dashboard with CSV/PDF export.

## 1. Build

JDK 21 and the MySQL Connector/J jar in `lib/` are used by the existing module.

```powershell
$src = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\src'
$lib = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\lib\mysql-connector-j-8.4.0.jar'
$out = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\bin'

javac --module-path $lib -d $out `
  "$src\module-info.java" "$src\netwatch\Server.java" "$src\netwatch\Client.java"
```

Eclipse can also build the project normally. The project remains compatible
with Windows and JDK 21.

## 2. Run the server

```powershell
$lib = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\lib\mysql-connector-j-8.4.0.jar'
$out = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\bin'
$mp  = "$lib;$out"

java --module-path $mp -m NetWatch/netwatch.Server
```

Optional listener and report settings:

```powershell
java --module-path $mp -m NetWatch/netwatch.Server `
  --tcp-port=5000 --udp-port=5001 `
  --report-inbox=C:\NetWatchReports\inbox
```

These can also be set with `NETWATCH_TCP_PORT`, `NETWATCH_UDP_PORT`,
`NETWATCH_REPORT_INBOX`, or `netwatch-db.properties` (`tcp.port`, `udp.port`,
`report.inbox`). If TCP and UDP are set to the same value, the server falls
back to 5000/5001 and logs a warning.

Database settings are still optional. Uploaded client reports are always
stored as local `.nwreport` files; MySQL is used only for the existing server
snapshots (devices, faults, incidents, diagnostics, bandwidth, session reports).
No database password is hardcoded.

## 3. Run the client

Normal desktop mode:

```powershell
java --module-path $mp -m NetWatch/netwatch.Client `
  --host=192.168.1.20 --tcp-port=5000 --udp-port=5001 `
  --name=OFFICE-PC-01
```

The client registers automatically, starts a UDP heartbeat in the background,
and shows connection state, device ID, diagnostics and recent reports.

One-shot headless test (useful for CI or a quick connectivity check):

```powershell
java --module-path $mp -m NetWatch/netwatch.Client `
  --host=127.0.0.1 --tcp-port=5000 --udp-port=5001 `
  --name=TEST-CLIENT --diagnose
```

The original console mode is available with `--cli`.

Useful options:

| Option | Meaning |
|---|---|
| `--host=...` | Server address (default 127.0.0.1) |
| `--tcp-port=...` | Server TCP port (default 5000) |
| `--udp-port=...` | Server UDP port (default 5001) |
| `--name=...` | Device name shown in the server inventory |
| `--note=...` | Operator note included in the report |
| `--report-dir=...` | Local report folder (default `%USERPROFILE%\NetWatch\client-reports`) |
| `--simulate-loss` | Optional explicit simulation flag; never enabled by default |
| `--diagnose` | Run diagnostics once and exit |
| `--cli` | Original console registration/heartbeat mode |

## 4. What the client measures

The client runs real checks and does not invent values:

1. Local interfaces, local IPv4 address and assumed subnet.
2. Default gateway from the OS routing table.
3. Gateway reachability by TCP/ICMP probe.
4. Server reachability (TCP, with ICMP only as a fallback).
5. Server TCP port connectivity.
6. Internet reachability using real public DNS/TCP targets.
7. DNS resolution and returned addresses.
8. Latency, packet loss and jitter using real TCP connect samples to the server.
9. HTTPS website availability.
10. Best-effort `tracert` on Windows when available.

Every test row contains name, **PASS / FAIL / WARNING / NOT AVAILABLE**,
result, response time and an explanation. A failed ICMP reply alone is not
treated as offline because many networks filter ICMP.

## 5. Rule-based analysis

Each finding distinguishes confirmed evidence from a possible explanation:

- severity and confidence
- basis (`CONFIRMED EVIDENCE`, `NO FAILING EVIDENCE`, ...)
- problem and evidence
- possible cause
- recommended action
- affected device/destination

Examples include server TCP service unreachable, DNS failure, internet failure,
gateway working while upstream/internet fails, high packet loss and high jitter.
These are rule-based possibilities, not automatic proof of a cause.

## 6. Report upload protocol

1. Client computes a report ID and SHA-256 over the UTF-8 report body.
2. Client sends: `REPORT|<id>|<sha256>|<byte-length>`.
3. Server validates the ID, digest format, maximum size (1 MB) and duplicate ID.
4. Server replies `SEND`; client streams the body.
5. Server verifies the digest and required fields, stores the report and replies
   `OK|<id>|stored` or an `ERROR|...` reason.

The server rejects duplicate IDs, oversized reports, malformed IDs, bad SHA-256
values and incomplete bodies. Reports are written atomically to the report
inbox. Loading the inbox at startup also restores history after a restart.

## 7. Persistence and export

- Uploaded client reports: local `.nwreport` files in the server's report inbox.
- Server session/device/fault/incident/diagnostic snapshots: still optional
  MySQL, as in Phase 6.
- Server UI: **Reports -> Client reports** shows the report list, preview,
  comparison with the previous report from the same device, recurring-problem
  summary, and CSV/PDF export.
- Client UI: local report history and saved text reports.

Default local locations:

```text
Server inbox: %USERPROFILE%\NetWatch\reports
Client files: %USERPROFILE%\NetWatch\client-reports
```

## 8. Verification performed

- Compiled with `javac 21.0.13.1`; final build produced 78 class files with no
  compilation errors.
- Server started on custom ports 5500/5501 and loaded stored reports after a
  restart.
- Client `--diagnose` registered a device, completed all real checks and
  uploaded a report successfully (`OK|...|stored`).
- Duplicate report ID was rejected with `ERROR|duplicate-report`.
- Invalid SHA-256 was rejected with `ERROR|invalid-sha256`.
- Desktop client started, auto-connected, registered and received UDP
  heartbeat ACKs against the running server.

## 9. Limitations

- Latency/loss/jitter are measured with real TCP connect attempts so they work
  when ICMP is filtered; they are not the same as raw ICMP statistics.
- Traceroute is best effort and currently automatic on Windows.
- DNS uses the operating system resolver; the report records that it did so.
- Uploaded client reports are local to the engineer server by design. MySQL
  persistence remains optional for the pre-existing server monitoring data.
- The report folder must be writable by the server process.

## 10. Five-section server navigation

| Section | Contains |
|---|---|
| Overview | Health cards, live chart, recent devices, recent client reports, activity log |
| Diagnostics | Client problems, Network Doctor, faults/incidents/root cause, advanced network tools |
| Devices | Inventory, discovery, server availability, live analytics |
| Reports | Uploaded client reports and the original session report/export screen |
| Settings | Configuration and optional database persistence |

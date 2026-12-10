# NetWatch — Phase 4 (topology, bandwidth, faults, root cause)

## Purpose of this file

Project documentation, not Java source. Phase 4 keeps the implementation inside
`src/netwatch/Server.java` and `src/netwatch/Client.java`. No new Java source
files were added. The registration protocol, TCP port 5000 and UDP port 5001 are
unchanged; `Client.java` only gained one optional test mode.

## What was added

### New tabs

The tab bar now has 14 tabs. The four new ones are:

9. **Network Topology**
10. **Bandwidth**
11. **Fault Detection**
12. **Root Cause**

### 1. Network topology

The graph and its table are built only from observations:

- **Server node** — this process listening on TCP 5000 / UDP 5001.
- **Gateway node** — read from Windows `ipconfig` by the gateway detector.
- **Client node** — a registered device, with IP, online state and health score.
- **Discovered node** — a neighbour found by authorized Phase 2 discovery.

A **solid purple link** is observed directly (TCP registration + UDP heartbeat).
A **dashed amber link** is inferred (default route from `ipconfig`, or a
discovery neighbour relation). The table classifies every link as `Observed` or
`Inferred`, so an inferred edge is never presented as a proven physical cable.

The topology refreshes every 5 seconds and when **REFRESH TOPOLOGY** is clicked.
Gateway detection runs once at startup in a background thread. Authorized
discovery observations are included when present; a device that is both a
registered client and a discovered neighbour is drawn once.

### 2. Bandwidth measurement (real, opt-in)

Start a client with `--bandwidth=1` (1 MB) or `--bandwidth=2` (2 MB). The client:

1. sends `BWSTART|token|totalBytes|payloadBytes` from a temporary UDP socket;
2. waits for the server's `BWREADY|token` reply;
3. sends numbered `BWDATA|token|sequence|payload` packets;
4. sends `BWEND|token` and prints the server-measured summary.

The **server** counts delivered bytes, packets, duration, loss and throughput. The
client prints the same numbers plus its own send time, so the two sides can be
compared. Nothing is invented: if packets are dropped, loss is reported.

Safety limits:

- payload 1024 bytes per packet, maximum 2 MB per test;
- sequence numbers are de-duplicated;
- a 200 ms grace period collects in-flight packets after `BWEND`;
- a session expires after 30 seconds;
- the test never runs unless a client explicitly asks for it.

Each result is also written to the shared diagnostic history as `BANDWIDTH`. A
measured loss above 10% creates a `MEDIUM` fault.

### 3. Fault detection

A background scan runs every 5 seconds. Faults are created only from a real
observation, updated while the condition persists, and marked `RESOLVED`
automatically when the condition clears.

| Source | Condition | Severity |
|---|---|---|
| Heartbeat | no heartbeat for 7 s | `CRITICAL` |
| Heartbeat | packet loss > 20% | `HIGH` |
| Heartbeat | jitter > 100 ms (when loss is not already flagged) | `MEDIUM` |
| Heartbeat | health score < 50 | `HIGH` |
| Port monitor | `CLOSED` | `HIGH` |
| Port monitor | `FILTERED` or `DNS FAIL` | `MEDIUM` |
| Website monitor | unavailable, 1–2 failures | `HIGH` |
| Website monitor | unavailable, 3+ consecutive failures | `CRITICAL` |
| Gateway monitor | `UNREACHABLE` | `CRITICAL` |
| Connectivity / DNS | failed diagnostic status | `HIGH` or `MEDIUM` |
| Bandwidth | measured loss > 10% | `MEDIUM` |

Each fault stores a stable key, first/last seen time, severity, source, target,
symptom, evidence, status and resolved time. Buttons:

- **SCAN NOW** — run the rules immediately;
- **ACKNOWLEDGE** — mark the selected active fault as acknowledged (it stays
  acknowledged until it resolves);
- **CLEAR RESOLVED** — remove resolved rows only.

Restarting a client with the same MAC address and name reuses its old device ID.
This keeps the inventory clean and lets the offline fault resolve on reconnect
instead of leaving a stale duplicate device behind.

### 4. Root cause analysis

RCA is rule-based and advisory. Every row shows the related fault, a likely
cause, a confidence level, the evidence and recommended checks. The word
"likely" is deliberate: the tool never claims proof.

| Evidence | Likely cause | Confidence |
|---|---|---|
| Device offline and gateway unreachable | gateway or local path failure | `HIGH` |
| Two or more registered devices offline | shared switch / AP / uplink issue | `MEDIUM` |
| Only one device offline | client process or host-specific problem | `MEDIUM` |
| Device has both loss and jitter faults | congestion or wireless interference | `HIGH` |
| Port closed while host is reachable | service not listening | `MEDIUM` |
| Port filtered while host is reachable | firewall or ACL filtering | `HIGH` |
| Website down and DNS failed | name resolution failure | `HIGH` |
| Website down and gateway unreachable | local gateway or link failure | `HIGH` |
| Website down, DNS OK, gateway OK | remote service or path beyond gateway | `MEDIUM` |
| Gateway itself unreachable | local gateway or link failure | `HIGH` |
| Measured bandwidth loss > 10% | lossy or congested measured path | `MEDIUM` |

Gateway evidence appears only after **Gateway Monitor** has actually run, so an
unchecked gateway is reported as `not checked` rather than assumed healthy.

## Run in Eclipse (Windows)

1. Open `C:\Users\DELL\eclipse-workspace\java\NetWatch` as an existing project.
2. Press `F5` to refresh, then **Project → Clean…** and **Build Project**.
3. Confirm JDK 21 and that the Problems view has no errors.
4. Run `src/netwatch/Server.java` as a Java Application.
5. Run one or more `netwatch.Client` configurations as before, for example:
   - `--name=Laptop-1`
   - `--name=Laptop-2 --host=127.0.0.1`
6. To measure bandwidth, run a client once with `--name=BW-Laptop --bandwidth=1`.
   After the test it continues normal heartbeat monitoring.
7. Open the new tabs:
   - **Network Topology** — wait for the client to register; click
     **REFRESH TOPOLOGY** after changing the network.
   - **Bandwidth** — read the result row and summary after the test.
   - **Fault Detection** — stop a client and wait ~10 seconds; the offline fault
     appears. Start the client again to see it resolve.
   - **Root Cause** — click **ANALYZE FAULTS** after faults exist.
8. In **Gateway Monitor**, click **DETECT GATEWAY** then **START MONITOR** if you
   want gateway evidence included in RCA.

Closing the server window stops the sockets, timers, fault scanner, gateway
monitor and executors.

## Command line (Windows)

```bat
cd C:\Users\DELL\eclipse-workspace\java\NetWatch
javac -d out "src\module-info.java" "src\netwatch\Server.java" "src\netwatch\Client.java"

REM Terminal 1 - server GUI
java --module-path out -m NetWatch/netwatch.Server

REM Terminal 2 - normal client
java --module-path out -m NetWatch/netwatch.Client --name=Laptop-1

REM Terminal 3 - one real 1 MB throughput test, then heartbeats
java --module-path out -m NetWatch/netwatch.Client --name=BW-Laptop --bandwidth=1
```

The packet-loss simulator remains optional and testing-only:
`--simulate-loss --drop-every=5`. Real monitoring works without it.

## Phase 4 verification performed

Final compile including `module-info.java`: exit code 0, no warnings shown.
Source check: one `package`, one public class per file, braces balanced
(`Server.java` 4322 lines, `Client.java` 466 lines).

GUI check: title `NETWATCH  |  Network Operations Center`; 14 tabs, including
Network Topology, Bandwidth, Fault Detection and Root Cause. No stderr output.

| Test | Observed result |
|---|---|
| Topology with one client online | 3 nodes, 2 links: server, gateway `192.168.31.1`, client |
| Observed link | `server → dev:1`, TCP registration + UDP heartbeat, inferred=false |
| Inferred link | `server → gw:192.168.31.1`, default route from ipconfig, inferred=true |
| 1 MB bandwidth test | sent 1048576 bytes in 1024 packets, delivered 1048576 bytes in 1024 packets, 0.00% loss, 54.09 Mbps, 155.09 ms server receive (loopback) |
| Faults while client online | 0 |
| Client stopped | `DEVICE OFFLINE`, then `FAULT DETECTED` `CRITICAL` "Device not responding" with heartbeat evidence |
| RCA after stop | "Client process stopped or host-specific problem", confidence `MEDIUM`, gateway reported as not checked |
| Client restarted | `DEVICE RECONNECTED` with the same ID 1 (same MAC + name) |
| Fault after reconnect | `FAULT RESOLVED` automatically |
| Topology after stop | client node became `CLIENT-OFFLINE`; link classification changed to inferred |

Loopback throughput measures the local UDP path and CPU handling, not internet
speed. On a real LAN the number will be limited by the link, Wi-Fi and firewall.

## Files and backups

- `src/netwatch/Server.java` — all Phase 1–4 server code.
- `src/netwatch/Client.java` — registration, heartbeat monitoring and the
  optional `--bandwidth` test.
- `backup/phase4-2026-12-07/Server.java.before-phase4` — pre-Phase-4 source.
- `backup/phase4-2026-12-07/Client.java.before-phase4`
- `backup/phase4-2026-12-07/module-info.java.before-phase4`
- `backup/phase4-2026-12-07/Server.java.phase4-final` — completed source.
- `backup/phase4-2026-12-07/Client.java.phase4-final`

## Still planned for later phases

Network Doctor, incident management, historical reports, CSV/PDF export and
MySQL persistence. Phase 5 has not been started.

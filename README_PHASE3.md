# NetWatch — Phase 3 (diagnostics)

## Purpose of this file

Project documentation, not Java source. Phase 3 keeps the implementation inside
`src/netwatch/Server.java` and `src/netwatch/Client.java`. No new Java source
files were added. `Client.java` did not need to change for this phase.

## What was added

### New tabs

The tab bar now contains:

1. Overview
2. Device Inventory
3. Network Discovery
4. **Connectivity**
5. **DNS Analyzer**
6. **Port Monitor**
7. **Website Monitor**
8. **Gateway Monitor**
9. Live Analytics
10. Server Availability

### 1. Connectivity diagnostics

Enter a hostname or IP address and click **TEST CONNECTION**.

The check really:

- resolves the target;
- sends an ICMP reachability check with a 1-second timeout;
- if ICMP is blocked, tries TCP ports 22, 80, 443, 445 and 5000;
- reports `REACHABLE`, `FILTERED`, `DNS FAIL`, `ERROR` or `UNREACHABLE`;
- records the elapsed response time, a plain-language detail and a suggestion.

A blocked ping is **not** called offline. A TCP answer is accepted as real
evidence that the host is reachable.

### 2. DNS analyzer

Choose **Resolve addresses** for a domain or **Reverse lookup (IP)** for an
address. The module uses `InetAddress.getAllByName` / `getHostName`, measures
the elapsed time and shows every returned address. It reports `NO PTR` when no
reverse name exists; it never invents a hostname.

### 3. Port monitor

Enter a host and port, tick **Authorized target**, then:

- **CHECK PORT** — one real TCP connect with a 1.5-second timeout;
- **+ WATCH** — check every 10 seconds in the background;
- **REMOVE** — cancel a watched port;
- **CHECK ALL** — force an immediate check of every watched port.

Results are `OPEN`, `CLOSED`, `FILTERED` (timeout) or `DNS FAIL`. The table shows
response time and last-check time. Only test hosts you are permitted to scan.

`127.0.0.1:5001` correctly shows `CLOSED` to this TCP test because port 5001 is
a **UDP** heartbeat listener. TCP registration uses port 5000 and shows `OPEN`.

### 4. Website and API monitor

Enter a full `http://` or `https://` URL, tick **Authorized target**, then use
`GET` or `HEAD`. The module opens a real `HttpURLConnection` with a 3-second
connect/read timeout, follows redirects and shows:

- availability (`AVAILABLE`, `HTTP ERROR` or `UNREACHABLE`);
- actual HTTP status code and message;
- measured response time;
- consecutive failure count for watched URLs;
- an alert in the activity log after 3 consecutive failures.

Watched websites are also checked every 10 seconds and can be removed.

### 5. Gateway monitor

- **DETECT GATEWAY** reads the Windows default gateway with `ipconfig`.
- **CHECK GATEWAY** performs ICMP reachability with a TCP fallback.
- **START MONITOR / STOP MONITOR** repeats the check every 10 seconds.

The table shows status, RTT, change from the previous RTT and last-check time.
Gateway evidence is also used by Phase 2 discovery.

### Shared diagnostic history

The lower half of the **Connectivity** tab stores up to 400 results from all
five diagnostic modules in this session. Every row contains time, module,
target, status, response time, detail and suggestion. It is in-memory only;
MySQL persistence is planned for a later phase.

All network work runs in `SwingWorker` or a scheduled executor, never on the
Swing Event Dispatch Thread. Closing the window cancels gateway monitoring,
shuts down both executors and stops the sockets/timers.

## Run in Eclipse (Windows)

1. Open `C:\Users\DELL\eclipse-workspace\java\NetWatch` as an existing project.
2. Refresh the project (`F5`) so Eclipse sees the changed `Server.java`.
3. Confirm JDK 21 and that the Problems view has no errors.
4. Run `src/netwatch/Server.java` as a Java Application.
5. Try each new tab:
   - Connectivity: keep `127.0.0.1`, click **TEST CONNECTION**.
   - DNS Analyzer: keep `localhost`, click **RESOLVE**.
   - Port Monitor: tick **Authorized target**, click **CHECK PORT** for
     `127.0.0.1:5000`; then try `127.0.0.1:5001` to see the UDP/TCP difference.
   - Website Monitor: tick **Authorized target**, choose `HEAD`, click
     **CHECK NOW** (internet access needed for `https://example.com`).
   - Gateway Monitor: click **DETECT GATEWAY**, then **CHECK GATEWAY**.
6. Start one or more `netwatch.Client` configurations as before. Client
   heartbeats, inventory and analytics still work.
7. Check the **shared diagnostic history** at the bottom of the Connectivity
   tab to see results from all modules together.

Only scan or monitor targets you own or are explicitly authorized to test.

## Phase 3 verification performed

Final compile including `module-info.java`: exit code 0, no deprecation notes.

The GUI opened with title `NETWATCH  |  Network Operations Center` and no
stderr errors. Real diagnostic results were:

| Module | Target | Result |
|---|---|---|
| Connectivity | `127.0.0.1` | `REACHABLE`, ICMP reply in ~29 ms |
| DNS | `localhost` | `OK`, 2 addresses in ~59 ms |
| Port | `127.0.0.1:5000` | `OPEN`, TCP accepted in ~64 ms |
| Port | `127.0.0.1:5001` | `CLOSED`, expected because it is UDP-only |
| Web | `https://example.com` (HEAD) | `AVAILABLE`, HTTP 200 OK in ~2.2 s |
| Gateway | `192.168.31.1` | `REACHABLE`, ICMP reply in ~11 ms |

The shared history recorded 6 rows. Source structure check: one `package`
declaration and one public class per Java file, braces balanced.

## Still planned for later phases

Topology map, bandwidth measurement, fault detection, root-cause analysis,
Network Doctor, incident management, historical reports, CSV/PDF export and
MySQL persistence.

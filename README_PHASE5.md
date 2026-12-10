# NetWatch — Phase 5

Phase 5 adds three operator modules on top of the Phase 4 monitoring platform:

1. **Network Doctor** — a guided, evidence-based local health check.
2. **Incidents** — grouped fault tracking with open / acknowledged / resolved lifecycle.
3. **Session Reports** — a readable report plus CSV and PDF export.

The application still uses exactly two source files, `src/netwatch/Server.java` and
`src/netwatch/Client.java`, with one `package` and one public class per file.
MySQL persistence is **not** part of this phase; all Phase 5 data lives in memory
for the current server session.

---

## 1. What you will see

The dashboard now has **17 tabs**:

| # | Tab | Purpose |
|---|-----|---------|
| 0 | Overview | Live counters and activity log |
| 1 | Device Inventory | Registered clients |
| 2 | Network Discovery | Authorized neighbour discovery |
| 3 | Connectivity | TCP / ICMP reachability tests |
| 4 | DNS Analyzer | Forward and reverse lookups |
| 5 | Port Monitor | Repeated TCP port checks |
| 6 | Website Monitor | HTTP/HTTPS checks |
| 7 | Gateway Monitor | Default-gateway reachability |
| 8 | Network Topology | Observed and inferred links |
| 9 | Bandwidth | Real client UDP throughput test |
| 10 | Fault Detection | Active fault lifecycle and evidence |
| 11 | Root Cause | Advisory rule-based analysis |
| 12 | **Network Doctor** | One-click guided health check |
| 13 | **Incidents** | Faults grouped by target |
| 14 | **Reports** | Session report and CSV/PDF export |
| 15 | Live Analytics | Per-device charts and statistics |
| 16 | Server Availability | Listener uptime and health |

---

## 2. Network Doctor

Click **RUN FULL DIAGNOSIS**. The checks run in the background so the window stays
responsive, and only observations from this run are used:

| Check | What it actually does |
|-------|-----------------------|
| TCP registration listener | Opens a real TCP connection to `127.0.0.1:5000` |
| UDP heartbeat listener | Confirms the UDP socket is bound and open |
| Default gateway | Reads the real gateway with `ipconfig`, then tests it |
| Resolve local hostname | Resolves `localhost` through the system resolver |
| Registered devices | Counts online and offline clients |
| Fault engine | Counts active, acknowledged, critical and high faults |
| Measured bandwidth | Reports the last real `--bandwidth` test, if any |
| Incident queue | Counts incidents that are not resolved |

The verdict is **HEALTHY**, **DEGRADED** or **CRITICAL**:

- **CRITICAL** — at least one hard failure (listener down, gateway unreachable,
  DNS failure, critical fault).
- **DEGRADED** — only warnings (for example an offline device or open incident).
- **HEALTHY** — no failures and no warnings.

There is no packet-loss simulation and no external scanning in this module.
The doctor only checks the local machine, the local gateway and the clients that
are already registered.

**Note on the TCP check:** the doctor opens and immediately closes a TCP
connection without sending a registration. The server now recognises this as an
*empty registration probe* and ignores it instead of logging a false
`REJECTED REGISTRATION`. Real clients that send a blank name are still rejected.

---

## 3. Incidents

Incidents are created automatically by the existing 5-second fault scan
(`scanForFaults()` now calls `syncIncidents()`).

- One incident groups **all active faults that share the same target**
  (for example all faults for one device or one monitored port).
- New faults update the incident's severity, fault count, last-seen time and
  combined evidence.
- When every fault for that target clears, the incident moves to **RESOLVED**
  on its own.
- Severity is the worst severity among the grouped faults
  (`CRITICAL` > `HIGH` > `MEDIUM` > `LOW`).

Controls:

- **ACKNOWLEDGE** — marks the selected incident as acknowledged without
  changing the underlying faults.
- **CLOSE SELECTED** — closes the incident manually. While the same target still
  has active faults, a new incident is **not** recreated until those faults
  clear, so an operator can silence a known issue.
- **CLEAR RESOLVED** — removes resolved rows from the table only. The incident
  history limit is 300 entries.

Incident IDs look like `INC-0001`.

---

## 4. Reports

The Reports tab always builds the report from current in-memory evidence:

- Session start and generation time
- Listener ports and privacy note
- Device inventory summary and up to 25 devices
- Fault counts and up to 12 active/acknowledged faults
- Incident counts and up to 12 incidents
- Diagnostic record count and the 10 most recent failures
- The last 10 bandwidth tests
- Gateway check results
- Topology node/link totals (observed vs inferred)
- Recommended next steps derived from the current state

The report refreshes when you click **REFRESH REPORT** and whenever you switch
to the Reports tab.

### CSV export

**EXPORT CSV** writes a flat, spreadsheet-friendly file with a UTF-8 BOM (so
Excel shows non-ASCII characters correctly) and this header:

```
record_type,time,category,source_or_target,status,detail
```

Rows are emitted for `DIAGNOSTIC`, `FAULT`, `INCIDENT`, `BANDWIDTH` and
`DEVICE` records. Every field is quoted and internal quotes are doubled, so
commas and quotes in evidence text are safe.

### PDF export

**EXPORT PDF** writes a small, valid text-only PDF with Helvetica text,
paginated at 52 lines per page. No external library is used; the writer builds
the PDF objects and cross-reference table directly. Non-ASCII characters are
replaced with `?` and long lines are shortened so the page stays readable.

Both exports ask for a file location with a standard Save dialog and confirm
before overwriting an existing file.

---

## 5. Files changed

| File | Change |
|------|--------|
| `src/netwatch/Server.java` | Phase 5 panels, doctor engine, incident engine, report/CSV/PDF writer, empty-probe handling |
| `src/netwatch/Client.java` | No Phase 5 changes; still compatible with the registration protocol |
| `src/module-info.java` | No change (`requires java.desktop;`) |

New nested types inside `Server.java`:

- `Incident` — grouped fault record
- `DoctorCheck` — one doctor observation
- `DoctorStatusRenderer` — status colouring for doctor rows
- `SimplePdf` — minimal PDF writer

New state:

- `MAX_INCIDENTS = 300`
- `SESSION_START`
- incident maps/sets and counter
- `doctorModel`, `incidentModel`, `reportPreview` and summary labels

---

## 6. Verification (Windows, JDK 21)

Compile:

```
javac -Xlint:deprecation -d out "src\module-info.java" "src\netwatch\Server.java" "src\netwatch\Client.java"
```

Module launch check:

```
java --module-path out -m NetWatch/netwatch.Server
```

Results from the final run:

- Compile exit code `0`; module launch works.
- Dashboard title `NETWATCH  |  Network Operations Center` with **17 tabs**.
- Network Doctor produced **8 checks** (TCP listener, UDP listener, gateway,
  local DNS, devices, faults, bandwidth, incidents) and a state-appropriate
  verdict.
- The TCP probe was logged as `Ignored empty registration probe` instead of a
  false rejection.
- Stopping the client produced `FAULT DETECTED … CRITICAL`, then
  `INCIDENT OPENED • INC-0001` with status `OPEN`.
- **ACKNOWLEDGE** changed the incident to `ACKNOWLEDGED`.
- **CLOSE SELECTED** changed it to `RESOLVED`; a later scan did not reopen it
  while the fault was still active.
- Restarting the client produced `FAULT RESOLVED`, and the incident stayed
  `RESOLVED`.
- CSV export: UTF-8 BOM present, header correct, and `DEVICE`, `FAULT`,
  `INCIDENT`, `DIAGNOSTIC` rows present.
- PDF export: `%PDF-1.4` header, valid `xref` offsets for every object,
  `startxref` and `%%EOF` present, page objects present.
- No unexpected exceptions or stderr output; sockets released on shutdown.

---

## 7. Run in Eclipse

1. Right-click the project **NetWatch** → **Refresh** (F5).
2. **Project → Clean…** → select **NetWatch** → **Clean**.
3. **Run → Run Configurations… → Java Application → New**.
   - Name: `NetWatch Server`
   - Main class: `netwatch.Server`
   - Project: `NetWatch`
   - VM arguments (JDK 21 module path, adjust the `out` folder if Eclipse uses
     `bin`): none are required for the default launch.
4. **Run**. The dashboard opens. Confirm there are 17 tabs.
5. Start one or more clients:

   ```
   java --module-path out -m NetWatch/netwatch.Client --name=PC-1
   ```

   Optional real throughput test:

   ```
   java --module-path out -m NetWatch/netwatch.Client --name=PC-1 --bandwidth=1
   ```

6. Close the client window or press Ctrl+C to stop it. After about 7 seconds the
   server marks it offline, creates a fault and opens an incident.
7. Open **Network Doctor** → **RUN FULL DIAGNOSIS**.
8. Open **Incidents** and try **ACKNOWLEDGE**, **CLOSE SELECTED** and
   **CLEAR RESOLVED**.
9. Open **Reports** → **REFRESH REPORT**, then **EXPORT CSV** and **EXPORT PDF**.

> `--simulate-loss` remains an optional testing flag. Normal monitoring needs no
> simulation.

---

## 8. Troubleshooting

- **Doctor says gateway `NOT FOUND`** — the machine has no default gateway
  (Wi-Fi disconnected or static misconfiguration). Check `ipconfig`.
- **Doctor says gateway `UNREACHABLE`** — the gateway may block ICMP and the
  tested TCP ports. Confirm from another tool before changing firewall rules.
- **TCP listener `CLOSED`** — port 5000 is in use or the server is shutting down.
- **Incident keeps resolving and reopening** — the underlying fault is flapping.
  Check the client process and network stability; use the Fault Detection
  evidence and Root Cause tab.
- **CSV shows strange characters in Excel** — keep the file as UTF-8; the BOM is
  written so Excel detects it. Do not re-save as ANSI.
- **PDF text shows `?`** — the minimal writer supports ASCII only by design.

---

## 9. Limitations

- All Phase 5 data is session-scoped and in memory; restarting the server clears
  incidents and reports.
- Reports show a capped preview (25 devices, 12 faults, 12 incidents, 10
  diagnostic failures, 10 bandwidth tests) to stay readable; the CSV contains
  all tracked rows.
- The doctor checks only local listeners, the local gateway, local DNS and
  already-registered clients. It does not scan the internet or other subnets.
- Root Cause and Network Doctor remain advisory: verify evidence before changing
  network configuration.

MySQL persistence, historical reports across restarts and scheduled report
delivery are deferred to Phase 6.

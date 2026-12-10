# NetWatch Phase 6 — Optional MySQL Persistence

Phase 6 adds optional MySQL storage on top of the existing in-memory monitor.
NetWatch still runs with **no database and no configuration**. When a MySQL URL
is supplied, the server also stores the session, devices, faults, incidents,
diagnostics, bandwidth tests and reports, and the **Database** tab shows past
sessions after a restart.

Everything from Phases 1–5 is unchanged: TCP 5000 registration, UDP 5001
heartbeats, discovery, diagnostics, topology, bandwidth, fault detection, root
cause analysis, Network Doctor, incidents and CSV/PDF reports all still work.

---

## 1. What is new

| Area | Phase 6 behaviour |
|---|---|
| Storage | Optional MySQL 8.x database, created automatically when possible |
| Session | Every server run gets a session row; it is closed with a final report on exit |
| Devices | Upserted every 10 s with online state, health, loss, jitter, metadata |
| Faults / incidents | Upserted every 10 s, including resolved timestamps |
| Diagnostics | Every Connectivity/DNS/Port/Website/Gateway/Doctor result is inserted |
| Bandwidth | Every bandwidth test result is inserted |
| Reports | Stored in `netwatch_reports`; latest text also kept on the session row |
| Database tab | 18th tab: connection status, past sessions, stored report viewer |
| Header | Small DB status indicator (`DB OFF`, `DB ONLINE`, `DB ERROR`, …) |
| Scheduled snapshots | Optional DB + CSV + PDF snapshot every N minutes (default 30, `0` disables) |
| Resilience | No database → in-memory mode; DB outage → retry every 30 s without blocking the UI |

Runs are still fully usable offline: if MySQL is down or misconfigured, the
dashboard keeps working and the state is shown as `ERROR`/`OFF`.

---

## 2. Configuration

Precedence (highest first):

1. Command-line arguments
2. Environment variables
3. `netwatch-db.properties` in the working directory
4. Built-in defaults

| Setting | CLI argument | Environment variable | Properties key | Default |
|---|---|---|---|---|
| JDBC URL | `--db-url=jdbc:mysql://127.0.0.1:3306/netwatch` | `NETWATCH_DB_URL` | `db.url` | empty → disabled |
| User | `--db-user=netwatch` | `NETWATCH_DB_USER` | `db.user` | `root` |
| Password | `--db-password=secret` | `NETWATCH_DB_PASSWORD` | `db.password` | empty |
| Report folder | `--report-dir=C:\NetWatchReports` | `NETWATCH_REPORT_DIR` | `report.dir` | empty |
| Snapshot interval | `--report-interval-minutes=30` | `NETWATCH_REPORT_INTERVAL` | `report.interval.minutes` | `30` |

Notes:

- Only `jdbc:mysql://...` URLs are accepted. Other URLs are ignored with a console message.
- `--report-interval-minutes=0` disables scheduled snapshots; manual snapshots still work.
- `--report-dir` alone enables scheduled CSV/PDF snapshots; MySQL is not required.
- The URL is normalised with `connectTimeout=4000`, `socketTimeout=15000`,
  `allowPublicKeyRetrieval=true` and `serverTimezone=LOCAL`.
- If the database does not exist yet (MySQL error 1049) and the database name is
  a simple identifier (`A–Z`, `a–z`, `0–9`, `_`), NetWatch creates it with
  `CREATE DATABASE IF NOT EXISTS`.
- Command-line passwords can be visible in the process list. Prefer the
  properties file or environment variable on shared machines.

A ready-to-copy template is in `netwatch-db.properties.example`.

---

## 3. MySQL setup

### Option A — use an existing MySQL server (recommended for normal use)

Run once as a MySQL administrator:

```sql
CREATE DATABASE netwatch CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'netwatch'@'localhost' IDENTIFIED BY 'change-me';
GRANT ALL PRIVILEGES ON netwatch.* TO 'netwatch'@'localhost';
FLUSH PRIVILEGES;
```

Then start NetWatch with:

```text
--db-url=jdbc:mysql://127.0.0.1:3306/netwatch?useSSL=false
--db-user=netwatch
--db-password=change-me
```

The application creates its own tables on first connection, so only the
database and user are needed.

### Option B — quick isolated test instance on port 3307

Shortcut for Windows PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "tools\start-test-mysql.ps1"
# later
powershell -NoProfile -ExecutionPolicy Bypass -File "tools\stop-test-mysql.ps1"
# stop and delete its data for a clean start
powershell -NoProfile -ExecutionPolicy Bypass -File "tools\stop-test-mysql.ps1" -Reset
```

The scripts use `%LOCALAPPDATA%\NetWatch\mysql-test`, port 3307, user `root`
and an empty password. They never touch MySQL80 on port 3306.

The long-hand equivalent, if you prefer to run the commands yourself, is below.
This leaves an existing MySQL 8.0 service untouched. Use a normal PowerShell;
elevation is only needed if your MySQL installation restricts access.

```powershell
$mysqld = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqld.exe"
$base   = "C:\Program Files\MySQL\MySQL Server 8.0"
$data   = "$env:TEMP\netwatch-mysql-data"

New-Item -ItemType Directory -Force -Path $data | Out-Null
& $mysqld --no-defaults --initialize-insecure --basedir="$base" --datadir="$data"

$p = Start-Process -FilePath $mysqld -ArgumentList @(
  "--no-defaults",
  "--basedir=`"$base`"",
  "--datadir=`"$data`"",
  "--port=3307",
  "--bind-address=127.0.0.1",
  "--mysqlx=0",
  "--skip-log-bin",
  "--console"
) -WindowStyle Hidden -PassThru

Write-Output "mysqld PID $($p.Id), root has an empty password on port 3307"
```

Keep the paths quoted exactly as shown. Without quotes, `C:\Program Files\...`
is split and the server fails to start. Stop it later with:

```powershell
& "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqladmin.exe" -h 127.0.0.1 -P 3307 -u root --skip-password shutdown
```

> The temporary instance uses an **empty root password** and must only be used
> for local testing (never exposed on the network). The real MySQL80 service was
> not modified during Phase 6 verification.

---

## 4. Building and running

### Compile (module mode)

```powershell
javac -Xlint:deprecation -d out "src\module-info.java" "src\netwatch\Server.java" "src\netwatch\Client.java"
```

### Run without a database (default, in-memory)

```powershell
java --module-path out -m NetWatch/netwatch.Server
```

### Run with MySQL — module mode

The Connector/J jar is an automatic module named `mysql.connector.j`, so it
must be added explicitly:

```powershell
java --module-path "out;lib\mysql-connector-j-8.4.0.jar" --add-modules mysql.connector.j `
     -m NetWatch/netwatch.Server `
     --db-url=jdbc:mysql://127.0.0.1:3307/netwatch?useSSL=false `
     --db-user=root `
     --db-password= `
     --report-interval-minutes=1 `
     --report-dir=C:\NetWatchReports
```

If the driver is missing from the runtime module path, the app starts normally
and shows `DRIVER MISSING` in the Database tab instead of crashing.

### Run with MySQL — classpath mode (simplest)

`Server.java` has no module dependency of its own, so it can be compiled and
run without `module-info`:

```powershell
javac -d out-cp "src\netwatch\Server.java" "src\netwatch\Client.java"
java -cp "out-cp;lib\mysql-connector-j-8.4.0.jar" netwatch.Server `
     --db-url=jdbc:mysql://127.0.0.1:3306/netwatch?useSSL=false `
     --db-user=netwatch `
     --db-password=change-me
```

### Eclipse (Windows)

**Server — module project (as shipped)**

1. `Project ▸ Properties ▸ Java Build Path ▸ Libraries ▸ Modulepath ▸ Add External JARs…`
   and select `lib\mysql-connector-j-8.4.0.jar`.
2. `Run ▸ Run Configurations… ▸ Java Application ▸ NetWatch Server`.
3. **Arguments ▸ VM arguments**:

   ```text
   --add-modules mysql.connector.j
   ```

4. **Arguments ▸ Program arguments**:

   ```text
   --db-url=jdbc:mysql://127.0.0.1:3306/netwatch?useSSL=false --db-user=netwatch --db-password=change-me --report-interval-minutes=30 --report-dir=C:\NetWatchReports
   ```

5. Run. Without the VM argument, the UI still opens and reports
   `DRIVER MISSING`; the rest of NetWatch is unaffected.

**Server — classpath launch (alternative)**

Create a second Java Application configuration with the same main class, put
the jar under **Classpath** instead of **Modulepath**, use the same Program
arguments, and leave VM arguments empty.

**Client** — unchanged. Program arguments, for example:

```text
--name=Laptop-1 --host=127.0.0.1
```

If the database is enabled on the server, client behaviour is identical; the
client never talks to MySQL.

---

## 5. Database tab

Open the **DATABASE** tab (between Reports and Live Analytics).

- **Status card** — `OFF`, `CONNECTING`, `ONLINE`, `ERROR` or `DRIVER MISSING`,
  plus server version, database, session number, latency, URL, user, snapshot
  interval and report folder.
- **TEST CONNECTION** — opens a connection, records latency, refreshes history.
- **SAVE SNAPSHOT** — writes a report row and, if `--report-dir` is set, a CSV
  and PDF file. Works in memory-only mode for the file part.
- **REFRESH HISTORY** — lists up to 25 newest sessions.
- **VIEW SELECTED REPORT** — shows the newest stored report for the selected
  session (or the shutdown report text stored on the session).
- Selecting a history row also loads its report.
- When persistence is disabled, the panel explains how to enable it instead of
  showing fake data.

The header also shows `● DB ONLINE` / `● DB OFF` / `● DB ERROR` as a compact
indicator.

---

## 6. Stored schema

All tables are created automatically. Every child table uses
`ON DELETE CASCADE` from `netwatch_sessions`.

| Table | Contents |
|---|---|
| `netwatch_sessions` | One row per server run: start/end, host, ports, version, counts, latest report |
| `netwatch_devices` | One row per device per session: metadata, online, health, loss, jitter, last heartbeat |
| `netwatch_faults` | One row per fault key per session: severity, symptoms, evidence, first/last/resolved |
| `netwatch_incidents` | One row per incident per session: status, timestamps, active fault count, summary |
| `netwatch_diagnostics` | Every diagnostic result: category, target, status, detail, suggestion, response time |
| `netwatch_bandwidth` | Every bandwidth result: client, IP, Mbps, loss, bytes, packets, duration |
| `netwatch_reports` | Report snapshots: generated time, trigger (`MANUAL`, `SCHEDULED`, `SHUTDOWN`), full text |

Useful queries:

```sql
SELECT id, started_at, ended_at, device_count, fault_count, incident_count
FROM netwatch_sessions ORDER BY id DESC;

SELECT severity, target, status, first_seen, resolved_at
FROM netwatch_faults WHERE session_id = 1 ORDER BY first_seen DESC;

SELECT category, target, status, response_ms, checked_at
FROM netwatch_diagnostics WHERE session_id = 1 ORDER BY id DESC LIMIT 20;

SELECT trigger_name, generated_at, CHAR_LENGTH(report_text) AS chars
FROM netwatch_reports WHERE session_id = 1 ORDER BY id DESC;
```

NetWatch does not delete old sessions automatically. To remove everything:

```sql
DROP DATABASE netwatch;
CREATE DATABASE netwatch CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
```

To remove only old sessions (children cascade):

```sql
DELETE FROM netwatch_sessions WHERE started_at < NOW() - INTERVAL 30 DAY;
```

---

## 7. Scheduled snapshots and report delivery

- Scheduled snapshots run when the database is online **or** a report folder is
  configured. With MySQL disabled or offline, only the CSV/PDF files are
  written; the database part is skipped automatically.
- `report.interval.minutes` / `--report-interval-minutes` sets the cadence
  (default 30, maximum 1440, `0` disables).
- The first automatic snapshot runs after one interval, not at startup.
- Each snapshot:
  - inserts a `netwatch_reports` row for the current session,
  - updates the session counts and latest report text,
  - writes `netwatch-report-<yyyyMMdd-HHmmss-SSS>.csv` and `.pdf` into the
    report folder when configured.
- CSV keeps the Phase 5 format: UTF-8 BOM, header
  `record_type,time,category,source_or_target,status,detail`.
- PDF keeps the Phase 5 paginated layout and valid xref/trailer.
- On window close the session is finalised and a `SHUTDOWN` report is stored.

For “delivery”, point `--report-dir` at a cloud-synced or network folder
(OneDrive, Google Drive, a shared drive), or schedule a separate file copy.
No email credentials are handled by NetWatch.

---

## 8. Verification performed

Tested on Windows with Temurin JDK 21.0.13 and an isolated MySQL 8.0.46 on
127.0.0.1:3307 (empty root password). MySQL80 on port 3306 was not changed.

| Check | Result |
|---|---|
| Compile, module + classpath modes | exit 0, no errors |
| Dashboard tabs | 18, Database tab present |
| Connection | `ONLINE`, MySQL 8.0.46, database `netwatch`, latency recorded |
| Auto-create database | dropped `netwatch`, next start recreated it and stored session #1 |
| Device persistence | client registered, device row `online=1`, health and loss stored |
| Fault + incident | forced client stop → `DEVICE|1|OFFLINE` fault and `INC-0001` incident stored |
| Diagnostics | Doctor run stored PORT/DNS/GATEWAY rows with timestamps |
| Bandwidth | `--bandwidth=1` client stored 53.2 Mbps, 0% loss, 1024 packets |
| Scheduled snapshot | interval 1 min → `SCHEDULED` report row + CSV + PDF without manual action |
| File-only snapshots | no MySQL, `--report-dir` + 1 min → CSV + PDF written, `DB OFF` |
| CSV | UTF-8 BOM `EF BB BF`, correct header |
| PDF | `%PDF-1.4` header, `%%EOF` trailer, valid sizes |
| History tab | listed sessions newest-first with counts and report totals |
| Stored report viewer | loaded 46-line “NETWATCH SESSION REPORT” for the selected session |
| Shutdown | `ended_at`, counts and `SHUTDOWN` report written |
| Restart | second server run created session #2 and appeared in history |
| Disabled mode | `DB OFF`, in-memory operation, setup help shown |
| Wrong password | `DB ERROR SQL 1045`, retry scheduled, UI fully usable |
| Driver missing | graceful `DRIVER MISSING`, no crash |
| Module mode with driver | works with `--add-modules mysql.connector.j` |
| Leftover listeners | none on TCP 5000 / UDP 5001 after tests |

The temporary MySQL 3307 instance used for automated verification was removed.
A separate test instance can be started at any time with
`tools\start-test-mysql.ps1`. The `lib\mysql-connector-j-8.4.0.jar` file remains
in the project for future runs.

---

## 9. Troubleshooting

| Symptom | Meaning / fix |
|---|---|
| `DB OFF` | No URL configured. Add `--db-url=...` or `netwatch-db.properties`. |
| `DRIVER MISSING` | Connector/J not on the runtime path. Add `lib\mysql-connector-j-8.4.0.jar`; in module mode also add `--add-modules mysql.connector.j`. |
| `SQL 1045: Access denied` | Wrong user or password. Verify the user can log in with the MySQL client. |
| `SQL 1049: Unknown database` persists | The user lacks `CREATE` privilege; create the database manually (Section 3). |
| `SQL 1044: Access denied for database` | User lacks rights on `netwatch.*`; grant them. |
| `Communications link failure` | MySQL is not running/reachable, or the port/firewall is wrong. |
| `Public Key Retrieval is not allowed` | Already handled by `allowPublicKeyRetrieval=true`; a custom URL property overrides it. |
| Wrong times in MySQL | The URL uses `serverTimezone=LOCAL`. Set an explicit zone in the URL if the server is remote. |
| History empty | Writes begin after a successful connection; check the status card and console log. |

---

## 10. Rollback

The pre-Phase-6 sources are preserved in:

```text
backup\phase6-2026-12-07\Server.java.before-phase6
backup\phase6-2026-12-07\Client.java.before-phase6
backup\phase6-2026-12-07\module-info.java.before-phase6
backup\phase6-2026-12-07\README_PHASE5.md.before-phase6
```

Final Phase 6 sources are saved alongside them as `*.phase6-final`.
To roll back, copy the `.before-phase6` files over `src\...` (and remove
`requires java.sql;` if you use the old `module-info.java`). No client changes
were made in Phase 6.

---

## 11. Quick Eclipse test checklist

Use the isolated MySQL instance so MySQL80 credentials are never needed.

**Before Eclipse**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "tools\start-test-mysql.ps1"
```

Expected: `MySQL test instance ready` on `127.0.0.1:3307`.

**Server run configuration**

1. `Project ▸ Properties ▸ Java Build Path ▸ Libraries ▸ Modulepath ▸ Add External JARs…`
   → `lib\mysql-connector-j-8.4.0.jar`.
2. `Run ▸ Run Configurations… ▸ Java Application ▸ NetWatch Server`
   (create one with main class `netwatch.Server` if missing).
3. **VM arguments**: `--add-modules mysql.connector.j`
4. **Program arguments**, all on one line:

   ```text
   --db-url=jdbc:mysql://127.0.0.1:3307/netwatch?useSSL=false --db-user=root --db-password= --report-interval-minutes=1 --report-dir=C:\NetWatchReports
   ```

5. Run. Console shows `DATABASE CONNECTED • MySQL 8.0.x • netwatch • session #1`.
6. Open **DATABASE**: state `ONLINE`; header shows `DB ONLINE`.

**Client run configuration**

Program arguments:

```text
--name=Laptop-Test --host=127.0.0.1
```

Do **not** change the client classpath/modulepath.

**Test sequence**

| Step | Action | Expected |
|---|---|---|
| 1 | Start the client | Overview shows Laptop-Test online; Database tab shows a device after the next 10 s snapshot |
| 2 | Wait 1 minute | `REPORT SNAPSHOT • SCHEDULED` in the activity log; CSV + PDF in `C:\NetWatchReports`; report row in the Database tab |
| 3 | Stop the client, wait ~15 s | Fault Detection shows `Device not responding`; Incidents shows an open incident; database stores fault + incident |
| 4 | Open Network Doctor, click Run | Diagnostics stored; Database tab history report count increases |
| 5 | Run a second client with `--name=Bandwidth-Test --host=127.0.0.1 --bandwidth=1` | Bandwidth tab shows the result; `netwatch_bandwidth` row exists |
| 6 | Database ▸ **SAVE SNAPSHOT** | Dialog lists the written CSV/PDF paths |
| 7 | Close the server window | Console: `DATABASE SESSION CLOSED`; `ended_at` and `SHUTDOWN` report written |
| 8 | Start the server again with the same arguments | Database ▸ **REFRESH HISTORY** lists 2 sessions; select session #1 to view its stored report |
| 9 | Stop MySQL, click **TEST CONNECTION** | `DB ERROR`; dashboard still fully usable; retry every 30 s |

**SQL checks** (second PowerShell window)

```powershell
$mysql = "C:\Program Files\MySQL\MySQL Server 8.0\bin\mysql.exe"
& $mysql -h 127.0.0.1 -P 3307 -u root --skip-password netwatch -e @"
SELECT id, started_at, ended_at, device_count, fault_count, incident_count FROM netwatch_sessions;
SELECT device_id, name, online, health FROM netwatch_devices;
SELECT fault_key, severity, status FROM netwatch_faults;
SELECT incident_id, status, active_faults FROM netwatch_incidents;
SELECT COUNT(*) AS diagnostics FROM netwatch_diagnostics;
SELECT COUNT(*) AS bandwidth_tests FROM netwatch_bandwidth;
SELECT trigger_name, generated_at, CHAR_LENGTH(report_text) AS chars FROM netwatch_reports;
"@
```

**After testing**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File "tools\stop-test-mysql.ps1"
```

Use `-Reset` instead of plain stop to delete the test data and start clean next
time. Removing `C:\NetWatchReports` is optional.


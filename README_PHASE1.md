# NetWatch — Phase 1 (repaired baseline)

## Purpose of this file

This is project documentation, not Java source. It records what was repaired in
Phase 1, how to run and test the application from Eclipse on Windows, and which
features are still planned for later phases. No simulated data is used during
normal monitoring.

## What was wrong

`src/netwatch/Server.java` contained duplicated fragments from earlier edits:

- three `public class Server` declarations;
- two `package netwatch;` declarations;
- duplicated imports and fields;
- unbalanced braces (141 opening, 139 closing).

`javac` failed with `illegal start of type` at the second `package` declaration.

`src/netwatch/Client.java` sent only a device name over TCP, while the server's
registration reader expected five lines (name, hostname, OS, architecture,
processor count). Device metadata therefore could not be collected correctly.

The client also had packet-loss simulation permanently enabled.

## What was changed in Phase 1

### `src/netwatch/Server.java`

- Restored the clean light-lavender implementation from `Downloads\Server3.java`,
  which already had the 13-column inventory table, charts, packet-loss/RTT/jitter
  calculations and server-availability monitor.
- Kept exactly one `package` declaration and one `public class Server`.
- Corrected TCP registration:
  - UTF-8 line protocol with a 5-second socket read timeout;
  - validates and sanitises all five client fields;
  - rejects a missing device name with an `ERROR|...` reply;
  - caps field length and processor count.
- Hardened UDP heartbeat handling:
  - UTF-8 decoding, packet-size limit and malformed-packet checks;
  - positive ID/sequence validation;
  - sequence-counter reset support so a restarted client is not charged for
    fake packet loss.
- Added graceful shutdown (window close and JVM shutdown hook) that stops
  sockets, timers and the scheduled executor.
- Added table sorting by clicking a column header.
- Reduced full-window repainting to repainting only the animated header mark.

### `src/netwatch/Client.java`

- Now sends real device metadata during TCP registration:
  device name, hostname (with environment fallback), OS name and version,
  OS architecture and available processor count.
- Preserved UDP heartbeats every two seconds, ACK reception, socket timeout,
  RTT measurement, jitter calculation and packet-loss statistics.
- Packet-loss simulation is now opt-in: `--simulate-loss` with optional
  `--drop-every=N`. Default mode is real monitoring with no artificial drops.
- Added re-registration after five consecutive unanswered heartbeats.
- Added `--help`, `--name=`, `--host=` and the original positional arguments.

## Original files backed up

`backup/phase0-2026-12-07/` contains the original `Server.java`, `Client.java`
and `module-info.java` before any edits.

## Run in Eclipse (Windows)

1. Open Eclipse.
2. `File > Import > General > Existing Projects into Workspace > Select root
   directory` and choose `C:\Users\DELL\eclipse-workspace\java\NetWatch`.
3. Confirm the project uses JDK 21 (`Project > Properties > Java Build Path >
   Libraries > JavaSE-21`).
4. Wait for Eclipse to rebuild; there should be no errors in `Problems`.
5. Right-click `src/netwatch/Server.java > Run As > Java Application`.
   The NetWatch Operations Center window opens and ports 5000/TCP and
   5001/UDP are bound.
6. Right-click `src/netwatch/Client.java > Run As > Run Configurations...`.
   Create a Java Application configuration for `netwatch.Client`. In the
   `Arguments` tab, Program arguments can be:
   - `Laptop-1` — original style, local server;
   - `Laptop-2 127.0.0.1` — name plus explicit server;
   - `--name=Laptop-3 --host=127.0.0.1 --simulate-loss --drop-every=5`
     — optional loss test only.
7. Run several client configurations at the same time to verify multiple
   clients. The Overview table shows their real metadata, status, packet loss,
   jitter, health score and last heartbeat.

If a port is already in use, close the older NetWatch server first. Windows may
ask for firewall permission on first run; allow it only for networks you
control.

## Command-line verification (PowerShell)

```powershell
cd "C:\Users\DELL\eclipse-workspace\java\NetWatch"
javac -d "$env:TEMP\netwatch-verify" src\netwatch\Server.java src\netwatch\Client.java
java -cp "$env:TEMP\netwatch-verify" netwatch.Server
# In two other terminals:
java -cp "$env:TEMP\netwatch-verify" netwatch.Client Laptop-1
java -cp "$env:TEMP\netwatch-verify" netwatch.Client Laptop-2
```

## Phase 1 verification performed

- Two clients registered with IDs 1 and 2 and real OS/hostname/CPU metadata.
- Both clients received UDP ACKs with measured RTT and jitter.
- Normal mode reported 0% artificial packet loss.
- The optional simulation produced sequence gaps and a single high-loss alert.
- Stopping clients produced one offline event and one alert per device after
  the 7-second heartbeat timeout.
- The Swing window opened with title `NETWATCH  |  Network Operations Center`.
- Final `javac` build with `module-info.java` succeeded with exit code 0.

## Deliberately not in Phase 1

The following are later phases and are not claimed as implemented yet:
local network discovery, topology map, DNS/port/HTTP/gateway diagnostics,
bandwidth measurement, root-cause engine, Network Doctor, incident management,
CSV/PDF reports and MySQL persistence. Existing tabs are Overview, Live
Analytics and Server Availability only.

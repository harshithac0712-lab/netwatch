# NetWatch Phase 9 - Premium UI, Motion and Reliability Polish

Phase 9 builds on the Phase 8 investigation engine without changing the
architecture: JDK 21 Swing, `Client.java` and `Server.java`, optional MySQL, and
no JavaScript, React, Node, Python or other application framework. Existing TCP
registration, UDP heartbeat, diagnostics, report upload/SHA-256, CLI modes,
bandwidth test and report storage are preserved.

A pre-change backup is in
`backup\phase9-2026-12-09-215112\` (`Client.java`, `Server.java`,
`README_PHASE8.md`). That folder is read-only history.

## 1. Bugs fixed

| Reported problem | Fix |
|---|---|
| Header said "Connected" while Overview said "Disconnected" and Device ID was "-" | One `setConnectionState` path now drives the header chip, sidebar footer, Overview metric cards and Devices identity from the same state and `deviceId` |
| Upload progress stayed at 100 % forever | A one-shot `progressResetTimer` clears the bar and restores "Ready." after diagnostics, upload and investigation completion |
| Sidebar clipped / items cut off | Sidebar is a `BorderLayout` with a scrollable nav column, fixed footer and a 248 px preferred width; it cannot truncate the seven sections |
| UI froze during work | All network work remains on background threads; only short UI updates run on the EDT. Status pulses, stage chips and progress reset use Swing timers |
| Navigation, status and progress were inconsistent | Active nav pill, header title/subtitle, connection state and progress are updated from the same methods on every page change and lifecycle event |
| Investigation Results page only showed raw text | The page now renders the same rich cards as the Issue page (summary, details, interfaces, protocol-stage comparison, failure point, findings, causes, recommendations) plus Save / Upload / Export / New actions and an expandable raw report |
| `traceBox` existed but was never usable | A bounded real traceroute stage (`tracert -d -h 8 -w 800`) is now offered as "Include traceroute sample"; it is supplementary OS evidence and cannot downgrade an otherwise healthy verdict |
| New issue categories were missing | `DNS failure` and `Intermittent connectivity` were added to the category list, keyword interpreter, auto-detect order and planner |

## 2. Interface and motion

- Branded startup splash with fade-in/out and a short progress shimmer.
- Sidebar buttons with animated hover/active pills and a purple active rail.
- Buttons with animated hover, press and disabled feedback (still real
  `JButton` instances, so keyboard focus and actions work normally).
- Cards with a subtle rounded border highlight on hover and a brief lavender
  entrance tint on fresh investigation results.
- Connection indicator pulses softly: green connected, amber connecting,
  red disconnected; timers stop on `removeNotify`.
- Investigation stage chips move through PENDING → RUNNING → PASS / FAIL /
  WARNING / INCONCLUSIVE. RUNNING chips animate; the table scrolls to the newest
  row.
- Toast notifications for connect, reconnect, investigation complete, upload,
  save, settings applied and failures. Toasts never block the workflow.
- Custom rounded modal dialog for confirmations and errors instead of the
  default `JOptionPane` chrome.
- Progress bar animates to completion and then resets instead of sticking.
- The issue form now shows a live "Interpretation preview" before anything runs:
  likely category, confidence, matched keywords, destination and the exact
  planned stage list. It updates as the operator types and never starts a test.

## 3. Overview and Results screens

Overview shows the live connection state, device ID, current interface, local IP,
server endpoint, report folder, last investigation and recent activity, with
working quick actions (investigate, run diagnostics, upload, save).

Investigation Results shows overall status, issue summary, first confirmed
failure, interpretation confidence, severity, duration, the interface table, the
protocol-stage comparison table, the failure-point flow, confirmed observations,
possible causes (explicitly hypotheses), recommendations, and a collapsible raw
report. Save writes a local report, Upload sends it through the existing
`REPORT|id|sha256|length` protocol, Export writes a chosen `.txt` file, and New
investigation navigates back to the issue form.

## 4. Files modified

| File | Change |
|---|---|
| `src\netwatch\Client.java` | Phase 9 UI, state synchronisation, animations, new categories, traceroute stage, rich Results page, dialogs and toasts |
| `README_PHASE9.md` | This document |

`Server.java` was not changed in Phase 9; it continues to parse the Phase 7/8
report format, including the new `Traceroute sample` stage, because investigation
lines are parsed generically.

## 5. Build

```powershell
$src = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\src'
$lib = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\lib\mysql-connector-j-8.4.0.jar'
$out = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\bin'

javac -Xlint:deprecation --module-path $lib -d $out `
  "$src\module-info.java" "$src\netwatch\Server.java" "$src\netwatch\Client.java"
```

Result: clean build, no warnings, 106 classes in `bin\netwatch`.

## 6. Launch

```powershell
$lib = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\lib\mysql-connector-j-8.4.0.jar'
$out = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\bin'

java --module-path "$lib;$out" -m NetWatch/netwatch.Server `
  --tcp-port=5600 --udp-port=5601 --report-inbox=C:\Users\DELL\NetWatch\server-inbox

java --module-path "$lib;$out" -m NetWatch/netwatch.Client `
  --host=127.0.0.1 --tcp-port=5600 --udp-port=5601
```

Default ports remain 5000/5001. Headless investigation is unchanged:

```powershell
java --module-path "$lib;$out" -m NetWatch/netwatch.Client `
  --host= --investigate --issue="DNS lookups fail" `
  --category="DNS failure" --target=does-not-exist.invalid --no-upload
```

Add `--trace` to schedule the bounded traceroute sample.

## 7. Test results

All scenario runs are real measurements on this machine (Wi-Fi adapter); no
results are simulated. The final batch reproduced the Phase 8 outcomes:

| Scenario | Overall | First confirmed failure |
|---|---|---|
| DNS failure | CRITICAL | DNS resolution |
| TCP port closed | CRITICAL | TCP connection |
| TLS on port 80 | CRITICAL | TLS handshake |
| VPN interface missing | INCONCLUSIVE | None confirmed |
| Internal host unreachable | CRITICAL | TCP connection |
| Slow network | HEALTHY | None confirmed |
| Missing destination | INCONCLUSIVE | None confirmed |
| Server unavailable during upload | HEALTHY (saved locally, upload skipped cleanly) | None confirmed |
| Cancelled mid-run | INCONCLUSIVE (`Investigation-Cancelled: true`) | None confirmed |
| Intermittent connectivity (new) | HEALTHY with latency samples | None confirmed |

Additional checks:

- `--trace` scheduled `Traceroute sample`; an empty/timeout traceroute was
  reported INCONCLUSIVE and did not change the health verdict.
- Headless investigation uploaded `INV-20261209-220503-972A` to a live server:
  `Report ... stored on the server`, file present in the inbox, server logged
  `REPORT RECEIVED`.
- GUI server + client launched, client registered (ID 1), heartbeats ACKed.
  Killing the server produced five heartbeat timeouts, the client stayed
  responsive, and restarting the server reconnected and resumed heartbeats.
  No Swing exceptions were written to stderr.
- The server reloaded the stored report on restart (`Loaded 1 stored client
  report(s)`).

## 8. Limitations and honesty rules

- The interpreter is rule/keyword based, not unrestricted language
  understanding. Confidence and basis are always shown.
- Traceroute uses the Windows `tracert` command and the OS routing table, so it
  is supporting evidence only; it is never claimed as an interface-bound PASS.
- Interface binding can be refused by the OS; such stages are INCONCLUSIVE, not
  FAIL. Later stages on that adapter are not tested rather than falling back to
  the system resolver.
- Causes are possible explanations derived from measured evidence, never
  confirmed root causes.
- Animations are intentionally short and stop when their component is disposed;
  reliability takes priority over motion.
- MySQL remains optional and is not required for any Phase 9 feature.

# NetWatch Phase 8 - Issue Investigation and Network Path Forensics

Phase 8 keeps the existing NetWatch architecture (`Server.java` and
`Client.java`, JDK 21 Swing, optional MySQL) and adds an evidence-based
investigation workflow on both sides:

- **Client**: a seven-section sidebar, natural-language issue intake, a
  rule-based interpreter/planner, interface-bound comparative tests, an
  Investigation Results screen, and structured report upload.
- **Server**: seven matching sections, investigation report parsing, an
  Investigation list and a detailed Investigation Results screen, plus the
  existing diagnostics, devices, reports, settings and persistence features.

No JavaScript, React, Node, Python or extra UI framework is used. The original
CLI, diagnostics, registration, heartbeat, report upload, report history and
optional MySQL behaviour are preserved.

## 1. Seven sections

| Section | Client | Server |
|---|---|---|
| Overview | Health summary, quick actions, recent activity | Weather cards, chart, devices, reports, activity |
| Issue Investigation | Issue form, progress, evidence | Uploaded investigation reports |
| Investigation Results | Comparison table and detailed evidence | Selected investigation detail |
| Diagnostics | Standard real checks and rule analysis | Problems, doctor, faults, incidents, network tools |
| Devices | This device and its real interfaces | Inventory, discovery, availability, analytics |
| Reports | Local report history and upload | Client reports and original session report |
| Settings | Server connection and storage | Configuration and optional database |

The server also keeps aliases for the older page names (`Network Doctor`,
`Database`, etc.) so existing navigation calls keep working.

## 2. Build and run

```powershell
$src = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\src'
$lib = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\lib\mysql-connector-j-8.4.0.jar'
$out = 'C:\Users\DELL\eclipse-workspace\java\NetWatch\bin'

javac --module-path $lib -d $out `
  "$src\module-info.java" "$src\netwatch\Server.java" "$src\netwatch\Client.java"
```

```powershell
$mp = "$lib;$out"
java --module-path $mp -m NetWatch/netwatch.Server
java --module-path $mp -m NetWatch/netwatch.Client --host=127.0.0.1
```

The server still accepts `--tcp-port`, `--udp-port`, `--report-inbox` and the
corresponding environment properties. Uploaded reports continue to be stored as
local `.nwreport` files; MySQL remains optional and is never required for the
investigation feature.

## 3. Investigation workflow

1. The operator selects a category or lets the interpreter decide, then
   describes the problem and optionally supplies:
   - affected website/server/IP and port
   - working network hint (for example Wi-Fi)
   - failing network hint (for example VPN)
   - expected behaviour and actual behaviour
2. The rule/keyword **Issue Interpreter** chooses a category with an explicit
   confidence and basis. It never pretends to be unrestricted AI/NLU.
3. The **Planner** schedules only relevant stages:

   | Stage | Purpose |
   |---|---|
   | Interface detection | Real adapter, IPv4 and type |
   | IP configuration | Address, APIPA/link-local, gateway sanity |
   | Route availability | Default gateway presence for off-link traffic |
   | DNS resolution | Interface-specific DNS server query over UDP |
   | TCP connection | Socket bound to the interface address |
   | TLS handshake | TLS on 443 or an explicit `https://` target |
   | HTTPS response | Real HTTP status through the bound TLS socket |
   | Latency sample | Three TCP connect samples for Slow network |

4. Tests run on background threads. Each row shows stage, status, interface,
   result, time and detail. The operator can cancel; remaining stages are then
   reported as not completed instead of being invented.
5. The **comparison engine** runs the same stages on selected interfaces,
   usually Wi-Fi and VPN. When a VPN category is selected but no VPN interface
   exists, the result is **INCONCLUSIVE** with a finding that says the tunnel
   could not be tested.
6. Evidence analysis emits confirmed observations, the first confirmed failure
   stage, possible causes, severity, confidence, evidence text and recommended
   actions.

### Honesty rules

- A PASS is only claimed when the measurement was performed through the named
  interface. If the socket cannot be bound, the stage is INCONCLUSIVE.
- If the interface-specific DNS server does not resolve the target, TCP is not
  silently retried with the system resolver. The stage is NOT TESTED, because a
  system-resolver success would not prove the selected interface.
- Nothing is labelled FAIL merely because it is unavailable. Unavailable or
  missing information is `NOT TESTED` or `INCONCLUSIVE`.
- ICMP failure alone is not treated as offline.
- Possible causes are always labelled as hypotheses, never confirmed root
  causes.
- No destructive network changes are made. The tool reads configuration and
  sends normal DNS/TCP/TLS/HTTPS probes.

## 4. CLI investigation mode

Headless mode is useful for testing and CI:

```powershell
java --module-path $mp -m NetWatch/netwatch.Client `
  --host=127.0.0.1 --tcp-port=5000 --udp-port=5001 `
  --investigate `
  --issue="When I connect the VPN, the intranet page does not load" `
  --category="VPN connectivity" `
  --target="intranet.example.com" --target-port=443 `
  --working="Wi-Fi" --failing="VPN"
```

Options:

| Option | Meaning |
|---|---|
| `--investigate` | Run one investigation and exit |
| `--issue=...` | Natural-language description |
| `--category=...` | Category, or `Auto detect` |
| `--target=...` | Website, hostname, IP, or URL such as `https://host:port` |
| `--target-port=...` | Default destination port (443 when omitted) |
| `--working=...` | Working network hint |
| `--failing=...` | Failing network hint |
| `--expected=...` | Expected behaviour recorded in the report |
| `--actual=...` | Actual behaviour recorded in the report |
| `--no-upload` | Save locally without uploading |
| `--cancel-after-ms=...` | Test-only cancellation timing hook |

`https://` targets schedule TLS/HTTPS even on a non-443 port, which makes the
"TCP works but TLS fails" case measurable. A plain non-443 target skips TLS and
says so in the plan rationale.

## 5. Report format additions

Investigation reports keep the Phase 7 header fields so the existing server
parser and integrity checks continue to work:

```text
NETWATCH CLIENT DIAGNOSTIC REPORT v1
Report-Type: INVESTIGATION
Report-ID, Generated, Device-*, Hostname, IP-Address, Operating-System
Interface, Subnet, Default-Gateway, DNS-Server, Operator-Note
Overall-Status, Failed-Tests, Problems
Investigation-ID, Issue-Description, Issue-Category, Issue-Target
Issue-Confidence, Issue-Basis, Working-Network, Failing-Network
Expected-Behaviour, Actual-Behaviour
Investigation-Plan, Plan-Rationale, First-Failure-Stage
Investigation-Duration-Ms, Investigation-Cancelled, Interface-Count
```

Additional machine-readable sections:

- `INTERFACE|type|display|ip|subnet|gateway|dns|mac`
- `TEST|stage [interface]|status|result|time|detail`
- `INVESTIGATION|stage|interface|status|result|time|detail`
- `PROBLEM|severity|confidence|basis|title|evidence|causes|action|affected`
- `CAUSE|severity|confidence|title|evidence|causes|action|affected`
- `RECOMMENDATION|text`
- `INVESTIGATION-START` / `INVESTIGATION-END` human-readable section

The upload protocol is unchanged: `REPORT|id|sha256|length`, server `SEND`,
raw UTF-8 body, SHA-256 verification, atomic `.nwreport` storage, then
`OK|id|stored`. Duplicate and malformed reports are still rejected.

## 6. Verification performed

Build: `javac 21.0.13.1`, no compilation errors; `bin` contains the compiled
module classes. Both desktop applications were launched against a live server;
the client registered and received heartbeat ACKs, and the server loaded both
old diagnostic reports and new investigation reports after restart.

Scenario runs below were performed with real network probes on the development
machine (Wi-Fi interface `192.168.31.253`). Items marked simulated could not be
reproduced safely on this machine and are labelled accordingly.

| # | Scenario | Input | Result |
|---|---|---|---|
| 1 | Wi-Fi works, VPN DNS fails | **Simulated** (no VPN adapter present); Wi-Fi comparison real | INCONCLUSIVE - VPN category selected but no VPN interface; no VPN-specific pass claimed |
| 2 | Website cannot resolve | Real: `does-not-exist.invalid` | CRITICAL - first failure at DNS resolution on Wi-Fi |
| 3 | DNS works, TCP fails | Real: `example.com:81` | CRITICAL - DNS and route pass, first failure at TCP connection |
| 4 | TCP works, TLS fails | Real: `https://example.com:80` | CRITICAL - TCP 80 opens, TLS handshake fails, HTTPS NOT TESTED |
| 5 | Site slow | Real: `example.com` under Slow network | HEALTHY - latency sample measured (about 74 ms); slowness not reproduced |
| 6 | Internal server inaccessible | Real: `192.0.2.1:443` (TEST-NET) | CRITICAL - TCP connection fails; TLS/HTTPS NOT TESTED |
| 7 | No VPN interface | Real: VPN category with no tunnel adapter | INCONCLUSIVE - missing VPN is reported as missing information, not a fail |
| 8 | Missing destination | Real: no target supplied | INCONCLUSIVE - only local stages ran; destination evidence explicitly absent |
| 9 | Network changes mid-investigation | **Simulated** cancellation after 1.7 s | INCONCLUSIVE - partial stages retained, report marked cancelled |
| 10 | Server disconnects during upload | **Simulated** fake server closes after body | Upload retried, then failed cleanly; report remained saved locally |

Additional checks:

- A second investigation uploaded successfully and appeared in the server
  report inbox as a valid `INV-*.nwreport` file.
- The server reloaded a mixed inbox containing six old diagnostic reports and
  two investigation reports (`Loaded 8 stored client report(s)`), confirming
  backwards compatibility.
- The client GUI launched, auto-connected, registered and showed live heartbeat
  ACKs without blocking the UI.
- Cancellation and missing-data paths produced `Investigation-Cancelled: true`
  and explicit INCONCLUSIVE/NOT TESTED statuses.

## 7. Limitations

- Interface-bound tests require an IPv4 address on the adapter. IPv6-only
  adapters are not yet used as a bind source.
- DNS is queried directly against the adapter's reported DNS servers. If
  Windows reports no server, the stage is NOT TESTED rather than silently using
  the system resolver.
- "Slow network" currently measures TCP connect latency, not full page render
  time. A slow application response after a fast connection needs the
  application's own timing or logs.
- A VPN scenario can only compare a VPN path when the VPN adapter is actually
  connected and has an address. Otherwise the tool reports INCONCLUSIVE.
- Possible causes are the output of a deterministic rule engine; they are not
  proof of a root cause and should be verified by the network team.
- Uploaded reports are stored on the engineer computer. Optional MySQL still
  covers only the pre-existing server monitoring data, not report bodies.

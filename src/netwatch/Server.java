package netwatch;

import java.awt.*;
import java.awt.event.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.sql.*;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.*;
import javax.swing.border.*;
import javax.swing.event.*;
import javax.swing.table.*;

public class Server {

    // Listener ports are configurable so the application can run on a LAN
    // with non-default ports. They are set before any socket is opened.
    private static int TCP_PORT = 5000;
    private static int UDP_PORT = 5001;

    // Phase 1 reliability settings. All are based on real network events.
    private static final int CLIENT_READ_TIMEOUT_MS = 5000;
    private static final int HEARTBEAT_TIMEOUT_MS = 7000;
    private static final int MAX_FIELD_LENGTH = 120;
    private static final int MAX_HEARTBEAT_BYTES = 256;

    // Phase 7: client diagnostic reports travel over TCP with an explicit
    // length and SHA-256 digest. The server never accepts an arbitrary path.
    private static final int MAX_REPORT_BYTES = 1024 * 1024;
    private static final int MAX_STORED_CLIENT_REPORTS = 1000;
    private static final String REPORT_EXTENSION = ".nwreport";
    private static final Pattern REPORT_ID_PATTERN =
            Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{2,79}");
    private static final Pattern SHA256_PATTERN = Pattern.compile("[0-9a-fA-F]{64}");

    // Phase 2 discovery limits. Discovery only runs after explicit authorization.
    private static final int[] DISCOVERY_PORTS = {22, 80, 443, 445, 5000};
    private static final int DISCOVERY_CONNECT_TIMEOUT_MS = 220;
    private static final int DISCOVERY_ICMP_TIMEOUT_MS = 600;
    private static final int DISCOVERY_THREADS = 12;
    private static final int MAX_DISCOVERY_HOSTS = 254;
    private static final DateTimeFormatter FULL_TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    // Phase 3 diagnostic settings.
    private static final int CONNECTIVITY_TIMEOUT_MS = 1000;
    private static final int PORT_TIMEOUT_MS = 1500;
    private static final int WEB_TIMEOUT_MS = 3000;
    private static final int GATEWAY_TIMEOUT_MS = 1000;
    private static final int MONITOR_INTERVAL_SECONDS = 10;
    private static final int REPEATED_FAILURE_LIMIT = 3;
    private static final int MAX_DIAGNOSTIC_HISTORY = 400;

    // Phase 4 settings. Bandwidth tests are explicit and size-limited.
    private static final int MAX_UDP_PACKET_BYTES = 2048;
    private static final int BANDWIDTH_PAYLOAD_BYTES = 1024;
    private static final int MAX_BANDWIDTH_BYTES = 2 * 1024 * 1024;
    private static final long BANDWIDTH_SESSION_MAX_MS = 30000;
    private static final long FAULT_SCAN_INTERVAL_MS = 5000;
    private static final int MAX_FAULT_HISTORY = 300;

    // Phase 5 settings. Reports and incidents are session-scoped and in memory.
    private static final int MAX_INCIDENTS = 300;
    private static final LocalDateTime SESSION_START = LocalDateTime.now();

    // Phase 6 settings. MySQL is optional; the app runs in memory when unconfigured.
    private static final String APP_VERSION = "7.0";
    private static final long DB_SNAPSHOT_INTERVAL_MS = 10000;
    private static final long DB_RETRY_INTERVAL_SECONDS = 30;
    private static final int DB_MAX_HISTORY_ROWS = 25;

    private static final AtomicInteger shuttingDown = new AtomicInteger();
    private static volatile ServerSocket tcpServerSocket;
    private static volatile DatagramSocket udpServerSocket;
    private static volatile javax.swing.Timer monitorTimer;
    private static volatile javax.swing.Timer animationTimer;
    private static volatile PulseMark headerMark;
    private static JLabel statusBadge;

    // Phase 2 inventory and discovery UI state.
    private static JTable inventoryTable;
    private static DefaultTableModel inventoryModel;
    private static JTextField inventorySearch;
    private static JComboBox<String> inventoryStatusFilter;
    private static JComboBox<String> inventoryTypeFilter;

    private static JTable discoveryTable;
    private static DefaultTableModel discoveryModel;
    private static JLabel discoverySummary;
    private static JProgressBar discoveryProgress;
    private static JButton discoveryScanButton;
    private static JButton discoveryCancelButton;
    private static JCheckBox discoveryAuthorization;
    private static volatile SwingWorker<Void, DiscoveredDevice> discoveryWorker;

    private static final List<DiscoveredDevice> discoveredDevices =
            Collections.synchronizedList(new ArrayList<>());
    private static volatile List<String> detectedGateways = new ArrayList<>();
    private static volatile Map<String, String> arpCache = new HashMap<>();

    // Phase 3 diagnostic UI state and data.
    private static DefaultTableModel connectivityModel;
    private static DefaultTableModel dnsModel;
    private static DefaultTableModel portModel;
    private static DefaultTableModel websiteModel;
    private static DefaultTableModel gatewayModel;
    private static DefaultTableModel diagnosticHistoryModel;

    private static JTextField connectivityTarget;
    private static JTextField dnsTarget;
    private static JTextField portHost;
    private static JTextField portNumber;
    private static JTextField websiteUrl;
    private static JTextField gatewayInput;
    private static JComboBox<String> dnsMode;
    private static JComboBox<String> websiteMethod;
    private static JCheckBox portAuthorized;
    private static JCheckBox websiteAuthorized;
    private static JButton gatewayMonitorButton;
    private static JLabel portLastResult;
    private static JLabel websiteLastResult;
    private static JLabel gatewaySummary;

    private static final Queue<DiagnosticResult> diagnosticHistory = new ConcurrentLinkedQueue<>();
    private static final Map<Integer, MonitoredPort> monitoredPorts = new ConcurrentHashMap<>();
    private static final Map<Integer, MonitoredWebsite> monitoredWebsites = new ConcurrentHashMap<>();
    private static final Map<String, GatewayStatus> gatewayStatuses = new ConcurrentHashMap<>();
    private static final AtomicInteger portCounter = new AtomicInteger();
    private static final AtomicInteger websiteCounter = new AtomicInteger();
    private static final ScheduledExecutorService diagnosticExecutor =
            Executors.newScheduledThreadPool(4);
    private static volatile ScheduledFuture<?> gatewayMonitorTask;

    // Phase 4 topology, bandwidth, fault and RCA state.
    private static TopologyPanel topologyPanel;
    private static DefaultTableModel topologyModel;
    private static JLabel topologySummary;
    private static volatile TopologySnapshot topologySnapshot = new TopologySnapshot();
    private static volatile long lastTopologyRefresh;

    private static DefaultTableModel bandwidthModel;
    private static JLabel bandwidthSummary;

    private static DefaultTableModel faultModel;
    private static JLabel faultSummary;
    private static final Map<String, Fault> faults = new ConcurrentHashMap<>();
    private static final Queue<Fault> faultHistory = new ConcurrentLinkedQueue<>();
    private static volatile ScheduledFuture<?> faultScanTask;

    private static DefaultTableModel rcaModel;
    private static JLabel rcaSummary;

    private static final Map<String, BandwidthSession> bandwidthSessions = new ConcurrentHashMap<>();
    private static final Map<String, BandwidthResult> lastBandwidth = new ConcurrentHashMap<>();
    private static final Queue<BandwidthResult> bandwidthResults = new ConcurrentLinkedQueue<>();

    // Phase 5 Network Doctor, incidents and reports state.
    private static DefaultTableModel doctorModel;
    private static JLabel doctorSummary;
    private static JButton doctorRunButton;

    private static DefaultTableModel incidentModel;
    private static JLabel incidentSummary;
    private static final Map<String, Incident> incidents = new ConcurrentHashMap<>();
    private static final Map<String, String> openIncidentByTarget = new ConcurrentHashMap<>();
    private static final Set<String> suppressedIncidentTargets = ConcurrentHashMap.newKeySet();
    private static final AtomicInteger incidentCounter = new AtomicInteger();

    private static JTextArea reportPreview;
    private static JLabel reportSummary;

    // Phase 6 persistence state and Database tab controls.
    private static volatile boolean dbEnabled;
    private static volatile String dbUrl = "";
    private static volatile String dbUser = "root";
    private static volatile String dbPassword = "";
    private static volatile String dbReportDir = "";
    private static volatile int dbReportIntervalMinutes = 30;
    private static volatile String dbState = "OFF";
    private static volatile String dbDetail = "Persistence disabled";
    private static volatile String dbServerVersion = "—";
    private static volatile String dbDatabase = "—";
    private static volatile long dbLatencyMs = -1;
    private static volatile long dbSessionId = -1;
    private static volatile long lastDbSnapshot;
    private static final AtomicBoolean dbConnecting = new AtomicBoolean();
    private static ExecutorService dbExecutor;
    private static ScheduledExecutorService dbScheduler;
    private static JPanel dbPanel;
    private static JLabel dbHeaderLabel;
    private static JLabel dbStatusLabel;
    private static JLabel dbHistorySummary;
    private static DefaultTableModel dbHistoryModel;
    private static JTable dbHistoryTable;
    private static JTextArea dbReportPreview;
    private static final AtomicBoolean dbHistoryLoading = new AtomicBoolean();
    private static volatile long lastDbHistoryRefresh;

    // Premium light dashboard theme.
    private static final Color BG = new Color(0xF7, 0xF8, 0xFC);
    private static final Color SURFACE = Color.WHITE;
    private static final Color SIDEBAR = Color.WHITE;
    private static final Color CARD = Color.WHITE;
    private static final Color CARD_HOVER = new Color(0xFB, 0xFA, 0xFF);
    private static final Color SIDEBAR_HOVER = new Color(0xF5, 0xF2, 0xFF);
    private static final Color SIDEBAR_ACTIVE = new Color(0xEE, 0xE8, 0xFF);
    private static final Color PURPLE = new Color(0x76, 0x56, 0xD6);
    private static final Color LAVENDER = new Color(0xA7, 0x8B, 0xFA);
    private static final Color PINK = new Color(0xE6, 0x6B, 0x78);
    private static final Color MINT = new Color(0x20, 0xB4, 0x86);
    private static final Color TEXT = new Color(0x25, 0x24, 0x3A);
    private static final Color MUTED = new Color(0x85, 0x84, 0x9A);
    private static final Color GREEN = new Color(0x20, 0xB4, 0x86);
    private static final Color RED = new Color(0xE6, 0x6B, 0x78);
    private static final Color AMBER = new Color(0xF4, 0xB7, 0x40);
    private static final Color BLUE = new Color(0x76, 0x8F, 0xF2);
    private static final Color GRID = new Color(0xEC, 0xEB, 0xF2);
    private static final Color BORDER = new Color(0xEC, 0xEB, 0xF2);
    private static final Color TABLE_ALT = new Color(0xFC, 0xFC, 0xFE);

    private static Font regular, medium, bold, small, titleFont;
    private static PageDeck contentLayout;
    private static JPanel contentArea;
    private static JLabel pageTitleLabel;
    private static JLabel pageSubtitleLabel;
    private static JTextField globalSearchField;
    private static final Map<String, NavItem> navItems = new LinkedHashMap<>();
    private static String activePage = "Overview";
    private static final Map<Integer, DeviceInfo> devices = new ConcurrentHashMap<>();
    private static final AtomicInteger deviceCounter = new AtomicInteger();
    private static final Map<Integer, MonitoredServer> monitoredServers = new ConcurrentHashMap<>();
    private static final AtomicInteger serverCounter = new AtomicInteger();
    private static final ScheduledExecutorService availabilityExecutor =
            Executors.newScheduledThreadPool(5);
    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("HH:mm:ss");

    private static JFrame frame;
    private static JTable deviceTable, serverTable;
    private static DefaultTableModel deviceModel, serverModel;
    private static JTextArea activityLog;
    private static JTextField searchField;
    private static JLabel totalValue, onlineValue, offlineValue, healthValue;
    private static JLabel headerStatus, clockLabel;
    private static ChartPanel lossChart, jitterChart, healthChart, deviceChart, overviewHealthChart;
    private static double animationPhase;
    static volatile boolean REDUCE_MOTION = Boolean.getBoolean("netwatch.reduceMotion");
    private static long lastDashboardSample;

    // Phase 7: uploaded client reports and the screens that expose them.
    private static volatile String reportInboxDir =
            Paths.get(System.getProperty("user.home", "."), "NetWatch", "reports").toString();
    private static final List<ClientReport> clientReports =
            new CopyOnWriteArrayList<>();
    private static final Set<String> clientReportIds = ConcurrentHashMap.newKeySet();
    private static DefaultTableModel clientReportModel;
    private static JTable clientReportTable;
    private static JTextField clientReportSearch;
    private static JComboBox<String> clientReportStatusFilter;
    private static JTextArea clientReportPreview;
    private static JLabel clientReportSummary;
    private static DefaultTableModel serverInvestigationModel;
    private static JTable serverInvestigationTable;
    private static JTextArea serverInvestigationPreview;
    private static JLabel serverInvestigationSummary;
    private static JComboBox<String> serverInvestigationDetailBox;
    private static JTextArea serverInvestigationDetailArea;
    private static DefaultTableModel diagnosticProblemModel;
    private static JLabel diagnosticProblemSummary;
    private static JLabel diagnosticReportCount, diagnosticFailedCount,
            diagnosticCriticalCount, diagnosticLastReport;
    private static DefaultTableModel overviewReportModel;
    private static JLabel overviewCriticalLabel;
    private static JTabbedPane reportsTabs, diagnosticsTabs, devicesTabs, settingsTabs;
    private static JTabbedPane advancedToolsTabs;

    // ---------------- DATA CLASSES ----------------

    static class DeviceInfo {
        final int id;
        final String name, ip;
        final String hostname, operatingSystem, architecture;
        final String macAddress;
        final String deviceType;
        final int processors;
        volatile long lastHeartbeat = System.currentTimeMillis();
        volatile boolean online = true;
        int lastSequence, packetsReceived, packetsLost;
        double jitter, previousInterval = -1;
        long previousArrival = -1;
        boolean lossAlerted, jitterAlerted, healthAlerted, offlineAlerted;

        DeviceInfo(int id, String name, String ip, String hostname,
                   String operatingSystem, String architecture, int processors,
                   String macAddress, String deviceType) {
            this.id = id;
            this.name = name;
            this.ip = ip;
            this.hostname = hostname;
            this.operatingSystem = operatingSystem;
            this.architecture = architecture;
            this.processors = processors;
            this.macAddress = macAddress;
            this.deviceType = deviceType;
        }

        synchronized void processHeartbeat(int sequence) {
            long now = System.currentTimeMillis();

            // A client that restarts its sequence counter must not be charged
            // for thousands of "missing" packets.
            if (lastSequence > 0 && sequence < lastSequence) {
                lastSequence = 0;
                packetsLost = 0;
            }
            if (lastSequence > 0 && sequence > lastSequence + 1)
                packetsLost += sequence - lastSequence - 1;

            packetsReceived++;
            lastSequence = sequence;
            lastHeartbeat = now;
            online = true;
            offlineAlerted = false;

            if (previousArrival != -1) {
                double interval = now - previousArrival;
                if (previousInterval != -1) {
                    double difference = Math.abs(interval - previousInterval);
                    jitter = jitter == 0 ? difference : jitter * 0.7 + difference * 0.3;
                }
                previousInterval = interval;
            }
            previousArrival = now;
        }

        synchronized double packetLoss() {
            int total = packetsReceived + packetsLost;
            return total == 0 ? 0 : packetsLost * 100.0 / total;
        }

        synchronized int healthScore() {
            if (!online) return 0;
            double lossPenalty = Math.min(70, packetLoss() * 2);
            double jitterPenalty = Math.min(30, jitter * 2);
            return Math.max(0, Math.min(100,
                    (int) Math.round(100 - lossPenalty - jitterPenalty)));
        }

        synchronized String healthStatus() {
            int score = healthScore();
            if (score >= 90) return "EXCELLENT";
            if (score >= 75) return "GOOD";
            if (score >= 50) return "MODERATE";
            return "POOR";
        }
    }

    /** A device observed on the local network. It is NOT a registered client unless marked. */
    static class DiscoveredDevice {
        final String ip;
        final String hostname;
        final String mac;
        final String macSource;
        final String role;
        final String reachability;
        final String openPorts;
        final String relation;

        DiscoveredDevice(String ip, String hostname, String mac, String macSource,
                         String role, String reachability, String openPorts, String relation) {
            this.ip = ip;
            this.hostname = hostname;
            this.mac = mac;
            this.macSource = macSource;
            this.role = role;
            this.reachability = reachability;
            this.openPorts = openPorts;
            this.relation = relation;
        }
    }

    /** A local IPv4 subnet derived from an active network interface. */
    static class LocalSubnet {
        final int network;
        final int prefix;
        final String interfaceName;
        final int hostCount;

        LocalSubnet(int network, int prefix, String interfaceName, int hostCount) {
            this.network = network;
            this.prefix = prefix;
            this.interfaceName = interfaceName;
            this.hostCount = hostCount;
        }

        String cidr() {
            return intToIp(network) + "/" + prefix;
        }

        List<String> hosts() {
            List<String> addresses = new ArrayList<>();
            for (int i = 1; i <= hostCount; i++) {
                addresses.add(intToIp(network + i));
            }
            return addresses;
        }
    }

    /** One real diagnostic observation, shared by all diagnostic modules. */
    static class DiagnosticResult {
        final String time;
        final String category;
        final String target;
        final String status;
        final double responseMs;
        final String detail;
        final String suggestion;
        final long epoch = System.currentTimeMillis();

        DiagnosticResult(String category, String target, String status,
                         double responseMs, String detail, String suggestion) {
            this.time = LocalTime.now().format(CLOCK);
            this.category = category;
            this.target = target;
            this.status = status;
            this.responseMs = responseMs;
            this.detail = detail;
            this.suggestion = suggestion;
        }

        Object[] row() {
            return new Object[] {time, category, target, status,
                    String.format("%.1f", responseMs), detail, suggestion};
        }
    }

    /** One diagnostic test uploaded by a client. */
    static class ReportTest {
        final String name, status, result, explanation;
        final double responseMs;

        ReportTest(String name, String status, String result,
                   double responseMs, String explanation) {
            this.name = name;
            this.status = status;
            this.result = result;
            this.responseMs = responseMs;
            this.explanation = explanation;
        }

        Object[] row(String reportId, String device) {
            return new Object[] {reportId, device, name, status, result,
                    responseMs < 0 ? "—" : String.format(Locale.US, "%.1f", responseMs),
                    explanation};
        }
    }

    /** One rule-engine finding uploaded with a client report. */
    static class ReportProblem {
        final String severity, confidence, basis, problem, evidence, cause, action, affected;

        ReportProblem(String severity, String confidence, String basis,
                      String problem, String evidence, String cause, String action,
                      String affected) {
            this.severity = severity;
            this.confidence = confidence;
            this.basis = basis;
            this.problem = problem;
            this.evidence = evidence;
            this.cause = cause;
            this.action = action;
            this.affected = affected;
        }

        Object[] row(String reportId, String device) {
            return new Object[] {reportId, device, severity, confidence,
                    basis, problem, cause, action, affected};
        }
    }

    /** One interface captured by a client investigation report. */
    static class ReportInterface {
        final String type, display, ip, subnet, gateway, dns, mac;
        ReportInterface(String type, String display, String ip, String subnet,
                        String gateway, String dns, String mac) {
            this.type = type; this.display = display; this.ip = ip; this.subnet = subnet;
            this.gateway = gateway; this.dns = dns; this.mac = mac;
        }
    }

    /** One protocol-stage measurement from a comparative investigation. */
    static class ReportInvestigationStage {
        final String stage, iface, status, result, detail;
        final double timeMs;
        ReportInvestigationStage(String stage, String iface, String status,
                                 String result, double timeMs, String detail) {
            this.stage = stage; this.iface = iface; this.status = status;
            this.result = result; this.timeMs = timeMs; this.detail = detail;
        }
        Object[] row(String reportId, String device) {
            return new Object[] {reportId, device, iface, stage, status, result,
                    timeMs < 0 ? "?" : String.format(Locale.US, "%.1f", timeMs), detail};
        }
    }

    /**
- A validated diagnostic report received from a client. The server keeps
- both the readable body and a small index of the evidence it contains.
     */
    static class ClientReport {
        final String id, deviceName, hostname, ip, operatingSystem;
        final String generated, overallStatus, text, sha256, sourceIp, receivedAt;
        final int failedTests, problemCount;
        final double latencyMs, packetLoss, jitterMs;
        final long receivedEpoch = System.currentTimeMillis();
        final List<ReportTest> tests;
        final List<ReportProblem> problems;
        final String reportType, investigationId, issueDescription, issueCategory;
        final String issueTarget, issueConfidence, issueBasis, firstFailureStage;
        final String planRationale, workingNetwork, failingNetwork;
        final String expectedBehaviour, actualBehaviour;
        final int interfaceCount;
        final long investigationDurationMs;
        final boolean investigationCancelled;
        final List<ReportInterface> interfaces;
        final List<ReportInvestigationStage> investigationStages;
        final List<String> recommendations;

        ClientReport(String id, String deviceName, String hostname, String ip,
                     String operatingSystem, String generated, String overallStatus,
                     int failedTests, int problemCount, double latencyMs,
                     double packetLoss, double jitterMs, String text, String sha256,
                     String sourceIp, List<ReportTest> tests,
                     List<ReportProblem> problems, String reportType,
                     String investigationId, String issueDescription, String issueCategory,
                     String issueTarget, String issueConfidence, String issueBasis,
                     String firstFailureStage, String planRationale, String workingNetwork,
                     String failingNetwork, String expectedBehaviour, String actualBehaviour,
                     int interfaceCount, long investigationDurationMs,
                     boolean investigationCancelled, List<ReportInterface> interfaces,
                     List<ReportInvestigationStage> investigationStages,
                     List<String> recommendations) {
            this.id = id;
            this.deviceName = deviceName;
            this.hostname = hostname;
            this.ip = ip;
            this.operatingSystem = operatingSystem;
            this.generated = generated;
            this.overallStatus = overallStatus;
            this.failedTests = failedTests;
            this.problemCount = problemCount;
            this.latencyMs = latencyMs;
            this.packetLoss = packetLoss;
            this.jitterMs = jitterMs;
            this.text = text;
            this.sha256 = sha256;
            this.sourceIp = sourceIp;
            this.receivedAt = LocalDateTime.now().format(FULL_TIME);
            this.tests = tests;
            this.problems = problems;
            this.reportType = reportType == null || reportType.isBlank() ? "DIAGNOSTIC" : reportType;
            this.investigationId = investigationId;
            this.issueDescription = issueDescription;
            this.issueCategory = issueCategory;
            this.issueTarget = issueTarget;
            this.issueConfidence = issueConfidence;
            this.issueBasis = issueBasis;
            this.firstFailureStage = firstFailureStage;
            this.planRationale = planRationale;
            this.workingNetwork = workingNetwork;
            this.failingNetwork = failingNetwork;
            this.expectedBehaviour = expectedBehaviour;
            this.actualBehaviour = actualBehaviour;
            this.interfaceCount = interfaceCount;
            this.investigationDurationMs = investigationDurationMs;
            this.investigationCancelled = investigationCancelled;
            this.interfaces = interfaces;
            this.investigationStages = investigationStages;
            this.recommendations = recommendations;
        }

        boolean isInvestigation() {
            return "INVESTIGATION".equalsIgnoreCase(reportType);
        }

        Object[] row() {
            return new Object[] {id, deviceName, ip, generated, overallStatus,
                    failedTests, problemCount, receivedAt, reportType};
        }

        static ClientReport parse(String text, String sourceIp, String sha256) {
            String id = reportField(text, "Report-ID");
            if (id.isBlank()) throw new IllegalArgumentException("missing Report-ID");
            String device = reportField(text, "Device-Name");
            if (device.isBlank()) throw new IllegalArgumentException("missing Device-Name");
            String status = reportField(text, "Overall-Status");
            if (status.isBlank()) status = "UNKNOWN";

            List<ReportTest> tests = new ArrayList<>();
            List<ReportProblem> problems = new ArrayList<>();
            List<ReportInterface> interfaces = new ArrayList<>();
            List<ReportInvestigationStage> investigationStages = new ArrayList<>();
            List<String> recommendations = new ArrayList<>();
            int failed = 0;
            for (String line : text.split("\\R")) {
                if (line.startsWith("TEST|")) {
                    String[] p = line.split("\\|", -1);
                    if (p.length >= 6) {
                        double response = parseDouble(p[4], -1);
                        ReportTest test = new ReportTest(p[1], p[2], p[3], response, p[5]);
                        tests.add(test);
                        if ("FAIL".equalsIgnoreCase(test.status)) failed++;
                    }
                } else if (line.startsWith("PROBLEM|")) {
                    String[] p = line.split("\\|", -1);
                    if (p.length >= 8) {
                        String affected = p.length >= 9 ? p[8] : "?";
                        problems.add(new ReportProblem(p[1], p[2], p[3],
                                p[4], p[5], p[6], p[7], affected));
                    }
                } else if (line.startsWith("INTERFACE|")) {
                    String[] p = line.split("\\|", -1);
                    if (p.length >= 8) {
                        interfaces.add(new ReportInterface(p[1], p[2], p[3], p[4],
                                p[5], p[6], p[7]));
                    }
                } else if (line.startsWith("INVESTIGATION|")) {
                    String[] p = line.split("\\|", -1);
                    if (p.length >= 7) {
                        investigationStages.add(new ReportInvestigationStage(
                                p[1], p[2], p[3], p[4], parseDouble(p[5], -1), p[6]));
                    }
                } else if (line.startsWith("RECOMMENDATION|")) {
                    String value = line.substring("RECOMMENDATION|".length()).trim();
                    if (!value.isEmpty()) recommendations.add(value);
                }
            }

            int headerFailed = (int) parseDouble(
                    reportField(text, "Failed-Tests"), failed);
            int problemCount = (int) parseDouble(
                    reportField(text, "Problems"), problems.size());
            double latency = metric(text, "Latency");
            double loss = metric(text, "Packet-Loss");
            double jitter = metric(text, "Jitter");
            return new ClientReport(id, device,
                    reportField(text, "Hostname"),
                    reportField(text, "IP-Address"),
                    reportField(text, "Operating-System"),
                    reportField(text, "Generated"),
                    status, Math.max(0, headerFailed), Math.max(0, problemCount),
                    latency, loss, jitter, text, sha256, sourceIp, tests, problems,
                    reportField(text, "Report-Type"),
                    reportField(text, "Investigation-ID"),
                    reportField(text, "Issue-Description"),
                    reportField(text, "Issue-Category"),
                    reportField(text, "Issue-Target"),
                    reportField(text, "Issue-Confidence"),
                    reportField(text, "Issue-Basis"),
                    reportField(text, "First-Failure-Stage"),
                    reportField(text, "Plan-Rationale"),
                    reportField(text, "Working-Network"),
                    reportField(text, "Failing-Network"),
                    reportField(text, "Expected-Behaviour"),
                    reportField(text, "Actual-Behaviour"),
                    (int) parseDouble(reportField(text, "Interface-Count"), interfaces.size()),
                    (long) parseDouble(reportField(text, "Investigation-Duration-Ms"), -1),
                    Boolean.parseBoolean(reportField(text, "Investigation-Cancelled")),
                    interfaces, investigationStages, recommendations);
        }

        private static String reportField(String text, String key) {
            Matcher matcher = Pattern.compile("(?m)^" + Pattern.quote(key)
                    + ":\\s*(.*)$").matcher(text);
            return matcher.find() ? matcher.group(1).trim() : "";
        }

        private static double metric(String text, String name) {
            Matcher matcher = Pattern.compile("(?m)^METRIC\\|"
                    + Pattern.quote(name) + "\\|([^|\\r\\n]+)").matcher(text);
            if (!matcher.find()) return -1;
            return parseDouble(matcher.group(1).trim(), -1);
        }

        private static double parseDouble(String value, double fallback) {
            try {
                return Double.parseDouble(value.trim().replace(',', '.'));
            } catch (Exception ignored) {
                return fallback;
            }
        }
    }

    static class MonitoredPort {
        final int id;
        final String host;
        final int port;
        volatile String status = "CHECKING";
        volatile double responseTime;
        volatile String lastChecked = "Not checked yet";
        volatile ScheduledFuture<?> task;

        MonitoredPort(int id, String host, int port) {
            this.id = id;
            this.host = host;
            this.port = port;
        }
    }

    static class MonitoredWebsite {
        final int id;
        final String url;
        final String method;
        volatile int statusCode;
        volatile boolean available;
        volatile double responseTime;
        volatile int failures;
        volatile String lastChecked = "Not checked yet";
        volatile String detail = "Not checked yet";
        volatile ScheduledFuture<?> task;

        MonitoredWebsite(int id, String url, String method) {
            this.id = id;
            this.url = url;
            this.method = method;
        }
    }

    static class GatewayStatus {
        final String ip;
        volatile String status = "NOT CHECKED";
        volatile double responseTime;
        volatile String delta = "—";
        volatile String lastChecked = "Not checked yet";

        GatewayStatus(String ip) {
            this.ip = ip;
        }
    }

    // ---------------- PHASE 4 DATA CLASSES ----------------

    /** A node drawn in the topology view. Positions are layout details, not data. */
    static class TopologyNode {
        final String key;
        final String label;
        final String detail;
        final String kind;
        int x, y;
        final int width = 158;
        final int height = 52;

        TopologyNode(String key, String label, String detail, String kind) {
            this.key = key;
            this.label = label;
            this.detail = detail;
            this.kind = kind;
        }
    }

    /** A relationship backed by an observation. inferred=true means it is not a proven physical link. */
    static class TopologyLink {
        final String from;
        final String to;
        final String label;
        final boolean inferred;

        TopologyLink(String from, String to, String label, boolean inferred) {
            this.from = from;
            this.to = to;
            this.label = label;
            this.inferred = inferred;
        }
    }

    static class TopologySnapshot {
        final List<TopologyNode> nodes = new ArrayList<>();
        final List<TopologyLink> links = new ArrayList<>();
        String summary = "No topology snapshot yet.";

        TopologyNode find(String key) {
            for (TopologyNode node : nodes) {
                if (node.key.equals(key)) return node;
            }
            return null;
        }
    }

    /** A size-limited UDP throughput test measured by the server. */
    static class BandwidthSession {
        final String token;
        final String clientKey;
        final int expectedBytes;
        volatile int receivedBytes;
        volatile int packetsReceived;
        volatile long startNanos;
        volatile long lastNanos;
        volatile boolean finished;
        volatile boolean ending;
        final long createdNanos = System.nanoTime();
        private final Set<Integer> seenSequences = new HashSet<>();

        BandwidthSession(String token, String clientKey, int expectedBytes) {
            this.token = token;
            this.clientKey = clientKey;
            this.expectedBytes = expectedBytes;
        }

        synchronized boolean add(int sequence, int bytes) {
            if (finished || bytes <= 0 || sequence <= 0) return false;
            if (!seenSequences.add(sequence)) return false;
            if (receivedBytes + bytes > expectedBytes + BANDWIDTH_PAYLOAD_BYTES) return false;
            long now = System.nanoTime();
            if (receivedBytes == 0) startNanos = now;
            receivedBytes += bytes;
            packetsReceived++;
            lastNanos = now;
            return true;
        }

        synchronized BandwidthResult finish(String client, String ip) {
            finished = true;
            long durationNanos = receivedBytes == 0 ? 0
                    : Math.max(1_000_000, lastNanos - startNanos);
            double durationMs = durationNanos / 1_000_000.0;
            double mbps = durationNanos == 0 ? 0
                    : receivedBytes * 8.0 / (durationNanos / 1_000_000_000.0) / 1_000_000.0;
            double loss = expectedBytes == 0 ? 0
                    : Math.max(0, (expectedBytes - receivedBytes) * 100.0 / expectedBytes);
            return new BandwidthResult(client, ip, expectedBytes, receivedBytes,
                    loss, mbps, durationMs, packetsReceived);
        }
    }

    static class BandwidthResult {
        final String time;
        final String client;
        final String ip;
        final int sentBytes;
        final int receivedBytes;
        final double loss;
        final double mbps;
        final double durationMs;
        final int packets;
        final long epoch = System.currentTimeMillis();

        BandwidthResult(String client, String ip, int sentBytes, int receivedBytes,
                        double loss, double mbps, double durationMs, int packets) {
            this.time = LocalTime.now().format(CLOCK);
            this.client = client;
            this.ip = ip;
            this.sentBytes = sentBytes;
            this.receivedBytes = receivedBytes;
            this.loss = loss;
            this.mbps = mbps;
            this.durationMs = durationMs;
            this.packets = packets;
        }

        Object[] row() {
            return new Object[] {time, client, ip, sentBytes, receivedBytes,
                    String.format("%.1f", loss), String.format("%.2f", mbps),
                    String.format("%.1f", durationMs), packets};
        }
    }

    /** A fault is created only from an observed condition, and resolved when it clears. */
    static class Fault {
        final String key;
        final String firstTime;
        final String severity;
        final String source;
        final String target;
        final String symptom;
        volatile String evidence;
        volatile String lastTime;
        volatile String status = "ACTIVE";
        volatile String resolvedTime = "—";
        final long firstEpoch = System.currentTimeMillis();
        volatile long lastEpoch = firstEpoch;
        volatile long resolvedEpoch;

        Fault(String key, String severity, String source, String target,
              String symptom, String evidence) {
            this.key = key;
            this.firstTime = LocalTime.now().format(CLOCK);
            this.lastTime = this.firstTime;
            this.severity = severity;
            this.source = source;
            this.target = target;
            this.symptom = symptom;
            this.evidence = evidence;
        }

        Object[] row() {
            return new Object[] {key, firstTime, lastTime, severity, source, target,
                    symptom, evidence, status, resolvedTime};
        }
    }

    /** A rule-based suggestion. Wording stays advisory: evidence is shown, proof is not claimed. */
    static class RcaFinding {
        final String time;
        final String fault;
        final String likelyCause;
        final String confidence;
        final String evidence;
        final String recommendation;

        RcaFinding(String fault, String likelyCause, String confidence,
                   String evidence, String recommendation) {
            this.time = LocalTime.now().format(CLOCK);
            this.fault = fault;
            this.likelyCause = likelyCause;
            this.confidence = confidence;
            this.evidence = evidence;
            this.recommendation = recommendation;
        }

        Object[] row() {
            return new Object[] {time, fault, likelyCause, confidence,
                    evidence, recommendation};
        }
    }

    /** An incident groups the active faults that share one target. */
    static class Incident {
        final String id;
        final String target;
        final String openedTime;
        volatile String lastTime;
        volatile String closedTime = "—";
        final long openedEpoch = System.currentTimeMillis();
        volatile long lastEpoch = openedEpoch;
        volatile long closedEpoch;
        volatile String severity = "MEDIUM";
        volatile String status = "OPEN";
        volatile String summary = "";
        volatile String evidence = "";
        volatile int activeFaults;
        final Set<String> faultKeys = ConcurrentHashMap.newKeySet();

        Incident(String id, String target) {
            this.id = id;
            this.target = target;
            this.openedTime = LocalTime.now().format(CLOCK);
            this.lastTime = this.openedTime;
        }

        synchronized void update(List<Fault> related) {
            faultKeys.clear();
            LinkedHashSet<String> symptoms = new LinkedHashSet<>();
            StringBuilder evidenceText = new StringBuilder();
            int rank = 9;
            for (Fault fault : related) {
                faultKeys.add(fault.key);
                rank = Math.min(rank, severityRank(fault.severity));
                symptoms.add(fault.symptom);
                if (evidenceText.length() < 220) {
                    if (evidenceText.length() > 0) evidenceText.append(" | ");
                    evidenceText.append(fault.evidence);
                }
            }
            severity = switch (rank) {
                case 0 -> "CRITICAL";
                case 1 -> "HIGH";
                case 2 -> "MEDIUM";
                case 3 -> "LOW";
                default -> "MEDIUM";
            };
            activeFaults = related.size();
            lastTime = LocalTime.now().format(CLOCK);
            lastEpoch = System.currentTimeMillis();
            summary = joinSymptoms(symptoms);
            evidence = evidenceText.length() > 260
                    ? evidenceText.substring(0, 259) + "…" : evidenceText.toString();
        }

        synchronized void resolve() {
            status = "RESOLVED";
            closedTime = LocalTime.now().format(CLOCK);
            lastTime = closedTime;
            closedEpoch = System.currentTimeMillis();
            lastEpoch = closedEpoch;
            activeFaults = 0;
        }

        Object[] row() {
            return new Object[] {id, openedTime, lastTime, closedTime, severity,
                    target, status, activeFaults, summary};
        }
    }

    /** One Network Doctor observation. */
    static class DoctorCheck {
        final String check;
        final String status;
        final String evidence;
        final String advice;

        DoctorCheck(String check, String status, String evidence, String advice) {
            this.check = check;
            this.status = status;
            this.evidence = evidence;
            this.advice = advice;
        }

        Object[] row() {
            return new Object[] {check, status, evidence, advice};
        }
    }

    static class MonitoredServer {
        int id, port;
        String name, ip;
        volatile String status = "CHECKING";
        volatile double responseTime;
        volatile String lastChecked = "Not checked yet";
        volatile ScheduledFuture<?> task;

        MonitoredServer(int id, String name, String ip, int port) {
            this.id = id;
            this.name = name;
            this.ip = ip;
            this.port = port;
        }
    }

    // ---------------- STARTUP ----------------

    public static void main(String[] args) {
        configurePersistence(args);
        initializeFonts();
        Runtime.getRuntime().addShutdownHook(new Thread(Server::shutdown, "NetWatch-Shutdown"));
        SwingUtilities.invokeLater(() -> {
            createDashboard();
            startTCPServer();
            startUDPServer();
            startMonitoring();
            startAnimation();
            startFaultScanning();
            startPersistence();
            diagnosticExecutor.execute(() -> {
                detectedGateways = detectGateways();
                SwingUtilities.invokeLater(Server::refreshTopology);
            });
            SwingUtilities.invokeLater(Server::refreshTopology);
        });
    }

    /** Stops sockets, timers and background pools when the window is closed. */
    private static void shutdown() {
        if (!shuttingDown.compareAndSet(0, 1)) return;
        if (monitorTimer != null) monitorTimer.stop();
        if (animationTimer != null) animationTimer.stop();
        if (tcpServerSocket != null) {
            try { tcpServerSocket.close(); } catch (IOException ignored) { }
        }
        if (udpServerSocket != null) udpServerSocket.close();
        if (gatewayMonitorTask != null) gatewayMonitorTask.cancel(true);
        if (faultScanTask != null) faultScanTask.cancel(true);
        diagnosticExecutor.shutdownNow();
        availabilityExecutor.shutdownNow();
        if (dbScheduler != null) dbScheduler.shutdownNow();
        if (dbExecutor != null) {
            dbExecutor.shutdown();
            try {
                dbExecutor.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        if (dbEnabled) persistFinalSession();
        System.out.println("[NetWatch] Services stopped.");
    }

    private static void initializeFonts() {
        String family = "Segoe UI";
        Set<String> installed = new HashSet<>(Arrays.asList(
                GraphicsEnvironment.getLocalGraphicsEnvironment().getAvailableFontFamilyNames()));
        if (installed.contains("Inter")) family = "Inter";
        else if (installed.contains("Aptos")) family = "Aptos";
        regular = new Font(family, Font.PLAIN, 13);
        medium = new Font(family, Font.BOLD, 13);
        bold = new Font(family, Font.BOLD, 17);
        small = new Font(family, Font.PLAIN, 11);
        titleFont = new Font(family, Font.BOLD, 28);
    }

    // ---------------- DASHBOARD SHELL ----------------

    private static void createDashboard() {
        frame = new JFrame("NetWatch - Network Operations Dashboard");
        frame.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent event) {
                shutdown();
                frame.dispose();
                System.exit(0);
            }
        });
        frame.setMinimumSize(new Dimension(1280, 760));
        frame.setExtendedState(JFrame.MAXIMIZED_BOTH);
        frame.getContentPane().setBackground(BG);
        frame.setLayout(new BorderLayout());

        JPanel root = new JPanel(new BorderLayout());
        root.setBackground(BG);
        root.add(buildSidebar(), BorderLayout.WEST);
        JPanel main = new JPanel(new BorderLayout());
        main.setBackground(BG);
        main.add(buildTopBar(), BorderLayout.NORTH);
        contentLayout = new PageDeck();
        contentArea = contentLayout;
        contentArea.setOpaque(false);
        buildPanels();
        main.add(contentArea, BorderLayout.CENTER);
        root.add(main, BorderLayout.CENTER);
        frame.add(root, BorderLayout.CENTER);
        frame.setVisible(true);

        loadStoredClientReports();
        refreshClientReportViews();
        log("NetWatch initialized");
        log("TCP registration and report service starting on port " + TCP_PORT);
        log("UDP heartbeat service starting on port " + UDP_PORT);
        log("Report inbox: " + reportInboxPath());
        log("Monitoring engine ready");
        showPage("Overview");
    }

    private static JPanel buildSidebar() {
        JPanel sidebar = new JPanel();
        sidebar.setLayout(new BoxLayout(sidebar, BoxLayout.Y_AXIS));
        sidebar.setBackground(SIDEBAR);
        sidebar.setBorder(new EmptyBorder(22, 16, 20, 16));
        JPanel brand = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        brand.setOpaque(false); brand.setAlignmentX(Component.LEFT_ALIGNMENT);
        headerMark = new PulseMark(); headerMark.setPreferredSize(new Dimension(38, 38));
        JLabel name = new JLabel("  NetWatch"); name.setFont(bold); name.setForeground(TEXT);
        brand.add(headerMark); brand.add(name);
        JLabel product = new JLabel("Diagnostic Console"); product.setFont(small); product.setForeground(MUTED);
        product.setBorder(new EmptyBorder(6, 4, 0, 0)); product.setAlignmentX(Component.LEFT_ALIGNMENT);
        sidebar.add(brand); sidebar.add(product); sidebar.add(Box.createVerticalStrut(26));
        sidebar.add(navSection("WORKSPACE"));
        addNav(sidebar, "Overview", "O", "Network health and recent activity");
        addNav(sidebar, "Issue Investigation", "I", "Client investigation reports");
        addNav(sidebar, "Investigation Results", "R", "Protocol-stage evidence and causes");
        addNav(sidebar, "Diagnostics", "D", "Uploaded evidence and problem analysis");
        addNav(sidebar, "Devices", "V", "Registered clients and discovery");
        addNav(sidebar, "Reports", "P", "Diagnostic and session reports");
        sidebar.add(Box.createVerticalGlue()); sidebar.add(navSection("SYSTEM"));
        addNav(sidebar, "Settings", "S", "Configuration and persistence");
        JPanel user = cardPanel(); user.setLayout(new BorderLayout(10,0));
        user.setBorder(new CompoundBorder(new LineBorder(BORDER,1,true), new EmptyBorder(12,12,12,12)));
        user.setMaximumSize(new Dimension(Integer.MAX_VALUE,64)); user.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel avatar = new JLabel("A", SwingConstants.CENTER); avatar.setOpaque(true); avatar.setBackground(new Color(0xEE,0xE8,0xFF));
        avatar.setForeground(PURPLE); avatar.setFont(medium); avatar.setPreferredSize(new Dimension(34,34));
        JPanel ut = new JPanel(); ut.setOpaque(false); ut.setLayout(new BoxLayout(ut, BoxLayout.Y_AXIS));
        JLabel un = new JLabel("IT Engineer"); un.setFont(medium); un.setForeground(TEXT);
        JLabel ur = new JLabel("Local operator"); ur.setFont(small); ur.setForeground(MUTED);
        ut.add(un); ut.add(ur); user.add(avatar, BorderLayout.WEST); user.add(ut, BorderLayout.CENTER);
        sidebar.add(Box.createVerticalStrut(12)); sidebar.add(user);
        JScrollPane navScroll = new JScrollPane(sidebar);
        navScroll.setBorder(BorderFactory.createMatteBorder(0,0,0,1,BORDER));
        navScroll.getViewport().setBackground(SIDEBAR);
        navScroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        navScroll.getVerticalScrollBar().setUnitIncrement(14);
        JPanel outer = new JPanel(new BorderLayout()); outer.setPreferredSize(new Dimension(252,0));
        outer.add(navScroll, BorderLayout.CENTER); return outer;
    }

    private static JComponent navSection(String title) {
        JLabel label = new JLabel(title); label.setFont(new Font(small.getFamily(), Font.BOLD, 10));
        label.setForeground(new Color(0xA0,0x9F,0xB2)); label.setBorder(new EmptyBorder(6,10,8,0)); label.setAlignmentX(Component.LEFT_ALIGNMENT); return label;
    }

    private static void addNav(JPanel sidebar, String page, String icon, String subtitle) {
        NavItem item = new NavItem(page, icon, subtitle); JButton b = item.button;
        b.setLayout(new BorderLayout(10,0)); b.setMaximumSize(new Dimension(Integer.MAX_VALUE,42)); b.setAlignmentX(Component.LEFT_ALIGNMENT);
        b.setFocusPainted(false); b.setBorderPainted(false); b.setContentAreaFilled(true); b.setBackground(SIDEBAR);
        b.setHorizontalAlignment(SwingConstants.LEFT); b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)); b.setBorder(new EmptyBorder(10,12,10,12));
        JLabel iconLabel = new JLabel(icon, SwingConstants.CENTER); iconLabel.setFont(new Font(medium.getFamily(), Font.BOLD, 11)); iconLabel.setForeground(MUTED); iconLabel.setPreferredSize(new Dimension(20,20));
        JLabel text = new JLabel(page); text.setFont(regular); text.setForeground(TEXT);
        b.add(iconLabel, BorderLayout.WEST); b.add(text, BorderLayout.CENTER);
        b.addActionListener(e -> showPage(page));
        b.addMouseListener(new MouseAdapter() { public void mouseEntered(MouseEvent e){ if(!page.equals(activePage)) b.setBackground(SIDEBAR_HOVER);} public void mouseExited(MouseEvent e){ if(!page.equals(activePage)) b.setBackground(SIDEBAR);} });
        navItems.put(page, item); sidebar.add(b); sidebar.add(Box.createVerticalStrut(4));
    }

    private static JPanel buildTopBar() {
        JPanel top = new JPanel(new BorderLayout(16,0)); top.setBackground(BG); top.setBorder(new EmptyBorder(20,28,8,28));
        JPanel titleWrap = new JPanel(); titleWrap.setOpaque(false); titleWrap.setLayout(new BoxLayout(titleWrap, BoxLayout.Y_AXIS));
        pageTitleLabel = new JLabel("Overview"); pageTitleLabel.setFont(titleFont); pageTitleLabel.setForeground(TEXT);
        pageSubtitleLabel = new JLabel("Dashboard overview"); pageSubtitleLabel.setFont(regular); pageSubtitleLabel.setForeground(MUTED);
        titleWrap.add(pageTitleLabel); titleWrap.add(Box.createVerticalStrut(4)); titleWrap.add(pageSubtitleLabel);
        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT,10,0)); right.setOpaque(false);
        globalSearchField = new JTextField(24); styleTextField(globalSearchField); globalSearchField.setToolTipText("Search devices, IP, hostname"); globalSearchField.addActionListener(e -> applyGlobalSearch());
        JButton searchButton = ghostButton("Search"); searchButton.addActionListener(e -> applyGlobalSearch());
        statusBadge = new JLabel("STARTING"); statusBadge.setFont(medium); statusBadge.setForeground(AMBER); statusBadge.setBorder(new EmptyBorder(0,8,0,0));
        right.add(globalSearchField); right.add(searchButton); right.add(statusBadge);
        top.add(titleWrap, BorderLayout.WEST); top.add(right, BorderLayout.EAST); return top;
    }

    private static void showPage(String page) {
        if (contentLayout == null || contentArea == null) return;
        int requestedTab = -1;
        if (!navItems.containsKey(page)) {
            switch (page) {
                case "Device Inventory" -> { page = "Devices"; requestedTab = 0; }
                case "Network Discovery" -> { page = "Devices"; requestedTab = 1; }
                case "Server Availability" -> { page = "Devices"; requestedTab = 2; }
                case "Live Analytics" -> { page = "Devices"; requestedTab = 3; }
                case "Database" -> { page = "Settings"; requestedTab = 1; }
                case "Network Doctor", "Fault Detection", "Root Cause", "Incidents",
                     "Connectivity", "DNS Analyzer", "Port Monitor", "Website Monitor",
                     "Gateway Monitor", "Bandwidth", "Network Topology" -> {
                    String tool = page;
                    page = "Diagnostics";
                    requestedTab = pageForDiagnosticTool(tool, requestedTab);
                }
                default -> page = "Overview";
            }
        }
        activePage = page; contentLayout.show(page);
        if (pageTitleLabel != null) pageTitleLabel.setText(page);
        NavItem item = navItems.get(page); if (pageSubtitleLabel != null && item != null) pageSubtitleLabel.setText(item.subtitle);
        for (Map.Entry<String, NavItem> entry : navItems.entrySet()) {
            boolean active = entry.getKey().equals(page); JButton b = entry.getValue().button; b.setBackground(active ? SIDEBAR_ACTIVE : SIDEBAR);
            if (b.getComponentCount() > 1 && b.getComponent(1) instanceof JLabel) { JLabel text = (JLabel) b.getComponent(1); text.setForeground(active ? PURPLE : TEXT); text.setFont(active ? medium : regular); }
            if (b.getComponentCount() > 0 && b.getComponent(0) instanceof JLabel) { ((JLabel) b.getComponent(0)).setForeground(active ? PURPLE : MUTED); }
        }
        if (requestedTab >= 0) {
            if ("Devices".equals(page) && devicesTabs != null) devicesTabs.setSelectedIndex(requestedTab);
            if ("Settings".equals(page) && settingsTabs != null) settingsTabs.setSelectedIndex(requestedTab);
            if ("Diagnostics".equals(page)) selectDiagnosticTab(requestedTab);
        }
        if ("Diagnostics".equals(page)) refreshClientReportViews();
        if ("Reports".equals(page)) refreshClientReportViews();
        if ("Issue Investigation".equals(page) || "Investigation Results".equals(page)) refreshClientReportViews();
        if ("Settings".equals(page)) refreshDatabaseHistory();
        contentArea.revalidate(); contentArea.repaint();
    }

    private static int pageForDiagnosticTool(String tool, int ignored) {
        return switch (tool) {
            case "Network Doctor" -> 1;
            case "Fault Detection", "Root Cause", "Incidents" -> 2;
            default -> 3;
        };
    }

    private static void selectDiagnosticTab(int index) {
        if (diagnosticsTabs == null) return;
        diagnosticsTabs.setSelectedIndex(Math.max(0, Math.min(3, index)));
        if (index == 2) {
            // The fault workspace starts with Fault Detection; selecting it also
            // refreshes the evidence tables.
            updateFaultTable();
        }
    }

    private static void applyGlobalSearch() {
        if (globalSearchField == null) return;
        String q = globalSearchField.getText() == null ? "" : globalSearchField.getText().trim();
        showPage("Devices"); if (inventorySearch != null) inventorySearch.setText(q); updateInventoryTable();
    }

    private static void buildPanels() {
        navItems.clear(); contentArea.removeAll();
        addPage("Overview", "Network health and recent activity", createOverviewPanel());
        addDirectPage("Issue Investigation", createServerInvestigationsPage());
        addDirectPage("Investigation Results", createServerInvestigationResultsPage());
        addDirectPage("Diagnostics", createDiagnosticsHubPage());
        addDirectPage("Devices", createDevicesHubPage());
        addDirectPage("Reports", createReportsHubPage());
        addDirectPage("Settings", createSettingsHubPage());
    }

    /** Top-level tabbed workspaces fill the viewport; their inner tables scroll. */
    private static void addDirectPage(String name, JComponent panel) {
        if (!navItems.containsKey(name)) navItems.put(name, new NavItem(name, "", ""));
        panel.setOpaque(false);
        contentArea.add(panel, name);
    }

    private static JPanel hubPage(JTabbedPane tabs) {
        JPanel page = new JPanel(new BorderLayout());
        page.setOpaque(false);
        page.setBorder(new EmptyBorder(8, 28, 24, 28));
        styleTabs(tabs);
        page.add(tabs, BorderLayout.CENTER);
        return page;
    }

    private static void styleTabs(JTabbedPane tabs) {
        tabs.setFont(medium);
        tabs.setBackground(BG);
        tabs.setForeground(TEXT);
        tabs.setBorder(new EmptyBorder(0, 0, 0, 0));
        tabs.setOpaque(false);
        tabs.putClientProperty("JTabbedPane.tabAreaAlignment", "leading");
        tabs.putClientProperty("JTabbedPane.tabHeight", 36);
        tabs.putClientProperty("JTabbedPane.showTabSeparators", true);
        tabs.putClientProperty("JTabbedPane.hasFullBorder", false);
    }

    private static JTabbedPane tabs(String... names) {
        JTabbedPane tabs = new JTabbedPane();
        tabs.setFont(medium);
        tabs.setBackground(BG);
        tabs.setForeground(TEXT);
        for (String name : names) tabs.addTab(name, new JPanel());
        return tabs;
    }

    private static JPanel createDiagnosticsHubPage() {
        diagnosticsTabs = new JTabbedPane();
        diagnosticsTabs.addTab("Client problems", createClientProblemsPanel());
        diagnosticsTabs.addTab("Network Doctor", createDoctorPanel());
        diagnosticsTabs.addTab("Faults & incidents", createIncidentWorkspace());
        diagnosticsTabs.addTab("Advanced tests", createAdvancedToolsPage());
        diagnosticsTabs.addChangeListener(e -> {
            if (diagnosticsTabs.getSelectedIndex() == 0) refreshClientReportViews();
        });
        return hubPage(diagnosticsTabs);
    }

    private static JPanel createIncidentWorkspace() {
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Fault detection", createFaultPanel());
        tabs.addTab("Incidents", createIncidentPanel());
        tabs.addTab("Root cause", createRcaPanel());
        styleTabs(tabs);
        JPanel panel = new JPanel(new BorderLayout());
        panel.setOpaque(false);
        panel.add(tabs, BorderLayout.CENTER);
        return panel;
    }

    private static JPanel createAdvancedToolsPage() {
        advancedToolsTabs = new JTabbedPane();
        advancedToolsTabs.addTab("Connectivity", createConnectivityPanel());
        advancedToolsTabs.addTab("DNS analyzer", createDnsPanel());
        advancedToolsTabs.addTab("Ports", createPortPanel());
        advancedToolsTabs.addTab("Websites", createWebsitePanel());
        advancedToolsTabs.addTab("Gateway", createGatewayPanel());
        advancedToolsTabs.addTab("Bandwidth", createBandwidthPanel());
        advancedToolsTabs.addTab("Topology", createTopologyPanel());
        styleTabs(advancedToolsTabs);
        JPanel panel = new JPanel(new BorderLayout());
        panel.setOpaque(false);
        panel.add(advancedToolsTabs, BorderLayout.CENTER);
        return panel;
    }

    private static JPanel createDevicesHubPage() {
        devicesTabs = new JTabbedPane();
        devicesTabs.addTab("Inventory", createInventoryPanel());
        devicesTabs.addTab("Discovery", createDiscoveryPanel());
        devicesTabs.addTab("Server availability", createAvailabilityPanel());
        devicesTabs.addTab("Live analytics", createAnalyticsPanel());
        return hubPage(devicesTabs);
    }

    private static JPanel createReportsHubPage() {
        reportsTabs = new JTabbedPane();
        reportsTabs.addTab("Client reports", createClientReportsPanel());
        reportsTabs.addTab("Session report", createReportsPanel());
        reportsTabs.addChangeListener(e -> {
            if (reportsTabs.getSelectedIndex() == 0) refreshClientReportViews();
            else refreshReport();
        });
        return hubPage(reportsTabs);
    }

    private static JPanel createSettingsHubPage() {
        settingsTabs = new JTabbedPane();
        settingsTabs.addTab("Configuration", createSettingsPanel());
        settingsTabs.addTab("Persistence", createDatabasePanel());
        return hubPage(settingsTabs);
    }

    private static JPanel createPortMonitorPanel() { return createPortPanel(); }

    private static void addPage(String name, String subtitle, JComponent panel) {
        if (!navItems.containsKey(name)) navItems.put(name, new NavItem(name, "", subtitle));
        contentArea.add(wrapPage(panel), name);
    }

    private static JComponent wrapPage(JComponent panel) {
        JPanel wrapper = new JPanel(new BorderLayout()); wrapper.setOpaque(false); wrapper.setBorder(new EmptyBorder(8,28,24,28));
        panel.setOpaque(false); wrapper.add(panel, BorderLayout.CENTER);
        JScrollPane scroll = new JScrollPane(wrapper); scroll.setBorder(null); scroll.getViewport().setOpaque(false); scroll.setOpaque(false);
        scroll.getVerticalScrollBar().setUnitIncrement(16); scroll.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        return scroll;
    }

    private static JPanel createHeader() {
        JPanel header = new JPanel(new BorderLayout(18, 0));
        header.setBackground(SURFACE);
        header.setBorder(new CompoundBorder(
                new MatteBorder(0, 0, 1, 0, GRID),
                new EmptyBorder(15, 25, 15, 25)));

        JPanel brand = new JPanel(new BorderLayout(13, 0));
        brand.setOpaque(false);
        PulseMark mark = new PulseMark();
        headerMark = mark;
        mark.setPreferredSize(new Dimension(52, 52));

        JPanel titles = new JPanel();
        titles.setOpaque(false);
        titles.setLayout(new BoxLayout(titles, BoxLayout.Y_AXIS));
        JLabel name = new JLabel("NETWATCH");
        name.setFont(new Font(regular.getFamily(), Font.BOLD, 25));
        name.setForeground(PURPLE);
        JLabel tagline = new JLabel("INTELLIGENT NETWORK MONITORING");
        tagline.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
        tagline.setForeground(MUTED);
        titles.add(name);
        titles.add(Box.createVerticalStrut(3));
        titles.add(tagline);
        brand.add(mark, BorderLayout.WEST);
        brand.add(titles, BorderLayout.CENTER);

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 18, 10));
        right.setOpaque(false);
        headerStatus = new JLabel("●  STARTING SERVICES");
        headerStatus.setFont(medium);
        headerStatus.setForeground(AMBER);
        clockLabel = new JLabel("--:--:--");
        clockLabel.setFont(new Font("Consolas", Font.BOLD, 14));
        clockLabel.setForeground(TEXT);
        dbHeaderLabel = new JLabel("●  DB OFF");
        dbHeaderLabel.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
        dbHeaderLabel.setForeground(MUTED);
        right.add(dbHeaderLabel);
        right.add(headerStatus);
        right.add(clockLabel);

        header.add(brand, BorderLayout.WEST);
        header.add(right, BorderLayout.EAST);
        return header;
    }

    private static class NavItem {
        final String name; final String icon; final String subtitle; final JButton button;
        NavItem(String name, String icon, String subtitle) { this.name=name; this.icon=icon; this.subtitle=subtitle; this.button=new JButton(); }
    }

    static class PulseMark extends JPanel {
        PulseMark() { setOpaque(false); }

        @Override
        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int pulse = (int)(3 + 4 * (0.5 + 0.5 * Math.sin(animationPhase * 2)));
            g.setColor(new Color(PURPLE.getRed(), PURPLE.getGreen(), PURPLE.getBlue(), 35));
            g.fillOval(2, 2, getWidth() - 4, getHeight() - 4);
            g.setColor(new Color(PINK.getRed(), PINK.getGreen(), PINK.getBlue(), 65));
            g.fillOval(9 - pulse / 2, 9 - pulse / 2,
                    getWidth() - 18 + pulse, getHeight() - 18 + pulse);
            g.setColor(new Color(246, 240, 255));
            g.fillOval(10, 10, getWidth() - 20, getHeight() - 20);
            g.setColor(PURPLE);
            g.setStroke(new BasicStroke(2.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            int mid = getHeight() / 2;
            int[] xs = {13, 18, 22, 26, 30, 35, 39};
            int[] ys = {mid, mid, mid - 7, mid + 8, mid - 4, mid, mid};
            for (int i = 0; i < xs.length - 1; i++)
                g.drawLine(xs[i], ys[i], xs[i + 1], ys[i + 1]);
            g.dispose();
        }
    }

    /**
- Project-wide page host: cross-fades and slides the incoming page over the
- outgoing one. Pages are created once and kept mounted so tables, scroll
- positions and form state survive navigation. A new navigation completes
- any running transition first, so there is no overlap or flicker.
     */
    static final class PageDeck extends JPanel {
        private static final int DURATION_MS = 230;
        private final Map<String, JComponent> pages = new LinkedHashMap<>();
        private String current;
        private javax.swing.Timer animator;
        private JLayer<JComponent> layer;
        private JComponent incoming;
        private long animationStart;
        private float progress;

        PageDeck() {
            super(null);
            setOpaque(true);
            setBackground(BG);
        }

        @Override
        public boolean isOptimizedDrawingEnabled() {
            return false;
        }

        @Override
        public void add(Component comp, Object constraints) {
            super.add(comp, constraints);
            if (comp instanceof JComponent jc && constraints instanceof String name) {
                pages.put(name, jc);
                if (current == null) {
                    current = name;
                    jc.setVisible(true);
                } else {
                    jc.setVisible(name.equals(current) && incoming == null);
                }
            }
        }

        @Override
        public void removeAll() {
            settle();
            super.removeAll();
            pages.clear();
            current = null;
        }

        void show(String name) {
            JComponent next = pages.get(name);
            if (next == null) return;
            if (name.equals(current) && incoming == null) {
                for (JComponent page : pages.values()) page.setVisible(page == next);
                revalidate();
                repaint();
                return;
            }
            settle();
            next = pages.get(name);
            if (next == null) return;
            JComponent previous = current == null ? null : pages.get(current);
            current = name;
            if (previous == null || previous == next || !isShowing()
                    || REDUCE_MOTION || getWidth() <= 0 || getHeight() <= 0) {
                for (JComponent page : pages.values()) page.setVisible(page == next);
                revalidate();
                repaint();
                return;
            }
            remove(next);
            incoming = next;
            progress = 0f;
            animationStart = System.nanoTime();
            javax.swing.plaf.LayerUI<JComponent> effect = new javax.swing.plaf.LayerUI<>() {
                @Override
                public void paint(Graphics g, JComponent c) {
                    Graphics2D g2 = (Graphics2D) g.create();
                    g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                            RenderingHints.VALUE_ANTIALIAS_ON);
                    float eased = 1f - (float) Math.pow(1f - progress, 3);
                    g2.setComposite(AlphaComposite.SrcOver.derive(
                            Math.max(0f, Math.min(1f, eased))));
                    g2.translate((1f - eased) * 26f, 0);
                    super.paint(g2, c);
                    g2.dispose();
                }
            };
            layer = new JLayer<>(next, effect);
            layer.setOpaque(false);
            add(layer);
            setComponentZOrder(layer, 0);
            next.setVisible(true);
            revalidate();
            repaint();

            animator = new javax.swing.Timer(16, e -> {
                long elapsed = (System.nanoTime() - animationStart) / 1_000_000L;
                progress = Math.min(1f, elapsed / (float) DURATION_MS);
                if (layer != null) layer.repaint();
                if (progress >= 1f) finishTransition();
            });
            animator.start();
        }

        private void settle() {
            if (animator != null || layer != null) finishTransition();
        }

        private void finishTransition() {
            if (animator != null) {
                animator.stop();
                animator = null;
            }
            JComponent done = incoming;
            incoming = null;
            if (layer != null) {
                remove(layer);
                layer = null;
            }
            if (done != null) {
                add(done);
                done.setVisible(true);
            }
            JComponent active = current == null ? null : pages.get(current);
            for (JComponent page : pages.values()) {
                page.setVisible(page == active);
            }
            revalidate();
            repaint();
        }

        @Override
        public void doLayout() {
            for (Component c : getComponents()) {
                c.setBounds(0, 0, getWidth(), getHeight());
            }
        }

        @Override
        public void removeNotify() {
            if (animator != null) {
                animator.stop();
                animator = null;
            }
            super.removeNotify();
        }
    }

    // ---------------- OVERVIEW ----------------

    private static JPanel createOverviewPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 20));

        JPanel hero = new JPanel(new BorderLayout(16, 0));
        hero.setOpaque(false);
        JPanel heroText = new JPanel();
        heroText.setOpaque(false);
        heroText.setLayout(new BoxLayout(heroText, BoxLayout.Y_AXIS));
        JLabel hello = new JLabel("Good morning, Admin");
        hello.setFont(new Font(bold.getFamily(), Font.BOLD, 30));
        hello.setForeground(TEXT);
        JLabel sub = new JLabel("Here's what's happening across your network right now.");
        sub.setFont(regular);
        sub.setForeground(MUTED);
        heroText.add(hello);
        heroText.add(Box.createVerticalStrut(6));
        heroText.add(sub);
        JPanel heroActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 0));
        heroActions.setOpaque(false);
        JButton openInventory = primaryButton("View devices");
        openInventory.addActionListener(e -> showPage("Devices"));
        JButton openReports = ghostButton("Open reports");
        openReports.addActionListener(e -> showPage("Reports"));
        heroActions.add(openReports);
        heroActions.add(openInventory);
        hero.add(heroText, BorderLayout.WEST);
        hero.add(heroActions, BorderLayout.EAST);

        JPanel stats = new JPanel(new GridLayout(1, 4, 16, 0));
        stats.setOpaque(false);
        stats.setBorder(new EmptyBorder(4, 0, 0, 0));
        stats.add(statCard("REGISTERED DEVICES", "0", "All known devices", PURPLE, "D", v -> totalValue = v));
        stats.add(statCard("ONLINE NOW", "0", "Sending heartbeats", GREEN, "O", v -> onlineValue = v));
        stats.add(statCard("OFFLINE", "0", "No recent heartbeat", RED, "!", v -> offlineValue = v));
        stats.add(statCard("AVERAGE HEALTH", "0", "Out of 100 points", AMBER, "H", v -> healthValue = v));

        JPanel top = new JPanel();
        top.setOpaque(false);
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));
        hero.setAlignmentX(Component.LEFT_ALIGNMENT);
        stats.setAlignmentX(Component.LEFT_ALIGNMENT);
        top.add(hero);
        top.add(Box.createVerticalStrut(20));
        top.add(stats);

        overviewHealthChart = new ChartPanel("NETWORK HEALTH TREND", "AVERAGE HEALTH  / 100", 100, GREEN, false);
        JPanel chartCard = cardPanel();
        chartCard.setLayout(new BorderLayout(0, 10));
        chartCard.setBorder(new EmptyBorder(18, 20, 18, 20));
        JPanel chartHeader = new JPanel(new BorderLayout());
        chartHeader.setOpaque(false);
        JPanel chartTitles = new JPanel();
        chartTitles.setOpaque(false);
        chartTitles.setLayout(new BoxLayout(chartTitles, BoxLayout.Y_AXIS));
        chartTitles.add(sectionTitle("Network activity"));
        chartTitles.add(Box.createVerticalStrut(4));
        chartTitles.add(smallText("Live average health trend from registered device heartbeats"));
        JLabel liveBadge = new JLabel("LIVE");
        liveBadge.setFont(new Font(regular.getFamily(), Font.BOLD, 11));
        liveBadge.setForeground(GREEN);
        chartHeader.add(chartTitles, BorderLayout.WEST);
        chartHeader.add(liveBadge, BorderLayout.EAST);
        overviewHealthChart.setPreferredSize(new Dimension(100, 260));
        chartCard.add(chartHeader, BorderLayout.NORTH);
        chartCard.add(overviewHealthChart, BorderLayout.CENTER);

        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout(0, 12));
        tableCard.setBorder(new EmptyBorder(18, 20, 18, 20));
        JPanel tableHeading = new JPanel(new BorderLayout(12, 0));
        tableHeading.setOpaque(false);
        JPanel tableTitles = new JPanel();
        tableTitles.setOpaque(false);
        tableTitles.setLayout(new BoxLayout(tableTitles, BoxLayout.Y_AXIS));
        tableTitles.add(sectionTitle("Connected devices"));
        tableTitles.add(Box.createVerticalStrut(4));
        tableTitles.add(smallText("Search and monitor registered devices in real time"));
        JPanel tableActions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        tableActions.setOpaque(false);
        searchField = new JTextField();
        styleTextField(searchField);
        searchField.setPreferredSize(new Dimension(280, 38));
        searchField.setToolTipText("Search by device name, ID or IP address");
        JButton refreshBtn = ghostButton("Refresh");
        refreshBtn.addActionListener(e -> {
            updateDashboard();
            refreshDbLabels();
            refreshReport();
        });
        tableActions.add(searchField);
        tableActions.add(refreshBtn);
        tableHeading.add(tableTitles, BorderLayout.WEST);
        tableHeading.add(tableActions, BorderLayout.EAST);

        String[] columns = {"ID", "DEVICE", "IP ADDRESS", "HOSTNAME", "OPERATING SYSTEM",
                "ARCHITECTURE", "CPU CORES", "STATUS", "LAST SEEN",
                "PACKET LOSS", "JITTER (ms)", "HEALTH", "CONDITION"};
        deviceModel = new DefaultTableModel(columns, 0) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        deviceTable = new JTable(deviceModel);
        styleTable(deviceTable);
        deviceTable.setAutoCreateRowSorter(true);
        deviceTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        deviceTable.getColumnModel().getColumn(7).setCellRenderer(new StatusRenderer());
        deviceTable.getColumnModel().getColumn(12).setCellRenderer(new HealthRenderer());
        int[] widths = {50, 150, 130, 160, 160, 110, 80, 100, 110, 100, 95, 75, 110};
        for (int i = 0; i < widths.length; i++)
            deviceTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        JScrollPane tableScroll = new JScrollPane(deviceTable);
        styleScrollPane(tableScroll);
        tableScroll.setPreferredSize(new Dimension(100, 320));
        tableCard.add(tableHeading, BorderLayout.NORTH);
        tableCard.add(tableScroll, BorderLayout.CENTER);

        JPanel logCard = cardPanel();
        logCard.setLayout(new BorderLayout(0, 10));
        logCard.setBorder(new EmptyBorder(18, 20, 18, 20));
        JPanel logHeader = new JPanel(new BorderLayout());
        logHeader.setOpaque(false);
        JPanel logTitles = new JPanel();
        logTitles.setOpaque(false);
        logTitles.setLayout(new BoxLayout(logTitles, BoxLayout.Y_AXIS));
        logTitles.add(sectionTitle("Recent activity"));
        logTitles.add(Box.createVerticalStrut(4));
        logTitles.add(smallText("Server events, registrations, and monitor results"));
        logHeader.add(logTitles, BorderLayout.WEST);
        JLabel stream = new JLabel("LIVE STREAM");
        stream.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
        stream.setForeground(GREEN);
        logHeader.add(stream, BorderLayout.EAST);

        activityLog = new JTextArea();
        activityLog.setEditable(false);
        activityLog.setFont(new Font("Consolas", Font.PLAIN, 12));
        activityLog.setForeground(TEXT);
        activityLog.setBackground(new Color(0xFB, 0xFA, 0xFF));
        activityLog.setBorder(new EmptyBorder(10, 10, 10, 10));
        JScrollPane logScroll = new JScrollPane(activityLog);
        logScroll.setBorder(new LineBorder(BORDER, 1, true));
        logScroll.getViewport().setBackground(activityLog.getBackground());
        logScroll.setPreferredSize(new Dimension(100, 180));
        logCard.add(logHeader, BorderLayout.NORTH);
        logCard.add(logScroll, BorderLayout.CENTER);

        JPanel recentReportsCard = cardPanel();
        recentReportsCard.setLayout(new BorderLayout(0, 10));
        recentReportsCard.setBorder(new EmptyBorder(18, 20, 18, 20));
        JPanel recentHeader = new JPanel(new BorderLayout(12, 0));
        recentHeader.setOpaque(false);
        JPanel recentTitles = new JPanel();
        recentTitles.setOpaque(false);
        recentTitles.setLayout(new BoxLayout(recentTitles, BoxLayout.Y_AXIS));
        recentTitles.add(sectionTitle("Recent diagnostic reports"));
        overviewCriticalLabel = smallText("No reports received");
        overviewCriticalLabel.setBorder(new EmptyBorder(4, 0, 0, 0));
        recentTitles.add(overviewCriticalLabel);
        JButton allReports = ghostButton("View all reports");
        allReports.addActionListener(e -> showPage("Reports"));
        recentHeader.add(recentTitles, BorderLayout.WEST);
        recentHeader.add(allReports, BorderLayout.EAST);

        overviewReportModel = resultModel(new String[] {"REPORT ID", "DEVICE",
                "STATUS", "FAILED", "RECEIVED"});
        JTable recentTable = resultTable(overviewReportModel,
                new int[] {190, 150, 100, 70, 160});
        recentTable.getColumnModel().getColumn(2).setCellRenderer(new DiagnosticStatusRenderer());
        recentTable.setPreferredScrollableViewportSize(new Dimension(100, 145));
        JScrollPane recentScroll = new JScrollPane(recentTable);
        styleScrollPane(recentScroll);
        recentReportsCard.add(recentHeader, BorderLayout.NORTH);
        recentReportsCard.add(recentScroll, BorderLayout.CENTER);

        JPanel middle = new JPanel(new BorderLayout(0, 20));
        middle.setOpaque(false);
        middle.add(chartCard, BorderLayout.NORTH);
        middle.add(tableCard, BorderLayout.CENTER);

        JPanel lower = new JPanel(new BorderLayout(0, 20));
        lower.setOpaque(false);
        lower.add(recentReportsCard, BorderLayout.NORTH);
        lower.add(logCard, BorderLayout.CENTER);

        JPanel content = new JPanel(new BorderLayout(0, 20));
        content.setOpaque(false);
        content.add(middle, BorderLayout.CENTER);
        content.add(lower, BorderLayout.SOUTH);

        page.add(top, BorderLayout.NORTH);
        page.add(content, BorderLayout.CENTER);
        refreshClientReportViews();

        searchField.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { updateDeviceTable(); }
            public void removeUpdate(DocumentEvent e) { updateDeviceTable(); }
            public void changedUpdate(DocumentEvent e) { updateDeviceTable(); }
        });
        return page;
    }

    // ---------------- DEVICE INVENTORY ----------------

    private static JPanel createInventoryPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Device inventory"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Only information actually reported by registered clients is shown"));

        JButton refresh = actionButton("REFRESH");
        JButton details = actionButton("VIEW DETAILS");
        refresh.addActionListener(e -> {
            updateInventoryTable();
            log("Inventory refreshed");
        });
        details.addActionListener(e -> showDeviceDetails());

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 9, 0));
        actions.setOpaque(false);
        actions.add(refresh);
        actions.add(details);

        JPanel top = new JPanel(new BorderLayout(0, 10));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(actions, BorderLayout.SOUTH);

        JPanel filters = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        filters.setOpaque(false);
        inventorySearch = new JTextField(22);
        styleTextField(inventorySearch);
        inventorySearch.setFont(regular);
        inventorySearch.setBackground(Color.WHITE);
        inventorySearch.setBorder(new CompoundBorder(new LineBorder(GRID, 1, true),
                new EmptyBorder(5, 9, 5, 9)));
        inventorySearch.setToolTipText("Search name, hostname, IP, MAC, OS or type");

        inventoryStatusFilter = new JComboBox<>(
                new String[] {"All statuses", "ONLINE", "OFFLINE"});
        inventoryTypeFilter = new JComboBox<>(
                new String[] {"All types", "Computer", "Mobile device", "Unknown", "Unavailable"});
        styleCombo(inventoryStatusFilter);
        styleCombo(inventoryTypeFilter);

        filters.add(new JLabel("Search:"));
        filters.add(inventorySearch);
        filters.add(new JLabel("Status:"));
        filters.add(inventoryStatusFilter);
        filters.add(new JLabel("Type:"));
        filters.add(inventoryTypeFilter);

        String[] columns = {"ID", "DEVICE", "HOSTNAME", "IP ADDRESS", "MAC ADDRESS",
                "DEVICE TYPE", "OPERATING SYSTEM", "ARCHITECTURE", "CPU CORES",
                "STATUS", "LAST HEARTBEAT", "HEALTH", "PACKET LOSS", "JITTER (ms)"};
        inventoryModel = new DefaultTableModel(columns, 0) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        inventoryTable = new JTable(inventoryModel);
        styleTable(inventoryTable);
        inventoryTable.setAutoCreateRowSorter(true);
        inventoryTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        inventoryTable.getColumnModel().getColumn(9).setCellRenderer(new StatusRenderer());
        inventoryTable.getColumnModel().getColumn(11).setCellRenderer(new HealthScoreRenderer());

        int[] widths = {50, 130, 140, 120, 155, 105, 155, 105, 80, 90, 165, 75, 95, 90};
        for (int i = 0; i < widths.length; i++) {
            inventoryTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        JScrollPane scroll = new JScrollPane(inventoryTable);
        styleScrollPane(scroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(14, 14, 14, 14));
        tableCard.add(scroll, BorderLayout.CENTER);

        JPanel body = new JPanel(new BorderLayout(0, 10));
        body.setOpaque(false);
        body.add(filters, BorderLayout.NORTH);
        body.add(tableCard, BorderLayout.CENTER);

        inventorySearch.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { updateInventoryTable(); }
            public void removeUpdate(DocumentEvent e) { updateInventoryTable(); }
            public void changedUpdate(DocumentEvent e) { updateInventoryTable(); }
        });
        inventoryStatusFilter.addActionListener(e -> updateInventoryTable());
        inventoryTypeFilter.addActionListener(e -> updateInventoryTable());

        page.add(top, BorderLayout.NORTH);
        page.add(body, BorderLayout.CENTER);
        updateInventoryTable();
        return page;
    }

    private static void styleCombo(JComboBox<String> combo) {
        combo.setFont(regular);
        combo.setBackground(Color.WHITE);
        combo.setForeground(TEXT);
        combo.setFocusable(false);
    }

    private static void showDeviceDetails() {
        int selected = inventoryTable.getSelectedRow();
        if (selected < 0) {
            showMessage("Select a device in the inventory table first.");
            return;
        }
        int row = inventoryTable.convertRowIndexToModel(selected);
        int id = (int) inventoryModel.getValueAt(row, 0);
        DeviceInfo device = devices.get(id);
        if (device == null) {
            showMessage("That device is no longer registered.");
            return;
        }
        synchronized (device) {
            String details = String.join("\n",
                    "Device ID      : " + device.id,
                    "Device name    : " + device.name,
                    "Hostname       : " + device.hostname,
                    "IP address     : " + device.ip,
                    "MAC address    : " + device.macAddress,
                    "Device type    : " + device.deviceType + " (OS-based classification)",
                    "Operating sys. : " + device.operatingSystem,
                    "Architecture   : " + device.architecture,
                    "CPU cores      : " + device.processors,
                    "Status         : " + (device.online ? "ONLINE" : "OFFLINE"),
                    "Last heartbeat : " + formatTimestamp(device.lastHeartbeat),
                    "Health score   : " + device.healthScore() + " / 100 (" + device.healthStatus() + ")",
                    "Packet loss    : " + String.format("%.2f%%", device.packetLoss()),
                    "Heartbeat jitter: " + String.format("%.2f ms", device.jitter));
            JOptionPane.showMessageDialog(frame, details,
                    "Device details — " + device.name, JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private static String formatTimestamp(long millis) {
        return LocalDateTime.ofInstant(Instant.ofEpochMilli(millis), ZoneId.systemDefault())
                .format(FULL_TIME);
    }

    // ---------------- NETWORK DISCOVERY ----------------

    private static JPanel createDiscoveryPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Authorized local network discovery"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Uses local interfaces, reachability checks, DNS, ARP cache and common TCP ports"));
        heading.add(smallText("No reply is never reported as 'offline': ICMP and ports may be filtered."));

        discoveryAuthorization = new JCheckBox("I am authorized to scan this local network");
        discoveryAuthorization.setFont(regular);
        discoveryAuthorization.setForeground(TEXT);
        discoveryAuthorization.setOpaque(false);

        discoveryScanButton = actionButton("DISCOVER");
        discoveryCancelButton = actionButton("CANCEL");
        discoveryCancelButton.setEnabled(false);
        discoveryScanButton.addActionListener(e -> startDiscovery());
        discoveryCancelButton.addActionListener(e -> {
            if (discoveryWorker != null) discoveryWorker.cancel(true);
        });

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        actions.setOpaque(false);
        actions.add(discoveryAuthorization);
        actions.add(discoveryScanButton);
        actions.add(discoveryCancelButton);

        JPanel top = new JPanel(new BorderLayout(0, 10));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(actions, BorderLayout.SOUTH);

        discoverySummary = smallText(
                "No discovery run yet. Subnets are read from this computer's active interfaces.");
        discoveryProgress = new JProgressBar(0, 100);
        discoveryProgress.setStringPainted(true);
        discoveryProgress.setForeground(PURPLE);
        discoveryProgress.setBackground(new Color(240, 235, 250));

        JPanel status = new JPanel(new BorderLayout(0, 6));
        status.setOpaque(false);
        status.add(discoverySummary, BorderLayout.NORTH);
        status.add(discoveryProgress, BorderLayout.SOUTH);

        String[] columns = {"IP ADDRESS", "HOSTNAME", "MAC ADDRESS", "MAC SOURCE",
                "ROLE", "REACHABILITY", "OPEN TCP PORTS", "RELATION"};
        discoveryModel = new DefaultTableModel(columns, 0) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        discoveryTable = new JTable(discoveryModel);
        styleTable(discoveryTable);
        discoveryTable.setAutoCreateRowSorter(true);
        discoveryTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        discoveryTable.getColumnModel().getColumn(5).setCellRenderer(new DiscoveryReachRenderer());
        int[] widths = {125, 165, 155, 165, 130, 185, 150, 250};
        for (int i = 0; i < widths.length; i++) {
            discoveryTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        JScrollPane scroll = new JScrollPane(discoveryTable);
        styleScrollPane(scroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(14, 14, 14, 14));
        tableCard.add(scroll, BorderLayout.CENTER);

        JPanel body = new JPanel(new BorderLayout(0, 10));
        body.setOpaque(false);
        body.add(status, BorderLayout.NORTH);
        body.add(tableCard, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(body, BorderLayout.CENTER);
        return page;
    }

    private interface ValueSetter { void set(JLabel label); }

    private static JPanel statCard(String title, String initial, String detail,
                                   Color accent, String icon, ValueSetter setter) {
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout(8, 4));
        card.setBorder(new EmptyBorder(14, 17, 14, 17));
        JPanel top = new JPanel(new BorderLayout());
        top.setOpaque(false);
        JLabel heading = new JLabel(title);
        heading.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
        heading.setForeground(MUTED);
        JLabel symbol = new JLabel(icon);
        symbol.setFont(new Font(regular.getFamily(), Font.BOLD, 20));
        symbol.setForeground(accent);
        top.add(heading, BorderLayout.WEST);
        top.add(symbol, BorderLayout.EAST);

        JLabel value = new JLabel(initial);
        value.setFont(new Font(regular.getFamily(), Font.BOLD, 30));
        value.setForeground(TEXT);
        JLabel note = new JLabel(detail);
        note.setFont(new Font(regular.getFamily(), Font.PLAIN, 11));
        note.setForeground(MUTED);
        card.add(top, BorderLayout.NORTH);
        card.add(value, BorderLayout.CENTER);
        card.add(note, BorderLayout.SOUTH);
        setter.set(value);
        return card;
    }

    // ---------------- PHASE 3 DIAGNOSTIC PANELS ----------------

    private static void styleInput(JTextField field) {
        field.setFont(regular);
        field.setForeground(TEXT);
        field.setCaretColor(PURPLE);
        field.setBackground(Color.WHITE);
        field.setBorder(new CompoundBorder(new LineBorder(GRID, 1, true),
                new EmptyBorder(5, 9, 5, 9)));
    }

    private static JCheckBox authorizedBox(String text) {
        JCheckBox box = new JCheckBox(text);
        box.setFont(regular);
        box.setForeground(TEXT);
        box.setOpaque(false);
        return box;
    }

    private static DefaultTableModel resultModel(String[] columns) {
        return new DefaultTableModel(columns, 0) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
    }

    private static JTable resultTable(DefaultTableModel model, int[] widths) {
        JTable table = new JTable(model);
        styleTable(table);
        table.setAutoCreateRowSorter(true);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        return table;
    }

    private static void addTableRow(DefaultTableModel model, Object[] row) {
        if (model == null) return;
        SwingUtilities.invokeLater(() -> model.addRow(row));
    }

    private static JPanel labelled(String text, JComponent component) {
        JPanel panel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 0));
        panel.setOpaque(false);
        JLabel label = new JLabel(text);
        label.setFont(regular);
        label.setForeground(TEXT);
        panel.add(label);
        panel.add(component);
        return panel;
    }

    private static void runBackground(Runnable work, Runnable finish) {
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() {
                try {
                    work.run();
                } catch (Exception e) {
                    recordDiagnostic(new DiagnosticResult("SYSTEM", "-", "ERROR", 0,
                            "Diagnostic error: " + e.getMessage(),
                            "Check the target and try again."));
                }
                return null;
            }

            @Override
            protected void done() {
                if (finish != null) finish.run();
            }
        }.execute();
    }

    private static JPanel createConnectivityPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Connectivity diagnostics"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("ICMP reachability plus a TCP fallback so blocked ping is not called offline"));

        connectivityTarget = new JTextField("127.0.0.1", 24);
        styleTextField(connectivityTarget);
        styleInput(connectivityTarget);
        JButton test = actionButton("TEST CONNECTION");

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(labelled("Target", connectivityTarget));
        controls.add(test);

        JPanel top = new JPanel(new BorderLayout(0, 10));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.SOUTH);

        connectivityModel = resultModel(new String[] {"TIME", "TARGET", "STATUS",
                "RESPONSE (ms)", "DETAIL", "SUGGESTION"});
        JTable table = resultTable(connectivityModel,
                new int[] {75, 165, 100, 110, 280, 330});
        table.getColumnModel().getColumn(2).setCellRenderer(new DiagnosticStatusRenderer());

        JScrollPane resultScroll = new JScrollPane(table);
        styleScrollPane(resultScroll);
        JPanel resultCard = cardPanel();
        resultCard.setLayout(new BorderLayout());
        resultCard.setBorder(new EmptyBorder(13, 13, 13, 13));
        resultCard.add(resultScroll, BorderLayout.CENTER);

        diagnosticHistoryModel = resultModel(new String[] {"TIME", "MODULE", "TARGET",
                "STATUS", "RESPONSE (ms)", "DETAIL", "SUGGESTION"});
        JTable history = resultTable(diagnosticHistoryModel,
                new int[] {75, 135, 155, 100, 110, 260, 320});
        history.getColumnModel().getColumn(3).setCellRenderer(new DiagnosticStatusRenderer());

        JScrollPane historyScroll = new JScrollPane(history);
        styleScrollPane(historyScroll);
        JPanel historyCard = cardPanel();
        historyCard.setLayout(new BorderLayout(0, 8));
        historyCard.setBorder(new EmptyBorder(13, 13, 13, 13));
        historyCard.add(sectionTitleSmall("SHARED DIAGNOSTIC HISTORY (THIS SESSION)"),
                BorderLayout.NORTH);
        historyCard.add(historyScroll, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                resultCard, historyCard);
        split.setResizeWeight(0.58);
        split.setDividerSize(7);
        split.setBorder(null);
        split.setBackground(BG);

        test.addActionListener(e -> {
            String target = connectivityTarget.getText().trim();
            if (target.isEmpty()) {
                showMessage("Enter a hostname or IP address first.");
                return;
            }
            test.setEnabled(false);
            runBackground(() -> testConnectivity(target), () -> test.setEnabled(true));
        });

        page.add(top, BorderLayout.NORTH);
        page.add(split, BorderLayout.CENTER);
        return page;
    }

    private static JPanel createDnsPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("DNS analyzer"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Real name resolution with measured elapsed time"));

        dnsTarget = new JTextField("localhost", 24);
        styleTextField(dnsTarget);
        styleInput(dnsTarget);
        dnsMode = new JComboBox<>(new String[] {"Resolve addresses", "Reverse lookup (IP)"});
        styleCombo(dnsMode);
        JButton resolve = actionButton("RESOLVE");

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(labelled("Domain / IP", dnsTarget));
        controls.add(dnsMode);
        controls.add(resolve);

        JPanel top = new JPanel(new BorderLayout(0, 10));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.SOUTH);

        dnsModel = resultModel(new String[] {"TIME", "QUERY", "RESOLVED ADDRESSES",
                "TIME (ms)", "STATUS", "DETAIL"});
        JTable table = resultTable(dnsModel, new int[] {75, 150, 330, 95, 100, 330});
        table.getColumnModel().getColumn(4).setCellRenderer(new DiagnosticStatusRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        resolve.addActionListener(e -> {
            String query = dnsTarget.getText().trim();
            if (query.isEmpty()) {
                showMessage("Enter a domain name or IP address first.");
                return;
            }
            boolean reverse = dnsMode.getSelectedIndex() == 1;
            resolve.setEnabled(false);
            runBackground(() -> resolveDns(query, reverse), () -> resolve.setEnabled(true));
        });

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        return page;
    }

    private static JPanel createPortPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Port monitoring"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Only test hosts and ports you are authorized to check"));

        portHost = new JTextField("127.0.0.1", 20);
        styleTextField(portHost);
        portNumber = new JTextField("5000", 7);
        styleTextField(portNumber);
        styleInput(portHost);
        styleInput(portNumber);
        portAuthorized = authorizedBox("Authorized target");

        JButton check = actionButton("CHECK PORT");
        JButton add = actionButton("Add watch");
        JButton remove = actionButton("REMOVE");
        JButton checkAll = actionButton("CHECK ALL");

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        controls.setOpaque(false);
        controls.add(labelled("Host", portHost));
        controls.add(labelled("Port", portNumber));
        controls.add(portAuthorized);
        controls.add(check);
        controls.add(add);
        controls.add(remove);
        controls.add(checkAll);

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);

        portLastResult = smallText("No port checked yet.");
        top.add(portLastResult, BorderLayout.SOUTH);

        portModel = resultModel(new String[] {"ID", "HOST", "PORT", "STATUS",
                "RESPONSE (ms)", "LAST CHECKED"});
        JTable table = resultTable(portModel, new int[] {55, 180, 80, 125, 130, 150});
        table.getColumnModel().getColumn(3).setCellRenderer(new DiagnosticStatusRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        check.addActionListener(e -> {
            ParsedTarget target = readPortTarget();
            if (target == null) return;
            check.setEnabled(false);
            runBackground(() -> {
                DiagnosticResult result = checkPort(target.host, target.port, null);
                SwingUtilities.invokeLater(() -> portLastResult.setText(
                        target.host + ":" + target.port + " — " + result.status
                                + " — " + result.detail));
            }, () -> check.setEnabled(true));
        });

        add.addActionListener(e -> addMonitoredPort());
        remove.addActionListener(e -> removeMonitoredPort(table));
        checkAll.addActionListener(e -> {
            for (MonitoredPort entry : monitoredPorts.values()) {
                diagnosticExecutor.execute(() -> checkPort(entry.host, entry.port, entry));
            }
            log("Manual port monitoring check requested");
        });

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        return page;
    }

    private static JPanel createWebsitePanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Website and API monitoring"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Real HTTP/HTTPS responses, status codes and repeated-failure counts"));

        websiteUrl = new JTextField("https://example.com", 30);
        styleTextField(websiteUrl);
        styleInput(websiteUrl);
        websiteMethod = new JComboBox<>(new String[] {"GET", "HEAD"});
        styleCombo(websiteMethod);
        websiteAuthorized = authorizedBox("Authorized target");

        JButton check = actionButton("CHECK NOW");
        JButton add = actionButton("Add watch");
        JButton remove = actionButton("REMOVE");
        JButton checkAll = actionButton("CHECK ALL");

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        controls.setOpaque(false);
        controls.add(labelled("URL", websiteUrl));
        controls.add(websiteMethod);
        controls.add(websiteAuthorized);
        controls.add(check);
        controls.add(add);
        controls.add(remove);
        controls.add(checkAll);

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);

        websiteLastResult = smallText("No website checked yet.");
        top.add(websiteLastResult, BorderLayout.SOUTH);

        websiteModel = resultModel(new String[] {"ID", "URL", "METHOD", "AVAILABILITY",
                "HTTP CODE", "RESPONSE (ms)", "FAILURES", "LAST CHECKED", "DETAIL"});
        JTable table = resultTable(websiteModel,
                new int[] {55, 260, 75, 120, 95, 120, 80, 130, 280});
        table.getColumnModel().getColumn(3).setCellRenderer(new DiagnosticStatusRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        check.addActionListener(e -> {
            String url = websiteUrl.getText().trim();
            if (!validWebsiteUrl(url)) {
                showMessage("Enter a full URL beginning with http:// or https://");
                return;
            }
            if (!websiteAuthorized.isSelected()) {
                showMessage("Confirm that you are authorized to monitor this target.");
                return;
            }
            String method = String.valueOf(websiteMethod.getSelectedItem());
            check.setEnabled(false);
            runBackground(() -> {
                DiagnosticResult result = checkWebsite(new MonitoredWebsite(0, url, method));
                SwingUtilities.invokeLater(() -> websiteLastResult.setText(
                        url + " — " + result.status + " — " + result.detail));
            }, () -> check.setEnabled(true));
        });

        add.addActionListener(e -> addMonitoredWebsite());
        remove.addActionListener(e -> removeMonitoredWebsite(table));
        checkAll.addActionListener(e -> {
            for (MonitoredWebsite site : monitoredWebsites.values()) {
                diagnosticExecutor.execute(() -> checkWebsite(site));
            }
            log("Manual website monitoring check requested");
        });

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        return page;
    }

    private static JPanel createGatewayPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Gateway monitoring"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Default gateway from ipconfig, or a manually entered gateway"));

        gatewayInput = new JTextField(22);
        styleTextField(gatewayInput);
        styleInput(gatewayInput);
        JButton detect = actionButton("DETECT GATEWAY");
        JButton check = actionButton("CHECK GATEWAY");
        gatewayMonitorButton = actionButton("START MONITOR");

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(labelled("Gateway IP", gatewayInput));
        controls.add(detect);
        controls.add(check);
        controls.add(gatewayMonitorButton);

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);

        gatewaySummary = smallText(
                "No gateway checked yet. Detection reads the Windows routing configuration.");
        top.add(gatewaySummary, BorderLayout.SOUTH);

        gatewayModel = resultModel(new String[] {"GATEWAY", "STATUS", "RTT (ms)",
                "RTT CHANGE", "LAST CHECKED", "METHOD"});
        JTable table = resultTable(gatewayModel,
                new int[] {150, 130, 100, 120, 150, 200});
        table.getColumnModel().getColumn(1).setCellRenderer(new DiagnosticStatusRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        detect.addActionListener(e -> {
            detect.setEnabled(false);
            runBackground(() -> {
                List<String> found = detectGateways();
                SwingUtilities.invokeLater(() -> {
                    if (found.isEmpty()) {
                        showMessage("No default gateway was detected on this computer.");
                    } else {
                        gatewayInput.setText(found.get(0));
                        gatewaySummary.setText("Detected gateway: " + String.join(", ", found));
                    }
                });
            }, () -> detect.setEnabled(true));
        });

        check.addActionListener(e -> {
            String ip = gatewayInput.getText().trim();
            if (!validIpv4(ip)) {
                showMessage("Enter a valid IPv4 gateway address.");
                return;
            }
            check.setEnabled(false);
            runBackground(() -> checkGateway(ip), () -> check.setEnabled(true));
        });

        gatewayMonitorButton.addActionListener(e -> toggleGatewayMonitor());

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        return page;
    }

    static class DiagnosticStatusRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            if (!selected) {
                label.setBackground(CARD);
                String status = String.valueOf(value).toUpperCase();
                label.setForeground(status.contains("FAIL") || status.equals("DOWN")
                        || status.equals("CLOSED") || status.equals("UNREACHABLE")
                        || status.equals("CRITICAL") ? RED
                        : status.contains("WARN") || status.equals("FILTERED")
                        || status.equals("NO PTR") ? AMBER
                        : status.contains("INCONCLUSIVE") || status.contains("NOT TESTED")
                        || status.equals("UNKNOWN") ? PURPLE : GREEN);
            }
            return label;
        }
    }

    // ---------------- PHASE 3 DIAGNOSTIC ENGINE ----------------

    static final class ParsedTarget {
        final String host;
        final int port;

        ParsedTarget(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    private static double elapsedMs(long startNanos) {
        return (System.nanoTime() - startNanos) / 1_000_000.0;
    }

    private static String formatMs(double millis) {
        return String.format("%.1f", millis);
    }

    private static void recordDiagnostic(DiagnosticResult result) {
        diagnosticHistory.add(result);
        while (diagnosticHistory.size() > MAX_DIAGNOSTIC_HISTORY) diagnosticHistory.poll();
        persistDiagnostic(result);
        if (diagnosticHistoryModel != null) {
            SwingUtilities.invokeLater(() -> {
                diagnosticHistoryModel.addRow(result.row());
                while (diagnosticHistoryModel.getRowCount() > MAX_DIAGNOSTIC_HISTORY) {
                    diagnosticHistoryModel.removeRow(0);
                }
            });
        }
    }

    private static int firstOpenPort(String host, int[] ports, int timeoutMs) {
        for (int port : ports) {
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(host, port), timeoutMs);
                return port;
            } catch (IOException ignored) {
                // Try the next observed service port.
            }
        }
        return -1;
    }

    private static DiagnosticResult testConnectivity(String target) {
        long begin = System.nanoTime();
        String status = "UNREACHABLE";
        String detail = "No ICMP reply and no tested TCP port accepted a connection";
        String suggestion = "Check the address, routing, and firewall rules";

        try {
            InetAddress address = InetAddress.getByName(target);
            boolean icmpReply = address.isReachable(CONNECTIVITY_TIMEOUT_MS);
            if (icmpReply) {
                status = "REACHABLE";
                detail = "ICMP echo reply received from " + address.getHostAddress();
                suggestion = "Host is responding on the network";
            } else {
                int openPort = firstOpenPort(target, DISCOVERY_PORTS, CONNECTIVITY_TIMEOUT_MS);
                if (openPort > 0) {
                    status = "REACHABLE";
                    detail = "ICMP blocked; TCP port " + openPort + " accepted a connection";
                    suggestion = "Ping may be filtered; TCP connectivity is working";
                } else {
                    status = "FILTERED";
                    detail = "No ICMP reply and no tested TCP port answered";
                    suggestion = "Host may be offline or its traffic may be filtered";
                }
            }
        } catch (UnknownHostException e) {
            status = "DNS FAIL";
            detail = "Could not resolve the target name";
            suggestion = "Check the hostname or the configured DNS server";
        } catch (IOException e) {
            status = "ERROR";
            detail = e.getClass().getSimpleName() + ": " + e.getMessage();
            suggestion = "Check the target and try again";
        }

        DiagnosticResult result = new DiagnosticResult("CONNECTIVITY", target, status,
                elapsedMs(begin), detail, suggestion);
        addTableRow(connectivityModel, new Object[] {result.time, result.target, result.status,
                formatMs(result.responseMs), result.detail, result.suggestion});
        recordDiagnostic(result);
        return result;
    }

    private static DiagnosticResult resolveDns(String query, boolean reverse) {
        long begin = System.nanoTime();
        String status = "DNS FAIL";
        String resolved = "—";
        String detail = "Name resolution failed";
        String suggestion = "Check the query, hosts file and configured DNS server";

        try {
            if (reverse) {
                if (!validIpv4(query) && !query.contains(":")) {
                    throw new IllegalArgumentException("Reverse lookup needs an IP address");
                }
                InetAddress address = InetAddress.getByName(query);
                String name = address.getHostName();
                resolved = name == null || name.trim().isEmpty() ? "—" : name;
                if ("—".equals(resolved) || resolved.equals(query)) {
                    status = "NO PTR";
                    detail = "No reverse DNS name was returned";
                    suggestion = "A PTR record may not be configured for this address";
                } else {
                    status = "OK";
                    detail = "Reverse name resolved";
                    suggestion = "PTR record answered successfully";
                }
            } else {
                InetAddress[] addresses = InetAddress.getAllByName(query);
                StringJoiner joiner = new StringJoiner(", ");
                for (InetAddress address : addresses) joiner.add(address.getHostAddress());
                resolved = joiner.toString();
                status = "OK";
                detail = addresses.length + " address(es) returned";
                suggestion = "Name resolved by DNS or the local hosts file";
            }
        } catch (IllegalArgumentException e) {
            status = "INVALID";
            detail = e.getMessage();
            suggestion = "Enter a domain name, or an IP address for reverse lookup";
        } catch (UnknownHostException e) {
            status = "DNS FAIL";
            detail = "No address was returned for " + query;
            suggestion = "Check spelling or try another DNS resolver";
        }

        DiagnosticResult result = new DiagnosticResult("DNS", query, status,
                elapsedMs(begin), detail, suggestion);
        addTableRow(dnsModel, new Object[] {result.time, result.target, resolved,
                formatMs(result.responseMs), result.status, result.detail});
        recordDiagnostic(result);
        return result;
    }

    private static boolean validHost(String host) {
        if (host == null || host.trim().isEmpty()) return false;
        return validIpv4(host) || host.matches("[A-Za-z0-9.-]+");
    }

    private static ParsedTarget readPortTarget() {
        if (!portAuthorized.isSelected()) {
            showMessage("Confirm that you are authorized to test this target first.");
            return null;
        }
        String host = portHost.getText().trim();
        if (!validHost(host)) {
            showMessage("Enter a valid hostname or IPv4 address.");
            return null;
        }
        int port;
        try {
            port = Integer.parseInt(portNumber.getText().trim());
        } catch (NumberFormatException e) {
            showMessage("Port must be a number between 1 and 65535.");
            return null;
        }
        if (port < 1 || port > 65535) {
            showMessage("Port must be between 1 and 65535.");
            return null;
        }
        return new ParsedTarget(host, port);
    }

    private static DiagnosticResult checkPort(String host, int port, MonitoredPort entry) {
        long begin = System.nanoTime();
        String status;
        String detail;
        String suggestion;

        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), PORT_TIMEOUT_MS);
            status = "OPEN";
            detail = "TCP connection accepted";
            suggestion = port == TCP_PORT
                    ? "NetWatch registration port is listening"
                    : "A service accepted a connection on this port";
        } catch (SocketTimeoutException e) {
            status = "FILTERED";
            detail = "Connection attempt timed out";
            suggestion = "A firewall may be dropping traffic to this port";
        } catch (UnknownHostException e) {
            status = "DNS FAIL";
            detail = "Could not resolve " + host;
            suggestion = "Check the hostname or DNS settings";
        } catch (IOException e) {
            status = "CLOSED";
            detail = e.getClass().getSimpleName() + ": " + e.getMessage();
            suggestion = "No service accepted a connection on this port";
        }

        double millis = elapsedMs(begin);
        DiagnosticResult result = new DiagnosticResult("PORT", host + ":" + port, status,
                millis, detail, suggestion);

        if (entry != null) {
            entry.status = status;
            entry.responseTime = millis;
            entry.lastChecked = LocalTime.now().format(CLOCK);
            SwingUtilities.invokeLater(() -> updatePortRow(entry));
        }

        recordDiagnostic(result);
        return result;
    }

    private static void addMonitoredPort() {
        ParsedTarget target = readPortTarget();
        if (target == null) return;

        for (MonitoredPort entry : monitoredPorts.values()) {
            if (entry.host.equals(target.host) && entry.port == target.port) {
                showMessage("That host and port are already being watched.");
                return;
            }
        }

        int id = portCounter.incrementAndGet();
        MonitoredPort entry = new MonitoredPort(id, target.host, target.port);
        monitoredPorts.put(id, entry);
        addTableRow(portModel, new Object[] {id, target.host, target.port,
                "CHECKING", "—", "Queued"});

        ScheduledFuture<?> task = diagnosticExecutor.scheduleAtFixedRate(() -> {
            if (shuttingDown.get() == 0) checkPort(entry.host, entry.port, entry);
        }, 0, MONITOR_INTERVAL_SECONDS, TimeUnit.SECONDS);
        entry.task = task;
        log("PORT WATCH ADDED: " + target.host + ":" + target.port);
    }

    private static void updatePortRow(MonitoredPort entry) {
        if (portModel == null) return;
        for (int i = 0; i < portModel.getRowCount(); i++) {
            Object value = portModel.getValueAt(i, 0);
            if (value instanceof Number && ((Number) value).intValue() == entry.id) {
                portModel.setValueAt(entry.status, i, 3);
                portModel.setValueAt(formatMs(entry.responseTime), i, 4);
                portModel.setValueAt(entry.lastChecked, i, 5);
                return;
            }
        }
    }

    private static void removeMonitoredPort(JTable table) {
        int selected = table.getSelectedRow();
        if (selected < 0) {
            showMessage("Select a watched port to remove.");
            return;
        }
        int row = table.convertRowIndexToModel(selected);
        int id = ((Number) portModel.getValueAt(row, 0)).intValue();
        MonitoredPort removed = monitoredPorts.remove(id);
        if (removed != null && removed.task != null) removed.task.cancel(true);
        portModel.removeRow(row);
        log("PORT WATCH REMOVED: ID " + id);
    }

    private static boolean validWebsiteUrl(String url) {
        if (url == null || url.trim().isEmpty()) return false;
        try {
            URI uri = URI.create(url.trim());
            String scheme = uri.getScheme();
            return scheme != null
                    && (scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
                    && uri.getHost() != null
                    && !uri.getHost().trim().isEmpty();
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static DiagnosticResult checkWebsite(MonitoredWebsite site) {
        long begin = System.nanoTime();
        String status;
        String detail;
        String suggestion;
        HttpURLConnection connection = null;

        try {
            connection = (HttpURLConnection) URI.create(site.url).toURL().openConnection();
            connection.setRequestMethod(site.method);
            connection.setConnectTimeout(WEB_TIMEOUT_MS);
            connection.setReadTimeout(WEB_TIMEOUT_MS);
            connection.setInstanceFollowRedirects(true);

            int code = connection.getResponseCode();
            site.statusCode = code;
            site.available = code >= 200 && code < 400;
            if (site.available) {
                status = "AVAILABLE";
                detail = "HTTP " + code + " " + connection.getResponseMessage();
                suggestion = "Endpoint responded successfully";
                site.failures = 0;
            } else {
                status = "HTTP ERROR";
                detail = "HTTP " + code + " " + connection.getResponseMessage();
                suggestion = code >= 500
                        ? "Server-side error reported by the remote service"
                        : "Check the path, authentication and request method";
                site.failures++;
            }
        } catch (Exception e) {
            status = "UNREACHABLE";
            detail = e.getClass().getSimpleName() + ": " + e.getMessage();
            suggestion = "Check the URL, DNS, firewall or proxy settings";
            site.statusCode = 0;
            site.available = false;
            site.failures++;
        } finally {
            if (connection != null) connection.disconnect();
        }

        double millis = elapsedMs(begin);
        site.responseTime = millis;
        site.lastChecked = LocalTime.now().format(CLOCK);
        site.detail = detail;

        if (site.id > 0) {
            SwingUtilities.invokeLater(() -> updateWebsiteRow(site));
            if (!site.available && site.failures == REPEATED_FAILURE_LIMIT) {
                log("ALERT  •  WEBSITE FAILURES  •  " + site.url
                        + "  •  " + REPEATED_FAILURE_LIMIT + " consecutive checks");
            }
        }

        DiagnosticResult result = new DiagnosticResult("WEB", site.url, status,
                millis, detail, suggestion);
        recordDiagnostic(result);
        return result;
    }

    private static void addMonitoredWebsite() {
        String url = websiteUrl.getText().trim();
        if (!validWebsiteUrl(url)) {
            showMessage("Enter a full URL beginning with http:// or https://");
            return;
        }
        if (!websiteAuthorized.isSelected()) {
            showMessage("Confirm that you are authorized to monitor this target.");
            return;
        }
        String method = String.valueOf(websiteMethod.getSelectedItem());

        for (MonitoredWebsite site : monitoredWebsites.values()) {
            if (site.url.equals(url) && site.method.equals(method)) {
                showMessage("That URL and method are already being watched.");
                return;
            }
        }

        int id = websiteCounter.incrementAndGet();
        MonitoredWebsite site = new MonitoredWebsite(id, url, method);
        monitoredWebsites.put(id, site);
        addTableRow(websiteModel, new Object[] {id, url, method, "CHECKING",
                "—", "—", 0, "Queued", "Not checked yet"});

        ScheduledFuture<?> task = diagnosticExecutor.scheduleAtFixedRate(() -> {
            if (shuttingDown.get() == 0) checkWebsite(site);
        }, 0, MONITOR_INTERVAL_SECONDS, TimeUnit.SECONDS);
        site.task = task;
        log("WEBSITE WATCH ADDED: " + method + " " + url);
    }

    private static void updateWebsiteRow(MonitoredWebsite site) {
        if (websiteModel == null) return;
        for (int i = 0; i < websiteModel.getRowCount(); i++) {
            Object value = websiteModel.getValueAt(i, 0);
            if (value instanceof Number && ((Number) value).intValue() == site.id) {
                String availability = site.statusCode > 0
                        ? (site.available ? "AVAILABLE" : "HTTP ERROR") : "UNREACHABLE";
                websiteModel.setValueAt(availability, i, 3);
                websiteModel.setValueAt(site.statusCode > 0 ? site.statusCode : "—", i, 4);
                websiteModel.setValueAt(formatMs(site.responseTime), i, 5);
                websiteModel.setValueAt(site.failures, i, 6);
                websiteModel.setValueAt(site.lastChecked, i, 7);
                websiteModel.setValueAt(site.detail, i, 8);
                return;
            }
        }
    }

    private static void removeMonitoredWebsite(JTable table) {
        int selected = table.getSelectedRow();
        if (selected < 0) {
            showMessage("Select a watched website to remove.");
            return;
        }
        int row = table.convertRowIndexToModel(selected);
        int id = ((Number) websiteModel.getValueAt(row, 0)).intValue();
        MonitoredWebsite removed = monitoredWebsites.remove(id);
        if (removed != null && removed.task != null) removed.task.cancel(true);
        websiteModel.removeRow(row);
        log("WEBSITE WATCH REMOVED: ID " + id);
    }

    private static DiagnosticResult checkGateway(String ip) {
        GatewayStatus state = gatewayStatuses.computeIfAbsent(ip, GatewayStatus::new);
        double previous = state.responseTime;
        long begin = System.nanoTime();

        boolean icmpReply = false;
        try {
            icmpReply = InetAddress.getByName(ip).isReachable(GATEWAY_TIMEOUT_MS);
        } catch (Exception ignored) {
            // A gateway may block ICMP; the TCP fallback below still gives a real result.
        }

        int openPort = -1;
        if (!icmpReply) {
            openPort = firstOpenPort(ip, DISCOVERY_PORTS, GATEWAY_TIMEOUT_MS);
        }

        String status = icmpReply || openPort > 0 ? "REACHABLE" : "UNREACHABLE";
        String detail = icmpReply ? "ICMP echo reply received"
                : openPort > 0 ? "ICMP blocked; TCP port " + openPort + " answered"
                : "No ICMP reply and no tested TCP port answered";
        String suggestion = status.equals("REACHABLE")
                ? "Gateway is responding on the local network"
                : "Check the gateway address, link and local firewall";

        double millis = elapsedMs(begin);
        state.status = status;
        state.responseTime = millis;
        state.delta = previous > 0 ? String.format("%+.1f ms", millis - previous) : "—";
        state.lastChecked = LocalTime.now().format(CLOCK);

        SwingUtilities.invokeLater(() -> {
            updateGatewayRow(state);
            if (gatewaySummary != null) {
                gatewaySummary.setText("Gateway " + ip + " — " + status
                        + " — " + formatMs(millis) + " ms — RTT change " + state.delta);
            }
        });

        DiagnosticResult result = new DiagnosticResult("GATEWAY", ip, status,
                millis, detail, suggestion);
        recordDiagnostic(result);
        return result;
    }

    private static void updateGatewayRow(GatewayStatus state) {
        if (gatewayModel == null) return;
        for (int i = 0; i < gatewayModel.getRowCount(); i++) {
            if (state.ip.equals(gatewayModel.getValueAt(i, 0))) {
                gatewayModel.setValueAt(state.status, i, 1);
                gatewayModel.setValueAt(formatMs(state.responseTime), i, 2);
                gatewayModel.setValueAt(state.delta, i, 3);
                gatewayModel.setValueAt(state.lastChecked, i, 4);
                gatewayModel.setValueAt("ICMP + TCP fallback", i, 5);
                return;
            }
        }
        gatewayModel.addRow(new Object[] {state.ip, state.status,
                formatMs(state.responseTime), state.delta, state.lastChecked,
                "ICMP + TCP fallback"});
    }

    private static void toggleGatewayMonitor() {
        if (gatewayMonitorTask != null && !gatewayMonitorTask.isDone()) {
            gatewayMonitorTask.cancel(true);
            gatewayMonitorTask = null;
            gatewayMonitorButton.setText("START MONITOR");
            gatewaySummary.setText("Gateway monitoring stopped.");
            log("Gateway monitoring stopped");
            return;
        }

        String ip = gatewayInput.getText().trim();
        if (!validIpv4(ip)) {
            showMessage("Enter a valid IPv4 gateway address before starting monitoring.");
            return;
        }

        GatewayStatus state = gatewayStatuses.computeIfAbsent(ip, GatewayStatus::new);
        SwingUtilities.invokeLater(() -> updateGatewayRow(state));

        gatewayMonitorTask = diagnosticExecutor.scheduleAtFixedRate(() -> {
            if (shuttingDown.get() == 0) checkGateway(ip);
        }, 0, MONITOR_INTERVAL_SECONDS, TimeUnit.SECONDS);
        gatewayMonitorButton.setText("STOP MONITOR");
        gatewaySummary.setText("Monitoring gateway " + ip
                + " every " + MONITOR_INTERVAL_SECONDS + " seconds.");
        log("Gateway monitoring started for " + ip);
    }

    // ---------------- PHASE 4 PANELS ----------------

    private static JPanel createTopologyPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Network topology"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Nodes and links are drawn only from registration, heartbeat, gateway and discovery observations"));

        JButton refresh = actionButton("REFRESH TOPOLOGY");
        refresh.addActionListener(e -> {
            refresh.setEnabled(false);
            runBackground(() -> {
                detectedGateways = detectGateways();
                refreshTopology();
            }, () -> refresh.setEnabled(true));
        });

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(refresh);

        topologySummary = smallText(
                "Registered clients are linked to the server by TCP registration and UDP heartbeats.");

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);
        top.add(topologySummary, BorderLayout.SOUTH);

        topologyModel = resultModel(new String[] {"TYPE", "NODE / LINK",
                "DETAIL / EVIDENCE", "CLASSIFICATION"});
        JTable table = resultTable(topologyModel, new int[] {90, 195, 430, 140});

        JScrollPane tableScroll = new JScrollPane(table);
        styleScrollPane(tableScroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(13, 13, 13, 13));
        tableCard.add(tableScroll, BorderLayout.CENTER);

        topologyPanel = new TopologyPanel();
        topologyPanel.setPreferredSize(new Dimension(900, 330));
        JPanel graphCard = cardPanel();
        graphCard.setLayout(new BorderLayout());
        graphCard.setBorder(new EmptyBorder(13, 13, 13, 13));
        graphCard.add(topologyPanel, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, graphCard, tableCard);
        split.setResizeWeight(0.62);
        split.setDividerSize(7);
        split.setBorder(null);
        split.setBackground(BG);

        page.add(top, BorderLayout.NORTH);
        page.add(split, BorderLayout.CENTER);
        refreshTopology();
        return page;
    }

    private static JPanel createBandwidthPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Bandwidth measurement"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Real UDP throughput from a client to this server; no generator or invented speed"));
        heading.add(smallText("Run a client with: --name=Laptop-1 --bandwidth=1   (1 MB, max 2 MB)"));

        JButton clear = actionButton("CLEAR RESULTS");
        clear.addActionListener(e -> {
            bandwidthResults.clear();
            lastBandwidth.clear();
            bandwidthModel.setRowCount(0);
            bandwidthSummary.setText("Bandwidth results cleared. No test results in this session.");
            log("Bandwidth results cleared");
        });

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(clear);

        bandwidthSummary = smallText(
                "No throughput test yet. Start a client with --bandwidth=1 to measure a real transfer.");

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);
        top.add(bandwidthSummary, BorderLayout.SOUTH);

        bandwidthModel = resultModel(new String[] {"TIME", "CLIENT", "IP ADDRESS",
                "SENT (bytes)", "RECEIVED", "LOSS %", "THROUGHPUT (Mbps)",
                "DURATION (ms)", "PACKETS"});
        JTable table = resultTable(bandwidthModel,
                new int[] {75, 150, 135, 110, 100, 80, 145, 120, 85});

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        updateBandwidthTable();
        return page;
    }

    private static JPanel createFaultPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Fault detection"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Faults appear only when a real observation breaches a threshold, and resolve when it clears"));

        JButton refresh = actionButton("SCAN NOW");
        JButton acknowledge = actionButton("ACKNOWLEDGE");
        JButton clear = actionButton("CLEAR RESOLVED");
        refresh.addActionListener(e -> {
            refresh.setEnabled(false);
            runBackground(scanForFaultsSafe(), () -> refresh.setEnabled(true));
        });
        acknowledge.addActionListener(e -> acknowledgeSelectedFault());
        clear.addActionListener(e -> clearResolvedFaults());

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(refresh);
        controls.add(acknowledge);
        controls.add(clear);

        faultSummary = smallText("No active faults. Devices, diagnostics and monitored targets are checked every 5 seconds.");

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);
        top.add(faultSummary, BorderLayout.SOUTH);

        faultModel = resultModel(new String[] {"KEY", "FIRST SEEN", "LAST SEEN",
                "SEVERITY", "SOURCE", "TARGET", "SYMPTOM", "EVIDENCE",
                "STATUS", "RESOLVED"});
        JTable table = resultTable(faultModel,
                new int[] {170, 80, 80, 90, 135, 160, 180, 330, 105, 80});
        table.getColumnModel().getColumn(3).setCellRenderer(new FaultRenderer());
        table.getColumnModel().getColumn(8).setCellRenderer(new FaultRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        updateFaultTable();
        return page;
    }

    private static JPanel createRcaPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Root cause analysis"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Rule-based suggestions from observed faults and diagnostics; not proof"));
        heading.add(smallText("Always verify the recommended check before taking action."));

        JButton analyze = actionButton("ANALYZE FAULTS");
        analyze.addActionListener(e -> {
            analyze.setEnabled(false);
            runBackground(() -> { analyzeRootCauses(); }, () -> analyze.setEnabled(true));
        });

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(analyze);

        rcaSummary = smallText("No analysis yet. Faults are analysed automatically when detected.");

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);
        top.add(rcaSummary, BorderLayout.SOUTH);

        rcaModel = resultModel(new String[] {"TIME", "RELATED FAULT", "LIKELY CAUSE",
                "CONFIDENCE", "EVIDENCE", "RECOMMENDED CHECKS"});
        JTable table = resultTable(rcaModel,
                new int[] {75, 190, 230, 100, 360, 340});
        table.getColumnModel().getColumn(3).setCellRenderer(new ConfidenceRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        analyzeRootCauses();
        return page;
    }

    static class FaultRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            if (!selected) {
                label.setBackground(CARD);
                String text = String.valueOf(value).toUpperCase();
                label.setForeground(text.contains("CRITICAL") || text.contains("HIGH")
                        || text.equals("ACTIVE") || text.contains("UNREACHABLE")
                        ? RED : text.contains("MEDIUM") || text.equals("ACKNOWLEDGED")
                        || text.equals("OPEN") || text.contains("FILTER")
                        || text.contains("ERROR")
                        ? AMBER : text.contains("LOW") || text.equals("RESOLVED")
                        ? GREEN : TEXT);
            }
            return label;
        }
    }

    static class ConfidenceRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            if (!selected) {
                label.setBackground(CARD);
                String text = String.valueOf(value).toUpperCase();
                label.setForeground(text.equals("HIGH") ? GREEN
                        : text.equals("MEDIUM") ? AMBER : MUTED);
            }
            return label;
        }
    }

    /** Custom graph. All node/link content comes from the current observation snapshot. */
    static class TopologyPanel extends JPanel {
        private volatile TopologySnapshot snapshot = new TopologySnapshot();

        TopologyPanel() {
            setOpaque(false);
            setToolTipText("");
        }

        void setSnapshot(TopologySnapshot next) {
            this.snapshot = next;
            SwingUtilities.invokeLater(this::repaint);
        }

        @Override
        protected void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            try {
                g.setRenderingHint(RenderingHints.KEY_ANTIALIASING,
                        RenderingHints.VALUE_ANTIALIAS_ON);
                int w = getWidth(), h = getHeight();
                g.setColor(CARD);
                g.fillRoundRect(0, 0, Math.max(1, w - 1), Math.max(1, h - 1), 18, 18);
                g.setColor(GRID);
                g.drawRoundRect(0, 0, Math.max(1, w - 1), Math.max(1, h - 1), 18, 18);

                TopologySnapshot snap = snapshot;
                if (snap == null || snap.nodes.isEmpty()) {
                    g.setColor(MUTED);
                    g.setFont(regular);
                    g.drawString("No topology data available.", 24, 36);
                    return;
                }

                layoutNodes(snap, w, h);

                for (TopologyLink link : snap.links) {
                    TopologyNode from = snap.find(link.from);
                    TopologyNode to = snap.find(link.to);
                    if (from == null || to == null) continue;

                    g.setStroke(link.inferred
                            ? new BasicStroke(1.4f, BasicStroke.CAP_BUTT,
                            BasicStroke.JOIN_BEVEL, 0, new float[] {6, 5}, 0)
                            : new BasicStroke(2f));
                    g.setColor(link.inferred ? AMBER : PURPLE);
                    int x1 = from.x + from.width / 2;
                    int y1 = from.y + from.height / 2;
                    int x2 = to.x + to.width / 2;
                    int y2 = to.y + to.height / 2;
                    g.drawLine(x1, y1, x2, y2);

                    g.setStroke(new BasicStroke(1f));
                    g.setFont(new Font(regular.getFamily(), Font.PLAIN, 9));
                    g.setColor(MUTED);
                    g.drawString(clip(link.label, 26),
                            (x1 + x2) / 2 - 52, (y1 + y2) / 2 - 4);
                }

                for (TopologyNode node : snap.nodes) {
                    Color accent = switch (node.kind) {
                        case "SERVER" -> PURPLE;
                        case "GATEWAY" -> BLUE;
                        case "CLIENT-OFFLINE" -> AMBER;
                        case "DISCOVERED" -> MINT;
                        default -> GREEN;
                    };
                    g.setStroke(new BasicStroke(1f));
                    g.setColor(accent);
                    g.fillRoundRect(node.x, node.y, node.width, node.height, 12, 12);
                    g.setColor(Color.WHITE);
                    g.setFont(new Font(regular.getFamily(), Font.BOLD, 11));
                    g.drawString(clip(node.label, 22), node.x + 10, node.y + 20);
                    g.setFont(new Font(regular.getFamily(), Font.PLAIN, 9));
                    g.drawString(clip(node.detail, 27), node.x + 10, node.y + 38);
                }
            } finally {
                g.dispose();
            }
        }

        @Override
        public String getToolTipText(MouseEvent event) {
            TopologySnapshot snap = snapshot;
            if (snap == null || event == null) return null;
            for (TopologyNode node : snap.nodes) {
                if (event.getX() >= node.x && event.getX() <= node.x + node.width
                        && event.getY() >= node.y && event.getY() <= node.y + node.height) {
                    return "<html><b>" + html(node.label) + "</b><br>"
                            + html(node.kind) + "<br>" + html(node.detail) + "</html>";
                }
            }
            return null;
        }

        private void layoutNodes(TopologySnapshot snap, int w, int h) {
            int nodeW = 158, nodeH = 52;
            TopologyNode server = snap.find("server");
            if (server != null) {
                server.x = Math.max(20, w / 2 - nodeW / 2);
                server.y = 28;
            }

            List<TopologyNode> gateways = new ArrayList<>();
            List<TopologyNode> clients = new ArrayList<>();
            List<TopologyNode> discovered = new ArrayList<>();
            for (TopologyNode node : snap.nodes) {
                if ("GATEWAY".equals(node.kind)) gateways.add(node);
                else if ("CLIENT".equals(node.kind) || "CLIENT-OFFLINE".equals(node.kind)) clients.add(node);
                else if ("DISCOVERED".equals(node.kind)) discovered.add(node);
            }

            int spacing = nodeW + 22;
            int startX = Math.max(20, w / 2 - gateways.size() * spacing / 2 + 11);
            for (int i = 0; i < gateways.size(); i++) {
                gateways.get(i).x = startX + i * spacing;
                gateways.get(i).y = 100;
            }

            int availableHeight = Math.max(nodeH + 12, h - 190);
            int perColumn = Math.max(1, availableHeight / (nodeH + 18));
            int leftX = 40;
            int rightX = Math.max(40, w - 40 - nodeW);
            for (int i = 0; i < clients.size(); i++) {
                TopologyNode node = clients.get(i);
                node.x = leftX + (i / perColumn) * (nodeW + 20);
                node.y = 160 + (i % perColumn) * (nodeH + 18);
            }
            for (int i = 0; i < discovered.size(); i++) {
                TopologyNode node = discovered.get(i);
                node.x = rightX - (i / perColumn) * (nodeW + 20);
                node.y = 160 + (i % perColumn) * (nodeH + 18);
            }
        }

        private String clip(String value, int max) {
            if (value == null) return "";
            return value.length() <= max ? value : value.substring(0, max - 1) + "…";
        }

        private String html(String value) {
            return String.valueOf(value).replace("&", "&amp;").replace("<", "&lt;");
        }
    }

    // ---------------- PHASE 4 ENGINE ----------------

    private static void refreshTopology() {
        TopologySnapshot snapshot = buildTopologySnapshot();
        topologySnapshot = snapshot;
        if (topologyPanel != null) topologyPanel.setSnapshot(snapshot);

        SwingUtilities.invokeLater(() -> {
            if (topologyModel == null) return;
            topologyModel.setRowCount(0);
            for (TopologyNode node : snapshot.nodes) {
                topologyModel.addRow(new Object[] {node.kind, node.label,
                        node.detail, "Node"});
            }
            for (TopologyLink link : snapshot.links) {
                TopologyNode from = snapshot.find(link.from);
                TopologyNode to = snapshot.find(link.to);
                if (from == null || to == null) continue;
                topologyModel.addRow(new Object[] {"LINK",
                        from.label + " → " + to.label, link.label,
                        link.inferred ? "Inferred" : "Observed"});
            }
            if (topologySummary != null) topologySummary.setText(snapshot.summary);
        });
    }

    private static TopologySnapshot buildTopologySnapshot() {
        TopologySnapshot snapshot = new TopologySnapshot();
        snapshot.nodes.add(new TopologyNode("server", "NetWatch Server",
                "TCP 5000  •  UDP 5001", "SERVER"));

        List<String> gateways = new ArrayList<>();
        for (String gateway : detectedGateways) {
            if (!gateways.contains(gateway)) gateways.add(gateway);
        }
        for (String ip : gateways) {
            snapshot.nodes.add(new TopologyNode("gw:" + ip, "Gateway " + ip,
                    "Default gateway from ipconfig", "GATEWAY"));
            snapshot.links.add(new TopologyLink("server", "gw:" + ip,
                    "default route (ipconfig)", true));
        }

        for (DeviceInfo device : devices.values()) {
            synchronized (device) {
                String key = "dev:" + device.id;
                String detail = device.ip + "  •  "
                        + (device.online ? "ONLINE" : "OFFLINE")
                        + "  •  health " + device.healthScore();
                snapshot.nodes.add(new TopologyNode(key, device.name, detail,
                        device.online ? "CLIENT" : "CLIENT-OFFLINE"));
                snapshot.links.add(new TopologyLink("server", key,
                        device.online ? "TCP registration + UDP heartbeat"
                                : "registered; heartbeat timed out", !device.online));
            }
        }

        List<DiscoveredDevice> observed = new ArrayList<>();
        synchronized (discoveredDevices) {
            observed.addAll(discoveredDevices);
        }
        for (DiscoveredDevice device : observed) {
            String key = "dis:" + device.ip;
            if (snapshot.find(key) != null) continue;
            boolean registered = gateways.contains(device.ip);
            for (DeviceInfo known : devices.values()) {
                if (known.ip.equals(device.ip)) {
                    registered = true;
                    break;
                }
            }
            if (registered) continue;
            String detail = ("Not resolved".equals(device.hostname) ? device.ip : device.hostname)
                    + "  •  " + device.mac + "  •  " + device.reachability;
            snapshot.nodes.add(new TopologyNode(key, device.ip, detail, "DISCOVERED"));

            String gatewayKey = null;
            for (String ip : gateways) {
                if (device.ip.equals(ip)) gatewayKey = "gw:" + ip;
            }
            if (gatewayKey == null && !gateways.isEmpty()) gatewayKey = "gw:" + gateways.get(0);
            if (gatewayKey != null && snapshot.find(gatewayKey) != null) {
                snapshot.links.add(new TopologyLink(gatewayKey, key,
                        device.relation, true));
            } else {
                snapshot.links.add(new TopologyLink("server", key,
                        device.relation, true));
            }
        }

        snapshot.summary = "Observed " + snapshot.nodes.size() + " node(s) and "
                + snapshot.links.size() + " evidence link(s). Registered clients use real "
                + "TCP/UDP sessions; gateway and discovery links are marked inferred."
                + (observed.isEmpty() ? " Run authorized discovery to add observed neighbours."
                : " Authorized discovery observations included.");
        return snapshot;
    }

    private static String formatBytes(long bytes) {
        return bytes >= 1024 * 1024
                ? String.format(Locale.US, "%.2f MB", bytes / 1048576.0)
                : String.format(Locale.US, "%.1f KB", bytes / 1024.0);
    }

    private static void recordBandwidth(BandwidthResult result) {
        bandwidthResults.add(result);
        while (bandwidthResults.size() > MAX_FAULT_HISTORY) bandwidthResults.poll();
        lastBandwidth.put(result.ip, result);
        persistBandwidth(result);

        String status = result.loss > 10 ? "DEGRADED" : "OK";
        String detail = String.format(Locale.US,
                "%.2f Mbps, %.1f%% loss, %d packets over %s",
                result.mbps, result.loss, result.packets, formatBytes(result.receivedBytes));
        String suggestion = result.loss > 10
                ? "Repeat the test; check congestion, interference or firewall drops."
                : "Measured UDP path delivered the explicit test burst.";

        updateBandwidthTable();
        if (bandwidthSummary != null) {
            SwingUtilities.invokeLater(() -> bandwidthSummary.setText(
                    "Last test: " + result.client + " (" + result.ip + ") — "
                            + String.format(Locale.US, "%.2f Mbps", result.mbps)
                            + " — " + String.format(Locale.US, "%.1f%%", result.loss) + " loss."));
        }
        recordDiagnostic(new DiagnosticResult("BANDWIDTH", result.ip, status,
                result.durationMs, detail, suggestion));
        log("BANDWIDTH RESULT  •  " + result.client + "  •  "
                + String.format(Locale.US, "%.2f Mbps", result.mbps) + "  •  "
                + String.format(Locale.US, "%.1f%%", result.loss) + " loss");
    }

    private static void updateBandwidthTable() {
        if (bandwidthModel == null) return;
        SwingUtilities.invokeLater(() -> {
            bandwidthModel.setRowCount(0);
            for (BandwidthResult result : bandwidthResults) {
                bandwidthModel.addRow(result.row());
            }
        });
    }

    private static Runnable scanForFaultsSafe() {
        return () -> {
            try {
                scanForFaults();
            } catch (Exception e) {
                log("FAULT SCAN ERROR: " + e.getMessage());
            }
        };
    }

    private static void startFaultScanning() {
        faultScanTask = diagnosticExecutor.scheduleAtFixedRate(() -> {
            if (shuttingDown.get() != 0) return;
            try {
                scanForFaults();
            } catch (Exception e) {
                log("FAULT SCAN ERROR: " + e.getMessage());
            }
        }, 0, FAULT_SCAN_INTERVAL_MS, TimeUnit.MILLISECONDS);
    }

    private static boolean noteFault(Set<String> seen, String key, String severity,
                                     String source, String target, String symptom,
                                     String evidence) {
        seen.add(key);
        return upsertFault(key, severity, source, target, symptom, evidence);
    }

    private static boolean upsertFault(String key, String severity, String source,
                                       String target, String symptom, String evidence) {
        Fault fault = faults.get(key);
        if (fault == null || "RESOLVED".equals(fault.status)) {
            Fault fresh = new Fault(key, severity, source, target, symptom, evidence);
            faults.put(key, fresh);
            faultHistory.add(fresh);
            while (faultHistory.size() > MAX_FAULT_HISTORY) faultHistory.poll();
            log("FAULT DETECTED  •  " + severity + "  •  " + symptom + "  •  " + target);
            return true;
        }

        fault.lastTime = LocalTime.now().format(CLOCK);
        fault.lastEpoch = System.currentTimeMillis();
        fault.evidence = evidence;
        if (!"ACKNOWLEDGED".equals(fault.status)) fault.status = "ACTIVE";
        return false;
    }

    private static void scanForFaults() {
        Set<String> seen = new HashSet<>();
        boolean newFault = false;

        for (DeviceInfo device : devices.values()) {
            synchronized (device) {
                String key = "DEVICE|" + device.id;
                if (!device.online) {
                    String evidence = "Last heartbeat " + formatTimestamp(device.lastHeartbeat)
                            + "; timeout " + HEARTBEAT_TIMEOUT_MS + " ms";
                    newFault |= noteFault(seen, key + "|OFFLINE", "CRITICAL",
                            "Heartbeat monitor", device.name,
                            "Device not responding", evidence);
                } else {
                    double loss = device.packetLoss();
                    int health = device.healthScore();
                    if (loss > 20) {
                        String evidence = String.format(Locale.US,
                                "Loss %.1f%% from %d received and %d missed heartbeats",
                                loss, device.packetsReceived, device.packetsLost);
                        newFault |= noteFault(seen, key + "|LOSS", "HIGH",
                                "Heartbeat monitor", device.name,
                                "High packet loss", evidence);
                    } else if (device.jitter > 100) {
                        String evidence = String.format(Locale.US,
                                "Heartbeat jitter %.1f ms", device.jitter);
                        newFault |= noteFault(seen, key + "|JITTER", "MEDIUM",
                                "Heartbeat monitor", device.name,
                                "High heartbeat jitter", evidence);
                    } else if (health < 50) {
                        String evidence = "Health score " + health
                                + "/100; loss " + String.format(Locale.US, "%.1f%%", loss)
                                + "; jitter " + String.format(Locale.US, "%.1f ms", device.jitter);
                        newFault |= noteFault(seen, key + "|HEALTH", "HIGH",
                                "Heartbeat monitor", device.name,
                                "Poor network health", evidence);
                    }
                }
            }
        }

        for (MonitoredPort port : monitoredPorts.values()) {
            String status = port.status;
            if ("CLOSED".equals(status) || "FILTERED".equals(status)
                    || "DNS FAIL".equals(status)) {
                String symptom = "CLOSED".equals(status) ? "Port closed"
                        : "FILTERED".equals(status) ? "Port filtered" : "Port host name unresolved";
                String severity = "CLOSED".equals(status) ? "HIGH" : "MEDIUM";
                String evidence = status + " at " + port.lastChecked
                        + "; response " + formatMs(port.responseTime) + " ms";
                newFault |= noteFault(seen, "PORT|" + port.id, severity,
                        "Port monitor", port.host + ":" + port.port, symptom, evidence);
            }
        }

        for (MonitoredWebsite site : monitoredWebsites.values()) {
            if (!site.available && site.failures > 0) {
                String severity = site.failures >= REPEATED_FAILURE_LIMIT ? "CRITICAL" : "HIGH";
                String symptom = site.statusCode > 0
                        ? "Website HTTP error" : "Website unreachable";
                String evidence = "HTTP " + (site.statusCode > 0 ? site.statusCode : "none")
                        + "; failures " + site.failures + "; " + site.detail;
                newFault |= noteFault(seen, "WEB|" + site.id, severity,
                        "Website monitor", site.url, symptom, evidence);
            }
        }

        for (GatewayStatus gateway : gatewayStatuses.values()) {
            if ("UNREACHABLE".equals(gateway.status)) {
                String evidence = "ICMP and TCP fallback failed at " + gateway.lastChecked;
                newFault |= noteFault(seen, "GATEWAY|" + gateway.ip, "CRITICAL",
                        "Gateway monitor", gateway.ip, "Gateway unreachable", evidence);
            }
        }

        Map<String, DiagnosticResult> latestDiagnostics = new LinkedHashMap<>();
        for (DiagnosticResult result : diagnosticHistory) {
            String category = result.category.toUpperCase();
            if (category.equals("PORT") || category.equals("WEB")
                    || category.equals("GATEWAY") || category.equals("SYSTEM")
                    || category.equals("BANDWIDTH")) continue;
            latestDiagnostics.put(category + "|" + result.target, result);
        }
        for (DiagnosticResult result : latestDiagnostics.values()) {
            String status = result.status.toUpperCase();
            boolean failed = status.contains("FAIL") || status.equals("UNREACHABLE")
                    || status.equals("FILTERED") || status.equals("HTTP ERROR")
                    || status.equals("ERROR");
            if (!failed) continue;

            String severity = status.contains("FAIL") || status.equals("UNREACHABLE")
                    || status.equals("HTTP ERROR") ? "HIGH" : "MEDIUM";
            String evidence = status + " in " + formatMs(result.responseMs)
                    + " ms; " + result.detail;
            newFault |= noteFault(seen,
                    "DIAG|" + result.category.toUpperCase() + "|" + result.target,
                    severity, "Diagnostic engine", result.target,
                    "Diagnostic check " + status.toLowerCase(), evidence);
        }

        for (BandwidthResult result : lastBandwidth.values()) {
            if (result.loss <= 10) continue;
            String evidence = String.format(Locale.US,
                    "Measured %.1f%% loss at %.2f Mbps over %d packets",
                    result.loss, result.mbps, result.packets);
            newFault |= noteFault(seen, "BANDWIDTH|" + result.ip, "MEDIUM",
                    "Bandwidth test", result.ip, "Bandwidth test packet loss", evidence);
        }

        for (Fault fault : faults.values()) {
            if (!seen.contains(fault.key) && !"RESOLVED".equals(fault.status)) {
                fault.status = "RESOLVED";
                fault.resolvedTime = LocalTime.now().format(CLOCK);
                fault.lastTime = fault.resolvedTime;
                fault.resolvedEpoch = System.currentTimeMillis();
                fault.lastEpoch = fault.resolvedEpoch;
                log("FAULT RESOLVED  •  " + fault.symptom + "  •  " + fault.target);
            }
        }

        syncIncidents();
        updateFaultTable();
        List<RcaFinding> findings = analyzeRootCauses();
        if (newFault && !findings.isEmpty()) {
            log("RCA  •  " + findings.get(0).likelyCause + "  •  "
                    + findings.get(0).evidence);
        }
    }

    private static void updateFaultTable() {
        if (faultModel == null) return;
        List<Fault> ordered = new ArrayList<>(faults.values());
        ordered.sort((a, b) -> {
            int bySeverity = severityRank(a.severity) - severityRank(b.severity);
            return bySeverity != 0 ? bySeverity : a.firstTime.compareTo(b.firstTime);
        });

        SwingUtilities.invokeLater(() -> {
            faultModel.setRowCount(0);
            for (Fault fault : ordered) faultModel.addRow(fault.row());
            if (faultSummary != null) {
                int active = 0, acknowledged = 0, resolved = 0;
                for (Fault fault : faults.values()) {
                    if ("ACTIVE".equals(fault.status)) active++;
                    else if ("ACKNOWLEDGED".equals(fault.status)) acknowledged++;
                    else if ("RESOLVED".equals(fault.status)) resolved++;
                }
                faultSummary.setText("Faults: " + active + " active, "
                        + acknowledged + " acknowledged, " + resolved
                        + " resolved. Re-scanned every 5 seconds.");
            }
        });
    }

    private static String joinSymptoms(Collection<String> symptoms) {
        String joined = String.join("; ", symptoms);
        return joined.length() > 180 ? joined.substring(0, 179) + "…" : joined;
    }

    private static int severityRank(String severity) {
        return switch (severity) {
            case "CRITICAL" -> 0;
            case "HIGH" -> 1;
            case "MEDIUM" -> 2;
            case "LOW" -> 3;
            default -> 4;
        };
    }

    private static int confidenceRank(String confidence) {
        return switch (confidence) {
            case "HIGH" -> 0;
            case "MEDIUM" -> 1;
            default -> 2;
        };
    }

    private static void acknowledgeSelectedFault() {
        if (faultModel == null || faultSummary == null) return;
        JTable table = findFaultTable();
        if (table == null || table.getSelectedRow() < 0) {
            showMessage("Select a fault row to acknowledge.");
            return;
        }
        int row = table.convertRowIndexToModel(table.getSelectedRow());
        String key = String.valueOf(faultModel.getValueAt(row, 0));
        Fault fault = faults.get(key);
        if (fault == null) return;
        if ("RESOLVED".equals(fault.status)) {
            showMessage("That fault has already resolved.");
            return;
        }
        fault.status = "ACKNOWLEDGED";
        fault.lastTime = LocalTime.now().format(CLOCK);
        updateFaultTable();
        log("FAULT ACKNOWLEDGED  •  " + fault.symptom + "  •  " + fault.target);
    }

    private static JTable findFaultTable() {
        if (faultModel == null || frame == null) return null;
        for (Component component : frame.getComponents()) {
            JTable found = findTable(component, faultModel);
            if (found != null) return found;
        }
        return null;
    }

    private static JTable findTable(Component component, DefaultTableModel model) {
        if (component instanceof JTable table && table.getModel() == model) return table;
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                JTable found = findTable(child, model);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static void clearResolvedFaults() {
        int removed = 0;
        List<String> resolvedKeys = new ArrayList<>();
        for (Map.Entry<String, Fault> entry : faults.entrySet()) {
            if ("RESOLVED".equals(entry.getValue().status)) {
                resolvedKeys.add(entry.getKey());
            }
        }
        for (String key : resolvedKeys) {
            if (faults.remove(key) != null) removed++;
        }
        updateFaultTable();
        log("Resolved fault rows cleared: " + removed);
    }

    private static DiagnosticResult lastDiagnosticFor(String category, String target) {
        DiagnosticResult latest = null;
        for (DiagnosticResult result : diagnosticHistory) {
            if (result.category.equalsIgnoreCase(category) && result.target.equals(target)) {
                latest = result;
            }
        }
        return latest;
    }

    private static int countOfflineDevices() {
        int count = 0;
        for (DeviceInfo device : devices.values()) {
            if (!device.online) count++;
        }
        return count;
    }

    private static boolean anyGatewayUnreachable() {
        for (GatewayStatus gateway : gatewayStatuses.values()) {
            if ("UNREACHABLE".equals(gateway.status)) return true;
        }
        return false;
    }

    private static String gatewayStatusText() {
        if (gatewayStatuses.isEmpty()) return "not checked";
        for (GatewayStatus gateway : gatewayStatuses.values()) {
            return gateway.status + " at " + gateway.lastChecked;
        }
        return "not checked";
    }

    private static String extractHost(String url) {
        try {
            String host = URI.create(url).getHost();
            return host == null || host.isEmpty() ? url : host;
        } catch (Exception e) {
            return url;
        }
    }

    private static List<RcaFinding> analyzeRootCauses() {
        List<RcaFinding> findings = new ArrayList<>();
        boolean gatewayDown = anyGatewayUnreachable();
        int offlineCount = countOfflineDevices();

        for (Fault fault : faults.values()) {
            if ("RESOLVED".equals(fault.status)) continue;
            String[] key = fault.key.split("\\|");

            if (fault.key.startsWith("DEVICE|") && key.length >= 3
                    && "OFFLINE".equals(key[2])) {
                int id = Integer.parseInt(key[1]);
                DeviceInfo device = devices.get(id);
                String name = device == null ? fault.target : device.name;
                if (gatewayDown) {
                    findings.add(new RcaFinding(fault.symptom + " — " + name,
                            "Gateway or local network path failure", "HIGH",
                            name + " is offline and the gateway is " + gatewayStatusText() + ".",
                            "Check the router/modem, local cable or Wi-Fi link first."));
                } else if (offlineCount >= 2) {
                    findings.add(new RcaFinding(fault.symptom + " — " + name,
                            "Shared network path or switch/uplink issue", "MEDIUM",
                            offlineCount + " registered devices are offline; gateway status: "
                                    + gatewayStatusText() + ".",
                            "Check the switch, access point, DHCP service and uplink."));
                } else {
                    findings.add(new RcaFinding(fault.symptom + " — " + name,
                            "Client process stopped or host-specific problem", "MEDIUM",
                            "Only this device is offline; gateway status: " + gatewayStatusText() + ".",
                            "Check the client process, device power and local firewall; "
                                    + "start Gateway Monitor to correlate."));
                }
            } else if (fault.key.startsWith("DEVICE|") && key.length >= 3) {
                int id = Integer.parseInt(key[1]);
                String jitterKey = "DEVICE|" + id + "|JITTER";
                String lossKey = "DEVICE|" + id + "|LOSS";
                Fault jitter = faults.get(jitterKey);
                Fault loss = faults.get(lossKey);
                if (jitter != null && !"RESOLVED".equals(jitter.status)
                        && loss != null && !"RESOLVED".equals(loss.status)) {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Congestion or wireless interference on the device path", "HIGH",
                            loss.evidence + " Also " + jitter.evidence + ".",
                            "Check Wi-Fi signal, switch port errors and competing traffic."));
                } else {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Local packet delivery problem", "MEDIUM",
                            fault.evidence,
                            "Repeat the heartbeat, inspect local links and firewall rules."));
                }
            } else if (fault.key.startsWith("PORT|")) {
                int colon = fault.target.lastIndexOf(':');
                String host = colon > 0 ? fault.target.substring(0, colon) : fault.target;
                DiagnosticResult connectivity = lastDiagnosticFor("CONNECTIVITY", host);
                if (connectivity != null && "REACHABLE".equals(connectivity.status)) {
                    boolean filtered = fault.symptom.toLowerCase().contains("filtered");
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            filtered ? "Firewall or ACL filtering" : "Service not listening",
                            filtered ? "HIGH" : "MEDIUM",
                            connectivity.detail + "; port evidence: " + fault.evidence,
                            filtered ? "Review firewall rules on the target and path."
                                    : "Check that the intended service is running and bound to this port."));
                } else {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Host or path unreachable", "MEDIUM",
                            fault.evidence + " No recent successful connectivity result for " + host + ".",
                            "Test the host address, routing and firewall before checking the service."));
                }
            } else if (fault.key.startsWith("WEB|")) {
                String host = extractHost(fault.target);
                DiagnosticResult dns = lastDiagnosticFor("DNS", host);
                if (dns != null && "DNS FAIL".equals(dns.status)) {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Name resolution failure", "HIGH",
                            dns.detail + "; web evidence: " + fault.evidence,
                            "Check the DNS resolver and the hostname spelling."));
                } else if (gatewayDown) {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Local gateway or link failure", "HIGH",
                            "Gateway is " + gatewayStatusText() + "; web evidence: " + fault.evidence,
                            "Restore local connectivity before investigating the remote service."));
                } else if (dns != null && "OK".equals(dns.status)) {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Remote service or path beyond the local gateway", "MEDIUM",
                            "DNS resolved " + host + "; gateway " + gatewayStatusText()
                                    + "; web evidence: " + fault.evidence,
                            "Try the URL from another network or check the provider status page."));
                } else {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Web service or downstream path issue", "LOW",
                            fault.evidence,
                            "Repeat the web check and test DNS and connectivity for " + host + "."));
                }
            } else if (fault.key.startsWith("GATEWAY|")) {
                findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                        "Local gateway or link failure", "HIGH",
                        fault.evidence,
                        "Check the router/modem, Ethernet cable or Wi-Fi association."));
            } else if (fault.key.startsWith("DIAG|CONNECTIVITY|")) {
                DiagnosticResult detail = lastDiagnosticFor("CONNECTIVITY", fault.target);
                String text = detail == null ? fault.evidence : detail.status + ": " + detail.detail;
                if (text.contains("FAIL")) {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Name resolution problem", "MEDIUM", text,
                            "Check hostname spelling and DNS configuration."));
                } else if (text.toUpperCase().contains("FILTER")) {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Firewall filtering connectivity probes", "MEDIUM", text,
                            "Confirm with the network owner whether ICMP/TCP probes are allowed."));
                } else {
                    findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                            "Host or network path unreachable", "MEDIUM", text,
                            "Check routing, firewall and whether the target is powered on."));
                }
            } else if (fault.key.startsWith("DIAG|DNS|")) {
                findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                        "DNS configuration or missing reverse record", "MEDIUM",
                        fault.evidence,
                        "Check the configured resolver; for reverse lookups confirm a PTR record exists."));
            } else if (fault.key.startsWith("BANDWIDTH|")) {
                findings.add(new RcaFinding(fault.symptom + " — " + fault.target,
                        "Lossy or congested measured path", "MEDIUM",
                        fault.evidence,
                        "Repeat the test; check Wi-Fi interference, switch errors and QoS limits."));
            }
        }

        findings.sort((a, b) -> {
            int byConfidence = confidenceRank(a.confidence) - confidenceRank(b.confidence);
            return byConfidence != 0 ? byConfidence : a.time.compareTo(b.time);
        });
        updateRcaTable(findings);
        return findings;
    }

    private static void updateRcaTable(List<RcaFinding> findings) {
        if (rcaModel == null) return;
        SwingUtilities.invokeLater(() -> {
            rcaModel.setRowCount(0);
            for (RcaFinding finding : findings) rcaModel.addRow(finding.row());
            if (rcaSummary != null) {
                rcaSummary.setText(findings.size()
                        + " suggestion(s) based on observed faults. Verify before acting.");
            }
        });
    }

    // ---------------- PHASE 5 PANELS ----------------

    private static JPanel createDoctorPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Network Doctor"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Guided local health check: listeners, gateway, DNS, devices, faults and measured bandwidth"));
        heading.add(smallText("Local checks only. No external host is scanned and no packet-loss simulation is used."));

        doctorRunButton = actionButton("RUN FULL DIAGNOSIS");
        doctorRunButton.addActionListener(e -> {
            doctorRunButton.setEnabled(false);
            doctorSummary.setText("Running doctor checks. ICMP and DNS checks may take a few seconds...");
            doctorSummary.setForeground(MUTED);
            runBackground(Server::runDoctorChecks, () -> doctorRunButton.setEnabled(true));
        });

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(doctorRunButton);

        doctorSummary = smallText("No diagnosis run yet. Click RUN FULL DIAGNOSIS to collect current evidence.");

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);
        top.add(doctorSummary, BorderLayout.SOUTH);

        doctorModel = resultModel(new String[] {"CHECK", "RESULT", "EVIDENCE", "ADVICE"});
        JTable table = resultTable(doctorModel, new int[] {200, 120, 430, 330});
        table.getColumnModel().getColumn(1).setCellRenderer(new DoctorStatusRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        return page;
    }

    private static JPanel createIncidentPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Incident management"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("One incident groups the active faults that share a target; it closes automatically when they clear"));

        JButton acknowledge = actionButton("ACKNOWLEDGE");
        JButton close = actionButton("CLOSE SELECTED");
        JButton clear = actionButton("CLEAR RESOLVED");
        acknowledge.addActionListener(e -> acknowledgeSelectedIncident());
        close.addActionListener(e -> closeSelectedIncident());
        clear.addActionListener(e -> clearResolvedIncidents());

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(acknowledge);
        controls.add(close);
        controls.add(clear);

        incidentSummary = smallText("No incidents yet. Fault Detection creates them automatically.");

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);
        top.add(incidentSummary, BorderLayout.SOUTH);

        incidentModel = resultModel(new String[] {"INCIDENT", "OPENED", "LAST SEEN",
                "CLOSED", "SEVERITY", "TARGET", "STATUS", "FAULTS", "SUMMARY"});
        JTable table = resultTable(incidentModel,
                new int[] {90, 80, 80, 80, 90, 175, 110, 75, 430});
        table.getColumnModel().getColumn(4).setCellRenderer(new FaultRenderer());
        table.getColumnModel().getColumn(6).setCellRenderer(new FaultRenderer());

        JScrollPane scroll = new JScrollPane(table);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(13, 13, 13, 13));
        card.add(scroll, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        updateIncidentTable();
        return page;
    }

    private static JPanel createReportsPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Session reports"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("In-memory session evidence: devices, faults, incidents, diagnostics, bandwidth and topology"));
        heading.add(smallText("Export CSV for spreadsheets or PDF for a printable summary. No payloads or credentials are collected."));

        JButton refresh = actionButton("REFRESH REPORT");
        JButton csv = actionButton("EXPORT CSV");
        JButton pdf = actionButton("EXPORT PDF");
        refresh.addActionListener(e -> refreshReport());
        csv.addActionListener(e -> exportReportCsv());
        pdf.addActionListener(e -> exportReportPdf());

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(refresh);
        controls.add(csv);
        controls.add(pdf);

        reportSummary = smallText("Report has not been generated yet.");

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);
        top.add(reportSummary, BorderLayout.SOUTH);

        reportPreview = new JTextArea();
        reportPreview.setEditable(false);
        reportPreview.setLineWrap(false);
        reportPreview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        reportPreview.setBackground(CARD);
        reportPreview.setForeground(TEXT);
        reportPreview.setCaretColor(PURPLE);
        reportPreview.setBorder(new EmptyBorder(14, 16, 14, 16));

        JScrollPane scroll = new JScrollPane(reportPreview);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout());
        card.setBorder(new EmptyBorder(4, 4, 4, 4));
        card.add(scroll, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        refreshReport();
        return page;
    }

    // ---------------- PHASE 7: CLIENT DIAGNOSTIC REPORTS ----------------

    private static JPanel createClientProblemsPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 14));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Client diagnostic problems"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Rule-engine findings from reports uploaded by NetWatch clients"));
        heading.add(smallText("A failed test is confirmed evidence; the listed cause is a possible explanation."));

        JButton refresh = actionButton("REFRESH");
        JButton open = actionButton("OPEN REPORT");
        JButton reports = primaryButton("ALL REPORTS");
        refresh.addActionListener(e -> refreshClientReportViews());
        open.addActionListener(e -> openSelectedProblemReport());
        reports.addActionListener(e -> { showPage("Reports"); if (reportsTabs != null) reportsTabs.setSelectedIndex(0); });
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 9, 0));
        actions.setOpaque(false);
        actions.add(refresh);
        actions.add(open);
        actions.add(reports);

        JPanel topRow = new JPanel(new BorderLayout(12, 0));
        topRow.setOpaque(false);
        topRow.add(heading, BorderLayout.WEST);
        topRow.add(actions, BorderLayout.EAST);

        JPanel stats = new JPanel(new GridLayout(1, 4, 14, 0));
        stats.setOpaque(false);
        stats.add(statCard("REPORTS RECEIVED", "0", "Validated uploads",
                PURPLE, "R", v -> diagnosticReportCount = v));
        stats.add(statCard("FAILED TESTS", "0", "Across all reports",
                RED, "!", v -> diagnosticFailedCount = v));
        stats.add(statCard("CRITICAL PROBLEMS", "0", "High-confidence findings",
                AMBER, "C", v -> diagnosticCriticalCount = v));
        stats.add(statCard("LAST UPLOAD", "—", "Device and time",
                MINT, "U", v -> diagnosticLastReport = v));
        diagnosticLastReport.setFont(new Font(regular.getFamily(), Font.BOLD, 15));

        diagnosticProblemModel = resultModel(new String[] {"REPORT", "DEVICE",
                "SEVERITY", "CONFIDENCE", "BASIS", "PROBLEM", "POSSIBLE CAUSE",
                "ACTION", "AFFECTED"});
        JTable problems = resultTable(diagnosticProblemModel,
                new int[] {145, 130, 85, 95, 135, 220, 250, 320, 140});
        problems.getColumnModel().getColumn(2).setCellRenderer(new FaultRenderer());
        problems.getColumnModel().getColumn(3).setCellRenderer(new ConfidenceRenderer());
        problems.getColumnModel().getColumn(4).setCellRenderer(new BasisRenderer());
        problems.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) openSelectedProblemReport();
            }
        });

        JScrollPane scroll = new JScrollPane(problems);
        styleScrollPane(scroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(12, 12, 12, 12));
        tableCard.add(scroll, BorderLayout.CENTER);

        diagnosticProblemSummary = smallText(
                "No client report has been received yet. Start a client, run diagnostics, then upload the report.");
        diagnosticProblemSummary.setBorder(new EmptyBorder(2, 4, 0, 0));

        JPanel north = new JPanel(new BorderLayout(0, 14));
        north.setOpaque(false);
        north.add(topRow, BorderLayout.NORTH);
        north.add(stats, BorderLayout.CENTER);
        north.add(diagnosticProblemSummary, BorderLayout.SOUTH);
        page.add(north, BorderLayout.NORTH);
        page.add(tableCard, BorderLayout.CENTER);
        refreshClientReportViews();
        return page;
    }

    // ---------------- INVESTIGATION VIEWS ----------------

    private static JPanel createServerInvestigationsPage() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Issue Investigation"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Investigation reports uploaded by NetWatch clients. Each report compares interfaces and protocol stages."));
        heading.add(smallText("Possible causes are hypotheses; the PASS/FAIL measurements are the confirmed evidence."));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actions.setOpaque(false);
        JButton refresh = actionButton("REFRESH");
        refresh.addActionListener(e -> refreshClientReportViews());
        JButton open = actionButton("OPEN RESULTS");
        open.addActionListener(e -> {
            ClientReport report = selectedServerInvestigation();
            if (report == null) {
                showMessage("Select an investigation row first.");
                return;
            }
            showPage("Investigation Results");
            if (serverInvestigationDetailBox != null) {
                serverInvestigationDetailBox.setSelectedItem(report.id + " · " + shortDevice(report.deviceName));
            }
        });
        actions.add(refresh);
        actions.add(open);

        serverInvestigationSummary = smallText("No investigation report received yet.");
        JPanel top = new JPanel(new BorderLayout(12, 6));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(serverInvestigationSummary, BorderLayout.CENTER);
        top.add(actions, BorderLayout.EAST);

        serverInvestigationModel = resultModel(new String[] {"INVESTIGATION", "DEVICE",
                "ISSUE", "CATEGORY", "TARGET", "FIRST FAILURE", "STATUS", "RECEIVED"});
        JTable table = new JTable(serverInvestigationModel);
        styleTable(table);
        table.setAutoCreateRowSorter(true);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        int[] widths = {190, 130, 250, 150, 175, 185, 100, 165};
        for (int i = 0; i < widths.length; i++)
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        table.getColumnModel().getColumn(6).setCellRenderer(new DiagnosticStatusRenderer());
        serverInvestigationTable = table;
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) updateServerInvestigationPreview();
        });
        JScrollPane tableScroll = new JScrollPane(table);
        styleScrollPane(tableScroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(10, 10, 10, 10));
        tableCard.add(tableScroll, BorderLayout.CENTER);

        serverInvestigationPreview = new JTextArea();
        serverInvestigationPreview.setEditable(false);
        serverInvestigationPreview.setLineWrap(false);
        serverInvestigationPreview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        serverInvestigationPreview.setBackground(new Color(0xFB, 0xFA, 0xFF));
        serverInvestigationPreview.setForeground(TEXT);
        serverInvestigationPreview.setCaretColor(PURPLE);
        serverInvestigationPreview.setBorder(new EmptyBorder(12, 14, 12, 14));
        JScrollPane previewScroll = new JScrollPane(serverInvestigationPreview);
        styleScrollPane(previewScroll);
        JPanel previewCard = cardPanel();
        previewCard.setLayout(new BorderLayout(0, 6));
        previewCard.setBorder(new EmptyBorder(12, 14, 12, 14));
        previewCard.add(sectionTitleSmall("INVESTIGATION PREVIEW"), BorderLayout.NORTH);
        previewCard.add(previewScroll, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableCard, previewCard);
        split.setBorder(null);
        split.setOpaque(false);
        split.setResizeWeight(0.58);
        split.setDividerSize(8);

        page.add(top, BorderLayout.NORTH);
        page.add(split, BorderLayout.CENTER);
        refreshServerInvestigationViews();
        return page;
    }

    private static JPanel createServerInvestigationResultsPage() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Investigation Results"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Choose an uploaded investigation to review its interfaces, stage comparison and evidence."));

        serverInvestigationDetailBox = new JComboBox<>();
        styleCombo(serverInvestigationDetailBox);
        serverInvestigationDetailBox.setPreferredSize(new Dimension(420, 30));
        serverInvestigationDetailBox.addActionListener(e -> updateServerInvestigationDetail());
        JPanel chooser = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        chooser.setOpaque(false);
        chooser.add(new JLabel("Investigation:"));
        chooser.add(serverInvestigationDetailBox);
        JButton refresh = actionButton("REFRESH");
        refresh.addActionListener(e -> refreshClientReportViews());
        chooser.add(refresh);

        JPanel top = new JPanel(new BorderLayout(0, 6));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(chooser, BorderLayout.SOUTH);

        serverInvestigationDetailArea = new JTextArea();
        serverInvestigationDetailArea.setEditable(false);
        serverInvestigationDetailArea.setLineWrap(false);
        serverInvestigationDetailArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        serverInvestigationDetailArea.setBackground(new Color(0xFB, 0xFA, 0xFF));
        serverInvestigationDetailArea.setForeground(TEXT);
        serverInvestigationDetailArea.setCaretColor(PURPLE);
        serverInvestigationDetailArea.setBorder(new EmptyBorder(12, 14, 12, 14));
        JScrollPane scroll = new JScrollPane(serverInvestigationDetailArea);
        styleScrollPane(scroll);
        JPanel card = cardPanel();
        card.setLayout(new BorderLayout(0, 6));
        card.setBorder(new EmptyBorder(12, 14, 12, 14));
        card.add(sectionTitleSmall("DETAILED RESULT"), BorderLayout.NORTH);
        card.add(scroll, BorderLayout.CENTER);

        page.add(top, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER);
        refreshServerInvestigationViews();
        return page;
    }

    private static ClientReport selectedServerInvestigation() {
        if (serverInvestigationTable == null || serverInvestigationTable.getSelectedRow() < 0) {
            return null;
        }
        int row = serverInvestigationTable.convertRowIndexToModel(
                serverInvestigationTable.getSelectedRow());
        String id = String.valueOf(serverInvestigationModel.getValueAt(row, 0));
        for (ClientReport report : clientReports)
            if (report.id.equals(id)) return report;
        return null;
    }

    private static void refreshServerInvestigationViews() {
        if (serverInvestigationModel == null && serverInvestigationDetailBox == null) return;
        List<ClientReport> investigations = new ArrayList<>();
        for (ClientReport report : orderedClientReports()) if (report.isInvestigation()) investigations.add(report);
        SwingUtilities.invokeLater(() -> {
            if (serverInvestigationModel != null) {
                serverInvestigationModel.setRowCount(0);
                int critical = 0;
                for (ClientReport report : investigations) {
                    serverInvestigationModel.addRow(new Object[] {report.investigationId.isBlank() ? report.id : report.investigationId,
                            report.deviceName, report.issueDescription, report.issueCategory,
                            report.issueTarget, report.firstFailureStage, report.overallStatus, report.receivedAt});
                    if ("CRITICAL".equalsIgnoreCase(report.overallStatus)) critical++;
                }
                if (serverInvestigationSummary != null) {
                    serverInvestigationSummary.setText(investigations.size() + " investigation report(s) stored"
                            + (investigations.isEmpty() ? "" : " · " + critical + " critical")
                            + " · " + clientReports.size() + " total report(s)");
                    serverInvestigationSummary.setForeground(critical > 0 ? RED : MUTED);
                }
            }
            if (serverInvestigationDetailBox != null) {
                Object selected = serverInvestigationDetailBox.getSelectedItem();
                serverInvestigationDetailBox.removeAllItems();
                for (ClientReport report : investigations) {
                    serverInvestigationDetailBox.addItem(report.id + " · " + shortDevice(report.deviceName));
                }
                if (selected != null) {
                    for (int i = 0; i < serverInvestigationDetailBox.getItemCount(); i++) {
                        if (selected.equals(serverInvestigationDetailBox.getItemAt(i))) {
                            serverInvestigationDetailBox.setSelectedIndex(i);
                            break;
                        }
                    }
                }
                updateServerInvestigationDetail();
            }
            if (serverInvestigationPreview != null && serverInvestigationPreview.getText().isEmpty()) {
                serverInvestigationPreview.setText(investigations.isEmpty()
                        ? "No investigation report received yet. Run an investigation on a client and upload it."
                        : "Select an investigation to inspect its evidence.");
            }
        });
    }

    private static void updateServerInvestigationPreview() {
        if (serverInvestigationPreview == null) return;
        ClientReport report = selectedServerInvestigation();
        if (report == null) return;
        serverInvestigationPreview.setText(clientReportDisplayText(report));
        serverInvestigationPreview.setCaretPosition(0);
    }

    private static void updateServerInvestigationDetail() {
        if (serverInvestigationDetailArea == null || serverInvestigationDetailBox == null) return;
        Object selected = serverInvestigationDetailBox.getSelectedItem();
        if (selected == null) {
            serverInvestigationDetailArea.setText("No investigation report is available. "
                    + "Run an issue investigation on a client, then upload it.");
            return;
        }
        String id = String.valueOf(selected);
        int separator = id.indexOf(" · ");
        if (separator > 0) id = id.substring(0, separator);
        for (ClientReport report : clientReports) {
            if (report.id.equals(id) && report.isInvestigation()) {
                serverInvestigationDetailArea.setText(clientReportDisplayText(report));
                serverInvestigationDetailArea.setCaretPosition(0);
                return;
            }
        }
    }

    private static JPanel createClientReportsPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Uploaded diagnostic reports"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Reports are validated, SHA-256 checked and stored on this engineer computer"));
        heading.add(smallText("Select a report to inspect the tests, causes and recommended actions"));

        clientReportSearch = new JTextField(22);
        styleTextField(clientReportSearch);
        clientReportSearch.setToolTipText("Search report ID, device, hostname, IP or status");
        clientReportStatusFilter = new JComboBox<>(
                new String[] {"All statuses", "CRITICAL", "WARNING", "HEALTHY", "INCONCLUSIVE", "UNKNOWN"});
        styleCombo(clientReportStatusFilter);
        JButton refresh = actionButton("REFRESH");
        JButton open = actionButton("VIEW");
        JButton compare = actionButton("COMPARE");
        JButton csv = actionButton("EXPORT CSV");
        JButton pdf = actionButton("EXPORT PDF");
        refresh.addActionListener(e -> refreshClientReportViews());
        open.addActionListener(e -> viewSelectedClientReport());
        compare.addActionListener(e -> compareSelectedClientReport());
        csv.addActionListener(e -> exportSelectedClientReportCsv());
        pdf.addActionListener(e -> exportSelectedClientReportPdf());

        JPanel filters = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        filters.setOpaque(false);
        filters.add(clientReportSearch);
        filters.add(clientReportStatusFilter);
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actions.setOpaque(false);
        actions.add(refresh);
        actions.add(open);
        actions.add(compare);
        actions.add(csv);
        actions.add(pdf);

        JPanel topRow = new JPanel(new BorderLayout(12, 8));
        topRow.setOpaque(false);
        topRow.add(heading, BorderLayout.NORTH);
        JPanel controls = new JPanel(new BorderLayout(8, 0));
        controls.setOpaque(false);
        controls.add(filters, BorderLayout.WEST);
        controls.add(actions, BorderLayout.EAST);
        topRow.add(controls, BorderLayout.SOUTH);

        clientReportModel = resultModel(new String[] {"REPORT ID", "DEVICE", "IP ADDRESS",
                "GENERATED", "STATUS", "FAILED", "PROBLEMS", "RECEIVED", "TYPE"});
        clientReportTable = new JTable(clientReportModel);
        styleTable(clientReportTable);
        clientReportTable.setAutoCreateRowSorter(true);
        clientReportTable.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        clientReportTable.getColumnModel().getColumn(4).setCellRenderer(new DiagnosticStatusRenderer());
        int[] widths = {190, 145, 125, 165, 105, 70, 85, 165, 125};
        for (int i = 0; i < widths.length; i++)
            clientReportTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        clientReportTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) updateClientReportPreview();
        });
        clientReportTable.addMouseListener(new MouseAdapter() {
            @Override public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) viewSelectedClientReport();
            }
        });

        clientReportPreview = new JTextArea();
        clientReportPreview.setEditable(false);
        clientReportPreview.setLineWrap(false);
        clientReportPreview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        clientReportPreview.setBackground(new Color(0xFB, 0xFA, 0xFF));
        clientReportPreview.setForeground(TEXT);
        clientReportPreview.setCaretColor(PURPLE);
        clientReportPreview.setBorder(new EmptyBorder(12, 14, 12, 14));
        JScrollPane previewScroll = new JScrollPane(clientReportPreview);
        styleScrollPane(previewScroll);

        JScrollPane tableScroll = new JScrollPane(clientReportTable);
        styleScrollPane(tableScroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(10, 10, 10, 10));
        tableCard.add(tableScroll, BorderLayout.CENTER);
        JPanel previewCard = cardPanel();
        previewCard.setLayout(new BorderLayout(0, 6));
        previewCard.setBorder(new EmptyBorder(12, 14, 12, 14));
        JLabel previewTitle = sectionTitleSmall("REPORT PREVIEW");
        previewCard.add(previewTitle, BorderLayout.NORTH);
        previewCard.add(previewScroll, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableCard, previewCard);
        split.setBorder(null);
        split.setOpaque(false);
        split.setResizeWeight(0.62);
        split.setDividerSize(8);

        clientReportSummary = smallText("No reports received yet.");
        JPanel north = new JPanel(new BorderLayout(0, 8));
        north.setOpaque(false);
        north.add(topRow, BorderLayout.NORTH);
        north.add(clientReportSummary, BorderLayout.SOUTH);

        clientReportSearch.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) { updateClientReportTable(); }
            public void removeUpdate(DocumentEvent e) { updateClientReportTable(); }
            public void changedUpdate(DocumentEvent e) { updateClientReportTable(); }
        });
        clientReportStatusFilter.addActionListener(e -> updateClientReportTable());

        page.add(north, BorderLayout.NORTH);
        page.add(split, BorderLayout.CENTER);
        refreshClientReportViews();
        return page;
    }

    /** Distinguishes a confirmed failure from an advisory cause. */
    static class BasisRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setFont(new Font(regular.getFamily(), Font.PLAIN, 11));
            if (!selected) {
                label.setBackground(CARD);
                String text = String.valueOf(value);
                label.setForeground(text.toLowerCase(Locale.US).contains("confirmed")
                        ? RED : AMBER);
            }
            return label;
        }
    }

    private static void refreshClientReportViews() {
        updateClientReportTable();
        updateDiagnosticProblems();
        updateOverviewReports();
        refreshServerInvestigationViews();
    }

    private static void updateClientReportTable() {
        if (clientReportModel == null) return;
        String query = clientReportSearch == null ? ""
                : clientReportSearch.getText().trim().toLowerCase(Locale.US);
        String filter = clientReportStatusFilter == null ? "All statuses"
                : String.valueOf(clientReportStatusFilter.getSelectedItem());
        List<ClientReport> ordered = orderedClientReports();
        SwingUtilities.invokeLater(() -> {
            if (clientReportModel == null) return;
            clientReportModel.setRowCount(0);
            int shown = 0;
            int failed = 0;
            for (ClientReport report : ordered) {
                String searchable = (report.id + " " + report.deviceName + " "
                        + report.hostname + " " + report.ip + " "
                        + report.overallStatus + " " + report.reportType + " "
                        + report.issueDescription + " " + report.issueCategory + " "
                        + report.issueTarget).toLowerCase(Locale.US);
                if (!query.isEmpty() && !searchable.contains(query)) continue;
                if (!"All statuses".equals(filter)
                        && !filter.equalsIgnoreCase(report.overallStatus)) continue;
                clientReportModel.addRow(report.row());
                shown++;
                failed += report.failedTests;
            }
            if (clientReportSummary != null) {
                clientReportSummary.setText(ordered.size() + " report(s) stored in "
                        + reportInboxDir + " — showing " + shown
                        + ", failed test count " + failed + ".");
            }
        });
    }

    private static void updateDiagnosticProblems() {
        if (diagnosticProblemModel == null) return;
        List<ClientReport> ordered = orderedClientReports();
        SwingUtilities.invokeLater(() -> {
            if (diagnosticProblemModel == null) return;
            diagnosticProblemModel.setRowCount(0);
            int critical = 0, failures = 0, problems = 0;
            ClientReport latest = ordered.isEmpty() ? null : ordered.get(0);
            for (ClientReport report : ordered) {
                failures += report.failedTests;
                for (ReportProblem problem : report.problems) {
                    diagnosticProblemModel.addRow(problem.row(report.id, report.deviceName));
                    problems++;
                    if ("CRITICAL".equalsIgnoreCase(problem.severity)
                            || "HIGH".equalsIgnoreCase(problem.severity)) critical++;
                }
            }
            if (diagnosticReportCount != null)
                diagnosticReportCount.setText(String.valueOf(ordered.size()));
            if (diagnosticFailedCount != null)
                diagnosticFailedCount.setText(String.valueOf(failures));
            if (diagnosticCriticalCount != null)
                diagnosticCriticalCount.setText(String.valueOf(critical));
            if (diagnosticLastReport != null)
                diagnosticLastReport.setText(latest == null ? "—" : shortDevice(latest.deviceName));
            if (diagnosticProblemSummary != null) {
                if (ordered.isEmpty()) {
                    diagnosticProblemSummary.setText("No client report has been received yet. Start a client, run diagnostics, then upload the report.");
                } else {
                    java.util.Map<String, Integer> recurring = new java.util.LinkedHashMap<>();
                    for (ClientReport r : ordered) {
                        for (ReportProblem pr : r.problems) {
                            String key = r.deviceName + " ? " + pr.problem;
                            recurring.merge(key, 1, Integer::sum);
                        }
                    }
                    int repeated = 0;
                    StringBuilder examples = new StringBuilder();
                    for (Map.Entry<String, Integer> e : recurring.entrySet()) {
                        if (e.getValue() > 1) {
                            repeated++;
                            if (examples.length() < 150) {
                                if (examples.length() > 0) examples.append("; ");
                                examples.append(e.getKey()).append(" x").append(e.getValue());
                            }
                        }
                    }
                    diagnosticProblemSummary.setText(problems + " problem finding(s) across "
                            + ordered.size() + " report(s). " + critical
                            + " high-severity finding(s). Recurring problems: " + repeated
                            + (examples.length() == 0 ? "" : " ? " + examples));
                }
                diagnosticProblemSummary.setForeground(critical > 0 ? RED : MUTED);
            }
        });
    }

    private static String shortDevice(String device) {
        if (device == null || device.isBlank()) return "—";
        return device.length() > 22 ? device.substring(0, 21) + "…" : device;
    }

    private static void updateOverviewReports() {
        if (overviewReportModel == null) return;
        List<ClientReport> ordered = orderedClientReports();
        SwingUtilities.invokeLater(() -> {
            if (overviewReportModel == null) return;
            overviewReportModel.setRowCount(0);
            int critical = 0;
            for (int i = 0; i < Math.min(5, ordered.size()); i++) {
                ClientReport report = ordered.get(i);
                overviewReportModel.addRow(new Object[] {report.id, report.deviceName,
                        report.overallStatus, report.failedTests, report.receivedAt});
                if ("CRITICAL".equalsIgnoreCase(report.overallStatus)
                        || "WARNING".equalsIgnoreCase(report.overallStatus)) critical++;
            }
            if (overviewCriticalLabel != null) {
                overviewCriticalLabel.setText(ordered.isEmpty()
                        ? "No reports received"
                        : critical + " report(s) need attention  •  " + ordered.size() + " stored");
                overviewCriticalLabel.setForeground(critical > 0 ? RED : GREEN);
            }
        });
    }

    private static List<ClientReport> orderedClientReports() {
        List<ClientReport> ordered = new ArrayList<>(clientReports);
        ordered.sort((a, b) -> {
            int byTime = b.generated.compareTo(a.generated);
            return byTime != 0 ? byTime : b.receivedEpoch > a.receivedEpoch ? 1 : -1;
        });
        return ordered;
    }

    private static ClientReport selectedClientReport() {
        if (clientReportTable == null || clientReportTable.getSelectedRow() < 0) {
            showMessage("Select a report from the table first.");
            return null;
        }
        int row = clientReportTable.convertRowIndexToModel(
                clientReportTable.getSelectedRow());
        String id = String.valueOf(clientReportModel.getValueAt(row, 0));
        for (ClientReport report : clientReports) {
            if (report.id.equals(id)) return report;
        }
        return null;
    }

    /** Adds a readable investigation summary above the raw report body. */
    private static String clientReportDisplayText(ClientReport report) {
        if (!report.isInvestigation()) return report.text;
        StringBuilder sb = new StringBuilder();
        sb.append("INVESTIGATION REPORT\n");
        sb.append("Investigation: ").append(report.investigationId).append("\n");
        sb.append("Device: ").append(report.deviceName).append("   IP: ").append(report.ip)
                .append("   Received: ").append(report.receivedAt).append("\n");
        sb.append("Status: ").append(report.overallStatus)
                .append("   Duration: ").append(report.investigationDurationMs < 0 ? "not reported"
                        : String.format(Locale.US, "%.0f s", report.investigationDurationMs / 1000.0)).append("\n");
        sb.append("Issue: ").append(report.issueDescription.isBlank() ? "(not supplied)" : report.issueDescription).append("\n");
        sb.append("Category: ").append(report.issueCategory).append(" (")
                .append(report.issueConfidence).append(" confidence)\n");
        sb.append("Target: ").append(report.issueTarget).append("\n");
        sb.append("First confirmed failure: ").append(report.firstFailureStage.isBlank() ? "None confirmed" : report.firstFailureStage).append("\n");
        if (!report.issueBasis.isBlank()) sb.append("Interpretation basis: ").append(report.issueBasis).append("\n");
        if (!report.expectedBehaviour.isBlank()) sb.append("Expected behaviour: ").append(report.expectedBehaviour).append("\n");
        if (!report.actualBehaviour.isBlank()) sb.append("Actual behaviour: ").append(report.actualBehaviour).append("\n");
        if (report.interfaceCount > 0 || !report.interfaces.isEmpty()) {
            sb.append("\nINTERFACES\n");
            for (ReportInterface n : report.interfaces) {
                sb.append("- ").append(n.type).append(" | ").append(n.display)
                        .append(" | IP ").append(n.ip).append(" | gateway ")
                        .append(n.gateway.isBlank() ? "not reported" : n.gateway)
                        .append(" | DNS ").append(n.dns).append("\n");
            }
        }
        if (!report.investigationStages.isEmpty()) {
            sb.append("\nPROTOCOL-STAGE COMPARISON\n");
            for (ReportInvestigationStage st : report.investigationStages) {
                sb.append("- ").append(st.stage).append(" [").append(st.iface).append("] ")
                        .append(st.status).append(": ").append(st.result)
                        .append(st.timeMs < 0 ? "" : String.format(Locale.US, " (%.0f ms)", st.timeMs))
                        .append("\n");
                if (!st.detail.isBlank()) sb.append("    ").append(st.detail).append("\n");
            }
        }
        if (!report.problems.isEmpty()) {
            sb.append("\nCONFIRMED OBSERVATIONS AND POSSIBLE CAUSES\n");
            for (ReportProblem pr : report.problems) {
                sb.append("- [").append(pr.severity).append(" / ").append(pr.confidence)
                        .append("] ").append(pr.problem).append("\n");
                sb.append("  Evidence: ").append(pr.evidence).append("\n");
                sb.append("  Possible cause (not confirmed): ").append(pr.cause).append("\n");
                sb.append("  Next step: ").append(pr.action).append("\n");
            }
        }
        if (!report.recommendations.isEmpty()) {
            sb.append("\nRECOMMENDED NEXT STEPS\n");
            for (String rec : report.recommendations) sb.append("- ").append(rec).append("\n");
        }
        sb.append("\n----- RAW REPORT -----\n").append(report.text);
        return sb.toString();
    }

    private static void updateClientReportPreview() {
        if (clientReportPreview == null || clientReportTable == null) return;
        int selected = clientReportTable.getSelectedRow();
        if (selected < 0) {
            clientReportPreview.setText("");
            return;
        }
        int row = clientReportTable.convertRowIndexToModel(selected);
        String id = String.valueOf(clientReportModel.getValueAt(row, 0));
        for (ClientReport report : clientReports) {
            if (report.id.equals(id)) {
                clientReportPreview.setText(clientReportDisplayText(report));
                clientReportPreview.setCaretPosition(0);
                return;
            }
        }
    }

    private static void viewSelectedClientReport() {
        ClientReport report = selectedClientReport();
        if (report == null) return;
        JTextArea area = new JTextArea(clientReportDisplayText(report));
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        area.setRows(30);
        area.setColumns(100);
        JScrollPane scroll = new JScrollPane(area);
        JOptionPane.showMessageDialog(frame, scroll,
                "NetWatch report " + report.id, JOptionPane.PLAIN_MESSAGE);
    }

    private static void openSelectedProblemReport() {
        int selected = -1;
        Component focus = KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner();
        if (focus instanceof JTable table && table.getModel() == diagnosticProblemModel) {
            selected = table.getSelectedRow();
        }
        if (selected < 0) {
            showMessage("Select a problem row first.");
            return;
        }
        JTable table = (JTable) focus;
        int row = table.convertRowIndexToModel(selected);
        String id = String.valueOf(diagnosticProblemModel.getValueAt(row, 0));
        for (ClientReport report : clientReports) {
            if (report.id.equals(id)) {
                JTextArea area = new JTextArea(clientReportDisplayText(report));
                area.setEditable(false);
                area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
                area.setRows(30);
                area.setColumns(100);
                JOptionPane.showMessageDialog(frame, new JScrollPane(area),
                        "NetWatch report " + id, JOptionPane.PLAIN_MESSAGE);
                return;
            }
        }
    }

    private static void compareSelectedClientReport() {
        ClientReport current = selectedClientReport();
        if (current == null) return;
        ClientReport previous = null;
        for (ClientReport candidate : orderedClientReports()) {
            if (candidate == current) continue;
            if (candidate.deviceName.equalsIgnoreCase(current.deviceName)) {
                previous = candidate;
                break;
            }
        }
        if (previous == null) {
            showMessage("No earlier report from " + current.deviceName + " is available yet.");
            return;
        }
        String text = "DEVICE          : " + current.deviceName + "\n"
                + "CURRENT REPORT  : " + current.id + "  " + current.generated + "\n"
                + "PREVIOUS REPORT : " + previous.id + "  " + previous.generated + "\n\n"
                + String.format(Locale.US, "Overall status  : %-10s -> %-10s%n",
                        previous.overallStatus, current.overallStatus)
                + String.format(Locale.US, "Failed tests    : %-10d -> %-10d%n",
                        previous.failedTests, current.failedTests)
                + String.format(Locale.US, "Latency (ms)    : %-10s -> %-10s%n",
                        metricText(previous.latencyMs), metricText(current.latencyMs))
                + String.format(Locale.US, "Packet loss (%) : %-10s -> %-10s%n",
                        metricText(previous.packetLoss), metricText(current.packetLoss))
                + String.format(Locale.US, "Jitter (ms)     : %-10s -> %-10s%n",
                        metricText(previous.jitterMs), metricText(current.jitterMs))
                + String.format(Locale.US, "Problems        : %-10d -> %-10d%n%n",
                        previous.problemCount, current.problemCount)
                + "A positive change in failures, latency or loss is evidence of a recurring or worsening issue.\n";
        JTextArea area = new JTextArea(text);
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JOptionPane.showMessageDialog(frame, new JScrollPane(area),
                "Compare reports for " + current.deviceName, JOptionPane.INFORMATION_MESSAGE);
    }

    private static String metricText(double value) {
        return value < 0 ? "—" : String.format(Locale.US, "%.1f", value);
    }

    private static void exportSelectedClientReportCsv() {
        ClientReport report = selectedClientReport();
        if (report == null) return;
        File file = chooseReportFile("Export diagnostic report as CSV", "csv",
                "netwatch-" + safeFilePart(report.id) + ".csv");
        if (file == null) return;
        try (BufferedWriter writer = Files.newBufferedWriter(
                file.toPath(), StandardCharsets.UTF_8)) {
            writer.write('\uFEFF');
            writer.write("record_type,report_id,device,generated,item,status,response_ms,detail,cause,action\r\n");
            for (ReportTest test : report.tests) {
                writeCsvRow(writer, "TEST", report.id, report.deviceName,
                        report.generated, test.name, test.status,
                        metricText(test.responseMs), test.result + " | " + test.explanation,
                        "", "");
            }
            for (ReportProblem problem : report.problems) {
                writeCsvRow(writer, "PROBLEM", report.id, report.deviceName,
                        report.generated, problem.problem, problem.severity,
                        "", problem.evidence, problem.cause, problem.action);
            }
        } catch (IOException ex) {
            log("REPORT CSV EXPORT ERROR: " + ex.getMessage());
            showMessage("Could not write the CSV file:\n" + ex.getMessage());
            return;
        }
        log("CLIENT REPORT CSV EXPORTED  •  " + file.getAbsolutePath());
        showMessage("CSV exported:\n" + file.getAbsolutePath());
    }

    private static void exportSelectedClientReportPdf() {
        ClientReport report = selectedClientReport();
        if (report == null) return;
        File file = chooseReportFile("Export diagnostic report as PDF", "pdf",
                "netwatch-" + safeFilePart(report.id) + ".pdf");
        if (file == null) return;
        try {
            SimplePdf.write(file, "NetWatch Diagnostic Report " + report.id, report.text);
        } catch (IOException ex) {
            log("REPORT PDF EXPORT ERROR: " + ex.getMessage());
            showMessage("Could not write the PDF file:\n" + ex.getMessage());
            return;
        }
        log("CLIENT REPORT PDF EXPORTED  •  " + file.getAbsolutePath());
        showMessage("PDF exported:\n" + file.getAbsolutePath());
    }

    private static String safeFilePart(String value) {
        String cleaned = value == null ? "report" : value.replaceAll("[^A-Za-z0-9._-]", "_");
        return cleaned.isBlank() ? "report" : cleaned;
    }

    /** Status colouring for doctor checks. Port OPEN is healthy here, unlike a fault row. */
    static class DoctorStatusRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            if (!selected) {
                label.setBackground(CARD);
                String text = String.valueOf(value).toUpperCase();
                boolean bad = text.equals("DOWN") || text.equals("UNREACHABLE")
                        || text.equals("CRITICAL") || text.equals("ERROR")
                        || text.equals("DNS FAIL") || text.equals("CLOSED");
                boolean warn = text.equals("DEGRADED") || text.equals("ATTENTION")
                        || text.equals("EMPTY") || text.equals("FILTERED")
                        || text.equals("NOT FOUND") || text.equals("NO DATA")
                        || text.equals("MEDIUM") || text.equals("HIGH");
                boolean good = text.equals("OK") || text.equals("HEALTHY")
                        || text.equals("LISTENING") || text.equals("REACHABLE")
                        || text.equals("OPEN");
                label.setForeground(bad ? RED : warn ? AMBER : good ? GREEN : MUTED);
            }
            return label;
        }
    }

    // ---------------- PHASE 5 ENGINE ----------------

    private static void runDoctorChecks() {
        List<DoctorCheck> checks = new ArrayList<>();

        DiagnosticResult tcp = checkPort("127.0.0.1", TCP_PORT, null);
        checks.add(new DoctorCheck("TCP registration listener", tcp.status,
                tcp.detail + " in " + formatMs(tcp.responseMs) + " ms", tcp.suggestion));

        boolean udpUp = udpServerSocket != null && udpServerSocket.isBound()
                && !udpServerSocket.isClosed();
        checks.add(new DoctorCheck("UDP heartbeat listener",
                udpUp ? "LISTENING" : "DOWN",
                udpUp ? "UDP port " + UDP_PORT + " is bound by this server"
                        : "UDP socket is not bound or is closed",
                udpUp ? "Heartbeat ACKs can be delivered"
                        : "Restart NetWatch or free UDP port " + UDP_PORT));

        List<String> gateways = detectGateways();
        detectedGateways = gateways;
        DiagnosticResult gateway = gateways.isEmpty() ? null : checkGateway(gateways.get(0));
        checks.add(new DoctorCheck("Default gateway",
                gateway == null ? "NOT FOUND" : gateway.status,
                gateway == null ? "ipconfig returned no default gateway"
                        : gateways.get(0) + " — " + gateway.detail,
                gateway == null ? "Check the network adapter, DHCP and Wi-Fi association"
                        : gateway.suggestion));

        DiagnosticResult dns = resolveDns("localhost", false);
        checks.add(new DoctorCheck("Resolve local hostname", dns.status,
                dns.detail + " in " + formatMs(dns.responseMs) + " ms", dns.suggestion));

        int totalDevices = devices.size();
        int offlineDevices = countOfflineDevices();
        int onlineDevices = totalDevices - offlineDevices;
        String deviceStatus = totalDevices == 0 ? "EMPTY"
                : offlineDevices == 0 ? "HEALTHY" : "DEGRADED";
        checks.add(new DoctorCheck("Registered devices", deviceStatus,
                totalDevices + " registered, " + onlineDevices + " online, "
                        + offlineDevices + " offline",
                totalDevices == 0 ? "Start a NetWatch client to monitor a device"
                        : offlineDevices == 0 ? "All registered clients are heartbeating"
                        : "Open Fault Detection and check the offline client process"));

        int activeFaults = 0, acknowledgedFaults = 0, criticalFaults = 0, highFaults = 0;
        for (Fault fault : faults.values()) {
            if ("RESOLVED".equals(fault.status)) continue;
            if ("ACKNOWLEDGED".equals(fault.status)) acknowledgedFaults++;
            else activeFaults++;
            if ("CRITICAL".equals(fault.severity)) criticalFaults++;
            else if ("HIGH".equals(fault.severity)) highFaults++;
        }
        String faultStatus = criticalFaults > 0 ? "CRITICAL"
                : (highFaults > 0 || activeFaults + acknowledgedFaults > 0) ? "ATTENTION" : "OK";
        checks.add(new DoctorCheck("Fault engine", faultStatus,
                activeFaults + " active, " + acknowledgedFaults + " acknowledged, "
                        + criticalFaults + " critical, " + highFaults + " high",
                faultStatus.equals("OK") ? "No unresolved fault is recorded"
                        : "Open Fault Detection and Root Cause for evidence before acting"));

        if (lastBandwidth.isEmpty()) {
            checks.add(new DoctorCheck("Measured bandwidth", "NO TEST",
                    "No client throughput test has run in this session",
                    "Run a client once with --bandwidth=1 to measure the real UDP path"));
        } else {
            BandwidthResult worst = null;
            for (BandwidthResult result : lastBandwidth.values()) {
                if (worst == null || result.loss > worst.loss) worst = result;
            }
            String status = worst.loss > 10 ? "DEGRADED" : "OK";
            checks.add(new DoctorCheck("Measured bandwidth", status,
                    String.format(Locale.US, "%s (%s): %.2f Mbps, %.1f%% loss, %d packets",
                            worst.client, worst.ip, worst.mbps, worst.loss, worst.packets),
                    status.equals("OK") ? "The explicit UDP test was delivered"
                            : "Repeat the test; check congestion, interference or firewall drops"));
        }

        int openIncidents = 0;
        for (Incident incident : incidents.values()) {
            if (!"RESOLVED".equals(incident.status)) openIncidents++;
        }
        checks.add(new DoctorCheck("Incident queue",
                openIncidents == 0 ? "OK" : "ATTENTION",
                openIncidents + " open incident(s)",
                openIncidents == 0 ? "No incident needs attention"
                        : "Open Incidents to acknowledge or review the grouped faults"));

        int bad = 0, warn = 0;
        for (DoctorCheck check : checks) {
            String status = check.status.toUpperCase(Locale.US);
            if (status.equals("DOWN") || status.equals("UNREACHABLE")
                    || status.equals("CRITICAL") || status.equals("ERROR")
                    || status.equals("DNS FAIL") || status.equals("CLOSED")) {
                bad++;
            } else if (!status.equals("OK") && !status.equals("HEALTHY")
                    && !status.equals("LISTENING") && !status.equals("REACHABLE")
                    && !status.equals("NO TEST") && !status.equals("OPEN")) {
                warn++;
            }
        }
        String verdict = bad > 0 ? "CRITICAL" : warn > 0 ? "DEGRADED" : "HEALTHY";
        int issues = bad + warn;
        final int badCount = bad;
        final int warnCount = warn;

        SwingUtilities.invokeLater(() -> {
            if (doctorModel == null) return;
            doctorModel.setRowCount(0);
            for (DoctorCheck check : checks) doctorModel.addRow(check.row());
            if (doctorSummary != null) {
                doctorSummary.setText("Verdict: " + verdict + " — " + checks.size()
                        + " checks, " + issues + " need attention. Evidence is from this run only.");
                doctorSummary.setForeground(badCount > 0 ? RED
                        : warnCount > 0 ? AMBER : GREEN);
            }
        });
        log("NETWORK DOCTOR  •  " + verdict + "  •  " + bad + " critical, "
                + warn + " warning check(s)");
    }

    private static void syncIncidents() {
        Map<String, List<Fault>> activeByTarget = new LinkedHashMap<>();
        for (Fault fault : faults.values()) {
            if ("RESOLVED".equals(fault.status)) continue;
            activeByTarget.computeIfAbsent(fault.target, key -> new ArrayList<>()).add(fault);
        }

        for (Map.Entry<String, List<Fault>> entry : activeByTarget.entrySet()) {
            String target = entry.getKey();
            if (suppressedIncidentTargets.contains(target)) continue;

            String currentId = openIncidentByTarget.get(target);
            Incident incident = currentId == null ? null : incidents.get(currentId);
            if (incident == null || "RESOLVED".equals(incident.status)) {
                String id = "INC-" + String.format(Locale.US, "%04d",
                        incidentCounter.incrementAndGet());
                incident = new Incident(id, target);
                incidents.put(id, incident);
                openIncidentByTarget.put(target, id);
                log("INCIDENT OPENED  •  " + id + "  •  " + target);
            }
            incident.update(entry.getValue());
            trimIncidents();
        }

        for (Map.Entry<String, String> entry : new ArrayList<>(openIncidentByTarget.entrySet())) {
            String target = entry.getKey();
            if (activeByTarget.containsKey(target)) continue;
            Incident incident = incidents.get(entry.getValue());
            if (incident != null && !"RESOLVED".equals(incident.status)) {
                incident.resolve();
                log("INCIDENT RESOLVED  •  " + incident.id + "  •  " + target);
            }
            openIncidentByTarget.remove(target);
            suppressedIncidentTargets.remove(target);
        }

        for (String target : new ArrayList<>(suppressedIncidentTargets)) {
            if (!activeByTarget.containsKey(target)) suppressedIncidentTargets.remove(target);
        }

        updateIncidentTable();
    }

    private static void trimIncidents() {
        while (incidents.size() > MAX_INCIDENTS) {
            String oldestResolved = null;
            for (Incident incident : incidents.values()) {
                if (!"RESOLVED".equals(incident.status)) continue;
                if (oldestResolved == null || incident.id.compareTo(oldestResolved) < 0) {
                    oldestResolved = incident.id;
                }
            }
            if (oldestResolved == null) return;
            incidents.remove(oldestResolved);
        }
    }

    private static void updateIncidentTable() {
        if (incidentModel == null) return;
        List<Incident> ordered = new ArrayList<>(incidents.values());
        ordered.sort((a, b) -> b.id.compareTo(a.id));

        SwingUtilities.invokeLater(() -> {
            if (incidentModel == null) return;
            incidentModel.setRowCount(0);
            for (Incident incident : ordered) incidentModel.addRow(incident.row());
            if (incidentSummary != null) {
                int open = 0, acknowledged = 0, resolved = 0;
                for (Incident incident : incidents.values()) {
                    if ("OPEN".equals(incident.status)) open++;
                    else if ("ACKNOWLEDGED".equals(incident.status)) acknowledged++;
                    else resolved++;
                }
                incidentSummary.setText("Incidents: " + open + " open, " + acknowledged
                        + " acknowledged, " + resolved
                        + " resolved. Grouped from active faults and updated every 5 seconds.");
            }
        });
    }

    private static void acknowledgeSelectedIncident() {
        Incident incident = selectedIncident();
        if (incident == null) return;
        if ("RESOLVED".equals(incident.status)) {
            showMessage("That incident has already resolved.");
            return;
        }
        incident.status = "ACKNOWLEDGED";
        incident.lastTime = LocalTime.now().format(CLOCK);
        incident.lastEpoch = System.currentTimeMillis();
        updateIncidentTable();
        log("INCIDENT ACKNOWLEDGED  •  " + incident.id + "  •  " + incident.target);
    }

    private static void closeSelectedIncident() {
        Incident incident = selectedIncident();
        if (incident == null) return;
        if ("RESOLVED".equals(incident.status)) {
            showMessage("That incident has already resolved.");
            return;
        }
        incident.resolve();
        openIncidentByTarget.remove(incident.target);
        suppressedIncidentTargets.add(incident.target);
        updateIncidentTable();
        log("INCIDENT CLOSED MANUALLY  •  " + incident.id + "  •  " + incident.target);
    }

    private static void clearResolvedIncidents() {
        List<String> resolvedIds = new ArrayList<>();
        for (Incident incident : incidents.values()) {
            if ("RESOLVED".equals(incident.status)) resolvedIds.add(incident.id);
        }
        for (String id : resolvedIds) incidents.remove(id);
        updateIncidentTable();
        log("Resolved incident rows cleared: " + resolvedIds.size());
    }

    private static Incident selectedIncident() {
        if (incidentModel == null) return null;
        JTable table = findIncidentTable();
        if (table == null || table.getSelectedRow() < 0) {
            showMessage("Select an incident row first.");
            return null;
        }
        int row = table.convertRowIndexToModel(table.getSelectedRow());
        String id = String.valueOf(incidentModel.getValueAt(row, 0));
        return incidents.get(id);
    }

    private static JTable findIncidentTable() {
        if (incidentModel == null || frame == null) return null;
        for (Component component : frame.getComponents()) {
            JTable found = findTable(component, incidentModel);
            if (found != null) return found;
        }
        return null;
    }

    private static void refreshReport() {
        if (reportPreview == null) return;
        String text = buildSessionReport();
        reportPreview.setText(text);
        reportPreview.setCaretPosition(0);
        if (reportSummary != null) {
            reportSummary.setText("Session report generated at "
                    + LocalTime.now().format(CLOCK) + ". In-memory session data only.");
        }
    }

    private static String buildSessionReport() {
        StringBuilder report = new StringBuilder();
        report.append("NETWATCH SESSION REPORT\n");
        report.append("=======================\n");
        report.append("Generated      : ").append(LocalDateTime.now().format(FULL_TIME)).append('\n');
        report.append("Session start  : ").append(SESSION_START.format(FULL_TIME)).append('\n');
        report.append("Listeners      : TCP ").append(TCP_PORT)
                .append(" (registration) / UDP ").append(UDP_PORT).append(" (heartbeat)\n");
        report.append("Storage        : ").append(dbSummaryLine()).append('\n');
        report.append("Privacy        : device metadata and diagnostic results only;")
                .append(" no payloads or credentials.\n\n");

        int totalDevices = devices.size(), onlineDevices = 0, offlineDevices = 0;
        List<DeviceInfo> orderedDevices = new ArrayList<>(devices.values());
        orderedDevices.sort(Comparator.comparing(device -> device.name));
        report.append("DEVICES\n-------\n");
        for (DeviceInfo device : orderedDevices) {
            if (device.online) onlineDevices++;
            else offlineDevices++;
        }
        report.append(String.format(Locale.US,
                "Registered: %d | Online: %d | Offline: %d%n",
                totalDevices, onlineDevices, offlineDevices));
        int shownDevices = 0;
        for (DeviceInfo device : orderedDevices) {
            if (shownDevices++ >= 25) {
                report.append("  ... ").append(orderedDevices.size() - 25)
                        .append(" more device(s)\n");
                break;
            }
            report.append(String.format(Locale.US,
                    "  ID %d  %-18s %-15s %-8s health %3d  loss %5.1f%%  jitter %6.1f ms%n",
                    device.id, device.name, device.ip,
                    device.online ? "ONLINE" : "OFFLINE", device.healthScore(),
                    device.packetLoss(), device.jitter));
        }
        report.append('\n');

        int activeFaults = 0, acknowledgedFaults = 0, resolvedFaults = 0;
        List<Fault> orderedFaults = new ArrayList<>(faults.values());
        orderedFaults.sort((a, b) -> {
            int byStatus = ("RESOLVED".equals(a.status) ? 1 : 0)
- ("RESOLVED".equals(b.status) ? 1 : 0);
            if (byStatus != 0) return byStatus;
            int bySeverity = severityRank(a.severity) - severityRank(b.severity);
            return bySeverity != 0 ? bySeverity : a.firstTime.compareTo(b.firstTime);
        });
        for (Fault fault : orderedFaults) {
            if ("ACTIVE".equals(fault.status)) activeFaults++;
            else if ("ACKNOWLEDGED".equals(fault.status)) acknowledgedFaults++;
            else if ("RESOLVED".equals(fault.status)) resolvedFaults++;
        }
        report.append("FAULTS\n------\n");
        report.append("Active: ").append(activeFaults)
                .append(" | Acknowledged: ").append(acknowledgedFaults)
                .append(" | Resolved: ").append(resolvedFaults)
                .append(" | Tracked: ").append(faults.size()).append('\n');
        int shownFaults = 0;
        for (Fault fault : orderedFaults) {
            if ("RESOLVED".equals(fault.status)) continue;
            if (shownFaults++ >= 12) {
                report.append("  ... more active faults are listed in the Fault Detection tab\n");
                break;
            }
            report.append(String.format(Locale.US,
                    "  [%s] %-15s %-28s %s%n",
                    fault.status, fault.severity, fault.target, fault.symptom));
            report.append("      first ").append(fault.firstTime)
                    .append(" | ").append(fault.evidence).append('\n');
        }
        if (shownFaults == 0) report.append("  No active or acknowledged faults.\n");
        report.append('\n');

        int openIncidents = 0, resolvedIncidents = 0;
        List<Incident> orderedIncidents = new ArrayList<>(incidents.values());
        orderedIncidents.sort((a, b) -> b.id.compareTo(a.id));
        report.append("INCIDENTS\n---------\n");
        for (Incident incident : orderedIncidents) {
            if ("RESOLVED".equals(incident.status)) resolvedIncidents++;
            else openIncidents++;
        }
        report.append("Open: ").append(openIncidents)
                .append(" | Resolved: ").append(resolvedIncidents).append('\n');
        int shownIncidents = 0;
        for (Incident incident : orderedIncidents) {
            if (shownIncidents++ >= 12) {
                report.append("  ... more incidents are listed in the Incidents tab\n");
                break;
            }
            report.append(String.format(Locale.US,
                    "  %s [%s] %-15s %-24s opened %s closed %s%n",
                    incident.id, incident.status, incident.severity,
                    incident.target, incident.openedTime, incident.closedTime));
        }
        if (shownIncidents == 0) report.append("  No incidents in this session.\n");
        report.append('\n');

        int diagnosticFailures = 0;
        report.append("DIAGNOSTICS\n-----------\n");
        report.append("Records: ").append(diagnosticHistory.size())
                .append(" | Bandwidth results: ").append(bandwidthResults.size()).append('\n');
        List<DiagnosticResult> failures = new ArrayList<>();
        for (DiagnosticResult result : diagnosticHistory) {
            if (isFailedStatus(result.status)) failures.add(result);
        }
        diagnosticFailures = failures.size();
        report.append("Results needing attention: ").append(diagnosticFailures).append('\n');
        int shownFailures = 0;
        for (int i = failures.size() - 1; i >= 0 && shownFailures < 10; i--, shownFailures++) {
            DiagnosticResult result = failures.get(i);
            report.append(String.format(Locale.US,
                    "  %s  %-11s %-26s %-12s %s%n",
                    result.time, result.category, result.target, result.status,
                    result.detail));
        }
        if (diagnosticFailures == 0) report.append("  No failed diagnostic result recorded.\n");
        report.append('\n');

        report.append("BANDWIDTH\n---------\n");
        if (bandwidthResults.isEmpty()) {
            report.append("No throughput test in this session (opt-in with --bandwidth).\n");
        } else {
            List<BandwidthResult> orderedBandwidth = new ArrayList<>(bandwidthResults);
            int first = Math.max(0, orderedBandwidth.size() - 10);
            report.append("Showing the last ").append(orderedBandwidth.size() - first)
                    .append(" of ").append(orderedBandwidth.size()).append(" test(s)\n");
            for (int i = first; i < orderedBandwidth.size(); i++) {
                BandwidthResult result = orderedBandwidth.get(i);
                report.append(String.format(Locale.US,
                        "  %s  %-16s %-15s %8.2f Mbps  %5.1f%% loss  %5d packets%n",
                        result.time, result.client, result.ip, result.mbps,
                        result.loss, result.packets));
            }
        }
        report.append('\n');

        report.append("GATEWAYS\n--------\n");
        if (gatewayStatuses.isEmpty()) {
            report.append("No gateway check in this session.\n");
        } else {
            for (GatewayStatus gateway : gatewayStatuses.values()) {
                report.append(String.format(Locale.US,
                        "  %-15s %-12s %7s ms  last %s%n",
                        gateway.ip, gateway.status, formatMs(gateway.responseTime),
                        gateway.lastChecked));
            }
        }
        report.append('\n');

        TopologySnapshot snapshot = buildTopologySnapshot();
        int observedLinks = 0, inferredLinks = 0;
        for (TopologyLink link : snapshot.links) {
            if (link.inferred) inferredLinks++;
            else observedLinks++;
        }
        report.append("TOPOLOGY\n--------\n");
        report.append("Nodes: ").append(snapshot.nodes.size())
                .append(" | Links: ").append(snapshot.links.size())
                .append(" (observed ").append(observedLinks)
                .append(", inferred ").append(inferredLinks).append(")\n\n");

        report.append("RECOMMENDED NEXT STEPS\n----------------------\n");
        if (totalDevices == 0) {
            report.append("  - Start a NetWatch client so device monitoring has data.\n");
        }
        if (offlineDevices > 0) {
            report.append("  - Review the ").append(offlineDevices)
                    .append(" offline device(s); restart the client if it was closed.\n");
        }
        if (activeFaults > 0 || acknowledgedFaults > 0) {
            report.append("  - Open Fault Detection, then Root Cause, and verify the evidence.\n");
        }
        if (openIncidents > 0) {
            report.append("  - Acknowledge or close incidents once they are understood.\n");
        }
        if (diagnosticFailures > 0) {
            report.append("  - Re-test failed diagnostics before changing firewall or DNS settings.\n");
        }
        if (snapshot.nodes.size() <= 1) {
            report.append("  - Run authorized discovery to add observed local neighbours.\n");
        }
        if (activeFaults == 0 && offlineDevices == 0 && diagnosticFailures == 0) {
            report.append("  - No unresolved evidence needs action in this session.\n");
        }
        report.append("\nReport is evidence-based and advisory; verify before changing the network.\n");
        return report.toString();
    }

    private static boolean isFailedStatus(String status) {
        if (status == null) return false;
        String text = status.toUpperCase(Locale.US);
        return text.contains("FAIL") || text.equals("UNREACHABLE")
                || text.equals("FILTERED") || text.equals("CLOSED")
                || text.equals("HTTP ERROR") || text.equals("ERROR")
                || text.equals("NO PTR");
    }

    private static void exportReportCsv() {
        File file = chooseReportFile("Export CSV report", "csv",
                "netwatch-report-" + fileTimestamp() + ".csv");
        if (file == null) return;
        try {
            writeReportCsv(file);
        } catch (IOException ex) {
            log("CSV EXPORT ERROR: " + ex.getMessage());
            showMessage("Could not write the CSV file:\n" + ex.getMessage());
            return;
        }
        log("REPORT CSV EXPORTED  •  " + file.getAbsolutePath());
        showMessage("CSV report exported:\n" + file.getAbsolutePath());
    }

    private static void writeReportCsv(File file) throws IOException {
        try (BufferedWriter writer = Files.newBufferedWriter(
                file.toPath(), StandardCharsets.UTF_8)) {
            writer.write('\uFEFF');
            writer.write("record_type,time,category,source_or_target,status,detail\r\n");

            for (DiagnosticResult result : diagnosticHistory) {
                writeCsvRow(writer, "DIAGNOSTIC", result.time, result.category,
                        result.target, result.status,
                        result.detail + " | " + result.suggestion);
            }
            for (Fault fault : faults.values()) {
                writeCsvRow(writer, "FAULT", fault.firstTime, fault.source,
                        fault.target, fault.status,
                        fault.severity + " | " + fault.symptom + " | " + fault.evidence
                                + " | resolved " + fault.resolvedTime);
            }
            for (Incident incident : incidents.values()) {
                writeCsvRow(writer, "INCIDENT", incident.openedTime, incident.severity,
                        incident.target, incident.status,
                        incident.summary + " | " + incident.evidence
                                + " | closed " + incident.closedTime);
            }
            for (BandwidthResult result : bandwidthResults) {
                writeCsvRow(writer, "BANDWIDTH", result.time, result.client, result.ip,
                        String.format(Locale.US, "%.1f%% loss", result.loss),
                        String.format(Locale.US,
                                "%.2f Mbps | %d sent | %d received | %d packets | %.1f ms",
                                result.mbps, result.sentBytes, result.receivedBytes,
                                result.packets, result.durationMs));
            }
            for (DeviceInfo device : devices.values()) {
                writeCsvRow(writer, "DEVICE", formatTimestamp(device.lastHeartbeat),
                        device.deviceType, device.name + " (" + device.ip + ")",
                        device.online ? "ONLINE" : "OFFLINE",
                        String.format(Locale.US,
                                "health %d | loss %.1f%% | jitter %.1f ms | MAC %s",
                                device.healthScore(), device.packetLoss(),
                                device.jitter, device.macAddress));
            }
        }
    }

    private static void writeCsvRow(Writer writer, String... values) throws IOException {
        for (int i = 0; i < values.length; i++) {
            if (i > 0) writer.write(',');
            writer.write(csvField(values[i]));
        }
        writer.write("\r\n");
    }

    private static String csvField(String value) {
        String text = value == null ? "" : value;
        return "\"" + text.replace("\"", "\"\"") + "\"";
    }

    private static void exportReportPdf() {
        File file = chooseReportFile("Export PDF report", "pdf",
                "netwatch-report-" + fileTimestamp() + ".pdf");
        if (file == null) return;
        try {
            writeReportPdf(file);
        } catch (IOException ex) {
            log("PDF EXPORT ERROR: " + ex.getMessage());
            showMessage("Could not write the PDF file:\n" + ex.getMessage());
            return;
        }
        log("REPORT PDF EXPORTED  •  " + file.getAbsolutePath());
        showMessage("PDF report exported:\n" + file.getAbsolutePath());
    }

    private static void writeReportPdf(File file) throws IOException {
        SimplePdf.write(file, "NetWatch Session Report", buildSessionReport());
    }

    private static File chooseReportFile(String title, String extension, String defaultName) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(title);
        chooser.setSelectedFile(new File(defaultName));
        chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter(
                extension.toUpperCase(Locale.US) + " files", extension));
        if (chooser.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return null;

        File file = chooser.getSelectedFile();
        if (!file.getName().toLowerCase(Locale.US).endsWith("." + extension)) {
            File parent = file.getParentFile();
            file = parent == null
                    ? new File(file.getName() + "." + extension)
                    : new File(parent, file.getName() + "." + extension);
        }
        if (file.exists()) {
            int choice = JOptionPane.showConfirmDialog(frame,
                    "Replace the existing file?\n" + file.getAbsolutePath(),
                    "Confirm export", JOptionPane.YES_NO_OPTION);
            if (choice != JOptionPane.YES_OPTION) return null;
        }
        return file;
    }

    private static String fileTimestamp() {
        return DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").format(LocalDateTime.now());
    }

    /** Minimal text-only PDF writer: no external library, ASCII text, paginated. */
    static class SimplePdf {
        private static final int LINES_PER_PAGE = 52;

        static void write(File file, String title, String text) throws IOException {
            List<String> all = new ArrayList<>();
            all.add(title);
            all.add("");
            for (String line : text.split("\r?\n", -1)) all.add(sanitize(line));

            List<List<String>> pages = new ArrayList<>();
            for (int i = 0; i < all.size(); i += LINES_PER_PAGE) {
                pages.add(new ArrayList<>(all.subList(i,
                        Math.min(all.size(), i + LINES_PER_PAGE))));
            }
            if (pages.isEmpty()) pages.add(new ArrayList<>());

            int pageCount = pages.size();
            int firstPageObject = 4;
            int objectCount = 3 + pageCount * 2;

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            List<Integer> offsets = new ArrayList<>();
            ascii(out, "%PDF-1.4\n");

            object(out, offsets, 1, "<< /Type /Catalog /Pages 2 0 R >>");
            StringBuilder kids = new StringBuilder();
            for (int i = 0; i < pageCount; i++) {
                if (i > 0) kids.append(' ');
                kids.append(firstPageObject + i * 2).append(" 0 R");
            }
            object(out, offsets, 2, "<< /Type /Pages /Kids [" + kids
                    + "] /Count " + pageCount + " >>");
            object(out, offsets, 3,
                    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica"
                            + " /Encoding /WinAnsiEncoding >>");

            for (int page = 0; page < pageCount; page++) {
                int pageObject = firstPageObject + page * 2;
                int contentObject = pageObject + 1;
                String content = contentStream(pages.get(page), page + 1, pageCount);
                object(out, offsets, pageObject,
                        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842]"
                                + " /Resources << /Font << /F1 3 0 R >> >>"
                                + " /Contents " + contentObject + " 0 R >>");
                object(out, offsets, contentObject,
                        "<< /Length " + content.getBytes(StandardCharsets.US_ASCII).length
                                + " >>\nstream\n" + content + "\nendstream");
            }

            int xref = out.size();
            ascii(out, "xref\n0 " + (objectCount + 1) + "\n0000000000 65535 f \n");
            for (int offset : offsets) {
                ascii(out, String.format(Locale.US, "%010d 00000 n \n", offset));
            }
            ascii(out, "trailer\n<< /Size " + (objectCount + 1)
                    + " /Root 1 0 R >>\nstartxref\n" + xref + "\n%%EOF\n");
            Files.write(file.toPath(), out.toByteArray());
        }

        private static void object(ByteArrayOutputStream out, List<Integer> offsets,
                                   int number, String body) {
            while (offsets.size() < number - 1) offsets.add(0);
            offsets.add(out.size());
            ascii(out, number + " 0 obj\n" + body + "\nendobj\n");
        }

        private static String contentStream(List<String> lines, int page, int total) {
            StringBuilder content = new StringBuilder();
            int y = 800;
            for (String line : lines) {
                content.append("BT /F1 9 Tf 45 ").append(y).append(" Td (")
                        .append(escape(line)).append(") Tj ET\n");
                y -= 14;
            }
            content.append("BT /F1 8 Tf 45 30 Td (NetWatch page ")
                    .append(page).append(" of ").append(total)
                    .append(") Tj ET\n");
            return content.toString();
        }

        private static void ascii(ByteArrayOutputStream out, String text) {
            out.writeBytes(text.getBytes(StandardCharsets.US_ASCII));
        }

        private static String escape(String value) {
            return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
        }

        private static String sanitize(String value) {
            if (value == null) return "";
            String text = value.replace("•", "-").replace("—", "-")
                    .replace("–", "-").replace("→", "->").replace("…", "...");
            StringBuilder ascii = new StringBuilder();
            for (char c : text.toCharArray()) {
                ascii.append(c >= 32 && c <= 126 ? c : '?');
            }
            String result = ascii.toString();
            return result.length() > 108 ? result.substring(0, 105) + "..." : result;
        }
    }

    // ---------------- PHASE 6: MYSQL PERSISTENCE ----------------

    private static JPanel createDatabasePanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));
        dbPanel = page;

        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Database & session history"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Optional MySQL storage for devices, faults, incidents, diagnostics, bandwidth and reports"));
        heading.add(smallText("Without a connection NetWatch keeps working in memory; nothing is lost from the live dashboard."));

        JButton test = actionButton("TEST CONNECTION");
        JButton snapshot = actionButton("SAVE SNAPSHOT");
        JButton refresh = actionButton("REFRESH HISTORY");
        JButton view = actionButton("VIEW SELECTED REPORT");
        test.addActionListener(e -> testDatabaseFromUi());
        snapshot.addActionListener(e -> saveSnapshotFromUi());
        refresh.addActionListener(e -> refreshDatabaseHistory(true));
        view.addActionListener(e -> viewSelectedHistoryReport());

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        controls.setOpaque(false);
        controls.add(test);
        controls.add(snapshot);
        controls.add(refresh);
        controls.add(view);

        JPanel top = new JPanel(new BorderLayout(0, 9));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(controls, BorderLayout.CENTER);

        dbStatusLabel = new JLabel();
        dbStatusLabel.setFont(new Font(regular.getFamily(), Font.PLAIN, 11));
        dbStatusLabel.setForeground(MUTED);
        JPanel statusCard = cardPanel();
        statusCard.setLayout(new BorderLayout());
        statusCard.setBorder(new EmptyBorder(11, 14, 11, 14));
        statusCard.add(dbStatusLabel, BorderLayout.CENTER);
        top.add(statusCard, BorderLayout.SOUTH);

        dbHistoryModel = resultModel(new String[] {"SESSION", "STARTED", "ENDED",
                "HOST", "DEVICES", "FAULTS", "INCIDENTS", "REPORTS"});
        dbHistoryTable = resultTable(dbHistoryModel,
                new int[] {85, 150, 150, 160, 85, 80, 90, 85});
        dbHistoryTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting() && dbHistoryTable.getSelectedRow() >= 0) {
                viewSelectedHistoryReport();
            }
        });

        JScrollPane tableScroll = new JScrollPane(dbHistoryTable);
        styleScrollPane(tableScroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(11, 11, 11, 11));
        tableCard.add(tableScroll, BorderLayout.CENTER);

        dbHistorySummary = smallText("Session history loads after a MySQL connection.");
        JPanel tableWrap = new JPanel(new BorderLayout(0, 6));
        tableWrap.setOpaque(false);
        tableWrap.add(dbHistorySummary, BorderLayout.NORTH);
        tableWrap.add(tableCard, BorderLayout.CENTER);

        dbReportPreview = new JTextArea(dbSetupText());
        dbReportPreview.setEditable(false);
        dbReportPreview.setLineWrap(false);
        dbReportPreview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        dbReportPreview.setBackground(CARD);
        dbReportPreview.setForeground(TEXT);
        dbReportPreview.setCaretColor(PURPLE);
        dbReportPreview.setBorder(new EmptyBorder(13, 15, 13, 15));

        JScrollPane previewScroll = new JScrollPane(dbReportPreview);
        styleScrollPane(previewScroll);
        JPanel previewCard = cardPanel();
        previewCard.setLayout(new BorderLayout());
        previewCard.setBorder(new EmptyBorder(4, 4, 4, 4));
        previewCard.add(previewScroll, BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableWrap, previewCard);
        split.setResizeWeight(0.55);
        split.setDividerSize(7);
        split.setBorder(null);
        split.setOpaque(false);

        page.add(top, BorderLayout.NORTH);
        page.add(split, BorderLayout.CENTER);
        refreshDbLabels();
        refreshDatabaseHistory(true);
        return page;
    }

    private static void testDatabaseFromUi() {
        if (!dbEnabled) {
            showMessage("MySQL persistence is disabled.\n\n"
                    + "Start NetWatch with --db-url, --db-user and --db-password,\n"
                    + "or create netwatch-db.properties next to the project.\n\n"
                    + "See the Reports/Database tab help text or README_PHASE6.md.");
            return;
        }
        setDbState("CONNECTING", "Manual connection test");
        submitDb(Server::testDatabaseConnection);
    }

    private static void saveSnapshotFromUi() {
        boolean canWriteFiles = dbReportDir != null && !dbReportDir.isBlank();
        if (!dbEnabled && !canWriteFiles) {
            showMessage("Nothing to save yet.\n\n"
                    + "Configure MySQL, or set --report-dir=C:\\NetWatchReports\n"
                    + "to write scheduled CSV/PDF snapshots without a database.");
            return;
        }
        Runnable task = () -> saveReportSnapshot("MANUAL");
        if (dbEnabled) submitDb(task);
        else diagnosticExecutor.execute(task);
    }

    private static void testDatabaseConnection() {
        long begin = System.nanoTime();
        try (Connection connection = openConnection();
             Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SELECT 1")) {
            rs.next();
            dbLatencyMs = (System.nanoTime() - begin) / 1_000_000;
            dbServerVersion = connection.getMetaData().getDatabaseProductVersion();
            dbDatabase = connection.getCatalog();
            setDbState("ONLINE", "Connection test passed in " + dbLatencyMs + " ms");
            refreshDatabaseHistory(true);
        } catch (SQLException e) {
            handleDbFailure(e);
        }
    }

    private static void refreshDatabaseHistory() {
        refreshDatabaseHistory(false);
    }

    private static void refreshDatabaseHistory(boolean force) {
        long now = System.currentTimeMillis();
        if (!force && now - lastDbHistoryRefresh < 5000) return;
        lastDbHistoryRefresh = now;

        if (!"ONLINE".equals(dbState)) {
            SwingUtilities.invokeLater(() -> {
                if (dbHistoryModel != null) dbHistoryModel.setRowCount(0);
                if (dbHistorySummary != null) {
                    dbHistorySummary.setText("History unavailable: " + dbState
                            + ". " + dbDetail);
                }
                if (dbReportPreview != null) dbReportPreview.setText(dbSetupText());
            });
            return;
        }
        if (!dbHistoryLoading.compareAndSet(false, true)) return;

        new SwingWorker<List<Object[]>, Void>() {
            @Override
            protected List<Object[]> doInBackground() throws Exception {
                List<Object[]> rows = new ArrayList<>();
                String sql = "SELECT s.id, s.started_at, s.ended_at, s.host_name,"
                        + " s.device_count, s.fault_count, s.incident_count,"
                        + " (SELECT COUNT(*) FROM netwatch_reports r"
                        + "  WHERE r.session_id = s.id) AS report_count"
                        + " FROM netwatch_sessions s ORDER BY s.id DESC LIMIT " + DB_MAX_HISTORY_ROWS;
                try (Connection connection = openConnection();
                     Statement statement = connection.createStatement();
                     ResultSet rs = statement.executeQuery(sql)) {
                    while (rs.next()) {
                        rows.add(new Object[] {
                                rs.getLong("id"),
                                formatDbTimestamp(rs.getTimestamp("started_at")),
                                formatDbTimestamp(rs.getTimestamp("ended_at")),
                                clip(rs.getString("host_name"), 60),
                                rs.getInt("device_count"),
                                rs.getInt("fault_count"),
                                rs.getInt("incident_count"),
                                rs.getInt("report_count")
                        });
                    }
                }
                return rows;
            }

            @Override
            protected void done() {
                dbHistoryLoading.set(false);
                try {
                    List<Object[]> rows = get();
                    if (dbHistoryModel != null) {
                        dbHistoryModel.setRowCount(0);
                        for (Object[] row : rows) dbHistoryModel.addRow(row);
                    }
                    if (dbHistorySummary != null) {
                        dbHistorySummary.setText(rows.size() + " stored session(s), newest first."
                                + " Select a row to view its report.");
                    }
                } catch (Exception e) {
                    if (dbHistorySummary != null) {
                        dbHistorySummary.setText("Could not load history: " + e.getMessage());
                    }
                }
            }
        }.execute();
    }

    private static void viewSelectedHistoryReport() {
        if (dbHistoryTable == null || dbHistoryTable.getSelectedRow() < 0) return;
        if (!"ONLINE".equals(dbState)) {
            showMessage("MySQL is not connected, so stored reports cannot be loaded.");
            return;
        }
        int row = dbHistoryTable.convertRowIndexToModel(dbHistoryTable.getSelectedRow());
        long session = ((Number) dbHistoryModel.getValueAt(row, 0)).longValue();
        if (dbReportPreview != null) {
            dbReportPreview.setText("Loading report for session #" + session + "...");
        }

        new SwingWorker<String, Void>() {
            @Override
            protected String doInBackground() throws Exception {
                try (Connection connection = openConnection()) {
                    try (PreparedStatement ps = connection.prepareStatement(
                            "SELECT report_text FROM netwatch_reports"
                                    + " WHERE session_id = ? ORDER BY id DESC LIMIT 1")) {
                        ps.setLong(1, session);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next() && rs.getString(1) != null) return rs.getString(1);
                        }
                    }
                    try (PreparedStatement ps = connection.prepareStatement(
                            "SELECT report_text FROM netwatch_sessions WHERE id = ?")) {
                        ps.setLong(1, session);
                        try (ResultSet rs = ps.executeQuery()) {
                            if (rs.next() && rs.getString(1) != null) return rs.getString(1);
                        }
                    }
                }
                return "Session #" + session + " has no stored report text yet.\n"
                        + "Use SAVE SNAPSHOT to store one.";
            }

            @Override
            protected void done() {
                try {
                    String text = get();
                    if (dbReportPreview != null) {
                        dbReportPreview.setText(text);
                        dbReportPreview.setCaretPosition(0);
                    }
                } catch (Exception e) {
                    if (dbReportPreview != null) {
                        dbReportPreview.setText("Could not load the report: " + e.getMessage());
                    }
                }
            }
        }.execute();
    }

    private static String dbSetupText() {
        return "MySQL persistence is optional and currently "
                + dbState.toLowerCase(Locale.US) + ".\n\n"
                + "NetWatch works fully in memory. To keep history across restarts:\n\n"
                + "1. Create a database and user (run as a MySQL administrator):\n"
                + "   CREATE DATABASE netwatch CHARACTER SET utf8mb4;\n"
                + "   CREATE USER 'netwatch'@'localhost' IDENTIFIED BY 'change-me';\n"
                + "   GRANT ALL PRIVILEGES ON netwatch.* TO 'netwatch'@'localhost';\n\n"
                + "2. Start the server with the driver on the classpath:\n"
                + "   java -cp \"out;lib\\mysql-connector-j-8.4.0.jar\" netwatch.Server \\\n"
                + "        --db-url=jdbc:mysql://127.0.0.1:3306/netwatch \\\n"
                + "        --db-user=netwatch --db-password=change-me\n\n"
                + "Or create netwatch-db.properties next to the project:\n"
                + "   db.url=jdbc:mysql://127.0.0.1:3306/netwatch\n"
                + "   db.user=netwatch\n"
                + "   db.password=change-me\n"
                + "   report.interval.minutes=30\n"
                + "   report.dir=C:\\NetWatchReports\n\n"
                + "The JDBC driver is already in lib\\mysql-connector-j-8.4.0.jar.\n"
                + "Tables are created automatically on first connection.";
    }

    private static void refreshDbLabels() {
        String state = dbState;
        Color color = switch (state) {
            case "ONLINE" -> GREEN;
            case "CONNECTING" -> AMBER;
            case "OFF" -> MUTED;
            default -> RED;
        };
        if (dbHeaderLabel != null) {
            dbHeaderLabel.setText("●  DB " + shortDbState());
            dbHeaderLabel.setForeground(color);
        }
        if (dbStatusLabel != null) {
            dbStatusLabel.setText(dbStatusHtml());
            dbStatusLabel.setForeground(color);
        }
    }

    private static String shortDbState() {
        return switch (dbState) {
            case "DRIVER MISSING" -> "NO DRIVER";
            case "CONNECTING" -> "CONNECTING";
            default -> dbState;
        };
    }

    private static String dbStatusHtml() {
        if (!dbEnabled) {
            boolean files = dbReportDir != null && !dbReportDir.isBlank();
            return "<html><b>State:</b> OFF &nbsp; persistence disabled; session data is in memory."
                    + (files
                            ? "<br><b>Auto files:</b> "
                                    + (dbReportIntervalMinutes > 0
                                            ? "every " + dbReportIntervalMinutes + " min"
                                            : "off")
                                    + " &nbsp; <b>Folder:</b> " + htmlEscape(dbReportDir)
                            : "")
                    + "<br>Start with <code>--db-url=jdbc:mysql://127.0.0.1:3306/netwatch"
                    + " --db-user=netwatch --db-password=...</code> to enable history.</html>";
        }
        if ("ONLINE".equals(dbState)) {
            return "<html><b>State:</b> ONLINE &nbsp; <b>Server:</b> "
                    + htmlEscape(dbServerVersion) + " &nbsp; <b>Database:</b> "
                    + htmlEscape(dbDatabase) + " &nbsp; <b>Session:</b> #" + dbSessionId
                    + " &nbsp; <b>Latency:</b> "
                    + (dbLatencyMs < 0 ? "—" : dbLatencyMs + " ms") + "<br>"
                    + "<b>URL:</b> " + htmlEscape(dbUrl) + " &nbsp; <b>User:</b> "
                    + htmlEscape(dbUser) + " &nbsp; <b>Auto snapshot:</b> "
                    + (dbReportIntervalMinutes > 0 ? "every " + dbReportIntervalMinutes + " min" : "off")
                    + (dbReportDir == null || dbReportDir.isBlank()
                            ? "" : " &nbsp; <b>Files:</b> " + htmlEscape(dbReportDir))
                    + "</html>";
        }
        return "<html><b>State:</b> " + htmlEscape(dbState) + " &nbsp; "
                + htmlEscape(dbDetail) + "<br><b>URL:</b> " + htmlEscape(dbUrl)
                + " &nbsp; retrying every " + DB_RETRY_INTERVAL_SECONDS + " s."
                + (dbReportDir == null || dbReportDir.isBlank() || dbReportIntervalMinutes <= 0
                        ? ""
                        : "<br><b>Files:</b> " + htmlEscape(dbReportDir)
                                + " &nbsp; every " + dbReportIntervalMinutes + " min")
                + "</html>";
    }

    private static String dbSummaryLine() {
        if (!dbEnabled) {
            return "in-memory only (MySQL not configured)"
                    + (dbReportDir == null || dbReportDir.isBlank()
                            ? "" : "; CSV/PDF snapshots to " + dbReportDir);
        }
        if ("ONLINE".equals(dbState)) {
            return "MySQL " + dbServerVersion + " / " + dbDatabase
                    + " (session #" + dbSessionId + ")";
        }
        return "MySQL configured but " + dbState.toLowerCase(Locale.US)
                + "; current session is in memory";
    }

    private static String htmlEscape(String value) {
        if (value == null) return "";
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static String formatDbTimestamp(Timestamp timestamp) {
        return timestamp == null ? "—" : timestamp.toLocalDateTime().format(FULL_TIME);
    }

    // ---------------- PHASE 6: CONFIGURATION ----------------

    private static void configurePersistence(String[] args) {
        Properties properties = new Properties();
        File configFile = new File("netwatch-db.properties");
        if (configFile.isFile()) {
            try (Reader reader = Files.newBufferedReader(
                    configFile.toPath(), StandardCharsets.UTF_8)) {
                properties.load(reader);
            } catch (IOException e) {
                System.out.println("[NetWatch] Could not read netwatch-db.properties: "
                        + e.getMessage());
            }
        }

        Map<String, String> cli = new HashMap<>();
        for (String arg : args) {
            if (arg == null || !arg.startsWith("--")) continue;
            int equals = arg.indexOf('=');
            if (equals > 2) {
                cli.put(arg.substring(2, equals).toLowerCase(Locale.US),
                        arg.substring(equals + 1));
            }
        }

        dbUrl = firstNonBlank(cli.get("db-url"),
                System.getenv("NETWATCH_DB_URL"), properties.getProperty("db.url"));
        dbUser = firstNonBlank(cli.get("db-user"),
                System.getenv("NETWATCH_DB_USER"), properties.getProperty("db.user"), "root");
        dbPassword = firstNonNull(cli.get("db-password"),
                System.getenv("NETWATCH_DB_PASSWORD"),
                properties.getProperty("db.password"), "");
        dbReportDir = firstNonBlank(cli.get("report-dir"),
                System.getenv("NETWATCH_REPORT_DIR"), properties.getProperty("report.dir"));
        String interval = firstNonBlank(cli.get("report-interval-minutes"),
                System.getenv("NETWATCH_REPORT_INTERVAL"),
                properties.getProperty("report.interval.minutes"), "30");
        try {
            dbReportIntervalMinutes = Math.max(0,
                    Math.min(1440, Integer.parseInt(interval.trim())));
        } catch (NumberFormatException e) {
            dbReportIntervalMinutes = 30;
        }

        TCP_PORT = parsePort(firstNonBlank(cli.get("tcp-port"),
                System.getenv("NETWATCH_TCP_PORT"),
                properties.getProperty("tcp.port")), 5000);
        UDP_PORT = parsePort(firstNonBlank(cli.get("udp-port"),
                System.getenv("NETWATCH_UDP_PORT"),
                properties.getProperty("udp.port")), 5001);
        if (TCP_PORT == UDP_PORT) {
            System.out.println("[NetWatch] TCP and UDP ports must differ; using 5000/5001.");
            TCP_PORT = 5000;
            UDP_PORT = 5001;
        }

        reportInboxDir = firstNonBlank(cli.get("report-inbox"),
                System.getenv("NETWATCH_REPORT_INBOX"),
                properties.getProperty("report.inbox"),
                reportInboxDir);
        if (reportInboxDir.isBlank()) {
            reportInboxDir = Paths.get(System.getProperty("user.home", "."),
                    "NetWatch", "reports").toString();
        }

        if (!dbUrl.isBlank() && !dbUrl.startsWith("jdbc:mysql://")) {
            System.out.println("[NetWatch] Ignoring db.url: expected jdbc:mysql://...");
            dbUrl = "";
        }
        dbEnabled = !dbUrl.isBlank();
        if (dbEnabled) {
            System.out.println("[NetWatch] MySQL persistence enabled: " + dbUrl
                    + " as " + dbUser
                    + (dbReportDir.isBlank() ? "" : " (snapshots to " + dbReportDir + ")"));
        }
    }

    private static int parsePort(String value, int fallback) {
        try {
            int port = Integer.parseInt(value.trim());
            return port >= 1 && port <= 65535 ? port : fallback;
        } catch (Exception ignored) {
            return fallback;
        }
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) return value.trim();
        }
        return "";
    }

    private static String firstNonNull(String... values) {
        for (String value : values) {
            if (value != null) return value;
        }
        return "";
    }

    // ---------------- PHASE 6: CONNECTION AND SCHEMA ----------------

    private static void startPersistence() {
        boolean fileSnapshots = dbReportDir != null && !dbReportDir.isBlank();
        if (!dbEnabled) {
            dbState = "OFF";
            dbDetail = fileSnapshots
                    ? "Persistence disabled; snapshots go to " + dbReportDir
                    : "Persistence disabled";
        }
        if (dbEnabled) {
            dbExecutor = Executors.newSingleThreadExecutor(runnable -> {
                Thread thread = new Thread(runnable, "NetWatch-MySQL");
                thread.setDaemon(true);
                return thread;
            });
        }
        if (dbEnabled || (fileSnapshots && dbReportIntervalMinutes > 0)) {
            dbScheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
                Thread thread = new Thread(runnable, "NetWatch-MySQL-Scheduler");
                thread.setDaemon(true);
                return thread;
            });
        }
        if (dbEnabled) {
            submitDb(Server::connectPersistence);
            dbScheduler.scheduleWithFixedDelay(() -> {
                if (!"ONLINE".equals(dbState) && !"CONNECTING".equals(dbState)) {
                    submitDb(Server::connectPersistence);
                }
            }, DB_RETRY_INTERVAL_SECONDS, DB_RETRY_INTERVAL_SECONDS, TimeUnit.SECONDS);
        }
        if (dbScheduler != null && dbReportIntervalMinutes > 0) {
            dbScheduler.scheduleWithFixedDelay(() -> {
                if (dbEnabled && "ONLINE".equals(dbState)) {
                    submitDb(() -> saveReportSnapshot("SCHEDULED"));
                } else if (fileSnapshots) {
                    saveReportSnapshot("SCHEDULED");
                }
            }, dbReportIntervalMinutes, dbReportIntervalMinutes, TimeUnit.MINUTES);
        }
        refreshDbLabels();
        refreshDatabaseHistory(true);
    }

    private static void submitDb(Runnable task) {
        if (!dbEnabled) return;
        ExecutorService executor = dbExecutor;
        if (executor == null || executor.isShutdown()) return;
        try {
            executor.submit(task);
        } catch (RejectedExecutionException ignored) {
            // Shutdown raced the write; the final save handles the session row.
        }
    }

    private static void connectPersistence() {
        if (!dbEnabled) return;
        if (!dbConnecting.compareAndSet(false, true)) return;
        try {
            setDbState("CONNECTING", "Connecting to " + dbUrl + " as " + dbUser);
            Class.forName("com.mysql.cj.jdbc.Driver");
            long begin = System.nanoTime();
            try (Connection connection = openConnection()) {
                dbLatencyMs = (System.nanoTime() - begin) / 1_000_000;
                ensureSchema(connection);
                long existing = dbSessionId;
                if (existing <= 0 || !sessionExists(connection, existing)) {
                    dbSessionId = insertSession(connection);
                }
                dbServerVersion = connection.getMetaData().getDatabaseProductVersion();
                dbDatabase = connection.getCatalog();
                setDbState("ONLINE", "MySQL " + dbServerVersion + " / " + dbDatabase
                        + " / session #" + dbSessionId);
                log("DATABASE CONNECTED  •  MySQL " + dbServerVersion + "  •  "
                        + dbDatabase + "  •  session #" + dbSessionId);
                persistSnapshotNow();
                refreshDatabaseHistory(true);
            }
        } catch (ClassNotFoundException e) {
            setDbState("DRIVER MISSING",
                    "mysql-connector-j is not on the runtime classpath");
            log("DATABASE DRIVER MISSING  •  add lib\\mysql-connector-j-8.4.0.jar"
                    + " to the run configuration");
        } catch (SQLException e) {
            handleDbFailure(e);
        } catch (Exception e) {
            setDbState("ERROR", e.getClass().getSimpleName() + ": " + e.getMessage());
            log("DATABASE ERROR  •  " + e.getMessage());
        } finally {
            dbConnecting.set(false);
        }
    }

    private static void setDbState(String state, String detail) {
        boolean changed = !state.equals(dbState) || !detail.equals(dbDetail);
        dbState = state;
        dbDetail = detail;
        if (changed) log("DATABASE  •  " + state + "  •  " + detail);
        SwingUtilities.invokeLater(Server::refreshDbLabels);
    }

    private static void handleDbFailure(SQLException e) {
        setDbState("ERROR", "SQL " + e.getErrorCode() + ": " + e.getMessage());
    }

    private static Connection openConnection() throws SQLException {
        try {
            return DriverManager.getConnection(effectiveDbUrl(dbUrl), dbUser, dbPassword);
        } catch (SQLException e) {
            if (e.getErrorCode() != 1049) throw e;
            String database = databaseNameFromUrl(dbUrl);
            if (database == null || !database.matches("[A-Za-z0-9_]+")) throw e;
            try (Connection server = DriverManager.getConnection(
                    effectiveDbUrl(serverUrlFor(dbUrl)), dbUser, dbPassword);
                 Statement statement = server.createStatement()) {
                statement.executeUpdate("CREATE DATABASE IF NOT EXISTS `" + database
                        + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            }
            return DriverManager.getConnection(effectiveDbUrl(dbUrl), dbUser, dbPassword);
        }
    }

    private static String effectiveDbUrl(String url) {
        String result = appendDbParam(url, "connectTimeout", "4000");
        result = appendDbParam(result, "socketTimeout", "15000");
        result = appendDbParam(result, "allowPublicKeyRetrieval", "true");
        result = appendDbParam(result, "serverTimezone", "LOCAL");
        return result;
    }

    private static String appendDbParam(String url, String name, String value) {
        String lower = url.toLowerCase(Locale.US);
        if (lower.matches(".*[?&]" + Pattern.quote(name.toLowerCase(Locale.US)) + "=.*")) {
            return url;
        }
        return url + (url.contains("?") ? "&" : "?") + name + "=" + value;
    }

    private static String databaseNameFromUrl(String url) {
        int scheme = url.indexOf("//");
        if (scheme < 0) return null;
        int slash = url.indexOf('/', scheme + 2);
        int query = url.indexOf('?', scheme + 2);
        if (slash < 0 || (query >= 0 && slash > query)) return null;
        int end = query >= 0 ? query : url.length();
        String name = url.substring(slash + 1, end);
        return name.isBlank() ? null : name;
    }

    private static String serverUrlFor(String url) {
        int scheme = url.indexOf("//");
        if (scheme < 0) return url;
        int slash = url.indexOf('/', scheme + 2);
        if (slash < 0) return url;
        int query = url.indexOf('?', slash);
        String base = url.substring(0, slash + 1);
        return query >= 0 ? base + url.substring(query) : base;
    }

    private static void ensureSchema(Connection connection) throws SQLException {
        String[] statements = {
            "CREATE TABLE IF NOT EXISTS netwatch_sessions ("
                + " id BIGINT NOT NULL AUTO_INCREMENT,"
                + " started_at DATETIME(3) NOT NULL,"
                + " ended_at DATETIME(3) NULL,"
                + " host_name VARCHAR(255) NULL,"
                + " tcp_port INT NOT NULL,"
                + " udp_port INT NOT NULL,"
                + " app_version VARCHAR(32) NULL,"
                + " device_count INT NOT NULL DEFAULT 0,"
                + " fault_count INT NOT NULL DEFAULT 0,"
                + " incident_count INT NOT NULL DEFAULT 0,"
                + " report_text MEDIUMTEXT NULL,"
                + " PRIMARY KEY (id),"
                + " KEY idx_nw_sessions_started (started_at)"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "CREATE TABLE IF NOT EXISTS netwatch_devices ("
                + " session_id BIGINT NOT NULL,"
                + " device_id INT NOT NULL,"
                + " name VARCHAR(120) NULL,"
                + " ip VARCHAR(64) NULL,"
                + " mac VARCHAR(64) NULL,"
                + " os VARCHAR(160) NULL,"
                + " arch VARCHAR(64) NULL,"
                + " device_type VARCHAR(64) NULL,"
                + " processors INT NOT NULL DEFAULT 0,"
                + " online TINYINT(1) NOT NULL DEFAULT 0,"
                + " health INT NOT NULL DEFAULT 0,"
                + " packet_loss DOUBLE NOT NULL DEFAULT 0,"
                + " jitter DOUBLE NOT NULL DEFAULT 0,"
                + " last_heartbeat DATETIME(3) NULL,"
                + " updated_at DATETIME(3) NULL,"
                + " PRIMARY KEY (session_id, device_id),"
                + " CONSTRAINT fk_nw_dev_sessions FOREIGN KEY (session_id)"
                + "  REFERENCES netwatch_sessions (id) ON DELETE CASCADE"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "CREATE TABLE IF NOT EXISTS netwatch_faults ("
                + " session_id BIGINT NOT NULL,"
                + " fault_key VARCHAR(250) NOT NULL,"
                + " severity VARCHAR(16) NULL,"
                + " source VARCHAR(80) NULL,"
                + " target VARCHAR(200) NULL,"
                + " symptom VARCHAR(200) NULL,"
                + " evidence VARCHAR(1000) NULL,"
                + " status VARCHAR(16) NULL,"
                + " first_seen DATETIME(3) NULL,"
                + " last_seen DATETIME(3) NULL,"
                + " resolved_at DATETIME(3) NULL,"
                + " PRIMARY KEY (session_id, fault_key),"
                + " CONSTRAINT fk_nw_fault_sessions FOREIGN KEY (session_id)"
                + "  REFERENCES netwatch_sessions (id) ON DELETE CASCADE"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "CREATE TABLE IF NOT EXISTS netwatch_incidents ("
                + " session_id BIGINT NOT NULL,"
                + " incident_id VARCHAR(24) NOT NULL,"
                + " target VARCHAR(200) NULL,"
                + " severity VARCHAR(16) NULL,"
                + " status VARCHAR(16) NULL,"
                + " opened_at DATETIME(3) NULL,"
                + " last_seen DATETIME(3) NULL,"
                + " closed_at DATETIME(3) NULL,"
                + " active_faults INT NOT NULL DEFAULT 0,"
                + " summary VARCHAR(500) NULL,"
                + " evidence VARCHAR(1000) NULL,"
                + " PRIMARY KEY (session_id, incident_id),"
                + " CONSTRAINT fk_nw_inc_sessions FOREIGN KEY (session_id)"
                + "  REFERENCES netwatch_sessions (id) ON DELETE CASCADE"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "CREATE TABLE IF NOT EXISTS netwatch_diagnostics ("
                + " id BIGINT NOT NULL AUTO_INCREMENT,"
                + " session_id BIGINT NOT NULL,"
                + " category VARCHAR(40) NULL,"
                + " target VARCHAR(200) NULL,"
                + " status VARCHAR(24) NULL,"
                + " detail VARCHAR(1000) NULL,"
                + " suggestion VARCHAR(1000) NULL,"
                + " response_ms DOUBLE NOT NULL DEFAULT 0,"
                + " checked_at DATETIME(3) NULL,"
                + " PRIMARY KEY (id),"
                + " KEY idx_nw_diag_sessions (session_id),"
                + " CONSTRAINT fk_nw_diag_sessions FOREIGN KEY (session_id)"
                + "  REFERENCES netwatch_sessions (id) ON DELETE CASCADE"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "CREATE TABLE IF NOT EXISTS netwatch_bandwidth ("
                + " id BIGINT NOT NULL AUTO_INCREMENT,"
                + " session_id BIGINT NOT NULL,"
                + " client_name VARCHAR(120) NULL,"
                + " ip VARCHAR(64) NULL,"
                + " mbps DOUBLE NOT NULL DEFAULT 0,"
                + " loss DOUBLE NOT NULL DEFAULT 0,"
                + " sent_bytes BIGINT NOT NULL DEFAULT 0,"
                + " received_bytes BIGINT NOT NULL DEFAULT 0,"
                + " packets INT NOT NULL DEFAULT 0,"
                + " duration_ms DOUBLE NOT NULL DEFAULT 0,"
                + " tested_at DATETIME(3) NULL,"
                + " PRIMARY KEY (id),"
                + " KEY idx_nw_bw_sessions (session_id),"
                + " CONSTRAINT fk_nw_bw_sessions FOREIGN KEY (session_id)"
                + "  REFERENCES netwatch_sessions (id) ON DELETE CASCADE"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
            "CREATE TABLE IF NOT EXISTS netwatch_reports ("
                + " id BIGINT NOT NULL AUTO_INCREMENT,"
                + " session_id BIGINT NOT NULL,"
                + " generated_at DATETIME(3) NULL,"
                + " trigger_name VARCHAR(32) NULL,"
                + " report_text MEDIUMTEXT NULL,"
                + " PRIMARY KEY (id),"
                + " KEY idx_nw_rep_sessions (session_id),"
                + " CONSTRAINT fk_nw_rep_sessions FOREIGN KEY (session_id)"
                + "  REFERENCES netwatch_sessions (id) ON DELETE CASCADE"
                + ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        };
        try (Statement statement = connection.createStatement()) {
            for (String sql : statements) statement.executeUpdate(sql);
        }
    }

    private static boolean sessionExists(Connection connection, long session) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM netwatch_sessions WHERE id = ?")) {
            ps.setLong(1, session);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private static long insertSession(Connection connection) throws SQLException {
        String sql = "INSERT INTO netwatch_sessions"
                + " (started_at, host_name, tcp_port, udp_port, app_version)"
                + " VALUES (?, ?, ?, ?, ?)";
        try (PreparedStatement ps = connection.prepareStatement(
                sql, Statement.RETURN_GENERATED_KEYS)) {
            ps.setTimestamp(1, Timestamp.valueOf(SESSION_START));
            ps.setString(2, clip(localHostName(), 255));
            ps.setInt(3, TCP_PORT);
            ps.setInt(4, UDP_PORT);
            ps.setString(5, APP_VERSION);
            ps.executeUpdate();
            try (ResultSet keys = ps.getGeneratedKeys()) {
                if (keys.next()) return keys.getLong(1);
            }
        }
        try (Statement statement = connection.createStatement();
             ResultSet rs = statement.executeQuery("SELECT LAST_INSERT_ID()")) {
            return rs.next() ? rs.getLong(1) : -1;
        }
    }

    private static String localHostName() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (Exception e) {
            String name = System.getenv("COMPUTERNAME");
            return name == null || name.isBlank() ? "unknown-host" : name;
        }
    }

    // ---------------- PHASE 6: WRITES ----------------

    private static void persistSnapshotNow() {
        long session = dbSessionId;
        if (!dbEnabled || session <= 0 || !"ONLINE".equals(dbState)) return;
        try (Connection connection = openConnection()) {
            connection.setAutoCommit(false);
            try {
                upsertDevices(connection, session);
                upsertFaults(connection, session);
                upsertIncidents(connection, session);
                updateSessionCounts(connection, session);
                connection.commit();
            } catch (SQLException e) {
                connection.rollback();
                throw e;
            }
        } catch (SQLException e) {
            handleDbFailure(e);
        }
    }

    private static void upsertDevices(Connection connection, long session) throws SQLException {
        String sql = "INSERT INTO netwatch_devices"
                + " (session_id, device_id, name, ip, mac, os, arch, device_type,"
                + "  processors, online, health, packet_loss, jitter,"
                + "  last_heartbeat, updated_at)"
                + " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
                + " ON DUPLICATE KEY UPDATE name=VALUES(name), ip=VALUES(ip),"
                + "  mac=VALUES(mac), os=VALUES(os), arch=VALUES(arch),"
                + "  device_type=VALUES(device_type), processors=VALUES(processors),"
                + "  online=VALUES(online), health=VALUES(health),"
                + "  packet_loss=VALUES(packet_loss), jitter=VALUES(jitter),"
                + "  last_heartbeat=VALUES(last_heartbeat), updated_at=VALUES(updated_at)";
        long now = System.currentTimeMillis();
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            for (DeviceInfo device : devices.values()) {
                synchronized (device) {
                    ps.setLong(1, session);
                    ps.setInt(2, device.id);
                    ps.setString(3, clip(device.name, 120));
                    ps.setString(4, clip(device.ip, 64));
                    ps.setString(5, clip(device.macAddress, 64));
                    ps.setString(6, clip(device.operatingSystem, 160));
                    ps.setString(7, clip(device.architecture, 64));
                    ps.setString(8, clip(device.deviceType, 64));
                    ps.setInt(9, device.processors);
                    ps.setBoolean(10, device.online);
                    ps.setInt(11, device.healthScore());
                    ps.setDouble(12, device.packetLoss());
                    ps.setDouble(13, device.jitter);
                    ps.setTimestamp(14, new Timestamp(device.lastHeartbeat));
                    ps.setTimestamp(15, new Timestamp(now));
                    ps.addBatch();
                }
            }
            ps.executeBatch();
        }
    }

    private static void upsertFaults(Connection connection, long session) throws SQLException {
        String sql = "INSERT INTO netwatch_faults"
                + " (session_id, fault_key, severity, source, target, symptom,"
                + "  evidence, status, first_seen, last_seen, resolved_at)"
                + " VALUES (?,?,?,?,?,?,?,?,?,?,?)"
                + " ON DUPLICATE KEY UPDATE severity=VALUES(severity),"
                + "  evidence=VALUES(evidence), status=VALUES(status),"
                + "  last_seen=VALUES(last_seen), resolved_at=VALUES(resolved_at)";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            for (Fault fault : faults.values()) {
                ps.setLong(1, session);
                ps.setString(2, clip(fault.key, 250));
                ps.setString(3, clip(fault.severity, 16));
                ps.setString(4, clip(fault.source, 80));
                ps.setString(5, clip(fault.target, 200));
                ps.setString(6, clip(fault.symptom, 200));
                ps.setString(7, clip(fault.evidence, 1000));
                ps.setString(8, clip(fault.status, 16));
                ps.setTimestamp(9, new Timestamp(fault.firstEpoch));
                ps.setTimestamp(10, new Timestamp(fault.lastEpoch));
                if (fault.resolvedEpoch > 0) ps.setTimestamp(11, new Timestamp(fault.resolvedEpoch));
                else ps.setNull(11, Types.TIMESTAMP);
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    private static void upsertIncidents(Connection connection, long session) throws SQLException {
        String sql = "INSERT INTO netwatch_incidents"
                + " (session_id, incident_id, target, severity, status, opened_at,"
                + "  last_seen, closed_at, active_faults, summary, evidence)"
                + " VALUES (?,?,?,?,?,?,?,?,?,?,?)"
                + " ON DUPLICATE KEY UPDATE severity=VALUES(severity),"
                + "  status=VALUES(status), last_seen=VALUES(last_seen),"
                + "  closed_at=VALUES(closed_at), active_faults=VALUES(active_faults),"
                + "  summary=VALUES(summary), evidence=VALUES(evidence)";
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            for (Incident incident : incidents.values()) {
                ps.setLong(1, session);
                ps.setString(2, clip(incident.id, 24));
                ps.setString(3, clip(incident.target, 200));
                ps.setString(4, clip(incident.severity, 16));
                ps.setString(5, clip(incident.status, 16));
                ps.setTimestamp(6, new Timestamp(incident.openedEpoch));
                ps.setTimestamp(7, new Timestamp(incident.lastEpoch));
                if (incident.closedEpoch > 0) ps.setTimestamp(8, new Timestamp(incident.closedEpoch));
                else ps.setNull(8, Types.TIMESTAMP);
                ps.setInt(9, incident.activeFaults);
                ps.setString(10, clip(incident.summary, 500));
                ps.setString(11, clip(incident.evidence, 1000));
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    private static void updateSessionCounts(Connection connection, long session) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE netwatch_sessions SET device_count=?, fault_count=?,"
                        + " incident_count=? WHERE id=?")) {
            ps.setInt(1, devices.size());
            ps.setInt(2, faults.size());
            ps.setInt(3, incidents.size());
            ps.setLong(4, session);
            ps.executeUpdate();
        }
    }

    private static void persistDiagnostic(DiagnosticResult result) {
        if (!dbEnabled) return;
        submitDb(() -> {
            long session = dbSessionId;
            if (session <= 0 || !"ONLINE".equals(dbState)) return;
            try (Connection connection = openConnection();
                 PreparedStatement ps = connection.prepareStatement(
                         "INSERT INTO netwatch_diagnostics (session_id, category, target,"
                                 + " status, detail, suggestion, response_ms, checked_at)"
                                 + " VALUES (?,?,?,?,?,?,?,?)")) {
                ps.setLong(1, session);
                ps.setString(2, clip(result.category, 40));
                ps.setString(3, clip(result.target, 200));
                ps.setString(4, clip(result.status, 24));
                ps.setString(5, clip(result.detail, 1000));
                ps.setString(6, clip(result.suggestion, 1000));
                ps.setDouble(7, result.responseMs);
                ps.setTimestamp(8, new Timestamp(result.epoch));
                ps.executeUpdate();
            } catch (SQLException e) {
                handleDbFailure(e);
            }
        });
    }

    private static void persistBandwidth(BandwidthResult result) {
        if (!dbEnabled) return;
        submitDb(() -> {
            long session = dbSessionId;
            if (session <= 0 || !"ONLINE".equals(dbState)) return;
            try (Connection connection = openConnection();
                 PreparedStatement ps = connection.prepareStatement(
                         "INSERT INTO netwatch_bandwidth (session_id, client_name, ip,"
                                 + " mbps, loss, sent_bytes, received_bytes, packets,"
                                 + " duration_ms, tested_at) VALUES (?,?,?,?,?,?,?,?,?,?)")) {
                ps.setLong(1, session);
                ps.setString(2, clip(result.client, 120));
                ps.setString(3, clip(result.ip, 64));
                ps.setDouble(4, result.mbps);
                ps.setDouble(5, result.loss);
                ps.setInt(6, result.sentBytes);
                ps.setInt(7, result.receivedBytes);
                ps.setInt(8, result.packets);
                ps.setDouble(9, result.durationMs);
                ps.setTimestamp(10, new Timestamp(result.epoch));
                ps.executeUpdate();
            } catch (SQLException e) {
                handleDbFailure(e);
            }
        });
    }

    private static void saveReportSnapshot(String trigger) {
        String report = buildSessionReport();
        long session = dbSessionId;
        boolean stored = false;
        if (dbEnabled && session > 0 && "ONLINE".equals(dbState)) {
            try (Connection connection = openConnection()) {
                try (PreparedStatement ps = connection.prepareStatement(
                        "INSERT INTO netwatch_reports"
                                + " (session_id, generated_at, trigger_name, report_text)"
                                + " VALUES (?,?,?,?)")) {
                    ps.setLong(1, session);
                    ps.setTimestamp(2, new Timestamp(System.currentTimeMillis()));
                    ps.setString(3, clip(trigger, 32));
                    ps.setString(4, report);
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = connection.prepareStatement(
                        "UPDATE netwatch_sessions SET report_text=?,"
                                + " device_count=?, fault_count=?, incident_count=?"
                                + " WHERE id=?")) {
                    ps.setString(1, report);
                    ps.setInt(2, devices.size());
                    ps.setInt(3, faults.size());
                    ps.setInt(4, incidents.size());
                    ps.setLong(5, session);
                    ps.executeUpdate();
                }
                stored = true;
            } catch (SQLException e) {
                handleDbFailure(e);
            }
        }

        List<File> files = new ArrayList<>();
        try {
            files = writeSnapshotFiles();
        } catch (IOException e) {
            log("REPORT SNAPSHOT FILE ERROR  •  " + e.getMessage());
        }

        final boolean savedToDb = stored;
        final List<File> savedFiles = files;
        log("REPORT SNAPSHOT  •  " + trigger
                + (savedToDb ? "  •  stored in MySQL" : "  •  in-memory")
                + (savedFiles.isEmpty() ? "" : "  •  " + savedFiles.size()
                        + " file(s) in " + dbReportDir));

        if (!"SCHEDULED".equals(trigger)) {
            StringBuilder message = new StringBuilder("Report snapshot (" + trigger + ")\n\n");
            message.append(savedToDb ? "Stored in MySQL session #" + session
                    : "Not stored in MySQL (persistence is " + dbState.toLowerCase(Locale.US) + ")");
            if (savedFiles.isEmpty()) {
                message.append("\nNo report directory configured (use --report-dir=...).");
            } else {
                message.append("\nFiles written:");
                for (File file : savedFiles) message.append("\n  ").append(file.getAbsolutePath());
            }
            String text = message.toString();
            SwingUtilities.invokeLater(() -> showMessage(text));
        }
    }

    private static List<File> writeSnapshotFiles() throws IOException {
        List<File> files = new ArrayList<>();
        if (dbReportDir == null || dbReportDir.isBlank()) return files;
        File directory = new File(dbReportDir);
        Files.createDirectories(directory.toPath());
        String stamp = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS")
                .format(LocalDateTime.now());
        File csv = new File(directory, "netwatch-report-" + stamp + ".csv");
        File pdf = new File(directory, "netwatch-report-" + stamp + ".pdf");
        writeReportCsv(csv);
        writeReportPdf(pdf);
        files.add(csv);
        files.add(pdf);
        return files;
    }

    private static void persistFinalSession() {
        long session = dbSessionId;
        if (!dbEnabled || session <= 0) return;
        try {
            String report = buildSessionReport();
            try (Connection connection = openConnection()) {
                connection.setAutoCommit(false);
                try {
                    upsertDevices(connection, session);
                    upsertFaults(connection, session);
                    upsertIncidents(connection, session);
                    try (PreparedStatement ps = connection.prepareStatement(
                            "UPDATE netwatch_sessions SET ended_at=?, device_count=?,"
                                    + " fault_count=?, incident_count=?, report_text=?"
                                    + " WHERE id=?")) {
                        ps.setTimestamp(1, new Timestamp(System.currentTimeMillis()));
                        ps.setInt(2, devices.size());
                        ps.setInt(3, faults.size());
                        ps.setInt(4, incidents.size());
                        ps.setString(5, report);
                        ps.setLong(6, session);
                        ps.executeUpdate();
                    }
                    try (PreparedStatement ps = connection.prepareStatement(
                            "INSERT INTO netwatch_reports"
                                    + " (session_id, generated_at, trigger_name, report_text)"
                                    + " VALUES (?,?,?,?)")) {
                        ps.setLong(1, session);
                        ps.setTimestamp(2, new Timestamp(System.currentTimeMillis()));
                        ps.setString(3, "SHUTDOWN");
                        ps.setString(4, report);
                        ps.executeUpdate();
                    }
                    connection.commit();
                } catch (SQLException e) {
                    connection.rollback();
                    throw e;
                }
            }
            log("DATABASE SESSION CLOSED  •  #" + session + "  •  " + dbDatabase);
        } catch (Exception e) {
            log("DATABASE FINAL SAVE ERROR  •  " + e.getMessage());
        }
    }

    private static String clip(String value, int max) {
        if (value == null) return "";
        return value.length() <= max ? value : value.substring(0, max);
    }

    // ---------------- ANALYTICS ----------------

    private static JPanel createAnalyticsPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 12));
        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Live network analytics"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Trends and device performance calculated from incoming heartbeats"));

        JPanel grid = new JPanel(new GridLayout(2, 2, 14, 14));
        grid.setOpaque(false);
        lossChart = new ChartPanel("PACKET LOSS", "LOSS RATE  •  %", 100, RED, false);
        jitterChart = new ChartPanel("HEARTBEAT JITTER", "VARIATION  •  ms", 200, AMBER, false);
        healthChart = new ChartPanel("NETWORK HEALTH", "HEALTH SCORE  •  /100", 100, GREEN, false);
        deviceChart = new ChartPanel("DEVICE HEALTH COMPARISON", "HEALTH SCORE  •  %", 100, PURPLE, true);
        grid.add(lossChart);
        grid.add(jitterChart);
        grid.add(healthChart);
        grid.add(deviceChart);
        page.add(heading, BorderLayout.NORTH);
        page.add(grid, BorderLayout.CENTER);
        return page;
    }

    static class ChartPanel extends JPanel {
        private final String title, subtitle;
        private final int max;
        private final Color lineColor;
        private final boolean barChart;
        private final List<Double> values = new ArrayList<>();
        private final Map<String, Integer> bars = new LinkedHashMap<>();

        ChartPanel(String title, String subtitle, int max, Color color, boolean barChart) {
            this.title = title;
            this.subtitle = subtitle;
            this.max = max;
            this.lineColor = color;
            this.barChart = barChart;
            setOpaque(false);
        }

        synchronized void addValue(double value) {
            values.add(Math.max(0, Math.min(max, value)));
            if (values.size() > 40) values.remove(0);
            repaint();
        }

        synchronized void setBars(Map<String, Integer> data) {
            bars.clear();
            bars.putAll(data);
            repaint();
        }

        @Override
        protected synchronized void paintComponent(Graphics graphics) {
            super.paintComponent(graphics);
            Graphics2D g = (Graphics2D) graphics.create();
            g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            int w = getWidth(), h = getHeight();
            g.setColor(CARD);
            g.fillRoundRect(0, 0, w, h, 20, 20);
            g.setColor(GRID);
            g.drawRoundRect(0, 0, w - 1, h - 1, 20, 20);

            g.setFont(new Font(regular.getFamily(), Font.BOLD, 13));
            g.setColor(TEXT);
            g.drawString(title, 19, 27);
            g.setFont(new Font(regular.getFamily(), Font.BOLD, 9));
            g.setColor(MUTED);
            g.drawString(subtitle, 19, 44);

            int left = 49, right = w - 20, top = 65, bottom = h - 35;
            if (right <= left || bottom <= top) { g.dispose(); return; }
            g.setFont(new Font(regular.getFamily(), Font.PLAIN, 9));
            for (int i = 0; i <= 4; i++) {
                int y = top + (bottom - top) * i / 4;
                g.setColor(GRID);
                g.drawLine(left, y, right, y);
                g.setColor(MUTED);
                g.drawString(String.valueOf(max - max * i / 4), 18, y + 3);
            }
            if (barChart) drawBars(g, left, right, top, bottom);
            else drawLine(g, left, right, top, bottom);
            g.dispose();
        }

        private void drawLine(Graphics2D g, int left, int right, int top, int bottom) {
            if (values.isEmpty()) {
                g.setColor(MUTED);
                g.setFont(regular);
                g.drawString("Waiting for monitoring data...", left + 12, top + 30);
                return;
            }
            int px = -1, py = -1;
            int width = right - left, height = bottom - top;
            for (int i = 0; i < values.size(); i++) {
                int x = values.size() == 1 ? right : left + i * width / (values.size() - 1);
                int y = bottom - (int)(values.get(i) / max * height);
                if (px >= 0) {
                    g.setStroke(new BasicStroke(2.5f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                    g.setColor(lineColor);
                    g.drawLine(px, py, x, y);
                }
                g.setColor(new Color(lineColor.getRed(), lineColor.getGreen(), lineColor.getBlue(), 35));
                g.fillOval(x - 6, y - 6, 12, 12);
                g.setColor(lineColor);
                g.fillOval(x - 3, y - 3, 6, 6);
                px = x; py = y;
            }
            double latest = values.get(values.size() - 1);
            g.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            g.setColor(lineColor);
            g.drawString(String.format("LATEST  %.2f", latest), right - 100, 56);
            g.setColor(MUTED);
            g.setFont(new Font(regular.getFamily(), Font.PLAIN, 9));
            g.drawString("OLDER", left, bottom + 20);
            g.drawString("NOW", right - 20, bottom + 20);
        }

        private void drawBars(Graphics2D g, int left, int right, int top, int bottom) {
            if (bars.isEmpty()) {
                g.setColor(MUTED);
                g.setFont(regular);
                g.drawString("Waiting for registered devices...", left + 12, top + 30);
                return;
            }
            int slot = Math.max(1, (right - left) / bars.size());
            int barWidth = Math.min(42, Math.max(13, slot / 2));
            int index = 0;
            Color[] palette = {PURPLE, PINK, BLUE, MINT, AMBER};
            for (Map.Entry<String, Integer> entry : bars.entrySet()) {
                int value = Math.max(0, Math.min(100, entry.getValue()));
                int barHeight = (int)((bottom - top) * value / 100.0);
                int x = left + index * slot + (slot - barWidth) / 2;
                int y = bottom - barHeight;
                Color shade = palette[index % palette.length];
                g.setColor(new Color(shade.getRed(), shade.getGreen(), shade.getBlue(), 45));
                g.fillRoundRect(x, top, barWidth, bottom - top, 10, 10);
                g.setColor(shade);
                g.fillRoundRect(x, y, barWidth, barHeight, 10, 10);
                g.setFont(new Font(regular.getFamily(), Font.BOLD, 9));
                g.setColor(TEXT);
                g.drawString(value + "%", x - 3, Math.max(top + 10, y - 5));
                String label = entry.getKey();
                if (label.length() > 8) label = label.substring(0, 7) + "…";
                g.setFont(new Font(regular.getFamily(), Font.PLAIN, 9));
                g.setColor(MUTED);
                g.drawString(label, x - 5, bottom + 18);
                index++;
            }
        }
    }

    // ---------------- SERVER AVAILABILITY ----------------

    private static JPanel createAvailabilityPanel() {
        JPanel page = pagePanel();
        page.setLayout(new BorderLayout(0, 14));
        JPanel heading = new JPanel();
        heading.setOpaque(false);
        heading.setLayout(new BoxLayout(heading, BoxLayout.Y_AXIS));
        heading.add(sectionTitle("Server availability"));
        heading.add(Box.createVerticalStrut(4));
        heading.add(smallText("Check whether a host and TCP port are reachable"));

        JButton add = actionButton("+ ADD SERVER");
        JButton remove = actionButton("REMOVE SELECTED");
        JButton refresh = actionButton("CHECK NOW");
        add.addActionListener(e -> showAddServerDialog());
        remove.addActionListener(e -> removeSelectedServer());
        refresh.addActionListener(e -> checkAllServersNow());
        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 9, 0));
        actions.setOpaque(false);
        actions.add(add); actions.add(remove); actions.add(refresh);

        JPanel top = new JPanel(new BorderLayout(0, 13));
        top.setOpaque(false);
        top.add(heading, BorderLayout.NORTH);
        top.add(actions, BorderLayout.SOUTH);

        String[] columns = {"ID", "SERVER NAME", "HOST / IP", "PORT",
                "STATUS", "RESPONSE TIME (ms)", "LAST CHECKED"};
        serverModel = new DefaultTableModel(columns, 0) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        serverTable = new JTable(serverModel);
        styleTable(serverTable);
        serverTable.getColumnModel().getColumn(4).setCellRenderer(new StatusRenderer());
        int[] widths = {55, 160, 190, 75, 105, 165, 140};
        for (int i = 0; i < widths.length; i++)
            serverTable.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);

        JScrollPane scroll = new JScrollPane(serverTable);
        styleScrollPane(scroll);
        JPanel tableCard = cardPanel();
        tableCard.setLayout(new BorderLayout());
        tableCard.setBorder(new EmptyBorder(15, 15, 15, 15));
        tableCard.add(scroll, BorderLayout.CENTER);
        page.add(top, BorderLayout.NORTH);
        page.add(tableCard, BorderLayout.CENTER);
        return page;
    }

    private static JButton actionButton(String text) {
        JButton button = new JButton(text);
        button.setFont(medium);
        button.setForeground(PURPLE);
        button.setBackground(Color.WHITE);
        button.setFocusPainted(false);
        button.setBorder(new CompoundBorder(new LineBorder(new Color(0xDD,0xD6,0xF5), 1, true), new EmptyBorder(9, 14, 9, 14)));
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setOpaque(true);
        button.addMouseListener(new MouseAdapter() {
            public void mouseEntered(MouseEvent e) { button.setBackground(new Color(0xF8, 0xF5, 0xFF)); }
            public void mouseExited(MouseEvent e) { button.setBackground(Color.WHITE); }
        });
        return button;
    }

    private static void showAddServerDialog() {
        JTextField name = new JTextField(16);
        styleTextField(name);
        JTextField host = new JTextField(16);
        styleTextField(host);
        JTextField port = new JTextField(16);
        styleTextField(port);
        JPanel form = new JPanel(new GridLayout(3, 2, 9, 10));
        form.setBorder(new EmptyBorder(10, 10, 10, 10));
        form.add(new JLabel("Server name")); form.add(name);
        form.add(new JLabel("Host / IP address")); form.add(host);
        form.add(new JLabel("TCP port")); form.add(port);
        int result = JOptionPane.showConfirmDialog(frame, form,
                "Add server to monitoring", JOptionPane.OK_CANCEL_OPTION);
        if (result != JOptionPane.OK_OPTION) return;
        String serverName = name.getText().trim();
        String address = host.getText().trim();
        if (serverName.isEmpty() || address.isEmpty() || port.getText().trim().isEmpty()) {
            showMessage("Please fill in all fields."); return;
        }
        try {
            int portNumber = Integer.parseInt(port.getText().trim());
            if (portNumber < 1 || portNumber > 65535) {
                showMessage("Port must be between 1 and 65535."); return;
            }
            addMonitoredServer(serverName, address, portNumber);
        } catch (NumberFormatException ex) {
            showMessage("Enter a valid numeric port.");
        }
    }

    private static void addMonitoredServer(String name, String ip, int port) {
        int id = serverCounter.incrementAndGet();
        MonitoredServer server = new MonitoredServer(id, name, ip, port);
        monitoredServers.put(id, server);
        server.task = availabilityExecutor.scheduleWithFixedDelay(
                () -> checkServerAvailability(server), 0, 5, TimeUnit.SECONDS);
        log("SERVER ADDED: " + name + " (" + ip + ":" + port + ")");
        updateServerTable();
    }

    private static void checkServerAvailability(MonitoredServer server) {
        long start = System.nanoTime();
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(server.ip, server.port), 2000);
            server.responseTime = (System.nanoTime() - start) / 1_000_000.0;
            server.status = "ONLINE";
        } catch (IOException ex) {
            server.status = "OFFLINE";
            server.responseTime = 0;
        }
        server.lastChecked = LocalTime.now().format(CLOCK);
        updateServerTable();
    }

    private static void removeSelectedServer() {
        int selected = serverTable.getSelectedRow();
        if (selected < 0) { showMessage("Select a server from the table first."); return; }
        int row = serverTable.convertRowIndexToModel(selected);
        int id = (int)serverModel.getValueAt(row, 0);
        MonitoredServer removed = monitoredServers.remove(id);
        if (removed != null) {
            if (removed.task != null) removed.task.cancel(true);
            log("SERVER REMOVED: " + removed.name);
        }
        updateServerTable();
    }

    private static void checkAllServersNow() {
        for (MonitoredServer server : monitoredServers.values())
            availabilityExecutor.execute(() -> checkServerAvailability(server));
        log("Manual server availability check requested");
    }

    private static void updateServerTable() {
        if (serverModel == null) return;
        SwingUtilities.invokeLater(() -> {
            serverModel.setRowCount(0);
            for (MonitoredServer s : monitoredServers.values()) {
                serverModel.addRow(new Object[] {s.id, s.name, s.ip, s.port, s.status,
                        s.status.equals("ONLINE") ? String.format("%.2f", s.responseTime) : "—",
                        s.lastChecked});
            }
        });
    }

    // ---------------- COMPONENT STYLING ----------------

    private static void styleTable(JTable table) {
        table.setRowHeight(39);
        table.setFont(regular);
        table.setForeground(TEXT);
        table.setBackground(CARD);
        table.setSelectionBackground(new Color(239, 230, 252));
        table.setSelectionForeground(TEXT);
        table.setGridColor(GRID);
        table.setShowVerticalLines(false);
        table.setShowHorizontalLines(true);
        table.setFillsViewportHeight(true);
        table.setIntercellSpacing(new Dimension(0, 1));
        JTableHeader header = table.getTableHeader();
        header.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
        header.setForeground(PURPLE);
        header.setBackground(new Color(246, 241, 252));
        header.setPreferredSize(new Dimension(0, 40));
        header.setBorder(new MatteBorder(0, 0, 1, 0, GRID));
        header.setReorderingAllowed(false);
    }

    private static void styleScrollPane(JScrollPane scroll) {
        scroll.setBorder(new LineBorder(GRID, 1, true));
        scroll.getViewport().setBackground(CARD);
        scroll.setBackground(CARD);
    }

    static class StatusRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel)super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            if (!selected) {
                label.setBackground(CARD);
                String status = String.valueOf(value);
                label.setForeground(status.equals("ONLINE") ? GREEN :
                        status.equals("OFFLINE") ? RED : AMBER);
            }
            return label;
        }
    }

    static class HealthRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel)super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            if (!selected) {
                label.setBackground(CARD);
                String status = String.valueOf(value);
                label.setForeground(status.equals("EXCELLENT") || status.equals("GOOD") ? GREEN :
                        status.equals("MODERATE") ? AMBER : RED);
            }
            return label;
        }
    }

    static class HealthScoreRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setHorizontalAlignment(SwingConstants.CENTER);
            label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
            if (!selected) {
                label.setBackground(CARD);
                int score = 0;
                if (value instanceof Number) score = ((Number) value).intValue();
                label.setForeground(score >= 75 ? GREEN : score >= 50 ? AMBER : RED);
            }
            return label;
        }
    }

    static class DiscoveryReachRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value,
                boolean selected, boolean focus, int row, int column) {
            JLabel label = (JLabel) super.getTableCellRendererComponent(
                    table, value, selected, focus, row, column);
            label.setFont(new Font(regular.getFamily(), Font.PLAIN, 10));
            if (!selected) {
                label.setBackground(CARD);
                String text = String.valueOf(value);
                label.setForeground(text.startsWith("ICMP") || text.startsWith("TCP")
                        ? GREEN : AMBER);
            }
            return label;
        }
    }

    private static JPanel pagePanel() {
        JPanel panel = new JPanel();
        panel.setBackground(BG);
        panel.setBorder(new EmptyBorder(19, 22, 20, 22));
        return panel;
    }

    private static JPanel cardPanel() {
        JPanel panel = new JPanel();
        panel.setBackground(CARD);
        panel.setBorder(new CompoundBorder(
                new LineBorder(new Color(235, 228, 244), 1, true),
                new EmptyBorder(2, 2, 2, 2)));
        panel.addMouseListener(new MouseAdapter() {
            public void mouseEntered(MouseEvent e) { panel.setBackground(CARD_HOVER); panel.repaint(); }
            public void mouseExited(MouseEvent e) { panel.setBackground(CARD); panel.repaint(); }
        });
        return panel;
    }

    private static JLabel sectionTitle(String text) {
        JLabel label = new JLabel(text);
        label.setFont(new Font(regular.getFamily(), Font.BOLD, 19));
        label.setForeground(TEXT);
        return label;
    }

    private static void styleTextField(JTextField field) {
        field.setFont(regular); field.setForeground(TEXT); field.setBackground(Color.WHITE); field.setCaretColor(TEXT);
        field.setBorder(BorderFactory.createCompoundBorder(new LineBorder(BORDER,1,true), new EmptyBorder(9,12,9,12)));
    }
    private static JButton primaryButton(String text) {
        JButton b = new JButton(text); b.setFont(medium); b.setForeground(Color.WHITE); b.setBackground(PURPLE);
        b.setFocusPainted(false); b.setBorderPainted(false); b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR)); b.setBorder(new EmptyBorder(10,18,10,18));
        b.addMouseListener(new MouseAdapter(){ public void mouseEntered(MouseEvent e){ b.setBackground(LAVENDER);} public void mouseExited(MouseEvent e){ b.setBackground(PURPLE);} }); return b;
    }
    private static JButton ghostButton(String text) {
        JButton b = new JButton(text); b.setFont(medium); b.setForeground(PURPLE); b.setBackground(Color.WHITE);
        b.setFocusPainted(false); b.setBorder(new CompoundBorder(new LineBorder(new Color(0xDD,0xD6,0xF5),1,true), new EmptyBorder(9,16,9,16)));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addMouseListener(new MouseAdapter(){ public void mouseEntered(MouseEvent e){ b.setBackground(new Color(0xF8,0xF5,0xFF));} public void mouseExited(MouseEvent e){ b.setBackground(Color.WHITE);} }); return b;
    }

    private static JLabel sectionTitleSmall(String text) {
        JLabel label = new JLabel(text);
        label.setFont(new Font(regular.getFamily(), Font.BOLD, 10));
        label.setForeground(PURPLE);
        return label;
    }

    private static JLabel smallText(String text) {
        JLabel label = new JLabel(text);
        label.setFont(new Font(regular.getFamily(), Font.PLAIN, 11));
        label.setForeground(MUTED);
        return label;
    }

    private static void showMessage(String message) {
        JOptionPane.showMessageDialog(frame, message, "NetWatch", JOptionPane.INFORMATION_MESSAGE);
    }

    // ---------------- TCP REGISTRATION SERVER ----------------

    private static void startTCPServer() {
        Thread thread = new Thread(() -> {
            try (ServerSocket serverSocket = new ServerSocket(TCP_PORT)) {
                tcpServerSocket = serverSocket;
                log("TCP registration listening on port " + TCP_PORT);
                while (shuttingDown.get() == 0) {
                    Socket client = serverSocket.accept();
                    Thread worker = new Thread(() -> registerDevice(client));
                    worker.setDaemon(true);
                    worker.start();
                }
            } catch (IOException ex) {
                if (shuttingDown.get() == 0) log("TCP SERVER ERROR: " + ex.getMessage());
            }
        }, "NetWatch-TCP-Server");
        thread.setDaemon(true);
        thread.start();
    }

    /** Removes characters that could break the line-based TCP protocol or the table. */
    private static String safeField(String value) {
        if (value == null) return "Unknown";
        String cleaned = value.replaceAll("[\\r\\n\\t|]", " ").trim();
        if (cleaned.isEmpty()) return "Unknown";
        return cleaned.length() > MAX_FIELD_LENGTH
                ? cleaned.substring(0, MAX_FIELD_LENGTH) : cleaned;
    }

    private static void registerDevice(Socket socket) {
        try (Socket client = socket;
             InputStream input = client.getInputStream();
             PrintWriter output = new PrintWriter(
                     new OutputStreamWriter(client.getOutputStream(), StandardCharsets.UTF_8), true)) {

            client.setSoTimeout(CLIENT_READ_TIMEOUT_MS);

            // Read lines byte-by-byte so a report body that follows the header is
            // not swallowed by a read-ahead buffer.
            String rawName = readLine(input);

            // Port checks (for example the Network Doctor) open and close a TCP
            // connection without sending data. That is not a bad registration.
            if (rawName == null) {
                log("Ignored empty registration probe from "
                        + client.getInetAddress().getHostAddress());
                return;
            }

            // A report upload begins with an explicit command. This check must
            // happen before the registration fields are read.
            if (rawName.startsWith("REPORT|")) {
                receiveClientReport(client, input, output, rawName);
                return;
            }

            String hostname = safeField(readLine(input));
            String operatingSystem = safeField(readLine(input));
            String architecture = safeField(readLine(input));
            String processorText = readLine(input);
            // Optional Phase 2 fields. Older clients simply close after five lines.
            String macAddress = safeField(readLine(input));
            String deviceType = safeField(readLine(input));

            String name = safeField(rawName);
            if ("Unknown".equals(name)) {
                output.println("ERROR|Device name is required");
                log("REJECTED REGISTRATION  •  missing device name from "
                        + client.getInetAddress().getHostAddress());
                return;
            }

            int processors = 0;
            try {
                processors = Integer.parseInt(processorText == null ? "" : processorText.trim());
            } catch (NumberFormatException ignored) {
                // Keep processor count as 0 when the client does not provide a valid value.
            }
            if (processors < 1 || processors > 1024) processors = 0;

            // A restarted client with the same MAC and name keeps its old ID, so the
            // inventory does not grow and its offline fault can resolve on reconnect.
            int id = 0;
            boolean reconnected = false;
            if (!"Unknown".equals(macAddress)) {
                for (DeviceInfo known : devices.values()) {
                    if (macAddress.equalsIgnoreCase(known.macAddress)
                            && name.equalsIgnoreCase(known.name)) {
                        id = known.id;
                        reconnected = true;
                        break;
                    }
                }
            }
            if (id == 0) id = deviceCounter.incrementAndGet();

            String ip = client.getInetAddress().getHostAddress();
            devices.put(id, new DeviceInfo(id, name, ip, hostname,
                    operatingSystem, architecture, processors, macAddress, deviceType));
            output.println(id);
            log((reconnected ? "DEVICE RECONNECTED" : "DEVICE REGISTERED")
                    + "  •  " + name + "  •  ID " + id + "  •  " + ip
                    + "  •  " + operatingSystem + "  •  " + deviceType
                    + "  •  MAC " + macAddress);
            SwingUtilities.invokeLater(() -> {
                updateDeviceTable();
                updateInventoryTable();
            });
        } catch (IOException ex) {
            log("DEVICE REGISTRATION ERROR: " + ex.getMessage());
        }
    }

    /** Reads one UTF-8 line without reading ahead into the next protocol frame. */
    private static String readLine(InputStream input) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int b;
        while ((b = input.read()) != -1) {
            if (b == '\n') break;
            if (b != '\r') buffer.write(b);
            if (buffer.size() > 8192) throw new IOException("line too long");
        }
        if (b == -1 && buffer.size() == 0) return null;
        return buffer.toString(StandardCharsets.UTF_8);
    }

    /**
- Receives a length-delimited diagnostic report. The client waits for the
- SEND acknowledgement before writing the body, so the server can validate
- the declared size and digest before allocating the payload buffer.
     */
    private static void receiveClientReport(Socket client, InputStream input,
                                            PrintWriter output, String header) {
        String sourceIp = client.getInetAddress().getHostAddress();
        try {
            // A 1 MB report may take longer than the short registration timeout
            // on a slow or busy LAN link.
            client.setSoTimeout(15000);
        } catch (SocketException ignored) { }
        String[] parts = header.split("\\|", -1);
        if (parts.length != 4) {
            output.println("ERROR|invalid-report-header");
            log("REJECTED REPORT  •  malformed header from " + sourceIp);
            return;
        }
        String declaredId = parts[1].trim();
        String declaredSha = parts[2].trim().toLowerCase(Locale.US);
        int declaredLength;
        try {
            declaredLength = Integer.parseInt(parts[3].trim());
        } catch (NumberFormatException e) {
            output.println("ERROR|invalid-report-length");
            return;
        }
        if (!REPORT_ID_PATTERN.matcher(declaredId).matches()) {
            output.println("ERROR|invalid-report-id");
            return;
        }
        if (!SHA256_PATTERN.matcher(declaredSha).matches()) {
            output.println("ERROR|invalid-sha256");
            return;
        }
        if (declaredLength < 1 || declaredLength > MAX_REPORT_BYTES) {
            output.println("ERROR|report-too-large");
            log("REJECTED REPORT  •  size " + declaredLength + " bytes from " + sourceIp);
            return;
        }
        if (clientReportIds.contains(declaredId)) {
            output.println("ERROR|duplicate-report");
            log("REJECTED REPORT  •  duplicate " + declaredId + " from " + sourceIp);
            return;
        }

        output.println("SEND");
        output.flush();
        byte[] payload;
        try {
            payload = input.readNBytes(declaredLength);
        } catch (IOException ex) {
            log("REPORT READ ERROR  •  " + sourceIp + "  •  " + ex.getMessage());
            return;
        }
        if (payload.length != declaredLength) {
            output.println("ERROR|incomplete-report");
            log("REJECTED REPORT  •  incomplete body from " + sourceIp);
            return;
        }

        String actualSha = sha256(payload);
        if (!actualSha.equalsIgnoreCase(declaredSha)) {
            output.println("ERROR|sha256-mismatch");
            log("REJECTED REPORT  •  SHA-256 mismatch from " + sourceIp);
            return;
        }

        String text = new String(payload, StandardCharsets.UTF_8);
        ClientReport report;
        try {
            report = ClientReport.parse(text, sourceIp, actualSha);
        } catch (IllegalArgumentException ex) {
            output.println("ERROR|invalid-report:" + safeField(ex.getMessage()));
            log("REJECTED REPORT  •  " + ex.getMessage() + " from " + sourceIp);
            return;
        }
        if (!report.id.equals(declaredId)) {
            output.println("ERROR|report-id-mismatch");
            log("REJECTED REPORT  •  header/body ID mismatch from " + sourceIp);
            return;
        }
        if (!clientReportIds.add(report.id)) {
            output.println("ERROR|duplicate-report");
            return;
        }

        try {
            storeClientReport(report);
        } catch (IOException ex) {
            clientReportIds.remove(report.id);
            output.println("ERROR|storage-failed");
            log("REPORT STORAGE ERROR  •  " + ex.getMessage());
            return;
        }

        clientReports.add(report);
        trimClientReports();
        output.println("OK|" + report.id + "|stored");
        log("REPORT RECEIVED  •  " + report.id + "  •  " + report.deviceName
                + "  •  " + report.overallStatus + "  •  "
                + report.failedTests + " failed test(s)  •  " + sourceIp);
        SwingUtilities.invokeLater(Server::refreshClientReportViews);
    }

    private static String sha256(byte[] payload) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(payload));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    private static Path reportInboxPath() {
        return Paths.get(reportInboxDir).toAbsolutePath().normalize();
    }

    private static void storeClientReport(ClientReport report) throws IOException {
        Path directory = reportInboxPath();
        Files.createDirectories(directory);
        Path target = directory.resolve(
                safeFilePart(report.id) + REPORT_EXTENSION).normalize();
        if (!target.startsWith(directory)) {
            throw new IOException("refusing path outside report inbox");
        }
        Path temporary = directory.resolve(target.getFileName() + ".tmp");
        Files.writeString(temporary, report.text, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
        try {
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void loadStoredClientReports() {
        Path directory = reportInboxPath();
        try {
            Files.createDirectories(directory);
            List<Path> files;
            try (var stream = Files.list(directory)) {
                files = stream.filter(path -> Files.isRegularFile(path)
                                && path.getFileName().toString().endsWith(REPORT_EXTENSION))
                        .sorted()
                        .toList();
            }
            int loaded = 0;
            for (Path file : files) {
                try {
                    String text = Files.readString(file, StandardCharsets.UTF_8);
                    String sha = sha256(text.getBytes(StandardCharsets.UTF_8));
                    ClientReport report = ClientReport.parse(text, "local-store", sha);
                    if (clientReportIds.add(report.id)) {
                        clientReports.add(report);
                        loaded++;
                    }
                } catch (Exception ex) {
                    System.out.println("[NetWatch] Ignored unreadable report "
                            + file.getFileName() + ": " + ex.getMessage());
                }
            }
            trimmedReports();
            System.out.println("[NetWatch] Loaded " + loaded
                    + " stored client report(s) from " + directory);
        } catch (IOException ex) {
            System.out.println("[NetWatch] Could not read report inbox: " + ex.getMessage());
        }
    }

    private static void trimClientReports() {
        while (clientReports.size() > MAX_STORED_CLIENT_REPORTS) {
            ClientReport oldest = null;
            for (ClientReport report : clientReports) {
                if (oldest == null || report.receivedEpoch < oldest.receivedEpoch) oldest = report;
            }
            if (oldest == null) return;
            clientReports.remove(oldest);
            clientReportIds.remove(oldest.id);
        }
    }

    private static void trimmedReports() {
        // Enforce the memory cap after a restart without deleting the user's
        // persisted files; the cap only bounds UI memory for very large stores.
        while (clientReports.size() > MAX_STORED_CLIENT_REPORTS) {
            ClientReport oldest = null;
            for (ClientReport report : clientReports) {
                if (oldest == null || report.receivedEpoch < oldest.receivedEpoch) oldest = report;
            }
            if (oldest == null) return;
            clientReports.remove(oldest);
            clientReportIds.remove(oldest.id);
        }
    }

    // ---------------- UDP HEARTBEAT SERVER ----------------

    private static void startUDPServer() {
        Thread thread = new Thread(() -> {
            try (DatagramSocket udp = new DatagramSocket(UDP_PORT)) {
                udpServerSocket = udp;
                try {
                    udp.setReceiveBufferSize(1024 * 1024);
                } catch (Exception ignored) {
                    // Buffer growth is best effort; the default size still works.
                }
                log("UDP heartbeat listener active on port " + UDP_PORT);
                byte[] buffer = new byte[MAX_UDP_PACKET_BYTES];

                while (shuttingDown.get() == 0) {
                    DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                    udp.receive(packet);

                    if (packet.getLength() >= MAX_UDP_PACKET_BYTES) {
                        log("Ignored oversized UDP packet");
                        continue;
                    }

                    String message = new String(packet.getData(), 0, packet.getLength(),
                            StandardCharsets.UTF_8).trim();

                    // Phase 4 explicit throughput test. These packets never affect heartbeats.
                    if (message.startsWith("BWSTART|")) {
                        handleBandwidthStart(message, packet, udp);
                        continue;
                    }
                    if (message.startsWith("BWDATA|")) {
                        handleBandwidthData(message, packet);
                        continue;
                    }
                    if (message.startsWith("BWEND|")) {
                        handleBandwidthEnd(message, packet, udp);
                        continue;
                    }

                    if (message.length() > MAX_HEARTBEAT_BYTES) {
                        log("Ignored oversized heartbeat packet");
                        continue;
                    }

                    String[] parts = message.split("\\|");
                    if (parts.length < 2 || parts.length > 3) {
                        log("Ignored malformed heartbeat packet");
                        continue;
                    }

                    try {
                        int id = Integer.parseInt(parts[0]);
                        int sequence = Integer.parseInt(parts[1]);
                        if (id <= 0 || sequence <= 0) throw new NumberFormatException();

                        DeviceInfo device = devices.get(id);
                        if (device == null) continue;

                        device.processHeartbeat(sequence);
                        checkAnomalies(device);

                        byte[] ack = ("ACK|" + sequence).getBytes(StandardCharsets.UTF_8);
                        udp.send(new DatagramPacket(
                                ack, ack.length, packet.getAddress(), packet.getPort()));
                    } catch (NumberFormatException ex) {
                        log("Ignored invalid heartbeat packet");
                    }
                }
            } catch (IOException ex) {
                if (shuttingDown.get() == 0) log("UDP SERVER ERROR: " + ex.getMessage());
            }
        }, "NetWatch-UDP-Server");
        thread.setDaemon(true);
        thread.start();
    }

    private static void sendUdpReply(DatagramSocket udp, String text, DatagramPacket request) {
        try {
            byte[] data = text.getBytes(StandardCharsets.UTF_8);
            udp.send(new DatagramPacket(data, data.length,
                    request.getAddress(), request.getPort()));
        } catch (IOException ex) {
            log("UDP REPLY ERROR: " + ex.getMessage());
        }
    }

    private static boolean validBandwidthToken(String token) {
        return token != null && token.matches("[A-Za-z0-9_-]{1,40}");
    }

    private static String bandwidthSessionKey(DatagramPacket packet, String token) {
        return packet.getAddress().getHostAddress() + ":" + packet.getPort() + "|" + token;
    }

    private static void expireBandwidthSessions() {
        long now = System.nanoTime();
        long maxNanos = BANDWIDTH_SESSION_MAX_MS * 1_000_000L;
        for (Map.Entry<String, BandwidthSession> entry : bandwidthSessions.entrySet()) {
            BandwidthSession session = entry.getValue();
            long last = Math.max(session.createdNanos,
                    Math.max(session.startNanos, session.lastNanos));
            if (now - last > maxNanos) {
                bandwidthSessions.remove(entry.getKey());
            }
        }
    }

    private static void handleBandwidthStart(String message, DatagramPacket packet,
                                             DatagramSocket udp) {
        String[] parts = message.split("\\|");
        if (parts.length != 4 || !validBandwidthToken(parts[1])) {
            sendUdpReply(udp, "BWERR|invalid-start", packet);
            return;
        }

        int expectedBytes;
        int payloadBytes;
        try {
            expectedBytes = Integer.parseInt(parts[2]);
            payloadBytes = Integer.parseInt(parts[3]);
        } catch (NumberFormatException e) {
            sendUdpReply(udp, "BWERR|invalid-numbers", packet);
            return;
        }

        boolean sizeOk = expectedBytes > 0 && expectedBytes <= MAX_BANDWIDTH_BYTES
                && payloadBytes >= 64 && payloadBytes <= 1400
                && payloadBytes + 64 < MAX_UDP_PACKET_BYTES;
        if (!sizeOk) {
            sendUdpReply(udp, "BWERR|size-out-of-range", packet);
            return;
        }

        expireBandwidthSessions();
        String key = bandwidthSessionKey(packet, parts[1]);
        bandwidthSessions.put(key,
                new BandwidthSession(parts[1], key, expectedBytes));
        sendUdpReply(udp, "BWREADY|" + parts[1], packet);
        log("BANDWIDTH TEST STARTED  •  " + packet.getAddress().getHostAddress()
                + "  •  " + expectedBytes + " bytes");
    }

    private static void handleBandwidthData(String message, DatagramPacket packet) {
        int first = message.indexOf('|', 7);
        int second = first < 0 ? -1 : message.indexOf('|', first + 1);
        if (second < 0) return;

        String token = message.substring(7, first);
        if (!validBandwidthToken(token)) return;

        int sequence;
        try {
            sequence = Integer.parseInt(message.substring(first + 1, second));
        } catch (NumberFormatException e) {
            return;
        }

        int byteCount = packet.getLength() - (second + 1);
        if (byteCount <= 0) return;

        BandwidthSession session =
                bandwidthSessions.get(bandwidthSessionKey(packet, token));
        if (session == null) return;

        synchronized (session) {
            if (session.finished
                    || session.receivedBytes + byteCount
                       > session.expectedBytes + BANDWIDTH_PAYLOAD_BYTES) return;
        }
        session.add(sequence, byteCount);
    }

    private static void handleBandwidthEnd(String message, DatagramPacket packet,
                                           DatagramSocket udp) {
        String[] parts = message.split("\\|");
        if (parts.length != 2 || !validBandwidthToken(parts[1])) return;

        String key = bandwidthSessionKey(packet, parts[1]);
        BandwidthSession session = bandwidthSessions.get(key);
        if (session == null) {
            sendUdpReply(udp, "BWERR|no-session", packet);
            return;
        }

        synchronized (session) {
            if (session.ending) return;
            session.ending = true;
        }

        // Give in-flight packets a short grace period before measuring the result.
        java.net.InetAddress address = packet.getAddress();
        int port = packet.getPort();
        String token = parts[1];
        diagnosticExecutor.schedule(
                () -> completeBandwidth(key, address, port, udp, token),
                200, TimeUnit.MILLISECONDS);
    }

    private static void completeBandwidth(String key, java.net.InetAddress address,
                                          int port, DatagramSocket udp, String token) {
        BandwidthSession session = bandwidthSessions.remove(key);
        if (session == null || shuttingDown.get() != 0) return;

        String ip = address.getHostAddress();
        String client = registeredLabel(ip);
        if (client == null) client = "Unregistered source";

        BandwidthResult result = session.finish(client, ip);
        recordBandwidth(result);

        String summary = String.format(Locale.US,
                "BWSUM|%s|%d|%.3f|%.3f|%d", token, result.receivedBytes,
                result.durationMs, result.mbps, result.packets);
        try {
            byte[] data = summary.getBytes(StandardCharsets.UTF_8);
            udp.send(new DatagramPacket(data, data.length, address, port));
        } catch (IOException ex) {
            log("BW SUMMARY REPLY ERROR: " + ex.getMessage());
        }
    }

    // ---------------- ANOMALY DETECTION ----------------

    private static void checkAnomalies(DeviceInfo d) {
        synchronized (d) {
            double loss = d.packetLoss();
            int health = d.healthScore();
            if (loss > 10 && !d.lossAlerted) {
                log("ALERT  •  HIGH PACKET LOSS  •  " + d.name +
                        " (" + String.format("%.1f", loss) + "%)");
                d.lossAlerted = true;
            } else if (loss <= 10) d.lossAlerted = false;

            if (d.jitter > 100 && !d.jitterAlerted) {
                log("ALERT  •  HIGH HEARTBEAT JITTER  •  " + d.name);
                d.jitterAlerted = true;
            } else if (d.jitter <= 100) d.jitterAlerted = false;

            if (health < 50 && !d.healthAlerted) {
                log("ALERT  •  POOR NETWORK HEALTH  •  " + d.name);
                d.healthAlerted = true;
            } else if (health >= 50) d.healthAlerted = false;
        }
    }

    // ---------------- MONITORING AND ANIMATION ----------------

    private static void startMonitoring() {
        monitorTimer = new javax.swing.Timer(1000, e -> {
            long now = System.currentTimeMillis();
            for (DeviceInfo d : devices.values()) {
                synchronized (d) {
                    if (now - d.lastHeartbeat > HEARTBEAT_TIMEOUT_MS) {
                        if (d.online) {
                            d.online = false;
                            log("DEVICE OFFLINE  •  " + d.name);
                        }
                        if (!d.offlineAlerted) {
                            log("ALERT  •  DEVICE NOT RESPONDING  •  " + d.name);
                            d.offlineAlerted = true;
                        }
                    }
                }
            }
            updateDashboard();
            if (now - lastTopologyRefresh >= 5000) {
                lastTopologyRefresh = now;
                refreshTopology();
            }
            if (now - lastDbSnapshot >= DB_SNAPSHOT_INTERVAL_MS
                    && dbEnabled && "ONLINE".equals(dbState)) {
                lastDbSnapshot = now;
                submitDb(Server::persistSnapshotNow);
            }
        });
        monitorTimer.start();
    }

    private static void startAnimation() {
        animationTimer = new javax.swing.Timer(40, e -> {
            animationPhase += 0.10;
            if (animationPhase > Math.PI * 200) animationPhase = 0;
            if (headerStatus != null) {
                boolean anyOnline = devices.values().stream().anyMatch(d -> d.online);
                headerStatus.setText(anyOnline || devices.isEmpty()
                        ? "●  MONITORING ACTIVE" : "●  CHECK DEVICES");
                headerStatus.setForeground(anyOnline || devices.isEmpty() ? GREEN : AMBER);
            }
            if (clockLabel != null) clockLabel.setText(LocalTime.now().format(CLOCK));
            if (headerMark != null) headerMark.repaint();
        });
        animationTimer.start();
    }

    // ---------------- DASHBOARD DATA REFRESH ----------------

    private static void refreshUiFromState() {
        updateDashboard();

        refreshDbLabels();
    }

    private static void updateDashboard() {
        updateDeviceTable();
        updateInventoryTable();
        int total = devices.size(), online = 0, offline = 0, healthTotal = 0, onlineCount = 0;
        double lossTotal = 0, jitterTotal = 0;
        Map<String, Integer> comparison = new LinkedHashMap<>();

        for (DeviceInfo d : devices.values()) {
            synchronized (d) {
                if (d.online) { online++; onlineCount++; }
                else offline++;
                int score = d.healthScore();
                healthTotal += score;
                lossTotal += d.packetLoss();
                jitterTotal += d.jitter;
                comparison.put(d.name, score);
            }
        }

        if (totalValue != null) totalValue.setText(String.valueOf(total));
        if (onlineValue != null) onlineValue.setText(String.valueOf(online));
        if (offlineValue != null) offlineValue.setText(String.valueOf(offline));
        if (healthValue != null)
            healthValue.setText(String.valueOf(onlineCount == 0 ? 0 : healthTotal / onlineCount));

        long now = System.currentTimeMillis();
        if (now - lastDashboardSample >= 1000) {
            double avgLoss = onlineCount == 0 ? 0 : lossTotal / onlineCount;
            double avgJitter = onlineCount == 0 ? 0 : jitterTotal / onlineCount;
            double avgHealth = onlineCount == 0 ? 0 : (double)healthTotal / onlineCount;
            if (lossChart != null) lossChart.addValue(avgLoss);
            if (jitterChart != null) jitterChart.addValue(avgJitter);
            if (healthChart != null) healthChart.addValue(avgHealth);
            if (overviewHealthChart != null) overviewHealthChart.addValue(avgHealth);
            if (deviceChart != null) deviceChart.setBars(comparison);
            lastDashboardSample = now;
        }
    }

    private static void updateDeviceTable() {
        if (deviceModel == null) return;
        String filter = searchField == null ? "" : searchField.getText().trim().toLowerCase();
        deviceModel.setRowCount(0);
        for (DeviceInfo d : devices.values()) {
            synchronized (d) {
                String searchable = (d.id + " " + d.name + " " + d.ip + " "
                        + d.hostname + " " + d.operatingSystem + " " + d.architecture).toLowerCase();
                if (!filter.isEmpty() && !searchable.contains(filter)) continue;
                String lastSeen = LocalTime.ofNanoOfDay(
                        (d.lastHeartbeat % 86_400_000L) * 1_000_000L).format(CLOCK);
                deviceModel.addRow(new Object[] {d.id, d.name, d.ip,
                        d.hostname, d.operatingSystem, d.architecture, d.processors,
                        d.online ? "ONLINE" : "OFFLINE", lastSeen,
                        String.format("%.1f%%", d.packetLoss()),
                        String.format("%.1f", d.jitter), d.healthScore(), d.healthStatus()});
            }
        }
    }

    private static void updateInventoryTable() {
        if (inventoryModel == null) return;
        String search = inventorySearch == null ? "" : inventorySearch.getText().trim().toLowerCase();
        String status = inventoryStatusFilter == null ? "All statuses"
                : String.valueOf(inventoryStatusFilter.getSelectedItem());
        String type = inventoryTypeFilter == null ? "All types"
                : String.valueOf(inventoryTypeFilter.getSelectedItem());

        inventoryModel.setRowCount(0);
        for (DeviceInfo d : devices.values()) {
            synchronized (d) {
                String state = d.online ? "ONLINE" : "OFFLINE";
                if (!"All statuses".equals(status) && !status.equals(state)) continue;
                if (!"All types".equals(type) && !type.equals(d.deviceType)) continue;

                String searchable = (d.id + " " + d.name + " " + d.hostname + " " + d.ip + " "
                        + d.macAddress + " " + d.operatingSystem + " " + d.architecture + " "
                        + d.deviceType).toLowerCase();
                if (!search.isEmpty() && !searchable.contains(search)) continue;

                inventoryModel.addRow(new Object[] {d.id, d.name, d.hostname, d.ip,
                        d.macAddress, d.deviceType, d.operatingSystem, d.architecture,
                        d.processors, state, formatTimestamp(d.lastHeartbeat),
                        d.healthScore(), String.format("%.1f%%", d.packetLoss()),
                        String.format("%.2f", d.jitter)});
            }
        }
    }

    // ---------------- AUTHORIZED LOCAL NETWORK DISCOVERY ----------------

    private static void startDiscovery() {
        if (discoveryAuthorization == null || !discoveryAuthorization.isSelected()) {
            showMessage("Confirm that you are authorized to scan this local network first.");
            return;
        }
        if (discoveryWorker != null && !discoveryWorker.isDone()) return;

        List<LocalSubnet> subnets = localSubnets();
        detectedGateways = detectGateways();
        arpCache = readArpCache();

        LinkedHashSet<String> targets = new LinkedHashSet<>(detectedGateways);
        List<String> skipped = new ArrayList<>();
        for (LocalSubnet subnet : subnets) {
            if (subnet.prefix < 24) {
                skipped.add(subnet.cidr());
                continue;
            }
            targets.addAll(subnet.hosts());
        }
        if (targets.isEmpty()) {
            showMessage("No active IPv4 network with a /24 or smaller prefix was detected.");
            return;
        }

        final List<String> targetList = new ArrayList<>(targets);
        final int total = targetList.size();
        final String skippedSummary = skipped.isEmpty() ? ""
                : " Skipped oversized subnet(s): " + String.join(", ", skipped) + ".";

        discoveryModel.setRowCount(0);
        discoveredDevices.clear();
        discoveryProgress.setValue(0);
        discoveryProgress.setMaximum(Math.max(1, total));
        discoveryScanButton.setEnabled(false);
        discoveryCancelButton.setEnabled(true);
        discoverySummary.setText("Checking " + total + " authorized local addresses. "
                + "Only observed devices are listed." + skippedSummary);
        log("Network discovery started for " + total + " authorized addresses");

        discoveryWorker = new SwingWorker<Void, DiscoveredDevice>() {
            @Override
            protected Void doInBackground() {
                ExecutorService pool = Executors.newFixedThreadPool(DISCOVERY_THREADS);
                List<Future<?>> futures = new ArrayList<>();
                for (String ip : targetList) {
                    if (isCancelled()) break;
                    String address = ip;
                    futures.add(pool.submit(() -> inspectHost(address)));
                }

                int completed = 0;
                try {
                    for (Future<?> future : futures) {
                        if (isCancelled()) break;
                        try {
                            future.get();
                        } catch (Exception ignored) {
                            // One host failing must not stop the rest of the scan.
                        }
                        completed++;
                        setProgress(completed * 100 / Math.max(1, total));
                    }
                } finally {
                    if (isCancelled()) pool.shutdownNow();
                    else pool.shutdown();
                }
                return null;
            }

            private void inspectHost(String ip) {
                if (isCancelled()) return;

                boolean icmpReply = false;
                try {
                    icmpReply = InetAddress.getByName(ip).isReachable(DISCOVERY_ICMP_TIMEOUT_MS);
                } catch (Exception ignored) {
                    // An exception is not evidence that the host is offline.
                }

                List<Integer> openPorts = new ArrayList<>();
                for (int port : DISCOVERY_PORTS) {
                    if (isCancelled()) return;
                    try (Socket probe = new Socket()) {
                        probe.connect(new InetSocketAddress(ip, port), DISCOVERY_CONNECT_TIMEOUT_MS);
                        openPorts.add(port);
                    } catch (IOException ignored) {
                        // Closed or filtered port - no conclusion about the host.
                    }
                }

                boolean isGateway = detectedGateways.contains(ip);
                boolean inArpCache = arpCache.containsKey(ip);
                if (!icmpReply && openPorts.isEmpty() && !isGateway && !inArpCache) return;

                String hostname = "Not resolved";
                try {
                    String resolved = InetAddress.getByName(ip).getHostName();
                    if (resolved != null && !resolved.trim().isEmpty() && !resolved.equals(ip)) {
                        hostname = resolved;
                    }
                } catch (Exception ignored) {
                    // Keep "Not resolved"; never invent a hostname.
                }

                String reachability = icmpReply ? "ICMP reply"
                        : openPorts.isEmpty() ? "No ICMP reply (ICMP may be blocked)"
                        : "TCP reply only (ICMP blocked)";
                String portsText = openPorts.isEmpty() ? "None observed" : joinPorts(openPorts);
                String mac = inArpCache ? arpCache.get(ip) : "Unavailable";
                String macSource = inArpCache ? "ARP cache (local)" : "Not in ARP cache";
                String role = isGateway ? "Gateway" : "Discovered host";

                String registered = registeredLabel(ip);
                String relation;
                if (registered != null) relation = registered;
                else if (isGateway) relation = "Default gateway (from ipconfig)";
                else relation = "Same local subnet (inferred)";

                publish(new DiscoveredDevice(ip, hostname, mac, macSource, role,
                        reachability, portsText, relation));
            }

            @Override
            protected void process(List<DiscoveredDevice> chunks) {
                for (DiscoveredDevice device : chunks) {
                    discoveredDevices.add(device);
                    discoveryModel.addRow(new Object[] {device.ip, device.hostname, device.mac,
                            device.macSource, device.role, device.reachability,
                            device.openPorts, device.relation});
                }
                discoverySummary.setText("Observed " + discoveredDevices.size()
                        + " device(s) so far. " + skippedSummary);
            }

            @Override
            protected void done() {
                discoveryScanButton.setEnabled(true);
                discoveryCancelButton.setEnabled(false);
                String gatewayText = detectedGateways.isEmpty()
                        ? "not detected" : String.join(", ", detectedGateways);
                if (isCancelled()) {
                    discoveryProgress.setValue(0);
                    discoverySummary.setText("Discovery cancelled. "
                            + discoveredDevices.size() + " device(s) observed.");
                } else {
                    discoveryProgress.setValue(discoveryProgress.getMaximum());
                    discoverySummary.setText("Discovery finished: " + discoveredDevices.size()
                            + " observed device(s). Gateway: " + gatewayText + "." + skippedSummary);
                }
                log("Network discovery finished: " + discoveredDevices.size() + " observed device(s)");
            }
        };

        discoveryWorker.addPropertyChangeListener(event -> {
            if ("progress".equals(event.getPropertyName())) {
                discoveryProgress.setValue((Integer) event.getNewValue());
            }
        });
        discoveryWorker.execute();
    }

    private static String joinPorts(List<Integer> ports) {
        StringBuilder text = new StringBuilder();
        for (int port : ports) {
            if (text.length() > 0) text.append(", ");
            text.append(port);
        }
        return text.toString();
    }

    private static String registeredLabel(String ip) {
        for (DeviceInfo device : devices.values()) {
            if (device.ip.equals(ip)) {
                return "Registered client #" + device.id + " (" + device.name + ")";
            }
        }
        return null;
    }

    private static List<LocalSubnet> localSubnets() {
        List<LocalSubnet> result = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface nic = interfaces.nextElement();
                if (!nic.isUp() || nic.isLoopback() || nic.isVirtual()) continue;

                for (InterfaceAddress address : nic.getInterfaceAddresses()) {
                    InetAddress inet = address.getAddress();
                    if (!(inet instanceof Inet4Address) || inet.isLoopbackAddress()
                            || inet.isLinkLocalAddress()) continue;

                    short prefix = address.getNetworkPrefixLength();
                    if (prefix < 8 || prefix > 30) continue;

                    int hostBits = 32 - prefix;
                    int hostCount = (1 << hostBits) - 2;
                    int mask = prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix));
                    int network = ipv4Int((Inet4Address) inet) & mask;
                    result.add(new LocalSubnet(network, prefix, nic.getDisplayName(), hostCount));
                }
            }
        } catch (Exception e) {
            log("NETWORK INTERFACE ERROR: " + e.getMessage());
        }
        return result;
    }

    private static int ipv4Int(Inet4Address address) {
        byte[] bytes = address.getAddress();
        return ((bytes[0] & 0xFF) << 24) | ((bytes[1] & 0xFF) << 16)
                | ((bytes[2] & 0xFF) << 8) | (bytes[3] & 0xFF);
    }

    private static String intToIp(int value) {
        return (value >>> 24) + "." + ((value >>> 16) & 0xFF) + "."
                + ((value >>> 8) & 0xFF) + "." + (value & 0xFF);
    }

    /** Windows default gateways, read with ipconfig. Empty elsewhere. */
    private static List<String> detectGateways() {
        List<String> gateways = new ArrayList<>();
        if (!isWindows()) return gateways;

        String output = runCommand(4000, "ipconfig");
        Pattern ipv4 = Pattern.compile("\\b(\\d{1,3}(?:\\.\\d{1,3}){3})\\b");
        String[] lines = output.split("\\R");

        for (int i = 0; i < lines.length; i++) {
            if (!lines[i].toLowerCase().contains("default gateway")) continue;
            boolean foundHere = false;
            for (int j = i; j < Math.min(lines.length, i + 4); j++) {
                Matcher matcher = ipv4.matcher(lines[j]);
                while (matcher.find()) {
                    String gateway = matcher.group(1);
                    if (validIpv4(gateway) && !gateways.contains(gateway)) {
                        gateways.add(gateway);
                        foundHere = true;
                    }
                }
                if (foundHere && lines[j].trim().isEmpty()) break;
            }
        }
        return gateways;
    }

    /** Local ARP cache, read with arp -a. Empty when unavailable. */
    private static Map<String, String> readArpCache() {
        Map<String, String> entries = new HashMap<>();
        if (!isWindows()) return entries;

        String output = runCommand(4000, "arp", "-a");
        Matcher matcher = Pattern.compile(
                "(?m)^\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})\\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})")
                .matcher(output);
        while (matcher.find()) {
            String ip = matcher.group(1);
            if (usableArpIp(ip)) {
                entries.put(ip, matcher.group(2).replace('-', ':').toUpperCase());
            }
        }
        return entries;
    }

    private static boolean validIpv4(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) return false;
        try {
            for (String part : parts) {
                int value = Integer.parseInt(part);
                if (value < 0 || value > 255) return false;
            }
        } catch (NumberFormatException e) {
            return false;
        }
        return true;
    }

    private static boolean usableArpIp(String ip) {
        if (!validIpv4(ip) || ip.equals("255.255.255.255") || ip.endsWith(".255")) return false;
        int first = Integer.parseInt(ip.split("\\.")[0]);
        return first < 224 || first > 239; // exclude multicast addresses
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }

    private static String runCommand(long timeoutMs, String... command) {
        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            StringBuilder output = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                    process.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) output.append(line).append('\n');
            }
            if (!process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
                process.destroyForcibly();
                return "";
            }
            return output.toString();
        } catch (Exception e) {
            return "";
        }
    }

    // ---------------- ACTIVITY LOG ----------------

    private static void log(String message) {
        String line = "[" + LocalTime.now().format(CLOCK) + "]  " + message;
        System.out.println(line);
        SwingUtilities.invokeLater(() -> {
            if (activityLog != null) {
                activityLog.append(line + "\n");
                activityLog.setCaretPosition(activityLog.getDocument().getLength());
                int maxLines = 250;
                int lines = activityLog.getLineCount();
                if (lines > maxLines) {
                    try {
                        int end = activityLog.getLineEndOffset(lines - maxLines);
                        activityLog.getDocument().remove(0, end);
                    } catch (Exception ignored) { }
                }
            }
        });
    }
    private static JPanel createSettingsPanel() {
        JPanel page = pagePanel();
        JPanel card = cardPanel(); card.setLayout(new GridLayout(0,1,0,10)); card.setBorder(new EmptyBorder(20,20,20,20));
        card.add(sectionTitleSmall("Server configuration"));
        card.add(settingRow("TCP registration and report port", String.valueOf(TCP_PORT)));
        card.add(settingRow("UDP heartbeat port", String.valueOf(UDP_PORT)));
        card.add(settingRow("Diagnostic report inbox", reportInboxDir));
        card.add(settingRow("Maximum report size", (MAX_REPORT_BYTES / 1024) + " KB"));
        card.add(settingRow("DB snapshot interval", (DB_SNAPSHOT_INTERVAL_MS / 1000) + " seconds"));
        card.add(settingRow("DB retry interval", DB_RETRY_INTERVAL_SECONDS + " seconds"));
        card.add(settingRow("Snapshot output directory", (dbReportDir == null || dbReportDir.isBlank()) ? "(not configured)" : dbReportDir));
        card.add(settingRow("Database", (dbUrl == null || dbUrl.isBlank()) ? "Disabled (local files only)" : "Configured"));
        card.add(settingRow("JDBC URL", dbUrl == null || dbUrl.isBlank() ? "(not configured)" : dbUrl));
        JLabel hint = new JLabel("<html>Change listeners with <b>--tcp-port=</b>, <b>--udp-port=</b> and "
                + "<b>--report-inbox=</b> (or environment variables / netwatch-db.properties). "
                + "Client reports are always persisted as local files when MySQL is unavailable.</html>");
        hint.setFont(regular); hint.setForeground(MUTED); hint.setBorder(new EmptyBorder(8,0,0,0)); card.add(hint);
        JPanel header = new JPanel(); header.setOpaque(false); header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));
        JLabel t = new JLabel("Settings"); t.setFont(bold); t.setForeground(TEXT);
        JLabel s = new JLabel("Configuration and local runtime details."); s.setFont(regular); s.setForeground(MUTED);
        header.add(t); header.add(Box.createVerticalStrut(4)); header.add(s);
        page.add(header, BorderLayout.NORTH);
        page.add(card, BorderLayout.CENTER); return page;
    }
    private static JPanel settingRow(String label, String value) {
        JPanel row = new JPanel(new BorderLayout(16,0)); row.setOpaque(false);
        JLabel l = new JLabel(label); l.setFont(medium); l.setForeground(TEXT);
        JLabel v = new JLabel(value); v.setFont(regular); v.setForeground(MUTED);
        row.add(l, BorderLayout.WEST); row.add(v, BorderLayout.CENTER);
        row.setBorder(new MatteBorder(0,0,1,0,GRID)); row.setPreferredSize(new Dimension(0,34)); return row;
    }

}

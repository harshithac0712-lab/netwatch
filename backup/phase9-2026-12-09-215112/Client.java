package netwatch;

import java.awt.*;
import java.awt.event.*;
import java.io.*;
import java.net.*;
import javax.net.ssl.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.*;
import javax.swing.border.*;
import javax.swing.table.*;

/**
 * NetWatch client (Phase 7).
 *
 * <p>Registers with the server over TCP, keeps a UDP heartbeat alive, runs
 * real local/remote diagnostics, applies a rule-based analysis and uploads a
 * structured report over TCP. The original console mode is kept as
 * {@code --cli}; {@code --diagnose} runs one headless diagnostic pass.</p>
 *
 * <p>Measurements come from the operating system or Java networking APIs.
 * A test that cannot be performed is reported as NOT AVAILABLE, never faked.</p>
 */
public class Client {

    private static final String DEFAULT_HOST = "127.0.0.1";
    private static final int DEFAULT_TCP_PORT = 5000;
    private static final int DEFAULT_UDP_PORT = 5001;
    private static final int HEARTBEAT_INTERVAL_MS = 2000;
    private static final int ACK_TIMEOUT_MS = 1500;
    private static final int REGISTRATION_TIMEOUT_MS = 5000;
    private static final int RECONNECT_AFTER_FAILURES = 5;
    private static final int MAX_FIELD_LENGTH = 120;
    private static final int MAX_REPORT_BYTES = 1024 * 1024;
    private static final int BANDWIDTH_PAYLOAD_BYTES = 1024;
    private static final int MAX_BANDWIDTH_BYTES = 2 * 1024 * 1024;
    private static final int BANDWIDTH_TIMEOUT_MS = 5000;
    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final DateTimeFormatter FILE_TIME = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private static final DateTimeFormatter HUMAN_TIME = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    // Premium light theme: off-white and lavender surfaces, muted accents.
    private static final Color BG = new Color(0xF7, 0xF5, 0xFB);
    private static final Color CARD = Color.WHITE;
    private static final Color CARD_SOFT = new Color(0xFC, 0xFB, 0xFE);
    private static final Color SIDEBAR = new Color(0xFC, 0xFB, 0xFE);
    private static final Color SIDEBAR_ACTIVE = new Color(0xF0, 0xEA, 0xFA);
    private static final Color SIDEBAR_HOVER = new Color(0xF6, 0xF2, 0xFC);
    private static final Color BORDER = new Color(0xE8, 0xE3, 0xF0);
    private static final Color BORDER_STRONG = new Color(0xDD, 0xD5, 0xEA);
    private static final Color PURPLE = new Color(0x7C, 0x5C, 0xC4);
    private static final Color PURPLE_DARK = new Color(0x62, 0x46, 0xA8);
    private static final Color LAVENDER = new Color(0xB9, 0xA5, 0xE8);
    private static final Color PINK = new Color(0xD8, 0xA7, 0xC4);
    private static final Color MINT = new Color(0x7F, 0xBF, 0xAA);
    private static final Color AMBER = new Color(0xE3, 0xB8, 0x71);
    private static final Color RED = new Color(0xC9, 0x7C, 0x86);
    private static final Color TEXT = new Color(0x2E, 0x2C, 0x36);
    private static final Color MUTED = new Color(0x8A, 0x87, 0x98);
    private static final Color GREEN = new Color(0x6F, 0xB3, 0x9A);
    private static final Color TABLE_ALT = new Color(0xFB, 0xFA, 0xFE);

    private static Font regularFont, boldFont, titleFont, smallFont;

    // ---- runtime/config ----
    private final String serverHost;
    private final int tcpPort;
    private final int udpPort;
    private final String deviceName;
    private final String operatorNote;
    private final boolean simulateLoss;
    private final boolean bandwidthProbe;
    private final Path reportDir;

    private volatile boolean running = true;
    private volatile Socket tcpSocket;
    private volatile DatagramSocket udpSocket;
    private volatile Thread heartbeatThread;
    private volatile int deviceId = -1;
    private volatile String deviceNameConfirmed = "";
    private volatile String lastServerIp = "";
    private volatile long lastRttMs = -1;
    private volatile double lastJitterMs = 0;
    private volatile double lastPacketLossPct = 0;
    private volatile String connectionState = "DISCONNECTED";

    // ---- UI state ----
    private JFrame frame;
    private JLabel headerTitle, headerSubtitle;
    private CardLayout contentLayout;
    private JPanel contentArea;
    private final Map<String, JButton> navButtons = new LinkedHashMap<>();
    private JLabel statusDot, statusLabel, idLabel, serverLabel;
    private JTextField hostField, tcpPortField, udpPortField;
    private JTextArea logArea;
    private DefaultTableModel diagModel;
    private JTable diagTable;
    private JTextArea analysisArea;
    private JTextArea reportPreview;
    private JProgressBar progressBar;
    private JLabel progressLabel;
    private JButton runButton, uploadButton, connectButton;
    private volatile DiagnosticReport lastReport;
    private final List<DiagnosticReport> localHistory = new CopyOnWriteArrayList<>();
    private final DefaultTableModel historyModel = new DefaultTableModel(
            new String[] {"Report ID", "Generated", "Status", "Failed", "Problems"}, 0) {
        public boolean isCellEditable(int r, int c) { return false; }
    };

    // ---- issue investigation state ----
    private JComboBox<String> issueCategoryBox;
    private JTextArea issueDescriptionArea, expectedArea, actualArea;
    private JTextField targetField, targetPortField, workingNetworkField, failingNetworkField;
    private JCheckBox autoUploadBox, traceBox;
    private JButton startInvestigationButton, cancelInvestigationButton, uploadInvestigationButton;
    private JLabel investigationStageLabel, investigationResultStatus;
    private JProgressBar investigationProgress;
    private DefaultTableModel investigationProgressModel;
    private JTable investigationProgressTable;
    private JPanel investigationResultsHost;
    private JTextArea investigationResultPreview;
    private final List<InvestigationReport> investigationHistory = new CopyOnWriteArrayList<>();
    private DefaultTableModel overviewInvestigationModel;
    private DefaultTableModel deviceInterfaceModel;
    private JLabel deviceHostValue, deviceIpValue, deviceIdValue, deviceStateValue;
    private volatile boolean investigationRunning;
    private volatile boolean investigationCancelled;
    private volatile InvestigationReport lastInvestigation;

    public Client(String serverHost, int tcpPort, int udpPort, String deviceName,
                  String operatorNote, boolean simulateLoss, boolean bandwidthProbe,
                  Path reportDir) {
        this.serverHost = serverHost;
        this.tcpPort = tcpPort;
        this.udpPort = udpPort;
        this.deviceName = deviceName;
        this.operatorNote = operatorNote;
        this.simulateLoss = simulateLoss;
        this.bandwidthProbe = bandwidthProbe;
        this.reportDir = reportDir;
    }

    public static void main(String[] args) throws Exception {
        String host = arg(args, "host", env("NETWATCH_SERVER_HOST", DEFAULT_HOST));
        int tcp = parsePort(arg(args, "tcp-port", env("NETWATCH_TCP_PORT", String.valueOf(DEFAULT_TCP_PORT))), DEFAULT_TCP_PORT);
        int udp = parsePort(arg(args, "udp-port", env("NETWATCH_UDP_PORT", String.valueOf(DEFAULT_UDP_PORT))), DEFAULT_UDP_PORT);
        String name = arg(args, "name", "");
        String note = arg(args, "note", "");
        boolean simulate = hasFlag(args, "--simulate-loss");
        boolean bandwidth = hasFlag(args, "--bandwidth");
        boolean cli = hasFlag(args, "--cli");
        boolean diagnoseOnly = hasFlag(args, "--diagnose");
        boolean investigateOnly = hasFlag(args, "--investigate");
        Path out = Paths.get(arg(args, "report-dir",
                Paths.get(System.getProperty("user.home", "."), "NetWatch", "client-reports").toString()));

        if (name.isBlank()) name = defaultDeviceName();

        Client client = new Client(host, tcp, udp, name, note, simulate, bandwidth, out);
        if (diagnoseOnly) {
            client.runHeadlessDiagnostics();
            return;
        }
        if (investigateOnly) {
            client.runHeadlessInvestigation(arg(args, "issue", ""),
                    arg(args, "category", "Auto detect"), arg(args, "target", ""),
                    parsePort(arg(args, "target-port", "443"), 443),
                    arg(args, "working", ""), arg(args, "failing", ""),
                    arg(args, "expected", ""), arg(args, "actual", ""),
                    hasFlag(args, "--no-upload"),
                    parsePort(arg(args, "cancel-after-ms", "0"), 0));
            return;
        }
        if (cli) {
            client.runCli();
            return;
        }
        SwingUtilities.invokeLater(client::buildUi);
    }

    // ---------------- CLI / HEADLESS ----------------

    private void runCli() throws Exception {
        logConsole("NetWatch Client starting (CLI mode)");
        logConsole("Server " + serverHost + " TCP=" + tcpPort + " UDP=" + udpPort);
        register();
        startHeartbeat();
        if (bandwidthProbe) runBandwidthProbeCli();
        Runtime.getRuntime().addShutdownHook(new Thread(this::shutdown));
        logConsole("Connected as " + deviceNameConfirmed + " (ID " + deviceId + "). Press Ctrl+C to stop.");
        while (running) {
            Thread.sleep(1000);
            if (heartbeatThread == null || !heartbeatThread.isAlive()) startHeartbeat();
        }
    }

    private void runHeadlessDiagnostics() {
        logConsole("NetWatch diagnostic run (headless)");
        DiagnosticReport report = runDiagnostics(msg -> System.out.println("[diag] " + msg), (pct, m) -> System.out.println("[diag " + pct + "%] " + m));
        lastReport = report;
        saveReportLocally(report);
        System.out.println();
        System.out.println(report.toText());
        if (!serverHost.isBlank()) {
            try {
                register();
                UploadResult up = uploadReport(report, msg -> System.out.println("[upload] " + msg), (pct, m) -> System.out.println("[upload " + pct + "%] " + m));
                System.out.println("Upload: " + up.message);
                shutdown();
            } catch (Exception e) {
                System.out.println("Upload skipped: " + e.getMessage());
            }
        }
    }

    private void runHeadlessInvestigation(String issue, String category, String target, int port,
                                          String working, String failing, String argExpected,
                                          String argActual, boolean noUpload,
                                          int cancelAfterMs) {
        logConsole("NetWatch issue investigation (headless)");
        if (cancelAfterMs > 0) {
            Thread cancelWatch = new Thread(() -> {
                try { Thread.sleep(cancelAfterMs); } catch (InterruptedException ignored) { return; }
                investigationCancelled = true;
                System.out.println("[inv] Cancellation requested by test harness after "
                        + cancelAfterMs + " ms");
            }, "NetWatch-investigation-cancel-test");
            cancelWatch.setDaemon(true);
            cancelWatch.start();
        }
        InvestigationReport report = runInvestigation(issue, category, target, port, working, failing,
                argExpected, argActual,
                msg -> System.out.println("[inv] " + msg),
                (pct, msg) -> System.out.println("[inv " + pct + "%] " + msg));
        lastInvestigation = report;
        Path file = saveInvestigationLocally(report);
        if (file != null) System.out.println("Saved: " + file);
        System.out.println();
        System.out.println(report.toText());
        if (!noUpload && !serverHost.isBlank()) {
            try {
                register();
                UploadResult up = uploadInvestigation(report, msg -> System.out.println("[upload] " + msg),
                        (pct, msg) -> System.out.println("[upload " + pct + "%] " + msg));
                System.out.println("Upload: " + up.message);
                shutdown();
            } catch (Exception e) {
                System.out.println("Upload skipped: " + e.getMessage());
            }
        }
    }

    // ---------------- UI ----------------

    private void buildUi() {
        initFonts();
        installLookAndFeel();
        frame = new JFrame("NetWatch Client");
        frame.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new WindowAdapter() {
            public void windowClosing(WindowEvent e) { shutdownAndExit(); }
        });
        frame.setMinimumSize(new Dimension(1180, 760));
        frame.setSize(1320, 820);
        frame.setLocationRelativeTo(null);
        frame.setLayout(new BorderLayout());
        frame.getContentPane().setBackground(BG);

        frame.add(buildSidebar(), BorderLayout.WEST);
        frame.add(buildMain(), BorderLayout.CENTER);

        frame.setVisible(true);
        logUi("Client ready. Configure the server and click Connect.");
        setConnectionState("DISCONNECTED", "Not connected");
        // auto-connect in background
        runAsync("Connecting", () -> {
            try { connectToServer(); } catch (Exception ex) { logUi("Auto-connect failed: " + ex.getMessage()); }
        });
    }

    private JPanel buildSidebar() {
        JPanel side = new JPanel();
        side.setLayout(new BoxLayout(side, BoxLayout.Y_AXIS));
        side.setBackground(SIDEBAR);
        side.setBorder(new CompoundBorder(new MatteBorder(0,0,0,1,BORDER), new EmptyBorder(22,16,20,16)));
        side.setPreferredSize(new Dimension(240, 0));

        JPanel brand = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        brand.setOpaque(false); brand.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel dot = new JLabel("\u25CF");
        dot.setForeground(PURPLE); dot.setFont(new Font("SansSerif", Font.BOLD, 22));
        JLabel name = new JLabel("  NetWatch");
        name.setFont(boldFont); name.setForeground(TEXT);
        brand.add(dot); brand.add(name);
        JLabel sub = new JLabel("Client diagnostics");
        sub.setFont(smallFont); sub.setForeground(MUTED);
        sub.setBorder(new EmptyBorder(6,4,0,0)); sub.setAlignmentX(Component.LEFT_ALIGNMENT);
        side.add(brand); side.add(sub); side.add(Box.createVerticalStrut(26));

        addNav(side, "Overview", "O");
        addNav(side, "Issue Investigation", "I");
        addNav(side, "Investigation Results", "R");
        addNav(side, "Diagnostics", "D");
        addNav(side, "Devices", "V");
        addNav(side, "Reports", "P");
        addNav(side, "Settings", "S");
        side.add(Box.createVerticalGlue());

        JPanel info = new JPanel(); info.setOpaque(false); info.setLayout(new BoxLayout(info, BoxLayout.Y_AXIS));
        info.setAlignmentX(Component.LEFT_ALIGNMENT);
        info.setBorder(new CompoundBorder(new LineBorder(BORDER,1,true), new EmptyBorder(12,12,12,12)));
        JLabel who = new JLabel(deviceName);
        who.setFont(new Font(regularFont.getName(), Font.BOLD, 12)); who.setForeground(TEXT);
        JLabel hint = new JLabel("This device");
        hint.setFont(smallFont); hint.setForeground(MUTED);
        info.add(who); info.add(Box.createVerticalStrut(2)); info.add(hint);
        side.add(info);
        return side;
    }

    private void addNav(JPanel side, String name, String icon) {
        JButton b = new JButton("  " + icon + "    " + name);
        b.setHorizontalAlignment(SwingConstants.LEFT);
        b.setMaximumSize(new Dimension(Integer.MAX_VALUE, 40));
        b.setAlignmentX(Component.LEFT_ALIGNMENT);
        b.setFont(regularFont);
        b.setForeground(TEXT);
        b.setBackground(SIDEBAR);
        b.setBorder(new EmptyBorder(10,12,10,12));
        b.setFocusPainted(false);
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        b.addActionListener(e -> showPage(name));
        navButtons.put(name, b);
        side.add(b);
        side.add(Box.createVerticalStrut(4));
    }

    private JPanel buildMain() {
        JPanel main = new JPanel(new BorderLayout());
        main.setOpaque(false);

        JPanel header = new JPanel(new BorderLayout(12, 0));
        header.setOpaque(false);
        header.setBorder(new CompoundBorder(new MatteBorder(0,0,1,0,BORDER), new EmptyBorder(16,24,14,24)));

        JPanel titles = new JPanel(); titles.setOpaque(false); titles.setLayout(new BoxLayout(titles, BoxLayout.Y_AXIS));
        headerTitle = new JLabel("Overview");
        headerTitle.setFont(titleFont); headerTitle.setForeground(TEXT);
        headerSubtitle = new JLabel("Network diagnostics, investigation and evidence in one place.");
        headerSubtitle.setFont(smallFont); headerSubtitle.setForeground(MUTED);
        titles.add(headerTitle); titles.add(Box.createVerticalStrut(3)); titles.add(headerSubtitle);

        JPanel status = new JPanel(new FlowLayout(FlowLayout.RIGHT, 10, 6));
        status.setOpaque(false);
        statusDot = new JLabel("\u25CF"); statusDot.setForeground(RED); statusDot.setFont(new Font("SansSerif", Font.BOLD, 14));
        statusLabel = new JLabel("Disconnected"); statusLabel.setFont(smallFont); statusLabel.setForeground(MUTED);
        idLabel = new JLabel("ID: -"); idLabel.setFont(smallFont); idLabel.setForeground(MUTED);
        serverLabel = new JLabel(serverHost + ":" + tcpPort); serverLabel.setFont(smallFont); serverLabel.setForeground(MUTED);
        connectButton = primaryButton("Connect");
        connectButton.addActionListener(e -> runAsync("Connecting", () -> {
            try {
                if (deviceId >= 0) disconnect();
                connectToServer();
            } catch (Exception ex) {
                logUi("Connect failed: " + ex.getMessage());
                showError("Connection failed", ex.getMessage());
            }
        }));
        status.add(statusDot); status.add(statusLabel); status.add(idLabel); status.add(serverLabel); status.add(connectButton);

        header.add(titles, BorderLayout.WEST);
        header.add(status, BorderLayout.EAST);

        contentLayout = new CardLayout();
        contentArea = new JPanel(contentLayout);
        contentArea.setOpaque(false);
        contentArea.add(wrapPage(buildOverviewPage()), "Overview");
        contentArea.add(wrapPage(buildIssueInvestigationPage()), "Issue Investigation");
        contentArea.add(wrapPage(buildInvestigationResultsPage()), "Investigation Results");
        contentArea.add(wrapPage(buildDiagnosticsPage()), "Diagnostics");
        contentArea.add(wrapPage(buildDevicesPage()), "Devices");
        contentArea.add(wrapPage(buildReportsPage()), "Reports");
        contentArea.add(wrapPage(buildSettingsPage()), "Settings");

        main.add(header, BorderLayout.NORTH);
        main.add(contentArea, BorderLayout.CENTER);
        showPage("Overview");
        return main;
    }

    private JScrollPane wrapPage(JPanel page) {
        JScrollPane sp = new JScrollPane(page);
        sp.setBorder(null);
        sp.getViewport().setBackground(BG);
        sp.setHorizontalScrollBarPolicy(ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        sp.getVerticalScrollBar().setUnitIncrement(14);
        return sp;
    }

    private void showPage(String name) {
        if (contentLayout == null) return;
        contentLayout.show(contentArea, name);
        for (Map.Entry<String, JButton> e : navButtons.entrySet()) {
            boolean active = e.getKey().equals(name);
            e.getValue().setBackground(active ? SIDEBAR_ACTIVE : SIDEBAR);
            e.getValue().setForeground(active ? PURPLE : TEXT);
            e.getValue().setFont(active ? boldFont : regularFont);
        }
        if (headerTitle != null) headerTitle.setText(name);
        if (headerSubtitle != null) {
            headerSubtitle.setText(switch (name) {
                case "Issue Investigation" -> "Describe the problem, compare interfaces, and collect real evidence.";
                case "Investigation Results" -> "Protocol-stage comparison, confirmed evidence and possible causes.";
                case "Diagnostics" -> "Standard real checks and the rule-based problem analysis.";
                case "Devices" -> "This device and the interfaces that are actually present.";
                case "Reports" -> "Review, save and upload structured diagnostic reports.";
                case "Settings" -> "Server connection and local storage.";
                default -> "Network diagnostics, investigation and evidence in one place.";
            });
        }
        if ("Devices".equals(name)) refreshDeviceInterfaces();
    }

    private JPanel buildOverviewPage() {
        JPanel page = page();
        page.add(sectionTitle("Overview"));
        page.add(Box.createVerticalStrut(4));
        page.add(mutedLabel("Current connection and the last diagnostic result."));
        page.add(Box.createVerticalStrut(16));

        JPanel cards = new JPanel(new GridLayout(1, 4, 14, 0));
        cards.setOpaque(false); cards.setMaximumSize(new Dimension(Integer.MAX_VALUE, 110));
        cards.add(metricCard("CONNECTION", "Disconnected", PURPLE));
        cards.add(metricCard("DEVICE ID", "-", MINT));
        cards.add(metricCard("SERVER", serverHost + ":" + tcpPort, PINK));
        cards.add(metricCard("LAST REPORT", "None", AMBER));
        page.add(cards);
        page.add(Box.createVerticalStrut(18));

        JPanel actions = card();
        actions.setLayout(new BorderLayout(12, 10));
        actions.add(cardTitle("Quick actions"), BorderLayout.NORTH);
        JPanel btns = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        btns.setOpaque(false);
        runButton = primaryButton("Run diagnostics");
        runButton.addActionListener(e -> startDiagnostics());
        uploadButton = secondaryButton("Upload last report");
        uploadButton.addActionListener(e -> startUpload());
        uploadButton.setEnabled(false);
        JButton saveBtn = ghostButton("Save report locally");
        saveBtn.addActionListener(e -> saveCurrentReport());
        JButton investigateBtn = secondaryButton("Investigate an issue");
        investigateBtn.addActionListener(e -> showPage("Issue Investigation"));
        btns.add(investigateBtn); btns.add(runButton); btns.add(uploadButton); btns.add(saveBtn);
        actions.add(btns, BorderLayout.CENTER);

        progressLabel = mutedLabel("Ready.");
        progressLabel.setBorder(new EmptyBorder(6,2,0,0));
        progressBar = new JProgressBar(0, 100);
        progressBar.setStringPainted(true);
        progressBar.setForeground(PURPLE);
        progressBar.setBackground(new Color(0xEE, 0xE8, 0xF6));
        progressBar.setBorder(new LineBorder(BORDER, 1, true));
        progressBar.setPreferredSize(new Dimension(100, 18));
        JPanel prog = new JPanel(new BorderLayout(8,4)); prog.setOpaque(false);
        prog.add(progressLabel, BorderLayout.NORTH); prog.add(progressBar, BorderLayout.CENTER);
        actions.add(prog, BorderLayout.SOUTH);

        page.add(actions);
        page.add(Box.createVerticalStrut(18));

        JPanel logCard = card();
        logCard.setLayout(new BorderLayout(0, 8));
        logCard.add(cardTitle("Activity"), BorderLayout.NORTH);
        logArea = new JTextArea();
        logArea.setEditable(false); logArea.setLineWrap(true); logArea.setWrapStyleWord(true);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        logArea.setBackground(new Color(0xFC, 0xFA, 0xFF));
        logArea.setForeground(TEXT);
        logArea.setBorder(new EmptyBorder(10,10,10,10));
        JScrollPane sp = new JScrollPane(logArea); styleScroll(sp); sp.setPreferredSize(new Dimension(100, 260));
        logCard.add(sp, BorderLayout.CENTER);
        page.add(logCard);
        page.add(Box.createVerticalGlue());
        return page;
    }

    private JPanel buildDiagnosticsPage() {
        JPanel page = page();
        page.add(sectionTitle("Diagnostics"));
        page.add(Box.createVerticalStrut(4));
        page.add(mutedLabel("Real checks from this device. A failed test is evidence; the cause shown below is a possible explanation."));
        page.add(Box.createVerticalStrut(14));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        actions.setOpaque(false); actions.setAlignmentX(Component.LEFT_ALIGNMENT);
        JButton run = primaryButton("Run diagnostics");
        run.addActionListener(e -> startDiagnostics());
        JButton export = ghostButton("Export report text");
        export.addActionListener(e -> saveCurrentReport());
        actions.add(run); actions.add(export);
        page.add(actions);
        page.add(Box.createVerticalStrut(14));

        diagModel = new DefaultTableModel(new String[] {"Test", "Status", "Result", "Time (ms)", "What this means"}, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        diagTable = new JTable(diagModel);
        styleTable(diagTable);
        diagTable.getColumnModel().getColumn(0).setPreferredWidth(180);
        diagTable.getColumnModel().getColumn(1).setPreferredWidth(110);
        diagTable.getColumnModel().getColumn(2).setPreferredWidth(260);
        diagTable.getColumnModel().getColumn(3).setPreferredWidth(80);
        diagTable.getColumnModel().getColumn(4).setPreferredWidth(520);
        diagTable.setDefaultRenderer(Object.class, new StatusRowRenderer());
        JScrollPane tableSp = new JScrollPane(diagTable);
        styleScroll(tableSp); tableSp.setPreferredSize(new Dimension(100, 260));

        JPanel tableCard = card(); tableCard.setLayout(new BorderLayout(0,8));
        tableCard.add(cardTitle("Test results"), BorderLayout.NORTH);
        tableCard.add(tableSp, BorderLayout.CENTER);
        page.add(tableCard);
        page.add(Box.createVerticalStrut(14));

        JPanel analysisCard = card(); analysisCard.setLayout(new BorderLayout(0,8));
        analysisCard.add(cardTitle("Problem analysis"), BorderLayout.NORTH);
        analysisArea = new JTextArea("No diagnostics run yet.");
        analysisArea.setEditable(false); analysisArea.setLineWrap(true); analysisArea.setWrapStyleWord(true);
        analysisArea.setFont(regularFont); analysisArea.setBackground(CARD); analysisArea.setForeground(TEXT);
        analysisArea.setBorder(new EmptyBorder(6,4,6,4));
        JScrollPane aSp = new JScrollPane(analysisArea); styleScroll(aSp); aSp.setPreferredSize(new Dimension(100, 180));
        analysisCard.add(aSp, BorderLayout.CENTER);
        page.add(analysisCard);
        return page;
    }

    private JPanel buildReportsPage() {
        JPanel page = page();
        page.add(sectionTitle("Reports"));
        page.add(Box.createVerticalStrut(4));
        page.add(mutedLabel("Generated reports are saved locally and can be uploaded to the engineer's server."));
        page.add(Box.createVerticalStrut(14));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        actions.setOpaque(false); actions.setAlignmentX(Component.LEFT_ALIGNMENT);
        JButton gen = primaryButton("Generate / refresh report");
        gen.addActionListener(e -> { if (lastReport == null) startDiagnostics(); else { refreshReportPreview(); logUi("Report preview refreshed."); } });
        JButton upload = secondaryButton("Upload to server");
        upload.addActionListener(e -> startUpload());
        JButton save = ghostButton("Save as file");
        save.addActionListener(e -> saveCurrentReport());
        actions.add(gen); actions.add(upload); actions.add(save);
        page.add(actions);
        page.add(Box.createVerticalStrut(14));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        split.setResizeWeight(0.35);
        split.setBorder(null); split.setOpaque(false);

        JTable hist = new JTable(historyModel);
        styleTable(hist);
        hist.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        hist.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int row = hist.getSelectedRow();
            if (row >= 0 && row < localHistory.size()) {
                reportPreview.setText(localHistory.get(row).toText());
                reportPreview.setCaretPosition(0);
            }
        });
        JScrollPane hsp = new JScrollPane(hist); styleScroll(hsp);
        JPanel hCard = card(); hCard.setLayout(new BorderLayout(0,8));
        hCard.add(cardTitle("Local report history"), BorderLayout.NORTH); hCard.add(hsp, BorderLayout.CENTER);

        reportPreview = new JTextArea("No report generated yet. Run diagnostics first.");
        reportPreview.setEditable(false); reportPreview.setLineWrap(false);
        reportPreview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        reportPreview.setBackground(new Color(0xFB, 0xFA, 0xFF)); reportPreview.setForeground(TEXT);
        reportPreview.setBorder(new EmptyBorder(10,10,10,10));
        JScrollPane psp = new JScrollPane(reportPreview); styleScroll(psp);
        JPanel pCard = card(); pCard.setLayout(new BorderLayout(0,8));
        pCard.add(cardTitle("Report preview"), BorderLayout.NORTH); pCard.add(psp, BorderLayout.CENTER);

        split.setTopComponent(hCard);
        split.setBottomComponent(pCard);
        split.setPreferredSize(new Dimension(100, 520));
        split.setAlignmentX(Component.LEFT_ALIGNMENT);
        page.add(split);
        return page;
    }

    private JPanel buildSettingsPage() {
        JPanel page = page();
        page.add(sectionTitle("Settings"));
        page.add(Box.createVerticalStrut(4));
        page.add(mutedLabel("Server connection and local report storage. Changes apply when you reconnect."));
        page.add(Box.createVerticalStrut(16));

        JPanel form = card(); form.setLayout(new GridBagLayout());
        GridBagConstraints lc = new GridBagConstraints(); lc.gridx=0; lc.anchor=GridBagConstraints.WEST; lc.insets=new Insets(8,8,8,12);
        GridBagConstraints fc = new GridBagConstraints(); fc.gridx=1; fc.weightx=1; fc.fill=GridBagConstraints.HORIZONTAL; fc.insets=new Insets(8,0,8,8);

        hostField = field(serverHost);
        tcpPortField = field(String.valueOf(tcpPort));
        udpPortField = field(String.valueOf(udpPort));

        int row = 0;
        addFormRow(form, lc, fc, row++, "Server address", hostField);
        addFormRow(form, lc, fc, row++, "TCP port", tcpPortField);
        addFormRow(form, lc, fc, row++, "UDP port", udpPortField);
        addFormRow(form, lc, fc, row++, "Device name", new JLabel(deviceName));
        addFormRow(form, lc, fc, row++, "Report folder", new JLabel(reportDir.toAbsolutePath().toString()));
        addFormRow(form, lc, fc, row++, "Simulation mode", new JLabel(simulateLoss ? "ENABLED (--simulate-loss)" : "Disabled (real measurements)"));

        page.add(form);
        page.add(Box.createVerticalStrut(14));

        JPanel btns = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0)); btns.setOpaque(false); btns.setAlignmentX(Component.LEFT_ALIGNMENT);
        JButton apply = primaryButton("Apply and reconnect");
        apply.addActionListener(e -> applySettingsAndReconnect());
        JButton test = ghostButton("Test server reachability");
        test.addActionListener(e -> runAsync("Testing server", this::testServerReachability));
        btns.add(apply); btns.add(test);
        page.add(btns);
        page.add(Box.createVerticalStrut(14));

        JPanel note = card(); note.setLayout(new BorderLayout());
        JLabel n = mutedLabel("NetWatch uses TCP for registration/report upload and UDP for heartbeats. "
                + "If ICMP ping is blocked, reachability is also checked by TCP connection.");
        n.setBorder(new EmptyBorder(4,4,4,4)); note.add(n, BorderLayout.CENTER);
        page.add(note);
        return page;
    }

    private void addFormRow(JPanel form, GridBagConstraints lc, GridBagConstraints fc, int row, String label, JComponent field) {
        lc.gridy = row; fc.gridy = row;
        JLabel l = new JLabel(label); l.setFont(regularFont); l.setForeground(MUTED);
        if (field instanceof JLabel jl) { jl.setFont(regularFont); jl.setForeground(TEXT); }
        form.add(l, lc); form.add(field, fc);
    }

    // ---------------- ACTIONS ----------------

    private void startDiagnostics() {
        runAsync("Running diagnostics", () -> {
            DiagnosticReport report = runDiagnostics(this::logUi, this::setProgress);
            lastReport = report;
            saveReportLocally(report);
            SwingUtilities.invokeLater(() -> {
                refreshDiagTable(report);
                refreshAnalysis(report);
                refreshReportPreview();
                addHistory(report);
                if (uploadButton != null) uploadButton.setEnabled(true);
                setProgress(100, "Diagnostics complete: " + report.overallStatus());
            });
            logUi("Diagnostics complete: " + report.overallStatus() + " (" + report.failedTests + " failed tests)");
        });
    }

    private void startUpload() {
        DiagnosticReport report = lastReport;
        if (report == null) { showError("No report", "Run diagnostics first so there is a report to upload."); return; }
        runAsync("Uploading report", () -> {
            try {
                if (deviceId < 0) connectToServer();
                UploadResult result = uploadReport(report, this::logUi, this::setProgress);
                logUi("Upload: " + result.message);
                SwingUtilities.invokeLater(() -> {
                    setProgress(100, result.ok ? "Upload complete" : "Upload failed");
                    if (result.ok) JOptionPane.showMessageDialog(frame, result.message,
                            "Report uploaded", JOptionPane.INFORMATION_MESSAGE);
                    else showError("Upload failed", result.message);
                });
            } catch (Exception ex) {
                logUi("Upload failed: " + ex.getMessage());
                SwingUtilities.invokeLater(() -> showError("Upload failed", ex.getMessage()));
            }
        });
    }

    private void saveCurrentReport() {
        DiagnosticReport report = lastReport;
        if (report == null) { showError("No report", "Run diagnostics first."); return; }
        Path file = saveReportLocally(report);
        if (file != null) {
            logUi("Report saved: " + file);
            JOptionPane.showMessageDialog(frame, "Saved:\n" + file, "Report saved", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void applySettingsAndReconnect() {
        String newHost = hostField.getText().trim();
        int newTcp = parsePort(tcpPortField.getText().trim(), tcpPort);
        int newUdp = parsePort(udpPortField.getText().trim(), udpPort);
        if (newHost.isBlank()) { showError("Invalid setting", "Server address cannot be empty."); return; }
        // mutate by recreating connection with new values through fields
        // (fields are final for config defaults; we use the text fields as source of truth for reconnect)
        runAsync("Reconnecting", () -> {
            try {
                disconnect();
                connectToServer(newHost, newTcp, newUdp);
                SwingUtilities.invokeLater(() -> serverLabel.setText(newHost + ":" + newTcp));
            } catch (Exception ex) {
                logUi("Reconnect failed: " + ex.getMessage());
                SwingUtilities.invokeLater(() -> showError("Reconnect failed", ex.getMessage()));
            }
        });
    }

    private void testServerReachability() {
        String host = hostField.getText().trim();
        int tcp = parsePort(tcpPortField.getText().trim(), tcpPort);
        long start = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, tcp), 3000);
            long ms = (System.nanoTime() - start) / 1_000_000;
            logUi("Server reachability OK: TCP " + host + ":" + tcp + " (" + ms + " ms)");
            SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(frame,
                    "Server reachable via TCP\n" + host + ":" + tcp + "\nResponse: " + ms + " ms",
                    "Reachability", JOptionPane.INFORMATION_MESSAGE));
        } catch (Exception ex) {
            logUi("Server reachability failed: " + ex.getMessage());
            SwingUtilities.invokeLater(() -> showError("Server not reachable",
                    "Could not open TCP connection to " + host + ":" + tcp + "\n" + ex.getMessage()
                    + "\n\nThis is evidence of a server/network path issue, not proof of a specific cause."));
        }
    }

    private void runAsync(String label, ThrowingRunnable task) {
        setBusy(true, label + "...");
        Thread t = new Thread(() -> {
            try { task.run(); }
            catch (Exception ex) {
                logUi(label + " failed: " + ex.getMessage());
            } finally {
                SwingUtilities.invokeLater(() -> setBusy(false, "Ready."));
            }
        }, "netwatch-client-worker");
        t.setDaemon(true);
        t.start();
    }

    private void setBusy(boolean busy, String message) {
        if (progressLabel != null) progressLabel.setText(message);
        if (progressBar != null) {
            progressBar.setIndeterminate(busy);
            if (!busy && progressBar.getValue() == 0) progressBar.setStringPainted(true);
        }
        if (runButton != null) runButton.setEnabled(!busy);
        if (connectButton != null) connectButton.setEnabled(!busy);
        if (frame != null) frame.setCursor(busy ? Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR) : Cursor.getDefaultCursor());
    }

    private void setProgress(int percent, String message) {
        SwingUtilities.invokeLater(() -> {
            if (progressBar != null) { progressBar.setIndeterminate(false); progressBar.setValue(Math.max(0, Math.min(100, percent))); }
            if (progressLabel != null) progressLabel.setText(message);
        });
    }

    // ---------------- NETWORK: REGISTRATION / HEARTBEAT ----------------

    private synchronized void connectToServer() throws Exception {
        connectToServer(serverHost, tcpPort, udpPort);
    }

    private synchronized void connectToServer(String host, int tcp, int udp) throws Exception {
        if (deviceId >= 0 && tcpSocket != null && !tcpSocket.isClosed()) return;
        setConnectionState("CONNECTING", "Connecting...");
        logUi("Connecting to " + host + ":" + tcp + " ...");
        try {
            register(host, tcp);
            startHeartbeat(host, udp);
            setConnectionState("CONNECTED", "Connected");
            logUi("Registered as " + deviceNameConfirmed + " (ID " + deviceId + ")");
        } catch (Exception e) {
            setConnectionState("DISCONNECTED", "Disconnected");
            throw e;
        }
    }

    private synchronized void register() throws Exception { register(serverHost, tcpPort); }

    private synchronized void register(String host, int tcp) throws Exception {
        closeQuietly(tcpSocket);
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(host, tcp), REGISTRATION_TIMEOUT_MS);
        socket.setSoTimeout(REGISTRATION_TIMEOUT_MS);
        BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
        PrintWriter out = new PrintWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);

        out.println(safe(deviceName));
        out.println(safe(localHostname()));
        out.println(safe(System.getProperty("os.name", "Unknown OS")));
        out.println(safe(System.getProperty("os.arch", "unknown")));
        out.println(Runtime.getRuntime().availableProcessors());
        out.println(safe(localMac()));
        out.println("Desktop Client");

        String response = in.readLine();
        if (response == null) throw new IOException("Server closed the connection during registration.");
        if (response.startsWith("ERROR|")) throw new IOException("Registration rejected: " + response.substring(6));
        try {
            deviceId = Integer.parseInt(response.trim());
        } catch (NumberFormatException e) {
            throw new IOException("Unexpected registration response: " + response);
        }
        String confirmed = in.readLine();
        deviceNameConfirmed = (confirmed == null || confirmed.isBlank()) ? deviceName : confirmed.trim();
        lastServerIp = socket.getInetAddress().getHostAddress();
        tcpSocket = socket; // keep open briefly; server doesn't require it, but harmless
        SwingUtilities.invokeLater(() -> {
            if (idLabel != null) idLabel.setText("ID: " + deviceId);
            if (serverLabel != null) serverLabel.setText(host + ":" + tcp);
        });
    }

    private synchronized void startHeartbeat() { startHeartbeat(lastServerIp.isBlank() ? serverHost : lastServerIp, udpPort); }

    private synchronized void startHeartbeat(String host, int udp) {
        stopHeartbeat();
        try {
            udpSocket = new DatagramSocket();
            udpSocket.setSoTimeout(ACK_TIMEOUT_MS);
        } catch (SocketException e) {
            logUi("UDP heartbeat unavailable: " + e.getMessage());
            return;
        }
        final int id = deviceId;
        final InetAddress addr;
        try { addr = InetAddress.getByName(host); }
        catch (Exception e) { logUi("UDP address error: " + e.getMessage()); return; }
        heartbeatThread = new Thread(() -> heartbeatLoop(id, addr, udp), "netwatch-heartbeat");
        heartbeatThread.setDaemon(true);
        heartbeatThread.start();
    }

    private void heartbeatLoop(int id, InetAddress addr, int udp) {
        int seq = 0;
        int consecutiveFailures = 0;
        logUi("Heartbeat started (interval " + HEARTBEAT_INTERVAL_MS + " ms, ACK timeout " + ACK_TIMEOUT_MS + " ms).");
        while (running && deviceId == id) {
            seq++;
            long sent = System.currentTimeMillis();
            String payload = id + "|" + seq + "|" + sent;
            byte[] data = payload.getBytes(StandardCharsets.UTF_8);
            try {
                udpSocket.send(new DatagramPacket(data, data.length, addr, udp));
                byte[] buf = new byte[256];
                DatagramPacket ackPacket = new DatagramPacket(buf, buf.length);
                udpSocket.receive(ackPacket);
                String ack = new String(ackPacket.getData(), 0, ackPacket.getLength(), StandardCharsets.UTF_8).trim();
                long rtt = System.currentTimeMillis() - sent;
                if (ack.equals("ACK|" + seq)) {
                    consecutiveFailures = 0;
                    // exponential-ish smoothing for jitter display
                    lastJitterMs = (lastJitterMs * 0.7) + (Math.abs(rtt - Math.max(0, lastRttMs)) * 0.3);
                    lastRttMs = rtt;
                    lastPacketLossPct = 0;
                    logUiVerbose("Heartbeat ACK seq=" + seq + " rtt=" + rtt + " ms");
                } else {
                    consecutiveFailures++;
                    logUi("Unexpected ACK payload: " + ack);
                }
            } catch (SocketTimeoutException e) {
                consecutiveFailures++;
                lastPacketLossPct = Math.min(100, (consecutiveFailures * 100.0) / RECONNECT_AFTER_FAILURES);
                logUi("Heartbeat timeout seq=" + seq + " (" + consecutiveFailures + "/" + RECONNECT_AFTER_FAILURES + ")");
            } catch (IOException e) {
                if (!running) return;
                consecutiveFailures++;
                logUi("Heartbeat error: " + e.getMessage());
            }

            if (consecutiveFailures >= RECONNECT_AFTER_FAILURES && running) {
                logUi("Heartbeat lost (" + consecutiveFailures + " failures). Reconnecting...");
                setConnectionState("RECONNECTING", "Reconnecting...");
                reconnectLoop();
                return;
            }
            sleepQuiet(HEARTBEAT_INTERVAL_MS);
        }
    }

    private void reconnectLoop() {
        closeQuietly(udpSocket);
        closeQuietly(tcpSocket);
        deviceId = -1;
        while (running) {
            try {
                register();
                startHeartbeat();
                setConnectionState("CONNECTED", "Connected");
                logUi("Reconnected as " + deviceNameConfirmed + " (ID " + deviceId + ")");
                return;
            } catch (Exception e) {
                logUi("Reconnect attempt failed: " + e.getMessage());
                setConnectionState("DISCONNECTED", "Disconnected");
                sleepQuiet(3000);
            }
        }
    }

    private synchronized void disconnect() {
        running = true; // keep app alive, just drop connection
        stopHeartbeat();
        closeQuietly(tcpSocket); tcpSocket = null;
        deviceId = -1;
        SwingUtilities.invokeLater(() -> { if (idLabel != null) idLabel.setText("ID: -"); });
        setConnectionState("DISCONNECTED", "Disconnected");
    }

    private void stopHeartbeat() {
        Thread t = heartbeatThread; heartbeatThread = null;
        if (t != null) t.interrupt();
        closeQuietly(udpSocket); udpSocket = null;
    }

    private void shutdown() {
        running = false;
        stopHeartbeat();
        closeQuietly(tcpSocket);
    }

    private void shutdownAndExit() {
        shutdown();
        if (frame != null) frame.dispose();
        System.exit(0);
    }

    // ---------------- DIAGNOSTICS ----------------

    private DiagnosticReport runDiagnostics(Consumer<String> log, BiIntString progress) {
        List<TestResult> tests = new ArrayList<>();
        List<String> evidence = new ArrayList<>();
        String host = activeHost();
        int tcp = activeTcp();
        progress.accept(2, "Collecting local information...");
        log.accept("Collecting local network information...");

        String localIp = detectLocalIp();
        String ifaceName = detectInterfaceName();
        String subnet = deriveSubnet(localIp);
        String gateway = detectDefaultGateway();
        tests.add(new TestResult("Local IP address", localIp.equals("Unavailable") ? "FAIL" : "PASS",
                localIp, -1, localIp.equals("Unavailable")
                        ? "No non-loopback IPv4 address was detected. The device may not be connected to a network."
                        : "Local address detected on " + ifaceName + (subnet.isBlank() ? "" : " (subnet " + subnet + ")") + "."));
        progress.accept(8, "Local IP: " + localIp);

        // Default gateway
        progress.accept(12, "Checking default gateway...");
        if (gateway.isBlank()) {
            tests.add(new TestResult("Default gateway", "FAIL", "Not detected", -1,
                    "No default gateway was found in the routing table. Local network access may be limited."));
            evidence.add("Default gateway not detected");
        } else {
            ProbeResult gwPing = probeHost(gateway, 1500);
            tests.add(new TestResult("Default gateway", gwPing.reachable ? "PASS" : "FAIL",
                    gateway + (gwPing.reachable ? " reachable" : " not reachable"),
                    gwPing.timeMs,
                    gwPing.reachable ? "The default gateway responded. Local network path appears reachable."
                            : "Gateway " + gateway + " did not respond to ICMP/TCP probe. " + gwPing.detail));
            if (!gwPing.reachable) evidence.add("Gateway " + gateway + " unreachable");
        }

        // Server reachability
        progress.accept(25, "Checking server reachability...");
        ProbeResult serverProbe = probeHost(host, 2000);
        tests.add(new TestResult("Server reachability", serverProbe.reachable ? "PASS" : "FAIL",
                host + (serverProbe.reachable ? " reachable" : " unreachable"), serverProbe.timeMs,
                serverProbe.reachable ? "The server responded to a real probe. " + serverProbe.detail
                        : "The server did not respond to ICMP or TCP probes. " + serverProbe.detail));
        if (!serverProbe.reachable) evidence.add("Server host " + host + " unreachable");

        // Server TCP port
        progress.accept(35, "Checking server TCP port...");
        PortCheck tcpCheck = tcpConnect(host, tcp, 2500);
        tests.add(new TestResult("Server TCP port " + tcp, tcpCheck.open ? "PASS" : "FAIL",
                tcpCheck.open ? "OPEN" : "CLOSED/filtered", tcpCheck.timeMs,
                tcpCheck.open ? "TCP connection to " + host + ":" + tcp + " succeeded."
                        : "TCP connection to " + host + ":" + tcp + " failed: " + tcpCheck.detail
                          + ". This is confirmed evidence of a port/service/path problem."));
        if (!tcpCheck.open) evidence.add("TCP " + host + ":" + tcp + " not reachable");

        // Internet reachability (real public targets, not simulated)
        progress.accept(45, "Checking internet reachability...");
        InternetCheck inet = checkInternet();
        tests.add(new TestResult("Internet reachability", inet.status, inet.result, inet.timeMs, inet.explanation));
        if ("FAIL".equals(inet.status)) evidence.add("Internet reachability failed");

        // DNS
        progress.accept(58, "Checking DNS resolution...");
        DnsCheck dns = checkDns("www.google.com");
        tests.add(new TestResult("DNS resolution", dns.status, dns.result, dns.timeMs, dns.explanation));
        if ("FAIL".equals(dns.status)) evidence.add("DNS resolution failed");

        // Latency / packet loss / jitter
        progress.accept(70, "Measuring latency and packet loss...");
        LatencyStats latency = measureLatency(host, 4, 1000);
        String latencyStatus = latency.sent == 0 ? "NOT AVAILABLE"
                : (latency.received == 0 ? "FAIL" : (latency.lossPercent > 20 || latency.avgMs > 250 ? "WARNING" : "PASS"));
        String latencyResult = latency.sent == 0 ? "No samples"
                : String.format(Locale.US, "avg %.1f ms, min %.1f ms, max %.1f ms", latency.avgMs, latency.minMs, latency.maxMs);
        String latencyExplain = latency.sent == 0 ? "Latency could not be measured: " + latency.detail
                : "Measured with " + latency.received + "/" + latency.sent + " successful probes to " + host + ". " + latency.detail;
        tests.add(new TestResult("Latency", latencyStatus, latencyResult, latency.avgMs, latencyExplain));

        String lossStatus = latency.sent == 0 ? "NOT AVAILABLE" : (latency.lossPercent >= 50 ? "FAIL" : (latency.lossPercent > 0 ? "WARNING" : "PASS"));
        tests.add(new TestResult("Packet loss", lossStatus,
                latency.sent == 0 ? "No samples" : String.format(Locale.US, "%.0f%% (%d/%d lost)", latency.lossPercent, latency.sent - latency.received, latency.sent),
                -1,
                latency.sent == 0 ? "Packet loss could not be measured: " + latency.detail
                        : "Based on real probe replies from " + host + ". Loss may indicate congestion, filtering, or an unstable path."));
        if (latency.lossPercent >= 50) evidence.add("High packet loss " + (int) latency.lossPercent + "%");

        String jitterStatus = latency.sent == 0 ? "NOT AVAILABLE" : (latency.jitterMs > 100 ? "WARNING" : "PASS");
        tests.add(new TestResult("Jitter", jitterStatus,
                latency.sent == 0 ? "No samples" : String.format(Locale.US, "%.1f ms", latency.jitterMs), latency.jitterMs,
                latency.sent == 0 ? "Jitter could not be measured: " + latency.detail
                        : "Jitter is the variation between probe response times. High jitter can make realtime services unstable."));
        if (latency.jitterMs > 100) evidence.add("High jitter " + String.format(Locale.US, "%.1f", latency.jitterMs) + " ms");

        // Website availability
        progress.accept(82, "Checking website availability...");
        WebCheck web = checkWebsite("https://www.google.com");
        tests.add(new TestResult("Website availability", web.status, web.result, web.timeMs, web.explanation));

        // Traceroute (best effort)
        progress.accept(90, "Running traceroute (best effort)...");
        TraceResult trace = traceroute(host);
        tests.add(new TestResult("Traceroute / path", trace.status, trace.result, -1, trace.explanation));

        progress.accept(96, "Applying rule-based analysis...");
        List<ProblemFinding> problems = analyze(tests, gateway, host, dns, inet, tcpCheck, latency);
        DiagnosticReport report = new DiagnosticReport(
                makeReportId(), LocalDateTime.now().format(HUMAN_TIME),
                deviceNameConfirmed.isBlank() ? deviceName : deviceNameConfirmed,
                localHostname(), localIp, System.getProperty("os.name", "Unknown OS"),
                System.getProperty("os.version", ""), System.getProperty("os.arch", ""),
                ifaceName, subnet, gateway, host, String.valueOf(tcp),
                dns.serverHint, operatorNote,
                tests, problems, trace.raw);
        progress.accept(100, "Diagnostics complete");
        return report;
    }

    // ---------------- RULE ENGINE ----------------

    private List<ProblemFinding> analyze(List<TestResult> tests, String gateway, String host,
                                        DnsCheck dns, InternetCheck inet, PortCheck tcp,
                                        LatencyStats latency) {
        List<ProblemFinding> out = new ArrayList<>();
        String device = deviceName.isBlank() ? localHostname() : deviceName;

        if (!tcp.open && !"PASS".equals(inet.status)) {
            out.add(new ProblemFinding("HIGH", "HIGH", "CONFIRMED EVIDENCE",
                    "Network path or server service unavailable",
                    "TCP " + host + ":" + tcp.port + " failed and internet checks also failed",
                    "Local network path, firewall, ISP connectivity, or the server service itself could be responsible. "
                            + "ICMP status alone is not decisive.",
                    "Check the local link/gateway first, then verify the server service on " + host + ":" + tcp.port
                            + " from another device on the same LAN.", device));
        } else if (!tcp.open) {
            out.add(new ProblemFinding("HIGH", "HIGH", "CONFIRMED EVIDENCE",
                    "Server TCP service is not reachable",
                    "TCP connection to " + host + ":" + tcp.port + " failed: " + tcp.detail,
                    "Possible causes are a stopped listener, firewall rule, wrong server address/port, or a route problem.",
                    "Verify the server is running and listening on " + tcp.port + ", then check firewall rules and the configured address.", device));
        }

        if ("FAIL".equals(inet.status)) {
            out.add(new ProblemFinding("HIGH", "HIGH", "CONFIRMED EVIDENCE",
                    "Internet access unavailable",
                    inet.evidence,
                    "Possible causes include gateway/router failure, ISP outage, DNS failure, or local firewall/proxy policy.",
                    "Test the gateway, try DNS lookup and a TCP connection to a known public host, then contact the ISP if local checks pass.",
                    device));
        }

        if ("FAIL".equals(dns.status)) {
            out.add(new ProblemFinding("HIGH", "HIGH", "CONFIRMED EVIDENCE",
                    "DNS resolution failing",
                    dns.result + " (" + dns.explanation + ")",
                    "Possible causes are an unreachable DNS server, incorrect DNS settings, or a local resolver service problem.",
                    "Check configured DNS servers and try resolving a second public name. Check whether direct-IP TCP access still works.", device));
        }

        if (!gateway.isBlank() && gatewayReachable(tests)) {
            // Gateway works: an internet failure is beyond the gateway
            if ("FAIL".equals(inet.status)) {
                out.add(new ProblemFinding("MEDIUM", "MEDIUM", "CONFIRMED EVIDENCE",
                        "Failure is beyond the local gateway",
                        "Default gateway " + gateway + " responded but public internet checks failed",
                        "Possible causes are ISP/upstream routing, DNS, or a policy blocking outbound traffic.",
                        "Escalate to the network provider or firewall administrator with the test evidence.", device));
            }
        }

        if (latency.sent > 0 && latency.lossPercent >= 50) {
            out.add(new ProblemFinding("CRITICAL", "HIGH", "CONFIRMED EVIDENCE",
                    "Severe packet loss on monitor path",
                    String.format(Locale.US, "%d/%d probes to %s failed", latency.sent - latency.received, latency.sent, host),
                    "Possible causes are congestion, a failing link, wireless interference, or traffic filtering.",
                    "Repeat the test at a different time, check local link quality, and compare from another device.", device));
        }

        if (latency.sent > 0 && latency.jitterMs > 100) {
            out.add(new ProblemFinding("MEDIUM", "MEDIUM", "CONFIRMED EVIDENCE",
                    "High latency variation (jitter)",
                    String.format(Locale.US, "jitter %.1f ms to %s", latency.jitterMs, host),
                    "Possible causes are congestion, queuing, or unstable wireless conditions.",
                    "Check load and link quality; jitter matters most for calls and realtime applications.", device));
        }

        if (out.isEmpty()) {
            boolean unavailable = tests.stream().anyMatch(t -> "NOT AVAILABLE".equals(t.status));
            out.add(new ProblemFinding("INFO", unavailable ? "LOW" : "HIGH", "NO FAILING EVIDENCE",
                    unavailable ? "Tests completed with some checks unavailable"
                                : "No confirmed network fault from available evidence",
                    "All performed checks returned healthy results",
                    "Some platforms filter ICMP, so lack of ping alone is not treated as a failure.",
                    "No action needed. Re-run diagnostics if symptoms return.", device));
        }
        return out;
    }

    private boolean gatewayReachable(List<TestResult> tests) {
        return tests.stream().anyMatch(t -> "Default gateway".equals(t.name) && "PASS".equals(t.status));
    }


    // =====================================================================
    // ISSUE INVESTIGATION - INTERPRETER, PLANNER AND COMPARATIVE PROBES
    // =====================================================================

    static final String[] STAGE_ORDER = {
            "Interface detection", "IP configuration", "Route availability",
            "DNS resolution", "TCP connection", "TLS handshake", "HTTPS response",
            "Latency sample"
    };

    static final String[] ISSUE_CATEGORIES = {
            "Auto detect", "VPN connectivity", "Website inaccessible",
            "Internet connectivity", "Slow network", "Internal server inaccessible",
            "Application connectivity", "Other"
    };

    /** Explainable result of the rule-based issue interpreter. */
    static final class Interpretation {
        final String category, confidence, basis;
        final List<String> matched;
        Interpretation(String category, String confidence, String basis, List<String> matched) {
            this.category = category; this.confidence = confidence;
            this.basis = basis; this.matched = matched;
        }
    }

    static final class TargetSpec {
        final String raw, host;
        final int port;
        final boolean isIp, secure;
        TargetSpec(String raw, String host, int port, boolean isIp, boolean secure) {
            this.raw = raw == null ? "" : raw; this.host = host == null ? "" : host;
            this.port = port; this.isIp = isIp; this.secure = secure;
        }
        boolean present() { return !host.isBlank(); }
        String endpoint() { return host + ":" + port; }
    }

    /** A real local network interface with the configuration reported by the OS. */
    static final class NetIface {
        final String display, name, type, ip, subnet, mac, gateway;
        final List<String> dnsServers;
        final boolean wifi, vpn, ethernet;
        NetIface(String display, String name, String type, String ip, String subnet,
                 String mac, String gateway, List<String> dnsServers) {
            this.display = display == null ? "unknown" : display;
            this.name = name == null ? "" : name;
            this.type = type == null ? "Other" : type;
            this.ip = ip == null ? "" : ip;
            this.subnet = subnet == null ? "" : subnet;
            this.mac = mac == null ? "" : mac;
            this.gateway = gateway == null ? "" : gateway;
            this.dnsServers = dnsServers == null ? List.of() : List.copyOf(dnsServers);
            this.wifi = "Wi-Fi".equals(this.type);
            this.vpn = "VPN".equals(this.type);
            this.ethernet = "Ethernet".equals(this.type);
        }
        boolean hasIp() { return !ip.isBlank() && !"Unavailable".equalsIgnoreCase(ip); }
        String label() { return type; }
        String dnsText() { return dnsServers.isEmpty() ? "none reported" : String.join(", ", dnsServers); }
    }

    /** One measured protocol stage on one interface. */
    static final class IfaceStage {
        final String stage, iface, status, result, detail;
        final double timeMs;
        IfaceStage(String stage, String iface, String status, String result,
                   double timeMs, String detail) {
            this.stage = stage; this.iface = iface; this.status = status;
            this.result = result == null ? "" : result;
            this.timeMs = timeMs; this.detail = detail == null ? "" : detail;
        }
        boolean failed() { return "FAIL".equals(status); }
        String compact() {
            return result + (timeMs >= 0 ? String.format(Locale.US, " (%.0f ms)", timeMs) : "");
        }
    }

    static final class IfaceRun {
        final NetIface iface;
        final String label;
        String resolvedAddress = "";
        final Map<String, IfaceStage> stages = new LinkedHashMap<>();
        IfaceRun(NetIface iface, String label) { this.iface = iface; this.label = label; }
        void put(IfaceStage stage) { if (stage != null) stages.put(stage.stage, stage); }
        IfaceStage get(String stage) { return stages.get(stage); }
    }

    static final class ComparisonRow {
        final String stage;
        final Map<String, IfaceStage> byLabel = new LinkedHashMap<>();
        ComparisonRow(String stage) { this.stage = stage; }
    }

    static final class InvestigationPlan {
        final List<String> stages;
        final String rationale;
        final boolean destinationExpected;
        InvestigationPlan(List<String> stages, String rationale, boolean destinationExpected) {
            this.stages = List.copyOf(stages); this.rationale = rationale;
            this.destinationExpected = destinationExpected;
        }
    }

    static final class InvestigationFinding {
        final String severity, confidence, basis, title, evidence, causes, recommendation, affected;
        InvestigationFinding(String severity, String confidence, String basis, String title,
                             String evidence, String causes, String recommendation, String affected) {
            this.severity = severity; this.confidence = confidence; this.basis = basis;
            this.title = title; this.evidence = evidence; this.causes = causes;
            this.recommendation = recommendation; this.affected = affected;
        }
    }

    static final class TlsCheck {
        final String status, detail; final double timeMs;
        TlsCheck(String status, String detail, double timeMs) {
            this.status = status; this.detail = detail; this.timeMs = timeMs;
        }
    }

    static final class DnsWireResult {
        final String status, result, detail; final double timeMs; final List<String> addresses;
        DnsWireResult(String status, String result, double timeMs, String detail, List<String> addresses) {
            this.status = status; this.result = result; this.timeMs = timeMs;
            this.detail = detail; this.addresses = addresses == null ? List.of() : addresses;
        }
    }

    private boolean isNoiseAdapter(String lower) {
        String[] noise = {"loopback", "bluetooth", "vmware", "virtualbox", "hyper-v",
                "vethernet", "wsl", "docker", "npcap", "teredo", "isatap", "pseudo",
                "miniport", "wi-fi direct", "wireless direct", "kernel debug", "npcap loopback"};
        for (String n : noise) if (lower.contains(n)) return true;
        return false;
    }

    private String classifyInterface(String lower) {
        if (lower.contains("vpn") || lower.contains("wireguard") || lower.contains("openvpn")
                || lower.contains("anyconnect") || lower.contains("globalprotect")
                || lower.contains("forticlient") || lower.contains("tailscale")
                || lower.contains("zerotier") || lower.contains("tun") || lower.contains("tap-")
                || lower.contains("ppp") || lower.contains("juniper") || lower.contains("pulse")) return "VPN";
        if (lower.contains("wi-fi") || lower.contains("wifi") || lower.contains("wlan")
                || lower.contains("wireless")) return "Wi-Fi";
        if (lower.contains("ethernet") || lower.contains("eth") || lower.contains("enp")
                || lower.contains("eno") || lower.contains("lan")) return "Ethernet";
        return "Other";
    }

    private static String firstIpv4(NetworkInterface ni) {
        Enumeration<InetAddress> addrs = ni.getInetAddresses();
        while (addrs.hasMoreElements()) {
            InetAddress a = addrs.nextElement();
            if (a instanceof Inet4Address && !a.isLoopbackAddress()) return a.getHostAddress();
        }
        return "";
    }

    private static String macOf(NetworkInterface ni) {
        try {
            byte[] mac = ni.getHardwareAddress();
            if (mac == null || mac.length == 0) return "";
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < mac.length; i++) {
                if (i > 0) sb.append('-');
                sb.append(String.format("%02X", mac[i]));
            }
            return sb.toString();
        } catch (Exception e) { return ""; }
    }

    /** Real interface enumeration with Windows gateway/DNS configuration. */
    private List<NetIface> detectInterfaces() {
        List<NetIface> out = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces.hasMoreElements()) {
                NetworkInterface ni = ifaces.nextElement();
                if (!ni.isUp() || ni.isLoopback()) continue;
                String display = ni.getDisplayName() == null || ni.getDisplayName().isBlank()
                        ? ni.getName() : ni.getDisplayName();
                String lower = (display + " " + ni.getName()).toLowerCase(Locale.US);
                if (isNoiseAdapter(lower)) continue;
                String type = classifyInterface(lower);
                String ip = firstIpv4(ni);
                if (ip.isBlank() && !"VPN".equals(type)) continue;
                if (ip.startsWith("169.254.")) { /* keep: link-local is evidence, not noise */ }
                String windowsName = detectWindowsAlias(ip);
                String cfgName = windowsName.isBlank() ? display : windowsName;
                String gateway = detectGatewayFor(cfgName, ip);
                List<String> dns = detectDnsFor(cfgName);
                out.add(new NetIface(display, ni.getName(), type, ip.isEmpty() ? "Unavailable" : ip,
                        deriveSubnet(ip), macOf(ni), gateway, dns));
            }
        } catch (Exception e) {
            logUi("Interface enumeration failed: " + rootMessage(e));
        }
        out.sort(Comparator.comparingInt((NetIface n) -> switch (n.type) {
            case "Wi-Fi" -> 0; case "VPN" -> 1; case "Ethernet" -> 2; default -> 3;
        }).thenComparing(n -> n.display));
        return out;
    }

    /** Maps an IPv4 address to the short Windows interface alias used by netsh. */
    private String detectWindowsAlias(String ip) {
        if (ip == null || ip.isBlank()) return "";
        String all = runCommand("netsh", "interface", "ipv4", "show", "addresses");
        String current = "";
        for (String line : all.split("\\R")) {
            Matcher section = Pattern.compile("Configuration for interface \"([^\"]+)\"")
                    .matcher(line.trim());
            if (section.find()) { current = section.group(1); continue; }
            Matcher address = Pattern.compile("IP Address:\\s*(\\d{1,3}(?:\\.\\d{1,3}){3})")
                    .matcher(line);
            if (address.find() && ip.equals(address.group(1))) return current;
        }
        return "";
    }

    private String detectGatewayFor(String display, String ip) {
        if (!ip.isBlank()) {
            String routes = runCommand("cmd", "/c", "route print -4");
            for (String line : routes.split("\\R")) {
                String[] p = line.trim().split("\\s+");
                if (p.length >= 4 && "0.0.0.0".equals(p[0]) && "0.0.0.0".equals(p[1])
                        && ip.equals(p[3]) && p[2].matches("\\d+\\.\\d+\\.\\d+\\.\\d+")
                        && !"0.0.0.0".equals(p[2])) return p[2];
            }
        }
        String cfg = runCommand("netsh", "interface", "ipv4", "show", "config", "name=" + display);
        Matcher m = Pattern.compile("(?im)^\\s*Default Gateway:[^\\r\\n]*?(\\d{1,3}(?:\\.\\d{1,3}){3})").matcher(cfg);
        if (m.find()) return m.group(1);
        return "";
    }

    private List<String> detectDnsFor(String display) {
        String out = runCommand("netsh", "interface", "ipv4", "show", "dnsservers", "name=" + display);
        LinkedHashSet<String> dns = new LinkedHashSet<>();
        Matcher m = Pattern.compile("(\\d{1,3}(?:\\.\\d{1,3}){3})").matcher(out);
        while (m.find() && dns.size() < 3) {
            String ip = m.group(1);
            if (!"0.0.0.0".equals(ip) && !"127.0.0.1".equals(ip)) dns.add(ip);
        }
        return new ArrayList<>(dns);
    }

    private NetIface matchInterface(List<NetIface> ifaces, String hint) {
        if (hint == null || hint.isBlank()) return null;
        String h = hint.toLowerCase(Locale.US).trim();
        for (NetIface n : ifaces) {
            if (n.display.toLowerCase(Locale.US).contains(h) || h.contains(n.type.toLowerCase(Locale.US))
                    || n.type.toLowerCase(Locale.US).contains(h)) return n;
        }
        if (h.contains("wifi") || h.contains("wi-fi") || h.contains("wireless"))
            return firstType(ifaces, "Wi-Fi");
        if (h.contains("vpn") || h.contains("tunnel")) return firstType(ifaces, "VPN");
        if (h.contains("ethernet") || h.contains("lan") || h.contains("wired"))
            return firstType(ifaces, "Ethernet");
        return null;
    }

    private NetIface firstType(List<NetIface> ifaces, String type) {
        for (NetIface n : ifaces) if (n.type.equals(type)) return n;
        return null;
    }

    private List<NetIface> chooseComparisonInterfaces(List<NetIface> all, String workingHint,
                                                      String failingHint, String category) {
        List<NetIface> chosen = new ArrayList<>();
        NetIface working = matchInterface(all, workingHint);
        NetIface failing = matchInterface(all, failingHint);
        if (working != null) chosen.add(working);
        if (failing != null && !chosen.contains(failing)) chosen.add(failing);
        if (category != null && category.contains("VPN")) {
            NetIface wifi = firstType(all, "Wi-Fi");
            NetIface vpn = firstType(all, "VPN");
            if (wifi != null && !chosen.contains(wifi)) chosen.add(wifi);
            if (vpn != null && !chosen.contains(vpn)) chosen.add(vpn);
        }
        if (chosen.isEmpty() && !all.isEmpty()) chosen.add(all.get(0));
        if (chosen.size() < 2) {
            for (NetIface n : all) {
                if (chosen.contains(n)) continue;
                if (chosen.isEmpty() || !n.type.equals(chosen.get(0).type)) { chosen.add(n); break; }
            }
        }
        if (chosen.size() < 2) {
            for (NetIface n : all) if (!chosen.contains(n)) { chosen.add(n); break; }
        }
        chosen.sort(Comparator.comparingInt((NetIface n) -> switch (n.type) {
            case "Wi-Fi" -> 0; case "VPN" -> 1; case "Ethernet" -> 2; default -> 3;
        }));
        if (chosen.size() > 3) chosen = new ArrayList<>(chosen.subList(0, 3));
        return chosen;
    }

    private List<String> categoryKeywords(String category) {
        return switch (category) {
            case "VPN connectivity" -> List.of("vpn", "remote access", "tunnel", "anyconnect",
                    "globalprotect", "wireguard", "openvpn", "split tunnel", "forticlient");
            case "Website inaccessible" -> List.of("website", "web site", "webpage", "web page",
                    "browser", "https", "url", "portal", "does not open", "won't open", "cannot open",
                    "can't open", "not loading");
            case "Internet connectivity" -> List.of("internet", "online", "offline", "no connection",
                    "cannot connect", "can't connect", "nothing loads", "all sites", "no network",
                    "network down", "disconnected");
            case "Slow network" -> List.of("slow", "lag", "latency", "delay", "takes long",
                    "timeout", "time out", "timing out", "sluggish", "buffering", "unstable", "drops");
            case "Internal server inaccessible" -> List.of("internal", "intranet", "internal server",
                    "file server", "share drive", "database", "erp", "10.", "172.16", "172.17",
                    "172.18", "172.19", "172.2", "172.30", "172.31", "192.168.");
            case "Application connectivity" -> List.of("application", "app ", "outlook", "teams",
                    "slack", "crm", "software", "login", "sign in", "sso", "service");
            default -> List.of();
        };
    }

    private void collectMatches(List<String> keywords, String text, List<String> matched) {
        for (String keyword : keywords) {
            if (text.contains(keyword) && !matched.contains(keyword)) matched.add(keyword);
        }
    }

    /**
     * Rule-based issue interpreter. It is deliberately explainable: it reports
     * the matched keywords and falls back to a general plan when nothing matches.
     */
    private Interpretation interpretIssue(String description, String selectedCategory) {
        String text = description == null ? "" : description.toLowerCase(Locale.US);
        List<String> matched = new ArrayList<>();
        String chosen = selectedCategory == null ? "" : selectedCategory.trim();
        boolean auto = chosen.isEmpty() || chosen.equalsIgnoreCase("Auto detect");

        if (!auto) {
            collectMatches(categoryKeywords(chosen), text, matched);
            String basis = "Selected by the operator"
                    + (matched.isEmpty() ? "" : "; description also mentions: " + String.join(", ", matched));
            return new Interpretation(chosen, "HIGH", basis, matched);
        }

        if (text.isBlank()) {
            return new Interpretation("Other", "LOW",
                    "No description or category was supplied; a general plan is used.", matched);
        }

        // VPN context is often the setting in which another symptom is observed.
        if (text.contains("vpn") || text.contains("remote access") || text.contains("tunnel")) {
            matched.add("vpn");
            if (text.contains("dns")) matched.add("dns");
            return new Interpretation("VPN connectivity", "HIGH",
                    "Description links the problem to VPN/remote access (" + String.join(", ", matched) + ").",
                    matched);
        }

        String[] order = {"Internal server inaccessible", "Slow network", "Website inaccessible",
                "Internet connectivity", "Application connectivity", "Other"};
        for (String category : order) {
            collectMatches(categoryKeywords(category), text, matched);
            if (!matched.isEmpty()) {
                return new Interpretation(category, "MEDIUM",
                        "Matched issue keywords: " + String.join(", ", matched) + ".", matched);
            }
        }
        return new Interpretation("Other", "LOW",
                "No category keywords matched; a general investigation plan is used.", matched);
    }

    /**
     * Selects only the stages that are relevant to the issue and destination.
     * Target-dependent stages are not scheduled when no destination was given.
     */
    private InvestigationPlan planInvestigation(Interpretation interpretation, TargetSpec target) {
        List<String> stages = new ArrayList<>();
        stages.add("Interface detection");
        stages.add("IP configuration");
        stages.add("Route availability");
        boolean dest = target != null && target.present();
        if (dest && !target.isIp) stages.add("DNS resolution");
        if (dest) stages.add("TCP connection");
        if (dest && (target.port == 443 || target.secure)) {
            stages.add("TLS handshake");
            stages.add("HTTPS response");
        }
        if (dest && interpretation != null && "Slow network".equals(interpretation.category)) {
            stages.add("Latency sample");
        }
        stages.sort(Comparator.comparingInt(s -> Arrays.asList(STAGE_ORDER).indexOf(s)));
        String rationale;
        if (!dest) {
            rationale = "No destination supplied, so destination-specific stages are not scheduled.";
        } else if (target.port != 443 && !target.secure) {
            rationale = "TLS/HTTPS stages are skipped because the target port is " + target.port + ".";
        } else {
            rationale = "Destination-specific protocol stages are scheduled for " + target.endpoint() + ".";
        }
        return new InvestigationPlan(stages, rationale, dest);
    }

    private TargetSpec parseTarget(String raw, int defaultPort) {
        String value = raw == null ? "" : raw.trim();
        if (value.isBlank()) return new TargetSpec("", "", defaultPort, false, false);
        String hostPart = value;
        boolean secure = false;
        if (hostPart.contains("://")) {
            secure = hostPart.substring(0, hostPart.indexOf("://")).equalsIgnoreCase("https");
            hostPart = hostPart.substring(hostPart.indexOf("://") + 3);
        }
        int slash = hostPart.indexOf('/');
        if (slash >= 0) hostPart = hostPart.substring(0, slash);
        int port = defaultPort;
        int lastColon = hostPart.lastIndexOf(':');
        if (lastColon > 0 && hostPart.indexOf(':') == lastColon) {
            try {
                int parsed = Integer.parseInt(hostPart.substring(lastColon + 1));
                if (parsed >= 1 && parsed <= 65535) {
                    port = parsed;
                    hostPart = hostPart.substring(0, lastColon);
                }
            } catch (NumberFormatException ignored) { }
        }
        hostPart = hostPart.trim();
        boolean ip = hostPart.matches("\\d{1,3}(?:\\.\\d{1,3}){3}") || hostPart.contains(":");
        return new TargetSpec(value, hostPart, port, ip, secure || port == 443);
    }

    // ---------------- interface-bound network probes ----------------

    /** TCP connect bound to one interface address. Bind failures are inconclusive, not failures. */
    private PortCheck tcpConnectBound(NetIface iface, String host, int port, int timeoutMs) {
        long start = System.nanoTime();
        Socket socket = new Socket();
        try {
            if (iface != null && iface.hasIp()) socket.bind(new InetSocketAddress(iface.ip, 0));
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            return new PortCheck(true, port, elapsedMs(start), "source " + (iface == null ? "default" : iface.ip));
        } catch (BindException be) {
            return new PortCheck(false, port, elapsedMs(start), "BIND|" + rootMessage(be));
        } catch (Exception e) {
            return new PortCheck(false, port, elapsedMs(start), rootMessage(e));
        } finally { closeQuietly(socket); }
    }

    private TlsCheck tlsHandshakeBound(NetIface iface, String connectHost, String serverName,
                                       int port, int timeoutMs) {
        long start = System.nanoTime();
        Socket raw = new Socket();
        try {
            if (iface != null && iface.hasIp()) raw.bind(new InetSocketAddress(iface.ip, 0));
            raw.connect(new InetSocketAddress(connectHost, port), timeoutMs);
            raw.setSoTimeout(timeoutMs);
            SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, serverName, port, true);
            ssl.setSoTimeout(timeoutMs);
            ssl.startHandshake();
            String protocol = ssl.getSession().getProtocol();
            String cipher = ssl.getSession().getCipherSuite();
            try { ssl.close(); } catch (Exception ignored) { }
            return new TlsCheck("PASS", protocol + " / " + cipher, elapsedMs(start));
        } catch (BindException be) {
            return new TlsCheck("INCONCLUSIVE", "Could not bind to interface address: " + rootMessage(be), elapsedMs(start));
        } catch (Exception e) {
            return new TlsCheck("FAIL", rootMessage(e), elapsedMs(start));
        } finally { closeQuietly(raw); }
    }

    /** HTTPS HEAD request over an interface-bound TLS socket. */
    private WebCheck httpsHeadBound(NetIface iface, String connectHost, String serverName,
                                    int port, int timeoutMs) {
        long start = System.nanoTime();
        Socket raw = new Socket();
        try {
            if (iface != null && iface.hasIp()) raw.bind(new InetSocketAddress(iface.ip, 0));
            raw.connect(new InetSocketAddress(connectHost, port), timeoutMs);
            raw.setSoTimeout(timeoutMs);
            SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(raw, serverName, port, true);
            ssl.setSoTimeout(timeoutMs);
            ssl.startHandshake();
            PrintWriter out = new PrintWriter(new OutputStreamWriter(ssl.getOutputStream(), StandardCharsets.UTF_8), true);
            out.print("HEAD / HTTP/1.1\r\nHost: " + serverName + "\r\nUser-Agent: NetWatch/8\r\nAccept: */*\r\nConnection: close\r\n\r\n");
            out.flush();
            BufferedReader in = new BufferedReader(new InputStreamReader(ssl.getInputStream(), StandardCharsets.UTF_8));
            String statusLine = in.readLine();
            if (statusLine == null) throw new IOException("No HTTP response");
            int code = -1;
            String[] parts = statusLine.split("\\s+");
            if (parts.length >= 2) try { code = Integer.parseInt(parts[1]); } catch (Exception ignored) { }
            try { ssl.close(); } catch (Exception ignored) { }
            if (code < 0) return new WebCheck("WARNING", statusLine, elapsedMs(start),
                    "HTTPS response did not contain a parsable status code.");
            String status = code >= 200 && code < 400 ? "PASS" : "WARNING";
            return new WebCheck(status, "HTTP " + code, elapsedMs(start),
                    status.equals("PASS") ? "HTTPS response received through " + iface.type + "."
                            : "HTTPS server responded with HTTP " + code + "; the path works but the application returned an error status.");
        } catch (BindException be) {
            return new WebCheck("INCONCLUSIVE", "Bind failed", elapsedMs(start),
                    "Could not bind to interface address: " + rootMessage(be));
        } catch (Exception e) {
            return new WebCheck("FAIL", "HTTPS request failed", elapsedMs(start),
                    "HTTPS request through " + (iface == null ? "default interface" : iface.type)
                            + " failed: " + rootMessage(e));
        } finally { closeQuietly(raw); }
    }

    // ---------------- interface-specific DNS over UDP ----------------

    private DnsWireResult dnsViaInterface(NetIface iface, String host, int timeoutMs) {
        if (iface == null) return new DnsWireResult("NOT TESTED", "No interface", -1,
                "No interface was available for an interface-bound DNS query.", List.of());
        if (iface.dnsServers.isEmpty()) {
            return new DnsWireResult("NOT TESTED", "No DNS server reported", -1,
                    "Interface " + iface.display + " does not report a DNS server through Windows. "
                    + "The system resolver is not used here because it would not prove which interface answered.",
                    List.of());
        }
        String lastError = "";
        double lastTime = -1;
        for (String server : iface.dnsServers) {
            long start = System.nanoTime();
            try {
                List<String> addresses = dnsQueryA(iface.ip, server, host, timeoutMs);
                double ms = elapsedMs(start);
                return new DnsWireResult("PASS", host + " -> " + String.join(", ", addresses), ms,
                        "Queried " + server + " from source " + iface.ip + " on " + iface.type + ".", addresses);
            } catch (BindException be) {
                return new DnsWireResult("INCONCLUSIVE", "Bind failed", elapsedMs(start),
                        "Could not bind a DNS query to " + iface.ip + ": " + rootMessage(be), List.of());
            } catch (Exception e) {
                lastError = rootMessage(e);
                lastTime = elapsedMs(start);
            }
        }
        return new DnsWireResult("FAIL", "DNS query failed", lastTime,
                "All reported DNS server(s) for " + iface.type + " (" + String.join(", ", iface.dnsServers)
                        + ") failed: " + lastError, List.of());
    }

    private List<String> dnsQueryA(String bindIp, String server, String host, int timeoutMs) throws IOException {
        int id = new Random().nextInt(0xFFFF);
        byte[] query = buildDnsQuery(host, id);
        InetAddress serverAddress;
        try { serverAddress = InetAddress.getByName(server); }
        catch (Exception e) { throw new IOException("DNS server address invalid: " + server); }

        try (DatagramSocket socket = new DatagramSocket(null)) {
            socket.setReuseAddress(true);
            if (bindIp != null && !bindIp.isBlank() && !"Unavailable".equals(bindIp))
                socket.bind(new InetSocketAddress(bindIp, 0));
            socket.connect(serverAddress, 53);
            socket.setSoTimeout(Math.max(800, timeoutMs));
            socket.send(new DatagramPacket(query, query.length));
            byte[] buffer = new byte[1500];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            socket.receive(response);
            return parseDnsResponse(response.getData(), response.getLength(), id);
        } catch (SocketTimeoutException e) {
            throw new IOException("no response from DNS server " + server + " within " + timeoutMs + " ms");
        }
    }

    private static byte[] buildDnsQuery(String host, int id) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeShort(id);
        out.writeShort(0x0100); // recursion desired
        out.writeShort(1); out.writeShort(0); out.writeShort(0); out.writeShort(0);
        for (String label : host.split("\\.")) {
            byte[] data = label.getBytes(StandardCharsets.US_ASCII);
            if (data.length == 0 || data.length > 63) throw new IOException("invalid DNS name");
            out.writeByte(data.length);
            out.write(data);
        }
        out.writeByte(0);
        out.writeShort(1); // A
        out.writeShort(1); // IN
        out.flush();
        return bytes.toByteArray();
    }

    private static List<String> parseDnsResponse(byte[] data, int length, int expectedId) throws IOException {
        if (length < 12) throw new IOException("short DNS response");
        int responseId = ((data[0] & 0xFF) << 8) | (data[1] & 0xFF);
        if (responseId != expectedId) throw new IOException("DNS response ID mismatch");
        int flags = ((data[2] & 0xFF) << 8) | (data[3] & 0xFF);
        int rcode = flags & 0x0F;
        int answers = ((data[6] & 0xFF) << 8) | (data[7] & 0xFF);
        if (rcode != 0) throw new IOException("DNS server returned " + dnsRcodeText(rcode));
        int[] offset = {12};
        skipDnsName(data, offset, length);
        offset[0] += 4; // type + class of the question
        List<String> addresses = new ArrayList<>();
        for (int i = 0; i < answers && offset[0] + 10 < length; i++) {
            skipDnsName(data, offset, length);
            if (offset[0] + 10 > length) break;
            int type = u16(data, offset[0]); offset[0] += 2;
            offset[0] += 2; // class
            offset[0] += 4; // ttl
            int rdLength = u16(data, offset[0]); offset[0] += 2;
            if (offset[0] + rdLength > length) break;
            if (type == 1 && rdLength == 4) {
                addresses.add((data[offset[0]] & 0xFF) + "." + (data[offset[0] + 1] & 0xFF)
                        + "." + (data[offset[0] + 2] & 0xFF) + "." + (data[offset[0] + 3] & 0xFF));
            }
            offset[0] += rdLength;
        }
        if (addresses.isEmpty()) throw new IOException("DNS response contained no A records");
        return addresses;
    }

    private static void skipDnsName(byte[] data, int[] offset, int length) throws IOException {
        while (offset[0] < length) {
            int len = data[offset[0]] & 0xFF;
            if (len == 0) { offset[0]++; return; }
            if ((len & 0xC0) == 0xC0) { offset[0] += 2; return; }
            offset[0] += len + 1;
        }
        throw new IOException("malformed DNS name");
    }

    private static int u16(byte[] data, int offset) {
        return ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
    }

    private static String dnsRcodeText(int rcode) {
        return switch (rcode) {
            case 1 -> "FORMERR (malformed query)";
            case 2 -> "SERVFAIL (server failure)";
            case 3 -> "NXDOMAIN (name does not exist)";
            case 4 -> "NOTIMP (not implemented)";
            case 5 -> "REFUSED";
            default -> "rcode " + rcode;
        };
    }

    // =====================================================================
    // INVESTIGATION REPORT, EXECUTION AND EVIDENCE ANALYSIS
    // =====================================================================

    /** Immutable investigation result that can be previewed, saved and uploaded. */
    static final class InvestigationReport {
        final String id, generated, deviceId, deviceName, hostname, ip, os, osVersion, arch;
        final String issue, category, interpretationConfidence, interpretationBasis;
        final String targetRaw, targetHost, workingHint, failingHint;
        final String expectedBehaviour, actualBehaviour;
        final int targetPort, failedStages;
        final String planRationale, firstFailureStage, overallStatus, summary;
        final List<String> planStages, ifaceLabels, recommendations;
        final List<NetIface> interfaces;
        final List<IfaceRun> runs;
        final List<InvestigationFinding> findings;
        final long durationMs;
        final boolean cancelled;

        InvestigationReport(String id, String generated, String deviceId, String deviceName,
                            String hostname, String ip, String os, String osVersion, String arch,
                            String issue, String category, String interpretationConfidence,
                            String interpretationBasis, String targetRaw, String targetHost,
                            int targetPort, String workingHint, String failingHint,
                            String expectedBehaviour, String actualBehaviour,
                            String planRationale, String firstFailureStage, String overallStatus,
                            String summary, List<String> planStages, List<String> ifaceLabels,
                            List<String> recommendations, List<NetIface> interfaces,
                            List<IfaceRun> runs, List<InvestigationFinding> findings,
                            long durationMs, boolean cancelled) {
            this.id = id; this.generated = generated; this.deviceId = deviceId;
            this.deviceName = deviceName; this.hostname = hostname; this.ip = ip;
            this.os = os; this.osVersion = osVersion; this.arch = arch;
            this.issue = issue; this.category = category;
            this.interpretationConfidence = interpretationConfidence;
            this.interpretationBasis = interpretationBasis;
            this.targetRaw = targetRaw; this.targetHost = targetHost; this.targetPort = targetPort;
            this.workingHint = workingHint; this.failingHint = failingHint;
            this.expectedBehaviour = expectedBehaviour; this.actualBehaviour = actualBehaviour;
            this.planRationale = planRationale; this.firstFailureStage = firstFailureStage;
            this.overallStatus = overallStatus; this.summary = summary;
            this.planStages = List.copyOf(planStages); this.ifaceLabels = List.copyOf(ifaceLabels);
            this.recommendations = List.copyOf(recommendations);
            this.interfaces = List.copyOf(interfaces); this.runs = List.copyOf(runs);
            this.findings = List.copyOf(findings); this.durationMs = durationMs;
            this.cancelled = cancelled;
            int count = 0;
            for (IfaceRun run : runs) for (IfaceStage stage : run.stages.values())
                if (stage.failed()) count++;
            this.failedStages = count;
        }

        String targetEndpoint() {
            return targetHost == null || targetHost.isBlank() ? "(no destination supplied)" : targetHost + ":" + targetPort;
        }

        String toText() {
            StringBuilder sb = new StringBuilder();
            sb.append("NETWATCH CLIENT DIAGNOSTIC REPORT v1\n");
            sb.append("Report-Type: INVESTIGATION\n");
            sb.append("Report-ID: ").append(pipe(id)).append("\n");
            sb.append("Generated: ").append(generated).append("\n");
            sb.append("Device-ID: ").append(pipe(deviceId)).append("\n");
            sb.append("Device-Name: ").append(pipe(deviceName)).append("\n");
            sb.append("Hostname: ").append(pipe(hostname)).append("\n");
            sb.append("IP-Address: ").append(pipe(ip)).append("\n");
            sb.append("Operating-System: ").append(pipe(os)).append("\n");
            sb.append("OS-Version: ").append(pipe(osVersion)).append("\n");
            sb.append("Architecture: ").append(pipe(arch)).append("\n");
            sb.append("Interface: ").append(pipe(ifaceLabels.isEmpty() ? "none" : ifaceLabels.get(0))).append("\n");
            sb.append("Subnet: ").append(pipe(interfaces.isEmpty() ? "" : interfaces.get(0).subnet)).append("\n");
            sb.append("Default-Gateway: ").append(pipe(interfaces.isEmpty() ? "" : interfaces.get(0).gateway)).append("\n");
            sb.append("DNS-Server: ").append(pipe(interfaces.isEmpty() ? "" : interfaces.get(0).dnsText())).append("\n");
            sb.append("Operator-Note: ").append(pipe(issue)).append("\n");
            sb.append("Overall-Status: ").append(overallStatus).append("\n");
            sb.append("Failed-Tests: ").append(failedStages).append("\n");
            sb.append("Problems: ").append(findings.size()).append("\n");
            sb.append("Investigation-ID: ").append(pipe(id)).append("\n");
            sb.append("Issue-Description: ").append(pipe(issue)).append("\n");
            sb.append("Issue-Category: ").append(pipe(category)).append("\n");
            sb.append("Issue-Target: ").append(pipe(targetEndpoint())).append("\n");
            sb.append("Issue-Confidence: ").append(pipe(interpretationConfidence)).append("\n");
            sb.append("Issue-Basis: ").append(pipe(interpretationBasis)).append("\n");
            sb.append("Working-Network: ").append(pipe(workingHint)).append("\n");
            sb.append("Failing-Network: ").append(pipe(failingHint)).append("\n");
            sb.append("Expected-Behaviour: ").append(pipe(expectedBehaviour)).append("\n");
            sb.append("Actual-Behaviour: ").append(pipe(actualBehaviour)).append("\n");
            sb.append("Investigation-Plan: ").append(pipe(String.join(", ", planStages))).append("\n");
            sb.append("Plan-Rationale: ").append(pipe(planRationale)).append("\n");
            sb.append("First-Failure-Stage: ").append(pipe(firstFailureStage)).append("\n");
            sb.append("Investigation-Duration-Ms: ").append(durationMs).append("\n");
            sb.append("Investigation-Cancelled: ").append(cancelled).append("\n");
            sb.append("Interface-Count: ").append(ifaceLabels.size()).append("\n");
            for (NetIface n : interfaces) {
                sb.append("INTERFACE|").append(pipe(n.type)).append("|").append(pipe(n.display))
                        .append("|").append(pipe(n.ip)).append("|").append(pipe(n.subnet))
                        .append("|").append(pipe(n.gateway)).append("|").append(pipe(n.dnsText()))
                        .append("|").append(pipe(n.mac)).append("\n");
            }
            double latency = -1;
            for (IfaceRun run : runs) {
                for (IfaceStage stage : run.stages.values()) {
                    sb.append("TEST|").append(pipe(stage.stage + " [" + stage.iface + "]"))
                            .append("|").append(pipe(stage.status)).append("|").append(pipe(stage.result))
                            .append("|").append(stage.timeMs < 0 ? "-1" : String.format(Locale.US, "%.1f", stage.timeMs))
                            .append("|").append(pipe(stage.detail)).append("\n");
                    sb.append("INVESTIGATION|").append(pipe(stage.stage)).append("|")
                            .append(pipe(stage.iface)).append("|").append(pipe(stage.status)).append("|")
                            .append(pipe(stage.result)).append("|")
                            .append(stage.timeMs < 0 ? "-1" : String.format(Locale.US, "%.1f", stage.timeMs))
                            .append("|").append(pipe(stage.detail)).append("\n");
                    if ("Latency sample".equals(stage.stage) && stage.timeMs >= 0 && latency < 0)
                        latency = stage.timeMs;
                }
            }
            if (latency >= 0) sb.append("METRIC|Latency|").append(String.format(Locale.US, "%.2f", latency)).append("\n");
            for (InvestigationFinding f : findings) {
                sb.append("PROBLEM|").append(pipe(f.severity)).append("|").append(pipe(f.confidence))
                        .append("|").append(pipe(f.basis)).append("|").append(pipe(f.title))
                        .append("|").append(pipe(f.evidence)).append("|").append(pipe(f.causes))
                        .append("|").append(pipe(f.recommendation)).append("|").append(pipe(f.affected)).append("\n");
                sb.append("CAUSE|").append(pipe(f.severity)).append("|").append(pipe(f.confidence))
                        .append("|").append(pipe(f.title)).append("|").append(pipe(f.evidence))
                        .append("|").append(pipe(f.causes)).append("|").append(pipe(f.recommendation))
                        .append("|").append(pipe(f.affected)).append("\n");
            }
            for (String r : recommendations) sb.append("RECOMMENDATION|").append(pipe(r)).append("\n");
            sb.append("\nINVESTIGATION-START\n");
            sb.append("Overall: ").append(overallStatus).append("\n");
            sb.append("Issue: ").append(issue.isBlank() ? "(not supplied)" : issue).append("\n");
            sb.append("Category: ").append(category).append(" (").append(interpretationConfidence)
                    .append(" confidence; ").append(interpretationBasis).append(")\n");
            sb.append("Target: ").append(targetEndpoint()).append("\n");
            if (!expectedBehaviour.isBlank()) sb.append("Expected: ").append(expectedBehaviour).append("\n");
            if (!actualBehaviour.isBlank()) sb.append("Actual: ").append(actualBehaviour).append("\n");
            sb.append("First confirmed failure: ").append(firstFailureStage).append("\n");
            sb.append("Duration: ").append(String.format(Locale.US, "%.0f", durationMs / 1000.0)).append(" s\n\n");
            sb.append("INTERFACES\n");
            for (NetIface n : interfaces) {
                sb.append("- ").append(n.type).append(" | ").append(n.display).append(" | IP ")
                        .append(n.ip).append(" | gateway ").append(n.gateway.isBlank() ? "not reported" : n.gateway)
                        .append(" | DNS ").append(n.dnsText()).append("\n");
            }
            sb.append("\nCOMPARISON\n");
            for (String stage : planStages) {
                sb.append("- ").append(stage).append(": ");
                List<String> parts = new ArrayList<>();
                for (IfaceRun run : runs) {
                    IfaceStage st = run.get(stage);
                    if (st != null) parts.add(run.label + " " + st.status + " - " + st.compact());
                }
                sb.append(String.join("; ", parts)).append("\n");
            }
            sb.append("\nCONFIRMED OBSERVATIONS AND POSSIBLE CAUSES\n");
            for (InvestigationFinding f : findings) {
                sb.append("- [").append(f.severity).append(" / ").append(f.confidence).append("] ")
                        .append(f.title).append("\n");
                sb.append("  Evidence: ").append(f.evidence).append("\n");
                sb.append("  Possible cause (not confirmed): ").append(f.causes).append("\n");
                sb.append("  Next step: ").append(f.recommendation).append("\n");
                sb.append("  Affected: ").append(f.affected).append("\n");
            }
            sb.append("\nRECOMMENDED NEXT STEPS\n");
            for (String r : recommendations) sb.append("- ").append(r).append("\n");
            sb.append("\nNote: PASS/FAIL lines are measured outcomes. Possible causes are rule-engine hypotheses, not confirmed root causes.\n");
            sb.append("INVESTIGATION-END\n");
            sb.append("TRACEOUT-START\n(investigation report - traceroute not used)\nTRACEOUT-END\n");
            return sb.toString();
        }
    }

    /**
     * Runs the planned stages on each comparison interface. Every measurement
     * is bound to the interface address where the platform permits it, and a
     * bind failure is reported as INCONCLUSIVE rather than FAIL.
     */
    private InvestigationReport runInvestigation(String issue, String category, String targetText,
                                                 int defaultPort, String workingHint, String failingHint,
                                                 String expectedHint, String actualHint,
                                                 Consumer<String> log, BiIntString progress) {
        long started = System.nanoTime();
        List<NetIface> all = detectInterfaces();
        Interpretation interpretation = interpretIssue(issue, category);
        TargetSpec target = parseTarget(targetText, defaultPort);
        InvestigationPlan plan = planInvestigation(interpretation, target);
        List<NetIface> chosen = chooseComparisonInterfaces(all, workingHint, failingHint,
                interpretation.category);
        log.accept("Issue interpreter: " + interpretation.category + " ("
                + interpretation.confidence + " confidence). " + interpretation.basis);

        List<IfaceRun> runs = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        Set<String> usedLabels = new HashSet<>();
        int total = Math.max(1, chosen.size() * Math.max(1, plan.stages.size()));
        int done = 0;
        boolean cancelled = false;

        for (int i = 0; i < chosen.size(); i++) {
            NetIface iface = chosen.get(i);
            String label = iface.type;
            if (usedLabels.contains(label)) label = iface.type + " (" + (i + 1) + ")";
            usedLabels.add(label);
            IfaceRun run = new IfaceRun(iface, label);
            labels.add(label);
            for (String stage : plan.stages) {
                if (investigationCancelled) { cancelled = true; break; }
                progress.accept((int) (100.0 * done / total), "Testing " + stage + " on " + label + "...");
                final String labelForUi = label;
                SwingUtilities.invokeLater(() -> {
                    if (investigationStageLabel != null)
                        investigationStageLabel.setText("Testing " + stage + " on " + labelForUi + "...");
                });
                IfaceStage result = executeInvestigationStage(stage, run, target, interpretation.category);
                run.put(result);
                done++;
                final IfaceStage row = result;
                final IfaceRun runForUi = run;
                SwingUtilities.invokeLater(() -> appendInvestigationStage(runForUi, row));
                log.accept(stage + " / " + label + ": " + result.status + " - " + result.compact());
            }
            runs.add(run);
            if (cancelled) break;
        }

        if (investigationCancelled) cancelled = true;
        List<InvestigationFinding> findings = analyzeInvestigation(interpretation, target, plan, runs,
                workingHint, failingHint, cancelled);
        String firstFailure = firstFailureStage(runs);
        String overall = overallStatus(runs, findings, cancelled);
        if (!target.present() && "HEALTHY".equals(overall))
            overall = "INCONCLUSIVE";
        if (hasMissingInfoFinding(findings) && ("HEALTHY".equals(overall) || "WARNING".equals(overall)))
            overall = "INCONCLUSIVE";
        String summary = investigationSummary(overall, firstFailure, interpretation, target, runs, cancelled);
        List<String> recommendations = new ArrayList<>();
        for (InvestigationFinding f : findings)
            if (f.recommendation != null && !f.recommendation.isBlank()
                    && !recommendations.contains(f.recommendation)) recommendations.add(f.recommendation);
        recommendations.add("Re-run this investigation while the problem is active; compare the same interfaces and destination.");
        recommendations.add("Attach the exported investigation report so the network team can verify the evidence.");

        long duration = (System.nanoTime() - started) / 1_000_000L;
        String deviceIdText = deviceId < 0 ? "-" : String.valueOf(deviceId);
        NetIface primary = chosen.isEmpty() ? null : chosen.get(0);
        String ip = primary != null ? primary.ip : detectLocalIp();
        progress.accept(100, "Investigation complete: " + overall);
        return new InvestigationReport(makeInvestigationId(), LocalDateTime.now().format(HUMAN_TIME),
                deviceIdText, deviceNameConfirmed.isBlank() ? deviceName : deviceNameConfirmed,
                localHostname(), ip, System.getProperty("os.name", "Unknown"),
                System.getProperty("os.version", ""), System.getProperty("os.arch", ""),
                issue == null ? "" : issue, interpretation.category, interpretation.confidence,
                interpretation.basis, target.raw, target.host, target.port, workingHint, failingHint,
                expectedHint, actualHint, plan.rationale, firstFailure, overall, summary, plan.stages, labels,
                recommendations, all, runs, findings, duration, cancelled);
    }

    private IfaceStage executeInvestigationStage(String stage, IfaceRun run,
                                                  TargetSpec target, String category) {
        NetIface iface = run.iface;
        String label = run.label;
        if ("TLS handshake".equals(stage) && !stagePassed(run, "TCP connection"))
            return new IfaceStage(stage, label, "NOT TESTED", "TCP did not connect", -1,
                    "TLS was not attempted because the TCP connection stage did not pass on this interface.");
        if ("HTTPS response".equals(stage) && !stagePassed(run, "TLS handshake"))
            return new IfaceStage(stage, label, "NOT TESTED", "TLS did not complete", -1,
                    "The HTTPS request was not attempted because the TLS handshake stage did not pass on this interface.");
        switch (stage) {
            case "Interface detection": {
                if (!iface.hasIp())
                    return new IfaceStage(stage, label, "NOT TESTED", "No IPv4 address", -1,
                            iface.vpn ? "VPN adapter is present but has no assigned address; the tunnel may be down. "
                                    + "This is missing information, not proof of a failed test."
                                    : "Interface is up but no IPv4 address is assigned.");
                return new IfaceStage(stage, label, "PASS", iface.ip, -1,
                        "Interface " + iface.display + " is up with IPv4 " + iface.ip + ".");
            }
            case "IP configuration": {
                if (!iface.hasIp())
                    return new IfaceStage(stage, label, "NOT TESTED", "No IPv4 configuration", -1,
                            "No IPv4 address was reported, so configuration could not be validated.");
                if (iface.ip.startsWith("169.254."))
                    return new IfaceStage(stage, label, "WARNING", "Link-local " + iface.ip, -1,
                            "The adapter has an APIPA/link-local address; DHCP may have failed. "
                                    + "Interface-specific tests from this address are not representative.");
                if (iface.gateway.isBlank() && !iface.vpn)
                    return new IfaceStage(stage, label, "WARNING", "No default gateway", -1,
                            "Windows reports no default gateway for " + iface.display
                                    + "; off-link traffic may not be routed.");
                return new IfaceStage(stage, label, "PASS", "IPv4 " + iface.ip, -1,
                        iface.gateway.isBlank()
                                ? "VPN adapter has an address; no default gateway is reported, which can be normal for split-tunnel VPNs."
                                : "IPv4 " + iface.ip + " with gateway " + iface.gateway + ".");
            }
            case "Route availability": {
                if (!iface.hasIp())
                    return new IfaceStage(stage, label, "NOT TESTED", "No route source", -1,
                            "No IPv4 address is available as a source for route testing.");
                if (!target.present())
                    return new IfaceStage(stage, label, iface.gateway.isBlank() ? "WARNING" : "PASS",
                            iface.gateway.isBlank() ? "No default gateway" : "Gateway " + iface.gateway, -1,
                            "No destination was supplied, so only local route information can be observed.");
                if (iface.gateway.isBlank())
                    return new IfaceStage(stage, label, iface.vpn ? "INCONCLUSIVE" : "WARNING",
                            "No default gateway reported", -1,
                            iface.vpn ? "A split-tunnel VPN often has no default gateway. The route can only be proven by sending traffic."
                                    : "No default gateway is reported; the destination may be unreachable.");
                return new IfaceStage(stage, label, "PASS", "Default route via " + iface.gateway, -1,
                        "A default gateway is configured on " + iface.display + ". Actual reachability is measured by the next stages.");
            }
            case "DNS resolution": {
                if (!target.present())
                    return new IfaceStage(stage, label, "NOT TESTED", "No destination", -1,
                            "No destination was supplied.");
                if (target.isIp)
                    return new IfaceStage(stage, label, "NOT TESTED", "Destination is an IP address", -1,
                            "DNS is not required for an IP destination.");
                if (!iface.hasIp())
                    return new IfaceStage(stage, label, "NOT TESTED", "No interface address", -1,
                            "DNS could not be bound to this interface because it has no IPv4 address.");
                DnsWireResult dns = dnsViaInterface(iface, target.host, 2500);
                if ("PASS".equals(dns.status) && !dns.addresses.isEmpty())
                    run.resolvedAddress = dns.addresses.get(0);
                return new IfaceStage(stage, label, dns.status, dns.result, dns.timeMs, dns.detail);
            }
            case "TCP connection": {
                if (!target.present())
                    return new IfaceStage(stage, label, "NOT TESTED", "No destination", -1,
                            "No destination was supplied.");
                if (!iface.hasIp())
                    return new IfaceStage(stage, label, "NOT TESTED", "No interface address", -1,
                            "TCP could not be bound to this interface because it has no IPv4 address.");
                String connectHost = target.host;
                if (!target.isIp) {
                    if (run.resolvedAddress.isBlank())
                        return new IfaceStage(stage, label, "NOT TESTED", "Name not resolved by this interface", -1,
                                "TCP was not attempted because this interface's DNS did not resolve "
                                        + target.host + ". Falling back to the system resolver would not prove this interface.");
                    connectHost = run.resolvedAddress;
                }
                PortCheck check = tcpConnectBound(iface, connectHost, target.port, 4000);
                if (check.detail.startsWith("BIND|"))
                    return new IfaceStage(stage, label, "INCONCLUSIVE", "Bind failed", check.timeMs,
                            "Could not bind the TCP socket to " + iface.ip + ": "
                                    + check.detail.substring(5) + ". This does not prove the destination is down.");
                if (check.open)
                    return new IfaceStage(stage, label, "PASS", "TCP " + target.port + " open", check.timeMs,
                            "TCP " + target.port + " connected to " + connectHost
                                    + " using source address " + iface.ip + ".");
                return new IfaceStage(stage, label, "FAIL", "TCP " + target.port + " failed", check.timeMs,
                        "TCP connect from " + iface.ip + " to " + connectHost + ":" + target.port
                                + " failed: " + check.detail + ".");
            }
            case "TLS handshake": {
                if (!target.present())
                    return new IfaceStage(stage, label, "NOT TESTED", "No destination", -1, "No destination was supplied.");
                String connectHost = target.isIp ? target.host : run.resolvedAddress;
                if (connectHost == null || connectHost.isBlank())
                    return new IfaceStage(stage, label, "NOT TESTED", "Name not resolved by this interface", -1,
                            "TLS was not attempted because this interface's DNS did not resolve " + target.host + ".");
                TlsCheck tls = tlsHandshakeBound(iface, connectHost, target.host, target.port, 4000);
                return new IfaceStage(stage, label, tls.status, tls.detail, tls.timeMs,
                        tls.status.equals("PASS")
                                ? "TLS handshake completed through " + iface.type + ": " + tls.detail + "."
                                : "TLS handshake through " + iface.type + " did not complete: " + tls.detail + ".");
            }
            case "HTTPS response": {
                if (!target.present())
                    return new IfaceStage(stage, label, "NOT TESTED", "No destination", -1, "No destination was supplied.");
                String connectHost = target.isIp ? target.host : run.resolvedAddress;
                if (connectHost == null || connectHost.isBlank())
                    return new IfaceStage(stage, label, "NOT TESTED", "Name not resolved by this interface", -1,
                            "The HTTPS request was not attempted because this interface's DNS did not resolve " + target.host + ".");
                WebCheck web = httpsHeadBound(iface, connectHost, target.host, target.port, 5000);
                return new IfaceStage(stage, label, web.status, web.result, web.timeMs, web.explanation);
            }
            case "Latency sample": {
                if (!target.present() || !iface.hasIp())
                    return new IfaceStage(stage, label, "NOT TESTED", "No destination/source", -1,
                            "A latency sample requires both an interface address and a destination.");
                double totalMs = 0;
                int ok = 0;
                String connectHost = target.isIp ? target.host : run.resolvedAddress;
                if (connectHost == null || connectHost.isBlank())
                    return new IfaceStage(stage, label, "NOT TESTED", "Name not resolved by this interface", -1,
                            "A latency sample was not attempted because this interface's DNS did not resolve " + target.host + ".");
                for (int i = 0; i < 3 && !investigationCancelled; i++) {
                    PortCheck p = tcpConnectBound(iface, connectHost, target.port, 3000);
                    if (p.open) { totalMs += p.timeMs; ok++; }
                }
                if (ok == 0)
                    return new IfaceStage(stage, label, "NOT TESTED", "No successful sample", -1,
                            "No TCP connection completed, so a latency figure cannot be stated.");
                double avg = totalMs / ok;
                String status = avg < 150 ? "PASS" : "WARNING";
                String detail = avg < 150 ? "Average TCP connect time is within a normal range."
                        : "Average TCP connect time is elevated. This can be congestion, distance, or server load; it is not a confirmed cause.";
                return new IfaceStage(stage, label, status, String.format(Locale.US, "avg %.0f ms", avg), avg, detail);
            }
            default:
                return new IfaceStage(stage, label, "NOT TESTED", "Unknown stage", -1, "No implementation.");
        }
    }

    private List<InvestigationFinding> analyzeInvestigation(Interpretation interpretation, TargetSpec target,
                                                             InvestigationPlan plan, List<IfaceRun> runs,
                                                             String workingHint, String failingHint,
                                                             boolean cancelled) {
        List<InvestigationFinding> findings = new ArrayList<>();
        if (cancelled) {
            findings.add(new InvestigationFinding("INFO", "HIGH", "Operator cancelled the run",
                    "Investigation was cancelled before every stage completed",
                    "Only the stages already shown were measured.",
                    "The result is incomplete; no failure conclusion should be drawn from missing stages.",
                    "Run the investigation again to completion.", "All interfaces"));
            return findings;
        }

        if (runs.isEmpty()) {
            findings.add(new InvestigationFinding("HIGH", "HIGH", "No usable interface was detected",
                    "No network interface was available for interface-bound testing",
                    "Interface enumeration returned no usable IPv4 interface.",
                    "The device may be offline, all adapters may be disabled, or only virtual adapters are present.",
                    "Enable the intended adapter and confirm it has an IP address, then re-run.",
                    "Local device"));
        }

        if (!target.present()) {
            findings.add(new InvestigationFinding("INFO", "HIGH", "Destination was not supplied",
                    "No destination-specific stage could be tested",
                    "Only interface, configuration and route stages were scheduled.",
                    "Without a website, server or IP it is not possible to prove a destination path failure.",
                    "Enter the affected website/server/IP and re-run for protocol-level evidence.",
                    "Destination-specific stages"));
        }

        if (interpretation.category != null && interpretation.category.contains("VPN")) {
            boolean vpnSeen = false;
            for (IfaceRun run : runs) if (run.iface.vpn) { vpnSeen = true; break; }
            if (!vpnSeen) {
                findings.add(new InvestigationFinding("MEDIUM", "HIGH",
                        "VPN category selected, but no VPN interface was detected",
                        "The interface list contains no VPN/tunnel adapter with an IPv4 address.",
                        "No VPN interface was present, so no VPN-specific test could run.",
                        "The VPN client may not be connected, the tunnel adapter may be disabled, or the client may not be installed.",
                        "Confirm the VPN is connected and that its adapter shows an address. If the problem only occurs on VPN, "
                                + "compare a working Wi-Fi run with a failing VPN run once the tunnel is up.",
                        "VPN interface"));
            } else {
                for (IfaceRun run : runs) {
                    if (run.iface.vpn && !run.iface.hasIp()) {
                        findings.add(new InvestigationFinding("MEDIUM", "MEDIUM",
                                "VPN adapter is present but has no address",
                                "Interface " + run.iface.display + " is up without an IPv4 address.",
                                "The adapter cannot be used as a source address for interface-bound tests.",
                                "The tunnel may be down, still negotiating, or configured for IPv6 only.",
                                "Reconnect the VPN and confirm the adapter receives an address before testing again.",
                                run.label));
                    }
                }
            }
        }

        for (String stage : new String[] {"Interface detection", "IP configuration", "Route availability",
                "DNS resolution", "TCP connection", "TLS handshake", "HTTPS response", "Latency sample"}) {
            List<IfaceRun> failed = new ArrayList<>();
            List<IfaceRun> passed = new ArrayList<>();
            for (IfaceRun run : runs) {
                IfaceStage st = run.get(stage);
                if (st == null) continue;
                if ("FAIL".equals(st.status)) failed.add(run);
                if ("PASS".equals(st.status)) passed.add(run);
            }
            if (failed.isEmpty()) continue;
            for (IfaceRun run : failed) {
                IfaceStage st = run.get(stage);
                if (st == null) continue;
                String evidence = run.label + ": " + st.result
                        + (st.detail.isBlank() ? "" : " - " + st.detail);
                IfaceRun contrast = null;
                for (IfaceRun other : passed) if (!other.label.equals(run.label)) { contrast = other; break; }
                boolean isolated = contrast != null;
                switch (stage) {
                    case "DNS resolution":
                        findings.add(new InvestigationFinding("HIGH", isolated ? "HIGH" : "MEDIUM",
                                isolated ? "Comparative evidence: DNS passes on " + contrast.label + " but fails on " + run.label
                                        : "DNS resolution failed on the tested interface(s)",
                                isolated ? "DNS resolution is isolated to " + run.label + " while " + contrast.label + " resolves the name"
                                        : "The interface-specific DNS server(s) did not answer for " + target.host,
                                evidence + (contrast != null ? " | " + contrast.label + ": " + contrast.get(stage).result : ""),
                                "Possible causes include an unreachable VPN DNS server, split-DNS policy, a blocked UDP/53 path, "
                                        + "or a stale DNS configuration on the adapter. These are hypotheses, not confirmed facts.",
                                "Compare the DNS servers reported by " + run.label + (contrast == null ? "" : " with those on " + contrast.label)
                                        + "; flush the resolver cache; if VPN DNS is unreachable, involve the VPN/network team.",
                                run.label));
                        break;
                    case "TCP connection":
                        findings.add(new InvestigationFinding("HIGH", isolated ? "HIGH" : "MEDIUM",
                                isolated ? "TCP " + target.port + " fails on " + run.label + " but works on " + contrast.label
                                        : "TCP " + target.port + " failed on the tested interface(s)",
                                "The destination port did not accept a TCP connection from " + run.label,
                                evidence,
                                "Possible causes include the service not listening, a firewall/security policy, NAT/routing on this path, "
                                        + "or an upstream outage. A TCP timeout does not prove the whole internet is down.",
                                "Check the destination service and firewall policy, and compare a path that works"
                                        + (contrast == null ? "." : " (" + contrast.label + ")."),
                                run.label));
                        break;
                    case "TLS handshake":
                        findings.add(new InvestigationFinding("HIGH", "MEDIUM",
                                "TCP connected but the TLS handshake failed on " + run.label,
                                "The destination accepted TCP " + target.port + " but did not complete TLS.",
                                evidence,
                                "Possible causes include certificate/trust problems, a TLS version mismatch, SNI/routing by a middlebox, "
                                        + "or a proxy intercepting the connection.",
                                "Verify the certificate chain and TLS policy from this device, and check whether a proxy or inspection appliance is in path.",
                                run.label));
                        break;
                    case "HTTPS response":
                        findings.add(new InvestigationFinding("MEDIUM", "MEDIUM",
                                "TLS completed but the HTTPS response was not successful on " + run.label,
                                "The secure request reached the server but did not return a successful response.",
                                evidence,
                                "The application may be returning an error, or an intermediate proxy may be blocking the request.",
                                "Check the HTTP status and application logs; retry from another network to separate application from path problems.",
                                run.label));
                        break;
                    case "Route availability":
                        findings.add(new InvestigationFinding("MEDIUM", "MEDIUM",
                                "Route information is incomplete on " + run.label,
                                "The adapter has no usable default gateway for off-link traffic.",
                                evidence,
                                "Possible causes include a DHCP failure, a split-tunnel VPN, or an adapter configuration problem.",
                                "Confirm DHCP/gateway information on the adapter; for split-tunnel VPN verify the intended routes.",
                                run.label));
                        break;
                    default:
                        findings.add(new InvestigationFinding("MEDIUM", isolated ? "HIGH" : "MEDIUM",
                                stage + " failed on " + run.label, "A measured " + stage + " check did not pass.",
                                evidence, "See the stage detail; the cause is not confirmed by this test alone.",
                                "Review the stage evidence and re-run to confirm reproducibility.", run.label));
                }
            }
        }

        for (IfaceRun run : runs) {
            IfaceStage ip = run.get("IP configuration");
            if (ip != null && "WARNING".equals(ip.status) && run.iface.ip.startsWith("169.254.")) {
                findings.add(new InvestigationFinding("MEDIUM", "HIGH",
                        "Link-local address detected on " + run.label,
                        "The adapter is using an APIPA/link-local address, which normally means DHCP did not complete.",
                        ip.result + " - " + ip.detail,
                        "DHCP server unreachable, VLAN/DHCP configuration, or a disconnected cable/wireless association.",
                        "Renew the address (ipconfig /renew) and verify the DHCP path; then re-run this investigation.",
                        run.label));
            }
            IfaceStage latency = run.get("Latency sample");
            if (latency != null && "WARNING".equals(latency.status)) {
                findings.add(new InvestigationFinding("LOW", "MEDIUM",
                        "Elevated connect time on " + run.label,
                        "The measured TCP connect time is higher than the normal range.",
                        latency.result + " - " + latency.detail,
                        "Congestion, wireless conditions, distance, or server load can each raise connect time.",
                        "Re-run at a quiet moment, compare interfaces, and check wireless signal/utilisation if applicable.",
                        run.label));
            }
        }

        if (findings.isEmpty()) {
            boolean anyInconclusive = false;
            for (IfaceRun run : runs) for (IfaceStage st : run.stages.values())
                if ("INCONCLUSIVE".equals(st.status) || "NOT TESTED".equals(st.status)) anyInconclusive = true;
            if (anyInconclusive) {
                findings.add(new InvestigationFinding("INFO", "HIGH",
                        "No confirmed failure, but some stages could not be tested",
                        "Every stage that ran passed; at least one stage was skipped or inconclusive.",
                        "Missing information was handled explicitly rather than being counted as a pass or a failure.",
                        "The absence of a failure is not proof that the path is healthy for the user's application.",
                        "Re-run with a destination and the failing interface selected, or collect the application's own error details.",
                        "Incomplete stages"));
            } else if (!runs.isEmpty()) {
                findings.add(new InvestigationFinding("INFO", "HIGH",
                        "No failure was confirmed by the scheduled tests",
                        "All scheduled stages passed on the tested interface(s).",
                        "Observed measurements are listed in the protocol-stage comparison.",
                        "The problem may be intermittent, application-specific, or use a destination that was not supplied.",
                        "If the user still sees the issue, re-run while it is happening and include the exact application error.",
                        "All tested interfaces"));
            }
        }
        return findings;
    }

    private static boolean hasMissingInfoFinding(List<InvestigationFinding> findings) {
        for (InvestigationFinding f : findings) {
            String title = f.title == null ? "" : f.title.toLowerCase(Locale.US);
            if (title.contains("no vpn") || title.contains("not detected") || title.contains("has no address")
                    || title.contains("was not supplied") || title.contains("no usable interface")
                    || title.contains("could not be tested"))
                return true;
        }
        return false;
    }

    private static boolean stagePassed(IfaceRun run, String stage) {
        IfaceStage st = run.get(stage);
        return st != null && "PASS".equals(st.status);
    }

    private String firstFailureStage(List<IfaceRun> runs) {
        for (String stage : STAGE_ORDER) {
            List<String> failed = new ArrayList<>();
            for (IfaceRun run : runs) {
                IfaceStage st = run.get(stage);
                if (st != null && "FAIL".equals(st.status)) failed.add(run.label);
            }
            if (!failed.isEmpty()) return stage + " on " + String.join(", ", failed);
        }
        return "None confirmed";
    }

    private String overallStatus(List<IfaceRun> runs, List<InvestigationFinding> findings, boolean cancelled) {
        if (cancelled) return "INCONCLUSIVE";
        int fails = 0, warnings = 0, inconclusive = 0, passes = 0;
        boolean criticalStageFail = false;
        for (IfaceRun run : runs) {
            for (IfaceStage st : run.stages.values()) {
                switch (st.status) {
                    case "FAIL" -> {
                        fails++;
                        if ("Interface detection".equals(st.stage) || "IP configuration".equals(st.stage)
                                || "Route availability".equals(st.stage) || "DNS resolution".equals(st.stage)
                                || "TCP connection".equals(st.stage)) criticalStageFail = true;
                    }
                    case "WARNING" -> warnings++;
                    case "INCONCLUSIVE" -> inconclusive++;
                    case "NOT TESTED" -> inconclusive++;
                    case "PASS" -> passes++;
                    default -> { }
                }
            }
        }
        for (InvestigationFinding f : findings) {
            if ("HIGH".equals(f.severity) || "CRITICAL".equals(f.severity)) criticalStageFail = true;
        }
        if (fails > 0) return criticalStageFail ? "CRITICAL" : "WARNING";
        if (warnings > 0) return "WARNING";
        if (passes == 0) return "INCONCLUSIVE";
        if (inconclusive > 0) return "INCONCLUSIVE";
        return "HEALTHY";
    }

    private String investigationSummary(String overall, String firstFailure,
                                        Interpretation interpretation, TargetSpec target,
                                        List<IfaceRun> runs, boolean cancelled) {
        if (cancelled) return "The investigation was cancelled, so the result is incomplete.";
        StringBuilder sb = new StringBuilder();
        if (runs.isEmpty()) {
            sb.append("No usable network interface was detected. Nothing is claimed about the destination.");
            return sb.toString();
        }
        if (!"None confirmed".equals(firstFailure)) {
            sb.append("First confirmed failure: ").append(firstFailure).append(". ");
        } else {
            sb.append("No failure was confirmed by the scheduled stages. ");
        }
        sb.append("Interpreted as ").append(interpretation.category).append(" (")
                .append(interpretation.confidence).append(" confidence). ");
        if (target.present()) sb.append("Destination ").append(target.endpoint()).append(". ");
        else sb.append("No destination was supplied, so only local stages ran. ");
        sb.append("Possible causes are hypotheses based on the measured evidence, not confirmed root causes.");
        return sb.toString();
    }

    private static String makeInvestigationId() {
        return "INV-" + LocalDateTime.now().format(FILE_TIME) + "-"
                + Integer.toHexString(new Random().nextInt(0xFFFF)).toUpperCase(Locale.US);
    }

    private Path saveInvestigationLocally(InvestigationReport report) {
        try {
            Files.createDirectories(reportDir);
            Path file = reportDir.resolve("netwatch-investigation-" + safeFilePart(report.id) + ".txt");
            Files.writeString(file, report.toText(), StandardCharsets.UTF_8);
            return file;
        } catch (IOException e) {
            logUi("Could not save investigation report: " + e.getMessage());
            return null;
        }
    }

    private UploadResult uploadInvestigation(InvestigationReport report, Consumer<String> log,
                                             BiIntString progress) {
        return uploadText(report.id, report.toText(), log, progress);
    }

    // ---------------- REAL NETWORK PROBES ----------------

    private ProbeResult probeHost(String host, int timeoutMs) {
        if (host.isBlank()) return new ProbeResult(false, -1, "No host configured");
        // Prefer a real TCP connection to a known service port because ICMP is often filtered.
        PortCheck port = tcpConnect(host, 80, timeoutMs);
        if (port.open) return new ProbeResult(true, port.timeMs, "TCP port 80 responded");
        PortCheck port443 = tcpConnect(host, 443, timeoutMs);
        if (port443.open) return new ProbeResult(true, port443.timeMs, "TCP port 443 responded");
        // Fall back to ICMP if available (Java 21 may not permit raw ICMP on all platforms).
        IcmpResult icmp = icmpEcho(host, timeoutMs);
        if (icmp.reachable) return new ProbeResult(true, icmp.timeMs, "ICMP echo reply received");
        return new ProbeResult(false, icmp.timeMs > 0 ? icmp.timeMs : port.timeMs,
                "No TCP 80/443 and no ICMP reply. " + port.detail);
    }

    private PortCheck tcpConnect(String host, int port, int timeoutMs) {
        long start = System.nanoTime();
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), timeoutMs);
            return new PortCheck(true, port, elapsedMs(start), "");
        } catch (Exception e) {
            return new PortCheck(false, port, elapsedMs(start), rootMessage(e));
        }
    }

    private IcmpResult icmpEcho(String host, int timeoutMs) {
        try {
            InetAddress addr = InetAddress.getByName(host);
            long start = System.nanoTime();
            boolean reachable = addr.isReachable(timeoutMs);
            return new IcmpResult(reachable, elapsedMs(start));
        } catch (Exception e) {
            return new IcmpResult(false, -1);
        }
    }

    private InternetCheck checkInternet() {
        String[] hosts = {"1.1.1.1", "8.8.8.8"};
        String[] names = {"www.google.com", "www.cloudflare.com"};
        boolean ipReachable = false;
        boolean dnsOk = false;
        double best = -1;
        StringBuilder detail = new StringBuilder();
        for (String h : hosts) {
            PortCheck p = tcpConnect(h, 53, 1800);
            if (p.open) { ipReachable = true; best = p.timeMs; detail.append(h).append(":53 TCP OK; "); break; }
            detail.append(h).append(":53 ").append(rootMessage(new IOException(p.detail))).append("; ");
        }
        for (String n : names) {
            DnsCheck dns = checkDns(n);
            if (dns.status.equals("PASS")) { dnsOk = true; detail.append("DNS ").append(n).append(" OK; "); break; }
        }
        String status = (ipReachable || dnsOk) ? "PASS" : "FAIL";
        String result = status.equals("PASS") ? "Internet path reachable" : "No internet path confirmed";
        String explain = status.equals("PASS")
                ? "Confirmed by " + detail.toString().trim()
                : "No direct public TCP reply and no public DNS resolution. " + detail.toString().trim();
        return new InternetCheck(status, result, best, explain, detail.toString().trim());
    }

    private DnsCheck checkDns(String name) {
        long start = System.nanoTime();
        try {
            InetAddress[] addresses = InetAddress.getAllByName(name);
            double ms = elapsedMs(start);
            if (addresses.length == 0) return new DnsCheck("FAIL", "No address for " + name, ms,
                    "DNS returned no address for " + name + ".", "DNS returned no address for " + name);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < Math.min(3, addresses.length); i++) {
                if (i > 0) sb.append(", ");
                sb.append(addresses[i].getHostAddress());
            }
            String hint = "system resolver";
            try {
                String dns = FirstNonNull(firstLine(runCommand("cmd", "/c", "netsh interface ip show dnsservers")));
                if (!dns.isBlank()) hint = "system resolver";
            } catch (Exception ignored) { }
            return new DnsCheck("PASS", name + " -> " + sb, ms,
                    "Host name resolved to " + sb + " using the " + hint + ".", hint);
        } catch (Exception e) {
            return new DnsCheck("FAIL", "Could not resolve " + name, elapsedMs(start),
                    "DNS lookup for " + name + " failed: " + rootMessage(e) + ". "
                    + "Direct-IP checks are used separately so DNS is not assumed to be the only cause.",
                    "DNS lookup failed: " + rootMessage(e));
        }
    }

    private WebCheck checkWebsite(String url) {
        long start = System.nanoTime();
        try {
            HttpURLConnection conn = (HttpURLConnection) URI.create(url).toURL().openConnection();
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.setRequestMethod("HEAD");
            conn.setInstanceFollowRedirects(true);
            int code = conn.getResponseCode();
            double ms = elapsedMs(start);
            conn.disconnect();
            String status = code >= 200 && code < 400 ? "PASS" : "WARNING";
            return new WebCheck(status, "HTTP " + code + " from " + url, ms,
                    status.equals("PASS") ? "The website returned an HTTP status indicating availability."
                            : "Website returned HTTP " + code + ". Service may still be reachable but misconfigured or blocked.");
        } catch (Exception e) {
            return new WebCheck("FAIL", "Connection failed", elapsedMs(start),
                    "Could not open " + url + ": " + rootMessage(e) + ". This may be DNS, network path, proxy or server related.");
        }
    }

    private LatencyStats measureLatency(String host, int count, int timeoutMs) {
        List<Double> samples = new ArrayList<>();
        int sent = 0;
        // Use TCP connect timing; it works where ICMP is blocked and is a real measurement.
        for (int i = 0; i < count && running; i++) {
            sent++;
            PortCheck p = tcpConnect(host, activeTcp(), timeoutMs);
            if (p.open && p.timeMs >= 0) samples.add(p.timeMs);
            sleepQuiet(120);
        }
        if (lastRttMs >= 0 && !host.equals(activeHost())) { /* heartbeat RTT kept for UI only */ }
        if (samples.isEmpty()) {
            return new LatencyStats(sent, 0, -1, -1, -1, -1,
                    "No TCP probe replies from " + host + ":" + activeTcp() + ".");
        }
        double sum = 0; double min = Double.MAX_VALUE, max = 0;
        for (double sVal : samples) { sum += sVal; min = Math.min(min, sVal); max = Math.max(max, sVal); }
        double avg = sum / samples.size();
        double variance = 0;
        for (double sVal : samples) variance += (sVal - avg) * (sVal - avg);
        double jitter = Math.sqrt(variance / samples.size());
        return new LatencyStats(sent, samples.size(), avg, min == Double.MAX_VALUE ? -1 : min, max, jitter,
                "Measured " + samples.size() + "/" + sent + " real TCP connect samples to " + host + ":" + activeTcp() + ".");
    }

    private TraceResult traceroute(String target) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.US);
        if (!os.contains("win")) return new TraceResult("NOT AVAILABLE", "Skipped",
                "Automatic traceroute is only attempted on Windows in this build.", "");
        String command = "cmd /c tracert -d -h 8 -w 800 " + target;
        String raw = runCommand("cmd", "/c", "tracert", "-d", "-h", "8", "-w", "800", target);
        if (raw.isBlank()) return new TraceResult("NOT AVAILABLE", "Skipped",
                "tracert could not be started on this system.", "");
        String status = raw.contains("Tracing route") ? "PASS" : "NOT AVAILABLE";
        return new TraceResult(status, status.equals("PASS") ? "Route trace captured" : "No route output",
                status.equals("PASS") ? "Best-effort traceroute output is included in the report."
                        : "Traceroute did not produce usable output.", raw);
    }

    private void runBandwidthProbeCli() {
        int totalBytes = Math.min(MAX_BANDWIDTH_BYTES, 1024 * 1024);
        String token = UUID.randomUUID().toString().replace("-", "").substring(0, 12);
        try (DatagramSocket testSocket = new DatagramSocket()) {
            testSocket.setSoTimeout(BANDWIDTH_TIMEOUT_MS);
            InetAddress address = InetAddress.getByName(activeHost());
            sendText(testSocket, "BWSTART|" + token + "|" + totalBytes
                    + "|" + BANDWIDTH_PAYLOAD_BYTES, address, activeUdp());

            byte[] readyBuffer = new byte[128];
            DatagramPacket readyPacket = new DatagramPacket(readyBuffer, readyBuffer.length);
            testSocket.receive(readyPacket);
            String ready = new String(readyPacket.getData(), 0, readyPacket.getLength(),
                    StandardCharsets.UTF_8).trim();
            if (!ready.equals("BWREADY|" + token)) {
                logConsole("Bandwidth test error: " + ready);
                return;
            }

            int sentBytes = 0;
            int sequence = 0;
            long start = System.nanoTime();
            while (sentBytes < totalBytes) {
                int payload = Math.min(BANDWIDTH_PAYLOAD_BYTES, totalBytes - sentBytes);
                sequence++;
                byte[] header = ("BWDATA|" + token + "|" + sequence + "|")
                        .getBytes(StandardCharsets.UTF_8);
                byte[] data = new byte[header.length + payload];
                System.arraycopy(header, 0, data, 0, header.length);
                Arrays.fill(data, header.length, data.length, (byte) 'x');
                testSocket.send(new DatagramPacket(data, data.length, address, activeUdp()));
                sentBytes += payload;
                if ((sequence & 31) == 0) Thread.yield();
            }

            double sendMs = (System.nanoTime() - start) / 1_000_000.0;
            sendText(testSocket, "BWEND|" + token, address, activeUdp());

            byte[] summaryBuffer = new byte[256];
            DatagramPacket summaryPacket = new DatagramPacket(summaryBuffer, summaryBuffer.length);
            testSocket.receive(summaryPacket);
            String summary = new String(summaryPacket.getData(), 0, summaryPacket.getLength(),
                    StandardCharsets.UTF_8).trim();
            String[] parts = summary.split("\\|");
            if (parts.length != 6 || !"BWSUM".equals(parts[0]) || !token.equals(parts[1])) {
                logConsole("Bandwidth test error: unexpected server summary (" + summary + ")");
                return;
            }

            int receivedBytes = Integer.parseInt(parts[2]);
            double serverMs = Double.parseDouble(parts[3]);
            double mbps = Double.parseDouble(parts[4]);
            int packets = Integer.parseInt(parts[5]);
            double loss = sentBytes == 0 ? 0 : (sentBytes - receivedBytes) * 100.0 / sentBytes;
            logConsole("BANDWIDTH TEST RESULT");
            logConsole(String.format(Locale.US,
                    "Sent %d bytes in %d UDP packets; delivered %d bytes in %d packets; loss %.2f%%; client send %.2f ms; server receive %.2f ms; throughput %.2f Mbps",
                    sentBytes, sequence, receivedBytes, packets, loss, sendMs, serverMs, mbps));
        } catch (Exception e) {
            logConsole("Bandwidth test error: " + e.getMessage());
        }
    }

    private static void sendText(DatagramSocket socket, String text, InetAddress address, int port)
            throws Exception {
        byte[] data = text.getBytes(StandardCharsets.UTF_8);
        socket.send(new DatagramPacket(data, data.length, address, port));
    }

    // ---------------- REPORT MODEL / UPLOAD ----------------

    private Path saveReportLocally(DiagnosticReport report) {
        try {
            Files.createDirectories(reportDir);
            Path file = reportDir.resolve("netwatch-" + safeFilePart(report.id) + ".txt");
            Files.writeString(file, report.toText(), StandardCharsets.UTF_8);
            return file;
        } catch (IOException e) {
            logUi("Could not save local report: " + e.getMessage());
            return null;
        }
    }

    private UploadResult uploadReport(DiagnosticReport report, Consumer<String> log, BiIntString progress) {
        return uploadText(report.id, report.toText(), log, progress);
    }

    private UploadResult uploadText(String reportId, String reportText, Consumer<String> log,
                                    BiIntString progress) {
        byte[] body = reportText.getBytes(StandardCharsets.UTF_8);
        if (body.length > MAX_REPORT_BYTES) return new UploadResult(false, "Report is too large (" + body.length + " bytes).");
        String sha = sha256(body);
        int attempt = 0;
        while (attempt < 2 && running) {
            attempt++;
            String host = activeHost(); int port = activeTcp();
            log.accept("Uploading report " + reportId + " to " + host + ":" + port + " (" + body.length + " bytes)...");
            progress.accept(10, "Connecting for upload...");
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress(host, port), 5000);
                socket.setSoTimeout(15000);
                BufferedReader in = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                PrintWriter out = new PrintWriter(new OutputStreamWriter(socket.getOutputStream(), StandardCharsets.UTF_8), true);
                out.println("REPORT|" + reportId + "|" + sha + "|" + body.length);
                progress.accept(35, "Waiting for server readiness...");
                String ready = in.readLine();
                if (ready == null) throw new IOException("Server closed connection before upload.");
                if (ready.startsWith("ERROR|")) return new UploadResult(false, "Server rejected upload: " + ready.substring(6));
                if (!"SEND".equals(ready.trim())) throw new IOException("Unexpected server response: " + ready);
                progress.accept(55, "Sending structured report...");
                OutputStream os = socket.getOutputStream();
                int offset = 0;
                while (offset < body.length) {
                    int chunk = Math.min(4096, body.length - offset);
                    os.write(body, offset, chunk);
                    offset += chunk;
                    progress.accept(55 + (int) (40L * offset / body.length), "Sending " + (100 * offset / body.length) + "%");
                }
                os.flush();
                progress.accept(96, "Verifying server response...");
                String response = in.readLine();
                if (response == null) throw new IOException("No upload acknowledgement from server.");
                if (response.startsWith("OK|")) {
                    progress.accept(100, "Upload confirmed");
                    return new UploadResult(true, "Report " + reportId + " stored on the server.");
                }
                if (response.startsWith("ERROR|duplicate-report")) {
                    return new UploadResult(true, "Report " + reportId + " was already stored on the server.");
                }
                throw new IOException(response);
            } catch (IOException e) {
                log.accept("Upload attempt " + attempt + " failed: " + e.getMessage());
                if (attempt == 1) {
                    progress.accept(0, "Retrying upload...");
                    disconnect();
                    try { connectToServer(activeHost(), activeTcp(), activeUdp()); }
                    catch (Exception reconnectError) { log.accept("Reconnect failed: " + reconnectError.getMessage()); }
                }
            }
        }
        return new UploadResult(false, "Report upload failed after " + attempt + " attempt(s). Check server status.");
    }

    private static String sha256(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            StringBuilder sb = new StringBuilder();
            for (byte b : digest.digest(data)) sb.append(String.format("%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) { throw new IllegalStateException("SHA-256 unavailable", e); }
    }

    private void refreshDiagTable(DiagnosticReport report) {
        if (diagModel == null) return;
        diagModel.setRowCount(0);
        for (TestResult t : report.tests) {
            diagModel.addRow(new Object[] {t.name, t.status, t.result,
                    t.timeMs < 0 ? "—" : String.format(Locale.US, "%.0f", t.timeMs), t.explanation});
        }
    }

    private void refreshAnalysis(DiagnosticReport report) {
        if (analysisArea == null) return;
        StringBuilder sb = new StringBuilder();
        sb.append("Overall: ").append(report.overallStatus()).append("\n\n");
        for (ProblemFinding p : report.problems) {
            sb.append(p.severity).append("  |  confidence ").append(p.confidence)
                    .append("  |  ").append(p.basis).append("\n")
                    .append("Problem: ").append(p.problem).append("\n")
                    .append("Evidence: ").append(p.evidence).append("\n")
                    .append("Possible cause: ").append(p.cause).append("\n")
                    .append("Recommendation: ").append(p.action).append("\n")
                    .append("Affected: ").append(p.affected).append("\n\n");
        }
        analysisArea.setText(sb.toString());
        analysisArea.setCaretPosition(0);
    }

    private void refreshReportPreview() {
        if (reportPreview != null && lastReport != null) {
            reportPreview.setText(lastReport.toText());
            reportPreview.setCaretPosition(0);
        }
    }

    private void addHistory(DiagnosticReport report) {
        localHistory.add(0, report);
        SwingUtilities.invokeLater(() -> {
            historyModel.addRow(new Object[] {report.id, report.generated, report.overallStatus(),
                    report.failedTests, report.problems.size()});
        });
    }

    private void setConnectionState(String state, String text) {
        connectionState = state;
        SwingUtilities.invokeLater(() -> {
            if (statusLabel != null) statusLabel.setText(text);
            if (statusDot != null) statusDot.setForeground(
                    "CONNECTED".equals(state) ? GREEN : "CONNECTING".equals(state) || "RECONNECTING".equals(state) ? AMBER : RED);
            if (connectButton != null) connectButton.setText(
                    "CONNECTED".equals(state) ? "Reconnect" : "Connect");
        });
    }

    // ---------------- DATA CLASSES ----------------

    static class TestResult {
        final String name, status, result, explanation;
        final double timeMs;
        TestResult(String name, String status, String result, double timeMs, String explanation) {
            this.name = name; this.status = status; this.result = result;
            this.timeMs = timeMs; this.explanation = explanation;
        }
        String line() {
            return "TEST|" + pipe(name) + "|" + pipe(status) + "|" + pipe(result)
                    + "|" + pipe(timeMs < 0 ? "-1" : String.format(Locale.US, "%.2f", timeMs))
                    + "|" + pipe(explanation);
        }
    }

    static class ProblemFinding {
        final String severity, confidence, basis, problem, evidence, cause, action, affected;
        ProblemFinding(String severity, String confidence, String basis, String problem,
                       String evidence, String cause, String action, String affected) {
            this.severity = severity; this.confidence = confidence; this.basis = basis;
            this.problem = problem; this.evidence = evidence; this.cause = cause;
            this.action = action; this.affected = affected;
        }
        String line() {
            return "PROBLEM|" + pipe(severity) + "|" + pipe(confidence) + "|" + pipe(basis)
                    + "|" + pipe(problem) + "|" + pipe(evidence) + "|" + pipe(cause)
                    + "|" + pipe(action) + "|" + pipe(affected);
        }
    }

    static class DiagnosticReport {
        final String id, generated, deviceName, hostname, ip, os, osVersion, arch;
        final String interfaceName, subnet, gateway, serverHost, serverPort, dnsServer, note;
        final List<TestResult> tests;
        final List<ProblemFinding> problems;
        final String traceroute;
        final int failedTests;

        DiagnosticReport(String id, String generated, String deviceName, String hostname,
                         String ip, String os, String osVersion, String arch, String interfaceName,
                         String subnet, String gateway, String serverHost, String serverPort,
                         String dnsServer, String note, List<TestResult> tests,
                         List<ProblemFinding> problems, String traceroute) {
            this.id = id; this.generated = generated; this.deviceName = deviceName;
            this.hostname = hostname; this.ip = ip; this.os = os; this.osVersion = osVersion;
            this.arch = arch; this.interfaceName = interfaceName; this.subnet = subnet;
            this.gateway = gateway; this.serverHost = serverHost; this.serverPort = serverPort;
            this.dnsServer = dnsServer; this.note = note; this.tests = tests;
            this.problems = problems; this.traceroute = traceroute;
            this.failedTests = (int) tests.stream().filter(t -> "FAIL".equals(t.status)).count();
        }

        String overallStatus() {
            if (failedTests > 0 || problems.stream().anyMatch(p -> "CRITICAL".equals(p.severity) || "HIGH".equals(p.severity)))
                return "CRITICAL";
            if (tests.stream().anyMatch(t -> "WARNING".equals(t.status))) return "WARNING";
            return "HEALTHY";
        }

        String toText() {
            StringBuilder sb = new StringBuilder();
            sb.append("NETWATCH CLIENT DIAGNOSTIC REPORT v1\n");
            sb.append("Report-ID: ").append(pipe(id)).append("\n");
            sb.append("Generated: ").append(generated).append("\n");
            sb.append("Device-Name: ").append(pipe(deviceName)).append("\n");
            sb.append("Hostname: ").append(pipe(hostname)).append("\n");
            sb.append("IP-Address: ").append(pipe(ip)).append("\n");
            sb.append("Operating-System: ").append(pipe(os)).append("\n");
            sb.append("OS-Version: ").append(pipe(osVersion)).append("\n");
            sb.append("Architecture: ").append(pipe(arch)).append("\n");
            sb.append("Interface: ").append(pipe(interfaceName)).append("\n");
            sb.append("Subnet: ").append(pipe(subnet)).append("\n");
            sb.append("Default-Gateway: ").append(pipe(gateway)).append("\n");
            sb.append("Server-Host: ").append(pipe(serverHost)).append("\n");
            sb.append("Server-Port: ").append(pipe(serverPort)).append("\n");
            sb.append("DNS-Server: ").append(pipe(dnsServer)).append("\n");
            sb.append("Operator-Note: ").append(pipe(note)).append("\n");
            sb.append("Overall-Status: ").append(overallStatus()).append("\n");
            sb.append("Failed-Tests: ").append(failedTests).append("\n");
            sb.append("Problems: ").append(problems.size()).append("\n");
            for (TestResult t : tests) {
                if ("Latency".equals(t.name)) sb.append("METRIC|Latency|").append(pipe(String.format(Locale.US, "%.2f", t.timeMs))).append("\n");
                if ("Packet loss".equals(t.name)) {
                    Matcher m = Pattern.compile("([0-9]+(?:\\.[0-9]+)?)%").matcher(t.result);
                    sb.append("METRIC|Packet-Loss|").append(m.find() ? m.group(1) : "0").append("\n");
                }
                if ("Jitter".equals(t.name)) sb.append("METRIC|Jitter|").append(pipe(String.format(Locale.US, "%.2f", t.timeMs))).append("\n");
                sb.append(t.line()).append("\n");
            }
            for (ProblemFinding p : problems) sb.append(p.line()).append("\n");
            sb.append("TRACEOUT-START\n").append(traceroute.isBlank() ? "(not available)" : traceroute).append("\nTRACEOUT-END\n");
            sb.append("\nFAILURES AND EXPLANATIONS\n");
            for (TestResult t : tests) {
                if ("FAIL".equals(t.status) || "WARNING".equals(t.status) || "NOT AVAILABLE".equals(t.status))
                    sb.append("- ").append(t.name).append(" [").append(t.status).append("]: ")
                            .append(t.result).append(" — ").append(t.explanation).append("\n");
            }
            sb.append("\nNote: FAIL entries are confirmed test outcomes. Possible causes are separate rule-engine explanations, not facts.\n");
            return sb.toString();
        }
    }

    static class ProbeResult { final boolean reachable; final double timeMs; final String detail;
        ProbeResult(boolean r, double t, String d) { reachable=r; timeMs=t; detail=d; } }
    static class PortCheck { final boolean open; final int port; final double timeMs; final String detail;
        PortCheck(boolean o, int p, double t, String d) { open=o; port=p; timeMs=t; detail=d; } }
    static class IcmpResult { final boolean reachable; final double timeMs;
        IcmpResult(boolean r, double t) { reachable=r; timeMs=t; } }
    static class InternetCheck { final String status, result, explanation, evidence; final double timeMs;
        InternetCheck(String s, String r, double t, String e, String ev) { status=s; result=r; timeMs=t; explanation=e; evidence=ev; } }
    static class DnsCheck { final String status, result, explanation, serverHint; final double timeMs;
        DnsCheck(String s, String r, double t, String e, String h) { status=s; result=r; timeMs=t; explanation=e; serverHint=h; } }
    static class WebCheck { final String status, result, explanation; final double timeMs;
        WebCheck(String s, String r, double t, String e) { status=s; result=r; timeMs=t; explanation=e; } }
    static class LatencyStats {
        final int sent, received; final double avgMs, minMs, maxMs, jitterMs, lossPercent; final String detail;
        LatencyStats(int sent, int received, double avg, double min, double max, double jitter, String detail) {
            this.sent=sent; this.received=received; this.avgMs=avg; this.minMs=min; this.maxMs=max;
            this.jitterMs=jitter; this.lossPercent = sent == 0 ? -1 : ((sent - received) * 100.0) / sent; this.detail=detail;
        }
    }
    static class TraceResult { final String status, result, explanation, raw;
        TraceResult(String s, String r, String e, String raw) { status=s; result=r; explanation=e; this.raw=raw; } }
    static class UploadResult { final boolean ok; final String message;
        UploadResult(boolean ok, String message) { this.ok=ok; this.message=message; } }

    interface ThrowingRunnable { void run() throws Exception; }
    interface BiIntString { void accept(int percent, String message); }

    // =====================================================================
    // ISSUE INVESTIGATION UI
    // =====================================================================

    private JPanel buildIssueInvestigationPage() {
        JPanel page = page();
        page.add(sectionTitle("Issue Investigation"));
        page.add(Box.createVerticalStrut(4));
        page.add(mutedLabel("Describe the problem in your own words. NetWatch interprets it, runs only relevant tests, "
                + "compares interfaces, and explains the evidence it actually measured."));
        page.add(Box.createVerticalStrut(16));

        JPanel form = card();
        form.setLayout(new GridBagLayout());
        GridBagConstraints lc = new GridBagConstraints();
        lc.gridx = 0; lc.anchor = GridBagConstraints.NORTHWEST;
        lc.insets = new Insets(7, 8, 7, 14);
        GridBagConstraints fc = new GridBagConstraints();
        fc.gridx = 1; fc.weightx = 1; fc.fill = GridBagConstraints.HORIZONTAL;
        fc.insets = new Insets(7, 0, 7, 8);

        issueCategoryBox = new JComboBox<>(ISSUE_CATEGORIES);
        styleCombo(issueCategoryBox);

        issueDescriptionArea = new JTextArea(3, 40);
        styleArea(issueDescriptionArea);
        issueDescriptionArea.setToolTipText("Example: When I connect the VPN, the intranet site stops loading but normal websites still work.");

        targetField = field("");
        targetField.setToolTipText("Website, hostname or IP address. Example: intranet.example.com or 10.0.0.20");
        targetPortField = field("443");
        targetPortField.setPreferredSize(new Dimension(90, 30));
        workingNetworkField = field("Wi-Fi");
        failingNetworkField = field("VPN");
        expectedArea = new JTextArea(2, 40);
        styleArea(expectedArea);
        actualArea = new JTextArea(2, 40);
        styleArea(actualArea);

        int row = 0;
        addFormRow(form, lc, fc, row++, "Issue category", issueCategoryBox);
        addFormRow(form, lc, fc, row++, "Describe the issue", scrollArea(issueDescriptionArea, 66));
        JPanel targetRow = new JPanel(new BorderLayout(8, 0));
        targetRow.setOpaque(false);
        targetRow.add(targetField, BorderLayout.CENTER);
        JPanel portWrap = new JPanel(new BorderLayout(4, 0));
        portWrap.setOpaque(false);
        JLabel portLabel = mutedLabel("Port");
        portLabel.setBorder(new EmptyBorder(0, 0, 0, 4));
        portWrap.add(portLabel, BorderLayout.WEST);
        portWrap.add(targetPortField, BorderLayout.CENTER);
        targetRow.add(portWrap, BorderLayout.EAST);
        addFormRow(form, lc, fc, row++, "Affected website / server / IP", targetRow);
        addFormRow(form, lc, fc, row++, "Expected behaviour", scrollArea(expectedArea, 54));
        addFormRow(form, lc, fc, row++, "Actual behaviour", scrollArea(actualArea, 54));

        JPanel compare = new JPanel(new GridLayout(1, 2, 12, 0));
        compare.setOpaque(false);
        JPanel workingWrap = new JPanel(new BorderLayout(0, 3));
        workingWrap.setOpaque(false);
        workingWrap.add(mutedLabel("Working network (optional)"), BorderLayout.NORTH);
        workingWrap.add(workingNetworkField, BorderLayout.CENTER);
        JPanel failingWrap = new JPanel(new BorderLayout(0, 3));
        failingWrap.setOpaque(false);
        failingWrap.add(mutedLabel("Failing network (optional)"), BorderLayout.NORTH);
        failingWrap.add(failingNetworkField, BorderLayout.CENTER);
        compare.add(workingWrap);
        compare.add(failingWrap);
        addFormRow(form, lc, fc, row++, "Compare interfaces", compare);

        autoUploadBox = new JCheckBox("Upload the investigation report to the engineer server when finished");
        autoUploadBox.setOpaque(false);
        autoUploadBox.setFont(regularFont);
        autoUploadBox.setForeground(TEXT);
        autoUploadBox.setSelected(true);
        traceBox = new JCheckBox("Include a traceroute sample");
        traceBox.setOpaque(false);
        traceBox.setFont(regularFont);
        traceBox.setForeground(TEXT);
        JPanel options = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        options.setOpaque(false);
        options.add(autoUploadBox);
        addFormRow(form, lc, fc, row++, "Report options", options);

        page.add(form);
        page.add(Box.createVerticalStrut(14));

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 0));
        actions.setOpaque(false);
        actions.setAlignmentX(Component.LEFT_ALIGNMENT);
        startInvestigationButton = primaryButton("START INVESTIGATION");
        startInvestigationButton.setFont(new Font(regularFont.getName(), Font.BOLD, 14));
        startInvestigationButton.addActionListener(e -> startInvestigation());
        cancelInvestigationButton = secondaryButton("Cancel");
        cancelInvestigationButton.setEnabled(false);
        cancelInvestigationButton.addActionListener(e -> cancelInvestigation());
        uploadInvestigationButton = ghostButton("Upload last investigation");
        uploadInvestigationButton.setEnabled(false);
        uploadInvestigationButton.addActionListener(e -> uploadLastInvestigation());
        JButton saveInvestigationButton = ghostButton("Save report");
        saveInvestigationButton.addActionListener(e -> saveLastInvestigation());
        JButton clearResults = ghostButton("Clear results");
        clearResults.addActionListener(e -> {
            if (investigationResultsHost != null) {
                investigationResultsHost.removeAll();
                investigationResultsHost.add(emptyState("Results appear here after an investigation."));
                investigationResultsHost.revalidate();
                investigationResultsHost.repaint();
            }
        });
        actions.add(startInvestigationButton);
        actions.add(cancelInvestigationButton);
        actions.add(uploadInvestigationButton);
        actions.add(saveInvestigationButton);
        actions.add(clearResults);
        page.add(actions);
        page.add(Box.createVerticalStrut(14));

        JPanel progress = card();
        progress.setLayout(new BorderLayout(0, 8));
        progress.add(cardTitle("Investigation progress"), BorderLayout.NORTH);
        investigationStageLabel = mutedLabel("Ready. Nothing has been tested yet.");
        investigationProgress = new JProgressBar(0, 100);
        investigationProgress.setStringPainted(true);
        investigationProgress.setForeground(PURPLE);
        investigationProgress.setBackground(new Color(0xEE, 0xE8, 0xF6));
        investigationProgress.setBorder(new LineBorder(BORDER, 1, true));
        investigationProgress.setPreferredSize(new Dimension(100, 18));
        JPanel progressTop = new JPanel(new BorderLayout(0, 4));
        progressTop.setOpaque(false);
        progressTop.add(investigationStageLabel, BorderLayout.NORTH);
        progressTop.add(investigationProgress, BorderLayout.CENTER);
        progress.add(progressTop, BorderLayout.NORTH);

        investigationProgressModel = new DefaultTableModel(
                new String[] {"Stage", "Status", "Interface", "Result", "Time", "Detail"}, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        investigationProgressTable = new JTable(investigationProgressModel);
        styleTable(investigationProgressTable);
        investigationProgressTable.getColumnModel().getColumn(0).setPreferredWidth(160);
        investigationProgressTable.getColumnModel().getColumn(1).setPreferredWidth(100);
        investigationProgressTable.getColumnModel().getColumn(2).setPreferredWidth(90);
        investigationProgressTable.getColumnModel().getColumn(3).setPreferredWidth(190);
        investigationProgressTable.getColumnModel().getColumn(4).setPreferredWidth(70);
        investigationProgressTable.getColumnModel().getColumn(5).setPreferredWidth(420);
        investigationProgressTable.setDefaultRenderer(Object.class, new StatusRowRenderer());
        JScrollPane progressScroll = new JScrollPane(investigationProgressTable);
        styleScroll(progressScroll);
        progressScroll.setPreferredSize(new Dimension(100, 190));
        progress.add(progressScroll, BorderLayout.CENTER);
        page.add(progress);
        page.add(Box.createVerticalStrut(16));

        investigationResultsHost = new JPanel();
        investigationResultsHost.setLayout(new BoxLayout(investigationResultsHost, BoxLayout.Y_AXIS));
        investigationResultsHost.setOpaque(false);
        investigationResultsHost.setAlignmentX(Component.LEFT_ALIGNMENT);
        investigationResultsHost.add(emptyState("Results appear here after an investigation. "
                + "Missing information is labelled NOT TESTED or INCONCLUSIVE instead of being guessed."));
        page.add(investigationResultsHost);
        page.add(Box.createVerticalGlue());
        return page;
    }

    private JPanel buildInvestigationResultsPage() {
        JPanel page = page();
        page.add(sectionTitle("Investigation Results"));
        page.add(Box.createVerticalStrut(4));
        page.add(mutedLabel("The most recent investigation, including its comparison table and evidence."));
        page.add(Box.createVerticalStrut(16));

        JPanel header = card();
        header.setLayout(new BorderLayout(12, 8));
        investigationResultStatus = new JLabel("No investigation yet");
        investigationResultStatus.setFont(new Font(boldFont.getName(), Font.BOLD, 16));
        investigationResultStatus.setForeground(MUTED);
        header.add(investigationResultStatus, BorderLayout.WEST);
        JButton open = secondaryButton("New investigation");
        open.addActionListener(e -> showPage("Issue Investigation"));
        header.add(open, BorderLayout.EAST);
        page.add(header);
        page.add(Box.createVerticalStrut(14));

        JTextArea preview = new JTextArea("Run an investigation to see its report here.");
        preview.setEditable(false);
        preview.setLineWrap(false);
        preview.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        preview.setBackground(CARD_SOFT);
        preview.setForeground(TEXT);
        preview.setCaretColor(PURPLE);
        preview.setBorder(new EmptyBorder(12, 14, 12, 14));
        JScrollPane sp = new JScrollPane(preview);
        styleScroll(sp);
        sp.setPreferredSize(new Dimension(100, 560));
        JPanel card = card();
        card.setLayout(new BorderLayout(0, 8));
        card.add(cardTitle("Report preview"), BorderLayout.NORTH);
        card.add(sp, BorderLayout.CENTER);
        page.add(card);
        page.add(Box.createVerticalGlue());

        // Keep a handle for updates after a run.
        investigationResultPreview = preview;
        if (lastInvestigation != null) {
            preview.setText(lastInvestigation.toText());
            investigationResultStatus.setText("Last result: " + lastInvestigation.overallStatus);
            investigationResultStatus.setForeground(statusColor(lastInvestigation.overallStatus));
        }
        return page;
    }

    private JPanel buildDevicesPage() {
        JPanel page = page();
        page.add(sectionTitle("Devices"));
        page.add(Box.createVerticalStrut(4));
        page.add(mutedLabel("This device and the network interfaces NetWatch can actually see."));
        page.add(Box.createVerticalStrut(16));

        JPanel identity = card();
        identity.setLayout(new GridLayout(2, 4, 16, 10));
        identity.add(labelledValue("Device", deviceName));
        identity.add(labelledValue("Hostname", localHostname()));
        identity.add(labelledValue("Local IP", detectLocalIp()));
        identity.add(labelledValue("Device ID", deviceId < 0 ? "Not registered" : String.valueOf(deviceId)));
        identity.add(labelledValue("Operating system", System.getProperty("os.name", "Unknown")));
        identity.add(labelledValue("Connection", deviceId < 0 ? "Disconnected" : serverHost + ":" + tcpPort));
        identity.add(labelledValue("Report folder", reportDir.toAbsolutePath().toString()));
        identity.add(labelledValue("Measurement mode", simulateLoss ? "Simulated loss enabled" : "Real measurements"));
        page.add(identity);
        page.add(Box.createVerticalStrut(14));

        JPanel ifaceCard = card();
        ifaceCard.setLayout(new BorderLayout(0, 8));
        JPanel ifaceHead = new JPanel(new BorderLayout());
        ifaceHead.setOpaque(false);
        ifaceHead.add(cardTitle("Network interfaces"), BorderLayout.WEST);
        JButton refresh = ghostButton("Refresh");
        refresh.addActionListener(e -> refreshDeviceInterfaces());
        ifaceHead.add(refresh, BorderLayout.EAST);
        ifaceCard.add(ifaceHead, BorderLayout.NORTH);

        deviceInterfaceModel = new DefaultTableModel(
                new String[] {"Type", "Interface", "IPv4", "Gateway", "DNS servers", "MAC"}, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable table = new JTable(deviceInterfaceModel);
        styleTable(table);
        JScrollPane sp = new JScrollPane(table);
        styleScroll(sp);
        sp.setPreferredSize(new Dimension(100, 280));
        ifaceCard.add(sp, BorderLayout.CENTER);
        page.add(ifaceCard);
        page.add(Box.createVerticalStrut(14));
        JLabel note = mutedLabel("Unavailable means Windows did not report the value. It is not treated as a failure. "
                + "Interface-bound tests require an IPv4 address on the adapter.");
        note.setAlignmentX(Component.LEFT_ALIGNMENT);
        page.add(note);
        page.add(Box.createVerticalGlue());
        refreshDeviceInterfaces();
        return page;
    }

    // ---------------- investigation actions ----------------

    private void startInvestigation() {
        if (investigationRunning) return;
        String issue = issueDescriptionArea == null ? "" : issueDescriptionArea.getText().trim();
        String category = issueCategoryBox == null ? "Auto detect" : String.valueOf(issueCategoryBox.getSelectedItem());
        String target = targetField == null ? "" : targetField.getText().trim();
        int port = parsePort(targetPortField == null ? "" : targetPortField.getText().trim(), 443);
        String working = workingNetworkField == null ? "" : workingNetworkField.getText().trim();
        String failing = failingNetworkField == null ? "" : failingNetworkField.getText().trim();
        String expected = expectedArea == null ? "" : expectedArea.getText().trim();
        String actual = actualArea == null ? "" : actualArea.getText().trim();
        if (!expected.isBlank()) {
            logUi("Expected behaviour recorded: " + expected);
        }
        if (!actual.isBlank()) {
            logUi("Actual behaviour recorded: " + actual);
        }
        investigationRunning = true;
        investigationCancelled = false;
        SwingUtilities.invokeLater(() -> {
            if (startInvestigationButton != null) startInvestigationButton.setEnabled(false);
            if (cancelInvestigationButton != null) cancelInvestigationButton.setEnabled(true);
            if (uploadInvestigationButton != null) uploadInvestigationButton.setEnabled(false);
            if (investigationProgressModel != null) investigationProgressModel.setRowCount(0);
            if (investigationProgress != null) { investigationProgress.setIndeterminate(false); investigationProgress.setValue(0); }
            if (investigationStageLabel != null) investigationStageLabel.setText("Starting investigation...");
            if (investigationResultsHost != null) {
                investigationResultsHost.removeAll();
                investigationResultsHost.add(emptyState("Investigation in progress. Results will appear when the planned stages finish."));
                investigationResultsHost.revalidate();
                investigationResultsHost.repaint();
            }
        });

        runAsync("Investigation", () -> {
            InvestigationReport report = null;
            try {
                logUi("Starting investigation: " + (issue.isBlank() ? "(no description)" : issue));
                report = runInvestigation(issue, category, target, port, working, failing,
                        expected, actual, this::logUi, this::setProgress);
                lastInvestigation = report;
                final InvestigationReport completed = report;
                Path saved = saveInvestigationLocally(completed);
                if (saved != null) logUi("Investigation report saved: " + saved);
                SwingUtilities.invokeLater(() -> renderInvestigationResults(completed));
                boolean autoUpload = autoUploadBox != null && autoUploadBox.isSelected();
                if (autoUpload) {
                    try {
                        if (deviceId < 0) connectToServer();
                        UploadResult upload = uploadInvestigation(completed, this::logUi, this::setProgress);
                        logUi("Investigation upload: " + upload.message);
                        SwingUtilities.invokeLater(() -> {
                            if (upload.ok) setProgress(100, "Investigation uploaded");
                            else setProgress(100, "Saved locally — upload failed");
                        });
                    } catch (Exception uploadError) {
                        logUi("Investigation saved locally; upload failed: " + uploadError.getMessage());
                        SwingUtilities.invokeLater(() -> setProgress(100, "Saved locally — server unavailable"));
                    }
                }
            } finally {
                investigationRunning = false;
                InvestigationReport finalReport = report;
                SwingUtilities.invokeLater(() -> {
                    if (startInvestigationButton != null) startInvestigationButton.setEnabled(true);
                    if (cancelInvestigationButton != null) cancelInvestigationButton.setEnabled(false);
                    if (uploadInvestigationButton != null) uploadInvestigationButton.setEnabled(finalReport != null);
                    if (investigationStageLabel != null && finalReport != null)
                        investigationStageLabel.setText("Finished — " + finalReport.overallStatus
                                + " · " + String.format(Locale.US, "%.0f", finalReport.durationMs / 1000.0) + " s");
                });
            }
        });
    }

    private void cancelInvestigation() {
        if (!investigationRunning) return;
        investigationCancelled = true;
        if (cancelInvestigationButton != null) cancelInvestigationButton.setEnabled(false);
        if (investigationStageLabel != null)
            investigationStageLabel.setText("Cancelling after the current network call finishes...");
        logUi("Investigation cancellation requested");
    }

    private void uploadLastInvestigation() {
        InvestigationReport report = lastInvestigation;
        if (report == null) { showError("No investigation", "Run an investigation first."); return; }
        runAsync("Uploading investigation", () -> {
            try {
                if (deviceId < 0) connectToServer();
                UploadResult result = uploadInvestigation(report, this::logUi, this::setProgress);
                logUi("Investigation upload: " + result.message);
                SwingUtilities.invokeLater(() -> {
                    setProgress(100, result.ok ? "Investigation uploaded" : "Upload failed");
                    if (result.ok) JOptionPane.showMessageDialog(frame, result.message,
                            "Investigation uploaded", JOptionPane.INFORMATION_MESSAGE);
                    else showError("Upload failed", result.message);
                });
            } catch (Exception ex) {
                logUi("Investigation upload failed: " + ex.getMessage());
                SwingUtilities.invokeLater(() -> showError("Upload failed", ex.getMessage()));
            }
        });
    }

    private void saveLastInvestigation() {
        InvestigationReport report = lastInvestigation;
        if (report == null) { showError("No investigation", "Run an investigation first."); return; }
        Path file = saveInvestigationLocally(report);
        if (file != null) {
            logUi("Investigation report saved: " + file);
            JOptionPane.showMessageDialog(frame, "Saved:\n" + file, "Report saved", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void refreshDeviceInterfaces() {
        if (deviceInterfaceModel == null) return;
        deviceInterfaceModel.setRowCount(0);
        for (NetIface n : detectInterfaces()) {
            deviceInterfaceModel.addRow(new Object[] {n.type, n.display, n.ip,
                    n.gateway.isBlank() ? "Not reported" : n.gateway, n.dnsText(),
                    n.mac.isBlank() ? "Not reported" : n.mac});
        }
    }

    private void appendInvestigationStage(IfaceRun run, IfaceStage stage) {
        if (investigationProgressModel == null) return;
        investigationProgressModel.addRow(new Object[] {stage.stage, stage.status, run.label,
                stage.compact(), stage.timeMs < 0 ? "—" : String.format(Locale.US, "%.0f", stage.timeMs),
                stage.detail});
    }

    // ---------------- investigation result rendering ----------------

    private void renderInvestigationResults(InvestigationReport report) {
        if (investigationResultPreview != null) {
            investigationResultPreview.setText(report.toText());
            investigationResultPreview.setCaretPosition(0);
        }
        if (investigationResultStatus != null) {
            investigationResultStatus.setText("Last result: " + report.overallStatus);
            investigationResultStatus.setForeground(statusColor(report.overallStatus));
        }
        if (investigationResultsHost == null) return;
        investigationResultsHost.removeAll();

        JPanel summary = card();
        summary.setLayout(new BorderLayout(16, 8));
        JPanel summaryText = new JPanel();
        summaryText.setOpaque(false);
        summaryText.setLayout(new BoxLayout(summaryText, BoxLayout.Y_AXIS));
        JLabel title = new JLabel("Investigation " + report.id);
        title.setFont(new Font(boldFont.getName(), Font.BOLD, 16));
        title.setForeground(TEXT);
        JTextArea summaryArea = wrappedText(report.summary, 15);
        summaryText.add(title);
        summaryText.add(Box.createVerticalStrut(6));
        summaryText.add(summaryArea);
        summary.add(summaryText, BorderLayout.CENTER);
        summary.add(statusBadge(report.overallStatus), BorderLayout.EAST);
        investigationResultsHost.add(summary);
        investigationResultsHost.add(Box.createVerticalStrut(12));

        investigationResultsHost.add(resultDetailsCard(report));
        investigationResultsHost.add(Box.createVerticalStrut(12));
        investigationResultsHost.add(interfaceCard(report));
        investigationResultsHost.add(Box.createVerticalStrut(12));
        investigationResultsHost.add(comparisonCard(report));
        investigationResultsHost.add(Box.createVerticalStrut(12));
        investigationResultsHost.add(failurePointCard(report));
        investigationResultsHost.add(Box.createVerticalStrut(12));
        investigationResultsHost.add(findingsCard(report));
        investigationResultsHost.add(Box.createVerticalStrut(12));
        investigationResultsHost.add(recommendationsCard(report));
        investigationResultsHost.add(Box.createVerticalStrut(12));
        JLabel note = mutedLabel("Confirmed observations are the PASS/FAIL measurements above. "
                + "Possible causes are rule-engine hypotheses and are not presented as confirmed root causes.");
        note.setAlignmentX(Component.LEFT_ALIGNMENT);
        investigationResultsHost.add(note);
        investigationResultsHost.revalidate();
        investigationResultsHost.repaint();
    }

    private JPanel resultDetailsCard(InvestigationReport report) {
        JPanel card = card();
        card.setLayout(new GridLayout(0, 3, 16, 10));
        card.add(labelledValue("Issue", report.issue.isBlank() ? "(not supplied)" : report.issue));
        card.add(labelledValue("Category", report.category + " · " + report.interpretationConfidence + " confidence"));
        card.add(labelledValue("Destination", report.targetEndpoint()));
        card.add(labelledValue("First confirmed failure", report.firstFailureStage));
        card.add(labelledValue("Duration", String.format(Locale.US, "%.0f s", report.durationMs / 1000.0)));
        card.add(labelledValue("Plan", report.planStages.size() + " stages on " + report.ifaceLabels.size() + " interface(s)"));
        card.add(labelledValue("Interpretation basis", report.interpretationBasis));
        card.add(labelledValue("Working hint", report.workingHint.isBlank() ? "(not supplied)" : report.workingHint));
        card.add(labelledValue("Failing hint", report.failingHint.isBlank() ? "(not supplied)" : report.failingHint));
        return card;
    }

    private JPanel interfaceCard(InvestigationReport report) {
        JPanel card = card();
        card.setLayout(new BorderLayout(0, 8));
        card.add(cardTitle("Interfaces compared"), BorderLayout.NORTH);
        DefaultTableModel model = new DefaultTableModel(
                new String[] {"Type", "Interface", "IPv4", "Gateway", "DNS", "MAC"}, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        for (NetIface n : report.interfaces) {
            model.addRow(new Object[] {n.type, n.display, n.ip,
                    n.gateway.isBlank() ? "Not reported" : n.gateway,
                    n.dnsText(), n.mac.isBlank() ? "Not reported" : n.mac});
        }
        JTable table = new JTable(model);
        styleTable(table);
        JScrollPane sp = new JScrollPane(table);
        styleScroll(sp);
        sp.setPreferredSize(new Dimension(100, Math.min(180, 42 + model.getRowCount() * 39)));
        card.add(sp, BorderLayout.CENTER);
        return card;
    }

    private JPanel comparisonCard(InvestigationReport report) {
        JPanel card = card();
        card.setLayout(new BorderLayout(0, 8));
        card.add(cardTitle("Protocol-stage comparison"), BorderLayout.NORTH);
        DefaultTableModel model = new DefaultTableModel(
                new String[] {"Stage", "Wi-Fi", "VPN"}, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        model.setColumnCount(0);
        model.addColumn("Stage");
        for (String label : report.ifaceLabels) model.addColumn(label);
        for (String stage : report.planStages) {
            Object[] row = new Object[1 + report.ifaceLabels.size()];
            row[0] = stage;
            for (int i = 0; i < report.ifaceLabels.size(); i++) {
                IfaceStage st = null;
                for (IfaceRun run : report.runs) if (run.label.equals(report.ifaceLabels.get(i))) st = run.get(stage);
                row[i + 1] = st == null ? "NOT TESTED"
                        : st.status + (st.timeMs >= 0 ? String.format(Locale.US, "  %.0f ms", st.timeMs) : "");
            }
            model.addRow(row);
        }
        JTable table = new JTable(model);
        styleTable(table);
        table.setDefaultRenderer(Object.class, new InvestigationCellRenderer());
        JScrollPane sp = new JScrollPane(table);
        styleScroll(sp);
        sp.setPreferredSize(new Dimension(100, Math.min(330, 50 + model.getRowCount() * 39)));
        card.add(sp, BorderLayout.CENTER);
        JLabel legend = mutedLabel("PASS = measured success · FAIL = measured failure · WARNING = passed with an anomaly · "
                + "NOT TESTED = not applicable or missing input · INCONCLUSIVE = could not be proven");
        card.add(legend, BorderLayout.SOUTH);
        return card;
    }

    private JPanel failurePointCard(InvestigationReport report) {
        JPanel card = card();
        card.setLayout(new BorderLayout(0, 10));
        card.add(cardTitle("Failure point"), BorderLayout.NORTH);
        JPanel list = new JPanel();
        list.setOpaque(false);
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));
        for (String stage : report.planStages) {
            String worst = worstStatus(report, stage);
            JPanel row = new JPanel(new BorderLayout(10, 0));
            row.setOpaque(false);
            row.setAlignmentX(Component.LEFT_ALIGNMENT);
            JLabel dot = new JLabel("\u25CF");
            dot.setFont(new Font("SansSerif", Font.BOLD, 18));
            dot.setForeground(statusColor(worst));
            dot.setPreferredSize(new Dimension(22, 22));
            JLabel name = new JLabel(stage);
            name.setFont(boldFont);
            name.setForeground(TEXT);
            JLabel detail = mutedLabel(statusesFor(report, stage));
            JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
            left.setOpaque(false);
            left.add(dot);
            left.add(name);
            row.add(left, BorderLayout.WEST);
            row.add(detail, BorderLayout.CENTER);
            list.add(row);
            list.add(Box.createVerticalStrut(7));
        }
        card.add(list, BorderLayout.CENTER);
        return card;
    }

    private JPanel findingsCard(InvestigationReport report) {
        JPanel card = card();
        card.setLayout(new BorderLayout(0, 8));
        card.add(cardTitle("Confirmed observations and possible causes"), BorderLayout.NORTH);
        JPanel list = new JPanel();
        list.setOpaque(false);
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));
        if (report.findings.isEmpty()) {
            list.add(mutedLabel("No finding was produced."));
        }
        for (InvestigationFinding f : report.findings) {
            JPanel item = new JPanel(new BorderLayout(10, 3));
            item.setOpaque(true);
            item.setBackground(statusTint(statusColor(f.severity)));
            item.setBorder(new CompoundBorder(new MatteBorder(0, 4, 0, 0, statusColor(f.severity)),
                    new EmptyBorder(10, 12, 10, 12)));
            item.setAlignmentX(Component.LEFT_ALIGNMENT);
            JPanel head = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
            head.setOpaque(false);
            JLabel title = new JLabel(f.title);
            title.setFont(boldFont);
            title.setForeground(TEXT);
            head.add(title);
            head.add(severityBadge(f.severity));
            JLabel conf = mutedLabel(f.confidence + " confidence · " + f.basis);
            JPanel text = new JPanel();
            text.setOpaque(false);
            text.setLayout(new BoxLayout(text, BoxLayout.Y_AXIS));
            text.add(wrappedText("Evidence: " + f.evidence, 20));
            text.add(wrappedText("Possible cause (not confirmed): " + f.causes, 20));
            text.add(wrappedText("Next step: " + f.recommendation, 20));
            text.add(wrappedText("Affected: " + f.affected, 20));
            item.add(head, BorderLayout.NORTH);
            item.add(text, BorderLayout.CENTER);
            item.add(conf, BorderLayout.SOUTH);
            list.add(item);
            list.add(Box.createVerticalStrut(8));
        }
        card.add(list, BorderLayout.CENTER);
        return card;
    }

    private JPanel recommendationsCard(InvestigationReport report) {
        JPanel card = card();
        card.setLayout(new BorderLayout(0, 8));
        card.add(cardTitle("Recommended next steps"), BorderLayout.NORTH);
        JPanel list = new JPanel();
        list.setOpaque(false);
        list.setLayout(new BoxLayout(list, BoxLayout.Y_AXIS));
        int index = 1;
        for (String r : report.recommendations) {
            JLabel line = new JLabel(index++ + ".  " + r);
            line.setFont(regularFont);
            line.setForeground(TEXT);
            line.setAlignmentX(Component.LEFT_ALIGNMENT);
            list.add(line);
            list.add(Box.createVerticalStrut(5));
        }
        card.add(list, BorderLayout.CENTER);
        return card;
    }

    // ---------------- investigation UI helpers ----------------

    private static Color statusColor(String status) {
        if (status == null) return MUTED;
        return switch (status.toUpperCase(Locale.US)) {
            case "PASS", "HEALTHY", "OK" -> GREEN;
            case "FAIL", "CRITICAL", "HIGH" -> RED;
            case "WARNING", "MEDIUM" -> AMBER;
            case "INCONCLUSIVE", "UNVERIFIED" -> PURPLE;
            case "INFO", "LOW" -> MUTED;
            default -> MUTED;
        };
    }

    private static Color statusTint(Color color) {
        return new Color((color.getRed() + 255 * 4) / 5, (color.getGreen() + 255 * 4) / 5,
                (color.getBlue() + 255 * 4) / 5);
    }

    private static JLabel statusBadge(String status) {
        JLabel badge = new JLabel(status, SwingConstants.CENTER);
        badge.setFont(new Font(boldFont.getName(), Font.BOLD, 13));
        badge.setForeground(statusColor(status));
        badge.setBackground(statusTint(statusColor(status)));
        badge.setOpaque(true);
        badge.setBorder(new CompoundBorder(new LineBorder(statusColor(status), 1, true),
                new EmptyBorder(6, 12, 6, 12)));
        return badge;
    }

    private static JLabel severityBadge(String severity) {
        JLabel badge = new JLabel(severity);
        badge.setFont(new Font(boldFont.getName(), Font.BOLD, 11));
        badge.setForeground(statusColor(severity));
        badge.setBackground(Color.WHITE);
        badge.setOpaque(true);
        badge.setBorder(new CompoundBorder(new LineBorder(statusColor(severity), 1, true),
                new EmptyBorder(2, 7, 2, 7)));
        return badge;
    }

    private static JPanel labelledValue(String label, String value) {
        JPanel panel = new JPanel();
        panel.setOpaque(false);
        panel.setLayout(new BoxLayout(panel, BoxLayout.Y_AXIS));
        JLabel l = new JLabel(label.toUpperCase(Locale.US));
        l.setFont(new Font(smallFont.getName(), Font.BOLD, 10));
        l.setForeground(MUTED);
        JLabel v = new JLabel(value);
        v.setFont(regularFont);
        v.setForeground(TEXT);
        v.setToolTipText(value);
        panel.add(l);
        panel.add(Box.createVerticalStrut(3));
        panel.add(v);
        return panel;
    }

    private static JPanel emptyState(String text) {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setOpaque(true);
        panel.setBackground(CARD_SOFT);
        panel.setBorder(new CompoundBorder(new LineBorder(BORDER, 1, true), new EmptyBorder(18, 18, 18, 18)));
        panel.setAlignmentX(Component.LEFT_ALIGNMENT);
        JLabel label = new JLabel(text);
        label.setFont(regularFont);
        label.setForeground(MUTED);
        panel.add(label, BorderLayout.CENTER);
        panel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 74));
        return panel;
    }

    private static JTextArea wrappedText(String text, int rows) {
        JTextArea area = new JTextArea(text);
        area.setEditable(false);
        area.setOpaque(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFont(regularFont);
        area.setForeground(TEXT);
        area.setBorder(null);
        area.setRows(rows);
        area.setMaximumSize(new Dimension(Integer.MAX_VALUE, rows * 20));
        return area;
    }

    private static JTextArea styleArea(JTextArea area) {
        area.setFont(regularFont);
        area.setForeground(TEXT);
        area.setBackground(Color.WHITE);
        area.setCaretColor(PURPLE);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setBorder(new EmptyBorder(6, 8, 6, 8));
        return area;
    }

    private static JScrollPane scrollArea(JTextArea area, int height) {
        JScrollPane sp = new JScrollPane(area);
        sp.setBorder(new LineBorder(BORDER, 1, true));
        sp.setPreferredSize(new Dimension(100, height));
        return sp;
    }

    private static void styleCombo(JComboBox<String> box) {
        box.setFont(regularFont);
        box.setForeground(TEXT);
        box.setBackground(Color.WHITE);
        box.setBorder(new LineBorder(BORDER, 1, true));
    }

    private static String worstStatus(InvestigationReport report, String stage) {
        int rank = -1;
        String worst = "NOT TESTED";
        for (IfaceRun run : report.runs) {
            IfaceStage st = run.get(stage);
            if (st == null) continue;
            int r = switch (st.status) {
                case "FAIL" -> 5;
                case "WARNING" -> 4;
                case "INCONCLUSIVE" -> 3;
                case "NOT TESTED" -> 2;
                case "PASS" -> 1;
                default -> 0;
            };
            if (r > rank) { rank = r; worst = st.status; }
        }
        return worst;
    }

    private static String statusesFor(InvestigationReport report, String stage) {
        List<String> parts = new ArrayList<>();
        for (IfaceRun run : report.runs) {
            IfaceStage st = run.get(stage);
            if (st != null) parts.add(run.label + ": " + st.status);
        }
        return parts.isEmpty() ? "No interface result" : String.join("   ·   ", parts);
    }

    private static class InvestigationCellRenderer extends DefaultTableCellRenderer {
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                       boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            String text = value == null ? "" : String.valueOf(value);
            if (column > 0) {
                String token = text.split("\\s+")[0];
                c.setForeground(statusColor(token));
                if (!isSelected) c.setBackground(statusTint(statusColor(token)));
            } else {
                c.setForeground(TEXT);
                if (!isSelected) c.setBackground(Color.WHITE);
            }
            if (c instanceof JComponent jc) jc.setBorder(new EmptyBorder(4, 8, 4, 8));
            return c;
        }
    }

    // ---------------- UI HELPERS ----------------

    private static JPanel page() {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setOpaque(false);
        p.setBorder(new EmptyBorder(24, 28, 28, 28));
        return p;
    }

    private static JPanel card() {
        JPanel p = new JPanel();
        p.setOpaque(true);
        p.setBackground(CARD);
        p.setBorder(new CompoundBorder(new LineBorder(BORDER, 1, true), new EmptyBorder(16, 18, 16, 18)));
        p.setAlignmentX(Component.LEFT_ALIGNMENT);
        p.setMaximumSize(new Dimension(Integer.MAX_VALUE, Integer.MAX_VALUE));
        return p;
    }

    private static JPanel metricCard(String title, String value, Color accent) {
        JPanel c = card();
        c.setLayout(new BorderLayout(6, 6));
        JLabel t = new JLabel(title); t.setFont(smallFont); t.setForeground(MUTED);
        JLabel v = new JLabel(value); v.setFont(new Font(regularFont.getName(), Font.BOLD, 22)); v.setForeground(TEXT);
        JPanel bar = new JPanel(); bar.setBackground(accent); bar.setPreferredSize(new Dimension(40, 4));
        c.add(t, BorderLayout.NORTH); c.add(v, BorderLayout.CENTER); c.add(bar, BorderLayout.SOUTH);
        return c;
    }

    private static JLabel sectionTitle(String text) {
        JLabel l = new JLabel(text); l.setFont(titleFont); l.setForeground(TEXT); l.setAlignmentX(Component.LEFT_ALIGNMENT); return l;
    }
    private static JLabel cardTitle(String text) {
        JLabel l = new JLabel(text); l.setFont(boldFont); l.setForeground(TEXT); return l;
    }
    private static JLabel mutedLabel(String text) {
        JLabel l = new JLabel(text); l.setFont(smallFont); l.setForeground(MUTED); l.setAlignmentX(Component.LEFT_ALIGNMENT); return l;
    }

    private static JTextField field(String value) {
        JTextField f = new JTextField(value);
        f.setFont(regularFont); f.setForeground(TEXT); f.setBackground(Color.WHITE);
        f.setBorder(new CompoundBorder(new LineBorder(BORDER,1,true), new EmptyBorder(8,10,8,10)));
        f.setMaximumSize(new Dimension(Integer.MAX_VALUE, 36));
        return f;
    }

    private static JButton primaryButton(String text) { return styledButton(text, PURPLE, Color.WHITE, PURPLE); }
    private static JButton secondaryButton(String text) { return styledButton(text, new Color(0xF0,0xEA,0xF8), PURPLE, BORDER); }
    private static JButton ghostButton(String text) { return styledButton(text, Color.WHITE, TEXT, BORDER); }

    private static JButton styledButton(String text, Color bg, Color fg, Color border) {
        JButton b = new JButton(text);
        b.setFont(new Font(regularFont.getName(), Font.BOLD, 12));
        b.setBackground(bg); b.setForeground(fg);
        b.setFocusPainted(false);
        b.setBorder(new CompoundBorder(new LineBorder(border,1,true), new EmptyBorder(9,16,9,16)));
        b.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        return b;
    }

    private static void styleTable(JTable table) {
        table.setFont(regularFont);
        table.setRowHeight(28);
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        table.setFillsViewportHeight(true);
        table.setSelectionBackground(new Color(0xEE, 0xE8, 0xF8));
        table.setSelectionForeground(TEXT);
        table.getTableHeader().setFont(new Font(regularFont.getName(), Font.BOLD, 12));
        table.getTableHeader().setBackground(new Color(0xF6, 0xF2, 0xFA));
        table.getTableHeader().setForeground(MUTED);
        table.getTableHeader().setBorder(new MatteBorder(0,0,1,0,BORDER));
    }

    private static void styleScroll(JScrollPane sp) {
        sp.setBorder(new LineBorder(BORDER, 1, true));
        sp.getViewport().setBackground(Color.WHITE);
    }

    private static class StatusRowRenderer extends DefaultTableCellRenderer {
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected, boolean hasFocus, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, isSelected, hasFocus, row, column);
            if (!isSelected) {
                String status = String.valueOf(table.getValueAt(row, 1));
                Color bg = "FAIL".equals(status) ? new Color(0xFB, 0xF1, 0xF3)
                        : "WARNING".equals(status) ? new Color(0xFC, 0xF8, 0xEE)
                        : "PASS".equals(status) ? new Color(0xF3, 0xFA, 0xF7)
                        : "INCONCLUSIVE".equals(status) || "NOT TESTED".equals(status)
                        ? new Color(0xF7, 0xF3, 0xFC) : Color.WHITE;
                c.setBackground(bg);
                c.setForeground(column == 1 ? statusColor(status) : TEXT);
            }
            if (c instanceof JComponent jc) jc.setBorder(new EmptyBorder(4,8,4,8));
            return c;
        }
    }

    private void initFonts() {
        String family = "Segoe UI";
        regularFont = new Font(family, Font.PLAIN, 13);
        boldFont = new Font(family, Font.BOLD, 13);
        titleFont = new Font(family, Font.BOLD, 22);
        smallFont = new Font(family, Font.PLAIN, 12);
    }

    private void installLookAndFeel() {
        try {
            for (UIManager.LookAndFeelInfo info : UIManager.getInstalledLookAndFeels()) {
                if ("Nimbus".equals(info.getName())) { UIManager.setLookAndFeel(info.getClassName()); break; }
            }
        } catch (Exception ignored) { }
        UIManager.put("control", BG);
        UIManager.put("text", TEXT);
        UIManager.put("nimbusBase", new Color(0xD8, 0xCC, 0xEA));
        UIManager.put("nimbusSelectionBackground", PURPLE);
    }

    // ---------------- UTILITIES ----------------

    private String activeHost() { return hostField != null && !hostField.getText().trim().isBlank() ? hostField.getText().trim() : serverHost; }
    private int activeTcp() { return hostField != null ? parsePort(tcpPortField.getText().trim(), tcpPort) : tcpPort; }
    private int activeUdp() { return hostField != null ? parsePort(udpPortField.getText().trim(), udpPort) : udpPort; }

    private void logUi(String message) {
        String line = LocalTime.now().format(CLOCK) + "  " + message;
        System.out.println("[Client] " + message);
        SwingUtilities.invokeLater(() -> {
            if (logArea != null) {
                logArea.append(line + "\n");
                logArea.setCaretPosition(logArea.getDocument().getLength());
            }
        });
    }

    private void logUiVerbose(String message) {
        // keep console verbose details, avoid flooding UI
        System.out.println("[Client] " + message);
    }

    private static void logConsole(String message) {
        System.out.println("[" + LocalTime.now().format(CLOCK) + "] " + message);
    }

    private void showError(String title, String message) {
        SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(frame, message, title, JOptionPane.ERROR_MESSAGE));
    }

    private static String safe(String value) {
        if (value == null) return "unknown";
        String cleaned = value.replace("|", "/").replace("\r", " ").replace("\n", " ").trim();
        return cleaned.length() > MAX_FIELD_LENGTH ? cleaned.substring(0, MAX_FIELD_LENGTH) : cleaned;
    }

    private static String pipe(String value) {
        if (value == null) return "";
        return value.replace("|", "/").replace("\r", " ").replace("\n", " ").trim();
    }

    private static void closeQuietly(Closeable c) { try { if (c != null) c.close(); } catch (Exception ignored) { } }
    private static void closeQuietly(DatagramSocket s) { try { if (s != null) s.close(); } catch (Exception ignored) { } }

    private static void sleepQuiet(long ms) { try { Thread.sleep(ms); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); } }

    private static double elapsedMs(long startNanos) { return (System.nanoTime() - startNanos) / 1_000_000.0; }

    private static String makeReportId() {
        return "RPT-" + LocalDateTime.now().format(FILE_TIME) + "-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase(Locale.US);
    }

    private static String localHostname() {
        try { return InetAddress.getLocalHost().getHostName(); }
        catch (Exception e) { return "unknown-host"; }
    }

    private static String localMac() {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces.hasMoreElements()) {
                NetworkInterface ni = ifaces.nextElement();
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual()) continue;
                byte[] mac = ni.getHardwareAddress();
                if (mac == null || mac.length == 0) continue;
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < mac.length; i++) {
                    if (i > 0) sb.append('-');
                    sb.append(String.format("%02X", mac[i]));
                }
                return sb.toString();
            }
        } catch (Exception ignored) { }
        return "unknown";
    }

    private static String detectLocalIp() {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces.hasMoreElements()) {
                NetworkInterface ni = ifaces.nextElement();
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual()) continue;
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) return a.getHostAddress();
                }
            }
            return InetAddress.getLocalHost().getHostAddress();
        } catch (Exception e) { return "Unavailable"; }
    }

    private static String detectInterfaceName() {
        try {
            Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
            while (ifaces.hasMoreElements()) {
                NetworkInterface ni = ifaces.nextElement();
                if (!ni.isUp() || ni.isLoopback() || ni.isVirtual()) continue;
                Enumeration<InetAddress> addrs = ni.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    InetAddress a = addrs.nextElement();
                    if (a instanceof Inet4Address && !a.isLoopbackAddress()) return ni.getDisplayName();
                }
            }
        } catch (Exception ignored) { }
        return "unknown";
    }

    private static String deriveSubnet(String ip) {
        if (ip == null || !ip.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) return "";
        int last = ip.lastIndexOf('.');
        return ip.substring(0, last) + ".0/24 (assumed)";
    }

    private static String detectDefaultGateway() {
        // Windows: parse `route print -4` for 0.0.0.0 line
        String out = runCommand("cmd", "/c", "route print -4");
        if (!out.isBlank()) {
            for (String line : out.split("\\R")) {
                String t = line.trim();
                if (t.startsWith("0.0.0.0")) {
                    String[] parts = t.split("\\s+");
                    if (parts.length >= 3 && parts[0].equals("0.0.0.0") && parts[1].equals("0.0.0.0")) {
                        String gw = parts[2];
                        if (gw.matches("\\d+\\.\\d+\\.\\d+\\.\\d+") && !gw.equals("0.0.0.0")) return gw;
                    }
                }
            }
        }
        // Linux fallback
        String out2 = runCommand("sh", "-c", "ip route | awk '/default/ {print $3; exit}'");
        String gw = firstLine(out2).trim();
        if (gw.matches("\\d+\\.\\d+\\.\\d+\\.\\d+")) return gw;
        return "";
    }

    private static String runCommand(String... command) {
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(true);
            Process p = pb.start();
            if (!p.waitFor(6, TimeUnit.SECONDS)) { p.destroyForcibly(); return ""; }
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
                StringBuilder sb = new StringBuilder(); String line;
                while ((line = r.readLine()) != null) { sb.append(line).append('\n'); if (sb.length() > 8000) break; }
                return sb.toString();
            }
        } catch (Exception e) { return ""; }
    }

    private static String firstLine(String text) {
        if (text == null) return "";
        int i = text.indexOf('\n');
        return (i < 0 ? text : text.substring(0, i)).trim();
    }

    private static String FirstNonNull(String s) { return s == null ? "" : s; }

    private static String rootMessage(Throwable t) {
        Throwable r = t; while (r.getCause() != null && r.getCause() != r) r = r.getCause();
        String m = r.getMessage(); return (m == null || m.isBlank()) ? r.getClass().getSimpleName() : m;
    }

    private static int parsePort(String v, int fallback) {
        try { int p = Integer.parseInt(v.trim()); return (p >= 1 && p <= 65535) ? p : fallback; }
        catch (Exception e) { return fallback; }
    }

    private static String arg(String[] args, String key, String def) {
        String prefix = "--" + key + "=";
        for (String a : args) if (a != null && a.startsWith(prefix)) return a.substring(prefix.length());
        return def;
    }
    private static boolean hasFlag(String[] args, String flag) {
        for (String a : args) if (flag.equalsIgnoreCase(a)) return true; return false;
    }
    private static String env(String key, String def) {
        String v = System.getenv(key); return (v == null || v.isBlank()) ? def : v.trim();
    }
    private static String defaultDeviceName() {
        String host = localHostname();
        String user = System.getProperty("user.name", "user");
        return (user + "-" + host).replaceAll("[^A-Za-z0-9._-]", "-");
    }
    private static String safeFilePart(String s) {
        String c = s == null ? "report" : s.replaceAll("[^A-Za-z0-9._-]", "_");
        return c.isBlank() ? "report" : c;
    }
}

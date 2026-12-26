package com.rhsa.manager.report;

import com.rhsa.manager.alerts.Alert;
import com.rhsa.manager.alerts.AlertRepository;
import com.rhsa.manager.alerts.AlertType;
import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.manual.ManualService;
import com.rhsa.manager.proof.ProofRecord;
import com.rhsa.manager.proof.ProofRepository;
import com.rhsa.manager.proof.ProofService;
import com.rhsa.manager.repo.FindingRepository;
import com.rhsa.manager.repo.HostRepository;
import com.rhsa.manager.repo.ManualTaskRepository;
import jakarta.mail.internet.MimeMessage;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.streaming.SXSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.io.OutputStream;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

/** Builds the report-back files (CSV + Excel) and emails them. */
@Service
public class ReportService {
    private static final Logger log = LoggerFactory.getLogger(ReportService.class);
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd-HHmm");
    private static final DateTimeFormatter DT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    static {
        // Servers usually have no fonts installed; without this POI cannot write an Excel file on them.
        System.setProperty("org.apache.poi.ss.ignoreMissingFontSystem", "true");
    }

    static final String[] COLUMNS = {"unique_id", "IP", "Hostname", "Trigram", "Env", "Application", "OS", "Patch Group", "Area", "QID", "Title", "Severity", "Advisory", "CVEs",
            "Status", "Next Step", "Why", "How Checked", "Times Came Back", "In Latest File", "File Type", "Last Detected By Qualys", "dnf/yum", "Does Not Look Right", "First Seen", "Due Date", "Overdue",
            "Fixed At", "Verified At", "Last Checked", "VM Build", "Reboot Required", "Host Access", "Manual Reason", "Owner", "Action Plan", "Ticket",
            "Target Date", "Status Note", "Proof Hash", "Evidence"};
    private static final Set<String> WIDE = Set.of("Title", "Next Step", "Why", "Action Plan", "Evidence", "Details", "What", "Does Not Look Right");
    static final String[] PROOF_COLUMNS = {"IP", "Hostname", "Advisory", "Severity", "Time (UTC)", "Kind", "Result", "Method", "Server",
            "VM Build", "Proof", "Previous Hash", "Hash"};
    private static final int XLSX_ROWS = 1_000_000;

    private final AlertRepository alerts;
    private final FindingRepository findings;
    private final HostRepository hosts;
    private final ManualTaskRepository manualTasks;
    private final ProofRepository proofs;
    private final AppProperties props;
    private final ObjectProvider<JavaMailSender> mail;
    private final String mailHost;

    public ReportService(FindingRepository findings, HostRepository hosts, ManualTaskRepository manualTasks, ProofRepository proofs,
                         AppProperties props, ObjectProvider<JavaMailSender> mail, AlertRepository alerts,
                         @Value("${spring.mail.host:}") String mailHost) {
        this.alerts = alerts;
        this.findings = findings;
        this.hosts = hosts;
        this.manualTasks = manualTasks;
        this.proofs = proofs;
        this.props = props;
        this.mail = mail;
        this.mailHost = mailHost;
    }

    public record Generated(Path csv, Path xlsx, String summary, boolean emailed, String emailError) {}

    @Transactional(readOnly = true)
    public Generated generate() throws IOException {
        Instant now = Instant.now();
        String stamp = LocalDateTime.now().format(STAMP);
        Path dir = Path.of(props.getReportDir());
        Files.createDirectories(dir);
        Path csv = dir.resolve("vulnerability-report-" + stamp + ".csv");
        Path xlsx = dir.resolve("vulnerability-report-" + stamp + ".xlsx");
        Path pack = dir.resolve("vulnerability-report-" + stamp + "-with-proof.zip");

        List<Finding> all = findings.findAllForReport();
        Map<String, Long> summary = summarize(all, now);
        Map<String, Object> sheet = new LinkedHashMap<>(summary);
        Built b = build(all, sheet, "Vulnerability report " + LocalDateTime.now().format(DT), now);
        Files.write(csv, b.csv());
        Files.write(xlsx, b.xlsx());
        Files.write(pack, zip("vulnerability-report-" + stamp, b));

        String text = summary.entrySet().stream().map(e -> e.getKey() + ": " + e.getValue())
                .collect(Collectors.joining("\n"));
        boolean emailed = false;
        String emailError = null;
        if (!props.getReport().getEmailTo().isBlank()) {
            try {
                emailed = email(csv, xlsx, text, stamp);
                if (!emailed) emailError = "spring.mail.host (RHSA_SMTP_HOST) is not set";
            } catch (Exception e) {
                emailError = e.toString();
                log.error("Report email failed", e);
            }
        }
        log.info("Report written: {} ({} findings)", xlsx, all.size());
        return new Generated(csv, xlsx, text, emailed, emailError);
    }

    /** Report for one imported file: the findings that file contained, with their status today. format: xlsx, csv, html or zip. */
    @Transactional(readOnly = true)
    public byte[] fileReport(ImportBatch batch, List<Finding> inFile, Map<String, Long> statusCounts, String format, String baseName)
            throws IOException {
        Instant now = Instant.now();
        if (format.equals("csv")) return csv(COLUMNS, rows(inFile, now));
        Map<String, Object> sheet = new LinkedHashMap<>();
        sheet.put("File", batch.fileName);
        sheet.put("Imported", fmt(batch.importedAt));
        sheet.put("Servers", inFile.stream().map(f -> f.host.id).distinct().count());
        sheet.put("Findings in file", (long) inFile.size());
        long fixed = statusCounts.getOrDefault("PATCHED_VERIFIED", 0L) + statusCounts.getOrDefault("FALSE_POSITIVE", 0L);
        sheet.put("Fixed (verified on server)", statusCounts.getOrDefault("PATCHED_VERIFIED", 0L));
        sheet.put("Fixed or false positive %", inFile.isEmpty() ? "-" : Math.round(fixed * 1000.0 / inFile.size()) / 10.0 + "%");
        statusCounts.forEach((k, v) -> sheet.put("Status " + k, v));
        sheet.put("Overdue (SLA)", inFile.stream().filter(f -> isOverdue(f, now)).count());
        sheet.put("Came back after a fix", inFile.stream().filter(ReportService::cameBack).count());
        Built b = build(inFile, sheet, "Status of " + batch.fileName + " as of " + LocalDateTime.now().format(DT), now);
        return switch (format) {
            case "html" -> b.html();
            case "zip" -> zip(baseName, b);
            default -> b.xlsx();
        };
    }

    private record Built(byte[] csv, byte[] xlsx, byte[] html, byte[] proof) {}

    private Built build(List<Finding> list, Map<String, Object> summary, String heading, Instant now) throws IOException {
        List<String[]> rows = rows(list, now);
        List<String[]> proof = proofRows(list);
        summary.put("Proof records", (long) proof.size());
        summary.put("Findings whose proof history was altered", (long) altered.get().size());
        List<String[]> advisories = advisoryRows(list), wrong = alertRows(list);
        byte[] html = HtmlReport.render(heading, summary, areaCounts(list), advisories, wrong, list, this, now);
        return new Built(csv(COLUMNS, rows), excel(rows, list, proof, advisories, wrong, summary, heading), html, csv(PROOF_COLUMNS, proof));
    }

    /** Findings (ip + advisory) whose proof chain failed the check in the report being built on this thread. */
    private final ThreadLocal<List<String>> altered = ThreadLocal.withInitial(ArrayList::new);

    private List<String[]> proofRows(List<Finding> list) {
        altered.get().clear();
        Map<Long, Finding> byId = new LinkedHashMap<>();
        list.forEach(f -> byId.put(f.id, f));
        List<String[]> out = new ArrayList<>();
        List<Long> ids = new ArrayList<>(byId.keySet());
        for (int i = 0; i < ids.size(); i += 500) {
            Map<Long, List<ProofRecord>> chains = proofs.findByFindingIdInOrderByFindingIdAscIdAsc(ids.subList(i, Math.min(ids.size(), i + 500)))
                    .stream().collect(Collectors.groupingBy(p -> p.findingId, LinkedHashMap::new, Collectors.toList()));
            chains.forEach((id, chain) -> {
                Finding f = byId.get(id);
                if (!ProofService.intact(chain)) altered.get().add(f.host.ip + " " + f.advisory.rhsaId);
                for (ProofRecord p : chain) {
                    out.add(new String[]{f.host.ip, nz(f.host.hostname), f.advisory.rhsaId, nz(f.severity), p.at.toString(), p.kind, p.verdict,
                            nz(p.method), nz(p.server), nz(p.buildId), nz(p.content), nz(p.prevHash), p.hash});
                }
            });
        }
        return out;
    }

    static boolean cameBack(Finding f) { return f.timesReturned != null && !f.status.isClosed() && f.status != FindingStatus.PATCHED_PENDING_REBOOT; }

    public static final String[] ALERT_COLUMNS = {"Level", "What", "IP", "Hostname", "Trigram", "Env", "Advisory", "Title", "Details", "Since", "Last Seen", "Seen By", "Note"};

    private List<String[]> alertRows(List<Finding> list) {
        Set<Long> hostIds = list.stream().map(f -> f.host.id).collect(Collectors.toSet()), ids = list.stream().map(f -> f.id).collect(Collectors.toSet());
        List<String> order = List.of("HIGH", "WARN", "INFO");
        return alerts.findByStatusIn(List.of("OPEN", "ACKNOWLEDGED")).stream()
                .filter(a -> hostIds.contains(a.host.id) && (a.finding == null || ids.contains(a.finding.id)))
                .sorted(Comparator.comparingInt((Alert a) -> order.indexOf(a.level)).thenComparing(a -> a.type).thenComparing(a -> a.host.ip))
                .map(a -> new String[]{a.level, AlertType.valueOf(a.type).title, a.host.ip, nz(a.host.hostname), nz(a.host.trigram), nz(a.host.env),
                        a.finding == null ? "" : a.finding.advisory.rhsaId, a.finding == null ? "" : nz(a.finding.title), nz(a.detail), fmt(a.firstAt), fmt(a.lastAt),
                        nz(a.acknowledgedBy), nz(a.note)}).toList();
    }

    /** What is still to be patched, one line per advisory, most affected first. */
    public List<String[]> advisoryRows(List<Finding> list) {
        Map<String, List<Finding>> g = new TreeMap<>();
        for (Finding f : list) {
            if (f.status == FindingStatus.OPEN || f.status == FindingStatus.PATCH_FAILED) g.computeIfAbsent(f.advisory.rhsaId, k -> new ArrayList<>()).add(f);
        }
        List<String[]> out = new ArrayList<>();
        g.forEach((id, l) -> {
            Finding f = l.get(0);
            String needs = l.stream().map(x -> neededVersions(x.evidence)).filter(x -> !x.isEmpty()).findFirst().orElse("see Qualys solution");
            out.add(new String[]{id, f.cat().name(), nz(f.severity), nz(f.title), needs,
                    String.valueOf(l.stream().map(x -> x.host.id).distinct().count()),
                    String.valueOf(l.stream().filter(ReportService::cameBack).count()),
                    String.valueOf(l.stream().filter(x -> "NOT_OFFERED".equals(x.repoState)).count()),
                    l.stream().map(x -> x.host.trigram).filter(Objects::nonNull).distinct().sorted().collect(Collectors.joining(", ")),
                    l.stream().map(x -> x.host.env).filter(Objects::nonNull).distinct().sorted().collect(Collectors.joining(", "))});
        });
        out.sort(Comparator.comparingInt((String[] x) -> -Integer.parseInt(x[5])).thenComparing(x -> x[2], Comparator.reverseOrder()));
        return out;
    }

    public static final String[] ADVISORY_COLUMNS = {"Advisory", "Area", "Severity", "Title", "Needed Version", "Servers Affected",
            "Came Back After A Fix", "Repository Has No Update", "Trigrams", "Envs"};

    private static final java.util.regex.Pattern NEEDS_RPM = java.util.regex.Pattern.compile("(?m)^TOO OLD (\\S+)-\\S+-\\S+  needs (\\S+)");
    private static final java.util.regex.Pattern NEEDS_APP = java.util.regex.Pattern.compile("(?m)^Needs (.+?) or newer");

    static String neededVersions(String evidence) {
        if (evidence == null) return "";
        Set<String> s = new TreeSet<>();
        var m = NEEDS_RPM.matcher(evidence);
        while (m.find()) s.add(m.group(1) + " " + m.group(2));
        m = NEEDS_APP.matcher(evidence);
        while (m.find()) s.add(m.group(1));
        return String.join("; ", s);
    }

    /** area -> {fixed, open, other} */
    static Map<String, long[]> areaCounts(List<Finding> list) {
        Map<String, long[]> m = new TreeMap<>();
        for (Finding f : list) {
            long[] c = m.computeIfAbsent(f.cat().name(), k -> new long[3]);
            c[f.status.isClosed() ? 0 : f.status == FindingStatus.OPEN || f.status == FindingStatus.PATCH_FAILED ? 1 : 2]++;
        }
        return m;
    }

    private static byte[] zip(String base, Built b) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put(base + ".xlsx", b.xlsx());
        files.put(base + ".html", b.html());
        files.put(base + ".csv", b.csv());
        files.put(base + "-proof.csv", b.proof());
        StringBuilder sums = new StringBuilder();
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try (java.util.zip.ZipOutputStream z = new java.util.zip.ZipOutputStream(out)) {
            for (Map.Entry<String, byte[]> e : files.entrySet()) {
                z.putNextEntry(new java.util.zip.ZipEntry(e.getKey()));
                z.write(e.getValue());
                try {
                    sums.append(HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(e.getValue())))
                            .append("  ").append(e.getKey()).append('\n');
                } catch (java.security.NoSuchAlgorithmException x) {
                    throw new IllegalStateException(x);
                }
            }
            z.putNextEntry(new java.util.zip.ZipEntry("SHA256SUMS.txt"));
            z.write(sums.toString().getBytes(StandardCharsets.UTF_8));
        }
        return out.toByteArray();
    }

    private Map<Long, String> manualReasonsByHost() {
        return manualTasks.findByStatusInOrderByCreatedAtDesc(ManualService.ACTIVE).stream()
                .collect(Collectors.groupingBy(t -> t.host.id, Collectors.mapping(t -> t.reason.name(),
                        Collectors.collectingAndThen(Collectors.toCollection(TreeSet::new), s -> String.join(", ", s)))));
    }

    private List<String[]> rows(List<Finding> list, Instant now) {
        Map<Long, String> manualByHost = manualReasonsByHost();
        Map<Long, String> hashes = new HashMap<>();
        for (Long hostId : list.stream().map(f -> f.host.id).collect(Collectors.toSet())) {
            for (ProofRecord p : proofs.latestForHost(hostId)) hashes.put(p.findingId, p.hash);
        }
        List<String[]> rows = new ArrayList<>(list.size());
        Map<Long, String> wrong = new HashMap<>();
        for (Alert a : alerts.findByStatusIn(List.of("OPEN", "ACKNOWLEDGED"))) if (a.finding != null) wrong.merge(a.finding.id, AlertType.valueOf(a.type).title, (x, y) -> x + "; " + y);
        for (Finding f : list) rows.add(row(f, manualByHost.get(f.host.id), hashes.get(f.id), wrong.get(f.id), now));
        return rows;
    }

    public static byte[] csv(String[] columns, List<String[]> rows) throws IOException {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        Writer w = new java.io.OutputStreamWriter(out, StandardCharsets.UTF_8);
        CSVPrinter p = new CSVPrinter(w, CSVFormat.DEFAULT.builder().setHeader(columns).build());
        for (String[] r : rows) p.printRecord((Object[]) Arrays.stream(r).map(ReportService::noFormula).toArray(String[]::new));
        p.flush();
        return out.toByteArray();
    }

    /** Text from scan files must not run as a formula when the CSV is opened in Excel. */
    static String noFormula(String s) {
        return s != null && !s.isEmpty() && "=+-@\t\r".indexOf(s.charAt(0)) >= 0 ? "'" + s : s;
    }

    private String[] row(Finding f, String manualReasons, String hash, String alert, Instant now) {
        Host h = f.host;
        LocalDate due = dueDate(f);
        return new String[]{
                nz(f.sourceId), h.ip, nz(h.hostname), nz(h.trigram), nz(h.env), nz(h.application), nz(h.osRelease != null ? h.osRelease : h.os), nz(h.groupName), f.cat().name(), nz(f.qid),
                nz(f.title), nz(f.severity), f.advisory.rhsaId, nz(f.advisory.cves), f.status.name(), Advice.nextStep(f), nz(f.reason), nz(f.method),
                f.timesReturned == null ? "" : String.valueOf(f.timesReturned),
                f.inLatestScan ? "yes" : "no", nz(f.fileKind), fmt(f.lastDetected), f.repoState == null ? "" : f.repoState.toLowerCase(Locale.ROOT).replace('_', ' '), nz(alert), fmt(f.firstSeen), due == null ? "" : due.toString(),
                isOverdue(f, now) ? "YES" : "", fmt(f.patchedAt), fmt(f.verifiedAt), fmt(f.lastCheckedAt), nz(h.buildId),
                h.rebootRequired == null ? "unknown" : (h.rebootRequired ? "yes" : "no"),
                h.accessStatus == null ? "" : h.accessStatus.name(), nz(manualReasons), nz(f.owner),
                nz(f.actionPlan), nz(f.ticket), f.targetDate == null ? "" : f.targetDate.toString(), nz(f.statusNote), nz(hash), nz(f.evidence)};
    }

    public LocalDate dueDate(Finding f) {
        if (f.fileDeadline != null) return f.fileDeadline;
        if (f.firstSeen == null) return null;
        return LocalDate.ofInstant(f.firstSeen, ZoneId.systemDefault()).plusDays(props.getReport().slaFor(f.severity));
    }

    public boolean isOverdue(Finding f, Instant now) {
        if (f.status.isClosed()) return false;
        LocalDate today = LocalDate.ofInstant(now, ZoneId.systemDefault());
        // An approved plan of action moves the deadline to its target date.
        if (f.targetDate != null && (f.status == FindingStatus.EXCEPTION || f.actionPlan != null)) {
            return today.isAfter(f.targetDate);
        }
        LocalDate due = dueDate(f);
        return due != null && today.isAfter(due);
    }

    public Map<String, Long> summarize(List<Finding> all, Instant now) {
        Instant weekAgo = now.minus(7, ChronoUnit.DAYS);
        Map<String, Long> s = new LinkedHashMap<>();
        s.put("Hosts", hosts.count());
        s.put("Hosts without access", hosts.countByAccessStatus(AccessStatus.NO_KEY_ACCESS)
                + hosts.countByAccessStatus(AccessStatus.UNREACHABLE) + hosts.countByAccessStatus(AccessStatus.NO_SUDO)
                + hosts.countByAccessStatus(AccessStatus.HOST_KEY_MISMATCH));
        s.put("Servers checked by a person (no SSH)", hosts.countByAccessStatus(AccessStatus.MANUAL_ONLY));
        s.put("Servers in the manual checks", manualTasks.countServers(ManualService.ACTIVE));
        s.put("Findings total", (long) all.size());
        for (FindingStatus st : FindingStatus.values()) {
            s.put("Findings " + st.name(), all.stream().filter(f -> f.status == st).count());
        }
        s.put("Came back after a fix", all.stream().filter(ReportService::cameBack).count());
        s.put("Results that do not look right", alerts.counts().stream().filter(r -> "OPEN".equals(r[1]) && !"INFO".equals(AlertType.valueOf((String) r[0]).level)).mapToLong(r -> (Long) r[2]).sum());
        s.put("Servers with updates available", hosts.countWithUpdates());
        s.put("Servers with a newer kernel available", hosts.countWithKernelUpdate());
        s.put("Servers without a running Qualys agent", hosts.countAgentProblems());
        s.put("Overdue (SLA)", all.stream().filter(f -> isOverdue(f, now)).count());
        s.put("New in last 7 days", all.stream().filter(f -> f.firstSeen != null && f.firstSeen.isAfter(weekAgo)).count());
        s.put("Patched in last 7 days", all.stream().filter(f -> f.patchedAt != null && f.patchedAt.isAfter(weekAgo)).count());
        for (String sev : List.of("5", "4", "3", "2", "1")) {
            s.put("Open severity " + sev, all.stream().filter(f -> !f.status.isClosed() && sev.equals(f.severity)).count());
        }
        s.put("Manual tasks open", manualTasks.countByStatusIn(ManualService.ACTIVE));
        return s;
    }

    private static final String[] SERVER_COLUMNS = {"IP", "Hostname", "Trigram", "Env", "Application", "Decommissioning", "OS", "Patch Group", "Access", "Last Checked", "VM Build", "Rebuilt At",
            "Running Kernel", "Reboot Required", "Qualys Agent", "Agent Version", "Updates Available", "Of These Security", "Newer Kernel", "Application Scan", "Fixed", "Not Fixed", "Last Error"};

    private byte[] excel(List<String[]> rows, List<Finding> list, List<String[]> proof, List<String[]> advisories, List<String[]> wrong, Map<String, ?> summary,
                         String heading) throws IOException {
        java.io.ByteArrayOutputStream target = new java.io.ByteArrayOutputStream();
        try (SXSSFWorkbook wb = new SXSSFWorkbook(200)) {
            wb.setCompressTempFiles(true);
            CellStyle bold = wb.createCellStyle();
            Font f = wb.createFont();
            f.setBold(true);
            bold.setFont(f);

            Sheet sum = wb.createSheet("Summary");
            int r = 0;
            Row title = sum.createRow(r++);
            title.createCell(0).setCellValue(heading);
            title.getCell(0).setCellStyle(bold);
            r++;
            for (Map.Entry<String, ?> e : summary.entrySet()) {
                Row row = sum.createRow(r++);
                row.createCell(0).setCellValue(e.getKey());
                if (e.getValue() instanceof Number n) row.createCell(1).setCellValue(n.doubleValue());
                else row.createCell(1).setCellValue(String.valueOf(e.getValue()));
            }
            r++;
            Row ah = sum.createRow(r++);
            String[] areaHead = {"Area", "Fixed", "Open", "Other"};
            for (int i = 0; i < areaHead.length; i++) { ah.createCell(i).setCellValue(areaHead[i]); ah.getCell(i).setCellStyle(bold); }
            for (Map.Entry<String, long[]> e : areaCounts(list).entrySet()) {
                Row row = sum.createRow(r++);
                row.createCell(0).setCellValue(e.getKey());
                for (int i = 0; i < 3; i++) row.createCell(i + 1).setCellValue(e.getValue()[i]);
            }
            sum.setColumnWidth(0, 44 * 256);
            sum.setColumnWidth(1, 30 * 256);

            int status = Arrays.asList(COLUMNS).indexOf("Status");
            sheet(wb, bold, "Fixed with proof", COLUMNS, rows.stream().filter(x -> x[status].equals("PATCHED_VERIFIED")).toList());
            sheet(wb, bold, "Not fixed yet", COLUMNS, rows.stream().filter(x -> !x[status].equals("PATCHED_VERIFIED") && !x[status].equals("FALSE_POSITIVE")).toList());
            sheet(wb, bold, "Does not look right", ALERT_COLUMNS, wrong);
            sheet(wb, bold, "To patch, by advisory", ADVISORY_COLUMNS, advisories);
            sheet(wb, bold, "All findings", COLUMNS, rows);
            sheet(wb, bold, "Servers", SERVER_COLUMNS, serverRows(list));
            sheet(wb, bold, "Proof log", PROOF_COLUMNS, proof);
            wb.write(target);
            wb.dispose();
        }
        return target.toByteArray();
    }

    private static List<String[]> serverRows(List<Finding> list) {
        Map<Long, List<Finding>> by = list.stream().collect(Collectors.groupingBy(f -> f.host.id, LinkedHashMap::new, Collectors.toList()));
        return by.values().stream().map(l -> {
            Host h = l.get(0).host;
            long fixed = l.stream().filter(f -> f.status.isClosed()).count();
            return new String[]{h.ip, nz(h.hostname), nz(h.trigram), nz(h.env), nz(h.application), nz(h.decom), nz(h.osRelease != null ? h.osRelease : h.os), nz(h.groupName), h.accessStatus.name(),
                    fmt(h.lastCheckAt), nz(h.buildId), fmt(h.rebuiltAt), nz(h.kernel),
                    h.rebootRequired == null ? "unknown" : h.rebootRequired ? "yes" : "no", h.agentState == null ? "not checked" : h.agentState, nz(h.agentVersion),
                    h.updatesTotal == null ? "not known" : h.updatesTotal.toString(), h.updatesSecurity == null ? "" : h.updatesSecurity.toString(), nz(h.kernelUpdate),
                    h.appScanComplete == null ? "not run" : h.appScanComplete ? "complete" : "partial: " + nz(h.appScanNote),
                    String.valueOf(fixed), String.valueOf(l.size() - fixed), nz(h.lastError)};
        }).toList();
    }

    private static void sheet(SXSSFWorkbook wb, CellStyle bold, String name, String[] columns, List<String[]> rows) {
        Sheet sh = wb.createSheet(name);
        Row head = sh.createRow(0);
        for (int i = 0; i < columns.length; i++) {
            Cell c = head.createCell(i);
            c.setCellValue(columns[i]);
            c.setCellStyle(bold);
            sh.setColumnWidth(i, (WIDE.contains(columns[i]) || columns[i].equals("Proof") || columns[i].startsWith("Needed") ? 50 : 18) * 256);
        }
        int n = 1;
        for (String[] row : rows) {
            if (n > XLSX_ROWS) break;
            Row x = sh.createRow(n++);
            for (int i = 0; i < row.length; i++) x.createCell(i).setCellValue(cut(row[i], 32000));
        }
        sh.createFreezePane(0, 1);
        sh.setAutoFilter(new org.apache.poi.ss.util.CellRangeAddress(0, Math.max(0, n - 1), 0, columns.length - 1));
    }

    private boolean email(Path csv, Path xlsx, String summary, String stamp) throws Exception {
        JavaMailSender sender = mail.getIfAvailable();
        if (sender == null || mailHost == null || mailHost.isBlank()) return false;
        MimeMessage msg = sender.createMimeMessage();
        MimeMessageHelper h = new MimeMessageHelper(msg, true, "UTF-8");
        h.setFrom(props.getReport().getEmailFrom());
        h.setTo(Arrays.stream(props.getReport().getEmailTo().split(",")).map(String::trim)
                .filter(s -> !s.isEmpty()).toArray(String[]::new));
        h.setSubject("Vulnerability report " + stamp);
        h.setText("Vulnerability status\n\n" + summary + "\n\nFull detail is attached (Excel and CSV).");
        h.addAttachment(xlsx.getFileName().toString(), xlsx.toFile());
        h.addAttachment(csv.getFileName().toString(), csv.toFile());
        sender.send(msg);
        return true;
    }

    static String fmt(Instant i) {
        return i == null ? "" : LocalDateTime.ofInstant(i, ZoneId.systemDefault()).format(DT);
    }

    private static String nz(String s) { return s == null ? "" : s; }

    private static String cut(String s, int max) { return s == null || s.length() <= max ? s : s.substring(0, max); }
}

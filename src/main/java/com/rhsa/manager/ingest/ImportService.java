package com.rhsa.manager.ingest;

import com.rhsa.manager.alerts.AlertService;
import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.fleet.PlacementService;
import com.rhsa.manager.history.HistoryService;
import com.rhsa.manager.history.HostEvent;
import com.rhsa.manager.patch.PatchGroups;
import com.rhsa.manager.repo.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.ZoneId;
import java.util.*;

/**
 * Loads one weekly Qualys file (CSV or Excel) into the database and matches it with what is already known.
 *
 * A file with everything is the full picture: findings it contains are marked "in latest scan", the rest are flagged as gone.
 * When the week comes as several files (HO, HA, VH), each one only speaks for findings of its own kind. Statuses are NOT closed from the file; only verification
 * on the server closes a finding.
 */
@Service
public class ImportService {
    private static final Logger log = LoggerFactory.getLogger(ImportService.class);

    private final HostRepository hosts;
    private final AdvisoryRepository advisories;
    private final FindingRepository findings;
    private final ImportBatchRepository batches;
    private final FindingOccurrenceRepository occurrences;
    private final PatchGroups groups;
    private final AppProperties.ImportCfg cfg;
    private final PlacementService placement;
    private final HistoryService history;
    private final AlertService alerts;
    private final JdbcTemplate jdbc;
    private final com.rhsa.manager.settings.ColumnNames columns;
    private final FileKinds kinds;
    private final com.rhsa.manager.proof.ProofService proofs;
    private final Rounds rounds;
    private final com.rhsa.manager.history.HostEventRepository eventRows;
    private final com.rhsa.manager.fleet.ReachService reach;
    private final QualysCsvParser parser = new QualysCsvParser();

    public ImportService(HostRepository hosts, AdvisoryRepository advisories, FindingRepository findings,
                         ImportBatchRepository batches, FindingOccurrenceRepository occurrences, PatchGroups groups, AppProperties props,
                         PlacementService placement, HistoryService history, AlertService alerts, JdbcTemplate jdbc, com.rhsa.manager.settings.ColumnNames columns,
                         FileKinds kinds, Rounds rounds, com.rhsa.manager.history.HostEventRepository eventRows, com.rhsa.manager.fleet.ReachService reach,
                         com.rhsa.manager.proof.ProofService proofs) {
        this.proofs = proofs;
        this.kinds = kinds;
        this.rounds = rounds;
        this.eventRows = eventRows;
        this.reach = reach;
        this.columns = columns;
        this.placement = placement;
        this.history = history;
        this.alerts = alerts;
        this.jdbc = jdbc;
        this.cfg = props.getImporting();
        this.hosts = hosts;
        this.advisories = advisories;
        this.findings = findings;
        this.batches = batches;
        this.occurrences = occurrences;
        this.groups = groups;
    }

    public static String decode(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            return new String(bytes, StandardCharsets.ISO_8859_1); // Windows-exported files
        }
    }

    @Transactional
    public ImportBatch importCsv(byte[] bytes, String fileName, String user) throws QualysCsvParser.ParseException, IOException { return importCsv(bytes, fileName, user, null); }

    /** kind: HO, HA, VH, ALL, or null to find out from the file name and its content */
    @Transactional
    public ImportBatch importCsv(byte[] bytes, String fileName, String user, String picked)
            throws QualysCsvParser.ParseException, IOException {
        QualysCsvParser.Result r = parser.parse(bytes, new QualysCsvParser.Options(columns.extra(), ZoneId.of(cfg.getTimeZone()), Instant.now()));
        if (r.rows().isEmpty()) {
            throw new QualysCsvParser.ParseException("No rows with an IP address and an RHSA or QID were found ("
                    + r.totalRows() + " rows read, " + r.skippedNoIp() + " without a valid IP, "
                    + r.skippedOther() + " that need no work).");
        }
        Instant now = Instant.now();
        String kind = kinds.of(picked, fileName, r.rows());
        List<ImportBatch> current = rounds.current(null);
        boolean everything = kind == null || rounds.complete(current, kind);
        // The week of the files this one replaces ends here: remember where their findings stood.
        String end = "update finding_occurrence set status_at_end = (select f.status from finding f where f.id = finding_occurrence.finding_id) where batch_id = ? and status_at_end is null";
        for (ImportBatch p : current) {
            if (kind == null || kind.equals(p.kind) || (p.kind == null && everything)) jdbc.update(end, p.id);
            else if (p.kind == null) jdbc.update(end + " and file_kind = ?", p.id, kind);
        }
        Optional<ImportBatch> previous = current.stream().filter(p -> Objects.equals(p.kind, kind)).findFirst().or(() -> current.stream().filter(p -> p.kind == null).findFirst());

        Map<String, Host> hostByIp = new HashMap<>();
        for (Host h : hosts.findAll()) hostByIp.put(h.ip, h);
        Map<String, Advisory> advById = new HashMap<>();
        for (Advisory a : advisories.findAll()) advById.put(a.rhsaId, a);
        Map<String, Finding> findingByKey = new HashMap<>();
        Set<Long> wasInFile = new HashSet<>();
        for (Finding f : findings.findAll()) {
            if (f.inLatestScan) wasInFile.add(f.id);
            if (kind == null || kind.equals(f.fileKind) || (f.fileKind == null && everything)) f.inLatestScan = false;
            findingByKey.put(key(f.host.id, f.advisory.id), f);
        }

        // A rebuilt VM can come back with a new IP. Its hostname then leads to the existing server, so its history is kept.
        Set<String> ipsInFile = new HashSet<>();
        for (QualysCsvParser.Row row : r.rows()) ipsInFile.add(row.ip());
        Map<String, Host> movable = new HashMap<>();
        Set<String> ambiguous = new HashSet<>();
        if (cfg.isFollowHostname()) {
            for (Host h : hostByIp.values()) {
                if (h.hostname == null || h.hostname.toLowerCase(Locale.ROOT).startsWith("localhost") || ipsInFile.contains(h.ip)) continue;
                if (movable.put(h.hostname.toLowerCase(Locale.ROOT), h) != null) ambiguous.add(h.hostname.toLowerCase(Locale.ROOT));
            }
            ambiguous.forEach(movable::remove);
        }
        List<String> moved = new ArrayList<>();
        int skippedApp = 0;

        // Trigram, environment and tags per server: the first row that has a value counts
        Map<String, String[]> places = new HashMap<>();
        for (QualysCsvParser.Row row : r.rows()) {
            String[] p = places.computeIfAbsent(row.ip(), k -> new String[3]);
            if (p[0] == null) p[0] = row.trigram();
            if (p[1] == null) p[1] = row.env();
            if (p[2] == null) p[2] = row.tags();
        }

        List<Finding> fresh = new ArrayList<>(), back = new ArrayList<>();
        Set<String> seenIps = new HashSet<>();
        Map<Long, Finding> inThisFile = new LinkedHashMap<>();
        int created = 0;
        for (QualysCsvParser.Row row : r.rows()) {
            if (row.rhsaIds().isEmpty() && !cfg.isNonRhsa()) { skippedApp++; continue; }
            Host host = hostByIp.get(row.ip());
            if (host == null && row.hostname() != null) {
                Host m = movable.remove(row.hostname().toLowerCase(Locale.ROOT));
                if (m != null) {
                    moved.add(m.hostname + " " + m.ip + " -> " + row.ip());
                    hostByIp.remove(m.ip);
                    m.ip = row.ip();
                    hostByIp.put(m.ip, m);
                    host = m;
                }
            }
            if (host == null) {
                host = new Host();
                host.ip = row.ip();
                host.hostname = row.hostname();
                host.os = row.os();
                String[] p = places.get(row.ip());
                placement.place(host, p[0], p[1], p[2]);
                host.groupName = groups.resolve(host);
                host = hosts.save(host);
                hostByIp.put(host.ip, host);
            } else if (seenIps.add(host.ip) || host.hostname == null) {
                if (row.hostname() != null) host.hostname = row.hostname();
                if (row.os() != null) host.os = row.os();
                String[] p = places.get(row.ip());
                placement.place(host, p[0], p[1], p[2]);
                if (!host.groupOverride) host.groupName = groups.resolve(host);
            }
            seenIps.add(host.ip);

            Category cat = Category.of(!row.rhsaIds().isEmpty(), row.title(), row.results());
            // Findings without an RHSA are kept under their QID
            Set<String> ids = row.rhsaIds().isEmpty() ? Set.of("QID-" + row.qid()) : row.rhsaIds();
            for (String rhsaId : ids) {
                Advisory adv = advById.get(rhsaId);
                if (adv == null) {
                    adv = new Advisory();
                    adv.rhsaId = rhsaId;
                    adv.title = trim(row.title(), 1000);
                    adv.severity = row.severity();
                    adv.cves = trim(row.cves(), 4000);
                    adv = advisories.save(adv);
                    advById.put(rhsaId, adv);
                } else {
                    if (adv.title == null) adv.title = trim(row.title(), 1000);
                    if (adv.severity == null || higher(row.severity(), adv.severity)) adv.severity = row.severity();
                    if (adv.cves == null || adv.cves.isBlank()) adv.cves = trim(row.cves(), 4000);
                }

                String k = key(host.id, adv.id);
                Finding f = findingByKey.get(k);
                if (f == null) {
                    f = new Finding();
                    f.host = host;
                    f.advisory = adv;
                    f.status = FindingStatus.OPEN;
                    f.firstSeen = now;
                    created++;
                    f.lastSeen = now;
                    f.category = cat.name();
                    f = findings.save(f);
                    findingByKey.put(k, f);
                    fresh.add(f);
                }
                f.lastSeen = now;
                f.inLatestScan = true;
                f.fileKind = kind != null ? kind : kinds.fromType(row.more().vulnType());
                f.category = cat.name();
                boolean firstRow = inThisFile.put(f.id, f) == null;
                if (firstRow) {
                    if (f.firstSeen != now && !wasInFile.contains(f.id)) back.add(f);
                    f.lastDetected = null; // only this file's dates count
                    f.firstDetected = null;
                }
                QualysCsvParser.More m = row.more();
                f.sourceId = cut(m.uniqueId(), 64);
                f.qds = m.qds();
                f.threats = cut(m.rti(), 500);
                f.fileDeadline = m.deadline();
                f.ticket = cut(m.ticket(), 100);
                f.qualysFixedAt = m.qualysFixed();
                f.qualysReopenedAt = m.qualysReopened();
                String owner = cut(m.owner(), 255), plan = cut(m.plan(), 2000);
                if (owner != null && (f.owner == null || f.owner.equals(f.fileOwner))) f.owner = owner; // changes made in the app stay
                if (plan != null && (f.actionPlan == null || f.actionPlan.equals(f.filePlan))) f.actionPlan = plan;
                f.fileOwner = owner;
                f.filePlan = plan;
                if (m.application() != null) host.application = cut(m.application(), 255);
                if (m.decom() != null) host.decom = cut(m.decom(), 255);
                if (m.internetFacing() != null) host.internetFacing = m.internetFacing();
                if (m.assetId() != null) host.assetId = cut(m.assetId(), 32);
                if (row.lastDetected() != null && (f.lastDetected == null || row.lastDetected().isAfter(f.lastDetected))) f.lastDetected = row.lastDetected();
                if (row.firstDetected() != null && (f.firstDetected == null || row.firstDetected().isBefore(f.firstDetected))) f.firstDetected = row.firstDetected();
                if (row.results() != null) {
                    // Same QID on several ports or paths comes as several rows: keep them all
                    f.scanResult = trim(firstRow || f.scanResult == null ? row.results()
                            : f.scanResult.contains(row.results()) ? f.scanResult : f.scanResult + "\n" + row.results(), 8000);
                }
                if (row.qid() != null) f.qid = row.qid();
                if (row.title() != null) f.title = trim(row.title(), 1000);
                if (row.severity() != null && (f.severity == null || higher(row.severity(), f.severity))) {
                    f.severity = row.severity();
                }
            }
        }
        // Changes to loaded findings (including inLatestScan=false) are flushed at commit.

        int gone = (int) findingByKey.values().stream()
                .filter(f -> !f.inLatestScan && !f.status.isClosed() && (kind == null || kind.equals(f.fileKind))).count();

        ImportBatch b = new ImportBatch();
        b.fileName = fileName;
        b.importedAt = now;
        b.importedBy = user;
        b.totalRows = r.totalRows();
        b.rhsaRows = r.rows().size();
        b.skippedRows = r.skippedNoIp() + r.skippedOther() + skippedApp;
        b.hosts = seenIps.size();
        b.newFindings = created;
        b.goneFromScan = gone;
        b.sha256 = com.rhsa.manager.scan.Inventory.sha(bytes);
        b.newestDetection = inThisFile.values().stream().map(f -> f.lastDetected).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse(null);
        List<String> w = new ArrayList<>(r.warnings());
        if (previous.isPresent()) {
            ImportBatch p = previous.get();
            if (b.sha256.equals(p.sha256)) w.add(0, "This file has the same content as the last one imported");
            else if (b.newestDetection != null && p.newestDetection != null && b.newestDetection.isBefore(p.newestDetection)) {
                w.add(0, "This file looks older than the last one imported: its newest detection is from " + b.newestDetection.toString().substring(0, 10));
            }
        }
        if (r.skippedNoIp() > 0) w.add(r.skippedNoIp() + " rows had no valid IP");
        if (skippedApp > 0) w.add(skippedApp + " rows without an RHSA left out (rhsa.importing.non-rhsa is off)");
        if (!moved.isEmpty()) w.add(moved.size() + " rebuilt server(s) recognised by hostname with a new IP: "
                + String.join(", ", moved.subList(0, Math.min(10, moved.size()))));
        for (ImportBatch p : current) if (b.sha256.equals(p.sha256) && !Objects.equals(p.kind, kind)) w.add(0, "This file has the same content as " + p.fileName);
        b.kind = kind;
        b.roundId = rounds.join(kind, fileName, now, b.newestDetection);
        b.warnings = trim(String.join("; ", w), 2000);
        b.findingsInFile = inThisFile.size();
        b.alreadyFixedAtImport = (int) inThisFile.values().stream()
                .filter(f -> f.status.isClosed() || f.status == FindingStatus.PATCHED_PENDING_REBOOT).count();
        b = batches.save(b);
        if (b.roundId == null) b.roundId = b.id;

        List<FindingOccurrence> occ = new ArrayList<>(inThisFile.size());
        for (Finding f : inThisFile.values()) {
            FindingOccurrence o = new FindingOccurrence();
            o.finding = f;
            o.batch = b;
            o.severity = f.severity;
            o.lastDetected = f.lastDetected;
            o.statusAtImport = f.status.name();
            o.fileKind = f.fileKind;
            occ.add(o);
        }
        Set<Long> freshIds = new HashSet<>();
        for (Finding f : fresh) freshIds.add(f.id);
        for (FindingOccurrence o : occ) o.firstTime = freshIds.contains(o.finding.id);
        occurrences.saveAll(occ);

        // In the HA file last week and in the VH file now: it never left, so the "gone" note an earlier file of this week wrote is taken back
        List<Long> week = new ArrayList<>();
        for (ImportBatch p : current) if (b.roundId.equals(p.roundId)) week.add(p.id);
        if (!week.isEmpty() && !back.isEmpty()) {
            Map<Long, Finding> again = new HashMap<>();
            for (Finding f : back) again.put(f.id, f);
            List<HostEvent> wrong = eventRows.findByTypeAndBatchIdIn(HostEvent.Type.GONE_FROM_FILE.name(), week).stream().filter(e -> again.containsKey(e.findingId)).toList();
            wrong.forEach(e -> back.remove(again.get(e.findingId)));
            eventRows.deleteAll(wrong);
        }
        HistoryService.Log events = new HistoryService.Log(now, b.id);
        for (Finding f : fresh) events.add(HostEvent.Type.REPORTED, f, fileName);
        for (Finding f : back) events.add(HostEvent.Type.BACK_IN_FILE, f, fileName + ", status on the server: " + f.status);
        for (Finding f : findingByKey.values()) {
            if (wasInFile.contains(f.id) && !f.inLatestScan) events.add(HostEvent.Type.GONE_FROM_FILE, f, fileName + ", status on the server: " + f.status);
        }
        Map<Long, List<Finding>> perHost = new HashMap<>();
        for (Finding f : findingByKey.values()) perHost.computeIfAbsent(f.host.id, k -> new ArrayList<>()).add(f);
        b.byHand = 0;
        for (Host h : hostByIp.values()) {
            boolean seen = seenIps.contains(h.ip);
            if (!seen && h.accessStatus != AccessStatus.MANUAL_ONLY) continue;
            List<Finding> known = perHost.getOrDefault(h.id, List.of());
            if (reach.why(h) != null) onlyQualysKnows(known, inThisFile.keySet(), now, events);
            if (reach.apply(h, known, seen) && seen) b.byHand++;
        }
        findings.flush(); // events and alerts point at rows that must exist
        history.save(events);
        Set<Long> questions = alerts.evaluateAll(findingByKey.values(), now);
        b.alerts = (int) inThisFile.keySet().stream().filter(questions::contains).count();
        log.info("Imported {} ({}): {} hosts, {} rows, {} new findings, {} no longer in scan",
                fileName, kind == null ? "everything" : kind, b.hosts, b.rhsaRows, b.newFindings, b.goneFromScan);
        return b;
    }

    static final String BY_SCAN = "Qualys scan";

    /**
     * The app cannot look at a server without SSH access, so the weekly file is the only news about it. Fixed by a person but detected later:
     * open again. No longer found while the server itself was scanned again: fixed, with the scan as the proof.
     */
    private void onlyQualysKnows(List<Finding> known, Set<Long> inFile, Instant now, HistoryService.Log events) {
        Instant scanned = known.stream().filter(f -> f.inLatestScan).map(f -> f.lastDetected).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse(null);
        for (Finding f : known) {
            if (f.status == FindingStatus.PATCHED_VERIFIED && inFile.contains(f.id)) {
                boolean byScan = BY_SCAN.equals(f.method);
                if (!byScan && (f.lastDetected == null || f.lastFixedAt == null || !f.lastDetected.isAfter(f.lastFixedAt.plus(java.time.Duration.ofMinutes(alerts.toleranceMinutes()))))) continue;
                f.status = FindingStatus.OPEN;
                f.verifiedAt = null;
                f.reason = byScan ? "in the weekly file again" : "detected by Qualys after the fix by hand";
                f.method = null;
                if (!byScan) f.timesReturned = f.timesReturned == null ? 1 : f.timesReturned + 1;
                events.add(HostEvent.Type.CAME_BACK, f, f.reason);
            } else if (!f.inLatestScan && !f.status.isClosed() && f.status != FindingStatus.EXCEPTION && scanned != null && f.lastDetected != null && scanned.isAfter(f.lastDetected)) {
                f.status = FindingStatus.PATCHED_VERIFIED;
                f.patchedAt = f.verifiedAt = f.lastFixedAt = now;
                f.method = BY_SCAN;
                f.reason = "no longer found by Qualys";
                f.evidence = "CLOSED BY THE QUALYS SCAN\nLast detected: " + f.lastDetected + "\nThis server was scanned again: " + scanned + ", and the vulnerability is no longer in the weekly file.\n"
                        + "The app has no SSH access to this server and did not check it itself.";
                events.add(HostEvent.Type.FIXED, f, "Qualys scanned the server again and no longer finds it");
                proofs.decision(f, "CLOSED_BY_SCAN", "Qualys", f.evidence);
            }
        }
    }

    private static String key(Long hostId, Long advId) { return hostId + ":" + advId; }

    private static boolean higher(String a, String b) {
        try { return Integer.parseInt(a) > Integer.parseInt(b); } catch (Exception e) { return false; }
    }

    private static String trim(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }

    private static String cut(String s, int n) { return s == null || s.length() <= n ? s : s.substring(0, n); }
}

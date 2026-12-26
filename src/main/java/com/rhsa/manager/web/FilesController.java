package com.rhsa.manager.web;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.domain.FindingStatus;
import com.rhsa.manager.domain.ImportBatch;
import com.rhsa.manager.report.ReportService;
import com.rhsa.manager.repo.FindingOccurrenceRepository;
import com.rhsa.manager.repo.FindingRepository;
import com.rhsa.manager.repo.ImportBatchRepository;
import com.rhsa.manager.web.Dtos.*;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.time.Instant;
import java.util.*;

/** Everything about the weekly files: history with progress, one file's findings, comparison, trend, report. */
@RestController
@RequestMapping("/api/imports")
public class FilesController {

    static final Set<FindingStatus> FIXED = EnumSet.of(FindingStatus.PATCHED_VERIFIED, FindingStatus.FALSE_POSITIVE);
    static final Set<FindingStatus> FIXED_OR_REBOOT = EnumSet.of(FindingStatus.PATCHED_VERIFIED,
            FindingStatus.FALSE_POSITIVE, FindingStatus.PATCHED_PENDING_REBOOT);

    private final ImportBatchRepository batches;
    private final FindingOccurrenceRepository occurrences;
    private final FindingRepository findings;
    private final FindingMapper mapper;
    private final ReportService reports;
    private final com.rhsa.manager.ingest.Rounds rounds;

    public FilesController(ImportBatchRepository batches, FindingOccurrenceRepository occurrences,
                           FindingRepository findings, FindingMapper mapper, ReportService reports, com.rhsa.manager.ingest.Rounds rounds) {
        this.rounds = rounds;
        this.batches = batches;
        this.occurrences = occurrences;
        this.findings = findings;
        this.mapper = mapper;
        this.reports = reports;
    }

    /** Import history, newest first, each with where its findings stand today. */
    @GetMapping
    @Transactional(readOnly = true)
    public List<FileProgress> list() {
        Map<Long, Map<String, Long>> counts = new HashMap<>();
        for (Object[] r : occurrences.statusCountsPerBatch()) {
            counts.computeIfAbsent((Long) r[0], k -> new TreeMap<>()).put(((FindingStatus) r[1]).name(), (Long) r[2]);
        }
        return batches.findTop50ByOrderByImportedAtDesc().stream()
                .map(b -> progress(b, counts.getOrDefault(b.id, Map.of()))).toList();
    }

    /** The same files week by week: one file with everything, or HO, HA and VH together. Newest first. */
    @GetMapping("/rounds")
    @Transactional(readOnly = true)
    public List<RoundDto> rounds() {
        Map<Long, FileProgress> files = new HashMap<>();
        for (FileProgress p : list()) files.put(p.file().id(), p);
        Map<Long, Map<String, Long>> counts = new HashMap<>();
        for (Object[] r : occurrences.statusCountsPerRound()) counts.computeIfAbsent((Long) r[0], k -> new TreeMap<>()).put(((FindingStatus) r[1]).name(), (Long) r[2]);
        return rounds.list().stream().filter(r -> r.files().stream().allMatch(b -> files.containsKey(b.id))).limit(26).map(r -> {
            ImportBatch sum = new ImportBatch();
            sum.id = r.id();
            sum.roundId = r.id();
            sum.fileName = r.name();
            sum.importedAt = r.start();
            return new RoundDto(r.id(), r.name(), r.start(), r.files().stream().map(b -> files.get(b.id)).toList(), rounds.missing(r), progress(sum, counts.getOrDefault(r.id(), Map.of())));
        }).toList();
    }

    /** Last 12 weeks, oldest first, for the dashboard trend. */
    @GetMapping("/trend")
    @Transactional(readOnly = true)
    public List<FileProgress> trend() {
        List<FileProgress> l = new ArrayList<>(rounds().stream().limit(12).map(RoundDto::total).toList());
        Collections.reverse(l);
        return l;
    }

    @GetMapping("/{id}")
    @Transactional(readOnly = true)
    public FileDetail detail(@PathVariable Long id) {
        ImportBatch b = batch(id);
        FileProgress p = progress(b, statusCounts(id));
        // Against the older files that hold this kind; never HA against HO
        List<ImportBatch> older = rounds.current(b.importedAt).stream().filter(x -> b.kind == null || x.kind == null || x.kind.equals(b.kind)).toList();
        Optional<ImportBatch> prev = older.stream().findFirst();
        long newSince = 0, goneSince = 0;
        if (prev.isPresent() && p.tracked()) {
            var d = rounds.diff(List.of(b), older, rounds.of(id).map(r -> r.files()).orElse(List.of()), null);
            newSince = d.found().stream().filter(o -> !d.before().contains(o.finding.id)).count();
            goneSince = d.gone().size();
        }
        long reportedButFixed = occurrences.allFindingsInBatch(id).stream()
                .filter(f -> FIXED_OR_REBOOT.contains(f.status) && f.patchedAt != null && f.patchedAt.isBefore(b.importedAt)).count();
        return new FileDetail(p, prev.map(x -> x.id).orElse(null), prev.map(x -> x.fileName).orElse(null),
                newSince, goneSince, reportedButFixed);
    }

    @GetMapping("/{id}/findings")
    @Transactional(readOnly = true)
    public PageDto<FindingDto> findings(@PathVariable Long id,
                                        @RequestParam(required = false) String group,
                                        @RequestParam(required = false) FindingStatus status,
                                        @RequestParam(required = false) String severity,
                                        @RequestParam(defaultValue = "") String q,
                                        @RequestParam(defaultValue = "0") int page,
                                        @RequestParam(defaultValue = "50") int size) {
        batch(id);
        Instant now = Instant.now();
        if (group != null && !group.isBlank()) {
            // Status groups as shown on the progress bar (several statuses each)
            Set<FindingStatus> wanted = groupStatuses(group);
            List<Finding> all = occurrences.allFindingsInBatch(id).stream()
                    .filter(f -> wanted.contains(f.status))
                    .filter(f -> severity == null || severity.isBlank() || severity.equals(f.severity))
                    .filter(f -> matches(f, q.trim().toLowerCase(Locale.ROOT)))
                    .sorted(Comparator.comparing((Finding f) -> f.severity == null ? "" : f.severity).reversed()
                            .thenComparing(f -> f.host.ip))
                    .toList();
            int from = Math.min(page * size, all.size());
            List<FindingDto> items = all.subList(from, Math.min(from + size, all.size())).stream()
                    .map(f -> mapper.toDto(f, now)).toList();
            return new PageDto<>(items, all.size(), page, size);
        }
        Page<Finding> p = occurrences.findingsInBatch(id, status, blank(severity), q.trim(),
                PageRequest.of(page, Math.min(size, 500), Sort.by(Sort.Order.desc("finding.severity"), Sort.Order.asc("finding.host.ip"))));
        return new PageDto<>(p.getContent().stream().map(f -> mapper.toDto(f, now)).toList(), p.getTotalElements(), page, size);
    }

    /** What changed from one weekly file to another. */
    @GetMapping("/compare")
    @Transactional(readOnly = true)
    public CompareDto compare(@RequestParam Long base, @RequestParam Long target) {
        ImportBatch a = batch(base), b = batch(target);
        Instant now = Instant.now();
        Set<Long> inA = new HashSet<>(occurrences.findingIdsInBatch(a.id));
        List<Finding> bList = occurrences.allFindingsInBatch(b.id);
        Set<Long> inB = new HashSet<>();
        bList.forEach(f -> inB.add(f.id));

        List<Finding> added = bList.stream().filter(f -> !inA.contains(f.id)).toList();
        List<Finding> gone = occurrences.allFindingsInBatch(a.id).stream().filter(f -> !inB.contains(f.id)).toList();
        List<Finding> stillReported = bList.stream()
                .filter(f -> FIXED_OR_REBOOT.contains(f.status) && f.patchedAt != null && f.patchedAt.isBefore(b.importedAt))
                .toList();
        return new CompareDto(ImportDto.of(a), ImportDto.of(b), added.size(), gone.size(), stillReported.size(),
                dto(added, now), dto(gone, now), dto(stillReported, now));
    }

    /** The report to send back for this file: its rows with today's status. */
    @GetMapping("/{id}/report")
    @Transactional(readOnly = true)
    public ResponseEntity<byte[]> report(@PathVariable Long id, @RequestParam(defaultValue = "xlsx") String format)
            throws IOException {
        ImportBatch b = batch(id);
        String type = type(format);
        List<Finding> inFile = occurrences.allFindingsInBatch(id);
        if (inFile.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                    "This file was imported before per-file tracking existed. Import it again to get its report.");
        }
        String base = b.fileName.replaceAll("(?i)\\.(csv|xlsx?)$", "").replaceAll("[^A-Za-z0-9._-]", "_") + "-status-" + java.time.LocalDate.now();
        String name = base + "." + format.toLowerCase(Locale.ROOT);
        byte[] body = reports.fileReport(b, inFile, statusCounts(id), format.toLowerCase(Locale.ROOT), base);
        return download(body, type, name);
    }

    /** One report for the whole week: HO, HA and VH together. */
    @GetMapping("/rounds/{id}/report")
    @Transactional(readOnly = true)
    public ResponseEntity<byte[]> roundReport(@PathVariable Long id, @RequestParam(defaultValue = "xlsx") String format) throws IOException {
        var r = rounds.of(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No such week"));
        if (r.files().size() == 1) return report(r.files().get(0).id, format);
        Map<Long, Finding> all = new LinkedHashMap<>();
        for (ImportBatch b : r.files()) for (Finding f : occurrences.allFindingsInBatch(b.id)) all.putIfAbsent(f.id, f);
        Map<String, Long> counts = new TreeMap<>();
        for (Finding f : all.values()) counts.merge(f.status.name(), 1L, Long::sum);
        ImportBatch week = new ImportBatch();
        week.fileName = r.name();
        week.importedAt = r.start();
        String type = type(format), ext = format.toLowerCase(Locale.ROOT), base = "week-" + String.join("-", r.kinds()) + "-status-" + java.time.LocalDate.now();
        return download(reports.fileReport(week, new ArrayList<>(all.values()), counts, ext, base), type, base + "." + ext);
    }

    private static String type(String format) {
        return switch (format.toLowerCase(Locale.ROOT)) {
            case "csv" -> "text/csv";
            case "html" -> "text/html;charset=UTF-8";
            case "zip" -> "application/zip";
            case "xlsx" -> "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown format " + format);
        };
    }

    private static ResponseEntity<byte[]> download(byte[] body, String type, String name) {
        return ResponseEntity.ok().contentType(MediaType.parseMediaType(type)).header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + name + "\"").body(body);
    }

    // ------------------------------------------------------------------ helpers

    private FileProgress progress(ImportBatch b, Map<String, Long> byStatus) {
        long inFile = byStatus.values().stream().mapToLong(Long::longValue).sum();
        return new FileProgress(ImportDto.of(b), inFile > 0, inFile,
                sum(byStatus, FindingStatus.PATCHED_VERIFIED, FindingStatus.FALSE_POSITIVE),
                sum(byStatus, FindingStatus.PATCHED_PENDING_REBOOT),
                sum(byStatus, FindingStatus.OPEN, FindingStatus.PATCH_FAILED),
                sum(byStatus, FindingStatus.NEEDS_REVIEW),
                sum(byStatus, FindingStatus.EXCEPTION),
                byStatus);
    }

    static Set<FindingStatus> groupStatuses(String group) {
        return switch (group) {
            case "fixed" -> EnumSet.of(FindingStatus.PATCHED_VERIFIED, FindingStatus.FALSE_POSITIVE);
            case "reboot" -> EnumSet.of(FindingStatus.PATCHED_PENDING_REBOOT);
            case "open" -> EnumSet.of(FindingStatus.OPEN, FindingStatus.PATCH_FAILED);
            case "review" -> EnumSet.of(FindingStatus.NEEDS_REVIEW);
            case "exception" -> EnumSet.of(FindingStatus.EXCEPTION);
            default -> throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown group " + group);
        };
    }

    private Map<String, Long> statusCounts(Long batchId) {
        Map<String, Long> m = new TreeMap<>();
        for (Object[] r : occurrences.statusCounts(batchId)) m.put(((FindingStatus) r[0]).name(), (Long) r[1]);
        return m;
    }

    private static long sum(Map<String, Long> m, FindingStatus... statuses) {
        long n = 0;
        for (FindingStatus s : statuses) n += m.getOrDefault(s.name(), 0L);
        return n;
    }

    static boolean matches(Finding f, String q) {
        if (q.isEmpty()) return true;
        return f.host.ip.toLowerCase(Locale.ROOT).contains(q)
                || (f.host.hostname != null && f.host.hostname.toLowerCase(Locale.ROOT).contains(q))
                || f.advisory.rhsaId.toLowerCase(Locale.ROOT).contains(q)
                || (f.title != null && f.title.toLowerCase(Locale.ROOT).contains(q));
    }

    private List<FindingDto> dto(List<Finding> l, Instant now) {
        return l.stream().limit(1000).map(f -> mapper.toDto(f, now)).toList();
    }

    private ImportBatch batch(Long id) {
        return batches.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "No such file"));
    }

    private static String blank(String s) { return s == null || s.isBlank() ? null : s; }
}

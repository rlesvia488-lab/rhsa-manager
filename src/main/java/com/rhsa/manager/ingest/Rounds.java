package com.rhsa.manager.ingest;

import com.rhsa.manager.domain.*;
import com.rhsa.manager.repo.FindingOccurrenceRepository;
import com.rhsa.manager.repo.ImportBatchRepository;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * One round is what arrived for one week: a single file with everything, or one file per kind.
 * Files of one round are looked at together. A finding is only gone when the file of its own kind no longer has it.
 */
@Service
public class Rounds {
    /** Files that arrive this long after the first one of a round belong to the next week. */
    static final Duration ROUND = Duration.ofDays(4);

    private final ImportBatchRepository batches;
    private final FindingOccurrenceRepository occurrences;
    private final FileKinds kinds;

    public Rounds(ImportBatchRepository batches, FindingOccurrenceRepository occurrences, FileKinds kinds) {
        this.batches = batches;
        this.occurrences = occurrences;
        this.kinds = kinds;
    }

    /** files: the newest one of each kind. all: also the ones a corrected file replaced. */
    public record Round(Long id, List<ImportBatch> files, List<ImportBatch> all) {
        public Instant start() { return all.get(0).importedAt; }
        public boolean single() { return files.stream().anyMatch(b -> b.kind == null); }
        public Set<String> kinds() { return files.stream().map(b -> b.kind).filter(Objects::nonNull).collect(Collectors.toCollection(LinkedHashSet::new)); }
        public String name() { return files.stream().map(b -> b.fileName).collect(Collectors.joining(" + ")); }
    }

    static Long roundOf(ImportBatch b) { return b.roundId == null ? b.id : b.roundId; }

    /** Newest first. */
    public List<Round> list() {
        Map<Long, List<ImportBatch>> m = new LinkedHashMap<>();
        for (ImportBatch b : batches.findAllByOrderByImportedAtDescIdDesc()) m.computeIfAbsent(roundOf(b), k -> new ArrayList<>()).add(0, b);
        return m.entrySet().stream().map(e -> new Round(e.getKey(), newest(e.getValue()), e.getValue())).toList();
    }

    private List<ImportBatch> newest(List<ImportBatch> oldestFirst) {
        Map<String, ImportBatch> m = new HashMap<>();
        for (ImportBatch b : oldestFirst) m.put(String.valueOf(b.kind), b);
        return m.values().stream().sorted(Comparator.comparingInt((ImportBatch b) -> kinds.all().indexOf(String.valueOf(b.kind))).thenComparing(b -> b.id)).toList();
    }

    /** The round a file belongs to; null = the newest. */
    public Optional<Round> of(Long batchId) {
        List<Round> l = list();
        return batchId == null ? l.stream().findFirst() : l.stream().filter(r -> r.all.stream().anyMatch(b -> b.id.equals(batchId))).findFirst();
    }

    /** Kinds that have not arrived in this round yet. */
    public List<String> missing(Round r) { return r.single() ? List.of() : kinds.all().stream().filter(k -> !r.kinds().contains(k)).toList(); }

    /**
     * The files that together were the full picture just before a moment: the newest of each kind since the last file with everything,
     * and that file itself as long as not every kind has arrived after it.
     */
    public List<ImportBatch> current(Instant before) {
        Map<String, ImportBatch> m = new LinkedHashMap<>();
        for (ImportBatch b : batches.findAllByOrderByImportedAtDescIdDesc()) {
            if (before != null && !b.importedAt.isBefore(before)) continue;
            if (b.kind == null) {
                if (!m.keySet().containsAll(kinds.all()) || m.isEmpty()) m.put("", b);
                break;
            }
            m.putIfAbsent(b.kind, b);
        }
        return new ArrayList<>(m.values());
    }

    /** True when, with this kind, every kind has arrived since the last file with everything. */
    boolean complete(List<ImportBatch> current, String kind) {
        Set<String> have = current.stream().map(b -> b.kind).filter(Objects::nonNull).collect(Collectors.toSet());
        have.add(kind);
        return have.containsAll(kinds.all());
    }

    /** The round a new file joins, or null when it starts a new one. */
    Long join(String kind, String fileName, Instant now, Instant newestDetection) {
        if (kind == null) return null;
        Round r = of(null).orElse(null);
        if (r == null || r.single() || r.start().isBefore(now.minus(ROUND))) return null;
        // HA_Vulns_112026 and HO_Vulns_122026 are not from the same extraction
        String period = period(fileName), other = period(r.files.get(0).fileName);
        if (period != null && other != null && !period.equals(other)) return null;
        ImportBatch same = r.files.stream().filter(b -> kind.equals(b.kind)).findFirst().orElse(null);
        // The same kind again is the next week, unless it holds nothing newer: then it is a corrected copy of this week's file
        if (same != null && (newestDetection == null || same.newestDetection == null || newestDetection.isAfter(same.newestDetection))) return null;
        return r.id;
    }

    /** The date part of a file name: 112026 in HA_Vulns_112026.xlsx */
    static String period(String fileName) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?<!\\d)(\\d{4,8})(?!\\d)").matcher(fileName == null ? "" : fileName);
        return m.find() ? m.group(1) : null;
    }

    // ------------------------------------------------------------------ comparing

    /** found: what the new files hold. gone: what the older ones held and the new ones should still have, but do not. before: ids in the older files. */
    public record Diff(List<FindingOccurrence> found, List<Finding> gone, Set<Long> before) {}

    /** kind null = every kind. siblings: files of the same round; a finding that only moved to another kind is not gone. */
    public Diff diff(List<ImportBatch> files, List<ImportBatch> older, List<ImportBatch> siblings, String kind) {
        Map<Long, FindingOccurrence> cur = new LinkedHashMap<>();
        for (ImportBatch b : files) if (kind == null || b.kind == null || kind.equals(b.kind)) {
            for (FindingOccurrence o : occurrences.inBatch(b.id)) if (kind == null || kind.equals(kindOf(o))) cur.putIfAbsent(o.finding.id, o);
        }
        Set<Long> still = new HashSet<>(cur.keySet());
        for (ImportBatch b : siblings) if (!files.contains(b) || kind != null) still.addAll(occurrences.findingIdsInBatch(b.id));
        Set<String> covered = files.stream().map(b -> b.kind).filter(Objects::nonNull).collect(Collectors.toSet());
        boolean everything = files.stream().anyMatch(b -> b.kind == null) || (!covered.isEmpty() && covered.containsAll(kinds.all()));
        Map<Long, Finding> gone = new LinkedHashMap<>();
        Set<Long> before = new HashSet<>();
        for (ImportBatch b : older) for (FindingOccurrence o : occurrences.inBatch(b.id)) {
            before.add(o.finding.id);
            String k = kindOf(o);
            if (still.contains(o.finding.id) || (kind != null && !kind.equals(k))) continue;
            if (everything || (k != null && covered.contains(k))) gone.putIfAbsent(o.finding.id, o.finding);
        }
        return new Diff(new ArrayList<>(cur.values()), new ArrayList<>(gone.values()), before);
    }

    static String kindOf(FindingOccurrence o) { return o.fileKind != null ? o.fileKind : o.batch.kind; }
}

package com.rhsa.manager.web;

import com.rhsa.manager.alerts.*;
import com.rhsa.manager.audit.AuditService;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.history.HostEvent;
import com.rhsa.manager.history.HostEventRepository;
import com.rhsa.manager.ingest.Rounds;
import com.rhsa.manager.live.LiveTracker;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.updates.PendingUpdate;
import com.rhsa.manager.updates.PendingUpdateRepository;
import com.rhsa.manager.web.Dtos.*;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/** The live fleet, the history of each VM, the weekly rematch, and what does not look right. */
@RestController
@RequestMapping("/api")
public class FleetController {
    private final HostRepository hosts;
    private final FindingRepository findings;
    private final FindingOccurrenceRepository occurrences;
    private final ImportBatchRepository batches;
    private final HostEventRepository events;
    private final AlertRepository alerts;
    private final PendingUpdateRepository updates;
    private final LiveTracker live;
    private final FindingMapper mapper;
    private final Rounds rounds;
    private final AuditService audit;

    public FleetController(HostRepository hosts, FindingRepository findings, FindingOccurrenceRepository occurrences, ImportBatchRepository batches,
                           HostEventRepository events, AlertRepository alerts, PendingUpdateRepository updates, LiveTracker live, FindingMapper mapper, AuditService audit, Rounds rounds) {
        this.rounds = rounds;
        this.hosts = hosts;
        this.findings = findings;
        this.occurrences = occurrences;
        this.batches = batches;
        this.events = events;
        this.alerts = alerts;
        this.updates = updates;
        this.live = live;
        this.mapper = mapper;
        this.audit = audit;
    }

    // ------------------------------------------------------------------ live fleet

    /** state: MANUAL (a person has to check it and did not yet), NOACCESS, OPEN, REVIEW, REBOOT, OK or UNKNOWN (never checked). worst: highest severity still open. */
    public record Vm(Long id, String ip, String name, String trigram, String env, String app, String state, long open, long fixed, String worst, long alerts,
                     Integer updates, boolean kernelUpdate, Boolean reboot, Instant checkedAt, boolean byHand) {}

    @GetMapping("/fleet")
    @Transactional(readOnly = true)
    public List<Vm> fleet() {
        Map<Long, long[]> n = new HashMap<>(); // open, review, reboot, fixed
        for (Object[] r : findings.statusPerHost()) {
            long[] c = n.computeIfAbsent((Long) r[0], k -> new long[4]);
            switch ((FindingStatus) r[1]) {
                case OPEN, PATCH_FAILED -> c[0] += (Long) r[2];
                case NEEDS_REVIEW -> c[1] += (Long) r[2];
                case PATCHED_PENDING_REBOOT -> c[2] += (Long) r[2];
                case PATCHED_VERIFIED, FALSE_POSITIVE -> c[3] += (Long) r[2];
                default -> { }
            }
        }
        Map<Long, String> worst = new HashMap<>();
        for (Object[] r : findings.worstPerHost()) worst.put((Long) r[0], (String) r[1]);
        Map<Long, Long> wrong = new HashMap<>();
        for (Object[] r : alerts.openPerHost()) wrong.put((Long) r[0], (Long) r[1]);
        return hosts.findAll(Sort.by("trigram", "env", "ip")).stream().map(h -> {
            long[] c = n.getOrDefault(h.id, new long[4]);
            boolean person = h.accessStatus == AccessStatus.MANUAL_ONLY;
            boolean noAccess = !person && h.accessStatus != AccessStatus.OK && h.accessStatus != AccessStatus.UNKNOWN;
            String state = person && c[0] > 0 ? "MANUAL" : noAccess ? "NOACCESS" : h.lastCheckAt == null ? "UNKNOWN" : c[0] > 0 ? "OPEN" : c[2] > 0 ? "REBOOT" : c[1] > 0 ? "REVIEW" : "OK";
            return new Vm(h.id, h.ip, h.hostname == null ? h.ip : h.hostname, h.trigram, h.env, h.application, state, c[0], c[3], worst.get(h.id),
                    wrong.getOrDefault(h.id, 0L), h.updatesTotal, h.kernelUpdate != null, h.rebootRequired, h.lastCheckAt, person);
        }).toList();
    }

    @GetMapping("/live")
    public LiveTracker.State live(@RequestParam(defaultValue = "0") long since) { return live.state(since); }

    // ------------------------------------------------------------------ history of one VM

    public record EventDto(Instant at, String type, String advisory, String severity, String detail, Long findingId, Long hostId) {}
    public record HistoryFile(Long id, String fileName, Instant importedAt) {}
    /** atImport / atEnd: status on the server when the file arrived and when the next one arrived (for the newest file: now) */
    public record Cell(String atImport, String atEnd, Instant lastDetected, boolean firstTime) {}
    public record HistoryRow(Long findingId, String advisory, String title, String severity, String category, String status, Instant fixedAt, Integer timesReturned, List<Cell> cells) {}
    public record HostHistory(List<HistoryFile> files, List<HistoryRow> rows, List<EventDto> events) {}

    @GetMapping("/hosts/{id}/history")
    @Transactional(readOnly = true)
    public HostHistory history(@PathVariable Long id) {
        Host h = hosts.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        // One column per week, also when the week came as several files
        List<Rounds.Round> files = new ArrayList<>(rounds.list().stream().limit(12).toList());
        Collections.reverse(files);
        Map<Long, Integer> col = new HashMap<>();
        for (int i = 0; i < files.size(); i++) for (ImportBatch b : files.get(i).all()) col.put(b.id, i);
        Map<Long, Cell[]> cells = new HashMap<>();
        for (FindingOccurrence o : occurrences.forHost(id)) {
            Integer c = col.get(o.batch.id);
            if (c == null) continue;
            boolean newest = c == files.size() - 1;
            cells.computeIfAbsent(o.finding.id, k -> new Cell[files.size()])[c] =
                    new Cell(o.statusAtImport, newest || o.statusAtEnd == null ? o.finding.status.name() : o.statusAtEnd, o.lastDetected, Boolean.TRUE.equals(o.firstTime));
        }
        List<HistoryRow> rows = findings.findByHost(h).stream()
                .sorted(Comparator.comparing((Finding f) -> f.status.isClosed()).thenComparing(f -> f.severity == null ? "" : f.severity, Comparator.reverseOrder()).thenComparing(f -> f.advisory.rhsaId))
                .map(f -> new HistoryRow(f.id, f.advisory.rhsaId, f.title, f.severity, f.cat().name(), f.status.name(), f.lastFixedAt == null ? f.patchedAt : f.lastFixedAt, f.timesReturned,
                        Arrays.asList(cells.getOrDefault(f.id, new Cell[files.size()])))).toList();
        return new HostHistory(files.stream().map(b -> new HistoryFile(b.files().get(0).id, b.name(), b.start())).toList(), rows,
                events.findByHostIdOrderByAtDescIdDesc(id, PageRequest.of(0, 1000)).stream().map(FleetController::dto).toList());
    }

    private static EventDto dto(HostEvent e) { return new EventDto(e.at, e.type, e.advisory, e.severity, e.detail, e.findingId, e.hostId); }

    // ------------------------------------------------------------------ updates dnf/yum offers

    public record UpdateDto(String name, String arch, String installed, String available, String repo, String kind, String advisories) {}
    public record TopUpdate(String name, String available, String kind, long servers) {}

    @GetMapping("/hosts/{id}/updates")
    public List<UpdateDto> updates(@PathVariable Long id) {
        List<String> order = List.of("KERNEL", "SECURITY", "OTHER");
        return updates.findByHostIdOrderByKindAscNameAsc(id).stream().sorted(Comparator.comparingInt((PendingUpdate u) -> order.indexOf(u.kind)).thenComparing(u -> u.name))
                .map(u -> new UpdateDto(u.name, u.arch, u.installed, u.available, u.repo, u.kind, u.advisories)).toList();
    }

    @GetMapping("/updates/top")
    public List<TopUpdate> topUpdates() {
        return updates.topPackages(PageRequest.of(0, 50)).stream().map(r -> new TopUpdate((String) r[0], (String) r[1], (String) r[2], (Long) r[3])).toList();
    }

    // ------------------------------------------------------------------ the new weekly file against what we know

    /**
     * Every finding of the new file and of the one before it is in exactly one group.
     * CONFIRMED: fixed and gone. GONE_NOT_FIXED: gone, but the server still has it. GONE_UNCHECKED: gone, not known on the server.
     * STILL_REPORTED: was fixed before this file arrived and is in it all the same. FIXED_SINCE: fixed after this file arrived.
     * NEW: never seen before. BACK: not in the previous file, but in an older one. STILL_OPEN: in both files.
     */
    static final List<String> GROUPS = List.of("NEW", "BACK", "STILL_OPEN", "FIXED_SINCE", "STILL_REPORTED", "CONFIRMED", "GONE_NOT_FIXED", "GONE_UNCHECKED");

    /** file and previous: id and name of the two weeks. kinds: how much each file of this week holds. missing: files that did not arrive yet. */
    public record Rematch(ImportDto file, ImportDto previous, List<ImportDto> files, List<String> missing, Map<String, Long> counts, List<PlaceCount> places) {}
    public record PlaceCount(String trigram, String env, long servers, long open, long fixed, long alerts) {}
    private record Matched(Finding f, String group) {}

    @GetMapping("/rematch")
    @Transactional(readOnly = true)
    public Rematch rematch(@RequestParam(required = false) Long file, @RequestParam(required = false) Long base, @RequestParam(required = false) String kind) {
        Pair b = pair(file, base);
        if (b == null) return new Rematch(null, null, List.of(), List.of(), Map.of(), List.of());
        Map<String, Long> counts = new LinkedHashMap<>();
        for (String g : GROUPS) counts.put(g, 0L);
        for (Matched m : match(b, blank(kind))) counts.merge(m.group, 1L, Long::sum);
        Map<String, long[]> places = new TreeMap<>();
        for (Vm v : fleet()) {
            long[] c = places.computeIfAbsent((v.trigram == null ? "" : v.trigram) + "\t" + (v.env == null ? "" : v.env), k -> new long[4]);
            c[0]++; c[1] += v.open; c[2] += v.fixed; c[3] += v.alerts;
        }
        return new Rematch(week(b.week.files()), b.older.isEmpty() ? null : week(b.older), b.week.files().stream().map(ImportDto::of).toList(), rounds.missing(b.week), counts, places.entrySet().stream().map(e -> {
            String[] k = e.getKey().split("\t", -1);
            long[] c = e.getValue();
            return new PlaceCount(k[0].isEmpty() ? null : k[0], k[1].isEmpty() ? null : k[1], c[0], c[1], c[2], c[3]);
        }).toList());
    }

    @GetMapping("/rematch/{group}")
    @Transactional(readOnly = true)
    public PageDto<FindingDto> rematchList(@PathVariable String group, @RequestParam(required = false) Long file, @RequestParam(required = false) Long base,
                                           @RequestParam(required = false) String kind, @RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "50") int size) {
        if (!GROUPS.contains(group)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown group " + group);
        Pair b = pair(file, base);
        if (b == null) return new PageDto<>(List.of(), 0, page, size);
        String s = q.trim().toLowerCase(Locale.ROOT);
        List<Finding> l = match(b, blank(kind)).stream().filter(m -> m.group.equals(group)).map(m -> m.f).filter(f -> FilesController.matches(f, s))
                .sorted(Comparator.comparing((Finding f) -> f.severity == null ? "" : f.severity).reversed().thenComparing(f -> f.host.ip)).toList();
        int n = Math.min(Math.max(size, 1), 500), from = Math.min(Math.max(page, 0) * n, l.size());
        Instant now = Instant.now();
        return new PageDto<>(l.subList(from, Math.min(from + n, l.size())).stream().map(f -> mapper.toDto(f, now)).toList(), l.size(), page, n);
    }

    private record Pair(Rounds.Round week, List<ImportBatch> older) {}

    /** file, base: any file of the two weeks. Without base: everything that was known just before that week. */
    private Pair pair(Long file, Long base) {
        Rounds.Round w = rounds.of(file).orElse(null);
        if (w == null && file != null) throw new ResponseStatusException(HttpStatus.NOT_FOUND, "No such file");
        return w == null ? null : new Pair(w, base != null ? rounds.of(base).map(Rounds.Round::files).orElse(List.of()) : rounds.current(w.start()));
    }

    /** One entry for a week of several files */
    private static ImportDto week(List<ImportBatch> files) {
        if (files.size() == 1) return ImportDto.of(files.get(0));
        ImportBatch w = new ImportBatch(), first = files.stream().min(Comparator.comparing(b -> b.importedAt)).orElseThrow();
        w.id = first.id;
        w.roundId = first.roundId;
        w.importedAt = first.importedAt;
        w.fileName = files.stream().map(b -> b.fileName).collect(Collectors.joining(" + "));
        return ImportDto.of(w);
    }

    private List<Matched> match(Pair p, String kind) {
        List<Matched> out = new ArrayList<>();
        Rounds.Diff d = rounds.diff(p.week.files(), p.older, p.week.files(), kind);
        for (FindingOccurrence o : d.found()) {
            Finding f = o.finding;
            FindingStatus then = o.statusAtEnd == null ? f.status : FindingStatus.valueOf(o.statusAtEnd); // an older file: how it stood at the end of its week
            String g;
            if (fixed(then)) g = o.statusAtImport != null && fixed(FindingStatus.valueOf(o.statusAtImport)) ? "STILL_REPORTED" : "FIXED_SINCE";
            else g = Boolean.TRUE.equals(o.firstTime) ? "NEW" : d.before().contains(f.id) || p.older.isEmpty() ? "STILL_OPEN" : "BACK";
            out.add(new Matched(f, g));
        }
        for (Finding f : d.gone()) {
            boolean seen = f.lastCheckedAt != null && f.host.accessStatus != AccessStatus.MANUAL_ONLY; // a server without SSH was never looked at
            out.add(new Matched(f, fixed(f.status) ? "CONFIRMED" : seen && (f.status == FindingStatus.OPEN || f.status == FindingStatus.PATCH_FAILED) ? "GONE_NOT_FIXED" : "GONE_UNCHECKED"));
        }
        return out;
    }

    private static boolean fixed(FindingStatus s) { return s.isClosed() || s == FindingStatus.PATCHED_PENDING_REBOOT; }

    // ------------------------------------------------------------------ does not look right

    public record AlertDto(Long id, String type, String level, String status, String detail, Instant firstAt, Instant lastAt, String note, String acknowledgedBy,
                           Long hostId, String ip, String hostname, String trigram, String env, Long findingId, String advisory, String title, String severity) {}
    public record AlertGroup(String type, String level, String title, String explain, long open, long acknowledged, long servers) {}
    public record Ack(List<Long> ids, String type, String note, boolean reopen) {}

    @GetMapping("/alerts/groups")
    public List<AlertGroup> alertGroups() {
        Map<String, long[]> n = new HashMap<>();
        for (Object[] r : alerts.counts()) {
            long[] c = n.computeIfAbsent((String) r[0], k -> new long[3]);
            if ("OPEN".equals(r[1])) { c[0] = (Long) r[2]; c[2] = (Long) r[3]; } else c[1] = (Long) r[2];
        }
        return Arrays.stream(AlertType.values()).map(t -> {
            long[] c = n.getOrDefault(t.name(), new long[3]);
            return new AlertGroup(t.name(), t.level, t.title, t.explain, c[0], c[1], c[2]);
        }).toList();
    }

    @GetMapping("/alerts")
    @Transactional(readOnly = true)
    public PageDto<AlertDto> alerts(@RequestParam(defaultValue = "OPEN") String status, @RequestParam(required = false) String type,
                                    @RequestParam(required = false) String trigram, @RequestParam(required = false) String env,
                                    @RequestParam(defaultValue = "") String q, @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "50") int size) {
        // HIGH, WARN, INFO happen to be in alphabetical order
        Page<Alert> p = alerts.search(status, blank(type), blank(trigram), blank(env), q.trim(), PageRequest.of(page, Math.min(size, 500), Sort.by(Sort.Order.asc("level"), Sort.Order.desc("firstAt"), Sort.Order.asc("id"))));
        return new PageDto<>(p.getContent().stream().map(FleetController::dto).toList(), p.getTotalElements(), page, size);
    }

    @GetMapping("/hosts/{id}/alerts")
    @Transactional(readOnly = true)
    public List<AlertDto> hostAlerts(@PathVariable Long id) { return alerts.findTop200ByHostIdOrderByLastAtDesc(id).stream().map(FleetController::dto).toList(); }

    private static AlertDto dto(Alert a) {
        Finding f = a.finding;
        return new AlertDto(a.id, a.type, a.level, a.status, a.detail, a.firstAt, a.lastAt, a.note, a.acknowledgedBy, a.host.id, a.host.ip, a.host.hostname, a.host.trigram, a.host.env,
                f == null ? null : f.id, f == null ? null : f.advisory.rhsaId, f == null ? null : f.title, f == null ? null : f.severity);
    }

    /** A person has looked at it: it stays quiet until its reason is gone. */
    @PostMapping("/alerts/acknowledge")
    @Transactional
    public Message acknowledge(@RequestBody Ack a) {
        if (a.ids() == null || a.ids().isEmpty()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Nothing selected");
        if (!a.reopen() && (a.note() == null || a.note().isBlank())) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Write a short note, so the team knows why this is fine");
        int n = 0;
        for (Alert x : alerts.findAllById(a.ids())) {
            if (x.status.equals("RESOLVED")) continue;
            x.status = a.reopen() ? "OPEN" : "ACKNOWLEDGED";
            x.acknowledgedBy = a.reopen() ? null : AuditService.currentUser();
            x.note = a.reopen() ? x.note : a.note().length() > 1000 ? a.note().substring(0, 1000) : a.note();
            n++;
        }
        audit.record(a.reopen() ? "ALERT_REOPENED" : "ALERT_SEEN", n + " alerts", a.ids().stream().limit(100).map(String::valueOf).collect(Collectors.joining(",")) + (a.note() == null ? "" : ": " + a.note()));
        return new Message(n + (n == 1 ? " result" : " results") + (a.reopen() ? " opened again" : " marked as checked"));
    }

    private static String blank(String s) { return s == null || s.isBlank() ? null : s; }
}

package com.rhsa.manager.web;

import com.rhsa.manager.audit.AuditService;
import com.rhsa.manager.catalog.CatalogService;
import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.fleet.PlacementService;
import com.rhsa.manager.ingest.QualysCsvParser;
import com.rhsa.manager.jobs.JobOrchestrator;
import com.rhsa.manager.manual.ManualService;
import com.rhsa.manager.patch.PatchGroups;
import com.rhsa.manager.proof.ProofService;
import com.rhsa.manager.report.ReportService;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.rules.RuleService;
import com.rhsa.manager.scan.ComponentRepository;
import com.rhsa.manager.ssh.MinaSshConnector;
import com.rhsa.manager.web.Dtos.*;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.*;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api")
public class ApiController {

    private final HostRepository hosts;
    private final FindingRepository findings;
    private final ManualTaskRepository manual;
    private final SshAttemptRepository attempts;
    private final JobRunRepository runs;
    private final ImportBatchRepository imports;
    private final AuditEventRepository audits;
    private final JobOrchestrator jobs;
    private final ReportService reports;
    private final PatchGroups groups;
    private final AuditService audit;
    private final AppProperties props;
    private final FindingMapper mapper;
    private final ProofService proofs;
    private final RuleService rules;
    private final CatalogService catalog;
    private final ComponentRepository components;
    private final HostBuildRepository builds;
    private final MinaSshConnector ssh;
    private final PlacementService placement;
    private final com.rhsa.manager.history.HistoryService history;
    private final boolean demo;

    private final com.rhsa.manager.ingest.FileKinds kinds;
    private final com.rhsa.manager.fleet.ReachService reach;
    private final com.rhsa.manager.alerts.AlertService alerts;
    private final com.rhsa.manager.login.WsoLogin login;

    public ApiController(HostRepository hosts, FindingRepository findings, ManualTaskRepository manual,
                         SshAttemptRepository attempts, JobRunRepository runs, ImportBatchRepository imports,
                         AuditEventRepository audits, JobOrchestrator jobs, ReportService reports, PatchGroups groups,
                         AuditService audit, AppProperties props, FindingMapper mapper, ProofService proofs,
                         RuleService rules, CatalogService catalog, ComponentRepository components, HostBuildRepository builds,
                         MinaSshConnector ssh, PlacementService placement,
                         com.rhsa.manager.history.HistoryService history,
                         @org.springframework.beans.factory.annotation.Value("${rhsa.demo:false}") boolean demo,
                         com.rhsa.manager.ingest.FileKinds kinds, com.rhsa.manager.fleet.ReachService reach, com.rhsa.manager.alerts.AlertService alerts,
                         com.rhsa.manager.login.WsoLogin login) {
        this.login = login;
        this.kinds = kinds;
        this.reach = reach;
        this.alerts = alerts;
        this.history = history;
        this.demo = demo;
        this.placement = placement;
        this.hosts = hosts;
        this.findings = findings;
        this.manual = manual;
        this.attempts = attempts;
        this.runs = runs;
        this.imports = imports;
        this.audits = audits;
        this.jobs = jobs;
        this.reports = reports;
        this.groups = groups;
        this.audit = audit;
        this.props = props;
        this.mapper = mapper;
        this.proofs = proofs;
        this.rules = rules;
        this.catalog = catalog;
        this.components = components;
        this.builds = builds;
        this.ssh = ssh;
    }

    @GetMapping("/me")
    public Map<String, Object> me(org.springframework.security.core.Authentication a) {
        return Map.of("user", a.getName(), "admin", login.isAdmin(a), "wso", a.getPrincipal() instanceof org.springframework.security.oauth2.core.oidc.user.OidcUser, "demo", demo, "fileKinds", kinds.all());
    }

    // ---------------------------------------------------------------- dashboard

    @GetMapping("/dashboard")
    @Transactional(readOnly = true)
    public Dashboard dashboard() {
        List<Finding> all = findings.findAll();
        Map<String, Long> summary = reports.summarize(all, Instant.now());
        Map<String, Long> access = new LinkedHashMap<>();
        for (AccessStatus s : AccessStatus.values()) access.put(s.name(), hosts.countByAccessStatus(s));
        Map<String, Long> sev = new TreeMap<>(Comparator.reverseOrder());
        for (Object[] r : findings.countBySeverity(EnumSet.of(FindingStatus.OPEN, FindingStatus.PATCH_FAILED,
                FindingStatus.NEEDS_REVIEW, FindingStatus.EXCEPTION, FindingStatus.PATCHED_PENDING_REBOOT))) {
            sev.put(r[0] == null ? "?" : r[0].toString(), (Long) r[1]);
        }
        List<GroupDto> g = groups.all().stream().map(x -> new GroupDto(x.getName(), x.isAutoPatch(), x.isAutoReboot(),
                groups.windowsOf(x.getName()), x.getIpPrefix(), x.getHostnamePattern(), x.getTrigram(), x.getEnv())).toList();
        return new Dashboard(summary, access, sev, imports.findFirstByOrderByImportedAtDesc().map(ImportDto::of).orElse(null),
                runs.findTop100ByOrderByStartedAtDesc().stream().limit(8).map(RunDto::of).toList(),
                jobs.isFleetBusy(), g, areas(), missingCount(all), catalog.totals());
    }

    private int missingCount(List<Finding> all) {
        return (int) all.stream().filter(f -> !f.isRhsa() && f.status == FindingStatus.NEEDS_REVIEW && rules.match(f) == null)
                .map(f -> f.qid).distinct().count();
    }

    private List<AreaDto> areas() {
        Map<String, long[]> m = new TreeMap<>();
        for (Object[] r : findings.countByCategoryAndStatus()) {
            FindingStatus s = (FindingStatus) r[1];
            long[] c = m.computeIfAbsent(r[0] == null ? "RHEL" : r[0].toString(), k -> new long[3]);
            c[s.isClosed() ? 0 : s == FindingStatus.OPEN || s == FindingStatus.PATCH_FAILED ? 1 : 2] += (Long) r[2];
        }
        return m.entrySet().stream().map(e -> new AreaDto(e.getKey(), e.getValue()[0], e.getValue()[1], e.getValue()[2])).toList();
    }

    // ---------------------------------------------------------------- findings

    @GetMapping("/findings")
    public PageDto<FindingDto> findings(@RequestParam(required = false) FindingStatus status,
                                        @RequestParam(required = false) String severity,
                                        @RequestParam(required = false) String category,
                                        @RequestParam(required = false) Long hostId,
                                        @RequestParam(required = false) String trigram,
                                        @RequestParam(required = false) String env,
                                        @RequestParam(required = false) String kind,
                                        @RequestParam(defaultValue = "") String q,
                                        @RequestParam(defaultValue = "0") int page,
                                        @RequestParam(defaultValue = "50") int size) {
        Page<Finding> p = findings.search(status, blankToNull(severity), blankToNull(category), hostId, blankToNull(trigram), blankToNull(env), blankToNull(kind), q.trim(),
                PageRequest.of(page, Math.min(size, 500), Sort.by(Sort.Order.desc("severity"), Sort.Order.asc("host.ip"))));
        Instant now = Instant.now();
        return new PageDto<>(p.getContent().stream().map(f -> toDto(f, now)).toList(), p.getTotalElements(), page, size);
    }

    /** Every check, patch and decision ever recorded for one finding, oldest first. */
    @GetMapping("/findings/{id}/proof")
    @Transactional(readOnly = true)
    public ProofHistory proof(@PathVariable Long id) {
        var list = proofs.history(id);
        return new ProofHistory(ProofService.intact(list), list.stream().map(ProofDto::of).toList());
    }

    @PatchMapping("/findings/{id}")
    @Transactional
    public FindingDto updateFinding(@PathVariable Long id, @RequestBody FindingUpdate u) {
        Finding f = findings.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        List<String> changes = new ArrayList<>();
        if (u.status() != null && u.status() != f.status) {
            if (!EnumSet.of(FindingStatus.OPEN, FindingStatus.EXCEPTION, FindingStatus.FALSE_POSITIVE).contains(u.status())) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "Only OPEN, EXCEPTION or FALSE_POSITIVE can be set by hand; patched statuses come from verification.");
            }
            String plan = u.actionPlan() != null ? u.actionPlan() : f.actionPlan;
            if (u.status() == FindingStatus.EXCEPTION && (plan == null || plan.isBlank()
                    || (u.targetDate() == null && f.targetDate == null))) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "An exception needs an action plan and a target date.");
            }
            changes.add("status " + f.status + " -> " + u.status());
            FindingStatus was = f.status;
            f.status = u.status();
            f.statusNote = u.statusNote() != null && !u.statusNote().isBlank() ? u.statusNote()
                    : "set by " + AuditService.currentUser();
            com.rhsa.manager.history.HistoryService.Log l = history.log(Instant.now());
            l.add(com.rhsa.manager.history.HostEvent.Type.DECISION, f, AuditService.currentUser() + ": " + was + " -> " + u.status() + ". " + f.statusNote);
            history.save(l);
            proofs.decision(f, u.status().name(), AuditService.currentUser(), was + " -> " + u.status() + "\nReason: " + f.statusNote
                    + (plan == null ? "" : "\nPlan of action: " + plan)
                    + (u.targetDate() != null ? "\nTarget date: " + u.targetDate() : f.targetDate != null ? "\nTarget date: " + f.targetDate : ""));
        }
        if (u.owner() != null && !Objects.equals(u.owner(), f.owner)) { changes.add("owner=" + u.owner()); f.owner = blankToNull(u.owner()); }
        if (u.actionPlan() != null && !Objects.equals(u.actionPlan(), f.actionPlan)) { changes.add("action plan"); f.actionPlan = blankToNull(u.actionPlan()); }
        if (u.targetDate() != null && !Objects.equals(u.targetDate(), f.targetDate)) { changes.add("target=" + u.targetDate()); f.targetDate = u.targetDate(); }
        if (!changes.isEmpty()) audit.record("FINDING_UPDATE", f.host.ip + " " + f.advisory.rhsaId, String.join("; ", changes));
        return toDto(f, Instant.now());
    }

    private FindingDto toDto(Finding f, Instant now) { return mapper.toDto(f, now); }

    // ---------------------------------------------------------------- hosts

    @GetMapping("/hosts")
    public PageDto<HostDto> hosts(@RequestParam(defaultValue = "") String q,
                                  @RequestParam(required = false) AccessStatus access,
                                  @RequestParam(required = false) String group,
                                  @RequestParam(required = false) String trigram,
                                  @RequestParam(required = false) String env,
                                  @RequestParam(defaultValue = "0") int page,
                                  @RequestParam(defaultValue = "50") int size) {
        Page<Host> p = hosts.search(q.trim(), access, blankToNull(group), blankToNull(trigram), blankToNull(env), PageRequest.of(page, Math.min(size, 500), Sort.by("ip")));
        return new PageDto<>(p.getContent().stream().map(HostDto::of).toList(), p.getTotalElements(), page, size);
    }

    @GetMapping("/hosts/{id}")
    public HostDetail host(@PathVariable Long id) {
        Host h = hosts.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        Instant now = Instant.now();
        return new HostDetail(HostDto.of(h),
                findings.findByHost(h).stream().map(f -> toDto(f, now)).toList(),
                attempts.findTop50ByHostIdOrderByAtDesc(id).stream().map(AttemptDto::of).toList(),
                manual.findByHostIdAndStatusIn(id, EnumSet.allOf(ManualStatus.class)).stream().map(ManualDto::of).toList(),
                components.findByHostIdOrderByTypeAscNameAsc(id).stream().map(ComponentDto::of).toList(),
                builds.findTop20ByHostIdOrderByFirstSeenDesc(id).stream().map(BuildDto::of).toList());
    }

    /** A rebuilt server shows a new SSH host key. A person confirms the rebuild here; the new key is stored on the next login. */
    @PostMapping("/hosts/{id}/accept-host-key")
    public ResponseEntity<Message> acceptHostKey(@PathVariable Long id) {
        Host h = hosts.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        if (jobs.isFleetBusy()) return busy();
        ssh.approveNewHostKey(h.ip);
        audit.record("HOST_KEY_APPROVED", h.ip, "new host key accepted for the next connection");
        if (!jobs.startVerify(List.of(id), AuditService.currentUser())) return busy();
        return ResponseEntity.accepted().body(new Message("New host key accepted, checking " + h.ip));
    }

    @PostMapping("/hosts/qualys-scan")
    public ResponseEntity<Message> qualysScan(@RequestBody HostIds body) {
        requireIds(body);
        if (!jobs.startQualysScan(body.hostIds(), AuditService.currentUser())) return busy();
        audit.record("QUALYS_SCAN", body.hostIds().size() + " hosts", ids(body));
        return ResponseEntity.accepted().body(new Message("Qualys agent scan started on " + body.hostIds().size() + " host(s). Results arrive with the next Qualys CSV."));
    }

    @PatchMapping("/hosts/{id}")
    @Transactional
    public HostDto updateHost(@PathVariable Long id, @RequestBody HostUpdate u) {
        Host h = hosts.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        boolean admin = login.isAdmin(org.springframework.security.core.context.SecurityContextHolder.getContext().getAuthentication());
        String groupBefore = h.groupName;
        if (u.groupName() != null) {
            if (!admin) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only an administrator can change the patch group: it decides when a server is patched and rebooted");
            if (u.groupName().isBlank()) {
                h.groupOverride = false;
                h.groupName = groups.resolve(h);
            } else {
                if (groups.group(u.groupName()).isEmpty()) {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown group " + u.groupName());
                }
                h.groupOverride = true;
                h.groupName = u.groupName();
            }
            audit.record("HOST_GROUP", h.ip, "group=" + h.groupName + (h.groupOverride ? " (manual)" : " (rules)"));
        }
        if (u.sshMode() != null) {
            // An exception to the rule in the settings, so the same right is needed
            if (!admin) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Only an administrator can change how a server is reached");
            sshMode(h, u.sshMode());
        }
        if (u.trigram() != null || u.env() != null) {
            String t = PlacementService.trigramName(u.trigram()), e = PlacementService.envName(u.env());
            if (t == null && e == null) {
                h.placementSource = null; // back to the weekly file and the host name rules
                placement.place(h, null, null, null);
            } else {
                h.trigram = t;
                h.env = e;
                h.placementSource = "MANUAL";
            }
            if (!h.groupOverride) h.groupName = groups.resolve(h);
            // A place can belong to a group that patches by itself. The exception rolls everything back.
            if (!admin && !Objects.equals(groupBefore, h.groupName)) throw new ResponseStatusException(HttpStatus.FORBIDDEN, "This would move the server to the patch group \"" + h.groupName + "\". Only an administrator can do that");
            audit.record("HOST_PLACEMENT", h.ip, "trigram=" + h.trigram + ", env=" + h.env);
        }
        return HostDto.of(h);
    }

    private void sshMode(Host h, String mode) {
        String m = mode.isBlank() ? null : mode;
        if (m != null && !Set.of("SSH", "MANUAL").contains(m)) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unknown access " + mode);
        h.sshMode = m;
        reach.apply(h, findings.findByHost(h), true);
        audit.record("HOST_ACCESS", h.ip, m == null ? "by rule" : m.equals("SSH") ? "checked over SSH" : "checked by a person");
    }

    @PostMapping("/hosts/verify")
    public ResponseEntity<Message> verifyHosts(@RequestBody HostIds body) {
        requireIds(body);
        if (!jobs.startVerify(body.hostIds(), AuditService.currentUser())) return busy();
        audit.record("VERIFY", body.hostIds().size() + " hosts", ids(body));
        return ResponseEntity.accepted().body(new Message("Verification started for " + body.hostIds().size() + " host(s)"));
    }

    @PostMapping("/hosts/patch")
    public ResponseEntity<Message> patchHosts(@RequestBody HostIds body) {
        requireIds(body);
        if (body.test()) {
            if (!jobs.startPatchTest(body.hostIds(), AuditService.currentUser(), body.all())) return busy();
            audit.record("PATCH_TEST", body.hostIds().size() + " hosts", ids(body));
            return ResponseEntity.accepted().body(new Message("Dry run started for " + body.hostIds().size() + " host(s). Nothing is installed"));
        }
        if (!jobs.startPatch(body.hostIds(), AuditService.currentUser(), body.all())) return busy();
        audit.record(body.all() ? "PATCH_ALL_SECURITY" : "PATCH", body.hostIds().size() + " hosts", ids(body));
        return ResponseEntity.accepted().body(new Message((body.all() ? "Installing all security fixes on " : "Patching started for ") + body.hostIds().size() + " host(s)"));
    }

    @PostMapping("/jobs/verify-all")
    public ResponseEntity<Message> verifyAll() {
        if (!jobs.startVerifyAll(AuditService.currentUser())) return busy();
        audit.record("VERIFY_ALL", "all hosts", null);
        return ResponseEntity.accepted().body(new Message("Verification of all hosts started"));
    }

    @PostMapping("/jobs/report")
    public RunDto report() {
        audit.record("REPORT", "report", null);
        return RunDto.of(jobs.runReport(AuditService.currentUser()));
    }

    @GetMapping("/runs")
    public List<RunDto> runs() { return runs.findTop100ByOrderByStartedAtDesc().stream().map(RunDto::of).toList(); }

    // ---------------------------------------------------------------- manual checks

    @GetMapping("/manual")
    public List<ManualDto> manual(@RequestParam(defaultValue = "active") String view) {
        List<ManualTask> list = "all".equals(view) ? manual.findAllByOrderByCreatedAtDesc()
                : manual.findByStatusInOrderByCreatedAtDesc(ManualService.ACTIVE);
        return list.stream().limit(5000).map(ManualDto::of).toList();
    }

    @PatchMapping("/manual/{id}")
    @Transactional
    public ManualDto updateManual(@PathVariable Long id, @RequestBody ManualUpdate u) {
        ManualTask t = manual.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        boolean done = false;
        if (u.status() != null && u.status() != t.status) {
            if (u.status() == ManualStatus.AUTO_RESOLVED) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "AUTO_RESOLVED is set by the system");
            t.status = u.status();
            done = u.status() == ManualStatus.DONE;
            t.resolvedAt = done ? Instant.now() : null;
        }
        if (u.assignee() != null) t.assignee = blankToNull(u.assignee());
        if (u.notes() != null) t.notes = u.notes().length() > 4000 ? u.notes().substring(0, 4000) : u.notes();
        t.updatedAt = Instant.now();
        boolean byPerson = t.reason == ManualReason.NO_SSH;
        if (byPerson) fixedByPerson(t, u);
        t = manual.save(t);
        audit.record("MANUAL_UPDATE", t.host.ip + " " + t.reason, "status=" + t.status + ", assignee=" + t.assignee);
        // A person says it is handled: re-check the server so the finding status reflects reality.
        if (done && !byPerson) jobs.startVerify(List.of(t.host.id), "manual task closed by " + AuditService.currentUser());
        return ManualDto.of(t);
    }

    /** Nobody but the person who logged in can say what was done on a server without SSH access. Name, time and note become the proof. */
    private void fixedByPerson(ManualTask t, ManualUpdate u) {
        List<Finding> all = findings.findByHost(t.host);
        Set<Long> ids = u.fixed() == null ? Set.of() : new HashSet<>(u.fixed());
        List<Finding> fixed = all.stream().filter(f -> ids.contains(f.id) && !f.status.isClosed()).toList();
        if (!fixed.isEmpty()) {
            if (t.notes == null || t.notes.isBlank()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Write in the notes what was done on the server: it is the proof for the report");
            Instant now = Instant.now();
            String who = AuditService.currentUser();
            com.rhsa.manager.history.HistoryService.Log l = history.log(now);
            for (Finding f : fixed) {
                f.status = FindingStatus.PATCHED_VERIFIED;
                f.patchedAt = f.verifiedAt = f.lastFixedAt = f.lastCheckedAt = now;
                f.method = "checked by a person";
                f.reason = "fixed by hand by " + who;
                f.statusNote = cutTo("fixed by hand by " + who + ": " + t.notes, 1000);
                f.evidence = "FIXED BY HAND\nBy " + who + " on " + now + "\nThe app has no SSH access to this server and did not check it itself.\n\n" + t.notes;
                l.add(com.rhsa.manager.history.HostEvent.Type.CHECKED_BY_HAND, f, cutTo(who + ": " + t.notes, 1000));
                proofs.decision(f, "FIXED_BY_HAND", who, "Fixed by hand on the server, not checked by the app\n" + t.notes);
            }
            history.save(l);
            t.host.lastCheckAt = now;
            alerts.evaluate(t.host, all, now);
            audit.record("FIXED_BY_HAND", t.host.ip, fixed.stream().map(f -> f.advisory.rhsaId).collect(Collectors.joining(", ")));
        }
        long left = all.stream().filter(f -> !f.status.isClosed() && f.status != FindingStatus.EXCEPTION).count();
        if (left == 0 && t.status.isActive()) { t.status = ManualStatus.DONE; t.resolvedAt = Instant.now(); }
        if (left > 0 && t.status == ManualStatus.DONE) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, left + (left == 1 ? " vulnerability is" : " vulnerabilities are") + " still open on this server. Tick what you fixed, or make an exception for the rest.");
    }

    private static String cutTo(String s, int n) { return s.length() <= n ? s : s.substring(0, n); }

    @GetMapping(value = "/manual/export", produces = "text/csv")
    public ResponseEntity<String> exportManual() throws IOException {
        StringWriter w = new StringWriter();
        try (CSVPrinter p = new CSVPrinter(w, CSVFormat.DEFAULT.builder().setHeader("IP", "Hostname", "Trigram", "Env", "Reason", "Status",
                "Assignee", "Occurrences", "Created", "Updated", "Details", "Notes").build())) {
            for (ManualTask t : manual.findByStatusInOrderByCreatedAtDesc(ManualService.ACTIVE)) {
                p.printRecord(t.host.ip, t.host.hostname, t.host.trigram, t.host.env, t.reason, t.status, t.assignee, t.occurrences, t.createdAt,
                        t.updatedAt, t.details, t.notes);
            }
        }
        return ResponseEntity.ok().header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=manual-queue.csv").body(w.toString());
    }

    // ---------------------------------------------------------------- imports

    @PostMapping("/imports")
    public ImportDto upload(@RequestParam("file") MultipartFile file, @RequestParam(required = false) String kind) throws Exception {
        if (file.isEmpty()) throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Empty file");
        String name = Optional.ofNullable(file.getOriginalFilename()).map(n -> Path.of(n).getFileName().toString()).orElse("upload.csv").replaceAll("[\\p{Cntrl}]", "");
        try {
            ImportBatch b = jobs.importCsv(file.getBytes(), name, AuditService.currentUser(), kind);
            audit.record("IMPORT", name, b.rhsaRows + " rows, " + b.newFindings + " new findings");
            return ImportDto.of(b);
        } catch (QualysCsvParser.ParseException | IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }


    // ---------------------------------------------------------------- reports

    @GetMapping("/reports")
    public List<ReportFile> reportFiles() throws IOException {
        Path dir = Path.of(props.getReportDir());
        if (!Files.isDirectory(dir)) return List.of();
        try (var s = Files.list(dir)) {
            return s.filter(Files::isRegularFile).map(p -> {
                try {
                    return new ReportFile(p.getFileName().toString(), Files.size(p), Files.getLastModifiedTime(p).toInstant());
                } catch (IOException e) {
                    return null;
                }
            }).filter(Objects::nonNull).sorted(Comparator.comparing(ReportFile::modified).reversed()).limit(200).toList();
        }
    }

    @GetMapping("/reports/{name:.+}")
    public ResponseEntity<Resource> download(@PathVariable String name) {
        if (!name.matches("[A-Za-z0-9._-]+")) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        Path dir = Path.of(props.getReportDir()).toAbsolutePath().normalize();
        Path f = dir.resolve(name).normalize();
        if (!f.startsWith(dir) || !Files.isRegularFile(f)) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        MediaType type = name.endsWith(".csv") ? MediaType.parseMediaType("text/csv")
                : name.endsWith(".zip") ? MediaType.parseMediaType("application/zip")
                : MediaType.parseMediaType("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
        return ResponseEntity.ok().contentType(type)
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + name + "\"")
                .body(new FileSystemResource(f));
    }

    @GetMapping("/audit")
    public List<AuditDto> auditLog() { return audits.findTop200ByOrderByAtDesc().stream().map(AuditDto::of).toList(); }

    // ---------------------------------------------------------------- helpers

    private static ResponseEntity<Message> busy() {
        return ResponseEntity.status(HttpStatus.CONFLICT).body(new Message("Another verify/patch job is running. Try again when it finishes."));
    }

    private static void requireIds(HostIds b) {
        if (b == null || b.hostIds() == null || b.hostIds().isEmpty()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "No hosts selected");
        }
    }

    private static String ids(HostIds b) {
        return b.hostIds().stream().limit(100).map(String::valueOf).collect(Collectors.joining(","));
    }

    private static String blankToNull(String s) { return s == null || s.isBlank() ? null : s.trim(); }
}

package com.rhsa.manager.jobs;

import com.rhsa.manager.catalog.CatalogImport;
import com.rhsa.manager.catalog.CatalogService;
import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.live.LiveTracker;
import com.rhsa.manager.ingest.ImportService;
import com.rhsa.manager.patch.PatchGroups;
import com.rhsa.manager.report.ReportService;
import com.rhsa.manager.repo.FindingRepository;
import com.rhsa.manager.repo.HostRepository;
import com.rhsa.manager.repo.JobRunRepository;
import com.rhsa.manager.verify.HostWorker;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.*;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Runs the jobs (import, verify, patch, report), records each as a JobRun, and makes sure two fleet
 * jobs never work on the servers at the same time.
 */
@Service
public class JobOrchestrator {
    private static final Logger log = LoggerFactory.getLogger(JobOrchestrator.class);
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    private static final Set<String> OK_RESULTS = Set.of("MANUAL_CHECK", "CHECKED", "PATCHED", "NOTHING_TO_PATCH", "QUALYS_SCAN_STARTED", "TEST_OK");

    private final ImportService importer;
    private final HostWorker worker;
    private final ReportService reports;
    private final HostRepository hosts;
    private final FindingRepository findings;
    private final JobRunRepository runs;
    private final PatchGroups groups;
    private final CatalogService catalog;
    private final AppProperties props;
    private final ExecutorService hostWorkers;
    private final LiveTracker live;
    private final com.rhsa.manager.vault.VaultService keys;
    private final com.rhsa.manager.ingest.Rounds rounds;
    private final com.rhsa.manager.manual.ManualService manual;
    private final ExecutorService jobThreads = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "job-runner");
        t.setDaemon(true);
        return t;
    });

    /** Held while a fleet-wide verify or patch run is working on servers. */
    private final AtomicBoolean fleetBusy = new AtomicBoolean(false);
    /** Hosts being worked on right now, so a host is never touched twice at once. */
    private final Set<Long> hostsBusy = ConcurrentHashMap.newKeySet();

    public JobOrchestrator(ImportService importer, HostWorker worker, ReportService reports, HostRepository hosts,
                           FindingRepository findings, JobRunRepository runs, PatchGroups groups, CatalogService catalog, AppProperties props,
                           ExecutorService hostWorkers, LiveTracker live, com.rhsa.manager.vault.VaultService keys, com.rhsa.manager.ingest.Rounds rounds,
                           com.rhsa.manager.manual.ManualService manual) {
        this.manual = manual;
        this.rounds = rounds;
        this.live = live;
        this.keys = keys;
        this.importer = importer;
        this.worker = worker;
        this.reports = reports;
        this.hosts = hosts;
        this.findings = findings;
        this.runs = runs;
        this.groups = groups;
        this.catalog = catalog;
        this.props = props;
        this.hostWorkers = hostWorkers;
    }

    @PreDestroy
    void shutdown() { jobThreads.shutdownNow(); later.shutdownNow(); }

    public boolean isFleetBusy() { return fleetBusy.get(); }

    // ------------------------------------------------------------------ import

    public ImportBatch importCsv(byte[] bytes, String fileName, String user) throws Exception { return importCsv(bytes, fileName, user, null); }

    /** Files are matched one after the other, also when several people or the inbox bring them at the same time. */
    public synchronized ImportBatch importCsv(byte[] bytes, String fileName, String user, String kind) throws Exception {
        JobRun run = start(JobType.IMPORT, user);
        try {
            ImportBatch b = importer.importCsv(bytes, fileName, user, kind);
            finish(run, JobStatus.SUCCESS, fileName + (b.kind == null ? "" : " (" + b.kind + ")") + ": " + b.hosts + " hosts, " + b.rhsaRows + " rows, "
                    + b.newFindings + " new findings, " + b.goneFromScan + " no longer in scan"
                    + (b.byHand != null && b.byHand > 0 ? ", " + b.byHand + " servers sent to the manual checks" : "")
                    + (b.warnings == null || b.warnings.isBlank() ? "" : ". " + b.warnings));
            if (props.isVerifyAfterImport()) checkSoon(b);
            return b;
        } catch (Exception e) {
            finish(run, JobStatus.FAILED, fileName + ": " + e.getMessage());
            throw e;
        }
    }

    /** The check that follows an import, while it waits for its turn or for the other files of the week. */
    private final java.util.concurrent.atomic.AtomicReference<String> wanted = new java.util.concurrent.atomic.AtomicReference<>();
    private final ScheduledExecutorService later = Executors.newSingleThreadScheduledExecutor(r -> { Thread t = new Thread(r, "check-later"); t.setDaemon(true); return t; });
    private ScheduledFuture<?> waiting;

    /** One file with everything: check now. HO, HA and VH: wait a moment for the others, so the servers are checked once and not three times. */
    private synchronized void checkSoon(ImportBatch b) {
        if (waiting != null) waiting.cancel(false);
        wanted.set("after import of " + b.fileName);
        boolean last = b.kind == null || rounds.of(b.id).map(r -> rounds.missing(r).isEmpty()).orElse(true);
        if (last) checkWanted(); else waiting = later.schedule(this::checkWanted, props.getWaitForFilesSeconds(), TimeUnit.SECONDS);
    }

    /** When another run is busy this is called again as soon as that one ends. */
    private void checkWanted() {
        String why = wanted.get();
        if (why != null && startVerifyAll(why)) wanted.compareAndSet(why, null);
    }

    /** Loads a Red Hat data file (OVAL or CSAF) used to check fixes without internet. */
    public CatalogImport importCatalog(java.io.InputStream in, String fileName, String user) throws IOException {
        JobRun run = start(JobType.IMPORT, user);
        try {
            CatalogImport c = catalog.importFile(fileName, in, user);
            finish(run, JobStatus.SUCCESS, "Red Hat data " + fileName + ": " + c.advisories + " advisories, newest " + c.newest);
            return c;
        } catch (IOException | RuntimeException e) {
            finish(run, JobStatus.FAILED, fileName + ": " + e.getMessage());
            throw e;
        }
    }

    /** Imports every finished CSV, Excel and Red Hat data file in the inbox folder. */
    public void pollInbox() {
        Path inbox = Path.of(props.getInboxDir());
        List<Path> files;
        try (var stream = Files.list(inbox)) {
            files = stream.filter(Files::isRegularFile)
                    .filter(p -> isCsv(p) || CatalogService.isCatalogFile(p.getFileName().toString()))
                    .sorted(Comparator.comparing(JobOrchestrator::isCsv).thenComparing(Comparator.naturalOrder())) // Red Hat data first
                    .toList();
        } catch (IOException e) {
            log.warn("Cannot read inbox {}: {}", inbox, e.getMessage());
            return;
        }
        for (Path f : files) {
            try {
                // Skip files still being copied in
                if (Files.getLastModifiedTime(f).toInstant().isAfter(Instant.now().minusSeconds(30))) continue;
                String name = f.getFileName().toString();
                String target = LocalDateTime.now().format(STAMP) + "-" + name;
                try {
                    if (isCsv(f)) {
                        importCsv(Files.readAllBytes(f), name, "inbox");
                    } else {
                        try (var in = Files.newInputStream(f)) { importCatalog(in, name, "inbox"); }
                    }
                    Files.move(f, inbox.resolve("processed").resolve(target), StandardCopyOption.REPLACE_EXISTING);
                } catch (Exception e) {
                    log.error("Import of {} failed: {}", name, e.getMessage());
                    Path failed = inbox.resolve("failed").resolve(target);
                    Files.move(f, failed, StandardCopyOption.REPLACE_EXISTING);
                    Files.writeString(Path.of(failed + ".error.txt"), String.valueOf(e.getMessage()));
                }
            } catch (IOException e) {
                log.error("Inbox handling failed for {}", f, e);
            }
        }
    }

    private static boolean isCsv(Path p) { return p.getFileName().toString().toLowerCase(Locale.ROOT).matches("(?!~\\$).*\\.(csv|xlsx|xls)"); }

    // ------------------------------------------------------------------ verify

    /** Checks every known host. Returns false if a fleet job is already running. */
    public boolean startVerifyAll(String trigger) {
        List<Long> ids = hosts.findAll().stream().map(h -> h.id).toList();
        return startFleet(JobType.VERIFY, trigger, ids, worker::verify);
    }

    public boolean startVerify(Collection<Long> hostIds, String trigger) {
        return startFleet(JobType.VERIFY, trigger, List.copyOf(hostIds), worker::verify);
    }

    // ------------------------------------------------------------------ patch

    /** Starts a scan by the Qualys agent on each server; results reach us with the next CSV. */
    public boolean startQualysScan(Collection<Long> hostIds, String trigger) {
        return startFleet(JobType.VERIFY, "Qualys agent scan, " + trigger, List.copyOf(hostIds), worker::qualysScan);
    }

    /** Patch run started by a person: ignores maintenance windows, reboot follows the group's setting. */
    public boolean startPatch(Collection<Long> hostIds, String trigger, boolean all) {
        return startFleet(JobType.PATCH, trigger, List.copyOf(hostIds),
                id -> worker.patch(id, hosts.findById(id).map(worker::autoRebootAllowed).orElse(false), all));
    }

    /** Shows what patching would do. Nothing is installed. */
    public boolean startPatchTest(Collection<Long> hostIds, String trigger, boolean all) {
        return startFleet(JobType.VERIFY, "Patch test, " + trigger, List.copyOf(hostIds), id -> worker.patch(id, false, all, true));
    }

    /**
     * Runs every few minutes. For each group that may patch automatically right now, patches its hosts
     * that still have open findings. Also re-checks hosts that were rebooted after patching.
     */
    public void patchTick() {
        if (!props.getPatch().isEnabled()) return;
        LocalDateTime now = LocalDateTime.now();
        Instant retryCutoff = Instant.now().minus(props.getPatch().getRetryAfterHours(), ChronoUnit.HOURS);
        Instant rebootCutoff = Instant.now().minus(10, ChronoUnit.MINUTES);

        List<Long> rebooted = hosts.findAll().stream()
                .filter(h -> h.rebootRequestedAt != null && h.rebootRequestedAt.isBefore(rebootCutoff))
                .map(h -> h.id).toList();

        List<Host> candidates = hosts.findHostsWithUnresolvedFindings().stream()
                .filter(h -> groups.mayAutoPatch(h.groupName, now))
                .filter(h -> h.lastPatchAttemptAt == null || h.lastPatchAttemptAt.isBefore(retryCutoff))
                .filter(h -> hasPatchable(h))
                .limit(props.getPatch().getMaxHostsPerWave())
                .toList();

        if (candidates.isEmpty()) {
            if (!rebooted.isEmpty()) startVerify(rebooted, "check after reboot");
            return;
        }
        if (manual.stoppedByPatch()) {
            log.warn("Automatic patching waits: a server lost a service after patching. Close its task under Manual checks to go on.");
            if (!rebooted.isEmpty()) startVerify(rebooted, "check after reboot");
            return;
        }
        Map<Long, Boolean> reboot = candidates.stream().collect(Collectors.toMap(h -> h.id, worker::autoRebootAllowed));
        boolean started = startFleet(JobType.PATCH, "maintenance window", candidates.stream().map(h -> h.id).toList(),
                id -> worker.patch(id, reboot.getOrDefault(id, false), false));
        if (!started) log.info("Patch wave skipped: another job is running");
    }

    private boolean hasPatchable(Host h) {
        return findings.findByHostAndStatusIn(h, EnumSet.of(FindingStatus.OPEN, FindingStatus.PATCH_FAILED)).stream().anyMatch(Finding::isRhsa)
                && h.accessStatus != AccessStatus.NO_KEY_ACCESS && h.accessStatus != AccessStatus.HOST_KEY_MISMATCH
                && h.accessStatus != AccessStatus.NO_SUDO && h.accessStatus != AccessStatus.MANUAL_ONLY;
    }

    // ------------------------------------------------------------------ report

    public JobRun runReport(String trigger) {
        JobRun run = start(JobType.REPORT, trigger);
        try {
            ReportService.Generated g = reports.generate();
            String mail = props.getReport().getEmailTo().isBlank() ? "not emailed (no recipients set)"
                    : g.emailed() ? "emailed to " + props.getReport().getEmailTo() : "EMAIL FAILED: " + g.emailError();
            return finish(run, g.emailError() == null ? JobStatus.SUCCESS : JobStatus.PARTIAL,
                    g.xlsx().getFileName() + " - " + mail + "\n" + g.summary());
        } catch (Exception e) {
            log.error("Report failed", e);
            return finish(run, JobStatus.FAILED, e.toString());
        }
    }

    // ------------------------------------------------------------------ plumbing

    private boolean startFleet(JobType type, String trigger, List<Long> hostIds,
                               Function<Long, HostWorker.Outcome> work) {
        if (!fleetBusy.compareAndSet(false, true)) return false;
        JobRun run;
        try {
            run = start(type, trigger);
        } catch (RuntimeException e) {
            fleetBusy.set(false);
            throw e;
        }
        jobThreads.submit(() -> {
            try {
                String noKeys = keys.vaultProblem();
                if (noKeys != null) finish(run, JobStatus.FAILED, "No server was contacted: the SSH keys could not be read from Vault. " + noKeys);
                else runOnHosts(run, hostIds, work);
            } catch (Throwable t) {
                log.error("{} run failed", type, t);
                finish(run, JobStatus.FAILED, t.toString());
            } finally {
                live.jobFinished();
                fleetBusy.set(false);
                if (wanted.get() != null && (waiting == null || waiting.isDone())) checkWanted();
            }
        });
        return true;
    }

    private void runOnHosts(JobRun run, List<Long> hostIds, Function<Long, HostWorker.Outcome> work) {
        List<Long> all = hostIds;
        hostIds = all.stream().filter(id -> worker.byHand(id) == null).toList();
        int person = all.size() - hostIds.size();
        live.jobStarted(run.id, run.type.name(), run.triggeredBy, hostIds.size());
        List<Future<HostWorker.Outcome>> futures = new ArrayList<>();
        java.util.concurrent.atomic.AtomicReference<String> stop = new java.util.concurrent.atomic.AtomicReference<>();
        for (Long id : hostIds) {
            Future<HostWorker.Outcome> one = hostWorkers.submit(() -> {
                if (stop.get() != null) { live.hostDone(false); return new HostWorker.Outcome(id, "?", "NOT_STARTED", "stopped because of " + stop.get()); }
                if (!hostsBusy.add(id)) { live.hostDone(false); return new HostWorker.Outcome(id, "?", "SKIPPED_BUSY", "host already in progress"); }
                HostWorker.Outcome o = null;
                try {
                    hosts.findById(id).ifPresent(h -> live.begin(h, run.type == JobType.PATCH ? "Patching" : run.triggeredBy.startsWith("Qualys") ? "Starting Qualys scan" : "Checking"));
                    o = work.apply(id);
                    if (o.result().equals("PATCH_TROUBLE")) stop.compareAndSet(null, o.ip());
                    return o;
                } catch (Exception e) {
                    log.error("Host {} failed", id, e);
                    return new HostWorker.Outcome(id, "?", "ERROR", e.toString());
                } finally {
                    boolean ok = o != null && OK_RESULTS.contains(o.result());
                    live.end(id, o == null ? "Error" : o.result().equals("CHECKED") ? "Checked: " + o.message() : o.result().replace('_', ' ') + ": " + o.message(), ok);
                    live.hostDone(ok);
                    hostsBusy.remove(id);
                }
            });
            futures.add(one);
            // The first server is patched alone. The others follow only when it came out well.
            if (run.type == JobType.PATCH && futures.size() == 1) try { one.get(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); break; } catch (ExecutionException e) { stop.compareAndSet(null, "an error on the first server"); }
        }
        Map<String, Integer> counts = new TreeMap<>();
        List<String> problems = new ArrayList<>();
        for (Future<HostWorker.Outcome> f : futures) {
            try {
                HostWorker.Outcome o = f.get();
                counts.merge(o.result(), 1, Integer::sum);
                if (!OK_RESULTS.contains(o.result()) && !o.result().equals("NOT_STARTED") && problems.size() < 25) {
                    problems.add(o.ip() + " " + o.result());
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (ExecutionException e) {
                counts.merge("ERROR", 1, Integer::sum);
            }
        }
        int ok = OK_RESULTS.stream().mapToInt(k -> counts.getOrDefault(k, 0)).sum();
        JobStatus status = ok == hostIds.size() ? JobStatus.SUCCESS : ok == 0 && !hostIds.isEmpty() ? JobStatus.FAILED : JobStatus.PARTIAL;
        String summary = hostIds.size() + " hosts: " + (hostIds.isEmpty() ? "none is reached over SSH" : "") + counts.entrySet().stream()
                .map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining(", "))
                + (person == 0 ? "" : ". " + person + " left for a manual check (no SSH access)")
                + (stop.get() == null ? "" : "\nSTOPPED: something went wrong on " + stop.get() + ". The servers that had not started were left alone. See Manual checks")
                + (problems.isEmpty() ? "" : "\nNeeds attention: " + String.join("; ", problems));
        finish(run, status, summary);
    }

    private JobRun start(JobType type, String trigger) {
        JobRun r = new JobRun();
        r.type = type;
        r.triggeredBy = trigger;
        return runs.save(r);
    }

    private JobRun finish(JobRun r, JobStatus status, String summary) {
        r.status = status;
        r.finishedAt = Instant.now();
        r.summary = summary == null ? null : summary.substring(0, Math.min(4000, summary.length()));
        return runs.save(r);
    }
}

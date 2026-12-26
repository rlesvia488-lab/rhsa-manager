package com.rhsa.manager.verify;

import com.rhsa.manager.alerts.AlertService;
import com.rhsa.manager.audit.AuditService;
import com.rhsa.manager.catalog.CatalogService;
import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.history.HistoryService;
import com.rhsa.manager.history.HostEvent;
import com.rhsa.manager.ingest.QualysCsvParser;
import com.rhsa.manager.live.LiveTracker;
import com.rhsa.manager.manual.ManualService;
import com.rhsa.manager.patch.PatchGroups;
import com.rhsa.manager.patch.PatchPlan;
import com.rhsa.manager.patch.ServiceWatch;
import com.rhsa.manager.proof.ProofRecord;
import com.rhsa.manager.proof.ProofService;
import com.rhsa.manager.repo.FindingRepository;
import com.rhsa.manager.repo.HostBuildRepository;
import com.rhsa.manager.repo.HostRepository;
import com.rhsa.manager.rpm.Evr;
import com.rhsa.manager.rpm.Requirement;
import com.rhsa.manager.rules.RuleService;
import com.rhsa.manager.scan.AppScan;
import com.rhsa.manager.scan.Collector;
import com.rhsa.manager.scan.Component;
import com.rhsa.manager.scan.ComponentRepository;
import com.rhsa.manager.scan.Inventory;
import com.rhsa.manager.ssh.AccessResult;
import com.rhsa.manager.ssh.CommandResult;
import com.rhsa.manager.ssh.RemoteSession;
import com.rhsa.manager.ssh.SshAccessService;
import com.rhsa.manager.updates.PendingUpdate;
import com.rhsa.manager.updates.PendingUpdateRepository;
import com.rhsa.manager.updates.UpdateParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Does the work on one server: connect (with key fallback), check, patch, check again.
 * Two independent answers per RHSA: installed RPM versions are compared with the version Red Hat (offline data) or Qualys
 * (results column) says is needed, and dnf/yum is asked what the server's own repository still offers. Neither needs internet.
 * SSH work happens outside database transactions; results are written in short transactions.
 */
@Service
public class HostWorker {
    private static final Logger log = LoggerFactory.getLogger(HostWorker.class);
    private static final Pattern RELEASE = Pattern.compile("release\\s+(\\d+)(?:\\.(\\d+))?", Pattern.CASE_INSENSITIVE);
    private static final Pattern PACKAGE_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._+-]*");
    private static final Duration SHORT = Duration.ofSeconds(120);
    static final String M_REPO = "dnf/yum advisory data";

    private final HostRepository hosts;
    private final FindingRepository findings;
    private final HostBuildRepository builds;
    private final ComponentRepository components;
    private final SshAccessService access;
    private final ManualService manual;
    private final PatchGroups groups;
    private final Collector collector;
    private final CatalogService catalog;
    private final RuleService rules;
    private final ProofService proofs;
    private final AuditService audit;
    private final AppProperties.Commands cmd;
    private final AppProperties.Verify verifyCfg;
    private final AppProperties.Qualys qualysCfg;
    private final AppProperties.Patch patchCfg;
    private final Duration commandTimeout;
    private final TransactionTemplate tx;
    private final LiveTracker live;
    private final HistoryService history;
    private final AlertService alerts;
    private final PendingUpdateRepository updates;
    private final com.rhsa.manager.fleet.ReachService reach;

    public HostWorker(HostRepository hosts, FindingRepository findings, HostBuildRepository builds, ComponentRepository components,
                      SshAccessService access, ManualService manual, PatchGroups groups, Collector collector, CatalogService catalog,
                      RuleService rules, ProofService proofs, AuditService audit, AppProperties props, TransactionTemplate tx,
                      LiveTracker live, HistoryService history, AlertService alerts, PendingUpdateRepository updates, com.rhsa.manager.fleet.ReachService reach) {
        this.reach = reach;
        this.live = live;
        this.history = history;
        this.alerts = alerts;
        this.updates = updates;
        this.hosts = hosts;
        this.findings = findings;
        this.builds = builds;
        this.components = components;
        this.access = access;
        this.manual = manual;
        this.groups = groups;
        this.collector = collector;
        this.catalog = catalog;
        this.rules = rules;
        this.proofs = proofs;
        this.audit = audit;
        this.cmd = props.getCommands();
        this.verifyCfg = props.getVerify();
        this.qualysCfg = props.getQualys();
        this.patchCfg = props.getPatch();
        this.commandTimeout = Duration.ofSeconds(props.getSsh().getCommandTimeoutSeconds());
        this.tx = tx;
    }

    /** What one host run ended with; used for job summaries. */
    public record Outcome(Long hostId, String ip, String result, String message) {}

    /**
     * State read from the server. available/installed are null when the repository was not asked;
     * inventory is null when the RPM list could not be read; apps is null when the application scan did not run.
     */
    record HostState(String osRelease, int major, Set<String> available, Set<String> installed, Boolean rebootRequired,
                     String availableOutput, String installedOutput, String keyName, Inventory inventory, AppScan apps,
                     Map<String, List<Requirement>> redHat, String repoNote, List<PendingUpdate> updates) {}

    private static class StepFailed extends Exception {
        final ManualReason reason;
        final AccessStatus accessStatus;
        StepFailed(ManualReason reason, AccessStatus accessStatus, String msg) {
            super(msg);
            this.reason = reason;
            this.accessStatus = accessStatus;
        }
    }

    // ------------------------------------------------------------------ verify

    /** Not null when this server is never contacted because a person checks it. */
    public Outcome byHand(Long hostId) {
        Host host = hosts.findById(hostId).orElseThrow();
        String why = reach.why(host);
        if (why == null) return null;
        tx.executeWithoutResult(t -> { Host h = hosts.findById(hostId).orElseThrow(); reach.apply(h, findings.findByHost(h), false); });
        return new Outcome(hostId, host.ip, "MANUAL_CHECK", why);
    }

    public Outcome verify(Long hostId) {
        Outcome person = byHand(hostId);
        if (person != null) return person;
        Host host = hosts.findById(hostId).orElseThrow();
        AccessResult a = access.open(host);
        if (a.status() != AccessStatus.OK) return noAccess(host, a);
        try (RemoteSession s = a.session()) {
            HostState st = readState(hostId, s, a.keyName(), false);
            Map<String, Integer> counts = apply(hostId, st, null);
            return new Outcome(hostId, host.ip, "CHECKED", summary(counts));
        } catch (StepFailed e) {
            return failed(host, e);
        } catch (Exception e) {
            log.warn("Verify failed on {}", host.ip, e);
            return failed(host, new StepFailed(ManualReason.VERIFY_FAILED, AccessStatus.OK, "error: " + e));
        }
    }

    // ------------------------------------------------------------------ patch

    /** First words of a manual task about a server that lost something while it was patched. Automatic patching waits until it is closed. */
    public static final String TROUBLE = "SOMETHING STOPPED WORKING AFTER PATCHING";

    /** Patches the reported RHSAs, then checks again. Reboots only if allowReboot and the server says a reboot is needed. */
    public Outcome patch(Long hostId, boolean allowReboot) { return patch(hostId, allowReboot, false, false); }

    public Outcome patch(Long hostId, boolean allowReboot, boolean all) { return patch(hostId, allowReboot, all, false); }

    /**
     * Installs security fixes and nothing else: by advisory, or at exactly the fixed version when the repository has no advisory data.
     * A dry run comes first. If that would remove, replace or downgrade anything, nothing is installed and a person decides.
     * all = every security fix the repository has, not only the reported RHSAs. test = stop after the dry run.
     */
    public Outcome patch(Long hostId, boolean allowReboot, boolean all, boolean test) {
        Outcome person = byHand(hostId);
        if (person != null) return person;
        Host host = hosts.findById(hostId).orElseThrow();
        if (!test) tx.executeWithoutResult(t -> hosts.findById(hostId).ifPresent(h -> h.lastPatchAttemptAt = Instant.now()));
        AccessResult a = access.open(host);
        if (a.status() != AccessStatus.OK) return noAccess(host, a);

        boolean installing = false; // from here on something may have changed on the server
        try (RemoteSession s = a.session()) {
            HostState before = readState(hostId, s, a.keyName(), true);
            apply(hostId, before, null);

            Set<String> byAdvisory = new TreeSet<>(), byPackage = new TreeSet<>();
            Map<String, Evr> packages = new TreeMap<>();
            tx.executeWithoutResult(t -> {
                for (Finding f : findings.findByHost(hosts.findById(hostId).orElseThrow())) {
                    if (!f.isRhsa() || (f.status != FindingStatus.OPEN && f.status != FindingStatus.PATCH_FAILED)) continue;
                    String id = f.advisory.rhsaId;
                    if (all) { byPackage.add(id); continue; }
                    if (before.available() != null && before.available().contains(id)) {
                        byAdvisory.add(id);
                    } else {
                        Decision d = decide(f, before);
                        for (String n : d.outdatedPackages()) {
                            Evr need = neededVersion(n, d.detail());
                            if (need == null || !PACKAGE_NAME.matcher(n).matches()) continue;
                            byPackage.add(id);
                            packages.merge(n, need, (x, y) -> Evr.compare(x, y) >= 0 ? x : y);
                        }
                    }
                }
            });
            Set<String> toPatch = new TreeSet<>(byAdvisory);
            toPatch.addAll(byPackage);
            if (toPatch.isEmpty() && !all) {
                setPatchResult(hostId, "nothing to patch");
                return new Outcome(hostId, host.ip, "NOTHING_TO_PATCH", "no reported RHSA is still applicable");
            }
            if (all && before.available() == null) {
                String why = "the repository does not say which updates are security fixes, so nothing was installed. Patch the reported vulnerabilities instead";
                setPatchResult(hostId, "NOT DONE: " + why);
                return new Outcome(hostId, host.ip, "PATCH_BLOCKED", why);
            }

            boolean dnf = before.major() >= 8;
            List<String> commands = new ArrayList<>();
            if (all) commands.add(dnf ? cmd.getSecurityAllDnf() : cmd.getSecurityAllYum());
            if (!byAdvisory.isEmpty()) {
                String advisories = byAdvisory.stream().map(id -> "--advisory=" + id).collect(Collectors.joining(" "));
                commands.add((dnf ? cmd.getPatchDnf() : cmd.getPatchYum()).replace("{advisories}", advisories));
            }
            if (!packages.isEmpty()) {
                String exact = packages.entrySet().stream().map(e -> e.getKey() + "-" + e.getValue().version() + (e.getValue().release() == null ? "" : "-" + e.getValue().release()))
                        .filter(x -> PACKAGE_NAME.matcher(x.replaceAll("[~^]", "")).matches()).collect(Collectors.joining(" "));
                // Without a name the command would upgrade everything
                if (!exact.isBlank()) commands.add((dnf ? cmd.getPatchPackagesDnf() : cmd.getPatchPackagesYum()).replace("{packages}", exact));
            }

            // 1. Dry run
            StringBuilder output = new StringBuilder();
            List<String> run = new ArrayList<>(), changes = new ArrayList<>(), dangers = new ArrayList<>();
            for (String patchCmd : commands) {
                live.step(hostId, "Dry run, nothing is changed");
                String dry = patchCmd.replaceFirst(" -y ", " --assumeno ");
                if (dry.equals(patchCmd)) return refused(host, "the patch command in the configuration has no -y, so no dry run is possible: " + patchCmd, "", test);
                CommandResult r = s.exec("export LC_ALL=C; " + dry, commandTimeout);
                PatchPlan plan = r.timedOut() ? null : PatchPlan.parse(r.stdout() + "\n" + r.stderr(), patchCfg.getNeverTouch());
                output.append(r.describe(dry, 5000)).append('\n');
                if (plan == null || plan.state() == PatchPlan.State.UNREADABLE) {
                    String err = r.timedOut() ? "no answer in time" : tail(r.stderr().isBlank() ? r.stdout() : r.stderr(), 1500);
                    if (!test) {
                        markPatchFailed(hostId, toPatch, "the dry run failed, nothing was installed", output.toString(), serverLine(host, before));
                        manual.open(host, ManualReason.PATCH_FAILED, "The dry run failed, so nothing was installed.\n" + r.describe(dry, 3500));
                    }
                    setPatchResult(hostId, (test ? "TEST FAILED: " : "FAILED: ") + "the dry run failed, nothing was installed: " + err);
                    return new Outcome(hostId, host.ip, "PATCH_FAILED", "dry run failed, nothing was installed: " + cut(err, 300));
                }
                changes.addAll(plan.changes());
                dangers.addAll(plan.dangers());
                if (plan.state() == PatchPlan.State.READY) run.add(patchCmd);
            }
            if (!dangers.isEmpty()) return refused(host, String.join("; ", dangers), String.join("\n", changes), test);
            if (test) {
                String would = changes.isEmpty() ? "TEST: the repository has none of these fixes, so nothing would be installed"
                        : "TEST: nothing was installed. Patching would change " + changes.size() + " packages and remove none: " + String.join(", ", changes);
                setPatchResult(hostId, would);
                return new Outcome(hostId, host.ip, "TEST_OK", cut(would, 400));
            }

            // 2. Install. The command keeps running on the server even when the connection breaks, so it never stops half way.
            ServiceWatch was = watch(s);
            for (String patchCmd : run) {
                log.info("Patching {}: {}", host.ip, patchCmd);
                live.step(hostId, "Installing " + changes.size() + " security fixes");
                installing = true;
                CommandResult r = s.exec("export LC_ALL=C; f=$(mktemp) || exit 1; nohup " + patchCmd + " > \"$f\" 2>&1 < /dev/null; r=$?; cat \"$f\"; rm -f \"$f\"; exit $r",
                        Duration.ofMinutes(patchCfg.getTimeoutMinutes()));
                output.append(r.describe(patchCmd, 5000)).append('\n');
                if (!r.ok()) {
                    String detail = r.describe(patchCmd, 3300);
                    String err = tail(r.stderr().isBlank() ? r.stdout() : r.stderr(), 1500);
                    markPatchFailed(hostId, toPatch, "patch command failed", output.toString(), serverLine(host, before));
                    if (r.timedOut()) return trouble(host, "the patch command did not end in " + patchCfg.getTimeoutMinutes() + " minutes. It may still be running on the server: look before you start anything", detail);
                    ServiceWatch now = watch(s);
                    List<String> lost = was == null || now == null ? List.of() : was.lostIn(now);
                    if (!lost.isEmpty()) return trouble(host, String.join("; ", lost), detail);
                    setPatchResult(hostId, "FAILED: " + err);
                    manual.open(host, ManualReason.PATCH_FAILED, detail);
                    return new Outcome(hostId, host.ip, "PATCH_FAILED", tail(r.stderr() + r.stdout(), 300));
                }
            }

            // 3. Does everything that ran before still run?
            live.step(hostId, "Checking that everything still runs");
            ServiceWatch now = was == null ? null : watch(s);
            List<String> lost = now == null ? List.of() : was.lostIn(now);
            if (!lost.isEmpty()) {
                Thread.sleep(patchCfg.getSettleSeconds() * 1000L); // services that were restarted need a moment
                now = watch(s);
                lost = now == null ? lost : was.lostIn(now);
            }
            String services = was == null || now == null ? "services could not be compared" : lost.isEmpty() ? "all " + was.running().size() + " services and " + was.ports().size() + " ports still work" : "LOST: " + String.join("; ", lost);
            output.append("Services and ports before and after: ").append(services).append('\n');
            if (!run.isEmpty()) recordPatch(hostId, toPatch, output.toString(), serverLine(host, before));
            if (all && !run.isEmpty()) {
                HistoryService.Log l = history.log(Instant.now());
                l.host(HostEvent.Type.UPDATED_ALL, hostId, "All available security fixes installed, " + changes.size() + " packages");
                tx.executeWithoutResult(t -> history.save(l));
            }

            HostState after = readState(hostId, s, a.keyName(), true);
            Map<String, Integer> counts = apply(hostId, after, "patched by RHSA Manager");
            if (!lost.isEmpty()) return trouble(host, String.join("; ", lost), "Changed: " + String.join(", ", changes)); // and no reboot

            // The command succeeded but the old version is still there: the internal repository does not have the fix yet.
            Set<String> still = tx.execute(t -> findings.findByHost(hosts.findById(hostId).orElseThrow()).stream()
                    .filter(f -> toPatch.contains(f.advisory.rhsaId) && (f.status == FindingStatus.OPEN || f.status == FindingStatus.PATCH_FAILED))
                    .map(f -> f.advisory.rhsaId + " (" + f.reason + ")").collect(Collectors.toCollection(TreeSet::new)));
            if (still.isEmpty()) {
                tx.executeWithoutResult(t -> manual.autoResolve(hosts.findById(hostId).orElseThrow(), EnumSet.of(ManualReason.PATCH_FAILED)));
            } else {
                Set<String> ids = still.stream().map(x -> x.substring(0, x.indexOf(' '))).collect(Collectors.toSet());
                markPatchFailed(hostId, ids, "the server's repository does not offer the fixed version", null, null);
                manual.open(host, ManualReason.PATCH_FAILED, "These are still not fixed because the server's repository does not offer exactly the fixed version. "
                        + "Sync the repository (Satellite / internal mirror), then patch again. If it only has an even newer version, a person decides: the app installs "
                        + "security fixes, not general upgrades.\n" + String.join("\n", still));
            }

            String rebootNote = "";
            boolean kernelPending = Boolean.TRUE.equals(after.rebootRequired()) || counts.containsKey(FindingStatus.PATCHED_PENDING_REBOOT.name());
            if (kernelPending) {
                if (allowReboot) {
                    CommandResult rb = s.exec(cmd.getReboot(), SHORT);
                    rebootNote = rb.ok() ? "; reboot scheduled" : "; reboot command failed: " + tail(rb.stderr(), 200);
                    if (rb.ok()) tx.executeWithoutResult(t -> hosts.findById(hostId).ifPresent(h -> h.rebootRequestedAt = Instant.now()));
                } else {
                    rebootNote = "; reboot required (auto-reboot off for this group)";
                }
            }
            if (qualysCfg.isScanAfterPatch() && !kernelPending) {
                CommandResult q = s.exec(cmd.getQualysScan(), SHORT);
                rebootNote += q.ok() ? "; Qualys scan started" : "; Qualys scan could not be started: " + tail(q.stderr() + q.stdout(), 200);
            }
            String msg = "patched " + (toPatch.size() - still.size()) + " of " + toPatch.size() + " advisories; " + summary(counts) + "; " + services + rebootNote;
            setPatchResult(hostId, (still.isEmpty() ? "OK: " : "PARTLY: ") + msg);
            return new Outcome(hostId, host.ip, still.isEmpty() ? "PATCHED" : "PATCH_INCOMPLETE", msg);
        } catch (StepFailed e) {
            if (installing) return trouble(host, "the server could not be checked after patching: " + cut(e.getMessage(), 500), "");
            return failed(host, e);
        } catch (Exception e) {
            if (e instanceof InterruptedException) Thread.currentThread().interrupt();
            log.warn("Patch failed on {}", host.ip, e);
            if (installing) return trouble(host, "the connection broke while the fixes were being installed, or right after: " + e
                    + ". The installation goes on without the connection: look at the server", "");
            if (test) return new Outcome(hostId, host.ip, "PATCH_FAILED", "test failed, nothing was installed: " + e);
            manual.open(host, ManualReason.PATCH_FAILED, "error: " + e);
            setPatchResult(hostId, "FAILED: " + e);
            return new Outcome(hostId, host.ip, "PATCH_FAILED", e.toString());
        }
    }

    /** The fixed version of one package, from the comparison of installed and needed versions. */
    private static Evr neededVersion(String name, String detail) {
        Matcher m = Pattern.compile("(?m)^TOO OLD " + Pattern.quote(name) + "-\\S+  needs (\\S+) or newer").matcher(detail);
        Evr best = null;
        while (m.find()) { Evr v = Evr.parse(m.group(1)); if (best == null || Evr.compare(v, best) > 0) best = v; }
        return best;
    }

    private ServiceWatch watch(RemoteSession s) throws java.io.IOException {
        CommandResult units = s.exec(cmd.getServices(), SHORT), ports = s.exec(cmd.getPorts(), SHORT);
        return units.timedOut() || ports.timedOut() ? null : ServiceWatch.parse(units.ok() ? units.stdout() : "", ports.ok() ? ports.stdout() : "");
    }

    /** The dry run showed something risky: nothing was installed. */
    private Outcome refused(Host host, String why, String others, boolean test) {
        setPatchResult(host.id, (test ? "TEST: patching would be refused, because it " : "NOT DONE, nothing was installed, because it ") + why);
        if (!test) manual.open(host, ManualReason.PATCH_FAILED, "Nothing was installed. The dry run showed that patching " + why.replace("; ", ";\n")
                + "\nThe app only puts security fixes in place of installed packages. A person has to decide and patch this server by hand."
                + (others.isBlank() ? "" : "\n\nThe rest of the patch would be:\n" + others));
        return new Outcome(host.id, host.ip, "PATCH_BLOCKED", "nothing was installed: " + cut(why, 300));
    }

    /** Something broke. The run stops at this server and automatic patching waits for a person. */
    private Outcome trouble(Host host, String what, String detail) {
        setPatchResult(host.id, "PROBLEM AFTER PATCHING: " + what);
        manual.open(host, ManualReason.PATCH_FAILED, TROUBLE + ": " + what + ".\nNo reboot was made, and no other server is patched until a person looked at this one and closed this task.\n"
                + "To see what was installed: dnf history info last (RHEL 7: yum history info). To take it back: dnf history undo last, if the repository still has the old versions.\n" + detail);
        return new Outcome(host.id, host.ip, "PATCH_TROUBLE", cut(what, 400));
    }

    /** Asks the Qualys agent on the server to scan now. The results go to the Qualys platform and arrive with the next CSV. */
    public Outcome qualysScan(Long hostId) {
        Outcome person = byHand(hostId);
        if (person != null) return person;
        Host host = hosts.findById(hostId).orElseThrow();
        AccessResult a = access.open(host);
        if (a.status() != AccessStatus.OK) return noAccess(host, a);
        try (RemoteSession s = a.session()) {
            CommandResult r = s.exec(cmd.getQualysScan(), SHORT);
            return new Outcome(hostId, host.ip, r.ok() ? "QUALYS_SCAN_STARTED" : "QUALYS_SCAN_FAILED", tail(r.stdout() + r.stderr(), 300));
        } catch (Exception e) {
            return new Outcome(hostId, host.ip, "QUALYS_SCAN_FAILED", e.toString());
        }
    }

    private void markPatchFailed(Long hostId, Set<String> ids, String note, String output, String server) {
        tx.executeWithoutResult(t -> {
            Host h = hosts.findById(hostId).orElseThrow();
            Map<Long, ProofRecord> last = output == null ? Map.of() : proofs.latestForHost(hostId);
            HistoryService.Log l = history.log(Instant.now());
            for (Finding f : findings.findByHost(h)) {
                if (!ids.contains(f.advisory.rhsaId)) continue;
                f.status = FindingStatus.PATCH_FAILED;
                f.statusNote = note;
                l.add(HostEvent.Type.PATCH_FAILED, f, note);
                if (output != null) {
                    f.evidence = cut(output, 8000);
                    proofs.add(f, h, last.get(f.id), ProofService.PATCH, "FAILED", "patch command", output, server);
                }
            }
            history.save(l);
        });
    }

    private void recordPatch(Long hostId, Set<String> ids, String output, String server) {
        tx.executeWithoutResult(t -> {
            Host h = hosts.findById(hostId).orElseThrow();
            Map<Long, ProofRecord> last = proofs.latestForHost(hostId);
            for (Finding f : findings.findByHost(h)) {
                if (ids.contains(f.advisory.rhsaId)) proofs.add(f, h, last.get(f.id), ProofService.PATCH, "RAN", "patch command", output, server);
            }
        });
    }

    public boolean autoRebootAllowed(Host h) {
        return groups.groupOf(h).isAutoReboot();
    }

    // ------------------------------------------------------------------ helpers

    HostState readState(Long hostId, RemoteSession s, String keyName, boolean needSudo) throws IOException, StepFailed {
        CommandResult rel = s.exec(cmd.getOsRelease(), SHORT);
        Matcher m = RELEASE.matcher(rel.stdout());
        if (!rel.ok() || !m.find()) {
            throw new StepFailed(ManualReason.UNSUPPORTED_OS, AccessStatus.OK,
                    "cannot read RHEL release:\n" + rel.describe(cmd.getOsRelease(), 1500));
        }
        int major = Integer.parseInt(m.group(1));
        if (major < 7) {
            throw new StepFailed(ManualReason.UNSUPPORTED_OS, AccessStatus.OK, "RHEL " + major + " is not supported: " + rel.stdout().trim());
        }

        live.step(hostId, "Reading installed packages");
        Inventory inv = collector.inventory(s);

        // What do we already know about the fixes, and what would we have to ask the repository?
        Set<String> rhsa = new TreeSet<>(), unknownFix = new TreeSet<>(), paths = new LinkedHashSet<>();
        Map<String, List<Requirement>> redHat = new HashMap<>();
        tx.executeWithoutResult(t -> {
            for (Finding f : findings.findByHost(hosts.findById(hostId).orElseThrow())) {
                if (f.isRhsa()) {
                    rhsa.add(f.advisory.rhsaId);
                    if (Requirement.fromQualysResults(f.scanResult).isEmpty()) unknownFix.add(f.advisory.rhsaId);
                } else {
                    paths.addAll(Collector.pathsIn(f.scanResult));
                }
            }
        });
        redHat.putAll(catalog.requirements(rhsa, major));
        unknownFix.removeAll(redHat.keySet());

        AppProperties.VerifyMode mode = verifyCfg.getMode();
        boolean askRepo = mode != AppProperties.VerifyMode.OFFLINE;
        if (inv == null && !askRepo && !rhsa.isEmpty()) {
            throw new StepFailed(ManualReason.VERIFY_FAILED, AccessStatus.OK, "the list of installed packages (rpm -qa) could not be read");
        }
        boolean mustHaveRepo = mode == AppProperties.VerifyMode.REPO || (askRepo && inv == null && !rhsa.isEmpty());

        boolean sudoOk = true;
        if (askRepo || needSudo) {
            CommandResult sudo = s.exec(cmd.getSudoCheck(), SHORT);
            sudoOk = sudo.ok();
            if (!sudoOk && (needSudo || mustHaveRepo)) {
                throw new StepFailed(ManualReason.NO_SUDO, AccessStatus.NO_SUDO,
                        "connected with " + keyName + " but passwordless sudo failed:\n" + sudo.describe(cmd.getSudoCheck(), 1500));
            }
        }

        CommandResult avail = null, inst = null;
        String repoNote = askRepo ? null : "not needed";
        List<PendingUpdate> offered = null;
        if (askRepo) {
            boolean dnf = major >= 8;
            live.step(hostId, "Asking " + (dnf ? "dnf" : "yum") + " for updates");
            // Without sudo dnf can still answer as a normal user, unless the repository needs a root-only certificate
            java.util.function.UnaryOperator<String> as = sudoOk ? x -> x : x -> x.replaceFirst("^sudo -n ", "");
            String listCmd = as.apply(dnf ? cmd.getListSecurityDnf() : cmd.getListSecurityYum());
            String instCmd = as.apply(dnf ? cmd.getInstalledSecurityDnf() : cmd.getInstalledSecurityYum());
            String checkCmd = as.apply(dnf ? cmd.getCheckUpdateDnf() : cmd.getCheckUpdateYum());
            Duration limit = mustHaveRepo ? commandTimeout : Duration.ofSeconds(verifyCfg.getRepoTimeoutSeconds());
            avail = s.exec(listCmd, limit);
            if (avail.ok()) inst = s.exec(instCmd, limit);
            CommandResult bad = !avail.ok() ? avail : !inst.ok() ? inst : null;
            if (bad != null) {
                String text = bad.describe(bad == avail ? listCmd : instCmd, 3000);
                if (mustHaveRepo) {
                    throw new StepFailed(ManualReason.VERIFY_FAILED, AccessStatus.OK, "listing security updates failed:\n" + text);
                }
                repoNote = (dnf ? "dnf" : "yum") + " could not answer: " + cut(tail(bad.timedOut() ? "timed out" : bad.stderr().isBlank() ? bad.stdout() : bad.stderr(), 300), 300);
                avail = inst = null;
            } else {
                CommandResult cu = s.exec(checkCmd, limit); // 100 = updates available, 0 = none
                if (!cu.timedOut() && (cu.exitCode() == 0 || cu.exitCode() == 100)) offered = UpdateParser.parse(cu.stdout(), avail.stdout(), inv);
                else repoNote = "the list of updates could not be read: " + cut(tail(cu.timedOut() ? "timed out" : cu.stderr(), 300), 300);
                if (rhsaIds(avail.stdout()).isEmpty() && rhsaIds(inst.stdout()).isEmpty()) {
                    // Some internal mirrors are copied without Red Hat's advisory data. Silence then proves nothing.
                    repoNote = "the repository has no advisory data, only packages";
                    avail = inst = null;
                }
            }
        }
        CommandResult nr = s.exec(cmd.getNeedsRestarting(), SHORT);
        Boolean reboot = nr.timedOut() ? null : nr.exitCode() == 1 && !nr.stdout().isBlank() ? Boolean.TRUE
                : nr.exitCode() == 0 ? Boolean.FALSE : null;

        live.step(hostId, "Looking for applications and libraries");
        AppScan apps = collector.apps(s, paths);
        live.step(hostId, "Comparing with the weekly file");
        return new HostState(rel.stdout().trim(), major, avail == null ? null : rhsaIds(avail.stdout()), inst == null ? null : rhsaIds(inst.stdout()),
                reboot, avail == null ? null : avail.stdout(), inst == null ? null : inst.stdout(), keyName, inv, apps, redHat, repoNote, offered);
    }

    static Set<String> rhsaIds(String output) {
        Set<String> ids = new TreeSet<>();
        QualysCsvParser.extractRhsa(output, ids);
        return ids;
    }

    /** The answer for one finding, from everything read on the server. */
    Decision decide(Finding f, HostState st) {
        if (!f.isRhsa()) return Decider.app(f, Collector.pathsIn(f.scanResult), st.apps(), rules.match(f));
        String id = f.advisory.rhsaId;
        Decision rpm = Decider.rpm(st.redHat().get(id), Requirement.fromQualysResults(f.scanResult), st.inventory());
        String tool = st.major() >= 8 ? "dnf" : "yum";
        if (st.available() != null && st.available().contains(id)) {
            // dnf keeps offering a kernel advisory until the new kernel runs, so there the package list knows better
            boolean kernel = rpm != null && rpm.detail().contains("Running kernel:");
            if (rpm != null && rpm.verdict() != Decision.Verdict.VULNERABLE && (kernel || rpm.verdict() == Decision.Verdict.FIXED_PENDING_REBOOT)) return rpm;
            return new Decision(Decision.Verdict.VULNERABLE, M_REPO, "the repository still offers this update",
                    "UPDATE AVAILABLE (not patched)\n" + linesContaining(st.availableOutput(), id) + (rpm == null ? "" : rpm.detail()),
                    rpm == null ? Set.of() : rpm.outdatedPackages());
        }
        boolean listed = st.installed() != null && st.installed().contains(id);
        if (rpm != null) {
            String says = switch (String.valueOf(repoState(f, rpm, st))) {
                case "OFFERED" -> tool + ": offers an update for this package\n";
                case "NOT_OFFERED" -> tool + ": offers no update for this package, the repository does not have the fix\n";
                case "INSTALLED" -> tool + ": lists " + id + " as installed\n";
                default -> "";
            };
            return new Decision(rpm.verdict(), rpm.method() + (says.isEmpty() ? "" : " + " + tool), rpm.reason(), rpm.detail() + says, rpm.outdatedPackages());
        }
        if (listed) {
            return Decision.of(Decision.Verdict.FIXED, M_REPO, "the update is installed", "UPDATE INSTALLED\n" + linesContaining(st.installedOutput(), id));
        }
        if (st.available() == null) {
            return Decision.of(Decision.Verdict.UNKNOWN, "none", "the fixed version is not known: load the Red Hat data file for RHEL " + st.major()
                    + ", or export the weekly file with the Results column", "Fixed version unknown. Repository: " + st.repoNote() + "\n");
        }
        return Decision.of(Decision.Verdict.UNKNOWN, M_REPO, "server lists this RHSA neither as available nor as installed",
                "NOT FOUND ON SERVER (package not installed, or repos lack the advisory)\n");
    }

    /** What dnf/yum says about one RHSA. Null when it was not asked or has nothing to say. See Finding.repoState. */
    static String repoState(Finding f, Decision d, HostState st) {
        if (!f.isRhsa()) return null;
        String id = f.advisory.rhsaId;
        if (st.available() != null && st.available().contains(id)) {
            boolean rpmSaysFixed = d.verdict() == Decision.Verdict.VULNERABLE && d.outdatedPackages().isEmpty() && d.detail().contains("\nOK      ");
            return d.verdict() != Decision.Verdict.VULNERABLE ? "INSTALLED" : rpmSaysFixed ? "CONFLICT" : "OFFERED";
        }
        if (d.verdict() == Decision.Verdict.VULNERABLE) {
            if (st.updates() != null) {
                // An update that is still older than the needed version does not help
                boolean helps = d.outdatedPackages().stream().allMatch(n -> {
                    Matcher need = Pattern.compile("(?m)^TOO OLD " + Pattern.quote(n) + "-\\S+  needs (\\S+) or newer").matcher(d.detail());
                    Evr v = need.find() ? Evr.parse(need.group(1)) : null;
                    return st.updates().stream().anyMatch(u -> u.name.equals(n) && (v == null || Evr.compare(Evr.parse(u.available), v) >= 0));
                });
                return helps && !d.outdatedPackages().isEmpty() ? "OFFERED" : "NOT_OFFERED";
            }
            return st.available() != null ? "NOT_OFFERED" : null;
        }
        return st.installed() != null && st.installed().contains(id) ? "INSTALLED" : null;
    }

    /** Writes host state, decides each finding's status and stores the proof. Returns counts per resulting status. */
    Map<String, Integer> apply(Long hostId, HostState st, String patchNote) {
        Map<String, Integer> counts = new TreeMap<>();
        List<String> unknown = new ArrayList<>();
        tx.executeWithoutResult(t -> {
            Host h = hosts.findById(hostId).orElseThrow();
            Instant now = Instant.now();
            HistoryService.Log log = history.log(now);
            if (h.accessStatus != AccessStatus.OK && h.accessStatus != AccessStatus.UNKNOWN) log.host(HostEvent.Type.ACCESS_OK, h.id, "Logged in again with " + st.keyName());
            h.accessStatus = AccessStatus.OK;
            h.workingKey = st.keyName();
            h.lastAccessAt = now;
            h.lastCheckAt = now;
            h.osRelease = st.osRelease();
            h.majorVersion = st.major();
            h.rebootRequired = st.rebootRequired();
            h.lastError = null;
            h.rebootRequestedAt = null; // any reboot we asked for has been followed up by this check
            HostBuild build = applyInventory(h, st, now, log);
            applyUpdates(h, st, now);
            applyComponents(h, st, now);
            manual.autoResolve(h, ManualService.CHECK_REASONS);

            String server = serverLine(h, st);
            Map<Long, ProofRecord> last = proofs.latestForHost(hostId);
            int fixed = 0, open = 0;
            List<Finding> all = findings.findByHost(h);
            for (Finding f : all) {
                Decision d = decide(f, st);
                FindingStatus before = f.status;
                f.repoState = repoState(f, d, st);
                f.lastCheckedAt = now;
                f.method = d.method();
                f.reason = cut(d.reason(), 1000);
                boolean isFixed = false;
                switch (d.verdict()) {
                    case VULNERABLE -> {
                        open++;
                        boolean wasFixed = before == FindingStatus.PATCHED_VERIFIED || before == FindingStatus.PATCHED_PENDING_REBOOT;
                        if (wasFixed || before == FindingStatus.NEEDS_REVIEW) {
                            f.status = FindingStatus.OPEN;
                            f.verifiedAt = null;
                            f.patchedAt = null;
                            boolean rebuilt = wasFixed && f.fixedInBuild != null && h.buildId != null && !f.fixedInBuild.equals(h.buildId);
                            if (rebuilt) f.lostInBuild = h.buildId;
                            if (wasFixed) {
                                f.timesReturned = (f.timesReturned == null ? 0 : f.timesReturned) + 1;
                                f.statusNote = rebuilt ? "came back when the VM was rebuilt: it has to be patched again" : "came back: the old version is on the server again";
                                log.add(HostEvent.Type.CAME_BACK, f, f.statusNote);
                            } else {
                                f.statusNote = d.reason();
                            }
                        }
                    }
                    case FIXED, FIXED_PENDING_REBOOT -> {
                        fixed++;
                        isFixed = true;
                        if (before == FindingStatus.FALSE_POSITIVE) break;
                        boolean reboot = d.verdict() == Decision.Verdict.FIXED_PENDING_REBOOT
                                || (f.isRhsa() && Boolean.TRUE.equals(st.rebootRequired()) && before != FindingStatus.PATCHED_VERIFIED);
                        f.status = reboot ? FindingStatus.PATCHED_PENDING_REBOOT : FindingStatus.PATCHED_VERIFIED;
                        if (f.patchedAt == null) f.patchedAt = patchNote != null ? now : fixedSince(d, h, now);
                        if (!reboot && f.verifiedAt == null) f.verifiedAt = now;
                        f.lostInBuild = null;
                        f.lastFixedAt = f.patchedAt;
                        if (patchNote != null && before != FindingStatus.PATCHED_VERIFIED) {
                            f.statusNote = patchNote;
                        } else if (before != f.status) {
                            f.statusNote = "verified on server: " + d.reason();
                        }
                        if (before != f.status) {
                            log.add(reboot ? HostEvent.Type.PENDING_REBOOT : HostEvent.Type.FIXED, f, f.statusNote);
                        }
                        f.fixedInBuild = h.buildId;
                    }
                    case UNKNOWN -> {
                        if (before != FindingStatus.FALSE_POSITIVE && before != FindingStatus.EXCEPTION) {
                            f.status = FindingStatus.NEEDS_REVIEW;
                            f.statusNote = d.reason();
                            if (f.isRhsa()) unknown.add(f.advisory.rhsaId);
                        }
                    }
                }
                f.statusNote = cut(f.statusNote, 1000);
                f.evidence = cut(evidence(st, d, h, server, now), 8000);
                String verdict = isFixed && f.status == FindingStatus.PATCHED_PENDING_REBOOT ? "FIXED_PENDING_REBOOT" : d.verdict().name();
                proofs.check(f, h, last.get(f.id), verdict, d.method(), d.reason() + "\n" + d.detail(), server);
                counts.merge(f.status.name(), 1, Integer::sum);
            }
            if (build != null && build.fixedAtStart == null) {
                build.fixedAtStart = fixed;
                build.openAtStart = open;
            }
            history.save(log);
            alerts.evaluate(h, all, now);
            if (!unknown.isEmpty()) {
                manual.open(h, ManualReason.ADVISORY_UNKNOWN,
                        "It could not be decided whether these are fixed: " + String.join(", ", unknown)
                                + ".\nThe version that fixes them is not known here. Load the current Red Hat data file (Offline data page), or export "
                                + "the weekly file with the Results column.");
            } else {
                manual.autoResolve(h, EnumSet.of(ManualReason.ADVISORY_UNKNOWN));
            }
        });
        return counts;
    }

    private static final Pattern INSTALLED_AT = Pattern.compile("^OK .*\\(installed (\\S+)\\)$", Pattern.MULTILINE);

    /** When the fix really arrived: the install time of the packages, and for a kernel the boot after that. "now" when that is not known. */
    static Instant fixedSince(Decision d, Host h, Instant now) {
        Instant t = null;
        Matcher m = INSTALLED_AT.matcher(d.detail());
        while (m.find()) {
            Instant x = Instant.parse(m.group(1));
            if (t == null || x.isAfter(t)) t = x;
        }
        if (t != null && d.verdict() == Decision.Verdict.FIXED && d.detail().contains("Running kernel:") && h.bootedAt != null && h.bootedAt.isAfter(t)) t = h.bootedAt;
        return t == null || t.isAfter(now) ? now : t;
    }

    /** What dnf/yum offers right now. Kept from the last time when it could not be asked. */
    private void applyUpdates(Host h, HostState st, Instant now) {
        h.updatesNote = cut(st.repoNote(), 1000);
        if (st.updates() == null) return;
        h.updatesCheckedAt = now;
        h.updatesTotal = st.updates().size();
        h.updatesSecurity = (int) st.updates().stream().filter(u -> !"OTHER".equals(u.kind) && u.advisories != null).count();
        h.kernelUpdate = st.updates().stream().filter(u -> u.name.equals("kernel") || u.name.equals("kernel-core")).map(u -> u.available).findFirst().orElse(null);
        updates.deleteForHost(h.id);
        for (PendingUpdate u : st.updates()) u.hostId = h.id;
        updates.saveAll(st.updates());
    }

    private HostBuild applyInventory(Host h, HostState st, Instant now, HistoryService.Log log) {
        Inventory inv = st.inventory();
        if (inv == null) return null;
        if (h.buildId != null && !h.buildId.equals(inv.buildId())) {
            h.rebuiltAt = now;
            audit.record("REBUILD_DETECTED", h.ip, "build " + h.buildId + " -> " + inv.buildId());
            log.host(HostEvent.Type.REBUILT, h.id, "Build " + h.buildId + " -> " + inv.buildId());
        }
        h.buildId = inv.buildId();
        h.kernel = inv.kernel();
        h.bootedAt = inv.bootEpoch() == null ? null : Instant.ofEpochSecond(inv.bootEpoch());
        h.agentState = inv.agentState();
        h.agentVersion = inv.agentVersion();
        h.agentHostId = inv.agentHostId();
        h.agentLogAt = inv.agentLogEpoch() == null ? null : Instant.ofEpochSecond(inv.agentLogEpoch());
        HostBuild b = builds.findByHostIdAndBuildId(h.id, h.buildId).orElseGet(() -> {
            HostBuild n = new HostBuild();
            n.hostId = h.id;
            n.buildId = h.buildId;
            n.firstSeen = now;
            return n;
        });
        b.lastSeen = now;
        b.osRelease = h.osRelease;
        b.kernel = h.kernel;
        b.packages = inv.packageCount();
        return builds.save(b);
    }

    private void applyComponents(Host h, HostState st, Instant now) {
        AppScan a = st.apps();
        if (a == null) return;
        h.appScanComplete = a.complete();
        h.appScanNote = a.warnings().isEmpty() ? null : cut(String.join("\n", a.warnings()), 2000);
        components.deleteForHost(h.id);
        List<Component> save = new ArrayList<>();
        for (Component c : a.components()) {
            c.hostId = h.id;
            c.scannedAt = now;
            c.name = cut(c.name, 200);
            c.version = cut(c.version, 100);
            c.path = cut(c.path, 1000);
            c.rpmOwner = cut(c.rpmOwner, 300);
            save.add(c);
        }
        components.saveAll(save);
    }

    private static String serverLine(Host h, HostState st) {
        return cut(h.ip + (h.hostname == null ? "" : " " + h.hostname) + " | " + st.osRelease() + " | logged in with " + st.keyName(), 500);
    }

    private static String evidence(HostState st, Decision d, Host h, String server, Instant now) {
        return d.verdict() + " - " + d.reason() + "\nChecked " + now + " | " + server + "\nBuild " + (h.buildId == null ? "unknown" : h.buildId)
                + " | method: " + d.method() + " | reboot required: " + (st.rebootRequired() == null ? "unknown" : st.rebootRequired())
                + "\n\n" + d.detail();
    }

    private static String linesContaining(String out, String id) {
        if (out == null) return "";
        return out.lines().filter(l -> l.toUpperCase(Locale.ROOT).contains(id)).limit(40)
                .collect(Collectors.joining("\n", "", "\n")).replaceAll("^\n$", "");
    }

    private Outcome noAccess(Host host, AccessResult a) {
        tx.executeWithoutResult(t -> {
            Host h = hosts.findById(host.id).orElseThrow();
            if (h.accessStatus != a.status()) {
                HistoryService.Log l = history.log(Instant.now());
                l.host(HostEvent.Type.ACCESS_LOST, h.id, a.status().name().replace('_', ' ') + ": " + a.message());
                history.save(l);
            }
            h.accessStatus = a.status();
            h.lastCheckAt = Instant.now();
            h.lastError = cut(a.message(), 2000);
        });
        manual.open(host, ManualService.reasonFor(a.status()), a.message());
        return new Outcome(host.id, host.ip, a.status().name(), a.message());
    }

    private Outcome failed(Host host, StepFailed e) {
        tx.executeWithoutResult(t -> {
            Host h = hosts.findById(host.id).orElseThrow();
            h.accessStatus = e.accessStatus;
            h.lastCheckAt = Instant.now();
            h.lastError = cut(e.getMessage(), 2000);
        });
        manual.open(host, e.reason, e.getMessage());
        return new Outcome(host.id, host.ip, e.reason.name(), cut(e.getMessage(), 300));
    }

    private void setPatchResult(Long hostId, String result) {
        tx.executeWithoutResult(t -> hosts.findById(hostId).ifPresent(h -> h.lastPatchResult = cut(result, 2000)));
    }

    private static String summary(Map<String, Integer> counts) {
        return counts.isEmpty() ? "no findings" : counts.entrySet().stream()
                .map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining(", "));
    }

    private static String tail(String s, int max) {
        if (s == null) return "";
        s = s.trim();
        return s.length() <= max ? s : "..." + s.substring(s.length() - max);
    }

    private static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }
}

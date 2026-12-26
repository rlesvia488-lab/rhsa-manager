package com.rhsa.manager.alerts;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.*;
import org.springframework.stereotype.Service;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Compares three things for every VM: what the newest weekly file says, what the history says, and what the server says.
 * Runs after every import and after every check. An alert closes by itself as soon as its reason is gone.
 */
@Service
public class AlertService {
    private static final Set<String> LIVE = Set.of("OPEN", "ACKNOWLEDGED");
    private static final DateTimeFormatter DT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");

    private final AlertRepository alerts;
    private final AppProperties.AlertCfg cfg;

    public AlertService(AlertRepository alerts, AppProperties props) {
        this.alerts = alerts;
        this.cfg = props.getAlerts();
    }

    record Wanted(AlertType type, Finding finding, String detail, String level) {}

    /** After an import: every server at once. */
    /** @return ids of the findings that have an open question now */
    public Set<Long> evaluateAll(Collection<Finding> all, Instant now) {
        Map<Long, List<Finding>> byHost = new LinkedHashMap<>();
        for (Finding f : all) byHost.computeIfAbsent(f.host.id, k -> new ArrayList<>()).add(f);
        Map<Long, List<Alert>> have = new HashMap<>();
        for (Alert a : alerts.findByStatusIn(LIVE)) have.computeIfAbsent(a.host.id, k -> new ArrayList<>()).add(a);
        Set<Long> open = new HashSet<>();
        for (List<Finding> l : byHost.values()) open.addAll(store(l.get(0).host, wanted(l, now), have.getOrDefault(l.get(0).host.id, List.of()), now));
        return open;
    }

    public void evaluate(Host h, List<Finding> findings, Instant now) {
        store(h, findings.isEmpty() ? List.of() : wanted(findings, now), alerts.findByHostIdAndStatusIn(h.id, LIVE), now);
    }

    private Set<Long> store(Host h, List<Wanted> wanted, List<Alert> have, Instant now) {
        Map<String, Alert> byKey = new HashMap<>();
        for (Alert a : have) byKey.put(a.type + ":" + (a.finding == null ? "" : a.finding.id), a);
        Set<Long> open = new HashSet<>();
        for (Wanted w : wanted) {
            Alert a = byKey.remove(w.type() + ":" + (w.finding() == null ? "" : w.finding().id));
            if (a == null) {
                a = new Alert();
                a.host = h;
                a.finding = w.finding();
                a.type = w.type().name();
                a.firstAt = now;
                a.level = w.level();
                a.detail = w.detail();
                a.lastAt = now;
                alerts.save(a);
            } else {
                a.level = w.level();
                a.detail = w.detail();
                a.lastAt = now;
            }
            if (a.status.equals("OPEN") && !a.level.equals("INFO") && a.finding != null) open.add(a.finding.id);
        }
        for (Alert a : byKey.values()) {
            a.status = "RESOLVED";
            a.resolvedAt = now;
        }
        return open;
    }

    public int toleranceMinutes() { return cfg.getToleranceMinutes(); }

    List<Wanted> wanted(List<Finding> l, Instant now) {
        List<Wanted> out = new ArrayList<>();
        boolean inFile = l.stream().anyMatch(f -> f.inLatestScan);
        long unfixed = l.stream().filter(AlertService::vulnerable).count();
        Host h = l.get(0).host;
        if (!inFile && unfixed > 0) {
            Instant seen = l.stream().map(f -> f.lastSeen).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse(null);
            out.add(w(AlertType.SERVER_MISSING, null, unfixed + " open vulnerabilities on this server. It was last in a file on " + fmt(seen)
                    + ". Is the VM still there, and is its Qualys agent running?" + ("MISSING".equals(h.agentState) || "NOT_RUNNING".equals(h.agentState) ? " The last check found the agent " + (h.agentState.equals("MISSING") ? "missing." : "stopped.") : "")));
        }
        if (inFile) {
            Instant newest = l.stream().filter(f -> f.inLatestScan).map(f -> f.lastDetected).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse(null);
            Instant arrived = l.stream().filter(f -> f.inLatestScan).map(f -> f.lastSeen).filter(Objects::nonNull).max(Comparator.naturalOrder()).orElse(now);
            if (newest != null && newest.isBefore(arrived.minus(Duration.ofDays(cfg.getOldDetectionDays())))) {
                out.add(w(AlertType.OLD_DETECTION, null, "Newest detection: " + fmt(newest) + ", " + Duration.between(newest, arrived).toDays() + " days before the file arrived."));
            }
        }
        for (Finding f : l) {
            boolean fixed = f.status == FindingStatus.PATCHED_VERIFIED || f.status == FindingStatus.PATCHED_PENDING_REBOOT;
            if (fixed && f.inLatestScan) {
                boolean reboot = f.status == FindingStatus.PATCHED_PENDING_REBOOT;
                Instant at = f.patchedAt;
                if (f.lastDetected == null || at == null) {
                    out.add(w(AlertType.REPORTED_NO_DATE, f, "Fixed since " + fmt(at) + (reboot ? ", a reboot is still pending." : ".")));
                } else if (f.lastDetected.isAfter(at.plus(Duration.ofMinutes(cfg.getToleranceMinutes())))) {
                    if (reboot) out.add(w(AlertType.NOT_REBOOTED, f, "Updated " + fmt(at) + ", still detected " + fmt(f.lastDetected) + ". Reboot the server to finish the fix."));
                    else out.add(w(AlertType.DETECTED_AFTER_FIX, f, "Fixed " + fmt(at) + ", detected again " + fmt(f.lastDetected) + ". "
                            + (f.isRhsa() ? "The server still shows the fixed package. Look for an old kernel that is still installed, or a second copy of the package."
                            : "The server still shows the fixed version. Look for another copy of the file.")));
                } else {
                    out.add(w(AlertType.WAITING_FOR_SCAN, f, "Fixed " + fmt(at) + ", last detected " + fmt(f.lastDetected) + "."));
                }
            }
            if (!fixed && f.inLatestScan && f.qualysReopenedAt != null && (f.qualysFixedAt == null || !f.qualysReopenedAt.isBefore(f.qualysFixedAt))) {
                out.add(w(AlertType.QUALYS_REOPENED, f, "Qualys: fixed " + fmt(f.qualysFixedAt) + ", reopened " + fmt(f.qualysReopenedAt) + ", last detected " + fmt(f.lastDetected) + "."));
            }
            if (vulnerable(f)) {
                boolean byHand = h.accessStatus == com.rhsa.manager.domain.AccessStatus.MANUAL_ONLY;
                if (byHand && f.inLatestScan && f.lastFixedAt != null && f.lastDetected != null && f.lastDetected.isAfter(f.lastFixedAt) && f.timesReturned != null && f.timesReturned > 0) {
                    out.add(w(AlertType.DETECTED_AFTER_FIX, f, "Marked as fixed by hand " + fmt(f.lastFixedAt) + ", detected again " + fmt(f.lastDetected) + ". It is open again in the manual checks."));
                }
                boolean returned = !byHand && f.timesReturned != null && f.timesReturned > 0;
                if (returned) {
                    out.add(w(AlertType.CAME_BACK, f, "Fixed " + fmt(f.lastFixedAt) + ", back since the check of " + fmt(f.lastCheckedAt)
                            + (f.lostInBuild != null ? ". The VM was rebuilt in between." : ".") + (f.timesReturned > 1 ? " This happened " + f.timesReturned + " times." : "")));
                }
                if (!f.inLatestScan && inFile && f.lastCheckedAt != null && f.lastSeen != null && f.lastCheckedAt.isAfter(f.lastSeen)) {
                    out.add(w(AlertType.GONE_NOT_FIXED, f, "Last in a file on " + fmt(f.lastSeen) + ". Server check of " + fmt(f.lastCheckedAt) + ": " + f.reason + "."));
                }
                if ("NOT_OFFERED".equals(f.repoState) && f.isRhsa()) out.add(w(AlertType.NO_UPDATE_IN_REPO, f, "Server: " + f.reason + "."));
            }
            if ("CONFLICT".equals(f.repoState)) out.add(w(AlertType.TOOLS_DISAGREE, f, "dnf still offers " + f.advisory.rhsaId + ", while the installed packages have the version Red Hat or Qualys asks for."));
        }
        return out;
    }

    private static boolean vulnerable(Finding f) { return f.status == FindingStatus.OPEN || f.status == FindingStatus.PATCH_FAILED; }

    private static Wanted w(AlertType t, Finding f, String detail) { return new Wanted(t, f, detail, t.level); }

    private static String fmt(Instant i) { return i == null ? "an unknown date" : LocalDateTime.ofInstant(i, ZoneId.systemDefault()).format(DT); }
}

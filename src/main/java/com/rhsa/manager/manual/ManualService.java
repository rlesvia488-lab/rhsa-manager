package com.rhsa.manager.manual;

import com.rhsa.manager.domain.*;
import com.rhsa.manager.repo.ManualTaskRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/** The manual handling queue: one active task per host and reason. */
@Service
public class ManualService {
    public static final Set<ManualStatus> ACTIVE = EnumSet.of(ManualStatus.OPEN, ManualStatus.IN_PROGRESS);
    /** Reasons that go away by themselves once the automation reaches and checks the host. */
    public static final Set<ManualReason> CHECK_REASONS = EnumSet.of(ManualReason.NO_KEY_ACCESS,
            ManualReason.UNREACHABLE, ManualReason.NO_SUDO, ManualReason.HOST_KEY_MISMATCH,
            ManualReason.VERIFY_FAILED, ManualReason.UNSUPPORTED_OS);

    private final ManualTaskRepository repo;

    public ManualService(ManualTaskRepository repo) { this.repo = repo; }

    public static ManualReason reasonFor(AccessStatus s) {
        return switch (s) {
            case NO_KEY_ACCESS -> ManualReason.NO_KEY_ACCESS;
            case UNREACHABLE -> ManualReason.UNREACHABLE;
            case NO_SUDO -> ManualReason.NO_SUDO;
            case HOST_KEY_MISMATCH -> ManualReason.HOST_KEY_MISMATCH;
            default -> ManualReason.VERIFY_FAILED;
        };
    }

    /** True while a server that lost something after patching waits for a person */
    public boolean stoppedByPatch() { return repo.existsByReasonAndStatusInAndDetailsStartingWith(ManualReason.PATCH_FAILED, ACTIVE, com.rhsa.manager.verify.HostWorker.TROUBLE); }

    /** Servers with at least one open task */
    public long servers() { return repo.countServers(ACTIVE); }

    @Transactional
    public ManualTask open(Host host, ManualReason reason, String details) {
        String d = details == null ? null : details.substring(0, Math.min(4000, details.length()));
        List<ManualTask> existing = repo.findByHostIdAndReasonAndStatusIn(host.id, reason, ACTIVE);
        if (!existing.isEmpty()) {
            ManualTask t = existing.get(0);
            t.details = d;
            t.occurrences++;
            t.updatedAt = Instant.now();
            return repo.save(t);
        }
        ManualTask t = new ManualTask();
        t.host = host;
        t.reason = reason;
        t.details = d;
        return repo.save(t);
    }

    /** The task of a server a person has to check. A closed one opens again only when a new weekly file still names the server. */
    @Transactional
    public void noSsh(Host host, String details, boolean inFile) {
        String d = details.substring(0, Math.min(4000, details.length()));
        List<ManualTask> active = repo.findByHostIdAndReasonAndStatusIn(host.id, ManualReason.NO_SSH, ACTIVE);
        if (!active.isEmpty()) {
            ManualTask t = active.get(0);
            if (inFile && (t.updatedAt == null || t.updatedAt.isBefore(Instant.now().minusSeconds(86400)))) t.occurrences++; // HO, HA and VH of one week count once
            if (inFile || !d.equals(t.details)) t.updatedAt = Instant.now();
            t.details = d;
            repo.save(t);
        } else if (inFile || repo.findByHostIdAndReasonAndStatusIn(host.id, ManualReason.NO_SSH, EnumSet.allOf(ManualStatus.class)).isEmpty()) {
            ManualTask t = new ManualTask();
            t.host = host;
            t.reason = ManualReason.NO_SSH;
            t.details = d;
            repo.save(t);
        }
    }

    /** Closes active tasks for these reasons because the automation now succeeded. */
    @Transactional
    public int autoResolve(Host host, Set<ManualReason> reasons) { return autoResolve(host, reasons, "Auto-resolved: automation succeeded on " + Instant.now()); }

    @Transactional
    public int autoResolve(Host host, Set<ManualReason> reasons, String note) {
        int n = 0;
        for (ManualTask t : repo.findByHostIdAndStatusIn(host.id, ACTIVE)) {
            if (!reasons.contains(t.reason)) continue;
            t.status = ManualStatus.AUTO_RESOLVED;
            t.resolvedAt = Instant.now();
            t.updatedAt = t.resolvedAt;
            t.notes = (t.notes == null ? "" : t.notes + "\n") + note;
            repo.save(t);
            n++;
        }
        return n;
    }
}

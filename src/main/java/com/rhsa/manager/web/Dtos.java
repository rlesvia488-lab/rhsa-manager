package com.rhsa.manager.web;

import com.rhsa.manager.catalog.CatalogImport;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.proof.ProofRecord;
import com.rhsa.manager.rules.FixRule;
import com.rhsa.manager.scan.Component;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;

/** JSON shapes sent to the UI (entities are never serialized directly). */
public final class Dtos {
    private Dtos() {}

    public record PageDto<T>(List<T> items, long total, int page, int size) {}

    public record HostDto(Long id, String ip, String hostname, String os, String osRelease, String groupName,
                          boolean groupOverride, String workingKey, AccessStatus accessStatus, Instant lastAccessAt,
                          Instant lastCheckAt, Boolean rebootRequired, Instant lastPatchAttemptAt,
                          String lastPatchResult, String lastError, String buildId, Instant rebuiltAt, String kernel,
                          String agentState, String agentVersion, Instant agentLogAt, Boolean appScanComplete, String appScanNote,
                          String trigram, String env, String placementSource, String application, String decom, Boolean internetFacing,
                          Integer updatesTotal, Integer updatesSecurity, String kernelUpdate, Instant updatesCheckedAt, String updatesNote, Instant bootedAt, String sshMode, String byHand) {
        public static HostDto of(Host h) {
            return new HostDto(h.id, h.ip, h.hostname, h.os, h.osRelease, h.groupName, h.groupOverride, h.workingKey,
                    h.accessStatus, h.lastAccessAt, h.lastCheckAt, h.rebootRequired, h.lastPatchAttemptAt,
                    h.lastPatchResult, h.lastError, h.buildId, h.rebuiltAt, h.kernel, h.agentState, h.agentVersion,
                    h.agentLogAt, h.appScanComplete, h.appScanNote, h.trigram, h.env, h.placementSource, h.application, h.decom, h.internetFacing,
                    h.updatesTotal, h.updatesSecurity, h.kernelUpdate, h.updatesCheckedAt, h.updatesNote, h.bootedAt, h.sshMode, h.byHand);
        }
    }

    public record FindingDto(Long id, Long hostId, String ip, String hostname, String rhsaId, String qid, String title,
                             String severity, String cves, FindingStatus status, String statusNote, boolean inLatestScan,
                             Instant firstSeen, Instant lastSeen, LocalDate dueDate, boolean overdue, Instant patchedAt,
                             Instant verifiedAt, Instant lastCheckedAt, String evidence, String owner,
                             String actionPlan, LocalDate targetDate, String category, String method, String reason,
                             String scanResult, String nextStep, Integer timesReturned,
                             String trigram, String env, Instant firstDetected, Instant lastDetected, Instant lastFixedAt, String repoState,
                             Integer qds, String threats, String ticket, String sourceId, Instant qualysFixedAt, Instant qualysReopenedAt, String fileKind) {}

    public record ProofDto(Long id, String kind, String verdict, String method, Instant at, String server, String buildId,
                           String content, String hash) {
        public static ProofDto of(ProofRecord p) {
            return new ProofDto(p.id, p.kind, p.verdict, p.method, p.at, p.server, p.buildId, p.content, p.hash);
        }
    }

    /** intact = the hash chain of this finding was checked and nothing was changed or removed */
    public record ProofHistory(boolean intact, List<ProofDto> records) {}

    public record ComponentDto(String type, String name, String version, String path, String rpmOwner, Boolean running) {
        public static ComponentDto of(Component c) { return new ComponentDto(c.type, c.name, c.version, c.path, c.rpmOwner, c.running); }
    }

    public record BuildDto(String buildId, String osRelease, String kernel, Integer packages, Instant firstSeen, Instant lastSeen,
                           Integer fixedAtStart, Integer openAtStart) {
        public static BuildDto of(HostBuild b) {
            return new BuildDto(b.buildId, b.osRelease, b.kernel, b.packages, b.firstSeen, b.lastSeen, b.fixedAtStart, b.openAtStart);
        }
    }

    public record CatalogDto(Map<Integer, Long> advisoriesByRelease, List<CatalogImportDto> imports) {}

    public record CatalogImportDto(Long id, String fileName, Instant importedAt, String importedBy, int advisories, String newest, String sha256) {
        public static CatalogImportDto of(CatalogImport c) {
            return new CatalogImportDto(c.id, c.fileName, c.importedAt, c.importedBy, c.advisories, c.newest, c.sha256);
        }
    }

    public record RuleDto(Long id, String qid, String cve, String component, String fixedVersions, String note, String createdBy, Instant createdAt) {
        public static RuleDto of(FixRule r) {
            return new RuleDto(r.id, r.qid, r.cve, r.component, r.fixedVersions, r.note, r.createdBy, r.createdAt);
        }
    }

    public record RuleUpdate(String qid, String cve, String component, String fixedVersions, String note) {}

    /** A finding type that no rule covers yet, with what is needed to write one. */
    public record MissingRule(String qid, String title, String category, String severity, String cves, long servers, String sampleResult, String sampleEvidence) {}

    public record FindingUpdate(FindingStatus status, String owner, String actionPlan, LocalDate targetDate,
                                String statusNote) {}

    public record HostUpdate(String groupName, String trigram, String env, String sshMode) {}

    public record AttemptDto(String keyName, SshOutcome outcome, String message, Instant at) {
        public static AttemptDto of(SshAttempt a) { return new AttemptDto(a.keyName, a.outcome, a.message, a.at); }
    }

    public record HostDetail(HostDto host, List<FindingDto> findings, List<AttemptDto> attempts, List<ManualDto> manual,
                             List<ComponentDto> components, List<BuildDto> builds) {}

    public record ManualDto(Long id, Long hostId, String ip, String hostname, ManualReason reason, String details,
                            ManualStatus status, String assignee, String notes, int occurrences, Instant createdAt,
                            Instant updatedAt, Instant resolvedAt, String trigram, String env) {
        public static ManualDto of(ManualTask t) {
            return new ManualDto(t.id, t.host.id, t.host.ip, t.host.hostname, t.reason, t.details, t.status, t.assignee,
                    t.notes, t.occurrences, t.createdAt, t.updatedAt, t.resolvedAt, t.host.trigram, t.host.env);
        }
    }

    /** fixed: findings the person fixed on the server, only for servers without SSH access */
    public record ManualUpdate(ManualStatus status, String assignee, String notes, List<Long> fixed) {}

    public record RunDto(Long id, JobType type, String triggeredBy, Instant startedAt, Instant finishedAt,
                         JobStatus status, String summary) {
        public static RunDto of(JobRun r) {
            return new RunDto(r.id, r.type, r.triggeredBy, r.startedAt, r.finishedAt, r.status, r.summary);
        }
    }

    public record ImportDto(Long id, String fileName, Instant importedAt, String importedBy, int totalRows,
                            int rhsaRows, int skippedRows, int hosts, int newFindings, int goneFromScan, String warnings,
                            Integer findingsInFile, Integer alreadyFixedAtImport, Integer alerts, Instant newestDetection, String kind, Long roundId, Integer byHand) {
        public static ImportDto of(ImportBatch b) {
            return new ImportDto(b.id, b.fileName, b.importedAt, b.importedBy, b.totalRows, b.rhsaRows, b.skippedRows,
                    b.hosts, b.newFindings, b.goneFromScan, b.warnings, b.findingsInFile, b.alreadyFixedAtImport, b.alerts, b.newestDetection, b.kind, b.roundId == null ? b.id : b.roundId, b.byHand);
        }
    }

    /** Where the findings of one imported file stand today. */
    public record FileProgress(ImportDto file, boolean tracked, long inFile, long fixed, long pendingReboot, long open,
                               long needsReview, long exception, Map<String, Long> byStatus) {}

    /** What arrived for one week: one file, or one per kind. total counts a finding once, also when two files hold it. */
    public record RoundDto(Long id, String name, Instant importedAt, List<FileProgress> files, List<String> missing, FileProgress total) {}

    public record FileDetail(FileProgress progress, Long previousId, String previousName,
                             long newSincePrevious, long goneSincePrevious, long reportedButFixed) {}

    public record CompareDto(ImportDto base, ImportDto target, long newCount, long goneCount, long reportedButFixedCount,
                             List<FindingDto> newInTarget, List<FindingDto> goneFromTarget,
                             List<FindingDto> reportedButFixed) {}

    public record ReportFile(String name, long size, Instant modified) {}

    public record Dashboard(Map<String, Long> summary, Map<String, Long> accessByStatus, Map<String, Long> openBySeverity,
                            ImportDto lastImport, List<RunDto> recentRuns, boolean jobRunning,
                            List<GroupDto> groups, List<AreaDto> areas, int rulesMissing, Map<Integer, Long> catalog) {}

    public record AreaDto(String category, long fixed, long open, long other) {}

    public record GroupDto(String name, boolean autoPatch, boolean autoReboot, List<String> windows, String ipPrefix,
                           String hostnamePattern, String trigram, String env) {}

    /** all: install every update dnf/yum offers, not only the reported advisories */
    public record HostIds(List<Long> hostIds, boolean all, boolean test) {}

    public record Message(String message) {}

    public record AuditDto(Instant at, String username, String action, String target, String details) {
        public static AuditDto of(AuditEvent e) { return new AuditDto(e.at, e.username, e.action, e.target, e.details); }
    }
}

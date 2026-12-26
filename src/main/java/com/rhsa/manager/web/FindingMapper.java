package com.rhsa.manager.web;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.report.Advice;
import com.rhsa.manager.report.ReportService;
import com.rhsa.manager.web.Dtos.FindingDto;
import org.springframework.stereotype.Component;

import java.time.Instant;

@Component
public class FindingMapper {
    private final ReportService reports;

    public FindingMapper(ReportService reports) { this.reports = reports; }

    public FindingDto toDto(Finding f, Instant now) {
        return new FindingDto(f.id, f.host.id, f.host.ip, f.host.hostname, f.advisory.rhsaId, f.qid, f.title, f.severity,
                f.advisory.cves, f.status, f.statusNote, f.inLatestScan, f.firstSeen, f.lastSeen, reports.dueDate(f),
                reports.isOverdue(f, now), f.patchedAt, f.verifiedAt, f.lastCheckedAt, f.evidence, f.owner,
                f.actionPlan, f.targetDate, f.cat().name(), f.method, f.reason, f.scanResult, Advice.nextStep(f),
                f.timesReturned, f.host.trigram, f.host.env, f.firstDetected, f.lastDetected, f.lastFixedAt, f.repoState,
                f.qds, f.threats, f.ticket, f.sourceId, f.qualysFixedAt, f.qualysReopenedAt, f.fileKind);
    }
}

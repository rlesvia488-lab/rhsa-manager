package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;
import java.time.LocalDate;

/** One RHSA reported on one host. */
@Entity
@org.hibernate.annotations.DynamicUpdate // an import and a check may write the same row at the same time: only changed columns are written
@Table(name = "finding",
        uniqueConstraints = @UniqueConstraint(name = "ux_finding_host_adv", columnNames = {"host_id", "advisory_id"}),
        indexes = {@Index(name = "ix_finding_status", columnList = "status")})
public class Finding {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    @ManyToOne(optional = false, fetch = FetchType.EAGER)
    @JoinColumn(name = "host_id")
    public Host host;

    @ManyToOne(optional = false, fetch = FetchType.EAGER)
    @JoinColumn(name = "advisory_id")
    public Advisory advisory;

    @Column(length = 32)
    public String qid;
    @Column(length = 1000)
    public String title;
    @Column(length = 8)
    public String severity;

    @Enumerated(EnumType.STRING) @Column(length = 32, nullable = false)
    public FindingStatus status = FindingStatus.OPEN;
    @Column(length = 1000)
    public String statusNote;

    /** First / last time the Qualys CSV contained this finding */
    public Instant firstSeen;
    public Instant lastSeen;
    public boolean inLatestScan = true;
    /** Kind of the newest file that held it: HO, HA, VH */
    @Column(length = 16)
    public String fileKind;

    /** First / last detection dates Qualys gives in its file */
    public Instant firstDetected;
    public Instant lastDetected;

    /** When Qualys itself marked it as fixed, and when it opened it again */
    public Instant qualysFixedAt;
    public Instant qualysReopenedAt;
    /** Row id in the weekly file, so results can be looked up there */
    @Column(length = 64)
    public String sourceId;
    /** Qualys Detection Score, 1-100 */
    public Integer qds;
    /** Threat indicators such as "Active Attacks" */
    @Column(length = 500)
    public String threats;
    /** Deadline according to the weekly file */
    public LocalDate fileDeadline;
    @Column(length = 100)
    public String ticket;

    public Instant patchedAt;
    public Instant verifiedAt;
    public Instant lastCheckedAt;
    /** When the server last showed the fix. Unlike patchedAt it is kept when the vulnerability comes back. */
    public Instant lastFixedAt;
    /** What dnf/yum said: OFFERED, INSTALLED, NOT_OFFERED, CONFLICT (offered although the RPMs look fixed). Null = not asked. */
    @Column(length = 16)
    public String repoState;
    @Column(length = 8000)
    public String evidence;

    /** Category name (RHEL, APACHE, WSO2, ...). Text, so new categories need no database change. */
    @Column(length = 16)
    public String category;
    /** What Qualys saw: the Results column of the newest file */
    @Column(length = 8000)
    public String scanResult;
    /** How the last answer was reached, and why */
    @Column(length = 100)
    public String method;
    @Column(length = 1000)
    public String reason;
    /** Build of the VM in which this was last seen fixed */
    @Column(length = 16)
    public String fixedInBuild;
    /** Set when the fix was lost in a rebuild of the VM. Cleared as soon as it is fixed again. */
    @Column(length = 16)
    public String lostInBuild;
    public Integer timesReturned;

    /** Plan of action */
    public String owner;
    @Column(length = 2000)
    public String actionPlan;
    public LocalDate targetDate;
    /** What the weekly file said last time. As long as owner / actionPlan equal these, a new file may change them. */
    public String fileOwner;
    @Column(length = 2000)
    public String filePlan;

    public Category cat() {
        try { return category == null ? Category.RHEL : Category.valueOf(category); } catch (IllegalArgumentException e) { return Category.OTHER; }
    }

    /** True for Red Hat advisories, false for application findings (Apache, WSO2, Spring ...). */
    public boolean isRhsa() { return advisory.rhsaId.startsWith("RHSA-"); }
}

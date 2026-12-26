package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@org.hibernate.annotations.DynamicUpdate // an import and a check may write the same row at the same time: only changed columns are written
@Table(name = "host", indexes = @Index(name = "ux_host_ip", columnList = "ip", unique = true))
public class Host {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    @Column(nullable = false, length = 64)
    public String ip;
    public String hostname;
    /** OS as reported by Qualys */
    public String os;
    /** /etc/redhat-release as read over SSH */
    public String osRelease;
    public Integer majorVersion;
    public String groupName = "default";
    /** true when a user set the group in the UI; rules then no longer move the host */
    public boolean groupOverride = false;

    /** Application group (three letters) and environment the VM belongs to */
    @Column(length = 32)
    public String trigram;
    @Column(length = 32)
    public String env;
    /** EXCEL, HOSTNAME or MANUAL: where trigram and env came from. MANUAL is never overwritten. */
    @Column(length = 16)
    public String placementSource;

    public String application;
    /** Planned end of life, as written in the weekly file */
    public String decom;
    public Boolean internetFacing;
    @Column(length = 32)
    public String assetId;

    /** What dnf/yum offered at the last check. Null = could not be asked. */
    public Integer updatesTotal;
    public Integer updatesSecurity;
    /** Newer kernel the repository offers */
    public String kernelUpdate;
    public Instant updatesCheckedAt;
    @Column(length = 1000)
    public String updatesNote;

    /** KEY1 / KEY2: the key that worked last time, tried first next time */
    @Column(length = 8)
    public String workingKey;

    @Enumerated(EnumType.STRING) @Column(length = 32)
    public AccessStatus accessStatus = AccessStatus.UNKNOWN;
    /** Set by hand: SSH or MANUAL. Null = the rule under Settings decides. */
    @Column(length = 8)
    public String sshMode;
    /** Why this server is checked by a person. Null = checked over SSH. */
    @Column(length = 300)
    public String byHand;
    public Instant lastAccessAt;
    public Instant lastCheckAt;
    public Boolean rebootRequired;
    public Instant lastPatchAttemptAt;
    public Instant rebootRequestedAt;
    @Column(length = 2000)
    public String lastPatchResult;
    @Column(length = 2000)
    public String lastError;
    /** Identity of the current build of the VM, and when it last changed */
    @Column(length = 16)
    public String buildId;
    public Instant rebuiltAt;
    public String kernel;
    public Instant bootedAt;
    /** Qualys agent: ACTIVE, NOT_RUNNING or MISSING */
    @Column(length = 16)
    public String agentState;
    public String agentVersion;
    public String agentHostId;
    public Instant agentLogAt;
    /** Null = never scanned */
    public Boolean appScanComplete;
    @Column(length = 2000)
    public String appScanNote;
    public Instant createdAt = Instant.now();
}

package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** Work the automation could not do; handled by a person. */
@Entity
@Table(name = "manual_task", indexes = @Index(name = "ix_manual_status", columnList = "status"))
public class ManualTask {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @ManyToOne(optional = false, fetch = FetchType.EAGER)
    @JoinColumn(name = "host_id")
    public Host host;
    @Enumerated(EnumType.STRING) @Column(length = 32)
    public ManualReason reason;
    @Column(length = 4000)
    public String details;
    @Enumerated(EnumType.STRING) @Column(length = 32)
    public ManualStatus status = ManualStatus.OPEN;
    public String assignee;
    @Column(length = 4000)
    public String notes;
    public int occurrences = 1;
    public Instant createdAt = Instant.now();
    public Instant updatedAt = Instant.now();
    public Instant resolvedAt;
}

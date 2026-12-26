package com.rhsa.manager.history;

import jakarta.persistence.*;
import java.time.Instant;

/** One line in the history of a VM. Only changes are stored; what each weekly file held is in finding_occurrence. */
@Entity
@Table(name = "host_event", indexes = {@Index(name = "ix_event_host", columnList = "hostId, at"), @Index(name = "ix_event_at", columnList = "at")})
public class HostEvent {
    public enum Type { REPORTED, BACK_IN_FILE, GONE_FROM_FILE, FIXED, PENDING_REBOOT, PATCHED, PATCH_FAILED, CAME_BACK, DECISION, REBUILT, ACCESS_LOST, ACCESS_OK, UPDATED_ALL, CHECKED_BY_HAND }

    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    public Long hostId;
    public Long findingId;
    public Long batchId;
    public Instant at;
    @Column(length = 24)
    public String type;
    @Column(length = 64)
    public String advisory;
    @Column(length = 8)
    public String severity;
    @Column(length = 1000)
    public String detail;
}

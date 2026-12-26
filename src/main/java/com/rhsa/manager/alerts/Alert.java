package com.rhsa.manager.alerts;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.domain.Host;
import jakarta.persistence.*;
import java.time.Instant;

/** Something that does not add up between the weekly file, the history and the server. */
@Entity
@Table(name = "alert", indexes = {@Index(name = "ix_alert_host", columnList = "host_id"), @Index(name = "ix_alert_status", columnList = "status")})
public class Alert {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @ManyToOne(optional = false, fetch = FetchType.EAGER) @JoinColumn(name = "host_id")
    public Host host;
    /** Null for alerts about the whole server */
    @ManyToOne(fetch = FetchType.EAGER) @JoinColumn(name = "finding_id")
    public Finding finding;
    @Column(length = 32, nullable = false)
    public String type;
    @Column(length = 8, nullable = false)
    public String level;
    @Column(length = 1500)
    public String detail;
    /** OPEN, ACKNOWLEDGED (seen by a person, stays quiet) or RESOLVED (the reason is gone) */
    @Column(length = 16, nullable = false)
    public String status = "OPEN";
    public Instant firstAt;
    public Instant lastAt;
    public Instant resolvedAt;
    @Column(length = 100)
    public String acknowledgedBy;
    @Column(length = 1000)
    public String note;
}

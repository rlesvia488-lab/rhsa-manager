package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "audit_event")
public class AuditEvent {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    public Instant at = Instant.now();
    public String username;
    public String action;
    public String target;
    @Column(length = 4000)
    public String details;
}

package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "ssh_attempt", indexes = @Index(name = "ix_attempt_host", columnList = "host_id"))
public class SshAttempt {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @ManyToOne(optional = false, fetch = FetchType.EAGER)
    @JoinColumn(name = "host_id")
    public Host host;
    @Column(length = 8)
    public String keyName;
    @Enumerated(EnumType.STRING) @Column(length = 32)
    public SshOutcome outcome;
    @Column(length = 1000)
    public String message;
    public Instant at = Instant.now();
}

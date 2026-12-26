package com.rhsa.manager.proof;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * One piece of proof for one finding. Records are only ever added. Each one carries the hash of the record before it,
 * so a later edit or deletion in the middle of a finding's history shows up when the chain is checked.
 */
@Entity
@Table(name = "proof_record", indexes = {@Index(name = "ix_proof_finding", columnList = "findingId"),
        @Index(name = "ix_proof_host", columnList = "hostId")})
public class ProofRecord {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @Column(nullable = false, updatable = false)
    public Long findingId;
    @Column(updatable = false)
    public Long hostId;
    /** CHECK (read from the server), PATCH (command output), DECISION (made by a person) */
    @Column(length = 16, updatable = false)
    public String kind;
    @Column(length = 32, updatable = false)
    public String verdict;
    @Column(length = 100, updatable = false)
    public String method;
    @Column(updatable = false)
    public Instant at;
    /** ip, hostname, OS, login key: who was asked */
    @Column(length = 500, updatable = false)
    public String server;
    /** Which weekly build of the VM */
    @Column(length = 16, updatable = false)
    public String buildId;
    @Column(length = 12000, updatable = false)
    public String content;
    @Column(length = 64, updatable = false)
    public String prevHash;
    @Column(length = 64, updatable = false)
    public String hash;
}

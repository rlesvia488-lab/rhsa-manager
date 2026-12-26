package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** One build of a VM. A weekly rebuild gives the server a new machine identity, which starts a new row here. */
@Entity
@Table(name = "host_build", uniqueConstraints = @UniqueConstraint(name = "ux_build_host", columnNames = {"hostId", "buildId"}))
public class HostBuild {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @Column(nullable = false)
    public Long hostId;
    @Column(nullable = false, length = 16)
    public String buildId;
    public String osRelease;
    public String kernel;
    public Integer packages;
    public Instant firstSeen;
    public Instant lastSeen;
    /** Findings of this server already fixed / still open the first time this build was checked */
    public Integer fixedAtStart;
    public Integer openAtStart;
}

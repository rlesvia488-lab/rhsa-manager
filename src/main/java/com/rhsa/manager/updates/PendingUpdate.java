package com.rhsa.manager.updates;

import jakarta.persistence.*;

/** One package update dnf/yum offers on a server right now. Replaced at every check. */
@Entity
@Table(name = "pending_update", indexes = @Index(name = "ix_update_host", columnList = "hostId"))
public class PendingUpdate {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    public Long hostId;
    @Column(length = 200)
    public String name;
    @Column(length = 32)
    public String arch;
    @Column(length = 200)
    public String installed;
    @Column(length = 200)
    public String available;
    @Column(length = 200)
    public String repo;
    /** KERNEL, SECURITY or OTHER */
    @Column(length = 16)
    public String kind;
    @Column(length = 500)
    public String advisories;
}

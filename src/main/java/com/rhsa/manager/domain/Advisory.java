package com.rhsa.manager.domain;

import jakarta.persistence.*;

@Entity
@Table(name = "advisory", indexes = @Index(name = "ux_advisory_rhsa", columnList = "rhsaId", unique = true))
public class Advisory {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @Column(nullable = false, length = 32)
    public String rhsaId;
    @Column(length = 1000)
    public String title;
    @Column(length = 8)
    public String severity;
    @Column(length = 4000)
    public String cves;
}

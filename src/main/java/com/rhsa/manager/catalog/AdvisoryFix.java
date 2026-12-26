package com.rhsa.manager.catalog;

import jakarta.persistence.*;

/** Fixed package versions of one Red Hat advisory for one RHEL major release, from Red Hat's own data files. */
@Entity
@Table(name = "advisory_fix", uniqueConstraints = @UniqueConstraint(name = "ux_fix_adv_major", columnNames = {"rhsaId", "major"}))
public class AdvisoryFix {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @Column(nullable = false, length = 32)
    public String rhsaId;
    @Column(nullable = false)
    public Integer major;
    @Column(length = 500)
    public String title;
    @Column(length = 32)
    public String severity;
    /** One "name epoch:version-release" per line */
    @Column(length = org.hibernate.Length.LONG32)
    public String packages;
}

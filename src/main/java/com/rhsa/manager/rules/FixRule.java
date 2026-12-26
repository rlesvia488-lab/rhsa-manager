package com.rhsa.manager.rules;

import jakarta.persistence.*;
import java.time.Instant;

/** "This QID (or CVE) is fixed when component X is at least version Y." Written once, applied to every server. */
@Entity
@Table(name = "fix_rule", indexes = {@Index(name = "ix_rule_qid", columnList = "qid"), @Index(name = "ix_rule_cve", columnList = "cve")})
public class FixRule {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @Column(length = 32)
    public String qid;
    @Column(length = 32)
    public String cve;
    /** Component names, comma separated: apache-httpd, tomcat, wso2am, spring-beans, log4j-core ... */
    @Column(length = 500, nullable = false)
    public String component;
    /** First fixed version of each branch, comma separated: 5.3.39, 6.0.23, 6.1.12 */
    @Column(length = 500, nullable = false)
    public String fixedVersions;
    @Column(length = 1000)
    public String note;
    public String createdBy;
    public Instant createdAt = Instant.now();
}

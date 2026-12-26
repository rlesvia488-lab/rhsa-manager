package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "job_run")
public class JobRun {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    @Enumerated(EnumType.STRING) @Column(length = 16)
    public JobType type;
    /** schedule / user name / import */
    public String triggeredBy;
    public Instant startedAt = Instant.now();
    public Instant finishedAt;
    @Enumerated(EnumType.STRING) @Column(length = 16)
    public JobStatus status = JobStatus.RUNNING;
    @Column(length = 4000)
    public String summary;
}

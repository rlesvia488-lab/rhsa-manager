package com.rhsa.manager.domain;

import jakarta.persistence.*;

/** "This finding was in this imported file." Lets every weekly file be followed up on its own. */
@Entity
@Table(name = "finding_occurrence",
        uniqueConstraints = @UniqueConstraint(name = "ux_occ_finding_batch", columnNames = {"finding_id", "batch_id"}),
        indexes = @Index(name = "ix_occ_batch", columnList = "batch_id"))
public class FindingOccurrence {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;

    @ManyToOne(optional = false, fetch = FetchType.EAGER)
    @JoinColumn(name = "finding_id")
    public Finding finding;

    @ManyToOne(optional = false, fetch = FetchType.EAGER)
    @JoinColumn(name = "batch_id")
    public ImportBatch batch;

    /** Severity Qualys gave in this file (it can change between weeks) */
    @Column(length = 8)
    public String severity;

    public java.time.Instant lastDetected;
    /** Status on the server when this file arrived, and when the next file arrived (null while this is the newest file) */
    @Column(length = 32)
    public String statusAtImport;
    @Column(length = 32)
    public String statusAtEnd;
    /** True when the finding had never been in a file before */
    public Boolean firstTime;
    /** Kind of the row (HO, HA, VH), also when it came in one file with everything */
    @Column(length = 16)
    public String fileKind;
}

package com.rhsa.manager.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "import_batch")
public class ImportBatch {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    public String fileName;
    public Instant importedAt = Instant.now();
    public String importedBy;
    public int totalRows;
    public int rhsaRows;
    public int skippedRows;
    public int hosts;
    public int newFindings;
    public int goneFromScan;
    /** Distinct host+RHSA findings in this file */
    public Integer findingsInFile;
    /** Findings in this file that the server already showed as fixed when the file arrived */
    public Integer alreadyFixedAtImport;
    /** Open alerts right after this file was matched */
    public Integer alerts;
    /** Newest "last detected" date in the file */
    public Instant newestDetection;
    @Column(length = 64)
    public String sha256;
    @Column(length = 2000)
    public String warnings;
    /** Servers in this file without SSH access, sent to the manual checks */
    public Integer byHand;
    /** HO, HA, VH ... Null = one file with everything */
    @Column(length = 16)
    public String kind;
    /** Files of the same week share this: the id of the first one */
    public Long roundId;
}

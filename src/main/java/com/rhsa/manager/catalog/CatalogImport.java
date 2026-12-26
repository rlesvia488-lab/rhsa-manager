package com.rhsa.manager.catalog;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "catalog_import")
public class CatalogImport {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    public String fileName;
    public Instant importedAt = Instant.now();
    public String importedBy;
    public int advisories;
    /** Newest advisory id in the file: shows how fresh the data is */
    public String newest;
    @Column(length = 64)
    public String sha256;
}

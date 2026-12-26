package com.rhsa.manager.repo;

import com.rhsa.manager.domain.ImportBatch;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface ImportBatchRepository extends JpaRepository<ImportBatch, Long> {
    List<ImportBatch> findTop50ByOrderByImportedAtDesc();
    Optional<ImportBatch> findFirstByOrderByImportedAtDesc();
    Optional<ImportBatch> findFirstByImportedAtBeforeOrderByImportedAtDesc(java.time.Instant before);
    List<ImportBatch> findTop12ByOrderByImportedAtDesc();
    List<ImportBatch> findAllByOrderByImportedAtDescIdDesc();
}

package com.rhsa.manager.catalog;

import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface CatalogImportRepository extends JpaRepository<CatalogImport, Long> {
    List<CatalogImport> findTop20ByOrderByImportedAtDesc();
}

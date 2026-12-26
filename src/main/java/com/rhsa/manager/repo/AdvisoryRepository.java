package com.rhsa.manager.repo;

import com.rhsa.manager.domain.Advisory;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface AdvisoryRepository extends JpaRepository<Advisory, Long> {
    Optional<Advisory> findByRhsaId(String rhsaId);
}

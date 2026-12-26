package com.rhsa.manager.repo;

import com.rhsa.manager.domain.HostBuild;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface HostBuildRepository extends JpaRepository<HostBuild, Long> {
    Optional<HostBuild> findByHostIdAndBuildId(Long hostId, String buildId);
    List<HostBuild> findTop20ByHostIdOrderByFirstSeenDesc(Long hostId);
}

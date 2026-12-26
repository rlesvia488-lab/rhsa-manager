package com.rhsa.manager.repo;

import com.rhsa.manager.domain.SshAttempt;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface SshAttemptRepository extends JpaRepository<SshAttempt, Long> {
    List<SshAttempt> findTop50ByHostIdOrderByAtDesc(Long hostId);
}

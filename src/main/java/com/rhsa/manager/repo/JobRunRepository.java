package com.rhsa.manager.repo;

import com.rhsa.manager.domain.JobRun;
import com.rhsa.manager.domain.JobType;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface JobRunRepository extends JpaRepository<JobRun, Long> {
    List<JobRun> findTop100ByOrderByStartedAtDesc();
    Optional<JobRun> findFirstByTypeOrderByStartedAtDesc(JobType type);
}

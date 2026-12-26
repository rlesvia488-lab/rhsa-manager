package com.rhsa.manager.repo;

import com.rhsa.manager.domain.ManualReason;
import com.rhsa.manager.domain.ManualStatus;
import com.rhsa.manager.domain.ManualTask;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Collection;
import java.util.List;

public interface ManualTaskRepository extends JpaRepository<ManualTask, Long> {
    List<ManualTask> findByHostIdAndReasonAndStatusIn(Long hostId, ManualReason reason, Collection<ManualStatus> statuses);

    List<ManualTask> findByHostIdAndStatusIn(Long hostId, Collection<ManualStatus> statuses);

    List<ManualTask> findByStatusInOrderByCreatedAtDesc(Collection<ManualStatus> statuses);

    List<ManualTask> findAllByOrderByCreatedAtDesc();

    @org.springframework.data.jpa.repository.Query("select count(distinct t.host.id) from ManualTask t where t.status in :s")
    long countServers(@org.springframework.data.repository.query.Param("s") Collection<ManualStatus> s);

    boolean existsByReasonAndStatusInAndDetailsStartingWith(ManualReason reason, Collection<ManualStatus> statuses, String start);

    long countByStatusIn(Collection<ManualStatus> statuses);
}

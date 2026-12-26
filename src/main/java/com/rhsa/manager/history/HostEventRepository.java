package com.rhsa.manager.history;

import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;

public interface HostEventRepository extends JpaRepository<HostEvent, Long> {
    List<HostEvent> findByHostIdOrderByAtDescIdDesc(Long hostId, Pageable page);
    List<HostEvent> findAllByOrderByAtDescIdDesc(Pageable page);
    List<HostEvent> findByTypeAndBatchIdIn(String type, java.util.Collection<Long> batchIds);
}

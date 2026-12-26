package com.rhsa.manager.updates;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface PendingUpdateRepository extends JpaRepository<PendingUpdate, Long> {
    List<PendingUpdate> findByHostIdOrderByKindAscNameAsc(Long hostId);
    @Modifying @Query("delete from PendingUpdate p where p.hostId = :hostId")
    void deleteForHost(@Param("hostId") Long hostId);
    @Query("select p.name, max(p.available), p.kind, count(distinct p.hostId) from PendingUpdate p group by p.name, p.kind order by count(distinct p.hostId) desc, p.name")
    List<Object[]> topPackages(org.springframework.data.domain.Pageable page);
}

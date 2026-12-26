package com.rhsa.manager.proof;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface ProofRepository extends JpaRepository<ProofRecord, Long> {
    List<ProofRecord> findByFindingIdOrderByIdAsc(Long findingId);
    List<ProofRecord> findByFindingIdInOrderByFindingIdAscIdAsc(Collection<Long> ids);
    Optional<ProofRecord> findFirstByFindingIdOrderByIdDesc(Long findingId);

    @Query("select p from ProofRecord p where p.id in (select max(x.id) from ProofRecord x where x.hostId = :hostId group by x.findingId)")
    List<ProofRecord> latestForHost(@Param("hostId") Long hostId);
}

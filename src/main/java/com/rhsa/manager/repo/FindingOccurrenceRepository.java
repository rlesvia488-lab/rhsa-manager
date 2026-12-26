package com.rhsa.manager.repo;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.domain.FindingOccurrence;
import com.rhsa.manager.domain.FindingStatus;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface FindingOccurrenceRepository extends JpaRepository<FindingOccurrence, Long> {

    long countByBatchId(Long batchId);

    /** [batchId, status, count] for every file */
    @Query("select o.batch.id, o.finding.status, count(o) from FindingOccurrence o group by o.batch.id, o.finding.status")
    List<Object[]> statusCountsPerBatch();

    /** [round id, status, count]; a finding that is in two files of one week counts once */
    @Query("select coalesce(o.batch.roundId, o.batch.id), o.finding.status, count(distinct o.finding.id) from FindingOccurrence o group by coalesce(o.batch.roundId, o.batch.id), o.finding.status")
    List<Object[]> statusCountsPerRound();

    @Query("select o.finding.status, count(o) from FindingOccurrence o where o.batch.id = :batchId group by o.finding.status")
    List<Object[]> statusCounts(@Param("batchId") Long batchId);

    /** q must not be null: pass "" for no filter. */
    @Query("""
            select o.finding from FindingOccurrence o where o.batch.id = :batchId
              and (:status is null or o.finding.status = :status)
              and (:severity is null or o.finding.severity = :severity)
              and (lower(o.finding.host.ip) like lower(concat('%', :q, '%'))
                   or lower(coalesce(o.finding.host.hostname, '')) like lower(concat('%', :q, '%'))
                   or lower(o.finding.advisory.rhsaId) like lower(concat('%', :q, '%'))
                   or lower(coalesce(o.finding.title, '')) like lower(concat('%', :q, '%')))
            """)
    Page<Finding> findingsInBatch(@Param("batchId") Long batchId, @Param("status") FindingStatus status,
                                  @Param("severity") String severity, @Param("q") String q, Pageable pageable);

    @Query("select o.finding from FindingOccurrence o where o.batch.id = :batchId order by o.finding.host.ip, o.finding.advisory.rhsaId")
    List<Finding> allFindingsInBatch(@Param("batchId") Long batchId);

    @Query("select o.finding.id from FindingOccurrence o where o.batch.id = :batchId")
    List<Long> findingIdsInBatch(@Param("batchId") Long batchId);

    @Query("select o from FindingOccurrence o join fetch o.finding f where f.host.id = :hostId order by o.batch.importedAt")
    List<FindingOccurrence> forHost(@Param("hostId") Long hostId);

    @Query("select o from FindingOccurrence o join fetch o.finding f join fetch f.host join fetch f.advisory join fetch o.batch where o.batch.id = :batchId")
    List<FindingOccurrence> inBatch(@Param("batchId") Long batchId);
}

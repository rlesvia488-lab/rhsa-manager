package com.rhsa.manager.repo;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.domain.FindingStatus;
import com.rhsa.manager.domain.Host;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface FindingRepository extends JpaRepository<Finding, Long> {

    List<Finding> findByHost(Host host);

    List<Finding> findByHostAndStatusIn(Host host, Collection<FindingStatus> statuses);

    Optional<Finding> findByHostIdAndAdvisoryId(Long hostId, Long advisoryId);

    long countByStatus(FindingStatus status);

    @Query("select f.severity, count(f) from Finding f where f.status in :statuses group by f.severity")
    List<Object[]> countBySeverity(@Param("statuses") Collection<FindingStatus> statuses);

    @Query("select count(f) from Finding f where f.inLatestScan = false and f.status = com.rhsa.manager.domain.FindingStatus.OPEN")
    long countOpenNotInLatestScan();

    @Query("""
            select f from Finding f where
              (:status is null or f.status = :status)
              and (:severity is null or f.severity = :severity)
              and (:category is null or f.category = :category)
              and (:hostId is null or f.host.id = :hostId)
              and (:trigram is null or f.host.trigram = :trigram)
              and (:env is null or f.host.env = :env)
              and (:kind is null or f.fileKind = :kind)
              and (lower(f.host.ip) like lower(concat('%', :q, '%'))
                             or lower(coalesce(f.host.hostname, '')) like lower(concat('%', :q, '%'))
                             or lower(f.advisory.rhsaId) like lower(concat('%', :q, '%'))
                             or lower(coalesce(f.title, '')) like lower(concat('%', :q, '%'))
                             or lower(coalesce(f.threats, '')) like lower(concat('%', :q, '%'))
                             or lower(coalesce(f.host.application, '')) like lower(concat('%', :q, '%')))
            """)
    /** q must not be null: pass "" for no filter. */
    Page<Finding> search(@Param("status") FindingStatus status, @Param("severity") String severity, @Param("category") String category,
                         @Param("hostId") Long hostId, @Param("trigram") String trigram, @Param("env") String env, @Param("kind") String kind, @Param("q") String q, Pageable pageable);

    /** [host id, status, count] */
    @Query("select f.host.id, f.status, count(f) from Finding f group by f.host.id, f.status")
    List<Object[]> statusPerHost();

    @Query("select f.host.id, max(f.severity) from Finding f where f.status in (com.rhsa.manager.domain.FindingStatus.OPEN, com.rhsa.manager.domain.FindingStatus.PATCH_FAILED) group by f.host.id")
    List<Object[]> worstPerHost();

    @Query("select f.category, f.status, count(f) from Finding f group by f.category, f.status")
    List<Object[]> countByCategoryAndStatus();


    @Query("select f from Finding f where f.advisory.rhsaId like 'QID-%' and f.status = com.rhsa.manager.domain.FindingStatus.NEEDS_REVIEW")
    List<Finding> appFindingsInReview();

    @Query("select f from Finding f order by f.host.ip, f.advisory.rhsaId")
    List<Finding> findAllForReport();
}

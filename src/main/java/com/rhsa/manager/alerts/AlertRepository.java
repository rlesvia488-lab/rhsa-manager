package com.rhsa.manager.alerts;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;

public interface AlertRepository extends JpaRepository<Alert, Long> {
    List<Alert> findByStatusIn(Collection<String> statuses);
    List<Alert> findByHostIdAndStatusIn(Long hostId, Collection<String> statuses);
    List<Alert> findTop200ByHostIdOrderByLastAtDesc(Long hostId);

    @Query("select a.type, a.status, count(a), count(distinct a.host.id) from Alert a where a.status <> 'RESOLVED' group by a.type, a.status")
    List<Object[]> counts();
    @Query("select a.host.id, count(a) from Alert a where a.status = 'OPEN' and a.level <> 'INFO' group by a.host.id")
    List<Object[]> openPerHost();

    /** q must not be null: pass "" for no filter. */
    @Query("""
            select a from Alert a left join a.finding f left join f.advisory v where a.status = :status
              and (:type is null or a.type = :type)
              and (:trigram is null or a.host.trigram = :trigram)
              and (:env is null or a.host.env = :env)
              and (lower(a.host.ip) like lower(concat('%', :q, '%')) or lower(coalesce(a.host.hostname, '')) like lower(concat('%', :q, '%'))
                   or lower(coalesce(v.rhsaId, '')) like lower(concat('%', :q, '%')) or lower(coalesce(f.title, '')) like lower(concat('%', :q, '%')))
            """)
    Page<Alert> search(@Param("status") String status, @Param("type") String type, @Param("trigram") String trigram, @Param("env") String env,
                       @Param("q") String q, Pageable page);
}

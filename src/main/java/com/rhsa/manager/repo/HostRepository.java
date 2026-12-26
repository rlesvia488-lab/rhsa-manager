package com.rhsa.manager.repo;

import com.rhsa.manager.domain.AccessStatus;
import com.rhsa.manager.domain.Host;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface HostRepository extends JpaRepository<Host, Long> {
    Optional<Host> findByIp(String ip);

    long countByAccessStatus(AccessStatus status);

    /** Servers that were checked and have no running Qualys agent: Qualys cannot see them. */
    @Query("select count(h) from Host h where h.agentState is not null and h.agentState <> 'ACTIVE'")
    long countAgentProblems();

    @Query("""
            select h from Host h where
              (lower(h.ip) like lower(concat('%', :q, '%'))
                          or lower(coalesce(h.hostname, '')) like lower(concat('%', :q, '%')))
              and (:access is null or h.accessStatus = :access)
              and (:grp is null or h.groupName = :grp)
              and (:trigram is null or h.trigram = :trigram)
              and (:env is null or h.env = :env)
            """)
    /** q must not be null: pass "" for no filter. */
    Page<Host> search(@Param("q") String q, @Param("access") AccessStatus access,
                      @Param("grp") String group, @Param("trigram") String trigram, @Param("env") String env, Pageable pageable);

    @Query("select count(h) from Host h where h.updatesTotal > 0")
    long countWithUpdates();
    @Query("select count(h) from Host h where h.kernelUpdate is not null")
    long countWithKernelUpdate();

    /** Hosts that have at least one finding the scanner or the server still reports as not fixed. */
    @Query("""
            select distinct f.host from Finding f
            where f.status in (com.rhsa.manager.domain.FindingStatus.OPEN,
                               com.rhsa.manager.domain.FindingStatus.PATCH_FAILED,
                               com.rhsa.manager.domain.FindingStatus.PATCHED_PENDING_REBOOT,
                               com.rhsa.manager.domain.FindingStatus.EXCEPTION,
                               com.rhsa.manager.domain.FindingStatus.NEEDS_REVIEW)
            """)
    List<Host> findHostsWithUnresolvedFindings();
}

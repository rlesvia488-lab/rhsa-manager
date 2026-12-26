package com.rhsa.manager.catalog;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface AdvisoryFixRepository extends JpaRepository<AdvisoryFix, Long> {
    Optional<AdvisoryFix> findByRhsaIdAndMajor(String rhsaId, Integer major);
    List<AdvisoryFix> findByMajor(Integer major);
    List<AdvisoryFix> findByMajorAndRhsaIdIn(Integer major, Collection<String> ids);

    @Query("select f.major, count(f), max(f.rhsaId) from AdvisoryFix f group by f.major order by f.major")
    List<Object[]> totals();
}

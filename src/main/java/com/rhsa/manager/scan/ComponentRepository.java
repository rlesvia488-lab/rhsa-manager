package com.rhsa.manager.scan;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface ComponentRepository extends JpaRepository<Component, Long> {
    List<Component> findByHostIdOrderByTypeAscNameAsc(Long hostId);

    @Modifying
    @Query("delete from Component c where c.hostId = :hostId")
    void deleteForHost(@Param("hostId") Long hostId);

    /** [type, name, version, number of hosts] */
    @Query("select c.type, c.name, c.version, count(distinct c.hostId) from Component c group by c.type, c.name, c.version")
    List<Object[]> versionCounts();
}

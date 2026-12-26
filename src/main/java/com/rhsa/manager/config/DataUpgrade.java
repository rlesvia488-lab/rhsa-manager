package com.rhsa.manager.config;

import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/** Fills columns that databases from before application findings do not have yet. */
@Component
public class DataUpgrade {
    private final JdbcTemplate jdbc;
    private final com.rhsa.manager.fleet.PlacementService placement;
    private final com.rhsa.manager.fleet.ReachService reach;
    public DataUpgrade(JdbcTemplate jdbc, com.rhsa.manager.fleet.PlacementService placement, com.rhsa.manager.fleet.ReachService reach) { this.jdbc = jdbc; this.placement = placement; this.reach = reach; }

    @EventListener(ApplicationReadyEvent.class)
    public void run() {
        jdbc.update("update finding set category = 'RHEL' where category is null");
        // Databases from before these two values existed only allow the old ones
        boolean h2 = Boolean.TRUE.equals(jdbc.execute((java.sql.Connection c) -> c.getMetaData().getDatabaseProductName().equals("H2")));
        for (String[] c : new String[][]{{"host", "access_status"}, {"manual_task", "reason"}}) {
            jdbc.execute(h2 ? "alter table " + c[0] + " alter column " + c[1] + " set data type varchar(32)" : "alter table " + c[0] + " drop constraint if exists " + c[0] + "_" + c[1] + "_check");
        }
        placement.fillMissing();
        reach.applyAll();
    }
}

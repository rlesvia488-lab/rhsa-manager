package com.rhsa.manager.history;

import com.rhsa.manager.domain.Finding;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

/** Writes the history of the VMs. Events are inserted in batches: a first import can create tens of thousands. */
@Service
public class HistoryService {
    private final JdbcTemplate jdbc;

    public HistoryService(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    public static class Log {
        private final List<Object[]> rows = new ArrayList<>();
        private final Instant at;
        private final Long batchId;
        public Log(Instant at, Long batchId) { this.at = at; this.batchId = batchId; }

        public void add(HostEvent.Type type, Finding f, String detail) { add(type, f.host.id, f.id, f.advisory.rhsaId, f.severity, detail); }
        public void host(HostEvent.Type type, Long hostId, String detail) { add(type, hostId, null, null, null, detail); }
        private void add(HostEvent.Type type, Long hostId, Long findingId, String advisory, String severity, String detail) {
            rows.add(new Object[]{hostId, findingId, batchId, OffsetDateTime.ofInstant(at, ZoneOffset.UTC), type.name(), advisory, severity,
                    detail == null || detail.length() <= 1000 ? detail : detail.substring(0, 1000)});
        }
    }

    public Log log(Instant at) { return new Log(at, null); }

    public void save(Log l) {
        if (l.rows.isEmpty()) return;
        jdbc.batchUpdate("insert into host_event (host_id, finding_id, batch_id, at, type, advisory, severity, detail) values (?,?,?,?,?,?,?,?)",
                l.rows, 500, (ps, r) -> { for (int i = 0; i < r.length; i++) {
                    if (r[i] == null) ps.setNull(i + 1, i < 3 ? java.sql.Types.BIGINT : java.sql.Types.VARCHAR);
                    else ps.setObject(i + 1, r[i]);
                } });
    }
}

package com.rhsa.manager.jobs;

import com.rhsa.manager.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;

/** Nightly copy of the built-in database, which holds all the proof. PostgreSQL has to be backed up with its own tools. */
@Service
public class BackupService {
    private static final Logger log = LoggerFactory.getLogger(BackupService.class);
    private final JdbcTemplate jdbc;
    private final AppProperties props;
    private final String url;

    public BackupService(JdbcTemplate jdbc, AppProperties props, @Value("${spring.datasource.url}") String url) {
        this.jdbc = jdbc;
        this.props = props;
        this.url = url;
    }

    public Path run() {
        if (!url.startsWith("jdbc:h2:file:") || props.getBackup().getKeep() <= 0) return null;
        try {
            Path dir = Path.of(props.getDataDir(), "backups").toAbsolutePath();
            Files.createDirectories(dir);
            Path f = dir.resolve("rhsa-db-" + LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss")) + ".zip");
            jdbc.update("BACKUP TO ?", f.toString());
            try (var s = Files.list(dir)) {
                List<Path> old = s.filter(p -> p.getFileName().toString().matches("rhsa-db-\\d{8}-\\d{6}\\.zip"))
                        .sorted(Comparator.reverseOrder()).skip(props.getBackup().getKeep()).toList();
                for (Path p : old) Files.delete(p);
            }
            log.info("Database backup written to {}", f);
            return f;
        } catch (IOException | RuntimeException e) {
            log.error("Database backup FAILED", e);
            return null;
        }
    }
}

package com.rhsa.manager.config;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

@Component
public class DataDirInitializer {
    private static final Logger log = LoggerFactory.getLogger(DataDirInitializer.class);
    private final AppProperties props;

    public DataDirInitializer(AppProperties props) { this.props = props; }

    @PostConstruct
    void init() throws IOException {
        Path inbox = Path.of(props.getInboxDir());
        for (Path p : new Path[]{Path.of(props.getDataDir()), inbox, inbox.resolve("processed"),
                inbox.resolve("failed"), Path.of(props.getReportDir())}) {
            Files.createDirectories(p);
        }
        log.info("Data dir {}, inbox {}, reports {}", props.getDataDir(), inbox, props.getReportDir());
    }
}

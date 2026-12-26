package com.rhsa.manager.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

@Configuration
public class WorkerConfig {

    /** Pool used to work on many hosts at once. Size = rhsa.ssh.concurrency. */
    @Bean(destroyMethod = "shutdownNow")
    public ExecutorService hostWorkers(AppProperties props) {
        AtomicInteger n = new AtomicInteger();
        ThreadFactory tf = r -> {
            Thread t = new Thread(r, "host-worker-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
        return Executors.newFixedThreadPool(Math.max(1, props.getSsh().getConcurrency()), tf);
    }
}

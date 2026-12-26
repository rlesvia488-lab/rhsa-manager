package com.rhsa.manager.jobs;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/** The weekly rhythm. Times come from rhsa.schedule.* in application.yml. */
@Component
public class Scheduler {
    private static final Logger log = LoggerFactory.getLogger(Scheduler.class);
    private final JobOrchestrator jobs;

    private final BackupService backup;

    public Scheduler(JobOrchestrator jobs, BackupService backup) {
        this.jobs = jobs;
        this.backup = backup;
    }

    @Scheduled(cron = "${rhsa.schedule.backup-cron:0 30 2 * * *}")
    public void backup() { backup.run(); }

    @Scheduled(fixedDelayString = "${rhsa.schedule.inbox-poll-ms:60000}", initialDelay = 15000)
    public void inbox() { jobs.pollInbox(); }

    @Scheduled(cron = "${rhsa.schedule.verify-cron:0 0 6 * * *}")
    public void verify() {
        if (!jobs.startVerifyAll("schedule")) log.info("Scheduled verify skipped: another job is running");
    }

    @Scheduled(cron = "${rhsa.schedule.patch-cron:0 */15 * * * *}")
    public void patch() { jobs.patchTick(); }

    @Scheduled(cron = "${rhsa.schedule.report-cron:0 0 16 * * FRI}")
    public void report() { jobs.runReport("schedule"); }
}

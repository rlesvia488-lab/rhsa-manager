package com.rhsa.manager.patch;

import com.rhsa.manager.CompanyFile;
import com.rhsa.manager.demo.SimulatedVm;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.ingest.ImportService;
import com.rhsa.manager.jobs.JobOrchestrator;
import com.rhsa.manager.manual.ManualService;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.ssh.*;
import com.rhsa.manager.verify.HostWorker;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;

/** Patching must never do more than install security fixes, and must stop when a server loses something. */
@SpringBootTest
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class SafePatchTest {
    static final String SSL = "RHSA-2099:0002";
    static final Map<String, SimulatedVm> vms = new ConcurrentHashMap<>();
    static final Map<String, List<String>> ran = new ConcurrentHashMap<>();
    static volatile String breaksOn; // the connection to this server is lost while it installs

    @TestConfiguration
    static class Fake {
        @Bean @Primary SshConnector simulated() {
            return (host, port, user, key) -> new ConnectAttempt(SshOutcome.SUCCESS, "ok", new RemoteSession() {
                @Override public CommandResult exec(String command, Duration timeout) throws java.io.IOException {
                    ran.computeIfAbsent(host, k -> Collections.synchronizedList(new ArrayList<>())).add(command);
                    if (host.equals(breaksOn) && command.contains(" -y ")) throw new java.io.IOException("connection reset");
                    return vms.get(host).run(command);
                }
                @Override public void close() { }
            });
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        Path tmp = Files.createTempDirectory("rhsa-safe");
        r.add("rhsa.data-dir", tmp::toString);
        r.add("rhsa.inbox-dir", () -> tmp.resolve("inbox").toString());
        r.add("rhsa.report-dir", () -> tmp.resolve("reports").toString());
        r.add("spring.datasource.url", () -> "jdbc:h2:mem:safe");
        r.add("rhsa.security.admin-password", () -> "test-password-123");
        r.add("rhsa.verify-after-import", () -> "false");
        r.add("rhsa.ssh.named-servers-by-hand", () -> "false");
        r.add("rhsa.patch.settle-seconds", () -> "0");
        r.add("rhsa.patch.groups[0].name", () -> "default");
        r.add("rhsa.patch.groups[0].auto-patch", () -> "true");
        r.add("rhsa.patch.groups[0].auto-reboot", () -> "true");
        r.add("rhsa.patch.groups[0].windows[0]", () -> "MON-SUN 00:00-23:59");
        for (String c : List.of("verify", "patch", "report", "backup")) r.add("rhsa.schedule." + c + "-cron", () -> "-");
        r.add("rhsa.schedule.inbox-poll-ms", () -> "3600000");
    }

    @Autowired ImportService importer;
    @Autowired HostWorker worker;
    @Autowired JobOrchestrator jobs;
    @Autowired HostRepository hosts;
    @Autowired FindingRepository findings;
    @Autowired ManualTaskRepository tasks;
    @Autowired JobRunRepository runs;
    @Autowired ManualService manual;

    @BeforeEach
    void threeServers() throws Exception {
        tasks.deleteAll();
        vms.clear(); ran.clear(); breaksOn = null;
        LocalDateTime today = LocalDate.now(ZoneOffset.UTC).atStartOfDay();
        CompanyFile f = new CompanyFile(today);
        for (int i = 1; i <= 3; i++) {
            SimulatedVm v = new SimulatedVm(9, "Red Hat Enterprise Linux release 9.6 (Plow)", "m" + i, "5.14.0-570.el9.x86_64").install("openssl", "1:3.2.2-6.el9_5").install("bash", "5.1.8-6.el9");
            v.repo.add(new SimulatedVm.Offer(SSL, "Important", "openssl", "1:3.2.2-7.el9_6"));
            v.repo.add(new SimulatedVm.Offer(null, null, "bash", "5.1.8-9.el9"));
            vms.put("10.8.0." + i, v);
            f.add("10.8.0." + i, "ip-10-8-0-" + i, "DEM", "DEV", "240002", SSL, "openssl", today.minusDays(30), today.minusDays(1), "openssl 3.2.2-6.el9_5.x86_64 3.2.2-7.el9_6");
        }
        importer.importCsv(f.xlsx(), "week.xlsx", "test");
        for (Host h : hosts.findAll()) { worker.verify(h.id); h = hosts.findById(h.id).orElseThrow(); h.lastPatchAttemptAt = null; hosts.save(h); }
    }

    @Test @Order(1)
    void aDryRunInstallsNothing() {
        HostWorker.Outcome o = worker.patch(id(1), true, false, true);
        assertThat(o.result()).isEqualTo("TEST_OK");
        assertThat(o.message()).contains("nothing was installed").contains("openssl 1:3.2.2-7.el9_6").doesNotContain("bash");
        assertThat(installed(1)).isEmpty();
        assertThat(status(1)).isEqualTo(FindingStatus.OPEN);
        assertThat(tasks.findAll()).isEmpty();
    }

    @Test @Order(2)
    void nothingIsInstalledWhenAPackageWouldBeRemoved() {
        vms.get("10.8.0.1").patchRemoves.add("orders-app");
        for (boolean all : new boolean[]{false, true}) {
            HostWorker.Outcome o = worker.patch(id(1), true, all);
            assertThat(o.result()).isEqualTo("PATCH_BLOCKED");
            assertThat(o.message()).contains("would remove orders-app");
        }
        assertThat(installed(1)).isEmpty();
        assertThat(status(1)).isEqualTo(FindingStatus.OPEN);
        assertThat(tasks.findAll()).singleElement().satisfies(t -> assertThat(t.details).contains("Nothing was installed"));
        assertThat(manual.stoppedByPatch()).isFalse(); // only this server waits
    }

    @Test @Order(3)
    void onlyTheFixIsInstalledAndTheFirstServerGoesAlone() throws Exception {
        run(() -> jobs.startPatch(ids(), "test", false));
        for (int i = 1; i <= 3; i++) {
            assertThat(status(i)).isEqualTo(FindingStatus.PATCHED_VERIFIED);
            assertThat(vms.get("10.8.0." + i).rpms).anyMatch(r -> r.name().equals("bash") && r.evr().equals("5.1.8-6.el9"));
            assertThat(hosts.findById(id(i)).orElseThrow().lastPatchResult).startsWith("OK").contains("services and 2 ports still work");
        }
        for (List<String> l : ran.values()) assertThat(l).noneMatch(c -> c.matches(".*(dnf|yum) -y (upgrade|update)( >.*)?$"));
    }

    @Test @Order(4)
    void aServiceThatStaysDownStopsTheRunAndAutomaticPatching() throws Exception {
        vms.get("10.8.0.1").patchStops.add("httpd.service");
        run(() -> jobs.startPatch(ids(), "test", false));
        assertThat(hosts.findById(id(1)).orElseThrow().lastPatchResult).startsWith("PROBLEM").contains("httpd.service").contains("port 80");
        assertThat(ran.get("10.8.0.1")).noneMatch(c -> c.contains("shutdown"));
        assertThat(installed(2)).isEmpty();
        assertThat(installed(3)).isEmpty();
        JobRun r = runs.findTop100ByOrderByStartedAtDesc().get(0);
        assertThat(r.summary).contains("STOPPED").contains("NOT_STARTED=2");

        assertThat(manual.stoppedByPatch()).isTrue();
        jobs.patchTick(); // the maintenance window is open, but a person has not looked yet
        assertThat(jobs.isFleetBusy()).isFalse();
        assertThat(installed(2)).isEmpty();

        tasks.findAll().forEach(t -> { t.status = ManualStatus.DONE; tasks.save(t); });
        run(() -> { jobs.patchTick(); return true; });
        assertThat(status(2)).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(status(3)).isEqualTo(FindingStatus.PATCHED_VERIFIED);
    }

    @Test @Order(5)
    void aLostConnectionWhileInstallingAlsoStopsTheRun() throws Exception {
        breaksOn = "10.8.0.1";
        run(() -> jobs.startPatch(ids(), "test", false));
        assertThat(manual.stoppedByPatch()).isTrue();
        assertThat(installed(1)).singleElement().asString().contains("nohup "); // it finishes without us
        assertThat(installed(2)).isEmpty();
    }

    private void run(java.util.function.BooleanSupplier start) throws Exception {
        assertThat(start.getAsBoolean()).isTrue();
        for (int i = 0; i < 200 && jobs.isFleetBusy(); i++) Thread.sleep(50);
        assertThat(jobs.isFleetBusy()).isFalse();
    }
    private Long id(int i) { return hosts.findByIp("10.8.0." + i).orElseThrow().id; }
    private List<Long> ids() { return List.of(id(1), id(2), id(3)); }
    private List<String> installed(int i) { return ran.getOrDefault("10.8.0." + i, List.of()).stream().filter(c -> c.contains(" -y ")).toList(); }
    private FindingStatus status(int i) { return findings.findByHost(hosts.findById(id(i)).orElseThrow()).stream().filter(f -> f.advisory.rhsaId.equals(SSL)).findFirst().orElseThrow().status; }
}

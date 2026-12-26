package com.rhsa.manager;

import com.rhsa.manager.alerts.Alert;
import com.rhsa.manager.alerts.AlertRepository;
import com.rhsa.manager.demo.SimulatedVm;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.ingest.ImportService;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.ssh.*;
import com.rhsa.manager.updates.PendingUpdateRepository;
import com.rhsa.manager.verify.HostWorker;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** Three weekly Excel files against one RHEL 7.9 server whose own repository answers: history, rematch and what does not look right. */
@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@WithMockUser(roles = "ADMIN")
class WeeklyRematchTest {
    static final String KERNEL = "RHSA-2026:41235", SSL = "RHSA-2026:58563", GLIB = "RHSA-2026:51183", SUDO = "RHSA-2026:60001", IP = "10.0.0.1";
    static final LocalDateTime TODAY = LocalDate.now(ZoneOffset.UTC).atStartOfDay();
    static final SimulatedVm vm = fresh("one");

    static SimulatedVm fresh(String machine) {
        SimulatedVm v = new SimulatedVm(7, "Red Hat Enterprise Linux Server release 7.9 (Maipo)", machine, "3.10.0-1160.149.1.el7.x86_64");
        v.install("glib2", "2.56.1-12.el7_9").install("openssl", "1:1.0.2k-26.el7_9.1").install("openssl-libs", "1:1.0.2k-26.el7_9.1").install("sudo", "1.8.23-10.el7").install("bash", "4.2.46-34.el7");
        v.repo.addAll(List.of(new SimulatedVm.Offer(KERNEL, "Important", "kernel", "3.10.0-1160.156.1.el7"), new SimulatedVm.Offer(GLIB, "Important", "glib2", "2.56.1-13.el7_9"),
                new SimulatedVm.Offer(SSL, "Important", "openssl", "1:1.0.2k-26.el7_9.2"), new SimulatedVm.Offer(SSL, "Important", "openssl-libs", "1:1.0.2k-26.el7_9.2"),
                new SimulatedVm.Offer(SUDO, "Moderate", "sudo", "1.8.23-11.el7"), new SimulatedVm.Offer(null, null, "bash", "4.2.46-35.el7_9")));
        return v;
    }

    @TestConfiguration
    static class Fake {
        @Bean @Primary SshConnector simulated() {
            return (host, port, user, key) -> new ConnectAttempt(SshOutcome.SUCCESS, "ok", new RemoteSession() {
                @Override public CommandResult exec(String command, Duration timeout) { return vm.run(command); }
                @Override public void close() { }
            });
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        Path tmp = Files.createTempDirectory("rhsa-rematch");
        r.add("rhsa.data-dir", tmp::toString);
        r.add("rhsa.inbox-dir", () -> tmp.resolve("inbox").toString());
        r.add("rhsa.report-dir", () -> tmp.resolve("reports").toString());
        r.add("spring.datasource.url", () -> System.getProperty("test.db", "jdbc:h2:mem:rematch"));
        if (System.getProperty("test.db") != null) { r.add("spring.datasource.username", () -> System.getProperty("test.db.user")); r.add("spring.datasource.password", () -> ""); }
        r.add("rhsa.security.admin-password", () -> "test-password-123");
        r.add("rhsa.verify-after-import", () -> "false");
        r.add("rhsa.ssh.named-servers-by-hand", () -> "false");
        for (String c : List.of("verify", "patch", "report", "backup")) r.add("rhsa.schedule." + c + "-cron", () -> "-");
        r.add("rhsa.schedule.inbox-poll-ms", () -> "3600000");
    }

    @Autowired ImportService importer;
    @Autowired HostWorker worker;
    @Autowired HostRepository hosts;
    @Autowired FindingRepository findings;
    @Autowired AlertRepository alerts;
    @Autowired PendingUpdateRepository updates;
    @Autowired MockMvc mvc;

    private static CompanyFile kernel(CompanyFile f, LocalDateTime last) {
        return f.add(IP, "pdemlx001", "DEM", "PRD", "6053108", KERNEL, "kernel", TODAY.minusDays(100), last, "kernel 3.10.0-1160.149.1.el7.x86_64 3.10.0-1160.156.1.el7");
    }
    private static CompanyFile ssl(CompanyFile f, LocalDateTime last) {
        return f.add(IP, "pdemlx001", "DEM", "PRD", "6055113", SSL, "OpenSSL", TODAY.minusDays(60), last,
                "openssl 1.0.2k-26.el7_9.1.x86_64 1.0.2k-26.el7_9.2\nopenssl-libs 1.0.2k-26.el7_9.1.x86_64 1.0.2k-26.el7_9.2");
    }

    @Test @Order(1)
    void dnfAndTheExcelFileAreChecked() throws Exception {
        CompanyFile f = ssl(kernel(new CompanyFile(TODAY.plusHours(9)), TODAY.minusDays(1)), TODAY.minusDays(1))
                .add(IP, "pdemlx001", "DEM", "PRD", "6053508", GLIB, "glib2", TODAY.minusDays(80), TODAY.minusDays(1), "glib2 2.56.1-12.el7_9.x86_64 2.56.1-13.el7_9", "PA", "Waiting for a window");
        ImportBatch b = importer.importCsv(f.xlsx(), "week45.xlsx", "test");
        assertThat(b.newFindings).isEqualTo(3);
        Host h = host();
        assertThat(h.trigram).isEqualTo("DEM");
        assertThat(h.env).isEqualTo("PRD");
        assertThat(h.application).isEqualTo("Demo-Application-DEM");
        assertThat(finding(GLIB).actionPlan).isEqualTo("Waiting for a window");
        assertThat(finding(GLIB).owner).isEqualTo("TEAM LINUX");

        assertThat(worker.verify(h.id).result()).isEqualTo("CHECKED");
        assertThat(findings.findAll()).extracting(x -> x.status).containsOnly(FindingStatus.OPEN);
        assertThat(findings.findAll()).extracting(x -> x.repoState).containsOnly("OFFERED");
        h = host();
        assertThat(h.updatesTotal).isEqualTo(6);     // also what no file mentions
        assertThat(h.updatesSecurity).isEqualTo(5);
        assertThat(h.kernelUpdate).isEqualTo("3.10.0-1160.156.1.el7");
        mvc.perform(get("/api/hosts/" + h.id + "/updates")).andExpect(jsonPath("$[0].kind").value("KERNEL")).andExpect(jsonPath("$[0].advisories").value(KERNEL))
                .andExpect(jsonPath("$[?(@.name=='bash')].kind").value("OTHER")).andExpect(jsonPath("$[?(@.name=='openssl')].installed").value("1:1.0.2k-26.el7_9.1"));
        assertThat(open()).isEmpty();
    }

    @Test @Order(2)
    void patchingIsWrittenInTheHistory() {
        assertThat(worker.patch(host().id, false).result()).isEqualTo("PATCHED");
        assertThat(finding(KERNEL).status).isEqualTo(FindingStatus.PATCHED_PENDING_REBOOT);
        vm.reboot();
        worker.verify(host().id);
        assertThat(findings.findAll()).extracting(x -> x.status).containsOnly(FindingStatus.PATCHED_VERIFIED);
        assertThat(host().kernelUpdate).isNull();
        assertThat(host().updatesTotal).isEqualTo(2);
    }

    @Test @Order(3)
    void fixedButDetectedLaterIsAnAlert() throws Exception {
        CompanyFile f = ssl(kernel(new CompanyFile(TODAY.plusDays(1).plusHours(9)), TODAY.plusDays(1)), TODAY.minusDays(1)) // kernel seen after the fix, openssl before it
                .add(IP, "pdemlx001", "DEM", "PRD", "6060001", SUDO, "sudo", TODAY, TODAY.plusDays(1), "sudo 1.8.23-10.el7.x86_64 1.8.23-11.el7");
        importer.importCsv(f.xlsx(), "week46.xlsx", "test");
        assertThat(open()).containsExactlyInAnyOrder("DETECTED_AFTER_FIX " + KERNEL, "WAITING_FOR_SCAN " + SSL);
        mvc.perform(get("/api/rematch")).andExpect(jsonPath("$.counts.NEW").value(1)).andExpect(jsonPath("$.counts.STILL_REPORTED").value(2))
                .andExpect(jsonPath("$.counts.CONFIRMED").value(1)).andExpect(jsonPath("$.counts.STILL_OPEN").value(0))
                .andExpect(jsonPath("$.places[0].trigram").value("DEM")).andExpect(jsonPath("$.places[0].alerts").value(1));
        mvc.perform(get("/api/rematch/CONFIRMED")).andExpect(jsonPath("$.items[0].rhsaId").value(GLIB));
        mvc.perform(get("/api/alerts?type=DETECTED_AFTER_FIX")).andExpect(jsonPath("$.total").value(1)).andExpect(jsonPath("$.items[0].level").value("HIGH"))
                .andExpect(jsonPath("$.items[0].detail", containsString("detected again")));
        mvc.perform(get("/api/hosts/" + host().id + "/history")).andExpect(jsonPath("$.files.length()").value(2))
                .andExpect(jsonPath("$.rows[?(@.advisory=='" + GLIB + "')].cells[0].atImport").value("OPEN"))
                .andExpect(jsonPath("$.rows[?(@.advisory=='" + GLIB + "')].cells[0].atEnd").value("PATCHED_VERIFIED"))
                .andExpect(jsonPath("$.rows[?(@.advisory=='" + KERNEL + "')].cells[1].atImport").value("PATCHED_VERIFIED"))
                .andExpect(jsonPath("$.events[*].type", hasItems("REPORTED", "PENDING_REBOOT", "FIXED", "GONE_FROM_FILE")));
    }

    @Test @Order(4)
    void checkedAlertsStayQuiet() throws Exception {
        Long id = alerts.findAll().stream().filter(a -> a.type.equals("DETECTED_AFTER_FIX")).findFirst().orElseThrow().id;
        mvc.perform(post("/api/alerts/acknowledge").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"ids\":[" + id + "]}")).andExpect(status().isBadRequest());
        mvc.perform(post("/api/alerts/acknowledge").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"ids\":[" + id + "],\"note\":\"old kernel package, removed\"}")).andExpect(status().isOk());
        worker.verify(host().id);
        assertThat(alerts.findById(id).orElseThrow().status).isEqualTo("ACKNOWLEDGED");
        mvc.perform(get("/api/fleet")).andExpect(jsonPath("$[0].alerts").value(0)).andExpect(jsonPath("$[0].state").value("OPEN")).andExpect(jsonPath("$[0].open").value(1));
    }

    @Test @Order(5)
    void aRebuiltVmBringsTheOldPackagesBack() throws Exception {
        SimulatedVm old = fresh("two");
        vm.machine = "two";
        vm.kernel = old.kernel;
        vm.rpms.clear();
        vm.rpms.addAll(old.rpms);
        vm.repo.removeIf(o -> SSL.equals(o.advisory())); // and the internal repository lost an update
        worker.verify(host().id);
        assertThat(finding(SSL).timesReturned).isEqualTo(1);
        assertThat(finding(SSL).repoState).isEqualTo("NOT_OFFERED");
        assertThat(open()).contains("CAME_BACK " + SSL, "CAME_BACK " + KERNEL, "CAME_BACK " + GLIB, "NO_UPDATE_IN_REPO " + SSL, "GONE_NOT_FIXED " + GLIB)
                .doesNotContain("WAITING_FOR_SCAN " + SSL);
        mvc.perform(get("/api/hosts/" + host().id + "/history")).andExpect(jsonPath("$.events[*].type", hasItems("REBUILT", "CAME_BACK")));
        mvc.perform(get("/api/rematch")).andExpect(jsonPath("$.counts.GONE_NOT_FIXED").value(1));
    }

    @Test @Order(6)
    void allSecurityFixesCanBeInstalledAtOnceButNoOrdinaryUpdate() {
        HostWorker.Outcome o = worker.patch(host().id, true, true);
        assertThat(o.message()).contains("reboot scheduled");
        worker.verify(host().id);
        assertThat(host().updatesSecurity).isZero();
        assertThat(host().updatesTotal).as("the ordinary update of bash stays").isEqualTo(1);
        assertThat(finding(SUDO).status).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(finding(SSL).status).isEqualTo(FindingStatus.PATCH_FAILED); // the repository still lacks it, and the app says so
    }

    @Test @Order(7)
    void aServerThatVanishesFromTheFileIsNoticed() throws Exception {
        CompanyFile f = new CompanyFile(TODAY.plusDays(8)).add("10.0.0.2", "ip-10-0-0-2.compute.example", "K77", "HML", "243442", "RHSA-2024:2722", "glibc", TODAY.minusDays(300), TODAY.minusDays(30),
                "glibc 2.28-236.el8.7.x86_64 2.28-236.el8_9.13", "Last Fixed", TODAY.minusDays(60), "Last Reopened", TODAY.minusDays(59));
        importer.importCsv(f.xlsx(), "week47.xlsx", "test");
        assertThat(open()).contains("SERVER_MISSING null", "QUALYS_REOPENED RHSA-2024:2722", "OLD_DETECTION null").doesNotContain("CAME_BACK " + KERNEL);
        ImportBatch again = importer.importCsv(f.xlsx(), "week47-copy.xlsx", "test");
        assertThat(again.warnings).contains("same content");
        mvc.perform(get("/api/imports/" + again.id + "/report?format=xlsx")).andExpect(status().isOk());
        mvc.perform(get("/api/imports/" + again.id + "/report?format=html")).andExpect(status().isOk()).andExpect(content().string(containsString("Does not look right")));
        mvc.perform(get("/api/settings/vault")).andExpect(jsonPath("$.config.token").value("")).andExpect(jsonPath("$.hasToken").value(false));
        mvc.perform(put("/api/hosts/x").with(csrf())).andExpect(status().is4xxClientError());
        mvc.perform(patch("/api/hosts/" + host().id).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"trigram\":\"xyz\",\"env\":\"dev\"}")).andExpect(jsonPath("$.trigram").value("XYZ")).andExpect(jsonPath("$.env").value("DEV"));
    }

    private Host host() { return hosts.findByIp(IP).orElseThrow(); }
    private Finding finding(String id) { return findings.findAll().stream().filter(f -> f.advisory.rhsaId.equals(id)).findFirst().orElseThrow(); }
    private List<String> open() {
        return alerts.findAll().stream().filter(a -> a.status.equals("OPEN")).map((Alert a) -> a.type + " " + (a.finding == null ? null : a.finding.advisory.rhsaId)).toList();
    }
}

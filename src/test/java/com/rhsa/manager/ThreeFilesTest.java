package com.rhsa.manager;

import com.rhsa.manager.alerts.AlertRepository;
import com.rhsa.manager.demo.SimulatedVm;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.history.*;
import com.rhsa.manager.ingest.ImportService;
import com.rhsa.manager.jobs.JobOrchestrator;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.ssh.*;
import com.rhsa.manager.verify.HostWorker;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.*;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/** The week comes as HO, HA and VH files with the same servers. One server has an SSH key, the other one has a real name and is checked by a person. */
@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@WithMockUser(username = "alex", roles = "ADMIN")
class ThreeFilesTest {
    static final String KERNEL = "RHSA-2099:0001", SSL = "RHSA-2099:0002", SUDO = "RHSA-2099:0003", EXPAT = "RHSA-2099:0004", SSH_IP = "10.9.0.1", NAMED_IP = "10.9.0.2";
    static final LocalDateTime TODAY = LocalDate.now(ZoneOffset.UTC).atStartOfDay();
    static final Set<String> contacted = Collections.synchronizedSet(new HashSet<>());
    static final SimulatedVm vm = new SimulatedVm(7, "Red Hat Enterprise Linux Server release 7.9 (Maipo)", "one", "3.10.0-1160.149.1.el7.x86_64")
            .install("openssl", "1:1.0.2k-26.el7_9.1").install("sudo", "1.8.23-10.el7");

    @TestConfiguration
    static class Fake {
        @Bean @Primary SshConnector simulated() {
            return (host, port, user, key) -> {
                contacted.add(host);
                return new ConnectAttempt(SshOutcome.SUCCESS, "ok", new RemoteSession() {
                    @Override public CommandResult exec(String command, Duration timeout) { return vm.run(command); }
                    @Override public void close() { }
                });
            };
        }
    }

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        Path tmp = Files.createTempDirectory("rhsa-three");
        r.add("rhsa.data-dir", tmp::toString);
        // A second patch group, for the servers of one trigram
        r.add("rhsa.patch.groups[0].name", () -> "nightly");
        r.add("rhsa.patch.groups[0].trigram", () -> "AUT");
        r.add("rhsa.patch.groups[1].name", () -> "default");
        r.add("rhsa.inbox-dir", () -> tmp.resolve("inbox").toString());
        r.add("rhsa.report-dir", () -> tmp.resolve("reports").toString());
        r.add("spring.datasource.url", () -> System.getProperty("test.db3", "jdbc:h2:mem:three"));
        if (System.getProperty("test.db3") != null) { r.add("spring.datasource.username", () -> System.getProperty("test.db.user")); r.add("spring.datasource.password", () -> ""); }
        r.add("rhsa.security.admin-password", () -> "test-password-123");
        r.add("rhsa.verify-after-import", () -> "false");
        for (String c : List.of("verify", "patch", "report", "backup")) r.add("rhsa.schedule." + c + "-cron", () -> "-");
        r.add("rhsa.schedule.inbox-poll-ms", () -> "3600000");
    }

    @Autowired ImportService importer;
    @Autowired ImportBatchRepository batches;
    @Autowired HostWorker worker;
    @Autowired JobOrchestrator jobs;
    @Autowired HostRepository hosts;
    @Autowired FindingRepository findings;
    @Autowired ManualTaskRepository tasks;
    @Autowired AlertRepository alerts;
    @Autowired HostEventRepository events;
    @Autowired MockMvc mvc;

    private static CompanyFile row(CompanyFile f, String ip, String rhsa, LocalDateTime last) {
        String[] w = switch (rhsa) {
            case KERNEL -> new String[]{"9900001", "kernel", "kernel 3.10.0-1160.149.1.el7.x86_64 3.10.0-1160.156.1.el7"};
            case SSL -> new String[]{"9900002", "OpenSSL", "openssl 1.0.2k-26.el7_9.1.x86_64 1.0.2k-26.el7_9.2"};
            case SUDO -> new String[]{"9900003", "sudo", "sudo 1.8.23-10.el7.x86_64 1.8.23-11.el7"};
            default -> new String[]{"9900004", "expat", "expat 2.1.0-15.el7_9.x86_64 2.1.0-15.el7_9.1"};
        };
        return f.add(ip, ip.equals(SSH_IP) ? "ip-10-9-0-1.fleet.example" : "pdemlx002", "DEM", "PRD", w[0], rhsa, w[1], TODAY.minusDays(50), last, w[2]);
    }
    private static CompanyFile file(LocalDateTime day) { return new CompanyFile(day.plusHours(9)); }

    @Test @Order(1)
    void threeFilesAreOneWeek() throws Exception {
        LocalDateTime d = TODAY.minusDays(1);
        ImportBatch ho = importer.importCsv(row(row(row(file(TODAY), SSH_IP, KERNEL, d), NAMED_IP, KERNEL, d), NAMED_IP, EXPAT, d).xlsx(), "HO_Vulns_112026.xlsx", "test");
        ImportBatch ha = importer.importCsv(row(row(file(TODAY), SSH_IP, SSL, d), NAMED_IP, SSL, d).xlsx(), "HA_Vulns_112026.xlsx", "test");
        mvc.perform(get("/api/imports/rounds")).andExpect(jsonPath("$", hasSize(1))).andExpect(jsonPath("$[0].missing", contains("VH")));
        mvc.perform(multipart("/api/imports").file(new MockMultipartFile("file", "VH_Vulns_112026.xlsx", null, row(row(file(TODAY), SSH_IP, SUDO, d), NAMED_IP, SUDO, d).xlsx())).with(csrf()))
                .andExpect(status().is2xxSuccessful()).andExpect(jsonPath("$.kind").value("VH")).andExpect(jsonPath("$.roundId").value(ho.id)).andExpect(jsonPath("$.byHand").value(1));
        assertThat(ho.kind).isEqualTo("HO");
        assertThat(ha.roundId).isEqualTo(ho.id);
        assertThat(ha.goneFromScan).isZero();
        assertThat(findings.findAll()).hasSize(7).allMatch(f -> f.inLatestScan);
        assertThat(typed(HostEvent.Type.GONE_FROM_FILE)).isZero();
        mvc.perform(get("/api/imports/rounds")).andExpect(jsonPath("$[0].missing", empty())).andExpect(jsonPath("$[0].files", hasSize(3))).andExpect(jsonPath("$[0].total.inFile").value(7));
        mvc.perform(get("/api/rematch")).andExpect(jsonPath("$.counts.NEW").value(7)).andExpect(jsonPath("$.files", hasSize(3)));
        mvc.perform(get("/api/findings?kind=HA")).andExpect(jsonPath("$.total").value(2));
        mvc.perform(get("/api/imports/rounds/" + ho.id + "/report?format=csv")).andExpect(status().isOk()).andExpect(content().string(containsString("ip-10-9-0-1.fleet.example")));
    }

    @Test @Order(2)
    void aServerWithARealNameIsNeverContacted() throws Exception {
        Host named = hosts.findByIp(NAMED_IP).orElseThrow(), ssh = hosts.findByIp(SSH_IP).orElseThrow();
        assertThat(named.accessStatus).isEqualTo(AccessStatus.MANUAL_ONLY);
        assertThat(worker.verify(named.id).result()).isEqualTo("MANUAL_CHECK");
        assertThat(worker.patch(named.id, true).result()).isEqualTo("MANUAL_CHECK");
        assertThat(worker.verify(ssh.id).result()).isEqualTo("CHECKED");
        assertThat(contacted).containsExactly(SSH_IP);
        assertThat(tasks.findAll()).singleElement().satisfies(t -> {
            assertThat(t.reason).isEqualTo(ManualReason.NO_SSH);
            assertThat(t.occurrences).isEqualTo(1);
            assertThat(t.details).contains("4 vulnerabilities", KERNEL, SSL, SUDO, EXPAT);
        });
        mvc.perform(get("/api/fleet")).andExpect(jsonPath("$[?(@.ip=='" + NAMED_IP + "')].state").value("MANUAL"));
        mvc.perform(get("/api/manual")).andExpect(jsonPath("$[0].trigram").value("DEM"));
    }

    @Test @Order(3)
    void thePersonTicksWhatWasFixed() throws Exception {
        long task = tasks.findAll().get(0).id;
        String ids = finding(NAMED_IP, KERNEL).id + "," + finding(NAMED_IP, SSL).id + "," + finding(NAMED_IP, SUDO).id;
        manual(task, "{\"fixed\":[" + ids + "]}").andExpect(status().isBadRequest());                         // no note, no proof
        assertThat(finding(NAMED_IP, SSL).status).isEqualTo(FindingStatus.OPEN);
        manual(task, "{\"status\":\"DONE\",\"fixed\":[" + ids + "],\"notes\":\"yum update, rebooted\"}").andExpect(status().isBadRequest()); // expat is still open
        assertThat(finding(NAMED_IP, SSL).status).isEqualTo(FindingStatus.OPEN);                              // nothing half done
        manual(task, "{\"fixed\":[" + ids + "],\"notes\":\"yum update, rebooted\"}").andExpect(status().isOk()).andExpect(jsonPath("$.status").value("OPEN"));
        Finding f = finding(NAMED_IP, SSL);
        assertThat(f.status).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(f.evidence).contains("FIXED BY HAND", "alex", "yum update, rebooted");
        mvc.perform(get("/api/findings/" + f.id + "/proof")).andExpect(jsonPath("$.intact").value(true)).andExpect(jsonPath("$.records", hasSize(1)));
    }

    @Test @Order(4)
    void nextWeekStartsWithOneFile() throws Exception {
        LocalDateTime d = TODAY.plusDays(6);
        // Same name as last week, newer detections. The SSH server is not in it any more, the other one still is.
        ImportBatch ha = importer.importCsv(row(file(d), NAMED_IP, SSL, d).xlsx(), "HA_Vulns_112026.xlsx", "test");
        assertThat(ha.roundId).isEqualTo(ha.id);
        assertThat(ha.goneFromScan).isEqualTo(1);
        assertThat(finding(SSH_IP, SSL).inLatestScan).isFalse();
        assertThat(finding(SSH_IP, KERNEL).inLatestScan).isTrue();          // HO did not arrive yet: nothing known about it
        assertThat(typed(HostEvent.Type.GONE_FROM_FILE)).isEqualTo(1);
        // Fixed by hand, but Qualys saw it afterwards: open again and shown under "Doesn't look right"
        assertThat(finding(NAMED_IP, SSL).status).isEqualTo(FindingStatus.OPEN);
        assertThat(finding(NAMED_IP, KERNEL).status).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(alerts.findAll()).anyMatch(a -> a.status.equals("OPEN") && a.type.equals("DETECTED_AFTER_FIX") && a.finding.id.equals(finding(NAMED_IP, SSL).id) && a.detail.contains("by hand"));
        mvc.perform(get("/api/rematch")).andExpect(jsonPath("$.missing", contains("HO", "VH"))).andExpect(jsonPath("$.counts.STILL_OPEN").value(1))
                .andExpect(jsonPath("$.counts.GONE_NOT_FIXED").value(1)).andExpect(jsonPath("$.counts.CONFIRMED").value(0));
    }

    @Test @Order(5)
    void aVulnerabilityThatMovesToAnotherFileIsNotGone() throws Exception {
        LocalDateTime d = TODAY.plusDays(6);
        importer.importCsv(row(row(file(d), SSH_IP, SUDO, d), SSH_IP, SSL, d).xlsx(), "VH_Vulns_112026.xlsx", "test");
        assertThat(finding(SSH_IP, SSL)).satisfies(f -> { assertThat(f.inLatestScan).isTrue(); assertThat(f.fileKind).isEqualTo("VH"); });
        assertThat(events.findAll().stream().filter(e -> e.type.equals("GONE_FROM_FILE")).map(e -> e.advisory).toList()).containsExactly(SUDO); // the fixed one of the named server
        assertThat(typed(HostEvent.Type.BACK_IN_FILE)).isZero();
        mvc.perform(get("/api/rematch")).andExpect(jsonPath("$.counts.GONE_NOT_FIXED").value(0)).andExpect(jsonPath("$.counts.STILL_OPEN").value(3)).andExpect(jsonPath("$.counts.CONFIRMED").value(1));
        mvc.perform(get("/api/rematch?kind=HA")).andExpect(jsonPath("$.counts.STILL_OPEN").value(1)).andExpect(jsonPath("$.counts.CONFIRMED").value(0));
    }

    @Test @Order(6)
    void qualysClosesWhatItNoLongerFinds() throws Exception {
        LocalDateTime d = TODAY.plusDays(6);
        importer.importCsv(row(file(d), SSH_IP, KERNEL, d).xlsx(), "HO_Vulns_112026.xlsx", "test");
        Finding f = finding(NAMED_IP, EXPAT);                               // open, not in the new file, and the server was scanned since
        assertThat(f.status).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(f.evidence).contains("CLOSED BY THE QUALYS SCAN");
        assertThat(finding(SSH_IP, SSL).status).isEqualTo(FindingStatus.OPEN); // the SSH server is judged by its own check only
        mvc.perform(get("/api/imports/rounds")).andExpect(jsonPath("$", hasSize(2))).andExpect(jsonPath("$[0].missing", empty()));
        mvc.perform(get("/api/hosts/" + hosts.findByIp(NAMED_IP).orElseThrow().id + "/history")).andExpect(jsonPath("$.files", hasSize(2)));
        // A corrected copy of a file stays in the same week
        ImportBatch again = importer.importCsv(row(file(d), SSH_IP, KERNEL, d).xlsx(), "HO_Vulns_112026.xlsx", "test");
        assertThat(again.roundId).isNotEqualTo(again.id);
        assertThat(again.warnings).contains("same content");
        mvc.perform(get("/api/imports/rounds")).andExpect(jsonPath("$", hasSize(2))).andExpect(jsonPath("$[0].files", hasSize(3)));
    }

    @Test @Order(7)
    void oneFileWithEverythingStillReplacesAllThree() throws Exception {
        LocalDateTime d = TODAY.plusDays(13);
        importer.importCsv(row(file(d), SSH_IP, KERNEL, d).xlsx(), "Extraction_122026.xlsx", "test");
        assertThat(findings.findAll().stream().filter(f -> f.inLatestScan).toList()).singleElement().satisfies(f -> assertThat(f.advisory.rhsaId).isEqualTo(KERNEL));
        mvc.perform(get("/api/imports/rounds")).andExpect(jsonPath("$", hasSize(3))).andExpect(jsonPath("$[0].missing", empty()));
    }

    @Test @Order(8)
    void aFileCountsOnlyItsOwnOpenQuestions() {
        assertThat(alerts.findAll()).isNotEmpty();
        assertThat(batches.findAll()).allMatch(b -> b.alerts <= b.findingsInFile);
    }

    @Test @Order(9)
    void theRuleCanBeChanged() throws Exception {
        String off = "{\"named\":false,\"byHand\":[],\"ssh\":[]}";
        mvc.perform(post("/api/settings/access/preview").with(csrf()).contentType(MediaType.APPLICATION_JSON).content(off)).andExpect(jsonPath("$.byHand").value(0));
        assertThat(hosts.findByIp(NAMED_IP).orElseThrow().accessStatus).isEqualTo(AccessStatus.MANUAL_ONLY);
        mvc.perform(put("/api/settings/access").with(csrf()).contentType(MediaType.APPLICATION_JSON).content(off)).andExpect(status().isOk());
        assertThat(hosts.findByIp(NAMED_IP).orElseThrow().accessStatus).isEqualTo(AccessStatus.UNKNOWN);
        assertThat(tasks.findAll()).noneMatch(t -> t.status.isActive());
        mvc.perform(put("/api/settings/access").with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"named\":false,\"byHand\":[\"bad name!\"],\"ssh\":[]}")).andExpect(status().isBadRequest());
        mvc.perform(patch("/api/hosts/" + hosts.findByIp(NAMED_IP).orElseThrow().id).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"sshMode\":\"MANUAL\"}")).andExpect(jsonPath("$.accessStatus").value("MANUAL_ONLY"));
    }

    @Test @Order(10)
    void onlyAnAdministratorDecidesWhatIsPatched() throws Exception {
        var team = org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user("maria").roles("USER");
        long id = hosts.findByIp(SSH_IP).orElseThrow().id;
        for (String body : List.of("{\"groupName\":\"nightly\"}", "{\"sshMode\":\"SSH\"}", "{\"trigram\":\"AUT\",\"env\":\"DEV\"}"))
            mvc.perform(patch("/api/hosts/" + id).with(team).with(csrf()).contentType(MediaType.APPLICATION_JSON).content(body)).andExpect(status().isForbidden());
        mvc.perform(post("/api/hosts/patch").with(team).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"hostIds\":[" + id + "]}")).andExpect(status().isForbidden());
        Host h = hosts.findByIp(SSH_IP).orElseThrow();
        assertThat(h.groupName).isNotEqualTo("nightly");
        assertThat(h.trigram).as("rolled back").isNotEqualTo("AUT");
        mvc.perform(patch("/api/hosts/" + id).with(team).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"trigram\":\"XYZ\",\"env\":\"DEV\"}")).andExpect(status().isOk());
        mvc.perform(patch("/api/hosts/" + id).with(csrf()).contentType(MediaType.APPLICATION_JSON).content("{\"trigram\":\"AUT\",\"env\":\"DEV\"}")).andExpect(jsonPath("$.groupName").value("nightly"));
    }

    private org.springframework.test.web.servlet.ResultActions manual(long id, String body) throws Exception {
        return mvc.perform(patch("/api/manual/" + id).with(csrf()).contentType(MediaType.APPLICATION_JSON).content(body));
    }
    private long typed(HostEvent.Type t) { return events.findAll().stream().filter(e -> e.type.equals(t.name())).count(); }
    private Finding finding(String ip, String rhsa) { return findings.findByHost(hosts.findByIp(ip).orElseThrow()).stream().filter(f -> f.advisory.rhsaId.equals(rhsa)).findFirst().orElseThrow(); }
}

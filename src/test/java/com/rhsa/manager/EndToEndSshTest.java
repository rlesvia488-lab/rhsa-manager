package com.rhsa.manager;

import com.rhsa.manager.domain.*;
import com.rhsa.manager.ingest.ImportService;
import com.rhsa.manager.jobs.JobOrchestrator;
import com.rhsa.manager.report.ReportService;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.verify.HostWorker;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.config.keys.writer.openssh.OpenSSHKeyPairResourceWriter;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;

/**
 * Runs the real SSH client against an embedded SSH server that accepts ONLY key2, with canned
 * dnf output. Covers: CSV import -> key fallback -> verify -> patch -> reboot -> report.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class EndToEndSshTest {

    static Path tmp;
    static SshServer server;
    static KeyPair key1;
    static KeyPair key2;
    static final List<String> commandsRun = new CopyOnWriteArrayList<>();
    static volatile boolean patched = false;

    static final String CSV = """
            "Scan Results","test"

            "IP","DNS","QID","Title","Severity","CVE ID","Vendor Reference"
            "127.0.0.1","rhel9.test","1","kernel update","5","CVE-2024-1","RHSA-2024:1111"
            "127.0.0.1","rhel9.test","2","openssl update","4","CVE-2024-2","RHSA-2024:2222"
            "127.0.0.1","rhel9.test","3","old fix","3","CVE-2023-3","RHSA-2023:0001"
            "127.0.0.1","rhel9.test","4","unknown to repos","3","CVE-2024-9","RHSA-2024:9999"
            """;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        tmp = Files.createTempDirectory("rhsa-e2e");
        key1 = rsa();
        key2 = rsa();
        writeKey(key1, tmp.resolve("key1"));
        writeKey(key2, tmp.resolve("key2"));

        server = SshServer.setUpDefaultServer();
        server.setHost("127.0.0.1");
        server.setPort(0);
        server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(tmp.resolve("hostkey.ser")));
        server.setPublickeyAuthenticator((user, key, session) -> KeyUtils.compareKeys(key, key2.getPublic()));
        server.setCommandFactory((channel, command) -> new Canned(command));
        server.start();

        r.add("rhsa.data-dir", () -> tmp.toString());
        r.add("rhsa.inbox-dir", () -> tmp.resolve("inbox").toString());
        r.add("rhsa.report-dir", () -> tmp.resolve("reports").toString());
        r.add("spring.datasource.url", () -> "jdbc:h2:mem:e2e;DB_CLOSE_DELAY=-1");
        r.add("rhsa.security.admin-password", () -> "test-password-123");
        r.add("rhsa.verify-after-import", () -> "false");
        r.add("rhsa.ssh.named-servers-by-hand", () -> "false");
        r.add("rhsa.ssh.port", () -> server.getPort());
        r.add("rhsa.ssh.user", () -> "rhsa");
        r.add("rhsa.ssh.key1-path", () -> tmp.resolve("key1").toString());
        r.add("rhsa.ssh.key2-path", () -> tmp.resolve("key2").toString());
        r.add("rhsa.ssh.unreachable-retries", () -> "0");
        r.add("rhsa.ssh.host-key-mode", () -> "ACCEPT_NEW");
        r.add("rhsa.ssh.known-hosts-file", () -> tmp.resolve("known_hosts").toString());
        r.add("rhsa.schedule.verify-cron", () -> "-");
        r.add("rhsa.schedule.patch-cron", () -> "-");
        r.add("rhsa.schedule.report-cron", () -> "-");
        r.add("rhsa.schedule.inbox-poll-ms", () -> "86400000");
    }

    @AfterAll
    static void stop() throws IOException {
        if (server != null) server.stop(true);
    }

    @Autowired ImportService importer;
    @Autowired HostWorker worker;
    @Autowired HostRepository hosts;
    @Autowired FindingRepository findings;
    @Autowired SshAttemptRepository attempts;
    @Autowired ManualTaskRepository manual;
    @Autowired JobOrchestrator jobs;
    @Autowired MockMvc mvc;

    @Test @Order(1)
    void importCsv() throws Exception {
        ImportBatch b = importer.importCsv(CSV.getBytes(StandardCharsets.UTF_8), "weekly.csv", "test");
        assertThat(b.hosts).isEqualTo(1);
        assertThat(b.newFindings).isEqualTo(4);
        assertThat(findings.findAll()).allMatch(f -> f.status == FindingStatus.OPEN);
    }

    @Test @Order(2)
    void verifyUsesKey2AfterKey1IsRejected() {
        Host h = hosts.findByIp("127.0.0.1").orElseThrow();
        HostWorker.Outcome o = worker.verify(h.id);
        assertThat(o.result()).isEqualTo("CHECKED");

        h = hosts.findById(h.id).orElseThrow();
        assertThat(h.accessStatus).isEqualTo(AccessStatus.OK);
        assertThat(h.workingKey).isEqualTo("KEY2");
        assertThat(h.majorVersion).isEqualTo(9);
        assertThat(attempts.findTop50ByHostIdOrderByAtDesc(h.id)).extracting(a -> a.keyName + ":" + a.outcome)
                .containsExactlyInAnyOrder("KEY1:AUTH_FAILED", "KEY2:SUCCESS");

        Map<String, FindingStatus> st = statuses();
        assertThat(st).containsEntry("RHSA-2024:1111", FindingStatus.OPEN)
                .containsEntry("RHSA-2024:2222", FindingStatus.OPEN)
                .containsEntry("RHSA-2023:0001", FindingStatus.PATCHED_VERIFIED)
                .containsEntry("RHSA-2024:9999", FindingStatus.NEEDS_REVIEW);
        assertThat(manual.findAll()).extracting(t -> t.reason).containsExactly(ManualReason.ADVISORY_UNKNOWN);
        assertThat(Files.exists(tmp.resolve("known_hosts"))).isTrue();
    }

    @Test @Order(3)
    void patchOnlyReportedAvailableAdvisoriesThenReboot() {
        Host h = hosts.findByIp("127.0.0.1").orElseThrow();
        commandsRun.clear();
        HostWorker.Outcome o = worker.patch(h.id, true);
        assertThat(o.result()).isEqualTo("PATCHED");

        List<String> both = commandsRun.stream().filter(c -> c.contains("upgrade-minimal")).toList();
        assertThat(both).hasSize(2);
        assertThat(both.get(0)).contains("--assumeno").doesNotContain(" -y ");
        assertThat(both.get(1)).contains("nohup ").contains(" -y ");
        String patchCmd = both.get(1);
        assertThat(patchCmd).contains("--advisory=RHSA-2024:1111").contains("--advisory=RHSA-2024:2222")
                .doesNotContain("9999").doesNotContain("0001");
        assertThat(commandsRun).anyMatch(c -> c.contains("shutdown -r"));

        Map<String, FindingStatus> st = statuses();
        assertThat(st.get("RHSA-2024:1111")).isEqualTo(FindingStatus.PATCHED_PENDING_REBOOT);
        assertThat(st.get("RHSA-2024:2222")).isEqualTo(FindingStatus.PATCHED_PENDING_REBOOT);
        h = hosts.findById(h.id).orElseThrow();
        assertThat(h.rebootRequired).isTrue();
        assertThat(h.rebootRequestedAt).isNotNull();
        assertThat(findings.findAll()).filteredOn(f -> f.advisory.rhsaId.equals("RHSA-2024:1111"))
                .allMatch(f -> f.evidence.contains("UPDATE INSTALLED") && f.patchedAt != null);
    }

    @Test @Order(4)
    void afterRebootVerifyMarksVerified() {
        Canned.rebooted = true;
        Host h = hosts.findByIp("127.0.0.1").orElseThrow();
        worker.verify(h.id);
        assertThat(statuses().get("RHSA-2024:1111")).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(hosts.findById(h.id).orElseThrow().rebootRequestedAt).isNull();
    }

    @Test @Order(5)
    void reportIsWritten() {
        JobRun run = jobs.runReport("test");
        assertThat(run.status).isEqualTo(JobStatus.SUCCESS);
        assertThat(tmp.resolve("reports").toFile().list()).anyMatch(n -> n.endsWith(".xlsx")).anyMatch(n -> n.endsWith(".csv"));
    }

    @Test @Order(6)
    void apiNeedsLogin() throws Exception {
        mvc.perform(get("/api/dashboard")).andExpect(status().isUnauthorized());
    }

    @Test @Order(7)
    @WithMockUser(roles = "ADMIN")
    void dashboardWorksWhenLoggedIn() throws Exception {
        mvc.perform(get("/api/dashboard")).andExpect(status().isOk());
        mvc.perform(get("/api/findings?status=NEEDS_REVIEW")).andExpect(status().isOk());
    }

    static final String WEEK2 = """
            "IP","DNS","QID","Title","Severity","CVE ID","Vendor Reference"
            "127.0.0.1","rhel9.test","2","openssl update","4","CVE-2024-2","RHSA-2024:2222"
            "127.0.0.1","rhel9.test","3","old fix","3","CVE-2023-3","RHSA-2023:0001"
            "127.0.0.1","rhel9.test","4","unknown to repos","3","CVE-2024-9","RHSA-2024:9999"
            "127.0.0.1","rhel9.test","5","new this week","5","CVE-2024-7","RHSA-2024:7777"
            """;

    @Autowired FindingOccurrenceRepository occurrences;
    @Autowired ImportBatchRepository batches;

    @Test @Order(8)
    @WithMockUser(roles = "ADMIN")
    void secondWeekIsTrackedAndComparable() throws Exception {
        ImportBatch week1 = batches.findFirstByOrderByImportedAtDesc().orElseThrow();
        assertThat(occurrences.countByBatchId(week1.id)).isEqualTo(4);
        Thread.sleep(5); // distinct import timestamps
        ImportBatch week2 = importer.importCsv(WEEK2.getBytes(StandardCharsets.UTF_8), "week2.csv", "test");
        assertThat(week2.findingsInFile).isEqualTo(4);
        assertThat(week2.newFindings).isEqualTo(1);
        assertThat(week2.alreadyFixedAtImport).isEqualTo(2); // 2222 and 0001 were verified fixed before

        // History: newest first, with today's status of each file's findings
        mvc.perform(get("/api/imports"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].file.fileName").value("week2.csv"))
                .andExpect(jsonPath("$[0].inFile").value(4))
                .andExpect(jsonPath("$[0].fixed").value(2))
                .andExpect(jsonPath("$[1].fixed").value(3)); // week 1: 1111, 2222, 0001 fixed by now

        mvc.perform(get("/api/imports/compare?base=" + week1.id + "&target=" + week2.id))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.newCount").value(1))
                .andExpect(jsonPath("$.newInTarget[0].rhsaId").value("RHSA-2024:7777"))
                .andExpect(jsonPath("$.goneCount").value(1))
                .andExpect(jsonPath("$.goneFromTarget[0].rhsaId").value("RHSA-2024:1111"))
                .andExpect(jsonPath("$.reportedButFixedCount").value(2));

        mvc.perform(get("/api/imports/" + week2.id))
                .andExpect(jsonPath("$.previousId").value(week1.id))
                .andExpect(jsonPath("$.newSincePrevious").value(1))
                .andExpect(jsonPath("$.goneSincePrevious").value(1));

        mvc.perform(get("/api/imports/" + week2.id + "/findings?group=open"))
                .andExpect(jsonPath("$.total").value(1))
                .andExpect(jsonPath("$.items[0].rhsaId").value("RHSA-2024:7777"));

        mvc.perform(get("/api/imports/" + week2.id + "/report?format=xlsx"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Disposition", org.hamcrest.Matchers.containsString("week2-status-")));
        mvc.perform(get("/api/imports/" + week2.id + "/report?format=csv"))
                .andExpect(status().isOk())
                .andExpect(r -> assertThat(r.getResponse().getContentAsString())
                        .contains("RHSA-2024:7777").contains("PATCHED_VERIFIED").doesNotContain("RHSA-2024:1111"));
    }

    private Map<String, FindingStatus> statuses() {
        return findings.findAll().stream().collect(Collectors.toMap(f -> f.advisory.rhsaId, f -> f.status));
    }

    // ------------------------------------------------------------ fixtures

    static KeyPair rsa() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    static void writeKey(KeyPair kp, Path file) throws Exception {
        try (OutputStream out = Files.newOutputStream(file)) {
            OpenSSHKeyPairResourceWriter.INSTANCE.writePrivateKey(kp, "test", null, out);
        }
    }

    /** Fake RHEL 9 server: answers the commands the app sends. */
    static class Canned implements Command {
        static volatile boolean rebooted = false;
        private final String command;
        private OutputStream out;
        private OutputStream err;
        private ExitCallback exit;

        Canned(String command) { this.command = command; }

        @Override public void setInputStream(InputStream in) { }
        @Override public void setOutputStream(OutputStream out) { this.out = out; }
        @Override public void setErrorStream(OutputStream err) { this.err = err; }
        @Override public void setExitCallback(ExitCallback callback) { this.exit = callback; }
        @Override public void destroy(ChannelSession channel) { }

        @Override
        public void start(ChannelSession channel, Environment env) throws IOException {
            commandsRun.add(command);
            String text = "";
            int code = 0;
            if (command.contains("sudo -n true")) {
                text = "";
            } else if (command.contains("redhat-release")) {
                text = "Red Hat Enterprise Linux release 9.3 (Plow)\n";
            } else if (command.contains("--installed")) {
                text = "RHSA-2023:0001 Moderate/Sec.  bash-5.1.8-6.el9.x86_64\n"
                        + (patched ? "RHSA-2024:1111 Important/Sec. kernel-5.14.0-400.el9.x86_64\n"
                                   + "RHSA-2024:2222 Important/Sec. openssl-3.0.7-25.el9.x86_64\n" : "");
            } else if (command.contains("updateinfo list --security")) {
                text = patched ? "" : "RHSA-2024:1111 Important/Sec. kernel-5.14.0-400.el9.x86_64\n"
                        + "RHSA-2024:2222 Important/Sec. openssl-3.0.7-25.el9.x86_64\n";
            } else if (command.contains("upgrade-minimal") && command.contains("--assumeno")) {
                code = 1;
                text = "Dependencies resolved.\n Package Arch Version Repo Size\nInstalling:\n kernel x86_64 5.14.0-400.el9 baseos 1 M\nUpgrading:\n openssl x86_64 3.0.7-25.el9 baseos 1 M\n\nTransaction Summary\nOperation aborted.\n";
            } else if (command.contains("upgrade-minimal")) {
                patched = true;
                text = "Upgraded: kernel openssl\nComplete!\n";
            } else if (command.contains("needs-restarting")) {
                code = patched && !rebooted ? 1 : 0;
                text = code == 1 ? "Reboot is required\n" : "No core libraries or services have been updated\n";
            } else if (command.contains("shutdown")) {
                text = "";
            } else {
                err.write(("unknown command: " + command + "\n").getBytes(StandardCharsets.UTF_8));
                code = 127;
            }
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
            err.flush();
            exit.onExit(code);
        }
    }
}

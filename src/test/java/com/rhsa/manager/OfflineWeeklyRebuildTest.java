package com.rhsa.manager;

import com.rhsa.manager.catalog.CatalogParserTest;
import com.rhsa.manager.catalog.CatalogService;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.ingest.ImportService;
import com.rhsa.manager.jobs.BackupService;
import com.rhsa.manager.proof.ProofRepository;
import com.rhsa.manager.proof.ProofService;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.ssh.MinaSshConnector;
import com.rhsa.manager.verify.HostWorker;
import org.apache.sshd.common.config.keys.KeyUtils;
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
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;
import java.util.zip.ZipInputStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * The situation this app is built for: no internet, no repository advisory data (every dnf updateinfo call fails), and a VM
 * that is thrown away and rebuilt from an old image, with a new identity and a new SSH host key.
 */
@SpringBootTest
@AutoConfigureMockMvc
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class OfflineWeeklyRebuildTest {
    static Path tmp;
    static SshServer server;
    static KeyPair key;
    static final List<String> ran = new CopyOnWriteArrayList<>();
    static volatile String machine = "build-one", openssl = "3.0.7-24.el9", bash = "5.1.8-9.el9", spring = "5.3.20", log4j = "2.14.1";
    static volatile boolean repoHasFix = true;

    static final String CSV = """
            "IP","DNS","OS","QID","Title","Type","Severity","CVE ID","Vendor Reference","Results"
            "127.0.0.1","app01.test","RHEL 9","242000","Red Hat Update for openssl (RHSA-2024:2222)","Vuln","4","CVE-2024-2","RHSA-2024:2222",""
            "127.0.0.1","app01.test","RHEL 9","242001","Red Hat Update for bash (RHSA-2024:3333)","Vuln","3","CVE-2024-3","RHSA-2024:3333","Package Installed Version Required Version bash 5.1.8-6.el9 5.1.8-9.el9"
            "127.0.0.1","app01.test","RHEL 9","242002","Red Hat Update for foo (RHSA-2024:4444)","Vuln","3","CVE-2024-4","RHSA-2024:4444",""
            "127.0.0.1","app01.test","RHEL 9","731000","Spring Framework Path Traversal","Vuln","4","CVE-2024-38819","","/opt/orders/orders.jar"
            "127.0.0.1","app01.test","RHEL 9","730143","Apache Log4j Remote Code Execution","Vuln","5","CVE-2021-44228","","/opt/legacy/log4j-core-2.14.1.jar"
            "127.0.0.1","app01.test","RHEL 9","731500","WSO2 API Manager Advisory","Vuln","4","CVE-2025-10907","","/opt/wso2am-4.0.0"
            """;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        tmp = Files.createTempDirectory("rhsa-offline");
        var ed25519 = org.apache.sshd.common.util.security.SecurityUtils.getKeyPairGenerator("Ed25519"); // the usual key type today
        ed25519.initialize(255);
        key = ed25519.generateKeyPair();
        EndToEndSshTest.writeKey(key, tmp.resolve("key1"));
        EndToEndSshTest.writeKey(EndToEndSshTest.rsa(), tmp.resolve("key2"));
        server = SshServer.setUpDefaultServer();
        server.setHost("127.0.0.1");
        server.setPort(0);
        server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(tmp.resolve("host1.ser")));
        server.setPublickeyAuthenticator((u, k, s) -> KeyUtils.compareKeys(k, key.getPublic()));
        server.setCommandFactory((channel, command) -> new Vm(command));
        server.start();
        r.add("rhsa.data-dir", () -> tmp.toString());
        r.add("rhsa.inbox-dir", () -> tmp.resolve("inbox").toString());
        r.add("rhsa.report-dir", () -> tmp.resolve("reports").toString());
        r.add("spring.datasource.url", () -> "jdbc:h2:file:" + tmp.resolve("db/rhsa"));
        r.add("rhsa.security.admin-password", () -> "test-password-123");
        r.add("rhsa.verify-after-import", () -> "false");
        r.add("rhsa.ssh.named-servers-by-hand", () -> "false");
        r.add("rhsa.ssh.port", () -> server.getPort());
        r.add("rhsa.ssh.key1-path", () -> tmp.resolve("key1").toString());
        r.add("rhsa.ssh.key2-path", () -> tmp.resolve("key2").toString());
        r.add("rhsa.ssh.unreachable-retries", () -> "0");
        r.add("rhsa.ssh.known-hosts-file", () -> tmp.resolve("known_hosts").toString());
        for (String c : List.of("verify", "patch", "report", "backup")) r.add("rhsa.schedule." + c + "-cron", () -> "-");
        r.add("rhsa.schedule.inbox-poll-ms", () -> "3600000");
    }

    @AfterAll
    static void stop() throws IOException { server.stop(true); }

    @Autowired ImportService importer;
    @Autowired CatalogService catalog;
    @Autowired HostWorker worker;
    @Autowired HostRepository hosts;
    @Autowired FindingRepository findings;
    @Autowired ManualTaskRepository manual;
    @Autowired ProofRepository proofs;
    @Autowired MinaSshConnector ssh;
    @Autowired BackupService backup;
    @Autowired JdbcTemplate jdbc;
    @Autowired MockMvc mvc;

    @Test @Order(1)
    void checksFixesWithoutInternetOrRepository() throws Exception {
        String oval = CatalogParserTest.oval("RHSA-2024:2222", 9, "openssl 1:3.0.7-25.el9_3", "openssl-libs 1:3.0.7-25.el9_3");
        Path file = Files.writeString(tmp.resolve("rhel-9.oval.xml"), oval);
        try (InputStream in = Files.newInputStream(file)) { // a real file, as uploads and the inbox give us
            assertThat(catalog.importFile("rhel-9.oval.xml", in, "test").sha256)
                    .isEqualTo(com.rhsa.manager.scan.Inventory.sha(oval));
        }
        ImportBatch b = importer.importCsv(CSV.getBytes(StandardCharsets.UTF_8), "week1.csv", "test");
        assertThat(b.newFindings).isEqualTo(6);
        assertThat(findings.findAll()).extracting(f -> f.category).containsExactlyInAnyOrder("RHEL", "RHEL", "RHEL", "SPRING", "JAVA", "WSO2");

        assertThat(worker.verify(hostId()).result()).isEqualTo("CHECKED");
        assertThat(st("RHSA-2024:2222")).isEqualTo(FindingStatus.OPEN);               // Red Hat data: needs -25
        assertThat(st("RHSA-2024:3333")).isEqualTo(FindingStatus.PATCHED_VERIFIED);   // Qualys required version
        assertThat(st("RHSA-2024:4444")).isEqualTo(FindingStatus.NEEDS_REVIEW);       // nobody knows the fix: never guessed
        assertThat(st("QID-730143")).isEqualTo(FindingStatus.OPEN);                   // built-in Log4Shell rule
        assertThat(st("QID-731000")).isEqualTo(FindingStatus.NEEDS_REVIEW);           // no rule for this CVE yet
        assertThat(st("QID-731500")).isEqualTo(FindingStatus.NEEDS_REVIEW);
        Host h = hosts.findById(hostId()).orElseThrow();
        assertThat(h.agentState).isEqualTo("ACTIVE");
        assertThat(h.buildId).isNotBlank();
        assertThat(finding("RHSA-2024:2222").evidence).contains("TOO OLD openssl-libs-1:3.0.7-24.el9").contains("needs 1:3.0.7-25.el9_3");
    }

    @Test @Order(2)
    @WithMockUser(roles = "ADMIN")
    void oneRuleSettlesAFindingTypeOnEveryServer() throws Exception {
        mvc.perform(get("/api/rules/missing")).andExpect(status().isOk())
                .andExpect(jsonPath("$[*].qid", org.hamcrest.Matchers.containsInAnyOrder("731000", "731500")));
        rule("{\"cve\":\"CVE-2024-38819\",\"component\":\"spring-webmvc\",\"fixedVersions\":\"5.3.41, 6.0.25, 6.1.14\"}");
        rule("{\"qid\":\"731500\",\"component\":\"wso2am\",\"fixedVersions\":\"4.0.0.190, 4.1.0.120\"}");
        mvc.perform(post("/api/rules").with(csrf()).contentType(MediaType.APPLICATION_JSON)
                .content("{\"qid\":\"1\",\"component\":\"*\",\"fixedVersions\":\"1.0\"}")).andExpect(status().isBadRequest());
        worker.verify(hostId());
        assertThat(st("QID-731000")).isEqualTo(FindingStatus.OPEN);
        assertThat(finding("QID-731000").evidence).contains("spring-webmvc 5.3.20").contains("/opt/orders/orders.jar").contains("(running)");
        assertThat(st("QID-731500")).isEqualTo(FindingStatus.PATCHED_VERIFIED); // update level 200 >= 190
    }

    @Test @Order(3)
    void patchesByPackageNameAndProvesIt() {
        ran.clear();
        HostWorker.Outcome o = worker.patch(hostId(), false);
        assertThat(o.result()).isEqualTo("PATCHED");
        assertThat(ran).filteredOn(c -> c.contains("dnf -y")).singleElement().asString()
                .contains("dnf -y upgrade --setopt=install_weak_deps=False openssl-3.0.7-25.el9_3 openssl-libs-3.0.7-25.el9_3 >"); // the fixed version, not the newest
        assertThat(st("RHSA-2024:2222")).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(st("QID-730143")).isEqualTo(FindingStatus.OPEN); // applications are never patched by the app

        var chain = proofs.findByFindingIdOrderByIdAsc(finding("RHSA-2024:2222").id);
        assertThat(chain).extracting(p -> p.kind + " " + p.verdict).containsExactly("CHECK VULNERABLE", "PATCH RAN", "CHECK FIXED");
        assertThat(ProofService.intact(chain)).isTrue();
        worker.verify(hostId());
        assertThat(proofs.findByFindingIdOrderByIdAsc(finding("RHSA-2024:2222").id)).hasSize(3); // same answer adds nothing
    }

    @Test @Order(4)
    void rebuiltVmIsRefusedUntilItsNewHostKeyIsAccepted() throws Exception {
        String oldBuild = hosts.findById(hostId()).orElseThrow().buildId;
        machine = "build-two";
        openssl = "3.0.7-24.el9"; // it was built from an old template
        server.setKeyPairProvider(new SimpleGeneratorHostKeyProvider(tmp.resolve("host2.ser")));
        worker.verify(hostId());
        Host h = hosts.findById(hostId()).orElseThrow();
        assertThat(h.accessStatus).isEqualTo(AccessStatus.HOST_KEY_MISMATCH);
        assertThat(h.buildId).isEqualTo(oldBuild);

        ssh.approveNewHostKey("127.0.0.1");
        assertThat(worker.verify(hostId()).result()).isEqualTo("CHECKED");
        assertThat(worker.verify(hostId()).result()).isEqualTo("CHECKED"); // stored, no second approval needed
        h = hosts.findById(hostId()).orElseThrow();
        assertThat(h.buildId).isNotEqualTo(oldBuild);
        assertThat(h.rebuiltAt).isNotNull();
        Finding f = finding("RHSA-2024:2222");
        assertThat(f.status).isEqualTo(FindingStatus.OPEN);
        assertThat(f.lostInBuild).isEqualTo(h.buildId);
        assertThat(f.timesReturned).isEqualTo(1);
        assertThat(proofs.findByFindingIdOrderByIdAsc(f.id)).hasSize(4); // the proof of the lost fix is still here
    }

    @Test @Order(5)
    void saysSoWhenTheRepositoryLacksTheFix() {
        repoHasFix = false;
        assertThat(worker.patch(hostId(), false).result()).isEqualTo("PATCH_INCOMPLETE");
        assertThat(finding("RHSA-2024:2222").status).isEqualTo(FindingStatus.PATCH_FAILED);
        assertThat(manual.findAll()).anyMatch(t -> t.reason == ManualReason.PATCH_FAILED && t.details.contains("RHSA-2024:2222"));
        // A second try with the same repository must not look like a success, and the task stays open.
        assertThat(worker.patch(hostId(), false).result()).isEqualTo("PATCH_INCOMPLETE");
        assertThat(manual.findAll()).anyMatch(t -> t.reason == ManualReason.PATCH_FAILED && t.status.isActive());
        repoHasFix = true;
    }

    @Test @Order(6)
    @WithMockUser(roles = "ADMIN")
    void reportsShowWhatCameBack() throws Exception {
        mvc.perform(get("/api/hosts/" + hostId() + "/history")).andExpect(status().isOk())
                .andExpect(jsonPath("$.events[?(@.type=='CAME_BACK')].advisory", org.hamcrest.Matchers.hasItem("RHSA-2024:2222")));
        mvc.perform(get("/api/hosts/" + hostId())).andExpect(status().isOk()).andExpect(jsonPath("$.builds.length()").value(2))
                .andExpect(jsonPath("$.components[*].name", org.hamcrest.Matchers.hasItem("spring-webmvc")));
        mvc.perform(get("/api/dashboard")).andExpect(status().isOk()).andExpect(jsonPath("$.catalog.9").value(1));
        long id = finding("RHSA-2024:2222").id;
        mvc.perform(get("/api/findings/" + id + "/proof")).andExpect(jsonPath("$.intact").value(true));

        String batch = mvc.perform(get("/api/imports")).andReturn().getResponse().getContentAsString().replaceFirst("(?s).*?\"id\":(\\d+).*", "$1");
        byte[] zip = mvc.perform(get("/api/imports/" + batch + "/report?format=zip")).andExpect(status().isOk()).andReturn().getResponse().getContentAsByteArray();
        Set<String> names = new HashSet<>();
        String html = null;
        try (ZipInputStream z = new ZipInputStream(new ByteArrayInputStream(zip))) {
            for (var e = z.getNextEntry(); e != null; e = z.getNextEntry()) {
                names.add(e.getName().replaceFirst(".*?(-proof\\.csv|\\.\\w+)$", "$1"));
                if (e.getName().endsWith(".html")) html = new String(z.readAllBytes(), StandardCharsets.UTF_8);
            }
        }
        assertThat(names).containsExactlyInAnyOrder(".xlsx", ".html", ".csv", "-proof.csv", ".txt");
        assertThat(html).contains("To patch, by advisory").contains("Does not look right").contains("RHSA-2024:2222").contains("Fixed, with proof");
    }

    @Test @Order(7)
    void aLaterBuildWithTheFixClearsTheFlag() throws Exception {
        machine = "build-three";
        openssl = "3.0.7-25.el9_3";
        spring = "5.3.41";
        log4j = null; // file removed
        worker.verify(hostId());
        Finding f = finding("RHSA-2024:2222");
        assertThat(f.status).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(f.lostInBuild).isNull();
        assertThat(st("QID-731000")).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(st("QID-730143")).isEqualTo(FindingStatus.PATCHED_VERIFIED);
        assertThat(finding("QID-730143").reason).contains("reported file is gone");
    }

    @Test @Order(8)
    @WithMockUser(roles = "ADMIN")
    void editedProofIsDetected() throws Exception {
        long id = finding("RHSA-2024:2222").id;
        jdbc.update("update proof_record set verdict = 'FIXED' where finding_id = ? and verdict = 'VULNERABLE'", id);
        mvc.perform(get("/api/findings/" + id + "/proof")).andExpect(jsonPath("$.intact").value(false));
    }

    @Test @Order(9)
    void backupIsWritten() throws Exception {
        assertThat(Files.size(backup.run())).isPositive();
    }

    private void rule(String json) throws Exception {
        mvc.perform(post("/api/rules").with(csrf()).contentType(MediaType.APPLICATION_JSON).content(json)).andExpect(status().isOk());
        for (int i = 0; i < 100; i++) { // saving a rule checks the affected servers in the background
            if (mvc.perform(get("/api/dashboard")).andReturn().getResponse().getContentAsString().contains("\"jobRunning\":false")) return;
            Thread.sleep(100);
        }
    }

    private Long hostId() { return hosts.findByIp("127.0.0.1").orElseThrow().id; }
    private Finding finding(String id) { return findings.findAll().stream().filter(f -> f.advisory.rhsaId.equals(id)).findFirst().orElseThrow(); }
    private FindingStatus st(String id) { return finding(id).status; }

    /** A RHEL 9 VM without any repository advisory data. */
    static class Vm implements Command {
        private final String command;
        private OutputStream out, err;
        private ExitCallback exit;
        Vm(String command) { this.command = command; }
        @Override public void setInputStream(InputStream in) { }
        @Override public void setOutputStream(OutputStream o) { out = o; }
        @Override public void setErrorStream(OutputStream e) { err = e; }
        @Override public void setExitCallback(ExitCallback c) { exit = c; }
        @Override public void destroy(ChannelSession channel) { }

        @Override
        public void start(ChannelSession channel, Environment env) throws IOException {
            String c = command;
            if (c.startsWith("echo ") && c.contains("base64 -d")) {
                c = new String(Base64.getDecoder().decode(c.substring(5, c.indexOf(' ', 5))), StandardCharsets.UTF_8);
            }
            ran.add(command);
            int code = 0;
            String text;
            if (c.contains("redhat-release")) text = "Red Hat Enterprise Linux release 9.3 (Plow)\n";
            else if (c.contains("read-only inventory")) {
                text = "MACHINE|" + machine + "\nINSTANCE|\nHOSTKEYS|1 1\nKERNEL|5.14.0-362.24.1.el9_3.x86_64\nBOOT|1766000000\n"
                        + "AGENT|6.2.0-1|active|0a1b2c3d-0000-0000-0000-000000000000|1766000000\n"
                        + rpm("openssl", "1:" + openssl) + rpm("openssl-libs", "1:" + openssl) + rpm("bash", "0:" + bash) + "END|ok\n";
            } else if (c.contains("read-only search")) {
                assertThat(c).contains("'/opt/legacy/log4j-core-2.14.1.jar'");
                text = "RUNNING|/opt/orders/orders.jar\nWSO2|/opt/wso2am-4.0.0|WSO2 API Manager v4.0.0\nWSO2UPD|/opt/wso2am-4.0.0|\"update-level\": 200\n"
                        + "NESTED|/opt/orders/orders.jar|spring-webmvc-" + spring + ".jar\n"
                        + (log4j == null ? "PATH|/opt/legacy/log4j-core-2.14.1.jar|absent\n"
                        : "FILE|/opt/legacy/log4j-core-" + log4j + ".jar\nPATH|/opt/legacy/log4j-core-2.14.1.jar|present\n") + "END|ok\n";
            } else if (c.contains("updateinfo")) {
                code = 1;
                text = "";
                err.write("Error: There are no enabled repositories\n".getBytes(StandardCharsets.UTF_8));
            } else if (c.contains("dnf --assumeno upgrade ")) {
                code = 1;
                text = repoHasFix ? "Dependencies resolved.\nUpgrading:\n openssl x86_64 1:3.0.7-25.el9_3 baseos 1 M\n openssl-libs x86_64 1:3.0.7-25.el9_3 baseos 1 M\n\nTransaction Summary\nOperation aborted.\n"
                        : "No match for argument: openssl-3.0.7-25.el9_3\nError: No packages marked for upgrade.\n";
            } else if (c.contains("dnf -y upgrade ")) {
                if (repoHasFix) openssl = "3.0.7-25.el9_3";
                text = repoHasFix ? "Upgraded: openssl openssl-libs\nComplete!\n" : "Nothing to do.\n";
            } else if (c.contains("needs-restarting") || c.equals("sudo -n true")) text = "";
            else { code = 127; text = ""; }
            out.write(text.getBytes(StandardCharsets.UTF_8));
            out.flush();
            err.flush();
            exit.onExit(code);
        }

        private static String rpm(String n, String evr) {
            return "RPM|" + n + "|" + evr + "|x86_64|1765000000\n";
        }
    }
}

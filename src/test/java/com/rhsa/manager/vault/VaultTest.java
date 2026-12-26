package com.rhsa.manager.vault;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Against a small server that answers like HashiCorp Vault. */
class VaultTest {
    @TempDir Path dir;
    HttpServer vault;
    final Map<String, String> answers = new HashMap<>();
    final List<String> asked = new ArrayList<>();

    @BeforeEach
    void start() throws IOException {
        vault = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        vault.createContext("/", x -> {
            String p = x.getRequestURI().getPath(), body = new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            asked.add(x.getRequestMethod() + " " + p + " ns=" + x.getRequestHeaders().getFirst("X-Vault-Namespace") + " auth=" + x.getRequestHeaders().getFirst("Authorization"));
            int code = 200;
            String a;
            if (p.equals("/v1/auth/approle/login")) {
                boolean ok = body.contains("role-1") && body.contains("secret-1");
                code = ok ? 200 : 400;
                a = ok ? "{\"auth\":{\"client_token\":\"t-1\",\"lease_duration\":3600}}" : "{\"errors\":[\"invalid role or secret ID\"]}";
            } else if (!"t-1".equals(x.getRequestHeaders().getFirst("X-Vault-Token"))) { code = 403; a = "{\"errors\":[\"permission denied\"]}"; }
            else { a = answers.get(p); if (a == null) { code = 404; a = "{\"errors\":[]}"; } else if (a.equals("403")) { code = 403; a = "{\"errors\":[\"permission denied\"]}"; } }
            byte[] b = a.getBytes(StandardCharsets.UTF_8);
            x.sendResponseHeaders(code, b.length);
            x.getResponseBody().write(b);
            x.close();
        });
        vault.start();
    }

    @AfterEach void stop() { vault.stop(0); }

    private VaultConfig cfg() {
        VaultConfig c = new VaultConfig();
        c.enabled = true;
        c.address = "http://127.0.0.1:" + vault.getAddress().getPort();
        c.roleId = "role-1";
        c.secretId = "secret-1";
        return c;
    }

    @Test
    void readsBothKvVersions() throws Exception {
        answers.put("/v1/sys/internal/ui/mounts/secret/rhsa/ssh", "{\"data\":{\"path\":\"secret/\",\"options\":{\"version\":\"2\"}}}");
        answers.put("/v1/secret/data/rhsa/ssh", "{\"data\":{\"data\":{\"private_key\":\"abc\"},\"metadata\":{}}}");
        answers.put("/v1/sys/internal/ui/mounts/kv/db", "{\"data\":{\"path\":\"kv/\",\"options\":{}}}");
        answers.put("/v1/kv/db", "{\"data\":{\"username\":\"u\",\"password\":\"p\"}}");
        VaultConfig c = cfg();
        c.namespace = "myVault/TEAM_DEV";
        c.gatewayToken = "gw";
        VaultClient v = new VaultClient(c);
        assertThat(v.read("secret/rhsa/ssh")).containsExactly(Map.entry("private_key", "abc"));
        assertThat(v.read("/kv/db/")).containsEntry("password", "p");
        assertThat(asked).allMatch(a -> a.endsWith("ns=myVault/TEAM_DEV auth=Bearer gw")).filteredOn(a -> a.contains("login")).hasSize(1);
    }

    @Test
    void saysWhatIsWrong() throws Exception {
        VaultClient v = new VaultClient(cfg());
        assertThatThrownBy(() -> v.read("secret/none")).hasMessageContaining("no secret at secret/none");
        answers.put("/v1/secret/data/locked", "403");
        assertThatThrownBy(() -> v.read("secret/locked")).hasMessageContaining("may not read").hasMessageContaining("secret/data/locked");
        assertThatThrownBy(() -> v.field(Map.of("key", "x"), "private_key", "secret/a")).hasMessageContaining("It has: key");
        assertThat(v.field(Map.of("password", " a b\n"), "password", "secret/a")).isEqualTo(" a b");
        VaultConfig bad = cfg();
        bad.secretId = "wrong";
        assertThatThrownBy(() -> new VaultClient(bad).login()).hasMessageContaining("invalid role or secret ID").hasMessageNotContaining("wrong");
        VaultConfig off = cfg();
        off.address = "http://127.0.0.1:1";
        assertThatThrownBy(() -> new VaultClient(off).login()).hasMessageContaining("cannot be reached");
    }

    @Test
    void keepsSecretsEncryptedOnDisk() throws Exception {
        VaultStore s = new VaultStore(dir, new MockEnvironment());
        s.save(cfg());
        String file = Files.readString(dir.resolve("vault.json"));
        assertThat(file).doesNotContain("secret-1").contains("role-1");
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(dir.resolve(".settings.key")))).isEqualTo("rw-------");
        assertThat(s.load().secretId).isEqualTo("secret-1");
        assertThat(new VaultStore(dir, new MockEnvironment().withProperty("RHSA_VAULT_SECRET_ID", "from-env")).load().secretId).isEqualTo("from-env");
    }

    @Test
    void acceptsTheWholeLoginAddress() {
        assertThat(VaultConfig.cleanAddress(" https://vault-test/v1/auth/approle/login ")).isEqualTo("https://vault-test");
        assertThat(VaultConfig.cleanAddress("https://vault.local:8200/")).isEqualTo("https://vault.local:8200");
    }

    @Test
    void refusesUnsafeSettings() {
        VaultConfig c = cfg();
        c.db = true;
        c.dbPath = "kv/db";
        c.dbHost = "db1/rhsa?socketFactory=x";
        assertThatThrownBy(c::validate).hasMessageContaining("not valid");
        c.dbHost = "db1.local";
        c.validate();
        assertThat(c.jdbcUrl()).isEqualTo("jdbc:postgresql://db1.local:5432/rhsa?sslmode=prefer&connectTimeout=10");
        c.dbPath = "kv/../sys";
        assertThatThrownBy(c::validate).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void repairsKeysThatLostTheirLineBreaks() {
        String pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"; // not a real key
        assertThat(VaultService.pem(pem)).isEqualTo(pem);
        assertThat(VaultService.pem(pem.replace("\n", "\\n"))).isEqualTo(pem);
        assertThat(VaultService.pem(pem.trim().replace("\n", " "))).isEqualTo(pem);
        assertThat(VaultService.pem(Base64.getEncoder().encodeToString(pem.getBytes()))).isEqualTo(pem);
    }
}

package com.rhsa.manager.vault;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.ssh.KeyLoader;
import com.rhsa.manager.ssh.SshKeyRef;
import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import javax.sql.DataSource;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/** Gives the SSH keys to the connector (from Vault or from files), and follows changes of the database password in Vault. */
@Service
public class VaultService {
    private static final Logger log = LoggerFactory.getLogger(VaultService.class);
    private static final Duration KEEP = Duration.ofMinutes(10);

    public record SshLogin(String user, SshKeyRef key1, SshKeyRef key2) {}
    public record Step(String name, boolean ok, String text) {}

    private final AppProperties props;
    private final Environment env;
    private final VaultStore store;
    private final DataSource dataSource;
    private volatile VaultConfig cfg;
    private VaultClient client;
    private SshLogin cached;
    private Instant cachedAt = Instant.MIN;
    private volatile String lastError;
    private volatile Instant lastOk;

    public VaultService(AppProperties props, Environment env, DataSource dataSource) {
        this.props = props;
        this.env = env;
        this.dataSource = dataSource;
        this.store = new VaultStore(Path.of(props.getDataDir()), env);
        this.cfg = store.load();
    }

    public VaultConfig config() { return cfg; }
    public String lastError() { return lastError; }
    public Instant lastOk() { return lastOk; }
    public String configuredDbUrl() { return env.getProperty("spring.datasource.url", ""); }

    // ------------------------------------------------------------------ SSH keys

    public synchronized SshLogin sshLogin() {
        AppProperties.Ssh s = props.getSsh();
        VaultConfig c = cfg;
        if (!c.enabled || !c.ssh) {
            return new SshLogin(s.getUser(), new SshKeyRef("KEY1", s.getKey1Path(), s.getKey1Passphrase()), new SshKeyRef("KEY2", s.getKey2Path(), s.getKey2Passphrase()));
        }
        if (cached != null && Instant.now().isBefore(cachedAt.plus(KEEP))) return cached;
        try {
            if (client == null) client = new VaultClient(c);
            cached = readKeys(client, c);
            cachedAt = Instant.now();
            lastOk = cachedAt;
            lastError = null;
        } catch (IOException e) {
            lastError = e.getMessage();
            log.warn("SSH keys from Vault: {}", e.getMessage());
            if (cached == null) return new SshLogin(s.getUser(), SshKeyRef.failed("KEY1", "Vault: " + e.getMessage()), SshKeyRef.failed("KEY2", "Vault: " + e.getMessage()));
            cachedAt = Instant.now().minus(KEEP).plusSeconds(60); // keep working with the keys we have, ask again in a minute
        }
        return cached;
    }

    /** Why no key can be had from Vault right now, or null. Asked before a run, so an outage does not mark every server as "no key works". */
    public String vaultProblem() {
        SshLogin l = sshLogin();
        return l.key1().error() != null && l.key2().error() != null ? l.key1().error() : null;
    }

    private SshLogin readKeys(VaultClient v, VaultConfig c) throws VaultClient.VaultException {
        Map<String, String> one = v.read(c.key1Path);
        SshKeyRef k1 = ref("KEY1", v, one, c.key1Path, c.key1Field, c.key1PassField);
        SshKeyRef k2 = new SshKeyRef("KEY2", null, null);
        if (!VaultConfig.blank(c.key2Path)) k2 = ref("KEY2", v, c.key2Path.trim().equals(c.key1Path.trim()) ? one : v.read(c.key2Path), c.key2Path, c.key2Field, c.key2PassField);
        String user = VaultConfig.blank(c.sshUserField) ? props.getSsh().getUser() : v.field(one, c.sshUserField, c.key1Path);
        return new SshLogin(user, k1, k2);
    }

    private static SshKeyRef ref(String name, VaultClient v, Map<String, String> secret, String path, String field, String passField) throws VaultClient.VaultException {
        String pass = VaultConfig.blank(passField) ? null : v.field(secret, passField, path);
        return new SshKeyRef(name, "Vault " + path, pass, pem(v.field(secret, field, path)), null);
    }

    /** Keys pasted into Vault often lose their line breaks or are stored as base64. */
    static String pem(String s) {
        String t = s.trim();
        if (!t.contains("\n") && t.contains("\\n")) t = t.replace("\\r", "").replace("\\n", "\n");
        if (!t.startsWith("-----BEGIN")) {
            try {
                String d = new String(Base64.getMimeDecoder().decode(t), StandardCharsets.UTF_8).trim();
                if (d.startsWith("-----BEGIN")) t = d;
            } catch (IllegalArgumentException ignored) { }
        }
        t = t.replace("\r", "").trim();
        java.util.regex.Matcher one = java.util.regex.Pattern.compile("^(-----BEGIN [A-Z ]+-----) +(.+?) +(-----END [A-Z ]+-----)$").matcher(t); // line breaks became spaces
        if (one.matches() && !one.group(2).contains(":")) t = one.group(1) + "\n" + one.group(2).replaceAll(" +", "\n") + "\n" + one.group(3);
        return t + "\n";
    }

    // ------------------------------------------------------------------ settings page

    /** Fills in the secrets the page left empty. They are only kept for the same Vault address, so they cannot be sent elsewhere. */
    public VaultConfig merge(VaultConfig in) {
        VaultConfig old = cfg;
        in.address = VaultConfig.cleanAddress(in.address);
        boolean same = in.address.equalsIgnoreCase(VaultConfig.cleanAddress(old.address));
        if (VaultConfig.blank(in.token)) in.token = same ? old.token : "";
        if (VaultConfig.blank(in.secretId)) in.secretId = same ? old.secretId : "";
        if (VaultConfig.blank(in.gatewayToken)) in.gatewayToken = same ? old.gatewayToken : "";
        if ("-".equals(in.gatewayToken)) in.gatewayToken = ""; // the page sends "-" to remove it
        return in;
    }

    public synchronized void save(VaultConfig in) throws IOException {
        VaultConfig c = merge(in);
        if (c.enabled) {
            c.validate();
            if (!c.hasLogin()) throw new IllegalArgumentException("Enter the Vault login. After a change of address it has to be entered again.");
            if (c.db && c.jdbcUrl() == null && configuredDbUrl().startsWith("jdbc:h2")) {
                throw new IllegalArgumentException("The built-in database has no login to fetch. Enter the PostgreSQL server that Vault's login is for.");
            }
        }
        store.save(c);
        cfg = store.load();
        client = null;
        cached = null;
        lastError = null;
    }

    public List<Step> test(VaultConfig in) {
        VaultConfig c = merge(in);
        List<Step> out = new ArrayList<>();
        VaultClient v;
        try {
            c.validate();
            v = new VaultClient(c);
            v.login();
            out.add(new Step("Vault login", true, "Logged in to " + c.address + (c.address.startsWith("http://") ? ". Warning: http is not encrypted, use https." : "")));
        } catch (IOException | IllegalArgumentException e) {
            out.add(new Step("Vault login", false, e.getMessage()));
            return out;
        }
        if (c.ssh) {
            try {
                SshLogin l = readKeys(v, c);
                for (SshKeyRef k : List.of(l.key1(), l.key2())) {
                    if (!k.configured()) { out.add(new Step("SSH key 2", true, "Not set: only one key will be tried")); continue; }
                    String name = "SSH key " + k.name().substring(3);
                    try { out.add(new Step(name, true, KeyLoader.describe(k) + ", for user " + l.user())); }
                    catch (Exception e) { out.add(new Step(name, false, "The secret was found, but it is not a usable private key: " + e.getMessage())); }
                }
            } catch (IOException e) {
                out.add(new Step("SSH keys", false, e.getMessage()));
            }
        }
        if (c.db) {
            try {
                Map<String, String> s = v.read(c.dbPath);
                String user = v.field(s, c.dbUserField, c.dbPath), pw = v.field(s, c.dbPasswordField, c.dbPath);
                String url = c.jdbcUrl() == null ? configuredDbUrl() : c.jdbcUrl();
                if (url.startsWith("jdbc:h2")) throw new IllegalArgumentException("The built-in database has no login to fetch. Enter the PostgreSQL server.");
                try (Connection x = DriverManager.getConnection(url, user, pw)) {
                    out.add(new Step("Database", true, "Logged in as " + user + " to " + x.getMetaData().getDatabaseProductName() + " " + x.getMetaData().getDatabaseProductVersion()));
                }
            } catch (Exception e) {
                out.add(new Step("Database", false, e.getMessage()));
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ database password changes

    /** When the password is changed in Vault, new connections use the new one without a restart. */
    @Scheduled(fixedDelay = 600_000, initialDelay = 600_000)
    public void refreshDatabaseLogin() {
        VaultConfig c = cfg;
        if (!c.enabled || !c.db || env.getProperty("spring.datasource.username") == null || !(dataSource instanceof HikariDataSource h)) return;
        if (c.jdbcUrl() != null && !c.jdbcUrl().equals(h.getJdbcUrl())) return; // saved, but this process still uses the old database until its restart
        try {
            VaultClient v = new VaultClient(c);
            Map<String, String> s = v.read(c.dbPath);
            String user = v.field(s, c.dbUserField, c.dbPath), pw = v.field(s, c.dbPasswordField, c.dbPath);
            if (user.equals(h.getUsername()) && pw.equals(h.getPassword())) return;
            h.getHikariConfigMXBean().setUsername(user);
            h.getHikariConfigMXBean().setPassword(pw);
            h.getHikariPoolMXBean().softEvictConnections();
            log.info("Database login changed in Vault; new connections use it");
        } catch (IOException e) {
            lastError = e.getMessage();
            log.warn("Database login from Vault: {}", e.getMessage());
        }
    }

    /** True while the running app still uses other database settings than the saved ones. */
    public boolean restartNeeded() {
        VaultConfig c = cfg;
        boolean want = c.enabled && c.db, have = env.getProperty("spring.datasource.url") != null
                && ((org.springframework.core.env.ConfigurableEnvironment) env).getPropertySources().contains("vault-database");
        return want != have || (want && c.jdbcUrl() != null && !c.jdbcUrl().equals(configuredDbUrl()));
    }
}

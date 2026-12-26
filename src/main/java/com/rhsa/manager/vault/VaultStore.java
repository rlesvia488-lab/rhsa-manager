package com.rhsa.manager.vault;

import com.rhsa.manager.config.SecretBox;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.core.env.PropertyResolver;

import java.io.IOException;
import java.nio.file.*;
import java.security.GeneralSecurityException;

/**
 * Keeps the Vault settings in data/vault.json. It is a file, not a database row, because the database login itself can come
 * from Vault. The secrets are encrypted with a key that only this app's user can read (data/.settings.key), so a
 * copy or backup of vault.json alone gives nothing away. RHSA_VAULT_ADDR, _NAMESPACE, _ROLE_ID, _SECRET_ID, _TOKEN and _GATEWAY_TOKEN win over the file.
 */
public class VaultStore {
    private static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    private final Path file;
    private final SecretBox box;
    private final PropertyResolver env;

    public VaultStore(Path dataDir, PropertyResolver env) {
        this.file = dataDir.resolve("vault.json");
        this.box = new SecretBox(dataDir);
        this.env = env;
    }

    public VaultConfig load() {
        VaultConfig c = new VaultConfig();
        if (Files.exists(file)) {
            try {
                c = JSON.readValue(file.toFile(), VaultConfig.class);
                c.token = box.decrypt(c.token);
                c.secretId = box.decrypt(c.secretId);
                c.gatewayToken = box.decrypt(c.gatewayToken);
            } catch (IOException | GeneralSecurityException e) {
                throw new IllegalStateException("The Vault settings in " + file + " cannot be read: " + e.getMessage(), e);
            }
        }
        String addr = env.getProperty("RHSA_VAULT_ADDR", ""), token = env.getProperty("RHSA_VAULT_TOKEN", "");
        String gateway = env.getProperty("RHSA_VAULT_GATEWAY_TOKEN", ""), ns = env.getProperty("RHSA_VAULT_NAMESPACE", "");
        String role = env.getProperty("RHSA_VAULT_ROLE_ID", ""), secret = env.getProperty("RHSA_VAULT_SECRET_ID", "");
        if (!addr.isBlank()) c.address = addr;
        if (!token.isBlank()) { c.token = token; c.auth = "TOKEN"; }
        if (!role.isBlank()) { c.roleId = role; c.auth = "APPROLE"; }
        if (!secret.isBlank()) c.secretId = secret;
        if (!gateway.isBlank()) c.gatewayToken = gateway;
        if (!ns.isBlank()) c.namespace = ns;
        return c;
    }

    public void save(VaultConfig c) throws IOException {
        try {
            VaultConfig x = JSON.readValue(JSON.writeValueAsBytes(c), VaultConfig.class);
            x.token = box.encrypt(c.token);
            x.secretId = box.encrypt(c.secretId);
            x.gatewayToken = box.encrypt(c.gatewayToken);
            Path tmp = file.resolveSibling("vault.json.tmp");
            SecretBox.write(tmp, JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(x));
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
    }
}

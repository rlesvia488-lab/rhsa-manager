package com.rhsa.manager.vault;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.core.env.PropertyResolver;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Keeps the Vault settings in data/vault.json. It is a file, not a database row, because the database login itself can come
 * from Vault. The secrets are encrypted with a key that only this app's user can read (data/.settings.key), so a
 * copy or backup of vault.json alone gives nothing away. RHSA_VAULT_ADDR, _NAMESPACE, _ROLE_ID, _SECRET_ID, _TOKEN and _GATEWAY_TOKEN win over the file.
 */
public class VaultStore {
    private static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    private final Path file, keyFile;
    private final PropertyResolver env;

    public VaultStore(Path dataDir, PropertyResolver env) {
        this.file = dataDir.resolve("vault.json");
        this.keyFile = dataDir.resolve(".settings.key");
        this.env = env;
    }

    public VaultConfig load() {
        VaultConfig c = new VaultConfig();
        if (Files.exists(file)) {
            try {
                c = JSON.readValue(file.toFile(), VaultConfig.class);
                c.token = decrypt(c.token);
                c.secretId = decrypt(c.secretId);
                c.gatewayToken = decrypt(c.gatewayToken);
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
            x.token = encrypt(c.token);
            x.secretId = encrypt(c.secretId);
            x.gatewayToken = encrypt(c.gatewayToken);
            Path tmp = file.resolveSibling("vault.json.tmp");
            write(tmp, JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(x));
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    private byte[] key() throws IOException {
        if (!Files.exists(keyFile)) {
            byte[] k = new byte[32];
            new SecureRandom().nextBytes(k);
            write(keyFile, Base64.getEncoder().encode(k));
        }
        return Base64.getDecoder().decode(Files.readString(keyFile).trim());
    }

    private static void write(Path p, byte[] content) throws IOException {
        Files.deleteIfExists(p);
        if (p.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.createFile(p, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.write(p, content);
        } else Files.write(p, content, StandardOpenOption.CREATE_NEW);
    }

    private String encrypt(String s) throws GeneralSecurityException, IOException {
        if (VaultConfig.blank(s)) return "";
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key(), "AES"), new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(s.getBytes(StandardCharsets.UTF_8));
        return "v1:" + Base64.getEncoder().encodeToString(iv) + ":" + Base64.getEncoder().encodeToString(ct);
    }

    private String decrypt(String s) throws GeneralSecurityException, IOException {
        if (VaultConfig.blank(s)) return "";
        String[] p = s.split(":");
        if (p.length != 3 || !p[0].equals("v1")) throw new GeneralSecurityException("unknown format");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key(), "AES"), new GCMParameterSpec(128, Base64.getDecoder().decode(p[1])));
        return new String(c.doFinal(Base64.getDecoder().decode(p[2])), StandardCharsets.UTF_8);
    }
}

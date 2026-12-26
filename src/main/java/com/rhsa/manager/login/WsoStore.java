package com.rhsa.manager.login;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rhsa.manager.config.SecretBox;
import org.springframework.core.env.PropertyResolver;

import java.io.IOException;
import java.nio.file.*;
import java.security.GeneralSecurityException;
import java.util.List;

/** Keeps the WSO2 settings in data/login.json, the client secret encrypted. RHSA_WSO_ADDR, _CLIENT_ID, _CLIENT_SECRET and _ADMINS win over the file. */
class WsoStore {
    private static final ObjectMapper JSON = new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
    private final Path file;
    private final SecretBox box;
    private final PropertyResolver env;

    WsoStore(Path dataDir, PropertyResolver env) {
        this.file = dataDir.resolve("login.json");
        this.box = new SecretBox(dataDir);
        this.env = env;
    }

    WsoConfig load() {
        WsoConfig c = new WsoConfig();
        if (Files.exists(file)) {
            try {
                c = JSON.readValue(file.toFile(), WsoConfig.class);
                c.clientSecret = box.decrypt(c.clientSecret);
            } catch (IOException | GeneralSecurityException e) {
                throw new IllegalStateException("The login settings in " + file + " cannot be read: " + e.getMessage(), e);
            }
        }
        String addr = env.getProperty("RHSA_WSO_ADDR", ""), id = env.getProperty("RHSA_WSO_CLIENT_ID", ""), secret = env.getProperty("RHSA_WSO_CLIENT_SECRET", "");
        String admins = env.getProperty("RHSA_WSO_ADMINS", "");
        if (!addr.isBlank()) { c.address = addr; c.enabled = true; }
        if (!id.isBlank()) c.clientId = id;
        if (!secret.isBlank()) c.clientSecret = secret;
        if (!admins.isBlank()) c.admins = List.of(admins.split(","));
        c.tidy();
        return c;
    }

    /** What the env file decides, so the page can say that typing there changes nothing */
    List<String> locked() {
        return java.util.stream.Stream.of("RHSA_WSO_ADDR", "RHSA_WSO_CLIENT_ID", "RHSA_WSO_CLIENT_SECRET", "RHSA_WSO_ADMINS").filter(k -> !env.getProperty(k, "").isBlank()).toList();
    }

    void save(WsoConfig c) throws IOException {
        try {
            WsoConfig x = copy(c);
            x.clientSecret = box.encrypt(c.clientSecret);
            Path tmp = file.resolveSibling("login.json.tmp");
            SecretBox.write(tmp, JSON.writerWithDefaultPrettyPrinter().writeValueAsBytes(x));
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
        } catch (GeneralSecurityException e) {
            throw new IOException(e);
        }
    }

    static WsoConfig copy(WsoConfig c) { return JSON.convertValue(c, WsoConfig.class); }
}

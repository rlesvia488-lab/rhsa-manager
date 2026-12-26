package com.rhsa.manager.vault;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.env.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.MapPropertySource;

import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/** Runs before the database opens: fetches its login from Vault when that is switched on. The app does not start without it. */
public class VaultDatabaseLogin implements EnvironmentPostProcessor, Ordered {
    @Override public int getOrder() { return Ordered.LOWEST_PRECEDENCE; } // after application.yml was read

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment env, SpringApplication app) {
        String dir = env.getProperty("rhsa.data-dir");
        if (dir == null || env.getProperty("rhsa.vault.enabled", Boolean.class, true) == Boolean.FALSE) return;
        VaultConfig c = new VaultStore(Path.of(dir), env).load();
        if (!c.enabled || !c.db) return;
        int tries = env.getProperty("rhsa.vault.startup-tries", Integer.class, 10);
        for (int i = 1; ; i++) {
            try {
                VaultClient v = new VaultClient(c);
                Map<String, String> s = v.read(c.dbPath);
                Map<String, Object> p = new HashMap<>();
                p.put("spring.datasource.username", v.field(s, c.dbUserField, c.dbPath));
                p.put("spring.datasource.password", v.field(s, c.dbPasswordField, c.dbPath));
                if (c.jdbcUrl() != null) p.put("spring.datasource.url", c.jdbcUrl());
                env.getPropertySources().addFirst(new MapPropertySource("vault-database", p));
                System.out.println("Database login read from Vault (" + c.dbPath + ")");
                return;
            } catch (VaultClient.VaultException e) {
                if (i >= tries) throw new IllegalStateException("The database login comes from Vault, and that failed: " + e.getMessage());
                System.err.println("Vault: " + e.getMessage() + ". Trying again in 6 seconds (" + i + " of " + tries + ")");
                try { Thread.sleep(6000); } catch (InterruptedException x) { Thread.currentThread().interrupt(); return; }
            }
        }
    }
}

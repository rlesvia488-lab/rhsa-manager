package com.rhsa.manager.ssh;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.AccessStatus;
import com.rhsa.manager.domain.Host;
import com.rhsa.manager.domain.SshAttempt;
import com.rhsa.manager.domain.SshOutcome;
import com.rhsa.manager.live.LiveTracker;
import com.rhsa.manager.repo.SshAttemptRepository;
import com.rhsa.manager.vault.VaultService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;

/**
 * Key fallback:
 *   try the key that worked last time (KEY1 by default)
 *     SUCCESS             -> done
 *     AUTH_FAILED / KEY_ERROR -> try the other key
 *     UNREACHABLE         -> retry a few times; still down -> UNREACHABLE (the other key would not help)
 *     HOST_KEY_REJECTED   -> stop: HOST_KEY_MISMATCH (possible re-install or man-in-the-middle)
 *   both keys rejected    -> NO_KEY_ACCESS
 * Every attempt is stored so the manual team can see exactly what happened.
 */
@Service
public class SshAccessService {
    private static final Logger log = LoggerFactory.getLogger(SshAccessService.class);

    public static final String KEY1 = "KEY1";
    public static final String KEY2 = "KEY2";

    private final SshConnector connector;
    private final SshAttemptRepository attempts;
    private final AppProperties.Ssh cfg;
    private final VaultService keys;
    private final LiveTracker live;

    public SshAccessService(SshConnector connector, SshAttemptRepository attempts, AppProperties props, VaultService keys, LiveTracker live) {
        this.keys = keys;
        this.live = live;
        this.connector = connector;
        this.attempts = attempts;
        this.cfg = props.getSsh();
    }

    public AccessResult open(Host host) {
        VaultService.SshLogin login = keys.sshLogin();
        SshKeyRef k1 = login.key1(), k2 = login.key2();
        List<SshKeyRef> order = KEY2.equals(host.workingKey) ? List.of(k2, k1) : List.of(k1, k2);

        List<String> failures = new ArrayList<>();
        for (SshKeyRef key : order) {
            if (!key.configured() && key.error() == null) {
                record(host, key.name(), SshOutcome.KEY_ERROR, "key path not configured");
                failures.add(key.name() + ": not configured");
                continue;
            }
            live.step(host.id, "Connecting with " + (key.name().equals(KEY1) ? "key 1" : "key 2"));
            ConnectAttempt a = connectWithRetry(host, key, login.user());
            switch (a.outcome()) {
                case SUCCESS -> {
                    return new AccessResult(AccessStatus.OK, key.name(), a.session(), "connected with " + key.name());
                }
                case UNREACHABLE -> {
                    return new AccessResult(AccessStatus.UNREACHABLE, null, null, a.message());
                }
                case HOST_KEY_REJECTED -> {
                    return new AccessResult(AccessStatus.HOST_KEY_MISMATCH, null, null, a.message());
                }
                case AUTH_FAILED, KEY_ERROR -> failures.add(key.name() + ": " + a.message());
            }
        }
        return new AccessResult(AccessStatus.NO_KEY_ACCESS, null, null,
                "No key was accepted. " + String.join(" | ", failures));
    }

    private ConnectAttempt connectWithRetry(Host host, SshKeyRef key, String user) {
        int tries = 1 + Math.max(0, cfg.getUnreachableRetries());
        ConnectAttempt a = null;
        for (int i = 1; i <= tries; i++) {
            a = safeConnect(host, key, user);
            record(host, key.name(), a.outcome(), a.message());
            if (a.outcome() != SshOutcome.UNREACHABLE) return a;
            if (i < tries) sleep(cfg.getUnreachableRetryDelaySeconds() * 1000L);
        }
        return a;
    }

    private ConnectAttempt safeConnect(Host host, SshKeyRef key, String user) {
        try {
            return connector.connect(host.ip, cfg.getPort(), user, key);
        } catch (RuntimeException e) {
            log.warn("Unexpected SSH error on {} with {}", host.ip, key.name(), e);
            return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "unexpected error: " + e);
        }
    }

    private void record(Host host, String keyName, SshOutcome outcome, String msg) {
        SshAttempt a = new SshAttempt();
        a.host = host;
        a.keyName = keyName;
        a.outcome = outcome;
        a.message = msg == null ? null : msg.substring(0, Math.min(1000, msg.length()));
        attempts.save(a);
    }

    private static void sleep(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}

package com.rhsa.manager.ssh;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.AccessStatus;
import com.rhsa.manager.domain.Host;
import com.rhsa.manager.domain.SshAttempt;
import com.rhsa.manager.domain.SshOutcome;
import com.rhsa.manager.repo.SshAttemptRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SshAccessServiceTest {

    private final List<String> calls = new ArrayList<>();
    private final List<SshAttempt> saved = new ArrayList<>();
    private Map<String, SshOutcome> behaviour;
    private SshAccessService service;
    private Host host;

    @BeforeEach
    void setUp() {
        AppProperties props = new AppProperties();
        props.getSsh().setKey1Path("/keys/key1");
        props.getSsh().setKey2Path("/keys/key2");
        props.getSsh().setUnreachableRetries(2);
        props.getSsh().setUnreachableRetryDelaySeconds(0);

        SshConnector fake = (ip, port, user, key) -> {
            calls.add(key.name());
            SshOutcome o = behaviour.get(key.name());
            if (o == SshOutcome.SUCCESS) return new ConnectAttempt(o, "ok", new NoopSession());
            return ConnectAttempt.fail(o, "simulated " + o);
        };
        SshAttemptRepository repo = mock(SshAttemptRepository.class);
        when(repo.save(any())).thenAnswer(inv -> { saved.add(inv.getArgument(0)); return inv.getArgument(0); });
        com.rhsa.manager.vault.VaultService keys = mock(com.rhsa.manager.vault.VaultService.class);
        when(keys.sshLogin()).thenReturn(new com.rhsa.manager.vault.VaultService.SshLogin("rhsa", new SshKeyRef("KEY1", "/keys/key1", null), new SshKeyRef("KEY2", "/keys/key2", null)));
        service = new SshAccessService(fake, repo, props, keys, new com.rhsa.manager.live.LiveTracker());
        host = new Host();
        host.id = 1L;
        host.ip = "10.0.0.1";
    }

    @Test
    void key1RejectedThenKey2Works() {
        behaviour = Map.of("KEY1", SshOutcome.AUTH_FAILED, "KEY2", SshOutcome.SUCCESS);
        AccessResult r = service.open(host);
        assertThat(r.status()).isEqualTo(AccessStatus.OK);
        assertThat(r.keyName()).isEqualTo("KEY2");
        assertThat(calls).containsExactly("KEY1", "KEY2");
        assertThat(saved).extracting(a -> a.outcome).containsExactly(SshOutcome.AUTH_FAILED, SshOutcome.SUCCESS);
    }

    @Test
    void bothKeysRejectedMeansNoAccess() {
        behaviour = Map.of("KEY1", SshOutcome.AUTH_FAILED, "KEY2", SshOutcome.AUTH_FAILED);
        AccessResult r = service.open(host);
        assertThat(r.status()).isEqualTo(AccessStatus.NO_KEY_ACCESS);
        assertThat(r.session()).isNull();
        assertThat(r.message()).contains("KEY1").contains("KEY2");
    }

    @Test
    void unreachableIsRetriedButOtherKeyIsNotTried() {
        behaviour = Map.of("KEY1", SshOutcome.UNREACHABLE, "KEY2", SshOutcome.SUCCESS);
        AccessResult r = service.open(host);
        assertThat(r.status()).isEqualTo(AccessStatus.UNREACHABLE);
        assertThat(calls).containsExactly("KEY1", "KEY1", "KEY1"); // 1 try + 2 retries, never KEY2
    }

    @Test
    void lastWorkingKeyIsTriedFirst() {
        host.workingKey = "KEY2";
        behaviour = Map.of("KEY1", SshOutcome.SUCCESS, "KEY2", SshOutcome.SUCCESS);
        assertThat(service.open(host).keyName()).isEqualTo("KEY2");
        assertThat(calls).containsExactly("KEY2");
    }

    @Test
    void unreadableKeyFallsThroughToOtherKey() {
        behaviour = Map.of("KEY1", SshOutcome.KEY_ERROR, "KEY2", SshOutcome.SUCCESS);
        assertThat(service.open(host).keyName()).isEqualTo("KEY2");
    }

    @Test
    void changedHostKeyStopsImmediately() {
        behaviour = Map.of("KEY1", SshOutcome.HOST_KEY_REJECTED, "KEY2", SshOutcome.SUCCESS);
        assertThat(service.open(host).status()).isEqualTo(AccessStatus.HOST_KEY_MISMATCH);
        assertThat(calls).containsExactly("KEY1");
    }

    static class NoopSession implements RemoteSession {
        public CommandResult exec(String command, Duration timeout) { return new CommandResult(0, "", "", false); }
        public void close() { }
    }
}

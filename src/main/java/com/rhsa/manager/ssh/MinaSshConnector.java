package com.rhsa.manager.ssh;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.audit.AuditService;
import com.rhsa.manager.domain.SshOutcome;
import com.rhsa.manager.patch.MaintenanceWindow;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.auth.pubkey.UserAuthPublicKeyFactory;
import org.apache.sshd.client.channel.ChannelExec;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.config.hosts.HostConfigEntryResolver;
import org.apache.sshd.client.future.AuthFuture;
import org.apache.sshd.client.future.ConnectFuture;
import org.apache.sshd.client.keyverifier.AcceptAllServerKeyVerifier;
import org.apache.sshd.client.keyverifier.KnownHostsServerKeyVerifier;
import org.apache.sshd.client.keyverifier.RejectAllServerKeyVerifier;
import org.apache.sshd.client.keyverifier.ServerKeyVerifier;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.AttributeRepository;
import org.apache.sshd.common.SshException;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.keyprovider.KeyIdentityProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** SSH with Apache MINA SSHD: public-key auth only, one key per connection. */
@Component
public class MinaSshConnector implements SshConnector {
    private static final Logger log = LoggerFactory.getLogger(MinaSshConnector.class);
    private static final AttributeRepository.AttributeKey<Boolean> HOST_KEY_REJECTED = new AttributeRepository.AttributeKey<>();
    private static final int MAX_OUTPUT_BYTES = 8 * 1024 * 1024;

    private final AppProperties.Ssh cfg;
    private final AuditService audit;
    private final List<MaintenanceWindow> rebuildWindows;
    private final Map<String, Boolean> approvedOnce = new ConcurrentHashMap<>();
    private SshClient client;
    private final Map<String, CachedKey> keyCache = new ConcurrentHashMap<>();

    private record CachedKey(long modified, List<KeyPair> keys) {}

    public MinaSshConnector(AppProperties props, AuditService audit) {
        this.cfg = props.getSsh();
        this.audit = audit;
        this.rebuildWindows = cfg.getRebuildWindows().stream().map(MaintenanceWindow::parse).toList();
    }

    @PostConstruct
    public void start() throws IOException {
        client = SshClient.setUpDefaultClient();
        client.setUserAuthFactories(List.of(UserAuthPublicKeyFactory.INSTANCE)); // no passwords
        client.setKeyIdentityProvider(KeyIdentityProvider.EMPTY_KEYS_PROVIDER);   // never ~/.ssh keys
        client.setHostConfigEntryResolver(HostConfigEntryResolver.EMPTY);         // never ~/.ssh/config
        client.setServerKeyVerifier(flagging(hostKeyVerifier()));
        client.start();
        log.info("SSH client started (user={}, port={}, host-key-mode={})", cfg.getUser(), cfg.getPort(), cfg.getHostKeyMode());
    }

    @PreDestroy
    public void stop() throws IOException {
        if (client != null) client.stop();
    }

    private ServerKeyVerifier hostKeyVerifier() throws IOException {
        if (cfg.getHostKeyMode() == AppProperties.HostKeyMode.OFF) {
            log.warn("SSH host key checking is OFF");
            return AcceptAllServerKeyVerifier.INSTANCE;
        }
        Path kh = Path.of(cfg.getKnownHostsFile());
        if (kh.getParent() != null) Files.createDirectories(kh.getParent());
        if (!Files.exists(kh)) Files.createFile(kh);
        ServerKeyVerifier unknown = cfg.getHostKeyMode() == AppProperties.HostKeyMode.ACCEPT_NEW
                ? AcceptAllServerKeyVerifier.INSTANCE   // first contact: trust and store in known_hosts
                : RejectAllServerKeyVerifier.INSTANCE;
        KnownHostsServerKeyVerifier v = new KnownHostsServerKeyVerifier(unknown, kh);
        // A changed key is rejected, except inside a configured rebuild window or after a person approved it once.
        v.setModifiedServerKeyAcceptor((session, remote, entry, expected, actual) -> {
            String ip = remote instanceof java.net.InetSocketAddress a && a.getAddress() != null ? a.getAddress().getHostAddress() : String.valueOf(remote);
            boolean approved = approvedOnce.remove(ip) != null;
            LocalDateTime now = LocalDateTime.now();
            boolean window = rebuildWindows.stream().anyMatch(w -> w.contains(now));
            if (!approved && !window) return false;
            audit.record("HOST_KEY_REPLACED", ip, (approved ? "approved by a user" : "inside a rebuild window") + ": "
                    + KeyUtils.getFingerPrint(expected) + " -> " + KeyUtils.getFingerPrint(actual));
            return true;
        });
        return v;
    }

    /** The next time this server shows a different host key, accept and store it. */
    public void approveNewHostKey(String ip) { approvedOnce.put(ip, Boolean.TRUE); }

    private static ServerKeyVerifier flagging(ServerKeyVerifier delegate) {
        return (session, remote, key) -> {
            boolean ok = delegate.verifyServerKey(session, remote, key);
            if (!ok) session.setAttribute(HOST_KEY_REJECTED, Boolean.TRUE);
            return ok;
        };
    }

    @Override
    public ConnectAttempt connect(String host, int port, String user, SshKeyRef key) {
        List<KeyPair> keys;
        try {
            keys = loadKey(key);
        } catch (Exception e) {
            return ConnectAttempt.fail(SshOutcome.KEY_ERROR, key.error() != null ? key.error() : "cannot read key " + key.path() + ": " + e.getMessage());
        }

        ConnectFuture cf;
        try {
            cf = client.connect(user, host, port);
            if (!cf.await(Duration.ofSeconds(cfg.getConnectTimeoutSeconds()))) {
                cf.cancel();
                return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "connect timed out after " + cfg.getConnectTimeoutSeconds() + "s");
            }
        } catch (IOException e) {
            return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "connect failed: " + e.getMessage());
        }
        if (!cf.isConnected()) {
            Throwable t = cf.getException();
            return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "connect failed: " + (t == null ? "unknown" : rootMessage(t)));
        }

        ClientSession s = cf.getSession();
        try {
            keys.forEach(s::addPublicKeyIdentity);
            AuthFuture af = s.auth();
            boolean done = af.await(Duration.ofSeconds(cfg.getAuthTimeoutSeconds()));
            if (done && af.isSuccess()) {
                return new ConnectAttempt(SshOutcome.SUCCESS, "authenticated", new MinaSession(s));
            }
            if (Boolean.TRUE.equals(s.getAttribute(HOST_KEY_REJECTED))) {
                closeQuietly(s);
                return ConnectAttempt.fail(SshOutcome.HOST_KEY_REJECTED,
                        "server host key is unknown or has CHANGED (see " + cfg.getKnownHostsFile() + ")");
            }
            if (!done) {
                closeQuietly(s);
                return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "login timed out after " + cfg.getAuthTimeoutSeconds() + "s");
            }
            Throwable t = af.getException();
            closeQuietly(s);
            if (t == null || t instanceof SshException) {
                return ConnectAttempt.fail(SshOutcome.AUTH_FAILED, "key rejected" + (t == null ? "" : ": " + rootMessage(t)));
            }
            return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "connection lost during login: " + rootMessage(t));
        } catch (IOException | RuntimeException e) {
            closeQuietly(s);
            if (Boolean.TRUE.equals(s.getAttribute(HOST_KEY_REJECTED))) {
                return ConnectAttempt.fail(SshOutcome.HOST_KEY_REJECTED, "server host key is unknown or has CHANGED");
            }
            if (e instanceof SshException) return ConnectAttempt.fail(SshOutcome.AUTH_FAILED, "key rejected: " + rootMessage(e));
            return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "login failed: " + rootMessage(e));
        }
    }

    private List<KeyPair> loadKey(SshKeyRef key) throws Exception {
        if (key.error() != null) throw new IOException(key.error());
        // The cache notices a changed file (time) and a changed key in Vault (content)
        long mark = key.pem() != null ? key.pem().hashCode() : Files.isReadable(Path.of(key.path())) ? Files.getLastModifiedTime(Path.of(key.path())).toMillis() : -1;
        CachedKey c = keyCache.get(key.toString());
        if (c != null && c.modified() == mark) return c.keys();
        List<KeyPair> list = KeyLoader.load(key);
        keyCache.put(key.toString(), new CachedKey(mark, list));
        return list;
    }

    private static String rootMessage(Throwable t) {
        Throwable r = t;
        while (r.getCause() != null && r.getCause() != r) r = r.getCause();
        String m = r.getMessage();
        return r.getClass().getSimpleName() + (m == null ? "" : ": " + m);
    }

    private static void closeQuietly(ClientSession s) {
        try { s.close(true); } catch (Exception ignored) { }
    }

    /** One authenticated session; commands run on separate exec channels. */
    static final class MinaSession implements RemoteSession {
        private final ClientSession session;

        MinaSession(ClientSession session) { this.session = session; }

        @Override
        public CommandResult exec(String command, Duration timeout) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            ByteArrayOutputStream err = new ByteArrayOutputStream();
            try (ChannelExec ch = session.createExecChannel(command)) {
                ch.setOut(new Bounded(out));
                ch.setErr(new Bounded(err));
                ch.open().verify(Duration.ofSeconds(30));
                Set<ClientChannelEvent> ev = ch.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), timeout.toMillis());
                boolean timedOut = ev.contains(ClientChannelEvent.TIMEOUT);
                Integer code = ch.getExitStatus();
                return new CommandResult(code == null ? -1 : code,
                        out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8), timedOut);
            }
        }

        @Override
        public void close() { closeQuietly(session); }
    }

    /** Keeps at most MAX_OUTPUT_BYTES of command output. */
    private static final class Bounded extends OutputStream {
        private final ByteArrayOutputStream target;
        Bounded(ByteArrayOutputStream target) { this.target = target; }
        @Override public void write(int b) { if (target.size() < MAX_OUTPUT_BYTES) target.write(b); }
        @Override public void write(byte[] b, int off, int len) {
            int room = MAX_OUTPUT_BYTES - target.size();
            if (room > 0) target.write(b, off, Math.min(len, room));
        }
    }
}

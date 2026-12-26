package com.rhsa.manager.ssh;

/** Opens one SSH connection with exactly one key. Kept as an interface so the fallback logic can be tested. */
public interface SshConnector {
    ConnectAttempt connect(String host, int port, String user, SshKeyRef key);
}

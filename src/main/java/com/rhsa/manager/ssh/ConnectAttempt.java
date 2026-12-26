package com.rhsa.manager.ssh;

import com.rhsa.manager.domain.SshOutcome;

/** session is non-null only when outcome is SUCCESS. */
public record ConnectAttempt(SshOutcome outcome, String message, RemoteSession session) {
    public static ConnectAttempt fail(SshOutcome o, String msg) { return new ConnectAttempt(o, msg, null); }
}

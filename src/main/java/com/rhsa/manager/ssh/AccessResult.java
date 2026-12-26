package com.rhsa.manager.ssh;

import com.rhsa.manager.domain.AccessStatus;

/** Outcome of trying every key on one host. session is non-null only when status is OK. */
public record AccessResult(AccessStatus status, String keyName, RemoteSession session, String message) {}

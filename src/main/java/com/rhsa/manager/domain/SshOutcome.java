package com.rhsa.manager.domain;

/** Result of one connection attempt with one key. */
public enum SshOutcome { SUCCESS, AUTH_FAILED, UNREACHABLE, HOST_KEY_REJECTED, KEY_ERROR }

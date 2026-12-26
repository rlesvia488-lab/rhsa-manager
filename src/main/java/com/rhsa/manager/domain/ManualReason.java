package com.rhsa.manager.domain;

public enum ManualReason { NO_KEY_ACCESS, UNREACHABLE, NO_SUDO, HOST_KEY_MISMATCH, VERIFY_FAILED, PATCH_FAILED, ADVISORY_UNKNOWN, UNSUPPORTED_OS,
    /** No SSH key on this server, a person has to check it */
    NO_SSH }

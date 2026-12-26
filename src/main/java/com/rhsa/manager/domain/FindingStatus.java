package com.rhsa.manager.domain;

/** Lifecycle of one RHSA on one host. Verification on the server is the source of truth. */
public enum FindingStatus {
    OPEN,
    PATCHED_PENDING_REBOOT,
    PATCHED_VERIFIED,
    PATCH_FAILED,
    /** The server knows neither an available nor an installed update for this RHSA: package not installed
     *  (scanner false positive) or the repos / content view lack the advisory. Needs a person. */
    NEEDS_REVIEW,
    EXCEPTION,
    FALSE_POSITIVE;

    public boolean isClosed() { return this == PATCHED_VERIFIED || this == FALSE_POSITIVE; }
}

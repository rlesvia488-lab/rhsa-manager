package com.rhsa.manager.domain;

public enum ManualStatus {
    OPEN, IN_PROGRESS, DONE, AUTO_RESOLVED;
    public boolean isActive() { return this == OPEN || this == IN_PROGRESS; }
}

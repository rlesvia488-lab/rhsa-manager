package com.rhsa.manager.domain;

public enum AccessStatus { UNKNOWN, OK, NO_KEY_ACCESS, UNREACHABLE, NO_SUDO, HOST_KEY_MISMATCH,
    /** Never tried: this server has no SSH key and is checked by a person */
    MANUAL_ONLY }

package com.rhsa.manager.verify;

import java.util.Set;

/**
 * The answer for one finding, with the facts it is based on.
 * detail must hold only facts from the server (no timestamps), so an unchanged answer is recognised as unchanged.
 */
public record Decision(Verdict verdict, String method, String reason, String detail, Set<String> outdatedPackages) {
    public enum Verdict { VULNERABLE, FIXED, FIXED_PENDING_REBOOT, UNKNOWN }

    public static Decision of(Verdict v, String method, String reason, String detail) {
        return new Decision(v, method, reason, detail, Set.of());
    }
}

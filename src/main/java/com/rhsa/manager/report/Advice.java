package com.rhsa.manager.report;

import com.rhsa.manager.domain.*;

/** The next step for a finding, in plain words. Shown when nobody has written a plan of action yet. */
public final class Advice {
    private Advice() {}

    public static String nextStep(Finding f) {
        Host h = f.host;
        switch (f.status) {
            case PATCHED_VERIFIED -> {
                return "None: fixed and verified.";
            }
            case FALSE_POSITIVE -> { return "None: marked as false positive."; }
            case PATCHED_PENDING_REBOOT -> { return "Reboot the server, then it is checked again."; }
            case EXCEPTION -> { return "Accepted until the target date."; }
            default -> { }
        }
        if (h.accessStatus != null) {
            switch (h.accessStatus) {
                case NO_KEY_ACCESS -> { return "Add the public key of one of the two SSH keys to the service user on the server."; }
                case MANUAL_ONLY -> { return "Log in to the server, check and fix it, then close it in the manual checks."; }
                case UNREACHABLE -> { return "Server does not answer on SSH: check that it still exists and that the firewall allows this app."; }
                case NO_SUDO -> { return "Add the sudo rule for the service user on the server."; }
                case HOST_KEY_MISMATCH -> { return "Confirm the server was rebuilt, then accept its new host key."; }
                default -> { }
            }
        }
        if (f.status == FindingStatus.PATCH_FAILED) return "Patch failed: " + (f.statusNote == null ? "see evidence" : f.statusNote) + ". Sync the internal repository and patch again.";
        if (f.status == FindingStatus.NEEDS_REVIEW) return f.reason == null ? "Check by hand." : "Check: " + f.reason + ".";
        if (f.isRhsa()) {
            if ("NOT_OFFERED".equals(f.repoState)) return "The server's repository does not have the fix yet: sync it, then patch.";
            return f.timesReturned != null ? "Patch again: it was fixed before and came back." : "Patch in the next maintenance window.";
        }
        return switch (f.cat()) {
            case WSO2 -> "Apply the WSO2 update level that has the fix.";
            case SPRING, JAVA -> "Application team: raise the library version, rebuild and redeploy.";
            case APACHE, TOMCAT -> "Install the fixed version and redeploy.";
            default -> "Follow the Qualys solution text, then check again.";
        };
    }
}

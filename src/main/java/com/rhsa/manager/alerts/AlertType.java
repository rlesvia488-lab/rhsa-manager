package com.rhsa.manager.alerts;

/** Every reason why something "doesn't look right". level: HIGH = look at it now, WARN = look at it this week, INFO = usually solves itself. */
public enum AlertType {
    DETECTED_AFTER_FIX("HIGH", "Fixed, but Qualys saw it again afterwards",
            "The server showed the fix, and the Last Detected date in the new file is later than that."),
    NOT_REBOOTED("WARN", "Updated, but the old version still runs",
            "The update is installed and Qualys still sees the vulnerability, because the server was not rebooted since."),
    CAME_BACK("HIGH", "Was fixed and came back", "The server had the fix before and does not have it any more, for example after a rebuild."),
    QUALYS_REOPENED("WARN", "Qualys closed it and opened it again", "The file has a Last Fixed and a later Last Reopened date: it was gone once and returned."),
    GONE_NOT_FIXED("HIGH", "Gone from the file, but not fixed", "The new file no longer lists it, but the server still has the old version."),
    TOOLS_DISAGREE("WARN", "dnf and the installed packages disagree", "The installed versions look fixed, but dnf still offers the update."),
    NO_UPDATE_IN_REPO("WARN", "Vulnerable, but the repository has no update", "The old version is installed and dnf does not offer the fixed one. The internal repository probably needs a sync."),
    SERVER_MISSING("WARN", "Server missing from the new file", "The server still has open vulnerabilities, but the new file does not mention it at all."),
    OLD_DETECTION("WARN", "Qualys has not scanned this server lately", "It is in the new file, but its newest Last Detected date is old."),
    REPORTED_NO_DATE("WARN", "Fixed, but still in the new file", "The server shows the fix. The file has no Last Detected date, so it is not clear if Qualys looked before or after it."),
    WAITING_FOR_SCAN("INFO", "Fixed, waiting for the next Qualys scan", "The Last Detected date is from before the fix. It should be gone from the next file.");

    public final String level, title, explain;
    AlertType(String level, String title, String explain) { this.level = level; this.title = title; this.explain = explain; }
}

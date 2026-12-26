package com.rhsa.manager.ssh;

public record CommandResult(int exitCode, String stdout, String stderr, boolean timedOut) {
    public boolean ok() { return !timedOut && exitCode == 0; }

    /** Short text for evidence and error messages. */
    public String describe(String command, int max) {
        String s = "$ " + command + "\n[exit " + (timedOut ? "TIMEOUT" : exitCode) + "]\n" + stdout
                + (stderr == null || stderr.isBlank() ? "" : "\n[stderr]\n" + stderr);
        return s.length() <= max ? s : s.substring(0, max - 15) + "\n...[truncated]";
    }
}

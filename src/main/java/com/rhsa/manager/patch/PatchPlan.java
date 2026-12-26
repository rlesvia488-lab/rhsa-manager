package com.rhsa.manager.patch;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What dnf or yum says it would do, read from a dry run (--assumeno).
 * dangers: everything that is more than putting a newer security fix in place of an installed package.
 */
public record PatchPlan(State state, List<String> changes, List<String> dangers) {
    public enum State { READY, NOTHING, UNREADABLE }

    private static final Pattern SECTION = Pattern.compile("^([A-Z][A-Za-z ,()'-]*):\\s*$");
    private static final Pattern REPLACES = Pattern.compile("^\\s+replacing\\s+(\\S+)");
    private static final Pattern NOTHING = Pattern.compile("(?i)nothing to do|no packages marked for|no match for argument|no package \\S+ available|no packages needed|no security updates needed");

    public static PatchPlan parse(String output, Collection<String> neverTouch) {
        List<String> changes = new ArrayList<>(), dangers = new ArrayList<>();
        String section = null, name = null;
        boolean summary = false;
        for (String line : output.split("\\R")) {
            if (line.startsWith("Transaction Summary")) { summary = true; break; }
            Matcher m = SECTION.matcher(line);
            if (m.matches()) { section = m.group(1); name = null; continue; }
            if (section == null || line.isBlank()) continue;
            if (!Character.isWhitespace(line.charAt(0))) { section = null; continue; }
            m = REPLACES.matcher(line);
            if (m.find()) { dangers.add("would replace " + m.group(1)); continue; }
            String[] t = line.trim().split("\\s+");
            // A long name stands alone, and its version follows on the next line
            if (t.length == 1) { name = t[0]; continue; }
            String version = name != null ? t[1] : t.length > 2 ? t[2] : "";
            if (name == null) name = t[0];
            item(section, name, version, neverTouch, changes, dangers);
            name = null;
        }
        if (summary && !(changes.isEmpty() && dangers.isEmpty())) return new PatchPlan(State.READY, List.copyOf(changes), List.copyOf(dangers));
        return new PatchPlan(!summary && NOTHING.matcher(output).find() ? State.NOTHING : State.UNREADABLE, List.of(), List.of());
    }

    private static void item(String section, String name, String version, Collection<String> neverTouch, List<String> changes, List<String> dangers) {
        String what = name + " " + version;
        if (section.startsWith("Skipping")) return; // stays as it is; the check afterwards reports what is still open
        if (section.startsWith("Removing")) {
            // dnf keeps the newest kernels and drops the oldest one. It never removes the running kernel.
            if (section.equals("Removing") && name.startsWith("kernel")) changes.add("old kernel removed: " + what);
            else dangers.add("would remove " + what);
        } else if (section.startsWith("Downgrading")) dangers.add("would downgrade " + what);
        else if (section.contains("module") || section.contains("Groups") || section.contains("groups")) dangers.add("would change a module or group: " + what);
        else {
            for (String p : neverTouch) if (glob(p, name)) { dangers.add("would change " + what + ", which is protected (rhsa.patch.never-touch: " + p + ")"); return; }
            changes.add((section.startsWith("Installing") ? "new: " : "") + what);
        }
    }

    static boolean glob(String pattern, String name) {
        return Pattern.matches(Arrays.stream(pattern.trim().split("\\*", -1)).map(Pattern::quote).reduce((a, b) -> a + ".*" + b).orElse(""), name);
    }
}

package com.rhsa.manager.patch;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What runs on a server: its services and the TCP ports something listens on. Compared before and after patching. */
public record ServiceWatch(Set<String> running, Set<String> failed, Set<Integer> ports) {
    private static final Pattern UNIT = Pattern.compile("^\\W*(\\S+\\.service)\\s+\\S+\\s+(\\S+)\\s+(\\S+)");
    private static final Pattern LISTEN = Pattern.compile("^LISTEN\\s+\\S+\\s+\\S+\\s+\\S*:(\\d+)\\s");
    /** Services that come and go by themselves */
    private static final Pattern SHORT_LIVED = Pattern.compile("(user@|user-runtime-dir@|session-|systemd-|dnf|yum|packagekit|rhsm|insights|fprintd|polkit|setroubleshoot).*");

    /** Null when the server gave no answer. Without it nothing can be compared. */
    public static ServiceWatch parse(String services, String sockets) {
        Set<String> running = new TreeSet<>(), failed = new TreeSet<>();
        for (String l : services.split("\\R")) {
            Matcher m = UNIT.matcher(l);
            if (!m.find() || SHORT_LIVED.matcher(m.group(1)).matches()) continue;
            if (m.group(3).equals("running")) running.add(m.group(1));
            if (m.group(2).equals("failed")) failed.add(m.group(1));
        }
        Set<Integer> ports = new TreeSet<>();
        for (String l : sockets.split("\\R")) {
            Matcher m = LISTEN.matcher(l + " ");
            if (m.find() && Integer.parseInt(m.group(1)) < 32768) ports.add(Integer.valueOf(m.group(1))); // higher ones are given out at random
        }
        return running.isEmpty() && ports.isEmpty() ? null : new ServiceWatch(running, failed, ports);
    }

    /** What worked before and does not work any more. */
    public List<String> lostIn(ServiceWatch after) {
        List<String> lost = new ArrayList<>();
        for (String s : after.failed) if (!failed.contains(s)) lost.add("service " + s + " failed");
        for (String s : running) if (!after.running.contains(s) && !after.failed.contains(s)) lost.add("service " + s + " is no longer running");
        for (Integer p : ports) if (!after.ports.contains(p)) lost.add("nothing listens on port " + p + " any more");
        return lost;
    }
}

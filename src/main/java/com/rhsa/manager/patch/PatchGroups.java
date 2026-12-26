package com.rhsa.manager.patch;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.config.AppProperties.PatchGroup;
import com.rhsa.manager.domain.Host;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.util.*;
import java.util.regex.Pattern;

/** Assigns hosts to patch groups and answers "may this group patch right now?". */
@Component
public class PatchGroups {

    public static final String DEFAULT = "default";

    private final List<PatchGroup> groups;
    private final Map<String, List<MaintenanceWindow>> windows = new HashMap<>();
    private final Map<String, Pattern> patterns = new HashMap<>();

    public PatchGroups(AppProperties props) {
        this.groups = new ArrayList<>(props.getPatch().getGroups());
        if (groups.stream().noneMatch(g -> DEFAULT.equals(g.getName()))) {
            PatchGroup d = new PatchGroup();
            d.setName(DEFAULT);
            groups.add(d);
        }
        for (PatchGroup g : groups) {
            List<MaintenanceWindow> w = new ArrayList<>();
            for (String s : g.getWindows()) w.add(MaintenanceWindow.parse(s)); // fails fast on bad config
            windows.put(g.getName(), w);
            if (g.getHostnamePattern() != null && !g.getHostnamePattern().isBlank()) {
                patterns.put(g.getName(), Pattern.compile(g.getHostnamePattern(), Pattern.CASE_INSENSITIVE));
            }
        }
    }

    public String resolve(Host h) { return resolve(h.ip, h.hostname, h.trigram, h.env); }

    /** First group that matches the server; otherwise "default". trigram and env, when a group sets them, must both match. */
    public String resolve(String ip, String hostname, String trigram, String env) {
        for (PatchGroup g : groups) {
            if (DEFAULT.equals(g.getName())) continue;
            boolean byTri = has(g.getTrigram()), byEnv = has(g.getEnv());
            if (byTri || byEnv) {
                if ((!byTri || g.getTrigram().equalsIgnoreCase(trigram)) && (!byEnv || g.getEnv().equalsIgnoreCase(env))) return g.getName();
                continue;
            }
            if (g.getIpPrefix() != null && !g.getIpPrefix().isBlank() && ip != null && ip.startsWith(g.getIpPrefix())) {
                return g.getName();
            }
            Pattern p = patterns.get(g.getName());
            if (p != null && hostname != null && p.matcher(hostname).matches()) return g.getName();
        }
        return DEFAULT;
    }

    private static boolean has(String s) { return s != null && !s.isBlank(); }

    public Optional<PatchGroup> group(String name) {
        return groups.stream().filter(g -> g.getName().equals(name)).findFirst();
    }

    public PatchGroup groupOf(Host h) {
        return group(h.groupName).or(() -> group(DEFAULT)).orElseThrow();
    }

    public boolean inWindow(String groupName, LocalDateTime now) {
        return windows.getOrDefault(groupName, List.of()).stream().anyMatch(w -> w.contains(now));
    }

    /** Group allows automatic patching and the time is inside one of its windows. */
    public boolean mayAutoPatch(String groupName, LocalDateTime now) {
        return group(groupName).map(g -> g.isAutoPatch() && inWindow(groupName, now)).orElse(false);
    }

    public List<PatchGroup> all() { return Collections.unmodifiableList(groups); }

    public List<String> windowsOf(String groupName) {
        return windows.getOrDefault(groupName, List.of()).stream().map(MaintenanceWindow::text).toList();
    }
}

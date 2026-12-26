package com.rhsa.manager.scan;

import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.ssh.CommandResult;
import com.rhsa.manager.ssh.RemoteSession;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Runs the two read-only collection scripts on a server. They are sent over SSH each time, so nothing has to be
 * installed on the VMs and a weekly rebuild cannot remove anything the app depends on.
 */
@Component
public class Collector {
    /** The only characters accepted in a path that ends up in a remote script. */
    private static final Pattern SAFE_PATH = Pattern.compile("/[A-Za-z0-9._/+@-]{1,400}");
    private static final Pattern PATH_IN_TEXT = Pattern.compile("(?<![A-Za-z0-9:/])/(?:[A-Za-z0-9._+@-]+/)+[A-Za-z0-9._+@-]+");

    private final AppProperties.AppScan cfg;
    private final String inventoryScript;
    private final String appScript;
    private final Pattern keep;

    public Collector(AppProperties props) throws IOException {
        this.cfg = props.getAppScan();
        this.inventoryScript = load("/collect/inventory.sh");
        for (String r : cfg.getRoots()) if (!safe(r)) throw new IllegalStateException("rhsa.app-scan.roots: bad path " + r);
        this.appScript = load("/collect/apps.sh").replace("__ROOTS__", quote(cfg.getRoots()));
        this.keep = Pattern.compile(cfg.getLibraries());
    }

    /** Null when the server could not produce an RPM list. */
    public Inventory inventory(RemoteSession s) throws IOException {
        CommandResult r = s.exec(shell(inventoryScript, false), Duration.ofSeconds(180));
        return r.timedOut() ? null : Inventory.parse(r.stdout());
    }

    /** Null when the app scan is switched off or did not run at all. */
    public AppScan apps(RemoteSession s, Collection<String> reportedPaths) throws IOException {
        if (!cfg.isEnabled()) return null;
        String script = appScript.replace("__PATHS__", quote(reportedPaths.stream().filter(Collector::safe).limit(500).toList()));
        CommandResult r = s.exec(shell(script, cfg.isAsRoot()), Duration.ofSeconds(cfg.getTimeoutSeconds()));
        if (r.stdout().isBlank()) return null;
        return AppScan.parse(r.stdout(), keep);
    }

    /** File paths mentioned in Qualys result text. */
    public static Set<String> pathsIn(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text == null) return out;
        Matcher m = PATH_IN_TEXT.matcher(text);
        while (m.find() && out.size() < 50) {
            String p = m.group().replaceAll("[.]+$", "");
            if (safe(p)) out.add(p);
        }
        return out;
    }

    static boolean safe(String p) { return SAFE_PATH.matcher(p).matches() && !p.contains("/../") && !p.endsWith("/.."); }

    private static String quote(Collection<String> paths) {
        return paths.isEmpty() ? "''" : paths.stream().map(p -> "'" + p + "'").collect(Collectors.joining(" "));
    }

    private static String shell(String script, boolean root) {
        String b64 = Base64.getEncoder().encodeToString(script.getBytes(StandardCharsets.UTF_8));
        return "echo " + b64 + " | base64 -d | " + (root ? "sudo -n /bin/sh" : "/bin/sh");
    }

    private static String load(String name) throws IOException {
        try (InputStream in = Collector.class.getResourceAsStream(name)) {
            if (in == null) throw new IOException("missing resource " + name);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}

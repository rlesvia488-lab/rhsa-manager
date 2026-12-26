package com.rhsa.manager.demo;

import com.rhsa.manager.rpm.Evr;
import com.rhsa.manager.ssh.CommandResult;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A made-up RHEL server that answers the app's commands the way a real one does. Used by the demo mode and by the tests. */
public class SimulatedVm {
    public record Rpm(String name, String evr, long installed) {}
    /** One update in the repository. advisory null = an ordinary update without security relevance. */
    public record Offer(String advisory, String severity, String name, String evr) {}

    private static final Pattern ADVISORY = Pattern.compile("--advisory=(\\S+)");

    public final int major;
    public String release, machine;
    public String kernel;
    public long booted;
    /** Seconds the server's clock is behind the real one */
    public long clockBehind;
    public boolean repoWorks = true, agentRuns = true;
    public final List<Rpm> rpms = new ArrayList<>();
    public final List<Offer> repo = new ArrayList<>();
    /** Extra lines for the application scan */
    public String apps = "";

    public SimulatedVm(int major, String release, String machine, String kernel) {
        this.major = major;
        this.release = release;
        this.machine = machine;
        this.kernel = kernel;
        this.booted = now() - 86400;
        rpms.add(new Rpm("kernel", "0:" + kernel.replaceFirst("\\.x86_64$", ""), booted - 86400));
    }

    private long now() { return System.currentTimeMillis() / 1000 - clockBehind; }

    public SimulatedVm install(String name, String evr) {
        rpms.add(new Rpm(name, evr, booted - 86400));
        return this;
    }

    private Rpm newest(String name) {
        return rpms.stream().filter(r -> r.name.equals(name)).max((a, b) -> Evr.compare(Evr.parse(a.evr), Evr.parse(b.evr))).orElse(null);
    }

    private boolean pending(Offer o) {
        Rpm have = newest(o.name);
        if (have == null) return false;
        if (o.name.equals("kernel") && Evr.compare(Evr.parse(kernel.replaceFirst("\\.x86_64$", "")), Evr.parse(o.evr.replaceFirst("^\\d+:", ""))) < 0) return true;
        return Evr.compare(Evr.parse(have.evr), Evr.parse(o.evr)) < 0;
    }

    private void update(Offer o) {
        Rpm have = newest(o.name);
        if (have == null || Evr.compare(Evr.parse(have.evr), Evr.parse(o.evr)) >= 0) return;
        if (!o.name.equals("kernel")) rpms.removeIf(r -> r.name.equals(o.name)); // kernels are installed next to the old one
        rpms.add(new Rpm(o.name, o.evr, now()));
    }

    public void reboot() {
        kernel = newest("kernel").evr.replaceFirst("^\\d+:", "") + ".x86_64";
        booted = now();
    }

    public synchronized CommandResult run(String command) {
        String c = command;
        if (c.startsWith("echo ") && c.contains("base64 -d")) c = new String(Base64.getDecoder().decode(c.substring(5, c.indexOf(' ', 5))), StandardCharsets.UTF_8);
        if (c.contains("redhat-release")) return ok(release + "\n");
        if (c.equals("sudo -n true")) return ok("");
        if (c.contains("read-only inventory")) return ok(inventory());
        if (c.contains("read-only search")) return ok(apps + "END|ok\n");
        if (c.contains("needs-restarting")) {
            boolean old = !newest("kernel").evr.replaceFirst("^\\d+:", "").equals(kernel.replaceFirst("\\.x86_64$", ""))
                    || rpms.stream().anyMatch(r -> r.name.matches("glibc|systemd") && r.installed > booted);
            return new CommandResult(old ? 1 : 0, old ? "Reboot is required to fully utilize these updates.\n" : "", "", false);
        }
        if (c.contains("shutdown -r")) { reboot(); return ok("Shutdown scheduled\n"); }
        if (c.contains("cloudagentctl")) return ok("Command is successful\n");
        if (c.contains("dnf") || c.contains("yum")) {
            if (!repoWorks) return new CommandResult(1, "", "Error: There are no enabled repositories in \"/etc/yum.repos.d\".\n", false);
            return packages(c);
        }
        return new CommandResult(127, "", "command not found\n", false);
    }

    private CommandResult packages(String c) {
        if (c.contains("updateinfo")) {
            boolean installed = c.contains("installed");
            StringBuilder sb = new StringBuilder();
            for (Offer o : repo) {
                if (o.advisory == null || newest(o.name) == null || pending(o) == installed) continue;
                sb.append(o.advisory).append(' ').append(o.severity).append("/Sec. ").append(o.name).append('-').append(o.evr.replaceFirst("^\\d+:", "")).append(".x86_64\n");
            }
            return ok(sb.toString());
        }
        if (c.contains("check-update")) {
            Map<String, Offer> best = new TreeMap<>();
            for (Offer o : repo) {
                Rpm have = newest(o.name);
                if (have != null && Evr.compare(Evr.parse(have.evr), Evr.parse(o.evr)) < 0) best.merge(o.name, o, (a, b) -> Evr.compare(Evr.parse(a.evr), Evr.parse(b.evr)) >= 0 ? a : b);
            }
            StringBuilder sb = new StringBuilder("\n");
            for (Offer o : best.values()) {
                String n = o.name + ".x86_64", v = o.evr.replaceFirst("^0:", ""), r = o.name.startsWith("kernel") || major == 7 ? "rhel-" + major + "-server-rpms" : "rhel-" + major + "-for-x86_64-baseos-rpms";
                sb.append(n.length() > 40 ? n + "\n" + " ".repeat(41) : String.format("%-41s", n)).append(String.format("%-31s", v)).append(' ').append(r).append('\n');
            }
            if (!best.isEmpty()) sb.append("Obsoleting Packages\nold-name.x86_64 1.0-1.el").append(major).append(" repo\n    older-name.x86_64 0.9-1.el").append(major).append(" @repo\n");
            return new CommandResult(best.isEmpty() ? 0 : 100, best.isEmpty() ? "" : sb.toString(), "", false);
        }
        Set<String> ids = new HashSet<>();
        Matcher m = ADVISORY.matcher(c);
        while (m.find()) ids.add(m.group(1));
        List<String> names = ids.isEmpty() ? Arrays.stream(c.replaceFirst(".*(?:upgrade|update)(?:-minimal)?\\s*", "").split("\\s+")).filter(x -> !x.isBlank()).toList() : List.of();
        int before = rpms.hashCode();
        for (Offer o : List.copyOf(repo)) if (ids.isEmpty() ? names.isEmpty() || names.contains(o.name) : ids.contains(o.advisory)) update(o);
        return ok(before == rpms.hashCode() ? "Nothing to do.\nComplete!\n" : "Dependencies resolved.\nRunning transaction\nUpgraded packages.\nComplete!\n");
    }

    String inventory() {
        StringBuilder sb = new StringBuilder("MACHINE|" + machine + "\nINSTANCE|\nHOSTKEYS|1 1\nKERNEL|" + kernel + "\nBOOT|" + booted + "\nAGENT|6.3.0-81|" + (agentRuns ? "active" : "inactive")
                + "|" + UUID.nameUUIDFromBytes(machine.getBytes(StandardCharsets.UTF_8)) + "|" + now() + "\n");
        for (Rpm r : rpms) sb.append("RPM|").append(r.name).append('|').append(r.evr.matches("\\d+:.*") ? r.evr : "0:" + r.evr).append("|x86_64|").append(r.installed).append('\n');
        return sb.append("END|ok\n").toString();
    }

    private static CommandResult ok(String out) { return new CommandResult(0, out, "", false); }
}

package com.rhsa.manager.verify;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.rpm.Evr;
import com.rhsa.manager.rpm.InstalledPackage;
import com.rhsa.manager.rpm.Requirement;
import com.rhsa.manager.rules.AppVersion;
import com.rhsa.manager.rules.RuleService;
import com.rhsa.manager.scan.AppScan;
import com.rhsa.manager.scan.Component;
import com.rhsa.manager.scan.Inventory;

import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static com.rhsa.manager.verify.Decision.Verdict.*;

/** Decides whether a finding is fixed from facts read on the server. No I/O; when the facts are not enough it says UNKNOWN. */
public final class Decider {
    public static final String M_RPM_REDHAT = "RPM version vs Red Hat data";
    public static final String M_RPM_QUALYS = "RPM version vs Qualys required version";
    public static final String M_APP = "Application version";

    private Decider() {}

    // ------------------------------------------------------------------ RPM

    /** Null when neither Red Hat data nor the Qualys results say which version is needed. */
    public static Decision rpm(List<Requirement> redHat, List<Requirement> qualys, Inventory inv) {
        if (inv == null) return null;
        StringBuilder otherStream = new StringBuilder();
        for (int i = 0; i < 2; i++) {
            List<Requirement> reqs = i == 0 ? redHat : qualys;
            if (reqs == null || reqs.isEmpty()) continue;
            Decision d = compare(reqs, inv, i == 0 ? M_RPM_REDHAT : M_RPM_QUALYS, otherStream);
            if (d != null) return d;
        }
        boolean any = (redHat != null && !redHat.isEmpty()) || (qualys != null && !qualys.isEmpty());
        if (!any) return null;
        if (!otherStream.isEmpty()) {
            return Decision.of(FIXED, redHat != null && !redHat.isEmpty() ? M_RPM_REDHAT : M_RPM_QUALYS,
                    "the advisory is for a module stream this server does not use", otherStream
                            + "Enabled module streams: " + (inv.modules().isEmpty() ? "none" : String.join(", ", inv.modules())) + "\n");
        }
        List<Requirement> named = qualys != null && !qualys.isEmpty() ? qualys : redHat;
        String names = named.stream().map(Requirement::name).limit(20).collect(Collectors.joining(", "));
        return Decision.of(FIXED, redHat != null && !redHat.isEmpty() ? M_RPM_REDHAT : M_RPM_QUALYS,
                "the affected packages are not installed", "Not installed on this server (rpm -qa): " + names + "\n");
    }

    private static Decision compare(List<Requirement> reqs, Inventory inv, String method, StringBuilder otherStream) {
        StringBuilder sb = new StringBuilder();
        Set<String> outdated = new TreeSet<>();
        boolean found = false, oldKernelRunning = false;
        for (Requirement r : reqs) {
            List<InstalledPackage> have = inv.packages().get(r.name());
            if (have == null) continue;
            List<InstalledPackage> other = have.stream().filter(p -> !r.appliesTo(p, inv.modules())).toList();
            for (InstalledPackage p : other) {
                String line = "OTHER   " + p + "  the fix " + r.fixed() + " is for " + (r.module() == null ? "a module stream" : "module " + r.module()) + "\n";
                if (otherStream.indexOf(line) < 0) otherStream.append(line);
            }
            if (other.size() == have.size()) continue;
            have = have.stream().filter(p -> !other.contains(p)).toList();
            found = true;
            // Packages such as kernel keep several versions installed side by side: the newest one counts.
            Map<String, InstalledPackage> newest = new TreeMap<>();
            for (InstalledPackage p : have) newest.merge(p.arch(), p, (a, b) -> Evr.compare(a.evr(), b.evr()) >= 0 ? a : b);
            for (InstalledPackage p : newest.values()) {
                boolean ok = Evr.compare(p.evr(), r.fixed()) >= 0;
                if (!ok) outdated.add(r.name());
                sb.append(ok ? "OK      " : "TOO OLD ").append(p).append("  needs ").append(r.fixed()).append(" or newer");
                if (p.installTime() > 0) sb.append("  (installed ").append(Instant.ofEpochSecond(p.installTime())).append(')');
                sb.append('\n');
                if (ok && (r.name().equals("kernel") || r.name().equals("kernel-core")) && inv.kernel() != null
                        && !inv.kernel().contains("rt") && inv.kernel().contains(".el")
                        && Evr.compare(new Evr(null, Evr.parse(inv.kernel().replaceFirst("\\+.*$", "")).version(),
                        Evr.parse(inv.kernel().replaceFirst("\\+.*$", "")).release()), r.fixed()) < 0) {
                    oldKernelRunning = true;
                }
            }
        }
        if (!found) return null;
        if (inv.kernel() != null && reqs.stream().anyMatch(r -> r.name().startsWith("kernel"))) {
            sb.append("Running kernel: ").append(inv.kernel()).append('\n');
        }
        if (!outdated.isEmpty()) {
            return new Decision(VULNERABLE, method, "older than the fixed version: " + String.join(", ", outdated), sb.toString(), outdated);
        }
        if (oldKernelRunning) {
            return Decision.of(FIXED_PENDING_REBOOT, method, "fixed kernel installed, but the server still runs the old one", sb.toString());
        }
        return Decision.of(FIXED, method, "installed version has the fix", sb.toString());
    }

    // ------------------------------------------------------------------ applications

    public static Decision app(Finding f, Set<String> reportedPaths, AppScan scan, RuleService.Match match) {
        if (scan == null) {
            return Decision.of(UNKNOWN, M_APP, "the application scan did not run on this server", "No application scan result.\n");
        }
        StringBuilder sb = new StringBuilder();
        for (String p : reportedPaths) {
            String st = scan.paths().get(p);
            if (st != null) sb.append("Reported file ").append(p).append(": ").append(st).append('\n');
        }
        if (match == null) {
            return Decision.of(UNKNOWN, M_APP, "no fix rule yet for QID " + f.qid + ": add the fixed version once on the Fix rules page",
                    sb + related(scan, f));
        }
        boolean bad = false, any = false, unreadable = false;
        for (RuleService.Spec spec : match.specs()) {
            sb.append("Needs ").append(String.join("/", spec.components())).append(' ').append(String.join(" | ", spec.fixes()))
                    .append(" or newer (").append(spec.source()).append(")\n");
            List<Pattern> names = spec.components().stream().map(Decider::glob).toList();
            for (Component c : scan.components()) {
                if (names.stream().noneMatch(n -> n.matcher(c.name).matches())) continue;
                any = true;
                if (c.rpmOwner != null && c.rpmOwner.contains(".el")) {
                    unreadable = true;
                    sb.append("CHECK   ").append(c.name).append(' ').append(c.version).append("  ").append(c.path).append("  belongs to ")
                            .append(c.rpmOwner).append("; Red Hat backports fixes, so its version number proves nothing\n");
                    continue;
                }
                int depth = "WSO2".equals(c.type) ? 3 : 2;
                boolean levelMissing = "WSO2".equals(c.type) && c.version != null && spec.fixes().stream().anyMatch(x -> x.split("\\.").length > 3)
                        && c.version.split("\\.").length < 4;
                if (!AppVersion.valid(c.version) || levelMissing) {
                    unreadable = true;
                    sb.append("CHECK   ").append(c.name).append(' ').append(c.version == null ? "version unknown" : c.version).append("  ").append(c.path)
                            .append(levelMissing ? "  update level could not be read" : "").append('\n');
                    continue;
                }
                boolean ok = AppVersion.isFixed(c.version, spec.fixes(), depth);
                if (!ok) bad = true;
                sb.append(ok ? "OK      " : "TOO OLD ").append(c.name).append(' ').append(c.version).append("  ").append(c.path)
                        .append(Boolean.TRUE.equals(c.running) ? "  (running)" : "").append('\n');
            }
        }
        if (bad) return Decision.of(VULNERABLE, M_APP, "a version older than the fix is still on the server", sb.toString());
        if (unreadable) return Decision.of(UNKNOWN, M_APP, "a copy was found whose version cannot prove the fix", sb.toString());
        if (!scan.complete()) {
            return Decision.of(UNKNOWN, M_APP, "no old copy found, but part of the server could not be scanned",
                    sb + String.join("\n", scan.warnings()) + "\n");
        }
        if (!match.complete()) {
            return Decision.of(UNKNOWN, M_APP, "no fix rule yet for " + match.missing(), sb.toString());
        }
        if (any) return Decision.of(FIXED, M_APP, "every copy on the server has the fix", sb.toString());
        // Nothing found. That proves removal only when Qualys named the file and that file is gone.
        boolean allGone = !reportedPaths.isEmpty() && reportedPaths.stream().allMatch(p -> "absent".equals(scan.paths().get(p)));
        if (allGone) return Decision.of(FIXED, M_APP, "the reported file is gone and no other copy was found", sb + "No copy found in the scanned folders.\n");
        return Decision.of(UNKNOWN, M_APP, "the component was not found in the scanned folders", sb + "No copy found in the scanned folders.\n");
    }

    /** Helps the person who has to write the rule: what is there that looks like it? */
    private static String related(AppScan scan, Finding f) {
        String hay = ((f.title == null ? "" : f.title) + " " + (f.scanResult == null ? "" : f.scanResult)).toLowerCase(Locale.ROOT);
        String l = scan.components().stream()
                .filter(c -> hay.contains(c.name.toLowerCase(Locale.ROOT)) || (c.name.startsWith("wso2") && hay.contains("wso2"))
                        || (c.name.equals("apache-httpd") && hay.contains("apache http")))
                .limit(20).map(c -> "Found   " + c.name + " " + c.version + "  " + c.path).collect(Collectors.joining("\n"));
        return l.isEmpty() ? "" : l + "\n";
    }

    private static Pattern glob(String g) {
        return Pattern.compile(Arrays.stream(g.split("\\*", -1)).map(Pattern::quote).collect(Collectors.joining(".*")), Pattern.CASE_INSENSITIVE);
    }
}

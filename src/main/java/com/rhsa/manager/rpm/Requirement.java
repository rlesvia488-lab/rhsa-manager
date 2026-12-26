package com.rhsa.manager.rpm;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * "Package name must be at least this version." Where a fix requirement for an RHSA comes from is kept by the caller.
 * module: the module streams the fix was built for ("nginx:1.26", several separated by commas), null when unknown or not modular.
 */
public record Requirement(String name, Evr fixed, String module) {

    public Requirement(String name, Evr fixed) { this(name, fixed, null); }

    public static boolean modular(Evr v) { return v.release() != null && v.release().contains(".module"); }

    /**
     * RHEL 8 and later ship several streams of nginx, nodejs, php and others next to each other. A fix for one stream says
     * nothing about another stream or about the ordinary package, so versions are compared only when the streams match.
     * @param enabled streams enabled on the server, as "nginx:1.26"
     */
    public boolean appliesTo(InstalledPackage p, Set<String> enabled) {
        if (!modular(fixed)) return true;
        if (module == null) return modular(p.evr());
        boolean otherStream = false;
        for (String m : module.split(",")) {
            if (enabled.contains(m)) return true;
            String prefix = m.substring(0, m.indexOf(':') + 1);
            otherStream |= enabled.stream().anyMatch(e -> e.startsWith(prefix));
        }
        // From a module, but the server does not say which stream: compare, a wrong "fixed" would be worse.
        return !otherStream && modular(p.evr());
    }

    private static final String EVR = "(?:\\d+:)?[A-Za-z0-9][\\w.+~^]*-[\\w.+~^]*\\.?el\\d[\\w.+~^]*";
    private static final Pattern TRIPLE = Pattern.compile("([A-Za-z0-9][\\w+.-]*)\\s+(" + EVR + ")\\s+(" + EVR + ")");

    /**
     * Reads the Results column of a Qualys Red Hat finding: a table of
     * "Package | Installed Version | Required Version". Line breaks and tabs may have been flattened by the export.
     */
    public static List<Requirement> fromQualysResults(String results) {
        if (results == null || results.isBlank()) return List.of();
        Map<String, Requirement> out = new LinkedHashMap<>();
        Matcher m = TRIPLE.matcher(results);
        while (m.find()) {
            Requirement r = new Requirement(m.group(1), Evr.parse(m.group(3)));
            out.merge(r.name(), r, (a, b) -> Evr.compare(a.fixed(), b.fixed()) >= 0 ? a : b);
        }
        return List.copyOf(out.values());
    }

    public static String encode(Collection<Requirement> l) {
        StringBuilder sb = new StringBuilder();
        for (Requirement r : l) {
            sb.append(r.name()).append(' ').append(r.fixed().epoch() == null ? "" : r.fixed().epoch() + ":")
                    .append(r.fixed().version()).append('-').append(r.fixed().release());
            if (r.module() != null) sb.append(' ').append(r.module());
            sb.append('\n');
        }
        return sb.toString();
    }

    public static List<Requirement> decode(String s) {
        List<Requirement> out = new ArrayList<>();
        if (s == null) return out;
        for (String line : s.split("\n")) {
            String[] f = line.trim().split(" ");
            if (f.length > 1) out.add(new Requirement(f[0], Evr.parse(f[1]), f.length > 2 ? f[2] : null));
        }
        return out;
    }
}

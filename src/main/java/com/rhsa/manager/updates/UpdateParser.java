package com.rhsa.manager.updates;

import com.rhsa.manager.rpm.Evr;
import com.rhsa.manager.rpm.InstalledPackage;
import com.rhsa.manager.scan.Inventory;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Reads the output of "dnf check-update" and "dnf updateinfo list". */
public final class UpdateParser {
    private static final Pattern NAME = Pattern.compile("^([A-Za-z0-9][A-Za-z0-9._+-]*)\\.(x86_64|noarch|i686|aarch64|ppc64le|s390x)$");
    private static final Pattern ADVISORY = Pattern.compile("(RH[SBE]A-\\d{4}:\\d+)\\s+(\\S+)\\s+(\\S+)");
    private static final Pattern NEVRA = Pattern.compile("^(.+)-([^-]+)-([^-]+)\\.([^.]+)$");

    private UpdateParser() {}

    public static List<PendingUpdate> parse(String checkUpdate, String updateInfo, Inventory inv) {
        // package name -> security advisories that ship an update for it
        Map<String, Set<String>> adv = new HashMap<>();
        if (updateInfo != null) for (String line : updateInfo.split("\n")) {
            Matcher m = ADVISORY.matcher(line);
            if (!m.find() || !m.group(1).startsWith("RHSA")) continue;
            Matcher n = NEVRA.matcher(m.group(3));
            if (n.matches()) adv.computeIfAbsent(n.group(1), k -> new TreeSet<>()).add(m.group(1));
        }
        List<String> t = new ArrayList<>();
        for (String line : checkUpdate.split("\n")) {
            if (line.startsWith("Obsoleting Packages")) break;
            if (line.startsWith("Security:") || line.startsWith("Last metadata")) continue; // notices, not packages
            t.addAll(Arrays.asList(line.trim().split("\\s+"))); // long lines are wrapped, so work on words
        }
        Map<String, PendingUpdate> out = new TreeMap<>();
        for (int i = 0; i + 2 < t.size(); i++) {
            Matcher m = NAME.matcher(t.get(i));
            if (!m.matches() || !t.get(i + 1).matches(".*\\d.*-.*")) continue;
            PendingUpdate u = new PendingUpdate();
            u.name = m.group(1);
            u.arch = m.group(2);
            u.available = t.get(i + 1);
            u.repo = t.get(i + 2);
            InstalledPackage have = inv == null ? null : inv.packages().getOrDefault(u.name, List.of()).stream().filter(p -> u.arch.equals(p.arch()))
                    .max((a, b) -> Evr.compare(a.evr(), b.evr())).orElse(null);
            u.installed = have == null ? null : have.evr().toString();
            Set<String> a = adv.getOrDefault(u.name, Set.of());
            u.advisories = a.isEmpty() ? null : a.stream().limit(20).reduce((x, y) -> x + ", " + y).orElse(null);
            u.kind = u.name.equals("kernel") || u.name.startsWith("kernel-") ? "KERNEL" : a.isEmpty() ? "OTHER" : "SECURITY";
            out.put(u.name + "." + u.arch, u);
            i += 2;
        }
        return List.copyOf(out.values());
    }
}

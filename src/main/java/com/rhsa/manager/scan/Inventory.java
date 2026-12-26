package com.rhsa.manager.scan;

import com.rhsa.manager.rpm.Evr;
import com.rhsa.manager.rpm.InstalledPackage;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/** What inventory.sh reported. */
public record Inventory(String buildId, String machineId, String kernel, Long bootEpoch, String agentVersion, String agentState,
                        String agentHostId, Long agentLogEpoch, Map<String, List<InstalledPackage>> packages, Set<String> modules) {

    public static final String AGENT_MISSING = "MISSING";

    /** Returns null when the output is not a complete inventory. */
    public static Inventory parse(String out) {
        if (out == null || !out.contains("\nEND|ok")) return null;
        String machine = "", instance = "", keys = "", kernel = null, av = null, as = null, ah = null;
        Long boot = null, alog = null;
        Map<String, List<InstalledPackage>> pk = new HashMap<>();
        Set<String> modules = new TreeSet<>();
        for (String line : out.split("\n")) {
            String[] f = line.split("\\|", -1);
            switch (f[0]) {
                case "MACHINE" -> machine = f[1].trim();
                case "INSTANCE" -> instance = f[1].trim();
                case "HOSTKEYS" -> keys = f[1].trim();
                case "KERNEL" -> kernel = f[1].trim();
                case "BOOT" -> boot = number(f[1]);
                case "AGENT" -> {
                    if (f.length < 4 || AGENT_MISSING.equals(f[1])) { as = AGENT_MISSING; break; }
                    av = f[1];
                    as = "active".equals(f[2].trim()) ? "ACTIVE" : "NOT_RUNNING";
                    ah = f[3].isBlank() ? null : f[3].trim();
                    alog = f.length > 4 ? number(f[4]) : null;
                }
                case "MODULE" -> { if (f[1].indexOf(':') > 0) modules.add(f[1].trim()); }
                case "RPM" -> {
                    if (f.length < 5 || "gpg-pubkey".equals(f[1])) break;
                    Long t = number(f[4]);
                    pk.computeIfAbsent(f[1], k -> new ArrayList<>(1))
                            .add(new InstalledPackage(f[1], Evr.parse(f[2]), f[3], t == null ? 0 : t));
                }
                default -> { }
            }
        }
        if (pk.isEmpty()) return null;
        return new Inventory(sha(machine + "|" + instance + "|" + keys).substring(0, 12), machine, kernel, boot, av, as, ah, alog, pk, modules);
    }

    public int packageCount() { return packages.values().stream().mapToInt(List::size).sum(); }

    private static Long number(String s) {
        try { return Long.valueOf(s.trim()); } catch (NumberFormatException e) { return null; }
    }

    public static String sha(String s) { return sha(s.getBytes(StandardCharsets.UTF_8)); }

    public static String sha(byte[] b) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}

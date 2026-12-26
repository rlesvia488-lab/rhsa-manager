package com.rhsa.manager.scan;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** What apps.sh found. complete = every folder could be read and the output was not cut off. */
public record AppScan(boolean complete, List<String> warnings, List<Component> components, Map<String, String> paths) {

    private static final Pattern JAR = Pattern.compile("^(.+)[-_](\\d[\\w.+-]*)\\.(?:jar|war)$");
    private static final Pattern WSO2_DIR = Pattern.compile("(wso2[a-z-]*[a-z])-(\\d+\\.\\d+\\.\\d+)");
    private static final Pattern VERSION = Pattern.compile("(\\d+\\.\\d+(?:\\.\\d+)?)");
    private static final Pattern LEVEL = Pattern.compile("update[-_]?level\"?\\s*[:=]\\s*\"?(\\d+)", Pattern.CASE_INSENSITIVE);

    /** Splits "log4j-core-2.17.1.jar" or "log4j-core_2.17.1.wso2v1.jar" into name and version; null if there is no version. */
    public static String[] jarNameVersion(String fileName) {
        Matcher m = JAR.matcher(fileName);
        return m.matches() ? new String[]{m.group(1), m.group(2)} : null;
    }

    public static AppScan parse(String out, Pattern keep) {
        List<String> warn = new ArrayList<>();
        Map<String, Component> found = new LinkedHashMap<>();
        Map<String, String> paths = new LinkedHashMap<>();
        Map<String, String[]> wso2 = new LinkedHashMap<>(); // home -> {text, level}
        Set<String> running = new HashSet<>();
        int denied = 0;
        for (String line : out.split("\n")) {
            String[] f = line.split("\\|", -1);
            if (f.length < 2) continue;
            switch (f[0]) {
                case "RUNNING" -> running.add(f[1]);
                case "ERR" -> { denied++; if (warn.size() < 5) warn.add(f[1]); }
                case "FILE" -> library(found, keep, f[1].substring(f[1].lastIndexOf('/') + 1), f[1]);
                case "NESTED" -> { if (f.length > 2) library(found, keep, f[2], f[1] + "!/" + f[2]); }
                case "HTTPD" -> {
                    if (f.length < 4) break;
                    Component c = put(found, Component.of("HTTPD", "apache-httpd", f[2], f[1]));
                    c.rpmOwner = f[3].isBlank() ? null : f[3].trim();
                }
                case "TOMCAT" -> { if (f.length > 2) put(found, Component.of("TOMCAT", "tomcat", f[2], f[1])); }
                case "WSO2" -> { if (f.length > 2 && !wso2.containsKey(f[1])) wso2.put(f[1], new String[]{f[2], null}); }
                case "WSO2UPD" -> {
                    Matcher m = f.length > 2 ? LEVEL.matcher(f[2]) : null;
                    if (m != null && m.find() && wso2.containsKey(f[1])) wso2.get(f[1])[1] = m.group(1);
                }
                case "PATH" -> { if (f.length > 2) paths.put(f[1], f[2]); }
                default -> { }
            }
        }
        wso2.forEach((home, v) -> put(found, wso2(home, v[0], v[1])));
        for (Component c : found.values()) {
            String file = c.path.contains("!/") ? c.path.substring(0, c.path.indexOf("!/")) : c.path;
            c.running = running.stream().anyMatch(r -> r.equals(file) || file.startsWith(r + "/"));
        }
        boolean ended = out.contains("END|ok");
        if (!ended) warn.add("The scan output was cut off or timed out");
        if (denied > 0) warn.add(0, denied + " folder(s) could not be read by the SSH user");
        return new AppScan(ended && denied == 0, warn, List.copyOf(found.values()), paths);
    }

    private static void library(Map<String, Component> found, Pattern keep, String file, String path) {
        String[] nv = jarNameVersion(file);
        if (nv == null || !keep.matcher(nv[0]).matches()) return;
        put(found, Component.of("spring-boot".equals(nv[0]) ? "SPRING_BOOT" : "LIBRARY", nv[0], nv[1], path));
    }

    private static Component wso2(String home, String text, String level) {
        String code = null, version = null;
        Matcher m = WSO2_DIR.matcher(home.substring(home.lastIndexOf('/') + 1).toLowerCase(Locale.ROOT));
        if (m.find()) { code = m.group(1); version = m.group(2); }
        String t = text.toLowerCase(Locale.ROOT);
        if (code == null) {
            code = t.contains("api m") ? "wso2am" : t.contains("identity") ? "wso2is" : t.contains("micro int") ? "wso2mi"
                    : t.contains("enterprise int") ? "wso2ei" : t.contains("streaming") ? "wso2si" : "wso2";
        }
        if (version == null && (m = VERSION.matcher(text)).find()) version = m.group(1);
        // The update level is kept as a fourth number: API Manager 4.0.0 at level 190 = 4.0.0.190
        return Component.of("WSO2", code, version == null ? null : level == null ? version : version + "." + level, home);
    }

    private static Component put(Map<String, Component> found, Component c) {
        found.put(c.type + "|" + c.name + "|" + c.version + "|" + c.path, c);
        return c;
    }
}

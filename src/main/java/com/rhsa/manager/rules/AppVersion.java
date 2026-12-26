package com.rhsa.manager.rules;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Versions of applications and Java libraries (5.3.18.RELEASE, 2.17.1.wso2v1, 2.0-beta9, 4.0.0.190). */
public final class AppVersion {
    private static final Pattern NUM = Pattern.compile("^v?(\\d+(?:\\.\\d+)*)(.*)$");
    private static final Pattern PRE = Pattern.compile("(?i)^[.-]?(alpha|beta|rc|cr|m\\d|snapshot|milestone).*");

    private AppVersion() {}

    public static boolean valid(String v) { return v != null && NUM.matcher(v.trim()).matches(); }

    public static int compare(String a, String b) {
        Matcher x = match(a), y = match(b);
        int[] p = parts(x), q = parts(y);
        for (int i = 0; i < Math.max(p.length, q.length); i++) {
            int c = Integer.compare(i < p.length ? p[i] : 0, i < q.length ? q[i] : 0);
            if (c != 0) return c;
        }
        return Boolean.compare(!PRE.matcher(x.group(2)).matches(), !PRE.matcher(y.group(2)).matches());
    }

    /**
     * Is this version fixed, given the fixed version of each supported branch (for example 5.3.39, 6.0.23, 6.1.12)?
     * A version is compared with the fix of its own branch. In a branch with no listed fix it counts as fixed only if it is
     * at least the highest listed fix, so an unlisted old branch is reported as open, never as fixed.
     */
    public static boolean isFixed(String version, List<String> fixes, int branchDepth) {
        String highest = null;
        for (String f : fixes) {
            if (sameBranch(version, f, branchDepth)) return compare(version, f) >= 0;
            if (highest == null || compare(f, highest) > 0) highest = f;
        }
        return highest != null && compare(version, highest) >= 0;
    }

    static int segments(String v) { return parts(match(v)).length; }

    private static boolean sameBranch(String a, String b, int depth) {
        int[] p = parts(match(a)), q = parts(match(b));
        for (int i = 0; i < depth; i++) if ((i < p.length ? p[i] : 0) != (i < q.length ? q[i] : 0)) return false;
        return true;
    }

    private static Matcher match(String v) {
        Matcher m = NUM.matcher(v.trim());
        if (!m.matches()) throw new IllegalArgumentException("Not a version: " + v);
        return m;
    }

    private static int[] parts(Matcher m) {
        return java.util.Arrays.stream(m.group(1).split("\\.")).mapToInt(s -> (int) Math.min(Integer.MAX_VALUE, Long.parseLong(s.length() > 18 ? s.substring(0, 18) : s))).toArray();
    }
}

package com.rhsa.manager.rpm;

/**
 * RPM epoch:version-release with the same ordering rpm itself uses (rpmvercmp, including ~ and ^).
 * epoch is null when the source did not state one (Qualys results often omit it).
 */
public record Evr(Integer epoch, String version, String release) {

    private static final java.util.regex.Pattern ARCH =
            java.util.regex.Pattern.compile("\\.(x86_64|i[3-6]86|noarch|aarch64|ppc64le|ppc64|s390x|src)$");

    /** Parses "1:1.1.1k-9.el8_7", "4.18.0-193.el8.x86_64" or just "2.4.57". */
    public static Evr parse(String s) {
        String t = ARCH.matcher(s.trim()).replaceFirst("");
        Integer epoch = null;
        int c = t.indexOf(':');
        if (c > 0 && t.substring(0, c).chars().allMatch(Character::isDigit)) {
            epoch = Integer.valueOf(t.substring(0, c));
            t = t.substring(c + 1);
        }
        int d = t.lastIndexOf('-');
        return d < 0 ? new Evr(epoch, t, null) : new Evr(epoch, t.substring(0, d), t.substring(d + 1));
    }

    /** Epochs are compared only when both sides know theirs; release only when both have one. */
    public static int compare(Evr a, Evr b) {
        if (a.epoch != null && b.epoch != null && !a.epoch.equals(b.epoch)) return Integer.compare(a.epoch, b.epoch);
        int v = vercmp(a.version, b.version);
        if (v != 0 || a.release == null || b.release == null) return v;
        return vercmp(a.release, b.release);
    }

    /** Port of rpm's rpmvercmp(). */
    public static int vercmp(String a, String b) {
        if (a.equals(b)) return 0;
        int i = 0, j = 0;
        while (i < a.length() || j < b.length()) {
            while (i < a.length() && !isPart(a.charAt(i))) i++;
            while (j < b.length() && !isPart(b.charAt(j))) j++;

            boolean ta = i < a.length() && a.charAt(i) == '~', tb = j < b.length() && b.charAt(j) == '~';
            if (ta || tb) {
                if (!ta) return 1;
                if (!tb) return -1;
                i++; j++;
                continue;
            }
            boolean ca = i < a.length() && a.charAt(i) == '^', cb = j < b.length() && b.charAt(j) == '^';
            if (ca || cb) {
                if (i >= a.length()) return -1;
                if (j >= b.length()) return 1;
                if (!ca) return 1;
                if (!cb) return -1;
                i++; j++;
                continue;
            }
            if (i >= a.length() || j >= b.length()) break;

            int si = i, sj = j;
            boolean num = digit(a.charAt(i));
            if (num) {
                while (i < a.length() && digit(a.charAt(i))) i++;
                while (j < b.length() && digit(b.charAt(j))) j++;
            } else {
                while (i < a.length() && alpha(a.charAt(i))) i++;
                while (j < b.length() && alpha(b.charAt(j))) j++;
            }
            if (sj == j) return num ? 1 : -1; // numeric segments are newer than alphabetic ones
            String x = a.substring(si, i), y = b.substring(sj, j);
            if (num) {
                x = stripZeros(x);
                y = stripZeros(y);
                if (x.length() != y.length()) return x.length() > y.length() ? 1 : -1;
            }
            int c = x.compareTo(y);
            if (c != 0) return c < 0 ? -1 : 1;
        }
        if (i >= a.length() && j >= b.length()) return 0;
        return i >= a.length() ? -1 : 1;
    }

    private static boolean digit(char c) { return c >= '0' && c <= '9'; }
    private static boolean alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
    private static boolean isPart(char c) { return digit(c) || alpha(c) || c == '~' || c == '^'; }

    private static String stripZeros(String s) {
        int k = 0;
        while (k < s.length() - 1 && s.charAt(k) == '0') k++;
        return s.substring(k);
    }

    @Override
    public String toString() {
        return (epoch == null || epoch == 0 ? "" : epoch + ":") + version + (release == null ? "" : "-" + release);
    }
}

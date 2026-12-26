package com.rhsa.manager.ingest;

import com.rhsa.manager.config.AppProperties;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The team sometimes gets one weekly file and sometimes several, one per kind of vulnerability (HO, HA, VH).
 * The kind is taken from what the user picked, then from the file name, then from the "Type Vul" column.
 */
@Component
public class FileKinds {
    private final List<String> kinds;
    private final Pattern inName;

    @org.springframework.beans.factory.annotation.Autowired
    public FileKinds(AppProperties props) { this(props.getImporting().getFileKinds()); }

    FileKinds(List<String> kinds) {
        this.kinds = kinds.stream().map(k -> k.trim().toUpperCase(Locale.ROOT)).filter(k -> k.matches("[A-Z0-9]{1,16}")).distinct().toList();
        this.inName = this.kinds.isEmpty() ? null : Pattern.compile("(?<![A-Za-z])(" + String.join("|", this.kinds) + ")(?![A-Za-z])", Pattern.CASE_INSENSITIVE);
    }

    public List<String> all() { return kinds; }

    /** Null = a file with everything in it. picked: "" or null = find out, "ALL" = everything. */
    public String of(String picked, String fileName, Collection<QualysCsvParser.Row> rows) {
        if (picked != null && !picked.isBlank()) {
            String p = picked.trim().toUpperCase(Locale.ROOT);
            if (p.equals("ALL")) return null;
            if (!kinds.contains(p)) throw new IllegalArgumentException("Unknown file type " + picked);
            return p;
        }
        String n = fromName(fileName);
        if (n != null) return n;
        Set<String> found = new HashSet<>();
        for (QualysCsvParser.Row r : rows) found.add(fromType(r.more().vulnType()));
        return found.size() == 1 ? found.iterator().next() : null;
    }

    String fromName(String fileName) {
        if (inName == null || fileName == null) return null;
        Set<String> s = new HashSet<>();
        Matcher m = inName.matcher(fileName.replaceFirst("\\.[A-Za-z]+$", ""));
        while (m.find()) s.add(m.group(1).toUpperCase(Locale.ROOT));
        return s.size() == 1 ? s.iterator().next() : null;
    }

    /** "HIGH AUTOMATED" is HA, "VERY HIGH" is VH. Null when it is none of the known kinds. */
    public String fromType(String text) {
        if (text == null) return null;
        String t = text.trim().toUpperCase(Locale.ROOT);
        if (kinds.contains(t)) return t;
        StringBuilder sb = new StringBuilder();
        for (String w : t.split("[^\\p{L}0-9]+")) if (!w.isEmpty()) sb.append(w.charAt(0));
        String first = sb.toString();
        return kinds.stream().filter(k -> k.length() > 1 && first.startsWith(k)).findFirst().orElse(null);
    }
}

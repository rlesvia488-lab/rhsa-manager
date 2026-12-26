package com.rhsa.manager.ingest;

import java.io.IOException;
import java.text.Normalizer;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * Reads Qualys exports, as CSV or Excel (scan reports and VMDR vulnerability exports).
 *
 * Qualys files start with a few summary lines before the real header, so the parser looks for the
 * first line that has an IP column plus a QID / Title / Vendor Reference column. Column names are
 * matched case-insensitively against a list of aliases so slightly different exports still work.
 * Hosts are keyed by IP. RHSA IDs are taken from Vendor Reference (or an RHSA column); if those hold
 * none, every cell in the row is searched. Rows without an RHSA (Apache, WSO2, Spring ...) are kept under
 * their QID. Rows that need no work are left out: information-only checks, findings Qualys marks as fixed, Windows hosts.
 */
public class QualysCsvParser {

    public static final Pattern RHSA = Pattern.compile("RHSA-\\d{4}:\\d{3,6}", Pattern.CASE_INSENSITIVE);
    private static final Pattern CVE = Pattern.compile("CVE-\\d{4}-\\d{4,7}", Pattern.CASE_INSENSITIVE);
    private static final Pattern IPV4 = Pattern.compile("^(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})$");

    /** Known column names per field, without accents and in lower case. English and French exports. */
    public static final Map<String, List<String>> NAMES = Map.ofEntries(
            Map.entry("ip", List.of("ip", "ip address", "ipaddress", "ip addresses", "host ip", "asset ip", "asset ipv4", "ipv4", "ipv4 address", "asset ip address",
                    "server ip", "adresse ip", "@ip", "ip serveur")),
            Map.entry("hostname", List.of("dns", "dns name", "hostname", "host name", "fqdn", "netbios", "asset name", "server", "server name", "servername", "host", "vm",
                    "vm name", "machine", "serveur", "nom serveur", "nom du serveur", "nom d'hote", "nom machine")),
            Map.entry("os", List.of("os", "operating system", "systeme d'exploitation", "systeme")),
            Map.entry("qid", List.of("qid", "qualys id", "vuln qid")),
            Map.entry("title", List.of("title", "vulnerability title", "vulnerability", "vulnerability name", "qid title", "titre", "vulnerabilite", "libelle")),
            Map.entry("severity", List.of("severity", "severity level", "sev", "severite", "criticite", "criticality level")),
            Map.entry("cve", List.of("cve id", "cve", "cves", "cve ids", "cve list")),
            Map.entry("results", List.of("results", "result", "detection results", "scan results", "resultat", "resultats")),
            Map.entry("solution", List.of("solution", "remediation")),
            Map.entry("type", List.of("type", "vuln type", "category type", "type detected")),
            Map.entry("status", List.of("vuln status", "vulnerability status", "detection status", "status", "statut", "etat")),
            Map.entry("rhsa", List.of("vendor reference", "rhsa", "rhsa id", "rhsa code", "advisory", "vendor references", "code rhsa", "reference", "reference editeur")),
            Map.entry("firstdetected", List.of("first detected", "first found", "first detection", "first seen", "date first detected", "first detected date", "first found date",
                    "premiere detection", "date premiere detection", "date de premiere detection")),
            Map.entry("lastdetected", List.of("last detected", "last found", "last detection", "last seen", "date last detected", "last detected date", "last found date",
                    "last scan", "derniere detection", "date derniere detection", "date de derniere detection")),
            Map.entry("trigram", List.of("trigram", "trigramme", "tri", "application trigram", "trigramme application", "code application", "code appli", "application code",
                    "app code", "app id", "app trigram")),
            Map.entry("env", List.of("env", "environment", "environnement", "environment type", "env type", "type env")),
            Map.entry("assetid", List.of("asset id", "host id", "id asset")),
            Map.entry("uniqueid", List.of("unique id", "vuln id", "detection id")),
            Map.entry("application", List.of("appli", "application", "application name", "nom application", "app", "app name")),
            Map.entry("decom", List.of("statut de decom", "statut decom", "decom", "decommissioning", "decom status")),
            Map.entry("ifa", List.of("ifa", "internet facing", "internet facing asset")),
            Map.entry("owner", List.of("remediation performal", "remediation performer", "remediation owner", "owner", "responsable")),
            Map.entry("plan", List.of("pa", "plan of action", "action plan", "plan d'action", "poa")),
            Map.entry("ticket", List.of("ticket", "ticket id", "change", "itsm")),
            Map.entry("daysleft", List.of("jours restants", "days left", "days remaining", "remaining days")),
            Map.entry("filedate", List.of("today", "date extraction", "extraction date", "report date")),
            Map.entry("vulntype", List.of("type vul", "vul type", "type de vulnerabilite", "vulnerability type", "categorie vul", "file type")),
            Map.entry("qds", List.of("qds", "qualys detection score")),
            Map.entry("rti", List.of("rti", "real time threat indicators", "threat indicators")),
            Map.entry("qualysfixed", List.of("last fixed", "date last fixed", "last fixed date")),
            Map.entry("qualysreopened", List.of("last reopened", "date last reopened", "last reopened date")),
            Map.entry("tags", List.of("asset tags", "tags", "asset tag", "qualys tags", "asset groups")));

    public record Row(int line, String ip, String hostname, String os, String qid, String title,
                      String severity, String cves, Set<String> rhsaIds, String results, String solution,
                      Instant firstDetected, Instant lastDetected, String trigram, String env, String tags, More more) {}

    /** Columns a company adds to the export, or that only newer Qualys exports have. All may be null. deadline = file date + remaining days. */
    public record More(String assetId, String uniqueId, String application, String decom, Boolean internetFacing, String owner, String plan, String ticket,
                       LocalDate deadline, Integer qds, String rti, Instant qualysFixed, Instant qualysReopened, String vulnType) {}

    /** skippedOther: rows with neither RHSA nor QID, information-only rows, rows already fixed in Qualys, Windows hosts */
    public record Result(List<Row> rows, int totalRows, int skippedNoIp, int skippedOther,
                         List<String> columns, List<String> warnings) {}

    public static class ParseException extends Exception {
        public ParseException(String msg) { super(msg); }
    }

    /** extra: column names added by the user on the Settings page, by field (ip, hostname, trigram, env, lastdetected ...). */
    public record Options(Map<String, List<String>> extra, ZoneId zone, Instant now) {
        public static Options defaults() { return new Options(Map.of(), ZoneOffset.UTC, Instant.now()); }
    }

    public Result parse(String content) throws ParseException, IOException {
        return parse(List.of(new Tables.Table("", Tables.csv(content))), Options.defaults());
    }

    /** CSV, .xlsx or .xls. In a workbook every sheet with a usable header row is read. */
    public Result parse(byte[] file, Options o) throws ParseException, IOException { return parse(Tables.read(file), o); }

    private Result parse(List<Tables.Table> tables, Options o) throws ParseException {
        Map<String, List<String>> names = names(o.extra());
        List<Result> parts = new ArrayList<>();
        for (Tables.Table t : tables) {
            int h = -1;
            for (int i = 0; i < Math.min(200, t.rows().size()) && h < 0; i++) if (isHeader(t.rows().get(i), names)) h = i;
            if (h < 0) continue;
            Result r = sheet(t.rows().get(h), t.rows().subList(h + 1, t.rows().size()), h + 1, names, o);
            if (r.totalRows() > 0) parts.add(r);
            else if (tables.size() == 1) throw new ParseException("The file has a header but no rows.");
        }
        if (parts.isEmpty()) {
            throw new ParseException("No header row with an IP column and a QID/Title/Vendor Reference column was found. "
                    + "Is this a Qualys export? If the columns have other names, add them under Settings.");
        }
        if (parts.size() == 1) return parts.get(0);
        List<Row> rows = new ArrayList<>();
        Set<String> cols = new LinkedHashSet<>(), warnings = new LinkedHashSet<>();
        int total = 0, noIp = 0, other = 0;
        for (Result r : parts) {
            rows.addAll(r.rows()); cols.addAll(r.columns()); warnings.addAll(r.warnings());
            total += r.totalRows(); noIp += r.skippedNoIp(); other += r.skippedOther();
        }
        return new Result(rows, total, noIp, other, List.copyOf(cols), List.copyOf(warnings));
    }

    private Result sheet(List<String> headers, List<List<String>> body, int firstLine, Map<String, List<String>> names, Options o) {
        List<Row> rows = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        int total = 0, noIp = 0, noId = 0, info = 0, fixed = 0, windows = 0;
        Map<String, Integer> idx = index(headers);
        Integer ipCol = first(idx, names.get("ip"));
        List<Integer> hostCols = all(idx, names.get("hostname"));
        Integer osCol = first(idx, names.get("os")), qidCol = first(idx, names.get("qid")), titleCol = first(idx, names.get("title"));
        Integer sevCol = first(idx, names.get("severity")), cveCol = first(idx, names.get("cve")), resCol = first(idx, names.get("results"));
        Integer solCol = first(idx, names.get("solution")), typeCol = first(idx, names.get("type")), stCol = first(idx, names.get("status"));
        Integer firstCol = first(idx, names.get("firstdetected")), lastCol = first(idx, names.get("lastdetected"));
        Integer triCol = first(idx, names.get("trigram")), envCol = first(idx, names.get("env")), tagCol = first(idx, names.get("tags"));
        List<Integer> rhsaCols = all(idx, names.get("rhsa"));
        if (rhsaCols.isEmpty() && titleCol == null && solCol == null) warnings.add("No Vendor Reference/RHSA column; RHSA IDs are searched in all columns.");
        if (resCol == null) warnings.add("No Results column: include it in the Qualys export, it holds the installed and required versions and the file paths.");
        if (hostCols.isEmpty()) warnings.add("No hostname column (DNS/FQDN/NetBIOS) found.");
        if (lastCol == null) warnings.add("No Last Detected column: it cannot be checked whether Qualys saw a vulnerability before or after it was fixed.");

        Map<String, Integer> col = new HashMap<>();
        for (String k : List.of("assetid", "uniqueid", "application", "decom", "ifa", "owner", "plan", "ticket", "daysleft", "filedate", "qds", "rti", "qualysfixed", "qualysreopened", "vulntype")) {
            Integer c = first(idx, names.get(k));
            if (c != null) col.put(k, c);
        }
        List<String> samples = new ArrayList<>();
        for (List<String> rec : body) { samples.add(get(rec, firstCol)); samples.add(get(rec, lastCol));
            samples.add(get(rec, col.get("qualysfixed"))); samples.add(get(rec, col.get("qualysreopened"))); }
        ScanDates dates = new ScanDates(samples, o.zone(), o.now());
        if (dates.guessed) warnings.add("The dates can be read as day/month or month/day; month/day was used.");

        int line = firstLine, badDates = 0;
        for (List<String> rec : body) {
            line++;
            if (rec.stream().allMatch(v -> v == null || v.isBlank())) continue;
            total++;
            String ip = normalizeIp(get(rec, ipCol));
            if (ip == null) { noIp++; continue; }

            String type = lower(get(rec, typeCol));
            if (type.equals("ig") || type.startsWith("info")) { info++; continue; }
            if (List.of("fixed", "corrige", "corrigee").contains(norm(get(rec, stCol)))) { fixed++; continue; }
            if (lower(get(rec, osCol)).contains("windows")) { windows++; continue; }

            Set<String> rhsa = new TreeSet<>();
            for (Integer c : rhsaCols) extractRhsa(get(rec, c), rhsa);
            if (rhsa.isEmpty()) for (String v : rec) extractRhsa(v, rhsa);
            String qid = get(rec, qidCol);
            if (qid != null) qid = qid.replaceFirst("\\.0+$", "");
            if (rhsa.isEmpty() && qid == null) { noId++; continue; }

            String cves = get(rec, cveCol);
            if (cves == null || cves.isBlank()) cves = joinCves(rec);
            String results = unescape(get(rec, resCol));
            String hostname = hostCols.stream().map(c -> get(rec, c)).filter(Objects::nonNull).findFirst().orElse(null);
            Instant last = dates.parse(get(rec, lastCol));
            if (last == null && get(rec, lastCol) != null) badDates++;

            rows.add(new Row(line, ip, hostname, get(rec, osCol), qid, get(rec, titleCol),
                    normalizeSeverity(get(rec, sevCol)), cves, rhsa, results, get(rec, solCol),
                    dates.parse(get(rec, firstCol)), last, get(rec, triCol), get(rec, envCol), get(rec, tagCol), more(rec, col, dates, o)));
        }
        if (badDates > 0) warnings.add(badDates + " Last Detected dates could not be read");
        if (info > 0) warnings.add(info + " information-only rows left out");
        if (fixed > 0) warnings.add(fixed + " rows Qualys already marks as fixed left out");
        if (windows > 0) warnings.add(windows + " rows for Windows hosts left out");
        if (noId > 0) warnings.add(noId + " rows had neither an RHSA nor a QID");
        return new Result(rows, total, noIp, noId + info + fixed + windows, headers.stream().map(x -> x == null ? "" : x).toList(), warnings);
    }

    private static More more(List<String> rec, Map<String, Integer> col, ScanDates dates, Options o) {
        java.util.function.Function<String, String> v = k -> get(rec, col.get(k));
        LocalDate deadline = null;
        Integer left = number(v.apply("daysleft"));
        if (left != null) {
            Instant day = dates.parse(v.apply("filedate"));
            deadline = LocalDate.ofInstant(day == null ? o.now() : day, o.zone()).plusDays(left);
        }
        String ifa = lower(v.apply("ifa")), plan = v.apply("plan"), ticket = v.apply("ticket");
        if (plan != null && plan.equalsIgnoreCase("not defined")) plan = null;
        if (ticket != null && List.of("no", "non").contains(lower(ticket))) ticket = null;
        return new More(v.apply("assetid"), v.apply("uniqueid"), v.apply("application"), v.apply("decom"), ifa.isEmpty() ? null : List.of("yes", "oui", "true", "1").contains(ifa),
                v.apply("owner"), plan, ticket, deadline, number(v.apply("qds")), v.apply("rti"), dates.parse(v.apply("qualysfixed")), dates.parse(v.apply("qualysreopened")), v.apply("vulntype"));
    }

    private static Integer number(String s) {
        try { return s == null ? null : (int) Math.round(Double.parseDouble(s.replace(',', '.'))); } catch (NumberFormatException e) { return null; }
    }

    /** Some exports double every underscore in the results table: x86__64, el8__9.13 */
    static String unescape(String results) {
        return results != null && (results.contains("#table") || results.contains("x86__64") || results.matches("(?s).*\\.el\\d+__\\d.*")) ? results.replace("__", "_") : results;
    }

    static boolean isHeader(List<String> cells) { return isHeader(cells, NAMES); }

    private static boolean isHeader(List<String> cells, Map<String, List<String>> names) {
        Set<String> have = new HashSet<>();
        for (String c : cells) have.add(norm(c));
        return names.get("ip").stream().anyMatch(have::contains)
                && Stream.of("qid", "title", "rhsa").anyMatch(k -> names.get(k).stream().anyMatch(have::contains));
    }

    private static Map<String, List<String>> names(Map<String, List<String>> extra) {
        if (extra == null || extra.isEmpty()) return NAMES;
        Map<String, List<String>> m = new HashMap<>(NAMES);
        extra.forEach((k, v) -> m.computeIfPresent(k, (x, old) -> {
            List<String> l = new ArrayList<>(v.stream().map(QualysCsvParser::norm).filter(n -> !n.isEmpty()).toList()); // the user's names win
            l.addAll(old);
            return l;
        }));
        return m;
    }

    public static void extractRhsa(String value, Set<String> into) {
        if (value == null) return;
        Matcher m = RHSA.matcher(value);
        while (m.find()) into.add(m.group().toUpperCase(Locale.ROOT));
    }

    static String normalizeIp(String raw) {
        if (raw == null) return null;
        String ip = raw.trim();
        if (ip.isEmpty()) return null;
        if (ip.indexOf(',') >= 0 || ip.indexOf(' ') >= 0 || ip.indexOf('\n') >= 0 || ip.indexOf('|') >= 0) { // several addresses in one cell: the first IPv4 one counts
            String fallback = null;
            for (String part : ip.split("[,|\\s]+")) {
                String n = normalizeIp(part);
                if (n != null && n.indexOf('.') > 0) return n;
                if (fallback == null) fallback = n;
            }
            return fallback;
        }
        Matcher m = IPV4.matcher(ip);
        if (m.matches()) {
            StringBuilder sb = new StringBuilder();
            for (int i = 1; i <= 4; i++) {
                int part = Integer.parseInt(m.group(i));
                if (part > 255) return null;
                if (i > 1) sb.append('.');
                sb.append(part); // drops leading zeros: 010.001.002.003 -> 10.1.2.3
            }
            return sb.toString();
        }
        if (ip.contains(":") && ip.matches("[0-9a-fA-F:]+")) return ip.toLowerCase(Locale.ROOT);
        return null;
    }

    static String normalizeSeverity(String s) {
        if (s == null) return null;
        String t = s.trim();
        return switch (t.toLowerCase(Locale.ROOT)) {
            case "urgent", "critical" -> "5";
            case "high", "important" -> "4";
            case "medium", "moderate" -> "3";
            case "low" -> "2";
            case "minimal", "info" -> "1";
            default -> t;
        };
    }

    private static String joinCves(List<String> rec) {
        Set<String> found = new TreeSet<>();
        for (String v : rec) {
            if (v == null) continue;
            Matcher m = CVE.matcher(v);
            while (m.find()) found.add(m.group().toUpperCase(Locale.ROOT));
            if (found.size() > 200) break;
        }
        return String.join(", ", found);
    }

    private static Map<String, Integer> index(List<String> headers) {
        Map<String, Integer> m = new HashMap<>();
        for (int i = 0; i < headers.size(); i++) m.putIfAbsent(norm(headers.get(i)), i);
        return m;
    }

    private static Integer first(Map<String, Integer> idx, List<String> aliases) {
        for (String a : aliases) if (idx.containsKey(a)) return idx.get(a);
        return null;
    }

    private static List<Integer> all(Map<String, Integer> idx, List<String> aliases) {
        List<Integer> out = new ArrayList<>();
        for (String a : aliases) if (idx.containsKey(a)) out.add(idx.get(a));
        return out;
    }

    private static String get(List<String> rec, Integer col) {
        if (col == null || col >= rec.size()) return null;
        String v = rec.get(col);
        if (v == null) return null;
        v = v.trim();
        return v.isEmpty() || v.equals("-") || v.equals("'-") ? null : v; // "'-" is how a dash is typed in Excel
    }

    private static String lower(String s) { return s == null ? "" : s.trim().toLowerCase(Locale.ROOT); }

    /** Lower case, no accents, "_" and "-" as spaces, so IP_Address and "Last-Detected" are recognised too. */
    static String norm(String s) {
        if (s == null) return "";
        String t = Normalizer.normalize(s.replace("\uFEFF", ""), Normalizer.Form.NFD).replaceAll("\\p{M}", "").replace('\u2019', '\'');
        return t.trim().toLowerCase(Locale.ROOT).replaceAll("[\\s_-]+", " ").trim();
    }
}

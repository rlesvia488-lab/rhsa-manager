package com.rhsa.manager.fleet;

import com.rhsa.manager.domain.Host;
import com.rhsa.manager.repo.HostRepository;
import com.rhsa.manager.settings.AppSetting;
import com.rhsa.manager.settings.AppSettingRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Works out which trigram and environment a VM belongs to. First match wins, for each of the two on its own:
 * set by hand, a column in the weekly file, a Qualys tag, then the host name rules from the Settings page.
 */
@Service
public class PlacementService {
    public static final String RULES = "placement.hostname-rules";
    static final String ENV = "prd|prod|production|ppr|ppd|pprd|pprod|preprod|preproduction|pre|rec|rct|recette|uat|qua|qlf|qualif|qal|int|integ|integration|dev|developpement|development|tst|test|hml|homol|stg|staging|sbx|sandbox|drp|pra|for|formation";
    private static final String E = "(?<env>prd|prod|ppr|ppd|pprd|pprod|preprod|pre|rec|rct|uat|qua|qlf|qal|int|dev|tst|test|hml|stg|sbx|drp|pra)";
    /** Common ways to name servers: abc-prd-web01, prd-abc-web01, abcprd01, srvabcprd01, pabclx001 */
    public static final List<String> DEFAULT_RULES = List.of(
            "^(?<trigram>[a-z][a-z0-9]{2})[-_.]" + E + "(?![a-z])",
            "^" + E + "[-_.](?<trigram>[a-z][a-z0-9]{2})(?![a-z])",
            "^(?<trigram>[a-z][a-z0-9]{2})" + E + "(?![a-z])",
            "^(?<env>[pdhruit])(?<trigram>[a-z][a-z0-9]{2})lx[a-z]?\\d",
            "[-_.](?<trigram>[a-z][a-z0-9]{2})[-_.]" + E + "(?![a-z])");
    private static final Map<String, String> ENV_NAMES = new HashMap<>();
    static {
        env("PRD", "prd prod production p");
        env("PPR", "ppr ppd pprd pprod preprod preproduction pre");
        env("HML", "hml homol homologation h");
        env("REC", "rec rct recette r");
        env("UAT", "uat u");
        env("QUA", "qua qlf qualif qal qualification");
        env("INT", "int integ integration i");
        env("TST", "tst test testing t");
        env("DEV", "dev developpement development d");
        env("STG", "stg staging");
        env("SBX", "sbx sandbox");
        env("DRP", "drp pra dr");
    }
    private static void env(String name, String aliases) { for (String a : aliases.split(" ")) ENV_NAMES.put(a, name); }

    private final AppSettingRepository settings;
    private final HostRepository hosts;
    private volatile List<Pattern> rules;

    public PlacementService(AppSettingRepository settings, HostRepository hosts) {
        this.settings = settings;
        this.hosts = hosts;
    }

    public record Place(String trigram, String env) {}

    public static String envName(String raw) {
        if (raw == null || raw.isBlank()) return null;
        String k = java.text.Normalizer.normalize(raw.trim(), java.text.Normalizer.Form.NFD).replaceAll("[\\p{M}\\s_-]", "").toLowerCase(Locale.ROOT);
        return cut(ENV_NAMES.getOrDefault(k, raw.trim().toUpperCase(Locale.ROOT)));
    }

    public static String trigramName(String raw) { return raw == null || raw.isBlank() ? null : cut(raw.trim().toUpperCase(Locale.ROOT)); }

    private static String cut(String s) { return s.length() > 32 ? s.substring(0, 32) : s; }

    public List<String> ruleText() {
        return settings.findById(RULES).map(s -> s.value.lines().map(String::trim).filter(l -> !l.isEmpty()).toList()).orElse(DEFAULT_RULES);
    }

    private List<Pattern> rules() {
        List<Pattern> r = rules;
        if (r == null) rules = r = compile(ruleText());
        return r;
    }

    public static List<Pattern> compile(List<String> lines) {
        List<Pattern> out = new ArrayList<>();
        for (String l : lines) {
            Pattern p;
            try { p = Pattern.compile(l, Pattern.CASE_INSENSITIVE); } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("Rule \"" + l + "\" is not valid: " + e.getDescription());
            }
            Set<String> g = p.namedGroups().keySet();
            if (!g.contains("trigram") && !g.contains("env")) {
                throw new IllegalArgumentException("Rule \"" + l + "\" needs a (?<trigram>...) or (?<env>...) part");
            }
            out.add(p);
        }
        return out;
    }

    public static Place fromHostname(String hostname, List<Pattern> rules) {
        String tri = null, env = null;
        if (hostname != null) {
            String h = hostname.toLowerCase(Locale.ROOT).trim();
            for (Pattern p : rules) {
                Matcher m = p.matcher(h);
                if (!m.find()) continue;
                Set<String> g = p.namedGroups().keySet();
                if (tri == null && g.contains("trigram")) tri = trigramName(m.group("trigram"));
                if (env == null && g.contains("env")) env = envName(m.group("env"));
                if (tri != null && env != null) break;
            }
        }
        return new Place(tri, env);
    }

    /** Tags such as "ENV:PROD", "trigram=ABC" or simply "PROD". */
    static Place fromTags(String tags) {
        String tri = null, env = null;
        if (tags != null) for (String t : tags.split("[,;|\\n]")) {
            String s = t.trim();
            Matcher m = Pattern.compile("(?i)^(trigram(?:me)?|tri|app(?:lication)?[ _-]?(?:code|id)?)\\s*[:=_-]\\s*([a-z0-9]{2,6})$").matcher(s);
            if (tri == null && m.matches()) tri = trigramName(m.group(2));
            m = Pattern.compile("(?i)^env(?:ironn?ement|ironment)?\\s*[:=_-]\\s*(.+)$").matcher(s);
            if (env == null && m.matches()) env = envName(m.group(1));
            else if (env == null && s.matches("(?i)" + ENV)) env = envName(s);
        }
        return new Place(tri, env);
    }

    /** fileTrigram, fileEnv and tags come from the weekly file and may be null. */
    public void place(Host h, String fileTrigram, String fileEnv, String tags) {
        if ("MANUAL".equals(h.placementSource)) return;
        Place tag = fromTags(tags), name = fromHostname(h.hostname, rules());
        String t = trigramName(fileTrigram), e = envName(fileEnv);
        boolean file = t != null || e != null || tag.trigram() != null || tag.env() != null;
        if (t == null) t = tag.trigram();
        if (e == null) e = tag.env();
        if (!file && "EXCEL".equals(h.placementSource)) return; // an earlier file said so; do not fall back to guessing
        if (t == null) t = name.trigram();
        if (e == null) e = name.env();
        h.trigram = t;
        h.env = e;
        h.placementSource = file ? "EXCEL" : t != null || e != null ? "HOSTNAME" : null;
    }

    public record Preview(int matched, int total, List<Map<String, String>> examples) {}

    public Preview preview(List<String> lines) {
        List<Pattern> p = compile(lines);
        int ok = 0, total = 0;
        List<Map<String, String>> ex = new ArrayList<>(), miss = new ArrayList<>();
        for (Host h : hosts.findAll()) {
            total++;
            Place x = fromHostname(h.hostname, p);
            boolean full = x.trigram() != null && x.env() != null;
            if (full) ok++;
            List<Map<String, String>> to = full ? ex : miss;
            if (to.size() < (full ? 8 : 12)) to.add(Map.of("hostname", h.hostname == null ? h.ip : h.hostname, "trigram", x.trigram() == null ? "" : x.trigram(), "env", x.env() == null ? "" : x.env()));
        }
        miss.addAll(ex);
        return new Preview(ok, total, miss);
    }

    @Transactional
    public int saveRules(List<String> lines) {
        compile(lines);
        AppSetting s = settings.findById(RULES).orElseGet(AppSetting::new);
        s.name = RULES;
        s.value = String.join("\n", lines);
        settings.save(s);
        rules = null;
        int changed = 0;
        for (Host h : hosts.findAll()) {
            String was = h.trigram + "/" + h.env;
            place(h, null, null, null);
            if (!was.equals(h.trigram + "/" + h.env)) changed++;
        }
        return changed;
    }

    /** For databases from before trigrams existed. */
    @Transactional
    public void fillMissing() {
        for (Host h : hosts.findAll()) if (h.placementSource == null) place(h, null, null, null);
    }
}

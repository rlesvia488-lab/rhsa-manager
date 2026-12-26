package com.rhsa.manager.rules;

import com.rhsa.manager.domain.Finding;
import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Finds which component and version fixes a finding that has no RHSA. */
@Service
public class RuleService {

    /** complete = the specs cover the whole finding, so passing all of them proves it is fixed. */
    public record Match(List<Spec> specs, boolean complete, String missing) {}

    public record Spec(List<String> components, List<String> fixes, String source) {}

    public static final String BUILT_IN = "built in";
    private static final Pattern PRIOR = Pattern.compile("(?i)(?:prior to|before|earlier than|less than|<)\\s*(?:version\\s*)?(.{0,120})");
    private static final Pattern VER = Pattern.compile("(?<![\\w.])v?(\\d+(?:\\.\\d+){1,3})(?![\\w])");
    private static final Pattern CVE = Pattern.compile("CVE-\\d{4}-\\d{4,7}");

    private final FixRuleRepository repo;
    private volatile List<FixRule> cache;

    public RuleService(FixRuleRepository repo) { this.repo = repo; }

    /** Widely published fixes, added once. They can be edited or deleted like any other rule. */
    @PostConstruct
    void seed() {
        if (repo.count() > 0) return;
        String[][] seed = {
                {"CVE-2021-44228", "log4j-core", "2.3.1, 2.12.2, 2.15.0", "Log4Shell"},
                {"CVE-2021-45046", "log4j-core", "2.3.1, 2.12.2, 2.16.0", "Log4j follow-up fix"},
                {"CVE-2021-45105", "log4j-core", "2.3.1, 2.12.3, 2.17.0", "Log4j denial of service"},
                {"CVE-2021-44832", "log4j-core", "2.3.2, 2.12.4, 2.17.1", "Log4j JDBC appender"},
                {"CVE-2022-22965", "spring-beans", "5.2.20, 5.3.18", "Spring4Shell"},
                {"CVE-2022-22963", "spring-cloud-function-context", "3.1.7, 3.2.3", "Spring Cloud Function"},
                {"CVE-2022-42889", "commons-text", "1.10.0", "Text4Shell"},
                {"CVE-2021-41773", "apache-httpd", "2.4.50", "httpd path traversal"},
                {"CVE-2021-42013", "apache-httpd", "2.4.51", "httpd path traversal, second fix"},
                {"CVE-2025-24813", "tomcat, tomcat-embed-core", "9.0.99, 10.1.35, 11.0.3", "Tomcat partial PUT"},
        };
        for (String[] s : seed) {
            FixRule r = new FixRule();
            r.cve = s[0];
            r.component = s[1];
            r.fixedVersions = s[2];
            r.note = s[3];
            r.createdBy = BUILT_IN;
            repo.save(r);
        }
    }

    public void changed() { cache = null; }

    public List<FixRule> all() {
        List<FixRule> c = cache;
        if (c == null) cache = c = List.copyOf(repo.findAll());
        return c;
    }

    public static List<String> list(String s) {
        return Arrays.stream(s.split("[,;\\s]+")).map(String::trim).filter(x -> !x.isEmpty()).toList();
    }

    /** Null when nothing is known about this finding. */
    public Match match(Finding f) {
        List<FixRule> rules = all();
        List<Spec> byQid = rules.stream().filter(r -> r.qid != null && r.qid.equals(f.qid)).map(r -> spec(r, "rule for QID " + r.qid)).toList();
        if (!byQid.isEmpty()) return new Match(byQid, true, null);

        Set<String> cves = new TreeSet<>();
        if (f.advisory.cves != null) {
            Matcher m = CVE.matcher(f.advisory.cves);
            while (m.find()) cves.add(m.group());
        }
        List<Spec> byCve = new ArrayList<>();
        Set<String> uncovered = new TreeSet<>(cves);
        for (FixRule r : rules) {
            if (r.cve != null && cves.contains(r.cve)) {
                byCve.add(spec(r, "rule for " + r.cve));
                uncovered.remove(r.cve);
            }
        }
        Spec title = fromTitle(f.title);
        if (title != null) return new Match(byCve.isEmpty() ? List.of(title) : concat(byCve, title), true, null);
        if (byCve.isEmpty()) return null;
        return new Match(byCve, uncovered.isEmpty(), uncovered.isEmpty() ? null : String.join(", ", uncovered));
    }

    private static List<Spec> concat(List<Spec> l, Spec s) {
        List<Spec> r = new ArrayList<>(l);
        r.add(s);
        return r;
    }

    private static Spec spec(FixRule r, String source) { return new Spec(list(r.component), list(r.fixedVersions), source); }

    /** "Apache HTTP Server Prior to 2.4.62 Multiple Vulnerabilities" says both the product and the fixed version. */
    static Spec fromTitle(String title) {
        if (title == null) return null;
        String t = title.toLowerCase(Locale.ROOT);
        List<String> comp;
        if (t.contains("wso2")) return null; // needs an update level, which titles do not give
        else if (t.contains("tomcat")) comp = List.of("tomcat", "tomcat-embed-core");
        else if (t.contains("log4j")) comp = List.of("log4j-core");
        else if (t.contains("spring boot")) comp = List.of("spring-boot");
        else if (t.contains("spring security")) comp = List.of("spring-security-core");
        else if (t.contains("spring framework")) comp = List.of("spring-core");
        else if (t.contains("apache http") || t.contains("httpd")) comp = List.of("apache-httpd");
        else return null;
        Matcher m = PRIOR.matcher(title);
        if (!m.find()) return null;
        List<String> fixes = new ArrayList<>();
        Matcher v = VER.matcher(m.group(1));
        while (v.find()) if (!fixes.contains(v.group(1))) fixes.add(v.group(1));
        return fixes.isEmpty() ? null : new Spec(comp, fixes, "Qualys title");
    }
}

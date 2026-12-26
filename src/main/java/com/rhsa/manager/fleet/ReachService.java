package com.rhsa.manager.fleet;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rhsa.manager.config.AppProperties;
import com.rhsa.manager.domain.*;
import com.rhsa.manager.manual.ManualService;
import com.rhsa.manager.repo.FindingRepository;
import com.rhsa.manager.repo.HostRepository;
import com.rhsa.manager.settings.AppSetting;
import com.rhsa.manager.settings.AppSettingRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Which servers the app may try over SSH. Some have no key: a person logs in to them. Those are never contacted
 * and go to the manual checks as soon as a weekly file names them.
 */
@Service
public class ReachService {
    private static final String KEY = "ssh.rule";
    private static final ObjectMapper JSON = new ObjectMapper();
    /** ip-10-1-2-3, 10-1-2-3, vm_10_1_2_3: a name that only repeats the address */
    private static final Pattern IP_NAME = Pattern.compile("(?:[a-z]{1,8}[-_]?)?\\d{1,3}(?:[-_]\\d{1,3}){3}");
    private static final Set<ManualReason> ACCESS = EnumSet.of(ManualReason.NO_KEY_ACCESS, ManualReason.UNREACHABLE, ManualReason.NO_SUDO, ManualReason.HOST_KEY_MISMATCH,
            ManualReason.VERIFY_FAILED, ManualReason.PATCH_FAILED, ManualReason.ADVISORY_UNKNOWN);

    /** named: servers with a real name are checked by a person. byHand / ssh: names or addresses, * allowed; ssh wins. */
    public record Rule(boolean named, List<String> byHand, List<String> ssh) {}
    public record Example(String name, String ip, String why) {}
    public record Preview(int byHand, int ssh, List<Example> examples) {}

    private final AppSettingRepository settings;
    private final AppProperties props;
    private final HostRepository hosts;
    private final FindingRepository findings;
    private final ManualService manual;
    private volatile Rule rule;

    public ReachService(AppSettingRepository settings, AppProperties props, HostRepository hosts, FindingRepository findings, ManualService manual) {
        this.settings = settings;
        this.props = props;
        this.hosts = hosts;
        this.findings = findings;
        this.manual = manual;
    }

    public Rule rule() {
        Rule r = rule;
        if (r == null) {
            try {
                AppSetting s = settings.findById(KEY).orElse(null);
                r = s == null ? new Rule(props.getSsh().isNamedServersByHand(), List.of(), List.of()) : JSON.readValue(s.value, Rule.class);
            } catch (JsonProcessingException e) {
                throw new IllegalStateException("The SSH access rule in the database cannot be read", e);
            }
            rule = r;
        }
        return r;
    }

    /** Null = check over SSH. Otherwise the reason why a person has to do it. */
    public String why(Host h) { return why(h, rule()); }

    static String why(Host h, Rule r) {
        if ("SSH".equals(h.sshMode)) return null;
        if ("MANUAL".equals(h.sshMode)) return "Set by hand on the page of this server";
        if (matches(h, r.ssh())) return null;
        if (matches(h, r.byHand())) return "On the list of servers without SSH access";
        return r.named() && named(h.hostname) ? "The host name has letters: these servers have no SSH key" : null;
    }

    /** True for a real name such as pabclx01, false for ip-10-1-2-3.example, 10.1.2.3 or no name at all. */
    static boolean named(String hostname) {
        if (hostname == null || hostname.isBlank()) return false;
        String n = hostname.trim().toLowerCase(Locale.ROOT);
        if (n.matches("\\d{1,3}(\\.\\d{1,3}){3}") || n.contains(":")) return false;
        String first = n.split("\\.", 2)[0];
        return first.matches(".*[a-z].*") && !IP_NAME.matcher(first).matches();
    }

    private static boolean matches(Host h, List<String> patterns) {
        for (String p : patterns) {
            Pattern x = Pattern.compile(Arrays.stream(p.toLowerCase(Locale.ROOT).split("\\*", -1)).map(Pattern::quote).collect(Collectors.joining(".*")));
            if (x.matcher(h.ip).matches()) return true;
            if (h.hostname != null && (x.matcher(h.hostname.toLowerCase(Locale.ROOT)).matches() || x.matcher(h.hostname.toLowerCase(Locale.ROOT).split("\\.", 2)[0]).matches())) return true;
        }
        return false;
    }

    /**
     * Puts a server where the rule says. inFile: a weekly file just named it, so a task that was closed opens again when something is still open.
     * Returns true when a person has to check it.
     */
    @Transactional
    public boolean apply(Host h, List<Finding> known, boolean inFile) {
        String why = why(h);
        h.byHand = why;
        if (why == null) {
            if (h.accessStatus == AccessStatus.MANUAL_ONLY) {
                h.accessStatus = AccessStatus.UNKNOWN;
                manual.autoResolve(h, EnumSet.of(ManualReason.NO_SSH), "This server is checked over SSH now");
            }
            hosts.save(h);
            return false;
        }
        if (h.accessStatus != AccessStatus.MANUAL_ONLY) {
            h.accessStatus = AccessStatus.MANUAL_ONLY;
            h.workingKey = null;
            h.lastError = null;
            manual.autoResolve(h, ACCESS, "This server is checked by a person now");
        }
        hosts.save(h);
        List<Finding> open = known.stream().filter(f -> !f.status.isClosed() && f.status != FindingStatus.EXCEPTION)
                .sorted(Comparator.comparing((Finding f) -> f.severity == null ? "" : f.severity).reversed().thenComparing(f -> f.advisory.rhsaId)).toList();
        if (open.isEmpty()) manual.autoResolve(h, EnumSet.of(ManualReason.NO_SSH), "Nothing is open on this server any more");
        else manual.noSsh(h, why + ".\n" + open.size() + (open.size() == 1 ? " vulnerability" : " vulnerabilities") + " to check: "
                + open.stream().limit(60).map(f -> f.advisory.rhsaId).collect(Collectors.joining(", ")) + (open.size() > 60 ? " ..." : ""), inFile);
        return true;
    }

    public Preview preview(Rule r) {
        Rule c = clean(r);
        int by = 0, ssh = 0;
        List<Example> a = new ArrayList<>(), b = new ArrayList<>();
        for (Host h : hosts.findAll()) {
            String why = why(h, c);
            if (why != null) by++; else ssh++;
            List<Example> to = why != null ? a : b;
            if (to.size() < 8) to.add(new Example(h.hostname == null ? h.ip : h.hostname, h.ip, why));
        }
        a.addAll(b);
        return new Preview(by, ssh, a);
    }

    @Transactional
    public Preview save(Rule r) {
        Rule c = clean(r);
        AppSetting s = settings.findById(KEY).orElseGet(AppSetting::new);
        s.name = KEY;
        try { s.value = JSON.writeValueAsString(c); } catch (JsonProcessingException e) { throw new IllegalArgumentException(e.getMessage()); }
        if (s.value.length() > 8000) throw new IllegalArgumentException("The lists are too long");
        settings.save(s);
        rule = c;
        applyAll();
        return preview(c);
    }

    @Transactional
    public void applyAll() {
        Map<Long, List<Finding>> per = findings.findAll().stream().collect(Collectors.groupingBy(f -> f.host.id));
        for (Host h : hosts.findAll()) {
            boolean was = h.accessStatus == AccessStatus.MANUAL_ONLY;
            if (was || why(h) != null) apply(h, per.getOrDefault(h.id, List.of()), !was);
        }
    }

    private static Rule clean(Rule r) { return new Rule(r.named(), list(r.byHand()), list(r.ssh())); }

    private static List<String> list(List<String> l) {
        List<String> out = l == null ? List.of() : l.stream().filter(Objects::nonNull).map(String::trim).filter(x -> !x.isEmpty()).distinct().toList();
        for (String x : out) if (!x.matches("[A-Za-z0-9*._:-]{1,200}") || x.replace("*", "").isEmpty()) throw new IllegalArgumentException("\"" + x + "\" is not a host name or address (* stands for anything)");
        return out;
    }
}

package com.rhsa.manager.web;

import com.rhsa.manager.audit.AuditService;
import com.rhsa.manager.catalog.CatalogImport;
import com.rhsa.manager.catalog.CatalogService;
import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.jobs.JobOrchestrator;
import com.rhsa.manager.repo.FindingRepository;
import com.rhsa.manager.rules.AppVersion;
import com.rhsa.manager.rules.FixRule;
import com.rhsa.manager.rules.FixRuleRepository;
import com.rhsa.manager.rules.RuleService;
import com.rhsa.manager.web.Dtos.*;
import org.springframework.http.HttpStatus;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;

/** The data that replaces internet access: Red Hat's fix versions and the application fix rules. */
@RestController
@RequestMapping("/api")
public class OfflineDataController {
    private final CatalogService catalog;
    private final FixRuleRepository repo;
    private final RuleService rules;
    private final FindingRepository findings;
    private final JobOrchestrator jobs;
    private final AuditService audit;

    public OfflineDataController(CatalogService catalog, FixRuleRepository repo, RuleService rules, FindingRepository findings,
                                 JobOrchestrator jobs, AuditService audit) {
        this.catalog = catalog;
        this.repo = repo;
        this.rules = rules;
        this.findings = findings;
        this.jobs = jobs;
        this.audit = audit;
    }

    @GetMapping("/catalog")
    public CatalogDto catalog() {
        return new CatalogDto(catalog.totals(), catalog.history().stream().limit(20).map(CatalogImportDto::of).toList());
    }

    @PostMapping("/catalog")
    public CatalogImportDto upload(@RequestParam("file") MultipartFile file) {
        String name = Optional.ofNullable(file.getOriginalFilename()).map(n -> Path.of(n).getFileName().toString()).orElse("");
        if (!CatalogService.isCatalogFile(name)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Expected a Red Hat file: rhel-N.oval.xml.bz2, or CSAF as .json or .zip");
        }
        try (InputStream in = file.getInputStream()) {
            CatalogImport c = jobs.importCatalog(in, name, AuditService.currentUser());
            audit.record("CATALOG_IMPORT", name, c.advisories + " advisories, sha256 " + c.sha256);
            return CatalogImportDto.of(c);
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        }
    }

    @GetMapping("/rules")
    public List<RuleDto> list() {
        return rules.all().stream().sorted(Comparator.comparing((FixRule r) -> r.id).reversed()).map(RuleDto::of).toList();
    }

    /** Finding types that stay in review because nobody has said yet which version fixes them. */
    @GetMapping("/rules/missing")
    @Transactional(readOnly = true)
    public List<MissingRule> missing() {
        Map<String, List<Finding>> byQid = findings.appFindingsInReview().stream().filter(f -> f.qid != null && needsRule(f))
                .collect(Collectors.groupingBy(f -> f.qid, TreeMap::new, Collectors.toList()));
        return byQid.entrySet().stream().map(e -> {
            Finding f = e.getValue().get(0);
            return new MissingRule(e.getKey(), f.title, f.cat().name(), f.severity, f.advisory.cves,
                    e.getValue().stream().map(x -> x.host.id).distinct().count(), f.scanResult, f.evidence);
        }).sorted(Comparator.comparingLong(MissingRule::servers).reversed()).toList();
    }

    private boolean needsRule(Finding f) {
        RuleService.Match m = rules.match(f);
        return m == null || !m.complete();
    }

    @PostMapping("/rules")
    public Message create(@RequestBody RuleUpdate u) { return save(new FixRule(), u); }

    @PutMapping("/rules/{id}")
    public Message update(@PathVariable Long id, @RequestBody RuleUpdate u) {
        return save(repo.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND)), u);
    }

    @DeleteMapping("/rules/{id}")
    public void delete(@PathVariable Long id) {
        FixRule r = repo.findById(id).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
        repo.delete(r);
        rules.changed();
        audit.record("RULE_DELETE", key(r), r.component + " " + r.fixedVersions);
    }

    private Message save(FixRule r, RuleUpdate u) {
        String qid = blank(u.qid()), cve = blank(u.cve());
        if (cve != null) cve = cve.toUpperCase(Locale.ROOT);
        if ((qid == null) == (cve == null)) bad("Give either a QID or a CVE");
        if (qid != null && !qid.matches("\\d{1,12}")) bad("A QID is a number");
        if (cve != null && !cve.matches("CVE-\\d{4}-\\d{4,7}")) bad("A CVE looks like CVE-2024-38816");
        List<String> comps = RuleService.list(Objects.toString(u.component(), ""));
        if (comps.isEmpty() || comps.stream().anyMatch(c -> !c.matches("[A-Za-z0-9._*+-]+") || c.matches("\\*+"))) bad("Component names look like spring-webmvc or wso2am");
        List<String> vers = RuleService.list(Objects.toString(u.fixedVersions(), ""));
        if (vers.isEmpty() || vers.stream().anyMatch(v -> !AppVersion.valid(v))) bad("Fixed versions look like 5.3.39, 6.0.23, 6.1.12");
        r.qid = qid;
        r.cve = cve;
        r.component = String.join(", ", comps);
        r.fixedVersions = String.join(", ", vers);
        r.note = blank(u.note());
        r.createdBy = AuditService.currentUser();
        repo.save(r);
        rules.changed();
        audit.record("RULE_SAVE", key(r), r.component + " fixed in " + r.fixedVersions);
        Set<Long> hosts = findings.appFindingsInReview().stream()
                .filter(f -> Objects.equals(f.qid, r.qid) || (r.cve != null && f.advisory.cves != null && f.advisory.cves.contains(r.cve)))
                .map(f -> f.host.id).collect(Collectors.toCollection(TreeSet::new));
        if (hosts.isEmpty()) return new Message("Rule saved");
        return new Message(jobs.startVerify(hosts, "rule for " + key(r))
                ? "Rule saved. Checking " + hosts.size() + " server(s) again."
                : "Rule saved. Another job is running; " + hosts.size() + " server(s) are checked with the next run.");
    }

    private static String key(FixRule r) { return r.qid != null ? "QID " + r.qid : r.cve; }
    private static String blank(String s) { return s == null || s.isBlank() ? null : s.trim(); }
    private static void bad(String m) { throw new ResponseStatusException(HttpStatus.BAD_REQUEST, m); }
}

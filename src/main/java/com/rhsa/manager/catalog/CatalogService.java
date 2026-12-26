package com.rhsa.manager.catalog;

import com.rhsa.manager.rpm.Requirement;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.*;

/** The offline copy of Red Hat's "which version fixes this advisory" data. */
@Service
public class CatalogService {
    private static final Logger log = LoggerFactory.getLogger(CatalogService.class);
    private final AdvisoryFixRepository fixes;
    private final CatalogImportRepository imports;
    private final CatalogParser parser = new CatalogParser();

    public CatalogService(AdvisoryFixRepository fixes, CatalogImportRepository imports) {
        this.fixes = fixes;
        this.imports = imports;
    }

    public static boolean isCatalogFile(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        return n.endsWith(".oval.xml") || n.endsWith(".oval.xml.bz2") || n.endsWith(".json") || n.endsWith(".zip");
    }

    @Transactional
    public CatalogImport importFile(String fileName, InputStream in, String user) throws IOException {
        MessageDigest md;
        try { md = MessageDigest.getInstance("SHA-256"); } catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        Map<String, CatalogParser.Entry> entries = new LinkedHashMap<>();
        // The XML reader closes its input at the end; the checksum still needs the rest of the file.
        DigestInputStream din = new DigestInputStream(in, md) {
            @Override public void close() { }
        };
        parser.parse(fileName, din, e -> entries.put(e.rhsaId() + "|" + e.major(), e));
        din.transferTo(java.io.OutputStream.nullOutputStream()); // the checksum covers the whole file
        if (entries.isEmpty()) throw new IOException("No RHSA advisories were found in " + fileName);

        Map<Integer, List<CatalogParser.Entry>> byMajor = new TreeMap<>();
        entries.values().forEach(e -> byMajor.computeIfAbsent(e.major(), k -> new ArrayList<>()).add(e));
        byMajor.forEach((major, list) -> {
            Map<String, AdvisoryFix> known = new HashMap<>();
            for (AdvisoryFix f : fixes.findByMajor(major)) known.put(f.rhsaId, f);
            List<AdvisoryFix> save = new ArrayList<>();
            for (CatalogParser.Entry e : list) {
                AdvisoryFix f = known.computeIfAbsent(e.rhsaId(), k -> new AdvisoryFix());
                f.rhsaId = e.rhsaId();
                f.major = major;
                f.title = e.title() == null || e.title().length() <= 500 ? e.title() : e.title().substring(0, 500);
                f.severity = e.severity();
                f.packages = Requirement.encode(e.packages());
                save.add(f);
            }
            fixes.saveAll(save);
        });
        CatalogImport ci = new CatalogImport();
        ci.fileName = fileName;
        ci.importedBy = user;
        ci.advisories = entries.size();
        ci.newest = entries.values().stream().map(CatalogParser.Entry::rhsaId).max(Comparator.naturalOrder()).orElse(null);
        ci.sha256 = HexFormat.of().formatHex(md.digest());
        log.info("Red Hat data {}: {} advisories, newest {}", fileName, ci.advisories, ci.newest);
        return imports.save(ci);
    }

    /** RHEL release -> number of advisories loaded */
    @Transactional(readOnly = true)
    public Map<Integer, Long> totals() {
        Map<Integer, Long> m = new TreeMap<>();
        for (Object[] r : fixes.totals()) m.put(((Number) r[0]).intValue(), ((Number) r[1]).longValue());
        return m;
    }

    public List<CatalogImport> history() { return imports.findAll(org.springframework.data.domain.Sort.by("importedAt").descending()); }

    /** Fixed versions for these advisories on this RHEL release. Unknown advisories are absent. */
    @Transactional(readOnly = true)
    public Map<String, List<Requirement>> requirements(Collection<String> rhsaIds, int major) {
        Map<String, List<Requirement>> out = new HashMap<>();
        if (rhsaIds.isEmpty()) return out;
        for (AdvisoryFix f : fixes.findByMajorAndRhsaIdIn(major, rhsaIds)) out.put(f.rhsaId, Requirement.decode(f.packages));
        return out;
    }
}

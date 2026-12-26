package com.rhsa.manager.proof;

import com.rhsa.manager.domain.Finding;
import com.rhsa.manager.domain.Host;
import com.rhsa.manager.scan.Inventory;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.*;

@Service
public class ProofService {
    public static final String CHECK = "CHECK", PATCH = "PATCH", DECISION = "DECISION";

    private final ProofRepository repo;

    public ProofService(ProofRepository repo) { this.repo = repo; }

    public Map<Long, ProofRecord> latestForHost(Long hostId) {
        Map<Long, ProofRecord> m = new HashMap<>();
        for (ProofRecord p : repo.latestForHost(hostId)) m.put(p.findingId, p);
        return m;
    }

    public List<ProofRecord> history(Long findingId) { return repo.findByFindingIdOrderByIdAsc(findingId); }

    /** Adds a check result, unless the last record already says exactly the same for the same build of the VM. */
    public ProofRecord check(Finding f, Host h, ProofRecord last, String verdict, String method, String content, String server) {
        String c = cut(content);
        if (last != null && CHECK.equals(last.kind) && Objects.equals(last.verdict, verdict) && Objects.equals(last.buildId, h.buildId)
                && Objects.equals(last.method, method) && Objects.equals(last.content, c)) return last;
        return add(f, h, last, CHECK, verdict, method, c, server);
    }

    public ProofRecord add(Finding f, Host h, ProofRecord last, String kind, String verdict, String method, String content, String server) {
        ProofRecord p = new ProofRecord();
        p.findingId = f.id;
        p.hostId = h.id;
        p.kind = kind;
        p.verdict = verdict;
        p.method = method;
        p.at = Instant.now().truncatedTo(ChronoUnit.MILLIS); // stored exactly, so the hash can be recomputed
        p.server = server;
        p.buildId = h.buildId;
        p.content = cut(content);
        p.prevHash = last == null ? "" : last.hash;
        p.hash = hash(p);
        return repo.save(p);
    }

    public ProofRecord decision(Finding f, String verdict, String user, String text) {
        ProofRecord last = repo.findFirstByFindingIdOrderByIdDesc(f.id).orElse(null);
        return add(f, f.host, last, DECISION, verdict, "decided by " + user, text, f.host.ip + (f.host.hostname == null ? "" : " " + f.host.hostname));
    }

    /** True when no record of this finding was changed or removed from the middle. Pass them oldest first. */
    public static boolean intact(List<ProofRecord> records) {
        String prev = "";
        for (ProofRecord p : records) {
            if (!nz(p.prevHash).equals(prev) || !hash(p).equals(p.hash)) return false;
            prev = p.hash;
        }
        return true;
    }

    public static String hash(ProofRecord p) {
        return Inventory.sha(String.join("\u001f", nz(p.prevHash), String.valueOf(p.findingId), String.valueOf(p.hostId), nz(p.kind), nz(p.verdict),
                nz(p.method), String.valueOf(p.at.toEpochMilli()), nz(p.server), nz(p.buildId), nz(p.content)));
    }

    private static String nz(String s) { return s == null ? "" : s; }
    private static String cut(String s) { return s == null || s.length() <= 12000 ? s : s.substring(0, 11980) + "\n...[truncated]"; }
}

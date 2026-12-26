package com.rhsa.manager.live;

import com.rhsa.manager.domain.Host;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/** What the app is doing right now, for the live view. In memory only. */
@Component
public class LiveTracker {
    public record Active(long hostId, String ip, String hostname, String trigram, String env, String job, String step, Instant since) {}
    public record Line(long seq, Instant at, long hostId, String name, String trigram, String env, String text, String kind) {}
    public record Job(Long runId, String type, String trigger, int total, int done, int problems, Instant startedAt) {}
    public record State(Job job, List<Active> active, List<Line> lines, long seq) {}

    private static final int KEEP = 300;
    private final Map<Long, Active> active = new ConcurrentHashMap<>();
    private final Deque<Line> lines = new ArrayDeque<>();
    private long seq;
    private volatile Job job;

    public void jobStarted(Long runId, String type, String trigger, int total) { job = new Job(runId, type, trigger, total, 0, 0, Instant.now()); }

    public synchronized void hostDone(boolean ok) {
        Job j = job;
        if (j != null) job = new Job(j.runId, j.type, j.trigger, j.total, j.done + 1, j.problems + (ok ? 0 : 1), j.startedAt);
    }

    public void jobFinished() { job = null; }

    public void begin(Host h, String jobName) {
        active.put(h.id, new Active(h.id, h.ip, h.hostname, h.trigram, h.env, jobName, "Connecting", Instant.now()));
    }

    /** Does nothing for a host nobody announced with begin(). */
    public void step(Long hostId, String text) {
        Active a = active.computeIfPresent(hostId, (k, x) -> new Active(x.hostId, x.ip, x.hostname, x.trigram, x.env, x.job, text, x.since));
        if (a != null) add(a, text, "step");
    }

    public void end(Long hostId, String text, boolean ok) {
        Active a = active.remove(hostId);
        if (a != null) add(a, text, ok ? "ok" : "problem");
    }

    private synchronized void add(Active a, String text, String kind) {
        lines.addLast(new Line(++seq, Instant.now(), a.hostId, a.hostname == null ? a.ip : a.hostname, a.trigram, a.env, text, kind));
        while (lines.size() > KEEP) lines.removeFirst();
    }

    public State state(long since) {
        List<Line> l;
        long s;
        synchronized (this) { l = lines.stream().filter(x -> x.seq > since).toList(); s = seq; }
        List<Active> a = active.values().stream().sorted(Comparator.comparing(Active::since)).toList();
        return new State(job, a, l, s);
    }
}

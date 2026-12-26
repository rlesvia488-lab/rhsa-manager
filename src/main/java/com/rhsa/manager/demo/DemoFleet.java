package com.rhsa.manager.demo;

import com.rhsa.manager.domain.*;
import com.rhsa.manager.ingest.ImportService;
import com.rhsa.manager.jobs.JobOrchestrator;
import com.rhsa.manager.proof.ProofRecord;
import com.rhsa.manager.proof.ProofRepository;
import com.rhsa.manager.proof.ProofService;
import com.rhsa.manager.repo.*;
import com.rhsa.manager.ssh.*;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.streaming.SXSSFWorkbook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.annotation.Primary;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Demo mode (rhsa.demo=true): a made-up fleet instead of SSH, for showing the app and for training. Never connects to a real
 * server: this bean replaces the SSH connector completely. It only fills an empty database and refuses to touch any other.
 */
@Component
@Primary
@ConditionalOnProperty(name = "rhsa.demo", havingValue = "true")
public class DemoFleet implements SshConnector {
    private static final Logger log = LoggerFactory.getLogger(DemoFleet.class);
    private static final String[][] APPS = {{"PAY", "Payment-Gateway"}, {"CRM", "Customer-Portal"}, {"KYC", "Identity-Checks"}, {"BIL", "Billing-Engine"}, {"LOG", "Logistics-API"},
            {"DWH", "Data-Warehouse"}, {"WEB", "Public-Website"}, {"HRS", "HR-Suite"}, {"MSG", "Message-Bus"}};
    private static final String[] ENVS = {"PRD", "PPR", "HML", "DEV"};
    private static final int[] SIZES = {34, 28, 22, 40, 18, 30, 24, 14, 26};

    private record Vuln(String rhsa, String qid, String what, int sev, String pkg, String[] old, String[] fix, int week) {}
    /** Versions per RHEL major 7, 8, 9. Advisory numbers and versions are made up. */
    private static final List<Vuln> VULNS = List.of(
            v("RHSA-2099:1001", "9900101", "kernel", 4, "kernel", "3.10.0-1160.149.1.el7|4.18.0-553.40.1.el8_10|5.14.0-503.11.1.el9_5", "3.10.0-1160.156.1.el7|4.18.0-553.51.1.el8_10|5.14.0-570.12.1.el9_6", 0),
            v("RHSA-2099:1002", "9900102", "OpenSSL", 4, "openssl", "1:1.0.2k-26.el7_9.1|1:1.1.1k-12.el8_9|1:3.0.7-27.el9", "1:1.0.2k-26.el7_9.2|1:1.1.1k-14.el8_6|1:3.0.7-28.el9_4", 0),
            v("RHSA-2099:1003", "9900103", "glibc", 4, "glibc", "2.17-326.el7_9|2.28-236.el8.7|2.34-100.el9", "2.17-326.el7_9.3|2.28-236.el8_9.13|2.34-100.el9_4.2", 0),
            v("RHSA-2099:1004", "9900104", "sudo", 3, "sudo", "1.8.23-10.el7|1.9.5p2-1.el8_9|1.9.5p2-9.el9", "1.8.23-10.el7_9.3|1.9.5p2-1.el8_9.1|1.9.5p2-10.el9_3", 0),
            v("RHSA-2099:1005", "9900105", "openssh", 5, "openssh", "7.4p1-22.el7_9|8.0p1-19.el8_9.2|8.7p1-34.el9", "7.4p1-23.el7_9|8.0p1-24.el8|8.7p1-38.el9_4.1", 1),
            v("RHSA-2099:1006", "9900106", "libxml2", 3, "libxml2", "2.9.1-6.el7_9.6|2.9.7-18.el8|2.9.13-6.el9", "2.9.1-6.el7_9.7|2.9.7-18.el8_10.1|2.9.13-6.el9_5.1", 1),
            v("RHSA-2099:1007", "9900107", "glib2", 4, "glib2", "2.56.1-12.el7_9|2.56.4-161.el8|2.68.4-14.el9", "2.56.1-13.el7_9|2.56.4-162.el8|2.68.4-14.el9_4.1", 1),
            v("RHSA-2099:1008", "9900108", "python3", 3, "python3", "3.6.8-19.el7_9|3.6.8-56.el8_9|3.9.18-3.el9", "3.6.8-21.el7_9|3.6.8-62.el8_10|3.9.18-3.el9_4.1", 2),
            v("RHSA-2099:1009", "9900109", "expat", 5, "expat", "2.1.0-15.el7_9|2.2.5-11.el8|2.5.0-1.el9", "2.1.0-15.el7_9.1|2.2.5-13.el8_10|2.5.0-2.el9_4", 2));
    private static final String[] RELEASE = {"Red Hat Enterprise Linux Server release 7.9 (Maipo)", "Red Hat Enterprise Linux release 8.10 (Ootpa)", "Red Hat Enterprise Linux release 9.5 (Plow)"};

    private static Vuln v(String id, String qid, String what, int sev, String pkg, String old, String fix, int week) { return new Vuln(id, qid, what, sev, pkg, old.split("\\|"), fix.split("\\|"), week); }

    private static class Vm {
        String ip, name, tri, env, app;
        int os;
        boolean refused, down;
        SimulatedVm sim;
        final Set<String> has = new LinkedHashSet<>();
    }

    private final Map<String, Vm> vms = new ConcurrentHashMap<>();
    private final Random rnd = new Random(42);
    private final HostRepository hosts;
    private final ImportService importer;
    private final JobOrchestrator jobs;
    private final com.rhsa.manager.verify.HostWorker worker;
    private final FindingRepository findings;
    private final ProofRepository proofs;
    private final JdbcTemplate jdbc;
    private volatile boolean slow, ready;
    /** rhsa.demo-scale=5 makes about 1,170 servers instead of 236 */
    @org.springframework.beans.factory.annotation.Value("${rhsa.demo-scale:1}") private int scale;

    public DemoFleet(HostRepository hosts, ImportService importer, @org.springframework.context.annotation.Lazy JobOrchestrator jobs,
                     @org.springframework.context.annotation.Lazy com.rhsa.manager.verify.HostWorker worker, FindingRepository findings, ProofRepository proofs, JdbcTemplate jdbc) {
        this.hosts = hosts;
        this.importer = importer;
        this.jobs = jobs;
        this.worker = worker;
        this.findings = findings;
        this.proofs = proofs;
        this.jdbc = jdbc;
    }

    @Override
    public ConnectAttempt connect(String host, int port, String user, SshKeyRef key) {
        pause(200, 900);
        Vm vm = vms.get(host);
        if (vm == null || vm.down) return ConnectAttempt.fail(SshOutcome.UNREACHABLE, "Connection timed out (demo)");
        if (vm.refused || (key.name().equals("KEY1") && Math.abs(host.hashCode()) % 5 == 0)) return ConnectAttempt.fail(SshOutcome.AUTH_FAILED, "Permission denied (publickey) (demo)");
        return new ConnectAttempt(SshOutcome.SUCCESS, "logged in (demo)", new RemoteSession() {
            @Override public CommandResult exec(String command, Duration timeout) {
                pause(250, command.contains("-y") ? 6000 : 1400);
                return vm.sim.run(command);
            }
            @Override public void close() { }
        });
    }

    private void pause(int min, int max) {
        if (!slow) return;
        try { Thread.sleep(java.util.concurrent.ThreadLocalRandom.current().nextInt(min, max)); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    @EventListener(ApplicationReadyEvent.class)
    public void start() {
        build();
        if (hosts.count() > 0) {
            if (hosts.findByIp(vms.keySet().iterator().next()).isEmpty()) throw new IllegalStateException("Demo mode needs an empty data directory; this one holds real data");
            // A demo database from an earlier start: bring the made-up servers back to the state that was stored
            for (Host h : hosts.findAll()) {
                Vm vm = vms.get(h.ip);
                if (vm == null) continue;
                for (Finding f : findings.findByHost(h)) if (f.status.isClosed() || f.status == FindingStatus.PATCHED_PENDING_REBOOT) vm.has.remove(f.advisory.rhsaId); else vm.has.add(f.advisory.rhsaId);
                for (int build = 0; build < 3; build++) { // the build the server had
                    vm.sim = machine(vm, build);
                    if (h.buildId == null || h.buildId.equals(com.rhsa.manager.scan.Inventory.parse(vm.sim.inventory()).buildId())) break;
                }
            }
            slow = ready = true;
            return;
        }
        Thread t = new Thread(() -> {
            try { fill(); } catch (Exception e) { log.error("Demo data", e); }
            slow = ready = true;
        }, "demo-data");
        t.setDaemon(true);
        t.start();
    }

    private void build() {
        for (int a = 0; a < APPS.length; a++) for (int i = 0; i < Math.min(240, SIZES[a] * scale); i++) {
            Vm vm = new Vm();
            int e = i % 10 < 4 ? 0 : i % 10 < 6 ? 1 : i % 10 < 8 ? 2 : 3;
            vm.tri = APPS[a][0];
            vm.app = APPS[a][1];
            vm.env = ENVS[e];
            vm.os = rnd.nextInt(10) < 3 ? 0 : rnd.nextInt(10) < 6 ? 1 : 2;
            vm.ip = "10." + (20 + a) + "." + (e + 1) + "." + (11 + i);
            // Most servers are named after their address. The ones with a real name have no SSH key and go to the manual checks.
            vm.name = i % 9 == 4 ? "pphd".charAt(e == 1 ? 1 : e) + vm.tri.toLowerCase(Locale.ROOT) + "lx" + String.format("%03d", i + 1) : "ip-" + vm.ip.replace('.', '-') + ".fleet.example";
            vm.refused = rnd.nextInt(40) == 0;
            vm.down = !vm.refused && rnd.nextInt(60) == 0;
            for (Vuln v : VULNS) if (rnd.nextInt(100) < (v.week == 0 ? 52 : v.week == 1 ? 30 : 13)) vm.has.add(v.rhsa);
            vm.sim = machine(vm, 0);
            vms.put(vm.ip, vm);
        }
    }

    private static SimulatedVm machine(Vm vm, int build) {
        Vuln k = VULNS.get(0);
        SimulatedVm s = new SimulatedVm(vm.os + 7, RELEASE[vm.os], vm.ip + "#" + build, (vm.has.contains(k.rhsa) ? k.old : k.fix)[vm.os] + ".x86_64");
        for (Vuln v : VULNS) {
            if (v != k) s.install(v.pkg, (vm.has.contains(v.rhsa) ? v.old : v.fix)[vm.os]);
            s.repo.add(new SimulatedVm.Offer(v.rhsa, v.sev == 3 ? "Moderate" : "Important", v.pkg, v.fix[vm.os]));
        }
        String el = ".el" + (vm.os + 7);
        for (String[] p : new String[][]{{"tzdata", "2025a-1", "2026b-1"}, {"curl", "7.76.1-29", "7.76.1-31"}, {"vim-minimal", "8.2.2637-20", "8.2.2637-22"}, {"NetworkManager", "1.48.10-2", "1.48.10-5"}}) {
            s.install(p[0], p[1] + el);
            if (Math.abs((vm.ip + p[0]).hashCode()) % 3 > 0) s.repo.add(new SimulatedVm.Offer(null, null, p[0], p[2] + el));
        }
        for (int i = 0; i < 120; i++) s.install("lib-demo-" + i, "1." + i + "-1" + el);
        if (Math.abs(vm.ip.hashCode()) % 23 == 0) s.agentRuns = false;
        return s;
    }

    // ------------------------------------------------------------------ three weeks of history

    private void fill() throws Exception {
        log.info("Demo mode: creating three weeks of made-up history for {} servers", vms.size());
        List<Vm> all = vms.values().stream().sorted(Comparator.comparing((Vm v) -> v.ip)).toList();
        Set<String> gone = new HashSet<>();
        for (int week = 0; week < 3; week++) {
            LocalDateTime day = LocalDate.now(ZoneOffset.UTC).minusDays(1).atStartOfDay();
            // Two weeks with one file, then a week that comes as HO, HA and VH
            Map<String, byte[]> files = file(all, week, day, gone, week == 2);
            String month = LocalDate.now(ZoneOffset.UTC).format(java.time.format.DateTimeFormatter.ofPattern("MMyyyy"));
            for (Map.Entry<String, byte[]> f : files.entrySet()) {
                importer.importCsv(f.getValue(), f.getKey().isEmpty() ? "Extraction_Qualys_S" + (50 + week) + ".xlsx" : f.getKey() + "_Vulns_" + month + ".xlsx", "inbox");
            }
            List<Host> list = hosts.findAll();
            each(list, h -> worker.verify(h.id));
            if (week < 2) {
                each(list.stream().filter(h -> rnd.nextInt(10) < ("PRD".equals(h.env) ? 6 : 9)).toList(), h -> {
                    worker.patch(h.id, false);
                    if (rnd.nextInt(10) < 9) vms.get(h.ip).sim.reboot();
                    worker.verify(h.id);
                });
                back(7);
                // The weekend: some VMs are rebuilt from an old template, some lose an update in their repository, one row of servers drops out of the file
                for (Vm vm : all) {
                    if (rnd.nextInt(14) == 0) vm.sim = machine(vm, week + 1);
                    if (rnd.nextInt(30) == 0) vm.sim.repo.removeIf(o -> "RHSA-2099:1003".equals(o.advisory()));
                    if (week == 1 && vm.tri.equals("HRS") && vm.env.equals("DEV")) gone.add(vm.ip);
                }
            }
        }
        log.info("Demo data is ready");
    }

    private static void each(List<Host> l, java.util.function.Consumer<Host> c) { for (Host h : l) c.accept(h); }

    /** Moves everything written so far into the past. */
    private void back(int days) {
        String[][] columns = {{"import_batch", "imported_at", "newest_detection"}, {"finding", "first_seen", "last_seen", "patched_at", "verified_at", "last_checked_at", "last_fixed_at", "first_detected", "last_detected"},
                {"finding_occurrence", "last_detected"}, {"host_event", "at"}, {"alert", "first_at", "last_at", "resolved_at"}, {"host", "last_check_at", "last_access_at", "last_patch_attempt_at", "rebuilt_at", "booted_at", "created_at"},
                {"ssh_attempt", "at"}, {"host_build", "first_seen", "last_seen"}, {"manual_task", "created_at", "updated_at", "resolved_at"}};
        for (String[] t : columns) for (int i = 1; i < t.length; i++) jdbc.update("update " + t[0] + " set " + t[i] + " = " + t[i] + " - interval '" + days + "' day where " + t[i] + " is not null");
        proofs(days);
        for (Vm vm : vms.values()) {
            SimulatedVm s = vm.sim;
            s.booted -= days * 86400L;
            s.rpms.replaceAll(r -> new SimulatedVm.Rpm(r.name(), r.evr(), r.installed() - days * 86400L));
        }
    }

    /** The demo's own proof records get new dates, and with them new hashes. */
    private void proofs(int days) {
        Map<Long, String> last = new HashMap<>();
        for (ProofRecord p : proofs.findAll(org.springframework.data.domain.Sort.by("id"))) {
            p.at = p.at.minus(Duration.ofDays(days));
            p.prevHash = last.getOrDefault(p.findingId, "");
            p.hash = ProofService.hash(p);
            last.put(p.findingId, p.hash);
            proofs.save(p);
        }
    }

    private static final String[] KINDS = {"HO", "HA", "VH"};
    private static String kind(Vuln v) { return v.sev == 5 ? "VH" : Integer.parseInt(v.qid) % 2 == 0 ? "HA" : "HO"; }

    /** One file with everything (key ""), or one per kind. The dice are thrown once, so splitting changes nothing else. */
    private Map<String, byte[]> file(List<Vm> all, int week, LocalDateTime detected, Set<String> gone, boolean split) throws IOException {
        Map<String, byte[]> out = new LinkedHashMap<>();
        long seed = rnd.nextLong();
        for (String k : split ? KINDS : new String[]{""}) out.put(k, file(all, week, detected, gone, k, new Random(seed)));
        return out;
    }

    private byte[] file(List<Vm> all, int week, LocalDateTime detected, Set<String> gone, String only, Random rnd) throws IOException {
        String[] head = "Remediation performal\tTRI\tENV\tAppli\tStatut de Décom\tIFA\tPublished Date\tFirst Detected\tLast Detected\tJours restants\tQID\tTitle\tSeverity\tType Detected\tStatus\tAsset Id\tAsset Name\tunique_id\tPA\tTicket\tAsset IPV4\tSolution\tAsset Tags\tQDS\tCategory\tRTI\tOperating System\tLast Fixed\tLast Reopened\tResults\tType Vul\ttoday".split("\t");
        try (SXSSFWorkbook wb = new SXSSFWorkbook(200); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            CellStyle date = wb.createCellStyle();
            date.setDataFormat(wb.createDataFormat().getFormat("m/d/yyyy h:mm"));
            Sheet s = wb.createSheet("Extraction");
            Row h = s.createRow(0);
            for (int i = 0; i < head.length; i++) h.createCell(i).setCellValue(head[i]);
            int n = 1, asset = 700000000;
            for (Vm vm : all) {
                asset++;
                if (gone.contains(vm.ip)) continue;
                for (Vuln v : VULNS) {
                    if (v.week > week || !vm.has.contains(v.rhsa)) continue;
                    Host known = hosts.findByIp(vm.ip).orElse(null);
                    boolean fixed = known != null && findings.findByHost(known).stream().anyMatch(f -> f.advisory.rhsaId.equals(v.rhsa) && f.status.isClosed());
                    int dice = rnd.nextInt(100);
                    if (fixed && dice < 86) continue;               // the normal case: fixed, so it is gone from the file
                    if (!fixed && week > 0 && dice < 2) continue;   // vanished although nobody fixed it
                    LocalDateTime last = fixed && dice >= 93 ? detected.minusDays(9) : detected; // scanned before the fix
                    LocalDateTime first = detected.minusDays(20 + Math.abs((vm.ip + v.rhsa).hashCode()) % 70 - 7L * week);
                    boolean reopened = !fixed && Math.abs((vm.ip + v.qid).hashCode()) % 40 == 0;
                    Object[] c = {"Linux team", vm.tri, vm.env, vm.app, "Pas de décom Planifié", vm.tri.equals("WEB") ? "Yes" : "No", first.minusDays(1), first, last, 30 - Duration.between(first, detected).toDays(),
                            Integer.parseInt(v.qid), "Red Hat Update for " + v.what + " (" + v.rhsa + ")", v.sev, "Confirmed", "ACTIVE", asset, vm.name, asset + "_" + v.qid, "Not Defined", "No", vm.ip,
                            "Refer to Red Hat security advisory " + v.rhsa + " for updates and patch information.", "Cloud Agent,Scanned in 30-D,Category_Server", v.sev == 5 ? 95 : v.sev == 4 ? 72 : 42, "RedHat",
                            v.sev == 5 ? "Active Attacks,High Lateral Movement,Public Exploit" : v.sev == 4 ? "High Lateral Movement,Public Exploit" : "'-", RELEASE[vm.os].replace(" release", ""),
                            reopened ? first.plusDays(5) : "'-", reopened ? first.plusDays(6) : "'-", "#table cols=\"3\"\nPackage Installed_Version Required_Version\n" + (v.pkg + " " + v.old[vm.os].replaceFirst("^1:", "") + ".x86_64 "
                            + v.fix[vm.os].replaceFirst("^1:", "")).replace("_", "__"), kind(v), detected.plusHours(9)};
                    if (!only.isEmpty() && !only.equals(kind(v))) continue;
                    Row r = s.createRow(n++);
                    for (int i = 0; i < c.length; i++) {
                        Cell x = r.createCell(i);
                        if (c[i] instanceof LocalDateTime d) { x.setCellValue(d); x.setCellStyle(date); } else if (c[i] instanceof Number z) x.setCellValue(z.doubleValue()); else x.setCellValue(c[i].toString());
                    }
                }
            }
            wb.write(out);
            return out.toByteArray();
        }
    }

    // ------------------------------------------------------------------ keep the live view alive

    @Scheduled(fixedDelay = 25_000, initialDelay = 15_000)
    public void activity() {
        if (!ready || jobs.isFleetBusy()) return;
        List<Long> ids = new ArrayList<>(hosts.findAll().stream().map(h -> h.id).toList());
        Collections.shuffle(ids);
        jobs.startVerify(ids.subList(0, Math.min(40, ids.size())), "schedule (demo)");
    }
}

package com.rhsa.manager.ingest;

import com.rhsa.manager.CompanyFile;
import com.rhsa.manager.rpm.Requirement;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CompanyExcelTest {
    private static final LocalDateTime TODAY = LocalDateTime.of(2026, 11, 3, 9, 44);

    static CompanyFile file() {
        return new CompanyFile(TODAY)
                .add("10.1.2.3", "pdemlx001", "DEM", "PRD", "6053108", "RHSA-2026:41235", "kernel", LocalDateTime.of(2026, 7, 21, 0, 0), LocalDateTime.of(2026, 11, 3, 0, 0),
                        "kernel 3.10.0-1160.149.1.el7.x86_64 3.10.0-1160.156.1.el7\nkernel-tools 3.10.0-1160.155.1.el7.x86_64 3.10.0-1160.156.1.el7")
                .add("10.1.2.4", "ip-10-1-2-4.compute.example", "K77", "HML", "243442", "RHSA-2024:2722", "glibc", LocalDateTime.of(2025, 7, 15, 0, 0), LocalDateTime.of(2026, 11, 3, 0, 0),
                        "glibc 2.28-236.el8.7.x86_64 2.28-236.el8_9.13\nglibc-common 2.28-236.el8.7.x86_64 2.28-236.el8_9.13",
                        "Last Fixed", LocalDateTime.of(2026, 7, 18, 0, 0), "Last Reopened", LocalDateTime.of(2026, 7, 19, 20, 52), "PA", "Asked the Satellite team to look", "Ticket", "Oui");
    }

    @Test
    void readsTheTeamsExcelFile() throws Exception { check(new QualysCsvParser().parse(file().xlsx(), QualysCsvParser.Options.defaults())); }

    @Test
    void readsTheSameRowsCopiedAsText() throws Exception { check(new QualysCsvParser().parse(file().tabs().getBytes(StandardCharsets.UTF_8), QualysCsvParser.Options.defaults())); }

    private void check(QualysCsvParser.Result r) {
        assertThat(r.rows()).hasSize(2);
        QualysCsvParser.Row a = r.rows().get(0), b = r.rows().get(1);
        assertThat(a.ip()).isEqualTo("10.1.2.3");
        assertThat(a.hostname()).isEqualTo("pdemlx001");
        assertThat(a.trigram()).isEqualTo("DEM");
        assertThat(a.env()).isEqualTo("PRD");
        assertThat(a.qid()).isEqualTo("6053108");
        assertThat(a.severity()).isEqualTo("4");
        assertThat(a.rhsaIds()).containsExactly("RHSA-2026:41235");
        assertThat(a.firstDetected()).isEqualTo(Instant.parse("2026-07-21T00:00:00Z"));
        assertThat(a.lastDetected()).isEqualTo(Instant.parse("2026-11-03T00:00:00Z")); // 11/3 is 3 November
        assertThat(a.results()).contains("el7.x86_64").doesNotContain("__");
        assertThat(Requirement.fromQualysResults(a.results())).extracting(q -> q.name() + " " + q.fixed())
                .containsExactly("kernel 3.10.0-1160.156.1.el7", "kernel-tools 3.10.0-1160.156.1.el7");
        assertThat(a.more().deadline()).isEqualTo(LocalDate.of(2026, 8, 20)); // first detected + 30 days
        assertThat(a.more().plan()).isNull();
        assertThat(a.more().ticket()).isNull();
        assertThat(a.more().qualysFixed()).isNull();
        assertThat(a.more().qds()).isEqualTo(95);
        assertThat(a.more().uniqueId()).endsWith("_6053108");
        assertThat(a.more().internetFacing()).isFalse();
        assertThat(b.trigram()).isEqualTo("K77");
        assertThat(b.more().qualysReopened()).isEqualTo(Instant.parse("2026-07-19T20:52:00Z"));
        assertThat(b.more().plan()).isEqualTo("Asked the Satellite team to look");
        assertThat(b.more().ticket()).isEqualTo("Oui");
        assertThat(Requirement.fromQualysResults(b.results())).extracting(q -> q.fixed().toString()).containsOnly("2.28-236.el8_9.13");
        assertThat(r.warnings()).noneMatch(w -> w.contains("Last Detected") || w.contains("month"));
    }

    @Test
    void readsDatesInEveryOrder() {
        Instant now = Instant.parse("2026-12-26T10:00:00Z");
        ScanDates fr = new ScanDates(List.of("21/07/2026", "03/11/2026 09:44"), java.time.ZoneOffset.UTC, now);
        assertThat(fr.parse("03/11/2026 09:44")).isEqualTo(Instant.parse("2026-11-03T09:44:00Z"));
        ScanDates unclear = new ScanDates(List.of("12/05/2026", "05/12/2026"), java.time.ZoneOffset.UTC, now);
        assertThat(unclear.guessed).isTrue();
        ScanDates future = new ScanDates(List.of("05/12/2026", "03/11/2026"), java.time.ZoneOffset.UTC, Instant.parse("2026-11-04T10:00:00Z"));
        assertThat(future.parse("03/11/2026")).isNotNull();
        assertThat(fr.parse("Dec 13, 2026 6:00 AM")).isEqualTo(Instant.parse("2026-12-13T06:00:00Z"));
        assertThat(fr.parse("2026-12-13T06:00:00Z")).isEqualTo(Instant.parse("2026-12-13T06:00:00Z"));
        assertThat(fr.parse("n/a")).isNull();
    }
}

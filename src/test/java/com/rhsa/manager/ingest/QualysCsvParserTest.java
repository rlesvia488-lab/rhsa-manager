package com.rhsa.manager.ingest;

import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class QualysCsvParserTest {

    private final QualysCsvParser parser = new QualysCsvParser();

    static final String SCAN_REPORT = """
            "Scan Results","Dec 13 2026 06:00AM GMT"
            "Company","Example"
            "Hosts Scanned","3"

            "IP","DNS","NetBIOS","OS","IP Status","QID","Title","Type","Severity","Port","Protocol","FQDN","SSL","CVE ID","Vendor Reference","Threat","Solution"
            "10.0.0.11","web01.example.local","WEB01","Red Hat Enterprise Linux 9.3","host scanned, found vuln","240001","Red Hat Update for kernel (RHSA-2024:1111)","Vuln","4","","","","","CVE-2024-0001, CVE-2024-0002","RHSA-2024:1111","A kernel flaw.
            Spans two lines.","Update kernel"
            "010.000.000.012","db01.example.local","","Red Hat Enterprise Linux 8.9","","240002","Red Hat Update for openssl","Vuln","5","","","","","CVE-2024-1000","RHSA-2024:2222, RHSA-2024:3333","",""
            "10.0.0.13","","APP01","Windows Server 2019","","90001","Windows thing","Vuln","3","","","","","","MS24-001","",""
            "not-an-ip","x","","","","1","Title","Vuln","3","","","","","","RHSA-2024:4444","",""
            "10.0.0.14","noref","","RHEL 7","","240003","Fix mentioned only in solution","Vuln","Critical","","","","","","","","See RHSA-2024:5555 for details"
            """;

    @Test
    void parsesScanReportWithPreambleAndMultilineCells() throws Exception {
        var r = parser.parse(SCAN_REPORT);

        assertThat(r.totalRows()).isEqualTo(5);
        assertThat(r.skippedNoIp()).isEqualTo(1);
        assertThat(r.skippedOther()).isEqualTo(1); // the Windows host
        assertThat(r.rows()).hasSize(3);

        var web = r.rows().get(0);
        assertThat(web.ip()).isEqualTo("10.0.0.11");
        assertThat(web.hostname()).isEqualTo("web01.example.local");
        assertThat(web.qid()).isEqualTo("240001");
        assertThat(web.severity()).isEqualTo("4");
        assertThat(web.rhsaIds()).containsExactly("RHSA-2024:1111");
        assertThat(web.cves()).contains("CVE-2024-0001");

        var db = r.rows().get(1);
        assertThat(db.ip()).isEqualTo("10.0.0.12"); // leading zeros removed
        assertThat(db.rhsaIds()).containsExactly("RHSA-2024:2222", "RHSA-2024:3333");

        var noref = r.rows().get(2);
        assertThat(noref.rhsaIds()).isEqualTo(Set.of("RHSA-2024:5555")); // found in another column
        assertThat(noref.severity()).isEqualTo("5");
    }

    @Test
    void acceptsVmdrStyleHeaderAndBom() throws Exception {
        String csv = "﻿IP Address,Hostname,QID,Vulnerability Title,Severity,RHSA\n"
                + "192.168.1.5,app.local,1,Some title,3,rhsa-2023:0042\n";
        var r = parser.parse(csv);
        assertThat(r.rows()).hasSize(1);
        assertThat(r.rows().get(0).rhsaIds()).containsExactly("RHSA-2023:0042");
        assertThat(r.rows().get(0).hostname()).isEqualTo("app.local");
    }

    @Test
    void rejectsFileWithoutHeader() {
        assertThatThrownBy(() -> parser.parse("a,b,c\n1,2,3\n"))
                .isInstanceOf(QualysCsvParser.ParseException.class)
                .hasMessageContaining("header");
    }

    @Test
    void keepsApplicationFindingsAndLeavesOutRowsThatNeedNoWork() throws Exception {
        String csv = """
                IP,DNS,OS,QID,Title,Type,Severity,Vuln Status,CVE ID,Vendor Reference,Results
                10.0.0.1,a,RHEL 8,730143,Apache Log4j RCE,Vuln,5,Active,CVE-2021-44228,,/opt/app/lib/log4j-core-2.14.1.jar
                10.0.0.1,a,RHEL 8,45038,Host Scan Time,Ig,1,,,,x
                10.0.0.1,a,RHEL 8,240001,Red Hat Update for bash,Vuln,4,Fixed,,RHSA-2024:0001,
                """;
        var r = parser.parse(csv);
        assertThat(r.rows()).hasSize(1);
        assertThat(r.rows().get(0).qid()).isEqualTo("730143");
        assertThat(r.rows().get(0).rhsaIds()).isEmpty();
        assertThat(r.rows().get(0).results()).contains("log4j-core-2.14.1.jar");
        assertThat(r.skippedOther()).isEqualTo(2);
    }
}

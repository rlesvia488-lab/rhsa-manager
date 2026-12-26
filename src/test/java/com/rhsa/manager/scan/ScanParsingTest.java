package com.rhsa.manager.scan;

import org.junit.jupiter.api.Test;

import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class ScanParsingTest {
    static final Pattern KEEP = Pattern.compile("spring-.*|log4j.*");

    @Test
    void readsApplications() {
        AppScan s = AppScan.parse("""
                RUNNING|/opt/orders/orders.jar
                FILE|/opt/orders/orders.jar
                FILE|/opt/wso2am-4.0.0/repository/components/plugins/log4j-core_2.17.1.wso2v1.jar
                FILE|/opt/x/other-1.0.jar
                HTTPD|/usr/local/apache2/bin/httpd|2.4.57|
                HTTPD|/usr/sbin/httpd|2.4.57|httpd-core-2.4.57-5.el9.x86_64
                TOMCAT|/opt/tomcat|9.0.80
                WSO2|/opt/wso2am-4.0.0|WSO2 API Manager v4.0.0
                WSO2UPD|/opt/wso2am-4.0.0|"update-level": "190"
                NESTED|/opt/orders/orders.jar|spring-webmvc-5.3.20.jar
                NESTED|/opt/orders/orders.jar|spring-boot-2.7.1.jar
                PATH|/opt/old/log4j-core-2.14.1.jar|absent
                END|ok
                """, KEEP);
        assertThat(s.complete()).isTrue();
        assertThat(s.components()).extracting(c -> c.type + " " + c.name + " " + c.version).containsExactlyInAnyOrder(
                "LIBRARY log4j-core 2.17.1.wso2v1", "HTTPD apache-httpd 2.4.57", "HTTPD apache-httpd 2.4.57", "TOMCAT tomcat 9.0.80",
                "WSO2 wso2am 4.0.0.190", "LIBRARY spring-webmvc 5.3.20", "SPRING_BOOT spring-boot 2.7.1");
        assertThat(s.components()).filteredOn(c -> c.name.equals("spring-webmvc")).allMatch(c -> c.running);
        assertThat(s.paths()).containsEntry("/opt/old/log4j-core-2.14.1.jar", "absent");
        assertThat(AppScan.parse("ERR|find: '/home/x': Permission denied\nEND|ok\n", KEEP).complete()).isFalse();
        assertThat(AppScan.parse("FILE|/a/b-1.jar\n", KEEP).complete()).isFalse(); // cut off
    }

    @Test
    void onlyPlainPathsReachAScript() {
        assertThat(Collector.pathsIn("Vulnerable file: /opt/app/lib/log4j-core-2.14.1.jar. See https://x.example/a/b"))
                .containsExactly("/opt/app/lib/log4j-core-2.14.1.jar");
        assertThat(Collector.pathsIn("/opt/a';reboot;'/x /opt/$(id)/y")).allMatch(Collector::safe);
        assertThat(Collector.safe("/opt/a'b")).isFalse();
        assertThat(Collector.safe("/opt/../etc/shadow")).isFalse();
        assertThat(Collector.safe("/opt/$(id)")).isFalse();
    }

    @Test
    void rebuildGivesANewBuildId() {
        String base = "MACHINE|%s\nINSTANCE|\nHOSTKEYS|1 2\nKERNEL|5.14.0-1.el9.x86_64\nAGENT|MISSING\nRPM|bash|0:5.1-1.el9|x86_64|1700000000\nEND|ok\n";
        Inventory a = Inventory.parse(base.formatted("aaa")), b = Inventory.parse(base.formatted("bbb"));
        assertThat(a.buildId()).isEqualTo(Inventory.parse(base.formatted("aaa")).buildId()).isNotEqualTo(b.buildId());
        assertThat(a.agentState()).isEqualTo("MISSING");
        assertThat(Inventory.parse("RPM|bash|0:5.1-1.el9|x86_64|1\n")).isNull();
    }
}

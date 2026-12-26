package com.rhsa.manager.rules;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RulesTest {
    static final List<String> SPRING = List.of("5.3.39", "6.0.23", "6.1.12");

    @Test
    void comparesInsideTheRightBranch() {
        assertThat(AppVersion.isFixed("5.3.38", SPRING, 2)).isFalse();
        assertThat(AppVersion.isFixed("5.3.39", SPRING, 2)).isTrue();
        assertThat(AppVersion.isFixed("6.0.9", SPRING, 2)).isFalse();   // newer than 5.3.39, still open
        assertThat(AppVersion.isFixed("6.2.0", SPRING, 2)).isTrue();
        assertThat(AppVersion.isFixed("5.2.99", SPRING, 2)).isFalse();  // branch without a fix is never "fixed"
        assertThat(AppVersion.isFixed("9.0.98", List.of("9.0.99", "10.1.35", "11.0.3"), 2)).isFalse();
    }

    @Test
    void understandsRealVersionStrings() {
        assertThat(AppVersion.compare("5.3.18.RELEASE", "5.3.18")).isZero();
        assertThat(AppVersion.compare("2.17.1.wso2v1", "2.17.1")).isZero();
        assertThat(AppVersion.compare("2.0-beta9", "2.0")).isNegative();
        assertThat(AppVersion.compare("6.1.0-SNAPSHOT", "6.1.0")).isNegative();
        assertThat(AppVersion.compare("2.10.0", "2.9.9")).isPositive();
        assertThat(AppVersion.isFixed("4.0.0.189", List.of("4.0.0.190", "4.1.0.120"), 3)).isFalse(); // WSO2 update level
        assertThat(AppVersion.isFixed("4.1.0.120", List.of("4.0.0.190", "4.1.0.120"), 3)).isTrue();
        assertThat(AppVersion.valid("unknown")).isFalse();
    }

    @Test
    void readsFixedVersionFromTitle() {
        var s = RuleService.fromTitle("Apache HTTP Server Prior to 2.4.62 Multiple Security Vulnerabilities");
        assertThat(s.components()).containsExactly("apache-httpd");
        assertThat(s.fixes()).containsExactly("2.4.62");
        assertThat(RuleService.fromTitle("Apache Tomcat Denial of Service, versions before 9.0.99, 10.1.35 and 11.0.3").fixes())
                .containsExactly("9.0.99", "10.1.35", "11.0.3");
        assertThat(RuleService.fromTitle("Spring Framework Path Traversal Vulnerability")).isNull();
        assertThat(RuleService.fromTitle("WSO2 API Manager prior to 4.2.0")).isNull();
        assertThat(RuleService.fromTitle("Red Hat Update for bash")).isNull();
    }
}

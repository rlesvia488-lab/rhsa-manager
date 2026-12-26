package com.rhsa.manager.ingest;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FileKindsTest {
    private final FileKinds k = new FileKinds(List.of("HO", "HA", "VH"));

    @Test
    void theNameOfTheFileTellsTheKind() {
        assertThat(k.of(null, "HA_Vulns_112026.xlsx", List.of())).isEqualTo("HA");
        assertThat(k.of(null, "HO_Vulns_112026.xlsx", List.of())).isEqualTo("HO");
        assertThat(k.of("", "VH_Vulns_112026", List.of())).isEqualTo("VH");
        assertThat(k.of(null, "vulns ha 112026.csv", List.of())).isEqualTo("HA");
        assertThat(k.of(null, "Extraction_HAPROXY_WHO.xlsx", List.of())).isNull();   // letters inside a word
        assertThat(k.of(null, "HO_HA_VH_112026.xlsx", List.of())).isNull();          // all in one
        assertThat(k.of("ALL", "HA_Vulns_112026.xlsx", List.of())).isNull();
        assertThatThrownBy(() -> k.of("XX", "a.xlsx", List.of())).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void theColumnIsReadToo() {
        assertThat(k.fromType("HIGH AUTOMATED")).isEqualTo("HA");
        assertThat(k.fromType("Very High")).isEqualTo("VH");
        assertThat(k.fromType("ho")).isEqualTo("HO");
        assertThat(k.fromType("Medium")).isNull();
        assertThat(k.fromType(null)).isNull();
    }

    @Test
    void theDateInTheNameSeparatesTheWeeks() {
        assertThat(Rounds.period("HA_Vulns_112026.xlsx")).isEqualTo("112026");
        assertThat(Rounds.period("HA_Vulns.xlsx")).isNull();
    }
}

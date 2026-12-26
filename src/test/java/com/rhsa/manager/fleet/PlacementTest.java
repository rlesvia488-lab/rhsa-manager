package com.rhsa.manager.fleet;

import org.junit.jupiter.api.Test;

import static com.rhsa.manager.fleet.PlacementService.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PlacementTest {
    @Test
    void readsHostNames() {
        assertThat(name("abc-prd-web01")).isEqualTo(new Place("ABC", "PRD"));
        assertThat(name("prd-abc-web01.example.com")).isEqualTo(new Place("ABC", "PRD"));
        assertThat(name("x99dev01")).isEqualTo(new Place("X99", "DEV"));
        assertThat(name("pabclx006")).isEqualTo(new Place("ABC", "PRD"));
        assertThat(name("habclx006")).isEqualTo(new Place("ABC", "HML"));
        assertThat(name("ip-10-1-2-3.compute.example")).isEqualTo(new Place(null, null));
    }

    @Test
    void keepsTheEnvironmentCodesOfTheFile() {
        assertThat(envName("PRD")).isEqualTo("PRD");
        assertThat(envName("Production")).isEqualTo("PRD");
        assertThat(envName("HML")).isEqualTo("HML");
        assertThat(envName("Pré-production")).isEqualTo("PPR");
        assertThat(envName("X9")).isEqualTo("X9");
    }

    @Test
    void readsTagsAndRefusesBadRules() {
        assertThat(fromTags("Cloud Agent,ENV:PROD,trigram=abc")).isEqualTo(new Place("ABC", "PRD"));
        assertThat(fromTags("Cloud Agent,[Team_Scope],GEO:REGION:COUNTRY:CITY,Not-a-WKS")).isEqualTo(new Place(null, null));
        assertThatThrownBy(() -> compile(java.util.List.of("abc"))).hasMessageContaining("trigram");
        assertThatThrownBy(() -> compile(java.util.List.of("(?<env>"))).hasMessageContaining("not valid");
    }

    private static Place name(String h) { return fromHostname(h, compile(DEFAULT_RULES)); }
}

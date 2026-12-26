package com.rhsa.manager.rpm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class RpmVersionTest {
    /** Cases from rpm's own rpmvercmp test suite. */
    @ParameterizedTest
    @CsvSource({"1.0,1.0,0", "1.0,2.0,-1", "2.0.1a,2.0.1,1", "5.5p1,5.5p10,-1", "10xyz,10.1xyz,-1", "xyz10,xyz10.1,-1", "xyz.4,8,-1",
            "5.5p2,5.6p1,-1", "6.0.rc1,6.0,1", "10b2,10a1,1", "1.0aa,1.0a,1", "10.0001,10.0039,-1", "4.999.9,5.0,-1", "20101121,20101122,-1",
            "2_0,2.0,0", "a+,a_,0", "1.0~rc1,1.0,-1", "1.0~rc1,1.0~rc2,-1", "1.0~rc1~git123,1.0~rc1,-1", "1.0^,1.0,1", "1.0^git1,1.0^git2,-1",
            "1.0^git1,1.01,-1", "1.0^20160101,1.0.1,-1", "1.0~rc1^git1,1.0~rc1,1", "1.0^git1~pre,1.0^git1,-1"})
    void sameOrderAsRpm(String a, String b, int expected) {
        assertThat(Evr.vercmp(a, b)).isEqualTo(expected);
        assertThat(Evr.vercmp(b, a)).isEqualTo(-expected);
    }

    @Test
    void epochAndReleaseCount() {
        assertThat(Evr.compare(Evr.parse("1:1.0-1.el9"), Evr.parse("0:9.0-1.el9"))).isPositive();
        assertThat(Evr.compare(Evr.parse("3.0.7-24.el9"), Evr.parse("1:3.0.7-25.el9_3.x86_64"))).isNegative(); // unknown epoch is ignored
        assertThat(Evr.compare(Evr.parse("5.14.0-362.8.1.el9_3"), Evr.parse("5.14.0-362.24.1.el9_3"))).isNegative();
    }

    @Test
    void readsQualysResultTable() {
        String flat = "Package Installed Version Required Version kernel 4.18.0-193.el8.x86_64 4.18.0-513.24.1.el8_9 "
                + "openssl-libs 1:1.1.1k-9.el8_7 1:1.1.1k-12.el8_9";
        assertThat(Requirement.fromQualysResults(flat)).extracting(r -> r.name() + " " + r.fixed())
                .containsExactly("kernel 4.18.0-513.24.1.el8_9", "openssl-libs 1:1.1.1k-12.el8_9");
        assertThat(Requirement.fromQualysResults("/opt/app/lib/log4j-core-2.14.1.jar found")).isEmpty();
        assertThat(Requirement.decode(Requirement.encode(Requirement.fromQualysResults(flat)))).isEqualTo(Requirement.fromQualysResults(flat));
    }
}

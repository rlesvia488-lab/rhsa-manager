package com.rhsa.manager.patch;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PatchPlanTest {
    private static final List<String> NEVER = List.of("redhat-release*", "java-*");

    @Test
    void readsADnfPlan() {
        PatchPlan p = PatchPlan.parse("""
                Last metadata expiration check: 0:12:01 ago on Fri 05 Dec 2025.
                Dependencies resolved.
                ================================================================================
                 Package              Arch    Version                 Repository           Size
                ================================================================================
                Installing:
                 kernel               x86_64  5.14.0-611.16.1.el9_7   baseos              1.2 M
                Upgrading:
                 openssl              x86_64  1:3.5.1-4.el9_7         baseos              1.4 M
                 a-package-with-a-really-long-name-that-wraps
                                      x86_64  2.0-1.el9               appstream           1.4 M
                Installing dependencies:
                 kernel-core          x86_64  5.14.0-611.16.1.el9_7   baseos               18 M
                Removing:
                 kernel-core          x86_64  5.14.0-503.el9          @baseos              60 M

                Transaction Summary
                ================================================================================
                Install  2 Packages
                Is this ok [y/N]: N
                Operation aborted.
                """, NEVER);
        assertThat(p.state()).isEqualTo(PatchPlan.State.READY);
        assertThat(p.dangers()).isEmpty();
        assertThat(p.changes()).containsExactly("new: kernel 5.14.0-611.16.1.el9_7", "openssl 1:3.5.1-4.el9_7",
                "a-package-with-a-really-long-name-that-wraps 2.0-1.el9", "new: kernel-core 5.14.0-611.16.1.el9_7", "old kernel removed: kernel-core 5.14.0-503.el9");
    }

    @Test
    void refusesWhatIsMoreThanAFix() {
        PatchPlan p = PatchPlan.parse("""
                Dependencies Resolved
                 Package       Arch     Version        Repository    Size
                Updating:
                 java-11-openjdk x86_64 1:11.0.25-1.el7 rhel-7        1 M
                 openssl       x86_64   1.0.2k-26.el7  rhel-7        1 M
                     replacing  openssl-old.x86_64 1.0-1
                Removing for dependencies:
                 orders-app    x86_64   1.0-1          @internal     1 M
                Downgrading:
                 zlib          x86_64   1.2-1          rhel-7        1 M

                Transaction Summary
                """, NEVER);
        assertThat(p.dangers()).hasSize(4).anyMatch(d -> d.contains("java-11-openjdk") && d.contains("protected"))
                .contains("would replace openssl-old.x86_64", "would remove orders-app 1.0-1", "would downgrade zlib 1.2-1");
        assertThat(p.changes()).containsExactly("openssl 1.0.2k-26.el7");
    }

    @Test
    void neverGuesses() {
        assertThat(PatchPlan.parse("Dependencies resolved.\nNothing to do.\nComplete!\n", NEVER).state()).isEqualTo(PatchPlan.State.NOTHING);
        assertThat(PatchPlan.parse("No match for argument: openssl-3.0.7-25.el9_3\nError: No packages marked for upgrade.\n", NEVER).state()).isEqualTo(PatchPlan.State.NOTHING);
        assertThat(PatchPlan.parse("Error: Failed to download metadata for repo 'baseos'\n", NEVER).state()).isEqualTo(PatchPlan.State.UNREADABLE);
        assertThat(PatchPlan.parse("Abhängigkeiten sind aufgelöst.\nAktualisieren:\n openssl x86_64 3.0 baseos 1 M\n\nTransaktionsübersicht\n", NEVER).state()).isEqualTo(PatchPlan.State.UNREADABLE);
        assertThat(PatchPlan.parse("", NEVER).state()).isEqualTo(PatchPlan.State.UNREADABLE);
    }

    @Test
    void noticesWhatStoppedWorking() {
        String units = "  sshd.service loaded active running OpenSSH\n  orders.service loaded active running Orders\n  user@0.service loaded active running U\n● old.service loaded failed failed Old\n";
        ServiceWatch before = ServiceWatch.parse(units, "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 100 [::]:8443 [::]:*\nLISTEN 0 5 127.0.0.1:40123 0.0.0.0:*\n");
        assertThat(before.running()).containsExactly("orders.service", "sshd.service");
        assertThat(before.ports()).containsExactly(22, 8443);
        assertThat(before.lostIn(before)).isEmpty();
        ServiceWatch after = ServiceWatch.parse(units.replace("orders.service loaded active running", "orders.service loaded failed failed"), "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n");
        assertThat(before.lostIn(after)).containsExactly("service orders.service failed", "nothing listens on port 8443 any more");
        assertThat(ServiceWatch.parse("", "")).isNull();
    }
}

package com.rhsa.manager.verify;

import com.rhsa.manager.rpm.Evr;
import com.rhsa.manager.rpm.Requirement;
import com.rhsa.manager.scan.Inventory;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static com.rhsa.manager.verify.Decision.Verdict.*;
import static org.assertj.core.api.Assertions.assertThat;

/** nginx, nodejs, php and others exist in several streams: an advisory for one stream must not touch another one. */
class ModuleStreamTest {
    private static final String BASE = "0:1.20.1-32.el9_9.2", OLD_126 = "2:1.26.3-1.module+el9.6.0+1+aa", NEW_126 = "2:1.26.3-9.module+el9.8.0+2+bb.4";
    private static final Requirement FIX = new Requirement("nginx", Evr.parse(NEW_126), "nginx:1.26");

    @Test
    void ordinaryPackageIsNotTouchedByAModuleAdvisory() {
        Decision d = decide(FIX, BASE);
        assertThat(d.verdict()).isEqualTo(FIXED);
        assertThat(d.reason()).contains("module stream this server does not use");
        assertThat(d.detail()).contains("nginx:1.26").contains("Enabled module streams: none");
    }

    @Test
    void sameStreamIsCompared() {
        assertThat(decide(FIX, OLD_126, "nginx:1.26").verdict()).isEqualTo(VULNERABLE);
        assertThat(decide(FIX, NEW_126, "nginx:1.26").verdict()).isEqualTo(FIXED);
    }

    @Test
    void anotherStreamIsLeftAlone() {
        assertThat(decide(FIX, "1:1.24.0-1.module+el9.4.0+1+aa", "nginx:1.24", "php:8.2").verdict()).isEqualTo(FIXED);
    }

    @Test
    void whenTheStreamIsNotKnownItIsStillCompared() {
        assertThat(decide(FIX, OLD_126).verdict()).isEqualTo(VULNERABLE);
        assertThat(decide(new Requirement("nginx", Evr.parse(NEW_126)), OLD_126, "nginx:1.26").verdict()).isEqualTo(VULNERABLE);
    }

    @Test
    void ordinaryFixesStillCount() {
        assertThat(decide(new Requirement("nginx", Evr.parse("0:1.20.1-33.el9")), BASE).verdict()).isEqualTo(VULNERABLE);
    }

    @Test
    void survivesTheDatabase() {
        assertThat(Requirement.decode(Requirement.encode(List.of(FIX, new Requirement("a", Evr.parse("1-1.el9"))))))
                .extracting(Requirement::module).containsExactly("nginx:1.26", null);
    }

    @Test
    void theScriptReadsTheEnabledStreams() throws Exception {
        Path dir = Files.createTempDirectory("modules");
        Files.writeString(dir.resolve("nginx.module"), "[nginx]\nname=nginx\nstream=1.26\nprofiles=common\nstate=enabled\n");
        Files.writeString(dir.resolve("php.module"), "[php]\nname=php\nstate=disabled\nstream=8.2\nprofiles=\n");
        Files.writeString(dir.resolve("nodejs.module"), "[nodejs]\nname = nodejs\nstate = enabled\nstream = 20\n");
        String script;
        try (var in = getClass().getResourceAsStream("/collect/inventory.sh")) { script = new String(in.readAllBytes(), StandardCharsets.UTF_8); }
        script = script.replace("/etc/dnf/modules.d", dir.toString());
        script = script.substring(script.indexOf("cat " + dir), script.indexOf("rpm -qa"));
        Process p = new ProcessBuilder("sh", "-c", script).start();
        assertThat(new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).lines()).containsExactlyInAnyOrder("MODULE|nginx:1.26", "MODULE|nodejs:20");
    }

    private static Decision decide(Requirement r, String installed, String... modules) {
        StringBuilder out = new StringBuilder("MACHINE|m\n");
        for (String m : modules) out.append("MODULE|").append(m).append('\n');
        out.append("RPM|nginx|").append(installed).append("|x86_64|1\n").append("END|ok\n");
        return Decider.rpm(List.of(r), List.of(), Inventory.parse(out.toString()));
    }
}

package com.rhsa.manager.fleet;

import com.rhsa.manager.domain.Host;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ReachServiceTest {
    @Test
    void aNameThatRepeatsTheAddressIsNotARealName() {
        for (String n : new String[]{"ip-10-1-2-3", "ip-10-1-2-3.example.net", "10.1.2.3", "10-1-2-3", "vm_10_1_2_3", "4711", "", null}) assertThat(ReachService.named(n)).as("%s", n).isFalse();
        for (String n : new String[]{"pabclx001", "PABCLX001.example.net", "web-10", "db01", "ip-gateway"}) assertThat(ReachService.named(n)).as(n).isTrue();
    }

    @Test
    void listsAndTheServerItselfWinOverTheRule() {
        ReachService.Rule r = new ReachService.Rule(true, List.of("10.9.*", "ip-10-1-1-1"), List.of("web*"));
        assertThat(ReachService.why(host("pabclx001", "10.1.2.3"), r)).contains("letters");
        assertThat(ReachService.why(host("web01.example.net", "10.1.2.3"), r)).isNull();
        assertThat(ReachService.why(host("ip-10-9-2-3", "10.9.2.3"), r)).contains("list");
        assertThat(ReachService.why(host("ip-10-1-1-1.example.net", "10.1.1.1"), r)).contains("list");
        assertThat(ReachService.why(host("ip-10-1-1-10.example.net", "10.1.1.10"), r)).isNull();
        Host h = host("pabclx001", "10.1.2.3");
        h.sshMode = "SSH";
        assertThat(ReachService.why(h, r)).isNull();
        h = host("ip-10-1-2-3", "10.1.2.3");
        h.sshMode = "MANUAL";
        assertThat(ReachService.why(h, r)).isNotNull();
    }

    private static Host host(String name, String ip) { Host h = new Host(); h.hostname = name; h.ip = ip; return h; }
}

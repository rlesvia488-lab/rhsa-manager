package com.rhsa.manager.catalog;

import com.rhsa.manager.rpm.Requirement;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class CatalogParserTest {
    public static String oval(String rhsa, int major, String... earlier) {
        StringBuilder c = new StringBuilder();
        for (String e : earlier) c.append("<criterion comment=\"").append(e.replace(" ", " is earlier than ")).append("\" test_ref=\"t\"/>");
        return "<?xml version=\"1.0\"?><oval_definitions xmlns=\"http://oval.mitre.org/XMLSchema/oval-definitions-5\"><definitions>"
                + "<definition class=\"patch\" id=\"x\" version=\"1\"><metadata><title>" + rhsa + ": fix (Important)</title>"
                + "<reference ref_id=\"" + rhsa + "\" ref_url=\"u\" source=\"RHSA\"/><advisory><severity>Important</severity></advisory></metadata>"
                + "<criteria operator=\"OR\"><criterion comment=\"Red Hat Enterprise Linux must be installed\"/><criteria operator=\"AND\">"
                + "<criterion comment=\"Red Hat Enterprise Linux " + major + " is installed\"/>" + c + "</criteria></criteria></definition>"
                + "</definitions></oval_definitions>";
    }

    @Test
    void readsOval() throws Exception {
        List<CatalogParser.Entry> l = parse("rhel-9.oval.xml", oval("RHSA-2024:0001", 9, "openssl 1:3.0.7-25.el9_3", "openssl-libs 1:3.0.7-25.el9_3"));
        assertThat(l).hasSize(1);
        assertThat(l.get(0).major()).isEqualTo(9);
        assertThat(l.get(0).severity()).isEqualTo("Important");
        assertThat(l.get(0).packages()).extracting(r -> r.name() + " " + r.fixed())
                .containsExactly("openssl 1:3.0.7-25.el9_3", "openssl-libs 1:3.0.7-25.el9_3");
    }

    @Test
    void readsCsaf() throws Exception {
        String j = """
                {"document":{"title":"Red Hat Security Advisory: kernel","aggregate_severity":{"text":"Moderate"},"tracking":{"id":"RHSA-2025:1234"}},
                 "product_tree":{"branches":[{"branches":[{"category":"product_version","name":"bpftool-0:6.12.0-55.el10_0.x86_64",
                 "product":{"product_identification_helper":{"purl":"pkg:rpm/redhat/bpftool@6.12.0-55.el10_0?arch=x86_64"}}}]}]}}""";
        assertThat(parse("rhsa-2025_1234.json", j)).singleElement().satisfies(e -> {
            assertThat(e.major()).isEqualTo(10);
            assertThat(e.packages()).singleElement().hasToString("Requirement[name=bpftool, fixed=6.12.0-55.el10_0, module=null]");
        });
    }

    @Test
    void keepsTheModuleStream() throws Exception {
        String x = oval("RHSA-2024:0002", 9, "nginx 2:1.26.3-9.module+el9.8.0+1+a.4")
                .replace("is installed\"/>", "is installed\"/><criterion comment=\"Module nginx:1.26 is enabled\" test_ref=\"t\"/>");
        assertThat(parse("rhel-9.oval.xml", x).get(0).packages()).singleElement().extracting(Requirement::module).isEqualTo("nginx:1.26");
        String j = """
                {"document":{"title":"nginx","tracking":{"id":"RHSA-2026:7343"}},"product_tree":{"branches":[
                 {"category":"product_version","name":"nginx-2:1.26.3-2.module+el9.7.0+24173+4204b761.1.x86_64::nginx:1.26","product":
                  {"product_identification_helper":{"purl":"pkg:rpm/redhat/nginx@1.26.3-2.module%2Bel9.7.0?arch=x86_64&epoch=2&rpmmod=nginx:1.26:9070020260407080353:9"}}}]}}""";
        assertThat(parse("rhsa-2026_7343.json", j).get(0).packages()).singleElement()
                .hasToString("Requirement[name=nginx, fixed=2:1.26.3-2.module+el9.7.0+24173+4204b761.1, module=nginx:1.26]");
    }

    @Test
    void refusesExternalEntities() {
        String x = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><a>&e;</a>";
        assertThatThrownBy(() -> parse("rhel-9.oval.xml", x)).isInstanceOf(IOException.class);
    }

    private static List<CatalogParser.Entry> parse(String name, String body) throws IOException {
        List<CatalogParser.Entry> l = new ArrayList<>();
        new CatalogParser().parse(name, new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8)), l::add);
        return l;
    }
}

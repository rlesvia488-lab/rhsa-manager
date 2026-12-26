package com.rhsa.manager.login;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.*;
import com.rhsa.manager.repo.AuditEventRepository;
import com.sun.net.httpserver.*;
import org.junit.jupiter.api.*;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import javax.net.ssl.*;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.KeyStore;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/** Signs in through a stand-in for WSO2 Identity Server: HTTPS with a certificate of an internal CA, real signed ID tokens, the paths WSO2 uses. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
class WsoLoginTest {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String SECRET = "a+secret/with=signs", LOCAL_PW = "local-admin-password";
    static Path dir;
    static HttpsServer idp;
    static String base, caPem;
    static RSAKey key, otherKey;
    // What the stand-in answers for the next sign-in
    static volatile Map<String, Object> claims = Map.of();
    static volatile boolean wrongKey, wrongAudience, wrongNonce, oldUserInfo;
    static final Map<String, String> nonces = new HashMap<>();
    static volatile String lastRedirect;

    @LocalServerPort int port;
    @Autowired WsoLogin wso;
    @Autowired AuditEventRepository audits;

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) throws Exception {
        dir = Files.createTempDirectory("rhsa-wso");
        startIdp();
        r.add("rhsa.data-dir", () -> dir.toString());
        r.add("rhsa.security.admin-user", () -> "root-admin");
        r.add("rhsa.security.admin-password", () -> LOCAL_PW);
        r.add("spring.datasource.url", () -> "jdbc:h2:mem:wso;DB_CLOSE_DELAY=-1");
    }

    static void startIdp() throws Exception {
        key = new RSAKeyGenerator(2048).keyID("k1").algorithm(JWSAlgorithm.RS256).keyUse(KeyUse.SIGNATURE).generate();
        otherKey = new RSAKeyGenerator(2048).keyID("k1").generate();
        Path ks = dir.resolve("idp.p12");
        Process p = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "keytool").toString(), "-genkeypair", "-alias", "idp", "-keyalg", "RSA", "-dname", "CN=localhost",
                "-ext", "SAN=dns:localhost", "-validity", "2", "-keystore", ks.toString(), "-storetype", "PKCS12", "-storepass", "changeit").redirectErrorStream(true).start();
        assertThat(p.waitFor()).isZero();
        KeyStore s = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(ks)) { s.load(in, "changeit".toCharArray()); }
        caPem = "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder().encodeToString(s.getCertificate("idp").getEncoded()) + "\n-----END CERTIFICATE-----\n";
        KeyManagerFactory k = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        k.init(s, "changeit".toCharArray());
        SSLContext ssl = SSLContext.getInstance("TLS");
        ssl.init(k.getKeyManagers(), null, null);
        idp = HttpsServer.create(new InetSocketAddress("localhost", 0), 0);
        idp.setHttpsConfigurator(new HttpsConfigurator(ssl));
        base = "https://localhost:" + idp.getAddress().getPort();
        idp.createContext("/oauth2/token/.well-known/openid-configuration", x -> json(x, 200, Map.of("issuer", base + "/oauth2/token", "authorization_endpoint", base + "/oauth2/authorize",
                "token_endpoint", base + "/oauth2/token", "jwks_uri", base + "/oauth2/jwks", "userinfo_endpoint", base + "/oauth2/userinfo", "end_session_endpoint", base + "/oidc/logout")));
        idp.createContext("/oauth2/jwks", x -> json(x, 200, new JWKSet(key.toPublicJWK()).toJSONObject()));
        idp.createContext("/oauth2/userinfo", x -> json(x, 200, oldUserInfo ? Map.of("sub", "somebody-else") : claims));
        idp.createContext("/oauth2/token", WsoLoginTest::token);
        idp.start();
    }

    static void token(HttpExchange x) throws IOException {
        Map<String, String> f = form(new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
        String[] basic = new String(Base64.getDecoder().decode(x.getRequestHeaders().getFirst("Authorization").substring(6)), StandardCharsets.UTF_8).split(":");
        if (!URLDecoder.decode(basic[1], StandardCharsets.UTF_8).equals(SECRET)) { json(x, 401, Map.of("error", "invalid_client")); return; }
        if (!nonces.containsKey(f.get("code")) || f.get("code_verifier") == null) { json(x, 400, Map.of("error", "invalid_grant")); return; }
        try {
            JWTClaimsSet.Builder c = new JWTClaimsSet.Builder().issuer(base + "/oauth2/token").audience(wrongAudience ? "another-app" : "rhsa-app").issueTime(new Date())
                    .expirationTime(Date.from(Instant.now().plusSeconds(3600))).claim("nonce", wrongNonce ? "x" : nonces.get(f.get("code")));
            claims.forEach(c::claim);
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("k1").build(), c.build());
            jwt.sign(new RSASSASigner(wrongKey ? otherKey : key));
            json(x, 200, Map.of("access_token", "at", "token_type", "Bearer", "expires_in", 3600, "scope", "openid profile groups roles", "id_token", jwt.serialize()));
        } catch (JOSEException e) { throw new IOException(e); }
    }

    static void json(HttpExchange x, int status, Object body) throws IOException {
        byte[] b = JSON.writeValueAsBytes(body);
        x.getResponseHeaders().set("Content-Type", "application/json");
        x.sendResponseHeaders(status, b.length);
        try (OutputStream o = x.getResponseBody()) { o.write(b); }
    }

    static Map<String, String> form(String s) {
        return Arrays.stream(s.split("&")).map(p -> p.split("=", 2)).collect(Collectors.toMap(p -> p[0], p -> URLDecoder.decode(p.length > 1 ? p[1] : "", StandardCharsets.UTF_8)));
    }

    @AfterAll static void stop() { idp.stop(0); }
    @BeforeEach void reset() { wrongKey = wrongAudience = wrongNonce = oldUserInfo = false; }

    /** A browser: keeps cookies, follows nothing by itself */
    class Browser {
        final CookieManager jar = new CookieManager();
        final HttpClient http = HttpClient.newBuilder().cookieHandler(jar).followRedirects(HttpClient.Redirect.NEVER).build();

        HttpResponse<String> send(String method, String path, String type, String body) throws Exception {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
            if (type != null) b.header("Content-Type", type);
            jar.getCookieStore().getCookies().stream().filter(c -> c.getName().equals("XSRF-TOKEN")).findFirst().ifPresent(c -> b.header("X-XSRF-TOKEN", c.getValue()));
            return http.send(b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        }
        HttpResponse<String> get(String path) throws Exception { return send("GET", path, null, null); }
        int status(String path) throws Exception { return get(path).statusCode(); }
        JsonNode me() throws Exception { return JSON.readTree(get("/api/me").body()); }
        void local() throws Exception {
            get("/login/options");
            assertThat(send("POST", "/login", "application/x-www-form-urlencoded", "username=root-admin&password=" + LOCAL_PW).statusCode()).isEqualTo(204);
        }
        /** Through the WSO2 login and back. Returns where the app sends the browser. */
        String wso() throws Exception {
            HttpResponse<String> start = get("/oauth2/authorization/wso2");
            assertThat(start.statusCode()).isEqualTo(302);
            String to = start.headers().firstValue("Location").orElseThrow();
            if (!to.startsWith(base)) return to;
            Map<String, String> q = form(URI.create(to).getRawQuery());
            assertThat(q).containsEntry("client_id", "rhsa-app").containsEntry("response_type", "code").containsEntry("code_challenge_method", "S256").containsKeys("state", "nonce");
            lastRedirect = q.get("redirect_uri");
            String code = UUID.randomUUID().toString();
            nonces.put(code, q.get("nonce"));
            HttpResponse<String> r = get("/login/oauth2/code/wso2?code=" + code + "&state=" + URLEncoder.encode(q.get("state"), StandardCharsets.UTF_8));
            assertThat(r.statusCode()).isEqualTo(302);
            return URI.create(r.headers().firstValue("Location").orElseThrow()).toString().replaceFirst("^http://localhost:\\d+", "");
        }
    }

    static Map<String, Object> person(String user, String... groups) { return Map.of("sub", "id-of-" + user, "username", user, "groups", List.of(groups)); }

    WsoConfig settings() {
        WsoConfig c = new WsoConfig();
        c.enabled = true;
        c.address = base + "/console";
        c.clientId = "rhsa-app";
        c.clientSecret = SECRET;
        c.caCert = caPem;
        c.admins = List.of("Boss");
        return c;
    }

    @Test @Order(1)
    void offUntilTheAdministratorSetsItUp() throws Exception {
        Browser b = new Browser();
        assertThat(b.get("/login/options").body()).contains("\"wso\":false");
        assertThat(b.wso()).endsWith("/?signin=off");
        assertThat(b.status("/api/settings/login")).isEqualTo(401);

        b.local();
        assertThat(b.me().path("admin").asBoolean()).isTrue();
        JsonNode v = JSON.readTree(b.get("/api/settings/login").body());
        assertThat(v.path("callback").asText()).isEqualTo("http://localhost:" + port + "/login/oauth2/code/wso2");

        // The test button says what is wrong
        WsoConfig c = settings();
        c.caCert = "";
        assertThat(b.send("POST", "/api/settings/login/test", "application/json", JSON.writeValueAsString(c)).body()).contains("is not trusted");
        c = settings();
        c.clientSecret = "wrong";
        assertThat(b.send("POST", "/api/settings/login/test", "application/json", JSON.writeValueAsString(c)).body()).contains("does not accept this client ID and secret");
        assertThat(b.send("POST", "/api/settings/login/test", "application/json", JSON.writeValueAsString(settings())).body()).doesNotContain("\"ok\":false");

        HttpResponse<String> saved = b.send("PUT", "/api/settings/login", "application/json", JSON.writeValueAsString(settings()));
        assertThat(saved.statusCode()).isEqualTo(200);
        assertThat(saved.body()).doesNotContain(SECRET).contains("\"hasSecret\":true").contains("\"address\":\"" + base + "\"");
        assertThat(Files.readString(dir.resolve("login.json"))).doesNotContain(SECRET);
        assertThat(b.get("/login/options").body()).contains("\"wso\":true");
    }

    @Test @Order(2)
    void aTeamMemberWorksButCannotOpenTheSettings() throws Exception {
        claims = person("maria", "staff");
        Browser b = new Browser();
        assertThat(b.wso()).isEqualTo("/");
        assertThat(lastRedirect).isEqualTo("http://localhost:" + port + "/login/oauth2/code/wso2");
        assertThat(b.me().path("user").asText()).isEqualTo("maria");
        assertThat(b.me().path("admin").asBoolean()).isFalse();
        assertThat(b.status("/api/dashboard")).isEqualTo(200);
        for (String p : List.of("/api/settings/login", "/api/settings/vault", "/api/settings/access", "/api/settings/placement", "/api/settings/columns", "/api/rules", "/api/rules/missing", "/api/catalog", "/api/audit"))
            assertThat(b.status(p)).as(p).isEqualTo(403);
        assertThat(b.send("PUT", "/api/settings/login", "application/json", JSON.writeValueAsString(settings())).statusCode()).isEqualTo(403);
        assertThat(b.send("PUT", "/api/settings/vault", "application/json", "{}").statusCode()).isEqualTo(403);
        assertThat(b.send("POST", "/api/rules", "application/json", "{}").statusCode()).isEqualTo(403);
        assertThat(b.send("POST", "/api/hosts/patch", "application/json", "{\"hostIds\":[1]}").statusCode()).as("patching").isEqualTo(403);
        assertThat(b.send("POST", "/api/hosts/verify", "application/json", "{\"hostIds\":[]}").statusCode()).as("checking is allowed, only the list is empty").isEqualTo(400);
        assertThat(b.status("/api/me")).as("a refusal does not sign out").isEqualTo(200);
        assertThat(audits.findTop200ByOrderByAtDesc()).anyMatch(e -> e.username.equals("maria") && e.action.equals("SIGN_IN"));
    }

    @Test @Order(3)
    void theNamedAdministratorOpensTheSettings() throws Exception {
        claims = person("boss@carbon.super");
        Browser b = new Browser();
        assertThat(b.wso()).isEqualTo("/");
        assertThat(b.me().path("admin").asBoolean()).isTrue();
        assertThat(b.send("POST", "/api/hosts/patch", "application/json", "{\"hostIds\":[]}").statusCode()).as("may patch, only the list is empty").isEqualTo(400);
        assertThat(b.status("/api/settings/vault")).isEqualTo(200);
        assertThat(b.status("/api/audit")).isEqualTo(200);

        // Same name in another user store or tenant is somebody else
        for (String other : List.of("PARTNERS/boss", "boss@other.com")) {
            claims = person(other);
            Browser o = new Browser();
            o.wso();
            assertThat(o.me().path("admin").asBoolean()).as(other).isFalse();
        }
    }

    @Test @Order(3)
    void saysWhenWsoSendsNoUserName() throws Exception {
        claims = Map.of("sub", "5525be8d-16b8-4afb-9c75-9d9d7d3adaf2"); // what a new WSO2 application sends
        Browser b = new Browser();
        assertThat(b.wso()).isEqualTo("/");
        assertThat(b.me().path("admin").asBoolean()).isFalse();
        assertThat(wso.onlyId()).isTrue();
        // Subject attribute changed to the user name, while the user info still answers for the old one
        claims = Map.of("sub", "boss");
        oldUserInfo = true;
        b = new Browser();
        assertThat(b.wso()).isEqualTo("/");
        assertThat(b.me().path("admin").asBoolean()).isTrue();
        assertThat(wso.onlyId()).isFalse();
    }

    @Test @Order(4)
    void aGroupMakesAdministratorsAndLeavingTheListWorksAtOnce() throws Exception {
        WsoConfig c = wso.config();
        c = WsoStore.copy(c);
        c.clientSecret = ""; // the page never has it; the stored one stays
        c.adminGroups = List.of("rhsa-admins");
        wso.save(c);
        claims = person("tom", "RHSA-Admins");
        Browser b = new Browser();
        assertThat(b.wso()).isEqualTo("/");
        assertThat(b.status("/api/settings/vault")).isEqualTo(200);

        c = WsoStore.copy(c);
        c.adminGroups = List.of();
        wso.save(c);
        assertThat(b.status("/api/settings/vault")).isEqualTo(403);
        assertThat(b.status("/api/dashboard")).isEqualTo(200);

        c = WsoStore.copy(c);
        c.allowedGroups = List.of("patch-team");
        wso.save(c);
        assertThat(b.status("/api/dashboard")).as("no longer allowed at all").isEqualTo(401);
    }

    @Test @Order(5)
    void onlyTheAllowedGroupGetsIn() throws Exception {
        claims = person("visitor", "sales");
        Browser b = new Browser();
        assertThat(b.wso()).isEqualTo("/?signin=not-allowed");
        assertThat(b.status("/api/me")).isEqualTo(401);
        assertThat(wso.lastError()).contains("visitor").contains("sales");
        assertThat(b.get("/login/options").body()).contains("\"refused\":\"visitor\"");
        assertThat(new Browser().get("/login/options").body()).contains("\"refused\":\"\"");
        assertThat(b.get("/oauth2/authorization/wso2").headers().firstValue("Location").orElseThrow()).doesNotContain("prompt=");
        assertThat(b.get("/oauth2/authorization/wso2?other=1").headers().firstValue("Location").orElseThrow()).contains("prompt=login");
        claims = person("maria", "patch-team");
        assertThat(b.wso()).isEqualTo("/");
        claims = person("boss");
        assertThat(new Browser().wso()).as("an administrator is not locked out by the group").isEqualTo("/");
    }

    @Test @Order(6)
    void forgedTokensAreRefused() throws Exception {
        claims = person("boss");
        wrongKey = true;
        Browser b = new Browser();
        assertThat(b.wso()).isEqualTo("/?signin=failed");
        wrongKey = false;
        wrongAudience = true;
        assertThat(b.wso()).isEqualTo("/?signin=failed");
        wrongAudience = false;
        wrongNonce = true;
        assertThat(b.wso()).isEqualTo("/?signin=failed");
        wrongNonce = false;
        assertThat(b.get("/login/oauth2/code/wso2?code=abc&state=made-up").headers().firstValue("Location").orElseThrow()).endsWith("/?signin=expired");
        assertThat(b.status("/api/me")).isEqualTo(401);
    }

    @Test @Order(7)
    void signingOutAlsoEndsTheWsoSession() throws Exception {
        claims = person("boss");
        Browser b = new Browser();
        b.wso();
        String next = JSON.readTree(b.send("POST", "/logout", null, null).body()).path("next").asText();
        assertThat(next).startsWith(base + "/oidc/logout?id_token_hint=ey").contains("post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A" + port + "%2Flogin%2Foauth2%2Fcode%2Fwso2");
        assertThat(b.status("/api/me")).isEqualTo(401);
        assertThat(b.get("/login/oauth2/code/wso2?sp=rhsa").headers().firstValue("Location").orElseThrow()).endsWith("/");
        Browser l = new Browser();
        l.local();
        assertThat(l.send("POST", "/logout", null, null).statusCode()).isEqualTo(204);
    }

    @Test @Order(8)
    void theSecretIsNeverSentToAnotherServer() throws Exception {
        WsoConfig c = WsoStore.copy(wso.config());
        c.clientSecret = "";
        c.address = "https://localhost:1";
        assertThat(wso.test(c, "http://x").get(0).text()).contains("Enter the client ID and the client secret");
    }

    @Test @Order(9)
    void theLocalAdministratorWorksWhileWsoIsDown() throws Exception {
        WsoConfig c = WsoStore.copy(wso.config());
        c.address = "https://localhost:1";
        c.clientSecret = SECRET;
        wso.save(c);
        Browser b = new Browser();
        assertThat(b.wso()).endsWith("/?signin=unreachable");
        b.local();
        assertThat(b.status("/api/settings/login")).isEqualTo(200);
    }

    @Test
    void acceptsWhateverAddressIsPasted() {
        for (String a : List.of("https://w.local:9443/", "https://w.local:9443/carbon/admin/login.jsp", "https://w.local:9443/oauth2/token/.well-known/openid-configuration", "https://w.local:9443/t/acme.com/console")) {
            WsoConfig c = new WsoConfig();
            c.address = a;
            c.tidy();
            assertThat(c.address).isEqualTo("https://w.local:9443");
            assertThat(c.tenant).isEqualTo(a.contains("acme") ? "acme.com" : "");
        }
    }
}

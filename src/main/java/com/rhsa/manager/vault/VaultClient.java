package com.rhsa.manager.vault;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/** The few HashiCorp Vault calls this app needs, over its HTTP API: log in, read a KV secret (version 1 or 2), renew the token. */
public class VaultClient {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final VaultConfig cfg;
    private final HttpClient http;
    private final String base;
    private String token;
    private Instant tokenUntil = Instant.MIN;

    public static class VaultException extends IOException {
        public VaultException(String msg) { super(msg); }
        public VaultException(String msg, Throwable cause) { super(msg, cause); }
    }

    public VaultClient(VaultConfig cfg) throws VaultException {
        this.cfg = cfg;
        this.base = cfg.address.replaceAll("/+$", "") + "/v1/";
        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).followRedirects(HttpClient.Redirect.NEVER);
        if (!VaultConfig.blank(cfg.caCert)) b.sslContext(trust(cfg.caCert));
        this.http = b.build();
    }

    private static SSLContext trust(String pem) throws VaultException {
        try {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            int i = 0;
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)))) {
                ks.setCertificateEntry("ca" + i++, c);
            }
            if (i == 0) throw new VaultException("The CA certificate holds no certificate");
            TrustManagerFactory t = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            t.init(ks);
            SSLContext s = SSLContext.getInstance("TLS");
            s.init(null, t.getTrustManagers(), null);
            return s;
        } catch (VaultException e) {
            throw e;
        } catch (Exception e) {
            throw new VaultException("The CA certificate cannot be read. Paste the whole PEM text, from BEGIN to END.", e);
        }
    }

    /** Logs in when needed. */
    public synchronized void login() throws VaultException {
        if (token != null && Instant.now().isBefore(tokenUntil)) return;
        if (!cfg.hasLogin()) throw new VaultException("No Vault login has been entered");
        if ("TOKEN".equals(cfg.auth)) {
            token = cfg.token.trim();
            JsonNode d = call("GET", "auth/token/lookup-self", null, "check the token").path("data");
            if (d.path("renewable").asBoolean() && d.path("ttl").asLong() > 0) {
                try { call("POST", "auth/token/renew-self", "{}", "renew the token"); } catch (VaultException ignored) { } // still valid for now
            }
            tokenUntil = Instant.now().plus(Duration.ofMinutes(30));
            return;
        }
        token = null;
        String body = JSON.createObjectNode().put("role_id", cfg.roleId.trim()).put("secret_id", cfg.secretId.trim()).toString();
        JsonNode a = call("POST", "auth/" + trim(cfg.approleMount) + "/login", body, "log in with the AppRole").path("auth");
        token = a.path("client_token").asText(null);
        if (token == null) throw new VaultException("Vault accepted the AppRole but gave no token");
        long lease = a.path("lease_duration").asLong();
        tokenUntil = Instant.now().plusSeconds(lease <= 0 ? 1800 : Math.max(10, lease * 4 / 5));
    }

    /** All fields of one secret. path is written the way "vault kv get" takes it: secret/rhsa/ssh */
    public synchronized Map<String, String> read(String rawPath) throws VaultException {
        login();
        String path = trim(rawPath);
        int slash = path.indexOf('/');
        if (slash < 0) throw new VaultException("The path " + path + " needs the engine name and the secret name, for example secret/rhsa/ssh");
        String mount = path.substring(0, slash);
        boolean v2 = "2".equals(cfg.kvVersion);
        if ("AUTO".equals(cfg.kvVersion)) {
            v2 = true;
            HttpResponse<String> r = send("GET", "sys/internal/ui/mounts/" + path, null);
            if (r.statusCode() == 200) {
                JsonNode d = json(r).path("data");
                mount = trim(d.path("path").asText(mount));
                v2 = "2".equals(d.path("options").path("version").asText());
            }
        }
        String rest = path.length() > mount.length() ? path.substring(mount.length() + 1) : "";
        if (v2 && rest.startsWith("data/")) rest = rest.substring(5);
        HttpResponse<String> r = send("GET", v2 ? mount + "/data/" + rest : path, null);
        if (r.statusCode() == 404 && v2 && "AUTO".equals(cfg.kvVersion)) {
            HttpResponse<String> one = send("GET", path, null);
            if (one.statusCode() == 200) { r = one; v2 = false; }
        }
        if (r.statusCode() == 404) throw new VaultException("Vault has no secret at " + path);
        if (r.statusCode() == 403) throw new VaultException("This Vault login may not read " + path + ". Its policy needs \"read\" on " + (v2 ? mount + "/data/" + rest : path));
        check(r, "read " + path);
        JsonNode data = json(r).path("data");
        if (v2) data = data.path("data");
        Map<String, String> out = new TreeMap<>();
        data.fields().forEachRemaining(e -> out.put(e.getKey(), e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString()));
        if (out.isEmpty()) throw new VaultException("The secret at " + path + " is empty or was deleted");
        return out;
    }

    public String field(Map<String, String> secret, String field, String path) throws VaultException {
        String v = secret.get(field.trim());
        if (v == null || v.isBlank()) throw new VaultException("The secret at " + path + " has no field \"" + field + "\". It has: " + String.join(", ", secret.keySet()));
        return v;
    }

    private JsonNode call(String method, String path, String body, String what) throws VaultException {
        HttpResponse<String> r = send(method, path, body);
        if (r.statusCode() == 400 || r.statusCode() == 403) throw new VaultException("Vault refused to " + what + ": " + errors(r));
        check(r, what);
        return json(r);
    }

    private HttpResponse<String> send(String method, String path, String body) throws VaultException {
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path.replace(" ", "%20"))).timeout(Duration.ofSeconds(15)).header("X-Vault-Request", "true");
            if (token != null) b.header("X-Vault-Token", token);
            if (!VaultConfig.blank(cfg.gatewayToken)) b.header("Authorization", "Bearer " + cfg.gatewayToken.trim().replaceFirst("(?i)^bearer\\s+", ""));
            if (body != null) b.header("Content-Type", "application/json");
            if (!VaultConfig.blank(cfg.namespace)) b.header("X-Vault-Namespace", cfg.namespace.trim());
            b.method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
            return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new VaultException("Interrupted while talking to Vault");
        } catch (javax.net.ssl.SSLException e) {
            throw new VaultException("The certificate of " + cfg.address + " is not trusted. Paste your company's CA certificate in the settings. (" + e.getMessage() + ")", e);
        } catch (IOException | IllegalArgumentException e) {
            throw new VaultException("Vault at " + cfg.address + " cannot be reached: " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()), e);
        }
    }

    private void check(HttpResponse<String> r, String what) throws VaultException {
        int s = r.statusCode();
        if (s / 100 == 2) return;
        if (s == 503) throw new VaultException("Vault is sealed or in maintenance");
        if (s / 100 == 3) throw new VaultException("Vault redirected to another address. Enter the address of the active node or the load balancer.");
        throw new VaultException("Vault could not " + what + " (HTTP " + s + "): " + errors(r));
    }

    private static String errors(HttpResponse<String> r) {
        try {
            List<String> l = new ArrayList<>();
            JSON.readTree(r.body()).path("errors").forEach(x -> l.add(x.asText().trim()));
            return l.isEmpty() ? "no reason given" : String.join("; ", l);
        } catch (IOException | RuntimeException e) {
            return "the answer is not from Vault";
        }
    }

    private static JsonNode json(HttpResponse<String> r) throws VaultException {
        try { return JSON.readTree(r.body()); } catch (IOException e) { throw new VaultException("The answer is not from Vault: check the address"); }
    }

    private static String trim(String p) { return p.trim().replaceAll("^/+|/+$", ""); }
}

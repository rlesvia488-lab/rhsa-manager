package com.rhsa.manager.login;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.rhsa.manager.config.Tls;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.client.oidc.authentication.OidcIdTokenValidator;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/** One WSO2 Identity Server as it described itself: its addresses, and everything needed to talk to it over the company CA. */
class WsoServer {
    static final String ID = "wso2", CALLBACK = "/login/oauth2/code/" + ID;
    private static final ObjectMapper JSON = new ObjectMapper();

    final WsoConfig cfg;
    final Instant readAt = Instant.now();
    final String issuer, authorize, token, keys, userInfo, endSession;
    final ClientRegistration registration;
    final OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> tokenClient;
    final OidcUserService users = new OidcUserService();
    final JwtDecoder decoder;
    private final HttpClient http;

    /** Reads the discovery document. The message of the exception is meant for the user. */
    WsoServer(WsoConfig cfg) throws IOException {
        this.cfg = cfg;
        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).followRedirects(HttpClient.Redirect.NEVER);
        if (!WsoConfig.blank(cfg.caCert)) b.sslContext(Tls.trust(cfg.caCert));
        http = b.build();
        String root = cfg.address + (cfg.tenant.isEmpty() ? "" : "/t/" + cfg.tenant);
        JsonNode d = null;
        String tried = "";
        for (String path : List.of("/oauth2/token/.well-known/openid-configuration", "/oauth2/oidcdiscovery/.well-known/openid-configuration", "/.well-known/openid-configuration")) {
            HttpResponse<String> r = send(HttpRequest.newBuilder(URI.create(root + path)).header("Accept", "application/json"));
            if (r.statusCode() == 200 && r.body().stripLeading().startsWith("{")) { d = JSON.readTree(r.body()); break; }
            tried = "HTTP " + r.statusCode() + " from " + root + path;
        }
        if (d == null) throw new IOException("There is a server at " + cfg.address + ", but it does not answer like WSO2 Identity Server (" + tried + ")");
        issuer = d.path("issuer").asText("");
        authorize = endpoint(d, "authorization_endpoint", true);
        token = endpoint(d, "token_endpoint", true);
        keys = endpoint(d, "jwks_uri", true);
        userInfo = endpoint(d, "userinfo_endpoint", false);
        endSession = endpoint(d, "end_session_endpoint", false);
        if (issuer.isEmpty()) throw new IOException("The WSO2 answer names no issuer");

        registration = ClientRegistration.withRegistrationId(ID).clientName("WSO2").clientId(cfg.clientId.isEmpty() ? "-" : cfg.clientId).clientSecret(cfg.clientSecret)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC).authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri((cfg.appUrl.isEmpty() ? "{baseUrl}" : cfg.appUrl) + CALLBACK).scope(cfg.scopes.split(" "))
                .issuerUri(issuer).authorizationUri(authorize).tokenUri(token).jwkSetUri(keys).userInfoUri(userInfo).userNameAttributeName("sub").build();

        JdkClientHttpRequestFactory f = new JdkClientHttpRequestFactory(http);
        f.setReadTimeout(Duration.ofSeconds(15));
        RestClientAuthorizationCodeTokenResponseClient t = new RestClientAuthorizationCodeTokenResponseClient();
        t.setRestClient(RestClient.builder().requestFactory(f).messageConverters(l -> {
            l.clear();
            l.add(new FormHttpMessageConverter());
            l.add(new OAuth2AccessTokenResponseHttpMessageConverter());
        }).defaultStatusHandler(new OAuth2ErrorResponseErrorHandler()).build());
        tokenClient = t;
        RestTemplate rest = new RestTemplate(f);
        NimbusJwtDecoder n = NimbusJwtDecoder.withJwkSetUri(keys).restOperations(rest)
                .jwsAlgorithms(s -> s.addAll(List.of(SignatureAlgorithm.RS256, SignatureAlgorithm.RS384, SignatureAlgorithm.RS512, SignatureAlgorithm.PS256, SignatureAlgorithm.ES256))).build();
        n.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(), new OidcIdTokenValidator(registration))); // issuer, audience, expiry
        decoder = n;
        RestTemplate info = new RestTemplate(f);
        info.setErrorHandler(new OAuth2ErrorResponseErrorHandler());
        DefaultOAuth2UserService u = new DefaultOAuth2UserService();
        u.setRestOperations(info);
        users.setOauth2UserService(u);
    }

    private String endpoint(JsonNode d, String name, boolean needed) throws IOException {
        String u = d.path(name).asText("");
        if (u.isEmpty() && !needed) return null;
        if (!u.matches("https?://\\S+") || (cfg.address.startsWith("https:") && !u.startsWith("https:"))) {
            throw new IOException("WSO2 gives no usable " + name + (u.isEmpty() ? "" : ": " + u));
        }
        return u;
    }

    HttpResponse<String> send(HttpRequest.Builder b) throws IOException {
        try {
            return http.send(b.timeout(Duration.ofSeconds(15)).build(), HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while talking to WSO2");
        } catch (javax.net.ssl.SSLException e) {
            throw new IOException("The certificate of " + cfg.address + " is not trusted. Paste your company's CA certificate below, and use the name that is in the WSO2 certificate. (" + e.getMessage() + ")", e);
        } catch (IOException e) {
            throw new IOException("WSO2 at " + cfg.address + " cannot be reached: " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()), e);
        }
    }

    /** Null when WSO2 knows the client ID and secret. It is asked with a made-up code: a known client gets "wrong code", an unknown one "wrong client". */
    String clientProblem(String redirectUri) throws IOException {
        String basic = Base64.getEncoder().encodeToString((enc(cfg.clientId) + ":" + enc(cfg.clientSecret)).getBytes(StandardCharsets.UTF_8));
        HttpResponse<String> r = send(HttpRequest.newBuilder(URI.create(token)).header("Authorization", "Basic " + basic).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString("grant_type=authorization_code&code=connection-test&redirect_uri=" + enc(redirectUri))));
        String error = "";
        try { error = JSON.readTree(r.body()).path("error").asText(""); } catch (IOException ignored) { }
        if (error.equals("invalid_client") || error.isEmpty()) return "WSO2 does not accept this client ID and secret (HTTP " + r.statusCode() + ")";
        if (error.equals("unauthorized_client") || error.equals("unsupported_grant_type")) return "In WSO2, allow the grant type \"Code\" for this application";
        return null;
    }

    int keyCount() throws IOException {
        HttpResponse<String> r = send(HttpRequest.newBuilder(URI.create(keys)));
        return r.statusCode() == 200 ? JSON.readTree(r.body()).path("keys").size() : 0;
    }

    static String enc(String s) { return URLEncoder.encode(s, StandardCharsets.UTF_8); }
}

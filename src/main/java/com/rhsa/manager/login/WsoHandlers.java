package com.rhsa.manager.login;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.rhsa.manager.audit.AuditService;
import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestCustomizers;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoderFactory;
import org.springframework.security.web.csrf.CsrfException;
import org.springframework.stereotype.Component;
import org.springframework.web.servlet.support.ServletUriComponentsBuilder;

import java.io.IOException;
import java.util.Map;

/** What the browser gets to see around a sign-in. Reasons go to the log and to Settings > Sign-in, never into the address bar. */
@Component
public class WsoHandlers {
    private static final String START = "/oauth2/authorization/" + WsoServer.ID;
    static final String REFUSED = "rhsa.refused";
    private static final ObjectMapper JSON = new ObjectMapper();
    private final WsoLogin wso;
    private final AuditService audit;

    public WsoHandlers(WsoLogin wso, AuditService audit) {
        this.wso = wso;
        this.audit = audit;
    }

    public OAuth2AuthorizationRequestResolver resolver() {
        DefaultOAuth2AuthorizationRequestResolver r = new DefaultOAuth2AuthorizationRequestResolver(wso, "/oauth2/authorization");
        r.setAuthorizationRequestCustomizer(OAuth2AuthorizationRequestCustomizers.withPkce());
        return new OAuth2AuthorizationRequestResolver() {
            @Override public OAuth2AuthorizationRequest resolve(HttpServletRequest req) { return other(req, r.resolve(req)); }
            @Override public OAuth2AuthorizationRequest resolve(HttpServletRequest req, String id) { return other(req, r.resolve(req, id)); }
        };
    }

    /** "Use another account": WSO2 asks for a password even if the browser is still signed in there. */
    private static OAuth2AuthorizationRequest other(HttpServletRequest req, OAuth2AuthorizationRequest a) {
        return a == null || req.getParameter("other") == null ? a : OAuth2AuthorizationRequest.from(a).additionalParameters(p -> p.put("prompt", "login")).build();
    }

    public OAuth2AccessTokenResponse token(OAuth2AuthorizationCodeGrantRequest r) { return wso.serverOrFail().tokenClient.getTokenResponse(r); }

    public OidcUser user(OidcUserRequest r) { return wso.load(r); }

    /** Checks signature, issuer, audience and expiry of the ID token with the keys WSO2 publishes. */
    @Component
    static class IdTokens implements JwtDecoderFactory<ClientRegistration> {
        private final WsoLogin wso;
        IdTokens(WsoLogin wso) { this.wso = wso; }
        @Override public JwtDecoder createDecoder(ClientRegistration r) { return wso.serverOrFail().decoder; }
    }

    /** Before the redirect: is WSO2 there at all? And the way back from a WSO2 sign-out, which carries no answer to check. */
    public Filter guard() {
        return (rq, rs, chain) -> {
            HttpServletRequest req = (HttpServletRequest) rq;
            HttpServletResponse res = (HttpServletResponse) rs;
            String path = req.getRequestURI().substring(req.getContextPath().length());
            if (path.equals(START)) {
                try {
                    wso.server();
                } catch (IOException e) {
                    back(res, wso.enabled() ? "unreachable" : "off");
                    return;
                }
            } else if (path.startsWith("/oauth2/authorization/")) {
                res.sendError(HttpServletResponse.SC_NOT_FOUND);
                return;
            } else if (path.equals(WsoServer.CALLBACK) && req.getParameter("code") == null && req.getParameter("error") == null) {
                res.sendRedirect("/");
                return;
            }
            chain.doFilter(rq, rs);
        };
    }

    public void localSuccess(HttpServletRequest req, HttpServletResponse res, Authentication a) {
        audit.recordAs(a.getName(), "SIGN_IN", "local account", null);
        res.setStatus(HttpServletResponse.SC_NO_CONTENT);
    }

    public void success(HttpServletRequest req, HttpServletResponse res, Authentication a) throws IOException {
        audit.recordAs(a.getName(), "SIGN_IN", "WSO2", wso.isAdmin(a) ? "administrator" : "user");
        res.sendRedirect("/");
    }

    public void failure(HttpServletRequest req, HttpServletResponse res, AuthenticationException e) throws IOException {
        String code = e instanceof OAuth2AuthenticationException o ? o.getError().getErrorCode() : "";
        String why = e instanceof OAuth2AuthenticationException o && o.getError().getDescription() != null ? o.getError().getDescription() : String.valueOf(e.getMessage());
        why = why.replaceAll("\\p{Cntrl}", " ");
        why = why.substring(0, Math.min(why.length(), 600));
        if (e instanceof WsoLogin.NotAllowed n) req.getSession().setAttribute(REFUSED, n.user); // named on the sign-in page of this browser only
        if (code.equals("not_allowed")) audit.recordAs("system", "SIGN_IN_REFUSED", "WSO2", why);
        wso.failed((code.isEmpty() || !code.matches("[a-z_]+") ? "" : code + ": ") + why);
        back(res, switch (code) {
            case "not_allowed" -> "not-allowed";
            case "access_denied" -> "cancelled";
            case "unreachable" -> "unreachable";
            case "authorization_request_not_found" -> "expired";
            default -> "failed";
        });
    }

    private static void back(HttpServletResponse res, String reason) throws IOException { res.sendRedirect("/?signin=" + reason); }

    /** A WSO2 user has to be signed out there as well, or the next click on "Sign in" lets anybody back in. */
    public void signedOut(HttpServletRequest req, HttpServletResponse res, Authentication a) throws IOException {
        String url = wso.endSession(a, root(req));
        if (url == null) { res.setStatus(HttpServletResponse.SC_NO_CONTENT); return; }
        res.setContentType("application/json");
        res.setHeader("Cache-Control", "no-store");
        JSON.writeValue(res.getOutputStream(), Map.of("next", url));
    }

    public void denied(HttpServletRequest req, HttpServletResponse res, AccessDeniedException e) throws IOException {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        if (e instanceof CsrfException) res.sendError(HttpServletResponse.SC_FORBIDDEN, "The page was open too long. Reload it and try again.");
        else if (!wso.mayUse(a)) {
            if (req.getSession(false) != null) req.getSession(false).invalidate(); // too old, or no longer allowed
            res.sendError(HttpServletResponse.SC_UNAUTHORIZED);
        } else res.sendError(HttpServletResponse.SC_FORBIDDEN, "Only an administrator can do this");
    }

    /** https://host[:port] as the browser sees it */
    public static String root(HttpServletRequest req) { return ServletUriComponentsBuilder.fromContextPath(req).build().toUriString().replaceAll("/+$", ""); }
}

package com.rhsa.manager.login;

import com.rhsa.manager.config.AppProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Sign-in with WSO2 Identity Server (OpenID Connect), and who may do what. Two kinds of people:
 * administrators open the settings, everybody else works with everything else.
 * The local account from the configuration is always an administrator, so a wrong WSO2 setting locks nobody out.
 * The rules are read on every request: taking somebody off the list works at once, without a new sign-in.
 */
@Service
public class WsoLogin implements ClientRegistrationRepository {
    private static final Logger log = LoggerFactory.getLogger(WsoLogin.class);
    /** After this time WSO2 is asked again, also when the page stays open: a user disabled there is out by then. */
    static final Duration MAX_SESSION = Duration.ofHours(10);
    private static final Duration REREAD = Duration.ofHours(1);

    private final WsoStore store;
    private volatile WsoConfig cfg;
    private volatile WsoServer server;
    private volatile String lastError;
    private volatile Instant lastOk;
    private volatile String lastPerson;
    private volatile boolean onlyId;

    public WsoLogin(AppProperties props, Environment env) {
        this.store = new WsoStore(Path.of(props.getDataDir()), env);
        this.cfg = store.load();
    }

    public WsoConfig config() { return cfg; }
    public boolean enabled() { return cfg.enabled; }
    List<String> locked() { return store.locked(); }
    public String lastError() { return lastError; }
    public Instant lastOk() { return lastOk; }
    /** Who came last and with which groups: shows the administrator what WSO2 really sends */
    String lastPerson() { return lastPerson; }
    /** WSO2 sent an internal ID instead of the user name */
    boolean onlyId() { return onlyId; }
    void failed(String why) { lastError = why; log.warn("WSO2 sign-in: {}", why); }

    /** An empty secret means "keep the stored one", but only for the same server: it is never sent somewhere else. */
    private WsoConfig complete(WsoConfig in) {
        WsoConfig c = WsoStore.copy(in);
        c.tidy();
        if (c.clientSecret.isEmpty() && c.address.equals(cfg.address) && c.clientId.equals(cfg.clientId)) c.clientSecret = cfg.clientSecret;
        return c;
    }

    public synchronized void save(WsoConfig in) throws IOException {
        WsoConfig c = complete(in);
        c.validate();
        if (!c.caCert.isEmpty()) {
            try { com.rhsa.manager.config.Tls.trust(c.caCert); } catch (IOException e) { throw new IllegalArgumentException(e.getMessage()); }
        }
        store.save(c);
        cfg = store.load();
        server = null;
        lastError = null;
    }

    /** The WSO2 server, described by itself. Read when first needed, so the app also starts while WSO2 is down. */
    synchronized WsoServer server() throws IOException {
        if (!cfg.enabled) throw new IOException("Sign-in with WSO2 is turned off");
        WsoServer s = server;
        if (s != null && s.readAt.isAfter(Instant.now().minus(REREAD))) return s;
        try {
            server = new WsoServer(cfg);
        } catch (IOException e) {
            if (s == null) { failed(e.getMessage()); throw e; }
            log.warn("WSO2 could not be read again, the known addresses stay in use: {}", e.getMessage());
        }
        return server;
    }

    WsoServer serverOrFail() {
        try { return server(); } catch (IOException e) { throw new OAuth2AuthenticationException(new OAuth2Error("unreachable", e.getMessage(), null), e); }
    }

    @Override
    public ClientRegistration findByRegistrationId(String id) {
        if (!WsoServer.ID.equals(id) || !cfg.enabled) return null;
        return serverOrFail().registration;
    }

    // ------------------------------------------------------------------ people

    /** Signed in at WSO2, but not welcome here */
    static class NotAllowed extends OAuth2AuthenticationException {
        final String user;
        NotAllowed(String user, OAuth2Error e) { super(e); this.user = user; }
    }

    private OidcUser claims(OidcUserRequest req) {
        try {
            return serverOrFail().users.loadUser(req);
        } catch (OAuth2AuthenticationException e) {
            // WSO2 reuses access tokens: after a change of the subject attribute its user info still names the old one for a while.
            // The ID token is signed and new, so it is enough by itself.
            if (!"invalid_user_info_response".equals(e.getError().getErrorCode())) throw e;
            log.warn("WSO2 user info was not usable, only the ID token is read: {}", e.getMessage());
            return new DefaultOidcUser(List.of(), req.getIdToken());
        }
    }

    OidcUser load(OidcUserRequest req) {
        OidcUser u = claims(req);
        String claim = !cfg.nameClaim.isEmpty() ? cfg.nameClaim : u.getClaims().get("username") instanceof String s && !s.isBlank() ? "username" : "sub";
        if (!(u.getClaims().get(claim) instanceof String name) || name.isBlank()) {
            throw new OAuth2AuthenticationException(new OAuth2Error("no_name", "WSO2 sent no claim \"" + claim + "\". It sent: " + String.join(", ", new TreeSet<>(u.getClaims().keySet())), null));
        }
        // No rights are taken over from the token: they are decided below, on every request.
        OidcUser user = new DefaultOidcUser(List.of(new SimpleGrantedAuthority("ROLE_USER")), u.getIdToken(), u.getUserInfo(), claim);
        if (!allowed(user)) {
            throw new NotAllowed(user.getName(), new OAuth2Error("not_allowed", user.getName() + " signed in at WSO2 but is in none of the allowed groups. Groups sent by WSO2: "
                    + (groups(user).isEmpty() ? "none" : String.join(", ", groups(user))), null));
        }
        lastOk = Instant.now();
        lastPerson = user.getName() + (groups(user).isEmpty() ? ", no groups" : ", groups: " + String.join(", ", groups(user)));
        onlyId = claim.equals("sub") && name.matches("[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}");
        lastError = null;
        return user;
    }

    /** Signed in, and still welcome */
    public boolean mayUse(Authentication a) {
        if (a == null || !a.isAuthenticated() || a instanceof AnonymousAuthenticationToken) return false;
        if (!(a.getPrincipal() instanceof OidcUser u)) return true;
        Instant since = u.getIdToken().getIssuedAt();
        return cfg.enabled && since != null && since.isAfter(Instant.now().minus(MAX_SESSION)) && allowed(u);
    }

    public boolean isAdmin(Authentication a) {
        if (!mayUse(a)) return false;
        if (!(a.getPrincipal() instanceof OidcUser u)) return a.getAuthorities().stream().anyMatch(x -> x.getAuthority().equals("ROLE_ADMIN"));
        String name = plain(u.getName());
        return cfg.admins.stream().anyMatch(x -> plain(x).equals(name)) || inOne(u, cfg.adminGroups);
    }

    private boolean allowed(OidcUser u) {
        return cfg.allowedGroups.isEmpty() || inOne(u, cfg.allowedGroups) || inOne(u, cfg.adminGroups)
                || cfg.admins.stream().anyMatch(x -> plain(x).equals(plain(u.getName())));
    }

    private boolean inOne(OidcUser u, List<String> wanted) {
        if (wanted.isEmpty()) return false;
        Set<String> have = new HashSet<>();
        for (String g : groups(u)) have.add(plain(g));
        return wanted.stream().anyMatch(w -> have.contains(plain(w)));
    }

    Set<String> groups(OidcUser u) {
        Set<String> out = new TreeSet<>();
        for (String claim : cfg.groupClaim.isEmpty() ? List.of("groups", "roles") : List.of(cfg.groupClaim)) {
            Object v = u.getClaims().get(claim);
            if (v instanceof Collection<?> l) l.forEach(x -> out.add(String.valueOf(x)));
            else if (v instanceof String s) for (String x : s.split(",")) if (!x.isBlank()) out.add(x.trim());
        }
        return out;
    }

    /** WSO2 user names ignore case, and it may write the main user store and the main tenant around them. Other stores and tenants stay visible: they are other people. */
    static String plain(String n) {
        return n.trim().toLowerCase(Locale.ROOT).replaceFirst("^primary/", "").replaceFirst("@carbon\\.super$", "");
    }

    /** Where to send the browser so that the WSO2 session ends too. Null when that is not possible. */
    String endSession(Authentication a, String appRoot) {
        WsoServer s = server;
        if (s == null || s.endSession == null || !(a != null && a.getPrincipal() instanceof OidcUser u)) return null;
        return s.endSession + (s.endSession.contains("?") ? "&" : "?") + "id_token_hint=" + WsoServer.enc(u.getIdToken().getTokenValue())
                + "&post_logout_redirect_uri=" + WsoServer.enc(callback(appRoot));
    }

    /** The one address to register in WSO2 */
    public String callback(String appRoot) { return (cfg.appUrl.isEmpty() ? appRoot : cfg.appUrl) + WsoServer.CALLBACK; }

    // ------------------------------------------------------------------ test button

    public record Step(boolean ok, String name, String text) {}

    public List<Step> test(WsoConfig in, String appRoot) {
        List<Step> out = new ArrayList<>();
        WsoConfig c = complete(in);
        c.enabled = true;
        try { c.validate(); } catch (IllegalArgumentException e) { return List.of(new Step(false, "Settings", e.getMessage())); }
        WsoServer s;
        try {
            s = new WsoServer(c);
            out.add(new Step(true, "Reach WSO2", "Found " + s.issuer));
        } catch (IOException e) {
            out.add(new Step(false, "Reach WSO2", e.getMessage()));
            return out;
        }
        String mine = host(c.address), theirs = host(s.authorize);
        if (!mine.equalsIgnoreCase(theirs)) {
            boolean local = theirs.startsWith("localhost") && !mine.startsWith("localhost");
            out.add(new Step(!local, "Login page", "WSO2 sends people to " + theirs + (local ? ", which only works on the WSO2 server itself. Set [server] hostname in its deployment.toml." : ". Browsers must be able to open that address.")));
        }
        try {
            int n = s.keyCount();
            out.add(new Step(n > 0, "Signing keys", n > 0 ? n + (n == 1 ? " key" : " keys") + " to check who signed in" : "WSO2 publishes no keys at " + s.keys));
        } catch (IOException e) { out.add(new Step(false, "Signing keys", e.getMessage())); }
        try {
            String p = s.clientProblem((c.appUrl.isEmpty() ? appRoot : c.appUrl) + WsoServer.CALLBACK);
            out.add(new Step(p == null, "Client ID and secret", p == null ? "Accepted" : p));
        } catch (IOException e) { out.add(new Step(false, "Client ID and secret", e.getMessage())); }
        if (c.admins.isEmpty() && c.adminGroups.isEmpty()) out.add(new Step(false, "Administrators", "None entered: only the local account can open the settings"));
        return out;
    }

    private static String host(String url) { return Objects.requireNonNullElse(URI.create(url).getAuthority(), url).replaceFirst(url.startsWith("https:") ? ":443$" : ":80$", ""); }
}

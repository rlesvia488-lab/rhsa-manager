package com.rhsa.manager.login;

import com.rhsa.manager.audit.AuditService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.time.Instant;
import java.util.List;
import java.util.Map;

@RestController
public class LoginController {
    private final WsoLogin wso;
    private final AuditService audit;

    public LoginController(WsoLogin wso, AuditService audit) {
        this.wso = wso;
        this.audit = audit;
    }

    /** Open to everybody: what the sign-in page has to show. */
    @GetMapping("/login/options")
    public Map<String, Object> options(HttpServletRequest req) {
        Object refused = req.getSession(false) == null ? null : req.getSession(false).getAttribute(WsoHandlers.REFUSED);
        return Map.of("wso", wso.enabled(), "refused", refused == null ? "" : refused);
    }

    /** config never holds the secret; hasSecret only says that one is stored. */
    public record View(WsoConfig config, boolean hasSecret, String callback, String lastError, Instant lastOk, String lastPerson, boolean onlyId, List<String> locked) {}

    @GetMapping("/api/settings/login")
    public View view(HttpServletRequest req) {
        WsoConfig c = WsoStore.copy(wso.config());
        boolean has = !c.clientSecret.isEmpty();
        c.clientSecret = "";
        return new View(c, has, wso.callback(WsoHandlers.root(req)), wso.lastError(), wso.lastOk(), wso.lastPerson(), wso.onlyId(), wso.locked());
    }

    @PutMapping("/api/settings/login")
    public View save(@RequestBody WsoConfig c, HttpServletRequest req) {
        try {
            wso.save(c);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "The settings could not be written: " + e.getMessage());
        }
        WsoConfig n = wso.config();
        audit.record("SETTINGS_SIGN_IN", n.address, (n.enabled ? "on" : "off") + ", administrators " + n.admins + ", administrator groups " + n.adminGroups + ", allowed groups " + n.allowedGroups);
        return view(req);
    }

    @PostMapping("/api/settings/login/test")
    public List<WsoLogin.Step> test(@RequestBody WsoConfig c, HttpServletRequest req) {
        audit.record("SETTINGS_SIGN_IN_TEST", c.address, null);
        return wso.test(c, WsoHandlers.root(req));
    }
}

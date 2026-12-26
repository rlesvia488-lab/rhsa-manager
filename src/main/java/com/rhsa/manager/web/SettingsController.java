package com.rhsa.manager.web;

import com.rhsa.manager.audit.AuditService;
import com.rhsa.manager.fleet.PlacementService;
import com.rhsa.manager.settings.ColumnNames;
import com.rhsa.manager.vault.VaultConfig;
import com.rhsa.manager.vault.VaultService;
import com.rhsa.manager.web.Dtos.Message;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.IOException;
import java.time.Instant;
import java.util.*;

@RestController
@RequestMapping("/api/settings")
public class SettingsController {
    private final VaultService vault;
    private final PlacementService placement;
    private final ColumnNames columns;
    private final AuditService audit;
    private final com.rhsa.manager.fleet.ReachService reach;

    public SettingsController(VaultService vault, PlacementService placement, ColumnNames columns, AuditService audit, com.rhsa.manager.fleet.ReachService reach) {
        this.reach = reach;
        this.vault = vault;
        this.placement = placement;
        this.columns = columns;
        this.audit = audit;
    }

    /** config never holds a secret; the has... fields only say that one is stored. */
    public record VaultView(VaultConfig config, boolean hasToken, boolean hasSecretId, boolean hasGatewayToken, boolean restartNeeded, String lastError, Instant lastOk, boolean builtInDatabase) {}

    @GetMapping("/vault")
    public VaultView vault() {
        VaultConfig c = vault.config();
        com.fasterxml.jackson.databind.ObjectMapper m = new com.fasterxml.jackson.databind.ObjectMapper();
        VaultConfig copy = m.convertValue(c, VaultConfig.class);
        copy.token = "";
        copy.secretId = "";
        copy.gatewayToken = "";
        return new VaultView(copy, c.token != null && !c.token.isBlank(), c.secretId != null && !c.secretId.isBlank(), c.gatewayToken != null && !c.gatewayToken.isBlank(), vault.restartNeeded(), vault.lastError(), vault.lastOk(),
                vault.configuredDbUrl().startsWith("jdbc:h2"));
    }

    @PutMapping("/vault")
    public VaultView saveVault(@RequestBody VaultConfig c) {
        try {
            vault.save(c);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage());
        } catch (IOException e) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "The settings could not be written: " + e.getMessage());
        }
        audit.record("SETTINGS_VAULT", vault.config().address, (vault.config().enabled ? "on" : "off") + ", SSH keys " + (vault.config().ssh ? "on" : "off") + ", database " + (vault.config().db ? "on" : "off"));
        return vault();
    }

    @PostMapping("/vault/test")
    public List<VaultService.Step> testVault(@RequestBody VaultConfig c) {
        audit.record("SETTINGS_VAULT_TEST", c.address, null);
        return vault.test(c);
    }

    public record Rules(List<String> rules, List<String> defaults) {}

    @GetMapping("/placement")
    public Rules placement() { return new Rules(placement.ruleText(), PlacementService.DEFAULT_RULES); }

    @PostMapping("/placement/preview")
    public PlacementService.Preview preview(@RequestBody Rules r) { return check(() -> placement.preview(clean(r))); }

    @PutMapping("/placement")
    public Message savePlacement(@RequestBody Rules r) {
        int n = check(() -> placement.saveRules(clean(r)));
        audit.record("SETTINGS_PLACEMENT", clean(r).size() + " rules", n + " servers moved");
        return new Message("Saved. " + n + (n == 1 ? " server" : " servers") + " moved to another trigram or environment.");
    }

    @GetMapping("/access")
    public com.rhsa.manager.fleet.ReachService.Rule access() { return reach.rule(); }

    @PostMapping("/access/preview")
    public com.rhsa.manager.fleet.ReachService.Preview previewAccess(@RequestBody com.rhsa.manager.fleet.ReachService.Rule r) { return check(() -> reach.preview(r)); }

    @PutMapping("/access")
    public com.rhsa.manager.fleet.ReachService.Preview saveAccess(@RequestBody com.rhsa.manager.fleet.ReachService.Rule r) {
        var p = check(() -> reach.save(r));
        audit.record("SETTINGS_SSH_ACCESS", p.byHand() + " servers by hand, " + p.ssh() + " over SSH", reach.rule().toString());
        return p;
    }

    @GetMapping("/columns")
    public List<ColumnNames.Field> columns() { return columns.view(); }

    @PutMapping("/columns")
    public List<ColumnNames.Field> saveColumns(@RequestBody Map<String, List<String>> own) {
        check(() -> { columns.save(own); return null; });
        audit.record("SETTINGS_COLUMNS", "weekly file", own.toString());
        return columns.view();
    }

    private static List<String> clean(Rules r) { return r.rules() == null ? List.of() : r.rules().stream().filter(Objects::nonNull).map(String::trim).filter(s -> !s.isEmpty()).toList(); }

    private static <T> T check(java.util.function.Supplier<T> s) {
        try { return s.get(); } catch (IllegalArgumentException e) { throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage()); }
    }
}

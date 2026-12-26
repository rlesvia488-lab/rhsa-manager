package com.rhsa.manager.vault;

import java.util.regex.Pattern;

/** The Vault connection and where the secrets are in it. token and secretId never leave the server. */
public class VaultConfig {
    public boolean enabled;
    public String address = "";
    public String namespace = "";
    /** PEM of the company CA, when the Vault certificate is not signed by a public one */
    public String caCert = "";
    /** TOKEN or APPROLE */
    public String auth = "APPROLE";
    public String token = "";
    public String approleMount = "approle";
    public String roleId = "";
    public String secretId = "";
    /** Sent as "Authorization: Bearer ..." on every call. Only for a gateway in front of Vault that asks for it. */
    public String gatewayToken = "";
    /** AUTO, 1 or 2 */
    public String kvVersion = "AUTO";

    public boolean ssh;
    /** Optional field in the first key's secret that holds the SSH user name */
    public String sshUserField = "";
    public String key1Path = "";
    public String key1Field = "private_key";
    public String key1PassField = "";
    public String key2Path = "";
    public String key2Field = "private_key";
    public String key2PassField = "";

    public boolean db;
    public String dbPath = "";
    public String dbUserField = "username";
    public String dbPasswordField = "password";
    /** PostgreSQL server. Empty = use the database address from the configuration file. */
    public String dbHost = "";
    public int dbPort = 5432;
    public String dbName = "rhsa";
    public String dbSslMode = "prefer";

    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9._-]{1,253}"), NAME = Pattern.compile("[A-Za-z0-9_-]{1,63}");

    public boolean hasLogin() { return "TOKEN".equals(auth) ? !blank(token) : !blank(roleId) && !blank(secretId); }

    /** Null = the address in the configuration file stays in use. Built from parts, so no driver options can be slipped in. */
    public String jdbcUrl() {
        return blank(dbHost) ? null : "jdbc:postgresql://" + dbHost + ":" + dbPort + "/" + dbName + "?sslmode=" + dbSslMode + "&connectTimeout=10";
    }

    /** Accepts the full login address too: https://vault/v1/auth/approle/login becomes https://vault */
    static String cleanAddress(String a) { return a == null ? "" : a.trim().replaceFirst("/v1(/.*)?$", "").replaceFirst("/ui(/.*)?$", "").replaceAll("/+$", ""); }

    /** Throws IllegalArgumentException with a message for the user. */
    public void validate() {
        if (!address.matches("https?://[A-Za-z0-9._:\\[\\]-]+/?")) throw new IllegalArgumentException("The Vault address must look like https://vault.company.local:8200");
        if (!auth.equals("TOKEN") && !auth.equals("APPROLE")) throw new IllegalArgumentException("Unknown login method " + auth);
        if (!kvVersion.matches("AUTO|1|2")) throw new IllegalArgumentException("Unknown KV version " + kvVersion);
        if (ssh && (blank(key1Path) || blank(key1Field))) throw new IllegalArgumentException("Enter the path and field of the first SSH key");
        if (db) {
            if (blank(dbPath) || blank(dbUserField) || blank(dbPasswordField)) throw new IllegalArgumentException("Enter the path and the field names of the database login");
            if (!blank(dbHost) && (!HOST.matcher(dbHost).matches() || !NAME.matcher(dbName).matches() || dbPort < 1 || dbPort > 65535)) {
                throw new IllegalArgumentException("The database server, port or name is not valid");
            }
            if (!dbSslMode.matches("disable|prefer|require|verify-ca|verify-full")) throw new IllegalArgumentException("Unknown SSL mode " + dbSslMode);
        }
        for (String p : new String[]{key1Path, key2Path, dbPath, approleMount}) {
            if (p != null && (p.contains("..") || !p.matches("[A-Za-z0-9 ._/@+=-]*"))) throw new IllegalArgumentException("The path " + p + " has characters Vault paths cannot have");
        }
    }

    static boolean blank(String s) { return s == null || s.isBlank(); }
}

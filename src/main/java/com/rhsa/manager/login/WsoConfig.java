package com.rhsa.manager.login;

import java.util.ArrayList;
import java.util.List;

/** The WSO2 Identity Server the team signs in with. clientSecret never leaves the server. */
public class WsoConfig {
    public boolean enabled;
    /** https://wso2.company.local:9443 */
    public String address = "";
    /** Only for a tenant other than the main one (carbon.super) */
    public String tenant = "";
    public String clientId = "";
    public String clientSecret = "";
    /** Address people use to open this app. Empty = as the browser sent it. */
    public String appUrl = "";
    /** WSO2 user names that may open the settings */
    public List<String> admins = new ArrayList<>();
    /** WSO2 groups or roles that may open the settings */
    public List<String> adminGroups = new ArrayList<>();
    /** WSO2 groups or roles that may sign in. Empty = everybody WSO2 lets in. */
    public List<String> allowedGroups = new ArrayList<>();
    /** Claim with the user name. Empty = "username", else "sub". */
    public String nameClaim = "";
    /** Claim with the groups. Empty = "groups" and "roles". */
    public String groupClaim = "";
    public String scopes = "openid profile groups roles";
    public String caCert = "";

    /** The address of the server only: people tend to paste the console, the discovery page or an endpoint. */
    static String cleanAddress(String a) {
        return a == null ? "" : a.trim().replaceFirst("/(t/|oauth2|oidc|carbon|console|myaccount|authenticationendpoint|\\.well-known).*$", "").replaceAll("/+$", "");
    }

    void tidy() {
        String raw = address == null ? "" : address;
        if (blank(tenant)) {
            java.util.regex.Matcher m = java.util.regex.Pattern.compile("^https?://[^/]+/t/([^/]+)").matcher(raw.trim());
            if (m.find() && !m.group(1).equals("carbon.super")) tenant = m.group(1);
        }
        address = cleanAddress(raw);
        tenant = trim(tenant);
        clientId = trim(clientId);
        clientSecret = trim(clientSecret);
        appUrl = trim(appUrl).replaceAll("/+$", "");
        nameClaim = trim(nameClaim);
        groupClaim = trim(groupClaim);
        scopes = trim(scopes).replaceAll("[,\\s]+", " ");
        if (scopes.isEmpty()) scopes = "openid profile groups roles";
        if (!List.of(scopes.split(" ")).contains("openid")) scopes = "openid " + scopes;
        caCert = trim(caCert);
        admins = lines(admins);
        adminGroups = lines(adminGroups);
        allowedGroups = lines(allowedGroups);
    }

    /** Throws IllegalArgumentException with a message for the user. */
    void validate() {
        if (!enabled && blank(address)) return;
        String url = "https?://[A-Za-z0-9._:\\[\\]-]+";
        if (!address.matches(url)) throw new IllegalArgumentException("The WSO2 address must look like https://wso2.company.local:9443");
        if (!tenant.matches("[A-Za-z0-9._-]*")) throw new IllegalArgumentException("The tenant is a domain name, for example company.com");
        if (!appUrl.isEmpty() && !appUrl.matches(url)) throw new IllegalArgumentException("The address of this app must look like https://rhsa.company.local, with nothing behind it");
        if (enabled && (clientId.isEmpty() || clientSecret.isEmpty())) throw new IllegalArgumentException("Enter the client ID and the client secret from WSO2");
    }

    private static List<String> lines(List<String> l) {
        return l == null ? new ArrayList<>() : new ArrayList<>(l.stream().filter(java.util.Objects::nonNull).map(String::trim).filter(s -> !s.isEmpty()).distinct().toList());
    }

    private static String trim(String s) { return s == null ? "" : s.trim(); }
    static boolean blank(String s) { return s == null || s.isBlank(); }
}

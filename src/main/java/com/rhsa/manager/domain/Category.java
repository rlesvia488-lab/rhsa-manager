package com.rhsa.manager.domain;

import java.util.Locale;

/** Which team and which kind of check a finding belongs to. Stored as text. */
public enum Category {
    RHEL, APACHE, TOMCAT, WSO2, SPRING, JAVA, OTHER;

    public static Category of(boolean hasRhsa, String title, String results) {
        if (hasRhsa) return RHEL;
        Category c = fromText(title);
        return c == OTHER ? fromText(results) : c;
    }

    private static Category fromText(String text) {
        if (text == null) return OTHER;
        String t = text.toLowerCase(Locale.ROOT);
        if (t.contains("wso2")) return WSO2;
        if (t.contains("spring framework") || t.contains("spring boot") || t.contains("spring security") || t.contains("spring cloud")
                || t.contains("spring4shell") || t.contains("springframework") || t.matches("(?s).*\\bspring-[a-z].*")) return SPRING;
        if (t.contains("tomcat")) return TOMCAT;
        if (t.contains("apache http") || t.contains("httpd") || t.matches("(?s).*\\bapache 2\\..*")) return APACHE;
        if (t.contains("log4j") || t.contains("java") || t.contains("jdk") || t.contains(".jar") || t.contains("commons-")
                || t.contains("apache commons") || t.contains("struts") || t.contains("jackson")) return JAVA;
        return OTHER;
    }
}

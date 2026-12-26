package com.rhsa.manager.scan;

import jakarta.persistence.*;
import java.time.Instant;

/** An application or library found on a server that RPM does not manage. Replaced on every scan. */
@Entity
@Table(name = "component", indexes = {@Index(name = "ix_component_host", columnList = "hostId"),
        @Index(name = "ix_component_name", columnList = "name")})
public class Component {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    public Long id;
    public Long hostId;
    /** HTTPD, TOMCAT, WSO2, SPRING_BOOT, LIBRARY */
    @Column(length = 16)
    public String type;
    @Column(length = 200)
    public String name;
    @Column(length = 100)
    public String version;
    @Column(length = 1000)
    public String path;
    /** RPM that owns the file, if any */
    @Column(length = 300)
    public String rpmOwner;
    public Boolean running;
    public Instant scannedAt;

    public static Component of(String type, String name, String version, String path) {
        Component c = new Component();
        c.type = type;
        c.name = name;
        c.version = version;
        c.path = path;
        return c;
    }
}

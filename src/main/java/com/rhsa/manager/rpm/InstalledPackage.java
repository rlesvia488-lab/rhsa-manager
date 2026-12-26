package com.rhsa.manager.rpm;

/** One line of rpm -qa on a server. */
public record InstalledPackage(String name, Evr evr, String arch, long installTime) {
    @Override
    public String toString() { return name + "-" + evr + "." + arch; }
}

package com.rhsa.manager.ssh;

/** name is KEY1 or KEY2. pem holds the key itself when it comes from Vault; otherwise path is a file. error = it could not be fetched. */
public record SshKeyRef(String name, String path, String passphrase, String pem, String error) {
    public SshKeyRef(String name, String path, String passphrase) { this(name, path, passphrase, null, null); }

    public static SshKeyRef failed(String name, String error) { return new SshKeyRef(name, null, null, null, error); }

    public boolean configured() { return path != null && !path.isBlank(); }

    @Override
    public String toString() { return name + "(" + path + ")"; } // never print the key or its passphrase
}

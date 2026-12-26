package com.rhsa.manager.ssh;

import org.apache.sshd.common.NamedResource;
import org.apache.sshd.common.config.keys.FilePasswordProvider;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.util.security.SecurityUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;

/** Reads a private key from a file or from the text Vault gave. */
public final class KeyLoader {
    private KeyLoader() {}

    public static List<KeyPair> load(SshKeyRef key) throws Exception {
        byte[] text;
        if (key.pem() != null) text = key.pem().getBytes(StandardCharsets.UTF_8);
        else {
            Path p = Path.of(key.path());
            if (!Files.isReadable(p)) throw new IOException("file missing or not readable");
            text = Files.readAllBytes(p);
        }
        FilePasswordProvider pw = key.passphrase() == null || key.passphrase().isEmpty() ? FilePasswordProvider.EMPTY : FilePasswordProvider.of(key.passphrase());
        List<KeyPair> list = new ArrayList<>();
        Iterable<KeyPair> found = SecurityUtils.loadKeyPairIdentities(null, NamedResource.ofName(key.name()), new ByteArrayInputStream(text), pw);
        if (found != null) found.forEach(list::add);
        if (list.isEmpty()) throw new IOException("no private key found in it");
        return list;
    }

    /** Type and fingerprint, safe to show. */
    public static String describe(SshKeyRef key) throws Exception {
        KeyPair k = load(key).get(0);
        return KeyUtils.getKeyType(k) + " " + KeyUtils.getFingerPrint(k.getPublic());
    }
}

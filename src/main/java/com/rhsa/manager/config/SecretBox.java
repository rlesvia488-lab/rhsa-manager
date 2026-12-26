package com.rhsa.manager.config;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

/** Encrypts the secrets in the settings files with a key only this app's user can read (data/.settings.key). */
public class SecretBox {
    private final Path keyFile;

    public SecretBox(Path dataDir) { this.keyFile = dataDir.resolve(".settings.key"); }

    private byte[] key() throws IOException {
        if (!Files.exists(keyFile)) {
            byte[] k = new byte[32];
            new SecureRandom().nextBytes(k);
            write(keyFile, Base64.getEncoder().encode(k));
        }
        return Base64.getDecoder().decode(Files.readString(keyFile).trim());
    }

    public static void write(Path p, byte[] content) throws IOException {
        Files.deleteIfExists(p);
        if (p.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.createFile(p, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            Files.write(p, content);
        } else Files.write(p, content, StandardOpenOption.CREATE_NEW);
    }

    public String encrypt(String s) throws GeneralSecurityException, IOException {
        if (s == null || s.isBlank()) return "";
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key(), "AES"), new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(s.getBytes(StandardCharsets.UTF_8));
        return "v1:" + Base64.getEncoder().encodeToString(iv) + ":" + Base64.getEncoder().encodeToString(ct);
    }

    public String decrypt(String s) throws GeneralSecurityException, IOException {
        if (s == null || s.isBlank()) return "";
        String[] p = s.split(":");
        if (p.length != 3 || !p[0].equals("v1")) throw new GeneralSecurityException("unknown format");
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key(), "AES"), new GCMParameterSpec(128, Base64.getDecoder().decode(p[1])));
        return new String(c.doFinal(Base64.getDecoder().decode(p[2])), StandardCharsets.UTF_8);
    }
}

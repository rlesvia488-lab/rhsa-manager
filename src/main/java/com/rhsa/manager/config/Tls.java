package com.rhsa.manager.config;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;

public final class Tls {
    private Tls() {}

    /** Trusts exactly the certificates in this PEM text: the company CA, for servers no public CA has signed. */
    public static SSLContext trust(String pem) throws IOException {
        try {
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            int i = 0;
            for (Certificate c : CertificateFactory.getInstance("X.509").generateCertificates(new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)))) {
                ks.setCertificateEntry("ca" + i++, c);
            }
            if (i == 0) throw new IOException("The CA certificate holds no certificate");
            TrustManagerFactory t = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            t.init(ks);
            SSLContext s = SSLContext.getInstance("TLS");
            s.init(null, t.getTrustManagers(), null);
            return s;
        } catch (java.security.GeneralSecurityException e) {
            throw new IOException("The CA certificate cannot be read. Paste the whole PEM text, from BEGIN to END.", e);
        }
    }
}

package com.f5bigiprest.automation;

import java.io.StringReader;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.Date;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;

import com.f5bigiprest.automation.helper.PemUtil;

/** A throwaway root → intermediate CA that signs CSRs, so tests run a real issuance chain. */
final class TestPki {

    final KeyPair rootKey = rsa();
    final X509Certificate root;
    final KeyPair icaKey = rsa();
    final X509Certificate ica;
    private long serial = 100;

    TestPki() throws Exception {
        root = sign(new X500Name("CN=Test Root"), rootKey.getPublic(), new X500Name("CN=Test Root"), rootKey, true);
        ica = sign(new X500Name("CN=Test ICA"), icaKey.getPublic(), new X500Name("CN=Test Root"), rootKey, true);
    }

    /** @return leaf + intermediate + root, as TLM delivers it */
    String issueChain(String csrPem) throws Exception {
        final PKCS10CertificationRequest csr;
        try (PEMParser parser = new PEMParser(new StringReader(csrPem))) {
            csr = (PKCS10CertificationRequest) parser.readObject();
        }
        final PublicKey pub = new JcaPKCS10CertificationRequest(csr).getPublicKey();
        final X509Certificate leaf = sign(csr.getSubject(), pub, new X500Name("CN=Test ICA"), icaKey, false);
        return PemUtil.toPem(leaf) + PemUtil.toPem(ica) + PemUtil.toPem(root);
    }

    /** A CSR for a key that exists only here, not on the BIG-IP. */
    String csr(String subject) throws Exception {
        final KeyPair kp = rsa();
        final var csr = new org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder(new X500Name(subject), kp.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withRSA").build(kp.getPrivate()));
        return "-----BEGIN CERTIFICATE REQUEST-----\n"
                + java.util.Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(csr.getEncoded())
                + "\n-----END CERTIFICATE REQUEST-----\n";
    }

    /** A self-signed leaf standing in for the certificate currently on the BIG-IP. */
    String oldLeaf(String cn) throws Exception {
        final KeyPair kp = rsa();
        return PemUtil.toPem(sign(new X500Name("CN=" + cn), kp.getPublic(), new X500Name("CN=Test ICA"), icaKey, false));
    }

    private X509Certificate sign(X500Name subject, PublicKey pub, X500Name issuer, KeyPair issuerKey, boolean ca)
            throws Exception {
        final Date now = new Date();
        final JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(serial++),
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 86_400_000L), subject, pub);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        return new JcaX509CertificateConverter().getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKey.getPrivate())));
    }

    private static KeyPair rsa() {
        try {
            final KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }
}

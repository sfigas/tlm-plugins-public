package com.f5bigiprest.automation.helper;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import lombok.experimental.UtilityClass;

/** PEM parsing, fingerprints and chain splitting. JDK only, so it behaves the same in the FIPS build. */
@UtilityClass
public class PemUtil {

    private static final Pattern CERT_PEM = Pattern.compile(
            "-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\s]+?-----END CERTIFICATE-----");

    /** @return every PEM certificate block in {@code text}, in order, each ending with a newline. */
    public static List<String> certificateBlocks(String text) {
        final List<String> blocks = new ArrayList<>();
        if (text == null) {
            return blocks;
        }
        final Matcher m = CERT_PEM.matcher(text);
        while (m.find()) {
            blocks.add(m.group().trim() + "\n");
        }
        return blocks;
    }

    public static X509Certificate parse(String pem) throws Exception {
        final String body = pem.replace("-----BEGIN CERTIFICATE-----", "")
                .replace("-----END CERTIFICATE-----", "")
                .replaceAll("\\s+", "");
        final byte[] der = Base64.getDecoder().decode(body);
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
    }

    public static String toPem(X509Certificate cert) throws Exception {
        final String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
    }

    /** Upper-case hex SHA-256 of the DER encoding, no separators: the form TLM's thumbprints use. */
    public static String sha256(X509Certificate cert) throws Exception {
        return HexFormat.of().withUpperCase().formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
    }

    public static String sha256(String pem) throws Exception {
        return sha256(parse(pem));
    }

    public static String serialHex(X509Certificate cert) {
        return new BigInteger(1, cert.getSerialNumber().toByteArray()).toString(16);
    }

    public static boolean isSelfSigned(X509Certificate cert) {
        if (!cert.getSubjectX500Principal().equals(cert.getIssuerX500Principal())) {
            return false;
        }
        try {
            cert.verify(cert.getPublicKey());
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Splits an issued chain into the end-entity certificate and the chain to configure on the BIG-IP:
     * every intermediate, without a self-signed root (clients have the root; sending it only adds bytes).
     *
     * @param pems blocks in the order TLM delivers them: end-entity first
     */
    public static Chain split(List<String> pems) throws Exception {
        if (pems.isEmpty()) {
            throw new IllegalArgumentException("No certificate in the issued artifact");
        }
        final String endEntity = pems.get(0);
        final StringBuilder intermediates = new StringBuilder();
        String firstIntermediate = null;
        for (int i = 1; i < pems.size(); i++) {
            final X509Certificate c = parse(pems.get(i));
            if (isSelfSigned(c)) {
                continue;
            }
            if (firstIntermediate == null) {
                firstIntermediate = pems.get(i);
            }
            intermediates.append(pems.get(i));
        }
        return new Chain(endEntity, intermediates.length() == 0 ? null : intermediates.toString(), firstIntermediate);
    }

    /**
     * @param endEntity      the leaf certificate PEM
     * @param chain          all intermediates concatenated, or {@code null} when the CA issued directly
     * @param issuingCa      the first intermediate (the issuer of the leaf), used to name a shared ICA object
     */
    public record Chain(String endEntity, String chain, String issuingCa) {
        public String fullChain() {
            return chain == null ? endEntity : endEntity + chain;
        }
    }
}

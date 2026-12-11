package com.f5bigiprest.automation.helper;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

import com.f5bigiprest.automation.rest.BigIpService;

import lombok.experimental.UtilityClass;

/**
 * Turns a TLM Generate-CSR request into what the BIG-IP is asked to create: key type and size or curve,
 * key storage ({@code security-type}), and the CSR subject and SANs, with the same field mapping the SSH
 * plugin passes to {@code tmsh create sys crypto key ... gen-csr}.
 */
@UtilityClass
public class KeyParameters {

    /** tmsh flag (from {@link CertificateAttributesUtil#getSubjectDnFields}) → REST CSR property. */
    private static final Map<String, String> TMSH_TO_REST = Map.of(
            "organization", "organization",
            "ou", "ou",
            "country", "country",
            "state", "state",
            "city", "city",
            "email-address", "emailAddress");

    public static BigIpService.KeySpec spec(String partition, String name, String commonName, String subjectDn,
                                            List<String> dnsNames, String keyAlgorithm, String keySize,
                                            String keyStorage) {
        final Map<String, String> subject = new LinkedHashMap<>();
        CertificateAttributesUtil.getSubjectDnFields(subjectDn).forEach((tmsh, value) -> {
            final String rest = TMSH_TO_REST.get(tmsh);
            if (rest != null) {
                subject.put(rest, value);
            }
        });
        final String sans = dnsNames == null || dnsNames.isEmpty() ? null
                : dnsNames.stream().map(n -> "DNS:" + n).collect(Collectors.joining(", "));
        final boolean ec = isEc(keyAlgorithm);
        return new BigIpService.KeySpec(partition, name, ec, rsaBits(keySize), curveFor(keySize),
                securityType(keyStorage), commonName, subject, sans);
    }

    static boolean isEc(String keyAlgorithm) {
        if (keyAlgorithm == null) {
            return false;
        }
        final String k = keyAlgorithm.toUpperCase(Locale.ROOT);
        return k.startsWith("EC") || k.contains("ECDSA");
    }

    static int rsaBits(String keySize) {
        try {
            final int bits = Integer.parseInt(keySize == null ? "" : keySize.replaceAll("[^0-9]", ""));
            return bits >= 2048 ? bits : 2048;
        } catch (NumberFormatException e) {
            return 2048;
        }
    }

    /** BIG-IP curve names. */
    static String curveFor(String keySize) {
        final String digits = keySize == null ? "" : keySize.replaceAll("[^0-9]", "");
        return switch (digits) {
            case "384" -> "secp384r1";
            case "521" -> "secp521r1";
            default -> "prime256v1";
        };
    }

    /** TLM key storage → BIG-IP {@code security-type}. */
    static String securityType(String keyStorage) {
        final String s = keyStorage == null ? "" : keyStorage.toLowerCase(Locale.ROOT);
        if (s.contains("fips")) {
            return "fips";
        }
        if (s.contains("hsm")) {
            return "nethsm";
        }
        return "normal";
    }
}

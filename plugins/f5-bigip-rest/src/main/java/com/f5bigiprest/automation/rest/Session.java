package com.f5bigiprest.automation.rest;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;

import com.f5bigiprest.automation.extended.configuration.F5RestPluginConfiguration;

import lombok.Getter;
import lombok.extern.slf4j.Slf4j;

/**
 * The REST clients for one plugin run, plus the SOAP client (primary account) for the two PEM reads REST
 * cannot do. Closing the session deletes every REST token it obtained; SOAP uses Basic auth and holds none.
 */
@Slf4j
@Getter
public class Session implements AutoCloseable {

    /** Builds sessions; tests swap in one that points at a fake BIG-IP over plain HTTP. */
    @FunctionalInterface
    public interface Factory {
        Session open(F5RestPluginConfiguration config);
    }

    private static final Duration TIMEOUT = Duration.ofSeconds(30);

    private final BigIpRestClient certs;
    private final BigIpRestClient profiles;   // same instance as certs when no profile account is set
    private final BigIpSoapClient soap;       // primary account
    private final BigIpService service;

    public Session(BigIpRestClient certs, BigIpRestClient profiles, BigIpSoapClient soap) {
        this.certs = certs;
        this.profiles = profiles == null ? certs : profiles;
        this.soap = soap;
        this.service = new BigIpService(this.certs, this.profiles, soap);
    }

    public boolean hasSeparateProfileAccount() {
        return profiles != certs;
    }

    /** Production factory: HTTPS to the management address, optional fingerprint pinning. */
    public static Session open(F5RestPluginConfiguration config) {
        final String host = config.getManagementIp().trim();
        final int port = config.resolvedPort();
        final String provider = config.resolvedLoginProvider();
        final String pin = config.getManagementCertFingerprint();
        final BigIpRestClient certs = BigIpRestClient.https(host, port, config.getUserName().trim(),
                decode(config.getPassword()), provider, pin, TIMEOUT);
        final BigIpSoapClient soap = BigIpSoapClient.https(host, port, config.getUserName().trim(),
                decode(config.getPassword()), pin, TIMEOUT);
        BigIpRestClient profiles = null;
        if (config.hasProfileAccount()) {
            profiles = BigIpRestClient.https(host, port, config.getProfileUserName().trim(),
                    decode(config.getProfilePassword()), provider, pin, TIMEOUT);
        }
        return new Session(certs, profiles, soap);
    }

    @Override
    public void close() {
        certs.close();
        if (hasSeparateProfileAccount()) {
            profiles.close();
        }
    }

    /**
     * TLM base64-encodes password fields before handing them to a plugin. Decode only when the value
     * decodes cleanly, re-encodes to exactly what arrived and yields printable text, so a password that was
     * never encoded passes through untouched. (Same rule as the Proxmox plugin; see TLM-PLUGIN-GUIDE.md.)
     * <p>
     * Caveat: a real password that happens to be valid base64 of printable text (for example
     * {@code abcd1234}) would be decoded. TLM always encodes, so in practice the input is encoded.
     */
    public static String decode(String value) {
        if (value == null || value.isBlank()) {
            return value;
        }
        final String trimmed = value.trim();
        try {
            final byte[] decoded = Base64.getDecoder().decode(trimmed);
            if (!Base64.getEncoder().encodeToString(decoded).equals(trimmed)) {
                return trimmed;
            }
            final String text = new String(decoded, StandardCharsets.UTF_8);
            if (text.isEmpty() || !text.chars().allMatch(c -> c >= 0x20 && c < 0x7f)) {
                return trimmed;
            }
            return text;
        } catch (IllegalArgumentException notBase64) {
            return trimmed;
        }
    }
}

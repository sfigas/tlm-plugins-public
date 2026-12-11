package com.f5bigiprest.automation.helper;

import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.List;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import lombok.extern.slf4j.Slf4j;

/**
 * Reads the certificate chain a virtual server presents, with a TLS handshake from the Sensor.
 * <p>
 * This is how a REST-only plugin learns a certificate's PEM: iControl REST exposes certificate metadata
 * (subject, issuer, serial, fingerprint) but never the certificate itself. The handshake is only a read;
 * nothing is sent after it completes and no certificate validation is done, because the point is to see
 * exactly what clients are served, including expired or self-signed certificates.
 */
@Slf4j
public class TlsCertificateFetcher {

    private final int timeoutMillis;

    public TlsCertificateFetcher(int timeoutMillis) {
        this.timeoutMillis = timeoutMillis;
    }

    /**
     * @param serverName SNI name to send, or {@code null} for the virtual server's default certificate
     * @return the presented chain as concatenated PEM, leaf first, or {@code null} if no handshake succeeded
     */
    public String fetch(String ip, int port, String serverName) {
        try {
            final SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {new AcceptAll()}, new SecureRandom());
            try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                socket.connect(new InetSocketAddress(stripRouteDomain(ip), port), timeoutMillis);
                socket.setSoTimeout(timeoutMillis);
                final SSLParameters params = socket.getSSLParameters();
                params.setEndpointIdentificationAlgorithm(null);
                if (serverName != null && !serverName.isBlank()) {
                    params.setServerNames(List.of(new SNIHostName(serverName.trim())));
                }
                socket.setSSLParameters(params);
                socket.startHandshake();
                final StringBuilder pem = new StringBuilder();
                for (Certificate c : socket.getSession().getPeerCertificates()) {
                    pem.append(PemUtil.toPem((X509Certificate) c));
                }
                return pem.toString();
            }
        } catch (Exception e) {
            log.info("No certificate read from {}:{}{} ({})", ip, port,
                    serverName == null ? "" : " (SNI " + serverName + ")", e.getMessage());
            return null;
        }
    }

    /** {@code 10.0.0.1%2} is route domain 2 on the BIG-IP; the Sensor only knows the address. */
    static String stripRouteDomain(String ip) {
        final int pct = ip.indexOf('%');
        return pct >= 0 ? ip.substring(0, pct) : ip;
    }

    private static final class AcceptAll implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}

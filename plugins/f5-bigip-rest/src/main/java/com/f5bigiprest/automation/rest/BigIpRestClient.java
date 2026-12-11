package com.f5bigiprest.automation.rest;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Locale;

import java.net.Socket;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import lombok.Getter;
import lombok.extern.slf4j.Slf4j;

/**
 * Thin iControl REST client for one BIG-IP account.
 * <p>
 * Authentication is token based ({@code POST /mgmt/shared/authn/login}, then {@code X-F5-Auth-Token});
 * the token is deleted again in {@link #close()} so a run never leaves a live session behind.
 * <p>
 * TLS: when a SHA-256 fingerprint is configured, only a management certificate with that fingerprint is
 * accepted (pinning). Without one, any certificate is accepted and a warning is logged, because a
 * BIG-IP's management certificate is normally self-signed (the connector requires the fingerprint).
 * The management address is usually an IP that the certificate does not name, so the pin replaces the
 * hostname check. That is done in the trust manager itself ({@link X509ExtendedTrustManager}), so it
 * applies to this client only: every other HTTPS connection in the process, such as the TLM certificate
 * download, keeps the JDK's normal hostname verification.
 * <p>
 * Nothing here runs a shell: no {@code /mgmt/tm/util/*} endpoint is ever called. The two PEM reads REST
 * cannot do go through {@link BigIpSoapClient}, which shares this TLS setup.
 */
@Slf4j
public class BigIpRestClient implements AutoCloseable {

    public static final String UPLOAD_DIR = "/var/config/rest/downloads";
    private static final int UPLOAD_CHUNK = 512 * 1024;
    private static final String TXN_HEADER = "X-F5-REST-Coordination-Id";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final URI baseUri;
    @Getter
    private final String username;
    private final String password;
    private final String loginProvider;
    private final Duration timeout;
    private final HttpClient http;
    private String token;

    public BigIpRestClient(URI baseUri, String username, String password, String loginProvider,
                           String pinnedFingerprint, Duration timeout) {
        this.baseUri = baseUri;
        this.username = username;
        this.password = password;
        this.loginProvider = loginProvider;
        this.timeout = timeout;
        this.http = buildHttpClient(pinnedFingerprint, timeout);
    }

    public static BigIpRestClient https(String host, int port, String username, String password,
                                        String loginProvider, String pinnedFingerprint, Duration timeout) {
        return new BigIpRestClient(URI.create("https://" + host + ":" + port), username, password,
                loginProvider, pinnedFingerprint, timeout);
    }

    public String describe() {
        return username + "@" + baseUri.getHost() + ":" + baseUri.getPort();
    }

    // ------------------------------------------------------------------ auth

    /** Obtains a token. Idempotent. */
    public void login() throws BigIpRestException {
        if (token != null) {
            return;
        }
        final ObjectNode body = MAPPER.createObjectNode()
                .put("username", username)
                .put("password", password)
                .put("loginProviderName", loginProvider);
        final JsonNode response = send("POST", "/mgmt/shared/authn/login", body, null, false);
        final String t = response.path("token").path("token").asText(null);
        if (t == null || t.isBlank()) {
            throw new BigIpRestException("POST", "/mgmt/shared/authn/login", 200,
                    "Login answered without a token");
        }
        token = t;
    }

    @Override
    public void close() {
        if (token == null) {
            return;
        }
        try {
            send("DELETE", "/mgmt/shared/authz/tokens/" + token, null, null, true);
        } catch (Exception e) {
            log.debug("Could not delete the REST token for {}: {}", describe(), e.getMessage());
        } finally {
            token = null;
        }
    }

    // ------------------------------------------------------------------ JSON calls

    public JsonNode get(String path) throws BigIpRestException {
        return send("GET", path, null, null, true);
    }

    /** GET that maps 404 to {@code null} instead of an exception. */
    public JsonNode getOrNull(String path) throws BigIpRestException {
        try {
            return get(path);
        } catch (BigIpRestException e) {
            if (e.isNotFound()) {
                return null;
            }
            throw e;
        }
    }

    public JsonNode post(String path, JsonNode body) throws BigIpRestException {
        return send("POST", path, body, null, true);
    }

    public JsonNode patch(String path, JsonNode body) throws BigIpRestException {
        return send("PATCH", path, body, null, true);
    }

    public JsonNode delete(String path) throws BigIpRestException {
        return send("DELETE", path, null, null, true);
    }

    /** Long-running commands (save, config-sync) get a longer timeout than ordinary calls. */
    public JsonNode postSlow(String path, JsonNode body) throws BigIpRestException {
        return send("POST", path, body, null, true, timeout.multipliedBy(4));
    }

    // ------------------------------------------------------------------ transactions

    /** Starts an iControl REST transaction and returns its id. */
    public long beginTransaction() throws BigIpRestException {
        final JsonNode response = post("/mgmt/tm/transaction", MAPPER.createObjectNode());
        final long id = response.path("transId").asLong(-1);
        if (id < 0) {
            throw new BigIpRestException("POST", "/mgmt/tm/transaction", 200,
                    "Transaction answered without a transId: " + response);
        }
        return id;
    }

    public JsonNode inTransaction(long transId, String method, String path, JsonNode body)
            throws BigIpRestException {
        return send(method, path, body, transId, true);
    }

    /**
     * Commits a transaction. The BIG-IP applies all queued commands or none; a failure comes back either
     * as an HTTP error or as a non-COMPLETED state, and both are reported with the device's message.
     */
    public void commitTransaction(long transId) throws BigIpRestException {
        final String path = "/mgmt/tm/transaction/" + transId;
        final JsonNode response = send("PATCH", path,
                MAPPER.createObjectNode().put("state", "VALIDATING"), null, true, timeout.multipliedBy(4));
        final String state = response.path("state").asText("");
        if (!"COMPLETED".equalsIgnoreCase(state)) {
            throw new BigIpRestException("PATCH", path, 200, "Transaction " + transId + " ended in state '"
                    + state + "': " + response.path("failureReason").asText(response.toString()));
        }
    }

    // ------------------------------------------------------------------ file transfer

    /**
     * Uploads a file to {@value #UPLOAD_DIR}/{@code fileName} through the file-transfer worker, in
     * chunks described by {@code Content-Range}. Uploading again under the same name overwrites it.
     *
     * @return the absolute path of the file on the BIG-IP
     */
    public String upload(String fileName, byte[] content) throws BigIpRestException {
        login();
        final String path = "/mgmt/shared/file-transfer/uploads/" + encodeSegment(fileName);
        final int total = content.length;
        if (total == 0) {
            throw new IllegalArgumentException("Refusing to upload an empty file: " + fileName);
        }
        for (int start = 0; start < total; start += UPLOAD_CHUNK) {
            final int end = Math.min(start + UPLOAD_CHUNK, total) - 1;
            final byte[] chunk = java.util.Arrays.copyOfRange(content, start, end + 1);
            final HttpRequest request = HttpRequest.newBuilder(baseUri.resolve(path))
                    .timeout(timeout)
                    .header("X-F5-Auth-Token", token)
                    .header("Content-Type", "application/octet-stream")
                    .header("Content-Range", start + "-" + end + "/" + total)
                    .POST(HttpRequest.BodyPublishers.ofByteArray(chunk))
                    .build();
            final HttpResponse<String> response = execute("POST", path, request);
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw failure("POST", path, response);
            }
        }
        return UPLOAD_DIR + "/" + fileName;
    }

    // ------------------------------------------------------------------ plumbing

    private JsonNode send(String method, String path, JsonNode body, Long transId, boolean authenticated)
            throws BigIpRestException {
        return send(method, path, body, transId, authenticated, timeout);
    }

    private JsonNode send(String method, String path, JsonNode body, Long transId, boolean authenticated,
                          Duration callTimeout) throws BigIpRestException {
        if (authenticated) {
            login();
        }
        final HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri.resolve(path))
                .timeout(callTimeout)
                .header("Accept", "application/json");
        if (authenticated) {
            builder.header("X-F5-Auth-Token", token);
        }
        if (transId != null) {
            builder.header(TXN_HEADER, String.valueOf(transId));
        }
        if (body != null) {
            builder.header("Content-Type", "application/json");
            builder.method(method, HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8));
        } else {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        }
        final HttpResponse<String> response = execute(method, path, builder.build());
        if (response.statusCode() < 200 || response.statusCode() >= 300) {
            throw failure(method, path, response);
        }
        final String text = response.body();
        if (text == null || text.isBlank()) {
            return MAPPER.createObjectNode();
        }
        try {
            return MAPPER.readTree(text);
        } catch (IOException e) {
            throw new BigIpRestException(method, path, response.statusCode(),
                    "Response is not JSON: " + abbreviate(text));
        }
    }

    private HttpResponse<String> execute(String method, String path, HttpRequest request)
            throws BigIpRestException {
        try {
            return http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BigIpRestException(method, path, "Interrupted", e);
        } catch (IOException e) {
            final String reason = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            throw new BigIpRestException(method, path, "Cannot reach the BIG-IP at " + baseUri.getHost() + ":"
                    + baseUri.getPort() + " (" + reason + ")", e);
        }
    }

    private static BigIpRestException failure(String method, String path, HttpResponse<String> response) {
        String message = abbreviate(response.body());
        try {
            final JsonNode json = MAPPER.readTree(response.body());
            if (json.hasNonNull("message")) {
                message = json.get("message").asText();
            }
        } catch (Exception ignored) {
            // body was not JSON; keep the raw text
        }
        // Never echo a login body or token back into logs.
        final String safePath = path.startsWith("/mgmt/shared/authz/tokens/") ? "/mgmt/shared/authz/tokens/***" : path;
        return new BigIpRestException(method, safePath, response.statusCode(),
                "HTTP " + response.statusCode() + " on " + method + " " + safePath + ": " + message);
    }

    private static String abbreviate(String text) {
        if (text == null) {
            return "";
        }
        final String flat = text.replaceAll("\\s+", " ").trim();
        return flat.length() > 300 ? flat.substring(0, 300) + "..." : flat;
    }

    /**
     * Turns a BIG-IP full path into the URL form: {@code /Common/vs 1} becomes {@code ~Common~vs%201}.
     */
    public static String tilde(String fullPath) {
        final String withSlash = fullPath.startsWith("/") ? fullPath : "/" + fullPath;
        return encodeSegment(withSlash.replace('/', '~'));
    }

    static String encodeSegment(String raw) {
        final StringBuilder sb = new StringBuilder();
        for (byte b : raw.getBytes(StandardCharsets.UTF_8)) {
            final char c = (char) (b & 0xff);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~') {
                sb.append(c);
            } else {
                sb.append('%').append(String.format("%02X", b & 0xff));
            }
        }
        return sb.toString();
    }

    /** Normalises a fingerprint: drops an algorithm prefix, colons and spaces, upper-cases. */
    public static String normalizeFingerprint(String raw) {
        if (raw == null) {
            return "";
        }
        String value = raw.trim();
        final int slash = value.indexOf('/');
        if (slash >= 0) {
            value = value.substring(slash + 1);
        }
        return value.replace(":", "").replace(" ", "").toUpperCase(Locale.ROOT);
    }

    static HttpClient buildHttpClient(String pinnedFingerprint, Duration timeout) {
        try {
            final String pin = normalizeFingerprint(pinnedFingerprint);
            final TrustManager[] trust = {new PinningTrustManager(pin)};
            if (pin.isEmpty()) {
                log.warn("No management certificate fingerprint configured: accepting any certificate the "
                        + "BIG-IP management port presents. Set one to pin it.");
            }
            final SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trust, new SecureRandom());
            final SSLParameters params = ctx.getDefaultSSLParameters();
            params.setEndpointIdentificationAlgorithm(null);
            return HttpClient.newBuilder()
                    .connectTimeout(timeout)
                    .sslContext(ctx)
                    .sslParameters(params)
                    .version(HttpClient.Version.HTTP_1_1)
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("Cannot build the HTTPS client", e);
        }
    }

    /**
     * Accepts exactly the pinned certificate, or anything when no pin is set. As an
     * {@link X509ExtendedTrustManager}, it is given the connection and does the endpoint check itself, so
     * the JDK adds no hostname check for this client: the pin is the identity check.
     */
    static final class PinningTrustManager extends X509ExtendedTrustManager {
        private final String pin;

        PinningTrustManager(String pin) {
            this.pin = pin;
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            // not a server
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {
            // not a server
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            // not a server
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket)
                throws CertificateException {
            checkServerTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine)
                throws CertificateException {
            checkServerTrusted(chain, authType);
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            if (pin.isEmpty()) {
                return;
            }
            if (chain == null || chain.length == 0) {
                throw new CertificateException("BIG-IP presented no certificate");
            }
            try {
                final String actual = HexFormat.of().withUpperCase()
                        .formatHex(MessageDigest.getInstance("SHA-256").digest(chain[0].getEncoded()));
                if (!actual.equals(pin)) {
                    throw new CertificateException("BIG-IP management certificate fingerprint " + actual
                            + " does not match the pinned fingerprint " + pin);
                }
            } catch (java.security.NoSuchAlgorithmException e) {
                throw new CertificateException(e);
            }
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}

package com.f5bigiprest.automation.rest;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import lombok.extern.slf4j.Slf4j;

/**
 * The two read-only iControl SOAP calls this plugin needs, because iControl REST cannot return PEM:
 * <ul>
 *   <li>{@code Management.KeyCertificate.certificate_request_export_to_pem}: the CSR generated on the
 *       BIG-IP, so the private key never leaves it.</li>
 *   <li>{@code Management.KeyCertificate.certificate_export_to_pem}: certificate PEMs for discovery and
 *       validation, read from the BIG-IP itself instead of a TLS handshake to each virtual server.</li>
 * </ul>
 * Both go to {@code /iControl/iControlPortal.cgi} on the same management address and port as REST, with
 * the same TLS pinning. iControl SOAP only supports HTTP Basic authentication. Nothing else is called over
 * SOAP: no writes, and never {@code key_export_to_pem}.
 * <p>
 * Lab-verified on TMOS 17.1: export of a CSR object finds it by {@code <id>.csr}, so the plugin names its
 * CSR objects {@code <name>.csr} and exports them as {@code /<partition>/<name>}. Certificates work the same
 * way: SOAP lists them without {@code .crt} and export appends it, so {@code /Common/name.crt} exports, but
 * an object named without {@code .crt} (imported by hand) cannot be exported under any id; discovery then
 * falls back to a TLS handshake. SOAP also keeps its own cache of a user's rights: a role change can take
 * a long time to reach it, so give a user its final role before its first SOAP call.
 */
@Slf4j
public class BigIpSoapClient {

    static final String PORTAL = "/iControl/iControlPortal.cgi";
    private static final String NS = "urn:iControl:Management/KeyCertificate";
    /** Certificates per export call: keeps each response small on BIG-IPs with thousands of objects. */
    static final int BATCH = 50;

    private final URI baseUri;
    private final String username;
    private final String authorization;
    private final Duration timeout;
    private final HttpClient http;

    public BigIpSoapClient(URI baseUri, String username, String password, String pinnedFingerprint, Duration timeout) {
        this.baseUri = baseUri;
        this.username = username;
        this.authorization = "Basic " + Base64.getEncoder()
                .encodeToString((username + ":" + password).getBytes(StandardCharsets.UTF_8));
        this.timeout = timeout;
        this.http = BigIpRestClient.buildHttpClient(pinnedFingerprint, timeout);
    }

    public static BigIpSoapClient https(String host, int port, String username, String password,
                                        String pinnedFingerprint, Duration timeout) {
        return new BigIpSoapClient(URI.create("https://" + host + ":" + port), username, password,
                pinnedFingerprint, timeout);
    }

    public String describe() {
        return "SOAP " + username + "@" + baseUri.getHost() + ":" + baseUri.getPort();
    }

    /** Test Connection: exports {@code /Common/default.crt}, which every BIG-IP has. Throws on any failure. */
    public void probe() throws BigIpRestException {
        final List<String> pems = call("certificate_export_to_pem", "cert_ids", List.of("/Common/default.crt"));
        if (pems.isEmpty() || !pems.get(0).contains("-----BEGIN")) {
            throw new BigIpRestException("SOAP", "certificate_export_to_pem", 200,
                    "iControl SOAP answered, but returned no PEM for /Common/default.crt");
        }
    }

    /** PEM of the CSR object {@code <csrId>.csr}; {@code csrId} is {@code /<partition>/<name>}. */
    public String exportCsr(String csrId) throws BigIpRestException {
        final List<String> pems = call("certificate_request_export_to_pem", "csr_ids", List.of(csrId));
        if (pems.isEmpty() || !pems.get(0).contains("-----BEGIN")) {
            throw new BigIpRestException("SOAP", "certificate_request_export_to_pem", 200,
                    "BIG-IP returned no PEM for CSR " + csrId);
        }
        return normalize(pems.get(0));
    }

    /**
     * PEM of each certificate object, keyed by full path. Exports in batches; when a batch fails (one
     * object missing or unreadable fails the whole call), its objects are retried one by one so a single
     * bad object costs only its own PEM. Objects that still fail are left out of the result.
     *
     * @throws BigIpRestException only when SOAP itself is unusable (unreachable, login refused)
     */
    public Map<String, String> exportCertificates(List<String> certFullPaths) throws BigIpRestException {
        final Map<String, String> result = new LinkedHashMap<>();
        final List<String> ids = certFullPaths.stream().distinct().toList();
        for (int i = 0; i < ids.size(); i += BATCH) {
            final List<String> batch = ids.subList(i, Math.min(i + BATCH, ids.size()));
            try {
                put(result, batch, call("certificate_export_to_pem", "cert_ids", batch));
            } catch (BigIpRestException e) {
                if (fatal(e)) {
                    throw e;
                }
                if (batch.size() == 1) {
                    log.info("SOAP export of {} failed: {}", batch.get(0), e.getMessage());
                    continue;
                }
                for (String id : batch) {
                    try {
                        put(result, List.of(id), call("certificate_export_to_pem", "cert_ids", List.of(id)));
                    } catch (BigIpRestException one) {
                        if (fatal(one)) {
                            throw one;
                        }
                        log.info("SOAP export of {} failed: {}", id, one.getMessage());
                    }
                }
            }
        }
        return result;
    }

    private static void put(Map<String, String> result, List<String> ids, List<String> pems) {
        for (int j = 0; j < ids.size() && j < pems.size(); j++) {
            if (pems.get(j) != null && pems.get(j).contains("-----BEGIN")) {
                result.put(ids.get(j), normalize(pems.get(j)));
            }
        }
    }

    /** Unreachable or authentication / authorization refused: no point trying the next object. */
    static boolean fatal(BigIpRestException e) {
        return e.isUnreachable() || e.isUnauthorized() || e.isForbidden();
    }

    // ------------------------------------------------------------------ plumbing

    List<String> call(String method, String listTag, List<String> ids) throws BigIpRestException {
        final StringBuilder items = new StringBuilder();
        ids.forEach(id -> items.append("<item>").append(escape(id)).append("</item>"));
        final String body = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\" xmlns:m=\"" + NS + "\">"
                + "<SOAP-ENV:Body><m:" + method + "><mode>MANAGEMENT_MODE_DEFAULT</mode>"
                + "<" + listTag + ">" + items + "</" + listTag + ">"
                + "</m:" + method + "></SOAP-ENV:Body></SOAP-ENV:Envelope>";
        final HttpRequest request = HttpRequest.newBuilder(baseUri.resolve(PORTAL))
                .timeout(timeout)
                .header("Authorization", authorization)
                .header("Content-Type", "text/xml; charset=utf-8")
                .header("SOAPAction", NS)
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                .build();
        final HttpResponse<String> response;
        try {
            response = http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BigIpRestException("SOAP", method, "Interrupted", e);
        } catch (IOException e) {
            throw new BigIpRestException("SOAP", PORTAL, "Cannot reach iControl SOAP at " + baseUri.getHost() + ":"
                    + baseUri.getPort() + " (" + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage())
                    + ")", e);
        }
        final int status = response.statusCode();
        if (status == 401 || status == 403) {
            throw new BigIpRestException("SOAP", PORTAL, status, "HTTP " + status + " on SOAP " + method
                    + ": the account cannot use iControl SOAP");
        }
        final Document doc = parse(response.body());
        final String fault = doc == null ? null : firstText(doc, "faultstring");
        if (fault != null) {
            throw new BigIpRestException("SOAP", method, status >= 400 ? status : 500, "SOAP " + method
                    + " failed: " + summarize(fault));
        }
        if (status < 200 || status >= 300 || doc == null) {
            throw new BigIpRestException("SOAP", method, status, "HTTP " + status + " on SOAP " + method);
        }
        final List<String> out = new ArrayList<>();
        final NodeList returns = doc.getElementsByTagNameNS("*", "return");
        if (returns.getLength() > 0) {
            final NodeList children = returns.item(0).getChildNodes();
            for (int i = 0; i < children.getLength(); i++) {
                final Node n = children.item(i);
                if (n instanceof Element el && "item".equals(el.getLocalName() == null ? el.getNodeName() : el.getLocalName())) {
                    out.add(el.getTextContent());
                }
            }
        }
        return out;
    }

    private static Document parse(String xml) {
        if (xml == null || xml.isBlank()) {
            return null;
        }
        try {
            final DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
            f.setNamespaceAware(true);
            f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            f.setExpandEntityReferences(false);
            return f.newDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            return null;
        }
    }

    private static String firstText(Document doc, String localName) {
        final NodeList nodes = doc.getElementsByTagNameNS("*", localName);
        if (nodes.getLength() == 0) {
            final NodeList plain = doc.getElementsByTagName(localName);
            return plain.getLength() == 0 ? null : plain.item(0).getTextContent();
        }
        return nodes.item(0).getTextContent();
    }

    /** The BIG-IP's fault text is multi-line; keep the error_string when there is one. */
    static String summarize(String fault) {
        final String flat = fault.replaceAll("\\s+", " ").trim();
        final int i = flat.indexOf("error_string");
        final String s = i >= 0 ? flat.substring(i).replaceFirst("error_string\\s*:\\s*", "") : flat;
        return s.length() > 300 ? s.substring(0, 300) + "..." : s;
    }

    static String normalize(String pem) {
        final String s = pem.replace("\r", "").trim();
        return s.endsWith("\n") ? s : s + "\n";
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }
}

package com.f5bigiprest.automation;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import java.io.StringWriter;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.ExtensionsGenerator;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;

import com.f5bigiprest.automation.helper.PemUtil;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

/**
 * In-memory BIG-IP that answers the iControl REST and SOAP calls the plugin makes. It models what matters
 * for the plugin's correctness: tokens, per-user permissions, uploads, key and CSR generation on the device
 * (real key pairs, real CSRs), the three cert install forms, transactions (queued, applied on commit),
 * profiles and virtual servers, and the two SOAP PEM exports with the real CSR naming rule (export of
 * {@code id} finds CSR object {@code id.csr}). Every write is logged.
 */
class FakeBigIp implements AutoCloseable {

    static final ObjectMapper M = new ObjectMapper();

    record Call(String method, String path, String user, boolean inTransaction) {
    }

    final Map<String, String> users = new HashMap<>();
    final Set<String> uploadForbidden = new HashSet<>();
    final Set<String> ltmForbidden = new HashSet<>();
    final Map<String, String> tokens = new HashMap<>();
    final Map<String, byte[]> uploads = new HashMap<>();
    final Map<String, String> keys = new LinkedHashMap<>();
    final Map<String, KeyPair> keyPairs = new HashMap<>();
    final Map<String, JsonNode> keyBodies = new HashMap<>();
    final Map<String, String> csrs = new LinkedHashMap<>();
    final Set<String> soapForbidden = new HashSet<>();
    final List<String> soapMethods = new ArrayList<>();
    boolean fipsUnavailable;
    boolean failCommit;
    final Map<String, String> certs = new LinkedHashMap<>();
    final Map<String, ObjectNode> clientSsl = new LinkedHashMap<>();
    final Map<String, ObjectNode> serverSsl = new LinkedHashMap<>();
    final Map<String, ObjectNode> virtuals = new LinkedHashMap<>();
    final Map<Long, List<Object[]>> transactions = new HashMap<>();
    final List<Call> calls = new ArrayList<>();
    boolean rejectCryptoSourcePath;
    int saves;
    String haMode = "standalone";
    final List<String> syncCommands = new ArrayList<>();

    private final HttpServer server;
    private long nextTxn = 1000;

    FakeBigIp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
        clientSsl.put("/Common/clientssl", profile("/Common/clientssl", null, null, null));
    }

    int port() {
        return server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    // ------------------------------------------------------------------ fixtures

    void addCert(String fullPath, String pem) {
        certs.put(fullPath, pem);
    }

    static ObjectNode profile(String fullPath, String cert, String key, String chain) {
        final ObjectNode p = M.createObjectNode();
        final String[] parts = fullPath.substring(1).split("/", 2);
        p.put("kind", "tm:ltm:profile:client-ssl:client-sslstate");
        p.put("name", parts[1]).put("partition", parts[0]).put("fullPath", fullPath);
        p.put("selfLink", "https://localhost/mgmt/tm/ltm/profile/client-ssl/~" + parts[0] + "~" + parts[1]);
        p.put("defaultsFrom", "/Common/clientssl").put("ciphers", "DEFAULT").put("sniDefault", "false")
                .put("serverName", "none");
        p.put("cert", cert == null ? "none" : cert).put("key", key == null ? "none" : key)
                .put("chain", chain == null ? "none" : chain);
        final ArrayNode ckc = p.putArray("certKeyChain");
        if (cert != null) {
            ckc.addObject().put("name", "default").put("cert", cert).put("key", key).put("chain", chain == null ? "none" : chain)
                    .putObject("certReference").put("link", "https://localhost/x");
        }
        return p;
    }

    void addVirtual(String fullPath, String destination, String[]... profiles) {
        final ObjectNode v = M.createObjectNode();
        final String[] parts = fullPath.substring(1).split("/", 2);
        v.put("name", parts[1]).put("partition", parts[0]).put("fullPath", fullPath).put("destination", destination);
        final ArrayNode items = v.putObject("profilesReference").put("isSubcollection", true).putArray("items");
        for (String[] p : profiles) {
            final String[] pp = p[0].substring(1).split("/", 2);
            items.addObject().put("name", pp[1]).put("partition", pp[0]).put("fullPath", p[0]).put("context", p[1]);
        }
        virtuals.put(fullPath, v);
    }

    boolean anyShellCall() {
        return calls.stream().anyMatch(c -> c.path().startsWith("/mgmt/tm/util"));
    }

    // ------------------------------------------------------------------ HTTP

    private void handle(HttpExchange ex) throws IOException {
        try {
            final String method = ex.getRequestMethod();
            final String rawPath = ex.getRequestURI().getRawPath();
            final String path = URLDecoder.decode(rawPath, StandardCharsets.UTF_8);
            final byte[] body;
            try (InputStream in = ex.getRequestBody()) {
                body = in.readAllBytes();
            }
            if (path.equals("/mgmt/shared/authn/login")) {
                final JsonNode req = M.readTree(body);
                final String user = req.path("username").asText();
                if (!req.path("password").asText().equals(users.get(user))) {
                    send(ex, 401, "{\"code\":401,\"message\":\"Authentication failed.\"}");
                    return;
                }
                final String token = UUID.randomUUID().toString();
                tokens.put(token, user);
                send(ex, 200, "{\"token\":{\"token\":\"" + token + "\"}}");
                return;
            }
            if (path.equals("/iControl/iControlPortal.cgi")) {
                soap(ex, new String(body, StandardCharsets.UTF_8));
                return;
            }
            final String user = tokens.get(ex.getRequestHeaders().getFirst("X-F5-Auth-Token"));
            if (user == null) {
                send(ex, 401, "{\"code\":401,\"message\":\"Authorization failed: no user\"}");
                return;
            }
            final String txn = ex.getRequestHeaders().getFirst("X-F5-REST-Coordination-Id");
            if (!"GET".equals(method)) {
                calls.add(new Call(method, path, user, txn != null));
            }
            if (path.startsWith("/mgmt/shared/file-transfer/uploads/")) {
                if (uploadForbidden.contains(user)) {
                    send(ex, 401, "{\"code\":401,\"message\":\"Authorization failed: user=" + user
                            + " resource=/mgmt/shared/file-transfer/uploads verb=POST\"}");
                    return;
                }
                final String name = path.substring("/mgmt/shared/file-transfer/uploads/".length());
                final String range = ex.getRequestHeaders().getFirst("Content-Range");
                final int start = Integer.parseInt(range.substring(0, range.indexOf('-')));
                final int total = Integer.parseInt(range.substring(range.indexOf('/') + 1));
                final byte[] existing = start == 0 ? new byte[total] : uploads.get(name);
                System.arraycopy(body, 0, existing, start, body.length);
                uploads.put(name, existing);
                send(ex, 200, "{\"remainingByteCount\":0,\"localFilePath\":\"/var/config/rest/downloads/" + name + "\"}");
                return;
            }
            if (path.startsWith("/mgmt/tm/ltm") && ltmForbidden.contains(user) && !"GET".equals(method)) {
                send(ex, 403, "{\"code\":403,\"message\":\"role certificate-manager doesn't have access\"}");
                return;
            }
            final JsonNode json = body.length == 0 ? M.createObjectNode() : M.readTree(body);
            if (txn != null && !path.startsWith("/mgmt/tm/transaction")) {
                transactions.get(Long.parseLong(txn)).add(new Object[] {method, path, json});
                send(ex, 200, json.toString());
                return;
            }
            final Object[] result = dispatch(method, path, json, ex.getRequestURI().getQuery());
            send(ex, (Integer) result[0], result[1].toString());
        } catch (Exception e) {
            send(ex, 500, "{\"code\":500,\"message\":\"fake error: " + e + "\"}");
        }
    }

    private Object[] dispatch(String method, String path, JsonNode body, String query) throws Exception {
        // ---- system
        if (path.equals("/mgmt/tm/sys/version")) {
            final ObjectNode nested = M.createObjectNode();
            nested.putObject("Product").put("description", "BIG-IP");
            nested.putObject("Version").put("description", "17.5.1");
            nested.putObject("Build").put("description", "0.0.7");
            nested.putObject("Edition").put("description", "Final");
            final ObjectNode root = M.createObjectNode();
            root.putObject("entries").putObject("https://localhost/mgmt/tm/sys/version/0")
                    .putObject("nestedStats").set("entries", nested);
            return ok(root);
        }
        if (path.equals("/mgmt/tm/sys/global-settings")) {
            return ok(M.createObjectNode().put("hostname", "bigip1.lab.example"));
        }
        if (path.equals("/mgmt/tm/auth/partition")) {
            final ObjectNode r = M.createObjectNode();
            r.putArray("items").addObject().put("name", "Common");
            r.withArray("items").addObject().put("name", "Prod");
            return ok(r);
        }
        if (path.equals("/mgmt/tm/cm/device")) {
            final ObjectNode r = M.createObjectNode();
            r.putArray("items").addObject().put("managementIp", "10.0.0.10").put("failoverState", "active");
            return ok(r);
        }
        if (path.equals("/mgmt/tm/net/self")) {
            return ok(M.createObjectNode().set("items", M.createArrayNode()));
        }
        if (path.equals("/mgmt/tm/cm/sync-status")) {
            final ObjectNode root = M.createObjectNode();
            root.putObject("entries").putObject("https://localhost/mgmt/tm/cm/sync-status/0")
                    .putObject("nestedStats").putObject("entries").putObject("mode").put("description", haMode);
            return ok(root);
        }
        if (path.equals("/mgmt/tm/cm/device-group")) {
            final ObjectNode r = M.createObjectNode();
            r.putArray("items").addObject().put("name", "dg-failover").put("type", "sync-failover");
            return ok(r);
        }
        if (path.equals("/mgmt/tm/cm") && method.equals("POST")) {
            syncCommands.add(body.path("utilCmdArgs").asText());
            return ok(body);
        }
        if (path.equals("/mgmt/tm/sys/config") && method.equals("POST")) {
            saves++;
            return ok(body);
        }
        if (path.startsWith("/mgmt/shared/authz/tokens/") && method.equals("DELETE")) {
            tokens.remove(path.substring(path.lastIndexOf('/') + 1));
            return ok(M.createObjectNode());
        }

        // ---- transactions
        if (path.equals("/mgmt/tm/transaction") && method.equals("POST")) {
            final long id = nextTxn++;
            transactions.put(id, new ArrayList<>());
            return ok(M.createObjectNode().put("transId", id).put("state", "STARTED"));
        }
        if (path.startsWith("/mgmt/tm/transaction/") && method.equals("PATCH")) {
            final long id = Long.parseLong(path.substring(path.lastIndexOf('/') + 1));
            if (failCommit) {
                return err(400, "01070313:3: transaction failed (injected)");
            }
            for (Object[] cmd : transactions.get(id)) {
                final Object[] r = dispatch((String) cmd[0], (String) cmd[1], (JsonNode) cmd[2], null);
                if ((Integer) r[0] >= 300) {
                    return new Object[] {400, M.createObjectNode().put("code", 400)
                            .put("message", "transaction failed: " + r[1])};
                }
            }
            return ok(M.createObjectNode().put("transId", id).put("state", "COMPLETED"));
        }

        // ---- key and CSR generation on the device
        if (method.equals("POST") && path.equals("/mgmt/tm/sys/crypto/key") && body.has("keyType")) {
            final String fullPath = "/" + body.path("partition").asText("Common") + "/" + body.path("name").asText();
            if (keys.containsKey(fullPath)) {
                return err(409, "The requested object (" + fullPath + ") already exists");
            }
            if (fipsUnavailable && !"normal".equals(body.path("securityType").asText("normal"))) {
                return err(400, "01071b4e:3: FIPS is not available on this system");
            }
            final boolean ec = body.path("keyType").asText().startsWith("ec");
            final KeyPairGenerator g = KeyPairGenerator.getInstance(ec ? "EC" : "RSA");
            if (ec) {
                final String curve = body.path("curveName").asText();
                g.initialize(new ECGenParameterSpec("prime256v1".equals(curve) ? "secp256r1" : curve));
            } else {
                g.initialize(body.path("keySize").asInt(2048));
            }
            keyPairs.put(fullPath, g.generateKeyPair());
            keyBodies.put(fullPath, body);
            keys.put(fullPath, "generated on the device");
            return ok(M.createObjectNode().put("fullPath", fullPath));
        }
        if (method.equals("POST") && path.equals("/mgmt/tm/sys/crypto/csr")) {
            final String fullPath = "/" + body.path("partition").asText("Common") + "/" + body.path("name").asText();
            final KeyPair kp = keyPairs.get(body.path("key").asText());
            if (kp == null) {
                return err(400, "key " + body.path("key").asText() + " not found");
            }
            if (csrs.containsKey(fullPath)) {
                return err(409, "The requested object (" + fullPath + ") already exists");
            }
            csrs.put(fullPath, csrPem(body, kp));
            return ok(M.createObjectNode().put("fullPath", fullPath));
        }
        if (method.equals("GET") && path.startsWith("/mgmt/tm/sys/crypto/csr/")) {
            final String fp = untilde(path.substring("/mgmt/tm/sys/crypto/csr/".length()));
            return csrs.containsKey(fp) ? ok(M.createObjectNode().put("fullPath", fp)) : err(404, "not found");
        }
        if (method.equals("GET") && path.startsWith("/mgmt/tm/sys/file/ssl-key/")) {
            final String fp = untilde(path.substring("/mgmt/tm/sys/file/ssl-key/".length()));
            return keys.containsKey(fp) ? ok(M.createObjectNode().put("fullPath", fp)) : err(404, "not found");
        }
        if (method.equals("DELETE") && path.startsWith("/mgmt/tm/sys/file/ssl-cert/")) {
            final String fp = untilde(path.substring("/mgmt/tm/sys/file/ssl-cert/".length()));
            return certs.remove(fp) != null ? ok(M.createObjectNode()) : err(404, "not found");
        }

        // ---- keys and certificates
        if (method.equals("POST") && (path.equals("/mgmt/tm/sys/crypto/key") || path.equals("/mgmt/tm/sys/crypto/cert")
                || path.equals("/mgmt/tm/sys/file/ssl-key") || path.equals("/mgmt/tm/sys/file/ssl-cert"))) {
            final boolean crypto = path.startsWith("/mgmt/tm/sys/crypto");
            final boolean isKey = path.endsWith("key");
            String fullPath;
            String file;
            if (body.has("command")) {
                return err(400, "01070734:3: unexpected argument \"install\"");
            }
            if (crypto && rejectCryptoSourcePath) {
                return err(400, "Unknown property: sourcePath");
            }
            fullPath = "/" + body.path("partition").asText("Common") + "/" + body.path("name").asText();
            file = body.path("sourcePath").asText().replace("file:/var/config/rest/downloads/", "");
            final Map<String, String> store = isKey ? keys : certs;
            if (store.containsKey(fullPath)) {
                return err(409, "The requested object (" + fullPath + ") already exists");
            }
            final byte[] content = uploads.get(file);
            if (content == null) {
                return err(400, "File not found: " + file);
            }
            store.put(fullPath, new String(content, StandardCharsets.UTF_8));
            return ok(M.createObjectNode().put("fullPath", fullPath));
        }
        if (path.equals("/mgmt/tm/sys/file/ssl-cert") && method.equals("GET")) {
            final ArrayNode items = M.createArrayNode();
            for (String fp : certs.keySet()) {
                items.add(certNode(fp));
            }
            return ok(M.createObjectNode().set("items", items));
        }
        if (path.startsWith("/mgmt/tm/sys/file/ssl-cert/") && method.equals("GET")) {
            final String fp = untilde(path.substring("/mgmt/tm/sys/file/ssl-cert/".length()));
            return certs.containsKey(fp) ? ok(certNode(fp)) : err(404, "not found");
        }

        // ---- LTM
        if (path.equals("/mgmt/tm/ltm/virtual") && method.equals("GET")) {
            return ok(M.createObjectNode().set("items", M.createArrayNode().addAll(virtuals.values())));
        }
        if (path.startsWith("/mgmt/tm/ltm/virtual/")) {
            final String fp = untilde(path.substring("/mgmt/tm/ltm/virtual/".length()));
            final ObjectNode v = virtuals.get(fp);
            if (v == null) {
                return err(404, "virtual not found");
            }
            if (method.equals("GET")) {
                return ok(v);
            }
            if (method.equals("PATCH") && body.has("profiles")) {
                final ArrayNode items = M.createArrayNode();
                for (JsonNode p : body.get("profiles")) {
                    final String full = p.path("name").asText();
                    if (!clientSsl.containsKey(full) && !serverSsl.containsKey(full) && !full.startsWith("/Common/tcp")
                            && !full.startsWith("/Common/http")) {
                        return err(400, "profile " + full + " does not exist");
                    }
                    final String[] pp = full.substring(1).split("/", 2);
                    items.addObject().put("name", pp[1]).put("partition", pp[0]).put("fullPath", full)
                            .put("context", p.path("context").asText("all"));
                }
                ((ObjectNode) v.get("profilesReference")).set("items", items);
                return ok(v);
            }
        }
        for (String kind : List.of("client-ssl", "server-ssl")) {
            final Map<String, ObjectNode> store = kind.equals("client-ssl") ? clientSsl : serverSsl;
            final String base = "/mgmt/tm/ltm/profile/" + kind;
            if (path.equals(base) && method.equals("GET")) {
                return ok(M.createObjectNode().set("items", M.createArrayNode().addAll(store.values())));
            }
            if (path.equals(base) && method.equals("POST")) {
                final String full = "/" + body.path("partition").asText("Common") + "/" + body.path("name").asText();
                if (store.containsKey(full)) {
                    return err(409, "profile exists");
                }
                if (hasReference(body)) {
                    return err(400, "read-only property in body");
                }
                final ObjectNode created = ((ObjectNode) body).deepCopy();
                created.put("fullPath", full);
                if (!checkCerts(created)) {
                    return err(400, "certificate or key object does not exist");
                }
                store.put(full, created);
                return ok(created);
            }
            if (path.startsWith(base + "/")) {
                final String full = untilde(path.substring(base.length() + 1));
                final ObjectNode p = store.get(full);
                if (p == null) {
                    return err(404, "profile not found");
                }
                if (method.equals("GET")) {
                    return ok(p);
                }
                if (method.equals("PATCH")) {
                    final ObjectNode merged = p.deepCopy();
                    merged.setAll((ObjectNode) body);
                    if (!checkCerts(merged)) {
                        return err(400, "certificate or key object does not exist");
                    }
                    store.put(full, merged);
                    return ok(merged);
                }
            }
        }
        return err(404, "fake BIG-IP has no route for " + method + " " + path + (query == null ? "" : "?" + query));
    }

    // ------------------------------------------------------------------ SOAP

    private static final Pattern METHOD = Pattern.compile("<m:(\\w+)>");
    private static final Pattern ITEM = Pattern.compile("<item>([^<]*)</item>");

    private void soap(HttpExchange ex, String xml) throws IOException {
        final String auth = ex.getRequestHeaders().getFirst("Authorization");
        final String[] up = auth == null || !auth.startsWith("Basic ") ? new String[] {"", ""}
                : new String(Base64.getDecoder().decode(auth.substring(6)), StandardCharsets.UTF_8).split(":", 2);
        if (up.length < 2 || !up[1].equals(users.get(up[0])) || soapForbidden.contains(up[0])) {
            sendXml(ex, 401, "<html>401 Unauthorized</html>");
            return;
        }
        final Matcher m = METHOD.matcher(xml);
        final String method = m.find() ? m.group(1) : "";
        soapMethods.add(method);
        final List<String> ids = new ArrayList<>();
        final Matcher items = ITEM.matcher(xml);
        while (items.find()) {
            ids.add(items.group(1));
        }
        final List<String> out = new ArrayList<>();
        for (String id : ids) {
            final String pem = switch (method) {
                case "certificate_request_export_to_pem" -> csrs.get(id + ".csr");
                case "certificate_export_to_pem" -> "/Common/default.crt".equals(id) && !certs.containsKey(id)
                        ? "-----BEGIN CERTIFICATE-----\nMIIBdefault\n-----END CERTIFICATE-----\n" : certs.get(id);
                default -> null;
            };
            if (pem == null) {
                sendXml(ex, 500, "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\">"
                        + "<SOAP-ENV:Body><SOAP-ENV:Fault><faultcode>SOAP-ENV:Server</faultcode><faultstring>"
                        + "Exception caught in Management::urn:iControl:Management/KeyCertificate::" + method + "()\n"
                        + "Exception: Common::OperationFailed\n\tprimary_error_code   : -2 (0xFFFFFFFE)\n"
                        + "\tsecondary_error_code : 0\n\terror_string         : Not Found</faultstring></SOAP-ENV:Fault>"
                        + "</SOAP-ENV:Body></SOAP-ENV:Envelope>");
                return;
            }
            out.add(pem);
        }
        final StringBuilder sb = new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://schemas.xmlsoap.org/soap/envelope/\">"
                + "<SOAP-ENV:Body><ns1:" + method + "Response xmlns:ns1=\"urn:iControl:Management/KeyCertificate\">"
                + "<return>");
        out.forEach(pem -> sb.append("<item>").append(pem).append("</item>"));
        sb.append("</return></ns1:").append(method).append("Response></SOAP-ENV:Body></SOAP-ENV:Envelope>");
        sendXml(ex, 200, sb.toString());
    }

    private static void sendXml(HttpExchange ex, int status, String body) throws IOException {
        final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "text/xml");
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }

    /** A real CSR for the device key, with the subject and SANs the REST body asked for. */
    private static String csrPem(JsonNode body, KeyPair kp) throws Exception {
        final X500NameBuilder name = new X500NameBuilder(BCStyle.INSTANCE);
        name.addRDN(BCStyle.CN, body.path("commonName").asText());
        if (body.has("organization")) {
            name.addRDN(BCStyle.O, body.path("organization").asText());
        }
        if (body.has("ou")) {
            name.addRDN(BCStyle.OU, body.path("ou").asText());
        }
        if (body.has("city")) {
            name.addRDN(BCStyle.L, body.path("city").asText());
        }
        if (body.has("state")) {
            name.addRDN(BCStyle.ST, body.path("state").asText());
        }
        // TMOS fills in C=US when the request has no country (seen on 17.1).
        name.addRDN(BCStyle.C, body.path("country").asText("US"));
        final var builder = new JcaPKCS10CertificationRequestBuilder(name.build(), kp.getPublic());
        if (body.has("subjectAlternativeName")) {
            final List<GeneralName> names = new ArrayList<>();
            for (String san : body.path("subjectAlternativeName").asText().split(",")) {
                names.add(new GeneralName(GeneralName.dNSName, san.trim().replaceFirst("^DNS:", "")));
            }
            final ExtensionsGenerator ext = new ExtensionsGenerator();
            ext.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names.toArray(GeneralName[]::new)));
            builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, ext.generate());
        }
        final boolean ec = kp.getPrivate().getAlgorithm().startsWith("EC");
        final var csr = builder.build(new JcaContentSignerBuilder(ec ? "SHA256withECDSA" : "SHA256withRSA").build(kp.getPrivate()));
        final StringWriter out = new StringWriter();
        try (PemWriter w = new PemWriter(out)) {
            w.writeObject(new PemObject("CERTIFICATE REQUEST", csr.getEncoded()));
        }
        return out.toString();
    }

    private boolean checkCerts(ObjectNode p) {
        final List<String> refs = new ArrayList<>();
        for (JsonNode e : p.path("certKeyChain")) {
            refs.add(e.path("cert").asText());
            refs.add(e.path("chain").asText("none"));
            if (!keys.containsKey(e.path("key").asText()) && !e.path("key").asText().startsWith("/Common/default")) {
                return false;
            }
        }
        if (p.has("cert") && p.has("certKeyChain") == false) {
            refs.add(p.path("cert").asText());
        }
        for (String r : refs) {
            if (!"none".equals(r) && !r.isEmpty() && !certs.containsKey(r)) {
                return false;
            }
        }
        return true;
    }

    private static boolean hasReference(JsonNode node) {
        if (node.isObject()) {
            final var it = node.fieldNames();
            while (it.hasNext()) {
                final String n = it.next();
                if (n.endsWith("Reference") || hasReference(node.get(n))) {
                    return true;
                }
            }
        } else if (node.isArray()) {
            for (JsonNode c : node) {
                if (hasReference(c)) {
                    return true;
                }
            }
        }
        return false;
    }

    private ObjectNode certNode(String fullPath) throws Exception {
        final String pem = certs.get(fullPath);
        final String hex = PemUtil.sha256(PemUtil.certificateBlocks(pem).get(0));
        final StringBuilder colon = new StringBuilder();
        for (int i = 0; i < hex.length(); i += 2) {
            colon.append(i == 0 ? "" : ":").append(hex, i, i + 2);
        }
        return M.createObjectNode().put("fullPath", fullPath).put("fingerprint", "SHA256/" + colon);
    }

    private static String untilde(String s) {
        return s.replace('~', '/');
    }

    private static Object[] ok(JsonNode body) {
        return new Object[] {200, body};
    }

    private static Object[] err(int status, String message) {
        return new Object[] {status, M.createObjectNode().put("code", status).put("message", message)};
    }

    private static void send(HttpExchange ex, int status, String body) throws IOException {
        final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "application/json");
        ex.sendResponseHeaders(status, bytes.length);
        ex.getResponseBody().write(bytes);
        ex.close();
    }
}

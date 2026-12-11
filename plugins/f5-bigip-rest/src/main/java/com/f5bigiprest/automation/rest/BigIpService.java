package com.f5bigiprest.automation.rest;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import lombok.extern.slf4j.Slf4j;

/**
 * BIG-IP operations over iControl REST, plus two read-only iControl SOAP exports for the PEMs REST cannot
 * return. This is the REST port of the four Python scripts the SSH plugin runs on the device
 * ({@code generate-csr.py}, {@code get-configuration-info.py}, {@code install-certificate.py},
 * {@code validate-certificate.py}). As in the SSH plugin, the key and CSR are generated on the BIG-IP and
 * the private key never leaves it.
 * <p>
 * Two accounts may be in play:
 * <ul>
 *   <li>{@code certs}: creates keys and CSRs, uploads certificate files and creates certificate objects
 *       ({@code /mgmt/shared/file-transfer/uploads}, {@code /mgmt/tm/sys/crypto|file/...}), and makes the
 *       SOAP exports.</li>
 *   <li>{@code profiles}: reads and changes LTM objects (virtual servers, client-ssl / server-ssl profiles),
 *       saves the configuration and runs config-sync. May be the same client as {@code certs}.</li>
 * </ul>
 */
@Slf4j
public class BigIpService {

    static final ObjectMapper MAPPER = new ObjectMapper();
    static final String DEFAULT_PARENT_PROFILE = "/Common/clientssl";

    /** Service names tmsh/REST may print instead of a port number, plus TMOS's own "any". */
    private static final Map<String, String> SERVICES = Map.ofEntries(
            Map.entry("any", "0"), Map.entry("http", "80"), Map.entry("https", "443"),
            Map.entry("ftp", "21"), Map.entry("ssh", "22"), Map.entry("telnet", "23"),
            Map.entry("smtp", "25"), Map.entry("domain", "53"), Map.entry("pop3", "110"),
            Map.entry("imap", "143"), Map.entry("ldap", "389"), Map.entry("smtps", "465"),
            Map.entry("submission", "587"), Map.entry("ldaps", "636"), Map.entry("imaps", "993"),
            Map.entry("pop3s", "995"), Map.entry("ms-sql-s", "1433"), Map.entry("mysql", "3306"),
            Map.entry("rdp", "3389"), Map.entry("ms-wbt-server", "3389"), Map.entry("http-alt", "8080"),
            Map.entry("pcsync-https", "8443"));

    private final BigIpRestClient certs;
    private final BigIpRestClient profiles;
    private final BigIpSoapClient soap;

    public BigIpService(BigIpRestClient certs, BigIpRestClient profiles, BigIpSoapClient soap) {
        this.certs = certs;
        this.profiles = profiles == null ? certs : profiles;
        this.soap = soap;
    }

    // =====================================================================================  discovery

    public record SystemInfo(String product, String version, String build, String edition, String hostname) {
    }

    public SystemInfo systemInfo() throws BigIpRestException {
        final Map<String, String> fields = new HashMap<>();
        final JsonNode entries = profiles.get("/mgmt/tm/sys/version").path("entries");
        for (JsonNode entry : iterable(entries)) {
            final JsonNode nested = entry.path("nestedStats").path("entries");
            nested.fields().forEachRemaining(f -> fields.put(f.getKey().toLowerCase(), f.getValue().path("description").asText()));
        }
        String hostname = null;
        try {
            hostname = profiles.get("/mgmt/tm/sys/global-settings").path("hostname").asText(null);
        } catch (BigIpRestException e) {
            log.info("Hostname not readable with this account ({}); continuing without it", e.getMessage());
        }
        return new SystemInfo(fields.get("product"), fields.get("version"), fields.get("build"),
                fields.get("edition"), hostname);
    }

    /**
     * Partition names. A permission refusal is reported as none (a partition-scoped account may not list
     * them); any other failure, such as an unreachable BIG-IP, is thrown.
     */
    public List<String> partitions() throws BigIpRestException {
        try {
            final List<String> result = new ArrayList<>();
            for (JsonNode p : profiles.get("/mgmt/tm/auth/partition").path("items")) {
                result.add(p.path("name").asText());
            }
            return result;
        } catch (BigIpRestException e) {
            if (!isRefused(e)) {
                throw e;
            }
            log.info("Partitions not readable with this account ({}); reporting none", e.getMessage());
            return List.of();
        }
    }

    /** The account lacks the permission (401 "Authorization failed", 403, or a role message). */
    static boolean isRefused(BigIpRestException e) {
        if (e.isUnreachable()) {
            return false;
        }
        final String msg = e.getMessage() == null ? "" : e.getMessage().toLowerCase();
        return e.isForbidden() || msg.contains("authorization failed") || msg.contains("doesn't have access")
                || msg.contains("not authorized") || msg.contains("access denied");
    }

    public record Peer(String managementIp, String failoverState) {
    }

    /**
     * Devices in the trust domain, plus the floating self IP of a non-local traffic group. A permission
     * refusal is reported as no peers; any other failure is thrown, so a refresh never reports an empty
     * peer list for a BIG-IP it could not read.
     */
    public List<Peer> peers() throws BigIpRestException {
        final List<Peer> peers = new ArrayList<>();
        try {
            for (JsonNode d : profiles.get("/mgmt/tm/cm/device").path("items")) {
                peers.add(new Peer(d.path("managementIp").asText(""), d.path("failoverState").asText("")));
            }
            for (JsonNode self : profiles.get("/mgmt/tm/net/self").path("items")) {
                final String tg = self.path("trafficGroup").asText("");
                if ("enabled".equalsIgnoreCase(self.path("floating").asText(""))
                        && !tg.endsWith("traffic-group-local-only")) {
                    final String address = self.path("address").asText("");
                    peers.add(new Peer(address.contains("/") ? address.substring(0, address.indexOf('/')) : address,
                            "floating"));
                    break;
                }
            }
        } catch (BigIpRestException e) {
            if (!isRefused(e)) {
                throw e;
            }
            log.info("HA peers not readable with this account ({}); reporting none", e.getMessage());
        }
        return peers;
    }

    public record ProfileRef(String fullPath, String context) {
    }

    public record VirtualServer(String fullPath, String name, String partition, String destination,
                                String ip, String port, List<ProfileRef> profiles) {
    }

    public record ClientSslProfile(String fullPath, String certFullPath, String chainFullPath,
                                   String serverName, boolean sniDefault) {
    }

    public record Inventory(List<VirtualServer> virtualServers, List<VirtualServer> skipped,
                            Map<String, ClientSslProfile> clientSsl, Map<String, JsonNode> serverSsl) {
    }

    /** Virtual servers with their profiles, and every client-ssl / server-ssl profile, in three calls. */
    public Inventory inventory() throws BigIpRestException {
        final Map<String, ClientSslProfile> clientSsl = new LinkedHashMap<>();
        for (JsonNode p : profiles.get("/mgmt/tm/ltm/profile/client-ssl").path("items")) {
            final ClientSslProfile parsed = parseClientSsl(p);
            clientSsl.put(parsed.fullPath(), parsed);
        }
        final Map<String, JsonNode> serverSsl = new LinkedHashMap<>();
        for (JsonNode p : profiles.get("/mgmt/tm/ltm/profile/server-ssl").path("items")) {
            serverSsl.put(p.path("fullPath").asText(), p);
        }
        final List<VirtualServer> vips = new ArrayList<>();
        final List<VirtualServer> skipped = new ArrayList<>();
        for (JsonNode v : profiles.get("/mgmt/tm/ltm/virtual?expandSubcollections=true").path("items")) {
            final VirtualServer vs = parseVirtual(v);
            if (vs.ip() == null) {
                skipped.add(vs);
            } else {
                vips.add(vs);
            }
        }
        return new Inventory(vips, skipped, clientSsl, serverSsl);
    }

    public static ClientSslProfile parseClientSsl(JsonNode p) {
        String cert = null;
        String chain = null;
        final JsonNode ckc = p.path("certKeyChain");
        if (ckc.isArray() && ckc.size() > 0) {
            // As in the SSH plugin: the first cert-key-chain entry is taken as the profile's certificate.
            cert = text(ckc.get(0).path("cert"));
            chain = text(ckc.get(0).path("chain"));
        }
        if (cert == null) {
            cert = text(p.path("cert"));
            chain = text(p.path("chain"));
        }
        final String serverName = text(p.path("serverName"));
        return new ClientSslProfile(p.path("fullPath").asText(), cert, chain, serverName,
                "true".equalsIgnoreCase(p.path("sniDefault").asText("false")));
    }

    /** One cert-key-chain entry of a client-ssl profile. */
    public record CertKeyChainEntry(String name, String cert, String key, String chain) {
    }

    /** Every cert-key-chain entry, or the legacy flat cert/key/chain as a single entry. */
    public static List<CertKeyChainEntry> certKeyChain(JsonNode p) {
        final List<CertKeyChainEntry> out = new ArrayList<>();
        for (JsonNode e : p.path("certKeyChain")) {
            out.add(new CertKeyChainEntry(e.path("name").asText(""), text(e.path("cert")), text(e.path("key")),
                    text(e.path("chain"))));
        }
        if (out.isEmpty() && text(p.path("cert")) != null) {
            out.add(new CertKeyChainEntry("", text(p.path("cert")), text(p.path("key")), text(p.path("chain"))));
        }
        return out;
    }

    public static VirtualServer parseVirtual(JsonNode v) {
        final List<ProfileRef> refs = new ArrayList<>();
        for (JsonNode pr : v.path("profilesReference").path("items")) {
            final String fullPath = pr.hasNonNull("fullPath") ? pr.get("fullPath").asText()
                    : "/" + pr.path("partition").asText("Common") + "/" + pr.path("name").asText();
            refs.add(new ProfileRef(fullPath, pr.path("context").asText("all")));
        }
        final String rawDestination = v.path("destination").asText("");
        final String[] ipPort = parseDestination(rawDestination);
        final String destination = ipPort == null ? rawDestination : ipPort[0] + ":" + ipPort[1];
        return new VirtualServer(v.path("fullPath").asText(), v.path("name").asText(),
                v.path("partition").asText("Common"), destination,
                ipPort == null ? null : ipPort[0], ipPort == null ? null : ipPort[1], refs);
    }

    /**
     * {@code /Common/10.1.1.1:443} → {@code [10.1.1.1, 443]}; {@code 10.1.1.1%2:https} → {@code [10.1.1.1%2, 443]}.
     * IPv6 destinations ({@code 2001:db8::1.443}) are skipped, as in the SSH plugin.
     *
     * @return {@code null} when the destination cannot be expressed as ip:port
     */
    static String[] parseDestination(String destination) {
        if (destination == null || destination.isBlank()) {
            return null;
        }
        final String ipPort = destination.substring(destination.lastIndexOf('/') + 1);
        if (ipPort.chars().filter(c -> c == ':').count() != 1) {
            return null;
        }
        final String ip = ipPort.substring(0, ipPort.indexOf(':'));
        String port = ipPort.substring(ipPort.indexOf(':') + 1);
        if (!port.chars().allMatch(Character::isDigit)) {
            port = SERVICES.get(port.toLowerCase());
            if (port == null) {
                return null;
            }
        }
        return new String[] {ip, port};
    }

    // ==================================================================================  certificates

    /** SHA-256 fingerprint of a certificate object, normalised to bare upper-case hex, or null. */
    public String certFingerprint(String certFullPath) throws BigIpRestException {
        if (certFullPath == null) {
            return null;
        }
        final JsonNode cert = certs.getOrNull("/mgmt/tm/sys/file/ssl-cert/" + BigIpRestClient.tilde(certFullPath));
        if (cert == null) {
            return null;
        }
        final String fp = BigIpRestClient.normalizeFingerprint(cert.path("fingerprint").asText(""));
        return fp.isEmpty() ? null : fp;
    }

    public boolean certExists(String certFullPath) throws BigIpRestException {
        return certs.getOrNull("/mgmt/tm/sys/file/ssl-cert/" + BigIpRestClient.tilde(certFullPath)) != null;
    }

    public boolean keyExists(String keyFullPath) throws BigIpRestException {
        return certs.getOrNull("/mgmt/tm/sys/file/ssl-key/" + BigIpRestClient.tilde(keyFullPath)) != null;
    }

    /**
     * What generateCsr asks the BIG-IP for. {@code subject} maps the REST CSR property names
     * ({@code organization}, {@code ou}, {@code country}, {@code state}, {@code city}, {@code emailAddress})
     * to values; {@code subjectAlternativeName} is in BIG-IP form ({@code DNS:a.example, DNS:b.example}).
     */
    public record KeySpec(String partition, String name, boolean ec, int rsaBits, String curve,
                          String securityType, String commonName, Map<String, String> subject,
                          String subjectAlternativeName) {
        public String keyFullPath() {
            return "/" + partition + "/" + name + ".key";
        }

        public String csrFullPath() {
            return "/" + partition + "/" + name + ".csr";
        }
    }

    /**
     * Creates the key {@code /<partition>/<name>.key} on the BIG-IP and a CSR object
     * {@code /<partition>/<name>.csr} for it, then exports the CSR PEM over SOAP. The private key never
     * leaves the BIG-IP. Re-running for the same name reuses what already exists.
     * <p>
     * The CSR is created separately from the key (not with the key's {@code gen-csr} option): a CSR made
     * with the key is always named after the key, and SOAP only exports CSR objects named {@code <id>.csr}.
     * <p>
     * As in the SSH plugin, FIPS / netHSM storage that the BIG-IP refuses falls back to normal storage, with
     * a warning in the log.
     *
     * @return the CSR PEM
     */
    public String generateKeyAndCsr(KeySpec k) throws BigIpRestException {
        if (keyExists(k.keyFullPath())) {
            log.warn("Key {} already exists (same flow re-run); reusing it", k.keyFullPath());
        } else {
            try {
                certs.post("/mgmt/tm/sys/crypto/key", keyBody(k, k.securityType()));
            } catch (BigIpRestException e) {
                if (e.isUnreachable()) {
                    throw e;
                }
                if (alreadyExists(e)) {
                    log.warn("Key {} was created concurrently; reusing it", k.keyFullPath());
                } else if (!"normal".equals(k.securityType()) && !isRefused(e)) {
                    log.warn("The BIG-IP refused security type '{}' ({}); generating {} with normal storage, as the "
                            + "SSH plugin does", k.securityType(), e.getMessage(), k.keyFullPath());
                    certs.post("/mgmt/tm/sys/crypto/key", keyBody(k, "normal"));
                } else {
                    throw e;
                }
            }
            log.info("Created key {} ({}) on the BIG-IP", k.keyFullPath(), k.ec() ? k.curve() : "RSA " + k.rsaBits());
        }
        if (certs.getOrNull("/mgmt/tm/sys/crypto/csr/" + BigIpRestClient.tilde(k.csrFullPath())) == null) {
            final ObjectNode csr = MAPPER.createObjectNode()
                    .put("name", k.name() + ".csr").put("partition", k.partition())
                    .put("key", k.keyFullPath()).put("commonName", k.commonName());
            k.subject().forEach(csr::put);
            if (k.subjectAlternativeName() != null && !k.subjectAlternativeName().isBlank()) {
                csr.put("subjectAlternativeName", k.subjectAlternativeName());
            }
            try {
                certs.post("/mgmt/tm/sys/crypto/csr", csr);
                log.info("Created CSR {} on the BIG-IP", k.csrFullPath());
            } catch (BigIpRestException e) {
                if (!alreadyExists(e)) {
                    throw e;
                }
            }
        }
        return soapClient().exportCsr("/" + k.partition() + "/" + k.name());
    }

    private static ObjectNode keyBody(KeySpec k, String securityType) {
        final ObjectNode key = MAPPER.createObjectNode()
                .put("name", k.name() + ".key").put("partition", k.partition())
                .put("keyType", k.ec() ? "ec-private" : "rsa-private")
                .put("securityType", securityType);
        if (k.ec()) {
            key.put("curveName", k.curve());
        } else {
            key.put("keySize", k.rsaBits());
        }
        return key;
    }

    private static boolean alreadyExists(BigIpRestException e) {
        return e.getStatus() == 409 || (e.getMessage() != null && e.getMessage().toLowerCase().contains("already exists"));
    }

    /**
     * Uploads a certificate PEM and turns it into the certificate object {@code /<partition>/<objectName>}.
     * <p>
     * The install call differs across TMOS versions and account types, so three forms are tried in order
     * and the first that succeeds wins (each failure is logged):
     * <ol>
     *   <li>{@code POST /mgmt/tm/sys/crypto/cert} with {@code sourcePath} (works under token auth on 17.x and 21.x)</li>
     *   <li>{@code POST /mgmt/tm/sys/file/ssl-cert} with {@code sourcePath} (F5's workaround for bug 633172,
     *       remote-auth administrators)</li>
     *   <li>{@code POST /mgmt/tm/sys/crypto/cert} with {@code command: install} and {@code from-local-file}
     *       (the legacy form; rejected with "unexpected argument" under token auth on 21.x)</li>
     * </ol>
     * Only public data is uploaded: the key is already on the BIG-IP.
     *
     * @return true when this call created the object, false when it already existed (same flow re-run)
     */
    public boolean installCertificate(String partition, String objectName, String pem) throws BigIpRestException {
        final String fullPath = "/" + partition + "/" + objectName;
        // Unique upload name, so concurrent runs cannot overwrite each other's file.
        final String uploadName = partition + "_" + objectName + "_" + System.nanoTime();
        final String localPath = certs.upload(uploadName, pem.getBytes(StandardCharsets.UTF_8));
        final String crypto = "/mgmt/tm/sys/crypto/cert";
        final String file = "/mgmt/tm/sys/file/ssl-cert";
        final List<String> failures = new ArrayList<>();

        final ObjectNode bySource = MAPPER.createObjectNode()
                .put("name", objectName).put("partition", partition).put("sourcePath", "file:" + localPath);
        final ObjectNode legacy = MAPPER.createObjectNode()
                .put("command", "install").put("name", fullPath).put("from-local-file", localPath);

        for (String[] attempt : new String[][] {{crypto, "source"}, {file, "source"}, {crypto, "legacy"}}) {
            try {
                certs.post(attempt[0], "legacy".equals(attempt[1]) ? legacy : bySource);
                log.info("Installed CERT {} via {} ({})", fullPath, attempt[0], attempt[1]);
                return true;
            } catch (BigIpRestException e) {
                if (e.isUnreachable()) {
                    throw e;
                }
                if (alreadyExists(e)) {
                    // Same flow re-run after a partial failure: the object name carries the flow id.
                    log.warn("Certificate {} already exists; reusing it", fullPath);
                    return false;
                }
                log.info("Certificate install via {} ({}) failed: {}", attempt[0], attempt[1], e.getMessage());
                failures.add(attempt[0] + " (" + attempt[1] + "): " + e.getMessage());
            }
        }
        throw new BigIpRestException("POST", crypto, 400, "Could not install certificate " + fullPath
                + " with any known REST form: " + String.join(" | ", failures));
    }

    /** Deletes a certificate object this run created. Failures are logged, never thrown. */
    public void deleteCertificateQuietly(String certFullPath) {
        try {
            certs.delete("/mgmt/tm/sys/file/ssl-cert/" + BigIpRestClient.tilde(certFullPath));
            log.info("Removed certificate {} that this run had created", certFullPath);
        } catch (Exception e) {
            log.warn("Could not remove certificate {} after the failed install: {}. Remove it on the BIG-IP.",
                    certFullPath, e.getMessage());
        }
    }

    /** Certificate PEMs read from the BIG-IP over SOAP, keyed by object full path. */
    public Map<String, String> exportCertificates(List<String> certFullPaths) throws BigIpRestException {
        return soapClient().exportCertificates(certFullPaths);
    }

    private BigIpSoapClient soapClient() throws BigIpRestException {
        if (soap == null) {
            throw new BigIpRestException("SOAP", BigIpSoapClient.PORTAL, 500, "No iControl SOAP client configured");
        }
        return soap;
    }

    // ======================================================================================  profiles

    public JsonNode virtual(String vsFullPath) throws BigIpRestException {
        final JsonNode v = profiles.getOrNull("/mgmt/tm/ltm/virtual/" + BigIpRestClient.tilde(vsFullPath)
                + "?expandSubcollections=true");
        if (v == null) {
            throw new BigIpRestException("GET", "/mgmt/tm/ltm/virtual", 404, "Virtual server " + vsFullPath
                    + " not found");
        }
        return v;
    }

    public JsonNode clientSslProfile(String fullPath) throws BigIpRestException {
        return profiles.getOrNull("/mgmt/tm/ltm/profile/client-ssl/" + BigIpRestClient.tilde(fullPath));
    }

    public JsonNode serverSslProfile(String fullPath) throws BigIpRestException {
        return profiles.getOrNull("/mgmt/tm/ltm/profile/server-ssl/" + BigIpRestClient.tilde(fullPath));
    }

    /** The client-ssl profile on the virtual server whose certificate has {@code thumbprint}, or null. */
    public String findClientSslProfileByThumbprint(VirtualServer vs, String thumbprint) throws BigIpRestException {
        final String wanted = BigIpRestClient.normalizeFingerprint(thumbprint);
        for (ProfileRef ref : vs.profiles()) {
            if (!"clientside".equals(ref.context()) && !"all".equals(ref.context())) {
                continue;
            }
            final JsonNode p = clientSslProfile(ref.fullPath());
            if (p == null) {
                continue; // a clientside profile that is not client-ssl (tcp, http, iApp-generated, ...)
            }
            if (wanted.equals(certFingerprint(parseClientSsl(p).certFullPath()))) {
                return ref.fullPath();
            }
        }
        return null;
    }

    /** server-ssl profiles on the virtual server presenting the certificate with {@code thumbprint}. */
    public List<String> findServerSslProfilesByThumbprint(VirtualServer vs, String thumbprint)
            throws BigIpRestException {
        final String wanted = BigIpRestClient.normalizeFingerprint(thumbprint);
        final List<String> matches = new ArrayList<>();
        for (ProfileRef ref : vs.profiles()) {
            if (!"serverside".equals(ref.context())) {
                continue;
            }
            final JsonNode p = serverSslProfile(ref.fullPath());
            if (p == null) {
                continue;
            }
            final String cert = text(p.path("cert"));
            if (cert != null && wanted.equals(certFingerprint(cert))) {
                matches.add(ref.fullPath());
            }
        }
        return matches;
    }

    /** What an install changes in LTM, applied in one transaction. */
    public record ProfilePlan(
            String vsFullPath,
            List<ProfileRef> currentProfiles,
            String certKeyChainName,
            String certFullPath,
            String keyFullPath,
            String chainFullPath,
            String targetProfile,          // profile to update in place (update mode)
            String replacedProfile,        // profile to unbind (create mode)
            String newProfileFullPath,     // profile to create (create mode, unsecured VIP)
            JsonNode newProfileTemplate,   // existing profile copied for create mode, or null for a fresh one
            List<String> serverSslProfiles) {
    }

    /**
     * Applies the profile changes atomically: either the virtual server ends up on the new certificate
     * everywhere, or nothing changed.
     */
    public void applyProfilePlan(ProfilePlan plan) throws BigIpRestException {
        final ObjectNode ckcEntry = MAPPER.createObjectNode()
                .put("name", plan.certKeyChainName())
                .put("cert", plan.certFullPath())
                .put("key", plan.keyFullPath());
        if (plan.chainFullPath() != null) {
            ckcEntry.put("chain", plan.chainFullPath());
        }
        final ArrayNode certKeyChain = MAPPER.createArrayNode().add(ckcEntry);

        // Read before the transaction starts: the parent decides which properties the copy keeps.
        final JsonNode parent = plan.newProfileFullPath() == null || plan.newProfileTemplate() == null ? null
                : parentOf(plan.newProfileTemplate());

        final long txn = profiles.beginTransaction();
        log.info("Transaction {} started for {}", txn, plan.vsFullPath());

        if (plan.newProfileFullPath() != null) {
            final ObjectNode profile = plan.newProfileTemplate() == null
                    ? MAPPER.createObjectNode().put("defaultsFrom", DEFAULT_PARENT_PROFILE)
                    : copyProfile(plan.newProfileTemplate(), parent);
            final String[] partName = splitFullPath(plan.newProfileFullPath());
            profile.put("name", partName[1]);
            profile.put("partition", partName[0]);
            profile.set("certKeyChain", certKeyChain);
            profiles.inTransaction(txn, "POST", "/mgmt/tm/ltm/profile/client-ssl", profile);

            final ArrayNode vsProfiles = MAPPER.createArrayNode();
            for (ProfileRef ref : plan.currentProfiles()) {
                if (!ref.fullPath().equals(plan.replacedProfile())) {
                    vsProfiles.add(MAPPER.createObjectNode().put("name", ref.fullPath()).put("context", ref.context()));
                }
            }
            vsProfiles.add(MAPPER.createObjectNode().put("name", plan.newProfileFullPath()).put("context", "clientside"));
            profiles.inTransaction(txn, "PATCH", "/mgmt/tm/ltm/virtual/" + BigIpRestClient.tilde(plan.vsFullPath()),
                    MAPPER.createObjectNode().set("profiles", vsProfiles));
        } else {
            profiles.inTransaction(txn, "PATCH", "/mgmt/tm/ltm/profile/client-ssl/"
                    + BigIpRestClient.tilde(plan.targetProfile()),
                    MAPPER.createObjectNode().set("certKeyChain", certKeyChain));
        }

        for (String serverSsl : plan.serverSslProfiles()) {
            final ObjectNode body = MAPPER.createObjectNode()
                    .put("cert", plan.certFullPath())
                    .put("key", plan.keyFullPath());
            body.put("chain", plan.chainFullPath() == null ? "none" : plan.chainFullPath());
            profiles.inTransaction(txn, "PATCH", "/mgmt/tm/ltm/profile/server-ssl/" + BigIpRestClient.tilde(serverSsl), body);
        }

        profiles.commitTransaction(txn);
        log.info("Transaction {} committed", txn);
    }

    /** The profile a client-ssl profile inherits from, or null when it has none or it cannot be read. */
    private JsonNode parentOf(JsonNode profile) throws BigIpRestException {
        final String parent = text(profile.path("defaultsFrom"));
        return parent == null ? null : clientSslProfile(parent);
    }

    /**
     * Prepares a copy of an existing client-ssl profile for POSTing under a new name: identity fields,
     * every {@code *Reference} link, and the legacy flat cert/key/chain properties are dropped (the copy
     * gets a fresh {@code certKeyChain}).
     * <p>
     * A REST GET returns every property, inherited or not. Writing them all into the copy would freeze
     * every inherited value, so later changes to the parent would no longer reach the copy. So a property
     * whose value equals the parent's is left out and stays inherited, like the SSH plugin's
     * {@code tmsh list} copy, which only carries non-default properties.
     */
    static ObjectNode copyProfile(JsonNode source, JsonNode parent) {
        final ObjectNode copy = source.deepCopy();
        for (String field : List.of("kind", "name", "partition", "fullPath", "generation", "selfLink",
                "cert", "key", "chain", "passphrase", "certKeyChain", "inheritCertkeychain")) {
            copy.remove(field);
        }
        stripReferences(copy);
        if (parent != null) {
            final List<String> inherited = new ArrayList<>();
            copy.fieldNames().forEachRemaining(n -> {
                if (!"defaultsFrom".equals(n) && parent.has(n) && parent.get(n).equals(copy.get(n))) {
                    inherited.add(n);
                }
            });
            inherited.forEach(copy::remove);
        }
        copy.put("inheritCertkeychain", "false");
        return copy;
    }

    private static void stripReferences(JsonNode node) {
        if (node instanceof ObjectNode obj) {
            final Iterator<String> names = obj.fieldNames();
            final List<String> drop = new ArrayList<>();
            while (names.hasNext()) {
                final String n = names.next();
                if (n.endsWith("Reference")) {
                    drop.add(n);
                } else {
                    stripReferences(obj.get(n));
                }
            }
            drop.forEach(obj::remove);
        } else if (node instanceof ArrayNode arr) {
            arr.forEach(BigIpService::stripReferences);
        }
    }

    // ================================================================================  save and sync

    public void saveConfig() throws BigIpRestException {
        profiles.postSlow("/mgmt/tm/sys/config", MAPPER.createObjectNode().put("command", "save"));
        log.info("Configuration saved");
    }

    /**
     * Runs {@code config-sync to-group} against the sync-failover device group when the device is in HA.
     *
     * @return what happened, for the log
     */
    public String syncIfHa() throws BigIpRestException {
        String mode = "";
        final JsonNode entries = profiles.get("/mgmt/tm/cm/sync-status").path("entries");
        for (JsonNode e : iterable(entries)) {
            mode = e.path("nestedStats").path("entries").path("mode").path("description").asText(mode);
        }
        if (mode.isBlank() || "standalone".equalsIgnoreCase(mode)) {
            return "HA sync not performed: device mode is '" + (mode.isBlank() ? "unknown" : mode) + "'";
        }
        String group = null;
        for (JsonNode g : profiles.get("/mgmt/tm/cm/device-group").path("items")) {
            if ("sync-failover".equalsIgnoreCase(g.path("type").asText())) {
                group = g.path("name").asText();
                break;
            }
        }
        if (group == null) {
            return "HA sync not performed: no sync-failover device group";
        }
        profiles.postSlow("/mgmt/tm/cm", MAPPER.createObjectNode()
                .put("command", "run").put("utilCmdArgs", "config-sync to-group " + group));
        return "config-sync to-group " + group + " performed";
    }

    // =====================================================================================  helpers

    /** {@code /Common/name} → {@code [Common, name]}; {@code /Common/app.app/name} → {@code [Common, app.app/name]}. */
    public static String[] splitFullPath(String fullPath) {
        final String p = fullPath.startsWith("/") ? fullPath.substring(1) : fullPath;
        final int slash = p.indexOf('/');
        return slash < 0 ? new String[] {"Common", p} : new String[] {p.substring(0, slash), p.substring(slash + 1)};
    }

    private static String text(JsonNode node) {
        if (node == null || node.isMissingNode() || node.isNull()) {
            return null;
        }
        final String value = node.asText();
        return value.isBlank() || "none".equalsIgnoreCase(value) ? null : value;
    }

    private static Iterable<JsonNode> iterable(JsonNode objectOrArray) {
        if (objectOrArray.isArray()) {
            return objectOrArray;
        }
        final List<JsonNode> values = new ArrayList<>();
        objectOrArray.elements().forEachRemaining(values::add);
        return values;
    }
}

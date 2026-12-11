package com.f5bigiprest.automation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.StringReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.digicert.tlm.plugin.PluginError;
import com.digicert.tlm.plugin.Response;
import com.f5bigiprest.automation.extended.configuration.F5RestPluginConfiguration;
import com.f5bigiprest.automation.helper.CertificateAttributesUtil;
import com.f5bigiprest.automation.helper.FlowStore;
import com.f5bigiprest.automation.helper.PemUtil;
import com.f5bigiprest.automation.helper.TlsCertificateFetcher;
import com.f5bigiprest.automation.rest.BigIpRestClient;
import com.f5bigiprest.automation.rest.BigIpSoapClient;
import com.f5bigiprest.automation.rest.Session;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

class F5BigIpRestAutomationPluginTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final String FLOW = "3f2a9c1e-77aa-4c55-9f00-1234567890ab";
    private static final String FLOW_START = "2026-11-26T10:00:00Z";
    private static final String SUBJECT = "CN=www.example.com,O=Example Inc,C=US";
    private static final String VS = "/Common/vs_example";

    @TempDir
    Path temp;

    FakeBigIp f5;
    TestPki pki;
    FlowStore flows;
    String oldLeaf;
    Map<String, String> served = new java.util.HashMap<>();

    @BeforeEach
    void setUp() throws Exception {
        f5 = new FakeBigIp();
        f5.users.put("certadmin", "cert-pass!");
        f5.users.put("ltmadmin", "ltm-pass!");
        pki = new TestPki();
        flows = new FlowStore(temp.resolve("flows"));
        oldLeaf = pki.oldLeaf("www.example.com");
        f5.addCert("/Common/old.crt", oldLeaf);
        f5.keys.put("/Common/old.key", "old key");
        f5.clientSsl.put("/Common/vs_profile", FakeBigIp.profile("/Common/vs_profile", "/Common/old.crt", "/Common/old.key", null));
        final var backend = FakeBigIp.profile("/Common/vs_backend", "/Common/old.crt", "/Common/old.key", null);
        backend.remove("certKeyChain");
        f5.serverSsl.put("/Common/vs_backend", backend);
        f5.addVirtual(VS, "/Common/10.1.1.10:443",
                new String[] {"/Common/vs_profile", "clientside"},
                new String[] {"/Common/vs_backend", "serverside"},
                new String[] {"/Common/tcp", "all"});
    }

    @AfterEach
    void tearDown() throws Exception {
        f5.close();
    }

    // ------------------------------------------------------------------ plumbing

    private F5RestPluginConfiguration config() {
        final F5RestPluginConfiguration c = new F5RestPluginConfiguration();
        c.setManagementIp("127.0.0.1");
        c.setManagementPort(String.valueOf(f5.port()));
        c.setUserName("certadmin");
        // TLM delivers password fields base64-encoded.
        c.setPassword(java.util.Base64.getEncoder().encodeToString("cert-pass!".getBytes(StandardCharsets.UTF_8)));
        return c;
    }

    private F5BigIpRestAutomationPlugin plugin(F5RestPluginConfiguration c) {
        final Session.Factory http = cfg -> {
            final URI base = URI.create("http://127.0.0.1:" + f5.port());
            final BigIpRestClient certs = new BigIpRestClient(base, cfg.getUserName(), Session.decode(cfg.getPassword()),
                    "tmos", null, Duration.ofSeconds(5));
            final BigIpRestClient profiles = cfg.hasProfileAccount()
                    ? new BigIpRestClient(base, cfg.getProfileUserName(), Session.decode(cfg.getProfilePassword()),
                            "tmos", null, Duration.ofSeconds(5))
                    : null;
            final BigIpSoapClient soap = new BigIpSoapClient(base, cfg.getUserName(), Session.decode(cfg.getPassword()),
                    null, Duration.ofSeconds(5));
            return new Session(certs, profiles, soap);
        };
        final TlsCertificateFetcher fakeTls = new TlsCertificateFetcher(1) {
            @Override
            public String fetch(String ip, int port, String serverName) {
                return served.get(ip + ":" + port + "|" + serverName);
            }
        };
        return new F5BigIpRestAutomationPlugin(c, http, flows, fakeTls);
    }

    private static ObjectNode csrRequest(String keyStorage) {
        return M.createObjectNode().put("flowId", FLOW).put("flowStartDate", FLOW_START).put("subjectDn", SUBJECT)
                .put("dnsNames", "www.example.com, alt.example.com").put("signatureAlgorithm", "sha256")
                .put("keyAlgorithm", "RSA").put("keySize", "2048").put("keyStorage", keyStorage)
                .put("virtualServerName", VS);
    }

    private ObjectNode installRequest(String chain, String thumbprint) {
        final ObjectNode n = M.createObjectNode().put("flowId", FLOW).put("flowStartDate", FLOW_START)
                .put("subjectDn", SUBJECT).put("virtualServerName", VS).put("certificateChain", chain)
                .put("ipAddress", "10.1.1.10").put("port", "443");
        if (thumbprint != null) {
            n.put("currentCertificateThumbprint", thumbprint);
        }
        return n;
    }

    private static ObjectNode validateRequest() {
        return M.createObjectNode().put("flowId", FLOW).put("flowStartDate", FLOW_START).put("subjectDn", SUBJECT)
                .put("virtualServerName", VS);
    }

    private static String keyName() {
        return CertificateAttributesUtil.getObjectName("www.example.com", FLOW, FLOW_START, VS);
    }

    private String issueThroughPlugin(F5BigIpRestAutomationPlugin plugin) throws Exception {
        final JsonNode csr = M.valueToTree(plugin.generateCsr(csrRequest("normal")));
        return pki.issueChain(csr.path("csr").asText());
    }

    private static PKCS10CertificationRequest parseCsr(String pem) throws Exception {
        try (PEMParser p = new PEMParser(new StringReader(pem))) {
            return (PKCS10CertificationRequest) p.readObject();
        }
    }

    private void assertNoKeyMaterialLeftTheDevice() {
        assertTrue(f5.uploads.keySet().stream().noneMatch(n -> n.contains(".key")), "no key file may be uploaded");
        assertFalse(f5.soapMethods.stream().anyMatch(m -> m.startsWith("key_")), "no SOAP key call may be made");
        assertFalse(f5.anyShellCall(), "no /mgmt/tm/util call may ever be made");
    }

    private static void assertNoErrors(Response<?> r) {
        assertTrue(r.getErrors() == null || r.getErrors().isEmpty(), () -> "unexpected errors: " + r.getErrors());
    }

    private static PluginError onlyError(Response<?> r) {
        assertNotNull(r.getErrors(), "expected an error");
        assertEquals(1, r.getErrors().size(), () -> r.getErrors().toString());
        return r.getErrors().get(0);
    }

    // ------------------------------------------------------------------ test connection

    @Test
    void testConnectionSucceedsAndProbesUpload() throws Exception {
        final var r = plugin(config()).testConnection(M.createObjectNode());
        assertNoErrors(r);
        assertTrue(M.valueToTree(r).path("active").asBoolean());
        assertTrue(f5.uploads.containsKey("tlm-connection-probe"));
        assertTrue(f5.soapMethods.contains("certificate_export_to_pem"), "the SOAP export is probed");
        assertTrue(f5.tokens.isEmpty(), "tokens must be deleted at the end of the run");
    }

    @Test
    void fingerprintIsOptionalButMustLookLikeSha256WhenSet() throws Exception {
        assertNoErrors(plugin(config()).testConnection(M.createObjectNode()));
        final var c = config();
        c.setManagementCertFingerprint("AB:CD");
        final PluginError e = onlyError(plugin(c).testConnection(M.createObjectNode()));
        assertEquals("CONFIGURATION_ERROR", e.getStatus());
        assertTrue(e.getMessage().contains("64 hexadecimal"), e.getMessage());
    }

    @Test
    void testConnectionReportsSoapRefused() throws Exception {
        f5.soapForbidden.add("certadmin");
        final PluginError e = onlyError(plugin(config()).testConnection(M.createObjectNode()));
        assertTrue(e.getMessage().contains("iControl SOAP"), e.getMessage());
    }

    @Test
    void testConnectionReportsWrongPassword() throws Exception {
        final var c = config();
        c.setPassword("d3Jvbmc="); // base64("wrong")
        final PluginError e = onlyError(plugin(c).testConnection(M.createObjectNode()));
        assertEquals("UNAUTHORIZED", e.getStatus());
    }

    @Test
    void testConnectionExplainsMissingUploadRole() throws Exception {
        f5.uploadForbidden.add("certadmin");
        final PluginError e = onlyError(plugin(config()).testConnection(M.createObjectNode()));
        assertEquals("FORBIDDEN", e.getStatus(), "a 401 'Authorization failed' is a missing permission, not a bad password");
        assertTrue(e.getMessage().contains("file upload"), e.getMessage());
        assertTrue(e.getMessage().contains("942521"), e.getMessage());
    }

    // ------------------------------------------------------------------ generate CSR

    @Test
    void generateCsrCreatesKeyAndCsrOnTheBigIpAndReturnsTheCsr() throws Exception {
        final var r = plugin(config()).generateCsr(csrRequest("normal"));
        assertNoErrors(r);
        final PKCS10CertificationRequest csr = parseCsr(M.valueToTree(r).path("csr").asText());
        final String k = keyName();
        assertTrue(f5.keys.containsKey("/Common/" + k + ".key"), "the key is generated on the BIG-IP");
        assertTrue(f5.csrs.containsKey("/Common/" + k + ".csr"), "the CSR object is named <name>.csr");
        assertEquals("normal", f5.keyBodies.get("/Common/" + k + ".key").path("securityType").asText());
        assertEquals(2048, f5.keyBodies.get("/Common/" + k + ".key").path("keySize").asInt());
        assertTrue(java.util.Arrays.equals(f5.keyPairs.get("/Common/" + k + ".key").getPublic().getEncoded(),
                csr.getSubjectPublicKeyInfo().getEncoded()), "the CSR belongs to the device key");
        final String subject = csr.getSubject().toString();
        assertTrue(subject.contains("CN=www.example.com") && subject.contains("O=Example Inc") && subject.contains("C=US"), subject);
        final Extensions ext = Extensions.getInstance(
                csr.getAttributes(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)[0].getAttrValues().getObjectAt(0));
        final GeneralNames sans = GeneralNames.fromExtensions(ext, org.bouncycastle.asn1.x509.Extension.subjectAlternativeName);
        assertEquals(2, sans.getNames().length);
        assertNull(flows.readKey(FLOW), "nothing is kept on the Sensor");
        assertEquals(1, f5.saves, "the configuration is saved so the key survives a reboot");
        assertNoKeyMaterialLeftTheDevice();
    }

    @Test
    void generateCsrSupportsEcKeys() throws Exception {
        final ObjectNode req = csrRequest("normal").put("keyAlgorithm", "ECDSA").put("keySize", "384");
        assertNoErrors(plugin(config()).generateCsr(req));
        final JsonNode body = f5.keyBodies.get("/Common/" + keyName() + ".key");
        assertEquals("ec-private", body.path("keyType").asText());
        assertEquals("secp384r1", body.path("curveName").asText());
    }

    @Test
    void generateCsrUsesFipsKeyStorage() throws Exception {
        assertNoErrors(plugin(config()).generateCsr(csrRequest("fips")));
        assertEquals("fips", f5.keyBodies.get("/Common/" + keyName() + ".key").path("securityType").asText());
    }

    @Test
    void generateCsrFallsBackToNormalStorageWhenFipsIsUnavailable() throws Exception {
        f5.fipsUnavailable = true;
        assertNoErrors(plugin(config()).generateCsr(csrRequest("nethsm")));
        assertEquals("normal", f5.keyBodies.get("/Common/" + keyName() + ".key").path("securityType").asText());
    }

    @Test
    void generateCsrRerunReusesTheKey() throws Exception {
        final var plugin = plugin(config());
        final String first = M.valueToTree(plugin.generateCsr(csrRequest("normal"))).path("csr").asText();
        final String second = M.valueToTree(plugin.generateCsr(csrRequest("normal"))).path("csr").asText();
        assertEquals(first, second);
        assertEquals(1, f5.keyPairs.size());
    }

    // ------------------------------------------------------------------ install + validate

    @Test
    void installReplacesCertificateInPlaceAndRepointsServerSsl() throws Exception {
        final var plugin = plugin(config());
        final String chain = issueThroughPlugin(plugin);
        final String thumb = PemUtil.sha256(oldLeaf);

        assertNoErrors(plugin.installCertificate(installRequest(chain, thumb)));

        final String k = keyName();
        final JsonNode ckc = f5.clientSsl.get("/Common/vs_profile").path("certKeyChain").get(0);
        assertEquals("/Common/" + k + ".crt", ckc.path("cert").asText());
        assertEquals("/Common/" + k + ".key", ckc.path("key").asText());
        assertEquals("/Common/ica_" + k + ".crt", ckc.path("chain").asText());
        assertEquals(1, PemUtil.certificateBlocks(f5.certs.get("/Common/ica_" + k + ".crt")).size(),
                "the BIG-IP chain holds the intermediate only; the self-signed root is dropped");
        assertEquals("/Common/" + k + ".crt", f5.serverSsl.get("/Common/vs_backend").path("cert").asText());
        assertEquals(2, f5.saves, "saved after generateCsr and after the install");

        // Profile writes went through the transaction, never directly.
        assertTrue(f5.calls.stream().filter(c -> c.path().startsWith("/mgmt/tm/ltm")).allMatch(FakeBigIp.Call::inTransaction));
        assertNoKeyMaterialLeftTheDevice();

        final var v = plugin.validateCertificate(validateRequest());
        assertNoErrors(v);
        final String returned = M.valueToTree(v).path("certificate").asText();
        final List<String> blocks = PemUtil.certificateBlocks(returned);
        assertEquals(2, blocks.size(), "validate returns the certificate and its chain, read from the BIG-IP");
        assertEquals(PemUtil.sha256(PemUtil.certificateBlocks(chain).get(0)), PemUtil.sha256(blocks.get(0)));
    }

    @Test
    void installFromAnotherSensorWorksBecauseTheKeyIsOnTheBigIp() throws Exception {
        final String chain = issueThroughPlugin(plugin(config()));
        final FlowStore otherSensor = new FlowStore(temp.resolve("other-sensor"));
        final Session.Factory http = cfg -> {
            final URI base = URI.create("http://127.0.0.1:" + f5.port());
            return new Session(new BigIpRestClient(base, "certadmin", "cert-pass!", "tmos", null, Duration.ofSeconds(5)), null,
                    new BigIpSoapClient(base, "certadmin", "cert-pass!", null, Duration.ofSeconds(5)));
        };
        final var other = new F5BigIpRestAutomationPlugin(config(), http, otherSensor, new TlsCertificateFetcher(1));
        assertNoErrors(other.installCertificate(installRequest(chain, PemUtil.sha256(oldLeaf))));
        assertNoErrors(other.validateCertificate(validateRequest()));
    }

    @Test
    void failedInstallRemovesTheCertificatesItCreated() throws Exception {
        final var plugin = plugin(config());
        final String chain = issueThroughPlugin(plugin);
        f5.failCommit = true;

        final PluginError e = onlyError(plugin.installCertificate(installRequest(chain, PemUtil.sha256(oldLeaf))));
        assertEquals("BIGIP_ERROR", e.getStatus());

        final String k = keyName();
        assertFalse(f5.certs.containsKey("/Common/" + k + ".crt"), "no orphan certificate");
        assertFalse(f5.certs.containsKey("/Common/ica_" + k + ".crt"), "no orphan chain");
        assertTrue(f5.keys.containsKey("/Common/" + k + ".key"), "the key stays for a retry");
        assertEquals("/Common/old.crt", f5.clientSsl.get("/Common/vs_profile").path("certKeyChain").get(0).path("cert").asText());

        f5.failCommit = false;
        assertNoErrors(plugin.installCertificate(installRequest(chain, PemUtil.sha256(oldLeaf))));
    }

    @Test
    void validateFallsBackToServerSslProfiles() throws Exception {
        final var plugin = plugin(config());
        final String chain = issueThroughPlugin(plugin);
        assertNoErrors(plugin.installCertificate(installRequest(chain, PemUtil.sha256(oldLeaf))));
        // The client side goes back to the old certificate; only the server-ssl profile carries the new one.
        f5.clientSsl.put("/Common/vs_profile", FakeBigIp.profile("/Common/vs_profile", "/Common/old.crt", "/Common/old.key", null));

        final var v = plugin.validateCertificate(validateRequest());
        assertNoErrors(v);
        assertEquals(PemUtil.sha256(PemUtil.certificateBlocks(chain).get(0)),
                PemUtil.sha256(PemUtil.certificateBlocks(M.valueToTree(v).path("certificate").asText()).get(0)));
    }

    @Test
    void installOnUnsecuredVipCreatesAndBindsProfile() throws Exception {
        f5.addVirtual(VS, "/Common/10.1.1.10:443", new String[] {"/Common/tcp", "all"});
        final var plugin = plugin(config());
        final String chain = issueThroughPlugin(plugin);

        assertNoErrors(plugin.installCertificate(installRequest(chain, null)));

        final String profile = "/Common/" + keyName();
        assertTrue(f5.clientSsl.containsKey(profile));
        assertEquals("/Common/clientssl", f5.clientSsl.get(profile).path("defaultsFrom").asText());
        final List<String> bound = f5.virtuals.get(VS).path("profilesReference").path("items").findValuesAsText("fullPath");
        assertTrue(bound.contains(profile) && bound.contains("/Common/tcp"), bound.toString());
    }

    @Test
    void installInCreateModeCopiesTheProfileAndUnbindsTheOldOne() throws Exception {
        f5.clientSsl.get("/Common/vs_profile").put("ciphers", "ECDHE:!RC4");
        final var c = config();
        c.setClientSslProfileMode("create");
        final var plugin = plugin(c);
        final String chain = issueThroughPlugin(plugin);

        assertNoErrors(plugin.installCertificate(installRequest(chain, PemUtil.sha256(oldLeaf))));

        final String profile = "/Common/" + keyName();
        final JsonNode copy = f5.clientSsl.get(profile);
        assertEquals("ECDHE:!RC4", copy.path("ciphers").asText(), "settings that differ from the parent are copied");
        assertEquals("/Common/clientssl", copy.path("defaultsFrom").asText());
        assertFalse(copy.has("sniDefault"), "settings equal to the parent's stay inherited");
        final List<String> bound = f5.virtuals.get(VS).path("profilesReference").path("items").findValuesAsText("fullPath");
        assertTrue(bound.contains(profile));
        assertFalse(bound.contains("/Common/vs_profile"));
        assertTrue(bound.contains("/Common/vs_backend"));
        assertEquals("/Common/old.crt", f5.clientSsl.get("/Common/vs_profile").path("certKeyChain").get(0).path("cert").asText(),
                "the original profile is left untouched");
    }

    @Test
    void installFallsBackWhenCryptoSourcePathIsRejected() throws Exception {
        f5.rejectCryptoSourcePath = true;
        final var plugin = plugin(config());
        final String chain = issueThroughPlugin(plugin);
        assertNoErrors(plugin.installCertificate(installRequest(chain, PemUtil.sha256(oldLeaf))));
        assertTrue(f5.calls.stream().anyMatch(c -> c.path().equals("/mgmt/tm/sys/file/ssl-cert")));
    }

    @Test
    void installSplitsWorkBetweenCertificateAndProfileAccounts() throws Exception {
        f5.ltmForbidden.add("certadmin");
        final var c = config();
        c.setProfileUserName("ltmadmin");
        c.setProfilePassword(java.util.Base64.getEncoder().encodeToString("ltm-pass!".getBytes(StandardCharsets.UTF_8)));
        final var plugin = plugin(c);
        final String chain = issueThroughPlugin(plugin);

        assertNoErrors(plugin.installCertificate(installRequest(chain, PemUtil.sha256(oldLeaf))));

        assertTrue(f5.calls.stream().filter(x -> x.path().startsWith("/mgmt/shared/file-transfer")
                || x.path().startsWith("/mgmt/tm/sys/crypto")).allMatch(x -> x.user().equals("certadmin")));
        assertTrue(f5.calls.stream().filter(x -> x.path().startsWith("/mgmt/tm/ltm") || x.path().equals("/mgmt/tm/sys/config"))
                .allMatch(x -> x.user().equals("ltmadmin")));
    }

    @Test
    void installRefusesWhenNoProfileCarriesTheThumbprint() throws Exception {
        final var plugin = plugin(config());
        final String chain = issueThroughPlugin(plugin);
        final PluginError e = onlyError(plugin.installCertificate(installRequest(chain, "AA:BB")));
        assertEquals("CLIENT_SSL_PROFILE_NOT_FOUND", e.getStatus());
        assertTrue(f5.certs.keySet().stream().noneMatch(k -> k.contains(keyName())), "nothing is written before the check");
    }

    @Test
    void installWithoutTheKeyOnTheBigIpFailsClearly() throws Exception {
        final String chain = pki.issueChain(pki.csr("CN=www.example.com"));
        final PluginError e = onlyError(plugin(config()).installCertificate(installRequest(chain, null)));
        assertEquals("KEY_NOT_FOUND", e.getStatus());
        assertTrue(f5.certs.keySet().stream().noneMatch(k -> k.contains(keyName())), "nothing is written");
    }

    @Test
    void installRunsConfigSyncOnHaPairsWhenEnabled() throws Exception {
        f5.haMode = "high-availability";
        final var c = config();
        c.setGroupSyncEnabled("true");
        final var plugin = plugin(c);
        assertNoErrors(plugin.installCertificate(installRequest(issueThroughPlugin(plugin), PemUtil.sha256(oldLeaf))));
        assertEquals(List.of("config-sync to-group dg-failover", "config-sync to-group dg-failover"), f5.syncCommands,
                "synced after generateCsr (the new key) and after the install, as the SSH plugin does");
    }

    @Test
    void validateFailsWhenTheCertificateIsNotBound() throws Exception {
        final var plugin = plugin(config());
        issueThroughPlugin(plugin);
        final PluginError e = onlyError(plugin.validateCertificate(validateRequest()));
        assertEquals("VALIDATION_ERROR", e.getStatus());
    }

    // ------------------------------------------------------------------ refresh

    @Test
    void refreshReportsVirtualServersAndServedCertificates() throws Exception {
        f5.clientSsl.put("/Common/sni_a", FakeBigIp.profile("/Common/sni_a", "/Common/old.crt", "/Common/old.key", null)
                .put("serverName", "a.example.com").put("sniDefault", "true"));
        f5.clientSsl.put("/Common/sni_b", FakeBigIp.profile("/Common/sni_b", "/Common/old.crt", "/Common/old.key", null)
                .put("serverName", "b.example.com"));
        f5.addVirtual("/Common/vs_sni", "/Common/10.1.1.20:https",
                new String[] {"/Common/sni_a", "clientside"}, new String[] {"/Common/sni_b", "clientside"});
        f5.addVirtual("/Common/vs_plain", "/Common/10.1.1.30:80", new String[] {"/Common/tcp", "all"});
        f5.addVirtual("/Common/vs_v6", "/Common/2001:db8::1.443", new String[] {"/Common/tcp", "all"});
        final JsonNode r = M.valueToTree(plugin(config()).refreshConfiguration(M.createObjectNode()));
        assertTrue(r.path("errors").isMissingNode() || r.path("errors").isNull() || r.path("errors").isEmpty(), r.toString());

        final JsonNode info = r.path("automationInfo");
        assertEquals("bigip1.lab.example", info.path("hostName").asText());
        assertEquals("17.5.1", info.path("osVersion").asText());

        final JsonNode rows = r.path("dataIpInfo");
        assertEquals(3, rows.size(), "the IPv6 virtual server is skipped");
        final Map<String, Integer> states = new java.util.HashMap<>();
        rows.forEach(x -> states.put(x.path("alias").asText(), x.path("sslState").asInt()));
        assertEquals(Map.of("vs_example", 1, "vs_sni", 1, "vs_plain", 0), states);

        final JsonNode certs = r.path("certificates");
        assertEquals(3, certs.size());
        final Map<String, String> pems = new java.util.HashMap<>();
        certs.forEach(x -> pems.merge(x.path("ipAndPort").asText(), x.path("certificate").asText(), (a, b) -> a + "," + b));
        assertEquals(oldLeaf.trim(), pems.get("10.1.1.10:443").trim(), "PEMs are read from the BIG-IP over SOAP");
        assertEquals(2, PemUtil.certificateBlocks(pems.get("10.1.1.20:443")).size());
        certs.forEach(x -> assertEquals(x.path("ipAndPort").asText().startsWith("10.1.1.20"), x.path("sni").asBoolean()));
        assertFalse(f5.anyShellCall());
    }

    @Test
    void refreshFallsBackToTlsWhenSoapIsRefused() throws Exception {
        f5.soapForbidden.add("certadmin");
        f5.clientSsl.put("/Common/sni_a", FakeBigIp.profile("/Common/sni_a", "/Common/old.crt", "/Common/old.key", null)
                .put("serverName", "a.example.com").put("sniDefault", "true"));
        f5.clientSsl.put("/Common/sni_b", FakeBigIp.profile("/Common/sni_b", "/Common/old.crt", "/Common/old.key", null)
                .put("serverName", "b.example.com"));
        f5.addVirtual("/Common/vs_sni", "/Common/10.1.1.20:https",
                new String[] {"/Common/sni_a", "clientside"}, new String[] {"/Common/sni_b", "clientside"});
        served.put("10.1.1.10:443|null", oldLeaf);
        served.put("10.1.1.20:443|null", "A-PEM");
        served.put("10.1.1.20:443|b.example.com", "B-PEM");

        final JsonNode r = M.valueToTree(plugin(config()).refreshConfiguration(M.createObjectNode()));
        final Map<String, String> pems = new java.util.HashMap<>();
        r.path("certificates").forEach(x -> pems.merge(x.path("ipAndPort").asText(), x.path("certificate").asText(), (a, b) -> a + "," + b));
        assertEquals(oldLeaf, pems.get("10.1.1.10:443"));
        assertTrue(pems.get("10.1.1.20:443").contains("A-PEM") && pems.get("10.1.1.20:443").contains("B-PEM"));
    }

    @Test
    void refreshFailsWhenTheBigIpBecomesUnreachableInsteadOfReportingNoPeers() throws Exception {
        final var c = config();
        c.setManagementPort("1"); // nothing listens there
        final F5BigIpRestAutomationPlugin plugin = new F5BigIpRestAutomationPlugin(c, cfg -> {
            final URI base = URI.create("http://127.0.0.1:1");
            return new Session(new BigIpRestClient(base, "certadmin", "cert-pass!", "tmos", null, Duration.ofSeconds(2)), null,
                    new BigIpSoapClient(base, "certadmin", "cert-pass!", null, Duration.ofSeconds(2)));
        }, flows, new TlsCertificateFetcher(1));
        final JsonNode r = M.valueToTree(plugin.refreshConfiguration(M.createObjectNode()));
        assertEquals("UNREACHABLE", r.path("errors").get(0).path("status").asText(), r.toString());
    }
}

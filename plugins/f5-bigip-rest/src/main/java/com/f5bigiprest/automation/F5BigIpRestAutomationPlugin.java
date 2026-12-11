package com.f5bigiprest.automation;

import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Collectors;

import com.digicert.tlm.SdkContext;
import com.digicert.tlm.plugin.PluginError;
import com.digicert.tlm.plugin.PluginUtils;
import com.digicert.tlm.plugin.Response;
import com.digicert.tlm.plugin.WorkflowEntryPoint;
import com.digicert.tlm.plugin.model.PluginConfiguration;
import com.digicert.tlm.workflows.WorkflowExecutionException;
import com.digicert.tlm.workflows.automation.AbstractAutomationWorkflow;
import com.digicert.tlm.workflows.automation.dto.GenerateCsrRequest;
import com.digicert.tlm.workflows.automation.dto.GenerateCsrResponse;
import com.digicert.tlm.workflows.automation.dto.InstallCertificateRequest;
import com.digicert.tlm.workflows.automation.dto.InstallCertificateResponse;
import com.digicert.tlm.workflows.automation.dto.RefreshConfigurationRequest;
import com.digicert.tlm.workflows.automation.dto.RefreshConfigurationResponse;
import com.digicert.tlm.workflows.automation.dto.TestConnectionResponse;
import com.digicert.tlm.workflows.automation.dto.ValidateCertificateRequest;
import com.digicert.tlm.workflows.automation.dto.ValidateCertificateResponse;
import com.f5bigiprest.automation.extended.configuration.F5RestPluginConfiguration;
import com.f5bigiprest.automation.extended.request.F5RestGenerateCertificateRequest;
import com.f5bigiprest.automation.extended.request.F5RestInstallCertificateRequest;
import com.f5bigiprest.automation.extended.request.F5RestRefreshRequest;
import com.f5bigiprest.automation.extended.request.F5RestValidateRequest;
import com.f5bigiprest.automation.extended.response.F5RestRefreshResponse;
import com.f5bigiprest.automation.helper.CertificateArtifacts;
import com.f5bigiprest.automation.helper.CertificateAttributesUtil;
import com.f5bigiprest.automation.helper.FlowStore;
import com.f5bigiprest.automation.helper.KeyParameters;
import com.f5bigiprest.automation.helper.PemUtil;
import com.f5bigiprest.automation.helper.TlsCertificateFetcher;
import com.f5bigiprest.automation.rest.BigIpRestClient;
import com.f5bigiprest.automation.rest.BigIpRestException;
import com.f5bigiprest.automation.rest.BigIpService;
import com.f5bigiprest.automation.rest.BigIpService.ProfilePlan;
import com.f5bigiprest.automation.rest.BigIpService.VirtualServer;
import com.f5bigiprest.automation.rest.Session;
import com.fasterxml.jackson.databind.JsonNode;

import lombok.extern.slf4j.Slf4j;

/**
 * F5 BIG-IP automation plugin over the management API only: no SSH, no Advanced shell, no Python or bash
 * on the device, and no {@code /mgmt/tm/util/*} endpoint.
 * <p>
 * Everything is iControl REST except two read-only iControl SOAP exports, for the PEMs REST cannot return:
 * the CSR, and certificate PEMs. Like the SSH plugin it is based on:
 * <ul>
 *   <li>the key and CSR are generated on the BIG-IP; the private key never leaves it, FIPS / netHSM
 *       storage works, and any Sensor can run the install;</li>
 *   <li>discovery and validation read certificate PEMs from the BIG-IP itself.</li>
 * </ul>
 * Cipher discovery ({@code tmm --clientciphers}) has no API equivalent and is not reported.
 */
@Slf4j
@WorkflowEntryPoint(name = "F5BigIpRestAutomationPlugin")
@SuppressWarnings("unchecked")
public class F5BigIpRestAutomationPlugin extends AbstractAutomationWorkflow {

    static final String PLUGIN_NAME = "F5BigIpRestAutomationPlugin";
    private static final String PLUGIN_META = "plugin-meta.json";
    private static final int TLS_TIMEOUT_MILLIS = 5000;
    private static final int TLS_PARALLELISM = 8;

    private final F5RestPluginConfiguration config;
    private final Session.Factory sessions;
    private final FlowStore flows;
    private final TlsCertificateFetcher tls;

    /** SDK entry point. */
    public F5BigIpRestAutomationPlugin(SdkContext context, PluginConfiguration<F5RestPluginConfiguration> configuration) {
        this(Objects.requireNonNull(configuration.getExtendedConfig(), "Plugin extended configuration is required"),
                Session::open, FlowStore.defaultStore(PLUGIN_NAME), new TlsCertificateFetcher(TLS_TIMEOUT_MILLIS));
        log.info("------------ {} loaded, version {} ------------", PLUGIN_NAME, readPluginVersion());
    }

    /** Test seam. */
    F5BigIpRestAutomationPlugin(F5RestPluginConfiguration config, Session.Factory sessions, FlowStore flows,
                                TlsCertificateFetcher tls) {
        this.config = config;
        this.sessions = sessions;
        this.flows = flows;
        this.tls = tls;
        log.info("Connector: {}@{}:{}, profile account {}, login provider {}, client-ssl mode {}, "
                        + "server-ssl updates {}, HA sync {}, served-certificate discovery {}, management cert {}",
                config.getUserName(), config.getManagementIp(), config.resolvedPort(),
                config.hasProfileAccount() ? config.getProfileUserName() : "(same account)",
                config.resolvedLoginProvider(),
                config.isUpdateSameClientSslProfile() ? "update" : "create",
                config.isUpdateServerSslProfileEnabled(), config.isGroupSyncEnabled(),
                config.isDiscoverServedCertificatesEnabled(),
                blank(config.getManagementCertFingerprint()) ? "not pinned" : "pinned");
        flows.purgeExpired();
    }

    static String readPluginVersion() {
        try (InputStream is = F5BigIpRestAutomationPlugin.class.getClassLoader().getResourceAsStream(PLUGIN_META)) {
            return is == null ? "UNKNOWN" : objectMapper.readTree(is).at("/plugin/version").asText("UNKNOWN");
        } catch (Exception e) {
            return "UNKNOWN";
        }
    }

    // ================================================================================ test connection

    @Override
    public Response<JsonNode> testConnection(JsonNode request) throws WorkflowExecutionException {
        final TestConnectionResponse<JsonNode> response = new TestConnectionResponse<>();
        final List<PluginError> errors = configurationErrors();
        if (!errors.isEmpty()) {
            response.setActive(false);
            response.setErrors(errors);
            return response;
        }
        try (Session session = sessions.open(config)) {
            // Primary account: can it log in, read, and use the upload endpoint the install depends on?
            // The upload probe catches F5 bug 942521 (Certificate Manager cannot upload over REST without a
            // custom REST role) at Test Connection time instead of at the first renewal.
            probe(errors, session.getCerts(), "login and read", c -> c.get("/mgmt/tm/sys/version"));
            if (errors.isEmpty()) {
                probe(errors, session.getCerts(), "file upload", c -> c.upload("tlm-connection-probe", "probe\n".getBytes()));
                probe(errors, session.getCerts(), "read certificates",
                        c -> c.get("/mgmt/tm/sys/file/ssl-cert?$top=1"));
                // The CSR and certificate PEMs come over iControl SOAP: check it answers for this account.
                try {
                    session.getSoap().probe();
                    log.info("{}: certificate export OK", session.getSoap().describe());
                } catch (BigIpRestException e) {
                    errors.add(new PluginError(codeFor(e), session.getSoap().describe() + ": certificate export "
                            + "failed. " + explain(e)));
                }
            }
            final BigIpRestClient lt = session.getProfiles();
            if (session.hasSeparateProfileAccount()) {
                probe(errors, lt, "login", c -> c.get("/mgmt/tm/sys/version"));
            }
            if (errors.isEmpty()) {
                probe(errors, lt, "read virtual servers", c -> c.get("/mgmt/tm/ltm/virtual?$top=1"));
                probe(errors, lt, "read client-ssl profiles", c -> c.get("/mgmt/tm/ltm/profile/client-ssl?$top=1"));
            }
        } catch (Exception e) {
            errors.add(new PluginError("INTERNAL_ERROR", "Test connection failed: " + e.getMessage()));
        }
        response.setActive(errors.isEmpty());
        if (!errors.isEmpty()) {
            response.setErrors(errors);
        }
        log.info("TestConnection: active={} errors={}", response.isActive(), errors.size());
        errors.forEach(e -> log.warn("TestConnection error {}: {}", e.getStatus(), e.getMessage()));
        return response;
    }

    @FunctionalInterface
    private interface RestCall {
        Object run(BigIpRestClient client) throws BigIpRestException;
    }

    private void probe(List<PluginError> errors, BigIpRestClient client, String what, RestCall call) {
        try {
            call.run(client);
            log.info("REST ({}): {} OK", client.describe(), what);
        } catch (BigIpRestException e) {
            errors.add(new PluginError(codeFor(e), "REST (" + client.describe() + "): " + what + " failed. "
                    + explain(e)));
        }
    }

    // =================================================================================== generate CSR

    /**
     * Generates the key and CSR on the BIG-IP, as the SSH plugin does: key {@code <name>.key} and CSR
     * {@code <name>.csr} in the virtual server's partition, then saves the configuration (and runs
     * config-sync when enabled) so the key survives a reboot and reaches the peer. Only the CSR comes back.
     */
    @Override
    public Response<JsonNode> generateCsr(JsonNode request) throws WorkflowExecutionException {
        final GenerateCsrResponse<JsonNode> response = new GenerateCsrResponse<>();
        final List<PluginError> configErrors = configurationErrors();
        if (!configErrors.isEmpty()) {
            response.setErrors(configErrors);
            return response;
        }
        final GenerateCsrRequest<F5RestGenerateCertificateRequest> csrRequest;
        try {
            csrRequest = PluginUtils.convertWrappedObject(request, GenerateCsrRequest.class,
                    F5RestGenerateCertificateRequest.class);
        } catch (Exception e) {
            throw new WorkflowExecutionException("Unreadable generateCsr request: " + e.getMessage(), e);
        }
        final F5RestGenerateCertificateRequest extended = Optional.ofNullable(csrRequest.getExtendedRequest())
                .orElseGet(F5RestGenerateCertificateRequest::new);
        log.info("GenerateCsr: subject {}, key {} {}, virtual server {}, key storage {}",
                csrRequest.getSubjectDn(), csrRequest.getKeyAlgorithm(), csrRequest.getKeySize(),
                extended.getVirtualServerName(), extended.getKeyStorage());

        try (Session session = sessions.open(config)) {
            final BigIpService f5 = session.getService();
            final String vsFullPath = normalizeVirtualServer(extended.getVirtualServerName());
            final String partition = BigIpService.splitFullPath(vsFullPath)[0];
            final String commonName = CertificateAttributesUtil.getCommonName(csrRequest.getSubjectDn());
            if (blank(commonName)) {
                response.setErrors(List.of(new PluginError("INVALID_REQUEST",
                        "The subject DN '" + csrRequest.getSubjectDn() + "' has no CN")));
                return response;
            }
            final String keyName = CertificateAttributesUtil.getObjectName(commonName, csrRequest.getFlowId(),
                    extended.getFlowStartDate(), vsFullPath);
            final List<String> dnsNames = CertificateAttributesUtil.getDnsNames(csrRequest.getDnsNames());
            final BigIpService.KeySpec spec = KeyParameters.spec(partition, keyName, commonName,
                    csrRequest.getSubjectDn(), dnsNames, csrRequest.getKeyAlgorithm(), csrRequest.getKeySize(),
                    extended.getKeyStorage());

            final String csr = f5.generateKeyAndCsr(spec);
            f5.saveConfig();
            if (config.isGroupSyncEnabled()) {
                log.info("GenerateCsr: {}", f5.syncIfHa());
            }
            response.setCsr(csr);
            log.info("GenerateCsr: key {} ({} storage) and CSR {} created on the BIG-IP for flow {}",
                    spec.keyFullPath(), spec.securityType(), spec.csrFullPath(), csrRequest.getFlowId());
            return response;
        } catch (BigIpRestException e) {
            log.error("GenerateCsr failed: {}", e.getMessage());
            response.setErrors(List.of(new PluginError(codeFor(e), explain(e))));
            return response;
        } catch (Exception e) {
            throw new WorkflowExecutionException("Error in generateCsr: " + e.getMessage(), e);
        }
    }

    // ============================================================================ install certificate

    @Override
    public Response<JsonNode> installCertificate(JsonNode request) throws WorkflowExecutionException {
        final InstallCertificateResponse<JsonNode> response = new InstallCertificateResponse<>();
        final List<PluginError> configErrors = configurationErrors();
        if (!configErrors.isEmpty()) {
            response.setErrors(configErrors);
            return response;
        }
        final InstallCertificateRequest<F5RestInstallCertificateRequest> installRequest;
        try {
            installRequest = PluginUtils.convertWrappedObject(request, InstallCertificateRequest.class,
                    F5RestInstallCertificateRequest.class);
        } catch (Exception e) {
            throw new WorkflowExecutionException("Unreadable installCertificate request: " + e.getMessage(), e);
        }
        final F5RestInstallCertificateRequest extended = Optional.ofNullable(installRequest.getExtendedRequest())
                .orElseGet(F5RestInstallCertificateRequest::new);
        final String flowId = installRequest.getFlowId();

        try (Session session = sessions.open(config)) {
            final BigIpService f5 = session.getService();

            // ---- inputs
            final PemUtil.Chain chain = PemUtil.split(issuedCertificates(installRequest, flowId));
            final String vsFullPath = normalizeVirtualServer(extended.getVirtualServerName());
            final String partition = BigIpService.splitFullPath(vsFullPath)[0];
            final String keyName = CertificateAttributesUtil.getObjectName(
                    CertificateAttributesUtil.getCommonName(Optional.ofNullable(extended.getSubjectDn())
                            .orElse(PemUtil.parse(chain.endEntity()).getSubjectX500Principal().getName())),
                    flowId, extended.getFlowStartDate(), vsFullPath);
            final String keyObject = keyName + ".key";
            final String certObject = keyName + ".crt";
            final String thumbprint = installRequest.getCurrentCertificateThumbprint();
            final boolean unsecured = blank(thumbprint) || "null".equalsIgnoreCase(thumbprint.trim());
            log.info("Install: virtual server {}, object name {}, {}, client-ssl mode {}", vsFullPath, keyName,
                    unsecured ? "unsecured VIP (new client-ssl profile)" : "replacing certificate " + thumbprint,
                    config.isUpdateSameClientSslProfile() ? "update" : "create");

            // ---- the key generateCsr made on the BIG-IP must be there
            if (!f5.keyExists("/" + partition + "/" + keyObject)) {
                return fail(response, "KEY_NOT_FOUND", "Key /" + partition + "/" + keyObject + " is not on the "
                        + "BIG-IP. generateCsr creates it there for this flow; if it was removed, request the "
                        + "certificate again.");
            }

            // ---- read the virtual server and decide what changes, before writing anything
            final VirtualServer vs = BigIpService.parseVirtual(f5.virtual(vsFullPath));
            String targetProfile = null;
            List<String> serverSsl = List.of();
            if (!unsecured) {
                targetProfile = f5.findClientSslProfileByThumbprint(vs, thumbprint);
                if (targetProfile == null) {
                    return fail(response, "CLIENT_SSL_PROFILE_NOT_FOUND", "No client-ssl profile on virtual server "
                            + vsFullPath + " carries the certificate with thumbprint " + thumbprint);
                }
                if (config.isUpdateServerSslProfileEnabled()) {
                    serverSsl = f5.findServerSslProfilesByThumbprint(vs, thumbprint);
                }
            }

            // ---- certificate and chain objects (primary account), then the profiles (profile account) in
            // one transaction. If anything fails, the certificate objects this run created are removed again,
            // so a failed install leaves the BIG-IP as it was (the key stays, for a retry).
            final List<String> created = new ArrayList<>();
            try {
                if (f5.installCertificate(partition, certObject, chain.endEntity())) {
                    created.add("/" + partition + "/" + certObject);
                }
                String chainFullPath = null;
                if (chain.chain() != null) {
                    if (extended.isUseCommonIca() && chain.issuingCa() != null) {
                        // F5 object names are limited; ica-digicert-<serial>.crt fits (same name as the SSH plugin).
                        final String shared = "ica-digicert-" + PemUtil.serialHex(PemUtil.parse(chain.issuingCa())) + ".crt";
                        chainFullPath = "/" + partition + "/" + shared;
                        if (!f5.certExists(chainFullPath) && f5.installCertificate(partition, shared, chain.chain())) {
                            created.add(chainFullPath);
                        }
                    } else {
                        final String own = "ica_" + keyName + ".crt";
                        chainFullPath = "/" + partition + "/" + own;
                        if (f5.installCertificate(partition, own, chain.chain())) {
                            created.add(chainFullPath);
                        }
                    }
                }

                final boolean create = unsecured || !config.isUpdateSameClientSslProfile();
                final ProfilePlan plan = new ProfilePlan(vsFullPath, vs.profiles(), keyName,
                        "/" + partition + "/" + certObject, "/" + partition + "/" + keyObject, chainFullPath,
                        create ? null : targetProfile,
                        create ? targetProfile : null,
                        create ? "/" + partition + "/" + keyName : null,
                        create && targetProfile != null ? f5.clientSslProfile(targetProfile) : null,
                        serverSsl);
                f5.applyProfilePlan(plan);
            } catch (BigIpRestException e) {
                if (!e.isUnreachable()) {
                    created.forEach(f5::deleteCertificateQuietly);
                }
                throw e;
            }
            if (!serverSsl.isEmpty()) {
                log.info("Install: server-ssl profiles repointed: {}", serverSsl);
            }

            // ---- persist and sync
            f5.saveConfig();
            if (config.isGroupSyncEnabled()) {
                log.info("Install: {}", f5.syncIfHa());
            }
            log.info("Install: completed for {}", vsFullPath);
            return response;
        } catch (BigIpRestException e) {
            log.error("Install failed: {}", e.getMessage());
            return fail(response, codeFor(e), explain(e));
        } catch (Exception e) {
            throw new WorkflowExecutionException("Error in installCertificate: " + e.getMessage(), e);
        }
    }

    private List<String> issuedCertificates(InstallCertificateRequest<?> request, String flowId) throws Exception {
        if (!blank(request.getCertificateChain())) {
            return CertificateArtifacts.fromInlineChain(request.getCertificateChain());
        }
        if (!blank(request.getCertificateLink())) {
            final Path zip = CertificateArtifacts.download(request.getCertificateLink(), flows.dir(flowId));
            return CertificateArtifacts.fromZip(zip);
        }
        throw new IllegalArgumentException("The install request carries neither certificateChain nor certificateLink");
    }

    // =========================================================================== validate certificate

    /**
     * Confirms the certificate installed by this flow is bound on the virtual server, as the SSH plugin
     * does: in a client-ssl profile (the cert-key-chain entry named after the flow, or one pointing at its
     * certificate), or else in a server-ssl profile. Returns the certificate and its chain, read from the
     * BIG-IP over SOAP. If SOAP cannot be used, a client-ssl binding is confirmed with a TLS handshake.
     */
    @Override
    public Response<JsonNode> validateCertificate(JsonNode request) throws WorkflowExecutionException {
        final ValidateCertificateResponse<JsonNode> response = new ValidateCertificateResponse<>();
        final List<PluginError> configErrors = configurationErrors();
        if (!configErrors.isEmpty()) {
            response.setErrors(configErrors);
            return response;
        }
        final ValidateCertificateRequest<F5RestValidateRequest> validateRequest;
        try {
            validateRequest = PluginUtils.convertWrappedObject(request, ValidateCertificateRequest.class,
                    F5RestValidateRequest.class);
        } catch (Exception e) {
            throw new WorkflowExecutionException("Unreadable validateCertificate request: " + e.getMessage(), e);
        }
        final F5RestValidateRequest extended = Optional.ofNullable(validateRequest.getExtendedRequest())
                .orElseGet(F5RestValidateRequest::new);
        final String flowId = validateRequest.getFlowId();

        try (Session session = sessions.open(config)) {
            final BigIpService f5 = session.getService();
            final String vsFullPath = normalizeVirtualServer(extended.getVirtualServerName());
            final String partition = BigIpService.splitFullPath(vsFullPath)[0];
            final String keyName = CertificateAttributesUtil.getObjectName(
                    CertificateAttributesUtil.getCommonName(extended.getSubjectDn()), flowId,
                    extended.getFlowStartDate(), vsFullPath);
            final String expectedCert = "/" + partition + "/" + keyName + ".crt";

            final VirtualServer vs = BigIpService.parseVirtual(f5.virtual(vsFullPath));
            String boundProfile = null;
            String chainPath = null;
            boolean clientSide = false;
            for (BigIpService.ProfileRef ref : vs.profiles()) {
                if ("serverside".equals(ref.context())) {
                    continue;
                }
                final JsonNode p = f5.clientSslProfile(ref.fullPath());
                if (p == null) {
                    continue;
                }
                for (BigIpService.CertKeyChainEntry e : BigIpService.certKeyChain(p)) {
                    if (keyName.equals(e.name()) || expectedCert.equals(e.cert())) {
                        boundProfile = ref.fullPath();
                        chainPath = e.chain();
                        clientSide = true;
                        break;
                    }
                }
                if (boundProfile != null) {
                    break;
                }
            }
            if (boundProfile == null) {
                // Fallback, as in the SSH plugin: a certificate used only towards the pool members.
                for (BigIpService.ProfileRef ref : vs.profiles()) {
                    final JsonNode p = "clientside".equals(ref.context()) ? null : f5.serverSslProfile(ref.fullPath());
                    if (p == null) {
                        continue;
                    }
                    for (BigIpService.CertKeyChainEntry e : BigIpService.certKeyChain(p)) {
                        if (expectedCert.equals(e.cert())) {
                            boundProfile = ref.fullPath();
                            chainPath = e.chain();
                            break;
                        }
                    }
                    if (boundProfile != null) {
                        break;
                    }
                }
            }
            if (boundProfile == null) {
                return validationFailure(response, "Certificate " + expectedCert
                        + " is not bound to any client-ssl or server-ssl profile on virtual server " + vsFullPath);
            }

            final String onDevice = f5.certFingerprint(expectedCert);
            try {
                final List<String> ids = chainPath == null ? List.of(expectedCert) : List.of(expectedCert, chainPath);
                final Map<String, String> pems = f5.exportCertificates(ids);
                final String leaf = pems.get(expectedCert);
                if (leaf != null) {
                    if (onDevice != null && !onDevice.equals(PemUtil.sha256(PemUtil.certificateBlocks(leaf).get(0)))) {
                        return validationFailure(response, "The PEM exported for " + expectedCert
                                + " does not match the fingerprint the BIG-IP reports for it");
                    }
                    response.setCertificate(leaf + (chainPath == null ? "" : pems.getOrDefault(chainPath, "")));
                    log.info("Validate: {} is bound to {} on {}", expectedCert, boundProfile, vsFullPath);
                    return response;
                }
                log.info("Validate: SOAP returned no PEM for {}", expectedCert);
            } catch (BigIpRestException e) {
                log.warn("Validate: certificate export over SOAP failed ({}); trying a TLS handshake", e.getMessage());
            }
            final String served = !clientSide || vs.ip() == null ? null : tls.fetch(vs.ip(), Integer.parseInt(vs.port()),
                    BigIpService.parseClientSsl(f5.clientSslProfile(boundProfile)).serverName());
            if (served != null && PemUtil.sha256(PemUtil.certificateBlocks(served).get(0)).equals(onDevice)) {
                response.setCertificate(served);
                return response;
            }
            return validationFailure(response, "Certificate " + expectedCert + " is bound to " + boundProfile
                    + ", but its PEM could not be read from the BIG-IP (SOAP) or from the virtual server (TLS)");
        } catch (BigIpRestException e) {
            return validationFailure(response, explain(e));
        } catch (Exception e) {
            throw new WorkflowExecutionException("Error in validateCertificate: " + e.getMessage(), e);
        }
    }

    private Response<JsonNode> validationFailure(ValidateCertificateResponse<JsonNode> response, String message) {
        log.error("Validate failed: {}", message);
        response.setErrors(List.of(new PluginError("VALIDATION_ERROR", message)));
        return response;
    }

    // ========================================================================= refresh configuration

    @Override
    public Response<JsonNode> refreshConfiguration(JsonNode request) throws WorkflowExecutionException {
        try {
            // A refresh started from the TLM UI carries no parameters; conversion then returns null.
            final RefreshConfigurationRequest<F5RestRefreshRequest> refreshRequest = PluginUtils.convertWrappedObject(
                    request, RefreshConfigurationRequest.class, F5RestRefreshRequest.class);
            log.debug("Refresh: {}", refreshRequest == null ? "(no parameters)" : refreshRequest.getName());
            final List<PluginError> configErrors = configurationErrors();
            if (!configErrors.isEmpty()) {
                final RefreshConfigurationResponse<JsonNode> invalid = new RefreshConfigurationResponse<>();
                invalid.setErrors(configErrors);
                return invalid;
            }

            final RefreshConfigurationResponse<F5RestRefreshResponse> typed = new RefreshConfigurationResponse<>();
            PluginError error = null;
            try (Session session = sessions.open(config)) {
                populate(typed, session.getService());
            } catch (BigIpRestException e) {
                error = new PluginError(codeFor(e), explain(e));
            }
            final RefreshConfigurationResponse<JsonNode> out = PluginUtils.convertWrappedObject(typed,
                    RefreshConfigurationResponse.class, JsonNode.class);
            // PluginError has no default constructor, so it is attached after the Jackson round trip.
            if (error != null) {
                log.error("Refresh failed: {}", error.getMessage());
                out.setErrors(List.of(error));
            }
            return out;
        } catch (Exception e) {
            throw new WorkflowExecutionException("Error in refreshConfiguration: " + e.getMessage(), e);
        }
    }

    private void populate(RefreshConfigurationResponse<F5RestRefreshResponse> response, BigIpService f5)
            throws BigIpRestException {
        final BigIpService.SystemInfo system = f5.systemInfo();
        final BigIpService.Inventory inventory = f5.inventory();
        final List<BigIpService.Peer> peers = f5.peers();
        final List<String> partitions = f5.partitions();
        inventory.skipped().forEach(s -> log.info("Skipped virtual server {} (destination {})", s.fullPath(), s.destination()));

        final RefreshConfigurationResponse.AutomationInfo info = new RefreshConfigurationResponse.AutomationInfo();
        info.setManagementIp(config.getManagementIp());
        info.setHostName(system.hostname());
        info.setOsName("BIGIP");
        info.setOsFlavor(system.product());
        info.setOsVersion(system.version());
        info.setDataIps(inventory.virtualServers().stream().map(VirtualServer::ip).distinct().toArray(String[]::new));
        info.setPeerInfo(peers.stream()
                .map(p -> p.managementIp() + ":" + p.failoverState().toUpperCase())
                .collect(Collectors.joining(",")));
        info.setPartitions(partitions.toArray(String[]::new));
        response.setAutomationInfo(info);

        final List<RefreshConfigurationResponse.DataIpInfo> rows = new ArrayList<>();
        final List<CertificateRow> certificateRows = new ArrayList<>();
        for (VirtualServer vs : inventory.virtualServers()) {
            final List<BigIpService.ClientSslProfile> clientSsl = vs.profiles().stream()
                    .filter(r -> !"serverside".equals(r.context()))
                    .map(r -> inventory.clientSsl().get(r.fullPath()))
                    .filter(Objects::nonNull)
                    .toList();
            final boolean serverSsl = vs.profiles().stream()
                    .anyMatch(r -> "serverside".equals(r.context()) && inventory.serverSsl().containsKey(r.fullPath()));

            final RefreshConfigurationResponse.DataIpInfo row = new RefreshConfigurationResponse.DataIpInfo();
            row.setManagementIp(config.getManagementIp());
            row.setDataIp(vs.ip());
            row.setPort(Integer.parseInt(vs.port()));
            row.setPartition("/" + vs.partition());
            row.setAlias(vs.name());
            row.setSslState(!clientSsl.isEmpty() ? 1 : serverSsl ? 2 : 0);
            rows.add(row);

            final boolean sni = clientSsl.size() > 1;
            for (BigIpService.ClientSslProfile p : clientSsl) {
                certificateRows.add(new CertificateRow(vs, p, sni));
            }
        }
        response.setDataIpInfo(rows);

        final Map<String, String> served = certificatePems(f5, certificateRows);
        response.setCertificates(certificateRows.stream().map(r -> {
            final RefreshConfigurationResponse.Certificate c = new RefreshConfigurationResponse.Certificate();
            c.setIpAddress(r.vs().ip());
            c.setPort(Integer.parseInt(r.vs().port()));
            c.setIpAndPort(r.vs().destination());
            c.setSni(r.sni());
            c.setCertificate(served.getOrDefault(r.key(), ""));
            return c;
        }).toList());
        log.info("Refresh: {} virtual servers ({} skipped), {} certificate rows, {} with PEM",
                rows.size(), inventory.skipped().size(), certificateRows.size(),
                served.values().stream().filter(v -> !v.isEmpty()).count());
    }

    private record CertificateRow(VirtualServer vs, BigIpService.ClientSslProfile profile, boolean sni) {
        /** Which name to send in the handshake: none for a single profile or the SNI default. */
        String serverName() {
            return sni && !profile.sniDefault() ? profile.serverName() : null;
        }

        /** A non-default profile on an SNI VIP without a server name cannot be reached on its own. */
        boolean fetchable() {
            return vs.ip() != null && !vs.ip().startsWith("0.0.0.0") && !"0".equals(vs.port())
                    && (!sni || profile.sniDefault() || profile.serverName() != null);
        }

        String key() {
            return vs.fullPath() + "|" + profile.fullPath();
        }
    }

    /**
     * Certificate + chain PEM per row, read from the BIG-IP over SOAP (as the SSH plugin reads the
     * filestore). Rows SOAP could not serve fall back to a TLS handshake from the Sensor when
     * served-certificate discovery is on.
     */
    private Map<String, String> certificatePems(BigIpService f5, List<CertificateRow> rows) {
        final Map<String, String> result = new HashMap<>();
        final List<String> ids = new ArrayList<>();
        for (CertificateRow r : rows) {
            if (r.profile().certFullPath() != null) {
                ids.add(r.profile().certFullPath());
            }
            if (r.profile().chainFullPath() != null) {
                ids.add(r.profile().chainFullPath());
            }
        }
        try {
            final Map<String, String> pems = ids.isEmpty() ? Map.of() : f5.exportCertificates(ids);
            for (CertificateRow r : rows) {
                final String leaf = pems.get(r.profile().certFullPath());
                if (leaf != null) {
                    result.put(r.key(), leaf + (r.profile().chainFullPath() == null ? ""
                            : pems.getOrDefault(r.profile().chainFullPath(), "")));
                }
            }
        } catch (BigIpRestException e) {
            log.warn("Refresh: certificate export over SOAP failed ({}); {}", e.getMessage(),
                    config.isDiscoverServedCertificatesEnabled() ? "reading served certificates over TLS instead"
                            : "certificate rows carry no PEM");
        }
        final List<CertificateRow> missing = rows.stream().filter(r -> !result.containsKey(r.key())).toList();
        if (!missing.isEmpty()) {
            result.putAll(fetchServedCertificates(missing));
        }
        rows.stream().filter(r -> !result.containsKey(r.key())).forEach(r -> log.warn(
                "Refresh: no certificate contents for {} ({}, profile {}, certificate {}). SOAP could not export "
                        + "it (an object named without '.crt' cannot be exported) and no TLS answer from the Sensor",
                r.vs().destination(), r.vs().fullPath(), r.profile().fullPath(), r.profile().certFullPath()));
        return result;
    }

    private Map<String, String> fetchServedCertificates(List<CertificateRow> rows) {
        final Map<String, String> result = new HashMap<>();
        if (!config.isDiscoverServedCertificatesEnabled()) {
            log.info("Refresh: served-certificate discovery is off; {} certificate rows without a PEM from the "
                    + "BIG-IP stay empty", rows.size());
            return result;
        }
        final ExecutorService pool = Executors.newFixedThreadPool(TLS_PARALLELISM);
        try {
            final Map<String, Future<String>> pending = new HashMap<>();
            for (CertificateRow r : rows) {
                if (r.fetchable()) {
                    pending.put(r.key(), pool.submit(() ->
                            tls.fetch(r.vs().ip(), Integer.parseInt(r.vs().port()), r.serverName())));
                }
            }
            for (Map.Entry<String, Future<String>> e : pending.entrySet()) {
                try {
                    final String pem = e.getValue().get();
                    if (pem != null) {
                        result.put(e.getKey(), pem);
                    }
                } catch (Exception ex) {
                    log.info("TLS read for {} failed: {}", e.getKey(), ex.getMessage());
                }
            }
        } finally {
            pool.shutdownNow();
        }
        return result;
    }

    // ======================================================================================= helpers

    private List<PluginError> configurationErrors() {
        final List<PluginError> errors = new ArrayList<>();
        if (blank(config.getManagementIp())) {
            errors.add(new PluginError("CONFIGURATION_ERROR", "Management IP is required"));
        }
        if (blank(config.getUserName()) || blank(config.getPassword())) {
            errors.add(new PluginError("CONFIGURATION_ERROR", "Username and password are required"));
        }
        if (blank(config.getProfileUserName()) != blank(config.getProfilePassword())) {
            errors.add(new PluginError("CONFIGURATION_ERROR",
                    "Profile account: give both the username and the password, or neither"));
        }
        // Optional (a warning is logged when it is blank), but a value that cannot be a SHA-256 fingerprint
        // would refuse every connection with a confusing TLS error, so it is rejected here instead.
        final String pin = BigIpRestClient.normalizeFingerprint(config.getManagementCertFingerprint());
        if (!pin.isEmpty() && !pin.matches("[0-9A-F]{64}")) {
            errors.add(new PluginError("CONFIGURATION_ERROR", "The management certificate fingerprint must be a "
                    + "SHA-256 fingerprint: 64 hexadecimal digits, with or without colons"));
        }
        return errors;
    }

    /** TLM sends {@code /Common/vs}; older callers sent {@code Common/vs}. */
    static String normalizeVirtualServer(String name) {
        if (blank(name)) {
            throw new IllegalArgumentException("The request does not name a virtual server");
        }
        final String trimmed = name.trim();
        return trimmed.startsWith("/") ? trimmed : "/" + trimmed;
    }

    private static Response<JsonNode> fail(InstallCertificateResponse<JsonNode> response, String code, String message) {
        log.error("Install failed: {} ({})", message, code);
        response.setErrors(List.of(new PluginError(code, message)));
        return response;
    }

    /**
     * iControl REST answers a missing permission with HTTP 401 "Authorization failed: user=... resource=..."
     * (or 400 "role X doesn't have access"), not only 403, so authorization is recognised by the message.
     */
    static boolean isPermissionDenied(BigIpRestException e) {
        final String msg = e.getMessage() == null ? "" : e.getMessage().toLowerCase();
        return e.isForbidden() || msg.contains("authorization failed") || msg.contains("doesn't have access")
                || msg.contains("not authorized") || msg.contains("access denied");
    }

    static String codeFor(BigIpRestException e) {
        if (e.isUnreachable()) {
            return "UNREACHABLE";
        }
        if (isPermissionDenied(e)) {
            return "FORBIDDEN";
        }
        if (e.isUnauthorized()) {
            return "UNAUTHORIZED";
        }
        if (e.isForbidden()) {
            return "FORBIDDEN";
        }
        if (e.isNotFound()) {
            return "NOT_FOUND";
        }
        return "BIGIP_ERROR";
    }

    /** Adds the likely cause to the BIG-IP's own message, so the error points at what to fix. */
    static String explain(BigIpRestException e) {
        final String msg = e.getMessage();
        if (e.isUnreachable()) {
            return msg + ". Check that the Sensor can reach the management address and port (443, or 8443 on "
                    + "single-NIC BIG-IPs), and the pinned fingerprint if one is set.";
        }
        if (e.isUnauthorized() && !isPermissionDenied(e)) {
            final String lower = msg.toLowerCase();
            if (lower.contains("expired")) {
                return msg + ". The account's password is flagged expired: set it once with tmsh or the GUI.";
            }
            return msg + ". Check username, password and login provider. A remote (LDAP/RADIUS/TACACS) user needs "
                    + "a remote role mapping on the BIG-IP.";
        }
        if ("SOAP".equals(e.getMethod())) {
            return msg + ". The CSR and certificate PEMs are read over iControl SOAP (/iControl/iControlPortal.cgi, "
                    + "same address and port, Basic auth): the account must be allowed to use it.";
        }
        if (isPermissionDenied(e)) {
            if (e.getPath() != null && e.getPath().startsWith("/mgmt/shared/file-transfer")) {
                return msg + ". Uploads need the Administrator role or a custom iControl REST role allowing POST on "
                        + "/mgmt/shared/file-transfer/uploads/* (F5 bug 942521: Certificate Manager cannot upload).";
            }
            return msg + ". The account's role does not allow this. Keys, CSRs and certificates need Certificate "
                    + "Manager (plus the upload REST role); profile and virtual server changes and saving the "
                    + "configuration need Manager on the partition, or set a separate profile account.";
        }
        return msg;
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }
}

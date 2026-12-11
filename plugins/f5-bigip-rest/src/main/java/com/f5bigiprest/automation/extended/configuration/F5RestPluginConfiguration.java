package com.f5bigiprest.automation.extended.configuration;

import com.fasterxml.jackson.annotation.JsonAlias;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;

import lombok.Data;

/**
 * Connector settings, populated by TLM from the form in {@code configuration.json}.
 * <p>
 * Every field here must have a matching {@code config_attributes.<name>} entry in
 * {@code configuration.json}, or it silently arrives {@code null}.
 * <p>
 * Two BIG-IP accounts are supported so that neither needs the Administrator role:
 * <ul>
 *   <li><b>userName / password</b> (required): uploads and installs keys and certificates, and is used
 *       for everything else when no profile account is given.</li>
 *   <li><b>profileUserName / profilePassword</b> (optional): changes client-ssl / server-ssl profiles and
 *       virtual servers, saves the configuration and runs config-sync. Typically a Manager on the
 *       partition, while the primary account is a Certificate Manager.</li>
 * </ul>
 * Password fields arrive base64-encoded from TLM; see {@code Credentials#decode}.
 */
@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class F5RestPluginConfiguration {

    public static final int DEFAULT_PORT = 443;
    public static final String DEFAULT_LOGIN_PROVIDER = "tmos";
    public static final String SECRETS_MANAGER_SOURCE = "from secrets manager";

    @JsonAlias({"username", "user_name"})
    private String userName;

    private String password;

    @JsonAlias({"management_ip"})
    private String managementIp;

    @JsonAlias({"management_port"})
    private String managementPort;

    /** "Credentials source" radio group. Informational: TLM resolves vault references before we run. */
    private String authentication;

    @JsonAlias({"pam_connector_id", "pamConnector"})
    private String pamConnectorId;

    /** Optional second account for profile / virtual-server changes. */
    @JsonAlias({"profile_user_name", "profileUsername"})
    private String profileUserName;

    @JsonAlias({"profile_password"})
    private String profilePassword;

    /** iControl REST login provider. {@code tmos} covers local users and TMOS-configured remote auth. */
    @JsonAlias({"login_provider", "loginProviderName"})
    private String loginProvider;

    /**
     * SHA-256 fingerprint of the BIG-IP management certificate. When set the plugin refuses any other
     * certificate; when blank it trusts whatever the management port presents (and logs that).
     */
    @JsonAlias({"management_cert_fingerprint", "tlsFingerprint"})
    private String managementCertFingerprint;

    /** {@code update} (default) or {@code create}. */
    @JsonAlias({"client_ssl_profile_mode", "clientSslMode"})
    private String clientSslProfileMode;

    /** {@code "true"} (default) or {@code "false"}. */
    @JsonAlias({"update_server_ssl_profile", "updateServerSsl"})
    private String updateServerSslProfile;

    /** Checkbox, delivered as {@code "true"} / {@code "false"}. Default off. */
    @JsonAlias({"group_sync_enabled", "groupSync"})
    private String groupSyncEnabled;

    /**
     * {@code "true"} (default): during discovery, read the certificate each virtual server serves with a
     * TLS handshake from the Sensor, because iControl REST has no call that returns certificate PEM.
     */
    @JsonAlias({"discover_served_certificates"})
    private String discoverServedCertificates;

    public int resolvedPort() {
        if (managementPort == null || managementPort.isBlank()) {
            return DEFAULT_PORT;
        }
        try {
            final int port = Integer.parseInt(managementPort.trim());
            return port > 0 && port <= 65535 ? port : DEFAULT_PORT;
        } catch (NumberFormatException e) {
            return DEFAULT_PORT;
        }
    }

    public String resolvedLoginProvider() {
        return loginProvider == null || loginProvider.isBlank() ? DEFAULT_LOGIN_PROVIDER : loginProvider.trim();
    }

    public boolean hasProfileAccount() {
        return profileUserName != null && !profileUserName.isBlank()
                && profilePassword != null && !profilePassword.isBlank();
    }

    public boolean isSecretsManagerSource() {
        return authentication != null && SECRETS_MANAGER_SOURCE.equalsIgnoreCase(authentication.trim());
    }

    public boolean isUpdateSameClientSslProfile() {
        if (clientSslProfileMode == null || clientSslProfileMode.isBlank()) {
            return true;
        }
        final String value = clientSslProfileMode.trim();
        return !(value.equalsIgnoreCase("create") || value.equalsIgnoreCase("new")
                || value.equalsIgnoreCase("false"));
    }

    public boolean isUpdateServerSslProfileEnabled() {
        return parseFlag(updateServerSslProfile, true);
    }

    public boolean isGroupSyncEnabled() {
        return parseFlag(groupSyncEnabled, false);
    }

    public boolean isDiscoverServedCertificatesEnabled() {
        return parseFlag(discoverServedCertificates, true);
    }

    static boolean parseFlag(String raw, boolean defaultValue) {
        if (raw == null || raw.isBlank()) {
            return defaultValue;
        }
        final String value = raw.trim();
        return value.equalsIgnoreCase("true") || value.equalsIgnoreCase("yes") || value.equals("1");
    }
}

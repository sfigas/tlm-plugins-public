import java.time.Duration;

import com.f5bigiprest.automation.helper.TlsCertificateFetcher;
import com.f5bigiprest.automation.rest.BigIpRestClient;
import com.f5bigiprest.automation.rest.BigIpService;
import com.f5bigiprest.automation.rest.BigIpSoapClient;
import com.f5bigiprest.automation.rest.Session;

/**
 * Read-only smoke test against a real BIG-IP, run from the Sensor host (or any host with the same network
 * path). Changes nothing except writing a 6-byte upload probe file, exactly as Test Connection does.
 * The SOAP step exports {@code /Common/default.crt} and the certificates of the VIPs inside
 * {@code F5_VIP_FILTER} only.
 *
 * <pre>
 *   cp devtools/.env.example devtools/.env    # fill it in; it is gitignored
 *   set -a; . devtools/.env; set +a
 *   export F5_VIP_FILTER=192.0.2.10:8440-8450   # required: only these VIPs get a TLS handshake
 *   JAR=target/f5-bigip-rest-automation-plugin-1.2.1.jar
 *   javac -cp $JAR -d /tmp/labsmoke devtools/LabSmoke.java devtools/LabGuard.java
 *   java  -cp $JAR:/tmp/labsmoke LabSmoke
 * </pre>
 */
public class LabSmoke {

    public static void main(String[] args) throws Exception {
        final LabGuard guard = LabGuard.fromEnv(); // TLS handshakes only to VIPs inside F5_VIP_FILTER
        final String host = env("F5_HOST");
        final int port = Integer.parseInt(System.getenv().getOrDefault("F5_PORT", "443"));
        final String pin = System.getenv("F5_FINGERPRINT");
        final BigIpRestClient certs = BigIpRestClient.https(host, port, env("F5_USER"), env("F5_PASSWORD"),
                "tmos", pin, Duration.ofSeconds(60));
        final String profileUser = System.getenv("F5_PROFILE_USER");
        final BigIpRestClient profiles = profileUser == null || profileUser.isBlank() ? null
                : BigIpRestClient.https(host, port, profileUser, env("F5_PROFILE_PASSWORD"), "tmos", pin, Duration.ofSeconds(60));

        final BigIpSoapClient soap = BigIpSoapClient.https(host, port, env("F5_USER"), env("F5_PASSWORD"), pin,
                Duration.ofSeconds(60));

        try (Session session = new Session(certs, profiles, soap)) {
            final BigIpService f5 = session.getService();
            step("login + version (" + certs.describe() + ")", () -> certs.get("/mgmt/tm/sys/version"));
            step("upload probe (needs Administrator or the upload REST role)",
                    () -> certs.upload("tlm-connection-probe", "probe\n".getBytes()));
            step("read certificates", () -> certs.get("/mgmt/tm/sys/file/ssl-cert?$top=3"));
            step("SOAP certificate export (" + soap.describe() + ")", () -> {
                soap.probe();
                return null;
            });
            step("system info", () -> {
                final var s = f5.systemInfo();
                System.out.printf("    %s %s build %s, host %s%n", s.product(), s.version(), s.build(), s.hostname());
                return s;
            });
            step("inventory (" + session.getProfiles().describe() + "), TLS handshakes only to " + guard.describe(), () -> {
                final var inv = f5.inventory();
                final TlsCertificateFetcher tls = new TlsCertificateFetcher(5000);
                for (var vs : inv.virtualServers()) {
                    final boolean ssl = vs.profiles().stream().anyMatch(p -> inv.clientSsl().containsKey(p.fullPath()));
                    String served = "";
                    if (ssl && !guard.allows(vs)) {
                        served = "  (outside F5_VIP_FILTER: not contacted)";
                    } else if (ssl) {
                        final String pem = tls.fetch(vs.ip(), Integer.parseInt(vs.port()), null);
                        served = pem == null ? "  (no TLS answer from this host)" : "  served cert OK";
                    }
                    System.out.printf("    %-40s %-22s %s%s%n", vs.fullPath(), vs.destination(), ssl ? "client-ssl" : "-", served);
                }
                inv.skipped().forEach(s -> System.out.printf("    skipped %s (%s)%n", s.fullPath(), s.destination()));
                // Certificate PEMs from the BIG-IP itself, for the VIPs inside the filter only.
                final java.util.List<String> mine = new java.util.ArrayList<>();
                for (var vs : inv.virtualServers()) {
                    if (!guard.allows(vs)) {
                        continue;
                    }
                    for (var ref : vs.profiles()) {
                        final var p = inv.clientSsl().get(ref.fullPath());
                        if (p != null && p.certFullPath() != null) {
                            mine.add(p.certFullPath());
                        }
                    }
                }
                final var pems = f5.exportCertificates(mine);
                for (String c : mine) {
                    System.out.printf("    SOAP PEM of %s: %s%n", c, pems.containsKey(c)
                            ? "received, SHA-256 " + com.f5bigiprest.automation.helper.PemUtil.sha256(pems.get(c)) : "NOT received");
                }
                return inv;
            });
            step("HA peers", () -> {
                f5.peers().forEach(p -> System.out.printf("    %s %s%n", p.managementIp(), p.failoverState()));
                return null;
            });
        }
    }

    interface Step {
        Object run() throws Exception;
    }

    static void step(String name, Step s) {
        try {
            s.run();
            System.out.println("OK    " + name);
        } catch (Exception e) {
            System.out.println("FAIL  " + name + ": " + e.getMessage());
        }
    }

    static String env(String key) {
        final String v = System.getenv(key);
        if (v == null || v.isBlank()) {
            throw new IllegalStateException("Set " + key + " (see devtools/.env.example)");
        }
        return v;
    }
}

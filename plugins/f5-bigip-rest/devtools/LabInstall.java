import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequest;

import com.f5bigiprest.automation.helper.KeyParameters;
import com.f5bigiprest.automation.helper.PemUtil;
import com.f5bigiprest.automation.helper.TlsCertificateFetcher;
import com.f5bigiprest.automation.rest.BigIpRestClient;
import com.f5bigiprest.automation.rest.BigIpService;
import com.f5bigiprest.automation.rest.BigIpService.ProfilePlan;
import com.f5bigiprest.automation.rest.BigIpSoapClient;
import com.f5bigiprest.automation.rest.Session;

/**
 * Runs the plugin's real generate + install path against a LAB virtual server, without TLM: creates the key
 * and CSR on the BIG-IP the way generateCsr does and exports the CSR over SOAP, signs it with a throwaway CA
 * (lab only: the result is not publicly trusted), installs cert / chain, applies the profile change in one
 * transaction (removing the new cert objects again if it fails), saves, and checks the BIG-IP fingerprint,
 * the SOAP-exported certificate and the served certificate.
 *
 * DRY RUN by default: prints what it would change and stops. Add --execute to change the BIG-IP.
 *
 * <pre>
 *   set -a; . devtools/.env; set +a
 *   export F5_VIP_FILTER=192.0.2.10:8440-8450   # required: refuses any VS outside it
 *   JAR=target/f5-bigip-rest-automation-plugin-1.2.1.jar
 *   javac -cp $JAR -d /tmp/labinstall devtools/LabInstall.java devtools/LabGuard.java
 *   java -cp $JAR:/tmp/labinstall LabInstall /Common/vs_lab update            # dry run
 *   java -cp $JAR:/tmp/labinstall LabInstall /Common/vs_lab update --execute
 *   modes: update   = replace the cert inside the client-ssl profile bound to the VS
 *          create   = copy that profile, bind the copy, unbind the original
 *          unsecured= VS has no client-ssl profile: create one from /Common/clientssl and bind it
 * </pre>
 */
public class LabInstall {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.out.println("usage: LabInstall <vsFullPath> <update|create|unsecured> [--execute]");
            System.exit(2);
        }
        final String vsPath = args[0].startsWith("/") ? args[0] : "/" + args[0];
        final String mode = args[1];
        final boolean execute = List.of(args).contains("--execute");
        final String partition = BigIpService.splitFullPath(vsPath)[0];

        final String host = env("F5_HOST");
        final int port = Integer.parseInt(System.getenv().getOrDefault("F5_PORT", "443"));
        final String pin = System.getenv("F5_FINGERPRINT");
        final BigIpRestClient certs = BigIpRestClient.https(host, port, env("F5_USER"), env("F5_PASSWORD"), "tmos", pin,
                Duration.ofSeconds(60));
        final String pu = System.getenv("F5_PROFILE_USER");
        final BigIpRestClient profiles = pu == null || pu.isBlank() ? null
                : BigIpRestClient.https(host, port, pu, env("F5_PROFILE_PASSWORD"), "tmos", pin, Duration.ofSeconds(60));

        final LabGuard guard = LabGuard.fromEnv();

        final BigIpSoapClient soap = BigIpSoapClient.https(host, port, env("F5_USER"), env("F5_PASSWORD"), pin,
                Duration.ofSeconds(60));

        try (Session session = new Session(certs, profiles, soap)) {
            final BigIpService f5 = session.getService();
            final var vsJson = f5.virtual(vsPath);
            final var vs = BigIpService.parseVirtual(vsJson);
            System.out.println("Virtual server " + vs.fullPath() + " at " + vs.destination() + ", profiles " + vs.profiles());
            if (!guard.allows(vs)) {
                throw new IllegalStateException("REFUSED: " + vs.fullPath() + " (" + vs.destination()
                        + ") is outside F5_VIP_FILTER " + guard.describe());
            }
            System.out.println("Destination " + vs.destination() + " is inside F5_VIP_FILTER " + guard.describe());
            final var usage = LabGuard.usage(f5.inventory());

            // ---- current client-ssl profile and its certificate thumbprint
            String current = null;
            String thumbprint = null;
            for (var ref : vs.profiles()) {
                final var p = f5.clientSslProfile(ref.fullPath());
                if (p != null && !"serverside".equals(ref.context())) {
                    current = ref.fullPath();
                    thumbprint = f5.certFingerprint(BigIpService.parseClientSsl(p).certFullPath());
                    break;
                }
            }
            if (!"unsecured".equals(mode) && current == null) {
                throw new IllegalStateException("No client-ssl profile on " + vsPath + "; use mode 'unsecured'");
            }
            if ("unsecured".equals(mode) && current != null) {
                throw new IllegalStateException(vsPath + " already has client-ssl profile " + current);
            }
            System.out.println("Current client-ssl profile: " + current + " (cert SHA-256 " + thumbprint + ")");
            if (current != null) {
                System.out.println("  used by: " + usage.getOrDefault(current, List.of()).stream()
                        .map(v -> v.fullPath() + " (" + v.destination() + ")").toList());
            }
            if ("update".equals(mode)) {
                final String why = guard.whyNotExclusive(current, usage);
                if (why != null) {
                    throw new IllegalStateException("REFUSED update mode: " + why + ". Use 'create' instead.");
                }
            }
            // The plugin repoints server-ssl profiles IN PLACE: only ones used solely inside the filter.
            final List<String> serverSsl = new java.util.ArrayList<>();
            for (String s : thumbprint == null ? List.<String>of() : f5.findServerSslProfilesByThumbprint(vs, thumbprint)) {
                final String why = guard.whyNotExclusive(s, usage);
                if (why == null) {
                    serverSsl.add(s);
                } else {
                    System.out.println("  NOT repointing server-ssl " + why);
                }
            }
            System.out.println("server-ssl profiles that would be repointed in place: " + serverSsl);

            // ---- key + CSR on the BIG-IP (as generateCsr), signed later by a throwaway CA
            final String name = "labtest_" + System.currentTimeMillis();
            final var spec = KeyParameters.spec(partition, name, name + ".lab.example",
                    "CN=" + name + ".lab.example,O=TLM Lab,C=GR", List.of(name + ".lab.example"), "RSA", "2048", "normal");
            final boolean create = !"update".equals(mode);
            final ProfilePlan plan = new ProfilePlan(vsPath, vs.profiles(), name,
                    "/" + partition + "/" + name + ".crt", "/" + partition + "/" + name + ".key",
                    "/" + partition + "/ica_" + name + ".crt",
                    create ? null : current, create ? current : null,
                    create ? "/" + partition + "/" + name : null,
                    "create".equals(mode) ? f5.clientSslProfile(current) : null,
                    serverSsl);
            System.out.println("\nPlan: create key " + spec.keyFullPath() + " and CSR " + spec.csrFullPath()
                    + " on the BIG-IP, export the CSR over SOAP, sign it with a throwaway CA");
            System.out.println("      install " + plan.certFullPath() + " and " + plan.chainFullPath());
            System.out.println("      " + (create ? "create profile " + plan.newProfileFullPath()
                    + (current == null ? " (from /Common/clientssl)" : " (copy of " + current + ", which is unbound)")
                    : "update profile " + current + " in place"));
            System.out.println("      then: POST /mgmt/tm/sys/config save" + ("true".equalsIgnoreCase(System.getenv("F5_SYNC"))
                    ? ", config-sync" : " (no config-sync: F5_SYNC unset)"));
            if (!execute) {
                System.out.println("\nDRY RUN: nothing changed. Re-run with --execute.");
                return;
            }

            System.out.println("\nBackup before any write:");
            LabGuard.backup(session.getProfiles(), vsPath, vsJson);

            final String[] csrPem = new String[1];
            step("key + CSR on the BIG-IP, CSR exported over SOAP", () -> csrPem[0] = f5.generateKeyAndCsr(spec));
            final Issued issued = signWithThrowawayCa(csrPem[0]);
            final PemUtil.Chain chain = PemUtil.split(List.of(issued.leaf, issued.ica, issued.root));
            step("install cert", () -> f5.installCertificate(partition, name + ".crt", chain.endEntity()));
            step("install chain", () -> f5.installCertificate(partition, "ica_" + name + ".crt", chain.chain()));
            try {
                step("profile transaction", () -> f5.applyProfilePlan(plan));
            } catch (Exception e) {
                f5.deleteCertificateQuietly(plan.certFullPath());
                f5.deleteCertificateQuietly(plan.chainFullPath());
                throw e;
            }
            step("save config", f5::saveConfig);
            if ("true".equalsIgnoreCase(System.getenv("F5_SYNC"))) {
                step("config-sync", () -> System.out.println("    " + f5.syncIfHa()));
            }

            final String expected = PemUtil.sha256(chain.endEntity());
            System.out.println("\nBIG-IP fingerprint of " + plan.certFullPath() + ": " + f5.certFingerprint(plan.certFullPath()));
            System.out.println("Expected:                         " + expected);
            final String exported = f5.exportCertificates(List.of(plan.certFullPath())).get(plan.certFullPath());
            System.out.println("SOAP export of " + plan.certFullPath() + ": "
                    + (exported == null ? "NOT received" : PemUtil.sha256(exported).equals(expected) ? "matches ✔" : "differs ✘"));
            final String served = new TlsCertificateFetcher(5000).fetch(vs.ip(), Integer.parseInt(vs.port()), null);
            System.out.println("Served by " + vs.destination() + ": "
                    + (served == null ? "no TLS answer from this host"
                    : PemUtil.sha256(PemUtil.certificateBlocks(served).get(0)).equals(expected) ? "NEW CERT ✔" : "a different cert ✘"));
            System.out.println("\nRollback (update mode): point " + current + " back at its previous cert/key in the GUI, or"
                    + " delete the labtest objects after rebinding.");
        }
    }

    record Issued(String leaf, String ica, String root) {
    }

    static Issued signWithThrowawayCa(String csrPem) throws Exception {
        final KeyPair rootKey = rsa();
        final KeyPair icaKey = rsa();
        final X509Certificate root = sign(new X500Name("CN=LabInstall Throwaway Root"), rootKey, new X500Name("CN=LabInstall Throwaway Root"), rootKey, true);
        final X509Certificate ica = sign(new X500Name("CN=LabInstall Throwaway ICA"), icaKey, new X500Name("CN=LabInstall Throwaway Root"), rootKey, true);
        final PKCS10CertificationRequest csr;
        try (PEMParser p = new PEMParser(new java.io.StringReader(csrPem))) {
            csr = (PKCS10CertificationRequest) p.readObject();
        }
        final var pub = new JcaPKCS10CertificationRequest(csr).getPublicKey();
        final Date now = new Date();
        final var b = new JcaX509v3CertificateBuilder(new X500Name("CN=LabInstall Throwaway ICA"), BigInteger.valueOf(now.getTime()),
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 7L * 86_400_000L), csr.getSubject(), pub);
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false));
        final X509Certificate leaf = new JcaX509CertificateConverter().getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").build(icaKey.getPrivate())));
        return new Issued(PemUtil.toPem(leaf), PemUtil.toPem(ica), PemUtil.toPem(root));
    }

    static X509Certificate sign(X500Name subject, KeyPair subjectKey, X500Name issuer, KeyPair issuerKey, boolean ca) throws Exception {
        final Date now = new Date();
        final var b = new JcaX509v3CertificateBuilder(issuer, BigInteger.valueOf(now.getTime() + (ca ? 1 : 2)),
                new Date(now.getTime() - 60_000), new Date(now.getTime() + 30L * 86_400_000L), subject, subjectKey.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        return new JcaX509CertificateConverter().getCertificate(
                b.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKey.getPrivate())));
    }

    static KeyPair rsa() throws Exception {
        final KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(2048);
        return g.generateKeyPair();
    }

    interface Step {
        void run() throws Exception;
    }

    static void step(String name, Step s) throws Exception {
        try {
            s.run();
            System.out.println("OK    " + name);
        } catch (Exception e) {
            System.out.println("FAIL  " + name + ": " + e.getMessage());
            throw e;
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

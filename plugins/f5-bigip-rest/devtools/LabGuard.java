import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.f5bigiprest.automation.rest.BigIpRestClient;
import com.f5bigiprest.automation.rest.BigIpService;

/**
 * Safety rails for running the lab harnesses on a SHARED BIG-IP.
 *
 * <ul>
 *   <li>{@code F5_VIP_FILTER} limits TLS handshakes and writes to the tester's own VIPs, e.g.
 *       {@code 192.0.2.10:8440-8450} (comma-separated; a single port or a range per entry).</li>
 *   <li>{@link #usage} maps every profile to the virtual servers that use it, so a profile shared with a
 *       virtual server outside the filter, or a built-in default profile, is never changed in place.</li>
 *   <li>{@link #backup} saves the virtual server and every profile it uses as JSON before any write, under
 *       {@code devtools/lab-backup/} (gitignored: profile JSON can carry passphrases).</li>
 * </ul>
 */
final class LabGuard {

    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    /** Built-in profiles that must never be changed, whoever uses them. */
    private static final Set<String> BUILT_IN = Set.of("clientssl", "clientssl-insecure-compatible", "clientssl-secure",
            "clientssl-quic", "crypto-server-default-clientssl", "splitsession-default-clientssl",
            "wom-default-clientssl", "serverssl", "serverssl-insecure-compatible", "serverssl-secure",
            "apm-default-serverssl", "crypto-client-default-serverssl", "pcoip-default-serverssl",
            "splitsession-default-serverssl", "wom-default-serverssl");

    private record Range(String ip, int lo, int hi) {
    }

    private final List<Range> ranges = new ArrayList<>();
    private final String raw;

    private LabGuard(String raw) {
        this.raw = raw;
        for (String entry : raw.split(",")) {
            final String e = entry.trim();
            final int colon = e.lastIndexOf(':');
            if (colon < 0) {
                throw new IllegalArgumentException("F5_VIP_FILTER entry '" + e + "' must be ip:port or ip:lo-hi");
            }
            final String ports = e.substring(colon + 1);
            final int dash = ports.indexOf('-');
            final int lo = Integer.parseInt(dash < 0 ? ports : ports.substring(0, dash));
            final int hi = Integer.parseInt(dash < 0 ? ports : ports.substring(dash + 1));
            ranges.add(new Range(e.substring(0, colon), lo, hi));
        }
    }

    /** The filter from {@code F5_VIP_FILTER}; fails when it is not set. */
    static LabGuard fromEnv() {
        final String v = System.getenv("F5_VIP_FILTER");
        if (v == null || v.isBlank()) {
            throw new IllegalStateException("Set F5_VIP_FILTER (e.g. 192.0.2.10:8440-8450): the lab harnesses "
                    + "only touch VIPs inside it");
        }
        return new LabGuard(v);
    }

    String describe() {
        return raw;
    }

    /** True when ip:port is inside the filter. The ip must match exactly (a route-domain suffix does not). */
    boolean allows(String ip, String port) {
        if (ip == null || port == null) {
            return false;
        }
        final int p;
        try {
            p = Integer.parseInt(port);
        } catch (NumberFormatException e) {
            return false;
        }
        return ranges.stream().anyMatch(r -> r.ip().equals(ip) && p >= r.lo() && p <= r.hi());
    }

    boolean allows(BigIpService.VirtualServer vs) {
        return allows(vs.ip(), vs.port());
    }

    /** profile full path → "vsFullPath (destination)" of every virtual server that references it. */
    static Map<String, List<BigIpService.VirtualServer>> usage(BigIpService.Inventory inv) {
        final Map<String, List<BigIpService.VirtualServer>> users = new LinkedHashMap<>();
        final List<BigIpService.VirtualServer> all = new ArrayList<>(inv.virtualServers());
        all.addAll(inv.skipped());
        for (BigIpService.VirtualServer vs : all) {
            for (BigIpService.ProfileRef ref : vs.profiles()) {
                users.computeIfAbsent(ref.fullPath(), k -> new ArrayList<>()).add(vs);
            }
        }
        return users;
    }

    static boolean builtIn(String profileFullPath) {
        final String[] pn = BigIpService.splitFullPath(profileFullPath);
        return "Common".equals(pn[0]) && BUILT_IN.contains(pn[1]);
    }

    /**
     * Why a profile may NOT be changed in place, or null when it may: built-in, or used by any virtual
     * server outside the filter.
     */
    String whyNotExclusive(String profileFullPath, Map<String, List<BigIpService.VirtualServer>> usage) {
        if (builtIn(profileFullPath)) {
            return profileFullPath + " is a built-in default profile";
        }
        final List<String> outside = new ArrayList<>();
        for (BigIpService.VirtualServer vs : usage.getOrDefault(profileFullPath, List.of())) {
            if (!allows(vs)) {
                outside.add(vs.fullPath() + " (" + vs.destination() + ")");
            }
        }
        return outside.isEmpty() ? null : profileFullPath + " is also used by " + outside;
    }

    /**
     * Saves the virtual server JSON and the JSON of every profile it references (any profile type, followed
     * through {@code nameReference}) to {@code devtools/lab-backup/<timestamp>_<vs>/}.
     *
     * @return the backup directory
     */
    static Path backup(BigIpRestClient client, String vsFullPath, JsonNode vsJson) throws Exception {
        final String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        final Path dir = Path.of("devtools", "lab-backup", stamp + "_" + vsFullPath.replace('/', '~'));
        Files.createDirectories(dir);
        Files.writeString(dir.resolve("virtual.json"), JSON.writeValueAsString(vsJson));
        for (JsonNode pr : vsJson.path("profilesReference").path("items")) {
            final String link = pr.path("nameReference").path("link").asText("");
            final String fullPath = pr.path("fullPath").asText(pr.path("name").asText());
            if (link.isEmpty()) {
                System.out.println("    (no nameReference for profile " + fullPath + "; not saved)");
                continue;
            }
            String path = link.replaceFirst("^https?://[^/]+", "");
            final int q = path.indexOf('?');
            if (q >= 0) {
                path = path.substring(0, q);
            }
            final JsonNode profile = client.getOrNull(path);
            final String file = "profile_" + path.replace("/mgmt/tm/ltm/profile/", "").replace('/', '_') + ".json";
            Files.writeString(dir.resolve(file), profile == null ? "null" : JSON.writeValueAsString(profile));
            System.out.println("    saved " + fullPath + " -> " + dir.resolve(file));
        }
        System.out.println("    saved virtual server -> " + dir.resolve("virtual.json"));
        return dir;
    }
}

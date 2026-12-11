package com.f5bigiprest.automation.helper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.stream.Stream;

import lombok.extern.slf4j.Slf4j;

/**
 * Per-flow files on the Sensor. generateCsr, installCertificate and validateCertificate are separate
 * processes and the Sensor deletes each run directory afterwards, so anything that must survive between
 * them lives under {@code java.io.tmpdir/<plugin>/<flowId>/}:
 * <ul>
 *   <li>{@code request.key}: the private key, owner-only, deleted once the BIG-IP holds it</li>
 *   <li>{@code request.csr}: the CSR, for reference</li>
 *   <li>{@code installed.pem}: the chain that was installed, which validate compares against the BIG-IP</li>
 * </ul>
 * Flow directories older than {@link #RETENTION} are removed on every run.
 */
@Slf4j
public class FlowStore {

    public static final Duration RETENTION = Duration.ofDays(30);

    private final Path root;

    public FlowStore(Path root) {
        this.root = root;
    }

    public static FlowStore defaultStore(String pluginName) {
        return new FlowStore(Path.of(System.getProperty("java.io.tmpdir"), pluginName));
    }

    public Path dir(String flowId) throws IOException {
        final String safe = flowId == null || flowId.isBlank() ? "no-flow-id" : flowId.replaceAll("[^A-Za-z0-9._-]", "_");
        final Path dir = root.resolve(safe);
        Files.createDirectories(dir);
        restrict(root, true);
        restrict(dir, true);
        return dir;
    }

    public void writeKey(String flowId, String keyPem) throws IOException {
        final Path file = dir(flowId).resolve("request.key");
        Files.writeString(file, keyPem, StandardCharsets.US_ASCII);
        restrict(file, false);
    }

    public String readKey(String flowId) throws IOException {
        final Path file = dir(flowId).resolve("request.key");
        return Files.exists(file) ? Files.readString(file, StandardCharsets.US_ASCII) : null;
    }

    public void deleteKey(String flowId) throws IOException {
        Files.deleteIfExists(dir(flowId).resolve("request.key"));
    }

    public void write(String flowId, String name, String content) throws IOException {
        Files.writeString(dir(flowId).resolve(name), content, StandardCharsets.UTF_8);
    }

    public String read(String flowId, String name) throws IOException {
        final Path file = dir(flowId).resolve(name);
        return Files.exists(file) ? Files.readString(file, StandardCharsets.UTF_8) : null;
    }

    /** Deletes flow directories not touched for {@link #RETENTION}. Never fails the run. */
    public void purgeExpired() {
        if (!Files.isDirectory(root)) {
            return;
        }
        final Instant cutoff = Instant.now().minus(RETENTION);
        try (Stream<Path> flows = Files.list(root)) {
            flows.filter(Files::isDirectory).forEach(flow -> {
                try {
                    final FileTime modified = Files.getLastModifiedTime(flow);
                    if (modified.toInstant().isBefore(cutoff)) {
                        try (Stream<Path> walk = Files.walk(flow)) {
                            walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
                        }
                        log.info("Removed expired flow directory {}", flow.getFileName());
                    }
                } catch (IOException e) {
                    log.debug("Could not inspect {}: {}", flow, e.getMessage());
                }
            });
        } catch (IOException e) {
            log.debug("Could not list {}: {}", root, e.getMessage());
        }
    }

    private static void restrict(Path path, boolean directory) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(directory ? "rwx------" : "rw-------"));
        } catch (UnsupportedOperationException | IOException e) {
            // Windows Sensor: no POSIX permissions; fall back to java.io.File owner-only flags.
            final var f = path.toFile();
            f.setReadable(false, false);
            f.setReadable(true, true);
            f.setWritable(false, false);
            f.setWritable(true, true);
        }
    }
}

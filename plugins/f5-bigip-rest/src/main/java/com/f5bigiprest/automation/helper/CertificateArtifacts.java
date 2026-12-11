package com.f5bigiprest.automation.helper;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import lombok.experimental.UtilityClass;

/**
 * Gets the issued certificate PEMs out of an install request, which carries either an inline chain or a
 * link to a ZIP. The ZIP holds the end-entity certificate as {@code *.cer} and the issuing CA as
 * {@code *ica.cer}; {@code .p7b} entries are ignored (same convention as the SSH plugin).
 */
@UtilityClass
public class CertificateArtifacts {

    /** @return PEM blocks, end-entity first. */
    public static List<String> fromInlineChain(String chainPem) {
        return PemUtil.certificateBlocks(chainPem);
    }

    /**
     * Downloads the TLM artifact. Unlike the SSH plugin this uses the JDK's normal certificate checks:
     * the link points at DigiCert, which has a publicly trusted certificate.
     */
    public static Path download(String link, Path directory) throws IOException {
        final Path target = directory.resolve("certificate.zip");
        final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(30)).build();
        final HttpRequest request = HttpRequest.newBuilder(URI.create(link)).timeout(Duration.ofMinutes(2)).GET().build();
        try {
            final HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            if (response.statusCode() / 100 != 2) {
                throw new IOException("Downloading the issued certificate failed: HTTP " + response.statusCode());
            }
            try (InputStream body = response.body()) {
                Files.copy(body, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while downloading the issued certificate", e);
        }
        return target;
    }

    /** @return PEM blocks from the ZIP, end-entity first, then the CA certificate(s). */
    public static List<String> fromZip(Path zip) throws IOException {
        final List<String> endEntity = new ArrayList<>();
        final List<String> cas = new ArrayList<>();
        try (ZipInputStream zis = new ZipInputStream(Files.newInputStream(zip))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                final String name = entry.getName().toLowerCase();
                if (entry.isDirectory() || name.endsWith(".p7b")) {
                    continue;
                }
                final String text = readEntry(zis);
                final List<String> blocks = PemUtil.certificateBlocks(text);
                if (name.endsWith("ica.cer") || name.contains("intermediate") || name.contains("root")) {
                    cas.addAll(blocks);
                } else if (name.endsWith(".cer") || name.endsWith(".crt") || name.endsWith(".pem")) {
                    // A combined file may hold the whole chain: leaf first.
                    if (!blocks.isEmpty() && endEntity.isEmpty()) {
                        endEntity.add(blocks.get(0));
                        cas.addAll(blocks.subList(1, blocks.size()));
                    } else {
                        cas.addAll(blocks);
                    }
                }
            }
        }
        final List<String> all = new ArrayList<>(endEntity);
        all.addAll(cas);
        return all;
    }

    private static String readEntry(ZipInputStream zis) throws IOException {
        // Read only this entry; closing a wrapping Reader would close the ZipInputStream.
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        final byte[] buf = new byte[8192];
        int n;
        while ((n = zis.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}

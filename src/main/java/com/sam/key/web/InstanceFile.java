package com.sam.key.web;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static java.nio.charset.StandardCharsets.US_ASCII;

/**
 * {@code <vault directory>/.instance}: how a second start of the web app finds the one that is
 * already running for the same vault directory (docs/API.md, "One instance per vault
 * directory"), so that closing the browser tab never locks the user out.
 * <p>
 * The file holds the port and the session token of the running server:
 * <pre>
 *   port=53124
 *   token=&lt;43 base64url characters&gt;
 * </pre>
 * Only the user can read it (600, or an owner-only ACL on Windows); it is written atomically
 * and deleted when the server stops. The token gives the same access as the address the
 * browser was opened with, and is never written to any log. A file whose server does not
 * answer with that token (the app crashed) is stale: it is ignored and replaced.
 */
public final class InstanceFile implements AutoCloseable {

    public static final String NAME = ".instance";

    private static final int MAX_SIZE = 256;
    private static final Duration TIMEOUT = Duration.ofSeconds(3);

    private final Path file;
    private final byte[] content;

    private InstanceFile(Path file, byte[] content) {
        this.file = file;
        this.content = content;
    }

    /**
     * Writes the file for a running server, replacing a stale one.
     *
     * @return the file, which {@link #close()} deletes again
     */
    public static InstanceFile publish(Path directory, WebServer server) throws IOException {
        return publish(directory, server.port(), server.sessionToken());
    }

    static InstanceFile publish(Path directory, int port, String token) throws IOException {
        byte[] content = ("port=" + port + "\ntoken=" + token + "\n").getBytes(US_ASCII);
        Path file = directory.resolve(NAME);
        Path temporary = directory.resolve(NAME + "-" + UUID.randomUUID() + ".tmp");
        try {
            createPrivateFile(temporary);
            Files.write(temporary, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
            Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(temporary);
        }
        return new InstanceFile(file, content);
    }

    /**
     * A web app that is running for a vault directory.
     *
     * @param url       its address with the session token, to open in the browser
     * @param vaultName the vault it has open
     */
    public record Running(String url, String vaultName) {
    }

    /**
     * The web app running for this vault directory, if its file exists and its server answers
     * {@code GET /api/state} with that token.
     */
    public static Optional<Running> running(Path directory) {
        Optional<Address> address = read(directory.resolve(NAME));
        if (address.isEmpty()) {
            return Optional.empty();
        }
        return currentVault(address.get())
                .map(vaultName -> new Running(address.get().origin() + "/#token=" + address.get().token(), vaultName));
    }

    /** Deletes the file, unless another instance has replaced it meanwhile. Idempotent. */
    @Override
    public synchronized void close() {
        try {
            if (Files.isRegularFile(file) && Files.size(file) == content.length
                    && Arrays.equals(Files.readAllBytes(file), content)) {
                Files.delete(file);
            }
        } catch (IOException ignored) {
            // a leftover file is stale and gets replaced by the next start
        }
    }

    /** Port and token of a running instance. */
    record Address(int port, String token) {
        String origin() {
            return "http://127.0.0.1:" + port;
        }
    }

    /** The content of the file, empty if there is none or it is malformed. */
    static Optional<Address> read(Path file) {
        try {
            if (!Files.isRegularFile(file) || Files.size(file) > MAX_SIZE) {
                return Optional.empty();
            }
            byte[] bytes = Files.readAllBytes(file);
            String text = new String(bytes, US_ASCII);
            Arrays.fill(bytes, (byte) 0);
            List<String> lines = text.lines().toList();
            if (lines.size() != 2 || !lines.get(0).matches("port=\\d{1,5}")
                    || !lines.get(1).matches("token=[A-Za-z0-9_-]{43}")) {
                return Optional.empty();
            }
            int port = Integer.parseInt(lines.get(0).substring("port=".length()));
            if (port < 1 || port > 65535) {
                return Optional.empty();
            }
            return Optional.of(new Address(port, lines.get(1).substring("token=".length())));
        } catch (IOException e) {
            return Optional.empty();
        }
    }

    /** The current vault of the server on the port, if it is one of ours and accepts the token. */
    private static Optional<String> currentVault(Address address) {
        HttpClient client = HttpClient.newBuilder()
                .proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(TIMEOUT)
                .build();
        try (client) {
            HttpRequest request = HttpRequest.newBuilder(URI.create(address.origin() + "/api/state"))
                    .header("Authorization", "Bearer " + address.token())
                    .timeout(TIMEOUT)
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                return Optional.empty(); // another program, or a server with another token
            }
            JsonNode name = Http.JSON.readTree(response.body()).path("vault").path("name");
            return name.isTextual() ? Optional.of(name.asText()) : Optional.empty();
        } catch (IOException e) {
            return Optional.empty(); // nobody listens there any more: a stale file
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    /** Creates an empty file only the owner can read and write. */
    private static void createPrivateFile(Path file) throws IOException {
        try {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            return;
        } catch (UnsupportedOperationException e) {
            Files.createFile(file); // Windows: no POSIX permissions
        }
        AclFileAttributeView acl = Files.getFileAttributeView(file, AclFileAttributeView.class);
        if (acl != null) {
            // only the owner, instead of the entries inherited from the folder
            acl.setAcl(List.of(AclEntry.newBuilder()
                    .setType(AclEntryType.ALLOW)
                    .setPrincipal(acl.getOwner())
                    .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                    .build()));
        }
    }
}

package app.hatchlock.web;

import com.fasterxml.jackson.databind.JsonNode;
import app.hatchlock.crypto.Randomness;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultLock;
import app.hatchlock.vault.VaultStorageException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.security.MessageDigest;
import java.security.SecureRandom;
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
 * Only the user can read it (600, or an owner-only ACL on Windows); it is written atomically.
 * The token gives the same access as the address the browser was opened with, and is never
 * written to any log.
 * <p>
 * <b>Liveness.</b> The running server holds the {@link VaultLock} of {@code .instance}
 * (lock file {@code .instance.lock}) for its whole life; the operating system releases it
 * when the process ends, also after a crash. A file whose lock is free is stale, whatever
 * listens on its port: after a crash another local user could bind the old port. And even
 * with the lock held, the token is never sent to the port at all: the server there proves that
 * it knows it by answering a challenge with a random nonce with
 * {@code HMAC-SHA-256(token, nonce)} ({@code POST /api/instance}), which also names its open
 * vault.
 */
public final class InstanceFile implements AutoCloseable {

    public static final String NAME = ".instance";

    private static final int MAX_SIZE = 256;
    private static final Duration TIMEOUT = Duration.ofSeconds(3);
    private static final SecureRandom NONCES = Randomness.drbg(); // a NIST SP 800-90A DRBG, like every other random value

    private final Path file;
    private final byte[] content;
    private final VaultLock lock;
    private boolean closed;

    private InstanceFile(Path file, byte[] content, VaultLock lock) {
        this.file = file;
        this.content = content;
        this.lock = lock;
    }

    /** Another instance holds the folder's instance lock (two starts raced, the other one won). */
    public static final class AlreadyRunningException extends IOException {
        AlreadyRunningException(Throwable cause) {
            super("another instance runs for this folder", cause);
        }
    }

    /**
     * Writes the file for a running server, replacing a stale one.
     *
     * @return the file, which {@link #close()} deletes again
     * @throws AlreadyRunningException if another instance holds the folder
     * @throws IOException if it cannot be written
     */
    public static InstanceFile publish(Path directory, WebServer server) throws IOException {
        return publish(directory, server.port(), server.sessionToken());
    }

    static InstanceFile publish(Path directory, int port, String token) throws IOException {
        VaultLock lock;
        try {
            lock = VaultLock.acquire(directory.resolve(NAME));
        } catch (VaultInUseException e) {
            throw new AlreadyRunningException(e);
        } catch (VaultStorageException e) {
            throw new IOException(e.getMessage(), e);
        }
        byte[] content = ("port=" + port + "\ntoken=" + token + "\n").getBytes(US_ASCII);
        Path file = directory.resolve(NAME);
        Path temporary = directory.resolve(NAME + "-" + UUID.randomUUID() + ".tmp");
        try {
            createPrivateFile(temporary);
            Files.write(temporary, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
            Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException | RuntimeException e) {
            lock.close();
            throw e;
        } finally {
            Files.deleteIfExists(temporary);
        }
        return new InstanceFile(file, content, lock);
    }

    /**
     * A web app that is running for a vault directory.
     *
     * @param url       its address with the session token, to open in the browser
     * @param vaultName the vault it has open (a valid vault name), or null if it did not say
     */
    public record Running(String url, String vaultName) {
    }

    /**
     * The web app running for this vault directory: its file exists and is trustworthy, its
     * lock is held, and the server on its port proves that it knows the token.
     */
    public static Optional<Running> running(Path directory) {
        Path file = directory.resolve(NAME);
        if (!VaultLock.isHeld(file)) {
            return Optional.empty(); // no instance (or it crashed): whatever is on that port is not ours
        }
        Optional<Address> address = read(file);
        if (address.isEmpty()) {
            return Optional.empty();
        }
        return challenge(address.get()).map(vaultName ->
                new Running(address.get().origin() + "/#token=" + address.get().token(), vaultName.orElse(null)));
    }

    /**
     * Deletes the file and releases the lock. The file is compared and deleted while the
     * lock is still held, and only a lock holder writes the file, so no other instance can
     * have replaced it in between. Idempotent.
     */
    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) && Files.size(file) == content.length
                    && Arrays.equals(Files.readAllBytes(file), content)) {
                Files.delete(file);
            }
        } catch (IOException ignored) {
            // a leftover file is stale (its lock is free) and gets replaced by the next start
        } finally {
            lock.close();
        }
    }

    /** Port and token of a running instance. */
    record Address(int port, String token) {
        String origin() {
            return "http://127.0.0.1:" + port;
        }
    }

    /**
     * The content of the file, empty if there is none, it is malformed or not trustworthy: a
     * symbolic link, or (POSIX) not owned by this user or readable by others.
     */
    static Optional<Address> read(Path file) {
        try {
            if (!isTrustworthy(file)) {
                return Optional.empty();
            }
            // The token is kept as a String (it is one in the server as well); the bytes need no wiping.
            String text = new String(Files.readAllBytes(file), US_ASCII);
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

    private static boolean isTrustworthy(Path file) throws IOException {
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        BasicFileAttributes basic = Files.readAttributes(file, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile() || basic.size() > MAX_SIZE) {
            return false; // also a symbolic link
        }
        if (!FileSystems.getDefault().supportedFileAttributeViews().contains("posix")) {
            return true; // Windows: written with an owner-only ACL in the user's profile
        }
        PosixFileAttributes posix = Files.readAttributes(file, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        return posix.owner().equals(currentUser(file))
                && PosixFilePermissions.toString(posix.permissions()).equals("rw-------");
    }

    private static UserPrincipal currentUser(Path file) throws IOException {
        return file.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByName(System.getProperty("user.name"));
    }

    /**
     * Sends the challenge: the server on the port must answer with HMAC-SHA-256(token, nonce).
     * The token itself is never sent.
     *
     * @return empty if the server did not prove the token; otherwise the vault it names, empty
     *         if that is not a valid vault name (it is printed)
     */
    private static Optional<Optional<String>> challenge(Address address) {
        String nonce = SessionToken.randomValue(NONCES);
        try (HttpClient client = client()) {
            HttpRequest request = HttpRequest.newBuilder(URI.create(address.origin() + RequestGuard.INSTANCE_PATH))
                    .header(WebServer.NONCE_HEADER, nonce)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .timeout(TIMEOUT)
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                return Optional.empty();
            }
            JsonNode answer = Http.JSON.readTree(response.body());
            byte[] expected = SessionToken.proof(address.token(), nonce).getBytes(US_ASCII);
            JsonNode proof = answer.path("proof");
            if (!proof.isTextual() || !MessageDigest.isEqual(proof.asText().getBytes(US_ASCII), expected)) {
                return Optional.empty(); // not one of ours
            }
            return Optional.of(validVaultName(answer.path("vault")));
        } catch (IOException | IllegalArgumentException e) {
            return Optional.empty(); // nobody listens there any more, or not one of ours
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        }
    }

    private static Optional<String> validVaultName(JsonNode name) {
        if (!name.isTextual()) {
            return Optional.empty();
        }
        try {
            return Optional.of(VaultDirectory.requireValidName(name.asText())); // safe to print
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static HttpClient client() {
        return HttpClient.newBuilder()
                .proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(TIMEOUT)
                .build();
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

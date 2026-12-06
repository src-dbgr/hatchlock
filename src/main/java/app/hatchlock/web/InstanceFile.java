package app.hatchlock.web;

import com.fasterxml.jackson.databind.JsonNode;
import app.hatchlock.crypto.Randomness;
import app.hatchlock.vault.VaultDirectory;
import app.hatchlock.vault.VaultInUseException;
import app.hatchlock.vault.VaultLock;
import app.hatchlock.vault.VaultStorageException;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static java.nio.charset.StandardCharsets.UTF_8;

/**
 * How a second start of the web app finds the one that is already running for the same vault
 * folder (docs/API.md, "One instance per vault directory"), so that closing the browser tab
 * never locks the user out.
 * <p>
 * <b>Where.</b> The running server writes its port and session token into the per-user, local
 * {@link InstanceDirectory}, never into the vault folder, which may be synced to other devices
 * and other people:
 * <pre>
 *   &lt;instance folder&gt;/&lt;id&gt;.instance    proto=1
 *                                     port=53124
 *                                     token=&lt;43 base64url characters&gt;
 *                                     folder=&lt;base64url of the vault folder's real path&gt;
 *   &lt;instance folder&gt;/&lt;id&gt;.lock        held by the running server
 *   &lt;vault folder&gt;/.instance-p1.lock    held by the running server (empty)
 *   &lt;vault folder&gt;/.instance.lock       held by the running server as well (empty)
 * </pre>
 * {@code <id>} is the lower-case hex SHA-256 of the UTF-8 bytes of the vault folder's real
 * path ({@link Path#toRealPath}). Only the user can read the file (600, or an owner-only ACL on
 * Windows); it is written atomically. The token gives the same access as the address the
 * browser was opened with, and is never written to any log.
 * <p>
 * <b>Liveness.</b> The running server holds the {@link VaultLock} of {@code .instance} in the
 * vault folder (lock file {@code .instance.lock}, as up to version 1.3, so one instance per
 * folder holds across versions and older starters find the folder in use) and the lock of its
 * local file ({@code <id>.lock}) for its whole life; the operating system releases both when the
 * process ends, also after a crash. A local file whose lock is free is stale and ignored, even
 * if the folder's lock is held (by a version up to 1.3 started afterwards, for example). Lock
 * files are never deleted (see {@link VaultLock}); they are empty.
 * <p>
 * <b>Which file counts.</b> A starter reads the local file if it is live. Only if there is none
 * does it read the file of versions up to 1.3, {@code <vault folder>/.instance}, and only in its
 * old two-line form; it never writes that file. It never reads that file while
 * {@code .instance-p1.lock} is held: then an instance of this version holds the folder, even if
 * its local file is not live (yet, or any more) or has another name (a spelling of the folder
 * that {@code toRealPath} does not unify). Since a sync peer can delete that lock file, the
 * starter also scans the local folder for live instances and compares their {@code folder=}
 * line with this folder ({@link #scan}); the local folder is the user's own. The vault folder
 * may be synced, so a file there may have been planted; it is used only for versions up to 1.3.
 * An instance takes {@code .instance-p1.lock} first and releases it last, and holds its local
 * lock whenever it holds the folder's lock. Either file is trusted
 * only if it is a regular file owned by the user that nobody else can write
 * ({@link PrivateFiles#read}).
 * <p>
 * <b>Protocol.</b> {@code proto} names the challenge and hand-off protocol. This version writes
 * {@code 1}: the server listens on {@code 127.0.0.1} only and proves that it knows the token by
 * answering a challenge with a random nonce with {@code HMAC-SHA-256(token, nonce)}
 * ({@code POST /api/instance}), which also names its open vault. As a starter it also knows
 * {@code 2}, which instances write once the app moves to {@code http://localhost}
 * (docs/concepts/unlock-and-recovery.md, section 6.6): the file adds
 * {@code hosts=127.0.0.1,::1} (or {@code hosts=127.0.0.1} on a Linux system without an IPv6
 * loopback), the instance answers challenge v2 ({@link SessionToken#proofV2}, bound to the
 * address it answers on) on every address listed, and both answers must name the same vault;
 * then {@code localhost} must resolve to loopback addresses only, and the browser opens
 * {@code http://localhost:<port>}. Any failed check opens nothing ({@link Status#ALARM},
 * {@link Status#LOCALHOST_UNEXPECTED}, {@link Status#RESTART}). The token itself is never sent
 * to the port, on any path. Lines {@code key=value} that this version does not know are
 * ignored; a {@code proto} it does not know means that a newer version runs. Whether an
 * instance is newer is decided only from this file, never from what answers on the port.
 */
public final class InstanceFile implements AutoCloseable {

    /** Lock name in the vault folder ({@code .instance.lock}), and the file of versions up to 1.3. */
    public static final String NAME = ".instance";
    /**
     * Lock name in the vault folder ({@code .instance-p1.lock}) held by instances from this
     * version on: while it is held, the file of versions up to 1.3 is never read.
     */
    static final String NEW_INSTANCE = ".instance-p1";
    /** The protocol this version writes (and understands). */
    static final String PROTO = "1";
    /** The protocol of instances on {@code http://localhost}, which this version understands as a starter. */
    static final String PROTO_LOCALHOST = "2";
    /** The {@code hosts=} values of {@link #PROTO_LOCALHOST}: both loopback addresses, or IPv4 only (Linux). */
    static final String HOSTS_DUAL = "127.0.0.1,::1";
    static final String HOSTS_IPV4 = "127.0.0.1";
    static final String SUFFIX = ".instance";

    private static final Duration TIMEOUT = Duration.ofSeconds(3);
    private static final SecureRandom NONCES = Randomness.drbg(); // a NIST SP 800-90A DRBG, like every other random value
    private static final Pattern LINE = Pattern.compile("([a-z][a-z0-9_]*)=([\\x21-\\x7e]*)");
    private static final Pattern PORT = Pattern.compile("\\d{1,5}");
    private static final Pattern PROTO_VALUE = Pattern.compile("\\d{1,9}");
    /** A version an instance names in its challenge answer (shown only after its proof verified). */
    private static final Pattern VERSION = Pattern.compile("\\d+\\.\\d+\\.\\d+[0-9A-Za-z.+-]{0,40}");

    /** Attempts of a lock that a starter may be probing at that moment ({@link VaultLock#isHeld} takes it briefly). */
    private static final int LOCK_ATTEMPTS = 5;
    private static final long LOCK_RETRY_MILLIS = 20;

    /** null if the local file could not be written (see {@link #failure()}) */
    private final Path file;
    private final byte[] content;
    /** null if the local file could not be written */
    private final VaultLock localLock;
    private final VaultLock folderLock;
    private final VaultLock newInstanceLock;
    private final IOException failure;
    private boolean closed;

    private InstanceFile(Path file, byte[] content, VaultLock localLock, VaultLock folderLock, VaultLock newInstanceLock,
                         IOException failure) {
        this.file = file;
        this.content = content;
        this.localLock = localLock;
        this.folderLock = folderLock;
        this.newInstanceLock = newInstanceLock;
        this.failure = failure;
    }

    /**
     * Why the local file could not be written, if it could not: the instance still holds the
     * folder (no second instance starts for it), but a second start cannot hand off to it.
     */
    public Optional<IOException> failure() {
        return Optional.ofNullable(failure);
    }

    /** Another instance holds the folder's instance lock (two starts raced, the other one won). */
    public static final class AlreadyRunningException extends IOException {
        AlreadyRunningException(Throwable cause) {
            super("another instance runs for this folder", cause);
        }
    }

    /**
     * The local instance folder is a link or someone else's: web mode must not start (DESIGN.md,
     * section 9.4). The message names the folder.
     */
    public static final class NotPrivateException extends IOException {
        NotPrivateException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Writes the file for a running server, replacing a stale one.
     *
     * @return the file, which {@link #close()} deletes again; if only the local file could not be
     *         written, an instance that holds the folder's locks without it ({@link #failure()})
     * @throws AlreadyRunningException if another instance holds the folder
     * @throws NotPrivateException if the local instance folder is not private
     * @throws IOException if the folder's locks cannot be taken
     */
    public static InstanceFile publish(Path folder, WebServer server) throws IOException {
        return publish(InstanceDirectory::forCurrentUser, folder, server.port(), server.sessionToken());
    }

    static InstanceFile publish(InstanceDirectory local, Path folder, int port, String token) throws IOException {
        return publish(() -> local, folder, port, token);
    }

    /** The local folder, looked up only once the folder's locks are held. */
    @FunctionalInterface
    interface LocalFolder {
        InstanceDirectory get() throws IOException;
    }

    static InstanceFile publish(LocalFolder localFolder, Path folder, int port, String token) throws IOException {
        // Order: .instance-p1.lock, <id>.lock, .instance.lock, then the file. close() deletes the
        // file and releases .instance.lock, <id>.lock, .instance-p1.lock. So whenever this
        // instance holds the folder's lock, it holds its local lock as well, and a starter that
        // scans the local folder sees it (see find).
        VaultLock newInstanceLock = acquire(folder.resolve(NEW_INSTANCE));
        VaultLock localLock = null;
        VaultLock folderLock = null;
        IOException localFailure = null;
        try {
            InstanceDirectory local = null;
            Path directory = null;
            String id = id(folder);
            try {
                local = localFolder.get();
                try {
                    directory = local.create();
                } catch (InstanceDirectory.NotPrivateException e) {
                    throw new NotPrivateException(e.getMessage(), e);
                }
                localLock = acquire(directory.resolve(id));
            } catch (NotPrivateException e) {
                throw e;
            } catch (AlreadyRunningException e) {
                throw e; // another instance for this folder (under another spelling of its path)
            } catch (IOException e) {
                localFailure = e; // runs without the local file, but holds the folder
            }
            folderLock = acquire(folder.resolve(NAME));
            deleteStaleFileOfOldVersions(folder.resolve(NAME));
            if (localLock == null) {
                return new InstanceFile(null, null, null, folderLock, newInstanceLock, localFailure);
            }
            deleteLeftoverTemporaryFiles(directory, id);
            byte[] content = ("proto=" + PROTO + "\nport=" + port + "\ntoken=" + token + "\nfolder="
                    + encodeFolder(folder) + "\n").getBytes(US_ASCII);
            Path file = directory.resolve(id + SUFFIX);
            Path temporary = directory.resolve(id + "-" + UUID.randomUUID() + ".tmp");
            try {
                local.files().createPrivateFile(temporary);
                Files.write(temporary, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                // The local lock stays held without a file: a starter's scan cannot tell which
                // folder it serves and never falls back to a vault folder's file of versions up to
                // 1.3 while it runs (a sync peer may have deleted .instance-p1.lock). A second start
                // for this folder gets no answer and reports the folder in use; a start for another
                // folder with a 1.3 instance in it waits until this one stops.
                return new InstanceFile(null, null, localLock, folderLock, newInstanceLock, e);
            } finally {
                Files.deleteIfExists(temporary);
            }
            return new InstanceFile(file, content, localLock, folderLock, newInstanceLock, null);
        } catch (IOException | RuntimeException e) {
            if (folderLock != null) {
                folderLock.close();
            }
            if (localLock != null) {
                localLock.close();
            }
            newInstanceLock.close();
            throw e;
        }
    }

    /** The vault folder's real path in the {@code folder=} line: base64url of its UTF-8 bytes. */
    static String encodeFolder(Path folder) throws IOException {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(folder.toRealPath().toString().getBytes(UTF_8));
    }

    /**
     * Takes a lock, retrying briefly: a starter's {@link VaultLock#isHeld} takes a free lock for
     * a moment, which must not make a starting instance believe that another one runs.
     */
    private static VaultLock acquire(Path lockName) throws IOException {
        for (int attempt = 1; ; attempt++) {
            try {
                return VaultLock.acquire(lockName);
            } catch (VaultInUseException e) {
                if (attempt >= LOCK_ATTEMPTS) {
                    throw new AlreadyRunningException(e);
                }
            } catch (VaultStorageException e) {
                throw new IOException(e.getMessage(), e);
            }
            try {
                Thread.sleep(LOCK_RETRY_MILLIS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            }
        }
    }

    /**
     * A {@code .instance} in the vault folder while this instance holds the folder's lock was
     * left by a version up to 1.3 that has stopped; its token is dead. It is deleted, so that a
     * synced folder stops carrying it; the sync client then deletes it on the other devices too,
     * where no instance can be using it either (the token belongs to a process of this device).
     */
    private static void deleteStaleFileOfOldVersions(Path oldFile) {
        try {
            if (Files.isRegularFile(oldFile, LinkOption.NOFOLLOW_LINKS)) {
                Files.delete(oldFile);
            }
        } catch (IOException ignored) {
            // harmless: stale, and never read while its lock is free
        }
    }

    /** Temporary files of this folder's id left by a crash while writing (they hold a token). */
    private static void deleteLeftoverTemporaryFiles(Path directory, String id) {
        try (DirectoryStream<Path> leftovers = Files.newDirectoryStream(directory, id + "-*.tmp")) {
            for (Path leftover : leftovers) {
                Files.deleteIfExists(leftover);
            }
        } catch (IOException ignored) {
            // they stay private to the user
        }
    }

    /** The name of a vault folder's files in the instance folder: hex SHA-256 of its real path. */
    static String id(Path folder) throws IOException {
        byte[] path = folder.toRealPath().toString().getBytes(UTF_8);
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(path));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A web app that is running for a vault folder.
     *
     * @param url       its address with the session token, to open in the browser
     * @param vaultName the vault it has open (a valid vault name), or null if it did not say
     * @param older     it is a version up to 1.3 (found through the file in the vault folder)
     * @param version   the version it named in its challenge answer after its proof verified
     *                  (information only), or null
     */
    public record Running(String url, String vaultName, boolean older, String version) {
    }

    /** What a second start found. */
    public enum Status {
        /** No instance runs for the folder (its lock is free). */
        NONE,
        /** An instance runs and proved that it is the one of the file: hand off to it. */
        RUNNING,
        /** The live local file names a protocol this version does not know. */
        NEWER,
        /** The file (or the instance folder) is not private: nothing in it is used. */
        UNTRUSTED,
        /** Who the current user is could not be determined, so no file can be checked. */
        UNVERIFIABLE,
        /** The folder is in use, but no instance answered as its file says (or there is no file yet). */
        NO_ANSWER,
        /**
         * A {@code proto=2} instance failed a check: a wrong or missing proof on one of its
         * addresses, a timeout, or answers naming different vaults. Another program may listen
         * on its address, or it is overloaded; nothing is opened.
         */
        ALARM,
        /** {@code localhost} resolves to something other than {@code 127.0.0.1} and {@code ::1}: nothing is opened. */
        LOCALHOST_UNEXPECTED,
        /**
         * A {@code proto=2} instance listens on {@code 127.0.0.1} only, but this system has (or may
         * get) an IPv6 loopback: someone else could take {@code [::1]} on its port. Nothing is opened.
         */
        RESTART
    }

    /** The result of {@link #find}; {@code running} is set for {@link Status#RUNNING} only. */
    public record Lookup(Status status, Running running) {
        static Lookup of(Status status) {
            return new Lookup(status, null);
        }
    }

    /**
     * What a starter asks the system for a {@code proto=2} hand-off (docs/concepts/
     * unlock-and-recovery.md, sections 6.2 and 6.3); tests replace it.
     */
    interface Network {
        /** Every address of a name, from the system resolver ({@link InetAddress#getAllByName}). */
        InetAddress[] resolve(String name) throws UnknownHostException;

        /**
         * Linux only: this system has no IPv6 loopback and cannot get one without a reboot
         * ({@code [::1]:0} cannot be bound and {@code /proc/net/if_inet6} is absent). False on
         * every other system, where {@code ::1} is always present.
         */
        boolean ipv6LoopbackAbsentForGood();

        Network SYSTEM = new Network() {
            @Override
            public InetAddress[] resolve(String name) throws UnknownHostException {
                return InetAddress.getAllByName(name);
            }

            @Override
            public boolean ipv6LoopbackAbsentForGood() {
                if (!System.getProperty("os.name", "").toLowerCase(java.util.Locale.ROOT).startsWith("linux")
                        || Files.exists(Path.of("/proc/net/if_inet6"))) {
                    return false;
                }
                try (ServerSocket socket = new ServerSocket()) {
                    socket.bind(new InetSocketAddress(InetAddress.getByAddress(IPV6_LOOPBACK), 0));
                    return false;
                } catch (IOException e) {
                    return true;
                }
            }
        };
    }

    /** The web app running for this vault folder, if any (see the class comment). */
    public static Lookup find(Path folder) {
        if (!VaultLock.isHeld(folder.resolve(NAME))) {
            return Lookup.of(Status.NONE);
        }
        InstanceDirectory local;
        try {
            local = InstanceDirectory.forCurrentUser();
        } catch (IOException e) {
            return Lookup.of(Status.UNVERIFIABLE); // who the user is could not be determined
        }
        return find(local, folder, Network.SYSTEM);
    }

    static Lookup find(InstanceDirectory local, Path folder) {
        return find(local, folder, Network.SYSTEM);
    }

    static Lookup find(InstanceDirectory local, Path folder, Network network) {
        // Signs of an instance of this version first, then the folder's lock: an instance holds
        // its local lock whenever it holds the folder's lock, and takes .instance-p1.lock before
        // both and releases it after both. Neither sign depends on the vault folder alone (a
        // sync peer can delete a lock file there): the local folder is the user's own.
        boolean newInstanceLockHeld = VaultLock.isHeld(folder.resolve(NEW_INSTANCE));
        Optional<Path> directory;
        String id;
        Scan scan;
        try {
            directory = local.existing();
            id = id(folder);
            scan = directory.isPresent() ? scan(local.files(), directory.get(), id, folder) : Scan.NOTHING;
        } catch (IOException e) {
            return Lookup.of(Status.UNTRUSTED); // not private, or unreadable: never fall back to the folder's file
        }
        if (!VaultLock.isHeld(folder.resolve(NAME))) {
            return Lookup.of(Status.NONE); // no instance (or it crashed): whatever is on its port is not ours
        }
        if (directory.isPresent() && VaultLock.isHeld(directory.get().resolve(id))) {
            return fromLocalFile(local.files(), directory.get().resolve(id + SUFFIX), network);
        }
        if (scan.match().isPresent()) {
            return fromLocalFile(local.files(), scan.match().get(), network); // another spelling of this folder
        }
        if (newInstanceLockHeld || scan.unknown()) {
            // an instance of this version is starting, stopping, or cannot be told apart: the
            // vault folder's file is not its, whatever it says
            return Lookup.of(Status.NO_ANSWER);
        }
        if (!local.files().isSafeVaultFolder(folder)) {
            return Lookup.of(Status.UNTRUSTED); // others may replace the file there at any moment
        }
        PrivateFiles.Contents contents = local.files().read(folder.resolve(NAME));
        // Still a version up to 1.3? An instance of this version may have started, or the old
        // one stopped, while the file was read.
        try {
            if (!VaultLock.isHeld(folder.resolve(NAME)) || VaultLock.isHeld(folder.resolve(NEW_INSTANCE))
                    || directory.isPresent() && (VaultLock.isHeld(directory.get().resolve(id))
                    || !scan(local.files(), directory.get(), id, folder).isEmpty())) {
                return Lookup.of(Status.NO_ANSWER);
            }
        } catch (IOException e) {
            return Lookup.of(Status.UNTRUSTED);
        }
        if (contents.untrusted()) {
            return Lookup.of(Status.UNTRUSTED);
        }
        return contents.text().flatMap(InstanceFile::readOldFormat)
                .map(address -> challenged(address, true))
                .orElse(Lookup.of(Status.NO_ANSWER));
    }

    /**
     * Live instances of this version in the local folder (their {@code <id>.lock} is held) that
     * serve this vault folder under another name: {@code match} is the file of one whose
     * {@code folder=} line names this folder ({@link Files#isSameFile}); {@code unknown} is set
     * if a live instance cannot be told apart (no file yet or any more, a file without a readable
     * {@code folder=} line, a folder that cannot be compared): it may be this folder's.
     */
    record Scan(Optional<Path> match, boolean unknown) {
        static final Scan NOTHING = new Scan(Optional.empty(), false);

        boolean isEmpty() {
            return match.isEmpty() && !unknown;
        }
    }

    private static final Pattern ID = Pattern.compile("[0-9a-f]{64}");

    static Scan scan(PrivateFiles files, Path directory, String ownId, Path folder) throws IOException {
        String realFolder = folder.toRealPath().toString();
        Optional<Path> match = Optional.empty();
        boolean unknown = false;
        try (DirectoryStream<Path> locks = Files.newDirectoryStream(directory, "*.lock")) {
            for (Path lock : locks) {
                String name = lock.getFileName().toString();
                String id = name.substring(0, name.length() - ".lock".length());
                if (!ID.matcher(id).matches() || id.equals(ownId) || !VaultLock.isHeld(directory.resolve(id))) {
                    continue; // not an instance lock, this folder's own (checked by the caller), or stale
                }
                Path file = directory.resolve(id + SUFFIX);
                Optional<Path> served = files.read(file).text().flatMap(InstanceFile::fields)
                        .map(fields -> fields.get("folder")).flatMap(InstanceFile::decodeFolder);
                if (served.isEmpty()) {
                    unknown = true;
                    continue;
                }
                try {
                    // the path first: file ids are not stable on every file system (SMB, FAT), and
                    // asking a network share can block
                    if (served.get().toString().equals(realFolder) || Files.isSameFile(served.get(), folder)) {
                        match = Optional.of(file);
                    }
                } catch (IOException | SecurityException e) {
                    if (Files.exists(served.get())) {
                        unknown = true; // cannot compare: it may be this folder
                    }
                }
            }
        }
        return new Scan(match, unknown);
    }

    private static Optional<Path> decodeFolder(String value) {
        try {
            return Optional.of(Path.of(new String(Base64.getUrlDecoder().decode(value), UTF_8)));
        } catch (IllegalArgumentException e) {
            return Optional.empty(); // also an invalid path
        }
    }

    private static Lookup fromLocalFile(PrivateFiles files, Path file, Network network) {
        PrivateFiles.Contents contents = files.read(file);
        if (contents.untrusted()) {
            return Lookup.of(Status.UNTRUSTED);
        }
        Optional<Map<String, String>> fields = contents.text().flatMap(InstanceFile::fields);
        if (fields.isEmpty() || !fields.get().containsKey("proto")) {
            return Lookup.of(Status.NO_ANSWER); // not written yet, or not readable
        }
        String proto = fields.get().get("proto");
        Optional<Address> address = address(fields.get().get("port"), fields.get().get("token"));
        if (proto.equals(PROTO)) {
            return address.map(found -> challenged(found, false)).orElse(Lookup.of(Status.NO_ANSWER));
        }
        if (proto.equals(PROTO_LOCALHOST)) {
            String hosts = fields.get().get("hosts");
            if (address.isEmpty() || !(HOSTS_DUAL.equals(hosts) || HOSTS_IPV4.equals(hosts))) {
                return Lookup.of(Status.NO_ANSWER); // not a valid file: "cannot be reached"
            }
            return handOffToLocalhost(address.get(), HOSTS_DUAL.equals(hosts), network);
        }
        return Lookup.of(Status.NEWER);
    }

    private static Lookup challenged(Address address, boolean older) {
        return challenge(address.origin(), address, null)
                .map(answer -> new Lookup(Status.RUNNING,
                        new Running(address.origin() + "/#token=" + address.token(), answer.vaultName().orElse(null),
                                older, null)))
                .orElse(Lookup.of(Status.NO_ANSWER));
    }

    /**
     * Hand-off to a {@code proto=2} instance (docs/concepts/unlock-and-recovery.md, section 6.6,
     * steps 4 to 6): challenge v2 on every address it holds, both answers naming the same vault,
     * then the resolution check of {@code localhost}. Only then is its page on
     * {@code http://localhost:<port>} opened.
     */
    static Lookup handOffToLocalhost(Address address, boolean dual, Network network) {
        if (!dual && !network.ipv6LoopbackAbsentForGood()) {
            return Lookup.of(Status.RESTART); // [::1]:port could be someone else's
        }
        Optional<Answer> ipv4 = challenge(address.origin(), address, SessionToken.listener(false, address.port()));
        if (ipv4.isEmpty()) {
            return Lookup.of(Status.ALARM);
        }
        if (dual) {
            Optional<Answer> ipv6 = challenge(address.ipv6Origin(), address, SessionToken.listener(true, address.port()));
            if (ipv6.isEmpty() || !ipv6.get().vaultText().equals(ipv4.get().vaultText())) {
                return Lookup.of(Status.ALARM);
            }
        }
        if (!resolvesToLoopbackOnly(network)) {
            return Lookup.of(Status.LOCALHOST_UNEXPECTED);
        }
        return new Lookup(Status.RUNNING, new Running(address.localhostOrigin() + "/#token=" + address.token(),
                ipv4.get().vaultName().orElse(null), false, ipv4.get().version().orElse(null)));
    }

    /**
     * Section 6.3 of the concept: every address the system resolver gives for {@code localhost}
     * is exactly {@code 127.0.0.1} or {@code ::1} (not {@code fe80::1%lo0}, nothing else), and
     * there is at least one.
     */
    static boolean resolvesToLoopbackOnly(Network network) {
        InetAddress[] addresses;
        try {
            addresses = network.resolve("localhost");
        } catch (UnknownHostException | SecurityException e) {
            return false;
        }
        if (addresses == null || addresses.length == 0) {
            return false;
        }
        for (InetAddress address : addresses) {
            byte[] bytes = address.getAddress();
            boolean ipv4Loopback = Arrays.equals(bytes, new byte[] {127, 0, 0, 1});
            boolean ipv6Loopback = address instanceof Inet6Address ipv6 && ipv6.getScopeId() == 0
                    && ipv6.getScopedInterface() == null && Arrays.equals(bytes, IPV6_LOOPBACK);
            if (!ipv4Loopback && !ipv6Loopback) {
                return false;
            }
        }
        return true;
    }

    private static final byte[] IPV6_LOOPBACK = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

    /**
     * Deletes the file and releases the locks, in the reverse order of {@link #publish}. The file
     * is compared and deleted while the locks are still held, and only a lock holder writes the
     * file, so no other instance can have replaced it in between. Idempotent.
     */
    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            if (file != null && Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) && Files.size(file) == content.length
                    && Arrays.equals(Files.readAllBytes(file), content)) {
                Files.delete(file);
            }
        } catch (IOException ignored) {
            // a leftover file is stale (its lock is free) and gets replaced by the next start
        } finally {
            try {
                folderLock.close();
            } finally {
                try {
                    if (localLock != null) {
                        localLock.close();
                    }
                } finally {
                    newInstanceLock.close();
                }
            }
        }
    }

    /** Port and token of a running instance. */
    record Address(int port, String token) {
        String origin() {
            return "http://127.0.0.1:" + port;
        }

        String ipv6Origin() {
            return "http://[::1]:" + port;
        }

        String localhostOrigin() {
            return "http://localhost:" + port;
        }
    }

    /**
     * The lines of a local instance file as {@code key=value}: empty if any line is not of that
     * form, a key repeats, or {@code proto} is not a number. Unknown keys are kept (and ignored).
     */
    static Optional<Map<String, String>> fields(String text) {
        Map<String, String> fields = new HashMap<>();
        for (String line : text.lines().toList()) {
            Matcher matcher = LINE.matcher(line);
            if (!matcher.matches() || fields.put(matcher.group(1), matcher.group(2)) != null) {
                return Optional.empty();
            }
        }
        String proto = fields.get("proto");
        if (proto != null && !PROTO_VALUE.matcher(proto).matches()) {
            return Optional.empty();
        }
        return Optional.of(fields);
    }

    /** The content of a {@code proto=1} file: port and token, if both are valid. */
    static Optional<Address> readLocalFormat(String text) {
        return fields(text)
                .filter(fields -> PROTO.equals(fields.get("proto")))
                .flatMap(fields -> address(fields.get("port"), fields.get("token")));
    }

    /** The two-line file of versions up to 1.3: {@code port=…} and {@code token=…}, nothing else. */
    static Optional<Address> readOldFormat(String text) {
        List<String> lines = text.lines().toList();
        if (lines.size() != 2 || !lines.get(0).startsWith("port=") || !lines.get(1).startsWith("token=")) {
            return Optional.empty();
        }
        return address(lines.get(0).substring("port=".length()), lines.get(1).substring("token=".length()));
    }

    private static Optional<Address> address(String port, String token) {
        if (port == null || token == null || !PORT.matcher(port).matches() || !SessionToken.FORMAT.matcher(token).matches()) {
            return Optional.empty();
        }
        int number = Integer.parseInt(port);
        if (number < 1 || number > 65535) {
            return Optional.empty();
        }
        return Optional.of(new Address(number, token));
    }

    /**
     * What an instance said after its proof verified.
     *
     * @param vaultText the {@code vault} field as sent (compared between two addresses), "" if none
     * @param vaultName the vault, if it is a valid vault name (then it may be printed)
     * @param version   the version it named, if it looks like one
     */
    record Answer(String vaultText, Optional<String> vaultName, Optional<String> version) {
    }

    /**
     * Sends the challenge to {@code origin}: the server must answer with
     * {@code HMAC-SHA-256(token, nonce)} ({@code listener} null, challenge v1), or with
     * {@link SessionToken#proofV2} for the listener string of the address dialled (challenge v2).
     * The token itself is never sent.
     *
     * @return empty if the server did not prove the token
     */
    private static Optional<Answer> challenge(String origin, Address address, String listener) {
        String nonce = SessionToken.randomValue(NONCES);
        try (HttpClient client = client()) {
            HttpRequest request = HttpRequest.newBuilder(URI.create(origin + RequestGuard.INSTANCE_PATH))
                    .header(WebServer.NONCE_HEADER, nonce)
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .timeout(TIMEOUT)
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() != 200) {
                return Optional.empty();
            }
            JsonNode answer = Http.JSON.readTree(response.body());
            byte[] expected = (listener == null ? SessionToken.proof(address.token(), nonce)
                    : SessionToken.proofV2(address.token(), nonce, listener)).getBytes(US_ASCII);
            JsonNode proof = answer.path("proof");
            if (!proof.isTextual() || !MessageDigest.isEqual(proof.asText().getBytes(US_ASCII), expected)) {
                return Optional.empty(); // not one of ours
            }
            JsonNode vault = answer.path("vault");
            JsonNode version = answer.path("version");
            return Optional.of(new Answer(vault.isTextual() ? vault.asText() : "", validVaultName(vault),
                    version.isTextual() && VERSION.matcher(version.asText()).matches()
                            ? Optional.of(version.asText()) : Optional.empty()));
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
}

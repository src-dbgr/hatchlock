package app.hatchlock.web;

import com.fasterxml.jackson.databind.JsonNode;
import app.hatchlock.crypto.Randomness;
import app.hatchlock.vault.LocalState;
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
 * and other people; nothing of an instance is written into the vault folder:
 * <pre>
 *   &lt;instance folder&gt;/&lt;id&gt;.instance    proto=2
 *                                     port=53124
 *                                     token=&lt;43 base64url characters&gt;
 *                                     hosts=127.0.0.1,::1
 *                                     folder=&lt;base64url of the vault folder's real path&gt;
 *   &lt;instance folder&gt;/&lt;id&gt;.lock        held by the running server (empty)
 * </pre>
 * {@code <id>} is the lower-case hex SHA-256 of the UTF-8 bytes of the vault folder's real
 * path ({@link Path#toRealPath}). Only the user can read the file (600, or an owner-only ACL on
 * Windows); it is written atomically. The token gives the same access as the address the
 * browser was opened with, and is never written to any log.
 * <p>
 * <b>Liveness.</b> The running server holds the lock of {@code <id>.lock} ({@link VaultLock#acquireFile})
 * for its whole life; the operating system releases it when the process ends, also after a crash.
 * That lock alone makes it the one instance for the folder: a second start for the same folder
 * cannot take it (under a spelling with another {@code <id>}, see below, it finds the running
 * instance's file and gives up). A file whose lock is free is stale and ignored. Lock files are never deleted
 * (see {@link VaultLock}); they are empty.
 * <p>
 * <b>Which file counts.</b> A starter reads the file of this folder's {@code <id>} if its lock is
 * held. Otherwise it scans the local folder for live instances whose {@code folder=} line names
 * this folder ({@link #scan}): a spelling of the folder that {@code toRealPath} does not unify
 * (another mount of the same share, for example) gives another {@code <id>}. The file is trusted
 * only if it is a regular file owned by the user that nobody else can write
 * ({@link PrivateFiles#read}). Files that older versions left in a vault folder
 * ({@code .instance}, {@code .instance.lock}, {@code .instance-p1.lock}) are neither read nor
 * deleted.
 * <p>
 * <b>Protocol.</b> {@code proto} names the challenge and hand-off protocol. This version writes
 * {@code 2} (docs/concepts/unlock-and-recovery.md, section 6.6): the app is on
 * {@code http://localhost}, the file adds {@code hosts=127.0.0.1,::1} (or {@code hosts=127.0.0.1}
 * on a Linux system without any IPv6 stack, {@link LoopbackListeners}), the instance answers
 * challenge v2 ({@link SessionToken#proofV2}, bound to the address it answers on) on every address
 * listed, and both answers must name the same vault; then {@code localhost} must resolve to
 * loopback addresses only, and the browser opens {@code http://localhost:<port>}. As a starter it
 * also knows {@code 1}, written by older versions: the server listens on {@code 127.0.0.1} only
 * and proves that it knows the token by answering a challenge with a random nonce with
 * {@code HMAC-SHA-256(token, nonce)} ({@code POST /api/instance}), which also names its open
 * vault; its own page on {@code http://127.0.0.1:<port>} is opened and the start says that an
 * older version runs. Any failed check opens nothing ({@link Status#ALARM},
 * {@link Status#LOCALHOST_UNEXPECTED}, {@link Status#RESTART}). The token itself is never sent
 * to the port, on any path. Lines {@code key=value} that this version does not know are
 * ignored; a {@code proto} it does not know means that a newer version runs. Whether an
 * instance is newer is decided only from this file, never from what answers on the port.
 */
public final class InstanceFile implements AutoCloseable {

    /** The protocol of older instances on {@code http://127.0.0.1}, which this version understands as a starter. */
    static final String PROTO_OLD = "1";
    /** The protocol of instances on {@code http://localhost}, which this version writes. */
    static final String PROTO_LOCALHOST = "2";
    /** The {@code hosts=} values of {@link #PROTO_LOCALHOST}: both loopback addresses, or IPv4 only (Linux). */
    static final String HOSTS_DUAL = "127.0.0.1,::1";
    static final String HOSTS_IPV4 = "127.0.0.1";
    static final String SUFFIX = ".instance";
    static final String LOCK_SUFFIX = ".lock";

    private static final Duration TIMEOUT = Duration.ofSeconds(3);
    private static final SecureRandom NONCES = Randomness.drbg(); // a NIST SP 800-90A DRBG, like every other random value
    private static final Pattern LINE = Pattern.compile("([a-z][a-z0-9_]*)=([\\x21-\\x7e]*)");
    private static final Pattern PORT = Pattern.compile("\\d{1,5}");
    private static final Pattern PROTO_VALUE = Pattern.compile("\\d{1,9}");
    /** A version an instance names in its challenge answer (shown only after its proof verified). */
    private static final Pattern VERSION = Pattern.compile("\\d+\\.\\d+\\.\\d+[0-9A-Za-z.+-]{0,40}");

    /** Attempts of a lock that a starter may be probing at that moment ({@link VaultLock#isFileHeld} takes it briefly). */
    private static final int LOCK_ATTEMPTS = 5;
    private static final long LOCK_RETRY_MILLIS = 20;

    /** null if the local file could not be written (see {@link #failure()}) */
    private final Path file;
    private final byte[] content;
    private final VaultLock lock;
    private final IOException failure;
    private boolean closed;

    private InstanceFile(Path file, byte[] content, VaultLock lock, IOException failure) {
        this.file = file;
        this.content = content;
        this.lock = lock;
        this.failure = failure;
    }

    /**
     * Why the local file could not be written, if it could not: the instance still holds the
     * folder's instance lock (no second instance starts for it), but a second start cannot hand
     * off to it.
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
     * Takes the folder's instance lock and writes the file for a running server, replacing a stale one.
     *
     * @return the file, which {@link #close()} deletes again; if only the file could not be
     *         written, an instance that holds the lock without it ({@link #failure()})
     * @throws AlreadyRunningException if another instance holds the folder
     * @throws NotPrivateException if the local instance folder is not private
     * @throws IOException if the local instance folder cannot be used or the lock cannot be taken
     */
    public static InstanceFile publish(Path folder, WebServer server) throws IOException {
        return publish(InstanceDirectory.forCurrentUser(), folder, server.port(), server.sessionToken(), server.hosts());
    }

    /** For tests: an instance on both loopback addresses. */
    static InstanceFile publish(InstanceDirectory local, Path folder, int port, String token) throws IOException {
        return publish(local, folder, port, token, HOSTS_DUAL);
    }

    /** @param hosts {@link #HOSTS_DUAL} or {@link #HOSTS_IPV4}, as the server is bound */
    static InstanceFile publish(InstanceDirectory local, Path folder, int port, String token, String hosts)
            throws IOException {
        if (!HOSTS_DUAL.equals(hosts) && !HOSTS_IPV4.equals(hosts)) {
            throw new IllegalArgumentException("hosts: " + hosts);
        }
        String id = id(folder);
        Path directory;
        try {
            directory = local.create();
        } catch (InstanceDirectory.NotPrivateException e) {
            throw new NotPrivateException(e.getMessage(), e);
        }
        VaultLock lock = acquire(directory.resolve(id + LOCK_SUFFIX));
        try {
            deleteLeftoverTemporaryFiles(directory, id);
            byte[] content = ("proto=" + PROTO_LOCALHOST + "\nport=" + port + "\ntoken=" + token + "\nhosts=" + hosts
                    + "\nfolder=" + encodeFolder(folder) + "\n").getBytes(US_ASCII);
            Path file = directory.resolve(id + SUFFIX);
            Path temporary = directory.resolve(id + "-" + UUID.randomUUID() + ".tmp");
            try {
                local.files().createPrivateFile(temporary);
                Files.write(temporary, content, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
                Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException e) {
                // The lock stays held without a file: no second instance starts for the folder; a
                // second start gets no answer and reports the folder in use.
                return new InstanceFile(null, null, lock, e);
            } finally {
                Files.deleteIfExists(temporary);
            }
            InstanceFile published = new InstanceFile(file, content, lock, null);
            // Another spelling of the folder that toRealPath does not unify has another id: an
            // instance that serves the same folder under it is found through its folder= line. The
            // own file is written first, so of two such starts at the same time at least one
            // finds the other.
            boolean taken;
            try {
                taken = scan(local.files(), directory, id, folder).match().isPresent();
            } catch (IOException | RuntimeException e) {
                published.close();
                throw e;
            }
            if (taken) {
                published.close();
                throw new AlreadyRunningException(null);
            }
            return published;
        } catch (IOException | RuntimeException e) {
            lock.close();
            throw e;
        }
    }

    /** The vault folder's real path in the {@code folder=} line: base64url of its UTF-8 bytes. */
    static String encodeFolder(Path folder) throws IOException {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(folder.toRealPath().toString().getBytes(UTF_8));
    }

    /**
     * Takes a lock, retrying briefly: a starter's {@link VaultLock#isFileHeld} takes a free lock for
     * a moment, which must not make a starting instance believe that another one runs.
     */
    private static VaultLock acquire(Path lockFile) throws IOException {
        for (int attempt = 1; ; attempt++) {
            try {
                return VaultLock.acquireFile(lockFile);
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
     * @param version   the version it named in its challenge answer after its proof verified
     *                  (information only), or null
     * @param older     it is an older version ({@code proto=1}, on {@code http://127.0.0.1}): the
     *                  start says so, as quitting it is needed to use this version
     */
    public record Running(String url, String vaultName, String version, boolean older) {
        /** An instance of this protocol. */
        public Running(String url, String vaultName, String version) {
            this(url, vaultName, version, false);
        }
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
        try {
            id(folder);
        } catch (IOException e) {
            return Lookup.of(Status.NONE); // no folder: no instance for it
        }
        // Only locks are probed here, nothing is read: who the user is matters only if an
        // instance runs at all.
        Path directory = LocalState.forCurrentUser().below("instances").path(); // InstanceDirectory's folder
        if (!anyLive(directory)) {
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
        String id;
        try {
            id = id(folder);
        } catch (IOException e) {
            return Lookup.of(Status.NONE); // no folder: no instance for it
        }
        Optional<Path> directory;
        try {
            directory = local.existing();
        } catch (IOException e) {
            return Lookup.of(Status.UNTRUSTED); // not private: nothing in it is used
        }
        if (directory.isEmpty()) {
            return Lookup.of(Status.NONE); // no instance has run yet
        }
        if (VaultLock.isFileHeld(directory.get().resolve(id + LOCK_SUFFIX))) {
            return fromLocalFile(local.files(), directory.get().resolve(id + SUFFIX), network);
        }
        Scan scan;
        try {
            scan = scan(local.files(), directory.get(), id, folder);
        } catch (IOException e) {
            return Lookup.of(Status.UNTRUSTED);
        }
        if (scan.match().isPresent()) {
            return fromLocalFile(local.files(), scan.match().get(), network); // another spelling of this folder
        }
        if (scan.unknown()) {
            return Lookup.of(Status.NO_ANSWER); // a live instance that cannot be told apart: it may be this folder's
        }
        return Lookup.of(Status.NONE);
    }

    /** Whether any instance lock in the folder is held; only locks are probed, nothing is read. */
    private static boolean anyLive(Path directory) {
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            return false; // no instance has run yet
        }
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            return true; // a link or something else: the full lookup refuses it
        }
        try (DirectoryStream<Path> locks = Files.newDirectoryStream(directory, "*" + LOCK_SUFFIX)) {
            for (Path lock : locks) {
                String name = lock.getFileName().toString();
                if (ID.matcher(name.substring(0, name.length() - LOCK_SUFFIX.length())).matches()
                        && Files.isRegularFile(lock, LinkOption.NOFOLLOW_LINKS) && VaultLock.isFileHeld(lock)) {
                    return true;
                }
            }
            return false;
        } catch (IOException | SecurityException e) {
            return true; // cannot tell: the full lookup decides
        }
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
        try (DirectoryStream<Path> locks = Files.newDirectoryStream(directory, "*" + LOCK_SUFFIX)) {
            for (Path lock : locks) {
                String name = lock.getFileName().toString();
                String id = name.substring(0, name.length() - LOCK_SUFFIX.length());
                if (!ID.matcher(id).matches() || id.equals(ownId) || !VaultLock.isFileHeld(lock)) {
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
        if (proto.equals(PROTO_OLD)) {
            return address.map(InstanceFile::challenged).orElse(Lookup.of(Status.NO_ANSWER));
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

    private static Lookup challenged(Address address) {
        return challenge(address.origin(), address, null)
                .map(answer -> new Lookup(Status.RUNNING,
                        new Running(address.origin() + "/#token=" + address.token(), answer.vaultName().orElse(null),
                                null, true)))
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
                ipv4.get().vaultName().orElse(null), ipv4.get().version().orElse(null)));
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
     * Deletes the file and releases the lock. The file is compared and deleted while the lock is
     * still held, and only the lock holder writes the file, so no other instance can have replaced
     * it in between. Idempotent.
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
            lock.close();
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
                .filter(fields -> PROTO_OLD.equals(fields.get("proto")))
                .flatMap(fields -> address(fields.get("port"), fields.get("token")));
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
